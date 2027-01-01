use std::{borrow::Cow, fmt};

use cosmian_kms_server_database::reexport::cosmian_kmip::{
    KmipResultHelper,
    kmip_0::{
        kmip_messages::{
            RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
            ResponseMessage, ResponseMessageBatchItemVersioned, ResponseMessageHeader,
        },
        kmip_types::{
            AsynchronousIndicator, BatchErrorContinuationOption, CredentialValue, ErrorReason,
            MessageExtension, ProtocolVersion, ResultStatusEnumeration,
        },
    },
    kmip_1_4::kmip_types::OperationEnumeration as Kmip14OperationEnumeration,
    kmip_2_1::{
        extra::tagging::VENDOR_ATTR_TAG,
        kmip_attributes::Attributes,
        kmip_data_structures::KeyValue,
        kmip_messages::{
            RequestMessageBatchItem as V21RequestMessageBatchItem, ResponseMessageBatchItem,
            UNSUPPORTED_OPERATION,
        },
        kmip_objects::Object,
        kmip_operations::{Log, LogResponse, Operation, PingResponse},
        kmip_types::{
            DataEnumeration, OperationEnumeration, UniqueIdentifier, UniqueIdentifierEnumeration,
        },
    },
    time_normalize,
    ttlv::{
        KmipFlavor, TTLV, TTLValue, TtlvDeserializer, TtlvError, normalize_locate_date_ranges,
        to_ttlv,
    },
};
use cosmian_logger::{error, info, trace};
use serde::{Deserialize, de::DeserializeOwned};
use strum::IntoEnumIterator;
use zeroize::Zeroizing;

use super::{batch_undo, modify_attribute, work_budget};
use crate::{
    core::{KMS, events, otel_metrics::outcome_label},
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

/// Maximum number of batch items processed from one `RequestMessage`: items run
/// sequentially, so an unbounded batch would monopolise a worker and DB connections.
pub(crate) const MAX_BATCH_ITEMS: usize = 10_000;

/// Size of the response to a multi-item batch beyond which the following items are refused
/// (`Response_Too_Large`) instead of run, so the response stays below this plus one item. A
/// client `Maximum Response Size` is only honoured for Query (see below), so without this a
/// batch of `RNGRetrieve` items would build a response of hundreds of megabytes in memory.
#[cfg(not(test))]
const MAX_BATCH_RESPONSE_SIZE: usize = 64 * 1024 * 1024;
/// Small enough for a test to reach it with a few items; encoding 64 MiB takes minutes unoptimised.
#[cfg(test)]
const MAX_BATCH_RESPONSE_SIZE: usize = 2 * 1024 * 1024;

/// Largest `Log Message` accepted, in bytes.
const MAX_LOG_MESSAGE_BYTES: usize = 64 * 1024;

/// Lazily formats the operations of the first batch items as a list (same output as a
/// `Vec<OperationEnumeration>` debug print, without allocating the `Vec`).
struct BatchOperations<'a>(&'a [BatchItemInput]);

impl std::fmt::Debug for BatchOperations<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(BatchItemInput::operation))
            .finish()
    }
}

/// Maps internal operation failures to the KMIP result reason and message returned to clients.
pub(crate) fn kmip_error_response_fields(error: &KmsError) -> (ErrorReason, String) {
    match error {
        KmsError::Kmip21Error(reason, error_message) => (*reason, error_message.clone()),
        KmsError::ItemNotFound(error_message) => {
            (ErrorReason::Item_Not_Found, error_message.clone())
        }
        KmsError::CryptographicError(error_message) => {
            (ErrorReason::Cryptographic_Failure, error_message.clone())
        }
        KmsError::Unauthorized(error_message) => {
            (ErrorReason::Permission_Denied, error_message.clone())
        }
        KmsError::Kmip14Error(reason, error_message) => ((*reason).into(), error_message.clone()),
        KmsError::RouteNotFound(_) => (ErrorReason::Operation_Not_Supported, error.to_string()),
        KmsError::ConversionError(_) => (ErrorReason::Codec_Error, error.to_string()),
        KmsError::InvalidRequest(_) | KmsError::InconsistentOperation(_) => {
            (ErrorReason::Invalid_Field, error.to_string())
        }
        KmsError::UnsupportedPlaceholder => (ErrorReason::Invalid_Message, error.to_string()),
        KmsError::NotSupported(_)
        | KmsError::UnsupportedAlgorithm(_)
        | KmsError::UnsupportedProtectionMasks => {
            (ErrorReason::Feature_Not_Supported, error.to_string())
        }
        _ => (ErrorReason::General_Failure, error.to_string()),
    }
}

/// KMIP 2.0 lists no Wrong Key Lifecycle State for the attribute operations (2.0 Tables 154,
/// 157, 189, 249, 298 list Permission Denied); KMIP 2.1 added it. Unknown Object Group,
/// Constraint Violation and Duplicate Process Request (§11.46, 0x4A–0x4C) are 2.1-only too and
/// collapse to the closest KMIP 2.0 reason, as for KMIP 1.x. Other versions: unchanged.
const fn result_reason_for_version(
    reason: ErrorReason,
    operation: OperationEnumeration,
    version: ProtocolVersion,
) -> ErrorReason {
    if version.protocol_version_major != 2 || version.protocol_version_minor != 0 {
        return reason;
    }
    let attribute_operation = matches!(
        operation,
        OperationEnumeration::AddAttribute
            | OperationEnumeration::AdjustAttribute
            | OperationEnumeration::DeleteAttribute
            | OperationEnumeration::ModifyAttribute
            | OperationEnumeration::SetAttribute
    );
    match reason {
        ErrorReason::Constraint_Violation | ErrorReason::Duplicate_Process_Request => {
            ErrorReason::Invalid_Field
        }
        ErrorReason::Unknown_Object_Group => ErrorReason::Item_Not_Found,
        ErrorReason::Wrong_Key_Lifecycle_State if attribute_operation => {
            ErrorReason::Permission_Denied
        }
        other => other,
    }
}

/// A `Data` given as a reference to the Data output of an earlier item of the batch instead of
/// a Byte String (KMIP 2.1 §7.9 Table 360).
#[derive(Clone, Copy, Debug)]
pub(crate) enum DataReference {
    /// The most recent Data output of this operation
    Enumeration(DataEnumeration),
    /// The nth Data output of the batch; negative counts back from the current item
    Index(i32),
}

impl fmt::Display for DataReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Enumeration(operation) => write!(f, "Enumeration {operation}"),
            Self::Index(n) => write!(f, "Integer {n}"),
        }
    }
}

/// Data outputs of the earlier successful items of a batch, in response order.
type DataOutputs = Vec<(DataEnumeration, Zeroizing<Vec<u8>>)>;

/// Whether an operation payload field is a `Data` Enumeration or Integer reference.
pub(crate) fn is_data_reference(field: &TTLV) -> bool {
    field.tag == "Data" && matches!(field.value, TTLValue::Enumeration(_) | TTLValue::Integer(_))
}

fn fields(ttlv: &TTLV) -> &[TTLV] {
    match &ttlv.value {
        TTLValue::Structure(fields) => fields,
        _ => &[],
    }
}

fn fields_mut(ttlv: &mut TTLV) -> &mut [TTLV] {
    match &mut ttlv.value {
        TTLValue::Structure(fields) => fields,
        _ => &mut [],
    }
}

/// The `Data` reference of the payload of a batch item TTLV, if any.
fn data_reference_field(item: &TTLV) -> Option<&TTLV> {
    fields(item)
        .iter()
        .filter(|field| field.tag == "RequestPayload")
        .flat_map(fields)
        .find(|field| is_data_reference(field))
}

/// Takes the `Data` reference out of a KMIP 2.x batch item TTLV, leaving an empty Byte String
/// so the typed payload decodes; the reference is resolved when the item runs. The item is
/// cloned only when it carries a reference.
fn take_data_reference(item: &TTLV) -> Result<(Cow<'_, TTLV>, Option<DataReference>), TtlvError> {
    let Some(data) = data_reference_field(item) else {
        return Ok((Cow::Borrowed(item), None));
    };
    let reference = match data.value {
        TTLValue::Integer(n) => DataReference::Index(n),
        _ => DataReference::Enumeration(decode(data)?),
    };
    let mut item = item.clone();
    if let Some(data) = fields_mut(&mut item)
        .iter_mut()
        .filter(|field| field.tag == "RequestPayload")
        .flat_map(fields_mut)
        .find(|field| is_data_reference(field))
    {
        data.value = TTLValue::ByteString(Vec::new());
    }
    Ok((Cow::Owned(item), Some(reference)))
}

/// A request batch item, or the per-item failure that replaces an item the server cannot run.
pub(crate) enum BatchItemInput {
    /// A decoded batch item, with the reference its `Data` was given as, if any
    Item(Box<RequestMessageBatchItemVersioned>, Option<DataReference>),
    /// An item whose operation the server does not implement. It is answered with
    /// `Operation Not Supported` while the other items run (KMIP 2.1 §11.42).
    Unsupported {
        operation: OperationEnumeration,
        unique_batch_item_id: Option<Vec<u8>>,
        message_extension: Option<Vec<MessageExtension>>,
        flavor: KmipFlavor,
        message: String,
    },
}

impl BatchItemInput {
    fn operation(&self) -> OperationEnumeration {
        match self {
            Self::Item(item, _) => match &**item {
                RequestMessageBatchItemVersioned::V14(item) => item.operation.into(),
                RequestMessageBatchItemVersioned::V21(item) => item.operation,
            },
            Self::Unsupported { operation, .. } => *operation,
        }
    }

    fn unique_batch_item_id(&self) -> Option<&Vec<u8>> {
        match self {
            Self::Item(item, _) => match &**item {
                RequestMessageBatchItemVersioned::V14(item) => item.unique_batch_item_id.as_ref(),
                RequestMessageBatchItemVersioned::V21(item) => item.unique_batch_item_id.as_ref(),
            },
            Self::Unsupported {
                unique_batch_item_id,
                ..
            } => unique_batch_item_id.as_ref(),
        }
    }

    fn message_extension(&self) -> Option<&Vec<MessageExtension>> {
        match self {
            Self::Item(item, _) => match &**item {
                RequestMessageBatchItemVersioned::V14(item) => item.message_extension.as_ref(),
                RequestMessageBatchItemVersioned::V21(item) => item.message_extension.as_ref(),
            },
            Self::Unsupported {
                message_extension, ..
            } => message_extension.as_ref(),
        }
    }

    fn flavor(&self) -> KmipFlavor {
        match self {
            Self::Item(item, _) => match &**item {
                RequestMessageBatchItemVersioned::V14(_) => KmipFlavor::Kmip1,
                RequestMessageBatchItemVersioned::V21(_) => KmipFlavor::Kmip2,
            },
            Self::Unsupported { flavor, .. } => *flavor,
        }
    }
}

/// A Request Message whose batch items were decoded one by one.
pub(crate) struct DecodedRequestMessage {
    pub(crate) request_header: RequestMessageHeader,
    pub(crate) batch_item: Vec<BatchItemInput>,
}

impl From<RequestMessage> for DecodedRequestMessage {
    fn from(request: RequestMessage) -> Self {
        Self {
            request_header: request.request_header,
            batch_item: request
                .batch_item
                .into_iter()
                .map(|item| BatchItemInput::Item(Box::new(item), None))
                .collect(),
        }
    }
}

/// The fields of a batch item that a response echoes, decoded without its payload.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct BatchItemHead<O> {
    operation: O,
    #[serde(rename = "UniqueBatchItemID")]
    unique_batch_item_id: Option<Vec<u8>>,
    message_extension: Option<Vec<MessageExtension>>,
}

fn decode<T: DeserializeOwned>(ttlv: &TTLV) -> Result<T, TtlvError> {
    T::deserialize(&mut TtlvDeserializer::from_ttlv(ttlv))
}

/// Decodes a Request Message TTLV item by item, so that an item whose operation the server
/// does not implement fails alone with `Operation Not Supported` instead of failing the
/// whole message. Any other decoding error fails the message.
pub(crate) fn decode_request_message(ttlv: &TTLV) -> Result<DecodedRequestMessage, TtlvError> {
    let TTLValue::Structure(children) = &ttlv.value else {
        return Err(TtlvError::from("a Request Message must be a Structure"));
    };
    if ttlv.tag != "RequestMessage" {
        return Err(TtlvError::from(format!(
            "expected a RequestMessage, got {}",
            ttlv.tag
        )));
    }
    let mut children = children.iter();
    let request_header: RequestMessageHeader = match children.next() {
        Some(header) if header.tag == "RequestHeader" => decode(header)?,
        _ => {
            return Err(TtlvError::from(
                "the Request Header must be the first field of a Request Message",
            ));
        }
    };
    let major = request_header.protocol_version.protocol_version_major;
    let batch_item = children
        .map(|item| {
            if item.tag != "BatchItem" {
                return Err(TtlvError::from(format!(
                    "unexpected field in a Request Message: {}",
                    item.tag
                )));
            }
            let decoded = match major {
                // KMIP 1.x defines no Data reference: `Data` is a Byte String only
                1 if data_reference_field(item).is_some() => Err(TtlvError::from(
                    "a KMIP 1.x Data must be a Byte String, not an Enumeration or an Integer",
                )),
                1 => decode(item).map(|item| (RequestMessageBatchItemVersioned::V14(item), None)),
                2 => take_data_reference(item).and_then(|(item, reference)| {
                    normalize_locate_date_ranges(&item)
                        .and_then(|item| decode(&item))
                        .map(|item| (RequestMessageBatchItemVersioned::V21(item), reference))
                }),
                x => {
                    return Err(TtlvError::from(format!(
                        "unsupported protocol version: {x}"
                    )));
                }
            };
            match decoded {
                Ok((item, reference)) => Ok(BatchItemInput::Item(Box::new(item), reference)),
                Err(error) if error.to_string().contains(UNSUPPORTED_OPERATION) => {
                    let (operation, unique_batch_item_id, message_extension, flavor) = if major == 1
                    {
                        let head: BatchItemHead<Kmip14OperationEnumeration> = decode(item)?;
                        (
                            head.operation.into(),
                            head.unique_batch_item_id,
                            head.message_extension,
                            KmipFlavor::Kmip1,
                        )
                    } else {
                        let head: BatchItemHead<OperationEnumeration> = decode(item)?;
                        (
                            head.operation,
                            head.unique_batch_item_id,
                            head.message_extension,
                            KmipFlavor::Kmip2,
                        )
                    };
                    Ok(BatchItemInput::Unsupported {
                        operation,
                        unique_batch_item_id,
                        message_extension,
                        flavor,
                        message: format!("Operation not supported by this server: {operation}"),
                    })
                }
                Err(error) => Err(error),
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(DecodedRequestMessage {
        request_header,
        batch_item,
    })
}

fn critical_extension_vendor(request: &DecodedRequestMessage) -> Option<&str> {
    request.batch_item.iter().find_map(|batch_item| {
        batch_item
            .message_extension()
            .and_then(|extensions| {
                extensions
                    .iter()
                    .find(|extension| extension.criticality_indicator)
            })
            .map(|extension| extension.vendor_identification.as_str())
    })
}

/// Builds a failed response item, converted to the item's protocol flavor.
fn failed_item(
    operation: OperationEnumeration,
    unique_batch_item_id: Option<Vec<u8>>,
    flavor: KmipFlavor,
    reason: ErrorReason,
    message: String,
) -> KResult<ResponseMessageBatchItemVersioned> {
    to_versioned(
        ResponseMessageBatchItem {
            operation: Some(operation),
            unique_batch_item_id,
            result_status: ResultStatusEnumeration::OperationFailed,
            result_reason: Some(reason),
            result_message: Some(message),
            asynchronous_correlation_value: None,
            response_payload: None,
            message_extension: None,
        },
        flavor,
    )
}

fn to_versioned(
    item: ResponseMessageBatchItem,
    flavor: KmipFlavor,
) -> KResult<ResponseMessageBatchItemVersioned> {
    Ok(match flavor {
        KmipFlavor::Kmip1 => ResponseMessageBatchItemVersioned::V14(Box::new(
            item.try_into().context("conversion to KMIP 1 failed")?,
        )),
        KmipFlavor::Kmip2 => ResponseMessageBatchItemVersioned::V21(Box::new(item)),
    })
}

fn response_header(request_header: &RequestMessageHeader) -> KResult<ResponseMessageHeader> {
    Ok(ResponseMessageHeader {
        protocol_version: request_header.protocol_version,
        client_correlation_value: request_header.client_correlation_value.clone(),
        time_stamp: time_normalize()?,
        ..Default::default()
    })
}

/// Build an error `ResponseMessage` failing every batch item with `reason` (regardless of
/// `BatchErrorContinuationOption`), preserving `protocol_version` and `client_correlation_value`.
fn refuse_all(
    request: &DecodedRequestMessage,
    reason: ErrorReason,
    message: &str,
) -> KResult<ResponseMessage> {
    let response_items = request
        .batch_item
        .iter()
        .map(|batch_item| {
            failed_item(
                batch_item.operation(),
                batch_item.unique_batch_item_id().cloned(),
                batch_item.flavor(),
                reason,
                message.to_owned(),
            )
        })
        .collect::<KResult<Vec<_>>>()?;
    let mut response_header = response_header(&request.request_header)?;
    response_header.batch_count = i32::try_from(response_items.len())?;
    Ok(ResponseMessage {
        response_header,
        batch_item: response_items,
    })
}

fn reject_critical_extensions(request: &DecodedRequestMessage) -> KResult<Option<ResponseMessage>> {
    let Some(vendor_identification) = critical_extension_vendor(request) else {
        return Ok(None);
    };
    let result_message = format!(
        "critical message extension from vendor '{vendor_identification}' is not supported"
    );
    Ok(Some(refuse_all(
        request,
        ErrorReason::Unknown_Message_Extension,
        &result_message,
    )?))
}

/// Reject KMIP 2.x messages with `AsynchronousIndicator = Mandatory` (KMIP 2.1 §9.2, §11.3):
/// the server has no `Poll`/`Cancel` async queue and cannot execute them synchronously.
/// KMIP 1.x headers are untouched (KMIP 1.4 §6.7 uses a Boolean capability flag).
fn reject_mandatory_async(request: &DecodedRequestMessage) -> KResult<Option<ResponseMessage>> {
    if request
        .request_header
        .protocol_version
        .protocol_version_major
        == 2
        && request.request_header.asynchronous_indicator == Some(AsynchronousIndicator::Mandatory)
    {
        return Ok(Some(refuse_all(
            request,
            ErrorReason::Feature_Not_Supported,
            "Asynchronous processing is not supported by this server",
        )?));
    }
    Ok(None)
}

/// The server cannot verify a Hashed Password credential: it holds no client password, so it
/// can neither check the credential nor compute the Server Hashed Password that KMIP 2.1
/// Table 398 requires in the response. Such messages are rejected.
fn reject_hashed_password(request_header: &RequestMessageHeader) -> KResult<()> {
    let hashed_password = request_header
        .authentication
        .as_ref()
        .is_some_and(|authentication| {
            authentication.credential.iter().any(|credential| {
                matches!(
                    credential.credential_value,
                    CredentialValue::HashedPassword { .. }
                )
            })
        });
    if hashed_password {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Feature_Not_Supported,
            "Hashed Password credentials are not supported: the server cannot compute the \
             Server Hashed Password"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Size in bytes of the TTLV encoding of a response header (with the 8-byte Response Message
/// envelope) or of a response batch item, as sent in `flavor`.
fn encoded_size(
    header: Option<&ResponseMessageHeader>,
    item: Option<&ResponseMessageBatchItemVersioned>,
    flavor: KmipFlavor,
) -> Option<usize> {
    #[derive(serde::Serialize)]
    #[serde(rename = "ResponseMessage")]
    struct Envelope<'a> {
        #[serde(rename = "ResponseHeader", skip_serializing_if = "Option::is_none")]
        header: Option<&'a ResponseMessageHeader>,
        #[serde(rename = "BatchItem", skip_serializing_if = "Option::is_none")]
        item: Option<&'a ResponseMessageBatchItemVersioned>,
    }
    let bytes = to_ttlv(&Envelope { header, item })
        .ok()?
        .to_bytes(flavor)
        .ok()?;
    Some(if item.is_some() {
        bytes.len().saturating_sub(8)
    } else {
        bytes.len()
    })
}

const fn status_of(item: &ResponseMessageBatchItemVersioned) -> ResultStatusEnumeration {
    match item {
        ResponseMessageBatchItemVersioned::V14(item) => item.result_status,
        ResponseMessageBatchItemVersioned::V21(item) => item.result_status,
    }
}

/// Processing of an input KMIP Message
///
/// Process every item from the message request.
/// Each batch item contains an operation to process.
///
/// The items are processed sequentially.
/// Each item may fail, but a response is still sent back.
#[cfg(test)]
pub(crate) async fn message(
    kms: &KMS,
    request: RequestMessage,
    user: &UserId,
) -> KResult<ResponseMessage> {
    Box::pin(process_message(kms, request.into(), user)).await
}

/// Processes a Request Message decoded by [`decode_request_message`].
pub(crate) async fn process_message(
    kms: &KMS,
    request: DecodedRequestMessage,
    user: &UserId,
) -> KResult<ResponseMessage> {
    info!(
        user = user.as_str(),
        "KMIP Request message with {} operation(s): {:?}",
        request.batch_item.len(),
        BatchOperations(
            request
                .batch_item
                .get(..request.batch_item.len().min(10))
                .unwrap_or(&[])
        ),
    );
    if request.batch_item.is_empty()
        || request.request_header.batch_count != i32::try_from(request.batch_item.len())?
    {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Message,
            "BatchCount must match the number of BatchItem values".to_owned(),
        ));
    }
    if request.batch_item.len() > MAX_BATCH_ITEMS {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Message,
            format!(
                "KMIP request message has {} batch items; the maximum is {MAX_BATCH_ITEMS}",
                request.batch_item.len()
            ),
        ));
    }
    if request.request_header.batch_error_continuation_option
        == Some(BatchErrorContinuationOption::Undo)
        && request.batch_item.len() > batch_undo::MAX_UNDO_BATCH_ITEMS
    {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Server_Limit_Exceeded,
            format!(
                "KMIP request message has {} batch items; with the Undo batch error \
                 continuation option the maximum is {}",
                request.batch_item.len(),
                batch_undo::MAX_UNDO_BATCH_ITEMS
            ),
        ));
    }
    reject_hashed_password(&request.request_header)?;
    // Refuse Mandatory async before redeeming any Login ticket so rejected requests do not
    // consume limited RequestCount uses (an invalid ticket with Mandatory therefore yields
    // Feature_Not_Supported rather than Invalid_Ticket).
    if let Some(response) = reject_mandatory_async(&request)? {
        return Ok(response);
    }
    super::login::redeem_ticket_credentials(kms, &request.request_header, user)?;
    if let Some(response) = reject_critical_extensions(&request)? {
        return Ok(response);
    }
    // The Unique Batch Item ID is REQUIRED from clients when Batch Count > 1 (KMIP 2.1
    // Table 396); the server tolerates its absence and echoes it when present.

    let DecodedRequestMessage {
        request_header,
        batch_item: request_items,
    } = request;
    let mut response_header = response_header(&request_header)?;
    let message_flavor = if request_header.protocol_version.protocol_version_major == 1 {
        KmipFlavor::Kmip1
    } else {
        KmipFlavor::Kmip2
    };
    let maximum_response_size = request_header
        .maximum_response_size
        .map(usize::try_from)
        .transpose()
        .map_err(|_error| {
            KmsError::Kmip21Error(
                ErrorReason::Invalid_Field,
                "MaximumResponseSize must be non-negative".to_owned(),
            )
        })?;
    // Maximum Response Size bounds the whole encoded response (KMIP 2.1 §9.12). A single item
    // is bounded by its own operation caps; only multi-item batches have the server-side cap.
    let batch_len = request_items.len();
    let track_response_size = maximum_response_size.is_some() || batch_len > 1;
    let mut response_size = if track_response_size {
        encoded_size(Some(&response_header), None, message_flavor).unwrap_or(0)
    } else {
        0
    };
    let work = work_budget::new_budget();
    let batch_error_mode = request_header
        .batch_error_continuation_option
        .unwrap_or(BatchErrorContinuationOption::Stop);
    let undo_mode = batch_error_mode == BatchErrorContinuationOption::Undo;
    let mut undo_triggered = false;
    let mut undo_records = Vec::new();
    let mut undo_snapshot_budget = batch_undo::MAX_UNDO_SNAPSHOTS;
    // With Undo, the events of each item are queued once the batch is known not to revert it.
    let mut held_events: Vec<(usize, events::HeldEvents)> = Vec::new();

    let mut response_items = Vec::with_capacity(request_items.len());
    // The ID Placeholder lasts for this RequestMessage only. Operations that create or
    // select one object update it; a following operation may omit its Unique Identifier.
    let mut id_placeholder: Option<UniqueIdentifier> = None;
    // Unique Identifiers returned by the earlier successful items, for the batch-relative
    // (Enumeration and Integer) Linked Object Identifiers.
    let mut returned: ReturnedIds = Vec::new();
    // Data outputs of the earlier successful items, kept only up to the last item referencing
    // one (KMIP 2.1 §7.9); their size counts against the batch response cap.
    let last_data_reference = request_items
        .iter()
        .rposition(|input| matches!(input, BatchItemInput::Item(_, Some(_))));
    let mut data_outputs: DataOutputs = Vec::new();
    let mut retained_size: usize = 0;

    for input in request_items {
        let item_index = response_items.len();
        let kmip_version = input.flavor();
        let batch_item = match input {
            BatchItemInput::Item(item, data_reference) => match *item {
                RequestMessageBatchItemVersioned::V21(item) => Ok((*item, data_reference)),
                RequestMessageBatchItemVersioned::V14(item) => {
                    let operation = item.operation.into();
                    let unique_batch_item_id = item.unique_batch_item_id.clone();
                    V21RequestMessageBatchItem::try_from(*item)
                        .map(|item| (item, data_reference))
                        .map_err(|e| (operation, unique_batch_item_id, KmsError::from(e)))
                }
            },
            BatchItemInput::Unsupported {
                operation,
                unique_batch_item_id,
                message,
                ..
            } => Err((
                operation,
                unique_batch_item_id,
                KmsError::Kmip21Error(ErrorReason::Operation_Not_Supported, message),
            )),
        };

        let (
            operation,
            unique_batch_item_id,
            response_operation,
            get_attrs_explicit_refs,
            pre_state,
        ) = match batch_item {
            Ok((batch_item, data_reference)) => {
                let ephemeral = batch_item.ephemeral == Some(true);
                let mut request_operation = batch_item.request_payload;

                // 1) Resolve ID placeholder across operations in the batch
                resolve_id_placeholder_for_operation(
                    &mut request_operation,
                    &id_placeholder,
                    &returned,
                );

                // Linked Object Identifiers designating earlier items become Text Strings
                let links_resolved = resolve_batch_relative_links(
                    &mut request_operation,
                    &returned,
                    &id_placeholder,
                )
                .and_then(|()| {
                    data_reference.map_or(Ok(()), |reference| {
                        set_request_data(
                            &mut request_operation,
                            resolve_data_reference(reference, &data_outputs)?,
                        )
                    })
                });

                // Capture whether this batch item explicitly requested attributes (used for KMIP 1.x shaping)
                let get_attrs_explicit_refs = get_attrs_has_explicit_refs(&request_operation);

                // 2) Expand KMIP 2.1 GetAttributes with empty AttributeReference into the full explicit list
                expand_kmip2_get_attributes_request(&mut request_operation, kmip_version);

                // 3) With Undo, snapshot what the operation may change before running it
                let pre_state = if undo_mode && links_resolved.is_ok() {
                    Some(
                        batch_undo::capture(
                            kms,
                            user,
                            &request_operation,
                            &mut undo_snapshot_budget,
                        )
                        .await,
                    )
                } else {
                    None
                };

                // KMIP 2.1 Table 434: with Undo, an item the server cannot revert is refused
                // before it runs; the failure undoes the earlier items
                let refused = pre_state.as_ref().is_some_and(|p| !p.is_revertible());
                let mut response_operation = match links_resolved {
                    Ok(()) if refused => Err(KmsError::Kmip21Error(
                        ErrorReason::Operation_Not_Supported,
                        "this operation cannot be undone, so it is refused in an Undo batch"
                            .to_owned(),
                    )),
                    // The cap is checked before running the item, never on its response: an item
                    // that ran (a Create, say) must not have its response replaced.
                    Ok(())
                        if batch_len > 1
                            && response_size.saturating_add(retained_size)
                                > MAX_BATCH_RESPONSE_SIZE =>
                    {
                        Err(KmsError::Kmip21Error(
                            ErrorReason::Response_Too_Large,
                            "TOO_LARGE".to_owned(),
                        ))
                    }
                    Ok(()) => {
                        let run = work_budget::with_budget(
                            work.clone(),
                            Box::pin(process_operation(
                                kms,
                                user,
                                request_operation,
                                Some(request_header.protocol_version),
                            )),
                        );
                        if undo_mode {
                            let held = events::HeldEvents::default();
                            held_events.push((item_index, held.clone()));
                            events::hold(held, run).await
                        } else {
                            run.await
                        }
                    }
                    Err(error) => Err(error),
                };

                // Captured before Ephemeral clears it: an Ephemeral output is not returned but
                // later items may reference it (KMIP 2.1 Table 396)
                if last_data_reference.is_some_and(|last| item_index < last)
                    && let Ok(payload) = &response_operation
                    && let Some((operation, data)) = data_output(payload)
                {
                    retained_size = retained_size.saturating_add(data.len());
                    data_outputs.push((operation, Zeroizing::new(data.to_vec())));
                }
                if ephemeral && let Ok(payload) = &mut response_operation {
                    clear_ephemeral_response(payload);
                }
                (
                    batch_item.operation,
                    batch_item.unique_batch_item_id,
                    response_operation,
                    get_attrs_explicit_refs,
                    pre_state,
                )
            }
            Err((operation, unique_batch_item_id, error)) => {
                (operation, unique_batch_item_id, Err(error), false, None)
            }
        };

        if let Err(error) = &response_operation {
            error!(target: "kmip", "Operation processing failed: {error}");
        }

        let (result_status, result_reason, result_message, response_payload) =
            match response_operation {
                Ok(payload) => (ResultStatusEnumeration::Success, None, None, Some(payload)),
                Err(error) => {
                    let (reason, message) = kmip_error_response_fields(&error);
                    let reason = result_reason_for_version(
                        reason,
                        operation,
                        request_header.protocol_version,
                    );
                    (
                        ResultStatusEnumeration::OperationFailed,
                        Some(reason),
                        Some(message),
                        None,
                    )
                }
            };

        let mut response_message_batch_item = ResponseMessageBatchItem {
            operation: Some(operation),
            unique_batch_item_id: unique_batch_item_id.clone(),
            result_status,
            result_reason,
            result_message,
            asynchronous_correlation_value: None,
            response_payload,
            message_extension: None,
        };

        // KMIP 1.x specific response shaping for GetAttributes defaults:
        // - Remove AlwaysSensitive, Extractable, Sensitive, NeverExtractable,
        //   ShortUniqueIdentifier, KeyFormatType from default responses (when client did not explicitly request them)
        // - Filter vendor attributes to only include vendor_identification == "x" and remove internal Cosmian tag
        // 4) Apply KMIP 1.x response shaping for GetAttributes
        shape_kmip1_get_attributes_response(
            kmip_version,
            &mut response_message_batch_item,
            get_attrs_explicit_refs,
            kms.vendor_id(),
        );
        shape_kmip2_0_response(
            request_header.protocol_version,
            &mut response_message_batch_item,
        );

        // An executed operation is reverted on Undo even if its response is then replaced
        if let Some(pre_state) = pre_state
            && result_status == ResultStatusEnumeration::Success
            && let Some(record) = batch_undo::record(
                kms,
                item_index,
                pre_state,
                response_message_batch_item.response_payload.as_ref(),
            )
            .await
        {
            undo_records.push(record);
        }
        let mut next_placeholder = id_placeholder.clone();
        update_id_placeholder_from_response(&mut next_placeholder, &response_message_batch_item);
        let item_ids = returned_unique_identifiers(&response_message_batch_item);

        // A fatal error ends the batch without any revert: the committed items' events are sent.
        let release_all = |held_events: &[(usize, events::HeldEvents)]| {
            for (_, held) in held_events {
                kms.release_held_events(held);
            }
        };
        let mut response_item = to_versioned(response_message_batch_item, kmip_version)
            .inspect_err(|_| release_all(&held_events))?;

        if track_response_size {
            let mut item_size = encoded_size(None, Some(&response_item), kmip_version).unwrap_or(0);
            // Enforced for Query only, as before: deployed clients send a fixed value (9999 bytes
            // or 1 MiB) on every operation without expecting it to be applied.
            if operation == OperationEnumeration::Query
                && maximum_response_size
                    .is_some_and(|limit| response_size.saturating_add(item_size) > limit)
                && status_of(&response_item) == ResultStatusEnumeration::Success
            {
                response_item = failed_item(
                    operation,
                    unique_batch_item_id,
                    kmip_version,
                    ErrorReason::Response_Too_Large,
                    "TOO_LARGE".to_owned(),
                )
                .inspect_err(|_| release_all(&held_events))?;
                item_size = encoded_size(None, Some(&response_item), kmip_version).unwrap_or(0);
            }
            response_size = response_size.saturating_add(item_size);
        }

        let failed = status_of(&response_item) == ResultStatusEnumeration::OperationFailed;
        if !failed {
            id_placeholder = next_placeholder;
            returned.extend(item_ids);
        } else if operation == OperationEnumeration::Check {
            // A failed Check empties the ID Placeholder (KMIP 2.1 §6.1.7)
            id_placeholder = None;
        }
        response_items.push(response_item);

        if failed {
            undo_triggered = undo_mode;
            // Stop and Undo neither process nor return the following items (KMIP 2.1 Table 434)
            if batch_error_mode != BatchErrorContinuationOption::Continue {
                break;
            }
        }
    }

    let mut reverted = Vec::new();
    if undo_triggered {
        for record in undo_records.iter().rev() {
            if batch_undo::revert(kms, user, record).await {
                reverted.push(record.item_index);
                if let Some(item) = response_items.get_mut(record.item_index) {
                    mark_undone(item);
                }
            }
        }
    }
    // An item whose revert failed did change the objects: its events are still sent.
    for (item_index, held) in &held_events {
        if !reverted.contains(item_index) {
            kms.release_held_events(held);
        }
    }

    response_header.batch_count = i32::try_from(response_items.len())?;
    Ok(ResponseMessage {
        response_header,
        batch_item: response_items,
    })
}

#[cfg(feature = "interop")]
const INTEROP_ENABLED: bool = true;
#[cfg(not(feature = "interop"))]
const INTEROP_ENABLED: bool = false;

pub(super) fn process_interop_operation() -> KResult<Operation> {
    if !INTEROP_ENABLED {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Operation_Not_Supported,
            "Interop is disabled".to_owned(),
        ));
    }
    Ok(Operation::InteropResponse(
        cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::InteropResponse,
    ))
}

/// Executes the Log operation (KMIP 2.1 §6.1.29): writes the client message to the server log.
/// The message is `{:?}`-formatted so control characters cannot forge log lines.
pub(super) fn process_log_operation(request: Log, user: &UserId) -> KResult<Operation> {
    let message = request.log_message.ok_or_else(|| {
        KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            "Log: the Log Message is required".to_owned(),
        )
    })?;
    if message.len() > MAX_LOG_MESSAGE_BYTES {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Server_Limit_Exceeded,
            format!(
                "Log: the Log Message has {} bytes; the maximum is {MAX_LOG_MESSAGE_BYTES}",
                message.len()
            ),
        ));
    }
    info!("KMIP Log operation from user {user:?}: {message:?}");
    Ok(Operation::LogResponse(LogResponse { log_message: None }))
}

async fn process_operation(
    kms: &KMS,
    user: &UserId,

    request_operation: Operation,
    protocol_version: Option<ProtocolVersion>,
) -> Result<Operation, KmsError> {
    // The KMIP operation enumeration drives both the role check and the metrics label
    let operation = request_operation.operation_enum();
    let operation_name: &'static str = operation.into();
    trace!("Processing KMIP operation: {operation_name} with user: {user:?}");

    // Only capture start time when metrics are enabled to avoid unconditional syscall overhead.
    let start_time = kms.metrics.as_ref().map(|_| std::time::Instant::now());

    // Enforce role-based access control for the RequestMessage path.
    // This mirrors the check in dispatch_inner() for the single-operation TTLV path.
    super::dispatch::check_role_permission(kms, user, operation, &kms.params.crypto_officer)
        .await?;
    // Request-time algorithm policy, as on the single-operation TTLV path.
    super::algorithm_policy::enforce_kmip_algorithm_policy_for_request(
        &kms.params,
        &request_operation,
    )?;

    // Process the operation and capture the result
    let result: Result<Operation, KmsError> = Box::pin(async {
        Ok(match request_operation {
        // New operations currently unsupported server-side: return explicit not supported errors
        Operation::PKCS11Response(_) // response variants unsupported as requests
        | Operation::CheckResponse(_)
        | Operation::InteropResponse(_)
        | Operation::LogResponse(_)
        | Operation::RNGRetrieveResponse(_)
        | Operation::RNGSeedResponse(_)
        | Operation::GetAttributeListResponse(_)
        | Operation::LoginResponse(_)
        | Operation::LogoutResponse(_)
        | Operation::SetConstraintsResponse(_)
        | Operation::SetDefaultsResponse(_)
        | Operation::AdjustAttributeResponse(_)
        | Operation::ArchiveResponse(_)
        | Operation::RecoverResponse(_)
        | Operation::GetUsageAllocationResponse(_)
        | Operation::PingResponse(_)
        | Operation::GetConstraintsResponse(_) => {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Operation_Not_Supported,
                "Operation not supported by server".to_owned(),
            ));
        }
        Operation::RNGRetrieve(kmip_request) => {
            let resp = kms
                .rng_retrieve(kmip_request, user, )
                .await?;
            Operation::RNGRetrieveResponse(resp)
        }
        Operation::RNGSeed(kmip_request) => {
            // Delegate to KMS method for consistent policy enforcement
            let resp = kms
                .rng_seed(kmip_request, user)
                .await?;
            Operation::RNGSeedResponse(resp)
        }
        Operation::PKCS11(pkcs_req) => {
            let resp = kms.pkcs11(pkcs_req, user).await?;
            Operation::PKCS11Response(resp)
        }
        Operation::Interop(_) => process_interop_operation()?,
        Operation::Log(kmip_request) => process_log_operation(kmip_request, user)?,
        Operation::Login(kmip_request) => {
            Operation::LoginResponse(super::login::login(kms, &kmip_request, user)?)
        }
        Operation::Logout(kmip_request) => {
            Operation::LogoutResponse(super::login::logout(kms, &kmip_request, user)?)
        }
        Operation::SetConstraints(kmip_request) => Operation::SetConstraintsResponse(
            super::constraints::set_constraints(kms, kmip_request, user)?,
        ),
        Operation::SetDefaults(kmip_request) => Operation::SetDefaultsResponse(
            super::defaults::set_defaults(kms, kmip_request, user)?,
        ),
        Operation::AdjustAttribute(kmip_request) => Operation::AdjustAttributeResponse(
            kms.adjust_attribute(kmip_request, user).await?,
        ),
        Operation::Archive(kmip_request) => {
            Operation::ArchiveResponse(kms.archive(kmip_request, user).await?)
        }
        Operation::Recover(kmip_request) => {
            Operation::RecoverResponse(kms.recover(kmip_request, user).await?)
        }
        Operation::GetUsageAllocation(kmip_request) => Operation::GetUsageAllocationResponse(
            kms.get_usage_allocation(kmip_request, user).await?,
        ),
        Operation::Ping(_) => Operation::PingResponse(PingResponse),
        Operation::GetConstraints(_) => {
            Operation::GetConstraintsResponse(super::constraints::get_constraints(kms))
        }
        Operation::GetAttributeList(kmip_request) => Operation::GetAttributeListResponse(
            crate::core::operations::attributes::get_attribute_list_with_protocol_version(
                kms,
                kmip_request,
                user,
                protocol_version,
            )
            .await?,
        ),
            Operation::Activate(activate) => {
                Operation::ActivateResponse(kms.activate(activate, user).await?)
            }
            Operation::AddAttribute(add_attribute) => Operation::AddAttributeResponse(
                kms.add_attribute(add_attribute, user).await?,
            ),
        Operation::ModifyAttribute(kmip_request) => {
            let echoed_attribute = Some(kmip_request.new_attribute.clone());
            let mut resp = modify_attribute(kms, kmip_request, user).await?;
            resp.echoed_attribute = echoed_attribute;
            Operation::ModifyAttributeResponse(resp)
        }
        Operation::Check(kmip_request) => {
            use crate::core::operations::check;
            Operation::CheckResponse(check(kms, kmip_request, user).await?)
        }
            Operation::Certify(kmip_request) => Operation::CertifyResponse(
                kms.certify(*kmip_request, user)
                    .await?,
            ),
            Operation::Create(mut kmip_request) => {
                kms.apply_object_defaults_to_create(&mut kmip_request)?;
                Operation::CreateResponse(kms.create(*kmip_request, user).await?)
            }
            Operation::CreateKeyPair(mut kmip_request) => {
                kms.apply_object_defaults_to_create_key_pair(&mut kmip_request)?;
                Operation::CreateKeyPairResponse(kms.create_key_pair(*kmip_request, user).await?)
            }
            Operation::Decrypt(kmip_request) => {
                Operation::DecryptResponse(
                    crate::core::operations::decrypt(kms, *kmip_request, user).await?,
                )
            }
            Operation::DeleteAttribute(kmip_request) => Operation::DeleteAttributeResponse(
                kms.delete_attribute(kmip_request, user).await?,
            ),
            Operation::DeriveKey(kmip_request) => Operation::DeriveKeyResponse(
                Box::pin(kms.derive_key(*kmip_request, user)).await?,
            ),
            Operation::Destroy(kmip_request) => {
                Operation::DestroyResponse(kms.destroy(kmip_request, user).await?)
            }
            Operation::DiscoverVersions(kmip_request) => Operation::DiscoverVersionsResponse(
                crate::core::operations::discover_versions(kmip_request),
            ),
            Operation::Encrypt(kmip_request) => {
                Operation::EncryptResponse(
                    Box::pin(crate::core::operations::encrypt(kms, *kmip_request, user))
                        .await?,
                )
            }
            Operation::Export(kmip_request) => Operation::ExportResponse(Box::new(
                kms.export_with_protocol_version(kmip_request, user, protocol_version)
                    .await?,
            )),
            Operation::Get(kmip_request) => Operation::GetResponse(Box::new(
                kms.get_with_protocol_version(kmip_request, user, protocol_version)
                    .await?,
            )),
            Operation::GetAttributes(kmip_request) => Operation::GetAttributesResponse(Box::new(
                kms.get_attributes(kmip_request, user).await?,
            )),
            Operation::Hash(kmip_request) => {
                Operation::HashResponse(kms.hash(kmip_request, user).await?)
            }
            Operation::Import(kmip_request) => Operation::ImportResponse(
                kms.import(*kmip_request, user)
                    .await?,
            ),
            Operation::Locate(kmip_request) => {
                Operation::LocateResponse(kms.locate(*kmip_request, user).await?)
            }
            Operation::MAC(kmip_request) => {
                Operation::MACResponse(
                    crate::core::operations::mac(kms, kmip_request, user).await?,
                )
            }
        Operation::MACVerify(kmip_request) => {
            Operation::MACVerifyResponse(
                crate::core::operations::mac_verify(kms, kmip_request, user).await?,
            )
        }
            Operation::Query(kmip_request) => {
                let mut response = kms.query(kmip_request).await?;
                // Ping, Set/Get Constraints and Set Defaults are KMIP 2.1 operations: a 2.0
                // client must not see them.
                let is_kmip_2_0 = matches!(
                    protocol_version,
                    Some(ProtocolVersion {
                        protocol_version_major: 2,
                        protocol_version_minor: 0,
                    })
                );
                // Profile, Validation and Capability Information appear in KMIP 1.3: a 1.0-1.2
                // client (PyKMIP, Synology DSM) cannot decode them in the response.
                if protocol_version.is_some_and(|v| {
                    v < ProtocolVersion {
                        protocol_version_major: 1,
                        protocol_version_minor: 3,
                    }
                }) {
                    response.profiles_information = None;
                    response.validation_information = None;
                    response.capability_information = None;
                }
                if is_kmip_2_0 && let Some(operations) = response.operation.as_mut() {
                    operations.retain(|op| {
                        !matches!(
                            op,
                            OperationEnumeration::Ping
                                | OperationEnumeration::SetConstraints
                                | OperationEnumeration::GetConstraints
                                | OperationEnumeration::SetDefaults
                        )
                    });
                }
                Operation::QueryResponse(Box::new(response))
            }
            Operation::Register(kmip_request) => Operation::RegisterResponse(
                kms.register(*kmip_request, user)
                    .await?,
            ),
            Operation::ReCertify(kmip_request) => Operation::ReCertifyResponse(
                kms.recertify(*kmip_request, user)
                    .await?,
            ),
            Operation::ReKey(kmip_request) => {
                Operation::ReKeyResponse(kms.rekey(*kmip_request, user).await?)
            }
            Operation::ReKeyKeyPair(kmip_request) => Operation::ReKeyKeyPairResponse(
                kms.rekey_keypair(*kmip_request, user)
                    .await?,
            ),
            Operation::Revoke(kmip_request) => {
                Operation::RevokeResponse(kms.revoke(kmip_request, user).await?)
            }
            Operation::SetAttribute(kmip_request) => Operation::SetAttributeResponse(
                kms.set_attribute(kmip_request, user).await?,
            ),
            Operation::Sign(kmip_request) => {
                Operation::SignResponse(
                    crate::core::operations::sign(kms, kmip_request, user).await?,
                )
            }
            Operation::SignatureVerify(kmip_request) => {
                Operation::SignatureVerifyResponse(
                    crate::core::operations::signature_verify(kms, kmip_request, user).await?,
                )
            }
            Operation::Validate(kmip_request) => {
                Operation::ValidateResponse(kms.validate(kmip_request, user).await?)
            }
        Operation::ModifyAttributeResponse(r) => Operation::ModifyAttributeResponse(r),
            Operation::ActivateResponse(_)
            | Operation::AddAttributeResponse(_)
            | Operation::CertifyResponse(_)
            | Operation::CreateKeyPairResponse(_)
            | Operation::CreateResponse(_)
            | Operation::DecryptResponse(_)
            | Operation::DeleteAttributeResponse(_)
            | Operation::DeriveKeyResponse(_)
            | Operation::DestroyResponse(_)
            | Operation::DiscoverVersionsResponse(_)
            | Operation::EncryptResponse(_)
            | Operation::ExportResponse(_)
            | Operation::GetAttributesResponse(_)
            | Operation::GetResponse(_)
            | Operation::HashResponse(_)
            | Operation::ImportResponse(_)
            | Operation::LocateResponse(_)
            | Operation::MACResponse(_)
        | Operation::MACVerifyResponse(_)
            | Operation::QueryResponse(_)
            | Operation::ReCertifyResponse(_)
            | Operation::RegisterResponse(_)
            | Operation::ReKeyKeyPairResponse(_)
            | Operation::ReKeyResponse(_)
            | Operation::RevokeResponse(_)
            | Operation::SetAttributeResponse(_)
            | Operation::SignResponse(_)
            | Operation::SignatureVerifyResponse(_)
            | Operation::ValidateResponse(_)
            | Operation::CreateSplitKeyResponse(_)
            | Operation::JoinSplitKeyResponse(_) => {
                return Err(KmsError::Kmip21Error(
                    ErrorReason::Operation_Not_Supported,
                    format!("Operation: {request_operation} not supported"),
                ));
            }
            Operation::CreateSplitKey(req) => {
                Operation::CreateSplitKeyResponse(Box::pin(kms.create_split_key(*req, user)).await?)
            }
            Operation::JoinSplitKey(req) => {
                Operation::JoinSplitKeyResponse(Box::pin(kms.join_split_key(*req, user)).await?)
            }
        })
    })
    .await;

    // Record metrics if enabled
    if let (Some(metrics), Some(start)) = (kms.metrics.as_ref(), start_time) {
        let duration = start.elapsed().as_secs_f64();
        metrics.record_kmip_operation(operation_name, user, outcome_label(&result));
        metrics.record_kmip_operation_duration(operation_name, duration);

        // Record error if operation failed
        if result.is_err() {
            metrics.record_error(operation_name);
        }
    }

    result
}

// --- helper functions extracted from message() to improve readability and maintainability ---
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
    kmip_messages::ResponseMessageBatchItem as V21ResponseMessageBatchItem, kmip_types as v21types,
};

fn resolve_id_placeholder_for_operation(
    operation: &mut Operation,
    id_placeholder: &Option<v21types::UniqueIdentifier>,
    returned: &ReturnedIds,
) {
    match operation {
        Operation::Activate(request) => {
            resolve_required_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::AddAttribute(request) => {
            resolve_required_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::AdjustAttribute(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::Archive(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::Recover(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::GetUsageAllocation(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::Check(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        // A Certify carrying a certificate request certifies that request's key instead.
        Operation::Certify(request) if request.certificate_request_value.is_none() => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::Decrypt(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::DeleteAttribute(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::Destroy(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::Encrypt(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::Export(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::Get(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::GetAttributeList(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::GetAttributes(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::MAC(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::MACVerify(request) => {
            resolve_required_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::ModifyAttribute(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::ReCertify(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::ReKey(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::ReKeyKeyPair(request) => {
            resolve_optional_id_placeholder(
                &mut request.private_key_unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::Revoke(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::SetAttribute(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::Sign(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        Operation::SignatureVerify(request) => {
            resolve_optional_id_placeholder(
                &mut request.unique_identifier,
                id_placeholder,
                returned,
            );
        }
        _ => {}
    }
}

fn resolve_optional_id_placeholder(
    unique_identifier: &mut Option<v21types::UniqueIdentifier>,
    id_placeholder: &Option<v21types::UniqueIdentifier>,
    returned: &ReturnedIds,
) {
    match unique_identifier {
        None
        | Some(v21types::UniqueIdentifier::Enumeration(
            UniqueIdentifierEnumeration::IDPlaceholder,
        )) => unique_identifier.clone_from(id_placeholder),
        Some(unique_identifier) => {
            resolve_required_id_placeholder(unique_identifier, id_placeholder, returned);
        }
    }
}

/// Replaces an Enumeration or Integer Unique Identifier (KMIP 2.1 §4.58) by the identifier
/// it designates in this batch; one that designates nothing is left for the operation to
/// refuse.
fn resolve_required_id_placeholder(
    unique_identifier: &mut v21types::UniqueIdentifier,
    id_placeholder: &Option<v21types::UniqueIdentifier>,
    returned: &ReturnedIds,
) {
    if matches!(unique_identifier, v21types::UniqueIdentifier::TextString(_)) {
        return;
    }
    let designator = LinkedObjectIdentifier::from(unique_identifier.clone());
    if let Some(designated) = batch_designated(&designator, returned, id_placeholder) {
        unique_identifier.clone_from(designated);
    }
}

/// Whether this batch item is a `GetAttributes` request that explicitly lists attribute references.
fn get_attrs_has_explicit_refs(op: &Operation) -> bool {
    matches!(op, Operation::GetAttributes(ga) if ga.attribute_reference.as_ref().is_some_and(|v| !v.is_empty()))
}

/// The Data output of a response and the Data Enumeration designating it (KMIP 2.1 Table 444).
fn data_output(response: &Operation) -> Option<(DataEnumeration, &[u8])> {
    use DataEnumeration as D;
    match response {
        Operation::DecryptResponse(r) => r.data.as_ref().map(|d| (D::Decrypt, d.as_ref())),
        Operation::EncryptResponse(r) => r.data.as_ref().map(|d| (D::Encrypt, d.as_ref())),
        Operation::HashResponse(r) => r.data.as_deref().map(|d| (D::Hash, d)),
        Operation::MACResponse(r) => r.mac_data.as_deref().map(|d| (D::MAC, d)),
        Operation::RNGRetrieveResponse(r) => Some((D::RNGRetrieve, r.data.as_slice())),
        Operation::SignResponse(r) => r.signature_data.as_deref().map(|d| (D::Sign, d)),
        Operation::SignatureVerifyResponse(r) => r.data.as_deref().map(|d| (D::SignatureVerify, d)),
        _ => None,
    }
}

/// The Data output designated by a reference: the most recent of its operation for an
/// Enumeration, the nth of the batch for an Integer.
fn resolve_data_reference(reference: DataReference, outputs: &DataOutputs) -> KResult<&[u8]> {
    match reference {
        DataReference::Enumeration(wanted) => outputs
            .iter()
            .rev()
            .find(|(operation, _)| *operation == wanted),
        DataReference::Index(n) => {
            batch_index(i64::from(n), outputs.len()).and_then(|i| outputs.get(i))
        }
    }
    .map(|(_, data)| data.as_slice())
    .ok_or_else(|| {
        KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            format!("Data {reference} does not designate a Data output earlier in this batch"),
        )
    })
}

/// Replaces the `Data` of a request by the bytes its reference designates.
fn set_request_data(operation: &mut Operation, data: &[u8]) -> KResult<()> {
    match operation {
        Operation::Decrypt(r) => r.data = Some(data.to_vec()),
        Operation::Encrypt(r) => r.data = Some(data.into()),
        Operation::Hash(r) => r.data = Some(data.to_vec()),
        Operation::MAC(r) => r.data = Some(data.to_vec()),
        Operation::MACVerify(r) => r.data = data.to_vec(),
        Operation::RNGSeed(r) => r.data = data.to_vec(),
        Operation::Sign(r) => r.data = Some(data.into()),
        Operation::SignatureVerify(r) => r.data = Some(data.to_vec()),
        _ => {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Invalid_Field,
                "a Data reference is only valid for an operation with a Data field".to_owned(),
            ));
        }
    }
    Ok(())
}

fn clear_ephemeral_response(response: &mut Operation) {
    match response {
        Operation::EncryptResponse(response) => response.data = None,
        Operation::DecryptResponse(response) => response.data = None,
        Operation::SignResponse(response) => response.signature_data = None,
        Operation::MACResponse(response) => response.mac_data = None,
        Operation::HashResponse(response) => response.data = None,
        Operation::RNGRetrieveResponse(response) => response.data.clear(),
        _ => {}
    }
}

fn expand_kmip2_get_attributes_request(op: &mut Operation, kmip_version: KmipFlavor) {
    if !matches!(kmip_version, KmipFlavor::Kmip2) {
        return;
    }
    if let Operation::GetAttributes(ga) = op
        && ga
            .attribute_reference
            .as_ref()
            .is_none_or(std::vec::Vec::is_empty)
    {
        use v21types::{AttributeReference, Tag};
        let mut refs: Vec<AttributeReference> = Vec::new();
        for tag in Tag::iter() {
            if tag != Tag::Tag {
                refs.push(AttributeReference::Standard(tag));
            }
        }
        ga.attribute_reference = Some(refs);
    }
}

fn shape_kmip1_get_attributes_response(
    kmip_version: KmipFlavor,
    item: &mut V21ResponseMessageBatchItem,
    explicit_request: bool,
    vendor_id: &str,
) {
    if !matches!(kmip_version, KmipFlavor::Kmip1)
        || item.result_status != ResultStatusEnumeration::Success
    {
        return;
    }
    let Some(Operation::GetAttributesResponse(ref mut gar)) = item.response_payload else {
        return;
    };
    let attrs = &mut gar.attributes;

    // A KMIP 1.x `GetAttributes` carrying no attribute name returns the TL profile set.
    // Per the OASIS mandatory test vector `TL-M-3-14.xml`, that set excludes `Sensitive`,
    // `Always Sensitive`, `Extractable` and `Never Extractable` even for KMIP 1.4 — they
    // are only returned when explicitly requested (they remain advertised by
    // `GetAttributeList`, as the same vector shows). `Short Unique Identifier` has no
    // KMIP 1.x counterpart and `Key Format Type` belongs to the Key Block, not the
    // attribute list.
    //
    // Version gating of attributes that a pre-1.4 client cannot decode is applied later,
    // for both explicit and default requests, by `strip_kmip1_version_unsupported_attrs`.
    if !explicit_request {
        attrs.always_sensitive = None;
        attrs.extractable = None;
        attrs.sensitive = None;
        attrs.never_extractable = None;
        attrs.short_unique_identifier = None;
        attrs.key_format_type = None;
    }

    // The Cosmian-internal tagging vendor attribute is never part of a KMIP response.
    // All other vendor attributes (e.g. `KMIP1:__Operation Policy Name__`) are preserved.
    if let Some(vas) = attrs.vendor_attributes.as_mut() {
        vas.retain(|va| {
            !(va.vendor_identification == vendor_id && va.attribute_name == VENDOR_ATTR_TAG)
        });
        if vas.is_empty() {
            attrs.vendor_attributes = None;
        }
    }
}

/// Clear the seven KMIP 2.1-only rotation attributes (§4.48–§4.54) from a response
/// `Attributes` struct so KMIP 2.0 clients only receive KMIP 2.0 attributes.
pub(super) fn clear_kmip2_1_only_attributes(attributes: &mut Attributes) {
    attributes.rotate_automatic = None;
    attributes.rotate_date = None;
    attributes.rotate_generation = None;
    attributes.rotate_interval = None;
    attributes.rotate_latest = None;
    attributes.rotate_name = None;
    attributes.rotate_offset = None;
}

pub(super) fn clear_object_kv_kmip2_1_only_attributes(object: &mut Object) {
    if let Ok(key_block) = object.key_block_mut()
        && let Some(KeyValue::Structure {
            attributes: Some(attrs),
            ..
        }) = key_block.key_value.as_mut()
    {
        clear_kmip2_1_only_attributes(attrs);
    }
}

/// Strip KMIP 2.1-only rotation attributes from successful KMIP 2.0 responses (`GetAttributes`,
/// `Get`, and `Export`; `GetAttributeList` is filtered directly by protocol version).
fn shape_kmip2_0_response(
    protocol_version: ProtocolVersion,
    item: &mut V21ResponseMessageBatchItem,
) {
    if protocol_version.protocol_version_major != 2
        || protocol_version.protocol_version_minor != 0
        || item.result_status != ResultStatusEnumeration::Success
    {
        return;
    }
    match item.response_payload.as_mut() {
        Some(Operation::GetAttributesResponse(gar)) => {
            clear_kmip2_1_only_attributes(&mut gar.attributes);
        }
        Some(Operation::GetResponse(gr)) => {
            clear_object_kv_kmip2_1_only_attributes(&mut gr.object);
        }
        Some(Operation::ExportResponse(er)) => {
            clear_kmip2_1_only_attributes(&mut er.attributes);
            clear_object_kv_kmip2_1_only_attributes(&mut er.object);
        }
        _ => {}
    }
}

fn update_id_placeholder_from_response(
    id_placeholder: &mut Option<v21types::UniqueIdentifier>,
    item: &V21ResponseMessageBatchItem,
) {
    match &item.response_payload {
        Some(Operation::CertifyResponse(response)) => {
            *id_placeholder = Some(response.unique_identifier.clone());
        }
        Some(Operation::CreateResponse(response)) => {
            *id_placeholder = Some(response.unique_identifier.clone());
        }
        Some(Operation::CreateKeyPairResponse(response)) => {
            *id_placeholder = Some(response.private_key_unique_identifier.clone());
        }
        Some(Operation::CreateSplitKeyResponse(response)) => {
            *id_placeholder = response.unique_identifier.first().cloned();
        }
        Some(Operation::DeriveKeyResponse(response)) => {
            *id_placeholder = Some(response.unique_identifier.clone());
        }
        Some(Operation::ExportResponse(response)) => {
            *id_placeholder = Some(response.unique_identifier.clone());
        }
        Some(Operation::ImportResponse(response)) => {
            *id_placeholder = Some(response.unique_identifier.clone());
        }
        Some(Operation::JoinSplitKeyResponse(response)) => {
            *id_placeholder = Some(response.unique_identifier.clone());
        }
        Some(Operation::LocateResponse(response)) => {
            *id_placeholder = match response.unique_identifier.as_deref() {
                Some([unique_identifier]) => Some(unique_identifier.clone()),
                _ => None,
            };
        }
        Some(Operation::ReCertifyResponse(response)) => {
            *id_placeholder = Some(response.unique_identifier.clone());
        }
        Some(Operation::ReKeyResponse(response)) => {
            *id_placeholder = Some(response.unique_identifier.clone());
        }
        Some(Operation::ReKeyKeyPairResponse(response)) => {
            *id_placeholder = Some(response.private_key_unique_identifier.clone());
        }
        Some(Operation::RegisterResponse(response)) => {
            *id_placeholder = Some(response.unique_identifier.clone());
        }
        _ => {}
    }
}

use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
    kmip_attributes::Attribute, kmip_types::LinkedObjectIdentifier,
};

/// Unique Identifiers returned by the items of a batch, in response order, each with the
/// Unique Identifier Enumeration value designating it, if any (KMIP 2.1 batch-relative
/// identifiers). An Integer designator counts every entry (§4.58 Table 145: "nth Unique
/// Identifier in the response"); an Enumeration designator only the entries it names.
type ReturnedIds = Vec<(
    Option<UniqueIdentifierEnumeration>,
    v21types::UniqueIdentifier,
)>;

fn returned_unique_identifiers(item: &V21ResponseMessageBatchItem) -> ReturnedIds {
    use UniqueIdentifierEnumeration as E;
    let one = |designator, uid: &v21types::UniqueIdentifier| vec![(Some(designator), uid.clone())];
    // Counted by Integer designators only: no Unique Identifier Enumeration names it
    let undesignated = |uid: &v21types::UniqueIdentifier| vec![(None, uid.clone())];
    // The enumeration designates the first identifier only
    let first_designated = |designator, uids: &[v21types::UniqueIdentifier]| -> ReturnedIds {
        uids.iter()
            .enumerate()
            .map(|(i, uid)| ((i == 0).then_some(designator), uid.clone()))
            .collect()
    };
    match &item.response_payload {
        Some(Operation::CertifyResponse(r)) => one(E::Certify, &r.unique_identifier),
        Some(Operation::CreateResponse(r)) => one(E::Create, &r.unique_identifier),
        Some(Operation::CreateKeyPairResponse(r)) => vec![
            (
                Some(E::CreateKeyPairPrivateKey),
                r.private_key_unique_identifier.clone(),
            ),
            (
                Some(E::CreateKeyPairPublicKey),
                r.public_key_unique_identifier.clone(),
            ),
        ],
        Some(Operation::CreateSplitKeyResponse(r)) => {
            first_designated(E::CreateSplitKey, &r.unique_identifier)
        }
        Some(Operation::DeriveKeyResponse(r)) => one(E::DeriveKey, &r.unique_identifier),
        Some(Operation::ExportResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::GetResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::GetAttributesResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::ActivateResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::AddAttributeResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::AdjustAttributeResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::ArchiveResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::RecoverResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::GetUsageAllocationResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::DecryptResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::DeleteAttributeResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::DestroyResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::EncryptResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::GetAttributeListResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::MACResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::MACVerifyResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::RevokeResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::SetAttributeResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::SignResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::SignatureVerifyResponse(r)) => undesignated(&r.unique_identifier),
        Some(Operation::CheckResponse(r)) => {
            r.unique_identifier.iter().flat_map(undesignated).collect()
        }
        Some(Operation::ModifyAttributeResponse(r)) => {
            r.unique_identifier.iter().flat_map(undesignated).collect()
        }
        Some(Operation::ImportResponse(r)) => one(E::Import, &r.unique_identifier),
        Some(Operation::JoinSplitKeyResponse(r)) => one(E::JoinSplitKey, &r.unique_identifier),
        Some(Operation::LocateResponse(r)) => first_designated(
            E::Locate,
            r.unique_identifier.as_deref().unwrap_or_default(),
        ),
        Some(Operation::ReCertifyResponse(r)) => one(E::Recertify, &r.unique_identifier),
        Some(Operation::ReKeyResponse(r)) => one(E::Rekey, &r.unique_identifier),
        Some(Operation::ReKeyKeyPairResponse(r)) => vec![
            (
                Some(E::RekeyKeyPairPrivateKey),
                r.private_key_unique_identifier.clone(),
            ),
            (
                Some(E::RekeyKeyPairPublicKey),
                r.public_key_unique_identifier.clone(),
            ),
        ],
        Some(Operation::RegisterResponse(r)) => one(E::Register, &r.unique_identifier),
        _ => Vec::new(),
    }
}

fn attributes_links(
    attributes: &mut Attributes,
) -> impl Iterator<Item = &mut LinkedObjectIdentifier> {
    attributes
        .link
        .iter_mut()
        .flatten()
        .map(|link| &mut link.linked_object_identifier)
}

fn optional_attributes_links(
    attributes: &mut Option<Attributes>,
) -> impl Iterator<Item = &mut LinkedObjectIdentifier> {
    attributes.iter_mut().flat_map(attributes_links)
}

const fn attribute_link(attribute: &mut Attribute) -> Option<&mut LinkedObjectIdentifier> {
    match attribute {
        Attribute::Link(link) => Some(&mut link.linked_object_identifier),
        _ => None,
    }
}

/// Replace the Enumeration and Integer Linked Object Identifiers of `operation` by the
/// Unique Identifier they designate among `returned` (earlier successful items).
/// They only mean something inside a Request Message: stored links are always Text Strings.
fn resolve_batch_relative_links(
    operation: &mut Operation,
    returned: &ReturnedIds,
    id_placeholder: &Option<v21types::UniqueIdentifier>,
) -> KResult<()> {
    let mut links: Vec<&mut LinkedObjectIdentifier> = Vec::new();
    match operation {
        Operation::Create(r) => links.extend(attributes_links(&mut r.attributes)),
        Operation::CreateKeyPair(r) => {
            links.extend(optional_attributes_links(&mut r.common_attributes));
            links.extend(optional_attributes_links(&mut r.private_key_attributes));
            links.extend(optional_attributes_links(&mut r.public_key_attributes));
        }
        Operation::Register(r) => links.extend(attributes_links(&mut r.attributes)),
        Operation::Import(r) => links.extend(attributes_links(&mut r.attributes)),
        Operation::Certify(r) => links.extend(optional_attributes_links(&mut r.attributes)),
        Operation::DeriveKey(r) => links.extend(attributes_links(&mut r.attributes)),
        Operation::ReKey(r) => links.extend(optional_attributes_links(&mut r.attributes)),
        Operation::ReCertify(r) => links.extend(optional_attributes_links(&mut r.attributes)),
        Operation::ReKeyKeyPair(r) => {
            links.extend(optional_attributes_links(&mut r.common_attributes));
            links.extend(optional_attributes_links(&mut r.private_key_attributes));
            links.extend(optional_attributes_links(&mut r.public_key_attributes));
        }
        Operation::CreateSplitKey(r) => links.extend(optional_attributes_links(&mut r.attributes)),
        Operation::JoinSplitKey(r) => links.extend(optional_attributes_links(&mut r.attributes)),
        Operation::Locate(r) => {
            // A Unique Identifier filter designates an earlier item the same way (KMIP 2.1 §4.58)
            if let Some(uid) = r
                .attributes
                .unique_identifier
                .take_if(|uid| uid.as_str().is_none())
            {
                let mut link = LinkedObjectIdentifier::from(uid);
                resolve_batch_relative_link(&mut link, returned, id_placeholder)?;
                r.attributes.unique_identifier = Some(v21types::UniqueIdentifier::try_from(link)?);
            }
            links.extend(attributes_links(&mut r.attributes));
        }
        Operation::AddAttribute(r) => links.extend(attribute_link(&mut r.new_attribute)),
        Operation::SetAttribute(r) => links.extend(attribute_link(&mut r.new_attribute)),
        Operation::ModifyAttribute(r) => {
            links.extend(r.current_attribute.iter_mut().filter_map(attribute_link));
            links.extend(attribute_link(&mut r.new_attribute));
        }
        Operation::DeleteAttribute(r) => {
            links.extend(r.current_attribute.iter_mut().filter_map(attribute_link));
        }
        _ => {}
    }
    links
        .into_iter()
        .try_for_each(|link| resolve_batch_relative_link(link, returned, id_placeholder))
}

/// The Unique Identifier an Enumeration or Integer designator (KMIP 2.1 §4.58 Table 145)
/// points to among the ID Placeholder and the identifiers returned earlier in this batch.
fn batch_designated<'a>(
    designator: &LinkedObjectIdentifier,
    returned: &'a ReturnedIds,
    id_placeholder: &'a Option<v21types::UniqueIdentifier>,
) -> Option<&'a v21types::UniqueIdentifier> {
    use UniqueIdentifierEnumeration as E;
    match designator {
        LinkedObjectIdentifier::TextString(_) => None,
        LinkedObjectIdentifier::Enumeration(E::IDPlaceholder) => id_placeholder.as_ref(),
        LinkedObjectIdentifier::Enumeration(designator) => {
            // A key pair is designated by its private key, as the ID Placeholder is
            let wanted = match designator {
                E::CreateKeyPair => E::CreateKeyPairPrivateKey,
                E::RekeyKeyPair => E::RekeyKeyPairPrivateKey,
                other => *other,
            };
            returned
                .iter()
                .rev()
                .find(|(designator, _)| *designator == Some(wanted))
                .map(|(_, uid)| uid)
        }
        LinkedObjectIdentifier::Index(n) => batch_index(*n, returned.len())
            .and_then(|index| returned.get(index))
            .map(|(_, uid)| uid),
    }
}

/// Position designated by a batch Integer among `len` earlier outputs: zero-based from the
/// first; negative counts back from the current item. `None` when out of range.
fn batch_index(n: i64, len: usize) -> Option<usize> {
    if n >= 0 {
        usize::try_from(n).ok()
    } else {
        usize::try_from(n.unsigned_abs())
            .ok()
            .and_then(|back| len.checked_sub(back))
    }
}

fn resolve_batch_relative_link(
    link: &mut LinkedObjectIdentifier,
    returned: &ReturnedIds,
    id_placeholder: &Option<v21types::UniqueIdentifier>,
) -> KResult<()> {
    if matches!(link, LinkedObjectIdentifier::TextString(_)) {
        return Ok(());
    }
    let designated = batch_designated(link, returned, id_placeholder);
    let resolved = designated
        .and_then(v21types::UniqueIdentifier::as_str)
        .ok_or_else(|| {
            KmsError::Kmip21Error(
                ErrorReason::Invalid_Field,
                format!(
                    "Linked Object Identifier {link} does not designate an object returned \
                     earlier in this batch"
                ),
            )
        })?
        .to_owned();
    *link = LinkedObjectIdentifier::TextString(resolved);
    Ok(())
}

/// Marks a successful item as `Operation Undone` once its effects were reverted. The payload
/// is kept, as in the OASIS test case BL-M-2-21.
fn mark_undone(item: &mut ResponseMessageBatchItemVersioned) {
    match item {
        ResponseMessageBatchItemVersioned::V21(batch_item)
            if batch_item.result_status == ResultStatusEnumeration::Success =>
        {
            batch_item.result_status = ResultStatusEnumeration::OperationUndone;
        }
        ResponseMessageBatchItemVersioned::V14(batch_item)
            if batch_item.result_status == ResultStatusEnumeration::Success =>
        {
            batch_item.result_status = ResultStatusEnumeration::OperationUndone;
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kms_bail;

    #[test]
    fn marks_only_successes_undone() {
        let item = |result_status| {
            ResponseMessageBatchItemVersioned::V21(Box::new(ResponseMessageBatchItem {
                operation: None,
                unique_batch_item_id: None,
                result_status,
                result_reason: None,
                result_message: None,
                asynchronous_correlation_value: None,
                response_payload: None,
                message_extension: None,
            }))
        };
        let mut success = item(ResultStatusEnumeration::Success);
        let mut failed = item(ResultStatusEnumeration::OperationFailed);

        mark_undone(&mut success);
        mark_undone(&mut failed);

        assert_eq!(
            status_of(&success),
            ResultStatusEnumeration::OperationUndone
        );
        assert_eq!(status_of(&failed), ResultStatusEnumeration::OperationFailed);
    }

    #[test]
    fn maps_transport_visible_errors_to_exact_reasons() {
        assert_eq!(
            kmip_error_response_fields(&KmsError::RouteNotFound("unknown".to_owned())).0,
            ErrorReason::Operation_Not_Supported
        );
        assert_eq!(
            kmip_error_response_fields(&KmsError::ConversionError("invalid TTLV".to_owned())).0,
            ErrorReason::Codec_Error
        );
        assert_eq!(
            kmip_error_response_fields(&KmsError::ServerError("serialization failed".to_owned())).0,
            ErrorReason::General_Failure
        );
        assert_eq!(
            kmip_error_response_fields(&KmsError::Kmip21Error(
                ErrorReason::Unknown_Message_Extension,
                "unknown critical extension".to_owned(),
            ))
            .0,
            ErrorReason::Unknown_Message_Extension
        );
        assert_eq!(
            kmip_error_response_fields(&KmsError::UnsupportedPlaceholder).0,
            ErrorReason::Invalid_Message
        );
    }

    #[test]
    fn kmip_2_0_attribute_operations_report_permission_denied() {
        let version = |minor| ProtocolVersion {
            protocol_version_major: 2,
            protocol_version_minor: minor,
        };
        let wkls = ErrorReason::Wrong_Key_Lifecycle_State;
        assert_eq!(
            result_reason_for_version(wkls, OperationEnumeration::ModifyAttribute, version(0)),
            ErrorReason::Permission_Denied
        );
        assert_eq!(
            result_reason_for_version(wkls, OperationEnumeration::ModifyAttribute, version(1)),
            wkls
        );
        // KMIP 2.0 Destroy Errors list Wrong Key Lifecycle State
        assert_eq!(
            result_reason_for_version(wkls, OperationEnumeration::Destroy, version(0)),
            wkls
        );
    }

    #[test]
    fn kmip_2_0_does_not_receive_kmip_2_1_only_result_reasons() {
        let version = |minor| ProtocolVersion {
            protocol_version_major: 2,
            protocol_version_minor: minor,
        };
        assert_eq!(
            result_reason_for_version(
                ErrorReason::Constraint_Violation,
                OperationEnumeration::Create,
                version(0)
            ),
            ErrorReason::Invalid_Field
        );
        assert_eq!(
            result_reason_for_version(
                ErrorReason::Constraint_Violation,
                OperationEnumeration::Create,
                version(1)
            ),
            ErrorReason::Constraint_Violation
        );
        assert_eq!(
            result_reason_for_version(
                ErrorReason::Unknown_Object_Group,
                OperationEnumeration::Locate,
                version(0)
            ),
            ErrorReason::Item_Not_Found
        );
    }

    #[cfg(not(feature = "interop"))]
    #[test]
    fn interop_is_explicitly_unsupported_without_feature() {
        assert!(matches!(
            process_interop_operation(),
            Err(KmsError::Kmip21Error(
                ErrorReason::Operation_Not_Supported,
                message
            )) if message == "Interop is disabled"
        ));
    }

    #[test]
    fn join_split_key_response_updates_placeholder() {
        let joined = UniqueIdentifier::TextString("joined-key".to_owned());
        let item = ResponseMessageBatchItem {
            operation: None,
            unique_batch_item_id: None,
            result_status: ResultStatusEnumeration::Success,
            result_reason: None,
            result_message: None,
            asynchronous_correlation_value: None,
            response_payload: Some(Operation::JoinSplitKeyResponse(
                cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::JoinSplitKeyResponse {
                    unique_identifier: joined.clone(),
                },
            )),
            message_extension: None,
        };
        let mut placeholder = None;

        update_id_placeholder_from_response(&mut placeholder, &item);

        assert_eq!(placeholder, Some(joined));
    }

    /// The header size plus the item sizes equal the size of the encoded Response Message,
    /// so Maximum Response Size bounds the bytes actually sent, in both protocol flavors.
    #[test]
    fn response_size_counts_the_whole_response() -> KResult<()> {
        for (flavor, major, minor) in [(KmipFlavor::Kmip1, 1, 4), (KmipFlavor::Kmip2, 2, 1)] {
            let item = to_versioned(
                ResponseMessageBatchItem {
                    operation: Some(OperationEnumeration::RNGRetrieve),
                    unique_batch_item_id: Some(vec![1, 2, 3]),
                    result_status: ResultStatusEnumeration::Success,
                    result_reason: None,
                    result_message: None,
                    asynchronous_correlation_value: None,
                    response_payload: Some(Operation::RNGRetrieveResponse(
                        cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::RNGRetrieveResponse {
                            data: vec![0; 32],
                        },
                    )),
                    message_extension: None,
                },
                flavor,
            )?;
            let mut header = response_header(&RequestMessageHeader {
                protocol_version: ProtocolVersion {
                    protocol_version_major: major,
                    protocol_version_minor: minor,
                },
                batch_count: 1,
                ..Default::default()
            })?;
            header.batch_count = 1;
            let header_size = encoded_size(Some(&header), None, flavor);
            let item_size = encoded_size(None, Some(&item), flavor);
            let message = to_ttlv(&ResponseMessage {
                response_header: header,
                batch_item: vec![item],
            })?
            .to_bytes(flavor)?;
            let expected = header_size.zip(item_size).map(|(h, i)| h + i);
            if expected != Some(message.len()) {
                kms_bail!(
                    "{flavor:?}: header + item sizes {expected:?} != message size {}",
                    message.len()
                );
            }
        }
        Ok(())
    }

    /// An operation the server does not implement fails its own item; the next item decodes.
    #[test]
    fn unsupported_operation_fails_its_item_only() -> KResult<()> {
        let ttlv = |operation: &str| {
            TTLV {
            tag: "BatchItem".into(),
            value: TTLValue::Structure(vec![
                TTLV {
                    tag: "Operation".into(),
                    value: TTLValue::Enumeration(
                        cosmian_kms_server_database::reexport::cosmian_kmip::ttlv::KmipEnumerationVariant {
                            value: 0,
                            name: operation.to_owned().into(),
                        },
                    ),
                },
                TTLV {
                    tag: "UniqueBatchItemID".into(),
                    value: TTLValue::ByteString(vec![7]),
                },
                TTLV {
                    tag: "RequestPayload".into(),
                    value: TTLValue::Structure(vec![]),
                },
            ]),
        }
        };
        let mut header = to_ttlv(&RequestMessageHeader {
            batch_count: 2,
            ..Default::default()
        })?;
        header.tag = "RequestHeader".into();
        let request = TTLV {
            tag: "RequestMessage".into(),
            value: TTLValue::Structure(vec![header, ttlv("Poll"), ttlv("Query")]),
        };
        let decoded = decode_request_message(&request)?;
        let [
            BatchItemInput::Unsupported {
                operation: OperationEnumeration::Poll,
                unique_batch_item_id: Some(id),
                ..
            },
            BatchItemInput::Item(item, _),
        ] = decoded.batch_item.as_slice()
        else {
            kms_bail!("unexpected decoded batch items");
        };
        if id != &vec![7] || !matches!(**item, RequestMessageBatchItemVersioned::V21(_)) {
            kms_bail!("unexpected decoded batch items");
        }
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "tests: a panic is the failure signal"
)]
mod batch_tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::{
            kmip_messages::{
                RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
                ResponseMessageBatchItemVersioned,
            },
            kmip_types::{
                AsynchronousIndicator, Authentication, BatchErrorContinuationOption, Credential,
                CredentialType, CredentialValue, CryptographicUsageMask, ErrorReason,
                ProtocolVersion, ResultStatusEnumeration, Ticket, TicketType,
            },
        },
        kmip_1_4,
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_attributes::{Attribute, Attributes},
            kmip_data_structures::KeyValue,
            kmip_messages::RequestMessageBatchItem,
            kmip_objects::ObjectType,
            kmip_operations::{
                AddAttribute, Certify, Create, CreateKeyPair, Export, Get, GetAttributeList,
                GetAttributes, Locate, Log, Login, Operation, Query, RNGRetrieve, ReKey, Register,
                SetAttribute,
            },
            kmip_types::{
                AttributeReference, CertificateAttributes, CryptographicAlgorithm, Link, LinkType,
                LinkedObjectIdentifier, NistKeyType, OperationEnumeration, RecommendedCurve,
                RotateName, Tag, UniqueIdentifier, UniqueIdentifierEnumeration,
            },
            requests::{EcKeyUsage, create_ec_key_pair_request},
        },
        time_normalize,
    };
    use openssl::{
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::PKey,
        x509::{X509NameBuilder, X509Req},
    };

    use super::message;
    use crate::{
        core::KMS, error::KmsError, middlewares::UserId, result::KResult,
        tests::test_utils::test_kms,
    };

    const OWNER: &str = "id_placeholder_owner";

    fn batch(
        major: i32,
        minor: i32,
        batch_item: Vec<RequestMessageBatchItemVersioned>,
    ) -> KResult<RequestMessage> {
        Ok(RequestMessage {
            request_header: RequestMessageHeader {
                protocol_version: ProtocolVersion {
                    protocol_version_major: major,
                    protocol_version_minor: minor,
                },
                batch_count: i32::try_from(batch_item.len())?,
                ..Default::default()
            },
            batch_item,
        })
    }

    fn subject(cn: &str) -> KResult<Attributes> {
        Ok(Attributes {
            certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(cn)?)),
            ..Attributes::default()
        })
    }

    /// An Active (able to sign) EC P-256 key pair: `(private key, public key)` UIDs.
    async fn key_pair(kms: &KMS, owner: &UserId) -> KResult<(UniqueIdentifier, UniqueIdentifier)> {
        let mut request = create_ec_key_pair_request(
            VENDOR_ID_COSMIAN,
            None,
            EMPTY_TAGS,
            RecommendedCurve::P256,
            EcKeyUsage::SignAndKeyAgreement,
            false,
            None,
        )?;
        request
            .common_attributes
            .get_or_insert_default()
            .activation_date = Some(time_normalize()?);
        let response = kms.create_key_pair(request, owner).await?;
        Ok((
            response.private_key_unique_identifier,
            response.public_key_unique_identifier,
        ))
    }

    /// KMIP 2.1 §6.1.6: `Certify` without a Unique Identifier certifies the ID Placeholder
    /// public key, and the new certificate becomes the ID Placeholder.
    #[tokio::test]
    async fn certify_uses_and_sets_id_placeholder_2_1() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from(OWNER);
        let (sk_uid, pk_uid) = key_pair(&kms, &owner).await?;
        let public_key = kms
            .get(
                Get {
                    unique_identifier: Some(pk_uid),
                    ..Get::default()
                },
                &owner,
            )
            .await?
            .object;
        let mut attributes = Attributes::default();
        attributes.set_link(
            LinkType::PrivateKeyLink,
            LinkedObjectIdentifier::TextString(sk_uid.to_string()),
        );
        let items = [
            Operation::Register(Box::new(Register {
                object_type: ObjectType::PublicKey,
                attributes,
                object: public_key,
                protection_storage_masks: None,
            })),
            Operation::Certify(Box::new(Certify {
                attributes: Some(subject("CN=id-placeholder")?),
                ..Certify::default()
            })),
            Operation::Get(Get::default()),
        ]
        .map(|op| {
            RequestMessageBatchItemVersioned::V21(Box::new(RequestMessageBatchItem::new(op)))
        });

        let response = message(&kms, batch(2, 1, items.into())?, &owner).await?;
        let [
            ResponseMessageBatchItemVersioned::V21(register),
            ResponseMessageBatchItemVersioned::V21(certify),
            ResponseMessageBatchItemVersioned::V21(get),
        ] = response.batch_item.as_slice()
        else {
            return Err(KmsError::ServerError(format!(
                "unexpected response: {response}"
            )));
        };
        for item in [register, certify, get] {
            assert_eq!(
                item.result_status,
                ResultStatusEnumeration::Success,
                "{:?}",
                item.result_message
            );
        }
        let (
            Some(Operation::RegisterResponse(register)),
            Some(Operation::CertifyResponse(certify)),
            Some(Operation::GetResponse(get)),
        ) = (
            &register.response_payload,
            &certify.response_payload,
            &get.response_payload,
        )
        else {
            return Err(KmsError::ServerError(format!(
                "unexpected payloads: {response}"
            )));
        };
        assert_eq!(get.object_type, ObjectType::Certificate);
        assert_eq!(get.unique_identifier, certify.unique_identifier);
        // The certificate is for the registered public key, not for a generated one.
        let certificate_attributes = kms
            .get_attributes(
                GetAttributes {
                    unique_identifier: Some(certify.unique_identifier.clone()),
                    attribute_reference: None,
                },
                &owner,
            )
            .await?
            .attributes;
        assert_eq!(
            certificate_attributes.get_link(LinkType::PublicKeyLink),
            Some(LinkedObjectIdentifier::TextString(
                register.unique_identifier.to_string()
            ))
        );
        Ok(())
    }

    /// After `CreateKeyPair` the ID Placeholder is the private key; a following `Certify`
    /// without a Unique Identifier certifies the public key of that pair.
    #[tokio::test]
    async fn certify_after_create_key_pair_certifies_its_public_key() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from(OWNER);
        let mut create_key_pair = create_ec_key_pair_request(
            VENDOR_ID_COSMIAN,
            None,
            EMPTY_TAGS,
            RecommendedCurve::P256,
            EcKeyUsage::SignAndKeyAgreement,
            false,
            None,
        )?;
        create_key_pair
            .common_attributes
            .get_or_insert_default()
            .activation_date = Some(time_normalize()?);
        let items = [
            Operation::CreateKeyPair(Box::new(create_key_pair)),
            Operation::Certify(Box::new(Certify {
                attributes: Some(subject("CN=id-placeholder-key-pair")?),
                ..Certify::default()
            })),
            Operation::Get(Get::default()),
        ]
        .map(|op| {
            RequestMessageBatchItemVersioned::V21(Box::new(RequestMessageBatchItem::new(op)))
        });

        let response = message(&kms, batch(2, 1, items.into())?, &owner).await?;
        let [
            ResponseMessageBatchItemVersioned::V21(create_key_pair),
            ResponseMessageBatchItemVersioned::V21(certify),
            ResponseMessageBatchItemVersioned::V21(get),
        ] = response.batch_item.as_slice()
        else {
            return Err(KmsError::ServerError(format!(
                "unexpected response: {response}"
            )));
        };
        for item in [create_key_pair, certify, get] {
            assert_eq!(
                item.result_status,
                ResultStatusEnumeration::Success,
                "{:?}",
                item.result_message
            );
        }
        let (
            Some(Operation::CreateKeyPairResponse(create_key_pair)),
            Some(Operation::CertifyResponse(certify)),
            Some(Operation::GetResponse(get)),
        ) = (
            &create_key_pair.response_payload,
            &certify.response_payload,
            &get.response_payload,
        )
        else {
            return Err(KmsError::ServerError(format!(
                "unexpected payloads: {response}"
            )));
        };
        assert_eq!(get.object_type, ObjectType::Certificate);
        assert_eq!(get.unique_identifier, certify.unique_identifier);
        let certificate_attributes = kms
            .get_attributes(
                GetAttributes {
                    unique_identifier: Some(certify.unique_identifier.clone()),
                    attribute_reference: None,
                },
                &owner,
            )
            .await?
            .attributes;
        assert_eq!(
            certificate_attributes.get_link(LinkType::PublicKeyLink),
            Some(LinkedObjectIdentifier::TextString(
                create_key_pair.public_key_unique_identifier.to_string()
            ))
        );
        Ok(())
    }

    /// KMIP 1.4 §4.7: the certificate returned by `Certify` replaces the ID Placeholder, so a
    /// following `Get` without a Unique Identifier returns it. A KMIP 1.4 `Certify` cannot
    /// name the subject of a bare public key, hence the PKCS#10 request.
    #[tokio::test]
    async fn certify_sets_id_placeholder_1_4() -> KResult<()> {
        use kmip_1_4::{
            kmip_attributes::Attribute,
            kmip_data_structures::TemplateAttribute,
            kmip_messages::RequestMessageBatchItem as Item14,
            kmip_operations::{Certify as Certify14, Create, Get as Get14, Operation as Op14},
            kmip_types::{
                CertificateRequestType, CryptographicAlgorithm, Link, LinkType as LinkType14,
                ObjectType as ObjectType14, OperationEnumeration as OpEnum14,
            },
        };

        let kms = test_kms().await?;
        let owner = UserId::from(OWNER);
        let (sk_uid, pk_uid) = key_pair(&kms, &owner).await?;
        let issuer_certificate = kms
            .certify(
                Certify {
                    unique_identifier: Some(pk_uid),
                    attributes: Some(subject("CN=id-placeholder-issuer")?),
                    ..Certify::default()
                },
                &owner,
            )
            .await?
            .unique_identifier;

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
        let csr_key = PKey::from_ec_key(EcKey::generate(&group)?)?;
        let mut name = X509NameBuilder::new()?;
        name.append_entry_by_text("CN", "id-placeholder-leaf")?;
        let mut csr = X509Req::builder()?;
        csr.set_subject_name(&name.build())?;
        csr.set_pubkey(&csr_key)?;
        csr.sign(&csr_key, MessageDigest::sha256())?;

        let item = |operation, request_payload| {
            RequestMessageBatchItemVersioned::V14(Box::new(Item14 {
                operation,
                ephemeral: None,
                unique_batch_item_id: None,
                request_payload,
                message_extension: None,
            }))
        };
        let items = vec![
            // Sets the ID Placeholder to a symmetric key.
            item(
                OpEnum14::Create,
                Op14::Create(Create {
                    object_type: ObjectType14::SymmetricKey,
                    template_attribute: TemplateAttribute {
                        attribute: Some(vec![
                            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::AES),
                            Attribute::CryptographicLength(256),
                            Attribute::CryptographicUsageMask(CryptographicUsageMask::Encrypt),
                        ]),
                    },
                }),
            ),
            item(
                OpEnum14::Certify,
                Op14::Certify(Certify14 {
                    unique_identifier: None,
                    certificate_request_type: Some(CertificateRequestType::PKCS10),
                    certificate_request: Some(csr.build().to_der()?),
                    template_attribute: Some(TemplateAttribute {
                        attribute: Some(vec![
                            Attribute::Link(Link {
                                link_type: LinkType14::PrivateKeyLink,
                                linked_object_identifier: sk_uid.to_string(),
                            }),
                            Attribute::Link(Link {
                                link_type: LinkType14::CertificateLink,
                                linked_object_identifier: issuer_certificate.to_string(),
                            }),
                        ]),
                    }),
                }),
            ),
            item(
                OpEnum14::Get,
                Op14::Get(Get14 {
                    unique_identifier: None,
                    key_format_type: None,
                    key_compression_type: None,
                    key_wrap_type: None,
                    key_wrapping_specification: None,
                }),
            ),
        ];

        let response = message(&kms, batch(1, 4, items)?, &owner).await?;
        let [
            ResponseMessageBatchItemVersioned::V14(create),
            ResponseMessageBatchItemVersioned::V14(certify),
            ResponseMessageBatchItemVersioned::V14(get),
        ] = response.batch_item.as_slice()
        else {
            return Err(KmsError::ServerError(format!(
                "unexpected response: {response}"
            )));
        };
        for item in [create, certify, get] {
            assert_eq!(
                item.result_status,
                ResultStatusEnumeration::Success,
                "{:?}",
                item.result_message
            );
        }
        let (Some(Op14::CertifyResponse(certify)), Some(Op14::GetResponse(get))) =
            (&certify.response_payload, &get.response_payload)
        else {
            return Err(KmsError::ServerError(format!(
                "unexpected payloads: {response}"
            )));
        };
        assert_eq!(get.object_type, ObjectType14::Certificate);
        assert_eq!(get.unique_identifier, certify.unique_identifier);
        Ok(())
    }

    /// Runs `operations` as one KMIP 2.1 message that goes on after a failed item, and returns the
    /// `(status, reason)` of every response item.
    async fn run_continuing(
        operations: Vec<Operation>,
    ) -> KResult<Vec<(ResultStatusEnumeration, Option<ErrorReason>)>> {
        let kms = test_kms().await?;
        let mut request = batch(2, 1, operations.into_iter().map(versioned).collect())?;
        request.request_header.batch_error_continuation_option =
            Some(BatchErrorContinuationOption::Continue);
        let response = message(&kms, request, &UserId::from(OWNER)).await?;
        response
            .batch_item
            .iter()
            .map(|item| match item {
                ResponseMessageBatchItemVersioned::V21(item) => {
                    Ok((item.result_status, item.result_reason))
                }
                ResponseMessageBatchItemVersioned::V14(_) => {
                    Err(KmsError::ServerError("unexpected KMIP 1.x item".to_owned()))
                }
            })
            .collect()
    }

    /// An unsupported RSA modulus is refused at once and costs nothing: it must not use up the
    /// CPU budget of the message and make the following (valid) items fail as "too costly".
    #[tokio::test]
    async fn refused_rsa_sizes_do_not_spend_the_cpu_budget() -> KResult<()> {
        let oversized_rsa = || {
            Operation::CreateKeyPair(Box::new(CreateKeyPair {
                common_attributes: Some(Attributes {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                    cryptographic_length: Some(16_385),
                    ..Attributes::default()
                }),
                ..CreateKeyPair::default()
            }))
        };
        let results = run_continuing(vec![oversized_rsa(), oversized_rsa()]).await?;
        let refused = (
            ResultStatusEnumeration::OperationFailed,
            Some(ErrorReason::Cryptographic_Failure),
        );
        assert_eq!(results, vec![refused, refused]);
        Ok(())
    }

    /// A multi-item batch whose responses exceed the server cap (2 MiB in tests, 64 MiB otherwise)
    /// is cut off even though the client set no Maximum Response Size.
    #[tokio::test]
    async fn multi_item_response_over_the_cap_is_cut_off() -> KResult<()> {
        let rng = || {
            Operation::RNGRetrieve(RNGRetrieve {
                data_length: 64 * 1024,
            })
        };
        // the final Create is small but must not run once the cap is reached
        let mut operations: Vec<Operation> = (0..40).map(|_| rng()).collect();
        operations.push(create_aes());
        let results = run_continuing(operations).await?;
        let last = results
            .last()
            .ok_or_else(|| KmsError::ServerError("no item".to_owned()))?;
        assert_eq!(
            *last,
            (
                ResultStatusEnumeration::OperationFailed,
                Some(ErrorReason::Response_Too_Large)
            )
        );
        assert!(
            results
                .iter()
                .filter(|(status, _)| *status == ResultStatusEnumeration::Success)
                .count()
                >= 30,
            "the first 2 MiB of responses must be delivered"
        );
        Ok(())
    }

    /// A Locate over 32 tags is refused, 32 are accepted.
    #[tokio::test]
    async fn locate_with_more_than_32_tags_is_refused() -> KResult<()> {
        let locate = |tag_count: usize| -> KResult<Operation> {
            let mut attributes = Attributes::default();
            attributes.set_tags(VENDOR_ID_COSMIAN, (0..tag_count).map(|i| format!("tag{i}")))?;
            Ok(Operation::Locate(Box::new(Locate {
                attributes,
                ..Locate::default()
            })))
        };
        let results = run_continuing(vec![locate(32)?, locate(33)?]).await?;
        assert_eq!(
            results,
            vec![
                (ResultStatusEnumeration::Success, None),
                (
                    ResultStatusEnumeration::OperationFailed,
                    Some(ErrorReason::Server_Limit_Exceeded)
                ),
            ]
        );
        Ok(())
    }

    /// A Log message over 64 KiB is refused, 64 KiB is accepted.
    #[tokio::test]
    async fn log_message_over_64_kib_is_refused() -> KResult<()> {
        let log = |len: usize| {
            Operation::Log(Log {
                log_message: Some("x".repeat(len)),
            })
        };
        let results = run_continuing(vec![log(64 * 1024), log(64 * 1024 + 1)]).await?;
        assert_eq!(
            results,
            vec![
                (ResultStatusEnumeration::Success, None),
                (
                    ResultStatusEnumeration::OperationFailed,
                    Some(ErrorReason::Server_Limit_Exceeded)
                ),
            ]
        );
        Ok(())
    }

    fn versioned(operation: Operation) -> RequestMessageBatchItemVersioned {
        RequestMessageBatchItemVersioned::V21(Box::new(RequestMessageBatchItem::new(operation)))
    }

    fn create_aes() -> Operation {
        Operation::Create(Box::new(Create {
            object_type: ObjectType::SymmetricKey,
            attributes: Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(256),
                ..Attributes::default()
            },
            protection_storage_masks: None,
        }))
    }

    /// Adds a link to the object designated by the ID Placeholder (the last one created).
    fn link_placeholder(link_type: LinkType, target: LinkedObjectIdentifier) -> Operation {
        Operation::AddAttribute(AddAttribute {
            unique_identifier: UniqueIdentifier::Enumeration(
                UniqueIdentifierEnumeration::IDPlaceholder,
            ),
            new_attribute: Attribute::Link(Link {
                link_type,
                linked_object_identifier: target,
            }),
        })
    }

    /// KMIP 2.1 Unique Identifier encodings: Enumeration and Integer Linked Object Identifiers
    /// designate earlier items of the batch, and are stored as the Unique Identifier they resolve to.
    #[tokio::test]
    async fn batch_relative_links_resolve_2_1() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from(OWNER);
        let items = vec![
            create_aes(),
            create_aes(),
            create_aes(),
            // returned: [A, B, C]; -3 counts back from this item to A
            link_placeholder(LinkType::ParentLink, LinkedObjectIdentifier::Index(-3)),
            link_placeholder(LinkType::ChildLink, LinkedObjectIdentifier::Index(1)),
            link_placeholder(
                LinkType::ReplacementObjectLink,
                LinkedObjectIdentifier::Enumeration(UniqueIdentifierEnumeration::Create),
            ),
        ]
        .into_iter()
        .map(versioned)
        .collect();

        let response = message(&kms, batch(2, 1, items)?, &owner).await?;
        let mut created = Vec::new();
        for item in &response.batch_item {
            let ResponseMessageBatchItemVersioned::V21(item) = item else {
                return Err(KmsError::ServerError(format!(
                    "unexpected item: {response}"
                )));
            };
            assert_eq!(
                item.result_status,
                ResultStatusEnumeration::Success,
                "{:?}",
                item.result_message
            );
            if let Some(Operation::CreateResponse(create)) = &item.response_payload {
                created.push(create.unique_identifier.clone());
            }
        }
        let [a, b, c] = created.as_slice() else {
            return Err(KmsError::ServerError(format!(
                "expected 3 keys: {response}"
            )));
        };
        let attributes = kms
            .get_attributes(
                GetAttributes {
                    unique_identifier: Some(c.clone()),
                    attribute_reference: None,
                },
                &owner,
            )
            .await?
            .attributes;
        for (link_type, expected) in [
            (LinkType::ParentLink, a),
            (LinkType::ChildLink, b),
            (LinkType::ReplacementObjectLink, c),
        ] {
            assert_eq!(
                attributes.get_link(link_type),
                Some(LinkedObjectIdentifier::TextString(expected.to_string())),
                "{link_type:?}"
            );
        }
        Ok(())
    }

    /// A Locate in a batch may designate an earlier item by an Enumeration or Integer Unique
    /// Identifier (KMIP 2.1 §4.58, §11.58): it finds that object only.
    #[tokio::test]
    async fn locate_by_batch_relative_unique_identifier_2_1() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from(OWNER);
        let locate = |uid: UniqueIdentifier| {
            Operation::Locate(Box::new(Locate {
                attributes: Attributes {
                    unique_identifier: Some(uid),
                    ..Attributes::default()
                },
                ..Locate::default()
            }))
        };
        let items = vec![
            create_aes(),
            create_aes(),
            locate(UniqueIdentifier::Enumeration(
                UniqueIdentifierEnumeration::IDPlaceholder,
            )),
            // returned: [A, B, B]; -3 counts back from this item to A
            locate(UniqueIdentifier::Integer(-3)),
        ]
        .into_iter()
        .map(versioned)
        .collect();

        let response = message(&kms, batch(2, 1, items)?, &owner).await?;
        let mut created = Vec::new();
        let mut located = Vec::new();
        for item in &response.batch_item {
            let ResponseMessageBatchItemVersioned::V21(item) = item else {
                return Err(KmsError::ServerError(format!(
                    "unexpected item: {response}"
                )));
            };
            assert_eq!(
                item.result_status,
                ResultStatusEnumeration::Success,
                "{:?}",
                item.result_message
            );
            match &item.response_payload {
                Some(Operation::CreateResponse(create)) => {
                    created.push(create.unique_identifier.clone());
                }
                Some(Operation::LocateResponse(found)) => {
                    located.push(found.unique_identifier.clone());
                }
                _ => {}
            }
        }
        let [a, b] = created.as_slice() else {
            return Err(KmsError::ServerError(format!(
                "expected 2 keys: {response}"
            )));
        };
        assert_eq!(located, vec![Some(vec![b.clone()]), Some(vec![a.clone()])]);
        Ok(())
    }

    /// KMIP 2.1 §4.58 Table 145: an Integer or Enumeration Unique Identifier of an operation
    /// designates an object returned earlier in the batch, as a Linked Object Identifier does.
    #[tokio::test]
    async fn batch_relative_unique_identifiers_resolve_2_1() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from(OWNER);
        let items = vec![
            create_aes(),
            create_aes(),
            // returned: [A, B], then [A, B, B]: a Get's identifier counts too
            get_by(UniqueIdentifier::Integer(1)),
            get_by(UniqueIdentifier::Integer(-3)),
            get_by(UniqueIdentifier::Enumeration(
                UniqueIdentifierEnumeration::Create,
            )),
        ];

        let uids = successful_uids(&kms, &owner, items).await?;
        let [a, b, get_1, get_minus_3, get_create] = uids.as_slice() else {
            return Err(KmsError::ServerError(format!("expected 5 items: {uids:?}")));
        };
        assert_eq!(get_1, b);
        assert_eq!(get_minus_3, a);
        assert_eq!(get_create, b);
        Ok(())
    }

    fn get_by(unique_identifier: UniqueIdentifier) -> Operation {
        Operation::Get(Get {
            unique_identifier: Some(unique_identifier),
            ..Get::default()
        })
    }

    /// Runs a KMIP 2.1 batch whose items must all succeed and returns the Unique Identifier
    /// of each Create or Get response, in response order.
    async fn successful_uids(
        kms: &KMS,
        owner: &UserId,
        items: Vec<Operation>,
    ) -> KResult<Vec<UniqueIdentifier>> {
        let items = items.into_iter().map(versioned).collect();
        let response = message(kms, batch(2, 1, items)?, owner).await?;
        let mut uids = Vec::with_capacity(response.batch_item.len());
        for item in &response.batch_item {
            let ResponseMessageBatchItemVersioned::V21(item) = item else {
                return Err(KmsError::ServerError(format!(
                    "unexpected item: {response}"
                )));
            };
            assert_eq!(
                item.result_status,
                ResultStatusEnumeration::Success,
                "{:?}",
                item.result_message
            );
            match &item.response_payload {
                Some(Operation::CreateResponse(r)) => uids.push(r.unique_identifier.clone()),
                Some(Operation::GetResponse(r)) => uids.push(r.unique_identifier.clone()),
                other => {
                    return Err(KmsError::ServerError(format!(
                        "unexpected payload: {other:?}"
                    )));
                }
            }
        }
        Ok(uids)
    }

    /// KMIP 2.1 §4.58 Table 145: an Integer Unique Identifier is the "zero based nth Unique
    /// Identifier in the response", so the identifier a Get returns counts like a created one.
    #[tokio::test]
    async fn integer_unique_identifiers_count_every_returned_identifier() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from(OWNER);
        let [a] = successful_uids(&kms, &owner, vec![create_aes()])
            .await?
            .try_into()
            .map_err(|uids| KmsError::ServerError(format!("expected 1 key: {uids:?}")))?;

        // Get(A), Create(B), Get(0) → A
        let uids = successful_uids(
            &kms,
            &owner,
            vec![
                get_by(a.clone()),
                create_aes(),
                get_by(UniqueIdentifier::Integer(0)),
            ],
        )
        .await?;
        let [got_a, b, get_0] = uids.as_slice() else {
            return Err(KmsError::ServerError(format!("expected 3 items: {uids:?}")));
        };
        assert_eq!(got_a, &a);
        assert_eq!(
            get_0, &a,
            "Integer 0 designates the Get's identifier, not {b}"
        );

        // Get(A), Get(-1) → A
        let uids = successful_uids(
            &kms,
            &owner,
            vec![get_by(a.clone()), get_by(UniqueIdentifier::Integer(-1))],
        )
        .await?;
        assert_eq!(uids, [a.clone(), a.clone()]);

        // Get(A), Create(B), Get(1) → B
        let uids = successful_uids(
            &kms,
            &owner,
            vec![
                get_by(a.clone()),
                create_aes(),
                get_by(UniqueIdentifier::Integer(1)),
            ],
        )
        .await?;
        let [got_a, b, get_1] = uids.as_slice() else {
            return Err(KmsError::ServerError(format!("expected 3 items: {uids:?}")));
        };
        assert_eq!(got_a, &a);
        assert_eq!(get_1, b);
        Ok(())
    }

    /// An Integer or Enumeration Unique Identifier that designates nothing in the batch is
    /// refused by its operation, never resolved to another object.
    #[tokio::test]
    async fn unresolvable_batch_relative_unique_identifiers_fail_their_item() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from(OWNER);
        let get = |unique_identifier| {
            Operation::Get(Get {
                unique_identifier: Some(unique_identifier),
                ..Get::default()
            })
        };
        let items = vec![
            create_aes(),
            get(UniqueIdentifier::Integer(1)),
            get(UniqueIdentifier::Integer(-2)),
            get(UniqueIdentifier::Integer(i32::MIN)),
            get(UniqueIdentifier::Integer(i32::MAX)),
            get(UniqueIdentifier::Enumeration(
                UniqueIdentifierEnumeration::Certify,
            )),
        ]
        .into_iter()
        .map(versioned)
        .collect();
        let mut request = batch(2, 1, items)?;
        request.request_header.batch_error_continuation_option =
            Some(BatchErrorContinuationOption::Continue);

        let response = message(&kms, request, &owner).await?;
        let [first, rest @ ..] = response.batch_item.as_slice() else {
            return Err(KmsError::ServerError(format!(
                "unexpected response: {response}"
            )));
        };
        assert!(matches!(
            first,
            ResponseMessageBatchItemVersioned::V21(item)
                if item.result_status == ResultStatusEnumeration::Success
        ));
        assert_eq!(rest.len(), 5);
        for item in rest {
            let ResponseMessageBatchItemVersioned::V21(item) = item else {
                return Err(KmsError::ServerError(format!(
                    "unexpected item: {response}"
                )));
            };
            assert_eq!(
                item.result_status,
                ResultStatusEnumeration::OperationFailed,
                "{:?}",
                item.response_payload
            );
        }
        Ok(())
    }

    /// A batch-relative identifier that designates nothing fails its item with Invalid Field.
    #[tokio::test]
    async fn unresolvable_batch_relative_link_fails_with_invalid_field() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from(OWNER);
        let items = vec![
            create_aes(),
            link_placeholder(
                LinkType::ParentLink,
                LinkedObjectIdentifier::Enumeration(UniqueIdentifierEnumeration::Certify),
            ),
            link_placeholder(LinkType::ParentLink, LinkedObjectIdentifier::Index(5)),
        ]
        .into_iter()
        .map(versioned)
        .collect();
        let mut request = batch(2, 1, items)?;
        request.request_header.batch_error_continuation_option =
            Some(BatchErrorContinuationOption::Continue);

        let response = message(&kms, request, &owner).await?;
        let [
            _,
            ResponseMessageBatchItemVersioned::V21(by_enumeration),
            ResponseMessageBatchItemVersioned::V21(by_index),
        ] = response.batch_item.as_slice()
        else {
            return Err(KmsError::ServerError(format!(
                "unexpected response: {response}"
            )));
        };
        for item in [by_enumeration, by_index] {
            assert_eq!(item.result_status, ResultStatusEnumeration::OperationFailed);
            assert_eq!(item.result_reason, Some(ErrorReason::Invalid_Field));
        }
        Ok(())
    }

    fn assert_no_rotate_attributes(attributes: &Attributes, context: &str) {
        assert!(
            attributes.rotate_automatic.is_none(),
            "{context}: RotateAutomatic leaked: {:?}",
            attributes.rotate_automatic
        );
        assert!(
            attributes.rotate_date.is_none(),
            "{context}: RotateDate leaked: {:?}",
            attributes.rotate_date
        );
        assert!(
            attributes.rotate_generation.is_none(),
            "{context}: RotateGeneration leaked: {:?}",
            attributes.rotate_generation
        );
        assert!(
            attributes.rotate_interval.is_none(),
            "{context}: RotateInterval leaked: {:?}",
            attributes.rotate_interval
        );
        assert!(
            attributes.rotate_latest.is_none(),
            "{context}: RotateLatest leaked: {:?}",
            attributes.rotate_latest
        );
        assert!(
            attributes.rotate_name.is_none(),
            "{context}: RotateName leaked: {:?}",
            attributes.rotate_name
        );
        assert!(
            attributes.rotate_offset.is_none(),
            "{context}: RotateOffset leaked: {:?}",
            attributes.rotate_offset
        );
    }

    fn assert_has_rotate_attributes(attributes: &Attributes, context: &str) {
        assert_eq!(attributes.rotate_automatic, Some(true), "{context}");
        assert_eq!(attributes.rotate_generation, Some(1), "{context}");
        assert_eq!(attributes.rotate_interval, Some(3600), "{context}");
        assert_eq!(attributes.rotate_latest, Some(true), "{context}");
        assert!(attributes.rotate_name.is_some(), "{context}");
        assert_eq!(attributes.rotate_offset, Some(60), "{context}");
        assert!(attributes.rotate_date.is_some(), "{context}");
    }

    async fn create_keyset_aes_key(kms: &KMS, owner: &UserId, keyset_uid: &str) -> KResult<String> {
        let mut create = Create {
            object_type: ObjectType::SymmetricKey,
            attributes: Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(256),
                cryptographic_usage_mask: Some(
                    CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
                ),
                nist_key_type: Some(NistKeyType::SymmetricDataEncryptionKey),
                protection_period: Some(86_400),
                unique_identifier: Some(UniqueIdentifier::TextString(keyset_uid.to_owned())),
                rotate_name: Some(RotateName::text(keyset_uid)),
                ..Attributes::default()
            },
            protection_storage_masks: None,
        };
        create.attributes.activation_date = Some(time_normalize()?);
        kms.create(create, owner).await?;
        let rekeyed = kms
            .rekey(
                ReKey {
                    unique_identifier: Some(UniqueIdentifier::TextString(keyset_uid.to_owned())),
                    ..Default::default()
                },
                owner,
            )
            .await?;
        let rekeyed_uid = rekeyed.unique_identifier.to_string();
        for attr in [
            Attribute::RotateInterval(3600),
            Attribute::RotateOffset(60),
            Attribute::RotateAutomatic(true),
        ] {
            kms.set_attribute(
                SetAttribute {
                    unique_identifier: Some(UniqueIdentifier::TextString(rekeyed_uid.clone())),
                    new_attribute: attr,
                },
                owner,
            )
            .await?;
        }
        Ok(rekeyed_uid)
    }

    #[tokio::test]
    async fn kmip_2_0_strips_rotate_attributes_while_2_1_keeps_them() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("kmip20-rotate-filter@example.com");
        let keyset_uid = format!("keyset-20-{}", uuid::Uuid::new_v4().simple());
        let uid = create_keyset_aes_key(&kms, &owner, &keyset_uid).await?;
        let id = UniqueIdentifier::TextString(uid.clone());

        let reqs = || {
            vec![
                versioned(Operation::GetAttributes(GetAttributes {
                    unique_identifier: Some(id.clone()),
                    attribute_reference: None,
                })),
                versioned(Operation::GetAttributes(GetAttributes {
                    unique_identifier: Some(id.clone()),
                    attribute_reference: Some(vec![
                        AttributeReference::Standard(Tag::RotateName),
                        AttributeReference::Standard(Tag::RotateGeneration),
                        AttributeReference::Standard(Tag::NISTKeyType),
                    ]),
                })),
                versioned(Operation::GetAttributeList(GetAttributeList {
                    unique_identifier: Some(id.clone()),
                })),
                versioned(Operation::Get(Get {
                    unique_identifier: Some(id.clone()),
                    ..Default::default()
                })),
                versioned(Operation::Export(Export {
                    unique_identifier: Some(id.clone()),
                    ..Default::default()
                })),
            ]
        };

        let resp_2_0 = message(&kms, batch(2, 0, reqs())?, &owner).await?;
        assert_eq!(
            resp_2_0
                .response_header
                .protocol_version
                .protocol_version_minor,
            0
        );
        let [
            ResponseMessageBatchItemVersioned::V21(ga_default_20),
            ResponseMessageBatchItemVersioned::V21(ga_explicit_20),
            ResponseMessageBatchItemVersioned::V21(gal_20),
            ResponseMessageBatchItemVersioned::V21(get_20),
            ResponseMessageBatchItemVersioned::V21(export_20),
        ] = resp_2_0.batch_item.as_slice()
        else {
            return Err(KmsError::ServerError("unexpected 2.0 response".to_owned()));
        };
        let Some(Operation::GetAttributesResponse(ga_default_20)) = &ga_default_20.response_payload
        else {
            return Err(KmsError::ServerError(
                "missing GetAttributesResponse".to_owned(),
            ));
        };
        assert_no_rotate_attributes(&ga_default_20.attributes, "2.0 default GetAttributes");
        assert_eq!(
            ga_default_20.attributes.nist_key_type,
            Some(NistKeyType::SymmetricDataEncryptionKey)
        );
        assert_eq!(ga_default_20.attributes.protection_period, Some(86_400));
        assert!(ga_default_20.attributes.short_unique_identifier.is_some());

        let Some(Operation::GetAttributesResponse(ga_explicit_20)) =
            &ga_explicit_20.response_payload
        else {
            return Err(KmsError::ServerError(
                "missing explicit GetAttributesResponse".to_owned(),
            ));
        };
        assert_no_rotate_attributes(&ga_explicit_20.attributes, "2.0 explicit GetAttributes");
        assert_eq!(
            ga_explicit_20.attributes.nist_key_type,
            Some(NistKeyType::SymmetricDataEncryptionKey)
        );

        let Some(Operation::GetAttributeListResponse(gal_20)) = &gal_20.response_payload else {
            return Err(KmsError::ServerError(
                "missing GetAttributeListResponse".to_owned(),
            ));
        };
        let refs_20 = gal_20
            .attribute_references
            .as_deref()
            .ok_or_else(|| KmsError::ServerError("missing refs".to_owned()))?;
        for rotate_tag in [
            Tag::RotateAutomatic,
            Tag::RotateDate,
            Tag::RotateGeneration,
            Tag::RotateInterval,
            Tag::RotateLatest,
            Tag::RotateName,
            Tag::RotateOffset,
        ] {
            assert!(
                !refs_20.contains(&AttributeReference::Standard(rotate_tag)),
                "2.0 GetAttributeList leaked {rotate_tag:?}"
            );
        }
        assert!(refs_20.contains(&AttributeReference::Standard(Tag::NISTKeyType)));
        assert!(refs_20.contains(&AttributeReference::Standard(Tag::ShortUniqueIdentifier)));

        let Some(Operation::GetResponse(get_20)) = &get_20.response_payload else {
            return Err(KmsError::ServerError("missing GetResponse".to_owned()));
        };
        if let Some(KeyValue::Structure {
            attributes: Some(kv_attrs),
            ..
        }) = &get_20.object.key_block()?.key_value
        {
            assert_no_rotate_attributes(kv_attrs, "2.0 Get KeyValue");
        }

        let Some(Operation::ExportResponse(export_20)) = &export_20.response_payload else {
            return Err(KmsError::ServerError("missing ExportResponse".to_owned()));
        };
        assert_no_rotate_attributes(&export_20.attributes, "2.0 Export top-level");
        assert_eq!(
            export_20.attributes.nist_key_type,
            Some(NistKeyType::SymmetricDataEncryptionKey)
        );
        if let Some(KeyValue::Structure {
            attributes: Some(kv_attrs),
            ..
        }) = &export_20.object.key_block()?.key_value
        {
            assert_no_rotate_attributes(kv_attrs, "2.0 Export KeyValue");
        }

        // Control: KMIP 2.1 keeps all Rotate* attributes across all four operations.
        let resp_2_1 = message(&kms, batch(2, 1, reqs())?, &owner).await?;
        let [
            ResponseMessageBatchItemVersioned::V21(ga_default_21),
            ResponseMessageBatchItemVersioned::V21(ga_explicit_21),
            ResponseMessageBatchItemVersioned::V21(gal_21),
            ResponseMessageBatchItemVersioned::V21(get_21),
            ResponseMessageBatchItemVersioned::V21(export_21),
        ] = resp_2_1.batch_item.as_slice()
        else {
            return Err(KmsError::ServerError("unexpected 2.1 response".to_owned()));
        };
        let Some(Operation::GetAttributesResponse(ga_default_21)) = &ga_default_21.response_payload
        else {
            return Err(KmsError::ServerError(
                "missing 2.1 GetAttributesResponse".to_owned(),
            ));
        };
        assert_has_rotate_attributes(&ga_default_21.attributes, "2.1 default GetAttributes");
        let Some(Operation::GetAttributesResponse(ga_explicit_21)) =
            &ga_explicit_21.response_payload
        else {
            return Err(KmsError::ServerError(
                "missing 2.1 explicit GetAttributesResponse".to_owned(),
            ));
        };
        assert_eq!(
            ga_explicit_21.attributes.rotate_name,
            Some(RotateName::text(&keyset_uid))
        );
        let Some(Operation::GetAttributeListResponse(gal_21)) = &gal_21.response_payload else {
            return Err(KmsError::ServerError(
                "missing 2.1 GetAttributeListResponse".to_owned(),
            ));
        };
        let refs_21 = gal_21
            .attribute_references
            .as_deref()
            .ok_or_else(|| KmsError::ServerError("missing 2.1 refs".to_owned()))?;
        assert!(refs_21.contains(&AttributeReference::Standard(Tag::RotateName)));
        let Some(Operation::GetResponse(get_21)) = &get_21.response_payload else {
            return Err(KmsError::ServerError("missing 2.1 GetResponse".to_owned()));
        };
        let Some(KeyValue::Structure {
            attributes: Some(kv_attrs),
            ..
        }) = &get_21.object.key_block()?.key_value
        else {
            return Err(KmsError::ServerError(
                "missing 2.1 Get KeyValue attrs".to_owned(),
            ));
        };
        assert!(kv_attrs.rotate_name.is_some());
        let Some(Operation::ExportResponse(export_21)) = &export_21.response_payload else {
            return Err(KmsError::ServerError(
                "missing 2.1 ExportResponse".to_owned(),
            ));
        };
        assert_has_rotate_attributes(&export_21.attributes, "2.1 Export top-level");

        // Regression: the first unwrapped KMIP 2.0 Get on a fresh key persists `Fresh = false`
        // without erasing stored Rotate* metadata in the database.
        let fresh_uid = format!("fresh-20-{}", uuid::Uuid::new_v4().simple());
        kms.create(
            Create {
                object_type: ObjectType::SymmetricKey,
                attributes: Attributes {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    cryptographic_length: Some(256),
                    cryptographic_usage_mask: Some(
                        CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
                    ),
                    activation_date: Some(time_normalize()?),
                    fresh: Some(true),
                    unique_identifier: Some(UniqueIdentifier::TextString(fresh_uid.clone())),
                    rotate_name: Some(RotateName::text(&fresh_uid)),
                    ..Attributes::default()
                },
                protection_storage_masks: None,
            },
            &owner,
        )
        .await?;
        let fresh_id = UniqueIdentifier::TextString(fresh_uid.clone());
        let fresh_get_20 = message(
            &kms,
            batch(
                2,
                0,
                vec![versioned(Operation::Get(Get {
                    unique_identifier: Some(fresh_id.clone()),
                    ..Default::default()
                }))],
            )?,
            &owner,
        )
        .await?;
        let ResponseMessageBatchItemVersioned::V21(fresh_item) = &fresh_get_20.batch_item[0] else {
            return Err(KmsError::ServerError("unexpected 2.0 fresh Get".to_owned()));
        };
        assert_eq!(fresh_item.result_status, ResultStatusEnumeration::Success);
        let stored_after_20 = kms
            .get_attributes(GetAttributes::from(fresh_uid.as_str()), &owner)
            .await?
            .attributes;
        assert_eq!(stored_after_20.fresh, Some(false));
        assert_eq!(
            stored_after_20.rotate_name,
            Some(RotateName::text(&fresh_uid))
        );
        assert_eq!(stored_after_20.rotate_generation, Some(0));
        assert_eq!(stored_after_20.rotate_latest, Some(true));

        Ok(())
    }

    #[tokio::test]
    async fn mandatory_async_is_refused_without_executing_or_burning_tickets() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("async-mandatory@example.com");

        // Issue a 1-use Login ticket so we can verify Mandatory async does not consume it.
        let login = super::super::login::login(
            &kms,
            &Login {
                lease_time: Some(
                    cosmian_kms_server_database::reexport::cosmian_kmip::ttlv::Interval(3600),
                ),
                request_count: Some(1),
                ..Default::default()
            },
            &owner,
        )?;
        let ticket = Ticket {
            ticket_type: TicketType::Login,
            ticket_value: login.ticket.ticket_value,
        };

        for minor in [0, 1] {
            let uid = format!("should-not-exist-2-{minor}");
            let mut create = create_aes();
            if let Operation::Create(ref mut req) = create {
                req.attributes.unique_identifier = Some(UniqueIdentifier::TextString(uid.clone()));
            }
            let mut item1 = RequestMessageBatchItem::new(create);
            item1.unique_batch_item_id = Some(vec![1]);
            let mut item2 = RequestMessageBatchItem::new(Operation::Query(Query::default()));
            item2.unique_batch_item_id = Some(vec![2]);

            let mut req = batch(
                2,
                minor,
                vec![
                    RequestMessageBatchItemVersioned::V21(Box::new(item1)),
                    RequestMessageBatchItemVersioned::V21(Box::new(item2)),
                ],
            )?;
            req.request_header.asynchronous_indicator = Some(AsynchronousIndicator::Mandatory);
            req.request_header.client_correlation_value = Some("corr-async".to_owned());
            req.request_header.batch_error_continuation_option =
                Some(BatchErrorContinuationOption::Stop);
            req.request_header.authentication = Some(Authentication {
                credential: vec![Credential {
                    credential_type: CredentialType::Ticket,
                    credential_value: CredentialValue::Ticket {
                        ticket: ticket.clone(),
                    },
                }],
            });

            let response = message(&kms, req, &owner).await?;
            assert_eq!(
                response.response_header.protocol_version,
                ProtocolVersion {
                    protocol_version_major: 2,
                    protocol_version_minor: minor,
                }
            );
            assert_eq!(response.response_header.batch_count, 2);
            assert_eq!(
                response.response_header.client_correlation_value.as_deref(),
                Some("corr-async")
            );
            assert_eq!(response.batch_item.len(), 2);
            for (idx, expected_op) in [
                (0, OperationEnumeration::Create),
                (1, OperationEnumeration::Query),
            ] {
                let ResponseMessageBatchItemVersioned::V21(item) = &response.batch_item[idx] else {
                    return Err(KmsError::ServerError("expected V21 batch item".to_owned()));
                };
                assert_eq!(item.operation, Some(expected_op));
                assert_eq!(
                    item.unique_batch_item_id.as_deref(),
                    Some([u8::try_from(idx + 1)?].as_slice())
                );
                assert_eq!(item.result_status, ResultStatusEnumeration::OperationFailed);
                assert_eq!(item.result_reason, Some(ErrorReason::Feature_Not_Supported));
                assert!(item.asynchronous_correlation_value.is_none());
                assert!(item.response_payload.is_none());
            }
            assert!(kms.database.retrieve_object(&uid).await?.is_none());
        }

        // Ticket still has its single allowed request: Optional runs synchronously and uses it.
        let mut ok_req = batch(2, 1, vec![versioned(create_aes())])?;
        ok_req.request_header.asynchronous_indicator = Some(AsynchronousIndicator::Optional);
        ok_req.request_header.authentication = Some(Authentication {
            credential: vec![Credential {
                credential_type: CredentialType::Ticket,
                credential_value: CredentialValue::Ticket {
                    ticket: ticket.clone(),
                },
            }],
        });
        let ok_resp = message(&kms, ok_req, &owner).await?;
        let ResponseMessageBatchItemVersioned::V21(first) = &ok_resp.batch_item[0] else {
            return Err(KmsError::ServerError("expected V21 batch item".to_owned()));
        };
        assert_eq!(first.result_status, ResultStatusEnumeration::Success);
        assert!(first.asynchronous_correlation_value.is_none());

        // Prohibited also runs synchronously (next request without exhausted ticket).
        let mut prohibited_req = batch(2, 1, vec![versioned(create_aes())])?;
        prohibited_req.request_header.asynchronous_indicator =
            Some(AsynchronousIndicator::Prohibited);
        let prohibited_resp = message(&kms, prohibited_req, &owner).await?;
        let ResponseMessageBatchItemVersioned::V21(first) = &prohibited_resp.batch_item[0] else {
            return Err(KmsError::ServerError("expected V21 batch item".to_owned()));
        };
        assert_eq!(first.result_status, ResultStatusEnumeration::Success);

        Ok(())
    }

    #[tokio::test]
    async fn kmip_2_0_wrapped_get_and_export_strip_rotate_attributes() -> KResult<()> {
        use cosmian_kms_server_database::reexport::{
            cosmian_kmip::{
                kmip_0::kmip_types::BlockCipherMode,
                kmip_2_1::{
                    kmip_data_structures::KeyWrappingSpecification,
                    kmip_types::{
                        CryptographicParameters, EncodingOption, EncryptionKeyInformation,
                        WrappingMethod,
                    },
                },
            },
            cosmian_kms_crypto::crypto::wrap::unwrap_key_block,
        };

        let kms = test_kms().await?;
        let owner = UserId::from("kmip20-wrapped-rotate@example.com");
        let keyset_uid = format!("wrapped-keyset-20-{}", uuid::Uuid::new_v4().simple());
        let target_uid = create_keyset_aes_key(&kms, &owner, &keyset_uid).await?;

        let wrap_uid = format!("wrap-kek-{}", uuid::Uuid::new_v4().simple());
        let kek_create = Create {
            object_type: ObjectType::SymmetricKey,
            attributes: Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(256),
                cryptographic_usage_mask: Some(
                    CryptographicUsageMask::WrapKey | CryptographicUsageMask::UnwrapKey,
                ),
                activation_date: Some(time_normalize()?),
                unique_identifier: Some(UniqueIdentifier::TextString(wrap_uid.clone())),
                ..Attributes::default()
            },
            protection_storage_masks: None,
        };
        kms.create(kek_create, &owner).await?;
        let kek_object = kms.get(Get::from(wrap_uid.as_str()), &owner).await?.object;

        let kws = KeyWrappingSpecification {
            wrapping_method: WrappingMethod::Encrypt,
            encryption_key_information: Some(EncryptionKeyInformation {
                unique_identifier: UniqueIdentifier::TextString(wrap_uid),
                cryptographic_parameters: Some(CryptographicParameters {
                    block_cipher_mode: Some(BlockCipherMode::AESKeyWrapPadding),
                    ..Default::default()
                }),
            }),
            mac_or_signature_key_information: None,
            attribute_name: None,
            encoding_option: Some(EncodingOption::TTLVEncoding),
        };

        let make_reqs = || {
            vec![
                versioned(Operation::Get(Get {
                    unique_identifier: Some(UniqueIdentifier::TextString(target_uid.clone())),
                    key_wrapping_specification: Some(kws.clone()),
                    ..Default::default()
                })),
                versioned(Operation::Export(Export {
                    unique_identifier: Some(UniqueIdentifier::TextString(target_uid.clone())),
                    key_wrapping_specification: Some(kws.clone()),
                    ..Default::default()
                })),
            ]
        };

        let resp_2_0 = message(&kms, batch(2, 0, make_reqs())?, &owner).await?;
        let [
            ResponseMessageBatchItemVersioned::V21(get_20),
            ResponseMessageBatchItemVersioned::V21(export_20),
        ] = resp_2_0.batch_item.as_slice()
        else {
            return Err(KmsError::ServerError(
                "unexpected 2.0 wrapped response".to_owned(),
            ));
        };
        let Some(Operation::GetResponse(get_20)) = &get_20.response_payload else {
            return Err(KmsError::ServerError("missing GetResponse".to_owned()));
        };
        let mut get_20_obj = get_20.object.clone();
        unwrap_key_block(get_20_obj.key_block_mut()?, &kek_object)?;
        if let Some(KeyValue::Structure {
            attributes: Some(attrs),
            ..
        }) = &get_20_obj.key_block()?.key_value
        {
            assert_no_rotate_attributes(attrs, "2.0 wrapped Get inner KeyValue");
        } else {
            return Err(KmsError::ServerError(
                "missing unwrapped KeyValue attributes".to_owned(),
            ));
        }

        let Some(Operation::ExportResponse(export_20)) = &export_20.response_payload else {
            return Err(KmsError::ServerError("missing ExportResponse".to_owned()));
        };
        assert_no_rotate_attributes(&export_20.attributes, "2.0 wrapped Export top-level");
        let mut export_20_obj = export_20.object.clone();
        unwrap_key_block(export_20_obj.key_block_mut()?, &kek_object)?;
        if let Some(KeyValue::Structure {
            attributes: Some(attrs),
            ..
        }) = &export_20_obj.key_block()?.key_value
        {
            assert_no_rotate_attributes(attrs, "2.0 wrapped Export inner KeyValue");
        } else {
            return Err(KmsError::ServerError(
                "missing unwrapped Export KeyValue attributes".to_owned(),
            ));
        }

        // Control: KMIP 2.1 wrapped Get still preserves Rotate* attributes inside KeyValue.
        let resp_2_1 = message(&kms, batch(2, 1, make_reqs())?, &owner).await?;
        let ResponseMessageBatchItemVersioned::V21(get_21) = &resp_2_1.batch_item[0] else {
            return Err(KmsError::ServerError(
                "unexpected 2.1 wrapped response".to_owned(),
            ));
        };
        let Some(Operation::GetResponse(get_21)) = &get_21.response_payload else {
            return Err(KmsError::ServerError("missing 2.1 GetResponse".to_owned()));
        };
        let mut get_21_obj = get_21.object.clone();
        unwrap_key_block(get_21_obj.key_block_mut()?, &kek_object)?;
        let Some(KeyValue::Structure {
            attributes: Some(attrs_21),
            ..
        }) = &get_21_obj.key_block()?.key_value
        else {
            return Err(KmsError::ServerError(
                "missing 2.1 unwrapped KeyValue attributes".to_owned(),
            ));
        };
        assert_has_rotate_attributes(attrs_21, "2.1 wrapped Get inner KeyValue");

        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "tests: a panic is the failure signal"
)]
mod data_reference_tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::{
            kmip_messages::{
                RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
                ResponseMessageBatchItemVersioned,
            },
            kmip_types::{
                BatchErrorContinuationOption, ErrorReason, HashingAlgorithm, ProtocolVersion,
                ResultStatusEnumeration,
            },
        },
        kmip_2_1::{
            kmip_attributes::Attributes,
            kmip_messages::RequestMessageBatchItem,
            kmip_objects::ObjectType,
            kmip_operations::{Create, Decrypt, Encrypt, Hash, Operation, Query, RNGRetrieve},
            kmip_types::{
                CryptographicAlgorithm, CryptographicParameters, DataEnumeration, UniqueIdentifier,
            },
        },
        time_normalize,
        ttlv::{KmipEnumerationVariant, TTLV, TTLValue, UNKNOWN_ENUMERATION, to_ttlv},
    };
    use openssl::sha::sha256;

    use super::{
        BatchItemInput, DataReference, decode_request_message, fields_mut, process_message,
    };
    use crate::{
        core::KMS, error::KmsError, middlewares::UserId, result::KResult,
        tests::test_utils::test_kms,
    };

    const OWNER: &str = "data_reference_owner";

    type ItemResult = (
        ResultStatusEnumeration,
        Option<ErrorReason>,
        Option<Operation>,
    );

    fn item(operation: Operation, ephemeral: bool) -> RequestMessageBatchItemVersioned {
        let mut item = RequestMessageBatchItem::new(operation);
        item.ephemeral = ephemeral.then_some(true);
        RequestMessageBatchItemVersioned::V21(Box::new(item))
    }

    fn hash(data: &[u8]) -> Operation {
        Operation::Hash(Hash {
            cryptographic_parameters: CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            },
            data: Some(data.to_vec()),
            ..Hash::default()
        })
    }

    fn enumeration(value: u32) -> TTLValue {
        TTLValue::Enumeration(KmipEnumerationVariant {
            value,
            name: "".into(),
        })
    }

    /// Encodes a batch (Continue on error) and gives the `Data` of each listed item as the
    /// paired TTLV value, as a client sending a Data reference does.
    fn encode(
        version: (i32, i32),
        items: Vec<RequestMessageBatchItemVersioned>,
        references: Vec<(usize, TTLValue)>,
    ) -> KResult<TTLV> {
        let request = RequestMessage {
            request_header: RequestMessageHeader {
                protocol_version: ProtocolVersion {
                    protocol_version_major: version.0,
                    protocol_version_minor: version.1,
                },
                batch_count: i32::try_from(items.len())?,
                batch_error_continuation_option: Some(BatchErrorContinuationOption::Continue),
                ..Default::default()
            },
            batch_item: items,
        };
        let mut ttlv = to_ttlv(&request)?;
        for (index, value) in references {
            // the Request Header is the first field of the message
            let payload = fields_mut(&mut ttlv)
                .get_mut(index + 1)
                .and_then(|item| {
                    fields_mut(item)
                        .iter_mut()
                        .find(|field| field.tag == "RequestPayload")
                })
                .ok_or_else(|| KmsError::ServerError(format!("no payload in item {index}")))?;
            let TTLValue::Structure(fields) = &mut payload.value else {
                return Err(KmsError::ServerError(
                    "payload is not a Structure".to_owned(),
                ));
            };
            match fields.iter_mut().find(|field| field.tag == "Data") {
                Some(data) => data.value = value,
                None => fields.push(TTLV {
                    tag: "Data".into(),
                    value,
                }),
            }
        }
        Ok(ttlv)
    }

    async fn run(kms: &KMS, ttlv: &TTLV) -> KResult<Vec<ItemResult>> {
        let request = decode_request_message(ttlv)?;
        let response = Box::pin(process_message(kms, request, &UserId::from(OWNER))).await?;
        response
            .batch_item
            .into_iter()
            .map(|item| match item {
                ResponseMessageBatchItemVersioned::V21(item) => Ok((
                    item.result_status,
                    item.result_reason,
                    item.response_payload,
                )),
                ResponseMessageBatchItemVersioned::V14(_) => {
                    Err(KmsError::ServerError("unexpected KMIP 1.x item".to_owned()))
                }
            })
            .collect()
    }

    fn digests(results: &[ItemResult]) -> Vec<Option<Vec<u8>>> {
        results
            .iter()
            .map(|(_, _, payload)| match payload {
                Some(Operation::HashResponse(response)) => response.data.clone(),
                _ => None,
            })
            .collect()
    }

    fn reasons(results: &[ItemResult]) -> Vec<Option<ErrorReason>> {
        results.iter().map(|(_, reason, _)| *reason).collect()
    }

    /// Regression #1852: an Enumeration designates the most recent output of its operation,
    /// Ephemeral outputs included; it used to be read as the single byte 0x03.
    #[tokio::test]
    async fn data_reference_enumeration_designates_the_most_recent_output() -> KResult<()> {
        let kms = test_kms().await?;
        let ttlv = encode(
            (2, 1),
            vec![
                item(hash(b"x"), true),
                item(hash(b""), false),
                item(hash(b"y"), false),
                item(hash(b""), false),
            ],
            vec![(1, enumeration(3)), (3, enumeration(3))],
        )?;
        let results = run(&kms, &ttlv).await?;
        assert_eq!(
            digests(&results),
            vec![
                None,
                Some(sha256(&sha256(b"x")).to_vec()),
                Some(sha256(b"y").to_vec()),
                Some(sha256(&sha256(b"y")).to_vec()),
            ]
        );
        Ok(())
    }

    /// An Integer designates the nth Data output of the batch; negative counts back.
    #[tokio::test]
    async fn data_reference_integer_designates_the_nth_output() -> KResult<()> {
        let kms = test_kms().await?;
        let ttlv = encode(
            (2, 1),
            vec![
                item(hash(b"x"), true),
                item(hash(b"y"), false),
                item(hash(b""), false),
                item(hash(b""), false),
            ],
            vec![(2, TTLValue::Integer(0)), (3, TTLValue::Integer(-1))],
        )?;
        let results = run(&kms, &ttlv).await?;
        let first = sha256(&sha256(b"x"));
        assert_eq!(
            digests(&results),
            vec![
                None,
                Some(sha256(b"y").to_vec()),
                Some(first.to_vec()),
                Some(sha256(&first).to_vec()),
            ]
        );
        Ok(())
    }

    /// The `KMIPKit` row: an Ephemeral Decrypt feeds an Encrypt under another key.
    #[tokio::test]
    async fn data_reference_encrypts_the_ephemeral_decrypt_output() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from(OWNER);
        let aes = || -> KResult<Create> {
            Ok(Create {
                object_type: ObjectType::SymmetricKey,
                attributes: Attributes {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    cryptographic_length: Some(256),
                    activation_date: Some(time_normalize()?),
                    ..Attributes::default()
                },
                protection_storage_masks: None,
            })
        };
        let key_a = kms.create(aes()?, &owner).await?.unique_identifier;
        let key_b = kms.create(aes()?, &owner).await?.unique_identifier;
        let plaintext = b"22 bytes of plaintext!";
        let encrypted = kms
            .encrypt(
                Encrypt {
                    unique_identifier: Some(key_a.clone()),
                    data: Some(plaintext.as_slice().into()),
                    ..Encrypt::default()
                },
                &owner,
            )
            .await?;
        let decrypt = |key: UniqueIdentifier, encrypted: &_| {
            let Operation::EncryptResponse(encrypted) = encrypted else {
                return Err(KmsError::ServerError("not an Encrypt response".to_owned()));
            };
            Ok(Decrypt {
                unique_identifier: Some(key),
                data: encrypted.data.as_ref().map(|data| data.to_vec()),
                i_v_counter_nonce: encrypted.i_v_counter_nonce.clone(),
                authenticated_encryption_tag: encrypted.authenticated_encryption_tag.clone(),
                ..Decrypt::default()
            })
        };
        let ttlv = encode(
            (2, 1),
            vec![
                item(
                    Operation::Decrypt(Box::new(decrypt(
                        key_a,
                        &Operation::EncryptResponse(encrypted),
                    )?)),
                    true,
                ),
                item(
                    Operation::Encrypt(Box::new(Encrypt {
                        unique_identifier: Some(key_b.clone()),
                        data: Some(Vec::new().into()),
                        ..Encrypt::default()
                    })),
                    false,
                ),
            ],
            vec![(1, enumeration(1))],
        )?;
        let results = run(&kms, &ttlv).await?;
        let [
            (_, None, Some(Operation::DecryptResponse(decrypted))),
            (_, None, Some(reencrypted)),
        ] = results.as_slice()
        else {
            return Err(KmsError::ServerError(format!(
                "unexpected results: {:?}",
                reasons(&results)
            )));
        };
        assert!(
            decrypted.data.is_none(),
            "an Ephemeral output is not returned"
        );
        let decrypted = kms.decrypt(decrypt(key_b, reencrypted)?, &owner).await?;
        assert_eq!(
            decrypted.data.as_ref().map(|data| data.to_vec()),
            Some(plaintext.to_vec())
        );
        Ok(())
    }

    /// A reference that designates nothing fails its item with Invalid Field and never runs
    /// the operation on a stand-in.
    #[tokio::test]
    async fn data_reference_designating_nothing_is_invalid_field() -> KResult<()> {
        let kms = test_kms().await?;
        let failing_decrypt = Operation::Decrypt(Box::new(Decrypt {
            unique_identifier: Some(UniqueIdentifier::TextString("missing".to_owned())),
            data: Some(vec![0; 16]),
            ..Decrypt::default()
        }));
        let ttlv = encode(
            (2, 1),
            vec![
                item(hash(b"x"), false),
                item(hash(b"y"), true),
                item(hash(b""), false),
                item(hash(b""), false),
                item(hash(b""), false),
                item(hash(b""), false),
                item(failing_decrypt, false),
                item(hash(b""), false),
                item(Operation::Query(Query::default()), false),
            ],
            vec![
                (2, TTLValue::Integer(i32::MIN)),
                (3, TTLValue::Integer(-3)),
                (4, TTLValue::Integer(2)),
                (5, enumeration(2)),
                // the failed Decrypt has no output
                (7, enumeration(1)),
                (8, enumeration(3)),
            ],
        )?;
        let results = run(&kms, &ttlv).await?;
        let invalid = Some(ErrorReason::Invalid_Field);
        let reasons = reasons(&results);
        assert_eq!(
            reasons.get(..6),
            Some([None, None, invalid, invalid, invalid, invalid].as_slice())
        );
        assert!(
            reasons.get(6).is_some_and(Option::is_some),
            "the Decrypt must fail"
        );
        assert_eq!(reasons.get(7..), Some([invalid, invalid].as_slice()));

        // a single item has no earlier output
        let single = encode(
            (2, 1),
            vec![item(hash(b""), false)],
            vec![(0, TTLValue::Integer(0))],
        )?;
        assert_eq!(reasons_of(&kms, &single).await?, vec![invalid]);
        Ok(())
    }

    async fn reasons_of(kms: &KMS, ttlv: &TTLV) -> KResult<Vec<Option<ErrorReason>>> {
        Ok(reasons(&run(kms, ttlv).await?))
    }

    /// Retained outputs count against the batch response cap (2 MiB in tests): Ephemeral
    /// outputs, which are not in the response, cannot grow memory without bound.
    #[tokio::test]
    async fn data_reference_retained_outputs_count_against_the_cap() -> KResult<()> {
        let kms = test_kms().await?;
        let mut items: Vec<_> = (0..40)
            .map(|_| {
                item(
                    Operation::RNGRetrieve(RNGRetrieve {
                        data_length: 64 * 1024,
                    }),
                    true,
                )
            })
            .collect();
        items.push(item(hash(b""), false));
        let ttlv = encode((2, 1), items, vec![(40, TTLValue::Integer(0))])?;
        let reasons = reasons_of(&kms, &ttlv).await?;
        assert_eq!(reasons.last(), Some(&Some(ErrorReason::Response_Too_Large)));
        assert!(
            reasons.iter().filter(|reason| reason.is_none()).count() >= 30,
            "the first 2 MiB of outputs must be produced"
        );
        Ok(())
    }

    fn decoded_reference(ttlv: &TTLV) -> KResult<Option<DataReference>> {
        match decode_request_message(ttlv)?.batch_item.as_slice() {
            [BatchItemInput::Item(_, reference)] => Ok(*reference),
            _ => Err(KmsError::ServerError(
                "expected one decoded item".to_owned(),
            )),
        }
    }

    /// A Data Enumeration decodes by value (binary, JSON hex) and by name (JSON); a Byte String
    /// is no reference; an undefined value is an unknown enumeration; KMIP 1.x has none.
    #[test]
    fn data_reference_decoding() -> KResult<()> {
        let with = |value| encode((2, 1), vec![item(hash(b""), false)], vec![(0, value)]);
        for value in [
            enumeration(3),
            TTLValue::Enumeration(KmipEnumerationVariant {
                value: 0,
                name: "Hash".into(),
            }),
        ] {
            assert!(matches!(
                decoded_reference(&with(value)?)?,
                Some(DataReference::Enumeration(DataEnumeration::Hash))
            ));
        }
        assert!(matches!(
            decoded_reference(&with(TTLValue::Integer(-1))?)?,
            Some(DataReference::Index(-1))
        ));
        assert!(decoded_reference(&with(TTLValue::ByteString(Vec::new()))?)?.is_none());
        for value in [0x08, 0x8000_0001] {
            let error = decode_request_message(&with(enumeration(value))?)
                .err()
                .map(|error| error.to_string());
            assert!(
                error
                    .as_deref()
                    .is_some_and(|e| e.contains(UNKNOWN_ENUMERATION)),
                "{value:#x}: {error:?}"
            );
        }
        let kmip_1 = encode(
            (1, 4),
            vec![item(hash(b""), false)],
            vec![(0, enumeration(3))],
        )?;
        let error = decode_request_message(&kmip_1)
            .err()
            .map(|error| error.to_string());
        assert!(
            error
                .as_deref()
                .is_some_and(|e| e.contains("a KMIP 1.x Data must be a Byte String")),
            "{error:?}"
        );
        Ok(())
    }
}
