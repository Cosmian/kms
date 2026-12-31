//! Wire form of the Locate date ranges.
//!
//! KMIP 2.1 §6.1.28 expresses an inclusive Date range as two instances of the same Date attribute
//! in the `Attributes` of a Locate request. `Attributes` has one slot per Date attribute, so the
//! TTLV layer moves the two instances into the synthetic `LocateDateRange` structures of
//! [`Locate::date_ranges`](crate::kmip_2_1::kmip_operations::Locate) when decoding
//! ([`normalize_locate_date_ranges`]) and back when encoding ([`inline_locate_date_ranges`]).
//! `LocateDateRange` is not a KMIP field: a client-supplied one is rejected.

use std::borrow::Cow;

use time::OffsetDateTime;

use super::{LOCATE_UNSUPPORTED_FILTER, TTLV, TTLValue, TtlvError, UNKNOWN_LOCATE_ATTRIBUTE};
use crate::kmip_2_1::{
    kmip_attributes::Attributes, kmip_operations::LOCATE_DATE_ATTRIBUTES,
    kmip_types::OperationEnumeration,
};

const RANGE_TAG: &str = "LocateDateRange";

fn children(node: &TTLV) -> &[TTLV] {
    match &node.value {
        TTLValue::Structure(children) => children,
        _ => &[],
    }
}

pub(crate) fn is_locate_batch_item(node: &TTLV) -> bool {
    node.tag == "BatchItem" && is_locate_operation(node)
}

fn is_locate_operation(batch_item: &TTLV) -> bool {
    children(batch_item).iter().any(|c| {
        c.tag == "Operation"
            && matches!(&c.value, TTLValue::Enumeration(e) if e.name == "Locate" || (e.name.is_empty() && e.value == u32::from(OperationEnumeration::Locate)))
    })
}

/// The Locate payloads of `root`: a `Locate` structure, or the `RequestPayload` of a Locate
/// `BatchItem` of a `RequestMessage`. Nothing deeper is visited.
fn locate_payloads(root: &TTLV) -> Vec<&TTLV> {
    match &*root.tag {
        "Locate" => vec![root],
        "BatchItem" if is_locate_operation(root) => children(root)
            .iter()
            .filter(|c| c.tag == "RequestPayload")
            .collect(),
        "RequestMessage" => children(root).iter().flat_map(locate_payloads).collect(),
        _ => vec![],
    }
}

fn locate_payloads_mut(root: &mut TTLV) -> Vec<&mut TTLV> {
    if &*root.tag == "Locate" {
        return vec![root];
    }
    let (is_batch, is_message) = (is_locate_batch_item(root), &*root.tag == "RequestMessage");
    let TTLValue::Structure(items) = &mut root.value else {
        return vec![];
    };
    if is_batch {
        items
            .iter_mut()
            .filter(|c| c.tag == "RequestPayload")
            .collect()
    } else if is_message {
        items.iter_mut().flat_map(locate_payloads_mut).collect()
    } else {
        vec![]
    }
}

fn attributes_of(payload: &TTLV) -> &[TTLV] {
    children(payload)
        .iter()
        .find(|c| c.tag == "Attributes")
        .map_or(&[], children)
}

fn date_instances(attributes: &[TTLV], name: &str) -> usize {
    attributes
        .iter()
        .filter(|c| c.tag == name && matches!(c.value, TTLValue::DateTime(_)))
        .count()
}

/// X.509 Certificate Issuer/Subject Structures (KMIP 2.1 §4.62, §4.63) are response-only and
/// never stored, so a Locate cannot evaluate them; decoding would drop them and broaden the
/// result (§6.1.28: "Returned objects SHALL match all of the attributes in the request").
fn reject_x509_name_structures(payload: &TTLV) -> Result<(), TtlvError> {
    attributes_of(payload)
        .iter()
        .find(|c| {
            matches!(&*c.tag, "X509CertificateIssuer" | "X509CertificateSubject")
                && matches!(c.value, TTLValue::Structure(_))
        })
        .map_or(Ok(()), |c| {
            Err(TtlvError::from(format!(
                "{LOCATE_UNSUPPORTED_FILTER} {} structure",
                c.tag
            )))
        })
}

fn needs_rewrite(payload: &TTLV) -> bool {
    children(payload).iter().any(|c| c.tag == RANGE_TAG)
        || LOCATE_DATE_ATTRIBUTES
            .iter()
            .any(|name| date_instances(attributes_of(payload), name) > 1)
}

fn extract_ranges(payload: &mut TTLV) -> Result<(), TtlvError> {
    let TTLValue::Structure(fields) = &mut payload.value else {
        return Ok(());
    };
    if fields.iter().any(|c| c.tag == RANGE_TAG) {
        return Err(TtlvError::from(
            "Locate: LocateDateRange is not a KMIP field",
        ));
    }
    let mut ranges = Vec::new();
    if let Some(TTLValue::Structure(attributes)) = fields
        .iter_mut()
        .find(|c| c.tag == "Attributes")
        .map(|c| &mut c.value)
    {
        for name in LOCATE_DATE_ATTRIBUTES {
            let dates: Vec<OffsetDateTime> = attributes
                .iter()
                .filter(|c| c.tag == name)
                .filter_map(|c| match c.value {
                    TTLValue::DateTime(d) => Some(d),
                    _ => None,
                })
                .collect();
            match dates.as_slice() {
                [] | [_] => {}
                [start, end] => {
                    attributes.retain(|c| c.tag != name);
                    ranges.push(TTLV {
                        tag: Cow::Borrowed(RANGE_TAG),
                        value: TTLValue::Structure(vec![
                            TTLV {
                                tag: Cow::Borrowed("AttributeName"),
                                value: TTLValue::TextString(name.to_owned()),
                            },
                            TTLV {
                                tag: Cow::Borrowed("Start"),
                                value: TTLValue::DateTime(*start),
                            },
                            TTLV {
                                tag: Cow::Borrowed("End"),
                                value: TTLValue::DateTime(*end),
                            },
                        ]),
                    });
                }
                _ => {
                    return Err(TtlvError::from(format!(
                        "Locate: at most two instances of {name}"
                    )));
                }
            }
        }
    }
    fields.extend(ranges);
    Ok(())
}

/// Turns the repeated Date attributes of every Locate payload of `root` into `LocateDateRange`
/// children, ready for deserialization. Borrows `root` untouched unless a Locate carries a
/// repeated Date attribute.
///
/// # Errors
/// A client-supplied `LocateDateRange`, more than two instances of one Date attribute, a
/// filter tag that is not an `Attributes` field (serde would drop it and the Locate would return
/// every object, KMIP 2.1 §6.1.28), or an X.509 Certificate Issuer/Subject Structure filter.
pub fn normalize_locate_date_ranges(root: &TTLV) -> Result<Cow<'_, TTLV>, TtlvError> {
    let payloads = locate_payloads(root);
    let known = Attributes::field_names();
    if let Some(unknown) = payloads
        .iter()
        .flat_map(|payload| attributes_of(payload))
        .find(|attribute| !known.contains(&&*attribute.tag))
    {
        return Err(TtlvError::from(format!(
            "{UNKNOWN_LOCATE_ATTRIBUTE} {}",
            unknown.tag
        )));
    }
    for payload in &payloads {
        reject_x509_name_structures(payload)?;
    }
    if !payloads.into_iter().any(needs_rewrite) {
        return Ok(Cow::Borrowed(root));
    }
    let mut owned = root.clone();
    for payload in locate_payloads_mut(&mut owned) {
        extract_ranges(payload)?;
    }
    Ok(Cow::Owned(owned))
}

/// Inverse of [`normalize_locate_date_ranges`], applied to a freshly serialized TTLV: every
/// `LocateDateRange` becomes two instances of its Date attribute in the `Attributes` sibling.
/// Only the first three levels are visited (`RequestMessage`, `BatchItem`, `RequestPayload`).
pub(crate) fn inline_locate_date_ranges(node: &mut TTLV) {
    inline_at_depth(node, 0);
}

fn inline_at_depth(node: &mut TTLV, depth: usize) {
    let TTLValue::Structure(fields) = &mut node.value else {
        return;
    };
    if fields.iter().any(|c| c.tag == RANGE_TAG) {
        let mut dates = Vec::new();
        fields.retain(|range| {
            if range.tag != RANGE_TAG {
                return true;
            }
            let mut name = None;
            let mut bounds = Vec::new();
            for field in children(range) {
                match (&*field.tag, &field.value) {
                    ("AttributeName", TTLValue::TextString(n)) => name = Some(n.clone()),
                    ("Start" | "End", TTLValue::DateTime(d)) => bounds.push(*d),
                    _ => {}
                }
            }
            if let Some(name) = name {
                dates.extend(bounds.into_iter().map(|d| (name.clone(), d)));
            }
            false
        });
        if let Some(TTLValue::Structure(attributes)) = fields
            .iter_mut()
            .find(|c| c.tag == "Attributes")
            .map(|c| &mut c.value)
        {
            attributes.extend(dates.into_iter().map(|(name, d)| TTLV {
                tag: Cow::Owned(name),
                value: TTLValue::DateTime(d),
            }));
        }
    }
    if depth < 2 {
        for child in fields {
            inline_at_depth(child, depth + 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use time::OffsetDateTime;

    use super::{TTLV, TTLValue, normalize_locate_date_ranges};
    use crate::{
        kmip_2_1::{
            kmip_attributes::Attributes,
            kmip_operations::{Locate, LocateDateRange},
        },
        ttlv::{KmipEnumerationVariant, from_ttlv, to_ttlv},
    };

    fn ts(secs: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(secs).unwrap_or(OffsetDateTime::UNIX_EPOCH)
    }

    fn ranged_locate() -> Locate {
        Locate {
            attributes: Attributes::default(),
            date_ranges: vec![LocateDateRange {
                attribute_name: "ActivationDate".to_owned(),
                start: ts(1_000),
                end: ts(2_000),
            }],
            ..Locate::default()
        }
    }

    fn children<'a>(node: &'a TTLV, tag: &str) -> Vec<&'a TTLV> {
        match &node.value {
            TTLValue::Structure(children) => children.iter().filter(|c| c.tag == tag).collect(),
            _ => vec![],
        }
    }

    #[test]
    fn range_is_two_date_instances_on_the_wire_and_round_trips() {
        let locate = ranged_locate();
        let ttlv = to_ttlv(&locate).expect("test");
        assert!(children(&ttlv, "LocateDateRange").is_empty(), "{ttlv:?}");
        let attributes = children(&ttlv, "Attributes");
        let dates: Vec<_> = children(attributes[0], "ActivationDate")
            .into_iter()
            .map(|d| d.value.clone())
            .collect();
        assert_eq!(
            dates,
            vec![TTLValue::DateTime(ts(1_000)), TTLValue::DateTime(ts(2_000))]
        );
        assert_eq!(from_ttlv::<Locate>(&ttlv).expect("test"), locate);
    }

    #[test]
    fn range_inside_a_batch_item_round_trips() {
        let locate = ranged_locate();
        let mut payload = to_ttlv(&locate).expect("test");
        payload.tag = Cow::Borrowed("RequestPayload");
        let message = TTLV {
            tag: Cow::Borrowed("RequestMessage"),
            value: TTLValue::Structure(vec![TTLV {
                tag: Cow::Borrowed("BatchItem"),
                value: TTLValue::Structure(vec![
                    TTLV {
                        tag: Cow::Borrowed("Operation"),
                        value: TTLValue::Enumeration(KmipEnumerationVariant {
                            value: 8,
                            name: Cow::Borrowed("Locate"),
                        }),
                    },
                    payload,
                ]),
            }]),
        };
        let normalized = normalize_locate_date_ranges(&message).expect("test");
        assert!(matches!(normalized, Cow::Owned(_)));
        let batch = children(&normalized, "BatchItem");
        let payload = children(batch[0], "RequestPayload");
        assert_eq!(children(payload[0], "LocateDateRange").len(), 1);
    }

    #[test]
    fn a_single_date_stays_an_equality_and_borrows_the_input() {
        let locate = Locate {
            attributes: Attributes {
                activation_date: Some(ts(5)),
                ..Attributes::default()
            },
            ..Locate::default()
        };
        let ttlv = to_ttlv(&locate).expect("test");
        assert!(matches!(
            normalize_locate_date_ranges(&ttlv).expect("test"),
            Cow::Borrowed(_)
        ));
        assert_eq!(from_ttlv::<Locate>(&ttlv).expect("test"), locate);
    }

    #[test]
    fn three_instances_of_a_date_are_rejected() {
        let mut ttlv = to_ttlv(&ranged_locate()).expect("test");
        if let TTLValue::Structure(fields) = &mut ttlv.value
            && let Some(TTLValue::Structure(attributes)) = fields
                .iter_mut()
                .find(|c| c.tag == "Attributes")
                .map(|c| &mut c.value)
        {
            attributes.push(TTLV {
                tag: Cow::Borrowed("ActivationDate"),
                value: TTLValue::DateTime(ts(3_000)),
            });
        }
        let error = from_ttlv::<Locate>(&ttlv).err().map(|e| e.to_string());
        assert!(
            error.is_some_and(|e| e.contains("at most two instances of ActivationDate")),
            "three instances must be rejected"
        );
    }

    /// A bare Locate (as `/kmip/2_1` JSON sends it) with an X.509 Issuer/Subject Structure is
    /// refused; the historical Text String form still decodes.
    #[test]
    fn an_x509_name_structure_filter_is_rejected() {
        for tag in ["X509CertificateIssuer", "X509CertificateSubject"] {
            for (value, refused) in [
                (TTLValue::Structure(vec![]), true),
                (TTLValue::TextString("CN=a".to_owned()), false),
            ] {
                let mut ttlv = to_ttlv(&Locate::default()).expect("test");
                if let TTLValue::Structure(fields) = &mut ttlv.value
                    && let Some(TTLValue::Structure(attributes)) = fields
                        .iter_mut()
                        .find(|c| c.tag == "Attributes")
                        .map(|c| &mut c.value)
                {
                    attributes.push(TTLV {
                        tag: Cow::Borrowed(tag),
                        value: value.clone(),
                    });
                }
                let error = normalize_locate_date_ranges(&ttlv)
                    .err()
                    .map(|e| e.to_string());
                if refused {
                    assert_eq!(
                        error,
                        Some(format!("Locate cannot filter on {tag} structure"))
                    );
                } else {
                    assert_eq!(error, None, "{tag} Text String");
                }
            }
        }
    }

    /// A filter tag that is not an `Attributes` field would be dropped by serde and the Locate
    /// would return every object: it is refused (KMIP 2.1 §6.1.28, #1680). Known attributes, under
    /// their serde name or alias, and Vendor Attributes still decode.
    #[test]
    fn an_unknown_attribute_name_is_rejected() {
        use crate::kmip_2_1::kmip_types::{VendorAttribute, VendorAttributeValue};

        fn attributes(ttlv: &mut TTLV) -> &mut Vec<TTLV> {
            let TTLValue::Structure(fields) = &mut ttlv.value else {
                panic!("Locate is a structure");
            };
            match fields
                .iter_mut()
                .find(|c| c.tag == "Attributes")
                .map(|c| &mut c.value)
            {
                Some(TTLValue::Structure(attributes)) => attributes,
                _ => panic!("Locate has Attributes"),
            }
        }

        let mut known = Locate {
            attributes: Attributes {
                pkcs_12_friendly_name: Some("friendly".to_owned()),
                ..Attributes::default()
            },
            ..Locate::default()
        };
        known.attributes.add_vendor_attribute(VendorAttribute {
            vendor_identification: "acme".to_owned(),
            attribute_name: "department".to_owned(),
            attribute_value: VendorAttributeValue::TextString("finance".to_owned()),
        });
        let mut ttlv = to_ttlv(&known).expect("test");
        assert_eq!(from_ttlv::<Locate>(&ttlv).expect("test"), known);

        // an alias of a known field is known
        if let Some(name) = attributes(&mut ttlv)
            .iter_mut()
            .find(|c| c.tag == "PKCS12FriendlyName")
        {
            name.tag = Cow::Borrowed("Pkcs12FriendlyName");
        }
        assert_eq!(from_ttlv::<Locate>(&ttlv).expect("test"), known);

        for unknown in ["NotAKmipAttribute", "0x54FFFF"] {
            let mut ttlv = to_ttlv(&known).expect("test");
            attributes(&mut ttlv).push(TTLV {
                tag: Cow::Owned(unknown.to_owned()),
                value: TTLValue::TextString("x".to_owned()),
            });
            let error = from_ttlv::<Locate>(&ttlv).err().map(|e| e.to_string());
            assert_eq!(
                error,
                Some(format!(
                    "{} {unknown}",
                    crate::ttlv::UNKNOWN_LOCATE_ATTRIBUTE
                )),
                "{unknown} must be refused"
            );
        }
    }

    #[test]
    fn a_client_supplied_range_node_is_rejected() {
        let mut ttlv = to_ttlv(&Locate::default()).expect("test");
        if let TTLValue::Structure(fields) = &mut ttlv.value {
            fields.push(TTLV {
                tag: Cow::Borrowed("LocateDateRange"),
                value: TTLValue::Structure(vec![]),
            });
            // an ordinary repeated date forces the rewrite pass that validates the payload
            if let Some(TTLValue::Structure(attributes)) = fields
                .iter_mut()
                .find(|c| c.tag == "Attributes")
                .map(|c| &mut c.value)
            {
                for secs in [1, 2] {
                    attributes.push(TTLV {
                        tag: Cow::Borrowed("ActivationDate"),
                        value: TTLValue::DateTime(ts(secs)),
                    });
                }
            }
        }
        from_ttlv::<Locate>(&ttlv).unwrap_err();
    }
}
