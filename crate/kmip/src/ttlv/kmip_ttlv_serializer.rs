use std::fmt::Debug;

use cosmian_logger::trace;
use serde::{
    Serialize,
    ser::{
        self, Error, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant,
        SerializeTuple, SerializeTupleVariant,
    },
};
use tracing::instrument;

use super::{collapse_adjacently_tagged_structure, normalize_ttlv};
use crate::ttlv::{
    TtlvError,
    date_time::DATETIME_NEWTYPE,
    interval::INTERVAL_NEWTYPE,
    short_uid::SUID_NEWTYPE,
    tags::BYTE_LIKE_TAGS,
    ttlv_struct::{KmipEnumerationVariant, TTLV, TTLValue},
};

type Result<T> = std::result::Result<T, TtlvError>;

/// Value-free summary of a TTLV node for trace logs: tag and child count only. While a value is
/// being serialized, a big integer (a private key component) is a run of plain `Integer` /
/// `LongInteger` nodes until `normalize_ttlv` runs, so tracing the nodes with `{:?}` would log it.
struct Brief<'a>(&'a TTLV);

impl Debug for Brief<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0.value {
            TTLValue::Structure(children) => {
                write!(f, "{}[{} children]", self.0.tag, children.len())
            }
            _ => write!(f, "{}", self.0.tag),
        }
    }
}

/// Value-free summary of a list of TTLV nodes (see [`Brief`]).
struct BriefList<'a>(&'a [TTLV]);

impl Debug for BriefList<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.0.iter().map(Brief)).finish()
    }
}

struct Stack<T>
where
    T: Debug,
{
    elements: Vec<T>,
}

impl<T> Stack<T>
where
    T: Debug,
{
    pub(crate) fn new() -> Self {
        Self {
            // Pre-allocate for typical KMIP message nesting depth (avoids reallocations)
            elements: Vec::with_capacity(8),
        }
    }

    fn push(&mut self, v: T) {
        self.elements.push(v);
    }

    fn pop(&mut self) -> Option<T> {
        self.elements.pop()
    }

    fn peek(&self) -> Option<&T> {
        self.elements.last()
    }

    fn peek_mut(&mut self) -> Option<&mut T> {
        self.elements.last_mut()
    }
}

impl Stack<TTLV> {
    /// Value-free summary of the stack for trace logs.
    fn brief(&self) -> BriefList<'_> {
        BriefList(&self.elements)
    }
}

pub struct TtlvSerializer {
    stack: Stack<TTLV>,
    /// When serializing a sequence under a byte-like KMIP tag (e.g. `Data`,
    /// `IVCounterNonce`), accumulate bytes directly instead of creating one
    /// TTLV element per byte. This prevents capacity overflow in WASM for
    /// large payloads (a 36 MB `Vec<u8>` would otherwise allocate 36M TTLV
    /// structs, overflowing the 32-bit address space).
    byte_accumulator: Option<Vec<u8>>,
}

impl TtlvSerializer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            stack: Stack::new(),
            byte_accumulator: None,
        }
    }

    /// Get the current TTLV element
    /// which is the last element on the stack
    fn current_mut(&mut self) -> Result<&mut TTLV> {
        self.stack
            .peek_mut()
            .ok_or_else(|| TtlvError::custom("no TTLV found".to_owned()))
    }

    /// Get the current TTLV element
    /// which is the last element on the stack
    fn current_mut_structure(&mut self) -> Result<&mut Vec<TTLV>> {
        match &mut self.current_mut()?.value {
            TTLValue::Structure(v) => Ok(v),
            _ => Err(TtlvError::custom(
                "current TTLV is not a structure".to_owned(),
            )),
        }
    }

    /// Get the current tag
    fn current_tag(&self) -> &str {
        self.stack.peek().map_or("[ROOT]", |p| &*p.tag)
    }
}

impl Default for TtlvSerializer {
    fn default() -> Self {
        Self::new()
    }
}

/// The public API of the TTLV Serde serializer
/// Serialize an Object to TTLV
///
/// The way this works is as follows: say we are starting with a Source object
/// 1. The Serialize implementation of the Source object will map the object to Serde Data Model
/// 2. The TTLV Serializer will then serialize the Serde Data Model to TTLV
///
/// KMIP objects use the default Serde serialization.
///
///  However, `Object` is an untagged enum; it is the serialized object,
/// the root tag is replaced with the object type.
/// This is only applied when serializing a root `Object`, not an embedded one in a
/// KMIP Operation such as `Import`
#[instrument(skip(value), level = "trace")]
pub fn to_ttlv<T>(value: &T) -> Result<TTLV>
where
    T: ?Sized + Serialize,
{
    let mut ser = TtlvSerializer::new();
    value.serialize(&mut ser)?;
    let mut root = ser
        .stack
        .pop()
        .ok_or_else(|| TtlvError::custom("no TTLV produced".to_owned()))?;
    normalize_ttlv(&mut root);
    super::locate_date_ranges::inline_locate_date_ranges(&mut root);
    Ok(root)
}

impl<'a> ser::Serializer for &'a mut TtlvSerializer {
    type Error = TtlvError;
    type Ok = ();
    type SerializeMap = &'a mut TtlvSerializer;
    type SerializeSeq = &'a mut TtlvSerializer;
    type SerializeStruct = &'a mut TtlvSerializer;
    type SerializeStructVariant = &'a mut TtlvSerializer;
    type SerializeTuple = &'a mut TtlvSerializer;
    type SerializeTupleStruct = &'a mut TtlvSerializer;
    type SerializeTupleVariant = &'a mut TtlvSerializer;

    // TTLV is a binary, non-human-readable format.
    fn is_human_readable(&self) -> bool {
        false
    }

    #[instrument(level = "trace", skip(self, v))]
    fn serialize_bool(self, v: bool) -> Result<Self::Ok> {
        self.current_mut()?.value = TTLValue::Boolean(v);
        Ok(())
    }

    #[instrument(level = "trace", skip(self, v))]
    fn serialize_i8(self, v: i8) -> Result<Self::Ok> {
        self.serialize_i32(i32::from(v))
    }

    #[instrument(level = "trace", skip(self, v))]
    fn serialize_i16(self, v: i16) -> Result<Self::Ok> {
        self.serialize_i32(i32::from(v))
    }

    #[instrument(level = "trace", skip(self, v))]
    fn serialize_i32(self, v: i32) -> Result<Self::Ok> {
        if let Some(ref mut acc) = self.byte_accumulator {
            let byte = u8::try_from(v).map_err(|e| {
                TtlvError::custom(format!(
                    "expected byte value (0-255) in byte-like sequence, got {v}: {e}"
                ))
            })?;
            acc.push(byte);
            return Ok(());
        }
        self.current_mut()?.value = TTLValue::Integer(v);
        Ok(())
    }

    #[instrument(level = "trace", skip(self, v))]
    fn serialize_i64(self, v: i64) -> Result<Self::Ok> {
        self.current_mut()?.value = TTLValue::LongInteger(v);
        Ok(())
    }

    #[instrument(level = "trace", skip(self, v))]
    fn serialize_u8(self, v: u8) -> Result<Self::Ok> {
        self.serialize_i32(i32::from(v))
    }

    #[instrument(level = "trace", skip(self, v))]
    fn serialize_u16(self, v: u16) -> Result<Self::Ok> {
        self.serialize_i32(i32::from(v))
    }

    #[instrument(level = "trace", skip(self, v))]
    fn serialize_u32(self, v: u32) -> Result<Self::Ok> {
        match i32::try_from(v) {
            Ok(v32) => self.serialize_i32(v32),
            Err(_) => self.serialize_i64(i64::from(v)),
        }
    }

    #[instrument(level = "trace", skip(self, v))]
    fn serialize_u64(self, v: u64) -> Result<Self::Ok> {
        self.serialize_i64(v.try_into().map_err(|_e| {
            TtlvError::custom(format!(
                "Unexpected value: {v}, expected a 64 bit integer fitting in i64"
            ))
        })?)
    }

    /// `i128` is only used for Date Time Extended values (the deserializer reads `i128` from
    /// `DateTimeExtended` nodes only); the binary encoding holds 64 bits.
    #[instrument(level = "trace", skip(self, v))]
    fn serialize_i128(self, v: i128) -> Result<Self::Ok> {
        let v = i64::try_from(v)
            .map_err(|_e| TtlvError::custom(format!("DateTimeExtended {v} exceeds 64 bits")))?;
        self.current_mut()?.value = TTLValue::DateTimeExtended(i128::from(v));
        Ok(())
    }

    #[instrument(level = "trace", skip(self, _v))]
    fn serialize_f32(self, _v: f32) -> Result<Self::Ok> {
        Err(TtlvError::custom(
            "'value f32' is unsupported in TTLV".to_owned(),
        ))
    }

    #[instrument(level = "trace", skip(self, _v))]
    fn serialize_f64(self, _v: f64) -> Result<Self::Ok> {
        Err(TtlvError::custom(
            "'value f64' is unsupported in TTLV".to_owned(),
        ))
    }

    #[instrument(level = "trace", skip(self, v))]
    fn serialize_char(self, v: char) -> Result<Self::Ok> {
        self.current_mut()?.value = TTLValue::TextString(format!("{v}"));
        Ok(())
    }

    #[instrument(level = "trace", skip(self, v))]
    fn serialize_str(self, v: &str) -> Result<Self::Ok> {
        self.current_mut()?.value = TTLValue::TextString(v.to_owned());
        Ok(())
    }

    #[instrument(level = "trace", skip(self, v))]
    fn serialize_bytes(self, v: &[u8]) -> Result<Self::Ok> {
        if let Ok(current) = self.current_mut() {
            current.value = TTLValue::ByteString(v.to_owned());
        } else {
            self.stack.push(TTLV {
                tag: "[BYTE_STRING]".into(),
                value: TTLValue::ByteString(v.to_owned()),
            });
        }
        Ok(())
    }

    /// Copied from `https://github.com/NLnetLabs/kmip-ttlv/blob/main/src/ser.rs`
    /// Serializing `None` values, e.g. `Option::TypeName::None`, is not
    /// supported.
    ///
    /// TTLV doesn't support the notion of a serialized value that indicates the
    /// absence of a value.
    ///
    /// ### Using Serde to "skip" a missing value
    ///
    /// The correct way to omit None values is to not attempt to serialize them
    /// at all, e.g. using the `#[serde(skip_serializing_if =
    /// "Option::is_none")]` Serde derive field attribute. Note that at the time
    /// of writing it seems that Serde derive only handles this attribute
    /// correctly when used on Rust brace struct field members (which we do
    /// not support), or on tuple struct fields (i.e. there must be more than
    /// one field). Also, note that not serializing a None struct field
    /// value will still result in the struct itself being serialized as
    /// a TTLV "Structure" unless you also mark the struct as "transparent"
    /// (using the rename attribute like so: `[#serde(rename =
    /// "Transparent:0xAABBCC"))]`. Using the attribute on `newtype` structs still
    /// causes Serde derive to invoke `serialize_none()` which will result
    /// in an unsupported error.
    ///
    /// ### Rationale
    ///
    /// As we have already serialized the item tag to the output by the time we
    /// process the `Option` value, serializing nothing here would still
    /// result in something having been serialized. We could in theory remove
    /// the already serialized bytes from the stream but is not necessarily
    /// safe, e.g. if the already serialized bytes were a TTLV Structure "
    /// header" (i.e. 0xAABBCC 0x00000001 0x00000000) removing the header might
    /// be incorrect if there are other structure items that will be
    /// serialized to the stream after this "none". Removing the Structure
    /// "header" bytes would also break the current logic which at the end
    /// of a structure goes back to the start and replaces the zero length
    /// value in the TTLV Structure "header" with the actual length as the bytes
    /// to replace would no longer exist.
    #[instrument(level = "trace", skip(self))]
    fn serialize_none(self) -> Result<Self::Ok> {
        Err(TtlvError::custom(
            "'Option.None' is unsupported in TTLV".to_owned(),
        ))
    }

    #[instrument(level = "trace", skip(self, value))]
    fn serialize_some<T>(self, value: &T) -> Result<Self::Ok>
    where
        T: ?Sized + Serialize,
    {
        value.serialize(self)
    }

    #[instrument(level = "trace", skip(self))]
    fn serialize_unit(self) -> Result<Self::Ok> {
        Err(TtlvError::custom(
            "'value ()' is unsupported in TTLV".to_owned(),
        ))
    }

    #[instrument(level = "trace", skip(self))]
    fn serialize_unit_struct(self, name: &'static str) -> Result<Self::Ok> {
        // Represent a unit struct as an empty Structure. When nested under an enum
        // newtype variant (e.g., Operation::InteropResponse(InteropResponse)), the
        // variant handling already created a child with the variant tag; we just
        // need to ensure its value remains an empty structure. If there is no
        // parent, create a new root structure with the provided name.
        if let Some(parent) = self.stack.peek_mut() {
            parent.value = TTLValue::Structure(vec![]);
        } else {
            self.stack.push(TTLV {
                tag: name.into(),
                value: TTLValue::Structure(vec![]),
            });
        }
        Ok(())
    }

    #[instrument(level = "trace", skip(self))]
    fn serialize_unit_variant(
        self,
        name: &'static str,
        variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok> {
        trace!("serialize_unit_variant, name: {name}::{variant}; variant_index: {variant_index}");
        self.current_mut()?.value = TTLValue::Enumeration(KmipEnumerationVariant {
            value: variant_index,
            name: variant.into(),
        });
        Ok(())
    }

    #[instrument(level = "trace", skip(self, value))]
    fn serialize_newtype_struct<T>(self, name: &'static str, value: &T) -> Result<Self::Ok>
    where
        T: ?Sized + Serialize,
    {
        // `Interval` wraps a `u32` that KMIP types as the `Interval` primitive
        // (0x0A) rather than `Integer` (0x02). Serialize the inner value first,
        // then retype the resulting TTLV node.
        if name == INTERVAL_NEWTYPE {
            value.serialize(&mut *self)?;
            let current = self.current_mut()?;
            let seconds = match current.value {
                TTLValue::Integer(v) => u32::try_from(v).unwrap_or(0),
                TTLValue::LongInteger(v) => u32::try_from(v).unwrap_or(0),
                TTLValue::Interval(v) => v,
                _ => {
                    return Err(TtlvError::custom(
                        "Interval must wrap an integer value".to_owned(),
                    ));
                }
            };
            current.value = TTLValue::Interval(seconds);
            return Ok(());
        }
        // Short Unique Identifier: the hex string becomes a `Byte String`; a legacy
        // non-hex value stays a `Text String`.
        if name == SUID_NEWTYPE {
            value.serialize(&mut *self)?;
            let current = self.current_mut()?;
            if let TTLValue::TextString(s) = &current.value
                && let Ok(bytes) = hex::decode(s)
            {
                current.value = TTLValue::ByteString(bytes);
            }
            return Ok(());
        }
        // Header time stamp: emit the `DateTime` node from the unix timestamp
        // instead of a 9-integer tuple that `normalize_ttlv` would fold back.
        if name == DATETIME_NEWTYPE {
            value.serialize(&mut *self)?;
            let current = self.current_mut()?;
            let TTLValue::LongInteger(seconds) = current.value else {
                return Err(TtlvError::new("DateTime must wrap a unix timestamp"));
            };
            current.value = TTLValue::DateTime(
                time::OffsetDateTime::from_unix_timestamp(seconds)
                    .map_err(|e| TtlvError::custom(format!("invalid DateTime: {e}")))?,
            );
            return Ok(());
        }
        value.serialize(self)
    }

    #[instrument(level = "trace", skip(self, value))]
    fn serialize_newtype_variant<T>(
        self,
        name: &'static str,
        variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Self::Ok>
    where
        T: ?Sized + Serialize,
    {
        trace!(
            "serialize_newtype_variant, name: {name}::{variant} (variant index: {variant_index})"
        );
        let has_parent = self.stack.peek().is_some();
        let tag = variant.into();
        self.stack.push(TTLV {
            tag,
            value: TTLValue::Structure(vec![]),
        });
        value.serialize(&mut *self)?;
        if !has_parent {
            return Ok(());
        }
        let current_element = self
            .stack
            .pop()
            .ok_or_else(|| TtlvError::custom("no TTLV found".to_owned()))?;
        let receiving_parent = self.current_mut().map_err(|e| {
            TtlvError::custom(format!(
                "error getting the parent TTLV of the serialized new type variant: {e}"
            ))
        })?;
        receiving_parent.value = TTLValue::Structure(vec![current_element]);
        Ok(())
    }

    /// Serialize a sequence of items.
    /// To do this, we are going to create a special `Array` TTLV to which we add TTLV elements, in the
    /// method `serialize_element`, that will be called for each item in the sequence.
    /// Finally, the method `end` will be called to close the sequence and make the `Array` TTLV the current
    /// element of the serializer.
    ///
    /// Optimization: when the current tag is a known byte-like KMIP tag, we
    /// accumulate bytes directly into a `Vec<u8>` instead of creating a TTLV
    /// element per byte. This avoids catastrophic memory usage for large
    /// payloads (e.g. 36 MB plaintext → 36 M TTLV elements would overflow WASM).
    #[instrument(level = "trace", skip(self))]
    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq> {
        if let Some(receiver) = self.stack.peek_mut() {
            if BYTE_LIKE_TAGS.contains(&&*receiver.tag) {
                // Byte-like tag: enable byte accumulation mode.
                // We'll collect all bytes in a flat Vec<u8> and convert to
                // ByteString in SerializeSeq::end().
                self.byte_accumulator = Some(Vec::with_capacity(len.unwrap_or(0)));
                trace!(
                    "serialize_seq of len: {len:?} in receiver: {:?} (byte accumulation mode)",
                    Brief(receiver)
                );
            } else {
                // Cap initial capacity to prevent allocation overflow for very large
                // sequences of non-byte-like elements.
                let cap = len.unwrap_or(0).min(1024);
                receiver.value = TTLValue::Structure(Vec::with_capacity(cap));
                trace!(
                    "serialize_seq of len: {len:?} in receiver: {:?}",
                    Brief(receiver)
                );
            }
        } else {
            trace!(
                "serialize_seq, no parent found. This is a direct vec![] serialization. Creating \
                 a new one with tag: {}",
                self.current_tag()
            );
            let cap = len.unwrap_or(0).min(1024);
            self.stack.push(TTLV {
                tag: "[ARRAY]".into(),
                value: TTLValue::Structure(Vec::with_capacity(cap)),
            });
        }
        Ok(self)
    }

    #[instrument(level = "trace", skip(self))]
    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple> {
        let current_tag = self.current_tag();
        trace!("serialize_tuple of len {len}. Current: {:?}", &current_tag);
        self.serialize_seq(Some(len))
    }

    #[instrument(level = "trace", skip(self))]
    fn serialize_tuple_struct(
        self,
        name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct> {
        let current_tag = self.current_tag();
        trace!(
            "serialize_tuple_struct {name} of len {len}. Current: {:?}",
            &current_tag
        );
        self.serialize_seq(Some(len))
    }

    #[instrument(level = "trace", skip(self))]
    fn serialize_tuple_variant(
        self,
        name: &'static str,
        variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant> {
        let current_tag = self.current_tag();
        trace!(
            "serialize_tuple_variant {name}::{variant} (variant index: {variant_index}) of len \
             {len}. Current: {:?}",
            &current_tag
        );
        Err(TtlvError::custom(
            "'tuple variant' is unsupported in TTLV".to_owned(),
        ))
    }

    #[instrument(level = "trace", skip(self))]
    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap> {
        let current_tag = self.current_tag();
        trace!("serialize_map of len: {len:?}. Current: {:?}", &current_tag);
        Err(TtlvError::custom("'map' is unsupported in TTLV".to_owned()))
    }

    #[instrument(level = "trace", skip(self))]
    fn serialize_struct(self, name: &'static str, len: usize) -> Result<Self::SerializeStruct> {
        if let Some(parent) = self.stack.peek_mut() {
            trace!(
                "serialize_struct named: {name} in parent: {:?}",
                Brief(parent)
            );
            parent.value = TTLValue::Structure(Vec::with_capacity(len));
            if parent.tag == "Object" {
                trace!("... replacing  \"Object\" with: {name}");
                parent.tag = name.into();
            }
        } else {
            trace!(
                "serialize_struct, no parent found, creating a new one with tag: {}",
                name
            );
            self.stack.push(TTLV {
                tag: name.into(),
                value: TTLValue::Structure(Vec::with_capacity(len)),
            });
        }
        Ok(self)
    }

    #[instrument(level = "trace", skip(self))]
    fn serialize_struct_variant(
        self,
        name: &'static str,
        variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStructVariant> {
        let current_tag = self.current_tag();
        trace!(
            "serialize_struct_variant {name}::{variant} (variant index: {variant_index}) of len \
             {len}. Current: {:?}",
            &current_tag
        );
        self.serialize_struct(name, len)
    }
}

impl SerializeSeq for &mut TtlvSerializer {
    type Error = TtlvError;
    type Ok = ();

    #[instrument(level = "trace", skip(self, value))]
    fn serialize_element<T>(&mut self, value: &T) -> Result<Self::Ok>
    where
        T: ?Sized + Serialize,
    {
        // In byte accumulation mode, serialize the value directly.
        // The value's serialize_u8 → serialize_i32 call will push to byte_accumulator.
        if self.byte_accumulator.is_some() {
            value.serialize(&mut **self)?;
            return Ok(());
        }

        let tag = self
            .stack
            .peek()
            .map_or_else(|| "".into(), |parent| parent.tag.clone());
        trace!(
            "Seq Element: serializing a seq element with tag {}, stack is: {:?}",
            tag,
            self.stack.brief()
        );
        self.stack.push(TTLV {
            tag,
            value: TTLValue::Boolean(true),
        });
        value.serialize(&mut **self)?;
        let current_element = self
            .stack
            .pop()
            .ok_or_else(|| TtlvError::custom("no TTLV found".to_owned()))?;
        let receiving_parent_vec = self.current_mut_structure().map_err(|e| {
            TtlvError::custom(format!("error getting the current TTLV structure: {e}"))
        })?;
        receiving_parent_vec.push(current_element);
        trace!(
            "... Seq element added, the current parent now has {} children",
            receiving_parent_vec.len(),
        );
        Ok(())
    }

    #[instrument(level = "trace", skip(self))]
    fn end(self) -> Result<Self::Ok> {
        if let Some(bytes) = self.byte_accumulator.take() {
            // Byte accumulation complete: set the parent's value to ByteString.
            if let Ok(current) = self.current_mut() {
                current.value = TTLValue::ByteString(bytes);
            }
            trace!(
                "Finished serializing byte sequence as ByteString, parent: {:?}",
                self.stack.peek().map(Brief)
            );
        } else {
            trace!(
                "Finished serializing the sequence, the parent is: {:?}",
                self.stack.peek().map(Brief)
            );
        }
        Ok(())
    }
}

impl SerializeTuple for &mut TtlvSerializer {
    type Error = TtlvError;
    type Ok = ();

    #[instrument(level = "trace", skip(self, value))]
    fn serialize_element<T>(&mut self, value: &T) -> Result<Self::Ok>
    where
        T: ?Sized + Serialize,
    {
        <&mut TtlvSerializer as SerializeSeq>::serialize_element(self, value)
    }

    #[instrument(level = "trace", skip(self))]
    fn end(self) -> Result<Self::Ok> {
        <&mut TtlvSerializer as SerializeSeq>::end(self)
    }
}

impl ser::SerializeTupleStruct for &mut TtlvSerializer {
    type Error = TtlvError;
    type Ok = ();

    #[instrument(level = "trace", skip(self, value))]
    fn serialize_field<T>(&mut self, value: &T) -> Result<Self::Ok>
    where
        T: ?Sized + Serialize,
    {
        <&mut TtlvSerializer as SerializeSeq>::serialize_element(self, value)
    }

    #[instrument(level = "trace", skip(self))]
    fn end(self) -> Result<Self::Ok> {
        <&mut TtlvSerializer as SerializeSeq>::end(self)
    }
}

impl SerializeTupleVariant for &mut TtlvSerializer {
    type Error = TtlvError;
    type Ok = ();

    #[instrument(level = "trace", skip(self, _value))]
    fn serialize_field<T>(&mut self, _value: &T) -> Result<Self::Ok>
    where
        T: ?Sized + Serialize,
    {
        Err(TtlvError::custom(
            "'tuple variant' fields are unsupported in TTLV".to_owned(),
        ))
    }

    #[instrument(level = "trace", skip(self))]
    fn end(self) -> Result<Self::Ok> {
        Err(TtlvError::custom(
            "'tuple variant' is unsupported in TTLV".to_owned(),
        ))
    }
}

impl SerializeMap for &mut TtlvSerializer {
    type Error = TtlvError;
    type Ok = ();

    #[instrument(level = "trace", skip(self, _key))]
    fn serialize_key<T>(&mut self, _key: &T) -> Result<Self::Ok>
    where
        T: ?Sized + Serialize,
    {
        Err(TtlvError::custom(
            "'map' keys are unsupported in TTLV".to_owned(),
        ))
    }

    #[instrument(level = "trace", skip(self, _value))]
    fn serialize_value<T>(&mut self, _value: &T) -> Result<Self::Ok>
    where
        T: ?Sized + Serialize,
    {
        Err(TtlvError::custom(
            "'map' values are unsupported in TTLV".to_owned(),
        ))
    }

    #[instrument(level = "trace", skip(self))]
    fn end(self) -> Result<Self::Ok> {
        Ok(())
    }
}

impl SerializeStruct for &mut TtlvSerializer {
    type Error = TtlvError;
    type Ok = ();

    #[instrument(level = "trace", skip(self, value))]
    fn serialize_field<T>(&mut self, key: &'static str, value: &T) -> Result<Self::Ok>
    where
        T: ?Sized + Serialize,
    {
        trace!(
            "serializing a struct field with name: {key}, stack: {:?}",
            self.stack.brief()
        );
        let mut current_element = {
            self.stack.push(TTLV {
                tag: key.into(),
                value: TTLValue::Boolean(true),
            });
            value.serialize(&mut **self)?;
            self.stack.pop().ok_or_else(|| {
                TtlvError::custom("unexpected end of struct fields: no parent".to_owned())
            })?
        };
        if key == "Object"
            && let TTLValue::Structure(ref mut v) = current_element.value
            && v.len() == 1
        {
            current_element = v.pop().ok_or_else(|| {
                TtlvError::custom("unexpected end of struct fields: no child".to_owned())
            })?;
        }
        let struct_elements = self.current_mut_structure()?;
        if let TTLValue::Structure(ref v) = current_element.value {
            let is_array = !v.is_empty() && v.iter().all(|child| child.tag == key);
            if is_array {
                let all_numeric = v.iter().all(|child| {
                    matches!(child.value, TTLValue::Integer(_) | TTLValue::LongInteger(_))
                });
                if all_numeric {
                    struct_elements.push(current_element);
                } else {
                    struct_elements.extend_from_slice(v);
                }
            } else {
                struct_elements.push(current_element);
            }
        } else {
            struct_elements.push(current_element);
        }
        trace!(
            "... added a struct field: {key}, the parent struct now has {} children",
            struct_elements.len(),
        );
        Ok(())
    }

    #[instrument(level = "trace", skip(self))]
    fn end(self) -> Result<Self::Ok> {
        collapse_adjacently_tagged_structure(self.current_mut()?);
        trace!("Structure finalized, stack: {:?} ", self.stack.brief());
        Ok(())
    }
}

impl SerializeStructVariant for &mut TtlvSerializer {
    type Error = TtlvError;
    type Ok = ();

    #[instrument(level = "trace", skip(self, value))]
    fn serialize_field<T>(&mut self, key: &'static str, value: &T) -> Result<Self::Ok>
    where
        T: ?Sized + Serialize,
    {
        <&mut TtlvSerializer as SerializeStruct>::serialize_field(self, key, value)
    }

    #[instrument(level = "trace", skip(self))]
    fn end(self) -> Result<Self::Ok> {
        <&mut TtlvSerializer as SerializeStruct>::end(self)
    }
}
