//! Generic per-object attribute index shared by the SQL backends (`object_attributes` table) and
//! Redis-Findex (`attr::` keywords).
//!
//! Every attribute of an object is flattened to `(name, inst, value, num)` rows, from the same
//! JSON that is stored in `objects.attributes`, so that Locate (KMIP 2.1 §6.1.28) can require
//! *every* attribute of the request to match, vendor attributes included, without a table scan:
//!
//! - `name`: dotted path of the leaf (`Name.NameValue`, `UsageLimits.UsageLimitsCount`), or
//!   `Attribute:{vendor byte length}:{vendor}:{name}` for a Vendor Attribute (the length keeps
//!   vendor `x:y` / name `z` apart from vendor `x` / name `y:z`);
//! - `inst`: instance number of a multi-instance attribute (`Name`, `Link`, ...), so that the
//!   leaves of one requested structure match the *same* stored instance;
//! - `value`: the leaf as text (a Vendor Attribute value is prefixed by its type, so that
//!   `Integer 5` and `LongInteger 5` differ);
//! - `num`: the integer value, for range / mask / `>=` predicates.
//!
//! A `name` or `value` that is too long for the key, starts with `#` or ends with a space is
//! stored as `#` and its SHA-256 (see [`cap`]), so that `=` compares it byte for byte on every
//! backend.

use std::collections::{BTreeMap, BTreeSet};

use cosmian_kmip::kmip_2_1::{
    extra::tagging::VENDOR_ATTR_TAG,
    kmip_attributes::Attributes,
    kmip_operations::{LOCATE_DATE_ATTRIBUTES, LocateDateRange},
    kmip_types::{VendorAttribute, VendorAttributeValue},
};
use serde_json::Value;
use time::{Date, OffsetDateTime};

use crate::error::{DbError, DbResult};

/// Most tags plus leaves one Locate filter may carry. Each is a join or an `IN` probe in the same
/// statement and PostgreSQL plans them super-linearly: measured on an almost empty table, 32
/// leaves took 1.0 s, 64 took 1.7 s and 256 took 21 s. Same limit as the 32 tags `locate`
/// accepts on their own.
const MAX_LOCATE_LEAVES: usize = 32;

/// Longest `value` stored as is; longer values are replaced by their SHA-256 (see [`cap`]).
/// Sized for the `VARCHAR(191)` of the SQL primary key (utf8mb4 index limit of MySQL).
const MAX_VALUE_LEN: usize = 191;
/// Longest `name` stored as is.
const MAX_NAME_LEN: usize = 255;

/// Top-level `Attributes` keys that are not flattened: the unique identifier is `objects.id`, the
/// state is a column of its own, vendor attributes and dates are indexed from their typed fields.
const SKIPPED_KEYS: [&str; 3] = ["UniqueIdentifier", "State", "Attribute"];

/// One row of the attribute index.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct IndexEntry {
    pub(crate) name: String,
    pub(crate) inst: i32,
    pub(crate) value: String,
    pub(crate) num: Option<i64>,
}

/// A value (or name) that does not fit the key is replaced by `#` and the hex SHA-256 of its
/// bytes: equality stays exact up to a SHA-256 collision, ordering and `num` are unaffected.
/// The `#` namespace is reserved for those digests: a literal starting with `#` is hashed too,
/// so that a literal shaped like a digest never equals the digest of another value.
/// A text ending with a space is hashed as well: MySQL's `utf8mb4_bin` is a PAD SPACE collation,
/// so `'a' = 'a '` there; the digests of `a ` and `a` differ on every backend.
fn cap(text: String, max: usize) -> String {
    if text.len() > max || text.starts_with('#') || text.ends_with(' ') {
        format!("#{}", hex::encode(openssl::sha::sha256(text.as_bytes())))
    } else {
        text
    }
}

impl IndexEntry {
    fn new(name: String, inst: i32, value: String, num: Option<i64>) -> Self {
        Self {
            name: cap(name, MAX_NAME_LEN),
            inst,
            value: cap(value, MAX_VALUE_LEN),
            num,
        }
    }
}

/// The Date attributes of `attributes`, in the order of `LOCATE_DATE_ATTRIBUTES`.
const fn date_fields(attributes: &Attributes) -> [(&'static str, Option<OffsetDateTime>); 12] {
    [
        ("ActivationDate", attributes.activation_date),
        ("ArchiveDate", attributes.archive_date),
        ("CompromiseDate", attributes.compromise_date),
        (
            "CompromiseOccurrenceDate",
            attributes.compromise_occurrence_date,
        ),
        ("DeactivationDate", attributes.deactivation_date),
        ("DestroyDate", attributes.destroy_date),
        ("InitialDate", attributes.initial_date),
        ("LastChangeDate", attributes.last_change_date),
        ("OriginalCreationDate", attributes.original_creation_date),
        ("ProcessStartDate", attributes.process_start_date),
        ("ProtectStopDate", attributes.protect_stop_date),
        ("RotateDate", attributes.rotate_date),
    ]
}

fn flatten(value: &Value, path: &str, inst: i32, out: &mut Vec<IndexEntry>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                flatten(child, &format!("{path}.{key}"), inst, out);
            }
        }
        Value::Array(items) => {
            if items.iter().all(|i| !i.is_object() && !i.is_array()) {
                out.push(IndexEntry::new(
                    path.to_owned(),
                    inst,
                    value.to_string(),
                    None,
                ));
            } else {
                for item in items {
                    flatten(item, path, inst, out);
                }
            }
        }
        Value::String(s) => out.push(IndexEntry::new(path.to_owned(), inst, s.clone(), None)),
        Value::Number(n) => out.push(IndexEntry::new(
            path.to_owned(),
            inst,
            n.to_string(),
            n.as_i64(),
        )),
        Value::Bool(b) => out.push(IndexEntry::new(path.to_owned(), inst, b.to_string(), None)),
        Value::Null => {}
    }
}

fn vendor_entry(inst: i32, va: &VendorAttribute) -> IndexEntry {
    let (variant, text, num) = match &va.attribute_value {
        VendorAttributeValue::TextString(s) => ("TextString", s.clone(), None),
        VendorAttributeValue::Integer(i) => ("Integer", i.to_string(), Some(i64::from(*i))),
        VendorAttributeValue::LongInteger(i) => ("LongInteger", i.to_string(), Some(*i)),
        VendorAttributeValue::BigInteger(i) => ("BigInteger", i.to_string(), None),
        VendorAttributeValue::ByteString(b) => ("ByteString", hex::encode(b), None),
        VendorAttributeValue::Boolean(b) => ("Boolean", b.to_string(), None),
        VendorAttributeValue::DateTime(d) => {
            let ts = d.unix_timestamp();
            ("DateTime", ts.to_string(), Some(ts))
        }
        VendorAttributeValue::Interval(i) => ("Interval", i.to_string(), Some(i64::from(*i))),
        VendorAttributeValue::DateTimeExtended(i) => {
            ("DateTimeExtended", i.to_string(), i64::try_from(*i).ok())
        }
    };
    IndexEntry::new(
        format!(
            "Attribute:{}:{}:{}",
            va.vendor_identification.len(),
            va.vendor_identification,
            va.attribute_name
        ),
        inst,
        format!("{variant}:{text}"),
        num,
    )
}

/// Generic and Vendor Attribute entries of `attributes` (not the Date attributes).
fn entries_without_dates(attributes: &Attributes) -> DbResult<Vec<IndexEntry>> {
    let mut out = Vec::new();
    if let Value::Object(map) = serde_json::to_value(attributes)? {
        for (key, value) in &map {
            if SKIPPED_KEYS.contains(&key.as_str())
                || LOCATE_DATE_ATTRIBUTES.contains(&key.as_str())
            {
                continue;
            }
            if let Value::Array(items) = value {
                // multi-instance attribute: one instance per element
                for (k, item) in items.iter().enumerate() {
                    flatten(item, key, i32::try_from(k)?, &mut out);
                }
            } else {
                flatten(value, key, 0, &mut out);
            }
        }
    }
    for (k, va) in attributes.vendor_attributes.iter().flatten().enumerate() {
        out.push(vendor_entry(i32::try_from(k)?, va));
    }
    Ok(out)
}

/// All the index rows of an object's attributes.
pub(crate) fn index_entries(attributes: &Attributes) -> DbResult<BTreeSet<IndexEntry>> {
    let mut entries: BTreeSet<IndexEntry> =
        entries_without_dates(attributes)?.into_iter().collect();
    for (name, date) in date_fields(attributes) {
        if let Some(date) = date {
            let ts = date.unix_timestamp();
            entries.insert(IndexEntry::new(
                name.to_owned(),
                0,
                ts.to_string(),
                Some(ts),
            ));
        }
    }
    Ok(entries)
}

/// How a requested leaf is compared with a stored row of the same name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Predicate {
    /// `value` equals.
    Eq(String),
    /// `min <= num <= max` (inclusive Date range).
    Range { min: i64, max: i64 },
    /// The stored mask contains every requested bit.
    MaskAll(i64),
    /// `num >=` the requested value (Usage Limits).
    NumGe(i64),
    /// Any value.
    Exists,
    /// Matches nothing.
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Leaf {
    pub(crate) name: String,
    pub(crate) pred: Predicate,
}

/// Leaves that one stored instance must all satisfy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Criterion {
    pub(crate) leaves: Vec<Leaf>,
}

fn predicate(entry: &IndexEntry) -> Predicate {
    match (entry.name.as_str(), entry.num) {
        ("CryptographicUsageMask", Some(mask)) => Predicate::MaskAll(mask),
        ("UsageLimits.UsageLimitsTotal" | "UsageLimits.UsageLimitsCount", Some(n)) => {
            Predicate::NumGe(n)
        }
        _ => Predicate::Eq(entry.value.clone()),
    }
}

fn single(name: &str, pred: Predicate) -> Criterion {
    Criterion {
        leaves: vec![Leaf {
            name: cap(name.to_owned(), MAX_NAME_LEN),
            pred,
        }],
    }
}

/// The criteria a Locate request imposes: one per requested attribute instance, plus one per date
/// range. The tag Vendor Attribute (served by the tags index) and the unique identifier / state
/// (columns of `objects`) are not criteria. A Date at its largest value means "undefined" and is
/// ignored (KMIP 2.1 §6.1.28).
pub(crate) fn criteria(
    filter: &Attributes,
    vendor_id: &str,
    date_ranges: &[LocateDateRange],
) -> DbResult<Vec<Criterion>> {
    let mut filter = filter.clone();
    let tag_count = filter.get_tags(vendor_id).len();
    // The tags keep their own index.
    drop(filter.remove_vendor_attribute(vendor_id, VENDOR_ATTR_TAG));
    let rotate_name = filter.rotate_name.take();

    let mut criteria = Vec::new();
    for (name, date) in date_fields(&filter) {
        if let Some(date) = date.filter(|d| d.date() != Date::MAX) {
            let ts = date.unix_timestamp();
            criteria.push(single(name, Predicate::Range { min: ts, max: ts }));
        }
    }

    // Leaves of one requested structure instance must match one stored instance.
    let mut groups: BTreeMap<(String, i32), Vec<Leaf>> = BTreeMap::new();
    for entry in entries_without_dates(&filter)? {
        // `CertificateAttributes` has no optional field: a field left empty in the filter is not
        // specified, it must not require an empty field on the stored certificate.
        if entry.value.is_empty() && entry.name.starts_with("CertificateAttributes.") {
            continue;
        }
        let top = if entry.name.starts_with("Attribute:") {
            entry.name.clone()
        } else {
            entry
                .name
                .split_once('.')
                .map_or_else(|| entry.name.clone(), |(head, _)| head.to_owned())
        };
        groups.entry((top, entry.inst)).or_default().push(Leaf {
            pred: predicate(&entry),
            name: entry.name,
        });
    }
    // An attribute present with no value in it (an empty structure) would add no criterion and
    // match every object; an empty list is no filter.
    if let Value::Object(map) = serde_json::to_value(&filter)? {
        let empty = map.iter().find(|(key, value)| {
            !SKIPPED_KEYS.contains(&key.as_str())
                && !LOCATE_DATE_ATTRIBUTES.contains(&key.as_str())
                && !matches!(value, Value::Array(items) if items.is_empty())
                && !groups.keys().any(|(top, _)| top == *key)
        });
        if let Some((key, _)) = empty {
            return Err(DbError::InvalidRequest(format!(
                "Locate cannot filter on an empty {key}"
            )));
        }
    }
    criteria.extend(groups.into_values().map(|leaves| Criterion { leaves }));

    // A rotate name is persisted as a flat text; any other type is never stored.
    if let Some(rotate_name) = rotate_name {
        use cosmian_kmip::kmip_2_1::kmip_types::RotateNameType;
        let pred = if rotate_name.rotate_name_type == RotateNameType::UninterpretedTextString {
            rotate_name.value().map_or(Predicate::Exists, |v| {
                Predicate::Eq(cap(v.to_owned(), MAX_VALUE_LEN))
            })
        } else {
            Predicate::Never
        };
        criteria.push(single("RotateName", pred));
    }

    for range in date_ranges {
        let bound = |d: OffsetDateTime| {
            if d.date() == Date::MAX {
                i64::MAX
            } else {
                d.unix_timestamp()
            }
        };
        let (a, b) = (bound(range.start), bound(range.end));
        criteria.push(single(
            &range.attribute_name,
            Predicate::Range {
                min: a.min(b),
                max: a.max(b),
            },
        ));
    }

    let terms = tag_count + criteria.iter().map(|c| c.leaves.len()).sum::<usize>();
    if terms > MAX_LOCATE_LEAVES {
        // `InvalidRequest`, not a KMIP reason: the store boundary (`InterfaceError`) keeps only
        // this kind of client error, anything else reaches the client as a generic failure.
        return Err(DbError::InvalidRequest(format!(
            "Locate filters on {terms} tags and attribute values; the maximum is {MAX_LOCATE_LEAVES}"
        )));
    }
    Ok(criteria)
}

#[cfg(any(test, feature = "non-fips"))]
fn leaf_matches(entry: &IndexEntry, pred: &Predicate) -> bool {
    match pred {
        Predicate::Eq(v) => entry.value == *v,
        Predicate::Range { min, max } => entry.num.is_some_and(|n| *min <= n && n <= *max),
        Predicate::MaskAll(mask) => entry.num.is_some_and(|n| n & mask == *mask),
        Predicate::NumGe(x) => entry.num.is_some_and(|n| n >= *x),
        Predicate::Exists => true,
        Predicate::Never => false,
    }
}

/// Exact evaluation of `criteria` on the stored rows of one object. Same semantics as the SQL
/// generated for the SQL backends; used by Redis-Findex after its keyword search.
#[cfg(any(test, feature = "non-fips"))]
pub(crate) fn matches(entries: &BTreeSet<IndexEntry>, criteria: &[Criterion]) -> bool {
    criteria.iter().all(|criterion| {
        let Some(first) = criterion.leaves.first() else {
            return true;
        };
        entries
            .iter()
            .filter(|e| e.name == first.name && leaf_matches(e, &first.pred))
            .any(|anchor| {
                criterion.leaves.iter().skip(1).all(|leaf| {
                    entries.iter().any(|e| {
                        e.name == leaf.name && e.inst == anchor.inst && leaf_matches(e, &leaf.pred)
                    })
                })
            })
    })
}

#[cfg(test)]
mod tests {
    use cosmian_kmip::{
        kmip_0::kmip_types::CryptographicUsageMask,
        kmip_2_1::kmip_types::{Link, LinkType, LinkedObjectIdentifier, Name, NameType},
    };

    use super::*;

    fn ts(secs: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(secs).unwrap()
    }

    fn name(kind: NameType, value: &str) -> Name {
        Name {
            name_type: kind,
            name_value: value.to_owned(),
        }
    }

    fn vendor(attributes: &mut Attributes, vendor: &str, n: &str, v: VendorAttributeValue) {
        attributes.add_vendor_attribute(VendorAttribute {
            vendor_identification: vendor.to_owned(),
            attribute_name: n.to_owned(),
            attribute_value: v,
        });
    }

    fn row(entries: &BTreeSet<IndexEntry>, name: &str) -> Vec<(i32, String, Option<i64>)> {
        entries
            .iter()
            .filter(|e| e.name == name)
            .map(|e| (e.inst, e.value.clone(), e.num))
            .collect()
    }

    #[test]
    fn cap_hashes_long_reserved_and_space_padded_text() {
        let digest = |t: &str| format!("#{}", hex::encode(openssl::sha::sha256(t.as_bytes())));
        assert_eq!(cap("a".to_owned(), 3), "a");
        assert_eq!(cap(" a".to_owned(), 3), " a");
        assert_eq!(cap("a ".to_owned(), 3), digest("a "));
        assert_eq!(cap("#a".to_owned(), 3), digest("#a"));
        assert_eq!(cap("abcd".to_owned(), 3), digest("abcd"));
    }

    #[test]
    fn rows_of_a_mixed_attribute_set() {
        let mut a = Attributes {
            name: Some(vec![name(NameType::UninterpretedTextString, "n1")]),
            link: Some(vec![Link {
                link_type: LinkType::ParentLink,
                linked_object_identifier: LinkedObjectIdentifier::TextString("p".to_owned()),
            }]),
            activation_date: Some(ts(1000)),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            ..Attributes::default()
        };
        vendor(
            &mut a,
            "acme",
            "dept",
            VendorAttributeValue::TextString("fin".to_owned()),
        );
        let e = index_entries(&a).unwrap();
        assert_eq!(row(&e, "Name.NameValue"), vec![(0, "n1".to_owned(), None)]);
        assert_eq!(
            row(&e, "Name.NameType"),
            vec![(0, "UninterpretedTextString".to_owned(), None)]
        );
        assert_eq!(row(&e, "Link.LinkType").len(), 1);
        assert_eq!(
            row(&e, "ActivationDate"),
            vec![(0, "1000".to_owned(), Some(1000))]
        );
        assert_eq!(
            row(&e, "CryptographicUsageMask"),
            vec![(0, "12".to_owned(), Some(12))]
        );
        assert_eq!(
            row(&e, "Attribute:4:acme:dept"),
            vec![(0, "TextString:fin".to_owned(), None)]
        );
    }

    #[test]
    fn long_values_are_hashed_and_stay_distinct() {
        let long_a = "a".repeat(300);
        let long_b = format!("{}b", "a".repeat(299));
        let mut a = Attributes::default();
        vendor(
            &mut a,
            "acme",
            "k",
            VendorAttributeValue::TextString(long_a.clone()),
        );
        let stored = index_entries(&a).unwrap();
        let mut f = Attributes::default();
        vendor(
            &mut f,
            "acme",
            "k",
            VendorAttributeValue::TextString(long_a),
        );
        assert!(matches(&stored, &criteria(&f, "cosmian", &[]).unwrap()));
        let mut g = Attributes::default();
        vendor(
            &mut g,
            "acme",
            "k",
            VendorAttributeValue::TextString(long_b),
        );
        assert!(!matches(&stored, &criteria(&g, "cosmian", &[]).unwrap()));
        assert!(stored.iter().all(|e| e.value.len() <= MAX_VALUE_LEN));
    }

    #[test]
    fn vendor_integer_and_long_integer_differ() {
        let mut a = Attributes::default();
        vendor(&mut a, "acme", "n", VendorAttributeValue::LongInteger(5));
        let stored = index_entries(&a).unwrap();
        let mut f = Attributes::default();
        vendor(&mut f, "acme", "n", VendorAttributeValue::Integer(5));
        assert!(!matches(&stored, &criteria(&f, "cosmian", &[]).unwrap()));
    }

    #[test]
    fn name_leaves_must_match_the_same_instance() {
        let a = Attributes {
            name: Some(vec![
                name(NameType::URI, "n1"),
                name(NameType::UninterpretedTextString, "n2"),
            ]),
            ..Attributes::default()
        };
        let stored = index_entries(&a).unwrap();
        let wanted = |kind, value| Attributes {
            name: Some(vec![name(kind, value)]),
            ..Attributes::default()
        };
        let f = wanted(NameType::UninterpretedTextString, "n1");
        assert!(!matches(&stored, &criteria(&f, "cosmian", &[]).unwrap()));
        let f = wanted(NameType::URI, "n1");
        assert!(matches(&stored, &criteria(&f, "cosmian", &[]).unwrap()));
        let f = wanted(NameType::UninterpretedTextString, "n2");
        assert!(matches(&stored, &criteria(&f, "cosmian", &[]).unwrap()));
    }

    /// Application Specific Information is multi-instance (KMIP 2.1 §4.4): one instance keeps
    /// the `inst` 0 rows of the single object earlier releases stored, and each requested
    /// instance must match one stored instance with all its leaves.
    #[test]
    fn application_specific_information_instances() {
        use cosmian_kmip::kmip_0::kmip_types::ApplicationSpecificInformation;
        let asi = |namespace: &str, data: &str| ApplicationSpecificInformation {
            application_namespace: namespace.to_owned(),
            application_data: Some(data.to_owned()),
        };
        let with = |instances: Vec<ApplicationSpecificInformation>| Attributes {
            application_specific_information: Some(instances),
            ..Attributes::default()
        };
        let one = index_entries(&with(vec![asi("ns-a", "a")])).unwrap();
        assert_eq!(
            row(&one, "ApplicationSpecificInformation.ApplicationNamespace"),
            vec![(0, "ns-a".to_owned(), None)]
        );
        let stored = index_entries(&with(vec![asi("ns-a", "a"), asi("ns-b", "b")])).unwrap();
        assert_eq!(
            row(
                &stored,
                "ApplicationSpecificInformation.ApplicationNamespace"
            ),
            vec![(0, "ns-a".to_owned(), None), (1, "ns-b".to_owned(), None)]
        );
        let found = |f: Vec<ApplicationSpecificInformation>| {
            matches(&stored, &criteria(&with(f), "cosmian", &[]).unwrap())
        };
        assert!(found(vec![asi("ns-b", "b")]));
        assert!(found(vec![asi("ns-b", "b"), asi("ns-a", "a")]));
        assert!(!found(vec![asi("ns-a", "b")]));
        assert!(!found(vec![asi("ns-a", "a"), asi("ns-c", "c")]));
    }

    #[test]
    fn usage_mask_matches_requested_bits() {
        let a = Attributes {
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            ..Attributes::default()
        };
        let stored = index_entries(&a).unwrap();
        let wanted = |mask| {
            criteria(
                &Attributes {
                    cryptographic_usage_mask: Some(mask),
                    ..Attributes::default()
                },
                "cosmian",
                &[],
            )
            .unwrap()
        };
        assert!(matches(&stored, &wanted(CryptographicUsageMask::Encrypt)));
        assert!(matches(
            &stored,
            &wanted(CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt)
        ));
        assert!(!matches(
            &stored,
            &wanted(CryptographicUsageMask::Encrypt | CryptographicUsageMask::Sign)
        ));
    }

    #[test]
    fn date_range_is_inclusive_and_max_date_is_ignored() {
        let a = Attributes {
            activation_date: Some(ts(1000)),
            ..Attributes::default()
        };
        let stored = index_entries(&a).unwrap();
        let range = |start, end| LocateDateRange {
            attribute_name: "ActivationDate".to_owned(),
            start: ts(start),
            end: ts(end),
        };
        let m = |r: LocateDateRange| {
            matches(
                &stored,
                &criteria(&Attributes::default(), "cosmian", &[r]).unwrap(),
            )
        };
        assert!(m(range(1000, 2000)));
        assert!(m(range(0, 1000)));
        assert!(m(range(2000, 0)));
        assert!(!m(range(1001, 2000)));
        assert!(!m(range(0, 999)));
        let max = OffsetDateTime::new_utc(Date::MAX, time::Time::MIDNIGHT);
        assert!(m(LocateDateRange {
            attribute_name: "ActivationDate".to_owned(),
            start: ts(500),
            end: max,
        }));
        // single Date at its largest value means undefined: not a criterion
        let f = Attributes {
            activation_date: Some(max),
            ..Attributes::default()
        };
        assert_eq!(criteria(&f, "cosmian", &[]).unwrap().len(), 0);
        // single Date: equality
        let f = Attributes {
            activation_date: Some(ts(1001)),
            ..Attributes::default()
        };
        assert!(!matches(&stored, &criteria(&f, "cosmian", &[]).unwrap()));
    }

    #[test]
    fn tags_unique_identifier_and_state_are_not_criteria() {
        let mut f = Attributes::default();
        f.set_tags("cosmian", ["t"]).unwrap();
        assert_eq!(criteria(&f, "cosmian", &[]).unwrap().len(), 0);
    }

    #[test]
    fn a_filter_beyond_the_leaf_cap_is_refused() {
        let filter = |n: usize| {
            let mut f = Attributes::default();
            for i in 0..n {
                vendor(
                    &mut f,
                    "acme",
                    &format!("k{i}"),
                    VendorAttributeValue::TextString("v".to_owned()),
                );
            }
            f
        };
        assert_eq!(
            criteria(&filter(MAX_LOCATE_LEAVES), "cosmian", &[])
                .unwrap()
                .len(),
            MAX_LOCATE_LEAVES
        );
        let err = criteria(&filter(MAX_LOCATE_LEAVES + 1), "cosmian", &[]).unwrap_err();
        assert!(matches!(err, DbError::InvalidRequest(_)), "{err}");
    }

    #[test]
    fn tags_and_attribute_values_share_the_cap() {
        let filter = |tags: usize, values: usize| {
            let mut f = Attributes::default();
            f.set_tags("cosmian", (0..tags).map(|i| format!("t{i}")))
                .unwrap();
            for i in 0..values {
                vendor(
                    &mut f,
                    "acme",
                    &format!("k{i}"),
                    VendorAttributeValue::TextString("v".to_owned()),
                );
            }
            f
        };
        criteria(&filter(20, MAX_LOCATE_LEAVES - 20), "cosmian", &[]).unwrap();
        let err = criteria(&filter(20, MAX_LOCATE_LEAVES - 19), "cosmian", &[]).unwrap_err();
        assert!(matches!(err, DbError::InvalidRequest(_)), "{err}");
    }

    /// An attribute sent with no value in it (an empty structure) would add no criterion and
    /// match every object: it is refused (KMIP 2.1 §6.1.28, #1680). An empty list is no filter.
    #[test]
    fn an_attribute_without_value_is_refused() {
        use cosmian_kmip::ttlv::{TTLV, TTLValue, from_ttlv};
        let empty = |tag: &'static str| TTLV {
            tag: "Attributes".into(),
            value: TTLValue::Structure(vec![TTLV {
                tag: tag.into(),
                value: TTLValue::Structure(vec![]),
            }]),
        };
        for tag in ["CryptographicParameters", "CryptographicDomainParameters"] {
            let filter: Attributes = from_ttlv(&empty(tag)).unwrap();
            assert_ne!(filter, Attributes::default(), "{tag} is decoded");
            assert!(
                matches!(criteria(&filter, "cosmian", &[]), Err(DbError::InvalidRequest(msg)) if msg.contains(tag)),
                "an empty {tag} must be refused"
            );
        }
        let filter = Attributes {
            name: Some(vec![]),
            ..Attributes::default()
        };
        assert_eq!(criteria(&filter, "cosmian", &[]).unwrap().len(), 0);
    }

    /// A subject CN is the one field set; the 23 other fields of `CertificateAttributes` are empty
    /// strings, not criteria: they would reject every certificate that has an O, an issuer, ...
    #[test]
    fn unset_certificate_attribute_fields_are_not_criteria() {
        use cosmian_kmip::kmip_2_1::kmip_types::CertificateAttributes;
        let parse = |s: &str| CertificateAttributes::parse_subject_line(s).unwrap();
        let filter = Attributes {
            certificate_attributes: Some(Box::new(parse("CN=x"))),
            ..Attributes::default()
        };
        let criteria = criteria(&filter, "cosmian", &[]).unwrap();
        assert_eq!(criteria.len(), 1);
        assert_eq!(criteria[0].leaves.len(), 1);

        let stored = Attributes {
            certificate_attributes: Some(Box::new(parse("CN=x,O=acme,C=FR"))),
            ..Attributes::default()
        };
        assert!(matches(&index_entries(&stored).unwrap(), &criteria));
        let other = Attributes {
            certificate_attributes: Some(Box::new(parse("CN=y,O=acme"))),
            ..Attributes::default()
        };
        assert!(!matches(&index_entries(&other).unwrap(), &criteria));
    }

    /// `Attributes` built from every listed field, and the number of fields listed.
    macro_rules! all_fields {
        ($($field:ident: $value:expr),* $(,)?) => {
            (Attributes { $($field: $value),* }, [$(stringify!($field)),*].len())
        };
    }

    /// Every field of `Attributes`, set, and their count. No `..Default::default()`: a new field
    /// does not compile until it is added here, and then `every_attribute_is_a_locate_criterion`
    /// checks that Locate filters on it.
    fn every_attribute() -> (Attributes, usize) {
        use cosmian_kmip::{
            kmip_0::kmip_types::{
                AlternativeName, AlternativeNameType, ApplicationSpecificInformation,
                CertificateType, HashingAlgorithm, KeyValueLocation, KeyValueLocationType,
                RNGAlgorithm, RevocationReason, RevocationReasonCode, State,
                X509CertificateIdentifier,
            },
            kmip_2_1::{
                kmip_objects::ObjectType,
                kmip_types::{
                    CertificateAttributes, CryptographicAlgorithm, CryptographicDomainParameters,
                    CryptographicParameters, Digest, DigitalSignatureAlgorithm, KeyFormatType,
                    NistKeyType, ObjectGroupMember, OpaqueDataType, ProtectionLevel,
                    ProtectionStorageMasks, RandomNumberGenerator, RecommendedCurve, RotateName,
                    RotateNameType, UniqueIdentifier, UsageLimits, UsageLimitsUnit,
                },
            },
            ttlv::Interval,
        };
        let mut vendor_attributes = Attributes::default();
        vendor_attributes.set_tags("cosmian", ["t"]).unwrap();
        vendor(
            &mut vendor_attributes,
            "acme",
            "dept",
            VendorAttributeValue::TextString("fin".to_owned()),
        );
        let (attributes, count) = all_fields! {
            activation_date: Some(ts(1)),
            alternative_name: Some(AlternativeName {
                alternative_name_type: AlternativeNameType::URI,
                alternative_name_value: "urn:x".to_owned(),
            }),
            always_sensitive: Some(true),
            application_specific_information: Some(vec![ApplicationSpecificInformation {
                application_namespace: "ns".to_owned(),
                application_data: Some("data".to_owned()),
            }]),
            archive_date: Some(ts(2)),
            attribute_index: Some(1),
            certificate_attributes: Some(Box::new(
                CertificateAttributes::parse_subject_line("CN=x").unwrap(),
            )),
            certificate_issuer_c: Some("FR".to_owned()),
            certificate_issuer_cn: Some("issuer".to_owned()),
            certificate_issuer_dc: Some("example".to_owned()),
            certificate_issuer_dn_qualifier: Some("dnq".to_owned()),
            certificate_issuer_email: Some("ca@example.com".to_owned()),
            certificate_issuer_l: Some("Paris".to_owned()),
            certificate_issuer_o: Some("ca-org".to_owned()),
            certificate_issuer_ou: Some("ca-unit".to_owned()),
            certificate_issuer_serial_number: Some("1".to_owned()),
            certificate_issuer_st: Some("IDF".to_owned()),
            certificate_issuer_title: Some("ca-title".to_owned()),
            certificate_issuer_uid: Some("ca-uid".to_owned()),
            certificate_subject_c: Some("DE".to_owned()),
            certificate_subject_cn: Some("subject".to_owned()),
            certificate_subject_dc: Some("acme".to_owned()),
            certificate_subject_dn_qualifier: Some("sdnq".to_owned()),
            certificate_subject_email: Some("me@acme.com".to_owned()),
            certificate_subject_l: Some("Berlin".to_owned()),
            certificate_subject_o: Some("acme".to_owned()),
            certificate_subject_ou: Some("unit".to_owned()),
            certificate_subject_serial_number: Some("2".to_owned()),
            certificate_subject_st: Some("BE".to_owned()),
            certificate_subject_title: Some("title".to_owned()),
            certificate_subject_uid: Some("uid".to_owned()),
            certificate_type: Some(CertificateType::X509),
            certificate_length: Some(1024),
            comment: Some("comment".to_owned()),
            compromise_date: Some(ts(3)),
            compromise_occurrence_date: Some(ts(4)),
            contact_information: Some("contact".to_owned()),
            critical: Some(true),
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_domain_parameters: Some(CryptographicDomainParameters {
                qlength: Some(256),
                recommended_curve: Some(RecommendedCurve::P256),
            }),
            cryptographic_length: Some(256),
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            }),
            cryptographic_usage_mask: Some(CryptographicUsageMask::Encrypt),
            deactivation_date: Some(ts(5)),
            description: Some("description".to_owned()),
            destroy_date: Some(ts(6)),
            digest: Some(vec![Digest {
                hashing_algorithm: HashingAlgorithm::SHA256,
                digest_value: Some(vec![1, 2, 3]),
                key_format_type: Some(KeyFormatType::Raw),
            }]),
            digital_signature_algorithm: Some(DigitalSignatureAlgorithm::SHA256WithRSAEncryption),
            extractable: Some(false),
            fresh: Some(true),
            initial_date: Some(ts(7)),
            key_format_type: Some(KeyFormatType::Raw),
            key_value_location: Some(KeyValueLocation {
                key_value_location_value: "vault".to_owned(),
                key_value_location_type: KeyValueLocationType::URI,
            }),
            key_value_present: Some(true),
            last_change_date: Some(ts(8)),
            lease_time: Some(Interval(60)),
            link: Some(vec![Link {
                link_type: LinkType::ParentLink,
                linked_object_identifier: LinkedObjectIdentifier::TextString("p".to_owned()),
            }]),
            name: Some(vec![name(NameType::UninterpretedTextString, "n")]),
            never_extractable: Some(true),
            nist_key_type: Some(NistKeyType::PrivateSignatureKey),
            object_group: Some("group".to_owned()),
            object_group_member: Some(ObjectGroupMember::Group_Member_Fresh),
            object_type: Some(ObjectType::SymmetricKey),
            opaque_data_type: Some(OpaqueDataType::Unknown),
            original_creation_date: Some(ts(9)),
            pkcs_12_friendly_name: Some("friendly".to_owned()),
            process_start_date: Some(ts(10)),
            protect_stop_date: Some(ts(11)),
            protection_level: Some(ProtectionLevel::High),
            protection_period: Some(3600),
            protection_storage_masks: Some(ProtectionStorageMasks::Software),
            quantum_safe: Some(true),
            random_number_generator: Some(RandomNumberGenerator {
                rng_algorithm: RNGAlgorithm::DRBG,
                cryptographic_algorithm: None,
                cryptographic_length: None,
                hashing_algorithm: None,
                drbg_algorithm: None,
                recommended_curve: None,
                fips186_variation: None,
                prediction_resistance: None,
            }),
            revocation_reason: Some(RevocationReason {
                revocation_reason_code: RevocationReasonCode::Superseded,
                revocation_message: None,
            }),
            rotate_automatic: Some(true),
            rotate_date: Some(ts(12)),
            rotate_generation: Some(2),
            rotate_interval: Some(86_400),
            rotate_latest: Some(true),
            rotate_name: Some(RotateName {
                rotate_name_value: Some("keyset".to_owned()),
                rotate_name_type: RotateNameType::UninterpretedTextString,
            }),
            rotate_offset: Some(60),
            sensitive: Some(true),
            short_unique_identifier: Some("ab".repeat(32)),
            state: Some(State::Active),
            unique_identifier: Some(UniqueIdentifier::TextString("uid".to_owned())),
            usage_limits: Some(UsageLimits {
                usage_limits_unit: UsageLimitsUnit::Object,
                usage_limits_count: Some(5),
                usage_limits_total: 10,
            }),
            vendor_attributes: vendor_attributes.vendor_attributes,
            x_509_certificate_identifier: Some(X509CertificateIdentifier {
                issuer_distinguished_name: vec![0x30, 0],
                certificate_serial_number: vec![1],
            }),
            x_509_certificate_issuer: Some("CN=issuer".to_owned()),
            x_509_certificate_subject: Some("CN=subject".to_owned()),
            // Response-only KMIP 2.1 §4.62/§4.63 Structures: never deserialized nor stored, and
            // they share the tag of the Text String form, so they are left out (not counted).
            x_509_certificate_issuer_structure: None,
            x_509_certificate_subject_structure: None,
        };
        (attributes, count - 2)
    }

    /// Locate refuses a filter tag that is not an `Attributes` field (#1680): the tag every
    /// attribute gets back from binary TTLV must be one of those names.
    #[test]
    fn every_attribute_is_a_known_locate_filter_tag() {
        use cosmian_kmip::ttlv::{KmipFlavor, TTLV, TTLValue, to_ttlv};

        let (full, fields) = every_attribute();
        let TTLValue::Structure(children) = to_ttlv(&full).unwrap().value else {
            panic!("Attributes must serialize to a structure");
        };
        // Only the tags travel: a Text String stands in for each value. Vendor extension fields
        // with no KMIP 2.1 tag (`AttributeIndex`, `Critical`) cannot be sent in binary TTLV.
        let children: Vec<TTLV> = children
            .into_iter()
            .map(|child| TTLV {
                tag: child.tag,
                value: TTLValue::TextString(String::new()),
            })
            .filter(|child| child.to_bytes(KmipFlavor::Kmip2).is_ok())
            .collect();
        assert!(children.len() > fields / 2, "too few attributes have a tag");
        let sent = children.len();
        let tags_only = TTLV {
            tag: "Attributes".into(),
            value: TTLValue::Structure(children),
        };
        let bytes = tags_only.to_bytes(KmipFlavor::Kmip2).unwrap();
        let TTLValue::Structure(decoded) =
            TTLV::from_bytes(&bytes, KmipFlavor::Kmip2).unwrap().value
        else {
            panic!("Attributes must decode to a structure");
        };
        assert_eq!(decoded.len(), sent);
        for child in decoded {
            assert!(
                Attributes::field_names().contains(&&*child.tag),
                "binary tag {} is not an Attributes field name",
                child.tag
            );
        }
    }

    /// KMIP 2.1 §6.1.28: "Returned objects SHALL match all of the attributes in the request".
    /// Each attribute, alone in a filter, must be a criterion that its holder matches and an
    /// object without it does not; the skipped keys are filtered outside the index (`objects.id`,
    /// `objects.state`, and the tags table or Findex tag keywords for the tag Vendor Attribute).
    #[test]
    fn every_attribute_is_a_locate_criterion() {
        let (full, fields) = every_attribute();
        let stored = index_entries(&full).unwrap();
        let Value::Object(map) = serde_json::to_value(&full).unwrap() else {
            panic!("Attributes must serialize to a JSON object");
        };
        // A field that is not serialized is not persisted either, so it could never be matched.
        assert_eq!(map.len(), fields, "an Attributes field is not serialized");
        for (key, value) in map {
            let only: Attributes =
                serde_json::from_value(serde_json::json!({ key.as_str(): value })).unwrap();
            let criteria = criteria(&only, "cosmian", &[]).unwrap();
            if key == "UniqueIdentifier" || key == "State" {
                assert!(SKIPPED_KEYS.contains(&key.as_str()));
                assert!(criteria.is_empty(), "{key} is filtered by its own column");
                continue;
            }
            assert!(!criteria.is_empty(), "Locate ignores {key}");
            assert!(matches(&stored, &criteria), "{key} does not match itself");
            assert!(
                !matches(&BTreeSet::new(), &criteria),
                "{key} matches an object without it"
            );
        }
    }
}
