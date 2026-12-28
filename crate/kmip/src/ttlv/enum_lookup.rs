use std::{collections::HashMap, str::FromStr, sync::LazyLock};

use strum::IntoEnumIterator;

use crate::{
    kmip_0::kmip_types as k0,
    kmip_1_4::kmip_types as k14,
    kmip_2_1::{kmip_objects as k21_obj, kmip_operations as k21_ops, kmip_types as k21},
};

/// Look up the numeric KMIP code for a textual enumeration variant name.
///
/// Returns `(code, canonical_name)` if the name is known, or `None` otherwise.
/// This table covers all enumeration values used by the KMIP 1.4 and 2.1 specs
/// that appear in test vectors and integration payloads.
///
/// This function is shared between the XML deserializer and the
/// `TTLV::resolve_enumeration_values()` method so that JSON-originated TTLV
/// trees can be reliably serialized to binary TTLV.
#[must_use]
pub fn lookup_enum_code(name: &str) -> Option<(u32, &'static str)> {
    let key = name.replace('-', "_");
    FORWARD_TABLE.get(key.as_str()).copied().or_else(|| {
        if !key.contains("V1_") && !key.contains("LOS_1") {
            return None;
        }
        // KMIP 1.x Profile Name, XML spelling of the spec text: "Baseline Server TLS v1.2
        // KMIP v1.2" -> "BaselineServerTLSV1_2KMIPV1_2" (library: "BaselineServerTLSv12KMIPv12"),
        // "Suite B minLOS_128 ..." -> "SuiteBMinLOS_128..." (library: "SuiteBMinLOS128...").
        let key = key
            .replace("KMIPV1_", "KMIPv1")
            .replace("TLSV1_2", "TLSv12")
            .replace("LOS_1", "LOS1");
        FORWARD_TABLE.get(key.as_str()).copied()
    })
}

/// Tag-aware enum code lookup. When a TTLV tag is known (e.g.
///
/// `"HashingAlgorithm"`), this function intercepts the small set of variant
/// names that collide across enums before falling through to the global table.
///
/// The only actual collision is the SHA3 family (`SHA3224`/`SHA3_224`, ...):
/// these names appear in both `HashingAlgorithm` and `CryptographicAlgorithm`
/// with **different** numeric codes. The global [`FORWARD_TABLE`] resolves them
/// to `CryptographicAlgorithm` codes (inserted first); when the TTLV tag is
/// `HashingAlgorithm` or `MaskGeneratorHashingAlgorithm` the name is resolved
/// by `HashingAlgorithm` itself.
#[must_use]
pub fn lookup_enum_code_for_tag(name: &str, tag: &str) -> Option<(u32, &'static str)> {
    if matches!(tag, "HashingAlgorithm" | "MaskGeneratorHashingAlgorithm")
        && let Ok(hash) = k0::HashingAlgorithm::from_str(name)
    {
        return Some((u32::from(hash), hash.into()));
    }
    lookup_enum_code(name)
}

/// Reverse look up: given a numeric KMIP enumeration code, return the
/// canonical textual name if known.
///
/// Because different KMIP enumerations may share the same numeric
/// code (e.g. `Create` and `Certificate` are both `0x01` in different
/// contexts), the caller should use this only when a unique resolution is
/// acceptable (response display / test assertions).
#[must_use]
pub fn lookup_enum_name(code: u32) -> Option<&'static str> {
    REVERSE_TABLE.get(&code).copied()
}

/// KMIP Profiles 2.1 §5.5.1.1 name of the enumeration value `code` carried by the TTLV tag
/// `tag` (e.g. `PaddingMethod` `0x08` → `PKCS1V1_5`), `None` when the tag is not an
/// enumeration the library knows or the value is not one of its variants.
#[must_use]
pub fn lookup_normalized_name(tag: &str, code: u32) -> Option<&'static str> {
    NORMALIZED_TABLE.get(tag)?.get(&code).copied()
}

/// KMIP Profiles 2.1 §5.5.1.1 name of the TTLV tag the server names `tag`, `None` when they
/// are the same or the tag is unknown (e.g. `PKCS12FriendlyName` → `PKCS_12FriendlyName`).
#[must_use]
pub fn lookup_normalized_tag(tag: &str) -> Option<&'static str> {
    NORMALIZED_TAGS.get(tag).copied()
}

// ─── Table construction macros ───────────────────────────────────────────────

/// Insert all variants of one or more enums into the forward table, and queue their
/// `#[strum]` names (e.g. the KMIP Profiles 2.1 §5.5.1.1 spelling `SHA_256`) in `$aliases`,
/// inserted once every canonical name is in.
/// Uses `or_insert` so the first-inserted entry wins for duplicate names.
macro_rules! insert_forward {
    ($map:expr, $aliases:expr, $($enum_type:ty),+ $(,)?) => {
        $(
            for variant in <$enum_type>::iter() {
                let name: &'static str = variant.into();
                let code = u32::from(variant);
                $map.entry(name).or_insert((code, name));
            }
            for &(variant, alias) in <$enum_type>::KMIP_NAME_ALIASES {
                $aliases.push((alias, (u32::from(variant), variant.into())));
            }
        )+
    };
}

/// Insert all variants of one or more enums into the reverse table.
/// Uses plain `insert` so the last-inserted entry wins for duplicate codes.
macro_rules! insert_reverse {
    ($map:expr, $($enum_type:ty),+ $(,)?) => {
        $(
            for variant in <$enum_type>::iter() {
                let name: &'static str = variant.into();
                let code = u32::from(variant);
                $map.insert(code, name);
            }
        )+
    };
}

/// Insert, under each TTLV tag, the KMIP Profiles name of every variant of its enumeration:
/// the first `#[strum]` name other than the variant's own (persisted) name and the legacy
/// spellings, else the variant's own name.
macro_rules! insert_normalized {
    ($map:expr, $($tag:literal => $enum_type:ty),+ $(,)?) => {
        $(
            let names = $map.entry($tag).or_default();
            for variant in <$enum_type>::iter() {
                names.insert(u32::from(variant), variant.into());
            }
            // reversed: the first qualifying name is inserted last and wins
            for &(variant, alias) in <$enum_type>::KMIP_NAME_ALIASES.iter().rev() {
                let own: &'static str = variant.into();
                if alias != own && !LEGACY_NAMES.contains(&alias) {
                    names.insert(u32::from(variant), alias);
                }
            }
        )+
    };
}

/// `#[strum]` names that are not KMIP Profiles names: earlier releases persisted them (or
/// took them from a misread spec table), and they are still decoded. Checked against the
/// KMIP 2.1 spec tables by `normalize_enumerations_uses_kmip_2_1_spec_names`.
const LEGACY_NAMES: &[&str] = &[
    // AlternativeNameType
    "X500DirectoryName",
    // CryptographicAlgorithm
    "Page166Of230McEliece",
    // KeyValueLocationType
    "Unspecified",
    "OnPremise",
    "OffPremise",
    "OnPremiseOffPremise",
    // NistKeyType
    "AESP1",
    "AESP2",
    "AESP3",
    "AESP4",
    "AESP5",
    "TDES2",
    "TDES3",
    "DESRW128",
    "DESRW192",
    "DESRW256",
    "HMACSHA1",
    "HMACSHA224",
    "HMACSHA256",
    "HMACSHA384",
    "HMACSHA512",
    // ProfileName
    "OpaqueMangedObjectStoreClient",
    "OpaqueMangedObjectStoreServer",
    // ShreddingAlgorithm
    "Unsupervised",
    // UnwrapMode
    "UsingWrappingKey",
    "UsingTransportKey",
    // UsageLimitsUnit
    "Block",
    "Operation",
];

// ─── Forward table ───────────────────────────────────────────────────────────

/// Forward mapping: textual name → (numeric code, canonical name).
///
/// Built once by iterating all KMIP enum variants (via strum `IntoEnumIterator`)
/// in priority order: KMIP 2.1 → 1.4 → 0. First insertion wins for shared names.
/// Additional aliases for alternative name forms (e.g. `PKCS_1` → `PKCS1`) are
/// appended after the canonical entries.
static FORWARD_TABLE: LazyLock<HashMap<&'static str, (u32, &'static str)>> = LazyLock::new(|| {
    let mut map: HashMap<&'static str, (u32, &'static str)> = HashMap::with_capacity(1024);
    let mut enum_aliases: Vec<(&'static str, (u32, &'static str))> = Vec::with_capacity(512);

    // ── KMIP 2.1 types (highest priority) ────────────────────────────────
    insert_forward!(
        map,
        enum_aliases,
        k21::OperationEnumeration,
        k21_obj::ObjectType,
        k21::KeyFormatType,
        k21::CryptographicAlgorithm,
        k21::DigitalSignatureAlgorithm,
        k21::RecommendedCurve,
        k21::QueryFunction,
        k21::ValidityIndicator,
        k21::ProtectionLevel,
        k21::LinkType,
        k21::NameType,
        k21::RotateNameType,
        k21::BatchErrorContinuationOption,
        k21::UsageLimitsUnit,
        k21::DerivationMethod,
        k21::WrappingMethod,
        k21::EncodingOption,
        k21_ops::PKCS11Function,
        k21_ops::PKCS11ReturnCode,
        k21::Tag,
        k21::SplitKeyMethod,
        k21::RNGMode,
        k21::ClientRegistrationMethod,
        k21::ProfileName,
        k21::AdjustmentType,
    );

    #[cfg(feature = "interop")]
    insert_forward!(map, enum_aliases, k21_ops::InteropFunction);

    // ── KMIP 1.4 types ───────────────────────────────────────────────────
    // ResultReason maps PascalCase names → ErrorReason underscore canonical names.
    // This is needed because downstream deserialization expects ErrorReason format.
    for variant in k14::ResultReason::iter() {
        let pascal_name: &'static str = variant.into();
        let code = u32::from(variant);
        // Find the matching ErrorReason variant by code to get the underscore name
        if let Some(er_variant) = k0::ErrorReason::from_repr(code) {
            let er_name: &'static str = er_variant.into();
            map.entry(pascal_name).or_insert((code, er_name));
        } else {
            map.entry(pascal_name).or_insert((code, pascal_name));
        }
    }
    insert_forward!(
        map,
        enum_aliases,
        k14::KeyFormatType,
        k14::WrappingMethod,
        k14::EncodingOption,
        k14::RecommendedCurve,
        k14::ObjectType,
        k14::CryptographicAlgorithm,
        k14::PutFunction,
        k14::ProfileName,
    );

    // ── KMIP 0 (base) types ──────────────────────────────────────────────
    insert_forward!(
        map,
        enum_aliases,
        k0::ResultStatusEnumeration,
        k0::BlockCipherMode,
        k0::PaddingMethod,
        k0::HashingAlgorithm,
        k0::RevocationReasonCode,
        k0::State,
        k0::SecretDataType,
        k0::CredentialType,
        k0::KeyRoleType,
        k0::CertificateType,
        k0::MaskGenerator,
        k0::RNGAlgorithm,
        k0::KeyWrapType,
        k0::DRBGAlgorithm,
        k0::FIPS186Variation,
        k0::ValidationAuthorityType,
        k0::ValidationType,
        k0::UnwrapMode,
        k0::DestroyAction,
        k0::ShreddingAlgorithm,
        k0::AlternativeNameType,
    );

    // ── Enumerations no name above collides with (lowest priority) ───────
    insert_forward!(
        map,
        enum_aliases,
        k21::KeyCompressionType,
        k21::CertificateRequestType,
        k21::ObjectGroupMember,
        k21::OpaqueDataType,
        k21::UniqueIdentifierEnumeration,
        k21::NistKeyType,
        k21::ItemType,
        k14::CancellationResult,
        k0::TicketType,
        k0::AsynchronousIndicator,
        k0::AttestationType,
        k0::KeyValueLocationType,
    );

    // ErrorReason: insert underscore canonical names AND PascalCase aliases.
    // XML test vectors use PascalCase (e.g. "WrongKeyLifecycleState") while
    // the Rust variants use underscores (e.g. "Wrong_Key_Lifecycle_State").
    for variant in k0::ErrorReason::iter() {
        let name: &'static str = variant.into();
        let code = u32::from(variant);
        map.entry(name).or_insert((code, name));
        // Generate PascalCase form by removing underscores
        let pascal: String = name.replace('_', "");
        if pascal != name {
            let pascal_static: &'static str = Box::leak(pascal.into_boxed_str());
            map.entry(pascal_static).or_insert((code, name));
        }
    }

    for (alias, entry) in enum_aliases {
        map.entry(alias).or_insert(entry);
    }

    // ── Aliases ──────────────────────────────────────────────────────────
    // Other name forms used in test vectors and XML payloads (the KMIP Profiles
    // spellings come from the enums' `#[strum]` names above).
    // Each (alias, canonical) maps the alias to the same (code, name) entry.
    let aliases: &[(&str, &str)] = &[
        // CryptographicAlgorithm
        ("3DES", "THREE_DES"),
        // ResultStatusEnumeration
        ("Pending", "OperationPending"),
        ("Undo", "OperationUndone"),
        // RNGAlgorithm
        ("ANSI_X9_31", "ANSI_X931"),
        ("FIPS_186_2", "FIPS186_2"),
        ("ANSI_X9_62", "ANSI_X962"),
        // RevocationReasonCode / RNGAlgorithm (shared "Unspecified" name)
        ("UNSPECIFIED_RNG", "Unspecified"),
        ("RNG_Unspecified", "Unspecified"),
        // BlockCipherMode: spelling accepted before the KMIP Profiles `X9_102AESKW` (kept
        // so input stays backward compatible)
        ("X9_102_AESKW", "X9102AESKW"),
        ("X9_102_TDKW", "X9102TDKW"),
        ("X9_102_AKW1", "X9102AKW1"),
        ("X9_102_AKW2", "X9102AKW2"),
        // PaddingMethod
        ("PKCS1v1_5", "PKCS1v15"),
        // CertificateAttributes fields: PascalCase serde renames produce
        // lowercase second letter for two-letter abbreviations (e.g. "Cn"),
        // but the Tag enum uses all-caps ("CN"). Add aliases so the
        // binary TTLV serializer's write_tag fallback can resolve them.
        ("CertificateSubjectCn", "CertificateSubjectCN"),
        ("CertificateSubjectOu", "CertificateSubjectOU"),
        ("CertificateSubjectSt", "CertificateSubjectST"),
        ("CertificateSubjectDc", "CertificateSubjectDC"),
        ("CertificateSubjectUid", "CertificateSubjectUID"),
        (
            "CertificateSubjectDnQualifier",
            "CertificateSubjectDNQualifier",
        ),
        ("CertificateIssuerCn", "CertificateIssuerCN"),
        ("CertificateIssuerOu", "CertificateIssuerOU"),
        ("CertificateIssuerSt", "CertificateIssuerST"),
        ("CertificateIssuerDc", "CertificateIssuerDC"),
        ("CertificateIssuerUid", "CertificateIssuerUID"),
        (
            "CertificateIssuerDnQualifier",
            "CertificateIssuerDNQualifier",
        ),
    ];
    for &(alias, canonical) in aliases {
        if let Some(&entry) = map.get(canonical) {
            map.entry(alias).or_insert(entry);
        }
    }

    map
});

// ─── Reverse table ───────────────────────────────────────────────────────────

/// Reverse mapping: numeric code → canonical name.
///
/// Built once by iterating all KMIP enum variants. Because different enumerations
/// share codes (e.g. `Create` and `Certificate` are both `0x01`), last-write-wins
/// determines which name is returned. The insertion order is chosen so that the
/// most commonly expected name for display appears last (`kmip_2_1` > `kmip_1_4` > `kmip_0`).
static REVERSE_TABLE: LazyLock<HashMap<u32, &'static str>> = LazyLock::new(|| {
    let mut map: HashMap<u32, &'static str> = HashMap::with_capacity(512);

    // Insert in ascending priority — last write wins.
    // kmip_0 first (lowest priority for shared codes).
    insert_reverse!(
        map,
        k0::ResultStatusEnumeration,
        k0::ErrorReason,
        k0::BlockCipherMode,
        k0::PaddingMethod,
        k0::HashingAlgorithm,
        k0::RevocationReasonCode,
        k0::State,
        k0::SecretDataType,
        k0::CredentialType,
        k0::KeyRoleType,
        k0::CertificateType,
        k0::MaskGenerator,
        k0::RNGAlgorithm,
    );

    // kmip_1_4 (medium priority).
    insert_reverse!(
        map,
        k14::ResultReason,
        k14::KeyFormatType,
        k14::WrappingMethod,
        k14::EncodingOption,
        k14::RecommendedCurve,
    );

    // kmip_2_1 (highest priority — preferred display names).
    insert_reverse!(
        map,
        k21::OperationEnumeration,
        k21_obj::ObjectType,
        k21::KeyFormatType,
        k21::CryptographicAlgorithm,
        k21::DigitalSignatureAlgorithm,
        k21::RecommendedCurve,
        k21::QueryFunction,
        k21::ValidityIndicator,
        k21::ProtectionLevel,
        k21::LinkType,
        k21::NameType,
        k21::RotateNameType,
        k21::BatchErrorContinuationOption,
        k21::UsageLimitsUnit,
        k21::DerivationMethod,
        k21::WrappingMethod,
        k21::EncodingOption,
        k21_ops::PKCS11Function,
        k21_ops::PKCS11ReturnCode,
    );

    #[cfg(feature = "interop")]
    insert_reverse!(map, k21_ops::InteropFunction);

    map
});

// ─── Normalized names ────────────────────────────────────────────────────────

/// Server tag name → §5.5.1.1 name, for the tags where they differ. A server name is a `Tag`
/// name, or a forward-table alias the binary serializer resolves to a tag (the `PascalCase`
/// `CertificateSubjectCn` of `CertificateAttributes`); either takes the `Tag` enumeration's
/// normalized name, checked against the KMIP 2.1 Tag table like every other enumeration.
static NORMALIZED_TAGS: LazyLock<HashMap<&'static str, &'static str>> = LazyLock::new(|| {
    let own_names = k21::Tag::iter().map(|tag| (<&'static str>::from(tag), u32::from(tag)));
    let aliases = FORWARD_TABLE.iter().map(|(&name, &(code, _))| (name, code));
    own_names
        .chain(aliases)
        .filter_map(|(name, code)| {
            k21::Tag::from_repr(code)?;
            lookup_normalized_name("Tag", code)
                .filter(|normalized| *normalized != name)
                .map(|normalized| (name, normalized))
        })
        .collect()
});

/// TTLV tag → enumeration value → KMIP Profiles 2.1 §5.5.1.1 name, for the KMIP 2.1
/// enumerations (KMIP 1.x shares their values).
static NORMALIZED_TABLE: LazyLock<HashMap<&'static str, HashMap<u32, &'static str>>> =
    LazyLock::new(|| {
        let mut map: HashMap<&'static str, HashMap<u32, &'static str>> = HashMap::with_capacity(64);
        insert_normalized!(
            map,
            "AdjustmentType" => k21::AdjustmentType,
            "AlternativeNameType" => k0::AlternativeNameType,
            "AsynchronousIndicator" => k0::AsynchronousIndicator,
            "AttestationType" => k0::AttestationType,
            "AttributeReference" => k21::Tag,
            "BatchErrorContinuationOption" => k21::BatchErrorContinuationOption,
            "BlockCipherMode" => k0::BlockCipherMode,
            "CertificateRequestType" => k21::CertificateRequestType,
            "CertificateType" => k0::CertificateType,
            "ClientRegistrationMethod" => k21::ClientRegistrationMethod,
            "CredentialType" => k0::CredentialType,
            "CryptographicAlgorithm" => k21::CryptographicAlgorithm,
            "DerivationMethod" => k21::DerivationMethod,
            "DestroyAction" => k0::DestroyAction,
            "DigitalSignatureAlgorithm" => k21::DigitalSignatureAlgorithm,
            "DRBGAlgorithm" => k0::DRBGAlgorithm,
            "EncodingOption" => k21::EncodingOption,
            "FIPS186Variation" => k0::FIPS186Variation,
            "HashingAlgorithm" => k0::HashingAlgorithm,
            "ItemType" => k21::ItemType,
            "KeyCompressionType" => k21::KeyCompressionType,
            "KeyFormatType" => k21::KeyFormatType,
            "KeyRoleType" => k0::KeyRoleType,
            "KeyValueLocationType" => k0::KeyValueLocationType,
            "KeyWrapType" => k0::KeyWrapType,
            "LinkType" => k21::LinkType,
            "MaskGenerator" => k0::MaskGenerator,
            "MaskGeneratorHashingAlgorithm" => k0::HashingAlgorithm,
            "NameType" => k21::NameType,
            "NISTKeyType" => k21::NistKeyType,
            "ObjectGroupMember" => k21::ObjectGroupMember,
            "ObjectType" => k21_obj::ObjectType,
            "OpaqueDataType" => k21::OpaqueDataType,
            "Operation" => k21::OperationEnumeration,
            "PaddingMethod" => k0::PaddingMethod,
            "PKCS11Function" => k21_ops::PKCS11Function,
            "PKCS11ReturnCode" => k21_ops::PKCS11ReturnCode,
            "ProfileName" => k21::ProfileName,
            "ProtectionLevel" => k21::ProtectionLevel,
            "QueryFunction" => k21::QueryFunction,
            "RecommendedCurve" => k21::RecommendedCurve,
            "ResultReason" => k0::ErrorReason,
            "ResultStatus" => k0::ResultStatusEnumeration,
            "RevocationReasonCode" => k0::RevocationReasonCode,
            "RNGAlgorithm" => k0::RNGAlgorithm,
            "RNGMode" => k21::RNGMode,
            "RotateNameType" => k21::RotateNameType,
            "SecretDataType" => k0::SecretDataType,
            "ShreddingAlgorithm" => k0::ShreddingAlgorithm,
            "SplitKeyMethod" => k21::SplitKeyMethod,
            "State" => k0::State,
            "Tag" => k21::Tag,
            "TicketType" => k0::TicketType,
            "UniqueIdentifier" => k21::UniqueIdentifierEnumeration,
            "UnwrapMode" => k0::UnwrapMode,
            "UsageLimitsUnit" => k21::UsageLimitsUnit,
            "ValidationAuthorityType" => k0::ValidationAuthorityType,
            "ValidationType" => k0::ValidationType,
            "ValidityIndicator" => k21::ValidityIndicator,
            "WrappingMethod" => k21::WrappingMethod,
        );
        map
    });

#[cfg(test)]
mod tests {
    use super::*;

    /// Query response enumerations (Capability Information, RNG Parameters, Validation
    /// Information, Profile Information, Client Registration Method) and Put Function resolve,
    /// including the KMIP XML spellings of 1.x Profile Names and of `Dual-EC`.
    #[test]
    fn test_query_and_profile_enumerations() {
        for (name, expected) in [
            ("NotProcessed", (0x3, "NotProcessed")),
            ("KeyMaterialDeleted", (0x2, "KeyMaterialDeleted")),
            ("Cryptographic", (0x2, "Cryptographic")),
            ("XChangeNotice", (0x5, "XChangeNotice")),
            ("Dual_EC", (0x2, "DualEC")),
            ("NISTCMVP", (0x2, "NISTCMVP")),
            ("ServerPreGenerated", (0x2, "ServerPreGenerated")),
            ("New", (0x1, "New")),
            (
                "TapeLibraryServerKMIPV1_0",
                (0xA, "TapeLibraryServerKMIPv10"),
            ),
            (
                "BaselineClientTLSV1_2KMIPV1_2",
                (0x4, "BaselineClientTLSv12KMIPv12"),
            ),
            (
                "SuiteBMinLOS_192ServerKMIPV1_1",
                (0x3B, "SuiteBMinLOS192ServerKMIPv11"),
            ),
            ("XMLServerKMIPV1_4", (0x9C, "XMLServerKMIPv14")),
        ] {
            assert_eq!(lookup_enum_code(name), Some(expected), "{name}");
        }
        assert_eq!(lookup_enum_code("NoSuchProfileKMIPV1_2"), None);
    }

    #[test]
    fn test_forward_table_aliases() {
        // Canonical entries
        assert!(FORWARD_TABLE.get("ANSI_X931").is_some());
        assert!(FORWARD_TABLE.get("FIPS186_2").is_some());
        assert!(FORWARD_TABLE.get("Unspecified").is_some());
        assert!(FORWARD_TABLE.get("MFG1").is_some());

        // PascalCase ErrorReason aliases
        assert!(FORWARD_TABLE.get("WrongKeyLifecycleState").is_some());
        assert!(FORWARD_TABLE.get("ItemNotFound").is_some());

        // Dash/underscore aliases
        assert!(FORWARD_TABLE.get("PKCS_1").is_some());
        assert!(FORWARD_TABLE.get("THREE_DES").is_some());
        assert!(FORWARD_TABLE.get("3DES").is_some());
        // Pre-#1681 spelling, still accepted next to the normalized `X9_102AESKW`
        assert_eq!(lookup_enum_code("X9_102_AESKW"), Some((0x0E, "X9102AESKW")));

        // k14 cross-version compat
        assert!(lookup_enum_code("THREE_DES").is_some());
        assert!(lookup_enum_code("Template").is_some());
    }

    /// KMIP XML profile spellings of Digital Signature Algorithm and Split Key Method
    /// values resolve to the library variants; the canonical name stays the library one.
    #[test]
    fn test_spec_spelled_signature_and_split_key_names() {
        for (alias, canonical) in [
            ("SHA_1WithRSAEncryption", "SHA1WithRSAEncryption"),
            ("SHA_224WithRSAEncryption", "SHA224WithRSAEncryption"),
            ("SHA_256WithRSAEncryption", "SHA256WithRSAEncryption"),
            ("SHA_384WithRSAEncryption", "SHA384WithRSAEncryption"),
            ("SHA_512WithRSAEncryption", "SHA512WithRSAEncryption"),
            ("SHA3_256WithRSAEncryption", "SHA3256WithRSAEncryption"),
            ("SHA3_384WithRSAEncryption", "SHA3384WithRSAEncryption"),
            ("SHA3_512WithRSAEncryption", "SHA3512WithRSAEncryption"),
            ("RSASSA-PSS", "RSASSAPSS"),
            ("DSAWithSHA_1", "DSAWithSHA1"),
            ("ECDSAWithSHA_1", "ECDSAWithSHA1"),
        ] {
            let variant = k21::DigitalSignatureAlgorithm::iter()
                .find(|v| <&'static str>::from(*v) == canonical)
                .map(u32::from);
            assert_eq!(
                lookup_enum_code(alias),
                variant.map(|code| (code, canonical)),
                "{alias}"
            );
        }
        for (name, variant) in [
            (
                "PolynomialSharingGF2_8",
                k21::SplitKeyMethod::PolynomialSharingGf28,
            ),
            (
                "PolynomialSharingGF2_16",
                k21::SplitKeyMethod::PolynomialSharingGf216,
            ),
            (
                "PolynomialSharingPrimeField",
                k21::SplitKeyMethod::PolynomialSharingPrimeField,
            ),
        ] {
            assert_eq!(
                lookup_enum_code(name),
                Some((u32::from(variant), <&'static str>::from(variant)))
            );
        }
    }

    /// XML profile spellings of the PKCS#12 Key Format Type and Link Types, the X.509 tag
    /// names as Attribute Reference values, and Alternative Name Type values.
    #[test]
    fn test_pkcs12_x509_and_alternative_name_spellings() {
        for (name, code, canonical) in [
            ("PKCS_12", 0x16, "PKCS12"),
            ("PKCS_12CertificateLink", 0x10C, "PKCS12CertificateLink"),
            ("PKCS_12PasswordLink", 0x10D, "PKCS12PasswordLink"),
            (
                "X_509CertificateIdentifier",
                0x42_00B5,
                "X509CertificateIdentifier",
            ),
            ("X_509CertificateIssuer", 0x42_00B6, "X509CertificateIssuer"),
            (
                "X_509CertificateSubject",
                0x42_00B7,
                "X509CertificateSubject",
            ),
            ("ObjectSerialNumber", 0x3, "ObjectSerialNumber"),
            ("UninterpretedTextString", 0x1, "UninterpretedTextString"),
        ] {
            assert_eq!(lookup_enum_code(name), Some((code, canonical)), "{name}");
        }
    }

    #[test]
    fn test_reverse_table() {
        // Known codes resolve to names
        assert!(REVERSE_TABLE.get(&0x01).is_some());
        assert!(REVERSE_TABLE.get(&0x1F).is_some());

        // ValidityIndicator spec codes
        assert_eq!(lookup_enum_code("Valid"), Some((0x01, "Valid")));
        assert_eq!(lookup_enum_code("Invalid"), Some((0x02, "Invalid")));
        assert_eq!(lookup_enum_code("Unknown"), Some((0x03, "Unknown")));
    }

    #[test]
    fn test_binary_ttlv_enum_coverage() {
        let mut failures = Vec::new();

        // DigitalSignatureAlgorithm — must be in forward table
        let dsa_names = [
            ("ECDSAWithSHA256", 0x0E_u32),
            ("ECDSAWithSHA384", 0x0F),
            ("ECDSAWithSHA512", 0x10),
            ("SHA256WithRSAEncryption", 0x05),
            ("RSASSAPSS", 0x08),
        ];
        for (name, expected) in dsa_names {
            match lookup_enum_code(name) {
                Some((code, _)) => {
                    if code != expected {
                        failures.push(format!(
                            "{name}: global lookup code={code:#06X}, expected {expected:#06X}"
                        ));
                    }
                }
                None => failures.push(format!("{name} NOT in forward table")),
            }
            // Also verify tag-aware lookup
            match lookup_enum_code_for_tag(name, "DigitalSignatureAlgorithm") {
                Some((code, _)) => {
                    if code != expected {
                        failures.push(format!(
                            "{name}: tag-aware code={code:#06X}, expected {expected:#06X}"
                        ));
                    }
                }
                None => failures.push(format!("{name} NOT in tag override table")),
            }
        }

        // DerivationMethod — HKDF must resolve
        match lookup_enum_code("HKDF") {
            Some((code, _)) => {
                assert_eq!(code, 0x0A, "HKDF should be 0x0A");
            }
            None => failures.push("HKDF NOT in forward table".to_owned()),
        }
        assert_eq!(
            lookup_enum_code("AsymmetricKey"),
            Some((0x08, "Asymmetric_Key")),
            "XML spelling AsymmetricKey must resolve to Asymmetric Key"
        );

        // HashingAlgorithm — SHA3 variants: tag-aware lookup must return
        // HashingAlgorithm codes (0x0E-0x11), NOT CryptographicAlgorithm codes
        let sha3_hashing = [
            ("SHA3224", 0x0E_u32),
            ("SHA3256", 0x0F),
            ("SHA3384", 0x10),
            ("SHA3512", 0x11),
        ];
        for (name, expected) in sha3_hashing {
            match lookup_enum_code_for_tag(name, "HashingAlgorithm") {
                Some((code, _)) => {
                    if code != expected {
                        failures.push(format!(
                            "{name} (HashingAlgorithm tag): code={code:#06X}, expected {expected:#06X}"
                        ));
                    }
                }
                None => failures.push(format!("{name} NOT in tag override for HashingAlgorithm")),
            }
        }

        assert!(
            failures.is_empty(),
            "Enum lookup failures:\n{}",
            failures.join("\n")
        );
    }
}
