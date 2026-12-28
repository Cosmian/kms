//! KMIP Profiles 2.1 §5.5.1.1 normalized names in JSON-TTLV input (GitHub #1681).
//!
//! - table: the normalized names listed in #1681 decode to the same variant as the Rust
//!   name, the hex string and the integer;
//! - generator: every row of every KMIP 2.1 §11 enumeration table, normalized with the
//!   §5.5.1.1 rules, decodes to the variant holding its value.

use std::{collections::HashMap, fmt::Debug, str::FromStr};

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use strum::IntoEnumIterator;

use crate::{
    kmip_0::kmip_types as k0,
    kmip_1_4::kmip_types as k14,
    kmip_2_1::{
        kmip_objects as k21_obj, kmip_operations as k21_ops,
        kmip_types::{self as k21, Tag},
    },
    ttlv::{TTLV, from_ttlv},
};

/// Decode `value` as an Enumeration of `tag` from KMIP JSON into `E`.
fn decode<E: DeserializeOwned>(tag: &str, value: &Value) -> Result<E, String> {
    let ttlv: TTLV =
        serde_json::from_value(json!({"tag": tag, "type": "Enumeration", "value": value}))
            .map_err(|e| e.to_string())?;
    from_ttlv(&ttlv).map_err(|e| e.to_string())
}

/// Each `(normalized, rust)` pair decodes to the variant named `rust`, as do its hex string
/// and its integer.
fn check_table<E>(tag: &str, pairs: &[(&str, &str)], failures: &mut Vec<String>)
where
    E: DeserializeOwned + FromStr + Copy + PartialEq + Debug,
    u32: From<E>,
{
    for &(normalized, rust) in pairs {
        let Ok(expected) = E::from_str(rust) else {
            failures.push(format!("{tag}: {rust} is not a variant"));
            continue;
        };
        let code = u32::from(expected);
        for value in [
            json!(normalized),
            json!(rust),
            json!(format!("0x{code:08X}")),
            json!(code),
        ] {
            match decode::<E>(tag, &value) {
                Ok(v) if v == expected => {}
                other => failures.push(format!("{tag} {value}: {other:?}, expected {expected:?}")),
            }
        }
    }
}

#[test]
fn issue_1681_normalized_enumeration_names_decode() {
    let mut f = Vec::new();
    check_table::<k0::HashingAlgorithm>(
        "HashingAlgorithm",
        &[
            ("SHA_1", "SHA1"),
            ("SHA_224", "SHA224"),
            ("SHA_256", "SHA256"),
            ("SHA_384", "SHA384"),
            ("SHA_512", "SHA512"),
            ("RIPEMD_160", "RIPEMD160"),
            ("SHA_512_224", "SHA512224"),
            ("SHA_512_256", "SHA512256"),
            ("SHA3_224", "SHA3224"),
            ("SHA3_256", "SHA3256"),
            ("SHA3_384", "SHA3384"),
            ("SHA3_512", "SHA3512"),
        ],
        &mut f,
    );
    check_table::<k21::KeyFormatType>(
        "KeyFormatType",
        &[
            ("PKCS_1", "PKCS1"),
            ("PKCS_8", "PKCS8"),
            ("PKCS_10", "PKCS10"),
            ("PKCS_12", "PKCS12"),
            ("X_509", "X509"),
        ],
        &mut f,
    );
    check_table::<k21::LinkType>(
        "LinkType",
        &[
            ("PKCS_12CertificateLink", "PKCS12CertificateLink"),
            ("PKCS_12PasswordLink", "PKCS12PasswordLink"),
        ],
        &mut f,
    );
    check_table::<k0::CertificateType>("CertificateType", &[("X_509", "X509")], &mut f);
    check_table::<k21::CertificateRequestType>(
        "CertificateRequestType",
        &[("PKCS_10", "PKCS10")],
        &mut f,
    );
    check_table::<k21::OperationEnumeration>("Operation", &[("PKCS_11", "PKCS11")], &mut f);
    check_table::<k21::RecommendedCurve>(
        "RecommendedCurve",
        &[
            ("P_192", "P192"),
            ("P_224", "P224"),
            ("P_256", "P256"),
            ("P_384", "P384"),
            ("P_521", "P521"),
            ("K_163", "K163"),
            ("B_571", "B571"),
        ],
        &mut f,
    );
    check_table::<k21::CryptographicAlgorithm>(
        "CryptographicAlgorithm",
        &[
            ("DES3", "THREE_DES"),
            ("HMAC_SHA1", "HMACSHA1"),
            ("HMAC_SHA224", "HMACSHA224"),
            ("HMAC_SHA256", "HMACSHA256"),
            ("HMAC_SHA384", "HMACSHA384"),
            ("HMAC_SHA512", "HMACSHA512"),
            ("HMAC_MD5", "HMACMD5"),
            ("SHA3_224", "SHA3224"),
            ("SHA3_256", "SHA3256"),
            ("SHA3_384", "SHA3384"),
            ("SHA3_512", "SHA3512"),
            ("HMAC_SHA3_224", "HMACSHA3224"),
            ("HMAC_SHA3_256", "HMACSHA3256"),
            ("HMAC_SHA3_384", "HMACSHA3384"),
            ("HMAC_SHA3_512", "HMACSHA3512"),
            ("SHAKE_128", "SHAKE128"),
            ("SHAKE_256", "SHAKE256"),
            ("GOSTR34_10_2012", "GOSTR34102012"),
            ("GOSTR34_11_2012", "GOSTR34112012"),
            ("GOSTR34_13_2015", "GOSTR34132015"),
            ("GOST28147_89", "GOST2814789"),
            ("McEliece_6960119", "McEliece6960119"),
            ("McEliece_8192128", "McEliece8192128"),
            // KMIP 3.0 §11.12 names of the post-quantum algorithms
            ("ML_KEM_512", "MLKEM_512"),
            ("ML_KEM_768", "MLKEM_768"),
            ("ML_KEM_1024", "MLKEM_1024"),
            ("ML_DSA_44", "MLDSA_44"),
            ("ML_DSA_65", "MLDSA_65"),
            ("ML_DSA_87", "MLDSA_87"),
            ("SLH_DSA_SHA2_128s", "SLHDSA_SHA2_128s"),
            ("SLH_DSA_SHA2_128f", "SLHDSA_SHA2_128f"),
            ("SLH_DSA_SHA2_192s", "SLHDSA_SHA2_192s"),
            ("SLH_DSA_SHA2_192f", "SLHDSA_SHA2_192f"),
            ("SLH_DSA_SHA2_256s", "SLHDSA_SHA2_256s"),
            ("SLH_DSA_SHA2_256f", "SLHDSA_SHA2_256f"),
            ("SLH_DSA_SHAKE_128s", "SLHDSA_SHAKE_128s"),
            ("SLH_DSA_SHAKE_128f", "SLHDSA_SHAKE_128f"),
            ("SLH_DSA_SHAKE_192s", "SLHDSA_SHAKE_192s"),
            ("SLH_DSA_SHAKE_192f", "SLHDSA_SHAKE_192f"),
            ("SLH_DSA_SHAKE_256s", "SLHDSA_SHAKE_256s"),
            ("SLH_DSA_SHAKE_256f", "SLHDSA_SHAKE_256f"),
        ],
        &mut f,
    );
    check_table::<k21::SplitKeyMethod>(
        "SplitKeyMethod",
        &[
            ("PolynomialSharingGF2_8", "PolynomialSharingGf28"),
            ("PolynomialSharingGF2_16", "PolynomialSharingGf216"),
            ("PolynomialSharingGF28", "PolynomialSharingGf28"),
            ("PolynomialSharingGF216", "PolynomialSharingGf216"),
        ],
        &mut f,
    );
    check_table::<k0::PaddingMethod>(
        "PaddingMethod",
        &[
            ("PKCS1V1_5", "PKCS1v15"),
            ("ANSIX9_23", "ANSI_X923"),
            ("X9_31", "X931"),
        ],
        &mut f,
    );
    check_table::<k0::BlockCipherMode>(
        "BlockCipherMode",
        &[
            ("CBC_MAC", "CBCMAC"),
            ("X9_102AESKW", "X9102AESKW"),
            ("X9_102TDKW", "X9102TDKW"),
            ("X9_102AKW1", "X9102AKW1"),
            ("X9_102AKW2", "X9102AKW2"),
        ],
        &mut f,
    );
    check_table::<k21::KeyCompressionType>(
        "KeyCompressionType",
        &[
            (
                "ECPublicKeyTypeX9_62CompressedPrime",
                "ECPublicKeyTypeX962CompressedPrime",
            ),
            (
                "ECPublicKeyTypeX9_62CompressedChar2",
                "ECPublicKeyTypeX962CompressedChar2",
            ),
            ("ECPublicKeyTypeX9_62Hybrid", "ECPublicKeyTypeX962Hybrid"),
        ],
        &mut f,
    );
    check_table::<k0::AlternativeNameType>(
        "AlternativeNameType",
        &[("X_500DistinguishedName", "X500DistinguishedName")],
        &mut f,
    );
    check_table::<k0::AttestationType>(
        "AttestationType",
        &[
            ("TPMQuote", "TPM_Quote"),
            ("TCGIntegrityReport", "TCG_Integrity_Report"),
            ("SAMLAssertion", "SAML_Assertion"),
        ],
        &mut f,
    );
    check_table::<k21::DerivationMethod>(
        "DerivationMethod",
        &[
            ("NIST800_108_C", "NIST800_108C"),
            ("NIST800_108_F", "NIST800_108F"),
            ("NIST800_108_DPI", "NIST800_108DPI"),
            ("AsymmetricKey", "Asymmetric_Key"),
        ],
        &mut f,
    );
    check_table::<k0::RNGAlgorithm>(
        "RNGAlgorithm",
        &[("ANSIX9_31", "ANSI_X931"), ("ANSIX9_62", "ANSI_X962")],
        &mut f,
    );
    check_table::<k0::State>(
        "State",
        &[("DestroyedCompromised", "Destroyed_Compromised")],
        &mut f,
    );
    check_table::<k21::WrappingMethod>("WrappingMethod", &[("TR_31", "TR31")], &mut f);
    check_table::<k21::UniqueIdentifierEnumeration>(
        "UniqueIdentifierEnumeration",
        &[
            ("ReKey", "Rekey"),
            ("ReCertify", "Recertify"),
            ("ReKeyKeyPair", "RekeyKeyPair"),
            ("ReKeyKeyPairPrivateKey", "RekeyKeyPairPrivateKey"),
            ("ReKeyKeyPairPublicKey", "RekeyKeyPairPublicKey"),
        ],
        &mut f,
    );
    // KMIP 1.x requests on /kmip decode into the KMIP 1.4 twins of these enumerations
    check_table::<k14::CryptographicAlgorithm>(
        "CryptographicAlgorithm",
        &[("DES3", "THREE_DES"), ("HMAC_SHA256", "HMACSHA256")],
        &mut f,
    );
    check_table::<k14::KeyFormatType>(
        "KeyFormatType",
        &[("PKCS_1", "PKCS1"), ("X_509", "X509")],
        &mut f,
    );
    check_table::<k14::RecommendedCurve>("RecommendedCurve", &[("P_256", "P256")], &mut f);
    assert!(f.is_empty(), "{} failures:\n{}", f.len(), f.join("\n"));
}

/// KMIP Profiles 2.1 §5.5.1.1 rules 1-6.
fn normalize(spec_name: &str) -> String {
    // 1. round brackets become spaces
    let chars: Vec<char> = spec_name
        .chars()
        .map(|c| if c == '(' || c == ')' { ' ' } else { c })
        .collect();
    let mut tokens = String::with_capacity(chars.len());
    for (i, &c) in chars.iter().enumerate() {
        if c.is_ascii_alphanumeric() || c == '_' || c.is_whitespace() {
            tokens.push(c);
        } else if chars.get(i + 1).is_some_and(char::is_ascii_alphabetic)
            && chars.get(i + 2).is_some_and(char::is_ascii_lowercase)
        {
            // 2. a non-word char followed by a letter then a lower-case letter splits words
            tokens.push(' ');
        } else {
            // 3. any other non-word char becomes an underscore
            tokens.push('_');
        }
    }
    let mut words: Vec<String> = tokens.split_whitespace().map(str::to_owned).collect();
    // 4. leading digits of the first word move to its end
    if let Some(first) = words.first_mut() {
        let digits = first.chars().take_while(char::is_ascii_digit).count();
        let (head, tail) = first.split_at(digits);
        *first = format!("{tail}{head}");
    }
    // 5. capitalize each word, 6. concatenate
    words
        .iter()
        .map(|w| {
            let mut c = w.chars();
            c.next()
                .map(|h| h.to_ascii_uppercase().to_string() + c.as_str())
                .unwrap_or_default()
        })
        .collect()
}

#[test]
fn normalize_follows_profiles_examples() {
    for (spec, normalized) in [
        ("SHA-256", "SHA_256"),
        ("PKCS1 v1.5", "PKCS1V1_5"),
        ("3DES", "DES3"),
        ("Re-key Key Pair", "ReKeyKeyPair"),
        ("Polynomial Sharing GF (2^8)", "PolynomialSharingGF2_8"),
        ("PKCS#12 Friendly Name", "PKCS_12FriendlyName"),
        ("X9.102 AESKW", "X9_102AESKW"),
        ("SHA-512/224", "SHA_512_224"),
    ] {
        assert_eq!(normalize(spec), normalized, "{spec}");
    }
}

/// Text of an HTML fragment: tags dropped (`<sup>` becomes `^`), `&nbsp;` and white space
/// runs collapsed to one space.
fn html_text(fragment: &str) -> String {
    let mut out = String::with_capacity(fragment.len());
    let mut rest = fragment;
    while let Some(lt) = rest.find('<') {
        out.push_str(&rest[..lt]);
        if rest[lt..].starts_with("<sup") {
            out.push('^');
        }
        rest = rest[lt..].find('>').map_or("", |gt| &rest[lt + gt + 1..]);
    }
    out.push_str(rest);
    out.replace("&nbsp;", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// `(table title, [(spec name, value)])` of every `11.N <title> Enumeration` table.
fn spec_enumeration_tables(html: &str) -> Vec<(String, Vec<(String, u32)>)> {
    let mut tables = Vec::new();
    for section in html.split("<h").skip(1) {
        // section = `2 ...>heading</h2> body...`
        let Some(body_start) = section.find('>') else {
            continue;
        };
        let section = &section[body_start + 1..];
        let Some(heading_end) = section.find("</h") else {
            continue;
        };
        let heading = html_text(&section[..heading_end]);
        let Some(title) = heading
            .strip_prefix("11.")
            .and_then(|h| h.split_once(' '))
            .and_then(|(_, t)| t.strip_suffix(" Enumeration"))
        else {
            continue;
        };
        let mut rows = Vec::new();
        for row in section.split("<tr").skip(1) {
            let cells: Vec<String> = row
                .split("<td")
                .skip(1)
                .map(|cell| {
                    let cell = cell.find('>').map_or("", |gt| &cell[gt + 1..]);
                    html_text(cell.split("</td>").next().unwrap_or_default())
                })
                .collect();
            let [name, value] = cells.as_slice() else {
                continue;
            };
            let hex = value.replace(' ', "");
            let hex = hex.strip_prefix("0x").unwrap_or(&hex);
            let is_code = (hex.len() == 8 || (hex.len() == 6 && hex.starts_with("42")))
                && hex.chars().all(|c| c.is_ascii_hexdigit());
            if is_code && name != "(Reserved)" {
                rows.push((name.clone(), u32::from_str_radix(hex, 16).unwrap()));
            }
        }
        tables.push((title.to_owned(), rows));
    }
    tables
}

/// The variant holding `code`, if the library has one, must decode from `normalized`.
fn check_row<E>(tag: &str, normalized: &str, code: u32) -> Result<(), String>
where
    E: DeserializeOwned + IntoEnumIterator + Copy + PartialEq + Debug,
    u32: From<E>,
{
    let Some(expected) = E::iter().find(|v| u32::from(*v) == code) else {
        return Ok(());
    };
    match decode::<E>(tag, &json!(normalized)) {
        Ok(v) if v == expected => Ok(()),
        other => Err(format!(
            "{tag} {normalized:?} ({code:#x}): {other:?}, expected {expected:?}"
        )),
    }
}

#[test]
fn kmip_2_1_spec_enumeration_names_decode() {
    // windows-1252 file: read as Latin-1 so a 0xA0 no-break space stays white space
    let html: String = std::fs::read("../../kmip/v2.1/kmip-spec-v2.1-os.html")
        .expect("kmip/ submodule: run `git submodule update --init kmip`")
        .into_iter()
        .map(char::from)
        .collect();
    let tables = spec_enumeration_tables(&html);
    macro_rules! table {
        ($title:expr, $tag:expr, $name:expr, $code:expr; $($t:literal => $ty:ty),+ $(,)?) => {
            match $title {
                $($t => Some(check_row::<$ty>($tag, $name, $code)),)+
                _ => None,
            }
        };
    }
    let mut checked = 0_usize;
    let mut failures = Vec::new();
    for (title, rows) in &tables {
        let tag: String = title.chars().filter(char::is_ascii_alphanumeric).collect();
        for (spec_name, code) in rows {
            let normalized = normalize(spec_name);
            let outcome = table!(title.as_str(), &tag, &normalized, *code;
                "Adjustment Type" => k21::AdjustmentType,
                "Alternative Name Type" => k0::AlternativeNameType,
                "Asynchronous Indicator" => k0::AsynchronousIndicator,
                "Attestation Type" => k0::AttestationType,
                "Batch Error Continuation Option" => k21::BatchErrorContinuationOption,
                "Block Cipher Mode" => k0::BlockCipherMode,
                "Certificate Request Type" => k21::CertificateRequestType,
                "Certificate Type" => k0::CertificateType,
                "Client Registration Method" => k21::ClientRegistrationMethod,
                "Credential Type" => k0::CredentialType,
                "Cryptographic Algorithm" => k21::CryptographicAlgorithm,
                "Derivation Method" => k21::DerivationMethod,
                "Destroy Action" => k0::DestroyAction,
                "Digital Signature Algorithm" => k21::DigitalSignatureAlgorithm,
                "DRBG Algorithm" => k0::DRBGAlgorithm,
                "Encoding Option" => k21::EncodingOption,
                "FIPS186 Variation" => k0::FIPS186Variation,
                "Hashing Algorithm" => k0::HashingAlgorithm,
                "Item Type" => k21::ItemType,
                "Key Compression Type" => k21::KeyCompressionType,
                "Key Format Type" => k21::KeyFormatType,
                "Key Role Type" => k0::KeyRoleType,
                "Key Value Location Type" => k0::KeyValueLocationType,
                "Link Type" => k21::LinkType,
                "Key Wrap Type" => k0::KeyWrapType,
                "Mask Generator" => k0::MaskGenerator,
                "Name Type" => k21::NameType,
                "NIST Key Type" => k21::NistKeyType,
                "Object Group Member" => k21::ObjectGroupMember,
                "Object Type" => k21_obj::ObjectType,
                "Opaque Data Type" => k21::OpaqueDataType,
                "Operation" => k21::OperationEnumeration,
                "Padding Method" => k0::PaddingMethod,
                "PKCS#11 Function" => k21_ops::PKCS11Function,
                "PKCS#11 Return Code" => k21_ops::PKCS11ReturnCode,
                "Profile Name" => k21::ProfileName,
                "Protection Level" => k21::ProtectionLevel,
                "Query Function" => k21::QueryFunction,
                "Recommended Curve" => k21::RecommendedCurve,
                "Result Reason" => k0::ErrorReason,
                "Result Status" => k0::ResultStatusEnumeration,
                "Revocation Reason Code" => k0::RevocationReasonCode,
                "RNG Algorithm" => k0::RNGAlgorithm,
                "RNG Mode" => k21::RNGMode,
                "Rotate Name Type" => k21::RotateNameType,
                "Secret Data Type" => k0::SecretDataType,
                "Shredding Algorithm" => k0::ShreddingAlgorithm,
                "Split Key Method" => k21::SplitKeyMethod,
                "State" => k0::State,
                "Tag" => Tag,
                "Ticket Type" => k0::TicketType,
                "Unique Identifier" => k21::UniqueIdentifierEnumeration,
                "Unwrap Mode" => k0::UnwrapMode,
                "Usage Limits Unit" => k21::UsageLimitsUnit,
                "Validity Indicator" => k21::ValidityIndicator,
                "Wrapping Method" => k21::WrappingMethod,
                "Validation Authority Type" => k0::ValidationAuthorityType,
                "Validation Type" => k0::ValidationType,
            );
            if let Some(outcome) = outcome {
                checked += 1;
                if let Err(e) = outcome {
                    failures.push(e);
                }
            }
        }
    }
    // Guard against a parser that silently finds nothing.
    assert!(
        tables.len() > 50 && checked > 900,
        "{} tables, {checked} rows",
        tables.len()
    );
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The forward table used by XML decoding and audit resolves the same spellings.
#[test]
fn enum_lookup_resolves_normalized_names() {
    use crate::ttlv::enum_lookup::{lookup_enum_code, lookup_enum_code_for_tag};
    let expected: HashMap<&str, (u32, &str)> = [
        ("SHA3_224", (0x0E, "SHA3224")),
        ("SHA3_256", (0x0F, "SHA3256")),
        ("SHA3_384", (0x10, "SHA3384")),
        ("SHA3_512", (0x11, "SHA3512")),
        ("SHA_256", (0x06, "SHA256")),
    ]
    .into_iter()
    .collect();
    for (name, code) in &expected {
        assert_eq!(
            lookup_enum_code_for_tag(name, "HashingAlgorithm"),
            Some(*code),
            "{name}"
        );
    }
    assert_eq!(
        lookup_enum_code("X9_102AESKW"),
        Some((u32::from(k0::BlockCipherMode::X9102AESKW), "X9102AESKW"))
    );
    assert_eq!(
        lookup_enum_code("TPMQuote"),
        Some((u32::from(k0::AttestationType::TPM_Quote), "TPM_Quote"))
    );
    assert_eq!(
        lookup_enum_code("PKCS_12FriendlyName"),
        Some((0x42_00FB, "PKCS12FriendlyName"))
    );
    assert_eq!(
        lookup_enum_code("DestroyedCompromised"),
        Some((
            u32::from(k0::State::Destroyed_Compromised),
            "Destroyed_Compromised"
        ))
    );
}

/// Every value of every KMIP 2.1 §11 enumeration table the library holds is named by its
/// §5.5.1.1 normalized spec name, under the tag named after the table.
#[test]
fn normalize_enumerations_uses_kmip_2_1_spec_names() {
    use crate::ttlv::enum_lookup::lookup_normalized_name;
    // windows-1252 file: read as Latin-1 so a 0xA0 no-break space stays white space
    let html: String = std::fs::read("../../kmip/v2.1/kmip-spec-v2.1-os.html")
        .expect("kmip/ submodule: run `git submodule update --init kmip`")
        .into_iter()
        .map(char::from)
        .collect();
    let mut checked = 0_usize;
    let mut failures = Vec::new();
    for (title, rows) in spec_enumeration_tables(&html) {
        let tag: String = title.chars().filter(char::is_ascii_alphanumeric).collect();
        for (spec_name, code) in rows {
            // `None`: no library variant holds this value
            let Some(name) = lookup_normalized_name(&tag, code) else {
                continue;
            };
            checked += 1;
            let expected = normalize(&spec_name);
            if name != expected {
                failures.push(format!("{tag} {code:#x}: {name}, expected {expected}"));
            }
        }
    }
    assert!(checked > 900, "{checked} rows");
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The name a `/kmip` JSON response gives each KMIP 1.4 enumeration value decodes back to
/// that value, so Rust clients (`KmsClient::message`, the XML runner) read 1.x responses.
#[test]
fn normalized_names_decode_into_kmip_1_4_enums() {
    use crate::ttlv::enum_lookup::lookup_normalized_name;
    let mut failures = Vec::new();
    macro_rules! check {
        ($($tag:literal => $ty:ty),+ $(,)?) => {$(
            for variant in <$ty>::iter() {
                let code = u32::from(variant);
                if let Some(name) = lookup_normalized_name($tag, code) {
                    let decoded = decode::<$ty>($tag, &json!(name));
                    if decoded != Ok(variant) {
                        failures.push(format!("{} {name}: {decoded:?}", $tag));
                    }
                }
            }
        )+};
    }
    check!(
        "CertificateRequestType" => k14::CertificateRequestType,
        "ClientRegistrationMethod" => k14::ClientRegistrationMethod,
        "CryptographicAlgorithm" => k14::CryptographicAlgorithm,
        "DerivationMethod" => k14::DerivationMethod,
        "DigitalSignatureAlgorithm" => k14::DigitalSignatureAlgorithm,
        "EncodingOption" => k14::EncodingOption,
        "KeyCompressionType" => k14::KeyCompressionType,
        "KeyFormatType" => k14::KeyFormatType,
        "LinkType" => k14::LinkType,
        "NameType" => k14::NameType,
        "ObjectGroupMember" => k14::ObjectGroupMember,
        "ObjectType" => k14::ObjectType,
        "OpaqueDataType" => k14::OpaqueDataType,
        "Operation" => k14::OperationEnumeration,
        "ProfileName" => k14::ProfileName,
        "QueryFunction" => k14::QueryFunction,
        "RecommendedCurve" => k14::RecommendedCurve,
        "ResultReason" => k14::ResultReason,
        "SplitKeyMethod" => k14::SplitKeyMethod,
        "Tag" => k14::Tag,
        "ValidityIndicator" => k14::ValidityIndicator,
        "WrappingMethod" => k14::WrappingMethod,
    );
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Extension values become `0x%08X` in JSON, standard ones their normalized name, at any
/// depth; tags that are not KMIP enumerations keep their name.
#[test]
fn normalize_enumerations_names_and_extension_values() {
    use crate::{
        kmip_0::kmip_types::PaddingMethod,
        kmip_2_1::kmip_types::{KeyFormatType, RecommendedCurve},
        ttlv::{KmipEnumerationVariant, TTLValue},
    };
    let enumeration = |tag: &'static str, value: u32, name: &'static str| TTLV {
        tag: tag.into(),
        value: TTLValue::Enumeration(KmipEnumerationVariant {
            value,
            name: name.into(),
        }),
    };
    let mut ttlv = TTLV {
        tag: "ResponseMessage".into(),
        value: TTLValue::Structure(vec![
            enumeration(
                "PaddingMethod",
                u32::from(PaddingMethod::PKCS1v15),
                "PKCS1v15",
            ),
            TTLV {
                tag: "KeyBlock".into(),
                value: TTLValue::Structure(vec![
                    enumeration(
                        "RecommendedCurve",
                        u32::from(RecommendedCurve::CURVEED25519),
                        "CURVEED25519",
                    ),
                    enumeration(
                        "KeyFormatType",
                        u32::from(KeyFormatType::OpenPgpSecretKey),
                        "OpenPgpSecretKey",
                    ),
                ]),
            },
            enumeration("AttributeValue", 0x08, "PKCS1v15"),
            // extension range bounds, then the first value past it and an unknown value
            enumeration("KeyFormatType", 0x8000_0000, "Low"),
            enumeration("KeyFormatType", 0x8FFF_FFFF, "High"),
            enumeration("KeyFormatType", 0x9000_0000, "Past"),
            enumeration("PaddingMethod", 0x7FFF_FFFF, "Unknown"),
        ]),
    };
    ttlv.normalize_spec_names();
    let json = serde_json::to_value(&ttlv).unwrap();
    let values: Vec<&Value> = [
        &json["value"][0]["value"],
        &json["value"][1]["value"][0]["value"],
        &json["value"][1]["value"][1]["value"],
        &json["value"][2]["value"],
        &json["value"][3]["value"],
        &json["value"][4]["value"],
        &json["value"][5]["value"],
        &json["value"][6]["value"],
    ]
    .into();
    assert_eq!(
        values,
        [
            &json!("PKCS1V1_5"),
            &json!("0x80000001"),
            &json!("0x88800007"),
            &json!("PKCS1v15"),
            &json!("0x80000000"),
            &json!("0x8FFFFFFF"),
            &json!("Past"),
            &json!("Unknown"),
        ]
    );
    // the hex form of an extension value decodes back to its variant
    assert_eq!(
        decode::<RecommendedCurve>("RecommendedCurve", &json!("0x80000001")),
        Ok(RecommendedCurve::CURVEED25519)
    );
    assert_eq!(
        decode::<KeyFormatType>("KeyFormatType", &json!("0x88800007")),
        Ok(KeyFormatType::OpenPgpSecretKey)
    );
}

/// Tags whose server name differs from their §5.5.1.1 normalized name (`X509…`, `PKCS12…`,
/// the `CertificateSubjectCn` spellings) take the normalized name at any depth; the JSON
/// decodes back into the same `Attributes`.
#[test]
fn normalize_spec_names_renames_tags() {
    use crate::{
        kmip_0::kmip_types::X509CertificateIdentifier,
        kmip_2_1::{kmip_attributes::Attributes, kmip_types::CertificateAttributes},
        ttlv::{TTLValue, to_ttlv},
    };
    let attributes = Attributes {
        certificate_attributes: Some(Box::new(CertificateAttributes {
            certificate_subject_cn: "cn".to_owned(),
            certificate_issuer_dn_qualifier: "dnq".to_owned(),
            ..CertificateAttributes::default()
        })),
        pkcs_12_friendly_name: Some("alice".to_owned()),
        x_509_certificate_identifier: Some(X509CertificateIdentifier {
            issuer_distinguished_name: vec![0x30, 0x00],
            certificate_serial_number: vec![0x01],
        }),
        x_509_certificate_issuer: Some("CN=issuer".to_owned()),
        x_509_certificate_subject: Some("CN=subject".to_owned()),
        ..Attributes::default()
    };
    let mut ttlv = TTLV {
        tag: "ResponsePayload".into(),
        value: TTLValue::Structure(vec![to_ttlv(&attributes).unwrap()]),
    };
    ttlv.normalize_spec_names();
    let json = serde_json::to_string(&ttlv).unwrap();
    for tag in [
        "PKCS_12FriendlyName",
        "X_509CertificateIdentifier",
        "X_509CertificateIssuer",
        "X_509CertificateSubject",
        "CertificateSubjectCN",
        "CertificateIssuerDNQualifier",
        // children keep their names
        "IssuerDistinguishedName",
        "CertificateSerialNumber",
        "CertificateSubjectO",
    ] {
        assert!(
            json.contains(&format!(r#""tag":"{tag}""#)),
            "{tag} not in {json}"
        );
    }
    for tag in [
        "PKCS12",
        "X509",
        "CertificateSubjectCn",
        "CertificateIssuerDnQ",
    ] {
        assert!(
            !json.contains(&format!(r#""tag":"{tag}"#)),
            "{tag} in {json}"
        );
    }
    let decoded: TTLV = serde_json::from_str(&json).unwrap();
    let TTLValue::Structure(children) = decoded.value else {
        panic!("not a structure: {json}");
    };
    let [child] = children.as_slice() else {
        panic!("one child expected: {json}");
    };
    assert_eq!(from_ttlv::<Attributes>(child).unwrap(), attributes);
}
