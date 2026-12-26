//! Integer masks written as mask components (KMIP Profiles 2.1 §5.4.1.6.4 for XML,
//! §5.5.1.6.4 for JSON), shared by the XML and JSON TTLV deserializers.

/// Lookup table: `CryptographicUsageMask` / `ProtectionStorageMask` / `StorageStatusMask`
/// token name → bit value (KMIP 2.1 Tables 496 and 498, names normalized per Profiles §5.5.1.1).
macro_rules! define_usage_mask_lookup {
    ($($($name:literal)|+ => $value:expr),+ $(,)?) => {
        fn lookup_usage_mask_token(token: &str) -> Option<u32> {
            match token {
                $( $($name)|+ => Some($value), )+
                _ => None,
            }
        }
    };
}

define_usage_mask_lookup! {
    "Sign" | "Software" | "OnLineStorage" => 0x0000_0001,
    "Verify" | "Hardware" | "ArchivalStorage" => 0x0000_0002,
    "Encrypt" | "OnProcessor" | "DestroyedStorage" => 0x0000_0004,
    "Decrypt" | "OnSystem" => 0x0000_0008,
    "WrapKey" | "OffSystem" => 0x0000_0010,
    "UnwrapKey" | "Hypervisor" => 0x0000_0020,
    "OperatingSystem" => 0x0000_0040,
    "MACGenerate" | "Container" => 0x0000_0080,
    "MACVerify" | "OnPremises" => 0x0000_0100,
    "DeriveKey" | "OffPremises" => 0x0000_0200,
    // KMIP 1.4 Table 325 "Content Commitment (Non Repudiation)"; reserved since KMIP 2.0
    "SelfManaged" | "ContentCommitment" => 0x0000_0400,
    "KeyAgreement" | "Outsourced" => 0x0000_0800,
    "CertificateSign" | "Validated" => 0x0000_1000,
    "CRLSign" | "SameJurisdiction" => 0x0000_2000,
    "Authenticate" => 0x0010_0000,
    "Unrestricted" => 0x0020_0000,
    "FPEEncrypt" => 0x0040_0000,
    "FPEDecrypt" => 0x0080_0000,
}

/// KMIP Profiles 2.1 §5.4.1.6.4 (XML) / §5.5.1.6.4 (JSON): an Integer mask written as mask
/// components, each a normalized bit name or a `0x` hex string of at most 8 digits.
///
/// Names are case-sensitive, as the Profiles normalize them. Empty tokens (doubled or trailing
/// separators) are skipped, but at least one component is required.
pub(crate) fn parse_mask_components(
    raw: &str,
    is_separator: impl Fn(char) -> bool,
) -> Result<i32, String> {
    let mut acc: u32 = 0;
    let mut any = false;
    let mut unknown: Vec<&str> = Vec::new();
    for token in raw.split(is_separator).filter(|t| !t.is_empty()) {
        let bits = match token.strip_prefix("0x") {
            Some(hex)
                if (1..=8).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                u32::from_str_radix(hex, 16).ok()
            }
            Some(_) => None,
            None => lookup_usage_mask_token(token),
        };
        match bits {
            Some(b) => {
                acc |= b;
                any = true;
            }
            None => unknown.push(token),
        }
    }
    if !unknown.is_empty() {
        return Err(format!("unknown mask components: {unknown:?}"));
    }
    if !any {
        return Err(format!("invalid Integer mask value '{raw}'"));
    }
    // The mask is a 32-bit pattern; the TTLV Integer carries it as a signed value.
    Ok(i32::from_be_bytes(acc.to_be_bytes()))
}
