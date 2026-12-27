//! Integer masks written as mask components (KMIP Profiles 2.1 §5.4.1.6.4 for XML,
//! §5.5.1.6.4 for JSON), shared by the XML and JSON TTLV deserializers.

/// The Integer mask tags whose values may be written as mask components. Each has its own bit
/// names: a name of another mask (e.g. `Software`, a Protection Storage Mask bit, on a
/// Cryptographic Usage Mask) is refused instead of setting the bit that shares its value.
#[derive(Clone, Copy, Debug)]
pub(crate) enum MaskKind {
    /// KMIP 2.1 Table 496 (plus KMIP 1.4 Content Commitment)
    CryptographicUsage,
    /// KMIP 2.1 Table 497
    ProtectionStorage,
    /// KMIP 2.1 Table 498
    StorageStatus,
}

impl MaskKind {
    pub(crate) fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "CryptographicUsageMask" => Some(Self::CryptographicUsage),
            "ProtectionStorageMask" => Some(Self::ProtectionStorage),
            "StorageStatusMask" => Some(Self::StorageStatus),
            _ => None,
        }
    }

    /// Bit of a normalized name (Profiles §5.5.1.1) in this mask.
    fn lookup(self, token: &str) -> Option<u32> {
        match self {
            Self::CryptographicUsage => match token {
                "Sign" => Some(0x0000_0001),
                "Verify" => Some(0x0000_0002),
                "Encrypt" => Some(0x0000_0004),
                "Decrypt" => Some(0x0000_0008),
                "WrapKey" => Some(0x0000_0010),
                "UnwrapKey" => Some(0x0000_0020),
                "MACGenerate" => Some(0x0000_0080),
                "MACVerify" => Some(0x0000_0100),
                "DeriveKey" => Some(0x0000_0200),
                // KMIP 1.4 Table 325 "Content Commitment (Non Repudiation)"; reserved since 2.0
                "ContentCommitment" => Some(0x0000_0400),
                "KeyAgreement" => Some(0x0000_0800),
                "CertificateSign" => Some(0x0000_1000),
                "CRLSign" => Some(0x0000_2000),
                "Authenticate" => Some(0x0010_0000),
                "Unrestricted" => Some(0x0020_0000),
                "FPEEncrypt" => Some(0x0040_0000),
                "FPEDecrypt" => Some(0x0080_0000),
                _ => None,
            },
            Self::ProtectionStorage => match token {
                "Software" => Some(0x0000_0001),
                "Hardware" => Some(0x0000_0002),
                "OnProcessor" => Some(0x0000_0004),
                "OnSystem" => Some(0x0000_0008),
                "OffSystem" => Some(0x0000_0010),
                "Hypervisor" => Some(0x0000_0020),
                "OperatingSystem" => Some(0x0000_0040),
                "Container" => Some(0x0000_0080),
                "OnPremises" => Some(0x0000_0100),
                "OffPremises" => Some(0x0000_0200),
                "SelfManaged" => Some(0x0000_0400),
                "Outsourced" => Some(0x0000_0800),
                "Validated" => Some(0x0000_1000),
                "SameJurisdiction" => Some(0x0000_2000),
                _ => None,
            },
            Self::StorageStatus => match token {
                "OnLineStorage" => Some(0x0000_0001),
                "ArchivalStorage" => Some(0x0000_0002),
                "DestroyedStorage" => Some(0x0000_0004),
                _ => None,
            },
        }
    }
}

/// KMIP Profiles 2.1 §5.4.1.6.4 (XML) / §5.5.1.6.4 (JSON): an Integer mask written as mask
/// components, each a normalized bit name of `kind` or a `0x` hex string of at most 8 digits.
///
/// `kind = None` (an Integer whose tag is not a mask tag, e.g. a KMIP 1.x `AttributeValue` in
/// XML) accepts the names of every mask. Names are case-sensitive, as the Profiles normalize
/// them. Empty tokens (doubled or trailing separators) are skipped, but at least one component
/// is required.
pub(crate) fn parse_mask_components(
    raw: &str,
    kind: Option<MaskKind>,
    is_separator: impl Fn(char) -> bool,
) -> Result<i32, String> {
    const ALL: [MaskKind; 3] = [
        MaskKind::CryptographicUsage,
        MaskKind::ProtectionStorage,
        MaskKind::StorageStatus,
    ];
    let kinds: &[MaskKind] = kind.as_ref().map_or(&ALL, core::slice::from_ref);
    let lookup = |token: &str| kinds.iter().find_map(|kind| kind.lookup(token));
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
            None => lookup(token),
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
