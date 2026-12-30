//! HSS/LMS parameter sets (RFC 8554, NIST SP 800-208) for key pairs generated in an HSM.
//!
//! The parameter set travels in the `hss-parameters` vendor attribute of `CreateKeyPair`: the
//! levels from top to bottom, separated by commas, each `<LMS type>/<LM-OTS type>` with the
//! IANA LMS registry names, e.g.
//! `LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4,LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8`.

use std::{fmt, str::FromStr};

use crate::{
    error::KmipError,
    kmip_0::kmip_types::ErrorReason,
    kmip_2_1::{kmip_attributes::Attributes, kmip_types::VendorAttributeValue},
};

/// Vendor attribute carrying the HSS parameter set of an HSM `CreateKeyPair`.
pub const VENDOR_ATTR_HSS_PARAMETERS: &str = "hss-parameters";

/// Maximum number of HSS levels (RFC 8554 §6).
pub const HSS_MAX_LEVELS: usize = 8;

/// The KMIP `Usage Limits Total` cap of an HSS key, as PKCS#11 3.1 caps
/// `CKA_HSS_KEYS_REMAINING`.
const HSS_MAX_SIGNATURES: u64 = 0xFFFF_FFFF;

/// Hash family of an LMS or LM-OTS type (SP 800-208 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HssHashFamily {
    Sha256,
    Shake256,
}

impl HssHashFamily {
    const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA256",
            Self::Shake256 => "SHAKE",
        }
    }
}

/// An LMS type: IANA LMS registry code `0x05..=0x18` (RFC 8554 Table 2, SP 800-208 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LmsType(u32);

impl LmsType {
    /// The LMS type of an IANA code, if known.
    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        if 0x05 <= code && code <= 0x18 {
            Some(Self(code))
        } else {
            None
        }
    }

    /// IANA LMS registry code.
    #[must_use]
    pub const fn code(self) -> u32 {
        self.0
    }

    /// Hash family.
    #[must_use]
    pub const fn family(self) -> HssHashFamily {
        if self.0 < 0x0F {
            HssHashFamily::Sha256
        } else {
            HssHashFamily::Shake256
        }
    }

    /// Node size `m` in bytes (24 or 32).
    #[must_use]
    pub const fn m(self) -> usize {
        // 5 heights per (family, m) block: SHA-256/32, SHA-256/24, SHAKE/32, SHAKE/24
        if ((self.0 - 0x05) / 5).is_multiple_of(2) {
            32
        } else {
            24
        }
    }

    /// Tree height `h` (5, 10, 15, 20 or 25).
    #[must_use]
    pub const fn height(self) -> u32 {
        5 * ((self.0 - 0x05) % 5 + 1)
    }

    fn name(self) -> String {
        format!(
            "LMS_{}_M{}_H{}",
            self.family().name(),
            self.m(),
            self.height()
        )
    }
}

/// An LM-OTS type: IANA LMS registry code `0x01..=0x10` (RFC 8554 Table 1, SP 800-208 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LmOtsType(u32);

impl LmOtsType {
    /// The LM-OTS type of an IANA code, if known.
    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        if 0x01 <= code && code <= 0x10 {
            Some(Self(code))
        } else {
            None
        }
    }

    /// IANA LMS registry code.
    #[must_use]
    pub const fn code(self) -> u32 {
        self.0
    }

    /// Hash family.
    #[must_use]
    pub const fn family(self) -> HssHashFamily {
        if self.0 < 0x09 {
            HssHashFamily::Sha256
        } else {
            HssHashFamily::Shake256
        }
    }

    /// Hash output `n` in bytes (24 or 32).
    #[must_use]
    pub const fn n(self) -> usize {
        if (self.0 - 0x01) % 8 < 4 { 32 } else { 24 }
    }

    /// Winternitz parameter `w` (1, 2, 4 or 8).
    #[must_use]
    pub const fn w(self) -> u32 {
        1 << ((self.0 - 0x01) % 4)
    }

    fn name(self) -> String {
        format!("LMOTS_{}_N{}_W{}", self.family().name(), self.n(), self.w())
    }
}

/// One HSS level: an LMS tree and its one-time signature scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HssLevel {
    pub lms: LmsType,
    pub lm_ots: LmOtsType,
}

/// A validated HSS parameter set: 1 to 8 levels, each with an LMS and an LM-OTS type of the
/// same hash function and size, every level using the hash function of the top level
/// (SP 800-208 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HssParameters {
    /// The used levels are `levels[..count]`; the rest repeat the top level.
    levels: [HssLevel; HSS_MAX_LEVELS],
    count: usize,
}

fn invalid(reason: &str) -> KmipError {
    KmipError::InvalidKmip21Value(
        ErrorReason::Invalid_Attribute,
        format!("{VENDOR_ATTR_HSS_PARAMETERS}: {reason}"),
    )
}

impl HssParameters {
    /// Build a parameter set from its levels, top to bottom.
    ///
    /// # Errors
    /// `Invalid_Attribute` when the levels break the rules of [`HssParameters`].
    pub fn new(levels: &[HssLevel]) -> Result<Self, KmipError> {
        let top = *levels.first().ok_or_else(|| invalid("no level"))?;
        if levels.len() > HSS_MAX_LEVELS {
            return Err(invalid(&format!(
                "{} levels, at most {HSS_MAX_LEVELS}",
                levels.len()
            )));
        }
        for level in levels {
            if (level.lms.family(), level.lms.m()) != (level.lm_ots.family(), level.lm_ots.n()) {
                return Err(invalid(&format!(
                    "{} and {} use different hash functions",
                    level.lms.name(),
                    level.lm_ots.name()
                )));
            }
            if (level.lms.family(), level.lms.m()) != (top.lms.family(), top.lms.m()) {
                return Err(invalid(&format!(
                    "{} does not use the hash function of the top level {}",
                    level.lms.name(),
                    top.lms.name()
                )));
            }
        }
        let mut all = [top; HSS_MAX_LEVELS];
        all.get_mut(..levels.len())
            .ok_or_else(|| invalid("too many levels"))?
            .copy_from_slice(levels);
        Ok(Self {
            levels: all,
            count: levels.len(),
        })
    }

    /// Read the `hss-parameters` vendor attribute: `Ok(None)` when absent.
    ///
    /// # Errors
    /// `Invalid_Attribute` when the attribute is not a valid parameter set text string.
    pub fn from_attributes(
        attributes: &Attributes,
        vendor_id: &str,
    ) -> Result<Option<Self>, KmipError> {
        match attributes.get_vendor_attribute_value(vendor_id, VENDOR_ATTR_HSS_PARAMETERS) {
            None => Ok(None),
            Some(VendorAttributeValue::TextString(text)) => text.parse().map(Some),
            Some(_) => Err(invalid("expected a text string")),
        }
    }

    /// The levels, top to bottom.
    #[must_use]
    pub fn levels(&self) -> &[HssLevel] {
        self.levels.get(..self.count).unwrap_or_default()
    }

    /// The top level, whose hash function every level uses.
    #[must_use]
    pub const fn top(&self) -> HssLevel {
        let [top, ..] = self.levels;
        top
    }

    /// Cryptographic length in bits: `8 * m` (192 or 256).
    #[must_use]
    pub const fn cryptographic_length(&self) -> i32 {
        if self.top().lms.m() == 24 { 192 } else { 256 }
    }

    /// Signatures the key pair can make, `2^(h_0 + … + h_{L-1})`, capped at `2^32 - 1` as
    /// `CKA_HSS_KEYS_REMAINING` is.
    #[must_use]
    pub fn total_signatures(&self) -> u64 {
        let height: u32 = self.levels().iter().map(|level| level.lms.height()).sum();
        1_u64
            .checked_shl(height)
            .map_or(HSS_MAX_SIGNATURES, |total| total.min(HSS_MAX_SIGNATURES))
    }
}

impl FromStr for HssParameters {
    type Err = KmipError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let levels = s
            .split(',')
            .map(|level| {
                let (lms, lm_ots) = level.split_once('/').ok_or_else(|| {
                    invalid(&format!("level '{level}' is not <LMS type>/<LM-OTS type>"))
                })?;
                Ok(HssLevel {
                    lms: (0x05..=0x18)
                        .filter_map(LmsType::from_code)
                        .find(|t| t.name() == lms)
                        .ok_or_else(|| invalid(&format!("unknown LMS type '{lms}'")))?,
                    lm_ots: (0x01..=0x10)
                        .filter_map(LmOtsType::from_code)
                        .find(|t| t.name() == lm_ots)
                        .ok_or_else(|| invalid(&format!("unknown LM-OTS type '{lm_ots}'")))?,
                })
            })
            .collect::<Result<Vec<_>, KmipError>>()?;
        Self::new(&levels)
    }
}

impl fmt::Display for HssParameters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, level) in self.levels().iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{}/{}", level.lms.name(), level.lm_ots.name())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TC1: &str = "LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8,LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8";

    fn reason(text: &str) -> ErrorReason {
        match text.parse::<HssParameters>() {
            Err(KmipError::InvalidKmip21Value(reason, _)) => reason,
            other => panic!("{text}: expected Invalid_Attribute, got {other:?}"),
        }
    }

    #[test]
    fn hss_every_sp800_208_pair_round_trips() {
        let mut count = 0;
        for lms in (0x05..=0x18).filter_map(LmsType::from_code) {
            for lm_ots in (0x01..=0x10).filter_map(LmOtsType::from_code) {
                let text = format!("{}/{}", lms.name(), lm_ots.name());
                let same = (lms.family(), lms.m()) == (lm_ots.family(), lm_ots.n());
                match text.parse::<HssParameters>() {
                    Ok(parameters) => {
                        assert!(same, "{text}");
                        assert_eq!(parameters.to_string(), text);
                        count += 1;
                    }
                    Err(_) => assert!(!same, "{text}"),
                }
            }
        }
        // 4 hash/size families x 5 heights x 4 Winternitz parameters
        assert_eq!(count, 80);
    }

    #[test]
    fn hss_names_match_the_iana_registry() {
        assert_eq!(LmsType(0x05).name(), "LMS_SHA256_M32_H5");
        assert_eq!(LmsType(0x0E).name(), "LMS_SHA256_M24_H25");
        assert_eq!(LmsType(0x0F).name(), "LMS_SHAKE_M32_H5");
        assert_eq!(LmsType(0x18).name(), "LMS_SHAKE_M24_H25");
        assert_eq!(LmOtsType(0x01).name(), "LMOTS_SHA256_N32_W1");
        assert_eq!(LmOtsType(0x04).name(), "LMOTS_SHA256_N32_W8");
        assert_eq!(LmOtsType(0x05).name(), "LMOTS_SHA256_N24_W1");
        assert_eq!(LmOtsType(0x0C).name(), "LMOTS_SHAKE_N32_W8");
        assert_eq!(LmOtsType(0x10).name(), "LMOTS_SHAKE_N24_W8");
        assert!(LmsType::from_code(0x04).is_none());
        assert!(LmsType::from_code(0x19).is_none());
        assert!(LmOtsType::from_code(0).is_none());
        assert!(LmOtsType::from_code(0x11).is_none());
    }

    #[test]
    fn hss_parameters_one_to_eight_levels() {
        let one: HssParameters = "LMS_SHA256_M24_H10/LMOTS_SHA256_N24_W4".parse().unwrap();
        assert_eq!(one.levels().len(), 1);
        assert_eq!(one.cryptographic_length(), 192);
        assert_eq!(one.total_signatures(), 1024);

        let tc1: HssParameters = TC1.parse().unwrap();
        assert_eq!(tc1.levels().len(), 2);
        assert_eq!(tc1.cryptographic_length(), 256);
        assert_eq!(tc1.total_signatures(), 1024);
        assert_eq!(tc1.to_string(), TC1);

        let eight = ["LMS_SHAKE_M32_H25/LMOTS_SHAKE_N32_W1"; 8].join(",");
        let eight: HssParameters = eight.parse().unwrap();
        assert_eq!(eight.levels().len(), 8);
        // 2^200 capped as CKA_HSS_KEYS_REMAINING is
        assert_eq!(eight.total_signatures(), 0xFFFF_FFFF);
        let h30: HssParameters =
            "LMS_SHA256_M32_H15/LMOTS_SHA256_N32_W8,LMS_SHA256_M32_H15/LMOTS_SHA256_N32_W8"
                .parse()
                .unwrap();
        assert_eq!(h30.total_signatures(), 1 << 30);
    }

    #[test]
    fn hss_parameters_rejects_invalid_sets() {
        let nine = ["LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8"; 9].join(",");
        for text in [
            "",
            "LMS_SHA256_M32_H5",
            "lms_sha256_m32_h5/lmots_sha256_n32_w8",
            "LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8 ",
            " LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8",
            "LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8,",
            "LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8\0",
            "LMS_SHA256_M32_H6/LMOTS_SHA256_N32_W8",
            "LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W3",
            // LM-OTS hash differs from the LMS hash
            "LMS_SHA256_M32_H5/LMOTS_SHAKE_N32_W8",
            // m != n
            "LMS_SHA256_M32_H5/LMOTS_SHA256_N24_W8",
            // levels of different families
            "LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8,LMS_SHAKE_M32_H5/LMOTS_SHAKE_N32_W8",
            "LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8,LMS_SHA256_M24_H5/LMOTS_SHA256_N24_W8",
            &nine,
        ] {
            assert_eq!(reason(text), ErrorReason::Invalid_Attribute, "{text:?}");
        }
    }

    #[test]
    fn hss_parameters_from_attributes() {
        let mut attributes = Attributes::default();
        assert_eq!(
            HssParameters::from_attributes(&attributes, "cosmian").unwrap(),
            None
        );
        attributes.set_vendor_attribute(
            "cosmian",
            VENDOR_ATTR_HSS_PARAMETERS,
            VendorAttributeValue::TextString(TC1.to_owned()),
        );
        assert_eq!(
            HssParameters::from_attributes(&attributes, "cosmian").unwrap(),
            Some(TC1.parse().unwrap())
        );
        // another vendor's attribute is not read
        assert_eq!(
            HssParameters::from_attributes(&attributes, "other").unwrap(),
            None
        );
        attributes.set_vendor_attribute(
            "cosmian",
            VENDOR_ATTR_HSS_PARAMETERS,
            VendorAttributeValue::Integer(1),
        );
        HssParameters::from_attributes(&attributes, "cosmian").unwrap_err();
    }
}
