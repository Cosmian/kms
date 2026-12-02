use std::fmt;

use clap::Args;
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{BlockCipherMode, HashingAlgorithm, MaskGenerator, PaddingMethod},
    kmip_2_1::kmip_types::{CryptographicAlgorithm, DigitalSignatureAlgorithm, RecommendedCurve},
};
use serde::{Deserialize, Serialize};

/// Selector for the built-in KMIP algorithm policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KmipPolicyId {
    Default,
    Custom,
}

impl KmipPolicyId {
    pub const VARIANTS: &'static [Self] = &[Self::Default, Self::Custom];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "DEFAULT",
            Self::Custom => "CUSTOM",
        }
    }
}

impl fmt::Display for KmipPolicyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Args)]
#[serde(default, deny_unknown_fields)]
pub struct KmipPolicyConfig {
    /// KMIP algorithm policy selector.
    ///
    /// Accepted values (case-insensitive):
    /// - `DEFAULT`: enforce the built-in conservative allowlists (aligned with ANSSI/NIST/FIPS).
    /// - `CUSTOM`: enforce the allowlists provided under `[kmip.allowlists]`.
    #[clap(long = "kmip-policy-id", env = "KMS_POLICY_ID", verbatim_doc_comment)]
    pub policy_id: Option<String>,

    /// Parameter-specific allowlists.
    ///
    /// These lists are config-only (not CLI flags) and are matched case-insensitively
    /// against KMIP enum Display names.
    ///
    /// If a list is `None`, no allowlist restriction is applied for that parameter.
    #[clap(skip)]
    #[serde(default = "KmipPolicyConfig::unrestricted_allowlists")]
    pub allowlists: KmipAllowlistsConfig,
}

impl KmipPolicyConfig {
    /// Unrestricted allowlists (all `None`). Useful as the default when policy selection is
    /// `CUSTOM` but no explicit restrictions are provided.
    #[must_use]
    pub const fn unrestricted_allowlists() -> KmipAllowlistsConfig {
        KmipAllowlistsConfig {
            algorithms: None,
            hashes: None,
            signature_algorithms: None,
            curves: None,
            block_cipher_modes: None,
            padding_methods: None,
            rsa_key_sizes: None,
            aes_key_sizes: None,
            mgf_hashes: None,
            mask_generators: None,
        }
    }
}

impl Default for KmipPolicyConfig {
    fn default() -> Self {
        // Keep this unset at the CLI/config layer: the effective default is decided when building
        // `ServerParams` (see `ServerParams::try_from`).
        Self {
            policy_id: None,
            allowlists: Self::unrestricted_allowlists(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RsaKeySize {
    #[serde(rename = "2048")]
    Rsa2048,
    #[serde(rename = "3072")]
    Rsa3072,
    #[serde(rename = "4096")]
    Rsa4096,
}

impl RsaKeySize {
    #[must_use]
    pub const fn bits(self) -> u32 {
        match self {
            Self::Rsa2048 => 2048,
            Self::Rsa3072 => 3072,
            Self::Rsa4096 => 4096,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AesKeySize {
    #[serde(rename = "128")]
    Aes128,
    #[serde(rename = "192")]
    Aes192,
    #[serde(rename = "256")]
    Aes256,
    /// Some clients express AES-XTS keys as the total key size (e.g. 512 = 2×256).
    #[serde(rename = "512")]
    Aes512,
}

impl AesKeySize {
    #[must_use]
    pub const fn bits(self) -> u32 {
        match self {
            Self::Aes128 => 128,
            Self::Aes192 => 192,
            Self::Aes256 => 256,
            Self::Aes512 => 512,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct KmipAllowlistsConfig {
    /// Allowed KMIP `CryptographicAlgorithm` values (e.g. "AES", "RSA").
    ///
    /// - `None`: do not restrict algorithms (any supported algorithm is accepted).
    /// - `[]` (empty): reject everything when the policy is enforced.
    pub algorithms: Option<Vec<CryptographicAlgorithm>>,

    /// Allowed KMIP `HashingAlgorithm` values used by operations like Hash / MAC / MGF.
    ///
    /// - `None`: do not restrict hashes.
    /// - `[]` (empty): reject everything when the policy is enforced.
    pub hashes: Option<Vec<HashingAlgorithm>>,

    /// Allowed KMIP `DigitalSignatureAlgorithm` values (e.g. `ECDSAWithSHA256`).
    ///
    /// - `None`: do not restrict signature algorithms.
    /// - `[]` (empty): reject everything when the policy is enforced.
    pub signature_algorithms: Option<Vec<DigitalSignatureAlgorithm>>,

    /// Allowed KMIP `RecommendedCurve` values for EC keys (e.g. "P256", "CURVE25519").
    ///
    /// - `None`: do not restrict curves.
    /// - `[]` (empty): reject everything when the policy is enforced.
    pub curves: Option<Vec<RecommendedCurve>>,

    /// Allowed KMIP `BlockCipherMode` values (e.g. "GCM", "XTS").
    ///
    /// - `None`: do not restrict modes.
    /// - `[]` (empty): reject everything when the policy is enforced.
    pub block_cipher_modes: Option<Vec<BlockCipherMode>>,

    /// Allowed KMIP `PaddingMethod` values (e.g. "OAEP", "PSS", `PKCS1v15`).
    ///
    /// - `None`: do not restrict paddings.
    /// - `[]` (empty): reject everything when the policy is enforced.
    pub padding_methods: Option<Vec<PaddingMethod>>,

    /// Allowed RSA key sizes (in bits), matched against KMIP `CryptographicLength`.
    ///
    /// Example: `[3072, 4096]`.
    ///
    /// - `None`: do not restrict RSA key sizes.
    /// - `[]` (empty): reject everything when the policy is enforced.
    pub rsa_key_sizes: Option<Vec<RsaKeySize>>,

    /// Allowed AES key sizes (in bits), matched against KMIP `CryptographicLength`.
    ///
    /// Example: `[128, 192, 256]`.
    ///
    /// - `None`: do not restrict AES key sizes.
    /// - `[]` (empty): reject everything when the policy is enforced.
    pub aes_key_sizes: Option<Vec<AesKeySize>>,

    /// Allowed mask generator hash values (MGF1), used by RSA-OAEP / RSA-PSS.
    ///
    /// - `None`: do not restrict MGF hashes.
    /// - `[]` (empty): reject everything when the policy is enforced.
    pub mgf_hashes: Option<Vec<HashingAlgorithm>>,

    /// Allowed KMIP `MaskGenerator` values (e.g. "MGF1").
    ///
    /// This is used by RSA-OAEP / RSA-PSS.
    ///
    /// - `None`: do not restrict mask generators.
    /// - `[]` (empty): reject everything when the policy is enforced.
    pub mask_generators: Option<Vec<MaskGenerator>>,
}

/// Default-allowlisted algorithms that only exist in non-FIPS builds.
#[cfg(feature = "non-fips")]
fn non_fips_only_algorithms() -> Vec<CryptographicAlgorithm> {
    vec![
        CryptographicAlgorithm::ChaCha20Poly1305,
        // ECIES fixed internal KDF/hash for standard curves uses SHAKE128/SHAKE256:
        // when policy is enforced, ECIES is denied unless they are allowlisted.
        CryptographicAlgorithm::SHAKE128,
        CryptographicAlgorithm::SHAKE256,
        // Configurable KEM (PQC/hybrid KEM selection at runtime).
        CryptographicAlgorithm::ConfigurableKEM,
        CryptographicAlgorithm::X448MLKEM1024,
    ]
}

/// FIPS builds have no extra default-allowlisted algorithm.
#[cfg(not(feature = "non-fips"))]
const fn non_fips_only_algorithms() -> Vec<CryptographicAlgorithm> {
    Vec::new()
}

impl KmipAllowlistsConfig {
    /// Conservative allowlists aligned with ANSSI/NIST/FIPS guidance.
    /// Used when `policy_id = "DEFAULT"`.
    #[must_use]
    pub fn conservative() -> Self {
        let mut algorithms = vec![
            // AES: the default symmetric primitive for encryption/wrapping (widest KMIP support).
            CryptographicAlgorithm::AES,
            // RSA/ECC: primary asymmetric primitives for key wrapping and signatures.
            CryptographicAlgorithm::RSA,
            CryptographicAlgorithm::ECDSA,
            // ECDH: standard KEM/KE agreement primitive for EC key agreement.
            CryptographicAlgorithm::ECDH,
            // EC: allows creation/import of generic EC keys used by ECDSA/ECDH.
            CryptographicAlgorithm::EC,
            // HMAC: message authentication with standard SHA-2 hashes.
            CryptographicAlgorithm::HMACSHA256,
            CryptographicAlgorithm::HMACSHA384,
            CryptographicAlgorithm::HMACSHA512,
            // EdDSA (FIPS 186-5).
            CryptographicAlgorithm::Ed25519,
            // ML-KEM (FIPS 203) variants, also used as the inner algorithm of hybrid KEM requests.
            CryptographicAlgorithm::MLKEM_512,
            CryptographicAlgorithm::MLKEM_768,
            CryptographicAlgorithm::MLKEM_1024,
            // Native hybrid KEM group (classical ECDH + ML-KEM).
            CryptographicAlgorithm::X25519MLKEM768,
            // ML-DSA (FIPS 204) variants.
            CryptographicAlgorithm::MLDSA_44,
            CryptographicAlgorithm::MLDSA_65,
            CryptographicAlgorithm::MLDSA_87,
        ];
        algorithms.extend(non_fips_only_algorithms());

        let signature_algorithms = vec![
            // X.509 / CMS interoperability: the most common RSA signature OIDs.
            DigitalSignatureAlgorithm::SHA256WithRSAEncryption,
            DigitalSignatureAlgorithm::SHA384WithRSAEncryption,
            DigitalSignatureAlgorithm::SHA512WithRSAEncryption,
            // RSA-PSS: modern RSA signature padding.
            DigitalSignatureAlgorithm::RSASSAPSS,
            // ECDSA with SHA-2: common defaults for EC signatures.
            DigitalSignatureAlgorithm::ECDSAWithSHA256,
            DigitalSignatureAlgorithm::ECDSAWithSHA384,
            DigitalSignatureAlgorithm::ECDSAWithSHA512,
        ];

        Self {
            algorithms: Some(algorithms),
            hashes: Some(vec![
                // SHA-2: baseline hashing algorithms for interop and policy defaults.
                HashingAlgorithm::SHA256,
                HashingAlgorithm::SHA384,
                HashingAlgorithm::SHA512,
                // ANSSI also recommends SHA-3 family (FIPS202).
                HashingAlgorithm::SHA3256,
                HashingAlgorithm::SHA3384,
                HashingAlgorithm::SHA3512,
            ]),
            signature_algorithms: Some(signature_algorithms),
            curves: Some(vec![
                // NIST P-curves: broadly supported and standard for ECDSA/ECDH.
                RecommendedCurve::P256,
                RecommendedCurve::P384,
                RecommendedCurve::P521,
                // Curve25519: common for X25519 key agreement when policy permits.
                RecommendedCurve::CURVE25519,
                // Curve448: also recommended by ANSSI.
                RecommendedCurve::CURVE448,
            ]),
            block_cipher_modes: Some(vec![
                // Recommended AEAD / wrapping modes.
                // By default we intentionally exclude legacy streaming/chaining modes (CTR/OFB/CFB)
                // and non-AEAD block chaining modes (CBC/PCBC/CBCMAC/CBCMAC etc.).
                // GCM/CCM: standard AEAD modes (GCM is the most common).
                BlockCipherMode::GCM,
                BlockCipherMode::CCM,
                // CMAC: AES-CMAC message authentication (NIST SP 800-38B); AES-GMAC uses GCM.
                BlockCipherMode::CMAC,
                // XTS: disk/storage encryption mode; included for client interoperability.
                BlockCipherMode::XTS,
                // NIST key wrap (RFC 3394) and padding variant (RFC 5649): standard wrapping.
                BlockCipherMode::NISTKeyWrap,
                BlockCipherMode::AESKeyWrapPadding,
                // Documented scheme: AES GCM-SIV.
                BlockCipherMode::GCMSIV,
            ]),
            padding_methods: Some(vec![
                // OAEP/PSS: modern RSA encryption/signature paddings.
                PaddingMethod::OAEP,
                PaddingMethod::PSS,
                // PKCS#5 / PKCS#1 v1.5: retained for interoperability with legacy clients.
                PaddingMethod::PKCS5,
            ]),
            // ANSSI: RSA-2048 is not recommended anymore (R vs. legacy), prefer 3072+.
            rsa_key_sizes: Some(vec![RsaKeySize::Rsa3072, RsaKeySize::Rsa4096]),

            // ANSSI recommends AES with 128/192/256-bit keys.
            aes_key_sizes: Some(vec![
                AesKeySize::Aes128,
                AesKeySize::Aes192,
                AesKeySize::Aes256,
            ]),
            mgf_hashes: Some(vec![
                // MGF1 hash allowlist for RSA-OAEP/RSA-PSS; keep aligned with SHA-2 defaults.
                HashingAlgorithm::SHA256,
                HashingAlgorithm::SHA384,
                HashingAlgorithm::SHA512,
            ]),
            mask_generators: Some(vec![
                // RSA-OAEP/RSA-PSS: the standard KMIP mask generator.
                MaskGenerator::MFG1,
            ]),
        }
    }
}

#[cfg(test)]
mod characterization_tests {
    use super::KmipPolicyId;

    #[test]
    fn policy_names_and_variant_order() {
        assert_eq!(KmipPolicyId::Default.as_str(), "DEFAULT");
        assert_eq!(KmipPolicyId::Custom.as_str(), "CUSTOM");
        assert_eq!(KmipPolicyId::Default.to_string(), "DEFAULT");
        assert_eq!(KmipPolicyId::Custom.to_string(), "CUSTOM");
        assert_eq!(
            KmipPolicyId::VARIANTS,
            &[KmipPolicyId::Default, KmipPolicyId::Custom]
        );
    }
}
