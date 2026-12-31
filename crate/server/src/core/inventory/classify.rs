//! Quantum-vulnerability classification of the cryptographic assets held by the KMS.
//!
//! Public-key verdicts follow NIST IR 8547 (transition to post-quantum cryptography): the
//! public-key algorithms broken by Shor's algorithm (RSA, DSA, DH, elliptic curves, `EdDSA`) are
//! *vulnerable*; the NIST post-quantum standards (ML-KEM, ML-DSA, SLH-DSA) and hash-based or
//! code-based schemes are *safe*. The symmetric rule follows NSA CNSA 2.0, not IR 8547 (which
//! keeps AES-128 as category 1): CNSA 2.0 requires 256-bit keys, so symmetric keys below 256 bits
//! (AES-128, AES-192, 3DES, ...) are flagged *at risk*. Fixed hybrids that
//! include an ML-KEM component (X25519MLKEM768, X448MLKEM1024) are *safe*: the post-quantum part
//! protects the secret. Covercrypt is *at risk*: its attributes do not tell whether the
//! post-quantum partitions are in use.

use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::{
    CryptographicAlgorithm, RecommendedCurve,
};
use openssl::pkey::{Id, PKeyRef, Public};

/// Quantum-safety verdict of one asset.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum QuantumSafety {
    /// Broken by a cryptographically relevant quantum computer (Shor).
    Vulnerable,
    /// Not broken, but with a reduced margin (Grover) or a classical fallback (hybrid).
    AtRisk,
    /// Post-quantum or quantum-resistant by construction.
    Safe,
    /// Algorithm or parameters not recorded: cannot be classified.
    Unknown,
}

impl QuantumSafety {
    /// Every verdict, in the order of the CBOM summary counters.
    pub(crate) const ALL: [Self; 4] = [Self::Vulnerable, Self::AtRisk, Self::Safe, Self::Unknown];

    /// Value of the `cosmian:quantum-safety` property.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Vulnerable => "vulnerable",
            Self::AtRisk => "at-risk",
            Self::Safe => "safe",
            Self::Unknown => "unknown",
        }
    }

    /// `true` when the asset must be flagged for migration (`Vulnerable` or `AtRisk`).
    pub(crate) const fn is_flagged(self) -> bool {
        matches!(self, Self::Vulnerable | Self::AtRisk)
    }

    /// The worse of two verdicts (a certificate is only as safe as its key and its signature).
    pub(crate) const fn worst(self, other: Self) -> Self {
        const fn rank(s: QuantumSafety) -> u8 {
            match s {
                QuantumSafety::Vulnerable => 3,
                QuantumSafety::AtRisk => 2,
                QuantumSafety::Unknown => 1,
                QuantumSafety::Safe => 0,
            }
        }
        if rank(other) > rank(self) {
            other
        } else {
            self
        }
    }
}

/// An algorithm with its parameters, as listed in the CBOM `algorithm` components.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AlgorithmClass {
    /// Display name, e.g. `RSA-2048`, `ECDSA-P256`, `AES-128`, `ML-DSA-65`.
    pub name: String,
    /// `CycloneDX` `primitive` value.
    pub primitive: &'static str,
    /// Key size, curve or parameter set.
    pub parameter_set: Option<String>,
    pub safety: QuantumSafety,
    /// NIST post-quantum security category (0 = broken by a quantum computer).
    pub nist_level: Option<u8>,
}

impl AlgorithmClass {
    /// `bom-ref` of the `algorithm` component.
    pub(crate) fn bom_ref(&self) -> String {
        format!("alg-{}", self.name.to_ascii_lowercase().replace(' ', "-"))
    }

    fn new(
        name: impl Into<String>,
        primitive: &'static str,
        parameter_set: Option<String>,
        safety: QuantumSafety,
        nist_level: Option<u8>,
    ) -> Self {
        Self {
            name: name.into(),
            primitive,
            parameter_set,
            safety,
            nist_level,
        }
    }

    fn unknown() -> Self {
        Self::new("unknown", "unknown", None, QuantumSafety::Unknown, None)
    }

    /// Broken by Shor: `name-<param>`, level 0.
    fn vulnerable(base: &str, primitive: &'static str, param: Option<String>) -> Self {
        Self::new(
            param
                .as_ref()
                .map_or_else(|| base.to_owned(), |p| format!("{base}-{p}")),
            primitive,
            param,
            QuantumSafety::Vulnerable,
            Some(0),
        )
    }

    /// Post-quantum scheme; the category is part of the parameter set.
    fn post_quantum(name: &str, primitive: &'static str, level: u8) -> Self {
        Self::new(
            name,
            primitive,
            Some(name.to_owned()),
            QuantumSafety::Safe,
            Some(level),
        )
    }

    /// Symmetric key: only the key length matters (Grover halves it; CNSA 2.0 requires 256 bits).
    fn symmetric(base: &str, primitive: &'static str, bits: Option<i32>) -> Self {
        let Some(bits) = bits else {
            return Self::new(base, primitive, None, QuantumSafety::Unknown, None);
        };
        let safety = if bits >= 256 {
            QuantumSafety::Safe
        } else {
            QuantumSafety::AtRisk
        };
        // NIST PQC security categories map to AES-128/192/256 only.
        let level = if base == "AES" {
            match bits {
                128 => Some(1),
                192 => Some(3),
                256 => Some(5),
                _ => None,
            }
        } else {
            None
        };
        Self::new(
            format!("{base}-{bits}"),
            primitive,
            Some(bits.to_string()),
            safety,
            level,
        )
    }
}

/// Classify a KMIP key by its cryptographic algorithm, length and curve.
///
/// `length` is `CryptographicLength`: the modulus size for RSA/DSA/DH and the key size for
/// symmetric algorithms.
pub(crate) fn classify_key(
    algorithm: Option<CryptographicAlgorithm>,
    length: Option<i32>,
    curve: Option<RecommendedCurve>,
) -> AlgorithmClass {
    use CryptographicAlgorithm as A;
    let Some(algorithm) = algorithm else {
        return AlgorithmClass::unknown();
    };
    let curve_param = curve.map(|c| format!("{c:?}"));
    let size_param = length.map(|l| l.to_string());
    match algorithm {
        A::RSA => AlgorithmClass::vulnerable("RSA", "pke", size_param),
        A::DSA => AlgorithmClass::vulnerable("DSA", "signature", size_param),
        A::DH => AlgorithmClass::vulnerable("DH", "key-agree", size_param),
        A::ECDSA | A::SM2 | A::GOSTR34102012 => {
            AlgorithmClass::vulnerable(&format!("{algorithm:?}"), "signature", curve_param)
        }
        A::EC | A::ECDH | A::ECMQV => {
            AlgorithmClass::vulnerable(&format!("{algorithm:?}"), "key-agree", curve_param)
        }
        A::Ed25519 | A::Ed448 => {
            AlgorithmClass::vulnerable(&format!("{algorithm:?}"), "signature", None)
        }
        A::MLKEM_512 => AlgorithmClass::post_quantum("ML-KEM-512", "kem", 1),
        A::MLKEM_768 => AlgorithmClass::post_quantum("ML-KEM-768", "kem", 3),
        A::MLKEM_1024 => AlgorithmClass::post_quantum("ML-KEM-1024", "kem", 5),
        A::X25519MLKEM768 => AlgorithmClass::post_quantum("X25519MLKEM768", "kem", 3),
        A::X448MLKEM1024 => AlgorithmClass::post_quantum("X448MLKEM1024", "kem", 5),
        A::MLDSA_44 => AlgorithmClass::post_quantum("ML-DSA-44", "signature", 2),
        A::MLDSA_65 => AlgorithmClass::post_quantum("ML-DSA-65", "signature", 3),
        A::MLDSA_87 => AlgorithmClass::post_quantum("ML-DSA-87", "signature", 5),
        A::SLHDSA_SHA2_128s
        | A::SLHDSA_SHA2_128f
        | A::SLHDSA_SHA2_192s
        | A::SLHDSA_SHA2_192f
        | A::SLHDSA_SHA2_256s
        | A::SLHDSA_SHA2_256f
        | A::SLHDSA_SHAKE_128s
        | A::SLHDSA_SHAKE_128f
        | A::SLHDSA_SHAKE_192s
        | A::SLHDSA_SHAKE_192f
        | A::SLHDSA_SHAKE_256s
        | A::SLHDSA_SHAKE_256f => slh_dsa(&format!("{algorithm:?}")),
        A::XMSS | A::SPHINCS_256 => {
            AlgorithmClass::post_quantum(&format!("{algorithm:?}"), "signature", 1)
        }
        // Both fixed Classic McEliece parameter sets are NIST category 5.
        A::McEliece6960119 | A::McEliece8192128 => {
            AlgorithmClass::post_quantum(&format!("{algorithm:?}"), "kem", 5)
        }
        // Generic McEliece: the parameter set, hence the category, is unknown.
        A::McEliece => AlgorithmClass::new("McEliece", "kem", None, QuantumSafety::Safe, None),
        // SP 800-208 assigns no NIST category to HSS/LMS.
        A::HSS_LMS => AlgorithmClass::new("HSS-LMS", "signature", None, QuantumSafety::Safe, None),
        A::CoverCrypt | A::ConfigurableKEM => AlgorithmClass::new(
            format!("{algorithm:?}"),
            "kem",
            None,
            QuantumSafety::AtRisk,
            None,
        ),
        A::AES => AlgorithmClass::symmetric("AES", "block-cipher", length),
        A::THREE_DES => AlgorithmClass::symmetric("3DES", "block-cipher", length),
        A::ChaCha20 | A::ChaCha20Poly1305 => AlgorithmClass::symmetric(
            &format!("{algorithm:?}"),
            "stream-cipher",
            length.or(Some(256)),
        ),
        A::HMACSHA1
        | A::HMACSHA224
        | A::HMACSHA256
        | A::HMACSHA384
        | A::HMACSHA512
        | A::HMACMD5
        | A::HMACSHA3224
        | A::HMACSHA3256
        | A::HMACSHA3384
        | A::HMACSHA3512
        | A::Poly1305 => AlgorithmClass::symmetric(&format!("{algorithm:?}"), "mac", length),
        A::DES
        | A::Blowfish
        | A::Camellia
        | A::CAST5
        | A::IDEA
        | A::MARS
        | A::RC2
        | A::RC4
        | A::RC5
        | A::SKIPJACK
        | A::Twofish
        | A::ARIA
        | A::SEED
        | A::SM4
        | A::GOST2814789
        | A::GOSTR34132015
        | A::FPE_FF1 => {
            AlgorithmClass::symmetric(&format!("{algorithm:?}"), "block-cipher", length)
        }
        A::OneTimePad => {
            AlgorithmClass::new("OneTimePad", "other", None, QuantumSafety::Safe, None)
        }
        // Hash functions are not key algorithms: nothing to classify.
        _ => AlgorithmClass::new(
            format!("{algorithm:?}"),
            "other",
            None,
            QuantumSafety::Unknown,
            None,
        ),
    }
}

/// `SLHDSA_SHA2_128s` -> `SLH-DSA-SHA2-128s`; the category follows from the security strength.
fn slh_dsa(variant: &str) -> AlgorithmClass {
    let name = variant.replacen("SLHDSA_", "SLH-DSA-", 1).replace('_', "-");
    let level = if name.contains("-128") {
        1
    } else if name.contains("-192") {
        3
    } else {
        5
    };
    AlgorithmClass::post_quantum(&name, "signature", level)
}

/// Classify the public key of an X.509 certificate.
pub(crate) fn classify_public_key(pkey: &PKeyRef<Public>) -> AlgorithmClass {
    use CryptographicAlgorithm as A;
    let bits = i32::try_from(pkey.bits()).ok();
    match pkey.id() {
        Id::RSA | Id::RSA_PSS => classify_key(Some(A::RSA), bits, None),
        Id::DSA => classify_key(Some(A::DSA), bits, None),
        Id::DH => classify_key(Some(A::DH), bits, None),
        Id::ED25519 => classify_key(Some(A::Ed25519), None, None),
        Id::ED448 => classify_key(Some(A::Ed448), None, None),
        Id::X25519 | Id::X448 => AlgorithmClass::vulnerable(
            if pkey.id() == Id::X25519 {
                "X25519"
            } else {
                "X448"
            },
            "key-agree",
            None,
        ),
        Id::EC => {
            let curve = pkey
                .ec_key()
                .ok()
                .and_then(|ec| ec.group().curve_name())
                .and_then(|nid| nid.short_name().ok())
                .map(str::to_owned);
            AlgorithmClass::vulnerable("ECDSA", "signature", curve)
        }
        // Provider-only algorithms (ML-DSA, ML-KEM, SLH-DSA) have no `Id` constant: name them
        // from the algorithm OID of the SubjectPublicKeyInfo.
        _ => pkey
            .public_key_to_der()
            .ok()
            .and_then(|der| pqc_name_from_spki(&der))
            .map_or_else(AlgorithmClass::unknown, |name| classify_named(&name)),
    }
}

/// Read one DER element header: `(content, rest)`; lengths above 4 bytes are rejected.
fn der_element(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&first_len, rest) = input.get(1..)?.split_first()?;
    let (len, rest) = if first_len < 0x80 {
        (usize::from(first_len), rest)
    } else {
        let n = usize::from(first_len & 0x7f);
        let bytes = rest.get(..n).filter(|_| (1..=4).contains(&n))?;
        let len = bytes
            .iter()
            .fold(0_usize, |l, b| (l << 8) | usize::from(*b));
        (len, rest.get(n..)?)
    };
    Some((rest.get(..len)?, rest.get(len..)?))
}

/// Name a NIST post-quantum public key (FIPS 203/204/205, OIDs `2.16.840.1.101.3.4.{3,4}.n`) from
/// the algorithm OID of its DER `SubjectPublicKeyInfo`.
fn pqc_name_from_spki(spki: &[u8]) -> Option<String> {
    const NIST_ARC: [u8; 7] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04];
    const SLH_DSA: [&str; 12] = [
        "SHA2-128s",
        "SHA2-128f",
        "SHA2-192s",
        "SHA2-192f",
        "SHA2-256s",
        "SHA2-256f",
        "SHAKE-128s",
        "SHAKE-128f",
        "SHAKE-192s",
        "SHAKE-192f",
        "SHAKE-256s",
        "SHAKE-256f",
    ];
    let (spki, _) = der_element(spki)?;
    let (algorithm, _) = der_element(spki)?;
    let (oid, _) = der_element(algorithm)?;
    let [group, n] = oid.strip_prefix(&NIST_ARC)?.try_into().ok()?;
    match (group, n) {
        (3, 17) => Some("ML-DSA-44".to_owned()),
        (3, 18) => Some("ML-DSA-65".to_owned()),
        (3, 19) => Some("ML-DSA-87".to_owned()),
        (3, 20..=31) => Some(format!("SLH-DSA-{}", SLH_DSA.get(usize::from(n - 20))?)),
        (4, 1) => Some("ML-KEM-512".to_owned()),
        (4, 2) => Some("ML-KEM-768".to_owned()),
        (4, 3) => Some("ML-KEM-1024".to_owned()),
        _ => None,
    }
}

/// Classify a post-quantum algorithm by its OpenSSL name (`ML-DSA-65`, `SLH-DSA-SHA2-128s`, ...).
fn classify_named(name: &str) -> AlgorithmClass {
    let upper = name.to_ascii_uppercase();
    match upper.as_str() {
        "ML-KEM-512" => classify_key(Some(CryptographicAlgorithm::MLKEM_512), None, None),
        "ML-KEM-768" => classify_key(Some(CryptographicAlgorithm::MLKEM_768), None, None),
        "ML-KEM-1024" => classify_key(Some(CryptographicAlgorithm::MLKEM_1024), None, None),
        "ML-DSA-44" => classify_key(Some(CryptographicAlgorithm::MLDSA_44), None, None),
        "ML-DSA-65" => classify_key(Some(CryptographicAlgorithm::MLDSA_65), None, None),
        "ML-DSA-87" => classify_key(Some(CryptographicAlgorithm::MLDSA_87), None, None),
        _ if upper.starts_with("SLH-DSA-") => {
            slh_dsa(&upper.replacen("SLH-DSA-", "SLHDSA_", 1).replace('-', "_"))
        }
        _ => AlgorithmClass::unknown(),
    }
}

/// Classify the signature algorithm of an X.509 certificate from its OpenSSL long name
/// (`sha256WithRSAEncryption`, `ecdsa-with-SHA384`, `ED25519`, `ML-DSA-65`, ...).
pub(crate) fn classify_signature_algorithm(long_name: &str) -> AlgorithmClass {
    // A post-quantum signature is named like its key: share its algorithm component.
    let named = classify_named(long_name);
    if named.safety != QuantumSafety::Unknown {
        return named;
    }
    let lower = long_name.to_ascii_lowercase();
    let (safety, nist_level) = if lower.contains("ml-dsa") || lower.contains("slh-dsa") {
        (QuantumSafety::Safe, None)
    } else if lower.contains("rsa")
        || lower.contains("dsa")
        || lower.contains("ed25519")
        || lower.contains("ed448")
        || lower.contains("sm2")
        || lower.contains("gost")
    {
        (QuantumSafety::Vulnerable, Some(0))
    } else {
        (QuantumSafety::Unknown, None)
    };
    AlgorithmClass::new(long_name, "signature", None, safety, nist_level)
}

#[cfg(test)]
mod tests {
    use CryptographicAlgorithm as A;

    use super::*;

    fn safety(a: A, length: Option<i32>, curve: Option<RecommendedCurve>) -> QuantumSafety {
        classify_key(Some(a), length, curve).safety
    }

    #[test]
    fn classification_table() {
        let table = [
            (A::RSA, Some(2048), QuantumSafety::Vulnerable),
            (A::RSA, Some(4096), QuantumSafety::Vulnerable),
            (A::ECDSA, Some(256), QuantumSafety::Vulnerable),
            (A::EC, Some(256), QuantumSafety::Vulnerable),
            (A::ECDH, Some(256), QuantumSafety::Vulnerable),
            (A::Ed25519, None, QuantumSafety::Vulnerable),
            (A::Ed448, None, QuantumSafety::Vulnerable),
            (A::DH, Some(2048), QuantumSafety::Vulnerable),
            (A::DSA, Some(2048), QuantumSafety::Vulnerable),
            (A::AES, Some(128), QuantumSafety::AtRisk),
            (A::AES, Some(192), QuantumSafety::AtRisk),
            (A::AES, Some(256), QuantumSafety::Safe),
            (A::AES, None, QuantumSafety::Unknown),
            (A::THREE_DES, Some(168), QuantumSafety::AtRisk),
            (A::ChaCha20Poly1305, None, QuantumSafety::Safe),
            (A::HMACSHA256, Some(256), QuantumSafety::Safe),
            (A::MLKEM_512, None, QuantumSafety::Safe),
            (A::MLKEM_768, None, QuantumSafety::Safe),
            (A::MLKEM_1024, None, QuantumSafety::Safe),
            (A::MLDSA_44, None, QuantumSafety::Safe),
            (A::MLDSA_65, None, QuantumSafety::Safe),
            (A::MLDSA_87, None, QuantumSafety::Safe),
            (A::SLHDSA_SHA2_128s, None, QuantumSafety::Safe),
            (A::SLHDSA_SHAKE_256f, None, QuantumSafety::Safe),
            (A::X25519MLKEM768, None, QuantumSafety::Safe),
            (A::CoverCrypt, None, QuantumSafety::AtRisk),
        ];
        for (algorithm, length, expected) in table {
            assert_eq!(
                safety(algorithm, length, None),
                expected,
                "{algorithm:?} {length:?}"
            );
        }
        assert_eq!(
            classify_key(None, None, None).safety,
            QuantumSafety::Unknown
        );
    }

    #[test]
    fn flagged_means_vulnerable_or_at_risk() {
        assert!(QuantumSafety::Vulnerable.is_flagged());
        assert!(QuantumSafety::AtRisk.is_flagged());
        assert!(!QuantumSafety::Safe.is_flagged());
        assert!(!QuantumSafety::Unknown.is_flagged());
        assert_eq!(
            QuantumSafety::Safe.worst(QuantumSafety::Vulnerable),
            QuantumSafety::Vulnerable
        );
        assert_eq!(
            QuantumSafety::Safe.worst(QuantumSafety::Unknown),
            QuantumSafety::Unknown
        );
    }

    #[test]
    fn names_levels_and_primitives() {
        let rsa = classify_key(Some(A::RSA), Some(3072), None);
        assert_eq!(
            (rsa.name.as_str(), rsa.primitive, rsa.nist_level),
            ("RSA-3072", "pke", Some(0))
        );
        let ec = classify_key(Some(A::ECDSA), Some(256), Some(RecommendedCurve::P256));
        assert_eq!(ec.name, "ECDSA-P256");
        let aes = classify_key(Some(A::AES), Some(256), None);
        assert_eq!((aes.name.as_str(), aes.nist_level), ("AES-256", Some(5)));
        let slh = classify_key(Some(A::SLHDSA_SHA2_128s), None, None);
        assert_eq!(
            (slh.name.as_str(), slh.nist_level),
            ("SLH-DSA-SHA2-128s", Some(1))
        );
        assert_eq!(
            classify_key(Some(A::McEliece8192128), None, None).nist_level,
            Some(5)
        );
        let mceliece = classify_key(Some(A::McEliece), None, None);
        assert_eq!(
            (mceliece.safety, mceliece.nist_level),
            (QuantumSafety::Safe, None)
        );
        let hss = classify_key(Some(A::HSS_LMS), Some(256), None);
        assert_eq!(
            (hss.name.as_str(), hss.primitive, hss.safety, hss.nist_level),
            ("HSS-LMS", "signature", QuantumSafety::Safe, None)
        );
        assert_eq!(
            classify_key(Some(A::MLDSA_65), None, None).bom_ref(),
            "alg-ml-dsa-65"
        );
    }

    #[test]
    fn pqc_openssl_names() {
        assert_eq!(classify_named("ML-DSA-65").safety, QuantumSafety::Safe);
        assert_eq!(classify_named("SLH-DSA-SHAKE-192s").nist_level, Some(3));
        assert_eq!(classify_named("whatever").safety, QuantumSafety::Unknown);
    }

    #[test]
    fn signature_algorithm_names() {
        let rsa = classify_signature_algorithm("sha256WithRSAEncryption");
        assert_eq!(
            (rsa.name.as_str(), rsa.primitive, rsa.safety, rsa.nist_level),
            (
                "sha256WithRSAEncryption",
                "signature",
                QuantumSafety::Vulnerable,
                Some(0)
            )
        );
        assert_eq!(
            classify_signature_algorithm("ecdsa-with-SHA384").safety,
            QuantumSafety::Vulnerable
        );
        // named like the key, with its security category
        assert_eq!(
            classify_signature_algorithm("ML-DSA-65"),
            classify_key(Some(A::MLDSA_65), None, None)
        );
        for name in ["SM2-with-SM3", "GOST R 34.10-2012 with GOST R 34.11-2012"] {
            assert_eq!(
                classify_signature_algorithm(name).safety,
                QuantumSafety::Vulnerable
            );
        }
        let unknown = classify_signature_algorithm("unknown");
        assert_eq!(
            (unknown.safety, unknown.nist_level),
            (QuantumSafety::Unknown, None)
        );
    }
}
