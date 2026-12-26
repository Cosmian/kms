use crate::traits::DigestType;

#[derive(Debug, Clone)]
pub enum SignatureAlgorithm {
    Ecdsa,
    /// `CKM_ECDSA_SHA{256,384,512}` (PKCS#11 v3.1, ECDSA with hashing): the input is the message
    /// and the token hashes it with `digest`, whereas bare [`Self::Ecdsa`] takes a digest.
    EcdsaHashed {
        digest: DigestType,
    },
    EdDsa,
    RsaRaw,
    RsaPkcs1v15Raw,
    RsaPkcs1v15Sha1,
    RsaPkcs1v15Sha384,
    RsaPkcs1v15Sha256,
    RsaPkcs1v15Sha512,
    RsaPss {
        digest: DigestType,
        mask_generation_function: DigestType,
        salt_length: u64,
    },
    /// `CKM_SHA{256,384,512}_RSA_PKCS_PSS` (PKCS#11 v3.1 §6.1.17): the input is the message and
    /// the token hashes it with `digest`, whereas bare [`Self::RsaPss`] (§6.1.10) takes a digest.
    RsaPssHashed {
        digest: DigestType,
        mask_generation_function: DigestType,
        salt_length: u64,
    },
}
