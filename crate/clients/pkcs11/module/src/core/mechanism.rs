// Copyright 2024 Cosmian Tech SAS
// Changes made to the original code are
// licensed under the Business Source License version 1.1.
//
// Original code:
// Copyright 2022 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::slice;

use cosmian_logger::{debug, error};
use pkcs11_sys::{
    CK_GCM_PARAMS, CK_MECHANISM, CK_MECHANISM_TYPE, CK_RSA_PKCS_OAEP_PARAMS,
    CK_RSA_PKCS_PSS_PARAMS, CKG_MGF1_SHA1, CKG_MGF1_SHA224, CKG_MGF1_SHA256, CKG_MGF1_SHA384,
    CKG_MGF1_SHA512, CKM_AES_CBC, CKM_AES_CBC_PAD, CKM_AES_CMAC, CKM_AES_GCM, CKM_AES_GMAC,
    CKM_AES_KEY_GEN, CKM_ECDSA, CKM_ECDSA_SHA256, CKM_ECDSA_SHA384, CKM_ECDSA_SHA512, CKM_EDDSA,
    CKM_RSA_PKCS, CKM_RSA_PKCS_OAEP, CKM_RSA_PKCS_PSS, CKM_SHA_1, CKM_SHA1_RSA_PKCS, CKM_SHA224,
    CKM_SHA256, CKM_SHA256_RSA_PKCS, CKM_SHA256_RSA_PKCS_PSS, CKM_SHA384, CKM_SHA384_RSA_PKCS,
    CKM_SHA384_RSA_PKCS_PSS, CKM_SHA512, CKM_SHA512_RSA_PKCS, CKM_SHA512_RSA_PKCS_PSS,
    CKZ_DATA_SPECIFIED,
};

use crate::{
    ModuleError, ModuleResult, not_null,
    traits::{
        AES_GMAC_IV_SIZE, DigestType, EncryptionAlgorithm, KeyAlgorithm, MacAlgorithm,
        SignatureAlgorithm,
    },
};

pub const AES_IV_SIZE: usize = 16;

/// Maximum accepted `CKM_AES_GCM` nonce (`pIv`) length in bytes. 12 bytes (96 bits) is the
/// standard/recommended GCM nonce size; a generous upper bound is kept to accept
/// non-standard-but-valid nonce lengths without allowing unbounded allocation from a
/// caller-supplied `ulIvLen`.
pub const AES_GCM_MAX_IV_SIZE: usize = 128;

/// Maximum accepted `CKM_AES_GCM` additional authenticated data (`pAAD`) length in bytes.
/// Bounds the allocation driven by the caller-supplied `ulAADLen`.
pub const AES_GCM_MAX_AAD_SIZE: usize = 1 << 20; // 1 MiB

/// The only authentication tag length supported by the KMS's AES-GCM backend (128 bits / 16
/// bytes), matching `AES_128_GCM_MAC_LENGTH`/`AES_192_GCM_MAC_LENGTH`/`AES_256_GCM_MAC_LENGTH`
/// in `crate/crypto`.
pub const AES_GCM_TAG_BITS: pkcs11_sys::CK_ULONG = 128;

/// `CK_ULONG` is `u32` on Windows and `u64` elsewhere; widen it to `u64`.
#[cfg(windows)]
fn ck_ulong_to_u64(value: pkcs11_sys::CK_ULONG) -> u64 {
    u64::from(value)
}

/// `CK_ULONG` is `u32` on Windows and `u64` elsewhere; widen it to `u64`.
#[cfg(not(windows))]
const fn ck_ulong_to_u64(value: pkcs11_sys::CK_ULONG) -> u64 {
    value
}

/// Minimum / maximum AES key size, in bytes, reported for `CKM_AES_CMAC` and `CKM_AES_GMAC`.
pub const AES_MAC_KEY_SIZE_RANGE: (pkcs11_sys::CK_ULONG, pkcs11_sys::CK_ULONG) = (16, 32);

pub const SUPPORTED_SIGNATURE_MECHANISMS: &[CK_MECHANISM_TYPE] = &[
    CKM_RSA_PKCS,
    CKM_SHA1_RSA_PKCS,
    CKM_SHA256_RSA_PKCS,
    CKM_SHA384_RSA_PKCS,
    CKM_SHA512_RSA_PKCS,
    CKM_ECDSA,
    CKM_ECDSA_SHA256,
    CKM_ECDSA_SHA384,
    CKM_ECDSA_SHA512,
    CKM_EDDSA,
    CKM_RSA_PKCS_PSS,
    CKM_SHA256_RSA_PKCS_PSS,
    CKM_SHA384_RSA_PKCS_PSS,
    CKM_SHA512_RSA_PKCS_PSS,
    CKM_AES_KEY_GEN,
    CKM_AES_CBC,
    CKM_AES_CBC_PAD,
    CKM_AES_GCM,
    CKM_AES_CMAC,
    CKM_AES_GMAC,
];

pub enum Mechanism {
    AesKeyGen,
    AesCbc {
        iv: [u8; AES_IV_SIZE],
    },
    AesCbcPad {
        iv: [u8; AES_IV_SIZE],
    },
    /// `CKM_AES_GCM` (PKCS#11 v3.0). `iv` is the nonce (`pIv`); `aad` is the additional
    /// authenticated data (`pAAD`, may be empty). The authentication tag length
    /// (`ulTagBits`) is validated to be exactly 128 bits at parse time and is not stored,
    /// since the KMS backend always uses a 16-byte GCM tag.
    AesGcm {
        iv: Vec<u8>,
        aad: Vec<u8>,
    },
    /// `CKM_AES_CMAC` (NIST SP 800-38B, no parameter): 16-byte tag computed by the KMS.
    AesCmac,
    /// `CKM_AES_GMAC` (PKCS#11 v3.0 §2.13.4, NIST SP 800-38D). The parameter is a `CK_GCM_PARAMS`
    /// whose 12-byte IV is `iv`; the message is the `pData` of `C_Sign` / `C_Verify` and the
    /// signature is the 16-byte tag.
    AesGmac {
        iv: [u8; AES_GMAC_IV_SIZE],
    },
    Ecdsa,
    /// `CKM_ECDSA_SHA{256,384,512}`: unlike [`Self::Ecdsa`], the input is the message and the
    /// token hashes it. pkcs11-provider signs TLS handshakes with these (#1833).
    EcdsaSha256,
    EcdsaSha384,
    EcdsaSha512,
    EdDsa,
    RsaPkcs,
    RsaPkcsSha1,
    RsaPkcsSha256,
    RsaPkcsSha384,
    RsaPkcsSha512,
    RsaPss {
        digest_algorithm: DigestType,
        mask_generation_function: DigestType,
        salt_length: u64,
    },
    /// `CKM_SHA{256,384,512}_RSA_PKCS_PSS` (PKCS#11 v3.1 §6.1.17): unlike [`Self::RsaPss`],
    /// the input is the message and the token hashes it with `digest_algorithm`, which the
    /// parser checked equals the mechanism's hash.
    RsaPssHashed {
        digest_algorithm: DigestType,
        mask_generation_function: DigestType,
        salt_length: u64,
    },
    /// `CKM_RSA_PKCS_OAEP` (SHA-256 hash / MGF1-SHA256 mask), matching the KMS
    /// server's `HsmEncryptionAlgorithm::RsaOaepSha256`. Other hash/MGF
    /// combinations are rejected as `MechanismInvalid`, mirroring the fact
    /// that the KMS backend only exposes the SHA-256 OAEP variant here.
    RsaOaep,
}

/// Prints the byte parameters (`iv`, `aad`) as lengths only, never their content.
impl std::fmt::Debug for Mechanism {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AesKeyGen => f.write_str("AesKeyGen"),
            Self::AesCbc { iv } => f.debug_struct("AesCbc").field("iv_len", &iv.len()).finish(),
            Self::AesCbcPad { iv } => f
                .debug_struct("AesCbcPad")
                .field("iv_len", &iv.len())
                .finish(),
            Self::AesGcm { iv, aad } => f
                .debug_struct("AesGcm")
                .field("iv_len", &iv.len())
                .field("aad_len", &aad.len())
                .finish(),
            Self::AesCmac => f.write_str("AesCmac"),
            Self::AesGmac { iv } => f
                .debug_struct("AesGmac")
                .field("iv_len", &iv.len())
                .finish(),
            Self::Ecdsa => f.write_str("Ecdsa"),
            Self::EcdsaSha256 => f.write_str("EcdsaSha256"),
            Self::EcdsaSha384 => f.write_str("EcdsaSha384"),
            Self::EcdsaSha512 => f.write_str("EcdsaSha512"),
            Self::EdDsa => f.write_str("EdDsa"),
            Self::RsaPkcs => f.write_str("RsaPkcs"),
            Self::RsaPkcsSha1 => f.write_str("RsaPkcsSha1"),
            Self::RsaPkcsSha256 => f.write_str("RsaPkcsSha256"),
            Self::RsaPkcsSha384 => f.write_str("RsaPkcsSha384"),
            Self::RsaPkcsSha512 => f.write_str("RsaPkcsSha512"),
            Self::RsaPss {
                digest_algorithm,
                mask_generation_function,
                salt_length,
            } => f
                .debug_struct("RsaPss")
                .field("digest_algorithm", digest_algorithm)
                .field("mask_generation_function", mask_generation_function)
                .field("salt_length", salt_length)
                .finish(),
            Self::RsaPssHashed {
                digest_algorithm,
                mask_generation_function,
                salt_length,
            } => f
                .debug_struct("RsaPssHashed")
                .field("digest_algorithm", digest_algorithm)
                .field("mask_generation_function", mask_generation_function)
                .field("salt_length", salt_length)
                .finish(),
            Self::RsaOaep => f.write_str("RsaOaep"),
        }
    }
}

/// Parses a raw `CK_MECHANISM` into a [`Mechanism`].
///
/// # Safety
///
/// `mechanism.pParameter` must be null or point to `mechanism.ulParameterLen` readable bytes
/// laid out as the parameter structure required by `mechanism.mechanism`.
#[expect(
    unsafe_code,
    reason = "dereferences the C caller's mechanism parameter pointer"
)]
pub unsafe fn parse_mechanism(mechanism: CK_MECHANISM) -> Result<Mechanism, ModuleError> {
    debug!("parse_mechanism: {mechanism:?}");
    match mechanism.mechanism {
        CKM_AES_KEY_GEN => Ok(Mechanism::AesKeyGen),
        CKM_AES_CBC_PAD | CKM_AES_CBC => {
            not_null!(
                mechanism.pParameter,
                "parse_mechanism: CKM_AES_CBC pParameter"
            );
            if usize::try_from(mechanism.ulParameterLen)? != AES_IV_SIZE {
                return Err(ModuleError::BadArguments(format!(
                    "AES IV size incorrect. {AES_IV_SIZE} bytes expected"
                )));
            }
            // SAFETY: pParameter is non-null and the caller declared AES_IV_SIZE readable bytes
            // (PKCS#11 v3.0 §2.10.3)
            let iv_slice =
                unsafe { slice::from_raw_parts(mechanism.pParameter.cast::<u8>(), AES_IV_SIZE) };
            let mut iv = [0_u8; AES_IV_SIZE];
            iv.copy_from_slice(iv_slice);
            debug!("parse_mechanism: iv: {} bytes", iv.len());
            match mechanism.mechanism {
                CKM_AES_CBC_PAD => Ok(Mechanism::AesCbcPad { iv }),
                _ => Ok(Mechanism::AesCbc { iv }),
            }
        }

        CKM_AES_GCM => {
            let mechanism_type = mechanism.mechanism;
            let parameter_ptr = mechanism.pParameter;
            let parameter_len = mechanism.ulParameterLen;
            not_null!(parameter_ptr, "parse_mechanism: CKM_AES_GCM pParameter");
            if (usize::try_from(parameter_len)?) != std::mem::size_of::<CK_GCM_PARAMS>() {
                error!(
                    "CKM_AES_GCM pParameter incorrect size: {} != {}",
                    parameter_len,
                    std::mem::size_of::<CK_GCM_PARAMS>()
                );
                return Err(ModuleError::MechanismInvalid(mechanism_type));
            }
            // SAFETY: `parameter_ptr` was just checked non-null and the pointed-to buffer was
            // checked above to be exactly `size_of::<CK_GCM_PARAMS>()` bytes, as required by the
            // PKCS#11 v3.0 spec for `CKM_AES_GCM`. `read_unaligned` is used (rather than `read`)
            // because PKCS#11 callers are C code and may pass a pointer with no alignment
            // guarantee; `read` on an unaligned pointer is undefined behavior.
            let params: CK_GCM_PARAMS =
                unsafe { parameter_ptr.cast::<CK_GCM_PARAMS>().read_unaligned() };
            // Bind to a local to avoid taking a reference to a packed struct field (which is
            // itself unaligned and undefined behavior even if never dereferenced), per
            // https://github.com/rust-lang/rust/issues/82523.
            let tag_bits = params.ulTagBits;

            if tag_bits != AES_GCM_TAG_BITS {
                error!(
                    "CKM_AES_GCM: unsupported ulTagBits {} (only {} is supported)",
                    tag_bits, AES_GCM_TAG_BITS
                );
                return Err(ModuleError::MechanismInvalid(mechanism_type));
            }

            let iv_len = usize::try_from(params.ulIvLen)?;
            if iv_len == 0 || iv_len > AES_GCM_MAX_IV_SIZE {
                return Err(ModuleError::BadArguments(format!(
                    "CKM_AES_GCM: invalid ulIvLen {iv_len} (must be in 1..={AES_GCM_MAX_IV_SIZE})"
                )));
            }
            not_null!(params.pIv, "parse_mechanism: CKM_AES_GCM pIv");
            // SAFETY: `pIv` was just checked non-null and `iv_len` was validated above to be
            // within the bounded `AES_GCM_MAX_IV_SIZE`, matching the caller-supplied `ulIvLen`.
            let iv = unsafe { slice::from_raw_parts(params.pIv.cast::<u8>(), iv_len) }.to_vec();

            let aad_len = usize::try_from(params.ulAADLen)?;
            if aad_len > AES_GCM_MAX_AAD_SIZE {
                return Err(ModuleError::BadArguments(format!(
                    "CKM_AES_GCM: ulAADLen {aad_len} exceeds the maximum of \
                     {AES_GCM_MAX_AAD_SIZE} bytes"
                )));
            }
            let aad = if aad_len == 0 {
                Vec::new()
            } else {
                not_null!(params.pAAD, "parse_mechanism: CKM_AES_GCM pAAD");
                // SAFETY: `pAAD` was just checked non-null (for a non-zero length) and
                // `aad_len` was validated above to be within the bounded `AES_GCM_MAX_AAD_SIZE`,
                // matching the caller-supplied `ulAADLen`.
                unsafe { slice::from_raw_parts(params.pAAD.cast::<u8>(), aad_len) }.to_vec()
            };

            debug!(
                "parse_mechanism: CKM_AES_GCM iv_len: {}, aad_len: {}",
                iv.len(),
                aad.len()
            );
            Ok(Mechanism::AesGcm { iv, aad })
        }

        CKM_AES_CMAC => {
            // Bind to a local to avoid a reference to a packed struct field.
            let parameter_len = mechanism.ulParameterLen;
            if parameter_len != 0 {
                error!("CKM_AES_CMAC takes no parameter but ulParameterLen is {parameter_len}");
                return Err(ModuleError::MechanismInvalid(mechanism.mechanism));
            }
            Ok(Mechanism::AesCmac)
        }

        CKM_AES_GMAC => {
            let mechanism_type = mechanism.mechanism;
            let parameter_ptr = mechanism.pParameter;
            let parameter_len = mechanism.ulParameterLen;
            not_null!(parameter_ptr, "parse_mechanism: CKM_AES_GMAC pParameter");
            if (usize::try_from(parameter_len)?) != std::mem::size_of::<CK_GCM_PARAMS>() {
                error!(
                    "CKM_AES_GMAC pParameter incorrect size: {} != {}",
                    parameter_len,
                    std::mem::size_of::<CK_GCM_PARAMS>()
                );
                return Err(ModuleError::MechanismInvalid(mechanism_type));
            }
            // SAFETY: `parameter_ptr` was just checked non-null and the pointed-to buffer was
            // checked above to be exactly `size_of::<CK_GCM_PARAMS>()` bytes, as required by the
            // PKCS#11 v3.0 spec for `CKM_AES_GMAC`; `read_unaligned` because PKCS#11 callers are C
            // code that may pass an unaligned pointer.
            let params: CK_GCM_PARAMS =
                unsafe { parameter_ptr.cast::<CK_GCM_PARAMS>().read_unaligned() };
            // Bind to locals to avoid references to packed struct fields.
            let tag_bits = params.ulTagBits;
            let iv_len = usize::try_from(params.ulIvLen)?;
            let aad_len = params.ulAADLen;
            if tag_bits != AES_GCM_TAG_BITS {
                error!(
                    "CKM_AES_GMAC: unsupported ulTagBits {tag_bits} (only {AES_GCM_TAG_BITS} is supported)"
                );
                return Err(ModuleError::MechanismInvalid(mechanism_type));
            }
            if iv_len != AES_GMAC_IV_SIZE {
                return Err(ModuleError::BadArguments(format!(
                    "CKM_AES_GMAC: invalid ulIvLen {iv_len} (must be {AES_GMAC_IV_SIZE})"
                )));
            }
            // GMAC authenticates the C_Sign / C_Verify data: the parameter carries no AAD.
            if aad_len != 0 {
                return Err(ModuleError::BadArguments(format!(
                    "CKM_AES_GMAC: ulAADLen is {aad_len}, the message is the C_Sign data (must be 0)"
                )));
            }
            not_null!(params.pIv, "parse_mechanism: CKM_AES_GMAC pIv");
            let mut iv = [0_u8; AES_GMAC_IV_SIZE];
            // SAFETY: `pIv` was just checked non-null and `iv_len` was validated above to be
            // exactly `AES_GMAC_IV_SIZE`, matching the caller-supplied `ulIvLen`; `u8` has no
            // alignment requirement.
            iv.copy_from_slice(unsafe {
                slice::from_raw_parts(params.pIv.cast::<u8>(), AES_GMAC_IV_SIZE)
            });
            Ok(Mechanism::AesGmac { iv })
        }
        CKM_ECDSA => Ok(Mechanism::Ecdsa),
        CKM_ECDSA_SHA256 => Ok(Mechanism::EcdsaSha256),
        CKM_ECDSA_SHA384 => Ok(Mechanism::EcdsaSha384),
        CKM_ECDSA_SHA512 => Ok(Mechanism::EcdsaSha512),
        CKM_EDDSA => Ok(Mechanism::EdDsa),
        CKM_RSA_PKCS => Ok(Mechanism::RsaPkcs),
        CKM_SHA1_RSA_PKCS => Ok(Mechanism::RsaPkcsSha1),
        CKM_SHA256_RSA_PKCS => Ok(Mechanism::RsaPkcsSha256),
        CKM_SHA384_RSA_PKCS => Ok(Mechanism::RsaPkcsSha384),
        CKM_SHA512_RSA_PKCS => Ok(Mechanism::RsaPkcsSha512),
        CKM_RSA_PKCS_PSS => {
            // SAFETY: forwarded from this function's contract on `pParameter`.
            let (digest_algorithm, mask_generation_function, salt_length) =
                unsafe { read_pss_params(mechanism) }?;
            Ok(Mechanism::RsaPss {
                digest_algorithm,
                mask_generation_function,
                salt_length,
            })
        }
        CKM_SHA256_RSA_PKCS_PSS | CKM_SHA384_RSA_PKCS_PSS | CKM_SHA512_RSA_PKCS_PSS => {
            let mechanism_type = mechanism.mechanism;
            let mechanism_digest = match mechanism_type {
                CKM_SHA256_RSA_PKCS_PSS => DigestType::Sha256,
                CKM_SHA384_RSA_PKCS_PSS => DigestType::Sha384,
                _ => DigestType::Sha512,
            };
            // SAFETY: forwarded from this function's contract on `pParameter`.
            let (digest_algorithm, mask_generation_function, salt_length) =
                unsafe { read_pss_params(mechanism) }?;
            // PKCS#11 v3.1 §6.1.9: with a hashing mechanism, `hashAlg` must match its hash.
            if digest_algorithm != mechanism_digest {
                error!(
                    "parse_mechanism: hashAlg {digest_algorithm:?} does not match the hash of \
                     mechanism {mechanism_type:#x} ({mechanism_digest:?})"
                );
                return Err(ModuleError::MechanismInvalid(mechanism_type));
            }
            Ok(Mechanism::RsaPssHashed {
                digest_algorithm,
                mask_generation_function,
                salt_length,
            })
        }
        CKM_RSA_PKCS_OAEP => {
            let mechanism_type = mechanism.mechanism;
            let parameter_ptr = mechanism.pParameter;
            let parameter_len = mechanism.ulParameterLen;
            not_null!(
                parameter_ptr,
                "parse_mechanism: CKM_RSA_PKCS_OAEP pParameter"
            );
            if (usize::try_from(parameter_len)?) != std::mem::size_of::<CK_RSA_PKCS_OAEP_PARAMS>() {
                error!(
                    "CKM_RSA_PKCS_OAEP pParameter incorrect size: {} != {}",
                    parameter_len,
                    std::mem::size_of::<CK_RSA_PKCS_OAEP_PARAMS>()
                );
                return Err(ModuleError::MechanismInvalid(mechanism_type));
            }
            // SAFETY: `parameter_ptr` was just checked non-null and the pointed-to buffer was
            // checked above to be exactly `size_of::<CK_RSA_PKCS_OAEP_PARAMS>()` bytes, as
            // required by the PKCS#11 spec for `CKM_RSA_PKCS_OAEP`. `read_unaligned` is used
            // (rather than `read`) because PKCS#11 callers are C code and may pass a pointer
            // with no alignment guarantee.
            let params: CK_RSA_PKCS_OAEP_PARAMS = unsafe {
                parameter_ptr
                    .cast::<CK_RSA_PKCS_OAEP_PARAMS>()
                    .read_unaligned()
            };
            let hash_alg = params.hashAlg;
            let mgf = params.mgf;
            let source = params.source;
            let source_data_len = params.ulSourceDataLen;
            if hash_alg != CKM_SHA256 || mgf != CKG_MGF1_SHA256 {
                error!(
                    "CKM_RSA_PKCS_OAEP: unsupported hashAlg/mgf combination {hash_alg}/{mgf} \
                     (only SHA-256/MGF1-SHA256 is supported)"
                );
                return Err(ModuleError::MechanismInvalid(mechanism_type));
            }
            if source != CKZ_DATA_SPECIFIED || source_data_len != 0 {
                return Err(ModuleError::BadArguments(
                    "CKM_RSA_PKCS_OAEP: a non-empty source/label is not supported".to_owned(),
                ));
            }
            Ok(Mechanism::RsaOaep)
        }
        _ => Err(ModuleError::MechanismInvalid(mechanism.mechanism)),
    }
}

/// Reads the `CK_RSA_PKCS_PSS_PARAMS` of a PSS mechanism and returns its
/// `(hashAlg, MGF1 hash, sLen)`. An unknown hash or MGF, a null `pParameter` or a
/// `ulParameterLen` other than the structure size is rejected before or instead of the read.
///
/// # Safety
///
/// `mechanism.pParameter` must be null or point to `mechanism.ulParameterLen` readable bytes.
#[expect(
    unsafe_code,
    reason = "dereferences the C caller's mechanism parameter pointer"
)]
unsafe fn read_pss_params(mechanism: CK_MECHANISM) -> ModuleResult<(DigestType, DigestType, u64)> {
    //  Bind to locals to prevent unaligned reads https://github.com/rust-lang/rust/issues/82523
    let mechanism_type = mechanism.mechanism;
    let parameter_ptr = mechanism.pParameter;
    let parameter_len = mechanism.ulParameterLen;
    not_null!(parameter_ptr, "parse_mechanism: parameter_ptr");
    if (usize::try_from(parameter_len)?) != std::mem::size_of::<CK_RSA_PKCS_PSS_PARAMS>() {
        error!(
            "pParameter incorrect: {} != {}",
            parameter_len,
            std::mem::size_of::<CK_RSA_PKCS_PSS_PARAMS>()
        );
        return Err(ModuleError::MechanismInvalid(mechanism_type));
    }
    // `read_unaligned` is used instead of `read` because PKCS#11 callers are C code and
    // may pass a pointer with no alignment guarantee.
    // SAFETY: `parameter_ptr` is non-null and `parameter_len` equals
    // `size_of::<CK_RSA_PKCS_PSS_PARAMS>()` (both checked above).
    let params: CK_RSA_PKCS_PSS_PARAMS = unsafe {
        parameter_ptr
            .cast::<CK_RSA_PKCS_PSS_PARAMS>()
            .read_unaligned()
    };
    let mgf = params.mgf;
    let hash_alg = params.hashAlg;
    let salt_len = params.sLen;

    let mgf = match mgf {
        CKG_MGF1_SHA1 => DigestType::Sha1,
        CKG_MGF1_SHA224 => DigestType::Sha224,
        CKG_MGF1_SHA256 => DigestType::Sha256,
        CKG_MGF1_SHA384 => DigestType::Sha384,
        CKG_MGF1_SHA512 => DigestType::Sha512,
        _ => {
            error!("Unsupported mgf: {}", mgf);
            return Err(ModuleError::MechanismInvalid(mechanism_type));
        }
    };

    let hash_alg = match hash_alg {
        CKM_SHA_1 => DigestType::Sha1,
        CKM_SHA224 => DigestType::Sha224,
        CKM_SHA256 => DigestType::Sha256,
        CKM_SHA384 => DigestType::Sha384,
        CKM_SHA512 => DigestType::Sha512,
        _ => {
            error!("Unsupported hashAlg: {}", hash_alg);
            return Err(ModuleError::MechanismInvalid(mechanism_type));
        }
    };

    Ok((hash_alg, mgf, ck_ulong_to_u64(salt_len)))
}

impl From<&Mechanism> for CK_MECHANISM_TYPE {
    fn from(mechanism: &Mechanism) -> Self {
        match mechanism {
            Mechanism::AesKeyGen => CKM_AES_KEY_GEN,
            Mechanism::AesCbcPad { .. } => CKM_AES_CBC_PAD,
            Mechanism::AesCbc { .. } => CKM_AES_CBC,
            Mechanism::AesGcm { .. } => CKM_AES_GCM,
            Mechanism::AesCmac => CKM_AES_CMAC,
            Mechanism::AesGmac { .. } => CKM_AES_GMAC,
            Mechanism::Ecdsa => CKM_ECDSA,
            Mechanism::EcdsaSha256 => CKM_ECDSA_SHA256,
            Mechanism::EcdsaSha384 => CKM_ECDSA_SHA384,
            Mechanism::EcdsaSha512 => CKM_ECDSA_SHA512,
            Mechanism::EdDsa => CKM_EDDSA,
            Mechanism::RsaPkcs => CKM_RSA_PKCS,
            Mechanism::RsaPkcsSha1 => CKM_SHA1_RSA_PKCS,
            Mechanism::RsaPkcsSha256 => CKM_SHA256_RSA_PKCS,
            Mechanism::RsaPkcsSha384 => CKM_SHA384_RSA_PKCS,
            Mechanism::RsaPkcsSha512 => CKM_SHA512_RSA_PKCS,
            Mechanism::RsaOaep => CKM_RSA_PKCS_OAEP,
            Mechanism::RsaPss { .. } => CKM_RSA_PKCS_PSS,
            Mechanism::RsaPssHashed {
                digest_algorithm, ..
            } => match digest_algorithm {
                DigestType::Sha256 => CKM_SHA256_RSA_PKCS_PSS,
                DigestType::Sha384 => CKM_SHA384_RSA_PKCS_PSS,
                DigestType::Sha512 => CKM_SHA512_RSA_PKCS_PSS,
                // The parser only builds `RsaPssHashed` with SHA-256/384/512.
                DigestType::Sha1 | DigestType::Sha224 => CKM_RSA_PKCS_PSS,
            },
        }
    }
}

impl TryFrom<Mechanism> for SignatureAlgorithm {
    type Error = ModuleError;

    fn try_from(mechanism: Mechanism) -> ModuleResult<Self> {
        match mechanism {
            Mechanism::Ecdsa => Ok(Self::Ecdsa),
            Mechanism::EcdsaSha256 => Ok(Self::EcdsaHashed {
                digest: DigestType::Sha256,
            }),
            Mechanism::EcdsaSha384 => Ok(Self::EcdsaHashed {
                digest: DigestType::Sha384,
            }),
            Mechanism::EcdsaSha512 => Ok(Self::EcdsaHashed {
                digest: DigestType::Sha512,
            }),
            Mechanism::EdDsa => Ok(Self::EdDsa),
            Mechanism::RsaPkcs => Ok(Self::RsaPkcs1v15Raw),
            Mechanism::RsaPkcsSha1 => Ok(Self::RsaPkcs1v15Sha1),
            Mechanism::RsaPkcsSha256 => Ok(Self::RsaPkcs1v15Sha256),
            Mechanism::RsaPkcsSha384 => Ok(Self::RsaPkcs1v15Sha384),
            Mechanism::RsaPkcsSha512 => Ok(Self::RsaPkcs1v15Sha512),
            Mechanism::RsaPss {
                digest_algorithm,
                mask_generation_function,
                salt_length,
            } => Ok(Self::RsaPss {
                digest: digest_algorithm,
                mask_generation_function,
                salt_length,
            }),
            Mechanism::RsaPssHashed {
                digest_algorithm,
                mask_generation_function,
                salt_length,
            } => Ok(Self::RsaPssHashed {
                digest: digest_algorithm,
                mask_generation_function,
                salt_length,
            }),
            x => Err(ModuleError::AlgorithmNotSupported(format!("{x:?}"))),
        }
    }
}

impl TryFrom<Mechanism> for EncryptionAlgorithm {
    type Error = ModuleError;

    fn try_from(mechanism: Mechanism) -> ModuleResult<Self> {
        match mechanism {
            Mechanism::RsaPkcs => Ok(Self::RsaPkcs1v15),
            Mechanism::RsaOaep => Ok(Self::RsaOaepSha256),
            Mechanism::AesCbcPad { .. } => Ok(Self::AesCbcPad),
            Mechanism::AesCbc { .. } => Ok(Self::AesCbc),
            Mechanism::AesGcm { .. } => Ok(Self::AesGcm),
            x => Err(ModuleError::AlgorithmNotSupported(format!("{x:?}"))),
        }
    }
}

impl TryFrom<Mechanism> for MacAlgorithm {
    type Error = ModuleError;

    fn try_from(mechanism: Mechanism) -> ModuleResult<Self> {
        match mechanism {
            Mechanism::AesCmac => Ok(Self::AesCmac),
            Mechanism::AesGmac { iv } => Ok(Self::AesGmac { iv }),
            x => Err(ModuleError::AlgorithmNotSupported(format!("{x:?}"))),
        }
    }
}

impl TryFrom<Mechanism> for KeyAlgorithm {
    type Error = ModuleError;

    fn try_from(mechanism: Mechanism) -> ModuleResult<Self> {
        match mechanism {
            // When generating AES key where `CKM_AES_KEY_GEN` is given as `Mechanism`, we assume an AES-256 key is required
            Mechanism::AesKeyGen => Ok(Self::Aes256),
            x => Err(ModuleError::AlgorithmNotSupported(format!("{x:?}"))),
        }
    }
}

#[cfg(test)]
#[expect(
    unsafe_code,
    reason = "tests call the unsafe `parse_mechanism` with in-scope buffers"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use pkcs11_sys::{
        CK_MECHANISM, CKM_AES_CMAC, CKM_AES_GMAC, CKM_ECDSA_SHA1, CKM_ECDSA_SHA224,
        CKM_ECDSA_SHA256, CKM_ECDSA_SHA384, CKM_ECDSA_SHA512,
    };

    use super::{
        AES_GCM_MAX_AAD_SIZE, AES_GCM_MAX_IV_SIZE, CK_GCM_PARAMS, CK_MECHANISM_TYPE,
        CK_RSA_PKCS_PSS_PARAMS, CKG_MGF1_SHA256, CKG_MGF1_SHA384, CKG_MGF1_SHA512, CKM_AES_GCM,
        CKM_RSA_PKCS_PSS, CKM_SHA_1, CKM_SHA256, CKM_SHA256_RSA_PKCS_PSS, CKM_SHA384,
        CKM_SHA384_RSA_PKCS_PSS, CKM_SHA512, CKM_SHA512_RSA_PKCS_PSS, DigestType, Mechanism,
        ModuleError, ModuleResult, SignatureAlgorithm, parse_mechanism,
    };

    /// Build a `CK_GCM_PARAMS` for `CKM_AES_GCM` from the given raw `(iv, aad, tag_bits)`
    /// fields. The caller must keep the returned value (and the `iv`/`aad` slices it borrows)
    /// alive for as long as a `CK_MECHANISM` built from it (via `gcm_mechanism`) is in use.
    fn build_gcm_params(
        iv: &mut [u8],
        aad: &mut [u8],
        tag_bits: pkcs11_sys::CK_ULONG,
    ) -> ModuleResult<CK_GCM_PARAMS> {
        Ok(CK_GCM_PARAMS {
            pIv: iv.as_mut_ptr(),
            ulIvLen: pkcs11_sys::CK_ULONG::try_from(iv.len())?,
            ulIvBits: 0,
            pAAD: if aad.is_empty() {
                std::ptr::null_mut()
            } else {
                aad.as_mut_ptr()
            },
            ulAADLen: pkcs11_sys::CK_ULONG::try_from(aad.len())?,
            ulTagBits: tag_bits,
        })
    }

    /// Build a `CK_MECHANISM` for `CKM_AES_GCM` pointing at the caller-owned `params`.
    /// `params` MUST be a local variable in the caller's own stack frame (not a temporary
    /// or a value moved out of a called function): the returned `CK_MECHANISM` borrows its
    /// address, and a `CK_GCM_PARAMS` returned by value from a helper function is not
    /// guaranteed to keep that same address after the move back to the caller.
    fn gcm_mechanism(params: &CK_GCM_PARAMS) -> ModuleResult<CK_MECHANISM> {
        Ok(CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: (std::ptr::from_ref(params))
                .cast::<std::ffi::c_void>()
                .cast_mut(),
            ulParameterLen: pkcs11_sys::CK_ULONG::try_from(std::mem::size_of::<CK_GCM_PARAMS>())?,
        })
    }

    #[test]
    fn ckm_aes_gcm_valid_iv_and_aad_are_parsed() -> ModuleResult<()> {
        let mut iv = [0x42_u8; 12];
        let mut aad = [0x24_u8; 8];
        let params = build_gcm_params(&mut iv, &mut aad, 128)?;
        let mechanism = gcm_mechanism(&params)?;
        let parsed = unsafe { parse_mechanism(mechanism) }?;
        let Mechanism::AesGcm {
            iv: parsed_iv,
            aad: parsed_aad,
        } = parsed
        else {
            return Err(super::ModuleError::BadArguments(
                "expected Mechanism::AesGcm".to_owned(),
            ));
        };
        if parsed_iv != iv.to_vec() || parsed_aad != aad.to_vec() {
            return Err(super::ModuleError::BadArguments(
                "parsed iv/aad did not match input".to_owned(),
            ));
        }
        Ok(())
    }

    #[test]
    fn ckm_aes_gcm_empty_aad_is_parsed_as_empty_vec() -> ModuleResult<()> {
        let mut iv = [0x01_u8; 12];
        let mut aad: [u8; 0] = [];
        let params = build_gcm_params(&mut iv, &mut aad, 128)?;
        let mechanism = gcm_mechanism(&params)?;
        let parsed = unsafe { parse_mechanism(mechanism) }?;
        let Mechanism::AesGcm { aad, .. } = parsed else {
            return Err(super::ModuleError::BadArguments(
                "expected Mechanism::AesGcm".to_owned(),
            ));
        };
        if !aad.is_empty() {
            return Err(super::ModuleError::BadArguments(
                "expected empty AAD".to_owned(),
            ));
        }
        Ok(())
    }

    #[test]
    fn ckm_aes_gcm_rejects_non_128_bit_tag() -> ModuleResult<()> {
        let mut iv = [0x01_u8; 12];
        let mut aad: [u8; 0] = [];
        for tag_bits in [0, 64, 96, 120, 127, 129, 256] {
            let params = build_gcm_params(&mut iv, &mut aad, tag_bits)?;
            let mechanism = gcm_mechanism(&params)?;
            unsafe { parse_mechanism(mechanism) }.unwrap_err();
        }
        Ok(())
    }

    #[test]
    fn ckm_aes_gcm_rejects_zero_length_iv() -> ModuleResult<()> {
        let mut iv: [u8; 0] = [];
        let mut aad: [u8; 0] = [];
        let params = build_gcm_params(&mut iv, &mut aad, 128)?;
        let mechanism = gcm_mechanism(&params)?;
        unsafe { parse_mechanism(mechanism) }.unwrap_err();
        Ok(())
    }

    #[test]
    fn ckm_aes_gcm_rejects_oversized_iv() -> ModuleResult<()> {
        let mut iv = vec![0_u8; AES_GCM_MAX_IV_SIZE + 1];
        let mut aad: [u8; 0] = [];
        let params = build_gcm_params(&mut iv, &mut aad, 128)?;
        let mechanism = gcm_mechanism(&params)?;
        unsafe { parse_mechanism(mechanism) }.unwrap_err();
        Ok(())
    }

    #[test]
    fn ckm_aes_gcm_rejects_oversized_aad() -> ModuleResult<()> {
        let mut iv = [0x01_u8; 12];
        // AES_GCM_MAX_AAD_SIZE is 1 MiB; allocate one byte over that bound.
        let mut aad = vec![0_u8; AES_GCM_MAX_AAD_SIZE + 1];
        let params = build_gcm_params(&mut iv, &mut aad, 128)?;
        let mechanism = gcm_mechanism(&params)?;
        unsafe { parse_mechanism(mechanism) }.unwrap_err();
        Ok(())
    }

    #[test]
    fn ckm_aes_gcm_rejects_wrong_parameter_size() {
        let mechanism = CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 4,
        };
        unsafe { parse_mechanism(mechanism) }.unwrap_err();
    }

    #[test]
    fn ckm_aes_cmac_without_parameter_is_parsed() {
        let mechanism = CK_MECHANISM {
            mechanism: CKM_AES_CMAC,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        assert!(matches!(
            unsafe { parse_mechanism(mechanism) },
            Ok(Mechanism::AesCmac)
        ));
    }

    #[test]
    fn ckm_aes_cmac_rejects_a_parameter() {
        let mut byte = 0_u8;
        let mechanism = CK_MECHANISM {
            mechanism: CKM_AES_CMAC,
            pParameter: std::ptr::from_mut(&mut byte).cast::<std::ffi::c_void>(),
            ulParameterLen: 1,
        };
        unsafe { parse_mechanism(mechanism) }.unwrap_err();
    }

    /// `CK_MECHANISM` for `CKM_AES_GMAC` over `params`, which must outlive it.
    fn gmac_mechanism(params: &CK_GCM_PARAMS) -> ModuleResult<CK_MECHANISM> {
        Ok(CK_MECHANISM {
            mechanism: CKM_AES_GMAC,
            pParameter: std::ptr::from_ref(params)
                .cast::<std::ffi::c_void>()
                .cast_mut(),
            ulParameterLen: pkcs11_sys::CK_ULONG::try_from(std::mem::size_of::<CK_GCM_PARAMS>())?,
        })
    }

    #[test]
    fn ckm_aes_gmac_valid_gcm_params_are_parsed() {
        let mut iv = [0x42_u8; 12];
        let params = build_gcm_params(&mut iv, &mut [], 128).unwrap();
        let parsed = unsafe { parse_mechanism(gmac_mechanism(&params).unwrap()) }.unwrap();
        assert!(matches!(parsed, Mechanism::AesGmac { iv: parsed_iv } if parsed_iv == iv));
    }

    #[test]
    fn ckm_aes_gmac_rejects_invalid_gcm_params() -> ModuleResult<()> {
        // IV length other than 12
        for iv_len in [0_usize, 1, 11, 13, 16] {
            let mut iv = vec![0x42_u8; iv_len];
            let params = build_gcm_params(&mut iv, &mut [], 128)?;
            unsafe { parse_mechanism(gmac_mechanism(&params)?) }.unwrap_err();
        }
        // tag length other than 128 bits
        for tag_bits in [0, 32, 96, 120, 127, 129] {
            let mut iv = [0x42_u8; 12];
            let params = build_gcm_params(&mut iv, &mut [], tag_bits)?;
            unsafe { parse_mechanism(gmac_mechanism(&params)?) }.unwrap_err();
        }
        // the message is the C_Sign data: the parameter must carry no AAD
        let mut iv = [0x42_u8; 12];
        let mut aad = [0x24_u8; 8];
        let params = build_gcm_params(&mut iv, &mut aad, 128)?;
        unsafe { parse_mechanism(gmac_mechanism(&params)?) }.unwrap_err();
        Ok(())
    }

    #[test]
    fn ckm_aes_gmac_rejects_bad_parameter_buffer() {
        // a raw IV is not a CK_GCM_PARAMS
        let mut iv = [0x42_u8; 12];
        let raw_iv = CK_MECHANISM {
            mechanism: CKM_AES_GMAC,
            pParameter: iv.as_mut_ptr().cast::<std::ffi::c_void>(),
            ulParameterLen: 12,
        };
        unsafe { parse_mechanism(raw_iv) }.unwrap_err();
        for length in [0, 12] {
            let null = CK_MECHANISM {
                mechanism: CKM_AES_GMAC,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: length,
            };
            unsafe { parse_mechanism(null) }.unwrap_err();
        }
    }

    /// `CK_MECHANISM` with a `CK_RSA_PKCS_PSS_PARAMS` at `params`, which must outlive it.
    fn pss_mechanism(
        mechanism: pkcs11_sys::CK_MECHANISM_TYPE,
        params: &CK_RSA_PKCS_PSS_PARAMS,
    ) -> ModuleResult<CK_MECHANISM> {
        Ok(CK_MECHANISM {
            mechanism,
            pParameter: std::ptr::from_ref(params)
                .cast::<std::ffi::c_void>()
                .cast_mut(),
            ulParameterLen: pkcs11_sys::CK_ULONG::try_from(std::mem::size_of::<
                CK_RSA_PKCS_PSS_PARAMS,
            >())?,
        })
    }

    #[test]
    fn hash_and_sign_pss_is_parsed_and_round_trips() -> ModuleResult<()> {
        for (mechanism, hash_alg, mgf, digest) in [
            (
                CKM_SHA256_RSA_PKCS_PSS,
                CKM_SHA256,
                CKG_MGF1_SHA256,
                DigestType::Sha256,
            ),
            (
                CKM_SHA384_RSA_PKCS_PSS,
                CKM_SHA384,
                CKG_MGF1_SHA384,
                DigestType::Sha384,
            ),
            (
                CKM_SHA512_RSA_PKCS_PSS,
                CKM_SHA512,
                CKG_MGF1_SHA512,
                DigestType::Sha512,
            ),
        ] {
            let params = CK_RSA_PKCS_PSS_PARAMS {
                hashAlg: hash_alg,
                mgf,
                sLen: 32,
            };
            // SAFETY: `params` outlives the call and `ulParameterLen` is its size.
            let parsed = unsafe { parse_mechanism(pss_mechanism(mechanism, &params)?) }?;
            assert_eq!(CK_MECHANISM_TYPE::from(&parsed), mechanism);
            assert!(
                matches!(
                    &parsed,
                    Mechanism::RsaPssHashed {
                        digest_algorithm,
                        mask_generation_function,
                        salt_length: 32,
                    } if *digest_algorithm == digest && *mask_generation_function == digest
                ),
                "{mechanism:#x}: {parsed:?}"
            );
        }
        Ok(())
    }

    /// `CKM_ECDSA_SHA{256,384,512}` take no parameter and map to a hash-and-sign ECDSA with the
    /// mechanism's hash; `CKM_ECDSA_SHA1`/`CKM_ECDSA_SHA224` are rejected.
    #[test]
    fn hash_and_sign_ecdsa_maps_the_mechanism_hash() -> ModuleResult<()> {
        let mechanism = |mechanism| CK_MECHANISM {
            mechanism,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        for (ck_mechanism, digest) in [
            (CKM_ECDSA_SHA256, DigestType::Sha256),
            (CKM_ECDSA_SHA384, DigestType::Sha384),
            (CKM_ECDSA_SHA512, DigestType::Sha512),
        ] {
            // SAFETY: a null `pParameter` with length 0 is valid for every mechanism.
            let parsed = unsafe { parse_mechanism(mechanism(ck_mechanism)) }?;
            assert_eq!(CK_MECHANISM_TYPE::from(&parsed), ck_mechanism);
            let algorithm = SignatureAlgorithm::try_from(parsed)?;
            assert!(
                matches!(&algorithm, SignatureAlgorithm::EcdsaHashed { digest: d } if *d == digest),
                "{ck_mechanism:#x}: {algorithm:?}"
            );
        }
        for ck_mechanism in [CKM_ECDSA_SHA1, CKM_ECDSA_SHA224] {
            // SAFETY: a null `pParameter` with length 0 is valid for every mechanism.
            let error = unsafe { parse_mechanism(mechanism(ck_mechanism)) }
                .expect_err("unsupported ECDSA hash must be rejected");
            assert!(
                matches!(error, ModuleError::MechanismInvalid(m) if m == ck_mechanism),
                "{error:?}"
            );
        }
        Ok(())
    }

    /// PKCS#11 v3.1 §6.1.9 lets the MGF1 hash differ from `hashAlg`; `sLen = 0` is valid PSS.
    #[test]
    fn hash_and_sign_pss_accepts_independent_mgf_and_zero_salt() -> ModuleResult<()> {
        let params = CK_RSA_PKCS_PSS_PARAMS {
            hashAlg: CKM_SHA256,
            mgf: CKG_MGF1_SHA512,
            sLen: 0,
        };
        // SAFETY: `params` outlives the call and `ulParameterLen` is its size.
        let parsed = unsafe { parse_mechanism(pss_mechanism(CKM_SHA256_RSA_PKCS_PSS, &params)?) }?;
        assert!(
            matches!(
                parsed,
                Mechanism::RsaPssHashed {
                    digest_algorithm: DigestType::Sha256,
                    mask_generation_function: DigestType::Sha512,
                    salt_length: 0,
                }
            ),
            "{parsed:?}"
        );
        Ok(())
    }

    /// A `hashAlg` other than the mechanism's hash is rejected, including `0`, the value the
    /// `pkcs11-provider` sign fallback sends.
    #[test]
    fn hash_and_sign_pss_rejects_mismatched_hash() -> ModuleResult<()> {
        for (mechanism, hash_alg) in [
            (CKM_SHA256_RSA_PKCS_PSS, CKM_SHA384),
            (CKM_SHA256_RSA_PKCS_PSS, CKM_SHA_1),
            (CKM_SHA384_RSA_PKCS_PSS, CKM_SHA256),
            (CKM_SHA512_RSA_PKCS_PSS, CKM_SHA384),
            (CKM_SHA256_RSA_PKCS_PSS, 0),
        ] {
            let params = CK_RSA_PKCS_PSS_PARAMS {
                hashAlg: hash_alg,
                mgf: CKG_MGF1_SHA256,
                sLen: 32,
            };
            // SAFETY: `params` outlives the call and `ulParameterLen` is its size.
            let result = unsafe { parse_mechanism(pss_mechanism(mechanism, &params)?) };
            assert!(
                matches!(result, Err(ModuleError::MechanismInvalid(m)) if m == mechanism),
                "{mechanism:#x}/{hash_alg:#x}: {result:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn hash_and_sign_pss_rejects_bad_parameter_buffer() -> ModuleResult<()> {
        let params = CK_RSA_PKCS_PSS_PARAMS {
            hashAlg: CKM_SHA256,
            mgf: 0,
            sLen: 32,
        };
        // SAFETY: `params` outlives the call and `ulParameterLen` is its size.
        let unknown_mgf =
            unsafe { parse_mechanism(pss_mechanism(CKM_SHA256_RSA_PKCS_PSS, &params)?) };
        assert!(
            matches!(unknown_mgf, Err(ModuleError::MechanismInvalid(_))),
            "{unknown_mgf:?}"
        );

        let params = CK_RSA_PKCS_PSS_PARAMS {
            hashAlg: CKM_SHA256,
            mgf: CKG_MGF1_SHA256,
            sLen: 32,
        };
        let size = std::mem::size_of::<CK_RSA_PKCS_PSS_PARAMS>();
        for length in [size - 1, size + 1, 0] {
            let mut mechanism = pss_mechanism(CKM_SHA256_RSA_PKCS_PSS, &params)?;
            mechanism.ulParameterLen = pkcs11_sys::CK_ULONG::try_from(length)?;
            // SAFETY: a length other than the structure size is rejected before any read.
            let result = unsafe { parse_mechanism(mechanism) };
            assert!(
                matches!(result, Err(ModuleError::MechanismInvalid(_))),
                "length {length}: {result:?}"
            );
        }

        let null = CK_MECHANISM {
            mechanism: CKM_SHA256_RSA_PKCS_PSS,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: pkcs11_sys::CK_ULONG::try_from(size)?,
        };
        // SAFETY: the null parameter is rejected before any read.
        let result = unsafe { parse_mechanism(null) };
        assert!(
            matches!(&result, Err(ModuleError::BadArguments(m)) if m.contains("null pointer")),
            "{result:?}"
        );
        Ok(())
    }

    /// C callers may pass a parameter pointer with no alignment guarantee.
    #[test]
    fn hash_and_sign_pss_reads_an_unaligned_parameter() -> ModuleResult<()> {
        let params = CK_RSA_PKCS_PSS_PARAMS {
            hashAlg: CKM_SHA384,
            mgf: CKG_MGF1_SHA384,
            sLen: 48,
        };
        let size = std::mem::size_of::<CK_RSA_PKCS_PSS_PARAMS>();
        let mut buffer = vec![0_u8; size + 1];
        // SAFETY: `params` is `size` readable bytes; `buffer[1..]` is `size` writable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(
                std::ptr::from_ref(&params).cast::<u8>(),
                buffer.as_mut_ptr().add(1),
                size,
            );
        }
        let mechanism = CK_MECHANISM {
            mechanism: CKM_SHA384_RSA_PKCS_PSS,
            pParameter: buffer[1..].as_mut_ptr().cast::<std::ffi::c_void>(),
            ulParameterLen: pkcs11_sys::CK_ULONG::try_from(size)?,
        };
        // SAFETY: `buffer[1..]` holds `size` readable bytes and outlives the call.
        let parsed = unsafe { parse_mechanism(mechanism) }?;
        assert!(
            matches!(
                parsed,
                Mechanism::RsaPssHashed {
                    digest_algorithm: DigestType::Sha384,
                    salt_length: 48,
                    ..
                }
            ),
            "{parsed:?}"
        );
        Ok(())
    }

    /// Bare `CKM_RSA_PKCS_PSS` still parses to `RsaPss` (digest input), with any `hashAlg`.
    #[test]
    fn bare_pss_is_unchanged() -> ModuleResult<()> {
        let params = CK_RSA_PKCS_PSS_PARAMS {
            hashAlg: CKM_SHA384,
            mgf: CKG_MGF1_SHA256,
            sLen: 20,
        };
        // SAFETY: `params` outlives the call and `ulParameterLen` is its size.
        let parsed = unsafe { parse_mechanism(pss_mechanism(CKM_RSA_PKCS_PSS, &params)?) }?;
        assert_eq!(CK_MECHANISM_TYPE::from(&parsed), CKM_RSA_PKCS_PSS);
        assert!(
            matches!(
                parsed,
                Mechanism::RsaPss {
                    digest_algorithm: DigestType::Sha384,
                    mask_generation_function: DigestType::Sha256,
                    salt_length: 20,
                }
            ),
            "{parsed:?}"
        );
        Ok(())
    }

    #[test]
    fn gcm_debug_hides_iv_and_aad() {
        let m = Mechanism::AesGcm {
            iv: b"SECRET-IV".to_vec(),
            aad: b"SECRET-AAD".to_vec(),
        };
        let out = format!("{m:?} {m:#?}");
        assert!(!out.contains("SECRET") && !out.contains("83, 69"), "{out}");
        assert!(out.contains("iv_len") && out.contains("aad_len"), "{out}");
    }
}

#[cfg(test)]
#[expect(
    unsafe_code,
    reason = "tests call the unsafe `parse_mechanism` with in-scope buffers"
)]
mod cbc_tests {
    use pkcs11_sys::{CK_MECHANISM, CKM_AES_CBC};

    use super::{ModuleError, parse_mechanism};

    #[test]
    fn ckm_aes_cbc_null_parameter_is_rejected() {
        let mechanism = CK_MECHANISM {
            mechanism: CKM_AES_CBC,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 16,
        };
        // SAFETY: the null parameter is rejected before any dereference.
        let result = unsafe { parse_mechanism(mechanism) };
        assert!(
            matches!(&result, Err(ModuleError::BadArguments(m)) if m.contains("null pointer")),
            "{result:?}"
        );
    }

    #[test]
    fn ckm_aes_cbc_wrong_iv_len_is_rejected() {
        let mut iv = [0_u8; 8];
        let mechanism = CK_MECHANISM {
            mechanism: CKM_AES_CBC,
            pParameter: iv.as_mut_ptr().cast::<std::ffi::c_void>(),
            ulParameterLen: 8,
        };
        // SAFETY: `iv` is 8 readable bytes and the wrong length is rejected before any read.
        let result = unsafe { parse_mechanism(mechanism) };
        assert!(matches!(result, Err(ModuleError::BadArguments(_))));
    }
}
