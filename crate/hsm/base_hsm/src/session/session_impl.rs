//! PKCS#11 session implementation for HSM interaction.

use std::{
    cmp::min,
    collections::HashSet,
    ops::Add,
    ptr,
    sync::{Arc, Mutex},
};

use cosmian_kms_crypto::crypto::KmsRng;
use cosmian_kms_interfaces::{
    CryptoAlgorithm, EcCurve, EcPrivateKeyMaterial, EcPublicKeyMaterial, EncryptedContent,
    HashingAlgorithm, HsmObject, HsmObjectFilter, KeyMaterial, KeyMetadata, KeyProvenance, KeyType,
    KeyType::{AesKey, EcPrivateKey, EcPublicKey, RsaPrivateKey, RsaPublicKey},
    KeyUsageFlags, MacAlgorithm, RotationSchedule, RsaPrivateKeyMaterial, RsaPublicKeyMaterial,
    SigningAlgorithm, SigningKeyMetadata,
};
use cosmian_logger::{debug, trace};
use openssl::{bn::BigNum, ecdsa::EcdsaSig, error::ErrorStack};
use pkcs11_sys::{
    CK_AES_GCM_PARAMS, CK_ATTRIBUTE, CK_BBOOL, CK_DATE, CK_FALSE, CK_HKDF_PARAMS, CK_KEY_TYPE,
    CK_MECHANISM, CK_MECHANISM_TYPE, CK_OBJECT_CLASS, CK_OBJECT_HANDLE, CK_RSA_PKCS_MGF_TYPE,
    CK_RSA_PKCS_OAEP_PARAMS, CK_RSA_PKCS_PSS_PARAMS, CK_RV, CK_SESSION_HANDLE, CK_TRUE, CK_ULONG,
    CKA_CLASS, CKA_COEFFICIENT, CKA_DECRYPT, CKA_DERIVE, CKA_EC_PARAMS, CKA_EC_POINT, CKA_ENCRYPT,
    CKA_END_DATE, CKA_EXPONENT_1, CKA_EXPONENT_2, CKA_EXTRACTABLE, CKA_ID, CKA_KEY_TYPE, CKA_LABEL,
    CKA_LOCAL, CKA_MODULUS, CKA_NEVER_EXTRACTABLE, CKA_PRIME_1, CKA_PRIME_2, CKA_PRIVATE_EXPONENT,
    CKA_PUBLIC_EXPONENT, CKA_SENSITIVE, CKA_SIGN, CKA_START_DATE, CKA_TOKEN, CKA_UNWRAP, CKA_VALUE,
    CKA_VALUE_LEN, CKA_VERIFY, CKA_WRAP, CKF_HKDF_SALT_DATA, CKF_HKDF_SALT_NULL, CKG_MGF1_SHA1,
    CKG_MGF1_SHA256, CKG_MGF1_SHA384, CKG_MGF1_SHA512, CKK_AES, CKK_EC, CKK_EC_EDWARDS,
    CKK_EC_MONTGOMERY, CKK_GENERIC_SECRET, CKK_RSA, CKK_VENDOR_DEFINED, CKM_AES_CBC, CKM_AES_CMAC,
    CKM_AES_GCM, CKM_AES_GMAC, CKM_ECDSA, CKM_ECDSA_SHA256, CKM_ECDSA_SHA384, CKM_ECDSA_SHA512,
    CKM_EDDSA, CKM_GENERIC_SECRET_KEY_GEN, CKM_HKDF_DERIVE, CKM_RSA_PKCS, CKM_RSA_PKCS_OAEP,
    CKM_RSA_PKCS_PSS, CKM_SHA_1, CKM_SHA_1_HMAC, CKM_SHA1_RSA_PKCS, CKM_SHA3_224_HMAC,
    CKM_SHA3_256_HMAC, CKM_SHA3_384_HMAC, CKM_SHA3_512_HMAC, CKM_SHA224_HMAC, CKM_SHA256,
    CKM_SHA256_HMAC, CKM_SHA256_RSA_PKCS, CKM_SHA256_RSA_PKCS_PSS, CKM_SHA384, CKM_SHA384_HMAC,
    CKM_SHA384_RSA_PKCS, CKM_SHA384_RSA_PKCS_PSS, CKM_SHA512, CKM_SHA512_HMAC, CKM_SHA512_RSA_PKCS,
    CKM_SHA512_RSA_PKCS_PSS, CKO_PRIVATE_KEY, CKO_PUBLIC_KEY, CKO_SECRET_KEY, CKO_VENDOR_DEFINED,
    CKR_ATTRIBUTE_SENSITIVE, CKR_ATTRIBUTE_TYPE_INVALID, CKR_BUFFER_TOO_SMALL, CKR_KEY_EXHAUSTED,
    CKR_MECHANISM_INVALID, CKR_MECHANISM_PARAM_INVALID, CKR_OBJECT_HANDLE_INVALID, CKR_OK,
    CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE, CKZ_DATA_SPECIFIED,
};
use uuid::Uuid;
use zeroize::Zeroizing;

pub use crate::session::{aes::AesKeySize, rsa::RsaKeySize};
use crate::{
    HError, HResult, ObjectHandlesCache, hsm_call,
    hsm_capabilities::{AesGcmCapabilities, HsmCapabilities},
    session::{
        RsaOaepDigest, curve_byte_size, curve_from_der_oid, deserialize_tagged_label,
        message_context::{MessageMechanismSupport, OpenMessageContexts},
        serialize_tagged_label, utf8_label,
    },
};

/// AES block size in bytes
const AES_BLOCK_SIZE: usize = 16;
const AES_CBC_IV_LENGTH: usize = 16;
const AES_GCM_IV_LENGTH: usize = 12;
const AES_GCM_AUTH_TAG_LENGTH: usize = 16;
/// Length in bytes of the IV that prefixes an AES-GMAC `MAC Data` (96-bit IV, NIST SP 800-38D).
pub(crate) const AES_GMAC_IV_LENGTH: usize = AES_GCM_IV_LENGTH;

/// Initial output capacity covers RSA-4096, ECDSA P-521, and Ed448 signatures.
const MAX_SIGNATURE_BUFFER_LEN: usize = 512;

/// EC key types listed by `list_ec_objects`.
#[cfg(not(feature = "non-fips"))]
const EC_KEY_TYPES: &[CK_KEY_TYPE] = &[CKK_EC, CKK_EC_EDWARDS];
/// EC key types listed by `list_ec_objects`.
#[cfg(feature = "non-fips")]
const EC_KEY_TYPES: &[CK_KEY_TYPE] = &[CKK_EC, CKK_EC_EDWARDS, CKK_EC_MONTGOMERY];

/// Generate a random nonce of size T
/// This function is used to generate a random nonce for the AES GCM or a random IV for AES CBC encryption
fn generate_random_nonce<const T: usize>() -> HResult<[u8; T]> {
    let mut bytes = [0_u8; T];
    KmsRng::new()
        .fill_public_bytes(&mut bytes)
        .map_err(|e| HError::Default(format!("Error generating random nonce: {e}")))?;
    Ok(bytes)
}

/// Validate a driver's returned length before accepting bytes from an output buffer.
pub(super) fn checked_output_length(length: CK_ULONG, capacity: usize) -> HResult<usize> {
    let length = usize::try_from(length)?;
    if length > capacity {
        return Err(HError::Default(format!(
            "Invalid PKCS#11 output length: buffer {capacity}, got {length}"
        )));
    }
    Ok(length)
}

/// `CKM_AES_GMAC` parameter (PKCS#11 v3.0 §2.13.4): a `CK_GCM_PARAMS` with the 12-byte IV, no AAD
/// (the message is the `pData` of `C_Sign`/`C_Verify`) and a 128-bit tag. It points into `iv`,
/// which must outlive the returned value.
fn gmac_params(iv: &mut [u8; AES_GMAC_IV_LENGTH]) -> HResult<CK_AES_GCM_PARAMS> {
    Ok(CK_AES_GCM_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: CK_ULONG::try_from(AES_GMAC_IV_LENGTH)?,
        ulIvBits: CK_ULONG::try_from(AES_GMAC_IV_LENGTH * 8)?,
        pAAD: ptr::null_mut(),
        ulAADLen: 0,
        ulTagBits: CK_ULONG::try_from(AES_GCM_AUTH_TAG_LENGTH * 8)?,
    })
}

/// `CKM_AES_GMAC` mechanism over `params`, which must outlive the returned value.
fn gmac_mechanism(params: &mut CK_AES_GCM_PARAMS) -> HResult<CK_MECHANISM> {
    Ok(CK_MECHANISM {
        mechanism: CKM_AES_GMAC,
        pParameter: ptr::from_mut(params).cast::<std::ffi::c_void>(),
        ulParameterLen: CK_ULONG::try_from(size_of::<CK_AES_GCM_PARAMS>())?,
    })
}

/// PKCS#11 mechanism used to compute or verify a MAC with `algorithm`.
///
/// For `CKM_AES_GMAC` the IV is passed in the mechanism parameter, see [`gmac_params`].
const fn mac_mechanism(algorithm: MacAlgorithm) -> CK_MECHANISM_TYPE {
    match algorithm {
        MacAlgorithm::HmacSha1 => CKM_SHA_1_HMAC,
        MacAlgorithm::HmacSha224 => CKM_SHA224_HMAC,
        MacAlgorithm::HmacSha256 => CKM_SHA256_HMAC,
        MacAlgorithm::HmacSha384 => CKM_SHA384_HMAC,
        MacAlgorithm::HmacSha512 => CKM_SHA512_HMAC,
        MacAlgorithm::HmacSha3224 => CKM_SHA3_224_HMAC,
        MacAlgorithm::HmacSha3256 => CKM_SHA3_256_HMAC,
        MacAlgorithm::HmacSha3384 => CKM_SHA3_384_HMAC,
        MacAlgorithm::HmacSha3512 => CKM_SHA3_512_HMAC,
        MacAlgorithm::AesCmac => CKM_AES_CMAC,
        MacAlgorithm::AesGmac => CKM_AES_GMAC,
    }
}

/// Encryption algorithm supported by the HSM
#[derive(Debug, Clone, Copy)]
pub enum HsmEncryptionAlgorithm {
    AesCbc,
    AesGcm,
    AesKeyWrap,
    AesKeyWrapPad,
    RsaPkcsV15,
    RsaOaepSha256,
    RsaOaepSha1,
}

impl From<CryptoAlgorithm> for HsmEncryptionAlgorithm {
    fn from(algorithm: CryptoAlgorithm) -> Self {
        match algorithm {
            CryptoAlgorithm::AesCbc => Self::AesCbc,
            CryptoAlgorithm::AesGcm => Self::AesGcm,
            CryptoAlgorithm::AesKeyWrap => Self::AesKeyWrap,
            CryptoAlgorithm::AesKeyWrapPad => Self::AesKeyWrapPad,
            CryptoAlgorithm::RsaPkcsV15 => Self::RsaPkcsV15,
            CryptoAlgorithm::RsaOaepSha256 => Self::RsaOaepSha256,
            CryptoAlgorithm::RsaOaepSha1 => Self::RsaOaepSha1,
        }
    }
}

/// Signing algorithm supported by the HSM
#[derive(Debug, Clone, Copy)]
pub enum HsmSigningAlgorithm {
    RsaPkcsV15,
    /// Raw PKCS#1 v1.5 signing over a caller-supplied digest that must first be wrapped in a DER
    /// `DigestInfo` matching the declared hash algorithm.
    RsaPkcsV15Digest {
        hashing_algorithm: HashingAlgorithm,
    },
    Sha1WithRsa,
    Sha256WithRsa,
    Sha384WithRsa,
    Sha512WithRsa,
    /// RSA-PSS signing. When `prehashed` is true, use raw `CKM_RSA_PKCS_PSS`; otherwise use the
    /// corresponding hashing mechanism `CKM_SHA*_RSA_PKCS_PSS`.
    RsaPss {
        hashing_algorithm: HashingAlgorithm,
        mask_generator_hashing_algorithm: HashingAlgorithm,
        salt_length: Option<u32>,
        prehashed: bool,
    },
    /// ECDSA signing. When `prehashed` is true, use raw `CKM_ECDSA`; otherwise use
    /// `CKM_ECDSA_SHA*`. PKCS#11 returns raw `r || s`, which is re-encoded to DER to match the
    /// software ECDSA signing convention (`ecdsa_sign` in `crate::crypto`).
    Ecdsa {
        hashing_algorithm: HashingAlgorithm,
        prehashed: bool,
    },
    /// `CKM_EDDSA` over an Ed25519 private key (pure `EdDSA`, un-hashed input; issue #1157).
    Ed25519,
    /// `CKM_EDDSA` over an Ed448 private key.
    Ed448,
    /// `CKM_EDDSA` — pure Ed25519 (OASIS Cryptoki v3.0 §2.3.9). Not (yet) reachable
    /// through `SigningAlgorithm::from`/KMIP (Phase 2); only constructed directly by
    /// `base_hsm`-internal callers and tests until the KMIP integration phase wires it
    /// up. Requires a key generated with `Session::generate_eddsa_key_pair`.
    Eddsa,
    /// `CKM_HSS` (PKCS#11 3.1): stateful HSS/LMS over the message itself, single-part
    /// `C_Sign` only.
    #[cfg(feature = "non-fips")]
    Hss,
}

impl From<SigningAlgorithm> for HsmSigningAlgorithm {
    fn from(algorithm: SigningAlgorithm) -> Self {
        match algorithm {
            SigningAlgorithm::RsaPkcsV15 => Self::RsaPkcsV15,
            SigningAlgorithm::RsaPkcsV15Digest { hashing_algorithm } => {
                Self::RsaPkcsV15Digest { hashing_algorithm }
            }
            SigningAlgorithm::Sha1WithRsa => Self::Sha1WithRsa,
            SigningAlgorithm::Sha256WithRsa => Self::Sha256WithRsa,
            SigningAlgorithm::Sha384WithRsa => Self::Sha384WithRsa,
            SigningAlgorithm::Sha512WithRsa => Self::Sha512WithRsa,
            SigningAlgorithm::RsaPss {
                hashing_algorithm,
                mask_generator_hashing_algorithm,
                salt_length,
                prehashed,
            } => Self::RsaPss {
                hashing_algorithm,
                mask_generator_hashing_algorithm,
                salt_length,
                prehashed,
            },
            SigningAlgorithm::Ecdsa {
                hashing_algorithm,
                prehashed,
            } => Self::Ecdsa {
                hashing_algorithm,
                prehashed,
            },
            SigningAlgorithm::Ed25519 => Self::Ed25519,
            SigningAlgorithm::Ed448 => Self::Ed448,
            #[cfg(feature = "non-fips")]
            SigningAlgorithm::Hss => Self::Hss,
        }
    }
}

/// A FIPS build refuses the RSA encryption schemes that are not approved (SHA-1 OAEP and
/// PKCS#1 v1.5), like the server's own RSA code.
#[cfg(not(feature = "non-fips"))]
const fn is_encryption_algorithm_supported(algorithm: HsmEncryptionAlgorithm) -> bool {
    !matches!(
        algorithm,
        HsmEncryptionAlgorithm::RsaOaepSha1 | HsmEncryptionAlgorithm::RsaPkcsV15
    )
}

#[cfg(feature = "non-fips")]
const fn is_encryption_algorithm_supported(_: HsmEncryptionAlgorithm) -> bool {
    true
}

/// FIPS 140-3 IG C.H: GCM encryption IVs must be generated inside a validated module, so a FIPS
/// build never sends a caller-chosen IV.
#[cfg(not(feature = "non-fips"))]
const fn caller_gcm_iv_allowed(_: &AesGcmCapabilities) -> bool {
    false
}

#[cfg(feature = "non-fips")]
const fn caller_gcm_iv_allowed(c: &AesGcmCapabilities) -> bool {
    c.supports_caller_iv
}

fn aes_key_wrap_misrouted() -> HError {
    HError::Default("AES key wrap must go through Session::aes_key_wrap/aes_key_unwrap".to_owned())
}

#[cfg(not(feature = "non-fips"))]
pub(super) const fn is_signing_algorithm_supported(algorithm: HsmSigningAlgorithm) -> bool {
    // Both the hashing mechanism and the pre-hashed `DigestInfo` path must be rejected:
    // otherwise a 20-byte SHA-1 digest signed through raw `CKM_RSA_PKCS` bypasses the gate.
    !matches!(
        algorithm,
        HsmSigningAlgorithm::Sha1WithRsa
            | HsmSigningAlgorithm::RsaPkcsV15Digest {
                hashing_algorithm: HashingAlgorithm::SHA1
            }
    )
}

#[cfg(feature = "non-fips")]
pub(super) const fn is_signing_algorithm_supported(_: HsmSigningAlgorithm) -> bool {
    true
}

/// Returns whether a PKCS#11 return code means a mechanism is unsupported.
pub(super) const fn is_mechanism_unsupported_rv(rv: pkcs11_sys::CK_RV) -> bool {
    rv == CKR_MECHANISM_INVALID || rv == CKR_MECHANISM_PARAM_INVALID
}
/// An active PKCS#11 session with an HSM.
pub struct Session {
    hsm: Arc<crate::hsm_lib::HsmLib>,
    handle: CK_SESSION_HANDLE,
    object_handles_cache: Arc<ObjectHandlesCache>,
    supported_oaep_hash_cache: Arc<Mutex<Option<Vec<CK_MECHANISM_TYPE>>>>,
    message_mechanism_support: Arc<Mutex<MessageMechanismSupport>>,
    open_message_contexts: Mutex<OpenMessageContexts>,
    logging_in: bool,
    pub(crate) hsm_capabilities: HsmCapabilities,
}

/// HKDF (RFC 5869) parameters for [`Session::derive_hkdf_key`].
#[derive(Debug, Clone, Copy)]
pub struct HkdfParams<'a> {
    /// HMAC hash mechanism used as the HKDF PRF (e.g. `CKM_SHA256`).
    pub prf_hash: CK_MECHANISM_TYPE,
    /// Optional HKDF salt bytes (`None` uses the all-zero salt).
    pub salt: Option<&'a [u8]>,
    /// HKDF "info" context bytes.
    pub info: &'a [u8],
}

/// Description of the key produced by [`Session::derive_hkdf_key`].
#[derive(Debug, Clone, Copy)]
pub struct DerivedKeySpec<'a> {
    /// The `CKA_ID`/`CKA_LABEL` to assign to the derived key.
    pub id: &'a [u8],
    /// Length in bytes of the derived key.
    pub len_bytes: usize,
    /// If `true`, the derived key is marked non-extractable.
    pub sensitive: bool,
}

/// Map an `OpenSSL` ECDSA signature codec failure.
fn ecdsa_error(e: &ErrorStack) -> HError {
    HError::Default(format!("ECDSA: {e}"))
}

impl Session {
    pub(crate) fn new(
        hsm: Arc<crate::hsm_lib::HsmLib>,
        session_handle: CK_SESSION_HANDLE,
        object_handles_cache: Arc<ObjectHandlesCache>,
        supported_oaep_hash_cache: Arc<Mutex<Option<Vec<CK_MECHANISM_TYPE>>>>,
        message_mechanism_support: Arc<Mutex<MessageMechanismSupport>>,
        logging_in: bool,
        hsm_capabilities: HsmCapabilities,
    ) -> Self {
        debug!("Creating new session: {session_handle}. Logging in? {logging_in}");
        Self {
            hsm,
            handle: session_handle,
            object_handles_cache,
            supported_oaep_hash_cache,
            message_mechanism_support,
            open_message_contexts: Mutex::new(OpenMessageContexts::default()),
            logging_in,
            hsm_capabilities,
        }
    }

    /// Get the HSM library interface
    pub(crate) fn hsm(&self) -> Arc<crate::hsm_lib::HsmLib> {
        self.hsm.clone()
    }

    /// Get the HSM vendor capability flags (e.g. attribute quirks, size limits).
    pub(crate) const fn hsm_capabilities(&self) -> &HsmCapabilities {
        &self.hsm_capabilities
    }

    /// Get the PKCS#11 session handle
    pub(crate) const fn session_handle(&self) -> CK_SESSION_HANDLE {
        self.handle
    }

    /// Get the object handles cache
    pub(crate) fn object_handles_cache(&self) -> Arc<ObjectHandlesCache> {
        self.object_handles_cache.clone()
    }

    /// Get the per-slot cache of mechanisms rejected by the message-signature API
    pub(crate) const fn message_mechanism_support(&self) -> &Arc<Mutex<MessageMechanismSupport>> {
        &self.message_mechanism_support
    }

    /// Get the message-signature contexts currently open on this session
    pub(crate) const fn open_message_contexts(&self) -> &Mutex<OpenMessageContexts> {
        &self.open_message_contexts
    }

    /// Pre-populate the object handle cache with a known object_id-to-handle mapping.
    ///
    /// Called during `find()` to ensure that subsequent `get_object_handle()` calls
    /// get a cache hit instead of re-searching via `find_by_id_or_label()`.
    pub fn cache_object_handle(&self, object_id: &[u8], handle: CK_OBJECT_HANDLE) -> HResult<()> {
        self.object_handles_cache.insert(object_id.to_vec(), handle)
    }

    /// Drop this session without `C_Logout`: the login state belongs to the application and the
    /// token, so a logout would also log out the other HSM instances of this process sharing the
    /// token (PKCS#11 v2.40 §5.6). Closing the last session of the application logs it out anyway.
    pub(crate) fn close_keeping_login(mut self) {
        self.logging_in = false;
    }

    /// Close the session and log out if necessary
    pub fn close(&self) -> HResult<()> {
        if self.logging_in {
            hsm_call!(self.hsm, "Failed logging out", C_Logout, self.handle);
        }
        hsm_call!(
            self.hsm,
            "Failed closing a session",
            C_CloseSession,
            self.handle
        );
        Ok(())
    }

    /// Retrieve the hash algorithms supported for RSA OAEP encryption by the HSM.
    ///
    /// This function determines which hashing algorithms can be used in combination with
    /// the RSA OAEP mechanism since support for OAEP hash algorithms varies between HSM
    /// implementations.
    ///
    /// The check works by generating a temporary RSA key pair, then attempting to initialize
    /// the OAEP mechanism with different candidate hash algorithms. If `C_EncryptInit` succeeds,
    /// the hash algorithm is considered supported.
    ///
    /// Results are cached for subsequent calls to avoid redundant key generation and mechanism checks.
    ///
    /// # Returns
    /// * `HResult<Vec<CK_MECHANISM_TYPE>>` - A result containing a vector of supported hash
    ///   mechanisms (e.g., `CKM_SHA256`) usable with RSA OAEP in this slot.
    ///
    /// # Errors
    /// * Returns an error if RSA key pair generation fails.
    /// * Returns an error if the HSM library does not provide the `C_EncryptInit` function.
    /// * Returns an error if destroying the temporary test keys fails.
    ///
    /// # Safety
    /// This function calls unsafe FFI functions from the HSM library. All temporary keys are
    /// cleaned up after testing.
    pub fn get_supported_oaep_hash(&self) -> HResult<Vec<CK_MECHANISM_TYPE>> {
        let mut cache = self
            .supported_oaep_hash_cache
            .lock()
            .map_err(|e| HError::Default(format!("Failed to acquire OAEP hash cache lock: {e}")))?;
        if let Some(ref list) = *cache {
            return Ok(list.clone());
        }

        // Create a temporary key for testing
        let sk_id = Uuid::new_v4().to_string();
        let pk_id = sk_id.clone() + "_pk";
        let (sk_handle, pk_handle) = self.generate_rsa_key_pair(
            sk_id.as_bytes(),
            pk_id.as_bytes(),
            RsaKeySize::Rsa2048,
            true, // sensitive: some HSMs (e.g. Luna) refuse extractable private keys
            None,
        )?;

        let candidates: &[(CK_MECHANISM_TYPE, CK_RSA_PKCS_MGF_TYPE)] = &[
            (CKM_SHA_1, CKG_MGF1_SHA1),
            (CKM_SHA256, CKG_MGF1_SHA256),
            (CKM_SHA384, CKG_MGF1_SHA384),
            (CKM_SHA512, CKG_MGF1_SHA512),
        ];

        let mut supported = Vec::new();

        // Probe each hash by performing a real (dummy) single-part encryption.
        // Using encrypt_with_mechanism (C_EncryptInit + C_Encrypt) guarantees the
        // session returns to a clean state after each probe: per PKCS#11, C_Encrypt
        // terminates the active encryption operation on completion.  Stopping at
        // C_EncryptInit would leave `self.handle` in ENCRYPT state, causing
        // CKR_OPERATION_ACTIVE (130) for the next hash and for any later operations
        // (including C_DestroyObject on the temp key and keys created by other tests).
        for (hash, mgf) in candidates {
            let mut params = CK_RSA_PKCS_OAEP_PARAMS {
                hashAlg: *hash,
                mgf: *mgf,
                source: CKZ_DATA_SPECIFIED,
                pSourceData: ptr::null_mut(),
                ulSourceDataLen: 0,
            };

            let mut mechanism = CK_MECHANISM {
                mechanism: CKM_RSA_PKCS_OAEP,
                pParameter: (&raw mut params).cast::<std::ffi::c_void>(),
                ulParameterLen: CK_ULONG::try_from(size_of::<CK_RSA_PKCS_OAEP_PARAMS>())?,
            };

            // A 1-byte plaintext is minimal but valid for RSA-1024 OAEP.
            let dummy_plaintext = [0_u8; 1];
            match self.encrypt_with_mechanism(pk_handle, &mut mechanism, &dummy_plaintext) {
                Ok(_) => supported.push(*hash),
                Err(e) => debug!("OAEP hash {hash} not supported: {e}"),
            }
        }
        self.destroy_object(sk_handle)?;
        self.destroy_object(pk_handle)?;

        *cache = Some(supported.clone());
        Ok(supported)
    }

    /// Search for and retrieve object handles that match the provided attribute template.
    ///
    /// This function queries the HSM to find all objects in the current slot / session
    /// that match the provided attribute template (for example, objects with a specific
    /// label, class, or key type).
    ///
    /// # Arguments
    /// * `template` - A vector of `CK_ATTRIBUTE` structures defining the search criteria.
    ///   Each attribute specifies a property (such as `CKA_LABEL` or `CKA_CLASS`) and the
    ///   expected value. Providing an empty vector will result in all available objects
    ///   being returned
    ///
    /// # Returns
    /// * `HResult<Vec<CK_OBJECT_HANDLE>>` - A result containing a vector of object handles
    ///   that match the specified template. The vector will be empty if no objects match.
    ///
    /// # Errors
    /// * Returns an error if the HSM fails to initialize, execute, or finalize the object search.
    ///
    /// # Safety
    /// This function calls unsafe FFI functions from the HSM library.
    pub(crate) fn find_object_handles(
        &self,
        mut template: Vec<CK_ATTRIBUTE>,
    ) -> HResult<Vec<CK_OBJECT_HANDLE>> {
        // A token may refuse object searches while a message context is active.
        self.end_message_operations();
        let mut object_handles: Vec<CK_OBJECT_HANDLE> = Vec::new();
        hsm_call!(
            self.hsm,
            "Failed to initialize object search: C_FindObjectsInit failed",
            C_FindObjectsInit,
            self.handle,
            template.as_mut_ptr(),
            CK_ULONG::try_from(template.len())?
        );

        let max_object_count = usize::try_from(self.hsm_capabilities().find_max_object_count)?;
        let mut handles_buf = vec![CK_OBJECT_HANDLE::default(); max_object_count];
        let mut object_count: CK_ULONG = 0;
        loop {
            hsm_call!(
                self.hsm,
                "Failed to find objects",
                C_FindObjects,
                self.handle,
                handles_buf.as_mut_ptr(),
                self.hsm_capabilities().find_max_object_count, // ulMaxObjectCount
                &raw mut object_count
            );
            if object_count == 0 {
                break;
            }
            trace!("Found {object_count} objects");
            if object_count > CK_ULONG::try_from(max_object_count)? {
                return Err(HError::Default(
                    "More objects returned than requested".to_owned(),
                ));
            }
            object_handles.extend_from_slice(
                handles_buf
                    .get(..usize::try_from(object_count)?)
                    .ok_or_else(|| {
                        HError::Default("Invalid object count returned from HSM".to_owned())
                    })?,
            );
        }
        hsm_call!(
            self.hsm,
            "Failed to finalize object search",
            C_FindObjectsFinal,
            self.handle
        );
        Ok(object_handles)
    }

    /// Retrieve the object handle for a given object ID from the HSM.
    ///
    /// This function attempts to locate the handle of an object (such as a key) in the HSM
    /// by first searching by `CKA_ID` (set by Cosmian KMS on every key it creates), then
    /// falling back to `CKA_LABEL` for externally provisioned keys that may not have `CKA_ID`.
    /// To optimize performance, previously found handles are cached and reused if available.
    ///
    /// Special handling is included for key pairs who might be saved with the same label for both:
    /// * If the provided ID ends with `_pk`, the function first tries to find an exact match.
    ///   If none is found, it retries with the suffix removed (and an optional trailing space removed).
    /// * If multiple objects are returned for the same label (e.g., both public and private keys
    ///   sharing a label), the function inspects the key type of each candidate and selects
    ///   the one that matches the requested identifier (`_pk` → public key, otherwise private/secret key).
    ///
    /// # Arguments
    /// * `object_id` - A byte slice representing the identifier of the object to find.
    ///
    /// # Returns
    /// * `HResult<CK_OBJECT_HANDLE>` - A result containing the handle of the object if found.
    ///
    /// # Errors
    /// * Returns an error if no object with the given identifier can be found in the HSM.
    /// * Returns an error if multiple objects match but none correspond to the expected key type.
    /// * Returns an error if underlying PKCS#11 calls fail while retrieving handles or key types.
    ///
    /// # Safety
    /// This function calls unsafe PKCS#11 FFI functions indirectly (via `find_object_handles`
    /// and `get_key_type`).
    pub fn get_object_handle(&self, object_id: &[u8]) -> HResult<CK_OBJECT_HANDLE> {
        if let Some(handle) = self.object_handles_cache.get(object_id)? {
            return Ok(handle);
        }

        // Search by CKA_ID first (set by KMS on every key it creates), then fall back to
        // CKA_LABEL for externally provisioned keys that may not have CKA_ID set.
        let mut object_handles = self.find_by_id_or_label(object_id)?;
        if object_handles.is_empty() {
            if object_id.ends_with(b"_pk") {
                // Check if the HSM stores the public key without the _pk suffix
                let mut object_id_trimmed = object_id.strip_suffix(b"_pk").unwrap_or(object_id);
                object_id_trimmed = object_id_trimmed
                    .strip_suffix(b" ")
                    .unwrap_or(object_id_trimmed);
                object_handles = self.find_by_id_or_label(object_id_trimmed)?;
                if object_handles.is_empty() {
                    return Err(HError::ObjectNotFound(
                        String::from_utf8_lossy(object_id).into_owned(),
                    ));
                }
            } else {
                return Err(HError::ObjectNotFound(
                    String::from_utf8_lossy(object_id).into_owned(),
                ));
            }
        }

        let mut object_handle = *object_handles
            .first()
            .ok_or_else(|| HError::Default("Object handles empty".to_owned()))?;
        if object_handles.len() > 1 {
            // Multiple matches; this happens when the HSM uses the same label for SK and PK.
            // Disambiguate by key type.
            debug!("Found {} possible handles", object_handles.len());
            let mut matched_type_count = 0;
            for handle in object_handles {
                let Some(object_type) = self.get_key_type(handle)? else {
                    continue;
                };
                if object_id.ends_with(b"_pk") {
                    // We are looking for a public key. Check if the results contain one.
                    if object_type == RsaPublicKey || object_type == EcPublicKey {
                        if matched_type_count > 0 {
                            let label = std::str::from_utf8(object_id).unwrap_or("<non-utf8>");
                            return Err(HError::Default(format!(
                                "Multiple public keys with label '{label}' found in the HSM slot. \
                                 Labels must be unique per key type."
                            )));
                        }
                        object_handle = handle;
                        matched_type_count += 1;
                    }
                } else if object_type == AesKey
                    || object_type == RsaPrivateKey
                    || object_type == EcPrivateKey
                {
                    if matched_type_count > 0 {
                        let label = std::str::from_utf8(object_id).unwrap_or("<non-utf8>");
                        return Err(HError::Default(format!(
                            "Multiple keys with label '{label}' and the same key type found in the \
                             HSM slot. Labels must be unique per key type."
                        )));
                    }
                    object_handle = handle;
                    matched_type_count += 1;
                }
            }
        }

        // update cache
        self.object_handles_cache
            .insert(object_id.to_vec(), object_handle)?;

        Ok(object_handle)
    }

    /// Find PKCS#11 object handles by searching `CKA_ID` first, then `CKA_LABEL`.
    ///
    /// Cosmian KMS sets both `CKA_ID` and `CKA_LABEL` on every key it creates, so
    /// `CKA_ID`-based lookup is the primary path.  `CKA_LABEL` is the fallback for
    /// externally provisioned keys (e.g., pre-loaded via `pkcs11-tool`) that may not
    /// have `CKA_ID` set.
    fn find_by_id_or_label(&self, id: &[u8]) -> HResult<Vec<CK_OBJECT_HANDLE>> {
        let id_template = [CK_ATTRIBUTE {
            type_: CKA_ID,
            pValue: id.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
            ulValueLen: CK_ULONG::try_from(id.len())?,
        }];
        let handles = self.find_object_handles(id_template.to_vec())?;
        if !handles.is_empty() {
            return Ok(handles);
        }
        // Fall back to CKA_LABEL for keys not created by Cosmian KMS
        let label_template = [CK_ATTRIBUTE {
            type_: CKA_LABEL,
            pValue: id.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
            ulValueLen: CK_ULONG::try_from(id.len())?,
        }];
        self.find_object_handles(label_template.to_vec())
    }

    /// Clear all cached object handles for this HSM slot.
    ///
    /// This function removes all entries from the object handle cache associated with
    /// this session's `SlotManager`. Clearing the cache may be useful especially for testing.
    pub fn clear_object_handles(&self) -> HResult<()> {
        self.object_handles_cache.clear()?;
        Ok(())
    }

    pub fn delete_object_handle(&self, id: &[u8]) -> HResult<()> {
        self.object_handles_cache.remove(id)?;
        Ok(())
    }

    pub fn generate_random(&self, len: usize) -> HResult<Vec<u8>> {
        let mut values = vec![0_u8; len];
        #[cfg(target_os = "windows")]
        let len = u32::try_from(len)?;
        #[cfg(not(target_os = "windows"))]
        let len = u64::try_from(len)?;
        hsm_call!(
            self.hsm,
            "Failed generating random data",
            C_GenerateRandom,
            self.handle,
            values.as_mut_ptr(),
            len
        );
        Ok(values)
    }

    /// Seed the HSM RNG with the provided data
    pub fn seed_random(&self, seed: &[u8]) -> HResult<()> {
        if seed.is_empty() {
            return Ok(());
        }
        #[cfg(target_os = "windows")]
        let len = u32::try_from(seed.len())?;
        #[cfg(not(target_os = "windows"))]
        let len = u64::try_from(seed.len())?;
        // PKCS#11 expects a mutable u8 pointer, cast away constness safely here.
        let mut_ptr = seed.as_ptr().cast_mut();
        hsm_call!(
            self.hsm,
            "Failed seeding HSM RNG",
            C_SeedRandom,
            self.handle,
            mut_ptr,
            len
        );
        Ok(())
    }

    /// List objects in the HSM that match the specified filter
    /// The filter can be used to narrow down the search to specific types of objects
    /// such as AES keys, RSA keys, etc.
    /// If no filter is provided, all objects are listed.
    pub fn list_objects(&self, object_filter: HsmObjectFilter) -> HResult<Vec<CK_OBJECT_HANDLE>> {
        let mut template: Vec<CK_ATTRIBUTE> = Vec::new();
        match object_filter {
            HsmObjectFilter::Any => {}
            HsmObjectFilter::AesKey => {
                template.extend([
                    CK_ATTRIBUTE {
                        type_: CKA_CLASS,
                        pValue: std::ptr::from_ref(&CKO_SECRET_KEY)
                            .cast::<std::ffi::c_void>()
                            .cast_mut(),
                        ulValueLen: CK_ULONG::try_from(size_of::<CK_OBJECT_CLASS>())?,
                    },
                    CK_ATTRIBUTE {
                        type_: CKA_KEY_TYPE,
                        pValue: std::ptr::from_ref(&CKK_AES)
                            .cast::<std::ffi::c_void>()
                            .cast_mut(),
                        ulValueLen: CK_ULONG::try_from(size_of::<CK_KEY_TYPE>())?,
                    },
                ]);
            }
            HsmObjectFilter::RsaKey => template.extend([CK_ATTRIBUTE {
                type_: CKA_KEY_TYPE,
                pValue: std::ptr::from_ref(&CKK_RSA)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_KEY_TYPE>())?,
            }]),
            HsmObjectFilter::RsaPrivateKey => template.extend([
                CK_ATTRIBUTE {
                    type_: CKA_CLASS,
                    pValue: std::ptr::from_ref(&CKO_PRIVATE_KEY)
                        .cast::<std::ffi::c_void>()
                        .cast_mut(),
                    ulValueLen: CK_ULONG::try_from(size_of::<CK_OBJECT_CLASS>())?,
                },
                CK_ATTRIBUTE {
                    type_: CKA_KEY_TYPE,
                    pValue: std::ptr::from_ref(&CKK_RSA)
                        .cast::<std::ffi::c_void>()
                        .cast_mut(),
                    ulValueLen: CK_ULONG::try_from(size_of::<CK_KEY_TYPE>())?,
                },
            ]),
            HsmObjectFilter::RsaPublicKey => template.extend([
                CK_ATTRIBUTE {
                    type_: CKA_CLASS,
                    pValue: std::ptr::from_ref(&CKO_PUBLIC_KEY)
                        .cast::<std::ffi::c_void>()
                        .cast_mut(),
                    ulValueLen: CK_ULONG::try_from(size_of::<CK_OBJECT_CLASS>())?,
                },
                CK_ATTRIBUTE {
                    type_: CKA_KEY_TYPE,
                    pValue: std::ptr::from_ref(&CKK_RSA)
                        .cast::<std::ffi::c_void>()
                        .cast_mut(),
                    ulValueLen: CK_ULONG::try_from(size_of::<CK_KEY_TYPE>())?,
                },
            ]),
            HsmObjectFilter::EcKey => return self.list_ec_objects(None),
            HsmObjectFilter::EcPrivateKey => return self.list_ec_objects(Some(CKO_PRIVATE_KEY)),
            HsmObjectFilter::EcPublicKey => return self.list_ec_objects(Some(CKO_PUBLIC_KEY)),
        }
        let object_handles = self.find_object_handles(template)?;
        Ok(object_handles)
    }

    fn list_ec_objects(&self, class: Option<CK_OBJECT_CLASS>) -> HResult<Vec<CK_OBJECT_HANDLE>> {
        let mut object_handles = Vec::new();
        for &key_type in EC_KEY_TYPES {
            let mut template = Vec::new();
            if let Some(class) = class {
                template.push(CK_ATTRIBUTE {
                    type_: CKA_CLASS,
                    pValue: std::ptr::from_ref(&class)
                        .cast::<std::ffi::c_void>()
                        .cast_mut(),
                    ulValueLen: CK_ULONG::try_from(size_of::<CK_OBJECT_CLASS>())?,
                });
            }
            template.push(CK_ATTRIBUTE {
                type_: CKA_KEY_TYPE,
                pValue: std::ptr::from_ref(&key_type)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_KEY_TYPE>())?,
            });
            object_handles.extend(self.find_object_handles(template)?);
        }
        Ok(object_handles)
    }

    /// Destroy an object in the HSM
    pub fn destroy_object(&self, object_handle: CK_OBJECT_HANDLE) -> HResult<()> {
        hsm_call!(
            self.hsm,
            "Failed to destroy object",
            C_DestroyObject,
            self.handle,
            object_handle
        );
        Ok(())
    }

    /// Apply PKCS#7 padding to the input data.
    ///
    /// PKCS#7 padding ensures that the input length is a multiple of the block size,
    /// which is required for many block cipher encryption algorithms (such as AES in CBC mode).
    /// The padding consists of N bytes, each with value N, where N is the number of padding
    /// bytes required to reach the next block boundary.
    ///
    /// # Arguments
    /// * `data` - The input data to be padded (modified in place).
    /// * `block_size` - The block size in bytes (commonly 16 for AES).
    ///
    /// # Errors
    /// * Returns an error if the block size is 0 or greater than 255.
    /// * Returns an error if the resulting data would exceed reasonable size limits.
    ///
    /// # Examples
    /// For a block size of 16:
    /// - Input of 15 bytes gets 1 padding byte with value 0x01
    /// - Input of 16 bytes gets 16 padding bytes each with value 0x10
    /// - Input of 17 bytes gets 15 padding bytes each with value 0x0F
    fn pkcs7_pad(data: &mut Vec<u8>, block_size: usize) -> HResult<()> {
        if block_size == 0 || block_size > 255 {
            return Err(HError::Default(format!(
                "Invalid block size: {block_size}. Must be between 1 and 255"
            )));
        }

        let current_len = data.len();
        let pad_len = block_size - (current_len % block_size);

        // Ensure we don't overflow when adding padding
        if current_len.saturating_add(pad_len) < current_len {
            return Err(HError::Default(
                "Data too large: adding padding would cause overflow".to_owned(),
            ));
        }

        let pad_byte = u8::try_from(pad_len).map_err(|e| {
            HError::Default(format!("Padding length {pad_len} cannot fit in u8: {e}"))
        })?;

        // Reserve capacity to avoid multiple allocations
        data.reserve(pad_len);
        data.resize(current_len + pad_len, pad_byte);

        Ok(())
    }

    /// Remove PKCS#7 padding from the input data.
    ///
    /// This function verifies and removes PKCS#7 padding from data that was previously
    /// padded for block cipher encryption.
    ///
    /// # Arguments
    /// * `data` - The input buffer wrapped in PKCS#7 padding.
    /// * `block_size` - The block size in bytes (commonly 16 for AES).
    ///
    /// # Returns
    /// * `HResult<Zeroizing<Vec<u8>>>` - A result containing the unpadded data on success,
    ///   or an error if the padding is invalid.
    ///
    /// # Errors
    /// * Returns an error if the input buffer is empty.
    /// * Returns an error if the buffer length is not a multiple of the block size.
    /// * Returns an error if the padding length is invalid or exceeds the block size.
    /// * Returns an error if the padding bytes do not all match the expected value.
    fn pkcs7_unpad(data: Zeroizing<Vec<u8>>, block_size: usize) -> HResult<Zeroizing<Vec<u8>>> {
        if data.is_empty() {
            return Err(HError::Default(
                "Invalid PKCS#7 padding: empty buffer".to_owned(),
            ));
        }
        if !data.len().is_multiple_of(block_size) {
            return Err(HError::Default("Data doesn't align to blocks".to_owned()));
        }
        let pad_len = data.last().map(|&b| usize::from(b)).ok_or_else(|| {
            HError::Default("Invalid PKCS#7 padding: invalid last byte".to_owned())
        })?;
        if pad_len == 0 || pad_len > data.len() || pad_len > block_size {
            return Err(HError::Default("Invalid PKCS#7 padding".to_owned()));
        }
        // verify all pad bytes
        if !data
            .get(data.len() - pad_len..)
            .ok_or_else(|| HError::Default("Failed to get padding bytes".to_owned()))?
            .iter()
            .all(|&b| usize::from(b) == pad_len)
        {
            return Err(HError::Default("Invalid PKCS#7 padding bytes".to_owned()));
        }
        let length = data.len();
        let mut unpadded = data;
        unpadded.truncate(length - pad_len);
        Ok(unpadded)
    }

    /// AES-GCM encryption with a caller-generated random 96-bit IV.
    fn encrypt_aes_gcm_classic(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        plaintext: &[u8],
    ) -> HResult<EncryptedContent> {
        self.encrypt_aes_gcm_with_iv_buffer(
            key_handle,
            generate_random_nonce::<AES_GCM_IV_LENGTH>()?,
            plaintext,
        )
    }

    /// AES-GCM encryption for HSMs that reject a caller-supplied IV
    /// (`AesGcmCapabilities::supports_caller_iv == false`): a zeroed
    /// `pIv` buffer is passed and the HSM writes the IV it drew from its own RNG back
    /// into it. An IV still all-zero afterwards means the HSM did not generate one;
    /// it is rejected to rule out nonce reuse under a constant IV.
    fn encrypt_aes_gcm_hsm_generated_iv(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        plaintext: &[u8],
    ) -> HResult<EncryptedContent> {
        let content =
            self.encrypt_aes_gcm_with_iv_buffer(key_handle, [0_u8; AES_GCM_IV_LENGTH], plaintext)?;
        if content
            .iv
            .as_deref()
            .is_none_or(|iv| iv.iter().all(|&b| b == 0))
        {
            return Err(HError::Default(format!(
                "AES-GCM encryption needs an IV generated inside the HSM \
                 (FIPS 140-3 IG C.H), and this HSM provided none ({NO_GENERATED_GCM_IV}). Use \
                 a wrapping algorithm without IV that this HSM supports: \
                 key_encryption_key_wrapping_algorithm = \"aes-key-wrap-padding\" (NIST SP \
                 800-38F) or \"aes-key-wrap\" for an AES key encryption key (some HSMs cannot \
                 wrap imported keys this way), or \"rsa-oaep\" with an RSA one"
            )));
        }
        Ok(content)
    }

    /// Runs `CKM_AES_GCM` with `nonce` as the `pIv` buffer and returns the IV as it
    /// reads after the call (HSMs that generate the IV write it back into the buffer).
    fn encrypt_aes_gcm_with_iv_buffer(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        mut nonce: [u8; AES_GCM_IV_LENGTH],
        plaintext: &[u8],
    ) -> HResult<EncryptedContent> {
        let mut params = CK_AES_GCM_PARAMS {
            pIv: nonce.as_mut_ptr(),
            ulIvLen: CK_ULONG::try_from(AES_GCM_IV_LENGTH)?,
            ulIvBits: CK_ULONG::try_from(AES_GCM_IV_LENGTH * 8)?,
            pAAD: ptr::null_mut(),
            ulAADLen: 0,
            ulTagBits: CK_ULONG::try_from(AES_GCM_AUTH_TAG_LENGTH * 8)?,
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: (&raw mut params).cast::<std::ffi::c_void>(),
            ulParameterLen: CK_ULONG::try_from(size_of::<CK_AES_GCM_PARAMS>())?,
        };
        let output = self.encrypt_with_mechanism(key_handle, &mut mechanism, plaintext)?;
        split_aes_gcm_output(nonce, plaintext.len(), &output)
    }

    /// AES-GCM with an IV chosen outside the HSM, accepted only where the same policy
    /// already allows a KMS-generated classic IV. The caller owns nonce uniqueness.
    fn encrypt_aes_gcm_caller_iv(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        plaintext: &[u8],
        iv: &[u8],
    ) -> HResult<EncryptedContent> {
        if !caller_gcm_iv_allowed(&self.hsm_capabilities().aes.gcm) {
            return Err(HError::Default(
                "Caller-supplied AES-GCM IVs are not accepted for this HSM profile and build; \
                 the HSM must generate the IV"
                    .to_owned(),
            ));
        }
        let nonce: [u8; AES_GCM_IV_LENGTH] = iv.try_into().map_err(|_invalid_length| {
            HError::Default(format!(
                "Invalid AES-GCM IV length: expected {AES_GCM_IV_LENGTH}, got {}",
                iv.len()
            ))
        })?;
        if nonce.iter().all(|&byte| byte == 0) {
            return Err(HError::Default(
                "An all-zero AES-GCM IV is not accepted".to_owned(),
            ));
        }
        let content = self.encrypt_aes_gcm_with_iv_buffer(key_handle, nonce, plaintext)?;
        if content.iv.as_deref() != Some(nonce.as_slice()) {
            return Err(HError::Default(
                "The HSM changed the caller-supplied AES-GCM IV".to_owned(),
            ));
        }
        Ok(content)
    }

    fn encrypt_aes_gcm(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        plaintext: &[u8],
        iv_counter_nonce: Option<&[u8]>,
    ) -> HResult<EncryptedContent> {
        if let Some(iv) = iv_counter_nonce {
            // The v3 message API generates its own IV, so it cannot honor a caller IV.
            return self.encrypt_aes_gcm_caller_iv(key_handle, plaintext, iv);
        }
        if self.hsm_capabilities().aes.gcm.supports_message
            && self.hsm().supports_message_encrypt()
            && !self.message_aead_unsupported(false, CKM_AES_GCM)
        {
            match self.encrypt_message_aes_gcm(key_handle, &[], plaintext) {
                Ok(content) => return Ok(content),
                Err(error @ HError::OperationCleanup(_)) => return Err(error),
                // Refused at init: remember it so later calls go straight to classic GCM.
                Err(HError::MessageUnsupported(reason)) => {
                    self.mark_message_aead_unsupported(false, CKM_AES_GCM);
                    debug!(
                        "PKCS#11 v3 message AES-GCM unsupported; using classic AES-GCM: {reason}"
                    );
                }
                Err(message_error) => debug!(
                    "PKCS#11 v3 message AES-GCM failed; trying classic AES-GCM: {message_error}"
                ),
            }
        }
        if caller_gcm_iv_allowed(&self.hsm_capabilities().aes.gcm) {
            self.encrypt_aes_gcm_classic(key_handle, plaintext)
        } else {
            self.encrypt_aes_gcm_hsm_generated_iv(key_handle, plaintext)
        }
    }

    fn encrypt_aes_cbc(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        plaintext: &[u8],
        iv_counter_nonce: Option<&[u8]>,
    ) -> HResult<EncryptedContent> {
        let mut iv: [u8; AES_CBC_IV_LENGTH] = match iv_counter_nonce {
            Some(iv) => iv.try_into().map_err(|_invalid_length| {
                HError::Default(format!(
                    "Invalid AES-CBC IV length: expected {AES_CBC_IV_LENGTH}, got {}",
                    iv.len()
                ))
            })?,
            None => generate_random_nonce::<AES_CBC_IV_LENGTH>()?,
        };
        if let Some(max_cbc_data_size) = self.hsm_capabilities().max_cbc_data_size
            && plaintext.len() > max_cbc_data_size
        {
            debug!("Performing multi round AES CBC encryption");
            return self.encrypt_aes_cbc_multi_round(key_handle, iv, plaintext, max_cbc_data_size);
        }
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_AES_CBC,
            pParameter: iv.as_mut_ptr().cast::<std::ffi::c_void>(),
            ulParameterLen: CK_ULONG::try_from(iv.len())?,
        };
        let mut padded_plaintext = Zeroizing::new(plaintext.to_vec());
        Self::pkcs7_pad(&mut padded_plaintext, AES_BLOCK_SIZE)?;
        let ciphertext =
            self.encrypt_with_mechanism(key_handle, &mut mechanism, &padded_plaintext)?;
        Ok(EncryptedContent {
            iv: Some(iv.to_vec()),
            ciphertext, // no separate tag for CBC
            tag: None,
            cryptographic_algorithm: None,
        })
    }

    fn decrypt_aes_cbc(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        ciphertext: &[u8],
    ) -> HResult<Zeroizing<Vec<u8>>> {
        if ciphertext.len() < AES_CBC_IV_LENGTH {
            return Err(HError::Default("Invalid AES CBC ciphertext".to_owned()));
        }
        let mut iv: [u8; AES_CBC_IV_LENGTH] = ciphertext
            .get(..AES_CBC_IV_LENGTH)
            .ok_or_else(|| HError::Default("Failed to extract iv".to_owned()))?
            .try_into()
            .map_err(|e| HError::Default(format!("Invalid AES CBC IV: {e}")))?;
        if let Some(max_cbc_data_size) = self.hsm_capabilities().max_cbc_data_size
            && ciphertext.len() > (max_cbc_data_size + AES_CBC_IV_LENGTH)
        {
            debug!("Performing multi round AES CBC decryption");
            return self.decrypt_aes_cbc_multi_round(
                key_handle,
                &iv,
                ciphertext
                    .get(AES_CBC_IV_LENGTH..)
                    .ok_or_else(|| HError::Default("Failed to extract ciphertext".to_owned()))?,
                max_cbc_data_size,
            );
        }
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_AES_CBC,
            pParameter: iv.as_mut_ptr().cast::<std::ffi::c_void>(),
            ulParameterLen: CK_ULONG::try_from(iv.len())?,
        };
        let padded_plaintext = self.decrypt_with_mechanism(
            key_handle,
            &mut mechanism,
            ciphertext
                .get(AES_CBC_IV_LENGTH..)
                .ok_or_else(|| HError::Default("Failed to extract ciphertext".to_owned()))?,
        )?;
        Self::pkcs7_unpad(padded_plaintext, AES_BLOCK_SIZE)
    }

    fn encrypt_rsa_oaep(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        digest: RsaOaepDigest,
        plaintext: &[u8],
    ) -> HResult<EncryptedContent> {
        let (hash_alg, mgf) = match digest {
            RsaOaepDigest::SHA1 => (CKM_SHA_1, CKG_MGF1_SHA1),
            RsaOaepDigest::SHA256 => (CKM_SHA256, CKG_MGF1_SHA256),
        };
        // SoftHSM2 requires a non-null empty label; AWS CloudHSM requires NULL.
        let mut oaep_label = 0_u8;
        let source_data = if self.hsm_capabilities().rsa.oaep_requires_source_data_ptr {
            (&raw mut oaep_label).cast::<std::ffi::c_void>()
        } else {
            ptr::null_mut()
        };
        let mut params = CK_RSA_PKCS_OAEP_PARAMS {
            hashAlg: hash_alg,
            mgf,
            source: CKZ_DATA_SPECIFIED,
            pSourceData: source_data,
            ulSourceDataLen: 0,
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_RSA_PKCS_OAEP,
            pParameter: (&raw mut params).cast::<std::ffi::c_void>(),
            ulParameterLen: CK_ULONG::try_from(size_of::<CK_RSA_PKCS_OAEP_PARAMS>())?,
        };
        Ok(EncryptedContent {
            ciphertext: self.encrypt_with_mechanism(key_handle, &mut mechanism, plaintext)?,
            ..Default::default()
        })
    }

    fn decrypt_rsa_oaep(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        digest: RsaOaepDigest,
        ciphertext: &[u8],
    ) -> HResult<Zeroizing<Vec<u8>>> {
        let (hash_alg, mgf) = match digest {
            RsaOaepDigest::SHA1 => (CKM_SHA_1, CKG_MGF1_SHA1),
            RsaOaepDigest::SHA256 => (CKM_SHA256, CKG_MGF1_SHA256),
        };
        let mut oaep_label = 0_u8;
        let source_data = if self.hsm_capabilities().rsa.oaep_requires_source_data_ptr {
            (&raw mut oaep_label).cast::<std::ffi::c_void>()
        } else {
            ptr::null_mut()
        };
        let mut params = CK_RSA_PKCS_OAEP_PARAMS {
            hashAlg: hash_alg,
            mgf,
            source: CKZ_DATA_SPECIFIED,
            pSourceData: source_data,
            ulSourceDataLen: 0,
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_RSA_PKCS_OAEP,
            pParameter: (&raw mut params).cast::<std::ffi::c_void>(),
            ulParameterLen: CK_ULONG::try_from(size_of::<CK_RSA_PKCS_OAEP_PARAMS>())?,
        };
        self.decrypt_with_mechanism(key_handle, &mut mechanism, ciphertext)
    }

    /// Encrypt data using the specified key and algorithm
    pub fn encrypt(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        algorithm: HsmEncryptionAlgorithm,
        plaintext: &[u8],
        iv_counter_nonce: Option<&[u8]>,
    ) -> HResult<EncryptedContent> {
        if !is_encryption_algorithm_supported(algorithm) {
            return Err(HError::Default(format!(
                "{algorithm:?} is unavailable in FIPS mode"
            )));
        }
        Ok(match &algorithm {
            HsmEncryptionAlgorithm::AesGcm => {
                self.encrypt_aes_gcm(key_handle, plaintext, iv_counter_nonce)?
            }
            HsmEncryptionAlgorithm::AesKeyWrap | HsmEncryptionAlgorithm::AesKeyWrapPad => {
                return Err(aes_key_wrap_misrouted());
            }
            HsmEncryptionAlgorithm::AesCbc => {
                self.encrypt_aes_cbc(key_handle, plaintext, iv_counter_nonce)?
            }
            HsmEncryptionAlgorithm::RsaPkcsV15 => {
                let mut mechanism = CK_MECHANISM {
                    mechanism: CKM_RSA_PKCS,
                    pParameter: std::ptr::null_mut(),
                    ulParameterLen: 0,
                };
                EncryptedContent {
                    ciphertext: self.encrypt_with_mechanism(
                        key_handle,
                        &mut mechanism,
                        plaintext,
                    )?,
                    ..Default::default()
                }
            }
            HsmEncryptionAlgorithm::RsaOaepSha256 => {
                self.encrypt_rsa_oaep(key_handle, RsaOaepDigest::SHA256, plaintext)?
            }
            HsmEncryptionAlgorithm::RsaOaepSha1 => {
                self.encrypt_rsa_oaep(key_handle, RsaOaepDigest::SHA1, plaintext)?
            }
        })
    }

    fn decrypt_aes_gcm(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        ciphertext: &[u8],
    ) -> HResult<Zeroizing<Vec<u8>>> {
        if ciphertext.len() < AES_GCM_IV_LENGTH + AES_GCM_AUTH_TAG_LENGTH {
            return Err(HError::Default("Invalid AES GCM ciphertext".to_owned()));
        }
        let (iv, encrypted) = ciphertext.split_at(AES_GCM_IV_LENGTH);
        if self.hsm_capabilities().aes.gcm.supports_message
            && self.hsm().supports_message_decrypt()
            && !self.message_aead_unsupported(true, CKM_AES_GCM)
        {
            let (encrypted, tag) = encrypted.split_at(encrypted.len() - AES_GCM_AUTH_TAG_LENGTH);
            match self.decrypt_message_aes_gcm(key_handle, &[], iv, tag, encrypted) {
                // Refused at init, before any data was processed: classic GCM decrypts the
                // same `iv || ciphertext || tag` layout (a v3 table of unsupported stubs).
                Err(HError::MessageUnsupported(reason)) => {
                    self.mark_message_aead_unsupported(true, CKM_AES_GCM);
                    debug!(
                        "PKCS#11 v3 message AES-GCM decrypt unsupported; using classic: {reason}"
                    );
                }
                result => return result,
            }
        }
        self.decrypt_aes_gcm_classic(key_handle, iv, encrypted)
    }

    fn decrypt_aes_gcm_classic(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        iv: &[u8],
        encrypted: &[u8],
    ) -> HResult<Zeroizing<Vec<u8>>> {
        let mut nonce: [u8; AES_GCM_IV_LENGTH] = iv
            .try_into()
            .map_err(|e| HError::Default(format!("Invalid AES GCM nonce: {e}")))?;
        let mut params = CK_AES_GCM_PARAMS {
            pIv: nonce.as_mut_ptr(),
            ulIvLen: CK_ULONG::try_from(AES_GCM_IV_LENGTH)?,
            ulIvBits: CK_ULONG::try_from(AES_GCM_IV_LENGTH * 8)?,
            pAAD: ptr::null_mut(),
            ulAADLen: 0,
            ulTagBits: CK_ULONG::try_from(AES_GCM_AUTH_TAG_LENGTH * 8)?,
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: (&raw mut params).cast::<std::ffi::c_void>(),
            ulParameterLen: CK_ULONG::try_from(size_of::<CK_AES_GCM_PARAMS>())?,
        };
        self.decrypt_with_mechanism(key_handle, &mut mechanism, encrypted)
    }

    /// Decrypt data using the specified key and algorithm
    pub fn decrypt(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        algorithm: HsmEncryptionAlgorithm,
        ciphertext: &[u8],
    ) -> HResult<Zeroizing<Vec<u8>>> {
        if !is_encryption_algorithm_supported(algorithm) {
            return Err(HError::Default(format!(
                "{algorithm:?} is unavailable in FIPS mode"
            )));
        }
        match &algorithm {
            HsmEncryptionAlgorithm::AesGcm => self.decrypt_aes_gcm(key_handle, ciphertext),
            HsmEncryptionAlgorithm::AesKeyWrap | HsmEncryptionAlgorithm::AesKeyWrapPad => {
                Err(aes_key_wrap_misrouted())
            }
            HsmEncryptionAlgorithm::AesCbc => self.decrypt_aes_cbc(key_handle, ciphertext),
            HsmEncryptionAlgorithm::RsaPkcsV15 => {
                let mut mechanism = CK_MECHANISM {
                    mechanism: CKM_RSA_PKCS,
                    pParameter: std::ptr::null_mut(),
                    ulParameterLen: 0,
                };
                self.decrypt_with_mechanism(key_handle, &mut mechanism, ciphertext)
            }
            HsmEncryptionAlgorithm::RsaOaepSha256 => {
                self.decrypt_rsa_oaep(key_handle, RsaOaepDigest::SHA256, ciphertext)
            }
            HsmEncryptionAlgorithm::RsaOaepSha1 => {
                self.decrypt_rsa_oaep(key_handle, RsaOaepDigest::SHA1, ciphertext)
            }
        }
    }

    /// Encrypt data using AES-CBC in multiple rounds with PKCS#7 padding.
    ///
    /// This function performs AES-CBC encryption of the given plaintext, splitting
    /// the operation into multiple rounds if the input exceeds `max_round_length`.
    /// This is useful for large data sets where encrypting in one call would exceed
    /// the module's limits.
    ///
    /// Multiple rounds can be performed without compromising security because
    /// each block of ciphertext becomes the initialization vector (IV) for the
    /// next block. This function preserves that property by carrying forward the
    /// final ciphertext block of one round as the IV for the next round. As a result,
    /// the ciphertext produced by multi-round encryption is bit-for-bit identical
    /// to what would be produced by a single-shot AES-CBC encryption with the same
    /// key, IV, and plaintext without compromising secrets in any way.
    ///
    /// # Arguments
    /// * `key_handle` - The handle of the AES key object to encrypt with.
    /// * `iv` - A 16-byte initialization vector.
    /// * `plaintext` - The data to be encrypted.
    /// * `max_round_length` - The maximum number of bytes to process per round (must be a multiple of 16).
    ///
    /// # Returns
    /// * `HResult<EncryptedContent>` - A result containing the encrypted data and IV.
    ///
    /// # Errors
    /// * Returns an error if `max_round_length` is less than 16 or not a multiple of 16.
    /// * Returns an error if the HSM encryption operation fails during any round.
    ///
    /// # Safety
    /// This function calls unsafe FFI functions to perform encryption via the HSM library.
    pub fn encrypt_aes_cbc_multi_round(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        iv: [u8; AES_CBC_IV_LENGTH],
        plaintext: &[u8],
        max_round_length: usize,
    ) -> HResult<EncryptedContent> {
        if max_round_length < AES_BLOCK_SIZE {
            return Err(HError::Default("Too small maximum round length".to_owned()));
        }
        if !max_round_length.is_multiple_of(AES_BLOCK_SIZE) {
            return Err(HError::Default(
                "Round length must be multiple of block size (16)".to_owned(),
            ));
        }
        let mut padded_plaintext = Zeroizing::new(plaintext.to_vec());
        Self::pkcs7_pad(&mut padded_plaintext, AES_BLOCK_SIZE)?;
        let mut round_iv = iv;
        let total_length = padded_plaintext.len();
        let mut processed_length = 0;
        let mut ciphertext: Vec<u8> = Vec::with_capacity(total_length);

        loop {
            let round_length = min(total_length - processed_length, max_round_length);
            if round_length == 0 {
                break;
            }
            trace!(
                "Doing round with {round_length} bytes. {processed_length} of {total_length} done"
            );
            let mut mechanism = CK_MECHANISM {
                mechanism: CKM_AES_CBC,
                pParameter: round_iv.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulParameterLen: CK_ULONG::try_from(iv.len())?,
            };
            let round_ciphertext = self.encrypt_with_mechanism(
                key_handle,
                &mut mechanism,
                padded_plaintext
                    .get(processed_length..processed_length + round_length)
                    .ok_or_else(|| HError::Default("Failed to round data".to_owned()))?,
            )?;
            for (i, iv_byte) in round_iv.iter_mut().enumerate().take(iv.len()) {
                *iv_byte = *round_ciphertext
                    .get(round_ciphertext.len() - iv.len() + i)
                    .ok_or_else(|| HError::Default("Failed to get iv byte".to_owned()))?;
            }
            ciphertext.extend(round_ciphertext);
            processed_length += round_length;
        }
        Ok(EncryptedContent {
            iv: Some(iv.to_vec()),
            ciphertext, // no separate tag for CBC
            tag: None,
            cryptographic_algorithm: None,
        })
    }

    /// Decrypt data using AES-CBC in multiple rounds before removing PKCS#7 padding.
    ///
    /// This function performs AES-CBC decryption of the given ciphertext, splitting
    /// the operation into multiple rounds if the input exceeds `max_round_length`.
    /// This is useful for large ciphertexts where decrypting in one call would exceed
    /// the module's limits.
    ///
    /// For more details see [`Session::encrypt_aes_cbc_multi_round`].
    ///
    /// # Arguments
    /// * `key_handle` - The handle to the AES key object stored in the HSM.
    /// * `iv` - A 16-byte initialization vector.
    /// * `ciphertext` - The data to decrypt (must be a multiple of the AES block size, 16 bytes).
    /// * `max_round_length` - The maximum number of bytes to process per round (must be a multiple of 16).
    ///
    /// # Returns
    /// * `HResult<Zeroizing<Vec<u8>>>` - A result containing the decrypted plaintext.
    ///
    /// # Errors
    /// * Returns an error if `max_round_length` is less than 16 or not a multiple of 16.
    /// * Returns an error if the ciphertext length is not a multiple of 16.
    /// * Returns an error if the IV length is not exactly 16 bytes.
    /// * Returns an error if PKCS#7 unpadding fails.
    /// * Returns an error if the HSM decryption operation fails during any round.
    ///
    /// # Safety
    /// This function calls unsafe FFI functions to perform decryption via the HSM library.
    pub fn decrypt_aes_cbc_multi_round(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        iv: &[u8],
        ciphertext: &[u8],
        max_round_length: usize,
    ) -> HResult<Zeroizing<Vec<u8>>> {
        if max_round_length < AES_BLOCK_SIZE {
            return Err(HError::Default("Too small maximum round length".to_owned()));
        }
        if !max_round_length.is_multiple_of(AES_BLOCK_SIZE) {
            return Err(HError::Default(format!(
                "Round length must be multiple of block size ({AES_BLOCK_SIZE}))"
            )));
        }
        if !ciphertext.len().is_multiple_of(AES_BLOCK_SIZE) {
            return Err(HError::Default(format!(
                "AES CBC ciphertext must be multiple of block size ({AES_BLOCK_SIZE})"
            )));
        }
        if iv.len() != AES_CBC_IV_LENGTH {
            return Err(HError::Default(format!(
                "Wrong IV length. Must be {AES_CBC_IV_LENGTH} bytes long"
            )));
        }

        let mut round_iv: [u8; AES_CBC_IV_LENGTH] = iv
            .get(..AES_CBC_IV_LENGTH)
            .ok_or_else(|| HError::Default("Failed to get iv".to_owned()))?
            .try_into()
            .map_err(|e| HError::Default(format!("Invalid IV: {e}")))?;
        let total_length = ciphertext.len();
        let mut processed_length = 0;
        let mut plaintext: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(total_length));

        loop {
            let round_length = min(total_length - processed_length, max_round_length);
            if round_length == 0 {
                break;
            }
            trace!(
                "Doing round with {round_length} bytes. {processed_length} of {total_length} done"
            );
            let mut mechanism = CK_MECHANISM {
                mechanism: CKM_AES_CBC,
                pParameter: round_iv.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulParameterLen: CK_ULONG::try_from(iv.len())?,
            };
            let round_plaintext = self.decrypt_with_mechanism(
                key_handle,
                &mut mechanism,
                ciphertext
                    .get(processed_length..processed_length + round_length)
                    .ok_or_else(|| {
                        HError::Default("Failed to extract round ciphertext".to_owned())
                    })?,
            )?;

            plaintext.extend_from_slice(&round_plaintext);
            processed_length += round_length;
            for (i, iv_byte) in round_iv.iter_mut().enumerate().take(iv.len()) {
                *iv_byte = *ciphertext
                    .get(processed_length - iv.len() + i)
                    .ok_or_else(|| HError::Default("Failed to get iv byte".to_owned()))?;
            }
        }
        Self::pkcs7_unpad(plaintext, AES_BLOCK_SIZE)
    }

    /// Encrypt data with AES-CBC using a single PKCS#11 multi-part operation:
    /// one `C_EncryptInit`, one `C_EncryptUpdate` per part of at most `max_part_length`
    /// bytes, then `C_EncryptFinal`.
    ///
    /// Unlike [`Session::encrypt_aes_cbc_multi_round`], which re-initializes the
    /// operation for every round and chains the IV by hand, the HSM keeps the CBC
    /// chaining state across the parts. This avoids one `C_EncryptInit` per round on
    /// very large inputs, and yields exactly the ciphertext of a single-shot
    /// [`Session::encrypt`] using the same IV (PKCS#7 padding is applied here).
    ///
    /// # Errors
    /// * Returns an error if `max_part_length` is zero.
    /// * Returns an error if any of the HSM calls fails; the operation is then
    ///   terminated so that the session can be reused.
    pub fn encrypt_aes_cbc_multi_part(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        iv: [u8; AES_CBC_IV_LENGTH],
        plaintext: &[u8],
        max_part_length: usize,
    ) -> HResult<EncryptedContent> {
        if max_part_length == 0 {
            return Err(HError::Default(
                "Maximum part length must be greater than zero".to_owned(),
            ));
        }
        let mut padded_plaintext: Zeroizing<Vec<u8>> = Zeroizing::new(plaintext.to_vec());
        Self::pkcs7_pad(&mut padded_plaintext, AES_BLOCK_SIZE)?;

        let mut iv_param = iv;
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_AES_CBC,
            pParameter: iv_param.as_mut_ptr().cast::<std::ffi::c_void>(),
            ulParameterLen: CK_ULONG::try_from(iv.len())?,
        };
        hsm_call!(
            self.hsm,
            "Failed to initialize encryption",
            C_EncryptInit,
            self.handle,
            &raw mut mechanism,
            key_handle
        );

        let mut ciphertext: Vec<u8> = Vec::with_capacity(padded_plaintext.len());
        for part in padded_plaintext.chunks(max_part_length) {
            if let Err(e) = self.encrypt_update(part, &mut ciphertext) {
                self.abort_encrypt();
                return Err(e);
            }
        }
        self.encrypt_final(&mut ciphertext)?;
        Ok(EncryptedContent {
            iv: Some(iv.to_vec()),
            ciphertext, // no separate tag for CBC
            tag: None,
            cryptographic_algorithm: None,
        })
    }

    /// Decrypt data with AES-CBC using a single PKCS#11 multi-part operation
    /// (`C_DecryptInit`, one `C_DecryptUpdate` per part of at most `max_part_length`
    /// bytes, `C_DecryptFinal`), then remove the PKCS#7 padding.
    ///
    /// See [`Session::encrypt_aes_cbc_multi_part`].
    ///
    /// # Errors
    /// * Returns an error if `max_part_length` is zero.
    /// * Returns an error if the ciphertext length is not a multiple of 16.
    /// * Returns an error if the IV length is not exactly 16 bytes.
    /// * Returns an error if PKCS#7 unpadding fails.
    /// * Returns an error if any of the HSM calls fails; the operation is then
    ///   terminated so that the session can be reused.
    pub fn decrypt_aes_cbc_multi_part(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        iv: &[u8],
        ciphertext: &[u8],
        max_part_length: usize,
    ) -> HResult<Zeroizing<Vec<u8>>> {
        if max_part_length == 0 {
            return Err(HError::Default(
                "Maximum part length must be greater than zero".to_owned(),
            ));
        }
        if !ciphertext.len().is_multiple_of(AES_BLOCK_SIZE) {
            return Err(HError::Default(format!(
                "AES CBC ciphertext must be multiple of block size ({AES_BLOCK_SIZE})"
            )));
        }
        let mut iv_param: [u8; AES_CBC_IV_LENGTH] = iv.try_into().map_err(|_e| {
            HError::Default(format!(
                "Wrong IV length. Must be {AES_CBC_IV_LENGTH} bytes long"
            ))
        })?;
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_AES_CBC,
            pParameter: iv_param.as_mut_ptr().cast::<std::ffi::c_void>(),
            ulParameterLen: CK_ULONG::try_from(iv_param.len())?,
        };
        hsm_call!(
            self.hsm,
            "Failed to initialize decryption",
            C_DecryptInit,
            self.handle,
            &raw mut mechanism,
            key_handle
        );

        let mut plaintext: Zeroizing<Vec<u8>> =
            Zeroizing::new(Vec::with_capacity(ciphertext.len()));
        for part in ciphertext.chunks(max_part_length) {
            if let Err(e) = self.decrypt_update(part, &mut plaintext) {
                self.abort_decrypt();
                return Err(e);
            }
        }
        self.decrypt_final(&mut plaintext)?;
        Self::pkcs7_unpad(plaintext, AES_BLOCK_SIZE)
    }

    /// Feed one part to the active encryption operation and append the produced bytes.
    fn encrypt_update(&self, part: &[u8], ciphertext: &mut Vec<u8>) -> HResult<()> {
        let mut out = vec![0_u8; part.len() + AES_BLOCK_SIZE];
        let mut out_len = CK_ULONG::try_from(out.len())?;
        hsm_call!(
            self.hsm,
            "Failed to encrypt data part",
            C_EncryptUpdate,
            self.handle,
            part.as_ptr().cast_mut(),
            CK_ULONG::try_from(part.len())?,
            out.as_mut_ptr(),
            &raw mut out_len
        );
        out.truncate(checked_output_length(out_len, out.len())?);
        ciphertext.extend_from_slice(&out);
        Ok(())
    }

    /// Finish the active encryption operation and append any remaining bytes.
    fn encrypt_final(&self, ciphertext: &mut Vec<u8>) -> HResult<()> {
        let mut out = vec![0_u8; AES_BLOCK_SIZE];
        let mut out_len = CK_ULONG::try_from(out.len())?;
        hsm_call!(
            self.hsm,
            "Failed to finalize encryption",
            C_EncryptFinal,
            self.handle,
            out.as_mut_ptr(),
            &raw mut out_len
        );
        out.truncate(checked_output_length(out_len, out.len())?);
        ciphertext.extend_from_slice(&out);
        Ok(())
    }

    /// Terminate the active encryption operation after a failed update, so the
    /// session does not stay in the "operation active" state.
    fn abort_encrypt(&self) {
        let mut discarded = Vec::new();
        if let Err(e) = self.encrypt_final(&mut discarded) {
            debug!("Could not terminate the encryption operation after an error: {e}");
        }
    }

    /// Feed one part to the active decryption operation and append the produced bytes.
    fn decrypt_update(&self, part: &[u8], plaintext: &mut Zeroizing<Vec<u8>>) -> HResult<()> {
        let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(vec![0_u8; part.len() + AES_BLOCK_SIZE]);
        let mut out_len = CK_ULONG::try_from(out.len())?;
        hsm_call!(
            self.hsm,
            "Failed to decrypt data part",
            C_DecryptUpdate,
            self.handle,
            part.as_ptr().cast_mut(),
            CK_ULONG::try_from(part.len())?,
            out.as_mut_ptr(),
            &raw mut out_len
        );
        let length = checked_output_length(out_len, out.len())?;
        out.truncate(length);
        plaintext.extend_from_slice(&out);
        Ok(())
    }

    /// Finish the active decryption operation and append any remaining bytes.
    fn decrypt_final(&self, plaintext: &mut Zeroizing<Vec<u8>>) -> HResult<()> {
        let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(vec![0_u8; AES_BLOCK_SIZE]);
        let mut out_len = CK_ULONG::try_from(out.len())?;
        hsm_call!(
            self.hsm,
            "Failed to finalize decryption",
            C_DecryptFinal,
            self.handle,
            out.as_mut_ptr(),
            &raw mut out_len
        );
        let length = checked_output_length(out_len, out.len())?;
        out.truncate(length);
        plaintext.extend_from_slice(&out);
        Ok(())
    }

    /// Terminate the active decryption operation after a failed update.
    fn abort_decrypt(&self) {
        let mut discarded: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        if let Err(e) = self.decrypt_final(&mut discarded) {
            debug!("Could not terminate the decryption operation after an error: {e}");
        }
    }

    pub(super) fn encrypt_with_mechanism(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        mechanism: &mut CK_MECHANISM,
        data: &[u8],
    ) -> HResult<Vec<u8>> {
        let mut data = Zeroizing::new(data.to_vec());
        hsm_call!(
            self.hsm,
            "Failed to initialize encryption",
            C_EncryptInit,
            self.handle,
            mechanism,
            key_handle
        );

        let mut encrypted_data_len: CK_ULONG = 0;
        hsm_call!(
            self.hsm,
            format!(
                "C_Encrypt failed while querying the encrypted data length for {} input bytes",
                data.len()
            ),
            C_Encrypt,
            self.handle,
            data.as_mut_ptr(),
            CK_ULONG::try_from(data.len())?,
            ptr::null_mut(),
            &raw mut encrypted_data_len
        );

        let mut encrypted_data = vec![0_u8; usize::try_from(encrypted_data_len)?];
        hsm_call!(
            self.hsm,
            "Failed to encrypt data",
            C_Encrypt,
            self.handle,
            data.as_mut_ptr(),
            CK_ULONG::try_from(data.len())?,
            encrypted_data.as_mut_ptr(),
            &raw mut encrypted_data_len
        );

        encrypted_data.truncate(checked_output_length(
            encrypted_data_len,
            encrypted_data.len(),
        )?);
        Ok(encrypted_data)
    }

    pub(super) fn decrypt_with_mechanism(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        mechanism: &mut CK_MECHANISM,
        encrypted_data: &[u8],
    ) -> HResult<Zeroizing<Vec<u8>>> {
        let mut encrypted_data = encrypted_data.to_vec();
        hsm_call!(
            self.hsm,
            "Failed to initialize decryption",
            C_DecryptInit,
            self.handle,
            mechanism,
            key_handle
        );

        // Allocate the maximum plaintext size for the supported mechanisms instead of
        // issuing a second, null-output query. Some PKCS#11 providers treat that query
        // as an operation and return provider-specific errors; the real operation still
        // performs the mechanism's authentication or padding validation.
        let mut decrypted_data = Zeroizing::new(vec![0_u8; encrypted_data.len()]);
        let mut decrypted_data_len = CK_ULONG::try_from(decrypted_data.len())?;
        hsm_call!(
            self.hsm,
            "Failed to decrypt data",
            C_Decrypt,
            self.handle,
            encrypted_data.as_mut_ptr(),
            CK_ULONG::try_from(encrypted_data.len())?,
            decrypted_data.as_mut_ptr(),
            &raw mut decrypted_data_len
        );

        let length = checked_output_length(decrypted_data_len, decrypted_data.len())?;
        decrypted_data.truncate(length);
        Ok(decrypted_data)
    }

    /// Sign data using the specified key and algorithm
    pub fn sign(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        algorithm: HsmSigningAlgorithm,
        data: &[u8],
    ) -> HResult<Vec<u8>> {
        if !is_signing_algorithm_supported(algorithm) {
            return Err(HError::Default(format!(
                "Signing algorithm {algorithm:?} is unavailable in FIPS mode"
            )));
        }
        match algorithm {
            HsmSigningAlgorithm::RsaPkcsV15 => {
                self.sign_with_simple_mechanism(key_handle, CKM_RSA_PKCS, data)
            }
            HsmSigningAlgorithm::RsaPkcsV15Digest { hashing_algorithm } => {
                let digest_info = Self::rsa_pkcs1_digest_info(hashing_algorithm, data)?;
                self.sign_with_simple_mechanism(key_handle, CKM_RSA_PKCS, &digest_info)
            }
            HsmSigningAlgorithm::Sha1WithRsa => {
                self.sign_with_simple_mechanism(key_handle, CKM_SHA1_RSA_PKCS, data)
            }
            HsmSigningAlgorithm::Sha256WithRsa => {
                self.sign_with_simple_mechanism(key_handle, CKM_SHA256_RSA_PKCS, data)
            }
            HsmSigningAlgorithm::Sha384WithRsa => {
                self.sign_with_simple_mechanism(key_handle, CKM_SHA384_RSA_PKCS, data)
            }
            HsmSigningAlgorithm::Sha512WithRsa => {
                self.sign_with_simple_mechanism(key_handle, CKM_SHA512_RSA_PKCS, data)
            }
            HsmSigningAlgorithm::RsaPss {
                hashing_algorithm,
                mask_generator_hashing_algorithm,
                salt_length,
                prehashed,
            } => {
                let (hash_alg, digest_len_bytes, mechanism_type) =
                    Self::pkcs11_pss_hash_params(hashing_algorithm)?;
                let mgf = Self::pkcs11_pss_mgf(mask_generator_hashing_algorithm)?;
                let mut params =
                    Self::rsa_pkcs_pss_params(hash_alg, mgf, digest_len_bytes, salt_length);
                let mechanism_type = if prehashed {
                    CKM_RSA_PKCS_PSS
                } else {
                    mechanism_type
                };
                self.sign_with_pss_mechanism(key_handle, mechanism_type, &mut params, data)
            }
            HsmSigningAlgorithm::Ecdsa {
                hashing_algorithm,
                prehashed,
            } => {
                let mechanism = if prehashed {
                    CKM_ECDSA
                } else {
                    Self::pkcs11_ecdsa_mechanism(hashing_algorithm)?
                };
                let raw = self.sign_with_simple_mechanism(key_handle, mechanism, data)?;
                Self::ecdsa_raw_to_der(&raw)
            }
            // EdDSA (Ed25519/Ed448) is a pure, un-hashed signature scheme (RFC 8032): the raw
            // message is passed directly to CKM_EDDSA, with no digest and no DER re-encoding
            // (unlike ECDSA above), matching the software `eddsa_sign` convention.
            HsmSigningAlgorithm::Ed25519 | HsmSigningAlgorithm::Ed448 => {
                self.sign_with_simple_mechanism(key_handle, CKM_EDDSA, data)
            }
            HsmSigningAlgorithm::Eddsa => {
                // `CKM_EDDSA` (OASIS Cryptoki v3.0 §2.3.9): per the spec, `pParameter`
                // is OPTIONAL — omitting it (`pParameter = NULL`, `ulParameterLen = 0`)
                // requests the pure, non-prehashed, no-context-string Ed25519 variant
                // (RFC 8032 `Ed25519`). Explicitly sending a `CK_EDDSA_PARAMS` with
                // `phFlag = CK_FALSE` and an empty context is *not* equivalent: per
                // RFC 8032 that selects the distinct `Ed25519ctx` variant (a different
                // domain separator, even with a zero-length context), which not every
                // conformant library implements — do not pass params unless a context
                // string or the prehash flag is actually required.
                self.sign_with_simple_mechanism(key_handle, CKM_EDDSA, data)
            }
            #[cfg(feature = "non-fips")]
            HsmSigningAlgorithm::Hss => self.sign_hss(key_handle, data),
        }
    }

    /// Convert a PKCS#11 raw `r || s` ECDSA signature (each half zero-padded to the curve's
    /// field size) into a DER-encoded `ECDSA-Sig-Value` (`SEQUENCE { r INTEGER, s INTEGER }`),
    /// matching the signature encoding produced by the software ECDSA path
    /// (`crate::crypto::elliptic_curves::sign::ecdsa_sign`, which returns `EcdsaSig::to_der()`).
    fn ecdsa_raw_to_der(raw: &[u8]) -> HResult<Vec<u8>> {
        if raw.is_empty() || !raw.len().is_multiple_of(2) {
            return Err(HError::Default(format!(
                "ECDSA: unexpected raw signature length: {}",
                raw.len()
            )));
        }
        let (r, s) = raw.split_at(raw.len() / 2);
        EcdsaSig::from_private_components(
            BigNum::from_slice(r).map_err(|e| ecdsa_error(&e))?,
            BigNum::from_slice(s).map_err(|e| ecdsa_error(&e))?,
        )
        .and_then(|sig| sig.to_der())
        .map_err(|e| ecdsa_error(&e))
    }

    /// Sign using a parameter-less mechanism (raw PKCS#1 v1.5 or one of its hash-prefixed
    /// variants).
    fn sign_with_simple_mechanism(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        mechanism_type: CK_MECHANISM_TYPE,
        data: &[u8],
    ) -> HResult<Vec<u8>> {
        let mut mechanism = CK_MECHANISM {
            mechanism: mechanism_type,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        self.sign_with_mechanism(key_handle, &mut mechanism, data)
    }

    /// Sign using an RSASSA-PSS mechanism, passing the pre-built `CK_RSA_PKCS_PSS_PARAMS` as the
    /// mechanism parameter.
    fn sign_with_pss_mechanism(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        mechanism_type: CK_MECHANISM_TYPE,
        params: &mut CK_RSA_PKCS_PSS_PARAMS,
        data: &[u8],
    ) -> HResult<Vec<u8>> {
        let mut mechanism = CK_MECHANISM {
            mechanism: mechanism_type,
            pParameter: (&raw mut *params).cast::<std::ffi::c_void>(),
            ulParameterLen: CK_ULONG::try_from(size_of::<CK_RSA_PKCS_PSS_PARAMS>())?,
        };
        self.sign_with_mechanism(key_handle, &mut mechanism, data)
    }

    /// Build a `CK_RSA_PKCS_PSS_PARAMS` value for RSASSA-PSS signing.
    ///
    /// `salt_length` defaults to `digest_len_bytes` (the widely-used "salt length = digest
    /// length" convention, matching the software RSASSA-PSS default in
    /// `crate::crypto::rsa::sign`) when not explicitly provided by the caller.
    fn rsa_pkcs_pss_params(
        hash_alg: CK_MECHANISM_TYPE,
        mgf: CK_RSA_PKCS_MGF_TYPE,
        digest_len_bytes: u32,
        salt_length: Option<u32>,
    ) -> CK_RSA_PKCS_PSS_PARAMS {
        let salt_len = salt_length.unwrap_or(digest_len_bytes);
        CK_RSA_PKCS_PSS_PARAMS {
            hashAlg: hash_alg,
            mgf,
            sLen: CK_ULONG::from(salt_len),
        }
    }

    fn rsa_pkcs1_digest_info(
        hashing_algorithm: HashingAlgorithm,
        digest: &[u8],
    ) -> HResult<Vec<u8>> {
        let prefix: &[u8] = match hashing_algorithm {
            HashingAlgorithm::SHA1 => &[
                0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
                0x14,
            ],
            HashingAlgorithm::SHA256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            HashingAlgorithm::SHA384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            HashingAlgorithm::SHA512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
            other => {
                return Err(HError::Default(format!(
                    "Unsupported RSA PKCS#1 v1.5 hashing algorithm: {other:?}"
                )));
            }
        };
        let expected_len = match hashing_algorithm {
            HashingAlgorithm::SHA1 => 20,
            HashingAlgorithm::SHA256 => 32,
            HashingAlgorithm::SHA384 => 48,
            HashingAlgorithm::SHA512 => 64,
            _ => 0,
        };
        if digest.len() != expected_len {
            return Err(HError::Default(format!(
                "RSA PKCS#1 v1.5 digest length mismatch for {hashing_algorithm:?}: expected \
                 {expected_len}, got {}",
                digest.len()
            )));
        }
        let mut digest_info = Vec::with_capacity(prefix.len() + digest.len());
        digest_info.extend_from_slice(prefix);
        digest_info.extend_from_slice(digest);
        Ok(digest_info)
    }

    fn pkcs11_pss_hash_params(
        hashing_algorithm: HashingAlgorithm,
    ) -> HResult<(CK_MECHANISM_TYPE, u32, CK_MECHANISM_TYPE)> {
        match hashing_algorithm {
            HashingAlgorithm::SHA256 => Ok((CKM_SHA256, 32, CKM_SHA256_RSA_PKCS_PSS)),
            HashingAlgorithm::SHA384 => Ok((CKM_SHA384, 48, CKM_SHA384_RSA_PKCS_PSS)),
            HashingAlgorithm::SHA512 => Ok((CKM_SHA512, 64, CKM_SHA512_RSA_PKCS_PSS)),
            other => Err(HError::Default(format!(
                "Unsupported RSASSA-PSS hashing algorithm: {other:?}"
            ))),
        }
    }

    fn pkcs11_pss_mgf(
        mask_generator_hashing_algorithm: HashingAlgorithm,
    ) -> HResult<CK_RSA_PKCS_MGF_TYPE> {
        match mask_generator_hashing_algorithm {
            HashingAlgorithm::SHA1 => Ok(CKG_MGF1_SHA1),
            HashingAlgorithm::SHA256 => Ok(CKG_MGF1_SHA256),
            HashingAlgorithm::SHA384 => Ok(CKG_MGF1_SHA384),
            HashingAlgorithm::SHA512 => Ok(CKG_MGF1_SHA512),
            other => Err(HError::Default(format!(
                "Unsupported RSASSA-PSS MGF1 hashing algorithm: {other:?}"
            ))),
        }
    }

    fn pkcs11_ecdsa_mechanism(hashing_algorithm: HashingAlgorithm) -> HResult<CK_MECHANISM_TYPE> {
        match hashing_algorithm {
            HashingAlgorithm::SHA256 => Ok(CKM_ECDSA_SHA256),
            HashingAlgorithm::SHA384 => Ok(CKM_ECDSA_SHA384),
            HashingAlgorithm::SHA512 => Ok(CKM_ECDSA_SHA512),
            other => Err(HError::Default(format!(
                "Unsupported ECDSA hashing algorithm: {other:?}"
            ))),
        }
    }

    /// Calls a single-part PKCS#11 signature function into a `MAX_SIGNATURE_BUFFER_LEN`
    /// buffer; on `CKR_BUFFER_TOO_SMALL` grows the buffer to the reported length and calls
    /// once more. Returns the final return code and the signature truncated to the length
    /// written. The caller maps non-`CKR_OK` codes to errors.
    pub(super) fn call_into_signature_buffer(
        fn_name: &str,
        mut call: impl FnMut(*mut u8, &mut CK_ULONG) -> HResult<CK_RV>,
    ) -> HResult<(CK_RV, Vec<u8>)> {
        let mut signature = vec![0_u8; MAX_SIGNATURE_BUFFER_LEN];
        let mut signature_len = CK_ULONG::try_from(signature.len())?;
        let mut rv = call(signature.as_mut_ptr(), &mut signature_len)?;

        if rv == CKR_BUFFER_TOO_SMALL {
            let required_len = usize::try_from(signature_len)?;
            if required_len <= signature.len() {
                return Err(HError::Default(format!(
                    "{fn_name} reported an invalid required signature length: {required_len}"
                )));
            }
            signature.resize(required_len, 0);
            signature_len = CK_ULONG::try_from(signature.len())?;
            rv = call(signature.as_mut_ptr(), &mut signature_len)?;
        }

        if rv == CKR_OK {
            let signature_len = usize::try_from(signature_len)?;
            if signature_len > signature.len() {
                return Err(HError::Default(format!(
                    "{fn_name} returned signature length {signature_len} beyond buffer \
                     capacity {}",
                    signature.len()
                )));
            }
            signature.truncate(signature_len);
        }
        Ok((rv, signature))
    }

    fn sign_with_buffer(&self, data: &mut [u8]) -> HResult<Vec<u8>> {
        let data_len = CK_ULONG::try_from(data.len())?;
        let data_ptr = data.as_mut_ptr();
        let (rv, signature) = Self::call_into_signature_buffer("C_Sign", |sig_ptr, sig_len| {
            #[expect(unsafe_code, reason = "PKCS#11 session C calls")]
            // SAFETY: `data_ptr`/`data_len` describe the live `data` slice; `sig_ptr` points to
            // a buffer of `*sig_len` bytes owned by `call_into_signature_buffer`.
            let rv = match self.hsm.C_Sign {
                Some(func) => unsafe { func(self.handle, data_ptr, data_len, sig_ptr, sig_len) },
                None => {
                    return Err(HError::Default(
                        "C_Sign not available on library".to_owned(),
                    ));
                }
            };
            Ok(rv)
        })?;
        if rv == CKR_KEY_EXHAUSTED {
            return Err(HError::KeyExhausted(
                "the HSM key has no signature left (CKR_KEY_EXHAUSTED)".to_owned(),
            ));
        }
        if rv != CKR_OK {
            return Err(HError::Default(format!(
                "Failed to sign data. Return code: {rv}"
            )));
        }
        Ok(signature)
    }

    fn sign_with_mechanism(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        mechanism: &mut CK_MECHANISM,
        data: &[u8],
    ) -> HResult<Vec<u8>> {
        if let Some(signature) = self.try_sign_message(key_handle, mechanism, data)? {
            return Ok(signature);
        }
        self.sign_with_classic_mechanism(key_handle, mechanism, data)
    }

    /// Signs with `C_SignInit`/`C_Sign` only, never through a persistent message context.
    ///
    /// Required for mechanisms whose parameter must change per operation (AES-GMAC's IV): a
    /// message context binds its mechanism parameter at init and would replay it.
    pub(super) fn sign_with_classic_mechanism(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        mechanism: &mut CK_MECHANISM,
        data: &[u8],
    ) -> HResult<Vec<u8>> {
        self.end_message_operations();
        let mut data = data.to_vec();
        #[expect(
            unsafe_code,
            reason = "PKCS#11 C function-pointer call through the loaded HSM library"
        )]
        // SAFETY: `mechanism` is a valid, live `&mut CK_MECHANISM` for the duration
        // of this call; `self.handle` and `key_handle` are opaque PKCS#11 handles
        // passed through unchanged.
        let init_rv = match self.hsm.C_SignInit {
            Some(func) => unsafe { func(self.handle, mechanism, key_handle) },
            None => {
                return Err(HError::Default(
                    "C_SignInit not available on library".to_owned(),
                ));
            }
        };
        if init_rv != CKR_OK {
            // Copy the field out of the (possibly unaligned, `#[repr(packed)]`)
            // `CK_MECHANISM` before formatting it: `format!` captures its arguments
            // by reference, and a reference directly into a packed struct field is
            // undefined behavior (rejected by rustc as `E0793` on targets where the
            // field's natural alignment exceeds the struct's 1-byte packing).
            let mechanism_type = mechanism.mechanism;
            return if init_rv == CKR_KEY_EXHAUSTED {
                Err(HError::KeyExhausted(
                    "the HSM key has no signature left (CKR_KEY_EXHAUSTED)".to_owned(),
                ))
            } else if is_mechanism_unsupported_rv(init_rv) {
                Err(HError::Default(format!(
                    "The loaded PKCS#11 library does not support mechanism {mechanism_type}. \
                     Return code: {init_rv}"
                )))
            } else {
                Err(HError::Default(format!(
                    "Failed to initialize signing. Return code: {init_rv}"
                )))
            };
        }

        self.sign_with_buffer(&mut data)
    }

    /// Verify a signature using the specified key and algorithm.
    ///
    /// Returns `Ok(false)` for a cryptographically invalid signature (`CKR_SIGNATURE_INVALID`
    /// / `CKR_SIGNATURE_LEN_RANGE`), and `Err` for any other failure — including
    /// `CKR_MECHANISM_INVALID`/`CKR_MECHANISM_PARAM_INVALID` when the loaded library does
    /// not support the requested mechanism (e.g. `CKM_EDDSA` on a v2.40-only library),
    /// so callers can distinguish "signature is wrong" from "mechanism unsupported".
    ///
    /// Uses the PKCS#11 v3.0 message-based `C_VerifyMessage` (persistent context) when the
    /// provider sets `supports_message_sign_verify` and the token accepts the mechanism;
    /// otherwise the classic `C_VerifyInit`/`C_Verify` functions, which virtually every
    /// conformant PKCS#11 library (v2.01+) exposes.
    pub fn verify(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        algorithm: HsmSigningAlgorithm,
        data: &[u8],
        signature: &[u8],
    ) -> HResult<bool> {
        if !is_signing_algorithm_supported(algorithm) {
            return Err(HError::Default(format!(
                "Signing algorithm {algorithm:?} is unavailable in FIPS mode"
            )));
        }
        match algorithm {
            HsmSigningAlgorithm::RsaPkcsV15 => {
                self.verify_with_simple_mechanism(key_handle, CKM_RSA_PKCS, data, signature)
            }
            HsmSigningAlgorithm::RsaPkcsV15Digest { hashing_algorithm } => {
                let digest_info = Self::rsa_pkcs1_digest_info(hashing_algorithm, data)?;
                self.verify_with_simple_mechanism(key_handle, CKM_RSA_PKCS, &digest_info, signature)
            }
            HsmSigningAlgorithm::Sha1WithRsa => {
                self.verify_with_simple_mechanism(key_handle, CKM_SHA1_RSA_PKCS, data, signature)
            }
            HsmSigningAlgorithm::Sha256WithRsa => {
                self.verify_with_simple_mechanism(key_handle, CKM_SHA256_RSA_PKCS, data, signature)
            }
            HsmSigningAlgorithm::Sha384WithRsa => {
                self.verify_with_simple_mechanism(key_handle, CKM_SHA384_RSA_PKCS, data, signature)
            }
            HsmSigningAlgorithm::Sha512WithRsa => {
                self.verify_with_simple_mechanism(key_handle, CKM_SHA512_RSA_PKCS, data, signature)
            }
            HsmSigningAlgorithm::RsaPss {
                hashing_algorithm,
                mask_generator_hashing_algorithm,
                salt_length,
                prehashed,
            } => {
                let (hash_alg, digest_len_bytes, mechanism_type) =
                    Self::pkcs11_pss_hash_params(hashing_algorithm)?;
                let mgf = Self::pkcs11_pss_mgf(mask_generator_hashing_algorithm)?;
                let mut params =
                    Self::rsa_pkcs_pss_params(hash_alg, mgf, digest_len_bytes, salt_length);
                let mechanism_type = if prehashed {
                    CKM_RSA_PKCS_PSS
                } else {
                    mechanism_type
                };
                self.verify_with_pss_mechanism(
                    key_handle,
                    mechanism_type,
                    &mut params,
                    data,
                    signature,
                )
            }
            HsmSigningAlgorithm::Ecdsa {
                hashing_algorithm,
                prehashed,
            } => {
                let mechanism = if prehashed {
                    CKM_ECDSA
                } else {
                    Self::pkcs11_ecdsa_mechanism(hashing_algorithm)?
                };
                // `C_Verify` for `CKM_ECDSA`/`CKM_ECDSA_SHA*` expects the raw `r || s`
                // signature format (OASIS Cryptoki v3.0 §2.3.1), each half zero-padded
                // to the curve's field size — but `signature` here is DER-encoded
                // (matching the software ECDSA verify convention). Convert it back,
                // using the key's own `CKA_EC_PARAMS` to determine the field size.
                let curve = self.ec_curve_for_key(key_handle)?;
                // A signature that is not a well-formed `ECDSA-Sig-Value` for this curve is
                // simply invalid (as in the software verify path), not an operation error.
                let Ok(raw_signature) = Self::ecdsa_der_to_raw(signature, curve_byte_size(curve))
                else {
                    return Ok(false);
                };
                self.verify_with_simple_mechanism(key_handle, mechanism, data, &raw_signature)
            }
            // EdDSA (Ed25519/Ed448) is a pure, un-hashed signature scheme (RFC 8032): the raw
            // message and signature are passed directly to CKM_EDDSA, matching `sign()` above.
            HsmSigningAlgorithm::Ed25519 | HsmSigningAlgorithm::Ed448 => {
                self.verify_with_simple_mechanism(key_handle, CKM_EDDSA, data, signature)
            }
            HsmSigningAlgorithm::Eddsa => {
                // See the matching comment in `sign()`: omit `CK_EDDSA_PARAMS` to
                // request the pure Ed25519 variant (RFC 8032), not `Ed25519ctx`.
                self.verify_with_simple_mechanism(key_handle, CKM_EDDSA, data, signature)
            }
            #[cfg(feature = "non-fips")]
            HsmSigningAlgorithm::Hss => self.verify_hss(key_handle, data, signature),
        }
    }

    /// Compute a MAC over `data` with the symmetric key `key_handle` (`C_SignInit`/`C_Sign`).
    ///
    /// HMAC and AES-CMAC return the raw MAC. AES-GMAC returns `IV (12 bytes) || tag (16 bytes)`:
    /// the IV is drawn from the KMS random source for every call, because the MAC request
    /// carries no IV and a GMAC nonce must never repeat under one key.
    ///
    /// # Errors
    /// Returns an error if the IV cannot be generated, the mechanism is not supported by the
    /// token, or the HSM operation fails.
    pub fn mac(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        algorithm: MacAlgorithm,
        data: &[u8],
    ) -> HResult<Vec<u8>> {
        if algorithm != MacAlgorithm::AesGmac {
            return self.sign_with_simple_mechanism(key_handle, mac_mechanism(algorithm), data);
        }
        let mut iv = generate_random_nonce::<AES_GMAC_IV_LENGTH>()?;
        let mut params = gmac_params(&mut iv)?;
        let mut mechanism = gmac_mechanism(&mut params)?;
        let tag = self.sign_with_classic_mechanism(key_handle, &mut mechanism, data)?;
        if tag.len() != AES_GCM_AUTH_TAG_LENGTH {
            return Err(HError::Default(format!(
                "AES-GMAC: unexpected tag length: {}",
                tag.len()
            )));
        }
        let mut mac = Vec::with_capacity(iv.len() + tag.len());
        mac.extend_from_slice(&iv);
        mac.extend_from_slice(&tag);
        Ok(mac)
    }

    /// Verify a MAC produced by [`Self::mac`] (`C_VerifyInit`/`C_Verify`); the comparison is
    /// done by the HSM, not in software.
    ///
    /// For AES-GMAC `mac` is `IV (12 bytes) || tag (16 bytes)`. Returns `Ok(false)` for a MAC
    /// that does not match (`CKR_SIGNATURE_INVALID` / `CKR_SIGNATURE_LEN_RANGE`).
    ///
    /// # Errors
    /// Returns an error if an AES-GMAC `mac` is shorter than the IV, the mechanism is not
    /// supported by the token, or the HSM operation fails.
    pub fn verify_mac(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        algorithm: MacAlgorithm,
        data: &[u8],
        mac: &[u8],
    ) -> HResult<bool> {
        if algorithm != MacAlgorithm::AesGmac {
            return self.verify_with_simple_mechanism(
                key_handle,
                mac_mechanism(algorithm),
                data,
                mac,
            );
        }
        let (iv, tag) = mac.split_at_checked(AES_GMAC_IV_LENGTH).ok_or_else(|| {
            HError::Default(format!(
                "AES-GMAC MAC data must start with a {AES_GMAC_IV_LENGTH}-byte IV, got {} bytes",
                mac.len()
            ))
        })?;
        let mut iv = <[u8; AES_GMAC_IV_LENGTH]>::try_from(iv)
            .map_err(|_invalid_length| HError::Default("Invalid AES-GMAC IV".to_owned()))?;
        let mut params = gmac_params(&mut iv)?;
        let mut mechanism = gmac_mechanism(&mut params)?;
        self.verify_with_classic_mechanism(key_handle, &mut mechanism, data, tag)
    }

    /// Read `CKA_EC_PARAMS` for `key_handle` and decode it to the corresponding `EcCurve`
    /// (used to determine the field size for DER <-> raw ECDSA signature conversion).
    fn ec_curve_for_key(&self, key_handle: CK_OBJECT_HANDLE) -> HResult<EcCurve> {
        let mut len_template = [CK_ATTRIBUTE {
            type_: CKA_EC_PARAMS,
            pValue: ptr::null_mut(),
            ulValueLen: 0,
        }];
        if self
            .call_get_attributes(key_handle, &mut len_template)?
            .is_none()
        {
            return Err(HError::Default(
                "ECDSA verify: unable to read CKA_EC_PARAMS for EC key".to_owned(),
            ));
        }
        let ec_params_len = len_template[0].ulValueLen;
        let mut ec_params = vec![0_u8; usize::try_from(ec_params_len)?];
        let mut template = [CK_ATTRIBUTE {
            type_: CKA_EC_PARAMS,
            pValue: ec_params.as_mut_ptr().cast::<std::ffi::c_void>(),
            ulValueLen: ec_params_len,
        }];
        if self
            .call_get_attributes(key_handle, &mut template)?
            .is_none()
        {
            return Err(HError::Default(
                "ECDSA verify: unable to read CKA_EC_PARAMS for EC key".to_owned(),
            ));
        }
        curve_from_der_oid(&ec_params)
    }

    /// Convert a DER-encoded `ECDSA-Sig-Value` (`SEQUENCE { r INTEGER, s INTEGER }`, the format
    /// produced by `ecdsa_raw_to_der` and expected by the software ECDSA verify path) into the
    /// raw `r || s` format required by PKCS#11's `C_Verify` for `CKM_ECDSA`/`CKM_ECDSA_SHA*`
    /// (OASIS Cryptoki v3.0 §2.3.1): each half zero-padded to `byte_size` (the curve's field
    /// size in bytes).
    fn ecdsa_der_to_raw(der: &[u8], byte_size: usize) -> HResult<Vec<u8>> {
        let pad = i32::try_from(byte_size)
            .map_err(|e| HError::Default(format!("ECDSA: invalid field size {byte_size}: {e}")))?;
        let sig = EcdsaSig::from_der(der).map_err(|e| ecdsa_error(&e))?;
        Ok([
            sig.r().to_vec_padded(pad).map_err(|e| ecdsa_error(&e))?,
            sig.s().to_vec_padded(pad).map_err(|e| ecdsa_error(&e))?,
        ]
        .concat())
    }

    /// Verify using a mechanism with no parameters (`pParameter = NULL`).
    pub(super) fn verify_with_simple_mechanism(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        mechanism_type: CK_MECHANISM_TYPE,
        data: &[u8],
        signature: &[u8],
    ) -> HResult<bool> {
        let mut mechanism = CK_MECHANISM {
            mechanism: mechanism_type,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        self.verify_with_mechanism(key_handle, &mut mechanism, data, signature)
    }

    /// Verify using an RSASSA-PSS mechanism, passing the pre-built `CK_RSA_PKCS_PSS_PARAMS` as
    /// the mechanism parameter.
    fn verify_with_pss_mechanism(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        mechanism_type: CK_MECHANISM_TYPE,
        params: &mut CK_RSA_PKCS_PSS_PARAMS,
        data: &[u8],
        signature: &[u8],
    ) -> HResult<bool> {
        let mut mechanism = CK_MECHANISM {
            mechanism: mechanism_type,
            pParameter: (&raw mut *params).cast::<std::ffi::c_void>(),
            ulParameterLen: CK_ULONG::try_from(size_of::<CK_RSA_PKCS_PSS_PARAMS>())?,
        };
        self.verify_with_mechanism(key_handle, &mut mechanism, data, signature)
    }

    fn verify_with_mechanism(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        mechanism: &mut CK_MECHANISM,
        data: &[u8],
        signature: &[u8],
    ) -> HResult<bool> {
        if let Some(valid) = self.try_verify_message(key_handle, mechanism, data, signature)? {
            return Ok(valid);
        }
        self.verify_with_classic_mechanism(key_handle, mechanism, data, signature)
    }

    /// Verifies with `C_VerifyInit`/`C_Verify` only, never through a persistent message
    /// context (see [`Self::sign_with_classic_mechanism`]).
    fn verify_with_classic_mechanism(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        mechanism: &mut CK_MECHANISM,
        data: &[u8],
        signature: &[u8],
    ) -> HResult<bool> {
        self.end_message_operations();
        let mut data = data.to_vec();
        let mut signature = signature.to_vec();

        #[expect(
            unsafe_code,
            reason = "PKCS#11 C function-pointer call through the loaded HSM library"
        )]
        // SAFETY: `mechanism` is a valid, live `&mut CK_MECHANISM` for the duration
        // of this call; `self.handle` and `key_handle` are opaque PKCS#11 handles
        // passed through unchanged.
        let init_rv = match self.hsm.C_VerifyInit {
            Some(func) => unsafe { func(self.handle, mechanism, key_handle) },
            None => {
                return Err(HError::Default(
                    "C_VerifyInit not available on library".to_owned(),
                ));
            }
        };
        if init_rv != CKR_OK {
            // See the identical comment in `sign_with_mechanism` above: copy the
            // field out of the packed `CK_MECHANISM` before formatting it.
            let mechanism_type = mechanism.mechanism;
            return if is_mechanism_unsupported_rv(init_rv) {
                Err(HError::Default(format!(
                    "The loaded PKCS#11 library does not support mechanism {mechanism_type}. \
                     Return code: {init_rv}"
                )))
            } else {
                Err(HError::Default(format!(
                    "Failed to initialize verification. Return code: {init_rv}"
                )))
            };
        }

        #[expect(
            unsafe_code,
            reason = "PKCS#11 C function-pointer call through the loaded HSM library"
        )]
        // SAFETY: `data` and `signature` are live owned buffers whose lengths are passed
        // alongside their pointers; `self.handle` is an opaque PKCS#11 handle passed
        // through unchanged.
        let rv = match self.hsm.C_Verify {
            Some(func) => unsafe {
                func(
                    self.handle,
                    data.as_mut_ptr(),
                    CK_ULONG::try_from(data.len())?,
                    signature.as_mut_ptr(),
                    CK_ULONG::try_from(signature.len())?,
                )
            },
            None => {
                return Err(HError::Default(
                    "C_Verify not available on library".to_owned(),
                ));
            }
        };

        if rv == CKR_OK {
            Ok(true)
        } else if rv == CKR_SIGNATURE_INVALID || rv == CKR_SIGNATURE_LEN_RANGE {
            Ok(false)
        } else if is_mechanism_unsupported_rv(rv) {
            // See the identical comment in `sign_with_mechanism` above: copy the
            // field out of the packed `CK_MECHANISM` before formatting it.
            let mechanism_type = mechanism.mechanism;
            Err(HError::Default(format!(
                "The loaded PKCS#11 library does not support mechanism {mechanism_type}. Return \
                 code: {rv}"
            )))
        } else {
            Err(HError::Default(format!(
                "Failed to verify signature. Return code: {rv}"
            )))
        }
    }

    /// Derive a new AES key from a base secret key using HKDF (`CKM_HKDF_DERIVE`,
    /// OASIS Cryptoki v3.0 §2.3.11 / RFC 5869).
    ///
    /// Performs the standard HKDF Extract-then-Expand construction in a single
    /// `C_DeriveKey` call: `prf_hash` selects the underlying HMAC hash (e.g.
    /// `CKM_SHA256`), `salt` is the optional HKDF salt (`None` uses the all-zero
    /// salt per RFC 5869 §2.2, i.e. `CKF_HKDF_SALT_NULL`), and `info` is the HKDF
    /// context/application-specific info string.
    ///
    /// Returns `Err` — with a message identifying an unsupported-mechanism return
    /// code (`CKR_MECHANISM_INVALID`/`CKR_MECHANISM_PARAM_INVALID`) — when the
    /// loaded library does not implement `CKM_HKDF_DERIVE` (e.g. any v2.40-only
    /// library, or a v3.0 library that does not implement this optional mechanism).
    /// Callers wanting to proactively check support beforehand should query
    /// `SlotManager::get_supported_mechanisms`/`get_mechanism_info` for
    /// `CKM_HKDF_DERIVE`.
    ///
    /// # Arguments
    /// * `base_key_handle` - handle of the secret key to derive from (the HKDF "IKM").
    /// * `hkdf` - HKDF PRF hash, optional salt and info context.
    /// * `derived` - identifier, length and sensitivity of the derived key.
    pub fn derive_hkdf_key(
        &self,
        base_key_handle: CK_OBJECT_HANDLE,
        hkdf: HkdfParams<'_>,
        derived: DerivedKeySpec<'_>,
    ) -> HResult<CK_OBJECT_HANDLE> {
        let HkdfParams {
            prf_hash,
            salt,
            info,
        } = hkdf;
        let DerivedKeySpec {
            id: derived_key_id,
            len_bytes: derived_key_len_bytes,
            sensitive,
        } = derived;
        let mut salt_bytes = salt.unwrap_or(&[]).to_vec();
        let mut info_bytes = info.to_vec();
        let mut hkdf_params = CK_HKDF_PARAMS {
            bExtract: CK_TRUE,
            bExpand: CK_TRUE,
            prfHashMechanism: prf_hash,
            ulSaltType: if salt.is_some() {
                CKF_HKDF_SALT_DATA
            } else {
                CKF_HKDF_SALT_NULL
            },
            pSalt: salt_bytes.as_mut_ptr(),
            ulSaltLen: CK_ULONG::try_from(salt_bytes.len())?,
            hSaltKey: 0,
            pInfo: info_bytes.as_mut_ptr(),
            ulInfoLen: CK_ULONG::try_from(info_bytes.len())?,
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_HKDF_DERIVE,
            pParameter: (&raw mut hkdf_params).cast::<std::ffi::c_void>(),
            ulParameterLen: CK_ULONG::try_from(size_of::<CK_HKDF_PARAMS>())?,
        };

        let is_sensitive = if sensitive { CK_TRUE } else { CK_FALSE };
        let derived_key_len = CK_ULONG::try_from(derived_key_len_bytes)?;
        let mut template = [
            CK_ATTRIBUTE {
                type_: CKA_CLASS,
                pValue: std::ptr::from_ref(&CKO_SECRET_KEY)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_OBJECT_CLASS>())?,
            },
            CK_ATTRIBUTE {
                // `CKK_GENERIC_SECRET` (not `CKK_AES`): per OASIS Cryptoki v3.0
                // §2.5, `CKM_HKDF_DERIVE` output is arbitrary derived key
                // material; conformant libraries reject any other `CKA_KEY_TYPE`
                // on the derived object with `CKR_KEY_TYPE_INCONSISTENT`. Callers
                // needing an AES-typed key from HKDF output must re-wrap/re-import
                // the raw bytes.
                type_: CKA_KEY_TYPE,
                pValue: std::ptr::from_ref(&CKK_GENERIC_SECRET)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_KEY_TYPE>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_VALUE_LEN,
                pValue: std::ptr::from_ref(&derived_key_len)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_ULONG>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_TOKEN,
                pValue: std::ptr::from_ref(&CK_TRUE)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_LABEL,
                pValue: derived_key_id
                    .as_ptr()
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(derived_key_id.len())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_ID,
                pValue: derived_key_id
                    .as_ptr()
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(derived_key_id.len())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_SENSITIVE,
                pValue: std::ptr::from_ref(&is_sensitive)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
        ];

        let mut derived_key_handle = CK_OBJECT_HANDLE::default();
        #[expect(
            unsafe_code,
            reason = "PKCS#11 C function-pointer call through the loaded HSM library"
        )]
        // SAFETY: `mechanism` (and the `hkdf_params`, `salt_bytes`, `info_bytes` it points
        // to) and `template` (and the values it points to) outlive this call;
        // `derived_key_handle` is a valid out-pointer; `self.handle` and `base_key_handle`
        // are opaque PKCS#11 handles passed through unchanged.
        let rv = match self.hsm.C_DeriveKey {
            Some(func) => unsafe {
                func(
                    self.handle,
                    &raw mut mechanism,
                    base_key_handle,
                    template.as_mut_ptr(),
                    CK_ULONG::try_from(template.len())?,
                    &raw mut derived_key_handle,
                )
            },
            None => {
                return Err(HError::Default(
                    "C_DeriveKey not available on library".to_owned(),
                ));
            }
        };
        if is_mechanism_unsupported_rv(rv) {
            return Err(HError::Default(format!(
                "The loaded PKCS#11 library does not support CKM_HKDF_DERIVE. Return code: {rv}"
            )));
        } else if rv != CKR_OK {
            return Err(HError::Default(format!(
                "Failed to derive HKDF key. Return code: {rv}"
            )));
        }

        self.object_handles_cache()
            .insert(derived_key_id.to_vec(), derived_key_handle)?;
        Ok(derived_key_handle)
    }

    /// Generate a `CKK_GENERIC_SECRET` key suitable as HKDF input key material.
    ///
    /// `CKM_HKDF_DERIVE` (OASIS Cryptoki v3.0 §2.5) restricts its input key
    /// object to `CKK_GENERIC_SECRET`/`CKK_HKDF` with `CKA_DERIVE` set — a
    /// `CKK_AES` key (e.g. from [`Self::generate_aes_key`]) is rejected by
    /// conformant libraries with `CKR_KEY_TYPE_INCONSISTENT`. Use this to
    /// generate a compliant base key for [`Self::derive_hkdf_key`].
    pub fn generate_generic_secret_key(
        &self,
        id: &[u8],
        len_bytes: usize,
        sensitive: bool,
    ) -> HResult<CK_OBJECT_HANDLE> {
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_GENERIC_SECRET_KEY_GEN,
            pParameter: ptr::null_mut(),
            ulParameterLen: 0,
        };
        let is_sensitive = if sensitive { CK_TRUE } else { CK_FALSE };
        let value_len = CK_ULONG::try_from(len_bytes)?;
        let mut template = [
            CK_ATTRIBUTE {
                type_: CKA_CLASS,
                pValue: std::ptr::from_ref(&CKO_SECRET_KEY)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_OBJECT_CLASS>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_KEY_TYPE,
                pValue: std::ptr::from_ref(&CKK_GENERIC_SECRET)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_KEY_TYPE>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_VALUE_LEN,
                pValue: std::ptr::from_ref(&value_len)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_ULONG>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_TOKEN,
                pValue: std::ptr::from_ref(&CK_TRUE)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_DERIVE,
                pValue: std::ptr::from_ref(&CK_TRUE)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_LABEL,
                pValue: id.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
                ulValueLen: CK_ULONG::try_from(id.len())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_ID,
                pValue: id.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
                ulValueLen: CK_ULONG::try_from(id.len())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_SENSITIVE,
                pValue: std::ptr::from_ref(&is_sensitive)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
        ];

        let mut key_handle = CK_OBJECT_HANDLE::default();
        hsm_call!(
            self.hsm,
            "Failed to generate the generic secret key",
            C_GenerateKey,
            self.handle,
            &raw mut mechanism,
            template.as_mut_ptr(),
            CK_ULONG::try_from(template.len())?,
            &raw mut key_handle
        );

        self.object_handles_cache()
            .insert(id.to_vec(), key_handle)?;
        Ok(key_handle)
    }

    /// Export a key from the HSM
    pub fn export_key(&self, key_handle: CK_OBJECT_HANDLE) -> HResult<Option<HsmObject>> {
        let mut key_type: CK_KEY_TYPE = CKK_VENDOR_DEFINED;
        let mut class: CK_OBJECT_CLASS = CKO_VENDOR_DEFINED;
        let mut template = [
            CK_ATTRIBUTE {
                type_: CKA_CLASS,
                pValue: (&raw mut class).cast::<std::ffi::c_void>(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_OBJECT_CLASS>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_KEY_TYPE,
                pValue: (&raw mut key_type).cast::<std::ffi::c_void>(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_ULONG>())?,
            },
        ];

        self.call_get_attributes(key_handle, &mut template)?;
        let object_type = match key_type {
            CKK_AES => KeyType::AesKey,
            CKK_RSA => {
                if class == CKO_PRIVATE_KEY {
                    KeyType::RsaPrivateKey
                } else {
                    KeyType::RsaPublicKey
                }
            }
            CKK_EC | CKK_EC_EDWARDS | CKK_EC_MONTGOMERY => {
                if class == CKO_PRIVATE_KEY {
                    KeyType::EcPrivateKey
                } else {
                    KeyType::EcPublicKey
                }
            }
            #[cfg(feature = "non-fips")]
            pkcs11_sys::CKK_HSS => {
                if class == CKO_PRIVATE_KEY {
                    KeyType::HssPrivateKey
                } else {
                    KeyType::HssPublicKey
                }
            }
            x => {
                return Err(HError::Default(format!(
                    "Export: unsupported key type: {x}"
                )));
            }
        };

        match object_type {
            KeyType::AesKey => self.export_aes_key(key_handle),
            KeyType::RsaPrivateKey => self.export_rsa_private_key(key_handle),
            KeyType::RsaPublicKey => self.export_rsa_public_key(key_handle),
            KeyType::EcPrivateKey => self.export_ec_private_key(key_handle),
            KeyType::EcPublicKey => self.export_ec_public_key(key_handle),
            // the stateful private key never leaves the HSM
            #[cfg(feature = "non-fips")]
            KeyType::HssPrivateKey => Err(HError::Sensitive(
                "an HSS/LMS private key cannot be exported from the HSM".to_owned(),
            )),
            #[cfg(feature = "non-fips")]
            KeyType::HssPublicKey => self.export_hss_public_key(key_handle),
        }
    }

    fn decode_key_label(label_bytes: Vec<u8>) -> HResult<(String, HashSet<String>)> {
        let (label, tags, _) = deserialize_tagged_label(label_bytes)?;
        Ok((label, tags))
    }

    fn export_rsa_private_key(&self, key_handle: CK_OBJECT_HANDLE) -> HResult<Option<HsmObject>> {
        // Get the key size
        let mut template = [
            CK_ATTRIBUTE {
                type_: CKA_PUBLIC_EXPONENT,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
            CK_ATTRIBUTE {
                type_: CKA_PRIVATE_EXPONENT,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
            CK_ATTRIBUTE {
                type_: CKA_PRIME_1,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
            CK_ATTRIBUTE {
                type_: CKA_PRIME_2,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
            CK_ATTRIBUTE {
                type_: CKA_EXPONENT_1,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
            CK_ATTRIBUTE {
                type_: CKA_EXPONENT_2,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
            CK_ATTRIBUTE {
                type_: CKA_COEFFICIENT,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
            CK_ATTRIBUTE {
                type_: CKA_MODULUS,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
            CK_ATTRIBUTE {
                type_: CKA_LABEL,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
        ];
        if self
            .call_get_attributes(key_handle, &mut template)?
            .is_none()
        {
            return Ok(None);
        }
        let public_exponent_len = template[0].ulValueLen;
        let private_exponent_len = template[1].ulValueLen;
        let prime_1_len = template[2].ulValueLen;
        let prime_2_len = template[3].ulValueLen;
        let exponent_1_len = template[4].ulValueLen;
        let exponent_2_len = template[5].ulValueLen;
        let coefficient_len = template[6].ulValueLen;
        let modulus_len = template[7].ulValueLen;
        let label_len = template[8].ulValueLen;
        let mut public_exponent: Vec<u8> = vec![0_u8; usize::try_from(public_exponent_len)?];
        let mut private_exponent: Vec<u8> = vec![0_u8; usize::try_from(private_exponent_len)?];
        let mut prime_1: Vec<u8> = vec![0_u8; usize::try_from(prime_1_len)?];
        let mut prime_2: Vec<u8> = vec![0_u8; usize::try_from(prime_2_len)?];
        let mut exponent_1: Vec<u8> = vec![0_u8; usize::try_from(exponent_1_len)?];
        let mut exponent_2: Vec<u8> = vec![0_u8; usize::try_from(exponent_2_len)?];
        let mut coefficient: Vec<u8> = vec![0_u8; usize::try_from(coefficient_len)?];
        let mut label_bytes: Vec<u8> = vec![0_u8; usize::try_from(label_len)?];
        let mut modulus: Vec<u8> = vec![0_u8; usize::try_from(modulus_len)?];
        let mut template = [
            CK_ATTRIBUTE {
                type_: CKA_PUBLIC_EXPONENT,
                pValue: public_exponent.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: public_exponent_len,
            },
            CK_ATTRIBUTE {
                type_: CKA_PRIVATE_EXPONENT,
                pValue: private_exponent.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: private_exponent_len,
            },
            CK_ATTRIBUTE {
                type_: CKA_PRIME_1,
                pValue: prime_1.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: prime_1_len,
            },
            CK_ATTRIBUTE {
                type_: CKA_PRIME_2,
                pValue: prime_2.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: prime_2_len,
            },
            CK_ATTRIBUTE {
                type_: CKA_EXPONENT_1,
                pValue: exponent_1.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: exponent_1_len,
            },
            CK_ATTRIBUTE {
                type_: CKA_EXPONENT_2,
                pValue: exponent_2.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: exponent_2_len,
            },
            CK_ATTRIBUTE {
                type_: CKA_COEFFICIENT,
                pValue: coefficient.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: coefficient_len,
            },
            CK_ATTRIBUTE {
                type_: CKA_LABEL,
                pValue: label_bytes.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: label_len,
            },
            CK_ATTRIBUTE {
                type_: CKA_MODULUS,
                pValue: modulus.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: modulus_len,
            },
        ];
        if self
            .call_get_attributes(key_handle, &mut template)?
            .is_none()
        {
            return Ok(None);
        }
        let (label, tags) = Self::decode_key_label(label_bytes)?;
        Ok(Some(HsmObject::new(
            KeyMaterial::RsaPrivateKey(RsaPrivateKeyMaterial {
                modulus,
                public_exponent,
                private_exponent: Zeroizing::new(private_exponent),
                prime_1: Zeroizing::new(prime_1),
                prime_2: Zeroizing::new(prime_2),
                exponent_1: Zeroizing::new(exponent_1),
                exponent_2: Zeroizing::new(exponent_2),
                coefficient: Zeroizing::new(coefficient),
            }),
            label,
            tags,
        )))
    }

    fn export_rsa_public_key(&self, key_handle: CK_OBJECT_HANDLE) -> HResult<Option<HsmObject>> {
        // Get the key size
        let mut template = [
            CK_ATTRIBUTE {
                type_: CKA_PUBLIC_EXPONENT,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
            CK_ATTRIBUTE {
                type_: CKA_MODULUS,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
            CK_ATTRIBUTE {
                type_: CKA_LABEL,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
        ];
        if self
            .call_get_attributes(key_handle, &mut template)?
            .is_none()
        {
            return Ok(None);
        }
        let public_exponent_len = template[0].ulValueLen;
        let modulus_len = template[1].ulValueLen;
        let label_len = template[2].ulValueLen;
        let mut public_exponent: Vec<u8> = vec![0_u8; usize::try_from(public_exponent_len)?];
        let mut label_bytes: Vec<u8> = vec![0_u8; usize::try_from(label_len)?];
        let mut modulus: Vec<u8> = vec![0_u8; usize::try_from(modulus_len)?];
        let mut template = [
            CK_ATTRIBUTE {
                type_: CKA_PUBLIC_EXPONENT,
                pValue: public_exponent.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: public_exponent_len,
            },
            CK_ATTRIBUTE {
                type_: CKA_LABEL,
                pValue: label_bytes.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: label_len,
            },
            CK_ATTRIBUTE {
                type_: CKA_MODULUS,
                pValue: modulus.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: modulus_len,
            },
        ];
        if self
            .call_get_attributes(key_handle, &mut template)?
            .is_none()
        {
            return Ok(None);
        }
        let (mut label, tags) = Self::decode_key_label(label_bytes)?;
        if !label.trim().ends_with("_pk") {
            label = label.trim().to_owned().add("_pk");
        }
        Ok(Some(HsmObject::new(
            KeyMaterial::RsaPublicKey(RsaPublicKeyMaterial {
                modulus,
                public_exponent,
            }),
            label,
            tags,
        )))
    }

    fn export_ec_private_key(&self, key_handle: CK_OBJECT_HANDLE) -> HResult<Option<HsmObject>> {
        let mut template = [
            CK_ATTRIBUTE {
                type_: CKA_EC_PARAMS,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
            CK_ATTRIBUTE {
                type_: CKA_VALUE,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
            CK_ATTRIBUTE {
                type_: CKA_LABEL,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
        ];
        if self
            .call_get_attributes(key_handle, &mut template)?
            .is_none()
        {
            return Ok(None);
        }
        let ec_params_len = template[0].ulValueLen;
        let value_len = template[1].ulValueLen;
        let label_len = template[2].ulValueLen;
        let mut ec_params: Vec<u8> = vec![0_u8; usize::try_from(ec_params_len)?];
        let mut value = Zeroizing::new(vec![0_u8; usize::try_from(value_len)?]);
        let mut label_bytes: Vec<u8> = vec![0_u8; usize::try_from(label_len)?];
        let mut template = [
            CK_ATTRIBUTE {
                type_: CKA_EC_PARAMS,
                pValue: ec_params.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: ec_params_len,
            },
            CK_ATTRIBUTE {
                type_: CKA_VALUE,
                pValue: value.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: value_len,
            },
            CK_ATTRIBUTE {
                type_: CKA_LABEL,
                pValue: label_bytes.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: label_len,
            },
        ];
        if self
            .call_get_attributes(key_handle, &mut template)?
            .is_none()
        {
            return Ok(None);
        }
        let curve = curve_from_der_oid(&ec_params)?;
        let (label, tags) = Self::decode_key_label(label_bytes)?;
        // Left-pad the private scalar to the curve's field size, in case the token stripped
        // leading zero bytes.
        let byte_size = curve_byte_size(curve);
        let mut d = vec![0_u8; byte_size.saturating_sub(value.len())];
        d.extend_from_slice(value.as_slice());
        Ok(Some(HsmObject::new(
            KeyMaterial::EcPrivateKey(EcPrivateKeyMaterial {
                curve,
                d: Zeroizing::new(d),
            }),
            label,
            tags,
        )))
    }

    fn export_ec_public_key(&self, key_handle: CK_OBJECT_HANDLE) -> HResult<Option<HsmObject>> {
        let mut template = [
            CK_ATTRIBUTE {
                type_: CKA_EC_PARAMS,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
            CK_ATTRIBUTE {
                type_: CKA_EC_POINT,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
            CK_ATTRIBUTE {
                type_: CKA_LABEL,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
        ];
        if self
            .call_get_attributes(key_handle, &mut template)?
            .is_none()
        {
            return Ok(None);
        }
        let ec_params_len = template[0].ulValueLen;
        let ec_point_len = template[1].ulValueLen;
        let label_len = template[2].ulValueLen;
        let mut ec_params: Vec<u8> = vec![0_u8; usize::try_from(ec_params_len)?];
        let mut ec_point: Vec<u8> = vec![0_u8; usize::try_from(ec_point_len)?];
        let mut label_bytes: Vec<u8> = vec![0_u8; usize::try_from(label_len)?];
        let mut template = [
            CK_ATTRIBUTE {
                type_: CKA_EC_PARAMS,
                pValue: ec_params.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: ec_params_len,
            },
            CK_ATTRIBUTE {
                type_: CKA_EC_POINT,
                pValue: ec_point.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: ec_point_len,
            },
            CK_ATTRIBUTE {
                type_: CKA_LABEL,
                pValue: label_bytes.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: label_len,
            },
        ];
        if self
            .call_get_attributes(key_handle, &mut template)?
            .is_none()
        {
            return Ok(None);
        }
        let curve = curve_from_der_oid(&ec_params)?;
        let (mut label, tags) = Self::decode_key_label(label_bytes)?;
        if !label.trim().ends_with("_pk") {
            label = label.trim().to_owned().add("_pk");
        }
        let q = Self::der_octet_string_content(&ec_point)?;
        Ok(Some(HsmObject::new(
            KeyMaterial::EcPublicKey(EcPublicKeyMaterial { curve, q }),
            label,
            tags,
        )))
    }

    /// The raw `CKA_EC_POINT` bytes of an EC public key, as the token stores them (a DER
    /// `OCTET STRING` per PKCS#11, a bare point on some tokens).
    pub(crate) fn ec_point_attribute(&self, handle: CK_OBJECT_HANDLE) -> HResult<Vec<u8>> {
        let mut template = [CK_ATTRIBUTE {
            type_: CKA_EC_POINT,
            pValue: ptr::null_mut(),
            ulValueLen: 0,
        }];
        if self.call_get_attributes(handle, &mut template)?.is_none() {
            return Err(HError::Default(
                "the wrapping key has no CKA_EC_POINT".to_owned(),
            ));
        }
        let len = template[0].ulValueLen;
        let mut point = vec![0_u8; usize::try_from(len)?];
        let mut template = [CK_ATTRIBUTE {
            type_: CKA_EC_POINT,
            pValue: point.as_mut_ptr().cast::<std::ffi::c_void>(),
            ulValueLen: len,
        }];
        if self.call_get_attributes(handle, &mut template)?.is_none() {
            return Err(HError::Default(
                "the wrapping key has no CKA_EC_POINT".to_owned(),
            ));
        }
        Ok(point)
    }

    /// PKCS#11's `CKA_EC_POINT` is a DER-encoded `OCTET STRING` wrapping the raw EC point
    /// (typically uncompressed `0x04 || X || Y`). Strip the outer `OCTET STRING` tag/length to
    /// recover the raw point bytes expected by KMIP's `TransparentECPublicKey.q_string`.
    /// A bare uncompressed P-256, P-384 or P-521 point (65, 97 or 133 bytes) is returned
    /// unchanged: its first coordinate byte may otherwise read as a DER length.
    pub(crate) fn der_octet_string_content(der: &[u8]) -> HResult<Vec<u8>> {
        let [tag, rest @ ..] = der else {
            return Err(HError::Default("CKA_EC_POINT: empty DER value".to_owned()));
        };
        if *tag != 0x04 || matches!(der.len(), 65 | 97 | 133) {
            return Ok(der.to_vec());
        }

        let Some((&len_byte, rest)) = rest.split_first() else {
            return Ok(der.to_vec());
        };
        let (content, trailing) = if len_byte & 0x80 == 0 {
            let len = usize::from(len_byte);
            match rest.split_at_checked(len) {
                Some(parts) => parts,
                None => return Ok(der.to_vec()),
            }
        } else {
            let num_len_bytes = usize::from(len_byte & 0x7F);
            let Some((len_bytes, content_with_trailing)) = rest.split_at_checked(num_len_bytes)
            else {
                return Ok(der.to_vec());
            };
            let mut len: usize = 0;
            for b in len_bytes {
                len = len
                    .checked_shl(8)
                    .and_then(|v| v.checked_add(usize::from(*b)))
                    .ok_or_else(|| {
                        HError::Default("CKA_EC_POINT: DER length overflow".to_owned())
                    })?;
            }
            match content_with_trailing.split_at_checked(len) {
                Some(parts) => parts,
                None => return Ok(der.to_vec()),
            }
        };

        // A well-formed DER OCTET STRING (tag 0x04, exact length, no trailing
        // bytes) wraps the raw point regardless of its first byte: NIST curves
        // produce uncompressed points (`0x04 || X || Y`), while Ed25519/Ed448
        // points are bare 32/57-byte encodings with no `0x04` prefix.
        if trailing.is_empty() {
            Ok(content.to_vec())
        } else {
            Ok(der.to_vec())
        }
    }

    fn export_aes_key(&self, key_handle: CK_OBJECT_HANDLE) -> HResult<Option<HsmObject>> {
        // Get the key size
        let mut template = [
            CK_ATTRIBUTE {
                type_: CKA_VALUE,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
            CK_ATTRIBUTE {
                type_: CKA_LABEL,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            },
        ];
        if self
            .call_get_attributes(key_handle, &mut template)?
            .is_none()
        {
            return Ok(None);
        }
        // Export the value
        let value_len = template[0].ulValueLen;
        let label_len = template[1].ulValueLen;
        let mut key_value: Vec<u8> = vec![0_u8; usize::try_from(value_len)?];
        let mut label_bytes: Vec<u8> = vec![0_u8; usize::try_from(label_len)?];
        let mut key_size: CK_ULONG = 0;
        let mut template = [
            CK_ATTRIBUTE {
                type_: CKA_VALUE,
                pValue: key_value.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: value_len,
            },
            CK_ATTRIBUTE {
                type_: CKA_LABEL,
                pValue: label_bytes.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: label_len,
            },
            CK_ATTRIBUTE {
                type_: CKA_VALUE_LEN,
                pValue: (&raw mut key_size).cast::<std::ffi::c_void>(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_ULONG>())?,
            },
        ];
        if self
            .call_get_attributes(key_handle, &mut template)?
            .is_none()
        {
            return Ok(None);
        }
        let (label, tags) = Self::decode_key_label(label_bytes)?;
        Ok(Some(HsmObject::new(
            KeyMaterial::AesKey(Zeroizing::new(key_value)),
            label,
            tags,
        )))
    }

    /// Raw `C_GetAttributeValue` call, returning the `CK_RV` unchanged so callers can decide how
    /// to interpret HSM-specific error codes (e.g. [`call_get_attributes`](Self::call_get_attributes)
    /// treats most non-`CKR_OK` codes as hard failures, while
    /// [`get_key_dates`](Self::get_key_dates) tolerates only `CKR_OBJECT_HANDLE_INVALID`).
    pub(crate) fn raw_get_attributes(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        template: &mut [CK_ATTRIBUTE],
    ) -> HResult<pkcs11_sys::CK_RV> {
        debug!("Retrieving HSM key attributes for key handle: {key_handle}");
        #[expect(
            unsafe_code,
            reason = "PKCS#11 C function-pointer call through the loaded HSM library"
        )]
        // SAFETY: `template` points to caller-owned `CK_ATTRIBUTE`s whose `pValue` buffers
        // match their `ulValueLen` (or are null for length queries) and outlive this call;
        // `self.handle` and `key_handle` are opaque PKCS#11 handles passed through unchanged.
        let rv = match self.hsm.C_GetAttributeValue {
            Some(func) => unsafe {
                func(
                    self.handle,
                    key_handle,
                    template.as_ptr().cast_mut(),
                    CK_ULONG::try_from(template.len())?,
                )
            },
            None => {
                return Err(HError::Default(
                    "C_GetAttributeValue not available on library".to_owned(),
                ));
            }
        };
        Ok(rv)
    }

    pub(super) fn call_get_attributes(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        template: &mut [CK_ATTRIBUTE],
    ) -> HResult<Option<()>> {
        let rv = self.raw_get_attributes(key_handle, template)?;
        if rv == CKR_ATTRIBUTE_SENSITIVE {
            return Err(HError::Default(
                "This key is sensitive and cannot be exported from the HSM.".to_owned(),
            ));
        }
        if rv == CKR_OBJECT_HANDLE_INVALID {
            // The key was not found
            return Ok(None);
        }
        if rv != CKR_OK {
            return Err(HError::Default(format!(
                "Failed to get the HSM attributes for key handle: {key_handle}. Return code: {rv}"
            )));
        }
        Ok(Some(()))
    }

    /// Parse a `CK_DATE` (8-byte ASCII "YYYYMMDD") into a `time::Date`.
    /// Returns `None` if the date is empty/zeroed.
    fn parse_ck_date(date: CK_DATE) -> Option<time::Date> {
        let year_str = std::str::from_utf8(&date.year).ok()?;
        let month_str = std::str::from_utf8(&date.month).ok()?;
        let day_str = std::str::from_utf8(&date.day).ok()?;
        let year: i32 = year_str.trim().parse().ok()?;
        let month: u8 = month_str.trim().parse().ok()?;
        let day: u8 = day_str.trim().parse().ok()?;
        if year == 0 && month == 0 && day == 0 {
            return None;
        }
        let month = time::Month::try_from(month).ok()?;
        time::Date::from_calendar_date(year, month, day).ok()
    }

    /// Read `CKA_START_DATE` and `CKA_END_DATE` from a key handle.
    /// Returns `(start_date, end_date)`. Attributes that are absent or empty
    /// (zeroed) are returned as `None`.
    pub(super) fn get_key_dates(
        &self,
        key_handle: CK_OBJECT_HANDLE,
    ) -> HResult<(Option<time::Date>, Option<time::Date>)> {
        if !self.hsm_capabilities().supports_key_dates {
            return Ok((None, None));
        }
        let mut start_date = CK_DATE {
            year: [0; 4],
            month: [0; 2],
            day: [0; 2],
        };
        let mut end_date = CK_DATE {
            year: [0; 4],
            month: [0; 2],
            day: [0; 2],
        };
        let mut template = vec![
            CK_ATTRIBUTE {
                type_: CKA_START_DATE,
                pValue: (&raw mut start_date).cast::<std::ffi::c_void>(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_DATE>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_END_DATE,
                pValue: (&raw mut end_date).cast::<std::ffi::c_void>(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_DATE>())?,
            },
        ];
        // A vanished key (`CKR_OBJECT_HANDLE_INVALID`) yields no dates; HSMs lacking date
        // attributes are handled by `HsmCapabilities::supports_key_dates`.
        let rv = self.raw_get_attributes(key_handle, &mut template)?;
        if rv == CKR_OBJECT_HANDLE_INVALID {
            return Ok((None, None));
        }
        if rv != CKR_OK {
            return Err(HError::Default(format!(
                "Failed to get the HSM key dates for key handle: {key_handle}. Return code: {rv}"
            )));
        }
        // Check if the returned length is 0 (attribute present but empty)
        let start = if template.first().is_none_or(|t| t.ulValueLen == 0) {
            None
        } else {
            Self::parse_ck_date(start_date)
        };
        let end = if template.get(1).is_none_or(|t| t.ulValueLen == 0) {
            None
        } else {
            Self::parse_ck_date(end_date)
        };
        Ok((start, end))
    }

    /// Read the PKCS#11 usage attributes (`CKA_ENCRYPT`, `CKA_DECRYPT`, `CKA_SIGN`, `CKA_VERIFY`,
    /// `CKA_WRAP`, `CKA_UNWRAP`, and `CKA_DERIVE` for AES keys) defined for the key class.
    /// Returns `None` for key types other than AES/RSA, for a vanished key, or when the HSM does
    /// not expose these attributes (`CKR_ATTRIBUTE_TYPE_INVALID`).
    fn get_key_usage(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        key_type: &KeyType,
    ) -> HResult<Option<KeyUsageFlags>> {
        // Querying an attribute undefined for the object class fails the whole call.
        let attributes: &[(CK_ULONG, KeyUsageFlags)] = match key_type {
            AesKey => &[
                (CKA_ENCRYPT, KeyUsageFlags::ENCRYPT),
                (CKA_DECRYPT, KeyUsageFlags::DECRYPT),
                (CKA_SIGN, KeyUsageFlags::SIGN),
                (CKA_VERIFY, KeyUsageFlags::VERIFY),
                (CKA_WRAP, KeyUsageFlags::WRAP),
                (CKA_UNWRAP, KeyUsageFlags::UNWRAP),
                (CKA_DERIVE, KeyUsageFlags::DERIVE),
            ],
            RsaPrivateKey => &[
                (CKA_DECRYPT, KeyUsageFlags::DECRYPT),
                (CKA_SIGN, KeyUsageFlags::SIGN),
                (CKA_UNWRAP, KeyUsageFlags::UNWRAP),
            ],
            RsaPublicKey => &[
                (CKA_ENCRYPT, KeyUsageFlags::ENCRYPT),
                (CKA_VERIFY, KeyUsageFlags::VERIFY),
                (CKA_WRAP, KeyUsageFlags::WRAP),
            ],
            EcPrivateKey | EcPublicKey => return Ok(None),
            #[cfg(feature = "non-fips")]
            KeyType::HssPrivateKey | KeyType::HssPublicKey => return Ok(None),
        };
        let mut values: Vec<CK_BBOOL> = vec![CK_FALSE; attributes.len()];
        let mut template = Vec::with_capacity(attributes.len());
        for ((type_, _), value) in attributes.iter().zip(values.iter_mut()) {
            template.push(CK_ATTRIBUTE {
                type_: *type_,
                pValue: std::ptr::from_mut(value).cast::<std::ffi::c_void>(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            });
        }
        let rv = self.raw_get_attributes(key_handle, &mut template)?;
        if rv == CKR_OBJECT_HANDLE_INVALID || rv == CKR_ATTRIBUTE_TYPE_INVALID {
            return Ok(None);
        }
        if rv != CKR_OK {
            return Err(HError::Default(format!(
                "Failed to get the HSM key usage attributes for key handle: {key_handle}. Return \
                 code: {rv}"
            )));
        }
        let mut flags = KeyUsageFlags::empty();
        for ((_, flag), value) in attributes.iter().zip(values) {
            if value == CK_TRUE {
                flags |= *flag;
            }
        }
        Ok(Some(flags))
    }

    /// Format a `time::Date` into a `CK_DATE` (8-byte ASCII "YYYYMMDD").
    fn format_ck_date(date: time::Date) -> CK_DATE {
        let year = date.year();
        let month: u8 = date.month().into();
        let day = date.day();
        // These format! calls always produce exactly the right number of bytes
        let mut year_bytes = [b'0'; 4];
        let mut month_bytes = [b'0'; 2];
        let mut day_bytes = [b'0'; 2];
        let year_str = format!("{year:04}");
        let month_str = format!("{month:02}");
        let day_str = format!("{day:02}");
        year_bytes.copy_from_slice(year_str.as_bytes().get(..4).unwrap_or(&[b'0'; 4]));
        month_bytes.copy_from_slice(month_str.as_bytes().get(..2).unwrap_or(&[b'0'; 2]));
        day_bytes.copy_from_slice(day_str.as_bytes().get(..2).unwrap_or(&[b'0'; 2]));
        CK_DATE {
            year: year_bytes,
            month: month_bytes,
            day: day_bytes,
        }
    }

    /// Write the KMIP validity period into `CKA_START_DATE` (Activation Date) and
    /// `CKA_END_DATE` (Deactivation Date) in one `C_SetAttributeValue`.
    ///
    /// Only the `Some` dates are written; an attribute is never cleared (KMIP forbids deleting
    /// either date, and some tokens refuse the empty form). When the key still carries a
    /// pre-upgrade rotation due date in `CKA_END_DATE`, writing a Deactivation Date makes that
    /// attribute a real validity date, so the schedule in the label is rewritten without the
    /// legacy flag. The date is written first: if the label write fails, the date is stored but
    /// still ignored, and a retry succeeds.
    pub fn set_validity_dates(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        start: Option<time::Date>,
        end: Option<time::Date>,
    ) -> HResult<()> {
        if !self.hsm_capabilities().supports_key_dates {
            return Err(HError::Default(
                "This HSM does not support CKA_START_DATE/CKA_END_DATE on keys".to_owned(),
            ));
        }
        // Read the pre-upgrade schedule before the write: it is inferred from the dates, and the
        // new Deactivation Date must not stretch the interval.
        let legacy = if end.is_some() {
            self.get_key_metadata(key_handle)?.and_then(|meta| {
                // A pre-upgrade keyset key without a schedule section would otherwise read
                // start + new end as a legacy rotation: pin it as "no rotation" (or keep the
                // inferred one when both dates were already there).
                let schedule = if meta.rotation_schedule.is_none() && meta.rotate_name.is_some() {
                    Some(
                        meta.effective_rotation_schedule()
                            .unwrap_or(RotationSchedule {
                                interval_days: 0,
                                anchor: None,
                                legacy_end_date: true,
                            }),
                    )
                } else {
                    None
                }?;
                Some((meta, schedule))
            })
        } else {
            None
        };
        let start_ck = start.map(Self::format_ck_date);
        let end_ck = end.map(Self::format_ck_date);
        let date_len = CK_ULONG::try_from(std::mem::size_of::<CK_DATE>())?;
        let mut template = Vec::with_capacity(2);
        for (type_, date) in [(CKA_START_DATE, &start_ck), (CKA_END_DATE, &end_ck)] {
            if let Some(date) = date {
                template.push(CK_ATTRIBUTE {
                    type_,
                    pValue: ptr::from_ref(date).cast_mut().cast(),
                    ulValueLen: date_len,
                });
            }
        }
        if template.is_empty() {
            return Ok(());
        }

        #[expect(
            unsafe_code,
            reason = "PKCS#11 C function-pointer call through the loaded HSM library"
        )]
        // SAFETY: `template` points to live `CK_ATTRIBUTE`s whose `pValue` buffers
        // (`start_ck`/`end_ck`) live on this stack frame until the call returns;
        // `self.handle` and `key_handle` are opaque PKCS#11 handles passed through unchanged.
        let rv = match self.hsm.C_SetAttributeValue {
            Some(func) => unsafe {
                func(
                    self.handle,
                    key_handle,
                    template.as_mut_ptr(),
                    CK_ULONG::try_from(template.len())?,
                )
            },
            None => {
                return Err(HError::Default(
                    "C_SetAttributeValue not available on library".to_owned(),
                ));
            }
        };
        if rv != CKR_OK {
            return Err(HError::Default(format!(
                "Failed to set key dates for key handle: {key_handle} (start {start:?}, end \
                 {end:?}). Return code: {rv}"
            )));
        }

        if let Some((meta, schedule)) = legacy {
            self.write_label(
                key_handle,
                &meta.id,
                &meta.tags,
                Some(&RotationSchedule {
                    legacy_end_date: false,
                    ..schedule
                }),
            )?;
        }
        Ok(())
    }

    /// Parse keyset metadata from a `CKA_LABEL` value.
    ///
    /// Format: `rotate_name::generation::key_id[@latest]`
    /// The optional `@latest` suffix is accepted for backward compatibility with
    /// existing HSM keys (older format used `::latest`) but is not used for
    /// determining the latest generation; callers compare `rotate_generation` values.
    ///
    /// Returns `(rotate_name, rotate_generation)`.
    /// Returns `(None, None)` if the label does not match the format
    /// (e.g. plain keys whose label is just an identifier).
    pub(crate) fn parse_label_metadata(label: &str) -> (Option<String>, Option<i32>) {
        // Format: "rotate_name::generation::key_id[@latest]"
        //
        // `rotate_name` may itself contain "::" — for HSM-resident keys the convention is
        // rotate_name = "hsm::<model>::<slot>::<key_id>" (the full base UID, including the
        // model segment), which is unique across slots.  Split from the RIGHT so the
        // variable-length rotate_name is always the residual left segment, regardless of
        // how many "::" it contains.
        //
        // rsplitn(3, "::") yields (from right to left):
        //   index 0 → key_id[@latest]
        //   index 1 → generation (must parse as i32)
        //   index 2 → rotate_name  (may contain "::")
        let mut rparts = label.rsplitn(3, "::");
        let Some(_key_id) = rparts.next() else {
            return (None, None);
        };
        let Some(gen_str) = rparts.next() else {
            return (None, None);
        };
        let Some(rotate_name) = rparts.next() else {
            return (None, None);
        };
        let Ok(generation) = gen_str.parse::<i32>() else {
            return (None, None);
        };
        (Some(rotate_name.to_owned()), Some(generation))
    }

    /// Set `CKA_LABEL` on a key object while preserving embedded tags and the rotation schedule.
    ///
    /// A keyset label (`rotate_name::generation::key_id`) always gets a schedule section, so
    /// dates on KMS-managed keys read as validity dates, never as a pre-upgrade rotation schedule.
    pub fn set_label(&self, key_handle: CK_OBJECT_HANDLE, label: &str) -> HResult<()> {
        let metadata = self.get_key_metadata(key_handle)?;
        let schedule = metadata
            .as_ref()
            .and_then(KeyMetadata::effective_rotation_schedule)
            .or_else(|| {
                Self::parse_label_metadata(label)
                    .0
                    .map(|_| RotationSchedule::default())
            });
        let tags = metadata.map_or_else(HashSet::new, |metadata| metadata.tags);
        self.write_label(key_handle, label, &tags, schedule.as_ref())
    }

    /// Persist the KMS auto-rotation schedule in the tagged `CKA_LABEL`, keeping id and tags.
    pub fn set_rotation_schedule(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        schedule: &RotationSchedule,
    ) -> HResult<()> {
        let meta = self.get_key_metadata(key_handle)?.ok_or_else(|| {
            HError::Default(format!("Key handle {key_handle} not found on the HSM"))
        })?;
        self.write_label(key_handle, &meta.id, &meta.tags, Some(schedule))
    }

    pub(crate) fn write_label(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        label: &str,
        tags: &HashSet<String>,
        schedule: Option<&RotationSchedule>,
    ) -> HResult<()> {
        let tagged_label = serialize_tagged_label(
            label.as_bytes(),
            Some(tags),
            schedule,
            self.hsm_capabilities().max_label_len,
        )?;
        let label_bytes = tagged_label.as_deref().unwrap_or(label.as_bytes());
        let mut template = vec![CK_ATTRIBUTE {
            type_: CKA_LABEL,
            pValue: label_bytes.as_ptr().cast_mut().cast(),
            ulValueLen: CK_ULONG::try_from(label_bytes.len())?,
        }];
        #[expect(
            unsafe_code,
            reason = "PKCS#11 C function-pointer call through the loaded HSM library"
        )]
        // SAFETY: `template` points to one live `CK_ATTRIBUTE` whose `pValue` buffer
        // (`label_bytes`) lives until the call returns; `self.handle` and `key_handle` are
        // opaque PKCS#11 handles passed through unchanged.
        let rv = match self.hsm.C_SetAttributeValue {
            Some(func) => unsafe {
                func(
                    self.handle,
                    key_handle,
                    template.as_mut_ptr(),
                    CK_ULONG::try_from(template.len())?,
                )
            },
            None => {
                return Err(HError::Default(
                    "C_SetAttributeValue not available on library".to_owned(),
                ));
            }
        };
        if rv != CKR_OK {
            return Err(HError::Default(format!(
                "Failed to set label for key handle: {key_handle}. Return code: {rv}"
            )));
        }
        Ok(())
    }

    /// Get the metadata for a key
    pub fn get_key_metadata(&self, key_handle: CK_OBJECT_HANDLE) -> HResult<Option<KeyMetadata>> {
        let Some(key_type) = self.get_key_type(key_handle)? else {
            return Ok(None);
        };
        let mut template = [CK_ATTRIBUTE {
            type_: CKA_LABEL,
            pValue: ptr::null_mut(),
            ulValueLen: 0,
        }]
        .to_vec();
        match key_type {
            KeyType::AesKey => {
                let mut key_size: CK_ULONG = 0;
                let mut sensitive: CK_BBOOL = CK_FALSE;
                template.extend([
                    CK_ATTRIBUTE {
                        type_: CKA_VALUE_LEN,
                        pValue: (&raw mut key_size).cast::<std::ffi::c_void>(),
                        ulValueLen: CK_ULONG::try_from(size_of::<CK_ULONG>())?,
                    },
                    CK_ATTRIBUTE {
                        type_: CKA_SENSITIVE,
                        pValue: (&raw mut sensitive).cast::<std::ffi::c_void>(),
                        ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
                    },
                ]);
                if self
                    .call_get_attributes(key_handle, &mut template)?
                    .is_none()
                {
                    return Ok(None);
                }
                let label_len = template
                    .first()
                    .ok_or_else(|| HError::Default("Failed to get label length".to_owned()))?
                    .ulValueLen;
                let (raw_label, label, tags, rotation_schedule) = if label_len == 0 {
                    (String::new(), String::new(), HashSet::new(), None)
                } else {
                    let mut label_bytes: Vec<u8> = vec![0_u8; usize::try_from(label_len)?];
                    let mut template = [CK_ATTRIBUTE {
                        type_: CKA_LABEL,
                        pValue: label_bytes.as_mut_ptr().cast::<std::ffi::c_void>(),
                        ulValueLen: label_len,
                    }];
                    if self
                        .call_get_attributes(key_handle, &mut template)?
                        .is_none()
                    {
                        return Ok(None);
                    }
                    let raw_label = String::from_utf8_lossy(&utf8_label(&label_bytes)).into_owned();
                    let (label, tags, rotation_schedule) = deserialize_tagged_label(label_bytes)?;
                    (raw_label, label, tags, rotation_schedule)
                };
                let (start_date, end_date) = self.get_key_dates(key_handle)?;
                let (rotate_name, rotate_generation) = Self::parse_label_metadata(&label);
                let usage = self.get_key_usage(key_handle, &key_type)?;
                Ok(Some(KeyMetadata {
                    key_type,
                    key_length_in_bits: usize::try_from(key_size).map_err(|e| {
                        HError::Default(format!("Failed to convert key size to usize: {e}"))
                    })? * 8,
                    sensitive: sensitive == CK_TRUE,
                    id: label,
                    label: raw_label,
                    tags,
                    curve: None,
                    start_date,
                    end_date,
                    rotation_schedule,
                    rotate_name,
                    rotate_generation,
                    usage,
                    hss: None,
                }))
            }
            KeyType::RsaPrivateKey | KeyType::RsaPublicKey => {
                template.push(CK_ATTRIBUTE {
                    type_: CKA_MODULUS,
                    pValue: ptr::null_mut(),
                    ulValueLen: 0,
                });
                if self
                    .call_get_attributes(key_handle, &mut template)?
                    .is_none()
                {
                    return Ok(None);
                }
                let label_len = template
                    .first()
                    .ok_or_else(|| HError::Default("Failed to get template length".to_owned()))?
                    .ulValueLen;
                let mut label_bytes: Vec<u8> = vec![0_u8; usize::try_from(label_len)?];
                let modulus_len = template
                    .get(1)
                    .ok_or_else(|| HError::Default("Failed to get modulus length".to_owned()))?
                    .ulValueLen;
                let mut modulus: Vec<u8> = vec![0_u8; usize::try_from(modulus_len)?];
                let mut sensitive: CK_BBOOL = CK_FALSE;
                let mut template = vec![CK_ATTRIBUTE {
                    type_: CKA_MODULUS,
                    pValue: modulus.as_mut_ptr().cast::<std::ffi::c_void>(),
                    ulValueLen: modulus_len,
                }];
                if label_len > 0 {
                    template.push(CK_ATTRIBUTE {
                        type_: CKA_LABEL,
                        pValue: label_bytes.as_mut_ptr().cast::<std::ffi::c_void>(),
                        ulValueLen: label_len,
                    });
                }
                if key_type == KeyType::RsaPrivateKey {
                    template.push(CK_ATTRIBUTE {
                        type_: CKA_SENSITIVE,
                        pValue: (&raw mut sensitive).cast::<std::ffi::c_void>(),
                        ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
                    });
                }
                if self
                    .call_get_attributes(key_handle, &mut template)?
                    .is_none()
                {
                    return Ok(None);
                }
                let key_length_in_bits = modulus.len() * 8;

                let raw_label = if label_len == 0 {
                    String::new()
                } else {
                    String::from_utf8_lossy(&utf8_label(&label_bytes)).into_owned()
                };
                let (mut label, tags, rotation_schedule) = if label_len == 0 {
                    (String::new(), HashSet::new(), None)
                } else {
                    deserialize_tagged_label(label_bytes)?
                };
                if key_type == KeyType::RsaPublicKey && !label.trim().ends_with("_pk") {
                    label = label.trim().to_owned().add("_pk");
                }
                let sensitive = sensitive == CK_TRUE;
                let (start_date, end_date) = self.get_key_dates(key_handle)?;
                let (rotate_name, rotate_generation) = Self::parse_label_metadata(&label);
                let usage = self.get_key_usage(key_handle, &key_type)?;
                Ok(Some(KeyMetadata {
                    key_type,
                    key_length_in_bits,
                    sensitive,
                    id: label,
                    label: raw_label,
                    tags,
                    curve: None,
                    start_date,
                    end_date,
                    rotation_schedule,
                    rotate_name,
                    rotate_generation,
                    usage,
                    hss: None,
                }))
            }
            KeyType::EcPrivateKey | KeyType::EcPublicKey => {
                template.push(CK_ATTRIBUTE {
                    type_: CKA_EC_PARAMS,
                    pValue: ptr::null_mut(),
                    ulValueLen: 0,
                });
                if self
                    .call_get_attributes(key_handle, &mut template)?
                    .is_none()
                {
                    return Ok(None);
                }
                let label_len = template
                    .first()
                    .ok_or_else(|| HError::Default("Failed to get template length".to_owned()))?
                    .ulValueLen;
                let mut label_bytes: Vec<u8> = vec![0_u8; usize::try_from(label_len)?];
                let ec_params_len = template
                    .get(1)
                    .ok_or_else(|| HError::Default("Failed to get EC params length".to_owned()))?
                    .ulValueLen;
                let mut ec_params: Vec<u8> = vec![0_u8; usize::try_from(ec_params_len)?];
                let mut sensitive: CK_BBOOL = CK_FALSE;
                let mut template = vec![CK_ATTRIBUTE {
                    type_: CKA_EC_PARAMS,
                    pValue: ec_params.as_mut_ptr().cast::<std::ffi::c_void>(),
                    ulValueLen: ec_params_len,
                }];
                if label_len > 0 {
                    template.push(CK_ATTRIBUTE {
                        type_: CKA_LABEL,
                        pValue: label_bytes.as_mut_ptr().cast::<std::ffi::c_void>(),
                        ulValueLen: label_len,
                    });
                }
                if key_type == KeyType::EcPrivateKey {
                    template.push(CK_ATTRIBUTE {
                        type_: CKA_SENSITIVE,
                        pValue: (&raw mut sensitive).cast::<std::ffi::c_void>(),
                        ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
                    });
                }
                if self
                    .call_get_attributes(key_handle, &mut template)?
                    .is_none()
                {
                    return Ok(None);
                }
                let curve = curve_from_der_oid(&ec_params)?;
                let key_length_in_bits = curve.key_length_in_bits();

                let raw_label = if label_len == 0 {
                    String::new()
                } else {
                    String::from_utf8_lossy(&utf8_label(&label_bytes)).into_owned()
                };
                let (mut label, tags, rotation_schedule) = if label_len == 0 {
                    (String::new(), HashSet::new(), None)
                } else {
                    deserialize_tagged_label(label_bytes)?
                };
                if key_type == KeyType::EcPublicKey && !label.trim().ends_with("_pk") {
                    label = label.trim().to_owned().add("_pk");
                }
                let sensitive = sensitive == CK_TRUE;
                let (start_date, end_date) = self.get_key_dates(key_handle)?;
                let (rotate_name, rotate_generation) = Self::parse_label_metadata(&label);
                Ok(Some(KeyMetadata {
                    key_type,
                    key_length_in_bits,
                    sensitive,
                    id: label,
                    label: raw_label,
                    tags,
                    curve: Some(curve),
                    start_date,
                    end_date,
                    rotation_schedule,
                    rotate_name,
                    rotate_generation,
                    usage: None,
                    hss: None,
                }))
            }
            #[cfg(feature = "non-fips")]
            KeyType::HssPrivateKey | KeyType::HssPublicKey => {
                self.get_hss_key_metadata(key_handle, key_type)
            }
        }
    }

    /// Resolve an object handle to its PKCS#11 key type and optional supported EC curve.
    ///
    /// `CKA_CLASS` and `CKA_KEY_TYPE` are read together. `CKA_EC_PARAMS` is read only for EC-family keys.
    fn get_key_type_and_curve(
        &self,
        key_handle: CK_OBJECT_HANDLE,
    ) -> HResult<Option<(KeyType, Option<EcCurve>)>> {
        let mut key_type: CK_KEY_TYPE = CKK_VENDOR_DEFINED;
        let mut class: CK_OBJECT_CLASS = CKO_VENDOR_DEFINED;
        let mut template = [
            CK_ATTRIBUTE {
                type_: CKA_CLASS,
                pValue: (&raw mut class).cast::<std::ffi::c_void>(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_OBJECT_CLASS>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_KEY_TYPE,
                pValue: (&raw mut key_type).cast::<std::ffi::c_void>(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_ULONG>())?,
            },
        ];

        if self
            .call_get_attributes(key_handle, &mut template)?
            .is_none()
        {
            return Ok(None);
        }

        let (key_type, curve) = match key_type {
            CKK_AES => (KeyType::AesKey, None),
            CKK_RSA => (
                if class == CKO_PRIVATE_KEY {
                    KeyType::RsaPrivateKey
                } else {
                    KeyType::RsaPublicKey
                },
                None,
            ),
            // Validate that the curve is one Cosmian KMS recognizes. This rejects unsupported
            // curves while returning the decoded curve for signing algorithm selection.
            CKK_EC | CKK_EC_EDWARDS | CKK_EC_MONTGOMERY => {
                let mut len_template = [CK_ATTRIBUTE {
                    type_: CKA_EC_PARAMS,
                    pValue: ptr::null_mut(),
                    ulValueLen: 0,
                }];
                if self
                    .call_get_attributes(key_handle, &mut len_template)?
                    .is_none()
                {
                    return Err(HError::Default(
                        "Export: unable to read CKA_EC_PARAMS for EC key".to_owned(),
                    ));
                }
                let ec_params_len = len_template[0].ulValueLen;
                let mut ec_params = vec![0_u8; usize::try_from(ec_params_len)?];
                let mut template = [CK_ATTRIBUTE {
                    type_: CKA_EC_PARAMS,
                    pValue: ec_params.as_mut_ptr().cast::<std::ffi::c_void>(),
                    ulValueLen: ec_params_len,
                }];
                if self
                    .call_get_attributes(key_handle, &mut template)?
                    .is_none()
                {
                    return Err(HError::Default(
                        "Export: unable to read CKA_EC_PARAMS for EC key".to_owned(),
                    ));
                }
                let curve = curve_from_der_oid(&ec_params)?;
                let key_type = if class == CKO_PRIVATE_KEY {
                    KeyType::EcPrivateKey
                } else {
                    KeyType::EcPublicKey
                };
                (key_type, Some(curve))
            }
            #[cfg(feature = "non-fips")]
            pkcs11_sys::CKK_HSS => (
                if class == CKO_PRIVATE_KEY {
                    KeyType::HssPrivateKey
                } else {
                    KeyType::HssPublicKey
                },
                None,
            ),
            key_type => {
                return Err(HError::Default(format!(
                    "Export: unsupported key type: {key_type}"
                )));
            }
        };
        debug!("Retrieved HSM key type for key handle {key_handle}: {key_type:?}");
        Ok(Some((key_type, curve)))
    }

    /// Get the type of an HSM key.
    ///
    /// For EC-family keys, this also validates `CKA_EC_PARAMS` against supported curves.
    pub fn get_key_type(&self, key_handle: CK_OBJECT_HANDLE) -> HResult<Option<KeyType>> {
        Ok(self
            .get_key_type_and_curve(key_handle)?
            .map(|(key_type, _)| key_type))
    }

    /// Get only the key type and optional curve required to resolve an HSM signing algorithm.
    pub(crate) fn get_signing_key_metadata(
        &self,
        key_handle: CK_OBJECT_HANDLE,
    ) -> HResult<Option<SigningKeyMetadata>> {
        Ok(self
            .get_key_type_and_curve(key_handle)?
            .map(|(key_type, curve)| SigningKeyMetadata { key_type, curve }))
    }

    /// Get the Object id
    /// # Arguments
    /// * `object_handle` - The object handle
    /// # Returns
    /// * `Result<Option<Vec<u8>>>` - The key object id if the object exists
    ///
    /// A public key created by the KMS carries its id (`…_pk`) in `CKA_ID`, while its
    /// `CKA_LABEL` may hold a keyset label (`name::generation::key_id`) once the key pair
    /// has been re-keyed: `CKA_ID` is read first for those. Other public keys (externally
    /// provisioned pairs that share the private key's `CKA_ID`) read `CKA_LABEL` first, so
    /// paired keys can share `CKA_ID`; private and symmetric keys read `CKA_ID` first and
    /// fall back to `CKA_LABEL`. For public keys read via `CKA_LABEL`, the `_pk` suffix is
    /// appended if missing.
    pub fn get_object_id(&self, object_handle: CK_OBJECT_HANDLE) -> HResult<Option<Vec<u8>>> {
        let is_public_key = self
            .get_key_type(object_handle)?
            .is_some_and(|key_type| key_type.is_public_key());
        // (attribute, accepted only when it ends with `_pk`)
        let attempts = if is_public_key {
            vec![(CKA_ID, true), (CKA_LABEL, false), (CKA_ID, false)]
        } else {
            vec![(CKA_ID, false), (CKA_LABEL, false)]
        };
        for (attr_type, requires_pk_suffix) in attempts {
            let mut template = [CK_ATTRIBUTE {
                type_: attr_type,
                pValue: ptr::null_mut(),
                ulValueLen: 0,
            }];
            if self
                .call_get_attributes(object_handle, &mut template)?
                .is_none()
            {
                continue;
            }
            let id_len = template[0].ulValueLen;
            if id_len == 0 {
                continue;
            }
            let mut id: Vec<u8> = vec![0_u8; usize::try_from(id_len)?];
            let mut template = [CK_ATTRIBUTE {
                type_: attr_type,
                pValue: id.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: id_len,
            }];
            if self
                .call_get_attributes(object_handle, &mut template)?
                .is_none()
            {
                continue;
            }
            if id.is_empty() || (requires_pk_suffix && !id.ends_with(b"_pk")) {
                continue;
            }
            let (decoded_id, _) = if attr_type == CKA_LABEL {
                Self::decode_key_label(id)?
            } else {
                (
                    String::from_utf8(id).map_err(|e| HError::Default(e.to_string()))?,
                    HashSet::new(),
                )
            };
            let mut id = decoded_id.into_bytes();
            // When read via CKA_LABEL, append _pk for public keys lacking the suffix.
            if attr_type == CKA_LABEL && is_public_key && !id.ends_with(b"_pk") {
                id.extend_from_slice(b"_pk");
            }
            return Ok(Some(id));
        }
        Ok(None)
    }

    /// Read the `CKA_EXTRACTABLE` attribute of a key object.
    ///
    /// Returns `Ok(None)` if the object cannot be found or the attribute
    /// cannot be read (e.g. the HSM does not expose it for this object type).
    pub fn is_extractable(&self, object_handle: CK_OBJECT_HANDLE) -> HResult<Option<bool>> {
        let mut extractable: CK_BBOOL = CK_FALSE;
        let mut template = [CK_ATTRIBUTE {
            type_: CKA_EXTRACTABLE,
            pValue: (&raw mut extractable).cast::<std::ffi::c_void>(),
            ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
        }];
        if self
            .call_get_attributes(object_handle, &mut template)?
            .is_none()
        {
            return Ok(None);
        }
        Ok(Some(extractable == CK_TRUE))
    }

    /// Whether an object with this `CKA_ID` or `CKA_LABEL` exists. Unlike
    /// [`Self::get_object_handle`], a lookup failure is an error, not "not found".
    ///
    /// # Errors
    /// Returns an error if the HSM cannot complete the object lookup.
    pub fn object_exists(&self, object_id: &[u8]) -> HResult<bool> {
        Ok(self.object_handles_cache.get(object_id)?.is_some()
            || !self.find_by_id_or_label(object_id)?.is_empty())
    }

    /// Read a boolean attribute of an object; `None` when the HSM does not return it.
    fn read_provenance_attribute(
        &self,
        object_handle: CK_OBJECT_HANDLE,
        attribute: pkcs11_sys::CK_ATTRIBUTE_TYPE,
    ) -> HResult<Option<bool>> {
        let mut value: CK_BBOOL = CK_FALSE;
        let mut template = [CK_ATTRIBUTE {
            type_: attribute,
            pValue: (&raw mut value).cast::<std::ffi::c_void>(),
            ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
        }];
        let rv = self.raw_get_attributes(object_handle, &mut template)?;
        Ok((rv == CKR_OK).then_some(value == CK_TRUE))
    }

    /// Read `CKA_SENSITIVE`, `CKA_EXTRACTABLE`, `CKA_NEVER_EXTRACTABLE` and `CKA_LOCAL` of a key.
    /// Each attribute is read on its own so that one the HSM refuses does not hide the others.
    ///
    /// # Errors
    /// Returns an error if the HSM call fails or an attribute read cannot be completed.
    pub fn get_key_provenance(&self, object_handle: CK_OBJECT_HANDLE) -> HResult<KeyProvenance> {
        Ok(KeyProvenance {
            sensitive: self.read_provenance_attribute(object_handle, CKA_SENSITIVE)?,
            extractable: self.read_provenance_attribute(object_handle, CKA_EXTRACTABLE)?,
            never_extractable: self
                .read_provenance_attribute(object_handle, CKA_NEVER_EXTRACTABLE)?,
            local: self.read_provenance_attribute(object_handle, CKA_LOCAL)?,
            local_is_reliable: self.hsm_capabilities.reports_key_local_attribute,
        })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        drop(self.close());
    }
}

/// Split a `CKM_AES_GCM` encryption output into IV, ciphertext and tag.
///
/// Standard PKCS#11 output is `ciphertext || tag` and the IV is the `pIv` buffer.
/// Thales Luna in FIPS mode ignores the caller IV, generates its own and appends it:
/// `ciphertext || tag || iv`. Only a 96-bit generated IV (Luna firmware >= 7.9.3 with
/// `ulIvBits = 96`) fits the 12-byte IV of the KMS ciphertext format; any other output
/// length is rejected instead of being split at the wrong offset.
fn split_aes_gcm_output(
    nonce: [u8; AES_GCM_IV_LENGTH],
    plaintext_len: usize,
    output: &[u8],
) -> HResult<EncryptedContent> {
    let tag_end = plaintext_len + AES_GCM_AUTH_TAG_LENGTH;
    let iv = if output.len() == tag_end {
        nonce.to_vec()
    } else if output.len() == tag_end + AES_GCM_IV_LENGTH {
        output
            .get(tag_end..)
            .ok_or_else(|| HError::Default("Failed to extract HSM-generated IV".to_owned()))?
            .to_vec()
    } else {
        return Err(HError::Default(format!(
            "Unexpected AES-GCM output length {} for a {plaintext_len}-byte plaintext: \
             HSM-generated IVs other than 96 bits (e.g. Luna FIPS mode before firmware 7.9.3) \
             are not supported",
            output.len()
        )));
    };
    Ok(EncryptedContent {
        iv: Some(iv),
        ciphertext: output
            .get(..plaintext_len)
            .ok_or_else(|| HError::Default("Failed to extract ciphertext".to_owned()))?
            .to_vec(),
        tag: Some(
            output
                .get(plaintext_len..tag_end)
                .ok_or_else(|| HError::Default("Failed to extract tag".to_owned()))?
                .to_vec(),
        ),
        cryptographic_algorithm: None,
    })
}

/// Error raised when an HSM leaves the `pIv` buffer of a FIPS AES-GCM encryption all-zero.
const NO_GENERATED_GCM_IV: &str =
    "The HSM did not generate an AES-GCM IV; refusing to use an all-zero nonce";

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "tests: a panic is the failure signal"
    )]

    use super::*;

    #[test]
    fn mac_mechanism_maps_every_algorithm() {
        for (algorithm, mechanism) in [
            (MacAlgorithm::HmacSha1, CKM_SHA_1_HMAC),
            (MacAlgorithm::HmacSha224, CKM_SHA224_HMAC),
            (MacAlgorithm::HmacSha256, CKM_SHA256_HMAC),
            (MacAlgorithm::HmacSha384, CKM_SHA384_HMAC),
            (MacAlgorithm::HmacSha512, CKM_SHA512_HMAC),
            (MacAlgorithm::HmacSha3224, CKM_SHA3_224_HMAC),
            (MacAlgorithm::HmacSha3256, CKM_SHA3_256_HMAC),
            (MacAlgorithm::HmacSha3384, CKM_SHA3_384_HMAC),
            (MacAlgorithm::HmacSha3512, CKM_SHA3_512_HMAC),
            (MacAlgorithm::AesCmac, CKM_AES_CMAC),
            (MacAlgorithm::AesGmac, CKM_AES_GMAC),
        ] {
            assert_eq!(mac_mechanism(algorithm), mechanism, "{algorithm:?}");
        }
    }

    /// `CKM_AES_GMAC` takes a `CK_GCM_PARAMS` (PKCS#11 v3.0 section 2.13.4), not a raw IV.
    #[test]
    fn gmac_mechanism_carries_gcm_params() {
        let mut iv = [0x11_u8; AES_GMAC_IV_LENGTH];
        let iv_ptr = iv.as_mut_ptr();
        let mut params = gmac_params(&mut iv).unwrap();
        let mechanism = gmac_mechanism(&mut params).unwrap();

        // Copy the fields first: `CK_MECHANISM` and `CK_GCM_PARAMS` are packed on Windows and
        // `assert_eq!` would take unaligned references to them.
        let (mechanism_type, parameter_len, parameter_ptr) = (
            mechanism.mechanism,
            mechanism.ulParameterLen,
            mechanism.pParameter,
        );
        let (p_iv, iv_len, iv_bits, tag_bits, p_aad, aad_len) = (
            params.pIv,
            params.ulIvLen,
            params.ulIvBits,
            params.ulTagBits,
            params.pAAD,
            params.ulAADLen,
        );

        assert_eq!(mechanism_type, CKM_AES_GMAC);
        assert_eq!(
            usize::try_from(parameter_len).unwrap(),
            size_of::<CK_AES_GCM_PARAMS>()
        );
        assert_eq!(
            parameter_ptr,
            ptr::from_mut(&mut params).cast::<std::ffi::c_void>()
        );
        assert_eq!(p_iv, iv_ptr);
        assert_eq!(iv_len, 12);
        assert_eq!(iv_bits, 96);
        assert_eq!(tag_bits, 128);
        assert!(p_aad.is_null());
        assert_eq!(aad_len, 0);
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn caller_gcm_iv_policy_production_non_fips() {
        let production = AesGcmCapabilities {
            supports_caller_iv: true,
            ..Default::default()
        };
        assert!(caller_gcm_iv_allowed(&production));
    }

    #[cfg(not(feature = "non-fips"))]
    #[test]
    fn caller_gcm_iv_policy_production_fips() {
        let production = AesGcmCapabilities {
            supports_caller_iv: true,
            ..Default::default()
        };
        assert!(!caller_gcm_iv_allowed(&production));
    }

    #[test]
    fn split_aes_gcm_output_handles_standard_and_hsm_appended_iv() {
        let nonce = [7_u8; AES_GCM_IV_LENGTH];
        let ct = [1_u8; 5];
        let tag = [2_u8; AES_GCM_AUTH_TAG_LENGTH];
        let hsm_iv = [3_u8; AES_GCM_IV_LENGTH];
        let split = |out: &[u8]| {
            split_aes_gcm_output(nonce, ct.len(), out)
                .ok()
                .map(|c| (c.iv, c.ciphertext, c.tag))
        };

        // Standard PKCS#11: IV is the caller nonce.
        assert_eq!(
            split(&[ct.as_slice(), &tag].concat()),
            Some((Some(nonce.to_vec()), ct.to_vec(), Some(tag.to_vec())))
        );
        // Luna FIPS mode: the HSM-generated IV appended after the tag wins over the nonce.
        assert_eq!(
            split(&[ct.as_slice(), &tag, &hsm_iv].concat()),
            Some((Some(hsm_iv.to_vec()), ct.to_vec(), Some(tag.to_vec())))
        );
        // 16-byte HSM IV (Luna FIPS before firmware 7.9.3) does not fit the format.
        assert_eq!(split(&[ct.as_slice(), &tag, &[3_u8; 16]].concat()), None);
    }

    fn gcm_fixture_session(gcm: AesGcmCapabilities, fixture_args: &[&str]) -> HResult<Session> {
        let hsm_lib = crate::hsm_lib::HsmLib::instantiate(&crate::test_fixtures::compile_fixture(
            "fips_gcm_hsm.c",
            fixture_args,
        )?)?;
        let mut capabilities = HsmCapabilities::default();
        capabilities.aes.gcm = gcm;
        Ok(crate::test_fixtures::fixture_session(hsm_lib, capabilities))
    }

    fn fips_hsm_gcm_encrypt(
        gcm: AesGcmCapabilities,
        fixture_args: &[&str],
    ) -> HResult<EncryptedContent> {
        gcm_fixture_session(gcm, fixture_args)?.encrypt(
            1,
            HsmEncryptionAlgorithm::AesGcm,
            b"hello",
            None,
        )
    }

    fn assert_fixture_encryption(content: &EncryptedContent) {
        assert_eq!(content.ciphertext, b"hello".map(|b| b ^ 0x42));
        assert_eq!(content.tag.as_deref(), Some([0x7E_u8; 16].as_slice()));
        assert_eq!(content.iv.as_ref().map(Vec::len), Some(AES_GCM_IV_LENGTH));
        assert_ne!(content.iv, Some(vec![0_u8; AES_GCM_IV_LENGTH]));
    }

    fn check_classic_gcm_policy(rows: &[(bool, bool)]) -> HResult<()> {
        for &(supports_caller_iv, expect_caller_iv) in rows {
            for supports_message in [false, true] {
                let mut args = Vec::new();
                if expect_caller_iv {
                    args.push("-DEXPECT_CALLER_IV");
                }
                if supports_message {
                    args.push("-DREQUIRE_V3_MESSAGE");
                }
                let content = fips_hsm_gcm_encrypt(
                    AesGcmCapabilities {
                        supports_caller_iv,
                        supports_message,
                    },
                    &args,
                )?;
                assert_fixture_encryption(&content);
                if !expect_caller_iv {
                    assert_eq!(content.iv, Some((0xA1_u8..=0xAC).collect::<Vec<_>>()));
                }
            }
        }
        Ok(())
    }

    #[cfg(not(feature = "non-fips"))]
    #[test]
    fn classic_gcm_policy_fips() -> HResult<()> {
        check_classic_gcm_policy(&[(false, false), (true, false)])
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn classic_gcm_policy_non_fips() -> HResult<()> {
        check_classic_gcm_policy(&[(false, false), (true, true)])
    }

    #[test]
    fn message_gcm_precedes_classic_iv_policy() -> HResult<()> {
        for supports_caller_iv in [false, true] {
            let content = fips_hsm_gcm_encrypt(
                AesGcmCapabilities {
                    supports_caller_iv,
                    supports_message: true,
                },
                &["-DMESSAGE_SUCCESS"],
            )?;
            assert_fixture_encryption(&content);
            assert_eq!(content.iv, Some((0xB0_u8..=0xBB).collect()));
        }
        Ok(())
    }

    #[test]
    fn message_gcm_requires_capability_and_complete_family() -> HResult<()> {
        for (supports_message, args) in [
            (false, vec!["-DMESSAGE_SUCCESS"]),
            (true, vec!["-DNO_MESSAGE_ENCRYPT"]),
            (true, vec!["-DMISSING_MESSAGE_ENCRYPT_FINAL"]),
        ] {
            let content = fips_hsm_gcm_encrypt(
                AesGcmCapabilities {
                    supports_caller_iv: false,
                    supports_message,
                },
                &args,
            )?;
            assert_fixture_encryption(&content);
            assert_eq!(content.iv, Some((0xA1_u8..=0xAC).collect()));
        }
        Ok(())
    }

    fn check_caller_iv_policy(rows: &[(bool, bool)]) -> HResult<()> {
        for &(supports_caller_iv, accepted) in rows {
            let gcm = AesGcmCapabilities {
                supports_caller_iv,
                supports_message: true,
            };
            let rejecting = gcm_fixture_session(gcm.clone(), &["-DREJECT_DRIVER_OPERATIONS"])?;
            if accepted {
                // Validation failures never reach the driver, and message mode never replaces the IV.
                for (iv, message) in [
                    (&[][..], "expected 12, got 0"),
                    (&[7_u8; 11][..], "expected 12, got 11"),
                    (&[7_u8; 13][..], "expected 12, got 13"),
                    (&[0_u8; 12][..], "all-zero AES-GCM IV"),
                ] {
                    let error = rejecting
                        .encrypt(1, HsmEncryptionAlgorithm::AesGcm, b"hello", Some(iv))
                        .expect_err("invalid caller IV must be rejected");
                    assert!(error.to_string().contains(message), "{error}");
                }
                let session =
                    gcm_fixture_session(gcm, &["-DEXPECT_CALLER_IV", "-DMESSAGE_SUCCESS"])?;
                let content =
                    session.encrypt(1, HsmEncryptionAlgorithm::AesGcm, b"hello", Some(&[7; 12]))?;
                assert_fixture_encryption(&content);
                assert_eq!(content.iv, Some(vec![7_u8; AES_GCM_IV_LENGTH]));
            } else {
                let error = rejecting
                    .encrypt(1, HsmEncryptionAlgorithm::AesGcm, b"hello", Some(&[7; 12]))
                    .expect_err("this profile/build must refuse a caller IV");
                assert!(
                    error
                        .to_string()
                        .contains("Caller-supplied AES-GCM IVs are not accepted")
                );
            }
        }
        Ok(())
    }

    #[cfg(not(feature = "non-fips"))]
    #[test]
    fn caller_gcm_iv_policy_fips() -> HResult<()> {
        check_caller_iv_policy(&[(false, false), (true, false)])
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn caller_gcm_iv_policy_non_fips() -> HResult<()> {
        check_caller_iv_policy(&[(false, false), (true, true)])
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn caller_gcm_iv_driver_refusal_is_reported() -> HResult<()> {
        // Without EXPECT_CALLER_IV the fixture models an HSM that refuses a nonzero IV.
        let session = gcm_fixture_session(
            AesGcmCapabilities {
                supports_caller_iv: true,
                supports_message: false,
            },
            &[],
        )?;
        let error = session
            .encrypt(1, HsmEncryptionAlgorithm::AesGcm, b"hello", Some(&[7; 12]))
            .expect_err("a nonzero IV is refused by this fixture mode");
        assert!(error.to_string().contains("Return code: 113"));
        Ok(())
    }

    #[test]
    fn gcm_encrypt_fails_closed_when_the_hsm_generates_no_iv() -> HResult<()> {
        let session = gcm_fixture_session(
            AesGcmCapabilities {
                supports_caller_iv: false,
                supports_message: false,
            },
            &["-DIGNORE_IV_BUFFER"],
        )?;
        let error = session
            .encrypt(1, HsmEncryptionAlgorithm::AesGcm, b"hello", None)
            .expect_err("an all-zero generated IV must not be returned");
        assert!(
            error
                .to_string()
                .contains("AES-GCM encryption needs an IV generated inside the HSM")
        );
        Ok(())
    }

    fn fixture_gcm_frame(plaintext: &[u8]) -> Vec<u8> {
        let mut frame: Vec<_> = (0x31_u8..=0x3C).collect();
        frame.extend(plaintext.iter().map(|byte| byte ^ 0x42));
        frame.extend([0x7E_u8; AES_GCM_AUTH_TAG_LENGTH]);
        frame
    }

    fn decrypt_fixture_session(supports_message: bool, args: &[&str]) -> HResult<Session> {
        gcm_fixture_session(
            AesGcmCapabilities {
                supports_caller_iv: false,
                supports_message,
            },
            args,
        )
    }

    #[test]
    fn gcm_decrypt_uses_stored_iv_independently_of_encryption_policy() -> HResult<()> {
        for (supports_message, args) in [
            (false, vec![]),
            (true, vec!["-DREQUIRE_MESSAGE_DECRYPT"]),
            (false, vec!["-DMESSAGE_DECRYPT_FAILURE"]),
            (true, vec!["-DNO_MESSAGE_DECRYPT"]),
            (true, vec!["-DMISSING_MESSAGE_DECRYPT_FINAL"]),
        ] {
            let session = decrypt_fixture_session(supports_message, &args)?;
            let plaintext = session.decrypt(
                1,
                HsmEncryptionAlgorithm::AesGcm,
                &fixture_gcm_frame(b"hello"),
            )?;
            assert_eq!(plaintext.as_slice(), b"hello");
        }
        Ok(())
    }

    #[test]
    fn gcm_decrypt_message_error_does_not_retry_classic() -> HResult<()> {
        let session = decrypt_fixture_session(true, &["-DMESSAGE_DECRYPT_FAILURE"])?;
        let frame = fixture_gcm_frame(b"hello");
        let error = session
            .decrypt(1, HsmEncryptionAlgorithm::AesGcm, &frame)
            .expect_err("message errors must propagate without retry");
        assert!(error.to_string().contains("Return code: 5"));
        // The same driver accepts this frame through classic GCM.
        let classic = decrypt_fixture_session(false, &["-DMESSAGE_DECRYPT_FAILURE"])?;
        assert_eq!(
            classic
                .decrypt(1, HsmEncryptionAlgorithm::AesGcm, &frame)?
                .as_slice(),
            b"hello"
        );
        Ok(())
    }

    #[test]
    fn gcm_decrypt_rejects_tampered_tags() -> HResult<()> {
        for supports_message in [false, true] {
            let session = decrypt_fixture_session(supports_message, &[])?;
            let mut frame = fixture_gcm_frame(b"hello");
            *frame.last_mut().expect("frame includes a tag") ^= 1;
            let error = session
                .decrypt(1, HsmEncryptionAlgorithm::AesGcm, &frame)
                .expect_err("unauthenticated plaintext must not be returned");
            assert!(error.to_string().contains("Return code: 64"));
        }
        Ok(())
    }

    /// A driver that replaces the accepted caller IV must not have its output trusted.
    #[cfg(feature = "non-fips")]
    #[test]
    fn caller_gcm_iv_replaced_by_the_driver_is_rejected() -> HResult<()> {
        let gcm = AesGcmCapabilities {
            supports_caller_iv: true,
            supports_message: false,
        };
        let session = gcm_fixture_session(gcm, &["-DEXPECT_CALLER_IV", "-DOVERWRITE_CALLER_IV"])?;
        let error = session
            .encrypt(1, HsmEncryptionAlgorithm::AesGcm, b"hello", Some(&[7; 12]))
            .expect_err("a changed IV must be refused");
        assert!(
            error
                .to_string()
                .contains("changed the caller-supplied AES-GCM IV")
        );
        Ok(())
    }

    /// A refusal of the message API as unsupported is remembered per slot, so later calls use
    /// classic GCM directly; other failures are never remembered.
    #[test]
    fn message_gcm_unsupported_is_remembered_only_for_unsupported_refusals() -> HResult<()> {
        let session = decrypt_fixture_session(true, &["-DMESSAGE_ENCRYPT_INIT_UNSUPPORTED"])?;
        assert!(!session.message_aead_unsupported(false, CKM_AES_GCM));
        session.encrypt(1, HsmEncryptionAlgorithm::AesGcm, b"hello", None)?;
        assert!(session.message_aead_unsupported(false, CKM_AES_GCM));
        assert!(!session.message_aead_unsupported(true, CKM_AES_GCM));

        let session = decrypt_fixture_session(true, &["-DMESSAGE_DECRYPT_INIT_UNSUPPORTED"])?;
        session.decrypt(
            1,
            HsmEncryptionAlgorithm::AesGcm,
            &fixture_gcm_frame(b"hello"),
        )?;
        assert!(session.message_aead_unsupported(true, CKM_AES_GCM));

        // A transient failure (not "unsupported") must not disable the message API.
        let session = decrypt_fixture_session(true, &[])?;
        session.encrypt(1, HsmEncryptionAlgorithm::AesGcm, b"hello", None)?;
        assert!(!session.message_aead_unsupported(false, CKM_AES_GCM));
        Ok(())
    }

    /// A v3 table whose decrypt entries are `CKR_FUNCTION_NOT_SUPPORTED` stubs must decrypt
    /// through the classic API; any other init failure must not be retried.
    #[test]
    fn gcm_decrypt_falls_back_only_when_message_init_is_unsupported() -> HResult<()> {
        let session = decrypt_fixture_session(true, &["-DMESSAGE_DECRYPT_INIT_UNSUPPORTED"])?;
        assert_eq!(
            session
                .decrypt(
                    1,
                    HsmEncryptionAlgorithm::AesGcm,
                    &fixture_gcm_frame(b"hello")
                )?
                .as_slice(),
            b"hello"
        );
        let session = decrypt_fixture_session(true, &["-DMESSAGE_DECRYPT_INIT_FAILURE"])?;
        let error = session
            .decrypt(
                1,
                HsmEncryptionAlgorithm::AesGcm,
                &fixture_gcm_frame(b"hello"),
            )
            .expect_err("a hard init failure must not be masked by a classic retry");
        assert!(
            error
                .to_string()
                .contains("Failed to initialize message-based decryption")
        );
        Ok(())
    }

    #[test]
    fn gcm_decrypt_framing_boundaries() -> HResult<()> {
        for supports_message in [false, true] {
            let session =
                decrypt_fixture_session(supports_message, &["-DREJECT_DRIVER_OPERATIONS"])?;
            for length in 0..28 {
                let error = session
                    .decrypt(1, HsmEncryptionAlgorithm::AesGcm, &vec![0; length])
                    .expect_err("short GCM frames must be rejected before FFI");
                assert!(error.to_string().contains("Invalid AES GCM ciphertext"));
            }
            let session = decrypt_fixture_session(supports_message, &[])?;
            assert_eq!(
                session
                    .decrypt(1, HsmEncryptionAlgorithm::AesGcm, &fixture_gcm_frame(b""))?
                    .as_slice(),
                b""
            );
        }
        Ok(())
    }

    #[test]
    fn gcm_message_authentication_failure_leaves_session_usable() -> HResult<()> {
        for args in [vec![], vec!["-DMESSAGE_DECRYPT_TERMINATES_ON_ERROR"]] {
            let session = decrypt_fixture_session(true, &args)?;
            let frame = fixture_gcm_frame(b"hello");
            let mut tampered = frame.clone();
            *tampered.last_mut().expect("frame contains a tag") ^= 1;
            let error = session
                .decrypt(1, HsmEncryptionAlgorithm::AesGcm, &tampered)
                .expect_err("tampered tag must not return plaintext");
            assert!(error.to_string().contains("Return code: 64"));
            assert_eq!(
                session
                    .decrypt(1, HsmEncryptionAlgorithm::AesGcm, &frame)?
                    .as_slice(),
                b"hello"
            );
        }
        Ok(())
    }

    #[test]
    fn gcm_message_cleanup_failure_must_not_fall_back() -> HResult<()> {
        let session = decrypt_fixture_session(true, &["-DMESSAGE_FINAL_FAILURE"])?;
        let error = session
            .encrypt(1, HsmEncryptionAlgorithm::AesGcm, b"hello", None)
            .expect_err("uncertain operation state must not fall back");
        assert!(
            error
                .to_string()
                .contains("Failed to finalize message-based encryption")
        );
        assert!(matches!(error, HError::OperationCleanup(_)));
        let error = session
            .decrypt(
                1,
                HsmEncryptionAlgorithm::AesGcm,
                &fixture_gcm_frame(b"hello"),
            )
            .expect_err("failed finalization must not return plaintext");
        assert!(matches!(error, HError::OperationCleanup(_)));
        Ok(())
    }

    #[test]
    fn gcm_message_success_requires_generated_iv() -> HResult<()> {
        let session = decrypt_fixture_session(true, &["-DMESSAGE_SUCCESS", "-DMESSAGE_ZERO_IV"])?;
        let error = session
            .encrypt_message_aes_gcm(1, &[], b"hello")
            .expect_err("unchanged zero IV must be refused");
        assert!(error.to_string().contains("did not generate an AES-GCM IV"));
        Ok(())
    }

    #[test]
    fn gcm_message_rejects_inconsistent_output_lengths() -> HResult<()> {
        let session =
            decrypt_fixture_session(true, &["-DMESSAGE_SUCCESS", "-DMESSAGE_BAD_LENGTH"])?;
        let error = session
            .encrypt_message_aes_gcm(1, &[], b"hello")
            .expect_err("ciphertext must have the plaintext length");
        assert!(error.to_string().contains("output length"));
        let frame = fixture_gcm_frame(b"hello");
        let error = session
            .decrypt(1, HsmEncryptionAlgorithm::AesGcm, &frame)
            .expect_err("plaintext must have the ciphertext length");
        assert!(error.to_string().contains("output length"));
        Ok(())
    }

    #[test]
    fn classic_decrypt_rejects_output_length_beyond_buffer() -> HResult<()> {
        let session = decrypt_fixture_session(false, &["-DCLASSIC_BAD_LENGTH"])?;
        let error = session
            .decrypt(
                1,
                HsmEncryptionAlgorithm::AesGcm,
                &fixture_gcm_frame(b"hello"),
            )
            .expect_err("invalid provider output length must not return plaintext");
        assert!(error.to_string().contains("output length"));
        Ok(())
    }

    #[test]
    fn key_wrap_dispatchers_reject_misrouting() -> HResult<()> {
        let session = decrypt_fixture_session(false, &["-DREJECT_DRIVER_OPERATIONS"])?;
        for algorithm in [
            HsmEncryptionAlgorithm::AesKeyWrap,
            HsmEncryptionAlgorithm::AesKeyWrapPad,
        ] {
            let encrypt = session
                .encrypt(1, algorithm, b"hello", None)
                .expect_err("key wrapping must use the dedicated API");
            let decrypt = session
                .decrypt(1, algorithm, b"hello")
                .expect_err("key unwrapping must use the dedicated API");
            for error in [encrypt, decrypt] {
                assert_eq!(
                    error.to_string(),
                    "AES key wrap must go through Session::aes_key_wrap/aes_key_unwrap"
                );
            }
        }
        Ok(())
    }

    #[cfg(not(feature = "non-fips"))]
    #[test]
    fn unapproved_rsa_encryption_dispatchers_reject_before_driver_operation() -> HResult<()> {
        let session = decrypt_fixture_session(false, &["-DREJECT_DRIVER_OPERATIONS"])?;
        for algorithm in [
            HsmEncryptionAlgorithm::RsaOaepSha1,
            HsmEncryptionAlgorithm::RsaPkcsV15,
        ] {
            let encrypt = session
                .encrypt(1, algorithm, b"hello", None)
                .expect_err("unapproved RSA encryption is unavailable in FIPS");
            let decrypt = session
                .decrypt(1, algorithm, b"hello")
                .expect_err("unapproved RSA decryption is unavailable in FIPS");
            for error in [encrypt, decrypt] {
                assert_eq!(
                    error.to_string(),
                    format!("{algorithm:?} is unavailable in FIPS mode")
                );
            }
        }
        Ok(())
    }

    #[test]
    fn rsa_pkcs_pss_params_defaults_salt_length_to_digest_length() {
        let params = Session::rsa_pkcs_pss_params(CKM_SHA256, CKG_MGF1_SHA256, 32, None);
        let (hash_alg, mgf, salt_len) = (params.hashAlg, params.mgf, params.sLen);
        assert_eq!(hash_alg, CKM_SHA256);
        assert_eq!(mgf, CKG_MGF1_SHA256);
        assert_eq!(salt_len, 32);
    }

    #[test]
    fn rsa_pkcs_pss_params_honors_explicit_salt_length() {
        let params = Session::rsa_pkcs_pss_params(CKM_SHA384, CKG_MGF1_SHA384, 48, Some(0));
        let (hash_alg, mgf, salt_len) = (params.hashAlg, params.mgf, params.sLen);
        assert_eq!(hash_alg, CKM_SHA384);
        assert_eq!(mgf, CKG_MGF1_SHA384);
        assert_eq!(salt_len, 0);
    }

    #[test]
    fn hsm_signing_algorithm_from_signing_algorithm_preserves_pss_parameters() {
        let algo: HsmSigningAlgorithm = SigningAlgorithm::RsaPss {
            hashing_algorithm: HashingAlgorithm::SHA256,
            mask_generator_hashing_algorithm: HashingAlgorithm::SHA384,
            salt_length: Some(16),
            prehashed: true,
        }
        .into();
        assert!(matches!(
            algo,
            HsmSigningAlgorithm::RsaPss {
                hashing_algorithm: HashingAlgorithm::SHA256,
                mask_generator_hashing_algorithm: HashingAlgorithm::SHA384,
                salt_length: Some(16),
                prehashed: true,
            }
        ));
    }

    #[test]
    fn hsm_signing_algorithm_from_signing_algorithm_preserves_pkcs1_digest_mode() {
        let algo: HsmSigningAlgorithm = SigningAlgorithm::RsaPkcsV15Digest {
            hashing_algorithm: HashingAlgorithm::SHA384,
        }
        .into();
        assert!(matches!(
            algo,
            HsmSigningAlgorithm::RsaPkcsV15Digest {
                hashing_algorithm: HashingAlgorithm::SHA384
            }
        ));
    }

    #[test]
    fn rsa_pkcs1_digest_info_wraps_sha256_digest() {
        let digest = [0x5a; 32];
        let digest_info =
            Session::rsa_pkcs1_digest_info(HashingAlgorithm::SHA256, &digest).unwrap_or_default();
        assert_eq!(digest_info.len(), 19 + digest.len());
        assert!(digest_info.starts_with(&[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ]));
        assert_eq!(digest_info.get(19..), Some(digest.as_slice()));
    }

    #[test]
    fn der_octet_string_content_accepts_raw_uncompressed_points() {
        let raw_point = [0x04, 0xAA, 0xBB, 0xCC];
        assert!(
            matches!(
                Session::der_octet_string_content(&raw_point).as_deref(),
                Ok(point) if point == raw_point
            ),
            "raw point must be preserved"
        );
    }

    /// Regression: a bare point whose X starts with the DER length of the remaining bytes (`0x5F`
    /// for P-384) is a syntactically valid DER `OCTET STRING`; it must not be stripped.
    #[test]
    fn der_octet_string_content_keeps_bare_point_that_looks_like_der() {
        for (len, prefix) in [
            (65_usize, &[0x04_u8, 63][..]),
            (97, &[0x04, 95]),
            (133, &[0x04, 0x81, 130]),
        ] {
            let mut raw_point = prefix.to_vec();
            raw_point.resize(len, 0x5A);
            assert!(
                matches!(
                    Session::der_octet_string_content(&raw_point).as_deref(),
                    Ok(point) if point == raw_point.as_slice()
                ),
                "bare {len}-byte point must be preserved"
            );
        }
    }

    #[test]
    fn der_octet_string_content_strips_outer_der_wrapper() {
        let der_wrapped = [0x04, 0x04, 0x04, 0xAA, 0xBB, 0xCC];
        assert!(
            matches!(
                Session::der_octet_string_content(&der_wrapped).as_deref(),
                Ok(point) if point == [0x04, 0xAA, 0xBB, 0xCC]
            ),
            "DER wrapper must be removed"
        );
    }
}

#[cfg(test)]
mod characterization_tests {
    use super::Session;

    /// `(coordinate size, raw r || s, DER ECDSA-Sig-Value)` for P-256, P-384 and P-521. Each case
    /// has a first half with the high bit set (needs a DER sign byte) and a second half with
    /// leading zero bytes (stripped by DER).
    fn vectors() -> [(usize, Vec<u8>, Vec<u8>); 3] {
        [
            (
                32,
                [&[0x80][..], &[0x11; 31], &[0x00, 0x00, 0x7f], &[0x22; 29]].concat(),
                [
                    &[0x30, 0x43, 0x02, 0x21, 0x00, 0x80][..],
                    &[0x11; 31],
                    &[0x02, 0x1e, 0x7f],
                    &[0x22; 29],
                ]
                .concat(),
            ),
            (
                48,
                [&[0xff][..], &[0x55; 47], &[0x00, 0x01], &[0x66; 46]].concat(),
                [
                    &[0x30, 0x64, 0x02, 0x31, 0x00, 0xff][..],
                    &[0x55; 47],
                    &[0x02, 0x2f, 0x01],
                    &[0x66; 46],
                ]
                .concat(),
            ),
            (
                66,
                [&[0x01][..], &[0x33; 65], &[0x00, 0x80], &[0x44; 64]].concat(),
                [
                    &[0x30, 0x81, 0x88, 0x02, 0x42, 0x01][..],
                    &[0x33; 65],
                    &[0x02, 0x42, 0x00, 0x80],
                    &[0x44; 64],
                ]
                .concat(),
            ),
        ]
    }

    #[test]
    fn valid_vectors_are_byte_exact_in_both_directions() {
        for (n, raw, der) in vectors() {
            assert_eq!(Session::ecdsa_raw_to_der(&raw).unwrap(), der, "n={n}");
            assert_eq!(Session::ecdsa_der_to_raw(&der, n).unwrap(), raw, "n={n}");
        }
    }

    #[test]
    fn raw_to_der_rejects_bad_lengths() {
        assert_eq!(
            Session::ecdsa_raw_to_der(&[]).unwrap_err().to_string(),
            "ECDSA: unexpected raw signature length: 0"
        );
        assert_eq!(
            Session::ecdsa_raw_to_der(&[1, 2, 3])
                .unwrap_err()
                .to_string(),
            "ECDSA: unexpected raw signature length: 3"
        );
    }

    #[test]
    fn der_to_raw_malformed_inputs() {
        let (n, raw, der) = vectors().into_iter().next().unwrap();

        // OpenSSL reports malformed DER without naming the cause.
        let truncated = &der[..der.len() - 1];
        Session::ecdsa_der_to_raw(truncated, n).unwrap_err();

        let mut wrong_tag = der.clone();
        wrong_tag[0] = 0x31;
        Session::ecdsa_der_to_raw(&wrong_tag, n).unwrap_err();

        // Bytes after the SEQUENCE are ignored.
        let mut trailing = der;
        trailing.push(0x00);
        assert_eq!(Session::ecdsa_der_to_raw(&trailing, n).unwrap(), raw);

        // `r` with a redundant leading zero is not minimal DER.
        let non_minimal = [
            &[0x30, 0x44, 0x02, 0x22, 0x00, 0x00, 0x80][..],
            &[0x11; 31],
            &[0x02, 0x1e, 0x7f],
            &[0x22; 29],
        ]
        .concat();
        Session::ecdsa_der_to_raw(&non_minimal, n).unwrap_err();
    }
}
