use std::sync::OnceLock;

use ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kmip::kmip_2_1::{
    kmip_attributes::Attributes, kmip_types::LinkType,
};
use cosmian_logger::error;
use cosmian_pkcs11_module::{
    ModuleError, ModuleResult,
    profiling::{self, SignPhase},
    traits::{
        KeyAlgorithm, KeyProtection, PrivateKey, SearchOptions, SignatureAlgorithm, backend,
        ec_point_from_pkcs8,
    },
};
use openssl::pkey::PKey;
use zeroize::Zeroizing;

use crate::kms_object::{
    KmsObject, LazyKeyMaterial, key_algorithm_from_attributes, key_protection_from_attributes,
};

/// A PKCS11 Private Key implementation that may only hold remote
/// references to the actual private key
#[derive(Debug)]
pub(crate) struct Pkcs11PrivateKey {
    remote_id: String,
    algorithm: KeyAlgorithm,
    key_size: usize,
    /// DER bytes of the private key — lazy-loaded on first use.
    der_bytes: LazyKeyMaterial,
    protection: KeyProtection,
    /// KMS id of the matching public key (KMIP `PublicKeyLink`), the source of `ec_point`.
    public_key_link: Option<String>,
    /// Public data, fetched once: no zeroization needed.
    ec_point: OnceLock<Vec<u8>>,
}

impl Pkcs11PrivateKey {
    pub(crate) const fn new(
        remote_id: String,
        algorithm: KeyAlgorithm,
        key_size: usize,
        protection: KeyProtection,
        public_key_link: Option<String>,
    ) -> Self {
        Self {
            remote_id,
            der_bytes: LazyKeyMaterial::new(),
            algorithm,
            key_size,
            protection,
            public_key_link,
            ec_point: OnceLock::new(),
        }
    }

    pub(crate) fn try_from_kms_object(kms_object: KmsObject) -> ModuleResult<Self> {
        let der_bytes = LazyKeyMaterial::preloaded(
            kms_object
                .object
                .key_block()
                .map_err(|e| ModuleError::Cryptography(e.to_string()))?
                .key_bytes()
                .map_err(|e| ModuleError::Cryptography(e.to_string()))?,
        );
        let key_size =
            usize::try_from(kms_object.attributes.cryptographic_length.ok_or_else(|| {
                ModuleError::Cryptography("try_from_kms_object: missing key size".to_owned())
            })?)?;
        let algorithm = key_algorithm_from_attributes(&kms_object.attributes)?;

        Ok(Self {
            remote_id: kms_object.remote_id,
            algorithm,
            key_size,
            der_bytes,
            protection: key_protection_from_attributes(&kms_object.attributes),
            public_key_link: public_key_link(&kms_object.attributes),
            ec_point: OnceLock::new(),
        })
    }
}

/// The KMS id of the public key linked to a private key, if any.
pub(crate) fn public_key_link(attributes: &Attributes) -> Option<String> {
    attributes
        .get_link(LinkType::PublicKeyLink)
        .map(|id| id.to_string())
}

impl PrivateKey for Pkcs11PrivateKey {
    fn remote_id(&self) -> &str {
        &self.remote_id
    }

    fn sign(&self, algorithm: &SignatureAlgorithm, data: &[u8]) -> ModuleResult<Vec<u8>> {
        let backend_lookup = profiling::phase(SignPhase::BackendLookup);
        let backend = backend()?;
        drop(backend_lookup);
        backend
            .remote_sign(&self.remote_id, algorithm, data, self.algorithm)
            .map_err(|e| {
                error!(
                    "remote_sign failed for Pkcs11PrivateKey with remote_id {}: {e}",
                    self.remote_id
                );
                e
            })
    }

    fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    fn key_size(&self) -> usize {
        self.key_size
    }

    fn protection(&self) -> KeyProtection {
        self.protection
    }

    fn pkcs8_der_bytes(&self) -> ModuleResult<Zeroizing<Vec<u8>>> {
        self.der_bytes.get_or_fetch(|| {
            let sk = backend()?.find_private_key(SearchOptions::Id(self.remote_id.clone()))?;
            sk.pkcs8_der_bytes()
        })
    }

    fn rsa_public_exponent(&self) -> ModuleResult<Vec<u8>> {
        let der_bytes = self.pkcs8_der_bytes()?;
        // Auto-detects PKCS#8 and PKCS#1, like the module's `rsa_from_private_key`.
        let rsa_key = PKey::private_key_from_der(der_bytes.as_ref())
            .and_then(|pkey| pkey.rsa())
            .map_err(|e| {
                error!("Failed to parse RSA private key: {:?}", e);
                ModuleError::Cryptography("Failed to parse RSA private key".to_owned())
            })?;
        Ok(rsa_key.e().to_vec())
    }

    /// Taken from the linked public key, so that no private key material leaves the KMS (and
    /// sensitive keys work); derived from the private key only when no public key is linked.
    fn ec_point(&self) -> ModuleResult<Vec<u8>> {
        if let Some(point) = self.ec_point.get() {
            return Ok(point.clone());
        }
        let point = match &self.public_key_link {
            Some(public_key_id) => {
                let public_key =
                    backend()?.find_public_key(SearchOptions::Id(public_key_id.clone()))?;
                if public_key.algorithm() != self.algorithm {
                    return Err(ModuleError::Cryptography(format!(
                        "public key {public_key_id} is {:?}, private key {} is {:?}",
                        public_key.algorithm(),
                        self.remote_id,
                        self.algorithm
                    )));
                }
                public_key.ec_point()?
            }
            None => ec_point_from_pkcs8(&self.pkcs8_der_bytes()?, self.algorithm)?,
        };
        Ok(self.ec_point.get_or_init(|| point).clone())
    }
}
