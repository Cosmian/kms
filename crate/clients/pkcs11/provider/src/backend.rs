use std::sync::Arc;

use ckms::reexport::cosmian_kms_cli_actions::reexport::{
    cosmian_kmip::kmip_2_1::{
        extra::tagging::{
            SYSTEM_TAG_CERTIFICATE, SYSTEM_TAG_COVER_CRYPT_USER_KEY, SYSTEM_TAG_PRIVATE_KEY,
            SYSTEM_TAG_PUBLIC_KEY, SYSTEM_TAG_SECRET_DATA, SYSTEM_TAG_SYMMETRIC_KEY,
        },
        kmip_attributes::Attributes,
        kmip_objects::ObjectType,
        kmip_types::KeyFormatType,
    },
    cosmian_kms_client::KmsClient,
};
use cosmian_logger::{debug, trace, warn};
use cosmian_pkcs11_module::{
    ModuleError, ModuleResult,
    core::object::Object,
    traits::{
        Backend, Certificate, DataObject, DecryptContext, EncryptContext, KeyAlgorithm,
        MacAlgorithm, MacUsage, MessageEncryptionOutput, PrivateKey, PublicKey, SearchOptions,
        SignatureAlgorithm, SymmetricKey, Version,
    },
};
use zeroize::Zeroizing;

use crate::{
    kms_object::{
        get_kms_certificate_objects, get_kms_disk_encryption_data_objects, get_kms_object,
        get_kms_object_attributes, get_kms_secret_data_objects, key_algorithm_from_attributes,
        key_protection_from_attributes, kms_decrypt, kms_destroy_object, kms_encrypt,
        kms_encrypt_message, kms_generate_random, kms_import_object, kms_import_symmetric_key,
        kms_mac, kms_mac_verify, kms_revoke_object, kms_sign, kms_verify, locate_kms_objects,
    },
    pkcs11_certificate::Pkcs11Certificate,
    pkcs11_data_object::Pkcs11DataObject,
    pkcs11_error,
    pkcs11_private_key::{Pkcs11PrivateKey, public_key_link},
    pkcs11_public_key::Pkcs11PublicKey,
    pkcs11_symmetric_key::Pkcs11SymmetricKey,
};

pub(crate) const COSMIAN_PKCS11_DISK_ENCRYPTION_TAG: &str = "disk-encryption";
pub(crate) const COSMIAN_PKCS11_SSH_KEY_TAG: &str = "ssh-auth";
pub(crate) const COSMIAN_PKCS11_GNUPG_KEY_TAG: &str = "gnupg-card";

/// Extract the `Id` from a `SearchOptions`, returning an error if `All` was passed.
/// Centralises the "find requires an ID" check shared by four `Backend` methods.
fn require_id(query: SearchOptions, caller: &str) -> ModuleResult<String> {
    match query {
        SearchOptions::Id(id) => Ok(id),
        SearchOptions::All | SearchOptions::ProfileId(_) => Err(ModuleError::Backend(Box::new(
            pkcs11_error!("{}: find must be made using an ID", caller),
        ))),
    }
}

pub(crate) struct CliBackend {
    /// Shared with each request task, so a request never copies the client's credentials.
    kms_rest_client: Arc<KmsClient>,
    vendor_id: String,
}

impl CliBackend {
    /// Keeps the vendor fallback while propagating local runtime construction failure.
    pub(crate) fn instantiate(
        kms_rest_client: KmsClient,
    ) -> crate::error::result::Pkcs11Result<Self> {
        let kms_rest_client = Arc::new(kms_rest_client);
        let vendor_id = crate::kms_object::query_vendor_id(&kms_rest_client)?;
        Ok(Self {
            kms_rest_client,
            vendor_id,
        })
    }

    fn get_key_size_and_algorithm(attributes: &Attributes) -> ModuleResult<(usize, KeyAlgorithm)> {
        let key_size = usize::try_from(attributes.cryptographic_length.ok_or_else(|| {
            ModuleError::Cryptography("get_key_size_and_algorithm: missing key size".to_owned())
        })?)?;
        let algorithm = key_algorithm_from_attributes(attributes)?;
        Ok((key_size, algorithm))
    }

    /// Helper function to create a private key from an ID
    fn create_private_key_from_id(&self, id: &str) -> Option<Arc<dyn PrivateKey>> {
        let attributes = get_kms_object_attributes(&self.kms_rest_client, id).ok()?;
        // Guard: reject non-PrivateKey KMIP objects (e.g. symmetric keys that share the
        // disk-encryption tag) so they are never presented as CKO_PRIVATE_KEY handles.
        if attributes.object_type != Some(ObjectType::PrivateKey) {
            warn!(
                "create_private_key_from_id: {id} has type {:?} (expected PrivateKey), skipping",
                attributes.object_type
            );
            return None;
        }
        let (key_size, algorithm) = match Self::get_key_size_and_algorithm(&attributes) {
            Ok(result) => result,
            Err(e) => {
                warn!(
                    "create_private_key_from_id: unsupported key/algorithm for PrivateKey {id}: \
                     {e}, skipping"
                );
                return None;
            }
        };
        Some(Arc::new(Pkcs11PrivateKey::new(
            id.to_owned(),
            algorithm,
            key_size,
            key_protection_from_attributes(&attributes),
            public_key_link(&attributes),
        )))
    }

    fn create_public_key_from_id(&self, id: &str) -> Option<Arc<dyn PublicKey>> {
        let kms_object = match get_kms_object(&self.kms_rest_client, id, KeyFormatType::PKCS8) {
            Ok(o) => o,
            Err(e) => {
                warn!("create_public_key_from_id: failed to export public key {id}: {e}, skipping");
                return None;
            }
        };
        match Pkcs11PublicKey::try_from_kms_object(&kms_object) {
            Ok(pk) => Some(Arc::new(pk)),
            Err(e) => {
                warn!(
                    "create_public_key_from_id: failed to build Pkcs11PublicKey for {id}: {e}, skipping"
                );
                None
            }
        }
    }

    /// Helper function to create a symmetric key from an ID
    fn create_symmetric_key_from_id(&self, id: &str) -> Option<Arc<dyn SymmetricKey>> {
        let attributes = get_kms_object_attributes(&self.kms_rest_client, id).ok()?;
        // Guard: reject non-SymmetricKey KMIP objects so they are never presented as
        // CKO_SECRET_KEY handles (e.g. private keys that accidentally share a user tag).
        if attributes.object_type != Some(ObjectType::SymmetricKey) {
            warn!(
                "create_symmetric_key_from_id: {id} has type {:?} (expected SymmetricKey), skipping",
                attributes.object_type
            );
            return None;
        }
        let (key_size, algorithm) = match Self::get_key_size_and_algorithm(&attributes) {
            Ok(result) => result,
            Err(e) => {
                warn!(
                    "create_symmetric_key_from_id: unsupported key/algorithm for SymmetricKey \
                     {id}: {e}, skipping"
                );
                return None;
            }
        };
        Some(Arc::new(Pkcs11SymmetricKey::new(
            id.to_owned(),
            algorithm,
            key_size,
            attributes.cryptographic_usage_mask,
            key_protection_from_attributes(&attributes),
        )))
    }

    /// Helper function to create an object from ID and attributes
    fn create_object_from_attributes(id: &str, attributes: &Attributes) -> Option<Object> {
        let object_type = attributes.object_type?;
        match object_type {
            ObjectType::SymmetricKey => Self::create_symmetric_key_object(id, attributes),
            ObjectType::PrivateKey => Self::create_private_key_object(id, attributes),
            ObjectType::PublicKey => Self::create_public_key_object(id, attributes),
            ObjectType::SecretData => Some(Object::DataObject(Arc::new(Pkcs11DataObject::new(
                id.to_owned(),
            )))),
            other => {
                warn!(
                    "create_object_from_attributes: unsupported object type: {other}, skipping \
                     {id}"
                );
                None
            }
        }
    }

    /// Helper to create symmetric key object
    fn create_symmetric_key_object(id: &str, attributes: &Attributes) -> Option<Object> {
        let (key_size, key_algorithm) = match Self::get_key_size_and_algorithm(attributes) {
            Ok(result) => result,
            Err(e) => {
                warn!(
                    "create_symmetric_key_object: unsupported key/algorithm for SymmetricKey \
                     {id}: {e}, skipping"
                );
                return None;
            }
        };
        Some(Object::SymmetricKey(Arc::new(Pkcs11SymmetricKey::new(
            id.to_owned(),
            key_algorithm,
            key_size,
            attributes.cryptographic_usage_mask,
            key_protection_from_attributes(attributes),
        ))))
    }

    /// Helper to create private key object
    fn create_private_key_object(id: &str, attributes: &Attributes) -> Option<Object> {
        let (key_size, key_algorithm) = match Self::get_key_size_and_algorithm(attributes) {
            Ok(result) => result,
            Err(e) => {
                warn!(
                    "create_private_key_object: unsupported key/algorithm for PrivateKey {id}: \
                     {e}, skipping"
                );
                return None;
            }
        };
        Some(Object::PrivateKey(Arc::new(Pkcs11PrivateKey::new(
            id.to_owned(),
            key_algorithm,
            key_size,
            key_protection_from_attributes(attributes),
            public_key_link(attributes),
        ))))
    }

    /// Helper to create public key object
    fn create_public_key_object(id: &str, attributes: &Attributes) -> Option<Object> {
        let (_key_size, key_algorithm) = match Self::get_key_size_and_algorithm(attributes) {
            Ok(result) => result,
            Err(e) => {
                warn!(
                    "create_public_key_object: unsupported key/algorithm for PublicKey {id}: {e}, \
                     skipping"
                );
                return None;
            }
        };
        Some(Object::PublicKey(Arc::new(Pkcs11PublicKey::new(
            id.to_owned(),
            key_algorithm,
        ))))
    }
}

impl Backend for CliBackend {
    fn token_label(&self) -> [u8; 32] {
        *b"Cosmian-KMS                     "
    }

    fn token_manufacturer_id(&self) -> [u8; 32] {
        *b"Cosmian                         "
    }

    fn token_model(&self) -> [u8; 16] {
        *b"software        "
    }

    fn token_serial_number(&self) -> [u8; 16] {
        let version = env!("CARGO_PKG_VERSION").as_bytes();
        let mut sn = [0x20; 16];
        for (dst, src) in sn.iter_mut().zip(version) {
            *dst = *src;
        }
        sn
    }

    fn library_description(&self) -> [u8; 32] {
        *b"Cosmian KMS PKCS#11 provider    "
    }

    fn library_version(&self) -> Version {
        let version = env!("CARGO_PKG_VERSION");
        let mut split = version.split('.');
        let major = split.next().unwrap_or("0").parse::<u8>().unwrap_or(0);
        let minor = split.next().unwrap_or("0").parse::<u8>().unwrap_or(0);
        Version { major, minor }
    }

    fn find_certificate(
        &self,
        _query: SearchOptions,
    ) -> ModuleResult<Option<Arc<dyn Certificate>>> {
        trace!("find_certificate");
        Ok(None)
    }

    fn find_all_certificates(&self) -> ModuleResult<Vec<Arc<dyn Certificate>>> {
        trace!("find_all_certificates");
        let disk_encryption_tag = std::env::var("COSMIAN_PKCS11_DISK_ENCRYPTION_TAG")
            .unwrap_or_else(|_| COSMIAN_PKCS11_DISK_ENCRYPTION_TAG.to_owned());
        let gnupg_key_tag = std::env::var("COSMIAN_PKCS11_GNUPG_KEY_TAG")
            .unwrap_or_else(|_| COSMIAN_PKCS11_GNUPG_KEY_TAG.to_owned());

        let mut seen = std::collections::HashSet::new();
        let mut result = vec![];
        for tag in [disk_encryption_tag, gnupg_key_tag] {
            let kms_objects = get_kms_certificate_objects(
                &self.kms_rest_client,
                &self.vendor_id,
                &[tag, SYSTEM_TAG_CERTIFICATE.to_owned()],
            )?;
            for dao in kms_objects {
                if seen.insert(dao.remote_id.clone()) {
                    let certificate: Arc<dyn Certificate> =
                        Arc::new(Pkcs11Certificate::try_from(dao)?);
                    result.push(certificate);
                }
            }
        }
        Ok(result)
    }

    fn find_private_key(&self, query: SearchOptions) -> ModuleResult<Arc<dyn PrivateKey>> {
        trace!("find_private_key: {:?}", query);
        let id = require_id(query, "find_private_key")?;
        let kms_object = get_kms_object(&self.kms_rest_client, &id, KeyFormatType::PKCS8)?;
        Ok(Arc::new(Pkcs11PrivateKey::try_from_kms_object(kms_object)?))
    }

    fn find_all_private_keys(&self) -> ModuleResult<Vec<Arc<dyn PrivateKey>>> {
        trace!("find_all_private_keys");
        let disk_encryption_tag = std::env::var("COSMIAN_PKCS11_DISK_ENCRYPTION_TAG")
            .unwrap_or_else(|_| COSMIAN_PKCS11_DISK_ENCRYPTION_TAG.to_owned());
        let ssh_key_tag = std::env::var("COSMIAN_PKCS11_SSH_KEY_TAG")
            .unwrap_or_else(|_| COSMIAN_PKCS11_SSH_KEY_TAG.to_owned());

        let mut seen = std::collections::HashSet::new();
        let mut private_keys = vec![];

        let disk_ids = locate_kms_objects(
            &self.kms_rest_client,
            &self.vendor_id,
            &[disk_encryption_tag, SYSTEM_TAG_PRIVATE_KEY.to_owned()],
        )
        .unwrap_or_default();
        for id in disk_ids {
            if seen.insert(id.clone())
                && let Some(private_key) = self.create_private_key_from_id(&id)
            {
                private_keys.push(private_key);
            }
        }

        let ssh_ids = locate_kms_objects(
            &self.kms_rest_client,
            &self.vendor_id,
            &[ssh_key_tag, SYSTEM_TAG_PRIVATE_KEY.to_owned()],
        )
        .unwrap_or_default();
        for id in ssh_ids {
            if seen.insert(id.clone())
                && let Some(private_key) = self.create_private_key_from_id(&id)
            {
                private_keys.push(private_key);
            }
        }

        let gnupg_key_tag = std::env::var("COSMIAN_PKCS11_GNUPG_KEY_TAG")
            .unwrap_or_else(|_| COSMIAN_PKCS11_GNUPG_KEY_TAG.to_owned());
        let gnupg_ids = locate_kms_objects(
            &self.kms_rest_client,
            &self.vendor_id,
            &[gnupg_key_tag, SYSTEM_TAG_PRIVATE_KEY.to_owned()],
        )
        .unwrap_or_default();
        for id in gnupg_ids {
            if seen.insert(id.clone())
                && let Some(private_key) = self.create_private_key_from_id(&id)
            {
                private_keys.push(private_key);
            }
        }

        Ok(private_keys)
    }

    fn find_public_key(&self, query: SearchOptions) -> ModuleResult<Arc<dyn PublicKey>> {
        trace!("find_public_key: {:?}", query);
        let id = require_id(query, "find_public_key")?;
        let kms_object = get_kms_object(&self.kms_rest_client, &id, KeyFormatType::PKCS8)?;
        Ok(Arc::new(Pkcs11PublicKey::try_from_kms_object(&kms_object)?))
    }

    fn find_all_public_keys(&self) -> ModuleResult<Vec<Arc<dyn PublicKey>>> {
        trace!("find_all_public_keys");
        // Use the system tag alone so ALL public keys are visible regardless of user tags.
        // The previous query ["ssh-auth", "_pk"] used AND semantics (HAVING COUNT = 2)
        // and silently dropped any public key that did not also carry the "ssh-auth" tag.
        let ids = locate_kms_objects(
            &self.kms_rest_client,
            &self.vendor_id,
            &[SYSTEM_TAG_PUBLIC_KEY.to_owned()],
        )?;
        Ok(ids
            .into_iter()
            .filter_map(|id| self.create_public_key_from_id(&id))
            .collect())
    }

    fn find_all_data_objects(&self) -> ModuleResult<Vec<Arc<dyn DataObject>>> {
        trace!("find_all_data_objects: entering");
        // Use the _sd system tag AND ObjectType::SecretData filter to find ONLY real SecretData
        // objects. Without the type filter, Locate would also return SymmetricKeys that happen
        // to carry the _sd tag (e.g. old TDE master key objects from prior sessions), which
        // would cause batch_export_objects to fail if those objects cannot be exported as Raw.
        let kms_objects = get_kms_secret_data_objects(
            &self.kms_rest_client,
            &self.vendor_id,
            &[SYSTEM_TAG_SECRET_DATA.to_owned()],
        )?;
        trace!("find_all_data_objects: found {} objects", kms_objects.len());

        let mut result = Vec::with_capacity(kms_objects.len());
        for dao in kms_objects {
            let data_object: Arc<dyn DataObject> = Arc::new(Pkcs11DataObject::try_from(dao)?);
            result.push(data_object);
        }

        // Also expose disk-encryption symmetric keys as DataObjects for VeraCrypt.
        let disk_encryption_tag = std::env::var("COSMIAN_PKCS11_DISK_ENCRYPTION_TAG")
            .unwrap_or_else(|_| COSMIAN_PKCS11_DISK_ENCRYPTION_TAG.to_owned());
        let disk_enc_objects = get_kms_disk_encryption_data_objects(
            &self.kms_rest_client,
            &self.vendor_id,
            &disk_encryption_tag,
        )?;
        for kms_obj in disk_enc_objects {
            match Pkcs11DataObject::try_from(kms_obj) {
                Ok(data_object) => {
                    result.push(Arc::new(data_object));
                }
                Err(e) => {
                    warn!(
                        "find_all_data_objects: failed to build DataObject for disk-encryption \
                         key: {e}, skipping"
                    );
                }
            }
        }

        Ok(result)
    }

    fn find_symmetric_key(&self, query: SearchOptions) -> ModuleResult<Arc<dyn SymmetricKey>> {
        trace!("find_symmetric_key: {:?}", query);
        let id = require_id(query, "find_symmetric_key")?;
        let kms_object = get_kms_object(
            &self.kms_rest_client,
            &id,
            KeyFormatType::TransparentSymmetricKey,
        )?;
        Ok(Arc::new(Pkcs11SymmetricKey::try_from_kms_object(
            kms_object,
        )?))
    }

    fn find_all_symmetric_keys(&self) -> ModuleResult<Vec<Arc<dyn SymmetricKey>>> {
        trace!("find_all_symmetric_keys");
        let kms_ids = locate_kms_objects(
            &self.kms_rest_client,
            &self.vendor_id,
            &[SYSTEM_TAG_SYMMETRIC_KEY.to_owned()],
        )?;
        let mut symmetric_keys = Vec::with_capacity(kms_ids.len());

        for id in kms_ids {
            if let Some(symmetric_key) = self.create_symmetric_key_from_id(&id) {
                symmetric_keys.push(symmetric_key);
            }
        }

        Ok(symmetric_keys)
    }

    fn find_data_object(&self, query: SearchOptions) -> ModuleResult<Option<Arc<dyn DataObject>>> {
        trace!("find_data_object: {:?}", query);
        let id = require_id(query, "find_data_object")?;
        match get_kms_object(&self.kms_rest_client, &id, KeyFormatType::Raw) {
            Ok(kms_object) => Ok(Some(Arc::new(Pkcs11DataObject::try_from_kms_object(
                kms_object,
            )?))),
            Err(_) => Ok(None),
        }
    }

    fn find_all_objects(&self) -> ModuleResult<Vec<Arc<Object>>> {
        trace!("find_all_objects: entering");
        // Use type-specific system tags to locate objects.
        // An empty-tag Locate request returns nothing with Redis-Findex because
        // that backend requires at least one tag for every lookup.
        // The KMS server always attaches system tags on import/create:
        // "_kk" to symmetric keys, "_sk" to private keys, "_pk" to public keys,
        // "_cert" to certificates, "_sd" to secret data, and "_uk" to
        // CoverCrypt user keys. Iterating over each tag with deduplication covers
        // the full object space reliably (required for Redis-Findex which needs
        // at least one tag per lookup).
        let mut seen_ids = std::collections::HashSet::new();
        let mut objects = Vec::new();
        for tag in [
            SYSTEM_TAG_SYMMETRIC_KEY,
            SYSTEM_TAG_PRIVATE_KEY,
            SYSTEM_TAG_PUBLIC_KEY,
            SYSTEM_TAG_SECRET_DATA,
            SYSTEM_TAG_COVER_CRYPT_USER_KEY,
        ] {
            let kms_ids =
                locate_kms_objects(&self.kms_rest_client, &self.vendor_id, &[tag.to_owned()])?;
            for id in kms_ids {
                if seen_ids.insert(id.clone())
                    && let Ok(attributes) = get_kms_object_attributes(&self.kms_rest_client, &id)
                    && let Some(object) = Self::create_object_from_attributes(&id, &attributes)
                {
                    objects.push(Arc::new(object));
                }
            }
        }

        // Certificates are not reconstructible from attributes alone
        // (`Pkcs11Certificate::try_from` needs the actual X.509 DER plus the
        // `PrivateKeyLink` attribute, not just a subset of KMIP attributes), so
        // they are located and batch-exported separately, reusing the same
        // `Get` + `GetAttributes` path as `find_all_certificates` (which correctly
        // populates `PrivateKeyLink` in the returned `Attributes`).
        match get_kms_certificate_objects(
            &self.kms_rest_client,
            &self.vendor_id,
            &[SYSTEM_TAG_CERTIFICATE.to_owned()],
        ) {
            Ok(kms_objects) => {
                for dao in kms_objects {
                    if seen_ids.insert(dao.remote_id.clone()) {
                        match Pkcs11Certificate::try_from(dao) {
                            Ok(certificate) => {
                                objects.push(Arc::new(Object::Certificate(Arc::new(certificate))));
                            }
                            Err(e) => {
                                warn!(
                                    "find_all_objects: failed to build Certificate object: {e}, \
                                     skipping"
                                );
                            }
                        }
                    }
                }
            }
            Err(e) => {
                warn!(
                    "find_all_objects: failed to fetch Certificate objects: {e}, skipping \
                     certificates"
                );
            }
        }

        trace!("find_all_objects: found {} keys", objects.len());

        // Additionally expose disk-encryption symmetric keys as CKO_DATA objects so
        // that VeraCrypt (which queries CKA_CLASS = CKO_DATA for token keyfiles) can
        // discover them.
        let disk_encryption_tag = std::env::var("COSMIAN_PKCS11_DISK_ENCRYPTION_TAG")
            .unwrap_or_else(|_| COSMIAN_PKCS11_DISK_ENCRYPTION_TAG.to_owned());
        let disk_enc_data_objects = get_kms_disk_encryption_data_objects(
            &self.kms_rest_client,
            &self.vendor_id,
            &disk_encryption_tag,
        )?;
        for kms_obj in disk_enc_data_objects {
            match Pkcs11DataObject::try_from(kms_obj) {
                Ok(data_object) => {
                    objects.push(Arc::new(Object::DataObject(Arc::new(data_object))));
                }
                Err(e) => {
                    warn!(
                        "find_all_objects: failed to build DataObject for disk-encryption key: \
                         {e}, skipping"
                    );
                }
            }
        }

        trace!(
            "find_all_objects: total {} objects (including disk-encryption DataObjects)",
            objects.len()
        );
        Ok(objects)
    }

    fn generate_key(
        &self,
        algorithm: KeyAlgorithm,
        key_length: usize,
        sensitive: bool,
        label: Option<&str>,
    ) -> ModuleResult<Arc<dyn SymmetricKey>> {
        self.generate_key_with_mac_usage(
            algorithm,
            key_length,
            sensitive,
            label,
            MacUsage::default(),
        )
    }

    fn generate_key_with_mac_usage(
        &self,
        algorithm: KeyAlgorithm,
        key_length: usize,
        sensitive: bool,
        label: Option<&str>,
        mac_usage: MacUsage,
    ) -> ModuleResult<Arc<dyn SymmetricKey>> {
        trace!("generate_key: {algorithm:?}-{key_length}, {label:?}, {mac_usage:?}");

        if algorithm != KeyAlgorithm::Aes256 {
            return Err(ModuleError::Backend(Box::new(pkcs11_error!(
                "generate_key: only support AES-256 algorithm"
            ))));
        }

        let kms_object = kms_import_symmetric_key(
            &self.kms_rest_client,
            &self.vendor_id,
            algorithm,
            key_length,
            sensitive,
            label,
            mac_usage,
        )?;
        Ok(Arc::new(Pkcs11SymmetricKey::try_from_kms_object(
            kms_object,
        )?))
    }

    fn generate_random(&self, buf: &mut [u8]) -> ModuleResult<()> {
        Ok(kms_generate_random(&self.kms_rest_client, buf)?)
    }

    fn create_object(&self, label: &str, data: &[u8]) -> ModuleResult<Arc<dyn DataObject>> {
        trace!("create_object: {label:?}");
        let kms_object = kms_import_object(&self.kms_rest_client, &self.vendor_id, label, data)?;
        Ok(Arc::new(Pkcs11DataObject::try_from_kms_object(kms_object)?))
    }

    fn revoke_object(&self, remote_id: &str) -> ModuleResult<()> {
        if remote_id.starts_with("hsm::") {
            return Ok(());
        }
        Ok(kms_revoke_object(&self.kms_rest_client, remote_id)?)
    }

    fn destroy_object(&self, remote_id: &str) -> ModuleResult<()> {
        Ok(kms_destroy_object(&self.kms_rest_client, remote_id)?)
    }

    fn encrypt(&self, ctx: &EncryptContext, cleartext: Vec<u8>) -> ModuleResult<Vec<u8>> {
        debug!("encrypt: ctx: {ctx:?}");
        kms_encrypt(&self.kms_rest_client, ctx, cleartext).map_err(Into::into)
    }

    fn encrypt_message(
        &self,
        ctx: &EncryptContext,
        cleartext: Vec<u8>,
    ) -> ModuleResult<MessageEncryptionOutput> {
        debug!("encrypt_message: ctx: {ctx:?}");
        kms_encrypt_message(&self.kms_rest_client, ctx, cleartext).map_err(Into::into)
    }

    fn decrypt(
        &self,
        ctx: &DecryptContext,
        ciphertext: Vec<u8>,
    ) -> ModuleResult<Zeroizing<Vec<u8>>> {
        debug!("decrypt: decrypt_ctx: {ctx:?}");
        kms_decrypt(&self.kms_rest_client, ctx, ciphertext).map_err(Into::into)
    }

    fn remote_sign(
        &self,
        remote_id: &str,
        algorithm: &SignatureAlgorithm,
        data: &[u8],
        key_algorithm: KeyAlgorithm,
    ) -> ModuleResult<Vec<u8>> {
        debug!("remote_sign: remote_id: {remote_id}, algorithm: {algorithm:?}");
        let remote_sign = cosmian_pkcs11_module::profiling::phase(
            cosmian_pkcs11_module::profiling::SignPhase::BackendRemoteSign,
        );
        let result = kms_sign(
            &self.kms_rest_client,
            remote_id,
            algorithm,
            data,
            key_algorithm,
        )
        .map_err(Into::into);
        drop(remote_sign);
        result
    }

    fn remote_verify(
        &self,
        remote_id: &str,
        algorithm: &SignatureAlgorithm,
        data: &[u8],
        signature: &[u8],
        key_algorithm: KeyAlgorithm,
    ) -> ModuleResult<()> {
        debug!("remote_verify: remote_id: {remote_id}, algorithm: {algorithm:?}");
        kms_verify(
            &self.kms_rest_client,
            remote_id,
            algorithm,
            data,
            signature,
            key_algorithm,
        )
        .map_err(Into::into)
    }

    fn mac(&self, remote_id: &str, algorithm: MacAlgorithm, data: &[u8]) -> ModuleResult<Vec<u8>> {
        debug!("mac: remote_id: {remote_id}, algorithm: {algorithm:?}");
        kms_mac(&self.kms_rest_client, remote_id, algorithm, data).map_err(Into::into)
    }

    fn mac_verify(
        &self,
        remote_id: &str,
        algorithm: MacAlgorithm,
        data: &[u8],
        mac: &[u8],
    ) -> ModuleResult<()> {
        debug!("mac_verify: remote_id: {remote_id}, algorithm: {algorithm:?}");
        kms_mac_verify(&self.kms_rest_client, remote_id, algorithm, data, mac).map_err(Into::into)
    }
}

#[cfg(test)]
mod characterization_tests {
    //! Characterization tests for the `cosmian_pkcs11` backend serial number.

    use cosmian_pkcs11_module::traits::Backend;

    use super::CliBackend;

    #[test]
    fn characterization_token_serial_number_backend_direct_call() {
        // Construct dummy client without network calls to instantiate CliBackend
        let kms_rest_client =
            ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kms_client::KmsClient::new()
                .unwrap();
        let backend = CliBackend {
            kms_rest_client: std::sync::Arc::new(kms_rest_client),
            vendor_id: "cosmian".to_owned(),
        };
        let sn = backend.token_serial_number();

        // The serial number is the package version, truncated to 16 bytes and padded with spaces.
        let version = env!("CARGO_PKG_VERSION").as_bytes();
        let len = version.len().min(16);
        assert_eq!(&sn[..len], &version[..len]);
        assert!(sn[len..].iter().all(|&byte| byte == b' '), "{sn:?}");
    }
}
