use std::{borrow::Cow, collections::HashSet};

#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::State;
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::reexport::cosmian_cover_crypt::api::Covercrypt;
use cosmian_kms_server_database::{
    DbError,
    reexport::{
        cosmian_kmip::{
            kmip_0::kmip_types::{ErrorReason, SecretDataType},
            kmip_2_1::{
                extra::tagging::{SYSTEM_TAG_DSA, SYSTEM_TAG_SECRET_DATA},
                kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
                kmip_objects::{Object, SecretData},
                kmip_operations::Create,
                kmip_types::{CryptographicAlgorithm, KeyFormatType},
                requests::create_symmetric_key_kmip_object,
            },
            time_normalize,
        },
        cosmian_kms_crypto::crypto::symmetric::symmetric_ciphers::AES_256_GCM_KEY_LENGTH,
        cosmian_kms_interfaces::{AtomicOperation, CryptoOracle, ObjectWithMetadata},
    },
};
use cosmian_logger::{debug, trace};
use zeroize::Zeroizing;

#[cfg(feature = "non-fips")]
use crate::core::cover_crypt::create_user_decryption_key;
#[cfg(not(feature = "non-fips"))]
use crate::core::operations::chacha20_not_in_fips;
use crate::{
    core::{
        KMS, ObjectHandle,
        wrapping::{authorize_stored_unwrap, unwrap_stored_object},
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

impl KMS {
    /// Fallible variant of [`KMS::update_tags`] that receives each fresh `ObjectWithMetadata`
    /// snapshot inside the CAS retry loop and can reject stale preconditions or return domain errors.
    pub(crate) async fn try_update_tags<F>(
        &self,
        uid: &str,
        mut edit: F,
    ) -> KResult<Option<HashSet<String>>>
    where
        F: FnMut(&ObjectWithMetadata, &mut HashSet<String>) -> KResult<bool>,
    {
        const MAX_ATTEMPTS: usize = 5;
        // The HSM store writes tags into `CKA_LABEL` only when the key is created and its
        // `update_object` stores nothing: accepting the edit would report tags never saved.
        if ObjectHandle::from(uid).is_hsm() {
            return Err(KmsError::NotSupported(format!(
                "the tags of HSM-managed key {uid} are set when the key is created and cannot \
                 be changed"
            )));
        }
        for _attempt in 0..MAX_ATTEMPTS {
            let Some(owm) = self.database.retrieve_object(uid).await? else {
                return Ok(None);
            };
            let mut tags = self.database.retrieve_tags(uid).await?;
            if !edit(&owm, &mut tags)? {
                return Ok(Some(tags));
            }
            let now = time_normalize()?;
            let mut attributes = owm.attributes().clone();
            attributes.set_tags(self.vendor_id(), &tags)?;
            attributes.last_change_date = Some(now);
            let mut object = owm.object().clone();
            if let Ok(object_attributes) = object.attributes_mut() {
                object_attributes.set_tags(self.vendor_id(), &tags)?;
                object_attributes.last_change_date = Some(now);
            }
            let operation = match owm.version() {
                Some(version) => AtomicOperation::UpdateObjectIfVersion((
                    uid.to_owned(),
                    object,
                    attributes,
                    Some(tags.clone()),
                    version,
                )),
                None => AtomicOperation::UpdateObject((
                    uid.to_owned(),
                    object,
                    attributes,
                    Some(tags.clone()),
                )),
            };
            match self.database.atomic(owm.owner_id(), &[operation]).await {
                Ok(_) => return Ok(Some(tags)),
                Err(DbError::Conflict(_)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(KmsError::Conflict(format!(
            "tags of object {uid} kept changing concurrently; retry the request"
        )))
    }

    /// Apply `edit` to the DB tag set of `uid` with an optimistic, version-checked write, so a
    /// concurrent writer (a REST tag edit, a feature stamping a `_` marker) is never erased by a
    /// stale tag snapshot. The JSON tag copy in the attributes is kept in step.
    ///
    /// `edit` returns `true` when it changed the set; it may be called again after a conflict.
    /// Returns the resulting tag set, or `None` when the object does not exist.
    ///
    /// # Errors
    /// `KmsError::NotSupported` for an HSM-managed key, whose tags cannot be changed;
    /// `KmsError::Conflict` when the object keeps changing concurrently; database errors.
    pub(crate) async fn update_tags<F>(
        &self,
        uid: &str,
        mut edit: F,
    ) -> KResult<Option<HashSet<String>>>
    where
        F: FnMut(&mut HashSet<String>) -> bool,
    {
        self.try_update_tags(uid, |_owm, tags| Ok(edit(tags))).await
    }

    pub(crate) fn allowed_dsa_key_sizes_bits() -> Vec<u32> {
        // DSA/DH key-size policy is distinct from RSA.
        // Keep it conservative and aligned with what we can actually generate
        // via OpenSSL in both FIPS and non-FIPS builds.
        //
        // Note: even if RSA allowlists include 4096, DSA/DH do not reliably
        // support 4096 in this implementation.
        vec![2048, 3072]
    }

    /// Unwrap the object (if need be) and return the unwrapped object.
    /// The unwrapped object is cached in memory.
    /// # Arguments
    /// * `uid` - The unique identifier of the object
    /// * `object` - The object to unwrap
    /// * `user` - The user requesting the unwrapped object
    /// * `params` - Extra parameters for the store
    /// # Errors
    /// If the object is not a key object
    pub async fn get_unwrapped(
        &self,
        uid: &str,
        object: &Object,
        user: &UserId,
    ) -> KResult<Object> {
        // Is this an unwrapped key?
        if !object.is_wrapped() {
            // already an unwrapped key
            trace!("Already an unwrapped key");
            return Ok(object.clone());
        }

        // check if we have it in the cache
        if let Some(u) = self.database.unwrapped_cache().peek(uid, object).await? {
            debug!("Unwrapped cache hit");
            if let Some(ref metrics) = self.metrics {
                metrics.record_cache_operation("get", "hit");
            }
            // the cache is shared by all users: authorize this user exactly as on a miss
            Box::pin(authorize_stored_unwrap(object, self, user)).await?;
            return Ok(u);
        }

        // cache miss, try to unwrap
        debug!("Unwrapped cache miss. Calling unwrap");
        if let Some(ref metrics) = self.metrics {
            metrics.record_cache_operation("get", "miss");
        }
        let unwrapped_object = {
            let mut unwrapped_object = object.clone();
            Box::pin(unwrap_stored_object(&mut unwrapped_object, uid, self, user)).await?;
            unwrapped_object
        };

        // update cache if there is one
        self.database
            .unwrapped_cache()
            .insert(uid.to_owned(), object, unwrapped_object.clone())
            .await?;
        if let Some(ref metrics) = self.metrics {
            metrics.record_cache_operation("insert", "ok");
        }

        Ok(unwrapped_object)
    }

    /// `object` as stored, or its unwrapped copy (unwrapped cache, else unwrap, then cache) when
    /// it is wrapped, e.g. by the server `key_encryption_key`: readers that parse key material
    /// need the clear form.
    pub(crate) async fn get_readable<'a>(
        &self,
        uid: &str,
        object: &'a Object,
        user: &UserId,
    ) -> KResult<Cow<'a, Object>> {
        if object.is_wrapped() {
            Ok(Cow::Owned(
                Box::pin(self.get_unwrapped(uid, object, user)).await?,
            ))
        } else {
            Ok(Cow::Borrowed(object))
        }
    }

    /// Create a new symmetric key and the corresponding system tags
    /// The tags will contain the user tags and the following:
    ///  - "_kk"
    ///  - the KMIP cryptographic algorithm in lower case prepended with "_"
    pub(crate) fn create_symmetric_key_and_tags(
        &self,
        request: &Create,
    ) -> KResult<(Option<String>, Object, HashSet<String>)> {
        let vendor_id = self.vendor_id();
        let attributes = &request.attributes;

        // check that the cryptographic algorithm is specified
        let cryptographic_algorithm = &attributes.cryptographic_algorithm.ok_or_else(|| {
            KmsError::InvalidRequest(
                "the cryptographic algorithm must be specified for secret key creation".to_owned(),
            )
        })?;

        if let Some(error) = fips_create_refusal(*cryptographic_algorithm) {
            return Err(error);
        }

        match cryptographic_algorithm {
            CryptographicAlgorithm::AES
            | CryptographicAlgorithm::FPE_FF1
            | CryptographicAlgorithm::ChaCha20
            | CryptographicAlgorithm::ChaCha20Poly1305
            | CryptographicAlgorithm::HMACSHA1
            | CryptographicAlgorithm::HMACSHA224
            | CryptographicAlgorithm::HMACSHA256
            | CryptographicAlgorithm::HMACSHA384
            | CryptographicAlgorithm::HMACSHA512
            | CryptographicAlgorithm::HMACSHA3224
            | CryptographicAlgorithm::HMACSHA3256
            | CryptographicAlgorithm::HMACSHA3384
            | CryptographicAlgorithm::HMACSHA3512
            | CryptographicAlgorithm::SHA3224
            | CryptographicAlgorithm::SHA3256
            | CryptographicAlgorithm::SHA3384
            | CryptographicAlgorithm::SHA3512
            | CryptographicAlgorithm::SHAKE128
            | CryptographicAlgorithm::SHAKE256
            | CryptographicAlgorithm::THREE_DES
            | CryptographicAlgorithm::Camellia
            | CryptographicAlgorithm::ARIA
            | CryptographicAlgorithm::SM4 => {
                match attributes.key_format_type {
                    None | Some(KeyFormatType::TransparentSymmetricKey) => {
                        // determine the key length in bytes
                        let key_len: usize = match cryptographic_algorithm {
                            CryptographicAlgorithm::FPE_FF1 => {
                                let effective_bits = attributes.cryptographic_length.unwrap_or(256);
                                if effective_bits != 256 {
                                    return Err(KmsError::Kmip21Error(
                                        ErrorReason::Invalid_Attribute_Value,
                                        format!(
                                            "unsupported FPE_FF1 cryptographic_length: {effective_bits} (expected 256)"
                                        ),
                                    ));
                                }
                                32
                            }
                            CryptographicAlgorithm::THREE_DES => {
                                // KMIP specifies effective key lengths (112 or 168). Raw bytes include parity bits.
                                let effective_bits = attributes.cryptographic_length.ok_or_else(|| {
                                KmsError::InvalidRequest(
                                    "cryptographic_length must be provided for THREE_DES keys".to_owned(),
                                )
                            })?;
                                if !matches!(effective_bits, 112 | 168) {
                                    return Err(KmsError::Kmip21Error(
                                        ErrorReason::Invalid_Attribute_Value,
                                        format!(
                                            "unsupported THREE_DES cryptographic_length: {effective_bits} (expected 112 or 168)"
                                        ),
                                    ));
                                }
                                let blocks = effective_bits / 56; // 56 effective bits per DES key (7 bits * 8 bytes with parity)
                                usize::try_from(blocks * 8).map_err(|e| {
                                    KmsError::InvalidRequest(format!(
                                        "blocks computation overflow: {e}"
                                    ))
                                })? // bytes including parity bits
                            }
                            _ => {
                                let bits = symmetric_key_bits(
                                    *cryptographic_algorithm,
                                    attributes.cryptographic_length,
                                )?;
                                usize::try_from(bits / 8).map_err(|e| {
                                    KmsError::InvalidRequest(format!(
                                        "key length conversion error: {e}"
                                    ))
                                })?
                            }
                        };

                        let mut symmetric_key = Zeroizing::from(vec![0; key_len]);
                        self.rng
                            .fill_bytes(&mut symmetric_key)
                            .map_err(|e| KmsError::ServerError(format!("KMS RNG failed: {e}")))?;
                        let object = create_symmetric_key_kmip_object(
                            vendor_id,
                            &symmetric_key,
                            attributes,
                        )?;
                        let attributes = object.attributes()?;
                        debug!("Created symmetric key");
                        let mut tags = attributes.get_tags(vendor_id);
                        if *cryptographic_algorithm == CryptographicAlgorithm::FPE_FF1 {
                            tags.insert("fpe-ff1".to_owned());
                        }
                        let uid = attributes
                            .unique_identifier
                            .as_ref()
                            .map(ToString::to_string);
                        // return the object and the tags
                        Ok((uid, object, tags))
                    }
                    Some(other) => Err(KmsError::InvalidRequest(format!(
                        "unable to generate a symmetric key for format: {other}"
                    ))),
                }
            }
            other => Err(KmsError::NotSupported(format!(
                "the creation of secret key for algorithm: {other:?} is not supported"
            ))),
        }
    }

    /// Create a private key and the corresponding system tags
    /// The tags will contain the user tags and the following:
    ///  - "_uk"
    ///  - the KMIP cryptographic algorithm in lower case prepended with "_"
    ///
    /// Only Covercrypt user decryption keys can be created using this function
    #[cfg(not(feature = "non-fips"))]
    pub(crate) fn create_private_key_and_tags(
        &self,
        create_request: &Create,
        owner: &str,
    ) -> impl Future<Output = KResult<(Option<String>, Object, HashSet<String>)>> {
        // Keeps the awaitable signature of the non-fips variant without an `async` body.
        std::future::ready(self.create_private_key_and_tags_sync(create_request, owner))
    }

    /// Synchronous body of the FIPS [`Self::create_private_key_and_tags`].
    #[cfg(not(feature = "non-fips"))]
    fn create_private_key_and_tags_sync(
        &self,
        create_request: &Create,
        _owner: &str,
    ) -> KResult<(Option<String>, Object, HashSet<String>)> {
        trace!("Internal create private key (FIPS build)");
        let attributes = &create_request.attributes;

        let cryptographic_algorithm = &attributes.cryptographic_algorithm.ok_or_else(|| {
            KmsError::InvalidRequest(
                "the cryptographic algorithm must be specified for private key creation".to_owned(),
            )
        })?;

        match cryptographic_algorithm {
            CryptographicAlgorithm::DSA => {
                use cosmian_kms_server_database::reexport::cosmian_kmip::{
                    SafeBigInt,
                    kmip_2_1::{
                        kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
                        kmip_objects::Object,
                        kmip_types::{
                            CryptographicAlgorithm as KmipAlg, KeyFormatType, UniqueIdentifier,
                        },
                    },
                };
                use num_bigint_dig::BigInt;
                use openssl::dsa::Dsa;
                let requested_bits = attributes.cryptographic_length.unwrap_or(3072);
                let allowed = Self::allowed_dsa_key_sizes_bits();
                let requested_bits_u32 = u32::try_from(requested_bits).map_err(|e| {
                    KmsError::NotSupported(format!(
                        "Requested DSA bit length out of range: {requested_bits}: {e}"
                    ))
                })?;
                if !allowed.contains(&requested_bits_u32) {
                    return Err(KmsError::NotSupported(format!(
                        "unsupported DSA cryptographic_length {requested_bits}; allowed: {allowed:?}"
                    )));
                }
                // OpenSSL expects bit length as i32
                let dsa_bits = requested_bits_u32;
                let dsa = Dsa::generate(dsa_bits).map_err(|e| {
                    KmsError::NotSupported(format!(
                        "Failed to generate DSA parameters ({requested_bits} bits): {e}"
                    ))
                })?;

                // Helper closure converting BigNumRef to BigInt (big endian bytes)
                let to_bigint = |bn: &openssl::bn::BigNumRef| -> BigInt {
                    BigInt::from_bytes_be(num_bigint_dig::Sign::Plus, &bn.to_vec())
                };
                let p_vec = dsa.p().to_vec();
                let bit_len = i32::try_from(p_vec.len() * 8)
                    .map_err(|e| KmsError::NotSupported(format!("bit length overflow: {e}")))?;
                let p = Box::new(to_bigint(dsa.p()));
                let q = Box::new(to_bigint(dsa.q()));
                let g = Box::new(to_bigint(dsa.g()));
                let x = Box::new(SafeBigInt::from(to_bigint(dsa.priv_key())));
                if bit_len != requested_bits {
                    return Err(KmsError::InvalidRequest(format!(
                        "requested cryptographic_length {requested_bits} does not match generated length {bit_len}"
                    )));
                }

                let key_material = KeyMaterial::TransparentDSAPrivateKey { p, q, g, x };
                let mut attributes = create_request.attributes.clone();
                attributes.cryptographic_algorithm = Some(CryptographicAlgorithm::DSA);
                attributes.cryptographic_length = Some(requested_bits);
                attributes.key_format_type = Some(KeyFormatType::TransparentDSAPrivateKey);
                let mut tags = attributes.get_tags(self.vendor_id());
                tags.insert(SYSTEM_TAG_DSA.to_owned());
                attributes.set_tags(self.vendor_id(), tags.clone())?;
                if attributes.unique_identifier.is_none() {
                    attributes.unique_identifier = Some(UniqueIdentifier::TextString(
                        uuid::Uuid::new_v4().to_string(),
                    ));
                }
                let key_block = KeyBlock {
                    key_format_type: KeyFormatType::TransparentDSAPrivateKey,
                    key_compression_type: None,
                    key_value: Some(KeyValue::Structure {
                        key_material,
                        attributes: Some(Box::new(attributes.clone())),
                    }),
                    cryptographic_algorithm: Some(KmipAlg::DSA),
                    cryptographic_length: attributes.cryptographic_length,
                    key_wrapping_data: None,
                };
                let object = Object::PrivateKey(cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_objects::PrivateKey { key_block });
                let attributes_view = object.attributes()?;
                let tags = attributes_view.get_tags(self.vendor_id());
                let uid = attributes_view
                    .unique_identifier
                    .as_ref()
                    .map(ToString::to_string);
                Ok((uid, object, tags))
            }
            other => Err(KmsError::NotSupported(format!(
                "the creation of a private key for algorithm: {other:?} is not supported"
            ))),
        }
    }

    /// Create a private key and the corresponding system tags
    /// The tags will contain the user tags and the following:
    ///  - "_uk"
    ///  - the KMIP cryptographic algorithm in lower case prepended with "_"
    ///
    /// Only Covercrypt user decryption keys can be created using this function
    #[cfg(feature = "non-fips")]
    pub(crate) async fn create_private_key_and_tags(
        &self,
        create_request: &Create,
        owner: &UserId,
    ) -> KResult<(Option<String>, Object, HashSet<String>)> {
        trace!("Internal create private key");
        let attributes = &create_request.attributes;

        // check that the cryptographic algorithm is specified
        let cryptographic_algorithm = &attributes.cryptographic_algorithm.ok_or_else(|| {
            KmsError::InvalidRequest(
                "the cryptographic algorithm must be specified for private key creation".to_owned(),
            )
        })?;

        match &cryptographic_algorithm {
            CryptographicAlgorithm::CoverCrypt => {
                let mut object = create_user_decryption_key(
                    self,
                    Covercrypt::default(),
                    create_request,
                    owner,
                    create_request.attributes.sensitive.unwrap_or(false),
                )
                .await?;
                // Update the attributes with state Active
                object.attributes_mut()?.state = Some(State::Active);
                let attributes = object.attributes()?;
                let tags = attributes.get_tags(self.vendor_id());
                let uid = attributes
                    .unique_identifier
                    .as_ref()
                    .map(ToString::to_string);
                Ok((uid, object, tags))
            }
            CryptographicAlgorithm::DSA => {
                let requested_bits = attributes.cryptographic_length.unwrap_or(3072);
                let allowed = Self::allowed_dsa_key_sizes_bits();
                let requested_bits_u32 = u32::try_from(requested_bits).map_err(|e| {
                    KmsError::NotSupported(format!(
                        "Requested DSA bit length out of range: {requested_bits}; error: {e}"
                    ))
                })?;
                if !allowed.contains(&requested_bits_u32) {
                    return Err(KmsError::NotSupported(format!(
                        "unsupported DSA cryptographic_length {requested_bits}; allowed: {allowed:?}"
                    )));
                }
                let dsa_bits = requested_bits_u32;
                let dsa = openssl::dsa::Dsa::generate(dsa_bits).map_err(|e| {
                    KmsError::NotSupported(format!(
                        "Failed to generate DSA parameters ({requested_bits} bits): {e}"
                    ))
                })?;

                let to_bigint = |bn: &openssl::bn::BigNumRef| -> num_bigint_dig::BigInt {
                    num_bigint_dig::BigInt::from_bytes_be(num_bigint_dig::Sign::Plus, &bn.to_vec())
                };
                let p_vec = dsa.p().to_vec();
                let bit_len = i32::try_from(p_vec.len() * 8)
                    .map_err(|e| KmsError::NotSupported(format!("bit length overflow: {e}")))?
                    .to_owned();
                let p = Box::new(to_bigint(dsa.p()));
                let q = Box::new(to_bigint(dsa.q()));
                let g = Box::new(to_bigint(dsa.g()));
                let x = Box::new(
                    cosmian_kms_server_database::reexport::cosmian_kmip::SafeBigInt::from(
                        to_bigint(dsa.priv_key()),
                    ),
                );
                if bit_len != requested_bits {
                    return Err(KmsError::InvalidRequest(format!(
                        "requested cryptographic_length {requested_bits} does not match generated length {bit_len}"
                    )));
                }

                let key_material = cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_data_structures::KeyMaterial::TransparentDSAPrivateKey { p, q, g, x };
                let mut attributes = create_request.attributes.clone();
                attributes.cryptographic_algorithm = Some(CryptographicAlgorithm::DSA);
                attributes.cryptographic_length = Some(requested_bits);
                attributes.key_format_type = Some(
                    cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::KeyFormatType::TransparentDSAPrivateKey,
                );
                let mut tags = attributes.get_tags(self.vendor_id());
                tags.insert(SYSTEM_TAG_DSA.to_owned());
                attributes.set_tags(self.vendor_id(), tags.clone())?;
                if attributes.unique_identifier.is_none() {
                    attributes.unique_identifier = Some(
                        cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::UniqueIdentifier::TextString(
                        uuid::Uuid::new_v4().to_string(),
                    ));
                }
                let key_block = cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_data_structures::KeyBlock {
                    key_format_type: cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::KeyFormatType::TransparentDSAPrivateKey,
                    key_compression_type: None,
                    key_value: Some(cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_data_structures::KeyValue::Structure {
                        key_material,
                        attributes: Some(Box::new(attributes.clone())),
                    }),
                    cryptographic_algorithm: Some(cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::CryptographicAlgorithm::DSA),
                    cryptographic_length: attributes.cryptographic_length,
                    key_wrapping_data: None,
                };
                let object = cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_objects::Object::PrivateKey(cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_objects::PrivateKey { key_block });
                let attributes_view = object.attributes()?;
                let tags = attributes_view.get_tags(self.vendor_id());
                let uid = attributes_view
                    .unique_identifier
                    .as_ref()
                    .map(ToString::to_string);
                Ok((uid, object, tags))
            }
            other => Err(KmsError::NotSupported(format!(
                "the creation of a private key for algorithm: {other:?} is not supported"
            ))),
        }
    }

    /// Create a new secret data and the corresponding system tags
    /// The tags will contain the user tags and the following:
    ///  - "_sd"
    ///  - the KMIP cryptographic algorithm in lower case prepended with "_"
    pub(crate) fn create_secret_data_and_tags(
        &self,
        request: &Create,
    ) -> KResult<(Option<String>, Object, HashSet<String>)> {
        let vendor_id = self.vendor_id();
        let attributes = &request.attributes;
        let mut tags = attributes.get_tags(vendor_id);
        tags.insert(SYSTEM_TAG_SECRET_DATA.to_owned());
        let mut secret_data = Zeroizing::from(vec![0; 32]);
        self.rng
            .fill_bytes(&mut secret_data)
            .map_err(|e| KmsError::ServerError(format!("KMS RNG failed: {e}")))?;
        let object = Object::SecretData(SecretData {
            secret_data_type: SecretDataType::Seed,
            key_block: KeyBlock {
                key_format_type: KeyFormatType::Raw,
                key_compression_type: None,
                key_value: Some(KeyValue::Structure {
                    key_material: KeyMaterial::ByteString(secret_data.into()),
                    attributes: Some(Box::new(attributes.clone())),
                }),
                cryptographic_algorithm: None,
                cryptographic_length: None,
                key_wrapping_data: None,
            },
        });
        let attributes = object.attributes()?;
        debug!("Created secret data");
        // let tags = attributes.get_tags();
        let uid = attributes
            .unique_identifier
            .as_ref()
            .map(ToString::to_string);
        // return the object and the tags
        Ok((uid, object, tags))
    }

    /// Register a crypto oracle for a given key prefix.
    /// The crypto oracle will be used to encrypt/decrypt/sign data using keys with the given prefix.
    /// # Arguments
    /// * `prefix` - The key prefix for which the crypto oracle will be used.
    /// * `oracle` - The crypto oracle to register.
    pub async fn register_crypto_oracle(
        &self,
        prefix: &str,
        oracle: Box<dyn CryptoOracle + Sync + Send>,
    ) {
        let mut oracles = self.crypto_oracles.write().await;
        oracles.insert(prefix.to_owned(), oracle);
    }

    /// Record metrics for a cascading (linked-object) operation.
    ///
    /// Used by `destroy` and `revoke` when they cascade to related keys;
    /// `outcome` is `"success"` or `"error"`.
    pub(crate) fn record_cascading_metrics(
        &self,
        op_name: &str,
        op_start: std::time::Instant,
        user: &UserId,
        outcome: &'static str,
    ) {
        if let Some(metrics) = &self.metrics {
            metrics.record_kmip_operation(op_name, user, outcome);
            metrics.record_kmip_operation_duration(op_name, op_start.elapsed().as_secs_f64());
        }
    }
}

/// Validated length in bits of a new symmetric key, or the algorithm's default when absent.
///
/// Camellia and ARIA: 128, 192 or 256 (default 256). SM4: 128 only (default 128). Any other
/// algorithm: 8 to 8192 bits (default AES-256).
pub(crate) fn symmetric_key_bits(
    algorithm: CryptographicAlgorithm,
    length: Option<i32>,
) -> KResult<i32> {
    // Defend against resource-exhaustion attacks: reject requests for unreasonably large
    // symmetric keys. The largest legitimate key in this server is an AES-256-XTS key at 512
    // bits (two 256-bit halves). We cap at 8192 bits (1 KB) — vastly more than any standard
    // algorithm needs, yet still blocks 128 MB+ DoS requests. Also require a minimum of 8 bits
    // so the key material is non-empty.
    const MAX_SYMMETRIC_KEY_BITS: i32 = 8192;
    const MIN_SYMMETRIC_KEY_BITS: i32 = 8;
    let invalid = |bits: i32, expected: &str| {
        Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Attribute_Value,
            format!("invalid symmetric key length {bits} bits: {expected}"),
        ))
    };
    match algorithm {
        CryptographicAlgorithm::Camellia | CryptographicAlgorithm::ARIA => {
            match length.unwrap_or(256) {
                bits @ (128 | 192 | 256) => Ok(bits),
                bits => invalid(bits, &format!("must be 128, 192 or 256 for {algorithm:?}")),
            }
        }
        CryptographicAlgorithm::SM4 => match length.unwrap_or(128) {
            128 => Ok(128),
            bits => invalid(bits, "must be 128 for SM4"),
        },
        _ => {
            let bits =
                length.unwrap_or_else(|| i32::try_from(AES_256_GCM_KEY_LENGTH * 8).unwrap_or(256));
            if (MIN_SYMMETRIC_KEY_BITS..=MAX_SYMMETRIC_KEY_BITS).contains(&bits) {
                Ok(bits)
            } else {
                invalid(
                    bits,
                    &format!(
                        "must be between {MIN_SYMMETRIC_KEY_BITS} and {MAX_SYMMETRIC_KEY_BITS}"
                    ),
                )
            }
        }
    }
}

/// FPE-FF1, `ChaCha20` and `ChaCha20-Poly1305` are not approved in FIPS mode: refuse creating a
/// key that could never be used, with a clear error.
#[cfg(not(feature = "non-fips"))]
pub(crate) fn fips_create_refusal(algorithm: CryptographicAlgorithm) -> Option<KmsError> {
    match algorithm {
        CryptographicAlgorithm::FPE_FF1 => Some(KmsError::NotSupported(
            "FPE_FF1 key creation is not supported in FIPS mode".to_owned(),
        )),
        CryptographicAlgorithm::ChaCha20 => Some(chacha20_not_in_fips()),
        CryptographicAlgorithm::ChaCha20Poly1305 => Some(KmsError::Kmip21Error(
            ErrorReason::Unsupported_Cryptographic_Parameters,
            "ChaCha20-Poly1305 is not available in FIPS mode".to_owned(),
        )),
        CryptographicAlgorithm::Camellia
        | CryptographicAlgorithm::ARIA
        | CryptographicAlgorithm::SM4 => Some(KmsError::NotSupported(format!(
            "{algorithm:?} is not available in FIPS mode"
        ))),
        _ => None,
    }
}

/// Every symmetric algorithm may be created in a non-FIPS build.
#[cfg(feature = "non-fips")]
pub(crate) const fn fips_create_refusal(_algorithm: CryptographicAlgorithm) -> Option<KmsError> {
    None
}

#[cfg(test)]
#[cfg(not(feature = "non-fips"))]
mod fips_tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::ErrorReason,
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_types::CryptographicAlgorithm,
            requests::symmetric_key_create_request,
        },
    };

    use crate::{error::KmsError, middlewares::UserId, tests::test_utils::test_kms};

    #[tokio::test]
    async fn test_fips_create_chacha20_refused() {
        let kms = test_kms().await.unwrap();
        for (algorithm, expected) in [
            (
                CryptographicAlgorithm::ChaCha20,
                "ChaCha20 is not available in FIPS mode",
            ),
            (
                CryptographicAlgorithm::ChaCha20Poly1305,
                "ChaCha20-Poly1305 is not available in FIPS mode",
            ),
        ] {
            let create = symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                algorithm,
                EMPTY_TAGS,
                false,
                None,
            )
            .unwrap();
            match kms.create(create, &UserId::from("user")).await {
                Err(KmsError::Kmip21Error(
                    ErrorReason::Unsupported_Cryptographic_Parameters,
                    message,
                )) => assert_eq!(message, expected),
                other => panic!("expected Unsupported_Cryptographic_Parameters, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn test_fips_create_camellia_aria_sm4_refused() {
        let kms = test_kms().await.unwrap();
        for algorithm in [
            CryptographicAlgorithm::Camellia,
            CryptographicAlgorithm::ARIA,
            CryptographicAlgorithm::SM4,
        ] {
            let create = symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                128,
                algorithm,
                EMPTY_TAGS,
                false,
                None,
            )
            .unwrap();
            // NotSupported is reported as Feature_Not_Supported
            match kms.create(create, &UserId::from("user")).await {
                Err(KmsError::NotSupported(message)) => {
                    assert_eq!(
                        message,
                        format!("{algorithm:?} is not available in FIPS mode")
                    );
                }
                other => panic!("expected NotSupported, got {other:?}"),
            }
        }
    }
}

#[cfg(test)]
#[cfg(feature = "non-fips")]
mod non_fips_tests {
    use CryptographicAlgorithm::{ARIA, Camellia, SM4};
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::{BlockCipherMode, ErrorReason},
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_operations::{Decrypt, Encrypt, Get, GetAttributes},
            kmip_types::{CryptographicAlgorithm, CryptographicParameters, UniqueIdentifier},
            requests::symmetric_key_create_request,
        },
    };

    use super::symmetric_key_bits;
    use crate::{core::KMS, error::KmsError, middlewares::UserId, tests::test_utils::test_kms};

    /// Create a key; `None` removes the Cryptographic Length to test the default.
    async fn create(
        kms: &KMS,
        user: &UserId,
        algorithm: CryptographicAlgorithm,
        bits: Option<usize>,
    ) -> Result<UniqueIdentifier, KmsError> {
        let mut request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            bits.unwrap_or(128),
            algorithm,
            EMPTY_TAGS,
            false,
            None,
        )
        .unwrap();
        if bits.is_none() {
            request.attributes.cryptographic_length = None;
        }
        Ok(kms.create(request, user).await?.unique_identifier)
    }

    fn params(mode: BlockCipherMode) -> CryptographicParameters {
        CryptographicParameters {
            block_cipher_mode: Some(mode),
            ..CryptographicParameters::default()
        }
    }

    fn encrypt(uid: &UniqueIdentifier, mode: Option<BlockCipherMode>) -> Encrypt {
        Encrypt {
            unique_identifier: Some(uid.clone()),
            cryptographic_parameters: mode.map(params),
            data: Some(b"some plaintext not block aligned".to_vec().into()),
            ..Encrypt::default()
        }
    }

    #[test]
    fn test_symmetric_key_bits() {
        for (alg, len, expected) in [
            (Camellia, None, 256),
            (ARIA, None, 256),
            (SM4, None, 128),
            (Camellia, Some(128), 128),
            (Camellia, Some(192), 192),
            (ARIA, Some(256), 256),
            (SM4, Some(128), 128),
            (CryptographicAlgorithm::AES, None, 256),
            (CryptographicAlgorithm::AES, Some(8192), 8192),
        ] {
            assert_eq!(
                symmetric_key_bits(alg, len).unwrap(),
                expected,
                "{alg:?} {len:?}"
            );
        }
        for (alg, len) in [
            (Camellia, 0),
            (Camellia, -8),
            (ARIA, 64),
            (ARIA, 512),
            (SM4, 256),
            (SM4, 192),
            (CryptographicAlgorithm::AES, 0),
            (CryptographicAlgorithm::AES, 8200),
        ] {
            assert!(
                matches!(
                    symmetric_key_bits(alg, Some(len)),
                    Err(KmsError::Kmip21Error(
                        ErrorReason::Invalid_Attribute_Value,
                        _
                    ))
                ),
                "{alg:?} {len}"
            );
        }
    }

    #[tokio::test]
    async fn test_create_get_camellia_aria_sm4() {
        let kms = test_kms().await.unwrap();
        let user = UserId::from("user");
        for (alg, bits, expected) in [
            (Camellia, Some(128), 128),
            (Camellia, Some(192), 192),
            (Camellia, Some(256), 256),
            (Camellia, None, 256),
            (ARIA, Some(128), 128),
            (ARIA, Some(192), 192),
            (ARIA, Some(256), 256),
            (ARIA, None, 256),
            (SM4, Some(128), 128),
            (SM4, None, 128),
        ] {
            let uid = create(&kms, &user, alg, bits).await.unwrap();
            let get = kms
                .get(Get::from(uid.to_string().as_str()), &user)
                .await
                .unwrap();
            let key_len = get.object.key_block().unwrap().key_bytes().unwrap().len();
            assert_eq!(key_len * 8, expected, "{alg:?} {bits:?}");
            let attributes = kms
                .get_attributes(
                    GetAttributes {
                        unique_identifier: Some(uid),
                        attribute_reference: None,
                    },
                    &user,
                )
                .await
                .unwrap()
                .attributes;
            assert_eq!(attributes.cryptographic_algorithm, Some(alg));
            assert_eq!(
                attributes.cryptographic_length,
                Some(i32::try_from(expected).unwrap())
            );
        }
        for (alg, bits) in [(Camellia, 64), (ARIA, 512), (SM4, 256)] {
            assert!(matches!(
                create(&kms, &user, alg, Some(bits)).await,
                Err(KmsError::Kmip21Error(
                    ErrorReason::Invalid_Attribute_Value,
                    _
                ))
            ));
        }
    }

    #[tokio::test]
    async fn test_encrypt_decrypt_camellia_aria_sm4() {
        let kms = test_kms().await.unwrap();
        let user = UserId::from("user");
        for (alg, bits, mode, tag_len) in [
            (Camellia, 128, None, 0),
            (Camellia, 192, Some(BlockCipherMode::CBC), 0),
            (Camellia, 256, None, 0),
            (ARIA, 128, None, 16),
            (ARIA, 192, Some(BlockCipherMode::GCM), 16),
            (ARIA, 256, Some(BlockCipherMode::CBC), 0),
            (SM4, 128, None, 0),
            (SM4, 128, Some(BlockCipherMode::CBC), 0),
        ] {
            let uid = create(&kms, &user, alg, Some(bits)).await.unwrap();
            let response = kms.encrypt(encrypt(&uid, mode), &user).await.unwrap();
            let tag = response.authenticated_encryption_tag;
            assert_eq!(
                tag.as_ref().map_or(0, |t| t.len()),
                tag_len,
                "{alg:?} {mode:?}"
            );
            let mut request = Decrypt {
                unique_identifier: Some(uid),
                cryptographic_parameters: mode.map(params),
                data: response.data.map(|d| d.to_vec()),
                i_v_counter_nonce: response.i_v_counter_nonce,
                authenticated_encryption_tag: tag,
                ..Decrypt::default()
            };
            let decrypted = kms.decrypt(request.clone(), &user).await.unwrap();
            assert_eq!(
                decrypted.data.unwrap().as_slice(),
                b"some plaintext not block aligned".as_slice()
            );
            if let Some(tag) = request.authenticated_encryption_tag.take() {
                let mut tampered = tag.to_vec();
                tampered[0] ^= 1;
                request.authenticated_encryption_tag = Some(tampered.into());
                kms.decrypt(request, &user).await.unwrap_err();
            }
        }
        // modes outside the supported set are refused
        for (alg, bits, mode) in [
            (Camellia, 256, BlockCipherMode::GCM),
            (ARIA, 256, BlockCipherMode::XTS),
            (SM4, 128, BlockCipherMode::GCM),
            (SM4, 128, BlockCipherMode::ECB),
        ] {
            let uid = create(&kms, &user, alg, Some(bits)).await.unwrap();
            kms.encrypt(encrypt(&uid, Some(mode)), &user)
                .await
                .unwrap_err();
        }
        // a key of these algorithms is never used with another cipher (e.g. a client's AES default)
        for (alg, bits, other) in [
            (Camellia, 256, CryptographicAlgorithm::AES),
            (ARIA, 128, CryptographicAlgorithm::Camellia),
            (SM4, 128, CryptographicAlgorithm::AES),
        ] {
            let uid = create(&kms, &user, alg, Some(bits)).await.unwrap();
            let cryptographic_parameters = Some(CryptographicParameters {
                cryptographic_algorithm: Some(other),
                block_cipher_mode: Some(BlockCipherMode::CBC),
                ..CryptographicParameters::default()
            });
            let mut request = encrypt(&uid, None);
            request
                .cryptographic_parameters
                .clone_from(&cryptographic_parameters);
            let err = kms.encrypt(request, &user).await.unwrap_err();
            assert!(
                matches!(
                    err,
                    KmsError::Kmip21Error(ErrorReason::Bad_Cryptographic_Parameters, _)
                ),
                "{alg:?} encrypt as {other:?}: {err}"
            );
            let err = kms
                .decrypt(
                    Decrypt {
                        unique_identifier: Some(uid),
                        cryptographic_parameters,
                        data: Some(vec![0; 32]),
                        i_v_counter_nonce: Some(vec![0; 16].into()),
                        ..Decrypt::default()
                    },
                    &user,
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    KmsError::Kmip21Error(ErrorReason::Bad_Cryptographic_Parameters, _)
                ),
                "{alg:?} decrypt as {other:?}: {err}"
            );
        }
    }
}
