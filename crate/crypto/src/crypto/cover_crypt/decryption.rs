use cosmian_cover_crypt::{Error, UserSecretKey, XEnc, api::Covercrypt, traits::KemAc};
use cosmian_crypto_core::{
    Aes256Gcm, Dem, FixedSizeCBytes, Instantiable, Nonce, SymmetricKey,
    bytes_ser_de::{Deserializer, Serializable},
};
use cosmian_kmip::{
    LenDisplay,
    kmip_2_1::{
        kmip_objects::Object,
        kmip_operations::{Decrypt, DecryptResponse},
        kmip_types::UniqueIdentifier,
    },
};
use cosmian_logger::{debug, trace};
use zeroize::Zeroizing;

use super::user_key::unwrap_user_decryption_key_object;
use crate::{
    crypto::DecryptionSystem,
    error::{CryptoError, result::CryptoResult},
};

/// Decrypt a single block of data encrypted using an hybrid encryption mode
/// Cannot be used as a stream decipher
pub struct CovercryptDecryption {
    cover_crypt: Covercrypt,
    usk_uid: String,
    usk_bytes: Zeroizing<Vec<u8>>,
    /// Number of encapsulations opened so far (tests assert it is one per bulk request).
    #[cfg(test)]
    decaps_count: std::cell::Cell<usize>,
}

impl CovercryptDecryption {
    pub fn instantiate(
        cover_crypt: Covercrypt,
        user_decryption_key_uid: &str,
        user_decryption_key: &Object,
    ) -> Result<Self, CryptoError> {
        trace!("instantiate entering");

        let (user_decryption_key_bytes, _attributes) =
            unwrap_user_decryption_key_object(user_decryption_key)?;

        debug!(
            "Instantiated hybrid CoverCrypt decipher for user decryption key id: \
             {user_decryption_key_uid}"
        );

        Ok(Self {
            cover_crypt,
            usk_uid: user_decryption_key_uid.into(),
            usk_bytes: user_decryption_key_bytes,
            #[cfg(test)]
            decaps_count: std::cell::Cell::default(),
        })
    }

    fn usk(&self) -> CryptoResult<UserSecretKey> {
        UserSecretKey::deserialize(&self.usk_bytes).map_err(|e| {
            CryptoError::Kmip(format!(
                "cover crypt decrypt: failed recovering the user key: {e}"
            ))
        })
    }

    /// Open the encapsulation (EH) prefixing `ctx` with `usk`.
    ///
    /// Returns the AEAD key, the EH bytes and the remaining AEAD payload.
    fn open_encapsulation<'a>(
        &self,
        usk: &UserSecretKey,
        ctx: &'a [u8],
    ) -> CryptoResult<(SymmetricKey<{ Aes256Gcm::KEY_LENGTH }>, &'a [u8], &'a [u8])> {
        let mut de = Deserializer::new(ctx);
        let enc = XEnc::read(&mut de)?;
        trace!("encrypted_header parsed");
        let eh_len = ctx.len().saturating_sub(de.value().len());
        let (eh, payload) = ctx
            .split_at_checked(eh_len)
            .ok_or_else(|| CryptoError::Default("invalid encapsulation length".to_owned()))?;

        #[cfg(test)]
        self.decaps_count.set(self.decaps_count.get() + 1);
        let seed = self.cover_crypt.decaps(usk, &enc)?.ok_or_else(|| {
            Error::OperationNotPermitted("insufficient rights to open encapsulation".to_owned())
        })?;
        let key = SymmetricKey::derive(&seed, b"Covercrypt AEAD key")?;
        Ok((key, eh, payload))
    }

    fn single_decrypt(
        &self,
        encrypted_bytes: &[u8],
        ad: Option<&[u8]>,
        usk: &UserSecretKey,
    ) -> CryptoResult<Zeroizing<Vec<u8>>> {
        trace!("decrypt: ad: {}", ad.len_display());
        trace!("encrypted_bytes len: {}", encrypted_bytes.len());

        let (key, eh, payload) = self.open_encapsulation(usk, encrypted_bytes)?;
        let ptx = aead_decrypt(&key, payload, ad)?;

        debug!(
            "Decrypted data with user key {} of len (Plain/Enc): {}/{}",
            &self.usk_uid,
            ptx.len(),
            eh.len(),
        );

        Ok(ptx)
    }

    /// Decrypt several ciphertexts, each made of an encapsulation (EH) followed by its AEAD
    /// payload, as produced by a bulk encryption (the same EH prefixes every item).
    ///
    /// An item starting with the same EH as the previous one reuses its already opened key:
    /// the encapsulation is opened once per run of consecutive items sharing an EH (once in total
    /// for a bulk encryption, whose items all share one EH).
    /// Each item stays decryptable on its own.
    ///
    /// # Errors
    /// The user key is unusable, or an item cannot be decapsulated or decrypted.
    pub fn decrypt_bulk(
        &self,
        ciphertexts: &[Zeroizing<Vec<u8>>],
        ad: Option<&[u8]>,
    ) -> CryptoResult<Vec<Zeroizing<Vec<u8>>>> {
        let usk = self.usk()?;
        let mut opened: Option<(&[u8], SymmetricKey<{ Aes256Gcm::KEY_LENGTH }>)> = None;
        let mut plaintexts = Vec::with_capacity(ciphertexts.len());
        for ctx in ciphertexts {
            let (eh, key) = match opened.take() {
                Some((eh, key)) if ctx.starts_with(eh) => (eh, key),
                _ => {
                    let (key, eh, _) = self.open_encapsulation(&usk, ctx)?;
                    (eh, key)
                }
            };
            let payload = ctx.get(eh.len()..).unwrap_or_default();
            plaintexts.push(aead_decrypt(&key, payload, ad)?);
            opened = Some((eh, key));
        }
        Ok(plaintexts)
    }
}

impl DecryptionSystem for CovercryptDecryption {
    fn decrypt(&self, request: &Decrypt) -> Result<DecryptResponse, CryptoError> {
        let usk = self.usk()?;

        let ctx = request.data.as_ref().ok_or_else(|| {
            CryptoError::Kmip("The decryption request should contain encrypted data".to_owned())
        })?;

        let ptx = self.single_decrypt(
            ctx.as_slice(),
            request
                .authenticated_encryption_additional_data
                .as_deref()
                .map(Vec::as_slice),
            &usk,
        )?;

        Ok(DecryptResponse {
            unique_identifier: UniqueIdentifier::TextString(self.usk_uid.clone()),
            data: Some(ptx.into()),
            correlation_value: None,
        })
    }
}

fn aead_decrypt(
    key: &SymmetricKey<{ Aes256Gcm::KEY_LENGTH }>,
    ctx: &[u8],
    ad: Option<&[u8]>,
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    let (nonce, ciphertext) = ctx
        .split_at_checked(Aes256Gcm::NONCE_LENGTH)
        .ok_or_else(|| CryptoError::Default("encrypted block too short".to_owned()))?;
    let nonce = Nonce::try_from_slice(nonce)?;
    Aes256Gcm::new(key)
        .decrypt(&nonce, ciphertext, ad)
        .map(Zeroizing::new)
        .map_err(CryptoError::from)
}
#[cfg(test)]
mod characterization_tests {
    use cosmian_crypto_core::{Aes256Gcm, Dem, FixedSizeCBytes, Instantiable, Nonce, SymmetricKey};

    use super::aead_decrypt;

    #[test]
    fn characterization_aead_decrypt_short_block_error() {
        let key_bytes = [0x42_u8; 32];
        let key = SymmetricKey::<32>::try_from_slice(&key_bytes).unwrap();
        let short_ctx = [0x11_u8; 11]; // Aes256Gcm::NONCE_LENGTH is 12

        let result = aead_decrypt(&key, &short_ctx, None);
        let err = result.unwrap_err();
        assert_eq!(err.to_string(), "encrypted block too short");
    }

    #[test]
    fn characterization_aead_decrypt_valid_block() {
        let key_bytes = [0x42_u8; 32];
        let key = SymmetricKey::<32>::try_from_slice(&key_bytes).unwrap();
        let nonce_bytes = [0x01_u8; 12];
        let nonce = Nonce::try_from_slice(&nonce_bytes).unwrap();
        let pt = b"characterization test for cover_crypt aead";

        let ct = Aes256Gcm::new(&key)
            .encrypt(&nonce, pt.as_slice(), None)
            .unwrap();
        let mut full_ctx = Vec::new();
        full_ctx.extend_from_slice(&nonce_bytes);
        full_ctx.extend_from_slice(&ct);

        let decrypted = aead_decrypt(&key, &full_ctx, None).unwrap();
        assert_eq!(decrypted.as_slice(), pt.as_slice());
    }
}

#[cfg(test)]
mod bulk_tests {
    use cosmian_cover_crypt::{MasterSecretKey, api::Covercrypt};
    use cosmian_crypto_core::bytes_ser_de::Serializable;
    use cosmian_kmip::kmip_2_1::{
        extra::{BulkData, tagging::EMPTY_TAGS},
        kmip_attributes::Attributes,
        requests::{decrypt_request, encrypt_request},
    };
    use cosmian_kms_client_utils::cover_crypt_utils::build_create_covercrypt_master_keypair_request;
    use zeroize::Zeroizing;

    use super::CovercryptDecryption;
    use crate::crypto::{
        DecryptionSystem, EncryptionSystem, KeyPair, KeyPairIdentity,
        cover_crypt::{
            encryption::CoverCryptEncryption, master_keys::create_master_keypair,
            user_key::UserDecryptionKeysHandler,
        },
    };

    const VENDOR: &str = "cosmian";
    const ACCESS_STRUCTURE: &str = r#"{"Security Level::<":["Protected","Confidential","Top Secret::+"],"Department":["RnD","HR","MKG","FIN"]}"#;
    const POLICY: &str = "Security Level::Confidential && Department::MKG";
    const AD: &[u8] = b"bulk-ad";

    struct Fixture {
        cover_crypt: Covercrypt,
        encryption: CoverCryptEncryption,
        msk: MasterSecretKey,
    }

    impl Fixture {
        fn new() -> Self {
            let cover_crypt = Covercrypt::default();
            let request = build_create_covercrypt_master_keypair_request(
                VENDOR,
                ACCESS_STRUCTURE,
                EMPTY_TAGS,
                false,
                None,
            )
            .unwrap();
            let KeyPair((msk_object, mpk_object)) = create_master_keypair(
                KeyPairIdentity {
                    vendor_id: VENDOR,
                    private_key_uid: "msk",
                    public_key_uid: "mpk",
                    common_attributes: request.common_attributes.unwrap(),
                    private_key_attributes: None,
                    public_key_attributes: None,
                },
                &cover_crypt,
                false,
            )
            .unwrap();
            let (msk_bytes, _) = msk_object
                .key_block()
                .unwrap()
                .key_bytes_and_attributes()
                .unwrap();
            Self {
                encryption: CoverCryptEncryption::instantiate(
                    cover_crypt.clone(),
                    "mpk",
                    &mpk_object,
                )
                .unwrap(),
                msk: MasterSecretKey::deserialize(&msk_bytes).unwrap(),
                cover_crypt,
            }
        }

        fn decryption(&mut self, access_policy: &str) -> CovercryptDecryption {
            let usk = UserDecryptionKeysHandler::instantiate(&self.cover_crypt, &mut self.msk)
                .create_usk_object(VENDOR, access_policy, &Attributes::default(), "msk")
                .unwrap();
            CovercryptDecryption::instantiate(self.cover_crypt.clone(), "usk", &usk).unwrap()
        }

        /// Encrypt `plaintexts` in one bulk request: the bulk is the ciphertext list.
        fn bulk_encrypt(&self, plaintexts: &[&[u8]]) -> Vec<Zeroizing<Vec<u8>>> {
            let bulk = BulkData::from(plaintexts.iter().map(|p| p.to_vec()).collect::<Vec<_>>());
            let request = encrypt_request(
                "mpk",
                Some(POLICY.to_owned()),
                bulk.serialize().unwrap().to_vec(),
                None,
                Some(AD.to_vec()),
                None,
            )
            .unwrap();
            let response = self.encryption.encrypt(&request).unwrap();
            BulkData::deserialize(&response.data.unwrap())
                .unwrap()
                .into()
        }
    }

    fn decrypt_one(decryption: &CovercryptDecryption, ctx: &[u8]) -> Vec<u8> {
        let request = decrypt_request("usk", None, ctx.to_vec(), None, Some(AD.to_vec()), None);
        decryption.decrypt(&request).unwrap().data.unwrap().to_vec()
    }

    #[test]
    fn bulk_decrypt_opens_the_encapsulation_once() {
        let mut fixture = Fixture::new();
        let plaintexts: [&[u8]; 5] = [b"zero", b"one", b"", b"three", &[7_u8; 4096]];
        let ciphertexts = fixture.bulk_encrypt(&plaintexts);
        let decryption = fixture.decryption("Department::MKG && Security Level::Top Secret");

        let decrypted = decryption.decrypt_bulk(&ciphertexts, Some(AD)).unwrap();

        assert_eq!(decrypted.len(), plaintexts.len());
        for (decrypted, expected) in decrypted.iter().zip(plaintexts) {
            assert_eq!(decrypted.as_slice(), expected);
        }
        // one decapsulation for the whole request, not one per chunk
        assert_eq!(decryption.decaps_count.get(), 1);
    }

    #[test]
    fn bulk_items_are_decryptable_alone_with_the_shared_encapsulation() {
        let mut fixture = Fixture::new();
        let ciphertexts = fixture.bulk_encrypt(&[b"alpha", b"beta"]);
        let decryption = fixture.decryption("Department::MKG && Security Level::Top Secret");

        assert_eq!(decrypt_one(&decryption, &ciphertexts[0]), b"alpha");
        assert_eq!(decrypt_one(&decryption, &ciphertexts[1]), b"beta");
    }

    #[test]
    fn bulk_decrypt_reopens_only_when_the_encapsulation_changes() {
        let mut fixture = Fixture::new();
        let mut ciphertexts = fixture.bulk_encrypt(&[b"a1", b"a2"]);
        ciphertexts.extend(fixture.bulk_encrypt(&[b"b1", b"b2"]));
        let decryption = fixture.decryption("Department::MKG && Security Level::Top Secret");

        let decrypted = decryption.decrypt_bulk(&ciphertexts, Some(AD)).unwrap();

        let decrypted: Vec<&[u8]> = decrypted.iter().map(|p| p.as_slice()).collect();
        let expected: [&[u8]; 4] = [b"a1", b"a2", b"b1", b"b2"];
        assert_eq!(decrypted, expected);
        assert_eq!(decryption.decaps_count.get(), 2);
    }

    #[test]
    fn bulk_decrypt_rejects_insufficient_rights_and_wrong_ad() {
        let mut fixture = Fixture::new();
        let ciphertexts = fixture.bulk_encrypt(&[b"secret", b"data"]);

        let ko = fixture.decryption("Department::FIN && Security Level::Top Secret");
        ko.decrypt_bulk(&ciphertexts, Some(AD)).unwrap_err();

        let ok = fixture.decryption("Department::MKG && Security Level::Top Secret");
        ok.decrypt_bulk(&ciphertexts, Some(b"other-ad"))
            .unwrap_err();
        ok.decrypt_bulk(&ciphertexts, None).unwrap_err();
    }

    #[test]
    fn bulk_decrypt_rejects_a_truncated_item() {
        let mut fixture = Fixture::new();
        let mut ciphertexts = fixture.bulk_encrypt(&[b"secret", b"data"]);
        let truncated = ciphertexts[1].len() - 1;
        ciphertexts[1].truncate(truncated);
        let decryption = fixture.decryption("Department::MKG && Security Level::Top Secret");

        decryption.decrypt_bulk(&ciphertexts, Some(AD)).unwrap_err();
    }
}
