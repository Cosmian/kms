use cosmian_cover_crypt::{AccessPolicy, MasterPublicKey, api::Covercrypt, traits::KemAc};
use cosmian_crypto_core::{
    Aes256Gcm, Dem, Instantiable, Nonce, RandomFixedSizeCBytes, SymmetricKey,
    bytes_ser_de::Serializable, reexport::zeroize::Zeroizing,
};
use cosmian_kmip::{
    DataToEncrypt, LenDisplay,
    kmip_2_1::{
        extra::BulkData,
        kmip_objects::Object,
        kmip_operations::{Encrypt, EncryptResponse},
        kmip_types::UniqueIdentifier,
    },
};
use cosmian_logger::{debug, trace};

use crate::{crypto::EncryptionSystem, error::CryptoError};

/// Encrypt a single block of data using a KEM-DEM cryptosystem
/// Cannot be used as a stream cipher
pub struct CoverCryptEncryption {
    cover_crypt: Covercrypt,
    public_key_uid: String,
    public_key_bytes: Zeroizing<Vec<u8>>,
}

impl CoverCryptEncryption {
    pub fn instantiate(
        cover_crypt: Covercrypt,
        public_key_uid: &str,
        public_key: &Object,
    ) -> Result<Self, CryptoError> {
        let (public_key_bytes, _) = public_key.key_block()?.key_bytes_and_attributes()?;

        trace!("Instantiated hybrid Covercrypt encipher for public key id: {public_key_uid}");

        Ok(Self {
            cover_crypt,
            public_key_uid: public_key_uid.into(),
            public_key_bytes,
        })
    }

    /// Encrypt several plaintexts under a single encapsulation (one `encaps` per request).
    ///
    /// Each ciphertext is `EH || nonce || ciphertext || tag`, exactly as in a single
    /// encryption, so every item can be decrypted on its own. The ciphertexts are returned
    /// as a generic serialized `BulkData`; decryption opens the shared EH only once.
    fn bulk_encrypt(
        &self,
        mpk: &MasterPublicKey,
        ptxs: &BulkData,
        ad: Option<&[u8]>,
        ap: &AccessPolicy,
    ) -> Result<Vec<u8>, CryptoError> {
        let (seed, enc) = self.cover_crypt.encaps(mpk, ap)?;
        let key = SymmetricKey::derive(&seed, b"Covercrypt AEAD key")?;
        let enc = enc.serialize()?;

        trace!("encryption_policy: {ap:?}",);

        let ctxs = ptxs
            .iter()
            .map(|ptx| {
                let ctx = self.aead_encrypt(&key, ptx, ad)?;
                Ok(Zeroizing::new([&**enc, &ctx].concat()))
            })
            .collect::<Result<Vec<_>, CryptoError>>()?;
        // ciphertexts are not secret: move the buffer out instead of copying it
        let mut serialized = BulkData::new(ctxs).serialize()?;
        Ok(std::mem::take(&mut *serialized))
    }

    fn single_encrypt(
        &self,
        mpk: &MasterPublicKey,
        ptx: &[u8],
        ad: Option<&[u8]>,
        ap: &AccessPolicy,
    ) -> Result<Vec<u8>, CryptoError> {
        let (seed, enc) = self.cover_crypt.encaps(mpk, ap)?;
        let key = SymmetricKey::derive(&seed, b"Covercrypt AEAD key")?;
        let enc = enc.serialize()?;
        trace!("encryption_policy: {ap:?}",);
        let ctx = self.aead_encrypt(&key, ptx, ad)?;
        Ok([&**enc, &ctx].concat())
    }

    fn aead_encrypt(
        &self,
        key: &SymmetricKey<{ Aes256Gcm::KEY_LENGTH }>,
        ptx: &[u8],
        ad: Option<&[u8]>,
    ) -> Result<Vec<u8>, CryptoError> {
        let nonce = Nonce::new(&mut *self.cover_crypt.rng());
        let ctx = Aes256Gcm::new(key).encrypt(&nonce, ptx, ad)?;
        let res = [&nonce.0, &*ctx].concat();
        debug!(
            "Encrypted data with auth data {}, len (Plain/Enc): {}/{}",
            ad.len_display(),
            ptx.len(),
            res.len(),
        );
        Ok(res)
    }
}

impl EncryptionSystem for CoverCryptEncryption {
    fn encrypt(&self, request: &Encrypt) -> Result<EncryptResponse, CryptoError> {
        let ad = request
            .authenticated_encryption_additional_data
            .as_deref()
            .map(Vec::as_slice);

        trace!(
            "authenticated_encryption_additional_data: {}",
            ad.len_display()
        );

        let encrypted_data =
            request
                .data
                .as_deref()
                .map(|data| -> Result<_, _> {
                    let ptx = DataToEncrypt::try_from_bytes(data)?;
                    let mpk = MasterPublicKey::deserialize(self.public_key_bytes.as_slice())
                        .map_err(|e| {
                            CryptoError::Kmip(format!(
                                "Covercrypt encrypt: failed recovering the master public key: {e}"
                            ))
                        })?;

                    let ap = AccessPolicy::parse(ptx.encryption_policy.as_deref().ok_or_else(
                        || CryptoError::Kmip("missing encryption policy".to_owned()),
                    )?)?;

                    // A plaintext that is a serialized `BulkData` is encrypted item by item
                    BulkData::deserialize(&ptx.plaintext).map_or_else(
                        |_| self.single_encrypt(&mpk, &ptx.plaintext, ad, &ap),
                        |bulk| self.bulk_encrypt(&mpk, &bulk, ad, &ap),
                    )
                })
                .transpose()?;

        Ok(EncryptResponse {
            unique_identifier: UniqueIdentifier::TextString(self.public_key_uid.clone()),
            data: encrypted_data.map(Into::into),
            i_v_counter_nonce: None,
            correlation_value: None,
            authenticated_encryption_tag: ad.map(|a| a.to_vec().into()),
        })
    }
}
