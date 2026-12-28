use std::sync::Arc;

use cosmian_logger::error;
use cosmian_pkcs11_module::{
    ModuleError, ModuleResult,
    traits::{KeyAlgorithm, PublicKey, SignatureAlgorithm, backend},
};
use openssl::{
    bn::BigNumContext,
    ec::{EcGroup, EcPoint, PointConversionForm},
    hash::{MessageDigest, hash},
    pkey::Public,
    rsa::Rsa,
};
use pkcs11_sys::CKK_EC;
use x509_cert::{
    der::Decode,
    spki::{ObjectIdentifier, SubjectPublicKeyInfoOwned},
};
use zeroize::Zeroizing;

use crate::kms_object::KmsObject;

pub(crate) struct Pkcs11PublicKey {
    remote_id: String,
    /// For RSA: inner PKCS#1 DER bytes extracted from SPKI's BIT STRING.
    /// For EC: raw SEC1 point bytes (04 || x || y) extracted from SPKI's BIT STRING.
    /// Storing the inner bytes directly avoids re-parsing the SPKI wrapper on every
    /// attribute access and sidesteps DER crate version mismatches with `DecodePublicKey`.
    der_bytes: Zeroizing<Vec<u8>>,
    /// SHA 256 fingerprint of the public key
    fingerprint: Vec<u8>,
    /// DER bytes of the algorithm OID
    algorithm: KeyAlgorithm,
}

impl Pkcs11PublicKey {
    pub(crate) fn new(remote_id: String, algorithm: KeyAlgorithm) -> Self {
        Self {
            remote_id,
            der_bytes: Zeroizing::new(vec![]),
            fingerprint: vec![],
            algorithm,
        }
    }

    pub(crate) fn try_from_spki(spki: &SubjectPublicKeyInfoOwned) -> ModuleResult<Self> {
        // For EC keys, the algorithm OID in SPKI is id-ecPublicKey (1.2.840.10045.2.1)
        // and the curve OID lives in the parameters.
        // For all other key types (RSA, EdDSA, X25519, …) the algorithm OID is the identity.
        let algorithm = if KeyAlgorithm::is_ec_public_key_oid(&spki.algorithm.oid) {
            let params = spki.algorithm.parameters.as_ref().ok_or_else(|| {
                ModuleError::BadArguments("EC SPKI is missing curve OID in parameters".to_owned())
            })?;
            let curve_oid = params.decode_as::<ObjectIdentifier>().map_err(|e| {
                ModuleError::Cryptography(format!(
                    "failed to decode EC curve OID from SPKI parameters: {e}"
                ))
            })?;
            KeyAlgorithm::from_oid(&curve_oid).ok_or_else(|| {
                ModuleError::BadArguments(format!("EC curve OID not supported: {curve_oid}"))
            })?
        } else {
            KeyAlgorithm::from_oid(&spki.algorithm.oid).ok_or_else(|| {
                ModuleError::BadArguments(format!("OID not found: {}", spki.algorithm.oid))
            })?
        };
        // Extract the inner key bytes from the SPKI's BIT STRING:
        //   RSA  → PKCS#1 DER (SEQUENCE { INTEGER n, INTEGER e })
        //   EC   → raw SEC1 point bytes (04 || x || y)
        let inner_key_bytes = spki.subject_public_key.raw_bytes().to_vec();
        let fingerprint = hash(MessageDigest::sha3_256(), &inner_key_bytes)
            .map_err(|e| ModuleError::Cryptography(e.to_string()))?
            .to_vec();
        let der_bytes = Zeroizing::new(inner_key_bytes);
        Ok(Self {
            remote_id: String::new(),
            der_bytes,
            fingerprint,
            algorithm,
        })
    }

    /// Build a `Pkcs11PublicKey` from a KMS-exported public key object.
    ///
    /// The KMS object is expected to carry the public key in PKCS#8 format
    /// (`SubjectPublicKeyInfo` DER bytes), which is what `get_kms_object` returns
    /// when `KeyFormatType::PKCS8` is requested for a public key.
    pub(crate) fn try_from_kms_object(kms_object: &KmsObject) -> ModuleResult<Self> {
        let raw_bytes = Zeroizing::new(
            kms_object
                .object
                .key_block()
                .map_err(|e| ModuleError::Cryptography(e.to_string()))?
                .key_bytes()
                .map_err(|e| ModuleError::Cryptography(e.to_string()))?
                .to_vec(),
        );
        let spki = SubjectPublicKeyInfoOwned::from_der(&raw_bytes)
            .map_err(|e| ModuleError::Cryptography(format!("invalid SPKI DER: {e}")))?;
        let mut key = Self::try_from_spki(&spki)?;
        key.remote_id.clone_from(&kms_object.remote_id);
        Ok(key)
    }
}

impl PublicKey for Pkcs11PublicKey {
    fn remote_id(&self) -> &str {
        &self.remote_id
    }

    fn fingerprint(&self) -> &[u8] {
        &self.fingerprint
    }

    fn verify(
        &self,
        algorithm: &SignatureAlgorithm,
        data: &[u8],
        signature: &[u8],
    ) -> ModuleResult<()> {
        backend()?
            .remote_verify(&self.remote_id, algorithm, data, signature, self.algorithm)
            .map_err(|e| {
                error!(
                    "remote_verify failed for Pkcs11PublicKey with remote_id {}: {e}",
                    self.remote_id
                );
                e
            })
    }

    fn delete(self: Arc<Self>) {}

    fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    fn rsa_public_key(&self) -> ModuleResult<Rsa<Public>> {
        if self.algorithm == KeyAlgorithm::Rsa {
            // der_bytes stores the PKCS#1 RSA bytes extracted from SPKI's BIT STRING
            Rsa::public_key_from_der_pkcs1(&self.der_bytes).map_err(|e| {
                error!("Failed to parse RSA public key: {:?}", e);
                ModuleError::Cryptography("Failed to parse RSA public key".to_owned())
            })
        } else {
            error!("Public key is not an RSA key");
            Err(ModuleError::Cryptography(
                "Public key is not an RSA key".to_owned(),
            ))
        }
    }

    fn ec_point(&self) -> ModuleResult<Vec<u8>> {
        if self.algorithm.to_ck_key_type() != CKK_EC {
            return Err(ModuleError::Cryptography(format!(
                "{:?} public key has no EC point",
                self.algorithm
            )));
        }
        // der_bytes stores the raw SEC1 point bytes from SPKI's BIT STRING; OpenSSL rejects
        // points that are not on the curve, and re-encodes a compressed point uncompressed.
        let parse = || -> Result<Vec<u8>, openssl::error::ErrorStack> {
            let group = EcGroup::from_curve_name(self.algorithm.nid())?;
            let mut ctx = BigNumContext::new()?;
            EcPoint::from_bytes(&group, &self.der_bytes, &mut ctx)?.to_bytes(
                &group,
                PointConversionForm::UNCOMPRESSED,
                &mut ctx,
            )
        };
        parse().map_err(|e| {
            error!("Failed to parse {:?} public key: {:?}", self.algorithm, e);
            ModuleError::Cryptography(format!(
                "Failed to parse {:?} public key: {e}",
                self.algorithm
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use cosmian_pkcs11_module::traits::PublicKey;
    use openssl::{
        bn::BigNumContext,
        ec::{EcGroup, EcKey, EcPoint, PointConversionForm},
        nid::Nid,
        pkey::PKey,
        rsa::Rsa,
    };
    use x509_cert::{der::Decode, spki::SubjectPublicKeyInfoOwned};

    use super::Pkcs11PublicKey;

    fn spki_of<T: openssl::pkey::HasPublic>(pkey: &PKey<T>) -> SubjectPublicKeyInfoOwned {
        SubjectPublicKeyInfoOwned::from_der(&pkey.public_key_to_der().expect("spki der"))
            .expect("parse spki")
    }

    /// A fresh key on `curve`: its SPKI and its uncompressed point.
    fn ec_spki(curve: Nid) -> (SubjectPublicKeyInfoOwned, Vec<u8>) {
        let group = EcGroup::from_curve_name(curve).expect("group");
        let ec = EcKey::generate(&group).expect("ec key");
        let mut ctx = BigNumContext::new().expect("bn ctx");
        let uncompressed = ec
            .public_key()
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
            .expect("source point");
        (spki_of(&PKey::from_ec_key(ec).expect("pkey")), uncompressed)
    }

    #[test]
    fn rsa_attributes_match_source_key() {
        let rsa = Rsa::generate(2048).expect("rsa key");
        let key =
            Pkcs11PublicKey::try_from_spki(&spki_of(&PKey::from_rsa(rsa.clone()).expect("pkey")))
                .expect("public key");
        assert_eq!(key.rsa_modulus().expect("modulus"), rsa.n().to_vec());
        assert_eq!(
            key.rsa_public_exponent().expect("exponent"),
            rsa.e().to_vec()
        );
        assert_eq!(key.fingerprint().len(), 32);
        key.ec_point().unwrap_err();
    }

    #[test]
    fn ec_point_matches_source_key_on_every_weierstrass_curve() {
        for (curve, len) in [
            (Nid::X9_62_PRIME256V1, 65),
            (Nid::SECP384R1, 97),
            (Nid::SECP521R1, 133),
            (Nid::SECP256K1, 65),
        ] {
            let (spki, expected) = ec_spki(curve);
            let key = Pkcs11PublicKey::try_from_spki(&spki).expect("public key");
            assert_eq!(key.ec_point().expect("point"), expected, "{curve:?}");
            assert_eq!(expected.len(), len, "{curve:?}");
            assert_eq!(key.fingerprint().len(), 32);
            key.rsa_public_key().unwrap_err();
        }
    }

    #[test]
    fn compressed_ec_point_is_served_uncompressed() {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("group");
        let (spki, expected) = ec_spki(Nid::X9_62_PRIME256V1);
        let mut key = Pkcs11PublicKey::try_from_spki(&spki).expect("public key");
        let mut ctx = BigNumContext::new().expect("bn ctx");
        let compressed = EcPoint::from_bytes(&group, &expected, &mut ctx)
            .and_then(|p| p.to_bytes(&group, PointConversionForm::COMPRESSED, &mut ctx))
            .expect("compressed point");
        assert_eq!(compressed.len(), 33);
        key.der_bytes = zeroize::Zeroizing::new(compressed);
        assert_eq!(key.ec_point().expect("point"), expected);
    }

    #[test]
    fn ec_point_rejects_off_curve_point_and_non_weierstrass_keys() {
        let (spki, mut point) = ec_spki(Nid::X9_62_PRIME256V1);
        let mut key = Pkcs11PublicKey::try_from_spki(&spki).expect("public key");
        // Flip the last bit of y: (x, y') is not on P-256.
        if let Some(last) = point.last_mut() {
            *last ^= 1;
        }
        key.der_bytes = zeroize::Zeroizing::new(point);
        key.ec_point().unwrap_err();

        let ed25519 = PKey::generate_ed25519().expect("ed25519");
        Pkcs11PublicKey::try_from_spki(&spki_of(&ed25519))
            .expect("public key")
            .ec_point()
            .unwrap_err();
    }
}
