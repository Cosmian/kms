// Copyright 2024 Cosmian Tech SAS
// Changes made to the original code are
// licensed under the Business Source License version 1.1.
//
// This :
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

use std::sync::Arc;

use cosmian_logger::debug;
use der::{Encode, asn1::OctetStringRef};
use openssl::{
    pkey::{PKey, Private},
    rsa::Rsa,
};
use pkcs11_sys::{
    CK_CERTIFICATE_CATEGORY_UNSPECIFIED, CK_PROFILE_ID, CK_ULONG, CKC_X_509, CKK_EC,
    CKO_CERTIFICATE, CKO_DATA, CKO_PRIVATE_KEY, CKO_PROFILE, CKO_PUBLIC_KEY, CKO_SECRET_KEY,
};
use tracing::{error, warn};
use zeroize::Zeroizing;

use crate::{
    ModuleError, ModuleResult,
    core::attribute::{Attribute, AttributeType},
    traits::{Certificate, DataObject, KeyAlgorithm, PrivateKey, PublicKey, SymmetricKey},
};

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum Object {
    Certificate(Arc<dyn Certificate>),
    PrivateKey(Arc<dyn PrivateKey>),
    Profile(CK_PROFILE_ID),
    PublicKey(Arc<dyn PublicKey>),
    DataObject(Arc<dyn DataObject>),
    SymmetricKey(Arc<dyn SymmetricKey>),
}

#[derive(Debug, Eq, PartialEq)]
pub enum ObjectType {
    Certificate,
    PrivateKey,
    Profile,
    PublicKey,
    DataObject,
    SymmetricKey,
}

impl Object {
    #[must_use]
    pub const fn object_type(&self) -> ObjectType {
        match self {
            Self::Certificate(_) => ObjectType::Certificate,
            Self::PrivateKey(_) => ObjectType::PrivateKey,
            Self::Profile(_) => ObjectType::Profile,
            Self::PublicKey(_) => ObjectType::PublicKey,
            Self::DataObject(_) => ObjectType::DataObject,
            Self::SymmetricKey(_) => ObjectType::SymmetricKey,
        }
    }

    #[must_use]
    pub fn remote_id(&self) -> String {
        match self {
            Self::Certificate(cert) => cert.remote_id().to_owned(),
            Self::PrivateKey(private_key) => private_key.remote_id().to_owned(),
            Self::SymmetricKey(symmetric_key) => symmetric_key.remote_id().to_owned(),
            Self::Profile(id) => format!("pkcs11-profile:{id}"),
            Self::PublicKey(public_key) => public_key.remote_id().to_owned(),
            Self::DataObject(data) => data.remote_id().to_owned(),
        }
    }

    #[must_use]
    pub fn name(&self) -> String {
        match self {
            Self::Certificate(_) => "Certificate",
            Self::PrivateKey(_) => "Private Key",
            Self::SymmetricKey(_) => "Symmetric Key",
            Self::Profile(_) => "Profile",
            Self::PublicKey(_) => "Public Key",
            Self::DataObject(_) => "Data Object",
        }
        .to_owned()
    }

    pub fn attribute(&self, type_: AttributeType) -> ModuleResult<Option<Attribute>> {
        if type_ == AttributeType::UniqueId {
            let unique_id = match self {
                Self::Certificate(cert) => format!("pkcs11-certificate:{}", cert.remote_id()),
                Self::PrivateKey(key) => format!("pkcs11-private-key:{}", key.remote_id()),
                Self::Profile(id) => format!("pkcs11-profile:{id}"),
                Self::PublicKey(key) => format!("pkcs11-public-key:{}", key.remote_id()),
                Self::DataObject(data) => format!("pkcs11-data:{}", data.remote_id()),
                Self::SymmetricKey(key) => format!("pkcs11-secret-key:{}", key.remote_id()),
            };
            return Ok(Some(Attribute::UniqueId(unique_id.into_bytes())));
        }
        let attribute = match self {
            Self::Certificate(cert) => certificate_attribute(cert.as_ref(), type_)?,
            Self::SymmetricKey(sym_key) => sym_key_attribute(sym_key.as_ref(), type_)?,
            Self::PrivateKey(private_key) => private_key_attribute(private_key.as_ref(), type_)?,
            Self::Profile(id) => profile_attribute(*id, type_),
            Self::PublicKey(pk) => public_key_attribute(pk.as_ref(), type_)?,
            Self::DataObject(data) => data_object_attribute(data.as_ref(), type_),
        };
        debug!(
            "Object: {}, attribute: {:?} => {:?}",
            self.name(),
            type_,
            attribute
        );
        Ok(attribute)
    }
}

/// Number of significant bits in a big-endian modulus byte string, i.e. the
/// PKCS#11 `CKA_MODULUS_BITS` value: strips any leading `0x00` DER
/// sign-padding byte, then counts the bit length of the first significant
/// byte precisely (rather than assuming a full byte boundary), matching
/// OpenSSL's `BN_num_bits` semantics for the same modulus.
fn modulus_bit_length(modulus_be_bytes: &[u8]) -> u32 {
    let bytes = modulus_be_bytes
        .iter()
        .position(|&b| b != 0)
        .and_then(|first_nonzero| modulus_be_bytes.get(first_nonzero..))
        .unwrap_or_default();
    let Some((&first_byte, rest)) = bytes.split_first() else {
        return 0;
    };
    u32::try_from(rest.len()).unwrap_or(0) * 8 + (8 - first_byte.leading_zeros())
}

/// Parse an RSA private key from PKCS#8 DER bytes.
/// Centralises the three-step conversion (DER → `PKey` → `Rsa`) that is needed
/// for `Modulus`, `PublicExponent`, and `Value` attribute lookups.
fn rsa_from_private_key(key: &dyn PrivateKey) -> ModuleResult<Rsa<Private>> {
    let der_bytes = key.pkcs8_der_bytes()?;
    let pkey = PKey::private_key_from_der(der_bytes.as_ref()).map_err(|e| {
        error!("Failed to parse RSA private key from PKCS#8 DER: {e:?}");
        ModuleError::Cryptography("Failed to parse RSA private key from PKCS#8 DER".to_owned())
    })?;
    pkey.rsa().map_err(|e| {
        error!("Failed to extract RSA key parameters: {e:?}");
        ModuleError::Cryptography("Failed to extract RSA key parameters".to_owned())
    })
}

/// PKCS#11 `CKA_EC_POINT`: the DER-encoded ANSI X9.62 `ECPoint`, i.e. the raw SEC1 point
/// wrapped in a DER `OCTET STRING`.
fn ec_point_attribute(point: &[u8]) -> ModuleResult<Attribute> {
    OctetStringRef::new(point)
        .and_then(|s| s.to_der())
        .map(Attribute::EcPoint)
        .map_err(|e| ModuleError::Cryptography(format!("EC point DER encoding failed: {e}")))
}

fn certificate_attribute(
    cert: &dyn Certificate,
    type_: AttributeType,
) -> ModuleResult<Option<Attribute>> {
    Ok(match type_ {
        AttributeType::CertificateCategory => Some(Attribute::CertificateCategory(
            CK_CERTIFICATE_CATEGORY_UNSPECIFIED,
        )),
        AttributeType::CertificateType => Some(Attribute::CertificateType(CKC_X_509)),
        AttributeType::Class => Some(Attribute::Class(CKO_CERTIFICATE)),
        AttributeType::Id => Some(Attribute::Id(cert.private_key_id().into_bytes())),
        AttributeType::Issuer => cert.issuer().map(Attribute::Issuer).ok(),
        AttributeType::Label => Some(Attribute::Label("Certificate".to_owned())),
        AttributeType::Token => Some(Attribute::Token(true)),
        AttributeType::Trusted => Some(Attribute::Trusted(true)),
        AttributeType::SerialNumber => cert.serial_number().map(Attribute::SerialNumber).ok(),
        AttributeType::Subject => cert.subject().map(Attribute::Subject).ok(),
        AttributeType::Value => cert
            .to_der()
            .map(|der| Attribute::Value(Zeroizing::new(der)))
            .ok(),
        AttributeType::Decrypt => Some(Attribute::Decrypt(true)),
        AttributeType::Modulus => Some(Attribute::Modulus(cert.public_key()?.rsa_modulus()?)),
        AttributeType::PublicExponent => Some(Attribute::PublicExponent(
            cert.public_key()?.rsa_public_exponent()?,
        )),
        _ => {
            error!("certificate: type_ unimplemented: {type_:?}");
            None
        }
    })
}

fn sym_key_attribute(
    sym_key: &dyn SymmetricKey,
    type_: AttributeType,
) -> ModuleResult<Option<Attribute>> {
    Ok(match type_ {
        AttributeType::AlwaysSensitive => Some(Attribute::AlwaysSensitive(
            sym_key.protection().is_always_sensitive(),
        )),
        AttributeType::Class => Some(Attribute::Class(CKO_SECRET_KEY)),
        AttributeType::Decrypt => Some(Attribute::Decrypt(true)),
        AttributeType::Encrypt => Some(Attribute::Encrypt(true)),
        AttributeType::Extractable => Some(Attribute::Extractable(
            sym_key.protection().is_extractable(),
        )),
        AttributeType::Id => Some(Attribute::Id(sym_key.remote_id().as_bytes().to_vec())),
        AttributeType::KeyType => Some(Attribute::KeyType(sym_key.algorithm().to_ck_key_type())),
        AttributeType::Label => Some(Attribute::Label("Symmetric Key".to_owned())),
        AttributeType::NeverExtractable => Some(Attribute::NeverExtractable(
            sym_key.protection().is_never_extractable(),
        )),
        AttributeType::Private => Some(Attribute::Private(false)),
        AttributeType::Sensitive => Some(Attribute::Sensitive(sym_key.protection().is_sensitive())),
        AttributeType::Sign => Some(Attribute::Sign(sym_key.can_generate_mac())),
        AttributeType::Token => Some(Attribute::Token(true)),
        // Oracle TDE requires CKA_UNWRAP=TRUE to verify master key usability
        AttributeType::Unwrap => Some(Attribute::Unwrap(true)),
        AttributeType::Verify => Some(Attribute::Verify(sym_key.can_verify_mac())),
        AttributeType::Value if !sym_key.protection().value_readable() => {
            return Err(ModuleError::AttributeSensitive);
        }
        AttributeType::Value => Some(Attribute::Value(Zeroizing::new(
            sym_key.raw_bytes()?.to_vec(),
        ))),
        // Oracle TDE requires CKA_WRAP=TRUE to verify master key usability
        AttributeType::Wrap => Some(Attribute::Wrap(true)),
        _ => {
            error!("symmetric_key: type_ unimplemented: {type_:?}");
            None
        }
    })
}

fn private_key_attribute(
    private_key: &dyn PrivateKey,
    type_: AttributeType,
) -> ModuleResult<Option<Attribute>> {
    Ok(match type_ {
        AttributeType::AlwaysSensitive => Some(Attribute::AlwaysSensitive(
            private_key.protection().is_always_sensitive(),
        )),
        AttributeType::AlwaysAuthenticate => Some(Attribute::AlwaysAuthenticate(false)),
        AttributeType::Class => Some(Attribute::Class(CKO_PRIVATE_KEY)),
        AttributeType::Decrypt => Some(Attribute::Decrypt(true)),
        // Out of the PKCS#11 spec on a private key, but OpenSSL's `pkcs11-provider` reads it
        // to load an EC key: the fallback (a public key with the same `CKA_ID`) never matches,
        // the KMS gives each key of a pair its own id. Optional, so a key whose point cannot be
        // obtained (sensitive and unlinked, KMS error) reports it unavailable instead of failing
        // the whole `C_GetAttributeValue` template.
        AttributeType::EcPoint => {
            if private_key.algorithm().to_ck_key_type() != CKK_EC {
                return Ok(None);
            }
            match private_key.ec_point() {
                Ok(point) => Some(ec_point_attribute(&point)?),
                Err(e) => {
                    warn!(
                        "private_key {}: CKA_EC_POINT unavailable: {e}",
                        private_key.remote_id()
                    );
                    None
                }
            }
        }
        AttributeType::EcParams => match private_key.algorithm() {
            KeyAlgorithm::EccP256
            | KeyAlgorithm::EccP384
            | KeyAlgorithm::EccP521
            | KeyAlgorithm::X25519
            | KeyAlgorithm::Ed25519
            | KeyAlgorithm::X448
            | KeyAlgorithm::Ed448
            // Needed so callers can disambiguate this private key's curve from
            // another `CKK_EC` private key (e.g. P-256) via `CKA_EC_PARAMS` —
            // `cosmian_pkcs11_bench` provisions both a P-256 and a secp256k1 key
            // pair, and `CK_KEY_TYPE` alone cannot tell them apart.
            | KeyAlgorithm::Secp256k1 => Some(Attribute::EcParams(
                private_key.algorithm().to_oid()?.to_der()?,
            )),
            _ => None,
        },
        AttributeType::Extractable => Some(Attribute::Extractable(
            private_key.protection().is_extractable(),
        )),
        AttributeType::Id => Some(Attribute::Id(private_key.remote_id().as_bytes().to_vec())),
        AttributeType::KeyType => {
            Some(Attribute::KeyType(private_key.algorithm().to_ck_key_type()))
        }
        AttributeType::Label => Some(Attribute::Label("Private Key".to_owned())),
        AttributeType::Modulus => Some(Attribute::Modulus(
            rsa_from_private_key(private_key)?.n().to_vec(),
        )),
        // OpenSC's `pkcs11-tool` reads `CKA_MODULUS_BITS` off the *private*
        // key object to size the RSA-PSS output buffer before signing; if
        // this attribute is missing it falls back to searching for a public
        // key sharing the same `CKA_ID`, which fails whenever (as here) the
        // private and public key objects are assigned distinct KMS unique
        // identifiers as their `CKA_ID` — found via external `pkcs11-tool`
        // conformance testing (PKCS#11 v3.1 Table 33, RSA private key
        // objects).
        AttributeType::ModulusBits => {
            if !private_key.algorithm().is_rsa() {
                return Ok(None);
            }
            let bits: u32 = rsa_from_private_key(private_key)?
                .n()
                .num_bits()
                .try_into()?;
            Some(Attribute::ModulusBits(CK_ULONG::from(bits)))
        }
        AttributeType::NeverExtractable => Some(Attribute::NeverExtractable(
            private_key.protection().is_never_extractable(),
        )),
        AttributeType::Private => Some(Attribute::Private(true)),
        AttributeType::PublicExponent => Some(Attribute::PublicExponent(
            rsa_from_private_key(private_key)?.e().to_vec(),
        )),
        AttributeType::Sensitive => Some(Attribute::Sensitive(
            private_key.protection().is_sensitive(),
        )),
        AttributeType::Sign => Some(Attribute::Sign(true)),
        AttributeType::SignRecover => Some(Attribute::SignRecover(false)),
        AttributeType::Token => Some(Attribute::Token(true)),
        AttributeType::Unwrap => Some(Attribute::Unwrap(true)),
        AttributeType::Value if !private_key.protection().value_readable() => {
            return Err(ModuleError::AttributeSensitive);
        }
        AttributeType::Value => match private_key.algorithm() {
            KeyAlgorithm::Rsa => rsa_from_private_key(private_key)?
                .private_key_to_der()
                .map(|der| Attribute::Value(Zeroizing::new(der)))
                .ok(),
            KeyAlgorithm::EccP256
            | KeyAlgorithm::Secp224k1
            | KeyAlgorithm::Secp256k1
            | KeyAlgorithm::Aes256
            | KeyAlgorithm::EccP384
            | KeyAlgorithm::EccP521
            | KeyAlgorithm::Ed25519
            | KeyAlgorithm::X25519
            | KeyAlgorithm::X448
            | KeyAlgorithm::Ed448 => Some(Attribute::Value(Zeroizing::new(
                private_key.pkcs8_der_bytes()?.to_vec(),
            ))),
        },
        _ => {
            error!("private_key: type_ unimplemented: {type_:?}");
            None
        }
    })
}

fn profile_attribute(id: CK_PROFILE_ID, type_: AttributeType) -> Option<Attribute> {
    match type_ {
        AttributeType::Class => Some(Attribute::Class(CKO_PROFILE)),
        AttributeType::ProfileId => Some(Attribute::ProfileId(id)),
        AttributeType::Token => Some(Attribute::Token(true)),
        // Profile objects self-declare the module's conformance profiles (OASIS PKCS#11
        // Profiles v3.1 §Object Model). They must be discoverable by `C_FindObjects` even
        // on a session that has not called `C_Login`, so `CKA_PRIVATE` MUST be `CK_FALSE`.
        AttributeType::Private => Some(Attribute::Private(false)),
        _ => {
            error!("profile: type_ unimplemented: {type_:?}");
            None
        }
    }
}

fn public_key_attribute(
    pk: &dyn PublicKey,
    type_: AttributeType,
) -> ModuleResult<Option<Attribute>> {
    Ok(match type_ {
        AttributeType::Class => Some(Attribute::Class(CKO_PUBLIC_KEY)),
        AttributeType::Label => Some(Attribute::Label("Public Key".to_owned())),
        AttributeType::Modulus => {
            if !pk.algorithm().is_rsa() {
                return Ok(None);
            }
            Some(Attribute::Modulus(pk.rsa_modulus()?))
        }
        AttributeType::ModulusBits => {
            if !pk.algorithm().is_rsa() {
                return Ok(None);
            }
            Some(Attribute::ModulusBits(CK_ULONG::from(modulus_bit_length(
                &pk.rsa_modulus()?,
            ))))
        }
        AttributeType::PublicExponent => {
            if !pk.algorithm().is_rsa() {
                return Ok(None);
            }
            Some(Attribute::PublicExponent(pk.rsa_public_exponent()?))
        }
        AttributeType::KeyType => Some(Attribute::KeyType(pk.algorithm().to_ck_key_type())),
        AttributeType::Id => Some(Attribute::Id(pk.remote_id().as_bytes().to_vec())),
        AttributeType::EcPoint => {
            if !pk.algorithm().is_ecc() {
                return Ok(None);
            }
            Some(ec_point_attribute(&pk.ec_point()?)?)
        }
        AttributeType::EcParams => {
            if !pk.algorithm().is_ecc() {
                return Ok(None);
            }
            Some(Attribute::EcParams(pk.algorithm().to_oid()?.to_der()?))
        }
        _ => {
            error!("public_key: type_ unimplemented: {type_:?}");
            None
        }
    })
}

fn data_object_attribute(data: &dyn DataObject, type_: AttributeType) -> Option<Attribute> {
    match type_ {
        AttributeType::Class => Some(Attribute::Class(CKO_DATA)),
        AttributeType::Id => Some(Attribute::Id(data.remote_id().as_bytes().to_vec())),
        AttributeType::Value => Some(Attribute::Value(data.value())),
        AttributeType::Application => Some(Attribute::Application(data.application())),
        AttributeType::Private => Some(Attribute::Private(true)),
        // Return the actual object ID as label so callers (e.g. Oracle TDE) can
        // match ORACLE.SECURITY.KM.ENCRYPTION.* labels during C_FindObjects filtering.
        AttributeType::Label => Some(Attribute::Label(data.remote_id().to_owned())),
        _ => {
            error!("Data object: type_ unimplemented: {type_:?}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use der::{Decode, asn1::OctetString};
    use openssl::{
        bn::BigNumContext,
        ec::{EcGroup, EcKey, PointConversionForm},
        nid::Nid,
        pkey::PKey,
    };
    use zeroize::Zeroizing;

    use super::Object;
    use crate::{
        ModuleError, ModuleResult,
        core::attribute::{Attribute, AttributeType},
        traits::{KeyAlgorithm, PrivateKey, PublicKey, SignatureAlgorithm, ec_point_from_pkcs8},
    };

    /// Private key whose PKCS#8 is in memory; `None` stands for a sensitive key.
    struct TestPrivateKey {
        algorithm: KeyAlgorithm,
        pkcs8: Option<Vec<u8>>,
    }

    impl PrivateKey for TestPrivateKey {
        fn remote_id(&self) -> &'static str {
            "sk"
        }

        fn sign(&self, _algorithm: &SignatureAlgorithm, _data: &[u8]) -> ModuleResult<Vec<u8>> {
            Err(ModuleError::FunctionNotSupported)
        }

        fn algorithm(&self) -> KeyAlgorithm {
            self.algorithm
        }

        fn key_size(&self) -> usize {
            0
        }

        fn pkcs8_der_bytes(&self) -> ModuleResult<Zeroizing<Vec<u8>>> {
            self.pkcs8
                .clone()
                .map(Zeroizing::new)
                .ok_or(ModuleError::AttributeSensitive)
        }

        fn rsa_public_exponent(&self) -> ModuleResult<Vec<u8>> {
            Err(ModuleError::FunctionNotSupported)
        }
    }

    struct TestPublicKey {
        algorithm: KeyAlgorithm,
        point: Vec<u8>,
    }

    impl PublicKey for TestPublicKey {
        fn remote_id(&self) -> &'static str {
            "pk"
        }

        fn fingerprint(&self) -> &[u8] {
            &[]
        }

        fn verify(&self, _: &SignatureAlgorithm, _: &[u8], _: &[u8]) -> ModuleResult<()> {
            Err(ModuleError::FunctionNotSupported)
        }

        fn delete(self: Arc<Self>) {}

        fn algorithm(&self) -> KeyAlgorithm {
            self.algorithm
        }

        fn rsa_public_key(&self) -> ModuleResult<openssl::rsa::Rsa<openssl::pkey::Public>> {
            Err(ModuleError::FunctionNotSupported)
        }

        fn ec_point(&self) -> ModuleResult<Vec<u8>> {
            Ok(self.point.clone())
        }
    }

    /// PKCS#8 DER of a fresh key on `curve` and its uncompressed public point.
    fn ec_key_pair(curve: Nid) -> (Vec<u8>, Vec<u8>) {
        let group = EcGroup::from_curve_name(curve).expect("group");
        let ec = EcKey::generate(&group).expect("EC key");
        let point = ec
            .public_key()
            .to_bytes(
                &group,
                PointConversionForm::UNCOMPRESSED,
                &mut BigNumContext::new().expect("bn ctx"),
            )
            .expect("point");
        let pkcs8 = PKey::from_ec_key(ec)
            .expect("pkey")
            .private_key_to_pkcs8()
            .expect("pkcs8");
        (pkcs8, point)
    }

    fn private_key(algorithm: KeyAlgorithm, pkcs8: Option<Vec<u8>>) -> Object {
        Object::PrivateKey(Arc::new(TestPrivateKey { algorithm, pkcs8 }))
    }

    /// The `CKA_EC_POINT` DER, `None` when the object does not serve it.
    fn ec_point_of(object: &Object) -> Option<Vec<u8>> {
        match object.attribute(AttributeType::EcPoint).expect("attribute") {
            Some(Attribute::EcPoint(der)) => Some(der),
            None => None,
            Some(other) => panic!("unexpected attribute {other:?}"),
        }
    }

    fn assert_private_matches_public(algorithm: KeyAlgorithm, curve: Nid, point_len: usize) {
        let (pkcs8, point) = ec_key_pair(curve);
        let public = Object::PublicKey(Arc::new(TestPublicKey {
            algorithm,
            point: point.clone(),
        }));
        let private_der = ec_point_of(&private_key(algorithm, Some(pkcs8))).expect("private point");
        assert_eq!(Some(private_der.clone()), ec_point_of(&public));
        let decoded = OctetString::from_der(&private_der).expect("DER OCTET STRING");
        assert_eq!(decoded.as_bytes(), point.as_slice());
        assert_eq!(point.len(), point_len);
        assert_eq!(point.first(), Some(&0x04));
    }

    #[test]
    fn ec_private_keys_serve_the_public_key_ec_point() {
        assert_private_matches_public(KeyAlgorithm::EccP256, Nid::X9_62_PRIME256V1, 65);
        assert_private_matches_public(KeyAlgorithm::EccP384, Nid::SECP384R1, 97);
        assert_private_matches_public(KeyAlgorithm::EccP521, Nid::SECP521R1, 133);
        assert_private_matches_public(KeyAlgorithm::Secp256k1, Nid::SECP256K1, 65);
    }

    #[test]
    fn ec_point_unavailable_without_private_key_material() {
        // Sensitive key: no PKCS#8 export, the attribute is unavailable, not an error.
        assert_eq!(ec_point_of(&private_key(KeyAlgorithm::EccP256, None)), None);
        // Malformed and empty PKCS#8.
        assert_eq!(
            ec_point_of(&private_key(
                KeyAlgorithm::EccP256,
                Some(vec![0x30, 0x03, 1])
            )),
            None
        );
        assert_eq!(
            ec_point_of(&private_key(KeyAlgorithm::EccP256, Some(vec![]))),
            None
        );
    }

    #[test]
    fn non_weierstrass_private_keys_serve_no_ec_point() {
        let (pkcs8, _) = ec_key_pair(Nid::X9_62_PRIME256V1);
        for algorithm in [
            KeyAlgorithm::Ed25519,
            KeyAlgorithm::X25519,
            KeyAlgorithm::Ed448,
            KeyAlgorithm::X448,
            KeyAlgorithm::Rsa,
        ] {
            assert_eq!(
                ec_point_of(&private_key(algorithm, Some(pkcs8.clone()))),
                None,
                "{algorithm:?}"
            );
        }
    }

    #[test]
    fn ec_point_from_pkcs8_rejects_wrong_curve_and_garbage() {
        let (p384, _) = ec_key_pair(Nid::SECP384R1);
        assert!(matches!(
            ec_point_from_pkcs8(&p384, KeyAlgorithm::EccP256),
            Err(ModuleError::Cryptography(_))
        ));
        assert!(matches!(
            ec_point_from_pkcs8(&[], KeyAlgorithm::EccP256),
            Err(ModuleError::Cryptography(_))
        ));
        let ed25519 = PKey::generate_ed25519()
            .expect("ed25519")
            .private_key_to_pkcs8()
            .expect("pkcs8");
        assert!(matches!(
            ec_point_from_pkcs8(&ed25519, KeyAlgorithm::Ed25519),
            Err(ModuleError::Cryptography(_))
        ));
    }
}
