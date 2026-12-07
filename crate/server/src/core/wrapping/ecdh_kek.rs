//! `ecdh-aes-key-wrap`: an HSM EC P-256 key encryption key `kek` wraps each object under a value
//! `T` that only the HSM can re-derive, so neither the object nor `T` crosses the KMS↔HSM channel
//! in clear.
//!
//! - Wrap (the KMS alone): per-object ECIES-style encapsulation. A fresh ephemeral key `e` gives
//!   `T = KDF(ECDH(e, kek_pk))`, the object is AES-KWP wrapped under `T`, and `e_pk ‖ wk` is stored.
//! - Unwrap: one HSM call derives `T_s = KDF(ECDH(kek, e_pk))` and a second key
//!   `K = KDF(ECDH(kek, eph_pk))` for an ephemeral server key `eph`, and returns `T_s` AES-KW
//!   wrapped under `K`. The server derives `K` too, recovers `T` and unwraps the object.
//!
//! The KDF is ANSI X9.63 with SHA-256. Each `SharedInfo` is a fixed 32-byte hash binding the
//! derivation to the KEK and the ephemeral public point, because HSMs may cap its length.

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::kmip_2_1::{
        extra::tagging::SYSTEM_TAG_PUBLIC_KEY,
        kmip_types::{CryptographicAlgorithm, CryptographicParameters},
    },
    cosmian_kms_crypto::{
        crypto::{
            kdf::x963_kdf::x963_kdf_sha256,
            symmetric::{
                rfc3394::rfc3394_unwrap,
                rfc5649::{rfc5649_unwrap, rfc5649_wrap},
            },
        },
        openssl::kmip_public_key_to_openssl,
    },
    cosmian_kms_interfaces::{CryptoOracle, EcdhRewrap, RsaOaepRewrap},
};
use openssl::{
    bn::BigNumContext,
    derive::Deriver,
    ec::{EcGroup, EcKey, PointConversionForm},
    hash::{MessageDigest, hash},
    nid::Nid,
    pkey::{PKey, Private, Public},
};
use zeroize::Zeroizing;

use crate::{core::KMS, error::KmsError, kms_bail, result::KResult};

/// Length of the AES-256 keys derived by ECDH (`T` and `K`).
const DERIVED_KEY_LENGTH: usize = 32;

/// Length of an uncompressed SEC1 P-256 point.
const P256_POINT_LENGTH: usize = 65;

const WRAP_LABEL: &[u8] = b"cosmian-kms ecdh-kek wrap v1";
const TRANSPORT_LABEL: &[u8] = b"cosmian-kms ecdh-kek transport v1";
const RSA_OAEP_LABEL: &[u8] = b"cosmian-kms ecdh-kek rsa-oaep v1";

/// `true` when `params` select `ecdh-aes-key-wrap`.
pub(crate) fn is_ecdh_kek(params: Option<&CryptographicParameters>) -> bool {
    params.is_some_and(|p| p.cryptographic_algorithm == Some(CryptographicAlgorithm::ECDH))
}

/// The public key `uid` of the HSM, read through the HSM objects store.
async fn hsm_public_key(kms: &KMS, uid: &str) -> KResult<PKey<Public>> {
    let owm = kms
        .database
        .retrieve_object_arc(uid)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(uid.to_owned()))?;
    Ok(kmip_public_key_to_openssl(owm.object())?)
}

/// The P-256 public key of the HSM key encryption key `kek_uid` and its uncompressed point.
async fn kek_public(kms: &KMS, kek_uid: &str) -> KResult<(PKey<Public>, Vec<u8>)> {
    let public = hsm_public_key(kms, &format!("{kek_uid}{SYSTEM_TAG_PUBLIC_KEY}")).await?;
    let ec_key = public.ec_key()?;
    if ec_key.group().curve_name() != Some(Nid::X9_62_PRIME256V1) {
        kms_bail!("key_encryption_key {kek_uid} must be an HSM EC P-256 key for ecdh-aes-key-wrap");
    }
    let point = point_bytes(&ec_key)?;
    Ok((public, point))
}

fn point_bytes<T: openssl::pkey::HasPublic>(ec_key: &EcKey<T>) -> KResult<Vec<u8>> {
    let mut ctx = BigNumContext::new()?;
    Ok(ec_key
        .public_key()
        .to_bytes(ec_key.group(), PointConversionForm::UNCOMPRESSED, &mut ctx)?)
}

/// A fresh P-256 key pair and its uncompressed public point.
fn ephemeral() -> KResult<(PKey<Private>, Vec<u8>)> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let ec_key = EcKey::generate(&group)?;
    let point = point_bytes(&ec_key)?;
    Ok((PKey::from_ec_key(ec_key)?, point))
}

/// `SHA-256(label ‖ kek_uid ‖ kek_point ‖ peer_point)`.
fn shared_info(
    label: &[u8],
    kek_uid: &str,
    kek_point: &[u8],
    peer_point: &[u8],
) -> KResult<Vec<u8>> {
    Ok(hash(
        MessageDigest::sha256(),
        &[label, kek_uid.as_bytes(), kek_point, peer_point].concat(),
    )?
    .to_vec())
}

/// X9.63 SHA-256 KDF over the ECDH shared secret of `private` and `peer`.
fn derive(
    private: &PKey<Private>,
    peer: &PKey<Public>,
    info: &[u8],
) -> KResult<Zeroizing<Vec<u8>>> {
    let mut deriver = Deriver::new(private)?;
    deriver.set_peer(peer)?;
    let shared_secret = Zeroizing::new(deriver.derive_to_vec()?);
    Ok(x963_kdf_sha256(&shared_secret, info, DERIVED_KEY_LENGTH)?)
}

/// Wrap `data` for the HSM key encryption key `kek_uid`; returns `e_pk ‖ wk`. The only HSM
/// interaction is reading the public key `<kek_uid>_pk`.
pub(super) async fn ecdh_kek_wrap(kms: &KMS, kek_uid: &str, data: &[u8]) -> KResult<Vec<u8>> {
    let (kek_pk, kek_point) = kek_public(kms, kek_uid).await?;
    let (e, e_pk) = ephemeral()?;
    let info = shared_info(WRAP_LABEL, kek_uid, &kek_point, &e_pk)?;
    let t = derive(&e, &kek_pk, &info)?;
    let mut stored = e_pk;
    stored.extend(rfc5649_wrap(data, &t)?);
    Ok(stored)
}

/// Unwrap `stored` (`e_pk ‖ wk`) with one HSM call; returns the object plaintext.
pub(super) async fn ecdh_kek_unwrap(
    kms: &KMS,
    crypto_oracle: &dyn CryptoOracle,
    kek_uid: &str,
    stored: &[u8],
) -> KResult<Zeroizing<Vec<u8>>> {
    let (e_pk, wk) = stored.split_at_checked(P256_POINT_LENGTH).ok_or_else(|| {
        KmsError::InvalidRequest("unwrap: ecdh-aes-key-wrap ciphertext too short".to_owned())
    })?;
    let (kek_pk, kek_point) = kek_public(kms, kek_uid).await?;
    let (eph, eph_pk) = ephemeral()?;
    let info_w = shared_info(WRAP_LABEL, kek_uid, &kek_point, e_pk)?;
    let info_t = shared_info(TRANSPORT_LABEL, kek_uid, &kek_point, &eph_pk)?;
    let r = crypto_oracle
        .rewrap_under_ecdh(
            kek_uid,
            EcdhRewrap {
                encapsulated_point: e_pk,
                encapsulation_info: &info_w,
                peer_point: &eph_pk,
                shared_info: &info_t,
            },
        )
        .await?;
    let k = derive(&eph, &kek_pk, &info_t)?;
    let t = rfc3394_unwrap(&r, &k)?;
    Ok(rfc5649_unwrap(wk, &t)?)
}

/// The value RSA-OAEP wrapped in `wrapped` under the HSM RSA private key `rsa_uid`, returned
/// by the HSM only AES-KW wrapped under a key derived by ECDH between the KEK `kek_uid` and an
/// ephemeral server key: it never crosses the KMS-HSM channel in clear.
pub(crate) async fn ecdh_kek_rsa_oaep_unwrap(
    kms: &KMS,
    crypto_oracle: &dyn CryptoOracle,
    rsa_uid: &str,
    kek_uid: &str,
    oaep_sha256: bool,
    wrapped: &[u8],
) -> KResult<Zeroizing<Vec<u8>>> {
    let (kek_pk, kek_point) = kek_public(kms, kek_uid).await?;
    let (eph, eph_pk) = ephemeral()?;
    let info = shared_info(RSA_OAEP_LABEL, kek_uid, &kek_point, &eph_pk)?;
    let r = crypto_oracle
        .rewrap_rsa_oaep_under_ecdh(
            rsa_uid,
            kek_uid,
            RsaOaepRewrap {
                wrapped,
                oaep_sha256,
                peer_point: &eph_pk,
                shared_info: &info,
            },
        )
        .await?;
    let k = derive(&eph, &kek_pk, &info)?;
    Ok(rfc3394_unwrap(&r, &k)?)
}

/// Startup check of `ecdh-aes-key-wrap`: one wrap and one HSM unwrap round trip, so a KEK that is
/// not P-256, lacks `CKA_DERIVE`, or an HSM without `CKM_ECDH1_DERIVE`/`CKD_SHA256_KDF`/
/// `CKM_AES_KEY_WRAP` fails at startup rather than at the first unwrap of a key created meanwhile.
pub(super) async fn probe_ecdh_kek(
    kms: &KMS,
    crypto_oracle: &dyn CryptoOracle,
    kek_uid: &str,
) -> KResult<()> {
    let mut value = Zeroizing::new(vec![0_u8; DERIVED_KEY_LENGTH]);
    kms.rng.fill_bytes(&mut value)?;
    let round_trip = async {
        let stored = ecdh_kek_wrap(kms, kek_uid, &value).await?;
        ecdh_kek_unwrap(kms, crypto_oracle, kek_uid, &stored).await
    };
    let recovered = round_trip.await.map_err(|e| {
        KmsError::ServerError(format!(
            "key_encryption_key {kek_uid}: the ecdh-aes-key-wrap round trip failed: {e}. The key \
             encryption key must be an HSM EC P-256 private key with CKA_DERIVE and its public \
             key {kek_uid}{SYSTEM_TAG_PUBLIC_KEY}, and the HSM must support CKM_ECDH1_DERIVE with \
             CKD_SHA256_KDF, an extractable derived AES key, and CKM_AES_KEY_WRAP"
        ))
    })?;
    if !openssl::memcmp::eq(&recovered, &value) {
        kms_bail!(
            "key_encryption_key {kek_uid}: the ecdh-aes-key-wrap round trip returned different \
             bytes"
        );
    }
    Ok(())
}
