//! Transport of the `CKM_RSA_AES_KEY_WRAP` value of an HSM RSA key encryption key without it
//! crossing the KMS↔HSM channel in clear (`key_encryption_key_transport_key`).
//!
//! - Wrap: the server RSA-OAEP encrypts the value itself with the KEK public key.
//! - Unwrap: the HSM recovers the value from the RSA-OAEP block inside a session and returns it
//!   AES-KW wrapped under a key derived by ECDH (P-256, ANSI X9.63 SHA-256 KDF) between the HSM
//!   transport key and an ephemeral server key generated for this one unwrap.

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::HashingAlgorithm, kmip_2_1::extra::tagging::SYSTEM_TAG_PUBLIC_KEY,
    },
    cosmian_kms_crypto::{
        crypto::{
            kdf::x963_kdf::x963_kdf_sha256, rsa::ckm_rsa_pkcs_oaep::ckm_rsa_pkcs_oaep_key_wrap,
            symmetric::rfc3394::rfc3394_unwrap,
        },
        openssl::kmip_public_key_to_openssl,
    },
    cosmian_kms_interfaces::{CryptoOracle, EcdhRewrap},
};
use openssl::{
    bn::BigNumContext,
    derive::Deriver,
    ec::{EcGroup, EcKey, PointConversionForm},
    hash::{MessageDigest, hash},
    nid::Nid,
    pkey::{PKey, Public},
};
use zeroize::Zeroizing;

use crate::{core::KMS, error::KmsError, kms_bail, result::KResult};

/// Length of the AES-256 key derived by ECDH, and of the transport value.
const DERIVED_KEY_LENGTH: usize = 32;

/// The public key `uid` of the HSM, read through the HSM objects store.
async fn hsm_public_key(kms: &KMS, uid: &str) -> KResult<PKey<Public>> {
    let owm = kms
        .database
        .retrieve_object_arc(uid)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(uid.to_owned()))?;
    Ok(kmip_public_key_to_openssl(owm.object())?)
}

/// RSA-OAEP of `transport_value` with the public key of the HSM RSA key encryption key
/// `kek_public_uid`, computed by the server so the value is never sent to the HSM.
pub(super) async fn encrypt_with_kek_public_key(
    kms: &KMS,
    kek_public_uid: &str,
    oaep_sha256: bool,
    transport_value: &[u8],
) -> KResult<Vec<u8>> {
    let public_key = hsm_public_key(kms, kek_public_uid).await?;
    let hash = if oaep_sha256 {
        HashingAlgorithm::SHA256
    } else {
        HashingAlgorithm::SHA1
    };
    Ok(ckm_rsa_pkcs_oaep_key_wrap(
        &public_key,
        hash,
        hash,
        None,
        transport_value,
    )?)
}

/// Recover the transport value of the RSA-OAEP block `wrapped` (under the HSM RSA key `kek_uid`)
/// through the ECDH transport key `transport_uid`, whose public key is `<transport_uid>_pk`.
pub(super) async fn recover_transport_value(
    kms: &KMS,
    crypto_oracle: &dyn CryptoOracle,
    kek_uid: &str,
    transport_uid: &str,
    oaep_sha256: bool,
    wrapped: &[u8],
) -> KResult<Zeroizing<Vec<u8>>> {
    let hsm_public = hsm_public_key(kms, &format!("{transport_uid}_pk")).await?;
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let mut ctx = BigNumContext::new()?;
    let hsm_point = hsm_public.ec_key()?.public_key().to_bytes(
        &group,
        PointConversionForm::UNCOMPRESSED,
        &mut ctx,
    )?;
    // a P-256 key only: `to_bytes` above fails for a point of another curve
    let ephemeral = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let peer_point = ephemeral.ec_key()?.public_key().to_bytes(
        &group,
        PointConversionForm::UNCOMPRESSED,
        &mut ctx,
    )?;
    // binds the derived key to this KEK and both public keys, hashed to a fixed 32 bytes because
    // HSMs may cap the KDF SharedInfo length
    let shared_info = hash(
        MessageDigest::sha256(),
        &[kek_uid.as_bytes(), &hsm_point, &peer_point].concat(),
    )?;
    let rewrapped = crypto_oracle
        .rewrap_under_ecdh(
            kek_uid,
            transport_uid,
            EcdhRewrap {
                wrapped,
                oaep_sha256,
                peer_point: &peer_point,
                shared_info: &shared_info,
            },
        )
        .await?;
    let mut deriver = Deriver::new(&ephemeral)?;
    deriver.set_peer(&hsm_public)?;
    let shared_secret = Zeroizing::new(deriver.derive_to_vec()?);
    let wrapping_key = x963_kdf_sha256(&shared_secret, &shared_info, DERIVED_KEY_LENGTH)?;
    Ok(rfc3394_unwrap(&rewrapped, &wrapping_key)?)
}

/// Startup check of `key_encryption_key_transport_key`: one transport round trip through the HSM,
/// so a transport key without `CKA_DERIVE`, on another slot, or an HSM without
/// `CKM_ECDH1_DERIVE`/`CKD_SHA256_KDF`/`CKM_AES_KEY_WRAP` fails at startup rather than at the
/// first unwrap of a key created meanwhile.
pub(super) async fn probe_kek_transport(
    kms: &KMS,
    crypto_oracle: &dyn CryptoOracle,
    kek_uid: &str,
    transport_uid: &str,
) -> KResult<()> {
    let mut value = Zeroizing::new(vec![0_u8; DERIVED_KEY_LENGTH]);
    kms.rng.fill_bytes(&mut value)?;
    let round_trip = async {
        let wrapped = encrypt_with_kek_public_key(
            kms,
            &format!("{kek_uid}{SYSTEM_TAG_PUBLIC_KEY}"),
            true,
            &value,
        )
        .await?;
        recover_transport_value(kms, crypto_oracle, kek_uid, transport_uid, true, &wrapped).await
    };
    let recovered = round_trip.await.map_err(|e| {
        KmsError::ServerError(format!(
            "key_encryption_key_transport_key {transport_uid}: the transport round trip with \
             {kek_uid} failed: {e}. The transport key must be an EC P-256 private key with \
             CKA_DERIVE on the HSM slot of the key encryption key, with its public key \
             {transport_uid}{SYSTEM_TAG_PUBLIC_KEY}, and the HSM must support CKM_ECDH1_DERIVE \
             with CKD_SHA256_KDF and CKM_AES_KEY_WRAP"
        ))
    })?;
    if !openssl::memcmp::eq(&recovered, &value) {
        kms_bail!(
            "key_encryption_key_transport_key {transport_uid}: the transport round trip \
             returned different bytes"
        );
    }
    Ok(())
}
