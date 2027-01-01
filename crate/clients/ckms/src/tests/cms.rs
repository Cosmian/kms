//! Integration tests of `ckms cms` against the shared test server.

use cosmian_kms_cli_actions::reexport::cosmian_kms_client::{
    cosmian_kmip::{
        kmip_2_1::kmip_types::LinkType,
        ttlv::{TTLV, from_ttlv},
    },
    kmip_2_1::kmip_attributes::Attributes,
    read_from_json_file,
    reexport::cosmian_kms_client_utils::{
        certificate_utils::Algorithm, export_utils::CertificateExportFormat,
    },
};
use serial_test::serial;
use tempfile::TempDir;
use test_kms_server::start_default_test_kms_server;

use crate::{
    error::{CosmianError, result::CosmianResult},
    tests::{
        certificates::{
            certify::{CertifyOp, certify},
            export::export_certificate,
        },
        utils::{owner_config, run_ckms, run_ckms_expect_error},
    },
};

#[cfg(unix)]
fn assert_owner_only(path: &str) -> CosmianResult<()> {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(path)?.permissions().mode() & 0o777, 0o600);
    Ok(())
}

#[cfg(not(unix))]
#[expect(clippy::unnecessary_wraps, reason = "same signature as the Unix check")]
const fn assert_owner_only(_path: &str) -> CosmianResult<()> {
    Ok(())
}

/// A self-signed RSA certificate that can sign and be enveloped to. Returns its id and the
/// id of its private key.
fn create_signer(conf: &str, dir: &TempDir) -> CosmianResult<(String, String)> {
    let cert_id = certify(
        conf,
        CertifyOp {
            generate_keypair: true,
            subject_name: Some("C=FR, O=KMS Test, CN=ckms cms signer".to_owned()),
            algorithm: Some(Algorithm::RSA2048),
            ..Default::default()
        },
    )?;
    let exported = dir.path().join(format!("{cert_id}.json"));
    export_certificate(
        conf,
        &cert_id,
        exported.to_str().unwrap(),
        Some(CertificateExportFormat::JsonTtlv),
        None,
        true, // attributes are exported with --allow-revoked
    )?;
    let ttlv: TTLV = read_from_json_file(&dir.path().join(format!("{cert_id}.attributes.json")))?;
    let attributes: Attributes = from_ttlv(&ttlv)?;
    let key_id = attributes
        .get_link(LinkType::PrivateKeyLink)
        .ok_or_else(|| CosmianError::Default("the certificate has no private key link".to_owned()))?
        .to_string();
    // `certify` creates the key pair without the usages CMS needs.
    run_ckms(
        conf,
        &[
            "attributes",
            "set",
            "--id",
            &key_id,
            "--key-usage",
            "sign",
            "--key-usage",
            "decrypt",
        ],
    )?;
    Ok((cert_id, key_id))
}

#[tokio::test]
#[serial]
async fn test_cms_sign_and_verify() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let dir = TempDir::new()?;
    let (cert_id, key_id) = create_signer(&conf, &dir)?;
    let path = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
    let (data, p7s) = (path("data.bin"), path("data.p7s"));
    std::fs::write(&data, b"the document to sign")?;

    for detached in [false, true] {
        let mut sign = vec!["cms", "sign", "-k", &key_id, "-i", &data, "-o", &p7s];
        let mut verify = vec![
            "cms",
            "verify",
            "--cms",
            &p7s,
            "--ca-certificate-id",
            &cert_id,
        ];
        if detached {
            sign.push("--detached");
            verify.extend(["-i", &data]);
        }
        run_ckms(&conf, &sign)?;
        let out = run_ckms(&conf, &verify)?;
        assert!(out.contains("Signature verified"), "{out}");
    }

    // `--hash-algorithm` picks the digest: SHA-512 is in the message, SHA-1 is refused.
    run_ckms(
        &conf,
        &[
            "cms",
            "sign",
            "-k",
            &key_id,
            "-i",
            &data,
            "-o",
            &p7s,
            "--hash-algorithm",
            "SHA-512",
        ],
    )?;
    let sha512_oid = [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
    ];
    assert!(
        std::fs::read(&p7s)?
            .windows(sha512_oid.len())
            .any(|w| w == sha512_oid)
    );
    let out = run_ckms(
        &conf,
        &[
            "cms",
            "verify",
            "--cms",
            &p7s,
            "--ca-certificate-id",
            &cert_id,
        ],
    )?;
    assert!(out.contains("Signature verified"), "{out}");
    let err = run_ckms_expect_error(
        &conf,
        &[
            "cms",
            "sign",
            "-k",
            &key_id,
            "-i",
            &data,
            "-o",
            &p7s,
            "--hash-algorithm",
            "SHA-1",
        ],
    )?;
    assert!(err.contains("not supported"), "{err}");

    // The detached signature does not verify another content.
    let other = path("other.bin");
    std::fs::write(&other, b"another document")?;
    run_ckms(
        &conf,
        &[
            "cms",
            "sign",
            "-k",
            &key_id,
            "-i",
            &data,
            "-o",
            &p7s,
            "--detached",
        ],
    )?;
    let err = run_ckms_expect_error(
        &conf,
        &[
            "cms",
            "verify",
            "--cms",
            &p7s,
            "-i",
            &other,
            "--ca-certificate-id",
            &cert_id,
        ],
    )?;
    assert!(!err.contains("Signature verified"), "{err}");
    Ok(())
}

#[tokio::test]
#[serial]
async fn test_cms_envelope_and_open() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let dir = TempDir::new()?;
    let (cert_id, key_id) = create_signer(&conf, &dir)?;
    let (other_cert_id, other_key_id) = create_signer(&conf, &dir)?;
    let (_, stranger_key_id) = create_signer(&conf, &dir)?;
    let path = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
    let (data, p7m, back) = (path("secret.bin"), path("secret.p7m"), path("back.bin"));
    std::fs::write(&data, b"the secret")?;

    run_ckms(
        &conf,
        &[
            "cms",
            "envelope",
            "--recipient-cert-id",
            &cert_id,
            "-i",
            &data,
            "-o",
            &p7m,
        ],
    )?;
    run_ckms(
        &conf,
        &["cms", "open", "-k", &key_id, "-i", &p7m, "-o", &back],
    )?;
    assert_eq!(std::fs::read(&back)?, b"the secret");
    // The decrypted content is private, like every other decrypt output.
    assert_owner_only(&back)?;
    // Edge: opening over an existing file keeps it owner-only.
    run_ckms(
        &conf,
        &["cms", "open", "-k", &key_id, "-i", &p7m, "-o", &back],
    )?;
    assert_owner_only(&back)?;

    // Another key cannot open it, and nothing is written.
    let stranger = path("stranger.bin");
    let err = run_ckms_expect_error(
        &conf,
        &[
            "cms",
            "open",
            "-k",
            &stranger_key_id,
            "-i",
            &p7m,
            "-o",
            &stranger,
        ],
    )?;
    assert!(
        err.contains("decryption_failed") || err.contains("Decryption failed"),
        "{err}"
    );
    assert!(!std::path::Path::new(&stranger).exists());

    // Two recipients with `--content-encryption-algorithm AES-128-CBC`: each key opens it.
    run_ckms(
        &conf,
        &[
            "cms",
            "envelope",
            "--recipient-cert-id",
            &cert_id,
            "--recipient-cert-id",
            &other_cert_id,
            "-i",
            &data,
            "-o",
            &p7m,
            "--content-encryption-algorithm",
            "AES-128-CBC",
        ],
    )?;
    let aes128_cbc_oid = [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02,
    ];
    assert!(
        std::fs::read(&p7m)?
            .windows(aes128_cbc_oid.len())
            .any(|w| w == aes128_cbc_oid)
    );
    for key in [&key_id, &other_key_id] {
        std::fs::remove_file(&back)?;
        run_ckms(&conf, &["cms", "open", "-k", key, "-i", &p7m, "-o", &back])?;
        assert_eq!(std::fs::read(&back)?, b"the secret");
    }
    let err = run_ckms_expect_error(
        &conf,
        &[
            "cms",
            "envelope",
            "--recipient-cert-id",
            &cert_id,
            "-i",
            &data,
            "-o",
            &p7m,
            "--content-encryption-algorithm",
            "DES-EDE3-CBC",
        ],
    )?;
    assert!(err.contains("not supported"), "{err}");
    Ok(())
}
