//! `systemd` credentials backend.
//!
//! The service manager decrypts the credentials declared with `LoadCredentialEncrypted=`
//! (typically sealed to the TPM2 with `systemd-creds encrypt --with-key=tpm2`) into a private
//! in-memory directory and exports its path in `$CREDENTIALS_DIRECTORY`. This backend reads
//! one file of that directory per `secret://<name>` URI, so no secret is stored in clear text
//! on disk and no network call is needed at startup.

use std::{fs, io::ErrorKind, path::Path};

use zeroize::Zeroizing;

use super::{SecretBackend, SecretBackendError, SecretResult, SystemdCredsBackendConfig};

pub(super) struct SystemdCredsBackend {
    directory: Option<String>,
}

impl SystemdCredsBackend {
    pub(super) fn new(cfg: &SystemdCredsBackendConfig) -> Self {
        Self {
            directory: cfg.credentials_directory.clone(),
        }
    }
}

/// Extract the credential name of a `secret://<name>` URI.
///
/// The name must be a single path component: a separator or a `..` would let a config file
/// escape the credentials directory.
fn credential_name(uri: &str) -> SecretResult<&str> {
    let name = uri
        .strip_prefix("secret://")
        .ok_or_else(|| SecretBackendError(format!("Invalid secret URI: {uri}")))?;
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
        return Err(SecretBackendError(format!(
            "systemd-creds URI must be secret://<credential-name> (no path separator), got: {uri}"
        )));
    }
    Ok(name)
}

impl SecretBackend for SystemdCredsBackend {
    fn resolve(&self, uri: &str) -> SecretResult<String> {
        let name = credential_name(uri)?;
        let directory = self
            .directory
            .as_deref()
            .filter(|d| !d.is_empty())
            .ok_or_else(|| {
                SecretBackendError(format!(
                    "CREDENTIALS_DIRECTORY is not set; cannot load credential '{name}'. Declare \
                     it with LoadCredentialEncrypted={name}:<file> in the systemd unit"
                ))
            })?;
        let path = Path::new(directory).join(name);
        let content = Zeroizing::new(fs::read_to_string(&path).map_err(|e| {
            if e.kind() == ErrorKind::NotFound {
                SecretBackendError(format!(
                    "systemd credential '{name}' not found in {directory}; declare it with \
                     LoadCredentialEncrypted={name}:<file> in the systemd unit"
                ))
            } else {
                SecretBackendError(format!(
                    "cannot read systemd credential '{name}' from {directory}: {e}"
                ))
            }
        })?);
        // `echo secret | systemd-creds encrypt` stores a trailing newline that is not part of
        // the secret.
        let secret = content
            .strip_suffix('\n')
            .map_or(content.as_str(), |s| s.strip_suffix('\r').unwrap_or(s));
        if secret.is_empty() {
            return Err(SecretBackendError(format!(
                "systemd credential '{name}' is empty"
            )));
        }
        Ok(secret.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir(tempfile::TempDir);

    impl TestDir {
        fn new() -> Self {
            Self(tempfile::TempDir::new().expect("create test credentials directory"))
        }

        fn backend(&self) -> SystemdCredsBackend {
            SystemdCredsBackend {
                directory: Some(self.0.path().to_string_lossy().into_owned()),
            }
        }

        fn path(&self) -> &Path {
            self.0.path()
        }
    }

    #[test]
    fn resolves_credential_file_and_strips_trailing_newline() {
        let dir = TestDir::new();
        fs::write(dir.path().join("hsm-pin"), "1234\n").expect("write credential");
        fs::write(dir.path().join("raw"), "5678").expect("write credential");
        let backend = dir.backend();
        assert_eq!(
            backend.resolve("secret://hsm-pin").expect("resolve"),
            "1234"
        );
        assert_eq!(backend.resolve("secret://raw").expect("resolve"), "5678");
    }

    #[test]
    fn missing_directory_is_an_error_naming_the_credential() {
        let backend = SystemdCredsBackend { directory: None };
        let err = backend.resolve("secret://hsm-pin").expect_err("must fail");
        assert!(err.0.contains("hsm-pin"), "{err}");
        assert!(err.0.contains("CREDENTIALS_DIRECTORY"), "{err}");
    }

    #[test]
    fn missing_file_is_an_error_naming_the_credential() {
        let dir = TestDir::new();
        let err = dir
            .backend()
            .resolve("secret://hsm-pin")
            .expect_err("must fail");
        assert!(err.0.contains("hsm-pin"), "{err}");
    }

    #[test]
    fn empty_credential_is_rejected() {
        let dir = TestDir::new();
        fs::write(dir.path().join("hsm-pin"), "\n").expect("write credential");
        dir.backend()
            .resolve("secret://hsm-pin")
            .expect_err("an empty credential must fail");
    }

    #[test]
    fn names_escaping_the_directory_are_rejected() {
        let dir = TestDir::new();
        let backend = dir.backend();
        for uri in [
            "secret://../etc/passwd",
            "secret://..",
            "secret://.",
            "secret://a/b",
            "secret://",
            "vault://x",
        ] {
            assert!(backend.resolve(uri).is_err(), "{uri} must be rejected");
        }
    }
}
