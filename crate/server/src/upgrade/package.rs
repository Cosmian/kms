//! Locating, downloading, verifying and installing Cosmian KMS packages.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt as _;

use super::cmd::{capture, command, on_path, run};
use crate::{kms_bail, kms_error, result::KResult};

pub(super) const INDEX_URL: &str = "https://package.cosmian.com/kms/";
pub(super) const BINARY: &str = "/usr/sbin/cosmian_kms";

// Key rotation means older binaries refuse newer releases (fail-closed).
// Copies of `nix/signing-keys/`: `cargo publish` packages only this crate, so the build cannot
// reach outside it. `embedded_signing_key_matches_the_packaging_key` keeps them in sync.
const SIGNING_KEY_ASC: &str = include_str!("signing_key.asc");
const SIGNING_KEY_ID: &str = include_str!("signing_key_id.txt");

const FIPS_MODULE: &str = "/usr/local/cosmian/lib/ossl-modules/fips.so";
const DYNAMIC_LIBCRYPTO: &str = "/usr/local/cosmian/lib/libcrypto.so.3";

/// Compile-time variant of this binary; the installed package must match it.
#[cfg(feature = "non-fips")]
pub(super) const FEATURES: &str = "non-fips";
/// Compile-time variant of this binary; the installed package must match it.
#[cfg(not(feature = "non-fips"))]
pub(super) const FEATURES: &str = "fips";

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum PackageFormat {
    Deb,
    Rpm,
}

impl PackageFormat {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Deb => "deb",
            Self::Rpm => "rpm",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Link {
    Static,
    Dynamic,
}

impl Link {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Dynamic => "dynamic",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(super) struct Installed {
    pub format: PackageFormat,
    pub name: String,
    /// `X.Y.Z`
    pub version: String,
    pub link: Link,
}

/// Parse the `MAJOR.MINOR.PATCH` core of a version, ignoring a `-revision` or `+build` suffix
/// (deb versions look like `5.30.0-1`).
pub(super) fn parse_version(s: &str) -> Option<[u32; 3]> {
    let core = s.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let version = [
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ];
    parts.next().is_none().then_some(version)
}

/// Parse a version that is exactly `X.Y.Z`, as used in package.cosmian.com paths.
pub(super) fn parse_exact_version(s: &str) -> Option<[u32; 3]> {
    let [a, b, c] = parse_version(s)?;
    (format!("{a}.{b}.{c}") == s).then_some([a, b, c])
}

/// Numeric maximum of the `X.Y.Z/` entries of the package.cosmian.com autoindex
/// (`last_build/`, `develop/`, `old_versions/` and similar are ignored).
pub(super) fn latest_version(index_html: &str) -> Option<String> {
    index_html
        .split("href=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next()?.strip_suffix('/'))
        .filter_map(|name| Some((parse_exact_version(name)?, name)))
        .max()
        .map(|(_, name)| name.to_owned())
}

/// `(is_fips, link)` of a package from its file list. Package names cannot be used: every RPM
/// variant is named `cosmian_kms_server`.
pub(super) fn variant_from_file_list(list: &str) -> (bool, Link) {
    let link = if list.contains(DYNAMIC_LIBCRYPTO) {
        Link::Dynamic
    } else {
        Link::Static
    };
    (list.contains(FIPS_MODULE), link)
}

async fn detect_deb() -> KResult<Option<(String, String, String)>> {
    if !on_path("dpkg-query") {
        return Ok(None);
    }
    let Ok(owner) = capture(&mut command("dpkg-query", ["-S", BINARY]), "dpkg-query -S").await
    else {
        return Ok(None);
    };
    let suffix = format!(": {BINARY}");
    let Some(name) = owner
        .lines()
        .find_map(|line| line.strip_suffix(&suffix))
        .and_then(|name| name.split(':').next())
    else {
        return Ok(None);
    };
    let version = capture(
        &mut command("dpkg-query", ["-W", "-f=${Version}", name]),
        "dpkg-query -W",
    )
    .await?;
    let files = capture(&mut command("dpkg-query", ["-L", name]), "dpkg-query -L").await?;
    Ok(Some((name.to_owned(), version, files)))
}

async fn detect_rpm() -> KResult<Option<(String, String, String)>> {
    if !on_path("rpm") {
        return Ok(None);
    }
    let Ok(owner) = capture(
        &mut command("rpm", ["-qf", "--qf", "%{NAME} %{VERSION}\\n", BINARY]),
        "rpm -qf",
    )
    .await
    else {
        return Ok(None);
    };
    let mut fields = owner.split_whitespace();
    let (Some(name), Some(version)) = (fields.next(), fields.next()) else {
        return Ok(None);
    };
    let files = capture(&mut command("rpm", ["-ql", name]), "rpm -ql").await?;
    Ok(Some((name.to_owned(), version.to_owned(), files)))
}

/// The package that owns `/usr/sbin/cosmian_kms`.
pub(super) async fn detect_installed() -> KResult<Installed> {
    let (format, found) = if let Some(found) = detect_deb().await? {
        (PackageFormat::Deb, found)
    } else if let Some(found) = detect_rpm().await? {
        (PackageFormat::Rpm, found)
    } else {
        kms_bail!("cosmian_kms is not installed from a Cosmian deb/rpm package");
    };
    let (name, raw_version, files) = found;
    let Some([a, b, c]) = parse_version(&raw_version) else {
        kms_bail!("cannot parse installed package version {raw_version}");
    };
    let (fips, link) = variant_from_file_list(&files);
    if fips != (FEATURES == "fips") {
        kms_bail!(
            "installed package variant ({}) does not match this binary ({FEATURES})",
            if fips { "fips" } else { "non-fips" }
        );
    }
    Ok(Installed {
        format,
        name,
        version: format!("{a}.{b}.{c}"),
        link,
    })
}

/// `(url, file name)` of a release package for this host architecture.
pub(super) fn package_url(
    format: PackageFormat,
    version: &str,
    link: Link,
    arch: &str,
) -> KResult<(String, String)> {
    let (dir_arch, file_arch) = match (arch, format) {
        ("x86_64", PackageFormat::Deb) => ("amd64", "amd64"),
        ("x86_64", PackageFormat::Rpm) => ("amd64", "x86_64"),
        ("aarch64", PackageFormat::Deb) => ("arm64", "arm64"),
        ("aarch64", PackageFormat::Rpm) => ("arm64", "aarch64"),
        _ => kms_bail!("unsupported architecture {arch}"),
    };
    let (fmt, link) = (format.as_str(), link.as_str());
    let file = format!("cosmian-kms-server-{FEATURES}-{link}-openssl_{version}_{file_arch}.{fmt}");
    let url = format!("{INDEX_URL}{version}/{fmt}/{dir_arch}/{FEATURES}/{link}/{file}");
    Ok((url, file))
}

pub(super) fn client() -> KResult<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .build()?)
}

/// Stream `url` into `dest` (mode 0600).
pub(super) async fn download(client: &reqwest::Client, url: &str, dest: &Path) -> KResult<()> {
    let response = client.get(url).send().await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        let file = url.rsplit('/').next().unwrap_or(url);
        let version = url
            .strip_prefix(INDEX_URL)
            .and_then(|rest| rest.split('/').next())
            .unwrap_or("?");
        kms_bail!("release {version} has no {file} on package.cosmian.com");
    }
    let mut response = response.error_for_status()?;
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(dest)
        .await?;
    while let Some(chunk) = response.chunk().await? {
        file.write_all(&chunk).await?;
    }
    file.sync_all().await?;
    Ok(())
}

/// Binary `OpenPGP` keyring from an ASCII-armored block.
pub(super) fn dearmor(armored: &str) -> KResult<Vec<u8>> {
    let mut body = String::new();
    let (mut in_block, mut in_headers) = (false, false);
    for line in armored.lines().map(str::trim) {
        if line.starts_with("-----BEGIN") {
            (in_block, in_headers) = (true, true);
            continue;
        }
        if line.starts_with("-----END") {
            break;
        }
        if !in_block {
            continue;
        }
        if in_headers {
            if line.is_empty() {
                in_headers = false;
                continue;
            }
            if line.contains(": ") {
                continue;
            }
            in_headers = false;
        }
        // CRC24 line
        if line.starts_with('=') && line.len() == 5 {
            continue;
        }
        body.push_str(line);
    }
    Ok(STANDARD.decode(body)?)
}

/// `<file>.asc`
pub(super) fn sig_path(file: &Path) -> PathBuf {
    let mut sig = OsString::from(file);
    sig.push(".asc");
    sig.into()
}

/// True iff a `[GNUPG:] VALIDSIG` line is signed by `key_id` (a suffix of the signing key or
/// primary key fingerprint, compared case-insensitively).
pub(super) fn validsig_matches(status: &str, key_id: &str) -> bool {
    let key_id = key_id.to_ascii_uppercase();
    status
        .lines()
        .filter_map(|line| line.strip_prefix("[GNUPG:] VALIDSIG "))
        .any(|rest| {
            let fields: Vec<&str> = rest.split_whitespace().collect();
            // fields: signing key fingerprint, …, 10th: primary key fingerprint
            [fields.first(), fields.get(9)]
                .into_iter()
                .flatten()
                .any(|fpr| fpr.to_ascii_uppercase().ends_with(&key_id))
        })
}

/// Verify the detached signature `sig` of `file` against the embedded Cosmian signing key.
/// `packages_dir` receives the keyring and a private `GNUPGHOME`.
pub(super) async fn verify_signature(file: &Path, sig: &Path, packages_dir: &Path) -> KResult<()> {
    let keyring = packages_dir.join("cosmian-kms-public.gpg");
    tokio::fs::write(&keyring, dearmor(SIGNING_KEY_ASC)?).await?;
    let gnupg = packages_dir.join("gnupg");
    tokio::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&gnupg)
        .await?;
    let output = command("gpgv", ["--status-fd", "1", "--keyring"])
        .arg(&keyring)
        .arg(sig)
        .arg(file)
        .env("GNUPGHOME", &gnupg)
        .output()
        .await
        .map_err(|e| kms_error!("gpgv: cannot run: {e}"))?;
    if !output.status.success()
        || !validsig_matches(
            &String::from_utf8_lossy(&output.stdout),
            SIGNING_KEY_ID.trim(),
        )
    {
        kms_bail!("signature verification failed for {}", file.display());
    }
    Ok(())
}

/// Check that a downloaded package is the expected name, version and variant.
pub(super) async fn check_package_file(
    format: PackageFormat,
    file: &Path,
    expected_name: &str,
    expected_version: &str,
    link: Link,
) -> KResult<()> {
    let (name, version, files) = match format {
        PackageFormat::Deb => {
            let field = |f: &'static str| async move {
                capture(command("dpkg-deb", ["-f"]).arg(file).arg(f), "dpkg-deb -f")
                    .await
                    .map(|v| v.trim().to_owned())
            };
            (
                field("Package").await?,
                field("Version").await?,
                capture(command("dpkg-deb", ["-c"]).arg(file), "dpkg-deb -c").await?,
            )
        }
        PackageFormat::Rpm => {
            let id = capture(
                command("rpm", ["-qp", "--qf", "%{NAME} %{VERSION}\\n"]).arg(file),
                "rpm -qp",
            )
            .await?;
            let mut fields = id.split_whitespace();
            (
                fields.next().unwrap_or_default().to_owned(),
                fields.next().unwrap_or_default().to_owned(),
                capture(command("rpm", ["-qlp"]).arg(file), "rpm -qlp").await?,
            )
        }
    };
    if name != expected_name
        || parse_version(&version) != parse_version(expected_version)
        || variant_from_file_list(&files) != (FEATURES == "fips", link)
    {
        kms_bail!(
            "{} is {name} {version}, expected {expected_name} {expected_version} ({FEATURES}, {})",
            file.display(),
            link.as_str()
        );
    }
    Ok(())
}

/// Install a package. `downgrade` allows an older version (rollback).
pub(super) async fn install(format: PackageFormat, file: &Path, downgrade: bool) -> KResult<()> {
    let (tool, mut cmd) = match format {
        PackageFormat::Deb => {
            // kms.toml is a dpkg conffile: without --force-confold, dpkg prompts.
            let mut cmd = command("dpkg", ["--force-confold", "--force-downgrade", "-i"]);
            cmd.env("DEBIAN_FRONTEND", "noninteractive");
            ("dpkg", cmd)
        }
        PackageFormat::Rpm => {
            let mut cmd = command("rpm", ["-U"]);
            if downgrade {
                // Same version: the target may have failed before replacing the current package.
                cmd.args(["--oldpackage", "--replacepkgs"]);
            }
            ("rpm", cmd)
        }
    };
    cmd.arg(file);
    run(&mut cmd, &format!("{tool} install of {}", file.display())).await
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use super::{
        FEATURES, Link, PackageFormat, SIGNING_KEY_ASC, SIGNING_KEY_ID, dearmor, latest_version,
        package_url, parse_version, validsig_matches, variant_from_file_list, verify_signature,
    };
    use crate::result::KResult;

    #[test]
    fn parses_deb_and_plain_versions() {
        assert_eq!(parse_version("5.30.0-1"), Some([5, 30, 0]));
        assert_eq!(parse_version("5.30.0"), Some([5, 30, 0]));
        assert_eq!(parse_version("5.30"), None);
        assert_eq!(parse_version("5.30.0.1"), None);
    }

    #[test]
    fn latest_is_numeric_maximum_of_releases_only() {
        let html = r#"<a href="../">../</a><a href="5.9.0/">5.9.0/</a><a href="5.10.0/">5.10.0/</a>
<a href="5.30.0/">5.30.0/</a><a href="last_build/">last_build/</a><a href="develop/">develop/</a>
<a href="old_versions/">old_versions/</a>"#;
        assert_eq!(latest_version(html).as_deref(), Some("5.30.0"));
        assert_eq!(latest_version("<a href=\"develop/\">develop/</a>"), None);
    }

    #[test]
    fn url_for_arch() -> KResult<()> {
        let (url, file) = package_url(PackageFormat::Rpm, "5.30.0", Link::Dynamic, "aarch64")?;
        assert_eq!(
            url,
            format!(
                "https://package.cosmian.com/kms/5.30.0/rpm/arm64/{FEATURES}/dynamic/cosmian-kms-server-{FEATURES}-dynamic-openssl_5.30.0_aarch64.rpm"
            )
        );
        assert!(file.ends_with("_5.30.0_aarch64.rpm"));
        package_url(PackageFormat::Deb, "5.30.0", Link::Static, "riscv64").unwrap_err();
        Ok(())
    }

    #[test]
    fn variant_detection() {
        let fips_static = "./usr/sbin/cosmian_kms\n./usr/local/cosmian/lib/ossl-modules/fips.so\n";
        let dynamic = "./usr/local/cosmian/lib/libcrypto.so.3 -> libcrypto.so.3.6\n";
        assert_eq!(variant_from_file_list(fips_static), (true, Link::Static));
        assert_eq!(variant_from_file_list(dynamic), (false, Link::Dynamic));
    }

    #[test]
    fn signing_key_is_a_public_key_packet() -> KResult<()> {
        let key = dearmor(SIGNING_KEY_ASC)?;
        assert!(matches!(key.first(), Some(0x99 | 0xC6)));
        Ok(())
    }

    #[test]
    fn embedded_signing_key_matches_the_packaging_key() -> KResult<()> {
        let keys = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../nix/signing-keys");
        assert_eq!(
            SIGNING_KEY_ASC,
            std::fs::read_to_string(keys.join("cosmian-kms-public.asc"))?
        );
        assert_eq!(
            SIGNING_KEY_ID,
            std::fs::read_to_string(keys.join("key-id.txt"))?
        );
        Ok(())
    }

    #[test]
    fn validsig_accepts_only_the_signing_key() {
        let key = SIGNING_KEY_ID.trim();
        let good = "[GNUPG:] GOODSIG X\n[GNUPG:] VALIDSIG 0000000000000000000000007F75AA96EF5A5E71 2025-01-01 1 0 4 0 1 8 00 0000000000000000000000007F75AA96EF5A5E71";
        assert!(validsig_matches(good, key));
        // Each of the two fingerprint fields matches on its own.
        let only_first = "[GNUPG:] VALIDSIG 0000000000000000000000007F75AA96EF5A5E71 d 1 0 4 0 1 8 00 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let only_primary = "[GNUPG:] VALIDSIG AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA d 1 0 4 0 1 8 00 0000000000000000000000007F75AA96EF5A5E71";
        assert!(validsig_matches(only_first, key));
        assert!(validsig_matches(only_primary, key));
        let other = "[GNUPG:] VALIDSIG AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA 2025-01-01 1 0 4 0 1 8 00 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        assert!(!validsig_matches(other, key));
        assert!(!validsig_matches("[GNUPG:] BADSIG 7F75AA96EF5A5E71 x", key));
    }

    #[tokio::test]
    #[ignore = "local-only: downloads a published package from package.cosmian.com and runs gpgv; run it before changing the upgrade signature check or the signing key"]
    async fn verifies_published_package() -> KResult<()> {
        let dir = tempfile::TempDir::new()?;
        let client = super::client()?;
        let (url, file) = package_url(PackageFormat::Deb, "5.30.0", Link::Static, "aarch64")?;
        let deb = dir.path().join(&file);
        super::download(&client, &url, &deb).await?;
        let sig = super::sig_path(&deb);
        super::download(&client, &format!("{url}.asc"), &sig).await?;
        verify_signature(&deb, &sig, dir.path()).await?;
        let mut bytes = tokio::fs::read(&deb).await?;
        bytes[0] ^= 1;
        tokio::fs::write(&deb, bytes).await?;
        let err = verify_signature(&deb, &sig, dir.path()).await.unwrap_err();
        assert!(err.to_string().contains("signature verification failed"));
        Ok(())
    }
}
