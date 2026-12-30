//! Generates one `#[tokio::test]` per test vector (`manifest.toml` directory under `test_vectors`) into
//! `$OUT_DIR/vector_tests.rs`, included by `vector_runner::tests`: adding a vector touches no shared file.
//! The test name is `test_vec_<path under test_vectors, every non-alphanumeric character replaced by _>`;
//! gating comes from the manifest (`non_fips`, `fips_only`, `ignore`, `custom_test`, `skip_windows`,
//! see `TestManifest`).

use std::{
    collections::BTreeMap,
    env,
    error::Error,
    fmt::Write as _,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
};

use serde::Deserialize;

/// The manifest keys this script reads; `vector_runner::TestManifest` documents them.
#[derive(Deserialize)]
struct Gating {
    #[serde(default)]
    non_fips: bool,
    #[serde(default)]
    fips_only: bool,
    #[serde(default)]
    ignore: Option<String>,
    #[serde(default)]
    custom_test: bool,
    #[serde(default)]
    skip_windows: Option<String>,
}

/// Vector directories under `dir`, keyed by their `/`-separated path relative to `root`.
fn walk(
    dir: &Path,
    root: &Path,
    out: &mut BTreeMap<String, PathBuf>,
) -> Result<(), Box<dyn Error>> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            walk(&path, root, out)?;
        } else if path.file_name().is_some_and(|n| n == "manifest.toml") {
            let rel = dir
                .strip_prefix(root)?
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            out.insert(rel, path);
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let root = Path::new(&env::var("CARGO_MANIFEST_DIR")?).join("../../test_vectors");
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "cargo:rerun-if-changed=build.rs")?;
    writeln!(stdout, "cargo:rerun-if-changed=../../test_vectors")?; // cargo scans a directory recursively
    let mut vectors = BTreeMap::new();
    if root.is_dir() {
        walk(&root, &root, &mut vectors)?;
    } else {
        writeln!(
            stdout,
            "cargo:warning=test_vectors not found: no vector tests generated"
        )?;
    }
    let mut code = String::new();
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    for (rel, manifest) in vectors {
        // test_kmip_version_matrix walks these itself
        if rel.starts_with("fips/kmip_versions/") {
            continue;
        }
        let gating: Gating = toml::from_str(&fs::read_to_string(&manifest)?)
            .map_err(|e| format!("{}: {e}", manifest.display()))?;
        if gating.custom_test {
            continue;
        }
        let ident = format!(
            "test_vec_{}",
            rel.to_ascii_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect::<String>()
        );
        if let Some(other) = names.insert(ident.clone(), rel.clone()) {
            return Err(format!(
                "test vectors {other} and {rel} both map to the test name {ident}: rename one"
            )
            .into());
        }
        if gating.non_fips || rel.starts_with("non-fips/") {
            code.push_str("#[cfg(feature = \"non-fips\")]\n");
        }
        if gating.fips_only {
            code.push_str("#[cfg(not(feature = \"non-fips\"))]\n");
        }
        if let Some(reason) = gating.skip_windows {
            writeln!(code, "// not on Windows: {reason}")?;
            code.push_str("#[cfg(not(target_os = \"windows\"))]\n");
        }
        if let Some(reason) = gating.ignore {
            writeln!(code, "#[ignore = {reason:?}]")?;
        }
        writeln!(
            code,
            "#[tokio::test]\nasync fn {ident}() -> Result<(), KmsClientError> {{\n    crate::init_test_logging();\n    \
             run_test_vector(\"test_vectors/{rel}\").await\n}}\n"
        )?;
    }
    fs::write(
        Path::new(&env::var("OUT_DIR")?).join("vector_tests.rs"),
        code,
    )?;
    Ok(())
}
