use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

/// Canonical OpenSSL versions and SHA-256, shared with the Nix build, the packaging scripts and CI.
/// The newest CMVP-validated FIPS provider (`fips`) is built separately from the main library
/// (`main`) and loaded at runtime, exactly as the Nix build does (`nix/common.nix`).
const OPENSSL_VERSIONS: &str = include_str!("openssl_versions.json");

/// One entry of `openssl_versions.json` with its derived download coordinates.
struct OpensslSource {
    version: String,
    tarball: String,
    url: String,
    sha256: String,
}

impl OpensslSource {
    fn load(which: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let json: serde_json::Value = serde_json::from_str(OPENSSL_VERSIONS)?;
        let field = |key: &str| -> Result<String, String> {
            json.get(which)
                .and_then(|entry| entry.get(key))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| format!("openssl_versions.json: missing {which}.{key}"))
        };
        let version = field("version")?;
        let tarball = format!("openssl-{version}.tar.gz");
        Ok(Self {
            url: format!("https://package.cosmian.com/openssl/{tarball}"),
            sha256: field("sha256")?,
            tarball,
            version,
        })
    }
}

/// Shared-library extension of the target (not the build host) OS.
fn mod_ext() -> &'static str {
    if env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "macos") {
        "dylib"
    } else {
        "so"
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-env-changed=OPENSSL_DIR");
    println!("cargo:rerun-if-env-changed=CARGO_TARGET_DIR");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_NON_FIPS");
    println!("cargo:rerun-if-env-changed=CFLAGS");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=openssl_versions.json");

    // Skip OpenSSL build on Windows
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if os == "windows" {
        println!("cargo:warning=Skipping OpenSSL build on Windows");
        return Ok(());
    }

    let fips_mode = env::var("CARGO_FEATURE_NON_FIPS").is_err();

    // Resolve workspace root: crate/crypto -> crate -> repo root
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or(&manifest_dir)
        .to_path_buf();

    let target_dir = env::var_os("CARGO_TARGET_DIR").map_or_else(
        || workspace_root.join("target"),
        |s| Path::new(&s).to_path_buf(),
    );

    // Prefer Nix-provided OpenSSL if available; do not override its wrapper config
    if let Ok(dir) = env::var("OPENSSL_DIR") {
        let openssl_dir = PathBuf::from(&dir);
        let conf_path = openssl_dir.join("ssl").join("openssl.cnf");
        let modules_dir = openssl_dir.join("lib").join("ossl-modules");
        if conf_path.exists() && modules_dir.exists() {
            // Under Nix, runtime environment is configured by the dev shell/wrapper.
            // Do not emit OPENSSL_CONF here to avoid overriding wrapper config.
            // OPENSSL_MODULES is also provided by the shell, so no need to emit.
            println!("cargo:warning=Detected Nix environment; skipping local OpenSSL build");
            return Ok(());
        }
    }

    // Not in Nix or OPENSSL_DIR missing: build or reuse local OpenSSL
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_else(|_| "unknown-arch".into());
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_else(|_| "unknown-os".into());

    let main_src = OpensslSource::load("main")?;
    let main_prefix = if fips_mode {
        target_dir.join(format!("openssl-{}-{os}-{arch}", main_src.version))
    } else {
        target_dir.join(format!("openssl-non-fips-{}-{os}-{arch}", main_src.version))
    };
    let out_dir_os = env::var_os("OUT_DIR").ok_or("OUT_DIR is not set")?;
    let out_dir = Path::new(&out_dir_os);
    let build_root = out_dir.join("openssl_build_crypto");
    drop(fs::create_dir_all(&build_root));
    drop(fs::create_dir_all(&main_prefix));

    // Build the main OpenSSL if not present. It never contains a FIPS provider built from
    // the main sources: that provider is not CMVP-validated. A non-FIPS tree cached before
    // `enable-lms` was added still defines `OPENSSL_NO_LMS` and is rebuilt.
    let lms_missing = !fips_mode
        && fs::read_to_string(main_prefix.join("include/openssl/configuration.h"))
            .is_ok_and(|h| h.contains("define OPENSSL_NO_LMS"));
    if lms_missing || !main_prefix.join("lib/libcrypto.a").exists() {
        drop(build_and_install_openssl(&OpensslBuildParams {
            workspace_root: &workspace_root,
            build_root: &build_root,
            version: &main_src.version,
            tarball: &main_src.tarball,
            url: &main_src.url,
            sha256: &main_src.sha256,
            install_prefix: &main_prefix,
            enable_fips: false,
            enable_legacy: !fips_mode,
        }));
    }

    // Normalize provider layout
    normalize_provider_layout(&main_prefix);
    if fips_mode {
        // Build the CMVP-validated FIPS provider in its own prefix, then copy
        // `fips.{so,dylib}`, `openssl.cnf` and `fipsmodule.cnf` into the main prefix.
        let fips_src = OpensslSource::load("fips")?;
        let fips_prefix = target_dir.join(format!(
            "openssl-fips-provider-{}-{os}-{arch}",
            fips_src.version
        ));
        drop(fs::create_dir_all(&fips_prefix));
        let mod_ext = mod_ext();
        if !fips_prefix
            .join(format!("lib/ossl-modules/fips.{mod_ext}"))
            .exists()
            && !fips_prefix
                .join(format!("lib64/ossl-modules/fips.{mod_ext}"))
                .exists()
        {
            drop(build_and_install_openssl(&OpensslBuildParams {
                workspace_root: &workspace_root,
                build_root: &build_root,
                version: &fips_src.version,
                tarball: &fips_src.tarball,
                url: &fips_src.url,
                sha256: &fips_src.sha256,
                install_prefix: &fips_prefix,
                enable_fips: true,
                enable_legacy: false,
            }));
        }
        normalize_provider_layout(&fips_prefix);
        write_fipsmodule_cnf(&fips_prefix, mod_ext)?;
        integrate_assets_into_main(&main_prefix, Some(&fips_prefix));
        // Always re-patch openssl.cnf to use the local fipsmodule.cnf path.
        // This is needed when the nix build has overwritten openssl.cnf with the
        // production path (/usr/local/cosmian/lib/ssl/fipsmodule.cnf).
        patch_fipsmodule_include(&main_prefix);
    }

    // Emit link + runtime env to use our local OpenSSL
    println!("cargo:rustc-env=OPENSSL_DIR={}", main_prefix.display());
    println!(
        "cargo:rustc-link-search=native={}/lib",
        main_prefix.display()
    );
    // Our OpenSSL build is configured with `no-shared`, but some environments (e.g. Nix)
    // may still provide dynamic libs. Prefer static when present, otherwise fall back
    // to dynamic to avoid link failures like "could not find native static library 'crypto'".
    let lib_dir = main_prefix.join("lib");
    let has_static_crypto = lib_dir.join("libcrypto.a").exists();
    let has_static_ssl = lib_dir.join("libssl.a").exists();
    if has_static_crypto && has_static_ssl {
        println!("cargo:rustc-link-lib=static=crypto");
        println!("cargo:rustc-link-lib=static=ssl");
    } else {
        println!(
            "cargo:warning=Static OpenSSL libs not found under {}; falling back to dynamic linking",
            lib_dir.display()
        );
        println!("cargo:rustc-link-lib=crypto");
        println!("cargo:rustc-link-lib=ssl");
    }
    println!(
        "cargo:rustc-env=OPENSSL_CONF={}/ssl/openssl.cnf",
        main_prefix.display()
    );
    println!(
        "cargo:rustc-env=OPENSSL_MODULES={}/lib/ossl-modules",
        main_prefix.display()
    );
    Ok(())
}

/// Patch `openssl.cnf` so the `.include` directive for `fipsmodule.cnf` points to the
/// local path.  This is needed because nix builds write the production absolute path
/// (`/usr/local/cosmian/lib/ssl/fipsmodule.cnf`) into `openssl.cnf`, which breaks local
/// `cargo test` runs.  The function is idempotent and a no-op when the path is already
/// correct.
fn patch_fipsmodule_include(install_prefix: &Path) {
    let ssl_dir = install_prefix.join("ssl");
    let openssl_cnf = ssl_dir.join("openssl.cnf");
    let fipsmodule_cnf = ssl_dir.join("fipsmodule.cnf");
    let correct_include = format!(".include {}", fipsmodule_cnf.display());

    // Tell Cargo to re-run this build script whenever openssl.cnf changes
    // (e.g. after a nix build overwrites it with the production path).
    println!("cargo:rerun-if-changed={}", openssl_cnf.display());

    let Ok(cnf) = fs::read_to_string(&openssl_cnf) else {
        return;
    };

    // Replace any `.include <something>fipsmodule.cnf` line with the correct path.
    let new_cnf: String = cnf
        .lines()
        .map(|line| {
            if line.trim_start().starts_with(".include") && line.contains("fipsmodule.cnf") {
                correct_include.clone()
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");

    // Restore trailing newline if the original had one.
    let new_cnf = if cnf.ends_with('\n') {
        format!("{new_cnf}\n")
    } else {
        new_cnf
    };

    if new_cnf != cnf {
        drop(fs::write(&openssl_cnf, new_cnf));
        println!(
            "cargo:warning=Patched {} to use local fipsmodule.cnf",
            openssl_cnf.display()
        );
    }
}

fn path_str(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| format!("non-UTF-8 path: {}", path.display()))
}

fn run_cmd(cmd: &mut Command, context: &str) -> Result<(), String> {
    println!("cargo:warning=Running {context} -> {cmd:?}");
    match cmd.status() {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("{context} failed with status {status}")),
        Err(e) => Err(format!("Failed to spawn {context}: {e}")),
    }
}

fn determine_openssl_target() -> String {
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if os == "macos" {
        if arch == "aarch64" {
            "darwin64-arm64-cc".into()
        } else {
            "darwin64-x86_64-cc".into()
        }
    } else if arch == "aarch64" {
        "linux-aarch64".into()
    } else {
        "linux-x86_64".into()
    }
}

fn num_parallel_jobs() -> usize {
    if let Ok(v) = env::var("NUM_JOBS")
        && let Ok(n) = v.parse::<usize>()
    {
        return n.max(1);
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(output) = Command::new("nproc").output()
            && let Ok(s) = std::str::from_utf8(&output.stdout)
            && let Ok(n) = s.trim().parse::<usize>()
        {
            return n.max(1);
        }
    }
    2
}

fn verify_hash(path: &Path, expected: &str) {
    use sha2::{Digest, Sha256};
    if let Ok(buf) = fs::read(path) {
        let actual = format!("{:x}", Sha256::digest(&buf));
        assert_eq!(
            actual, expected,
            "OpenSSL tarball hash mismatch: expected {expected} got {actual}"
        );
    }
}

/// Inputs of [`build_and_install_openssl`].
struct OpensslBuildParams<'a> {
    workspace_root: &'a Path,
    build_root: &'a Path,
    version: &'a str,
    tarball: &'a str,
    url: &'a str,
    sha256: &'a str,
    install_prefix: &'a Path,
    enable_fips: bool,
    enable_legacy: bool,
}

fn build_and_install_openssl(params: &OpensslBuildParams) -> Result<(), String> {
    let OpensslBuildParams {
        workspace_root,
        build_root,
        version,
        tarball,
        url,
        sha256,
        install_prefix,
        enable_fips,
        enable_legacy,
    } = *params;
    let local_tarball = workspace_root.join("resources/tarballs").join(tarball);
    let tarball_path = if local_tarball.exists() {
        println!(
            "cargo:warning=Using local cached tarball {}",
            local_tarball.display()
        );
        local_tarball
    } else {
        let dl_path = build_root.join(tarball);
        if !dl_path.exists() {
            println!("cargo:warning=Downloading {url}");
            run_cmd(
                Command::new("curl").args(["-fsSL", url, "-o", path_str(&dl_path)?]),
                "curl",
            )?;
        }
        dl_path
    };
    if !sha256.is_empty() {
        verify_hash(&tarball_path, sha256);
    }

    let extract_dir = build_root.join(format!("src-{version}"));
    if !extract_dir.exists() {
        fs::create_dir_all(&extract_dir).map_err(|e| format!("mkdir extract_dir: {e}"))?;
        run_cmd(
            Command::new("tar")
                .current_dir(&extract_dir)
                .args(["-xf", path_str(&tarball_path)?]),
            "tar -xf",
        )?;
    }
    let src_root = extract_dir.join(format!("openssl-{version}"));
    if !src_root.exists() {
        return Err(format!(
            "Expected source root not found: {}",
            src_root.display()
        ));
    }

    let target = determine_openssl_target();
    let prefix_arg = format!("--prefix={}", install_prefix.display());
    let openssldir_arg = format!("--openssldir={}/ssl", install_prefix.display());
    let mut configure_args = vec![
        "./Configure",
        "no-shared",
        prefix_arg.as_str(),
        openssldir_arg.as_str(),
        "--libdir=lib",
        &target,
    ];
    if enable_fips {
        configure_args.insert(1, "enable-fips");
    }
    if enable_legacy {
        configure_args.insert(1, "enable-legacy");
        // LMS (SP 800-208) verification is default-disabled in OpenSSL 3.6.
        configure_args.insert(1, "enable-lms");
    }
    run_cmd(
        Command::new("perl")
            .current_dir(&src_root)
            .args(&configure_args),
        "Configure",
    )?;

    let jobs = num_parallel_jobs().to_string();
    run_cmd(
        Command::new("make").current_dir(&src_root).args(["depend"]),
        "make depend",
    )?;
    run_cmd(
        Command::new("make")
            .current_dir(&src_root)
            .args(["-j", &jobs]),
        "make -j",
    )?;

    let mut install_args = vec!["install_sw", "install_ssldirs", "-j", &jobs];
    if enable_fips {
        install_args.insert(0, "install_fips");
    }
    run_cmd(
        Command::new("make")
            .current_dir(&src_root)
            .args(&install_args),
        "make install",
    )?;

    // Patch openssl.cnf for provider activation depending on mode
    let ssl_dir = install_prefix.join("ssl");
    let openssl_cnf = ssl_dir.join("openssl.cnf");
    if let Ok(mut cnf) = fs::read_to_string(&openssl_cnf) {
        if enable_fips {
            let fipsmodule_cnf = ssl_dir.join("fipsmodule.cnf");
            let fipsmodule_path = fipsmodule_cnf.to_str().unwrap_or("fipsmodule.cnf");
            if cnf.contains("# .include fipsmodule.cnf") {
                cnf = cnf.replace(
                    "# .include fipsmodule.cnf",
                    &format!(".include {fipsmodule_path}"),
                );
            } else if cnf.contains(".include ./fipsmodule.cnf") {
                cnf = cnf.replace(
                    ".include ./fipsmodule.cnf",
                    &format!(".include {fipsmodule_path}"),
                );
            } else if cnf.contains(".include fipsmodule.cnf") {
                cnf = cnf.replace(
                    ".include fipsmodule.cnf",
                    &format!(".include {fipsmodule_path}"),
                );
            }
            // Do NOT uncomment `# activate = 1` globally: the stock openssl.cnf has one in
            // `[default_sect]`, which would load the non-validated default provider next to the
            // FIPS provider. Algorithms (including the CTR-DRBG behind `RAND_bytes`) could then be
            // served by the default provider instead of the FIPS provider. Only `fips` and `base`
            // (seed source, encoders) are activated, as in the Nix build.
            if cnf.contains("# fips = fips_sect") {
                cnf = cnf.replace(
                    "# fips = fips_sect",
                    "fips = fips_sect\nbase = base_sect\n\n[ base_sect ]\nactivate = 1\n",
                );
            }
        }
        if enable_legacy {
            if !cnf.contains("[provider_sect]") {
                cnf.push_str("\n[provider_sect]\ndefault = default_sect\nlegacy = legacy_sect\n\n[default_sect]\nactivate = 1\n\n[legacy_sect]\nactivate = 1\n");
            } else if !cnf.contains("legacy = legacy_sect")
                && let Some(pos) = cnf.find("[provider_sect]")
            {
                let insert_pos = cnf[pos..].find('\n').map_or(cnf.len(), |p| pos + p + 1);
                cnf.insert_str(insert_pos, "legacy = legacy_sect\n");
                cnf.push_str("\n[legacy_sect]\nactivate = 1\n");
            }
        }
        drop(fs::write(&openssl_cnf, cnf));
    }

    Ok(())
}

/// Write `ssl/fipsmodule.cnf` with `openssl fipsinstall -pedantic`: Security Policy #5586
/// §2.4 requires the approved-mode settings (key checks, `security-checks`, ...) and §11.1
/// forbids editing the file. `-self_test_oninstall` is not passed: `fipsinstall` rejects it
/// after `-pedantic`, and a FIPS 140-3 module self-tests on every load. Trees written with
/// the non-pedantic defaults (`hmac-key-check = 0`) are regenerated; a pedantic config is
/// left untouched.
fn write_fipsmodule_cnf(fips_prefix: &Path, mod_ext: &str) -> Result<(), String> {
    let cnf = fips_prefix.join("ssl/fipsmodule.cnf");
    if fs::read_to_string(&cnf).is_ok_and(|c| c.contains("hmac-key-check = 1")) {
        return Ok(());
    }
    run_cmd(
        Command::new(fips_prefix.join("bin/openssl"))
            .env_remove("OPENSSL_CONF")
            .env_remove("OPENSSL_MODULES")
            .arg("fipsinstall")
            .arg("-pedantic")
            .arg("-module")
            .arg(fips_prefix.join(format!("lib/ossl-modules/fips.{mod_ext}")))
            .arg("-out")
            .arg(&cnf),
        "openssl fipsinstall",
    )
}

fn normalize_provider_layout(install_prefix: &Path) {
    let lib64 = install_prefix.join("lib64/ossl-modules");
    let lib = install_prefix.join("lib/ossl-modules");
    if lib64.exists() && !lib.exists() {
        if let Some(parent) = lib.parent() {
            drop(fs::create_dir_all(parent));
        }
        if let Ok(entries) = fs::read_dir(&lib64) {
            for entry in entries.flatten() {
                let dest = lib.join(entry.file_name());
                drop(fs::rename(entry.path(), dest));
            }
        }
        if let Some(parent64) = lib64.parent() {
            drop(fs::remove_dir_all(parent64.join("ossl-modules")));
            drop(fs::create_dir_all(parent64));
        }
    }
}

fn integrate_assets_into_main(main_prefix: &Path, fipsprov_prefix: Option<&Path>) {
    drop(fs::create_dir_all(main_prefix.join("lib/ossl-modules")));
    drop(fs::create_dir_all(main_prefix.join("ssl")));
    let mod_ext = mod_ext();
    if let Some(fips_prefix) = fipsprov_prefix {
        // The module may be mapped by a running test binary (`ckms` tests rebuild the
        // workspace while they run): overwriting it in place corrupts the unrelocated GOT
        // pages of that process (SIGSEGV in `ossl_ctx_thread_stop`). Rename a copy over it
        // instead: the running process keeps the old inode.
        let module = main_prefix.join(format!("lib/ossl-modules/fips.{mod_ext}"));
        let staged = module.with_extension(format!("{mod_ext}.tmp"));
        if fs::copy(
            fips_prefix.join(format!("lib/ossl-modules/fips.{mod_ext}")),
            &staged,
        )
        .is_ok()
        {
            drop(fs::rename(&staged, &module));
        }
        drop(fs::copy(
            fips_prefix.join("ssl/openssl.cnf"),
            main_prefix.join("ssl/openssl.cnf"),
        ));
        drop(fs::copy(
            fips_prefix.join("ssl/fipsmodule.cnf"),
            main_prefix.join("ssl/fipsmodule.cnf"),
        ));
    }
}
