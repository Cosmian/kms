# 🗄️ Repository content

The **Eviden KMS** is written in [Rust](https://www.rust-lang.org/) and organized as a Cargo workspace; the root [`Cargo.toml`](./Cargo.toml) lists its members. This page describes the binaries, crates and top-level directories of the repository, then how to build, test and run the KMS from source.

## 🧰 Binaries

- **KMS server** (`cosmian_kms`) - built from `crate/server`
- **CLI** (`ckms`) - built from `crate/clients/ckms`
- **Kubernetes KMS plugin** (`kubernetes-kms-plugin`) - built from `crate/clients/k8s/plugin`
- **Kubernetes operator** (`cosmian-kms-operator`) - built from `crate/clients/k8s/operator`
- **Secrets Store CSI provider** (`cosmian-kms-csi-provider`) - built from `crate/clients/k8s/csi_provider`

## 🧱 Crates

All crates live under `crate/`.

### 🖧 Server

- **`server`** - Main KMS server: KMIP operations, REST API, enterprise routes and the embedded web UI
- **`server_database`** - Database layer supporting SQLite, PostgreSQL, MySQL/MariaDB/Percona, and Redis with Findex ([documentation](./documentation/docs/configuration/database/configuration.md))
- **`access`** - Permission and access control management
- **`interfaces`** - APIs exposed to plugins: object and permission stores, HSM and crypto oracles
- **`secret_backends`** - Resolution of `secret://` URIs in KMS and client configuration files

Main Cosmian-only crate dependencies of the server crate (`crate/server`), simplified: the direct `server` → `base_hsm` and `server` → `interfaces` edges and the `kmip`/`access` edges of the leaf crates are omitted (see each `Cargo.toml`):

![Main Cosmian-only crate dependencies of the server crate (simplified)](./documentation/docs/images/repository_server-crates.svg)

### 🧑‍💻 Clients

- **`clients/client`** - Rust REST client library for the KMS server
- **`clients/client_utils`** - Shared utilities for the Rust client and the WASM bindings
- **`clients/clap`** - Actions (clap subcommands) of the `ckms` CLI
- **`clients/ckms`** - The `ckms` CLI binary
- **`clients/wasm`** - WebAssembly bindings used by the web UI
- **`clients/python`** - Python bindings (PyO3), published on PyPI as `cosmian-kms`
- **`clients/pkcs11/module`** - Cross-platform PKCS#11 module, originally forked from Google `native_pkcs11`
- **`clients/pkcs11/provider`** - PKCS#11 provider backed by the KMS
- **`clients/cng`** - Windows CNG Key Storage Provider (KSP)
- **`clients/k8s/plugin`**, **`clients/k8s/plugin_proto`** - Kubernetes KMS provider plugin v2 (etcd Secret encryption) and its gRPC bindings
- **`clients/k8s/operator`** - Kubernetes operator: `KMSSecret` CRD controller and admission webhook
- **`clients/k8s/csi_provider`**, **`clients/k8s/csi_provider_proto`** - Secrets Store CSI driver provider and its gRPC bindings

### 🔐 Cryptography and KMIP

- **`crypto`** - Cryptographic operations and algorithm implementations
- **`kmip`** - KMIP (Key Management Interoperability Protocol) types and serialization, versions 1.0-2.1
- **`kmip-derive`** - Procedural macros for KMIP serialization/deserialization

### 🔐 Hardware Security Module (HSM) support

- **`hsm/base_hsm`** - Base PKCS#11 HSM integration shared by every loader
- PKCS#11 loaders, one crate per HSM: **`hsm/aws_cloudhsm`**, **`hsm/azure_cloud_hsm`**, **`hsm/crypt2pay`**, **`hsm/gcp_cloud_hsm`**, **`hsm/idemia_sphere`**, **`hsm/kryoptic`**, **`hsm/luna`**, **`hsm/proteccio`**, **`hsm/smartcardhsm`**, **`hsm/softhsm2`**, **`hsm/utimaco`** ([HSM support](./documentation/docs/hsm_support/introduction/index.md))

### 🧪 Testing

- **`test_kms_server`** - Library that starts a KMS server programmatically in tests

## 📁 Top-level directories

- **`.mise/`** - MISE tasks and scripts: build, test, packaging, documentation, release
- **`ansible/`** - `cosmian.kms` Ansible collection
- **`authentication/`** - Authentication server and client (`auth_verifier`), a separate Cargo workspace (submodule)
- **`cbom/`** - Cryptographic Bill of Materials (CycloneDX)
- **`charts/`** - Helm chart
- **`CHANGELOG/`** - Per-branch changelog entries and per-release archives
- **`crate/`** - Rust crates of the workspace (see above)
- **`documentation/`** - Project documentation built with mdBook
- **`kmip/`** - KMIP specifications (submodule)
- **`monitoring/`** - Observability stack (OpenTelemetry, Prometheus alert rules, dashboards)
- **`nix/`** - Nix builds and packaging
- **`pkg/`** - Packaging configurations (Debian, RPM, Alpine, Windows, systemd units)
- **`resources/`** - Configuration examples and OpenSSL source tarballs for offline Nix builds
- **`sbom/`** - Software Bill of Materials
- **`supply-chain/`** - `cargo-vet` audits
- **`test_data/`** - Test fixtures, configurations and KMIP test vectors (submodule)
- **`ui/`** - Web UI source code (React)

Find the [public documentation](https://docs.cosmian.com) of the KMS in the `documentation`
directory.

## 🏗️ Building and running the KMS

Two paths are supported:

- For production use, use Nix build: use the `mise run` tasks for a pinned toolchain,
  reproducible FIPS builds (non-FIPS builds are tracked for consistency), and packaging.
- For development purpose, use traditional `cargo` command: `cargo build...`, `cargo test`

### GLIBC Support

The following table shows the GLIBC versions and distribution support for **Eviden KMS**:

| Distribution    | Version            | GLIBC | Support | End of Support |
| --------------- | ------------------ | ----- | ------- | -------------- |
| **Debian**      | 13 (Trixie)        | 2.40  | ✅       | TBD            |
| **Debian**      | 12 (Bookworm)      | 2.36  | ✅       | ~2028 (LTS)    |
| **Debian**      | 11 (Bullseye)      | 2.31  | ❌       | ~2026 (LTS)    |
| **Debian**      | 10 (Buster)        | 2.28  | ❌       | Jun 2024 (LTS) |
| **Debian**      | 9 (Stretch)        | 2.24  | ❌       | Jun 2022 (LTS) |
| **Rocky Linux** | 10                 | 2.40  | ✅       | TBD            |
| **Rocky Linux** | 9                  | 2.34  | ✅       | May 2032       |
| **Rocky Linux** | 8                  | 2.28  | ❌       | May 2029       |
| **Ubuntu**      | 25.04 (Plucky)     | 2.40  | ✅       | Jan 2026       |
| **Ubuntu**      | 24.04 LTS (Noble)  | 2.39  | ✅       | Apr 2029       |
| **Ubuntu**      | 22.04 LTS (Jammy)  | 2.35  | ✅       | Apr 2027       |
| **Ubuntu**      | 20.04 LTS (Focal)  | 2.31  | ❌       | Apr 2025       |
| **Ubuntu**      | 18.04 LTS (Bionic) | 2.27  | ❌       | Apr 2023       |

**Note:** Cosmian KMS requires **GLIBC 2.34** or higher (available in Debian 12+, Rocky Linux 9+, and Ubuntu 22.04+).

### Alpine Linux (musl)

In addition to the GLIBC packages above, Cosmian KMS publishes Alpine **`.apk`** packages
(musl builds) for `cosmian_kms` (server, with an OpenRC service) and `ckms` (CLI) that run natively on Alpine Linux — tested against
Alpine 3.20, 3.21, and `latest` — with no `gcompat` shim required. See the
[Getting started guide](documentation/docs/installation/installation_getting_started.md)
for install instructions and a Dockerfile example.

| Variant  | musl linking                 | Alpine requirement        | Notes                                                                 |
| -------- | ----------------------------- | -------------------------- | ---------------------------------------------------------------------- |
| FIPS     | Dynamic (`ld-musl-<arch>.so.1`) | `libgcc` (pulled in automatically by `apk`) | Full feature parity with the GLIBC build (FIPS provider loads via `dlopen`). |
| non-FIPS | Fully static (`+crt-static`)   | None — zero extra packages | Old PKCS#12/RC2 import is unsupported (musl's static libc cannot `dlopen` the legacy OpenSSL provider); all other algorithms, including PQC and Covercrypt, are unaffected. |

**Note:** HSM backends (Utimaco, Proteccio, SmartCard HSM, Crypt2Pay) are **not supported**
on the Alpine packages — vendor PKCS#11 drivers are glibc-only shared libraries.

### OpenSSL prerequisite

The following table shows the OpenSSL versions used by **Cosmian KMS** variants:

| OpenSSL Linkage | FIPS                                                                   | Non‑FIPS                                                         |
| --------------- | ---------------------------------------------------------------------- | ---------------------------------------------------------------- |
| Static          | Linkage: OpenSSL 3.6.5; runtime loads FIPS provider from OpenSSL 3.5.9 | Linkage: OpenSSL 3.6.5; runtime uses default/legacy providers    |
| Dynamic         | Linkage: OpenSSL 3.5.9; ships FIPS configs and provider OpenSSL 3.5.9  | Linkage: OpenSSL 3.6.5; ships `libssl`/`libcrypto` and providers |

Notes:

- FIPS builds include `fipsmodule.cnf` and the FIPS provider

### ✨ Features

From version 5.4.0, the KMS runs in FIPS mode by default.
The non-FIPS mode can be enabled by passing the `--features non-fips` flag to `cargo build` or `cargo run`.

The `interop` feature enables KMIP interoperability test operations, which are disabled by default for security reasons.
These operations should only be enabled during testing: `cargo build --features interop` or `cargo test --features interop`.

All builds link against OpenSSL 3.6.5. FIPS variants ship the FIPS provider and `fipsmodule.cnf`; non‑FIPS variants use the default/legacy providers. For non‑Nix development, ensure OpenSSL 3.6.5+ is available. Non‑FIPS builds configure OpenSSL with `enable-lms` for HSS/LMS signature verification; an OpenSSL supplied through `OPENSSL_DIR` (vcpkg on Windows) without it cannot verify HSS/LMS signatures.

### 🖥️ Linux or macOS

Nix-based (reproducible FIPS builds):

```sh
# Run tests (defaults to sqlite; DB backends require services)
mise run test:db:sqlite

# Package artifacts (Linux → deb+rpm, macOS → dmg)
mise run package
```

Simple (Cargo-only):

```sh
cargo build
cargo test --lib --tests --workspace
cargo test --lib --tests --workspace --features non-fips
```

### 🪟 Windows

Follow the prerequisites below, or use the provided PowerShell helpers.

Prerequisites (manual):

1. Install Visual Studio (C++ workload + clang), Strawberry Perl, and `vcpkg`.
2. Install OpenSSL 3.6.5 with vcpkg:

In this project root directory, run:

```powershell
vcpkg install --triplet x64-windows-static  # arm64-windows-static for ARM64
$env:OPENSSL_DIR=(Get-Item .).FullName+"\vcpkg_installed\vcpkg\pkgs\openssl_x64-windows-static"
```

For FIPS builds (to build fips.dll):

```powershell
Copy-Item -Path "vcpkg_fips.json" -Destination "vcpkg.json"
vcpkg install
vcpkg integrate install
```

PowerShell helpers (non-FIPS by default):

```powershell
. .mise/scripts/windows/cargo_build.ps1
BuildProject -BuildType release   # or debug

. .mise/scripts/windows/cargo_test.ps1
TestProject -BuildType release    # or debug
```

### 📦 Packaging (DEB/RPM/DMG) and hashes

Use the Nix entrypoint to build packages:

```sh
# Linux
mise run package           # builds deb + rpm
mise run package:deb       # build deb only
mise run package:rpm       # build rpm only

# macOS
mise run package:dmg
```

On success, a SHA-256 checksum file (.sha256) is written next to each generated package
(.deb/.rpm/.dmg) to ease verification and artifact distribution.

## 🧪 Running the unit and integration tests

Pull the test data using:

```sh
git submodule update --init --recursive
```

By default, tests are run using `cargo test` and an SQLCipher backend (called `sqlite`).
This can be influenced by setting the `KMS_TEST_DB` environment variable to

- `sqlite`, for plain SQLite
- `mysql` (requires a running MySQL or MariaDB server connected using a
  `"mysql://kms:kms@localhost:3306/kms"` URL)
- `postgresql` (requires a running PostgreSQL server connected using
  a `"postgresql://kms:kms@127.0.0.1:5432/kms"`URL)
- `redis` (requires a running Redis server connected using a
  `"redis://localhost:6379"` URL)

Example: testing with a plain SQLite and some logging

```sh
RUST_LOG="error,cosmian_kms_server=info,cosmian_kms_cli=info" KMS_TEST_DB=sqlite cargo test
```

Alternatively, when writing a test or running a test from your IDE, the following can be inserted
at the top of the test:

```rust
unsafe {
set_var("RUST_LOG", "error,cosmian_kms_server=debug,cosmian_kms_cli=info");
set_var("RUST_BACKTRACE", "1");
set_var("KMS_TEST_DB", "redis");
}
log_init(option_env!("RUST_LOG"));
```

## ⚙️ Development: running the server with cargo

To run the server with cargo, you need to set the `RUST_LOG` environment variable to the desired
log level and select the correct backend (which defaults to `sqlite`).

```sh
RUST_LOG="info,cosmian_kms_server=debug" \
cargo run --bin cosmian_kms --features non-fips -- \
--database-type redis-findex --database-url redis://localhost:6379 \
--redis-master-password secret --redis-findex-label label
```

For database schema changes and startup migrations (`ensure_schema` vs `apply_step`), see [`crate/server_database/README.md`](./crate/server_database/README.md#schema-changes-and-migrations).

## 🔧 Server parameters

If a configuration file is provided, parameters are set following this order:

- conf file (env variable `COSMIAN_KMS_CONF` set by default to `/etc/cosmian/kms.toml`)
- default (set on struct)

Otherwise, the parameters are set following this order:

- args in the command line
- env var
- default (set on struct)
