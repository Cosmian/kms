# Linux environment of test_release_signing.sh (issue #1386): gnupg-pkcs11-scd, GnuPG, git, OpenSSH,
# apt and rpm tooling, plus the toolchain that builds libcosmian_pkcs11 for Linux. The KMS itself
# runs on the host. The base image ships the Rust toolchain pinned by rust-toolchain.toml.
FROM rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      gnupg gnupg-pkcs11-scd git openssh-client apt-utils rpm procps cmake \
 && rm -rf /var/lib/apt/lists/*

# The toolchain is the one of the image: do not let rustup fetch the components of rust-toolchain.toml.
# The cargo registry and the build output live in a volume (see test_release_signing.sh).
ENV RUSTUP_TOOLCHAIN=1.99.1 CARGO_HOME=/cache/cargo
