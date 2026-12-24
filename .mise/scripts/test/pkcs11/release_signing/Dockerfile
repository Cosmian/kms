# Linux environment of test_release_signing.sh (issue #1386): gnupg-pkcs11-scd, GnuPG, git, OpenSSH,
# apt and rpm tooling, plus the toolchain that builds libcosmian_pkcs11 for Linux. The KMS itself
# runs on the host. The base image ships the Rust toolchain pinned by rust-toolchain.toml.
FROM rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      gnupg gnupg-pkcs11-scd git openssh-client apt-utils rpm procps cmake \
 && rm -rf /var/lib/apt/lists/*

# The toolchain is the one of the image: do not let rustup fetch the components of rust-toolchain.toml.
# The cargo registry and the build output live in a volume (see test_release_signing.sh).
ENV RUSTUP_TOOLCHAIN=1.100.1 CARGO_HOME=/cache/cargo
