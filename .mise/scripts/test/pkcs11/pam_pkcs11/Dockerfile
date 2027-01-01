# Linux environment of test_pam_pkcs11.sh (issue #848): pam_pkcs11, pamtester, faketime and gdb
# (backtrace of a pamtester crash, #1786), plus the toolchain that builds libcosmian_pkcs11 for
# Linux. The KMS itself runs on the host.
# The base image ships the Rust toolchain pinned by rust-toolchain.toml.
FROM rust:1.101.0-bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      libpam-pkcs11 pamtester faketime gdb cmake \
 && rm -rf /var/lib/apt/lists/*

# The toolchain is the one of the image: do not let rustup fetch the components of rust-toolchain.toml.
# The cargo registry and the build output live in a volume (see test_pam_pkcs11.sh).
ENV RUSTUP_TOOLCHAIN=1.99.1 CARGO_HOME=/cache/cargo
