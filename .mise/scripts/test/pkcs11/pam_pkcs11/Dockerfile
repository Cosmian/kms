# Linux environment of test_pam_pkcs11.sh (issue #848): pam_pkcs11, pamtester, faketime and gdb
# (backtrace of a pamtester crash, #1786), plus the toolchain that builds libcosmian_pkcs11 for
# Linux. The KMS itself runs on the host.
# The base image ships the Rust toolchain pinned by rust-toolchain.toml.
FROM rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      libpam-pkcs11 pamtester faketime gdb cmake \
 && rm -rf /var/lib/apt/lists/*

# The toolchain is the one of the image: do not let rustup fetch the components of rust-toolchain.toml.
# The cargo registry and the build output live in a volume (see test_pam_pkcs11.sh).
ENV RUSTUP_TOOLCHAIN=1.99.1 CARGO_HOME=/cache/cargo
