# Linux environment of test_strongswan.sh (issue #849): strongSwan with its pkcs11 plugin, the tools
# that wire two peers in network namespaces, and the toolchain that builds libcosmian_pkcs11 for Linux.
# The KMS itself runs on the host. The base image ships the Rust toolchain pinned by rust-toolchain.toml.
FROM rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      charon-systemd libstrongswan-extra-plugins strongswan-swanctl iproute2 iputils-ping socat procps cmake \
 && rm -rf /var/lib/apt/lists/*

# The toolchain is the one of the image: do not let rustup fetch the components of rust-toolchain.toml.
# The cargo registry and the build output live in a volume (see test_strongswan.sh).
ENV RUSTUP_TOOLCHAIN=1.99.1 CARGO_HOME=/cache/cargo
