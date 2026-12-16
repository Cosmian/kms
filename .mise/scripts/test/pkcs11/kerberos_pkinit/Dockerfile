# Linux environment of test_kerberos_pkinit.sh (issue #847): an MIT Kerberos KDC with its PKINIT
# plugin, the kinit client, and the toolchain that builds libcosmian_pkcs11 for Linux. The KMS itself
# runs on the host. The base image ships the Rust toolchain pinned by rust-toolchain.toml.
FROM rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      krb5-kdc krb5-admin-server krb5-pkinit krb5-user procps cmake \
 && rm -rf /var/lib/apt/lists/*

# The toolchain is the one of the image: do not let rustup fetch the components of rust-toolchain.toml.
# The cargo registry and the build output live in a volume (see test_kerberos_pkinit.sh).
ENV RUSTUP_TOOLCHAIN=1.100.1 CARGO_HOME=/cache/cargo
