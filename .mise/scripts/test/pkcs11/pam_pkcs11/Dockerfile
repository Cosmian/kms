# Linux environment of test_pam_pkcs11.sh (issue #848): pam_pkcs11, pamtester and faketime, plus
# the toolchain that builds libcosmian_pkcs11 for Linux. The KMS itself runs on the host.
# The base image ships the Rust toolchain pinned by rust-toolchain.toml.
FROM rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      autoconf automake build-essential cmake curl gettext libpam-pkcs11 libpam0g-dev \
      libssl-dev libtool patch pamtester faketime pkg-config \
 && rm -rf /var/lib/apt/lists/*

# Build the pinned upstream module with the null-list fix needed when the KMS is unavailable.
# Recompute the archive hash with: curl -fsSL 'https://github.com/OpenSC/pam_pkcs11/archive/refs/tags/pam_pkcs11-0.6.14.tar.gz' -o /tmp/pam_pkcs11.tar.gz && sha256sum /tmp/pam_pkcs11.tar.gz
COPY pam_pkcs11-offline.patch /tmp/pam_pkcs11-offline.patch
RUN set -eux; \
    curl -fsSL 'https://github.com/OpenSC/pam_pkcs11/archive/refs/tags/pam_pkcs11-0.6.14.tar.gz' \
      -o /tmp/pam_pkcs11.tar.gz; \
    echo '5d9acdb177ea2dfd7b698f6cdcc485107888cc1c9dcd15227436831c098a4075  /tmp/pam_pkcs11.tar.gz' \
      | sha256sum --check --status; \
    tar -xzf /tmp/pam_pkcs11.tar.gz -C /tmp; \
    cd /tmp/pam_pkcs11-pam_pkcs11-0.6.14; \
    patch -p1 < /tmp/pam_pkcs11-offline.patch; \
    sh ./bootstrap; \
    ./configure --prefix=/usr/local --libdir=/usr/local/lib \
      --with-nss=no --with-ldap=no --with-curl=no --with-pcsclite=no --with-docbook=no; \
    make -j"$(nproc)"; \
    install -D -m 0755 src/pam_pkcs11/.libs/pam_pkcs11.so /usr/local/lib/security/pam_pkcs11.so; \
    rm -rf /tmp/pam_pkcs11.tar.gz /tmp/pam_pkcs11-pam_pkcs11-0.6.14 /tmp/pam_pkcs11-offline.patch

# The toolchain is the one of the image: do not let rustup fetch the components of rust-toolchain.toml.
# The cargo registry and the build output live in a volume (see test_pam_pkcs11.sh).
ENV RUSTUP_TOOLCHAIN=1.99.1 CARGO_HOME=/cache/cargo
