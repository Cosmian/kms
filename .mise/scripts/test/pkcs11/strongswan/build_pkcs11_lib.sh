#!/usr/bin/env bash
# Runs INSIDE the container of test_strongswan.sh: builds libcosmian_pkcs11.so for Linux.
# /src is the repository (read-only), /cache the cargo/target volume, $1 the output directory.
set -euxo pipefail

# Stage 1 builds the workspace's OpenSSL 3.6.5 prefix (crate/crypto/build.rs) against the image's
# libssl-dev; stage 2 builds the library against that prefix only, like the nix shell does.
cargo build --locked -p cosmian_kms_crypto --features non-fips
prefix="$(find /cache/target -maxdepth 1 -name 'openssl-non-fips-*-linux-*' | sort | tail -n 1)"
OPENSSL_DIR="${prefix}" OPENSSL_STATIC=1 PKG_CONFIG_PATH="${prefix}/lib/pkgconfig" \
  cargo build --locked -p cosmian_pkcs11 --features non-fips
mkdir -p "$1"
cp /cache/target/debug/libcosmian_pkcs11.so "$1/"
