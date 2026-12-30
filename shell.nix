{
  pkgs ?
    let
      rustOverlay = import (
        builtins.fetchTarball {
          # Mirrored on package.cosmian.com to avoid transient GitHub curl failures on macOS CI runners.
          url = "https://package.cosmian.com/nixpkgs/rust-overlay-23dd7fa91602a68bd04847ac41bc10af1e6e2fd2.tar.gz";
          sha256 = "sha256-KvmjUeA7uODwzbcQoN/B8DCZIbhT/Q/uErF1BBMcYnw=";
        }
      );
      pinned =
        import
          (builtins.fetchTarball {
            url = "https://package.cosmian.com/nixpkgs/24.11.tar.gz";
          })
          {
            overlays = [ rustOverlay ];
            config = if (builtins.getEnv "WITH_HSM") == "1" then { allowUnfree = true; } else { };
          };
    in
    pinned,
  # Explicit variant argument to avoid relying on builtins.getEnv during evaluation
  variant ? "fips",
}:

let
  # Import project-level outputs to access tools like cargo-packager
  # Use custom OpenSSL 3.5.9 (FIPS-capable) for both FIPS and non-FIPS modes
  # The same OpenSSL library is used; FIPS vs non-FIPS is controlled at runtime
  # via OPENSSL_CONF and OPENSSL_MODULES environment variables
  # Wrapper config to activate both default and FIPS providers while reusing
  # the derivation's generated fipsmodule.cnf. This avoids generating configs
  # inside nix/openssl.nix and strictly reuses the derivation outputs.
  # SoftHSM override with OpenSSL-only backend (Botan disabled)
  # Note: softhsm 2.6.x uses autotools (configure), not CMake
  # Prefer nixpkgs' OpenSSL for building SoftHSM (ensures compatibility); server uses opensslFips
  # Allow selectively adding extra tools from the environment (kept via nix-shell --keep)
  withHsm = (builtins.getEnv "WITH_HSM") == "1";
  withPython = (builtins.getEnv "WITH_PYTHON") == "1";
  withGo = (builtins.getEnv "WITH_GO") == "1";
  withCurl = (builtins.getEnv "WITH_CURL") == "1";
  withXks = (builtins.getEnv "WITH_XKS") == "1";
  withWasm = (builtins.getEnv "WITH_WASM") == "1";
  # OpenSSH PKCS#11 test: ssh-keygen is part of openssh on Linux (macOS has it natively)
  withOpenssh = (builtins.getEnv "WITH_OPENSSH") == "1";
  # LUKS disk-encryption PKCS#11 test: pkcs11-tool (opensc) lists objects on Linux
  withLuks = (builtins.getEnv "WITH_LUKS") == "1";
  # GnuPG smartcard PKCS#11 test: gnupg-pkcs11-scd + opensc (pkcs11-tool) on Linux
  withGnupgPkcs11 = (builtins.getEnv "WITH_GNUPG_PKCS11") == "1";
  # SOPS interoperability tests: SOPS and GnuPG are provided by the pinned nixpkgs.
  withSops = (builtins.getEnv "WITH_SOPS") == "1";
  # AWS secret backend test: awscli2 is needed to create/delete SSM parameters
  withAws = (builtins.getEnv "WITH_AWS") == "1";
  # IRIS mTLS test / Vault secret backend test: Docker CLI must be available inside the nix-shell to pull and run containers
  withDocker = (builtins.getEnv "WITH_DOCKER") == "1";
  # Nginx / PKCS#11 TLS tests (nginx, stunnel, HAProxy, ...): OpenSSL 3 pkcs11-provider + nginx + curl.
  # The provider's test suite needs opensc (pcsc, Linux-only) and is not needed to use the module.
  withNginx = (builtins.getEnv "WITH_NGINX") == "1";
  # stunnel PKCS#11 TLS test: same provider as nginx, plus stunnel
  withStunnel = (builtins.getEnv "WITH_STUNNEL") == "1";
  # HAProxy PKCS#11 TLS test: same provider as nginx, plus haproxy
  withHaproxy = (builtins.getEnv "WITH_HAPROXY") == "1";
  withPkcs11Tls = withNginx || withStunnel || withHaproxy;
  pkcs11Provider = pkgs.pkcs11-provider.overrideAttrs (_: {
    doCheck = false;
    nativeCheckInputs = [ ];
  });

  rustToolchain =
    if withWasm then
      pkgs.rust-bin.stable.latest.default.override {
        targets = [ "wasm32-unknown-unknown" ];
      }
    else
      pkgs.rust-bin.stable.latest.default;
  # The pinned Nixpkgs predates the Rust version required by the authentication
  # submodule. SOPS tests keep the host toolchain selected by rust-toolchain.toml.
  rustToolchainInputs = if withSops then [ ] else [ rustToolchain ];
  # FIPS provider build (CMVP-validated version) - used for FIPS builds
  opensslFipsStatic = pkgs.callPackage ./nix/openssl.nix { static = true; };
  # Main OpenSSL with legacy provider - used for non-FIPS builds
  openssl360NonFips = pkgs.callPackage ./nix/openssl.nix {
    opensslEntry = "main";
    static = false;
    enableLegacy = true;
  };
  # Shared (dynamic) build for components that require .so (e.g., SoftHSM2)
  opensslFipsShared = pkgs.callPackage ./nix/openssl.nix { static = false; };
  utimacoDrv = import ./nix/utimaco.nix {
    inherit pkgs;
    inherit (pkgs) lib;
  };
  # Preload shim to force FIPS provider load + properties for OpenSSL at runtime
  opensslFipsBootstrap = import ./nix/openssl-fips-bootstrap.nix { inherit pkgs; };
  # Ensure softhsm2 uses the same pinned nixpkgs instance to avoid glibc mismatches
  softhsmDrv = import ./nix/softhsm2.nix {
    inherit pkgs;
    # Use FIPS shared OpenSSL when running in FIPS variant so SoftHSM2 links to it
    # For non-FIPS, use OpenSSL 3.6.5 instead of pkgs.openssl (3.3.2)
    openssl = if variant == "fips" then opensslFipsShared else openssl360NonFips;
  };
in
pkgs.mkShell {
  buildInputs = [
    # Provide OpenSSL packages - the shellHook will configure which one to use
    opensslFipsStatic
    opensslFipsShared
    openssl360NonFips
    pkgs.openssl.dev
    pkgs.pkg-config
    pkgs.gcc
  ]
  ++ rustToolchainInputs
  ++ [
    opensslFipsBootstrap
    # zlib is needed on macOS in Nix pure mode (-nodefaultlibs strips system /usr/lib).
    # Including it here puts its path into NIX_LDFLAGS so the Nix cc-wrapper can find -lz.
    pkgs.zlib
    # Provide the Nix-native mold linker so local developer cargo configs that set
    # `-fuse-ld=mold` work inside the pure nix-shell.  The system /usr/bin/ld.mold
    # links against a newer libstdc++ (CXXABI_1.3.15) that is absent from the Nix
    # gcc-13.3.0-lib; the Nix mold is ABI-compatible with the Nix toolchain.
    pkgs.mold
  ]
  ++ (
    if withWasm then
      [
        pkgs.nodejs_23
        pkgs.wasm-pack
        pkgs.pnpm
      ]
    else
      [ ]
  )
  ++ (if withCurl then [ pkgs.curl ] else [ ])
  ++ (
    if withXks then
      [
        pkgs.bash
        pkgs.curl
        pkgs.jq
        pkgs.coreutils
        pkgs.gawk
        pkgs.gnused
        pkgs.vim
        pkgs.xxd
        # Provides `uuidgen` in the pure nix-shell environment.
        pkgs.util-linux
      ]
    else
      [ ]
  )
  ++ (
    if withHsm then
      [
        softhsmDrv
        pkgs.openvpn
        pkgs.wget
        # Kryoptic's standard feature includes its SQLite-backed object store;
        # provide the native library explicitly for its final link step.
        pkgs.sqlite
        # kryoptic-lib's build.rs uses bindgen to generate PKCS#11 header bindings,
        # which needs libclang. Without this, bindgen falls back to scanning the host
        # system and can find a broken/incomplete install there (e.g. Ubuntu's
        # llvm-18 package shipping a libclang.so whose libffi.so.8 dependency is
        # missing), failing with "Unable to find libclang". Providing Nix's own,
        # correctly-linked libclang avoids depending on the host's LLVM install.
        pkgs.llvmPackages.libclang
      ]
      # pkcs11-tool (OpenSC) is used to verify that KMS-created HSM keys
      # have CKA_ID set and do not trigger pkcs11-tool warnings (#745).
      # opensc requires winscard.h (PC/SC) which is Linux-only; on macOS
      # the test_pkcs11tool_no_warnings function skips gracefully.
      ++ pkgs.lib.optionals pkgs.stdenv.isLinux [ pkgs.opensc ]
      # Utimaco HSM simulator is only available on x86_64-linux
      ++ pkgs.lib.optionals (pkgs.stdenv.system == "x86_64-linux") [ utimacoDrv ]
      # psmimic is only available on Linux; macOS has killall built-in
      ++ pkgs.lib.optionals pkgs.stdenv.isLinux [ pkgs.psmisc ]
    else
      [ ]
  )
  ++ (
    if withPython then
      [
        pkgs.python311
        pkgs.python311Packages.virtualenv
      ]
    else
      [ ]
  )
  ++ (if withGo then [ pkgs.go ] else [ ])
  # OpenSSH PKCS#11 test: include openssh so ssh-keygen is available on Linux CI
  ++ pkgs.lib.optionals (withOpenssh && pkgs.stdenv.isLinux) [ pkgs.openssh ]
  # LUKS disk-encryption test: include opensc for pkcs11-tool on Linux CI
  ++ pkgs.lib.optionals (withLuks && pkgs.stdenv.isLinux) [ pkgs.opensc ]
  # GnuPG smartcard test: gnupg-pkcs11-scd bridges GnuPG to the provider; opensc provides
  # pkcs11-tool for the raw CKA_ID cross-check.
  ++ pkgs.lib.optionals ((withGnupgPkcs11 || withSops) && pkgs.stdenv.isLinux) [
    pkgs.gnupg-pkcs11-scd
    pkgs.opensc
  ]
  # SOPS interoperability tests use the same pinned GnuPG toolchain.
  ++ pkgs.lib.optionals withSops [
    pkgs.sops
    pkgs.gnupg
  ]
  # AWS secret backend test: include awscli2 for SSM parameter management
  ++ pkgs.lib.optionals withAws [ pkgs.awscli2 ]
  # IRIS mTLS test + Vault secret backend test: include docker CLI
  ++ pkgs.lib.optionals withDocker [ pkgs.docker ]
  # Nginx PKCS#11 TLS test: nginx terminates TLS with a key held by the KMS through pkcs11-provider
  ++ pkgs.lib.optionals withNginx [ pkgs.nginx ]
  # stunnel PKCS#11 TLS test: stunnel terminates TLS with a key held by the KMS through pkcs11-provider
  # (gdb, Linux only, prints the backtrace of a stunnel crash from test_stunnel.sh)
  ++ pkgs.lib.optionals withStunnel (
    [ pkgs.stunnel ] ++ pkgs.lib.optionals pkgs.stdenv.isLinux [ pkgs.gdb ]
  )
  # HAProxy PKCS#11 TLS test: HAProxy terminates TLS with a key held by the KMS through pkcs11-provider
  # (built with nixpkgs' OpenSSL like nginx and stunnel: the default quictls build has the soname libssl.so.81.3, so the
  # libssl.so.3 that libcosmian_pkcs11.so needs would be loaded from OpenSSL 3.6.5 on top of the provider's libcrypto 3.3.2
  # and dlopen would fail with "version `OPENSSL_3.4.0' not found")
  ++ pkgs.lib.optionals withHaproxy [ (pkgs.haproxy.override { sslLibrary = "openssl"; }) ]
  ++ pkgs.lib.optionals withPkcs11Tls [
    pkgs.curl
    pkcs11Provider
  ];

  shellHook = ''
    set -eo pipefail

    # Unset any OpenSSL variables that might be set by Nix before we configure them
    unset OPENSSL_DIR OPENSSL_LIB_DIR OPENSSL_INCLUDE_DIR OPENSSL_CONF OPENSSL_MODULES || true

    # Nginx/stunnel/HAProxy PKCS#11 TLS tests: location of the OpenSSL 3 pkcs11-provider module (read by .mise/lib/pkcs11_tls.sh)
    if [ "''${WITH_NGINX:-}" = "1" ] || [ "''${WITH_STUNNEL:-}" = "1" ] || [ "''${WITH_HAPROXY:-}" = "1" ]; then
      export PKCS11_TLS_PROVIDER_MODULE="${pkcs11Provider}/lib/ossl-modules/pkcs11${pkgs.stdenv.hostPlatform.extensions.sharedLibrary}"
    fi

    # Add softhsm2 binaries to PATH when WITH_HSM=1
    if [ "''${WITH_HSM:-}" = "1" ]; then
      export PATH="${softhsmDrv}/bin:$PATH"
      export LIBCLANG_PATH="${pkgs.llvmPackages.libclang.lib}/lib"
      # bindgen's clang invocation does not automatically find clang's own builtin
      # resource-dir headers (stdarg.h, stddef.h, ...) from a standalone libclang;
      # point it at the one Nix provides alongside libclang.
      CLANG_RESOURCE_INCLUDE="$(echo "${pkgs.llvmPackages.libclang.lib}"/lib/clang/*/include)"
      # Clang's resource-dir headers (e.g. inttypes.h) in turn `#include_next` the real
      # libc headers; on Linux, without glibc's dev include dir on the search path those fail
      # too. On Darwin glibc is unavailable and the libc headers come from the SDK.
      export BINDGEN_EXTRA_CLANG_ARGS="-isystem $CLANG_RESOURCE_INCLUDE${pkgs.lib.optionalString pkgs.stdenv.isLinux " -isystem ${pkgs.glibc.dev}/include"}"
    fi

    # Configure OpenSSL based on requested variant
    export OPENSSL_NO_VENDOR=1

    # Check which variant is requested (defaults to non-fips if not set)
    # VARIANT should be set via the command string OR via --argstr
    # Prefer the Nix argument passed via --argstr, fall back to environment variable
    VARIANT_MODE="${variant}"

    if [ "$VARIANT_MODE" = "fips" ]; then
      # Use Nix-provided FIPS OpenSSL 3.5.9 (shared) for dynamic linking in Rust
      OPENSSL_PKG_PATH="${opensslFipsShared}"

      # Prefer our OpenSSL via pkg-config
      export PKG_CONFIG_PATH="$OPENSSL_PKG_PATH/lib/pkgconfig''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"

      # Force dynamic linking for openssl-sys
      export OPENSSL_STATIC=0

      # Set OPENSSL_DIR for openssl-sys during compilation
      export OPENSSL_DIR="$OPENSSL_PKG_PATH"
      export OPENSSL_LIB_DIR="$OPENSSL_PKG_PATH/lib"
      export OPENSSL_INCLUDE_DIR="$OPENSSL_PKG_PATH/include"

      # Set runtime FIPS configuration pointing to dev/test locations
      export OPENSSL_CONF="$OPENSSL_PKG_PATH/ssl/openssl.cnf"
      export OPENSSL_MODULES="$OPENSSL_PKG_PATH/lib/ossl-modules"

      echo "Using FIPS OpenSSL 3.5.9 from Nix: $OPENSSL_PKG_PATH"
      echo "  OPENSSL_CONF=$OPENSSL_CONF"
      echo "  OPENSSL_MODULES=$OPENSSL_MODULES"

      # Verify FIPS OpenSSL shared library presence
      if [ -f "$OPENSSL_PKG_PATH/lib/libcrypto.so.3" ] || [ -f "$OPENSSL_PKG_PATH/lib/libcrypto.3.dylib" ]; then
        echo "FIPS OpenSSL 3.5.9 libcrypto library found (shared)"
      else
        echo "WARNING: FIPS OpenSSL libcrypto library NOT found at $OPENSSL_PKG_PATH/lib"
      fi

      # Verify FIPS module
      if [ -f "$OPENSSL_MODULES/fips.so" ] || [ -f "$OPENSSL_MODULES/fips.dylib" ]; then
        echo "FIPS provider module found: $OPENSSL_MODULES/"
      else
        echo "WARNING: FIPS provider module NOT found"
      fi

      # Runtime library path for FIPS (shared)
      if [ "''${WITH_HSM:-}" = "1" ]; then
        # SoftHSM2's PKCS#11 module (nix-built or the system apt package used by
        # some HSM test scripts, e.g. /usr/lib/softhsm/libsofthsm2.so) is a C++
        # shared object requiring libstdc++.so.6 at dlopen time. Keep the gcc lib
        # path on LD_LIBRARY_PATH so the KMS server can dlopen it — dropping it
        # here caused "libstdc++.so.6: cannot open shared object file" whenever
        # the server dlopen'd the HSM's PKCS#11 library (surfaced by
        # `mise run test:pkcs11:tool`).
        export LD_LIBRARY_PATH="${pkgs.stdenv.cc.cc.lib}/lib:${pkgs.gcc.cc.lib}/lib:${pkgs.zlib}/lib:$OPENSSL_PKG_PATH/lib''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
        # On Linux, clear Nix linker flags to avoid OpenSSL confusion with multiple lib paths.
        # On macOS, NIX_LDFLAGS must be kept so the linker can find zlib and other system libs.
        if [ "$(uname)" = "Linux" ]; then
          unset NIX_LD_LIBRARY_PATH NIX_CFLAGS_COMPILE NIX_LDFLAGS || true
        fi
      else
        export LD_LIBRARY_PATH="${pkgs.stdenv.cc.cc.lib}/lib:${pkgs.gcc.cc.lib}/lib:${pkgs.zlib}/lib:$OPENSSL_PKG_PATH/lib''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
      fi
      # Preload bootstrap so even statically linked libcrypto gets providers + properties
      if [ -f "${opensslFipsBootstrap}/lib/libopenssl_fips_bootstrap.so" ]; then
        export LD_PRELOAD="${opensslFipsBootstrap}/lib/libopenssl_fips_bootstrap.so''${LD_PRELOAD:+:$LD_PRELOAD}"
        echo "LD_PRELOAD set to bootstrap OpenSSL FIPS providers"
      fi
    else
      # Use OpenSSL 3.6.5 for non-FIPS builds (matches server build)
      OPENSSL_PKG_PATH="${openssl360NonFips}"

      export OPENSSL_DIR="$OPENSSL_PKG_PATH"
      export OPENSSL_LIB_DIR="$OPENSSL_PKG_PATH/lib"
      export OPENSSL_INCLUDE_DIR="$OPENSSL_PKG_PATH/include"

      # Use the OpenSSL 3.6.5 config
      export OPENSSL_CONF="$OPENSSL_PKG_PATH/ssl/openssl.cnf"
      export OPENSSL_MODULES="$OPENSSL_PKG_PATH/lib/ossl-modules"

      echo "Using OpenSSL 3.6.5 (non-FIPS): $OPENSSL_PKG_PATH"
      echo "  OPENSSL_CONF=$OPENSSL_CONF"
      echo "  OPENSSL_MODULES=$OPENSSL_MODULES"

      # Verify non-FIPS OpenSSL library presence
      if [ -f "$OPENSSL_PKG_PATH/lib/libcrypto.so.3" ] || [ -f "$OPENSSL_PKG_PATH/lib/libcrypto.3.dylib" ]; then
        echo "OpenSSL 3.6.5 libcrypto library found"
      else
        echo "WARNING: OpenSSL libcrypto library NOT found at $OPENSSL_PKG_PATH/lib"
      fi

      # Runtime library path for non-FIPS
      if [ "''${WITH_HSM:-}" = "1" ]; then
        # See the FIPS branch above: softhsm2's PKCS#11 module needs libstdc++.so.6
        # at dlopen time, so the gcc lib path must stay on LD_LIBRARY_PATH here too.
        export LD_LIBRARY_PATH="${pkgs.stdenv.cc.cc.lib}/lib:${pkgs.gcc.cc.lib}/lib:${pkgs.zlib}/lib:$OPENSSL_PKG_PATH/lib''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
        # On Linux, clear Nix linker flags to avoid OpenSSL confusion with multiple lib paths.
        # On macOS, NIX_LDFLAGS must be kept so the linker can find zlib and other system libs.
        if [ "$(uname)" = "Linux" ]; then
          unset NIX_LD_LIBRARY_PATH NIX_CFLAGS_COMPILE NIX_LDFLAGS || true
        fi
      else
        export LD_LIBRARY_PATH="${pkgs.stdenv.cc.cc.lib}/lib:${pkgs.gcc.cc.lib}/lib:${pkgs.zlib}/lib:$OPENSSL_PKG_PATH/lib''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
      fi
    fi

    # One cargo target dir per Nix OpenSSL: openssl-sys reruns its build script whenever OPENSSL_DIR
    # changes, so a target dir shared by fips and non-fips rebuilds the whole workspace at each switch.
    _kms_target_base="''${CARGO_TARGET_DIR:-${toString ./.}/target}"
    _kms_target_base="''${_kms_target_base%/nix-fips}"
    _kms_target_base="''${_kms_target_base%/nix-non-fips}"
    export CARGO_TARGET_DIR="$_kms_target_base/nix-$VARIANT_MODE"
    unset _kms_target_base

    # Skip local OpenSSL build since Nix provides it
    export SERVER_SKIP_OPENSSL_BUILD=1
    export RUST_TEST_THREADS=1

    # Ensure TLS works for reqwest/native-tls inside Nix by pointing to the CA bundle.
    # SSL_CERT_FILE is the OpenSSL env var; CURL_CA_BUNDLE is for curl (including cargo's
    # internal HTTP client on macOS where OpenSSL CA auto-detection may not work);
    # CARGO_HTTP_CAINFO lets cargo override its own curl CA bundle explicitly.
    # NODE_EXTRA_CA_CERTS is for Node.js/npm which otherwise fails with "unable to get
    # local issuer certificate" when the Nix pure shell strips system trust stores.
    export SSL_CERT_FILE="${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
    export CURL_CA_BUNDLE="${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
    export CARGO_HTTP_CAINFO="${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
    export NODE_EXTRA_CA_CERTS="${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"

    if [ "''${WITH_HSM:-}" = "1" ]; then
      # Enable core dumps for post-mortem analysis of HSM-related crashes
      ulimit -c unlimited || true
      # SOFTHSM2_PKCS11_LIB can be set externally if needed; no dlclose shims applied
    fi
  '';
}
