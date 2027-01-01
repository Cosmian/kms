# Getting started

Eviden KMS can be installed on various platforms, including Docker, Ubuntu, Rocky Linux, macOS, and Windows.
It is prepackaged with an integrated web ui (except for macOS) that is available on the `/ui` path of the server.

The KMS is also available on the marketplaces of major cloud providers, prepackaged to run confidentially in an Eviden VM.
Please check [this page](./marketplace_guide.md) for more information.

When installed using the options below, the KMS server will be automatically configured to run
using an SQLite database.
If you wish to change the database configuration, please refer to the [database guide](../configuration/database/configuration.md).

For high availability and scalability, refer to the [High Availability Guide](./high_availability_mode.md).

![Installing Eviden KMS: verified release packages or container images](diagrams/installation_getting_started_overview.svg)

## Verifying release signatures

All Eviden KMS release packages (DEB, RPM, APK, DMG) are GPG-signed.
Each package is accompanied by a `.asc` signature file that can be used to verify its authenticity and integrity.
For Alpine `.apk` packages this is the only authenticity check: they are not signed with an `abuild` key,
so `apk` must be run with `--allow-untrusted` and cannot verify them itself.

![Verifying the GPG signature of a downloaded release package](diagrams/installation_getting_started_signature-check.svg)

### Import the Eviden public key

```sh
gpg --import cosmian-kms-public.asc
```

The key is also bundled inside DMG installers and available in the [GitHub repository](https://github.com/Cosmian/kms/blob/develop/nix/signing-keys/cosmian-kms-public.asc).

### Verify a downloaded package

```sh
gpg --verify <package>.asc <package>
```

For example:

```sh
# Debian package
gpg --verify cosmian-kms-server-non-fips-static-openssl_5.31.0_amd64.deb.asc \
             cosmian-kms-server-non-fips-static-openssl_5.31.0_amd64.deb

# RPM package
gpg --verify cosmian-kms-server-non-fips-static-openssl_5.31.0_x86_64.rpm.asc \
             cosmian-kms-server-non-fips-static-openssl_5.31.0_x86_64.rpm

# APK package (Alpine Linux)
gpg --verify cosmian-kms-server-non-fips_5.31.0-r0_x86_64.apk.asc \
             cosmian-kms-server-non-fips_5.31.0-r0_x86_64.apk

# DMG package
gpg --verify cosmian-kms-server-non-fips-static-openssl-5.31.0_arm64.dmg.asc \
             cosmian-kms-server-non-fips-static-openssl-5.31.0_arm64.dmg
```

A successful verification prints:

```text
gpg: Good signature from "Eviden KMS Release <tech@cosmian.com>"
```

!!!warning
    If the signature does not match, do not use the package.

## Installation

!!!info "KMS CLI"
    The KMS CLI lets you interact with the KMS from the command line. Install and configure it from [KMS CLI](../kms_clients/index.md).

=== "Docker"

    Run the container as follows:

    ```sh
    docker run -p 9998:9998 -e KMS_INSECURE_ALLOW_UNAUTHENTICATED=true --name kms ghcr.io/cosmian/kms:latest
    ```

    This unauthenticated opt-in is for development only; configure authentication for production.

    - The KMS UI is available at `http://localhost:9998/ui`.
    - The KMS REST API is available on `http://localhost:9998`,
    - The server stores its data inside the container in the `/var/lib/cosmian-kms/sqlite-data` directory.

    A FIPS version is also available:

    ```sh
    docker run -p 9998:9998 -e KMS_INSECURE_ALLOW_UNAUTHENTICATED=true --name kms ghcr.io/cosmian/kms-fips:latest
    ```

    To persist data between restarts, mount the `/var/lib/cosmian-kms` path to a filesystem
    directory or a Docker volume:

    ```sh
    docker run --rm -p 9998:9998 \
    -e KMS_INSECURE_ALLOW_UNAUTHENTICATED=true \
    -v cosmian-kms:/var/lib/cosmian-kms \
    --name kms ghcr.io/cosmian/kms:latest
    ```

    A custom configuration file can be provided by mounting it in the container; the SQLite path then comes from `kms.toml`:

    ```sh
    docker run --rm -p 9998:9998 \
    -v cosmian-kms:/root/cosmian-kms/sqlite-data \
    -v /path/to/your/kms.toml:/etc/cosmian/kms.toml \
    --name kms ghcr.io/cosmian/kms:latest
    ```

=== "Debian-based distributions"

    Download the package and install it (works on all Debian distributions from Debian 10):

    ```sh
    sudo apt update && sudo apt install -y wget
    # Standard build (non-FIPS, static OpenSSL)
    wget https://package.cosmian.com/kms/5.31.0/deb/amd64/non-fips/static/cosmian-kms-server-non-fips-static-openssl_5.31.0_amd64.deb
    sudo apt install ./cosmian-kms-server-non-fips-static-openssl_5.31.0_amd64.deb
    sudo cosmian_kms --version
    ```

    Or install the FIPS build:

    ```sh
    wget https://package.cosmian.com/kms/5.31.0/deb/amd64/fips/static/cosmian-kms-server-fips-static-openssl_5.31.0_amd64.deb
    sudo apt install ./cosmian-kms-server-fips-static-openssl_5.31.0_amd64.deb
    sudo cosmian_kms --version
    ```

    A `cosmian_kms` service will be configured; the service file is located at `/etc/systemd/system/cosmian_kms.service`.
    To start the KMS, run:

    ```sh
    sudo systemctl start cosmian_kms
    ```

    - The server uses the configuration file located at `/etc/cosmian/kms.toml`.
    - The KMS UI is available at `http://localhost:9998/ui`.

=== "Rocky Linux distributions"

    Download the package and install it (works for Rocky Linux 8/9/10):

    ```sh
    sudo dnf update && sudo dnf install -y wget
    wget https://package.cosmian.com/kms/5.31.0/rpm/amd64/non-fips/static/cosmian-kms-server-non-fips-static-openssl_5.31.0_x86_64.rpm
    sudo dnf install ./cosmian-kms-server-non-fips-static-openssl_5.31.0_x86_64.rpm
    sudo cosmian_kms --version
    ```

    To start the KMS, run:

    ```sh
    sudo systemctl start cosmian_kms
    ```

    - The server uses the configuration file located at `/etc/cosmian/kms.toml`.
    - The KMS UI is available at `http://localhost:9998/ui`.

=== "Alpine Linux"

    Eviden KMS publishes an Alpine **`.apk`** server package (musl build) that runs
    natively on Alpine — no `gcompat` shim required. The package is GPG-signed
    out-of-band (`.apk.asc`) rather than with an `abuild` key, so `apk` cannot verify it
    itself and `--allow-untrusted` is required. **Verify the detached signature with `gpg`
    first (the snippets below do, and only install if the verification succeeds); it is the
    only authenticity check.** Obtain `cosmian-kms-public.asc` from a source independent of
    the package download (see [Verifying release signatures](#verifying-release-signatures)).
    The `ckms` CLI is packaged and
    documented separately — see [KMS CLI](../kms_clients/index.md) for the Alpine CLI
    package.

    ```sh
    apk add --no-cache gnupg wget
    gpg --import cosmian-kms-public.asc
    wget https://package.cosmian.com/kms/5.31.0/apk/amd64/fips/cosmian-kms-server-fips_5.31.0-r0_x86_64.apk
    wget https://package.cosmian.com/kms/5.31.0/apk/amd64/fips/cosmian-kms-server-fips_5.31.0-r0_x86_64.apk.asc
    gpg --verify cosmian-kms-server-fips_5.31.0-r0_x86_64.apk.asc cosmian-kms-server-fips_5.31.0-r0_x86_64.apk \
      && apk add --allow-untrusted ./cosmian-kms-server-fips_5.31.0-r0_x86_64.apk
    rc-update add cosmian_kms default
    rc-service cosmian_kms start
    ```

    The server package installs `/usr/sbin/cosmian_kms`, the configuration file
    `/etc/cosmian/kms.toml`, the web UI, and an OpenRC service (`/etc/init.d/cosmian_kms`,
    options in `/etc/conf.d/cosmian_kms`).

    The OpenRC service runs as a dedicated, unprivileged `kms` system user (not root), created automatically on install.
    `/etc/cosmian/kms.toml` is owned by `root:kms`, mode `0640` (readable by the service, writable only by root).
    `/var/lib/cosmian` and `/var/log/cosmian` are owned by `kms:kms`.
    If you bind-mount a custom config file or data directory, ensure it is readable/writable by the `kms` user (or its group).

    - **FIPS** (dynamically-linked musl): the package depends on `libgcc`, which `apk`
      installs automatically.
    - **non-FIPS** (fully static musl): no dependencies. Use the `non-fips` path and
      package name (`cosmian-kms-server-non-fips_…`).

    In a Dockerfile, copy the public key from your build context (obtained independently of
    the package download, e.g. from a pinned, reviewed copy of the
    [GitHub repository](https://github.com/Cosmian/kms/blob/develop/nix/signing-keys/cosmian-kms-public.asc)),
    download the package and its signature, and install only if `gpg --verify` succeeds:

    ```dockerfile
    FROM alpine:3.21
    COPY cosmian-kms-public.asc /tmp/cosmian-kms-public.asc
    ADD https://package.cosmian.com/kms/5.31.0/apk/amd64/fips/cosmian-kms-server-fips_5.31.0-r0_x86_64.apk /tmp/kms.apk
    ADD https://package.cosmian.com/kms/5.31.0/apk/amd64/fips/cosmian-kms-server-fips_5.31.0-r0_x86_64.apk.asc /tmp/kms.apk.asc
    RUN apk add --no-cache ca-certificates gnupg \
        && gpg --batch --import /tmp/cosmian-kms-public.asc \
        && gpg --batch --verify /tmp/kms.apk.asc /tmp/kms.apk \
        && apk add --no-cache --allow-untrusted /tmp/kms.apk \
        && apk del gnupg \
        && rm -rf /tmp/kms.apk /tmp/kms.apk.asc /tmp/cosmian-kms-public.asc /root/.gnupg
    ENV OPENSSL_CONF=/usr/local/cosmian/lib/ssl/openssl.cnf
    ENV OPENSSL_MODULES=/usr/local/cosmian/lib/ossl-modules
    EXPOSE 9998
    ENTRYPOINT ["/usr/sbin/cosmian_kms"]
    ```

    - The KMS UI is available at `http://localhost:9998/ui`.
    - **Known limitations** on the Alpine packages (see the
      [Alpine support note](https://github.com/Cosmian/kms/blob/develop/REPOSITORY.md#alpine-linux-musl) for details):
        - HSM backends (Utimaco, Proteccio, SmartCard HSM, Crypt2Pay) are not supported —
          vendor PKCS#11 drivers are glibc-only.
        - non-FIPS: old PKCS#12/RC2 import is unsupported (musl's static libc cannot
          `dlopen` the legacy OpenSSL provider). All other algorithms, including PQC and
          Covercrypt, are unaffected — the server logs a warning and continues.

=== "macOS"

    Download the installer for your architecture and run it:

    - Apple Silicon (ARM64):

        ```sh
        open "https://package.cosmian.com/kms/5.31.0/dmg/arm64/non-fips/static/cosmian-kms-server-non-fips-static-openssl-5.31.0_arm64.dmg"
        ```

    Then drag-and-drop the app to Applications or follow the DMG instructions.

    Note: The 5.31.0 DMG is provided for Apple Silicon (ARM64).

    After installation, run:

    ```sh
    /Applications/Cosmian\ KMS\ Server.app/Contents/MacOS/cosmian_kms --version
    /Applications/Cosmian\ KMS\ Server.app/Contents/MacOS/cosmian_kms
    ```

    - The server uses the configuration file located at `/etc/cosmian/kms.toml`.
    - The KMS UI is available at `http://localhost:9998/ui`.

### Static vs Dynamic builds

- Static builds: ship with OpenSSL statically linked into the binary. Simplest to deploy; no external crypto libraries required; consistent behavior across environments.
- Dynamic builds: link OpenSSL dynamically. This allows replacing the OpenSSL shared library at runtime to use custom or system-provided crypto. On Linux, replace the relevant `.so` files; on macOS, replace the `.dylib` files, ensuring ABI compatibility.

Available dynamic packages for Debian-based distributions:

```sh
# Non-FIPS dynamic (OpenSSL linked dynamically)
wget https://package.cosmian.com/kms/5.31.0/deb/amd64/non-fips/dynamic/cosmian-kms-server-non-fips-dynamic-openssl_5.31.0_amd64.deb
# FIPS dynamic
wget https://package.cosmian.com/kms/5.31.0/deb/amd64/fips/dynamic/cosmian-kms-server-fips-dynamic-openssl_5.31.0_amd64.deb
```

Available dynamic packages for Rocky Linux:

```sh
# Non-FIPS dynamic
wget https://package.cosmian.com/kms/5.31.0/rpm/amd64/non-fips/dynamic/cosmian-kms-server-non-fips-dynamic-openssl_5.31.0_x86_64.rpm
# FIPS dynamic
wget https://package.cosmian.com/kms/5.31.0/rpm/amd64/fips/dynamic/cosmian-kms-server-fips-dynamic-openssl_5.31.0_x86_64.rpm
```

To use custom OpenSSL with dynamic builds, install or place the desired OpenSSL
shared libraries here: `/usr/local/cosmian/lib/ossl-modules`.

=== "Windows"

    On Windows, download the NSIS installer:

    ```sh
    https://package.cosmian.com/kms/5.31.0/windows/x86_64/non-fips/static-openssl/cosmian-kms-server-non-fips-static-openssl_5.31.0_x86_64.exe
    ```

    Run the installer to install Cosmian KMS Server (it needs Administrator rights). The installer will:
    - Install the KMS server with integrated web UI in `C:\Program Files\Cosmian KMS Server`
      (the directory is fixed: `/D=` is ignored, because the service runs as `LocalSystem` and its
      directory must not be writable by standard users)
    - Set up the configuration file at `C:\Program Files\Cosmian KMS Server\kms.toml`
    - Store the SQLite database in `C:\Program Files\Cosmian KMS Server\data` and the rolling logs in
      `C:\Program Files\Cosmian KMS Server\logs`; `data`, `logs` and `kms.toml` are readable only by
      `SYSTEM` and Administrators
    - Register and start the `CosmianKMS` Windows service (automatic start, restarted after a failure)

    After installation, you can run the server:

    ```sh
    cosmian_kms --version
    ```

    - The KMS UI is available at `http://localhost:9998/ui`
    - The server uses the configuration file located at `C:\Program Files\Cosmian KMS Server\kms.toml`
    - See the [server configuration](../configuration/server_configuration_file.md) for more information

    A FIPS 140-3 server installer is also available:

    ```sh
    https://package.cosmian.com/kms/5.31.0/windows/x86_64/fips/static-openssl/cosmian-kms-server-fips-static-openssl_5.31.0_x86_64.exe
    ```

    It installs the same service and additionally ships the OpenSSL 3.5.9 FIPS provider under
    `<install dir>\openssl`. The `CosmianKMS` service gets `OPENSSL_CONF`, `OPENSSL_MODULES` and
    `OPENSSL_CONF_INCLUDE` in its own environment (no machine-wide variables are set). To run the
    server from a console, use `<install dir>\openssl\cosmian_kms_fips.cmd -c <install dir>\kms.toml`
    instead of `cosmian_kms`: the FIPS server refuses to start without the provider.

    #### Windows service

    ```powershell
    sc query CosmianKMS          # state
    Restart-Service CosmianKMS   # after editing kms.toml (elevated PowerShell)
    sc stop CosmianKMS
    sc start CosmianKMS
    ```

    A fresh installation listens on `127.0.0.1:9998` only: the server refuses to start unauthenticated on
    another address. To accept remote clients, edit `hostname` in the `[http]` section of `kms.toml`,
    configure an authentication method (or, for development only, set `insecure_allow_unauthenticated = true`),
    restart the service, and open the port:

    ```powershell
    netsh advfirewall firewall add rule name="Cosmian KMS" dir=in action=allow protocol=TCP localport=9998
    ```

    The server speaks plain HTTP unless TLS is configured in `kms.toml`.

    #### Silent install, upgrade and uninstall

    ```powershell
    .\cosmian-kms-server-non-fips-static-openssl_5.31.0_x86_64.exe /S      # silent install
    .\cosmian-kms-server-non-fips-static-openssl_5.31.0_x86_64.exe /S /NS  # also skip the shortcuts
    & "C:\Program Files\Cosmian KMS Server\uninstall.exe" /S              # uninstall
    ```

    - **Upgrade**: run the new installer over the existing one. `cosmian_kms upgrade` is Linux only; on Windows it exits with an error pointing here. Your `kms.toml` is kept, the new default
      configuration is written to `kms.toml.new`, and a copy of `kms.toml`, `data` and `logs` is made in
      `<previous install dir>.upgrade-backup` while the old version is replaced (removed once restored). Installations
      made by earlier versions in `%LOCALAPPDATA%\Cosmian KMS Server` are moved to the new directory, and a
      database that the old service created in `C:\Windows\System32\cosmian-kms\sqlite-data` is copied to
      `C:\Program Files\Cosmian KMS Server\data\sqlite-data` (the original is left untouched).
    - **Uninstall**: removes the service, the binaries and the logs, but **keeps** `data` (the key database).
      Delete `C:\Program Files\Cosmian KMS Server\data` manually to remove all keys.

    #### Logs and support bundle

    The service writes its logs to `<install dir>\logs\kms.YYYY-MM-DD`. To build a support bundle, follow
    [Build it on the KMS host](../troubleshooting/support_bundle.md#build-it-on-the-kms-host). If the service stops at
    start-up before it logged anything, `sc query CosmianKMS` shows `SERVICE_EXIT_CODE : 1` and the System event log
    records the stop. Run the same command line from an elevated console to see the error.
