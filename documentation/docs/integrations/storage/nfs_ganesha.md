# NFS-Ganesha — fscrypt keys for CephFS exports (kmip_fscrypt plugin)

NFS-Ganesha is a user-space NFS server. Since version 15, its `kmip_fscrypt` plugin
fetches a symmetric key from a KMIP server and binds it, as the
[fscrypt](https://docs.kernel.org/filesystems/fscrypt.html) master key, to the root
directory of an export. Every file name and file content below that export is then
encrypted by the CephFS client inside Ganesha, and the master key is never stored on
the Ganesha host: it is fetched from Eviden KMS each time the export is attached
(Ganesha start or `SIGHUP`).

![Ganesha fetches the fscrypt key from the KMS and applies it to a CephFS export](diagrams/nfs_ganesha_overview.svg)

## Overview

| Item                  | Details                                                                                                  |
| --------------------- | -------------------------------------------------------------------------------------------------------- |
| **Protocol**          | KMIP 1.4 binary TTLV on the KMS socket server, mutual TLS (the plugin supports 1.0 to 2.0)               |
| **KMIP operation**    | `Get` of an AES-256 `SymmetricKey` by Unique Identifier (the plugin never does `Locate`)                  |
| **Supported FSAL**    | CephFS (`FSAL { Name = CEPH; }`); the Ganesha man page states it only works for CEPH                     |
| **Tested versions**   | NFS-Ganesha V15.13 built against Ceph 21.2.0 (`umbrella`) `libcephfs`                                    |
| **Eviden KMS mode**   | Tested with the non-FIPS build                                                                          |

## Requirements

- **NFS-Ganesha 15.x with the `kmip_fscrypt` plugin.** No distribution package ships it
  (Ubuntu 24.04 packages Ganesha 4.3). Build Ganesha from source: CMake enables the plugin
  (`USE_FSAL_CEPH_FSCRYPT = ON`) only when `libcephfs` exports the userspace fscrypt API
  (`ceph_add_fscrypt_key`, `ceph_ll_set_fscrypt_policy_v2`, `ceph_ll_is_encrypted`). Ceph 19 (squid) and
  20 (tentacle) do not export it; Ceph 21 (umbrella) does.
- **A CephFS file system** with an *empty* directory to export. An empty, unencrypted directory
  becomes encrypted by the first key the plugin sets on it. A directory holding data cannot be
  encrypted.
- **Eviden KMS with the KMIP socket server and client-certificate authentication**, and a client
  certificate for Ganesha.

## Configure Eviden KMS

Start the KMS with the socket server and a client-certificate CA (see
[server configuration](../../configuration/server_cli.md)):

```bash
cosmian_kms \
  --socket-server-start --socket-server-port 5696 \
  --tls-cert-file kms.crt --tls-key-file kms.key \
  --clients-ca-cert-file clients_ca.crt
```

Import the master key (32 random bytes) under a unique identifier of your choice. This
identifier is the `kmip_key_id` of the export:

```bash
openssl rand -out fscrypt.key 32
ckms sym keys import -f aes fscrypt.key nfs-export-finance-key
```

> **Import the key, do not generate it.** A key created with `ckms sym keys create` carries a
> *Random Number Generator* attribute that Ganesha's KMIP library (libkmip) cannot decode: the
> plugin logs `Failed to decode get response -5` and the export is refused.

The identifier must be the **Unique Identifier**, not a name or a tag: the plugin does not
perform a `Locate`.

## Configure NFS-Ganesha

```text
%plugin kmip_fscrypt

KMIP {
  cert = /etc/ganesha/kmip/client.crt;
  key = /etc/ganesha/kmip/client.key;
  ca = /etc/ganesha/kmip/ca.crt;          # CA that signed the KMS server certificate
  protocol = 1.4;
  HOST {
    addr = kms.example.com;
    port = 5696;
    # verify_hostname defaults to servername, then to addr: it must match the KMS certificate
  }
}

EXPORT {
  Export_ID = 1;
  Path = /finance;
  Pseudo = /finance;
  Access_Type = RW;
  kmip_key_id = nfs-export-finance-key;
  FSAL { Name = CEPH; Filesystem = cephfs; }
}
```

All `KMIP {}` parameters and every `kmip_key_id` can be changed at runtime; Ganesha re-reads them
when an export is attached.

## What the plugin enforces

| Export root state | `kmip_key_id`  | Result                                              |
| ----------------- | -------------- | --------------------------------------------------- |
| Empty, unencrypted | the key        | Encrypted with the key; export available            |
| Encrypted         | the same key   | Export available                                    |
| Encrypted         | another key    | `keyset failed ... (existing policy mismatch)`, export refused |
| Encrypted         | none           | Not verified: Ganesha logs `no kmip key; no encryption support passes muster` and attaches the export (see below) |
| Not empty, unencrypted | the key   | `keyset failed ... (directory not empty)`, export refused |
| any               | unknown to KMS | `result is not success`, export refused             |

A refused export is logged as `Root callbacks failed, ExportId=<n>`.

> **Always configure `kmip_key_id`.** The Ganesha man page says an encrypted export without a key
> is not made available. With Ganesha V15.13 on CephFS, the "is this directory unencrypted" check
> returns "not supported", which the plugin accepts: the export is attached without any KMIP
> request (the test asserts this). By Ceph's fscrypt access semantics a client that does not hold
> the key sees only encrypted names and cannot open files, but Ganesha does not alert you.

## Automated test

`mise run test:interop:nfs-ganesha` builds `.mise/scripts/docker/nfs_ganesha/Dockerfile`
(Ganesha V15.13, Ceph 21 client and daemons), starts a single-node Ceph cluster with a CephFS in
one container and Eviden KMS on the host, then runs five scenarios: first key, same key again,
different key, unknown key, no key (the caveat above). Expected output:

```text
==> 1. Fresh directory, key nfs-ganesha-fscrypt-key-1: the plugin fetches it and encrypts the export root…
  PASS: keyset succeeded
==> 2. Restart with the same key: the encrypted root is unlocked…
  PASS: same key accepted
==> 3. Restart with a different key nfs-ganesha-fscrypt-key-2: the export must be refused…
  PASS: policy mismatch reported
  PASS: export refused
...
```

The test needs Docker; the first run builds the image (a few minutes), later runs reuse it.
The image is reproducible: the Ubuntu base image is pinned by digest, Ganesha by tag and commit
SHA, and the Ceph packages by exact version from the immutable `debian-21.2.0` repository. Only
the Ubuntu build dependencies are taken, unpinned, from the signed Ubuntu archive.
