# Dell SAN Storage — PowerStore, PowerMax and Unity XT with Eviden KMS

Dell PowerStore, PowerMax and Unity XT arrays protect data at rest (D@RE) with
keys held by an external key manager reached over KMIP. Eviden KMS implements
the KMIP operations these arrays use, but **Dell has not qualified it yet**.

![Dell SAN arrays storing encryption keys in Eviden KMS over KMIP](diagrams/dell_san_storage_overview.svg)

!!! warning "Requires Dell E-Lab qualification"
    Dell arrays embed Dell's **KTP** KMIP client. KTP queries the KMIP server's
    Vendor Identification (Eviden KMS answers `cosmian`) and **refuses vendors that
    are not on Dell's allow-list**: the log shows `Unsupported KMIP server` in
    `c4_sade_sm.log` (Unity) or the PowerStore journal. Until Dell lists Eviden KMS on
    the E-Lab Navigator "KMIP Encryption Device" matrix, enablement fails at that check.
    Eviden KMS does not impersonate other vendors.

!!! note "No live array tested"
    The KMIP sequence below is **derived from Dell documentation** (KTP log excerpts,
    D@RE white papers) and replayed by a test vector. It does not prove acceptance
    by KTP.

---

## Overview

| Product                           | KMIP use                                       |
| --------------------------------- | ---------------------------------------------- |
| Unity XT (OE 4.2+)                | One array KEK, the "ignition key"              |
| PowerStore                        | Cluster KEK                                    |
| PowerMax (PowerMaxOS 5978+)       | KEK plus one DEK per drive                     |

| Item                | Details                                                                    |
| ------------------- | -------------------------------------------------------------------------- |
| **Transport**       | KMIP socket server, port 5696, mutual TLS                                  |
| **Credentials**     | KMIP Username and Password, always sent                                    |
| **Key types**       | AES-256 symmetric keys                                                     |
| **Eviden KMS mode** | FIPS and non-FIPS builds supported                                         |
| **Test vector**     | `fips/integrations/dell_san_ktp` (derived from Dell documentation)         |

---

## Prerequisites

- Eviden KMS server running with the KMIP socket server enabled
- A clients CA, and a client certificate for each array
- Eviden KMS qualified by Dell for your array model (see the warning above)

---

## Server-Side Setup

```toml
[tls]
tls_p12_file         = "/etc/cosmian/kms/server.p12"
tls_p12_password     = "YOURTLSPASSWORD"
clients_ca_cert_file = "/etc/cosmian/kms/clients-ca.crt"

[socket_server]
socket_server_start    = true
socket_server_port     = 5696
socket_server_hostname = "0.0.0.0"
```

The KMIP username and password are accepted and **ignored**: the identity of the
array is its client certificate CN. PowerStore requires non-empty username and
password fields with some vendors (Dell KB 000224681), so fill both.

---

## Array-Side Setup

Follow the Dell guides (Unity D@RE white paper H15090, PowerMax Security Configuration
Guide). One-line pointers:

- **Unity XT**: Unisphere → Settings → Encryption → KMIP. Enter the server IP and port,
  the username and password, and upload the client PKCS#12 and the CA.
- **PowerStore**: PowerStore Manager → Settings → Security → Encryption → KMIP.
- **PowerMax**: configured through Dell support.

---

## Expected KMIP Sequence

Derived from Dell documentation and replayed by the `fips/integrations/dell_san_ktp` vector:

| Step | KMIP Operation | Purpose                                                           |
| ---- | -------------- | ----------------------------------------------------------------- |
| 1    | `Query`        | KTP vendor discovery (Server Information); checked against Dell's allow-list |
| 2    | `Register`     | Array pushes its AES-256 KEK (Unity ignition key / PowerStore KEK) |
| 3    | `Activate`     | Make the KEK usable                                               |
| 4    | `Locate`       | Boot-time lookup of the KEK by Name                               |
| 5    | `Get`          | Boot-time fetch; key material returns byte-identical               |
| 6    | `Create`, `Activate`, `Get` | PowerMax: one DEK per drive                          |
| 7    | `Revoke`, `Destroy` | PowerMax: drive replaced                                     |

---

## Troubleshooting

| Symptom                                       | Cause                                                | Fix                                                                                                                   |
| --------------------------------------------- | ---------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `Unsupported KMIP server`                     | KTP vendor allow-list rejects Eviden KMS             | Dell E-Lab qualification is required (see warning)                                                                    |
| `There was an error with the TLS connection`  | TLS version or cipher mismatch                       | Without `tls_cipher_suites` the KMS uses the OpenSSL default suite list (see `--tls-cipher-suites` in the server help); set it only if Dell support names a suite |
| Unity error `0x7140900d`                      | KMIP server check failed                             | Look in the KMS logs for the `Query`, then for the vendor check                                                       |
