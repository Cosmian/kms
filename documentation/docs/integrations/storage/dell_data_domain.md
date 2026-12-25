# Dell Data Domain — DD Encryption with Eviden KMS

Dell PowerProtect DD / Data Domain systems (DDOS 7.2 and above) can use an
external key manager over KMIP for data-at-rest encryption (DD Encryption).
By connecting a Data Domain to Eviden KMS, the encryption keys are created,
stored and lifecycle-managed centrally instead of on the appliance alone.

![Dell Data Domain encryption keys managed by Eviden KMS over KMIP](diagrams/dell_data_domain_overview.svg)

!!! note "No live appliance tested"
    The KMIP sequence on this page is **derived from Dell documentation** and
    replayed by a test vector. It has not been captured from, or tested against,
    a live Data Domain appliance.

---

## Overview

| Item                | Details                                                                              |
| ------------------- | ------------------------------------------------------------------------------------ |
| **Protocol**        | KMIP over the KMS TLS socket server, port 5696, mutual certificate authentication    |
| **Key types**       | AES-256 symmetric keys                                                               |
| **DDOS version**    | 7.2 and above                                                                        |
| **DD server type**  | `gklm` (recommended generic mode) or `dsm`                                           |
| **Eviden KMS mode** | FIPS and non-FIPS builds supported                                                   |
| **Test vector**     | `fips/integrations/dell_data_domain` (derived from Dell documentation)               |

### What Data Domain does

| KMIP Operation     | Purpose                                                                                                   |
| ------------------ | --------------------------------------------------------------------------------------------------------- |
| `DiscoverVersions` | Session initialization                                                                                    |
| `Query`            | Capability discovery                                                                                      |
| `Create`           | Create an AES-256 key tagged with Application Specific Information (`DD_DARE_KEYS`, data = key-class)     |
| `Activate`         | Make the key usable                                                                                       |
| `Locate`           | Find the keys of a key-class by Application Specific Information                                          |
| `Get`              | Retrieve the key; Data Domain keeps an encrypted local copy                                               |
| `GetAttributes`    | Read the key state during the daily sync (midnight) or `filesys encryption keys sync`                     |
| `Revoke`           | Admin action: `Superseded` deactivates the key, `KeyCompromise` marks it compromised                      |

Data Domain never sends `Destroy`.

---

## Prerequisites

- Eviden KMS server running (FIPS or non-FIPS mode)
- KMIP socket server enabled with a clients CA (see below)
- Data Domain running DDOS 7.2 or later with DD Encryption licensed
- Network access from the Data Domain to the KMS on TCP 5696

---

## Server-Side Setup

Enable the KMIP socket server and mutual TLS in `kms.toml`:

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

### Client certificate

1. On the Data Domain, generate a certificate signing request:
   `adminaccess certificate cert-signing-request generate`. The CSR is written to
   `/ddr/var/certificates/CertificateSigningRequest.csr`.
2. Sign it with the CA configured in `clients_ca_cert_file`.

The **Common Name (CN)** of the signed certificate becomes the owner identity of
the keys in Eviden KMS.

---

## Data Domain-Side Configuration

Run these commands on the Data Domain, in order:

```text
system passphrase set
adminaccess certificate import host application gklm file <signed>.pem
adminaccess certificate import ca application gklm file <kms-ca>.pem
filesys encryption enable
filesys encryption key-manager set server <kms-host> port 5696 key-class <class> kmip-user <client-cert-CN> server-type gklm
filesys encryption key-manager enable
filesys restart
filesys encryption keys show detailed
```

Use `server-type gklm`: Data Domain creates the key itself, which is the mode
Eviden KMS supports. The `keysecure` and `ciphertrust` modes expect an administrator to
pre-create the key with Application Specific Information, which `ckms` cannot set today.

---

## Compatibility Notes

- **`kmip-user`** is sent as a KMIP Username credential. Eviden KMS ignores it and
  authenticates by the client certificate CN: set `kmip-user` equal to the CN.
- **Key MUID** shown by Data Domain is the Eviden KMS Unique Identifier.
- **State sync mapping**: `Active` → Activated-RW/RO; `Deactivated` (`Revoke` with
  `Superseded`) → Deactivated; `Compromised` (`Revoke` with `KeyCompromise`) → Compromised.
- **Deleting a key** in Eviden KMS does not remove it from the Data Domain, which keeps
  an encrypted local copy (Dell FAQ).
- **Several Data Domain systems** sharing one KMS must each use their own key-class.

---

## Troubleshooting

| Symptom                           | Cause                                              | Fix                                                                                                  |
| --------------------------------- | -------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| TLS chain verification failure    | KMS server certificate signed by an intermediate CA | Import the full chain as the CA file (Dell KB 000211676)                                             |
| Key manager `Status: Offline`     | Port 5696 unreachable or socket server disabled    | Check network access and `socket_server_start = true`                                                |
| Key stuck in `Pending-Activated`  | Activation not yet applied by the filesystem       | Run `filesys restart`                                                                                |

---

## Verified Operations

Replayed by the `fips/integrations/dell_data_domain` test vector (derived from Dell
documentation; no live Data Domain appliance has been tested):

| Operation          | Status    | Notes                                                                   |
| ------------------ | --------- | ----------------------------------------------------------------------- |
| `DiscoverVersions` | ✅ vector | KMIP 1.2                                                                |
| `Query`            | ✅ vector | Vendor identification `cosmian`                                         |
| `Create`           | ✅ vector | AES-256 with Application Specific Information, Username credential only |
| `Activate`         | ✅ vector |                                                                         |
| `Locate`           | ✅ vector | By Application Specific Information (`DD_DARE_KEYS` + key-class)       |
| `Get`              | ✅ vector |                                                                         |
| `GetAttributes`    | ✅ vector | State and Application Specific Information                              |
| `Revoke`           | ✅ vector | `Superseded` → Deactivated; `KeyCompromise` → Compromised               |
