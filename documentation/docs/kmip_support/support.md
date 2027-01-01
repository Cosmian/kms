# KMIP support by Eviden KMS

This page summarizes the KMIP coverage in Eviden KMS. The support status is
derived from the actual implementation in `crate/server/src/core/operations`.

**Eviden KMS Server supports KMIP versions:** 2.1, 2.0, 1.4, 1.3, 1.2, 1.1, 1.0

Legend:

- ✅ Fully supported
- ❌ Not implemented
- 🚫 Deprecated
- N/A Not applicable (operation/attribute not defined in that KMIP version)

## KMIP Baseline Profile Compliance

**Baseline Server:** ✅ Compliant (all 9 required + 18/18 optional)

The Baseline Server profile (defined in KMIP Profiles v2.1 Section 4.1) requires:

- **Required operations:** Discover Versions, Query, Create, Register, Get, Destroy, Locate, Activate, Revoke
- **Optional operations:** Many additional operations for extended functionality

## KMIP Coverage

### Messages

| Message          | Support |
| ---------------- | ------: |
| Request Message  |      ✅ |
| Response Message |      ✅ |

### Operations by KMIP Version

The following table shows operation support across all KMIP versions.

| Operation | 1.0 | 1.1 | 1.2 | 1.3 | 1.4 | 2.0 | 2.1 |
| --------- | :-----: | :-----: | :-----: | :-----: | :-----: | :-----: | :-----: |
| Activate               |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Add Attribute          |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Adjust Attribute       |   N/A   |   N/A   |   N/A   |   N/A   |   N/A   |    ✅    |    ✅    |
| Archive                |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Cancel                 |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |
| Certify                |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Check                  |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Create                 |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Create Key Pair        |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Create Split Key       |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Decrypt                |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Delegated Login        |   N/A   |   N/A   |   N/A   |   N/A   |   N/A   |    ❌    |    ❌    |
| Delete Attribute       |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Derive Key (Derivation Method Asymmetric Key) |   N/A   |   N/A   |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |
| DeriveKey              |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Destroy                |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Discover Versions      |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Encrypt                |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Export                 |   N/A   |   N/A   |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |
| Get                    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Get Attribute List     |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Get Attributes         |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Get Constraints        |   N/A   |   N/A   |   N/A   |   N/A   |   N/A   |   N/A   |    ✅    |
| Get Usage Allocation   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Hash                   |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Import                 |   N/A   |   N/A   |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |
| Join Split Key         |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Locate                 |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Log                    |   N/A   |   N/A   |   N/A   |   N/A   |   N/A   |    ✅    |    ✅    |
| Login                  |   N/A   |   N/A   |   N/A   |   N/A   |   N/A   |    ✅    |    ✅    |
| Logout                 |   N/A   |   N/A   |   N/A   |   N/A   |   N/A   |    ✅    |    ✅    |
| MAC                    |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| MAC Verify             |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Notify                 |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |
| Obtain Lease           |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |
| Ping                   |   N/A   |   N/A   |   N/A   |   N/A   |   N/A   |   N/A   |    ✅    |
| Poll                   |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |
| Put                    |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |
| Query                  |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| RNG Retrieve           |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| RNG Seed               |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Re-certify             |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Re-key                 |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Re-key Key Pair        |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Recover                |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Register               |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Revoke                 |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Set Attribute (Modify) |   N/A   |   N/A   |   N/A   |   N/A   |   N/A   |    ✅    |    ✅    |
| Set Constraints        |   N/A   |   N/A   |   N/A   |   N/A   |   N/A   |   N/A   |    ✅    |
| Set Defaults           |   N/A   |   N/A   |   N/A   |   N/A   |   N/A   |   N/A   |    ✅    |
| Sign                   |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Signature Verify       |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Validate               |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |

### Login tickets and constraints

- **Login** issues a 32-byte random ticket (Ticket Type `Login`) bound to the user that the
  transport authenticated (TLS client certificate, JWT, API token or default user). A Request
  Message whose header carries a `Ticket` credential is processed only if the ticket is known,
  unexpired and issued to that same user (else `Invalid Ticket`) and has requests left (else
  `Usage Limit Exceeded`); each message consumes one request. Tickets never replace transport
  authentication.
    - Lease Time: an Interval in seconds; 0 or absent selects 1 hour; capped at 24 hours. The
    Date Time form is not supported.
    - Request Count: absent means unlimited within the lease; zero or negative is
    `Invalid Field`. Usage Limits are not supported (`Feature Not Supported`).
    - At most 10,000 live tickets, 64 per user (`Server Limit Exceeded` beyond).
- **Logout** invalidates a ticket issued to the same user, whatever requests it has left
  (else `Invalid Ticket`). Delegated Login (rights-restricted tickets) is not supported.
- A Request Message carrying a Hashed Password credential is refused with `Feature Not Supported`:
  the server holds no client password and cannot return the Server Hashed Password.
- A KMIP 2.x Request Message carrying `Asynchronous Indicator = Mandatory` is refused with
  `Feature Not Supported` (without consuming `Login` tickets), since asynchronous operations
  (`Poll`, `Cancel`) are not implemented; `Optional` and `Prohibited` execute synchronously.
- **Set Constraints** replaces the server-wide constraint set; a request without Constraints
  clears it. **Get Constraints** returns it as set. Set Constraints requires the Crypto Officer
  role; when no Crypto Officer is configured the request is refused with `Permission Denied`
  (fail-closed since 5.30.0).
- While constraints are set, every object stored by Create, Create Key Pair, Register,
  Import, Derive Key, Re-key, Re-key Key Pair (including automatic rotation), Re-certify,
  Certify, Create Split Key and Join Split Key must satisfy at least one constraint (Object
  Type listed, Object Group listed, every listed attribute value present), otherwise the
  operation fails with `Constraint Violation`. Attribute changes on existing objects are not
  checked.
- Tickets and constraints are held in memory only: they are lost on restart and not shared
  between server instances.

### Archive, Adjust Attribute, usage allocations and defaults

- **[Archive and Recover](_archive.md)**: Archive records the request only: it sets the
  Archive Date and the Last Change Date, and the object stays on-line and usable (see the
  [managed-object lifecycle](lifecycle.md)). Only the owner or an active Crypto Officer may archive
  (else `Permission Denied`); archiving an archived object returns `Object Archived`.
  **Recover** deletes the Archive Date; on an object that is not archived it succeeds without
  change. Objects stored on an HSM return `Feature Not Supported`, destroyed objects
  `Item Not Found`. An Archive Date sent in a Create, Create Key Pair or Register request is
  ignored, and a Re-key or Re-certify replacement starts without one.
- **Adjust Attribute** follows the Set Attribute rules (Set Attribute grant, owner or Crypto
  Officer; attribute and lifecycle checks) and is atomic:
    - intervals (Protection Period, Rotate Interval, Rotate Offset): Increment or Decrement by
    the Adjustment Value (default 1, absent attribute starts at 0); a result outside 0 to
    2^32-1 returns `Numeric Range`;
    - dates (Activation, Deactivation, Process Start and Protect Stop Date): Increment or Decrement
    by a number of seconds; an absent date returns `Item Not Found`;
    - booleans (Sensitive, Extractable, Quantum Safe, Rotate Automatic): Negate only (absent is
    false);
    - any other combination returns `Invalid Data Type`, a read-only attribute (including Lease
    Time, not modifiable by clients) `Read Only Attribute`, a vendor attribute or HSM object
    `Feature Not Supported`.
- **Get Usage Allocation** takes a positive Usage Limits Count (else `Invalid Field`) from the
  Usage Limits of an Active symmetric, private or public key that has an Encrypt, Sign, MAC
  Generate or Wrap Key usage, before its Protect Stop Date (else `Wrong Key Lifecycle State`).
  The Count is shared with server-side Encrypt, Sign and MAC. It needs the owner, the Crypto
  Officer or an Encrypt/MAC (symmetric), Sign (private) or Encrypt (public) grant; a Get grant
  implies them. A key without Usage Limits returns `Attribute Not Found`; a count above the
  remaining one `Usage Limit Exceeded`.
- **Set Defaults** requires the Crypto Officer role (`Permission Denied` otherwise or when none is
  configured); missing or empty Defaults Information clears them. Allowed attributes:
  Cryptographic Algorithm, Length, Domain Parameters and Parameters, Cryptographic Usage Mask,
  Sensitive, Extractable, Object Group, Usage Limits, Protection Level, Protection Period and
  Quantum Safe (else `Invalid Field`). Defaults fill omitted attributes of Create and Create Key
  Pair requests only (Object Group defaults apply to the listed groups only; an empty Object
  Groups structure returns `Invalid Field`) and are re-checked against the algorithm policy.
  Query with Query Defaults Information returns them. They are held in memory only: lost on
  restart and not shared between server instances (in a cluster, set them on every node: see
  [State kept on each node](../installation/cluster_coordination.md#state-kept-on-each-node)).

PKCS#11 needs an HSM and a configured Crypto Officer; Query lists it only when both are configured.

- **Query Profiles** returns one Profile Information: Baseline Server (KMIP 2.0, 2.1); KMIP
  1.3/1.4 clients receive the vendor extension `KMIP21` (`0x80000001`) instead.
- **Query Validations** returns, in FIPS builds, the NIST CMVP certificate #5586 of the OpenSSL
  FIPS Provider 3.5.9 (FIPS 140-3, level 1, software), fixed at build time even when
  `OPENSSL_MODULES` points to another FIPS provider; non-FIPS builds return no Validation
  Information (KMIP 2.1 §6.1.40 allows it).
- **Ping** (KMIP 2.1 only) answers with an empty response; **Log** (KMIP 2.0 and 2.1) records
  the message in the server log.
- **Derive Key** with Derivation Method `Asymmetric Key` is available in non-FIPS builds only;
  FIPS builds refuse it with `Feature Not Supported`.
- **Derive Key** Derivation Methods: FIPS builds support `PBKDF2`, `HKDF`, `NIST800-108-C` (in the HSM
  for an HSM base key, else in software) and `NIST800-108-F`; non-FIPS builds also support
  `NIST800-108-DPI`, `ENCRYPT`, `AWS Signature Version 4`, `HASH`, `HMAC` and `Asymmetric Key`. See
  [Key derivation](../certifications_and_compliance/cryptographic_algorithms/algorithms.md#key-derivation-kmip-derivekey).

### Methodology

- Operations marked ✅ are backed by a Rust implementation file under `crate/server/src/core/operations`.
- Operations marked ❌ are defined in the KMIP specification but not implemented in Eviden KMS.
- Operations marked N/A do not exist in that particular KMIP version.
- This documentation is auto-generated by analyzing source code and KMIP specifications.

If you spot a mismatch or want to extend coverage, please open an issue or PR.

### Managed Objects

The following table shows managed object support across all KMIP versions.

| Managed Object | 1.0 | 1.1 | 1.2 | 1.3 | 1.4 | 2.0 | 2.1 |
| -------------- | :-----: | :-----: | :-----: | :-----: | :-----: | :-----: | :-----: |
| Certificate    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Symmetric Key  |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Public Key     |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Private Key    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Split Key      |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Template       |    🚫    |    🚫    |    🚫    |    🚫    |    🚫    |   N/A   |   N/A   |
| Secret Data    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Opaque Data    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| PGP Key        |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |

Notes:

- Opaque Object import support is present (see `import.rs`).
- Split Key objects are produced by Create Split Key with Split Key Method `XOR` (n-of-n) only;
  the polynomial sharing methods return `Feature Not Supported`
  ([#1362](https://github.com/Cosmian/kms/issues/1362)). Register of a Split Key is refused.
- Certificate Request objects cannot be registered: send the PKCS#10 request inline in Certify.
- PGP Key objects are supported (Create, Import, Export, Encrypt, Decrypt, Sign, SignatureVerify) in non-FIPS mode.
- Template objects are deprecated in newer KMIP versions.

### Base Objects

The following table shows base object support across all KMIP versions.

| Base Object | 1.0 | 1.1 | 1.2 | 1.3 | 1.4 | 2.0 | 2.1 |
| ----------- | :-----: | :-----: | :-----: | :-----: | :-----: | :-----: | :-----: |
| Attribute                                |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |
| Credential                               |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |
| Key Block                                |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Key Value                                |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |
| Key Wrapping Data                        |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Key Wrapping Specification               |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Transparent Key Structures               |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |   N/A   |   N/A   |
| Template-Attribute Structures            |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |   N/A   |   N/A   |
| Server Information                       |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Extension Information                    |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Data                                     |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Data Length                              |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Signature Data                           |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| MAC Data                                 |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Nonce                                    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Correlation Value                        |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| Init Indicator                           |   N/A   |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |
| Final Indicator                          |   N/A   |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |
| RNG Parameters                           |   N/A   |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |
| Profile Information                      |   N/A   |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |
| Validation Information                   |   N/A   |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |
| Capability Information                   |   N/A   |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |
| Authenticated Encryption Additional Data |   N/A   |   N/A   |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |
| Authenticated Encryption Tag             |   N/A   |   N/A   |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |

Notes:

- AEAD Additional Data and Tag are supported in encrypt/decrypt APIs.
- Nonce and RNG Parameter are used by symmetric encryption paths.
- Base objects are fundamental structures present across all KMIP versions.

### Transparent Key Structures

The following table shows transparent key structure support across all KMIP versions.

| Structure | 1.0 | 1.1 | 1.2 | 1.3 | 1.4 | 2.0 | 2.1 |
| --------- | :-----: | :-----: | :-----: | :-----: | :-----: | :-----: | :-----: |
| Symmetric Key            |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| DSA Private Key          |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| DSA Public Key           |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| RSA Private Key          |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| RSA Public Key           |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| DH Private Key           |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| DH Public Key            |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| EC Private Key           |   N/A   |   N/A   |   N/A   |    ✅    |    ✅    |    ✅    |    ✅    |
| EC Public Key            |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |
| ECDSA Private Key        |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |   N/A   |   N/A   |
| ECDSA Public Key         |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |   N/A   |   N/A   |
| ECDH Private Key         |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |   N/A   |   N/A   |
| ECDH Public Key          |    ✅    |    ✅    |    ✅    |    ✅    |    ✅    |   N/A   |   N/A   |
| ECMQV Private Key        |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |   N/A   |   N/A   |
| ECMQV Public Key         |    ❌    |    ❌    |    ❌    |    ❌    |    ❌    |   N/A   |   N/A   |

Note: EC/ECDSA/ECDH and transparent DSA structures are supported; transparent DH structures are supported in non-FIPS builds only; ECMQV is not implemented.

### Attributes

| Attribute                                |  1.0  |  1.1  |  1.2  |  1.3  |  1.4  |  2.0  |  2.1  |
| ---------------------------------------- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Activation Date                          |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Alternative Name                         |  N/A  |  N/A  |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Always Sensitive                         |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |   ✅   |
| Application Specific Information         |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Archive Date                             |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Attribute Index                          |   🔧   |   🔧   |   🔧   |   🔧   |   🔧   |   🔧   |   🔧   |
| Certificate Attributes                   |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Issuer C                     |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Issuer CN                    |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Issuer DC                    |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Issuer DN Qualifier          |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Issuer Email                 |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Issuer L                     |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Issuer O                     |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Issuer OU                    |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Issuer ST                    |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Issuer Serial Number         |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Issuer Title                 |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Issuer UID                   |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Length                       |  N/A  |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Certificate Subject C                    |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Subject CN                   |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Subject DC                   |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Subject DN Qualifier         |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Subject Email                |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Subject L                    |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Subject O                    |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Subject OU                   |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Subject ST                   |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Subject Serial Number        |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Subject Title                |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Subject UID                  |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Certificate Type                         |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Comment                                  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |   ✅   |
| Compromise Date                          |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Compromise Occurrence Date               |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Contact Information                      |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Critical                                 |   🔧   |   🔧   |   🔧   |   🔧   |   🔧   |   🔧   |   🔧   |
| Cryptographic Algorithm                  |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Cryptographic Domain Parameters          |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Cryptographic Length                     |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Cryptographic Parameters                 |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Cryptographic Usage Mask                 |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Deactivation Date                        |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Description                              |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |   ✅   |
| Destroy Date                             |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Digest                                   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Digital Signature Algorithm              |  N/A  |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Extractable                              |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |   ✅   |
| Fresh                                    |  N/A  |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Initial Date                             |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Key Format Type                          |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Key Value Location                       |  N/A  |  N/A  |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Key Value Present                        |  N/A  |  N/A  |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Last Change Date                         |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Lease Time                               |   ❌   |   ❌   |   ❌   |   ❌   |   ❌   |   ❌   |   ❌   |
| Link                                     |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Name                                     |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Never Extractable                        |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |   ✅   |
| Nist Key Type                            |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Object Group                             |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Object Group Member                      |   🔧   |   🔧   |   🔧   |   🔧   |   🔧   |   🔧   |   🔧   |
| Object Type                              |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Opaque Data Type                         |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Original Creation Date                   |  N/A  |  N/A  |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| PKCS#12 Friendly Name                    |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |   ✅   |
| Process Start Date                       |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Protect Stop Date                        |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Protection Level                         |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Protection Period                        |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Protection Storage Mask                  |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Quantum Safe                             |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| Random Number Generator                  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |   ✅   |   ✅   |
| Revocation Reason                        |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Rotate Automatic                         |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |
| Rotate Date                              |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |
| Rotate Generation                        |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |
| Rotate Interval                          |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |
| Rotate Latest                            |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |
| Rotate Name                              |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |
| Rotate Offset                            |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |
| Sensitive                                |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |   ✅   |
| Short Unique Identifier                  |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| State                                    |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Unique Identifier                        |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Usage Limits                             |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| Vendor Attribute                         |  N/A  |  N/A  |  N/A  |  N/A  |  N/A  |   ✅   |   ✅   |
| X.509 Certificate Identifier             |  N/A  |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| X.509 Certificate Issuer                 |  N/A  |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |
| X.509 Certificate Subject                |  N/A  |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |   ✅   |

Notes:

- ✅ = attribute defined in that KMIP version **and** implemented by this server.
- ❌ = attribute defined in that KMIP version but **not yet implemented**.
- N/A = attribute was **not defined** in that KMIP version (protocol gap, not a server limitation).
- 🔧 = **Cosmian-specific extension** — attribute is absent from all standard KMIP versions.
- GetAttributes returns a union of metadata attributes and those embedded in KeyBlock structures.
- "Vendor Attributes" are available via the Cosmian vendor namespace and are accessible via GetAttributes.
- `AlwaysSensitive`, `NeverExtractable`, `Extractable`, and `Sensitive` were introduced in **KMIP 1.4**
  and must not appear in responses to KMIP 1.0–1.3 clients (the server enforces this automatically).
- `Rotate*` attributes were introduced in **KMIP 2.1** and are automatically omitted from
  responses to KMIP 2.0 clients.
- `Rotate Name` uses the KMIP 2.1 §4.53 structure (`Rotate Name Value` and `Rotate Name Type`)
  with `Uninterpreted Text String` (`Rotate Name Type` = `URI` is refused with
  `Feature Not Supported` when written, and a `Locate` filter with `URI` matches no object). A
  `Locate` filter may omit `Rotate Name Value` (§6.1.28) and then matches every object that has a
  rotate name; on Redis-with-Findex such a type-only filter has no index entry and must be
  combined with another attribute filter. A `Rotate Name` without value is refused when written
  (`Invalid Attribute Value`). On SQL backends the rotate name of a generation-0 object must equal
  its `Unique Identifier`; on HSM backends it must equal the key's base UID (`hsm::<slot>::<id>`),
  and `@` is reserved for generation addressing.
- A key registered without its Key Value gets `Key Value Present` = false and keeps its
  `Key Value Location` (one instance); Get returns it as registered, and a Get or Export asking
  for a Key Format Type or key wrapping fails with `Key Value Not Present`.
- `Lease Time` is not supported: the server never sets or enforces it, and Obtain Lease is not
  implemented. A value set by a client is only stored and returned by Get Attributes.

## Deviations from the KMIP specification

- **Sign and Signature Verify without Cryptographic Parameters.** KMIP 2.1 §6.1.55 (Table 334)
  and §6.1.56 (Table 337): "If there are no Cryptographic Parameters associated with the Managed
  Cryptographic Object and the algorithm requires parameters then the operation SHALL return with
  a Result Status of Operation Failed." When neither the request nor the key names a scheme, the
  server signs with defaults instead: RSASSA-PSS for software RSA keys, ECDSA for software EC
  keys, and PKCS#1 v1.5 for RSA keys on an HSM, with SHA-256. For pre-digested data, RSA uses the
  hash matching the digest length, and ECDSA signs the supplied digest as given. See
  [signature scheme selection](https://docs.cosmian.com/key_management_system/kmip_support/_signature.html#signature-scheme-selection).
- **Rotate Automatic is modifiable by the client.** KMIP 2.1 §4.48 (Table 126) lists
  "Modifiable by client" and "Deletable by client" as "No". The server refuses Add Attribute and
  Delete Attribute for it, but accepts Set Attribute and Modify Attribute, which the `ckms`
  rotation policy relies on.
- **Rotate Name must equal the key's Unique Identifier at Create.** This is a server rule, not a
  deviation: KMIP 2.1 §4.53 says "The key management system MAY specify rules by which the
  client creates valid rotate names." A Create whose Rotate Name differs from the new object's
  Unique Identifier is refused with `Invalid_Field`; set the Unique Identifier to the key set
  name when creating the first key of a rotated set.
- **Post-quantum algorithms use KMIP 3.0 values in KMIP 2.x.** KMIP 2.1 §11: "Values not listed
  (outside the range 80000000 to 8FFFFFFF) are reserved for future KMIP versions." Until KMIP 3.0
  is supported ([#952](https://github.com/Cosmian/kms/issues/952)), KMIP 2.0 and 2.1 requests use
  the KMIP 3.0 Cryptographic Algorithm values: ML-KEM `0x00000039` to `0x0000003B`, ML-DSA
  `0x0000003C` to `0x0000003E` and SLH-DSA `0x0000003F` to `0x0000004A`.
- **Register of a Certificate Request is refused.** KMIP 2.1 §6.1.43 (Table 291) accepts "Any
  Object (Section 2)", and §2.2 defines the Certificate Request as "A Managed Cryptographic Object
  containing the Certificate Request." The server returns `Feature Not Supported`: send the
  PKCS#10 request inline in Certify.
- **Register of a Split Key is refused.** §2.8 defines the Split Key as "A Managed Cryptographic
  Object that is a Split Key." The server returns `Feature Not Supported`: Split Keys come from
  Create Split Key only.
- **3DES Cryptographic Length 112 is accepted.** KMIP Profiles 2.1 §5.7.4 (Symmetric Key Foundry
  Server) lists "168 (3DES)" as the only 3DES value of Cryptographic Length. Create also accepts
  112 (two-key 3DES); any other length, including 192, returns `Invalid Attribute Value`.
- **3DES Encrypt is refused.** NIST SP 800-131A Rev. 2 disallows Triple-DES encryption, so an
  Encrypt with a 3DES key returns `Unsupported Cryptographic Parameters`.
- **Set Constraints requires the Crypto Officer role.** KMIP 2.1 §6.1.52 sets no authorization
  rule for it; requiring a configured Crypto Officer is an implementation choice.
- **Set Defaults requires the Crypto Officer role.** KMIP 2.1 §6.1.53 sets no authorization
  rule for it; requiring a configured Crypto Officer is an implementation choice.
- **Archived objects stay on-line.** KMIP 2.1 §6.1.4: Archive "is used to specify that a Managed
  Object MAY be archived." The server only records the Archive Date; a Locate with only
  Archival Storage in its Storage Status Mask returns no object. See
  [Archive and Recover](_archive.md) and the [managed-object lifecycle](lifecycle.md).
- **Adjust Attribute does not adjust vendor attributes.** They return `Feature Not Supported`.
- **JSON mask strings are not supported yet.** KMIP Profiles 2.1 §5.5.1.6.4: "Integer mask
  values can also be encoded as a String containing mask components. JSON uses | as the
  separator." The server accepts only a JSON number or a `0x` hex string for Cryptographic Usage
  Mask and Storage Status Mask; a string such as `"Encrypt|Decrypt"` fails with
  `Invalid value for integer hex String`.
