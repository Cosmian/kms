## Bug Fixes

- Server: a PostgreSQL connection refused or reset while acquiring a pooled connection is now retried like the other transient failures; retries are decided from the SQLSTATE or the I/O error kind instead of matching error text.
- Server: `certificatePolicies` extensions accept CPS URLs of 64 KiB and above (the length was truncated), and the CRL distribution point extension accepts URIs of 64 KiB and above. Policy OIDs with fewer than 3 arcs, a first arc above 2, a second arc above 39, an arc above `u32::MAX`, an arc that const-oid 0.9 cannot DER-encode (128, 16384–16511, 2^21, …), an encoding of 39 bytes or more, or a non-ASCII CPS URL are rejected with an error instead of being signed wrongly.
- Server: the CRL distribution point URL put in issued certificates percent-encodes the issuer identifier and punycodes the host, so it is always ASCII.
- Server: malformed DER ECDSA signatures (non-minimal integers, oversized lengths) are rejected by OpenSSL in the JOSE routes, the HSM sign/verify path and the PKCS#11 provider.
- Windows CNG KSP: PEM private keys without a matching `BEGIN`/`END` armor, and public keys that OpenSSL cannot parse or validate, are rejected.

## Refactor

- Replaced hand-written implementations with crates already in the workspace: `thiserror` and `strum` for error and enum boilerplate, `bitflags` for `KeyUsageFlags`, `x509-cert` for `certificatePolicies` and CRL distribution points, `openssl` `EcdsaSig` for ECDSA signature conversion, `moka` for the SPIRE token cache and the CRL fetch cache, `ssh-encoding` for SSH wire fields, actix `HttpDate` for CRL HTTP dates, hyper-util `Tunnel` for HTTP proxy CONNECT, `openssl`/`pem` in the CNG KSP, `windows-sys` definitions for the Windows FFI, `clap` `ValueEnum` for CLI value enums.
- The CRL fetch cache evicts with `TinyLFU` inside its 64 MiB budget instead of oldest-first; a freshly fetched CRL may not be admitted (it is still used for the request that fetched it).
- A custom proxy `Proxy-Authorization` header that is not a valid HTTP header value is rejected instead of being written raw.
- `ckms`: invalid `--type`, `-m`, `-o` values are reported by clap (`invalid value 'x' for '--type'`) and `--help` lists the possible values.

---

Refs #1513
