## Features

### KMIP / Crypto

- Certify signs a PKCS#10 request that names no issuer (no `CertificateLink`, no `PrivateKeyLink`, KMIP 2.1 §6.1.6) with the CA certificate set in the new server setting `[kmip] certify_default_ca_uid` (`--kmip-certify-default-ca-uid`, `KMS_KMIP_CERTIFY_DEFAULT_CA_UID`). The requester needs the `certify` right on that certificate and its private key, as with an explicit issuer link, and the Active key state, the KMIP algorithm policy and `[issuer_profiles]` still apply. Unset (default), such a request is still refused with `Feature_Not_Supported`, whose message now names the setting. Explicit issuer links win over the default; public keys, key pairs and certificates certified without issuer are still self-signed. **Upgrade action:** remove `certify_default_ca_uid` from `[kmip]` before downgrading to an earlier version, which refuses unknown keys in that section ([#1860](https://github.com/Cosmian/kms/issues/1860)).

## Testing

- `test:interop:kmipkit` creates a default CA and configures it, so the KMIPKit check "a PKCS#10 certificate request, signed by an authority of the server" passes; `Operations by KMIP version / Certify` is flipped in `expected.tsv` ([#1860](https://github.com/Cosmian/kms/issues/1860)).

---

Closes #1860
