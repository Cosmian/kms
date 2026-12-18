## Bug Fixes

### KMIP
- Certify accepts the standard `Certificate Subject *` attributes (KMIP 2.1 §4.6, tags `0x420108`–`0x420113`) as the subject of the certificate, merged with the Cosmian `CertificateAttributes` structure; the same item with two different values returns `Invalid_Field`, and a CSR subject still takes precedence ([#1682](https://github.com/Cosmian/kms/issues/1682)).
- Get Attributes of a certificate returns the server-set metadata derived from the certificate when it is not stored: X.509 Certificate Identifier (§4.61), Digital Signature Algorithm (§4.22), the 24 `Certificate Subject *` / `Certificate Issuer *` items, and X.509 Certificate Issuer / Subject as Structures with their Alternative Names (§4.62, §4.63; an empty subject DN is an empty Byte String; binary TTLV and `/kmip` JSON only, `/kmip/2_1` leaves them out for earlier clients) ([#1682](https://github.com/Cosmian/kms/issues/1682)).
- Register and Import of an Opaque Object set the Opaque Data Type attribute from the object (§4.37) ([#1682](https://github.com/Cosmian/kms/issues/1682)).

Stored objects keep their database JSON; the X.509 Issuer/Subject Structures are response-only. Downgrade: DEGRADED, a release before 5.32.0 drops client-supplied `Certificate Subject *` / `Certificate Issuer *` values of an imported certificate when it updates the object (see the `objects` section of the database tables page).
