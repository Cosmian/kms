## Documentation

### KMIP

- Align the KMIP support matrix with the server ([#1677](https://github.com/Cosmian/kms/issues/1677)):
    - list Ping (KMIP 2.1), Log (KMIP 2.0 and 2.1) and Derive Key with Derivation Method `Asymmetric Key` (non-FIPS);
    - mark Lease Time as unsupported;
    - state that Set Constraints requires a configured Crypto Officer.
- Add a "Deviations from the KMIP specification" section to the support matrix, with the specification text for each
  deviation: Sign defaults without Cryptographic Parameters, Rotate Automatic set by clients, KMIP 3.0 post-quantum
  values in KMIP 2.x, Register of Certificate Request and Split Key refused, 3DES length 112 accepted, 3DES Encrypt
  refused, the Set Constraints role, and JSON mask strings (`"Encrypt|Decrypt"`) not supported yet.
- Document the 3DES key lengths (Create) and the 3DES Encrypt refusal, the KMIP 3.0 wire values of ML-KEM, ML-DSA and
  SLH-DSA, XOR-only Split Keys, and the inline-only Certificate Request in Certify. Remove the stale
  "RSA OAEP AES 128 GCM" encryption section.
- Get returns Deactivated objects (KMIP 2.1 §6.1.19).
