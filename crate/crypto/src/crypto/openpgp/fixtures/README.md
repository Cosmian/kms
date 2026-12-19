# OpenPGP test fixtures

Inputs for the tests in `../mod.rs`; nothing here is used at run time.

- `rpgp_*` and `test_openpgp_*`: generated with the rPGP crate (`pgp` 0.21) before it was
  removed from the dependency tree. They are the interoperability proof that the pure-Rust
  packet layer and the OpenSSL-based crypto accept what an independent OpenPGP implementation
  produces: v4 `Ed25519Legacy` + ECDH, RSA 2048, a v6 Ed25519 + X25519 key, an RSA key as an
  imported key would look like, messages (`*_message.pgp`, one zlib-compressed), detached
  signatures (`*_sig.pgp`) and the forged / revoked / expired certificate cases.
- `gnupg_zero_leading_seed_secret.asc`: a throwaway unprotected key made by `gpg --generate-key`
  (Ed25519 + Cv25519) whose Ed25519 secret seed starts with `0x00` and is written as a
  fixed-width MPI, which some OpenPGP implementations reject.
- `rfc9580_a4_v6_secret.asc` and `rfc9580_a8_x25519_ocb_message.pgp`: the RFC 9580 Appendix A.4 v6
  secret key and the Appendix A.8.5 X25519 + AEAD-OCB message encrypted to it (plaintext
  `Hello, world!`, binary form of the RFC armor), copied from the RFC: the v6 PKESK and SEIPD v2
  interoperability proof.

All keys are throwaway and unprotected. Expiry cases use a one-minute Key Expiration Time on a
certificate created long ago, so they stay expired.
