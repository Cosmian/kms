## Testing

### CNG KSP
- Fail the `windows-cng-ksp` CI leg when the runner is not Administrator instead of silently skipping KSP registration and the Intune tests
- Add an OAEP SHA-256/384/512 interop test between .NET `RSACng` and the Cosmian KMS Key Storage Provider, including a check that a ciphertext made with one OAEP hash does not decrypt under another
- Add an Intune `New-IntuneUserPfxCertificate` round-trip test: the PFX password encrypted by the Intune module is decrypted through the KSP
- Add the `test_rsa_encrypt_decrypt_oaep_sha384_sha512` unit test in `cosmian_cng`
