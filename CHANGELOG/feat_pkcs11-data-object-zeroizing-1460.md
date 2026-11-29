## Security

- PKCS#11 module: `CKA_VALUE` bytes and every raw attribute buffer returned by `C_GetAttributeValue` (including private-key components) are now held in `Zeroizing` buffers and wiped on drop ([#1460](https://github.com/Cosmian/kms/issues/1460)).
