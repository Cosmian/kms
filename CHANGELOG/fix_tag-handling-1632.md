## Bug Fixes

### KMIP
- `ReKey` and `ReKeyKeyPair` keep the user tags of the rotated key on its replacement: a key tagged `fpe-ff1` lost the tag on rotation and was no longer found by a Locate on that tag ([#1632](https://github.com/Cosmian/kms/issues/1632))

---

Closes #1632
