## Bug Fixes

### KMIP
- `ReKey` and `ReKeyKeyPair` keep the user tags of the rotated key on its replacement: a key tagged `fpe-ff1` lost the tag on rotation and was no longer found by a Locate on that tag ([#1632](https://github.com/Cosmian/kms/issues/1632))

### API
- `POST` and `DELETE /v1/crypto/keys/{kid}/tags` on an HSM key (`hsm::…`) return `422 Unprocessable Entity` instead of `200 OK`: the tags of an HSM key are set when the key is created, and the edit was never saved. KMIP `AddAttribute` / `DeleteAttribute` already refused it ([#1632](https://github.com/Cosmian/kms/issues/1632))

---

Closes #1632
