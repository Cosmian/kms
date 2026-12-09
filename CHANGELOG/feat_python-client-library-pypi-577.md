## Bug Fixes

- Destroy by tags of a key pair no longer fails with `Object_Destroyed`: destroying the private key cascades to the public key, which the tags also match, and that already-destroyed key is now skipped (an error is still returned when every matching object was already destroyed). Destroy by UID is unchanged.
