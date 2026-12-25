## Features

### CLI

- `ckms` writes its command outputs (decrypted and encrypted files, exported keys, certificates, CSRs, CRLs, CMS and time-stamp files, BYOK files) to a hidden `.ckms-XXXXXX.tmp` file in the destination directory, flushes it and renames it over the destination. A failed command, including a client-side `ckms sym decrypt` whose tag check fails, leaves the previous file or none; an output hard-linked to the input no longer destroys the input. Replaced public files keep their permission bits, read-only destinations are refused, and character devices (`/dev/null`) are written in place ([#1837](https://github.com/Cosmian/kms/issues/1837)).
- Library: `cosmian_kms_client::create_private_file` is replaced by `cosmian_kms_client::OutputFile` (`create` / `create_private`, then `commit`); `write_bytes_to_file` and `write_private_bytes_to_file` keep their signatures.

## Security

- `ckms` refuses an output path that is a symbolic link (`/dev/stdout` included) and a secret output to a FIFO, and no longer leaves unauthenticated partial plaintext after a failed client-side decryption (COSMIAN-2026-092). **Upgrade action:** pass the target path instead of a symbolic link to `-o` and the other output options.

---

Closes #1837
