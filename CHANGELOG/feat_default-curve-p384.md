## Features

### Elliptic curves
- NIST P-384 is now the default curve of `ckms ec keys create` and `ckms ssh ca create`, and is preselected in the Web UI EC key creation and SSH CA forms. NIST P-256 is labelled "legacy" (CLI help, Web UI curve lists); it remains fully supported and can still be selected with `--curve nist-p256`.
