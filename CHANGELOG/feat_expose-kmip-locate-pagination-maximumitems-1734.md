## Features

### CLI

- `ckms locate --maximum-items N --offset-items M` pages through Locate results (KMIP `MaximumItems` / `OffsetItems`). When more objects may match, the next `--offset-items` is printed on stderr; stdout keeps one identifier per line ([#1734](https://github.com/Cosmian/kms/issues/1734)).

### WASM

- `locate_ttlv_request` accepts `maximum_items` and `offset_items` (numbers or numeric strings) ([#1734](https://github.com/Cosmian/kms/issues/1734)).

---

Closes #1734
