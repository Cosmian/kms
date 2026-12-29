## Features

### CLI

- `ckms locate --maximum-items N --offset-items M` pages through Locate results (KMIP `MaximumItems` / `OffsetItems`). When more objects may match, the next `--offset-items` is printed on stderr; stdout keeps one identifier per line ([#1734](https://github.com/Cosmian/kms/issues/1734)).

### WASM

- `locate_ttlv_request` accepts `maximum_items` and `offset_items` (numbers or numeric strings) ([#1734](https://github.com/Cosmian/kms/issues/1734)).

### Web UI

- Locate page: when a search may match more than the 1000 objects a request returns, a **Load more** button appends the next 1000 to the results table, so its column sorters and filters reach every loaded object ([#1734](https://github.com/Cosmian/kms/issues/1734)).

## Bug Fixes

### Server

- Redis-findex backend: Locate with `MaximumItems` / `OffsetItems` kept an arbitrary subset of the matches before ordering them, so consecutive pages could repeat or skip objects. It now keeps the newest matches, like the SQL backends ([#1734](https://github.com/Cosmian/kms/issues/1734)).

---

Closes #1734
