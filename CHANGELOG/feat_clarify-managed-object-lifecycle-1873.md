## Features

### CLI

- Add `ckms archive` and `ckms recover` (`--id` or `--tag`, any object type) to call the KMIP Archive and Recover operations; `ckms attributes get -a ArchiveDate` returns the Archive Date ([#1873](https://github.com/Cosmian/kms/issues/1873))

### Web UI

- Add the Archive and Recover pages (`/ui/archive`, `/ui/recover`, by object id or tags) and the matching WASM request builders; Locate shows an "Archived" tag next to the State of an archived object ([#1873](https://github.com/Cosmian/kms/issues/1873))

## Bug Fixes

### Web UI

- Locate no longer maps a non-KMIP state value 7 to an "Archived" State, and its State filter lists only the 6 KMIP states: archiving sets the Archive Date and leaves the State unchanged ([#1873](https://github.com/Cosmian/kms/issues/1873))

## Documentation

- Add the "Managed-object lifecycle" page: the 6 KMIP states and their transitions, which operations each state allows (with the error codes), how Archive and the Disable flag combine with the State, and who may run each lifecycle operation. Add the Activate and "Archive and Recover" operation pages, and state on the Locate page that archived objects stay on-line: a default Locate returns them and a Storage Status Mask with only Archival Storage matches nothing ([#1873](https://github.com/Cosmian/kms/issues/1873))

---

Refs #1873
