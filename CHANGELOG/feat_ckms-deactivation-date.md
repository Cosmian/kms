## Features

### CLI
- Add `ckms attributes set|modify|delete --deactivation-date <unix-seconds>` to set the KMIP Deactivation Date of an object. Once the date has passed the object becomes Deactivated and can no longer protect data (KMIP 2.1 §4.57).

## Bug Fixes

### CLI
- `ckms attributes get` (and the Web UI attribute view, which shares the same parser through WASM) now returns the `DeactivationDate` attribute; it was silently dropped. It is returned in milliseconds, like `ActivationDate`.
- The help text of `--activation-date` said "milliseconds" while the value has always been parsed as Unix **seconds**; the help now says seconds.
