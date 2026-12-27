## Features

- Database startup gate: the database now records `min_compatible_version` (5.30.0) next to `db_version`. Startup is refused only when `min_compatible_version` is newer than the binary, so a 5.30.x patch rollback starts, keeps `db_version` at the newer writer and leaves the newer schema untouched. Databases without the parameter keep the previous `db_version` refusal, and a newer release that stopped mid-migration (`upgrading`) is always refused ([#1549](https://github.com/Cosmian/kms/issues/1549)).
- DB upgrade gate: new `compatible-rollback` phase (old release >= 5.30.0 started on the candidate-written database).
