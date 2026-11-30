## Features

- Startup row binding of KEK-wrapped objects records a `kek_row_bound` parameter (the KEK UID) once a pass finishes without error, so later starts skip the full scan. A failed row leaves the marker unset and is retried at the next start; the pass runs under a cluster lock so only one replica scans ([#1550](https://github.com/Cosmian/kms/issues/1550)).
