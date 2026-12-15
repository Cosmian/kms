## Features

### Build / Configuration

- Add independently selectable Cargo features for Vault, AWS SSM, Azure Key Vault, and KMS secret URI backends. Selecting a backend omitted from the build now returns an explicit error; existing builds retain all backends by default.
- Add individual Cargo features for each PKCS#11 HSM backend. Existing builds keep every backend enabled by default; builds that omit a configured backend report the required feature.

### Database

- Gate the SQLite driver behind the `db-sqlite` Cargo feature. Builds that omit it no longer compile the SQLite driver and reject SQLite database configuration with an actionable error; the default build remains unchanged.
- Gate the MySQL driver behind the `db-mysql` Cargo feature. Builds that omit it no longer compile the MySQL driver and reject MySQL database configuration with an actionable error; the default build remains unchanged.
- Gate the PostgreSQL main database and audit drivers independently behind `db-postgres` and `audit-postgres`. Disabled backends return actionable errors; PostgreSQL connection and retry support is shared without requiring the main database backend for audit storage.
