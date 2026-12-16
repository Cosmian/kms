## Bug Fixes

### KMIP

- A request message shares one CPU budget between its items (PBKDF2 iterations x blocks, RSA key generation) and CPU-heavy work waits for one of as many permits as the server has cores: an oversized batch now fails its later items with `Server_Limit_Exceeded` instead of saturating the blocking pool. The first costly item of a message always runs. A multi-item batch response is capped at 64 MiB (`Response_Too_Large`), `Log` messages at 64 KiB and `Locate` filters at 32 tags.

### HSM

- A token that refuses the configured PIN (`CKR_PIN_INCORRECT`, `CKR_PIN_LOCKED`, `CKR_PIN_EXPIRED`, ...) is no longer retried on every request: the slot reports the failure until the server restarts, so requests cannot lock the token.

### Authentication

- The server logs a warning at startup for every `jwt_auth_provider` configured without an audience: such a provider accepts any token it issued to another application for the same user. Set the audience (`issuer,jwks_uri,audience`).
