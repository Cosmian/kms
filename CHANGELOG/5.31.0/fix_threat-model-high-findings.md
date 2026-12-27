## Bug Fixes

### KMIP

- A request message shares one CPU budget between its items (PBKDF2 iterations x blocks, RSA key generation): an oversized batch now fails its later items with `Server_Limit_Exceeded` instead of saturating the blocking pool. The first costly item of a message always runs; an unsupported RSA size does not use up the budget. CPU-heavy work (RSA key generation from 3072 bits, PBKDF2 above 1 M iterations x blocks) waits at most 30 s for one of as many permits as the server has cores, then fails with `Server_Limit_Exceeded`; cheaper work (EC and PQC key pairs, RSA-2048, small PBKDF2) does not wait. A multi-item batch response is capped at 64 MiB (`Response_Too_Large`; items after the cap are refused unexecuted), `Log` messages at 64 KiB and `Locate` filters at 32 tags.
  **Upgrade action:** a client that packs many RSA-4096 key-pair or PBKDF2 operations into one KMIP message must split it (the budget covers about 54 RSA-4096 key pairs, or 300 M PBKDF2 iterations, per message) and retry on `Server_Limit_Exceeded`.

### HSM

- A token that refuses the configured PIN (`CKR_PIN_INCORRECT`, `CKR_PIN_LOCKED`, `CKR_PIN_EXPIRED`, ...) is no longer retried on every request: the slot reports the failure until the server restarts, so requests cannot lock the token.
  **Upgrade action:** after correcting an HSM PIN, restart the server.

### Authentication

- The server logs a warning at startup for every `jwt_auth_provider` configured without an audience: such a provider accepts any token it issued to another application for the same user.
  **Upgrade action:** set the audience of each provider (`issuer,jwks_uri,audience`).
