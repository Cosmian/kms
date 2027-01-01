## Bug Fixes

### API
- Vault PKI `sign-intermediate`: a blank `ttl` ("") is treated as absent again, as Vault does, instead of being refused as an invalid ttl.
- `GET /certificates`: a certificate is no longer listed (and counted in `total`) twice when the certificate list changes while the server reads it page by page.
- `GET /certificates`: the `state` of each certificate is its effective lifecycle state (for example `Deactivated` once its Deactivation Date has passed), as in Locate and the expiry scan, instead of the stored state.
- `GET /certificates` and the `expiring` event: a subject attribute type unknown to OpenSSL is shown by its dotted OID instead of the literal `OID`.
- `POST /keys/disable` and `/keys/enable`: a single-key failure returns its original error (for example 409 on a concurrent update, 404 on a concurrent destroy) instead of a 500, and a bulk failure names the cause for each key.

### KMIP
- KMIP batches in Undo mode: the lifecycle events of items already committed are no longer lost when the batch ends on an internal error.

### Events
- Audit: event-subscription and dead-letter create and delete requests record the subscription or dead-letter id as `object_uid`.
- Events: `DELETE /events/subscriptions/{id}` no longer erases the dead letters of `id` when no such subscription exists (for example `config:<n>`); it still answers "not found".
- Events: `POST /events/subscriptions` refuses an `object_types` value that names no KMIP object type (it was stored and never matched).
- Key lifecycle events: keys created through AWS XKS and the SPIRE / Vault transit endpoints, and certificates issued over EST, SCEP and CMC, now publish a `created` event. Revoke publishes one `revoked` event per object whose state changed (each object of a tag selector, each key of a cascade, CMC revocations), instead of one event carrying the request identifier, and no longer publishes one for a key configured as non-revocable.
- Key lifecycle events: the `rotated` event of a Re-key or Re-certify addressed by a keyset reference (`name@latest`) now sets `data.replaces` to the identifier of the replaced object instead of the reference.

### Config
- Configuration wizard: the events signing secret and webhook URL prompts now apply the server startup checks, so the wizard no longer writes an `[events]` section the server refuses.

### Database
- SQLite: an object row that fails to decode is now reported as a database error with its cause, not as "one or more objects already exist".
- SQLite: a failed purge of old event dead letters or expiry warnings no longer drops the dead letter being written or blocks the rotation warning; it is logged, as on the other databases.

### HSM
- HSM: the object cache no longer re-exports an exportable HSM key at every revalidation; `retrieve` now reports its `Sensitive` attribute like the metadata read does.

### CLI
- `ckms events subscribe --object-type` refuses an unknown KMIP object type instead of creating a subscription that never fires.
- `ckms events dead-letters list` states that it shows at most the 1000 most recent dead letters, and warns on stderr when that cap is reached.
- `ckms derive-key --digest-algorithm` no longer offers SHA3-* values, which the server refuses for every derivation method.
- `ckms derive-key` refuses `--password`, `--derivation-data`, `--salt`, `--initialization-vector`, `--cmac` and `--block-cipher-mode` on the HSM NIST800-108-C path, and `--counter`, `--label` and `--wrapping-key-id` with `--x25519`, instead of silently ignoring them.
- `ckms inventory cbom` (and `KmsClient::cbom`) fails when a later CBOM page has no `components`, instead of silently merging it as empty.
- `ckms login`, `logout` and `configure` refuse to write a `ckms.toml` that is a symbolic link or read-only (the file is replaced atomically, owner-only). Point `CKMS_CONF` at the link target to keep using a linked configuration.

### Python client
- Python client: `KmsClient.encrypt` raises when the server response has no ciphertext, like `decrypt`, `sign` and `mac`, instead of returning empty bytes.

### Web UI
- Web UI (WASM): exporting an Opaque Object in a raw or base64 format returns its bytes instead of failing, like `ckms`; both now share one implementation.
- Web UI: the Events menu entry and the `/ui/events` page are shown only to Crypto Officers, like the other Crypto Officer pages; the server already refused everyone else.
- Web UI certificate expiry: the window accepts 0 days to list only the certificates already expired, as `ckms certificates list-expiring --days 0` does.
- Web UI: Escape closes the Ctrl+K quick jump dialog even when pressed right after clicking the search button, before the dialog has moved the focus into its search field; the key used to be lost and the dialog stayed open.
