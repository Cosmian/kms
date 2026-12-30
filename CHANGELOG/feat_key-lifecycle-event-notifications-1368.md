## Features

### Key lifecycle event notifications (#1368)

- Push key and certificate lifecycle events (`created`, `activated`, `rotated`, `revoked`, `destroyed`, `expiring`) to HTTPS webhooks as CloudEvents 1.0 JSON, signed with HMAC-SHA256 (`X-KMS-Signature`) under a per-webhook key derived from the signing secret with NIST SP 800-108r1 (counter mode, HMAC-SHA256). Enable with `--events-enable` and `--events-signing-secret` (`[events]` in `kms.toml`); `--events-webhook-url` webhooks receive every event.
- Delivery never blocks or fails the KMIP operation. A failed delivery is retried with exponential backoff (`--events-max-attempts`, `--events-retry-initial-delay-ms`), then stored as a dead letter (`--events-dead-letter-retention-days`). A webhook with 8 deliveries in flight gets new events as dead letters at once, so it never delays the others. Payloads hold object identifiers and metadata only, never key material, and reading the metadata of an HSM key never exports it.
- In a KMIP batch with the `Undo` option, events are sent only for the items the batch did not undo. A re-keyed key pair publishes one `rotated` event per new key, each replacing its own predecessor.
- Webhook URLs are checked at startup and at delivery: `https` only, no credentials, no private, loopback, link-local or internal target (also after DNS resolution), no redirect. `--events-allow-insecure-targets` lifts the rules for tests.
- Crypto Officers manage subscriptions (filter by event type, object type, tags) and the undelivered events with `ckms events subscribe|list|unsubscribe|dead-letters`, the Web UI page **Events**, and the REST endpoints `/events/subscriptions` and `/events/dead_letters`.
- The scheduled-rotation warnings (30, 7 and 1 days) publish an `expiring` event, which the certificate-expiry notifications will reuse.
- Database: three new tables `event_subscriptions`, `event_dead_letters` and `event_expiry_warnings` (Redis: three hashes whose values are encrypted with the database key), created at startup. `event_expiry_warnings` records the rotation warnings already sent, so each one is sent once across instances. No migration; an older server ignores them (downgrade safe). See [Database tables](documentation/docs/configuration/database/tables.md). **Upgrade action:** on a multi-region PostgreSQL (Spock) deployment set up before this release, run `SELECT spock.repset_add_table('default', 'event_subscriptions');`, `SELECT spock.repset_add_table('default', 'event_dead_letters');` and `SELECT spock.repset_add_table('default', 'event_expiry_warnings');` on every node; the multi-region guard `mr_guard_replication_set_complete` reports the tables until then.

## Documentation

- New page [Key lifecycle event notifications](documentation/docs/configuration/event-notifications.md).
- The README and documentation home feature table and the introduction diagram list the signed CloudEvents webhooks under Operations.
