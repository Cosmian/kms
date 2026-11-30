## Features

### Key lifecycle event notifications (#1368)

- Push key and certificate lifecycle events (`created`, `activated`, `rotated`, `revoked`, `destroyed`, `expiring`) to HTTPS webhooks as CloudEvents 1.0 JSON, signed with HMAC-SHA256 (`X-KMS-Signature`). Enable with `--events-enable` and `--events-signing-secret` (`[events]` in `kms.toml`); `--events-webhook-url` webhooks receive every event.
- Delivery never blocks or fails the KMIP operation. A failed delivery is retried with exponential backoff (`--events-max-attempts`, `--events-retry-initial-delay-ms`), then stored as a dead letter (`--events-dead-letter-retention-days`). Payloads hold object identifiers and metadata only, never key material.
- Webhook URLs are checked at startup and at delivery: `https` only, no credentials, no private, loopback, link-local or internal target (also after DNS resolution), no redirect. `--events-allow-insecure-targets` lifts the rules for tests.
- Crypto Officers manage subscriptions (filter by event type, object type, tags) and the undelivered events with `ckms events subscribe|list|unsubscribe|dead-letters`, the Web UI page **Events**, and the REST endpoints `/events/subscriptions` and `/events/dead_letters`.
- The scheduled-rotation warnings (30, 7 and 1 days) publish an `expiring` event, which the certificate-expiry notifications will reuse.
- Database: two new tables `event_subscriptions` and `event_dead_letters` (Redis: two hashes), created at startup. No migration; an older server ignores them (downgrade safe). On a multi-region PostgreSQL (Spock) deployment set up before this release, add both tables to the replication set (see [Database tables](documentation/docs/configuration/database/tables.md)). **Setup action:** on a multi-region PostgreSQL (Spock) deployment set up before this release, run `SELECT spock.repset_add_table('default', 'event_subscriptions');` and `SELECT spock.repset_add_table('default', 'event_dead_letters');` on every node; the multi-region guard `mr_guard_replication_set_complete` reports the tables until then.

## Documentation

- New page [Key lifecycle event notifications](documentation/docs/configuration/event-notifications.md).
