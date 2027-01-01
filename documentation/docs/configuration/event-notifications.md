# Key lifecycle event notifications

The server can push key and certificate lifecycle events to HTTPS webhooks, so that API
gateways, workload brokers or SIEM pipelines learn about a rotation or a revocation without
polling. Each event is a [CloudEvents 1.0](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/spec.md)
JSON document, signed with HMAC-SHA256.

Notifications are disabled by default. They are published after the operation succeeded and
never block or fail it: a slow or unreachable receiver only delays its own delivery.

The KMS server produces, queues, signs and delivers the events itself: the operations, the
scheduled rotation job, the event queue and the dispatcher all run inside the server process,
with no broker or sidecar. Only the webhook receivers are outside the server. Subscriptions,
dead letters and expiry warnings are stored in the KMS database.

![Event notifications: what runs inside the KMS server and what sits outside](diagrams/event-notifications_overview.svg)

## Events

| Event type | Published when |
| --- | --- |
| `com.cosmian.kms.object.created` | Create, Create Key Pair, Create Split Key, Register, Import, Certify and Derive Key produced an object, including through AWS XKS, the SPIRE and Vault transit endpoints, EST, SCEP and CMC |
| `com.cosmian.kms.object.activated` | Activate succeeded |
| `com.cosmian.kms.object.rotated` | Re-key, Re-key Key Pair or Re-certify (manual or automatic) produced a replacement; `data.replaces` is the replaced object. A re-keyed key pair publishes one event per new key: the new private key replaces the old private key, the new public key the old public key |
| `com.cosmian.kms.object.revoked` | Revoke changed the state of an object: one event per revoked object (each object matched by a tag selector, each key reached by a cascade), including revocations requested over CMC; `data.reason_code` is the KMIP revocation reason code |
| `com.cosmian.kms.object.destroyed` | Destroy succeeded, with or without `--remove` |
| `com.cosmian.kms.object.expiring` | A key's next scheduled rotation is due in 30, 7 or 1 days, or an active certificate enters an [expiry warning window](#certificate-expiry-warnings); `data.days_remaining` and `data.threshold_days` say when |

A payload carries the object identifier and its metadata, never key material:

```json
{
  "specversion": "1.0",
  "id": "5b0e8f3e-5c61-4f0b-a54d-0f6d5b7c9c1a",
  "source": "urn:cosmian:kms",
  "type": "com.cosmian.kms.object.revoked",
  "subject": "3f2c1a9e-...",
  "time": "2026-11-30T10:15:00Z",
  "datacontenttype": "application/json",
  "data": {
    "uid": "3f2c1a9e-...",
    "event": "revoked",
    "object_type": "SymmetricKey",
    "algorithm": "AES",
    "tags": ["prod"],
    "actor": "alice@example.com",
    "reason_code": "KeyCompromise"
  }
}
```

`tags` lists the user tags only. The free-text revocation message is never sent.

## Enable the notifications

Set a signing secret of at least 32 random bytes (hex-encoded) and enable the feature in
`kms.toml`:

```toml
[events]
enabled = true
# prefer the KMS_EVENTS_SIGNING_SECRET environment variable
signing_secret = "<64 or more hex characters>"
webhook_urls = ["https://events.example.com/kms"]
```

The options are listed in the [server command line](./server_cli.md) under `--events-*`. The
server refuses to start when the secret is missing or too short, when a numeric option is 0, or
when a webhook URL is unsafe. `--events-webhook-url` / `webhook_urls` receive every event;
subscriptions (below) can filter.

## Webhook URL rules

A webhook URL must use `https`, carry no credentials and must not target a loopback,
private, link-local, multicast or internal address (`localhost`, `*.local`, `*.internal`). The
host name is resolved at delivery time and every returned address is checked again, so a DNS
record that later points to a private address is refused. Redirects are never followed and the
proxy settings are ignored. `--events-allow-insecure-targets` lifts these rules, for tests only.

## Verify a delivery

Each delivery is a `POST` with `Content-Type: application/cloudevents+json` and the headers:

| Header | Value |
| --- | --- |
| `X-KMS-Signature` | `sha256=` followed by the hex HMAC-SHA256 of `<X-KMS-Timestamp>.<body>` |
| `X-KMS-Timestamp` | Unix seconds of this attempt |
| `X-KMS-Event-Id` | The CloudEvent `id`; identical on every retry, use it to de-duplicate |
| `X-KMS-Subscription-Id` | The subscription id, or `config:<n>` for the `n`-th configured webhook |

The HMAC key is the signing secret of the subscription, returned once by `ckms events
subscribe`. The key of the `n`-th webhook set in `kms.toml` (from 0) is derived from the
signing secret with the NIST SP 800-108r1 KDF in counter mode: PRF HMAC-SHA256, label
`cosmian-kms-events-v1`, context `config:<n>`, 32-bit counter and length, 256-bit key, that is
`HMAC-SHA256(signing_secret, 00000001 || "cosmian-kms-events-v1" || 00 || "config:<n>" || 00000100)`.
OpenSSL derives the same key with `openssl kdf -keylen 32 -kdfopt mac:HMAC -kdfopt digest:SHA256
-kdfopt hexkey:<signing_secret> -kdfopt salt:cosmian-kms-events-v1 -kdfopt info:config:<n> KBKDF`.
Compare the signature in constant time and reject a
delivery whose timestamp is older than a few minutes. Delivery is best-effort: a receiver can see the same event twice (retry after a timeout) and an event can be lost if the instance stops.

## Retries and undelivered events

A delivery that fails with a network error, a timeout, `408`, `429` or a `5xx` status is retried
up to `max_attempts` times (default 5), with a delay that starts at `retry_initial_delay_ms` and
doubles up to 5 minutes. Any other status, such as a redirect or `4xx`, fails at once. After the
last failure the event is stored as a **dead letter**, with the number of attempts and the last
error (never the URL), for `dead_letter_retention_days` days.

In the delivery below, the KMS operation, the event queue and the dispatcher are the parts of the
KMS server instance that served the `Revoke`; the client has its response before the first
`POST`.

![Delivery of a revoked event to a webhook, with a retry](diagrams/event-notifications_delivery.svg)

Each webhook has at most 8 deliveries in flight. An event for a webhook that already has 8 (a
slow or unreachable receiver) is stored as a dead letter at once, with 0 attempts and the error
`not attempted: too many deliveries in flight to this webhook`, so one webhook never delays the
others.

In a KMIP batch with the `Undo` batch error continuation option, the events of the batch are
sent once it completes, and only for the items it did not undo.

Events wait in an in-memory queue of 4096 entries and are delivered by the node that served the
operation. The queue is lost when the server stops, and when it is full new events are dropped
with a warning: the notifications are best-effort and complement the [audit log](./audit-logs.md),
which stays the complete record. The object type, algorithm and tags of an event are read before
the operation returns, so an object that a `Destroy` with `remove` deletes right after still
reaches the subscriptions that filter on them. This costs two database reads per lifecycle
operation while `[events]` is enabled, even when no subscription matches.

## Several instances and regions

Several KMS instances can share one database (cluster mode) and several regions can run active-active
(PostgreSQL with Spock, MySQL with Galera). The rules are the same in every topology:

| What | Where it lives | Behavior |
| --- | --- | --- |
| Subscriptions | Database | Shared by every instance and region. An instance reloads them at most 30 seconds after a change made through another instance or replicated from another region, so a new subscription can miss the first seconds of events and a deleted one can still receive them for the same time |
| Event queue and delivery | Memory of each instance | The instance that handled the operation queues and delivers its event. An operation is delivered once, never by two instances: no instance forwards or re-publishes the events of another, and the replication of an object between regions publishes nothing |
| Retries | Memory of the delivering instance | An event waiting in the queue or in a retry when the instance stops is lost, and no dead letter is written for it |
| Dead letters | Database | Written by the instance that failed to deliver, listed and deleted from any instance or region. Rows have random identifiers, so concurrent writes never conflict; the retention purge runs when a dead letter is written |
| Webhooks of `kms.toml` | Configuration of each instance | Each instance delivers its own events to its own `webhook_urls`: use the same list everywhere |
| Signing secret | Configuration of each instance | **Must be identical on every instance and region**. A subscription key is derived from it and the subscription identifier, so an instance with another secret signs with another key and the receiver rejects its deliveries |
| `expiring` and automatic `rotated` events | The instance that holds the `auto-rotation` lock | Published by the scheduled job, which runs on one instance at a time and only in the leader region. The warnings sent are recorded in the database (one row per key, purged after 31 days), so a restart or the next run on another instance does not send the same warning again |

A receiver must still tolerate a duplicate (a retry after a timeout whose request had been
processed): de-duplicate on `X-KMS-Event-Id`.

## Certificate expiry warnings

When events are enabled, a scan runs every `--events-certificate-expiry-scan-hours` hours
(default 24; 0 disables it) and publishes one `expiring` event per active or pre-active
certificate that entered one of the `--events-certificate-expiry-warning-days` windows
(default 30, 7 and 1 days) since the previous scan. Each threshold fires once per certificate:
the only state is the time of the previous scan, stored in the database, so the warnings are
not repeated after a restart and are published once per cluster (one node scans at a time, in
the leader region of a multi-region deployment). A certificate that skips a window while the
server is stopped gets one warning, for the most urgent window it reached. A certificate issued
or imported since the previous scan is announced at the next scan for the window it is already
in, so even one issued with less than a day left is warned about once; the very first scan of a
server announces every certificate in a window. Already expired certificates are not announced:
list them with the discovery endpoint.

The event goes through the same webhooks, subscriptions, retries and dead letters as every other
event: subscribe with `--event-type expiring --object-type Certificate`. Its `data` holds
`subject`, `expiry` (the `notAfter` date), `days_remaining`, `threshold_days` and, when known,
`issuer_uid`. The scan also logs a `certificate.expiry.warning` line for the log and SIEM
pipeline, whether or not a webhook is configured.

### List the certificates by expiry window

`GET /certificates` lists the certificates the caller owns or holds a grant on (all of them for a
[Crypto Officer](./authorization/key_ceremony.md)), soonest expiry first. It does not need `--events-enable`
and never returns the certificate or any key material.

```bash
curl -s --cert client.pem --key client.key \
  "https://kms.example.com:9998/certificates?expiring_before=2027-01-01T00:00:00Z&subject_contains=device&page_size=20"
```

```json
{
  "total": 142,
  "certificates": [
    {
      "uid": "3f2c1a9e-...",
      "subject": "C=FR,O=Cosmian,CN=device-1",
      "expiry": "2026-12-14T08:00:00Z",
      "days_remaining": 14,
      "issuer_uid": "a1b2c3d4-...",
      "state": "Active"
    }
  ]
}
```

Filters: `expiring_before` (RFC 3339, expired certificates included), `issuer` (UID of the CA
certificate), `subject_contains` (case-insensitive), `page` (from 1) and `page_size`
(default 50, at most 1000).

## Manage subscriptions

Subscriptions are managed by [Crypto Officers](./authorization/key_ceremony.md#the-officeroperator-two-roles-model) only (a user listed in
`crypto_officer_users`), with the CLI, the Web UI (menu **Events**) or the REST API.

```bash
# every revoked or destroyed SymmetricKey carrying the tag prod
ckms events subscribe --url https://events.example.com/kms \
  --event-type revoked --event-type destroyed --object-type SymmetricKey --tag prod

ckms events list
ckms events dead-letters list
ckms events dead-letters delete <ID>
ckms events unsubscribe <ID>
```

An empty filter matches everything; a subscription with tags matches an object carrying all of
them. The REST endpoints are `POST|GET /events/subscriptions`, `DELETE
/events/subscriptions/{id}`, `GET /events/dead_letters` and `DELETE /events/dead_letters/{id}`;
see the [OpenAPI specification](../integrations/openapi.md) served at `/openapi.yaml`.

Subscriptions, dead letters and the sent `expiring` warnings are stored in the database (tables
`event_subscriptions`, `event_dead_letters` and `event_expiry_warnings`, see
[Database tables](./database/tables.md)), so they are shared by the nodes of a cluster. The SQL
databases store the webhook URL in clear text (Redis-with-Findex encrypts it): do not put a
token in it.
