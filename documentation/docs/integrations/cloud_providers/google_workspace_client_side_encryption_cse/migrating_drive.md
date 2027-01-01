# Migrating existing Google Drive encrypted content to a new key service

This guide explains how to migrate encrypted content in Google Drive to a new key management service (KMS), specifically using Eviden KMS.

For a complete overview of Google's migration flow and all available options, refer to
[Google's official technical documentation](https://support.google.com/a/answer/12850453#migrate).

![Google Drive migration with the Eviden KMS as KACLS](diagrams/migrating_drive_overview.svg)

## Eviden KMS migration support and configuration

Eviden KMS supports the Google Client-Side Encryption (CSE) migration process by implementing the required endpoints, including:

- `POST <KMS_PUBLIC_URL>/google_cse/rewrap`

- `POST <KMS_PUBLIC_URL>/google_cse/privilegedunwrap`

These endpoints allow Eviden KMS to serve as either the source or target key service during a migration.

## JWT Authentication for Migration

Google's migration flow requires both key services (KACLS) to authenticate with each other via signed JWTs. To support this:

Eviden KMS generates a dedicated RSA key pair at startup (if not already present in the database).

- The private key is stored under the ID: `google_cse_rsa`
- The public key is stored under the ID: `google_cse_rsa_pk`

Note: the JWT tokens MUST have their audience set to `kacls-migration`.

## Accepting migrations from another KACLS

The KACLS that currently holds the data (the original KACLS) accepts a migration on `privilegedunwrap` only from the
KACLS URLs listed in `google_cse_incoming_url_whitelist` (`--google-cse-incoming-url-whitelist`). Its token is verified
against the keys published by the whitelisted KACLS at `<url>/certs`, and it is accepted only when:

- its audience contains `kacls-migration`;
- its `kacls_url` claim is the URL of this KACLS (`<KMS_PUBLIC_URL>/google_cse`); the claim is mandatory;
- its `resource_name` claim equals the `resource_name` of the request.

A whitelisted KACLS token is a migration token only: it is never accepted by the other CSE endpoints nor by the KMIP API.

![Google Drive migration: rewrap through privilegedunwrap](diagrams/migrating_drive_rewrap.svg)

## Keys wrapped by KMS 4.18 and earlier

Up to version 4.18, the KMS wrapped Data Encryption Keys (DEKs) with RFC 5649 AES key wrap with padding under the
`google_cse` key, without the `resource_name`. Since 4.19, DEKs are wrapped with AES-256-GCM and the `resource_name` as
additional authenticated data. A 34-byte Google DEK gives a 48-byte wrapped key in the old format and a 62-byte one in
the current format.

`privilegedunwrap`, `digest` and `rewrap` try AES-256-GCM first. When it fails and the wrapped key length is a multiple
of 8, they unwrap it as RFC 5649 with the same `google_cse` key. When both fail, the error says
`it is not a KMS <= 4.18 RFC 5649 wrapped key either`. `wrap`, `privilegedwrap` and `rewrap` always write the
AES-256-GCM format, so a migration (`rewrap`) upgrades these keys. `privatekeysign`, `privatekeydecrypt` and
`privilegedprivatekeydecrypt` accept AES-256-GCM wrapped private keys only.

A key in the old format is not bound to its `resource_name`, so `unwrap`, which serves any reader or writer of a
document, accepts AES-256-GCM wrapped keys only: otherwise a user allowed to open one document could unwrap an
old-format DEK copied from another one. `privilegedunwrap` skips the document access control anyway, and `digest`
(Verifier role) returns a keyed hash, not the DEK.

Users cannot open a document with an old-format key (they could not since 4.19 either) until it is re-wrapped. To
re-wrap these keys, run a Google key-service migration (see
[Google's migration guide](https://support.google.com/a/answer/12850453#migrate)):

- to another KACLS: this KMS is the original KACLS; whitelist the new KACLS in `google_cse_incoming_url_whitelist`, and
  its `rewrap` calls this KMS's `privilegedunwrap`, which accepts old-format DEKs;
- to the same KMS: Google calls `rewrap` with this KMS as the original KACLS; the DEK is unwrapped locally and
  re-wrapped as AES-256-GCM bound to its `resource_name`.

After the migration, `unwrap` opens these documents again.

Each old-format unwrap logs `unwrapped a KMS <= 4.18 RFC 5649 wrapped key for resource_name "<name>"` at the `info`
level. Use it to list the documents that still use old-format keys. A `rewrap` that still fails was not wrapped by the
current `google_cse` key (for example, after a key rotation): handle such files from the Google Admin console.

## Privileged endpoints and `google_cse_privileged_users`

`privilegedwrap`, `privilegedunwrap` and `privilegedprivatekeydecrypt` skip the document access control. Besides the
migration tokens above (`privilegedunwrap` only, since they carry no user identity), they accept the identity-provider
tokens of the users listed in `google_cse_privileged_users` (`--google-cse-privileged-users`,
`KMS_GOOGLE_CSE_PRIVILEGED_USERS`), matched case-insensitively on the `google_email` or, when absent, the `email` claim.
The option is empty by default: no user can then call these endpoints and a migration uses a whitelisted KACLS token.

## Key Persistence Across Restarts & Multiple Instances

To ensure consistent JWT signatures and seamless privileged unwrap operations across multiple instances or restarts, you can
manually provide a persistent RSA private key using the --google-cse-migration-key CLI option.

This key must be in PEM-encoded PKCS#8 format.

## Public Key Exposure

To allow other KACLS to verify JWT signatures, Eviden KMS exposes its public RSA key at:

- `GET <KMS_PUBLIC_URL>/google_cse/certs`

This endpoint serves a JWKS (JSON Web Key Set) containing the public signing key.
