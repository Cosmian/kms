# Using ScyllaDB encryption at rest with Eviden KMS

This guide shows how to configure ScyllaDB so that the keys protecting its tables, commitlog and system data are created and stored by Eviden KMS, which ScyllaDB reaches as a KMIP client.

![ScyllaDB gets its table and commitlog encryption keys from Eviden KMS over KMIP](diagrams/scylladb_overview.svg)

## Overview

| Item | Details |
|------|---------|
| **Protocol** | KMIP over TCP/TLS with mutual certificate authentication |
| **Port** | 5696 (IANA-registered KMIP port) |
| **Key type** | AES-128 symmetric key (`secret_key_strength: 128`) |
| **ScyllaDB version** | ScyllaDB 2026.1 (the integration test image); the `KmipKeyProviderFactory` is part of ScyllaDB encryption at rest |
| **Eviden KMS feature** | Works with both FIPS and non-FIPS builds |

ScyllaDB offers two scopes of encryption at rest. Both use the same KMIP host:

| Scope | Configured in | What is encrypted |
|-------|---------------|-------------------|
| Table | `scylla_encryption_options` of `CREATE TABLE` / `ALTER TABLE` | The SSTables of that table |
| System | `system_info_encryption` of `scylla.yaml` | The commitlog, hints, `system.batchlog` and `system.paxos` |

---

## Prerequisites

- A ScyllaDB node whose release includes encryption at rest. The public `scylladb/scylla` image runs encryption at rest without a licence key (the integration test uses it that way); check ScyllaDB's license terms for the usage limits that apply to you.
- A running Eviden KMS with the KMIP socket server enabled and mutual TLS (see [TLS configuration](../../configuration/authentication.md)).
- A client certificate signed by a CA that the KMS trusts, its private key, and the CA certificate, all in PEM format and readable by the `scylla` user.
- The KMS host name (or one of its subject alternative names) must match the certificate presented by the KMS: ScyllaDB verifies it.

---

## Configuration Steps

### 1. Declare the KMS as a KMIP host

Add a `kmip_hosts` entry to `scylla.yaml`. The entry name (`kms` below) is what tables and `system_info_encryption` refer to:

```yaml
kmip_hosts:
  kms:
    hosts: kms.example.com:5696
    certificate: /etc/scylla/kmip/client.crt
    keyfile: /etc/scylla/kmip/client.key
    truststore: /etc/scylla/kmip/ca.crt
```

`hosts` is a comma-separated list. The KMIP connection management only fails over: all requests go to one server at a time, in the order listed. `username` and `password`, `priority_string`, `max_command_retries`, `key_cache_expiry` and `key_cache_refresh` are optional (see the ScyllaDB documentation).

### 2. Encrypt the commitlog and system tables

```yaml
system_info_encryption:
  enabled: true
  cipher_algorithm: AES
  secret_key_strength: 128
  key_provider: KmipKeyProviderFactory
  kmip_host: kms
```

Restart the node. On a node that already holds data, run `nodetool upgradesstables -a` on the system tables so that the existing SSTables are rewritten encrypted; the commitlog is encrypted from the restart on.

### 3. Encrypt a table

```sql
CREATE TABLE ks.secrets (id int PRIMARY KEY, s text)
WITH scylla_encryption_options = {
  'cipher_algorithm': 'AES/CBC/PKCS5Padding',
  'secret_key_strength': 128,
  'key_provider': 'KmipKeyProviderFactory',
  'kmip_host': 'kms'
};
```

ScyllaDB asks the KMS for a key matching the options (`Locate`), has the KMS create and activate one when none exists (`Create`, `Activate`), and retrieves it (`Get`, `GetAttributes`) when it opens the table after a restart. An existing table is switched with `ALTER TABLE ... WITH scylla_encryption_options = {...}`; the SSTables written before are encrypted at their next flush, compaction or upgrade, or immediately with `nodetool upgradesstables --include-all-sstables ks secrets`.

![ScyllaDB encrypted table: key creation, write, restart](diagrams/scylladb_sequence.svg)

---

## Verification

1. Write a recognisable value to the encrypted table and to a table without encryption options, then flush:

   ```bash
   cqlsh -e "INSERT INTO ks.secrets (id, s) VALUES (1, 'TOPSECRETVALUE')"
   nodetool flush ks
   ```

2. The value appears in the SSTables of the unencrypted table and not in those of the encrypted table, nor in the commitlog:

   ```bash
   grep -rla TOPSECRETVALUE /var/lib/scylla/data/ks/ /var/lib/scylla/commitlog/
   ```

3. In the KMS log (`RUST_LOG=info`), the `Create`, `Activate`, `Locate` and `Get` operations of the ScyllaDB client are listed.

---

## Operational Considerations

- **Key availability:** ScyllaDB fetches the keys from the KMS when it starts and when it opens an encrypted table. With the KMS stopped, a restarted node cannot serve the encrypted table. Run the KMS highly available and list several `hosts` for fail-over.
- **Key cache:** `key_cache_expiry` and `key_cache_refresh` control how long ScyllaDB keeps a key in memory before asking the KMS again.
- **Certificates:** the client certificate and key must be readable by the `scylla` user; rotate them before expiry and reload the node.
- **Replicated and local providers:** ScyllaDB also offers local-file and replicated key providers; they keep the key outside the KMS and are not covered here.

---

## Automated Integration Test

The repository runs this integration end to end against the `scylladb/scylla` Docker image (see `docker-compose.yml`). The test starts the KMS with a KMIP socket and mutual TLS, then, in the container:

1. writes a secret with no encryption configured and checks it is in clear in the commitlog and in an SSTable (control);
2. declares the KMS as `kmip_hosts` entry and `system_info_encryption` provider, restarts, and creates an encrypted table and an unencrypted control table;
3. checks that the KMS created a key (`Create`), that the secret is absent from the commitlog and from the SSTables of the encrypted table, and present in those of the control table;
4. restarts ScyllaDB and reads the encrypted table: the KMS receives a `Get` and `GetAttributes` batch;
5. stops the KMS and checks that the encrypted table can no longer be served after a restart.

```bash
mise run test:interop:scylladb --variant fips
```

The container reaches the KMS through the `kmserver.acme.com` host name, which resolves to the Docker host and matches the CN of the test server certificate.

---

## Troubleshooting

| Symptom | Check |
|---------|-------|
| ScyllaDB does not start after enabling `system_info_encryption` | The KMS must be reachable at start-up: check `hosts`, the firewall, and `docker logs` / `journalctl -u scylla-server` for KMIP errors |
| TLS handshake failure | The `truststore` must contain the CA of the KMS certificate and the `hosts` name must match it; the client certificate must be signed by a CA listed in `clients_ca_cert_file` of the KMS |
| `CREATE TABLE` fails with a key provider error | The `kmip_host` name must be a key of `kmip_hosts`; the KMS must allow the client certificate user to `Create` and `Get` keys |
| Plaintext still found in old SSTables | Existing SSTables are encrypted at their next compaction or upgrade; run `nodetool upgradesstables --include-all-sstables <keyspace> <table>` to do it now |

---

## References

- [ScyllaDB encryption at rest](https://docs.scylladb.com/manual/stable/operating-scylla/security/encryption-at-rest.html)
- [Eviden KMS KMIP support](../../index.md)
