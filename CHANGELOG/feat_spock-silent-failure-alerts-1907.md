## Features

- Monitoring (profile `replication`): alert on silent Spock failures that leave the slot active and the lag low while rows are missing in the other region. `SpockApplyError` fires for one hour after a new row in `spock.exception_log` (a replicated transaction dropped by `transdiscard`). `SpockReplicationSetIncomplete` fires when a table of schema `public`, other than `cluster_nodes`, stays outside every Spock replication set for 5 minutes. Two dashboard tiles show the same signals. **Upgrade action:** grant the exporter role access to the Spock catalog on every node (`GRANT USAGE ON SCHEMA spock TO <role>; GRANT SELECT ON spock.exception_log, spock.replication_set_table TO <role>;`); `PostgresExporterScrapeError` warns when an exporter query has failed for 10 minutes, for example without these grants ([#1907](https://github.com/Cosmian/kms/issues/1907), part of [#1764](https://github.com/Cosmian/kms/issues/1764)).

---

Closes #1907
