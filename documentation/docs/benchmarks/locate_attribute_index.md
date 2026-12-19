# Locate benchmark: custom attributes index

This page reports what the `object_attributes` index (SQL backends) and the `attr::` keywords (Redis with Findex) bring to `Locate`
(see [Database tables](../configuration/database/tables.md#object_attributes)). Before the index, the database applied only part of the attributes of a request
(type, algorithm, length, tags, name, links, group); the rest, contact, custom (vendor) attributes and usage masks in particular, had to be
filtered by the caller after fetching up to the limit of rows. With the index, the database applies all of them.

![Locate before and after the attributes index](diagrams/locate_attribute_index_overview.svg)

## Methodology

- Benchmark: `cargo bench -p cosmian_kms_server_database --bench locate` (add `--features non-fips` for Redis), source in `crate/server_database/benches/locate.rs`.
- Each backend is seeded with N symmetric keys carrying a name, a group, a contact, a usage mask, a tag and 20 vendor attributes (`KMS_BENCH_OBJECTS`, `KMS_BENCH_VENDOR_ATTRS`); the limit of the Locate is 1 000 rows.
- **Before** is the previous release code, measured as a customer does: query the store with the attributes it filters, then post-filter the returned attributes in Rust.
  **After** hands the full filter to the store. After the change the store returns exactly the rows the client-side filter keeps, in every scenario; the `Rows` column is that result size.
- The `vendor_typed_*` scenarios filter on a custom attribute of a given KMIP type (`VENDOR:NAME=TYPE:VALUE`, see `ckms locate`): `vendor_typed_text` is a text equality (500 rows), `vendor_typed_integer` an integer equality (10 rows) and `vendor_typed_miss` the same number as a `long-integer`, which matches nothing because the index matches the KMIP type as well as the value.
  They are reported in their own table, measured in a later run.
- The server and the client-side filter return the same number of rows in every scenario, and the same rows wherever the result is below the 1 000-row limit. At the limit the two sides page differently (the server orders by creation date, the client-side baseline has no order) and PostgreSQL returns different 1 000 rows.
- Criterion, 10 samples, median time, Apple M3 (arm64, 16 GiB), databases in local Docker containers (PostgreSQL 18, MySQL 8.0, Redis 7.2), one run per cell.
  The numbers are comparable across a row, not across hardware.

## Results

### SQLite, 10 000 objects

| Scenario | Rows (exact) | Before: store + client filter (ms) | After: store only (ms) | Speed-up |
|---|---|---|---|---|
| type_algo_len | 1000 | 74.53 | 35.19 | 2.1x |
| name_exact | 1 | 44.56 | 0.05 | 886.2x |
| object_group | 100 | 36.02 | 1.14 | 31.5x |
| tag | 1000 | 16.86 | 11.56 | 1.5x |
| vendor_unique | 1 | 105 | 0.04 | 2568.2x |
| vendor_combo | 4 | 115 | 0.47 | 246.2x |
| mixed | 0 | 43.40 | 0.18 | 245.2x |
| contact_info | 200 | 100 | 2.19 | 45.7x |
| usage_mask | 1000 | 101 | 28.46 | 3.6x |
| create_with_vendor_attrs (write) | - | 0.18 | 1.79 | 0.10x |

### SQLite, 100 000 objects

| Scenario | Rows (exact) | Before: store + client filter (ms) | After: store only (ms) | Speed-up |
|---|---|---|---|---|
| type_algo_len | 1000 | 870 | 352 | 2.5x |
| name_exact | 1 | 506 | 0.05 | 10205.1x |
| object_group | 1000 | 569 | 12.37 | 46.0x |
| tag | 1000 | 339 | 64.74 | 5.2x |
| vendor_unique | 1 | 1185 | 0.04 | 28729.4x |
| vendor_combo | 34 | 1160 | 4.74 | 244.8x |
| mixed | 0 | 586 | 1.75 | 334.3x |
| contact_info | 1000 | 1103 | 16.84 | 65.5x |
| usage_mask | 1000 | 1126 | 290 | 3.9x |
| create_with_vendor_attrs (write) | - | 0.12 | 1.80 | 0.07x |

### PostgreSQL, 10 000 objects

| Scenario | Rows (exact) | Before: store + client filter (ms) | After: store only (ms) | Speed-up |
|---|---|---|---|---|
| type_algo_len | 1000 | 154 | 57.28 | 2.7x |
| name_exact | 1 | 31.41 | 0.68 | 46.0x |
| object_group | 100 | 16.36 | 2.84 | 5.8x |
| tag | 1000 | 25.21 | 21.07 | 1.2x |
| vendor_unique | 1 | 300 | 0.50 | 596.0x |
| vendor_combo | 4 | 244 | 1.15 | 212.0x |
| mixed | 0 | 27.75 | 2.80 | 9.9x |
| contact_info | 200 | 240 | 4.60 | 52.2x |
| usage_mask | 1000 | 258 | 39.29 | 6.6x |
| create_with_vendor_attrs (write) | - | 0.98 | 2.26 | 0.44x |

### MySQL, 10 000 objects

| Scenario | Rows (exact) | Before: store + client filter (ms) | After: store only (ms) | Speed-up |
|---|---|---|---|---|
| type_algo_len | 1000 | 162 | 101 | 1.6x |
| name_exact | 1 | 30.29 | 1.10 | 27.5x |
| object_group | 100 | 23.42 | 3.90 | 6.0x |
| tag (re-measured, see below) | 1000 | 38.07 | 31.10 | 1.2x |
| vendor_unique | 1 | 272 | 0.98 | 277.5x |
| vendor_combo | 4 | 275 | 1.29 | 212.9x |
| mixed | 0 | 28.40 | 2.31 | 12.3x |
| contact_info | 200 | 303 | 6.70 | 45.2x |
| usage_mask | 1000 | 273 | 97.87 | 2.8x |
| create_with_vendor_attrs (write) | - | 3.65 | 5.94 | 0.62x |

### Redis with Findex, 10 000 objects

| Scenario | Rows (exact) | Before: store + client filter (ms) | After: store only (ms) | Speed-up |
|---|---|---|---|---|
| type_algo_len | 1000 | 914 | 917 | 1.0x |
| name_exact | 1 | 59.84 | 60.83 | 1.0x |
| object_group | 100 | 70.55 | 17.98 | 3.9x |
| tag | 1000 | 149 | 114 | 1.3x |
| vendor_unique | 1 | 1011 | 0.70 | 1434.0x |
| vendor_combo | 4 | 1180 | 28.45 | 41.5x |
| mixed | 0 | 187 | 195 | 1.0x |
| contact_info | 200 | 946 | 33.86 | 27.9x |
| usage_mask | 1000 | 825 | 1155 | 0.7x |
| create_with_vendor_attrs (write) | - | 2.40 | 10.66 | 0.22x |

### Typed custom attributes, 10 000 objects

Measured on the code of this branch (after the typed-value change), in a later run than the tables above and with the same seed.
The baseline here is the client-side filter of the same code: for a custom attribute it is identical to the previous release, because custom attributes were never sent to the store, so these "before" figures are comparable with `vendor_unique` above (not with `name_exact` or `object_group`, whose baseline now already filters in the store).

| Backend | Scenario | Rows (exact) | Before: store + client filter (ms) | After: store only (ms) | Speed-up |
|---|---|---|---|---|---|
| SQLite | vendor_typed_text | 500 | 100 | 5.51 | 18.2x |
| SQLite | vendor_typed_integer | 10 | 99.8 | 0.131 | 764.5x |
| SQLite | vendor_typed_miss | 0 | 100 | 0.027 | 3717.6x |
| PostgreSQL | vendor_typed_text | 500 | 205 | 11.8 | 17.4x |
| PostgreSQL | vendor_typed_integer | 10 | 204 | 0.818 | 249.1x |
| PostgreSQL | vendor_typed_miss | 0 | 203 | 0.421 | 483.0x |
| MySQL | vendor_typed_text | 500 | 273 | 14.8 | 18.4x |
| MySQL | vendor_typed_integer | 10 | 275 | 2.32 | 118.5x |
| MySQL | vendor_typed_miss | 0 | 306 | 0.930 | 329.2x |
| Redis with Findex | vendor_typed_text | 500 | 1178 | 65.9 | 17.9x |
| Redis with Findex | vendor_typed_integer | 10 | 1160 | 4.68 | 247.9x |
| Redis with Findex | vendor_typed_miss | 0 | 1149 | 0.294 | 3908.6x |

## Reading the results

- Selective custom-attribute filters (`vendor_unique`, `vendor_combo`) and name, group and contact filters go from hundreds of milliseconds to about a millisecond or less on the SQL backends:
  they are index probes instead of a fetch of 1 000 candidate objects followed by a client-side filter.
- Scenarios that already match 1 000 rows (`type_algo_len`, `tag`, `usage_mask`) are bounded by reading and decoding the 1 000 rows; the gain is limited to the avoided second pass.
- The MySQL `tag` row was re-measured: the first run gave 28 ms before and 104 ms after, but the SQL is unchanged for a tag-only filter, and two back-to-back runs of the previous and the new binary gave 69 and 38 ms (previous) against 68 and 31 ms (new). The row shows the second pair; MySQL timings of this scenario vary by more than 2x between runs.
- Redis with Findex: filters with a selective keyword (`vendor_unique`, `vendor_combo`, `contact_info`, `object_group`) are served from the keyword index. A filter with no selective keyword (`type_algo_len`, `name_exact`, `mixed`) still scans the objects and is unchanged;
  `usage_mask` was slower in the first run (825 ms before, 1 155 ms after) and about equal in a second run (1 157 before, 1 082 after); the cause was not investigated.
- Writes pay for the index: creating an object with 24 vendor attributes costs 1 to 5 ms more per object (rows written to `object_attributes`, or keywords added in Redis).
