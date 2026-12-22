---
name: "Database Tables Documentation"
description: "Keep documentation/docs/configuration/database/tables.md in sync with SQL schema changes in crate/server_database"
applyTo: "**/*.sql"
---

# Database table documentation sync rules

Whenever you add, remove, or modify a `CREATE TABLE` statement in any `.sql` file under
`crate/server_database/src/stores/sql/` or `crate/server_database/src/stores/audit/audit.sql`, you **must** update
`documentation/docs/configuration/database/tables.md` in the same commit.

## Normative source

The canonical table definitions live in:

| File               | Used by                                                                |
| ------------------ | ---------------------------------------------------------------------- |
| `query.sql`        | SQLite and PostgreSQL                                                  |
| `query_mysql.sql`  | MySQL, MariaDB, Percona                                                |
| `query_sqlite.sql` | SQLite overrides (where SQLite JSON syntax diverges from `query.sql`) |
| `audit.sql` (`stores/audit/`) | PostgreSQL audit database (`kms_audit_events`, `kms_audit_control`) |

`query.sql` and `query_mysql.sql` must stay consistent for tables they both define. `query_sqlite.sql` only overrides `query.sql` entries by query name; any other name falls back to `query.sql`.

## What to update in `tables.md`

### When a table is **added**

1. Add a row to the overview table at the top.
2. Update the table count in the overview sentence (e.g. "consists of five tables").
3. Add a new `## \`table_name\``section documenting every column (name, type, description)
and any backend-specific differences (e.g. MySQL AUTO_INCREMENT`id` column).
4. Update the "Links between tables" section if the new table references or is referenced by
   another table.
5. Add the table to the Mermaid ER diagram if it participates in a logical relationship.

### When a table is **removed**

1. Remove its row from the overview table.
2. Update the table count.
3. Remove its `## \`table_name\`` section entirely.
4. Remove any mention of it from the "Links between tables" section.
5. Remove it from the Mermaid diagram if present.

### When a column is **added or removed**

1. Update the column table in the `## \`table_name\`` section.
2. Note any backend-specific differences (nullable, type overrides, extra indexes).

### When an **index** is added or removed

1. Update the index table in the relevant `##` section.

## Style rules

- Column types should match the normative `.sql` source exactly.
  List backend variants inline (e.g. `VARCHAR` (PG/SQLite) / `LONGTEXT` (MySQL)).
- Keep the Mermaid ER diagram in sync with the overview table — it must never show
  a table that does not exist, and must not omit a table that participates in a relationship.
- Use consistent Markdown table formatting: `| Column | Type | Description |`.
- Do **not** copy raw SQL into the docs. Describe the schema in prose and table form.

## Checklist (run after every `.sql` change)

- [ ] Did you add a `CREATE TABLE`? → Add to overview + add `## \`name\`` section.
- [ ] Did you drop / remove a `CREATE TABLE`? → Remove from overview + remove `## \`name\`` section.
- [ ] Did you change column types or add/remove columns? → Update the column table.
- [ ] Did you add or remove an index? → Update the index table.
- [ ] Is the Mermaid diagram still accurate?
- [ ] Is the table count in the overview sentence correct?
- [ ] Is the "Links between tables" section still accurate?
- [ ] Downgrade behaviour of the change documented (`**Downgrade.**` paragraph) per `database-compatibility.instructions.md`?

## `rawsql` loader gotcha

Queries are parsed by the `rawsql` crate: a line is a new query tag only if it starts with
`--` AND contains the substring `name` anywhere; otherwise, while inside a `-- name:`
query's body, any `--` line is appended as literal text and the query's lines get joined
with spaces. Two failure modes follow:

- A `--` comment placed between a `-- name:` tag and its query's closing `;` gets glued
  into the single-line query text — `--` then comments out everything after it once sent
  to `PostgreSQL`, including the real `;`.
- If that stray comment happens to contain the word "name", it's misparsed as a new tag
  instead, silently discarding the query being built (surfaces later as `"{name} SQL
  query can't be found"`).

Comments are safe only between two queries (after one query's closing `;`, before the
next `-- name:` tag) — never inside a query's body.

Two more pitfalls:

- A query ends at the first line that ends with `;`. A multi-statement entry (e.g. several `PRAGMA`s)
  must therefore sit on a single line, otherwise only its first statement is stored.
- Query names must not contain the substring `name` either, since the tag parser strips it.
