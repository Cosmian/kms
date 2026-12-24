## Security

- Multi-region PostgreSQL (Spock): an object created with the same client-chosen UID in two regions before either creation replicated now converges on the later commit in every region; previously both regions could keep their own object, with different key material, permanently ([#1761](https://github.com/Cosmian/kms/issues/1761)) (COSMIAN-2026-090).
  - **Upgrade action:** upgrade every region; the lifecycle triggers are reinstalled at startup. To repair a UID that diverged on an earlier release, run `UPDATE objects SET object = object || '', attributes = attributes || '{}'::jsonb WHERE id = ANY(ARRAY['<uid>', ...]);` on the node that holds the object to keep: its row then replaces the other regions' row.

---

Closes #1761
