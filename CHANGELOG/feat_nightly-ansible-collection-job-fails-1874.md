## CI

- Ansible collection: the nightly job caches the installed Galaxy collections and, when Ansible Galaxy is unreachable (for example HTTP 503), tests with the cached ones instead of failing; `ansible-lint` runs with `--offline` so it no longer contacts Galaxy ([#1874](https://github.com/Cosmian/kms/issues/1874))

---

Closes #1874
