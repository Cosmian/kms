## Documentation

- Flatter KMS menu: Overview, Quick start and Installation come first; the "Why use the Eviden KMS" wrapper is gone and the menu is at most 4 levels deep (Thales Luna, XKS and the authorization modes are no longer nested groups).
- The SPIRE / SPIFFE guide is split into five pages: overview, getting started, setup and detailed flows, reference, and workload authentication (JWT-SVID).
- The "Unwrapped objects cache" page is removed; its content is on "KMS Cache Mechanisms" (`configuration/object-cache.md`).
- Key rotation: a routing table sends each rotation need (symmetric key, key pair, certificate, schedule, HSM) to its page.
- Docker: the persistent-volume examples mount `/var/lib/cosmian-kms`, where the image stores its SQLite database.
