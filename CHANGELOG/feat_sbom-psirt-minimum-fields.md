## Features

### Build

- SBOMs (`sbom/**/bom.cdx.json` and every output of `mise run sbom:generate`) now carry the Eviden PSIRT minimum fields: `metadata.authors`, and on each component `group` (CPE vendor) and `supplier.name` (CPE vendor when no supplier is known). New step `.mise/scripts/sbom/enrich_psirt.py`, run after the CPE enrichment.
- `mise run sbom:psirt-delivery <version>` builds into `Data Protection/KMS/Eviden KMS <version>/` and adds the PSIRT fields to SBOMs of tags that predate them.
- `mise run sbom:psirt-delivery <version> --push` commits the delivery on `main` of the PSIRT repo and pushes it; it no longer creates a `kms-<version>-sbom` branch or opens a PR.
