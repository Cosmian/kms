## Documentation

### README and mdBook

- Turn `README.md` into a landing page that links to the documentation: a feature table with one logo and link per
  item, then short sections pointing to the matching documentation page (quick start, security and compliance,
  HSM support, integrations, KMIP support, benchmarks). The Web UI screenshot moves to the last section.
- Add the integrations overview page (`documentation/docs/integrations/index.md`), behind the "Integrations" menu entry:
  cloud delegation models, and for each integration its KMIP version and status (previously only in the README).
- Show HSM support as a diagram: the KMS as a safe at the center of a galaxy of the supported HSMs.
- Move the repository description (crates, binaries, top-level directories, building, testing and running from
  source) from the README to `REPOSITORY.md`, with an up-to-date crate list and an SVG crate dependency diagram.
- Add logos for the integrations that had none (Simple Icons, or generic icons from the diagram kit).
- The KMIP support tables are generated only into `documentation/docs/kmip_support/support.md`; the README links to it.

### Build

- New `check-readme` pre-commit hook, also run in CI: fails on a broken relative link in `README.md`,
  `REPOSITORY.md` or the integrations overview, on an integration page missing from the overview, and on an
  integration of the overview missing from the README feature table.
- Sync rule 4.14 requires `REPOSITORY.md` when a crate, workspace member, submodule or the OpenSSL version pin changes.
