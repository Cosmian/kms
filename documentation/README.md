# TL;DR

The main documentation of the KMS is in [docs/index.md](./docs/index.md)

## Rendering the documentation

This documentation is built with [mdBook](https://rust-lang.github.io/mdBook/).

Install the toolchain:

```sh
sh theme/scripts/setup-mdbook.sh   # pinned mdbook and mdbook-mermaid (run `git submodule update --init theme` first)
```

The mdBook `src/` for the combined, production site is assembled from every product's `docs/`
by `public_documentation`. To render this module standalone:

```sh
python3 <public_documentation>/theme/scripts/generate-summary.py .
mdbook serve     # live preview; static output is written to book/
```
