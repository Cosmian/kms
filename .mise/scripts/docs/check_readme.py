#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fail when README.md or REPOSITORY.md has a broken relative link, when an integration page of
SUMMARY.md is not reachable from documentation/docs/integrations/index.md, or when an integration
guide listed in that overview is missing from the README feature table."""

import pathlib
import posixpath
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
FILES = ('README.md', 'REPOSITORY.md')
OVERVIEW = 'documentation/docs/integrations/index.md'
SUMMARY = 'documentation/docs/SUMMARY.md'
# Pages under integrations/ that document KMS interfaces, not a third-party integration, or are
# sub-pages of an integration living in the integrations/ root.
NOT_IN_OVERVIEW = {
    'integrations/api.md',
    'integrations/openapi.md',
    'integrations/pkcs11_provider.md',
    'integrations/jose/jose_api.md',
    'integrations/jose/jwe_decryption.md',
    'integrations/jose/jwks_endpoint.md',
    'integrations/spire_ckms.md',
    'integrations/spire_webui.md',
    'integrations/spire_spiffe_setup.md',
    'integrations/spire_spiffe_getting_started.md',
    'integrations/spire_spiffe_reference.md',
    'integrations/spire_spiffe_jwt_svid.md',
}
# Markdown link or image target, or an HTML src, that is relative (no scheme, not a pure anchor).
TARGET = re.compile(r'\]\((?![a-z]+:|#)([^)\s]+)\)|\bsrc="(?![a-z]+:)([^"]+)"')


def targets(text: str) -> list[str]:
    """Relative link targets of a Markdown text, without their `#anchor`."""
    return [(a or b).split('#')[0] for a, b in TARGET.findall(text)]


def broken_links(name: str, text: str, base: pathlib.Path) -> list[str]:
    """Relative targets of `text` that do not exist under `base`."""
    return [
        f'{name}: broken link {t}'
        for t in targets(text)
        if t and not (base / t).exists()
    ]


def missing_integrations(readme: str, overview: str) -> list[str]:
    """Integration guides linked from the overview page but not from the README."""
    in_readme = {
        pathlib.PurePosixPath(t).as_posix().removeprefix('./') for t in targets(readme)
    }
    out = []
    for t in targets(overview):
        if t.startswith('../') or not t.endswith('.md'):
            continue
        page = f'documentation/docs/integrations/{t}'
        if page not in in_readme:
            out.append(
                f'README.md: integration {page} (listed in {OVERVIEW}) has no item in the feature table'
            )
    return out


def missing_from_overview(summary: str, overview: str) -> list[str]:
    """Integration pages of SUMMARY.md that the overview neither links nor covers.

    A page is covered when the overview links a page of the same directory, or of a parent or child
    directory, below `integrations/` (sub-pages such as `aws/xks_migration.md`).
    """
    linked = {
        posixpath.normpath(f'integrations/{t}')
        for t in targets(overview)
        if t.endswith('.md') and not t.startswith('../')
    }
    dirs = {posixpath.dirname(p) for p in linked} - {'integrations'}
    out = []
    for page in dict.fromkeys(re.findall(r'\]\((integrations/[^)#]+\.md)\)', summary)):
        if page in linked or page in NOT_IN_OVERVIEW or page == 'integrations/index.md':
            continue
        d = posixpath.dirname(page)
        if d != 'integrations' and any(
            d == x or d.startswith(x + '/') or x.startswith(d + '/') for x in dirs
        ):
            continue
        out.append(f'{OVERVIEW}: integration page {page} (in SUMMARY.md) has no row')
    return out


def self_test() -> None:
    assert targets('[a](./x.md#y) [b](https://e.org) [c](#top) <img src="i.svg">') == [
        './x.md',
        'i.svg',
    ]
    readme = '[A](./documentation/docs/integrations/a.md)'
    assert missing_integrations(readme, '[A](a.md) [L](../images/l.svg)') == []
    assert len(missing_integrations(readme, '[A](a.md) [B](db/b.md)')) == 1
    summary = '- [X](integrations/db/x.md)\n- [Y](integrations/db/y.md)\n- [Z](integrations/z.md)'
    assert missing_from_overview(summary, '[X](db/x.md) [Z](z.md)') == []
    assert missing_from_overview('- [O](integrations/openapi.md)', '') == []
    assert len(missing_from_overview(summary, '[X](db/x.md)')) == 1
    assert len(missing_from_overview(summary, '[Z](z.md)')) == 2


def main() -> int:
    """Print every problem and exit 1, or exit 0."""
    if sys.argv[1:] == ['--self-test']:
        self_test()
        print('self-test OK')
        return 0
    errors = []
    for name in FILES:
        errors += broken_links(name, (ROOT / name).read_text(encoding='utf-8'), ROOT)
    overview = ROOT / OVERVIEW
    errors += broken_links(
        OVERVIEW, overview.read_text(encoding='utf-8'), overview.parent
    )
    errors += missing_from_overview(
        (ROOT / SUMMARY).read_text(encoding='utf-8'),
        overview.read_text(encoding='utf-8'),
    )
    errors += missing_integrations(
        (ROOT / 'README.md').read_text(encoding='utf-8'),
        overview.read_text(encoding='utf-8'),
    )
    for e in errors:
        print(e, file=sys.stderr)
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
