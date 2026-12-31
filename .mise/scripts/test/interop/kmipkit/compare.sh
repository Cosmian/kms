#!/usr/bin/env bash
# Compares a kmipkit-verify markdown report with the committed expected marks.
#
# Usage:
#   compare.sh <report.md> <expected.tsv>   gate: exit 1 on any regression
#   compare.sh --write <report.md>          print the report as expected.tsv lines (baseline refresh)
#
# expected.tsv columns (tab-separated): configuration ("<KMIP version> <transport>", as listed in
# the report's "Configurations run"), table, row, expected. Lines starting with '#' are comments.
# `expected` is the "Measured" mark of that configuration: OK (✅), FLEX (🔧 every check passed,
# some only the flexible way), N/A, or FAIL (❌, ⚠️ partial, · nothing ran). The report folds the
# transports of a KMIP version into one cell and lists them only when they differ
# ("🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧)"); otherwise every transport has the cell mark.
# Regression: an OK row that is no longer OK, a FLEX row that is neither OK nor FLEX, or an
# expected row missing from the report. Rows that got better are printed as IMPROVED, not failed.

set -euo pipefail

source "${MISE_CONFIG_ROOT}/.mise/lib/common.sh"

# Marks are emoji compared as exact byte strings; BSD awk fails on them in a UTF-8 locale.
export LC_ALL=C

# Prints "configuration<TAB>table<TAB>row<TAB>mark" for every row of the numbered report tables.
_kmipkit_parse_report() {
  awk -F' \\| ' '
    function trim(s) { gsub(/^\|? *| *\|?$/, "", s); return s }
    function mark(symbol) {
      if (symbol == "✅") return "OK"
      if (symbol == "🔧") return "FLEX"
      if (symbol == "N/A") return "N/A"
      return "FAIL"
    }
    # One line per configuration of KMIP version v: the transport mark from the breakdown, else the cell mark.
    function emit(v, cell,    base, inner, parts, i, p, t, m, by, c) {
      base = cell; sub(/ \(.*$/, "", base)
      split("", by)
      if (cell ~ / \(.*\)$/) {
        inner = cell; sub(/^[^(]*\(/, "", inner); sub(/\)$/, "", inner)
        p = split(inner, parts, ", ")
        for (i = 1; i <= p; i++) {
          t = parts[i]; m = t; sub(/ [^ ]*$/, "", t); sub(/^.* /, "", m); by[t] = m
        }
      }
      for (c = 1; c <= ncfg[v]; c++) {
        t = cfg[v, c]
        printf "%s %s\t%s\t%s\t%s\n", v, t, table, row, mark((t in by) ? by[t] : base)
      }
    }
    /^\| Configurations run \| / {
      p = split(trim($2), parts, "; ")
      for (i = 1; i <= p; i++) {
        v = parts[i]; sub(/ .*$/, "", v); t = parts[i]; sub(/^[^ ]* /, "", t)
        cfg[v, ++ncfg[v]] = t
      }
      next
    }
    /^## [0-9]+\. / { table = $0; sub(/^## [0-9]+\. /, "", table); n = 0; next }
    /^\| / && table != "" && n == 0 {
      for (i = 1; i <= NF; i++) if ($i ~ /^Measured /) { n++; col[n] = i; ver[n] = substr($i, 10) }
      next
    }
    /^\|---/ { next }
    /^\| / && n > 0 {
      row = trim($1)
      for (k = 1; k <= n; k++) emit(ver[k], trim($(col[k])))
      next
    }
    /^$/ { next }
    { if (n > 0) { table = ""; n = 0 } }
  ' "$1"
}

if [ "${1:-}" = "--write" ]; then
  [ -f "${2:-}" ] || print_error "usage: compare.sh --write <report.md>"
  printf 'configuration\ttable\trow\texpected\n'
  _kmipkit_parse_report "$2"
  exit 0
fi

REPORT="${1:-}"
EXPECTED="${2:-}"
[ -f "${REPORT}" ] && [ -f "${EXPECTED}" ] || print_error "usage: compare.sh <report.md> <expected.tsv>"

ACTUAL=$(_kmipkit_parse_report "${REPORT}")
[ -n "${ACTUAL}" ] || print_error "no result table found in ${REPORT}"

# shellcheck disable=SC2016 # awk program, not shell expansion
if ! awk -F'\t' '
  NR == FNR { actual[$1 FS $2 FS $3] = $4; next }
  /^#/ || FNR == 1 { next }
  {
    key = $1 FS $2 FS $3; got = (key in actual) ? actual[key] : "MISSING"
    if (($4 == "OK" && got != "OK") || ($4 == "FLEX" && got != "OK" && got != "FLEX") || got == "MISSING") {
      printf "REGRESSION: [%s] %s / %s: expected %s, got %s\n", $1, $2, $3, $4, got; bad = 1
    } else if (got != $4 && (got == "OK" || (got == "FLEX" && $4 == "FAIL"))) {
      printf "IMPROVED: [%s] %s / %s: %s -> %s\n", $1, $2, $3, $4, got
    }
  }
  END { exit bad }
' <(printf '%s\n' "${ACTUAL}") "${EXPECTED}"; then
  print_error "KMIPKit results regressed against ${EXPECTED}"
fi
print_success "KMIPKit results match ${EXPECTED}"
