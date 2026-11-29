#!/usr/bin/env bash
# Runs every Go native fuzz target (func FuzzXxx in a _test.go file) for a
# short, fixed time each. `go test -fuzz` accepts one target per run, so the
# targets are listed per package first. A failing input is written to the
# package's testdata/fuzz/<Target>/ directory; commit it with the fix so it
# stays a regression seed for plain `go test`.
#
# Usage: bash scripts/fuzz.sh [fuzztime] [package pattern]
#   fuzztime defaults to $FUZZTIME or 30s; the pattern defaults to ./...
set -euo pipefail

fuzztime="${1:-${FUZZTIME:-30s}}"
pattern="${2:-./...}"

status=0
found=0
while read -r pkg dir; do
  grep -qs '^func Fuzz' "${dir}"/*_test.go || continue
  targets="$(cd "$dir" && go test -list '^Fuzz' . | grep '^Fuzz' || true)"
  for target in $targets; do
    found=$((found + 1))
    echo "== ${pkg} ${target} (${fuzztime})"
    if ! go test -run='^$' -fuzz="^${target}\$" -fuzztime="${fuzztime}" "${pkg}"; then
      echo "::error::${target} in ${pkg} failed; the failing input is in ${dir}/testdata/fuzz/${target}/" >&2
      status=1
    fi
  done
done < <(go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}} {{.Dir}}{{end}}' "${pattern}")

if [ "${found}" -eq 0 ]; then
  echo "no fuzz targets found under ${pattern}" >&2
  exit 1
fi
echo "ran ${found} fuzz targets"
exit "${status}"
