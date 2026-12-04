#!/usr/bin/env bash
# Runs the OWASP ZAP API scan against a running backend, driven by the
# committed OpenAPI description (api/openapi.json), so every documented route
# is requested and actively scanned. The reports (HTML, JSON, Markdown) and
# the scan log go to the output directory.
#
# Usage: bash scripts/zap-api-scan.sh <base-url> [output-dir]
#   base-url    the backend, e.g. http://127.0.0.1:8080. ZAP runs with host
#               networking, so a backend bound to loopback is reachable.
#   output-dir  defaults to ./zap-report
#
# Without authentication ZAP sees only the 401s of protected routes. Scan a
# disposable instance that runs with AUTH_DISABLED=true, or export
# ZAP_AUTH_HEADER_VALUE="Bearer <service-account token>" for a deployment with
# OIDC; the value is passed to the container through the environment, never on
# the command line. Never scan a production instance: the active scan creates,
# changes and deletes objects.
#
# Exit status is ZAP's: 0 no alerts, 1 at least one FAIL, 2 at least one WARN.
set -euo pipefail

base="${1:?usage: scripts/zap-api-scan.sh <base-url> [output-dir]}"
out="${2:-zap-report}"
# Pinned by digest; refresh before each release like the other scanner pins.
image="${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:stable@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c}"

root="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
cp "$root/api/openapi.json" "$out/openapi.json"
# The image runs as the unprivileged zap user; it must be able to write here.
chmod a+rwx "$out"

auth=()
if [ -n "${ZAP_AUTH_HEADER_VALUE:-}" ]; then
  auth=(-e ZAP_AUTH_HEADER=Authorization -e ZAP_AUTH_HEADER_VALUE)
fi

docker run --rm --network host "${auth[@]}" \
  -v "$out:/zap/wrk:rw" "$image" \
  zap-api-scan.py -t /zap/wrk/openapi.json -f openapi -O "$base" -a \
  -r zap-report.html -J zap-report.json -w zap-report.md 2>&1 | tee "$out/zap-scan.log"
exit "${PIPESTATUS[0]}"
