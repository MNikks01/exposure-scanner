#!/usr/bin/env bash
# Smoke test a deployed stack: health, readiness, and (with an API key and a target host) the main flow end to end:
# create a target (with an idempotent retry), verify it, start a scan, and wait for a report that names the exposed
# Redis. In dev and CI the target is the Compose `exposed-host` service, with ALLOW_PRIVATE_TARGETS and
# SKIP_DOMAIN_VERIFICATION on; against a real deployment, pass a domain whose TXT record is already published.
# Usage: scripts/smoke.sh <base-url> [api-key] [domain, default exposed-host]
set -euo pipefail
BASE="${1:?usage: smoke.sh <base-url> [api-key] [domain]}"
KEY="${2:-}"
DOMAIN="${3:-exposed-host}"
fail() { echo "SMOKE FAIL: $*" >&2; exit 1; }
status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
field() { sed -n "s/^{\"$1\":\([0-9][0-9]*\).*/\1/p"; }

[ "$(status "$BASE/healthz")" = 200 ] || fail "healthz"
[ "$(status "$BASE/readyz")" = 200 ] || fail "readyz"

if [ -n "$KEY" ]; then
  AUTH=(-H "authorization: Bearer $KEY" -H "content-type: application/json")
  post() { curl -sf -X POST "$BASE$1" "${AUTH[@]}" "${@:3}" -d "$2"; }
  IDEM="smoke-$RANDOM$RANDOM"
  BODY="{\"domain\":\"$DOMAIN\",\"intervalHours\":168}"
  TARGET=$(post /v1/targets "$BODY" -H "idempotency-key: $IDEM" | field id)
  [ -n "$TARGET" ] || fail "create target (does it already exist? use a fresh database)"
  [ "$(post /v1/targets "$BODY" -H "idempotency-key: $IDEM" | field id)" = "$TARGET" ] || fail "idempotent retry created a second target"
  post "/v1/targets/$TARGET/verify" "{}" | grep -q '"verified":true' || fail "verify target"

  # Verification queues the first scan at the worker's next tick.
  for _ in $(seq 1 60); do
    SCANS=$(curl -sf "$BASE/v1/targets/$TARGET/scans" "${AUTH[@]}")
    echo "$SCANS" | grep -q '"status":"done"' && break
    sleep 1
  done
  SCAN=$(echo "$SCANS" | sed -n 's/.*"scans":\[{"id":\([0-9][0-9]*\).*/\1/p')
  [ -n "$SCAN" ] && echo "$SCANS" | grep -q '"status":"done"' || fail "scan did not finish: $SCANS"
  REPORT=$(curl -sf "$BASE/v1/scans/$SCAN" "${AUTH[@]}")
  echo "$REPORT" | grep -q '"riskLevel":"critical"' || fail "report should be critical: $REPORT"
  echo "$REPORT" | grep -q 'Redis is open to the internet' || fail "report should name Redis: $REPORT"
  echo "$REPORT" | grep -q 'Docker API is open to the internet' || fail "report should name the Docker API: $REPORT"
  [ "$(status -X POST "$BASE/v1/targets/$TARGET/scans" "${AUTH[@]}")" = 202 ] || fail "manual scan"
fi
echo "smoke ok: $BASE"
