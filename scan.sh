#!/usr/bin/env bash
# SLF Guardian Website Security action.
# Uses bash, curl and node, all preinstalled on GitHub-hosted runners. No npm packages.
set -uo pipefail

API_URL="${SLF_API_URL:-https://slfguardian.com/api/scan}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

fail() {
  echo "::error::$*"
  exit 1
}

command -v curl >/dev/null 2>&1 || fail "curl is required but was not found on this runner."
command -v node >/dev/null 2>&1 || fail "node is required but was not found on this runner."

# Normalize the domain: drop scheme, credentials, path, query, fragment, port and a trailing dot.
raw="${SLF_DOMAIN:-}"
domain="$(printf '%s' "$raw" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
domain="${domain#*://}"
domain="${domain%%/*}"
domain="${domain%%\?*}"
domain="${domain%%#*}"
domain="${domain##*@}"
domain="${domain%%:*}"
domain="${domain%.}"

if [ -z "$domain" ]; then
  fail "Input 'domain' is empty. Pass a domain such as example.com."
fi
if ! printf '%s' "$domain" | grep -Eq '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$'; then
  fail "Input 'domain' is not a valid domain: '$raw'. Pass a domain such as example.com."
fi

min_score="${SLF_MIN_SCORE:-0}"
min_score="$(printf '%s' "$min_score" | tr -d '[:space:]')"
[ -z "$min_score" ] && min_score="0"
if ! printf '%s' "$min_score" | grep -Eq '^[0-9]{1,3}$' || [ "$min_score" -gt 100 ]; then
  fail "Input 'min-score' must be a whole number from 0 to 100, got '${SLF_MIN_SCORE}'."
fi

fail_on_high="$(printf '%s' "${SLF_FAIL_ON_HIGH:-false}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
[ -z "$fail_on_high" ] && fail_on_high="false"
case "$fail_on_high" in
  true|false) ;;
  *) fail "Input 'fail-on-high' must be true or false, got '${SLF_FAIL_ON_HIGH}'." ;;
esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "Scanning $domain with SLF Guardian..."
http_code="$(curl -sS --max-time 120 --retry 2 --retry-delay 3 \
  -o "$tmp/scan.json" -w '%{http_code}' \
  -X POST -H 'Content-Type: application/json' -H 'Accept: application/json' \
  -H 'User-Agent: slf-guardian-website-security-action' \
  --data "{\"domain\":\"$domain\"}" \
  "$API_URL")"
curl_status=$?

if [ $curl_status -ne 0 ]; then
  fail "Could not reach the SLF Guardian scan API (curl exit code $curl_status)."
fi
if [ "$http_code" = "400" ]; then
  fail "The SLF Guardian scan API rejected the domain '$domain' (HTTP 400)."
fi
if [ "$http_code" != "200" ]; then
  fail "The SLF Guardian scan API returned HTTP $http_code for '$domain'."
fi

SLF_SCAN_DOMAIN="$domain" SLF_MIN_SCORE="$min_score" SLF_FAIL_ON_HIGH="$fail_on_high" \
  node "$HERE/report.mjs" "$tmp/scan.json"
