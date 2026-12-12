#!/usr/bin/env bash
# Check the deployed public boundary without a login, token or redirect follow.
set -euo pipefail
origin=https://app.knocklane.dev
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

fail() { printf 'Browser pilot check failed: %s\n' "$1" >&2; exit 1; }

request() {
  local path=$1 expected=$2 status
  status=$(curl -q --silent --show-error --proto '=https' --max-time 15 \
    --dump-header "$dir/headers" --output "$dir/body" --write-out '%{http_code}' \
    "$origin$path")
  [[ "$status" == "$expected" ]] || fail "$path returned HTTP $status, expected $expected"
  tr -d '\r' < "$dir/headers" > "$dir/headers-clean"
  grep -Eiq '^cache-control: *no-store *$' "$dir/headers-clean" || fail "$path is missing no-store"
}

request / 200
grep -Fq 'href="/owner/login"' "$dir/body" || fail 'invited sign-in page missing'
request /owner 303
grep -Eiq '^location: */owner/login *$' "$dir/headers-clean" || fail 'owner page did not require sign-in'
request /mcp 401
grep -Ei '^www-authenticate: *Bearer' "$dir/headers-clean" |
  grep -Fq "$origin/.well-known/oauth-protected-resource/mcp" || fail 'MCP resource challenge missing'
request /.well-known/oauth-protected-resource/mcp 200
python3 - "$dir/body" "$origin" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    metadata = json.load(source)
origin = sys.argv[2]
if (
    metadata.get("resource") != origin + "/mcp"
    or metadata.get("authorization_servers") != [origin]
    or not {"knocklane:inbox:read", "knocklane:request:draft"}.issubset(
        metadata.get("scopes_supported", [])
    )
):
    sys.exit("Browser pilot check failed: unexpected MCP resource metadata")
PY
printf '%s\n' 'Browser pilot HTTPS and sign-in/MCP boundaries passed. Real sign-in and client use not tested.'
