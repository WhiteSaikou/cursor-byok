#!/usr/bin/env bash
# On-demand protocol inspect helper. Does not spawn go/node.
# The panel button posts to cursor-server's pure-Rust scanner:
#   POST /__byok-api__/api/protocol-drift/inspect
set -euo pipefail

ROOT=""
POST_URL="${CURSOR_BYOK_INSPECT_URL:-http://127.0.0.1:3000/__byok-api__/api/protocol-drift/inspect}"
JSON_ONLY=0
DO_POST=1

usage() {
  cat <<'EOF'
Usage: inspect.sh [--root PATH] [--json] [--post URL]

Posts an on-demand protocol inspect request to a running cursor-server.
This is a convenience wrapper around POST /protocol-drift/inspect.
The server scans local Cursor / ~/.cursor-server JS with pure Rust.

  --root PATH   Scan this Cursor.app or cursor-server directory
  --json        Print JSON only
  --post URL    Override inspect endpoint
  --help        Show this help

To regenerate repository protocols/ (requires Go extractor, not this path):
  support/cursor-protocol-extractor/scripts/extract.sh "$CURSOR_ROOT" protocols/cursor
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --root)
      ROOT="${2:-}"
      shift 2
      ;;
    --json)
      JSON_ONLY=1
      shift
      ;;
    --post)
      POST_URL="${2:-}"
      DO_POST=1
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

BODY="{}"
if [[ -n "$ROOT" ]]; then
  BODY=$(python3 -c 'import json,sys; print(json.dumps({"root": sys.argv[1]}))' "$ROOT")
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required to POST inspect" >&2
  echo "repair: docker run --rm -v \"\$HOME/.cursor-server:/root/.cursor-server:ro\" -e CURSOR_PROTOCOL_INSPECT_ROOT=/root/.cursor-server <cursor-byok-server-image>" >&2
  exit 1
fi

RESPONSE=$(curl -sS -X POST -H 'content-type: application/json' --data "$BODY" "$POST_URL")
if [[ "$JSON_ONLY" == "1" ]]; then
  printf '%s\n' "$RESPONSE"
  exit 0
fi
printf '%s\n' "$RESPONSE"
if command -v python3 >/dev/null 2>&1; then
  python3 - <<'PY' "$RESPONSE"
import json, sys
raw = sys.argv[1]
try:
    data = json.loads(raw)
except Exception:
    sys.exit(0)
inspect = data.get("inspect") or data
print("status:", inspect.get("status") or data.get("status"))
client = inspect.get("client") or {}
if client:
    print("client:", client.get("kind"), client.get("version"), client.get("commit"))
if inspect.get("repair_command"):
    print("repair:", inspect["repair_command"])
PY
fi
