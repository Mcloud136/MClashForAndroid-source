#!/usr/bin/env bash
# W2/P0-4b CI wrapper: PANEL_SECRET (env) -> 600 temp file -> PANEL_SECRET_FILE -> build-panel.
# The secret is never echoed/logged and the temp file is removed by trap.
set -euo pipefail
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/build-panel-android.sh"

usage() {
  cat <<'EOF'
Usage:
  PANEL_SECRET=<secret> scripts/ci/with-panel-secret.sh [build-panel args]

Behavior:
  - writes PANEL_SECRET to a mode-600 temp file outside the repository
  - exports PANEL_SECRET_FILE and unsets PANEL_SECRET for the child process
  - runs scripts/build-panel-android.sh with the provided args (e.g. --preflight/--build,
    --allow-shared-host, --ndk)
  - trap-deletes the temp file on exit; never prints the secret
EOF
}

case "${1:-}" in
  -h|--help) usage; exit 0;;
esac

[ -n "${PANEL_SECRET:-}" ] || {
  echo "with-panel-secret: FAIL: PANEL_SECRET is not set (value is never printed)" >&2
  exit 2
}
[ -f "$SCRIPT" ] || {
  echo "with-panel-secret: FAIL: build-panel-android.sh not found" >&2
  exit 2
}

TMP_SECRET="$(mktemp -t mclash-panel-secret.XXXXXX)"
cleanup() { rm -f "$TMP_SECRET"; }
trap cleanup EXIT INT TERM
chmod 600 "$TMP_SECRET"
# printf avoids shell tracing/echo of the value.
printf '%s' "$PANEL_SECRET" > "$TMP_SECRET"

echo "with-panel-secret: secret file prepared (content not printed)"
PANEL_SECRET_FILE="$TMP_SECRET" \
  bash -c 'unset PANEL_SECRET; exec bash "$0" "$@"' "$SCRIPT" "$@"
