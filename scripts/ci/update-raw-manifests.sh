#!/usr/bin/env bash
# 双源 raw 清单发布：Gitee 先 → GitHub 后；每源写后按公开 raw URL 轮询校验。
# 任一阶段失败：自动回滚两源到旧清单（含首次发布时删除），重试 1 次；仍失败则 fail-closed。
# 旧清单字节 + 元数据写入 --backup-dir（CI artifact 存证）。
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GITEE_SH="$ROOT_DIR/scripts/ci/gitee-release.sh"
GITHUB_SH="$ROOT_DIR/scripts/ci/github-release.sh"

MANIFEST=""
TOOL=""
PUBKEY="${UPDATE_PUBLIC_KEY_HEX:-}"
GITEE_RAW_URL=""
GITHUB_RAW_URL=""
BACKUP_DIR=""
PATH_IN_REPO="updater/android/latest.json"
COMMIT_MESSAGE="ci: publish Android updater manifest"
POLL_ATTEMPTS=${MCLASH_RAW_POLL_ATTEMPTS:-12}
POLL_SLEEP=${MCLASH_RAW_POLL_SLEEP:-5}

usage() {
  cat <<'EOF'
Usage:
  update-raw-manifests.sh --manifest FILE --tool PATH --gitee-raw-url URL \
    --github-raw-url URL --backup-dir DIR [--public-key-hex HEX] \
    [--path updater/android/latest.json] [--commit-message MSG]
Env: GITEE_TOKEN/GITEE_OWNER/GITEE_REPO、RELEASE_REPO_TOKEN/PUBLIC_REPO；
     UPDATE_PUBLIC_KEY_HEX、MCLASH_RAW_POLL_ATTEMPTS(12)、MCLASH_RAW_POLL_SLEEP(5)
Behavior: Gitee write+verify → GitHub write+verify；失败自动回滚两源并重试 1 次。
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0;;
    --manifest) [ $# -ge 2 ] || { echo "missing value for --manifest" >&2; exit 2; }; MANIFEST=$2; shift 2;;
    --tool) [ $# -ge 2 ] || { echo "missing value for --tool" >&2; exit 2; }; TOOL=$2; shift 2;;
    --public-key-hex) [ $# -ge 2 ] || { echo "missing value for --public-key-hex" >&2; exit 2; }; PUBKEY=$2; shift 2;;
    --gitee-raw-url) [ $# -ge 2 ] || { echo "missing value for --gitee-raw-url" >&2; exit 2; }; GITEE_RAW_URL=$2; shift 2;;
    --github-raw-url) [ $# -ge 2 ] || { echo "missing value for --github-raw-url" >&2; exit 2; }; GITHUB_RAW_URL=$2; shift 2;;
    --backup-dir) [ $# -ge 2 ] || { echo "missing value for --backup-dir" >&2; exit 2; }; BACKUP_DIR=$2; shift 2;;
    --path) [ $# -ge 2 ] || { echo "missing value for --path" >&2; exit 2; }; PATH_IN_REPO=$2; shift 2;;
    --commit-message) [ $# -ge 2 ] || { echo "missing value for --commit-message" >&2; exit 2; }; COMMIT_MESSAGE=$2; shift 2;;
    *) echo "unknown arg $1" >&2; usage >&2; exit 2;;
  esac
done

[ -n "$MANIFEST" ] && [ -n "$TOOL" ] && [ -n "$PUBKEY" ] && [ -n "$GITEE_RAW_URL" ] && [ -n "$GITHUB_RAW_URL" ] && [ -n "$BACKUP_DIR" ] || {
  usage >&2
  exit 2
}
[ -f "$MANIFEST" ] || { echo "manifest not found: $MANIFEST" >&2; exit 3; }
[ -x "$TOOL" ] || { echo "sign tool not executable: $TOOL" >&2; exit 3; }
[ -x "$GITEE_SH" ] && [ -x "$GITHUB_SH" ] || { echo "publish scripts missing/not executable" >&2; exit 3; }

TMP=$(mktemp -d)
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

fail() { echo "update-raw-manifests: FAIL: $*" >&2; exit 4; }
warn() { echo "update-raw-manifests: WARN: $*" >&2; }

mkdir -p "$BACKUP_DIR"
cp "$MANIFEST" "$BACKUP_DIR/manifest-new.json"

public_meta_present() { grep -q '^present ' "$1" 2>/dev/null; }
public_meta_sha() { sed -n 's/^present sha=\([0-9a-zA-Z]*\).*/\1/p' "$1" | head -1; }

fetch_public_raw() { # url out -> prints http code
  local url=$1 out=$2 sep='?' code
  case "$url" in *\?*) sep='&';; esac
  code=$(curl -sS -L --max-time 60 --proto '=https' --proto-redir '=https' --max-redirs 3 \
    -H 'Cache-Control: no-cache' \
    -o "$out" -w '%{http_code}' "$url$sep"'t='"$(date +%s%N)") || code=000
  printf '%s' "$code"
}

wait_public_matches() { # url expected_file label
  local url=$1 expected=$2 label=$3 attempt code
  for attempt in $(seq 1 "$POLL_ATTEMPTS"); do
    code=$(fetch_public_raw "$url" "$TMP/poll.json")
    if [ "$code" = "200" ] && cmp -s "$TMP/poll.json" "$expected"; then
      "$TOOL" verify --manifest "$TMP/poll.json" --public-key-hex "$PUBKEY" >/dev/null || {
        warn "$label raw verify failed after fetch (attempt=$attempt)"
        sleep "$POLL_SLEEP"
        continue
      }
      echo "$label raw: verified attempt=$attempt"
      return 0
    fi
    sleep "$POLL_SLEEP"
  done
  warn "$label raw did not match within $POLL_ATTEMPTS attempts"
  return 1
}

wait_public_absent() { # url label
  local url=$1 label=$2 attempt code
  for attempt in $(seq 1 "$POLL_ATTEMPTS"); do
    code=$(fetch_public_raw "$url" "$TMP/poll-absent.json")
    if [ "$code" = "404" ]; then
      echo "$label raw: absent (restored) attempt=$attempt"
      return 0
    fi
    sleep "$POLL_SLEEP"
  done
  warn "$label raw still present after rollback ($POLL_ATTEMPTS attempts)"
  return 1
}

gitee_backup() {
  "$GITEE_SH" raw-get --path "$PATH_IN_REPO" --out "$BACKUP_DIR/gitee-old.json" --meta "$BACKUP_DIR/gitee-old.meta"
}
github_backup() {
  "$GITHUB_SH" raw-get --path "$PATH_IN_REPO" --out "$BACKUP_DIR/github-old.json" --meta "$BACKUP_DIR/github-old.meta"
}

gitee_current() { # out_file meta_file -> 0 present / 1 absent
  "$GITEE_SH" raw-get --path "$PATH_IN_REPO" --out "$1" --meta "$2" >/dev/null
  [ "$(head -1 "$2")" != "absent" ]
}

github_current() {
  "$GITHUB_SH" raw-get --path "$PATH_IN_REPO" --out "$1" --meta "$2" >/dev/null
  [ "$(head -1 "$2")" != "absent" ]
}

update_gitee() {
  local current_sha="" args=(--path "$PATH_IN_REPO" --file "$MANIFEST" --message "$COMMIT_MESSAGE")
  if gitee_current "$TMP/gitee-cur.json" "$TMP/gitee-cur.meta"; then
    current_sha=$(public_meta_sha "$TMP/gitee-cur.meta")
    args+=(--sha "$current_sha")
  fi
  "$GITEE_SH" raw-put "${args[@]}"
  wait_public_matches "$GITEE_RAW_URL" "$MANIFEST" gitee
}

update_github() {
  local current_sha="" args=(--path "$PATH_IN_REPO" --file "$MANIFEST" --message "$COMMIT_MESSAGE")
  if github_current "$TMP/github-cur.json" "$TMP/github-cur.meta"; then
    current_sha=$(public_meta_sha "$TMP/github-cur.meta")
    args+=(--sha "$current_sha")
  fi
  "$GITHUB_SH" raw-put "${args[@]}"
  wait_public_matches "$GITHUB_RAW_URL" "$MANIFEST" github
}

restore_gitee() {
  if [ -f "$BACKUP_DIR/gitee-old.json" ] && public_meta_present "$BACKUP_DIR/gitee-old.meta"; then
    local current_sha="" args=(--path "$PATH_IN_REPO" --file "$BACKUP_DIR/gitee-old.json" --message "ci: rollback updater manifest")
    if gitee_current "$TMP/gitee-restore-cur.json" "$TMP/gitee-restore-cur.meta"; then
      current_sha=$(public_meta_sha "$TMP/gitee-restore-cur.meta")
      args+=(--sha "$current_sha")
    fi
    "$GITEE_SH" raw-put "${args[@]}"
    wait_public_matches "$GITEE_RAW_URL" "$BACKUP_DIR/gitee-old.json" gitee-rollback
  else
    local current_sha=""
    if gitee_current "$TMP/gitee-restore-cur.json" "$TMP/gitee-restore-cur.meta"; then
      current_sha=$(public_meta_sha "$TMP/gitee-restore-cur.meta")
      "$GITEE_SH" raw-delete --path "$PATH_IN_REPO" --sha "$current_sha" --message "ci: rollback updater manifest"
    fi
    wait_public_absent "$GITEE_RAW_URL" gitee-rollback
  fi
}

restore_github() {
  if [ -f "$BACKUP_DIR/github-old.json" ] && public_meta_present "$BACKUP_DIR/github-old.meta"; then
    local current_sha="" args=(--path "$PATH_IN_REPO" --file "$BACKUP_DIR/github-old.json" --message "ci: rollback updater manifest")
    if github_current "$TMP/github-restore-cur.json" "$TMP/github-restore-cur.meta"; then
      current_sha=$(public_meta_sha "$TMP/github-restore-cur.meta")
      args+=(--sha "$current_sha")
    fi
    "$GITHUB_SH" raw-put "${args[@]}"
    wait_public_matches "$GITHUB_RAW_URL" "$BACKUP_DIR/github-old.json" github-rollback
  else
    local current_sha=""
    if github_current "$TMP/github-restore-cur.json" "$TMP/github-restore-cur.meta"; then
      current_sha=$(public_meta_sha "$TMP/github-restore-cur.meta")
      "$GITHUB_SH" raw-delete --path "$PATH_IN_REPO" --sha "$current_sha" --message "ci: rollback updater manifest"
    fi
    wait_public_absent "$GITHUB_RAW_URL" github-rollback
  fi
}

echo "update-raw-manifests: backing up old manifests (Gitee then GitHub)"
gitee_backup
github_backup
{
  echo "manifest-new $(sha256sum "$MANIFEST" | awk '{print $1}') $(stat -c '%s' "$MANIFEST")"
  for name in gitee-old github-old; do
    if [ -f "$BACKUP_DIR/$name.json" ]; then
      echo "$name $(sha256sum "$BACKUP_DIR/$name.json" | awk '{print $1}') $(stat -c '%s' "$BACKUP_DIR/$name.json")"
    else
      echo "$name absent"
    fi
  done
} > "$BACKUP_DIR/SHA256SUMS"
cat "$BACKUP_DIR/SHA256SUMS"

attempt=1
while [ "$attempt" -le 2 ]; do
  echo "update-raw-manifests: attempt=$attempt"
  if ! update_gitee; then
    warn "attempt=$attempt Gitee raw update/verify failed; rolling back"
    restore_gitee || warn "attempt=$attempt Gitee rollback failed; manual recovery may be required"
    [ "$attempt" -ge 2 ] && fail "Gitee raw manifest update failed twice; not publishing"
    attempt=$((attempt + 1))
    continue
  fi
  if update_github; then
    echo "update-raw-manifests: OK both sources verified (attempt=$attempt)"
    echo "attempt=$attempt" >> "$BACKUP_DIR/SHA256SUMS"
    exit 0
  fi
  warn "attempt=$attempt GitHub raw update/verify failed; rolling back both sources"
  restore_github || warn "attempt=$attempt GitHub rollback failed"
  restore_gitee || warn "attempt=$attempt Gitee rollback failed; manual recovery may be required"
  [ "$attempt" -ge 2 ] && fail "GitHub raw manifest update failed twice; Gitee restored, not publishing"
  attempt=$((attempt + 1))
done

fail "raw manifest update exhausted retries"
