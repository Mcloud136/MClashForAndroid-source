#!/usr/bin/env bash
# fail-closed secret scan（repo 工作树 / APK 产物）：只输出规则名与计数，绝不打印命中值。
# 用法：
#   secret-scan.sh --repo [--repo-dir DIR]
#   secret-scan.sh --apk APK
# 退出：0 干净；2 用法；3 缺工具/文件；4 命中（泄漏）。
set -euo pipefail

PRIVATE_KEY_RE='-----BEGIN (RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----'
TOKEN_RE='(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})'
TRACKED_FORBIDDEN_RE='(^|/)(keystore\.properties|signing\.properties|sec-password\.txt|id_ed25519|.*\.jks|.*\.keystore|.*\.p12)$'
APK_FORBIDDEN_RE='(^|/)(keystore\.properties|signing\.properties|sec-password\.txt|id_ed25519|.*\.jks|.*\.keystore|.*\.p12)$'

usage() {
  cat <<'EOF'
Usage:
  scripts/ci/secret-scan.sh --repo [--repo-dir DIR]
  scripts/ci/secret-scan.sh --apk APK
Checks:
  repo: tracked forbidden files + private-key/token patterns in tracked working tree
  apk : forbidden archive entries + private-key/token patterns in decompressed bytes
Output only rule categories/counts; matched values are never printed.
EOF
}

MODE=""
REPO_DIR=""
APK=""
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0;;
    --repo) MODE="repo"; shift;;
    --repo-dir) [ $# -ge 2 ] || { echo "missing value for --repo-dir" >&2; exit 2; }; REPO_DIR=$2; shift 2;;
    --apk) [ $# -ge 2 ] || { echo "missing value for --apk" >&2; exit 2; }; MODE="apk"; APK=$2; shift 2;;
    *) echo "unknown arg $1" >&2; usage >&2; exit 2;;
  esac
done
[ -n "$MODE" ] || { usage >&2; exit 2; }

fail_leak() {
  echo "secret-scan: FAIL: $*" >&2
  exit 4
}

scan_repo() {
  local dir=${REPO_DIR:-}
  if [ -z "$dir" ]; then
    dir=$(git rev-parse --show-toplevel 2>/dev/null) || { echo "secret-scan: not a git repository" >&2; exit 3; }
  fi
  git -C "$dir" rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "secret-scan: not a git worktree: $dir" >&2; exit 3; }

  local forbidden
  forbidden=$(git -C "$dir" ls-files | grep -E "$TRACKED_FORBIDDEN_RE" || true)
  if [ -n "$forbidden" ]; then
    printf '%s\n' "$forbidden" | sed 's/^/secret-scan: tracked-forbidden: /' >&2
    fail_leak "tracked secret/keystore files present"
  fi

  local rc=0
  set +e
  git -C "$dir" grep -I -q -E -e "$PRIVATE_KEY_RE" -- . 2>/dev/null
  rc=$?
  set -e
  [ "$rc" -eq 0 ] && fail_leak "private-key pattern in tracked files"
  [ "$rc" -eq 1 ] || { echo "secret-scan: git grep failed (rc=$rc)" >&2; exit 3; }

  set +e
  git -C "$dir" grep -I -q -E -e "$TOKEN_RE" -- . 2>/dev/null
  rc=$?
  set -e
  [ "$rc" -eq 0 ] && fail_leak "token pattern in tracked files"
  [ "$rc" -eq 1 ] || { echo "secret-scan: git grep failed (rc=$rc)" >&2; exit 3; }

  local tracked
  tracked=$(git -C "$dir" ls-files | wc -l | tr -d ' ')
  echo "repo-secret-scan: OK tracked_files=$tracked private_key=0 token=0 forbidden_files=0"
}

scan_apk() {
  [ -f "$APK" ] || { echo "secret-scan: APK not found: $APK" >&2; exit 3; }
  command -v unzip >/dev/null 2>&1 || { echo "secret-scan: unzip not found" >&2; exit 3; }
  command -v grep >/dev/null 2>&1 || { echo "secret-scan: grep not found" >&2; exit 3; }

  local entries
  entries=$(unzip -Z1 "$APK")
  if printf '%s\n' "$entries" | grep -E -q "$APK_FORBIDDEN_RE"; then
    printf '%s\n' "$entries" | grep -E "$APK_FORBIDDEN_RE" | sed 's/^/secret-scan: apk-forbidden-entry: /' >&2
    fail_leak "forbidden secret/keystore entry in APK"
  fi

  # 流式解压后按二进制安全模式匹配；-q 确保命中值不落日志。
  if unzip -p "$APK" 2>/dev/null | grep -a -q -E -e "$PRIVATE_KEY_RE"; then
    fail_leak "private-key pattern in APK payload"
  fi
  if unzip -p "$APK" 2>/dev/null | grep -a -q -E -e "$TOKEN_RE"; then
    fail_leak "token pattern in APK payload"
  fi

  local count
  count=$(printf '%s\n' "$entries" | wc -l | tr -d ' ')
  echo "apk-secret-scan: OK entries=$count private_key=0 token=0 forbidden_entries=0"
}

case "$MODE" in
  repo) scan_repo;;
  apk) scan_apk;;
esac
