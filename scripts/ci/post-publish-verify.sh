#!/usr/bin/env bash
# 发布后独立复验（新 runner）：两源 raw 清单字节/验签 → GitHub release latest/非 prerelease
# → Gitee release 元数据 → 两源 APK 下载 SHA-256/size/包名/versionCode/minSdk/ABI。
# 日志只输出源名/状态/公开字段；不输出 URL/query/token。
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
APK_CHECK="$ROOT_DIR/scripts/ci/manifest-apk-check.sh"

TOOL=""
PUBKEY="${UPDATE_PUBLIC_KEY_HEX:-}"
TAG=""
VERSION=""
VERSION_CODE=""
GITEE_RAW_URL=""
GITHUB_RAW_URL=""
GITEE_APK_URL=""
GITHUB_APK_URL=""
PUBLIC_REPO="${PUBLIC_REPO:-}"
GITEE_OWNER="${GITEE_OWNER:-}"
GITEE_REPO="${GITEE_REPO:-}"
RAW_ATTEMPTS=${MCLASH_POST_RAW_ATTEMPTS:-30}
RAW_SLEEP=${MCLASH_POST_RAW_SLEEP:-10}
PYTHON=${PYTHON:-python3}

usage() {
  cat <<'EOF'
Usage:
  post-publish-verify.sh --tool PATH --public-key-hex HEX --tag TAG --version V \
    --version-code N --gitee-raw-url URL --github-raw-url URL \
    --gitee-apk-url URL --github-apk-url URL --public-repo owner/repo \
    --gitee-owner OWNER --gitee-repo REPO
Env: RELEASE_REPO_TOKEN(optional, API rate limit)、UPDATE_PUBLIC_KEY_HEX、PYTHON、AAPT2
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0;;
    --tool) [ $# -ge 2 ] || { echo "missing value for --tool" >&2; exit 2; }; TOOL=$2; shift 2;;
    --public-key-hex) [ $# -ge 2 ] || { echo "missing value for --public-key-hex" >&2; exit 2; }; PUBKEY=$2; shift 2;;
    --tag) [ $# -ge 2 ] || { echo "missing value for --tag" >&2; exit 2; }; TAG=$2; shift 2;;
    --version) [ $# -ge 2 ] || { echo "missing value for --version" >&2; exit 2; }; VERSION=$2; shift 2;;
    --version-code) [ $# -ge 2 ] || { echo "missing value for --version-code" >&2; exit 2; }; VERSION_CODE=$2; shift 2;;
    --gitee-raw-url) [ $# -ge 2 ] || { echo "missing value for --gitee-raw-url" >&2; exit 2; }; GITEE_RAW_URL=$2; shift 2;;
    --github-raw-url) [ $# -ge 2 ] || { echo "missing value for --github-raw-url" >&2; exit 2; }; GITHUB_RAW_URL=$2; shift 2;;
    --gitee-apk-url) [ $# -ge 2 ] || { echo "missing value for --gitee-apk-url" >&2; exit 2; }; GITEE_APK_URL=$2; shift 2;;
    --github-apk-url) [ $# -ge 2 ] || { echo "missing value for --github-apk-url" >&2; exit 2; }; GITHUB_APK_URL=$2; shift 2;;
    --public-repo) [ $# -ge 2 ] || { echo "missing value for --public-repo" >&2; exit 2; }; PUBLIC_REPO=$2; shift 2;;
    --gitee-owner) [ $# -ge 2 ] || { echo "missing value for --gitee-owner" >&2; exit 2; }; GITEE_OWNER=$2; shift 2;;
    --gitee-repo) [ $# -ge 2 ] || { echo "missing value for --gitee-repo" >&2; exit 2; }; GITEE_REPO=$2; shift 2;;
    *) echo "unknown arg $1" >&2; usage >&2; exit 2;;
  esac
done

for required in TOOL PUBKEY TAG VERSION VERSION_CODE GITEE_RAW_URL GITHUB_RAW_URL GITEE_APK_URL GITHUB_APK_URL PUBLIC_REPO GITEE_OWNER GITEE_REPO; do
  [ -n "${!required}" ] || { echo "missing required argument/env: $required" >&2; exit 2; }
done
[ -x "$TOOL" ] || { echo "sign tool not executable: $TOOL" >&2; exit 3; }
[ -x "$APK_CHECK" ] || { echo "manifest-apk-check.sh not executable" >&2; exit 3; }

TMP=$(mktemp -d)
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

fail() { echo "post-publish-verify: FAIL: $*" >&2; exit 4; }
warn() { echo "post-publish-verify: WARN: $*" >&2; }

fetch_public() { # url out -> prints code
  local url=$1 out=$2 sep='?' code
  case "$url" in *\?*) sep='&';; esac
  code=$(curl -sS -L --max-time 60 --proto '=https' --proto-redir '=https' --max-redirs 3 \
    -H 'Cache-Control: no-cache' -o "$out" -w '%{http_code}' \
    "$url$sep"'t='"$(date +%s%N)") || code=000
  printf '%s' "$code"
}

wait_raw() { # url out label
  local url=$1 out=$2 label=$3 attempt code
  for attempt in $(seq 1 "$RAW_ATTEMPTS"); do
    code=$(fetch_public "$url" "$out")
    if [ "$code" = "200" ] && [ -s "$out" ]; then
      echo "$label raw: fetched attempt=$attempt"
      return 0
    fi
    sleep "$RAW_SLEEP"
  done
  fail "$label raw unavailable after $RAW_ATTEMPTS attempts"
}

download_apk() { # url out label
  local url=$1 out=$2 label=$3 attempt code
  for attempt in 1 2 3; do
    rm -f "$out"
    code=$(curl -sS -L --max-time 600 --proto '=https' --proto-redir '=https' --max-redirs 3 \
      -o "$out" -w '%{http_code}' "$url") || code=000
    if [ "$code" = "200" ] && [ -s "$out" ]; then
      echo "$label apk: downloaded attempt=$attempt"
      return 0
    fi
    warn "$label apk download attempt=$attempt HTTP $code"
    sleep $((attempt * 5))
  done
  fail "$label apk download failed"
}

echo "post-publish-verify: tag=$TAG version=$VERSION versionCode=$VERSION_CODE"
wait_raw "$GITEE_RAW_URL" "$TMP/gitee-latest.json" gitee
wait_raw "$GITHUB_RAW_URL" "$TMP/github-latest.json" github

cmp -s "$TMP/gitee-latest.json" "$TMP/github-latest.json" || fail "Gitee/GitHub raw manifests differ"
"$TOOL" verify --manifest "$TMP/gitee-latest.json" --public-key-hex "$PUBKEY" \
  --expect-version "$VERSION" --expect-version-code "$VERSION_CODE" >/dev/null
echo "post-publish-verify: manifest verified (Ed25519/keyId/schema/package/urls)"

mapfile -t M < <("$PYTHON" - "$TMP/gitee-latest.json" <<'PY' 2>/dev/null
import json
import sys

sys.stdout.reconfigure(newline=chr(10))
with open(sys.argv[1], encoding="utf-8") as handle:
    manifest = json.load(handle)
print(manifest["sha256"])
print(manifest["size"])
print(manifest["urls"][0])
print(manifest["urls"][1])
PY
)
[ "${#M[@]}" -eq 4 ] || fail "manifest fields parse failed"
M_SHA=${M[0]}
M_SIZE=${M[1]}
[ "${M[2]}" = "$GITEE_APK_URL" ] || fail "manifest Gitee APK URL mismatch"
[ "${M[3]}" = "$GITHUB_APK_URL" ] || fail "manifest GitHub APK URL mismatch"

# GitHub release 必须已标 latest 且非 prerelease（匿名 API）。
GH_HEADERS=(-H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28")
if [ -n "${RELEASE_REPO_TOKEN:-}" ]; then
  GH_HEADERS+=(-H "Authorization: Bearer $RELEASE_REPO_TOKEN")
fi
latest_tag=""
for attempt in $(seq 1 6); do
  code=$(curl -sS --max-time 60 -o "$TMP/gh-latest.json" -w '%{http_code}' "${GH_HEADERS[@]}" \
    "https://api.github.com/repos/$PUBLIC_REPO/releases/latest") || code=000
  if [ "$code" = "200" ]; then
    latest_tag=$("$PYTHON" - "$TMP/gh-latest.json" <<'PY'
import json
import sys

sys.stdout.reconfigure(newline=chr(10))
print(json.load(open(sys.argv[1], encoding="utf-8")).get("tag_name", ""))
PY
)
    [ "$latest_tag" = "$TAG" ] && break
  fi
  sleep $((attempt * 10))
done
[ "$latest_tag" = "$TAG" ] || fail "GitHub latest tag=$latest_tag != $TAG"

code=$(curl -sS --max-time 60 -o "$TMP/gh-release.json" -w '%{http_code}' "${GH_HEADERS[@]}" \
  "https://api.github.com/repos/$PUBLIC_REPO/releases/tags/$TAG") || code=000
[ "$code" = "200" ] || fail "GitHub release tag fetch HTTP $code"
"$PYTHON" - "$TMP/gh-release.json" "$TAG" <<'PY'
import json
import sys

data = json.load(open(sys.argv[1], encoding="utf-8"))
if data.get("tag_name") != sys.argv[2]:
    raise SystemExit("release tag mismatch")
if data.get("prerelease") or data.get("draft"):
    raise SystemExit("release still prerelease/draft")
PY
echo "post-publish-verify: GitHub release final tag=$TAG prerelease=false"

code=$(curl -sS --max-time 60 -o "$TMP/gitee-release.json" -w '%{http_code}' \
  "https://gitee.com/api/v5/repos/$GITEE_OWNER/$GITEE_REPO/releases/tags/$TAG") || code=000
case "$code" in
  200) echo "post-publish-verify: Gitee release present tag=$TAG";;
  401|403) warn "Gitee release metadata requires auth; asset download remains authoritative";;
  404) fail "Gitee release tag=$TAG not found";;
  *) fail "Gitee release metadata HTTP $code";;
esac

download_apk "$GITEE_APK_URL" "$TMP/gitee.apk" gitee
download_apk "$GITHUB_APK_URL" "$TMP/github.apk" github
"$APK_CHECK" --manifest "$TMP/gitee-latest.json" --apk "$TMP/gitee.apk" --tool "$TOOL" \
  --public-key-hex "$PUBKEY" --expect-version "$VERSION" --expect-version-code "$VERSION_CODE"
"$APK_CHECK" --manifest "$TMP/gitee-latest.json" --apk "$TMP/github.apk" --tool "$TOOL" \
  --public-key-hex "$PUBKEY" --expect-version "$VERSION" --expect-version-code "$VERSION_CODE"
echo "post-publish-verify: OK tag=$TAG version=$VERSION sha256=$M_SHA size=$M_SIZE sources=gitee,github"
