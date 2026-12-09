#!/usr/bin/env bash
# GitHub API 发布/清单操作（RELEASE_REPO_TOKEN 只经 env；不打印 URL/token）。
# 子命令：ensure-prerelease / upload-asset / verify-asset / delete-asset / finalize /
#         release-state / latest-tag / raw-get / raw-put / raw-delete
set -euo pipefail

GITHUB_API=${GITHUB_API:-https://api.github.com}
GITHUB_UPLOAD_API=${GITHUB_UPLOAD_API:-https://uploads.github.com}
PUBLIC_REPO=${PUBLIC_REPO:-}
GITHUB_BRANCH=${GITHUB_BRANCH:-main}
RELEASE_REPO_TOKEN=${RELEASE_REPO_TOKEN:-}
PYTHON=${PYTHON:-python3}
API_VERSION=${GITHUB_API_VERSION:-2022-11-28}

TMP=$(mktemp -d)
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

fail() { echo "github-release: FAIL: $*" >&2; exit 4; }
need_token() { [ -n "$RELEASE_REPO_TOKEN" ] || fail "RELEASE_REPO_TOKEN is not set (value is never printed)"; }

usage() {
  cat <<'EOF'
Usage:
  github-release.sh ensure-prerelease --tag TAG --name NAME --body BODY
  github-release.sh upload-asset --tag TAG --file FILE
  github-release.sh verify-asset --tag TAG --name ASSET --sha256 HEX --size N [--retries N] [--delete-on-fail]
  github-release.sh delete-asset --tag TAG --name ASSET
  github-release.sh finalize --tag TAG --name NAME --body BODY
  github-release.sh release-state --tag TAG
  github-release.sh latest-tag
  github-release.sh raw-get --path PATH --out FILE --meta FILE
  github-release.sh raw-put --path PATH --file FILE [--sha OLD_SHA] --message MSG
  github-release.sh raw-delete --path PATH --sha SHA --message MSG
Env: RELEASE_REPO_TOKEN, PUBLIC_REPO, GITHUB_BRANCH(default main), GITHUB_API, PYTHON
EOF
}

COMMAND=${1:-}
[ -n "$COMMAND" ] || { usage >&2; exit 2; }
shift
case "$COMMAND" in -h|--help) usage; exit 0;; esac
[ -n "$PUBLIC_REPO" ] || { echo "PUBLIC_REPO (owner/repo) is required" >&2; usage >&2; exit 2; }

TAG=""
NAME=""
BODY=""
FILE=""
SHA256=""
SIZE=""
RETRIES=6
DELETE_ON_FAIL=0
PATH_IN_REPO=""
OUT=""
META=""
OLD_SHA=""
MESSAGE=""

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0;;
    --tag) [ $# -ge 2 ] || { echo "missing value for --tag" >&2; exit 2; }; TAG=$2; shift 2;;
    --name) [ $# -ge 2 ] || { echo "missing value for --name" >&2; exit 2; }; NAME=$2; shift 2;;
    --body) [ $# -ge 2 ] || { echo "missing value for --body" >&2; exit 2; }; BODY=$2; shift 2;;
    --file) [ $# -ge 2 ] || { echo "missing value for --file" >&2; exit 2; }; FILE=$2; shift 2;;
    --sha256) [ $# -ge 2 ] || { echo "missing value for --sha256" >&2; exit 2; }; SHA256=$2; shift 2;;
    --size) [ $# -ge 2 ] || { echo "missing value for --size" >&2; exit 2; }; SIZE=$2; shift 2;;
    --retries) [ $# -ge 2 ] || { echo "missing value for --retries" >&2; exit 2; }; RETRIES=$2; shift 2;;
    --delete-on-fail) DELETE_ON_FAIL=1; shift;;
    --path) [ $# -ge 2 ] || { echo "missing value for --path" >&2; exit 2; }; PATH_IN_REPO=$2; shift 2;;
    --out) [ $# -ge 2 ] || { echo "missing value for --out" >&2; exit 2; }; OUT=$2; shift 2;;
    --meta) [ $# -ge 2 ] || { echo "missing value for --meta" >&2; exit 2; }; META=$2; shift 2;;
    --sha) [ $# -ge 2 ] || { echo "missing value for --sha" >&2; exit 2; }; OLD_SHA=$2; shift 2;;
    --message) [ $# -ge 2 ] || { echo "missing value for --message" >&2; exit 2; }; MESSAGE=$2; shift 2;;
    *) echo "unknown arg $1" >&2; usage >&2; exit 2;;
  esac
done

auth_header() { printf 'Authorization: Bearer %s' "$RELEASE_REPO_TOKEN"; }

api_url() { printf '%s/repos/%s%s' "$GITHUB_API" "$PUBLIC_REPO" "$1"; }

error_message() {
  "$PYTHON" - "$1" <<'PY' 2>/dev/null | tr -d '\r' || true
import json
import sys

try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    raise SystemExit(0)
message = data.get("message") if isinstance(data, dict) else None
if message:
    print(str(message)[:200])
PY
}

json_field() {
  "$PYTHON" - "$1" "$2" <<'PY' 2>/dev/null | tr -d '\r' || true
import json
import sys

try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    raise SystemExit(0)
if isinstance(data, dict):
    value = data.get(sys.argv[2])
    if value is not None:
        print(value)
PY
}

asset_ids() {
  "$PYTHON" - "$1" "$2" <<'PY' 2>/dev/null | tr -d '\r' || true
import json
import sys

try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    raise SystemExit(0)
for asset in data.get("assets") or []:
    if isinstance(asset, dict) and asset.get("name") == sys.argv[2] and asset.get("id") is not None:
        print(asset["id"])
PY
}

fetch_release() {
  need_token
  local tag=$1 out=$2 code
  code=$(curl -sS --max-time 60 -o "$out" -w '%{http_code}' \
    -H "$(auth_header)" -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: $API_VERSION" \
    "$(api_url "/releases/tags/$tag")") || code=000
  printf '%s' "$code"
}

create_release() {
  need_token
  local tag=$1 name=$2 body=$3 out=$4 code
  local payload
  payload=$("$PYTHON" - "$tag" "$name" "$body" "$GITHUB_BRANCH" <<'PY'
import json
import sys

tag, name, body, branch = sys.argv[1:5]
print(json.dumps({
    "tag_name": tag,
    "target_commitish": branch,
    "name": name,
    "body": body,
    "prerelease": True,
    "make_latest": "false",
}, ensure_ascii=False))
PY
)
  code=$(curl -sS --max-time 60 -o "$out" -w '%{http_code}' -X POST \
    -H "$(auth_header)" -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: $API_VERSION" \
    -H "Content-Type: application/json" \
    --data-binary "$payload" \
    "$(api_url "/releases")") || code=000
  printf '%s' "$code"
}

resolve_release_id() {
  need_token
  local tag=$1 resp="$TMP/release.json" code id
  code=$(fetch_release "$tag" "$resp")
  case "$code" in
    200)
      id=$(json_field "$resp" id)
      [ -n "$id" ] || fail "release tag=$tag missing id"
      printf '%s' "$id"
      return 0
      ;;
    404) ;;
    *) fail "GET release tag=$tag HTTP $code $(error_message "$resp")";;
  esac
  code=$(create_release "$tag" "MClash $tag" "" "$resp")
  case "$code" in
    200|201) ;;
    *) fail "POST release tag=$tag HTTP $code $(error_message "$resp")";;
  esac
  id=$(json_field "$resp" id)
  [ -n "$id" ] || fail "create release returned no id (tag=$tag)"
  printf '%s' "$id"
}

cmd_ensure_prerelease() {
  [ -n "$TAG" ] || fail "--tag is required"
  [ -n "$NAME" ] || NAME="MClash $TAG"
  need_token
  local id resp="$TMP/ensure.json" code
  code=$(fetch_release "$TAG" "$resp")
  if [ "$code" = "200" ]; then
    id=$(json_field "$resp" id)
    [ -n "$id" ] || fail "release tag=$TAG missing id"
    local payload
    payload=$("$PYTHON" - "$NAME" "$BODY" <<'PY'
import json
import sys

name, body = sys.argv[1:3]
print(json.dumps({
    "name": name,
    "body": body,
    "prerelease": True,
    "make_latest": "false",
}, ensure_ascii=False))
PY
)
    code=$(curl -sS --max-time 60 -o "$TMP/patch.json" -w '%{http_code}' -X PATCH \
      -H "$(auth_header)" -H "Accept: application/vnd.github+json" \
      -H "X-GitHub-Api-Version: $API_VERSION" \
      -H "Content-Type: application/json" \
      --data-binary "$payload" \
      "$(api_url "/releases/$id")") || code=000
    case "$code" in
      200) echo "github release: present id=$id tag=$TAG prerelease=true make_latest=false";;
      *) fail "PATCH release id=$id HTTP $code $(error_message "$TMP/patch.json")";;
    esac
    return 0
  fi
  [ "$code" = "404" ] || fail "GET release tag=$TAG HTTP $code $(error_message "$resp")"
  code=$(create_release "$TAG" "$NAME" "$BODY" "$resp")
  case "$code" in
    200|201) ;;
    *) fail "POST release tag=$TAG HTTP $code $(error_message "$resp")";;
  esac
  id=$(json_field "$resp" id)
  [ -n "$id" ] || fail "create release returned no id (tag=$TAG)"
  echo "github release: created prerelease id=$id tag=$TAG make_latest=false"
}

cmd_upload_asset() {
  [ -n "$TAG" ] && [ -n "$FILE" ] || fail "--tag/--file are required"
  [ -f "$FILE" ] || fail "file not found: $FILE"
  need_token
  [ -n "$NAME" ] || NAME=$(basename "$FILE")
  local release id code attempt ids resp="$TMP/assets.json"
  release=$(resolve_release_id "$TAG")
  code=$(curl -sS --max-time 60 -o "$resp" -w '%{http_code}' \
    -H "$(auth_header)" -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: $API_VERSION" \
    "$(api_url "/releases/$release")") || code=000
  [ "$code" = "200" ] || fail "GET release id=$release HTTP $code $(error_message "$resp")"
  ids=$(asset_ids "$resp" "$NAME")
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    code=$(curl -sS --max-time 60 -o "$TMP/del.json" -w '%{http_code}' -X DELETE \
      -H "$(auth_header)" -H "Accept: application/vnd.github+json" \
      -H "X-GitHub-Api-Version: $API_VERSION" \
      "$(api_url "/releases/assets/$id")") || code=000
    case "$code" in
      204|200) echo "github asset: replaced stale id=$id name=$NAME";;
      *) fail "DELETE asset id=$id HTTP $code $(error_message "$TMP/del.json")";;
    esac
  done <<< "$ids"

  for attempt in 1 2 3; do
    code=$(curl -sS --max-time 600 -o "$TMP/upload.json" -w '%{http_code}' -X POST \
      -H "$(auth_header)" -H "Accept: application/vnd.github+json" \
      -H "X-GitHub-Api-Version: $API_VERSION" \
      -H "Content-Type: application/octet-stream" \
      --data-binary @"$FILE" \
      "$GITHUB_UPLOAD_API/repos/$PUBLIC_REPO/releases/$release/assets?name=$NAME") || code=000
    case "$code" in
      201|200)
        echo "github asset: uploaded name=$NAME attempt=$attempt"
        return 0
        ;;
      *)
        echo "github-release: WARN upload attempt=$attempt HTTP $code $(error_message "$TMP/upload.json")" >&2
        sleep $((attempt * 5))
        ;;
    esac
  done
  fail "upload asset failed after 3 attempts (name=$NAME)"
}

cmd_verify_asset() {
  [ -n "$TAG" ] && [ -n "$NAME" ] && [ -n "$SHA256" ] && [ -n "$SIZE" ] || fail "--tag/--name/--sha256/--size are required"
  local url="https://github.com/$PUBLIC_REPO/releases/download/$TAG/$NAME"
  local attempt code actual_sha actual_size
  SHA256=$(printf '%s' "$SHA256" | tr 'A-F' 'a-f')
  for attempt in $(seq 1 "$RETRIES"); do
    rm -f "$TMP/asset.apk"
    code=$(curl -sS -L --max-time 600 --proto '=https' --proto-redir '=https' --max-redirs 3 \
      -o "$TMP/asset.apk" -w '%{http_code}' "$url") || code=000
    if [ "$code" = "200" ] && [ -s "$TMP/asset.apk" ]; then
      actual_sha=$(sha256sum "$TMP/asset.apk" | awk '{print $1}')
      actual_size=$(stat -c '%s' "$TMP/asset.apk")
      if [ "$actual_sha" = "$SHA256" ] && [ "$actual_size" = "$SIZE" ]; then
        echo "github asset: verified name=$NAME sha256=$SHA256 size=$SIZE attempt=$attempt"
        return 0
      fi
      echo "github-release: WARN verify attempt=$attempt sha/size mismatch" >&2
    else
      echo "github-release: WARN verify attempt=$attempt HTTP $code" >&2
    fi
    sleep $((attempt * 5))
  done
  if [ "$DELETE_ON_FAIL" = 1 ]; then
    cmd_delete_asset || true
  fi
  fail "asset verification failed (name=$NAME)"
}

cmd_delete_asset() {
  [ -n "$TAG" ] && [ -n "$NAME" ] || fail "--tag/--name are required"
  need_token
  local release id code rc=0 ids resp="$TMP/assets.json"
  release=$(resolve_release_id "$TAG")
  code=$(curl -sS --max-time 60 -o "$resp" -w '%{http_code}' \
    -H "$(auth_header)" -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: $API_VERSION" \
    "$(api_url "/releases/$release")") || code=000
  [ "$code" = "200" ] || fail "GET release id=$release HTTP $code $(error_message "$resp")"
  ids=$(asset_ids "$resp" "$NAME")
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    code=$(curl -sS --max-time 60 -o "$TMP/del.json" -w '%{http_code}' -X DELETE \
      -H "$(auth_header)" -H "Accept: application/vnd.github+json" \
      -H "X-GitHub-Api-Version: $API_VERSION" \
      "$(api_url "/releases/assets/$id")") || code=000
    case "$code" in
      204|200) echo "github asset: deleted id=$id name=$NAME";;
      *) echo "github-release: WARN delete asset id=$id HTTP $code $(error_message "$TMP/del.json")" >&2; rc=1;;
    esac
  done <<< "$ids"
  return "$rc"
}

cmd_finalize() {
  [ -n "$TAG" ] || fail "--tag is required"
  need_token
  local id resp="$TMP/finalize.json" code payload
  code=$(fetch_release "$TAG" "$resp")
  [ "$code" = "200" ] || fail "GET release tag=$TAG HTTP $code $(error_message "$resp")"
  id=$(json_field "$resp" id)
  [ -n "$id" ] || fail "release tag=$TAG missing id"
  [ -n "$NAME" ] || NAME="MClash $TAG"
  payload=$("$PYTHON" - "$NAME" "$BODY" <<'PY'
import json
import sys

name, body = sys.argv[1:3]
print(json.dumps({
    "name": name,
    "body": body,
    "prerelease": False,
    "make_latest": "true",
}, ensure_ascii=False))
PY
)
  code=$(curl -sS --max-time 60 -o "$TMP/finalize.json" -w '%{http_code}' -X PATCH \
    -H "$(auth_header)" -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: $API_VERSION" \
    -H "Content-Type: application/json" \
    --data-binary "$payload" \
    "$(api_url "/releases/$id")") || code=000
  case "$code" in
    200) echo "github release: finalized id=$id tag=$TAG prerelease=false make_latest=true";;
    *) fail "PATCH release id=$id HTTP $code $(error_message "$TMP/finalize.json")";;
  esac
}

cmd_release_state() {
  [ -n "$TAG" ] || fail "--tag is required"
  local resp="$TMP/state.json" code id prerelease
  code=$(fetch_release "$TAG" "$resp")
  case "$code" in
    200)
      id=$(json_field "$resp" id)
      prerelease=$(json_field "$resp" prerelease)
      echo "github release-state: present tag=$TAG id=$id prerelease=$prerelease"
      ;;
    404) echo "github release-state: absent tag=$TAG"; exit 1;;
    *) fail "GET release tag=$TAG HTTP $code $(error_message "$resp")";;
  esac
}

cmd_latest_tag() {
  local resp="$TMP/latest.json" code tag
  # /releases/latest 公开可用；token 存在时也带上以避开匿名限流。
  if [ -n "$RELEASE_REPO_TOKEN" ]; then
    code=$(curl -sS --max-time 60 -o "$resp" -w '%{http_code}' \
      -H "$(auth_header)" -H "Accept: application/vnd.github+json" \
      -H "X-GitHub-Api-Version: $API_VERSION" \
      "$(api_url "/releases/latest")") || code=000
  else
    code=$(curl -sS --max-time 60 -o "$resp" -w '%{http_code}' \
      -H "Accept: application/vnd.github+json" \
      -H "X-GitHub-Api-Version: $API_VERSION" \
      "$(api_url "/releases/latest")") || code=000
  fi
  [ "$code" = "200" ] || fail "GET latest release HTTP $code $(error_message "$resp")"
  tag=$(json_field "$resp" tag_name)
  [ -n "$tag" ] || fail "latest release has no tag_name"
  printf '%s' "$tag"
}

cmd_raw_get() {
  [ -n "$PATH_IN_REPO" ] && [ -n "$OUT" ] && [ -n "$META" ] || fail "--path/--out/--meta are required"
  need_token
  local resp="$TMP/raw-get.json" code
  code=$(curl -sS --max-time 60 -o "$resp" -w '%{http_code}' \
    -H "$(auth_header)" -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: $API_VERSION" \
    --get --data-urlencode "ref=$GITHUB_BRANCH" \
    "$(api_url "/contents/$PATH_IN_REPO")") || code=000
  case "$code" in
    200)
      "$PYTHON" - "$resp" "$OUT" "$META" <<'PY'
import base64
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    data = json.load(handle)
content = base64.b64decode(data.get("content") or "")
with open(sys.argv[2], "wb") as handle:
    handle.write(content)
with open(sys.argv[3], "w", encoding="utf-8") as handle:
    handle.write(f"present sha={data.get('sha', '')} size={len(content)}\n")
print(f"github raw: present path_sha={data.get('sha', '')} size={len(content)}")
PY
      ;;
    404)
      printf 'absent\n' > "$META"
      echo "github raw: absent"
      ;;
    *) fail "GET contents HTTP $code $(error_message "$resp")";;
  esac
}

cmd_raw_put() {
  [ -n "$PATH_IN_REPO" ] && [ -n "$FILE" ] && [ -n "$MESSAGE" ] || fail "--path/--file/--message are required"
  [ -f "$FILE" ] || fail "file not found: $FILE"
  need_token
  local payload resp="$TMP/raw-put.json" code
  payload=$("$PYTHON" - "$FILE" "$MESSAGE" "$GITHUB_BRANCH" "$OLD_SHA" <<'PY'
import base64
import json
import sys

path, message, branch, sha = sys.argv[1:5]
with open(path, "rb") as handle:
    content = base64.b64encode(handle.read()).decode("ascii")
payload = {"message": message, "content": content, "branch": branch}
if sha:
    payload["sha"] = sha
print(json.dumps(payload))
PY
)
  code=$(curl -sS --max-time 120 -o "$resp" -w '%{http_code}' -X PUT \
    -H "$(auth_header)" -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: $API_VERSION" \
    -H "Content-Type: application/json" \
    --data-binary "$payload" \
    "$(api_url "/contents/$PATH_IN_REPO")") || code=000
  error_message "$resp"
  case "$code" in
    200|201) echo "github raw: updated";;
    *) fail "PUT contents HTTP $code";;
  esac
}

cmd_raw_delete() {
  [ -n "$PATH_IN_REPO" ] && [ -n "$OLD_SHA" ] && [ -n "$MESSAGE" ] || fail "--path/--sha/--message are required"
  need_token
  local payload resp="$TMP/raw-del.json" code
  payload=$("$PYTHON" - "$MESSAGE" "$GITHUB_BRANCH" "$OLD_SHA" <<'PY'
import json
import sys

message, branch, sha = sys.argv[1:4]
print(json.dumps({"message": message, "branch": branch, "sha": sha}))
PY
)
  code=$(curl -sS --max-time 120 -o "$resp" -w '%{http_code}' -X DELETE \
    -H "$(auth_header)" -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: $API_VERSION" \
    -H "Content-Type: application/json" \
    --data-binary "$payload" \
    "$(api_url "/contents/$PATH_IN_REPO")") || code=000
  error_message "$resp"
  case "$code" in
    200|204) echo "github raw: deleted";;
    *) fail "DELETE contents HTTP $code";;
  esac
}

case "$COMMAND" in
  ensure-prerelease) cmd_ensure_prerelease;;
  upload-asset) cmd_upload_asset;;
  verify-asset) cmd_verify_asset;;
  delete-asset) cmd_delete_asset;;
  finalize) cmd_finalize;;
  release-state) cmd_release_state;;
  latest-tag) cmd_latest_tag;;
  raw-get) cmd_raw_get;;
  raw-put) cmd_raw_put;;
  raw-delete) cmd_raw_delete;;
  *) echo "unknown command: $COMMAND" >&2; usage >&2; exit 2;;
esac
