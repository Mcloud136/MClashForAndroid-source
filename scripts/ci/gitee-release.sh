#!/usr/bin/env bash
# Gitee API v5 发布/清单操作（token 只经 env，不打印 URL/token；错误仅输出 HTTP 码与 message）。
# 子命令：ensure-release / upload-asset / verify-asset / delete-asset / release-state /
#         raw-get / raw-put / raw-delete
set -euo pipefail

GITEE_API=${GITEE_API:-https://gitee.com/api/v5}
GITEE_OWNER=${GITEE_OWNER:-}
GITEE_REPO=${GITEE_REPO:-}
GITEE_BRANCH=${GITEE_BRANCH:-main}
GITEE_TOKEN=${GITEE_TOKEN:-}
PYTHON=${PYTHON:-python3}

TMP=$(mktemp -d)
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

fail() { echo "gitee-release: FAIL: $*" >&2; exit 4; }
need_token() { [ -n "$GITEE_TOKEN" ] || fail "GITEE_TOKEN is not set (value is never printed)"; }

usage() {
  cat <<'EOF'
Usage:
  gitee-release.sh ensure-release --tag TAG --name NAME --body BODY [--target main]
  gitee-release.sh upload-asset --tag TAG --file FILE
  gitee-release.sh verify-asset --tag TAG --name ASSET --sha256 HEX --size N [--retries N] [--delete-on-fail]
  gitee-release.sh delete-asset --tag TAG --name ASSET
  gitee-release.sh release-state --tag TAG
  gitee-release.sh raw-get --path PATH --out FILE --meta FILE
  gitee-release.sh raw-put --path PATH --file FILE [--sha OLD_SHA] --message MSG
  gitee-release.sh raw-delete --path PATH --sha SHA --message MSG
Env: GITEE_TOKEN, GITEE_OWNER, GITEE_REPO, GITEE_BRANCH(default main), GITEE_API, PYTHON
EOF
}

COMMAND=${1:-}
[ -n "$COMMAND" ] || { usage >&2; exit 2; }
shift
case "$COMMAND" in -h|--help) usage; exit 0;; esac
[ -n "$GITEE_OWNER" ] && [ -n "$GITEE_REPO" ] || { echo "GITEE_OWNER/GITEE_REPO are required" >&2; usage >&2; exit 2; }

TAG=""
NAME=""
BODY=""
TARGET="main"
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
    --target) [ $# -ge 2 ] || { echo "missing value for --target" >&2; exit 2; }; TARGET=$2; shift 2;;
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

api_url() { printf '%s/repos/%s/%s%s' "$GITEE_API" "$GITEE_OWNER" "$GITEE_REPO" "$1"; }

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

release_id() {
  "$PYTHON" - "$1" <<'PY' 2>/dev/null | tr -d '\r' || true
import json
import sys

try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    raise SystemExit(0)
if isinstance(data, dict) and data.get("id") is not None:
    print(data["id"])
PY
}

attachment_ids() {
  "$PYTHON" - "$1" "$2" <<'PY' 2>/dev/null | tr -d '\r' || true
import json
import sys

try:
    items = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    raise SystemExit(0)
if isinstance(items, list):
    for item in items:
        if isinstance(item, dict) and item.get("name") == sys.argv[2] and item.get("id") is not None:
            print(item["id"])
PY
}

fetch_release() {
  need_token
  local tag=$1 out=$2 code
  code=$(curl -sS --max-time 60 -o "$out" -w '%{http_code}' \
    --get --data-urlencode "access_token=$GITEE_TOKEN" \
    "$(api_url "/releases/tags/$tag")") || code=000
  printf '%s' "$code"
}

create_release() {
  need_token
  local tag=$1 name=$2 body=$3 target=$4 out=$5 code
  code=$(curl -sS --max-time 60 -o "$out" -w '%{http_code}' \
    -X POST \
    --data-urlencode "access_token=$GITEE_TOKEN" \
    --data-urlencode "tag_name=$tag" \
    --data-urlencode "name=$name" \
    --data-urlencode "body=$body" \
    --data-urlencode "target_commitish=$target" \
    "$(api_url "/releases")") || code=000
  printf '%s' "$code"
}

resolve_release_id() {
  need_token
  local tag=$1 resp="$TMP/release.json" code id
  code=$(fetch_release "$tag" "$resp")
  case "$code" in
    200)
      id=$(release_id "$resp")
      if [ -n "$id" ]; then printf '%s' "$id"; return 0; fi
      ;;
    404) ;;
    *) fail "GET release tag=$tag HTTP $code $(error_message "$resp")";;
  esac
  code=$(create_release "$tag" "MClash $tag" "" "main" "$resp")
  case "$code" in
    200|201) ;;
    *) fail "POST release tag=$tag HTTP $code $(error_message "$resp")";;
  esac
  id=$(release_id "$resp")
  [ -n "$id" ] || fail "create release returned no id (tag=$tag)"
  printf '%s' "$id"
}

cmd_ensure_release() {
  [ -n "$TAG" ] || fail "--tag is required"
  [ -n "$NAME" ] || NAME="MClash $TAG"
  need_token
  local resp="$TMP/ensure.json" code id
  code=$(fetch_release "$TAG" "$resp")
  case "$code" in
    200)
      id=$(release_id "$resp")
      if [ -n "$id" ]; then
        echo "gitee release: present id=$id tag=$TAG"
        return 0
      fi
      ;;
    404) ;;
    *) fail "GET release tag=$TAG HTTP $code $(error_message "$resp")";;
  esac
  code=$(create_release "$TAG" "$NAME" "$BODY" "$TARGET" "$resp")
  case "$code" in
    200|201) ;;
    *) fail "POST release tag=$TAG HTTP $code $(error_message "$resp")";;
  esac
  id=$(release_id "$resp")
  [ -n "$id" ] || fail "create release returned no id (tag=$TAG)"
  echo "gitee release: created id=$id tag=$TAG"
}

list_attachment_ids() {
  local release=$1 name=$2 resp="$TMP/attachments.json" code
  code=$(curl -sS --max-time 60 -o "$resp" -w '%{http_code}' \
    --get --data-urlencode "access_token=$GITEE_TOKEN" \
    --data-urlencode "per_page=100" \
    "$(api_url "/releases/$release/attach_files")") || code=000
  [ "$code" = "200" ] || fail "GET attachments release=$release HTTP $code $(error_message "$resp")"
  attachment_ids "$resp" "$name"
}

cmd_delete_asset() {
  [ -n "$TAG" ] && [ -n "$NAME" ] || fail "--tag/--name are required"
  need_token
  local release id rc=0 ids
  release=$(resolve_release_id "$TAG")
  ids=$(list_attachment_ids "$release" "$NAME") || fail "list attachments failed (release=$release)"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    code=$(curl -sS --max-time 60 -o "$TMP/del.json" -w '%{http_code}' -X DELETE \
      --get --data-urlencode "access_token=$GITEE_TOKEN" \
      "$(api_url "/releases/$release/attach_files/$id")") || code=000
    case "$code" in
      200|204) echo "gitee asset: deleted id=$id name=$NAME";;
      *) echo "gitee-release: WARN delete asset id=$id HTTP $code $(error_message "$TMP/del.json")" >&2; rc=1;;
    esac
  done <<< "$ids"
  return "$rc"
}

cmd_upload_asset() {
  [ -n "$TAG" ] && [ -n "$FILE" ] || fail "--tag/--file are required"
  [ -f "$FILE" ] || fail "file not found: $FILE"
  need_token
  [ -n "$NAME" ] || NAME=$(basename "$FILE")
  local release code attempt id ids
  release=$(resolve_release_id "$TAG")
  ids=$(list_attachment_ids "$release" "$NAME") || fail "list attachments failed (release=$release)"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    code=$(curl -sS --max-time 60 -o "$TMP/del.json" -w '%{http_code}' -X DELETE \
      --get --data-urlencode "access_token=$GITEE_TOKEN" \
      "$(api_url "/releases/$release/attach_files/$id")") || code=000
    case "$code" in
      200|204) echo "gitee asset: replaced stale id=$id name=$NAME";;
      *) fail "delete stale asset id=$id HTTP $code $(error_message "$TMP/del.json")";;
    esac
  done <<< "$ids"

  for attempt in 1 2 3; do
    code=$(curl -sS --max-time 600 -o "$TMP/upload.json" -w '%{http_code}' -X POST \
      -F "access_token=$GITEE_TOKEN" \
      -F "file=@$FILE;filename=$NAME" \
      "$(api_url "/releases/$release/attach_files")") || code=000
    case "$code" in
      200|201)
        echo "gitee asset: uploaded name=$NAME attempt=$attempt"
        return 0
        ;;
      *)
        echo "gitee-release: WARN upload attempt=$attempt HTTP $code $(error_message "$TMP/upload.json")" >&2
        ids=$(list_attachment_ids "$release" "$NAME" || true)
        while IFS= read -r id; do
          [ -n "$id" ] || continue
          curl -sS --max-time 60 -o /dev/null -X DELETE \
            --get --data-urlencode "access_token=$GITEE_TOKEN" \
            "$(api_url "/releases/$release/attach_files/$id")" || true
        done <<< "$ids"
        sleep $((attempt * 5))
        ;;
    esac
  done
  fail "upload asset failed after 3 attempts (name=$NAME)"
}

cmd_verify_asset() {
  [ -n "$TAG" ] && [ -n "$NAME" ] && [ -n "$SHA256" ] && [ -n "$SIZE" ] || fail "--tag/--name/--sha256/--size are required"
  local url="https://gitee.com/$GITEE_OWNER/$GITEE_REPO/releases/download/$TAG/$NAME"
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
        echo "gitee asset: verified name=$NAME sha256=$SHA256 size=$SIZE attempt=$attempt"
        return 0
      fi
      echo "gitee-release: WARN verify attempt=$attempt sha/size mismatch" >&2
    else
      echo "gitee-release: WARN verify attempt=$attempt HTTP $code" >&2
    fi
    sleep $((attempt * 5))
  done
  if [ "$DELETE_ON_FAIL" = 1 ]; then
    cmd_delete_asset || true
  fi
  fail "asset verification failed (name=$NAME)"
}

cmd_release_state() {
  [ -n "$TAG" ] || fail "--tag is required"
  local resp="$TMP/state.json" code id
  code=$(fetch_release "$TAG" "$resp")
  case "$code" in
    200)
      id=$(release_id "$resp")
      [ -n "$id" ] || fail "release tag=$TAG has no id"
      echo "gitee release-state: present tag=$TAG id=$id"
      ;;
    404) echo "gitee release-state: absent tag=$TAG"; exit 1;;
    *) fail "GET release tag=$TAG HTTP $code $(error_message "$resp")";;
  esac
}

cmd_raw_get() {
  [ -n "$PATH_IN_REPO" ] && [ -n "$OUT" ] && [ -n "$META" ] || fail "--path/--out/--meta are required"
  need_token
  local resp="$TMP/raw-get.json" code
  code=$(curl -sS --max-time 60 -o "$resp" -w '%{http_code}' \
    --get --data-urlencode "access_token=$GITEE_TOKEN" \
    --data-urlencode "ref=$GITEE_BRANCH" \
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
print(f"gitee raw: present path_sha={data.get('sha', '')} size={len(content)}")
PY
      ;;
    404)
      printf 'absent\n' > "$META"
      echo "gitee raw: absent"
      ;;
    *) fail "GET contents HTTP $code $(error_message "$resp")";;
  esac
}

cmd_raw_put() {
  [ -n "$PATH_IN_REPO" ] && [ -n "$FILE" ] && [ -n "$MESSAGE" ] || fail "--path/--file/--message are required"
  [ -f "$FILE" ] || fail "file not found: $FILE"
  need_token
  local b64 resp="$TMP/raw-put.json" code method=PUT
  [ -n "$OLD_SHA" ] || method=POST
  b64=$("$PYTHON" - "$FILE" <<'PY'
import base64
import sys

with open(sys.argv[1], "rb") as handle:
    print(base64.b64encode(handle.read()).decode("ascii"))
PY
)
  local args=(-X "$method"
    --data-urlencode "access_token=$GITEE_TOKEN"
    --data-urlencode "content=$b64"
    --data-urlencode "message=$MESSAGE"
    --data-urlencode "branch=$GITEE_BRANCH")
  [ -n "$OLD_SHA" ] && args+=(--data-urlencode "sha=$OLD_SHA")
  code=$(curl -sS --max-time 120 -o "$resp" -w '%{http_code}' "${args[@]}" \
    "$(api_url "/contents/$PATH_IN_REPO")") || code=000
  error_message "$resp"
  case "$code" in
    200|201) echo "gitee raw: updated ($method)";;
    *) fail "PUT/POST contents HTTP $code";;
  esac
}

cmd_raw_delete() {
  [ -n "$PATH_IN_REPO" ] && [ -n "$OLD_SHA" ] && [ -n "$MESSAGE" ] || fail "--path/--sha/--message are required"
  need_token
  local resp="$TMP/raw-del.json" code
  code=$(curl -sS --max-time 120 -o "$resp" -w '%{http_code}' -X DELETE \
    --data-urlencode "access_token=$GITEE_TOKEN" \
    --data-urlencode "sha=$OLD_SHA" \
    --data-urlencode "message=$MESSAGE" \
    --data-urlencode "branch=$GITEE_BRANCH" \
    "$(api_url "/contents/$PATH_IN_REPO")") || code=000
  error_message "$resp"
  case "$code" in
    200|204) echo "gitee raw: deleted";;
    *) fail "DELETE contents HTTP $code";;
  esac
}

case "$COMMAND" in
  ensure-release) cmd_ensure_release;;
  upload-asset) cmd_upload_asset;;
  verify-asset) cmd_verify_asset;;
  delete-asset) cmd_delete_asset;;
  release-state) cmd_release_state;;
  raw-get) cmd_raw_get;;
  raw-put) cmd_raw_put;;
  raw-delete) cmd_raw_delete;;
  *) echo "unknown command: $COMMAND" >&2; usage >&2; exit 2;;
esac
