#!/usr/bin/env bash
# 校验签名清单与 APK 逐字段相等：package/version/versionCode/minSdk/ABI 集合/sha256/size。
# 清单先经 mclash-update-sign verify（Ed25519 + schema/package/URL/keyId），再与 APK badging 比对。
# 退出：0 通过；2 用法；3 缺工具/文件；4 不一致。
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  manifest-apk-check.sh --manifest FILE --apk FILE --tool PATH [--public-key-hex HEX]
                        [--expect-version V] [--expect-version-code N]
Env:
  UPDATE_PUBLIC_KEY_HEX  public key used when --public-key-hex is omitted
  PYTHON                 python interpreter (default: python3)
  AAPT2                  aapt2 path (default: newest under ANDROID_HOME/build-tools)
Checks: Ed25519 manifest verification, then APK badging equality for
  package, versionName, versionCode, minSdk, native-code ABI set;
  plus file sha256/size equality with the signed manifest.
EOF
}

MANIFEST=""
APK=""
TOOL=""
PUBKEY="${UPDATE_PUBLIC_KEY_HEX:-}"
EXPECT_VERSION=""
EXPECT_CODE=""
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0;;
    --manifest) [ $# -ge 2 ] || { echo "missing value for --manifest" >&2; exit 2; }; MANIFEST=$2; shift 2;;
    --apk) [ $# -ge 2 ] || { echo "missing value for --apk" >&2; exit 2; }; APK=$2; shift 2;;
    --tool) [ $# -ge 2 ] || { echo "missing value for --tool" >&2; exit 2; }; TOOL=$2; shift 2;;
    --public-key-hex) [ $# -ge 2 ] || { echo "missing value for --public-key-hex" >&2; exit 2; }; PUBKEY=$2; shift 2;;
    --expect-version) [ $# -ge 2 ] || { echo "missing value for --expect-version" >&2; exit 2; }; EXPECT_VERSION=$2; shift 2;;
    --expect-version-code) [ $# -ge 2 ] || { echo "missing value for --expect-version-code" >&2; exit 2; }; EXPECT_CODE=$2; shift 2;;
    *) echo "unknown arg $1" >&2; usage >&2; exit 2;;
  esac
done
[ -n "$MANIFEST" ] && [ -n "$APK" ] && [ -n "$TOOL" ] || { usage >&2; exit 2; }
[ -f "$MANIFEST" ] || { echo "manifest not found: $MANIFEST" >&2; exit 3; }
[ -f "$APK" ] || { echo "apk not found: $APK" >&2; exit 3; }
[ -x "$TOOL" ] || { echo "sign tool not executable: $TOOL" >&2; exit 3; }
[ -n "$PUBKEY" ] || { echo "public key missing (--public-key-hex or UPDATE_PUBLIC_KEY_HEX)" >&2; exit 3; }

PYTHON=${PYTHON:-python3}
command -v "$PYTHON" >/dev/null 2>&1 || { echo "python not found: $PYTHON" >&2; exit 3; }

fail() { echo "manifest-apk-check: FAIL: $*" >&2; exit 4; }

# 1) 清单验签（唯一事实源：mclash-update-verify）。
"$TOOL" verify --manifest "$MANIFEST" --public-key-hex "$PUBKEY" >/dev/null

# 2) APK 身份。
if [ -z "${AAPT2:-}" ]; then
  for sdk in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}"; do
    [ -n "$sdk" ] || continue
    candidate=$(ls -d "$sdk"/build-tools/*/aapt2 2>/dev/null | sort -V | tail -1 || true)
    [ -n "$candidate" ] && [ -x "$candidate" ] && { AAPT2=$candidate; break; }
  done
fi
[ -n "${AAPT2:-}" ] && [ -x "$AAPT2" ] || { echo "aapt2 not found (set AAPT2 or ANDROID_HOME)" >&2; exit 3; }

BADGING=$("$AAPT2" dump badging "$APK" 2>/dev/null | tr -d '\r') || fail "aapt2 dump badging failed"
APK_PACKAGE=$(printf '%s\n' "$BADGING" | sed -n "s/^package: name='\([^']*\)'.*/\1/p" | head -1)
APK_VERSION_CODE=$(printf '%s\n' "$BADGING" | sed -n "s/^package:.* versionCode='\([0-9]*\)'.*/\1/p" | head -1)
APK_VERSION_NAME=$(printf '%s\n' "$BADGING" | sed -n "s/^package:.* versionName='\([^']*\)'.*/\1/p" | head -1)
APK_MIN_SDK=$(printf '%s\n' "$BADGING" | sed -n "s/^sdkVersion:'\([0-9]*\)'.*/\1/p" | head -1)
if [ -z "$APK_MIN_SDK" ]; then
  # aapt2 新版本输出 minSdkVersion:'N'（旧版为 sdkVersion:'N'）。
  APK_MIN_SDK=$(printf '%s\n' "$BADGING" | sed -n "s/^minSdkVersion:'\([0-9]*\)'.*/\1/p" | head -1)
fi
APK_ABIS=$(printf '%s\n' "$BADGING" | sed -n "s/^native-code: \(.*\)$/\1/p" | tr -d "'" | tr ' ' '\n' | sed '/^$/d' | sort | paste -sd, -)
[ -n "$APK_PACKAGE" ] && [ -n "$APK_VERSION_CODE" ] && [ -n "$APK_VERSION_NAME" ] && [ -n "$APK_MIN_SDK" ] || fail "badging 字段缺失"
[ -n "$APK_ABIS" ] || fail "APK 无 native-code ABI"

# 3) 清单字段（受验签保护）。
mapfile -t M < <("$PYTHON" - "$MANIFEST" <<'PY' 2>/dev/null
import json
import sys

sys.stdout.reconfigure(newline=chr(10))
with open(sys.argv[1], encoding="utf-8") as handle:
    manifest = json.load(handle)
print(manifest["package"])
print(manifest["version"])
print(manifest["versionCode"])
print(manifest["minSdk"])
print(",".join(sorted(manifest["abi"])))
print(manifest["sha256"])
print(manifest["size"])
PY
)
[ "${#M[@]}" -eq 7 ] || fail "manifest 字段解析失败"
M_PACKAGE=${M[0]}
M_VERSION=${M[1]}
M_CODE=${M[2]}
M_MINSDK=${M[3]}
M_ABIS=${M[4]}
M_SHA=${M[5]}
M_SIZE=${M[6]}

# 4) 逐字段相等（fail-closed）。
[ "$APK_PACKAGE" = "$M_PACKAGE" ] || fail "package mismatch: apk=$APK_PACKAGE manifest=$M_PACKAGE"
[ "$APK_VERSION_CODE" = "$M_CODE" ] || fail "versionCode mismatch: apk=$APK_VERSION_CODE manifest=$M_CODE"
[ "$APK_VERSION_NAME" = "$M_VERSION" ] || fail "versionName mismatch: apk=$APK_VERSION_NAME manifest=$M_VERSION"
[ "$APK_MIN_SDK" = "$M_MINSDK" ] || fail "minSdk mismatch: apk=$APK_MIN_SDK manifest=$M_MINSDK"
[ "$APK_ABIS" = "$M_ABIS" ] || fail "ABI set mismatch: apk=$APK_ABIS manifest=$M_ABIS"
if [ -n "$EXPECT_VERSION" ] && [ "$M_VERSION" != "$EXPECT_VERSION" ]; then
  fail "expected version $EXPECT_VERSION, manifest=$M_VERSION"
fi
if [ -n "$EXPECT_CODE" ] && [ "$M_CODE" != "$EXPECT_CODE" ]; then
  fail "expected versionCode $EXPECT_CODE, manifest=$M_CODE"
fi

ACTUAL_SHA=$(sha256sum "$APK" | awk '{print $1}')
ACTUAL_SIZE=$(stat -c '%s' "$APK")
[ "$ACTUAL_SHA" = "$M_SHA" ] || fail "sha256 mismatch: apk=$ACTUAL_SHA manifest=$M_SHA"
[ "$ACTUAL_SIZE" = "$M_SIZE" ] || fail "size mismatch: apk=$ACTUAL_SIZE manifest=$M_SIZE"

echo "manifest-apk-check: OK package=$M_PACKAGE version=$M_VERSION versionCode=$M_CODE minSdk=$M_MINSDK abi=$M_ABIS sha256=$M_SHA size=$M_SIZE"
