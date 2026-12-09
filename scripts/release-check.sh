#!/usr/bin/env bash
# 发布前 fail-closed 校验：16KB（zipalign + 所有 ELF LOAD 段）、ABI 证据、签名、SHA-256。
# 缺工具/缺 ABI/缺签名/任一段不对齐均非零退出，不打印 SKIP。
set -euo pipefail

usage() {
  echo "usage: release-check.sh [--expected-cert-sha256 HEX] <apk>"
  echo "       release-check.sh --dry-run-static <apk>   # dry-run only: static checks, unsigned"
  echo "fail-closed: zipalign 16KB, all ELF LOAD align, both ABIs,"
  echo "  libmclash_core.so + libmclash_panel.so + libmclash_update.so, apksigner, sha256"
  echo "  --expected-cert-sha256: optional pinned signer digest (recorded even if omitted)"
  echo "  --dry-run-static: CI workflow_dispatch only; skips apksigner/cert pin, never for release"
}

EXPECTED_CERT=""
APK=""
DRY_RUN_STATIC=0
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0;;
    --expected-cert-sha256) [ $# -ge 2 ] || { echo "missing value for --expected-cert-sha256" >&2; exit 2; }; EXPECTED_CERT=$2; shift 2;;
    --dry-run-static) DRY_RUN_STATIC=1; shift;;
    --) shift; break;;
    -*) echo "unknown arg $1" >&2; usage >&2; exit 2;;
    *) [ -z "$APK" ] || { echo "unexpected arg $1" >&2; exit 2; }; APK=$1; shift;;
  esac
done
[ -n "$APK" ] || { usage >&2; exit 2; }
[ -f "$APK" ] || { echo "APK not found: $APK" >&2; exit 2; }
if [ "$DRY_RUN_STATIC" = 1 ] && [ -n "$EXPECTED_CERT" ]; then
  echo "--dry-run-static cannot be combined with --expected-cert-sha256" >&2
  exit 2
fi

fail_missing() {
  echo "release-check: MISSING: $*" >&2
  exit 3
}

fail_verify() {
  echo "release-check: FAIL: $*" >&2
  exit 4
}

SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
[ -n "$SDK" ] || fail_missing "ANDROID_HOME/ANDROID_SDK_ROOT (build-tools)"
BT=$(ls -d "$SDK"/build-tools/* 2>/dev/null | sort -V | tail -1 || true)
[ -n "$BT" ] || fail_missing "Android build-tools under $SDK"

if [ -x "$BT/zipalign" ]; then
  ZA="$BT/zipalign"
elif [ -f "$BT/zipalign.exe" ]; then
  ZA="$BT/zipalign.exe"
else
  fail_missing "zipalign (install build-tools)"
fi

if [ -x "$BT/apksigner" ]; then
  AS="$BT/apksigner"
elif [ -f "$BT/apksigner.bat" ]; then
  AS="$BT/apksigner.bat"
else
  fail_missing "apksigner (install build-tools)"
fi

command -v unzip >/dev/null 2>&1 || fail_missing "unzip"
command -v sha256sum >/dev/null 2>&1 || fail_missing "sha256sum"

READELF=${READELF:-}
if [ -z "$READELF" ] && [ -n "${ANDROID_NDK_HOME:-}" ] && [ -d "$ANDROID_NDK_HOME" ]; then
  READELF=$(find "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt" -type f \
    \( -name llvm-readelf -o -name llvm-readelf.exe \) 2>/dev/null | head -1)
fi
if [ -z "$READELF" ]; then
  READELF=$(command -v llvm-readelf || true)
fi
if [ -z "$READELF" ]; then
  READELF=$(command -v readelf || true)
fi
[ -n "$READELF" ] && [ -x "$READELF" ] || fail_missing "llvm-readelf/readelf (set READELF or ANDROID_NDK_HOME)"

TMP=$(mktemp -d)
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

"$ZA" -c -P 16 -v 4 "$APK" >/dev/null || fail_verify "zipalign 16KB check failed"
echo "zipalign 16KB: OK"

unzip -q "$APK" 'lib/*/*.so' -d "$TMP" || fail_verify "APK has no lib/*/*.so payload"
for abi in x86_64 arm64-v8a; do
  n=$(find "$TMP/lib/$abi" -type f -name '*.so' 2>/dev/null | wc -l || true)
  [ "$n" -gt 0 ] || fail_verify "missing ABI evidence: lib/$abi/*.so"
  for lib in libmclash_core.so libmclash_panel.so libmclash_update.so; do
    [ -s "$TMP/lib/$abi/$lib" ] || fail_verify "missing required library: lib/$abi/$lib"
  done
  echo "ABI: $abi libs=$n required=core,panel,update"
done

while IFS= read -r so; do
  [ -n "$so" ] || continue
  aligns=$("$READELF" -lW "$so" | awk '/^[[:space:]]*LOAD/{print $NF}')
  [ -n "$aligns" ] || fail_verify "no LOAD segments: $so"
  while read -r align; do
    [ "$align" = "0x4000" ] || fail_verify "ELF LOAD align $align != 0x4000: $so"
  done <<< "$aligns"
done < <(find "$TMP/lib" -type f -name '*.so' | sort)
echo "ELF 16KB: OK"

if [ "$DRY_RUN_STATIC" = 1 ]; then
  # workflow_dispatch dry-run：无 release 签名/证书 pin，仅验证静态门禁；
  # 明确标注不是发布门禁，且禁止与 --expected-cert-sha256 同时使用。
  echo "signature: DRY-RUN-UNSIGNED (not a release gate)"
  sha256sum "$APK" | awk '{print "sha256:", $1}'
  exit 0
fi

if ! "$AS" verify --print-certs "$APK" >"$TMP/sign.txt" 2>&1; then
  cat "$TMP/sign.txt" >&2
  fail_verify "apksigner verify failed (unsigned/invalid)"
fi
DIGEST=$(sed -n 's/^.*certificate SHA-256 digest:[[:space:]]*//p' "$TMP/sign.txt" | head -1 | tr -d '')
DIGEST=$(printf '%s' "$DIGEST" | tr 'A-F' 'a-f' | tr -d ': ')
[ -n "$DIGEST" ] || {
  cat "$TMP/sign.txt" >&2
  fail_verify "apksigner produced no signer certificate evidence"
}
echo "certificate-sha256: $DIGEST"
if [ -n "$EXPECTED_CERT" ]; then
  EXPECTED=$(printf '%s' "$EXPECTED_CERT" | tr 'A-F' 'a-f' | tr -d ': ')
  [ "$EXPECTED" = "$DIGEST" ] || fail_verify "certificate SHA-256 mismatch (expected=$EXPECTED actual=$DIGEST)"
fi
echo "signature: OK"

sha256sum "$APK" | awk '{print "sha256:", $1}'
