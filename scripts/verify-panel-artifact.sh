#!/usr/bin/env bash
# 校验 panel JNI 双 ABI、16KB ELF、符号、无 debug 符号和可选 stamp/hash。
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  verify-panel-artifact.sh (--dir DIR | --apk APK) [--stamp FILE] [--stamp-out FILE] [--ndk DIR]
  verify-panel-artifact.sh --help

Artifacts:
  --dir DIR      expects DIR/{x86_64,arm64-v8a}/libmclash_panel.so
  --apk APK      extracts lib/{x86_64,arm64-v8a}/libmclash_panel.so from APK
  --stamp FILE   compare ABI/SHA-256 entries:
                   # panel-stamp-v1
                   x86_64 <sha256>
                   arm64-v8a <sha256>
  --stamp-out    write the same stamp format after successful verification.

Checks:
  - both ABI files exist and are non-empty;
  - every ELF LOAD segment alignment is 0x4000 (16KB);
  - four PanelNative JNI symbols exist;
  - DebugMetrics/debug-only symbols and .debug_* sections are absent;
  - stamp hashes match when --stamp is provided.

Exit: 0 pass; 2 usage; 3 missing artifact/tool; 4 verification failure.
EOF
}

DIR=""
APK=""
STAMP=""
STAMP_OUT=""
NDK="${ANDROID_NDK_HOME:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0;;
    --dir) [ $# -ge 2 ] || { echo "missing value for --dir" >&2; exit 2; }; DIR=$2; shift 2;;
    --apk) [ $# -ge 2 ] || { echo "missing value for --apk" >&2; exit 2; }; APK=$2; shift 2;;
    --stamp) [ $# -ge 2 ] || { echo "missing value for --stamp" >&2; exit 2; }; STAMP=$2; shift 2;;
    --stamp-out) [ $# -ge 2 ] || { echo "missing value for --stamp-out" >&2; exit 2; }; STAMP_OUT=$2; shift 2;;
    --ndk) [ $# -ge 2 ] || { echo "missing value for --ndk" >&2; exit 2; }; NDK=$2; shift 2;;
    *) echo "unknown arg $1" >&2; usage >&2; exit 2;;
  esac
done

[ -n "$DIR" ] || [ -n "$APK" ] || { usage >&2; exit 2; }
[ -z "$DIR" ] || [ -z "$APK" ] || { echo "use only one of --dir/--apk" >&2; exit 2; }

find_tool() {
  local name=$1
  if command -v "$name" >/dev/null 2>&1; then
    command -v "$name"
    return 0
  fi
  if [ -n "$NDK" ] && [ -d "$NDK" ]; then
    find "$NDK/toolchains/llvm/prebuilt" -type f \
      \( -name "$name" -o -name "$name.exe" \) 2>/dev/null | head -1
  fi
}

READELF=$(find_tool llvm-readelf)
[ -n "$READELF" ] || READELF=$(find_tool readelf)
NM=$(find_tool llvm-nm)
[ -n "$NM" ] || NM=$(find_tool nm)
[ -n "$READELF" ] || { echo "llvm-readelf/readelf not found (set --ndk)" >&2; exit 3; }
[ -n "$NM" ] || { echo "llvm-nm/nm not found (set --ndk)" >&2; exit 3; }
command -v sha256sum >/dev/null 2>&1 || { echo "sha256sum not found" >&2; exit 3; }

TMP=""
cleanup() {
  if [ -n "$TMP" ]; then rm -rf "$TMP"; fi
}
trap cleanup EXIT

if [ -n "$APK" ]; then
  [ -f "$APK" ] || { echo "APK not found: $APK" >&2; exit 3; }
  command -v unzip >/dev/null 2>&1 || { echo "unzip not found" >&2; exit 3; }
  TMP=$(mktemp -d)
  unzip -q "$APK" 'lib/x86_64/libmclash_panel.so' 'lib/arm64-v8a/libmclash_panel.so' -d "$TMP" 2>/dev/null || {
    echo "APK lacks panel libraries in both ABIs" >&2
    exit 3
  }
  BASE="$TMP/lib"
else
  [ -d "$DIR" ] || { echo "artifact dir not found: $DIR" >&2; exit 3; }
  BASE=$DIR
fi

declare -A HASHES=()
for abi in x86_64 arm64-v8a; do
  so="$BASE/$abi/libmclash_panel.so"
  [ -s "$so" ] || { echo "missing/non-empty panel artifact: $so" >&2; exit 3; }

  aligns=$("$READELF" -lW "$so" | awk '/^[[:space:]]*LOAD/{print $NF}')
  [ -n "$aligns" ] || { echo "no LOAD segments: $so" >&2; exit 4; }
  while read -r align; do
    [ "$align" = "0x4000" ] || {
      echo "ELF LOAD align $align != 0x4000: $so" >&2
      exit 4
    }
  done <<< "$aligns"

  if "$READELF" -S "$so" | grep -q '\.debug_'; then
    echo "debug sections present: $so" >&2
    exit 4
  fi

  syms=$("$NM" -D "$so" 2>/dev/null || "$NM" -g "$so")
  for symbol in nativeLogin nativeSubscribe nativeAccount nativeLogout; do
    printf '%s\n' "$syms" | grep -q "Java_cn_mcloud_mclash_core_PanelNative_${symbol}$" || {
      echo "missing JNI symbol $symbol: $so" >&2
      exit 4
    }
  done
  if printf '%s\n' "$syms" | grep -qE 'DebugMetrics|DebugCmd|DEBUG_METRICS'; then
    echo "debug-only symbols present: $so" >&2
    exit 4
  fi

  HASHES[$abi]=$(sha256sum "$so" | awk '{print $1}')
  echo "panel $abi: sha256=${HASHES[$abi]} align=0x4000 symbols=ok debug=absent"
done

if [ -n "$STAMP" ]; then
  [ -f "$STAMP" ] || { echo "stamp not found: $STAMP" >&2; exit 3; }
  checked=0
  while read -r abi hash; do
    case "$abi" in ""|\#*) continue;; esac
    [ -n "${HASHES[$abi]:-}" ] || { echo "stamp has unknown ABI: $abi" >&2; exit 4; }
    [ "${HASHES[$abi]}" = "$hash" ] || {
      echo "stamp mismatch for $abi: expected=$hash actual=${HASHES[$abi]}" >&2
      exit 4
    }
    checked=$((checked+1))
  done < "$STAMP"
  [ "$checked" -eq 2 ] || { echo "stamp must contain both ABIs" >&2; exit 4; }
  echo "panel stamp: OK ($STAMP)"
fi

if [ -n "$STAMP_OUT" ]; then
  mkdir -p "$(dirname "$STAMP_OUT")"
  {
    echo "# panel-stamp-v1"
    echo "x86_64 ${HASHES[x86_64]}"
    echo "arm64-v8a ${HASHES[arm64-v8a]}"
  } > "$STAMP_OUT"
  echo "panel stamp written: $STAMP_OUT"
fi

echo "panel verify: OK"
