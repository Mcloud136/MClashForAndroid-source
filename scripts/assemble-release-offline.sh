#!/usr/bin/env bash
# 离线签名机：用已校验的 core/panel 产物 + 离线 keystore 组装 release APK。
# M6.0 只要求脚本存在/前置校验可跑；本脚本不会在共享主机/CI 执行。
set -euo pipefail
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE_DIR="${ROOT_DIR}/core-android/src/main/jniLibs"
PANEL_DIR="${ROOT_DIR}/core-android/src/main/jniLibs"
KEYSTORE_PROPS="${ROOT_DIR}/keystore.properties"
OUT_DIR="${ROOT_DIR}/app/build/outputs/apk/release"
NDK="${ANDROID_NDK_HOME:-}"
MODE=preflight
ALLOW_SHARED_HOST=0
EXPECTED_CERT=""
PANEL_STAMP=""

usage() {
  cat <<'EOF'
Usage:
  assemble-release-offline.sh [--preflight|--dry-run|--run] [options]
  assemble-release-offline.sh --help

Options:
  --core-dir DIR        libmclash_core.so 双 ABI 目录（默认 core-android/src/main/jniLibs）
  --panel-dir DIR       libmclash_panel.so 双 ABI 目录（默认同 core）
  --keystore-props FILE 离线 keystore.properties（仅离线签名机；不打印内容）
  --out-dir DIR         APK 输出目录（默认 app/build/outputs/apk/release）
  --ndk DIR             LLVM readelf/nm 所在 NDK（默认 ANDROID_NDK_HOME）
  --expected-cert-sha256 HEX  可选：要求 release 证书 SHA-256 匹配
  --panel-stamp FILE   已发布 panel stamp；组装前严格比对双 ABI/stamp（外部复验）
  --preflight           仅校验输入/工具/产物（默认）
  --dry-run             只打印计划，不读取任何 secret，不执行 Gradle
  --run                 执行 release 组装 + scripts/release-check.sh
  --allow-shared-host   仅受控主机显式允许 CI/共享主机标识（默认拒绝）

Security:
  - 本脚本不得在共享主机/CI 运行；签名材料只在离线签名机；
  - keystore.properties 仅在 --run 时由 Gradle 读取；脚本不输出其内容；
  - 外部 props 复制到仓库根目录时使用 600 权限并由 trap 恢复/删除；
  - panel 构建 secret 不在本脚本处理。

Exit: 0 通过；2 参数；3 前置缺失；4 构建/校验失败。
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0;;
    --preflight) MODE=preflight; shift;;
    --dry-run) MODE=dryrun; shift;;
    --run) MODE=run; shift;;
    --allow-shared-host) ALLOW_SHARED_HOST=1; shift;;
    --core-dir) [ $# -ge 2 ] || { echo "missing --core-dir" >&2; exit 2; }; CORE_DIR=$2; shift 2;;
    --panel-dir) [ $# -ge 2 ] || { echo "missing --panel-dir" >&2; exit 2; }; PANEL_DIR=$2; shift 2;;
    --keystore-props) [ $# -ge 2 ] || { echo "missing --keystore-props" >&2; exit 2; }; KEYSTORE_PROPS=$2; shift 2;;
    --out-dir) [ $# -ge 2 ] || { echo "missing --out-dir" >&2; exit 2; }; OUT_DIR=$2; shift 2;;
    --ndk) [ $# -ge 2 ] || { echo "missing --ndk" >&2; exit 2; }; NDK=$2; shift 2;;
    --expected-cert-sha256) [ $# -ge 2 ] || { echo "missing --expected-cert-sha256" >&2; exit 2; }; EXPECTED_CERT=$2; shift 2;;
    --panel-stamp) [ $# -ge 2 ] || { echo "missing --panel-stamp" >&2; exit 2; }; PANEL_STAMP=$2; shift 2;;
    *) echo "unknown arg $1" >&2; usage >&2; exit 2;;
  esac
done

if [ "$MODE" = dryrun ]; then
  echo "dry-run: core=$CORE_DIR"
  echo "dry-run: panel=$PANEL_DIR"
  echo "dry-run: keystore-props=$KEYSTORE_PROPS (content not read)"
  echo "dry-run: verify panel dual ABI/16KB/symbols"
  echo "dry-run: panel-stamp=${PANEL_STAMP:-<none>} (strict stamp compare)"
  echo "dry-run: copy core+panel artifacts into Gradle JNI source dir (temporary backup)"
  echo "dry-run: copy offline keystore.properties to repo root (600, trap restore)"
  echo "dry-run: ./gradlew :app:assembleRelease"
  echo "dry-run: scripts/release-check.sh ${EXPECTED_CERT:+--expected-cert-sha256 <pinned> }<apk>"
  echo "dry-run: no secret read, no build executed"
  exit 0
fi

if [ -d "$CORE_DIR" ]; then CORE_DIR=$(cd "$CORE_DIR" && pwd); fi
if [ -d "$PANEL_DIR" ]; then PANEL_DIR=$(cd "$PANEL_DIR" && pwd); fi
if [ -f "$KEYSTORE_PROPS" ]; then
  KEYSTORE_PROPS="$(cd "$(dirname "$KEYSTORE_PROPS")" && pwd)/$(basename "$KEYSTORE_PROPS")"
fi
if [ -n "$PANEL_STAMP" ] && [ -f "$PANEL_STAMP" ]; then
  PANEL_STAMP="$(cd "$(dirname "$PANEL_STAMP")" && pwd)/$(basename "$PANEL_STAMP")"
fi

fail() { echo "offline assembly preflight: FAIL: $*" >&2; exit 3; }

if [ -n "${CI:-}" ] || [ -n "${SOPS_HOST:-}" ] || [ -n "${MCLASH_SOPS:-}" ]; then
  [ "$ALLOW_SHARED_HOST" = 1 ] || fail "CI/shared host detected; use the offline signing host (or explicit --allow-shared-host)"
fi

for abi in x86_64 arm64-v8a; do
  [ -s "$CORE_DIR/$abi/libmclash_core.so" ] || fail "missing core artifact: $CORE_DIR/$abi/libmclash_core.so"
  [ -s "$PANEL_DIR/$abi/libmclash_panel.so" ] || fail "missing panel artifact: $PANEL_DIR/$abi/libmclash_panel.so"
done
[ -f "$KEYSTORE_PROPS" ] || fail "offline keystore.properties missing (not read)"
if [ -n "$PANEL_STAMP" ]; then
  [ -f "$PANEL_STAMP" ] || fail "panel stamp missing: $PANEL_STAMP"
fi
[ -x "$ROOT_DIR/gradlew" ] || fail "gradlew missing"
[ -f "$ROOT_DIR/scripts/release-check.sh" ] || fail "release-check.sh missing"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum missing"

echo "== panel artifact verify =="
VERIFY_ARGS=(--dir "$PANEL_DIR")
if [ -n "$NDK" ]; then
  VERIFY_ARGS+=(--ndk "$NDK")
fi
if [ -n "$PANEL_STAMP" ]; then
  VERIFY_ARGS+=(--stamp "$PANEL_STAMP")
fi
bash "$ROOT_DIR/scripts/verify-panel-artifact.sh" "${VERIFY_ARGS[@]}"

if [ "$MODE" = preflight ]; then
  echo "offline assembly preflight: OK (build not executed; use --run on offline signing host)"
  exit 0
fi

CORE_LIB_DIR="${ROOT_DIR}/core-android/src/main/jniLibs"
mkdir -p "$CORE_LIB_DIR"
CORE_ABS=$(cd "$CORE_DIR" && pwd)
PANEL_ABS=$(cd "$PANEL_DIR" && pwd)
DEST_ABS=$(cd "$CORE_LIB_DIR" && pwd)
COPY_CORE=1
COPY_PANEL=1
[ "$CORE_ABS" = "$DEST_ABS" ] && COPY_CORE=0
[ "$PANEL_ABS" = "$DEST_ABS" ] && COPY_PANEL=0
BACKUP="$(mktemp -d)"
COPIED_PROPS=0
PROPS_BACKUP=""
cleanup() {
  for abi in x86_64 arm64-v8a; do
    if [ "$COPY_CORE" = 1 ]; then
      if [ -f "$BACKUP/$abi/libmclash_core.so" ]; then
        cp -p "$BACKUP/$abi/libmclash_core.so" "$CORE_LIB_DIR/$abi/libmclash_core.so"
      else
        rm -f "$CORE_LIB_DIR/$abi/libmclash_core.so"
      fi
    fi
    if [ "$COPY_PANEL" = 1 ]; then
      if [ -f "$BACKUP/$abi/libmclash_panel.so" ]; then
        cp -p "$BACKUP/$abi/libmclash_panel.so" "$CORE_LIB_DIR/$abi/libmclash_panel.so"
      else
        rm -f "$CORE_LIB_DIR/$abi/libmclash_panel.so"
      fi
    fi
  done
  if [ "$COPIED_PROPS" = 1 ]; then
    rm -f "$ROOT_DIR/keystore.properties"
    if [ -n "$PROPS_BACKUP" ] && [ -f "$PROPS_BACKUP" ]; then
      cp -p "$PROPS_BACKUP" "$ROOT_DIR/keystore.properties"
    fi
  fi
  rm -rf "$BACKUP"
}
trap cleanup EXIT

for abi in x86_64 arm64-v8a; do
  mkdir -p "$CORE_LIB_DIR/$abi" "$BACKUP/$abi"
  for name in libmclash_core.so libmclash_panel.so; do
    [ ! -f "$CORE_LIB_DIR/$abi/$name" ] || cp -p "$CORE_LIB_DIR/$abi/$name" "$BACKUP/$abi/$name"
  done
  if [ "$COPY_CORE" = 1 ]; then
    cp -p "$CORE_DIR/$abi/libmclash_core.so" "$CORE_LIB_DIR/$abi/libmclash_core.so"
  fi
  if [ "$COPY_PANEL" = 1 ]; then
    cp -p "$PANEL_DIR/$abi/libmclash_panel.so" "$CORE_LIB_DIR/$abi/libmclash_panel.so"
  fi
done

if [ "$(cd "$(dirname "$KEYSTORE_PROPS")" && pwd)/$(basename "$KEYSTORE_PROPS")" != "$ROOT_DIR/keystore.properties" ]; then
  [ ! -f "$ROOT_DIR/keystore.properties" ] || {
    PROPS_BACKUP="$BACKUP/keystore.properties"
    cp -p "$ROOT_DIR/keystore.properties" "$PROPS_BACKUP"
  }
  COPIED_PROPS=1
  install -m 600 "$KEYSTORE_PROPS" "$ROOT_DIR/keystore.properties"
fi

mkdir -p "$OUT_DIR"
echo "== assembleRelease =="
(cd "$ROOT_DIR" && ./gradlew :app:assembleRelease --console=plain)

APK="$OUT_DIR/app-release.apk"
[ -f "$APK" ] || { echo "APK not produced: $APK" >&2; exit 4; }
echo "== release-check =="
set +e
RC_ARGS=()
if [ -n "$EXPECTED_CERT" ]; then
  RC_ARGS+=(--expected-cert-sha256 "$EXPECTED_CERT")
fi
RC_ARGS+=("$APK")
CHECK_OUT=$(bash "$ROOT_DIR/scripts/release-check.sh" "${RC_ARGS[@]}" 2>&1)
CHECK_RC=$?
set -e
printf '%s\n' "$CHECK_OUT"
if [ "$CHECK_RC" -ne 0 ]; then
  echo "release-check failed (exit=$CHECK_RC)" >&2
  exit 4
fi
for evidence in 'zipalign 16KB: OK' 'ELF 16KB: OK' 'signature: OK' 'certificate-sha256:' 'ABI: x86_64 libs=' 'ABI: arm64-v8a libs='; do
  printf '%s\n' "$CHECK_OUT" | grep -Fq "$evidence" || {
    echo "release-check missing evidence: $evidence" >&2
    exit 4
  }
done
echo "offline assemble: OK"
