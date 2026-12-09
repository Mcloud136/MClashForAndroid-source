#!/usr/bin/env bash
# 受控 secret 构建机专用：构建 mclash-panel-jni 双 ABI，并生成 hash/stamp。
# 本脚本不打印、不复制 secret 到产物；临时注入的 sec-password.txt 由 trap 清理。
set -euo pipefail
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST_SECRET="${ROOT_DIR}/rust/client-panel/sec-password.txt"
OUT_DIR="${ROOT_DIR}/core-android/src/main/jniLibs"
STAMP="${ROOT_DIR}/core-android/build/panel-stamp.txt"
MODE=preflight
SECRET_FILE="${PANEL_SECRET_FILE:-}"
ALLOW_SHARED_HOST=0
BUILD_CORE=0

usage() {
  cat <<'EOF'
Usage:
  build-panel-android.sh [--preflight|--build] [--secret-file PATH]
                         [--out-dir DIR] [--stamp FILE] [--ndk DIR]
                         [--allow-shared-host] [--build-core]

Purpose:
  在受控 secret 构建机构建 libmclash_panel.so（x86_64 + arm64-v8a），
  生成 core-android/build/panel-stamp.txt（ABI + SHA-256）。不在共享主机/CI 运行。

Security:
  - secret 文件必须在仓库外，且为普通文件（非 symlink）、权限 600、属主为当前用户；
  - 临时写入 rust/client-panel/sec-password.txt，trap 在退出时删除；
  - 不输出 secret 内容，不把 secret 写入日志、stamp 或输出目录；
  - 若目标 secret 文件已存在则拒绝覆盖；
  - 检测 CI/共享主机标识默认拒绝；仅受控主机可显式 --allow-shared-host。

Requirements:
  ANDROID_NDK_HOME / --ndk 指向 NDK r30；cargo + cargo-ndk；panel 源码。
  --preflight 只做前置校验；--build 才执行双 ABI 构建。
  --build-core：在 secret 生命周期内先构建 libmclash_core.so（W4 CI 用；core 依赖 client-panel）。

Exit:
  0 通过；2 参数/校验失败；3 缺少 secret/NDK/toolchain；4 构建或产物校验失败。
EOF
}

NDK="${ANDROID_NDK_HOME:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --preflight)
      MODE=preflight
      shift
      ;;
    --build)
      MODE=build
      shift
      ;;
    --secret-file)
      [ $# -ge 2 ] || { echo "missing value for --secret-file" >&2; exit 2; }
      SECRET_FILE=$2
      shift 2
      ;;
    --out-dir)
      [ $# -ge 2 ] || { echo "missing value for --out-dir" >&2; exit 2; }
      OUT_DIR=$2
      shift 2
      ;;
    --stamp)
      [ $# -ge 2 ] || { echo "missing value for --stamp" >&2; exit 2; }
      STAMP=$2
      shift 2
      ;;
    --ndk)
      [ $# -ge 2 ] || { echo "missing value for --ndk" >&2; exit 2; }
      NDK=$2
      shift 2
      ;;
    --allow-shared-host)
      ALLOW_SHARED_HOST=1
      shift
      ;;
    --build-core)
      BUILD_CORE=1
      shift
      ;;
    *)
      echo "unknown arg $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

fail_preflight() {
  echo "panel preflight: FAIL: $*" >&2
  exit 3
}

[ -n "$NDK" ] || fail_preflight "ANDROID_NDK_HOME / --ndk is required"
[ -d "$NDK" ] || fail_preflight "NDK directory not found: $NDK"
command -v cargo >/dev/null 2>&1 || fail_preflight "cargo not found"
cargo ndk --version >/dev/null 2>&1 || fail_preflight "cargo-ndk not installed"
[ -f "${ROOT_DIR}/rust/panel-jni/Cargo.toml" ] || fail_preflight "panel JNI crate missing"

if [ -n "${CI:-}" ] || [ -n "${SOPS_HOST:-}" ] || [ -n "${MCLASH_SOPS:-}" ]; then
  [ "$ALLOW_SHARED_HOST" = 1 ] || fail_preflight "CI/shared host detected; use a controlled secret host (or explicit --allow-shared-host)"
fi

[ -n "$SECRET_FILE" ] || fail_preflight "PANEL_SECRET_FILE / --secret-file is required (outside repo, not read)"
[ -L "$SECRET_FILE" ] && fail_preflight "secret must not be a symlink: $SECRET_FILE"
[ -f "$SECRET_FILE" ] || fail_preflight "secret file not found: $SECRET_FILE"
[ -s "$SECRET_FILE" ] || fail_preflight "secret file is empty: $SECRET_FILE"
SECRET_ABS="$(cd "$(dirname "$SECRET_FILE")" && pwd)/$(basename "$SECRET_FILE")"
case "$SECRET_ABS" in
  "$ROOT_DIR"/*) fail_preflight "secret must be outside the repository: $SECRET_FILE" ;;
esac
SECRET_MODE=$(stat -c '%a' "$SECRET_ABS" 2>/dev/null || true)
[ "$SECRET_MODE" = "600" ] || fail_preflight "secret must have mode 600 (current=${SECRET_MODE:-unknown})"
SECRET_OWNER=$(stat -c '%u' "$SECRET_ABS" 2>/dev/null || true)
[ "$SECRET_OWNER" = "$(id -u)" ] || fail_preflight "secret owner must be the current user"
[ ! -e "$DEST_SECRET" ] || fail_preflight "refusing to overwrite existing secret: $DEST_SECRET"

mkdir -p "$OUT_DIR" "$(dirname "$STAMP")"
echo "panel preflight: OK (ndk=$NDK out=$OUT_DIR secret=present)"
if [ "$MODE" = preflight ]; then
  echo "panel preflight: build not executed; use --build on the controlled secret host"
  exit 0
fi

CREATED_SECRET=0
cleanup() {
  if [ "$CREATED_SECRET" = 1 ]; then
    rm -f "$DEST_SECRET"
  fi
}
trap cleanup EXIT

[ ! -e "$DEST_SECRET" ] || {
  echo "refusing to overwrite existing secret: $DEST_SECRET" >&2
  exit 3
}
install -m 600 "$SECRET_ABS" "$DEST_SECRET"
CREATED_SECRET=1

export ANDROID_NDK_HOME="$NDK"
export ANDROID_NDK_ROOT="$NDK"
if [ "$BUILD_CORE" = 1 ]; then
  echo "== core build (panel secret present): x86_64 + arm64-v8a =="
  bash "$ROOT_DIR/scripts/build-core-android.sh"
fi

echo "== panel build: x86_64 + arm64-v8a =="
(cd "$ROOT_DIR/rust" && cargo ndk -t x86_64 -t arm64-v8a -o "$OUT_DIR" \
  build --release -p mclash-panel-jni)

for abi in x86_64 arm64-v8a; do
  so="$OUT_DIR/$abi/libmclash_panel.so"
  [ -s "$so" ] || { echo "missing panel artifact: $so" >&2; exit 4; }
done

echo "== panel verify =="
bash "$ROOT_DIR/scripts/verify-panel-artifact.sh" --dir "$OUT_DIR" --stamp-out "$STAMP"

echo "panel stamp: $STAMP"
echo "panel build: OK"
