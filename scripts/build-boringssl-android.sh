#!/usr/bin/env bash
# 用 Android NDK 交叉编译 BoringSSL（arm64-v8a / x86_64 / armeabi-v7a），
# 产物供 tls-boring-sys 链接。应用发布 ABI 为 arm64-v8a + x86_64；armv7 仅保留
# 可构建性验证（v1.0 不 ship）。
#
# 用法：
#   scripts/build-boringssl-android.sh [--ndk <NDK 根>] \
#       [--abi all|arm64-v8a|x86_64|armeabi-v7a] \
#       [--api 24] [--bssl-src <BoringSSL src 目录>] \
#       [--source-commit <BoringSSL commit>] [--source-tag <Chromium tag>] [--check-source]
#
# 输出：third_party/boringssl/android-<abi>/lib/{libssl.a,libcrypto.a}（gitignore）
# 依赖：cmake >= 3.22、make 或 ninja、perl、NDK r26+。
# Android 构建主机按项目约定为共享构建机（Linux）；Windows git-bash 亦可运行（需 perl）。
#
# 16KB page size：静态库本身与页大小无关；最终 Rust .so 需以 NDK r28+ 构建或追加
# `-C link-arg=-Wl,-z,max-page-size=16384`（见 项目文档）。
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PIN_FILE="${BORINGSSL_PIN:-$REPO_ROOT/scripts/boringssl-source.pin}"
[ -f "$PIN_FILE" ] || { echo "error: BoringSSL source pin not found: $PIN_FILE" >&2; exit 3; }
set -a; . "$PIN_FILE"; set +a
SOURCE_COMMIT="${bssl_commit:-}"
SOURCE_TAG="${chromium_tag:-${chromium_version:-}}"
CHROMIUM_ROOT="${MCLASH_CHROMIUM_ROOT:-D:/wxmuma/chromium-src-158}"
BSSL_SRC="${MCLASH_BORINGSSL_SRC:-$CHROMIUM_ROOT/src/third_party/boringssl/src}"
NDK="${ANDROID_NDK_HOME:-}"
ABI="all"
API=24
CHECK_SOURCE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ndk) NDK="$2"; shift 2 ;;
    --abi) ABI="$2"; shift 2 ;;
    --api) API="$2"; shift 2 ;;
    --bssl-src) BSSL_SRC="$2"; shift 2 ;;
    --source-commit) SOURCE_COMMIT="$2"; shift 2 ;;
    --source-tag) SOURCE_TAG="$2"; shift 2 ;;
    --check-source) CHECK_SOURCE=1; shift ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$NDK" ]]; then
  for candidate in "$LOCALAPPDATA/Android/Sdk/ndk"/* D:/Android/Sdk/ndk/* "$HOME/Android/Sdk/ndk"/*; do
    [[ -f "$candidate/build/cmake/android.toolchain.cmake" ]] && NDK="$candidate"
  done
fi
if [[ ! -f "$NDK/build/cmake/android.toolchain.cmake" ]]; then
  echo "error: NDK not found; pass --ndk or set ANDROID_NDK_HOME" >&2
  exit 1
fi
if [[ ! -f "$BSSL_SRC/include/openssl/ssl.h" ]]; then
  echo "error: BoringSSL source not found at $BSSL_SRC (--bssl-src / MCLASH_BORINGSSL_SRC)" >&2
  exit 1
fi

# 源 pin：commit 必须与检出 HEAD 一致（fail-closed）；Chromium 版本若可见亦比对。
[[ -n "$SOURCE_COMMIT" ]] || { echo "error: BoringSSL source commit pin is empty ($PIN_FILE)" >&2; exit 3; }
SOURCE_HEAD="$(git -C "$BSSL_SRC" rev-parse HEAD 2>/dev/null || true)"
if [[ -z "$SOURCE_HEAD" ]]; then
  echo "error: BoringSSL source is not a git checkout; cannot verify pin $SOURCE_COMMIT" >&2
  exit 3
fi
if [[ "$SOURCE_HEAD" != "$SOURCE_COMMIT" ]]; then
  echo "error: BoringSSL source HEAD $SOURCE_HEAD != pinned commit $SOURCE_COMMIT" >&2
  exit 3
fi
VERSION_FILE="$CHROMIUM_ROOT/src/chrome/VERSION"
if [[ -n "$SOURCE_TAG" && -f "$VERSION_FILE" ]]; then
  CHROMIUM_SEEN="$(awk -F= '/^MAJOR=/{maj=$2} /^MINOR=/{min=$2} /^BUILD=/{build=$2} /^PATCH=/{patch=$2} END{print maj"."min"."build"."patch}' "$VERSION_FILE")"
  CHROMIUM_EXPECTED="${SOURCE_TAG#M}"
  if [[ "$CHROMIUM_SEEN" != "$CHROMIUM_EXPECTED" ]]; then
    echo "error: Chromium source version $CHROMIUM_SEEN != pinned $CHROMIUM_EXPECTED" >&2
    exit 3
  fi
fi
SOURCE_API="$(sed -n 's/^#define BORINGSSL_API_VERSION //p' "$BSSL_SRC/include/openssl/base.h" | head -1)"
if [[ -n "${api:-}" && "$SOURCE_API" != "$api" ]]; then
  echo "error: BoringSSL API $SOURCE_API != pinned api $api" >&2
  exit 3
fi
if [[ "$CHECK_SOURCE" = 1 ]]; then
  echo "source pin: OK commit=$SOURCE_COMMIT chromium=$SOURCE_TAG api=$SOURCE_API"
  exit 0
fi

NINJA="${NINJA:-}"
if [[ -z "$NINJA" ]] && command -v ninja >/dev/null 2>&1; then NINJA="$(command -v ninja)"; fi
if [[ -z "$NINJA" ]] && [[ -x "$CHROMIUM_ROOT/src/third_party/ninja/ninja.exe" ]]; then
  NINJA="$CHROMIUM_ROOT/src/third_party/ninja/ninja.exe"
fi
GENERATOR="${CMAKE_GENERATOR:-}"
if [[ -z "$GENERATOR" ]]; then
  if [[ -n "$NINJA" ]]; then
    GENERATOR="Ninja"
  else
    # shared build host 等最小化环境可能没有 ninja；Unix Makefiles 足够构建静态库。
    GENERATOR="Unix Makefiles"
  fi
fi

build_abi() {
  local abi="$1"
  local build="$REPO_ROOT/target/bssl-android-$abi"
  local dest="$REPO_ROOT/third_party/boringssl/android-$abi/lib"
  mkdir -p "$build"
  local generator_args=()
  if [[ "$GENERATOR" == "Ninja" ]]; then
    generator_args=(-G Ninja -DCMAKE_MAKE_PROGRAM="$NINJA")
  else
    generator_args=(-G "$GENERATOR")
  fi
  cmake -S "$BSSL_SRC" -B "$build" "${generator_args[@]}" \
    -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI="$abi" \
    -DANDROID_PLATFORM="android-$API" \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_TESTING=OFF \
    -DBUILD_SHARED_LIBS=0 \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DCMAKE_C_FLAGS="-O2 -fPIC" \
    -DCMAKE_CXX_FLAGS="-O2 -fPIC"
  cmake --build "$build" --target ssl crypto --parallel
  mkdir -p "$dest"
  cp "$build/libssl.a" "$build/libcrypto.a" "$dest/"
  # BoringSSL 少量 C++ 源文件需要 NDK libc++；一并复制到 lib 目录，
  # 使 tls-boring-sys 链接时无需感知 NDK 安装路径（保持自包含静态链接）。
  local triple=""
  case "$abi" in
    arm64-v8a) triple="aarch64-linux-android" ;;
    armeabi-v7a) triple="arm-linux-androideabi" ;;
    x86_64) triple="x86_64-linux-android" ;;
  esac
  if [[ -n "$triple" ]]; then
    local prebuilt=""
    for candidate in "$NDK"/toolchains/llvm/prebuilt/*/; do
      prebuilt="${candidate%/}"
      break
    done
    local sysroot="$prebuilt/sysroot/usr/lib/$triple"
    for lib in libc++_static.a libc++abi.a; do
      if [[ -f "$sysroot/$lib" ]]; then
        cp "$sysroot/$lib" "$dest/"
      fi
    done
  fi
  local api lib_sha crypto_sha
  api="$SOURCE_API"
  lib_sha="$(sha256sum "$dest/libssl.a" | cut -d' ' -f1)"
  crypto_sha="$(sha256sum "$dest/libcrypto.a" | cut -d' ' -f1)"
  if [[ -z "$api" ]]; then
    echo "error: BORINGSSL_API_VERSION not found in $BSSL_SRC/include/openssl/base.h" >&2
    exit 1
  fi
  printf 'api=%s\nrevision=%s\nchromium=%s\nlib_sha256=%s\ncrypto_sha256=%s\n' \
    "$api" "$SOURCE_COMMIT" "$SOURCE_TAG" "$lib_sha" "$crypto_sha" >"$dest/bssl-stamp.txt"
  echo "built: $dest (api=$api lib_sha256=$lib_sha crypto_sha256=$crypto_sha)"
}

case "$ABI" in
  all) build_abi arm64-v8a; build_abi x86_64; build_abi armeabi-v7a ;;
  *) build_abi "$ABI" ;;
esac
