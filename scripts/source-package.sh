#!/usr/bin/env bash
# 生成 GPL 源码包（仅 git 跟踪文件）与构建说明。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p release
SHA=$(git rev-parse --short HEAD)
OUT="release/mclash-android-src-$SHA.zip"
git archive --format=zip --prefix="mclash-android-$SHA/" -o "$OUT" HEAD
{
  echo "MclashForAndroid source package"
  echo "commit: $(git rev-parse HEAD)"
  echo "vendor pin: $(grep -m1 'pin commit' rust/core/UPSTREAM.md || true)"
  echo "CMFA baseline: v2.11.37 f454fa8c569ea2a2396f2fe453ac8263832001d8"
  echo "toolchain: AGP 9.5.3 / Gradle 9.9.3 / Rust 1.100.1 / NDK 30.0.16248370"
} > "release/mclash-android-src-$SHA.txt"
sha256sum "$OUT" | awk '{print "sha256:", $1}'
echo "wrote $OUT"
