#!/usr/bin/env bash
# Build the Mclash Android JNI cdylib and copy it into core-android/src/main/jniLibs.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
JNI_DIR="${ROOT_DIR}/core-android/src/main/jniLibs"

: "${ANDROID_NDK_HOME:?ANDROID_NDK_HOME must point to NDK r30}"

cd "${ROOT_DIR}/rust"
cargo ndk -t x86_64 -t arm64-v8a -o "${JNI_DIR}" build --release -p mclash-core-android

echo "Built native libraries:"
find "${JNI_DIR}" -name 'libmclash_core.so' -print
