#!/usr/bin/env bash
# Build debug-only JNI variant (adds DebugMetrics export) for debug APKs.
# Release APK continues to use scripts/build-core-android.sh without the feature.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
JNI_DIR="${ROOT_DIR}/core-android/src/debug/jniLibs"

: "${ANDROID_NDK_HOME:?ANDROID_NDK_HOME must point to NDK r30}"

cd "${ROOT_DIR}/rust"
cargo ndk -t x86_64 -t arm64-v8a -o "${JNI_DIR}" build --release \
  -p mclash-core-android --features debug-metrics

echo "Built debug native libraries:"
find "${JNI_DIR}" -name 'libmclash_core.so' -print
