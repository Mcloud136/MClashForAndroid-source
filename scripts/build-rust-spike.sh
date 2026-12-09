#!/usr/bin/env bash
# Build the Rust JNI spike for Android and copy .so files into jniLibs.
# Requires: cargo-ndk, ANDROID_NDK_HOME, Rust Android targets.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_JNI_DIR="${ROOT_DIR}/spike/toolchain/app/src/main/jniLibs"
CRATE_DIR="${ROOT_DIR}/spike/rust-android"

: "${ANDROID_NDK_HOME:?ANDROID_NDK_HOME must point to NDK r30}"

cd "${CRATE_DIR}"
cargo ndk -t x86_64 -t arm64-v8a -o "${APP_JNI_DIR}" build --release

echo "Built native libraries:"
find "${APP_JNI_DIR}" -name 'libmclash_spike.so' -print
