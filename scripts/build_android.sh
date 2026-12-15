#!/usr/bin/env bash
# Build standalone Android ELF executables with the Android NDK.
# Usage: scripts/build_android.sh [ndk-root]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NDK="${1:-${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}}"
if [ -z "$NDK" ] || [ ! -d "$NDK" ]; then
  echo "Android NDK not found. Set ANDROID_NDK_HOME or pass the NDK path." >&2
  exit 1
fi
cd "$ROOT"
make android NDK="$NDK"
ls -l build/uedump-arm64-v8a build/uedump-armeabi-v7a build/uedump-x86_64
