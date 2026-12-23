#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NDK="${ANDROID_NDK_HOME:-}"
[ -n "$NDK" ] || { echo "set ANDROID_NDK_HOME" >&2; exit 1; }
uname_s="$(uname -s)"
case "$uname_s" in
  Linux*) host=linux-x86_64 ;;
  Darwin*) host=darwin-x86_64 ;;
  *) echo "unsupported host: $uname_s" >&2; exit 1 ;;
esac
CC="$NDK/toolchains/llvm/prebuilt/$host/bin/aarch64-linux-android29-clang"
[ -x "$CC" ] || { echo "compiler not found: $CC" >&2; exit 1; }
mkdir -p "$ROOT/build"
"$CC" -O2 -g0 -Wall -Wextra -fPIE -pie -pthread "$ROOT/src/gl12_pd1950.c" -o "$ROOT/build/ghostlock-pd1950"
"$CC" -O2 -g0 -Wall -Wextra -fPIE -pie -pthread "$ROOT/tools/stackprobe_nex.c" -o "$ROOT/build/stackprobe_nex"
echo "[+] built into $ROOT/build"
