#!/usr/bin/env bash
# Canopus V4 Android ARM64 Packaging & Handoff Script
# Links Canopus-emitted AArch64 object files (.o) + runtime into 16 KiB-aligned
# Android 15+ (API 35) compatible ARM64 PIE executables using the Android NDK.
#
# Usage:
#   ANDROID_NDK_HOME=/path/to/ndk tools/v4/package_android.sh <guest.o> <linux|win32|sdl2> <out_bin>
set -euo pipefail

if [ "$#" -lt 3 ]; then
    echo "Usage: ANDROID_NDK_HOME=/path/to/ndk $0 <guest_android.o> <linux|win32|sdl2> <out_pie_bin>" >&2
    exit 2
fi

GUEST_OBJ="$1"
RT_KIND="$2"
OUT_BIN="$3"
API_LEVEL="${ANDROID_API_LEVEL:-28}"
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

if [ -z "${ANDROID_NDK_HOME:-}" ]; then
    echo "ERROR: ANDROID_NDK_HOME is not set. Point it to your Android NDK (r26b+ recommended for 16 KiB page alignment)." >&2
    exit 1
fi

TOOLCHAIN_BIN="$(find "${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt" -maxdepth 2 -name bin -type d | head -n 1)"
CC="${TOOLCHAIN_BIN}/aarch64-linux-android${API_LEVEL}-clang"
if [ ! -x "$CC" ]; then
    echo "ERROR: NDK compiler not found at $CC" >&2
    exit 1
fi

RT_SRCS=()
EXTRA_LIBS=("-lm" "-ldl" "-llog")
case "$RT_KIND" in
    linux)
        RT_SRCS+=("${REPO_ROOT}/runtime/linux/chimera_linux_dyn.c")
        ;;
    win32)
        RT_SRCS+=("${REPO_ROOT}/runtime/win32/chimera_win32_rt.c")
        ;;
    sdl2)
        RT_SRCS+=("${REPO_ROOT}/runtime/linux/chimera_linux_dyn.c" "${REPO_ROOT}/runtime/linux/chimera_sdl2_headless.c")
        ;;
    *)
        echo "ERROR: unknown runtime kind '$RT_KIND' (expected linux|win32|sdl2)" >&2
        exit 2
        ;;
esac

echo "[canopus-android] Linking $OUT_BIN (API $API_LEVEL, 16 KiB max-page-size)..."
"$CC" -O2 -fPIE -pie \
    -D_GNU_SOURCE \
    -I"${REPO_ROOT}/rust/crates/chimera-codegen/include" \
    "$GUEST_OBJ" "${RT_SRCS[@]}" \
    -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack \
    "${EXTRA_LIBS[@]}" \
    -o "$OUT_BIN"

echo "[canopus-android] Built: $OUT_BIN"
echo "[canopus-android] Deploy & verify on physical ARM64 Android via ADB:"
echo "  adb push \"$OUT_BIN\" /data/local/tmp/$(basename "$OUT_BIN")"
echo "  adb shell chmod +x /data/local/tmp/$(basename "$OUT_BIN")"
echo "  adb shell /data/local/tmp/$(basename "$OUT_BIN")"
