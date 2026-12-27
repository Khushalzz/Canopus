#!/usr/bin/env bash
# Build genuine official libsdl-org/SDL (release-2.32.2) as a 16 KiB-aligned
# arm64-v8a Android shared library (libSDL2.so) using NDK r30 ndk-build.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SDL2_SRC="${SDL2_SRC:-/home/etamania/canopus-external/sdl2}"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/build/android-sdl2}"
API_LEVEL="${API_LEVEL:-28}"
JOBS="${JOBS:-$(nproc)}"

resolve_ndk() {
  for cand in \
    "${ANDROID_NDK_HOME:-}" \
    "${HOME}/canopus-tools/android-ndk-r30" \
    "${HOME}/chimera/build/sprint2/android-ndk-r30"; do
    if [[ -n "$cand" && -x "$cand/ndk-build" ]]; then
      readlink -f "$cand"
      return 0
    fi
  done
  return 1
}

NDK_HOME="$(resolve_ndk)" || {
  echo "ERROR: Could not locate NDK r30 with ndk-build. Set ANDROID_NDK_HOME." >&2
  exit 1
}

if [[ ! -f "$SDL2_SRC/Android.mk" ]]; then
  echo "ERROR: SDL2 Android.mk not found at $SDL2_SRC/Android.mk" >&2
  exit 1
fi

echo "==> NDK:      $NDK_HOME"
echo "==> SDL2_SRC: $SDL2_SRC"
echo "==> OUT_DIR:  $OUT_DIR"
echo "==> API:      android-$API_LEVEL (arm64-v8a, 16 KiB page aligned)"

mkdir -p "$OUT_DIR/jni"

cat > "$OUT_DIR/jni/Application.mk" <<APP_MK
APP_ABI := arm64-v8a
APP_PLATFORM := android-${API_LEVEL}
APP_SUPPORT_FLEXIBLE_PAGE_SIZES := true
APP_OPTIM := release
APP_MODULES := SDL2
APP_LDFLAGS := -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 -Wl,-z,noexecstack
APP_MK

cat > "$OUT_DIR/jni/Android.mk" <<AND_MK
SDL2_PATH := ${SDL2_SRC}
include \$(SDL2_PATH)/Android.mk
AND_MK

"$NDK_HOME/ndk-build" \
  -C "$OUT_DIR" \
  NDK_PROJECT_PATH="$OUT_DIR" \
  APP_BUILD_SCRIPT="$OUT_DIR/jni/Android.mk" \
  NDK_APPLICATION_MK="$OUT_DIR/jni/Application.mk" \
  NDK_OUT="$OUT_DIR/obj" \
  NDK_LIBS_OUT="$OUT_DIR/libs" \
  -j"$JOBS"

SO_PATH="$OUT_DIR/libs/arm64-v8a/libSDL2.so"
if [[ ! -f "$SO_PATH" ]]; then
  echo "ERROR: Expected output $SO_PATH not produced!" >&2
  exit 1
fi

READELF="$NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"
if [[ ! -x "$READELF" ]]; then
  READELF="$(command -v readelf)"
fi

echo "==> Built: $SO_PATH ($(stat -c%s "$SO_PATH") bytes)"
"$READELF" -h -l "$SO_PATH" | head -n 60

# Hard verification: EM_AARCH64, ET_DYN, and every PT_LOAD Align >= 0x4000 (16 KiB).
"$READELF" -h "$SO_PATH" | grep -q "AArch64" || { echo "ERROR: Not AArch64!" >&2; exit 1; }
"$READELF" -h "$SO_PATH" | grep -qE "DYN" || { echo "ERROR: Not ET_DYN!" >&2; exit 1; }
python3 - "$SO_PATH" "$READELF" <<'PY'
import re, subprocess, sys
so, readelf = sys.argv[1], sys.argv[2]
out = subprocess.check_output([readelf, "-lW", so], text=True)
aligns = []
for line in out.splitlines():
    if line.strip().startswith("LOAD"):
        parts = line.split()
        align = int(parts[-1], 16)
        aligns.append(align)
if not aligns:
    sys.exit("ERROR: No PT_LOAD segments found")
bad = [a for a in aligns if a < 0x4000]
print("PT_LOAD alignments:", [hex(a) for a in aligns])
if bad:
    sys.exit(f"ERROR: PT_LOAD segment(s) under 16 KiB aligned: {[hex(a) for a in bad]}")
print("VERIFIED: libSDL2.so is EM_AARCH64, ET_DYN, >=16 KiB PT_LOAD aligned")
PY
