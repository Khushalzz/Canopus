#!/usr/bin/env bash
# Build official pinned SDL2_mixer (release-2.8.1, zlib license) for Android arm64-v8a
# with 16 KiB ELF PT_LOAD alignment (-Wl,-z,max-page-size=16384) and required audio codecs
# (WAV, OGG Vorbis, MP3 via dr_mp3, MOD/XM/IT/S3M via libmodplug/libxmp).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
resolve_src() {
  for cand in "$@"; do
    if [[ -n "$cand" && -d "$cand" ]]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}
SDL2_SRC="${SDL2_SRC:-$(resolve_src "$REPO_ROOT/third_party/SDL2" "/home/etamania/canopus-external/sdl2" || echo "$REPO_ROOT/third_party/SDL2")}"
SDL2_MIXER_SRC="${SDL2_MIXER_SRC:-$(resolve_src "$REPO_ROOT/third_party/SDL2_mixer" "/home/etamania/canopus-external/sdl2_mixer" || echo "$REPO_ROOT/third_party/SDL2_mixer")}"
SDL2_SO="${SDL2_SO:-$REPO_ROOT/build/android-sdl2/libs/arm64-v8a/libSDL2.so}"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/build/android-sdl2-mixer}"
API_LEVEL="${API_LEVEL:-28}"
JOBS="${JOBS:-$(nproc)}"
EXPECTED_TAG="${SDL2_MIXER_TAG:-release-2.8.1}"

resolve_ndk() {
  for cand in \
    "${ANDROID_NDK_HOME:-}" \
    "${ANDROID_NDK_ROOT:-}" \
    "$HOME/canopus-tools/android-ndk-r30" \
    "$HOME/chimera/build/sprint2/android-ndk-r30" \
    "$HOME/Android/Sdk/ndk"/*; do
    if [[ -n "$cand" && -x "$cand/ndk-build" ]]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

NDK="$(resolve_ndk || true)"
if [[ -z "$NDK" ]]; then
  echo "ERROR: Android NDK not found. Set ANDROID_NDK_HOME (r27+/r30 recommended)." >&2
  exit 1
fi
if [[ ! -f "$SDL2_MIXER_SRC/Android.mk" ]]; then
  echo "ERROR: SDL2_mixer source not found at $SDL2_MIXER_SRC" >&2
  echo "Clone pinned tag: git clone --depth 1 --branch $EXPECTED_TAG --recurse-submodules https://github.com/libsdl-org/SDL_mixer.git \"$SDL2_MIXER_SRC\"" >&2
  exit 1
fi
if [[ ! -f "$SDL2_SO" ]]; then
  echo "ERROR: Prebuilt libSDL2.so not found at $SDL2_SO. Run tools/v2/build_sdl2_android.sh first." >&2
  exit 1
fi

echo "==> Building SDL2_mixer ($EXPECTED_TAG) for arm64-v8a (android-$API_LEVEL, 16 KiB aligned)"
echo "    NDK:            $NDK"
echo "    SDL2_SRC:       $SDL2_SRC"
echo "    SDL2_MIXER_SRC: $SDL2_MIXER_SRC"
echo "    SDL2_SO:        $SDL2_SO"
echo "    OUT_DIR:        $OUT_DIR"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/jni"

cat > "$OUT_DIR/jni/Application.mk" <<EOF
APP_ABI := arm64-v8a
APP_PLATFORM := android-${API_LEVEL}
APP_SUPPORT_FLEXIBLE_PAGE_SIZES := true
APP_OPTIM := release
APP_MODULES := SDL2_mixer
APP_STL := none
APP_LDFLAGS := -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 -Wl,-z,noexecstack
EOF

cat > "$OUT_DIR/jni/Android.mk" <<EOF
LOCAL_PATH := \$(call my-dir)

include \$(CLEAR_VARS)
LOCAL_MODULE := SDL2
LOCAL_SRC_FILES := ${SDL2_SO}
LOCAL_EXPORT_C_INCLUDES := ${SDL2_SRC}/include
include \$(PREBUILT_SHARED_LIBRARY)

SUPPORT_WAV := true
SUPPORT_FLAC_DRFLAC := true
SUPPORT_FLAC_LIBFLAC := false
SUPPORT_OGG_STB := true
SUPPORT_OGG := false
SUPPORT_MP3_MINIMP3 := true
SUPPORT_MP3_MPG123 := false
SUPPORT_WAVPACK := false
SUPPORT_GME := false
SUPPORT_MOD_XMP := true
SUPPORT_MID_TIMIDITY := false

include ${SDL2_MIXER_SRC}/Android.mk
EOF

"$NDK/ndk-build" -C "$OUT_DIR" -j"$JOBS" \
  NDK_PROJECT_PATH="$OUT_DIR" \
  APP_BUILD_SCRIPT="$OUT_DIR/jni/Android.mk" \
  NDK_APPLICATION_MK="$OUT_DIR/jni/Application.mk" \
  NDK_LIBS_OUT="$OUT_DIR/libs" \
  NDK_OUT="$OUT_DIR/obj"

MIXER_SO="$OUT_DIR/libs/arm64-v8a/libSDL2_mixer.so"
if [[ ! -f "$MIXER_SO" ]]; then
  echo "ERROR: Expected output missing: $MIXER_SO" >&2
  exit 1
fi

python3 - "$MIXER_SO" <<'PY'
import struct, sys
path = sys.argv[1]
data = open(path, "rb").read()
assert data[:4] == b"\x7fELF", "not an ELF"
e_type, e_machine = struct.unpack_from("<HH", data, 16)
assert e_type == 3, f"expected ET_DYN (3), got {e_type}"
assert e_machine == 183, f"expected EM_AARCH64 (183), got {e_machine}"
e_phoff = struct.unpack_from("<Q", data, 32)[0]
e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
aligns = []
for i in range(e_phnum):
    off = e_phoff + i * e_phentsize
    p_type = struct.unpack_from("<I", data, off)[0]
    p_align = struct.unpack_from("<Q", data, off + 48)[0]
    if p_type == 1:
        aligns.append(p_align)
assert aligns and all(a >= 0x4000 for a in aligns), f"PT_LOAD aligns < 16 KiB: {aligns}"
print(f"OK: {path} ({len(data)} bytes, EM_AARCH64 ET_DYN, PT_LOAD aligns={[hex(a) for a in aligns]})")
PY
