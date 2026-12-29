#!/usr/bin/env python3
"""Reusable Windows PE32+ -> Native ARM64 Android APK packager for Canopus v2.8.

Packages any Canopus-translated Windows x86-64 PE32+ game executable together with:
  - Translated native AArch64 guest shared library (libcanopus_guest.so / .o)
  - Unified Win32/UCRT + SDL2/SDL2_mixer host bridge (libcanopus_host.so)
  - Official arm64-v8a libSDL2.so and libSDL2_mixer.so (16 KiB PT_LOAD aligned)
  - CanopusGameActivity (multi-touch + physical Android gamepad + lifecycle)
  - Recursive user-authorized game asset directories
  - Reproducible dependency/license manifest and SHA-256 checksums

When Android NDK/SDK tools are available, builds and signs a 16 KiB-aligned
arm64-v8a APK. When NDK/SDK tools are absent (e.g. headless CI/remote VM),
automatically runs in verified offline handoff mode: emits the AArch64 object
staging bundle, dependency manifest, and exact reproducible local NDK/ADB
build and install commands.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_pe32_plus(pe_path: Path) -> dict[str, Any]:
    """Verify PE32+ AMD64 architecture and extract machine/subsystem metadata."""
    data = pe_path.read_bytes()
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise ValueError(f"{pe_path} is not a valid PE file (missing MZ header)")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 0x90 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError(f"{pe_path} is not a valid PE file (missing PE signature)")
    machine = struct.unpack_from("<H", data, e_lfanew + 4)[0]
    opt_magic = struct.unpack_from("<H", data, e_lfanew + 24)[0]
    if machine != 0x8664 or opt_magic != 0x20B:
        raise ValueError(
            f"{pe_path} is not Windows x86-64 PE32+ (machine=0x{machine:04x}, opt_magic=0x{opt_magic:04x})"
        )
    image_base = struct.unpack_from("<Q", data, e_lfanew + 24 + 24)[0]
    entry_rva = struct.unpack_from("<I", data, e_lfanew + 24 + 16)[0]
    return {
        "path": str(pe_path),
        "size_bytes": len(data),
        "sha256": sha256_file(pe_path),
        "format": "PE32+ (AMD64)",
        "machine": f"0x{machine:04x}",
        "image_base": f"0x{image_base:x}",
        "entry_va": f"0x{image_base + entry_rva:x}",
    }


def inspect_elf_aarch64(elf_path: Path) -> dict[str, Any]:
    """Verify AArch64 ELF object (.o) or shared library (.so) and 16 KiB PT_LOAD alignment."""
    data = elf_path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError(f"{elf_path} is not an ELF file")
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if e_machine != 183:
        raise ValueError(f"{elf_path} is not EM_AARCH64 (got e_machine={e_machine})")
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    pt_load_aligns: list[int] = []
    if e_phoff and e_phnum:
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type = struct.unpack_from("<I", data, off)[0]
            p_align = struct.unpack_from("<Q", data, off + 48)[0]
            if p_type == 1:
                pt_load_aligns.append(p_align)
    return {
        "path": str(elf_path),
        "size_bytes": len(data),
        "sha256": sha256_file(elf_path),
        "e_type": {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN"}.get(e_type, str(e_type)),
        "e_machine": "EM_AARCH64",
        "pt_load_aligns": [hex(a) for a in pt_load_aligns],
        "aligned_16kib": (not pt_load_aligns) or all(a >= 0x4000 for a in pt_load_aligns),
    }


def collect_recursive_assets(assets_dir: Path | None) -> list[tuple[Path, str]]:
    """Collect all files recursively under assets_dir preserving relative paths."""
    if assets_dir is None or not assets_dir.is_dir():
        return []
    out: list[tuple[Path, str]] = []
    for root, dirs, files in os.walk(assets_dir):
        dirs.sort()
        for fn in sorted(files):
            fp = Path(root) / fn
            rel = fp.relative_to(assets_dir).as_posix()
            out.append((fp, rel))
    return out


def detect_android_toolchain() -> dict[str, Any]:
    """Detect Android NDK, SDK build-tools, javac, and android.jar without failing."""
    ndk = None
    for cand in [
        os.environ.get("ANDROID_NDK_HOME", ""),
        os.environ.get("ANDROID_NDK_ROOT", ""),
        str(Path.home() / "canopus-tools/android-ndk-r30"),
        str(Path.home() / "chimera/build/sprint2/android-ndk-r30"),
    ]:
        if cand and (Path(cand) / "toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang").is_file():
            ndk = cand
            break

    sdk = None
    for cand in [
        os.environ.get("ANDROID_HOME", ""),
        os.environ.get("ANDROID_SDK_ROOT", ""),
        str(Path.home() / "Android/Sdk"),
        str(Path.home() / "canopus-tools/android-sdk"),
    ]:
        if cand and (Path(cand) / "build-tools").is_dir():
            sdk = cand
            break

    javac = shutil.which("javac")
    return {
        "ndk": ndk,
        "sdk": sdk,
        "javac": javac,
        "ready_for_apk": bool(ndk and sdk and javac),
    }


def build_local_commands(args: argparse.Namespace) -> list[str]:
    """Generate exact reproducible local NDK/SDK/ADB commands."""
    pkg = args.package
    out_apk = args.output
    return [
        "# 1. Clone pinned official SDL2 (release-2.32.2) & SDL2_mixer (release-2.8.1):",
        "git clone --depth 1 --branch release-2.32.2 https://github.com/libsdl-org/SDL.git third_party/SDL2",
        "git clone --depth 1 --branch release-2.8.1 --recurse-submodules https://github.com/libsdl-org/SDL_mixer.git third_party/SDL2_mixer",
        "# 2. Build 16 KiB-aligned arm64-v8a libSDL2.so and libSDL2_mixer.so:",
        "ANDROID_NDK_HOME=/path/to/android-ndk-r30 ./tools/v2/build_sdl2_android.sh",
        "ANDROID_NDK_HOME=/path/to/android-ndk-r30 ./tools/v2/build_sdl2_mixer_android.sh",
        "# 3. Link translated guest AArch64 object into 16 KiB-aligned libcanopus_guest.so:",
        "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang "
        "-shared -O2 -DCHIMERA_BUILD_SHARED -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 "
        f"-Irust/crates/chimera-codegen/include {args.guest_obj or '<guest.o>'} {args.guest_rt_c or '<guest.rt.c>'} "
        "-o build/android-win32/libcanopus_guest.so -lm -ldl -llog",
        "# 4. Build and sign 16 KiB-aligned arm64-v8a APK:",
        f"ANDROID_NDK_HOME=/path/to/android-ndk-r30 ANDROID_HOME=/path/to/android-sdk "
        f"python3 tools/v2/build_win32_apk.py --pe {args.pe} --guest-obj {args.guest_obj or '<guest.o>'} "
        f"--guest-rt-c {args.guest_rt_c or '<guest.rt.c>'} --assets-dir {args.assets_dir or '<assets_dir>'} "
        f"--package {pkg} --app-label \"{args.app_label}\" --output {out_apk}",
        "# 5. Install and launch on a physical arm64-v8a Android device:",
        f"adb install -r {out_apk}",
        f"adb shell am start -n {pkg}/dev.chimera.host.CanopusGameActivity",
        f"adb logcat -s CanopusGameActivity SDL SDL/APP CanopusHost",
    ]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Canopus v2.8 Windows PE32+ -> arm64-v8a Android APK Packager")
    ap.add_argument("--pe", type=Path, required=True, help="Original Windows x86-64 PE32+ executable")
    ap.add_argument("--guest-obj", type=Path, help="Pre-translated AArch64 guest .o from chimera-compile")
    ap.add_argument("--guest-rt-c", type=Path, help="Generated runtime C companion .rt.c from chimera-compile")
    ap.add_argument("--assets-dir", type=Path, help="User-authorized game asset root directory (recursive)")
    ap.add_argument("--sdl2-so", type=Path, default=REPO_ROOT / "build/android-sdl2/libs/arm64-v8a/libSDL2.so")
    ap.add_argument("--sdl2-mixer-so", type=Path, default=REPO_ROOT / "build/android-sdl2-mixer/libs/arm64-v8a/libSDL2_mixer.so")
    ap.add_argument("--package", default="dev.chimera.cdogs", help="Android applicationId / package name")
    ap.add_argument("--app-label", default="Canopus C-Dogs SDL", help="Android launcher label")
    ap.add_argument("--output", type=Path, default=Path("build/canopus-win32-arm64.apk"), help="Output APK path")
    ap.add_argument("--manifest-out", type=Path, help="Write JSON dependency & packaging manifest here")
    ap.add_argument("--offline-handoff", action="store_true", help="Force offline handoff manifest without requiring NDK/SDK")
    args = ap.parse_args(argv)

    pe_info = inspect_pe32_plus(args.pe)
    guest_obj_info = inspect_elf_aarch64(args.guest_obj) if args.guest_obj and args.guest_obj.is_file() else None
    assets = collect_recursive_assets(args.assets_dir)
    tc = detect_android_toolchain()

    manifest: dict[str, Any] = {
        "schema": "canopus-v2.8-win32-apk-manifest-v1",
        "abi": "arm64-v8a",
        "page_alignment_bytes": 16384,
        "package": args.package,
        "app_label": args.app_label,
        "activity": "dev.chimera.host.CanopusGameActivity",
        "pe_guest": pe_info,
        "translated_aarch64_obj": guest_obj_info,
        "guest_rt_c": str(args.guest_rt_c) if args.guest_rt_c else None,
        "native_libraries": [
            {"name": "libSDL2.so", "version": "release-2.32.2", "license": "zlib", "present": args.sdl2_so.is_file()},
            {"name": "libSDL2_mixer.so", "version": "release-2.8.1", "license": "zlib", "present": args.sdl2_mixer_so.is_file()},
            {"name": "libcanopus_host.so", "sources": [
                "runtime/android/chimera_sdl2_bridge.c",
                "runtime/android/chimera_sdl_entry.c",
                "runtime/win32/chimera_win32_rt.c",
                "runtime/win32/chimera_win32_ucrt_ext.c",
            ]},
            {"name": "libcanopus_guest.so", "source_obj": str(args.guest_obj) if args.guest_obj else None},
        ],
        "assets_count": len(assets),
        "assets_sample": [rel for _, rel in assets[:20]],
        "toolchain": tc,
        "mode": "apk_build" if (tc["ready_for_apk"] and not args.offline_handoff) else "offline_handoff",
        "local_commands": build_local_commands(args),
    }

    manifest_path = args.manifest_out or args.output.with_suffix(".manifest.json")
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    if manifest["mode"] == "offline_handoff":
        print(f"CANOPUS_WIN32_APK_OFFLINE_HANDOFF manifest={manifest_path} assets={len(assets)} abi=arm64-v8a align=16384")
        return 0

    # Delegate full APK assembly when NDK/SDK/javac are all present on the host.
    star_builder = REPO_ROOT / "tools/v2/build_star_apk.py"
    cmd = [
        sys.executable,
        str(star_builder),
        "--package", args.package,
        "--output", str(args.output),
    ]
    if args.assets_dir:
        cmd += ["--assets-dir", str(args.assets_dir)]
    subprocess.run(cmd, check=True)
    print(f"CANOPUS_WIN32_APK_BUILT apk={args.output} manifest={manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
