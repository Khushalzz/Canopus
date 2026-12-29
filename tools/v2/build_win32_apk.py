#!/usr/bin/env python3
"""Reusable Windows PE32+ -> Native ARM64 Android APK packager for Canopus v2.8.

Packages any Canopus-translated Windows x86-64 PE32+ game executable together with:
  - Translated native AArch64 guest shared library (libcanopus_guest.so / .o + .rt.c)
  - Unified Win32/UCRT + SDL2/SDL2_mixer host bridge (libcanopus_host.so)
  - Official arm64-v8a libSDL2.so and libSDL2_mixer.so (16 KiB PT_LOAD aligned)
  - CanopusGameActivity (multi-touch + physical Android gamepad + lifecycle)
  - Recursive user-authorized game asset directories
  - Reproducible dependency/license manifest and SHA-256 checksums

When Android NDK/SDK/JDK tools are available, builds and signs a 16 KiB-aligned
arm64-v8a APK. When NDK/SDK/JDK tools are absent (or --offline-handoff is set),
runs in verified offline handoff mode: emits the AArch64 staging manifest and
exact reproducible local NDK/SDK/ADB build and install commands.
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
import zipfile
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

REPO_ROOT = Path(__file__).resolve().parents[2]
HOST_DIR = REPO_ROOT / "android" / "chimera-host"
DEFAULT_SDL2_SRC_CANDIDATES = [
    REPO_ROOT / "third_party" / "SDL2",
    Path("/home/etamania/canopus-external/sdl2"),
]
DEFAULT_SDL2_MIXER_SRC_CANDIDATES = [
    REPO_ROOT / "third_party" / "SDL2_mixer",
    Path("/home/etamania/canopus-external/sdl2_mixer"),
]


def find_first_dir(candidates: list[Path | None]) -> Path | None:
    for c in candidates:
        if c and c.is_dir():
            return c.resolve()
    return None


def find_first_file(candidates: list[Path | None]) -> Path | None:
    for c in candidates:
        if c and c.is_file():
            return c.resolve()
    return None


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
    """Detect Android NDK, SDK build-tools, android.jar, and JDK without failing."""
    home = Path.home()
    env = os.environ

    jdk = find_first_dir([
        Path(env["JAVA_HOME"]) if env.get("JAVA_HOME") else None,
        home / "canopus-tools" / "jdk-17",
    ])
    javac = (jdk / "bin" / "javac") if jdk else Path(shutil.which("javac") or "/__none__")
    keytool = (jdk / "bin" / "keytool") if jdk else Path(shutil.which("keytool") or "/__none__")
    javac_str = str(javac) if javac.is_file() else None
    keytool_str = str(keytool) if keytool.is_file() else None

    ndk_dir = find_first_dir([
        Path(env["ANDROID_NDK_HOME"]) if env.get("ANDROID_NDK_HOME") else None,
        Path(env["ANDROID_NDK_ROOT"]) if env.get("ANDROID_NDK_ROOT") else None,
        home / "canopus-tools" / "android-ndk-r30",
        home / "chimera" / "build" / "sprint2" / "android-ndk-r30",
    ])
    clang_str = None
    readelf_str = None
    if ndk_dir:
        clang = ndk_dir / "toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang"
        readelf = ndk_dir / "toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"
        if clang.is_file():
            clang_str = str(clang)
        if readelf.is_file():
            readelf_str = str(readelf)
        elif shutil.which("readelf"):
            readelf_str = shutil.which("readelf")

    sdk_dir = find_first_dir([
        Path(env["ANDROID_HOME"]) if env.get("ANDROID_HOME") else None,
        Path(env["ANDROID_SDK_ROOT"]) if env.get("ANDROID_SDK_ROOT") else None,
        home / "canopus-tools" / "android-sdk",
        home / "Android" / "Sdk",
    ])
    sdk_tools: dict[str, str | None] = {
        "aapt2": None,
        "d8": None,
        "zipalign": None,
        "apksigner": None,
        "android_jar": None,
    }
    if sdk_dir:
        bt_root = sdk_dir / "build-tools"
        bt_dirs = sorted([d for d in bt_root.iterdir() if d.is_dir()], reverse=True) if bt_root.is_dir() else []
        for tool_name in ("aapt2", "d8", "zipalign", "apksigner"):
            found = find_first_file([d / tool_name for d in bt_dirs])
            if not found and shutil.which(tool_name):
                found = Path(shutil.which(tool_name))  # type: ignore[arg-type]
            sdk_tools[tool_name] = str(found) if found else None
        pl_root = sdk_dir / "platforms"
        jars = sorted(pl_root.glob("android-*/android.jar"), reverse=True) if pl_root.is_dir() else []
        android_jar = find_first_file(jars)
        sdk_tools["android_jar"] = str(android_jar) if android_jar else None

    ready = bool(
        ndk_dir
        and clang_str
        and readelf_str
        and sdk_dir
        and javac_str
        and keytool_str
        and all(sdk_tools.values())
    )
    return {
        "ndk": str(ndk_dir) if ndk_dir else None,
        "clang": clang_str,
        "readelf": readelf_str,
        "sdk": str(sdk_dir) if sdk_dir else None,
        "java_home": str(jdk) if jdk else None,
        "javac": javac_str,
        "keytool": keytool_str,
        **sdk_tools,
        "ready_for_apk": ready,
    }


def run(cmd: list[str], env: dict[str, str] | None = None, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    print("+", " ".join(str(x) for x in cmd))
    return subprocess.run(cmd, env=env, cwd=cwd, check=True, text=True)


def verify_shared_lib(
    readelf: str,
    so: Path,
    required_exports: list[str],
    *,
    forbidden_undefined_prefixes: tuple[str, ...] = (),
) -> None:
    if not so.is_file():
        raise SystemExit(f"ERROR: Shared library not found: {so}")
    hdr = subprocess.check_output([readelf, "-hW", str(so)], text=True)
    if "AArch64" not in hdr:
        raise SystemExit(f"ERROR: {so} is not EM_AARCH64")
    if "DYN (Shared object file)" not in hdr:
        raise SystemExit(f"ERROR: {so} is not ET_DYN shared object")

    ph = subprocess.check_output([readelf, "-lW", str(so)], text=True)
    aligns: list[int] = []
    for line in ph.splitlines():
        s = line.strip()
        if s.startswith("LOAD"):
            aligns.append(int(s.split()[-1], 16))
    if not aligns:
        raise SystemExit(f"ERROR: {so} has no PT_LOAD segments")
    bad = [hex(a) for a in aligns if a < 0x4000]
    if bad:
        raise SystemExit(f"ERROR: {so} has PT_LOAD alignment < 16 KiB ({bad}); relink with -Wl,-z,max-page-size=16384")
    print(f"  ELF OK: {so.name} (AArch64, ET_DYN, PT_LOAD={[hex(a) for a in aligns]})")

    if required_exports or forbidden_undefined_prefixes:
        syms_out = subprocess.check_output([readelf, "--dyn-syms", "-W", str(so)], text=True)
        exported: set[str] = set()
        undefined_forbidden: list[str] = []
        for line in syms_out.splitlines():
            parts = line.split()
            if len(parts) < 8:
                continue
            sym_name = parts[7].split("@")[0]
            if parts[6] == "UND":
                if any(sym_name.startswith(pref) for pref in forbidden_undefined_prefixes):
                    undefined_forbidden.append(sym_name)
            elif parts[3] == "FUNC":
                exported.add(sym_name)
        if undefined_forbidden:
            raise SystemExit(
                f"ERROR: {so} has forbidden undefined symbol(s): {sorted(set(undefined_forbidden))}"
            )
        missing = [s for s in required_exports if s not in exported]
        if missing:
            raise SystemExit(f"ERROR: {so} is missing required export(s): {missing}")
        if required_exports:
            print(f"  Exports OK: {so.name} exports {required_exports}")


def build_host_so(
    tc: dict[str, Any],
    sdl2_src: Path,
    sdl2_mixer_src: Path,
    sdl2_so: Path,
    sdl2_mixer_so: Path,
    out_so: Path,
) -> None:
    out_so.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        tc["clang"],
        "-shared", "-fPIC", "-O2", "-Wall", "-Wextra",
        "-Werror=implicit-function-declaration",
        "-DCHIMERA_SDL2_DYNAMIC_RT=1",
        "-DCHIMERA_ENABLE_SDL2_MIXER=1",
        "-DCHIMERA_HAVE_SDL2_MIXER=1",
        f"-I{REPO_ROOT / 'rust' / 'crates' / 'chimera-codegen' / 'include'}",
        f"-I{REPO_ROOT / 'runtime' / 'android'}",
        f"-I{sdl2_src / 'include'}",
        f"-I{sdl2_mixer_src / 'include'}",
        str(REPO_ROOT / "runtime" / "android" / "chimera_sdl2_bridge.c"),
        str(REPO_ROOT / "runtime" / "android" / "chimera_sdl_entry.c"),
        f"-L{sdl2_so.parent}", "-lSDL2",
        f"-L{sdl2_mixer_so.parent}", "-lSDL2_mixer",
        "-ldl", "-llog", "-landroid",
        "-Wl,-z,max-page-size=16384",
        "-Wl,-z,common-page-size=16384",
        "-Wl,-z,noexecstack",
        "-Wl,--no-undefined",
        "-Wl,-soname,libcanopus_host.so",
        "-o", str(out_so),
    ]
    run(cmd)


def build_guest_so(
    tc: dict[str, Any],
    guest_obj: Path,
    guest_rt_c: Path,
    host_so: Path,
    out_so: Path,
) -> None:
    out_so.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        tc["clang"],
        "-shared", "-fPIC", "-O2",
        "-DCHIMERA_BUILD_SHARED",
        f"-I{REPO_ROOT / 'rust' / 'crates' / 'chimera-codegen' / 'include'}",
        f"-I{REPO_ROOT / 'runtime' / 'win32'}",
        str(guest_obj),
        str(guest_rt_c),
        str(REPO_ROOT / "runtime" / "win32" / "chimera_win32_rt.c"),
        str(REPO_ROOT / "runtime" / "win32" / "chimera_win32_ucrt_ext.c"),
        f"-L{host_so.parent}", "-lcanopus_host",
        "-lm", "-ldl", "-llog",
        "-Wl,-z,max-page-size=16384",
        "-Wl,-z,common-page-size=16384",
        "-Wl,-z,noexecstack",
        "-Wl,-soname,libcanopus_guest.so",
        "-o", str(out_so),
    ]
    run(cmd)


def verify_zip_so_alignment(apk_path: Path, align: int = 16384) -> None:
    data = apk_path.read_bytes()
    with zipfile.ZipFile(apk_path, "r") as zf:
        for info in zf.infolist():
            if info.filename.startswith("lib/") and info.filename.endswith(".so"):
                if info.compress_type != zipfile.ZIP_STORED:
                    raise SystemExit(f"ERROR: {info.filename} must be ZIP_STORED (uncompressed)")
                off = info.header_offset
                sig, _, _, _, _, _, _, _, _, fname_len, extra_len = struct.unpack_from("<IHHHHHIIIHH", data, off)
                if sig != 0x04034B50:
                    raise SystemExit(f"ERROR: Invalid zip local header for {info.filename}")
                data_off = off + 30 + fname_len + extra_len
                if data_off % align != 0:
                    raise SystemExit(f"ERROR: {info.filename} data offset {data_off:#x} is not {align}-byte aligned")
                print(f"  APK zipalign OK: {info.filename} @ offset {data_off:#x} (mod {align} == 0)")


def write_aligned_stored(zf: zipfile.ZipFile, arcname: str, data: bytes, align: int) -> None:
    """Write a ZIP_STORED entry whose payload offset is aligned to `align` bytes."""
    zi = zipfile.ZipInfo(arcname, date_time=(1980, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_STORED
    zi.create_system = 0
    zi.external_attr = 0o100644 << 16
    base_off = zf.fp.tell() + 30 + len(arcname.encode("utf-8"))
    rem = base_off % align
    if rem != 0:
        pad = (align - rem) % align
        if pad < 4:
            pad += align
        zi.extra = struct.pack("<HH", 0xD935, pad - 4) + (b"\x00" * (pad - 4))
    zf.writestr(zi, data, compress_type=zipfile.ZIP_STORED)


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
        "# 3. Compile libcanopus_host.so (SDL2 + SDL2_mixer + dynamic RT bridge):",
        "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang "
        "-shared -fPIC -O2 -DCHIMERA_SDL2_DYNAMIC_RT=1 -DCHIMERA_ENABLE_SDL2_MIXER=1 -DCHIMERA_HAVE_SDL2_MIXER=1 "
        "-Irust/crates/chimera-codegen/include -Iruntime/android -Ithird_party/SDL2/include -Ithird_party/SDL2_mixer/include "
        "runtime/android/chimera_sdl2_bridge.c runtime/android/chimera_sdl_entry.c "
        "-Lbuild/android-sdl2/libs/arm64-v8a -lSDL2 -Lbuild/android-sdl2-mixer/libs/arm64-v8a -lSDL2_mixer "
        "-ldl -llog -landroid -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 -Wl,--no-undefined "
        "-Wl,-soname,libcanopus_host.so -o build/win32-apk/work/libcanopus_host.so",
        "# 4. Link translated guest AArch64 object + Win32 runtime into 16 KiB-aligned libcanopus_guest.so:",
        "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang "
        "-shared -fPIC -O2 -DCHIMERA_BUILD_SHARED -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 "
        f"-Irust/crates/chimera-codegen/include -Iruntime/win32 {args.guest_obj or '<guest.o>'} "
        f"{args.guest_rt_c or '<guest.rt.c>'} runtime/win32/chimera_win32_rt.c runtime/win32/chimera_win32_ucrt_ext.c "
        "-Lbuild/win32-apk/work -lcanopus_host -lm -ldl -llog -Wl,-soname,libcanopus_guest.so "
        "-o build/win32-apk/work/libcanopus_guest.so",
        "# 5. Build and sign 16 KiB-aligned arm64-v8a APK:",
        f"ANDROID_NDK_HOME=/path/to/android-ndk-r30 ANDROID_HOME=/path/to/android-sdk "
        f"python3 tools/v2/build_win32_apk.py --pe {args.pe} --guest-obj {args.guest_obj or '<guest.o>'} "
        f"--guest-rt-c {args.guest_rt_c or '<guest.rt.c>'} --assets-dir {args.assets_dir or '<assets_dir>'} "
        f"--package {pkg} --app-label \"{args.app_label}\" --output {out_apk}",
        "# 6. Install and launch on a physical arm64-v8a Android device:",
        f"adb install -r {out_apk}",
        f"adb shell am start -n {pkg}/dev.chimera.host.CanopusGameActivity",
        "adb logcat -s CanopusGameActivity SDL SDL/APP CanopusHost CanopusSDL2",
    ]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Canopus v2.8 Windows PE32+ -> arm64-v8a Android APK Packager")
    ap.add_argument("--pe", type=Path, required=True, help="Original Windows x86-64 PE32+ executable")
    ap.add_argument("--guest-so", type=Path, help="Optional pre-linked AArch64 libcanopus_guest.so")
    ap.add_argument("--guest-obj", type=Path, help="Pre-translated AArch64 guest .o from chimera-compile")
    ap.add_argument("--guest-rt-c", type=Path, help="Generated runtime C companion .rt.c from chimera-compile")
    ap.add_argument("--assets-dir", type=Path, help="User-authorized game asset root directory (recursive)")
    ap.add_argument("--sdl2-so", type=Path, default=REPO_ROOT / "build/android-sdl2/libs/arm64-v8a/libSDL2.so")
    ap.add_argument("--sdl2-mixer-so", type=Path, default=REPO_ROOT / "build/android-sdl2-mixer/libs/arm64-v8a/libSDL2_mixer.so")
    ap.add_argument("--sdl2-src", type=Path, help="Path to libsdl-org/SDL release-2.32.2")
    ap.add_argument("--sdl2-mixer-src", type=Path, help="Path to libsdl-org/SDL_mixer release-2.8.1")
    ap.add_argument("--host-so", type=Path, help="Optional prebuilt libcanopus_host.so")
    ap.add_argument("--package", default="dev.chimera.cdogs", help="Android applicationId / package name")
    ap.add_argument("--app-label", default="Canopus C-Dogs SDL", help="Android launcher label")
    ap.add_argument("--output", type=Path, default=Path("build/canopus-win32-arm64.apk"), help="Output APK path")
    ap.add_argument("--work-dir", type=Path, default=REPO_ROOT / "build/win32-apk/work", help="Intermediate build directory")
    ap.add_argument("--debug-keystore", type=Path, help="Path to debug keystore")
    ap.add_argument("--manifest-out", type=Path, help="Write JSON dependency & packaging manifest here")
    ap.add_argument("--offline-handoff", action="store_true", help="Force offline handoff manifest without requiring NDK/SDK")
    ap.add_argument("--skip-guest-check", action="store_true", help="Skip ELF/export validation of guest .so")
    args = ap.parse_args(argv)

    pe_info = inspect_pe32_plus(args.pe)
    guest_obj_info = inspect_elf_aarch64(args.guest_obj) if args.guest_obj and args.guest_obj.is_file() else None
    guest_so_info = inspect_elf_aarch64(args.guest_so) if args.guest_so and args.guest_so.is_file() else None
    assets = collect_recursive_assets(args.assets_dir)
    tc = detect_android_toolchain()

    mode = "apk_build" if (tc["ready_for_apk"] and not args.offline_handoff) else "offline_handoff"

    manifest: dict[str, Any] = {
        "schema": "canopus-v2.8-win32-apk-manifest-v1",
        "abi": "arm64-v8a",
        "page_alignment_bytes": 16384,
        "package": args.package,
        "app_label": args.app_label,
        "activity": "dev.chimera.host.CanopusGameActivity",
        "pe_guest": pe_info,
        "translated_aarch64_obj": guest_obj_info,
        "guest_so": guest_so_info,
        "guest_rt_c": str(args.guest_rt_c) if args.guest_rt_c else None,
        "native_libraries": [
            {"name": "libSDL2.so", "version": "release-2.32.2", "license": "zlib", "present": args.sdl2_so.is_file()},
            {"name": "libSDL2_mixer.so", "version": "release-2.8.1", "license": "zlib", "present": args.sdl2_mixer_so.is_file()},
            {
                "name": "libcanopus_host.so",
                "sources": [
                    "runtime/android/chimera_sdl2_bridge.c",
                    "runtime/android/chimera_sdl_entry.c",
                ],
            },
            {
                "name": "libcanopus_guest.so",
                "source_so": str(args.guest_so) if args.guest_so else None,
                "source_obj": str(args.guest_obj) if args.guest_obj else None,
                "runtime_sources": [
                    "runtime/win32/chimera_win32_rt.c",
                    "runtime/win32/chimera_win32_ucrt_ext.c",
                ],
            },
        ],
        "assets_count": len(assets),
        "assets_sample": [rel for _, rel in assets[:20]],
        "toolchain": tc,
        "mode": mode,
        "local_commands": build_local_commands(args),
    }

    manifest_path = args.manifest_out or args.output.with_suffix(".manifest.json")
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    if mode == "offline_handoff":
        print(f"CANOPUS_WIN32_APK_OFFLINE_HANDOFF manifest={manifest_path} assets={len(assets)} abi=arm64-v8a align=16384")
        return 0

    if args.guest_so:
        if not args.guest_so.is_file():
            raise SystemExit(f"ERROR: --guest-so not found: {args.guest_so}")
    else:
        if not args.guest_obj or not args.guest_obj.is_file():
            raise SystemExit("ERROR: Provide --guest-so or both --guest-obj and --guest-rt-c")
        if not args.guest_rt_c or not args.guest_rt_c.is_file():
            raise SystemExit("ERROR: --guest-rt-c is required when linking from --guest-obj")

    sdl2_src = find_first_dir([args.sdl2_src, *DEFAULT_SDL2_SRC_CANDIDATES])
    sdl2_mixer_src = find_first_dir([args.sdl2_mixer_src, *DEFAULT_SDL2_MIXER_SRC_CANDIDATES])
    if not args.host_so and (not sdl2_src or not sdl2_mixer_src):
        raise SystemExit(
            "ERROR: SDL2 and SDL2_mixer source headers are required to build libcanopus_host.so "
            "(pass --sdl2-src / --sdl2-mixer-src or populate third_party/SDL2 & third_party/SDL2_mixer)"
        )

    tool_env = os.environ.copy()
    if tc.get("java_home"):
        tool_env["JAVA_HOME"] = tc["java_home"]
        tool_env["PATH"] = f"{Path(tc['java_home']) / 'bin'}:{tool_env.get('PATH', '')}"

    work = args.work_dir.resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True, exist_ok=True)
    out_apk = args.output.resolve()
    out_apk.parent.mkdir(parents=True, exist_ok=True)

    # 1. Ensure libSDL2.so and libSDL2_mixer.so exist and verify them.
    sdl2_so = args.sdl2_so.resolve()
    if not sdl2_so.is_file():
        if not sdl2_src:
            raise SystemExit(f"ERROR: libSDL2.so missing at {sdl2_so} and SDL2_SRC unavailable")
        build_env = tool_env.copy()
        build_env["ANDROID_NDK_HOME"] = tc["ndk"]
        build_env["SDL2_SRC"] = str(sdl2_src)
        run(["bash", str(REPO_ROOT / "tools/v2/build_sdl2_android.sh")], env=build_env)
    verify_shared_lib(tc["readelf"], sdl2_so, ["SDL_Init", "SDL_CreateWindow", "SDL_RenderCopyEx", "SDL_OpenAudioDevice"])

    sdl2_mixer_so = args.sdl2_mixer_so.resolve()
    if not sdl2_mixer_so.is_file():
        if not sdl2_src or not sdl2_mixer_src:
            raise SystemExit(f"ERROR: libSDL2_mixer.so missing at {sdl2_mixer_so} and SDL2_MIXER_SRC unavailable")
        build_env = tool_env.copy()
        build_env["ANDROID_NDK_HOME"] = tc["ndk"]
        build_env["SDL2_SRC"] = str(sdl2_src)
        build_env["SDL2_MIXER_SRC"] = str(sdl2_mixer_src)
        build_env["SDL2_SO"] = str(sdl2_so)
        run(["bash", str(REPO_ROOT / "tools/v2/build_sdl2_mixer_android.sh")], env=build_env)
    verify_shared_lib(tc["readelf"], sdl2_mixer_so, ["Mix_OpenAudioDevice", "Mix_LoadWAV", "Mix_PlayChannel", "Mix_PlayMusic"])

    # 2. Build/verify libcanopus_host.so.
    host_so = args.host_so.resolve() if args.host_so else (work / "libcanopus_host.so")
    if not args.host_so:
        assert sdl2_src is not None and sdl2_mixer_src is not None
        build_host_so(tc, sdl2_src, sdl2_mixer_src, sdl2_so, sdl2_mixer_so, host_so)
    verify_shared_lib(
        tc["readelf"],
        host_so,
        ["SDL_main", "chimera_sdl2_thunk", "chimera_host_thunk"],
        forbidden_undefined_prefixes=("chimera_rt_",),
    )

    # 3. Link or verify libcanopus_guest.so.
    if args.guest_so:
        guest_so = args.guest_so.resolve()
        if not args.skip_guest_check:
            verify_shared_lib(tc["readelf"], guest_so, ["canopus_guest_run"])
    else:
        guest_so = work / "libcanopus_guest.so"
        build_guest_so(tc, args.guest_obj.resolve(), args.guest_rt_c.resolve(), host_so, guest_so)
        if not args.skip_guest_check:
            verify_shared_lib(
                tc["readelf"],
                guest_so,
                ["canopus_guest_run", "chimera_win32_thunk", "chimera_host_init_globals", "chimera_rt_pop64"],
            )

    # 4. Stage resources (applying --app-label) & compile/link with aapt2.
    staged_res = work / "res"
    shutil.copytree(HOST_DIR / "src" / "main" / "res", staged_res)
    strings_xml = staged_res / "values" / "strings.xml"
    strings_xml.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<resources>\n"
        f'    <string name="app_name">{xml_escape(args.app_label)}</string>\n'
        "</resources>\n",
        encoding="utf-8",
    )

    res_zip = work / "res.zip"
    base_apk = work / "base.apk"
    gen_dir = work / "gen"
    gen_dir.mkdir(parents=True, exist_ok=True)
    run([tc["aapt2"], "compile", "--dir", str(staged_res), "-o", str(res_zip)], env=tool_env)
    run([
        tc["aapt2"], "link",
        "-I", tc["android_jar"],
        "--manifest", str(HOST_DIR / "AndroidManifest.xml"),
        "--rename-manifest-package", args.package,
        "--min-sdk-version", "28",
        "--target-sdk-version", "34",
        "--java", str(gen_dir),
        "-o", str(base_apk),
        str(res_zip),
    ], env=tool_env)

    # 5. Compile Java sources (org.libsdl.app.* + CanopusGameActivity + R.java).
    java_sources = sorted((HOST_DIR / "src" / "main" / "java").rglob("*.java"))
    java_sources += sorted(gen_dir.rglob("*.java"))
    classes_dir = work / "classes"
    classes_dir.mkdir(parents=True, exist_ok=True)
    run([
        tc["javac"],
        "--release", "8",
        "-encoding", "UTF-8",
        "-Xlint:-options",
        "-classpath", tc["android_jar"],
        "-d", str(classes_dir),
        *[str(p) for p in java_sources],
    ], env=tool_env)

    # 6. Dex with d8.
    dex_dir = work / "dex"
    dex_dir.mkdir(parents=True, exist_ok=True)
    class_files = sorted(classes_dir.rglob("*.class"))
    run([
        tc["d8"],
        "--min-api", "28",
        "--lib", tc["android_jar"],
        "--output", str(dex_dir),
        *[str(p) for p in class_files],
    ], env=tool_env)
    dex_path = dex_dir / "classes.dex"
    if not dex_path.is_file():
        raise SystemExit(f"ERROR: d8 did not produce {dex_path}")

    # 7. Assemble unaligned APK (native .so files stored uncompressed & 16 KiB aligned).
    print(f"Bundling {len(assets)} asset file(s) from {args.assets_dir or '(none)'}")
    unaligned = work / "unaligned.apk"
    aligned = work / "aligned.apk"
    zipalign_help = subprocess.run([tc["zipalign"]], capture_output=True, text=True).stderr
    has_p16 = ("-P <pagesize_kb>" in zipalign_help) or ("-P " in zipalign_help)

    with zipfile.ZipFile(base_apk, "r") as zin, zipfile.ZipFile(unaligned, "w") as zout:
        for info in zin.infolist():
            payload = zin.read(info.filename)
            if info.compress_type == zipfile.ZIP_STORED:
                write_aligned_stored(zout, info.filename, payload, 4)
            else:
                zout.writestr(info, payload)
        zout.write(dex_path, "classes.dex", compress_type=zipfile.ZIP_DEFLATED)
        for src, arcname in (
            (sdl2_so, "lib/arm64-v8a/libSDL2.so"),
            (sdl2_mixer_so, "lib/arm64-v8a/libSDL2_mixer.so"),
            (host_so, "lib/arm64-v8a/libcanopus_host.so"),
            (guest_so, "lib/arm64-v8a/libcanopus_guest.so"),
        ):
            write_aligned_stored(zout, arcname, src.read_bytes(), 16384)
        for src, rel in assets:
            zout.write(src, f"assets/{rel}", compress_type=zipfile.ZIP_DEFLATED)

    # 8. 16 KiB zipalign.
    if has_p16:
        run([tc["zipalign"], "-f", "-P", "16", "4", str(unaligned), str(aligned)], env=tool_env)
    else:
        shutil.copy2(unaligned, aligned)
        run([tc["zipalign"], "-c", "-p", "4", str(aligned)], env=tool_env)
    verify_zip_so_alignment(aligned, 16384)

    # 9. Sign with debug keystore.
    ks = args.debug_keystore.resolve() if args.debug_keystore else (REPO_ROOT / "build" / "apk" / "debug.keystore")
    if not ks.is_file():
        ks.parent.mkdir(parents=True, exist_ok=True)
        run([
            tc["keytool"], "-genkeypair", "-v",
            "-keystore", str(ks),
            "-storepass", "android",
            "-alias", "androiddebugkey",
            "-keypass", "android",
            "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000",
            "-dname", "CN=Canopus Debug,O=Canopus,C=US",
        ], env=tool_env)

    run([
        tc["apksigner"], "sign",
        "--ks", str(ks),
        "--ks-pass", "pass:android",
        "--key-pass", "pass:android",
        "--ks-key-alias", "androiddebugkey",
        "--out", str(out_apk),
        str(aligned),
    ], env=tool_env)

    verify_zip_so_alignment(out_apk, 16384)
    run([tc["apksigner"], "verify", "--print-certs", str(out_apk)], env=tool_env)
    apk_sha256 = sha256_file(out_apk)
    print(f"CANOPUS_WIN32_APK_BUILT apk={out_apk} manifest={manifest_path} sha256={apk_sha256} assets={len(assets)}")
    print(f"  Size:    {out_apk.stat().st_size} bytes")
    print(f"  Install: adb install -r {out_apk}")
    print(f"  Launch:  adb shell am start -n {args.package}/dev.chimera.host.CanopusGameActivity")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
