#!/usr/bin/env python3
"""Package Canopus-translated ARM64 libcanopus_guest.so into a signed, 16 KiB-aligned APK.

Assembles:
  - Genuine official libSDL2.so (libsdl-org/SDL release-2.32.2, arm64-v8a)
  - libcanopus_host.so (SDL_main + thread-safe SDL2 bridge runtime)
  - libcanopus_guest.so (Canopus-compiled ARM64 guest binary exporting canopus_guest_run)
  - classes.dex (official org.libsdl.app.* + CanopusGameActivity with touch controls)
  - AndroidManifest.xml + resources + BMP/WAV game assets

Never invokes adb; prints the exact install/launch command for physical verification.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
HOST_DIR = REPO_ROOT / "android" / "chimera-host"
DEFAULT_SDL2_SRC = Path("/home/etamania/canopus-external/sdl2")
DEFAULT_SDL2_SO = REPO_ROOT / "build" / "android-sdl2" / "libs" / "arm64-v8a" / "libSDL2.so"
DEFAULT_ASSETS_CANDIDATES = [
    Path("/tmp/star_inspect/SDL2-game-linux/assets"),
    Path("/home/etamania/canopus-external/sdl2-game/assets"),
]
DEFAULT_OUT = REPO_ROOT / "build" / "apk" / "canopus-star-arm64.apk"
DEFAULT_WORK = REPO_ROOT / "build" / "apk" / "work"


def find_first_dir(candidates: list[Path]) -> Path | None:
    for c in candidates:
        if c and c.is_dir():
            return c.resolve()
    return None


def find_first_file(candidates: list[Path]) -> Path | None:
    for c in candidates:
        if c and c.is_file():
            return c.resolve()
    return None


def resolve_toolchain() -> dict[str, Path]:
    home = Path.home()
    env = os.environ

    jdk_candidates = [
        Path(env["JAVA_HOME"]) if env.get("JAVA_HOME") else Path("/__none__"),
        home / "canopus-tools" / "jdk-17",
    ]
    sdk_candidates = [
        Path(env["ANDROID_SDK_ROOT"]) if env.get("ANDROID_SDK_ROOT") else Path("/__none__"),
        Path(env["ANDROID_HOME"]) if env.get("ANDROID_HOME") else Path("/__none__"),
        home / "canopus-tools" / "android-sdk",
    ]
    ndk_candidates = [
        Path(env["ANDROID_NDK_HOME"]) if env.get("ANDROID_NDK_HOME") else Path("/__none__"),
        home / "canopus-tools" / "android-ndk-r30",
        home / "chimera" / "build" / "sprint2" / "android-ndk-r30",
    ]

    jdk = find_first_dir(jdk_candidates)
    sdk = find_first_dir(sdk_candidates)
    ndk = find_first_dir(ndk_candidates)

    missing: list[str] = []
    tools: dict[str, Path] = {}

    javac = (jdk / "bin" / "javac") if jdk else Path(shutil.which("javac") or "/__none__")
    keytool = (jdk / "bin" / "keytool") if jdk else Path(shutil.which("keytool") or "/__none__")
    if javac.is_file():
        tools["javac"] = javac
    else:
        missing.append("javac (set JAVA_HOME or install JDK 17 at ~/canopus-tools/jdk-17)")
    if keytool.is_file():
        tools["keytool"] = keytool
    else:
        missing.append("keytool (bundled with JDK 17)")

    if ndk and (ndk / "ndk-build").exists():
        tools["ndk"] = ndk
        cc = ndk / "toolchains" / "llvm" / "prebuilt" / "linux-x86_64" / "bin" / "aarch64-linux-android28-clang"
        readelf = ndk / "toolchains" / "llvm" / "prebuilt" / "linux-x86_64" / "bin" / "llvm-readelf"
        if cc.is_file():
            tools["clang"] = cc
        else:
            missing.append(f"NDK clang ({cc})")
        if readelf.is_file():
            tools["readelf"] = readelf
        elif shutil.which("readelf"):
            tools["readelf"] = Path(shutil.which("readelf"))  # type: ignore[arg-type]
        else:
            missing.append("llvm-readelf / readelf")
    else:
        missing.append("ANDROID_NDK_HOME (expected ~/canopus-tools/android-ndk-r30 or ~/chimera/build/sprint2/android-ndk-r30)")

    build_tools_dirs: list[Path] = []
    platform_jars: list[Path] = []
    if sdk:
        bt_root = sdk / "build-tools"
        if bt_root.is_dir():
            build_tools_dirs = sorted([d for d in bt_root.iterdir() if d.is_dir()], reverse=True)
        pl_root = sdk / "platforms"
        if pl_root.is_dir():
            platform_jars = sorted(pl_root.glob("android-*/android.jar"), reverse=True)

    for name in ("aapt2", "d8", "zipalign", "apksigner"):
        cand = find_first_file([d / name for d in build_tools_dirs])
        if not cand and shutil.which(name):
            cand = Path(shutil.which(name))  # type: ignore[arg-type]
        if cand:
            tools[name] = cand
        else:
            missing.append(f"{name} (expected under ANDROID_SDK_ROOT/build-tools/<ver>/{name})")

    android_jar = find_first_file(platform_jars)
    if android_jar:
        tools["android_jar"] = android_jar
    else:
        missing.append("android.jar (expected under ANDROID_SDK_ROOT/platforms/android-34/android.jar)")

    if jdk:
        tools["java_home"] = jdk
    if sdk:
        tools["sdk_root"] = sdk

    if missing:
        msg = "Missing required Android packaging tool(s):\n" + "\n".join(f"  - {m}" for m in missing)
        raise SystemExit(msg)
    return tools


def run(cmd: list[str], env: dict[str, str] | None = None, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    print("+", " ".join(str(x) for x in cmd))
    return subprocess.run(cmd, env=env, cwd=cwd, check=True, text=True)


def verify_shared_lib(readelf: Path, so: Path, required_exports: list[str], check_align: bool = True) -> None:
    if not so.is_file():
        raise SystemExit(f"ERROR: Shared library not found: {so}")
    hdr = subprocess.check_output([str(readelf), "-hW", str(so)], text=True)
    if "AArch64" not in hdr:
        raise SystemExit(f"ERROR: {so} is not EM_AARCH64")
    if "DYN (Shared object file)" not in hdr:
        raise SystemExit(f"ERROR: {so} is not ET_DYN shared object")

    if check_align:
        ph = subprocess.check_output([str(readelf), "-lW", str(so)], text=True)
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

    if required_exports:
        syms_out = subprocess.check_output([str(readelf), "--dyn-syms", "-W", str(so)], text=True)
        exported: set[str] = set()
        for line in syms_out.splitlines():
            parts = line.split()
            if len(parts) >= 8 and parts[3] == "FUNC" and parts[6] != "UND":
                exported.add(parts[7].split("@")[0])
        missing = [s for s in required_exports if s not in exported]
        if missing:
            raise SystemExit(f"ERROR: {so} is missing required export(s): {missing}")
        print(f"  Exports OK: {so.name} exports {required_exports}")


def build_host_so(tools: dict[str, Path], sdl2_src: Path, sdl2_so: Path, out_so: Path) -> None:
    out_so.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(tools["clang"]),
        "-shared", "-fPIC", "-O2", "-Wall", "-Wextra",
        "-Werror=implicit-function-declaration",
        "-DCHIMERA_SDL2_DYNAMIC_RT=1",
        f"-I{REPO_ROOT / 'rust' / 'crates' / 'chimera-codegen' / 'include'}",
        f"-I{REPO_ROOT / 'runtime' / 'android'}",
        f"-I{sdl2_src / 'include'}",
        str(REPO_ROOT / "runtime" / "android" / "chimera_sdl2_bridge.c"),
        str(REPO_ROOT / "runtime" / "android" / "chimera_sdl_entry.c"),
        f"-L{sdl2_so.parent}", "-lSDL2", "-ldl", "-llog", "-landroid",
        "-Wl,-z,max-page-size=16384",
        "-Wl,-z,common-page-size=16384",
        "-Wl,-z,noexecstack",
        "-Wl,--no-undefined",
        "-Wl,-soname,libcanopus_host.so",
        "-o", str(out_so),
    ]
    run(cmd)


def collect_assets(assets_dir: Path) -> list[tuple[Path, str]]:
    items: list[tuple[Path, str]] = []
    if not assets_dir.is_dir():
        return items
    allowed_subdirs = {"img": {".bmp", ".png"}, "fonts": {".bmp", ".png"}, "audio": {".wav", ".ogg"}}
    for sub, exts in allowed_subdirs.items():
        d = assets_dir / sub
        if not d.is_dir():
            continue
        for p in sorted(d.rglob("*")):
            if p.is_file() and p.suffix.lower() in exts:
                rel = p.relative_to(assets_dir).as_posix()
                items.append((p, f"assets/{rel}"))
    return items


def verify_zip_so_alignment(apk_path: Path, align: int = 16384) -> None:
    with open(apk_path, "rb") as f:
        data = f.read()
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


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--guest-so", required=True, type=Path, help="Canopus-compiled ARM64 libcanopus_guest.so")
    ap.add_argument("--sdl2-so", type=Path, default=DEFAULT_SDL2_SO, help="Path to built arm64-v8a libSDL2.so")
    ap.add_argument("--sdl2-src", type=Path, default=DEFAULT_SDL2_SRC, help="Path to libsdl-org/SDL release-2.32.2")
    ap.add_argument("--host-so", type=Path, default=None, help="Optional prebuilt libcanopus_host.so")
    ap.add_argument("--assets-dir", type=Path, default=None, help="Path to star game assets/ dir")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT, help="Output signed APK path")
    ap.add_argument("--work-dir", type=Path, default=DEFAULT_WORK, help="Intermediate build directory")
    ap.add_argument("--debug-keystore", type=Path, default=None, help="Path to debug keystore")
    ap.add_argument("--package", default="dev.chimera.host", help="Android package name (matches manifest)")
    ap.add_argument("--skip-guest-check", action="store_true", help="Skip ELF/export validation of guest .so")
    args = ap.parse_args()

    tools = resolve_toolchain()
    tool_env = os.environ.copy()
    if "java_home" in tools:
        tool_env["JAVA_HOME"] = str(tools["java_home"])
        tool_env["PATH"] = f"{tools['java_home'] / 'bin'}:{tool_env.get('PATH', '')}"

    work = args.work_dir.resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True, exist_ok=True)
    args.out.resolve().parent.mkdir(parents=True, exist_ok=True)

    # 1. Ensure libSDL2.so exists and verify it.
    sdl2_so = args.sdl2_so.resolve()
    if not sdl2_so.is_file():
        print(f"libSDL2.so missing at {sdl2_so}; building via tools/v2/build_sdl2_android.sh...")
        build_env = tool_env.copy()
        build_env["ANDROID_NDK_HOME"] = str(tools["ndk"])
        build_env["SDL2_SRC"] = str(args.sdl2_src.resolve())
        run(["bash", str(REPO_ROOT / "tools" / "v2" / "build_sdl2_android.sh")], env=build_env)
    verify_shared_lib(tools["readelf"], sdl2_so, ["SDL_Init", "SDL_CreateWindow", "SDL_RenderCopyEx", "SDL_OpenAudioDevice"])

    # 2. Build/verify libcanopus_host.so.
    host_so = args.host_so.resolve() if args.host_so else (work / "libcanopus_host.so")
    if not args.host_so:
        build_host_so(tools, args.sdl2_src.resolve(), sdl2_so, host_so)
    verify_shared_lib(tools["readelf"], host_so, ["SDL_main", "chimera_sdl2_thunk", "chimera_host_thunk"])

    # 3. Verify genuine Canopus-compiled libcanopus_guest.so.
    guest_so = args.guest_so.resolve()
    if not args.skip_guest_check:
        verify_shared_lib(tools["readelf"], guest_so, ["canopus_guest_run"])
    elif not guest_so.is_file():
        raise SystemExit(f"ERROR: guest .so not found: {guest_so}")

    # 4. Compile resources & link manifest with aapt2.
    res_zip = work / "res.zip"
    base_apk = work / "base.apk"
    gen_dir = work / "gen"
    gen_dir.mkdir(parents=True, exist_ok=True)
    run([str(tools["aapt2"]), "compile", "--dir", str(HOST_DIR / "src" / "main" / "res"), "-o", str(res_zip)], env=tool_env)
    run([
        str(tools["aapt2"]), "link",
        "-I", str(tools["android_jar"]),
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
        str(tools["javac"]),
        "--release", "8",
        "-encoding", "UTF-8",
        "-Xlint:-options",
        "-classpath", str(tools["android_jar"]),
        "-d", str(classes_dir),
        *[str(p) for p in java_sources],
    ], env=tool_env)

    # 6. Dex with d8.
    dex_dir = work / "dex"
    dex_dir.mkdir(parents=True, exist_ok=True)
    class_files = sorted(classes_dir.rglob("*.class"))
    run([
        str(tools["d8"]),
        "--min-api", "28",
        "--lib", str(tools["android_jar"]),
        "--output", str(dex_dir),
        *[str(p) for p in class_files],
    ], env=tool_env)
    dex_path = dex_dir / "classes.dex"
    if not dex_path.is_file():
        raise SystemExit(f"ERROR: d8 did not produce {dex_path}")

    # 7. Assemble unaligned APK (native .so files stored uncompressed).
    assets_dir = args.assets_dir.resolve() if args.assets_dir else find_first_dir(DEFAULT_ASSETS_CANDIDATES)
    assets = collect_assets(assets_dir) if assets_dir else []
    print(f"Bundling {len(assets)} asset file(s) from {assets_dir or '(none)'}")

    def write_aligned_stored(zf: zipfile.ZipFile, arcname: str, data: bytes, align: int) -> None:
        # Android zipalign TLV (tag 0xD935) ensures data offset % align == 0.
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

    unaligned = work / "unaligned.apk"
    aligned = work / "aligned.apk"
    zipalign_help = subprocess.run([str(tools["zipalign"])], capture_output=True, text=True).stderr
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
            (host_so, "lib/arm64-v8a/libcanopus_host.so"),
            (guest_so, "lib/arm64-v8a/libcanopus_guest.so"),
        ):
            write_aligned_stored(zout, arcname, src.read_bytes(), 16384)
        for src, arcname in assets:
            zout.write(src, arcname, compress_type=zipfile.ZIP_DEFLATED)
            print(f"  + {arcname} ({src.stat().st_size} bytes)")

    # 8. 16 KiB zipalign (use zipalign -P 16 when available; otherwise verify our 0xD935 16 KiB alignment).
    if has_p16:
        run([str(tools["zipalign"]), "-f", "-P", "16", "4", str(unaligned), str(aligned)], env=tool_env)
    else:
        shutil.copy2(unaligned, aligned)
        run([str(tools["zipalign"]), "-c", "-p", "4", str(aligned)], env=tool_env)
    verify_zip_so_alignment(aligned, 16384)

    # 9. Sign with debug keystore.
    ks = args.debug_keystore.resolve() if args.debug_keystore else (REPO_ROOT / "build" / "apk" / "debug.keystore")
    if not ks.is_file():
        ks.parent.mkdir(parents=True, exist_ok=True)
        run([
            str(tools["keytool"]), "-genkeypair", "-v",
            "-keystore", str(ks),
            "-storepass", "android",
            "-alias", "androiddebugkey",
            "-keypass", "android",
            "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000",
            "-dname", "CN=Canopus Debug,O=Canopus,C=US",
        ], env=tool_env)

    out_apk = args.out.resolve()
    run([
        str(tools["apksigner"]), "sign",
        "--ks", str(ks),
        "--ks-pass", "pass:android",
        "--key-pass", "pass:android",
        "--ks-key-alias", "androiddebugkey",
        "--out", str(out_apk),
        str(aligned),
    ], env=tool_env)

    verify_zip_so_alignment(out_apk, 16384)
    run([str(tools["apksigner"]), "verify", "--print-certs", str(out_apk)], env=tool_env)
    sha256 = hashlib.sha256(out_apk.read_bytes()).hexdigest()
    print(f"\nSUCCESS: {out_apk}")
    print(f"  Size:   {out_apk.stat().st_size} bytes")
    print(f"  SHA256: {sha256}")
    print(f"  Install: adb -s ZD2224M2ZX install -r {out_apk}")
    print(f"  Launch:  adb -s ZD2224M2ZX shell am start -n {args.package}/dev.chimera.host.CanopusGameActivity")
    return 0


if __name__ == "__main__":
    sys.exit(main())
