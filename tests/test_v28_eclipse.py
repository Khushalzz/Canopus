"""Regression tests for Canopus v2.8 — Operation Eclipse (Windows PE32+ -> Native ARM64 Android)."""
from __future__ import annotations

import json
import struct
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_minimal_pe32_plus(path: Path) -> None:
    """Create a minimal valid Windows x86-64 PE32+ header for packager tests."""
    buf = bytearray(0x200)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x84, 0x8664)  # IMAGE_FILE_MACHINE_AMD64
    struct.pack_into("<H", buf, 0x80 + 24, 0x20B)  # PE32+ magic
    struct.pack_into("<I", buf, 0x80 + 24 + 16, 0x1000)  # entry RVA
    struct.pack_into("<Q", buf, 0x80 + 24 + 24, 0x140000000)  # image_base
    path.write_bytes(bytes(buf))


def _make_minimal_aarch64_elf_rel(path: Path) -> None:
    """Create a minimal valid EM_AARCH64 ET_REL ELF header."""
    buf = bytearray(64)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    struct.pack_into("<HH", buf, 16, 1, 183)  # ET_REL, EM_AARCH64
    path.write_bytes(bytes(buf))


def test_build_win32_apk_offline_handoff_and_manifest(tmp_path: Path) -> None:
    pe = tmp_path / "game.exe"
    obj = tmp_path / "game.o"
    rtc = tmp_path / "game.rt.c"
    assets = tmp_path / "assets"
    (assets / "graphics").mkdir(parents=True)
    (assets / "graphics" / "hero.png").write_bytes(b"PNGDATA")
    (assets / "sounds").mkdir(parents=True)
    (assets / "sounds" / "fire.wav").write_bytes(b"RIFFDATA")
    _make_minimal_pe32_plus(pe)
    _make_minimal_aarch64_elf_rel(obj)
    rtc.write_text("/* rt */\n", encoding="utf-8")

    manifest_out = tmp_path / "out.manifest.json"
    out_apk = tmp_path / "out.apk"
    res = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "tools/v2/build_win32_apk.py"),
            "--pe",
            str(pe),
            "--guest-obj",
            str(obj),
            "--guest-rt-c",
            str(rtc),
            "--assets-dir",
            str(assets),
            "--package",
            "dev.chimera.testgame",
            "--app-label",
            "Test Game",
            "--output",
            str(out_apk),
            "--manifest-out",
            str(manifest_out),
            "--offline-handoff",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "CANOPUS_WIN32_APK_OFFLINE_HANDOFF" in res.stdout
    manifest = json.loads(manifest_out.read_text(encoding="utf-8"))
    assert manifest["schema"] == "canopus-v2.8-win32-apk-manifest-v1"
    assert manifest["abi"] == "arm64-v8a"
    assert manifest["page_alignment_bytes"] == 16384
    assert manifest["mode"] == "offline_handoff"
    assert manifest["pe_guest"]["format"] == "PE32+ (AMD64)"
    assert manifest["translated_aarch64_obj"]["e_machine"] == "EM_AARCH64"
    assert manifest["assets_count"] == 2
    assert "graphics/hero.png" in manifest["assets_sample"]
    assert "sounds/fire.wav" in manifest["assets_sample"]
    lib_names = [lib["name"] for lib in manifest["native_libraries"]]
    assert "libSDL2.so" in lib_names
    assert "libSDL2_mixer.so" in lib_names
    assert "libcanopus_host.so" in lib_names
    assert "libcanopus_guest.so" in lib_names
    cmds_joined = "\n".join(manifest["local_commands"])
    assert "libcanopus_host.so" in cmds_joined
    assert "libcanopus_guest.so" in cmds_joined
    assert "chimera_win32_rt.c" in cmds_joined
    assert "libSDL2_mixer.so" in cmds_joined


def _make_minimal_aarch64_elf_dyn(path: Path, align: int = 0x4000, machine: int = 183) -> None:
    """Create a minimal valid ELF64 ET_DYN with one PT_LOAD segment."""
    buf = bytearray(128)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    struct.pack_into("<HH", buf, 16, 3, machine)  # ET_DYN
    struct.pack_into("<Q", buf, 32, 64)  # e_phoff
    struct.pack_into("<HH", buf, 54, 56, 1)  # e_phentsize, e_phnum
    struct.pack_into("<I", buf, 64, 1)  # PT_LOAD
    struct.pack_into("<Q", buf, 64 + 48, align)  # p_align
    path.write_bytes(bytes(buf))


def test_build_win32_apk_guest_so_and_validation(tmp_path: Path) -> None:
    pe = tmp_path / "game.exe"
    guest_so = tmp_path / "libcanopus_guest.so"
    manifest_out = tmp_path / "guest_so.manifest.json"
    out_apk = tmp_path / "out.apk"
    _make_minimal_pe32_plus(pe)
    _make_minimal_aarch64_elf_dyn(guest_so, align=0x4000, machine=183)

    res = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "tools/v2/build_win32_apk.py"),
            "--pe",
            str(pe),
            "--guest-so",
            str(guest_so),
            "--package",
            "dev.chimera.guestso",
            "--output",
            str(out_apk),
            "--manifest-out",
            str(manifest_out),
            "--offline-handoff",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "CANOPUS_WIN32_APK_OFFLINE_HANDOFF" in res.stdout
    manifest = json.loads(manifest_out.read_text(encoding="utf-8"))
    assert manifest["guest_so"]["e_type"] == "ET_DYN"
    assert manifest["guest_so"]["e_machine"] == "EM_AARCH64"
    assert manifest["guest_so"]["aligned_16kib"] is True
    guest_entry = next(lib for lib in manifest["native_libraries"] if lib["name"] == "libcanopus_guest.so")
    assert guest_entry["source_so"] == str(guest_so)

    # Non-AArch64 guest .so must fail closed.
    bad_so = tmp_path / "bad_x86.so"
    _make_minimal_aarch64_elf_dyn(bad_so, align=0x4000, machine=62)  # EM_X86_64
    bad_res = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "tools/v2/build_win32_apk.py"),
            "--pe",
            str(pe),
            "--guest-so",
            str(bad_so),
            "--offline-handoff",
            "--manifest-out",
            str(tmp_path / "bad.manifest.json"),
        ],
        capture_output=True,
        text=True,
    )
    assert bad_res.returncode != 0


def test_build_win32_apk_packaging_helpers(tmp_path: Path) -> None:
    import importlib.util
    import zipfile

    spec = importlib.util.spec_from_file_location("build_win32_apk", REPO_ROOT / "tools/v2/build_win32_apk.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    assets = tmp_path / "assets"
    (assets / "data").mkdir(parents=True)
    (assets / "music" / "menu").mkdir(parents=True)
    (assets / "data" / "guns.json").write_text("{}", encoding="utf-8")
    (assets / "music" / "menu" / "theme.ogg").write_bytes(b"OggS")
    collected = mod.collect_recursive_assets(assets)
    assert [rel for _, rel in collected] == ["data/guns.json", "music/menu/theme.ogg"]

    apk_path = tmp_path / "aligned_test.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("classes.dex", b"DEX", compress_type=zipfile.ZIP_DEFLATED)
        for soname in (
            "lib/arm64-v8a/libSDL2.so",
            "lib/arm64-v8a/libSDL2_mixer.so",
            "lib/arm64-v8a/libcanopus_host.so",
            "lib/arm64-v8a/libcanopus_guest.so",
        ):
            mod.write_aligned_stored(zf, soname, b"\x7fELF" + b"\x00" * 128, 16384)
        for fp, rel in collected:
            zf.write(fp, f"assets/{rel}", compress_type=zipfile.ZIP_DEFLATED)

    mod.verify_zip_so_alignment(apk_path, 16384)
    with zipfile.ZipFile(apk_path, "r") as zf:
        names = set(zf.namelist())
    assert "lib/arm64-v8a/libSDL2_mixer.so" in names
    assert "assets/data/guns.json" in names
    assert "assets/music/menu/theme.ogg" in names


def test_sdl2_mixer_build_script_and_android_host_configs() -> None:
    mixer_script = REPO_ROOT / "tools/v2/build_sdl2_mixer_android.sh"
    assert mixer_script.is_file()
    subprocess.run(["bash", "-n", str(mixer_script)], check=True)
    text = mixer_script.read_text(encoding="utf-8")
    assert "release-2.8.1" in text
    assert "max-page-size=16384" in text
    assert "/home/etamania/canopus-external/sdl2_mixer" in text

    android_mk = (REPO_ROOT / "android/chimera-host/Android.mk").read_text(encoding="utf-8")
    assert "SDL2_mixer" in android_mk
    assert "CHIMERA_ENABLE_SDL2_MIXER=1" in android_mk
    assert "chimera_win32_rt.c" in android_mk
    assert "chimera_win32_ucrt_ext.c" in android_mk
    assert "max-page-size=16384" in android_mk

    cmake = (REPO_ROOT / "android/chimera-host/CMakeLists.txt").read_text(encoding="utf-8")
    assert "SDL2_mixer" in cmake
    assert "CHIMERA_ENABLE_SDL2_MIXER=1" in cmake
    assert "chimera_win32_rt.c" in cmake
    assert "max-page-size=16384" in cmake

    sdl_entry = (REPO_ROOT / "runtime/android/chimera_sdl_entry.c").read_text(encoding="utf-8")
    assert "g_create != chimera_sdl2_ctx_create" in sdl_entry

    activity = (
        REPO_ROOT / "android/chimera-host/src/main/java/dev/chimera/host/CanopusGameActivity.java"
    ).read_text(encoding="utf-8")
    assert "SDL2_mixer" in activity
    assert ".canopus_assets_stamp" in activity
    assert "ACTION_POINTER_UP" in activity
    assert "SOURCE_GAMEPAD" in activity
    assert "releaseAllTouchKeys" in activity
