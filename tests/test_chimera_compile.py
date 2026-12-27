"""Tests for the unified `chimera compile` CLI and v1.7 CLI preservation."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOLS_V2 = ROOT / "tools" / "v2"
if str(TOOLS_V2) not in sys.path:
    sys.path.insert(0, str(TOOLS_V2))

import chimera_compile  # noqa: E402

PYTHON = sys.executable


def _run(args: list[str], *, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=180)


def _make_minimal_elf64(
    *,
    e_type: int = 3,
    e_machine: int = 183,
    e_entry: int = 0x1000,
    load_align: int = 16384,
    p_filesz: int = 0x200,
    p_memsz: int = 0x200,
    interp: bytes | None = b"/system/bin/linker64\0",
    with_textrel: bool = False,
) -> bytes:
    """Build a minimal synthetic ELF64 binary for validator/detector unit tests."""
    phdrs: list[bytes] = []
    extra = bytearray()
    base_data_off = 64 + 3 * 56  # room for up to 3 phdrs

    # PT_LOAD (executable)
    phdrs.append(
        struct.pack(
            "<IIQQQQQQ",
            1,  # PT_LOAD
            5,  # PF_R | PF_X
            0,  # p_offset
            0x1000,  # p_vaddr
            0x1000,  # p_paddr
            p_filesz,
            p_memsz,
            load_align,
        )
    )

    if interp is not None:
        interp_off = base_data_off + len(extra)
        extra.extend(interp)
        phdrs.append(
            struct.pack(
                "<IIQQQQQQ",
                3,  # PT_INTERP
                4,  # PF_R
                interp_off,
                0x1000 + interp_off,
                0x1000 + interp_off,
                len(interp),
                len(interp),
                1,
            )
        )

    if with_textrel:
        dyn_off = base_data_off + len(extra)
        dyn_bytes = struct.pack("<qQ", 22, 0) + struct.pack("<qQ", 0, 0)  # DT_TEXTREL + DT_NULL
        extra.extend(dyn_bytes)
        phdrs.append(
            struct.pack(
                "<IIQQQQQQ",
                2,  # PT_DYNAMIC
                6,  # PF_R | PF_W
                dyn_off,
                0x1000 + dyn_off,
                0x1000 + dyn_off,
                len(dyn_bytes),
                len(dyn_bytes),
                8,
            )
        )

    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        e_type,
        e_machine,
        1,  # e_version
        e_entry,
        64,  # e_phoff
        0,  # e_shoff
        0,  # e_flags
        64,  # e_ehsize
        56,  # e_phentsize
        len(phdrs),
        0,  # e_shentsize
        0,  # e_shnum
        0,  # e_shstrndx
    )
    buf = bytearray(ehdr)
    for ph in phdrs:
        buf.extend(ph)
    if len(buf) < base_data_off:
        buf.extend(b"\x00" * (base_data_off - len(buf)))
    buf.extend(extra)
    if len(buf) < p_filesz:
        buf.extend(b"\x00" * (p_filesz - len(buf)))
    return bytes(buf)


def _make_minimal_pe(*, machine: int = 0x8664, opt_magic: int = 0x20B, characteristics: int = 0x0002) -> bytes:
    buf = bytearray(0x100)
    buf[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off:pe_off + 4] = b"PE\0\0"
    struct.pack_into("<H", buf, pe_off + 4, machine)
    struct.pack_into("<HH", buf, pe_off + 20, 0xF0, characteristics)
    struct.pack_into("<H", buf, pe_off + 24, opt_magic)
    return bytes(buf)


class TestChimeraCompile(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.native = ROOT / "rust" / "target" / "debug" / "chimera-native"
        self.musl_string = ROOT / "build" / "sprint2" / "musl-string" / "libc-string-original-x86"
        self.musl_alloc = ROOT / "build" / "sprint2" / "musl-alloc-original"

    def test_v17_help_and_version_preserved(self) -> None:
        proc = _run([PYTHON, "-m", "chimera", "--help"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("compile", proc.stdout)
        self.assertIn("inspect", proc.stdout)
        self.assertIn("run", proc.stdout)
        self.assertIn("mcp", proc.stdout)

    def test_rejects_unrecognized_binary(self) -> None:
        bad = self.work / "not_a_binary.bin"
        bad.write_bytes(b"NOT_ELF_OR_PE" * 10)
        out = self.work / "out"
        proc = _run([
            PYTHON, "-m", "chimera", "compile", str(bad),
            "--target", "aarch64-linux-musl", "--output", str(out), "--json",
        ])
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertFalse(data["ok"])
        self.assertEqual(data["category"], "format_error")
        self.assertFalse(out.exists())

    def test_rejects_guest_arg_without_specialize_argv(self) -> None:
        dummy = self.work / "dummy.elf"
        dummy.write_bytes(_make_minimal_elf64(e_machine=62))
        out = self.work / "out"
        proc = _run([
            PYTHON, "-m", "chimera", "compile", str(dummy),
            "--target", "aarch64-linux-musl", "--output", str(out),
            "--guest-arg", "hello", "--json",
        ])
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertFalse(data["ok"])
        self.assertEqual(data["category"], "invalid_options")
        self.assertIn("--specialize-argv", data["error"])

    def test_detect_binary_format_strict_checks(self) -> None:
        elf_exec = self.work / "x86.elf"
        elf_exec.write_bytes(_make_minimal_elf64(e_type=2, e_machine=62, interp=None))
        self.assertEqual(chimera_compile.detect_binary_format(elf_exec), "elf")

        elf_rel = self.work / "obj.o"
        elf_rel.write_bytes(_make_minimal_elf64(e_type=1, e_machine=62, interp=None))
        with self.assertRaises(chimera_compile.CompileError) as cm:
            chimera_compile.detect_binary_format(elf_rel)
        self.assertEqual(cm.exception.category, "format_error")

        pe_exe = self.work / "app.exe"
        pe_exe.write_bytes(_make_minimal_pe())
        self.assertEqual(chimera_compile.detect_binary_format(pe_exe), "pe")

        pe_dll = self.work / "lib.dll"
        pe_dll.write_bytes(_make_minimal_pe(characteristics=0x2002))
        with self.assertRaises(chimera_compile.CompileError) as cm:
            chimera_compile.detect_binary_format(pe_dll)
        self.assertEqual(cm.exception.category, "format_error")

        pe32 = self.work / "app32.exe"
        pe32.write_bytes(_make_minimal_pe(opt_magic=0x10B))
        with self.assertRaises(chimera_compile.CompileError) as cm:
            chimera_compile.detect_binary_format(pe32)
        self.assertEqual(cm.exception.category, "format_error")

    def test_validate_android_16kb_alignment_and_textrel_and_entry(self) -> None:
        good = self.work / "good-android"
        good.write_bytes(_make_minimal_elf64(e_type=3, e_machine=183, load_align=16384))
        res = chimera_compile.validate_compiled_executable(good, "aarch64-linux-android")
        self.assertEqual(res["elf_type"], "ET_DYN")
        self.assertEqual(res["load_alignments"], [16384])

        bad_align = self.work / "bad-align-android"
        bad_align.write_bytes(_make_minimal_elf64(e_type=3, e_machine=183, load_align=4096))
        with self.assertRaises(chimera_compile.CompileError) as cm:
            chimera_compile.validate_compiled_executable(bad_align, "aarch64-linux-android")
        self.assertEqual(cm.exception.category, "validation_error")
        self.assertIn("16KB", str(cm.exception))

        bad_textrel = self.work / "bad-textrel-android"
        bad_textrel.write_bytes(_make_minimal_elf64(e_type=3, e_machine=183, load_align=16384, with_textrel=True))
        with self.assertRaises(chimera_compile.CompileError) as cm:
            chimera_compile.validate_compiled_executable(bad_textrel, "aarch64-linux-android")
        self.assertEqual(cm.exception.category, "validation_error")
        self.assertIn("DT_TEXTREL", str(cm.exception))

        bad_bss_entry = self.work / "bad-entry-musl"
        bad_bss_entry.write_bytes(
            _make_minimal_elf64(e_type=2, e_machine=183, e_entry=0x1300, p_filesz=0x200, p_memsz=0x500, interp=None)
        )
        with self.assertRaises(chimera_compile.CompileError) as cm:
            chimera_compile.validate_compiled_executable(bad_bss_entry, "aarch64-linux-musl")
        self.assertEqual(cm.exception.category, "validation_error")
        self.assertIn("entry point", str(cm.exception))

    def test_find_target_compiler_rejects_non_executable_file(self) -> None:
        non_exec = self.work / "fake-cc"
        non_exec.write_text("#!/bin/sh\n", encoding="utf-8")
        non_exec.chmod(0o644)
        with self.assertRaises(chimera_compile.CompileError) as cm:
            chimera_compile.find_target_compiler("aarch64-linux-musl", explicit=str(non_exec))
        self.assertEqual(cm.exception.category, "toolchain_missing")

    def test_strict_rejects_unimplemented_instruction(self) -> None:
        if not self.musl_alloc.is_file() or not self.native.is_file():
            self.skipTest("requires musl-alloc-original fixture and chimera-native")
        out = self.work / "alloc-strict"
        proc = _run([
            PYTHON, "-m", "chimera", "compile", str(self.musl_alloc),
            "--target", "aarch64-linux-android", "--output", str(out), "--json",
        ])
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertFalse(data["ok"])
        self.assertEqual(data["category"], "unimplemented_instruction")
        self.assertIn("fld", data["error"])
        self.assertFalse(out.exists())

    def test_compile_musl_string_linux_and_android(self) -> None:
        if not self.musl_string.is_file() or not self.native.is_file():
            self.skipTest("requires musl-string fixture and chimera-native")
        musl_out = self.work / "string-musl"
        p1 = _run([
            PYTHON, "-m", "chimera", "compile", str(self.musl_string),
            "--target", "aarch64-linux-musl", "--output", str(musl_out), "--json",
        ])
        self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)
        r1 = json.loads(p1.stdout)
        self.assertTrue(r1["ok"])
        self.assertTrue(r1["strict"])
        self.assertEqual(r1["input_format"], "elf")
        self.assertTrue(musl_out.is_file())
        if shutil.which("qemu-aarch64"):
            q = _run(["qemu-aarch64", str(musl_out), "hello"])
            self.assertEqual(q.returncode, 0)
            self.assertEqual(q.stdout, "hello")

        ndk_cc = ROOT / "build" / "sprint2" / "android-ndk-r30" / "toolchains" / "llvm" / "prebuilt" / "linux-x86_64" / "bin" / "aarch64-linux-android28-clang"
        if ndk_cc.is_file():
            android_out = self.work / "string-android"
            p2 = _run([
                PYTHON, "-m", "chimera", "compile", str(self.musl_string),
                "--target", "aarch64-linux-android", "--output", str(android_out), "--json",
            ])
            self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
            r2 = json.loads(p2.stdout)
            self.assertTrue(r2["ok"])
            self.assertEqual(r2["validation"]["elf_type"], "ET_DYN")
            self.assertEqual(r2["validation"]["interpreter"], "/system/bin/linker64")
            self.assertIn(16384, r2["validation"]["load_alignments"])


if __name__ == "__main__":
    unittest.main()
