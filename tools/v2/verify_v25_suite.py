#!/usr/bin/env python3
"""v2.5 Multi-PE32+ Regression Suite: CRC32+RLE, Adler32+XTEA, and companion PE32+ DLL."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tools" / "v2" / "fixtures"
BUILD = ROOT / "build" / "v25"
RECEIPT = ROOT / "evidence" / "v2" / "sprint4" / "v25-pe-suite.json"


def xtea_mix(v0: int, v1: int) -> int:
    key = (0x13579BDF, 0x2468ACE0, 0xCAFEBABE, 0xDEADBEEF)
    s = 0
    for _ in range(32):
        v0 = (v0 + ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + key[s & 3]))) & 0xFFFFFFFF
        s = (s + 0x9E3779B9) & 0xFFFFFFFF
        v1 = (v1 + ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + key[(s >> 11) & 3]))) & 0xFFFFFFFF
    return (v0 ^ v1) & 0xFFFFFFFF


def run(cmd: list[str], *, input_bytes: bytes | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, input=input_bytes, capture_output=True, env=env, timeout=180)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout.decode('utf-8', 'replace')}\n"
            f"STDERR:\n{proc.stderr.decode('utf-8', 'replace')}"
        )
    return proc


def main() -> int:
    BUILD.mkdir(parents=True, exist_ok=True)
    RECEIPT.parent.mkdir(parents=True, exist_ok=True)

    mingw = shutil.which("x86_64-w64-mingw32-gcc")
    qemu = shutil.which("qemu-aarch64")
    if not mingw or not qemu:
        raise RuntimeError("Requires x86_64-w64-mingw32-gcc and qemu-aarch64")

    env = os.environ.copy()
    if "ANDROID_NDK_HOME" not in env and Path("/tmp/android-ndk-r30").is_dir():
        env["ANDROID_NDK_HOME"] = "/tmp/android-ndk-r30"

    # 1. Build companion PE32+ DLL and verify export table via pefile
    dll_path = BUILD / "win_helper.dll"
    run([
        mingw, "-O1", "-shared", "-nostdlib", "-e", "DllMain", "-s",
        str(FIXTURES / "win_helper_dll.c"), "-o", str(dll_path),
    ])
    import pefile
    pe_dll = pefile.PE(str(dll_path))
    dll_exports = [
        e.name.decode("ascii")
        for e in pe_dll.DIRECTORY_ENTRY_EXPORT.symbols
        if e.name is not None
    ]
    assert "chimera_mix32" in dll_exports, f"missing export in {dll_exports}"

    # 2. Build + translate + verify CRC32+RLE and Adler32+XTEA PE32+ executables
    vectors = [
        ("empty", b""),
        ("repeated_rle", b"AAAAAABBBBBBBBCCCC1234567890"),
        ("binary_128", bytes((i * 37) & 0xFF for i in range(128))),
    ]

    suite_results = {}
    for name, src_name, oracle_fn in [
        (
            "win_crc32_rle",
            "win_crc32_rle.c",
            lambda b: f"crc32={zlib.crc32(b) & 0xFFFFFFFF:08x} rle_ok=1 len={len(b)}\n".encode("ascii"),
        ),
        (
            "win_adler32_xtea",
            "win_adler32_xtea.c",
            lambda b: f"adler32={zlib.adler32(b) & 0xFFFFFFFF:08x} xtea={xtea_mix(zlib.adler32(b) & 0xFFFFFFFF, len(b)):08x} len={len(b)}\n".encode("ascii"),
        ),
    ]:
        exe = BUILD / f"{name}.exe"
        musl_bin = BUILD / f"{name}-arm64"
        android_bin = BUILD / f"{name}-android"

        run([
            mingw, "-O1", "-fno-stack-protector", "-mno-stack-arg-probe",
            "-nostdlib", "-e", "start", "-s",
            str(FIXTURES / src_name), "-o", str(exe), "-lkernel32",
        ])

        musl_meta = json.loads(
            run([
                sys.executable, "-m", "chimera", "compile",
                str(exe), "--target", "aarch64-linux-musl",
                "--output", str(musl_bin), "--force", "--json",
            ], env=env).stdout.decode("utf-8")
        )
        assert musl_meta["ok"] is True

        android_meta = json.loads(
            run([
                sys.executable, "-m", "chimera", "compile",
                str(exe), "--target", "aarch64-linux-android",
                "--output", str(android_bin), "--force", "--json",
            ], env=env).stdout.decode("utf-8")
        )
        assert android_meta["ok"] is True

        cases = []
        for cname, payload in vectors:
            expected = oracle_fn(payload)
            proc = run([qemu, str(musl_bin)], input_bytes=payload)
            assert proc.stdout == expected, f"{name}/{cname}: got {proc.stdout!r}, expected {expected!r}"
            cases.append({
                "case": cname,
                "stdout": proc.stdout.decode("ascii").strip(),
                "passed": True,
            })

        suite_results[name] = {
            "pe_sha256": hashlib.sha256(exe.read_bytes()).hexdigest(),
            "blocks": musl_meta["blocks"],
            "effects": musl_meta["effects"],
            "android_validation": android_meta["validation"],
            "cases": cases,
            "passed": True,
        }

    receipt = {
        "schema": "chimera.v25.pe_suite.v1",
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "verification_scope": "host_qemu_aarch64_and_ndk_preflight_not_physical_android",
        "physical_android_verified": False,
        "companion_dll": {
            "path": str(dll_path.relative_to(ROOT)),
            "exports": dll_exports,
            "sha256": hashlib.sha256(dll_path.read_bytes()).hexdigest(),
        },
        "benchmarks": suite_results,
    }
    RECEIPT.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"ok": True, "receipt": str(RECEIPT.relative_to(ROOT)), "benchmarks": list(suite_results.keys()), "dll_exports": dll_exports}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
