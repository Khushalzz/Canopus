#!/usr/bin/env python3
"""Sprint 4 Stage 5 verification: real Windows PE32+ -> native ARM64 + Android preflight.

Compiles tools/v2/fixtures/win_fnv1a.c into a freestanding x86-64 Windows PE32+
executable, translates it to both aarch64-linux-musl and aarch64-linux-android via
`chimera compile`, verifies byte-for-byte FNV-1a parity across 4 test vectors under
qemu-aarch64 (host observation oracle only), audits raw AArch64 syscalls against the
Android API 28+ Bionic seccomp allowlist, and writes a structured receipt to
evidence/v2/sprint4/win-pe-host-parity.json.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_C = ROOT / "tools" / "v2" / "fixtures" / "win_fnv1a.c"
BUILD_DIR = ROOT / "build" / "sprint4"
EXE_PATH = BUILD_DIR / "win_fnv1a.exe"
MUSL_OUT = BUILD_DIR / "win_fnv1a-arm64"
ANDROID_OUT = BUILD_DIR / "win_fnv1a-android"
RECEIPT_PATH = ROOT / "evidence" / "v2" / "sprint4" / "win-pe-host-parity.json"

ANDROID_SECCOMP_ALLOWLIST = {"read", "write", "exit", "exit_group"}


def fnv1a_32(data: bytes) -> int:
    h = 0x811C9DC5
    for b in data:
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_checked(cmd: list[str], *, input_bytes: bytes | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, input=input_bytes, capture_output=True, env=env, timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout.decode('utf-8', 'replace')}\n"
            f"STDERR:\n{proc.stderr.decode('utf-8', 'replace')}"
        )
    return proc


def main() -> int:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    RECEIPT_PATH.parent.mkdir(parents=True, exist_ok=True)

    mingw = shutil.which("x86_64-w64-mingw32-gcc")
    if mingw:
        run_checked([
            mingw, "-O1", "-fno-stack-protector", "-mno-stack-arg-probe",
            "-nostdlib", "-e", "start", "-s",
            str(FIXTURE_C), "-o", str(EXE_PATH), "-lkernel32",
        ])
    elif not EXE_PATH.is_file():
        raise RuntimeError("x86_64-w64-mingw32-gcc not found and build/sprint4/win_fnv1a.exe missing")

    env = os.environ.copy()
    if "ANDROID_NDK_HOME" not in env and Path("/tmp/android-ndk-r30").is_dir():
        env["ANDROID_NDK_HOME"] = "/tmp/android-ndk-r30"

    musl_proc = run_checked([
        sys.executable, "-m", "chimera", "compile",
        str(EXE_PATH), "--target", "aarch64-linux-musl",
        "--output", str(MUSL_OUT), "--force", "--json",
    ], env=env)
    musl_meta = json.loads(musl_proc.stdout.decode("utf-8"))
    assert musl_meta["ok"] is True

    android_proc = run_checked([
        sys.executable, "-m", "chimera", "compile",
        str(EXE_PATH), "--target", "aarch64-linux-android",
        "--output", str(ANDROID_OUT), "--force", "--json",
    ], env=env)
    android_meta = json.loads(android_proc.stdout.decode("utf-8"))
    assert android_meta["ok"] is True

    qemu = shutil.which("qemu-aarch64")
    if not qemu:
        raise RuntimeError("qemu-aarch64 not found on PATH")

    vectors: list[tuple[str, bytes]] = [
        ("empty", b""),
        ("hello", b"hello"),
        ("sentence_48b", b"Chimera v2 native ARM64 Windows PE translation!."),
        ("all_256_bytes", bytes(range(256))),
    ]
    case_results = []
    for name, payload in vectors:
        expected = f"fnv1a={fnv1a_32(payload):08x} len={len(payload)}\n".encode("ascii")
        proc = run_checked([qemu, str(MUSL_OUT)], input_bytes=payload)
        matched = proc.stdout == expected and proc.returncode == 0
        if not matched:
            raise AssertionError(f"Parity mismatch on {name}: got {proc.stdout!r}, expected {expected!r}")
        case_results.append({
            "case": name,
            "input_bytes": len(payload),
            "expected_stdout": expected.decode("ascii").strip(),
            "actual_stdout": proc.stdout.decode("ascii").strip(),
            "exit_code": proc.returncode,
            "passed": matched,
        })

    strace_proc = run_checked([qemu, "-strace", str(MUSL_OUT)], input_bytes=b"hello")
    syscalls = sorted(set(re.findall(r"^\d+\s+([a-z0-9_]+)\(", strace_proc.stderr.decode("utf-8", "replace"), re.M)))
    disallowed = sorted(set(syscalls) - ANDROID_SECCOMP_ALLOWLIST)
    if disallowed:
        raise AssertionError(f"Unexpected syscalls outside Android allowlist: {disallowed}")

    receipt = {
        "schema": "chimera.v2.sprint4.win_pe_host_parity.v1",
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "verification_scope": "host_qemu_aarch64_and_ndk_preflight_not_physical_android",
        "physical_android_verified": False,
        "fixture_source": str(FIXTURE_C.relative_to(ROOT)),
        "pe_input": {
            "path": str(EXE_PATH.relative_to(ROOT)),
            "size_bytes": EXE_PATH.stat().st_size,
            "sha256": sha256_file(EXE_PATH),
        },
        "musl_translation": {
            "blocks": musl_meta["blocks"],
            "effects": musl_meta["effects"],
            "guest_trap_pcs": musl_meta["guest_trap_pcs"],
            "validation": musl_meta["validation"],
        },
        "android_translation": {
            "blocks": android_meta["blocks"],
            "effects": android_meta["effects"],
            "guest_trap_pcs": android_meta["guest_trap_pcs"],
            "validation": android_meta["validation"],
        },
        "qemu_host_parity": {
            "cases": case_results,
            "passed": all(c["passed"] for c in case_results),
        },
        "android_seccomp_preflight": {
            "observed_syscalls": syscalls,
            "disallowed_syscalls": disallowed,
            "passed": not disallowed,
        },
    }
    RECEIPT_PATH.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "ok": True,
        "receipt": str(RECEIPT_PATH.relative_to(ROOT)),
        "cases_passed": len(case_results),
        "observed_syscalls": syscalls,
        "android_elf_type": android_meta["validation"]["elf_type"],
        "android_load_alignments": android_meta["validation"]["load_alignments"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
