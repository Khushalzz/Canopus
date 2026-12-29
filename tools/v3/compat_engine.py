#!/usr/bin/env python3
"""
Canopus V3 Offline Automated Compatibility-Improvement Engine (Demonstration E).

Runs a corpus of real x86-64 binaries through native x86-64 execution (oracle)
and `chimera-compile` -> native AArch64 -> `qemu-aarch64`, classifies failures
into canonical root-cause buckets (LIFT_UNSUPPORTED_OPCODE, RUNTIME_UNIMPL_124,
RUNTIME_FAULT_125, OUTPUT_MISMATCH, LINK_ERROR), disassembles failing PCs via
`objdump` to extract exact mnemonics and raw instruction bytes, cross-references
existing Ghidra P-code / lifter specs in the repository, and maintains a
persistent compatibility database (`evidence/v3/compat_db.json`) tracking
before/after resolution across multiple independent binaries.
"""

import argparse
import datetime
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

UNSUP_RE = re.compile(r"unsupported x86-64 opcode at (0x[0-9a-fA-F]+): \[([0-9a-fA-F, ]+)\]")


def disassemble_at_pc(binary: Path, pc_hex: str) -> Optional[str]:
    pc = int(pc_hex, 16)
    res = subprocess.run(
        ["objdump", "-d", f"--start-address=0x{pc:x}", f"--stop-address=0x{pc + 16:x}", str(binary)],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return None
    for line in res.stdout.splitlines():
        if re.match(rf"\s*{pc:x}:", line):
            return line.strip()
    return None


def extract_mnemonic(disasm: Optional[str]) -> str:
    if not disasm:
        return "unknown"
    parts = disasm.split("\t")
    if len(parts) >= 3:
        toks = parts[2].strip().split()
        if toks:
            return toks[0].lower()
    return "unknown"


def lookup_ghidra_pcode_hint(mnemonic: str, repo_root: Path) -> Optional[str]:
    base = mnemonic if mnemonic in ("call", "mul", "imul", "rol", "ror", "shl", "sal") else re.sub(r"[bwlq]$", "", mnemonic)
    rules_dir = repo_root / "v2" / "lifter"
    if not rules_dir.exists():
        return None
    for p in rules_dir.rglob("*.json"):
        try:
            txt = p.read_text(errors="ignore")
            if f'"{base.upper()}"' in txt or f'"{mnemonic.upper()}"' in txt:
                return f"Matched Ghidra/lifter spec reference for {base.upper()} in {p.relative_to(repo_root)}"
        except OSError:
            continue
    return f"Generalize in rust/crates/chimera-lift/src/iced_lower.rs for Mnemonic::{base.capitalize()}"


def evaluate_binary(
    binary: Path,
    args_list: List[str],
    chimera_compile: str,
    zig_bin: str,
    repo_root: Path,
    work_dir: Path,
) -> Dict:
    sha = hashlib.sha256(binary.read_bytes()).hexdigest()[:16]
    nat = subprocess.run([str(binary)] + args_list, capture_output=True, text=True, timeout=10)

    out_arm = work_dir / f"{binary.name}_arm64"
    comp = subprocess.run(
        [
            chimera_compile,
            str(binary),
            "--target", "aarch64-linux-musl",
            "--cc", zig_bin,
            "--opt",
            "--dynamic",
            "--recover-seeds",
            "-o", str(out_arm),
        ],
        capture_output=True,
        text=True,
        timeout=90,
    )

    if comp.returncode != 0:
        m = UNSUP_RE.search(comp.stderr)
        if m:
            pc_hex, raw_bytes = m.group(1), m.group(2)
            disasm = disassemble_at_pc(binary, pc_hex)
            mnem = extract_mnemonic(disasm)
            base_mnem = mnem if mnem in ("call", "mul", "imul", "rol", "ror", "shl", "sal") else re.sub(r"[bwlq]$", "", mnem)
            return {
                "binary": binary.name,
                "sha256": sha,
                "status": "FAIL",
                "category": "LIFT_UNSUPPORTED_OPCODE",
                "root_cause_key": f"opcode:{base_mnem}",
                "pc": pc_hex,
                "raw_bytes": raw_bytes,
                "disasm": disasm,
                "mnemonic": mnem,
                "hint": lookup_ghidra_pcode_hint(mnem, repo_root),
                "stderr": comp.stderr.strip()[-300:],
            }
        return {
            "binary": binary.name,
            "sha256": sha,
            "status": "FAIL",
            "category": "COMPILE_OR_LINK_ERROR",
            "root_cause_key": "compile_error",
            "stderr": comp.stderr.strip()[-300:],
        }

    qemu = subprocess.run(["qemu-aarch64", str(out_arm)] + args_list, capture_output=True, text=True, timeout=15)
    if qemu.returncode == 124:
        return {
            "binary": binary.name,
            "sha256": sha,
            "status": "FAIL",
            "category": "RUNTIME_UNIMPL_124",
            "root_cause_key": "runtime:unimplemented_124",
            "stderr": qemu.stderr.strip()[-300:],
        }
    if qemu.returncode == 125:
        return {
            "binary": binary.name,
            "sha256": sha,
            "status": "FAIL",
            "category": "RUNTIME_FAULT_125",
            "root_cause_key": "runtime:fault_125",
            "stderr": qemu.stderr.strip()[-300:],
        }
    if nat.returncode != qemu.returncode or nat.stdout != qemu.stdout:
        return {
            "binary": binary.name,
            "sha256": sha,
            "status": "FAIL",
            "category": "OUTPUT_MISMATCH",
            "root_cause_key": f"mismatch:{binary.name}",
            "native_rc": nat.returncode,
            "aarch64_rc": qemu.returncode,
            "native_stdout": nat.stdout[:200],
            "aarch64_stdout": qemu.stdout[:200],
        }

    return {
        "binary": binary.name,
        "sha256": sha,
        "status": "PASS",
        "native_rc": nat.returncode,
        "aarch64_rc": qemu.returncode,
        "stdout_sha256": hashlib.sha256(nat.stdout.encode()).hexdigest()[:16],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Canopus V3 Compatibility-Improvement Engine")
    ap.add_argument("--binaries", nargs="+", required=True, help="Paths to x86-64 binaries to test")
    ap.add_argument("--phase", required=True, help="Run label (e.g. baseline_before_fix, after_generalized_fix)")
    ap.add_argument("--db", default="evidence/v3/compat_db.json")
    ap.add_argument("--chimera-compile", default="./rust/target/release/chimera-compile")
    ap.add_argument("--zig", default="/usr/local/lib/python3.11/dist-packages/ziglang/zig")
    args = ap.parse_args()

    repo_root = Path.cwd()
    db_path = Path(args.db)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    if db_path.exists():
        db = json.loads(db_path.read_text())
    else:
        db = {
            "schema": "canopus.v3.compat_db.v1",
            "issues": {},
            "runs": [],
        }

    work_dir = Path(tempfile.mkdtemp(prefix="canopus_v3_compat_"))
    run_results = []
    seen_open_keys = set()
    try:
        for b in args.binaries:
            res = evaluate_binary(Path(b), [], args.chimera_compile, args.zig, repo_root, work_dir)
            run_results.append(res)
            if res["status"] == "FAIL":
                key = res["root_cause_key"]
                seen_open_keys.add(key)
                issue = db["issues"].setdefault(
                    key,
                    {
                        "root_cause_key": key,
                        "category": res["category"],
                        "status": "OPEN",
                        "first_seen_phase": args.phase,
                        "affected_binaries": [],
                        "sample_disasm": res.get("disasm"),
                        "sample_raw_bytes": res.get("raw_bytes"),
                        "hint": res.get("hint"),
                    },
                )
                issue["status"] = "OPEN"
                if res["binary"] not in issue["affected_binaries"]:
                    issue["affected_binaries"].append(res["binary"])
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

    # Mark previously OPEN issues as RESOLVED if all their affected binaries passed in this run
    passed_names = {r["binary"] for r in run_results if r["status"] == "PASS"}
    for key, issue in db["issues"].items():
        if key not in seen_open_keys and issue["status"] == "OPEN":
            if issue["affected_binaries"] and all(b in passed_names for b in issue["affected_binaries"]):
                issue["status"] = "RESOLVED"
                issue["resolved_in_phase"] = args.phase

    passed = sum(1 for r in run_results if r["status"] == "PASS")
    run_entry = {
        "phase": args.phase,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "total": len(run_results),
        "passed": passed,
        "failed": len(run_results) - passed,
        "results": run_results,
    }
    db["runs"].append(run_entry)
    db_path.write_text(json.dumps(db, indent=2) + "\n")

    print(json.dumps({"phase": args.phase, "passed": passed, "total": len(run_results), "issues": db["issues"]}, indent=2))
    return 0 if passed == len(run_results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
