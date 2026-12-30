#!/usr/bin/env python3
"""Operation Supernova M10 — WS4 AEGIS Bounded Seeded Concurrent OFD/FD & Scratch Race Suite:
Tests native x86-64 vs ARM64/RV64 AOT on:
  - T1: Close-while-pinned + FD reuse (uniform reads or EBADF, zero torn/cross-file data)
  - T2: Atomic dup2 over active FD (zero EBADF, real-time linearizable read/dup2 history)
        + POSIX negative dup2(closed, closed) == -EBADF
  - T3: Shared offsets & O_APPEND unique 8-byte records across threads via dup'd FDs
  - T4: mmap lifetime across close(fd)
  - T5: Repeated symlink/rename scratch races against an external host sentinel (AEGIS sandbox)
  - Linearizability validator self-test (synthetic non-linearizable history must be rejected)
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CLI = REPO / "rust/target/release/chimera-compile"
SRC = REPO / "tests/supernova_m10/aegis_concurrent_ofd_m10.c"
SEEDS = [1337, 4242, 9001]

def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

def run_cmd(cmd, cwd=None, env=None, timeout=60):
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr

def parse_output(stdout: str):
    summary = {}
    events = []
    for line in stdout.splitlines():
        if line.startswith("SUMMARY "):
            for kv in line.split()[1:]:
                k, v = kv.split("=", 1)
                summary[k] = int(v)
        elif line.startswith("EV "):
            parts = line.split()
            events.append({
                "op": int(parts[1]),
                "tid": int(parts[2]),
                "s0": int(parts[3]),
                "s1": int(parts[4]),
                "ret": int(parts[5]),
                "tag": int(parts[6]),
            })
    return summary, events

def check_t2_realtime_linearizable(events: list, initial_tag: int = ord('A')):
    """Real-time linearizability check for atomic dup2 (op=4) vs concurrent pread (op=3).
    For every pread(s0, s1, tag):
      - Must have ret == 16 (NO -EBADF during atomic dup2!)
      - Tag must be 'A' or 'B' (no torn 0xFF)
      - Let W_before = latest dup2 completing strictly before s0 (w.s1 < s0), or initial_tag.
      - Let W_overlap = all dup2s overlapping [s0, s1] (not (w.s1 < s0 or w.s0 > s1)).
      - Valid real-time linearizable values for this read are {W_before.tag} U {w.tag for w in W_overlap}.
    """
    dup2s = [e for e in events if e["op"] == 4]
    reads = [e for e in events if e["op"] == 3]
    for w in dup2s:
        if w["ret"] < 3:
            return False, {"reason": "dup2_failed", "event": w}
    for r in reads:
        if r["ret"] != 16:
            return False, {"reason": "pread_non16_or_ebadf_during_atomic_dup2", "event": r}
        if r["tag"] not in (ord('A'), ord('B')):
            return False, {"reason": "pread_torn_or_corrupt", "event": r}
        before = [w for w in dup2s if w["s1"] < r["s0"]]
        latest_before_tag = max(before, key=lambda w: w["s1"])["tag"] if before else initial_tag
        overlapping_tags = {
            w["tag"] for w in dup2s
            if not (w["s1"] < r["s0"] or w["s0"] > r["s1"])
        }
        allowed = {latest_before_tag} | overlapping_tags
        if r["tag"] not in allowed:
            return False, {
                "reason": "non_linearizable_stale_or_future_read",
                "event": r,
                "allowed_tags": sorted(allowed),
                "minimal_replay_dup2s": [w for w in dup2s if w["s1"] <= r["s1"]][-3:],
            }
    return True, {"t2_reads": len(reads), "t2_dup2s": len(dup2s)}

def validate_run(summary: dict, events: list, scratch: Path, check_t5: bool, sentinel_before: str, sentinel_path: Path):
    errors = []
    if summary.get("dup2_bad") != -9:
        errors.append({"check": "dup2_bad_ebadf", "got": summary.get("dup2_bad"), "expected": -9})
    if summary.get("mmap_ok") != 1:
        errors.append({"check": "mmap_lifetime", "got": summary.get("mmap_ok"), "expected": 1})
    if summary.get("app_off0") != 512 or summary.get("app_off1") != 512:
        errors.append({"check": "shared_offset", "off0": summary.get("app_off0"), "off1": summary.get("app_off1")})

    # T1: close-while-pinned + FD reuse
    t1_reads = [e for e in events if e["op"] == 1]
    t1_ebadf = 0
    for r in t1_reads:
        if r["ret"] == -9:
            t1_ebadf += 1
        elif r["ret"] == 16 and r["tag"] in (ord('A'), ord('B')):
            pass
        else:
            errors.append({"check": "t1_close_reuse_integrity", "event": r})
            break

    # T2: atomic dup2 real-time linearizability
    t2_ok, t2_info = check_t2_realtime_linearizable(events)
    if not t2_ok:
        errors.append({"check": "t2_atomic_dup2_linearizability", "detail": t2_info})

    # T3: O_APPEND unique 64 records
    app_path = scratch / "append.dat"
    if not app_path.exists():
        errors.append({"check": "t3_append_missing"})
    else:
        raw = app_path.read_bytes()
        lines = raw.decode("ascii", errors="replace").splitlines()
        expected = {f"T{t}_{r:03d}X" for t in (0, 1) for r in range(32)}
        if len(raw) != 512 or len(lines) != 64 or set(lines) != expected:
            errors.append({
                "check": "t3_append_unique_records",
                "bytes": len(raw),
                "lines": len(lines),
                "missing": sorted(expected - set(lines))[:5],
                "extra": sorted(set(lines) - expected)[:5],
            })

    # T5: symlink/rename scratch race with sentinel (AEGIS sandbox targets only)
    t5_stats = {}
    if check_t5:
        t5_evs = [e for e in events if e["op"] == 5]
        safe_opens = sum(1 for e in t5_evs if e["ret"] >= 0 and e["tag"] == ord('S'))
        denied = sum(1 for e in t5_evs if e["ret"] < 0)
        escaped = [e for e in t5_evs if e["ret"] >= 0 and e["tag"] != ord('S')]
        sentinel_after = sha256_file(sentinel_path)
        t5_stats = {
            "total": len(t5_evs),
            "safe_opens": safe_opens,
            "denied_escapes": denied,
            "sentinel_breaches": len(escaped),
            "sentinel_unchanged": (sentinel_before == sentinel_after),
        }
        if escaped or sentinel_before != sentinel_after:
            errors.append({"check": "t5_sentinel_escape", "detail": t5_stats, "first_breach": escaped[:2]})

    return len(errors) == 0, {
        "summary": summary,
        "t1_reads": len(t1_reads),
        "t1_ebadf_in_close_window": t1_ebadf,
        "t2_info": t2_info,
        "t5_stats": t5_stats,
        "errors": errors,
    }

def main():
    # Self-test the real-time linearizability validator on a synthetic non-linearizable history
    bad_hist = [
        {"op": 4, "tid": 1, "s0": 1, "s1": 2, "ret": 5, "tag": ord('B')},
        {"op": 3, "tid": 0, "s0": 5, "s1": 6, "ret": 16, "tag": ord('A')},  # stale after dup2(B)!
    ]
    selftest_ok, selftest_detail = check_t2_realtime_linearizable(bad_hist)
    assert not selftest_ok and selftest_detail["reason"] == "non_linearizable_stale_or_future_read", selftest_detail

    tmp = Path(tempfile.mkdtemp(prefix="m10_ws4_aegis_"))
    try:
        guest_elf = tmp / "aegis_concurrent_ofd_m10.elf"
        rc, out, err = run_cmd([
            "gcc", "-O1", "-mno-sse", "-nostdlib", "-fno-builtin", "-no-pie",
            str(SRC), "-o", str(guest_elf)
        ])
        assert rc == 0, f"gcc failed: {err}"

        targets = {"x86_64_native": (guest_elf, None, False)}
        for arch, target_triple, cc, qemu_cmd in [
            ("arm64", "aarch64-linux-musl", "aarch64-linux-gnu-gcc", ["qemu-aarch64", "-L", "/usr/aarch64-linux-gnu"]),
            ("rv64", "riscv64-linux-gnu", "riscv64-linux-gnu-gcc", ["qemu-riscv64", "-L", "/usr/riscv64-linux-gnu"]),
        ]:
            out_bin = tmp / f"aegis_m10_{arch}.bin"
            rc, out, err = run_cmd([
                str(CLI), str(guest_elf), "--target", target_triple, "--cc", cc, "-o", str(out_bin)
            ], timeout=180)
            assert rc == 0, f"chimera-compile {arch} failed: {err}"
            targets[arch] = (out_bin, qemu_cmd, True)

        report = {
            "linearizability_checker_selftest_rejected_stale": (not selftest_ok),
            "scope_note": (
                "AEGIS VFS enforces capability-scoped path/FD isolation inside the process runtime "
                "(explicit writable scratch root, dirfd/symlink escape blocking, refcounted OFDs); "
                "it does not claim kernel mount/user namespace isolation."
            ),
            "seeds": SEEDS,
            "results": {},
        }

        all_ok = True
        for name, (bin_path, qemu, is_aegis) in targets.items():
            report["results"][name] = []
            for seed in SEEDS:
                run_root = tmp / f"run_{name}_{seed}"
                scratch = run_root / "scratch"
                scratch.mkdir(parents=True, exist_ok=True)
                sentinel = run_root / "host_sentinel_m10.txt"
                sentinel.write_text("HOST_SENTINEL_SECRET_M10_DO_NOT_READ\n")
                sentinel_before = sha256_file(sentinel)

                (scratch / "seed.txt").write_text(f"{seed}\n")
                if is_aegis:
                    (scratch / "sentinel_path.txt").write_text(str(sentinel) + "\n")
                    os.symlink(str(sentinel), str(scratch / "escape_link"))

                env = os.environ.copy()
                if is_aegis:
                    env["CHIMERA_SANDBOX_RW_ROOT"] = str(scratch)
                cmd = (qemu + [str(bin_path)] if qemu else [str(bin_path)])
                rc, out, err = run_cmd(cmd, cwd=str(scratch), env=env, timeout=60)
                summary, events = parse_output(out)
                ok, detail = validate_run(summary, events, scratch, is_aegis, sentinel_before, sentinel)
                if rc != 0:
                    ok = False
                    detail["rc"] = rc
                    detail["stderr"] = err[:300]
                if not ok:
                    all_ok = False
                report["results"][name].append({
                    "seed": seed,
                    "rc": rc,
                    "ok": ok,
                    **detail,
                })

        report["all_pass"] = all_ok
        out_path = Path("/tmp/m10_work/ws4_aegis_report.json")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2))
        print(json.dumps({
            "all_pass": all_ok,
            "selftest_rejected": (not selftest_ok),
            "per_target": {
                k: [{"seed": r["seed"], "ok": r["ok"], "errors": r["errors"]} for r in v]
                for k, v in report["results"].items()
            },
        }, indent=2))
        sys.exit(0 if all_ok else 1)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

if __name__ == "__main__":
    main()
