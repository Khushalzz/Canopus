#!/usr/bin/env python3
"""Operation Supernova M10 — WS3 VELOCITY Apples-to-Apples Cold Profiling:
Measures /usr/bin/busybox cold builds with identical current source & flags across
--jobs 1, 2, 4 (3 isolated runs each, fresh /usr/bin/time -v RSS, per-stage timings)
on ARM64 and RV64, plus 3 warm preflight-alias runs to verify M9 warm medians.
"""
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CLI = REPO / "rust/target/release/chimera-compile"
BUSYBOX = Path("/usr/bin/busybox")

def run_isolated_time_v(cmd):
    # Fresh isolated child process per invocation; os.wait4 returns exact per-invocation tree ru_maxrss (KiB).
    t0 = time.perf_counter()
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    _, status, ru = os.wait4(p.pid, 0)
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    out = p.stdout.read()
    err = p.stderr.read()
    p.stdout.close(); p.stderr.close()
    rc = os.waitstatus_to_exitcode(status)
    rss_kib = int(ru.ru_maxrss)
    assert rc == 0, f"cmd failed rc={rc} err={err[:400]}"
    j = json.loads(out)
    v = j.get("velocity", {})
    # Clean up any leftover staging dirs immediately
    for d in Path("/tmp").glob("canopus_stream_objs_*"):
        shutil.rmtree(d, ignore_errors=True)
    return {
        "wall_ms": wall_ms,
        "rss_kib": rss_kib,
        "discover_ms": v.get("discover_ms", 0),
        "partition_ms": v.get("partition_ms", 0),
        "compile_ms": v.get("compile_ms", 0),
        "link_ms": v.get("link_ms", 0),
        "preflight_ms": v.get("preflight_ms", 0),
        "exe_cache_hit": bool(j.get("exe_cache_hit", False)),
    }

def summarize(runs):
    keys = ["wall_ms", "rss_kib", "discover_ms", "partition_ms", "compile_ms", "link_ms", "preflight_ms"]
    return {k: round(statistics.median([r[k] for r in runs]), 2) for k in keys}

def main():
    out_json = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/m10_work/ws3_profile.json")
    out_json.parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="m10_ws3_prof_"))
    try:
        report = {"binary": str(BUSYBOX), "vcpus": os.cpu_count(), "archs": {}}
        for arch, target, cc in [
            ("arm64", "aarch64-linux-musl", "aarch64-linux-gnu-gcc"),
            ("rv64", "riscv64-linux-gnu", "riscv64-linux-gnu-gcc"),
        ]:
            arch_rep = {"cold_by_jobs": {}, "warm_preflight": {}}
            for jobs in [1, 2, 4]:
                runs = []
                for i in range(3):
                    out_bin = work / f"bb_{arch}_j{jobs}_r{i}"
                    cmd = [
                        str(CLI), str(BUSYBOX), "--streaming", "--allow-unimplemented-traps", "--recover-seeds",
                        "--jobs", str(jobs), "--target", target, "--cc", cc, "--json", "-o", str(out_bin),
                    ]
                    runs.append(run_isolated_time_v(cmd))
                    out_bin.unlink(missing_ok=True)
                med = summarize(runs)
                arch_rep["cold_by_jobs"][f"jobs_{jobs}"] = {"runs": runs, "median": med}
                print(f"{arch} jobs={jobs}: wall_med={med['wall_ms']}ms rss_med={med['rss_kib']}KiB (disc={med['discover_ms']} part={med['partition_ms']} comp={med['compile_ms']} link={med['link_ms']})", flush=True)

            # Warm preflight alias check (1 cold seed + 3 warm isolated runs)
            cdir = work / f"cache_{arch}"
            seed_bin = work / f"bb_{arch}_seed"
            base_cmd = [
                str(CLI), str(BUSYBOX), "--streaming", "--allow-unimplemented-traps", "--recover-seeds",
                "--jobs", "2", "--target", target, "--cc", cc, "--cache-dir", str(cdir), "--json", "-o",
            ]
            run_isolated_time_v(base_cmd + [str(seed_bin)])
            wruns = []
            for i in range(3):
                wb = work / f"bb_{arch}_warm_{i}"
                r = run_isolated_time_v(base_cmd + [str(wb)])
                assert r["exe_cache_hit"] is True, f"{arch} warm {i} missed cache!"
                wruns.append(r)
                wb.unlink(missing_ok=True)
            wmed = summarize(wruns)
            arch_rep["warm_preflight"] = {"runs": wruns, "median": wmed}
            print(f"{arch} warm:   wall_med={wmed['wall_ms']}ms rss_med={wmed['rss_kib']}KiB (preflight={wmed['preflight_ms']})", flush=True)
            report["archs"][arch] = arch_rep

        out_json.write_text(json.dumps(report, indent=2))
    finally:
        shutil.rmtree(work, ignore_errors=True)

if __name__ == "__main__":
    main()
