#!/usr/bin/env python3
import hashlib
import json
import os
import resource
import shutil
import stat
import statistics
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CLI = REPO / "rust/target/release/chimera-compile"
OUT_DIR = Path("/tmp/m8_ws3")
OUT_DIR.mkdir(parents=True, exist_ok=True)


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_isolated_measure(cmd, env=None):
    """Run cmd in a fresh child Python process so RUSAGE_CHILDREN.ru_maxrss is exact per-invocation."""
    helper = (
        "import json, resource, subprocess, sys, time; "
        "t0 = time.perf_counter(); "
        "p = subprocess.run(sys.argv[1:], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True); "
        "dt = (time.perf_counter() - t0) * 1000.0; "
        "ru = resource.getrusage(resource.RUSAGE_CHILDREN); "
        "print(json.dumps({'rc': p.returncode, 'wall_ms': round(dt, 2), 'rss_kib': ru.ru_maxrss, "
        "'stdout': p.stdout, 'stderr': p.stderr}))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", helper, *map(str, cmd)],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    res = json.loads(proc.stdout)
    res["json"] = None
    for line in reversed(res["stdout"].splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                res["json"] = json.loads(line)
                break
            except Exception:
                pass
    return res


def flip_one_bit_in_elf_body(path: Path) -> int:
    """Flip 1 bit past the 64-byte ELF64 header so e_ident/e_type/e_machine remain structurally valid."""
    data = bytearray(path.read_bytes())
    assert len(data) > 256, f"ELF too small: {len(data)}"
    off = len(data) // 2
    data[off] ^= 0x01
    path.write_bytes(bytes(data))
    return off


def build_test_guest(src_c: str, out_bin: Path):
    c_file = out_bin.with_suffix(".c")
    c_file.write_text(src_c)
    subprocess.run(
        ["gcc", "-O2", "-no-pie", "-o", str(out_bin), str(c_file)],
        check=True,
    )


def run_qemu(arch: str, bin_path: Path, args=None, env=None):
    args = args or []
    if arch == "arm64":
        cmd = ["qemu-aarch64", "-L", "/usr/aarch64-linux-gnu", str(bin_path), *args]
    else:
        cmd = ["qemu-riscv64", "-L", "/usr/riscv64-linux-gnu", str(bin_path), *args]
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


def test_security_and_invalidation():
    report = {}
    work = Path(tempfile.mkdtemp(prefix="m8_ws3_sec_"))
    try:
        guest_v1 = work / "guest_v1"
        guest_v2 = work / "guest_v2"
        src_tpl = """
#include <stdio.h>
__attribute__((noinline)) int fn_a(int x) {{ return x * 3 + {A}; }}
__attribute__((noinline)) int fn_b(int x) {{ return x * 5 + 11; }}
__attribute__((noinline)) int fn_c(int x) {{ return x * 7 + 13; }}
__attribute__((noinline)) int fn_d(int x) {{ return x * 11 + 17; }}
int main(void) {{
    int s = fn_a(2) + fn_b(3) + fn_c(4) + fn_d(5);
    printf("RES=%d\\n", s);
    return 0;
}}
"""
        build_test_guest(src_tpl.format(A=1), guest_v1)
        build_test_guest(src_tpl.format(A=99), guest_v2)

        cache_dir = work / "cache"
        out_a = work / "out_a"

        # 1. Cold build
        cmd_base = [
            CLI, str(guest_v1), "--dynamic", "--streaming", "--region-budget", "8",
            "--target", "aarch64-linux-musl", "--cc", "aarch64-linux-gnu-gcc",
            "--cache-dir", str(cache_dir), "--json", "-o", str(out_a),
        ]
        r_cold = run_isolated_measure(cmd_base)
        assert r_cold["rc"] == 0, r_cold["stderr"]
        q_cold = run_qemu("arm64", out_a)
        assert q_cold.returncode == 0 and q_cold.stdout.strip() == "RES=146", q_cold
        good_sha = sha256_file(out_a)

        # Check private cache permissions (0700 dirs, 0600 files)
        cache_mode = stat.S_IMODE(os.stat(cache_dir).st_mode)
        exe_dir = cache_dir / "exe"
        exe_dir_mode = stat.S_IMODE(os.stat(exe_dir).st_mode)
        exe_bins = list(exe_dir.glob("*.bin"))
        assert len(exe_bins) == 1, exe_bins
        exe_file_mode = stat.S_IMODE(os.stat(exe_bins[0]).st_mode)
        report["permissions"] = {
            "cache_dir_octal": oct(cache_mode),
            "exe_dir_octal": oct(exe_dir_mode),
            "exe_file_octal": oct(exe_file_mode),
            "pass": (cache_mode == 0o700 and exe_dir_mode == 0o700 and exe_file_mode == 0o600),
        }
        assert report["permissions"]["pass"], report["permissions"]

        # 2. Warm hit check
        out_warm = work / "out_warm"
        r_warm = run_isolated_measure(cmd_base[:-1] + [str(out_warm)])
        assert r_warm["rc"] == 0 and r_warm["json"]["exe_cache_hit"] is True, r_warm["json"]
        assert sha256_file(out_warm) == good_sha

        # 3. Structurally valid 1-bit final exe corruption
        corrupt_off_exe = flip_one_bit_in_elf_body(exe_bins[0])
        out_rec_exe = work / "out_rec_exe"
        r_rec_exe = run_isolated_measure(cmd_base[:-1] + [str(out_rec_exe)])
        assert r_rec_exe["rc"] == 0, r_rec_exe["stderr"]
        assert r_rec_exe["json"]["exe_corrupt_recovered"] is True, r_rec_exe["json"]
        assert r_rec_exe["json"]["exe_cache_hit"] is False, r_rec_exe["json"]
        q_rec_exe = run_qemu("arm64", out_rec_exe)
        assert q_rec_exe.returncode == 0 and q_rec_exe.stdout.strip() == "RES=146"
        report["corrupt_exe_1bit"] = {
            "flipped_offset": corrupt_off_exe,
            "exe_corrupt_recovered": r_rec_exe["json"]["exe_corrupt_recovered"],
            "exe_cache_hit": r_rec_exe["json"]["exe_cache_hit"],
            "pass": True,
        }

        # 4. Structurally valid 1-bit region .o corruption
        reg_objs = sorted((cache_dir / "velocity_regions").glob("*.o"))
        assert len(reg_objs) >= 1
        corrupt_off_obj = flip_one_bit_in_elf_body(reg_objs[0])
        out_rec_obj = work / "out_rec_obj"
        r_rec_obj = run_isolated_measure(cmd_base[:-1] + [str(out_rec_obj)])
        assert r_rec_obj["rc"] == 0, r_rec_obj["stderr"]
        assert r_rec_obj["json"]["velocity"]["corrupt_cache_recoveries"] >= 1, r_rec_obj["json"]
        q_rec_obj = run_qemu("arm64", out_rec_obj)
        assert q_rec_obj.returncode == 0 and q_rec_obj.stdout.strip() == "RES=146"
        report["corrupt_region_obj_1bit"] = {
            "target_obj": reg_objs[0].name,
            "flipped_offset": corrupt_off_obj,
            "corrupt_cache_recoveries": r_rec_obj["json"]["velocity"]["corrupt_cache_recoveries"],
            "region_cache_misses": r_rec_obj["json"]["velocity"]["region_cache_misses"],
            "pass": True,
        }

        # 5. Concurrent writers on a fresh shared cache
        conc_cache = work / "conc_cache"
        out_c1 = work / "out_c1"
        out_c2 = work / "out_c2"
        cmd_c1 = [
            CLI, str(guest_v1), "--dynamic", "--streaming", "--region-budget", "8",
            "--target", "aarch64-linux-musl", "--cc", "aarch64-linux-gnu-gcc",
            "--cache-dir", str(conc_cache), "--json", "-o", str(out_c1),
        ]
        cmd_c2 = [
            CLI, str(guest_v1), "--dynamic", "--streaming", "--region-budget", "8",
            "--target", "aarch64-linux-musl", "--cc", "aarch64-linux-gnu-gcc",
            "--cache-dir", str(conc_cache), "--json", "-o", str(out_c2),
        ]
        with ThreadPoolExecutor(max_workers=2) as ex:
            f1 = ex.submit(run_isolated_measure, cmd_c1)
            f2 = ex.submit(run_isolated_measure, cmd_c2)
            rc1, rc2 = f1.result(), f2.result()
        assert rc1["rc"] == 0 and rc2["rc"] == 0, (rc1["stderr"], rc2["stderr"])
        q1 = run_qemu("arm64", out_c1)
        q2 = run_qemu("arm64", out_c2)
        assert q1.stdout.strip() == "RES=146" and q2.stdout.strip() == "RES=146"
        # Third run on conc_cache must get clean warm exe hit
        out_c3 = work / "out_c3"
        rc3 = run_isolated_measure(cmd_c1[:-1] + [str(out_c3)])
        assert rc3["rc"] == 0 and rc3["json"]["exe_cache_hit"] is True
        report["concurrent_writers"] = {
            "writer1_rc": rc1["rc"],
            "writer2_rc": rc2["rc"],
            "followup_exe_hit": rc3["json"]["exe_cache_hit"],
            "outputs_match_behavior": True,
            "pass": True,
        }

        # 6. One-region mutation targeted invalidation
        out_v2 = work / "out_v2"
        cmd_v2 = [
            CLI, str(guest_v2), "--dynamic", "--streaming", "--region-budget", "8",
            "--target", "aarch64-linux-musl", "--cc", "aarch64-linux-gnu-gcc",
            "--cache-dir", str(cache_dir), "--json", "-o", str(out_v2),
        ]
        r_v2 = run_isolated_measure(cmd_v2)
        assert r_v2["rc"] == 0
        assert r_v2["json"]["exe_cache_hit"] is False
        assert r_v2["json"]["velocity"]["region_cache_hits"] > 0
        assert r_v2["json"]["velocity"]["region_cache_misses"] > 0
        q_v2 = run_qemu("arm64", out_v2)
        assert q_v2.returncode == 0 and q_v2.stdout.strip() == "RES=244", q_v2
        report["one_region_mutation"] = {
            "region_cache_hits": r_v2["json"]["velocity"]["region_cache_hits"],
            "region_cache_misses": r_v2["json"]["velocity"]["region_cache_misses"],
            "exe_cache_hit": r_v2["json"]["exe_cache_hit"],
            "output": q_v2.stdout.strip(),
            "pass": True,
        }

        # 7. Flags / runtime / linker invalidation
        out_flag = work / "out_flag"
        r_flag = run_isolated_measure(cmd_base[:-2] + ["--extra-cflag", "-DM8_CACHE_FLAG=1", "-o", str(out_flag)])
        assert r_flag["rc"] == 0 and r_flag["json"]["exe_cache_hit"] is False

        rt_stub = work / "extra_rt.c"
        rt_stub.write_text("int canopus_m8_rt_sentinel(void) { return 1; }\n")
        out_rt1 = work / "out_rt1"
        r_rt1 = run_isolated_measure(cmd_base[:-2] + ["--bridge-c", str(rt_stub), "-o", str(out_rt1)])
        assert r_rt1["rc"] == 0 and r_rt1["json"]["exe_cache_hit"] is False
        rt_stub.write_text("int canopus_m8_rt_sentinel(void) { return 2; }\n")
        out_rt2 = work / "out_rt2"
        r_rt2 = run_isolated_measure(cmd_base[:-2] + ["--bridge-c", str(rt_stub), "-o", str(out_rt2)])
        assert r_rt2["rc"] == 0 and r_rt2["json"]["exe_cache_hit"] is False

        cc_wrap = work / "cc_wrap.sh"
        cc_wrap.write_text("#!/bin/sh\nexec aarch64-linux-gnu-gcc \"$@\"\n")
        cc_wrap.chmod(0o755)
        out_cc = work / "out_cc"
        cmd_cc = [
            CLI, str(guest_v1), "--dynamic", "--streaming", "--region-budget", "8",
            "--target", "aarch64-linux-musl", "--cc", str(cc_wrap),
            "--cache-dir", str(cache_dir), "--json", "-o", str(out_cc),
        ]
        r_cc = run_isolated_measure(cmd_cc)
        assert r_cc["rc"] == 0 and r_cc["json"]["exe_cache_hit"] is False

        report["invalidation_matrix"] = {
            "cflag_miss": not r_flag["json"]["exe_cache_hit"],
            "runtime_c_change_miss": not r_rt2["json"]["exe_cache_hit"],
            "linker_wrapper_miss": not r_cc["json"]["exe_cache_hit"],
            "pass": True,
        }

        # 8. Instrumentation isolation (--emit-block-checkpoints vs normal in same cache)
        out_ckpt = work / "out_ckpt"
        cmd_ckpt = [
            CLI, str(guest_v1), "--dynamic", "--streaming", "--region-budget", "8",
            "--emit-block-checkpoints",
            "--target", "aarch64-linux-musl", "--cc", "aarch64-linux-gnu-gcc",
            "--cache-dir", str(cache_dir), "--json", "-o", str(out_ckpt),
        ]
        r_ckpt = run_isolated_measure(cmd_ckpt)
        assert r_ckpt["rc"] == 0 and r_ckpt["json"]["exe_cache_hit"] is False
        assert r_ckpt["json"]["velocity"]["region_cache_hits"] == 0
        ckpt_log = work / "ckpt.jsonl"
        env_ckpt = os.environ.copy()
        env_ckpt["CHIMERA_CHECKPOINT_LOG"] = str(ckpt_log)
        env_ckpt["CHIMERA_CHECKPOINT_PCS"] = "all"
        q_ckpt = run_qemu("arm64", out_ckpt, env=env_ckpt)
        assert q_ckpt.returncode == 0 and ckpt_log.exists() and len(ckpt_log.read_text().splitlines()) > 0
        # Normal rebuild in same cache still hits non-instrumented cache and emits NO checkpoints
        ckpt_log_norm = work / "ckpt_norm.jsonl"
        env_norm = os.environ.copy()
        env_norm["CHIMERA_CHECKPOINT_LOG"] = str(ckpt_log_norm)
        env_norm["CHIMERA_CHECKPOINT_PCS"] = "all"
        out_norm2 = work / "out_norm2"
        r_norm2 = run_isolated_measure(cmd_base[:-1] + [str(out_norm2)])
        assert r_norm2["rc"] == 0 and r_norm2["json"]["exe_cache_hit"] is True
        q_norm2 = run_qemu("arm64", out_norm2, env=env_norm)
        assert q_norm2.returncode == 0 and not ckpt_log_norm.exists()
        report["instrumentation_isolation"] = {
            "ckpt_build_region_hits": r_ckpt["json"]["velocity"]["region_cache_hits"],
            "ckpt_build_exe_hit": r_ckpt["json"]["exe_cache_hit"],
            "ckpt_lines_emitted": len(ckpt_log.read_text().splitlines()),
            "normal_rebuild_exe_hit": r_norm2["json"]["exe_cache_hit"],
            "normal_emits_no_ckpt": not ckpt_log_norm.exists(),
            "pass": True,
        }
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return report


def benchmark_stock(name: str, bin_path: Path, arch: str, smoke_args, expected_sub: str):
    work = Path(tempfile.mkdtemp(prefix=f"m8_ws3_bench_{name}_{arch}_"))
    try:
        cache_dir = work / "cache"
        target = "aarch64-linux-musl" if arch == "arm64" else "riscv64-linux-gnu"
        cc = "aarch64-linux-gnu-gcc" if arch == "arm64" else "riscv64-linux-gnu-gcc"
        out_bin = work / f"{name}_{arch}"
        cmd = [
            CLI, str(bin_path), "--streaming",
            "--target", target, "--cc", cc,
            "--cache-dir", str(cache_dir), "--json", "-o", str(out_bin),
        ]
        if name == "sha256sum":
            cmd[2:2] = ["--dynamic", "--allow-unimplemented-traps", "--recover-seeds"]
        else:
            cmd[2:2] = ["--allow-unimplemented-traps", "--recover-seeds"]

        cold = run_isolated_measure(cmd)
        assert cold["rc"] == 0, f"{name} {arch} cold failed: {cold['stderr']}"
        warms = []
        for i in range(3):
            out_w = work / f"{name}_{arch}_w{i}"
            w = run_isolated_measure(cmd[:-1] + [str(out_w)])
            assert w["rc"] == 0, f"{name} {arch} warm {i} failed: {w['stderr']}"
            assert w["json"]["exe_cache_hit"] is True, f"{name} {arch} warm {i} missed exe cache"
            warms.append(w)

        q = run_qemu(arch, work / f"{name}_{arch}_w2", args=smoke_args)
        assert q.returncode == 0 and expected_sub in q.stdout, (q.returncode, q.stdout, q.stderr)

        def med(key):
            return round(statistics.median([w["json"]["velocity"][key] for w in warms]), 2)

        return {
            "binary": str(bin_path),
            "sha256": sha256_file(bin_path),
            "arch": arch,
            "blocks": cold["json"]["blocks"],
            "regions": cold["json"]["regions"],
            "cold": {
                "wall_ms": cold["wall_ms"],
                "rss_kib": cold["rss_kib"],
                "discover_ms": cold["json"]["velocity"]["discover_ms"],
                "partition_ms": cold["json"]["velocity"]["partition_ms"],
                "compile_ms": cold["json"]["velocity"]["compile_ms"],
                "link_ms": cold["json"]["velocity"]["link_ms"],
            },
            "warm_runs": [
                {
                    "wall_ms": w["wall_ms"],
                    "rss_kib": w["rss_kib"],
                    "exe_cache_hit": w["json"]["exe_cache_hit"],
                    "discover_ms": w["json"]["velocity"]["discover_ms"],
                    "partition_ms": w["json"]["velocity"]["partition_ms"],
                    "compile_ms": w["json"]["velocity"]["compile_ms"],
                    "link_ms": w["json"]["velocity"]["link_ms"],
                }
                for w in warms
            ],
            "warm_median": {
                "wall_ms": round(statistics.median([w["wall_ms"] for w in warms]), 2),
                "rss_kib": round(statistics.median([w["rss_kib"] for w in warms]), 2),
                "discover_ms": med("discover_ms"),
                "partition_ms": med("partition_ms"),
                "compile_ms": med("compile_ms"),
                "link_ms": med("link_ms"),
            },
            "smoke_ok": True,
        }
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    sec = test_security_and_invalidation()
    print("WS3 security & invalidation tests: ALL PASS")

    benchmarks = []
    for arch in ["arm64", "rv64"]:
        b_sha = benchmark_stock("sha256sum", Path("/usr/bin/sha256sum"), arch, ["--version"], "sha256sum")
        print(f"sha256sum {arch}: cold={b_sha['cold']['wall_ms']}ms ({b_sha['cold']['rss_kib']} KiB) | warm_med={b_sha['warm_median']['wall_ms']}ms ({b_sha['warm_median']['rss_kib']} KiB)")
        benchmarks.append(b_sha)

        b_bb = benchmark_stock("busybox", Path("/usr/bin/busybox"), arch, ["echo", "M8_WS3_OK"], "M8_WS3_OK")
        print(f"busybox   {arch}: cold={b_bb['cold']['wall_ms']}ms ({b_bb['cold']['rss_kib']} KiB) | warm_med={b_bb['warm_median']['wall_ms']}ms ({b_bb['warm_median']['rss_kib']} KiB)")
        benchmarks.append(b_bb)

    full = {"security_and_invalidation": sec, "benchmarks": benchmarks}
    (OUT_DIR / "ws3_report.json").write_text(json.dumps(full, indent=2))
    print("Wrote /tmp/m8_ws3/ws3_report.json")


if __name__ == "__main__":
    main()
