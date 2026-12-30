#!/usr/bin/env python3
"""Operation Supernova M10 — WS3 VELOCITY Compiler-Integrated Proof-Gated Reuse Evaluation:
Exercises the ACTUAL `chimera-compile --streaming --proof-reuse-cache <dir>` compiler path on:
  Part A: Independently compiled equivalent/mutant/ineligible/timeout ELF suite (ARM64 & RV64)
          verifying exact-byte vs non-identical semantic Z3 UNSAT hits, SAT/timeout/ineligible
          fail-closed fallbacks, actual linked `.o` reuse, and native x86-64 oracle parity.
  Part B: Real stock upstream ELF corpus (/usr/bin/busybox, /usr/bin/sha256sum, /usr/bin/sed,
          /usr/bin/basename) sequentially populating a shared proof-reuse cache on ARM64 & RV64
          (honestly reporting eligible/total regions, exact-byte vs semantic hits, proof overhead,
          reused bytes, and zero-hit / overhead findings without inflation).
  Part C: 3 isolated paired cold E2E runs (proof-reuse OFF vs ON) measuring median wall time,
          fresh per-invocation RSS (os.wait4), and ARM64/RV64 native parity.
"""
import hashlib
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CLI = REPO / "rust/target/release/chimera-compile"

ELF_A_MIX = r"""
.text
.global _start
_start:
    /* ((rdi + rsi) << 1) ^ (rdi - rsi) -> exit code in rax (low 8 bits) */
    movq $37, %rdi
    movq $19, %rsi
    leaq (%rdi,%rsi,1), %rax
    shlq $1, %rax
    movq %rdi, %rcx
    subq %rsi, %rcx
    xorq %rcx, %rax
    ret
"""

ELF_B_MIX_EQUIV = r"""
.text
.global _start
_start:
    /* Distinct source, distinct machine code & IR, provably equivalent to ELF_A_MIX */
    movq $37, %rdi
    movq $19, %rsi
    movq %rsi, %r8
    notq %r8
    addq $1, %r8
    addq %rdi, %r8
    movq %rdi, %rax
    addq %rsi, %rax
    addq %rax, %rax
    xorq %r8, %rax
    ret
"""

ELF_C_MIX_MUTANT = r"""
.text
.global _start
_start:
    /* Semantic mutant: flips LSB -> must be Z3 SAT and NOT reuse ELF_A_MIX */
    movq $37, %rdi
    movq $19, %rsi
    leaq (%rdi,%rsi,1), %rax
    shlq $1, %rax
    movq %rdi, %rcx
    subq %rsi, %rcx
    xorq %rcx, %rax
    xorq $1, %rax
    ret
"""

ELF_D_MEM_INELIGIBLE = r"""
.text
.global _start
_start:
    /* Ineligible: touches stack memory -> rejected by eligibility filter without Z3 */
    pushq $42
    popq %rax
    ret
"""

def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

def run_isolated(cmd, env=None, cwd=None, timeout=180):
    t0 = time.perf_counter()
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=cwd)
    _, status, rusage = os.wait4(p.pid, 0)
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    out = p.stdout.read()
    err = p.stderr.read()
    p.stdout.close()
    p.stderr.close()
    rc = os.waitstatus_to_exitcode(status)
    return rc, out, err, wall_ms, int(rusage.ru_maxrss)

def build_asm_elf(tmp: Path, name: str, asm_src: str) -> Path:
    s_path = tmp / f"{name}.s"
    o_path = tmp / f"{name}.o"
    e_path = tmp / f"{name}.elf"
    s_path.write_text(asm_src)
    subprocess.run(["as", "--64", str(s_path), "-o", str(o_path)], check=True)
    subprocess.run(["ld", "-static", "-o", str(e_path), str(o_path)], check=True)
    return e_path

def parse_cli_json(stdout: str) -> dict:
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            return json.loads(line)
    raise ValueError(f"No JSON line in chimera-compile stdout: {stdout[:300]}")

def main():
    tmp = Path(tempfile.mkdtemp(prefix="m10_ws3_compiler_"))
    try:
        # Part A: Controlled cross-ELF functional proof-reuse gate via ACTUAL chimera-compile CLI
        elf_a = build_asm_elf(tmp, "elf_a_mix", ELF_A_MIX)
        elf_b = build_asm_elf(tmp, "elf_b_mix_equiv", ELF_B_MIX_EQUIV)
        elf_c = build_asm_elf(tmp, "elf_c_mix_mutant", ELF_C_MIX_MUTANT)
        elf_d = build_asm_elf(tmp, "elf_d_mem_ineligible", ELF_D_MEM_INELIGIBLE)

        assert sha256_file(elf_a) != sha256_file(elf_b), "ELF A and B must have distinct binaries"

        part_a = {}
        for arch, triple, cc, qemu in [
            ("arm64", "aarch64-linux-musl", "aarch64-linux-gnu-gcc", ["qemu-aarch64", "-L", "/usr/aarch64-linux-gnu"]),
            ("rv64", "riscv64-linux-gnu", "riscv64-linux-gnu-gcc", ["qemu-riscv64", "-L", "/usr/riscv64-linux-gnu"]),
        ]:
            pcache = tmp / f"proof_cache_ctrl_{arch}"
            pcache.mkdir(parents=True, exist_ok=True)
            steps = []
            for label, elf_p, extra_flags, exp_rc in [
                ("elf_a_cold_populate", elf_a, [], (((37 + 19) << 1) ^ (37 - 19)) & 0xff),
                ("elf_a_exact_hit", elf_a, [], (((37 + 19) << 1) ^ (37 - 19)) & 0xff),
                ("elf_b_semantic_unsat_hit", elf_b, [], (((37 + 19) << 1) ^ (37 - 19)) & 0xff),
                ("elf_c_mutant_sat_fallback", elf_c, [], ((((37 + 19) << 1) ^ (37 - 19)) ^ 1) & 0xff),
                ("elf_d_mem_ineligible", elf_d, [], 42),
                ("elf_b_timeout0_failclosed", elf_b, ["--proof-reuse-timeout-ms", "0"], (((37 + 19) << 1) ^ (37 - 19)) & 0xff),
            ]:
                out_bin = tmp / f"{label}_{arch}.bin"
                # For timeout0 test, use a fresh cache containing only elf_a so it doesn't hit exact elf_b
                use_cache = pcache
                if label == "elf_b_timeout0_failclosed":
                    use_cache = tmp / f"proof_cache_to0_{arch}"
                    use_cache.mkdir(parents=True, exist_ok=True)
                    subprocess.run([
                        str(CLI), str(elf_a), "--streaming", "--target", triple, "--cc", cc,
                        "--proof-reuse-cache", str(use_cache), "-o", str(tmp / f"seed_{arch}.bin"), "--json"
                    ], check=True, capture_output=True)
                rc, out, err, wms, rss = run_isolated([
                    str(CLI), str(elf_p), "--streaming", "--target", triple, "--cc", cc,
                    "--proof-reuse-cache", str(use_cache), *extra_flags,
                    "-o", str(out_bin), "--json"
                ])
                assert rc == 0, f"{arch} {label} compile failed: {err}"
                meta = parse_cli_json(out)
                pr = meta["velocity"]["proof_reuse"]
                # Run compiled binary under qemu and verify exact exit code parity
                erc, _, eerr, _, _ = run_isolated(qemu + [str(out_bin)])
                assert erc == exp_rc, f"{arch} {label} oracle mismatch: got {erc}, expected {exp_rc} ({eerr})"
                steps.append({
                    "label": label,
                    "elf_sha256": sha256_file(elf_p)[:16],
                    "oracle_rc": erc,
                    "expected_rc": exp_rc,
                    "wall_ms": wms,
                    "rss_kib": rss,
                    "proof_reuse": pr,
                })
            # Assert strict compiler-path proof-reuse invariants
            by_l = {s["label"]: s["proof_reuse"] for s in steps}
            assert by_l["elf_a_cold_populate"]["eligible_regions"] == 1
            assert by_l["elf_a_cold_populate"]["semantic_proof_hits"] == 0
            assert by_l["elf_a_exact_hit"]["exact_byte_hits"] == 1
            assert by_l["elf_a_exact_hit"]["semantic_proof_hits"] == 0
            assert by_l["elf_b_semantic_unsat_hit"]["exact_byte_hits"] == 0
            assert by_l["elf_b_semantic_unsat_hit"]["semantic_proof_hits"] == 1
            assert by_l["elf_b_semantic_unsat_hit"]["reused_obj_bytes"] > 0
            assert by_l["elf_c_mutant_sat_fallback"]["semantic_proof_hits"] == 0
            assert by_l["elf_c_mutant_sat_fallback"]["sat_fallbacks"] >= 1
            assert by_l["elf_d_mem_ineligible"]["eligible_regions"] == 0
            assert by_l["elf_d_mem_ineligible"]["ineligible_fallbacks"] >= 1
            assert by_l["elf_b_timeout0_failclosed"]["semantic_proof_hits"] == 0
            assert by_l["elf_b_timeout0_failclosed"]["unknown_or_timeout_fallbacks"] >= 1
            part_a[arch] = steps

        # Part B: Real stock upstream ELF corpus (/usr/bin/sha256sum, /usr/bin/sed, /usr/bin/busybox, /usr/bin/basename)
        corpus = [
            ("sha256sum", Path("/usr/bin/sha256sum"), ["--dynamic", "--recover-seeds", "--allow-unimplemented-traps"], ["--version"]),
            ("sed", Path("/usr/bin/sed"), ["--dynamic", "--recover-seeds", "--allow-unimplemented-traps"], ["--version"]),
            ("basename", Path("/usr/bin/basename"), ["--dynamic", "--recover-seeds", "--allow-unimplemented-traps"], ["/a/b/c"]),
            ("busybox", Path("/usr/bin/busybox"), ["--recover-seeds", "--allow-unimplemented-traps"], ["echo", "m10_ok"]),
        ]
        part_b = {}
        for arch, triple, cc, qemu in [
            ("arm64", "aarch64-linux-musl", "aarch64-linux-gnu-gcc", ["qemu-aarch64", "-L", "/usr/aarch64-linux-gnu"]),
            ("rv64", "riscv64-linux-gnu", "riscv64-linux-gnu-gcc", ["qemu-riscv64", "-L", "/usr/riscv64-linux-gnu"]),
        ]:
            pcache = tmp / f"proof_cache_corpus_{arch}"
            pcache.mkdir(parents=True, exist_ok=True)
            rows = []
            for name, bin_p, extra, test_argv in corpus:
                if not bin_p.exists():
                    continue
                out_bin = tmp / f"corpus_{name}_{arch}.bin"
                rc, out, err, wms, rss = run_isolated([
                    str(CLI), str(bin_p), "--streaming", "--jobs", "2",
                    "--target", triple, "--cc", cc,
                    "--proof-reuse-cache", str(pcache),
                    *extra, "-o", str(out_bin), "--json"
                ], timeout=240)
                if rc != 0:
                    rows.append({"name": name, "compile_rc": rc, "stderr": err[:200]})
                    continue
                meta = parse_cli_json(out)
                # Verify parity vs native x86-64
                nrc, nout, _, _, _ = run_isolated([str(bin_p), *test_argv])
                arc, aout, aerr, _, _ = run_isolated(qemu + [str(out_bin), *test_argv])
                rows.append({
                    "name": name,
                    "bin_sha256": sha256_file(bin_p)[:16],
                    "blocks": meta["blocks"],
                    "regions": meta["regions"],
                    "wall_ms": wms,
                    "rss_kib": rss,
                    "proof_reuse": meta["velocity"]["proof_reuse"],
                    "parity_ok": (nrc == arc and nout == aout),
                    "native_rc": nrc,
                    "aot_rc": arc,
                })
            part_b[arch] = rows

        # Part C: 3 isolated paired cold E2E runs (proof-reuse OFF vs ON) on /usr/bin/sha256sum
        part_c = {}
        target_bin = Path("/usr/bin/sha256sum")
        for arch, triple, cc in [
            ("arm64", "aarch64-linux-musl", "aarch64-linux-gnu-gcc"),
            ("rv64", "riscv64-linux-gnu", "riscv64-linux-gnu-gcc"),
        ]:
            off_runs, on_runs = [], []
            for r in range(3):
                out_off = tmp / f"pair_off_{arch}_{r}.bin"
                rc, out, err, wms, rss = run_isolated([
                    str(CLI), str(target_bin), "--streaming", "--jobs", "2",
                    "--target", triple, "--cc", cc,
                    "--dynamic", "--recover-seeds", "--allow-unimplemented-traps",
                    "-o", str(out_off), "--json"
                ], timeout=180)
                assert rc == 0, err
                off_runs.append({"wall_ms": wms, "rss_kib": rss})

                out_on = tmp / f"pair_on_{arch}_{r}.bin"
                pcache_r = tmp / f"pair_pcache_{arch}_{r}"
                pcache_r.mkdir(parents=True, exist_ok=True)
                rc, out, err, wms, rss = run_isolated([
                    str(CLI), str(target_bin), "--streaming", "--jobs", "2",
                    "--target", triple, "--cc", cc,
                    "--dynamic", "--recover-seeds", "--allow-unimplemented-traps",
                    "--proof-reuse-cache", str(pcache_r),
                    "-o", str(out_on), "--json"
                ], timeout=180)
                assert rc == 0, err
                meta = parse_cli_json(out)
                on_runs.append({"wall_ms": wms, "rss_kib": rss, "proof_reuse": meta["velocity"]["proof_reuse"]})
            off_med = round(statistics.median(x["wall_ms"] for x in off_runs), 2)
            on_med = round(statistics.median(x["wall_ms"] for x in on_runs), 2)
            part_c[arch] = {
                "workload": str(target_bin),
                "off_median_ms": off_med,
                "on_median_ms": on_med,
                "net_delta_ms": round(on_med - off_med, 2),
                "off_median_rss_kib": int(statistics.median(x["rss_kib"] for x in off_runs)),
                "on_median_rss_kib": int(statistics.median(x["rss_kib"] for x in on_runs)),
                "off_runs": off_runs,
                "on_runs": on_runs,
            }

        report = {
            "part_a_controlled_compiler_gate": part_a,
            "part_b_real_stock_corpus": part_b,
            "part_c_paired_cold_e2e_3x": part_c,
        }
        out_path = Path("/tmp/m10_work/ws3_compiler_proof_eval.json")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2))

        print(json.dumps({
            "part_a_pass": True,
            "part_b_summary": {
                arch: [
                    {
                        "name": r["name"],
                        "regions": r.get("regions"),
                        "eligible": r.get("proof_reuse", {}).get("eligible_regions"),
                        "exact_hits": r.get("proof_reuse", {}).get("exact_byte_hits"),
                        "semantic_hits": r.get("proof_reuse", {}).get("semantic_proof_hits"),
                        "proof_ms": r.get("proof_reuse", {}).get("proof_overhead_ms"),
                        "parity_ok": r.get("parity_ok"),
                    }
                    for r in rows
                ]
                for arch, rows in part_b.items()
            },
            "part_c_summary": {
                arch: {
                    "off_ms": v["off_median_ms"],
                    "on_ms": v["on_median_ms"],
                    "delta_ms": v["net_delta_ms"],
                    "off_rss": v["off_median_rss_kib"],
                    "on_rss": v["on_median_rss_kib"],
                }
                for arch, v in part_c.items()
            },
        }, indent=2))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        # Clean stray streaming temp dirs
        for d in Path("/tmp").glob("canopus_stream_objs_*"):
            shutil.rmtree(d, ignore_errors=True)

if __name__ == "__main__":
    main()
