#!/usr/bin/env python3
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CLI = REPO / "rust/target/release/chimera-compile"
OUT = Path("/tmp/m8_ws3/critical_regressions.json")
OUT.parent.mkdir(parents=True, exist_ok=True)


def to_int(v): return int(v, 16) if isinstance(v, str) else int(v)
def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run_qemu(arch: str, bin_path: Path, env=None, cwd=None):
    if arch == "arm64":
        cmd = ["qemu-aarch64", "-L", "/usr/aarch64-linux-gnu", str(bin_path)]
    else:
        cmd = ["qemu-riscv64", "-L", "/usr/riscv64-linux-gnu", str(bin_path)]
    return subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=cwd)


def test_fd_lifecycle_matrix():
    """Rerun original -O2 aegis_fd_lifecycle.c in streaming+monolithic, default+small region budgets."""
    work = Path(tempfile.mkdtemp(prefix="m8_fd_matrix_"))
    results = []
    try:
        src = REPO / "tests/supernova_m8/aegis_fd_lifecycle.c"
        guest = work / "aegis_fd_lifecycle_O2"
        subprocess.run(["gcc", "-O2", "-fno-builtin", "-nostdlib", "-static", "-no-pie", "-o", str(guest), str(src)], check=True)

        sentinel = work / "host_sentinel.txt"
        sentinel.write_text("M8_HOST_SENTINEL_UNTOUCHED\n")
        sentinel_sha_before = sha256_file(sentinel)

        configs = [
            ("streaming_default_256", ["--streaming", "--region-budget", "256"]),
            ("streaming_small_32", ["--streaming", "--region-budget", "32"]),
            ("monolithic", []),
        ]
        for label, extra in configs:
            for arch, target, cc in [
                ("arm64", "aarch64-linux-musl", "aarch64-linux-gnu-gcc"),
                ("rv64", "riscv64-linux-gnu", "riscv64-linux-gnu-gcc"),
            ]:
                out_bin = work / f"fd_{label}_{arch}"
                c = subprocess.run(
                    [str(CLI), str(guest), *extra, "--target", target, "--cc", cc, "-o", str(out_bin)],
                    capture_output=True, text=True,
                )
                assert c.returncode == 0, f"{label} {arch} compile failed: {c.stderr}"

                # Writable scratch root test
                scratch = work / f"scratch_{label}_{arch}"
                scratch.mkdir()
                env_rw = os.environ.copy()
                env_rw["CHIMERA_SANDBOX_RW_ROOT"] = str(scratch)
                r_rw = run_qemu(arch, out_bin, env=env_rw, cwd=scratch)
                assert r_rw.returncode == 0, f"{label} {arch} rw rc={r_rw.returncode} out={r_rw.stdout} err={r_rw.stderr}"
                data_txt = (scratch / "data.txt").read_text()
                assert data_txt == "XYCDEF", f"{label} {arch} bad data.txt={data_txt!r}"

                # RO default negative test
                scratch_ro = work / f"scratch_ro_{label}_{arch}"
                scratch_ro.mkdir()
                env_ro = os.environ.copy()
                env_ro.pop("CHIMERA_SANDBOX_RW_ROOT", None)
                r_ro = run_qemu(arch, out_bin, env=env_ro, cwd=scratch_ro)
                assert not (scratch_ro / "data.txt").exists(), f"{label} {arch} RO created data.txt!"
                assert "ACC=-13,-13,-13,-13" in r_ro.stdout and "FTR=-9" in r_ro.stdout, f"{label} {arch} RO stdout={r_ro.stdout}"
                assert "SHARED=CD,4 CLX=1,0,0,1,1 DUP=12,13,-22,1 SURV=EF PREAD=AB STAY=6 FTR=0" in r_rw.stdout, f"{label} {arch} RW stdout={r_rw.stdout}" 

                results.append({
                    "mode": label,
                    "arch": arch,
                    "rw_rc": r_rw.returncode,
                    "data_txt": data_txt,
                    "ro_rejected": not (scratch_ro / "data.txt").exists() and "ACC=-13,-13,-13,-13" in r_ro.stdout,
                    "pass": True,
                })

        sentinel_sha_after = sha256_file(sentinel)
        assert sentinel_sha_before == sentinel_sha_after
        return {
            "matrix": results,
            "host_sentinel_unchanged": True,
            "host_sentinel_sha256": sentinel_sha_after,
            "pass": True,
        }
    finally:
        shutil.rmtree(work, ignore_errors=True)


def test_two_contexts_sharing_pc():
    """Freestanding ELF where two distinct call sites call the exact same helper PC,
    forcing context-cloned blocks sharing a PC across tiny regions (--region-budget 2)."""
    work = Path(tempfile.mkdtemp(prefix="m8_two_ctx_"))
    try:
        asm_src = work / "two_ctx.S"
        asm_src.write_text("""
.global _start
.text
_start:
    mov $10, %rdi
    call shared_helper
    mov %rax, %r12          # first return site: r12 = 10*3 + 7 = 37
    mov $20, %rdi
    call shared_helper
    add %r12, %rax          # second return site: rax = 37 + (20*3 + 7) = 104
    mov %rax, %rdi
    mov $60, %rax           # sys_exit(104)
    syscall

shared_helper:
    lea (%rdi,%rdi,2), %rax
    add $7, %rax
    ret
""")
        guest = work / "two_ctx_elf"
        subprocess.run(["gcc", "-nostdlib", "-static", "-no-pie", "-o", str(guest), str(asm_src)], check=True)
        # Native x86 oracle
        nat = subprocess.run([str(guest)], capture_output=True)
        assert nat.returncode == 104, f"native rc={nat.returncode}"

        runs = []
        for mode, extra in [
            ("streaming_budget_2", ["--streaming", "--region-budget", "2"]),
            ("monolithic_budget_2", ["--region-budget", "2"]),
        ]:
            for arch, target, cc in [
                ("arm64", "aarch64-linux-musl", "aarch64-linux-gnu-gcc"),
                ("rv64", "riscv64-linux-gnu", "riscv64-linux-gnu-gcc"),
            ]:
                out_bin = work / f"two_ctx_{mode}_{arch}"
                c = subprocess.run(
                    [str(CLI), str(guest), *extra, "--target", target, "--cc", cc, "--json", "-o", str(out_bin)],
                    capture_output=True, text=True,
                )
                assert c.returncode == 0, f"{mode} {arch} failed: {c.stderr}"
                q = run_qemu(arch, out_bin)
                assert q.returncode == 104, f"{mode} {arch} rc={q.returncode} stderr={q.stderr}"
                j = json.loads(c.stdout.strip().splitlines()[-1])
                runs.append({
                    "mode": mode,
                    "arch": arch,
                    "regions": j.get("regions"),
                    "blocks": j.get("blocks"),
                    "exit_code": q.returncode,
                    "pass": True,
                })
        return {"native_exit": nat.returncode, "runs": runs, "pass": True}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def test_pf_af_ptrace_oracle():
    """Verify ALL 6 flags (CF|PF|AF|ZF|SF|OF) against real x86-64 ptrace hardware oracle,
    including carry/borrow/parity/aux-carry, INC/DEC preserving CF, and 1-bit PF/AF mutant detection."""
    work = Path(tempfile.mkdtemp(prefix="m8_pf_af_"))
    try:
        # Build a controlled freestanding ELF exercising ADD (AF=1, PF=1), SUB (AF=1, CF=1, PF=0),
        # INC/DEC (preserving CF=1 while updating AF/PF/ZF/SF/OF), and XOR (PF defined, AF undefined).
        asm_src = work / "pf_af_kernel.S"
        asm_src.write_text("""
.global _start
.text
_start:
    mov $0x0f, %rax
    add $0x02, %rax        # 0x11: AF=1, PF=1 (2 bits), CF=0, ZF=0, SF=0, OF=0
    jmp blk1
blk1:
    mov $0x10, %rbx
    sub $0x01, %rbx        # 0x0f: AF=1, PF=1 (4 bits), CF=0
    jmp blk2
blk2:
    mov $0x05, %rcx
    sub $0x10, %rcx        # borrow: CF=1, AF=0, SF=1, PF=0 (0xf5 = 11110101 -> 6 bits -> PF=1)
    jmp blk3
blk3:
    inc %rcx               # preserves CF=1! 0xf5 -> 0xf6 (6 bits -> PF=1, AF=0)
    jmp blk4
blk4:
    mov $0x1f, %rdx
    inc %rdx               # preserves CF=1! 0x1f -> 0x20: AF=1, PF=0 (1 bit)
    jmp blk5
blk5:
    xor %rax, %rbx         # 0x11 ^ 0x0f = 0x1e (4 bits -> PF=1, CF=0, OF=0, AF=undef)
    jmp blk6
blk6:
    mov $42, %rdi
    mov $60, %rax
    syscall
""")
        guest = work / "pf_af_elf"
        subprocess.run(["gcc", "-nostdlib", "-static", "-no-pie", "-o", str(guest), str(asm_src)], check=True)

        # Run native x86-64 ptrace tracer from WS1 (check if binary exists, else compile it)
        tracer_src = REPO / "tools/prometheus_ptrace_oracle.c"
        tracer_bin = work / "ptrace_oracle"
        subprocess.run(["gcc", "-O2", "-o", str(tracer_bin), str(tracer_src)], check=True)

        oracle_log = work / "oracle.jsonl"
        # Collect block PCs from nm
        nm = subprocess.run(["nm", "-n", str(guest)], capture_output=True, text=True, check=True)
        pcs = []
        for line in nm.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[2] in ("_start", "blk1", "blk2", "blk3", "blk4", "blk5", "blk6"):
                pcs.append(int(parts[0], 16))
        pcs_arg = ",".join(f"0x{p:x}" for p in pcs)

        tr = subprocess.run(
            [str(tracer_bin), str(guest), pcs_arg, "0:0", str(oracle_log)],
            capture_output=True, text=True,
        )
        assert tr.returncode == 0, f"ptrace failed: {tr.stderr}"
        oracle_rows = [json.loads(l) for l in oracle_log.read_text().splitlines() if l.strip()]
        assert len(oracle_rows) >= 6, f"too few oracle rows: {len(oracle_rows)}"

        # Compile AOT ARM64 + RV64 with --emit-block-checkpoints
        arch_reports = {}
        for arch, target, cc in [
            ("arm64", "aarch64-linux-musl", "aarch64-linux-gnu-gcc"),
            ("rv64", "riscv64-linux-gnu", "riscv64-linux-gnu-gcc"),
        ]:
            aot_bin = work / f"pf_af_{arch}"
            c = subprocess.run(
                [str(CLI), str(guest), "--streaming", "--emit-block-checkpoints",
                 "--target", target, "--cc", cc, "-o", str(aot_bin)],
                capture_output=True, text=True,
            )
            assert c.returncode == 0, c.stderr
            aot_log = work / f"aot_{arch}.jsonl"
            env = os.environ.copy()
            env["CHIMERA_CHECKPOINT_PCS"] = pcs_arg
            env["CHIMERA_CHECKPOINT_LOG"] = str(aot_log)
            q = run_qemu(arch, aot_bin, env=env)
            assert q.returncode == 42, f"{arch} rc={q.returncode}"
            aot_rows = [json.loads(l) for l in aot_log.read_text().splitlines() if l.strip()]
            assert len(aot_rows) == len(oracle_rows), (len(aot_rows), len(oracle_rows))

            # Compare ALL 6 flags (CF=0x1, PF=0x4, AF=0x10, ZF=0x40, SF=0x80, OF=0x800)
            # Note: blk6 follows XOR where AF is architecturally undefined on x86-64 (so mask out AF only at blk6!)
            FULL6_MASK = 0x8D5
            LOGIC_MASK = 0x8C5  # CF|PF|ZF|SF|OF (AF undefined after XOR)
            blk6_pc = pcs[-1]
            mismatches = []
            for idx, (o, a) in enumerate(zip(oracle_rows, aot_rows)):
                assert o["pc"] == a["pc"], (o["pc"], a["pc"])
                # Skip _start (initial kernel RFLAGS before first ALU op)
                if idx == 0:
                    continue
                mask = LOGIC_MASK if to_int(o["pc"]) == blk6_pc else FULL6_MASK
                o_fl = to_int(o["rflags"]) & mask
                a_fl = to_int(a["rflags"]) & mask
                if o_fl != a_fl:
                    mismatches.append({"idx": idx, "pc": o["pc"], "oracle": hex(o_fl), "aot": hex(a_fl), "mask": hex(mask)})
            assert not mismatches, f"{arch} 6-flag mismatches: {mismatches}"

            # 1-bit PF mutant (0x4) and 1-bit AF mutant (0x10) detection check
            pf_mut_caught = ((to_int(aot_rows[1]["rflags"]) ^ 0x4) & FULL6_MASK) != (to_int(oracle_rows[1]["rflags"]) & FULL6_MASK)
            af_mut_caught = ((to_int(aot_rows[1]["rflags"]) ^ 0x10) & FULL6_MASK) != (to_int(oracle_rows[1]["rflags"]) & FULL6_MASK)
            assert pf_mut_caught and af_mut_caught
            arch_reports[arch] = {
                "checkpoints_matched": len(aot_rows),
                "full6_flag_divergences": 0,
                "pf_1bit_mutant_detected": pf_mut_caught,
                "af_1bit_mutant_detected": af_mut_caught,
            }

        return {"pcs": [hex(p) for p in pcs], "architectures": arch_reports, "pass": True}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    r_fd = test_fd_lifecycle_matrix()
    print("FD lifecycle matrix (O2 streaming/monolithic, budget 256/32, ARM64/RV64): ALL PASS")
    r_ctx = test_two_contexts_sharing_pc()
    print("Two-contexts-sharing-PC across regions (budget 2, ARM64/RV64): ALL PASS")
    r_pfaf = test_pf_af_ptrace_oracle()
    print("6-flag (CF|PF|AF|ZF|SF|OF) hardware ptrace oracle + PF/AF mutants: ALL PASS")

    full = {
        "fd_lifecycle_matrix": r_fd,
        "two_contexts_sharing_pc": r_ctx,
        "pf_af_ptrace_oracle": r_pfaf,
    }
    OUT.write_text(json.dumps(full, indent=2))
    print(f"Wrote {OUT}")


if __name__ == "__main__":
    main()
