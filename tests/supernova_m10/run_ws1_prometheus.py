#!/usr/bin/env python3
"""Operation Supernova M10 — WS1 PROMETHEUS Verification Suite:
1. Reproduces & verifies fix for M9 SHLQ CL=0 CF preservation + full shift/rotate semantics.
2. Runs 86,376-case freestanding x86-64 silicon oracle (SHL/SHR/SAR/ROL/ROR/RCL/RCR x 8/16/32/64
   x 0..255 CL + immediates + partial regs + mem + downstream ADC/SBB/SETcc) vs ARM64 & RV64
   in BOTH streaming and monolithic modes.
3. Verifies test-only actual lowering mutant (CHIMERA_TEST_ONLY_SHIFT_MUTANT=1) detection on both archs.
4. Runs bounded Z3 bitvector equivalence directly on ACTUAL emitted Chimera IR (--emit-ir JSON)
   vs independent Intel SDM specification for all 7 ops x 4 widths + mutant SAT check.
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
import z3

REPO = Path(__file__).resolve().parents[2]
CLI = REPO / "rust/target/release/chimera-compile"
ORACLE_SRC = REPO / "tests/supernova_m10/prometheus_shift_oracle.c"

OPS = ["shl", "shr", "sar", "rol", "ror", "rcl", "rcr"]
WIDTHS = [8, 16, 32, 64]

def run_cmd(cmd, env=None, timeout=180):
    p = subprocess.run(cmd, capture_output=True, env=env, timeout=timeout)
    return p.returncode, p.stdout, p.stderr

def parse_digest(raw: bytes):
    assert len(raw) == 32 * 8, f"expected 256 bytes, got {len(raw)}"
    return list(struct.unpack("<32Q", raw))

def run_qemu(arch: str, bin_path: Path):
    if arch == "arm64":
        return run_cmd(["qemu-aarch64", "-L", "/usr/aarch64-linux-gnu", str(bin_path)])
    elif arch == "rv64":
        return run_cmd(["qemu-riscv64", "-L", "/usr/riscv64-linux-gnu", str(bin_path)])
    else:
        return run_cmd([str(bin_path)])

def eval_atom(atom, regs, flags, temps):
    k = atom["k"]
    if k == "value":
        return temps[atom["id"]]
    if k == "const":
        val = atom["value"]
        ty = atom["ty"]
        if ty == "bool":
            return z3.BoolVal(bool(val))
        w = int(ty)
        return z3.BitVecVal(int(val) & ((1 << w) - 1), w)
    raise ValueError(f"Unknown atom: {atom}")

def z3_to_bv64(v):
    if z3.is_bool(v):
        return z3.If(v, z3.BitVecVal(1, 64), z3.BitVecVal(0, 64))
    w = v.size()
    if w == 64:
        return v
    return z3.ZeroExt(64 - w, v)

def z3_parity8(v8):
    # Even parity of low 8 bits
    p = z3.Extract(0, 0, v8)
    for i in range(1, 8):
        p = p ^ z3.Extract(i, i, v8)
    return p == z3.BitVecVal(0, 1)

def symexec_ir_block(block, init_rax64, init_rcx64, init_flags):
    """Symbolically execute an ACTUAL Chimera IR basic block in Z3."""
    regs = {
        "rax": init_rax64,
        "rcx": init_rcx64,
        "rsp": z3.BitVecVal(0x70000000, 64),
    }
    flags = dict(init_flags)
    temps = {}

    for e in block["effects"]:
        op_k = e["op"]
        if op_k == "read_reg":
            out_id = e["out"]["id"]
            w = int(e["out"]["ty"])
            lsb = int(e.get("lsb", 0))
            rname = e["reg"]
            base = regs.get(rname, z3.BitVec(f"unk_{rname}", 64))
            temps[out_id] = z3.Extract(lsb + w - 1, lsb, base) if (w < 64 or lsb > 0) else base
        elif op_k == "write_reg":
            rname = e["reg"]
            v = eval_atom(e["src"], regs, flags, temps)
            w = v.size()
            policy = e.get("policy", "replace")
            if w == 64 or policy == "replace":
                regs[rname] = z3.ZeroExt(64 - w, v) if w < 64 else v
            elif policy == "zero_extend" or w == 32:
                regs[rname] = z3.ZeroExt(64 - w, v)
            else:
                old = regs.get(rname, z3.BitVecVal(0, 64))
                lsb = int(e.get("lsb", 0))
                parts = []
                if lsb + w < 64:
                    parts.append(z3.Extract(63, lsb + w, old))
                parts.append(v)
                if lsb > 0:
                    parts.append(z3.Extract(lsb - 1, 0, old))
                regs[rname] = z3.Concat(*parts) if len(parts) > 1 else parts[0]
        elif op_k == "read_flag":
            temps[e["out"]["id"]] = flags[e["name"]]
        elif op_k == "write_flag":
            if e["src"] is not None:
                flags[e["name"]] = eval_atom(e["src"], regs, flags, temps)
        elif op_k == "cast":
            v = eval_atom(e["src"], regs, flags, temps)
            dw = int(e["out"]["ty"])
            sw = v.size()
            kind = e["kind"]
            if kind == "trunc":
                temps[e["out"]["id"]] = z3.Extract(dw - 1, 0, v) if dw < sw else v
            elif kind == "zext":
                temps[e["out"]["id"]] = z3.ZeroExt(dw - sw, v) if dw > sw else v
            elif kind == "sext":
                temps[e["out"]["id"]] = z3.SignExt(dw - sw, v) if dw > sw else v
            else:
                raise ValueError(f"Unsupported cast {kind}")
        elif op_k == "bool_not":
            v = eval_atom(e["src"], regs, flags, temps)
            temps[e["out"]["id"]] = z3.Not(v)
        elif op_k == "select":
            c = eval_atom(e["cond"], regs, flags, temps)
            y = eval_atom(e["yes"], regs, flags, temps)
            n = eval_atom(e["no"], regs, flags, temps)
            temps[e["out"]["id"]] = z3.If(c, y, n)
        elif op_k == "alu":
            alu = e["alu"]
            w = int(e["out"]["ty"])
            l = eval_atom(e["lhs"], regs, flags, temps)
            r = eval_atom(e["rhs"], regs, flags, temps)
            if alu == "add":
                res = l + r
            elif alu == "sub":
                res = l - r
            elif alu == "and":
                res = l & r
            elif alu == "or":
                res = l | r
            elif alu == "xor":
                res = l ^ r
            elif alu == "shl":
                sh = r & z3.BitVecVal(w - 1, w)
                res = l << sh
            elif alu == "lshr":
                sh = r & z3.BitVecVal(w - 1, w)
                res = z3.LShR(l, sh)
            elif alu == "ashr":
                sh = r & z3.BitVecVal(w - 1, w)
                res = l >> sh
            else:
                raise ValueError(f"Unsupported alu {alu}")
            temps[e["out"]["id"]] = res
            for fname, fv in e["flags"]:
                fid = fv["id"]
                if fname == "zero":
                    temps[fid] = (res == z3.BitVecVal(0, w))
                elif fname == "sign":
                    temps[fid] = (z3.Extract(w - 1, w - 1, res) == z3.BitVecVal(1, 1))
                elif fname == "parity":
                    temps[fid] = z3_parity8(z3.Extract(7, 0, res))
                elif fname == "borrow":
                    temps[fid] = z3.ULT(l, r)
                elif fname == "carry":
                    temps[fid] = z3.ULT(res, l)
                else:
                    raise ValueError(f"Unsupported flag {fname}")
        else:
            raise ValueError(f"Unsupported effect in shift slice: {op_k}")
    return regs["rax"], flags

def independent_sdm_spec(op: str, w: int, init_rax64, init_rcx64, init_flags):
    """Independent Intel SDM Vol. 2 specification in Z3 for shift/rotate/through-carry."""
    src = z3.Extract(w - 1, 0, init_rax64) if w < 64 else init_rax64
    cl = z3.Extract(7, 0, init_rcx64)
    mask = 63 if w == 64 else 31
    cnt8 = cl & z3.BitVecVal(mask, 8)
    cnt64 = z3.ZeroExt(56, cnt8)
    is_zero = (cnt8 == z3.BitVecVal(0, 8))
    is_one = (cnt8 == z3.BitVecVal(1, 8))

    src64_z = z3.ZeroExt(64 - w, src) if w < 64 else src
    src64_s = z3.SignExt(64 - w, src) if w < 64 else src
    old_cf = init_flags["CF"]
    old_zf = init_flags["ZF"]
    old_sf = init_flags["SF"]
    old_pf = init_flags["PF"]
    old_of = init_flags["OF"]
    old_af = init_flags["AF"]

    if op in ("shl", "shr", "sar"):
        if op == "shl":
            res64 = z3.If(z3.ULT(cnt64, z3.BitVecVal(w, 64)), src64_z << cnt64, z3.BitVecVal(0, 64))
            cf_nz = z3.If(z3.ULE(cnt64, z3.BitVecVal(w, 64)),
                          z3.Extract(0, 0, z3.LShR(src64_z, z3.BitVecVal(w, 64) - cnt64)) == z3.BitVecVal(1, 1),
                          z3.BoolVal(False))
            res = z3.Extract(w - 1, 0, res64) if w < 64 else res64
            of_nz = (z3.Extract(w - 1, w - 1, res) == z3.BitVecVal(1, 1)) != cf_nz
        elif op == "shr":
            res64 = z3.If(z3.ULT(cnt64, z3.BitVecVal(w, 64)), z3.LShR(src64_z, cnt64), z3.BitVecVal(0, 64))
            cf_nz = z3.If(z3.ULE(cnt64, z3.BitVecVal(w, 64)),
                          z3.Extract(0, 0, z3.LShR(src64_z, cnt64 - z3.BitVecVal(1, 64))) == z3.BitVecVal(1, 1),
                          z3.BoolVal(False))
            res = z3.Extract(w - 1, 0, res64) if w < 64 else res64
            of_nz = (z3.Extract(w - 1, w - 1, src) == z3.BitVecVal(1, 1))
        else:
            sign_fill = src64_s >> z3.BitVecVal(63, 64)
            res64 = z3.If(z3.ULT(cnt64, z3.BitVecVal(w, 64)), src64_s >> cnt64, sign_fill)
            cf_idx = z3.If(z3.ULT(cnt64, z3.BitVecVal(w, 64)), cnt64 - z3.BitVecVal(1, 64), z3.BitVecVal(w - 1, 64))
            cf_nz = (z3.Extract(0, 0, z3.LShR(src64_z, cf_idx)) == z3.BitVecVal(1, 1))
            res = z3.Extract(w - 1, 0, res64) if w < 64 else res64
            of_nz = z3.BoolVal(False)

        zf_out = z3.If(is_zero, old_zf, res == z3.BitVecVal(0, w))
        sf_out = z3.If(is_zero, old_sf, z3.Extract(w - 1, w - 1, res) == z3.BitVecVal(1, 1))
        pf_out = z3.If(is_zero, old_pf, z3_parity8(z3.Extract(7, 0, res)))
        cf_out = z3.If(is_zero, old_cf, cf_nz)
        of_out = z3.If(is_zero, old_of, of_nz)
        af_out = z3.If(is_zero, old_af, z3.BoolVal(False))
        cf_defined = z3.Or(is_zero, z3.ULE(cnt64, z3.BitVecVal(w, 64)))
        of_defined = z3.Or(is_zero, is_one)
        af_defined = is_zero
    elif op in ("rol", "ror"):
        eff = cnt64 & z3.BitVecVal(w - 1, 64)
        eff0 = (eff == z3.BitVecVal(0, 64))
        if op == "rol":
            r64 = z3.If(eff0, src64_z, (src64_z << eff) | z3.LShR(src64_z, z3.BitVecVal(w, 64) - eff))
            res = z3.Extract(w - 1, 0, r64) if w < 64 else r64
            cf_nz = (z3.Extract(0, 0, res) == z3.BitVecVal(1, 1))
            of_nz = (z3.Extract(w - 1, w - 1, res) == z3.BitVecVal(1, 1)) != cf_nz
        else:
            r64 = z3.If(eff0, src64_z, z3.LShR(src64_z, eff) | (src64_z << (z3.BitVecVal(w, 64) - eff)))
            res = z3.Extract(w - 1, 0, r64) if w < 64 else r64
            cf_nz = (z3.Extract(w - 1, w - 1, res) == z3.BitVecVal(1, 1))
            of_nz = (z3.Extract(w - 1, w - 1, res) == z3.BitVecVal(1, 1)) != (z3.Extract(w - 2, w - 2, res) == z3.BitVecVal(1, 1))
        zf_out, sf_out, pf_out, af_out = old_zf, old_sf, old_pf, old_af
        cf_out = z3.If(is_zero, old_cf, cf_nz)
        of_out = z3.If(is_zero, old_of, of_nz)
        cf_defined = z3.BoolVal(True)
        of_defined = z3.Or(is_zero, is_one)
        af_defined = z3.BoolVal(True)
    else:
        # RCL / RCR: (w+1)-bit rotate through CF
        if w == 8:
            tc = z3.URem(cnt64, z3.BitVecVal(9, 64))
        elif w == 16:
            tc = z3.URem(cnt64, z3.BitVecVal(17, 64))
        else:
            tc = cnt64
        cf_bit = z3.If(old_cf, z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))
        # Build (w+1)-bit vector: [CF (bit w), src (bits w-1..0)]
        ext = z3.Concat(cf_bit, src)
        tc_ext = z3.Extract(w, 0, z3.ZeroExt(w + 1, tc)) if (w + 1) < 64 else z3.ZeroExt(1, tc)
        w1 = z3.BitVecVal(w + 1, w + 1)
        tc0 = (tc_ext == z3.BitVecVal(0, w + 1))
        if op == "rcl":
            rot = z3.If(tc0, ext, (ext << tc_ext) | z3.LShR(ext, w1 - tc_ext))
            res = z3.Extract(w - 1, 0, rot)
            cf_nz = (z3.Extract(w, w, rot) == z3.BitVecVal(1, 1))
            of_nz = (z3.Extract(w - 1, w - 1, res) == z3.BitVecVal(1, 1)) != cf_nz
        else:
            rot = z3.If(tc0, ext, z3.LShR(ext, tc_ext) | (ext << (w1 - tc_ext)))
            res = z3.Extract(w - 1, 0, rot)
            cf_nz = (z3.Extract(w, w, rot) == z3.BitVecVal(1, 1))
            of_nz = (z3.Extract(w - 1, w - 1, res) == z3.BitVecVal(1, 1)) != (z3.Extract(w - 2, w - 2, res) == z3.BitVecVal(1, 1))
        zf_out, sf_out, pf_out, af_out = old_zf, old_sf, old_pf, old_af
        cf_out = z3.If(is_zero, old_cf, cf_nz)
        of_out = z3.If(is_zero, old_of, of_nz)
        cf_defined = z3.BoolVal(True)
        of_defined = z3.Or(is_zero, is_one)
        af_defined = z3.BoolVal(True)

    # Architectural write-back to 64-bit RAX
    if w == 64:
        rax_out = res
    elif w == 32:
        rax_out = z3.ZeroExt(32, res)
    else:
        rax_out = z3.Concat(z3.Extract(63, w, init_rax64), res)

    return rax_out, {
        "CF": (cf_out, cf_defined),
        "ZF": (zf_out, z3.BoolVal(True)),
        "SF": (sf_out, z3.BoolVal(True)),
        "PF": (pf_out, z3.BoolVal(True)),
        "OF": (of_out, of_defined),
        "AF": (af_out, af_defined),
    }

def run_z3_actual_ir_verification(work: Path):
    """Compile minimal freestanding 1-insn shift/rotate ELFs, emit ACTUAL Chimera IR JSON,
    and verify symbolic equivalence against independent Intel SDM Z3 specification."""
    reg_for_w = {8: "%al", 16: "%ax", 32: "%eax", 64: "%rax"}
    sfx_for_w = {8: "b", 16: "w", 32: "l", 64: "q"}
    results = []
    for op in OPS:
        for w in WIDTHS:
            asm_p = work / f"z3_{op}{w}.s"
            elf_p = work / f"z3_{op}{w}.elf"
            ir_p = work / f"z3_{op}{w}.ir.json"
            asm_p.write_text(f".text\n.global _start\n_start:\n    {op}{sfx_for_w[w]} %cl, {reg_for_w[w]}\n    ret\n")
            rc, _, err = run_cmd(["gcc", "-nostdlib", "-static", "-no-pie", "-o", str(elf_p), str(asm_p)])
            assert rc == 0, err.decode()
            rc, _, err = run_cmd([str(CLI), str(elf_p), "--target", "aarch64-linux-musl", "--emit-ir", str(ir_p)])
            assert rc == 0, err.decode()
            prog = json.loads(ir_p.read_text())
            blk = prog["blocks"][0]

            rax0 = z3.BitVec("rax0", 64)
            rcx0 = z3.BitVec("rcx0", 64)
            f0 = {k: z3.Bool(f"in_{k}") for k in ("CF", "ZF", "SF", "PF", "OF", "AF")}
            ir_rax, ir_flags = symexec_ir_block(blk, rax0, rcx0, f0)
            sp_rax, sp_flags = independent_sdm_spec(op, w, rax0, rcx0, f0)

            s = z3.Solver()
            s.set("timeout", 15000)
            mismatches = [ir_rax != sp_rax]
            for fn, (sp_v, sp_def) in sp_flags.items():
                mismatches.append(z3.And(sp_def, ir_flags[fn] != sp_v))
            s.add(z3.Or(*mismatches))
            chk = str(s.check())
            results.append({
                "op": f"{op}{w}",
                "ir_effects": len(blk["effects"]),
                "z3_result": chk,
                "verified": chk == "unsat",
            })

    # Mutant check on ACTUAL emitted IR with CHIMERA_TEST_ONLY_SHIFT_MUTANT=1
    elf_m = work / "z3_shl64.elf"
    ir_m = work / "z3_shl64_mutant.ir.json"
    env_m = os.environ.copy()
    env_m["CHIMERA_TEST_ONLY_SHIFT_MUTANT"] = "1"
    rc, _, err = run_cmd([str(CLI), str(elf_m), "--target", "aarch64-linux-musl", "--emit-ir", str(ir_m)], env=env_m)
    assert rc == 0, err.decode()
    blk_m = json.loads(ir_m.read_text())["blocks"][0]
    rax0 = z3.BitVec("rax0", 64)
    rcx0 = z3.BitVec("rcx0", 64)
    f0 = {k: z3.Bool(f"in_{k}") for k in ("CF", "ZF", "SF", "PF", "OF", "AF")}
    ir_rax_m, ir_flags_m = symexec_ir_block(blk_m, rax0, rcx0, f0)
    sp_rax_m, sp_flags_m = independent_sdm_spec("shl", 64, rax0, rcx0, f0)
    sm = z3.Solver()
    mm = [ir_rax_m != sp_rax_m]
    for fn, (sp_v, sp_def) in sp_flags_m.items():
        mm.append(z3.And(sp_def, ir_flags_m[fn] != sp_v))
    sm.add(z3.Or(*mm))
    m_chk = str(sm.check())
    ce = {}
    if m_chk == "sat":
        mod = sm.model()
        ce = {
            "rax0": hex(mod.eval(rax0, model_completion=True).as_long()),
            "cl": hex(mod.eval(z3.Extract(7, 0, rcx0), model_completion=True).as_long()),
            "in_CF": bool(mod.eval(f0["CF"], model_completion=True)),
        }
    return {
        "z3_version": z3.get_version_string(),
        "slices_total": len(results),
        "slices_unsat": sum(1 for r in results if r["verified"]),
        "slices": results,
        "mutant_ir_check": {
            "op": "shl64",
            "env": "CHIMERA_TEST_ONLY_SHIFT_MUTANT=1",
            "z3_result": m_chk,
            "detected": m_chk == "sat",
            "counterexample": ce,
        },
    }

def main():
    out_json = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/m10_work/ws1_prometheus_report.json")
    out_json.parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="m10_ws1_prom_"))
    try:
        # 1. Build freestanding native x86-64 silicon oracle
        guest = work / "prometheus_shift_oracle.x86_64"
        rc, _, err = run_cmd(["gcc", "-O2", "-fno-builtin", "-nostdlib", "-static", "-no-pie", "-o", str(guest), str(ORACLE_SRC)])
        assert rc == 0, err.decode()
        orc_rc, orc_out, _ = run_cmd([str(guest)])
        assert orc_rc == 0, f"oracle rc={orc_rc}"
        orc_dig = parse_digest(orc_out)
        assert orc_dig[31] == 0x50524f4d31305f4f, "bad magic"
        total_cases = orc_dig[30]

        # 2. Translate & compare ARM64 & RV64 in streaming AND monolithic modes
        matrix = []
        for mode, extra in [("streaming", ["--streaming"]), ("monolithic", [])]:
            for arch, target, cc in [
                ("arm64", "aarch64-linux-musl", "aarch64-linux-gnu-gcc"),
                ("rv64", "riscv64-linux-gnu", "riscv64-linux-gnu-gcc"),
            ]:
                out_b = work / f"oracle_{mode}_{arch}"
                rc, _, err = run_cmd([str(CLI), str(guest), *extra, "--allow-unimplemented-traps", "--recover-seeds", "--target", target, "--cc", cc, "-o", str(out_b)])
                assert rc == 0, f"{mode} {arch} compile failed: {err.decode()}"
                r_rc, r_out, r_err = run_qemu(arch, out_b)
                assert r_rc == 0, f"{mode} {arch} run failed: rc={r_rc} err={r_err.decode()}"
                cand = parse_digest(r_out)
                mismatches = []
                for idx in range(32):
                    if cand[idx] != orc_dig[idx]:
                        label = f"{OPS[idx//4]}{WIDTHS[idx%4]}" if idx < 28 else ("imm" if idx == 28 else ("mem_downstream" if idx == 29 else f"slot_{idx}"))
                        mismatches.append({"slot": label, "oracle": hex(orc_dig[idx]), "candidate": hex(cand[idx])})
                matrix.append({
                    "mode": mode,
                    "arch": arch,
                    "rc": r_rc,
                    "total_cases": total_cases,
                    "exact_match": len(mismatches) == 0,
                    "mismatches": mismatches,
                    "digest_sha256": hashlib.sha256(r_out).hexdigest(),
                })

        # 3. Test-only actual lowering mutant detection (CHIMERA_TEST_ONLY_SHIFT_MUTANT=1)
        mutant_runs = []
        env_m = os.environ.copy()
        env_m["CHIMERA_TEST_ONLY_SHIFT_MUTANT"] = "1"
        for arch, target, cc in [
            ("arm64", "aarch64-linux-musl", "aarch64-linux-gnu-gcc"),
            ("rv64", "riscv64-linux-gnu", "riscv64-linux-gnu-gcc"),
        ]:
            out_m = work / f"oracle_mutant_{arch}"
            rc, _, err = run_cmd([str(CLI), str(guest), "--streaming", "--allow-unimplemented-traps", "--recover-seeds", "--target", target, "--cc", cc, "-o", str(out_m)], env=env_m)
            assert rc == 0, err.decode()
            r_rc, r_out, _ = run_qemu(arch, out_m)
            cand = parse_digest(r_out)
            diff_slots = [f"{OPS[i//4]}{WIDTHS[i%4]}" if i < 28 else ("imm" if i == 28 else "mem_downstream")
                          for i in range(30) if cand[i] != orc_dig[i]]
            mutant_runs.append({
                "arch": arch,
                "detected": len(diff_slots) > 0,
                "divergent_slots": diff_slots,
            })

        # 4. Bounded actual IR Z3 equivalence verification
        z3_report = run_z3_actual_ir_verification(work)

        report = {
            "workstream": "WS1_PROMETHEUS_SHIFTS_ROTATES",
            "oracle_guest_sha256": hashlib.sha256(guest.read_bytes()).hexdigest(),
            "oracle_digest_sha256": hashlib.sha256(orc_out).hexdigest(),
            "total_silicon_cases": total_cases,
            "matrix": matrix,
            "all_matrix_pass": all(m["exact_match"] for m in matrix),
            "test_only_lowering_mutant": mutant_runs,
            "z3_actual_ir_equivalence": z3_report,
            "scope_note": "Verified all 7 x86-64 shift/rotate/through-carry ops (SHL/SHR/SAR/ROL/ROR/RCL/RCR) across 8/16/32/64-bit widths, all 256 raw CL counts, representative immediates, memory operands, and downstream ADC/SBB/SETcc against native x86-64 silicon and bounded Z3 equivalence on actual emitted Chimera IR (not a universal whole-ISA proof).",
        }
        out_json.write_text(json.dumps(report, indent=2))
        print(json.dumps({
            "total_silicon_cases": total_cases,
            "all_matrix_pass": report["all_matrix_pass"],
            "mismatches": [m for m in matrix if not m["exact_match"]],
            "mutant_detected": [r["detected"] for r in mutant_runs],
            "z3_unsat": f"{z3_report['slices_unsat']}/{z3_report['slices_total']}",
            "z3_mutant_sat": z3_report["mutant_ir_check"]["detected"],
        }, indent=2))
        assert report["all_matrix_pass"], "Matrix mismatches!"
        assert all(r["detected"] for r in mutant_runs), "Mutant not detected!"
        assert z3_report["slices_unsat"] == z3_report["slices_total"], "Z3 slice failed!"
        assert z3_report["mutant_ir_check"]["detected"], "Z3 mutant not detected!"
    finally:
        shutil.rmtree(work, ignore_errors=True)

if __name__ == "__main__":
    main()
