#!/usr/bin/env python3
"""Canopus V3 SMT-Based Bounded Translation Validator (Z3 QF_BV).

Validates block-level semantic refinement between unoptimized and `chimera-opt`
optimized `chimera_ir::Program` JSON artifacts using Z3 bitvector logic.

Distinguishes strictly between:
- UNSAT: formally proven equivalent under the stated QF_BV semantic model & live-out mask
- SAT: genuine semantic divergence with a concrete bitvector counterexample
- UNKNOWN / TIMEOUT: solver did not decide within the configured timeout
- UNMODELED: block contains effects outside the current QF_BV fragment (e.g. memory/FP/syscalls)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

import z3

MODEL_VERSION = "canopus-v4-qfbv-multi-isa-1.1"
GPRS = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    # AArch64
    *[f"x{i}" for i in range(31)], "sp", "tpidr_el0",
    # RV64GC
    "ra", "gp", "tp", "t0", "t1", "t2", "s0", "s1",
    "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7",
    "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
    "t3", "t4", "t5", "t6", "fcsr",
]
FLAGS = ["CF", "ZF", "SF", "OF", "PF", "AF"]
FLAG_ALIASES = {
    "carry": "CF", "zero": "ZF", "sign": "SF",
    "overflow": "OF", "parity": "PF", "aux": "AF",
    "cf": "CF", "zf": "ZF", "sf": "SF", "of": "OF", "pf": "PF", "af": "AF",
}


def norm_flag(name: str) -> str:
    return FLAG_ALIASES.get(name.lower(), name.upper())


def mask_bv(val: z3.BitVecRef, width: int) -> z3.BitVecRef:
    if width >= 64:
        return val
    return val & z3.BitVecVal((1 << width) - 1, 64)


def bv_parity_even_low8(val: z3.BitVecRef) -> z3.BoolRef:
    b = z3.Extract(7, 0, val)
    acc = z3.Extract(0, 0, b)
    for i in range(1, 8):
        acc = acc ^ z3.Extract(i, i, b)
    return acc == z3.BitVecVal(0, 1)


def eval_alu_flag(
    alu: str,
    fname: str,
    l: z3.BitVecRef,
    r: z3.BitVecRef,
    res: z3.BitVecRef,
    w: int,
) -> z3.BoolRef | None:
    fn = norm_flag(fname)
    sign_bit = z3.BitVecVal(1 << (w - 1), 64)
    if fn == "ZF":
        return res == z3.BitVecVal(0, 64)
    if fn == "SF":
        return (res & sign_bit) != z3.BitVecVal(0, 64)
    if fn == "PF":
        return bv_parity_even_low8(res)
    if fn == "CF":
        if alu == "add":
            l_ext = z3.ZeroExt(1, z3.Extract(w - 1, 0, l))
            r_ext = z3.ZeroExt(1, z3.Extract(w - 1, 0, r))
            return z3.Extract(w, w, l_ext + r_ext) == z3.BitVecVal(1, 1)
        if alu == "sub":
            return z3.ULT(l, r)
        if alu in ("and", "or", "xor"):
            return z3.BoolVal(False)
        return None
    if fn == "OF":
        if alu == "add":
            return (((l ^ res) & (r ^ res)) & sign_bit) != z3.BitVecVal(0, 64)
        if alu == "sub":
            return (((l ^ r) & (l ^ res)) & sign_bit) != z3.BitVecVal(0, 64)
        if alu in ("and", "or", "xor"):
            return z3.BoolVal(False)
        return None
    if fn == "AF":
        if alu in ("add", "sub"):
            return (((l ^ r ^ res) & z3.BitVecVal(0x10, 64)) != z3.BitVecVal(0, 64))
        return None
    return None


def compute_live_out_flags(program: dict[str, Any]) -> dict[int, set[str]]:
    """Conservative backward dataflow analysis of live flags at each block exit."""
    blocks_by_pc: dict[int, dict[str, Any]] = {}
    for b in program["blocks"]:
        if not b["key"].get("context"):
            blocks_by_pc[b["key"]["pc"]] = b

    use_map: dict[int, set[str]] = {}
    def_map: dict[int, set[str]] = {}
    succ_map: dict[int, list[int]] = {}

    for pc, blk in blocks_by_pc.items():
        uses: set[str] = set()
        defs: set[str] = set()
        for eff in blk.get("effects", []):
            op = eff.get("op")
            if op == "read_flag":
                fn = norm_flag(eff["name"])
                if fn not in defs:
                    uses.add(fn)
            elif op == "write_flag":
                defs.add(norm_flag(eff["name"]))
            elif op == "write_flag_select":
                defs.add(norm_flag(eff["name"]))
            elif op == "alu":
                for fpair in eff.get("flags", []):
                    defs.add(norm_flag(fpair[0]))
        use_map[pc] = uses
        def_map[pc] = defs

        t = blk.get("terminator", {})
        top = t.get("op")
        succs: list[int] = []
        if top == "goto":
            succs.append(t["target"]["pc"])
        elif top == "branch":
            succs.extend([t["yes"]["pc"], t["no"]["pc"]])
        elif top in ("call", "dynamic_call"):
            succs.append(t["target"]["pc"])
        elif top == "syscall":
            succs.append(t["next"]["pc"])
        elif top in ("indirect_jump", "indirect_call", "dynamic_ret"):
            for k in t.get("allowed", []):
                succs.append(k["pc"])
        succ_map[pc] = succs

    live_in: dict[int, set[str]] = {pc: set() for pc in blocks_by_pc}
    live_out: dict[int, set[str]] = {pc: set() for pc in blocks_by_pc}

    changed = True
    while changed:
        changed = False
        for pc in blocks_by_pc:
            out_set: set[str] = set()
            t_op = blocks_by_pc[pc]["terminator"].get("op")
            if t_op in ("indirect_jump", "indirect_call", "dynamic_ret") and not succ_map[pc]:
                out_set = set(FLAGS)
            else:
                for spc in succ_map[pc]:
                    if spc in live_in:
                        out_set |= live_in[spc]
                    else:
                        out_set = set(FLAGS)
            in_set = use_map[pc] | (out_set - def_map[pc])
            if out_set != live_out[pc] or in_set != live_in[pc]:
                live_out[pc] = out_set
                live_in[pc] = in_set
                changed = True
    return live_out


def encode_block(
    blk: dict[str, Any],
    init_regs: dict[str, z3.BitVecRef],
    init_flags: dict[str, z3.BoolRef],
) -> tuple[dict[str, z3.BitVecRef], dict[str, z3.BoolRef], Any] | None:
    """Symbolically execute a pure register/flag/ALU block in Z3 QF_BV.

    Returns `(out_regs, out_flags, term_expr)` or `None` if the block contains
    unmodeled effects (memory, syscalls, FP/vectors, etc.).
    """
    regs = dict(init_regs)
    flags = dict(init_flags)
    vals: dict[int, Any] = {}

    def resolve(atom: dict[str, Any]) -> Any:
        k = atom.get("k")
        if k == "const":
            v = atom["value"]
            if isinstance(v, bool):
                return z3.BoolVal(v)
            ty = atom.get("ty", 64)
            w = ty if isinstance(ty, int) else 64
            return z3.BitVecVal(int(v) & ((1 << w) - 1), 64)
        if k == "value":
            return vals[atom["id"]]
        raise ValueError(f"unsupported atom {atom}")

    for eff in blk.get("effects", []):
        op = eff.get("op")
        if op == "read_reg":
            reg = eff["reg"]
            if reg not in regs:
                return None
            ty = eff["out"]["ty"]
            w = ty if isinstance(ty, int) else 64
            lsb = int(eff.get("lsb", 0))
            v = regs[reg]
            if lsb > 0:
                v = z3.LShR(v, lsb)
            vals[eff["out"]["id"]] = mask_bv(v, w)
        elif op == "write_reg":
            reg = eff["reg"]
            if reg not in regs:
                return None
            src = resolve(eff["src"])
            ty = eff["src"].get("ty", 64)
            w = ty if isinstance(ty, int) else 64
            lsb = int(eff.get("lsb", 0))
            pol = eff.get("policy", "replace")
            m = (1 << w) - 1 if w < 64 else (1 << 64) - 1
            masked = mask_bv(src, w)
            if pol in ("replace", "zero_extend"):
                regs[reg] = masked
            elif pol == "merge":
                field_mask = (m << lsb) & ((1 << 64) - 1)
                cleared = regs[reg] & z3.BitVecVal((~field_mask) & ((1 << 64) - 1), 64)
                shifted = (masked << lsb) if lsb > 0 else masked
                regs[reg] = cleared | shifted
            else:
                return None
        elif op == "read_flag":
            fn = norm_flag(eff["name"])
            if fn not in flags:
                return None
            vals[eff["out"]["id"]] = flags[fn]
        elif op == "write_flag":
            fn = norm_flag(eff["name"])
            if fn not in flags:
                return None
            if eff.get("src") is None:
                # Undefining a flag: keep unconstrained? For exact refinement, skip unmodeled undef
                return None
            src = resolve(eff["src"])
            flags[fn] = src if z3.is_bool(src) else (src != z3.BitVecVal(0, 64))
        elif op == "bool_not":
            src = resolve(eff["src"])
            vals[eff["out"]["id"]] = z3.Not(src)
        elif op == "select":
            c = resolve(eff["cond"])
            y = resolve(eff["yes"])
            n = resolve(eff["no"])
            vals[eff["out"]["id"]] = z3.If(c, y, n)
        elif op == "cast":
            src = resolve(eff["src"])
            dst_ty = eff["out"]["ty"]
            src_ty = eff["src"].get("ty", 64)
            dw = dst_ty if isinstance(dst_ty, int) else 64
            sw = src_ty if isinstance(src_ty, int) else 64
            kind = eff.get("kind", "zext")
            if kind == "trunc" or kind == "zext":
                vals[eff["out"]["id"]] = mask_bv(mask_bv(src, sw), dw)
            elif kind == "sext":
                s_low = z3.Extract(sw - 1, 0, src)
                ext = z3.SignExt(64 - sw, s_low) if sw < 64 else src
                vals[eff["out"]["id"]] = mask_bv(ext, dw)
            else:
                return None
        elif op == "alu":
            alu = eff["alu"]
            w = eff["out"]["ty"]
            if not isinstance(w, int) or w not in (8, 16, 32, 64):
                return None
            l = mask_bv(resolve(eff["lhs"]), w)
            r = mask_bv(resolve(eff["rhs"]), w)
            if alu == "add":
                res = mask_bv(l + r, w)
            elif alu == "sub":
                res = mask_bv(l - r, w)
            elif alu == "and":
                res = mask_bv(l & r, w)
            elif alu == "or":
                res = mask_bv(l | r, w)
            elif alu == "xor":
                res = mask_bv(l ^ r, w)
            elif alu == "mul":
                res = mask_bv(l * r, w)
            elif alu in ("shl", "lshr") and w in (32, 64):
                sh_mask = z3.BitVecVal(w - 1, 64)
                sh = r & sh_mask
                res = mask_bv(l << sh, w) if alu == "shl" else mask_bv(z3.LShR(l, sh), w)
            else:
                return None
            vals[eff["out"]["id"]] = res
            for fname, fval in eff.get("flags", []):
                fexpr = eval_alu_flag(alu, fname, l, r, res, w)
                if fexpr is None:
                    return None
                vals[fval["id"]] = fexpr
        else:
            # Memory, FP, vector, atomic, or special effect: outside pure QF_BV fragment
            return None

    t = blk.get("terminator", {})
    top = t.get("op")
    if top == "goto":
        term_expr = ("goto", t["target"]["pc"])
    elif top == "branch":
        term_expr = ("branch", resolve(t["cond"]), t["yes"]["pc"], t["no"]["pc"])
    elif top == "exit":
        term_expr = ("exit", mask_bv(resolve(t["status"]), 8))
    elif top in ("call", "dynamic_call", "ret", "dynamic_ret", "indirect_call", "indirect_jump"):
        term_expr = (top,)
    else:
        return None
    return regs, flags, term_expr


def validate_block_pair(
    unopt_blk: dict[str, Any],
    opt_blk: dict[str, Any],
    live_flags: set[str],
    timeout_ms: int = 2000,
) -> dict[str, Any]:
    pc = unopt_blk["key"]["pc"]
    init_regs = {r: z3.BitVec(f"in_{r}", 64) for r in GPRS}
    init_flags = {f: z3.Bool(f"in_{f}") for f in FLAGS}

    enc_u = encode_block(unopt_blk, init_regs, init_flags)
    enc_o = encode_block(opt_blk, init_regs, init_flags)
    if enc_u is None or enc_o is None:
        return {"pc": hex(pc), "outcome": "UNMODELED"}

    regs_u, flags_u, term_u = enc_u
    regs_o, flags_o, term_o = enc_o

    s = z3.Solver()
    s.set("timeout", timeout_ms)

    diffs: list[z3.BoolRef] = []
    for r in GPRS:
        diffs.append(regs_u[r] != regs_o[r])
    for f in sorted(live_flags):
        if f in flags_u and f in flags_o:
            diffs.append(flags_u[f] != flags_o[f])

    if term_u[0] != term_o[0]:
        diffs.append(z3.BoolVal(True))
    elif term_u[0] == "goto" and term_u[1] != term_o[1]:
        diffs.append(z3.BoolVal(True))
    elif term_u[0] == "branch":
        if term_u[2] != term_o[2] or term_u[3] != term_o[3]:
            diffs.append(z3.BoolVal(True))
        else:
            diffs.append(term_u[1] != term_o[1])
    elif term_u[0] == "exit":
        diffs.append(term_u[1] != term_o[1])

    s.add(z3.Or(*diffs))
    smt2 = s.to_smt2()
    fhash = hashlib.sha256(smt2.encode("utf-8")).hexdigest()

    t0 = time.perf_counter()
    res = s.check()
    dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    entry: dict[str, Any] = {
        "pc": hex(pc),
        "outcome": str(res).upper(),
        "formula_sha256": fhash,
        "live_flags_checked": sorted(live_flags),
        "solve_ms": dt_ms,
    }
    if res == z3.sat:
        m = s.model()
        entry["counterexample"] = {str(d): str(m[d]) for d in m.decls()}
    return entry


def run_self_test_negative_mutation() -> dict[str, Any]:
    """Prove the validator catches a genuine unsound optimization bug (SAT + counterexample)."""
    base_blk = {
        "key": {"pc": 0x401000, "context": []},
        "effects": [
            {"op": "read_reg", "out": {"id": 0, "ty": 64}, "reg": "rax", "lsb": 0},
            {
                "op": "alu",
                "out": {"id": 1, "ty": 64},
                "alu": "add",
                "lhs": {"k": "value", "id": 0, "ty": 64},
                "rhs": {"k": "const", "value": 5, "ty": 64},
                "flags": [],
            },
            {"op": "write_reg", "reg": "rax", "src": {"k": "value", "id": 1, "ty": 64}, "policy": "replace", "lsb": 0},
        ],
        "terminator": {"op": "goto", "target": {"pc": 0x401010, "context": []}},
    }
    buggy_blk = json.loads(json.dumps(base_blk))
    buggy_blk["effects"][1]["rhs"]["value"] = 6  # deliberate wrong constant fold!
    res = validate_block_pair(base_blk, buggy_blk, set())
    return {
        "description": "Negative control: deliberate wrong constant (+5 vs +6)",
        "expected": "SAT",
        "observed": res["outcome"],
        "passed": res["outcome"] == "SAT" and "counterexample" in res,
        "formula_sha256": res.get("formula_sha256"),
    }




def run_sentinel_self_test_battery(timeout_ms: int = 2000) -> dict[str, Any]:
    """Run full SENTINEL positive, negative-control, and UNMODELED SMT verification suite."""
    cases: list[dict[str, Any]] = []

    # 1. Positive control: sound algebraic identity (rax ^ 0 == rax) -> UNSAT
    pos_u = {
        "key": {"pc": 0x401000, "context": []},
        "effects": [
            {"op": "read_reg", "out": {"id": 0, "ty": 64}, "reg": "rax", "lsb": 0},
            {"op": "alu", "out": {"id": 1, "ty": 64}, "alu": "xor",
             "lhs": {"k": "value", "id": 0, "ty": 64}, "rhs": {"k": "const", "value": 0, "ty": 64}, "flags": []},
            {"op": "write_reg", "reg": "rax", "src": {"k": "value", "id": 1, "ty": 64}, "policy": "replace", "lsb": 0},
        ],
        "terminator": {"op": "goto", "target": {"pc": 0x401010, "context": []}},
    }
    pos_o = {
        "key": {"pc": 0x401000, "context": []},
        "effects": [],
        "terminator": {"op": "goto", "target": {"pc": 0x401010, "context": []}},
    }
    r1 = validate_block_pair(pos_u, pos_o, set(), timeout_ms)
    cases.append({"name": "positive_algebraic_identity", "expected": "UNSAT", "observed": r1["outcome"], "passed": r1["outcome"] == "UNSAT"})

    # 2. Negative control 1: wrong constant fold (+5 vs +6) -> SAT
    neg1 = run_self_test_negative_mutation()
    base_blk = {
        "key": {"pc": 0x401000, "context": []},
        "effects": [
            {"op": "read_reg", "out": {"id": 0, "ty": 64}, "reg": "rax", "lsb": 0},
            {"op": "alu", "out": {"id": 1, "ty": 64}, "alu": "add",
             "lhs": {"k": "value", "id": 0, "ty": 64}, "rhs": {"k": "const", "value": 5, "ty": 64}, "flags": []},
            {"op": "write_reg", "reg": "rax", "src": {"k": "value", "id": 1, "ty": 64}, "policy": "replace", "lsb": 0},
        ],
        "terminator": {"op": "goto", "target": {"pc": 0x401010, "context": []}},
    }
    buggy_blk = json.loads(json.dumps(base_blk))
    buggy_blk["effects"][1]["rhs"]["value"] = 6
    r2 = validate_block_pair(base_blk, buggy_blk, set(), timeout_ms)
    cases.append({"name": "negative_wrong_constant_fold", "expected": "SAT", "observed": r2["outcome"],
                  "passed": r2["outcome"] == "SAT" and "counterexample" in r2, "counterexample": r2.get("counterexample")})

    # 3. Negative control 2: dropped live ZF flag on sub -> SAT
    zf_u = {
        "key": {"pc": 0x401020, "context": []},
        "effects": [
            {"op": "read_reg", "out": {"id": 0, "ty": 64}, "reg": "rax", "lsb": 0},
            {"op": "alu", "out": {"id": 1, "ty": 64}, "alu": "sub",
             "lhs": {"k": "value", "id": 0, "ty": 64}, "rhs": {"k": "const", "value": 1, "ty": 64},
             "flags": [["zero", {"id": 2, "ty": "bool"}]]},
            {"op": "write_flag", "name": "zero", "src": {"k": "value", "id": 2, "ty": "bool"}},
            {"op": "write_reg", "reg": "rax", "src": {"k": "value", "id": 1, "ty": 64}, "policy": "replace", "lsb": 0},
        ],
        "terminator": {"op": "goto", "target": {"pc": 0x401030, "context": []}},
    }
    zf_o = json.loads(json.dumps(zf_u))
    zf_o["effects"][1]["flags"] = []  # bug: dropped live ZF!
    zf_o["effects"].pop(2)  # dropped write_flag!
    r3 = validate_block_pair(zf_u, zf_o, {"ZF"}, timeout_ms)
    cases.append({"name": "negative_dropped_live_zf_flag", "expected": "SAT", "observed": r3["outcome"],
                  "passed": r3["outcome"] == "SAT" and "counterexample" in r3})

    # 4. Negative control 3: broken 32-bit zero_extend vs merge -> SAT
    zext_u = {
        "key": {"pc": 0x401040, "context": []},
        "effects": [
            {"op": "read_reg", "out": {"id": 0, "ty": 32}, "reg": "rax", "lsb": 0},
            {"op": "write_reg", "reg": "rax", "src": {"k": "value", "id": 0, "ty": 32}, "policy": "zero_extend", "lsb": 0},
        ],
        "terminator": {"op": "goto", "target": {"pc": 0x401050, "context": []}},
    }
    zext_o = json.loads(json.dumps(zext_u))
    zext_o["effects"][1]["policy"] = "merge"  # bug: fails to zero upper 32 bits!
    r4 = validate_block_pair(zext_u, zext_o, set(), timeout_ms)
    cases.append({"name": "negative_broken_32bit_zero_extend", "expected": "SAT", "observed": r4["outcome"],
                  "passed": r4["outcome"] == "SAT" and "counterexample" in r4})

    # 5. Explicit UNMODELED classification on memory load
    mem_blk = {
        "key": {"pc": 0x401060, "context": []},
        "effects": [
            {"op": "load", "out": {"id": 0, "ty": 64}, "addr": {"k": "const", "value": 0x402000, "ty": 64}},
        ],
        "terminator": {"op": "goto", "target": {"pc": 0x401070, "context": []}},
    }
    r5 = validate_block_pair(mem_blk, mem_blk, set(), timeout_ms)
    cases.append({"name": "unmodeled_memory_load_explicit", "expected": "UNMODELED", "observed": r5["outcome"],
                  "passed": r5["outcome"] == "UNMODELED"})

    return {
        "solver": f"Z3 {z3.get_version_string()}",
        "model_version": MODEL_VERSION,
        "all_passed": all(c["passed"] for c in cases),
        "cases": cases,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Canopus V3 Z3 SMT Translation Validator")
    ap.add_argument("--unopt", type=Path, help="Unoptimized IR JSON")
    ap.add_argument("--opt", type=Path, help="Optimized IR JSON")
    ap.add_argument("--self-test", action="store_true", help="Run SENTINEL SMT positive/negative self-test battery")
    ap.add_argument("--out", type=Path, help="Output JSON validation receipt path")
    ap.add_argument("--timeout-ms", type=int, default=2000)
    args = ap.parse_args()

    if args.self_test:
        report = run_sentinel_self_test_battery(args.timeout_ms)
        print(json.dumps(report, indent=2))
        return 0 if report["all_passed"] else 1
    if not args.unopt or not args.opt:
        ap.error("--unopt and --opt are required unless --self-test is passed")
    unopt = json.loads(args.unopt.read_text())
    opt = json.loads(args.opt.read_text())

    live_out = compute_live_out_flags(unopt)
    opt_by_pc = {b["key"]["pc"]: b for b in opt["blocks"] if not b["key"].get("context")}

    counts = {"UNSAT": 0, "SAT": 0, "UNKNOWN": 0, "UNMODELED": 0}
    results = []
    for ub in unopt["blocks"]:
        if ub["key"].get("context"):
            continue
        pc = ub["key"]["pc"]
        ob = opt_by_pc.get(pc)
        if ob is None:
            continue
        r = validate_block_pair(ub, ob, live_out.get(pc, set(FLAGS)), args.timeout_ms)
        counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
        results.append(r)

    neg_ctrl = run_self_test_negative_mutation()

    receipt = {
        "schema": "canopus-v3-validation-receipt-1.0",
        "solver": f"Z3 {z3.get_version_string()}",
        "semantic_model_version": MODEL_VERSION,
        "unopt_ir": str(args.unopt),
        "opt_ir": str(args.opt),
        "timeout_ms": args.timeout_ms,
        "assumptions": [
            "Block-level pure register/flag/ALU QF_BV fragment",
            "Live-out flag mask computed by conservative backward dataflow over CFG",
            "Memory/FP/vector/syscall blocks classified explicitly as UNMODELED",
        ],
        "summary": counts,
        "negative_control": neg_ctrl,
        "blocks": results,
    }
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({"summary": counts, "negative_control": neg_ctrl}, indent=2))
    return 0 if (counts["SAT"] == 0 and neg_ctrl["passed"]) else 1


if __name__ == "__main__":
    sys.exit(main())
