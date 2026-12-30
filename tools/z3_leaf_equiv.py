#!/usr/bin/env python3
"""Canopus VELOCITY: Standalone Z3 bitvector equivalence verifier for pure relocation-free leaf IR blocks.
Invoked by `chimera-compile --proof-reuse-cache <dir>` only on eligible pure leaf regions.
Prints one line: `unsat`, `sat`, `unknown`, or `error:<reason>`.
"""
import argparse
import json
import sys
import z3


def z3_parity8(v8):
    p = z3.Extract(0, 0, v8)
    for i in range(1, 8):
        p = p ^ z3.Extract(i, i, v8)
    return p == z3.BitVecVal(0, 1)


def eval_atom(atom, temps):
    if atom["k"] == "value":
        return temps[atom["id"]]
    val = atom["value"]
    ty = atom["ty"]
    if ty == "bool":
        return z3.BoolVal(bool(val))
    w = int(ty)
    return z3.BitVecVal(int(val) & ((1 << w) - 1), w)


def symexec_leaf(blk: dict, sym_regs: dict, sym_flags: dict):
    regs = dict(sym_regs)
    flags = dict(sym_flags)
    temps = {}
    for e in blk["effects"]:
        op = e["op"]
        if op == "read_reg":
            w = int(e["out"]["ty"])
            lsb = int(e.get("lsb", 0))
            base = regs[e["reg"]]
            temps[e["out"]["id"]] = z3.Extract(lsb + w - 1, lsb, base) if (w < 64 or lsb > 0) else base
        elif op == "write_reg":
            rname = e["reg"]
            v = eval_atom(e["src"], temps)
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
        elif op == "read_flag":
            temps[e["out"]["id"]] = flags[e["name"]]
        elif op == "write_flag":
            if e["src"] is not None:
                flags[e["name"]] = eval_atom(e["src"], temps)
        elif op == "cast":
            v = eval_atom(e["src"], temps)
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
                raise ValueError(f"unsupported_cast:{kind}")
        elif op == "bool_not":
            temps[e["out"]["id"]] = z3.Not(eval_atom(e["src"], temps))
        elif op == "select":
            c = eval_atom(e["cond"], temps)
            y = eval_atom(e["yes"], temps)
            n = eval_atom(e["no"], temps)
            temps[e["out"]["id"]] = z3.If(c, y, n)
        elif op == "alu":
            alu = e["alu"]
            w = int(e["out"]["ty"])
            l = eval_atom(e["lhs"], temps)
            r = eval_atom(e["rhs"], temps)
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
            elif alu == "mul":
                res = l * r
            elif alu == "shl":
                res = l << (r & z3.BitVecVal(w - 1, w))
            elif alu == "lshr":
                res = z3.LShR(l, r & z3.BitVecVal(w - 1, w))
            elif alu == "ashr":
                res = l >> (r & z3.BitVecVal(w - 1, w))
            else:
                raise ValueError(f"unsupported_alu:{alu}")
            temps[e["out"]["id"]] = res
            for fname, fv in e.get("flags", []):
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
                elif fname == "overflow":
                    ls = z3.Extract(w - 1, w - 1, l)
                    rs = z3.Extract(w - 1, w - 1, r)
                    os_ = z3.Extract(w - 1, w - 1, res)
                    if alu == "add":
                        temps[fid] = z3.And(ls == rs, ls != os_)
                    else:
                        temps[fid] = z3.And(ls != rs, ls != os_)
                elif fname == "aux":
                    temps[fid] = (z3.Extract(4, 4, (l ^ r ^ res)) == z3.BitVecVal(1, 1))
                else:
                    raise ValueError(f"unsupported_flag:{fname}")
        else:
            raise ValueError(f"unsupported_op:{op}")
    return regs, flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ir_a")
    ap.add_argument("ir_b")
    ap.add_argument("--timeout-ms", type=int, default=2000)
    args = ap.parse_args()
    try:
        if args.timeout_ms <= 0:
            print("unknown")
            return
        with open(args.ir_a, "r") as f:
            a = json.load(f)
        with open(args.ir_b, "r") as f:
            b = json.load(f)
        abi_a = a["abi"]
        abi_b = b["abi"]
        if abi_a["live_out_regs"] != abi_b["live_out_regs"]:
            print("sat")
            return
        if abi_a["defined_out_flags"] != abi_b["defined_out_flags"]:
            print("sat")
            return
        all_in_regs = sorted(set(abi_a["live_in_regs"]) | set(abi_b["live_in_regs"]))
        all_in_flags = sorted(set(abi_a["live_in_flags"]) | set(abi_b["live_in_flags"]) | {"CF", "ZF", "SF", "PF", "OF", "AF"})
        sym_regs = {r: z3.BitVec(f"in_{r}", 64) for r in all_in_regs}
        sym_flags = {fl: z3.Bool(f"in_{fl}") for fl in all_in_flags}

        ra, fa = symexec_leaf(a["block"], sym_regs, sym_flags)
        rb, fb = symexec_leaf(b["block"], sym_regs, sym_flags)

        s = z3.Solver()
        s.set("timeout", args.timeout_ms)
        diffs = [ra[r] != rb[r] for r in abi_a["live_out_regs"]]
        diffs += [fa[fl] != fb[fl] for fl in abi_a["defined_out_flags"]]
        if not diffs:
            print("unknown")
            return
        s.add(z3.Or(*diffs))
        print(str(s.check()))
    except Exception as exc:
        print(f"error:{exc}")


if __name__ == "__main__":
    main()
