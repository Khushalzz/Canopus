#!/usr/bin/env python3
"""Deterministic generator: Ghidra x86-64 P-code export -> language-neutral Chimera IR rule table.

Reads the JSON produced by `tools/v2/ghidra_export_pcode.py` and emits
`v2/lifter/chimera/ghidra_pcode_rules.json` keyed language-neutrally by:
    (mnemonic, operand_signature, prefix_class, encoding_family)
with `capstone_id` recorded as an optional metadata field (not the primary key),
so both Python (`capstone`) and Rust (`iced-x86`) lifters can consume the same
rule table without re-exporting.

Phase 1 emits ONLY existing `Effect`/`Terminator` variants from
`v2/lifter/chimera/ir/schema.py`. Unmappable P-code ops (`CALLOTHER`,
`UNIMPLEMENTED`, >64-bit integer ops, unsupported x87 sub-ops, SSE ops needing
new Effects, unhandled branches) are marked `status: "unimplemented"` with an
explicit reason so the lifter fails closed with `Unimplemented(kind='instruction')`.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

try:
    from capstone import x86_const as _x86c
except Exception:  # pragma: no cover - optional metadata enrichment
    _x86c = None

# Core integer / control-flow mnemonics already handled by hand-written lowering in x86_lifter.py.
HANDWRITTEN_CORE_MNEMONICS = frozenset({
    "nop", "endbr64", "mov", "movabs", "movzx", "movsx", "movsxd", "lea", "xchg",
    "push", "pop", "add", "adc", "sub", "sbb", "and", "or", "xor", "cmp", "test",
    "inc", "dec", "neg", "not", "imul", "mul", "div", "idiv",
    "shl", "sal", "shr", "sar", "rol", "ror", "shld", "shrd",
    "cbw", "cwde", "cdqe", "cwd", "cdq", "cqo", "bswap",
    "bt", "bts", "btr", "btc", "bsf", "bsr",
    "jmp", "call", "ret", "syscall", "hlt", "ud2", "cld", "std",
    "cmpxchg", "xadd",
    # All standard Jcc, SETcc, CMOVcc
    "jo", "jno", "jb", "jc", "jnae", "jnb", "jnc", "jae", "je", "jz", "jne", "jnz",
    "jbe", "jna", "jnbe", "ja", "js", "jns", "jp", "jpe", "jnp", "jpo", "jl", "jnge",
    "jnl", "jge", "jle", "jng", "jnle", "jg",
    "seto", "setno", "setb", "setc", "setnae", "setnb", "setnc", "setae", "sete", "setz",
    "setne", "setnz", "setbe", "setna", "setnbe", "seta", "sets", "setns", "setp", "setpe",
    "setnp", "setpo", "setl", "setnge", "setnl", "setge", "setle", "setng", "setnle", "setg",
    "cmovo", "cmovno", "cmovb", "cmovc", "cmovnae", "cmovnb", "cmovnc", "cmovae", "cmove",
    "cmovz", "cmovne", "cmovnz", "cmovbe", "cmovna", "cmovnbe", "cmova", "cmovs", "cmovns",
    "cmovp", "cmovpe", "cmovnp", "cmovpo", "cmovl", "cmovnge", "cmovnl", "cmovge", "cmovle",
    "cmovng", "cmovnle", "cmovg",
})

# SSE / scalar-FP / packed-double forms expressible strictly with existing Effect variants.
SSE_EXISTING_MNEMONICS = frozenset({
    "movsd", "movss", "movapd", "movupd", "movaps", "movups", "movdqa", "movdqu",
    "movd", "movq",
    "addsd", "subsd", "mulsd", "divsd", "sqrtsd", "minsd", "maxsd",
    "addss", "subss", "mulss", "divss", "sqrtss", "minss", "maxss",
    "ucomisd", "comisd", "ucomiss", "comiss",
    "cvtsi2sd", "cvtsd2si", "cvttsd2si", "cvtsi2ss", "cvtss2si", "cvttss2si",
    "cvtsd2ss", "cvtss2sd", "roundsd",
    "cmpsd", "cmpeqsd", "cmpltsd", "cmplesd", "cmpunordsd", "cmpneqsd", "cmpnltsd", "cmpnlesd", "cmpordsd",
    "addpd", "subpd", "mulpd", "andpd", "andnpd", "orpd", "xorpd", "unpcklpd",
    "andps", "andnps", "orps", "xorps",
    "pxor", "pand", "pandn", "por", "pcmpeqb", "pcmpeqd", "pcmpgtd",
    "paddd", "pminub", "pminsw", "pslld", "psrad", "psrld",
    "pmovmskb", "pextrw", "punpcklbw", "punpcklwd", "punpckldq", "punpcklqdq",
    "pmuludq", "pshuflw", "pshufd",
})

# Phase 1 x87 operations expressible strictly with existing Effect::F80 + Load/Store/Alu/WriteFlag.
X87_PHASE1_OPS: dict[str, dict[str, object]] = {
    "fld": {"kind": "push_load", "f80_op": "from_mem_or_st"},
    "fild": {"kind": "push_iload", "f80_op": "from_int"},
    "fldz": {"kind": "push_const", "const": "zero"},
    "fld1": {"kind": "push_const", "const": "one"},
    "fldpi": {"kind": "push_const", "const": "pi"},
    "fldl2t": {"kind": "push_const", "const": "l2t"},
    "fldl2e": {"kind": "push_const", "const": "l2e"},
    "fldlg2": {"kind": "push_const", "const": "lg2"},
    "fldln2": {"kind": "push_const", "const": "ln2"},
    "fst": {"kind": "store", "pop": False, "int": False},
    "fstp": {"kind": "store", "pop": True, "int": False},
    "fist": {"kind": "store", "pop": False, "int": True},
    "fistp": {"kind": "store", "pop": True, "int": True},
    "fisttp": {"kind": "store", "pop": True, "int": True, "trunc": True},
    "fadd": {"kind": "bin", "f80_op": "add", "pop": False, "rev": False},
    "faddp": {"kind": "bin", "f80_op": "add", "pop": True, "rev": False},
    "fiadd": {"kind": "ibin", "f80_op": "add"},
    "fsub": {"kind": "bin", "f80_op": "sub", "pop": False, "rev": False},
    "fsubp": {"kind": "bin", "f80_op": "sub", "pop": True, "rev": False},
    "fsubr": {"kind": "bin", "f80_op": "sub", "pop": False, "rev": True},
    "fsubrp": {"kind": "bin", "f80_op": "sub", "pop": True, "rev": True},
    "fisub": {"kind": "ibin", "f80_op": "sub", "rev": False},
    "fisubr": {"kind": "ibin", "f80_op": "sub", "rev": True},
    "fmul": {"kind": "bin", "f80_op": "mul", "pop": False, "rev": False},
    "fmulp": {"kind": "bin", "f80_op": "mul", "pop": True, "rev": False},
    "fimul": {"kind": "ibin", "f80_op": "mul"},
    "fdiv": {"kind": "bin", "f80_op": "div", "pop": False, "rev": False},
    "fdivp": {"kind": "bin", "f80_op": "div", "pop": True, "rev": False},
    "fdivr": {"kind": "bin", "f80_op": "div", "pop": False, "rev": True},
    "fdivrp": {"kind": "bin", "f80_op": "div", "pop": True, "rev": True},
    "fidiv": {"kind": "ibin", "f80_op": "div", "rev": False},
    "fidivr": {"kind": "ibin", "f80_op": "div", "rev": True},
    "fchs": {"kind": "unary", "op": "chs"},
    "fabs": {"kind": "unary", "op": "abs"},
    "fsqrt": {"kind": "unary", "op": "sqrt"},
    "frndint": {"kind": "unary", "op": "round_to_int"},
    "fxch": {"kind": "fxch"},
    "fcom": {"kind": "cmp", "pop": 0, "eflags": False},
    "fcomp": {"kind": "cmp", "pop": 1, "eflags": False},
    "fcompp": {"kind": "cmp", "pop": 2, "eflags": False},
    "fucom": {"kind": "cmp", "pop": 0, "eflags": False},
    "fucomp": {"kind": "cmp", "pop": 1, "eflags": False},
    "fucompp": {"kind": "cmp", "pop": 2, "eflags": False},
    "fcomi": {"kind": "cmp", "pop": 0, "eflags": True},
    "fcomip": {"kind": "cmp", "pop": 1, "eflags": True},
    "fucomi": {"kind": "cmp", "pop": 0, "eflags": True},
    "fucomip": {"kind": "cmp", "pop": 1, "eflags": True},
    "fstsw": {"kind": "stsw"},
    "fnstsw": {"kind": "stsw"},
    "fstcw": {"kind": "stcw"},
    "fnstcw": {"kind": "stcw"},
    "fldcw": {"kind": "ldcw"},
    "fwait": {"kind": "nop"},
    "wait": {"kind": "nop"},
    "fnop": {"kind": "nop"},
    "finit": {"kind": "init"},
    "fninit": {"kind": "init"},
    "fclex": {"kind": "nop"},
    "fnclex": {"kind": "nop"},
}

STRING_OPS: dict[str, tuple[str, int]] = {
    "movsb": ("movs", 1), "movsw": ("movs", 2), "movsd": ("movs", 4), "movsq": ("movs", 8),
    "stosb": ("stos", 1), "stosw": ("stos", 2), "stosd": ("stos", 4), "stosq": ("stos", 8),
    "lodsb": ("lods", 1), "lodsw": ("lods", 2), "lodsd": ("lods", 4), "lodsq": ("lods", 8),
    "cmpsb": ("cmps", 1), "cmpsw": ("cmps", 2), "cmpsd": ("cmps", 4), "cmpsq": ("cmps", 8),
    "scasb": ("scas", 1), "scasw": ("scas", 2), "scasd": ("scas", 4), "scasq": ("scas", 8),
}

LOCK_ALU_MNEMONICS = frozenset({
    "add", "sub", "and", "or", "xor", "inc", "dec", "cmpxchg", "xadd", "bts", "btr", "btc", "neg", "not",
})

UNMAPPABLE_PCODE_OPS = frozenset({"CALLOTHER", "UNIMPLEMENTED"})

# Tier 1 Windows/MSVC CRT non-AVX families expressible with existing IR Effects/Terminators.
TIER1_FLAGS_MNEMONICS = frozenset({"clc", "stc", "cmc", "sahf", "lahf", "pushfq", "popfq"})
TIER1_ROT_CARRY_MNEMONICS = frozenset({"rcl", "rcr"})
TIER1_CMPXCHG_WIDE_MNEMONICS = frozenset({"cmpxchg16b", "cmpxchg8b"})
TIER1_LOOP_BRANCH_MNEMONICS = frozenset({"jrcxz", "jecxz", "loop", "loopz", "loopnz"})
TIER1_FENCE_HINT_MNEMONICS = frozenset({
    "pause", "mfence", "lfence", "sfence",
    "prefetch", "prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchw", "prefetchwt1",
})
TIER1_NT_STORE_MNEMONICS = frozenset({"movnti", "movntdq", "movntps", "movntpd"})
TIER1_MXCSR_MNEMONICS = frozenset({"ldmxcsr", "stmxcsr"})
TIER1_CPUID_MNEMONICS = frozenset({"cpuid", "xgetbv"})


# Flags tracked by Chimera IR schema
CHIMERA_FLAGS = ("CF", "PF", "AF", "ZF", "SF", "OF")


def _capstone_id(mnemonic: str) -> int | None:
    if _x86c is None:
        return None
    name = f"X86_INS_{mnemonic.upper()}"
    return getattr(_x86c, name, None)


def _extract_pcode_flags(pcode: list[dict[str, object]]) -> list[str]:
    written: list[str] = []
    for op in pcode:
        out = op.get("out")
        if isinstance(out, dict) and out.get("kind") == "reg":
            rname = str(out.get("name", "")).upper()
            if rname in CHIMERA_FLAGS and rname not in written:
                written.append(rname)
    return written


def _check_unmappable_pcode(proto: dict[str, object]) -> str | None:
    pcode = proto.get("pcode", [])
    enc = proto.get("encoding_family", "legacy")
    for op in pcode:
        code = str(op.get("op", ""))
        if code in UNMAPPABLE_PCODE_OPS:
            return f"unmappable_pcode:{code}"
        if code in ("BRANCHIND", "CALLIND", "CALL") and enc not in ("legacy",):
            return f"unmappable_pcode:{code}"
        if code.startswith("INT_") and enc not in ("sse", "x87"):
            out = op.get("out")
            if isinstance(out, dict) and isinstance(out.get("size"), int) and out["size"] > 8:
                return f"unmappable_pcode:int_width_{out['size']*8}"
    return None


def _rule_key(mn: str, sig: str, prefix: str, enc: str) -> str:
    return f"{mn}|{sig}|{prefix}|{enc}"


def generate_rules(export_data: dict[str, object]) -> dict[str, object]:
    prototypes = export_data["prototypes"]
    rules_by_key: dict[str, dict[str, object]] = {}
    status_counts: Counter[str] = Counter()
    reason_counts: Counter[str] = Counter()
    family_counts: Counter[str] = Counter()

    for proto in prototypes:
        mn = str(proto["mnemonic"]).lower()
        sig = str(proto["operand_signature"])
        prefix = str(proto["prefix_class"])
        enc = str(proto["encoding_family"])
        pcode = proto.get("pcode", [])
        key = _rule_key(mn, sig, prefix, enc)
        if key in rules_by_key:
            continue

        cap_id = _capstone_id(mn)
        flags_written = _extract_pcode_flags(pcode)
        operands_clean = [
            {k: o[k] for k in ("kind", "bits", "fixed") if k in o and o[k] is not None}
            for o in proto.get("operands", [])
        ]

        status = "unimplemented"
        reason: str | None = None
        opt_in_gate: str | None = None
        template: dict[str, object] | None = None

        # 1. POPCNT (Phase 1 family 1)
        if mn == "popcnt" and len(operands_clean) == 2 and operands_clean[0].get("bits") in (16, 32, 64):
            status = "admitted"
            template = {
                "family": "popcnt",
                "width": operands_clean[0]["bits"],
                "flags_written": ["CF", "OF", "SF", "ZF", "AF", "PF"],
            }

        # 2. LOCK-prefixed memory ALU (Phase 1 family 2)
        elif (prefix == "lock" or enc == "lock_rmw") and mn in LOCK_ALU_MNEMONICS:
            status = "admitted"
            opt_in_gate = "allow_linux_runtime"
            template = {
                "family": "lock_rmw",
                "alu_op": mn,
                "flags_written": flags_written or list(CHIMERA_FLAGS),
            }

        # 3. x87 stack/arithmetic via existing Effect::F80 (Phase 1 family 3, opt-in default-OFF)
        elif enc == "x87" or mn in X87_PHASE1_OPS:
            if mn in X87_PHASE1_OPS:
                spec = X87_PHASE1_OPS[mn]
                status = "admitted"
                opt_in_gate = "allow_x87"
                template = {
                    "family": "x87",
                    "x87_op": mn,
                    **spec,
                    "flags_written": ["ZF", "PF", "CF", "OF", "SF", "AF"] if spec.get("eflags") else [],
                }
            else:
                status = "unimplemented"
                reason = f"unsupported_x87_subop:{mn}"

        # 4. String ops (Phase 1 family 5: movs/stos/cmps/scas/lods with optional rep/repe/repne)
        elif enc == "string" and mn in STRING_OPS:
            kind, elem_bytes = STRING_OPS[mn]
            status = "admitted"
            template = {
                "family": "string",
                "string_op": kind,
                "elem_bytes": elem_bytes,
                "repeat": prefix,
                "flags_written": list(CHIMERA_FLAGS) if kind in ("cmps", "scas") else [],
            }

        # 5. SSE / packed-double forms mapped strictly to existing Effects (Phase 1 family 4)
        elif enc == "sse" or mn in SSE_EXISTING_MNEMONICS:
            if mn in SSE_EXISTING_MNEMONICS:
                status = "admitted"
                opt_in_gate = "allow_vector"
                template = {
                    "family": "sse_existing",
                    "mnemonic": mn,
                    "flags_written": ["ZF", "PF", "CF", "OF", "SF", "AF"] if mn in ("ucomisd", "comisd", "ucomiss", "comiss") else [],
                }
            else:
                unmap = _check_unmappable_pcode(proto)
                status = "unimplemented"
                reason = unmap or f"requires_new_effect:sse:{mn}"

        # 5b. Tier 1 Windows/MSVC non-AVX families (all using existing IR Effects/Terminators)
        elif mn in TIER1_FLAGS_MNEMONICS:
            status = "admitted"
            template = {"family": "tier1_flags", "op": mn, "flags_written": list(CHIMERA_FLAGS) if mn in ("sahf", "popfq") else (["CF"] if mn in ("clc", "stc", "cmc") else [])}
        elif mn in TIER1_ROT_CARRY_MNEMONICS:
            status = "admitted"
            template = {"family": "tier1_rot_carry", "op": mn, "flags_written": ["CF", "OF"]}
        elif mn in TIER1_CMPXCHG_WIDE_MNEMONICS:
            status = "admitted"
            template = {"family": "tier1_cmpxchg_wide", "op": mn, "bytes": 16 if mn == "cmpxchg16b" else 8, "flags_written": ["ZF"]}
        elif mn in TIER1_LOOP_BRANCH_MNEMONICS:
            status = "admitted"
            template = {"family": "tier1_loop_branch", "op": mn, "flags_written": []}
        elif mn in TIER1_FENCE_HINT_MNEMONICS:
            status = "admitted"
            template = {"family": "tier1_fence_hint", "op": mn, "flags_written": []}
        elif mn in TIER1_NT_STORE_MNEMONICS:
            status = "admitted"
            opt_in_gate = "allow_vector" if mn != "movnti" else None
            template = {"family": "tier1_nt_store", "op": mn, "vector": mn != "movnti", "flags_written": []}
        elif mn in TIER1_MXCSR_MNEMONICS:
            status = "admitted"
            template = {"family": "tier1_mxcsr", "op": mn, "flags_written": []}
        elif mn in TIER1_CPUID_MNEMONICS:
            status = "admitted"
            template = {"family": "tier1_cpuid", "op": mn, "flags_written": []}

        # 6. Hand-written core integer / control-flow forms already lowered in x86_lifter.py
        elif mn in HANDWRITTEN_CORE_MNEMONICS and enc == "legacy":
            unmap = _check_unmappable_pcode(proto)
            if unmap is not None and mn not in ("syscall", "hlt", "ud2", "endbr64"):
                status = "unimplemented"
                reason = unmap
            else:
                status = "handwritten"
                template = {
                    "family": "handwritten_core",
                    "mnemonic": mn,
                    "flags_written": flags_written,
                }

        # 7. Everything else fails closed with explicit reason
        else:
            unmap = _check_unmappable_pcode(proto)
            status = "unimplemented"
            if unmap:
                reason = unmap
            elif enc in ("bmi", "cet", "mpx", "sha", "smx", "sgx", "rdrand", "clwb"):
                reason = f"unsupported_extension:{enc}:{mn}"
            else:
                reason = f"unmapped_mnemonic:{mn}"

        status_counts[status] += 1
        if reason:
            reason_counts[reason.split(":")[0]] += 1
        if template:
            family_counts[str(template["family"])] += 1

        rules_by_key[key] = {
            "key": key,
            "mnemonic": mn,
            "operand_signature": sig,
            "operands": operands_clean,
            "prefix_class": prefix,
            "encoding_family": enc,
            "capstone_id": cap_id,
            "constructor_id": proto["constructor_id"],
            "status": status,
            "reason": reason,
            "opt_in_gate": opt_in_gate,
            "template": template,
        }

    # Add explicit synthetic string-op entries for unprefixed and rep/repe/repne variants
    # keyed language-neutrally so both Capstone and iced-x86 resolve them uniformly.
    for mn, (kind, elem_bytes) in sorted(STRING_OPS.items()):
        bits = elem_bytes * 8
        sig = f"m{bits}, m{bits}" if kind in ("movs", "cmps") else f"m{bits}"
        allowed_prefixes = ("none", "rep") if kind in ("movs", "stos", "lods") else ("none", "rep", "repne")
        for pref in allowed_prefixes:
            key = _rule_key(mn, sig, pref, "string")
            if key not in rules_by_key:
                status_counts["admitted"] += 1
                family_counts["string"] += 1
                rules_by_key[key] = {
                    "key": key,
                    "mnemonic": mn,
                    "operand_signature": sig,
                    "operands": [{"kind": "mem", "bits": bits}] * (2 if kind in ("movs", "cmps") else 1),
                    "prefix_class": pref,
                    "encoding_family": "string",
                    "capstone_id": _capstone_id(mn),
                    "constructor_id": f"derived:string:{pref}:{mn}",
                    "status": "admitted",
                    "reason": None,
                    "opt_in_gate": None,
                    "template": {
                        "family": "string",
                        "string_op": kind,
                        "elem_bytes": elem_bytes,
                        "repeat": pref,
                        "flags_written": list(CHIMERA_FLAGS) if kind in ("cmps", "scas") else [],
                    },
                }

    sorted_rules = [rules_by_key[k] for k in sorted(rules_by_key)]
    admitted_mnemonics = sorted({r["mnemonic"] for r in sorted_rules if r["status"] in ("admitted", "handwritten")})
    all_mnemonics = sorted({r["mnemonic"] for r in sorted_rules})

    return {
        "schema": "chimera.pcode_rules.v1",
        "key_format": "mnemonic|operand_signature|prefix_class|encoding_family",
        "ghidra_version": export_data["ghidra_version"],
        "ghidra_zip_sha256": export_data["ghidra_zip_sha256"],
        "sla_sha256": export_data["sla_sha256"],
        "language_id": export_data["language_id"],
        "excluded_forms": export_data["excluded_forms"],
        "excluded_total": export_data["excluded_total"],
        "summary": {
            "total_rules": len(sorted_rules),
            "status_counts": dict(sorted(status_counts.items())),
            "family_counts": dict(sorted(family_counts.items())),
            "unimplemented_reasons": dict(sorted(reason_counts.items())),
            "total_mnemonics": len(all_mnemonics),
            "admitted_mnemonics": len(admitted_mnemonics),
        },
        "rules": sorted_rules,
    }


def serialize_deterministic(table: dict[str, object]) -> str:
    return json.dumps(table, indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate language-neutral Chimera IR rule table from Ghidra P-code export")
    ap.add_argument("--input", "-i", type=Path, required=True, help="Exported Ghidra P-code JSON")
    ap.add_argument(
        "--output", "-o", type=Path,
        default=Path("v2/lifter/chimera/ghidra_pcode_rules.json"),
        help="Target rule table JSON path",
    )
    ap.add_argument("--check", action="store_true", help="Fail if committed output differs from regenerated table")
    args = ap.parse_args(argv)

    export_data = json.loads(args.input.read_text(encoding="utf-8"))
    table = generate_rules(export_data)
    rendered = serialize_deterministic(table)

    if args.check:
        if not args.output.is_file():
            print(f"FAIL: missing rule table {args.output}", file=sys.stderr)
            return 1
        existing = args.output.read_text(encoding="utf-8")
        if existing != rendered:
            h_old = hashlib.sha256(existing.encode()).hexdigest()[:12]
            h_new = hashlib.sha256(rendered.encode()).hexdigest()[:12]
            print(f"FAIL: {args.output} is out of date (committed={h_old}, regenerated={h_new})", file=sys.stderr)
            return 1
        print(f"OK: {args.output} matches regenerated rule table ({len(table['rules'])} rules)")
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    s = table["summary"]
    print(
        f"Generated {args.output} ({len(rendered)//1024} KiB): "
        f"{s['total_rules']} rules, statuses={s['status_counts']}, "
        f"mnemonics={s['admitted_mnemonics']}/{s['total_mnemonics']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
