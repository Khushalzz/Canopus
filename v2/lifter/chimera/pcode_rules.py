"""Offline Ghidra P-code rule loader and Chimera IR fallback lowering adapter.

Consumes the language-neutral `ghidra_pcode_rules.json` table keyed by
`(mnemonic, operand_signature, prefix_class, encoding_family)` (with optional
`capstone_id` metadata) and instantiates ONLY existing `chimera.ir.schema`
`Effect`/`Terminator` variants.

Existing hand-written lowering in `x86_lifter.py` remains primary. Anything a
rule cannot map soundly or whose opt-in gate (such as `allow_x87`) is disabled
fails closed with `Unimplemented(kind='instruction', ...)`.
"""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from typing import Any

from capstone.x86 import (
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_CS,
    X86_REG_DS,
    X86_REG_ES,
    X86_REG_FS,
    X86_REG_GS,
    X86_REG_SS,
)

from .ir import schema as ir

RULES_PATH = Path(__file__).with_name("ghidra_pcode_rules.json")

_CACHE: dict[str, Any] | None = None

# Exact 80-bit IEEE-754 extended constants (se: u16, sig: u64)
X87_CONSTANTS: dict[str, tuple[int, int]] = {
    "zero": (0x0000, 0x0000000000000000),
    "one": (0x3FFF, 0x8000000000000000),
    "pi": (0x4000, 0xC90FDAA22168C235),
    "l2t": (0x4000, 0xD49A784BCD1B8AFE),
    "l2e": (0x3FFF, 0xB8AA3B295C17F0BC),
    "lg2": (0x3FFD, 0x9A209A84FBCFF799),
    "ln2": (0x3FFE, 0xB17217F7D1CF79AC),
}

# x87 state layout inside Synth.x87_state() (4 KiB RW guest segment):
#   +0x00: CW (u16, default 0x037F)
#   +0x02: SW (u16, default 0x0000)
#   +0x10 + slot*16: m (u64 at +0), se (u16 at +8) for physical slots 0..7
X87_OFF_CW = 0x00
X87_OFF_SW = 0x02
X87_OFF_MXCSR = 0x04
X87_OFF_SLOTS = 0x10
X87_SLOT_STRIDE = 16

STRING_MNEMONICS = frozenset({
    "movsb", "movsw", "movsd", "movsq",
    "stosb", "stosw", "stosd", "stosq",
    "lodsb", "lodsw", "lodsd", "lodsq",
    "cmpsb", "cmpsw", "cmpsd", "cmpsq",
    "scasb", "scasw", "scasd", "scasq",
})


def load_rules() -> dict[str, Any]:
    global _CACHE
    if _CACHE is None:
        raw = json.loads(RULES_PATH.read_text(encoding="utf-8"))
        by_key: dict[str, dict[str, Any]] = {}
        by_mn_pref: dict[tuple[str, str], list[dict[str, Any]]] = {}
        by_mn: dict[str, list[dict[str, Any]]] = {}
        for r in raw["rules"]:
            by_key[r["key"]] = r
            by_mn_pref.setdefault((r["mnemonic"], r["prefix_class"]), []).append(r)
            by_mn.setdefault(r["mnemonic"], []).append(r)
        _CACHE = {
            "meta": {k: v for k, v in raw.items() if k != "rules"},
            "by_key": by_key,
            "by_mn_pref": by_mn_pref,
            "by_mn": by_mn,
        }
    return _CACHE


_CAPSTONE_MNEMONIC_ALIASES = {
    "fcompi": "fcomip",
    "fucompi": "fucomip",
    "loope": "loopz",
    "loopne": "loopnz",
}


def is_string_instruction(ins: Any) -> bool:
    prefixes = [x for x in ins.prefix if x]
    base_mn, _ = _split_capstone_mnemonic(ins.mnemonic, prefixes)
    return _is_string_ins(ins, base_mn)


def _split_capstone_mnemonic(mn: str, prefixes: list[int]) -> tuple[str, str]:
    """Normalize Capstone mnemonic and extract language-neutral prefix_class."""
    low = mn.strip().lower()
    low = _CAPSTONE_MNEMONIC_ALIASES.get(low, low)
    if low.startswith("lock "):
        return low[5:].strip(), "lock"
    if low.startswith(("repe ", "repz ")):
        return low.split(" ", 1)[1].strip(), "rep"
    if low.startswith(("repne ", "repnz ")):
        return low.split(" ", 1)[1].strip(), "repne"
    if low.startswith("rep "):
        return low[4:].strip(), "rep"
    if 0xF0 in prefixes:
        return low, "lock"
    if low in STRING_MNEMONICS:
        if 0xF3 in prefixes:
            return low, "rep"
        if 0xF2 in prefixes:
            return low, "repne"
    return low, "none"


def _is_string_ins(ins: Any, base_mn: str) -> bool:
    if base_mn not in STRING_MNEMONICS:
        return False
    # Disambiguate string `movsd`/`cmpsd` from SSE2 `movsd xmm, ...` / `cmpsd xmm, ...`
    if base_mn in ("movsd", "cmpsd"):
        for op in ins.operands:
            if op.type == X86_OP_REG and ins.reg_name(op.reg).startswith("xmm"):
                return False
    return True


def _operand_matches(op: Any, ins: Any, spec: dict[str, Any]) -> bool:
    kind = spec.get("kind")
    bits = spec.get("bits")
    op_bits = op.size * 8
    if kind == "reg":
        if op.type != X86_OP_REG:
            return False
        if spec.get("fixed") and ins.reg_name(op.reg).lower() != spec["fixed"]:
            return False
        return bits is None or op_bits == bits
    if kind == "rm":
        if op.type not in (X86_OP_REG, X86_OP_MEM):
            return False
        return bits is None or op_bits == bits
    if kind == "mem":
        return op.type == X86_OP_MEM and (bits is None or op_bits == bits)
    if kind == "imm":
        return op.type == X86_OP_IMM
    if kind == "x87":
        return op.type == X86_OP_REG and ins.reg_name(op.reg).startswith("st")
    if kind == "xmm":
        return op.type == X86_OP_REG and ins.reg_name(op.reg).startswith("xmm")
    if kind == "xmm_m":
        if op.type == X86_OP_REG:
            return ins.reg_name(op.reg).startswith("xmm")
        return op.type == X86_OP_MEM
    return False


def lookup_rule(ins: Any) -> tuple[dict[str, Any] | None, str, str]:
    """Look up a Ghidra P-code rule for Capstone `ins` using language-neutral keys."""
    db = load_rules()
    prefixes = [x for x in ins.prefix if x]
    base_mn, pref = _split_capstone_mnemonic(ins.mnemonic, prefixes)
    cands = db["by_mn_pref"].get((base_mn, pref))
    if not cands and pref == "none":
        cands = db["by_mn"].get(base_mn)
    if not cands:
        return None, base_mn, pref

    is_str = _is_string_ins(ins, base_mn)
    if is_str:
        for r in cands:
            if r["encoding_family"] == "string" and r["prefix_class"] == pref:
                return r, base_mn, pref

    # Prefer exact operand-count + operand-kind match
    ops = list(ins.operands)
    for r in cands:
        if is_str and r["encoding_family"] != "string":
            continue
        if not is_str and r["encoding_family"] == "string":
            continue
        rspec = r.get("operands", [])
        if len(rspec) == len(ops) and all(_operand_matches(o, ins, s) for o, s in zip(ops, rspec)):
            return r, base_mn, pref

    # For x87 implicit-operand variants (e.g. `faddp` with 0 ops or `fadd st(0), st(1)`),
    # fall back to the first matching family rule for that mnemonic + prefix.
    for r in cands:
        if r["encoding_family"] == "x87":
            return r, base_mn, pref
    return cands[0], base_mn, pref


def _x87_st_index(ins: Any, op: Any) -> int:
    name = ins.reg_name(op.reg).lower()
    if name == "st":
        return 0
    if name.startswith("st(") and name.endswith(")"):
        return int(name[3:-1])
    raise ValueError(f"not an x87 register: {name}")


def _x87_slot_addr(b: Any, x87_base: int, phys_slot: int) -> tuple[Any, Any]:
    base_off = x87_base + X87_OFF_SLOTS + (phys_slot & 7) * X87_SLOT_STRIDE
    return b.const(base_off, 64), b.const(base_off + 8, 64)


def _x87_read_slot(b: Any, x87_base: int, phys_slot: int) -> tuple[Any, Any]:
    m_addr, se_addr = _x87_slot_addr(b, x87_base, phys_slot)
    m = b.value(64)
    se = b.value(16)
    b.ops.append(ir.Load(m, m_addr))
    b.ops.append(ir.Load(se, se_addr))
    return se, m


def _x87_write_slot(b: Any, x87_base: int, phys_slot: int, se: Any, m: Any) -> None:
    m_addr, se_addr = _x87_slot_addr(b, x87_base, phys_slot)
    b.ops.append(ir.Store(m_addr, m))
    b.ops.append(ir.Store(se_addr, se))


def _x87_read_rm(b: Any, x87_base: int) -> Any:
    cw = b.value(16)
    b.ops.append(ir.Load(cw, b.const(x87_base + X87_OFF_CW, 64)))
    cw32 = b.cast(cw, 32, "zext")
    shifted = b.binary("lshr", cw32, b.const(10, 32), 32)
    masked = b.binary("and", shifted, b.const(3, 32), 32)
    return b.cast(masked, 8, "trunc")


def _lower_x87(
    ins: Any,
    rule: dict[str, Any],
    facts: Any,
    returns: tuple[int, ...],
    *,
    b: Any,
    addr_fn: Any,
    after_store_fn: Any,
    reg_fn: Any,
    go_fn: Any,
    synth: Any,
    err_fn: Any,
    unimpl_cls: type[Exception],
) -> tuple[Any, list[Any], bool, list[Any]]:
    tpl = rule["template"]
    kind = tpl["kind"]
    mn = tpl["x87_op"]
    nxt = ins.address + ins.size
    ops = list(ins.operands)
    x87_base = synth.x87_state()
    top = facts.x87_top
    valid = facts.x87_valid

    def phys(i: int) -> int:
        return (top + i) & 7

    def need_slot(i: int) -> int:
        p = phys(i)
        if not (valid & (1 << p)):
            err_fn(f"x87 stack underflow reading ST({i})")
        return p

    if kind == "nop":
        return (*go_fn(nxt, facts), [])

    if kind == "init":
        b.ops.append(ir.Store(b.const(x87_base + X87_OFF_CW, 64), b.const(0x037F, 16)))
        b.ops.append(ir.Store(b.const(x87_base + X87_OFF_SW, 64), b.const(0, 16)))
        return (*go_fn(nxt, replace(facts, x87_top=0, x87_valid=0), True), [])

    if kind == "stcw":
        if len(ops) != 1 or ops[0].type != X86_OP_MEM or ops[0].size != 2:
            err_fn("fnstcw requires m16")
        cw = b.value(16)
        b.ops.append(ir.Load(cw, b.const(x87_base + X87_OFF_CW, 64)))
        b.ops.append(ir.Store(addr_fn(ops[0]), cw))
        return (*go_fn(nxt, after_store_fn(ops[0], 2), True), [])

    if kind == "ldcw":
        if len(ops) != 1 or ops[0].type != X86_OP_MEM or ops[0].size != 2:
            err_fn("fldcw requires m16")
        cw = b.value(16)
        b.ops.append(ir.Load(cw, addr_fn(ops[0])))
        b.ops.append(ir.Store(b.const(x87_base + X87_OFF_CW, 64), cw))
        return (*go_fn(nxt, facts, True), [])

    if kind == "stsw":
        if len(ops) != 1:
            err_fn("fnstsw requires 1 operand")
        sw = b.value(16)
        b.ops.append(ir.Load(sw, b.const(x87_base + X87_OFF_SW, 64)))
        # Embed current static TOP into bits 11..13
        sw_notop = b.binary("and", sw, b.const(0xC7FF, 16), 16)
        sw_val = b.binary("or", sw_notop, b.const((top & 7) << 11, 16), 16)
        if ops[0].type == X86_OP_REG:
            dst, dw, dl = reg_fn(ops[0])
            if dw != 16:
                err_fn("fnstsw register operand must be AX")
            b.write(dst, sw_val, dl)
            return (*go_fn(nxt, facts.put(dst, w=16, lsb=dl), True), [])
        if ops[0].type == X86_OP_MEM and ops[0].size == 2:
            b.ops.append(ir.Store(addr_fn(ops[0]), sw_val))
            return (*go_fn(nxt, after_store_fn(ops[0], 2), True), [])
        err_fn("unsupported fnstsw operand")

    if kind == "push_const":
        se_c, m_c = X87_CONSTANTS[tpl["const"]]
        new_top = (top - 1) & 7
        _x87_write_slot(b, x87_base, new_top, b.const(se_c, 16), b.const(m_c, 64))
        return (*go_fn(nxt, replace(facts, x87_top=new_top, x87_valid=valid | (1 << new_top)), True), [])

    if kind == "push_load":
        if len(ops) != 1:
            err_fn("fld requires 1 operand")
        op0 = ops[0]
        if op0.type == X86_OP_REG:
            src_slot = need_slot(_x87_st_index(ins, op0))
            se, m = _x87_read_slot(b, x87_base, src_slot)
        elif op0.type == X86_OP_MEM:
            a = addr_fn(op0)
            if op0.size == 4:
                raw = b.value(32)
                b.ops.append(ir.Load(raw, a))
                se, m = b.value(16), b.value(64)
                b.ops.append(ir.F80("from_f32", (se, m), (raw,)))
            elif op0.size == 8:
                raw = b.value(64)
                b.ops.append(ir.Load(raw, a))
                se, m = b.value(16), b.value(64)
                b.ops.append(ir.F80("from_f64", (se, m), (raw,)))
            elif op0.size == 10:
                m = b.value(64)
                se = b.value(16)
                b.ops.append(ir.Load(m, a))
                b.ops.append(ir.Load(se, b.binary("add", a, b.const(8, 64), 64)))
            else:
                err_fn(f"unsupported fld memory width {op0.size}")
        else:
            err_fn("unsupported fld operand")
        new_top = (top - 1) & 7
        _x87_write_slot(b, x87_base, new_top, se, m)
        return (*go_fn(nxt, replace(facts, x87_top=new_top, x87_valid=valid | (1 << new_top)), True), [])

    if kind == "push_iload":
        if len(ops) != 1 or ops[0].type != X86_OP_MEM or ops[0].size not in (2, 4, 8):
            err_fn("fild requires m16/m32/m64")
        bits = ops[0].size * 8
        raw = b.value(bits)
        b.ops.append(ir.Load(raw, addr_fn(ops[0])))
        se, m = b.value(16), b.value(64)
        b.ops.append(ir.F80(f"from_i{bits}", (se, m), (raw,)))
        new_top = (top - 1) & 7
        _x87_write_slot(b, x87_base, new_top, se, m)
        return (*go_fn(nxt, replace(facts, x87_top=new_top, x87_valid=valid | (1 << new_top)), True), [])

    if kind == "store":
        if len(ops) != 1:
            err_fn(f"{mn} requires 1 operand")
        op0 = ops[0]
        src_slot = need_slot(0)
        se, m = _x87_read_slot(b, x87_base, src_slot)
        do_pop = bool(tpl["pop"])
        new_top = (top + 1) & 7 if do_pop else top
        new_valid = (valid & ~(1 << src_slot)) if do_pop else valid
        if op0.type == X86_OP_REG:
            dst_idx = _x87_st_index(ins, op0)
            dst_slot = phys(dst_idx)
            _x87_write_slot(b, x87_base, dst_slot, se, m)
            if not (do_pop and dst_idx == 0):
                new_valid |= 1 << dst_slot
            return (*go_fn(nxt, replace(facts, x87_top=new_top, x87_valid=new_valid), True), [])
        if op0.type == X86_OP_MEM:
            a = addr_fn(op0)
            rm = b.const(3, 8) if tpl.get("trunc") else _x87_read_rm(b, x87_base)
            if tpl["int"]:
                if op0.size not in (2, 4, 8):
                    err_fn(f"{mn} requires m16/m32/m64")
                bits = op0.size * 8
                out_v, exc = b.value(bits), b.value(8)
                b.ops.append(ir.F80(f"to_i{bits}", (out_v, exc), (se, m, rm)))
                b.ops.append(ir.Store(a, out_v))
            elif op0.size == 4:
                out_v, exc = b.value(32), b.value(8)
                b.ops.append(ir.F80("to_f32", (out_v, exc), (se, m, rm)))
                b.ops.append(ir.Store(a, out_v))
            elif op0.size == 8:
                out_v, exc = b.value(64), b.value(8)
                b.ops.append(ir.F80("to_f64", (out_v, exc), (se, m, rm)))
                b.ops.append(ir.Store(a, out_v))
            elif op0.size == 10:
                b.ops.append(ir.Store(a, m))
                b.ops.append(ir.Store(b.binary("add", a, b.const(8, 64), 64), se))
            else:
                err_fn(f"unsupported {mn} width {op0.size}")
            after = after_store_fn(op0, op0.size)
            return (*go_fn(nxt, replace(after, x87_top=new_top, x87_valid=new_valid), True), [])
        err_fn(f"unsupported {mn} operand")

    if kind == "unary":
        s0 = need_slot(0)
        se, m = _x87_read_slot(b, x87_base, s0)
        uop = tpl["op"]
        if uop == "chs":
            se2 = b.binary("xor", se, b.const(0x8000, 16), 16)
            _x87_write_slot(b, x87_base, s0, se2, m)
        elif uop == "abs":
            se2 = b.binary("and", se, b.const(0x7FFF, 16), 16)
            _x87_write_slot(b, x87_base, s0, se2, m)
        elif uop in ("sqrt", "round_to_int"):
            rm = _x87_read_rm(b, x87_base)
            se2, m2, exc = b.value(16), b.value(64), b.value(8)
            b.ops.append(ir.F80(uop, (se2, m2, exc), (se, m, rm)))
            _x87_write_slot(b, x87_base, s0, se2, m2)
        else:
            raise unimpl_cls(f"0x{ins.address:x} {ins.mnemonic}: unsupported x87 unary", kind="instruction", pc=ins.address, text=f"{ins.mnemonic} {ins.op_str}".strip())
        return (*go_fn(nxt, facts, True), [])

    if kind == "fxch":
        idx = _x87_st_index(ins, ops[0]) if len(ops) == 1 else 1
        s0, si = need_slot(0), need_slot(idx)
        se0, m0 = _x87_read_slot(b, x87_base, s0)
        sei, mi = _x87_read_slot(b, x87_base, si)
        _x87_write_slot(b, x87_base, s0, sei, mi)
        _x87_write_slot(b, x87_base, si, se0, m0)
        return (*go_fn(nxt, facts, True), [])

    if kind in ("bin", "ibin"):
        fop = tpl["f80_op"]
        rev = bool(tpl.get("rev", False))
        do_pop = bool(tpl.get("pop", False))
        rm = _x87_read_rm(b, x87_base)
        s0 = need_slot(0)
        dst_slot = s0
        if kind == "ibin":
            if len(ops) != 1 or ops[0].type != X86_OP_MEM or ops[0].size not in (2, 4):
                err_fn(f"{mn} requires m16/m32")
            bits = ops[0].size * 8
            raw = b.value(bits)
            b.ops.append(ir.Load(raw, addr_fn(ops[0])))
            r_se, r_m = b.value(16), b.value(64)
            b.ops.append(ir.F80(f"from_i{bits}", (r_se, r_m), (raw,)))
            l_se, l_m = _x87_read_slot(b, x87_base, s0)
        elif len(ops) == 1 and ops[0].type == X86_OP_MEM:
            a = addr_fn(ops[0])
            if ops[0].size == 4:
                raw = b.value(32)
                b.ops.append(ir.Load(raw, a))
                r_se, r_m = b.value(16), b.value(64)
                b.ops.append(ir.F80("from_f32", (r_se, r_m), (raw,)))
            elif ops[0].size == 8:
                raw = b.value(64)
                b.ops.append(ir.Load(raw, a))
                r_se, r_m = b.value(16), b.value(64)
                b.ops.append(ir.F80("from_f64", (r_se, r_m), (raw,)))
            else:
                err_fn(f"unsupported {mn} memory size {ops[0].size}")
            l_se, l_m = _x87_read_slot(b, x87_base, s0)
        else:
            if len(ops) == 0:
                dst_idx, src_idx = 1, 0
            elif len(ops) == 1:
                idx = _x87_st_index(ins, ops[0])
                dst_idx, src_idx = (idx, 0) if do_pop else (0, idx)
            else:
                dst_idx, src_idx = _x87_st_index(ins, ops[0]), _x87_st_index(ins, ops[1])
            dst_slot = need_slot(dst_idx)
            src_slot = need_slot(src_idx)
            l_se, l_m = _x87_read_slot(b, x87_base, dst_slot)
            r_se, r_m = _x87_read_slot(b, x87_base, src_slot)
        if rev:
            l_se, l_m, r_se, r_m = r_se, r_m, l_se, l_m
        o_se, o_m, exc = b.value(16), b.value(64), b.value(8)
        b.ops.append(ir.F80(fop, (o_se, o_m, exc), (l_se, l_m, r_se, r_m, rm)))
        _x87_write_slot(b, x87_base, dst_slot, o_se, o_m)
        new_top = (top + 1) & 7 if do_pop else top
        new_valid = (valid & ~(1 << s0)) if do_pop else valid
        return (*go_fn(nxt, replace(facts, x87_top=new_top, x87_valid=new_valid), True), [])

    if kind == "cmp":
        s0 = need_slot(0)
        l_se, l_m = _x87_read_slot(b, x87_base, s0)
        if len(ops) == 0:
            r_slot = need_slot(1)
            r_se, r_m = _x87_read_slot(b, x87_base, r_slot)
        elif len(ops) == 1 and ops[0].type == X86_OP_MEM:
            a = addr_fn(ops[0])
            if ops[0].size == 4:
                raw = b.value(32)
                b.ops.append(ir.Load(raw, a))
                r_se, r_m = b.value(16), b.value(64)
                b.ops.append(ir.F80("from_f32", (r_se, r_m), (raw,)))
            elif ops[0].size == 8:
                raw = b.value(64)
                b.ops.append(ir.Load(raw, a))
                r_se, r_m = b.value(16), b.value(64)
                b.ops.append(ir.F80("from_f64", (r_se, r_m), (raw,)))
            else:
                err_fn(f"unsupported {mn} memory size {ops[0].size}")
        else:
            idx = _x87_st_index(ins, ops[-1])
            r_se, r_m = _x87_read_slot(b, x87_base, need_slot(idx))
        # f80_eval('cmp') returns: 0=LT, 1=EQ, 2=GT, 3=UNORDERED
        code = b.value(8)
        b.ops.append(ir.F80("cmp", (code,), (l_se, l_m, r_se, r_m)))
        is_lt = b.value("bool")
        is_eq = b.value("bool")
        is_un = b.value("bool")
        b.ops.append(ir.Alu(b.value(8), "sub", code, b.const(0, 8), (("zero", is_lt),)))
        b.ops.append(ir.Alu(b.value(8), "sub", code, b.const(1, 8), (("zero", is_eq),)))
        b.ops.append(ir.Alu(b.value(8), "sub", code, b.const(3, 8), (("zero", is_un),)))
        # C0/CF = LT | UNORDERED, C2/PF = UNORDERED, C3/ZF = EQ | UNORDERED
        c0_v = b.binary("or", b.select(is_lt, b.const(1, 8), b.const(0, 8)), b.select(is_un, b.const(1, 8), b.const(0, 8)), 8)
        c3_v = b.binary("or", b.select(is_eq, b.const(1, 8), b.const(0, 8)), b.select(is_un, b.const(1, 8), b.const(0, 8)), 8)
        cf_b = b.value("bool")
        zf_b = b.value("bool")
        b.ops.append(ir.Alu(b.value(8), "sub", c0_v, b.const(1, 8), (("zero", cf_b),)))
        b.ops.append(ir.Alu(b.value(8), "sub", c3_v, b.const(1, 8), (("zero", zf_b),)))

        pops = int(tpl.get("pop", 0))
        new_top = (top + pops) & 7
        new_valid = valid
        for k in range(pops):
            new_valid &= ~(1 << ((top + k) & 7))

        if tpl.get("eflags"):
            b.ops.append(ir.WriteFlag("CF", cf_b))
            b.ops.append(ir.WriteFlag("PF", is_un))
            b.ops.append(ir.WriteFlag("ZF", zf_b))
            b.ops.append(ir.WriteFlag("OF", ir.Const(False, "bool")))
            b.ops.append(ir.WriteFlag("SF", ir.Const(False, "bool")))
            b.ops.append(ir.WriteFlag("AF", ir.Const(False, "bool")))
            after = replace(facts, x87_top=new_top, x87_valid=new_valid).with_flags(frozenset(ir.FLAGS))
            return (*go_fn(nxt, after, True), [])

        # Update SW C0 (bit 8), C2 (bit 10), C3 (bit 14)
        sw = b.value(16)
        b.ops.append(ir.Load(sw, b.const(x87_base + X87_OFF_SW, 64)))
        sw = b.binary("and", sw, b.const(0xBAFF, 16), 16)
        sw = b.binary("or", sw, b.select(cf_b, b.const(0x0100, 16), b.const(0, 16)), 16)
        sw = b.binary("or", sw, b.select(is_un, b.const(0x0400, 16), b.const(0, 16)), 16)
        sw = b.binary("or", sw, b.select(zf_b, b.const(0x4000, 16), b.const(0, 16)), 16)
        b.ops.append(ir.Store(b.const(x87_base + X87_OFF_SW, 64), sw))
        return (*go_fn(nxt, replace(facts, x87_top=new_top, x87_valid=new_valid), True), [])

    raise unimpl_cls(
        f"0x{ins.address:x} {ins.mnemonic}: unsupported x87 op",
        kind="instruction", pc=ins.address, text=f"{ins.mnemonic} {ins.op_str}".strip(),
    )


def _lower_string_op(
    ins: Any,
    rule: dict[str, Any],
    facts: Any,
    returns: tuple[int, ...],
    *,
    builder_cls: type[Any],
    synth: Any,
    unimpl_cls: type[Exception],
) -> tuple[Any, list[Any], bool, list[Any]]:
    # Fail closed on non-flat segment overrides (FS/GS/CS/SS)
    prefixes = [x for x in ins.prefix if x]
    if any(p in (0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65) for p in prefixes):
        raise unimpl_cls(
            f"0x{ins.address:x} {ins.mnemonic}: segment override on string op unsupported",
            kind="instruction", pc=ins.address, text=f"{ins.mnemonic} {ins.op_str}".strip(),
        )
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.segment not in (0, X86_REG_DS, X86_REG_ES):
            raise unimpl_cls(
                f"0x{ins.address:x} {ins.mnemonic}: non-flat segment override unsupported",
                kind="instruction", pc=ins.address, text=f"{ins.mnemonic} {ins.op_str}".strip(),
            )

    tpl = rule["template"]
    sop = tpl["string_op"]
    elem_bytes = int(tpl["elem_bytes"])
    bits = elem_bytes * 8
    rep = tpl["repeat"]  # 'none' | 'rep' | 'repne'
    nxt = ins.address + ins.size
    step_c = ir.Const(elem_bytes, 64)

    def emit_step(b: Any) -> Any | None:
        """Emit one element operation (DF=0 forward). Returns ZF bool value for cmps/scas."""
        zf_out = None
        if sop == "movs":
            rsi = b.read("rsi", 64)
            rdi = b.read("rdi", 64)
            val = b.value(bits)
            b.ops.append(ir.Load(val, rsi))
            b.ops.append(ir.Store(rdi, val))
            b.write("rsi", b.binary("add", rsi, step_c, 64))
            b.write("rdi", b.binary("add", rdi, step_c, 64))
        elif sop == "stos":
            rdi = b.read("rdi", 64)
            val = b.read("rax", bits)
            b.ops.append(ir.Store(rdi, val))
            b.write("rdi", b.binary("add", rdi, step_c, 64))
        elif sop == "lods":
            rsi = b.read("rsi", 64)
            val = b.value(bits)
            b.ops.append(ir.Load(val, rsi))
            b.write("rax", val)
            b.write("rsi", b.binary("add", rsi, step_c, 64))
        elif sop == "cmps":
            rsi = b.read("rsi", 64)
            rdi = b.read("rdi", 64)
            lhs = b.value(bits)
            rhs = b.value(bits)
            b.ops.append(ir.Load(lhs, rsi))
            b.ops.append(ir.Load(rhs, rdi))
            b.binary("sub", lhs, rhs, bits, flags=True)
            zf_out = b.value("bool")
            b.ops.append(ir.ReadFlag(zf_out, "ZF"))
            b.write("rsi", b.binary("add", rsi, step_c, 64))
            b.write("rdi", b.binary("add", rdi, step_c, 64))
        elif sop == "scas":
            rdi = b.read("rdi", 64)
            lhs = b.read("rax", bits)
            rhs = b.value(bits)
            b.ops.append(ir.Load(rhs, rdi))
            b.binary("sub", lhs, rhs, bits, flags=True)
            zf_out = b.value("bool")
            b.ops.append(ir.ReadFlag(zf_out, "ZF"))
            b.write("rdi", b.binary("add", rdi, step_c, 64))
        return zf_out

    # Compute post-facts cleanly
    after = facts
    if sop in ("movs", "lods", "cmps"):
        after = after.put("rsi", w=64)
    if sop in ("movs", "stos", "cmps", "scas"):
        after = after.put("rdi", w=64)
    if sop == "lods":
        after = after.put("rax", w=64 if bits == 32 else bits)
    if rep != "none":
        after = after.put("rcx", w=64)
    if sop in ("cmps", "scas"):
        # Note: if rep != 'none' and rcx == 0, flags are unchanged; conservatively require
        # flags defined only on non-zero or when already defined.
        if rep == "none":
            after = after.with_flags(frozenset(ir.FLAGS))
        else:
            after = after.with_flags(facts.flags | frozenset(ir.FLAGS))

    if rep == "none":
        b = builder_cls()
        emit_step(b)
        blk = ir.Block(ir.Key(ins.address, returns), tuple(b.ops), ir.Goto(ir.Key(nxt, returns)))
        return blk, [(nxt, returns, after)], True, []

    if synth is None:
        raise unimpl_cls(
            f"0x{ins.address:x} {ins.mnemonic}: rep string op requires Synth",
            kind="instruction", pc=ins.address, text=f"{ins.mnemonic} {ins.op_str}".strip(),
        )

    # Synthesize 2-block loop: guard at ins.address -> loop body at synth.next() -> nxt
    loop_pc = synth.next()
    loop_key = ir.Key(loop_pc, returns)
    exit_key = ir.Key(nxt, returns)

    b_guard = builder_cls()
    rcx0 = b_guard.read("rcx", 64)
    rcx_zero = b_guard.value("bool")
    b_guard.ops.append(ir.Alu(b_guard.value(64), "sub", rcx0, b_guard.const(0, 64), (("zero", rcx_zero),)))
    guard_blk = ir.Block(ir.Key(ins.address, returns), tuple(b_guard.ops), ir.Branch(rcx_zero, exit_key, loop_key))

    b_body = builder_cls()
    zf_val = emit_step(b_body)
    rcx1 = b_body.binary("sub", b_body.read("rcx", 64), b_body.const(1, 64), 64)
    b_body.write("rcx", rcx1)
    rcx_done = b_body.value("bool")
    b_body.ops.append(ir.Alu(b_body.value(64), "sub", rcx1, b_body.const(0, 64), (("zero", rcx_done),)))
    cont = b_body.boolnot(rcx_done)
    if sop in ("cmps", "scas") and zf_val is not None:
        flag_ok = zf_val if rep == "rep" else b_body.boolnot(zf_val)
        c1 = b_body.select(cont, b_body.const(1, 8), b_body.const(0, 8))
        c2 = b_body.select(flag_ok, b_body.const(1, 8), b_body.const(0, 8))
        both = b_body.binary("and", c1, c2, 8)
        cont2 = b_body.value("bool")
        b_body.ops.append(ir.Alu(b_body.value(8), "sub", both, b_body.const(1, 8), (("zero", cont2),)))
        cont = cont2
    body_blk = ir.Block(loop_key, tuple(b_body.ops), ir.Branch(cont, loop_key, exit_key))
    return guard_blk, [(nxt, returns, after)], True, [(body_blk, [])]




def _bit_is_set(b: Any, val: Any, bit_idx: int, width: int) -> Any:
    z = b.value("bool")
    b.ops.append(ir.Alu(b.value(width), "and", val, b.const(1 << bit_idx, width), (("zero", z),)))
    return b.boolnot(z)


def _lower_tier1_flags(
    ins: Any,
    op_name: str,
    facts: Any,
    *,
    b: Any,
    go_fn: Any,
    err_fn: Any,
) -> tuple[Any, list[Any], bool]:
    nxt = ins.address + ins.size
    if op_name == "clc":
        b.ops.append(ir.WriteFlag("CF", ir.Const(False, "bool")))
        return go_fn(nxt, facts.with_flags(facts.flags | {"CF"}), False)
    if op_name == "stc":
        b.ops.append(ir.WriteFlag("CF", ir.Const(True, "bool")))
        return go_fn(nxt, facts.with_flags(facts.flags | {"CF"}), False)
    if op_name == "cmc":
        if "CF" not in facts.flags:
            err_fn("cmc reads undefined CF")
        cf = b.value("bool")
        b.ops.append(ir.ReadFlag(cf, "CF"))
        b.ops.append(ir.WriteFlag("CF", b.boolnot(cf)))
        return go_fn(nxt, facts.with_flags(facts.flags), False)
    if op_name == "sahf":
        if not facts.has("rax", 8, 8):
            err_fn("sahf reads undefined AH")
        ah = b.read("rax", 8, 8)
        for fl, bit in (("CF", 0), ("PF", 2), ("AF", 4), ("ZF", 6), ("SF", 7)):
            b.ops.append(ir.WriteFlag(fl, _bit_is_set(b, ah, bit, 8)))
        return go_fn(nxt, facts.with_flags(facts.flags | {"CF", "PF", "AF", "ZF", "SF"}), False)
    if op_name == "lahf":
        res = b.const(0x02, 8)  # bit 1 is always 1
        for fl, bit in (("CF", 0), ("PF", 2), ("AF", 4), ("ZF", 6), ("SF", 7)):
            if fl in facts.flags:
                fv = b.value("bool")
                b.ops.append(ir.ReadFlag(fv, fl))
                res = b.binary("or", res, b.select(fv, b.const(1 << bit, 8), b.const(0, 8)), 8)
        b.write("rax", res, 8)
        return go_fn(nxt, facts.put("rax", w=8, lsb=8), False)
    if op_name == "pushfq":
        res = b.const(0x0202, 64)  # bit 1 (reserved=1) + IF(9)=1
        for fl, bit in (("CF", 0), ("PF", 2), ("AF", 4), ("ZF", 6), ("SF", 7), ("OF", 11)):
            if fl in facts.flags:
                fv = b.value("bool")
                b.ops.append(ir.ReadFlag(fv, fl))
                res = b.binary("or", res, b.select(fv, b.const(1 << bit, 64), b.const(0, 64)), 64)
        b.ops.append(ir.Push64("rsp", res))
        return go_fn(nxt, facts.push_value(None), True)
    if op_name == "popfq":
        v = b.value(64)
        b.ops.append(ir.Pop64(v, "rsp"))
        for fl, bit in (("CF", 0), ("PF", 2), ("AF", 4), ("ZF", 6), ("SF", 7), ("OF", 11)):
            b.ops.append(ir.WriteFlag(fl, _bit_is_set(b, v, bit, 64)))
        return go_fn(nxt, facts.shift_stack(8).with_flags(frozenset(ir.FLAGS)), True)
    err_fn(f"unsupported tier1 flag op {op_name}")


def _lower_tier1_rot_carry(
    ins: Any,
    op_name: str,
    facts: Any,
    *,
    b: Any,
    reg_fn: Any,
    read_fn: Any,
    addr_fn: Any,
    after_store_fn: Any,
    go_fn: Any,
    err_fn: Any,
) -> tuple[Any, list[Any], bool]:
    if "CF" not in facts.flags:
        err_fn(f"{op_name} reads undefined CF")
    ops = list(ins.operands)
    if len(ops) != 2:
        err_fn(f"{op_name} requires 2 operands")
    nxt = ins.address + ins.size
    is_mem = ops[0].type == X86_OP_MEM
    if is_mem:
        w = ops[0].size * 8
        a = addr_fn(ops[0])
        val = b.value(w)
        b.ops.append(ir.Load(val, a))
        dst = None
        dl = 0
    else:
        dst, w, dl = reg_fn(ops[0])
        val, _ = read_fn(ops[0], w)
    if w not in (8, 16, 32, 64):
        err_fn(f"unsupported {op_name} width {w}")

    cf_in = b.value("bool")
    b.ops.append(ir.ReadFlag(cf_in, "CF"))
    cf64 = b.select(cf_in, b.const(1, 64), b.const(0, 64))
    val64 = b.cast(val, 64, "zext") if w < 64 else val
    c_mask = 63 if w == 64 else 31

    if ops[1].type == X86_OP_IMM:
        raw_c = ops[1].imm & c_mask
        r = raw_c % (w + 1)
        if r == 0:
            if raw_c > 1:
                b.ops.append(ir.WriteFlag("OF", None))
                return go_fn(nxt, facts.with_flags(facts.flags - {"OF"}), is_mem)
            return go_fn(nxt, facts, is_mem)
        if w < 64:
            ring = b.binary("or", val64, b.binary("shl", cf64, b.const(w, 64), 64), 64)
            if op_name == "rcl":
                rot = b.binary("or", b.binary("shl", ring, b.const(r, 64), 64), b.binary("lshr", ring, b.const(w + 1 - r, 64), 64), 64)
                cf_bit = b.binary("and", b.binary("lshr", ring, b.const(w - r, 64), 64), b.const(1, 64), 64)
            else:
                rot = b.binary("or", b.binary("lshr", ring, b.const(r, 64), 64), b.binary("shl", ring, b.const(w + 1 - r, 64), 64), 64)
                cf_bit = b.binary("and", b.binary("lshr", ring, b.const(r - 1, 64), 64), b.const(1, 64), 64)
            new_val = b.cast(rot, w, "trunc")
        else:
            if op_name == "rcl":
                hi = b.binary("shl", val64, b.const(r, 64), 64) if r < 64 else b.const(0, 64)
                cf_p = b.binary("shl", cf64, b.const(r - 1, 64), 64)
                lo = b.binary("lshr", val64, b.const(65 - r, 64), 64) if r >= 2 else b.const(0, 64)
                new_val = b.binary("or", b.binary("or", hi, cf_p, 64), lo, 64)
                cf_bit = b.binary("and", b.binary("lshr", val64, b.const(64 - r, 64), 64), b.const(1, 64), 64)
            else:
                lo = b.binary("lshr", val64, b.const(r, 64), 64) if r < 64 else b.const(0, 64)
                cf_p = b.binary("shl", cf64, b.const(64 - r, 64), 64)
                hi = b.binary("shl", val64, b.const(65 - r, 64), 64) if r >= 2 else b.const(0, 64)
                new_val = b.binary("or", b.binary("or", lo, cf_p, 64), hi, 64)
                cf_bit = b.binary("and", b.binary("lshr", val64, b.const(r - 1, 64), 64), b.const(1, 64), 64)
        new_cf = _bit_is_set(b, cf_bit, 0, 64)
        b.ops.append(ir.WriteFlag("CF", new_cf))
        if raw_c == 1:
            if op_name == "rcl":
                msb = _bit_is_set(b, new_val, w - 1, w)
                of_v = b.select(msb, b.boolnot(new_cf), new_cf)
            else:
                msb_old = _bit_is_set(b, val, w - 1, w)
                of_v = b.select(msb_old, b.boolnot(cf_in), cf_in)
            b.ops.append(ir.WriteFlag("OF", of_v))
            out_flags = facts.flags | {"CF", "OF"}
        else:
            b.ops.append(ir.WriteFlag("OF", None))
            out_flags = (facts.flags | {"CF"}) - {"OF"}
    else:
        # Dynamic CL count (branchless exact SSA)
        cl_val, _ = read_fn(ops[1], 8)
        raw_c = b.binary("and", b.cast(cl_val, 64, "zext"), b.const(c_mask, 64), 64)
        if w < 64:
            r = b.value(64)
            b.ops.append(ir.Div(r, raw_c, b.const(0, 64), b.const(w + 1, 64), signed=False, remainder=True))
            r_zero = b.value("bool")
            b.ops.append(ir.Alu(b.value(64), "sub", r, b.const(0, 64), (("zero", r_zero),)))
            ring = b.binary("or", val64, b.binary("shl", cf64, b.const(w, 64), 64), 64)
            inv_r = b.binary("sub", b.const(w + 1, 64), r, 64)
            if op_name == "rcl":
                rot = b.binary("or", b.binary("shl", ring, r, 64), b.binary("lshr", ring, inv_r, 64), 64)
                cf_sh = b.select(r_zero, b.const(0, 64), b.binary("sub", b.const(w, 64), r, 64))
            else:
                rot = b.binary("or", b.binary("lshr", ring, r, 64), b.binary("shl", ring, inv_r, 64), 64)
                cf_sh = b.select(r_zero, b.const(0, 64), b.binary("sub", r, b.const(1, 64), 64))
            new_val64 = b.select(r_zero, val64, rot)
            new_val = b.cast(new_val64, w, "trunc")
            cf_bit = b.select(r_zero, cf64, b.binary("and", b.binary("lshr", ring, cf_sh, 64), b.const(1, 64), 64))
        else:
            r = raw_c  # 0..63 < 65
            r_zero = b.value("bool")
            r_one = b.value("bool")
            b.ops.append(ir.Alu(b.value(64), "sub", r, b.const(0, 64), (("zero", r_zero),)))
            b.ops.append(ir.Alu(b.value(64), "sub", r, b.const(1, 64), (("zero", r_one),)))
            le_one = b.select(r_zero, ir.Const(True, "bool"), r_one)
            r_m1 = b.select(r_zero, b.const(0, 64), b.binary("sub", r, b.const(1, 64), 64))
            c64_mr = b.select(r_zero, b.const(0, 64), b.binary("sub", b.const(64, 64), r, 64))
            c65_mr = b.select(le_one, b.const(0, 64), b.binary("sub", b.const(65, 64), r, 64))
            if op_name == "rcl":
                hi = b.binary("shl", val64, r, 64)
                cf_p = b.binary("shl", cf64, r_m1, 64)
                lo = b.select(le_one, b.const(0, 64), b.binary("lshr", val64, c65_mr, 64))
                rot = b.binary("or", b.binary("or", hi, cf_p, 64), lo, 64)
                cf_bit = b.select(r_zero, cf64, b.binary("and", b.binary("lshr", val64, c64_mr, 64), b.const(1, 64), 64))
            else:
                lo = b.binary("lshr", val64, r, 64)
                cf_p = b.binary("shl", cf64, c64_mr, 64)
                hi = b.select(le_one, b.const(0, 64), b.binary("shl", val64, c65_mr, 64))
                rot = b.binary("or", b.binary("or", lo, cf_p, 64), hi, 64)
                cf_bit = b.select(r_zero, cf64, b.binary("and", b.binary("lshr", val64, r_m1, 64), b.const(1, 64), 64))
            new_val = b.select(r_zero, val64, rot)
        b.ops.append(ir.WriteFlag("CF", _bit_is_set(b, cf_bit, 0, 64)))
        b.ops.append(ir.WriteFlag("OF", None))
        out_flags = (facts.flags | {"CF"}) - {"OF"}

    if is_mem:
        b.ops.append(ir.Store(a, new_val))
        after = after_store_fn(ops[0], w // 8).with_flags(out_flags)
        return go_fn(nxt, after, True)
    b.write(dst, new_val, dl)
    return go_fn(nxt, facts.put(dst, w=w, lsb=dl).with_flags(out_flags), False)


def _lower_tier1_cmpxchg_wide(
    ins: Any,
    width_bytes: int,
    facts: Any,
    *,
    b: Any,
    addr_fn: Any,
    after_store_fn: Any,
    go_fn: Any,
    err_fn: Any,
) -> tuple[Any, list[Any], bool]:
    ops = list(ins.operands)
    if len(ops) != 1 or ops[0].type != X86_OP_MEM:
        err_fn("cmpxchg8b/16b requires memory operand")
    nxt = ins.address + ins.size
    hw = 64 if width_bytes == 16 else 32
    step = hw // 8
    a = addr_fn(ops[0])
    a_hi = b.binary("add", a, b.const(step, 64), 64)
    mem_lo = b.value(hw)
    mem_hi = b.value(hw)
    b.ops.append(ir.Load(mem_lo, a))
    b.ops.append(ir.Load(mem_hi, a_hi))
    exp_lo = b.read("rax", hw)
    exp_hi = b.read("rdx", hw)
    rep_lo = b.read("rbx", hw)
    rep_hi = b.read("rcx", hw)
    eq_lo = b.value("bool")
    eq_hi = b.value("bool")
    b.ops.append(ir.Alu(b.value(hw), "sub", mem_lo, exp_lo, (("zero", eq_lo),)))
    b.ops.append(ir.Alu(b.value(hw), "sub", mem_hi, exp_hi, (("zero", eq_hi),)))
    eq = b.select(eq_lo, eq_hi, ir.Const(False, "bool"))
    b.ops.append(ir.Store(a, b.select(eq, rep_lo, mem_lo)))
    b.ops.append(ir.Store(a_hi, b.select(eq, rep_hi, mem_hi)))
    b.write("rax", b.select(eq, exp_lo, mem_lo))
    b.write("rdx", b.select(eq, exp_hi, mem_hi))
    b.ops.append(ir.WriteFlag("ZF", eq))
    after = after_store_fn(ops[0], width_bytes).put("rax", w=64).put("rdx", w=64).with_flags(facts.flags | {"ZF"})
    return go_fn(nxt, after, True)


def _lower_tier1_loop_branch(
    ins: Any,
    op_name: str,
    facts: Any,
    returns: tuple[int, ...],
    *,
    b: Any,
    err_fn: Any,
) -> tuple[Any, list[Any], bool]:
    ops = list(ins.operands)
    if len(ops) != 1 or ops[0].type != X86_OP_IMM:
        err_fn(f"{op_name} requires rel8 immediate target")
    dst = ops[0].imm & ((1 << 64) - 1)
    nxt = (ins.address + ins.size) & ((1 << 64) - 1)
    if op_name in ("jrcxz", "jecxz"):
        w = 64 if op_name == "jrcxz" else 32
        rcx = b.read("rcx", w)
        is_zero = b.value("bool")
        b.ops.append(ir.Alu(b.value(w), "sub", rcx, b.const(0, w), (("zero", is_zero),)))
        blk = ir.Block(ir.Key(ins.address, returns), tuple(b.ops), ir.Branch(is_zero, ir.Key(dst, returns), ir.Key(nxt, returns)))
        return blk, [(dst, returns, facts), (nxt, returns, facts)], False
    # loop / loopz / loopnz
    rcx1 = b.binary("sub", b.read("rcx", 64), b.const(1, 64), 64)
    b.write("rcx", rcx1)
    is_zero = b.value("bool")
    b.ops.append(ir.Alu(b.value(64), "sub", rcx1, b.const(0, 64), (("zero", is_zero),)))
    cond = b.boolnot(is_zero)
    if op_name in ("loopz", "loopnz"):
        if "ZF" not in facts.flags:
            err_fn(f"{op_name} reads undefined ZF")
        zf = b.value("bool")
        b.ops.append(ir.ReadFlag(zf, "ZF"))
        zf_ok = zf if op_name == "loopz" else b.boolnot(zf)
        cond = b.select(cond, zf_ok, ir.Const(False, "bool"))
    after = facts.put("rcx", w=64)
    blk = ir.Block(ir.Key(ins.address, returns), tuple(b.ops), ir.Branch(cond, ir.Key(dst, returns), ir.Key(nxt, returns)))
    return blk, [(dst, returns, after), (nxt, returns, after)], False


def _lower_tier1_cpuid(
    ins: Any,
    op_name: str,
    facts: Any,
    *,
    b: Any,
    go_fn: Any,
) -> tuple[Any, list[Any], bool]:
    nxt = ins.address + ins.size
    if op_name == "xgetbv":
        # Advertise x87 + SSE enabled (XCR0 = 0x3); AVX bit 2 = 0 so CRT stays on SSE4.2
        b.write("rax", b.const(0x3, 32))
        b.write("rdx", b.const(0x0, 32))
        after = facts.put("rax", w=64).put("rdx", w=64)
        return go_fn(nxt, after, False)
    # Deterministic virtual SSE4.2-capped CPUID (no AVX/AVX2/FMA/AVX-512 advertised)
    leaf = b.read("rax", 32)
    is_l0 = b.value("bool")
    is_l1 = b.value("bool")
    is_ext0 = b.value("bool")
    is_ext1 = b.value("bool")
    b.ops.append(ir.Alu(b.value(32), "sub", leaf, b.const(0, 32), (("zero", is_l0),)))
    b.ops.append(ir.Alu(b.value(32), "sub", leaf, b.const(1, 32), (("zero", is_l1),)))
    b.ops.append(ir.Alu(b.value(32), "sub", leaf, b.const(0x80000000, 32), (("zero", is_ext0),)))
    b.ops.append(ir.Alu(b.value(32), "sub", leaf, b.const(0x80000001, 32), (("zero", is_ext1),)))

    def pick(v0: int, v1: int, ve0: int, ve1: int) -> Any:
        out = b.const(0, 32)
        out = b.select(is_ext1, b.const(ve1, 32), out)
        out = b.select(is_ext0, b.const(ve0, 32), out)
        out = b.select(is_l1, b.const(v1, 32), out)
        out = b.select(is_l0, b.const(v0, 32), out)
        return out

    # Leaf 0: max_leaf=1, "GenuineIntel"
    # Leaf 1: Comet Lake family/model, ECX=SSE3|SSSE3|CX16|SSE4.1|SSE4.2|POPCNT (0x00982201), EDX=FPU..SSE2 (0x078BFBFF)
    # Leaf 0x80000000: max_ext=0x80000001
    # Leaf 0x80000001: ECX=LAHF_LM (0x1), EDX=SYSCALL|NX|LM (0x20100800)
    b.write("rax", pick(1, 0x000A0653, 0x80000001, 0))
    b.write("rbx", pick(0x756E6547, 0x00010800, 0, 0))
    b.write("rcx", pick(0x6C65746E, 0x00982201, 0, 0x00000001))
    b.write("rdx", pick(0x49656E69, 0x078BFBFF, 0, 0x20100800))
    after = facts.put("rax", w=64).put("rbx", w=64).put("rcx", w=64).put("rdx", w=64)
    return go_fn(nxt, after, False)


def try_lower_string_multi(
    ins: Any,
    facts: Any,
    returns: tuple[int, ...],
    *,
    builder_cls: type[Any],
    synth: Any,
    unimpl_cls: type[Exception],
) -> tuple[Any, list[Any], bool, list[Any]] | None:
    """Lower string ops (`movs/stos/lods/cmps/scas`, with or without `rep/repe/repne`)."""
    if not is_string_instruction(ins):
        return None
    rule, _base_mn, _pref = lookup_rule(ins)
    if rule is None or rule["status"] != "admitted":
        raise unimpl_cls(
            f"0x{ins.address:x} {ins.mnemonic} {ins.op_str}: string op unsupported",
            kind="instruction",
            pc=ins.address,
            text=f"{ins.mnemonic} {ins.op_str}".strip(),
        )
    return _lower_string_op(
        ins, rule, facts, returns,
        builder_cls=builder_cls,
        synth=synth,
        unimpl_cls=unimpl_cls,
    )


def try_lower_pcode_rule(
    ins: Any,
    facts: Any,
    returns: tuple[int, ...],
    *,
    b: Any,
    allow_vector: bool,
    allow_linux_runtime: bool,
    allow_x87: bool,
    synth: Any,
    popcount64_fn: Any,
    reg_fn: Any,
    read_fn: Any,
    addr_fn: Any,
    after_store_fn: Any,
    go_fn: Any,
    err_fn: Any,
    unimpl_cls: type[Exception],
) -> tuple[Any, list[Any], bool] | None:
    """Fallback lowering hook inside `lower()` driven by `ghidra_pcode_rules.json`."""
    rule, _base_mn, _pref = lookup_rule(ins)
    if rule is None:
        return None
    if rule["status"] == "unimplemented":
        raise unimpl_cls(
            f"0x{ins.address:x} {ins.mnemonic} {ins.op_str}: {rule.get('reason', 'unimplemented')}",
            kind="instruction",
            pc=ins.address,
            text=f"{ins.mnemonic} {ins.op_str}".strip(),
        )
    gate = rule.get("opt_in_gate")
    if gate == "allow_x87" and not allow_x87:
        raise unimpl_cls(
            f"0x{ins.address:x} {ins.mnemonic} {ins.op_str}: x87 opt-in disabled",
            kind="instruction",
            pc=ins.address,
            text=f"{ins.mnemonic} {ins.op_str}".strip(),
        )
    if gate == "allow_vector" and not allow_vector:
        raise unimpl_cls(
            f"0x{ins.address:x} {ins.mnemonic} {ins.op_str}: vector opt-in disabled",
            kind="instruction",
            pc=ins.address,
            text=f"{ins.mnemonic} {ins.op_str}".strip(),
        )
    if gate == "allow_linux_runtime" and not allow_linux_runtime:
        raise unimpl_cls(
            f"0x{ins.address:x} {ins.mnemonic} {ins.op_str}: linux runtime opt-in disabled",
            kind="instruction",
            pc=ins.address,
            text=f"{ins.mnemonic} {ins.op_str}".strip(),
        )

    tpl = rule.get("template") or {}
    fam = tpl.get("family")
    nxt = ins.address + ins.size

    if fam == "popcnt":
        ops = list(ins.operands)
        if len(ops) != 2 or ops[0].type != X86_OP_REG:
            err_fn("popcnt requires reg, r/m")
        dst, dw, dl = reg_fn(ops[0])
        if dw not in (16, 32, 64):
            err_fn("popcnt requires 16/32/64-bit operand")
        src, _ = read_fn(ops[1], dw)
        mem = ops[1].type == X86_OP_MEM
        # ZF = (src == 0); CF=OF=SF=AF=PF=0
        zf = b.value("bool")
        b.ops.append(ir.Alu(b.value(dw), "and", src, src, (("zero", zf),)))
        src64 = b.cast(src, 64, "zext")
        cnt64 = popcount64_fn(b, src64)
        cnt = b.cast(cnt64, dw, "trunc")
        b.write(dst, cnt, dl)
        b.ops.append(ir.WriteFlag("ZF", zf))
        for fl in ("CF", "OF", "SF", "AF", "PF"):
            b.ops.append(ir.WriteFlag(fl, ir.Const(False, "bool")))
        after = facts.put(dst, w=dw, lsb=dl).with_flags(frozenset(ir.FLAGS))
        return go_fn(nxt, after, mem)

    if fam == "x87":
        if synth is None:
            raise unimpl_cls(
                f"0x{ins.address:x} {ins.mnemonic}: x87 lowering requires Synth",
                kind="instruction", pc=ins.address, text=f"{ins.mnemonic} {ins.op_str}".strip(),
            )
        blk, edges, mem, _extras = _lower_x87(
            ins, rule, facts, returns,
            b=b,
            addr_fn=addr_fn,
            after_store_fn=after_store_fn,
            reg_fn=reg_fn,
            go_fn=go_fn,
            synth=synth,
            err_fn=err_fn,
            unimpl_cls=unimpl_cls,
        )
        return blk, edges, mem

    if fam == "lock_rmw":
        # Lock-prefixed memory ALU fallback (add/sub/and/or/xor/inc/dec/neg/not)
        alu_op = tpl["alu_op"]
        ops = list(ins.operands)
        if not ops or ops[0].type != X86_OP_MEM:
            err_fn("lock ALU requires memory destination")
        w = ops[0].size * 8
        if w not in (8, 16, 32, 64):
            err_fn("invalid lock ALU operand width")
        a = addr_fn(ops[0])
        cur = b.value(w)
        b.ops.append(ir.Load(cur, a))
        if alu_op in ("add", "sub", "and", "or", "xor"):
            if len(ops) != 2:
                err_fn(f"lock {alu_op} requires 2 operands")
            rhs, _ = read_fn(ops[1], w)
            res = b.binary(alu_op, cur, rhs, w, flags=True)
            fl = frozenset(ir.FLAGS) if alu_op in ("add", "sub") else (frozenset(ir.FLAGS) - {"AF"})
        elif alu_op in ("inc", "dec"):
            res = b.binary("add" if alu_op == "inc" else "sub", cur, b.const(1, w), w, flags=True, preserve_cf=True)
            fl = (frozenset(ir.FLAGS) - {"CF"}) | (facts.flags & {"CF"})
        elif alu_op == "neg":
            res = b.binary("sub", b.const(0, w), cur, w, flags=True)
            fl = frozenset(ir.FLAGS)
        elif alu_op == "not":
            res = b.binary("xor", cur, b.const(ir.mask(w), w), w, flags=False)
            fl = facts.flags
        else:
            return None
        b.ops.append(ir.Store(a, res))
        after = after_store_fn(ops[0], w // 8).with_flags(fl)
        return go_fn(nxt, after, True)

    if fam == "tier1_flags":
        return _lower_tier1_flags(ins, tpl["op"], facts, b=b, go_fn=go_fn, err_fn=err_fn)

    if fam == "tier1_rot_carry":
        return _lower_tier1_rot_carry(
            ins, tpl["op"], facts,
            b=b, reg_fn=reg_fn, read_fn=read_fn, addr_fn=addr_fn,
            after_store_fn=after_store_fn, go_fn=go_fn, err_fn=err_fn,
        )

    if fam == "tier1_cmpxchg_wide":
        return _lower_tier1_cmpxchg_wide(
            ins, int(tpl["bytes"]), facts,
            b=b, addr_fn=addr_fn, after_store_fn=after_store_fn, go_fn=go_fn, err_fn=err_fn,
        )

    if fam == "tier1_loop_branch":
        return _lower_tier1_loop_branch(ins, tpl["op"], facts, returns, b=b, err_fn=err_fn)

    if fam == "tier1_fence_hint":
        return go_fn(nxt, facts, False)

    if fam == "tier1_nt_store":
        ops = list(ins.operands)
        if len(ops) != 2 or ops[0].type != X86_OP_MEM:
            err_fn(f"{tpl['op']} requires m, reg")
        a = addr_fn(ops[0])
        if tpl.get("vector"):
            if ops[1].type != X86_OP_REG or not ins.reg_name(ops[1].reg).startswith("xmm"):
                err_fn(f"{tpl['op']} requires xmm source")
            v = b.vread(ins.reg_name(ops[1].reg))
            b.ops.append(ir.VStore(a, v, 16))
            return go_fn(nxt, after_store_fn(ops[0], 16), True)
        w = ops[0].size * 8
        if w not in (32, 64):
            err_fn("movnti requires m32/m64")
        v, _ = read_fn(ops[1], w)
        b.ops.append(ir.Store(a, v))
        return go_fn(nxt, after_store_fn(ops[0], w // 8), True)

    if fam == "tier1_mxcsr":
        if synth is None:
            raise unimpl_cls(
                f"0x{ins.address:x} {ins.mnemonic}: mxcsr lowering requires Synth",
                kind="instruction", pc=ins.address, text=f"{ins.mnemonic} {ins.op_str}".strip(),
            )
        ops = list(ins.operands)
        if len(ops) != 1 or ops[0].type != X86_OP_MEM or ops[0].size != 4:
            err_fn(f"{tpl['op']} requires m32")
        x87_base = synth.x87_state()
        mx_addr = b.const(x87_base + X87_OFF_MXCSR, 64)
        a = addr_fn(ops[0])
        if tpl["op"] == "ldmxcsr":
            val = b.value(32)
            b.ops.append(ir.Load(val, a))
            b.ops.append(ir.Store(mx_addr, val))
            return go_fn(nxt, facts, True)
        val = b.value(32)
        b.ops.append(ir.Load(val, mx_addr))
        b.ops.append(ir.Store(a, val))
        return go_fn(nxt, after_store_fn(ops[0], 4), True)

    if fam == "tier1_cpuid":
        return _lower_tier1_cpuid(ins, tpl["op"], facts, b=b, go_fn=go_fn)

    return None
