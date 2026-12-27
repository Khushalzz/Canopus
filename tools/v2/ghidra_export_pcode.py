#!/usr/bin/env python3
"""Offline headless exporter for Ghidra x86-64 SLEIGH P-code instruction prototypes.

Reads an official compiled Ghidra `x86-64.sla` specification (`x86:LE:64:default`)
and exports structured, language-neutral instruction prototypes (constructors) and
their ordered P-code templates to JSON. Excludes VEX/EVEX/XOP/AVX/FMA forms in
Phase 1 and records exact counts and provenance metadata.

No Ghidra runtime dependency is introduced into Chimera; this script runs offline
only to regenerate the checked-in P-code export / rule tables.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

DEFAULT_GHIDRA_VERSION = "11.0.3_PUBLIC_20240410"
DEFAULT_GHIDRA_ZIP_SHA256 = "2462a2d0ab11e30f9e907cd3b4aa6b48dd2642f325617e3d922c28e752be6761"
LANGUAGE_ID = "x86:LE:64:default"

AVX_SOURCE_FILES = frozenset({
    "avx.sinc",
    "avx_manual.sinc",
    "avx2.sinc",
    "avx2_manual.sinc",
    "fma.sinc",
})

# Map Ghidra SLEIGH operand symbol names to language-neutral (kind, bits) descriptors.
_OPERAND_PATTERNS: list[tuple[re.Pattern[str], str, int | None]] = [
    (re.compile(r"^(Reg8|reg8|R8|r8|Reg8_.*)$"), "reg", 8),
    (re.compile(r"^(Reg16|reg16|R16|r16)$"), "reg", 16),
    (re.compile(r"^(Reg32|reg32|R32|r32)$"), "reg", 32),
    (re.compile(r"^(Reg64|reg64|R64|r64)$"), "reg", 64),
    (re.compile(r"^(XmmReg|xmm|XmmReg1|XmmReg2)$"), "xmm", 128),
    (re.compile(r"^(YmmReg|ymm)"), "ymm", 256),
    (re.compile(r"^(mmxreg|mmx|MmxReg)"), "mmx", 64),
    (re.compile(r"^(freg|ST|st|fpu)"), "x87", 80),
    (re.compile(r"^(Sreg|sreg|seg)"), "sreg", 16),
    (re.compile(r"^(rm8|Rm8|r_m8)$"), "rm", 8),
    (re.compile(r"^(rm16|Rm16|r_m16)$"), "rm", 16),
    (re.compile(r"^(rm32|Rm32|r_m32)$"), "rm", 32),
    (re.compile(r"^(rm64|Rm64|r_m64)$"), "rm", 64),
    (re.compile(r"^(m8|spec_m8|Mem8|eseDI1|dseSI1|moffs8)$"), "mem", 8),
    (re.compile(r"^(m16|spec_m16|Mem16|eseDI2|dseSI2|moffs16)$"), "mem", 16),
    (re.compile(r"^(m32|spec_m32|Mem32|eseDI4|dseSI4|moffs32)$"), "mem", 32),
    (re.compile(r"^(m64|spec_m64|Mem64|eseDI8|dseSI8|moffs64)$"), "mem", 64),
    (re.compile(r"^(m80|spec_m80|Mem80)$"), "mem", 80),
    (re.compile(r"^(m128|spec_m128|Mem128|XmmReg_m128|m128_.*)$"), "xmm_m", 128),
    (re.compile(r"^(XmmReg1_m32|XmmReg2_m32|m32_.*)$"), "xmm_m", 32),
    (re.compile(r"^(XmmReg1_m64|XmmReg2_m64|m64_.*)$"), "xmm_m", 64),
    (re.compile(r"^(m256|YmmReg_m256)"), "ymm_m", 256),
    (re.compile(r"^(imm8|simm8|rel8|uimm8|i8)$"), "imm", 8),
    (re.compile(r"^(imm16|simm16|rel16|uimm16|i16)$"), "imm", 16),
    (re.compile(r"^(imm32|simm32|rel32|uimm32|i32)$"), "imm", 32),
    (re.compile(r"^(imm64|simm64|rel64|uimm64|i64)$"), "imm", 64),
    (re.compile(r"^(simm8_16)$"), "imm", 16),
    (re.compile(r"^(simm8_32)$"), "imm", 32),
    (re.compile(r"^(simm8_64)$"), "imm", 64),
    (re.compile(r"^(simm32_64)$"), "imm", 64),
    (re.compile(r"^(RAX|EAX|AX|AL|RCX|ECX|CX|CL|RDX|EDX|DX|DL|RBX|EBX|BX|BL)$"), "fixed_reg", None),
]

_FIXED_REG_BITS = {
    "AL": 8, "CL": 8, "DL": 8, "BL": 8, "AH": 8, "CH": 8, "DH": 8, "BH": 8,
    "AX": 16, "CX": 16, "DX": 16, "BX": 16, "SP": 16, "BP": 16, "SI": 16, "DI": 16,
    "EAX": 32, "ECX": 32, "EDX": 32, "EBX": 32, "ESP": 32, "EBP": 32, "ESI": 32, "EDI": 32,
    "RAX": 64, "RCX": 64, "RDX": 64, "RBX": 64, "RSP": 64, "RBP": 64, "RSI": 64, "RDI": 64,
}


def _classify_operand(name: str) -> dict[str, object] | None:
    if name in ("rep", "repe", "repne", "reptail", "repetail", "repnetail", "repz", "repnz", "lock", "check_lock", "check_rep") or name.startswith("check_") or name.endswith(("_dest", "tail")):
        return None
    up = name.upper()
    if up in _FIXED_REG_BITS:
        return {"kind": "reg", "bits": _FIXED_REG_BITS[up], "fixed": up.lower()}
    for pat, kind, bits in _OPERAND_PATTERNS:
        if pat.match(name):
            return {"kind": kind, "bits": bits, "sym": name}
    # Heuristic fallback from trailing bit-width digits in SLEIGH symbol name
    m = re.search(r"(8|16|32|64|80|128|256)$", name)
    bits = int(m.group(1)) if m else None
    low = name.lower()
    if "xmm" in low:
        kind = "xmm_m" if ("m" in low and "xmm" in low and "_" in low) else "xmm"
    elif "ymm" in low:
        kind = "ymm"
    elif "rm" in low or "r_m" in low:
        kind = "rm"
    elif "mem" in low or low.startswith(("m", "spec_m", "esedi", "dsesi", "moffs")):
        kind = "mem"
    elif "imm" in low or "rel" in low:
        kind = "imm"
    elif "reg" in low or low.startswith(("r", "st")):
        kind = "reg"
    else:
        kind = "other"
    return {"kind": kind, "bits": bits, "sym": name}


def _format_operand_sig(ops: list[dict[str, object]]) -> str:
    parts = []
    for o in ops:
        k = o["kind"]
        b = o.get("bits")
        if k == "rm":
            parts.append(f"r/m{b}" if b else "r/m")
        elif k == "reg":
            if o.get("fixed"):
                parts.append(str(o["fixed"]))
            else:
                parts.append(f"r{b}" if b else "r")
        elif k == "mem":
            parts.append(f"m{b}" if b else "m")
        elif k == "imm":
            parts.append(f"imm{b}" if b else "imm")
        elif k == "xmm":
            parts.append("xmm")
        elif k == "xmm_m":
            parts.append(f"xmm/m{b}" if b else "xmm/m128")
        elif k == "x87":
            parts.append("st")
        else:
            parts.append(f"{k}{b}" if b else str(k))
    return ", ".join(parts)


def _encoding_family(mnemonic: str, source_file: str, oper_names: list[str], prefix_class: str) -> str:
    if source_file in AVX_SOURCE_FILES or mnemonic.startswith(("v", "k")):
        if source_file in AVX_SOURCE_FILES:
            return "avx"
    if source_file == "lockable.sinc" or prefix_class == "lock":
        return "lock_rmw"
    if source_file in ("bmi1.sinc", "bmi2.sinc", "lzcnt.sinc", "adx.sinc"):
        return "bmi"
    if source_file in ("cet.sinc", "mpx.sinc", "sha.sinc", "smx.sinc", "sgx.sinc", "rdrand.sinc", "clwb.sinc"):
        return source_file.replace(".sinc", "")
    if mnemonic.startswith(("f", "fn")) and not mnemonic.startswith(("fx",)):
        # Distinguish x87 from general mnemonics like fsqrt/fld/fadd/fnstsw
        if mnemonic in (
            "fld", "fild", "fst", "fstp", "fist", "fistp", "fisttp", "fbld", "fbstp",
            "fadd", "faddp", "fiadd", "fsub", "fsubp", "fsubr", "fsubrp", "fisub", "fisubr",
            "fmul", "fmulp", "fimul", "fdiv", "fdivp", "fdivr", "fdivrp", "fidiv", "fidivr",
            "fcom", "fcomp", "fcompp", "fcomi", "fcomip", "fucom", "fucomp", "fucompp", "fucomi", "fucomip",
            "ficom", "ficomp", "ftst", "fxam", "fchs", "fabs", "fsqrt", "frndint", "fscale",
            "fprem", "fprem1", "fsin", "fcos", "fsincos", "fptan", "fpatan", "f2xm1", "fyl2x", "fyl2xp1",
            "fldz", "fld1", "fldpi", "fldl2t", "fldl2e", "fldlg2", "fldln2",
            "fxch", "fcmovb", "fcmove", "fcmovbe", "fcmovu", "fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu",
            "finit", "fninit", "fclex", "fnclex", "fstcw", "fnstcw", "fldcw", "fstsw", "fnstsw",
            "fstenv", "fnstenv", "fldenv", "fsave", "fnsave", "frstor", "ffree", "ffreep", "fdecstp", "fincstp",
            "fnop", "fwait", "wait",
        ):
            return "x87"
    if mnemonic in (
        "movsb", "movsw", "movsd", "movsq", "stosb", "stosw", "stosd", "stosq",
        "lodsb", "lodsw", "lodsd", "lodsq", "cmpsb", "cmpsw", "cmpsd", "cmpsq",
        "scasb", "scasw", "scasd", "scasq",
    ) and any(n in ("rep", "repe", "repne", "reptail", "eseDI1", "eseDI2", "eseDI4", "eseDI8") for n in oper_names):
        return "string"
    if any("xmm" in n.lower() for n in oper_names) or mnemonic.endswith(("ps", "pd", "ss", "sd")):
        return "sse"
    return "legacy"


def _parse_varnode(
    vn: ET.Element,
    regs: dict[tuple[int, int], str],
    oper_names: list[str],
) -> dict[str, object] | None:
    if vn.tag == "null":
        return None
    consts = vn.findall("const_tpl")
    if len(consts) < 3:
        return {"kind": "unknown"}
    sp, off, sz = consts[0], consts[1], consts[2]
    sp_type = sp.attrib.get("type", "")
    sz_val = int(sz.attrib.get("val", "0"), 0) if sz.attrib.get("type") == "real" else None
    if sp_type == "handle":
        slot = int(sp.attrib.get("val", "0"), 0)
        return {
            "kind": "operand",
            "slot": slot,
            "name": oper_names[slot] if 0 <= slot < len(oper_names) else f"op{slot}",
            "size": sz_val,
        }
    space_name = sp.attrib.get("name", "")
    off_type = off.attrib.get("type", "")
    off_val = int(off.attrib.get("val", "0"), 0) if off_type == "real" else None
    if space_name == "register":
        reg_name = regs.get((off_val, sz_val)) if (off_val is not None and sz_val is not None) else None
        return {
            "kind": "reg",
            "name": reg_name or f"reg_{off_val}_{sz_val}",
            "offset": off_val,
            "size": sz_val,
        }
    if space_name == "unique":
        return {"kind": "unique", "offset": off_val, "size": sz_val}
    if space_name == "const":
        if off_type == "handle":
            slot = int(off.attrib.get("val", "0"), 0)
            return {
                "kind": "operand",
                "slot": slot,
                "name": oper_names[slot] if 0 <= slot < len(oper_names) else f"op{slot}",
                "size": sz_val,
                "select": off.attrib.get("s", "offset"),
            }
        return {"kind": "const", "val": off_val, "size": sz_val}
    if space_name == "ram":
        return {"kind": "ram", "offset": off_val, "size": sz_val}
    return {"kind": space_name or "other", "offset": off_val, "size": sz_val}


def export_sla(
    sla_path: Path,
    *,
    ghidra_version: str = DEFAULT_GHIDRA_VERSION,
    ghidra_zip_sha256: str = DEFAULT_GHIDRA_ZIP_SHA256,
) -> dict[str, object]:
    sla_bytes = sla_path.read_bytes()
    sla_sha256 = hashlib.sha256(sla_bytes).hexdigest()
    root = ET.fromstring(sla_bytes)

    srcfiles = {
        sf.attrib["index"]: sf.attrib["name"]
        for sf in root.find("sourcefiles").findall("sourcefile")
    }
    symtab = root.find("symbol_table")

    # Build register (offset, size) -> name table
    regs: dict[tuple[int, int], str] = {}
    for el in symtab.findall("varnode_sym"):
        if el.attrib.get("space") == "register":
            regs[(int(el.attrib["offset"], 0), int(el.attrib["size"], 0))] = el.attrib["name"]

    # Build symbol id -> name map for operand resolution
    sym_names: dict[str, str] = {}
    for el in symtab:
        sid = el.attrib.get("id")
        sname = el.attrib.get("name")
        if sid and sname:
            sym_names[sid] = sname

    # Find top-level instruction subtable
    inst_tbl = None
    for sub in symtab.findall("subtable_sym"):
        if sub.attrib.get("name") == "instruction":
            inst_tbl = sub
            break
    if inst_tbl is None:
        raise RuntimeError("x86-64.sla missing 'instruction' subtable")

    ctors = inst_tbl.findall("constructor")
    excluded: Counter[str] = Counter()
    prototypes: list[dict[str, object]] = []
    mnemonics: set[str] = set()

    for idx, ctor in enumerate(ctors):
        line_attr = ctor.attrib.get("line", "0:0")
        sf_idx, _, sf_line = line_attr.partition(":")
        source_file = srcfiles.get(sf_idx, "unknown")

        # Extract print pieces and operand order
        print_tokens: list[str] = []
        for ch in ctor:
            if ch.tag == "print":
                print_tokens.append(ch.attrib.get("piece", ""))
            elif ch.tag == "opprint":
                print_tokens.append(f"<{ch.attrib['id']}>")
        print_str = "".join(print_tokens).strip()

        # Prefix wrapper constructors have no mnemonic literal before <0>
        first_piece = ""
        for ch in ctor:
            if ch.tag == "print":
                first_piece = ch.attrib.get("piece", "").strip()
                break
            if ch.tag == "opprint":
                break
        if not first_piece or first_piece.startswith("<"):
            excluded["prefix_wrappers"] += 1
            continue

        # Extract base mnemonic token (before space, '.', or '<')
        raw_mn = re.split(r"[\s.<]", first_piece)[0].strip()
        if not raw_mn or not raw_mn[0].isalpha():
            excluded["non_mnemonic_wrappers"] += 1
            continue
        mn = raw_mn.lower()

        # Exclude VEX / EVEX / XOP / AVX / FMA forms in Phase 1
        if source_file in AVX_SOURCE_FILES:
            excluded[f"avx_source:{source_file}"] += 1
            continue
        if mn.startswith(("v", "k")) and mn not in ("verr", "verw", "vmcall", "vmclear", "vmlaunch", "vmresume", "vmptrld", "vmptrst", "vmread", "vmwrite", "vmxoff", "vmxon"):
            excluded["avx_vex_evex_xop"] += 1
            continue

        oper_names: list[str] = []
        for op_el in ctor.findall("oper"):
            oid = op_el.attrib["id"]
            oper_names.append(sym_names.get(oid, oid))

        prefix_class = "none"
        if source_file == "lockable.sinc":
            prefix_class = "lock"
        elif any(n in ("rep", "repe", "repz") for n in oper_names):
            prefix_class = "rep"
        elif any(n in ("repne", "repnz") for n in oper_names):
            prefix_class = "repne"

        operands: list[dict[str, object]] = []
        for oname in oper_names:
            cls = _classify_operand(oname)
            if cls is not None:
                operands.append(cls)

        # Exclude any lingering 256-bit YMM operand forms
        if any(o.get("kind") in ("ymm", "ymm_m") or o.get("bits") == 256 for o in operands):
            excluded["avx_ymm_operand"] += 1
            continue

        encoding_family = _encoding_family(mn, source_file, oper_names, prefix_class)
        operand_sig = _format_operand_sig(operands)

        # Extract ordered P-code ops from <construct_tpl>
        pcode_ops: list[dict[str, object]] = []
        ctpl = ctor.find("construct_tpl")
        if ctpl is not None:
            for optpl in ctpl.findall("op_tpl"):
                opcode = optpl.attrib.get("code", "UNKNOWN")
                if opcode == "BUILD":
                    continue
                children = list(optpl)
                out_vn = _parse_varnode(children[0], regs, oper_names) if children else None
                in_vns = [
                    _parse_varnode(ch, regs, oper_names)
                    for ch in children[1:]
                ]
                pcode_ops.append({
                    "op": opcode,
                    "out": out_vn,
                    "ins": [v for v in in_vns if v is not None],
                })

        mnemonics.add(mn)
        prototypes.append({
            "constructor_id": f"instruction:{idx}@{source_file}:{sf_line}",
            "mnemonic": mn,
            "operand_signature": operand_sig,
            "operands": operands,
            "prefix_class": prefix_class,
            "encoding_family": encoding_family,
            "source_file": source_file,
            "pcode": pcode_ops,
        })

    return {
        "schema": "chimera.ghidra_pcode_export.v1",
        "ghidra_version": ghidra_version,
        "ghidra_zip_sha256": ghidra_zip_sha256,
        "sla_sha256": sla_sha256,
        "language_id": LANGUAGE_ID,
        "exported_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_constructors_scanned": len(ctors),
        "exported_prototype_count": len(prototypes),
        "exported_mnemonic_count": len(mnemonics),
        "excluded_forms": dict(sorted(excluded.items())),
        "excluded_total": sum(excluded.values()),
        "prototypes": prototypes,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Export Ghidra x86-64 SLEIGH P-code prototypes to JSON")
    ap.add_argument("--sla", type=Path, required=True, help="Path to Ghidra x86-64.sla")
    ap.add_argument("--output", "-o", type=Path, required=True, help="Output JSON path")
    ap.add_argument("--ghidra-version", default=DEFAULT_GHIDRA_VERSION)
    ap.add_argument("--ghidra-zip-sha256", default=DEFAULT_GHIDRA_ZIP_SHA256)
    args = ap.parse_args(argv)

    data = export_sla(
        args.sla,
        ghidra_version=args.ghidra_version,
        ghidra_zip_sha256=args.ghidra_zip_sha256,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(data, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(
        f"Exported {data['exported_prototype_count']} prototypes across "
        f"{data['exported_mnemonic_count']} mnemonics "
        f"(excluded {data['excluded_total']} forms) -> {args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
