//! AArch64 (ARM64) Linux ELF guest frontend into shared `chimera-ir`.
//!
//! Ports the bounded semantics proven by `v2/lifter/chimera/arm_lifter.py`
//! to Rust and extends them with register-offset arithmetic, more addressing
//! modes, paired loads/stores and generic Linux syscall lowering. Unsupported
//! encodings fail closed (or emit an explicit `UnimplementedTrap` when opted in).

use crate::guest_common::{arm_cond, Gb};
use crate::lifter::{IndirectDispatchTable, LiftConfig, LiftError, LiftResult};
use crate::loader::LoadedImage;
use chimera_ir::{Atom, Block, Effect, Key, ProcessEntry, Program, RegDecl, Stack, Terminator};
use std::collections::{BTreeSet, VecDeque};

const LINK_REG: &str = "x30";

fn sext(v: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}

fn mask_bits(bits: u8) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

fn xname(r: u8) -> String {
    if r == 31 {
        "xzr".into()
    } else {
        format!("x{r}")
    }
}

/// Read a general register. `sp` selects SP (else XZR) when `r == 31`.
fn read_x(gb: &mut Gb, r: u8, bits: u8, sp: bool) -> Atom {
    if r == 31 {
        if sp {
            gb.read_reg("sp", bits)
        } else {
            Atom::int(0, bits)
        }
    } else {
        let name = format!("x{r}");
        gb.read_reg(&name, bits)
    }
}

/// Write a general register. `sp` selects SP (else discard) when `r == 31`.
fn write_x(gb: &mut Gb, r: u8, src: Atom, sp: bool) {
    if r == 31 && !sp {
        return;
    }
    let name = if r == 31 {
        "sp".into()
    } else {
        format!("x{r}")
    };
    let bits = src.ty().bits().unwrap_or(64);
    let src = if r == 31 {
        gb.resize(src, 64)
    } else {
        gb.resize(src, bits)
    };
    gb.write_reg(&name, src, "replace");
}

fn all_reg_decls() -> Vec<RegDecl> {
    let mut regs: Vec<RegDecl> = (0..=30)
        .map(|i| RegDecl {
            name: format!("x{i}"),
            width: 64,
        })
        .collect();
    regs.push(RegDecl {
        name: "sp".into(),
        width: 64,
    });
    regs
}

fn shift_value(gb: &mut Gb, val: Atom, kind: u32, amount: u32, bits: u8) -> Atom {
    if amount == 0 {
        return val;
    }
    let op = match kind & 3 {
        0 => "shl",
        1 => "lshr",
        2 => "ashr",
        _ => "ror",
    };
    if op == "ror" {
        // ROR = (val >> n) | (val << (bits - n))
        let r = gb.alu("lshr", val, Atom::int(amount as u64, bits), bits);
        let l = gb.alu(
            "shl",
            val,
            Atom::int((bits as u32 - amount) as u64, bits),
            bits,
        );
        gb.alu("or", r, l, bits)
    } else {
        gb.alu(op, val, Atom::int(amount as u64, bits), bits)
    }
}

/// Decode an AArch64 logical bitmask immediate (ARM `DecodeBitMasks`).
fn decode_bitmask(n: u32, imms: u32, immr: u32) -> Option<u64> {
    let x = (n << 6) | ((!imms) & 0x3f);
    if x == 0 {
        return None;
    }
    let len = 31 - x.leading_zeros();
    if !(1..=6).contains(&len) {
        return None;
    }
    let esize = 1u32 << len;
    let levels = esize - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None;
    }
    let welem: u64 = if s + 1 >= 64 {
        u64::MAX
    } else {
        (1u64 << (s + 1)) - 1
    };
    let elem = if r == 0 {
        welem
    } else {
        ((welem >> r) | (welem << (esize - r))) & mask_bits(esize as u8)
    };
    let mut out = 0u64;
    let mut i = 0u32;
    while i < 64 {
        out |= elem << i;
        i += esize;
    }
    Some(out)
}

fn extend_reg(gb: &mut Gb, rm: u8, option: u32) -> Atom {
    let raw = match option & 7 {
        0 => gb.read_reg(&xname(rm), 8),
        1 => gb.read_reg(&xname(rm), 16),
        2 => gb.read_reg(&xname(rm), 32),
        _ => gb.read_reg(&xname(rm), 64),
    };
    let signed = option >= 4;
    let target = match option & 3 {
        0 => 64,
        1 => 64,
        2 => 64,
        _ => 64,
    };
    if signed {
        gb.sext(raw, target)
    } else {
        gb.resize(raw, target)
    }
}

/// Lift an AArch64 Linux ELF image into shared IR.
pub fn lift_aarch64(image: &LoadedImage, cfg: &LiftConfig) -> Result<LiftResult, LiftError> {
    let entry_key = Key {
        pc: image.entry_pc,
        context: Vec::new(),
    };
    let mut visited: BTreeSet<Key> = BTreeSet::new();
    let mut queue: VecDeque<Key> = VecDeque::new();
    visited.insert(entry_key.clone());
    queue.push_back(entry_key.clone());
    for &pc in &cfg.extra_seeds {
        let k = Key {
            pc,
            context: Vec::new(),
        };
        if visited.insert(k.clone()) {
            queue.push_back(k);
        }
    }
    let mut blocks: Vec<Block> = Vec::new();
    let mut dispatch = IndirectDispatchTable::default();
    let mut dynamic_continuations: BTreeSet<Key> = BTreeSet::new();
    let mut unimplemented_pcs: Vec<u64> = Vec::new();

    while let Some(key) = queue.pop_front() {
        if blocks.len() >= cfg.max_blocks {
            return Err(LiftError::BlockLimitExceeded(cfg.max_blocks));
        }
        let mut gb = Gb::new();
        let mut pc = key.pc;
        let terminator = loop {
            let next_pc = pc.wrapping_add(4);
            let raw = image
                .read_bytes(pc, 4)
                .filter(|b| b.len() == 4)
                .ok_or(LiftError::UnmappedCode(pc))?;
            let insn = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);

            // NOP
            if insn == 0xd503_201f {
                pc = next_pc;
                continue;
            }
            // BRK
            if insn & 0xffe0_001f == 0xd420_0000 {
                break Terminator::GuestTrap;
            }
            // SVC #imm
            if insn & 0xffe0_001f == 0xd400_0001 {
                if cfg.linux_runtime && image.is_executable(next_pc) {
                    let nr = read_x(&mut gb, 8, 64, false);
                    let a0 = read_x(&mut gb, 0, 64, false);
                    let a1 = read_x(&mut gb, 1, 64, false);
                    let a2 = read_x(&mut gb, 2, 64, false);
                    let a3 = read_x(&mut gb, 3, 64, false);
                    let a4 = read_x(&mut gb, 4, 64, false);
                    let a5 = read_x(&mut gb, 5, 64, false);
                    let next_key = Key {
                        pc: next_pc,
                        context: key.context.clone(),
                    };
                    if visited.insert(next_key.clone()) {
                        queue.push_back(next_key.clone());
                    }
                    break Terminator::Syscall {
                        service: "linux_raw_generic".into(),
                        args: vec![nr, a0, a1, a2, a3, a4, a5],
                        result_reg: "x0".into(),
                        next: next_key,
                        set_regs: Vec::new(),
                        undef_regs: Vec::new(),
                        undef_flags: Vec::new(),
                    };
                } else {
                    let status = read_x(&mut gb, 0, 64, false);
                    break Terminator::Exit { status };
                }
            }

            // B / BL (imm26)
            if insn & 0x7c00_0000 == 0x1400_0000 {
                let is_link = (insn >> 31) & 1 == 1;
                let imm = sext((insn & 0x03ff_ffff) as u64, 26) << 2;
                let target_pc = (pc as i64).wrapping_add(imm) as u64;
                if is_link {
                    if cfg.dynamic_calls {
                        let target = Key {
                            pc: target_pc,
                            context: Vec::new(),
                        };
                        let cont = Key {
                            pc: next_pc,
                            context: Vec::new(),
                        };
                        dynamic_continuations.insert(cont.clone());
                        if visited.insert(target.clone()) {
                            queue.push_back(target.clone());
                        }
                        if visited.insert(cont.clone()) {
                            queue.push_back(cont.clone());
                        }
                        break Terminator::DynamicCall {
                            target,
                            continuation: cont,
                            stack_reg: "sp".into(),
                        };
                    }
                    let mut callee_ctx = key.context.clone();
                    callee_ctx.push(next_pc);
                    let target = Key {
                        pc: target_pc,
                        context: callee_ctx,
                    };
                    let cont = Key {
                        pc: next_pc,
                        context: key.context.clone(),
                    };
                    if visited.insert(target.clone()) {
                        queue.push_back(target.clone());
                    }
                    if visited.insert(cont.clone()) {
                        queue.push_back(cont);
                    }
                    break Terminator::LinkCall {
                        target,
                        return_pc: next_pc,
                        link_reg: LINK_REG.into(),
                    };
                }
                let target = Key {
                    pc: target_pc,
                    context: key.context.clone(),
                };
                if visited.insert(target.clone()) {
                    queue.push_back(target.clone());
                }
                break Terminator::Goto { target };
            }

            // B.cond
            if insn & 0xff00_0010 == 0x5400_0000 {
                let cond = (insn & 0xf) as u8;
                let imm = sext(((insn >> 5) & 0x7ffff) as u64, 19) << 2;
                let target_pc = (pc as i64).wrapping_add(imm) as u64;
                let c = arm_cond(&mut gb, cond);
                let yes = Key {
                    pc: target_pc,
                    context: key.context.clone(),
                };
                let no = Key {
                    pc: next_pc,
                    context: key.context.clone(),
                };
                for k in [&yes, &no] {
                    if visited.insert(k.clone()) {
                        queue.push_back(k.clone());
                    }
                }
                break Terminator::Branch { cond: c, yes, no };
            }

            // CBZ / CBNZ
            if insn & 0x7e00_0000 == 0x3400_0000 {
                let sf = (insn >> 31) & 1 == 1;
                let is_nz = (insn >> 24) & 1 == 1;
                let rt = (insn & 31) as u8;
                let imm = sext(((insn >> 5) & 0x7ffff) as u64, 19) << 2;
                let target_pc = (pc as i64).wrapping_add(imm) as u64;
                let bits = if sf { 64 } else { 32 };
                let v = read_x(&mut gb, rt, bits, false);
                let z = gb.is_zero(v);
                let c = if is_nz { gb.bool_not(z) } else { z };
                let yes = Key {
                    pc: target_pc,
                    context: key.context.clone(),
                };
                let no = Key {
                    pc: next_pc,
                    context: key.context.clone(),
                };
                for k in [&yes, &no] {
                    if visited.insert(k.clone()) {
                        queue.push_back(k.clone());
                    }
                }
                break Terminator::Branch { cond: c, yes, no };
            }

            // TBZ / TBNZ
            if insn & 0x7f00_0000 == 0x3600_0000 {
                let b5 = ((insn >> 31) & 1) << 5;
                let b40 = (insn >> 19) & 0x1f;
                let bit = b5 | b40;
                let is_nz = (insn >> 24) & 1 == 1;
                let rt = (insn & 31) as u8;
                let imm = sext(((insn >> 5) & 0x3fff) as u64, 14) << 2;
                let target_pc = (pc as i64).wrapping_add(imm) as u64;
                let v = read_x(&mut gb, rt, 64, false);
                let masked = gb.alu("and", v, Atom::int(1u64 << bit, 64), 64);
                let z = gb.is_zero(masked);
                let c = if is_nz { gb.bool_not(z) } else { z };
                let yes = Key {
                    pc: target_pc,
                    context: key.context.clone(),
                };
                let no = Key {
                    pc: next_pc,
                    context: key.context.clone(),
                };
                for k in [&yes, &no] {
                    if visited.insert(k.clone()) {
                        queue.push_back(k.clone());
                    }
                }
                break Terminator::Branch { cond: c, yes, no };
            }

            // RET / BR / BLR
            if insn & 0xffff_fc1f == 0xd65f_0000
                || insn & 0xffff_fc1f == 0xd61f_0000
                || insn & 0xffff_fc1f == 0xd63f_0000
            {
                let rn = ((insn >> 5) & 31) as u8;
                let op = insn & 0xffff_fc1f;
                if op == 0xd65f_0000 {
                    // RET
                    if cfg.dynamic_calls {
                        break Terminator::DynamicRet {
                            allowed: Vec::new(),
                            stack_reg: "sp".into(),
                        };
                    }
                    if let Some(&expected) = key.context.last() {
                        let mut caller_ctx = key.context.clone();
                        caller_ctx.pop();
                        let target = Key {
                            pc: expected,
                            context: caller_ctx,
                        };
                        if visited.insert(target.clone()) {
                            queue.push_back(target.clone());
                        }
                        break Terminator::LinkRet {
                            target,
                            expected,
                            link_reg: if rn == 30 { LINK_REG.into() } else { xname(rn) },
                        };
                    }
                    let status = read_x(&mut gb, 0, 64, false);
                    break Terminator::Exit { status };
                } else if op == 0xd61f_0000 {
                    // BR
                    if cfg.dynamic_calls {
                        let target = read_x(&mut gb, rn, 64, false);
                        break Terminator::IndirectJump {
                            target,
                            allowed: Vec::new(),
                        };
                    }
                    break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                } else {
                    // BLR
                    if cfg.dynamic_calls {
                        let target = read_x(&mut gb, rn, 64, false);
                        let cont = Key {
                            pc: next_pc,
                            context: Vec::new(),
                        };
                        dynamic_continuations.insert(cont.clone());
                        if visited.insert(cont.clone()) {
                            queue.push_back(cont.clone());
                        }
                        break Terminator::IndirectCall {
                            target,
                            continuation: cont,
                            stack_reg: "sp".into(),
                            allowed: Vec::new(),
                        };
                    }
                    break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                }
            }

            // ADR / ADRP
            if insn & 0x1f00_0000 == 0x1000_0000 {
                let is_page = (insn >> 31) & 1 == 1;
                let immlo = ((insn >> 29) & 3) as u64;
                let immhi = ((insn >> 5) & 0x7ffff) as u64;
                let imm = sext((immhi << 2) | immlo, 21);
                let base = if is_page { pc & !0xfff } else { pc };
                let value = base.wrapping_add(imm as u64);
                let rd = (insn & 31) as u8;
                write_x(&mut gb, rd, Atom::int(value, 64), false);
                pc = next_pc;
                continue;
            }

            // ADD/SUB (immediate)
            if insn & 0x1f00_0000 == 0x1100_0000 {
                let sf = (insn >> 31) & 1 == 1;
                let is_sub = (insn >> 30) & 1 == 1;
                let set_flags = (insn >> 29) & 1 == 1;
                let shift = (insn >> 22) & 1 == 1;
                let imm12 = ((insn >> 10) & 0xfff) as u64;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                let bits = if sf { 64 } else { 32 };
                let imm = if shift { imm12 << 12 } else { imm12 };
                let lhs = read_x(&mut gb, rn, bits, true);
                let rhs = Atom::int(imm & mask_bits(bits), bits);
                let op = if is_sub { "sub" } else { "add" };
                if set_flags {
                    let f = gb.alu_flags(op, lhs, rhs, bits);
                    gb.write_addsub_flags(is_sub, &f);
                    write_x(&mut gb, rd, f.result, false);
                } else {
                    let r = gb.alu(op, lhs, rhs, bits);
                    write_x(&mut gb, rd, r, true);
                }
                pc = next_pc;
                continue;
            }

            // ADD/SUB (shifted register)
            if insn & 0x1f20_0000 == 0x0b00_0000 {
                let sf = (insn >> 31) & 1 == 1;
                let is_sub = (insn >> 30) & 1 == 1;
                let set_flags = (insn >> 29) & 1 == 1;
                let shift = (insn >> 22) & 3;
                let rm = ((insn >> 16) & 31) as u8;
                let imm6 = (insn >> 10) & 0x3f;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                let bits = if sf { 64 } else { 32 };
                let lhs = read_x(&mut gb, rn, bits, false);
                let rv = read_x(&mut gb, rm, bits, false);
                let rhs = shift_value(&mut gb, rv, shift, imm6, bits);
                let op = if is_sub { "sub" } else { "add" };
                if set_flags {
                    let f = gb.alu_flags(op, lhs, rhs, bits);
                    gb.write_addsub_flags(is_sub, &f);
                    write_x(&mut gb, rd, f.result, false);
                } else {
                    let r = gb.alu(op, lhs, rhs, bits);
                    write_x(&mut gb, rd, r, false);
                }
                pc = next_pc;
                continue;
            }

            // ADD/SUB (extended register)
            if insn & 0x1f20_0000 == 0x0b20_0000 {
                let sf = (insn >> 31) & 1 == 1;
                let is_sub = (insn >> 30) & 1 == 1;
                let set_flags = (insn >> 29) & 1 == 1;
                let rm = ((insn >> 16) & 31) as u8;
                let option = (insn >> 13) & 7;
                let imm3 = (insn >> 10) & 7;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                let bits = if sf { 64 } else { 32 };
                let lhs = read_x(&mut gb, rn, bits, true);
                let ext = extend_reg(&mut gb, rm, option);
                let ext = gb.resize(ext, bits);
                let rhs = if imm3 > 0 {
                    gb.alu("shl", ext, Atom::int(imm3 as u64, bits), bits)
                } else {
                    ext
                };
                let op = if is_sub { "sub" } else { "add" };
                if set_flags {
                    let f = gb.alu_flags(op, lhs, rhs, bits);
                    gb.write_addsub_flags(is_sub, &f);
                    write_x(&mut gb, rd, f.result, false);
                } else {
                    let r = gb.alu(op, lhs, rhs, bits);
                    write_x(&mut gb, rd, r, true);
                }
                pc = next_pc;
                continue;
            }

            // Logical (immediate)
            if insn & 0x1f80_0000 == 0x1200_0000 {
                let sf = (insn >> 31) & 1 == 1;
                let opc = (insn >> 29) & 3;
                let n = (insn >> 22) & 1;
                let immr = (insn >> 16) & 0x3f;
                let imms = (insn >> 10) & 0x3f;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                let bits = if sf { 64 } else { 32 };
                let Some(imm) = decode_bitmask(n, imms, immr) else {
                    break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                };
                let imm = imm & mask_bits(bits);
                let lhs = read_x(&mut gb, rn, bits, false);
                let op = match opc {
                    0 | 3 => "and",
                    1 => "or",
                    _ => "xor",
                };
                let r = gb.alu(op, lhs, Atom::int(imm, bits), bits);
                if opc == 3 {
                    let z = gb.is_zero(r);
                    let s = gb
                        .alu_flags("and", r, Atom::int(1u64 << (bits - 1), bits), bits)
                        .zero;
                    gb.write_logic_flags(z, s);
                    write_x(&mut gb, rd, r, false);
                } else {
                    write_x(&mut gb, rd, r, true);
                }
                pc = next_pc;
                continue;
            }

            // Logical (shifted register)
            if insn & 0x1f00_0000 == 0x0a00_0000 {
                let sf = (insn >> 31) & 1 == 1;
                let opc = (insn >> 29) & 3;
                let shift = (insn >> 22) & 3;
                let invert = (insn >> 21) & 1 == 1;
                let rm = ((insn >> 16) & 31) as u8;
                let imm6 = (insn >> 10) & 0x3f;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                let bits = if sf { 64 } else { 32 };
                let lhs = read_x(&mut gb, rn, bits, false);
                let rv = read_x(&mut gb, rm, bits, false);
                let mut rhs = shift_value(&mut gb, rv, shift, imm6, bits);
                if invert {
                    rhs = gb.alu("xor", rhs, Atom::int(mask_bits(bits), bits), bits);
                }
                let op = match opc {
                    0 | 3 => "and",
                    1 => "or",
                    _ => "xor",
                };
                let r = gb.alu(op, lhs, rhs, bits);
                if opc == 3 {
                    let z = gb.is_zero(r);
                    let s = gb
                        .alu_flags("and", r, Atom::int(1u64 << (bits - 1), bits), bits)
                        .zero;
                    gb.write_logic_flags(z, s);
                    write_x(&mut gb, rd, r, false);
                } else {
                    write_x(&mut gb, rd, r, false);
                }
                pc = next_pc;
                continue;
            }

            // Data-processing (2 source): UDIV/SDIV/LSLV/LSRV/ASRV/RORV
            if insn & 0x7fe0_0000 == 0x1ac0_0000 {
                let sf = (insn >> 31) & 1 == 1;
                let rm = ((insn >> 16) & 31) as u8;
                let opcode = (insn >> 10) & 0x3f;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                let bits = if sf { 64 } else { 32 };
                let a = read_x(&mut gb, rn, bits, false);
                let b = read_x(&mut gb, rm, bits, false);
                let r = match opcode {
                    2 | 3 => {
                        let out = gb.fresh(chimera_ir::Ty::Bits(bits));
                        gb.effects.push(Effect::Div {
                            out,
                            lhs: a,
                            high: Atom::int(0, bits),
                            rhs: b,
                            signed: opcode == 3,
                            remainder: false,
                        });
                        Gb::atom(out)
                    }
                    8..=11 => {
                        let mask = (bits as u64) - 1;
                        let amt = gb.alu("and", b, Atom::int(mask, bits), bits);
                        match opcode {
                            8 => gb.alu("shl", a, amt, bits),
                            9 => gb.alu("lshr", a, amt, bits),
                            10 => gb.alu("ashr", a, amt, bits),
                            _ => {
                                // RORV: (a >> n) | (a << ((bits - n) & mask))
                                let lo = gb.alu("lshr", a, amt, bits);
                                let neg = gb.alu("sub", Atom::int(0, bits), amt, bits);
                                let inv = gb.alu("and", neg, Atom::int(mask, bits), bits);
                                let hi = gb.alu("shl", a, inv, bits);
                                gb.alu("or", lo, hi, bits)
                            }
                        }
                    }
                    _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                };
                write_x(&mut gb, rd, r, false);
                pc = next_pc;
                continue;
            }

            // Data-processing (3 source): MADD/MSUB/SMADDL/SMSUBL/SMULH/UMADDL/UMSUBL/UMULH
            if insn & 0x7f00_0000 == 0x1b00_0000 {
                let sf = (insn >> 31) & 1 == 1;
                let op31 = (insn >> 21) & 7;
                let rm = ((insn >> 16) & 31) as u8;
                let is_sub = (insn >> 15) & 1 == 1;
                let ra = ((insn >> 10) & 31) as u8;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                let r = match op31 {
                    0 | 1 | 5 => {
                        let bits = if sf { 64 } else { 32 };
                        let (a, b) = if op31 == 0 {
                            (
                                read_x(&mut gb, rn, bits, false),
                                read_x(&mut gb, rm, bits, false),
                            )
                        } else {
                            let a32 = read_x(&mut gb, rn, 32, false);
                            let b32 = read_x(&mut gb, rm, 32, false);
                            let (a, b) = if op31 == 1 {
                                (gb.sext(a32, 64), gb.sext(b32, 64))
                            } else {
                                (gb.resize(a32, 64), gb.resize(b32, 64))
                            };
                            (a, b)
                        };
                        let acc = read_x(&mut gb, ra, bits, false);
                        let prod = gb.alu("mul", a, b, bits);
                        if is_sub {
                            gb.alu("sub", acc, prod, bits)
                        } else {
                            gb.alu("add", acc, prod, bits)
                        }
                    }
                    2 | 6 => {
                        if ra != 31 {
                            break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                        }
                        let a = read_x(&mut gb, rn, 64, false);
                        let b = read_x(&mut gb, rm, 64, false);
                        let out = gb.fresh(chimera_ir::Ty::Bits(64));
                        gb.effects.push(Effect::MulHigh {
                            out,
                            lhs: a,
                            rhs: b,
                            signed: op31 == 2,
                        });
                        Gb::atom(out)
                    }
                    _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                };
                write_x(&mut gb, rd, r, false);
                pc = next_pc;
                continue;
            }

            // Extract register: EXTR Rd, Rn, Rm, #lsb
            if insn & 0x1f80_0000 == 0x1380_0000 {
                let sf = (insn >> 31) & 1 == 1;
                let rm = ((insn >> 16) & 31) as u8;
                let lsb = (insn >> 10) & 0x3f;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                let bits = if sf { 64 } else { 32 };
                if lsb >= bits as u32 {
                    break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                }
                let a = read_x(&mut gb, rn, bits, false);
                let b = read_x(&mut gb, rm, bits, false);
                let r = if lsb == 0 {
                    a
                } else {
                    // EXTR Rd, Rn, Rm, #lsb = (Rm >> lsb) | (Rn << (bits - lsb))
                    let lo = gb.alu("lshr", b, Atom::int(lsb as u64, bits), bits);
                    let hi = gb.alu("shl", a, Atom::int((bits as u32 - lsb) as u64, bits), bits);
                    gb.alu("or", lo, hi, bits)
                };
                write_x(&mut gb, rd, r, false);
                pc = next_pc;
                continue;
            }

            // Data-processing (2 source): UDIV/SDIV/LSLV/LSRV/ASRV/RORV
            if insn & 0x3b20_0c00 == 0x3820_0800 {
                let size = (insn >> 30) & 3;
                let opc = (insn >> 22) & 3;
                let rm = ((insn >> 16) & 31) as u8;
                let option = (insn >> 13) & 7;
                let s_bit = (insn >> 12) & 1 == 1;
                let rn = ((insn >> 5) & 31) as u8;
                let rt = (insn & 31) as u8;
                let base = read_x(&mut gb, rn, 64, true);
                let idx_raw = match option {
                    2 => read_x(&mut gb, rm, 32, false),
                    3 => read_x(&mut gb, rm, 64, false),
                    6 => {
                        let v = read_x(&mut gb, rm, 32, false);
                        gb.sext(v, 64)
                    }
                    7 => read_x(&mut gb, rm, 64, false),
                    _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                };
                let idx = if s_bit {
                    let sh = size;
                    if sh == 0 {
                        idx_raw
                    } else {
                        gb.alu("shl", idx_raw, Atom::int(sh as u64, 64), 64)
                    }
                } else {
                    idx_raw
                };
                let addr = gb.alu("add", base, idx, 64);
                lower_load_store(
                    &mut gb,
                    size,
                    opc,
                    addr,
                    rt,
                    pc,
                    raw,
                    cfg,
                    &mut unimplemented_pcs,
                )?;
                pc = next_pc;
                continue;
            }

            // Conditional select: CSEL / CSINC / CSINV / CSNEG (and CSET/CSETM aliases)
            if insn & 0x1fe0_0000 == 0x1a80_0000 {
                let sf = (insn >> 31) & 1 == 1;
                let op = (insn >> 30) & 1;
                let rm = ((insn >> 16) & 31) as u8;
                let cond = ((insn >> 12) & 0xf) as u8;
                let op2 = (insn >> 10) & 3;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                let bits = if sf { 64 } else { 32 };
                let c = arm_cond(&mut gb, cond);
                let a = read_x(&mut gb, rn, bits, false);
                let b = read_x(&mut gb, rm, bits, false);
                let b2 = match (op, op2) {
                    (0, 0) => b,
                    (0, 1) => gb.alu("add", b, Atom::int(1, bits), bits),
                    (1, 0) => gb.alu("xor", b, Atom::int(mask_bits(bits), bits), bits),
                    (1, 1) => gb.alu("sub", Atom::int(0, bits), b, bits),
                    _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                };
                let r = gb.select(c, a, b2);
                write_x(&mut gb, rd, r, false);
                pc = next_pc;
                continue;
            }

            // Bitfield: SBFM / BFM / UBFM (UBFX/SBFX/LSL/LSR/ASR/UXTB/SXTB/... aliases)
            if insn & 0x1f80_0000 == 0x1300_0000 {
                let sf = (insn >> 31) & 1 == 1;
                let opc = (insn >> 29) & 3;
                let n = (insn >> 22) & 1;
                let immr = (insn >> 16) & 0x3f;
                let imms = (insn >> 10) & 0x3f;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                if n != u32::from(sf) {
                    break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                }
                let bits = if sf { 64 } else { 32 };
                let a = read_x(&mut gb, rn, bits, false);
                match opc {
                    2 => {
                        // UBFM
                        if imms >= immr {
                            let width = imms - immr + 1;
                            let mut r = if immr > 0 {
                                gb.alu("lshr", a, Atom::int(immr as u64, bits), bits)
                            } else {
                                a
                            };
                            if width < bits as u32 {
                                r = gb.alu("and", r, Atom::int(mask_bits(width as u8), bits), bits);
                            }
                            write_x(&mut gb, rd, r, false);
                        } else {
                            // LSL immediate alias: shift left by (bits - immr), keep top (imms+1) bits
                            let sh = bits as u32 - immr;
                            let width = imms + 1;
                            let mut r = gb.alu("shl", a, Atom::int(sh as u64, bits), bits);
                            if width < bits as u32 {
                                let keep = (mask_bits(width as u8) << (bits as u32 - width))
                                    & mask_bits(bits);
                                r = gb.alu("and", r, Atom::int(keep, bits), bits);
                            }
                            write_x(&mut gb, rd, r, false);
                        }
                    }
                    0 => {
                        // SBFM: SBFX / ASR / SXTB / SXTH / SXTW aliases
                        if imms >= immr {
                            let width = imms - immr + 1;
                            let shifted = if immr > 0 {
                                gb.alu("lshr", a, Atom::int(immr as u64, bits), bits)
                            } else {
                                a
                            };
                            let r = if width < bits as u32 {
                                let t = gb.alu(
                                    "shl",
                                    shifted,
                                    Atom::int((bits as u32 - width) as u64, bits),
                                    bits,
                                );
                                gb.alu(
                                    "ashr",
                                    t,
                                    Atom::int((bits as u32 - width) as u64, bits),
                                    bits,
                                )
                            } else {
                                shifted
                            };
                            write_x(&mut gb, rd, r, false);
                        } else {
                            // SBFIZ: insert low (imms+1) bits sign-extended at bit (bits-immr)
                            let width = imms + 1;
                            let sh = bits as u32 - immr;
                            let t = gb.alu(
                                "shl",
                                a,
                                Atom::int((bits as u32 - width) as u64, bits),
                                bits,
                            );
                            let s = gb.alu(
                                "ashr",
                                t,
                                Atom::int((bits as u32 - width) as u64, bits),
                                bits,
                            );
                            let r = gb.alu("shl", s, Atom::int(sh as u64, bits), bits);
                            write_x(&mut gb, rd, r, false);
                        }
                    }
                    1 => {
                        // BFM: BFI/BFXIL/UBFIZ aliases are rare; handle BFXIL-style insert.
                        if imms >= immr {
                            let width = imms - immr + 1;
                            let old = read_x(&mut gb, rd, bits, false);
                            let field = if immr > 0 {
                                gb.alu("lshr", a, Atom::int(immr as u64, bits), bits)
                            } else {
                                a
                            };
                            let fmask = mask_bits(width as u8);
                            let field = gb.alu("and", field, Atom::int(fmask, bits), bits);
                            let keep = !fmask & mask_bits(bits);
                            let cleared = gb.alu("and", old, Atom::int(keep, bits), bits);
                            let r = gb.alu("or", cleared, field, bits);
                            write_x(&mut gb, rd, r, false);
                        } else {
                            // BFI: insert low (imms+1) bits of a at position (bits-immr)
                            let width = imms + 1;
                            let sh = bits as u32 - immr;
                            let old = read_x(&mut gb, rd, bits, false);
                            let fmask = mask_bits(width as u8) << sh;
                            let keep = !fmask & mask_bits(bits);
                            let cleared = gb.alu("and", old, Atom::int(keep, bits), bits);
                            let field =
                                gb.alu("and", a, Atom::int(mask_bits(width as u8), bits), bits);
                            let shifted = gb.alu("shl", field, Atom::int(sh as u64, bits), bits);
                            let r = gb.alu("or", cleared, shifted, bits);
                            write_x(&mut gb, rd, r, false);
                        }
                    }
                    _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                }
                pc = next_pc;
                continue;
            }

            // MOVN / MOVZ / MOVK
            if insn & 0x1f80_0000 == 0x1280_0000 {
                let sf = (insn >> 31) & 1 == 1;
                let opc = (insn >> 29) & 3;
                let hw = (insn >> 21) & 3;
                let imm16 = ((insn >> 5) & 0xffff) as u64;
                let rd = (insn & 31) as u8;
                let bits = if sf { 64 } else { 32 };
                let shift = hw * 16;
                if shift >= bits as u32 {
                    break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                }
                let value = (imm16 << shift) & mask_bits(bits);
                let result = match opc {
                    0 => {
                        // MOVN
                        gb.alu(
                            "xor",
                            Atom::int(value, bits),
                            Atom::int(mask_bits(bits), bits),
                            bits,
                        )
                    }
                    2 => Atom::int(value, bits), // MOVZ
                    3 => {
                        // MOVK
                        let old = read_x(&mut gb, rd, bits, false);
                        let keep = !(0xffffu64 << shift) & mask_bits(bits);
                        let cleared = gb.alu("and", old, Atom::int(keep, bits), bits);
                        gb.alu("or", cleared, Atom::int(value, bits), bits)
                    }
                    _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                };
                write_x(&mut gb, rd, result, false);
                pc = next_pc;
                continue;
            }

            // Load/store register (unsigned immediate)
            if insn & 0x3b00_0000 == 0x3900_0000 {
                let size = (insn >> 30) & 3;
                let opc = (insn >> 22) & 3;
                let imm12 = ((insn >> 10) & 0xfff) as u64;
                let rn = ((insn >> 5) & 31) as u8;
                let rt = (insn & 31) as u8;
                let disp = (imm12 << size) as i64;
                let base = read_x(&mut gb, rn, 64, true);
                let addr = gb.add_imm(base, disp, 64);
                lower_load_store(
                    &mut gb,
                    size,
                    opc,
                    addr,
                    rt,
                    pc,
                    raw,
                    cfg,
                    &mut unimplemented_pcs,
                )?;
                pc = next_pc;
                continue;
            }

            // Load/store register (unscaled / pre-index / post-index immediate)
            if insn & 0x3b20_0c00 == 0x3800_0000
                || insn & 0x3b20_0c00 == 0x3800_0400
                || insn & 0x3b20_0c00 == 0x3800_0c00
            {
                let size = (insn >> 30) & 3;
                let opc = (insn >> 22) & 3;
                let imm9 = sext(((insn >> 12) & 0x1ff) as u64, 9);
                let rn = ((insn >> 5) & 31) as u8;
                let rt = (insn & 31) as u8;
                let mode_bits = (insn >> 10) & 3;
                let post = mode_bits == 1;
                let pre = mode_bits == 3;
                if (post || pre) && rn == 31 {
                    break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                }
                let base = read_x(&mut gb, rn, 64, true);
                let addr = if post {
                    base
                } else {
                    gb.add_imm(base, imm9, 64)
                };
                lower_load_store(
                    &mut gb,
                    size,
                    opc,
                    addr,
                    rt,
                    pc,
                    raw,
                    cfg,
                    &mut unimplemented_pcs,
                )?;
                if post || pre {
                    let updated = gb.add_imm(base, imm9, 64);
                    write_x(&mut gb, rn, updated, true);
                }
                pc = next_pc;
                continue;
            }

            // Load register (literal)
            if insn & 0x3b00_0000 == 0x1800_0000 {
                let opc = (insn >> 30) & 3;
                let rt = (insn & 31) as u8;
                let imm = sext(((insn >> 5) & 0x7ffff) as u64, 19) << 2;
                let addr_val = (pc as i64).wrapping_add(imm) as u64;
                let addr = Atom::int(addr_val, 64);
                match opc {
                    0 => {
                        let v = gb.load(addr, 32);
                        write_x(&mut gb, rt, v, false);
                    }
                    1 => {
                        let v = gb.load(addr, 64);
                        write_x(&mut gb, rt, v, false);
                    }
                    2 => {
                        let v = gb.load(addr, 32);
                        let s = gb.sext(v, 64);
                        write_x(&mut gb, rt, s, false);
                    }
                    _ => { /* PRFM: no-op */ }
                }
                pc = next_pc;
                continue;
            }

            // LDP / STP / LDPSW (immediate)
            if (insn >> 27) & 7 == 5 && (insn >> 26) & 1 == 0 {
                let size = (insn >> 30) & 3;
                let mode = (insn >> 23) & 3;
                let is_load = (insn >> 22) & 1 == 1;
                let imm7 = sext(((insn >> 15) & 0x7f) as u64, 7);
                let rt2 = ((insn >> 10) & 31) as u8;
                let rn = ((insn >> 5) & 31) as u8;
                let rt = (insn & 31) as u8;
                let (bits, scale) = match size {
                    0 => (32u8, 2i64),
                    2 => (64u8, 3i64),
                    1 if is_load => (32u8, 2i64), // LDPSW
                    _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                };
                let post = mode == 1;
                let pre = mode == 3;
                let offset = mode == 2;
                if !(offset || pre || post) || ((pre || post) && rn == 31) {
                    break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                }
                let disp = imm7 << scale;
                let base = read_x(&mut gb, rn, 64, true);
                let addr = if post {
                    base
                } else {
                    gb.add_imm(base, disp, 64)
                };
                let stride = if bits == 64 { 8 } else { 4 };
                let addr2 = gb.add_imm(addr, stride, 64);
                if is_load {
                    let v1 = gb.load(addr, bits);
                    let v2 = gb.load(addr2, bits);
                    if size == 1 {
                        let s1 = gb.sext(v1, 64);
                        let s2 = gb.sext(v2, 64);
                        write_x(&mut gb, rt, s1, false);
                        write_x(&mut gb, rt2, s2, false);
                    } else {
                        write_x(&mut gb, rt, v1, false);
                        write_x(&mut gb, rt2, v2, false);
                    }
                } else {
                    let s1 = read_x(&mut gb, rt, bits, false);
                    let s2 = read_x(&mut gb, rt2, bits, false);
                    gb.store(addr, s1);
                    gb.store(addr2, s2);
                }
                if pre || post {
                    let updated = gb.add_imm(base, disp, 64);
                    write_x(&mut gb, rn, updated, true);
                }
                pc = next_pc;
                continue;
            }

            // Unsupported encoding: fail closed (or trap when opted in).
            break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
        };

        dispatch.register(key.pc, key.clone());
        blocks.push(Block {
            key,
            effects: gb.effects,
            terminator,
        });
    }

    if cfg.dynamic_calls && !dynamic_continuations.is_empty() {
        let allowed_vec: Vec<Key> = dynamic_continuations.into_iter().collect();
        for b in &mut blocks {
            if let Terminator::DynamicRet { allowed, .. } = &mut b.terminator {
                *allowed = allowed_vec.clone();
            }
        }
    }

    let stack_top = cfg.stack_base + cfg.stack_size;
    let mut initial_regs: Vec<(String, u64, u64)> = (0..=30)
        .map(|i| (format!("x{i}"), 0u64, u64::MAX))
        .collect();
    initial_regs.push(("sp".into(), stack_top, u64::MAX));

    let program = Program {
        registers: all_reg_decls(),
        initial_regs,
        initial_flags: vec![
            ("ZF".into(), Some(false)),
            ("SF".into(), Some(false)),
            ("CF".into(), Some(false)),
            ("OF".into(), Some(false)),
            ("PF".into(), Some(false)),
            ("AF".into(), Some(false)),
        ],
        segments: image.segments.clone(),
        stack: Some(Stack {
            base: cfg.stack_base,
            size: cfg.stack_size,
            initial: Vec::new(),
        }),
        entry: entry_key,
        blocks,
        vector_registers: Vec::new(),
        initial_vectors: Vec::new(),
        linux_runtime: cfg.linux_runtime,
        // Linux guests start with a real argc/argv/envp/auxv process stack.
        process_entry: if cfg.linux_runtime && image.phdr.is_some() {
            Some(ProcessEntry { phdr: image.phdr })
        } else {
            None
        },
        permitted_dirs: vec![],
        external_stubs: vec![],
        guest_imports: vec![],
        init_array: vec![],
    };

    Ok(LiftResult {
        program,
        dispatch_table: dispatch,
        unimplemented_pcs,
    })
}

#[allow(clippy::too_many_arguments)]
fn lower_load_store(
    gb: &mut Gb,
    size: u32,
    opc: u32,
    addr: Atom,
    rt: u8,
    pc: u64,
    raw: &[u8],
    cfg: &LiftConfig,
    unimplemented: &mut Vec<u64>,
) -> Result<(), LiftError> {
    let width = (8u8 << size).min(64);
    match opc {
        0 => {
            // STR / STRB / STRH
            let src = read_x(gb, rt, width, false);
            gb.store(addr, src);
            Ok(())
        }
        1 => {
            // LDR (zero-extend)
            let v = gb.load(addr, width);
            write_x(gb, rt, v, false);
            Ok(())
        }
        2 if size < 3 => {
            // LDRSB / LDRSH / LDRSW
            let v = gb.load(addr, width);
            let s = gb.sext(v, 64);
            write_x(gb, rt, s, false);
            Ok(())
        }
        3 if size == 3 => {
            // PRFM: architectural no-op
            Ok(())
        }
        _ => match unsupported(pc, raw, cfg, unimplemented) {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        },
    }
}

fn unsupported(
    pc: u64,
    raw: &[u8],
    cfg: &LiftConfig,
    unimplemented: &mut Vec<u64>,
) -> Result<Terminator, LiftError> {
    if cfg.allow_unimplemented_traps {
        unimplemented.push(pc);
        Ok(Terminator::UnimplementedTrap {
            kind: "instruction".into(),
            pc,
            text: format!("aarch64 {raw:02x?}"),
        })
    } else {
        Err(LiftError::UnsupportedOpcode {
            pc,
            bytes: raw.to_vec(),
        })
    }
}

/// Required register-name lookup used by tests/tools.
pub fn aarch64_register_names() -> Vec<String> {
    (0..=30)
        .map(|i| format!("x{i}"))
        .chain(std::iter::once("sp".to_string()))
        .collect()
}
