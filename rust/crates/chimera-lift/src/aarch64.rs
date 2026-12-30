//! AArch64 (ARM64) Linux ELF guest frontend into shared `chimera-ir`.
//!
//! Ports the bounded semantics proven by `v2/lifter/chimera/arm_lifter.py`
//! to Rust and extends them with register-offset arithmetic, more addressing
//! modes, paired loads/stores and generic Linux syscall lowering. Unsupported
//! encodings fail closed (or emit an explicit `UnimplementedTrap` when opted in).

use crate::guest_common::{arm_cond, Gb};
use crate::lifter::{IndirectDispatchTable, LiftConfig, LiftError, LiftResult};
use crate::loader::LoadedImage;
use chimera_ir::ir::VValue;
use chimera_ir::{
    Atom, Block, Effect, Key, ProcessEntry, Program, RegDecl, Stack, Terminator, Ty, VRegDecl,
};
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
    let policy = if bits < 64 && r != 31 {
        "zero_extend"
    } else {
        "replace"
    };
    gb.write_reg(&name, src, policy);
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
    regs.push(RegDecl {
        name: "tpidr_el0".into(),
        width: 64,
    });
    regs.push(RegDecl {
        name: "lr_addr".into(),
        width: 64,
    });
    regs.push(RegDecl {
        name: "lr_size".into(),
        width: 64,
    });
    regs.push(RegDecl {
        name: "fpcr".into(),
        width: 64,
    });
    regs.push(RegDecl {
        name: "fpsr".into(),
        width: 64,
    });
    regs
}

fn all_vreg_decls() -> Vec<VRegDecl> {
    (0..32)
        .map(|i| VRegDecl {
            name: format!("v{i}"),
            width: 128,
        })
        .collect()
}

fn vname(r: u8) -> String {
    format!("v{}", r & 31)
}

fn vfresh(_gb: &mut Gb, next_vtmp: &mut u16) -> VValue {
    let id = *next_vtmp;
    *next_vtmp = next_vtmp.wrapping_add(1);
    VValue { id }
}

fn read_v(gb: &mut Gb, next_vtmp: &mut u16, r: u8) -> VValue {
    let out = vfresh(gb, next_vtmp);
    gb.effects.push(Effect::VReadReg { out, reg: vname(r) });
    out
}

fn write_v(gb: &mut Gb, r: u8, src: VValue) {
    gb.effects.push(Effect::VWriteReg {
        reg: vname(r),
        src: Some(src),
    });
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
        0 => read_x(gb, rm, 8, false),
        1 => read_x(gb, rm, 16, false),
        2 => read_x(gb, rm, 32, false),
        _ => read_x(gb, rm, 64, false),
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
        let mut next_vtmp: u16 = 0;
        let mut pc = key.pc;
        let terminator = loop {
            let next_pc = pc.wrapping_add(4);
            let raw = image
                .read_bytes(pc, 4)
                .filter(|b| b.len() == 4)
                .ok_or(LiftError::UnmappedCode(pc))?;
            let insn = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);

            // HINT (NOP, YIELD, WFE, WFI, SEV, SEVL, BTI, PACIASP/AUTIASP/XPACLRI)
            if insn & 0xffff_f01f == 0xd503_201f {
                pc = next_pc;
                continue;
            }
            // DMB / DSB / ISB memory barriers
            if insn & 0xffff_f09f == 0xd503_309f {
                gb.effects.push(Effect::Fence {
                    ordering: "seq_cst".into(),
                });
                pc = next_pc;
                continue;
            }
            // MRS Xt, sysreg (TPIDR_EL0, DCZID_EL0, CNTVCT_EL0, CNTFRQ_EL0, FPCR, FPSR)
            if insn & 0xfff0_0000 == 0xd530_0000 {
                let rt = (insn & 31) as u8;
                let sysreg = (insn >> 5) & 0x7fff;
                match sysreg {
                    0x5e82 => {
                        // TPIDR_EL0 (op0=3,op1=3,CRn=13,CRm=0,op2=2)
                        let v = gb.read_reg("tpidr_el0", 64);
                        write_x(&mut gb, rt, v, false);
                        pc = next_pc;
                        continue;
                    }
                    0x5807 => {
                        // DCZID_EL0: BS=4 => 64-byte DC ZVA block
                        write_x(&mut gb, rt, Atom::int(4, 64), false);
                        pc = next_pc;
                        continue;
                    }
                    0x5f00 => {
                        // CNTFRQ_EL0: 100 MHz nominal
                        write_x(&mut gb, rt, Atom::int(100_000_000, 64), false);
                        pc = next_pc;
                        continue;
                    }
                    0x5f02 => {
                        // CNTVCT_EL0: monotonic virtual count (0 if deterministic)
                        write_x(&mut gb, rt, Atom::int(0, 64), false);
                        pc = next_pc;
                        continue;
                    }
                    0x5a20 => {
                        let v = gb.read_reg("fpcr", 64);
                        write_x(&mut gb, rt, v, false);
                        pc = next_pc;
                        continue;
                    }
                    0x5a21 => {
                        let v = gb.read_reg("fpsr", 64);
                        write_x(&mut gb, rt, v, false);
                        pc = next_pc;
                        continue;
                    }
                    _ => {}
                }
            }
            // MSR sysreg, Xt (TPIDR_EL0, FPCR, FPSR)
            if insn & 0xfff0_0000 == 0xd510_0000 {
                let rt = (insn & 31) as u8;
                let sysreg = (insn >> 5) & 0x7fff;
                match sysreg {
                    0x5e82 => {
                        let v = read_x(&mut gb, rt, 64, false);
                        gb.write_reg("tpidr_el0", v, "replace");
                        pc = next_pc;
                        continue;
                    }
                    0x5a20 => {
                        let v = read_x(&mut gb, rt, 64, false);
                        gb.write_reg("fpcr", v, "replace");
                        pc = next_pc;
                        continue;
                    }
                    0x5a21 => {
                        let v = read_x(&mut gb, rt, 64, false);
                        gb.write_reg("fpsr", v, "replace");
                        pc = next_pc;
                        continue;
                    }
                    _ => {}
                }
            }
            // DC ZVA, Xt (zero 64-byte aligned block)
            if insn & 0xffff_ffe0 == 0xd50b_7420 {
                let rt = (insn & 31) as u8;
                let base = read_x(&mut gb, rt, 64, false);
                let aligned = gb.alu("and", base, Atom::int(!63u64, 64), 64);
                for off in (0..64i64).step_by(8) {
                    let a = if off == 0 {
                        aligned
                    } else {
                        gb.add_imm(aligned, off, 64)
                    };
                    gb.store(a, Atom::int(0, 64));
                }
                pc = next_pc;
                continue;
            }
            // CLREX: clear local exclusive monitor
            if insn & 0xffff_f0ff == 0xd503_305f {
                gb.write_reg("lr_size", Atom::int(0, 64), "replace");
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
                        write_x(&mut gb, 30, Atom::int(next_pc, 64), false);
                        break Terminator::Goto { target };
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
            if insn & 0x7e00_0000 == 0x3600_0000 {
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
                        let target = read_x(&mut gb, rn, 64, false);
                        break Terminator::IndirectJump {
                            target,
                            allowed: Vec::new(),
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
                        write_x(&mut gb, 30, Atom::int(next_pc, 64), false);
                        break Terminator::IndirectJump {
                            target,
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
                let offset = if is_page { imm.wrapping_shl(12) } else { imm };
                let base = if is_page { pc & !0xfff } else { pc };
                let value = base.wrapping_add(offset as u64);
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
                    let af = gb.alu_flags("and", r, r, bits);
                    gb.write_logic_flags(af.zero, af.sign);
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
                    let af = gb.alu_flags("and", r, r, bits);
                    gb.write_logic_flags(af.zero, af.sign);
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
                        let signed = opcode == 3;
                        let int_min = 1u64 << (bits - 1);
                        let all_ones = if bits == 64 { u64::MAX } else { 0xffff_ffff };
                        let is_zero = gb.alu_flags("sub", b, Atom::int(0, bits), bits).zero;
                        let is_ovf = if signed {
                            let a_min = gb.alu_flags("sub", a, Atom::int(int_min, bits), bits).zero;
                            let b_m1 = gb.alu_flags("sub", b, Atom::int(all_ones, bits), bits).zero;
                            gb.bool_and(a_min, b_m1)
                        } else {
                            Atom::bool(false)
                        };
                        let special = gb.bool_or(is_zero, is_ovf);
                        let safe_b = gb.select(special, Atom::int(1, bits), b);
                        let high = if signed {
                            gb.alu("ashr", a, Atom::int((bits - 1) as u64, bits), bits)
                        } else {
                            Atom::int(0, bits)
                        };
                        let out = gb.fresh(chimera_ir::Ty::Bits(bits));
                        gb.effects.push(Effect::Div {
                            out,
                            lhs: a,
                            high,
                            rhs: safe_b,
                            signed,
                            remainder: false,
                        });
                        let with_ovf = if signed {
                            gb.select(is_ovf, Atom::int(int_min, bits), Gb::atom(out))
                        } else {
                            Gb::atom(out)
                        };
                        gb.select(is_zero, Atom::int(0, bits), with_ovf)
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
            if insn & 0x3f20_0c00 == 0x3820_0800 {
                let size = (insn >> 30) & 3;
                let opc = (insn >> 22) & 3;
                let rm = ((insn >> 16) & 31) as u8;
                let option = (insn >> 13) & 7;
                let s_bit = (insn >> 12) & 1 == 1;
                let rn = ((insn >> 5) & 31) as u8;
                let rt = (insn & 31) as u8;
                let base = read_x(&mut gb, rn, 64, true);
                let idx_raw = match option {
                    2 => {
                        let v = read_x(&mut gb, rm, 32, false);
                        gb.resize(v, 64)
                    }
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
                if let Some(term) = lower_load_store(
                    &mut gb,
                    size,
                    opc,
                    addr,
                    rt,
                    pc,
                    raw,
                    cfg,
                    &mut unimplemented_pcs,
                )? {
                    break term;
                }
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
            if insn & 0x3f00_0000 == 0x3900_0000 {
                let size = (insn >> 30) & 3;
                let opc = (insn >> 22) & 3;
                let imm12 = ((insn >> 10) & 0xfff) as u64;
                let rn = ((insn >> 5) & 31) as u8;
                let rt = (insn & 31) as u8;
                let disp = (imm12 << size) as i64;
                let base = read_x(&mut gb, rn, 64, true);
                let addr = gb.add_imm(base, disp, 64);
                if let Some(term) = lower_load_store(
                    &mut gb,
                    size,
                    opc,
                    addr,
                    rt,
                    pc,
                    raw,
                    cfg,
                    &mut unimplemented_pcs,
                )? {
                    break term;
                }
                pc = next_pc;
                continue;
            }

            // Load/store register (unscaled / pre-index / post-index immediate)
            if insn & 0x3f20_0c00 == 0x3800_0000
                || insn & 0x3f20_0c00 == 0x3800_0400
                || insn & 0x3f20_0c00 == 0x3800_0c00
            {
                let size = (insn >> 30) & 3;
                let opc = (insn >> 22) & 3;
                let imm9 = sext(((insn >> 12) & 0x1ff) as u64, 9);
                let rn = ((insn >> 5) & 31) as u8;
                let rt = (insn & 31) as u8;
                let mode_bits = (insn >> 10) & 3;
                let post = mode_bits == 1;
                let pre = mode_bits == 3;
                // rn == 31 is SP (valid for pre/post-index stack operations).
                let base = read_x(&mut gb, rn, 64, true);
                let addr = if post {
                    base
                } else {
                    gb.add_imm(base, imm9, 64)
                };
                if let Some(term) = lower_load_store(
                    &mut gb,
                    size,
                    opc,
                    addr,
                    rt,
                    pc,
                    raw,
                    cfg,
                    &mut unimplemented_pcs,
                )? {
                    break term;
                }
                if post || pre {
                    let updated = gb.add_imm(base, imm9, 64);
                    write_x(&mut gb, rn, updated, true);
                }
                pc = next_pc;
                continue;
            }

            // Load register (literal)
            if insn & 0x3f00_0000 == 0x1800_0000 {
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
                if !(offset || pre || post) {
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

            // Add/Subtract with carry: ADC / ADCS / SBC / SBCS
            if insn & 0x1fe0_fc00 == 0x1a00_0000 {
                let sf = (insn >> 31) & 1 == 1;
                let is_sub = (insn >> 30) & 1 == 1;
                let set_flags = (insn >> 29) & 1 == 1;
                let rm = ((insn >> 16) & 31) as u8;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                let bits = if sf { 64 } else { 32 };
                let lhs = read_x(&mut gb, rn, bits, false);
                let rhs = read_x(&mut gb, rm, bits, false);
                let cf = gb.read_flag("CF");
                // ARM SBC uses borrow = !CF; ADC uses carry = CF.
                let carry_in = if is_sub { gb.bool_not(cf) } else { cf };
                let out = gb.fresh(Ty::Bits(bits));
                let z = gb.fresh(Ty::Bool);
                let s = gb.fresh(Ty::Bool);
                let c = gb.fresh(Ty::Bool);
                let o = gb.fresh(Ty::Bool);
                let flags = if set_flags {
                    vec![
                        ("zero".into(), z),
                        ("sign".into(), s),
                        ("carry".into(), c),
                        ("overflow".into(), o),
                    ]
                } else {
                    vec![]
                };
                gb.effects.push(Effect::AluCarry {
                    out,
                    alu: if is_sub { "sbb" } else { "adc" }.into(),
                    lhs,
                    rhs,
                    carry_in,
                    flags,
                });
                if set_flags {
                    let arm_c = if is_sub {
                        gb.bool_not(Gb::atom(c))
                    } else {
                        Gb::atom(c)
                    };
                    gb.write_flag("ZF", Some(Gb::atom(z)));
                    gb.write_flag("SF", Some(Gb::atom(s)));
                    gb.write_flag("CF", Some(arm_c));
                    gb.write_flag("OF", Some(Gb::atom(o)));
                }
                write_x(&mut gb, rd, Gb::atom(out), false);
                pc = next_pc;
                continue;
            }

            // Conditional compare: CCMP / CCMN (register & immediate)
            if insn & 0x3fe0_0410 == 0x3a40_0000 {
                let sf = (insn >> 31) & 1 == 1;
                let is_sub = (insn >> 30) & 1 == 1; // 1=CCMP, 0=CCMN
                let is_imm = (insn >> 11) & 1 == 1;
                let rm_imm = ((insn >> 16) & 31) as u8;
                let cond_code = ((insn >> 12) & 15) as u8;
                let rn = ((insn >> 5) & 31) as u8;
                let nzcv = insn & 15;
                let bits = if sf { 64 } else { 32 };
                let cond = arm_cond(&mut gb, cond_code);
                let lhs = read_x(&mut gb, rn, bits, false);
                let rhs = if is_imm {
                    Atom::int(rm_imm as u64, bits)
                } else {
                    read_x(&mut gb, rm_imm, bits, false)
                };
                let af = gb.alu_flags(if is_sub { "sub" } else { "add" }, lhs, rhs, bits);
                let raw_c = af.carry.unwrap_or_else(|| Atom::bool(false));
                let cmp_c = if is_sub { gb.bool_not(raw_c) } else { raw_c };
                let raw_v = af.overflow.unwrap_or_else(|| Atom::bool(false));
                let not_cond = gb.bool_not(cond);
                let sel_b = |g: &mut Gb, t: Atom, f_bit: bool| -> Atom {
                    let a = g.bool_and(cond, t);
                    let b = g.bool_and(not_cond, Atom::bool(f_bit));
                    g.bool_or(a, b)
                };
                let n_val = sel_b(&mut gb, af.sign, (nzcv >> 3) & 1 == 1);
                let z_val = sel_b(&mut gb, af.zero, (nzcv >> 2) & 1 == 1);
                let c_val = sel_b(&mut gb, cmp_c, (nzcv >> 1) & 1 == 1);
                let v_val = sel_b(&mut gb, raw_v, nzcv & 1 == 1);
                gb.write_flag("SF", Some(n_val));
                gb.write_flag("ZF", Some(z_val));
                gb.write_flag("CF", Some(c_val));
                gb.write_flag("OF", Some(v_val));
                pc = next_pc;
                continue;
            }

            // Data-processing (1 source): CLZ, REV, REV16, REV32
            if insn & 0x5fe0_0000 == 0x5ac0_0000 {
                let sf = (insn >> 31) & 1 == 1;
                let opcode2 = (insn >> 16) & 31;
                let opcode = (insn >> 10) & 63;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                let bits = if sf { 64 } else { 32 };
                if opcode2 == 0 {
                    let src_val = read_x(&mut gb, rn, bits, false);
                    match opcode {
                        0x04 => {
                            // CLZ
                            let out = gb.fresh(Ty::Bits(bits));
                            gb.effects.push(Effect::BitOp {
                                out,
                                bit_op: "clz".into(),
                                src: src_val,
                            });
                            write_x(&mut gb, rd, Gb::atom(out), false);
                            pc = next_pc;
                            continue;
                        }
                        0x02 if !sf => {
                            // REV32 (32-bit) -> bswap 32
                            let out = gb.fresh(Ty::Bits(32));
                            gb.effects.push(Effect::BitOp {
                                out,
                                bit_op: "bswap".into(),
                                src: src_val,
                            });
                            write_x(&mut gb, rd, Gb::atom(out), false);
                            pc = next_pc;
                            continue;
                        }
                        0x03 if sf => {
                            // REV (64-bit) -> bswap 64
                            let out = gb.fresh(Ty::Bits(64));
                            gb.effects.push(Effect::BitOp {
                                out,
                                bit_op: "bswap".into(),
                                src: src_val,
                            });
                            write_x(&mut gb, rd, Gb::atom(out), false);
                            pc = next_pc;
                            continue;
                        }
                        0x02 if sf => {
                            // REV32 (64-bit): bswap each 32-bit half
                            let lo = gb.resize(src_val, 32);
                            let hi64 = gb.alu("lshr", src_val, Atom::int(32, 64), 64);
                            let hi = gb.resize(hi64, 32);
                            let blo = gb.fresh(Ty::Bits(32));
                            gb.effects.push(Effect::BitOp {
                                out: blo,
                                bit_op: "bswap".into(),
                                src: lo,
                            });
                            let bhi = gb.fresh(Ty::Bits(32));
                            gb.effects.push(Effect::BitOp {
                                out: bhi,
                                bit_op: "bswap".into(),
                                src: hi,
                            });
                            let lo64 = gb.resize(Gb::atom(blo), 64);
                            let hi64_s = {
                                let bhi64 = gb.resize(Gb::atom(bhi), 64);
                                gb.alu("shl", bhi64, Atom::int(32, 64), 64)
                            };
                            let res = gb.alu("or", lo64, hi64_s, 64);
                            write_x(&mut gb, rd, res, false);
                            pc = next_pc;
                            continue;
                        }
                        0x01 => {
                            // REV16: swap bytes within each 16-bit halfword
                            let lo_mask = if sf {
                                0x00ff_00ff_00ff_00ffu64
                            } else {
                                0x00ff_00ffu64
                            };
                            let hi_mask = if sf {
                                0xff00_ff00_ff00_ff00u64
                            } else {
                                0xff00_ff00u64
                            };
                            let a = gb.alu("and", src_val, Atom::int(lo_mask, bits), bits);
                            let a_sh = gb.alu("shl", a, Atom::int(8, bits), bits);
                            let b = gb.alu("and", src_val, Atom::int(hi_mask, bits), bits);
                            let b_sh = gb.alu("lshr", b, Atom::int(8, bits), bits);
                            let res = gb.alu("or", a_sh, b_sh, bits);
                            write_x(&mut gb, rd, res, false);
                            pc = next_pc;
                            continue;
                        }
                        _ => {}
                    }
                }
            }

            // Load-Acquire / Store-Release & Exclusive Load/Store: LDAR/STLR/LDXR/STXR/LDAXR/STLXR
            if insn & 0x3f00_0000 == 0x0800_0000 {
                let size = (insn >> 30) & 3;
                let bits = 8u8 << size;
                let o2 = (insn >> 23) & 1;
                let is_load = (insn >> 22) & 1 == 1;
                let o1 = (insn >> 21) & 1;
                let rs = ((insn >> 16) & 31) as u8;
                let o0 = (insn >> 15) & 1; // 1 = acquire/release
                let rn = ((insn >> 5) & 31) as u8;
                let rt = (insn & 31) as u8;
                let addr = read_x(&mut gb, rn, 64, true);
                if o2 == 1 && o1 == 0 && o0 == 1 {
                    // LDAR / STLR (non-exclusive)
                    if is_load {
                        let v = gb.load(addr, bits);
                        gb.effects.push(Effect::Fence {
                            ordering: "seq_cst".into(),
                        });
                        let _rv = gb.resize(v, if bits == 64 { 64 } else { 32 });
                        write_x(&mut gb, rt, _rv, false);
                    } else {
                        gb.effects.push(Effect::Fence {
                            ordering: "seq_cst".into(),
                        });
                        let s = read_x(&mut gb, rt, bits, false);
                        gb.store(addr, s);
                    }
                    pc = next_pc;
                    continue;
                } else if o2 == 0 && o1 == 0 {
                    // LDXR / LDAXR / STXR / STLXR (exclusive with reservation tracking)
                    if is_load {
                        let v = gb.load(addr, bits);
                        if o0 == 1 {
                            gb.effects.push(Effect::Fence {
                                ordering: "seq_cst".into(),
                            });
                        }
                        gb.write_reg("lr_addr", addr, "replace");
                        gb.write_reg("lr_size", Atom::int((bits / 8) as u64, 64), "replace");
                        let _rv = gb.resize(v, if bits == 64 { 64 } else { 32 });
                        write_x(&mut gb, rt, _rv, false);
                    } else {
                        if o0 == 1 {
                            gb.effects.push(Effect::Fence {
                                ordering: "seq_cst".into(),
                            });
                        }
                        let r_addr = gb.read_reg("lr_addr", 64);
                        let r_size = gb.read_reg("lr_size", 64);
                        let addr_diff = gb.alu("sub", r_addr, addr, 64);
                        let addr_eq = gb.is_zero(addr_diff);
                        let size_eq = gb.is_equal(r_size, (bits / 8) as u64);
                        let ok = gb.bool_and(addr_eq, size_eq);
                        let old_val = gb.load(addr, bits);
                        let new_val = read_x(&mut gb, rt, bits, false);
                        let to_store = gb.select(ok, new_val, old_val);
                        gb.store(addr, to_store);
                        gb.write_reg("lr_size", Atom::int(0, 64), "replace");
                        // STXR status: 0 on success, 1 on failure
                        let status = gb.select(ok, Atom::int(0, 32), Atom::int(1, 32));
                        write_x(&mut gb, rs, status, false);
                    }
                    pc = next_pc;
                    continue;
                }
            }

            // LSE Atomics: LDADD/LDCLR/LDEOR/LDSET/SWP & CAS
            if insn & 0x3b20_0c00 == 0x3820_0000 && ((insn >> 21) & 1 == 1) {
                let size = (insn >> 30) & 3;
                let bits = 8u8 << size;
                let rs = ((insn >> 16) & 31) as u8;
                let opc = (insn >> 12) & 7;
                let rn = ((insn >> 5) & 31) as u8;
                let rt = (insn & 31) as u8;
                let is_swp = (insn >> 15) & 1 == 1 && opc == 0;
                let rmw_op = if is_swp {
                    Some("xchg")
                } else {
                    match opc {
                        0 => Some("add"),
                        1 => Some("and"), // LDCLR uses ~rs
                        2 => Some("xor"),
                        3 => Some("or"),
                        _ => None,
                    }
                };
                if let Some(op) = rmw_op {
                    let addr = read_x(&mut gb, rn, 64, true);
                    let mut val = read_x(&mut gb, rs, bits, false);
                    if !is_swp && opc == 1 {
                        val = gb.alu("xor", val, Atom::int(mask_bits(bits), bits), bits);
                    }
                    let out = gb.fresh(Ty::Bits(bits));
                    gb.effects.push(Effect::AtomicRmw {
                        out,
                        rmw_op: op.into(),
                        addr,
                        src: val,
                    });
                    let _rv = gb.resize(Gb::atom(out), if bits == 64 { 64 } else { 32 });
                    write_x(&mut gb, rt, _rv, false);
                    pc = next_pc;
                    continue;
                }
            }
            // LSE CAS / CASA / CASL / CASAL
            if insn & 0x3fa0_7c00 == 0x08a0_7c00 {
                let size = (insn >> 30) & 3;
                let bits = 8u8 << size;
                let rs = ((insn >> 16) & 31) as u8;
                let rn = ((insn >> 5) & 31) as u8;
                let rt = (insn & 31) as u8;
                let addr = read_x(&mut gb, rn, 64, true);
                let expected = read_x(&mut gb, rs, bits, false);
                let desired = read_x(&mut gb, rt, bits, false);
                let old_out = gb.fresh(Ty::Bits(bits));
                let ok_out = gb.fresh(Ty::Bool);
                gb.effects.push(Effect::CmpXchg {
                    out: old_out,
                    exchanged: ok_out,
                    addr,
                    expected,
                    desired,
                });
                let _rv = gb.resize(Gb::atom(old_out), if bits == 64 { 64 } else { 32 });
                write_x(&mut gb, rs, _rv, false);
                pc = next_pc;
                continue;
            }

            // SIMD/FP Load/Store (unsigned immediate): LDR/STR Bt/Ht/St/Dt/Qt
            if insn & 0x3f00_0000 == 0x3d00_0000 {
                let size = (insn >> 30) & 3;
                let opc = (insn >> 22) & 3;
                let imm12 = ((insn >> 10) & 0xfff) as u64;
                let rn = ((insn >> 5) & 31) as u8;
                let rt = (insn & 31) as u8;
                let is_q = size == 0 && (opc & 2) != 0;
                let is_load = (opc & 1) == 1;
                let scale = if is_q { 4 } else { size };
                let base = read_x(&mut gb, rn, 64, true);
                let addr = gb.add_imm(base, (imm12 << scale) as i64, 64);
                if is_q {
                    if is_load {
                        let v = vfresh(&mut gb, &mut next_vtmp);
                        gb.effects.push(Effect::VLoad {
                            out: v,
                            addr,
                            alignment: 1,
                        });
                        write_v(&mut gb, rt, v);
                    } else {
                        let v = read_v(&mut gb, &mut next_vtmp, rt);
                        gb.effects.push(Effect::VStore {
                            addr,
                            src: v,
                            alignment: 1,
                        });
                    }
                    pc = next_pc;
                    continue;
                } else if size == 3 {
                    // 64-bit Dt
                    if is_load {
                        let v = vfresh(&mut gb, &mut next_vtmp);
                        gb.effects.push(Effect::VLoadQ { out: v, addr });
                        write_v(&mut gb, rt, v);
                    } else {
                        let v = read_v(&mut gb, &mut next_vtmp, rt);
                        gb.effects.push(Effect::VStoreQ { addr, src: v });
                    }
                    pc = next_pc;
                    continue;
                } else if size == 2 {
                    // 32-bit St
                    if is_load {
                        let v = vfresh(&mut gb, &mut next_vtmp);
                        gb.effects.push(Effect::VLoadD { out: v, addr });
                        write_v(&mut gb, rt, v);
                    } else {
                        let v = read_v(&mut gb, &mut next_vtmp, rt);
                        gb.effects.push(Effect::VStoreD { addr, src: v });
                    }
                    pc = next_pc;
                    continue;
                } else if size == 0 || size == 1 {
                    // 8-bit Bt or 16-bit Ht
                    let bits: u8 = if size == 0 { 8 } else { 16 };
                    if is_load {
                        let raw_val = gb.load(addr, bits);
                        let val32 = gb.resize(raw_val, 32);
                        let v = vfresh(&mut gb, &mut next_vtmp);
                        gb.effects.push(Effect::VMovD { out: v, src: val32 });
                        write_v(&mut gb, rt, v);
                    } else {
                        let v = read_v(&mut gb, &mut next_vtmp, rt);
                        let d = gb.fresh(Ty::Bits(32));
                        gb.effects.push(Effect::VExtractD { out: d, src: v });
                        let val = gb.resize(Gb::atom(d), bits);
                        gb.store(addr, val);
                    }
                    pc = next_pc;
                    continue;
                }
            }

            // SIMD/FP Load/Store (unscaled / pre-index / post-index): LDUR/STUR/LDR/STR St/Dt/Qt
            if insn & 0x3f20_0c00 == 0x3c00_0000
                || insn & 0x3f20_0c00 == 0x3c00_0400
                || insn & 0x3f20_0c00 == 0x3c00_0c00
            {
                let size = (insn >> 30) & 3;
                let opc = (insn >> 22) & 3;
                let imm9 = sext(((insn >> 12) & 0x1ff) as u64, 9);
                let rn = ((insn >> 5) & 31) as u8;
                let rt = (insn & 31) as u8;
                let mode_bits = (insn >> 10) & 3;
                let post = mode_bits == 1;
                let pre = mode_bits == 3;
                let is_q = size == 0 && (opc & 2) != 0;
                let is_load = (opc & 1) == 1;
                if is_q || size == 2 || size == 3 {
                    let base = read_x(&mut gb, rn, 64, true);
                    let addr = if post {
                        base
                    } else {
                        gb.add_imm(base, imm9, 64)
                    };
                    if is_q {
                        if is_load {
                            let v = vfresh(&mut gb, &mut next_vtmp);
                            gb.effects.push(Effect::VLoad {
                                out: v,
                                addr,
                                alignment: 1,
                            });
                            write_v(&mut gb, rt, v);
                        } else {
                            let v = read_v(&mut gb, &mut next_vtmp, rt);
                            gb.effects.push(Effect::VStore {
                                addr,
                                src: v,
                                alignment: 1,
                            });
                        }
                    } else if size == 3 {
                        if is_load {
                            let v = vfresh(&mut gb, &mut next_vtmp);
                            gb.effects.push(Effect::VLoadQ { out: v, addr });
                            write_v(&mut gb, rt, v);
                        } else {
                            let v = read_v(&mut gb, &mut next_vtmp, rt);
                            gb.effects.push(Effect::VStoreQ { addr, src: v });
                        }
                    } else if is_load {
                        let v = vfresh(&mut gb, &mut next_vtmp);
                        gb.effects.push(Effect::VLoadD { out: v, addr });
                        write_v(&mut gb, rt, v);
                    } else {
                        let v = read_v(&mut gb, &mut next_vtmp, rt);
                        gb.effects.push(Effect::VStoreD { addr, src: v });
                    }
                    if pre || post {
                        let updated = gb.add_imm(base, imm9, 64);
                        write_x(&mut gb, rn, updated, true);
                    }
                    pc = next_pc;
                    continue;
                }
            }

            // SIMD/FP LDP / STP (S, D, Q pairs)
            if (insn >> 25) & 0x1f == 0x16 {
                let opc = (insn >> 30) & 3;
                let mode = (insn >> 23) & 3;
                let is_load = (insn >> 22) & 1 == 1;
                let imm7 = sext(((insn >> 15) & 0x7f) as u64, 7);
                let rt2 = ((insn >> 10) & 31) as u8;
                let rn = ((insn >> 5) & 31) as u8;
                let rt = (insn & 31) as u8;
                let post = mode == 1;
                let offset = mode == 2;
                let pre = mode == 3;
                if (offset || pre || post) && opc <= 2 {
                    let scale = match opc {
                        0 => 2i64,
                        1 => 3i64,
                        _ => 4i64,
                    };
                    let stride = 1i64 << scale;
                    let disp = imm7 << scale;
                    let base = read_x(&mut gb, rn, 64, true);
                    let addr = if post {
                        base
                    } else {
                        gb.add_imm(base, disp, 64)
                    };
                    let addr2 = gb.add_imm(addr, stride, 64);
                    for (r_target, a) in [(rt, addr), (rt2, addr2)] {
                        if is_load {
                            let v = vfresh(&mut gb, &mut next_vtmp);
                            match opc {
                                0 => gb.effects.push(Effect::VLoadD { out: v, addr: a }),
                                1 => gb.effects.push(Effect::VLoadQ { out: v, addr: a }),
                                _ => gb.effects.push(Effect::VLoad {
                                    out: v,
                                    addr: a,
                                    alignment: 1,
                                }),
                            }
                            write_v(&mut gb, r_target, v);
                        } else {
                            let v = read_v(&mut gb, &mut next_vtmp, r_target);
                            match opc {
                                0 => gb.effects.push(Effect::VStoreD { addr: a, src: v }),
                                1 => gb.effects.push(Effect::VStoreQ { addr: a, src: v }),
                                _ => gb.effects.push(Effect::VStore {
                                    addr: a,
                                    src: v,
                                    alignment: 1,
                                }),
                            }
                        }
                    }
                    if pre || post {
                        let updated = gb.add_imm(base, disp, 64);
                        write_x(&mut gb, rn, updated, true);
                    }
                    pc = next_pc;
                    continue;
                }
            }

            // SIMD/FP literal LDR (St/Dt/Qt)
            if insn & 0x3f00_0000 == 0x1c00_0000 {
                let opc = (insn >> 30) & 3;
                let rt = (insn & 31) as u8;
                let imm = sext(((insn >> 5) & 0x7ffff) as u64, 19) << 2;
                let addr = Atom::int((pc as i64).wrapping_add(imm) as u64, 64);
                if opc <= 2 {
                    let v = vfresh(&mut gb, &mut next_vtmp);
                    match opc {
                        0 => gb.effects.push(Effect::VLoadD { out: v, addr }),
                        1 => gb.effects.push(Effect::VLoadQ { out: v, addr }),
                        _ => gb.effects.push(Effect::VLoad {
                            out: v,
                            addr,
                            alignment: 1,
                        }),
                    }
                    write_v(&mut gb, rt, v);
                    pc = next_pc;
                    continue;
                }
            }

            // AdvSIMD scalar FCVTZS/FCVTZU Sd/Dd, Sn/Dn (float -> signed/unsigned int in FP reg)
            if insn & 0x5fbf_fc00 == 0x5ea1_b800 {
                let sz = (insn >> 22) & 1; // 0 = f32->i32, 1 = f64->i64
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                let fv = read_v(&mut gb, &mut next_vtmp, rn);
                if sz == 1 {
                    let iv = gb.fresh(Ty::Bits(64));
                    gb.effects.push(Effect::VF64ToInt {
                        out: iv,
                        src: fv,
                        trunc: true,
                    });
                    let iv_a = Gb::atom(iv);
                    let lo32 = gb.resize(iv_a, 32);
                    let hi64 = gb.alu("lshr", iv_a, Atom::int(32, 64), 64);
                    let hi32 = gb.resize(hi64, 32);
                    let vlo = vfresh(&mut gb, &mut next_vtmp);
                    gb.effects.push(Effect::VMovD {
                        out: vlo,
                        src: lo32,
                    });
                    let vhi = vfresh(&mut gb, &mut next_vtmp);
                    gb.effects.push(Effect::VMovD {
                        out: vhi,
                        src: hi32,
                    });
                    let out = vfresh(&mut gb, &mut next_vtmp);
                    gb.effects.push(Effect::VShuffle {
                        out,
                        lhs: vlo,
                        rhs: vhi,
                        kind: "punpckldq".into(),
                        imm8: 0,
                        width: 128,
                    });
                    write_v(&mut gb, rd, out);
                } else {
                    let iv = gb.fresh(Ty::Bits(32));
                    gb.effects.push(Effect::VF32ToInt {
                        out: iv,
                        src: fv,
                        trunc: true,
                    });
                    let out = vfresh(&mut gb, &mut next_vtmp);
                    gb.effects.push(Effect::VMovD {
                        out,
                        src: Gb::atom(iv),
                    });
                    write_v(&mut gb, rd, out);
                }
                pc = next_pc;
                continue;
            }

            // Scalar FP immediate: FMOV Sd/Dd, #imm8 (expanded 8-bit IEEE-754 float)
            if insn & 0x5f20_1fe0 == 0x1e20_1000 {
                let ftype = (insn >> 22) & 3;
                let imm8 = (insn >> 13) & 0xff;
                let rd = (insn & 31) as u8;
                if ftype == 0 || ftype == 1 {
                    let sign = ((imm8 >> 7) & 1) as u64;
                    let exp_b = ((imm8 >> 6) & 1) as u64;
                    let exp_lo = ((imm8 >> 4) & 3) as u64;
                    let frac = (imm8 & 0xf) as u64;
                    let mut bytes = [0u8; 16];
                    if ftype == 1 {
                        let exp =
                            ((1 - exp_b) << 10) | (if exp_b != 0 { 0x3fc } else { 0 }) | exp_lo;
                        let bits = (sign << 63) | (exp << 52) | (frac << 48);
                        bytes[..8].copy_from_slice(&bits.to_le_bytes());
                    } else {
                        let exp = ((1 - exp_b) << 7) | (if exp_b != 0 { 0x7c } else { 0 }) | exp_lo;
                        let bits = ((sign << 31) | (exp << 23) | (frac << 19)) as u32;
                        bytes[..4].copy_from_slice(&bits.to_le_bytes());
                    }
                    let out = vfresh(&mut gb, &mut next_vtmp);
                    gb.effects.push(Effect::VConst {
                        out,
                        data: bytes.to_vec(),
                    });
                    write_v(&mut gb, rd, out);
                    pc = next_pc;
                    continue;
                }
            }

            // Scalar FP data-processing (3 sources): FMADD/FMSUB/FNMADD/FNMSUB
            if insn & 0x5f20_0000 == 0x1f00_0000 {
                let ftype = (insn >> 22) & 3;
                let o1 = (insn >> 21) & 1;
                let rm = ((insn >> 16) & 31) as u8;
                let o0 = (insn >> 15) & 1;
                let ra = ((insn >> 10) & 31) as u8;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                if ftype == 0 || ftype == 1 {
                    let vn = read_v(&mut gb, &mut next_vtmp, rn);
                    let vm = read_v(&mut gb, &mut next_vtmp, rm);
                    let va = read_v(&mut gb, &mut next_vtmp, ra);
                    let prod = vfresh(&mut gb, &mut next_vtmp);
                    if ftype == 1 {
                        gb.effects.push(Effect::VF64Bin {
                            out: prod,
                            fop: "mul".into(),
                            lhs: vn,
                            rhs: vm,
                        });
                    } else {
                        gb.effects.push(Effect::VF32Bin {
                            out: prod,
                            fop: "mul".into(),
                            lhs: vn,
                            rhs: vm,
                        });
                    }
                    let lhs_a = if o1 == 1 {
                        let mut bytes = [0u8; 16];
                        if ftype == 1 {
                            bytes[..8].copy_from_slice(&0x8000_0000_0000_0000u64.to_le_bytes());
                        } else {
                            bytes[..4].copy_from_slice(&0x8000_0000u32.to_le_bytes());
                        }
                        let mask_v = vfresh(&mut gb, &mut next_vtmp);
                        gb.effects.push(Effect::VConst {
                            out: mask_v,
                            data: bytes.to_vec(),
                        });
                        let neg_a = vfresh(&mut gb, &mut next_vtmp);
                        gb.effects.push(Effect::VXor {
                            out: neg_a,
                            lhs: va,
                            rhs: mask_v,
                        });
                        neg_a
                    } else {
                        va
                    };
                    let fop = if (o1 ^ o0) == 0 { "add" } else { "sub" };
                    let out = vfresh(&mut gb, &mut next_vtmp);
                    if ftype == 1 {
                        gb.effects.push(Effect::VF64Bin {
                            out,
                            fop: fop.into(),
                            lhs: lhs_a,
                            rhs: prod,
                        });
                    } else {
                        gb.effects.push(Effect::VF32Bin {
                            out,
                            fop: fop.into(),
                            lhs: lhs_a,
                            rhs: prod,
                        });
                    }
                    write_v(&mut gb, rd, out);
                    pc = next_pc;
                    continue;
                }
            }

            // Scalar AdvSIMD modified immediate: MOVI Dd, #imm64 (0x2f00_e400)
            if insn & 0xfff8_fc00 == 0x2f00_e400 {
                let abc = (insn >> 16) & 7;
                let defgh = (insn >> 5) & 0x1f;
                let imm8 = ((abc << 5) | defgh) as u8;
                let rd = (insn & 31) as u8;
                let mut val: u64 = 0;
                for bit in 0..8 {
                    if (imm8 >> bit) & 1 != 0 {
                        val |= 0xffu64 << (bit * 8);
                    }
                }
                let mut bytes = [0u8; 16];
                bytes[..8].copy_from_slice(&val.to_le_bytes());
                let out = vfresh(&mut gb, &mut next_vtmp);
                gb.effects.push(Effect::VConst {
                    out,
                    data: bytes.to_vec(),
                });
                write_v(&mut gb, rd, out);
                pc = next_pc;
                continue;
            }

            // Scalar FP data-processing (2 source): FADD/FSUB/FMUL/FDIV/FMAX/FMIN
            if insn & 0x5f20_0c00 == 0x1e20_0800 {
                let ftype = (insn >> 22) & 3;
                let rm = ((insn >> 16) & 31) as u8;
                let opcode = (insn >> 12) & 15;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                let op_name = match opcode {
                    0 => Some("mul"),
                    1 => Some("div"),
                    2 => Some("add"),
                    3 => Some("sub"),
                    4 => Some("max"),
                    5 => Some("min"),
                    _ => None,
                };
                if let (Some(op), true) = (op_name, ftype == 0 || ftype == 1) {
                    let lhs = read_v(&mut gb, &mut next_vtmp, rn);
                    let rhs = read_v(&mut gb, &mut next_vtmp, rm);
                    let out = vfresh(&mut gb, &mut next_vtmp);
                    if ftype == 1 {
                        gb.effects.push(Effect::VF64Bin {
                            out,
                            fop: op.into(),
                            lhs,
                            rhs,
                        });
                    } else {
                        gb.effects.push(Effect::VF32Bin {
                            out,
                            fop: op.into(),
                            lhs,
                            rhs,
                        });
                    }
                    write_v(&mut gb, rd, out);
                    pc = next_pc;
                    continue;
                }
            }

            // Scalar FP data-processing (1 source): FMOV/FABS/FNEG/FSQRT/FCVT/FRINT*
            if insn & 0x5f20_7c00 == 0x1e20_4000 {
                let ftype = (insn >> 22) & 3;
                let opcode = (insn >> 15) & 63;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                if ftype == 0 || ftype == 1 {
                    let src_v = read_v(&mut gb, &mut next_vtmp, rn);
                    match opcode {
                        0x00 => {
                            // FMOV Dd, Dn / Sd, Sn
                            write_v(&mut gb, rd, src_v);
                            pc = next_pc;
                            continue;
                        }
                        0x01 | 0x02 => {
                            // FABS (0x01) / FNEG (0x02) via mask
                            let mut bytes = [0u8; 16];
                            if ftype == 1 {
                                let m: u64 = if opcode == 0x01 {
                                    0x7fff_ffff_ffff_ffff
                                } else {
                                    0x8000_0000_0000_0000
                                };
                                bytes[..8].copy_from_slice(&m.to_le_bytes());
                            } else {
                                let m: u32 = if opcode == 0x01 {
                                    0x7fff_ffff
                                } else {
                                    0x8000_0000
                                };
                                bytes[..4].copy_from_slice(&m.to_le_bytes());
                            }
                            let mask_v = vfresh(&mut gb, &mut next_vtmp);
                            gb.effects.push(Effect::VConst {
                                out: mask_v,
                                data: bytes.to_vec(),
                            });
                            let out = vfresh(&mut gb, &mut next_vtmp);
                            if opcode == 0x01 {
                                gb.effects.push(Effect::VAnd {
                                    out,
                                    lhs: src_v,
                                    rhs: mask_v,
                                });
                            } else {
                                gb.effects.push(Effect::VXor {
                                    out,
                                    lhs: src_v,
                                    rhs: mask_v,
                                });
                            }
                            write_v(&mut gb, rd, out);
                            pc = next_pc;
                            continue;
                        }
                        0x03 => {
                            // FSQRT
                            let out = vfresh(&mut gb, &mut next_vtmp);
                            if ftype == 1 {
                                gb.effects.push(Effect::VF64Sqrt {
                                    out,
                                    dst: src_v,
                                    src: src_v,
                                });
                            } else {
                                gb.effects.push(Effect::VF32Sqrt {
                                    out,
                                    dst: src_v,
                                    src: src_v,
                                });
                            }
                            write_v(&mut gb, rd, out);
                            pc = next_pc;
                            continue;
                        }
                        0x04 if ftype == 1 => {
                            // FCVT Sd, Dn (f64 -> f32)
                            let out = vfresh(&mut gb, &mut next_vtmp);
                            gb.effects.push(Effect::VF64ToF32 {
                                out,
                                dst: src_v,
                                src: src_v,
                            });
                            write_v(&mut gb, rd, out);
                            pc = next_pc;
                            continue;
                        }
                        0x05 if ftype == 0 => {
                            // FCVT Dd, Sn (f32 -> f64)
                            let out = vfresh(&mut gb, &mut next_vtmp);
                            gb.effects.push(Effect::VF32ToF64 {
                                out,
                                dst: src_v,
                                src: src_v,
                            });
                            write_v(&mut gb, rd, out);
                            pc = next_pc;
                            continue;
                        }
                        0x08..=0x0b if ftype == 1 => {
                            // FRINTN(0)/FRINTP(2)/FRINTM(1)/FRINTZ(3) -> VF64Round
                            let mode: u8 = match opcode {
                                0x08 => 0,
                                0x09 => 2,
                                0x0a => 1,
                                _ => 3,
                            };
                            let out = vfresh(&mut gb, &mut next_vtmp);
                            gb.effects.push(Effect::VF64Round {
                                out,
                                dst: src_v,
                                src: src_v,
                                mode,
                            });
                            write_v(&mut gb, rd, out);
                            pc = next_pc;
                            continue;
                        }
                        _ => {}
                    }
                }
            }

            // Scalar fixed-point to FP conversion: SCVTF (fixed-point, scalar)
            // Encoding: sf 0 0 11110 ftype 0 00 010 scale[5:0] Rn Rd
            if insn & 0x5f3f_0000 == 0x1e02_0000 {
                let sf = (insn >> 31) & 1 == 1;
                let ftype = (insn >> 22) & 3;
                let scale = ((insn >> 10) & 0x3f) as i32;
                let fbits = 64 - scale;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                let int_bits = if sf { 64 } else { 32 };
                if (ftype == 0 || ftype == 1) && fbits > 0 && fbits <= 64 {
                    let iv = read_x(&mut gb, rn, int_bits, false);
                    let zero_v = vfresh(&mut gb, &mut next_vtmp);
                    gb.effects.push(Effect::VConst {
                        out: zero_v,
                        data: vec![0u8; 16],
                    });
                    let conv = vfresh(&mut gb, &mut next_vtmp);
                    let scale_v = vfresh(&mut gb, &mut next_vtmp);
                    let out = vfresh(&mut gb, &mut next_vtmp);
                    if ftype == 1 {
                        gb.effects.push(Effect::VF64FromInt {
                            out: conv,
                            dst: zero_v,
                            src: iv,
                        });
                        let factor: f64 = 2.0_f64.powi(-fbits);
                        let mut data = vec![0u8; 16];
                        data[..8].copy_from_slice(&factor.to_le_bytes());
                        gb.effects.push(Effect::VConst { out: scale_v, data });
                        gb.effects.push(Effect::VF64Bin {
                            out,
                            fop: "mul".into(),
                            lhs: conv,
                            rhs: scale_v,
                        });
                    } else {
                        gb.effects.push(Effect::VF32FromInt {
                            out: conv,
                            dst: zero_v,
                            src: iv,
                        });
                        let factor: f32 = 2.0_f32.powi(-fbits);
                        let mut data = vec![0u8; 16];
                        data[..4].copy_from_slice(&factor.to_le_bytes());
                        gb.effects.push(Effect::VConst { out: scale_v, data });
                        gb.effects.push(Effect::VF32Bin {
                            out,
                            fop: "mul".into(),
                            lhs: conv,
                            rhs: scale_v,
                        });
                    }
                    write_v(&mut gb, rd, out);
                    pc = next_pc;
                    continue;
                }
            }

            // Scalar FP <-> Integer conversions & FMOV GPR<->FP: SCVTF, FCVTZS, FCVTNS, FCVTPS, FCVTMS, FMOV
            if insn & 0x5f20_fc00 == 0x1e20_0000 {
                let sf = (insn >> 31) & 1 == 1;
                let ftype = (insn >> 22) & 3;
                let rmode = (insn >> 19) & 3;
                let opcode = (insn >> 16) & 7;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                let int_bits = if sf { 64 } else { 32 };
                if ftype == 0 || ftype == 1 {
                    match (rmode, opcode) {
                        (0, 2) => {
                            // SCVTF (signed int -> f32/f64)
                            let iv = read_x(&mut gb, rn, int_bits, false);
                            let zero_v = vfresh(&mut gb, &mut next_vtmp);
                            gb.effects.push(Effect::VConst {
                                out: zero_v,
                                data: vec![0u8; 16],
                            });
                            let out = vfresh(&mut gb, &mut next_vtmp);
                            if ftype == 1 {
                                gb.effects.push(Effect::VF64FromInt {
                                    out,
                                    dst: zero_v,
                                    src: iv,
                                });
                            } else {
                                gb.effects.push(Effect::VF32FromInt {
                                    out,
                                    dst: zero_v,
                                    src: iv,
                                });
                            }
                            write_v(&mut gb, rd, out);
                            pc = next_pc;
                            continue;
                        }
                        (0, 0) | (1, 0) | (2, 0) if ftype == 1 => {
                            // FCVTNS (rmode=0 -> nearest/0), FCVTPS (rmode=1 -> +inf/2), FCVTMS (rmode=2 -> -inf/1)
                            let fv = read_v(&mut gb, &mut next_vtmp, rn);
                            let mode: u8 = match rmode {
                                0 => 0,
                                1 => 2,
                                _ => 1,
                            };
                            let rounded = vfresh(&mut gb, &mut next_vtmp);
                            gb.effects.push(Effect::VF64Round {
                                out: rounded,
                                dst: fv,
                                src: fv,
                                mode,
                            });
                            let out = gb.fresh(Ty::Bits(int_bits));
                            gb.effects.push(Effect::VF64ToInt {
                                out,
                                src: rounded,
                                trunc: true,
                            });
                            write_x(&mut gb, rd, Gb::atom(out), false);
                            pc = next_pc;
                            continue;
                        }
                        (3, 0) => {
                            // FCVTZS (f32/f64 -> signed int, truncate)
                            let fv = read_v(&mut gb, &mut next_vtmp, rn);
                            let out = gb.fresh(Ty::Bits(int_bits));
                            if ftype == 1 {
                                gb.effects.push(Effect::VF64ToInt {
                                    out,
                                    src: fv,
                                    trunc: true,
                                });
                            } else {
                                gb.effects.push(Effect::VF32ToInt {
                                    out,
                                    src: fv,
                                    trunc: true,
                                });
                            }
                            write_x(&mut gb, rd, Gb::atom(out), false);
                            pc = next_pc;
                            continue;
                        }
                        (0, 6) if (ftype == 0 && !sf) || (ftype == 1 && sf) => {
                            // FMOV Wt, Sn or FMOV Xt, Dn (FP -> GPR)
                            let fv = read_v(&mut gb, &mut next_vtmp, rn);
                            if ftype == 0 {
                                let out = gb.fresh(Ty::Bits(32));
                                gb.effects.push(Effect::VExtractD { out, src: fv });
                                write_x(&mut gb, rd, Gb::atom(out), false);
                            } else {
                                // Store to stack scratch or VExtractD/lo+hi via VExtractD+VShuffle
                                let lo = gb.fresh(Ty::Bits(32));
                                gb.effects.push(Effect::VExtractD { out: lo, src: fv });
                                let shuf = vfresh(&mut gb, &mut next_vtmp);
                                gb.effects.push(Effect::VShuffle {
                                    out: shuf,
                                    lhs: fv,
                                    rhs: fv,
                                    kind: "pshufd".into(),
                                    imm8: 0x01,
                                    width: 128,
                                });
                                let hi = gb.fresh(Ty::Bits(32));
                                gb.effects.push(Effect::VExtractD { out: hi, src: shuf });
                                let lo64 = gb.resize(Gb::atom(lo), 64);
                                let hi64_ext = gb.resize(Gb::atom(hi), 64);
                                let hi64 = gb.alu("shl", hi64_ext, Atom::int(32, 64), 64);
                                let full = gb.alu("or", lo64, hi64, 64);
                                write_x(&mut gb, rd, full, false);
                            }
                            pc = next_pc;
                            continue;
                        }
                        (0, 7) if (ftype == 0 && !sf) || (ftype == 1 && sf) => {
                            // FMOV Sd, Wn or FMOV Dd, Xn (GPR -> FP)
                            if ftype == 0 {
                                let iv = read_x(&mut gb, rn, 32, false);
                                let out = vfresh(&mut gb, &mut next_vtmp);
                                gb.effects.push(Effect::VMovD { out, src: iv });
                                write_v(&mut gb, rd, out);
                            } else {
                                let iv = read_x(&mut gb, rn, 64, false);
                                let lo32 = gb.resize(iv, 32);
                                let hi64 = gb.alu("lshr", iv, Atom::int(32, 64), 64);
                                let hi32 = gb.resize(hi64, 32);
                                let vlo = vfresh(&mut gb, &mut next_vtmp);
                                gb.effects.push(Effect::VMovD {
                                    out: vlo,
                                    src: lo32,
                                });
                                let vhi = vfresh(&mut gb, &mut next_vtmp);
                                gb.effects.push(Effect::VMovD {
                                    out: vhi,
                                    src: hi32,
                                });
                                let out = vfresh(&mut gb, &mut next_vtmp);
                                gb.effects.push(Effect::VShuffle {
                                    out,
                                    lhs: vlo,
                                    rhs: vhi,
                                    kind: "punpckldq".into(),
                                    imm8: 0,
                                    width: 128,
                                });
                                write_v(&mut gb, rd, out);
                            }
                            pc = next_pc;
                            continue;
                        }
                        _ => {}
                    }
                }
            }

            // Scalar FP Compare: FCMP / FCMPE (register or #0.0)
            if insn & 0x5f20_fc07 == 0x1e20_2000 {
                let ftype = (insn >> 22) & 3;
                let rm = ((insn >> 16) & 31) as u8;
                let rn = ((insn >> 5) & 31) as u8;
                let is_zero = (insn >> 3) & 1 == 1;
                if ftype == 0 || ftype == 1 {
                    let lhs = read_v(&mut gb, &mut next_vtmp, rn);
                    let rhs = if is_zero {
                        let zv = vfresh(&mut gb, &mut next_vtmp);
                        gb.effects.push(Effect::VConst {
                            out: zv,
                            data: vec![0u8; 16],
                        });
                        zv
                    } else {
                        read_v(&mut gb, &mut next_vtmp, rm)
                    };
                    let zf = gb.fresh(Ty::Bool);
                    let pf = gb.fresh(Ty::Bool);
                    let cf = gb.fresh(Ty::Bool);
                    if ftype == 1 {
                        gb.effects.push(Effect::VF64Cmp {
                            lhs,
                            rhs,
                            zf,
                            pf,
                            cf,
                        });
                    } else {
                        gb.effects.push(Effect::VF32Cmp {
                            lhs,
                            rhs,
                            zf,
                            pf,
                            cf,
                        });
                    }
                    // Map x86 UCOMIS (ZF,PF,CF) to ARM FCMP (N,Z,C,V):
                    // UO: ZF=1,PF=1,CF=1 -> N=0,Z=0,C=1,V=1
                    // LT: ZF=0,PF=0,CF=1 -> N=1,Z=0,C=0,V=0
                    // EQ: ZF=1,PF=0,CF=0 -> N=0,Z=1,C=1,V=0
                    // GT: ZF=0,PF=0,CF=0 -> N=0,Z=0,C=1,V=0
                    let not_pf = gb.bool_not(Gb::atom(pf));
                    let arm_n = gb.bool_and(Gb::atom(cf), not_pf);
                    let arm_z = gb.bool_and(Gb::atom(zf), not_pf);
                    let arm_c = gb.bool_not(arm_n);
                    let arm_v = Gb::atom(pf);
                    gb.write_flag("SF", Some(arm_n));
                    gb.write_flag("ZF", Some(arm_z));
                    gb.write_flag("CF", Some(arm_c));
                    gb.write_flag("OF", Some(arm_v));
                    pc = next_pc;
                    continue;
                }
            }

            // NEON bitwise (AND/ORR/EOR/BIC 128-bit & 64-bit, including MOV Vd.16B, Vn.16B)
            if insn & 0x9f20_fc00 == 0x0e20_1c00 {
                let u = (insn >> 29) & 1;
                let size = (insn >> 22) & 3;
                let rm = ((insn >> 16) & 31) as u8;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                let lhs = read_v(&mut gb, &mut next_vtmp, rn);
                let rhs = read_v(&mut gb, &mut next_vtmp, rm);
                let out = vfresh(&mut gb, &mut next_vtmp);
                match (u, size) {
                    (0, 0) => gb.effects.push(Effect::VAnd { out, lhs, rhs }),
                    (0, 1) => gb.effects.push(Effect::VPandN {
                        out,
                        lhs: rhs,
                        rhs: lhs,
                    }),
                    (0, 2) => gb.effects.push(Effect::VOr { out, lhs, rhs }),
                    (1, 0) => gb.effects.push(Effect::VXor { out, lhs, rhs }),
                    _ => {}
                }
                if matches!((u, size), (0, 0) | (0, 1) | (0, 2) | (1, 0)) {
                    write_v(&mut gb, rd, out);
                    pc = next_pc;
                    continue;
                }
            }

            // NEON UMOV Wd/Xd, Vn.<Ts>[index] (0 Q 001110000 imm5 001111 Rn Rd)
            if insn & 0xbfe0_fc00 == 0x0e00_3c00 {
                let q = (insn >> 30) & 1;
                let imm5 = (insn >> 16) & 0x1f;
                let rn = ((insn >> 5) & 31) as u8;
                let rd = (insn & 31) as u8;
                let tz = imm5.trailing_zeros();
                if tz <= 3 {
                    let esize_bytes = 1u32 << tz; // 1, 2, 4, or 8
                    let index = imm5 >> (tz + 1);
                    let byte_off = index * esize_bytes;
                    let src_v = read_v(&mut gb, &mut next_vtmp, rn);
                    let lane64_lo = byte_off < 8;
                    let lane_byte = if lane64_lo { byte_off } else { byte_off - 8 };
                    let v_sel = if lane64_lo {
                        src_v
                    } else {
                        let shuf = vfresh(&mut gb, &mut next_vtmp);
                        gb.effects.push(Effect::VShuffle {
                            out: shuf,
                            lhs: src_v,
                            rhs: src_v,
                            kind: "pshufd".into(),
                            imm8: 0xee,
                            width: 128,
                        });
                        shuf
                    };
                    let d_lo = gb.fresh(Ty::Bits(32));
                    gb.effects.push(Effect::VExtractD {
                        out: d_lo,
                        src: v_sel,
                    });
                    let shuf_hi = vfresh(&mut gb, &mut next_vtmp);
                    gb.effects.push(Effect::VShuffle {
                        out: shuf_hi,
                        lhs: v_sel,
                        rhs: v_sel,
                        kind: "pshufd".into(),
                        imm8: 0x55,
                        width: 128,
                    });
                    let d_hi = gb.fresh(Ty::Bits(32));
                    gb.effects.push(Effect::VExtractD {
                        out: d_hi,
                        src: shuf_hi,
                    });
                    let lo64 = gb.resize(Gb::atom(d_lo), 64);
                    let hi64 = gb.resize(Gb::atom(d_hi), 64);
                    let hi_sh = gb.alu("shl", hi64, Atom::int(32, 64), 64);
                    let word64 = gb.alu("or", lo64, hi_sh, 64);
                    let shifted = if lane_byte == 0 {
                        word64
                    } else {
                        gb.alu("lshr", word64, Atom::int((lane_byte * 8) as u64, 64), 64)
                    };
                    let res = match esize_bytes {
                        1 => gb.alu("and", shifted, Atom::int(0xff, 64), 64),
                        2 => gb.alu("and", shifted, Atom::int(0xffff, 64), 64),
                        4 => gb.alu("and", shifted, Atom::int(0xffff_ffff, 64), 64),
                        _ => shifted,
                    };
                    let _ = q;
                    write_x(&mut gb, rd, res, false);
                    pc = next_pc;
                    continue;
                }
            }

            // NEON MOVI Vd, #imm (modified immediate: 0 Q op 0111100000 a b c cmode 01 d e f g h Rd)
            if insn & 0x9ff8_0c00 == 0x0f00_0400 {
                let q = (insn >> 30) & 1;
                let op = (insn >> 29) & 1;
                let cmode = (insn >> 12) & 0xf;
                let rd = (insn & 31) as u8;
                let abc = (insn >> 16) & 7;
                let defgh = (insn >> 5) & 31;
                let imm8 = ((abc << 5) | defgh) as u8;
                let lanes_bytes = if q == 1 { 16 } else { 8 };
                let mut data = vec![0u8; 16];
                let mut handled = true;
                if op == 0 && (cmode & 0b1001) == 0b0000 {
                    // 32-bit shifted immediate (cmode = 0000, 0010, 0100, 0110)
                    let shift = ((cmode >> 1) & 3) * 8;
                    let val = (imm8 as u32) << shift;
                    let b = val.to_le_bytes();
                    for off in (0..lanes_bytes).step_by(4) {
                        data[off..off + 4].copy_from_slice(&b);
                    }
                } else if op == 0 && (cmode == 0b1000 || cmode == 0b1010) {
                    // 16-bit shifted immediate
                    let shift = ((cmode >> 1) & 1) * 8;
                    let val = (imm8 as u16) << shift;
                    let b = val.to_le_bytes();
                    for off in (0..lanes_bytes).step_by(2) {
                        data[off..off + 2].copy_from_slice(&b);
                    }
                } else if op == 0 && (cmode == 0b1100 || cmode == 0b1101) {
                    // 32-bit shifting ones
                    let val = if cmode == 0b1100 {
                        ((imm8 as u32) << 8) | 0xff
                    } else {
                        ((imm8 as u32) << 16) | 0xffff
                    };
                    let b = val.to_le_bytes();
                    for off in (0..lanes_bytes).step_by(4) {
                        data[off..off + 4].copy_from_slice(&b);
                    }
                } else if op == 0 && cmode == 0b1110 {
                    // 8-bit replicated immediate
                    for item in data.iter_mut().take(lanes_bytes) {
                        *item = imm8;
                    }
                } else if op == 1 && cmode == 0b1110 {
                    // 64-bit bytemask immediate
                    let mut val: u64 = 0;
                    for bit in 0..8 {
                        if (imm8 >> bit) & 1 != 0 {
                            val |= 0xffu64 << (bit * 8);
                        }
                    }
                    let b = val.to_le_bytes();
                    for off in (0..lanes_bytes).step_by(8) {
                        data[off..off + 8].copy_from_slice(&b);
                    }
                } else {
                    handled = false;
                }
                if handled {
                    let out = vfresh(&mut gb, &mut next_vtmp);
                    gb.effects.push(Effect::VConst { out, data });
                    write_v(&mut gb, rd, out);
                    pc = next_pc;
                    continue;
                }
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
    initial_regs.push(("tpidr_el0".into(), 0, u64::MAX));
    initial_regs.push(("lr_addr".into(), 0, u64::MAX));
    initial_regs.push(("lr_size".into(), 0, u64::MAX));
    initial_regs.push(("fpcr".into(), 0, u64::MAX));
    initial_regs.push(("fpsr".into(), 0, u64::MAX));
    initial_regs.push(("fpcr".into(), 0, u64::MAX));
    initial_regs.push(("fpsr".into(), 0, u64::MAX));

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
        vector_registers: all_vreg_decls(),
        initial_vectors: (0..32)
            .map(|i| (format!("v{i}"), Some(vec![0u8; 16])))
            .collect(),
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
        initial_fs_base: 0,
        plugin_modules: vec![],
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
) -> Result<Option<Terminator>, LiftError> {
    let width = (8u8 << size).min(64);
    match opc {
        0 => {
            // STR / STRB / STRH
            let src = read_x(gb, rt, width, false);
            gb.store(addr, src);
            Ok(None)
        }
        1 => {
            // LDR (zero-extend)
            let v = gb.load(addr, width);
            write_x(gb, rt, v, false);
            Ok(None)
        }
        2 if size < 3 => {
            // LDRSB / LDRSH / LDRSW
            let v = gb.load(addr, width);
            let s = gb.sext(v, 64);
            write_x(gb, rt, s, false);
            Ok(None)
        }
        3 if size == 3 => {
            // PRFM: architectural no-op
            Ok(None)
        }
        _ => match unsupported(pc, raw, cfg, unimplemented) {
            Ok(_) => Ok(None),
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
