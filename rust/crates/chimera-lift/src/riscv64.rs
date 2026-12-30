//! RV64GC (RV64I/M/A/F/D/C/Zicsr/Zifencei subset) Linux ELF guest frontend
//! into shared `chimera-ir`.
//!
//! No vector extension exists on RV64GC: vector opcodes are never accepted or
//! emitted here. Unsupported encodings (including RVV) fail closed.

use crate::guest_common::Gb;
use crate::lifter::{IndirectDispatchTable, LiftConfig, LiftError, LiftResult};
use crate::loader::LoadedImage;
use chimera_ir::ir::VValue;
use chimera_ir::{Atom, Block, Effect, Key, ProcessEntry, Program, RegDecl, Stack, Terminator, Ty};
use std::collections::{BTreeSet, VecDeque};

pub const RNAMES: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];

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

fn read_r(gb: &mut Gb, r: u32, bits: u8) -> Atom {
    if r == 0 {
        Atom::int(0, bits)
    } else {
        gb.read_reg(RNAMES[(r & 31) as usize], bits)
    }
}

fn write_r(gb: &mut Gb, r: u32, src: Atom, bits: u8) {
    if r == 0 {
        return;
    }
    let src = gb.resize(src, bits);
    gb.write_reg(RNAMES[(r & 31) as usize], src, "replace");
}

const FNAMES: [&str; 32] = [
    "f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13", "f14",
    "f15", "f16", "f17", "f18", "f19", "f20", "f21", "f22", "f23", "f24", "f25", "f26", "f27",
    "f28", "f29", "f30", "f31",
];

fn vfresh(next_vtmp: &mut u16) -> VValue {
    let id = *next_vtmp;
    *next_vtmp = next_vtmp.wrapping_add(1);
    VValue { id }
}

fn read_f(gb: &mut Gb, next_vtmp: &mut u16, r: u32) -> VValue {
    let out = vfresh(next_vtmp);
    gb.effects.push(Effect::VReadReg {
        out,
        reg: FNAMES[(r & 31) as usize].into(),
    });
    out
}

fn write_f(gb: &mut Gb, r: u32, src: VValue) {
    gb.effects.push(Effect::VWriteReg {
        reg: FNAMES[(r & 31) as usize].into(),
        src: Some(src),
    });
}

fn all_reg_decls() -> Vec<RegDecl> {
    let mut regs: Vec<RegDecl> = (1..32)
        .map(|i| RegDecl {
            name: RNAMES[i].to_string(),
            width: 64,
        })
        .collect();
    for extra in ["fcsr", "lr_addr", "lr_size", "lr_val"] {
        regs.push(RegDecl {
            name: extra.to_string(),
            width: 64,
        });
    }
    regs
}

/// RISC-V M-extension non-trapping DIV/DIVU/REM/REMU (32-bit or 64-bit).
fn emit_rv_div(gb: &mut Gb, a: Atom, b: Atom, width: u8, signed: bool, remainder: bool) -> Atom {
    let all_ones = mask_bits(width);
    let int_min = 1u64 << (width - 1);
    let is_zero = gb.alu_flags("sub", b, Atom::int(0, width), width).zero;
    let is_ovf = if signed {
        let a_min = gb
            .alu_flags("sub", a, Atom::int(int_min, width), width)
            .zero;
        let b_m1 = gb
            .alu_flags("sub", b, Atom::int(all_ones, width), width)
            .zero;
        gb.bool_and(a_min, b_m1)
    } else {
        Atom::bool(false)
    };
    let special = gb.bool_or(is_zero, is_ovf);
    let safe_b = gb.select(special, Atom::int(1, width), b);
    let high = if signed {
        gb.alu("ashr", a, Atom::int((width - 1) as u64, width), width)
    } else {
        Atom::int(0, width)
    };
    let out = gb.fresh(Ty::Bits(width));
    gb.effects.push(Effect::Div {
        out,
        lhs: a,
        high,
        rhs: safe_b,
        signed,
        remainder,
    });
    let div_res = Gb::atom(out);
    let with_ovf = if signed {
        let ovf_val = if remainder {
            Atom::int(0, width)
        } else {
            Atom::int(int_min, width)
        };
        gb.select(is_ovf, ovf_val, div_res)
    } else {
        div_res
    };
    let zero_val = if remainder {
        a
    } else {
        Atom::int(all_ones, width)
    };
    gb.select(is_zero, zero_val, with_ovf)
}

// ---- 32-bit instruction encoders (used to expand 16-bit compressed insns) ----
fn enc_i(op: u32, rd: u32, f3: u32, rs1: u32, imm: i64) -> u32 {
    (((imm as u32) & 0xfff) << 20) | ((rs1 & 31) << 15) | ((f3 & 7) << 12) | ((rd & 31) << 7) | op
}
fn enc_r(op: u32, rd: u32, f3: u32, rs1: u32, rs2: u32, f7: u32) -> u32 {
    ((f7 & 0x7f) << 25)
        | ((rs2 & 31) << 20)
        | ((rs1 & 31) << 15)
        | ((f3 & 7) << 12)
        | ((rd & 31) << 7)
        | op
}
fn enc_s(op: u32, rs2: u32, rs1: u32, f3: u32, imm: i64) -> u32 {
    let imm = imm as u32;
    (((imm >> 5) & 0x7f) << 25)
        | ((rs2 & 31) << 20)
        | ((rs1 & 31) << 15)
        | ((f3 & 7) << 12)
        | ((imm & 0x1f) << 7)
        | op
}
fn enc_b(op: u32, rs1: u32, rs2: u32, f3: u32, imm: i64) -> u32 {
    let imm = imm as u32;
    (((imm >> 12) & 1) << 31)
        | (((imm >> 5) & 0x3f) << 25)
        | ((rs2 & 31) << 20)
        | ((rs1 & 31) << 15)
        | ((f3 & 7) << 12)
        | (((imm >> 1) & 0xf) << 8)
        | (((imm >> 11) & 1) << 7)
        | op
}
fn enc_u(op: u32, rd: u32, imm: i64) -> u32 {
    (((imm as u32) & 0xffff_f000) | ((rd & 31) << 7)) | op
}
fn enc_j(op: u32, rd: u32, imm: i64) -> u32 {
    let imm = imm as u32;
    (((imm >> 20) & 1) << 31)
        | (((imm >> 1) & 0x3ff) << 21)
        | (((imm >> 11) & 1) << 20)
        | (((imm >> 12) & 0xff) << 12)
        | ((rd & 31) << 7)
        | op
}

/// Expand a 16-bit RV64C instruction into its canonical 32-bit equivalent.
/// Returns `None` for unsupported/FP/vector compressed encodings.
fn expand_compressed(h: u16) -> Option<u32> {
    let q = h & 3;
    let f3 = (h >> 13) & 7;
    let rdp = 8 + (((h >> 2) & 7) as u32);
    let rs1p = 8 + (((h >> 7) & 7) as u32);
    let rs2p = rdp;
    let rd_full = ((h >> 7) & 31) as u32;
    let rs2_full = ((h >> 2) & 31) as u32;
    let sext_n = |v: u32, bits: u32| -> i64 { sext(v as u64, bits) };
    match (q, f3) {
        (0, 0) => {
            let uimm =
                (((h >> 7) & 0x30) | ((h >> 1) & 0x3c0) | ((h >> 4) & 4) | ((h >> 2) & 8)) as i64;
            if uimm == 0 {
                return None;
            }
            Some(enc_i(0x13, rdp, 0, 2, uimm))
        }
        (0, 1) => {
            // C.FLD rd', uimm(rs1') -> FLD rd', uimm(rs1')
            let off = (((h >> 7) & 0x38) | ((h << 1) & 0xc0)) as i64;
            Some(enc_i(0x07, rdp, 3, rs1p, off))
        }
        (0, 2) => {
            let off = (((h >> 7) & 0x38) | ((h >> 4) & 4) | ((h << 1) & 0x40)) as i64;
            Some(enc_i(0x03, rdp, 2, rs1p, off))
        }
        (0, 3) => {
            let off = (((h >> 7) & 0x38) | ((h << 1) & 0xc0)) as i64;
            Some(enc_i(0x03, rdp, 3, rs1p, off))
        }
        (0, 5) => {
            // C.FSD rs2', uimm(rs1') -> FSD rs2', uimm(rs1')
            let off = (((h >> 7) & 0x38) | ((h << 1) & 0xc0)) as i64;
            Some(enc_s(0x27, rs2p, rs1p, 3, off))
        }
        (0, 6) => {
            let off = (((h >> 7) & 0x38) | ((h >> 4) & 4) | ((h << 1) & 0x40)) as i64;
            Some(enc_s(0x23, rs2p, rs1p, 2, off))
        }
        (0, 7) => {
            let off = (((h >> 7) & 0x38) | ((h << 1) & 0xc0)) as i64;
            Some(enc_s(0x23, rs2p, rs1p, 3, off))
        }
        (1, 0) => {
            let imm = sext_n(((((h >> 12) & 1) << 5) | ((h >> 2) & 0x1f)) as u32, 6);
            Some(enc_i(0x13, rd_full, 0, rd_full, imm))
        }
        (1, 1) => {
            // RV64: C.ADDIW
            if rd_full == 0 {
                return None;
            }
            let imm = sext_n(((((h >> 12) & 1) << 5) | ((h >> 2) & 0x1f)) as u32, 6);
            Some(enc_i(0x1b, rd_full, 0, rd_full, imm))
        }
        (1, 2) => {
            let imm = sext_n(((((h >> 12) & 1) << 5) | ((h >> 2) & 0x1f)) as u32, 6);
            Some(enc_i(0x13, rd_full, 0, 0, imm))
        }
        (1, 3) => {
            if rd_full == 2 {
                let nz = ((((h >> 12) & 1) << 9)
                    | (((h >> 6) & 1) << 4)
                    | (((h >> 5) & 1) << 6)
                    | (((h >> 3) & 3) << 7)
                    | (((h >> 2) & 1) << 5)) as u32;
                if nz == 0 {
                    return None;
                }
                let imm = sext_n(nz, 10);
                Some(enc_i(0x13, 2, 0, 2, imm))
            } else {
                if rd_full == 0 {
                    return None;
                }
                let nz = ((((h >> 12) & 1) as u32) << 17) | ((((h >> 2) & 0x1f) as u32) << 12);
                if nz == 0 {
                    return None;
                }
                let imm = sext_n(nz, 18);
                Some(enc_u(0x37, rd_full, imm))
            }
        }
        (1, 4) => {
            let f2 = (h >> 10) & 3;
            let shamt = ((((h >> 12) & 1) << 5) | ((h >> 2) & 0x1f)) as i64;
            match f2 {
                0 => Some(enc_i(0x13, rs1p, 5, rs1p, shamt)),
                1 => Some(enc_i(0x13, rs1p, 5, rs1p, shamt | 0x400)),
                2 => {
                    let imm = sext_n(((((h >> 12) & 1) << 5) | ((h >> 2) & 0x1f)) as u32, 6);
                    Some(enc_i(0x13, rs1p, 7, rs1p, imm))
                }
                _ => {
                    let sub = (h >> 5) & 3;
                    let w = (h >> 12) & 1;
                    match (w, sub) {
                        (0, 0) => Some(enc_r(0x33, rs1p, 0, rs1p, rs2p, 0x20)),
                        (0, 1) => Some(enc_r(0x33, rs1p, 4, rs1p, rs2p, 0)),
                        (0, 2) => Some(enc_r(0x33, rs1p, 6, rs1p, rs2p, 0)),
                        (0, 3) => Some(enc_r(0x33, rs1p, 7, rs1p, rs2p, 0)),
                        (1, 0) => Some(enc_r(0x3b, rs1p, 0, rs1p, rs2p, 0x20)),
                        (1, 1) => Some(enc_r(0x3b, rs1p, 0, rs1p, rs2p, 0)),
                        _ => None,
                    }
                }
            }
        }
        (1, 5) => {
            let imm = ((((h >> 12) & 1) << 11)
                | (((h >> 11) & 1) << 4)
                | (((h >> 9) & 3) << 8)
                | (((h >> 8) & 1) << 10)
                | (((h >> 7) & 1) << 6)
                | (((h >> 6) & 1) << 7)
                | (((h >> 3) & 7) << 1)
                | (((h >> 2) & 1) << 5)) as u32;
            Some(enc_j(0x6f, 0, sext_n(imm, 12)))
        }
        (1, 6) | (1, 7) => {
            let imm = ((((h >> 12) & 1) << 8)
                | (((h >> 10) & 3) << 3)
                | (((h >> 5) & 3) << 6)
                | (((h >> 3) & 3) << 1)
                | (((h >> 2) & 1) << 5)) as u32;
            let off = sext_n(imm, 9);
            let f = if f3 == 6 { 0 } else { 1 };
            Some(enc_b(0x63, rs1p, 0, f, off))
        }
        (2, 0) => {
            let shamt = ((((h >> 12) & 1) << 5) | ((h >> 2) & 0x1f)) as i64;
            Some(enc_i(0x13, rd_full, 1, rd_full, shamt))
        }
        (2, 1) => {
            // C.FLDSP rd, uimm(sp) -> FLD rd, uimm(sp)
            let off =
                ((((h >> 12) & 1) << 5) | (((h >> 5) & 3) << 3) | (((h >> 2) & 7) << 6)) as i64;
            Some(enc_i(0x07, rd_full, 3, 2, off))
        }
        (2, 2) => {
            if rd_full == 0 {
                return None;
            }
            let off =
                ((((h >> 12) & 1) << 5) | (((h >> 4) & 7) << 2) | (((h >> 2) & 3) << 6)) as i64;
            Some(enc_i(0x03, rd_full, 2, 2, off))
        }
        (2, 3) => {
            if rd_full == 0 {
                return None;
            }
            let off =
                ((((h >> 12) & 1) << 5) | (((h >> 5) & 3) << 3) | (((h >> 2) & 7) << 6)) as i64;
            Some(enc_i(0x03, rd_full, 3, 2, off))
        }
        (2, 4) => {
            let bit12 = (h >> 12) & 1;
            if bit12 == 0 {
                if rs2_full == 0 {
                    if rd_full == 0 {
                        None
                    } else {
                        Some(enc_i(0x67, 0, 0, rd_full, 0))
                    }
                } else if rd_full != 0 {
                    Some(enc_r(0x33, rd_full, 0, 0, rs2_full, 0))
                } else {
                    None
                }
            } else if rd_full == 0 && rs2_full == 0 {
                Some(0x0010_0073) // C.EBREAK
            } else if rs2_full == 0 {
                Some(enc_i(0x67, 1, 0, rd_full, 0))
            } else if rd_full != 0 {
                Some(enc_r(0x33, rd_full, 0, rd_full, rs2_full, 0))
            } else {
                None
            }
        }
        (2, 5) => {
            // C.FSDSP rs2, uimm(sp) -> FSD rs2, uimm(sp)
            let off = ((((h >> 10) & 7) << 3) | (((h >> 7) & 7) << 6)) as i64;
            Some(enc_s(0x27, rs2_full, 2, 3, off))
        }
        (2, 6) => {
            let off = ((((h >> 9) & 0xf) << 2) | (((h >> 7) & 3) << 6)) as i64;
            Some(enc_s(0x23, rs2_full, 2, 2, off))
        }
        (2, 7) => {
            let off = ((((h >> 10) & 7) << 3) | (((h >> 7) & 7) << 6)) as i64;
            Some(enc_s(0x23, rs2_full, 2, 3, off))
        }
        _ => None,
    }
}

/// Lift an RV64GC Linux ELF image into shared IR.
pub fn lift_riscv64(image: &LoadedImage, cfg: &LiftConfig) -> Result<LiftResult, LiftError> {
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
        // Per-block constant tracking for register values (used to resolve
        // `auipc`+`jalr` call sequences and other pc-relative targets).
        let mut consts: [Option<u64>; 32] = [None; 32];
        let terminator = loop {
            let raw2 = image
                .read_bytes(pc, 2)
                .filter(|b| b.len() == 2)
                .ok_or(LiftError::UnmappedCode(pc))?;
            let half = u16::from_le_bytes([raw2[0], raw2[1]]);
            let (insn, ilen) = if half & 3 != 3 {
                match expand_compressed(half) {
                    Some(exp) => (exp, 2u64),
                    None => break unsupported(pc, &raw2[..2], cfg, &mut unimplemented_pcs)?,
                }
            } else {
                let raw4 = image
                    .read_bytes(pc, 4)
                    .filter(|b| b.len() == 4)
                    .ok_or(LiftError::UnmappedCode(pc))?;
                (
                    u32::from_le_bytes([raw4[0], raw4[1], raw4[2], raw4[3]]),
                    4u64,
                )
            };
            let next_pc = pc.wrapping_add(ilen);
            let raw: Vec<u8> = image
                .read_bytes(pc, ilen as usize)
                .map(|s| s.to_vec())
                .unwrap_or_default();
            let raw = &raw[..];
            let opcode = insn & 0x7f;
            let rd = (insn >> 7) & 31;
            let f3 = (insn >> 12) & 7;
            let rs1 = (insn >> 15) & 31;
            let rs2 = (insn >> 20) & 31;
            let f7 = (insn >> 25) & 0x7f;

            match opcode {
                // LUI
                0x37 => {
                    let imm = (insn & 0xffff_f000) as i32 as i64;
                    write_r(&mut gb, rd, Atom::int(imm as u64, 64), 64);
                    if rd != 0 {
                        consts[rd as usize] = Some(imm as u64);
                    }
                    pc = next_pc;
                    continue;
                }
                // AUIPC
                0x17 => {
                    let imm = (insn & 0xffff_f000) as i32 as i64;
                    let v = (pc as i64).wrapping_add(imm) as u64;
                    write_r(&mut gb, rd, Atom::int(v, 64), 64);
                    if rd != 0 {
                        consts[rd as usize] = Some(v);
                    }
                    pc = next_pc;
                    continue;
                }
                // JAL
                0x6f => {
                    if rd != 0 {
                        consts[rd as usize] = None;
                    }
                    let imm = (((insn >> 31) & 1) << 20)
                        | (((insn >> 12) & 0xff) << 12)
                        | (((insn >> 20) & 1) << 11)
                        | (((insn >> 21) & 0x3ff) << 1);
                    let off = sext(imm as u64, 21);
                    let target_pc = (pc as i64).wrapping_add(off) as u64;
                    if rd == 1 {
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
                            link_reg: "ra".into(),
                        };
                    } else {
                        if rd != 0 {
                            write_r(&mut gb, rd, Atom::int(next_pc, 64), 64);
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
                }
                // JALR
                0x67 => {
                    let base_const = consts[rs1 as usize];
                    if rd != 0 {
                        consts[rd as usize] = None;
                    }
                    if f3 != 0 {
                        break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                    }
                    let imm = sext(((insn >> 20) & 0xfff) as u64, 12);
                    // RET: jalr x0, 0(ra)
                    if rd == 0 && rs1 == 1 && imm == 0 {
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
                                link_reg: "ra".into(),
                            };
                        }
                        let status = read_r(&mut gb, 10, 64);
                        break Terminator::Exit { status };
                    }
                    if cfg.dynamic_calls {
                        // Static target known through auipc+jalr folding?
                        if let Some(base) = base_const {
                            let tgt = (base.wrapping_add(imm as u64)) & !1u64;
                            if rd == 1 {
                                let target = Key {
                                    pc: tgt,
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
                            if rd != 0 {
                                write_r(&mut gb, rd, Atom::int(next_pc, 64), 64);
                            }
                            let target = Key {
                                pc: tgt,
                                context: key.context.clone(),
                            };
                            if visited.insert(target.clone()) {
                                queue.push_back(target.clone());
                            }
                            break Terminator::Goto { target };
                        }
                        let base = read_r(&mut gb, rs1, 64);
                        let sum = gb.add_imm(base, imm, 64);
                        let target = gb.alu("and", sum, Atom::int(!1i64 as u64, 64), 64);
                        if rd == 1 {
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
                        if rd != 0 {
                            write_r(&mut gb, rd, Atom::int(next_pc, 64), 64);
                        }
                        break Terminator::IndirectJump {
                            target,
                            allowed: Vec::new(),
                        };
                    }
                    // Static mode: resolve auipc+jalr call sequences to a direct LinkCall.
                    if let Some(base) = base_const {
                        let tgt = (base.wrapping_add(imm as u64)) & !1u64;
                        if rd == 1 {
                            let mut callee_ctx = key.context.clone();
                            callee_ctx.push(next_pc);
                            let target = Key {
                                pc: tgt,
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
                                link_reg: "ra".into(),
                            };
                        }
                        if rd != 0 {
                            write_r(&mut gb, rd, Atom::int(next_pc, 64), 64);
                        }
                        let target = Key {
                            pc: tgt,
                            context: key.context.clone(),
                        };
                        if visited.insert(target.clone()) {
                            queue.push_back(target.clone());
                        }
                        break Terminator::Goto { target };
                    }
                    break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                }
                // BRANCH
                0x63 => {
                    let imm = (((insn >> 31) & 1) << 12)
                        | (((insn >> 7) & 1) << 11)
                        | (((insn >> 25) & 0x3f) << 5)
                        | (((insn >> 8) & 0xf) << 1);
                    let off = sext(imm as u64, 13);
                    let target_pc = (pc as i64).wrapping_add(off) as u64;
                    let a = read_r(&mut gb, rs1, 64);
                    let b = read_r(&mut gb, rs2, 64);
                    let cond = match f3 {
                        0 => {
                            let f = gb.alu_flags("sub", a, b, 64);
                            f.zero
                        }
                        1 => {
                            let f = gb.alu_flags("sub", a, b, 64);
                            gb.bool_not(f.zero)
                        }
                        4 => {
                            let f = gb.alu_flags("sub", a, b, 64);
                            gb.bool_xor(f.sign, f.overflow.unwrap())
                        }
                        5 => {
                            let f = gb.alu_flags("sub", a, b, 64);
                            let lt = gb.bool_xor(f.sign, f.overflow.unwrap());
                            gb.bool_not(lt)
                        }
                        6 => {
                            let f = gb.alu_flags("sub", a, b, 64);
                            f.carry.unwrap() // borrow
                        }
                        7 => {
                            let f = gb.alu_flags("sub", a, b, 64);
                            let lt = f.carry.unwrap();
                            gb.bool_not(lt)
                        }
                        _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                    };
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
                    break Terminator::Branch { cond, yes, no };
                }
                // LOAD
                0x03 => {
                    if rd != 0 {
                        consts[rd as usize] = None;
                    }
                    let imm = sext(((insn >> 20) & 0xfff) as u64, 12);
                    let base = read_r(&mut gb, rs1, 64);
                    let addr = gb.add_imm(base, imm, 64);
                    let v = match f3 {
                        0 => {
                            let x = gb.load(addr, 8);
                            gb.sext(x, 64)
                        }
                        1 => {
                            let x = gb.load(addr, 16);
                            gb.sext(x, 64)
                        }
                        2 => {
                            let x = gb.load(addr, 32);
                            gb.sext(x, 64)
                        }
                        3 => gb.load(addr, 64),
                        4 => {
                            let x = gb.load(addr, 8);
                            gb.resize(x, 64)
                        }
                        5 => {
                            let x = gb.load(addr, 16);
                            gb.resize(x, 64)
                        }
                        6 => {
                            let x = gb.load(addr, 32);
                            gb.resize(x, 64)
                        }
                        _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                    };
                    write_r(&mut gb, rd, v, 64);
                    pc = next_pc;
                    continue;
                }
                // STORE
                0x23 => {
                    let imm = sext(
                        ((((insn >> 25) & 0x7f) << 5) | ((insn >> 7) & 0x1f)) as u64,
                        12,
                    );
                    let base = read_r(&mut gb, rs1, 64);
                    let addr = gb.add_imm(base, imm, 64);
                    let (src, bits) = match f3 {
                        0 => (read_r(&mut gb, rs2, 8), 8u8),
                        1 => (read_r(&mut gb, rs2, 16), 16),
                        2 => (read_r(&mut gb, rs2, 32), 32),
                        3 => (read_r(&mut gb, rs2, 64), 64),
                        _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                    };
                    let _ = bits;
                    gb.store(addr, src);
                    gb.write_reg("lr_size", Atom::int(0, 64), "replace");
                    pc = next_pc;
                    continue;
                }
                // OP-IMM
                0x13 => {
                    let rs1_const = consts[rs1 as usize];
                    if rd != 0 {
                        consts[rd as usize] = None;
                    }
                    let imm = sext(((insn >> 20) & 0xfff) as u64, 12);
                    let a = read_r(&mut gb, rs1, 64);
                    let res = match f3 {
                        0 => gb.alu("add", a, Atom::int(imm as u64, 64), 64),
                        2 => {
                            let f = gb.alu_flags("sub", a, Atom::int(imm as u64, 64), 64);
                            let lt = gb.bool_xor(f.sign, f.overflow.unwrap());
                            gb.select(lt, Atom::int(1, 64), Atom::int(0, 64))
                        }
                        3 => {
                            let f = gb.alu_flags("sub", a, Atom::int(imm as u64, 64), 64);
                            let lt = f.carry.unwrap();
                            gb.select(lt, Atom::int(1, 64), Atom::int(0, 64))
                        }
                        4 => gb.alu("xor", a, Atom::int(imm as u64, 64), 64),
                        6 => gb.alu("or", a, Atom::int(imm as u64, 64), 64),
                        7 => gb.alu("and", a, Atom::int(imm as u64, 64), 64),
                        1 => {
                            if (insn >> 26) & 0x3f != 0 {
                                break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                            }
                            let shamt = (insn >> 20) & 0x3f;
                            gb.alu("shl", a, Atom::int(shamt as u64, 64), 64)
                        }
                        5 => {
                            let top = (insn >> 26) & 0x3f;
                            let shamt = (insn >> 20) & 0x3f;
                            let op = if top == 0 {
                                "lshr"
                            } else if top == 0x10 {
                                "ashr"
                            } else {
                                break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                            };
                            gb.alu(op, a, Atom::int(shamt as u64, 64), 64)
                        }
                        _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                    };
                    write_r(&mut gb, rd, res, 64);
                    if f3 == 0 && rd != 0 {
                        let base = if rs1 == 0 { Some(0u64) } else { rs1_const };
                        consts[rd as usize] = base.map(|b| b.wrapping_add(imm as u64));
                    }
                    pc = next_pc;
                    continue;
                }
                // OP-IMM-32
                0x1b => {
                    if rd != 0 {
                        consts[rd as usize] = None;
                    }
                    let imm = sext(((insn >> 20) & 0xfff) as u64, 12);
                    let a = read_r(&mut gb, rs1, 32);
                    let res = match f3 {
                        0 => gb.alu("add", a, Atom::int(imm as u64 & 0xffff_ffff, 32), 32),
                        1 => {
                            if f7 != 0 {
                                break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                            }
                            let shamt = (insn >> 20) & 0x1f;
                            gb.alu("shl", a, Atom::int(shamt as u64, 32), 32)
                        }
                        5 => {
                            let shamt = (insn >> 20) & 0x1f;
                            let op = if f7 == 0 {
                                "lshr"
                            } else if f7 == 0x20 {
                                "ashr"
                            } else {
                                break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                            };
                            gb.alu(op, a, Atom::int(shamt as u64, 32), 32)
                        }
                        _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                    };
                    let res64 = gb.sext(res, 64);
                    write_r(&mut gb, rd, res64, 64);
                    pc = next_pc;
                    continue;
                }
                // OP
                0x33 => {
                    if rd != 0 {
                        consts[rd as usize] = None;
                    }
                    let a = read_r(&mut gb, rs1, 64);
                    let b = read_r(&mut gb, rs2, 64);
                    let res = match (f7, f3) {
                        (0x00, 0) => gb.alu("add", a, b, 64),
                        (0x20, 0) => gb.alu("sub", a, b, 64),
                        (0x00, 1) => {
                            let sh = gb.alu("and", b, Atom::int(63, 64), 64);
                            gb.alu("shl", a, sh, 64)
                        }
                        (0x00, 2) => {
                            let f = gb.alu_flags("sub", a, b, 64);
                            let lt = gb.bool_xor(f.sign, f.overflow.unwrap());
                            gb.select(lt, Atom::int(1, 64), Atom::int(0, 64))
                        }
                        (0x00, 3) => {
                            let f = gb.alu_flags("sub", a, b, 64);
                            let lt = f.carry.unwrap();
                            gb.select(lt, Atom::int(1, 64), Atom::int(0, 64))
                        }
                        (0x00, 4) => gb.alu("xor", a, b, 64),
                        (0x00, 5) => {
                            let sh = gb.alu("and", b, Atom::int(63, 64), 64);
                            gb.alu("lshr", a, sh, 64)
                        }
                        (0x20, 5) => {
                            let sh = gb.alu("and", b, Atom::int(63, 64), 64);
                            gb.alu("ashr", a, sh, 64)
                        }
                        (0x00, 6) => gb.alu("or", a, b, 64),
                        (0x00, 7) => gb.alu("and", a, b, 64),
                        // M extension
                        (0x01, 0) => gb.alu("mul", a, b, 64),
                        (0x01, 1) | (0x01, 3) => {
                            let out = gb.fresh(chimera_ir::Ty::Bits(64));
                            gb.effects.push(Effect::MulHigh {
                                out,
                                lhs: a,
                                rhs: b,
                                signed: f3 == 1,
                            });
                            Gb::atom(out)
                        }
                        (0x01, 2) => {
                            // MULHSU: signed(a) * unsigned(b) high 64 bits = high(signed*unsigned)
                            // Compute via 64x64 unsigned high of (a * b) adjusted for negative a.
                            // high_su = high_u(a*b) - (a_sign ? b : 0)
                            let uh = {
                                let out = gb.fresh(chimera_ir::Ty::Bits(64));
                                gb.effects.push(Effect::MulHigh {
                                    out,
                                    lhs: a,
                                    rhs: b,
                                    signed: false,
                                });
                                Gb::atom(out)
                            };
                            let a_neg = gb.alu_flags("and", a, Atom::int(1u64 << 63, 64), 64);
                            let neg = gb.bool_not(a_neg.zero);
                            let sub = gb.alu("sub", uh, b, 64);
                            gb.select(neg, sub, uh)
                        }
                        (0x01, 4) | (0x01, 6) => emit_rv_div(&mut gb, a, b, 64, true, f3 == 6),
                        (0x01, 5) | (0x01, 7) => emit_rv_div(&mut gb, a, b, 64, false, f3 == 7),
                        _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                    };
                    write_r(&mut gb, rd, res, 64);
                    pc = next_pc;
                    continue;
                }
                // OP-32
                0x3b => {
                    if rd != 0 {
                        consts[rd as usize] = None;
                    }
                    let a = read_r(&mut gb, rs1, 32);
                    let b = read_r(&mut gb, rs2, 32);
                    let res = match (f7, f3) {
                        (0x00, 0) => gb.alu("add", a, b, 32),
                        (0x20, 0) => gb.alu("sub", a, b, 32),
                        (0x00, 1) => {
                            let sh = gb.alu("and", b, Atom::int(31, 32), 32);
                            gb.alu("shl", a, sh, 32)
                        }
                        (0x00, 5) => {
                            let sh = gb.alu("and", b, Atom::int(31, 32), 32);
                            gb.alu("lshr", a, sh, 32)
                        }
                        (0x20, 5) => {
                            let sh = gb.alu("and", b, Atom::int(31, 32), 32);
                            gb.alu("ashr", a, sh, 32)
                        }
                        (0x01, 0) => gb.alu("mul", a, b, 32),
                        (0x01, 4) | (0x01, 6) => emit_rv_div(&mut gb, a, b, 32, true, f3 == 6),
                        (0x01, 5) | (0x01, 7) => emit_rv_div(&mut gb, a, b, 32, false, f3 == 7),
                        _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                    };
                    let res64 = gb.sext(res, 64);
                    write_r(&mut gb, rd, res64, 64);
                    pc = next_pc;
                    continue;
                }
                // MISC-MEM: FENCE / FENCE.I
                0x0f => {
                    if f3 == 0 || f3 == 1 {
                        gb.effects.push(Effect::Fence {
                            ordering: "seq_cst".into(),
                        });
                        pc = next_pc;
                        continue;
                    }
                    break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                }
                // SYSTEM: ECALL / EBREAK / CSR
                0x73 => {
                    if insn == 0x0000_0073 {
                        // ECALL
                        if cfg.linux_runtime && image.is_executable(next_pc) {
                            let nr = read_r(&mut gb, 17, 64); // a7
                            let a0 = read_r(&mut gb, 10, 64);
                            let a1 = read_r(&mut gb, 11, 64);
                            let a2 = read_r(&mut gb, 12, 64);
                            let a3 = read_r(&mut gb, 13, 64);
                            let a4 = read_r(&mut gb, 14, 64);
                            let a5 = read_r(&mut gb, 15, 64);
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
                                result_reg: "a0".into(),
                                next: next_key,
                                set_regs: Vec::new(),
                                undef_regs: Vec::new(),
                                undef_flags: Vec::new(),
                            };
                        }
                        let status = read_r(&mut gb, 10, 64);
                        break Terminator::Exit { status };
                    }
                    if insn == 0x0010_0073 {
                        break Terminator::GuestTrap;
                    }
                    // Zicsr: mutable fflags/frm/fcsr + read-only cycle/time/instret.
                    let op_kind = f3 & 3;
                    if op_kind == 0 {
                        break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                    }
                    if rd != 0 {
                        consts[rd as usize] = None;
                    }
                    let csr = (insn >> 20) & 0xfff;
                    let is_imm = (f3 & 4) != 0;
                    let writes_csr = op_kind == 1 || rs1 != 0;
                    let src = if is_imm {
                        Atom::int(rs1 as u64, 64)
                    } else {
                        read_r(&mut gb, rs1, 64)
                    };
                    match csr {
                        0x001..=0x003 => {
                            let cur_fcsr = gb.read_reg("fcsr", 64);
                            let old = match csr {
                                0x001 => gb.alu("and", cur_fcsr, Atom::int(0x1f, 64), 64),
                                0x002 => {
                                    let s5 = gb.alu("lshr", cur_fcsr, Atom::int(5, 64), 64);
                                    gb.alu("and", s5, Atom::int(0x7, 64), 64)
                                }
                                _ => gb.alu("and", cur_fcsr, Atom::int(0xff, 64), 64),
                            };
                            if writes_csr {
                                let new_field = match op_kind {
                                    1 => src,
                                    2 => gb.alu("or", old, src, 64),
                                    _ => {
                                        let inv = gb.alu("xor", src, Atom::int(u64::MAX, 64), 64);
                                        gb.alu("and", old, inv, 64)
                                    }
                                };
                                let updated_fcsr = match csr {
                                    0x001 => {
                                        let hi = gb.alu("and", cur_fcsr, Atom::int(0xe0, 64), 64);
                                        let lo = gb.alu("and", new_field, Atom::int(0x1f, 64), 64);
                                        gb.alu("or", hi, lo, 64)
                                    }
                                    0x002 => {
                                        let lo = gb.alu("and", cur_fcsr, Atom::int(0x1f, 64), 64);
                                        let m = gb.alu("and", new_field, Atom::int(0x7, 64), 64);
                                        let hi = gb.alu("shl", m, Atom::int(5, 64), 64);
                                        gb.alu("or", hi, lo, 64)
                                    }
                                    _ => gb.alu("and", new_field, Atom::int(0xff, 64), 64),
                                };
                                gb.write_reg("fcsr", updated_fcsr, "replace");
                            }
                            write_r(&mut gb, rd, old, 64);
                        }
                        0xc00..=0xc02 => {
                            // Read-only counters: writing fails closed.
                            if writes_csr {
                                break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                            }
                            write_r(&mut gb, rd, Atom::int(0, 64), 64);
                        }
                        _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                    }
                    pc = next_pc;
                    continue;
                }
                // AMO (A extension: sound LR/SC reservation + full AMO set + aq/rl fences)
                0x2f => {
                    if rd != 0 {
                        consts[rd as usize] = None;
                    }
                    let funct5 = (insn >> 27) & 0x1f;
                    let aq = (insn >> 26) & 1 != 0;
                    let rl = (insn >> 25) & 1 != 0;
                    let width = match f3 {
                        2 => 32u8,
                        3 => 64u8,
                        _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                    };
                    if rl {
                        gb.effects.push(Effect::Fence {
                            ordering: "seq_cst".into(),
                        });
                    }
                    let addr = read_r(&mut gb, rs1, 64);
                    match funct5 {
                        // LR.W / LR.D
                        0x02 => {
                            let old = gb.load(addr, width);
                            let old_u64 = gb.resize(old, 64);
                            gb.write_reg("lr_addr", addr, "replace");
                            gb.write_reg("lr_size", Atom::int((width / 8) as u64, 64), "replace");
                            gb.write_reg("lr_val", old_u64, "replace");
                            let old64 = if width == 32 { gb.sext(old, 64) } else { old };
                            write_r(&mut gb, rd, old64, 64);
                        }
                        // SC.W / SC.D (sound reservation + atomic CmpXchg)
                        0x03 => {
                            let lr_addr = gb.read_reg("lr_addr", 64);
                            let lr_size = gb.read_reg("lr_size", 64);
                            let lr_val = gb.read_reg("lr_val", width);
                            let addr_ok = gb.alu_flags("sub", lr_addr, addr, 64).zero;
                            let size_ok = gb
                                .alu_flags("sub", lr_size, Atom::int((width / 8) as u64, 64), 64)
                                .zero;
                            let reserved = gb.bool_and(addr_ok, size_ok);
                            let src = read_r(&mut gb, rs2, width);
                            // If not reserved, desired == expected so CmpXchg is a no-op on memory.
                            let desired = gb.select(reserved, src, lr_val);
                            let out = gb.fresh(Ty::Bits(width));
                            let exchanged = gb.fresh(Ty::Bool);
                            gb.effects.push(Effect::CmpXchg {
                                out,
                                exchanged,
                                addr,
                                expected: lr_val,
                                desired,
                            });
                            let ok = gb.bool_and(reserved, Gb::atom(exchanged));
                            let status = gb.select(ok, Atom::int(0, 64), Atom::int(1, 64));
                            gb.write_reg("lr_size", Atom::int(0, 64), "replace");
                            write_r(&mut gb, rd, status, 64);
                        }
                        0x00 | 0x01 | 0x04 | 0x08 | 0x0c | 0x10 | 0x14 | 0x18 | 0x1c => {
                            let rmw_op = match funct5 {
                                0x00 => "add",
                                0x01 => "xchg",
                                0x04 => "xor",
                                0x08 => "or",
                                0x0c => "and",
                                0x10 => "smin",
                                0x14 => "smax",
                                0x18 => "umin",
                                _ => "umax",
                            };
                            let src = read_r(&mut gb, rs2, width);
                            let out = gb.fresh(Ty::Bits(width));
                            gb.effects.push(Effect::AtomicRmw {
                                out,
                                rmw_op: rmw_op.into(),
                                addr,
                                src,
                            });
                            gb.write_reg("lr_size", Atom::int(0, 64), "replace");
                            let out64 = if width == 32 {
                                gb.sext(Gb::atom(out), 64)
                            } else {
                                Gb::atom(out)
                            };
                            write_r(&mut gb, rd, out64, 64);
                        }
                        _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                    }
                    if aq {
                        gb.effects.push(Effect::Fence {
                            ordering: "seq_cst".into(),
                        });
                    }
                    pc = next_pc;
                    continue;
                }
                // LOAD-FP: FLW (f3=2) / FLD (f3=3); RVV vector loads fail closed
                0x07 => {
                    let imm = sext(((insn >> 20) & 0xfff) as u64, 12);
                    let base = read_r(&mut gb, rs1, 64);
                    let addr = gb.add_imm(base, imm, 64);
                    let out = vfresh(&mut next_vtmp);
                    match f3 {
                        2 => gb.effects.push(Effect::VLoadD { out, addr }),
                        3 => gb.effects.push(Effect::VLoadQ { out, addr }),
                        _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                    }
                    write_f(&mut gb, rd, out);
                    pc = next_pc;
                    continue;
                }
                // STORE-FP: FSW (f3=2) / FSD (f3=3); RVV vector stores fail closed
                0x27 => {
                    let imm = sext(
                        ((((insn >> 25) & 0x7f) << 5) | ((insn >> 7) & 0x1f)) as u64,
                        12,
                    );
                    let base = read_r(&mut gb, rs1, 64);
                    let addr = gb.add_imm(base, imm, 64);
                    let src = read_f(&mut gb, &mut next_vtmp, rs2);
                    match f3 {
                        2 => gb.effects.push(Effect::VStoreD { addr, src }),
                        3 => gb.effects.push(Effect::VStoreQ { addr, src }),
                        _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                    }
                    gb.write_reg("lr_size", Atom::int(0, 64), "replace");
                    pc = next_pc;
                    continue;
                }
                // FMA: FMADD (0x43), FMSUB (0x47), FNMSUB (0x4b), FNMADD (0x4f)
                0x43 | 0x47 | 0x4b | 0x4f => {
                    let fmt = (insn >> 25) & 3;
                    let rs3 = (insn >> 27) & 31;
                    if fmt != 0 && fmt != 1 {
                        break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                    }
                    let a = read_f(&mut gb, &mut next_vtmp, rs1);
                    let b = read_f(&mut gb, &mut next_vtmp, rs2);
                    let c = read_f(&mut gb, &mut next_vtmp, rs3);
                    let prod = vfresh(&mut next_vtmp);
                    if fmt == 1 {
                        gb.effects.push(Effect::VF64Bin {
                            out: prod,
                            fop: "mul".into(),
                            lhs: a,
                            rhs: b,
                        });
                    } else {
                        gb.effects.push(Effect::VF32Bin {
                            out: prod,
                            fop: "mul".into(),
                            lhs: a,
                            rhs: b,
                        });
                    }
                    let neg_prod = if opcode == 0x4b || opcode == 0x4f {
                        let mut bytes = [0u8; 16];
                        if fmt == 1 {
                            bytes[..8].copy_from_slice(&0x8000_0000_0000_0000u64.to_le_bytes());
                        } else {
                            bytes[..4].copy_from_slice(&0x8000_0000u32.to_le_bytes());
                        }
                        let mask_v = vfresh(&mut next_vtmp);
                        gb.effects.push(Effect::VConst {
                            out: mask_v,
                            data: bytes.to_vec(),
                        });
                        let np = vfresh(&mut next_vtmp);
                        gb.effects.push(Effect::VXor {
                            out: np,
                            lhs: prod,
                            rhs: mask_v,
                        });
                        np
                    } else {
                        prod
                    };
                    let add_op = if opcode == 0x43 || opcode == 0x4b {
                        "add"
                    } else {
                        "sub"
                    };
                    let res = vfresh(&mut next_vtmp);
                    if fmt == 1 {
                        gb.effects.push(Effect::VF64Bin {
                            out: res,
                            fop: add_op.into(),
                            lhs: neg_prod,
                            rhs: c,
                        });
                    } else {
                        gb.effects.push(Effect::VF32Bin {
                            out: res,
                            fop: add_op.into(),
                            lhs: neg_prod,
                            rhs: c,
                        });
                    }
                    write_f(&mut gb, rd, res);
                    pc = next_pc;
                    continue;
                }
                // OP-FP (F/D scalar floating-point)
                0x53 => {
                    let fmt = f7 & 3;
                    let op5 = f7 >> 2;
                    if fmt != 0 && fmt != 1 {
                        break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                    }
                    match op5 {
                        // FADD / FSUB / FMUL / FDIV / FMIN / FMAX
                        0x00 | 0x01 | 0x02 | 0x03 | 0x05 => {
                            let fop = match (op5, f3) {
                                (0x00, _) => "add",
                                (0x01, _) => "sub",
                                (0x02, _) => "mul",
                                (0x03, _) => "div",
                                (0x05, 0) => "min",
                                (0x05, 1) => "max",
                                _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                            };
                            let lhs = read_f(&mut gb, &mut next_vtmp, rs1);
                            let rhs = read_f(&mut gb, &mut next_vtmp, rs2);
                            let out = vfresh(&mut next_vtmp);
                            if fmt == 1 {
                                gb.effects.push(Effect::VF64Bin {
                                    out,
                                    fop: fop.into(),
                                    lhs,
                                    rhs,
                                });
                            } else {
                                gb.effects.push(Effect::VF32Bin {
                                    out,
                                    fop: fop.into(),
                                    lhs,
                                    rhs,
                                });
                            }
                            write_f(&mut gb, rd, out);
                        }
                        // FSQRT
                        0x0b if rs2 == 0 => {
                            let src = read_f(&mut gb, &mut next_vtmp, rs1);
                            let out = vfresh(&mut next_vtmp);
                            if fmt == 1 {
                                gb.effects.push(Effect::VF64Sqrt { out, dst: src, src });
                            } else {
                                gb.effects.push(Effect::VF32Sqrt { out, dst: src, src });
                            }
                            write_f(&mut gb, rd, out);
                        }
                        // FSGNJ / FSGNJN / FSGNJX
                        0x04 if f3 <= 2 => {
                            let a = read_f(&mut gb, &mut next_vtmp, rs1);
                            let b = read_f(&mut gb, &mut next_vtmp, rs2);
                            let mut sign_bytes = [0u8; 16];
                            let mut mag_bytes = [0u8; 16];
                            if fmt == 1 {
                                sign_bytes[..8]
                                    .copy_from_slice(&0x8000_0000_0000_0000u64.to_le_bytes());
                                mag_bytes[..8]
                                    .copy_from_slice(&0x7fff_ffff_ffff_ffffu64.to_le_bytes());
                            } else {
                                sign_bytes[..4].copy_from_slice(&0x8000_0000u32.to_le_bytes());
                                mag_bytes[..4].copy_from_slice(&0x7fff_ffffu32.to_le_bytes());
                            }
                            let sign_mask = vfresh(&mut next_vtmp);
                            gb.effects.push(Effect::VConst {
                                out: sign_mask,
                                data: sign_bytes.to_vec(),
                            });
                            let mag_mask = vfresh(&mut next_vtmp);
                            gb.effects.push(Effect::VConst {
                                out: mag_mask,
                                data: mag_bytes.to_vec(),
                            });
                            let b_sign = vfresh(&mut next_vtmp);
                            gb.effects.push(Effect::VAnd {
                                out: b_sign,
                                lhs: b,
                                rhs: sign_mask,
                            });
                            let out = match f3 {
                                0 => {
                                    // FSGNJ: (a & mag_mask) | b_sign
                                    let a_mag = vfresh(&mut next_vtmp);
                                    gb.effects.push(Effect::VAnd {
                                        out: a_mag,
                                        lhs: a,
                                        rhs: mag_mask,
                                    });
                                    let res = vfresh(&mut next_vtmp);
                                    gb.effects.push(Effect::VOr {
                                        out: res,
                                        lhs: a_mag,
                                        rhs: b_sign,
                                    });
                                    res
                                }
                                1 => {
                                    // FSGNJN: (a & mag_mask) | (b_sign ^ sign_mask)
                                    let a_mag = vfresh(&mut next_vtmp);
                                    gb.effects.push(Effect::VAnd {
                                        out: a_mag,
                                        lhs: a,
                                        rhs: mag_mask,
                                    });
                                    let nb_sign = vfresh(&mut next_vtmp);
                                    gb.effects.push(Effect::VXor {
                                        out: nb_sign,
                                        lhs: b_sign,
                                        rhs: sign_mask,
                                    });
                                    let res = vfresh(&mut next_vtmp);
                                    gb.effects.push(Effect::VOr {
                                        out: res,
                                        lhs: a_mag,
                                        rhs: nb_sign,
                                    });
                                    res
                                }
                                _ => {
                                    // FSGNJX: a ^ b_sign
                                    let res = vfresh(&mut next_vtmp);
                                    gb.effects.push(Effect::VXor {
                                        out: res,
                                        lhs: a,
                                        rhs: b_sign,
                                    });
                                    res
                                }
                            };
                            write_f(&mut gb, rd, out);
                        }
                        // FCVT.S.D (fmt=0, rs2=1) / FCVT.D.S (fmt=1, rs2=0)
                        0x08 => {
                            let src = read_f(&mut gb, &mut next_vtmp, rs1);
                            let out = vfresh(&mut next_vtmp);
                            if fmt == 0 && rs2 == 1 {
                                gb.effects.push(Effect::VF64ToF32 { out, dst: src, src });
                            } else if fmt == 1 && rs2 == 0 {
                                gb.effects.push(Effect::VF32ToF64 { out, dst: src, src });
                            } else {
                                break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                            }
                            write_f(&mut gb, rd, out);
                        }
                        // FEQ (f3=2) / FLT (f3=1) / FLE (f3=0)
                        0x14 if f3 <= 2 => {
                            if rd != 0 {
                                consts[rd as usize] = None;
                            }
                            let lhs = read_f(&mut gb, &mut next_vtmp, rs1);
                            let rhs = read_f(&mut gb, &mut next_vtmp, rs2);
                            let zf = gb.fresh(Ty::Bool);
                            let cf = gb.fresh(Ty::Bool);
                            let pf = gb.fresh(Ty::Bool);
                            if fmt == 1 {
                                gb.effects.push(Effect::VF64Cmp {
                                    lhs,
                                    rhs,
                                    zf,
                                    cf,
                                    pf,
                                });
                            } else {
                                gb.effects.push(Effect::VF32Cmp {
                                    lhs,
                                    rhs,
                                    zf,
                                    cf,
                                    pf,
                                });
                            }
                            // Unordered: pf=1 (zf=1, cf=1). Ordered equal: zf=1, pf=0. Ordered lt: cf=1, pf=0.
                            let not_pf = gb.bool_not(Gb::atom(pf));
                            let cond = match f3 {
                                2 => gb.bool_and(Gb::atom(zf), not_pf), // FEQ
                                1 => gb.bool_and(Gb::atom(cf), not_pf), // FLT
                                _ => {
                                    let le = gb.bool_or(Gb::atom(cf), Gb::atom(zf));
                                    gb.bool_and(le, not_pf) // FLE
                                }
                            };
                            let res = gb.select(cond, Atom::int(1, 64), Atom::int(0, 64));
                            write_r(&mut gb, rd, res, 64);
                        }
                        // FCVT.{W,WU,L,LU}.{S,D} (float -> int)
                        0x18 if rs2 <= 3 => {
                            if rd != 0 {
                                consts[rd as usize] = None;
                            }
                            let src = read_f(&mut gb, &mut next_vtmp, rs1);
                            let is_64 = rs2 >= 2;
                            let bits = if is_64 { 64 } else { 32 };
                            let out = gb.fresh(Ty::Bits(bits));
                            if fmt == 1 {
                                gb.effects.push(Effect::VF64ToInt {
                                    out,
                                    src,
                                    trunc: true,
                                });
                            } else {
                                gb.effects.push(Effect::VF32ToInt {
                                    out,
                                    src,
                                    trunc: true,
                                });
                            }
                            let res64 = if is_64 {
                                Gb::atom(out)
                            } else {
                                gb.sext(Gb::atom(out), 64)
                            };
                            write_r(&mut gb, rd, res64, 64);
                        }
                        // FCVT.{S,D}.{W,WU,L,LU} (int -> float)
                        0x1a if rs2 <= 3 => {
                            let is_64 = rs2 >= 2;
                            let is_unsigned = (rs2 & 1) != 0;
                            let iv = if is_64 {
                                read_r(&mut gb, rs1, 64)
                            } else if is_unsigned {
                                let w32 = read_r(&mut gb, rs1, 32);
                                gb.resize(w32, 64)
                            } else {
                                read_r(&mut gb, rs1, 32)
                            };
                            let zero_v = vfresh(&mut next_vtmp);
                            gb.effects.push(Effect::VConst {
                                out: zero_v,
                                data: vec![0u8; 16],
                            });
                            let out = vfresh(&mut next_vtmp);
                            if fmt == 1 {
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
                            write_f(&mut gb, rd, out);
                        }
                        // FMV.X.W (fmt=0, f3=0) / FMV.X.D (fmt=1, f3=0)
                        0x1c if rs2 == 0 && f3 == 0 => {
                            if rd != 0 {
                                consts[rd as usize] = None;
                            }
                            let src = read_f(&mut gb, &mut next_vtmp, rs1);
                            if fmt == 1 {
                                let lo = gb.fresh(Ty::Bits(32));
                                gb.effects.push(Effect::VExtractD { out: lo, src });
                                let shuf = vfresh(&mut next_vtmp);
                                gb.effects.push(Effect::VShuffle {
                                    out: shuf,
                                    lhs: src,
                                    rhs: src,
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
                                write_r(&mut gb, rd, full, 64);
                            } else {
                                let out = gb.fresh(Ty::Bits(32));
                                gb.effects.push(Effect::VExtractD { out, src });
                                let res64 = gb.sext(Gb::atom(out), 64);
                                write_r(&mut gb, rd, res64, 64);
                            }
                        }
                        // FMV.W.X (fmt=0, f3=0) / FMV.D.X (fmt=1, f3=0)
                        0x1e if rs2 == 0 && f3 == 0 => {
                            if fmt == 1 {
                                let iv = read_r(&mut gb, rs1, 64);
                                let lo32 = gb.resize(iv, 32);
                                let hi64 = gb.alu("lshr", iv, Atom::int(32, 64), 64);
                                let hi32 = gb.resize(hi64, 32);
                                let vlo = vfresh(&mut next_vtmp);
                                gb.effects.push(Effect::VMovD {
                                    out: vlo,
                                    src: lo32,
                                });
                                let vhi = vfresh(&mut next_vtmp);
                                gb.effects.push(Effect::VMovD {
                                    out: vhi,
                                    src: hi32,
                                });
                                let out = vfresh(&mut next_vtmp);
                                gb.effects.push(Effect::VShuffle {
                                    out,
                                    lhs: vlo,
                                    rhs: vhi,
                                    kind: "punpckldq".into(),
                                    imm8: 0,
                                    width: 128,
                                });
                                write_f(&mut gb, rd, out);
                            } else {
                                let iv = read_r(&mut gb, rs1, 32);
                                let out = vfresh(&mut next_vtmp);
                                gb.effects.push(Effect::VMovD { out, src: iv });
                                write_f(&mut gb, rd, out);
                            }
                        }
                        _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                    }
                    pc = next_pc;
                    continue;
                }
                // FENCE.I encoded under SYSTEM? (handled above in 0x0f f3==1)
                _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
            }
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
    let mut initial_regs: Vec<(String, u64, u64)> = (1..32)
        .map(|i| (RNAMES[i].to_string(), 0u64, u64::MAX))
        .collect();
    initial_regs.push(("sp".into(), stack_top, u64::MAX));
    for extra in ["fcsr", "lr_addr", "lr_size", "lr_val"] {
        initial_regs.push((extra.into(), 0, u64::MAX));
    }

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
        initial_fs_base: 0,
        plugin_modules: vec![],
    };

    Ok(LiftResult {
        program,
        dispatch_table: dispatch,
        unimplemented_pcs,
    })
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
            text: format!("riscv64 {raw:02x?}"),
        })
    } else {
        Err(LiftError::UnsupportedOpcode {
            pc,
            bytes: raw.to_vec(),
        })
    }
}

#[allow(dead_code)]
fn _unused_mask() -> u64 {
    mask_bits(32)
}
