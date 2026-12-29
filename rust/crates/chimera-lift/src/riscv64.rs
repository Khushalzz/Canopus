//! RV64GC (RV64I/M/A/F/D/C/Zicsr/Zifencei subset) Linux ELF guest frontend
//! into shared `chimera-ir`.
//!
//! No vector extension exists on RV64GC: vector opcodes are never accepted or
//! emitted here. Unsupported encodings (including RVV) fail closed.

use crate::guest_common::Gb;
use crate::lifter::{IndirectDispatchTable, LiftConfig, LiftError, LiftResult};
use crate::loader::LoadedImage;
use chimera_ir::{Atom, Block, Effect, Key, ProcessEntry, Program, RegDecl, Stack, Terminator};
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

fn all_reg_decls() -> Vec<RegDecl> {
    (1..32)
        .map(|i| RegDecl {
            name: RNAMES[i].to_string(),
            width: 64,
        })
        .collect()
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
            if h == 0 {
                return None;
            }
            let uimm =
                (((h >> 7) & 0x30) | ((h >> 1) & 0x3c0) | ((h >> 4) & 4) | ((h >> 2) & 8)) as i64;
            Some(enc_i(0x13, rdp, 0, 2, uimm))
        }
        (0, 2) => {
            let off = (((h >> 7) & 0x38) | ((h >> 4) & 4) | ((h << 1) & 0x40)) as i64;
            Some(enc_i(0x03, rdp, 2, rs1p, off))
        }
        (0, 3) => {
            let off = (((h >> 7) & 0x38) | ((h << 1) & 0xc0)) as i64;
            Some(enc_i(0x03, rdp, 3, rs1p, off))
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
                let imm = sext_n(nz, 10);
                Some(enc_i(0x13, 2, 0, 2, imm))
            } else {
                if rd_full == 0 {
                    return None;
                }
                let nz = ((((h >> 12) & 1) as u32) << 17) | ((((h >> 2) & 0x1f) as u32) << 12);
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
                    } else if rd == 0 {
                        let target = Key {
                            pc: target_pc,
                            context: key.context.clone(),
                        };
                        if visited.insert(target.clone()) {
                            queue.push_back(target.clone());
                        }
                        break Terminator::Goto { target };
                    }
                    break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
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
                        (0x01, 4) | (0x01, 6) => {
                            let out = gb.fresh(chimera_ir::Ty::Bits(64));
                            gb.effects.push(Effect::Div {
                                out,
                                lhs: a,
                                high: Atom::int(0, 64),
                                rhs: b,
                                signed: true,
                                remainder: f3 == 6,
                            });
                            Gb::atom(out)
                        }
                        (0x01, 5) | (0x01, 7) => {
                            let out = gb.fresh(chimera_ir::Ty::Bits(64));
                            gb.effects.push(Effect::Div {
                                out,
                                lhs: a,
                                high: Atom::int(0, 64),
                                rhs: b,
                                signed: false,
                                remainder: f3 == 7,
                            });
                            Gb::atom(out)
                        }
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
                        (0x01, 4) | (0x01, 6) => {
                            let out = gb.fresh(chimera_ir::Ty::Bits(32));
                            gb.effects.push(Effect::Div {
                                out,
                                lhs: a,
                                high: Atom::int(0, 32),
                                rhs: b,
                                signed: true,
                                remainder: f3 == 6,
                            });
                            Gb::atom(out)
                        }
                        (0x01, 5) | (0x01, 7) => {
                            let out = gb.fresh(chimera_ir::Ty::Bits(32));
                            gb.effects.push(Effect::Div {
                                out,
                                lhs: a,
                                high: Atom::int(0, 32),
                                rhs: b,
                                signed: false,
                                remainder: f3 == 7,
                            });
                            Gb::atom(out)
                        }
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
                    // Zicsr: CSR instructions. Only frm/fcsr/cycle/time/instret are modeled.
                    let csr = (insn >> 20) & 0xfff;
                    let src = if f3 & 4 != 0 {
                        Atom::int(rs1 as u64, 64)
                    } else {
                        read_r(&mut gb, rs1, 64)
                    };
                    let old: Atom = match csr {
                        0x001..=0x003 => Atom::int(0, 64), // fflags/frm/fcsr: model as 0
                        0xc00..=0xc02 => Atom::int(0, 64), // cycle/time/instret
                        _ => {
                            if f3 & 3 == 0 {
                                break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                            }
                            break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?;
                        }
                    };
                    match f3 & 3 {
                        1 => {
                            // CSRRW / CSRRWI
                            if csr == 0x001 || csr == 0x002 || csr == 0x003 {
                                let _ = src;
                            }
                            write_r(&mut gb, rd, old, 64);
                        }
                        2 | 3 => {
                            // CSRRS/CSRRC: read-only value 0 for modeled CSRs
                            write_r(&mut gb, rd, old, 64);
                        }
                        _ => {}
                    }
                    pc = next_pc;
                    continue;
                }
                // AMO (A extension)
                0x2f => {
                    if rd != 0 {
                        consts[rd as usize] = None;
                    }
                    let funct5 = (insn >> 27) & 0x1f;
                    let width = match f3 {
                        2 => 32u8,
                        3 => 64u8,
                        _ => break unsupported(pc, raw, cfg, &mut unimplemented_pcs)?,
                    };
                    let base = read_r(&mut gb, rs1, 64);
                    let addr = base;
                    let old = gb.load(addr, width);
                    let old64 = if width == 32 { gb.sext(old, 64) } else { old };
                    match funct5 {
                        // LR.W / LR.D
                        0x02 => {
                            write_r(&mut gb, rd, old64, 64);
                        }
                        // SC.W / SC.D (single-threaded bounded model: store succeeds)
                        0x03 => {
                            let src = read_r(&mut gb, rs2, width);
                            gb.store(addr, src);
                            write_r(&mut gb, rd, Atom::int(0, 64), 64);
                        }
                        0x01 | 0x00 | 0x04 | 0x08 | 0x0c => {
                            // AMOSWAP / AMOADD / AMOXOR / AMOOR / AMOAND
                            let rmw_op = match funct5 {
                                0x01 => "xchg",
                                0x00 => "add",
                                0x04 => "xor",
                                0x08 => "or",
                                _ => "and",
                            };
                            let src = read_r(&mut gb, rs2, width);
                            let out = gb.fresh(chimera_ir::Ty::Bits(width));
                            gb.effects.push(Effect::AtomicRmw {
                                out,
                                rmw_op: rmw_op.into(),
                                addr,
                                src,
                            });
                            let out64 = if width == 32 {
                                gb.sext(Gb::atom(out), 64)
                            } else {
                                Gb::atom(out)
                            };
                            write_r(&mut gb, rd, out64, 64);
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
