//! Pure-Rust x86-64 instruction lowering into `chimera_ir` effects, driven by
//! the `iced-x86` decoder. Mirrors the admitted subset of the Python reference
//! lifter (`v2/lifter/chimera/x86_lifter.py`): integer ALU/flags, shifts,
//! multiply/divide, bit ops, conditional moves/sets, scalar FP (SSE/SSE2) and
//! the admitted packed-SSE2 subset, plus FS-relative TLS moves.

use crate::lifter::LiftConfig;
use crate::loader::LoadedImage;
use crate::x86_decode::{Cond, Reg64};
use chimera_ir::ir::{ConstValue, VRegDecl, VValue};
use chimera_ir::{Atom, Effect, Ty, Value};
use iced_x86::{Instruction, Mnemonic, OpKind, Register};
use std::collections::BTreeMap;

pub(crate) const FLAGS: [&str; 6] = ["CF", "PF", "AF", "ZF", "SF", "OF"];

#[derive(Debug, Clone, Copy)]
pub(crate) struct RegOp {
    pub base: Reg64,
    pub width: u8,
    pub lsb: u8,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum MemRef {
    Rip(u64),
    Fs(i64),
    Base {
        base: Option<Reg64>,
        index: Option<(Reg64, u8)>,
        disp: i64,
    },
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Operand {
    Reg(RegOp),
    Xmm(u8),
    Mem { addr: MemRef, size: u8 },
    Imm(i64),
    Branch(u64),
    Other,
}

pub(crate) struct LowerError {
    pub kind: &'static str,
    pub text: String,
}

impl LowerError {
    fn new(text: impl Into<String>) -> Self {
        Self {
            kind: "opcode",
            text: text.into(),
        }
    }
    fn kind(mut self, kind: &'static str) -> Self {
        self.kind = kind;
        self
    }
}

fn mask(width: u8) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

pub(crate) struct BlockBuilder {
    next_id: u16,
    next_vid: u16,
    pub effects: Vec<Effect>,
    /// Full 64-bit constant values for registers written by `mov`/`lea` in this block.
    consts: [Option<u64>; 16],
}

impl BlockBuilder {
    pub(crate) fn new() -> Self {
        Self {
            next_id: 0,
            next_vid: 0,
            effects: Vec::new(),
            consts: [None; 16],
        }
    }

    /// Statically known 64-bit value of a register within this basic block.
    pub(crate) fn const_of(&self, base: Reg64) -> Option<u64> {
        self.consts[base as usize]
    }

    fn forget_const(&mut self, base: Reg64) {
        self.consts[base as usize] = None;
    }

    fn note_write(&mut self, r: RegOp, policy: &str, src: &Atom) {
        let known = match (policy, src) {
            (
                "replace",
                Atom::Const {
                    value: ConstValue::Int(v),
                    ..
                },
            ) if r.width == 64 => Some(*v),
            (
                "zero_extend",
                Atom::Const {
                    value: ConstValue::Int(v),
                    ..
                },
            ) if r.width == 32 => Some(*v & 0xffff_ffff),
            _ => None,
        };
        self.consts[r.base as usize] = known;
    }

    fn fresh(&mut self, ty: Ty) -> Value {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        Value { id, ty }
    }

    fn vfresh(&mut self) -> VValue {
        let id = self.next_vid;
        self.next_vid = self.next_vid.wrapping_add(1);
        VValue { id }
    }

    fn atom(v: Value) -> Atom {
        Atom::Value { id: v.id, ty: v.ty }
    }

    pub(crate) fn read_gpr(&mut self, r: RegOp) -> Atom {
        let out = self.fresh(Ty::Bits(r.width));
        self.effects.push(Effect::ReadReg {
            out,
            reg: r.base.ir_name().to_string(),
            lsb: r.lsb,
        });
        Self::atom(out)
    }

    fn write_gpr(&mut self, r: RegOp, src: Atom) {
        let policy = if r.lsb != 0 || r.width < 32 {
            "merge"
        } else if r.width == 32 {
            "zero_extend"
        } else {
            "replace"
        };
        self.note_write(r, policy, &src);
        self.effects.push(Effect::WriteReg {
            reg: r.base.ir_name().to_string(),
            src,
            policy: policy.to_string(),
            lsb: r.lsb,
        });
    }

    fn cast(&mut self, v: Atom, to: u8, kind: &str) -> Atom {
        if v.ty() == Ty::Bits(to) {
            return v;
        }
        let out = self.fresh(Ty::Bits(to));
        self.effects.push(Effect::Cast {
            out,
            src: v,
            kind: kind.to_string(),
        });
        Self::atom(out)
    }

    fn trunc(&mut self, v: Atom, to: u8) -> Atom {
        self.cast(v, to, "trunc")
    }

    fn select(&mut self, cond: Atom, yes: Atom, no: Atom) -> Atom {
        let ty = yes.ty();
        let out = self.fresh(ty);
        self.effects.push(Effect::Select { out, cond, yes, no });
        Self::atom(out)
    }

    fn boolnot(&mut self, src: Atom) -> Atom {
        let out = self.fresh(Ty::Bool);
        self.effects.push(Effect::BoolNot { out, src });
        Self::atom(out)
    }

    fn boolxor(&mut self, a: Atom, b: Atom) -> Atom {
        let not_b = self.boolnot(b.clone());
        self.select(a, not_b, b)
    }

    fn boolor(&mut self, a: Atom, b: Atom) -> Atom {
        self.select(a, Atom::bool(true), b)
    }

    fn write_flag(&mut self, name: &str, src: Option<Atom>) {
        self.effects.push(Effect::WriteFlag {
            name: name.into(),
            src,
        });
    }

    fn write_flag_select(&mut self, name: &str, cond: Atom, yes: Option<Atom>, no: Option<Atom>) {
        self.effects.push(Effect::WriteFlagSelect {
            name: name.into(),
            cond,
            yes,
            no,
        });
    }

    fn read_flag(&mut self, name: &str) -> Atom {
        let out = self.fresh(Ty::Bool);
        self.effects.push(Effect::ReadFlag {
            out,
            name: name.into(),
        });
        Self::atom(out)
    }

    fn undef_flags(&mut self, names: &[&str]) {
        for n in names {
            self.write_flag(n, None);
        }
    }

    fn alu_with(
        &mut self,
        alu: &str,
        lhs: Atom,
        rhs: Atom,
        width: u8,
        names: &[&'static str],
    ) -> (Atom, BTreeMap<&'static str, Atom>) {
        let out = self.fresh(Ty::Bits(width));
        let mut flags = Vec::new();
        let mut map = BTreeMap::new();
        for n in names {
            let v = self.fresh(Ty::Bool);
            flags.push((n.to_string(), v));
            map.insert(*n, Self::atom(v));
        }
        self.effects.push(Effect::Alu {
            out,
            alu: alu.to_string(),
            lhs,
            rhs,
            flags,
        });
        (Self::atom(out), map)
    }

    fn alu_plain(&mut self, alu: &str, lhs: Atom, rhs: Atom, width: u8) -> Atom {
        self.alu_with(alu, lhs, rhs, width, &[]).0
    }

    fn mul_low(&mut self, lhs: Atom, rhs: Atom, width: u8) -> Atom {
        self.alu_plain("mul", lhs, rhs, width)
    }

    fn alu_arith(&mut self, alu: &str, lhs: Atom, rhs: Atom, width: u8) -> Atom {
        let cf = if alu == "sub" { "borrow" } else { "carry" };
        let (out, f) = self.alu_with(
            alu,
            lhs,
            rhs,
            width,
            &["zero", "sign", "parity", cf, "overflow", "aux"],
        );
        self.write_flag("ZF", f.get("zero").cloned());
        self.write_flag("SF", f.get("sign").cloned());
        self.write_flag("PF", f.get("parity").cloned());
        self.write_flag("CF", f.get(cf).cloned());
        self.write_flag("OF", f.get("overflow").cloned());
        self.write_flag("AF", f.get("aux").cloned());
        out
    }

    fn alu_arith_zf(&mut self, alu: &str, lhs: Atom, rhs: Atom, width: u8) -> (Atom, Atom) {
        let cf = if alu == "sub" { "borrow" } else { "carry" };
        let (out, f) = self.alu_with(
            alu,
            lhs,
            rhs,
            width,
            &["zero", "sign", "parity", cf, "overflow", "aux"],
        );
        self.write_flag("ZF", f.get("zero").cloned());
        self.write_flag("SF", f.get("sign").cloned());
        self.write_flag("PF", f.get("parity").cloned());
        self.write_flag("CF", f.get(cf).cloned());
        self.write_flag("OF", f.get("overflow").cloned());
        self.write_flag("AF", f.get("aux").cloned());
        (out, f.get("zero").cloned().unwrap_or(Atom::bool(false)))
    }

    fn alu_logic(&mut self, alu: &str, lhs: Atom, rhs: Atom, width: u8) -> Atom {
        let (out, f) = self.alu_with(alu, lhs, rhs, width, &["zero", "sign", "parity"]);
        self.write_flag("ZF", f.get("zero").cloned());
        self.write_flag("SF", f.get("sign").cloned());
        self.write_flag("PF", f.get("parity").cloned());
        self.write_flag("CF", Some(Atom::bool(false)));
        self.write_flag("OF", Some(Atom::bool(false)));
        out
    }

    fn alu_incdec(&mut self, alu: &str, lhs: Atom, width: u8) -> Atom {
        let (out, f) = self.alu_with(
            alu,
            lhs,
            Atom::int(1, width),
            width,
            &["zero", "sign", "parity", "overflow", "aux"],
        );
        self.write_flag("ZF", f.get("zero").cloned());
        self.write_flag("SF", f.get("sign").cloned());
        self.write_flag("PF", f.get("parity").cloned());
        self.write_flag("OF", f.get("overflow").cloned());
        self.write_flag("AF", f.get("aux").cloned());
        out
    }

    fn equal(&mut self, a: Atom, c: Atom, width: u8) -> Atom {
        let (_, f) = self.alu_with("xor", a, c, width, &["zero"]);
        f.get("zero").cloned().unwrap_or(Atom::bool(false))
    }

    fn parity_of(&mut self, v: Atom, width: u8) -> Atom {
        let (_, f) = self.alu_with("or", v, Atom::int(0, width), width, &["parity"]);
        f.get("parity").cloned().unwrap_or(Atom::bool(false))
    }

    fn bit(&mut self, v: Atom, idx: Atom, width: u8) -> Atom {
        let shifted = self.alu_plain("lshr", v, idx, width);
        let one = self.alu_plain("and", shifted, Atom::int(1, width), width);
        self.equal(one, Atom::int(1, width), width)
    }

    fn emit_addr(&mut self, mem: &MemRef) -> Result<Atom, LowerError> {
        match mem {
            MemRef::Rip(t) => Ok(Atom::int(*t, 64)),
            MemRef::Fs(_) => Err(LowerError::new("FS-relative address requires a mov")),
            MemRef::Base { base, index, disp } => {
                let mut acc: Option<Atom> = base.map(|b| {
                    self.read_gpr(RegOp {
                        base: b,
                        width: 64,
                        lsb: 0,
                    })
                });
                if let Some((idx_reg, scale)) = index {
                    let iv = self.read_gpr(RegOp {
                        base: *idx_reg,
                        width: 64,
                        lsb: 0,
                    });
                    let scaled = if *scale == 1 {
                        iv
                    } else {
                        let shift = scale.trailing_zeros() as u64;
                        self.alu_plain("shl", iv, Atom::int(shift, 64), 64)
                    };
                    acc = Some(match acc {
                        None => scaled,
                        Some(prev) => self.alu_plain("add", prev, scaled, 64),
                    });
                }
                match acc {
                    None => Ok(Atom::int(*disp as u64, 64)),
                    Some(prev) if *disp == 0 => Ok(prev),
                    Some(prev) => {
                        let (alu, mag) = if *disp < 0 {
                            ("sub", disp.unsigned_abs())
                        } else {
                            ("add", *disp as u64)
                        };
                        Ok(self.alu_plain(alu, prev, Atom::int(mag, 64), 64))
                    }
                }
            }
        }
    }

    fn load(&mut self, mem: &MemRef, width: u8) -> Result<Atom, LowerError> {
        let addr = self.emit_addr(mem)?;
        let out = self.fresh(Ty::Bits(width));
        self.effects.push(Effect::Load { out, addr });
        Ok(Self::atom(out))
    }

    fn store(&mut self, mem: &MemRef, src: Atom) -> Result<(), LowerError> {
        let addr = self.emit_addr(mem)?;
        self.effects.push(Effect::Store { addr, src });
        Ok(())
    }

    fn vread(&mut self, idx: u8) -> VValue {
        let out = self.vfresh();
        self.effects.push(Effect::VReadReg {
            out,
            reg: xmm_name(idx),
        });
        out
    }

    fn vwrite(&mut self, idx: u8, src: VValue) {
        self.effects.push(Effect::VWriteReg {
            reg: xmm_name(idx),
            src: Some(src),
        });
    }

    fn vconst(&mut self, data: [u8; 16]) -> VValue {
        let out = self.vfresh();
        self.effects.push(Effect::VConst {
            out,
            data: data.to_vec(),
        });
        out
    }

    fn vload(&mut self, mem: &MemRef, width: u8, alignment: u8) -> Result<VValue, LowerError> {
        let addr = self.emit_addr(mem)?;
        let out = self.vfresh();
        match width {
            16 => self.effects.push(Effect::VLoad {
                out,
                addr,
                alignment,
            }),
            8 => self.effects.push(Effect::VLoadQ { out, addr }),
            4 => self.effects.push(Effect::VLoadD { out, addr }),
            _ => return Err(LowerError::new("unsupported vector memory width")),
        }
        Ok(out)
    }

    fn popcount64(&mut self, x: Atom) -> Atom {
        let c = |v: u64| Atom::int(v, 64);
        let s1 = self.alu_plain("lshr", x.clone(), c(1), 64);
        let a1 = self.alu_plain("and", s1, c(0x5555_5555_5555_5555), 64);
        let v = self.alu_plain("sub", x, a1, 64);
        let s2 = self.alu_plain("lshr", v.clone(), c(2), 64);
        let a2 = self.alu_plain("and", s2, c(0x3333_3333_3333_3333), 64);
        let m = self.alu_plain("and", v, c(0x3333_3333_3333_3333), 64);
        let v = self.alu_plain("add", m, a2, 64);
        let s4 = self.alu_plain("lshr", v.clone(), c(4), 64);
        let add = self.alu_plain("add", v, s4, 64);
        let v = self.alu_plain("and", add, c(0x0F0F_0F0F_0F0F_0F0F), 64);
        let m = self.alu_plain("mul", v, c(0x0101_0101_0101_0101), 64);
        self.alu_plain("lshr", m, c(56), 64)
    }
}

pub(crate) fn xmm_name(idx: u8) -> String {
    format!("xmm{}", idx & 15)
}

fn reg_op(r: Register) -> Option<RegOp> {
    use Register::*;
    let full = r.full_register();
    let base = match full {
        RAX => Reg64::Rax,
        RCX => Reg64::Rcx,
        RDX => Reg64::Rdx,
        RBX => Reg64::Rbx,
        RSP => Reg64::Rsp,
        RBP => Reg64::Rbp,
        RSI => Reg64::Rsi,
        RDI => Reg64::Rdi,
        R8 => Reg64::R8,
        R9 => Reg64::R9,
        R10 => Reg64::R10,
        R11 => Reg64::R11,
        R12 => Reg64::R12,
        R13 => Reg64::R13,
        R14 => Reg64::R14,
        R15 => Reg64::R15,
        _ => return Option::None,
    };
    let width = (r.size() * 8) as u8;
    let lsb = if matches!(r, AH | CH | DH | BH) { 8 } else { 0 };
    Some(RegOp { base, width, lsb })
}

fn xmm_idx(r: Register) -> Option<u8> {
    if !r.is_xmm() {
        return None;
    }
    let base = Register::XMM0.number();
    let idx = r.number().checked_sub(base)?;
    if idx < 16 {
        Some(idx as u8)
    } else {
        None
    }
}

fn parse_operand(insn: &Instruction, i: u32) -> Operand {
    match insn.op_kind(i) {
        OpKind::Register => {
            let r = insn.op_register(i);
            if let Some(x) = xmm_idx(r) {
                Operand::Xmm(x)
            } else if let Some(ro) = reg_op(r) {
                Operand::Reg(ro)
            } else {
                Operand::Other
            }
        }
        OpKind::Memory => {
            let size = insn.memory_size().size() as u8;
            let seg = insn.memory_segment();
            let base = insn.memory_base();
            let index = insn.memory_index();
            if seg == Register::FS && base == Register::None && index == Register::None {
                let disp = insn.memory_displacement32() as i32 as i64;
                return Operand::Mem {
                    addr: MemRef::Fs(disp),
                    size,
                };
            }
            if base == Register::RIP {
                return Operand::Mem {
                    addr: MemRef::Rip(insn.ip_rel_memory_address()),
                    size,
                };
            }
            let b = if base == Register::None {
                None
            } else {
                reg_op(base).map(|r| r.base)
            };
            let idx = if index == Register::None {
                None
            } else {
                reg_op(index).map(|r| (r.base, insn.memory_index_scale() as u8))
            };
            let disp = insn.memory_displacement64() as i64;
            Operand::Mem {
                addr: MemRef::Base {
                    base: b,
                    index: idx,
                    disp,
                },
                size,
            }
        }
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            Operand::Branch(insn.near_branch_target())
        }
        OpKind::Immediate8
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate32to64
        | OpKind::Immediate64 => Operand::Imm(insn.immediate(i) as i64),
        _ => Operand::Other,
    }
}

fn parse_operands(insn: &Instruction) -> Vec<Operand> {
    (0..insn.op_count())
        .map(|i| parse_operand(insn, i))
        .collect()
}

fn op_width(op: &Operand) -> Result<u8, LowerError> {
    match op {
        Operand::Reg(r) => Ok(r.width),
        Operand::Mem { size, .. } => match *size {
            1 => Ok(8),
            2 => Ok(16),
            4 => Ok(32),
            8 => Ok(64),
            16 => Ok(128),
            _ => Err(LowerError::new("unsupported memory operand width")),
        },
        _ => Err(LowerError::new("operand has no integer width")),
    }
}

fn src_width(op: &Operand) -> Result<u8, LowerError> {
    match op {
        Operand::Reg(r) => Ok(r.width),
        Operand::Mem { size, .. } => match *size {
            1 => Ok(8),
            2 => Ok(16),
            4 => Ok(32),
            8 => Ok(64),
            _ => Err(LowerError::new("unsupported source width")),
        },
        _ => Err(LowerError::new("unsupported source operand")),
    }
}

fn read_op(bb: &mut BlockBuilder, op: &Operand, width: u8) -> Result<Atom, LowerError> {
    match op {
        Operand::Reg(r) => {
            if r.width != width {
                return Err(LowerError::new("mixed register widths"));
            }
            Ok(bb.read_gpr(*r))
        }
        Operand::Mem { addr, size } => {
            if *size as u16 * 8 != width as u16 {
                return Err(LowerError::new("memory width mismatch"));
            }
            bb.load(addr, width)
        }
        Operand::Imm(v) => Ok(Atom::int((*v as u64) & mask(width), width)),
        _ => Err(LowerError::new("unsupported operand")),
    }
}

fn write_op(bb: &mut BlockBuilder, op: &Operand, v: Atom, width: u8) -> Result<(), LowerError> {
    match op {
        Operand::Reg(r) => {
            if r.width != width {
                return Err(LowerError::new("mixed register widths"));
            }
            bb.write_gpr(*r, v);
            Ok(())
        }
        Operand::Mem { addr, size } => {
            if *size as u16 * 8 != width as u16 {
                return Err(LowerError::new("memory width mismatch"));
            }
            bb.store(addr, v)
        }
        _ => Err(LowerError::new("unsupported destination operand")),
    }
}

fn need_reg(op: &Operand) -> Result<RegOp, LowerError> {
    match op {
        Operand::Reg(r) => Ok(*r),
        _ => Err(LowerError::new("expected register operand")),
    }
}

fn need_xmm(op: &Operand) -> Result<u8, LowerError> {
    match op {
        Operand::Xmm(x) => Ok(*x),
        _ => Err(LowerError::new("expected XMM register operand")),
    }
}

fn need_mem(op: &Operand) -> Result<(MemRef, u8), LowerError> {
    match op {
        Operand::Mem { addr, size } => Ok((*addr, *size)),
        _ => Err(LowerError::new("expected memory operand")),
    }
}

fn need_imm(op: &Operand) -> Result<i64, LowerError> {
    match op {
        Operand::Imm(v) => Ok(*v),
        _ => Err(LowerError::new("expected immediate operand")),
    }
}

fn need_branch(op: &Operand) -> Result<u64, LowerError> {
    match op {
        Operand::Branch(t) => Ok(*t),
        _ => Err(LowerError::new("indirect control flow unsupported")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CondKind {
    Jump,
    Cmov,
    Set,
}

/// Map a conditional jump / cmovcc / setcc mnemonic to its condition code.
fn cond_from_mnemonic(m: Mnemonic) -> Option<(CondKind, Cond)> {
    use Cond::*;
    use CondKind::*;
    use Mnemonic::*;
    Some(match m {
        Jo => (Jump, O),
        Jno => (Jump, No),
        Jb => (Jump, B),
        Jae => (Jump, Ae),
        Je => (Jump, E),
        Jne => (Jump, Ne),
        Jbe => (Jump, Be),
        Ja => (Jump, A),
        Js => (Jump, S),
        Jns => (Jump, Ns),
        Jp => (Jump, P),
        Jnp => (Jump, Np),
        Jl => (Jump, L),
        Jge => (Jump, Ge),
        Jle => (Jump, Le),
        Jg => (Jump, G),
        Cmovo => (Cmov, O),
        Cmovno => (Cmov, No),
        Cmovb => (Cmov, B),
        Cmovae => (Cmov, Ae),
        Cmove => (Cmov, E),
        Cmovne => (Cmov, Ne),
        Cmovbe => (Cmov, Be),
        Cmova => (Cmov, A),
        Cmovs => (Cmov, S),
        Cmovns => (Cmov, Ns),
        Cmovp => (Cmov, P),
        Cmovnp => (Cmov, Np),
        Cmovl => (Cmov, L),
        Cmovge => (Cmov, Ge),
        Cmovle => (Cmov, Le),
        Cmovg => (Cmov, G),
        Seto => (Set, O),
        Setno => (Set, No),
        Setb => (Set, B),
        Setae => (Set, Ae),
        Sete => (Set, E),
        Setne => (Set, Ne),
        Setbe => (Set, Be),
        Seta => (Set, A),
        Sets => (Set, S),
        Setns => (Set, Ns),
        Setp => (Set, P),
        Setnp => (Set, Np),
        Setl => (Set, L),
        Setge => (Set, Ge),
        Setle => (Set, Le),
        Setg => (Set, G),
        _ => return None,
    })
}

fn emit_cond(bb: &mut BlockBuilder, cond: Cond) -> Atom {
    use Cond::*;
    match cond {
        O => bb.read_flag("OF"),
        No => {
            let f = bb.read_flag("OF");
            bb.boolnot(f)
        }
        B => bb.read_flag("CF"),
        Ae => {
            let f = bb.read_flag("CF");
            bb.boolnot(f)
        }
        E => bb.read_flag("ZF"),
        Ne => {
            let f = bb.read_flag("ZF");
            bb.boolnot(f)
        }
        Be => {
            let cf = bb.read_flag("CF");
            let zf = bb.read_flag("ZF");
            bb.boolor(cf, zf)
        }
        A => {
            let cf = bb.read_flag("CF");
            let zf = bb.read_flag("ZF");
            let be = bb.boolor(cf, zf);
            bb.boolnot(be)
        }
        S => bb.read_flag("SF"),
        Ns => {
            let f = bb.read_flag("SF");
            bb.boolnot(f)
        }
        P => bb.read_flag("PF"),
        Np => {
            let f = bb.read_flag("PF");
            bb.boolnot(f)
        }
        L => {
            let sf = bb.read_flag("SF");
            let of = bb.read_flag("OF");
            bb.boolxor(sf, of)
        }
        Ge => {
            let sf = bb.read_flag("SF");
            let of = bb.read_flag("OF");
            let l = bb.boolxor(sf, of);
            bb.boolnot(l)
        }
        Le => {
            let zf = bb.read_flag("ZF");
            let sf = bb.read_flag("SF");
            let of = bb.read_flag("OF");
            let l = bb.boolxor(sf, of);
            bb.boolor(zf, l)
        }
        G => {
            let zf = bb.read_flag("ZF");
            let sf = bb.read_flag("SF");
            let of = bb.read_flag("OF");
            let l = bb.boolxor(sf, of);
            let le = bb.boolor(zf, l);
            bb.boolnot(le)
        }
    }
}

pub(crate) struct SyscallFlow {
    pub service: &'static str,
    pub args: Vec<Atom>,
    pub set_regs: Vec<(String, Atom)>,
    pub undef_regs: Vec<String>,
    pub undef_flags: Vec<String>,
}

pub(crate) enum Flow {
    Fallthrough,
    Goto(u64),
    Branch { cond: Atom, yes: u64, no: u64 },
    Call { target: u64, return_pc: u64 },
    Ret,
    Exit { status: Atom },
    Syscall(SyscallFlow),
    GuestTrap,
}

pub(crate) struct LowerCtx<'a> {
    pub cfg: &'a LiftConfig,
    pub image: &'a LoadedImage,
}

pub(crate) fn lower(
    bb: &mut BlockBuilder,
    insn: &Instruction,
    next_pc: u64,
    ctx: &LowerCtx,
) -> Result<Flow, LowerError> {
    let mn = insn.mnemonic();
    let ops = parse_operands(insn);
    let n = ops.len();

    // FS-relative TLS load/store: mov r, fs:[disp32] / mov fs:[disp32], r
    if mn == Mnemonic::Mov && n == 2 {
        if let Operand::Mem {
            addr: MemRef::Fs(disp),
            size,
        } = ops[1]
        {
            if !ctx.cfg.linux_runtime {
                return Err(LowerError::new("virtual FS load disabled"));
            }
            let w = (size as u16 * 8) as u8;
            let dst = need_reg(&ops[0])?;
            if dst.width != w || dst.lsb != 0 {
                return Err(LowerError::new("unsupported FS load width"));
            }
            let out = bb.fresh(Ty::Bits(w));
            bb.effects.push(Effect::FsLoad { out, disp });
            bb.write_gpr(dst, BlockBuilder::atom(out));
            return Ok(Flow::Fallthrough);
        }
        if let Operand::Mem {
            addr: MemRef::Fs(disp),
            size,
        } = ops[0]
        {
            if !ctx.cfg.linux_runtime {
                return Err(LowerError::new("virtual FS store disabled"));
            }
            let w = (size as u16 * 8) as u8;
            let src = need_reg(&ops[1])?;
            if src.width != w || src.lsb != 0 {
                return Err(LowerError::new("unsupported FS store width"));
            }
            let v = bb.read_gpr(src);
            bb.effects.push(Effect::FsStore { disp, src: v });
            return Ok(Flow::Fallthrough);
        }
    }

    // Scalar FP (SSE/SSE2)
    if let Some(flow) = lower_scalar_fp(bb, mn, &ops, insn)? {
        return Ok(flow);
    }
    // Packed SSE/SSE2 subset
    if let Some(flow) = lower_vector(bb, mn, &ops)? {
        return Ok(flow);
    }

    match mn {
        Mnemonic::Nop | Mnemonic::Endbr64 => Ok(Flow::Fallthrough),
        Mnemonic::Hlt => Ok(Flow::GuestTrap),
        Mnemonic::Syscall => {
            if let Some(number) = bb.const_of(Reg64::Rax) {
                if let Some((service, regs)) = syscall_service(number, ctx.cfg.linux_runtime, bb) {
                    if service == "exit" {
                        let status = bb.read_gpr(RegOp {
                            base: Reg64::Rdi,
                            width: 64,
                            lsb: 0,
                        });
                        return Ok(Flow::Exit { status });
                    }
                    let mut args = Vec::with_capacity(regs.len());
                    for name in regs {
                        let base = reg_by_name(name);
                        args.push(bb.read_gpr(RegOp {
                            base,
                            width: 64,
                            lsb: 0,
                        }));
                    }
                    return Ok(Flow::Syscall(SyscallFlow {
                        service,
                        args,
                        set_regs: vec![("rcx".to_string(), Atom::int(next_pc, 64))],
                        undef_regs: vec!["r11".to_string()],
                        undef_flags: FLAGS.iter().map(|f| f.to_string()).collect(),
                    }));
                }
            }
            // Preserve the existing single-thread exit convention: rdi holds the
            // exit status for the statically resolved exit service.
            let status = bb.read_gpr(RegOp {
                base: Reg64::Rdi,
                width: 64,
                lsb: 0,
            });
            Ok(Flow::Exit { status })
        }
        Mnemonic::Ret => Ok(Flow::Ret),
        Mnemonic::Jmp => {
            if n == 1 {
                Ok(Flow::Goto(need_branch(&ops[0])?))
            } else {
                Err(LowerError::new("indirect jump unsupported").kind("indirect_jump"))
            }
        }
        Mnemonic::Call => {
            if n != 1 {
                return Err(LowerError::new("call expects one operand"));
            }
            match &ops[0] {
                Operand::Branch(t) => Ok(Flow::Call {
                    target: *t,
                    return_pc: next_pc,
                }),
                Operand::Reg(r) => {
                    Err(LowerError::new(format!("call {}", r.base.ir_name())).kind("indirect_call"))
                }
                Operand::Mem { addr, .. } => {
                    if let MemRef::Rip(slot) = addr {
                        if let Some(imp) = ctx.image.imports.iter().find(|i| i.iat_va == *slot) {
                            if imp.symbol == "ExitProcess" {
                                let status = bb.read_gpr(RegOp {
                                    base: Reg64::Rcx,
                                    width: 64,
                                    lsb: 0,
                                });
                                return Ok(Flow::Exit { status });
                            }
                            return Err(LowerError::new(format!("{}!{}", imp.dll, imp.symbol))
                                .kind("win32_import"));
                        }
                        return Err(
                            LowerError::new(format!("call [0x{slot:x}]")).kind("indirect_rip_call")
                        );
                    }
                    Err(LowerError::new("indirect call unsupported").kind("indirect_call"))
                }
                _ => Err(LowerError::new("unsupported call target")),
            }
        }
        _ if matches!(cond_from_mnemonic(mn), Some((CondKind::Jump, _))) => {
            let (_, cond) = cond_from_mnemonic(mn).unwrap();
            let target = need_branch(&ops[0])?;
            let c = emit_cond(bb, cond);
            Ok(Flow::Branch {
                cond: c,
                yes: target,
                no: next_pc,
            })
        }
        Mnemonic::Push => {
            if n != 1 {
                return Err(LowerError::new("push expects one operand"));
            }
            let v = match &ops[0] {
                Operand::Imm(i) => Atom::int(*i as u64, 64),
                Operand::Reg(_) | Operand::Mem { .. } => read_op(bb, &ops[0], 64)?,
                _ => return Err(LowerError::new("unsupported push operand")),
            };
            bb.effects.push(Effect::Push64 {
                stack_reg: "rsp".into(),
                src: v,
            });
            bb.forget_const(Reg64::Rsp);
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Pop => {
            if n != 1 {
                return Err(LowerError::new("pop expects one operand"));
            }
            let out = bb.fresh(Ty::Bits(64));
            bb.effects.push(Effect::Pop64 {
                out,
                stack_reg: "rsp".into(),
            });
            bb.forget_const(Reg64::Rsp);
            match &ops[0] {
                Operand::Reg(r) => {
                    if r.width != 64 || r.lsb != 0 {
                        return Err(LowerError::new("only 64-bit pop supported"));
                    }
                    bb.write_gpr(*r, BlockBuilder::atom(out));
                }
                Operand::Mem { addr, size } => {
                    if *size != 8 {
                        return Err(LowerError::new("pop memory requires qword"));
                    }
                    bb.store(addr, BlockBuilder::atom(out))?;
                }
                _ => return Err(LowerError::new("unsupported pop operand")),
            }
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Mov => {
            if n != 2 {
                return Err(LowerError::new("mov expects two operands"));
            }
            let w = op_width(&ops[0])?;
            if w == 128 {
                return Err(LowerError::new("unsupported 128-bit mov"));
            }
            let v = read_op(bb, &ops[1], w)?;
            write_op(bb, &ops[0], v, w)?;
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
            if n != 2 {
                return Err(LowerError::new("extension move expects two operands"));
            }
            let dst = need_reg(&ops[0])?;
            if dst.lsb != 0 {
                return Err(LowerError::new("unsupported extension destination"));
            }
            let sw = src_width(&ops[1])?;
            if sw >= dst.width {
                return Err(LowerError::new("unsupported extension width"));
            }
            if mn == Mnemonic::Movsxd && !(sw == 32 && dst.width == 64) {
                return Err(LowerError::new("unsupported movsxd width"));
            }
            if mn == Mnemonic::Movzx && sw == 32 {
                return Err(LowerError::new("unsupported movzx width"));
            }
            let kind = if mn == Mnemonic::Movzx {
                "zext"
            } else {
                "sext"
            };
            let a = read_op(bb, &ops[1], sw)?;
            let v = bb.cast(a, dst.width, kind);
            bb.write_gpr(dst, v);
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Lea => {
            if n != 2 {
                return Err(LowerError::new("lea expects two operands"));
            }
            let dst = need_reg(&ops[0])?;
            if dst.lsb != 0 {
                return Err(LowerError::new("unsupported lea destination"));
            }
            let (mem, _) = need_mem(&ops[1])?;
            let a = bb.emit_addr(&mem)?;
            let v = bb.trunc(a, dst.width);
            bb.write_gpr(dst, v);
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Xchg => {
            if n != 2 {
                return Err(LowerError::new("xchg expects two operands"));
            }
            let w = op_width(&ops[0])?;
            if w == 128 || op_width(&ops[1])? != w {
                return Err(LowerError::new("unsupported xchg width"));
            }
            match (&ops[0], &ops[1]) {
                (Operand::Mem { .. }, Operand::Reg(r)) => {
                    let old = read_op(bb, &ops[0], w)?;
                    let src = bb.read_gpr(*r);
                    write_op(bb, &ops[0], src, w)?;
                    bb.write_gpr(*r, old);
                }
                (Operand::Reg(r), Operand::Mem { .. }) => {
                    let old = read_op(bb, &ops[1], w)?;
                    let src = bb.read_gpr(*r);
                    write_op(bb, &ops[1], src, w)?;
                    bb.write_gpr(*r, old);
                }
                (Operand::Reg(a), Operand::Reg(b)) => {
                    let va = bb.read_gpr(*a);
                    let vb = bb.read_gpr(*b);
                    bb.write_gpr(*a, vb);
                    bb.write_gpr(*b, va);
                }
                _ => return Err(LowerError::new("unsupported xchg operands")),
            }
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Cdqe | Mnemonic::Cwde | Mnemonic::Cbw => {
            let (src_w, dst_r) = match mn {
                Mnemonic::Cdqe => (
                    32u8,
                    RegOp {
                        base: Reg64::Rax,
                        width: 64,
                        lsb: 0,
                    },
                ),
                Mnemonic::Cwde => (
                    16,
                    RegOp {
                        base: Reg64::Rax,
                        width: 32,
                        lsb: 0,
                    },
                ),
                _ => (
                    8,
                    RegOp {
                        base: Reg64::Rax,
                        width: 16,
                        lsb: 0,
                    },
                ),
            };
            let a = bb.read_gpr(RegOp {
                base: Reg64::Rax,
                width: src_w,
                lsb: 0,
            });
            let v = bb.cast(a, dst_r.width, "sext");
            bb.write_gpr(dst_r, v);
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Cqo | Mnemonic::Cdq | Mnemonic::Cwd => {
            let w = match mn {
                Mnemonic::Cqo => 64u8,
                Mnemonic::Cdq => 32,
                _ => 16,
            };
            let a = bb.read_gpr(RegOp {
                base: Reg64::Rax,
                width: w,
                lsb: 0,
            });
            let v = bb.alu_plain("ashr", a, Atom::int((w - 1) as u64, w), w);
            bb.write_gpr(
                RegOp {
                    base: Reg64::Rdx,
                    width: w,
                    lsb: 0,
                },
                v,
            );
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Bswap => {
            let dst = need_reg(&ops[0])?;
            if dst.lsb != 0 || !(dst.width == 32 || dst.width == 64) {
                return Err(LowerError::new("unsupported bswap width"));
            }
            let w = dst.width;
            let x = bb.read_gpr(dst);
            let nbytes = w / 8;
            let mut acc = Atom::int(0, w);
            for i in 0..nbytes {
                let sh = bb.alu_plain("lshr", x.clone(), Atom::int((i as u64) * 8, w), w);
                let byte = bb.alu_plain("and", sh, Atom::int(0xff, w), w);
                let shl = bb.alu_plain("shl", byte, Atom::int(((nbytes - 1 - i) as u64) * 8, w), w);
                acc = bb.alu_plain("or", acc, shl, w);
            }
            bb.write_gpr(dst, acc);
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Bt | Mnemonic::Btr | Mnemonic::Bts | Mnemonic::Btc => {
            if n != 2 {
                return Err(LowerError::new("bt* expects two operands"));
            }
            let dst = match &ops[0] {
                Operand::Reg(r) => *r,
                _ => return Err(LowerError::new("memory bit-test unsupported")),
            };
            if dst.lsb != 0 || !(dst.width == 32 || dst.width == 64) {
                return Err(LowerError::new("unsupported bt* width"));
            }
            let w = dst.width;
            let a = bb.read_gpr(dst);
            let idx = match &ops[1] {
                Operand::Imm(v) => Atom::int((*v as u64) & (w as u64 - 1), w),
                Operand::Reg(_) => {
                    let ridx = read_op(bb, &ops[1], w)?;
                    bb.alu_plain("and", ridx, Atom::int(w as u64 - 1, w), w)
                }
                _ => return Err(LowerError::new("unsupported bt* index")),
            };
            let bit = bb.alu_plain("lshr", a.clone(), idx.clone(), w);
            let bit = bb.alu_plain("and", bit, Atom::int(1, w), w);
            let cf = bb.equal(bit, Atom::int(1, w), w);
            bb.write_flag("CF", Some(cf));
            bb.undef_flags(&["OF", "SF", "AF", "PF"]);
            if mn != Mnemonic::Bt {
                let one = bb.alu_plain("shl", Atom::int(1, w), idx, w);
                let nv = match mn {
                    Mnemonic::Bts => bb.alu_plain("or", a.clone(), one, w),
                    Mnemonic::Btc => bb.alu_plain("xor", a.clone(), one, w),
                    _ => {
                        let inv = bb.alu_plain("xor", one, Atom::int(mask(w), w), w);
                        bb.alu_plain("and", a.clone(), inv, w)
                    }
                };
                bb.write_gpr(dst, nv);
            }
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Bsr | Mnemonic::Bsf => {
            if n != 2 {
                return Err(LowerError::new("bsf/bsr expects two operands"));
            }
            let dst = need_reg(&ops[0])?;
            if dst.lsb != 0 || !(dst.width == 32 || dst.width == 64) {
                return Err(LowerError::new("unsupported bsf/bsr destination"));
            }
            let w = dst.width;
            let src = read_op(bb, &ops[1], w)?;
            let (_, f) = bb.alu_with("or", src.clone(), Atom::int(0, w), w, &["zero"]);
            let is_zero = f.get("zero").cloned().unwrap_or(Atom::bool(false));
            let x = bb.cast(src, 64, "zext");
            let index = if mn == Mnemonic::Bsr {
                let mut x = x;
                for shift in [1u64, 2, 4, 8, 16, 32] {
                    let s = bb.alu_plain("lshr", x.clone(), Atom::int(shift, 64), 64);
                    x = bb.alu_plain("or", x, s, 64);
                }
                let pc = bb.popcount64(x);
                bb.alu_plain("sub", pc, Atom::int(1, 64), 64)
            } else {
                let neg = bb.alu_plain("sub", Atom::int(0, 64), x.clone(), 64);
                let lowest = bb.alu_plain("and", x, neg, 64);
                let dec = bb.alu_plain("sub", lowest, Atom::int(1, 64), 64);
                bb.popcount64(dec)
            };
            let old = bb.read_gpr(dst);
            let idx_w = bb.trunc(index, w);
            let res = bb.select(is_zero.clone(), old, idx_w);
            bb.write_gpr(dst, res);
            bb.write_flag("ZF", Some(is_zero));
            bb.undef_flags(&["CF", "PF", "AF", "SF", "OF"]);
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Adc | Mnemonic::Sbb => {
            if n != 2 {
                return Err(LowerError::new("adc/sbb expects two operands"));
            }
            let w = op_width(&ops[0])?;
            if !matches!(w, 8 | 16 | 32 | 64) {
                return Err(LowerError::new("unsupported carry arithmetic width"));
            }
            let carry = emit_cond(bb, Cond::B);
            let a = read_op(bb, &ops[0], w)?;
            let c = read_op(bb, &ops[1], w)?;
            let (op, cfname) = if mn == Mnemonic::Adc {
                ("add", "carry")
            } else {
                ("sub", "borrow")
            };
            let (mid, f1) = bb.alu_with(op, a, c, w, &[cfname, "aux", "overflow"]);
            let cin = bb.select(carry, Atom::int(1, w), Atom::int(0, w));
            let (res, f2) = bb.alu_with(
                op,
                mid,
                cin,
                w,
                &[cfname, "aux", "overflow", "zero", "sign", "parity"],
            );
            write_op(bb, &ops[0], res, w)?;
            let g = |m: &BTreeMap<&'static str, Atom>, k: &str| {
                m.get(k).cloned().unwrap_or(Atom::bool(false))
            };
            let cf = bb.boolxor(g(&f1, cfname), g(&f2, cfname));
            let af = bb.boolxor(g(&f1, "aux"), g(&f2, "aux"));
            let of = bb.boolxor(g(&f1, "overflow"), g(&f2, "overflow"));
            bb.write_flag("CF", Some(cf));
            bb.write_flag("AF", Some(af));
            bb.write_flag("OF", Some(of));
            bb.write_flag("ZF", f2.get("zero").cloned());
            bb.write_flag("SF", f2.get("sign").cloned());
            bb.write_flag("PF", f2.get("parity").cloned());
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Add
        | Mnemonic::Sub
        | Mnemonic::And
        | Mnemonic::Or
        | Mnemonic::Xor
        | Mnemonic::Cmp
        | Mnemonic::Test => {
            if n != 2 {
                return Err(LowerError::new("binary ALU expects two operands"));
            }
            let w = op_width(&ops[0])?;
            if !matches!(w, 8 | 16 | 32 | 64) {
                return Err(LowerError::new("unsupported integer width"));
            }
            let (alu, arith, write) = match mn {
                Mnemonic::Add => ("add", true, true),
                Mnemonic::Sub => ("sub", true, true),
                Mnemonic::Cmp => ("sub", true, false),
                Mnemonic::And => ("and", false, true),
                Mnemonic::Test => ("and", false, false),
                Mnemonic::Or => ("or", false, true),
                _ => ("xor", false, true),
            };
            let lhs = read_op(bb, &ops[0], w)?;
            let rhs = read_op(bb, &ops[1], w)?;
            let out = if arith {
                bb.alu_arith(alu, lhs, rhs, w)
            } else {
                bb.alu_logic(alu, lhs, rhs, w)
            };
            if write {
                write_op(bb, &ops[0], out, w)?;
            }
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Inc | Mnemonic::Dec => {
            if n != 1 {
                return Err(LowerError::new("inc/dec expects one operand"));
            }
            let w = op_width(&ops[0])?;
            let a = read_op(bb, &ops[0], w)?;
            let alu = if mn == Mnemonic::Inc { "add" } else { "sub" };
            let v = bb.alu_incdec(alu, a, w);
            write_op(bb, &ops[0], v, w)?;
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Not | Mnemonic::Neg => {
            if n != 1 {
                return Err(LowerError::new("not/neg expects one operand"));
            }
            let w = op_width(&ops[0])?;
            let a = read_op(bb, &ops[0], w)?;
            let v = if mn == Mnemonic::Not {
                bb.alu_plain("xor", a, Atom::int(mask(w), w), w)
            } else {
                bb.alu_arith("sub", Atom::int(0, w), a, w)
            };
            write_op(bb, &ops[0], v, w)?;
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Shl | Mnemonic::Sal | Mnemonic::Shr | Mnemonic::Sar => {
            if n != 2 {
                return Err(LowerError::new("shift expects two operands"));
            }
            lower_shift(bb, mn, &ops[0], &ops[1])?;
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Rol | Mnemonic::Ror => {
            if n != 2 {
                return Err(LowerError::new("rotate expects two operands"));
            }
            lower_rotate(bb, mn, &ops[0], &ops[1])?;
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Imul => {
            lower_imul(bb, &ops)?;
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Mul => {
            if n != 1 {
                return Err(LowerError::new("mul expects one operand"));
            }
            let w = op_width(&ops[0])?;
            if !(w == 32 || w == 64) {
                return Err(LowerError::new("unsupported mul width"));
            }
            let lhs = bb.read_gpr(RegOp {
                base: Reg64::Rax,
                width: w,
                lsb: 0,
            });
            let rhs = read_op(bb, &ops[0], w)?;
            let low = bb.mul_low(lhs.clone(), rhs.clone(), w);
            let high = bb.fresh(Ty::Bits(w));
            bb.effects.push(Effect::MulHigh {
                out: high,
                lhs,
                rhs,
            });
            let high_atom = BlockBuilder::atom(high);
            let high_nonzero = bb.equal(high_atom.clone(), Atom::int(0, w), w);
            let overflow = bb.boolnot(high_nonzero);
            bb.write_gpr(
                RegOp {
                    base: Reg64::Rax,
                    width: w,
                    lsb: 0,
                },
                low,
            );
            bb.write_gpr(
                RegOp {
                    base: Reg64::Rdx,
                    width: w,
                    lsb: 0,
                },
                high_atom,
            );
            for f in FLAGS {
                if f == "CF" || f == "OF" {
                    bb.write_flag(f, Some(overflow.clone()));
                } else {
                    bb.write_flag(f, None);
                }
            }
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Div | Mnemonic::Idiv => {
            if n != 1 {
                return Err(LowerError::new("div expects one operand"));
            }
            let w = op_width(&ops[0])?;
            if !matches!(w, 16 | 32 | 64) {
                return Err(LowerError::new("unsupported div width"));
            }
            let source = read_op(bb, &ops[0], w)?;
            let low = bb.read_gpr(RegOp {
                base: Reg64::Rax,
                width: w,
                lsb: 0,
            });
            let high = bb.read_gpr(RegOp {
                base: Reg64::Rdx,
                width: w,
                lsb: 0,
            });
            let signed = mn == Mnemonic::Idiv;
            let q = bb.fresh(Ty::Bits(w));
            bb.effects.push(Effect::Div {
                out: q,
                lhs: low.clone(),
                high: high.clone(),
                rhs: source.clone(),
                signed,
                remainder: false,
            });
            let r = bb.fresh(Ty::Bits(w));
            bb.effects.push(Effect::Div {
                out: r,
                lhs: low,
                high,
                rhs: source,
                signed,
                remainder: true,
            });
            bb.write_gpr(
                RegOp {
                    base: Reg64::Rax,
                    width: w,
                    lsb: 0,
                },
                BlockBuilder::atom(q),
            );
            bb.write_gpr(
                RegOp {
                    base: Reg64::Rdx,
                    width: w,
                    lsb: 0,
                },
                BlockBuilder::atom(r),
            );
            bb.undef_flags(&FLAGS);
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Xadd => {
            if n != 2 {
                return Err(LowerError::new("xadd expects two operands"));
            }
            let (mem, size) = need_mem(&ops[0])?;
            let src = need_reg(&ops[1])?;
            let w = (size as u16 * 8) as u8;
            let old = bb.load(&mem, w)?;
            let sv = bb.read_gpr(src);
            let value = bb.alu_arith("add", old.clone(), sv, w);
            bb.store(&mem, value)?;
            bb.write_gpr(src, old);
            Ok(Flow::Fallthrough)
        }
        Mnemonic::Cmpxchg => {
            if n != 2 {
                return Err(LowerError::new("cmpxchg expects two operands"));
            }
            let (mem, size) = need_mem(&ops[0])?;
            let src = need_reg(&ops[1])?;
            let w = (size as u16 * 8) as u8;
            if !matches!(w, 8 | 16 | 32 | 64) {
                return Err(LowerError::new("unsupported cmpxchg width"));
            }
            let old = bb.load(&mem, w)?;
            let source = bb.read_gpr(src);
            let acc = bb.read_gpr(RegOp {
                base: Reg64::Rax,
                width: w,
                lsb: 0,
            });
            let (_, equal) = bb.alu_arith_zf("sub", acc.clone(), old.clone(), w);
            let stored = bb.select(equal.clone(), source, old.clone());
            bb.store(&mem, stored)?;
            if w == 32 {
                let acc64 = bb.read_gpr(RegOp {
                    base: Reg64::Rax,
                    width: 64,
                    lsb: 0,
                });
                let old64 = bb.cast(old.clone(), 64, "zext");
                let value = bb.select(equal, acc64, old64);
                bb.write_gpr(
                    RegOp {
                        base: Reg64::Rax,
                        width: 64,
                        lsb: 0,
                    },
                    value,
                );
            } else {
                let value = bb.select(equal, acc, old);
                bb.write_gpr(
                    RegOp {
                        base: Reg64::Rax,
                        width: w,
                        lsb: 0,
                    },
                    value,
                );
            }
            Ok(Flow::Fallthrough)
        }
        _ => {
            if let Some((kind, cond)) = cond_from_mnemonic(mn) {
                if kind == CondKind::Set {
                    if n != 1 {
                        return Err(LowerError::new("setcc expects one operand"));
                    }
                    if op_width(&ops[0])? != 8 {
                        return Err(LowerError::new("setcc byte destination required"));
                    }
                    let c = emit_cond(bb, cond);
                    let v = bb.select(c, Atom::int(1, 8), Atom::int(0, 8));
                    write_op(bb, &ops[0], v, 8)?;
                    return Ok(Flow::Fallthrough);
                }
                if kind == CondKind::Cmov {
                    if n != 2 {
                        return Err(LowerError::new("cmovcc expects two operands"));
                    }
                    let dst = need_reg(&ops[0])?;
                    if dst.lsb != 0 || !matches!(dst.width, 16 | 32 | 64) {
                        return Err(LowerError::new("unsupported cmov width"));
                    }
                    let w = dst.width;
                    let src = read_op(bb, &ops[1], w)?;
                    let old = bb.read_gpr(dst);
                    let c = emit_cond(bb, cond);
                    let v = bb.select(c, src, old);
                    bb.write_gpr(dst, v);
                    return Ok(Flow::Fallthrough);
                }
            }
            Err(LowerError::new(format!("instruction unsupported: {mn:?}")))
        }
    }
}

fn lower_shift(
    bb: &mut BlockBuilder,
    mn: Mnemonic,
    dst: &Operand,
    cnt: &Operand,
) -> Result<(), LowerError> {
    let op = match mn {
        Mnemonic::Shl | Mnemonic::Sal => "shl",
        Mnemonic::Shr => "lshr",
        Mnemonic::Sar => "ashr",
        _ => unreachable!(),
    };
    let w = op_width(dst)?;
    if !matches!(w, 8 | 16 | 32 | 64) {
        return Err(LowerError::new("unsupported shift width"));
    }
    if w == 8 || w == 16 {
        let count = match cnt {
            Operand::Imm(v) => (*v as u64 & 0x1f) as u32,
            _ => return Err(LowerError::new("only immediate 8/16-bit shifts supported")),
        };
        let a = read_op(bb, dst, w)?;
        if count == 0 {
            write_op(bb, dst, a, w)?;
            return Ok(());
        }
        let a32 = bb.cast(a, 32, if op == "ashr" { "sext" } else { "zext" });
        let val32 = bb.alu_plain(op, a32.clone(), Atom::int(count as u64, 32), 32);
        let value = bb.trunc(val32.clone(), w);
        let (_, f) = bb.alu_with(
            "and",
            value.clone(),
            Atom::int(mask(w), w),
            w,
            &["zero", "parity"],
        );
        let sign = bb.bit(val32.clone(), Atom::int((w - 1) as u64, 32), 32);
        bb.write_flag("ZF", f.get("zero").cloned());
        bb.write_flag("SF", Some(sign.clone()));
        bb.write_flag("PF", f.get("parity").cloned());
        bb.write_flag("AF", None);
        if count <= w as u32 {
            let cidx = if op == "shl" {
                w as u32 - count
            } else {
                count - 1
            };
            let carry = bb.bit(val32.clone(), Atom::int(cidx as u64, 32), 32);
            bb.write_flag("CF", Some(carry.clone()));
            if count == 1 {
                let ov = if op == "shl" {
                    bb.boolxor(sign.clone(), carry.clone())
                } else if op == "lshr" {
                    bb.bit(val32.clone(), Atom::int((w - 1) as u64, 32), 32)
                } else {
                    Atom::bool(false)
                };
                bb.write_flag("OF", Some(ov));
            } else {
                bb.write_flag("OF", None);
            }
        } else {
            bb.write_flag("CF", None);
            bb.write_flag("OF", None);
        }
        write_op(bb, dst, value, w)?;
        return Ok(());
    }
    let a = read_op(bb, dst, w)?;
    let (known, masked) = match cnt {
        Operand::Imm(v) => {
            let c = (*v as u64) & (w as u64 - 1);
            (Some(c), Atom::int(c, w))
        }
        Operand::Reg(r) => {
            if r.base != Reg64::Rcx || r.width != 8 || r.lsb != 0 {
                return Err(LowerError::new("unsupported variable shift count"));
            }
            let raw = bb.read_gpr(*r);
            let z = bb.cast(raw, w, "zext");
            let m = bb.alu_plain("and", z, Atom::int(w as u64 - 1, w), w);
            (None, m)
        }
        _ => return Err(LowerError::new("unsupported shift count")),
    };
    if let Some(c) = known {
        if c == 0 {
            write_op(bb, dst, a, w)?;
            return Ok(());
        }
    }
    let value = bb.alu_plain(op, a.clone(), masked.clone(), w);
    let distance = if op == "shl" {
        bb.alu_plain("sub", Atom::int(w as u64, w), masked.clone(), w)
    } else {
        bb.alu_plain("sub", masked.clone(), Atom::int(1, w), w)
    };
    let sign = bb.bit(value.clone(), Atom::int((w - 1) as u64, w), w);
    let carry = bb.bit(a.clone(), distance, w);
    let overflow = match op {
        "shl" => bb.boolxor(sign.clone(), carry.clone()),
        "lshr" => bb.bit(a.clone(), Atom::int((w - 1) as u64, w), w),
        _ => Atom::bool(false),
    };
    let (_, zf) = bb.alu_with("xor", value.clone(), Atom::int(0, w), w, &["zero"]);
    let pf = bb.parity_of(value.clone(), w);
    bb.write_flag("CF", Some(carry));
    bb.write_flag("SF", Some(sign));
    bb.write_flag("PF", Some(pf));
    bb.write_flag("ZF", zf.get("zero").cloned());
    bb.write_flag("AF", None);
    match known {
        Some(1) => bb.write_flag("OF", Some(overflow)),
        Some(_) => bb.write_flag("OF", None),
        None => {
            let one = bb.equal(masked.clone(), Atom::int(1, w), w);
            bb.write_flag_select("OF", one, Some(overflow), None);
        }
    }
    write_op(bb, dst, value, w)?;
    Ok(())
}

fn lower_rotate(
    bb: &mut BlockBuilder,
    mn: Mnemonic,
    dst: &Operand,
    cnt: &Operand,
) -> Result<(), LowerError> {
    let dst_r = need_reg(dst)?;
    if dst_r.lsb != 0 || !matches!(dst_r.width, 8 | 16 | 32 | 64) {
        return Err(LowerError::new("unsupported rotate width"));
    }
    let w = dst_r.width;
    let count = match cnt {
        Operand::Imm(v) => (*v as u64) & (w as u64 - 1),
        _ => return Err(LowerError::new("only immediate rotate supported")),
    };
    let a = bb.read_gpr(dst_r);
    if count == 0 {
        bb.write_gpr(dst_r, a);
        return Ok(());
    }
    let sw = if w == 8 || w == 16 { 32 } else { w };
    let ax = if sw != w { bb.cast(a, 32, "zext") } else { a };
    let (lo, hi) = if mn == Mnemonic::Ror {
        (
            bb.alu_plain("lshr", ax.clone(), Atom::int(count, sw), sw),
            bb.alu_plain("shl", ax.clone(), Atom::int((w as u64) - count, sw), sw),
        )
    } else {
        (
            bb.alu_plain("shl", ax.clone(), Atom::int(count, sw), sw),
            bb.alu_plain("lshr", ax.clone(), Atom::int((w as u64) - count, sw), sw),
        )
    };
    let vsw = bb.alu_plain("or", lo, hi, sw);
    let value = if sw != w { bb.trunc(vsw, w) } else { vsw };
    bb.write_gpr(dst_r, value);
    bb.write_flag("CF", None);
    bb.write_flag("OF", None);
    Ok(())
}

fn lower_imul(bb: &mut BlockBuilder, ops: &[Operand]) -> Result<(), LowerError> {
    if ops.len() == 1 {
        let w = op_width(&ops[0])?;
        if !(w == 32 || w == 64) {
            return Err(LowerError::new("unsupported one-operand imul"));
        }
        let lhs = bb.read_gpr(RegOp {
            base: Reg64::Rax,
            width: w,
            lsb: 0,
        });
        let rhs = read_op(bb, &ops[0], w)?;
        let low = bb.mul_low(lhs.clone(), rhs.clone(), w);
        let uhigh = bb.fresh(Ty::Bits(w));
        bb.effects.push(Effect::MulHigh {
            out: uhigh,
            lhs: lhs.clone(),
            rhs: rhs.clone(),
        });
        let uhigh = BlockBuilder::atom(uhigh);
        let s_lhs = bb.alu_plain("ashr", lhs.clone(), Atom::int((w - 1) as u64, w), w);
        let s_rhs = bb.alu_plain("ashr", rhs.clone(), Atom::int((w - 1) as u64, w), w);
        let adj1 = bb.alu_plain("and", s_lhs, rhs.clone(), w);
        let adj2 = bb.alu_plain("and", s_rhs, lhs.clone(), w);
        let t = bb.alu_plain("sub", uhigh, adj1, w);
        let shigh = bb.alu_plain("sub", t, adj2, w);
        let sign_ext = bb.alu_plain("ashr", low.clone(), Atom::int((w - 1) as u64, w), w);
        let not_equal = bb.equal(shigh.clone(), sign_ext, w);
        let overflow = bb.boolnot(not_equal);
        bb.write_gpr(
            RegOp {
                base: Reg64::Rax,
                width: w,
                lsb: 0,
            },
            low,
        );
        bb.write_gpr(
            RegOp {
                base: Reg64::Rdx,
                width: w,
                lsb: 0,
            },
            shigh,
        );
        for f in FLAGS {
            if f == "CF" || f == "OF" {
                bb.write_flag(f, Some(overflow.clone()));
            } else {
                bb.write_flag(f, None);
            }
        }
        return Ok(());
    }
    if ops.len() != 2 && ops.len() != 3 {
        return Err(LowerError::new("unsupported imul operand count"));
    }
    let dst = need_reg(&ops[0])?;
    if dst.lsb != 0 {
        return Err(LowerError::new("unsupported imul destination"));
    }
    let w = dst.width;
    let a = read_op(bb, if ops.len() == 2 { &ops[0] } else { &ops[1] }, w)?;
    let c = read_op(bb, &ops[ops.len() - 1], w)?;
    let v = bb.mul_low(a, c, w);
    bb.write_gpr(dst, v);
    bb.undef_flags(&FLAGS);
    Ok(())
}

fn fp_src(bb: &mut BlockBuilder, op: &Operand, is_f64: bool) -> Result<VValue, LowerError> {
    match op {
        Operand::Xmm(x) => Ok(bb.vread(*x)),
        Operand::Mem { addr, size } => {
            let need = if is_f64 { 8 } else { 4 };
            if *size != need {
                return Err(LowerError::new("scalar FP memory width mismatch"));
            }
            bb.vload(addr, need, 1)
        }
        _ => Err(LowerError::new("expected XMM or memory FP source")),
    }
}

fn lower_scalar_fp(
    bb: &mut BlockBuilder,
    mn: Mnemonic,
    ops: &[Operand],
    insn: &Instruction,
) -> Result<Option<Flow>, LowerError> {
    use Mnemonic::*;
    let n = ops.len();
    match mn {
        Movsd | Movss => {
            // String MOVSD has no operands; only the SSE forms are admitted.
            if n != 2 {
                return Ok(None);
            }
            let is_f64 = mn == Movsd;
            let bytes = if is_f64 { 8u8 } else { 4 };
            match (&ops[0], &ops[1]) {
                (Operand::Mem { addr, size }, _) => {
                    if *size != bytes {
                        return Err(LowerError::new("invalid scalar vector store width"));
                    }
                    let src = need_xmm(&ops[1])?;
                    let v = bb.vread(src);
                    let a = bb.emit_addr(addr)?;
                    if is_f64 {
                        bb.effects.push(Effect::VStoreQ { addr: a, src: v });
                    } else {
                        bb.effects.push(Effect::VStoreD { addr: a, src: v });
                    }
                    Ok(Some(Flow::Fallthrough))
                }
                (Operand::Xmm(dst), Operand::Mem { addr, size }) => {
                    if *size != bytes {
                        return Err(LowerError::new("invalid scalar vector load width"));
                    }
                    let v = bb.vload(addr, bytes, 1)?;
                    bb.vwrite(*dst, v);
                    Ok(Some(Flow::Fallthrough))
                }
                (Operand::Xmm(dst), Operand::Xmm(src)) => {
                    let out = bb.vfresh();
                    let dv = bb.vread(*dst);
                    let sv = bb.vread(*src);
                    if is_f64 {
                        bb.effects.push(Effect::VMovSD {
                            out,
                            dst: dv,
                            src: sv,
                        });
                    } else {
                        bb.effects.push(Effect::VMovSS {
                            out,
                            dst: dv,
                            src: sv,
                        });
                    }
                    bb.vwrite(*dst, out);
                    Ok(Some(Flow::Fallthrough))
                }
                _ => Err(LowerError::new("unsupported scalar FP move operands")),
            }
        }
        Addsd | Subsd | Mulsd | Divsd | Minsd | Maxsd | Addss | Subss | Mulss | Divss | Minss
        | Maxss => {
            if n != 2 {
                return Err(LowerError::new("scalar FP binary expects two operands"));
            }
            let is_f64 = matches!(mn, Addsd | Subsd | Mulsd | Divsd | Minsd | Maxsd);
            let fop = match mn {
                Addsd | Addss => "add",
                Subsd | Subss => "sub",
                Mulsd | Mulss => "mul",
                Divsd | Divss => "div",
                Minsd | Minss => "min",
                _ => "max",
            };
            let dst = need_xmm(&ops[0])?;
            let lhs = bb.vread(dst);
            let rhs = fp_src(bb, &ops[1], is_f64)?;
            let out = bb.vfresh();
            if is_f64 {
                bb.effects.push(Effect::VF64Bin {
                    out,
                    fop: fop.into(),
                    lhs,
                    rhs,
                });
            } else {
                bb.effects.push(Effect::VF32Bin {
                    out,
                    fop: fop.into(),
                    lhs,
                    rhs,
                });
            }
            bb.vwrite(dst, out);
            Ok(Some(Flow::Fallthrough))
        }
        Sqrtsd | Sqrtss => {
            if n != 2 {
                return Err(LowerError::new("sqrt expects two operands"));
            }
            let is_f64 = mn == Sqrtsd;
            let dst = need_xmm(&ops[0])?;
            let dv = bb.vread(dst);
            let sv = fp_src(bb, &ops[1], is_f64)?;
            let out = bb.vfresh();
            if is_f64 {
                bb.effects.push(Effect::VF64Sqrt {
                    out,
                    dst: dv,
                    src: sv,
                });
            } else {
                bb.effects.push(Effect::VF32Sqrt {
                    out,
                    dst: dv,
                    src: sv,
                });
            }
            bb.vwrite(dst, out);
            Ok(Some(Flow::Fallthrough))
        }
        Ucomisd | Comisd | Ucomiss | Comiss => {
            if n != 2 {
                return Err(LowerError::new("FP compare expects two operands"));
            }
            let is_f64 = mn == Ucomisd || mn == Comisd;
            let lhs = match &ops[0] {
                Operand::Xmm(x) => bb.vread(*x),
                _ => return Err(LowerError::new("expected XMM lhs")),
            };
            let rhs = fp_src(bb, &ops[1], is_f64)?;
            let zf = bb.fresh(Ty::Bool);
            let pf = bb.fresh(Ty::Bool);
            let cf = bb.fresh(Ty::Bool);
            if is_f64 {
                bb.effects.push(Effect::VF64Cmp {
                    zf,
                    pf,
                    cf,
                    lhs,
                    rhs,
                });
            } else {
                bb.effects.push(Effect::VF32Cmp {
                    zf,
                    pf,
                    cf,
                    lhs,
                    rhs,
                });
            }
            bb.write_flag("ZF", Some(BlockBuilder::atom(zf)));
            bb.write_flag("PF", Some(BlockBuilder::atom(pf)));
            bb.write_flag("CF", Some(BlockBuilder::atom(cf)));
            bb.write_flag("OF", Some(Atom::bool(false)));
            bb.write_flag("SF", Some(Atom::bool(false)));
            bb.write_flag("AF", Some(Atom::bool(false)));
            Ok(Some(Flow::Fallthrough))
        }
        Cvtsi2sd | Cvtsi2ss => {
            if n != 2 {
                return Err(LowerError::new("cvtsi2s* expects two operands"));
            }
            let is_f64 = mn == Cvtsi2sd;
            let dst = need_xmm(&ops[0])?;
            let dv = bb.vread(dst);
            let sw = src_width(&ops[1])?;
            if !(sw == 32 || sw == 64) {
                return Err(LowerError::new("unsupported cvtsi2s* width"));
            }
            let sval = read_op(bb, &ops[1], sw)?;
            let out = bb.vfresh();
            if is_f64 {
                bb.effects.push(Effect::VF64FromInt {
                    out,
                    dst: dv,
                    src: sval,
                });
            } else {
                bb.effects.push(Effect::VF32FromInt {
                    out,
                    dst: dv,
                    src: sval,
                });
            }
            bb.vwrite(dst, out);
            Ok(Some(Flow::Fallthrough))
        }
        Cvttsd2si | Cvtsd2si | Cvttss2si | Cvtss2si => {
            if n != 2 {
                return Err(LowerError::new("cvt*2si expects two operands"));
            }
            let is_f64 = mn == Cvttsd2si || mn == Cvtsd2si;
            let trunc = mn == Cvttsd2si || mn == Cvttss2si;
            let dst = need_reg(&ops[0])?;
            if dst.lsb != 0 || !(dst.width == 32 || dst.width == 64) {
                return Err(LowerError::new("unsupported cvt*2si destination width"));
            }
            let sval = fp_src(bb, &ops[1], is_f64)?;
            let out = bb.fresh(Ty::Bits(dst.width));
            if is_f64 {
                bb.effects.push(Effect::VF64ToInt {
                    out,
                    src: sval,
                    trunc,
                });
            } else {
                bb.effects.push(Effect::VF32ToInt {
                    out,
                    src: sval,
                    trunc,
                });
            }
            bb.write_gpr(dst, BlockBuilder::atom(out));
            Ok(Some(Flow::Fallthrough))
        }
        Cvtsd2ss | Cvtss2sd => {
            if n != 2 {
                return Err(LowerError::new("cvt sd/ss expects two operands"));
            }
            let dst = need_xmm(&ops[0])?;
            let dv = bb.vread(dst);
            let is_f64_src = mn == Cvtsd2ss;
            let sv = fp_src(bb, &ops[1], is_f64_src)?;
            let out = bb.vfresh();
            if is_f64_src {
                bb.effects.push(Effect::VF64ToF32 {
                    out,
                    dst: dv,
                    src: sv,
                });
            } else {
                bb.effects.push(Effect::VF32ToF64 {
                    out,
                    dst: dv,
                    src: sv,
                });
            }
            bb.vwrite(dst, out);
            Ok(Some(Flow::Fallthrough))
        }
        Cmpsd => {
            if n != 3 {
                return Err(LowerError::new("cmpsd expects three operands"));
            }
            let dst = need_xmm(&ops[0])?;
            let dv = bb.vread(dst);
            let sv = fp_src(bb, &ops[1], true)?;
            let pred = (need_imm(&ops[2])? & 7) as u8;
            let out = bb.vfresh();
            bb.effects.push(Effect::VF64CmpMask {
                out,
                dst: dv,
                src: sv,
                imm8: pred,
            });
            bb.vwrite(dst, out);
            Ok(Some(Flow::Fallthrough))
        }
        Roundsd => {
            if n != 3 {
                return Err(LowerError::new("roundsd expects three operands"));
            }
            let dst = need_xmm(&ops[0])?;
            let dv = bb.vread(dst);
            let sv = fp_src(bb, &ops[1], true)?;
            let mode = (need_imm(&ops[2])? & 3) as u8;
            let out = bb.vfresh();
            bb.effects.push(Effect::VF64Round {
                out,
                dst: dv,
                src: sv,
                mode,
            });
            bb.vwrite(dst, out);
            Ok(Some(Flow::Fallthrough))
        }
        _ => {
            let _ = insn;
            Ok(None)
        }
    }
}

fn vread_vec(bb: &mut BlockBuilder, op: &Operand) -> Result<VValue, LowerError> {
    match op {
        Operand::Xmm(x) => Ok(bb.vread(*x)),
        Operand::Mem { addr, size } => {
            if *size != 16 {
                return Err(LowerError::new("vector operand requires 16-byte memory"));
            }
            bb.vload(addr, 16, 1)
        }
        _ => Err(LowerError::new("expected XMM or memory vector source")),
    }
}

fn lower_vector(
    bb: &mut BlockBuilder,
    mn: Mnemonic,
    ops: &[Operand],
) -> Result<Option<Flow>, LowerError> {
    use Mnemonic::*;
    let n = ops.len();
    match mn {
        Movd | Movq => {
            if n != 2 {
                return Err(LowerError::new("movd/movq expects two operands"));
            }
            let w = if mn == Movd { 32u8 } else { 64 };
            match (&ops[0], &ops[1]) {
                (Operand::Mem { addr, size }, Operand::Xmm(src)) => {
                    if (*size as u16) * 8 != w as u16 {
                        return Err(LowerError::new("invalid scalar vector store width"));
                    }
                    let v = bb.vread(*src);
                    let a = bb.emit_addr(addr)?;
                    if w == 32 {
                        bb.effects.push(Effect::VStoreD { addr: a, src: v });
                    } else {
                        bb.effects.push(Effect::VStoreQ { addr: a, src: v });
                    }
                    Ok(Some(Flow::Fallthrough))
                }
                (Operand::Reg(dst), Operand::Xmm(src)) => {
                    if dst.width != w || dst.lsb != 0 {
                        return Err(LowerError::new("invalid scalar vector destination width"));
                    }
                    let sv = bb.vread(*src);
                    let out = bb.fresh(Ty::Bits(w));
                    bb.effects.push(Effect::VExtractD { out, src: sv });
                    bb.write_gpr(*dst, BlockBuilder::atom(out));
                    Ok(Some(Flow::Fallthrough))
                }
                (Operand::Xmm(dst), src_op) => {
                    let scalar = match src_op {
                        Operand::Xmm(src) => {
                            let sv = bb.vread(*src);
                            let out = bb.fresh(Ty::Bits(w));
                            bb.effects.push(Effect::VExtractD { out, src: sv });
                            BlockBuilder::atom(out)
                        }
                        Operand::Reg(_) => read_op(bb, src_op, w)?,
                        Operand::Mem { addr, size } => {
                            if *size as u16 * 8 != w as u16 {
                                return Err(LowerError::new("invalid scalar vector source width"));
                            }
                            if w == 64 {
                                let v = bb.vload(addr, 8, 1)?;
                                bb.vwrite(*dst, v);
                                return Ok(Some(Flow::Fallthrough));
                            }
                            bb.load(addr, w)?
                        }
                        _ => return Err(LowerError::new("unsupported movd/movq source")),
                    };
                    let out = bb.vfresh();
                    bb.effects.push(Effect::VMovD { out, src: scalar });
                    bb.vwrite(*dst, out);
                    Ok(Some(Flow::Fallthrough))
                }
                _ => Err(LowerError::new("unsupported movd/movq operands")),
            }
        }
        Pmuludq | Punpckldq | Pcmpgtd | Pandn => {
            if n != 2 {
                return Err(LowerError::new("vector op expects two operands"));
            }
            let dst = need_xmm(&ops[0])?;
            let a = bb.vread(dst);
            let c = vread_vec(bb, &ops[1])?;
            let out = bb.vfresh();
            match mn {
                Pmuludq => bb.effects.push(Effect::VMulUDQ {
                    out,
                    lhs: a,
                    rhs: c,
                }),
                Punpckldq => bb.effects.push(Effect::VUnpackLo32 {
                    out,
                    lhs: a,
                    rhs: c,
                }),
                Pcmpgtd => bb.effects.push(Effect::VCmpGt32 {
                    out,
                    lhs: a,
                    rhs: c,
                }),
                _ => bb.effects.push(Effect::VPandN {
                    out,
                    lhs: a,
                    rhs: c,
                }),
            }
            bb.vwrite(dst, out);
            Ok(Some(Flow::Fallthrough))
        }
        Pcmpeqd => {
            if n != 2 {
                return Err(LowerError::new("pcmpeqd expects two operands"));
            }
            let dst = need_xmm(&ops[0])?;
            if matches!(ops[1], Operand::Xmm(x) if x == dst) {
                let v = bb.vconst([0xff; 16]);
                bb.vwrite(dst, v);
                Ok(Some(Flow::Fallthrough))
            } else {
                Err(LowerError::new("non-idiom pcmpeqd"))
            }
        }
        Pxor | Xorps | Xorpd => {
            if n != 2 {
                return Err(LowerError::new("vector xor expects two operands"));
            }
            let dst = need_xmm(&ops[0])?;
            let out = if matches!(ops[1], Operand::Xmm(x) if x == dst) {
                bb.vconst([0u8; 16])
            } else {
                let a = bb.vread(dst);
                let c = vread_vec(bb, &ops[1])?;
                let out = bb.vfresh();
                bb.effects.push(Effect::VXor {
                    out,
                    lhs: a,
                    rhs: c,
                });
                out
            };
            bb.vwrite(dst, out);
            Ok(Some(Flow::Fallthrough))
        }
        Pand | Andps | Andpd | Por | Orps | Orpd | Andnps | Andnpd => {
            if n != 2 {
                return Err(LowerError::new("vector logic expects two operands"));
            }
            let dst = need_xmm(&ops[0])?;
            let a = bb.vread(dst);
            let c = vread_vec(bb, &ops[1])?;
            let out = bb.vfresh();
            match mn {
                Pand | Andps | Andpd => bb.effects.push(Effect::VAnd {
                    out,
                    lhs: a,
                    rhs: c,
                }),
                Por | Orps | Orpd => bb.effects.push(Effect::VOr {
                    out,
                    lhs: a,
                    rhs: c,
                }),
                _ => bb.effects.push(Effect::VPandN {
                    out,
                    lhs: a,
                    rhs: c,
                }),
            }
            bb.vwrite(dst, out);
            Ok(Some(Flow::Fallthrough))
        }
        Punpcklbw | Punpcklwd | Punpcklqdq | Unpcklpd | Pcmpeqb | Paddd | Pminub | Pminsw
        | Addpd | Mulpd | Subpd => {
            if n != 2 {
                return Err(LowerError::new("packed vector op expects two operands"));
            }
            let dst = need_xmm(&ops[0])?;
            let a = bb.vread(dst);
            let c = vread_vec(bb, &ops[1])?;
            let out = bb.vfresh();
            match mn {
                Punpcklbw => bb.effects.push(Effect::VUnpackLo8 {
                    out,
                    lhs: a,
                    rhs: c,
                }),
                Punpcklwd => bb.effects.push(Effect::VUnpackLo16 {
                    out,
                    lhs: a,
                    rhs: c,
                }),
                Punpcklqdq | Unpcklpd => bb.effects.push(Effect::VUnpackLo64 {
                    out,
                    lhs: a,
                    rhs: c,
                }),
                Pcmpeqb => bb.effects.push(Effect::VPcmpeqB {
                    out,
                    lhs: a,
                    rhs: c,
                }),
                Paddd => bb.effects.push(Effect::VPaddD {
                    out,
                    lhs: a,
                    rhs: c,
                }),
                Pminub => bb.effects.push(Effect::VPminUB {
                    out,
                    lhs: a,
                    rhs: c,
                }),
                Pminsw => bb.effects.push(Effect::VPminSW {
                    out,
                    lhs: a,
                    rhs: c,
                }),
                Addpd => bb.effects.push(Effect::VAddPD {
                    out,
                    lhs: a,
                    rhs: c,
                }),
                Mulpd => bb.effects.push(Effect::VMulPD {
                    out,
                    lhs: a,
                    rhs: c,
                }),
                _ => bb.effects.push(Effect::VSubPD {
                    out,
                    lhs: a,
                    rhs: c,
                }),
            }
            bb.vwrite(dst, out);
            Ok(Some(Flow::Fallthrough))
        }
        Pslld | Psrad | Psrld => {
            if n != 2 {
                return Err(LowerError::new("packed shift expects two operands"));
            }
            let dst = need_xmm(&ops[0])?;
            let src = bb.vread(dst);
            let imm = (need_imm(&ops[1])? & 0xff) as u8;
            let out = bb.vfresh();
            match mn {
                Pslld => bb.effects.push(Effect::VPsllDImm {
                    out,
                    src,
                    imm8: imm,
                }),
                Psrad => bb.effects.push(Effect::VPsraDImm {
                    out,
                    src,
                    imm8: imm,
                }),
                _ => bb.effects.push(Effect::VPsrlDImm {
                    out,
                    src,
                    imm8: imm,
                }),
            }
            bb.vwrite(dst, out);
            Ok(Some(Flow::Fallthrough))
        }
        Pmovmskb => {
            if n != 2 {
                return Err(LowerError::new("pmovmskb expects two operands"));
            }
            let dst = need_reg(&ops[0])?;
            if dst.lsb != 0 || !(dst.width == 32 || dst.width == 64) {
                return Err(LowerError::new(
                    "pmovmskb requires 32/64-bit GPR destination",
                ));
            }
            let src = match &ops[1] {
                Operand::Xmm(x) => bb.vread(*x),
                _ => return Err(LowerError::new("pmovmskb requires XMM source")),
            };
            let out = bb.fresh(Ty::Bits(dst.width));
            bb.effects.push(Effect::VPmovmskb { out, src });
            bb.write_gpr(dst, BlockBuilder::atom(out));
            Ok(Some(Flow::Fallthrough))
        }
        Pextrw => {
            if n != 3 {
                return Err(LowerError::new("pextrw expects three operands"));
            }
            let dst = need_reg(&ops[0])?;
            if dst.lsb != 0 || !(dst.width == 32 || dst.width == 64) {
                return Err(LowerError::new("pextrw requires 32/64-bit GPR destination"));
            }
            let src = match &ops[1] {
                Operand::Xmm(x) => bb.vread(*x),
                _ => return Err(LowerError::new("pextrw requires XMM source")),
            };
            let imm = (need_imm(&ops[2])? & 7) as u8;
            let out = bb.fresh(Ty::Bits(dst.width));
            bb.effects.push(Effect::VPextrW {
                out,
                src,
                imm8: imm,
            });
            bb.write_gpr(dst, BlockBuilder::atom(out));
            Ok(Some(Flow::Fallthrough))
        }
        Pshuflw | Pshufd => {
            if n != 3 {
                return Err(LowerError::new("vector shuffle expects three operands"));
            }
            let dst = need_xmm(&ops[0])?;
            let src = match &ops[1] {
                Operand::Xmm(x) => bb.vread(*x),
                _ => return Err(LowerError::new("vector shuffle requires XMM source")),
            };
            let imm = (need_imm(&ops[2])? & 0xff) as u8;
            let out = bb.vfresh();
            if mn == Pshuflw {
                bb.effects.push(Effect::VShuffleLo16 {
                    out,
                    src,
                    imm8: imm,
                });
            } else {
                bb.effects.push(Effect::VShuffle32 {
                    out,
                    src,
                    imm8: imm,
                });
            }
            bb.vwrite(dst, out);
            Ok(Some(Flow::Fallthrough))
        }
        Movdqu | Movdqa | Movups | Movaps | Movupd | Movapd => {
            if n != 2 {
                return Err(LowerError::new("vector move expects two operands"));
            }
            let alignment = if matches!(mn, Movdqa | Movaps | Movapd) {
                16
            } else {
                1
            };
            match (&ops[0], &ops[1]) {
                (Operand::Mem { addr, size }, Operand::Xmm(src)) => {
                    if *size != 16 {
                        return Err(LowerError::new("vector store requires 16-byte memory"));
                    }
                    let v = bb.vread(*src);
                    let a = bb.emit_addr(addr)?;
                    bb.effects.push(Effect::VStore {
                        addr: a,
                        src: v,
                        alignment,
                    });
                    Ok(Some(Flow::Fallthrough))
                }
                (Operand::Xmm(dst), Operand::Xmm(src)) => {
                    let v = bb.vread(*src);
                    bb.vwrite(*dst, v);
                    Ok(Some(Flow::Fallthrough))
                }
                (Operand::Xmm(dst), Operand::Mem { addr, size }) => {
                    if *size != 16 {
                        return Err(LowerError::new("vector load requires 16-byte memory"));
                    }
                    let v = bb.vload(addr, 16, alignment)?;
                    bb.vwrite(*dst, v);
                    Ok(Some(Flow::Fallthrough))
                }
                _ => Err(LowerError::new("unsupported vector move operands")),
            }
        }
        _ => Ok(None),
    }
}

fn reg_by_name(name: &str) -> Reg64 {
    match name {
        "rax" => Reg64::Rax,
        "rcx" => Reg64::Rcx,
        "rdx" => Reg64::Rdx,
        "rbx" => Reg64::Rbx,
        "rsp" => Reg64::Rsp,
        "rbp" => Reg64::Rbp,
        "rsi" => Reg64::Rsi,
        "rdi" => Reg64::Rdi,
        "r8" => Reg64::R8,
        "r9" => Reg64::R9,
        "r10" => Reg64::R10,
        "r11" => Reg64::R11,
        "r12" => Reg64::R12,
        "r13" => Reg64::R13,
        "r14" => Reg64::R14,
        _ => Reg64::R15,
    }
}

/// Linux x86-64 syscall number -> (modeled service name, argument registers).
/// Mirrors the admitted Python lifter service table; unlisted numbers stay unresolved.
fn syscall_service(
    number: u64,
    linux_runtime: bool,
    bb: &BlockBuilder,
) -> Option<(&'static str, &'static [&'static str])> {
    if !linux_runtime {
        return match number {
            1 => Some(("write", &["rdi", "rsi", "rdx"])),
            60 => Some(("exit", &["rdi"])),
            _ => None,
        };
    }
    Some(match number {
        0 => ("read", &["rdi", "rsi", "rdx"]),
        1 => ("write", &["rdi", "rsi", "rdx"]),
        2 => ("open_denied", &["rdi", "rsi", "rdx"]),
        3 => ("close", &["rdi"]),
        5 => ("fstat", &["rdi", "rsi"]),
        7 => ("poll_stdio", &["rdi", "rsi", "rdx"]),
        8 => ("lseek", &["rdi", "rsi", "rdx"]),
        9 => ("mmap_anon", &["rdi", "rsi", "rdx", "r10", "r8", "r9"]),
        11 => ("munmap", &["rdi", "rsi"]),
        12 => ("brk", &["rdi"]),
        13 => ("rt_sigaction", &["rdi", "rsi", "rdx", "r10"]),
        14 => ("rt_sigprocmask", &["rdi", "rsi", "rdx", "r10"]),
        16 => ("ioctl_nontty", &["rdi", "rsi", "rdx"]),
        19 => ("readv", &["rdi", "rsi", "rdx"]),
        20 => ("writev_stdio", &["rdi", "rsi", "rdx"]),
        39 => ("getpid", &[]),
        60 | 231 => ("exit", &["rdi"]),
        158 => ("arch_prctl", &["rdi", "rsi"]),
        202 => {
            let service = if matches!(bb.const_of(Reg64::Rsi), Some(1 | 129)) {
                "futex_wake_private"
            } else {
                "futex_wait_private"
            };
            (service, &["rdi", "rsi", "rdx"])
        }
        204 => ("sched_getaffinity", &["rdi", "rsi", "rdx"]),
        218 => ("set_tid_address", &["rdi"]),
        228 => ("clock_gettime", &["rdi", "rsi"]),
        257 => ("openat", &["rdi", "rsi", "rdx", "r10"]),
        _ => return None,
    })
}

pub(crate) fn all_vreg_decls() -> Vec<VRegDecl> {
    (0..16)
        .map(|i| VRegDecl {
            name: xmm_name(i as u8),
        })
        .collect()
}
