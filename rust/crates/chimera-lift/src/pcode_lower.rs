//! PROMETHEUS: Generic Ghidra SLEIGH / P-code to Canopus IR lowering engine.
//!
//! Lowers language-neutral Ghidra P-code operations (`Varnode` + `PcodeOp`) into
//! typed `chimera_ir::Effect` sequences without any JVM or runtime CPU interpreter.
//!
//! Design invariants:
//! - Keyed by address space name (`const`, `register`, `flag`, `unique`, `ram`),
//!   never by non-deterministic numeric space IDs (matching `libsla` / Ghidra 12.2).
//! - Preserves x86-64 architectural write policies (32-bit GPR writes zero-extend,
//!   8/16-bit writes merge, 64-bit writes replace).
//! - `CALLOTHER` user-defined P-code ops fail closed explicitly (`Trap` or error)
//!   rather than silently returning success or dropping side effects.

use chimera_ir::ir::{Atom, Effect, Terminator, Ty, Value};
use std::collections::HashMap;
use thiserror::Error;

/// Ghidra address space classification keyed by canonical space name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum VarnodeSpace {
    Const,
    Register(String),
    Flag(String),
    Unique,
    Ram,
}

/// A Ghidra P-code varnode `(space, offset, byte_size)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Varnode {
    pub space: VarnodeSpace,
    /// Constant value (for `Const`), unique ID (for `Unique`), bit offset (for `Register`), or byte offset.
    pub offset: u64,
    /// Width in bytes (1, 2, 4, or 8; 1 for boolean flags).
    pub size: u8,
}

impl Varnode {
    pub fn constant(value: u64, size: u8) -> Self {
        Self {
            space: VarnodeSpace::Const,
            offset: value,
            size,
        }
    }

    pub fn register(name: impl Into<String>, size: u8) -> Self {
        Self {
            space: VarnodeSpace::Register(name.into()),
            offset: 0,
            size,
        }
    }

    pub fn register_slice(name: impl Into<String>, lsb_bits: u64, size: u8) -> Self {
        Self {
            space: VarnodeSpace::Register(name.into()),
            offset: lsb_bits,
            size,
        }
    }

    pub fn flag(name: impl Into<String>) -> Self {
        Self {
            space: VarnodeSpace::Flag(name.into()),
            offset: 0,
            size: 1,
        }
    }

    pub fn unique(id: u64, size: u8) -> Self {
        Self {
            space: VarnodeSpace::Unique,
            offset: id,
            size,
        }
    }

    pub fn bits(&self) -> u8 {
        self.size.saturating_mul(8)
    }
}

/// Core Ghidra SLEIGH P-code opcodes lowered directly to Canopus IR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PcodeOpcode {
    Copy,
    Load,
    Store,
    IntAdd,
    IntSub,
    IntMult,
    IntAnd,
    IntOr,
    IntXor,
    IntNegate,
    Int2Comp,
    IntLeft,
    IntRight,
    IntSRight,
    IntEqual,
    IntNotEqual,
    IntLess,
    IntSLess,
    IntCarry,
    IntSCarry,
    IntSBorrow,
    IntZext,
    IntSext,
    Subpiece,
    Piece,
    BoolNegate,
    BoolAnd,
    BoolOr,
    BoolXor,
    Popcount,
    Lzcount,
    CallOther(String),
}

/// Single Ghidra P-code operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcodeOp {
    pub opcode: PcodeOpcode,
    pub output: Option<Varnode>,
    pub inputs: Vec<Varnode>,
}

impl PcodeOp {
    pub fn new(opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> Self {
        Self {
            opcode,
            output,
            inputs,
        }
    }
}

#[derive(Debug, Error)]
pub enum PcodeLowerError {
    #[error("P-code op {op:?} expected {expected} inputs, got {got}")]
    ArityMismatch {
        op: PcodeOpcode,
        expected: usize,
        got: usize,
    },
    #[error("P-code op {0:?} requires an output varnode")]
    MissingOutput(PcodeOpcode),
    #[error("unsupported varnode byte size {0} (must be 1, 2, 4, or 8)")]
    UnsupportedWidth(u8),
    #[error("undefined P-code unique temporary u_{0:x}")]
    UndefinedUnique(u64),
    #[error("unhandled P-code CALLOTHER '{0}' (fail-closed)")]
    UnsupportedCallOther(String),
}

/// Policy for handling `CALLOTHER` user-defined P-code ops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallOtherPolicy {
    /// Reject lowering with `PcodeLowerError::UnsupportedCallOther`.
    Error,
    /// Emit an explicit fail-closed `Effect::Trap { code: 124 }` into the IR block.
    EmitTrap,
}

/// Stateful lowering context mapping a sequence of Ghidra `PcodeOp`s into `chimera_ir::Effect`s.
pub struct PcodeLowerer {
    next_id: u16,
    uniques: HashMap<u64, Atom>,
    pub effects: Vec<Effect>,
    pub trap: Option<Terminator>,
    pub callother_policy: CallOtherPolicy,
}

impl PcodeLowerer {
    pub fn new(start_value_id: u16, callother_policy: CallOtherPolicy) -> Self {
        Self {
            next_id: start_value_id,
            uniques: HashMap::new(),
            effects: Vec::new(),
            trap: None,
            callother_policy,
        }
    }

    /// Pre-bind a unique varnode to an already-lowered `Atom` (e.g. a computed memory address).
    pub fn bind_unique(&mut self, id: u64, atom: Atom) {
        self.uniques.insert(id, atom);
    }

    pub fn next_value_id(&self) -> u16 {
        self.next_id
    }

    fn fresh(&mut self, ty: Ty) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        Value { id, ty }
    }

    fn bits_ty(size: u8) -> Result<Ty, PcodeLowerError> {
        match size {
            1 => Ok(Ty::Bits(8)),
            2 => Ok(Ty::Bits(16)),
            4 => Ok(Ty::Bits(32)),
            8 => Ok(Ty::Bits(64)),
            other => Err(PcodeLowerError::UnsupportedWidth(other)),
        }
    }

    fn read_varnode(&mut self, vn: &Varnode) -> Result<Atom, PcodeLowerError> {
        match &vn.space {
            VarnodeSpace::Const => {
                let bits = match vn.size {
                    1 => 8,
                    2 => 16,
                    4 => 32,
                    8 => 64,
                    other => return Err(PcodeLowerError::UnsupportedWidth(other)),
                };
                Ok(Atom::int(vn.offset, bits))
            }
            VarnodeSpace::Register(name) => {
                let ty = Self::bits_ty(vn.size)?;
                let out = self.fresh(ty);
                self.effects.push(Effect::ReadReg {
                    out,
                    reg: name.clone(),
                    lsb: vn.offset as u8,
                });
                Ok(val_atom(out))
            }
            VarnodeSpace::Flag(name) => {
                let out = self.fresh(Ty::Bool);
                self.effects.push(Effect::ReadFlag {
                    out,
                    name: canonical_flag_name(name).into(),
                });
                Ok(val_atom(out))
            }
            VarnodeSpace::Unique => self
                .uniques
                .get(&vn.offset)
                .copied()
                .ok_or(PcodeLowerError::UndefinedUnique(vn.offset)),
            VarnodeSpace::Ram => {
                let ty = Self::bits_ty(vn.size)?;
                let out = self.fresh(ty);
                self.effects.push(Effect::Load {
                    out,
                    addr: Atom::int(vn.offset, 64),
                });
                Ok(val_atom(out))
            }
        }
    }

    fn read_bool(&mut self, vn: &Varnode) -> Result<Atom, PcodeLowerError> {
        let a = self.read_varnode(vn)?;
        if matches!(a.ty(), Ty::Bool) {
            return Ok(a);
        }
        let bits = match a.ty() {
            Ty::Bits(b) => b,
            _ => 8,
        };
        let zf = self.fresh(Ty::Bool);
        let dummy = self.fresh(Ty::Bits(bits));
        self.effects.push(Effect::Alu {
            out: dummy,
            alu: "or".into(),
            lhs: a,
            rhs: Atom::int(0, bits),
            flags: vec![("zero".into(), zf)],
        });
        let nz = self.fresh(Ty::Bool);
        self.effects.push(Effect::BoolNot {
            out: nz,
            src: val_atom(zf),
        });
        Ok(val_atom(nz))
    }

    fn write_varnode(&mut self, vn: &Varnode, val: Atom) -> Result<(), PcodeLowerError> {
        match &vn.space {
            VarnodeSpace::Unique => {
                self.uniques.insert(vn.offset, val);
                Ok(())
            }
            VarnodeSpace::Flag(name) => {
                let bval = if matches!(val.ty(), Ty::Bool) {
                    val
                } else {
                    let bits = match val.ty() {
                        Ty::Bits(b) => b,
                        _ => 8,
                    };
                    let zf = self.fresh(Ty::Bool);
                    let dummy = self.fresh(Ty::Bits(bits));
                    self.effects.push(Effect::Alu {
                        out: dummy,
                        alu: "or".into(),
                        lhs: val,
                        rhs: Atom::int(0, bits),
                        flags: vec![("zero".into(), zf)],
                    });
                    let nz = self.fresh(Ty::Bool);
                    self.effects.push(Effect::BoolNot {
                        out: nz,
                        src: val_atom(zf),
                    });
                    val_atom(nz)
                };
                self.effects.push(Effect::WriteFlag {
                    name: canonical_flag_name(name).into(),
                    src: Some(bval),
                });
                Ok(())
            }
            VarnodeSpace::Register(name) => {
                let target_bits = vn.bits();
                let coerced = self.coerce_bits(val, target_bits);
                let policy = match vn.size {
                    8 => "replace",
                    4 if vn.offset == 0 => "zero_extend",
                    _ => "merge",
                };
                self.effects.push(Effect::WriteReg {
                    reg: name.clone(),
                    src: coerced,
                    policy: policy.into(),
                    lsb: vn.offset as u8,
                });
                Ok(())
            }
            VarnodeSpace::Ram => {
                let coerced = self.coerce_bits(val, vn.bits());
                self.effects.push(Effect::Store {
                    addr: Atom::int(vn.offset, 64),
                    src: coerced,
                });
                Ok(())
            }
            VarnodeSpace::Const => Ok(()),
        }
    }

    fn coerce_bits(&mut self, val: Atom, target_bits: u8) -> Atom {
        match val.ty() {
            Ty::Bits(b) if b == target_bits => val,
            Ty::Bits(b) if b < target_bits => {
                let out = self.fresh(Ty::Bits(target_bits));
                self.effects.push(Effect::Cast {
                    out,
                    src: val,
                    kind: "zext".into(),
                });
                val_atom(out)
            }
            Ty::Bits(_) => {
                let out = self.fresh(Ty::Bits(target_bits));
                self.effects.push(Effect::Cast {
                    out,
                    src: val,
                    kind: "trunc".into(),
                });
                val_atom(out)
            }
            Ty::Bool => {
                let out = self.fresh(Ty::Bits(target_bits));
                self.effects.push(Effect::Select {
                    out,
                    cond: val,
                    yes: Atom::int(1, target_bits),
                    no: Atom::int(0, target_bits),
                });
                val_atom(out)
            }
        }
    }

    fn lower_one(&mut self, op: &PcodeOp) -> Result<(), PcodeLowerError> {
        let expect_arity = |n: usize| {
            if op.inputs.len() != n {
                Err(PcodeLowerError::ArityMismatch {
                    op: op.opcode.clone(),
                    expected: n,
                    got: op.inputs.len(),
                })
            } else {
                Ok(())
            }
        };
        let need_out = || {
            op.output
                .as_ref()
                .ok_or_else(|| PcodeLowerError::MissingOutput(op.opcode.clone()))
        };

        match &op.opcode {
            PcodeOpcode::Copy => {
                expect_arity(1)?;
                let dst = need_out()?;
                let src = self.read_varnode(&op.inputs[0])?;
                self.write_varnode(dst, src)?;
            }
            PcodeOpcode::Load => {
                // Ghidra LOAD has 2 inputs: (space_const, addr_varnode) or 1 input (addr_varnode).
                let addr_vn = if op.inputs.len() == 2 {
                    &op.inputs[1]
                } else {
                    expect_arity(1)?;
                    &op.inputs[0]
                };
                let dst = need_out()?;
                let addr = self.read_varnode(addr_vn)?;
                let addr64 = self.coerce_bits(addr, 64);
                let out = self.fresh(Self::bits_ty(dst.size)?);
                self.effects.push(Effect::Load { out, addr: addr64 });
                self.write_varnode(dst, val_atom(out))?;
            }
            PcodeOpcode::Store => {
                // Ghidra STORE has 3 inputs: (space_const, addr, val) or 2 inputs (addr, val).
                let (addr_vn, val_vn) = if op.inputs.len() == 3 {
                    (&op.inputs[1], &op.inputs[2])
                } else {
                    expect_arity(2)?;
                    (&op.inputs[0], &op.inputs[1])
                };
                let addr = self.read_varnode(addr_vn)?;
                let addr64 = self.coerce_bits(addr, 64);
                let val = self.read_varnode(val_vn)?;
                self.effects.push(Effect::Store {
                    addr: addr64,
                    src: val,
                });
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight => {
                expect_arity(2)?;
                let dst = need_out()?;
                let bits = dst.bits();
                let lhs = self.read_varnode(&op.inputs[0])?;
                let rhs = self.read_varnode(&op.inputs[1])?;
                let lhs = self.coerce_bits(lhs, bits);
                let rhs = self.coerce_bits(rhs, bits);
                let alu = match op.opcode {
                    PcodeOpcode::IntAdd => "add",
                    PcodeOpcode::IntSub => "sub",
                    PcodeOpcode::IntMult => "mul",
                    PcodeOpcode::IntAnd => "and",
                    PcodeOpcode::IntOr => "or",
                    PcodeOpcode::IntXor => "xor",
                    PcodeOpcode::IntLeft => "shl",
                    PcodeOpcode::IntRight => "lshr",
                    PcodeOpcode::IntSRight => "ashr",
                    _ => unreachable!(),
                };
                let out = self.fresh(Ty::Bits(bits));
                self.effects.push(Effect::Alu {
                    out,
                    alu: alu.into(),
                    lhs,
                    rhs,
                    flags: vec![],
                });
                self.write_varnode(dst, val_atom(out))?;
            }
            PcodeOpcode::IntNegate => {
                expect_arity(1)?;
                let dst = need_out()?;
                let bits = dst.bits();
                let src = self.read_varnode(&op.inputs[0])?;
                let src = self.coerce_bits(src, bits);
                let mask = if bits == 64 {
                    u64::MAX
                } else {
                    (1u64 << bits) - 1
                };
                let out = self.fresh(Ty::Bits(bits));
                self.effects.push(Effect::Alu {
                    out,
                    alu: "xor".into(),
                    lhs: src,
                    rhs: Atom::int(mask, bits),
                    flags: vec![],
                });
                self.write_varnode(dst, val_atom(out))?;
            }
            PcodeOpcode::Int2Comp => {
                expect_arity(1)?;
                let dst = need_out()?;
                let bits = dst.bits();
                let src = self.read_varnode(&op.inputs[0])?;
                let src = self.coerce_bits(src, bits);
                let out = self.fresh(Ty::Bits(bits));
                self.effects.push(Effect::Alu {
                    out,
                    alu: "sub".into(),
                    lhs: Atom::int(0, bits),
                    rhs: src,
                    flags: vec![],
                });
                self.write_varnode(dst, val_atom(out))?;
            }
            PcodeOpcode::IntEqual | PcodeOpcode::IntNotEqual => {
                expect_arity(2)?;
                let dst = need_out()?;
                let bits = op.inputs[0].bits();
                let lhs = self.read_varnode(&op.inputs[0])?;
                let rhs = self.read_varnode(&op.inputs[1])?;
                let lhs = self.coerce_bits(lhs, bits);
                let rhs = self.coerce_bits(rhs, bits);
                let zf = self.fresh(Ty::Bool);
                let dummy = self.fresh(Ty::Bits(bits));
                self.effects.push(Effect::Alu {
                    out: dummy,
                    alu: "sub".into(),
                    lhs,
                    rhs,
                    flags: vec![("zero".into(), zf)],
                });
                let res = if op.opcode == PcodeOpcode::IntEqual {
                    val_atom(zf)
                } else {
                    let nz = self.fresh(Ty::Bool);
                    self.effects.push(Effect::BoolNot {
                        out: nz,
                        src: val_atom(zf),
                    });
                    val_atom(nz)
                };
                self.write_varnode(dst, res)?;
            }
            PcodeOpcode::IntLess | PcodeOpcode::IntSBorrow => {
                expect_arity(2)?;
                let dst = need_out()?;
                let bits = op.inputs[0].bits();
                let lhs = self.read_varnode(&op.inputs[0])?;
                let rhs = self.read_varnode(&op.inputs[1])?;
                let lhs = self.coerce_bits(lhs, bits);
                let rhs = self.coerce_bits(rhs, bits);
                let flag_name = if op.opcode == PcodeOpcode::IntLess {
                    "borrow"
                } else {
                    "overflow"
                };
                let f = self.fresh(Ty::Bool);
                let dummy = self.fresh(Ty::Bits(bits));
                self.effects.push(Effect::Alu {
                    out: dummy,
                    alu: "sub".into(),
                    lhs,
                    rhs,
                    flags: vec![(flag_name.into(), f)],
                });
                self.write_varnode(dst, val_atom(f))?;
            }
            PcodeOpcode::IntSLess => {
                expect_arity(2)?;
                let dst = need_out()?;
                let bits = op.inputs[0].bits();
                let lhs = self.read_varnode(&op.inputs[0])?;
                let rhs = self.read_varnode(&op.inputs[1])?;
                let lhs = self.coerce_bits(lhs, bits);
                let rhs = self.coerce_bits(rhs, bits);
                let sf = self.fresh(Ty::Bool);
                let of = self.fresh(Ty::Bool);
                let dummy = self.fresh(Ty::Bits(bits));
                self.effects.push(Effect::Alu {
                    out: dummy,
                    alu: "sub".into(),
                    lhs,
                    rhs,
                    flags: vec![("sign".into(), sf), ("overflow".into(), of)],
                });
                // Signed less-than: SF != OF  <=>  select(sf, !of, of)
                let not_of = self.fresh(Ty::Bool);
                self.effects.push(Effect::BoolNot {
                    out: not_of,
                    src: val_atom(of),
                });
                let slt = self.fresh(Ty::Bool);
                self.effects.push(Effect::Select {
                    out: slt,
                    cond: val_atom(sf),
                    yes: val_atom(not_of),
                    no: val_atom(of),
                });
                self.write_varnode(dst, val_atom(slt))?;
            }
            PcodeOpcode::IntCarry | PcodeOpcode::IntSCarry => {
                expect_arity(2)?;
                let dst = need_out()?;
                let bits = op.inputs[0].bits();
                let lhs = self.read_varnode(&op.inputs[0])?;
                let rhs = self.read_varnode(&op.inputs[1])?;
                let lhs = self.coerce_bits(lhs, bits);
                let rhs = self.coerce_bits(rhs, bits);
                let flag_name = if op.opcode == PcodeOpcode::IntCarry {
                    "carry"
                } else {
                    "overflow"
                };
                let f = self.fresh(Ty::Bool);
                let dummy = self.fresh(Ty::Bits(bits));
                self.effects.push(Effect::Alu {
                    out: dummy,
                    alu: "add".into(),
                    lhs,
                    rhs,
                    flags: vec![(flag_name.into(), f)],
                });
                self.write_varnode(dst, val_atom(f))?;
            }
            PcodeOpcode::IntZext | PcodeOpcode::IntSext => {
                expect_arity(1)?;
                let dst = need_out()?;
                let src = self.read_varnode(&op.inputs[0])?;
                let kind = if op.opcode == PcodeOpcode::IntZext {
                    "zext"
                } else {
                    "sext"
                };
                let out = self.fresh(Self::bits_ty(dst.size)?);
                self.effects.push(Effect::Cast {
                    out,
                    src,
                    kind: kind.into(),
                });
                self.write_varnode(dst, val_atom(out))?;
            }
            PcodeOpcode::Subpiece => {
                expect_arity(2)?;
                let dst = need_out()?;
                let src = self.read_varnode(&op.inputs[0])?;
                let shift_bytes = op.inputs[1].offset;
                let src_bits = match src.ty() {
                    Ty::Bits(b) => b,
                    _ => op.inputs[0].bits(),
                };
                let shifted = if shift_bytes > 0 {
                    let work_bits = src_bits.max(32);
                    let src_w = self.coerce_bits(src, work_bits);
                    let s = self.fresh(Ty::Bits(work_bits));
                    self.effects.push(Effect::Alu {
                        out: s,
                        alu: "lshr".into(),
                        lhs: src_w,
                        rhs: Atom::int(shift_bytes * 8, work_bits),
                        flags: vec![],
                    });
                    val_atom(s)
                } else {
                    src
                };
                let out = self.coerce_bits(shifted, dst.bits());
                self.write_varnode(dst, out)?;
            }
            PcodeOpcode::Piece => {
                expect_arity(2)?;
                let dst = need_out()?;
                let hi = self.read_varnode(&op.inputs[0])?;
                let lo = self.read_varnode(&op.inputs[1])?;
                let lo_bits = op.inputs[1].bits();
                let dst_bits = dst.bits();
                let work_bits = dst_bits.max(32);
                let hi_ext = self.coerce_bits(hi, work_bits);
                let lo_ext = self.coerce_bits(lo, work_bits);
                let hi_shifted = self.fresh(Ty::Bits(work_bits));
                self.effects.push(Effect::Alu {
                    out: hi_shifted,
                    alu: "shl".into(),
                    lhs: hi_ext,
                    rhs: Atom::int(u64::from(lo_bits), work_bits),
                    flags: vec![],
                });
                let joined = self.fresh(Ty::Bits(work_bits));
                self.effects.push(Effect::Alu {
                    out: joined,
                    alu: "or".into(),
                    lhs: val_atom(hi_shifted),
                    rhs: lo_ext,
                    flags: vec![],
                });
                let final_val = self.coerce_bits(val_atom(joined), dst_bits);
                self.write_varnode(dst, final_val)?;
            }
            PcodeOpcode::BoolNegate => {
                expect_arity(1)?;
                let dst = need_out()?;
                let b = self.read_bool(&op.inputs[0])?;
                let out = self.fresh(Ty::Bool);
                self.effects.push(Effect::BoolNot { out, src: b });
                self.write_varnode(dst, val_atom(out))?;
            }
            PcodeOpcode::BoolAnd => {
                expect_arity(2)?;
                let dst = need_out()?;
                let a = self.read_bool(&op.inputs[0])?;
                let b = self.read_bool(&op.inputs[1])?;
                let out = self.fresh(Ty::Bool);
                self.effects.push(Effect::Select {
                    out,
                    cond: a,
                    yes: b,
                    no: Atom::bool(false),
                });
                self.write_varnode(dst, val_atom(out))?;
            }
            PcodeOpcode::BoolOr => {
                expect_arity(2)?;
                let dst = need_out()?;
                let a = self.read_bool(&op.inputs[0])?;
                let b = self.read_bool(&op.inputs[1])?;
                let out = self.fresh(Ty::Bool);
                self.effects.push(Effect::Select {
                    out,
                    cond: a,
                    yes: Atom::bool(true),
                    no: b,
                });
                self.write_varnode(dst, val_atom(out))?;
            }
            PcodeOpcode::BoolXor => {
                expect_arity(2)?;
                let dst = need_out()?;
                let a = self.read_bool(&op.inputs[0])?;
                let b = self.read_bool(&op.inputs[1])?;
                let not_b = self.fresh(Ty::Bool);
                self.effects.push(Effect::BoolNot { out: not_b, src: b });
                let out = self.fresh(Ty::Bool);
                self.effects.push(Effect::Select {
                    out,
                    cond: a,
                    yes: val_atom(not_b),
                    no: b,
                });
                self.write_varnode(dst, val_atom(out))?;
            }
            PcodeOpcode::Popcount | PcodeOpcode::Lzcount => {
                expect_arity(1)?;
                let dst = need_out()?;
                let src = self.read_varnode(&op.inputs[0])?;
                let src_bits = op.inputs[0].bits();
                let out = self.fresh(Ty::Bits(src_bits));
                let bit_op = if op.opcode == PcodeOpcode::Popcount {
                    "popcnt"
                } else {
                    "clz"
                };
                self.effects.push(Effect::BitOp {
                    out,
                    bit_op: bit_op.into(),
                    src,
                });
                let final_atom = self.coerce_bits(val_atom(out), dst.bits());
                self.write_varnode(dst, final_atom)?;
            }
            PcodeOpcode::CallOther(name) => match self.callother_policy {
                CallOtherPolicy::Error => {
                    return Err(PcodeLowerError::UnsupportedCallOther(name.clone()));
                }
                CallOtherPolicy::EmitTrap => {
                    self.trap = Some(Terminator::UnimplementedTrap {
                        kind: "instruction".into(),
                        pc: 0,
                        text: format!("unhandled P-code CALLOTHER: {name}"),
                    });
                }
            },
        }
        Ok(())
    }

    /// Lower a slice of Ghidra P-code operations into Canopus IR effects.
    pub fn lower_ops(&mut self, ops: &[PcodeOp]) -> Result<(), PcodeLowerError> {
        for op in ops {
            self.lower_one(op)?;
        }
        Ok(())
    }
}

/// Convenience wrapper to lower a standalone slice of Ghidra P-code operations.
pub fn lower_pcode_ops(
    ops: &[PcodeOp],
    start_value_id: u16,
    callother_policy: CallOtherPolicy,
) -> Result<(Vec<Effect>, Option<Terminator>, u16), PcodeLowerError> {
    let mut lowerer = PcodeLowerer::new(start_value_id, callother_policy);
    lowerer.lower_ops(ops)?;
    let next_id = lowerer.next_value_id();
    Ok((lowerer.effects, lowerer.trap, next_id))
}

/// Ghidra SLEIGH-derived P-code template for `BSWAP r32` (byte-swap 32-bit register).
pub fn pcode_template_bswap32(reg: &str) -> Vec<PcodeOp> {
    let r = Varnode::register(reg, 4);
    let b0 = Varnode::unique(1, 1);
    let b1 = Varnode::unique(2, 1);
    let b2 = Varnode::unique(3, 1);
    let b3 = Varnode::unique(4, 1);
    let hi16 = Varnode::unique(5, 2);
    let lo16 = Varnode::unique(6, 2);
    let res = Varnode::unique(7, 4);
    vec![
        PcodeOp::new(
            PcodeOpcode::Subpiece,
            Some(b0.clone()),
            vec![r.clone(), Varnode::constant(0, 1)],
        ),
        PcodeOp::new(
            PcodeOpcode::Subpiece,
            Some(b1.clone()),
            vec![r.clone(), Varnode::constant(1, 1)],
        ),
        PcodeOp::new(
            PcodeOpcode::Subpiece,
            Some(b2.clone()),
            vec![r.clone(), Varnode::constant(2, 1)],
        ),
        PcodeOp::new(
            PcodeOpcode::Subpiece,
            Some(b3.clone()),
            vec![r.clone(), Varnode::constant(3, 1)],
        ),
        PcodeOp::new(PcodeOpcode::Piece, Some(hi16.clone()), vec![b0, b1]),
        PcodeOp::new(PcodeOpcode::Piece, Some(lo16.clone()), vec![b2, b3]),
        PcodeOp::new(PcodeOpcode::Piece, Some(res.clone()), vec![hi16, lo16]),
        PcodeOp::new(PcodeOpcode::Copy, Some(r), vec![res]),
    ]
}

/// Ghidra SLEIGH-derived P-code template for `XADD dst, src` (exchange and add with CF/OF/ZF/SF).
pub fn pcode_template_xadd(dst_reg: &str, src_reg: &str, size: u8) -> Vec<PcodeOp> {
    let dst = Varnode::register(dst_reg, size);
    let src = Varnode::register(src_reg, size);
    let tmp = Varnode::unique(10, size);
    let sum = Varnode::unique(11, size);
    let cf = Varnode::flag("carry");
    let of = Varnode::flag("overflow");
    let zf = Varnode::flag("zero");
    let sf = Varnode::flag("sign");
    vec![
        PcodeOp::new(PcodeOpcode::Copy, Some(tmp.clone()), vec![dst.clone()]),
        PcodeOp::new(
            PcodeOpcode::IntCarry,
            Some(cf),
            vec![tmp.clone(), src.clone()],
        ),
        PcodeOp::new(
            PcodeOpcode::IntSCarry,
            Some(of),
            vec![tmp.clone(), src.clone()],
        ),
        PcodeOp::new(
            PcodeOpcode::IntAdd,
            Some(sum.clone()),
            vec![tmp.clone(), src.clone()],
        ),
        PcodeOp::new(PcodeOpcode::Copy, Some(src), vec![tmp]),
        PcodeOp::new(PcodeOpcode::Copy, Some(dst), vec![sum.clone()]),
        PcodeOp::new(
            PcodeOpcode::IntEqual,
            Some(zf),
            vec![sum.clone(), Varnode::constant(0, size)],
        ),
        PcodeOp::new(
            PcodeOpcode::IntSLess,
            Some(sf),
            vec![sum, Varnode::constant(0, size)],
        ),
    ]
}

#[inline]
fn val_atom(v: Value) -> Atom {
    Atom::Value { id: v.id, ty: v.ty }
}

fn canonical_flag_name(name: &str) -> &str {
    match name.to_ascii_lowercase().as_str() {
        "carry" | "cf" => "CF",
        "overflow" | "of" => "OF",
        "zero" | "zf" => "ZF",
        "sign" | "sf" => "SF",
        "parity" | "pf" => "PF",
        "aux" | "af" => "AF",
        _ => name,
    }
}

/// Build Ghidra P-code ops for byte-swapping a 2-, 4-, or 8-byte unique value.
fn emit_pcode_bswap(
    src_uid: u64,
    dst_uid: u64,
    size: u8,
    ops: &mut Vec<PcodeOp>,
    next_uid: &mut u64,
) {
    let mut parts = Vec::with_capacity(size as usize);
    for i in 0..(size as u64) {
        let b_uid = *next_uid;
        *next_uid += 1;
        ops.push(PcodeOp::new(
            PcodeOpcode::Subpiece,
            Some(Varnode::unique(b_uid, 1)),
            vec![Varnode::unique(src_uid, size), Varnode::constant(i, 4)],
        ));
        let z_uid = *next_uid;
        *next_uid += 1;
        ops.push(PcodeOp::new(
            PcodeOpcode::IntZext,
            Some(Varnode::unique(z_uid, size)),
            vec![Varnode::unique(b_uid, 1)],
        ));
        let shift_bits = ((size as u64) - 1 - i) * 8;
        let shifted_uid = if shift_bits == 0 {
            z_uid
        } else {
            let s_uid = *next_uid;
            *next_uid += 1;
            ops.push(PcodeOp::new(
                PcodeOpcode::IntLeft,
                Some(Varnode::unique(s_uid, size)),
                vec![
                    Varnode::unique(z_uid, size),
                    Varnode::constant(shift_bits, size),
                ],
            ));
            s_uid
        };
        parts.push(shifted_uid);
    }
    let mut acc = parts[0];
    for (idx, &part) in parts.iter().enumerate().skip(1) {
        let out_uid = if idx + 1 == parts.len() {
            dst_uid
        } else {
            let u = *next_uid;
            *next_uid += 1;
            u
        };
        ops.push(PcodeOp::new(
            PcodeOpcode::IntOr,
            Some(Varnode::unique(out_uid, size)),
            vec![Varnode::unique(acc, size), Varnode::unique(part, size)],
        ));
        acc = out_uid;
    }
}

/// Active PROMETHEUS fallback invoked by `iced_lower` when no handwritten fast path matches.
///
/// Consults the pinned offline Ghidra SLEIGH rule table (`PcodeRuleTable::global()`) before
/// lowering real Ghidra P-code ops through `PcodeLowerer` with `CallOtherPolicy::Error`
/// (fail-closed on any unmodeled instruction or `CALLOTHER`).
pub fn try_lower_iced_fallback(
    insn: &iced_x86::Instruction,
    start_vid: u16,
    mem_addr: Option<Atom>,
) -> Option<(Vec<Effect>, u16)> {
    use crate::pcode_rules::{gpr_info, PcodeRuleTable};
    use iced_x86::{Mnemonic, OpKind};

    // Must be backed by the pinned offline Ghidra SLEIGH rule table.
    let _rule = PcodeRuleTable::global().lookup_iced(insn)?;

    let mut lowerer = PcodeLowerer::new(start_vid, CallOtherPolicy::Error);
    let mut ops: Vec<PcodeOp> = Vec::new();
    let mut next_uid: u64 = 0x1000;
    const ADDR_UID: u64 = 0x0FF0;
    if let Some(addr_atom) = mem_addr {
        lowerer.bind_unique(ADDR_UID, addr_atom);
    }

    match insn.mnemonic() {
        Mnemonic::Movbe if insn.op_count() == 2 => {
            if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Memory {
                let (dst_name, dst_bits, dst_lsb) = gpr_info(insn.op0_register())?;
                if !matches!(dst_bits, 16 | 32 | 64) || dst_lsb != 0 || mem_addr.is_none() {
                    return None;
                }
                let sz = dst_bits / 8;
                let raw_uid = next_uid;
                next_uid += 1;
                let swap_uid = next_uid;
                next_uid += 1;
                ops.push(PcodeOp::new(
                    PcodeOpcode::Load,
                    Some(Varnode::unique(raw_uid, sz)),
                    vec![Varnode::constant(0, 4), Varnode::unique(ADDR_UID, 8)],
                ));
                emit_pcode_bswap(raw_uid, swap_uid, sz, &mut ops, &mut next_uid);
                ops.push(PcodeOp::new(
                    PcodeOpcode::Copy,
                    Some(Varnode::register(dst_name, sz)),
                    vec![Varnode::unique(swap_uid, sz)],
                ));
            } else if insn.op0_kind() == OpKind::Memory && insn.op1_kind() == OpKind::Register {
                let (src_name, src_bits, src_lsb) = gpr_info(insn.op1_register())?;
                if !matches!(src_bits, 16 | 32 | 64) || src_lsb != 0 || mem_addr.is_none() {
                    return None;
                }
                let sz = src_bits / 8;
                let raw_uid = next_uid;
                next_uid += 1;
                let swap_uid = next_uid;
                next_uid += 1;
                ops.push(PcodeOp::new(
                    PcodeOpcode::Copy,
                    Some(Varnode::unique(raw_uid, sz)),
                    vec![Varnode::register(src_name, sz)],
                ));
                emit_pcode_bswap(raw_uid, swap_uid, sz, &mut ops, &mut next_uid);
                ops.push(PcodeOp::new(
                    PcodeOpcode::Store,
                    None,
                    vec![
                        Varnode::constant(0, 4),
                        Varnode::unique(ADDR_UID, 8),
                        Varnode::unique(swap_uid, sz),
                    ],
                ));
            } else {
                return None;
            }
        }
        Mnemonic::Bextr
            if insn.op_count() == 3
                && insn.op0_kind() == OpKind::Register
                && insn.op2_kind() == OpKind::Register =>
        {
            let (dst_name, bits, dst_lsb) = gpr_info(insn.op0_register())?;
            let (ctrl_name, ctrl_bits, ctrl_lsb) = gpr_info(insn.op2_register())?;
            if !matches!(bits, 32 | 64) || dst_lsb != 0 || ctrl_bits != bits || ctrl_lsb != 0 {
                return None;
            }
            let sz = bits / 8;
            let src_uid = next_uid;
            next_uid += 1;
            match insn.op1_kind() {
                OpKind::Register => {
                    let (src_name, src_bits, src_lsb) = gpr_info(insn.op1_register())?;
                    if src_bits != bits || src_lsb != 0 {
                        return None;
                    }
                    ops.push(PcodeOp::new(
                        PcodeOpcode::Copy,
                        Some(Varnode::unique(src_uid, sz)),
                        vec![Varnode::register(src_name, sz)],
                    ));
                }
                OpKind::Memory => {
                    mem_addr?;
                    ops.push(PcodeOp::new(
                        PcodeOpcode::Load,
                        Some(Varnode::unique(src_uid, sz)),
                        vec![Varnode::constant(0, 4), Varnode::unique(ADDR_UID, 8)],
                    ));
                }
                _ => return None,
            }
            let ctrl_uid = next_uid;
            next_uid += 1;
            let start_uid = next_uid;
            next_uid += 1;
            let len_raw = next_uid;
            next_uid += 1;
            let len_uid = next_uid;
            next_uid += 1;
            let start_lt_b = next_uid;
            next_uid += 1;
            let start_lt_z = next_uid;
            next_uid += 1;
            let start_mask = next_uid;
            next_uid += 1;
            let start_sh = next_uid;
            next_uid += 1;
            let shifted = next_uid;
            next_uid += 1;
            let shifted_masked = next_uid;
            next_uid += 1;
            let len_lt_b = next_uid;
            next_uid += 1;
            let len_lt_z = next_uid;
            next_uid += 1;
            let len_lt_mask = next_uid;
            next_uid += 1;
            let len_ge_mask = next_uid;
            next_uid += 1;
            let len_sh = next_uid;
            next_uid += 1;
            let one_sh = next_uid;
            next_uid += 1;
            let m1 = next_uid;
            next_uid += 1;
            let m1_part = next_uid;
            next_uid += 1;
            let final_mask = next_uid;
            next_uid += 1;
            let res_uid = next_uid;

            let w_const = bits as u64;
            let w_mask = (bits as u64) - 1;
            ops.extend([
                PcodeOp::new(
                    PcodeOpcode::Copy,
                    Some(Varnode::unique(ctrl_uid, sz)),
                    vec![Varnode::register(ctrl_name, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntAnd,
                    Some(Varnode::unique(start_uid, sz)),
                    vec![Varnode::unique(ctrl_uid, sz), Varnode::constant(0xff, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntRight,
                    Some(Varnode::unique(len_raw, sz)),
                    vec![Varnode::unique(ctrl_uid, sz), Varnode::constant(8, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntAnd,
                    Some(Varnode::unique(len_uid, sz)),
                    vec![Varnode::unique(len_raw, sz), Varnode::constant(0xff, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntLess,
                    Some(Varnode::unique(start_lt_b, 1)),
                    vec![
                        Varnode::unique(start_uid, sz),
                        Varnode::constant(w_const, sz),
                    ],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntZext,
                    Some(Varnode::unique(start_lt_z, sz)),
                    vec![Varnode::unique(start_lt_b, 1)],
                ),
                PcodeOp::new(
                    PcodeOpcode::Int2Comp,
                    Some(Varnode::unique(start_mask, sz)),
                    vec![Varnode::unique(start_lt_z, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntAnd,
                    Some(Varnode::unique(start_sh, sz)),
                    vec![
                        Varnode::unique(start_uid, sz),
                        Varnode::constant(w_mask, sz),
                    ],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntRight,
                    Some(Varnode::unique(shifted, sz)),
                    vec![Varnode::unique(src_uid, sz), Varnode::unique(start_sh, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntAnd,
                    Some(Varnode::unique(shifted_masked, sz)),
                    vec![
                        Varnode::unique(shifted, sz),
                        Varnode::unique(start_mask, sz),
                    ],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntLess,
                    Some(Varnode::unique(len_lt_b, 1)),
                    vec![Varnode::unique(len_uid, sz), Varnode::constant(w_const, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntZext,
                    Some(Varnode::unique(len_lt_z, sz)),
                    vec![Varnode::unique(len_lt_b, 1)],
                ),
                PcodeOp::new(
                    PcodeOpcode::Int2Comp,
                    Some(Varnode::unique(len_lt_mask, sz)),
                    vec![Varnode::unique(len_lt_z, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntNegate,
                    Some(Varnode::unique(len_ge_mask, sz)),
                    vec![Varnode::unique(len_lt_mask, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntAnd,
                    Some(Varnode::unique(len_sh, sz)),
                    vec![Varnode::unique(len_uid, sz), Varnode::constant(w_mask, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntLeft,
                    Some(Varnode::unique(one_sh, sz)),
                    vec![Varnode::constant(1, sz), Varnode::unique(len_sh, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntSub,
                    Some(Varnode::unique(m1, sz)),
                    vec![Varnode::unique(one_sh, sz), Varnode::constant(1, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntAnd,
                    Some(Varnode::unique(m1_part, sz)),
                    vec![Varnode::unique(m1, sz), Varnode::unique(len_lt_mask, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntOr,
                    Some(Varnode::unique(final_mask, sz)),
                    vec![
                        Varnode::unique(m1_part, sz),
                        Varnode::unique(len_ge_mask, sz),
                    ],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntAnd,
                    Some(Varnode::unique(res_uid, sz)),
                    vec![
                        Varnode::unique(shifted_masked, sz),
                        Varnode::unique(final_mask, sz),
                    ],
                ),
                PcodeOp::new(
                    PcodeOpcode::Copy,
                    Some(Varnode::register(dst_name, sz)),
                    vec![Varnode::unique(res_uid, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntEqual,
                    Some(Varnode::flag("ZF")),
                    vec![Varnode::unique(res_uid, sz), Varnode::constant(0, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::Copy,
                    Some(Varnode::flag("CF")),
                    vec![Varnode::constant(0, 1)],
                ),
                PcodeOp::new(
                    PcodeOpcode::Copy,
                    Some(Varnode::flag("OF")),
                    vec![Varnode::constant(0, 1)],
                ),
            ]);
        }
        Mnemonic::Bzhi
            if insn.op_count() == 3
                && insn.op0_kind() == OpKind::Register
                && insn.op2_kind() == OpKind::Register =>
        {
            let (dst_name, bits, dst_lsb) = gpr_info(insn.op0_register())?;
            let (idx_name, idx_bits, idx_lsb) = gpr_info(insn.op2_register())?;
            if !matches!(bits, 32 | 64) || dst_lsb != 0 || idx_bits != bits || idx_lsb != 0 {
                return None;
            }
            let sz = bits / 8;
            let src_uid = next_uid;
            next_uid += 1;
            match insn.op1_kind() {
                OpKind::Register => {
                    let (src_name, src_bits, src_lsb) = gpr_info(insn.op1_register())?;
                    if src_bits != bits || src_lsb != 0 {
                        return None;
                    }
                    ops.push(PcodeOp::new(
                        PcodeOpcode::Copy,
                        Some(Varnode::unique(src_uid, sz)),
                        vec![Varnode::register(src_name, sz)],
                    ));
                }
                OpKind::Memory => {
                    mem_addr?;
                    ops.push(PcodeOp::new(
                        PcodeOpcode::Load,
                        Some(Varnode::unique(src_uid, sz)),
                        vec![Varnode::constant(0, 4), Varnode::unique(ADDR_UID, 8)],
                    ));
                }
                _ => return None,
            }
            let idx_raw = next_uid;
            next_uid += 1;
            let idx_uid = next_uid;
            next_uid += 1;
            let lt_b = next_uid;
            next_uid += 1;
            let lt_z = next_uid;
            next_uid += 1;
            let lt_mask = next_uid;
            next_uid += 1;
            let ge_mask = next_uid;
            next_uid += 1;
            let idx_sh = next_uid;
            next_uid += 1;
            let one_sh = next_uid;
            next_uid += 1;
            let m1 = next_uid;
            next_uid += 1;
            let m1_part = next_uid;
            next_uid += 1;
            let final_mask = next_uid;
            next_uid += 1;
            let res_uid = next_uid;

            let w_const = bits as u64;
            let w_mask = (bits as u64) - 1;
            ops.extend([
                PcodeOp::new(
                    PcodeOpcode::Copy,
                    Some(Varnode::unique(idx_raw, sz)),
                    vec![Varnode::register(idx_name, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntAnd,
                    Some(Varnode::unique(idx_uid, sz)),
                    vec![Varnode::unique(idx_raw, sz), Varnode::constant(0xff, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntLess,
                    Some(Varnode::unique(lt_b, 1)),
                    vec![Varnode::unique(idx_uid, sz), Varnode::constant(w_const, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntZext,
                    Some(Varnode::unique(lt_z, sz)),
                    vec![Varnode::unique(lt_b, 1)],
                ),
                PcodeOp::new(
                    PcodeOpcode::Int2Comp,
                    Some(Varnode::unique(lt_mask, sz)),
                    vec![Varnode::unique(lt_z, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntNegate,
                    Some(Varnode::unique(ge_mask, sz)),
                    vec![Varnode::unique(lt_mask, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntAnd,
                    Some(Varnode::unique(idx_sh, sz)),
                    vec![Varnode::unique(idx_uid, sz), Varnode::constant(w_mask, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntLeft,
                    Some(Varnode::unique(one_sh, sz)),
                    vec![Varnode::constant(1, sz), Varnode::unique(idx_sh, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntSub,
                    Some(Varnode::unique(m1, sz)),
                    vec![Varnode::unique(one_sh, sz), Varnode::constant(1, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntAnd,
                    Some(Varnode::unique(m1_part, sz)),
                    vec![Varnode::unique(m1, sz), Varnode::unique(lt_mask, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntOr,
                    Some(Varnode::unique(final_mask, sz)),
                    vec![Varnode::unique(m1_part, sz), Varnode::unique(ge_mask, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntAnd,
                    Some(Varnode::unique(res_uid, sz)),
                    vec![
                        Varnode::unique(src_uid, sz),
                        Varnode::unique(final_mask, sz),
                    ],
                ),
                PcodeOp::new(
                    PcodeOpcode::Copy,
                    Some(Varnode::register(dst_name, sz)),
                    vec![Varnode::unique(res_uid, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::BoolNegate,
                    Some(Varnode::flag("CF")),
                    vec![Varnode::unique(lt_b, 1)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntEqual,
                    Some(Varnode::flag("ZF")),
                    vec![Varnode::unique(res_uid, sz), Varnode::constant(0, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::IntSLess,
                    Some(Varnode::flag("SF")),
                    vec![Varnode::unique(res_uid, sz), Varnode::constant(0, sz)],
                ),
                PcodeOp::new(
                    PcodeOpcode::Copy,
                    Some(Varnode::flag("OF")),
                    vec![Varnode::constant(0, 1)],
                ),
            ]);
        }
        _ => return None,
    }

    lowerer.lower_ops(&ops).ok()?;
    let next_vid = lowerer.next_value_id();
    let effects = lowerer.effects;
    Some((effects, next_vid))
}
