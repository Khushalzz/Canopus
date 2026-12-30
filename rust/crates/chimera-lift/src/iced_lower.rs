//! Ghidra-assisted `iced-x86` instruction lowerer into expanded `chimera-ir`.
//!
//! Invoked as a fail-closed fallback inside `lifter.rs` whenever the fast
//! hand-written decoder encounters an instruction outside its core subset.
//! Consults the shared language-neutral Ghidra P-code rule table (`pcode_rules`)
//! for provenance and keeps unsupported forms (including x87 and AVX-512/EVEX)
//! strictly fail-closed.

use crate::pcode_rules::{gpr_info, is_x87_instruction, vec_reg_info, PcodeRuleTable};
use chimera_ir::ir::VValue;
use chimera_ir::{Atom, Effect, Ty, Value};
use iced_x86::{
    Decoder, DecoderOptions, EncodingKind, Instruction, MemorySize, Mnemonic, OpKind, Register,
};

/// Outcome of lowering a single instruction via `iced-x86`.
pub enum IcedLowerOutcome {
    /// Instruction lowered into straight-line IR effects; continue at `next_pc`.
    Continue { next_pc: u64 },
    /// Instruction is an indirect jump to runtime 64-bit target atom.
    IndirectJump { target: Atom },
    /// Instruction is an indirect call to runtime 64-bit target atom, returning to `next_pc`.
    IndirectCall { target: Atom, next_pc: u64 },
    /// Instruction is a return (e.g. `repz ret`).
    Ret,
    /// Direct unconditional jump to `target`.
    DirectJump { target: u64 },
    /// Direct conditional branch (`cond ? yes : no`).
    CondBranch { cond: Atom, yes: u64, no: u64 },
    /// 32-bit direct CALL (return address already pushed on 32-bit ESP).
    DirectCall32 { target: u64, next_pc: u64 },
    /// 32-bit indirect CALL (return address already pushed on 32-bit ESP).
    IndirectCall32 { target: Atom, next_pc: u64 },
    /// 32-bit RET / RET imm16 (return address already popped from 32-bit ESP).
    DynamicRet32 { target: Atom },
    /// Linux i386 `int 0x80` syscall.
    LinuxSyscallI386 { next_pc: u64 },
    /// Instruction is unsupported; fail closed with human-readable mnemonic description.
    Unsupported { len: usize, text: String },
}

/// Minimal SSA builder interface passed from `lifter.rs`.
pub struct LowerCtx<'a> {
    pub next_id: &'a mut u16,
    pub next_vid: &'a mut u16,
    pub effects: &'a mut Vec<Effect>,
}

impl<'a> LowerCtx<'a> {
    fn fresh(&mut self, ty: Ty) -> Value {
        let id = *self.next_id;
        *self.next_id += 1;
        Value { id, ty }
    }

    fn vfresh(&mut self) -> VValue {
        let id = *self.next_vid;
        *self.next_vid += 1;
        VValue { id }
    }

    fn atom(v: Value) -> Atom {
        Atom::Value { id: v.id, ty: v.ty }
    }

    fn read_gpr(&mut self, reg: Register) -> Option<Atom> {
        let (name, width, lsb) = gpr_info(reg)?;
        let out = self.fresh(Ty::Bits(width));
        self.effects.push(Effect::ReadReg {
            out,
            reg: name.to_string(),
            lsb,
        });
        Some(Self::atom(out))
    }

    fn write_gpr(&mut self, reg: Register, src: Atom) -> Option<()> {
        let (name, width, lsb) = gpr_info(reg)?;
        let policy = match width {
            64 => "replace",
            32 => "zero_extend",
            8 | 16 => "merge",
            _ => return None,
        };
        self.effects.push(Effect::WriteReg {
            reg: name.to_string(),
            src,
            policy: policy.to_string(),
            lsb,
        });
        Some(())
    }

    fn read_gpr_by_name(&mut self, name: &str, width: u8) -> Atom {
        let out = self.fresh(Ty::Bits(width));
        self.effects.push(Effect::ReadReg {
            out,
            reg: name.to_string(),
            lsb: 0,
        });
        Self::atom(out)
    }

    fn write_gpr_by_name(&mut self, name: &str, width: u8, src: Atom) {
        let policy = match width {
            64 => "replace",
            32 => "zero_extend",
            _ => "merge",
        };
        self.effects.push(Effect::WriteReg {
            reg: name.to_string(),
            src,
            policy: policy.to_string(),
            lsb: 0,
        });
    }

    fn read_flag(&mut self, name: &str) -> Atom {
        let out = self.fresh(Ty::Bool);
        self.effects.push(Effect::ReadFlag {
            out,
            name: name.to_string(),
        });
        Self::atom(out)
    }

    fn write_flag(&mut self, name: &str, val: Option<Atom>) {
        self.effects.push(Effect::WriteFlag {
            name: name.to_string(),
            src: val,
        });
    }

    fn emit_eq(&mut self, width: u8, lhs: Atom, rhs: Atom) -> Atom {
        let diff = self.fresh(Ty::Bits(width));
        let zf = self.fresh(Ty::Bool);
        self.effects.push(Effect::Alu {
            out: diff,
            alu: "sub".into(),
            lhs,
            rhs,
            flags: vec![("zero".into(), zf)],
        });
        Self::atom(zf)
    }

    fn emit_select(&mut self, width: u8, cond: Atom, yes: Atom, no: Atom) -> Atom {
        let out = self.fresh(Ty::Bits(width));
        self.effects.push(Effect::Select { out, cond, yes, no });
        Self::atom(out)
    }

    fn emit_select_bool(&mut self, cond: Atom, yes: Atom, no: Atom) -> Atom {
        let out = self.fresh(Ty::Bool);
        self.effects.push(Effect::Select { out, cond, yes, no });
        Self::atom(out)
    }

    fn emit_bool_not(&mut self, src: Atom) -> Atom {
        let out = self.fresh(Ty::Bool);
        self.effects.push(Effect::BoolNot { out, src });
        Self::atom(out)
    }

    fn emit_bool_xor(&mut self, a: Atom, b: Atom) -> Atom {
        let nb = self.emit_bool_not(b);
        self.emit_select_bool(a, nb, b)
    }

    fn emit_ult(&mut self, width: u8, lhs: Atom, rhs: Atom) -> Atom {
        let diff = self.fresh(Ty::Bits(width));
        let borrow = self.fresh(Ty::Bool);
        self.effects.push(Effect::Alu {
            out: diff,
            alu: "sub".into(),
            lhs,
            rhs,
            flags: vec![("borrow".into(), borrow)],
        });
        Self::atom(borrow)
    }

    fn emit_cast(&mut self, src: Atom, dst_w: u8, kind: &str) -> Atom {
        let out = self.fresh(Ty::Bits(dst_w));
        self.effects.push(Effect::Cast {
            out,
            src,
            kind: kind.to_string(),
        });
        Self::atom(out)
    }

    fn emit_bit64_is_one(&mut self, val64: Atom, bit_pos64: Atom) -> Atom {
        let shifted = self.emit_alu("lshr", 64, val64, bit_pos64);
        let bit = self.emit_alu("and", 64, shifted, Atom::int(1, 64));
        self.emit_eq(64, bit, Atom::int(1, 64))
    }

    fn emit_alu(&mut self, op: &str, width: u8, lhs: Atom, rhs: Atom) -> Atom {
        let out = self.fresh(Ty::Bits(width));
        self.effects.push(Effect::Alu {
            out,
            alu: op.to_string(),
            lhs,
            rhs,
            flags: vec![],
        });
        Self::atom(out)
    }

    fn emit_alu_zf_sf_pf(&mut self, op: &str, width: u8, lhs: Atom, rhs: Atom) -> Atom {
        let out = self.fresh(Ty::Bits(width));
        let zf = self.fresh(Ty::Bool);
        let sf = self.fresh(Ty::Bool);
        let pf = self.fresh(Ty::Bool);
        self.effects.push(Effect::Alu {
            out,
            alu: op.to_string(),
            lhs,
            rhs,
            flags: vec![
                ("zero".into(), zf),
                ("sign".into(), sf),
                ("parity".into(), pf),
            ],
        });
        self.write_flag("ZF", Some(Self::atom(zf)));
        self.write_flag("SF", Some(Self::atom(sf)));
        self.write_flag("PF", Some(Self::atom(pf)));
        self.write_flag("CF", Some(Atom::bool(false)));
        self.write_flag("OF", Some(Atom::bool(false)));
        self.write_flag("AF", None);
        Self::atom(out)
    }

    fn read_gpr_zext64(&mut self, reg: Register) -> Option<Atom> {
        let (_, width, _) = gpr_info(reg)?;
        let v = self.read_gpr(reg)?;
        if width == 64 {
            Some(v)
        } else {
            let z = self.fresh(Ty::Bits(64));
            self.effects.push(Effect::Cast {
                out: z,
                src: v,
                kind: "zext".into(),
            });
            Some(Self::atom(z))
        }
    }

    fn emit_mem_addr(&mut self, insn: &Instruction) -> Option<Atom> {
        let base = insn.memory_base();
        let index = insn.memory_index();
        let disp = insn.memory_displacement64() as i64;
        if base == Register::RIP || base == Register::EIP {
            return Some(Atom::int(insn.memory_displacement64(), 64));
        }
        let is_addr32 = insn.memory_displ_size() == 4
            && base == Register::None
            && index == Register::None
            && insn.code_size() == iced_x86::CodeSize::Code32
            || (base != Register::None && base.size() == 4)
            || (index != Register::None && index.size() == 4);
        let mut acc: Option<Atom> = if base != Register::None {
            Some(self.read_gpr_zext64(base)?)
        } else {
            None
        };
        if index != Register::None {
            let iv = self.read_gpr_zext64(index)?;
            let scale = insn.memory_index_scale();
            let scaled = if scale > 1 {
                let sh = scale.trailing_zeros() as u64;
                self.emit_alu("shl", 64, iv, Atom::int(sh, 64))
            } else {
                iv
            };
            acc = Some(match acc {
                None => scaled,
                Some(prev) => self.emit_alu("add", 64, prev, scaled),
            });
        }
        let mut ea = match acc {
            None => Atom::int(disp as u64, 64),
            Some(prev) if disp == 0 => prev,
            Some(prev) => self.emit_alu("add", 64, prev, Atom::int(disp as u64, 64)),
        };
        if is_addr32 {
            ea = self.emit_alu("and", 64, ea, Atom::int(0xffff_ffff, 64));
        }
        let seg = insn.segment_prefix();
        if matches!(seg, Register::FS | Register::GS) {
            let base_val = self.fresh(Ty::Bits(64));
            if seg == Register::FS {
                self.effects.push(Effect::ReadFsBase { out: base_val });
            } else {
                self.effects.push(Effect::ReadGsBase { out: base_val });
            }
            ea = self.emit_alu("add", 64, Self::atom(base_val), ea);
        }
        Some(ea)
    }

    fn read_scalar_op(&mut self, insn: &Instruction, idx: u32, width: u8) -> Option<Atom> {
        match insn.op_kind(idx) {
            OpKind::Register => self.read_gpr(insn.op_register(idx)),
            OpKind::Memory => {
                let seg = insn.segment_prefix();
                if matches!(seg, Register::FS | Register::GS)
                    && insn.memory_base() == Register::None
                    && insn.memory_index() == Register::None
                {
                    let disp = insn.memory_displacement64() as i64;
                    let out = self.fresh(Ty::Bits(width));
                    if seg == Register::FS {
                        self.effects.push(Effect::FsLoad { out, disp });
                    } else {
                        self.effects.push(Effect::GsLoad { out, disp });
                    }
                    return Some(Self::atom(out));
                }
                let addr = self.emit_mem_addr(insn)?;
                let out = self.fresh(Ty::Bits(width));
                self.effects.push(Effect::Load { out, addr });
                Some(Self::atom(out))
            }
            OpKind::Immediate8 => Some(Atom::int(u64::from(insn.immediate8()), width)),
            OpKind::Immediate16 => Some(Atom::int(u64::from(insn.immediate16()), width)),
            OpKind::Immediate32 => Some(Atom::int(u64::from(insn.immediate32()), width)),
            OpKind::Immediate64 => Some(Atom::int(insn.immediate64(), width)),
            OpKind::Immediate8to16 => Some(Atom::int(insn.immediate8to16() as u16 as u64, width)),
            OpKind::Immediate8to32 => Some(Atom::int(insn.immediate8to32() as u32 as u64, width)),
            OpKind::Immediate8to64 => Some(Atom::int(insn.immediate8to64() as u64, width)),
            OpKind::Immediate32to64 => Some(Atom::int(insn.immediate32to64() as u64, width)),
            _ => None,
        }
    }

    fn write_scalar_op(&mut self, insn: &Instruction, idx: u32, val: Atom) -> Option<()> {
        match insn.op_kind(idx) {
            OpKind::Register => self.write_gpr(insn.op_register(idx), val),
            OpKind::Memory => {
                let seg = insn.segment_prefix();
                if matches!(seg, Register::FS | Register::GS)
                    && insn.memory_base() == Register::None
                    && insn.memory_index() == Register::None
                {
                    let disp = insn.memory_displacement64() as i64;
                    if seg == Register::FS {
                        self.effects.push(Effect::FsStore { disp, src: val });
                    } else {
                        self.effects.push(Effect::GsStore { disp, src: val });
                    }
                    return Some(());
                }
                let addr = self.emit_mem_addr(insn)?;
                self.effects.push(Effect::Store { addr, src: val });
                Some(())
            }
            _ => None,
        }
    }

    fn scalar_op_width(insn: &Instruction, idx: u32) -> Option<u8> {
        let bits = match insn.op_kind(idx) {
            OpKind::Register => (insn.op_register(idx).size() * 8) as u8,
            OpKind::Memory => (insn.memory_size().size() * 8) as u8,
            _ => return None,
        };
        matches!(bits, 8 | 16 | 32 | 64).then_some(bits)
    }

    fn read_vec_op(&mut self, insn: &Instruction, idx: u32, width: u16) -> Option<VValue> {
        match insn.op_kind(idx) {
            OpKind::Register => {
                let (vidx, is_ymm) = vec_reg_info(insn.op_register(idx))?;
                let reg = if is_ymm || width == 256 {
                    format!("ymm{vidx}")
                } else {
                    format!("xmm{vidx}")
                };
                let out = self.vfresh();
                self.effects.push(Effect::VReadReg { out, reg });
                Some(out)
            }
            OpKind::Memory => {
                let addr = self.emit_mem_addr(insn)?;
                let out = self.vfresh();
                if width == 256 {
                    self.effects.push(Effect::VLoad256 {
                        out,
                        addr,
                        alignment: 1,
                    });
                } else {
                    self.effects.push(Effect::VLoad {
                        out,
                        addr,
                        alignment: 1,
                    });
                }
                Some(out)
            }
            _ => None,
        }
    }

    fn write_vec_op(
        &mut self,
        insn: &Instruction,
        idx: u32,
        val: VValue,
        width: u16,
        vex_zero_upper: bool,
    ) -> Option<()> {
        match insn.op_kind(idx) {
            OpKind::Register => {
                let (vidx, is_ymm) = vec_reg_info(insn.op_register(idx))?;
                if vex_zero_upper && !is_ymm && width == 128 {
                    let z = self.vfresh();
                    self.effects.push(Effect::VZeroHigh { out: z, src: val });
                    self.effects.push(Effect::VWriteReg {
                        reg: format!("ymm{vidx}"),
                        src: Some(z),
                    });
                } else {
                    let reg = if is_ymm || width == 256 {
                        format!("ymm{vidx}")
                    } else {
                        format!("xmm{vidx}")
                    };
                    self.effects.push(Effect::VWriteReg {
                        reg,
                        src: Some(val),
                    });
                }
                Some(())
            }
            OpKind::Memory => {
                let addr = self.emit_mem_addr(insn)?;
                if width == 256 {
                    self.effects.push(Effect::VStore256 {
                        addr,
                        src: val,
                        alignment: 1,
                    });
                } else {
                    self.effects.push(Effect::VStore {
                        addr,
                        src: val,
                        alignment: 1,
                    });
                }
                Some(())
            }
            _ => None,
        }
    }

    fn eval_cond_mnemonic(&mut self, mnem: Mnemonic) -> Option<Atom> {
        let cf = || "CF";
        let zf = || "ZF";
        let sf = || "SF";
        let of = || "OF";
        let pf = || "PF";
        let not = |ctx: &mut Self, a: Atom| -> Atom {
            let o = ctx.fresh(Ty::Bool);
            ctx.effects.push(Effect::BoolNot { out: o, src: a });
            Self::atom(o)
        };
        let b_or = |ctx: &mut Self, a: Atom, b: Atom| -> Atom {
            let o = ctx.fresh(Ty::Bool);
            ctx.effects.push(Effect::Select {
                out: o,
                cond: a,
                yes: Atom::bool(true),
                no: b,
            });
            Self::atom(o)
        };
        let b_xor = |ctx: &mut Self, a: Atom, b: Atom| -> Atom {
            let nb = not(ctx, b);
            let o = ctx.fresh(Ty::Bool);
            ctx.effects.push(Effect::Select {
                out: o,
                cond: a,
                yes: nb,
                no: b,
            });
            Self::atom(o)
        };
        match mnem {
            Mnemonic::Cmove | Mnemonic::Sete | Mnemonic::Je => Some(self.read_flag(zf())),
            Mnemonic::Cmovne | Mnemonic::Setne | Mnemonic::Jne => {
                let z = self.read_flag(zf());
                Some(not(self, z))
            }
            Mnemonic::Cmovb | Mnemonic::Setb | Mnemonic::Jb => Some(self.read_flag(cf())),
            Mnemonic::Cmovae | Mnemonic::Setae | Mnemonic::Jae => {
                let c = self.read_flag(cf());
                Some(not(self, c))
            }
            Mnemonic::Cmovbe | Mnemonic::Setbe | Mnemonic::Jbe => {
                let c = self.read_flag(cf());
                let z = self.read_flag(zf());
                Some(b_or(self, c, z))
            }
            Mnemonic::Cmova | Mnemonic::Seta | Mnemonic::Ja => {
                let c = self.read_flag(cf());
                let z = self.read_flag(zf());
                let cz = b_or(self, c, z);
                Some(not(self, cz))
            }
            Mnemonic::Cmovs | Mnemonic::Sets | Mnemonic::Js => Some(self.read_flag(sf())),
            Mnemonic::Cmovns | Mnemonic::Setns | Mnemonic::Jns => {
                let s = self.read_flag(sf());
                Some(not(self, s))
            }
            Mnemonic::Cmovo | Mnemonic::Seto | Mnemonic::Jo => Some(self.read_flag(of())),
            Mnemonic::Cmovno | Mnemonic::Setno | Mnemonic::Jno => {
                let o = self.read_flag(of());
                Some(not(self, o))
            }
            Mnemonic::Cmovp | Mnemonic::Setp | Mnemonic::Jp => Some(self.read_flag(pf())),
            Mnemonic::Cmovnp | Mnemonic::Setnp | Mnemonic::Jnp => {
                let p = self.read_flag(pf());
                Some(not(self, p))
            }
            Mnemonic::Cmovl | Mnemonic::Setl | Mnemonic::Jl => {
                let s = self.read_flag(sf());
                let o = self.read_flag(of());
                Some(b_xor(self, s, o))
            }
            Mnemonic::Cmovge | Mnemonic::Setge | Mnemonic::Jge => {
                let s = self.read_flag(sf());
                let o = self.read_flag(of());
                let lt = b_xor(self, s, o);
                Some(not(self, lt))
            }
            Mnemonic::Cmovle | Mnemonic::Setle | Mnemonic::Jle => {
                let s = self.read_flag(sf());
                let o = self.read_flag(of());
                let z = self.read_flag(zf());
                let lt = b_xor(self, s, o);
                Some(b_or(self, z, lt))
            }
            Mnemonic::Cmovg | Mnemonic::Setg | Mnemonic::Jg => {
                let s = self.read_flag(sf());
                let o = self.read_flag(of());
                let z = self.read_flag(zf());
                let lt = b_xor(self, s, o);
                let le = b_or(self, z, lt);
                Some(not(self, le))
            }
            _ => None,
        }
    }
}

/// Attempt to decode and lower one x86-64 instruction at `pc` using `iced-x86`
/// and the shared Ghidra P-code rule table.
pub fn try_lower_iced(
    bytes: &[u8],
    pc: u64,
    dynamic_calls: bool,
    ctx: &mut LowerCtx<'_>,
) -> IcedLowerOutcome {
    try_lower_iced_with_bitness(64, bytes, pc, dynamic_calls, ctx)
}

/// Attempt to decode and lower one x86 (32-bit) or x86-64 (64-bit) instruction at `pc`.
pub fn try_lower_iced_with_bitness(
    bitness: u32,
    bytes: &[u8],
    pc: u64,
    dynamic_calls: bool,
    ctx: &mut LowerCtx<'_>,
) -> IcedLowerOutcome {
    let is_32 = bitness == 32;
    let mut decoder = Decoder::with_ip(bitness, bytes, pc, DecoderOptions::NONE);
    let insn = decoder.decode();
    if insn.is_invalid() || insn.len() == 0 {
        return IcedLowerOutcome::Unsupported {
            len: 1,
            text: format!("invalid opcode {:02x?}", &bytes[..bytes.len().min(4)]),
        };
    }
    let next_pc = insn.next_ip();
    let desc = format!("{:?}", insn.mnemonic()).to_ascii_lowercase();

    // Consult shared Ghidra P-code rule table for provenance & opt-in gates.
    let _rule = PcodeRuleTable::global().lookup_iced(&insn);

    // Architectural x87 80-bit FPU stack lowering (backed by soft-float binary128 + exact 80-bit tbyte).
    if is_x87_instruction(&insn) {
        let st_idx = |r: Register| -> Option<u8> {
            match r {
                Register::ST0 => Some(0),
                Register::ST1 => Some(1),
                Register::ST2 => Some(2),
                Register::ST3 => Some(3),
                Register::ST4 => Some(4),
                Register::ST5 => Some(5),
                Register::ST6 => Some(6),
                Register::ST7 => Some(7),
                _ => None,
            }
        };
        let mem_bytes = |ins: &Instruction| -> u8 {
            match ins.memory_size() {
                MemorySize::Int16 | MemorySize::UInt16 => 2,
                MemorySize::Float32 | MemorySize::Int32 | MemorySize::UInt32 => 4,
                MemorySize::Float64 | MemorySize::Int64 | MemorySize::UInt64 => 8,
                MemorySize::Float80 => 10,
                _ => 8,
            }
        };
        let emit_x87 = |ctx: &mut LowerCtx<'_>,
                        kind: &str,
                        addr: Option<Atom>,
                        msz: u8,
                        ridx: u8,
                        out: Option<Value>| {
            ctx.effects.push(Effect::X87Op {
                kind: kind.into(),
                addr,
                mem_size: msz,
                reg_idx: ridx,
                out,
            });
        };
        let op0_is_mem = insn.op_count() >= 1 && insn.op_kind(0) == OpKind::Memory;
        let op0_st = if insn.op_count() >= 1 && insn.op_kind(0) == OpKind::Register {
            st_idx(insn.op0_register())
        } else {
            None
        };
        let op1_st = if insn.op_count() >= 2 && insn.op_kind(1) == OpKind::Register {
            st_idx(insn.op1_register())
        } else {
            None
        };
        let msz = mem_bytes(&insn);
        let mn = insn.mnemonic();
        let handled = match mn {
            Mnemonic::Fninit | Mnemonic::Finit => {
                emit_x87(ctx, "fninit", None, 0, 0, None);
                true
            }
            Mnemonic::Wait | Mnemonic::Fnop => true,
            Mnemonic::Fnclex | Mnemonic::Fclex => {
                emit_x87(ctx, "fnclex", None, 0, 0, None);
                true
            }
            Mnemonic::Fldcw if op0_is_mem => {
                if let Some(a) = ctx.emit_mem_addr(&insn) {
                    emit_x87(ctx, "fldcw", Some(a), 2, 0, None);
                    true
                } else {
                    false
                }
            }
            Mnemonic::Fnstcw | Mnemonic::Fstcw if op0_is_mem => {
                if let Some(a) = ctx.emit_mem_addr(&insn) {
                    emit_x87(ctx, "fnstcw", Some(a), 2, 0, None);
                    true
                } else {
                    false
                }
            }
            Mnemonic::Fnstsw | Mnemonic::Fstsw => {
                if op0_is_mem {
                    if let Some(a) = ctx.emit_mem_addr(&insn) {
                        emit_x87(ctx, "fnstsw_mem", Some(a), 2, 0, None);
                        true
                    } else {
                        false
                    }
                } else {
                    let out = ctx.fresh(Ty::Bits(64));
                    emit_x87(ctx, "fnstsw_ax", None, 0, 0, Some(out));
                    ctx.write_gpr(Register::AX, LowerCtx::atom(out)).is_some()
                }
            }
            Mnemonic::Ffree => {
                emit_x87(ctx, "ffree", None, 0, op0_st.unwrap_or(0), None);
                true
            }
            Mnemonic::Fld => {
                if op0_is_mem {
                    if let Some(a) = ctx.emit_mem_addr(&insn) {
                        emit_x87(ctx, "fld_mem", Some(a), msz, 0, None);
                        true
                    } else {
                        false
                    }
                } else if let Some(i) = op0_st {
                    emit_x87(ctx, "fld_st", None, 0, i, None);
                    true
                } else {
                    false
                }
            }
            Mnemonic::Fild if op0_is_mem => {
                if let Some(a) = ctx.emit_mem_addr(&insn) {
                    emit_x87(ctx, "fild", Some(a), msz, 0, None);
                    true
                } else {
                    false
                }
            }
            Mnemonic::Fldz => {
                emit_x87(ctx, "fldz", None, 0, 0, None);
                true
            }
            Mnemonic::Fld1 => {
                emit_x87(ctx, "fld1", None, 0, 0, None);
                true
            }
            Mnemonic::Fldpi => {
                emit_x87(ctx, "fldpi", None, 0, 0, None);
                true
            }
            Mnemonic::Fldl2e => {
                emit_x87(ctx, "fldl2e", None, 0, 0, None);
                true
            }
            Mnemonic::Fldl2t => {
                emit_x87(ctx, "fldl2t", None, 0, 0, None);
                true
            }
            Mnemonic::Fldlg2 => {
                emit_x87(ctx, "fldlg2", None, 0, 0, None);
                true
            }
            Mnemonic::Fldln2 => {
                emit_x87(ctx, "fldln2", None, 0, 0, None);
                true
            }
            Mnemonic::Fst | Mnemonic::Fstp => {
                let pop = mn == Mnemonic::Fstp;
                if op0_is_mem {
                    if let Some(a) = ctx.emit_mem_addr(&insn) {
                        emit_x87(
                            ctx,
                            if pop { "fstp_mem" } else { "fst_mem" },
                            Some(a),
                            msz,
                            0,
                            None,
                        );
                        true
                    } else {
                        false
                    }
                } else if let Some(i) = op0_st {
                    emit_x87(
                        ctx,
                        if pop { "fstp_st" } else { "fst_st" },
                        None,
                        0,
                        i,
                        None,
                    );
                    true
                } else {
                    false
                }
            }
            Mnemonic::Fist | Mnemonic::Fistp | Mnemonic::Fisttp if op0_is_mem => {
                let op = match mn {
                    Mnemonic::Fist => "fist",
                    Mnemonic::Fistp => "fistp",
                    _ => "fisttp",
                };
                if let Some(a) = ctx.emit_mem_addr(&insn) {
                    emit_x87(ctx, op, Some(a), msz, 0, None);
                    true
                } else {
                    false
                }
            }
            Mnemonic::Fadd
            | Mnemonic::Faddp
            | Mnemonic::Fsub
            | Mnemonic::Fsubp
            | Mnemonic::Fsubr
            | Mnemonic::Fsubrp
            | Mnemonic::Fmul
            | Mnemonic::Fmulp
            | Mnemonic::Fdiv
            | Mnemonic::Fdivp
            | Mnemonic::Fdivr
            | Mnemonic::Fdivrp => {
                let base = match mn {
                    Mnemonic::Fadd | Mnemonic::Faddp => "fadd",
                    Mnemonic::Fsub | Mnemonic::Fsubp => "fsub",
                    Mnemonic::Fsubr | Mnemonic::Fsubrp => "fsubr",
                    Mnemonic::Fmul | Mnemonic::Fmulp => "fmul",
                    Mnemonic::Fdiv | Mnemonic::Fdivp => "fdiv",
                    _ => "fdivr",
                };
                let pop = matches!(
                    mn,
                    Mnemonic::Faddp
                        | Mnemonic::Fsubp
                        | Mnemonic::Fsubrp
                        | Mnemonic::Fmulp
                        | Mnemonic::Fdivp
                        | Mnemonic::Fdivrp
                );
                if op0_is_mem {
                    if let Some(a) = ctx.emit_mem_addr(&insn) {
                        emit_x87(ctx, &format!("{base}_mem"), Some(a), msz, 0, None);
                        true
                    } else {
                        false
                    }
                } else if pop {
                    let i = op0_st.unwrap_or(1);
                    emit_x87(ctx, &format!("{base}p"), None, 0, i, None);
                    true
                } else if op0_st == Some(0) {
                    emit_x87(
                        ctx,
                        &format!("{base}_st0_sti"),
                        None,
                        0,
                        op1_st.unwrap_or(1),
                        None,
                    );
                    true
                } else if let Some(i) = op0_st {
                    emit_x87(ctx, &format!("{base}_sti_st0"), None, 0, i, None);
                    true
                } else {
                    false
                }
            }
            Mnemonic::Fiadd
            | Mnemonic::Fisub
            | Mnemonic::Fisubr
            | Mnemonic::Fimul
            | Mnemonic::Fidiv
            | Mnemonic::Fidivr
                if op0_is_mem =>
            {
                let op = match mn {
                    Mnemonic::Fiadd => "fiadd",
                    Mnemonic::Fisub => "fisub",
                    Mnemonic::Fisubr => "fisubr",
                    Mnemonic::Fimul => "fimul",
                    Mnemonic::Fidiv => "fidiv",
                    _ => "fidivr",
                };
                if let Some(a) = ctx.emit_mem_addr(&insn) {
                    emit_x87(ctx, op, Some(a), msz, 0, None);
                    true
                } else {
                    false
                }
            }
            Mnemonic::Fchs => {
                emit_x87(ctx, "fchs", None, 0, 0, None);
                true
            }
            Mnemonic::Fabs => {
                emit_x87(ctx, "fabs", None, 0, 0, None);
                true
            }
            Mnemonic::Fsqrt => {
                emit_x87(ctx, "fsqrt", None, 0, 0, None);
                true
            }
            Mnemonic::Fsin => {
                emit_x87(ctx, "fsin", None, 0, 0, None);
                true
            }
            Mnemonic::Fcos => {
                emit_x87(ctx, "fcos", None, 0, 0, None);
                true
            }
            Mnemonic::Fsincos => {
                emit_x87(ctx, "fsincos", None, 0, 0, None);
                true
            }
            Mnemonic::Fptan => {
                emit_x87(ctx, "fptan", None, 0, 0, None);
                true
            }
            Mnemonic::Fpatan => {
                emit_x87(ctx, "fpatan", None, 0, 0, None);
                true
            }
            Mnemonic::Frndint => {
                emit_x87(ctx, "frndint", None, 0, 0, None);
                true
            }
            Mnemonic::Fscale => {
                emit_x87(ctx, "fscale", None, 0, 0, None);
                true
            }
            Mnemonic::F2xm1 => {
                emit_x87(ctx, "f2xm1", None, 0, 0, None);
                true
            }
            Mnemonic::Fyl2x => {
                emit_x87(ctx, "fyl2x", None, 0, 0, None);
                true
            }
            Mnemonic::Fprem => {
                emit_x87(ctx, "fprem", None, 0, 0, None);
                true
            }
            Mnemonic::Fprem1 => {
                emit_x87(ctx, "fprem1", None, 0, 0, None);
                true
            }
            Mnemonic::Fxch => {
                let i = if op0_st == Some(0) {
                    op1_st.unwrap_or(1)
                } else {
                    op0_st.unwrap_or(1)
                };
                emit_x87(ctx, "fxch", None, 0, i, None);
                true
            }
            Mnemonic::Fcom | Mnemonic::Fcomp | Mnemonic::Fucom | Mnemonic::Fucomp => {
                let pop = matches!(mn, Mnemonic::Fcomp | Mnemonic::Fucomp);
                if op0_is_mem {
                    if let Some(a) = ctx.emit_mem_addr(&insn) {
                        emit_x87(
                            ctx,
                            if pop { "fcomp_mem" } else { "fcom_mem" },
                            Some(a),
                            msz,
                            0,
                            None,
                        );
                        true
                    } else {
                        false
                    }
                } else {
                    let i = if op0_st == Some(0) {
                        op1_st.unwrap_or(1)
                    } else {
                        op0_st.unwrap_or(1)
                    };
                    emit_x87(
                        ctx,
                        if pop { "fcomp_st" } else { "fcom_st" },
                        None,
                        0,
                        i,
                        None,
                    );
                    true
                }
            }
            Mnemonic::Fcompp | Mnemonic::Fucompp => {
                emit_x87(ctx, "fcompp", None, 0, 0, None);
                true
            }
            Mnemonic::Fcomi | Mnemonic::Fcomip | Mnemonic::Fucomi | Mnemonic::Fucomip => {
                let pop = matches!(mn, Mnemonic::Fcomip | Mnemonic::Fucomip);
                let i = if op0_st == Some(0) {
                    op1_st.unwrap_or(1)
                } else {
                    op0_st.unwrap_or(1)
                };
                let packed = ctx.fresh(Ty::Bits(64));
                emit_x87(
                    ctx,
                    if pop { "fcomip" } else { "fcomi" },
                    None,
                    0,
                    i,
                    Some(packed),
                );
                let pa = LowerCtx::atom(packed);
                let zf_b = ctx.emit_alu("and", 64, pa, Atom::int(1, 64));
                let zf = ctx.emit_eq(64, zf_b, Atom::int(1, 64));
                let pf_b = ctx.emit_alu("and", 64, pa, Atom::int(2, 64));
                let pf = ctx.emit_eq(64, pf_b, Atom::int(2, 64));
                let cf_b = ctx.emit_alu("and", 64, pa, Atom::int(4, 64));
                let cf = ctx.emit_eq(64, cf_b, Atom::int(4, 64));
                ctx.write_flag("ZF", Some(zf));
                ctx.write_flag("PF", Some(pf));
                ctx.write_flag("CF", Some(cf));
                ctx.write_flag("OF", Some(Atom::bool(false)));
                ctx.write_flag("SF", Some(Atom::bool(false)));
                true
            }
            Mnemonic::Ftst => {
                emit_x87(ctx, "ftst", None, 0, 0, None);
                true
            }
            Mnemonic::Fxam => {
                emit_x87(ctx, "fxam", None, 0, 0, None);
                true
            }
            _ => false,
        };
        if handled {
            return IcedLowerOutcome::Continue { next_pc };
        }
        return IcedLowerOutcome::Unsupported {
            len: insn.len(),
            text: format!("x87:{desc}"),
        };
    }
    if matches!(
        insn.encoding(),
        EncodingKind::EVEX | EncodingKind::XOP | EncodingKind::MVEX
    ) {
        return IcedLowerOutcome::Unsupported {
            len: insn.len(),
            text: format!("evex/xop:{desc}"),
        };
    }

    let mnem = insn.mnemonic();
    let is_vex = insn.encoding() == EncodingKind::VEX;

    // 1. NOP / ENDBR64 / Fences / PAUSE
    match mnem {
        Mnemonic::Nop
        | Mnemonic::Endbr64
        | Mnemonic::Rdsspq
        | Mnemonic::Rdsspd
        | Mnemonic::Endbr32
        | Mnemonic::Cld
        | Mnemonic::Fninit
        | Mnemonic::Finit
        | Mnemonic::Wait
        | Mnemonic::Fnclex
        | Mnemonic::Fclex => {
            return IcedLowerOutcome::Continue { next_pc };
        }
        Mnemonic::Leave => {
            if is_32 {
                let ebp = ctx.read_gpr_by_name("rbp", 32);
                let addr64 = ctx.fresh(Ty::Bits(64));
                ctx.effects.push(Effect::Cast {
                    out: addr64,
                    src: ebp,
                    kind: "zext".into(),
                });
                let saved_ebp = ctx.fresh(Ty::Bits(32));
                ctx.effects.push(Effect::Load {
                    out: saved_ebp,
                    addr: LowerCtx::atom(addr64),
                });
                let new_esp = ctx.emit_alu("add", 32, ebp, Atom::int(4, 32));
                ctx.write_gpr_by_name("rsp", 32, new_esp);
                ctx.write_gpr_by_name("rbp", 32, LowerCtx::atom(saved_ebp));
                return IcedLowerOutcome::Continue { next_pc };
            }
            if let Some(rbp) = ctx.read_gpr(Register::RBP) {
                if ctx.write_gpr(Register::RSP, rbp).is_some() {
                    let saved_rbp = ctx.fresh(Ty::Bits(64));
                    ctx.effects.push(Effect::Load {
                        out: saved_rbp,
                        addr: rbp,
                    });
                    let new_rsp = ctx.emit_alu("add", 64, rbp, Atom::int(8, 64));
                    if ctx.write_gpr(Register::RSP, new_rsp).is_some()
                        && ctx
                            .write_gpr(Register::RBP, LowerCtx::atom(saved_rbp))
                            .is_some()
                    {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Fnstcw | Mnemonic::Fstcw => {
            if ctx
                .write_scalar_op(&insn, 0, Atom::int(0x037F, 16))
                .is_some()
            {
                return IcedLowerOutcome::Continue { next_pc };
            }
        }
        Mnemonic::Fldcw => {
            if ctx.read_scalar_op(&insn, 0, 16).is_some() {
                return IcedLowerOutcome::Continue { next_pc };
            }
        }
        Mnemonic::Fnstsw | Mnemonic::Fstsw => {
            if ctx.write_scalar_op(&insn, 0, Atom::int(0, 16)).is_some() {
                return IcedLowerOutcome::Continue { next_pc };
            }
        }
        Mnemonic::Ret => {
            if is_32 {
                let esp = ctx.read_gpr_by_name("rsp", 32);
                let addr64 = ctx.fresh(Ty::Bits(64));
                ctx.effects.push(Effect::Cast {
                    out: addr64,
                    src: esp,
                    kind: "zext".into(),
                });
                let ret32 = ctx.fresh(Ty::Bits(32));
                ctx.effects.push(Effect::Load {
                    out: ret32,
                    addr: LowerCtx::atom(addr64),
                });
                let extra = if insn.op_count() == 1 && insn.op_kind(0) == OpKind::Immediate16 {
                    u64::from(insn.immediate16())
                } else {
                    0u64
                };
                let new_esp = ctx.emit_alu("add", 32, esp, Atom::int(4 + extra, 32));
                ctx.write_gpr_by_name("rsp", 32, new_esp);
                let ret64 = ctx.fresh(Ty::Bits(64));
                ctx.effects.push(Effect::Cast {
                    out: ret64,
                    src: LowerCtx::atom(ret32),
                    kind: "zext".into(),
                });
                return IcedLowerOutcome::DynamicRet32 {
                    target: LowerCtx::atom(ret64),
                };
            }
            return IcedLowerOutcome::Ret;
        }
        Mnemonic::Int if is_32 && insn.op_count() == 1 && insn.immediate8() == 0x80 => {
            return IcedLowerOutcome::LinuxSyscallI386 { next_pc };
        }
        Mnemonic::Lea if insn.op_count() == 2 && insn.op_kind(1) == OpKind::Memory => {
            if let (Some(dw), Some(ea)) = (
                LowerCtx::scalar_op_width(&insn, 0),
                ctx.emit_mem_addr(&insn),
            ) {
                let val = if dw == 64 {
                    ea
                } else {
                    let t = ctx.fresh(Ty::Bits(dw));
                    ctx.effects.push(Effect::Cast {
                        out: t,
                        src: ea,
                        kind: "trunc".into(),
                    });
                    LowerCtx::atom(t)
                };
                if ctx.write_scalar_op(&insn, 0, val).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        Mnemonic::Pause | Mnemonic::Lfence => {
            ctx.effects.push(Effect::Fence {
                ordering: "acquire".into(),
            });
            return IcedLowerOutcome::Continue { next_pc };
        }
        Mnemonic::Sfence => {
            ctx.effects.push(Effect::Fence {
                ordering: "release".into(),
            });
            return IcedLowerOutcome::Continue { next_pc };
        }
        Mnemonic::Mfence => {
            ctx.effects.push(Effect::Fence {
                ordering: "seq_cst".into(),
            });
            return IcedLowerOutcome::Continue { next_pc };
        }
        Mnemonic::Vzeroupper => {
            ctx.effects.push(Effect::VZeroUpper);
            return IcedLowerOutcome::Continue { next_pc };
        }
        Mnemonic::Clc => {
            ctx.write_flag("CF", Some(Atom::bool(false)));
            return IcedLowerOutcome::Continue { next_pc };
        }
        Mnemonic::Stc => {
            ctx.write_flag("CF", Some(Atom::bool(true)));
            return IcedLowerOutcome::Continue { next_pc };
        }
        Mnemonic::Cmc => {
            let cf = ctx.read_flag("CF");
            let out = ctx.fresh(Ty::Bool);
            ctx.effects.push(Effect::BoolNot { out, src: cf });
            ctx.write_flag("CF", Some(LowerCtx::atom(out)));
            return IcedLowerOutcome::Continue { next_pc };
        }
        Mnemonic::Cpuid => {
            let leaf = ctx.read_gpr_by_name("rax", 32);
            let subleaf = ctx.read_gpr_by_name("rcx", 32);
            let eax = ctx.fresh(Ty::Bits(32));
            let ebx = ctx.fresh(Ty::Bits(32));
            let ecx = ctx.fresh(Ty::Bits(32));
            let edx = ctx.fresh(Ty::Bits(32));
            ctx.effects.push(Effect::Cpuid {
                eax_out: eax,
                ebx_out: ebx,
                ecx_out: ecx,
                edx_out: edx,
                leaf,
                subleaf,
            });
            ctx.write_gpr_by_name("rax", 32, LowerCtx::atom(eax));
            ctx.write_gpr_by_name("rbx", 32, LowerCtx::atom(ebx));
            ctx.write_gpr_by_name("rcx", 32, LowerCtx::atom(ecx));
            ctx.write_gpr_by_name("rdx", 32, LowerCtx::atom(edx));
            return IcedLowerOutcome::Continue { next_pc };
        }
        Mnemonic::Xgetbv => {
            let xcr = ctx.read_gpr_by_name("rcx", 32);
            let eax = ctx.fresh(Ty::Bits(32));
            let edx = ctx.fresh(Ty::Bits(32));
            ctx.effects.push(Effect::Xgetbv {
                eax_out: eax,
                edx_out: edx,
                xcr,
            });
            ctx.write_gpr_by_name("rax", 32, LowerCtx::atom(eax));
            ctx.write_gpr_by_name("rdx", 32, LowerCtx::atom(edx));
            return IcedLowerOutcome::Continue { next_pc };
        }
        Mnemonic::Stmxcsr => {
            let out = ctx.fresh(Ty::Bits(32));
            ctx.effects.push(Effect::ReadMxcsr { out });
            if ctx.write_scalar_op(&insn, 0, LowerCtx::atom(out)).is_some() {
                return IcedLowerOutcome::Continue { next_pc };
            }
        }
        Mnemonic::Ldmxcsr => {
            if let Some(v) = ctx.read_scalar_op(&insn, 0, 32) {
                ctx.effects.push(Effect::WriteMxcsr { src: v });
                return IcedLowerOutcome::Continue { next_pc };
            }
        }
        _ => {}
    }

    // 2. Direct & indirect JMP / Jcc / CALL
    if mnem == Mnemonic::Jmp && insn.op_count() == 1 {
        if matches!(
            insn.op_kind(0),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        ) {
            return IcedLowerOutcome::DirectJump {
                target: insn.near_branch_target(),
            };
        }
        if dynamic_calls || is_32 {
            let w = if is_32 { 32 } else { 64 };
            if let Some(raw_t) = ctx.read_scalar_op(&insn, 0, w) {
                let target = if w == 64 {
                    raw_t
                } else {
                    let z = ctx.fresh(Ty::Bits(64));
                    ctx.effects.push(Effect::Cast {
                        out: z,
                        src: raw_t,
                        kind: "zext".into(),
                    });
                    LowerCtx::atom(z)
                };
                return IcedLowerOutcome::IndirectJump { target };
            }
        }
    }
    if matches!(
        mnem,
        Mnemonic::Je
            | Mnemonic::Jne
            | Mnemonic::Jb
            | Mnemonic::Jae
            | Mnemonic::Jbe
            | Mnemonic::Ja
            | Mnemonic::Js
            | Mnemonic::Jns
            | Mnemonic::Jo
            | Mnemonic::Jno
            | Mnemonic::Jp
            | Mnemonic::Jnp
            | Mnemonic::Jl
            | Mnemonic::Jge
            | Mnemonic::Jle
            | Mnemonic::Jg
    ) && insn.op_count() == 1
        && matches!(
            insn.op_kind(0),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        )
    {
        if let Some(cond) = ctx.eval_cond_mnemonic(mnem) {
            return IcedLowerOutcome::CondBranch {
                cond,
                yes: insn.near_branch_target(),
                no: next_pc,
            };
        }
    }
    if mnem == Mnemonic::Call && insn.op_count() == 1 {
        if is_32 {
            if matches!(insn.op_kind(0), OpKind::NearBranch16 | OpKind::NearBranch32) {
                let esp = ctx.read_gpr_by_name("rsp", 32);
                let new_esp = ctx.emit_alu("sub", 32, esp, Atom::int(4, 32));
                ctx.write_gpr_by_name("rsp", 32, new_esp);
                let addr64 = ctx.fresh(Ty::Bits(64));
                ctx.effects.push(Effect::Cast {
                    out: addr64,
                    src: new_esp,
                    kind: "zext".into(),
                });
                ctx.effects.push(Effect::Store {
                    addr: LowerCtx::atom(addr64),
                    src: Atom::int(next_pc & 0xffff_ffff, 32),
                });
                return IcedLowerOutcome::DirectCall32 {
                    target: insn.near_branch_target(),
                    next_pc,
                };
            }
            // Read indirect target BEFORE modifying ESP (handles `call dword ptr [esp+off]`).
            if let Some(raw_t) = ctx.read_scalar_op(&insn, 0, 32) {
                let t64 = ctx.fresh(Ty::Bits(64));
                ctx.effects.push(Effect::Cast {
                    out: t64,
                    src: raw_t,
                    kind: "zext".into(),
                });
                let esp = ctx.read_gpr_by_name("rsp", 32);
                let new_esp = ctx.emit_alu("sub", 32, esp, Atom::int(4, 32));
                ctx.write_gpr_by_name("rsp", 32, new_esp);
                let addr64 = ctx.fresh(Ty::Bits(64));
                ctx.effects.push(Effect::Cast {
                    out: addr64,
                    src: new_esp,
                    kind: "zext".into(),
                });
                ctx.effects.push(Effect::Store {
                    addr: LowerCtx::atom(addr64),
                    src: Atom::int(next_pc & 0xffff_ffff, 32),
                });
                return IcedLowerOutcome::IndirectCall32 {
                    target: LowerCtx::atom(t64),
                    next_pc,
                };
            }
        } else if dynamic_calls {
            if let Some(target) = ctx.read_scalar_op(&insn, 0, 64) {
                return IcedLowerOutcome::IndirectCall { target, next_pc };
            }
        }
    }

    // 3. Segment-prefixed MOV (FS:/GS: loads & stores), segment selector loads, and MOVSX/MOVZX/MOVSXD
    if mnem == Mnemonic::Mov && insn.op_count() == 2 {
        if insn.op_kind(0) == OpKind::Register
            && matches!(
                insn.op0_register(),
                Register::FS | Register::GS | Register::DS | Register::ES | Register::SS
            )
        {
            return IcedLowerOutcome::Continue { next_pc };
        }
        if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
            if let Some(val) = ctx.read_scalar_op(&insn, 1, w) {
                if ctx.write_scalar_op(&insn, 0, val).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
    }
    if matches!(mnem, Mnemonic::Movsx | Mnemonic::Movsxd | Mnemonic::Movzx) && insn.op_count() == 2
    {
        if let (Some(dw), Some(sw)) = (
            LowerCtx::scalar_op_width(&insn, 0),
            LowerCtx::scalar_op_width(&insn, 1),
        ) {
            if let Some(src) = ctx.read_scalar_op(&insn, 1, sw) {
                let res = if dw == sw {
                    src
                } else {
                    let out = ctx.fresh(Ty::Bits(dw));
                    let kind = if mnem == Mnemonic::Movzx {
                        "zext"
                    } else {
                        "sext"
                    };
                    ctx.effects.push(Effect::Cast {
                        out,
                        src,
                        kind: kind.into(),
                    });
                    LowerCtx::atom(out)
                };
                if ctx.write_scalar_op(&insn, 0, res).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
    }

    // 4. Sign extensions: CBW / CWDE / CDQE / CDQ / CQO
    match mnem {
        Mnemonic::Cbw | Mnemonic::Cwde | Mnemonic::Cdqe => {
            let (sw, dw) = match mnem {
                Mnemonic::Cbw => (8, 16),
                Mnemonic::Cwde => (16, 32),
                _ => (32, 64),
            };
            let src = ctx.read_gpr_by_name("rax", sw);
            let out = ctx.fresh(Ty::Bits(dw));
            ctx.effects.push(Effect::Cast {
                out,
                src,
                kind: "sext".into(),
            });
            ctx.write_gpr_by_name("rax", dw, LowerCtx::atom(out));
            return IcedLowerOutcome::Continue { next_pc };
        }
        Mnemonic::Cdq | Mnemonic::Cqo => {
            let w = if mnem == Mnemonic::Cdq { 32 } else { 64 };
            let src = ctx.read_gpr_by_name("rax", w);
            let sign = ctx.emit_alu("ashr", w, src, Atom::int(u64::from(w - 1), w));
            ctx.write_gpr_by_name("rdx", w, sign);
            return IcedLowerOutcome::Continue { next_pc };
        }
        _ => {}
    }

    // 5. BitOps & BMI1 / BMI2: POPCNT, TZCNT, LZCNT, BSWAP, ANDN, BLSI, BLSMSK, BLSR, PDEP, PEXT, MULX, SHLX/SHRX/SARX/RORX
    match mnem {
        Mnemonic::Popcnt | Mnemonic::Tzcnt | Mnemonic::Lzcnt => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if let Some(src) = ctx.read_scalar_op(&insn, 1, w) {
                    let op = match mnem {
                        Mnemonic::Popcnt => "popcnt",
                        Mnemonic::Tzcnt => "ctz",
                        _ => "clz",
                    };
                    let out = ctx.fresh(Ty::Bits(w));
                    ctx.effects.push(Effect::BitOp {
                        out,
                        bit_op: op.into(),
                        src,
                    });
                    if ctx.write_scalar_op(&insn, 0, LowerCtx::atom(out)).is_some() {
                        // ZF set if src==0 (popcnt) or result==0 (tzcnt/lzcnt)
                        let zf = ctx.fresh(Ty::Bool);
                        let chk = if mnem == Mnemonic::Popcnt {
                            src
                        } else {
                            LowerCtx::atom(out)
                        };
                        let dummy = ctx.fresh(Ty::Bits(w));
                        ctx.effects.push(Effect::Alu {
                            out: dummy,
                            alu: "or".into(),
                            lhs: chk,
                            rhs: Atom::int(0, w),
                            flags: vec![("zero".into(), zf)],
                        });
                        ctx.write_flag("ZF", Some(LowerCtx::atom(zf)));
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Bswap => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if let Some(src) = ctx.read_scalar_op(&insn, 0, w) {
                    let out = ctx.fresh(Ty::Bits(w));
                    ctx.effects.push(Effect::BitOp {
                        out,
                        bit_op: "bswap".into(),
                        src,
                    });
                    if ctx.write_scalar_op(&insn, 0, LowerCtx::atom(out)).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Pdep | Mnemonic::Pext => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if let (Some(src), Some(mask_val)) = (
                    ctx.read_scalar_op(&insn, 1, w),
                    ctx.read_scalar_op(&insn, 2, w),
                ) {
                    let out = ctx.fresh(Ty::Bits(w));
                    ctx.effects.push(Effect::BitDeposit {
                        out,
                        dep_op: if mnem == Mnemonic::Pdep {
                            "pdep".into()
                        } else {
                            "pext".into()
                        },
                        src,
                        mask: mask_val,
                    });
                    if ctx.write_scalar_op(&insn, 0, LowerCtx::atom(out)).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Andn => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if let (Some(a), Some(b)) = (
                    ctx.read_scalar_op(&insn, 1, w),
                    ctx.read_scalar_op(&insn, 2, w),
                ) {
                    let all1 = if w == 64 { u64::MAX } else { (1u64 << w) - 1 };
                    let na = ctx.emit_alu("xor", w, a, Atom::int(all1, w));
                    let res = ctx.emit_alu_zf_sf_pf("and", w, na, b);
                    if ctx.write_scalar_op(&insn, 0, res).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Blsi | Mnemonic::Blsmsk | Mnemonic::Blsr => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if let Some(src) = ctx.read_scalar_op(&insn, 1, w) {
                    let res = match mnem {
                        Mnemonic::Blsi => {
                            let neg = ctx.emit_alu("sub", w, Atom::int(0, w), src);
                            ctx.emit_alu_zf_sf_pf("and", w, src, neg)
                        }
                        Mnemonic::Blsmsk => {
                            let m1 = ctx.emit_alu("sub", w, src, Atom::int(1, w));
                            ctx.emit_alu_zf_sf_pf("xor", w, src, m1)
                        }
                        _ => {
                            let m1 = ctx.emit_alu("sub", w, src, Atom::int(1, w));
                            ctx.emit_alu_zf_sf_pf("and", w, src, m1)
                        }
                    };
                    if ctx.write_scalar_op(&insn, 0, res).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Shlx | Mnemonic::Shrx | Mnemonic::Sarx => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if let (Some(src), Some(cnt)) = (
                    ctx.read_scalar_op(&insn, 1, w),
                    ctx.read_scalar_op(&insn, 2, w),
                ) {
                    let op = match mnem {
                        Mnemonic::Shlx => "shl",
                        Mnemonic::Shrx => "lshr",
                        _ => "ashr",
                    };
                    let res = ctx.emit_alu(op, w, src, cnt);
                    if ctx.write_scalar_op(&insn, 0, res).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Rorx => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if let Some(src) = ctx.read_scalar_op(&insn, 1, w) {
                    let imm = u64::from(insn.immediate8()) & u64::from(w - 1);
                    let res = if imm == 0 {
                        src
                    } else {
                        let r = ctx.emit_alu("lshr", w, src, Atom::int(imm, w));
                        let l = ctx.emit_alu("shl", w, src, Atom::int(u64::from(w) - imm, w));
                        ctx.emit_alu("or", w, r, l)
                    };
                    if ctx.write_scalar_op(&insn, 0, res).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Shld | Mnemonic::Shrd if insn.op_count() == 3 => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if matches!(w, 32 | 64) {
                    if let (Some(dst), Some(src)) = (
                        ctx.read_scalar_op(&insn, 0, w),
                        ctx.read_scalar_op(&insn, 1, w),
                    ) {
                        let mask = u64::from(w - 1);
                        let cnt_raw = match insn.op_kind(2) {
                            OpKind::Immediate8 => Some(Atom::int(u64::from(insn.immediate8()), w)),
                            OpKind::Register => Some(ctx.read_gpr_by_name("rcx", w)),
                            _ => None,
                        };
                        if let Some(cnt_r) = cnt_raw {
                            let cnt = ctx.emit_alu("and", w, cnt_r, Atom::int(mask, w));
                            let is_zero = ctx.emit_eq(w, cnt, Atom::int(0, w));
                            let inv = ctx.emit_alu("sub", w, Atom::int(u64::from(w), w), cnt);
                            let inv_m = ctx.emit_alu("and", w, inv, Atom::int(mask, w));
                            let shifted = if mnem == Mnemonic::Shld {
                                let l = ctx.emit_alu("shl", w, dst, cnt);
                                let r = ctx.emit_alu("lshr", w, src, inv_m);
                                ctx.emit_alu("or", w, l, r)
                            } else {
                                let r = ctx.emit_alu("lshr", w, dst, cnt);
                                let l = ctx.emit_alu("shl", w, src, inv_m);
                                ctx.emit_alu("or", w, r, l)
                            };
                            let res = ctx.emit_select(w, is_zero, dst, shifted);
                            let old_zf = ctx.read_flag("ZF");
                            let old_sf = ctx.read_flag("SF");
                            let old_cf = ctx.read_flag("CF");
                            let new_zf = ctx.emit_eq(w, res, Atom::int(0, w));
                            let sign_bit =
                                ctx.emit_alu("lshr", w, res, Atom::int(u64::from(w - 1), w));
                            let sf_eq = ctx.emit_eq(w, sign_bit, Atom::int(0, w));
                            let new_sf_v = ctx.fresh(Ty::Bool);
                            ctx.effects.push(Effect::BoolNot {
                                out: new_sf_v,
                                src: sf_eq,
                            });
                            let new_sf = LowerCtx::atom(new_sf_v);
                            let cf_shift = if mnem == Mnemonic::Shld {
                                inv_m
                            } else {
                                let c1 = ctx.emit_alu("sub", w, cnt, Atom::int(1, w));
                                ctx.emit_alu("and", w, c1, Atom::int(mask, w))
                            };
                            let cf_bit = ctx.emit_alu("lshr", w, dst, cf_shift);
                            let cf_lsb = ctx.emit_alu("and", w, cf_bit, Atom::int(1, w));
                            let cf_eq = ctx.emit_eq(w, cf_lsb, Atom::int(0, w));
                            let new_cf_v = ctx.fresh(Ty::Bool);
                            ctx.effects.push(Effect::BoolNot {
                                out: new_cf_v,
                                src: cf_eq,
                            });
                            let new_cf = LowerCtx::atom(new_cf_v);
                            let zf_v = ctx.fresh(Ty::Bool);
                            ctx.effects.push(Effect::Select {
                                out: zf_v,
                                cond: is_zero,
                                yes: old_zf,
                                no: new_zf,
                            });
                            let sf_v = ctx.fresh(Ty::Bool);
                            ctx.effects.push(Effect::Select {
                                out: sf_v,
                                cond: is_zero,
                                yes: old_sf,
                                no: new_sf,
                            });
                            let cf_v = ctx.fresh(Ty::Bool);
                            ctx.effects.push(Effect::Select {
                                out: cf_v,
                                cond: is_zero,
                                yes: old_cf,
                                no: new_cf,
                            });
                            let zf = LowerCtx::atom(zf_v);
                            let sf = LowerCtx::atom(sf_v);
                            let cf = LowerCtx::atom(cf_v);
                            ctx.write_flag("ZF", Some(zf));
                            ctx.write_flag("SF", Some(sf));
                            ctx.write_flag("CF", Some(cf));
                            ctx.write_flag("OF", None);
                            ctx.write_flag("PF", None);
                            if ctx.write_scalar_op(&insn, 0, res).is_some() {
                                return IcedLowerOutcome::Continue { next_pc };
                            }
                        }
                    }
                }
            }
        }
        Mnemonic::Rol | Mnemonic::Ror => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if let Some(src) = ctx.read_scalar_op(&insn, 0, w) {
                    let raw_cnt64 = match insn.op_kind(1) {
                        OpKind::Immediate8 => Some(Atom::int(u64::from(insn.immediate8()), 64)),
                        OpKind::Register => {
                            let cl = ctx.read_gpr_by_name("rcx", 8);
                            Some(ctx.emit_cast(cl, 64, "zext"))
                        }
                        _ => None,
                    };
                    let imm_cnt = match insn.op_kind(1) {
                        OpKind::Immediate8 => {
                            let mask = if w == 64 { 63u8 } else { 31u8 };
                            Some(insn.immediate8() & mask)
                        }
                        _ => None,
                    };
                    if let Some(raw_cnt64) = raw_cnt64 {
                        let cnt_mask = if w == 64 { 63u64 } else { 31u64 };
                        let cnt = ctx.emit_alu("and", 64, raw_cnt64, Atom::int(cnt_mask, 64));
                        let is_zero = ctx.emit_eq(64, cnt, Atom::int(0, 64));
                        let eff = ctx.emit_alu("and", 64, cnt, Atom::int(u64::from(w - 1), 64));
                        let eff_is_zero = ctx.emit_eq(64, eff, Atom::int(0, 64));
                        let src64 = if w == 64 {
                            src
                        } else {
                            ctx.emit_cast(src, 64, "zext")
                        };
                        let inv = ctx.emit_alu("sub", 64, Atom::int(u64::from(w), 64), eff);
                        let inv_m = ctx.emit_alu("and", 64, inv, Atom::int(63, 64));
                        let rot_raw = if mnem == Mnemonic::Rol {
                            let l = ctx.emit_alu("shl", 64, src64, eff);
                            let r = ctx.emit_alu("lshr", 64, src64, inv_m);
                            ctx.emit_alu("or", 64, l, r)
                        } else {
                            let r = ctx.emit_alu("lshr", 64, src64, eff);
                            let l = ctx.emit_alu("shl", 64, src64, inv_m);
                            ctx.emit_alu("or", 64, r, l)
                        };
                        let rot64 = ctx.emit_select(64, eff_is_zero, src64, rot_raw);
                        let res = if w == 64 {
                            rot64
                        } else {
                            ctx.emit_cast(rot64, w, "trunc")
                        };
                        if ctx.write_scalar_op(&insn, 0, res).is_some() {
                            if imm_cnt == Some(0) {
                                return IcedLowerOutcome::Continue { next_pc };
                            }
                            let msb = ctx.emit_bit64_is_one(rot64, Atom::int(u64::from(w - 1), 64));
                            let (cf_nz, of_nz) = if mnem == Mnemonic::Rol {
                                let lsb = ctx.emit_bit64_is_one(rot64, Atom::int(0, 64));
                                let of = ctx.emit_bool_xor(msb, lsb);
                                (lsb, of)
                            } else {
                                let msb2 =
                                    ctx.emit_bit64_is_one(rot64, Atom::int(u64::from(w - 2), 64));
                                let of = ctx.emit_bool_xor(msb, msb2);
                                (msb, of)
                            };
                            if matches!(imm_cnt, Some(c) if c != 0) {
                                ctx.write_flag("CF", Some(cf_nz));
                                ctx.write_flag("OF", Some(of_nz));
                            } else {
                                let old_cf = ctx.read_flag("CF");
                                let old_of = ctx.read_flag("OF");
                                let cf_final = ctx.emit_select_bool(is_zero, old_cf, cf_nz);
                                let of_final = ctx.emit_select_bool(is_zero, old_of, of_nz);
                                ctx.write_flag("CF", Some(cf_final));
                                ctx.write_flag("OF", Some(of_final));
                            }
                            return IcedLowerOutcome::Continue { next_pc };
                        }
                    }
                }
            }
        }
        Mnemonic::Rcl | Mnemonic::Rcr => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if let Some(src) = ctx.read_scalar_op(&insn, 0, w) {
                    let raw_cnt64 = match insn.op_kind(1) {
                        OpKind::Immediate8 => Some(Atom::int(u64::from(insn.immediate8()), 64)),
                        OpKind::Register => {
                            let cl = ctx.read_gpr_by_name("rcx", 8);
                            Some(ctx.emit_cast(cl, 64, "zext"))
                        }
                        _ => None,
                    };
                    let imm_cnt = match insn.op_kind(1) {
                        OpKind::Immediate8 => {
                            let mask = if w == 64 { 63u8 } else { 31u8 };
                            Some(insn.immediate8() & mask)
                        }
                        _ => None,
                    };
                    if let Some(raw_cnt64) = raw_cnt64 {
                        if imm_cnt == Some(0) {
                            let res = if w == 64 {
                                src
                            } else {
                                let src64 = ctx.emit_cast(src, 64, "zext");
                                ctx.emit_cast(src64, w, "trunc")
                            };
                            if ctx.write_scalar_op(&insn, 0, res).is_some() {
                                return IcedLowerOutcome::Continue { next_pc };
                            }
                        }
                        let cnt_mask = if w == 64 { 63u64 } else { 31u64 };
                        let cnt = ctx.emit_alu("and", 64, raw_cnt64, Atom::int(cnt_mask, 64));
                        let is_zero = ctx.emit_eq(64, cnt, Atom::int(0, 64));
                        let temp_cnt = if w == 8 {
                            let lt18 = ctx.emit_ult(64, cnt, Atom::int(18, 64));
                            let sub18 = ctx.emit_alu("sub", 64, cnt, Atom::int(18, 64));
                            let t1 = ctx.emit_select(64, lt18, cnt, sub18);
                            let lt9 = ctx.emit_ult(64, t1, Atom::int(9, 64));
                            let sub9 = ctx.emit_alu("sub", 64, t1, Atom::int(9, 64));
                            ctx.emit_select(64, lt9, t1, sub9)
                        } else if w == 16 {
                            let lt17 = ctx.emit_ult(64, cnt, Atom::int(17, 64));
                            let sub17 = ctx.emit_alu("sub", 64, cnt, Atom::int(17, 64));
                            ctx.emit_select(64, lt17, cnt, sub17)
                        } else {
                            cnt
                        };
                        let tc_zero = ctx.emit_eq(64, temp_cnt, Atom::int(0, 64));
                        let tc_one = ctx.emit_eq(64, temp_cnt, Atom::int(1, 64));
                        let tc_w = ctx.emit_eq(64, temp_cnt, Atom::int(u64::from(w), 64));
                        let src64 = if w == 64 {
                            src
                        } else {
                            ctx.emit_cast(src, 64, "zext")
                        };
                        let old_cf = ctx.read_flag("CF");
                        let cf_in64 =
                            ctx.emit_select(64, old_cf, Atom::int(1, 64), Atom::int(0, 64));
                        let (rot64, cf_out, of_nz) = if mnem == Mnemonic::Rcl {
                            let w_minus_tc =
                                ctx.emit_alu("sub", 64, Atom::int(u64::from(w), 64), temp_cnt);
                            let cf_pos = ctx.emit_alu("and", 64, w_minus_tc, Atom::int(63, 64));
                            let cf_nz = ctx.emit_bit64_is_one(src64, cf_pos);
                            let sh_tc = ctx.emit_alu("and", 64, temp_cnt, Atom::int(63, 64));
                            let hi_raw = ctx.emit_alu("shl", 64, src64, sh_tc);
                            let hi = ctx.emit_select(64, tc_w, Atom::int(0, 64), hi_raw);
                            let tc_m1 = ctx.emit_alu("sub", 64, temp_cnt, Atom::int(1, 64));
                            let tc_m1_m = ctx.emit_alu("and", 64, tc_m1, Atom::int(63, 64));
                            let cf_part = ctx.emit_alu("shl", 64, cf_in64, tc_m1_m);
                            let wp1_m_tc =
                                ctx.emit_alu("sub", 64, Atom::int(u64::from(w) + 1, 64), temp_cnt);
                            let wp1_m = ctx.emit_alu("and", 64, wp1_m_tc, Atom::int(63, 64));
                            let lo_raw = ctx.emit_alu("lshr", 64, src64, wp1_m);
                            let lo = ctx.emit_select(64, tc_one, Atom::int(0, 64), lo_raw);
                            let comb1 = ctx.emit_alu("or", 64, hi, cf_part);
                            let comb = ctx.emit_alu("or", 64, comb1, lo);
                            let rot = ctx.emit_select(64, tc_zero, src64, comb);
                            let cf_o = ctx.emit_select_bool(tc_zero, old_cf, cf_nz);
                            let msb = ctx.emit_bit64_is_one(rot, Atom::int(u64::from(w - 1), 64));
                            let of = ctx.emit_bool_xor(msb, cf_o);
                            (rot, cf_o, of)
                        } else {
                            let tc_m1 = ctx.emit_alu("sub", 64, temp_cnt, Atom::int(1, 64));
                            let cf_pos = ctx.emit_alu("and", 64, tc_m1, Atom::int(63, 64));
                            let cf_nz = ctx.emit_bit64_is_one(src64, cf_pos);
                            let sh_tc = ctx.emit_alu("and", 64, temp_cnt, Atom::int(63, 64));
                            let lo_raw = ctx.emit_alu("lshr", 64, src64, sh_tc);
                            let lo = ctx.emit_select(64, tc_w, Atom::int(0, 64), lo_raw);
                            let w_minus_tc =
                                ctx.emit_alu("sub", 64, Atom::int(u64::from(w), 64), temp_cnt);
                            let w_m_tc_m = ctx.emit_alu("and", 64, w_minus_tc, Atom::int(63, 64));
                            let cf_part = ctx.emit_alu("shl", 64, cf_in64, w_m_tc_m);
                            let wp1_m_tc =
                                ctx.emit_alu("sub", 64, Atom::int(u64::from(w) + 1, 64), temp_cnt);
                            let wp1_m = ctx.emit_alu("and", 64, wp1_m_tc, Atom::int(63, 64));
                            let hi_raw = ctx.emit_alu("shl", 64, src64, wp1_m);
                            let hi = ctx.emit_select(64, tc_one, Atom::int(0, 64), hi_raw);
                            let comb1 = ctx.emit_alu("or", 64, lo, cf_part);
                            let comb = ctx.emit_alu("or", 64, comb1, hi);
                            let rot = ctx.emit_select(64, tc_zero, src64, comb);
                            let cf_o = ctx.emit_select_bool(tc_zero, old_cf, cf_nz);
                            let msb = ctx.emit_bit64_is_one(rot, Atom::int(u64::from(w - 1), 64));
                            let msb2 = ctx.emit_bit64_is_one(rot, Atom::int(u64::from(w - 2), 64));
                            let of = ctx.emit_bool_xor(msb, msb2);
                            (rot, cf_o, of)
                        };
                        let res = if w == 64 {
                            rot64
                        } else {
                            ctx.emit_cast(rot64, w, "trunc")
                        };
                        if ctx.write_scalar_op(&insn, 0, res).is_some() {
                            if matches!(imm_cnt, Some(c) if c != 0) {
                                ctx.write_flag("CF", Some(cf_out));
                                ctx.write_flag("OF", Some(of_nz));
                            } else {
                                let old_of = ctx.read_flag("OF");
                                let cf_final = ctx.emit_select_bool(is_zero, old_cf, cf_out);
                                let of_final = ctx.emit_select_bool(is_zero, old_of, of_nz);
                                ctx.write_flag("CF", Some(cf_final));
                                ctx.write_flag("OF", Some(of_final));
                            }
                            return IcedLowerOutcome::Continue { next_pc };
                        }
                    }
                }
            }
        }
        Mnemonic::Bsf | Mnemonic::Bsr => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if let (Some(dst_old), Some(src)) = (
                    ctx.read_scalar_op(&insn, 0, w),
                    ctx.read_scalar_op(&insn, 1, w),
                ) {
                    let is_zero = ctx.emit_eq(w, src, Atom::int(0, w));
                    ctx.write_flag("ZF", Some(is_zero));
                    let out = ctx.fresh(Ty::Bits(w));
                    ctx.effects.push(Effect::BitOp {
                        out,
                        bit_op: if mnem == Mnemonic::Bsf {
                            "ctz".into()
                        } else {
                            "clz".into()
                        },
                        src,
                    });
                    let computed = if mnem == Mnemonic::Bsf {
                        LowerCtx::atom(out)
                    } else {
                        ctx.emit_alu(
                            "sub",
                            w,
                            Atom::int(u64::from(w - 1), w),
                            LowerCtx::atom(out),
                        )
                    };
                    let res = ctx.emit_select(w, is_zero, dst_old, computed);
                    if ctx.write_scalar_op(&insn, 0, res).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Bt | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if let Some(src) = ctx.read_scalar_op(&insn, 0, w) {
                    let bit_raw = match insn.op_kind(1) {
                        OpKind::Immediate8 => Some(Atom::int(u64::from(insn.immediate8()), w)),
                        OpKind::Register => ctx.read_scalar_op(&insn, 1, w),
                        _ => None,
                    };
                    if let Some(br) = bit_raw {
                        let bit_idx = ctx.emit_alu("and", w, br, Atom::int(u64::from(w - 1), w));
                        let shifted = ctx.emit_alu("lshr", w, src, bit_idx);
                        let bit_val = ctx.emit_alu("and", w, shifted, Atom::int(1, w));
                        let is_one = ctx.emit_eq(w, bit_val, Atom::int(1, w));
                        ctx.write_flag("CF", Some(is_one));
                        if mnem != Mnemonic::Bt {
                            let mask = ctx.emit_alu("shl", w, Atom::int(1, w), bit_idx);
                            let updated = match mnem {
                                Mnemonic::Bts => ctx.emit_alu("or", w, src, mask),
                                Mnemonic::Btc => ctx.emit_alu("xor", w, src, mask),
                                _ => {
                                    let all1 = if w == 64 { u64::MAX } else { (1u64 << w) - 1 };
                                    let nmask = ctx.emit_alu("xor", w, mask, Atom::int(all1, w));
                                    ctx.emit_alu("and", w, src, nmask)
                                }
                            };
                            if ctx.write_scalar_op(&insn, 0, updated).is_some() {
                                return IcedLowerOutcome::Continue { next_pc };
                            }
                        } else {
                            return IcedLowerOutcome::Continue { next_pc };
                        }
                    }
                }
            }
        }
        Mnemonic::Inc | Mnemonic::Dec => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if let Some(src) = ctx.read_scalar_op(&insn, 0, w) {
                    let out = ctx.fresh(Ty::Bits(w));
                    let zf = ctx.fresh(Ty::Bool);
                    let sf = ctx.fresh(Ty::Bool);
                    let pf = ctx.fresh(Ty::Bool);
                    let of = ctx.fresh(Ty::Bool);
                    let af = ctx.fresh(Ty::Bool);
                    let alu = if mnem == Mnemonic::Inc { "add" } else { "sub" };
                    ctx.effects.push(Effect::Alu {
                        out,
                        alu: alu.into(),
                        lhs: src,
                        rhs: Atom::int(1, w),
                        flags: vec![
                            ("zero".into(), zf),
                            ("sign".into(), sf),
                            ("parity".into(), pf),
                            ("overflow".into(), of),
                            ("aux".into(), af),
                        ],
                    });
                    // INC/DEC preserve CF per x86-64 ISA
                    ctx.write_flag("ZF", Some(LowerCtx::atom(zf)));
                    ctx.write_flag("SF", Some(LowerCtx::atom(sf)));
                    ctx.write_flag("PF", Some(LowerCtx::atom(pf)));
                    ctx.write_flag("OF", Some(LowerCtx::atom(of)));
                    ctx.write_flag("AF", Some(LowerCtx::atom(af)));
                    if ctx.write_scalar_op(&insn, 0, LowerCtx::atom(out)).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Mulx => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                let rdx = ctx.read_gpr_by_name("rdx", w);
                if let Some(src) = ctx.read_scalar_op(&insn, 2, w) {
                    let hi = ctx.fresh(Ty::Bits(w));
                    ctx.effects.push(Effect::MulHigh {
                        out: hi,
                        lhs: rdx,
                        rhs: src,
                        signed: false,
                    });
                    let lo = ctx.emit_alu("mul", w, rdx, src);
                    if ctx.write_scalar_op(&insn, 1, lo).is_some()
                        && ctx.write_scalar_op(&insn, 0, LowerCtx::atom(hi)).is_some()
                    {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        _ => {}
    }

    // 6. Carry-chain ALU: ADC, SBB, ADCX, ADOX
    if matches!(
        mnem,
        Mnemonic::Adc | Mnemonic::Sbb | Mnemonic::Adcx | Mnemonic::Adox
    ) && insn.op_count() == 2
    {
        if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
            if let (Some(lhs), Some(rhs)) = (
                ctx.read_scalar_op(&insn, 0, w),
                ctx.read_scalar_op(&insn, 1, w),
            ) {
                let cin_flag = if mnem == Mnemonic::Adox { "OF" } else { "CF" };
                let cin = ctx.read_flag(cin_flag);
                let out = ctx.fresh(Ty::Bits(w));
                let cf = ctx.fresh(Ty::Bool);
                let zf = ctx.fresh(Ty::Bool);
                let sf = ctx.fresh(Ty::Bool);
                let of = ctx.fresh(Ty::Bool);
                let pf = ctx.fresh(Ty::Bool);
                let af = ctx.fresh(Ty::Bool);
                let alu_op = if mnem == Mnemonic::Sbb { "sbb" } else { "adc" };
                ctx.effects.push(Effect::AluCarry {
                    out,
                    alu: alu_op.into(),
                    lhs,
                    rhs,
                    carry_in: cin,
                    flags: vec![
                        ("carry".into(), cf),
                        ("zero".into(), zf),
                        ("sign".into(), sf),
                        ("overflow".into(), of),
                        ("parity".into(), pf),
                        ("aux".into(), af),
                    ],
                });
                if ctx.write_scalar_op(&insn, 0, LowerCtx::atom(out)).is_some() {
                    if mnem == Mnemonic::Adcx {
                        ctx.write_flag("CF", Some(LowerCtx::atom(cf)));
                    } else if mnem == Mnemonic::Adox {
                        ctx.write_flag("OF", Some(LowerCtx::atom(cf)));
                    } else {
                        ctx.write_flag("CF", Some(LowerCtx::atom(cf)));
                        ctx.write_flag("ZF", Some(LowerCtx::atom(zf)));
                        ctx.write_flag("SF", Some(LowerCtx::atom(sf)));
                        ctx.write_flag("OF", Some(LowerCtx::atom(of)));
                        ctx.write_flag("PF", Some(LowerCtx::atom(pf)));
                        ctx.write_flag("AF", Some(LowerCtx::atom(af)));
                    }
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
    }

    // 7. CMOVcc & SETcc
    if let Some(cond) = ctx.eval_cond_mnemonic(mnem) {
        if insn.op_count() == 1 {
            // SETcc r/m8
            let out = ctx.fresh(Ty::Bits(8));
            ctx.effects.push(Effect::Select {
                out,
                cond,
                yes: Atom::int(1, 8),
                no: Atom::int(0, 8),
            });
            if ctx.write_scalar_op(&insn, 0, LowerCtx::atom(out)).is_some() {
                return IcedLowerOutcome::Continue { next_pc };
            }
        } else if insn.op_count() == 2 {
            // CMOVcc r, r/m
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if let (Some(dst), Some(src)) = (
                    ctx.read_scalar_op(&insn, 0, w),
                    ctx.read_scalar_op(&insn, 1, w),
                ) {
                    let out = ctx.fresh(Ty::Bits(w));
                    ctx.effects.push(Effect::Select {
                        out,
                        cond,
                        yes: src,
                        no: dst,
                    });
                    if ctx.write_scalar_op(&insn, 0, LowerCtx::atom(out)).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
    }

    // 8. Atomics: LOCK XADD / CMPXCHG / CMPXCHG16B / XCHG / LOCK ALU
    if mnem == Mnemonic::Cmpxchg16b {
        if let Some(addr) = ctx.emit_mem_addr(&insn) {
            let exp_lo = ctx.read_gpr_by_name("rax", 64);
            let exp_hi = ctx.read_gpr_by_name("rdx", 64);
            let des_lo = ctx.read_gpr_by_name("rbx", 64);
            let des_hi = ctx.read_gpr_by_name("rcx", 64);
            let out_lo = ctx.fresh(Ty::Bits(64));
            let out_hi = ctx.fresh(Ty::Bits(64));
            let exch = ctx.fresh(Ty::Bool);
            ctx.effects.push(Effect::CmpXchg128 {
                out_lo,
                out_hi,
                exchanged: exch,
                addr,
                exp_lo,
                exp_hi,
                des_lo,
                des_hi,
            });
            let new_rax = ctx.fresh(Ty::Bits(64));
            let new_rdx = ctx.fresh(Ty::Bits(64));
            ctx.effects.push(Effect::Select {
                out: new_rax,
                cond: LowerCtx::atom(exch),
                yes: exp_lo,
                no: LowerCtx::atom(out_lo),
            });
            ctx.effects.push(Effect::Select {
                out: new_rdx,
                cond: LowerCtx::atom(exch),
                yes: exp_hi,
                no: LowerCtx::atom(out_hi),
            });
            ctx.write_gpr_by_name("rax", 64, LowerCtx::atom(new_rax));
            ctx.write_gpr_by_name("rdx", 64, LowerCtx::atom(new_rdx));
            ctx.write_flag("ZF", Some(LowerCtx::atom(exch)));
            return IcedLowerOutcome::Continue { next_pc };
        }
    }
    if mnem == Mnemonic::Cmpxchg && insn.op_count() == 2 {
        if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
            if insn.op_kind(0) == OpKind::Memory {
                if let (Some(addr), Some(desired)) =
                    (ctx.emit_mem_addr(&insn), ctx.read_scalar_op(&insn, 1, w))
                {
                    let expected = ctx.read_gpr_by_name("rax", w);
                    let out = ctx.fresh(Ty::Bits(w));
                    let exch = ctx.fresh(Ty::Bool);
                    ctx.effects.push(Effect::CmpXchg {
                        out,
                        exchanged: exch,
                        addr,
                        expected,
                        desired,
                    });
                    let new_acc = ctx.fresh(Ty::Bits(w));
                    ctx.effects.push(Effect::Select {
                        out: new_acc,
                        cond: LowerCtx::atom(exch),
                        yes: expected,
                        no: LowerCtx::atom(out),
                    });
                    ctx.write_gpr_by_name("rax", w, LowerCtx::atom(new_acc));
                    ctx.write_flag("ZF", Some(LowerCtx::atom(exch)));
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
    }
    if insn.has_lock_prefix()
        && insn.op_kind(0) == OpKind::Memory
        && matches!(
            mnem,
            Mnemonic::Add
                | Mnemonic::Sub
                | Mnemonic::And
                | Mnemonic::Or
                | Mnemonic::Xor
                | Mnemonic::Inc
                | Mnemonic::Dec
        )
    {
        if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
            let rmw_op = match mnem {
                Mnemonic::Add | Mnemonic::Inc => "add",
                Mnemonic::Sub | Mnemonic::Dec => "sub",
                Mnemonic::And => "and",
                Mnemonic::Or => "or",
                _ => "xor",
            };
            let src_opt = if matches!(mnem, Mnemonic::Inc | Mnemonic::Dec) {
                Some(Atom::int(1, w))
            } else {
                ctx.read_scalar_op(&insn, 1, w)
            };
            if let (Some(addr), Some(src)) = (ctx.emit_mem_addr(&insn), src_opt) {
                let old = ctx.fresh(Ty::Bits(w));
                ctx.effects.push(Effect::AtomicRmw {
                    out: old,
                    rmw_op: rmw_op.into(),
                    addr,
                    src,
                });
                // Compute architectural flags from (old op src)
                let res = ctx.fresh(Ty::Bits(w));
                let zf = ctx.fresh(Ty::Bool);
                let sf = ctx.fresh(Ty::Bool);
                let pf = ctx.fresh(Ty::Bool);
                let mut flags = vec![
                    ("zero".into(), zf),
                    ("sign".into(), sf),
                    ("parity".into(), pf),
                ];
                let cf_v = if matches!(mnem, Mnemonic::Add | Mnemonic::Sub) {
                    let cf = ctx.fresh(Ty::Bool);
                    let of = ctx.fresh(Ty::Bool);
                    flags.push((
                        if mnem == Mnemonic::Add {
                            "carry"
                        } else {
                            "borrow"
                        }
                        .into(),
                        cf,
                    ));
                    flags.push(("overflow".into(), of));
                    Some((cf, of))
                } else {
                    None
                };
                ctx.effects.push(Effect::Alu {
                    out: res,
                    alu: rmw_op.into(),
                    lhs: LowerCtx::atom(old),
                    rhs: src,
                    flags,
                });
                ctx.write_flag("ZF", Some(LowerCtx::atom(zf)));
                ctx.write_flag("SF", Some(LowerCtx::atom(sf)));
                ctx.write_flag("PF", Some(LowerCtx::atom(pf)));
                if let Some((cf, of)) = cf_v {
                    ctx.write_flag("CF", Some(LowerCtx::atom(cf)));
                    ctx.write_flag("OF", Some(LowerCtx::atom(of)));
                } else if matches!(mnem, Mnemonic::And | Mnemonic::Or | Mnemonic::Xor) {
                    ctx.write_flag("CF", Some(Atom::bool(false)));
                    ctx.write_flag("OF", Some(Atom::bool(false)));
                }
                return IcedLowerOutcome::Continue { next_pc };
            }
        }
    }
    if mnem == Mnemonic::Xadd && insn.op_count() == 2 {
        if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
            if insn.op_kind(0) == OpKind::Memory {
                if let (Some(addr), Some(src)) =
                    (ctx.emit_mem_addr(&insn), ctx.read_scalar_op(&insn, 1, w))
                {
                    let old = ctx.fresh(Ty::Bits(w));
                    ctx.effects.push(Effect::AtomicRmw {
                        out: old,
                        rmw_op: "add".into(),
                        addr,
                        src,
                    });
                    if ctx.write_scalar_op(&insn, 1, LowerCtx::atom(old)).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
    }
    if mnem == Mnemonic::Xchg && insn.op_count() == 2 {
        if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
            if let (Some(a), Some(b)) = (
                ctx.read_scalar_op(&insn, 0, w),
                ctx.read_scalar_op(&insn, 1, w),
            ) {
                if ctx.write_scalar_op(&insn, 0, b).is_some()
                    && ctx.write_scalar_op(&insn, 1, a).is_some()
                {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
    }

    // 9. SSE / AVX / AVX2 / FMA3 Vector Operations (128-bit & 256-bit!)
    let vec_width = (0..insn.op_count())
        .find_map(|i| match insn.op_kind(i) {
            OpKind::Register => {
                vec_reg_info(insn.op_register(i))
                    .map(|(_, is_ymm)| if is_ymm { 256u16 } else { 128u16 })
            }
            _ => None,
        })
        .unwrap_or(128);

    // 9a. Vector moves (MOVAPS/UPS/DQA/DQU, VMOVAPS/UPS/DQA/DQU)
    if matches!(
        mnem,
        Mnemonic::Movaps
            | Mnemonic::Movups
            | Mnemonic::Movapd
            | Mnemonic::Movupd
            | Mnemonic::Movdqa
            | Mnemonic::Movdqu
            | Mnemonic::Vmovaps
            | Mnemonic::Vmovups
            | Mnemonic::Vmovapd
            | Mnemonic::Vmovupd
            | Mnemonic::Vmovdqa
            | Mnemonic::Vmovdqu
    ) && insn.op_count() == 2
    {
        if let Some(src) = ctx.read_vec_op(&insn, 1, vec_width) {
            if ctx.write_vec_op(&insn, 0, src, vec_width, is_vex).is_some() {
                return IcedLowerOutcome::Continue { next_pc };
            }
        }
    }

    // 9b. Packed integer binary ops (SSE2 + AVX/AVX2)
    let int_bin: Option<(&str, u8)> = match mnem {
        Mnemonic::Paddb | Mnemonic::Vpaddb => Some(("add", 8)),
        Mnemonic::Paddw | Mnemonic::Vpaddw => Some(("add", 16)),
        Mnemonic::Paddd | Mnemonic::Vpaddd => Some(("add", 32)),
        Mnemonic::Paddq | Mnemonic::Vpaddq => Some(("add", 64)),
        Mnemonic::Psubb | Mnemonic::Vpsubb => Some(("sub", 8)),
        Mnemonic::Psubw | Mnemonic::Vpsubw => Some(("sub", 16)),
        Mnemonic::Psubd | Mnemonic::Vpsubd => Some(("sub", 32)),
        Mnemonic::Psubq | Mnemonic::Vpsubq => Some(("sub", 64)),
        Mnemonic::Pmulld | Mnemonic::Vpmulld => Some(("mul_lo", 32)),
        Mnemonic::Pand
        | Mnemonic::Vpand
        | Mnemonic::Andps
        | Mnemonic::Vandps
        | Mnemonic::Andpd
        | Mnemonic::Vandpd => Some(("and", 64)),
        Mnemonic::Pandn
        | Mnemonic::Vpandn
        | Mnemonic::Andnps
        | Mnemonic::Vandnps
        | Mnemonic::Andnpd
        | Mnemonic::Vandnpd => Some(("andn", 64)),
        Mnemonic::Por
        | Mnemonic::Vpor
        | Mnemonic::Orps
        | Mnemonic::Vorps
        | Mnemonic::Orpd
        | Mnemonic::Vorpd => Some(("or", 64)),
        Mnemonic::Pxor
        | Mnemonic::Vpxor
        | Mnemonic::Xorps
        | Mnemonic::Vxorps
        | Mnemonic::Xorpd
        | Mnemonic::Vxorpd => Some(("xor", 64)),
        Mnemonic::Pcmpeqb | Mnemonic::Vpcmpeqb => Some(("cmpeq", 8)),
        Mnemonic::Pcmpeqw | Mnemonic::Vpcmpeqw => Some(("cmpeq", 16)),
        Mnemonic::Pcmpeqd | Mnemonic::Vpcmpeqd => Some(("cmpeq", 32)),
        Mnemonic::Pcmpeqq | Mnemonic::Vpcmpeqq => Some(("cmpeq", 64)),
        Mnemonic::Pcmpgtb | Mnemonic::Vpcmpgtb => Some(("cmpgt_s", 8)),
        Mnemonic::Pcmpgtw | Mnemonic::Vpcmpgtw => Some(("cmpgt_s", 16)),
        Mnemonic::Pcmpgtd | Mnemonic::Vpcmpgtd => Some(("cmpgt_s", 32)),
        Mnemonic::Pcmpgtq | Mnemonic::Vpcmpgtq => Some(("cmpgt_s", 64)),
        Mnemonic::Pminub | Mnemonic::Vpminub => Some(("min_u", 8)),
        Mnemonic::Pmaxub | Mnemonic::Vpmaxub => Some(("max_u", 8)),
        Mnemonic::Pminsw | Mnemonic::Vpminsw => Some(("min_s", 16)),
        Mnemonic::Pmaxsw | Mnemonic::Vpmaxsw => Some(("max_s", 16)),
        Mnemonic::Pminsd | Mnemonic::Vpminsd => Some(("min_s", 32)),
        Mnemonic::Pmaxsd | Mnemonic::Vpmaxsd => Some(("max_s", 32)),
        Mnemonic::Pminud | Mnemonic::Vpminud => Some(("min_u", 32)),
        Mnemonic::Pmaxud | Mnemonic::Vpmaxud => Some(("max_u", 32)),
        _ => None,
    };
    if let Some((iop, elem_bits)) = int_bin {
        let (lhs_idx, rhs_idx) = if insn.op_count() == 3 { (1, 2) } else { (0, 1) };
        if let (Some(lhs), Some(rhs)) = (
            ctx.read_vec_op(&insn, lhs_idx, vec_width),
            ctx.read_vec_op(&insn, rhs_idx, vec_width),
        ) {
            let out = ctx.vfresh();
            ctx.effects.push(Effect::VIntBin {
                out,
                iop: iop.into(),
                elem_bits,
                width: vec_width,
                lhs,
                rhs,
            });
            if ctx.write_vec_op(&insn, 0, out, vec_width, is_vex).is_some() {
                return IcedLowerOutcome::Continue { next_pc };
            }
        }
    }

    // 9c. Packed FP binary ops (SSE/SSE2/AVX)
    let fp_bin: Option<(&str, u8)> = match mnem {
        Mnemonic::Addps | Mnemonic::Vaddps => Some(("add", 32)),
        Mnemonic::Subps | Mnemonic::Vsubps => Some(("sub", 32)),
        Mnemonic::Mulps | Mnemonic::Vmulps => Some(("mul", 32)),
        Mnemonic::Divps | Mnemonic::Vdivps => Some(("div", 32)),
        Mnemonic::Minps | Mnemonic::Vminps => Some(("min", 32)),
        Mnemonic::Maxps | Mnemonic::Vmaxps => Some(("max", 32)),
        Mnemonic::Addpd | Mnemonic::Vaddpd => Some(("add", 64)),
        Mnemonic::Subpd | Mnemonic::Vsubpd => Some(("sub", 64)),
        Mnemonic::Mulpd | Mnemonic::Vmulpd => Some(("mul", 64)),
        Mnemonic::Divpd | Mnemonic::Vdivpd => Some(("div", 64)),
        Mnemonic::Minpd | Mnemonic::Vminpd => Some(("min", 64)),
        Mnemonic::Maxpd | Mnemonic::Vmaxpd => Some(("max", 64)),
        _ => None,
    };
    if let Some((fop, elem_bits)) = fp_bin {
        let (lhs_idx, rhs_idx) = if insn.op_count() == 3 { (1, 2) } else { (0, 1) };
        if let (Some(lhs), Some(rhs)) = (
            ctx.read_vec_op(&insn, lhs_idx, vec_width),
            ctx.read_vec_op(&insn, rhs_idx, vec_width),
        ) {
            let out = ctx.vfresh();
            ctx.effects.push(Effect::VFpBin {
                out,
                fop: fop.into(),
                elem_bits,
                width: vec_width,
                lhs,
                rhs,
            });
            if ctx.write_vec_op(&insn, 0, out, vec_width, is_vex).is_some() {
                return IcedLowerOutcome::Continue { next_pc };
            }
        }
    }

    // 9c-sqrt. Packed FP square root (SSE/SSE2/AVX: SQRTPS/SQRTPD/VSQRTPS/VSQRTPD)
    let fp_sqrt_elem_bits: Option<u8> = match mnem {
        Mnemonic::Sqrtps | Mnemonic::Vsqrtps => Some(32),
        Mnemonic::Sqrtpd | Mnemonic::Vsqrtpd => Some(64),
        _ => None,
    };
    if let Some(elem_bits) = fp_sqrt_elem_bits {
        if insn.op_count() == 2 {
            if let Some(src) = ctx.read_vec_op(&insn, 1, vec_width) {
                let out = ctx.vfresh();
                ctx.effects.push(Effect::VFpSqrt {
                    out,
                    elem_bits,
                    width: vec_width,
                    src,
                });
                if ctx.write_vec_op(&insn, 0, out, vec_width, is_vex).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
    }

    // 9d. FMA3 (VFMADD/VFMSUB/VFNMADD/VFNMSUB 132/213/231 PS/PD/SS/SD)
    type FmaSpec<'a> = (&'a str, u8, u16, (u32, u32, u32));
    let fma_info: Option<FmaSpec<'_>> = match mnem {
        Mnemonic::Vfmadd132ps => Some(("fmadd", 32, vec_width, (0, 2, 1))),
        Mnemonic::Vfmadd213ps => Some(("fmadd", 32, vec_width, (1, 0, 2))),
        Mnemonic::Vfmadd231ps => Some(("fmadd", 32, vec_width, (1, 2, 0))),
        Mnemonic::Vfmadd132pd => Some(("fmadd", 64, vec_width, (0, 2, 1))),
        Mnemonic::Vfmadd213pd => Some(("fmadd", 64, vec_width, (1, 0, 2))),
        Mnemonic::Vfmadd231pd => Some(("fmadd", 64, vec_width, (1, 2, 0))),
        Mnemonic::Vfmadd132ss => Some(("fmadd", 32, 32, (0, 2, 1))),
        Mnemonic::Vfmadd213ss => Some(("fmadd", 32, 32, (1, 0, 2))),
        Mnemonic::Vfmadd231ss => Some(("fmadd", 32, 32, (1, 2, 0))),
        Mnemonic::Vfmadd132sd => Some(("fmadd", 64, 64, (0, 2, 1))),
        Mnemonic::Vfmadd213sd => Some(("fmadd", 64, 64, (1, 0, 2))),
        Mnemonic::Vfmadd231sd => Some(("fmadd", 64, 64, (1, 2, 0))),
        Mnemonic::Vfmsub213ps => Some(("fmsub", 32, vec_width, (1, 0, 2))),
        Mnemonic::Vfmsub231ps => Some(("fmsub", 32, vec_width, (1, 2, 0))),
        Mnemonic::Vfmsub213pd => Some(("fmsub", 64, vec_width, (1, 0, 2))),
        Mnemonic::Vfmsub231pd => Some(("fmsub", 64, vec_width, (1, 2, 0))),
        Mnemonic::Vfnmadd213ps => Some(("fnmadd", 32, vec_width, (1, 0, 2))),
        Mnemonic::Vfnmadd231ps => Some(("fnmadd", 32, vec_width, (1, 2, 0))),
        Mnemonic::Vfnmadd213pd => Some(("fnmadd", 64, vec_width, (1, 0, 2))),
        Mnemonic::Vfnmadd231pd => Some(("fnmadd", 64, vec_width, (1, 2, 0))),
        _ => None,
    };
    if let Some((fma_op, elem_bits, width, (ai, bi, ci))) = fma_info {
        let rw = if width <= 64 { 128 } else { width };
        if let (Some(a), Some(b), Some(c)) = (
            ctx.read_vec_op(&insn, ai, rw),
            ctx.read_vec_op(&insn, bi, rw),
            ctx.read_vec_op(&insn, ci, rw),
        ) {
            let out = ctx.vfresh();
            ctx.effects.push(Effect::VFma {
                out,
                fma_op: fma_op.into(),
                elem_bits,
                width,
                a,
                b,
                c,
            });
            if ctx.write_vec_op(&insn, 0, out, rw, is_vex).is_some() {
                return IcedLowerOutcome::Continue { next_pc };
            }
        }
    }

    // 9d-v3. Packed integer shifts by immediate or vector count (PSLLW/D/Q, PSRLW/D/Q, PSRAW/D + VEX)
    if let Some((sop, elem_bits)) = match mnem {
        Mnemonic::Psllw | Mnemonic::Vpsllw => Some(("shl", 16u8)),
        Mnemonic::Pslld | Mnemonic::Vpslld => Some(("shl", 32u8)),
        Mnemonic::Psllq | Mnemonic::Vpsllq => Some(("shl", 64u8)),
        Mnemonic::Psrlw | Mnemonic::Vpsrlw => Some(("lshr", 16u8)),
        Mnemonic::Psrld | Mnemonic::Vpsrld => Some(("lshr", 32u8)),
        Mnemonic::Psrlq | Mnemonic::Vpsrlq => Some(("lshr", 64u8)),
        Mnemonic::Psraw | Mnemonic::Vpsraw => Some(("ashr", 16u8)),
        Mnemonic::Psrad | Mnemonic::Vpsrad => Some(("ashr", 32u8)),
        _ => None,
    } {
        let (src_idx, cnt_idx) = if insn.op_count() == 3 { (1, 2) } else { (0, 1) };
        if insn.op_kind(cnt_idx) == OpKind::Immediate8 {
            if let Some(src) = ctx.read_vec_op(&insn, src_idx, vec_width) {
                let out = ctx.vfresh();
                ctx.effects.push(Effect::VIntShift {
                    out,
                    sop: sop.into(),
                    elem_bits,
                    width: vec_width,
                    src,
                    count: Atom::int(u64::from(insn.immediate8()), 64),
                });
                if ctx.write_vec_op(&insn, 0, out, vec_width, is_vex).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
    }

    // 9e. Shuffles & Broadcasts (PSHUFD/VPSHUFD, PSHUFB/VPSHUFB, VPBROADCASTD/Q, VPERM2I128)
    match mnem {
        Mnemonic::Packuswb
        | Mnemonic::Vpackuswb
        | Mnemonic::Packsswb
        | Mnemonic::Vpacksswb
        | Mnemonic::Packssdw
        | Mnemonic::Vpackssdw
        | Mnemonic::Packusdw
        | Mnemonic::Vpackusdw
        | Mnemonic::Punpcklbw
        | Mnemonic::Vpunpcklbw
        | Mnemonic::Punpcklwd
        | Mnemonic::Vpunpcklwd
        | Mnemonic::Punpckldq
        | Mnemonic::Vpunpckldq
        | Mnemonic::Unpcklps
        | Mnemonic::Vunpcklps
        | Mnemonic::Punpcklqdq
        | Mnemonic::Vpunpcklqdq
        | Mnemonic::Unpcklpd
        | Mnemonic::Vunpcklpd
        | Mnemonic::Punpckhbw
        | Mnemonic::Vpunpckhbw
        | Mnemonic::Punpckhwd
        | Mnemonic::Vpunpckhwd
        | Mnemonic::Punpckhdq
        | Mnemonic::Vpunpckhdq
        | Mnemonic::Unpckhps
        | Mnemonic::Vunpckhps
        | Mnemonic::Punpckhqdq
        | Mnemonic::Vpunpckhqdq
        | Mnemonic::Unpckhpd
        | Mnemonic::Vunpckhpd
        | Mnemonic::Movlhps
        | Mnemonic::Vmovlhps
        | Mnemonic::Movhlps
        | Mnemonic::Vmovhlps => {
            let (li, ri) = if insn.op_count() == 3 { (1, 2) } else { (0, 1) };
            let kind = match mnem {
                Mnemonic::Packuswb | Mnemonic::Vpackuswb => "packuswb",
                Mnemonic::Packsswb | Mnemonic::Vpacksswb => "packsswb",
                Mnemonic::Packssdw | Mnemonic::Vpackssdw => "packssdw",
                Mnemonic::Packusdw | Mnemonic::Vpackusdw => "packusdw",
                Mnemonic::Punpcklbw | Mnemonic::Vpunpcklbw => "punpcklbw",
                Mnemonic::Punpcklwd | Mnemonic::Vpunpcklwd => "punpcklwd",
                Mnemonic::Punpckldq
                | Mnemonic::Vpunpckldq
                | Mnemonic::Unpcklps
                | Mnemonic::Vunpcklps => "punpckldq",
                Mnemonic::Punpcklqdq
                | Mnemonic::Vpunpcklqdq
                | Mnemonic::Unpcklpd
                | Mnemonic::Vunpcklpd => "punpcklqdq",
                Mnemonic::Punpckhbw | Mnemonic::Vpunpckhbw => "punpckhbw",
                Mnemonic::Punpckhwd | Mnemonic::Vpunpckhwd => "punpckhwd",
                Mnemonic::Punpckhdq
                | Mnemonic::Vpunpckhdq
                | Mnemonic::Unpckhps
                | Mnemonic::Vunpckhps => "punpckhdq",
                Mnemonic::Punpckhqdq
                | Mnemonic::Vpunpckhqdq
                | Mnemonic::Unpckhpd
                | Mnemonic::Vunpckhpd => "punpckhqdq",
                Mnemonic::Movlhps | Mnemonic::Vmovlhps => "movlhps",
                _ => "movhlps",
            };
            if let (Some(l), Some(r)) = (
                ctx.read_vec_op(&insn, li, vec_width),
                ctx.read_vec_op(&insn, ri, vec_width),
            ) {
                let out = ctx.vfresh();
                ctx.effects.push(Effect::VShuffle {
                    out,
                    kind: kind.into(),
                    width: vec_width,
                    lhs: l,
                    rhs: r,
                    imm8: 0,
                });
                if ctx.write_vec_op(&insn, 0, out, vec_width, is_vex).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        Mnemonic::Pextrw | Mnemonic::Vpextrw => {
            if insn.op_kind(0) == OpKind::Register {
                if let Some(src) = ctx.read_vec_op(&insn, 1, 128) {
                    let out = ctx.fresh(Ty::Bits(64));
                    ctx.effects.push(Effect::VPextrW {
                        out,
                        src,
                        imm8: insn.immediate8() & 7,
                    });
                    if ctx
                        .write_gpr(
                            insn.op0_register(),
                            Atom::Value {
                                id: out.id,
                                ty: out.ty,
                            },
                        )
                        .is_some()
                    {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Vextracti128 | Mnemonic::Vextractf128 => {
            if let Some(src) = ctx.read_vec_op(&insn, 1, 256) {
                let imm = insn.immediate8() & 1;
                let out = ctx.vfresh();
                // perm2i128 with imm8 = 0x80 | imm places lane `imm` in low 128 bits and zeros high 128 bits.
                ctx.effects.push(Effect::VShuffle {
                    out,
                    kind: "perm2i128".into(),
                    width: 256,
                    lhs: src,
                    rhs: src,
                    imm8: 0x80 | imm,
                });
                if ctx.write_vec_op(&insn, 0, out, 128, true).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        Mnemonic::Psadbw
        | Mnemonic::Vpsadbw
        | Mnemonic::Aesenc
        | Mnemonic::Vaesenc
        | Mnemonic::Aesenclast
        | Mnemonic::Vaesenclast
        | Mnemonic::Aesdec
        | Mnemonic::Vaesdec
        | Mnemonic::Aesdeclast
        | Mnemonic::Vaesdeclast => {
            let (li, ri) = if insn.op_count() == 3 { (1, 2) } else { (0, 1) };
            let kind = match mnem {
                Mnemonic::Psadbw | Mnemonic::Vpsadbw => "psadbw",
                Mnemonic::Aesenc | Mnemonic::Vaesenc => "aesenc",
                Mnemonic::Aesenclast | Mnemonic::Vaesenclast => "aesenclast",
                Mnemonic::Aesdec | Mnemonic::Vaesdec => "aesdec",
                _ => "aesdeclast",
            };
            if let (Some(l), Some(r)) = (
                ctx.read_vec_op(&insn, li, vec_width),
                ctx.read_vec_op(&insn, ri, vec_width),
            ) {
                let out = ctx.vfresh();
                ctx.effects.push(Effect::VShuffle {
                    out,
                    kind: kind.into(),
                    width: vec_width,
                    lhs: l,
                    rhs: r,
                    imm8: 0,
                });
                if ctx.write_vec_op(&insn, 0, out, vec_width, is_vex).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        Mnemonic::Aesimc
        | Mnemonic::Vaesimc
        | Mnemonic::Aeskeygenassist
        | Mnemonic::Vaeskeygenassist => {
            let kind = match mnem {
                Mnemonic::Aesimc | Mnemonic::Vaesimc => "aesimc",
                _ => "aeskeygenassist",
            };
            let imm8 = if matches!(mnem, Mnemonic::Aeskeygenassist | Mnemonic::Vaeskeygenassist) {
                insn.immediate8()
            } else {
                0
            };
            if let Some(src) = ctx.read_vec_op(&insn, 1, vec_width) {
                let out = ctx.vfresh();
                ctx.effects.push(Effect::VShuffle {
                    out,
                    kind: kind.into(),
                    width: vec_width,
                    lhs: src,
                    rhs: src,
                    imm8,
                });
                if ctx.write_vec_op(&insn, 0, out, vec_width, is_vex).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        Mnemonic::Shufps
        | Mnemonic::Vshufps
        | Mnemonic::Shufpd
        | Mnemonic::Vshufpd
        | Mnemonic::Palignr
        | Mnemonic::Vpalignr
        | Mnemonic::Pclmulqdq
        | Mnemonic::Vpclmulqdq => {
            let (li, ri) = if insn.op_count() == 4 { (1, 2) } else { (0, 1) };
            let kind = match mnem {
                Mnemonic::Shufps | Mnemonic::Vshufps => "shufps",
                Mnemonic::Shufpd | Mnemonic::Vshufpd => "shufpd",
                Mnemonic::Pclmulqdq | Mnemonic::Vpclmulqdq => "pclmulqdq",
                _ => "palignr",
            };
            if let (Some(l), Some(r)) = (
                ctx.read_vec_op(&insn, li, vec_width),
                ctx.read_vec_op(&insn, ri, vec_width),
            ) {
                let out = ctx.vfresh();
                ctx.effects.push(Effect::VShuffle {
                    out,
                    kind: kind.into(),
                    width: vec_width,
                    lhs: l,
                    rhs: r,
                    imm8: insn.immediate8(),
                });
                if ctx.write_vec_op(&insn, 0, out, vec_width, is_vex).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        Mnemonic::Pshuflw
        | Mnemonic::Vpshuflw
        | Mnemonic::Pshufhw
        | Mnemonic::Vpshufhw
        | Mnemonic::Movddup
        | Mnemonic::Vmovddup
        | Mnemonic::Movsldup
        | Mnemonic::Vmovsldup
        | Mnemonic::Movshdup
        | Mnemonic::Vmovshdup => {
            let kind = match mnem {
                Mnemonic::Pshuflw | Mnemonic::Vpshuflw => "pshuflw",
                Mnemonic::Pshufhw | Mnemonic::Vpshufhw => "pshufhw",
                Mnemonic::Movddup | Mnemonic::Vmovddup => "movddup",
                Mnemonic::Movsldup | Mnemonic::Vmovsldup => "movsldup",
                _ => "movshdup",
            };
            let imm8 = if matches!(
                mnem,
                Mnemonic::Pshuflw | Mnemonic::Vpshuflw | Mnemonic::Pshufhw | Mnemonic::Vpshufhw
            ) {
                insn.immediate8()
            } else {
                0
            };
            if let Some(src) = ctx.read_vec_op(&insn, 1, vec_width) {
                let out = ctx.vfresh();
                ctx.effects.push(Effect::VShuffle {
                    out,
                    kind: kind.into(),
                    width: vec_width,
                    lhs: src,
                    rhs: src,
                    imm8,
                });
                if ctx.write_vec_op(&insn, 0, out, vec_width, is_vex).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        Mnemonic::Psrldq | Mnemonic::Vpsrldq | Mnemonic::Pslldq | Mnemonic::Vpslldq => {
            let src_idx = if insn.op_count() == 3 { 1 } else { 0 };
            let kind = if matches!(mnem, Mnemonic::Psrldq | Mnemonic::Vpsrldq) {
                "psrldq"
            } else {
                "pslldq"
            };
            if let Some(src) = ctx.read_vec_op(&insn, src_idx, vec_width) {
                let out = ctx.vfresh();
                ctx.effects.push(Effect::VShuffle {
                    out,
                    kind: kind.into(),
                    width: vec_width,
                    lhs: src,
                    rhs: src,
                    imm8: insn.immediate8(),
                });
                if ctx.write_vec_op(&insn, 0, out, vec_width, is_vex).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        Mnemonic::Pmuludq
        | Mnemonic::Vpmuludq
        | Mnemonic::Pmuldq
        | Mnemonic::Vpmuldq
        | Mnemonic::Pmulhw
        | Mnemonic::Vpmulhw
        | Mnemonic::Pmulhuw
        | Mnemonic::Vpmulhuw
        | Mnemonic::Pmaddwd
        | Mnemonic::Vpmaddwd
        | Mnemonic::Haddpd
        | Mnemonic::Vhaddpd
        | Mnemonic::Haddps
        | Mnemonic::Vhaddps
        | Mnemonic::Hsubpd
        | Mnemonic::Vhsubpd
        | Mnemonic::Hsubps
        | Mnemonic::Vhsubps
        | Mnemonic::Paddsb
        | Mnemonic::Vpaddsb
        | Mnemonic::Paddsw
        | Mnemonic::Vpaddsw
        | Mnemonic::Paddusb
        | Mnemonic::Vpaddusb
        | Mnemonic::Paddusw
        | Mnemonic::Vpaddusw
        | Mnemonic::Psubsb
        | Mnemonic::Vpsubsb
        | Mnemonic::Psubsw
        | Mnemonic::Vpsubsw
        | Mnemonic::Psubusb
        | Mnemonic::Vpsubusb
        | Mnemonic::Psubusw
        | Mnemonic::Vpsubusw => {
            let (li, ri) = if insn.op_count() == 3 { (1, 2) } else { (0, 1) };
            let kind = match mnem {
                Mnemonic::Pmuludq | Mnemonic::Vpmuludq => "pmuludq",
                Mnemonic::Pmuldq | Mnemonic::Vpmuldq => "pmuldq",
                Mnemonic::Pmulhw | Mnemonic::Vpmulhw => "pmulhw",
                Mnemonic::Pmulhuw | Mnemonic::Vpmulhuw => "pmulhuw",
                Mnemonic::Pmaddwd | Mnemonic::Vpmaddwd => "pmaddwd",
                Mnemonic::Haddpd | Mnemonic::Vhaddpd => "haddpd",
                Mnemonic::Haddps | Mnemonic::Vhaddps => "haddps",
                Mnemonic::Hsubpd | Mnemonic::Vhsubpd => "hsubpd",
                Mnemonic::Hsubps | Mnemonic::Vhsubps => "hsubps",
                Mnemonic::Paddsb | Mnemonic::Vpaddsb => "paddsb",
                Mnemonic::Paddsw | Mnemonic::Vpaddsw => "paddsw",
                Mnemonic::Paddusb | Mnemonic::Vpaddusb => "paddusb",
                Mnemonic::Paddusw | Mnemonic::Vpaddusw => "paddusw",
                Mnemonic::Psubsb | Mnemonic::Vpsubsb => "psubsb",
                Mnemonic::Psubsw | Mnemonic::Vpsubsw => "psubsw",
                Mnemonic::Psubusb | Mnemonic::Vpsubusb => "psubusb",
                _ => "psubusw",
            };
            if let (Some(l), Some(r)) = (
                ctx.read_vec_op(&insn, li, vec_width),
                ctx.read_vec_op(&insn, ri, vec_width),
            ) {
                let out = ctx.vfresh();
                ctx.effects.push(Effect::VShuffle {
                    out,
                    kind: kind.into(),
                    width: vec_width,
                    lhs: l,
                    rhs: r,
                    imm8: 0,
                });
                if ctx.write_vec_op(&insn, 0, out, vec_width, is_vex).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        Mnemonic::Cvtdq2pd
        | Mnemonic::Vcvtdq2pd
        | Mnemonic::Cvtdq2ps
        | Mnemonic::Vcvtdq2ps
        | Mnemonic::Cvtpd2dq
        | Mnemonic::Vcvtpd2dq
        | Mnemonic::Cvttpd2dq
        | Mnemonic::Vcvttpd2dq
        | Mnemonic::Cvtps2dq
        | Mnemonic::Vcvtps2dq
        | Mnemonic::Cvttps2dq
        | Mnemonic::Vcvttps2dq
        | Mnemonic::Cvtps2pd
        | Mnemonic::Vcvtps2pd
        | Mnemonic::Cvtpd2ps
        | Mnemonic::Vcvtpd2ps => {
            let kind = match mnem {
                Mnemonic::Cvtdq2pd | Mnemonic::Vcvtdq2pd => "cvtdq2pd",
                Mnemonic::Cvtdq2ps | Mnemonic::Vcvtdq2ps => "cvtdq2ps",
                Mnemonic::Cvtpd2dq | Mnemonic::Vcvtpd2dq => "cvtpd2dq",
                Mnemonic::Cvttpd2dq | Mnemonic::Vcvttpd2dq => "cvttpd2dq",
                Mnemonic::Cvtps2dq | Mnemonic::Vcvtps2dq => "cvtps2dq",
                Mnemonic::Cvttps2dq | Mnemonic::Vcvttps2dq => "cvttps2dq",
                Mnemonic::Cvtps2pd | Mnemonic::Vcvtps2pd => "cvtps2pd",
                _ => "cvtpd2ps",
            };
            let src_w = if matches!(
                mnem,
                Mnemonic::Cvtdq2pd | Mnemonic::Vcvtdq2pd | Mnemonic::Cvtps2pd | Mnemonic::Vcvtps2pd
            ) {
                128
            } else {
                vec_width
            };
            let dst_w = if matches!(
                mnem,
                Mnemonic::Cvtpd2dq
                    | Mnemonic::Vcvtpd2dq
                    | Mnemonic::Cvttpd2dq
                    | Mnemonic::Vcvttpd2dq
                    | Mnemonic::Cvtpd2ps
                    | Mnemonic::Vcvtpd2ps
            ) {
                128
            } else {
                vec_width
            };
            if let Some(src) = ctx.read_vec_op(&insn, 1, src_w) {
                let out = ctx.vfresh();
                ctx.effects.push(Effect::VShuffle {
                    out,
                    kind: kind.into(),
                    width: vec_width,
                    lhs: src,
                    rhs: src,
                    imm8: 0,
                });
                if ctx.write_vec_op(&insn, 0, out, dst_w, is_vex).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        Mnemonic::Pshufd | Mnemonic::Vpshufd => {
            if let Some(src) = ctx.read_vec_op(&insn, 1, vec_width) {
                let imm8 = insn.immediate8();
                let out = ctx.vfresh();
                ctx.effects.push(Effect::VShuffle {
                    out,
                    kind: "pshufd".into(),
                    width: vec_width,
                    lhs: src,
                    rhs: src,
                    imm8,
                });
                if ctx.write_vec_op(&insn, 0, out, vec_width, is_vex).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        Mnemonic::Pshufb | Mnemonic::Vpshufb => {
            let (li, ri) = if insn.op_count() == 3 { (1, 2) } else { (0, 1) };
            if let (Some(l), Some(r)) = (
                ctx.read_vec_op(&insn, li, vec_width),
                ctx.read_vec_op(&insn, ri, vec_width),
            ) {
                let out = ctx.vfresh();
                ctx.effects.push(Effect::VShuffle {
                    out,
                    kind: "pshufb".into(),
                    width: vec_width,
                    lhs: l,
                    rhs: r,
                    imm8: 0,
                });
                if ctx.write_vec_op(&insn, 0, out, vec_width, is_vex).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        Mnemonic::Pcmpistri
        | Mnemonic::Vpcmpistri
        | Mnemonic::Pcmpestri
        | Mnemonic::Vpcmpestri
        | Mnemonic::Pcmpestri64
        | Mnemonic::Vpcmpestri64 => {
            if let (Some(l), Some(r)) = (
                ctx.read_vec_op(&insn, 0, 128),
                ctx.read_vec_op(&insn, 1, 128),
            ) {
                let imm8 = insn.immediate8();
                let kind = match mnem {
                    Mnemonic::Pcmpistri | Mnemonic::Vpcmpistri => "pcmpistri",
                    Mnemonic::Pcmpestri64 | Mnemonic::Vpcmpestri64 => "pcmpestri64",
                    _ => {
                        let is_64len = matches!(
                            insn.code(),
                            iced_x86::Code::Pcmpestri64_xmm_xmmm128_imm8
                                | iced_x86::Code::VEX_Vpcmpestri64_xmm_xmmm128_imm8
                        );
                        if is_64len {
                            "pcmpestri64"
                        } else {
                            "pcmpestri32"
                        }
                    }
                };
                let vout = ctx.vfresh();
                ctx.effects.push(Effect::VShuffle {
                    out: vout,
                    kind: kind.into(),
                    width: 128,
                    lhs: l,
                    rhs: r,
                    imm8,
                });
                let packed = ctx.fresh(Ty::Bits(32));
                ctx.effects.push(Effect::VExtractD {
                    out: packed,
                    src: vout,
                });
                let packed_atom = LowerCtx::atom(packed);

                let idx32 = ctx.emit_alu("and", 32, packed_atom, Atom::int(0xff, 32));
                ctx.effects.push(Effect::WriteReg {
                    reg: "rcx".into(),
                    src: idx32,
                    policy: "zero_extend".into(),
                    lsb: 0,
                });

                for (bit, fname) in [(8u64, "CF"), (9u64, "ZF"), (10u64, "SF"), (11u64, "OF")] {
                    let masked = ctx.emit_alu("and", 32, packed_atom, Atom::int(1u64 << bit, 32));
                    let is_zero = ctx.emit_eq(32, masked, Atom::int(0, 32));
                    let fval = ctx.fresh(Ty::Bool);
                    ctx.effects.push(Effect::BoolNot {
                        out: fval,
                        src: is_zero,
                    });
                    ctx.write_flag(fname, Some(LowerCtx::atom(fval)));
                }
                ctx.write_flag("AF", Some(Atom::bool(false)));
                ctx.write_flag("PF", Some(Atom::bool(false)));
                return IcedLowerOutcome::Continue { next_pc };
            }
        }
        Mnemonic::Pmovmskb | Mnemonic::Vpmovmskb => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                let is_256 =
                    insn.op_kind(1) == OpKind::Register && insn.op_register(1).size() == 32;
                let vw = if is_256 { 256 } else { 128 };
                if let Some(src) = ctx.read_vec_op(&insn, 1, vw) {
                    let out = ctx.fresh(Ty::Bits(w));
                    if is_256 {
                        ctx.effects.push(Effect::VPmovmskb256 { out, src });
                    } else {
                        ctx.effects.push(Effect::VPmovmskb { out, src });
                    }
                    if ctx.write_scalar_op(&insn, 0, LowerCtx::atom(out)).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Vpbroadcastb
        | Mnemonic::Vpbroadcastw
        | Mnemonic::Vpbroadcastd
        | Mnemonic::Vpbroadcastq => {
            let (kind, elem_bits): (&str, u8) = match mnem {
                Mnemonic::Vpbroadcastb => ("broadcast_8", 8),
                Mnemonic::Vpbroadcastw => ("broadcast_16", 16),
                Mnemonic::Vpbroadcastd => ("broadcast_32", 32),
                _ => ("broadcast_64", 64),
            };
            let src_opt = if insn.op_kind(1) == OpKind::Memory {
                ctx.read_scalar_op(&insn, 1, elem_bits).map(|val| {
                    let v64 = if elem_bits < 64 {
                        let z = ctx.fresh(Ty::Bits(64));
                        ctx.effects.push(Effect::Cast {
                            out: z,
                            src: val,
                            kind: "zext".into(),
                        });
                        LowerCtx::atom(z)
                    } else {
                        val
                    };
                    let v = ctx.vfresh();
                    ctx.effects.push(Effect::VMovD { out: v, src: v64 });
                    v
                })
            } else {
                ctx.read_vec_op(&insn, 1, 128)
            };
            if let Some(src) = src_opt {
                let out = ctx.vfresh();
                ctx.effects.push(Effect::VShuffle {
                    out,
                    kind: kind.into(),
                    width: vec_width,
                    lhs: src,
                    rhs: src,
                    imm8: 0,
                });
                if ctx.write_vec_op(&insn, 0, out, vec_width, is_vex).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        Mnemonic::Vperm2i128 | Mnemonic::Vperm2f128 => {
            if let (Some(l), Some(r)) = (
                ctx.read_vec_op(&insn, 1, 256),
                ctx.read_vec_op(&insn, 2, 256),
            ) {
                let imm8 = insn.immediate8();
                let out = ctx.vfresh();
                ctx.effects.push(Effect::VShuffle {
                    out,
                    kind: "perm2i128".into(),
                    width: 256,
                    lhs: l,
                    rhs: r,
                    imm8,
                });
                if ctx.write_vec_op(&insn, 0, out, 256, true).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        _ => {}
    }

    // 9f. Scalar SSE/SSE2 floating-point & MOVD/MOVQ
    match mnem {
        Mnemonic::Movss | Mnemonic::Movsd if insn.op_count() == 2 => {
            let is_f64 = mnem == Mnemonic::Movsd;
            match (insn.op_kind(0), insn.op_kind(1)) {
                (OpKind::Register, OpKind::Register) => {
                    if let (Some(dv), Some(sv)) = (
                        ctx.read_vec_op(&insn, 0, 128),
                        ctx.read_vec_op(&insn, 1, 128),
                    ) {
                        let out = ctx.vfresh();
                        ctx.effects.push(if is_f64 {
                            Effect::VMovSD {
                                out,
                                dst: dv,
                                src: sv,
                            }
                        } else {
                            Effect::VMovSS {
                                out,
                                dst: dv,
                                src: sv,
                            }
                        });
                        if ctx.write_vec_op(&insn, 0, out, 128, false).is_some() {
                            return IcedLowerOutcome::Continue { next_pc };
                        }
                    }
                }
                (OpKind::Register, OpKind::Memory) => {
                    if let Some(addr) = ctx.emit_mem_addr(&insn) {
                        let out = ctx.vfresh();
                        ctx.effects.push(if is_f64 {
                            Effect::VLoadQ { out, addr }
                        } else {
                            Effect::VLoadD { out, addr }
                        });
                        if ctx.write_vec_op(&insn, 0, out, 128, false).is_some() {
                            return IcedLowerOutcome::Continue { next_pc };
                        }
                    }
                }
                (OpKind::Memory, OpKind::Register) => {
                    if let (Some(addr), Some(sv)) =
                        (ctx.emit_mem_addr(&insn), ctx.read_vec_op(&insn, 1, 128))
                    {
                        ctx.effects.push(if is_f64 {
                            Effect::VStoreQ { addr, src: sv }
                        } else {
                            Effect::VStoreD { addr, src: sv }
                        });
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
                _ => {}
            }
        }
        Mnemonic::Movd | Mnemonic::Movq | Mnemonic::Vmovd | Mnemonic::Vmovq
            if insn.op_count() == 2 =>
        {
            let is_q = matches!(mnem, Mnemonic::Movq | Mnemonic::Vmovq);
            let w: u8 = if is_q { 64 } else { 32 };
            let op0_vec =
                insn.op_kind(0) == OpKind::Register && vec_reg_info(insn.op_register(0)).is_some();
            let op1_vec =
                insn.op_kind(1) == OpKind::Register && vec_reg_info(insn.op_register(1)).is_some();
            if op0_vec && op1_vec {
                if let Some(sv) = ctx.read_vec_op(&insn, 1, 128) {
                    let zero = ctx.vfresh();
                    ctx.effects.push(Effect::VXor {
                        out: zero,
                        lhs: sv,
                        rhs: sv,
                    });
                    let out = ctx.vfresh();
                    ctx.effects.push(if is_q {
                        Effect::VMovSD {
                            out,
                            dst: zero,
                            src: sv,
                        }
                    } else {
                        Effect::VMovSS {
                            out,
                            dst: zero,
                            src: sv,
                        }
                    });
                    if ctx.write_vec_op(&insn, 0, out, 128, false).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            } else if op0_vec && insn.op_kind(1) == OpKind::Memory {
                if let Some(addr) = ctx.emit_mem_addr(&insn) {
                    let out = ctx.vfresh();
                    ctx.effects.push(if is_q {
                        Effect::VLoadQ { out, addr }
                    } else {
                        Effect::VLoadD { out, addr }
                    });
                    if ctx.write_vec_op(&insn, 0, out, 128, false).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            } else if insn.op_kind(0) == OpKind::Memory && op1_vec {
                if let (Some(addr), Some(sv)) =
                    (ctx.emit_mem_addr(&insn), ctx.read_vec_op(&insn, 1, 128))
                {
                    ctx.effects.push(if is_q {
                        Effect::VStoreQ { addr, src: sv }
                    } else {
                        Effect::VStoreD { addr, src: sv }
                    });
                    return IcedLowerOutcome::Continue { next_pc };
                }
            } else if op0_vec && insn.op_kind(1) == OpKind::Register {
                if let Some(iv) = ctx.read_scalar_op(&insn, 1, w) {
                    let out = ctx.vfresh();
                    ctx.effects.push(Effect::VMovD { out, src: iv });
                    if ctx.write_vec_op(&insn, 0, out, 128, is_vex).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            } else if insn.op_kind(0) == OpKind::Register && op1_vec {
                if let Some(sv) = ctx.read_vec_op(&insn, 1, 128) {
                    let out = ctx.fresh(Ty::Bits(w));
                    ctx.effects.push(Effect::VExtractD { out, src: sv });
                    if ctx.write_scalar_op(&insn, 0, LowerCtx::atom(out)).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Addss
        | Mnemonic::Subss
        | Mnemonic::Mulss
        | Mnemonic::Divss
        | Mnemonic::Minss
        | Mnemonic::Maxss
        | Mnemonic::Addsd
        | Mnemonic::Subsd
        | Mnemonic::Mulsd
        | Mnemonic::Divsd
        | Mnemonic::Minsd
        | Mnemonic::Maxsd
            if insn.op_count() == 2 =>
        {
            let (is_f64, fop) = match mnem {
                Mnemonic::Addss => (false, "add"),
                Mnemonic::Subss => (false, "sub"),
                Mnemonic::Mulss => (false, "mul"),
                Mnemonic::Divss => (false, "div"),
                Mnemonic::Minss => (false, "min"),
                Mnemonic::Maxss => (false, "max"),
                Mnemonic::Addsd => (true, "add"),
                Mnemonic::Subsd => (true, "sub"),
                Mnemonic::Mulsd => (true, "mul"),
                Mnemonic::Divsd => (true, "div"),
                Mnemonic::Minsd => (true, "min"),
                _ => (true, "max"),
            };
            let lhs = ctx.read_vec_op(&insn, 0, 128);
            let rhs = match insn.op_kind(1) {
                OpKind::Register => ctx.read_vec_op(&insn, 1, 128),
                OpKind::Memory => ctx.emit_mem_addr(&insn).map(|addr| {
                    let tmp = ctx.vfresh();
                    ctx.effects.push(if is_f64 {
                        Effect::VLoadQ { out: tmp, addr }
                    } else {
                        Effect::VLoadD { out: tmp, addr }
                    });
                    tmp
                }),
                _ => None,
            };
            if let (Some(lv), Some(rv)) = (lhs, rhs) {
                let out = ctx.vfresh();
                ctx.effects.push(if is_f64 {
                    Effect::VF64Bin {
                        out,
                        fop: fop.into(),
                        lhs: lv,
                        rhs: rv,
                    }
                } else {
                    Effect::VF32Bin {
                        out,
                        fop: fop.into(),
                        lhs: lv,
                        rhs: rv,
                    }
                });
                if ctx.write_vec_op(&insn, 0, out, 128, false).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        Mnemonic::Sqrtss | Mnemonic::Sqrtsd if insn.op_count() == 2 => {
            let is_f64 = mnem == Mnemonic::Sqrtsd;
            let dst = ctx.read_vec_op(&insn, 0, 128);
            let src = match insn.op_kind(1) {
                OpKind::Register => ctx.read_vec_op(&insn, 1, 128),
                OpKind::Memory => ctx.emit_mem_addr(&insn).map(|addr| {
                    let tmp = ctx.vfresh();
                    ctx.effects.push(if is_f64 {
                        Effect::VLoadQ { out: tmp, addr }
                    } else {
                        Effect::VLoadD { out: tmp, addr }
                    });
                    tmp
                }),
                _ => None,
            };
            if let (Some(dv), Some(sv)) = (dst, src) {
                let out = ctx.vfresh();
                ctx.effects.push(if is_f64 {
                    Effect::VF64Sqrt {
                        out,
                        dst: dv,
                        src: sv,
                    }
                } else {
                    Effect::VF32Sqrt {
                        out,
                        dst: dv,
                        src: sv,
                    }
                });
                if ctx.write_vec_op(&insn, 0, out, 128, false).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        Mnemonic::Ucomiss | Mnemonic::Comiss | Mnemonic::Ucomisd | Mnemonic::Comisd
            if insn.op_count() == 2 =>
        {
            let is_f64 = matches!(mnem, Mnemonic::Ucomisd | Mnemonic::Comisd);
            let lhs = ctx.read_vec_op(&insn, 0, 128);
            let rhs = match insn.op_kind(1) {
                OpKind::Register => ctx.read_vec_op(&insn, 1, 128),
                OpKind::Memory => ctx.emit_mem_addr(&insn).map(|addr| {
                    let tmp = ctx.vfresh();
                    ctx.effects.push(if is_f64 {
                        Effect::VLoadQ { out: tmp, addr }
                    } else {
                        Effect::VLoadD { out: tmp, addr }
                    });
                    tmp
                }),
                _ => None,
            };
            if let (Some(lv), Some(rv)) = (lhs, rhs) {
                let zf = ctx.fresh(Ty::Bool);
                let pf = ctx.fresh(Ty::Bool);
                let cf = ctx.fresh(Ty::Bool);
                ctx.effects.push(if is_f64 {
                    Effect::VF64Cmp {
                        zf,
                        pf,
                        cf,
                        lhs: lv,
                        rhs: rv,
                    }
                } else {
                    Effect::VF32Cmp {
                        zf,
                        pf,
                        cf,
                        lhs: lv,
                        rhs: rv,
                    }
                });
                ctx.write_flag("ZF", Some(LowerCtx::atom(zf)));
                ctx.write_flag("PF", Some(LowerCtx::atom(pf)));
                ctx.write_flag("CF", Some(LowerCtx::atom(cf)));
                ctx.write_flag("OF", Some(Atom::bool(false)));
                ctx.write_flag("SF", Some(Atom::bool(false)));
                ctx.write_flag("AF", Some(Atom::bool(false)));
                return IcedLowerOutcome::Continue { next_pc };
            }
        }
        Mnemonic::Movhps | Mnemonic::Movhpd | Mnemonic::Movlps | Mnemonic::Movlpd
            if insn.op_count() == 2 =>
        {
            let is_high = matches!(mnem, Mnemonic::Movhps | Mnemonic::Movhpd);
            match (insn.op_kind(0), insn.op_kind(1)) {
                (OpKind::Register, OpKind::Memory) => {
                    if let (Some(dst_v), Some(addr)) =
                        (ctx.read_vec_op(&insn, 0, 128), ctx.emit_mem_addr(&insn))
                    {
                        let loaded = ctx.vfresh();
                        ctx.effects.push(Effect::VLoadQ { out: loaded, addr });
                        let out = ctx.vfresh();
                        if is_high {
                            // Keep low 64 bits of dst_v, place loaded low 64 bits in high 64 bits
                            ctx.effects.push(Effect::VShuffle {
                                out,
                                lhs: dst_v,
                                rhs: loaded,
                                kind: "punpcklqdq".into(),
                                imm8: 0,
                                width: 128,
                            });
                        } else {
                            // Place loaded low 64 bits in low 64 bits, keep high 64 bits of dst_v
                            let hi_v = ctx.vfresh();
                            ctx.effects.push(Effect::VShuffle {
                                out: hi_v,
                                lhs: dst_v,
                                rhs: dst_v,
                                kind: "punpckhqdq".into(),
                                imm8: 0,
                                width: 128,
                            });
                            ctx.effects.push(Effect::VShuffle {
                                out,
                                lhs: loaded,
                                rhs: hi_v,
                                kind: "punpcklqdq".into(),
                                imm8: 0,
                                width: 128,
                            });
                        }
                        if ctx.write_vec_op(&insn, 0, out, 128, false).is_some() {
                            return IcedLowerOutcome::Continue { next_pc };
                        }
                    }
                }
                (OpKind::Memory, OpKind::Register) => {
                    if let (Some(addr), Some(src_v)) =
                        (ctx.emit_mem_addr(&insn), ctx.read_vec_op(&insn, 1, 128))
                    {
                        let store_v = if is_high {
                            let hi_v = ctx.vfresh();
                            ctx.effects.push(Effect::VShuffle {
                                out: hi_v,
                                lhs: src_v,
                                rhs: src_v,
                                kind: "punpckhqdq".into(),
                                imm8: 0,
                                width: 128,
                            });
                            hi_v
                        } else {
                            src_v
                        };
                        ctx.effects.push(Effect::VStoreQ { addr, src: store_v });
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
                _ => {}
            }
        }
        Mnemonic::Cmpsd | Mnemonic::Cmpss
            if insn.op_count() == 3
                && insn.op_kind(0) == OpKind::Register
                && insn.op_kind(2) == OpKind::Immediate8 =>
        {
            let is_f64 = mnem == Mnemonic::Cmpsd;
            let pred = insn.immediate8() & 7;
            let lhs = ctx.read_vec_op(&insn, 0, 128);
            let rhs = match insn.op_kind(1) {
                OpKind::Register => ctx.read_vec_op(&insn, 1, 128),
                OpKind::Memory => ctx.emit_mem_addr(&insn).map(|addr| {
                    let tmp = ctx.vfresh();
                    ctx.effects.push(if is_f64 {
                        Effect::VLoadQ { out: tmp, addr }
                    } else {
                        Effect::VLoadD { out: tmp, addr }
                    });
                    tmp
                }),
                _ => None,
            };
            if let (Some(lv), Some(rv)) = (lhs, rhs) {
                let zf = ctx.fresh(Ty::Bool);
                let pf = ctx.fresh(Ty::Bool);
                let cf = ctx.fresh(Ty::Bool);
                ctx.effects.push(if is_f64 {
                    Effect::VF64Cmp {
                        zf,
                        pf,
                        cf,
                        lhs: lv,
                        rhs: rv,
                    }
                } else {
                    Effect::VF32Cmp {
                        zf,
                        pf,
                        cf,
                        lhs: lv,
                        rhs: rv,
                    }
                });
                let zfa = LowerCtx::atom(zf);
                let pfa = LowerCtx::atom(pf);
                let cfa = LowerCtx::atom(cf);
                let bnot = |ctx: &mut LowerCtx<'_>, src: Atom| -> Atom {
                    let out = ctx.fresh(Ty::Bool);
                    ctx.effects.push(Effect::BoolNot { out, src });
                    LowerCtx::atom(out)
                };
                let band = |ctx: &mut LowerCtx<'_>, a: Atom, b: Atom| -> Atom {
                    let out = ctx.fresh(Ty::Bool);
                    ctx.effects.push(Effect::Select {
                        out,
                        cond: a,
                        yes: b,
                        no: Atom::bool(false),
                    });
                    LowerCtx::atom(out)
                };
                let bor = |ctx: &mut LowerCtx<'_>, a: Atom, b: Atom| -> Atom {
                    let out = ctx.fresh(Ty::Bool);
                    ctx.effects.push(Effect::Select {
                        out,
                        cond: a,
                        yes: Atom::bool(true),
                        no: b,
                    });
                    LowerCtx::atom(out)
                };
                let not_pf = bnot(ctx, pfa);
                let cond = match pred {
                    0 => band(ctx, zfa, not_pf), // EQ
                    1 => band(ctx, cfa, not_pf), // LT
                    2 => {
                        let le = bor(ctx, cfa, zfa);
                        band(ctx, le, not_pf) // LE
                    }
                    3 => pfa, // UNORD
                    4 => {
                        let nz = bnot(ctx, zfa);
                        bor(ctx, nz, pfa) // NEQ
                    }
                    5 => {
                        let nc = bnot(ctx, cfa);
                        bor(ctx, nc, pfa) // NLT
                    }
                    6 => {
                        let nc = bnot(ctx, cfa);
                        let nz = bnot(ctx, zfa);
                        let gt = band(ctx, nc, nz);
                        bor(ctx, gt, pfa) // NLE
                    }
                    _ => not_pf, // ORD
                };
                let w32 = ctx.fresh(Ty::Bits(32));
                ctx.effects.push(Effect::Select {
                    out: w32,
                    cond,
                    yes: Atom::int(0xffff_ffff, 32),
                    no: Atom::int(0, 32),
                });
                let vword = ctx.vfresh();
                ctx.effects.push(Effect::VMovD {
                    out: vword,
                    src: LowerCtx::atom(w32),
                });
                let (low_mask_v, keep_bytes): (VValue, [u8; 16]) = if is_f64 {
                    let v64 = ctx.vfresh();
                    ctx.effects.push(Effect::VShuffle {
                        out: v64,
                        lhs: vword,
                        rhs: vword,
                        kind: "punpckldq".into(),
                        imm8: 0,
                        width: 128,
                    });
                    (
                        v64,
                        [
                            0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                        ],
                    )
                } else {
                    (
                        vword,
                        [
                            0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                            0xff, 0xff,
                        ],
                    )
                };
                let keep_v = ctx.vfresh();
                ctx.effects.push(Effect::VConst {
                    out: keep_v,
                    data: keep_bytes.to_vec(),
                });
                let hi_part = ctx.vfresh();
                ctx.effects.push(Effect::VAnd {
                    out: hi_part,
                    lhs: lv,
                    rhs: keep_v,
                });
                let out = ctx.vfresh();
                ctx.effects.push(Effect::VOr {
                    out,
                    lhs: hi_part,
                    rhs: low_mask_v,
                });
                if ctx.write_vec_op(&insn, 0, out, 128, false).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        Mnemonic::Cvtsi2ss | Mnemonic::Cvtsi2sd if insn.op_count() == 2 => {
            let is_f64 = mnem == Mnemonic::Cvtsi2sd;
            if let Some(sw) = LowerCtx::scalar_op_width(&insn, 1) {
                if let (Some(dv), Some(sv)) = (
                    ctx.read_vec_op(&insn, 0, 128),
                    ctx.read_scalar_op(&insn, 1, sw),
                ) {
                    let out = ctx.vfresh();
                    ctx.effects.push(if is_f64 {
                        Effect::VF64FromInt {
                            out,
                            dst: dv,
                            src: sv,
                        }
                    } else {
                        Effect::VF32FromInt {
                            out,
                            dst: dv,
                            src: sv,
                        }
                    });
                    if ctx.write_vec_op(&insn, 0, out, 128, false).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Cvttss2si | Mnemonic::Cvtss2si | Mnemonic::Cvttsd2si | Mnemonic::Cvtsd2si
            if insn.op_count() == 2 =>
        {
            let is_f64 = matches!(mnem, Mnemonic::Cvttsd2si | Mnemonic::Cvtsd2si);
            let trunc = matches!(mnem, Mnemonic::Cvttss2si | Mnemonic::Cvttsd2si);
            if let Some(dw) = LowerCtx::scalar_op_width(&insn, 0) {
                let src = match insn.op_kind(1) {
                    OpKind::Register => ctx.read_vec_op(&insn, 1, 128),
                    OpKind::Memory => ctx.emit_mem_addr(&insn).map(|addr| {
                        let tmp = ctx.vfresh();
                        ctx.effects.push(if is_f64 {
                            Effect::VLoadQ { out: tmp, addr }
                        } else {
                            Effect::VLoadD { out: tmp, addr }
                        });
                        tmp
                    }),
                    _ => None,
                };
                if let Some(sv) = src {
                    let out = ctx.fresh(Ty::Bits(dw));
                    ctx.effects.push(if is_f64 {
                        Effect::VF64ToInt {
                            out,
                            src: sv,
                            trunc,
                        }
                    } else {
                        Effect::VF32ToInt {
                            out,
                            src: sv,
                            trunc,
                        }
                    });
                    if ctx.write_scalar_op(&insn, 0, LowerCtx::atom(out)).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Cvtss2sd | Mnemonic::Cvtsd2ss if insn.op_count() == 2 => {
            let to_f64 = mnem == Mnemonic::Cvtss2sd;
            let dst = ctx.read_vec_op(&insn, 0, 128);
            let src = match insn.op_kind(1) {
                OpKind::Register => ctx.read_vec_op(&insn, 1, 128),
                OpKind::Memory => ctx.emit_mem_addr(&insn).map(|addr| {
                    let tmp = ctx.vfresh();
                    ctx.effects.push(if to_f64 {
                        Effect::VLoadD { out: tmp, addr }
                    } else {
                        Effect::VLoadQ { out: tmp, addr }
                    });
                    tmp
                }),
                _ => None,
            };
            if let (Some(dv), Some(sv)) = (dst, src) {
                let out = ctx.vfresh();
                ctx.effects.push(if to_f64 {
                    Effect::VF32ToF64 {
                        out,
                        dst: dv,
                        src: sv,
                    }
                } else {
                    Effect::VF64ToF32 {
                        out,
                        dst: dv,
                        src: sv,
                    }
                });
                if ctx.write_vec_op(&insn, 0, out, 128, false).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        _ => {}
    }

    // 10. General integer ops missing from fast decoder (PUSH/POP, IMUL, MUL, IDIV, DIV, NEG, NOT, SHL/SHR/SAR, mem-operand ALU/CMP/TEST)
    match mnem {
        Mnemonic::Push if insn.op_count() == 1 => {
            if is_32 {
                let sw = match insn.op_kind(0) {
                    OpKind::Register | OpKind::Memory => {
                        LowerCtx::scalar_op_width(&insn, 0).unwrap_or(32)
                    }
                    _ => 32,
                };
                if let Some(v) = ctx.read_scalar_op(&insn, 0, sw) {
                    let v32 = if sw == 32 {
                        v
                    } else {
                        let o = ctx.fresh(Ty::Bits(32));
                        ctx.effects.push(Effect::Cast {
                            out: o,
                            src: v,
                            kind: "sext".into(),
                        });
                        LowerCtx::atom(o)
                    };
                    let esp = ctx.read_gpr_by_name("rsp", 32);
                    let new_esp = ctx.emit_alu("sub", 32, esp, Atom::int(4, 32));
                    ctx.write_gpr_by_name("rsp", 32, new_esp);
                    let addr64 = ctx.fresh(Ty::Bits(64));
                    ctx.effects.push(Effect::Cast {
                        out: addr64,
                        src: new_esp,
                        kind: "zext".into(),
                    });
                    ctx.effects.push(Effect::Store {
                        addr: LowerCtx::atom(addr64),
                        src: v32,
                    });
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
            let sw = match insn.op_kind(0) {
                OpKind::Register => LowerCtx::scalar_op_width(&insn, 0).unwrap_or(64),
                OpKind::Memory => LowerCtx::scalar_op_width(&insn, 0).unwrap_or(64),
                _ => 64,
            };
            if let Some(v) = ctx.read_scalar_op(&insn, 0, sw) {
                let v64 = if sw == 64 {
                    v
                } else {
                    let o = ctx.fresh(Ty::Bits(64));
                    ctx.effects.push(Effect::Cast {
                        out: o,
                        src: v,
                        kind: "sext".into(),
                    });
                    LowerCtx::atom(o)
                };
                ctx.effects.push(Effect::Push64 {
                    stack_reg: "rsp".into(),
                    src: v64,
                });
                return IcedLowerOutcome::Continue { next_pc };
            }
        }
        Mnemonic::Popfq | Mnemonic::Popfd => {
            let width: u8 = if is_32 || matches!(mnem, Mnemonic::Popfd) {
                32
            } else {
                64
            };
            let fval64 = if width == 32 {
                let esp = ctx.read_gpr_by_name("rsp", 32);
                let addr64 = ctx.emit_cast(esp, 64, "zext");
                let loaded = ctx.fresh(Ty::Bits(32));
                ctx.effects.push(Effect::Load {
                    out: loaded,
                    addr: addr64,
                });
                let new_esp = ctx.emit_alu("add", 32, esp, Atom::int(4, 32));
                ctx.write_gpr_by_name("rsp", 32, new_esp);
                ctx.emit_cast(LowerCtx::atom(loaded), 64, "zext")
            } else {
                let popped = ctx.fresh(Ty::Bits(64));
                ctx.effects.push(Effect::Pop64 {
                    out: popped,
                    stack_reg: "rsp".into(),
                });
                LowerCtx::atom(popped)
            };
            for (fname, bit_pos) in [
                ("CF", 0u64),
                ("PF", 2u64),
                ("AF", 4u64),
                ("ZF", 6u64),
                ("SF", 7u64),
                ("OF", 11u64),
            ] {
                let b = ctx.emit_bit64_is_one(fval64, Atom::int(bit_pos, 64));
                ctx.write_flag(fname, Some(b));
            }
            return IcedLowerOutcome::Continue { next_pc };
        }
        Mnemonic::Pushfq | Mnemonic::Pushfd => {
            let width: u8 = if is_32 || matches!(mnem, Mnemonic::Pushfd) {
                32
            } else {
                64
            };
            let mut acc = Atom::int(0x2, width);
            for (fname, bit) in [
                ("CF", 0x0001u64),
                ("PF", 0x0004u64),
                ("AF", 0x0010u64),
                ("ZF", 0x0040u64),
                ("SF", 0x0080u64),
                ("OF", 0x0800u64),
            ] {
                let f = ctx.read_flag(fname);
                let term = ctx.emit_select(width, f, Atom::int(bit, width), Atom::int(0, width));
                acc = ctx.emit_alu("or", width, acc, term);
            }
            if width == 32 {
                let esp = ctx.read_gpr_by_name("rsp", 32);
                let new_esp = ctx.emit_alu("sub", 32, esp, Atom::int(4, 32));
                ctx.write_gpr_by_name("rsp", 32, new_esp);
                let addr64 = ctx.fresh(Ty::Bits(64));
                ctx.effects.push(Effect::Cast {
                    out: addr64,
                    src: new_esp,
                    kind: "zext".into(),
                });
                ctx.effects.push(Effect::Store {
                    addr: LowerCtx::atom(addr64),
                    src: acc,
                });
            } else {
                ctx.effects.push(Effect::Push64 {
                    stack_reg: "rsp".into(),
                    src: acc,
                });
            }
            return IcedLowerOutcome::Continue { next_pc };
        }
        Mnemonic::Pop if insn.op_count() == 1 => {
            if is_32 {
                let esp = ctx.read_gpr_by_name("rsp", 32);
                let addr64 = ctx.fresh(Ty::Bits(64));
                ctx.effects.push(Effect::Cast {
                    out: addr64,
                    src: esp,
                    kind: "zext".into(),
                });
                let out32 = ctx.fresh(Ty::Bits(32));
                ctx.effects.push(Effect::Load {
                    out: out32,
                    addr: LowerCtx::atom(addr64),
                });
                let new_esp = ctx.emit_alu("add", 32, esp, Atom::int(4, 32));
                ctx.write_gpr_by_name("rsp", 32, new_esp);
                let dw = LowerCtx::scalar_op_width(&insn, 0).unwrap_or(32);
                let val = if dw == 32 {
                    LowerCtx::atom(out32)
                } else {
                    let t = ctx.fresh(Ty::Bits(dw));
                    ctx.effects.push(Effect::Cast {
                        out: t,
                        src: LowerCtx::atom(out32),
                        kind: "trunc".into(),
                    });
                    LowerCtx::atom(t)
                };
                if ctx.write_scalar_op(&insn, 0, val).is_some() {
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
            let out = ctx.fresh(Ty::Bits(64));
            ctx.effects.push(Effect::Pop64 {
                out,
                stack_reg: "rsp".into(),
            });
            let dw = LowerCtx::scalar_op_width(&insn, 0).unwrap_or(64);
            let val = if dw == 64 {
                LowerCtx::atom(out)
            } else {
                let t = ctx.fresh(Ty::Bits(dw));
                ctx.effects.push(Effect::Cast {
                    out: t,
                    src: LowerCtx::atom(out),
                    kind: "trunc".into(),
                });
                LowerCtx::atom(t)
            };
            if ctx.write_scalar_op(&insn, 0, val).is_some() {
                return IcedLowerOutcome::Continue { next_pc };
            }
        }
        Mnemonic::Imul if insn.op_count() == 2 || insn.op_count() == 3 => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                let (li, ri) = if insn.op_count() == 3 { (1, 2) } else { (0, 1) };
                if let (Some(l), Some(r)) = (
                    ctx.read_scalar_op(&insn, li, w),
                    ctx.read_scalar_op(&insn, ri, w),
                ) {
                    let prod = ctx.emit_alu("mul", w, l, r);
                    if ctx.write_scalar_op(&insn, 0, prod).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Mul | Mnemonic::Imul if insn.op_count() == 1 => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if let Some(rhs) = ctx.read_scalar_op(&insn, 0, w) {
                    let signed = mnem == Mnemonic::Imul;
                    let lhs = ctx.read_gpr_by_name("rax", w);
                    let lo = ctx.emit_alu("mul", w, lhs, rhs);
                    let hi = ctx.fresh(Ty::Bits(w));
                    ctx.effects.push(Effect::MulHigh {
                        out: hi,
                        lhs,
                        rhs,
                        signed,
                    });
                    if w == 8 {
                        let lo16 = ctx.fresh(Ty::Bits(16));
                        ctx.effects.push(Effect::Cast {
                            out: lo16,
                            src: lo,
                            kind: "zext".into(),
                        });
                        let hi16 = ctx.fresh(Ty::Bits(16));
                        ctx.effects.push(Effect::Cast {
                            out: hi16,
                            src: LowerCtx::atom(hi),
                            kind: "zext".into(),
                        });
                        let hi_sh = ctx.emit_alu("shl", 16, LowerCtx::atom(hi16), Atom::int(8, 16));
                        let ax = ctx.emit_alu("or", 16, LowerCtx::atom(lo16), hi_sh);
                        ctx.write_gpr_by_name("rax", 16, ax);
                    } else {
                        ctx.write_gpr_by_name("rax", w, lo);
                        ctx.write_gpr_by_name("rdx", w, LowerCtx::atom(hi));
                    }
                    return IcedLowerOutcome::Continue { next_pc };
                }
            }
        }
        Mnemonic::Div | Mnemonic::Idiv if insn.op_count() == 1 => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if matches!(w, 16 | 32 | 64) {
                    if let Some(rhs) = ctx.read_scalar_op(&insn, 0, w) {
                        let signed = mnem == Mnemonic::Idiv;
                        let lhs = ctx.read_gpr_by_name("rax", w);
                        let high = ctx.read_gpr_by_name("rdx", w);
                        let q = ctx.fresh(Ty::Bits(w));
                        let r = ctx.fresh(Ty::Bits(w));
                        ctx.effects.push(Effect::Div {
                            out: q,
                            lhs,
                            high,
                            rhs,
                            signed,
                            remainder: false,
                        });
                        ctx.effects.push(Effect::Div {
                            out: r,
                            lhs,
                            high,
                            rhs,
                            signed,
                            remainder: true,
                        });
                        ctx.write_gpr_by_name("rax", w, LowerCtx::atom(q));
                        ctx.write_gpr_by_name("rdx", w, LowerCtx::atom(r));
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Neg if insn.op_count() == 1 => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if let Some(v) = ctx.read_scalar_op(&insn, 0, w) {
                    let out = ctx.fresh(Ty::Bits(w));
                    let zf = ctx.fresh(Ty::Bool);
                    let sf = ctx.fresh(Ty::Bool);
                    let cf = ctx.fresh(Ty::Bool);
                    let of = ctx.fresh(Ty::Bool);
                    let pf = ctx.fresh(Ty::Bool);
                    ctx.effects.push(Effect::Alu {
                        out,
                        alu: "sub".into(),
                        lhs: Atom::int(0, w),
                        rhs: v,
                        flags: vec![
                            ("zero".into(), zf),
                            ("sign".into(), sf),
                            ("borrow".into(), cf),
                            ("overflow".into(), of),
                            ("parity".into(), pf),
                        ],
                    });
                    if ctx.write_scalar_op(&insn, 0, LowerCtx::atom(out)).is_some() {
                        ctx.write_flag("ZF", Some(LowerCtx::atom(zf)));
                        ctx.write_flag("SF", Some(LowerCtx::atom(sf)));
                        ctx.write_flag("CF", Some(LowerCtx::atom(cf)));
                        ctx.write_flag("OF", Some(LowerCtx::atom(of)));
                        ctx.write_flag("PF", Some(LowerCtx::atom(pf)));
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Not if insn.op_count() == 1 => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                if let Some(v) = ctx.read_scalar_op(&insn, 0, w) {
                    let mask = if w >= 64 { u64::MAX } else { (1u64 << w) - 1 };
                    let out = ctx.emit_alu("xor", w, v, Atom::int(mask, w));
                    if ctx.write_scalar_op(&insn, 0, out).is_some() {
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Shl | Mnemonic::Sal | Mnemonic::Shr | Mnemonic::Sar if insn.op_count() == 2 => {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                let raw_cnt64 = match insn.op_kind(1) {
                    OpKind::Immediate8 => Some(Atom::int(u64::from(insn.immediate8()), 64)),
                    OpKind::Register => {
                        let cl = ctx.read_gpr_by_name("rcx", 8);
                        Some(ctx.emit_cast(cl, 64, "zext"))
                    }
                    _ => None,
                };
                let imm_cnt = match insn.op_kind(1) {
                    OpKind::Immediate8 => {
                        let mask = if w == 64 { 63u8 } else { 31u8 };
                        Some(insn.immediate8() & mask)
                    }
                    _ => None,
                };
                if let (Some(src), Some(raw_cnt64)) = (ctx.read_scalar_op(&insn, 0, w), raw_cnt64) {
                    let cnt_mask = if w == 64 { 63u64 } else { 31u64 };
                    let cnt = ctx.emit_alu("and", 64, raw_cnt64, Atom::int(cnt_mask, 64));
                    let is_zero = ctx.emit_eq(64, cnt, Atom::int(0, 64));
                    let src_z64 = if w == 64 {
                        src
                    } else {
                        ctx.emit_cast(src, 64, "zext")
                    };
                    let is_sar = mnem == Mnemonic::Sar;
                    let is_shl = matches!(mnem, Mnemonic::Shl | Mnemonic::Sal);
                    let cnt_lt_w = ctx.emit_ult(64, cnt, Atom::int(u64::from(w), 64));
                    let cnt_le_w = ctx.emit_ult(64, cnt, Atom::int(u64::from(w) + 1, 64));
                    let shifted64 = if is_shl {
                        let raw = ctx.emit_alu("shl", 64, src_z64, cnt);
                        if w < 64 {
                            ctx.emit_select(64, cnt_lt_w, raw, Atom::int(0, 64))
                        } else {
                            raw
                        }
                    } else if mnem == Mnemonic::Shr {
                        let raw = ctx.emit_alu("lshr", 64, src_z64, cnt);
                        if w < 64 {
                            ctx.emit_select(64, cnt_lt_w, raw, Atom::int(0, 64))
                        } else {
                            raw
                        }
                    } else {
                        let src_s64 = if w == 64 {
                            src
                        } else {
                            ctx.emit_cast(src, 64, "sext")
                        };
                        let raw = ctx.emit_alu("ashr", 64, src_s64, cnt);
                        if w < 64 {
                            let sign_fill = ctx.emit_alu("ashr", 64, src_s64, Atom::int(63, 64));
                            ctx.emit_select(64, cnt_lt_w, raw, sign_fill)
                        } else {
                            raw
                        }
                    };
                    let res = if w == 64 {
                        shifted64
                    } else {
                        ctx.emit_cast(shifted64, w, "trunc")
                    };
                    if ctx.write_scalar_op(&insn, 0, res).is_some() {
                        if imm_cnt == Some(0) {
                            return IcedLowerOutcome::Continue { next_pc };
                        }
                        let dummy = ctx.fresh(Ty::Bits(w));
                        let zf_nz = ctx.fresh(Ty::Bool);
                        let sf_nz = ctx.fresh(Ty::Bool);
                        let pf_nz = ctx.fresh(Ty::Bool);
                        ctx.effects.push(Effect::Alu {
                            out: dummy,
                            alu: "or".into(),
                            lhs: res,
                            rhs: Atom::int(0, w),
                            flags: vec![
                                ("zero".into(), zf_nz),
                                ("sign".into(), sf_nz),
                                ("parity".into(), pf_nz),
                            ],
                        });

                        let cf_nz = if is_shl {
                            let w_m_c = ctx.emit_alu("sub", 64, Atom::int(u64::from(w), 64), cnt);
                            let sh = ctx.emit_alu("and", 64, w_m_c, Atom::int(63, 64));
                            let b = ctx.emit_bit64_is_one(src_z64, sh);
                            ctx.emit_select_bool(cnt_le_w, b, Atom::bool(false))
                        } else if mnem == Mnemonic::Shr {
                            let c_m1 = ctx.emit_alu("sub", 64, cnt, Atom::int(1, 64));
                            let sh = ctx.emit_alu("and", 64, c_m1, Atom::int(63, 64));
                            let b = ctx.emit_bit64_is_one(src_z64, sh);
                            ctx.emit_select_bool(cnt_le_w, b, Atom::bool(false))
                        } else {
                            let c_m1 = ctx.emit_alu("sub", 64, cnt, Atom::int(1, 64));
                            let sh_in = ctx.emit_alu("and", 64, c_m1, Atom::int(63, 64));
                            let sh = if w < 64 {
                                ctx.emit_select(
                                    64,
                                    cnt_lt_w,
                                    sh_in,
                                    Atom::int(u64::from(w - 1), 64),
                                )
                            } else {
                                sh_in
                            };
                            ctx.emit_bit64_is_one(src_z64, sh)
                        };

                        let of_nz = if is_shl {
                            let res_msb =
                                ctx.emit_bit64_is_one(shifted64, Atom::int(u64::from(w - 1), 64));
                            ctx.emit_bool_xor(res_msb, cf_nz)
                        } else if mnem == Mnemonic::Shr {
                            ctx.emit_bit64_is_one(src_z64, Atom::int(u64::from(w - 1), 64))
                        } else {
                            let _ = is_sar;
                            Atom::bool(false)
                        };

                        // Test-only lowering mutant hook (off by default): skips count==0 CF preservation guard.
                        let test_only_mutant =
                            std::env::var("CHIMERA_TEST_ONLY_SHIFT_MUTANT").as_deref() == Ok("1");
                        if matches!(imm_cnt, Some(c) if c != 0) && !test_only_mutant {
                            ctx.write_flag("CF", Some(cf_nz));
                            ctx.write_flag("ZF", Some(LowerCtx::atom(zf_nz)));
                            ctx.write_flag("SF", Some(LowerCtx::atom(sf_nz)));
                            ctx.write_flag("PF", Some(LowerCtx::atom(pf_nz)));
                            ctx.write_flag("OF", Some(of_nz));
                            ctx.write_flag("AF", Some(Atom::bool(false)));
                        } else {
                            let old_cf = ctx.read_flag("CF");
                            let old_zf = ctx.read_flag("ZF");
                            let old_sf = ctx.read_flag("SF");
                            let old_pf = ctx.read_flag("PF");
                            let old_of = ctx.read_flag("OF");
                            let old_af = ctx.read_flag("AF");

                            let cf_final = if test_only_mutant {
                                cf_nz
                            } else {
                                ctx.emit_select_bool(is_zero, old_cf, cf_nz)
                            };
                            let zf_final =
                                ctx.emit_select_bool(is_zero, old_zf, LowerCtx::atom(zf_nz));
                            let sf_final =
                                ctx.emit_select_bool(is_zero, old_sf, LowerCtx::atom(sf_nz));
                            let pf_final =
                                ctx.emit_select_bool(is_zero, old_pf, LowerCtx::atom(pf_nz));
                            let of_final = ctx.emit_select_bool(is_zero, old_of, of_nz);
                            let af_final = ctx.emit_select_bool(is_zero, old_af, Atom::bool(false));

                            ctx.write_flag("CF", Some(cf_final));
                            ctx.write_flag("ZF", Some(zf_final));
                            ctx.write_flag("SF", Some(sf_final));
                            ctx.write_flag("PF", Some(pf_final));
                            ctx.write_flag("OF", Some(of_final));
                            ctx.write_flag("AF", Some(af_final));
                        }
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        Mnemonic::Add
        | Mnemonic::Sub
        | Mnemonic::And
        | Mnemonic::Or
        | Mnemonic::Xor
        | Mnemonic::Cmp
        | Mnemonic::Test
            if insn.op_count() == 2 =>
        {
            if let Some(w) = LowerCtx::scalar_op_width(&insn, 0) {
                let is_cmp_or_test = matches!(mnem, Mnemonic::Cmp | Mnemonic::Test);
                let alu = match mnem {
                    Mnemonic::Add => "add",
                    Mnemonic::Sub | Mnemonic::Cmp => "sub",
                    Mnemonic::And | Mnemonic::Test => "and",
                    Mnemonic::Or => "or",
                    _ => "xor",
                };
                if let (Some(l), Some(r)) = (
                    ctx.read_scalar_op(&insn, 0, w),
                    ctx.read_scalar_op(&insn, 1, w),
                ) {
                    let out = ctx.fresh(Ty::Bits(w));
                    let zf = ctx.fresh(Ty::Bool);
                    let sf = ctx.fresh(Ty::Bool);
                    let pf = ctx.fresh(Ty::Bool);
                    let mut flags = vec![
                        ("zero".into(), zf),
                        ("sign".into(), sf),
                        ("parity".into(), pf),
                    ];
                    let cf_of = if matches!(alu, "add" | "sub") {
                        let cf = ctx.fresh(Ty::Bool);
                        let of = ctx.fresh(Ty::Bool);
                        flags.push((if alu == "sub" { "borrow" } else { "carry" }.into(), cf));
                        flags.push(("overflow".into(), of));
                        Some((cf, of))
                    } else {
                        None
                    };
                    ctx.effects.push(Effect::Alu {
                        out,
                        alu: alu.into(),
                        lhs: l,
                        rhs: r,
                        flags,
                    });
                    if is_cmp_or_test
                        || ctx.write_scalar_op(&insn, 0, LowerCtx::atom(out)).is_some()
                    {
                        ctx.write_flag("ZF", Some(LowerCtx::atom(zf)));
                        ctx.write_flag("SF", Some(LowerCtx::atom(sf)));
                        ctx.write_flag("PF", Some(LowerCtx::atom(pf)));
                        if let Some((cf, of)) = cf_of {
                            ctx.write_flag("CF", Some(LowerCtx::atom(cf)));
                            ctx.write_flag("OF", Some(LowerCtx::atom(of)));
                        } else {
                            ctx.write_flag("CF", Some(Atom::bool(false)));
                            ctx.write_flag("OF", Some(Atom::bool(false)));
                        }
                        return IcedLowerOutcome::Continue { next_pc };
                    }
                }
            }
        }
        _ => {}
    }

    // PROMETHEUS active SLEIGH / P-code fallback (preserves all verified handwritten fast paths above).
    let pre_len = ctx.effects.len();
    let pre_vid = *ctx.next_vid;
    let has_mem = (0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::Memory);
    let mem_addr = if has_mem {
        ctx.emit_mem_addr(&insn)
    } else {
        None
    };
    if let Some((pcode_effects, next_vid)) =
        crate::pcode_lower::try_lower_iced_fallback(&insn, *ctx.next_vid, mem_addr)
    {
        ctx.effects.extend(pcode_effects);
        *ctx.next_vid = next_vid;
        return IcedLowerOutcome::Continue { next_pc };
    }
    ctx.effects.truncate(pre_len);
    *ctx.next_vid = pre_vid;

    IcedLowerOutcome::Unsupported {
        len: insn.len(),
        text: desc,
    }
}

#[cfg(test)]
mod i386_lowering_tests {
    use super::*;

    #[test]
    fn lowers_i386_stdcall_ret_imm16_and_int80() {
        // c2 0c 00 = ret 0x000c (stdcall callee cleanup of 12 bytes)
        let mut next_id = 0u16;
        let mut next_vid = 0u16;
        let mut effects = Vec::new();
        let mut ctx = LowerCtx {
            next_id: &mut next_id,
            next_vid: &mut next_vid,
            effects: &mut effects,
        };
        let out = try_lower_iced_with_bitness(32, &[0xc2, 0x0c, 0x00], 0x0804_9000, true, &mut ctx);
        assert!(matches!(out, IcedLowerOutcome::DynamicRet32 { .. }));
        // Must add 4 + 12 = 16 to ESP
        assert!(effects.iter().any(|e| matches!(
            e,
            Effect::Alu { alu, rhs: Atom::Const { value: chimera_ir::ConstValue::Int(16), .. }, .. } if alu == "add"
        )));

        // cd 80 = int 0x80
        effects.clear();
        let mut ctx2 = LowerCtx {
            next_id: &mut next_id,
            next_vid: &mut next_vid,
            effects: &mut effects,
        };
        let out2 = try_lower_iced_with_bitness(32, &[0xcd, 0x80], 0x0804_9010, true, &mut ctx2);
        assert!(matches!(
            out2,
            IcedLowerOutcome::LinuxSyscallI386 {
                next_pc: 0x0804_9012
            }
        ));
    }

    #[test]
    fn lowers_i386_push_pop_32bit_stride() {
        // 50 = push eax; 5b = pop ebx
        let mut next_id = 0u16;
        let mut next_vid = 0u16;
        let mut effects = Vec::new();
        let mut ctx = LowerCtx {
            next_id: &mut next_id,
            next_vid: &mut next_vid,
            effects: &mut effects,
        };
        let o1 = try_lower_iced_with_bitness(32, &[0x50], 0x0804_9020, true, &mut ctx);
        assert!(matches!(
            o1,
            IcedLowerOutcome::Continue {
                next_pc: 0x0804_9021
            }
        ));
        let o2 = try_lower_iced_with_bitness(32, &[0x5b], 0x0804_9021, true, &mut ctx);
        assert!(matches!(
            o2,
            IcedLowerOutcome::Continue {
                next_pc: 0x0804_9022
            }
        ));
        // Verify 4-byte sub and 4-byte add on ESP
        assert!(effects.iter().any(|e| matches!(
            e,
            Effect::Alu { alu, rhs: Atom::Const { value: chimera_ir::ConstValue::Int(4), .. }, .. } if alu == "sub"
        )));
        assert!(effects.iter().any(|e| matches!(
            e,
            Effect::Alu { alu, rhs: Atom::Const { value: chimera_ir::ConstValue::Int(4), .. }, .. } if alu == "add"
        )));
    }
}
