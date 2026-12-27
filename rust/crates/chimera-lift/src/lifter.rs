//! Pure-Rust CFG and block-local SSA lifter emitting `chimera_ir::Program`.

use crate::loader::LoadedImage;
use crate::x86_decode::{decode_one, Cond, MemAddr, Op, Reg64};
use chimera_ir::{Atom, Block, Effect, Key, Program, RegDecl, Stack, Terminator, Ty, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use thiserror::Error;

/// Lifter configuration (strict admission by default).
#[derive(Debug, Clone)]
pub struct LiftConfig {
    pub max_blocks: usize,
    pub allow_unimplemented_traps: bool,
    pub linux_runtime: bool,
    pub stack_base: u64,
    pub stack_size: u64,
}

impl Default for LiftConfig {
    fn default() -> Self {
        Self {
            max_blocks: 16_384,
            allow_unimplemented_traps: false,
            linux_runtime: true,
            stack_base: 0x0000_7FFF_F000_0000,
            stack_size: 0x0001_0000,
        }
    }
}

/// Sorted indirect-branch dispatch table for hybrid AOT / runtime target lookup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndirectDispatchTable {
    entries: BTreeMap<u64, Key>,
}

impl IndirectDispatchTable {
    pub fn register(&mut self, guest_rip: u64, key: Key) {
        self.entries.insert(guest_rip, key);
    }

    pub fn resolve(&self, guest_rip: u64) -> Option<&Key> {
        self.entries.get(&guest_rip)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Output of lifting a loaded guest image.
#[derive(Debug, Clone)]
pub struct LiftResult {
    pub program: Program,
    pub dispatch_table: IndirectDispatchTable,
    pub unimplemented_pcs: Vec<u64>,
}

#[derive(Debug, Error)]
pub enum LiftError {
    #[error("unmapped or empty code at 0x{0:x}")]
    UnmappedCode(u64),
    #[error("unsupported x86-64 opcode at 0x{pc:x}: {bytes:02x?}")]
    UnsupportedOpcode { pc: u64, bytes: Vec<u8> },
    #[error("block discovery exceeded max_blocks limit ({0})")]
    BlockLimitExceeded(usize),
}

const ALL_GPRS: [Reg64; 16] = [
    Reg64::Rax,
    Reg64::Rcx,
    Reg64::Rdx,
    Reg64::Rbx,
    Reg64::Rsp,
    Reg64::Rbp,
    Reg64::Rsi,
    Reg64::Rdi,
    Reg64::R8,
    Reg64::R9,
    Reg64::R10,
    Reg64::R11,
    Reg64::R12,
    Reg64::R13,
    Reg64::R14,
    Reg64::R15,
];

fn all_reg_decls() -> Vec<RegDecl> {
    ALL_GPRS
        .iter()
        .map(|r| RegDecl {
            name: r.ir_name().to_string(),
            width: 64,
        })
        .collect()
}

struct BlockBuilder {
    next_id: u16,
    effects: Vec<Effect>,
}

impl BlockBuilder {
    fn new() -> Self {
        Self {
            next_id: 0,
            effects: Vec::new(),
        }
    }

    fn fresh(&mut self, ty: Ty) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        Value { id, ty }
    }

    fn atom(v: Value) -> Atom {
        Atom::Value { id: v.id, ty: v.ty }
    }

    fn read_reg(&mut self, reg: Reg64, width: u8) -> Atom {
        let out = self.fresh(Ty::Bits(width));
        self.effects.push(Effect::ReadReg {
            out,
            reg: reg.ir_name().to_string(),
            lsb: 0,
        });
        Self::atom(out)
    }

    fn write_reg(&mut self, reg: Reg64, src: Atom, width: u8) {
        let policy = if width == 32 {
            "zero_extend"
        } else {
            "replace"
        };
        self.effects.push(Effect::WriteReg {
            reg: reg.ir_name().to_string(),
            src,
            policy: policy.to_string(),
            lsb: 0,
        });
    }

    fn emit_addr(&mut self, mem: MemAddr, next_pc: u64) -> Atom {
        match mem {
            MemAddr::RipRel(disp) => Atom::int((next_pc as i64).wrapping_add(disp) as u64, 64),
            MemAddr::BaseDisp { base, disp } => {
                let b = self.read_reg(base, 64);
                if disp == 0 {
                    b
                } else {
                    let out = self.fresh(Ty::Bits(64));
                    let (alu, mag) = if disp < 0 {
                        ("sub", disp.unsigned_abs())
                    } else {
                        ("add", disp as u64)
                    };
                    self.effects.push(Effect::Alu {
                        out,
                        alu: alu.into(),
                        lhs: b,
                        rhs: Atom::int(mag, 64),
                        flags: vec![],
                    });
                    Self::atom(out)
                }
            }
        }
    }

    fn emit_alu_with_flags(&mut self, alu: &str, lhs: Atom, rhs: Atom, width: u8) -> Atom {
        let out = self.fresh(Ty::Bits(width));
        let zf = self.fresh(Ty::Bool);
        let sf = self.fresh(Ty::Bool);
        let mut flags = vec![("zero".to_string(), zf), ("sign".to_string(), sf)];
        let cf_of = if matches!(alu, "add" | "sub") {
            let cf_name = if alu == "sub" { "borrow" } else { "carry" };
            let cf = self.fresh(Ty::Bool);
            let of = self.fresh(Ty::Bool);
            flags.push((cf_name.to_string(), cf));
            flags.push(("overflow".to_string(), of));
            Some((cf, of))
        } else {
            None
        };
        self.effects.push(Effect::Alu {
            out,
            alu: alu.to_string(),
            lhs,
            rhs,
            flags,
        });
        self.effects.push(Effect::WriteFlag {
            name: "ZF".into(),
            src: Some(Self::atom(zf)),
        });
        self.effects.push(Effect::WriteFlag {
            name: "SF".into(),
            src: Some(Self::atom(sf)),
        });
        if let Some((cf, of)) = cf_of {
            self.effects.push(Effect::WriteFlag {
                name: "CF".into(),
                src: Some(Self::atom(cf)),
            });
            self.effects.push(Effect::WriteFlag {
                name: "OF".into(),
                src: Some(Self::atom(of)),
            });
        } else {
            self.effects.push(Effect::WriteFlag {
                name: "CF".into(),
                src: Some(Atom::bool(false)),
            });
            self.effects.push(Effect::WriteFlag {
                name: "OF".into(),
                src: Some(Atom::bool(false)),
            });
        }
        Self::atom(out)
    }

    fn emit_cond(&mut self, cond: Cond) -> Atom {
        match cond {
            Cond::E => {
                let zf = self.fresh(Ty::Bool);
                self.effects.push(Effect::ReadFlag {
                    out: zf,
                    name: "ZF".into(),
                });
                Self::atom(zf)
            }
            Cond::Ne => {
                let zf = self.fresh(Ty::Bool);
                self.effects.push(Effect::ReadFlag {
                    out: zf,
                    name: "ZF".into(),
                });
                let nz = self.fresh(Ty::Bool);
                self.effects.push(Effect::BoolNot {
                    out: nz,
                    src: Self::atom(zf),
                });
                Self::atom(nz)
            }
            Cond::B => {
                let cf = self.fresh(Ty::Bool);
                self.effects.push(Effect::ReadFlag {
                    out: cf,
                    name: "CF".into(),
                });
                Self::atom(cf)
            }
            Cond::Ae => {
                let cf = self.fresh(Ty::Bool);
                self.effects.push(Effect::ReadFlag {
                    out: cf,
                    name: "CF".into(),
                });
                let nc = self.fresh(Ty::Bool);
                self.effects.push(Effect::BoolNot {
                    out: nc,
                    src: Self::atom(cf),
                });
                Self::atom(nc)
            }
            Cond::L | Cond::Ge => {
                let sf = self.fresh(Ty::Bool);
                let of = self.fresh(Ty::Bool);
                self.effects.push(Effect::ReadFlag {
                    out: sf,
                    name: "SF".into(),
                });
                self.effects.push(Effect::ReadFlag {
                    out: of,
                    name: "OF".into(),
                });
                let sf8 = self.fresh(Ty::Bits(8));
                let of8 = self.fresh(Ty::Bits(8));
                self.effects.push(Effect::Select {
                    out: sf8,
                    cond: Self::atom(sf),
                    yes: Atom::int(1, 8),
                    no: Atom::int(0, 8),
                });
                self.effects.push(Effect::Select {
                    out: of8,
                    cond: Self::atom(of),
                    yes: Atom::int(1, 8),
                    no: Atom::int(0, 8),
                });
                let diff = self.fresh(Ty::Bits(8));
                let eq_zero = self.fresh(Ty::Bool);
                self.effects.push(Effect::Alu {
                    out: diff,
                    alu: "xor".into(),
                    lhs: Self::atom(sf8),
                    rhs: Self::atom(of8),
                    flags: vec![("zero".into(), eq_zero)],
                });
                if matches!(cond, Cond::Ge) {
                    Self::atom(eq_zero)
                } else {
                    let lt = self.fresh(Ty::Bool);
                    self.effects.push(Effect::BoolNot {
                        out: lt,
                        src: Self::atom(eq_zero),
                    });
                    Self::atom(lt)
                }
            }
        }
    }
}

/// Lift a loaded x86-64 ELF64 or PE32+ image into a verified `chimera_ir::Program`.
pub fn lift_image(image: &LoadedImage, cfg: &LiftConfig) -> Result<LiftResult, LiftError> {
    let entry_key = Key {
        pc: image.entry_pc,
        context: Vec::new(),
    };
    let mut queue = VecDeque::new();
    let mut visited = BTreeSet::new();
    let mut blocks = Vec::new();
    let mut dispatch_table = IndirectDispatchTable::default();
    let mut unimplemented_pcs = Vec::new();

    queue.push_back(entry_key.clone());
    visited.insert(entry_key.clone());

    while let Some(key) = queue.pop_front() {
        if blocks.len() >= cfg.max_blocks {
            return Err(LiftError::BlockLimitExceeded(cfg.max_blocks));
        }
        dispatch_table.register(key.pc, key.clone());
        let mut pc = key.pc;
        let mut bb = BlockBuilder::new();
        let terminator = loop {
            let bytes = image
                .read_bytes(pc, 15)
                .ok_or(LiftError::UnmappedCode(pc))?;
            let insn = decode_one(pc, bytes).ok_or(LiftError::UnmappedCode(pc))?;
            let next_pc = pc + insn.len as u64;
            match insn.op {
                Op::Nop => {
                    pc = next_pc;
                }
                Op::MovRegImm { dst, imm, width } => {
                    bb.write_reg(dst, Atom::int(imm, width), width);
                    pc = next_pc;
                }
                Op::MovRegReg { dst, src, width } => {
                    let v = bb.read_reg(src, width);
                    bb.write_reg(dst, v, width);
                    pc = next_pc;
                }
                Op::MovRegMem { dst, mem, width } => {
                    let addr = bb.emit_addr(mem, next_pc);
                    let out = bb.fresh(Ty::Bits(width));
                    bb.effects.push(Effect::Load { out, addr });
                    bb.write_reg(dst, BlockBuilder::atom(out), width);
                    pc = next_pc;
                }
                Op::MovMemReg { mem, src, width } => {
                    let addr = bb.emit_addr(mem, next_pc);
                    let val = bb.read_reg(src, width);
                    bb.effects.push(Effect::Store { addr, src: val });
                    pc = next_pc;
                }
                Op::Lea { dst, mem } => {
                    let addr = bb.emit_addr(mem, next_pc);
                    bb.write_reg(dst, addr, 64);
                    pc = next_pc;
                }
                Op::AluRegReg {
                    alu,
                    dst,
                    src,
                    width,
                } => {
                    let l = bb.read_reg(dst, width);
                    let r = bb.read_reg(src, width);
                    let res = bb.emit_alu_with_flags(alu, l, r, width);
                    bb.write_reg(dst, res, width);
                    pc = next_pc;
                }
                Op::AluRegImm {
                    alu,
                    dst,
                    imm,
                    width,
                } => {
                    let l = bb.read_reg(dst, width);
                    let mask = if width == 32 {
                        0xFFFF_FFFFu64
                    } else {
                        u64::MAX
                    };
                    let r = Atom::int((imm as u64) & mask, width);
                    let res = bb.emit_alu_with_flags(alu, l, r, width);
                    bb.write_reg(dst, res, width);
                    pc = next_pc;
                }
                Op::ShiftRegImm {
                    alu,
                    dst,
                    imm,
                    width,
                } => {
                    let l = bb.read_reg(dst, width);
                    let out = bb.fresh(Ty::Bits(width));
                    bb.effects.push(Effect::Alu {
                        out,
                        alu: alu.to_string(),
                        lhs: l,
                        rhs: Atom::int(imm as u64, width),
                        flags: vec![],
                    });
                    bb.write_reg(dst, BlockBuilder::atom(out), width);
                    pc = next_pc;
                }
                Op::CmpRegReg { lhs, rhs, width } => {
                    let l = bb.read_reg(lhs, width);
                    let r = bb.read_reg(rhs, width);
                    let _ = bb.emit_alu_with_flags("sub", l, r, width);
                    pc = next_pc;
                }
                Op::CmpRegImm { lhs, imm, width } => {
                    let l = bb.read_reg(lhs, width);
                    let mask = if width == 32 {
                        0xFFFF_FFFFu64
                    } else {
                        u64::MAX
                    };
                    let r = Atom::int((imm as u64) & mask, width);
                    let _ = bb.emit_alu_with_flags("sub", l, r, width);
                    pc = next_pc;
                }
                Op::TestRegReg { lhs, rhs, width } => {
                    let l = bb.read_reg(lhs, width);
                    let r = bb.read_reg(rhs, width);
                    let _ = bb.emit_alu_with_flags("and", l, r, width);
                    pc = next_pc;
                }
                Op::Push(reg) => {
                    let v = bb.read_reg(reg, 64);
                    bb.effects.push(Effect::Push64 {
                        stack_reg: "rsp".into(),
                        src: v,
                    });
                    pc = next_pc;
                }
                Op::Pop(reg) => {
                    let out = bb.fresh(Ty::Bits(64));
                    bb.effects.push(Effect::Pop64 {
                        out,
                        stack_reg: "rsp".into(),
                    });
                    bb.write_reg(reg, BlockBuilder::atom(out), 64);
                    pc = next_pc;
                }
                Op::X87Arith { .. } => {
                    // The standalone F80 arithmetic exists, but architectural x87
                    // stack, control-word and exception semantics are not lowered.
                    return Err(LiftError::UnsupportedOpcode {
                        pc,
                        bytes: bytes[..insn.len].to_vec(),
                    });
                }
                Op::CallRipMem(disp) => {
                    let slot_va = (next_pc as i64).wrapping_add(disp) as u64;
                    let bound = image.imports.iter().find(|i| i.iat_va == slot_va);
                    if let Some(imp) = bound {
                        match imp.symbol.as_str() {
                            "ExitProcess" => {
                                let status = bb.read_reg(Reg64::Rcx, 64);
                                break Terminator::Exit { status };
                            }
                            _ if cfg.allow_unimplemented_traps => {
                                unimplemented_pcs.push(pc);
                                break Terminator::UnimplementedTrap {
                                    kind: "win32_import".into(),
                                    pc,
                                    text: format!("{}!{}", imp.dll, imp.symbol),
                                };
                            }
                            _ => {
                                return Err(LiftError::UnsupportedOpcode {
                                    pc,
                                    bytes: bytes[..insn.len].to_vec(),
                                });
                            }
                        }
                    } else if cfg.allow_unimplemented_traps {
                        unimplemented_pcs.push(pc);
                        break Terminator::UnimplementedTrap {
                            kind: "indirect_rip_call".into(),
                            pc,
                            text: format!("call [0x{slot_va:x}]"),
                        };
                    } else {
                        return Err(LiftError::UnsupportedOpcode {
                            pc,
                            bytes: bytes[..insn.len].to_vec(),
                        });
                    }
                }
                Op::JmpRel(rel) => {
                    let target_pc = (next_pc as i64).wrapping_add(rel) as u64;
                    let target = Key {
                        pc: target_pc,
                        context: key.context.clone(),
                    };
                    if visited.insert(target.clone()) {
                        queue.push_back(target.clone());
                    }
                    break Terminator::Goto { target };
                }
                Op::JccRel { cond, rel } => {
                    let c = bb.emit_cond(cond);
                    let yes_pc = (next_pc as i64).wrapping_add(rel) as u64;
                    let yes = Key {
                        pc: yes_pc,
                        context: key.context.clone(),
                    };
                    let no = Key {
                        pc: next_pc,
                        context: key.context.clone(),
                    };
                    if visited.insert(yes.clone()) {
                        queue.push_back(yes.clone());
                    }
                    if visited.insert(no.clone()) {
                        queue.push_back(no.clone());
                    }
                    break Terminator::Branch { cond: c, yes, no };
                }
                Op::CallRel(rel) => {
                    let target_pc = (next_pc as i64).wrapping_add(rel) as u64;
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
                    break Terminator::Call {
                        target,
                        return_pc: next_pc,
                        stack_reg: "rsp".into(),
                    };
                }
                Op::Ret => {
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
                        break Terminator::Ret {
                            target,
                            expected,
                            stack_reg: "rsp".into(),
                        };
                    } else {
                        let status = bb.read_reg(Reg64::Rax, 64);
                        break Terminator::Exit { status };
                    }
                }
                Op::Syscall => {
                    let status = bb.read_reg(Reg64::Rdi, 64);
                    break Terminator::Exit { status };
                }
                Op::Hlt => {
                    break Terminator::GuestTrap;
                }
                Op::CallReg(reg) => {
                    if cfg.allow_unimplemented_traps {
                        unimplemented_pcs.push(pc);
                        break Terminator::UnimplementedTrap {
                            kind: "indirect_call".into(),
                            pc,
                            text: format!("call {}", reg.ir_name()),
                        };
                    }
                    return Err(LiftError::UnsupportedOpcode {
                        pc,
                        bytes: bytes[..insn.len].to_vec(),
                    });
                }
                Op::Unknown(raw) => {
                    if cfg.allow_unimplemented_traps {
                        unimplemented_pcs.push(pc);
                        break Terminator::UnimplementedTrap {
                            kind: "opcode".into(),
                            pc,
                            text: format!("{raw:02x?}"),
                        };
                    }
                    return Err(LiftError::UnsupportedOpcode { pc, bytes: raw });
                }
            }
        };

        blocks.push(Block {
            key,
            effects: bb.effects,
            terminator,
        });
    }

    let stack_top = cfg.stack_base + cfg.stack_size;
    let initial_regs = ALL_GPRS
        .iter()
        .map(|r| {
            let val = if *r == Reg64::Rsp { stack_top } else { 0 };
            (r.ir_name().to_string(), val, u64::MAX)
        })
        .collect();

    let program = Program {
        registers: all_reg_decls(),
        initial_regs,
        initial_flags: vec![
            ("ZF".into(), Some(false)),
            ("SF".into(), Some(false)),
            ("CF".into(), Some(false)),
            ("OF".into(), Some(false)),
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
        process_entry: None,
        permitted_dirs: vec![],
    };

    Ok(LiftResult {
        program,
        dispatch_table,
        unimplemented_pcs,
    })
}
