//! Pure-Rust CFG and block-local SSA lifter emitting `chimera_ir::Program`.

use crate::loader::LoadedImage;
use crate::lower::{all_vreg_decls, lower, BlockBuilder, Flow, LowerCtx, RegOp};
use crate::x86_decode::Reg64;
use chimera_ir::{Block, Key, Program, RegDecl, Stack, Terminator};
use iced_x86::{Decoder, DecoderOptions};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use thiserror::Error;

/// Lifter configuration (strict admission by default).
#[derive(Debug, Clone)]
pub struct LiftConfig {
    pub max_blocks: usize,
    pub allow_unimplemented_traps: bool,
    pub linux_runtime: bool,
    pub dynamic_calls: bool,
    pub stack_base: u64,
    pub stack_size: u64,
}

impl Default for LiftConfig {
    fn default() -> Self {
        Self {
            max_blocks: 16_384,
            allow_unimplemented_traps: false,
            linux_runtime: true,
            dynamic_calls: false,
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

/// Scan read-only non-executable segments for aligned 64-bit pointers into executable code.
pub fn discover_rodata_jump_targets(image: &LoadedImage, max_targets: usize) -> Vec<u64> {
    let mut out = BTreeSet::new();
    for seg in &image.segments {
        if (seg.flags & 1) != 0 || (seg.flags & 2) != 0 || (seg.flags & 4) == 0 {
            continue;
        }
        let (chunks, _) = seg.data.as_chunks::<8>();
        for &bytes in chunks {
            let ptr = u64::from_le_bytes(bytes);
            if image.is_executable(ptr) {
                out.insert(ptr);
                if out.len() >= max_targets {
                    return out.into_iter().collect();
                }
            }
        }
    }
    out.into_iter().collect()
}

fn all_reg_decls() -> Vec<RegDecl> {
    ALL_GPRS
        .iter()
        .map(|r| RegDecl {
            name: r.ir_name().to_string(),
            width: 64,
        })
        .collect()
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
    let mut dynamic_continuations: BTreeSet<Key> = BTreeSet::new();

    queue.push_back(entry_key.clone());
    visited.insert(entry_key.clone());

    while let Some(key) = queue.pop_front() {
        if blocks.len() >= cfg.max_blocks {
            return Err(LiftError::BlockLimitExceeded(cfg.max_blocks));
        }
        dispatch_table.register(key.pc, key.clone());
        let mut pc = key.pc;
        let mut bb = BlockBuilder::new();
        let ctx = LowerCtx { cfg, image };
        let terminator = loop {
            let bytes = image
                .read_bytes(pc, 15)
                .ok_or(LiftError::UnmappedCode(pc))?;
            let mut decoder = Decoder::with_ip(64, bytes, pc, DecoderOptions::NONE);
            if !decoder.can_decode() {
                return Err(LiftError::UnmappedCode(pc));
            }
            let insn = decoder.decode();
            if insn.is_invalid() {
                return Err(LiftError::UnmappedCode(pc));
            }
            let next_pc = pc + insn.len() as u64;
            let flow = match lower(&mut bb, &insn, next_pc, &ctx) {
                Ok(flow) => flow,
                Err(err) => {
                    if cfg.allow_unimplemented_traps {
                        unimplemented_pcs.push(pc);
                        break Terminator::UnimplementedTrap {
                            kind: err.kind.to_string(),
                            pc,
                            text: err.text.clone(),
                        };
                    }
                    return Err(LiftError::UnsupportedOpcode {
                        pc,
                        bytes: bytes[..insn.len()].to_vec(),
                    });
                }
            };
            match flow {
                Flow::Fallthrough => {
                    pc = next_pc;
                }
                Flow::Goto(target_pc) => {
                    let target = Key {
                        pc: target_pc,
                        context: key.context.clone(),
                    };
                    if visited.insert(target.clone()) {
                        queue.push_back(target.clone());
                    }
                    break Terminator::Goto { target };
                }
                Flow::Branch { cond, yes, no } => {
                    let yes = Key {
                        pc: yes,
                        context: key.context.clone(),
                    };
                    let no = Key {
                        pc: no,
                        context: key.context.clone(),
                    };
                    if visited.insert(yes.clone()) {
                        queue.push_back(yes.clone());
                    }
                    if visited.insert(no.clone()) {
                        queue.push_back(no.clone());
                    }
                    break Terminator::Branch { cond, yes, no };
                }
                Flow::Call {
                    target: target_pc,
                    return_pc,
                } => {
                    if cfg.dynamic_calls {
                        let target = Key {
                            pc: target_pc,
                            context: Vec::new(),
                        };
                        let cont = Key {
                            pc: return_pc,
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
                            stack_reg: "rsp".into(),
                        };
                    }
                    let mut callee_ctx = key.context.clone();
                    callee_ctx.push(return_pc);
                    let target = Key {
                        pc: target_pc,
                        context: callee_ctx,
                    };
                    let cont = Key {
                        pc: return_pc,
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
                        return_pc,
                        stack_reg: "rsp".into(),
                    };
                }
                Flow::Ret => {
                    if cfg.dynamic_calls && !dynamic_continuations.is_empty() {
                        break Terminator::DynamicRet {
                            allowed: Vec::new(),
                            stack_reg: "rsp".into(),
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
                        break Terminator::Ret {
                            target,
                            expected,
                            stack_reg: "rsp".into(),
                        };
                    } else {
                        let status = bb.read_gpr(RegOp {
                            base: Reg64::Rax,
                            width: 64,
                            lsb: 0,
                        });
                        break Terminator::Exit { status };
                    }
                }
                Flow::Exit { status } => {
                    break Terminator::Exit { status };
                }
                Flow::Syscall(sc) => {
                    let next = Key {
                        pc: next_pc,
                        context: key.context.clone(),
                    };
                    if visited.insert(next.clone()) {
                        queue.push_back(next.clone());
                    }
                    break Terminator::Syscall {
                        service: sc.service.to_string(),
                        args: sc.args,
                        result_reg: "rax".into(),
                        next,
                        set_regs: sc.set_regs,
                        undef_regs: sc.undef_regs,
                        undef_flags: sc.undef_flags,
                    };
                }
                Flow::GuestTrap => {
                    break Terminator::GuestTrap;
                }
            }
        };

        blocks.push(Block {
            key,
            effects: bb.effects,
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
        initial_vectors: (0..16)
            .map(|i| (format!("xmm{i}"), Some(vec![0u8; 16])))
            .collect(),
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
