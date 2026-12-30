//! Pure-Rust CFG and block-local SSA lifter emitting `chimera_ir::Program`.

use crate::iced_lower::{try_lower_iced, try_lower_iced_with_bitness, IcedLowerOutcome, LowerCtx};
use crate::loader::LoadedImage;
use crate::x86_decode::{decode_one, Cond, MemAddr, Op, Reg64};
use chimera_ir::ir::{VRegDecl, VValue};
use chimera_ir::{Atom, Block, Effect, Key, Program, RegDecl, Stack, Terminator, Ty, Value};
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
    /// Extra entry PCs to lift alongside `image.entry_pc` (e.g. `main`, `DT_INIT_ARRAY`, `.symtab` funcs, `.rodata` targets).
    pub extra_seeds: Vec<u64>,
}

impl Default for LiftConfig {
    fn default() -> Self {
        Self {
            max_blocks: 16_384,
            allow_unimplemented_traps: false,
            linux_runtime: true,
            dynamic_calls: false,
            stack_base: 0x0000_7FFF_F000_0000,
            stack_size: 0x0010_0000,
            extra_seeds: Vec::new(),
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
    #[error("unsupported guest opcode at 0x{pc:x}: {bytes:02x?}")]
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

fn xmm_name(idx: u8) -> String {
    format!("xmm{}", idx & 15)
}

fn all_vreg_decls() -> Vec<VRegDecl> {
    (0..16)
        .map(|i| VRegDecl {
            name: format!("xmm{i}"),
            width: 256,
        })
        .collect()
}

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

struct BlockBuilder {
    next_id: u16,
    next_vid: u16,
    effects: Vec<Effect>,
}

impl BlockBuilder {
    fn new() -> Self {
        Self {
            next_id: 0,
            next_vid: 0,
            effects: Vec::new(),
        }
    }

    fn fresh(&mut self, ty: Ty) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        Value { id, ty }
    }

    fn vfresh(&mut self) -> VValue {
        let id = self.next_vid;
        self.next_vid += 1;
        VValue { id }
    }

    fn vread_reg(&mut self, idx: u8) -> VValue {
        let out = self.vfresh();
        self.effects.push(Effect::VReadReg {
            out,
            reg: xmm_name(idx),
        });
        out
    }

    fn vwrite_reg(&mut self, idx: u8, src: VValue) {
        self.effects.push(Effect::VWriteReg {
            reg: xmm_name(idx),
            src: Some(src),
        });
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
            MemAddr::SibDisp { base, index, disp } => {
                let mut acc: Option<Atom> = base.map(|b| self.read_reg(b, 64));
                if let Some((idx_reg, scale)) = index {
                    let iv = self.read_reg(idx_reg, 64);
                    let scaled = if scale == 1 {
                        iv
                    } else {
                        let shift = scale.trailing_zeros() as u64;
                        let out = self.fresh(Ty::Bits(64));
                        self.effects.push(Effect::Alu {
                            out,
                            alu: "shl".into(),
                            lhs: iv,
                            rhs: Atom::int(shift, 64),
                            flags: vec![],
                        });
                        Self::atom(out)
                    };
                    acc = Some(match acc {
                        None => scaled,
                        Some(prev) => {
                            let out = self.fresh(Ty::Bits(64));
                            self.effects.push(Effect::Alu {
                                out,
                                alu: "add".into(),
                                lhs: prev,
                                rhs: scaled,
                                flags: vec![],
                            });
                            Self::atom(out)
                        }
                    });
                }
                match acc {
                    None => Atom::int(disp as u64, 64),
                    Some(prev) if disp == 0 => prev,
                    Some(prev) => {
                        let out = self.fresh(Ty::Bits(64));
                        let (alu, mag) = if disp < 0 {
                            ("sub", disp.unsigned_abs())
                        } else {
                            ("add", disp as u64)
                        };
                        self.effects.push(Effect::Alu {
                            out,
                            alu: alu.into(),
                            lhs: prev,
                            rhs: Atom::int(mag, 64),
                            flags: vec![],
                        });
                        Self::atom(out)
                    }
                }
            }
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
        let pf = self.fresh(Ty::Bool);
        let mut flags = vec![
            ("zero".to_string(), zf),
            ("sign".to_string(), sf),
            ("parity".to_string(), pf),
        ];
        let cf_of_af = if matches!(alu, "add" | "sub") {
            let cf_name = if alu == "sub" { "borrow" } else { "carry" };
            let cf = self.fresh(Ty::Bool);
            let of = self.fresh(Ty::Bool);
            let af = self.fresh(Ty::Bool);
            flags.push((cf_name.to_string(), cf));
            flags.push(("overflow".to_string(), of));
            flags.push(("aux".to_string(), af));
            Some((cf, of, af))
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
        self.effects.push(Effect::WriteFlag {
            name: "PF".into(),
            src: Some(Self::atom(pf)),
        });
        if let Some((cf, of, af)) = cf_of_af {
            self.effects.push(Effect::WriteFlag {
                name: "CF".into(),
                src: Some(Self::atom(cf)),
            });
            self.effects.push(Effect::WriteFlag {
                name: "OF".into(),
                src: Some(Self::atom(of)),
            });
            self.effects.push(Effect::WriteFlag {
                name: "AF".into(),
                src: Some(Self::atom(af)),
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
            // AF is architecturally undefined after AND/OR/XOR/TEST on x86-64.
            self.effects.push(Effect::WriteFlag {
                name: "AF".into(),
                src: None,
            });
        }
        Self::atom(out)
    }

    fn read_flag(&mut self, name: &str) -> Atom {
        let out = self.fresh(Ty::Bool);
        self.effects.push(Effect::ReadFlag {
            out,
            name: name.into(),
        });
        Self::atom(out)
    }

    fn bool_not(&mut self, src: Atom) -> Atom {
        let out = self.fresh(Ty::Bool);
        self.effects.push(Effect::BoolNot { out, src });
        Self::atom(out)
    }

    fn bool_or(&mut self, a: Atom, b: Atom) -> Atom {
        let out = self.fresh(Ty::Bool);
        self.effects.push(Effect::Select {
            out,
            cond: a,
            yes: Atom::bool(true),
            no: b,
        });
        Self::atom(out)
    }

    fn bool_xor(&mut self, a: Atom, b: Atom) -> Atom {
        let not_b = self.bool_not(b);
        let out = self.fresh(Ty::Bool);
        self.effects.push(Effect::Select {
            out,
            cond: a,
            yes: not_b,
            no: b,
        });
        Self::atom(out)
    }

    fn emit_cond(&mut self, cond: Cond) -> Atom {
        match cond {
            Cond::O => self.read_flag("OF"),
            Cond::No => {
                let f = self.read_flag("OF");
                self.bool_not(f)
            }
            Cond::B => self.read_flag("CF"),
            Cond::Ae => {
                let f = self.read_flag("CF");
                self.bool_not(f)
            }
            Cond::E => self.read_flag("ZF"),
            Cond::Ne => {
                let f = self.read_flag("ZF");
                self.bool_not(f)
            }
            Cond::Be => {
                let cf = self.read_flag("CF");
                let zf = self.read_flag("ZF");
                self.bool_or(cf, zf)
            }
            Cond::A => {
                let cf = self.read_flag("CF");
                let zf = self.read_flag("ZF");
                let be = self.bool_or(cf, zf);
                self.bool_not(be)
            }
            Cond::S => self.read_flag("SF"),
            Cond::Ns => {
                let f = self.read_flag("SF");
                self.bool_not(f)
            }
            Cond::P => self.read_flag("PF"),
            Cond::Np => {
                let f = self.read_flag("PF");
                self.bool_not(f)
            }
            Cond::L => {
                let sf = self.read_flag("SF");
                let of = self.read_flag("OF");
                self.bool_xor(sf, of)
            }
            Cond::Ge => {
                let sf = self.read_flag("SF");
                let of = self.read_flag("OF");
                let l = self.bool_xor(sf, of);
                self.bool_not(l)
            }
            Cond::Le => {
                let zf = self.read_flag("ZF");
                let sf = self.read_flag("SF");
                let of = self.read_flag("OF");
                let l = self.bool_xor(sf, of);
                self.bool_or(zf, l)
            }
            Cond::G => {
                let zf = self.read_flag("ZF");
                let sf = self.read_flag("SF");
                let of = self.read_flag("OF");
                let l = self.bool_xor(sf, of);
                let le = self.bool_or(zf, l);
                self.bool_not(le)
            }
        }
    }
}

/// Lift a loaded x86-64 ELF64 or PE32+ image into a verified `chimera_ir::Program`.
/// Lift a loaded guest image into shared IR, dispatching on the guest ISA.
pub fn lift_image(image: &LoadedImage, cfg: &LiftConfig) -> Result<LiftResult, LiftError> {
    match image.format {
        crate::loader::BinaryFormat::Elf64X86_64
        | crate::loader::BinaryFormat::Elf32X86
        | crate::loader::BinaryFormat::Pe32PlusX86_64
        | crate::loader::BinaryFormat::Pe32X86 => lift_x86_64(image, cfg),
        crate::loader::BinaryFormat::Elf64Aarch64 => crate::aarch64::lift_aarch64(image, cfg),
        crate::loader::BinaryFormat::Elf64Riscv64 => crate::riscv64::lift_riscv64(image, cfg),
    }
}

fn lift_x86_64(image: &LoadedImage, cfg: &LiftConfig) -> Result<LiftResult, LiftError> {
    let plt_stubs = crate::dyn_elf::resolve_plt_stub_map(image);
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
    for &seed_pc in &cfg.extra_seeds {
        if image.is_executable(seed_pc) {
            let sk = Key {
                pc: seed_pc,
                context: Vec::new(),
            };
            if visited.insert(sk.clone()) {
                queue.push_back(sk);
            }
        }
    }

    while let Some(key) = queue.pop_front() {
        if blocks.len() >= cfg.max_blocks {
            return Err(LiftError::BlockLimitExceeded(cfg.max_blocks));
        }
        dispatch_table.register(key.pc, key.clone());
        let res = lift_single_block_x86_64(
            image,
            cfg,
            &plt_stubs,
            key,
            !dynamic_continuations.is_empty(),
        )?;
        for dc in res.dynamic_conts {
            dynamic_continuations.insert(dc);
        }
        unimplemented_pcs.extend(res.unimplemented_pcs);
        for nxt in res.outgoing {
            if visited.insert(nxt.clone()) {
                queue.push_back(nxt);
            }
        }
        blocks.extend(res.blocks);
    }

    if cfg.dynamic_calls && !dynamic_continuations.is_empty() && dynamic_continuations.len() <= 256
    {
        let allowed_vec: Vec<Key> = dynamic_continuations.into_iter().collect();
        for b in &mut blocks {
            if let Terminator::DynamicRet { allowed, .. } = &mut b.terminator {
                *allowed = allowed_vec.clone();
            }
        }
    }

    let eff_stack_base = if image.format.bitness() == 32 && cfg.stack_base > 0xFFFF_0000 {
        0x7FEE_0000u64
    } else {
        cfg.stack_base
    };
    let stack_top = eff_stack_base + cfg.stack_size;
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
            base: eff_stack_base,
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
        // Linux x86-64 guests start with a real argc/argv/envp/auxv process
        // stack; PE32+ guests keep the Win32 synthetic-stack path instead.
        process_entry: match image.format {
            crate::loader::BinaryFormat::Elf64X86_64
                if cfg.linux_runtime && image.phdr.is_some() =>
            {
                Some(chimera_ir::ProcessEntry { phdr: image.phdr })
            }
            _ => None,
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
        dispatch_table,
        unimplemented_pcs,
    })
}

/// Compact metadata for a single discovered basic block (Pass 1 of VELOCITY streaming lift).
#[derive(Debug, Clone)]
pub struct CfgBlockMeta {
    pub key: Key,
    pub successors: Vec<Key>,
    pub is_call_target: bool,
    pub is_synthetic_rep: bool,
}

/// Compact whole-program CFG index built in Pass 1 with O(blocks) memory (~64 bytes/block)
/// and zero `Vec<Effect>` retention.
#[derive(Debug, Clone)]
pub struct CfgIndex {
    pub entry: Key,
    pub blocks: Vec<CfgBlockMeta>,
    pub unimplemented_pcs: Vec<u64>,
    pub has_dynamic_calls: bool,
    pub plt_stubs: BTreeMap<u64, u64>,
}

/// Result of lifting a single x86-64 guest block (usually 1 block, or 2 for `rep stos/movs`).
struct SingleBlockResult {
    blocks: Vec<Block>,
    outgoing: Vec<Key>,
    call_targets: Vec<Key>,
    dynamic_conts: Vec<Key>,
    unimplemented_pcs: Vec<u64>,
}

/// Lift a single x86-64 block at `key` using the exact production decoder (`x86_decode` + `iced_lower` + active SLEIGH fallback).
#[allow(clippy::too_many_arguments)]
fn lift_single_block_x86_64(
    image: &LoadedImage,
    cfg: &LiftConfig,
    plt_stubs: &BTreeMap<u64, u64>,
    key: Key,
    has_dynamic_conts_hint: bool,
) -> Result<SingleBlockResult, LiftError> {
    let mut blocks: Vec<Block> = Vec::with_capacity(2);
    let mut queue: VecDeque<Key> = VecDeque::new();
    let mut visited: BTreeSet<Key> = BTreeSet::new();
    let mut dynamic_continuations: BTreeSet<Key> = BTreeSet::new();
    if has_dynamic_conts_hint {
        dynamic_continuations.insert(Key {
            pc: u64::MAX,
            context: Vec::new(),
        });
    }
    let mut unimplemented_pcs: Vec<u64> = Vec::new();
    let mut pc = key.pc;
    let mut bb = BlockBuilder::new();
    let terminator = loop {
        if let Some(&stub_va) = plt_stubs.get(&pc) {
            break Terminator::IndirectJump {
                target: Atom::int(stub_va, 64),
                allowed: Vec::new(),
            };
        }
        let Some(bytes) = image.read_bytes(pc, 15) else {
            if cfg.allow_unimplemented_traps {
                unimplemented_pcs.push(pc);
                break Terminator::UnimplementedTrap {
                    kind: "unmapped_code".into(),
                    pc,
                    text: format!("unmapped code at 0x{pc:x}"),
                };
            }
            return Err(LiftError::UnmappedCode(pc));
        };
        if image.format.bitness() == 32 {
            let mut lctx = LowerCtx {
                next_id: &mut bb.next_id,
                next_vid: &mut bb.next_vid,
                effects: &mut bb.effects,
            };
            match try_lower_iced_with_bitness(32, bytes, pc, true, &mut lctx) {
                IcedLowerOutcome::Continue { next_pc: iced_next } => {
                    pc = iced_next;
                    continue;
                }
                IcedLowerOutcome::DirectJump { target } => {
                    let tgt = Key {
                        pc: target,
                        context: Vec::new(),
                    };
                    if visited.insert(tgt.clone()) {
                        queue.push_back(tgt.clone());
                    }
                    break Terminator::Goto { target: tgt };
                }
                IcedLowerOutcome::CondBranch { cond, yes, no } => {
                    let yk = Key {
                        pc: yes,
                        context: Vec::new(),
                    };
                    let nk = Key {
                        pc: no,
                        context: Vec::new(),
                    };
                    if visited.insert(yk.clone()) {
                        queue.push_back(yk.clone());
                    }
                    if visited.insert(nk.clone()) {
                        queue.push_back(nk.clone());
                    }
                    break Terminator::Branch {
                        cond,
                        yes: yk,
                        no: nk,
                    };
                }
                IcedLowerOutcome::DirectCall32 {
                    target,
                    next_pc: iced_next,
                } => {
                    let tgt = Key {
                        pc: target,
                        context: Vec::new(),
                    };
                    let cont = Key {
                        pc: iced_next,
                        context: Vec::new(),
                    };
                    dynamic_continuations.insert(cont.clone());
                    if visited.insert(tgt.clone()) {
                        queue.push_back(tgt.clone());
                    }
                    if visited.insert(cont.clone()) {
                        queue.push_back(cont.clone());
                    }
                    break Terminator::Goto { target: tgt };
                }
                IcedLowerOutcome::IndirectCall32 {
                    target,
                    next_pc: iced_next,
                } => {
                    let cont = Key {
                        pc: iced_next,
                        context: Vec::new(),
                    };
                    dynamic_continuations.insert(cont.clone());
                    if visited.insert(cont.clone()) {
                        queue.push_back(cont.clone());
                    }
                    break Terminator::IndirectJump {
                        target,
                        allowed: Vec::new(),
                    };
                }
                IcedLowerOutcome::DynamicRet32 { target } => {
                    break Terminator::IndirectJump {
                        target,
                        allowed: Vec::new(),
                    };
                }
                IcedLowerOutcome::IndirectJump { target } => {
                    break Terminator::IndirectJump {
                        target,
                        allowed: Vec::new(),
                    };
                }
                IcedLowerOutcome::LinuxSyscallI386 { next_pc: iced_next } => {
                    let nk = Key {
                        pc: iced_next,
                        context: Vec::new(),
                    };
                    if visited.insert(nk.clone()) {
                        queue.push_back(nk.clone());
                    }
                    let nr = bb.read_reg(Reg64::Rax, 64);
                    let a0 = bb.read_reg(Reg64::Rbx, 64);
                    let a1 = bb.read_reg(Reg64::Rcx, 64);
                    let a2 = bb.read_reg(Reg64::Rdx, 64);
                    let a3 = bb.read_reg(Reg64::Rsi, 64);
                    let a4 = bb.read_reg(Reg64::Rdi, 64);
                    let a5 = bb.read_reg(Reg64::Rbp, 64);
                    break Terminator::Syscall {
                        service: "linux_raw_i386".into(),
                        args: vec![nr, a0, a1, a2, a3, a4, a5],
                        result_reg: "rax".into(),
                        next: nk,
                        set_regs: Vec::new(),
                        undef_regs: Vec::new(),
                        undef_flags: Vec::new(),
                    };
                }
                IcedLowerOutcome::Ret | IcedLowerOutcome::IndirectCall { .. } => {
                    let status = bb.read_reg(Reg64::Rax, 64);
                    break Terminator::Exit { status };
                }
                IcedLowerOutcome::Unsupported { text, .. } => {
                    if cfg.allow_unimplemented_traps {
                        unimplemented_pcs.push(pc);
                        break Terminator::UnimplementedTrap {
                            kind: "instruction".into(),
                            pc,
                            text,
                        };
                    }
                    return Err(LiftError::UnsupportedOpcode {
                        pc,
                        bytes: bytes[..bytes.len().min(4)].to_vec(),
                    });
                }
            }
        }
        let Some(insn) = decode_one(pc, bytes) else {
            if cfg.allow_unimplemented_traps {
                unimplemented_pcs.push(pc);
                break Terminator::UnimplementedTrap {
                    kind: "undecodable_code".into(),
                    pc,
                    text: format!("undecodable code at 0x{pc:x}"),
                };
            }
            return Err(LiftError::UnmappedCode(pc));
        };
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
            Op::Lea { dst, mem, width } => {
                let addr = bb.emit_addr(mem, next_pc);
                let val = if width < 64 {
                    let t = bb.fresh(Ty::Bits(width));
                    bb.effects.push(Effect::Cast {
                        out: t,
                        src: addr,
                        kind: "trunc".into(),
                    });
                    BlockBuilder::atom(t)
                } else {
                    addr
                };
                bb.write_reg(dst, val, width);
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
                let count = (imm as u64) & if width == 64 { 63 } else { 31 };
                let res = if count != 0 {
                    bb.emit_alu_with_flags(alu, l, Atom::int(count, width), width)
                } else {
                    l
                };
                bb.write_reg(dst, res, width);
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
            Op::MovsdRegReg { dst, src } => {
                let dv = bb.vread_reg(dst);
                let sv = bb.vread_reg(src);
                let out = bb.vfresh();
                bb.effects.push(Effect::VMovSD {
                    out,
                    dst: dv,
                    src: sv,
                });
                bb.vwrite_reg(dst, out);
                pc = next_pc;
            }
            Op::MovsdRegMem { dst, mem } => {
                let addr = bb.emit_addr(mem, next_pc);
                let out = bb.vfresh();
                bb.effects.push(Effect::VLoadQ { out, addr });
                bb.vwrite_reg(dst, out);
                pc = next_pc;
            }
            Op::MovsdMemReg { mem, src } => {
                let addr = bb.emit_addr(mem, next_pc);
                let sv = bb.vread_reg(src);
                bb.effects.push(Effect::VStoreQ { addr, src: sv });
                pc = next_pc;
            }
            Op::F64BinRegReg { fop, dst, src } => {
                let lv = bb.vread_reg(dst);
                let rv = bb.vread_reg(src);
                let out = bb.vfresh();
                bb.effects.push(Effect::VF64Bin {
                    out,
                    fop: fop.into(),
                    lhs: lv,
                    rhs: rv,
                });
                bb.vwrite_reg(dst, out);
                pc = next_pc;
            }
            Op::SqrtsdRegReg { dst, src } => {
                let dv = bb.vread_reg(dst);
                let sv = bb.vread_reg(src);
                let out = bb.vfresh();
                bb.effects.push(Effect::VF64Sqrt {
                    out,
                    dst: dv,
                    src: sv,
                });
                bb.vwrite_reg(dst, out);
                pc = next_pc;
            }
            Op::UcomisdRegReg { lhs, rhs } => {
                let lv = bb.vread_reg(lhs);
                let rv = bb.vread_reg(rhs);
                let zf = bb.fresh(Ty::Bool);
                let pf = bb.fresh(Ty::Bool);
                let cf = bb.fresh(Ty::Bool);
                bb.effects.push(Effect::VF64Cmp {
                    zf,
                    pf,
                    cf,
                    lhs: lv,
                    rhs: rv,
                });
                bb.effects.push(Effect::WriteFlag {
                    name: "ZF".into(),
                    src: Some(BlockBuilder::atom(zf)),
                });
                bb.effects.push(Effect::WriteFlag {
                    name: "PF".into(),
                    src: Some(BlockBuilder::atom(pf)),
                });
                bb.effects.push(Effect::WriteFlag {
                    name: "CF".into(),
                    src: Some(BlockBuilder::atom(cf)),
                });
                bb.effects.push(Effect::WriteFlag {
                    name: "OF".into(),
                    src: Some(Atom::bool(false)),
                });
                bb.effects.push(Effect::WriteFlag {
                    name: "SF".into(),
                    src: Some(Atom::bool(false)),
                });
                bb.effects.push(Effect::WriteFlag {
                    name: "AF".into(),
                    src: Some(Atom::bool(false)),
                });
                pc = next_pc;
            }
            Op::Cvtsi2sdRegReg { dst, src, width } => {
                let dv = bb.vread_reg(dst);
                let iv = bb.read_reg(src, width);
                let out = bb.vfresh();
                bb.effects.push(Effect::VF64FromInt {
                    out,
                    dst: dv,
                    src: iv,
                });
                bb.vwrite_reg(dst, out);
                pc = next_pc;
            }
            Op::Cvttsd2siRegReg { dst, src, width } => {
                let sv = bb.vread_reg(src);
                let out = bb.fresh(Ty::Bits(width));
                bb.effects.push(Effect::VF64ToInt {
                    out,
                    src: sv,
                    trunc: true,
                });
                bb.write_reg(dst, BlockBuilder::atom(out), width);
                pc = next_pc;
            }
            Op::XorpdRegReg { dst, src } => {
                let lv = bb.vread_reg(dst);
                let rv = bb.vread_reg(src);
                let out = bb.vfresh();
                bb.effects.push(Effect::VXor {
                    out,
                    lhs: lv,
                    rhs: rv,
                });
                bb.vwrite_reg(dst, out);
                pc = next_pc;
            }
            Op::MovapdRegReg { dst, src } => {
                let sv = bb.vread_reg(src);
                bb.vwrite_reg(dst, sv);
                pc = next_pc;
            }
            Op::MovqXmmReg { dst, src, width } => {
                let iv = bb.read_reg(src, width);
                let out = bb.vfresh();
                bb.effects.push(Effect::VMovD { out, src: iv });
                bb.vwrite_reg(dst, out);
                pc = next_pc;
            }
            Op::MovqRegXmm { dst, src, width } => {
                let sv = bb.vread_reg(src);
                let out = bb.fresh(Ty::Bits(width));
                bb.effects.push(Effect::VExtractD { out, src: sv });
                bb.write_reg(dst, BlockBuilder::atom(out), width);
                pc = next_pc;
            }
            Op::X87Arith { .. } => {
                // The standalone F80 arithmetic exists, but architectural x87
                // stack, control-word and exception semantics are not lowered.
                if cfg.allow_unimplemented_traps {
                    unimplemented_pcs.push(pc);
                    break Terminator::UnimplementedTrap {
                        kind: "x87_arith".into(),
                        pc,
                        text: format!("x87_arith at 0x{pc:x}"),
                    };
                }
                return Err(LiftError::UnsupportedOpcode {
                    pc,
                    bytes: bytes[..insn.len].to_vec(),
                });
            }
            Op::CallRipMem(disp) => {
                let slot_va = (next_pc as i64).wrapping_add(disp) as u64;
                let bound = image.imports.iter().find(|i| i.iat_va == slot_va);
                if cfg.dynamic_calls && (bound.is_some() || slot_va != 0) {
                    let out = bb.fresh(Ty::Bits(64));
                    bb.effects.push(Effect::Load {
                        out,
                        addr: Atom::int(slot_va, 64),
                    });
                    let cont = Key {
                        pc: next_pc,
                        context: Vec::new(),
                    };
                    dynamic_continuations.insert(cont.clone());
                    if visited.insert(cont.clone()) {
                        queue.push_back(cont.clone());
                    }
                    break Terminator::IndirectCall {
                        target: BlockBuilder::atom(out),
                        continuation: cont,
                        stack_reg: "rsp".into(),
                        allowed: Vec::new(),
                    };
                }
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
                        stack_reg: "rsp".into(),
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
                break Terminator::Call {
                    target,
                    return_pc: next_pc,
                    stack_reg: "rsp".into(),
                };
            }
            Op::Ret => {
                if cfg.dynamic_calls
                    && (!dynamic_continuations.is_empty() || !cfg.extra_seeds.is_empty())
                {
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
                    let status = bb.read_reg(Reg64::Rax, 64);
                    break Terminator::Exit { status };
                }
            }
            Op::Syscall => {
                if cfg.linux_runtime && image.is_executable(next_pc) {
                    // Linux `syscall` always returns to the following instruction. This holds in
                    // dynamic-call mode too (only the call/ret CFG edges become dynamic); the
                    // runtime translates the guest syscall identity separately from the host's.
                    let nr = bb.read_reg(Reg64::Rax, 64);
                    let a0 = bb.read_reg(Reg64::Rdi, 64);
                    let a1 = bb.read_reg(Reg64::Rsi, 64);
                    let a2 = bb.read_reg(Reg64::Rdx, 64);
                    let a3 = bb.read_reg(Reg64::R10, 64);
                    let a4 = bb.read_reg(Reg64::R8, 64);
                    let a5 = bb.read_reg(Reg64::R9, 64);
                    let next_key = Key {
                        pc: next_pc,
                        context: key.context.clone(),
                    };
                    if visited.insert(next_key.clone()) {
                        queue.push_back(next_key.clone());
                    }
                    break Terminator::Syscall {
                        service: "linux_raw".into(),
                        args: vec![nr, a0, a1, a2, a3, a4, a5],
                        result_reg: "rax".into(),
                        set_regs: Vec::new(),
                        undef_regs: Vec::new(),
                        undef_flags: Vec::new(),
                        next: next_key,
                    };
                } else {
                    let status = bb.read_reg(Reg64::Rdi, 64);
                    break Terminator::Exit { status };
                }
            }
            Op::Hlt => {
                break Terminator::GuestTrap;
            }
            Op::CallReg(reg) => {
                if cfg.dynamic_calls {
                    let target = bb.read_reg(reg, 64);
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
                        stack_reg: "rsp".into(),
                        allowed: Vec::new(),
                    };
                }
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
                // Handle `rep stos{b,d,q}` as a clean self-looping block (check full `bytes` window
                // because `x86_decode` may return only a 1-byte Unknown slice on `0xF3` prefix).
                let _ = raw;
                // Handle single-step `movs{b,w,d,q}` without REP prefix.
                if let Some((stride, len)) = match bytes {
                    [0x48, 0xA5, ..] => Some((8u64, 2u64)),
                    [0xA5, ..] => Some((4u64, 1u64)),
                    [0x66, 0xA5, ..] => Some((2u64, 2u64)),
                    [0xA4, ..] => Some((1u64, 1u64)),
                    _ => None,
                } {
                    let lrsi = bb.read_reg(Reg64::Rsi, 64);
                    let lrdi = bb.read_reg(Reg64::Rdi, 64);
                    let lval = bb.fresh(Ty::Bits((stride * 8) as u8));
                    bb.effects.push(Effect::Load {
                        out: lval,
                        addr: lrsi,
                    });
                    bb.effects.push(Effect::Store {
                        addr: lrdi,
                        src: BlockBuilder::atom(lval),
                    });
                    let nrsi = bb.fresh(Ty::Bits(64));
                    bb.effects.push(Effect::Alu {
                        out: nrsi,
                        alu: "add".into(),
                        lhs: lrsi,
                        rhs: Atom::int(stride, 64),
                        flags: vec![],
                    });
                    bb.write_reg(Reg64::Rsi, BlockBuilder::atom(nrsi), 64);
                    let nrdi = bb.fresh(Ty::Bits(64));
                    bb.effects.push(Effect::Alu {
                        out: nrdi,
                        alu: "add".into(),
                        lhs: lrdi,
                        rhs: Atom::int(stride, 64),
                        flags: vec![],
                    });
                    bb.write_reg(Reg64::Rdi, BlockBuilder::atom(nrdi), 64);
                    pc += len;
                    continue;
                }
                // Handle `rep stos{b,w,d,q}` and `rep movs{b,w,d,q}` as pure IR self-looping blocks.
                if let Some((is_movs, stride, len)) = match bytes {
                    [0xF3, 0x48, 0xAB, ..] => Some((false, 8u64, 3u64)),
                    [0xF3, 0xAB, ..] => Some((false, 4u64, 2u64)),
                    [0xF3, 0x66, 0xAB, ..] | [0x66, 0xF3, 0xAB, ..] => Some((false, 2u64, 3u64)),
                    [0xF3, 0xAA, ..] => Some((false, 1u64, 2u64)),
                    [0xF3, 0x48, 0xA5, ..] => Some((true, 8u64, 3u64)),
                    [0xF3, 0xA5, ..] => Some((true, 4u64, 2u64)),
                    [0xF3, 0x66, 0xA5, ..] | [0x66, 0xF3, 0xA5, ..] => Some((true, 2u64, 3u64)),
                    [0xF3, 0xA4, ..] => Some((true, 1u64, 2u64)),
                    _ => None,
                } {
                    if !bb.effects.is_empty() {
                        let cont = Key {
                            pc,
                            context: key.context.clone(),
                        };
                        if visited.insert(cont.clone()) {
                            queue.push_back(cont.clone());
                        }
                        break Terminator::Goto { target: cont };
                    }
                    let loop_key = Key {
                        pc: pc.wrapping_add(0xF000_0000_0000_0000),
                        context: key.context.clone(),
                    };
                    let done_key = Key {
                        pc: pc + len,
                        context: key.context.clone(),
                    };
                    if visited.insert(done_key.clone()) {
                        queue.push_back(done_key.clone());
                    }
                    let rcx = bb.read_reg(Reg64::Rcx, 64);
                    let zf = bb.fresh(Ty::Bool);
                    let dummy = bb.fresh(Ty::Bits(64));
                    bb.effects.push(Effect::Alu {
                        out: dummy,
                        alu: "or".into(),
                        lhs: rcx,
                        rhs: Atom::int(0, 64),
                        flags: vec![("zero".into(), zf)],
                    });
                    // Loop body block executes one store, increments rdi, decrements rcx, jumps back to `pc`.
                    let mut lbb = BlockBuilder::new();
                    let lrcx = lbb.read_reg(Reg64::Rcx, 64);
                    let lrdi = lbb.read_reg(Reg64::Rdi, 64);
                    let lval = if is_movs {
                        let lrsi = lbb.read_reg(Reg64::Rsi, 64);
                        let loaded = lbb.fresh(Ty::Bits((stride * 8) as u8));
                        lbb.effects.push(Effect::Load {
                            out: loaded,
                            addr: lrsi,
                        });
                        let nrsi = lbb.fresh(Ty::Bits(64));
                        lbb.effects.push(Effect::Alu {
                            out: nrsi,
                            alu: "add".into(),
                            lhs: lrsi,
                            rhs: Atom::int(stride, 64),
                            flags: vec![],
                        });
                        lbb.write_reg(Reg64::Rsi, BlockBuilder::atom(nrsi), 64);
                        BlockBuilder::atom(loaded)
                    } else {
                        lbb.read_reg(Reg64::Rax, (stride * 8) as u8)
                    };
                    lbb.effects.push(Effect::Store {
                        addr: lrdi,
                        src: lval,
                    });
                    let nrdi = lbb.fresh(Ty::Bits(64));
                    lbb.effects.push(Effect::Alu {
                        out: nrdi,
                        alu: "add".into(),
                        lhs: lrdi,
                        rhs: Atom::int(stride, 64),
                        flags: vec![],
                    });
                    lbb.write_reg(Reg64::Rdi, BlockBuilder::atom(nrdi), 64);
                    let nrcx = lbb.fresh(Ty::Bits(64));
                    lbb.effects.push(Effect::Alu {
                        out: nrcx,
                        alu: "sub".into(),
                        lhs: lrcx,
                        rhs: Atom::int(1, 64),
                        flags: vec![],
                    });
                    lbb.write_reg(Reg64::Rcx, BlockBuilder::atom(nrcx), 64);
                    blocks.push(Block {
                        key: loop_key.clone(),
                        effects: lbb.effects,
                        terminator: Terminator::Goto {
                            target: key.clone(),
                        },
                    });
                    break Terminator::Branch {
                        cond: BlockBuilder::atom(zf),
                        yes: done_key,
                        no: loop_key,
                    };
                }
                let mut lctx = LowerCtx {
                    next_id: &mut bb.next_id,
                    next_vid: &mut bb.next_vid,
                    effects: &mut bb.effects,
                };
                match try_lower_iced(bytes, pc, cfg.dynamic_calls, &mut lctx) {
                    IcedLowerOutcome::Continue { next_pc: iced_next } => {
                        pc = iced_next;
                        continue;
                    }
                    IcedLowerOutcome::Ret => {
                        if cfg.dynamic_calls
                            && (!dynamic_continuations.is_empty() || !cfg.extra_seeds.is_empty())
                        {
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
                            let status = bb.read_reg(Reg64::Rax, 64);
                            break Terminator::Exit { status };
                        }
                    }
                    IcedLowerOutcome::IndirectJump { target } => {
                        break Terminator::IndirectJump {
                            target,
                            allowed: Vec::new(),
                        };
                    }
                    IcedLowerOutcome::IndirectCall {
                        target,
                        next_pc: iced_next,
                    } => {
                        let cont = Key {
                            pc: iced_next,
                            context: Vec::new(),
                        };
                        dynamic_continuations.insert(cont.clone());
                        if visited.insert(cont.clone()) {
                            queue.push_back(cont.clone());
                        }
                        break Terminator::IndirectCall {
                            target,
                            continuation: cont,
                            stack_reg: "rsp".into(),
                            allowed: Vec::new(),
                        };
                    }
                    IcedLowerOutcome::DirectJump { target } => {
                        let tgt = Key {
                            pc: target,
                            context: key.context.clone(),
                        };
                        if visited.insert(tgt.clone()) {
                            queue.push_back(tgt.clone());
                        }
                        break Terminator::Goto { target: tgt };
                    }
                    IcedLowerOutcome::CondBranch { cond, yes, no } => {
                        let yk = Key {
                            pc: yes,
                            context: key.context.clone(),
                        };
                        let nk = Key {
                            pc: no,
                            context: key.context.clone(),
                        };
                        if visited.insert(yk.clone()) {
                            queue.push_back(yk.clone());
                        }
                        if visited.insert(nk.clone()) {
                            queue.push_back(nk.clone());
                        }
                        break Terminator::Branch {
                            cond,
                            yes: yk,
                            no: nk,
                        };
                    }
                    IcedLowerOutcome::DirectCall32 { .. }
                    | IcedLowerOutcome::IndirectCall32 { .. }
                    | IcedLowerOutcome::DynamicRet32 { .. }
                    | IcedLowerOutcome::LinuxSyscallI386 { .. } => {
                        if cfg.allow_unimplemented_traps {
                            unimplemented_pcs.push(pc);
                            break Terminator::UnimplementedTrap {
                                kind: "instruction".into(),
                                pc,
                                text: "32-bit outcome in 64-bit mode".into(),
                            };
                        }
                        return Err(LiftError::UnsupportedOpcode { pc, bytes: raw });
                    }
                    IcedLowerOutcome::Unsupported { text, .. } => {
                        if cfg.allow_unimplemented_traps {
                            unimplemented_pcs.push(pc);
                            break Terminator::UnimplementedTrap {
                                kind: "instruction".into(),
                                pc,
                                text,
                            };
                        }
                        return Err(LiftError::UnsupportedOpcode { pc, bytes: raw });
                    }
                }
            }
        }
    };

    let mut call_targets: Vec<Key> = Vec::new();
    match &terminator {
        Terminator::Call { target, .. } | Terminator::DynamicCall { target, .. } => {
            call_targets.push(target.clone());
        }
        _ => {}
    }
    blocks.push(Block {
        key,
        effects: bb.effects,
        terminator,
    });
    dynamic_continuations.remove(&Key {
        pc: u64::MAX,
        context: Vec::new(),
    });
    Ok(SingleBlockResult {
        blocks,
        outgoing: queue.into_iter().collect(),
        call_targets,
        dynamic_conts: dynamic_continuations.into_iter().collect(),
        unimplemented_pcs,
    })
}

/// Build the `Program` metadata shell (segments, registers, stack, entry) with `blocks: Vec::new()`.
pub fn build_program_shell(image: &LoadedImage, cfg: &LiftConfig) -> Program {
    let entry_key = Key {
        pc: image.entry_pc,
        context: Vec::new(),
    };
    let eff_stack_base = if image.format.bitness() == 32 && cfg.stack_base > 0xFFFF_0000 {
        0x7FEE_0000u64
    } else {
        cfg.stack_base
    };
    let stack_top = eff_stack_base + cfg.stack_size;
    let initial_regs = ALL_GPRS
        .iter()
        .map(|r| {
            let val = if *r == Reg64::Rsp { stack_top } else { 0 };
            (r.ir_name().to_string(), val, u64::MAX)
        })
        .collect();
    Program {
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
            base: eff_stack_base,
            size: cfg.stack_size,
            initial: Vec::new(),
        }),
        entry: entry_key,
        blocks: Vec::new(),
        vector_registers: all_vreg_decls(),
        initial_vectors: (0..16)
            .map(|i| (format!("xmm{i}"), Some(vec![0u8; 16])))
            .collect(),
        linux_runtime: cfg.linux_runtime,
        process_entry: match image.format {
            crate::loader::BinaryFormat::Elf64X86_64
                if cfg.linux_runtime && image.phdr.is_some() =>
            {
                Some(chimera_ir::ProcessEntry { phdr: image.phdr })
            }
            _ => None,
        },
        permitted_dirs: vec![],
        external_stubs: vec![],
        guest_imports: vec![],
        init_array: vec![],
        initial_fs_base: 0,
        plugin_modules: vec![],
    }
}

/// Pass 1 (VELOCITY Streaming): Discover the compact whole-program CFG index without retaining
/// any `Effect` ASTs in memory. Peak memory is O(blocks) (~64 bytes/block).
pub fn discover_cfg_index(image: &LoadedImage, cfg: &LiftConfig) -> Result<CfgIndex, LiftError> {
    let plt_stubs = crate::dyn_elf::resolve_plt_stub_map(image);
    let entry_key = Key {
        pc: image.entry_pc,
        context: Vec::new(),
    };
    let mut queue = VecDeque::new();
    let mut visited = BTreeSet::new();
    let mut blocks: Vec<CfgBlockMeta> = Vec::new();
    let mut call_targets_set: BTreeSet<Key> = BTreeSet::new();
    let mut unimplemented_pcs: Vec<u64> = Vec::new();
    let mut has_dynamic_calls = !cfg.extra_seeds.is_empty();

    queue.push_back(entry_key.clone());
    visited.insert(entry_key.clone());
    for &seed_pc in &cfg.extra_seeds {
        if image.is_executable(seed_pc) {
            let sk = Key {
                pc: seed_pc,
                context: Vec::new(),
            };
            if visited.insert(sk.clone()) {
                queue.push_back(sk);
            }
        }
    }

    while let Some(key) = queue.pop_front() {
        if blocks.len() >= cfg.max_blocks {
            return Err(LiftError::BlockLimitExceeded(cfg.max_blocks));
        }
        let res = lift_single_block_x86_64(image, cfg, &plt_stubs, key.clone(), has_dynamic_calls)?;
        if !res.dynamic_conts.is_empty() {
            has_dynamic_calls = true;
        }
        for ct in res.call_targets {
            call_targets_set.insert(ct);
        }
        unimplemented_pcs.extend(res.unimplemented_pcs);
        for nxt in &res.outgoing {
            if visited.insert(nxt.clone()) {
                queue.push_back(nxt.clone());
            }
        }
        // Record compact metadata for every emitted block (usually 1; 2 for rep stos/movs),
        // immediately dropping all `Effect` vectors!
        let n_emitted = res.blocks.len();
        for (i, blk) in res.blocks.into_iter().enumerate() {
            let is_synthetic_rep = n_emitted > 1 && i == 0;
            let succs = if is_synthetic_rep {
                vec![key.clone()]
            } else {
                let mut sv = res.outgoing.clone();
                if n_emitted > 1 {
                    sv.push(Key {
                        pc: key.pc.wrapping_add(0xF000_0000_0000_0000),
                        context: key.context.clone(),
                    });
                }
                sv
            };
            blocks.push(CfgBlockMeta {
                key: blk.key,
                successors: succs,
                is_call_target: false,
                is_synthetic_rep,
            });
        }
    }

    for b in &mut blocks {
        if call_targets_set.contains(&b.key) {
            b.is_call_target = true;
        }
    }

    Ok(CfgIndex {
        entry: entry_key,
        blocks,
        unimplemented_pcs,
        has_dynamic_calls,
        plt_stubs,
    })
}

/// Persist the compact Pass-1 CFG index to disk as a deterministic binary record file.
pub fn write_cfg_index_disk(path: &std::path::Path, index: &CfgIndex) -> Result<(), String> {
    use std::io::Write as _;
    let mut f = std::io::BufWriter::new(
        std::fs::File::create(path).map_err(|e| format!("create cfg index: {e}"))?,
    );
    f.write_all(b"CNFG0001")
        .map_err(|e| format!("write cfg magic: {e}"))?;
    f.write_all(&(index.blocks.len() as u64).to_le_bytes())
        .map_err(|e| format!("write cfg count: {e}"))?;
    for b in &index.blocks {
        f.write_all(&b.key.pc.to_le_bytes())
            .map_err(|e| format!("write pc: {e}"))?;
        let flags: u8 = (u8::from(b.is_call_target)) | (u8::from(b.is_synthetic_rep) << 1);
        f.write_all(&[flags])
            .map_err(|e| format!("write flags: {e}"))?;
        f.write_all(&(b.successors.len() as u32).to_le_bytes())
            .map_err(|e| format!("write succ len: {e}"))?;
        for s in &b.successors {
            f.write_all(&s.pc.to_le_bytes())
                .map_err(|e| format!("write succ pc: {e}"))?;
        }
    }
    f.flush().map_err(|e| format!("flush cfg index: {e}"))?;
    Ok(())
}

/// Pass 2 (VELOCITY Streaming): Lazily decode and lift ONLY the blocks belonging to one region
/// from the original binary bytes.
pub fn lift_region_blocks(
    image: &LoadedImage,
    cfg: &LiftConfig,
    index: &CfgIndex,
    block_indices: &[usize],
) -> Result<Vec<Block>, LiftError> {
    let mut out = Vec::with_capacity(block_indices.len());
    let mut seen_keys = BTreeSet::new();
    for &idx in block_indices {
        let meta = &index.blocks[idx];
        if meta.is_synthetic_rep {
            // Synthetic `rep stos/movs` body is emitted together with its parent block in the same SCC.
            continue;
        }
        let res = lift_single_block_x86_64(
            image,
            cfg,
            &index.plt_stubs,
            meta.key.clone(),
            index.has_dynamic_calls,
        )?;
        for blk in res.blocks {
            if seen_keys.insert(blk.key.clone()) {
                out.push(blk);
            }
        }
    }
    Ok(out)
}
