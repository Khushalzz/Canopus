//! Native Cranelift AOT AArch64 backend for Chimera IR.
//!
//! Lowers `chimera_ir::Program` -> Cranelift IR -> native AArch64 machine code
//! ELF `.o` via `cranelift-object` (works on x86-64 and AArch64 hosts alike),
//! and links with the generated runtime support into a static Linux ARM64 ELF
//! or 16 KiB page-aligned Android ARM64 PIE executable.

use crate::cranelift_rt::{
    emit_runtime_c, flag_index, MAX_REGS, MAX_VREGS, VM_FLAGS_OFF, VM_FS_BASE_OFF, VM_GS_BASE_OFF,
    VM_MXCSR_OFF, VM_REGS_OFF, VM_VREGS_OFF,
};
use chimera_ir::{Atom, ConstValue, Effect, Key, Program, Terminator, Ty};
use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{
    types, AbiParam, Block as ClBlock, BlockArg, InstBuilder, MemFlags, StackSlot, StackSlotData,
    StackSlotKind, Value as ClValue,
};
use cranelift_codegen::settings::{self, Configurable};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext};
use cranelift_module::{DataDescription, FuncId, Linkage, Module};
use cranelift_object::{ObjectBuilder, ObjectModule};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::process::Command;
use target_lexicon::Triple;

/// Configuration for the native Cranelift AOT AArch64 backend.
#[derive(Debug, Clone)]
pub struct CraneliftConfig {
    /// Emit position-independent code targeting `aarch64-linux-android` PIE.
    pub android: bool,
    /// Cranelift optimization level (`"none"`, `"speed"`, `"speed_and_size"`).
    pub opt_level: &'static str,
}

impl Default for CraneliftConfig {
    fn default() -> Self {
        Self {
            android: false,
            opt_level: "speed",
        }
    }
}

/// Output of Cranelift AOT compilation before final linking.
#[derive(Debug, Clone)]
pub struct CraneliftArtifact {
    /// Native AArch64 ELF relocatable object bytes produced by `cranelift-object`.
    pub object_bytes: Vec<u8>,
    /// Matching C runtime support source to compile and link with `object_bytes`.
    pub runtime_c: String,
    /// Target triple string (`aarch64-unknown-linux-musl` or `aarch64-linux-android`).
    pub target_triple: String,
    /// Number of lowered Chimera IR basic blocks.
    pub block_count: usize,
}

struct RtFuncs {
    fault: FuncId,
    load: FuncId,
    store: FuncId,
    vload: FuncId,
    vstore: FuncId,
    push64: FuncId,
    pop64: FuncId,
    shadow_push: FuncId,
    shadow_pop: FuncId,
    div: FuncId,
    pdep_pext: FuncId,
    cpuid: FuncId,
    xgetbv: FuncId,
    atomic_rmw: FuncId,
    cmpxchg: FuncId,
    cmpxchg128: FuncId,
    vint_bin: FuncId,
    vint_shift: FuncId,
    vfp_bin: FuncId,
    vfma: FuncId,
    vshuffle: FuncId,
    vf64_cmp: FuncId,
    vf32_cmp: FuncId,
    vlegacy: FuncId,
    vscalar: FuncId,
    syscall: FuncId,
    dispatch_stub: FuncId,
}

fn declare_rt_funcs(module: &mut ObjectModule) -> Result<RtFuncs, String> {
    let mut decl =
        |name: &str, params: &[types::Type], ret: Option<types::Type>| -> Result<FuncId, String> {
            let mut sig = module.make_signature();
            for &p in params {
                sig.params.push(AbiParam::new(p));
            }
            if let Some(r) = ret {
                sig.returns.push(AbiParam::new(r));
            }
            module
                .declare_function(name, Linkage::Import, &sig)
                .map_err(|e| format!("declare {name}: {e}"))
        };
    let i64t = types::I64;
    let i32t = types::I32;
    Ok(RtFuncs {
        fault: decl("chimera_rt_fault", &[i64t, i64t, i64t], None)?,
        load: decl("chimera_rt_load", &[i64t, i64t, i64t, i64t], Some(i64t))?,
        store: decl("chimera_rt_store", &[i64t, i64t, i64t, i64t, i64t], None)?,
        vload: decl(
            "chimera_rt_vload",
            &[i64t, i64t, i64t, i64t, i64t, i64t],
            None,
        )?,
        vstore: decl(
            "chimera_rt_vstore",
            &[i64t, i64t, i64t, i64t, i64t, i64t],
            None,
        )?,
        push64: decl("chimera_rt_push64", &[i64t, i64t, i64t, i64t], None)?,
        pop64: decl("chimera_rt_pop64", &[i64t, i64t, i64t], Some(i64t))?,
        shadow_push: decl("chimera_rt_shadow_push", &[i64t, i64t, i64t, i64t], None)?,
        shadow_pop: decl("chimera_rt_shadow_pop", &[i64t, i64t, i64t], Some(i64t))?,
        div: decl(
            "chimera_rt_div",
            &[i64t, i64t, i64t, i64t, i64t, i64t, i64t],
            Some(i64t),
        )?,
        pdep_pext: decl("chimera_rt_pdep_pext", &[i64t, i64t, i64t], Some(i64t))?,
        cpuid: decl("chimera_rt_cpuid", &[i32t, i32t, i64t], None)?,
        xgetbv: decl("chimera_rt_xgetbv", &[i32t, i64t, i64t], None)?,
        atomic_rmw: decl(
            "chimera_rt_atomic_rmw",
            &[i64t, i64t, i64t, i64t, i64t, i64t],
            Some(i64t),
        )?,
        cmpxchg: decl(
            "chimera_rt_cmpxchg",
            &[i64t, i64t, i64t, i64t, i64t, i64t, i64t],
            Some(i64t),
        )?,
        cmpxchg128: decl(
            "chimera_rt_cmpxchg128",
            &[i64t, i64t, i64t, i64t, i64t, i64t, i64t, i64t],
            None,
        )?,
        vint_bin: decl(
            "chimera_rt_vint_bin",
            &[i64t, i64t, i64t, i32t, i32t, i32t],
            None,
        )?,
        vint_shift: decl(
            "chimera_rt_vint_shift",
            &[i64t, i64t, i64t, i32t, i32t, i32t],
            None,
        )?,
        vfp_bin: decl(
            "chimera_rt_vfp_bin",
            &[i64t, i64t, i64t, i32t, i32t, i32t],
            None,
        )?,
        vfma: decl(
            "chimera_rt_vfma",
            &[i64t, i64t, i64t, i64t, i32t, i32t, i32t],
            None,
        )?,
        vshuffle: decl(
            "chimera_rt_vshuffle",
            &[i64t, i64t, i64t, i32t, i32t, i32t],
            None,
        )?,
        vf64_cmp: decl("chimera_rt_vf64_cmp", &[i64t, i64t], Some(i64t))?,
        vf32_cmp: decl("chimera_rt_vf32_cmp", &[i64t, i64t], Some(i64t))?,
        vlegacy: decl("chimera_rt_vlegacy", &[i64t, i64t, i64t, i32t, i32t], None)?,
        vscalar: decl("chimera_rt_vscalar", &[i64t, i32t, i32t], Some(i64t))?,
        syscall: decl(
            "chimera_rt_syscall",
            &[i64t, i64t, i64t, i64t, i64t, i64t, i64t, i64t, i64t],
            Some(i64t),
        )?,
        dispatch_stub: decl("chimera_rt_dispatch_stub", &[i64t, i64t, i64t], Some(i64t))?,
    })
}

fn ty_width(ty: Ty) -> Result<u8, String> {
    match ty {
        Ty::Bits(w @ (8 | 16 | 32 | 64)) => Ok(w),
        Ty::Bool => Ok(1),
        _ => Err(format!("invalid scalar type {ty:?}")),
    }
}

fn width_mask(w: u8) -> u64 {
    if w >= 64 {
        u64::MAX
    } else {
        (1u64 << w) - 1
    }
}

fn vreg_index(name: &str) -> Result<usize, String> {
    let rest = name
        .strip_prefix("xmm")
        .or_else(|| name.strip_prefix("ymm"))
        .ok_or_else(|| format!("unknown vector register {name}"))?;
    let idx: usize = rest
        .parse()
        .map_err(|_| format!("invalid vector register index {name}"))?;
    if idx >= MAX_VREGS {
        return Err(format!("vector register index out of range: {name}"));
    }
    Ok(idx)
}

fn syscall_id(service: &str) -> Option<u64> {
    match service {
        "write" => Some(1),
        "read" => Some(2),
        "mmap_anon" => Some(3),
        "arch_prctl" => Some(4),
        "set_tid_address" | "getpid" => Some(5),
        "munmap" | "rt_sigaction" | "rt_sigprocmask" | "fadvise_nop" => Some(6),
        "writev_stdio" => Some(7),
        "readv" => Some(8),
        "ioctl_nontty" => Some(9),
        "lseek" => Some(10),
        "poll_stdio" => Some(11),
        "sched_getaffinity" => Some(12),
        "futex_wait_private" | "futex_wake_private" => Some(13),
        "open_denied" => Some(14),
        "open" => Some(15),
        "openat" => Some(16),
        "close" => Some(17),
        "fstat" => Some(18),
        "brk" => Some(19),
        "clock_gettime" => Some(20),
        _ => None,
    }
}

fn iop_code(iop: &str) -> Result<i32, String> {
    Ok(match iop {
        "add" => 0,
        "sub" => 1,
        "mul_lo" => 2,
        "and" => 3,
        "or" => 4,
        "xor" => 5,
        "andn" => 6,
        "min_s" => 7,
        "min_u" => 8,
        "max_s" => 9,
        "max_u" => 10,
        "cmpeq" => 11,
        "cmpgt_s" => 12,
        _ => return Err(format!("unsupported v_int_bin op {iop}")),
    })
}

fn fop_code(fop: &str) -> Result<i32, String> {
    Ok(match fop {
        "add" => 0,
        "sub" => 1,
        "mul" => 2,
        "div" => 3,
        "min" => 4,
        "max" => 5,
        _ => return Err(format!("unsupported v_fp_bin op {fop}")),
    })
}

/// Compile a `chimera_ir::Program` into a native AArch64 ELF object via Cranelift.
pub fn compile_aarch64_object(
    program: &Program,
    cfg: &CraneliftConfig,
) -> Result<CraneliftArtifact, String> {
    if program.registers.len() > MAX_REGS {
        return Err(format!(
            "program declares {} registers, exceeding Cranelift VM limit {}",
            program.registers.len(),
            MAX_REGS
        ));
    }
    let mut reg_map: HashMap<String, usize> = HashMap::new();
    for (i, r) in program.registers.iter().enumerate() {
        reg_map.insert(r.name.clone(), i);
    }

    let triple_str = if cfg.android {
        "aarch64-linux-android"
    } else {
        "aarch64-unknown-linux-musl"
    };
    let triple: Triple = triple_str
        .parse()
        .map_err(|e| format!("invalid target triple {triple_str}: {e}"))?;

    let mut flag_builder = settings::builder();
    flag_builder
        .set("opt_level", cfg.opt_level)
        .map_err(|e| format!("opt_level: {e}"))?;
    // Always emit PIC AArch64 relocations (supported for both static Linux ELF and Android PIE,
    // and avoids cranelift-object's unimplemented non-PIC Aarch64AdrPrelPgHi21 relocation).
    flag_builder
        .set("is_pic", "true")
        .map_err(|e| format!("is_pic: {e}"))?;
    let isa_builder = cranelift_codegen::isa::lookup(triple)
        .map_err(|e| format!("AArch64 ISA unavailable in Cranelift: {e}"))?;
    let isa = isa_builder
        .finish(settings::Flags::new(flag_builder))
        .map_err(|e| format!("finish AArch64 ISA: {e}"))?;

    let obj_builder = ObjectBuilder::new(
        isa,
        "chimera_guest",
        cranelift_module::default_libcall_names(),
    )
    .map_err(|e| format!("ObjectBuilder: {e}"))?;
    let mut module = ObjectModule::new(obj_builder);

    let rt = declare_rt_funcs(&mut module)?;

    // Define `chimera_guest_enter(vm: *mut ChimeraVm, start_pc: u64) -> i64`.
    let mut main_sig = module.make_signature();
    main_sig.params.push(AbiParam::new(types::I64));
    main_sig.params.push(AbiParam::new(types::I64));
    main_sig.returns.push(AbiParam::new(types::I64));
    let main_id = module
        .declare_function("chimera_guest_enter", Linkage::Export, &main_sig)
        .map_err(|e| format!("declare chimera_guest_enter: {e}"))?;
    let rax_idx = reg_map.get("rax").copied().unwrap_or(0);

    // Collect trap diagnostic strings as rodata symbols.
    let mut trap_msgs: Vec<(String, cranelift_module::DataId)> = Vec::new();
    let mut alloc_msg =
        |module: &mut ObjectModule, text: &str| -> Result<cranelift_module::DataId, String> {
            let sym = format!(".Lchimera_msg_{}", trap_msgs.len());
            let did = module
                .declare_data(&sym, Linkage::Local, false, false)
                .map_err(|e| format!("declare msg: {e}"))?;
            let mut dd = DataDescription::new();
            let mut bytes = text.as_bytes().to_vec();
            bytes.push(0);
            dd.define(bytes.into_boxed_slice());
            module
                .define_data(did, &dd)
                .map_err(|e| format!("define msg: {e}"))?;
            trap_msgs.push((sym, did));
            Ok(did)
        };

    let mut ctx = module.make_context();
    ctx.func.signature = main_sig;
    let mut fb_ctx = FunctionBuilderContext::new();

    // Map each IR block key to a Cranelift block.
    let mut block_map: BTreeMap<Key, ClBlock> = BTreeMap::new();
    let mut pc_dispatch_list: Vec<(u64, ClBlock)> = Vec::new();
    {
        let mut b = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry_cl = b.create_block();
        b.append_block_params_for_function_params(entry_cl);

        for ir_blk in &program.blocks {
            let clb = b.create_block();
            if block_map.insert(ir_blk.key.clone(), clb).is_some() {
                return Err(format!("duplicate IR block key {:?}", ir_blk.key));
            }
            if ir_blk.key.context.is_empty() {
                pc_dispatch_list.push((ir_blk.key.pc, clb));
            }
        }
        pc_dispatch_list.sort_by_key(|(pc, _)| *pc);
        pc_dispatch_list.dedup_by_key(|(pc, _)| *pc);
        let target_entry = *block_map
            .get(&program.entry)
            .ok_or_else(|| "missing IR entry block".to_string())?;

        // Import runtime function refs into this Cranelift function.
        let fn_fault = module.declare_func_in_func(rt.fault, b.func);
        let fn_load = module.declare_func_in_func(rt.load, b.func);
        let fn_store = module.declare_func_in_func(rt.store, b.func);
        let fn_vload = module.declare_func_in_func(rt.vload, b.func);
        let fn_vstore = module.declare_func_in_func(rt.vstore, b.func);
        let fn_push64 = module.declare_func_in_func(rt.push64, b.func);
        let fn_pop64 = module.declare_func_in_func(rt.pop64, b.func);
        let fn_shadow_push = module.declare_func_in_func(rt.shadow_push, b.func);
        let fn_shadow_pop = module.declare_func_in_func(rt.shadow_pop, b.func);
        let fn_div = module.declare_func_in_func(rt.div, b.func);
        let fn_pdep_pext = module.declare_func_in_func(rt.pdep_pext, b.func);
        let fn_cpuid = module.declare_func_in_func(rt.cpuid, b.func);
        let fn_xgetbv = module.declare_func_in_func(rt.xgetbv, b.func);
        let fn_atomic_rmw = module.declare_func_in_func(rt.atomic_rmw, b.func);
        let fn_cmpxchg = module.declare_func_in_func(rt.cmpxchg, b.func);
        let fn_cmpxchg128 = module.declare_func_in_func(rt.cmpxchg128, b.func);
        let fn_vint_bin = module.declare_func_in_func(rt.vint_bin, b.func);
        let fn_vint_shift = module.declare_func_in_func(rt.vint_shift, b.func);
        let fn_vfp_bin = module.declare_func_in_func(rt.vfp_bin, b.func);
        let fn_vfma = module.declare_func_in_func(rt.vfma, b.func);
        let fn_vshuffle = module.declare_func_in_func(rt.vshuffle, b.func);
        let fn_vf64_cmp = module.declare_func_in_func(rt.vf64_cmp, b.func);
        let fn_vf32_cmp = module.declare_func_in_func(rt.vf32_cmp, b.func);
        let fn_vlegacy = module.declare_func_in_func(rt.vlegacy, b.func);
        let fn_vscalar = module.declare_func_in_func(rt.vscalar, b.func);
        let fn_syscall = module.declare_func_in_func(rt.syscall, b.func);
        let fn_dispatch_stub = module.declare_func_in_func(rt.dispatch_stub, b.func);

        // Shared scratch stack slot (32 bytes, 16-byte aligned) for small out-params (cpuid/cmpxchg/etc.).
        let scratch_slot =
            b.create_sized_stack_slot(StackSlotData::new(StackSlotKind::ExplicitSlot, 32, 4));

        // Shared O(log N) binary-search PC dispatch block used by DynamicRet / IndirectCall / IndirectJump / entry.
        let shared_dispatch_blk = b.create_block();
        b.append_block_param(shared_dispatch_blk, types::I64);
        b.append_block_param(shared_dispatch_blk, types::I64);

        // Entry block jumps to target_entry when start_pc == program.entry.pc, else shared_dispatch_blk.
        b.switch_to_block(entry_cl);
        let vm_ptr = b.block_params(entry_cl)[0];
        let start_pc = b.block_params(entry_cl)[1];
        let is_entry = b
            .ins()
            .icmp_imm(IntCC::Equal, start_pc, program.entry.pc as i64);
        let entry_other_blk = b.create_block();
        b.ins()
            .brif(is_entry, target_entry, &[], entry_other_blk, &[]);
        b.switch_to_block(entry_other_blk);
        b.ins().jump(
            shared_dispatch_blk,
            &[BlockArg::Value(start_pc), BlockArg::Value(start_pc)],
        );

        // Emit fault helper closure.
        let emit_fault = |b: &mut FunctionBuilder<'_>, code: i64, pc: u64| {
            let c_val = b.ins().iconst(types::I64, code);
            let p_val = b.ins().iconst(types::I64, pc as i64);
            let null = b.ins().iconst(types::I64, 0);
            b.ins().call(fn_fault, &[c_val, p_val, null]);
        };

        // Lower each Chimera IR block.
        for ir_blk in &program.blocks {
            let clb = block_map[&ir_blk.key];
            b.switch_to_block(clb);
            let pc = ir_blk.key.pc;
            let mut temps: HashMap<u16, ClValue> = HashMap::new();
            let mut vtemps: HashMap<u16, StackSlot> = HashMap::new();

            let resolve_atom = |b: &mut FunctionBuilder<'_>,
                                temps: &HashMap<u16, ClValue>,
                                a: &Atom|
             -> Result<ClValue, String> {
                match a {
                    Atom::Const {
                        value: ConstValue::Int(n),
                        ty,
                    } => {
                        let w = ty_width(*ty)?;
                        Ok(b.ins().iconst(types::I64, (*n & width_mask(w)) as i64))
                    }
                    Atom::Const {
                        value: ConstValue::Bool(v),
                        ..
                    } => Ok(b.ins().iconst(types::I64, i64::from(*v))),
                    Atom::Value { id, .. } => temps
                        .get(id)
                        .copied()
                        .ok_or_else(|| format!("undefined SSA value {id} in block 0x{pc:x}")),
                }
            };

            let alloc_vslot = |b: &mut FunctionBuilder<'_>,
                               vtemps: &mut HashMap<u16, StackSlot>,
                               vid: u16|
             -> StackSlot {
                let slot = b.create_sized_stack_slot(StackSlotData::new(
                    StackSlotKind::ExplicitSlot,
                    32,
                    4,
                ));
                vtemps.insert(vid, slot);
                slot
            };

            let get_vslot_addr = |b: &mut FunctionBuilder<'_>,
                                  vtemps: &HashMap<u16, StackSlot>,
                                  vid: u16|
             -> Result<ClValue, String> {
                let slot = *vtemps
                    .get(&vid)
                    .ok_or_else(|| format!("undefined vector SSA value {vid}"))?;
                Ok(b.ins().stack_addr(types::I64, slot, 0))
            };

            let copy32 = |b: &mut FunctionBuilder<'_>, dst_ptr: ClValue, src_ptr: ClValue| {
                for off in [0i32, 8, 16, 24] {
                    let v = b.ins().load(types::I64, MemFlags::trusted(), src_ptr, off);
                    b.ins().store(MemFlags::trusted(), v, dst_ptr, off);
                }
            };

            for eff in &ir_blk.effects {
                match eff {
                    Effect::ReadReg { out, reg, lsb } => {
                        let idx = *reg_map
                            .get(reg)
                            .ok_or_else(|| format!("undeclared register {reg}"))?;
                        let w = ty_width(out.ty)?;
                        let off = VM_REGS_OFF + (idx as i32) * 16;
                        let raw = b.ins().load(types::I64, MemFlags::trusted(), vm_ptr, off);
                        let shifted = if *lsb > 0 {
                            b.ins().ushr_imm(raw, i64::from(*lsb))
                        } else {
                            raw
                        };
                        let masked = if w < 64 {
                            b.ins().band_imm(shifted, width_mask(w) as i64)
                        } else {
                            shifted
                        };
                        temps.insert(out.id, masked);
                    }
                    Effect::WriteReg {
                        reg,
                        src,
                        policy,
                        lsb,
                    } => {
                        let idx = *reg_map
                            .get(reg)
                            .ok_or_else(|| format!("undeclared register {reg}"))?;
                        let w = ty_width(src.ty())?;
                        let val = resolve_atom(&mut b, &temps, src)?;
                        let off = VM_REGS_OFF + (idx as i32) * 16;
                        let m = width_mask(w);
                        let masked = if w < 64 {
                            b.ins().band_imm(val, m as i64)
                        } else {
                            val
                        };
                        match policy.as_str() {
                            "replace" | "zero_extend" => {
                                b.ins().store(MemFlags::trusted(), masked, vm_ptr, off);
                                let all1 = b.ins().iconst(types::I64, -1i64);
                                b.ins().store(MemFlags::trusted(), all1, vm_ptr, off + 8);
                            }
                            "merge" => {
                                let old =
                                    b.ins().load(types::I64, MemFlags::trusted(), vm_ptr, off);
                                let field_mask = m << *lsb;
                                let cleared = b.ins().band_imm(old, (!field_mask) as i64);
                                let ins_v = if *lsb > 0 {
                                    b.ins().ishl_imm(masked, i64::from(*lsb))
                                } else {
                                    masked
                                };
                                let merged = b.ins().bor(cleared, ins_v);
                                b.ins().store(MemFlags::trusted(), merged, vm_ptr, off);
                                let old_def =
                                    b.ins()
                                        .load(types::I64, MemFlags::trusted(), vm_ptr, off + 8);
                                let new_def = b.ins().bor_imm(old_def, field_mask as i64);
                                b.ins().store(MemFlags::trusted(), new_def, vm_ptr, off + 8);
                            }
                            _ => return Err(format!("unsupported write_reg policy {policy}")),
                        }
                    }
                    Effect::ReadFlag { out, name } => {
                        let fi = flag_index(name).ok_or_else(|| format!("unknown flag {name}"))?;
                        let off = VM_FLAGS_OFF + (fi as i32) * 2;
                        let v8 = b.ins().load(types::I8, MemFlags::trusted(), vm_ptr, off);
                        let v64 = b.ins().uextend(types::I64, v8);
                        temps.insert(out.id, v64);
                    }
                    Effect::WriteFlag { name, src } => {
                        let fi = flag_index(name).ok_or_else(|| format!("unknown flag {name}"))?;
                        let off = VM_FLAGS_OFF + (fi as i32) * 2;
                        match src {
                            None => {
                                let z = b.ins().iconst(types::I8, 0);
                                b.ins().store(MemFlags::trusted(), z, vm_ptr, off + 1);
                            }
                            Some(a) => {
                                let v = resolve_atom(&mut b, &temps, a)?;
                                let v8 = b.ins().ireduce(types::I8, v);
                                let one = b.ins().iconst(types::I8, 1);
                                b.ins().store(MemFlags::trusted(), v8, vm_ptr, off);
                                b.ins().store(MemFlags::trusted(), one, vm_ptr, off + 1);
                            }
                        }
                    }
                    Effect::WriteFlagSelect {
                        name,
                        cond,
                        yes,
                        no,
                    } => {
                        let fi = flag_index(name).ok_or_else(|| format!("unknown flag {name}"))?;
                        let off = VM_FLAGS_OFF + (fi as i32) * 2;
                        let c = resolve_atom(&mut b, &temps, cond)?;
                        let cz = b.ins().icmp_imm(IntCC::NotEqual, c, 0);
                        let (yv, yd) = match yes {
                            Some(a) => (
                                resolve_atom(&mut b, &temps, a)?,
                                b.ins().iconst(types::I64, 1),
                            ),
                            None => (b.ins().iconst(types::I64, 0), b.ins().iconst(types::I64, 0)),
                        };
                        let (nv, nd) = match no {
                            Some(a) => (
                                resolve_atom(&mut b, &temps, a)?,
                                b.ins().iconst(types::I64, 1),
                            ),
                            None => (b.ins().iconst(types::I64, 0), b.ins().iconst(types::I64, 0)),
                        };
                        let sv = b.ins().select(cz, yv, nv);
                        let sd = b.ins().select(cz, yd, nd);
                        let sv8 = b.ins().ireduce(types::I8, sv);
                        let sd8 = b.ins().ireduce(types::I8, sd);
                        b.ins().store(MemFlags::trusted(), sv8, vm_ptr, off);
                        b.ins().store(MemFlags::trusted(), sd8, vm_ptr, off + 1);
                    }
                    Effect::Alu {
                        out,
                        alu,
                        lhs,
                        rhs,
                        flags,
                    } => {
                        let w = ty_width(out.ty)?;
                        let m = width_mask(w);
                        let l = resolve_atom(&mut b, &temps, lhs)?;
                        let r = resolve_atom(&mut b, &temps, rhs)?;
                        let l = if w < 64 {
                            b.ins().band_imm(l, m as i64)
                        } else {
                            l
                        };
                        let r = if w < 64 {
                            b.ins().band_imm(r, m as i64)
                        } else {
                            r
                        };
                        let raw = match alu.as_str() {
                            "add" => b.ins().iadd(l, r),
                            "sub" => b.ins().isub(l, r),
                            "and" => b.ins().band(l, r),
                            "or" => b.ins().bor(l, r),
                            "xor" => b.ins().bxor(l, r),
                            "mul" => b.ins().imul(l, r),
                            "shl" => {
                                let sh = b.ins().band_imm(r, i64::from(w - 1));
                                b.ins().ishl(l, sh)
                            }
                            "lshr" => {
                                let sh = b.ins().band_imm(r, i64::from(w - 1));
                                b.ins().ushr(l, sh)
                            }
                            "ashr" => {
                                let sh = b.ins().band_imm(r, i64::from(w - 1));
                                if w == 32 {
                                    let l32 = b.ins().ireduce(types::I32, l);
                                    let sh32 = b.ins().ireduce(types::I32, sh);
                                    let s32 = b.ins().sshr(l32, sh32);
                                    b.ins().uextend(types::I64, s32)
                                } else {
                                    b.ins().sshr(l, sh)
                                }
                            }
                            _ => return Err(format!("unsupported ALU op {alu}")),
                        };
                        let res = if w < 64 {
                            b.ins().band_imm(raw, m as i64)
                        } else {
                            raw
                        };
                        temps.insert(out.id, res);
                        for (fname, fv) in flags {
                            let fval = emit_alu_flag(&mut b, alu, fname, w, l, r, res)?;
                            temps.insert(fv.id, fval);
                        }
                    }
                    Effect::AluCarry {
                        out,
                        alu,
                        lhs,
                        rhs,
                        carry_in,
                        flags,
                    } => {
                        let w = ty_width(out.ty)?;
                        let m = width_mask(w);
                        let l = resolve_atom(&mut b, &temps, lhs)?;
                        let r = resolve_atom(&mut b, &temps, rhs)?;
                        let cin = resolve_atom(&mut b, &temps, carry_in)?;
                        let cin = b.ins().band_imm(cin, 1);
                        let l = if w < 64 {
                            b.ins().band_imm(l, m as i64)
                        } else {
                            l
                        };
                        let r = if w < 64 {
                            b.ins().band_imm(r, m as i64)
                        } else {
                            r
                        };
                        let (res, carry_bool) = if alu == "adc" {
                            let t1 = b.ins().iadd(l, r);
                            let t2 = b.ins().iadd(t1, cin);
                            let res = if w < 64 {
                                b.ins().band_imm(t2, m as i64)
                            } else {
                                t2
                            };
                            let c = if w < 64 {
                                let sh = b.ins().ushr_imm(t2, i64::from(w));
                                b.ins().icmp_imm(IntCC::NotEqual, sh, 0)
                            } else {
                                let c1 = b.ins().icmp(IntCC::UnsignedLessThan, t1, l);
                                let c2 = b.ins().icmp(IntCC::UnsignedLessThan, t2, t1);
                                b.ins().bor(c1, c2)
                            };
                            (res, c)
                        } else {
                            let t1 = b.ins().isub(l, r);
                            let t2 = b.ins().isub(t1, cin);
                            let res = if w < 64 {
                                b.ins().band_imm(t2, m as i64)
                            } else {
                                t2
                            };
                            let b1 = b.ins().icmp(IntCC::UnsignedLessThan, l, r);
                            let b2 = b.ins().icmp(IntCC::UnsignedLessThan, t1, cin);
                            (res, b.ins().bor(b1, b2))
                        };
                        temps.insert(out.id, res);
                        for (fname, fv) in flags {
                            let fval = if matches!(fname.as_str(), "carry" | "borrow") {
                                b.ins().uextend(types::I64, carry_bool)
                            } else {
                                let base_op = if alu == "adc" { "add" } else { "sub" };
                                emit_alu_flag(&mut b, base_op, fname, w, l, r, res)?
                            };
                            temps.insert(fv.id, fval);
                        }
                    }
                    Effect::MulHigh {
                        out,
                        lhs,
                        rhs,
                        signed,
                    } => {
                        let w = ty_width(out.ty)?;
                        let l = resolve_atom(&mut b, &temps, lhs)?;
                        let r = resolve_atom(&mut b, &temps, rhs)?;
                        let hi = if w == 64 {
                            if *signed {
                                b.ins().smulhi(l, r)
                            } else {
                                b.ins().umulhi(l, r)
                            }
                        } else {
                            let (le, re) = if *signed {
                                let l32 = b.ins().ireduce(types::I32, l);
                                let r32 = b.ins().ireduce(types::I32, r);
                                (
                                    b.ins().sextend(types::I64, l32),
                                    b.ins().sextend(types::I64, r32),
                                )
                            } else {
                                (
                                    b.ins().band_imm(l, 0xffff_ffff),
                                    b.ins().band_imm(r, 0xffff_ffff),
                                )
                            };
                            let prod = b.ins().imul(le, re);
                            let sh = b.ins().ushr_imm(prod, 32);
                            b.ins().band_imm(sh, 0xffff_ffff)
                        };
                        temps.insert(out.id, hi);
                    }
                    Effect::Div {
                        out,
                        lhs,
                        high,
                        rhs,
                        signed,
                        remainder,
                    } => {
                        let w = ty_width(out.ty)?;
                        let l = resolve_atom(&mut b, &temps, lhs)?;
                        let h = resolve_atom(&mut b, &temps, high)?;
                        let r = resolve_atom(&mut b, &temps, rhs)?;
                        let wv = b.ins().iconst(types::I64, i64::from(w));
                        let sv = b.ins().iconst(types::I64, i64::from(*signed));
                        let rv = b.ins().iconst(types::I64, i64::from(*remainder));
                        let pcv = b.ins().iconst(types::I64, pc as i64);
                        let call = b.ins().call(fn_div, &[l, h, r, wv, sv, rv, pcv]);
                        let res = b.inst_results(call)[0];
                        let masked = if w < 64 {
                            b.ins().band_imm(res, width_mask(w) as i64)
                        } else {
                            res
                        };
                        temps.insert(out.id, masked);
                    }
                    Effect::BitOp { out, bit_op, src } => {
                        let w = ty_width(out.ty)?;
                        let v = resolve_atom(&mut b, &temps, src)?;
                        let v = if w < 64 {
                            b.ins().band_imm(v, width_mask(w) as i64)
                        } else {
                            v
                        };
                        let res = match bit_op.as_str() {
                            "popcnt" => b.ins().popcnt(v),
                            "ctz" => {
                                if w == 64 {
                                    b.ins().ctz(v)
                                } else {
                                    let bit = b.ins().iconst(types::I64, 1i64 << w);
                                    let ored = b.ins().bor(v, bit);
                                    b.ins().ctz(ored)
                                }
                            }
                            "clz" => {
                                if w == 64 {
                                    b.ins().clz(v)
                                } else {
                                    let c64 = b.ins().clz(v);
                                    let adj = b.ins().iconst(types::I64, i64::from(64 - w));
                                    b.ins().isub(c64, adj)
                                }
                            }
                            "bswap" => match w {
                                16 => {
                                    let v16 = b.ins().ireduce(types::I16, v);
                                    let sw = b.ins().bswap(v16);
                                    b.ins().uextend(types::I64, sw)
                                }
                                32 => {
                                    let v32 = b.ins().ireduce(types::I32, v);
                                    let sw = b.ins().bswap(v32);
                                    b.ins().uextend(types::I64, sw)
                                }
                                _ => b.ins().bswap(v),
                            },
                            _ => return Err(format!("unsupported bit_op {bit_op}")),
                        };
                        temps.insert(out.id, res);
                    }
                    Effect::BitDeposit {
                        out,
                        dep_op,
                        src,
                        mask: m_atom,
                    } => {
                        let w = ty_width(out.ty)?;
                        let sv = resolve_atom(&mut b, &temps, src)?;
                        let mv = resolve_atom(&mut b, &temps, m_atom)?;
                        let is_pext = b.ins().iconst(types::I64, i64::from(dep_op == "pext"));
                        let call = b.ins().call(fn_pdep_pext, &[sv, mv, is_pext]);
                        let res = b.inst_results(call)[0];
                        let masked = if w < 64 {
                            b.ins().band_imm(res, width_mask(w) as i64)
                        } else {
                            res
                        };
                        temps.insert(out.id, masked);
                    }
                    Effect::Cast { out, src, kind } => {
                        let sw = ty_width(src.ty())?;
                        let dw = ty_width(out.ty)?;
                        let v = resolve_atom(&mut b, &temps, src)?;
                        let res = match kind.as_str() {
                            "trunc" | "zext" => {
                                if dw < 64 {
                                    b.ins().band_imm(v, width_mask(dw) as i64)
                                } else {
                                    b.ins().band_imm(v, width_mask(sw) as i64)
                                }
                            }
                            "sext" => {
                                let sh = i64::from(64 - sw);
                                let l = b.ins().ishl_imm(v, sh);
                                let s = b.ins().sshr_imm(l, sh);
                                if dw < 64 {
                                    b.ins().band_imm(s, width_mask(dw) as i64)
                                } else {
                                    s
                                }
                            }
                            _ => return Err(format!("unsupported cast kind {kind}")),
                        };
                        temps.insert(out.id, res);
                    }
                    Effect::BoolNot { out, src } => {
                        let v = resolve_atom(&mut b, &temps, src)?;
                        let res = b.ins().bxor_imm(v, 1);
                        let res = b.ins().band_imm(res, 1);
                        temps.insert(out.id, res);
                    }
                    Effect::Select { out, cond, yes, no } => {
                        let c = resolve_atom(&mut b, &temps, cond)?;
                        let y = resolve_atom(&mut b, &temps, yes)?;
                        let n = resolve_atom(&mut b, &temps, no)?;
                        let cz = b.ins().icmp_imm(IntCC::NotEqual, c, 0);
                        let res = b.ins().select(cz, y, n);
                        temps.insert(out.id, res);
                    }
                    Effect::Load { out, addr } => {
                        let w = ty_width(out.ty)?;
                        let a = resolve_atom(&mut b, &temps, addr)?;
                        let sz = b.ins().iconst(types::I64, i64::from(w / 8));
                        let pcv = b.ins().iconst(types::I64, pc as i64);
                        let call = b.ins().call(fn_load, &[vm_ptr, a, sz, pcv]);
                        temps.insert(out.id, b.inst_results(call)[0]);
                    }
                    Effect::Store { addr, src } => {
                        let w = ty_width(src.ty())?;
                        let a = resolve_atom(&mut b, &temps, addr)?;
                        let v = resolve_atom(&mut b, &temps, src)?;
                        let sz = b.ins().iconst(types::I64, i64::from(w / 8));
                        let pcv = b.ins().iconst(types::I64, pc as i64);
                        b.ins().call(fn_store, &[vm_ptr, a, sz, v, pcv]);
                    }
                    Effect::FsLoad { out, disp } | Effect::GsLoad { out, disp } => {
                        let base_off = if matches!(eff, Effect::FsLoad { .. }) {
                            VM_FS_BASE_OFF
                        } else {
                            VM_GS_BASE_OFF
                        };
                        let w = ty_width(out.ty)?;
                        let base = b
                            .ins()
                            .load(types::I64, MemFlags::trusted(), vm_ptr, base_off);
                        let a = b.ins().iadd_imm(base, *disp);
                        let sz = b.ins().iconst(types::I64, i64::from(w / 8));
                        let pcv = b.ins().iconst(types::I64, pc as i64);
                        let call = b.ins().call(fn_load, &[vm_ptr, a, sz, pcv]);
                        temps.insert(out.id, b.inst_results(call)[0]);
                    }
                    Effect::FsStore { disp, src } | Effect::GsStore { disp, src } => {
                        let base_off = if matches!(eff, Effect::FsStore { .. }) {
                            VM_FS_BASE_OFF
                        } else {
                            VM_GS_BASE_OFF
                        };
                        let w = ty_width(src.ty())?;
                        let base = b
                            .ins()
                            .load(types::I64, MemFlags::trusted(), vm_ptr, base_off);
                        let a = b.ins().iadd_imm(base, *disp);
                        let v = resolve_atom(&mut b, &temps, src)?;
                        let sz = b.ins().iconst(types::I64, i64::from(w / 8));
                        let pcv = b.ins().iconst(types::I64, pc as i64);
                        b.ins().call(fn_store, &[vm_ptr, a, sz, v, pcv]);
                    }
                    Effect::Push64 { stack_reg, src } => {
                        let idx = *reg_map
                            .get(stack_reg)
                            .ok_or_else(|| format!("undeclared stack reg {stack_reg}"))?;
                        let v = resolve_atom(&mut b, &temps, src)?;
                        let ridx = b.ins().iconst(types::I64, idx as i64);
                        let pcv = b.ins().iconst(types::I64, pc as i64);
                        b.ins().call(fn_push64, &[vm_ptr, ridx, v, pcv]);
                    }
                    Effect::Pop64 { out, stack_reg } => {
                        let idx = *reg_map
                            .get(stack_reg)
                            .ok_or_else(|| format!("undeclared stack reg {stack_reg}"))?;
                        let ridx = b.ins().iconst(types::I64, idx as i64);
                        let pcv = b.ins().iconst(types::I64, pc as i64);
                        let call = b.ins().call(fn_pop64, &[vm_ptr, ridx, pcv]);
                        temps.insert(out.id, b.inst_results(call)[0]);
                    }
                    Effect::CheckTarget { src, expected } => {
                        let v = resolve_atom(&mut b, &temps, src)?;
                        let ok = b.ins().icmp_imm(IntCC::Equal, v, *expected as i64);
                        let ok_blk = b.create_block();
                        let bad_blk = b.create_block();
                        b.ins().brif(ok, ok_blk, &[], bad_blk, &[]);
                        b.switch_to_block(bad_blk);
                        emit_fault(&mut b, 125, pc);
                        let c125 = b.ins().iconst(types::I64, 125);
                        b.ins().return_(&[c125]);
                        b.switch_to_block(ok_blk);
                    }
                    Effect::Fence { .. } => {
                        b.ins().fence();
                    }
                    Effect::AtomicRmw {
                        out,
                        rmw_op,
                        addr,
                        src,
                    } => {
                        let w = ty_width(out.ty)?;
                        let op_id = match rmw_op.as_str() {
                            "xchg" => 0,
                            "add" => 1,
                            "sub" => 2,
                            "and" => 3,
                            "or" => 4,
                            "xor" => 5,
                            _ => return Err(format!("unsupported atomic_rmw {rmw_op}")),
                        };
                        let a = resolve_atom(&mut b, &temps, addr)?;
                        let sv = resolve_atom(&mut b, &temps, src)?;
                        let sz = b.ins().iconst(types::I64, i64::from(w / 8));
                        let oid = b.ins().iconst(types::I64, op_id);
                        let pcv = b.ins().iconst(types::I64, pc as i64);
                        let call = b.ins().call(fn_atomic_rmw, &[vm_ptr, a, sv, sz, oid, pcv]);
                        temps.insert(out.id, b.inst_results(call)[0]);
                    }
                    Effect::CmpXchg {
                        out,
                        exchanged,
                        addr,
                        expected,
                        desired,
                    } => {
                        let w = ty_width(out.ty)?;
                        let a = resolve_atom(&mut b, &temps, addr)?;
                        let exp = resolve_atom(&mut b, &temps, expected)?;
                        let des = resolve_atom(&mut b, &temps, desired)?;
                        let sz = b.ins().iconst(types::I64, i64::from(w / 8));
                        let pcv = b.ins().iconst(types::I64, pc as i64);
                        let sptr = b.ins().stack_addr(types::I64, scratch_slot, 0);
                        let call = b
                            .ins()
                            .call(fn_cmpxchg, &[vm_ptr, a, exp, des, sz, pcv, sptr]);
                        temps.insert(out.id, b.inst_results(call)[0]);
                        let exch = b.ins().load(types::I64, MemFlags::trusted(), sptr, 0);
                        temps.insert(exchanged.id, exch);
                    }
                    Effect::CmpXchg128 {
                        out_lo,
                        out_hi,
                        exchanged,
                        addr,
                        exp_lo,
                        exp_hi,
                        des_lo,
                        des_hi,
                    } => {
                        let a = resolve_atom(&mut b, &temps, addr)?;
                        let el = resolve_atom(&mut b, &temps, exp_lo)?;
                        let eh = resolve_atom(&mut b, &temps, exp_hi)?;
                        let dl = resolve_atom(&mut b, &temps, des_lo)?;
                        let dh = resolve_atom(&mut b, &temps, des_hi)?;
                        let pcv = b.ins().iconst(types::I64, pc as i64);
                        let sptr = b.ins().stack_addr(types::I64, scratch_slot, 0);
                        b.ins()
                            .call(fn_cmpxchg128, &[vm_ptr, a, el, eh, dl, dh, pcv, sptr]);
                        let ol = b.ins().load(types::I64, MemFlags::trusted(), sptr, 0);
                        let oh = b.ins().load(types::I64, MemFlags::trusted(), sptr, 8);
                        let ex = b.ins().load(types::I64, MemFlags::trusted(), sptr, 16);
                        temps.insert(out_lo.id, ol);
                        temps.insert(out_hi.id, oh);
                        temps.insert(exchanged.id, ex);
                    }
                    Effect::Cpuid {
                        eax_out,
                        ebx_out,
                        ecx_out,
                        edx_out,
                        leaf,
                        subleaf,
                    } => {
                        let lv = resolve_atom(&mut b, &temps, leaf)?;
                        let sv = resolve_atom(&mut b, &temps, subleaf)?;
                        let l32 = b.ins().ireduce(types::I32, lv);
                        let s32 = b.ins().ireduce(types::I32, sv);
                        let sptr = b.ins().stack_addr(types::I64, scratch_slot, 0);
                        b.ins().call(fn_cpuid, &[l32, s32, sptr]);
                        for (i, dst) in [eax_out, ebx_out, ecx_out, edx_out].iter().enumerate() {
                            let v32 =
                                b.ins()
                                    .load(types::I32, MemFlags::trusted(), sptr, (i as i32) * 4);
                            let v64 = b.ins().uextend(types::I64, v32);
                            temps.insert(dst.id, v64);
                        }
                    }
                    Effect::Xgetbv {
                        eax_out,
                        edx_out,
                        xcr,
                    } => {
                        let xv = resolve_atom(&mut b, &temps, xcr)?;
                        let x32 = b.ins().ireduce(types::I32, xv);
                        let sptr = b.ins().stack_addr(types::I64, scratch_slot, 0);
                        let pcv = b.ins().iconst(types::I64, pc as i64);
                        b.ins().call(fn_xgetbv, &[x32, sptr, pcv]);
                        let a32 = b.ins().load(types::I32, MemFlags::trusted(), sptr, 0);
                        let d32 = b.ins().load(types::I32, MemFlags::trusted(), sptr, 4);
                        temps.insert(eax_out.id, b.ins().uextend(types::I64, a32));
                        temps.insert(edx_out.id, b.ins().uextend(types::I64, d32));
                    }
                    Effect::ReadMxcsr { out } => {
                        let m32 =
                            b.ins()
                                .load(types::I32, MemFlags::trusted(), vm_ptr, VM_MXCSR_OFF);
                        temps.insert(out.id, b.ins().uextend(types::I64, m32));
                    }
                    Effect::WriteMxcsr { src } => {
                        let v = resolve_atom(&mut b, &temps, src)?;
                        let v32 = b.ins().ireduce(types::I32, v);
                        b.ins()
                            .store(MemFlags::trusted(), v32, vm_ptr, VM_MXCSR_OFF);
                    }
                    // --- Vector effects (128-bit & 256-bit YMM/XMM) ---
                    Effect::VReadReg { out, reg } => {
                        let vidx = vreg_index(reg)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dst = b.ins().stack_addr(types::I64, slot, 0);
                        let src = b
                            .ins()
                            .iadd_imm(vm_ptr, i64::from(VM_VREGS_OFF + (vidx as i32) * 32));
                        copy32(&mut b, dst, src);
                    }
                    Effect::VWriteReg { reg, src } => {
                        let vidx = vreg_index(reg)?;
                        let is_ymm = reg.starts_with("ymm");
                        let dst = b
                            .ins()
                            .iadd_imm(vm_ptr, i64::from(VM_VREGS_OFF + (vidx as i32) * 32));
                        if let Some(sv) = src {
                            let sptr = get_vslot_addr(&mut b, &vtemps, sv.id)?;
                            let lo0 = b.ins().load(types::I64, MemFlags::trusted(), sptr, 0);
                            let lo1 = b.ins().load(types::I64, MemFlags::trusted(), sptr, 8);
                            b.ins().store(MemFlags::trusted(), lo0, dst, 0);
                            b.ins().store(MemFlags::trusted(), lo1, dst, 8);
                            if is_ymm {
                                let hi0 = b.ins().load(types::I64, MemFlags::trusted(), sptr, 16);
                                let hi1 = b.ins().load(types::I64, MemFlags::trusted(), sptr, 24);
                                b.ins().store(MemFlags::trusted(), hi0, dst, 16);
                                b.ins().store(MemFlags::trusted(), hi1, dst, 24);
                            }
                        }
                    }
                    Effect::VZeroUpper => {
                        let z = b.ins().iconst(types::I64, 0);
                        for vidx in 0..16i32 {
                            let off = VM_VREGS_OFF + vidx * 32;
                            b.ins().store(MemFlags::trusted(), z, vm_ptr, off + 16);
                            b.ins().store(MemFlags::trusted(), z, vm_ptr, off + 24);
                        }
                    }
                    Effect::VZeroHigh { out, src } => {
                        let sptr = get_vslot_addr(&mut b, &vtemps, src.id)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dst = b.ins().stack_addr(types::I64, slot, 0);
                        let lo0 = b.ins().load(types::I64, MemFlags::trusted(), sptr, 0);
                        let lo1 = b.ins().load(types::I64, MemFlags::trusted(), sptr, 8);
                        let z = b.ins().iconst(types::I64, 0);
                        b.ins().store(MemFlags::trusted(), lo0, dst, 0);
                        b.ins().store(MemFlags::trusted(), lo1, dst, 8);
                        b.ins().store(MemFlags::trusted(), z, dst, 16);
                        b.ins().store(MemFlags::trusted(), z, dst, 24);
                    }
                    Effect::VConst { out, data } => {
                        if data.len() != 16 {
                            return Err("v_const requires 16 bytes".into());
                        }
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dst = b.ins().stack_addr(types::I64, slot, 0);
                        let lo = u64::from_le_bytes(data[0..8].try_into().unwrap());
                        let hi = u64::from_le_bytes(data[8..16].try_into().unwrap());
                        let v0 = b.ins().iconst(types::I64, lo as i64);
                        let v1 = b.ins().iconst(types::I64, hi as i64);
                        let z = b.ins().iconst(types::I64, 0);
                        b.ins().store(MemFlags::trusted(), v0, dst, 0);
                        b.ins().store(MemFlags::trusted(), v1, dst, 8);
                        b.ins().store(MemFlags::trusted(), z, dst, 16);
                        b.ins().store(MemFlags::trusted(), z, dst, 24);
                    }
                    Effect::VMovD { out, src } => {
                        let v = resolve_atom(&mut b, &temps, src)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dst = b.ins().stack_addr(types::I64, slot, 0);
                        let z = b.ins().iconst(types::I64, 0);
                        b.ins().store(MemFlags::trusted(), v, dst, 0);
                        b.ins().store(MemFlags::trusted(), z, dst, 8);
                        b.ins().store(MemFlags::trusted(), z, dst, 16);
                        b.ins().store(MemFlags::trusted(), z, dst, 24);
                    }
                    Effect::VExtractD { out, src } => {
                        let sptr = get_vslot_addr(&mut b, &vtemps, src.id)?;
                        let w = ty_width(out.ty)?;
                        let raw = b.ins().load(types::I64, MemFlags::trusted(), sptr, 0);
                        let v = if w < 64 {
                            b.ins().band_imm(raw, width_mask(w) as i64)
                        } else {
                            raw
                        };
                        temps.insert(out.id, v);
                    }
                    Effect::VLoad {
                        out,
                        addr,
                        alignment,
                    } => {
                        let a = resolve_atom(&mut b, &temps, addr)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dst = b.ins().stack_addr(types::I64, slot, 0);
                        let sz = b.ins().iconst(types::I64, 16);
                        let al = b.ins().iconst(types::I64, i64::from(*alignment));
                        let pcv = b.ins().iconst(types::I64, pc as i64);
                        b.ins().call(fn_vload, &[vm_ptr, a, dst, sz, al, pcv]);
                    }
                    Effect::VLoad256 {
                        out,
                        addr,
                        alignment,
                    } => {
                        let a = resolve_atom(&mut b, &temps, addr)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dst = b.ins().stack_addr(types::I64, slot, 0);
                        let sz = b.ins().iconst(types::I64, 32);
                        let al = b.ins().iconst(types::I64, i64::from(*alignment));
                        let pcv = b.ins().iconst(types::I64, pc as i64);
                        b.ins().call(fn_vload, &[vm_ptr, a, dst, sz, al, pcv]);
                    }
                    Effect::VLoadD { out, addr } | Effect::VLoadQ { out, addr } => {
                        let n = if matches!(eff, Effect::VLoadD { .. }) {
                            4
                        } else {
                            8
                        };
                        let a = resolve_atom(&mut b, &temps, addr)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dst = b.ins().stack_addr(types::I64, slot, 0);
                        let sz = b.ins().iconst(types::I64, n);
                        let al = b.ins().iconst(types::I64, 1);
                        let pcv = b.ins().iconst(types::I64, pc as i64);
                        b.ins().call(fn_vload, &[vm_ptr, a, dst, sz, al, pcv]);
                    }
                    Effect::VStore {
                        addr,
                        src,
                        alignment,
                    } => {
                        let a = resolve_atom(&mut b, &temps, addr)?;
                        let sptr = get_vslot_addr(&mut b, &vtemps, src.id)?;
                        let sz = b.ins().iconst(types::I64, 16);
                        let al = b.ins().iconst(types::I64, i64::from(*alignment));
                        let pcv = b.ins().iconst(types::I64, pc as i64);
                        b.ins().call(fn_vstore, &[vm_ptr, a, sptr, sz, al, pcv]);
                    }
                    Effect::VStore256 {
                        addr,
                        src,
                        alignment,
                    } => {
                        let a = resolve_atom(&mut b, &temps, addr)?;
                        let sptr = get_vslot_addr(&mut b, &vtemps, src.id)?;
                        let sz = b.ins().iconst(types::I64, 32);
                        let al = b.ins().iconst(types::I64, i64::from(*alignment));
                        let pcv = b.ins().iconst(types::I64, pc as i64);
                        b.ins().call(fn_vstore, &[vm_ptr, a, sptr, sz, al, pcv]);
                    }
                    Effect::VStoreD { addr, src } | Effect::VStoreQ { addr, src } => {
                        let n = if matches!(eff, Effect::VStoreD { .. }) {
                            4
                        } else {
                            8
                        };
                        let a = resolve_atom(&mut b, &temps, addr)?;
                        let sptr = get_vslot_addr(&mut b, &vtemps, src.id)?;
                        let sz = b.ins().iconst(types::I64, n);
                        let al = b.ins().iconst(types::I64, 1);
                        let pcv = b.ins().iconst(types::I64, pc as i64);
                        b.ins().call(fn_vstore, &[vm_ptr, a, sptr, sz, al, pcv]);
                    }
                    Effect::VIntBin {
                        out,
                        iop,
                        elem_bits,
                        width,
                        lhs,
                        rhs,
                    } => {
                        let lp = get_vslot_addr(&mut b, &vtemps, lhs.id)?;
                        let rp = get_vslot_addr(&mut b, &vtemps, rhs.id)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        let op_c = b.ins().iconst(types::I32, i64::from(iop_code(iop)?));
                        let eb_c = b.ins().iconst(types::I32, i64::from(*elem_bits));
                        let w_c = b.ins().iconst(types::I32, i64::from(*width));
                        b.ins().call(fn_vint_bin, &[dp, lp, rp, op_c, eb_c, w_c]);
                    }
                    Effect::VXor { out, lhs, rhs }
                    | Effect::VAnd { out, lhs, rhs }
                    | Effect::VOr { out, lhs, rhs }
                    | Effect::VPandN { out, lhs, rhs }
                    | Effect::VPaddD { out, lhs, rhs }
                    | Effect::VPcmpeqB { out, lhs, rhs } => {
                        let (iop, eb) = match eff {
                            Effect::VXor { .. } => ("xor", 64),
                            Effect::VAnd { .. } => ("and", 64),
                            Effect::VOr { .. } => ("or", 64),
                            Effect::VPandN { .. } => ("andn", 64),
                            Effect::VPaddD { .. } => ("add", 32),
                            _ => ("cmpeq", 8),
                        };
                        let lp = get_vslot_addr(&mut b, &vtemps, lhs.id)?;
                        let rp = get_vslot_addr(&mut b, &vtemps, rhs.id)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        let op_c = b.ins().iconst(types::I32, i64::from(iop_code(iop)?));
                        let eb_c = b.ins().iconst(types::I32, eb);
                        let w_c = b.ins().iconst(types::I32, 128);
                        b.ins().call(fn_vint_bin, &[dp, lp, rp, op_c, eb_c, w_c]);
                    }
                    Effect::VIntShift {
                        out,
                        sop,
                        elem_bits,
                        width,
                        src,
                        count,
                    } => {
                        let sp = get_vslot_addr(&mut b, &vtemps, src.id)?;
                        let cnt = resolve_atom(&mut b, &temps, count)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        let sc = match sop.as_str() {
                            "shl" => 0,
                            "lshr" => 1,
                            "ashr" => 2,
                            _ => return Err(format!("unsupported v_int_shift {sop}")),
                        };
                        let sc_v = b.ins().iconst(types::I32, sc);
                        let eb_c = b.ins().iconst(types::I32, i64::from(*elem_bits));
                        let w_c = b.ins().iconst(types::I32, i64::from(*width));
                        b.ins().call(fn_vint_shift, &[dp, sp, cnt, sc_v, eb_c, w_c]);
                    }
                    Effect::VFpBin {
                        out,
                        fop,
                        elem_bits,
                        width,
                        lhs,
                        rhs,
                    } => {
                        let lp = get_vslot_addr(&mut b, &vtemps, lhs.id)?;
                        let rp = get_vslot_addr(&mut b, &vtemps, rhs.id)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        let fc = b.ins().iconst(types::I32, i64::from(fop_code(fop)?));
                        let eb_c = b.ins().iconst(types::I32, i64::from(*elem_bits));
                        let w_c = b.ins().iconst(types::I32, i64::from(*width));
                        b.ins().call(fn_vfp_bin, &[dp, lp, rp, fc, eb_c, w_c]);
                    }
                    Effect::VF64Bin { out, fop, lhs, rhs } => {
                        let lp = get_vslot_addr(&mut b, &vtemps, lhs.id)?;
                        let rp = get_vslot_addr(&mut b, &vtemps, rhs.id)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        let fc = b.ins().iconst(types::I32, i64::from(fop_code(fop)?));
                        let eb_c = b.ins().iconst(types::I32, 64);
                        let w_c = b.ins().iconst(types::I32, 64);
                        b.ins().call(fn_vfp_bin, &[dp, lp, rp, fc, eb_c, w_c]);
                    }
                    Effect::VF32Bin { out, fop, lhs, rhs } => {
                        let lp = get_vslot_addr(&mut b, &vtemps, lhs.id)?;
                        let rp = get_vslot_addr(&mut b, &vtemps, rhs.id)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        let fc = b.ins().iconst(types::I32, i64::from(fop_code(fop)?));
                        let eb_c = b.ins().iconst(types::I32, 32);
                        let w_c = b.ins().iconst(types::I32, 32);
                        b.ins().call(fn_vfp_bin, &[dp, lp, rp, fc, eb_c, w_c]);
                    }
                    Effect::VAddPD { out, lhs, rhs }
                    | Effect::VMulPD { out, lhs, rhs }
                    | Effect::VSubPD { out, lhs, rhs } => {
                        let fop = match eff {
                            Effect::VAddPD { .. } => "add",
                            Effect::VMulPD { .. } => "mul",
                            _ => "sub",
                        };
                        let lp = get_vslot_addr(&mut b, &vtemps, lhs.id)?;
                        let rp = get_vslot_addr(&mut b, &vtemps, rhs.id)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        let fc = b.ins().iconst(types::I32, i64::from(fop_code(fop)?));
                        let eb_c = b.ins().iconst(types::I32, 64);
                        let w_c = b.ins().iconst(types::I32, 128);
                        b.ins().call(fn_vfp_bin, &[dp, lp, rp, fc, eb_c, w_c]);
                    }
                    Effect::VFma {
                        out,
                        fma_op,
                        elem_bits,
                        width,
                        a,
                        b: vb,
                        c: vc,
                    } => {
                        let ap = get_vslot_addr(&mut b, &vtemps, a.id)?;
                        let bp = get_vslot_addr(&mut b, &vtemps, vb.id)?;
                        let cp = get_vslot_addr(&mut b, &vtemps, vc.id)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        let fc = match fma_op.as_str() {
                            "fmadd" => 0,
                            "fmsub" => 1,
                            "fnmadd" => 2,
                            "fnmsub" => 3,
                            _ => return Err(format!("unsupported v_fma {fma_op}")),
                        };
                        let fc_v = b.ins().iconst(types::I32, fc);
                        let eb_c = b.ins().iconst(types::I32, i64::from(*elem_bits));
                        let w_c = b.ins().iconst(types::I32, i64::from(*width));
                        b.ins().call(fn_vfma, &[dp, ap, bp, cp, fc_v, eb_c, w_c]);
                    }
                    Effect::VShuffle {
                        out,
                        kind,
                        width,
                        lhs,
                        rhs,
                        imm8,
                    } => {
                        let lp = get_vslot_addr(&mut b, &vtemps, lhs.id)?;
                        let rp = get_vslot_addr(&mut b, &vtemps, rhs.id)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        let kc = match kind.as_str() {
                            "pshufd" => 0,
                            "pshufb" => 1,
                            "broadcast_32" => 2,
                            "broadcast_64" => 3,
                            "perm2i128" => 4,
                            _ => return Err(format!("unsupported v_shuffle {kind}")),
                        };
                        let k_v = b.ins().iconst(types::I32, kc);
                        let w_c = b.ins().iconst(types::I32, i64::from(*width));
                        let im_c = b.ins().iconst(types::I32, i64::from(*imm8));
                        b.ins().call(fn_vshuffle, &[dp, lp, rp, k_v, w_c, im_c]);
                    }
                    Effect::VF64Cmp {
                        zf,
                        pf,
                        cf,
                        lhs,
                        rhs,
                    }
                    | Effect::VF32Cmp {
                        zf,
                        pf,
                        cf,
                        lhs,
                        rhs,
                    } => {
                        let lp = get_vslot_addr(&mut b, &vtemps, lhs.id)?;
                        let rp = get_vslot_addr(&mut b, &vtemps, rhs.id)?;
                        let fref = if matches!(eff, Effect::VF64Cmp { .. }) {
                            fn_vf64_cmp
                        } else {
                            fn_vf32_cmp
                        };
                        let call = b.ins().call(fref, &[lp, rp]);
                        let bits = b.inst_results(call)[0];
                        let zf_v = b.ins().band_imm(bits, 1);
                        let pf_s = b.ins().ushr_imm(bits, 1);
                        let pf_v = b.ins().band_imm(pf_s, 1);
                        let cf_s = b.ins().ushr_imm(bits, 2);
                        let cf_v = b.ins().band_imm(cf_s, 1);
                        temps.insert(zf.id, zf_v);
                        temps.insert(pf.id, pf_v);
                        temps.insert(cf.id, cf_v);
                    }
                    Effect::VMovSD { out, dst, src } => {
                        let dp_in = get_vslot_addr(&mut b, &vtemps, dst.id)?;
                        let sp_in = get_vslot_addr(&mut b, &vtemps, src.id)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        copy32(&mut b, dp, dp_in);
                        let lo = b.ins().load(types::I64, MemFlags::trusted(), sp_in, 0);
                        b.ins().store(MemFlags::trusted(), lo, dp, 0);
                    }
                    Effect::VMovSS { out, dst, src } => {
                        let dp_in = get_vslot_addr(&mut b, &vtemps, dst.id)?;
                        let sp_in = get_vslot_addr(&mut b, &vtemps, src.id)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        copy32(&mut b, dp, dp_in);
                        let lo = b.ins().load(types::I32, MemFlags::trusted(), sp_in, 0);
                        b.ins().store(MemFlags::trusted(), lo, dp, 0);
                    }
                    Effect::VF64FromInt { out, dst, src } => {
                        let dp_in = get_vslot_addr(&mut b, &vtemps, dst.id)?;
                        let sv = resolve_atom(&mut b, &temps, src)?;
                        let sw = ty_width(src.ty())?;
                        let fval = if sw == 32 {
                            let s32 = b.ins().ireduce(types::I32, sv);
                            b.ins().fcvt_from_sint(types::F64, s32)
                        } else {
                            b.ins().fcvt_from_sint(types::F64, sv)
                        };
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        copy32(&mut b, dp, dp_in);
                        b.ins().store(MemFlags::trusted(), fval, dp, 0);
                    }
                    Effect::VF64ToInt { out, src, .. } => {
                        let sp_in = get_vslot_addr(&mut b, &vtemps, src.id)?;
                        let fv = b.ins().load(types::F64, MemFlags::trusted(), sp_in, 0);
                        let dw = ty_width(out.ty)?;
                        let iv = if dw == 32 {
                            let i32v = b.ins().fcvt_to_sint_sat(types::I32, fv);
                            b.ins().uextend(types::I64, i32v)
                        } else {
                            b.ins().fcvt_to_sint_sat(types::I64, fv)
                        };
                        temps.insert(out.id, iv);
                    }
                    Effect::VUnpackLo8 { out, lhs, rhs }
                    | Effect::VUnpackLo16 { out, lhs, rhs }
                    | Effect::VUnpackLo32 { out, lhs, rhs }
                    | Effect::VUnpackLo64 { out, lhs, rhs }
                    | Effect::VPminUB { out, lhs, rhs }
                    | Effect::VPminSW { out, lhs, rhs }
                    | Effect::VMulUDQ { out, lhs, rhs }
                    | Effect::VCmpGt32 { out, lhs, rhs } => {
                        let kind = match eff {
                            Effect::VUnpackLo8 { .. } => 0,
                            Effect::VUnpackLo16 { .. } => 1,
                            Effect::VUnpackLo32 { .. } => 2,
                            Effect::VUnpackLo64 { .. } => 3,
                            Effect::VPminUB { .. } => 4,
                            Effect::VPminSW { .. } => 5,
                            Effect::VMulUDQ { .. } => 8,
                            _ => 9,
                        };
                        let lp = get_vslot_addr(&mut b, &vtemps, lhs.id)?;
                        let rp = get_vslot_addr(&mut b, &vtemps, rhs.id)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        let kc = b.ins().iconst(types::I32, kind);
                        let ic = b.ins().iconst(types::I32, 0);
                        b.ins().call(fn_vlegacy, &[dp, lp, rp, kc, ic]);
                    }
                    Effect::VShuffleLo16 { out, src, imm8 }
                    | Effect::VShuffle32 { out, src, imm8 } => {
                        let kind = if matches!(eff, Effect::VShuffleLo16 { .. }) {
                            6
                        } else {
                            7
                        };
                        let sp = get_vslot_addr(&mut b, &vtemps, src.id)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        let kc = b.ins().iconst(types::I32, kind);
                        let ic = b.ins().iconst(types::I32, i64::from(*imm8));
                        b.ins().call(fn_vlegacy, &[dp, sp, sp, kc, ic]);
                    }
                    Effect::VPsllDImm { out, src, imm8 }
                    | Effect::VPsraDImm { out, src, imm8 }
                    | Effect::VPsrlDImm { out, src, imm8 } => {
                        let sc = match eff {
                            Effect::VPsllDImm { .. } => 0,
                            Effect::VPsrlDImm { .. } => 1,
                            _ => 2,
                        };
                        let sp = get_vslot_addr(&mut b, &vtemps, src.id)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        let cnt = b.ins().iconst(types::I64, i64::from(*imm8));
                        let sc_v = b.ins().iconst(types::I32, sc);
                        let eb_c = b.ins().iconst(types::I32, 32);
                        let w_c = b.ins().iconst(types::I32, 128);
                        b.ins().call(fn_vint_shift, &[dp, sp, cnt, sc_v, eb_c, w_c]);
                    }
                    Effect::VF64CmpMask {
                        out,
                        dst,
                        src,
                        imm8,
                    } => {
                        let ap = get_vslot_addr(&mut b, &vtemps, dst.id)?;
                        let bp = get_vslot_addr(&mut b, &vtemps, src.id)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        let kc = b.ins().iconst(types::I32, 10);
                        let ic = b.ins().iconst(types::I32, i64::from(*imm8));
                        b.ins().call(fn_vlegacy, &[dp, ap, bp, kc, ic]);
                    }
                    Effect::VF64Sqrt { out, dst, src }
                    | Effect::VF32Sqrt { out, dst, src }
                    | Effect::VF64ToF32 { out, dst, src }
                    | Effect::VF32ToF64 { out, dst, src } => {
                        let kind = match eff {
                            Effect::VF64Sqrt { .. } => 11,
                            Effect::VF32Sqrt { .. } => 12,
                            Effect::VF64ToF32 { .. } => 13,
                            _ => 14,
                        };
                        let ap = get_vslot_addr(&mut b, &vtemps, dst.id)?;
                        let bp = get_vslot_addr(&mut b, &vtemps, src.id)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        let kc = b.ins().iconst(types::I32, kind);
                        let ic = b.ins().iconst(types::I32, 0);
                        b.ins().call(fn_vlegacy, &[dp, ap, bp, kc, ic]);
                    }
                    Effect::VF64Round {
                        out,
                        dst,
                        src,
                        mode,
                    } => {
                        let ap = get_vslot_addr(&mut b, &vtemps, dst.id)?;
                        let bp = get_vslot_addr(&mut b, &vtemps, src.id)?;
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        let kc = b.ins().iconst(types::I32, 15);
                        let ic = b.ins().iconst(types::I32, i64::from(*mode));
                        b.ins().call(fn_vlegacy, &[dp, ap, bp, kc, ic]);
                    }
                    Effect::VF32FromInt { out, dst, src } => {
                        let ap = get_vslot_addr(&mut b, &vtemps, dst.id)?;
                        let sv = resolve_atom(&mut b, &temps, src)?;
                        let sw = ty_width(src.ty())?;
                        let sval = if sw == 32 {
                            let s32 = b.ins().ireduce(types::I32, sv);
                            b.ins().sextend(types::I64, s32)
                        } else {
                            sv
                        };
                        let f32v = b.ins().fcvt_from_sint(types::F32, sval);
                        let slot = alloc_vslot(&mut b, &mut vtemps, out.id);
                        let dp = b.ins().stack_addr(types::I64, slot, 0);
                        copy32(&mut b, dp, ap);
                        b.ins().store(MemFlags::trusted(), f32v, dp, 0);
                    }
                    Effect::VPextrW { out, src, imm8 } => {
                        let sp = get_vslot_addr(&mut b, &vtemps, src.id)?;
                        let kc = b.ins().iconst(types::I32, 0);
                        let ic = b.ins().iconst(types::I32, i64::from(*imm8));
                        let call = b.ins().call(fn_vscalar, &[sp, kc, ic]);
                        temps.insert(out.id, b.inst_results(call)[0]);
                    }
                    Effect::VPmovmskb { out, src } => {
                        let sp = get_vslot_addr(&mut b, &vtemps, src.id)?;
                        let kc = b.ins().iconst(types::I32, 1);
                        let ic = b.ins().iconst(types::I32, 0);
                        let call = b.ins().call(fn_vscalar, &[sp, kc, ic]);
                        temps.insert(out.id, b.inst_results(call)[0]);
                    }
                    Effect::VF32ToInt { out, src, trunc } => {
                        let sp = get_vslot_addr(&mut b, &vtemps, src.id)?;
                        let w = ty_width(out.ty)?;
                        let flags = i64::from(*trunc) | if w == 64 { 2 } else { 0 };
                        let kc = b.ins().iconst(types::I32, 2);
                        let ic = b.ins().iconst(types::I32, flags);
                        let call = b.ins().call(fn_vscalar, &[sp, kc, ic]);
                        temps.insert(out.id, b.inst_results(call)[0]);
                    }
                    other => {
                        return Err(format!(
                            "Cranelift backend does not yet lower effect {:?} at pc=0x{pc:x}",
                            std::mem::discriminant(other)
                        ));
                    }
                }
            }

            // Lower block terminator.
            match &ir_blk.terminator {
                Terminator::Goto { target } => {
                    let dst = *block_map
                        .get(target)
                        .ok_or_else(|| format!("missing goto target {target:?}"))?;
                    b.ins().jump(dst, &[]);
                }
                Terminator::Branch { cond, yes, no } => {
                    let c = resolve_atom(&mut b, &temps, cond)?;
                    let cz = b.ins().icmp_imm(IntCC::NotEqual, c, 0);
                    let yb = *block_map
                        .get(yes)
                        .ok_or_else(|| format!("missing branch yes {yes:?}"))?;
                    let nb = *block_map
                        .get(no)
                        .ok_or_else(|| format!("missing branch no {no:?}"))?;
                    b.ins().brif(cz, yb, &[], nb, &[]);
                }
                Terminator::Call {
                    target,
                    return_pc,
                    stack_reg,
                } => {
                    let idx = *reg_map
                        .get(stack_reg)
                        .ok_or_else(|| format!("undeclared stack reg {stack_reg}"))?;
                    let ridx = b.ins().iconst(types::I64, idx as i64);
                    let rpc = b.ins().iconst(types::I64, *return_pc as i64);
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    b.ins().call(fn_push64, &[vm_ptr, ridx, rpc, pcv]);
                    let dst = *block_map
                        .get(target)
                        .ok_or_else(|| format!("missing call target {target:?}"))?;
                    b.ins().jump(dst, &[]);
                }
                Terminator::Ret {
                    target,
                    expected,
                    stack_reg,
                } => {
                    let idx = *reg_map
                        .get(stack_reg)
                        .ok_or_else(|| format!("undeclared stack reg {stack_reg}"))?;
                    let ridx = b.ins().iconst(types::I64, idx as i64);
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    let call = b.ins().call(fn_pop64, &[vm_ptr, ridx, pcv]);
                    let popped = b.inst_results(call)[0];
                    let ok = b.ins().icmp_imm(IntCC::Equal, popped, *expected as i64);
                    let dst = *block_map
                        .get(target)
                        .ok_or_else(|| format!("missing ret target {target:?}"))?;
                    let bad_blk = b.create_block();
                    b.ins().brif(ok, dst, &[], bad_blk, &[]);
                    b.switch_to_block(bad_blk);
                    emit_fault(&mut b, 125, pc);
                    let c125 = b.ins().iconst(types::I64, 125);
                    b.ins().return_(&[c125]);
                }
                Terminator::DynamicCall {
                    target,
                    continuation,
                    stack_reg,
                } => {
                    let idx = *reg_map
                        .get(stack_reg)
                        .ok_or_else(|| format!("undeclared stack reg {stack_reg}"))?;
                    let ridx = b.ins().iconst(types::I64, idx as i64);
                    let cpc = b.ins().iconst(types::I64, continuation.pc as i64);
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    b.ins().call(fn_push64, &[vm_ptr, ridx, cpc, pcv]);
                    let sp_off = VM_REGS_OFF + (idx as i32) * 16;
                    let cur_sp = b
                        .ins()
                        .load(types::I64, MemFlags::trusted(), vm_ptr, sp_off);
                    b.ins().call(fn_shadow_push, &[vm_ptr, cpc, cur_sp, pcv]);
                    let dst = *block_map
                        .get(target)
                        .ok_or_else(|| format!("missing dynamic call target {target:?}"))?;
                    b.ins().jump(dst, &[]);
                }
                Terminator::DynamicRet { allowed, stack_reg } => {
                    let idx = *reg_map
                        .get(stack_reg)
                        .ok_or_else(|| format!("undeclared stack reg {stack_reg}"))?;
                    let sp_off = VM_REGS_OFF + (idx as i32) * 16;
                    let cur_sp = b
                        .ins()
                        .load(types::I64, MemFlags::trusted(), vm_ptr, sp_off);
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    let sc = b.ins().call(fn_shadow_pop, &[vm_ptr, cur_sp, pcv]);
                    let expected_pc = b.inst_results(sc)[0];
                    let ridx = b.ins().iconst(types::I64, idx as i64);
                    let popc = b.ins().call(fn_pop64, &[vm_ptr, ridx, pcv]);
                    let popped_pc = b.inst_results(popc)[0];
                    let same = b.ins().icmp(IntCC::Equal, expected_pc, popped_pc);
                    let dispatch_blk = b.create_block();
                    let bad_blk = b.create_block();
                    b.ins().brif(same, dispatch_blk, &[], bad_blk, &[]);
                    b.switch_to_block(bad_blk);
                    emit_fault(&mut b, 125, pc);
                    let c125 = b.ins().iconst(types::I64, 125);
                    b.ins().return_(&[c125]);
                    b.switch_to_block(dispatch_blk);
                    let _ = allowed;
                    b.ins().jump(
                        shared_dispatch_blk,
                        &[BlockArg::Value(popped_pc), BlockArg::Value(pcv)],
                    );
                }
                Terminator::IndirectCall {
                    target,
                    continuation,
                    stack_reg,
                    allowed,
                } => {
                    let tpc = resolve_atom(&mut b, &temps, target)?;
                    let idx = *reg_map
                        .get(stack_reg)
                        .ok_or_else(|| format!("undeclared stack reg {stack_reg}"))?;
                    let ridx = b.ins().iconst(types::I64, idx as i64);
                    let cpc = b.ins().iconst(types::I64, continuation.pc as i64);
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    b.ins().call(fn_push64, &[vm_ptr, ridx, cpc, pcv]);
                    let sp_off = VM_REGS_OFF + (idx as i32) * 16;
                    let cur_sp = b
                        .ins()
                        .load(types::I64, MemFlags::trusted(), vm_ptr, sp_off);
                    b.ins().call(fn_shadow_push, &[vm_ptr, cpc, cur_sp, pcv]);
                    let pcv_d = b.ins().iconst(types::I64, pc as i64);
                    if allowed.is_empty() {
                        b.ins().jump(
                            shared_dispatch_blk,
                            &[BlockArg::Value(tpc), BlockArg::Value(pcv_d)],
                        );
                    } else {
                        let mut targets: Vec<(u64, ClBlock)> = allowed
                            .iter()
                            .filter_map(|k| block_map.get(k).map(|&cb| (k.pc, cb)))
                            .collect();
                        targets.sort_by_key(|(p, _)| *p);
                        targets.dedup_by_key(|(p, _)| *p);
                        emit_pc_bsearch(&mut b, tpc, &targets, pcv_d, fn_fault);
                    }
                }
                Terminator::IndirectJump { target, allowed } => {
                    let tpc = resolve_atom(&mut b, &temps, target)?;
                    let pcv_d = b.ins().iconst(types::I64, pc as i64);
                    if allowed.is_empty() {
                        b.ins().jump(
                            shared_dispatch_blk,
                            &[BlockArg::Value(tpc), BlockArg::Value(pcv_d)],
                        );
                    } else {
                        let mut targets: Vec<(u64, ClBlock)> = allowed
                            .iter()
                            .filter_map(|k| block_map.get(k).map(|&cb| (k.pc, cb)))
                            .collect();
                        targets.sort_by_key(|(p, _)| *p);
                        targets.dedup_by_key(|(p, _)| *p);
                        emit_pc_bsearch(&mut b, tpc, &targets, pcv_d, fn_fault);
                    }
                }
                Terminator::Syscall {
                    service,
                    args,
                    result_reg,
                    next,
                    set_regs,
                    undef_regs,
                    undef_flags,
                } => {
                    let sid = syscall_id(service)
                        .ok_or_else(|| format!("unsupported Cranelift syscall {service}"))?;
                    let mut call_args = Vec::with_capacity(9);
                    call_args.push(vm_ptr);
                    call_args.push(b.ins().iconst(types::I64, sid as i64));
                    for i in 0..6 {
                        if let Some(a) = args.get(i) {
                            call_args.push(resolve_atom(&mut b, &temps, a)?);
                        } else {
                            call_args.push(b.ins().iconst(types::I64, 0));
                        }
                    }
                    call_args.push(b.ins().iconst(types::I64, pc as i64));
                    let call = b.ins().call(fn_syscall, &call_args);
                    let rv = b.inst_results(call)[0];
                    let ridx = *reg_map
                        .get(result_reg)
                        .ok_or_else(|| format!("undeclared result reg {result_reg}"))?;
                    let roff = VM_REGS_OFF + (ridx as i32) * 16;
                    b.ins().store(MemFlags::trusted(), rv, vm_ptr, roff);
                    let all1 = b.ins().iconst(types::I64, -1i64);
                    b.ins().store(MemFlags::trusted(), all1, vm_ptr, roff + 8);
                    for (rname, atom) in set_regs {
                        let sidx = *reg_map
                            .get(rname)
                            .ok_or_else(|| format!("undeclared set_reg {rname}"))?;
                        let sv = resolve_atom(&mut b, &temps, atom)?;
                        let soff = VM_REGS_OFF + (sidx as i32) * 16;
                        b.ins().store(MemFlags::trusted(), sv, vm_ptr, soff);
                        b.ins().store(MemFlags::trusted(), all1, vm_ptr, soff + 8);
                    }
                    let zero = b.ins().iconst(types::I64, 0);
                    for rname in undef_regs {
                        if let Some(&uidx) = reg_map.get(rname) {
                            let uoff = VM_REGS_OFF + (uidx as i32) * 16;
                            b.ins().store(MemFlags::trusted(), zero, vm_ptr, uoff + 8);
                        }
                    }
                    let z8 = b.ins().iconst(types::I8, 0);
                    for fname in undef_flags {
                        if let Some(fi) = flag_index(fname) {
                            b.ins().store(
                                MemFlags::trusted(),
                                z8,
                                vm_ptr,
                                VM_FLAGS_OFF + (fi as i32) * 2 + 1,
                            );
                        }
                    }
                    let dst = *block_map
                        .get(next)
                        .ok_or_else(|| format!("missing syscall next {next:?}"))?;
                    b.ins().jump(dst, &[]);
                }
                Terminator::Exit { status } => {
                    let st = resolve_atom(&mut b, &temps, status)?;
                    let masked = b.ins().band_imm(st, 0xff);
                    b.ins().return_(&[masked]);
                }
                Terminator::GuestTrap => {
                    emit_fault(&mut b, 125, pc);
                    let c125 = b.ins().iconst(types::I64, 125);
                    b.ins().return_(&[c125]);
                }
                Terminator::UnimplementedTrap {
                    kind,
                    pc: tpc,
                    text,
                } => {
                    let msg = format!("{kind}: {text}");
                    let did = alloc_msg(&mut module, &msg)?;
                    let gv = module.declare_data_in_func(did, b.func);
                    let mptr = b.ins().global_value(types::I64, gv);
                    let c124 = b.ins().iconst(types::I64, 124);
                    let pcv = b.ins().iconst(types::I64, *tpc as i64);
                    b.ins().call(fn_fault, &[c124, pcv, mptr]);
                    b.ins().return_(&[c124]);
                }
                Terminator::LinkCall { .. } | Terminator::LinkRet { .. } => {
                    return Err("LinkCall/LinkRet not supported in x86-64 Cranelift backend".into());
                }
            }
        }
        // Populate shared dispatch block: callback sentinel -> Win32/Linux stub bridge -> O(log N) PC bsearch.
        b.switch_to_block(shared_dispatch_blk);
        let disp_target = b.block_params(shared_dispatch_blk)[0];
        let disp_fault_pc = b.block_params(shared_dispatch_blk)[1];
        let is_cb_ret = b.ins().icmp_imm(IntCC::Equal, disp_target, 0x7FFF_FF00i64);
        let cb_ret_blk = b.create_block();
        let after_cb_blk = b.create_block();
        b.ins().brif(is_cb_ret, cb_ret_blk, &[], after_cb_blk, &[]);
        b.switch_to_block(cb_ret_blk);
        let rax_off = VM_REGS_OFF + (rax_idx as i32) * 16;
        let ret_val = b
            .ins()
            .load(types::I64, MemFlags::trusted(), vm_ptr, rax_off);
        b.ins().return_(&[ret_val]);

        b.switch_to_block(after_cb_blk);
        let ge_w = b.ins().icmp_imm(
            IntCC::UnsignedGreaterThanOrEqual,
            disp_target,
            0x7000_0000i64,
        );
        let lt_w = b
            .ins()
            .icmp_imm(IntCC::UnsignedLessThan, disp_target, 0x7010_0000i64);
        let in_win_stub = b.ins().band(ge_w, lt_w);
        let ge_l = b.ins().icmp_imm(
            IntCC::UnsignedGreaterThanOrEqual,
            disp_target,
            0x7100_0000i64,
        );
        let lt_l = b
            .ins()
            .icmp_imm(IntCC::UnsignedLessThan, disp_target, 0x7110_0000i64);
        let in_lin_stub = b.ins().band(ge_l, lt_l);
        let is_stub = b.ins().bor(in_win_stub, in_lin_stub);
        let stub_blk = b.create_block();
        let bsearch_blk = b.create_block();
        b.ins().brif(is_stub, stub_blk, &[], bsearch_blk, &[]);

        b.switch_to_block(stub_blk);
        let sc = b
            .ins()
            .call(fn_dispatch_stub, &[vm_ptr, disp_target, disp_fault_pc]);
        let next_pc = b.inst_results(sc)[0];
        b.ins().jump(
            shared_dispatch_blk,
            &[BlockArg::Value(next_pc), BlockArg::Value(disp_fault_pc)],
        );

        b.switch_to_block(bsearch_blk);
        emit_pc_bsearch(
            &mut b,
            disp_target,
            &pc_dispatch_list,
            disp_fault_pc,
            fn_fault,
        );

        b.seal_all_blocks();
        b.finalize();
    }

    module
        .define_function(main_id, &mut ctx)
        .map_err(|e| format!("Cranelift define_function failed: {e}"))?;
    module.clear_context(&mut ctx);

    let product = module.finish();
    let object_bytes = product
        .emit()
        .map_err(|e| format!("Cranelift object emit failed: {e}"))?;

    let runtime_c = emit_runtime_c(program, &reg_map);
    Ok(CraneliftArtifact {
        object_bytes,
        runtime_c,
        target_triple: triple_str.to_string(),
        block_count: program.blocks.len(),
    })
}

fn emit_alu_flag(
    b: &mut FunctionBuilder<'_>,
    alu: &str,
    fname: &str,
    w: u8,
    l: ClValue,
    r: ClValue,
    res: ClValue,
) -> Result<ClValue, String> {
    let sign_bit = 1i64 << (w - 1);
    let cond = match fname {
        "zero" => b.ins().icmp_imm(IntCC::Equal, res, 0),
        "sign" => {
            let sb = b.ins().band_imm(res, sign_bit);
            b.ins().icmp_imm(IntCC::NotEqual, sb, 0)
        }
        "parity" => {
            let low8 = b.ins().band_imm(res, 0xff);
            let cnt = b.ins().popcnt(low8);
            let odd = b.ins().band_imm(cnt, 1);
            b.ins().icmp_imm(IntCC::Equal, odd, 0)
        }
        "carry" => {
            if w < 64 {
                let sum = b.ins().iadd(l, r);
                let c = b.ins().ushr_imm(sum, i64::from(w));
                b.ins().icmp_imm(IntCC::NotEqual, c, 0)
            } else {
                b.ins().icmp(IntCC::UnsignedLessThan, res, l)
            }
        }
        "borrow" => b.ins().icmp(IntCC::UnsignedLessThan, l, r),
        "overflow" => {
            if alu == "add" {
                let lr = b.ins().bxor(l, r);
                let nlr = b.ins().bnot(lr);
                let lres = b.ins().bxor(l, res);
                let both = b.ins().band(nlr, lres);
                let sb = b.ins().band_imm(both, sign_bit);
                b.ins().icmp_imm(IntCC::NotEqual, sb, 0)
            } else {
                let lr = b.ins().bxor(l, r);
                let lres = b.ins().bxor(l, res);
                let both = b.ins().band(lr, lres);
                let sb = b.ins().band_imm(both, sign_bit);
                b.ins().icmp_imm(IntCC::NotEqual, sb, 0)
            }
        }
        "aux" => {
            let x = b.ins().bxor(l, r);
            let y = b.ins().bxor(x, res);
            let a = b.ins().band_imm(y, 0x10);
            b.ins().icmp_imm(IntCC::NotEqual, a, 0)
        }
        _ => return Err(format!("unknown ALU flag {fname}")),
    };
    Ok(b.ins().uextend(types::I64, cond))
}

fn emit_pc_bsearch(
    b: &mut FunctionBuilder<'_>,
    target_pc: ClValue,
    targets: &[(u64, ClBlock)],
    fault_pc: ClValue,
    fn_fault: cranelift_codegen::ir::FuncRef,
) {
    if targets.is_empty() {
        let c125 = b.ins().iconst(types::I64, 125);
        let null = b.ins().iconst(types::I64, 0);
        b.ins().call(fn_fault, &[c125, fault_pc, null]);
        b.ins().return_(&[c125]);
        return;
    }
    if targets.len() <= 4 {
        for &(cand_pc, cand_blk) in targets {
            let eq = b.ins().icmp_imm(IntCC::Equal, target_pc, cand_pc as i64);
            let next_chk = b.create_block();
            b.ins().brif(eq, cand_blk, &[], next_chk, &[]);
            b.switch_to_block(next_chk);
        }
        let c125 = b.ins().iconst(types::I64, 125);
        let null = b.ins().iconst(types::I64, 0);
        b.ins().call(fn_fault, &[c125, fault_pc, null]);
        b.ins().return_(&[c125]);
        return;
    }
    let mid = targets.len() / 2;
    let (mid_pc, mid_blk) = targets[mid];
    let lt = b
        .ins()
        .icmp_imm(IntCC::UnsignedLessThan, target_pc, mid_pc as i64);
    let lo_blk = b.create_block();
    let ge_blk = b.create_block();
    b.ins().brif(lt, lo_blk, &[], ge_blk, &[]);

    b.switch_to_block(lo_blk);
    emit_pc_bsearch(b, target_pc, &targets[..mid], fault_pc, fn_fault);

    b.switch_to_block(ge_blk);
    let eq = b.ins().icmp_imm(IntCC::Equal, target_pc, mid_pc as i64);
    let hi_blk = b.create_block();
    b.ins().brif(eq, mid_blk, &[], hi_blk, &[]);

    b.switch_to_block(hi_blk);
    emit_pc_bsearch(b, target_pc, &targets[mid + 1..], fault_pc, fn_fault);
}

/// Extra link options for native bridges (Linux dynamic, Win32, SDL2 Android APK, Vulkan).
#[derive(Debug, Clone, Default)]
pub struct LinkOptions {
    /// Additional C source files compiled and linked alongside the generated runtime.
    pub extra_c_files: Vec<std::path::PathBuf>,
    /// Extra C include directories (`-I`).
    pub include_dirs: Vec<std::path::PathBuf>,
    /// Extra library search directories (`-L`).
    pub lib_dirs: Vec<std::path::PathBuf>,
    /// Extra libraries to link (`-l<name>`).
    pub extra_libs: Vec<String>,
    /// Extra C compiler flags (e.g. `-DCHIMERA_BUILD_SHARED`).
    pub extra_cflags: Vec<String>,
    /// Emit a shared library (`-shared -fPIC`) exporting `canopus_guest_run` instead of an executable.
    pub shared_lib: bool,
}

/// Link a `CraneliftArtifact` into a runnable native AArch64 executable
/// (static Linux musl ELF or 16 KiB page-aligned Android ARM64 PIE).
pub fn link_aarch64_binary(
    artifact: &CraneliftArtifact,
    out_path: &Path,
    compiler: &str,
    android: bool,
) -> Result<(), String> {
    link_aarch64_binary_with_opts(
        artifact,
        out_path,
        compiler,
        android,
        &LinkOptions::default(),
    )
}

/// Link a `CraneliftArtifact` with optional native bridge sources, libraries, or `-shared` output.
pub fn link_aarch64_binary_with_opts(
    artifact: &CraneliftArtifact,
    out_path: &Path,
    compiler: &str,
    android: bool,
    opts: &LinkOptions,
) -> Result<(), String> {
    let guest_o = out_path.with_extension("cranelift.o");
    let rt_c = out_path.with_extension("chimera_rt.c");
    fs::write(&guest_o, &artifact.object_bytes).map_err(|e| format!("write guest object: {e}"))?;
    fs::write(&rt_c, &artifact.runtime_c).map_err(|e| format!("write runtime C: {e}"))?;

    let is_zig = Path::new(compiler).file_name().is_some_and(|n| n == "zig");
    let mut cmd = Command::new(compiler);
    if is_zig {
        cmd.args(["cc", "-target", "aarch64-linux-musl", "-O2"]);
        if opts.shared_lib {
            cmd.args(["-shared", "-fPIC", "-DCHIMERA_BUILD_SHARED"]);
        } else if opts.extra_libs.is_empty() {
            cmd.args(["-static", "-Wl,--build-id=none"]);
        } else {
            cmd.args(["-Wl,--build-id=none"]);
        }
    } else if android {
        cmd.args([
            "-O2",
            "-Wl,-z,noexecstack",
            "-Wl,-z,max-page-size=16384",
            "-Wl,--build-id=none",
        ]);
        if opts.shared_lib {
            cmd.args(["-shared", "-fPIC", "-DCHIMERA_BUILD_SHARED"]);
        } else {
            cmd.arg("-pie");
        }
        cmd.arg("-lm");
    } else {
        cmd.args(["-O2", "-Wl,--build-id=none"]);
        if opts.shared_lib {
            cmd.args(["-shared", "-fPIC", "-DCHIMERA_BUILD_SHARED"]);
        } else if opts.extra_libs.is_empty() {
            cmd.arg("-static");
        }
        cmd.arg("-lm");
    }
    let inc_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("include");
    cmd.arg("-I").arg(inc_dir);
    for d in &opts.include_dirs {
        cmd.arg("-I").arg(d);
    }
    for f in &opts.extra_cflags {
        cmd.arg(f);
    }
    cmd.arg(&rt_c);
    for cfile in &opts.extra_c_files {
        cmd.arg(cfile);
    }
    cmd.arg(&guest_o);
    for ld in &opts.lib_dirs {
        cmd.arg("-L").arg(ld);
    }
    for lib in &opts.extra_libs {
        cmd.arg(format!("-l{lib}"));
    }
    cmd.arg("-o").arg(out_path);
    let out = cmd
        .output()
        .map_err(|e| format!("invoke linker {compiler}: {e}"))?;
    let _ = fs::remove_file(&guest_o);
    let _ = fs::remove_file(&rt_c);
    if !out.status.success() {
        return Err(format!(
            "Cranelift AArch64 link failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}
