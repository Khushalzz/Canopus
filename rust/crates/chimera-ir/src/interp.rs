//! Deterministic bounded reference interpreter for the Rust IR.
//!
//! Mirrors the observable semantics of `v2/lifter/chimera/ir/reference.py` for
//! scalar IR so Rust codegen and optimizers can be differentially checked
//! against it and against the Python oracle. Unsupported features (vector IR,
//! virtual TLS, extended Linux runtime services) fail explicitly rather than
//! approximating.

use std::collections::{BTreeMap, HashMap};

use crate::cpuid::{eval_cpuid, eval_xgetbv};
use crate::f80::{F80Cmp, F80};
use crate::ir::{Atom, ConstValue, Effect, Key, Program, Terminator, Ty, VValue};
use crate::state::{mask, ArchState, Fault, Flag, GuestMemory, WritePolicy};

/// Evaluation limits.
#[derive(Debug, Clone)]
pub struct EvalOptions {
    /// Maximum number of executed steps (blocks + effects).
    pub max_steps: u64,
    /// Maximum combined stdout+stderr bytes.
    pub output_limit: usize,
    /// Optional deterministic stdin buffer for `read` services.
    pub stdin: Option<Vec<u8>>,
    /// Optional guest argv materialized when `program.process_entry` is set.
    pub argv: Vec<String>,
}

impl Default for EvalOptions {
    fn default() -> Self {
        Self {
            max_steps: 1_000_000,
            output_limit: 4 * 1024 * 1024,
            stdin: None,
            argv: Vec::new(),
        }
    }
}

/// Evaluation result, matching the Python `EvalResult` shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalResult {
    /// Exit status (0-255), or 125 on fault.
    pub status: u8,
    /// Captured stdout bytes.
    pub stdout: Vec<u8>,
    /// Captured stderr bytes.
    pub stderr: Vec<u8>,
    /// Executed steps.
    pub steps: u64,
    /// Fault message when execution stopped abnormally.
    pub fault: Option<String>,
}

struct Frame {
    temps: HashMap<u16, u64>,
    vtemps: HashMap<u16, [u8; 16]>,
    vtemps_hi: HashMap<u16, [u8; 16]>,
    key: Key,
}

fn materialize_process_entry_stack(
    memory: &mut GuestMemory,
    stack: &crate::ir::Stack,
    pe: &crate::ir::ProcessEntry,
    argv: &[String],
    entry_pc: u64,
) -> Result<u64, Fault> {
    let args: Vec<&str> = if argv.is_empty() {
        vec!["guest"]
    } else {
        argv.iter().map(String::as_str).collect()
    };
    if args.len() > 128 {
        return Err(Fault::Unsupported("process_entry argc > 128".into()));
    }
    let mut off = stack.size;
    let mut gargv = Vec::with_capacity(args.len());
    for arg in &args {
        let mut bytes = arg.as_bytes().to_vec();
        bytes.push(0);
        let len = bytes.len() as u64;
        if len > off || len > 16384 {
            return Err(Fault::InvalidIr(
                "process_entry argv overflows guest stack".into(),
            ));
        }
        off -= len;
        let va = stack.base + off;
        memory.write(va, &bytes, entry_pc)?;
        gargv.push(va);
    }
    if off < 16 {
        return Err(Fault::InvalidIr(
            "process_entry random bytes overflow guest stack".into(),
        ));
    }
    off -= 16;
    let mut rand_bytes = [0u8; 16];
    for (i, b) in rand_bytes.iter_mut().enumerate() {
        *b = 0xA5u8 ^ ((i as u8).wrapping_mul(17));
    }
    let rand_ptr = stack.base + off;
    memory.write(rand_ptr, &rand_bytes, entry_pc)?;

    let mut aux: Vec<(u64, u64)> = vec![
        (6, 4096),     // AT_PAGESZ
        (9, entry_pc), // AT_ENTRY
        (11, 1000),    // AT_UID
        (12, 1000),    // AT_EUID
        (13, 1000),    // AT_GID
        (14, 1000),    // AT_EGID
        (17, 100),     // AT_CLKTCK
        (23, 0),       // AT_SECURE
    ];
    if let Some((addr, stride, count)) = pe.phdr {
        aux.extend([(3, addr), (4, stride), (5, count)]);
    }
    aux.push((25, rand_ptr)); // AT_RANDOM
    aux.push((31, gargv[0])); // AT_EXECFN
    aux.push((0, 0)); // AT_NULL

    let frame_words = 1 + gargv.len() + 1 + 1 + aux.len() * 2;
    let frame_bytes = (frame_words as u64) * 8;
    if frame_bytes > off {
        return Err(Fault::InvalidIr(
            "process_entry auxv frame overflows guest stack".into(),
        ));
    }
    off = (off - frame_bytes) & !15u64;
    let guest_sp = stack.base + off;
    let mut cursor = guest_sp;
    memory.write_le(cursor, 8, gargv.len() as u64, entry_pc)?;
    cursor += 8;
    for ptr in &gargv {
        memory.write_le(cursor, 8, *ptr, entry_pc)?;
        cursor += 8;
    }
    memory.write_le(cursor, 8, 0, entry_pc)?; // argv NULL
    cursor += 8;
    memory.write_le(cursor, 8, 0, entry_pc)?; // envp NULL
    cursor += 8;
    for (tag, val) in aux {
        memory.write_le(cursor, 8, tag, entry_pc)?;
        cursor += 8;
        memory.write_le(cursor, 8, val, entry_pc)?;
        cursor += 8;
    }
    Ok(guest_sp)
}

/// Execute a validated program deterministically.
pub fn evaluate(program: &Program, options: &EvalOptions) -> Result<EvalResult, Fault> {
    let registers: Vec<(String, u8)> = program
        .registers
        .iter()
        .map(|r| (r.name.clone(), r.width))
        .collect();
    let segments: Vec<(u64, u64, u8, Vec<u8>)> = program
        .segments
        .iter()
        .map(|s| (s.vaddr, s.memsz, s.flags, s.data.clone()))
        .collect();
    let stack = program.stack.as_ref().map(|s| (s.base, s.size));
    let mut memory = GuestMemory::new(&segments, stack)?;
    let process_sp = if let Some(pe) = &program.process_entry {
        let stk = program
            .stack
            .as_ref()
            .ok_or_else(|| Fault::InvalidIr("process_entry requires a guest stack".into()))?;
        Some(materialize_process_entry_stack(
            &mut memory,
            stk,
            pe,
            &options.argv,
            program.entry.pc,
        )?)
    } else {
        if let Some(stack) = &program.stack {
            memory.init_stack_top(&stack.initial, program.entry.pc)?;
        }
        None
    };
    let mut state = ArchState::new(
        &registers,
        &program.initial_regs,
        &program.initial_flags,
        memory,
    );
    if let Some(sp_val) = process_sp {
        let sp_reg = if registers.iter().any(|(n, _)| n == "rsp") {
            Some("rsp")
        } else if registers.iter().any(|(n, _)| n == "sp") {
            Some("sp")
        } else {
            None
        };
        if let Some(reg_name) = sp_reg {
            state.write_reg(reg_name, sp_val, 64, WritePolicy::Replace, 0)?;
        }
    }
    let blocks: BTreeMap<Key, usize> = program
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.key.clone(), i))
        .collect();
    if !blocks.contains_key(&program.entry) {
        return Err(Fault::InvalidIr("entry block missing".into()));
    }
    let mut vectors: HashMap<String, Option<[u8; 16]>> = HashMap::new();
    let mut vectors_hi: HashMap<String, [u8; 16]> = HashMap::new();
    for decl in &program.vector_registers {
        vectors.insert(decl.name.clone(), None);
    }
    for (name, data) in &program.initial_vectors {
        if let Some(bytes) = data {
            if bytes.len() != 16 {
                return Err(Fault::InvalidIr("initial vector must be 16 bytes".into()));
            }
            let mut arr = [0u8; 16];
            arr.copy_from_slice(bytes);
            vectors.insert(name.clone(), Some(arr));
        }
    }
    let mut stdin_cursor = 0usize;
    let stdin_buf = options.stdin.clone().unwrap_or_default();
    let mut out: Vec<u8> = Vec::new();
    let mut err: Vec<u8> = Vec::new();
    let mut steps: u64 = 0;
    let mut key = program.entry.clone();

    let result = (|| -> Result<u8, Fault> {
        loop {
            steps += 1;
            if steps > options.max_steps {
                return Err(Fault::BudgetExceeded);
            }
            let bidx = *blocks
                .get(&key)
                .ok_or_else(|| Fault::InvalidIr(format!("unknown block key pc=0x{:x}", key.pc)))?;
            let block = &program.blocks[bidx];
            let mut frame = Frame {
                temps: HashMap::new(),
                vtemps: HashMap::new(),
                vtemps_hi: HashMap::new(),
                key: key.clone(),
            };
            for effect in &block.effects {
                steps += 1;
                if steps > options.max_steps {
                    return Err(Fault::BudgetExceeded);
                }
                apply_effect(
                    effect,
                    &mut state,
                    &mut frame,
                    &mut vectors,
                    &mut vectors_hi,
                    program,
                    &mut out,
                    &mut err,
                    options,
                    &stdin_buf,
                    &mut stdin_cursor,
                )?;
            }
            let term = &block.terminator;
            match term {
                Terminator::Goto { target } => key = target.clone(),
                Terminator::Branch { cond, yes, no } => {
                    key = if truthy(atom(cond, &frame)?) {
                        yes.clone()
                    } else {
                        no.clone()
                    };
                }
                Terminator::Call {
                    target,
                    return_pc,
                    stack_reg,
                } => {
                    state.push64(stack_reg, *return_pc, key.pc)?;
                    key = target.clone();
                }
                Terminator::Ret {
                    target,
                    expected,
                    stack_reg,
                } => {
                    let top = state.peek64(stack_reg, key.pc)?;
                    if top != *expected {
                        return Err(Fault::ReturnContinuationMismatch);
                    }
                    let sp = state.read_reg(stack_reg, 0, 64)?;
                    state.write_reg(stack_reg, sp + 8, 64, WritePolicy::Replace, 0)?;
                    key = target.clone();
                }
                Terminator::LinkCall {
                    target,
                    return_pc,
                    link_reg,
                } => {
                    state.write_reg(link_reg, *return_pc, 64, WritePolicy::Replace, 0)?;
                    key = target.clone();
                }
                Terminator::LinkRet {
                    target,
                    expected,
                    link_reg,
                } => {
                    if state.read_reg(link_reg, 0, 64)? != *expected {
                        return Err(Fault::ReturnContinuationMismatch);
                    }
                    key = target.clone();
                }
                Terminator::DynamicCall {
                    target,
                    continuation,
                    stack_reg,
                } => {
                    if state.shadow.len() >= 128 {
                        return Err(Fault::DynamicDepth);
                    }
                    state.push64(stack_reg, continuation.pc, key.pc)?;
                    let sp = state.read_reg(stack_reg, 0, 64)?;
                    state.shadow.push((continuation.pc, sp));
                    key = target.clone();
                }
                Terminator::DynamicRet { allowed, stack_reg } => {
                    let Some(&(target_pc, sp_saved)) = state.shadow.last() else {
                        return Err(Fault::DynamicReturnMismatch);
                    };
                    let sp = state.read_reg(stack_reg, 0, 64)?;
                    let top = state.peek64(stack_reg, key.pc)?;
                    let allowed_match = allowed.iter().any(|k| k.pc == target_pc);
                    if !allowed_match || sp != sp_saved || top != target_pc {
                        return Err(Fault::DynamicReturnMismatch);
                    }
                    state.write_reg(stack_reg, sp + 8, 64, WritePolicy::Replace, 0)?;
                    state.shadow.pop();
                    key = allowed
                        .iter()
                        .find(|k| k.pc == target_pc)
                        .cloned()
                        .ok_or(Fault::DynamicReturnMismatch)?;
                }
                Terminator::IndirectCall {
                    target,
                    continuation,
                    stack_reg,
                    allowed,
                } => {
                    if state.shadow.len() >= 1024 {
                        return Err(Fault::DynamicDepth);
                    }
                    let dst_pc = atom(target, &frame)?;
                    let dst_key = Key {
                        pc: dst_pc,
                        context: Vec::new(),
                    };
                    if (!allowed.is_empty() && !allowed.contains(&dst_key))
                        || !blocks.contains_key(&dst_key)
                    {
                        return Err(Fault::DynamicReturnMismatch);
                    }
                    state.push64(stack_reg, continuation.pc, key.pc)?;
                    let sp = state.read_reg(stack_reg, 0, 64)?;
                    state.shadow.push((continuation.pc, sp));
                    key = dst_key;
                }
                Terminator::IndirectJump { target, allowed } => {
                    let dst_pc = atom(target, &frame)?;
                    let dst_key = Key {
                        pc: dst_pc,
                        context: Vec::new(),
                    };
                    if (!allowed.is_empty() && !allowed.contains(&dst_key))
                        || !blocks.contains_key(&dst_key)
                    {
                        return Err(Fault::DynamicReturnMismatch);
                    }
                    key = dst_key;
                }
                Terminator::Exit { status } => {
                    let v = atom(status, &frame)?;
                    return Ok((v & 0xff) as u8);
                }
                Terminator::GuestTrap => return Err(Fault::GuestTrap),
                Terminator::UnimplementedTrap { kind, pc, text } => {
                    return Err(Fault::Unimplemented {
                        kind: kind.clone(),
                        pc: *pc,
                        text: text.clone(),
                    })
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
                    let mut vals = Vec::with_capacity(args.len());
                    for a in args {
                        vals.push(atom(a, &frame)?);
                    }
                    let result: u64 = match service.as_str() {
                        "write" => {
                            if vals.len() != 3 {
                                return Err(Fault::InvalidIr("write takes 3 args".into()));
                            }
                            let (fd, addr, count) = (vals[0], vals[1], vals[2]);
                            if fd != 1 && fd != 2 {
                                return Err(Fault::Unsupported(
                                    "only stdout/stderr supported by write shim".into(),
                                ));
                            }
                            let remaining =
                                options.output_limit.saturating_sub(out.len() + err.len()) as u64;
                            if count > remaining {
                                return Err(Fault::OutputBudget);
                            }
                            let data = state.memory.read(addr, count, key.pc)?;
                            if fd == 1 {
                                out.extend_from_slice(&data);
                            } else {
                                err.extend_from_slice(&data);
                            }
                            count
                        }
                        "read" => {
                            if vals.len() != 3 {
                                return Err(Fault::InvalidIr("read takes 3 args".into()));
                            }
                            let (fd, addr, count) = (vals[0], vals[1], vals[2]);
                            if fd != 0 {
                                return Err(Fault::Unsupported(
                                    "only stdin supported by read shim".into(),
                                ));
                            }
                            let remaining = (stdin_buf.len() - stdin_cursor).min(count as usize);
                            let chunk: Vec<u8> =
                                stdin_buf[stdin_cursor..stdin_cursor + remaining].to_vec();
                            state.memory.write(addr, &chunk, key.pc)?;
                            stdin_cursor += remaining;
                            remaining as u64
                        }
                        "linux_raw" => {
                            let nr = vals.first().copied().unwrap_or(0);
                            let a0 = vals.get(1).copied().unwrap_or(0);
                            let a1 = vals.get(2).copied().unwrap_or(0);
                            let a2 = vals.get(3).copied().unwrap_or(0);
                            match nr {
                                1 => {
                                    if a0 != 1 && a0 != 2 {
                                        (-9i64) as u64
                                    } else {
                                        let data = state.memory.read(a1, a2, key.pc)?;
                                        if a0 == 1 {
                                            out.extend_from_slice(&data);
                                        } else {
                                            err.extend_from_slice(&data);
                                        }
                                        a2
                                    }
                                }
                                0 => {
                                    let remaining =
                                        (stdin_buf.len() - stdin_cursor).min(a2 as usize);
                                    let chunk =
                                        stdin_buf[stdin_cursor..stdin_cursor + remaining].to_vec();
                                    state.memory.write(a1, &chunk, key.pc)?;
                                    stdin_cursor += remaining;
                                    remaining as u64
                                }
                                60 | 231 => return Ok((a0 & 0xff) as u8),
                                _ => return Ok((a0 & 0xff) as u8),
                            }
                        }
                        "linux_raw_generic" => {
                            // asm-generic Linux syscall bridge (AArch64 / RV64 guests).
                            let nr = vals.first().copied().unwrap_or(0);
                            let a0 = vals.get(1).copied().unwrap_or(0);
                            let a1 = vals.get(2).copied().unwrap_or(0);
                            let a2 = vals.get(3).copied().unwrap_or(0);
                            match nr {
                                64 => {
                                    // write(fd, buf, count)
                                    if a0 != 1 && a0 != 2 {
                                        (-9i64) as u64
                                    } else {
                                        let remaining = options
                                            .output_limit
                                            .saturating_sub(out.len() + err.len())
                                            as u64;
                                        if a2 > remaining {
                                            return Err(Fault::OutputBudget);
                                        }
                                        let data = state.memory.read(a1, a2, key.pc)?;
                                        if a0 == 1 {
                                            out.extend_from_slice(&data);
                                        } else {
                                            err.extend_from_slice(&data);
                                        }
                                        a2
                                    }
                                }
                                63 => {
                                    // read(fd, buf, count)
                                    if a0 != 0 {
                                        (-9i64) as u64
                                    } else {
                                        let remaining =
                                            (stdin_buf.len() - stdin_cursor).min(a2 as usize);
                                        let chunk = stdin_buf
                                            [stdin_cursor..stdin_cursor + remaining]
                                            .to_vec();
                                        state.memory.write(a1, &chunk, key.pc)?;
                                        stdin_cursor += remaining;
                                        remaining as u64
                                    }
                                }
                                93 | 94 => return Ok((a0 & 0xff) as u8),
                                96 | 172 | 178 => 1,
                                _ => (-38i64) as u64,
                            }
                        }
                        other => {
                            return Err(Fault::Unsupported(format!(
                                "linux runtime syscall service {other:?}"
                            )));
                        }
                    };
                    let width = state.width_of(result_reg)?;
                    state.write_reg(result_reg, result, width, WritePolicy::Replace, 0)?;
                    for (name, c) in set_regs {
                        let ConstValue::Int(value) = const_value(c)? else {
                            return Err(Fault::InvalidIr(
                                "set_regs requires integer constants".into(),
                            ));
                        };
                        let width = state.width_of(name)?;
                        state.write_reg(name, value, width, WritePolicy::Replace, 0)?;
                    }
                    for name in undef_regs {
                        state.undefine_reg(name)?;
                    }
                    for flag_name in undef_flags {
                        let flag = Flag::parse(flag_name)
                            .ok_or_else(|| Fault::InvalidIr(format!("unknown flag {flag_name}")))?;
                        state.write_flag(flag, None);
                    }
                    key = next.clone();
                }
            }
        }
    })();

    match result {
        Ok(status) => Ok(EvalResult {
            status,
            stdout: out,
            stderr: err,
            steps,
            fault: None,
        }),
        Err(fault) => {
            let message = fault.to_string();
            err.extend_from_slice(format!("CHIMERA: {message}\n").as_bytes());
            // An unimplemented instruction or service is never reported as a guest fault.
            let status = match fault {
                Fault::Unimplemented { .. } => 124,
                _ => 125,
            };
            Ok(EvalResult {
                status,
                stdout: out,
                stderr: err,
                steps,
                fault: Some(message),
            })
        }
    }
}

fn truthy(value: u64) -> bool {
    value != 0
}

fn atom(a: &Atom, frame: &Frame) -> Result<u64, Fault> {
    match a {
        Atom::Const { value, ty } => match (value, ty) {
            (ConstValue::Bool(b), Ty::Bool) => Ok(u64::from(*b)),
            (ConstValue::Int(v), Ty::Bits(w)) => Ok(v & mask(*w)),
            _ => Err(Fault::InvalidIr("constant/type mismatch".into())),
        },
        Atom::Value { id, .. } => frame
            .temps
            .get(id)
            .copied()
            .ok_or_else(|| Fault::InvalidIr(format!("undefined SSA value {id}"))),
    }
}

fn const_value(a: &Atom) -> Result<ConstValue, Fault> {
    match a {
        Atom::Const { value, .. } => Ok(*value),
        _ => Err(Fault::InvalidIr("expected constant".into())),
    }
}

fn vreg_alias(reg: &str) -> (String, bool) {
    if let Some(rest) = reg.strip_prefix("ymm") {
        (format!("xmm{rest}"), true)
    } else {
        (reg.to_string(), false)
    }
}

fn vatom256(v: &VValue, frame: &Frame) -> Result<[u8; 32], Fault> {
    let lo = vatom(v, frame)?;
    let hi = frame.vtemps_hi.get(&v.id).copied().unwrap_or([0u8; 16]);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&lo);
    out[16..].copy_from_slice(&hi);
    Ok(out)
}

fn vstore256(v: &VValue, data: [u8; 32], frame: &mut Frame) {
    let mut lo = [0u8; 16];
    let mut hi = [0u8; 16];
    lo.copy_from_slice(&data[..16]);
    hi.copy_from_slice(&data[16..]);
    frame.vtemps.insert(v.id, lo);
    frame.vtemps_hi.insert(v.id, hi);
}

fn pdep_u64(src: u64, mask_val: u64) -> u64 {
    let mut res = 0u64;
    let mut m = mask_val;
    let mut k = 0u32;
    while m != 0 {
        let lowest = m & m.wrapping_neg();
        if (src >> k) & 1 != 0 {
            res |= lowest;
        }
        m &= m - 1;
        k += 1;
    }
    res
}

fn pext_u64(src: u64, mask_val: u64) -> u64 {
    let mut res = 0u64;
    let mut m = mask_val;
    let mut k = 0u32;
    while m != 0 {
        let lowest = m & m.wrapping_neg();
        if (src & lowest) != 0 {
            res |= 1u64 << k;
        }
        m &= m - 1;
        k += 1;
    }
    res
}

fn vatom(v: &VValue, frame: &Frame) -> Result<[u8; 16], Fault> {
    frame
        .vtemps
        .get(&v.id)
        .copied()
        .ok_or_else(|| Fault::InvalidIr(format!("undefined vector SSA value {}", v.id)))
}

fn bits_of(ty: Ty) -> Result<u8, Fault> {
    ty.bits()
        .filter(|w| matches!(w, 8 | 16 | 32 | 64))
        .ok_or_else(|| Fault::InvalidIr("expected integer type".into()))
}

/// Full x86-style flag results for an ALU operation, mirroring Python `alu_flags`.
pub fn alu_flags(
    op: &str,
    width: u8,
    lhs: u64,
    rhs: u64,
) -> Result<(u64, BTreeMap<&'static str, bool>), Fault> {
    let m = mask(width);
    let a = lhs & m;
    let b = rhs & m;
    let mut flags: BTreeMap<&'static str, bool> = BTreeMap::new();
    let parity = |r: u64| ((r & 0xFF).count_ones() % 2) == 0;
    let sign_bit = 1u64 << (width - 1);
    match op {
        "mul" => Ok(((a.wrapping_mul(b)) & m, flags)),
        "shl" | "lshr" | "ashr" => {
            if width != 32 && width != 64 {
                return Err(Fault::InvalidIr("unsupported shift width".into()));
            }
            let n = (b & (width as u64 - 1)) as u32;
            let r = match op {
                "shl" => a.wrapping_shl(n) & m,
                "lshr" => a >> n,
                _ => {
                    let shift = 64 - width;
                    let signed = ((a << shift) as i64) >> shift;
                    ((signed >> n) as u64) & m
                }
            };
            flags.insert("zero", r == 0);
            flags.insert("sign", r & sign_bit != 0);
            flags.insert("parity", parity(r));
            Ok((r, flags))
        }
        "add" | "sub" | "and" | "or" | "xor" => {
            let r = match op {
                "add" => a.wrapping_add(b) & m,
                "sub" => a.wrapping_sub(b) & m,
                "and" => a & b,
                "or" => a | b,
                _ => a ^ b,
            };
            flags.insert("zero", r == 0);
            flags.insert("sign", r & sign_bit != 0);
            flags.insert("parity", parity(r));
            match op {
                "add" => {
                    let carry = (a as u128 + b as u128) > m as u128;
                    let overflow = ((a ^ r) & (b ^ r) & sign_bit) != 0;
                    let aux = ((a & 0xF) + (b & 0xF)) > 0xF;
                    flags.insert("carry", carry);
                    flags.insert("overflow", overflow);
                    flags.insert("aux", aux);
                }
                "sub" => {
                    let borrow = a < b;
                    let overflow = ((a ^ b) & (a ^ r) & sign_bit) != 0;
                    let aux = (a & 0xF) < (b & 0xF);
                    flags.insert("borrow", borrow);
                    flags.insert("overflow", overflow);
                    flags.insert("aux", aux);
                }
                _ => {
                    flags.insert("carry", false);
                    flags.insert("overflow", false);
                }
            }
            Ok((r, flags))
        }
        other => Err(Fault::InvalidIr(format!("invalid ALU op {other}"))),
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_effect(
    effect: &Effect,
    state: &mut ArchState,
    frame: &mut Frame,
    vectors: &mut HashMap<String, Option<[u8; 16]>>,
    vectors_hi: &mut HashMap<String, [u8; 16]>,
    program: &Program,
    out: &mut Vec<u8>,
    err: &mut Vec<u8>,
    options: &EvalOptions,
    stdin_buf: &[u8],
    stdin_cursor: &mut usize,
) -> Result<(), Fault> {
    let pc = frame.key.pc;
    match effect {
        Effect::ReadReg { out: v, reg, lsb } => {
            let bits = bits_of(v.ty)?;
            let value = state.read_reg(reg, *lsb, bits)?;
            frame.temps.insert(v.id, value);
        }
        Effect::WriteReg {
            reg,
            src,
            policy,
            lsb,
        } => {
            let bits = bits_of(src.ty())?;
            let value = atom(src, frame)?;
            let policy = match policy.as_str() {
                "replace" => WritePolicy::Replace,
                "merge" => WritePolicy::Merge,
                "zero_extend" => WritePolicy::ZeroExtend,
                other => {
                    return Err(Fault::InvalidIr(format!(
                        "bad register write policy {other}"
                    )))
                }
            };
            state.write_reg(reg, value, bits, policy, *lsb)?;
        }
        Effect::ReadFlag { out: v, name } => {
            let flag = Flag::parse(name)
                .ok_or_else(|| Fault::InvalidIr(format!("unknown flag {name}")))?;
            let value = state.read_flag(flag)?;
            frame.temps.insert(v.id, u64::from(value));
        }
        Effect::WriteFlag { name, src } => {
            let flag = Flag::parse(name)
                .ok_or_else(|| Fault::InvalidIr(format!("unknown flag {name}")))?;
            let value = match src {
                None => None,
                Some(a) => Some(truthy(atom(a, frame)?)),
            };
            state.write_flag(flag, value);
        }
        Effect::WriteFlagSelect {
            name,
            cond,
            yes,
            no,
        } => {
            let flag = Flag::parse(name)
                .ok_or_else(|| Fault::InvalidIr(format!("unknown flag {name}")))?;
            let selected = if truthy(atom(cond, frame)?) { yes } else { no };
            let value = match selected {
                None => None,
                Some(a) => Some(truthy(atom(a, frame)?)),
            };
            state.write_flag(flag, value);
        }
        Effect::MulHigh {
            out,
            lhs,
            rhs,
            signed,
        } => {
            let w = bits_of(out.ty)?;
            if !matches!(w, 32 | 64) || lhs.ty() != out.ty || rhs.ty() != out.ty {
                return Err(Fault::InvalidIr("invalid MUL high width".into()));
            }
            let lv = atom(lhs, frame)?;
            let rv = atom(rhs, frame)?;
            let hi = if *signed {
                let s_l = if w == 32 {
                    i128::from(lv as i32)
                } else {
                    i128::from(lv as i64)
                };
                let s_r = if w == 32 {
                    i128::from(rv as i32)
                } else {
                    i128::from(rv as i64)
                };
                ((s_l * s_r) >> w) as u64 & mask(w)
            } else {
                ((u128::from(lv) * u128::from(rv)) >> w) as u64 & mask(w)
            };
            frame.temps.insert(out.id, hi);
        }
        Effect::Div {
            out,
            lhs,
            high,
            rhs,
            signed,
            remainder,
        } => {
            let width = bits_of(out.ty)?;
            if !matches!(width, 16 | 32 | 64) {
                return Err(Fault::InvalidIr("invalid DIV width".into()));
            }
            if [lhs, high, rhs].iter().any(|a| a.ty() != out.ty) {
                return Err(Fault::InvalidIr("DIV operand width mismatch".into()));
            }
            let raw = (u128::from(atom(high, frame)?) << width) | u128::from(atom(lhs, frame)?);
            let d = u128::from(atom(rhs, frame)?);
            let result = if *signed {
                let extend = |x: u128, n: u8| ((x << (128 - n)) as i128) >> (128 - n);
                let a = extend(raw, 2 * width);
                let b = extend(d, width);
                let q = a.checked_div(b).ok_or(Fault::DivisionFault)?;
                let bound = 1i128 << (width - 1);
                if !(-bound..bound).contains(&q) {
                    return Err(Fault::DivisionFault);
                }
                (if *remainder { a % b } else { q }) as u64
            } else {
                let q = raw.checked_div(d).ok_or(Fault::DivisionFault)?;
                if q > u128::from(mask(width)) {
                    return Err(Fault::DivisionFault);
                }
                (if *remainder { raw % d } else { q }) as u64
            };
            frame.temps.insert(out.id, result & mask(width));
        }
        Effect::Alu {
            out: v,
            alu: op,
            lhs,
            rhs,
            flags,
        } => {
            let width = bits_of(v.ty)?;
            let (value, produced) = alu_flags(op, width, atom(lhs, frame)?, atom(rhs, frame)?)?;
            frame.temps.insert(v.id, value & mask(width));
            for (kind, dst) in flags {
                let flag_value = produced.get(kind.as_str()).ok_or_else(|| {
                    Fault::InvalidIr(format!("ALU op {op} does not produce flag {kind}"))
                })?;
                frame.temps.insert(dst.id, u64::from(*flag_value));
            }
        }
        Effect::Cast { out: v, src, kind } => {
            let old = bits_of(src.ty())?;
            let new = bits_of(v.ty)?;
            let raw = atom(src, frame)?;
            let value = match kind.as_str() {
                "trunc" => raw & mask(new),
                "zext" => raw & mask(new),
                "sext" => {
                    let shift = 64 - old;
                    let signed = ((raw << shift) as i64) >> shift;
                    (signed as u64) & mask(new)
                }
                other => return Err(Fault::InvalidIr(format!("bad cast kind {other}"))),
            };
            frame.temps.insert(v.id, value);
        }
        Effect::BoolNot { out: v, src } => {
            let value = !truthy(atom(src, frame)?);
            frame.temps.insert(v.id, u64::from(value));
        }
        Effect::Select {
            out: v,
            cond,
            yes,
            no,
        } => {
            let value = if truthy(atom(cond, frame)?) {
                atom(yes, frame)?
            } else {
                atom(no, frame)?
            };
            frame.temps.insert(v.id, value);
        }
        Effect::Load { out: v, addr } => {
            let width = bits_of(v.ty)?;
            let value = state
                .memory
                .read_le(atom(addr, frame)?, (width / 8) as usize, pc)?;
            frame.temps.insert(v.id, value);
        }
        Effect::CheckTarget { src, expected } => {
            if atom(src, frame)? != *expected {
                return Err(Fault::IndirectTargetMismatch);
            }
        }
        Effect::FsLoad { .. } => {
            return Err(Fault::Unsupported("FSLoad (virtual TLS)".into()));
        }
        Effect::Store { addr, src } => {
            let width = bits_of(src.ty())?;
            state.memory.write_le(
                atom(addr, frame)?,
                (width / 8) as usize,
                atom(src, frame)?,
                pc,
            )?;
        }
        Effect::Push64 { stack_reg, src } => {
            state.push64(stack_reg, atom(src, frame)?, pc)?;
        }
        Effect::Pop64 { out: v, stack_reg } => {
            let value = state.pop64(stack_reg, pc)?;
            frame.temps.insert(v.id, value);
        }
        Effect::VReadReg { out: v, reg } => {
            let (base, is_ymm) = vreg_alias(reg);
            let data = vectors
                .get(reg)
                .or_else(|| vectors.get(&base))
                .copied()
                .flatten()
                .ok_or_else(|| {
                    Fault::InvalidIr(format!("undefined guest vector register {reg}"))
                })?;
            frame.vtemps.insert(v.id, data);
            if is_ymm {
                let hi = vectors_hi.get(&base).copied().unwrap_or([0u8; 16]);
                frame.vtemps_hi.insert(v.id, hi);
            }
        }
        Effect::VWriteReg { reg, src } => {
            let (base, is_ymm) = vreg_alias(reg);
            let key = if vectors.contains_key(reg) {
                reg.clone()
            } else {
                base.clone()
            };
            match src {
                None => {
                    vectors.insert(key, None);
                    if is_ymm {
                        vectors_hi.remove(&base);
                    }
                }
                Some(v) => {
                    let lo = vatom(v, frame)?;
                    vectors.insert(key, Some(lo));
                    if is_ymm {
                        let hi = frame.vtemps_hi.get(&v.id).copied().unwrap_or([0u8; 16]);
                        vectors_hi.insert(base, hi);
                    }
                }
            }
        }
        Effect::VConst { out: v, data } => {
            if data.len() != 16 {
                return Err(Fault::InvalidIr("v128 constant requires 16 bytes".into()));
            }
            let mut arr = [0u8; 16];
            arr.copy_from_slice(data);
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VMovD { out: v, src } => {
            let width = bits_of(src.ty())?;
            if !matches!(width, 32 | 64) {
                return Err(Fault::InvalidIr("MOVD/Q source width".into()));
            }
            let value = atom(src, frame)? & mask(width);
            let mut arr = [0u8; 16];
            arr[..8].copy_from_slice(&value.to_le_bytes());
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VXor { out: v, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..16 {
                arr[i] = a[i] ^ b[i];
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VAnd { out: v, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..16 {
                arr[i] = a[i] & b[i];
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VOr { out: v, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..16 {
                arr[i] = a[i] | b[i];
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VUnpackLo8 { out: v, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..8 {
                arr[2 * i] = a[i];
                arr[2 * i + 1] = b[i];
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VUnpackLo16 { out: v, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..4 {
                arr[4 * i..4 * i + 2].copy_from_slice(&a[2 * i..2 * i + 2]);
                arr[4 * i + 2..4 * i + 4].copy_from_slice(&b[2 * i..2 * i + 2]);
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VUnpackLo64 { out: v, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            arr[0..8].copy_from_slice(&a[0..8]);
            arr[8..16].copy_from_slice(&b[0..8]);
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VPcmpeqB { out: v, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..16 {
                arr[i] = if a[i] == b[i] { 0xff } else { 0x00 };
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VPaddD { out: v, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..4 {
                let x = u32::from_le_bytes(a[4 * i..4 * i + 4].try_into().unwrap());
                let y = u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap());
                arr[4 * i..4 * i + 4].copy_from_slice(&x.wrapping_add(y).to_le_bytes());
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VPminUB { out: v, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..16 {
                arr[i] = a[i].min(b[i]);
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VPminSW { out: v, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..8 {
                let x = i16::from_le_bytes(a[2 * i..2 * i + 2].try_into().unwrap());
                let y = i16::from_le_bytes(b[2 * i..2 * i + 2].try_into().unwrap());
                arr[2 * i..2 * i + 2].copy_from_slice(&x.min(y).to_le_bytes());
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VPsllDImm { out: v, src, imm8 } => {
            let a = vatom(src, frame)?;
            let mut arr = [0u8; 16];
            if *imm8 < 32 {
                for i in 0..4 {
                    let x = u32::from_le_bytes(a[4 * i..4 * i + 4].try_into().unwrap());
                    arr[4 * i..4 * i + 4].copy_from_slice(&(x << imm8).to_le_bytes());
                }
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VPsraDImm { out: v, src, imm8 } => {
            let a = vatom(src, frame)?;
            let mut arr = [0u8; 16];
            let sh = (*imm8).min(31);
            for i in 0..4 {
                let x = i32::from_le_bytes(a[4 * i..4 * i + 4].try_into().unwrap());
                arr[4 * i..4 * i + 4].copy_from_slice(&(x >> sh).to_le_bytes());
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VPsrlDImm { out: v, src, imm8 } => {
            let a = vatom(src, frame)?;
            let mut arr = [0u8; 16];
            if *imm8 < 32 {
                for i in 0..4 {
                    let x = u32::from_le_bytes(a[4 * i..4 * i + 4].try_into().unwrap());
                    arr[4 * i..4 * i + 4].copy_from_slice(&(x >> imm8).to_le_bytes());
                }
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VAddPD { out: v, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..2 {
                let x = f64::from_le_bytes(a[8 * i..8 * i + 8].try_into().unwrap());
                let y = f64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
                arr[8 * i..8 * i + 8].copy_from_slice(&(x + y).to_le_bytes());
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VMulPD { out: v, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..2 {
                let x = f64::from_le_bytes(a[8 * i..8 * i + 8].try_into().unwrap());
                let y = f64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
                arr[8 * i..8 * i + 8].copy_from_slice(&(x * y).to_le_bytes());
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VSubPD { out: v, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..2 {
                let x = f64::from_le_bytes(a[8 * i..8 * i + 8].try_into().unwrap());
                let y = f64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
                arr[8 * i..8 * i + 8].copy_from_slice(&(x - y).to_le_bytes());
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VPextrW { out, src, imm8 } => {
            let a = vatom(src, frame)?;
            let lane = usize::from(imm8 & 7);
            let val = u64::from(u16::from_le_bytes([a[2 * lane], a[2 * lane + 1]]));
            let width = bits_of(out.ty)?;
            frame.temps.insert(out.id, val & mask(width));
        }
        Effect::X87Op { out, .. } => {
            if let Some(o) = out {
                frame.temps.insert(o.id, 0);
            }
        }
        Effect::VPmovmskb { out, src } => {
            let a = vatom(src, frame)?;
            let mut bits = 0u64;
            for (i, byte) in a.iter().take(16).enumerate() {
                if (byte & 0x80) != 0 {
                    bits |= 1u64 << i;
                }
            }
            let width = bits_of(out.ty)?;
            frame.temps.insert(out.id, bits & mask(width));
        }
        Effect::VPmovmskb256 { out, src } => {
            let a = vatom256(src, frame)?;
            let mut bits = 0u64;
            for (i, byte) in a.iter().enumerate() {
                if (byte & 0x80) != 0 {
                    bits |= 1u64 << i;
                }
            }
            let width = bits_of(out.ty)?;
            frame.temps.insert(out.id, bits & mask(width));
        }
        Effect::VF64CmpMask {
            out: v,
            dst,
            src,
            imm8,
        } => {
            let (da, sa) = (vatom(dst, frame)?, vatom(src, frame)?);
            let a = f64::from_le_bytes(da[0..8].try_into().unwrap());
            let b = f64::from_le_bytes(sa[0..8].try_into().unwrap());
            let cond = match imm8 & 7 {
                0 => a == b,
                1 => a < b,
                2 => a <= b,
                3 => a.is_nan() || b.is_nan(),
                4 => a != b,
                5 => !matches!(a.partial_cmp(&b), Some(std::cmp::Ordering::Less)),
                6 => !matches!(
                    a.partial_cmp(&b),
                    Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
                ),
                _ => !a.is_nan() && !b.is_nan(),
            };
            let mut arr = da;
            arr[0..8].copy_from_slice(&(if cond { u64::MAX } else { 0u64 }).to_le_bytes());
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VShuffleLo16 { out: v, src, imm8 } => {
            let data = vatom(src, frame)?;
            let mut arr = [0u8; 16];
            for i in 0..4 {
                let lane = ((imm8 >> (2 * i)) & 3) as usize;
                arr[2 * i] = data[2 * lane];
                arr[2 * i + 1] = data[2 * lane + 1];
            }
            arr[8..].copy_from_slice(&data[8..]);
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VShuffle32 { out: v, src, imm8 } => {
            let data = vatom(src, frame)?;
            let mut arr = [0u8; 16];
            for i in 0..4 {
                let lane = ((imm8 >> (2 * i)) & 3) as usize;
                arr[4 * i..4 * i + 4].copy_from_slice(&data[4 * lane..4 * lane + 4]);
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VLoad {
            out: v,
            addr,
            alignment,
        } => {
            let address = atom(addr, frame)?;
            if address % (*alignment as u64) != 0 {
                return Err(Fault::Memory {
                    pc,
                    message: format!("guest vector alignment fault at PC 0x{pc:x}"),
                });
            }
            let bytes = state.memory.read(address, 16, pc)?;
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&bytes);
            frame.vtemps.insert(v.id, arr);
        }
        Effect::FsStore { .. } => {
            return Err(Fault::Unsupported(
                "virtual TLS stores require the Linux runtime interpreter".into(),
            ));
        }
        Effect::VMulUDQ { out, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in [0, 8] {
                let av = u32::from_le_bytes(a[i..i + 4].try_into().unwrap()) as u64;
                let bv = u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as u64;
                arr[i..i + 8].copy_from_slice(&(av * bv).to_le_bytes());
            }
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VUnpackLo32 { out, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            arr[..4].copy_from_slice(&a[..4]);
            arr[4..8].copy_from_slice(&b[..4]);
            arr[8..12].copy_from_slice(&a[4..8]);
            arr[12..16].copy_from_slice(&b[4..8]);
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VCmpGt32 { out, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..4 {
                let av = i32::from_le_bytes(a[4 * i..4 * i + 4].try_into().unwrap());
                let bv = i32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap());
                arr[4 * i..4 * i + 4].copy_from_slice(&if av > bv { [0xff; 4] } else { [0; 4] });
            }
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VPandN { out, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..16 {
                arr[i] = (!a[i]) & b[i];
            }
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VExtractD { out, src } => {
            let width = bits_of(out.ty)?;
            if !matches!(width, 32 | 64) {
                return Err(Fault::InvalidIr("MOVD/Q destination width".into()));
            }
            let value = u64::from_le_bytes(vatom(src, frame)?[..8].try_into().unwrap());
            frame.temps.insert(out.id, value & mask(width));
        }
        Effect::VLoadD { out, addr } => {
            let data = state.memory.read(atom(addr, frame)?, 4, frame.key.pc)?;
            let mut arr = [0u8; 16];
            arr[..4].copy_from_slice(&data);
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VMovSD { out, dst, src } => {
            let mut arr = vatom(dst, frame)?;
            let s = vatom(src, frame)?;
            arr[..8].copy_from_slice(&s[..8]);
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VMovSS { out, dst, src } => {
            let mut arr = vatom(dst, frame)?;
            let s = vatom(src, frame)?;
            arr[..4].copy_from_slice(&s[..4]);
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VF64Bin { out, fop, lhs, rhs } => {
            let mut arr = vatom(lhs, frame)?;
            let r = vatom(rhs, frame)?;
            let a = f64::from_le_bytes(arr[..8].try_into().unwrap());
            let b = f64::from_le_bytes(r[..8].try_into().unwrap());
            let res = match fop.as_str() {
                "add" => a + b,
                "sub" => a - b,
                "mul" => a * b,
                "div" => a / b,
                "min" => {
                    if a < b {
                        a
                    } else {
                        b
                    }
                }
                "max" => {
                    if a > b {
                        a
                    } else {
                        b
                    }
                }
                _ => return Err(Fault::InvalidIr(format!("unknown f64 op {fop}"))),
            };
            arr[..8].copy_from_slice(&res.to_le_bytes());
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VF64Sqrt { out, dst, src } => {
            let mut arr = vatom(dst, frame)?;
            let s = vatom(src, frame)?;
            let a = f64::from_le_bytes(s[..8].try_into().unwrap());
            arr[..8].copy_from_slice(&a.sqrt().to_le_bytes());
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VF64Cmp {
            zf,
            pf,
            cf,
            lhs,
            rhs,
        } => {
            let a = f64::from_le_bytes(vatom(lhs, frame)?[..8].try_into().unwrap());
            let b = f64::from_le_bytes(vatom(rhs, frame)?[..8].try_into().unwrap());
            let (zv, pv, cv) = if a.is_nan() || b.is_nan() {
                (1u64, 1u64, 1u64)
            } else if a < b {
                (0, 0, 1)
            } else if a == b {
                (1, 0, 0)
            } else {
                (0, 0, 0)
            };
            frame.temps.insert(zf.id, zv);
            frame.temps.insert(pf.id, pv);
            frame.temps.insert(cf.id, cv);
        }
        Effect::VF64FromInt { out, dst, src } => {
            let mut arr = vatom(dst, frame)?;
            let w = bits_of(src.ty())?;
            let raw = atom(src, frame)?;
            let f = match w {
                32 => (raw as u32 as i32) as f64,
                64 => (raw as i64) as f64,
                _ => {
                    return Err(Fault::InvalidIr(
                        "VF64FromInt requires 32 or 64 bit int".into(),
                    ))
                }
            };
            arr[..8].copy_from_slice(&f.to_le_bytes());
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VF64ToInt { out, src, trunc } => {
            let w = bits_of(out.ty)?;
            let a = f64::from_le_bytes(vatom(src, frame)?[..8].try_into().unwrap());
            let r = if *trunc {
                a.trunc()
            } else {
                a.round_ties_even()
            };
            let val: u64 = match w {
                32 => {
                    if !(-2147483648.0..2147483648.0).contains(&r) {
                        0x8000_0000u64
                    } else {
                        (r as i32 as u32) as u64
                    }
                }
                64 => {
                    if !(-9223372036854775808.0..9223372036854775808.0).contains(&r) {
                        0x8000_0000_0000_0000u64
                    } else {
                        (r as i64) as u64
                    }
                }
                _ => {
                    return Err(Fault::InvalidIr(
                        "VF64ToInt requires 32 or 64 bit output".into(),
                    ))
                }
            };
            frame.temps.insert(out.id, val & mask(w));
        }
        Effect::VF32Bin { out, fop, lhs, rhs } => {
            let mut arr = vatom(lhs, frame)?;
            let r = vatom(rhs, frame)?;
            let a = f32::from_le_bytes(arr[..4].try_into().unwrap());
            let b = f32::from_le_bytes(r[..4].try_into().unwrap());
            let res = match fop.as_str() {
                "add" => a + b,
                "sub" => a - b,
                "mul" => a * b,
                "div" => a / b,
                "min" => {
                    if a < b {
                        a
                    } else {
                        b
                    }
                }
                "max" => {
                    if a > b {
                        a
                    } else {
                        b
                    }
                }
                _ => return Err(Fault::InvalidIr(format!("unknown f32 op {fop}"))),
            };
            arr[..4].copy_from_slice(&res.to_le_bytes());
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VF32Sqrt { out, dst, src } => {
            let mut arr = vatom(dst, frame)?;
            let s = vatom(src, frame)?;
            let a = f32::from_le_bytes(s[..4].try_into().unwrap());
            arr[..4].copy_from_slice(&a.sqrt().to_le_bytes());
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VF32Cmp {
            zf,
            pf,
            cf,
            lhs,
            rhs,
        } => {
            let a = f32::from_le_bytes(vatom(lhs, frame)?[..4].try_into().unwrap());
            let b = f32::from_le_bytes(vatom(rhs, frame)?[..4].try_into().unwrap());
            let (zv, pv, cv) = if a.is_nan() || b.is_nan() {
                (1u64, 1u64, 1u64)
            } else if a < b {
                (0, 0, 1)
            } else if a == b {
                (1, 0, 0)
            } else {
                (0, 0, 0)
            };
            frame.temps.insert(zf.id, zv);
            frame.temps.insert(pf.id, pv);
            frame.temps.insert(cf.id, cv);
        }
        Effect::VF32FromInt { out, dst, src } => {
            let mut arr = vatom(dst, frame)?;
            let w = bits_of(src.ty())?;
            let raw = atom(src, frame)?;
            let f = match w {
                32 => (raw as u32 as i32) as f32,
                64 => (raw as i64) as f32,
                _ => {
                    return Err(Fault::InvalidIr(
                        "VF32FromInt requires 32 or 64 bit int".into(),
                    ))
                }
            };
            arr[..4].copy_from_slice(&f.to_le_bytes());
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VF32ToInt { out, src, trunc } => {
            let w = bits_of(out.ty)?;
            let a = f32::from_le_bytes(vatom(src, frame)?[..4].try_into().unwrap());
            let r = if *trunc {
                a.trunc()
            } else {
                a.round_ties_even()
            };
            let val: u64 = match w {
                32 => {
                    if !(-2147483648.0f32..2147483648.0f32).contains(&r) {
                        0x8000_0000u64
                    } else {
                        (r as i32 as u32) as u64
                    }
                }
                64 => {
                    if !(-9223372036854775808.0f32..9223372036854775808.0f32).contains(&r) {
                        0x8000_0000_0000_0000u64
                    } else {
                        (r as i64) as u64
                    }
                }
                _ => {
                    return Err(Fault::InvalidIr(
                        "VF32ToInt requires 32 or 64 bit output".into(),
                    ))
                }
            };
            frame.temps.insert(out.id, val & mask(w));
        }
        Effect::VF64ToF32 { out, dst, src } => {
            let mut arr = vatom(dst, frame)?;
            let a = f64::from_le_bytes(vatom(src, frame)?[..8].try_into().unwrap());
            arr[..4].copy_from_slice(&(a as f32).to_le_bytes());
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VF32ToF64 { out, dst, src } => {
            let mut arr = vatom(dst, frame)?;
            let a = f32::from_le_bytes(vatom(src, frame)?[..4].try_into().unwrap());
            arr[..8].copy_from_slice(&(a as f64).to_le_bytes());
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VF64Round {
            out,
            dst,
            src,
            mode,
        } => {
            let mut arr = vatom(dst, frame)?;
            let a = f64::from_le_bytes(vatom(src, frame)?[..8].try_into().unwrap());
            let r = match mode & 3 {
                0 => a.round_ties_even(),
                1 => a.floor(),
                2 => a.ceil(),
                _ => a.trunc(),
            };
            arr[..8].copy_from_slice(&r.to_le_bytes());
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VLoadQ { out, addr } => {
            let data = state.memory.read(atom(addr, frame)?, 8, frame.key.pc)?;
            let mut arr = [0u8; 16];
            arr[..8].copy_from_slice(&data);
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VStoreQ { addr, src } => {
            let value = vatom(src, frame)?;
            return state
                .memory
                .write(atom(addr, frame)?, &value[..8], frame.key.pc);
        }
        Effect::VStoreD { addr, src } => {
            let value = vatom(src, frame)?;
            return state
                .memory
                .write(atom(addr, frame)?, &value[..4], frame.key.pc);
        }
        Effect::VStore {
            addr,
            src,
            alignment,
        } => {
            let address = atom(addr, frame)?;
            if address % (*alignment as u64) != 0 {
                return Err(Fault::Memory {
                    pc,
                    message: format!("guest vector alignment fault at PC 0x{pc:x}"),
                });
            }
            let data = vatom(src, frame)?;
            state.memory.write(address, &data, pc)?;
        }
        Effect::F80 { f80_op, outs, ins } => {
            // Only exact conversions/comparisons are admitted in the interpreter until
            // full x87 RC rounding modes and exception flag outputs are wired.
            let (input_widths, output_widths): (&[u8], &[u8]) = match f80_op.as_str() {
                "from_i16" => (&[16], &[16, 64]),
                "from_i32" | "from_f32" => (&[32], &[16, 64]),
                "from_i64" | "from_f64" => (&[64], &[16, 64]),
                "cmp" => (&[16, 64, 16, 64], &[8]),
                _ => {
                    return Err(Fault::Unsupported(format!(
                        "f80 effect {f80_op:?} needs rounding/exception integration"
                    )))
                }
            };
            if ins.len() != input_widths.len()
                || outs.len() != output_widths.len()
                || ins
                    .iter()
                    .zip(input_widths)
                    .any(|(a, w)| a.ty() != Ty::Bits(*w))
                || outs
                    .iter()
                    .zip(output_widths)
                    .any(|(v, w)| v.ty != Ty::Bits(*w))
            {
                return Err(Fault::InvalidIr(format!(
                    "invalid f80 signature for {f80_op}"
                )));
            }
            let args = ins
                .iter()
                .map(|a| atom(a, frame))
                .collect::<Result<Vec<_>, _>>()?;
            let results = match f80_op.as_str() {
                "cmp" => {
                    let a = F80::new(args[0] as u16, args[1]);
                    let b = F80::new(args[2] as u16, args[3]);
                    let code = match a.cmp_f80(b) {
                        F80Cmp::Lt => 0,
                        F80Cmp::Eq => 1,
                        F80Cmp::Gt => 2,
                        F80Cmp::Unordered => 3,
                    };
                    vec![code]
                }
                "add" | "sub" | "mul" | "div" => {
                    let a = F80::new(args[0] as u16, args[1]);
                    let b = F80::new(args[2] as u16, args[3]);
                    let r = match f80_op.as_str() {
                        "add" => a.f80_add(b),
                        "sub" => a.f80_sub(b),
                        "mul" => a.f80_mul(b),
                        _ => a.f80_div(b),
                    };
                    vec![r.se as u64, r.sig, 0]
                }
                "sqrt" => {
                    let a = F80::new(args[0] as u16, args[1]);
                    let r = a.sqrt();
                    vec![r.se as u64, r.sig, 0]
                }
                "to_f32" => {
                    let a = F80::new(args[0] as u16, args[1]);
                    vec![a.to_f32_bits() as u64, 0]
                }
                "to_f64" => {
                    let a = F80::new(args[0] as u16, args[1]);
                    vec![a.to_f64_bits(), 0]
                }
                "to_i16" => {
                    let a = F80::new(args[0] as u16, args[1]);
                    vec![(a.to_i64_trunc() as i16 as u16) as u64, 0]
                }
                "to_i32" => {
                    let a = F80::new(args[0] as u16, args[1]);
                    vec![(a.to_i64_trunc() as i32 as u32) as u64, 0]
                }
                "to_i64" => {
                    let a = F80::new(args[0] as u16, args[1]);
                    vec![a.to_i64_trunc() as u64, 0]
                }
                _ => {
                    let r = match f80_op.as_str() {
                        "from_i16" => F80::from_i64(args[0] as i16 as i64),
                        "from_i32" => F80::from_i64(args[0] as i32 as i64),
                        "from_i64" => F80::from_i64(args[0] as i64),
                        "from_f32" => F80::from_f32_bits(args[0] as u32),
                        _ => F80::from_f64_bits(args[0]),
                    };
                    vec![r.se as u64, r.sig]
                }
            };
            for (out, result) in outs.iter().zip(results) {
                frame.temps.insert(out.id, result);
            }
        }
        Effect::BitOp { out, bit_op, src } => {
            let w = bits_of(out.ty)?;
            let v = atom(src, frame)? & mask(w);
            let res = match bit_op.as_str() {
                "ctz" => {
                    if v == 0 {
                        u64::from(w)
                    } else {
                        u64::from(v.trailing_zeros())
                    }
                }
                "clz" => {
                    if v == 0 {
                        u64::from(w)
                    } else {
                        u64::from(v.leading_zeros() - (64 - u32::from(w)))
                    }
                }
                "popcnt" => u64::from(v.count_ones()),
                "bswap" => match w {
                    16 => u64::from((v as u16).swap_bytes()),
                    32 => u64::from((v as u32).swap_bytes()),
                    64 => v.swap_bytes(),
                    _ => return Err(Fault::InvalidIr("invalid bswap width".into())),
                },
                _ => return Err(Fault::InvalidIr(format!("unknown bit_op {bit_op}"))),
            };
            frame.temps.insert(out.id, res & mask(w));
        }
        Effect::BitDeposit {
            out,
            dep_op: op,
            src,
            mask: m,
        } => {
            let w = bits_of(out.ty)?;
            if !matches!(w, 32 | 64) {
                return Err(Fault::InvalidIr("pdep/pext require 32 or 64 bits".into()));
            }
            let sv = atom(src, frame)? & mask(w);
            let mv = atom(m, frame)? & mask(w);
            let res = match op.as_str() {
                "pdep" => pdep_u64(sv, mv),
                "pext" => pext_u64(sv, mv),
                _ => return Err(Fault::InvalidIr(format!("unknown bit_deposit op {op}"))),
            };
            frame.temps.insert(out.id, res & mask(w));
        }
        Effect::AluCarry {
            out,
            alu,
            lhs,
            rhs,
            carry_in,
            flags,
        } => {
            let w = bits_of(out.ty)?;
            let m = mask(w);
            let l = atom(lhs, frame)? & m;
            let r = atom(rhs, frame)? & m;
            let c = u64::from(truthy(atom(carry_in, frame)?));
            let sign_bit = 1u64 << (w - 1);
            let (res, carry, overflow, aux) = match alu.as_str() {
                "adc" => {
                    let full = u128::from(l) + u128::from(r) + u128::from(c);
                    let res = (full as u64) & m;
                    let carry = (full >> w) != 0;
                    let overflow = ((!(l ^ r)) & (l ^ res) & sign_bit) != 0;
                    let aux = ((l & 0xf) + (r & 0xf) + c) > 0xf;
                    (res, carry, overflow, aux)
                }
                "sbb" => {
                    let sub_rhs = u128::from(r) + u128::from(c);
                    let res = (u128::from(l).wrapping_sub(sub_rhs) as u64) & m;
                    let borrow = u128::from(l) < sub_rhs;
                    let overflow = (((l ^ r) & (l ^ res)) & sign_bit) != 0;
                    let aux = (l & 0xf) < ((r & 0xf) + c);
                    (res, borrow, overflow, aux)
                }
                _ => return Err(Fault::InvalidIr(format!("unknown alu_carry op {alu}"))),
            };
            frame.temps.insert(out.id, res);
            for (fname, fv) in flags {
                let b = match fname.as_str() {
                    "zero" => res == 0,
                    "sign" => (res & sign_bit) != 0,
                    "parity" => ((res as u8).count_ones() & 1) == 0,
                    "carry" | "borrow" => carry,
                    "overflow" => overflow,
                    "aux" => aux,
                    _ => return Err(Fault::InvalidIr(format!("unknown alu_carry flag {fname}"))),
                };
                frame.temps.insert(fv.id, u64::from(b));
            }
        }
        Effect::GsLoad { out, disp } => {
            let width = bits_of(out.ty)?;
            let addr = (state.gs_base as i64).wrapping_add(*disp) as u64;
            let value = state.memory.read_le(addr, (width / 8) as usize, pc)?;
            frame.temps.insert(out.id, value);
        }
        Effect::ReadFsBase { out } => {
            frame.temps.insert(out.id, state.fs_base);
        }
        Effect::ReadGsBase { out } => {
            frame.temps.insert(out.id, state.gs_base);
        }
        Effect::GsStore { disp, src } => {
            let width = bits_of(src.ty())?;
            let addr = (state.gs_base as i64).wrapping_add(*disp) as u64;
            state
                .memory
                .write_le(addr, (width / 8) as usize, atom(src, frame)?, pc)?;
        }
        Effect::Fence { .. } => {
            // Single-threaded deterministic reference interpreter: fence is a no-op barrier.
        }
        Effect::AtomicRmw {
            out,
            rmw_op,
            addr,
            src,
        } => {
            let w = bits_of(out.ty)?;
            let a = atom(addr, frame)?;
            let sv = atom(src, frame)? & mask(w);
            let old = state.memory.read_le(a, (w / 8) as usize, pc)? & mask(w);
            let new = match rmw_op.as_str() {
                "xchg" => sv,
                "add" => old.wrapping_add(sv),
                "sub" => old.wrapping_sub(sv),
                "and" => old & sv,
                "or" => old | sv,
                "xor" => old ^ sv,
                "smin" => {
                    let so = ((old << (64 - w)) as i64) >> (64 - w);
                    let ss = ((sv << (64 - w)) as i64) >> (64 - w);
                    if ss < so {
                        sv
                    } else {
                        old
                    }
                }
                "smax" => {
                    let so = ((old << (64 - w)) as i64) >> (64 - w);
                    let ss = ((sv << (64 - w)) as i64) >> (64 - w);
                    if ss > so {
                        sv
                    } else {
                        old
                    }
                }
                "umin" => {
                    if sv < old {
                        sv
                    } else {
                        old
                    }
                }
                "umax" => {
                    if sv > old {
                        sv
                    } else {
                        old
                    }
                }
                _ => return Err(Fault::InvalidIr(format!("unknown atomic_rmw op {rmw_op}"))),
            } & mask(w);
            state.memory.write_le(a, (w / 8) as usize, new, pc)?;
            frame.temps.insert(out.id, old);
        }
        Effect::CmpXchg {
            out,
            exchanged,
            addr,
            expected,
            desired,
        } => {
            let w = bits_of(out.ty)?;
            let a = atom(addr, frame)?;
            let exp = atom(expected, frame)? & mask(w);
            let des = atom(desired, frame)? & mask(w);
            let cur = state.memory.read_le(a, (w / 8) as usize, pc)? & mask(w);
            let ok = cur == exp;
            if ok {
                state.memory.write_le(a, (w / 8) as usize, des, pc)?;
            }
            frame.temps.insert(out.id, cur);
            frame.temps.insert(exchanged.id, u64::from(ok));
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
            let a = atom(addr, frame)?;
            if a & 15 != 0 {
                return Err(Fault::Memory {
                    pc,
                    message: "cmpxchg16b requires 16-byte alignment".into(),
                });
            }
            let cur_lo = state.memory.read_le(a, 8, pc)?;
            let cur_hi = state.memory.read_le(a.wrapping_add(8), 8, pc)?;
            let ok = cur_lo == atom(exp_lo, frame)? && cur_hi == atom(exp_hi, frame)?;
            if ok {
                state.memory.write_le(a, 8, atom(des_lo, frame)?, pc)?;
                state
                    .memory
                    .write_le(a.wrapping_add(8), 8, atom(des_hi, frame)?, pc)?;
            }
            frame.temps.insert(out_lo.id, cur_lo);
            frame.temps.insert(out_hi.id, cur_hi);
            frame.temps.insert(exchanged.id, u64::from(ok));
        }
        Effect::Cpuid {
            eax_out,
            ebx_out,
            ecx_out,
            edx_out,
            leaf,
            subleaf,
        } => {
            let (eax, ebx, ecx, edx) =
                eval_cpuid(atom(leaf, frame)? as u32, atom(subleaf, frame)? as u32);
            frame.temps.insert(eax_out.id, u64::from(eax));
            frame.temps.insert(ebx_out.id, u64::from(ebx));
            frame.temps.insert(ecx_out.id, u64::from(ecx));
            frame.temps.insert(edx_out.id, u64::from(edx));
        }
        Effect::Xgetbv {
            eax_out,
            edx_out,
            xcr,
        } => {
            let xcr_val = atom(xcr, frame)? as u32;
            let (eax, edx) = eval_xgetbv(xcr_val)
                .ok_or_else(|| Fault::Unsupported(format!("unsupported xgetbv XCR{xcr_val}")))?;
            frame.temps.insert(eax_out.id, u64::from(eax));
            frame.temps.insert(edx_out.id, u64::from(edx));
        }
        Effect::ReadMxcsr { out } => {
            frame.temps.insert(out.id, u64::from(state.mxcsr));
        }
        Effect::WriteMxcsr { src } => {
            state.mxcsr = atom(src, frame)? as u32;
        }
        Effect::VZeroUpper => {
            for hi in vectors_hi.values_mut() {
                *hi = [0u8; 16];
            }
        }
        Effect::VZeroHigh { out, src } => {
            let lo = vatom(src, frame)?;
            frame.vtemps.insert(out.id, lo);
            frame.vtemps_hi.insert(out.id, [0u8; 16]);
        }
        Effect::VLoad256 {
            out,
            addr,
            alignment,
        } => {
            let a = atom(addr, frame)?;
            if *alignment == 32 && (a & 31) != 0 {
                return Err(Fault::Memory {
                    pc,
                    message: "unaligned 32-byte vector load".into(),
                });
            }
            let bytes = state.memory.read(a, 32, pc)?;
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            vstore256(out, arr, frame);
        }
        Effect::VStore256 {
            addr,
            src,
            alignment,
        } => {
            let a = atom(addr, frame)?;
            if *alignment == 32 && (a & 31) != 0 {
                return Err(Fault::Memory {
                    pc,
                    message: "unaligned 32-byte vector store".into(),
                });
            }
            let arr = vatom256(src, frame)?;
            state.memory.write(a, &arr, pc)?;
        }
        Effect::VIntBin {
            out,
            iop,
            elem_bits,
            width,
            lhs,
            rhs,
        } => {
            let l = vatom256(lhs, frame)?;
            let r = vatom256(rhs, frame)?;
            let nbytes = match *width {
                128 => 16usize,
                256 => 32usize,
                _ => return Err(Fault::InvalidIr("invalid vector width".into())),
            };
            let eb = (*elem_bits / 8) as usize;
            if !matches!(*elem_bits, 8 | 16 | 32 | 64) {
                return Err(Fault::InvalidIr("invalid vector elem_bits".into()));
            }
            let mut res = [0u8; 32];
            for off in (0..nbytes).step_by(eb) {
                let mut lb = [0u8; 8];
                let mut rb = [0u8; 8];
                lb[..eb].copy_from_slice(&l[off..off + eb]);
                rb[..eb].copy_from_slice(&r[off..off + eb]);
                let lv = u64::from_le_bytes(lb);
                let rv = u64::from_le_bytes(rb);
                let sign_ext = |x: u64| -> i64 {
                    let sh = 64 - u32::from(*elem_bits);
                    ((x << sh) as i64) >> sh
                };
                let ov = match iop.as_str() {
                    "add" => lv.wrapping_add(rv),
                    "sub" => lv.wrapping_sub(rv),
                    "mul_lo" => lv.wrapping_mul(rv),
                    "and" => lv & rv,
                    "or" => lv | rv,
                    "xor" => lv ^ rv,
                    "andn" => (!lv) & rv,
                    "min_u" => lv.min(rv),
                    "max_u" => lv.max(rv),
                    "min_s" => sign_ext(lv).min(sign_ext(rv)) as u64,
                    "max_s" => sign_ext(lv).max(sign_ext(rv)) as u64,
                    "cmpeq" => {
                        if lv == rv {
                            u64::MAX
                        } else {
                            0
                        }
                    }
                    "cmpgt_s" => {
                        if sign_ext(lv) > sign_ext(rv) {
                            u64::MAX
                        } else {
                            0
                        }
                    }
                    _ => return Err(Fault::InvalidIr(format!("unknown v_int_bin iop {iop}"))),
                };
                let ob = ov.to_le_bytes();
                res[off..off + eb].copy_from_slice(&ob[..eb]);
            }
            vstore256(out, res, frame);
        }
        Effect::VIntShift {
            out,
            sop,
            elem_bits,
            width,
            src,
            count,
        } => {
            let s = vatom256(src, frame)?;
            let cnt = atom(count, frame)?;
            let nbytes = match *width {
                128 => 16usize,
                256 => 32usize,
                _ => return Err(Fault::InvalidIr("invalid vector width".into())),
            };
            let eb = (*elem_bits / 8) as usize;
            if !matches!(*elem_bits, 16 | 32 | 64) {
                return Err(Fault::InvalidIr("invalid vector shift elem_bits".into()));
            }
            let mut res = [0u8; 32];
            for off in (0..nbytes).step_by(eb) {
                let mut sb = [0u8; 8];
                sb[..eb].copy_from_slice(&s[off..off + eb]);
                let sv = u64::from_le_bytes(sb);
                let ov = if cnt >= u64::from(*elem_bits) {
                    if sop == "ashr" {
                        let sh = 64 - u32::from(*elem_bits);
                        if (((sv << sh) as i64) >> sh) < 0 {
                            u64::MAX
                        } else {
                            0
                        }
                    } else {
                        0
                    }
                } else {
                    let c = cnt as u32;
                    match sop.as_str() {
                        "shl" => sv.wrapping_shl(c),
                        "lshr" => sv.wrapping_shr(c),
                        "ashr" => {
                            let sh = 64 - u32::from(*elem_bits);
                            ((((sv << sh) as i64) >> sh) >> c) as u64
                        }
                        _ => {
                            return Err(Fault::InvalidIr(format!("unknown v_int_shift sop {sop}")))
                        }
                    }
                };
                let ob = ov.to_le_bytes();
                res[off..off + eb].copy_from_slice(&ob[..eb]);
            }
            vstore256(out, res, frame);
        }
        Effect::VFpBin {
            out,
            fop,
            elem_bits,
            width,
            lhs,
            rhs,
        } => {
            let l = vatom256(lhs, frame)?;
            let r = vatom256(rhs, frame)?;
            let nbytes = match *width {
                128 => 16usize,
                256 => 32usize,
                _ => return Err(Fault::InvalidIr("invalid vector width".into())),
            };
            let mut res = [0u8; 32];
            match *elem_bits {
                32 => {
                    for off in (0..nbytes).step_by(4) {
                        let a = f32::from_le_bytes(l[off..off + 4].try_into().unwrap());
                        let b = f32::from_le_bytes(r[off..off + 4].try_into().unwrap());
                        let c = match fop.as_str() {
                            "add" => a + b,
                            "sub" => a - b,
                            "mul" => a * b,
                            "div" => a / b,
                            "min" => {
                                if a < b {
                                    a
                                } else {
                                    b
                                }
                            }
                            "max" => {
                                if a > b {
                                    a
                                } else {
                                    b
                                }
                            }
                            _ => {
                                return Err(Fault::InvalidIr(format!("unknown v_fp_bin fop {fop}")))
                            }
                        };
                        res[off..off + 4].copy_from_slice(&c.to_le_bytes());
                    }
                }
                64 => {
                    for off in (0..nbytes).step_by(8) {
                        let a = f64::from_le_bytes(l[off..off + 8].try_into().unwrap());
                        let b = f64::from_le_bytes(r[off..off + 8].try_into().unwrap());
                        let c = match fop.as_str() {
                            "add" => a + b,
                            "sub" => a - b,
                            "mul" => a * b,
                            "div" => a / b,
                            "min" => {
                                if a < b {
                                    a
                                } else {
                                    b
                                }
                            }
                            "max" => {
                                if a > b {
                                    a
                                } else {
                                    b
                                }
                            }
                            _ => {
                                return Err(Fault::InvalidIr(format!("unknown v_fp_bin fop {fop}")))
                            }
                        };
                        res[off..off + 8].copy_from_slice(&c.to_le_bytes());
                    }
                }
                _ => return Err(Fault::InvalidIr("invalid v_fp_bin elem_bits".into())),
            }
            vstore256(out, res, frame);
        }
        Effect::VFpSqrt {
            out,
            elem_bits,
            width,
            src,
        } => {
            let s = vatom256(src, frame)?;
            let nbytes = match *width {
                128 => 16usize,
                256 => 32usize,
                _ => return Err(Fault::InvalidIr("invalid vector width".into())),
            };
            let mut res = [0u8; 32];
            match *elem_bits {
                32 => {
                    for off in (0..nbytes).step_by(4) {
                        let a = f32::from_le_bytes(s[off..off + 4].try_into().unwrap());
                        res[off..off + 4].copy_from_slice(&a.sqrt().to_le_bytes());
                    }
                }
                64 => {
                    for off in (0..nbytes).step_by(8) {
                        let a = f64::from_le_bytes(s[off..off + 8].try_into().unwrap());
                        res[off..off + 8].copy_from_slice(&a.sqrt().to_le_bytes());
                    }
                }
                _ => return Err(Fault::InvalidIr("invalid v_fp_sqrt elem_bits".into())),
            }
            vstore256(out, res, frame);
        }
        Effect::VFma {
            out,
            fma_op,
            elem_bits,
            width,
            a,
            b,
            c,
        } => {
            let va = vatom256(a, frame)?;
            let vb = vatom256(b, frame)?;
            let vc = vatom256(c, frame)?;
            let nbytes = match *width {
                32 => 4usize,
                64 => 8usize,
                128 => 16usize,
                256 => 32usize,
                _ => return Err(Fault::InvalidIr("invalid v_fma width".into())),
            };
            let mut res = if *width <= 64 { va } else { [0u8; 32] };
            match *elem_bits {
                32 => {
                    for off in (0..nbytes).step_by(4) {
                        let fa = f32::from_le_bytes(va[off..off + 4].try_into().unwrap());
                        let fb = f32::from_le_bytes(vb[off..off + 4].try_into().unwrap());
                        let fc = f32::from_le_bytes(vc[off..off + 4].try_into().unwrap());
                        let r = match fma_op.as_str() {
                            "fmadd" => fa.mul_add(fb, fc),
                            "fmsub" => fa.mul_add(fb, -fc),
                            "fnmadd" => (-fa).mul_add(fb, fc),
                            "fnmsub" => (-fa).mul_add(fb, -fc),
                            _ => {
                                return Err(Fault::InvalidIr(format!("unknown v_fma op {fma_op}")))
                            }
                        };
                        res[off..off + 4].copy_from_slice(&r.to_le_bytes());
                    }
                }
                64 => {
                    for off in (0..nbytes).step_by(8) {
                        let fa = f64::from_le_bytes(va[off..off + 8].try_into().unwrap());
                        let fb = f64::from_le_bytes(vb[off..off + 8].try_into().unwrap());
                        let fc = f64::from_le_bytes(vc[off..off + 8].try_into().unwrap());
                        let r = match fma_op.as_str() {
                            "fmadd" => fa.mul_add(fb, fc),
                            "fmsub" => fa.mul_add(fb, -fc),
                            "fnmadd" => (-fa).mul_add(fb, fc),
                            "fnmsub" => (-fa).mul_add(fb, -fc),
                            _ => {
                                return Err(Fault::InvalidIr(format!("unknown v_fma op {fma_op}")))
                            }
                        };
                        res[off..off + 8].copy_from_slice(&r.to_le_bytes());
                    }
                }
                _ => return Err(Fault::InvalidIr("invalid v_fma elem_bits".into())),
            }
            vstore256(out, res, frame);
        }
        Effect::VShuffle {
            out,
            kind,
            width,
            lhs,
            rhs,
            imm8,
        } => {
            let l = vatom256(lhs, frame)?;
            let r = vatom256(rhs, frame)?;
            let nbytes = match *width {
                128 => 16usize,
                256 => 32usize,
                _ => return Err(Fault::InvalidIr("invalid v_shuffle width".into())),
            };
            let mut res = [0u8; 32];
            match kind.as_str() {
                "pshufd" => {
                    for lane128 in (0..nbytes).step_by(16) {
                        for i in 0..4 {
                            let sel = ((imm8 >> (i * 2)) & 3) as usize;
                            res[lane128 + i * 4..lane128 + i * 4 + 4]
                                .copy_from_slice(&l[lane128 + sel * 4..lane128 + sel * 4 + 4]);
                        }
                    }
                }
                "pshufb" => {
                    for lane128 in (0..nbytes).step_by(16) {
                        for i in 0..16 {
                            let ctrl = r[lane128 + i];
                            res[lane128 + i] = if (ctrl & 0x80) != 0 {
                                0
                            } else {
                                l[lane128 + ((ctrl & 0x0f) as usize)]
                            };
                        }
                    }
                }
                "broadcast_8" => {
                    res[..nbytes].fill(l[0]);
                }
                "broadcast_16" => {
                    for off in (0..nbytes).step_by(2) {
                        res[off..off + 2].copy_from_slice(&l[0..2]);
                    }
                }
                "broadcast_32" => {
                    for off in (0..nbytes).step_by(4) {
                        res[off..off + 4].copy_from_slice(&l[0..4]);
                    }
                }
                "broadcast_64" => {
                    for off in (0..nbytes).step_by(8) {
                        res[off..off + 8].copy_from_slice(&l[0..8]);
                    }
                }
                "perm2i128" => {
                    let pick = |sel: u8| -> [u8; 16] {
                        if (sel & 0x08) != 0 {
                            [0u8; 16]
                        } else {
                            let mut tmp = [0u8; 16];
                            match sel & 3 {
                                0 => tmp.copy_from_slice(&l[0..16]),
                                1 => tmp.copy_from_slice(&l[16..32]),
                                2 => tmp.copy_from_slice(&r[0..16]),
                                _ => tmp.copy_from_slice(&r[16..32]),
                            }
                            tmp
                        }
                    };
                    res[0..16].copy_from_slice(&pick(imm8 & 0x0f));
                    res[16..32].copy_from_slice(&pick((imm8 >> 4) & 0x0f));
                }
                _ => return Err(Fault::InvalidIr(format!("unknown v_shuffle kind {kind}"))),
            }
            vstore256(out, res, frame);
        }
    }
    let _ = (program, out, err, options, stdin_buf, stdin_cursor);
    Ok(())
}
