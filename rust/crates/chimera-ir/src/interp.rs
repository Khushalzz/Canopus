//! Deterministic bounded reference interpreter for the Rust IR.
//!
//! Mirrors the observable semantics of `v2/lifter/chimera/ir/reference.py` for
//! scalar IR so Rust codegen and optimizers can be differentially checked
//! against it and against the Python oracle. Unsupported features (vector IR,
//! virtual TLS, extended Linux runtime services) fail explicitly rather than
//! approximating.

use std::collections::{BTreeMap, HashMap};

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
}

impl Default for EvalOptions {
    fn default() -> Self {
        Self {
            max_steps: 1_000_000,
            output_limit: 4 * 1024 * 1024,
            stdin: None,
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
    key: Key,
}

/// Execute a validated program deterministically.
pub fn evaluate(program: &Program, options: &EvalOptions) -> Result<EvalResult, Fault> {
    if program.process_entry.is_some() {
        return Err(Fault::Unsupported(
            "materialize runtime argv before interpretation".into(),
        ));
    }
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
    if let Some(stack) = &program.stack {
        memory.init_stack_top(&stack.initial, program.entry.pc)?;
    }
    let mut state = ArchState::new(
        &registers,
        &program.initial_regs,
        &program.initial_flags,
        memory,
    );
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
            Ok((r, flags))
        }
        "add" | "sub" | "and" | "or" | "xor" => {
            let r = match op {
                "add" => (a + b) & m,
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
        Effect::MulHigh { out, lhs, rhs } => {
            let w = bits_of(out.ty)?;
            if !matches!(w, 32 | 64) || lhs.ty() != out.ty || rhs.ty() != out.ty {
                return Err(Fault::InvalidIr("invalid MUL high width".into()));
            }
            let product = u128::from(atom(lhs, frame)?) * u128::from(atom(rhs, frame)?);
            frame.temps.insert(out.id, (product >> w) as u64);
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
            let data = vectors.get(reg).copied().flatten().ok_or_else(|| {
                Fault::InvalidIr(format!("undefined guest vector register {reg}"))
            })?;
            frame.vtemps.insert(v.id, data);
        }
        Effect::VWriteReg { reg, src } => {
            let value = match src {
                None => None,
                Some(v) => Some(vatom(v, frame)?),
            };
            vectors.insert(reg.clone(), value);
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
        Effect::VPmovmskb { out, src } => {
            let a = vatom(src, frame)?;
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
            // Only exact conversions/comparisons are admitted under the shared
            // contract. Arithmetic kernels alone do not model RC or exception outputs.
            let (input_widths, output_widths): (&[u8], &[u8]) = match f80_op.as_str() {
                "from_i16" => (&[16], &[16, 64]),
                "from_i32" => (&[32], &[16, 64]),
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
                _ => {
                    let r = match f80_op.as_str() {
                        "from_i16" => F80::from_i64(args[0] as i16 as i64),
                        "from_i32" => F80::from_i64(args[0] as i32 as i64),
                        "from_i64" => F80::from_i64(args[0] as i64),
                        _ => F80::from_f64_bits(args[0]),
                    };
                    vec![r.se as u64, r.sig]
                }
            };
            for (out, result) in outs.iter().zip(results) {
                frame.temps.insert(out.id, result);
            }
        }
    }
    let _ = (program, out, err, options, stdin_buf, stdin_cursor);
    Ok(())
}
