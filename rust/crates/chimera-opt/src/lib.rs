#![forbid(unsafe_code)]
//! Verified optimization passes over `chimera_ir::Program`.
//!
//! Every pass preserves observable guest semantics (exit status, stdout/stderr,
//! memory writes, and faults) and reports exact reduction statistics.

use chimera_ir::{Atom, Block, ConstValue, Effect, Key, Program, Terminator, Ty};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

/// Summary metrics reported by `optimize_program`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OptStats {
    pub constants_folded: usize,
    pub dead_flags_removed: usize,
    pub dead_effects_removed: usize,
    pub unreachable_blocks_removed: usize,
}

fn mask_bits(val: u64, bits: u8) -> u64 {
    if bits >= 64 {
        val
    } else {
        val & ((1u64 << bits) - 1)
    }
}

fn eval_const_alu(alu: &str, lhs: u64, rhs: u64, bits: u8) -> Option<u64> {
    let l = mask_bits(lhs, bits);
    let r = mask_bits(rhs, bits);
    if matches!(alu, "shl" | "lshr") && !matches!(bits, 32 | 64) {
        return None;
    }
    let shift = (r & u64::from(bits.saturating_sub(1))) as u32;
    let res = match alu {
        "add" => l.wrapping_add(r),
        "sub" => l.wrapping_sub(r),
        "and" => l & r,
        "or" => l | r,
        "xor" => l ^ r,
        "mul" => l.wrapping_mul(r),
        "shl" => l.wrapping_shl(shift),
        "lshr" => l.wrapping_shr(shift),
        _ => return None,
    };
    Some(mask_bits(res, bits))
}

fn substitute_atom(atom: &mut Atom, consts: &HashMap<u16, Atom>) -> bool {
    if let Atom::Value { id, .. } = atom {
        if let Some(c) = consts.get(id) {
            *atom = c.clone();
            return true;
        }
    }
    false
}

fn collect_atom_uses(atom: &Atom, used: &mut HashSet<u16>) {
    if let Atom::Value { id, .. } = atom {
        used.insert(*id);
    }
}

/// Pass 1: Block-local constant propagation and pure ALU constant folding (when no flags are attached).
fn fold_constants_in_block(block: &mut Block, stats: &mut OptStats) {
    let mut consts: HashMap<u16, Atom> = HashMap::new();
    for eff in &mut block.effects {
        match eff {
            Effect::Alu {
                out,
                alu,
                lhs,
                rhs,
                flags,
            } => {
                substitute_atom(lhs, &consts);
                substitute_atom(rhs, &consts);
                if flags.is_empty() {
                    if let (
                        Atom::Const {
                            value: ConstValue::Int(lv),
                            ty: Ty::Bits(w),
                        },
                        Atom::Const {
                            value: ConstValue::Int(rv),
                            ..
                        },
                    ) = (lhs, rhs)
                    {
                        if let Some(folded) = eval_const_alu(alu, *lv, *rv, *w) {
                            consts.insert(out.id, Atom::int(folded, *w));
                            stats.constants_folded += 1;
                        }
                    }
                }
            }
            Effect::BoolNot { out, src } => {
                substitute_atom(src, &consts);
                if let Atom::Const {
                    value: ConstValue::Bool(b),
                    ..
                } = src
                {
                    consts.insert(out.id, Atom::bool(!*b));
                    stats.constants_folded += 1;
                }
            }
            Effect::Select { out, cond, yes, no } => {
                substitute_atom(cond, &consts);
                substitute_atom(yes, &consts);
                substitute_atom(no, &consts);
                if let Atom::Const {
                    value: ConstValue::Bool(b),
                    ..
                } = cond
                {
                    let chosen = if *b { yes.clone() } else { no.clone() };
                    if matches!(chosen, Atom::Const { .. }) {
                        consts.insert(out.id, chosen);
                        stats.constants_folded += 1;
                    }
                }
            }
            Effect::WriteReg { src, .. } => {
                substitute_atom(src, &consts);
            }
            Effect::WriteFlag { src: Some(s), .. } => {
                substitute_atom(s, &consts);
            }
            Effect::WriteFlagSelect { cond, yes, no, .. } => {
                substitute_atom(cond, &consts);
                if let Some(y) = yes {
                    substitute_atom(y, &consts);
                }
                if let Some(n) = no {
                    substitute_atom(n, &consts);
                }
            }
            Effect::Load { addr, .. }
            | Effect::VLoad { addr, .. }
            | Effect::VLoadD { addr, .. }
            | Effect::VLoadQ { addr, .. }
            | Effect::VStore { addr, .. }
            | Effect::VStoreQ { addr, .. }
            | Effect::VStoreD { addr, .. } => {
                substitute_atom(addr, &consts);
            }
            Effect::VMovD { src, .. }
            | Effect::VF64FromInt { src, .. }
            | Effect::VF32FromInt { src, .. } => {
                substitute_atom(src, &consts);
            }
            Effect::Store { addr, src } => {
                substitute_atom(addr, &consts);
                substitute_atom(src, &consts);
            }
            Effect::Push64 { src, .. } => {
                substitute_atom(src, &consts);
            }
            Effect::Cast { src, .. } => {
                substitute_atom(src, &consts);
            }
            Effect::CheckTarget { src, .. } => {
                substitute_atom(src, &consts);
            }
            Effect::F80 { ins, .. } => {
                for a in ins {
                    substitute_atom(a, &consts);
                }
            }
            Effect::BitOp { src, .. }
            | Effect::GsStore { src, .. }
            | Effect::WriteMxcsr { src } => {
                substitute_atom(src, &consts);
            }
            Effect::BitDeposit { src, mask, .. } => {
                substitute_atom(src, &consts);
                substitute_atom(mask, &consts);
            }
            Effect::AluCarry {
                lhs, rhs, carry_in, ..
            } => {
                substitute_atom(lhs, &consts);
                substitute_atom(rhs, &consts);
                substitute_atom(carry_in, &consts);
            }
            Effect::AtomicRmw { addr, src, .. } => {
                substitute_atom(addr, &consts);
                substitute_atom(src, &consts);
            }
            Effect::CmpXchg {
                addr,
                expected,
                desired,
                ..
            } => {
                substitute_atom(addr, &consts);
                substitute_atom(expected, &consts);
                substitute_atom(desired, &consts);
            }
            Effect::CmpXchg128 {
                addr,
                exp_lo,
                exp_hi,
                des_lo,
                des_hi,
                ..
            } => {
                substitute_atom(addr, &consts);
                substitute_atom(exp_lo, &consts);
                substitute_atom(exp_hi, &consts);
                substitute_atom(des_lo, &consts);
                substitute_atom(des_hi, &consts);
            }
            Effect::Cpuid { leaf, subleaf, .. } => {
                substitute_atom(leaf, &consts);
                substitute_atom(subleaf, &consts);
            }
            Effect::Xgetbv { xcr, .. } => {
                substitute_atom(xcr, &consts);
            }
            Effect::VLoad256 { addr, .. } | Effect::VStore256 { addr, .. } => {
                substitute_atom(addr, &consts);
            }
            Effect::VIntShift { count, .. } => {
                substitute_atom(count, &consts);
            }
            _ => {}
        }
    }
    match &mut block.terminator {
        Terminator::Branch { cond, .. } => {
            substitute_atom(cond, &consts);
        }
        Terminator::Exit { status } => {
            substitute_atom(status, &consts);
        }
        Terminator::IndirectCall { target, .. } | Terminator::IndirectJump { target, .. } => {
            substitute_atom(target, &consts);
        }
        Terminator::Syscall { args, set_regs, .. } => {
            for a in args {
                substitute_atom(a, &consts);
            }
            for (_, a) in set_regs {
                substitute_atom(a, &consts);
            }
        }
        _ => {}
    }
}

/// Pass 2: Backward dead-flag-write elimination within a single basic block.
/// If a `WriteFlag { name }` is unconditionally overwritten before any `ReadFlag { name }`
/// (and before block exit), the earlier write is dead and safely removed.
fn eliminate_dead_flag_writes(block: &mut Block, stats: &mut OptStats) {
    let mut overwritten: HashSet<String> = HashSet::new();
    let mut keep = vec![true; block.effects.len()];
    for (idx, eff) in block.effects.iter().enumerate().rev() {
        match eff {
            Effect::ReadFlag { name, .. } => {
                overwritten.remove(name);
            }
            Effect::WriteFlag { name, .. } => {
                if overwritten.contains(name) {
                    keep[idx] = false;
                    stats.dead_flags_removed += 1;
                } else {
                    overwritten.insert(name.clone());
                }
            }
            Effect::WriteFlagSelect { name, .. } => {
                if overwritten.contains(name) {
                    keep[idx] = false;
                    stats.dead_flags_removed += 1;
                } else {
                    overwritten.insert(name.clone());
                }
            }
            _ => {}
        }
    }
    let mut idx = 0;
    block.effects.retain(|_| {
        let k = keep[idx];
        idx += 1;
        k
    });
}

/// Pass 3: Dead pure SSA effect elimination (backward liveness on block-local SSA IDs).
fn eliminate_dead_ssa_effects(block: &mut Block, stats: &mut OptStats) {
    let mut used: HashSet<u16> = HashSet::new();
    match &block.terminator {
        Terminator::Branch { cond, .. } => collect_atom_uses(cond, &mut used),
        Terminator::Exit { status } => collect_atom_uses(status, &mut used),
        Terminator::IndirectCall { target, .. } | Terminator::IndirectJump { target, .. } => {
            collect_atom_uses(target, &mut used)
        }
        Terminator::Syscall { args, set_regs, .. } => {
            for a in args {
                collect_atom_uses(a, &mut used);
            }
            for (_, a) in set_regs {
                collect_atom_uses(a, &mut used);
            }
        }
        _ => {}
    }

    let mut keep = vec![true; block.effects.len()];
    for (idx, eff) in block.effects.iter().enumerate().rev() {
        let is_pure_dead = match eff {
            Effect::Alu { out, flags, .. } => {
                !used.contains(&out.id) && flags.iter().all(|(_, f)| !used.contains(&f.id))
            }
            Effect::BoolNot { out, .. }
            | Effect::Cast { out, .. }
            | Effect::Select { out, .. }
            | Effect::MulHigh { out, .. }
            | Effect::BitOp { out, .. }
            | Effect::BitDeposit { out, .. } => !used.contains(&out.id),
            Effect::AluCarry { out, flags, .. } => {
                !used.contains(&out.id) && flags.iter().all(|(_, f)| !used.contains(&f.id))
            }
            _ => false,
        };
        if is_pure_dead {
            keep[idx] = false;
            stats.dead_effects_removed += 1;
            continue;
        }
        // Mark operands of kept effects as used.
        match eff {
            Effect::WriteReg { src, .. }
            | Effect::WriteFlag { src: Some(src), .. }
            | Effect::Cast { src, .. }
            | Effect::BoolNot { src, .. }
            | Effect::Push64 { src, .. }
            | Effect::FsStore { src, .. }
            | Effect::CheckTarget { src, .. }
            | Effect::VMovD { src, .. }
            | Effect::VF64FromInt { src, .. }
            | Effect::VF32FromInt { src, .. } => collect_atom_uses(src, &mut used),
            Effect::WriteFlagSelect { cond, yes, no, .. } => {
                collect_atom_uses(cond, &mut used);
                if let Some(y) = yes {
                    collect_atom_uses(y, &mut used);
                }
                if let Some(n) = no {
                    collect_atom_uses(n, &mut used);
                }
            }
            Effect::Alu { lhs, rhs, .. } | Effect::MulHigh { lhs, rhs, .. } => {
                collect_atom_uses(lhs, &mut used);
                collect_atom_uses(rhs, &mut used);
            }
            Effect::Div { lhs, high, rhs, .. } => {
                collect_atom_uses(lhs, &mut used);
                collect_atom_uses(high, &mut used);
                collect_atom_uses(rhs, &mut used);
            }
            Effect::Select { cond, yes, no, .. } => {
                collect_atom_uses(cond, &mut used);
                collect_atom_uses(yes, &mut used);
                collect_atom_uses(no, &mut used);
            }
            Effect::Load { addr, .. }
            | Effect::VLoad { addr, .. }
            | Effect::VLoadD { addr, .. }
            | Effect::VLoadQ { addr, .. }
            | Effect::VStore { addr, .. }
            | Effect::VStoreQ { addr, .. }
            | Effect::VStoreD { addr, .. } => collect_atom_uses(addr, &mut used),
            Effect::Store { addr, src } => {
                collect_atom_uses(addr, &mut used);
                collect_atom_uses(src, &mut used);
            }
            Effect::F80 { ins, .. } => {
                for a in ins {
                    collect_atom_uses(a, &mut used);
                }
            }
            Effect::BitOp { src, .. }
            | Effect::GsStore { src, .. }
            | Effect::WriteMxcsr { src } => collect_atom_uses(src, &mut used),
            Effect::BitDeposit { src, mask, .. } => {
                collect_atom_uses(src, &mut used);
                collect_atom_uses(mask, &mut used);
            }
            Effect::AluCarry {
                lhs, rhs, carry_in, ..
            } => {
                collect_atom_uses(lhs, &mut used);
                collect_atom_uses(rhs, &mut used);
                collect_atom_uses(carry_in, &mut used);
            }
            Effect::AtomicRmw { addr, src, .. } => {
                collect_atom_uses(addr, &mut used);
                collect_atom_uses(src, &mut used);
            }
            Effect::CmpXchg {
                addr,
                expected,
                desired,
                ..
            } => {
                collect_atom_uses(addr, &mut used);
                collect_atom_uses(expected, &mut used);
                collect_atom_uses(desired, &mut used);
            }
            Effect::CmpXchg128 {
                addr,
                exp_lo,
                exp_hi,
                des_lo,
                des_hi,
                ..
            } => {
                collect_atom_uses(addr, &mut used);
                collect_atom_uses(exp_lo, &mut used);
                collect_atom_uses(exp_hi, &mut used);
                collect_atom_uses(des_lo, &mut used);
                collect_atom_uses(des_hi, &mut used);
            }
            Effect::Cpuid { leaf, subleaf, .. } => {
                collect_atom_uses(leaf, &mut used);
                collect_atom_uses(subleaf, &mut used);
            }
            Effect::Xgetbv { xcr, .. } => collect_atom_uses(xcr, &mut used),
            Effect::VLoad256 { addr, .. } | Effect::VStore256 { addr, .. } => {
                collect_atom_uses(addr, &mut used);
            }
            Effect::VIntShift { count, .. } => collect_atom_uses(count, &mut used),
            _ => {}
        }
    }
    let mut idx = 0;
    block.effects.retain(|_| {
        let k = keep[idx];
        idx += 1;
        k
    });
}

/// Pass 4: Prune unreachable blocks via BFS from `program.entry`.
fn prune_unreachable_blocks(program: &mut Program, stats: &mut OptStats) {
    let by_key: BTreeMap<Key, usize> = program
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.key.clone(), i))
        .collect();
    let mut reachable: BTreeSet<Key> = BTreeSet::new();
    let mut queue: VecDeque<Key> = VecDeque::new();
    reachable.insert(program.entry.clone());
    queue.push_back(program.entry.clone());

    while let Some(k) = queue.pop_front() {
        let Some(&idx) = by_key.get(&k) else {
            continue;
        };
        let mut push = |target: &Key| {
            if reachable.insert(target.clone()) {
                queue.push_back(target.clone());
            }
        };
        match &program.blocks[idx].terminator {
            Terminator::Goto { target }
            | Terminator::Ret { target, .. }
            | Terminator::LinkRet { target, .. } => push(target),
            Terminator::Branch { yes, no, .. } => {
                push(yes);
                push(no);
            }
            Terminator::Call {
                target, return_pc, ..
            }
            | Terminator::LinkCall {
                target, return_pc, ..
            } => {
                push(target);
                // Also preserve return continuation in the caller's context.
                let mut cont_ctx = k.context.clone();
                if cont_ctx.last() == Some(return_pc) {
                    cont_ctx.pop();
                }
                push(&Key {
                    pc: *return_pc,
                    context: k.context.clone(),
                });
            }
            Terminator::DynamicCall {
                target,
                continuation,
                ..
            } => {
                push(target);
                push(continuation);
            }
            Terminator::DynamicRet { allowed, .. } => {
                for t in allowed {
                    push(t);
                }
            }
            Terminator::IndirectCall {
                continuation,
                allowed,
                ..
            } => {
                push(continuation);
                if allowed.is_empty() {
                    for b in &program.blocks {
                        if b.key.context.is_empty() {
                            push(&b.key);
                        }
                    }
                } else {
                    for t in allowed {
                        push(t);
                    }
                }
            }
            Terminator::IndirectJump { allowed, .. } => {
                if allowed.is_empty() {
                    for b in &program.blocks {
                        if b.key.context.is_empty() {
                            push(&b.key);
                        }
                    }
                } else {
                    for t in allowed {
                        push(t);
                    }
                }
            }
            Terminator::Syscall { next, .. } => push(next),
            Terminator::Exit { .. }
            | Terminator::GuestTrap
            | Terminator::UnimplementedTrap { .. } => {}
        }
    }

    let before = program.blocks.len();
    program.blocks.retain(|b| reachable.contains(&b.key));
    stats.unreachable_blocks_removed += before - program.blocks.len();
}

/// Run all verified optimization passes on `program` and return the optimized clone + metrics.
pub fn optimize_program(program: &Program) -> (Program, OptStats) {
    let mut out = program.clone();
    let mut stats = OptStats::default();
    for block in &mut out.blocks {
        fold_constants_in_block(block, &mut stats);
        eliminate_dead_flag_writes(block, &mut stats);
        eliminate_dead_ssa_effects(block, &mut stats);
    }
    prune_unreachable_blocks(&mut out, &mut stats);
    (out, stats)
}
