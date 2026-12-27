//! Cranelift CLIF backend for `chimera-ir` (aarch64 Linux ELF object emission).
//!
//! Translates `chimera_ir::Program` into one CLIF function `chimera_entry` and
//! emits a relocatable ELF object. Companion AArch64 runtime assembly (guest
//! memory image, bounded virtual Linux services, TLS, division) is emitted by
//! [`emit_runtime_asm`]; link both with [`emit_entry_stub`] to build a full
//! executable. F80 effects remain explicitly fail-closed.

mod runtime;
mod vector;

pub use runtime::{emit_entry_stub, emit_runtime_asm};

use chimera_ir::ir::{Atom, ConstValue, Effect, Key, Program, Terminator, Ty, Value};
use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types;
use cranelift_codegen::ir::{self, AbiParam, InstBuilder, MemFlags, Signature, Type};
use cranelift_codegen::isa;
use cranelift_codegen::settings::{self, Configurable};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext};
use cranelift_module::{default_libcall_names, FuncId, Linkage, Module};
use cranelift_object::{ObjectBuilder, ObjectModule};
use std::collections::{BTreeMap, HashMap};

/// Bytes of guest state the generated entry expects (`chimera_rt_state` in the runtime).
pub const STATE_SIZE: usize = 32768;

const REG_OFF: i32 = 0;
const REG_DEF_OFF: i32 = 128;
const FLAG_OFF: i32 = 256;
const SHADOW_COUNT_OFF: i32 = 352;
const SHADOW_OFF: i32 = 360;
pub(crate) const VREG_OFF: i32 = 16744;
pub(crate) const VREG_DEF_OFF: i32 = 16;
const MAX_DYNAMIC_SHADOW: u64 = 128;
const MAX_INDIRECT_SHADOW: u64 = 1024;

/// Imported runtime functions used by the generated CLIF.
struct RuntimeFuncs {
    call_conv: ir::CallConv,
    maps: HashMap<String, FuncId>,
    services: HashMap<String, FuncId>,
    div: FuncId,
    unimplemented: FuncId,
    startup: Option<FuncId>,
}

/// Canonical flag order used by the state layout and `Flag::parse`.
const FLAG_NAMES: [&str; 6] = ["CF", "PF", "AF", "ZF", "SF", "OF"];

fn mask(bits: u8) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

fn clif_type(ty: Ty) -> Result<Type, String> {
    Ok(match ty {
        Ty::Bits(8) => types::I8,
        Ty::Bits(16) => types::I16,
        Ty::Bits(32) => types::I32,
        Ty::Bits(64) => types::I64,
        Ty::Bool => types::I8,
        other => return Err(format!("cranelift backend: unsupported type {other:?}")),
    })
}

fn bits_of(ty: Ty) -> Result<u8, String> {
    match ty {
        Ty::Bits(b) if matches!(b, 8 | 16 | 32 | 64) => Ok(b),
        other => Err(format!(
            "cranelift backend: expected integer bits type, got {other:?}"
        )),
    }
}

struct Lower<'a> {
    b: FunctionBuilder<'a>,
    blocks: BTreeMap<Key, ir::Block>,
    vals: HashMap<u16, ir::Value>,
    vvals: HashMap<u16, ir::Value>,
    fault: ir::Block,
    trap: ir::Block,
    guest_trap: ir::Block,
    regs: BTreeMap<String, usize>,
    vregs: BTreeMap<String, usize>,
    state: ir::Value,
    tls_base: ir::Value,
    funcs: RuntimeFuncs,
    unimpl_msgs: Vec<String>,
}

impl<'a> Lower<'a> {
    fn iconst(&mut self, ty: Type, v: i64) -> ir::Value {
        self.b.ins().iconst(ty, v)
    }

    fn widen(&mut self, v: ir::Value, bits: u8) -> ir::Value {
        if bits == 64 {
            v
        } else {
            self.b.ins().uextend(types::I64, v)
        }
    }

    fn atom(&mut self, a: &Atom) -> Result<ir::Value, String> {
        match a {
            Atom::Const {
                value: ConstValue::Int(x),
                ty: Ty::Bits(w),
            } => {
                let t = clif_type(Ty::Bits(*w))?;
                Ok(self.iconst(t, (*x & mask(*w)) as i64))
            }
            Atom::Const {
                value: ConstValue::Bool(x),
                ty: Ty::Bool,
            } => Ok(self.iconst(types::I8, i64::from(*x))),
            Atom::Const { value, ty } => Err(format!(
                "cranelift backend: unsupported constant {value:?} as {ty:?}"
            )),
            Atom::Value { id, ty } => {
                let v = self
                    .vals
                    .get(id)
                    .copied()
                    .ok_or_else(|| format!("cranelift backend: undefined SSA value {id}"))?;
                let want = clif_type(*ty)?;
                let got = self.b.func.dfg.value_type(v);
                if got != want {
                    return Err(format!(
                        "cranelift backend: SSA value {id} type mismatch ({got:?} vs {want:?})"
                    ));
                }
                Ok(v)
            }
        }
    }

    fn truthy(&mut self, a: &Atom) -> Result<ir::Value, String> {
        let ty = a.ty();
        let v = self.atom(a)?;
        Ok(if ty == Ty::Bool {
            v
        } else {
            self.b.ins().icmp_imm(IntCC::NotEqual, v, 0)
        })
    }

    fn guard(&mut self, ok: ir::Value) {
        let cont = self.b.create_block();
        self.b.ins().brif(ok, cont, &[], self.fault, &[]);
        self.b.switch_to_block(cont);
    }

    fn flag_idx(name: &str) -> Result<usize, String> {
        FLAG_NAMES
            .iter()
            .position(|f| *f == name)
            .ok_or_else(|| format!("cranelift backend: unknown flag {name}"))
    }

    fn read_reg64(&mut self, name: &str) -> Result<ir::Value, String> {
        let idx = *self
            .regs
            .get(name)
            .ok_or_else(|| format!("cranelift backend: undeclared register {name}"))?;
        let off = REG_OFF + (idx as i32) * 8;
        let def = self
            .b
            .ins()
            .load(types::I64, MemFlags::new(), self.state, off + 128);
        let all = self.iconst(types::I64, -1);
        let ok = self.b.ins().icmp(IntCC::Equal, def, all);
        self.guard(ok);
        Ok(self
            .b
            .ins()
            .load(types::I64, MemFlags::new(), self.state, off))
    }

    fn write_reg64(&mut self, name: &str, value: ir::Value) -> Result<(), String> {
        let idx = *self
            .regs
            .get(name)
            .ok_or_else(|| format!("cranelift backend: undeclared register {name}"))?;
        let off = REG_OFF + (idx as i32) * 8;
        self.b.ins().store(MemFlags::new(), value, self.state, off);
        let all = self.iconst(types::I64, -1);
        self.b
            .ins()
            .store(MemFlags::new(), all, self.state, off + 128);
        Ok(())
    }

    fn call_map(&mut self, name: String, addr: ir::Value, len: ir::Value) -> ir::Value {
        let fid = *self.funcs.maps.get(&name).expect("declared map helper");
        let call = self.b.ins().call(fid, &[addr, len]);
        self.b.func.dfg.inst_results(call)[0]
    }

    /// Map a guest virtual address through the companion runtime's bounded
    /// region/arena policy, branching to the fault block when unmapped.
    fn map_addr(&mut self, addr: ir::Value, width: u8, write: bool) -> ir::Value {
        let len = self.iconst(types::I64, width as i64);
        let name = runtime::map_helper_name(if write { "write" } else { "read" });
        let ptr = self.call_map(name, addr, len);
        let zero = self.iconst(types::I64, 0);
        let ok = self.b.ins().icmp(IntCC::NotEqual, ptr, zero);
        self.guard(ok);
        ptr
    }

    fn load_mem(&mut self, addr: ir::Value, ty: Type, width: u8) -> ir::Value {
        let ptr = self.map_addr(addr, width, false);
        self.b.ins().load(ty, MemFlags::new(), ptr, 0)
    }

    fn store_mem(&mut self, addr: ir::Value, value: ir::Value, width: u8) {
        let ptr = self.map_addr(addr, width, true);
        self.b.ins().store(MemFlags::new(), value, ptr, 0);
    }

    fn push64(&mut self, stack_reg: &str, value: ir::Value) -> Result<(), String> {
        let sp = self.read_reg64(stack_reg)?;
        let eight = self.iconst(types::I64, 8);
        let new_sp = self.b.ins().isub(sp, eight);
        self.store_mem(new_sp, value, 8);
        self.write_reg64(stack_reg, new_sp)
    }

    fn peek64(&mut self, stack_reg: &str) -> Result<ir::Value, String> {
        let sp = self.read_reg64(stack_reg)?;
        Ok(self.load_mem(sp, types::I64, 8))
    }

    fn write_flag(&mut self, name: &str, value: Option<ir::Value>) -> Result<(), String> {
        let idx = Self::flag_idx(name)?;
        let off = FLAG_OFF + (idx as i32) * 8;
        match value {
            Some(v) => {
                let v64 = self.b.ins().uextend(types::I64, v);
                self.b.ins().store(MemFlags::new(), v64, self.state, off);
                let one = self.iconst(types::I64, 1);
                self.b
                    .ins()
                    .store(MemFlags::new(), one, self.state, off + 48);
            }
            None => {
                let zero = self.iconst(types::I64, 0);
                self.b.ins().store(MemFlags::new(), zero, self.state, off);
                self.b
                    .ins()
                    .store(MemFlags::new(), zero, self.state, off + 48);
            }
        }
        Ok(())
    }

    fn read_flag(&mut self, name: &str) -> Result<ir::Value, String> {
        let idx = Self::flag_idx(name)?;
        let off = FLAG_OFF + (idx as i32) * 8;
        let def = self
            .b
            .ins()
            .load(types::I64, MemFlags::new(), self.state, off + 48);
        let zero = self.iconst(types::I64, 0);
        let ok = self.b.ins().icmp(IntCC::NotEqual, def, zero);
        self.guard(ok);
        let v64 = self
            .b
            .ins()
            .load(types::I64, MemFlags::new(), self.state, off);
        Ok(self.b.ins().ireduce(types::I8, v64))
    }

    /// FS-relative guest address (`x26 + disp`), matching codegen's bounds policy.
    fn fs_addr(&mut self, disp: i64, width: u8) -> Result<ir::Value, String> {
        let base = self.tls_base;
        let zero = self.iconst(types::I64, 0);
        let has_tls = self.b.ins().icmp(IntCC::NotEqual, base, zero);
        self.guard(has_tls);
        let addr = self.b.ins().iadd_imm(base, disp);
        let forward = disp >= 0;
        let ge = self.b.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, addr, base);
        let ok = if forward { ge } else { self.b.ins().icmp(IntCC::UnsignedLessThanOrEqual, addr, base) };
        self.guard(ok);
        let limit = self.iconst(types::I64, (1i64 << 47) - (width / 8) as i64);
        let within = self.b.ins().icmp(IntCC::UnsignedLessThanOrEqual, addr, limit);
        self.guard(within);
        Ok(addr)
    }

    #[allow(clippy::too_many_arguments)]
    fn flag_value(
        &mut self,
        op: &str,
        kind: &str,
        width: u8,
        a64: ir::Value,
        b64: ir::Value,
        rm: ir::Value,
        r64: ir::Value,
    ) -> Result<ir::Value, String> {
        let sign_bit = 1u64 << (width - 1);
        let is_logic = matches!(op, "and" | "or" | "xor");
        Ok(match kind {
            "zero" => self.b.ins().icmp_imm(IntCC::Equal, rm, 0),
            "sign" => {
                let sb = self.iconst(types::I64, sign_bit as i64);
                let t = self.b.ins().band(rm, sb);
                self.b.ins().icmp_imm(IntCC::NotEqual, t, 0)
            }
            "parity" => {
                let ff = self.iconst(types::I64, 0xff);
                let low = self.b.ins().band(rm, ff);
                let pc = self.b.ins().popcnt(low);
                let one = self.iconst(types::I64, 1);
                let bit = self.b.ins().band(pc, one);
                self.b.ins().icmp_imm(IntCC::Equal, bit, 0)
            }
            "carry" if is_logic => self.iconst(types::I8, 0),
            "overflow" if is_logic => self.iconst(types::I8, 0),
            "carry" if op == "add" => {
                if width == 64 {
                    self.b.ins().icmp(IntCC::UnsignedLessThan, r64, a64)
                } else {
                    let sh = self.iconst(types::I64, width as i64);
                    let c = self.b.ins().ushr(r64, sh);
                    let one = self.iconst(types::I64, 1);
                    let c = self.b.ins().band(c, one);
                    self.b.ins().icmp_imm(IntCC::NotEqual, c, 0)
                }
            }
            "borrow" if op == "sub" => self.b.ins().icmp(IntCC::UnsignedLessThan, a64, b64),
            "overflow" if op == "add" => {
                let sb = self.iconst(types::I64, sign_bit as i64);
                let x1 = self.b.ins().bxor(a64, rm);
                let x2 = self.b.ins().bxor(b64, rm);
                let t = self.b.ins().band(x1, x2);
                let t = self.b.ins().band(t, sb);
                self.b.ins().icmp_imm(IntCC::NotEqual, t, 0)
            }
            "overflow" if op == "sub" => {
                let sb = self.iconst(types::I64, sign_bit as i64);
                let x1 = self.b.ins().bxor(a64, b64);
                let x2 = self.b.ins().bxor(a64, rm);
                let t = self.b.ins().band(x1, x2);
                let t = self.b.ins().band(t, sb);
                self.b.ins().icmp_imm(IntCC::NotEqual, t, 0)
            }
            "aux" if op == "add" => {
                let f = self.iconst(types::I64, 0xf);
                let lo = self.b.ins().band(a64, f);
                let hi = self.b.ins().band(b64, f);
                let s = self.b.ins().iadd(lo, hi);
                self.b.ins().icmp_imm(IntCC::UnsignedGreaterThan, s, 0xf)
            }
            "aux" if op == "sub" => {
                let f = self.iconst(types::I64, 0xf);
                let lo = self.b.ins().band(a64, f);
                let hi = self.b.ins().band(b64, f);
                self.b.ins().icmp(IntCC::UnsignedLessThan, lo, hi)
            }
            other => {
                return Err(format!(
                    "cranelift backend: alu op {op} does not produce flag {other}"
                ))
            }
        })
    }

    fn emit_alu(
        &mut self,
        op: &str,
        width: u8,
        lhs: &Atom,
        rhs: &Atom,
        flag_specs: &[(String, Value)],
    ) -> Result<ir::Value, String> {
        let lv = self.atom(lhs)?;
        let rv = self.atom(rhs)?;
        let a64 = self.widen(lv, width);
        let b64 = self.widen(rv, width);
        let m = self.iconst(types::I64, mask(width) as i64);
        let (r64, rm) = match op {
            "add" => {
                let r = self.b.ins().iadd(a64, b64);
                let rm = if width == 64 {
                    r
                } else {
                    self.b.ins().band(r, m)
                };
                (r, rm)
            }
            "sub" => {
                let r = self.b.ins().isub(a64, b64);
                let rm = if width == 64 {
                    r
                } else {
                    self.b.ins().band(r, m)
                };
                (r, rm)
            }
            "and" | "or" | "xor" => {
                let r = match op {
                    "and" => self.b.ins().band(a64, b64),
                    "or" => self.b.ins().bor(a64, b64),
                    _ => self.b.ins().bxor(a64, b64),
                };
                (r, r)
            }
            "mul" => {
                let r = self.b.ins().imul(a64, b64);
                let rm = if width == 64 {
                    r
                } else {
                    self.b.ins().band(r, m)
                };
                (r, rm)
            }
            "shl" | "lshr" | "ashr" => {
                if width != 32 && width != 64 {
                    return Err("cranelift backend: shift width must be 32 or 64".into());
                }
                let cmask = self.iconst(types::I64, width as i64 - 1);
                let n = self.b.ins().band(b64, cmask);
                let r = match op {
                    "shl" => self.b.ins().ishl(a64, n),
                    "lshr" => self.b.ins().ushr(a64, n),
                    _ => {
                        let signed = if width == 64 {
                            a64
                        } else {
                            let sh = self.iconst(types::I64, 64 - width as i64);
                            let t = self.b.ins().ishl(a64, sh);
                            self.b.ins().sshr(t, sh)
                        };
                        self.b.ins().sshr(signed, n)
                    }
                };
                let rm = if width == 64 {
                    r
                } else {
                    self.b.ins().band(r, m)
                };
                (r, rm)
            }
            other => return Err(format!("cranelift backend: unsupported alu op {other}")),
        };
        for (kind, dst) in flag_specs {
            let fv = self.flag_value(op, kind, width, a64, b64, rm, r64)?;
            self.vals.insert(dst.id, fv);
        }
        let iw = clif_type(Ty::Bits(width))?;
        Ok(if width == 64 {
            rm
        } else {
            self.b.ins().ireduce(iw, rm)
        })
    }

    fn emit_cast(&mut self, src: &Atom, out_ty: Ty, kind: &str) -> Result<ir::Value, String> {
        let old = bits_of(src.ty())?;
        let new = bits_of(out_ty)?;
        let v = self.atom(src)?;
        let v64 = self.widen(v, old);
        let mnew = self.iconst(types::I64, mask(new) as i64);
        let res64 = match kind {
            "trunc" | "zext" => self.b.ins().band(v64, mnew),
            "sext" => {
                let sh = self.iconst(types::I64, 64 - old as i64);
                let t = self.b.ins().ishl(v64, sh);
                let s = self.b.ins().sshr(t, sh);
                self.b.ins().band(s, mnew)
            }
            other => return Err(format!("cranelift backend: bad cast kind {other}")),
        };
        let ty = clif_type(out_ty)?;
        Ok(if new == 64 {
            res64
        } else {
            self.b.ins().ireduce(ty, res64)
        })
    }

    fn block_for(&self, key: &Key) -> Result<ir::Block, String> {
        self.blocks
            .get(key)
            .copied()
            .ok_or_else(|| format!("cranelift backend: missing block for pc 0x{:x}", key.pc))
    }

    fn dispatch_chain(&mut self, target_pc: ir::Value, candidates: &[Key]) -> Result<(), String> {
        // Compare target_pc against each candidate pc; jump on match, fault otherwise.
        for key in candidates {
            let pc = self.iconst(types::I64, key.pc as i64);
            let eq = self.b.ins().icmp(IntCC::Equal, target_pc, pc);
            let next = self.b.create_block();
            let hit = self.block_for(key)?;
            self.b.ins().brif(eq, hit, &[], next, &[]);
            self.b.switch_to_block(next);
        }
        self.b.ins().jump(self.fault, &[]);
        Ok(())
    }

    fn push_shadow(
        &mut self,
        limit: u64,
        pc_value: ir::Value,
        sp: ir::Value,
    ) -> Result<(), String> {
        let count = self
            .b
            .ins()
            .load(types::I64, MemFlags::new(), self.state, SHADOW_COUNT_OFF);
        let lim = self.iconst(types::I64, limit as i64);
        let ok = self.b.ins().icmp(IntCC::UnsignedLessThan, count, lim);
        self.guard(ok);
        let base = self.b.ins().ishl_imm(count, 4);
        let base = self.b.ins().iadd(self.state, base);
        self.b
            .ins()
            .store(MemFlags::new(), pc_value, base, SHADOW_OFF);
        self.b
            .ins()
            .store(MemFlags::new(), sp, base, SHADOW_OFF + 8);
        let next = self.b.ins().iadd_imm(count, 1);
        self.b
            .ins()
            .store(MemFlags::new(), next, self.state, SHADOW_COUNT_OFF);
        Ok(())
    }

    fn emit_effects(&mut self, effects: &[Effect]) -> Result<(), String> {
        for effect in effects {
            self.emit_effect(effect)?;
        }
        Ok(())
    }

    fn emit_effect(&mut self, effect: &Effect) -> Result<(), String> {
        match effect {
            Effect::ReadReg { out, reg, lsb } => {
                let idx = *self
                    .regs
                    .get(reg)
                    .ok_or_else(|| format!("cranelift backend: undeclared register {reg}"))?;
                let bits = bits_of(out.ty)?;
                let field = mask(bits).checked_shl(*lsb as u32).unwrap_or(0);
                let off = REG_OFF + (idx as i32) * 8;
                let def = self
                    .b
                    .ins()
                    .load(types::I64, MemFlags::new(), self.state, off + 128);
                let fconst = self.iconst(types::I64, field as i64);
                let masked = self.b.ins().band(def, fconst);
                let ok = self.b.ins().icmp(IntCC::Equal, masked, fconst);
                self.guard(ok);
                let raw = self
                    .b
                    .ins()
                    .load(types::I64, MemFlags::new(), self.state, off);
                let shifted = if *lsb == 0 {
                    raw
                } else {
                    let sh = self.iconst(types::I64, *lsb as i64);
                    self.b.ins().ushr(raw, sh)
                };
                let m = self.iconst(types::I64, mask(bits) as i64);
                let v64 = self.b.ins().band(shifted, m);
                let ty = clif_type(out.ty)?;
                let v = if bits == 64 {
                    v64
                } else {
                    self.b.ins().ireduce(ty, v64)
                };
                self.vals.insert(out.id, v);
            }
            Effect::WriteReg {
                reg,
                src,
                policy,
                lsb,
            } => {
                let idx = *self
                    .regs
                    .get(reg)
                    .ok_or_else(|| format!("cranelift backend: undeclared register {reg}"))?;
                let bits = bits_of(src.ty())?;
                let v = self.atom(src)?;
                let v64 = self.widen(v, bits);
                let m = self.iconst(types::I64, mask(bits) as i64);
                let value = self.b.ins().band(v64, m);
                let off = REG_OFF + (idx as i32) * 8;
                match policy.as_str() {
                    "replace" | "zero_extend" => {
                        self.b.ins().store(MemFlags::new(), value, self.state, off);
                        let all = self.iconst(types::I64, -1);
                        self.b
                            .ins()
                            .store(MemFlags::new(), all, self.state, off + 128);
                    }
                    "merge" => {
                        let field = mask(bits).checked_shl(*lsb as u32).unwrap_or(0);
                        let fconst = self.iconst(types::I64, field as i64);
                        let old = self
                            .b
                            .ins()
                            .load(types::I64, MemFlags::new(), self.state, off);
                        let inv = self.b.ins().bnot(fconst);
                        let keep = self.b.ins().band(old, inv);
                        let placed = if *lsb == 0 {
                            value
                        } else {
                            let sh = self.iconst(types::I64, *lsb as i64);
                            self.b.ins().ishl(value, sh)
                        };
                        let newv = self.b.ins().bor(keep, placed);
                        self.b.ins().store(MemFlags::new(), newv, self.state, off);
                        let def =
                            self.b
                                .ins()
                                .load(types::I64, MemFlags::new(), self.state, off + 128);
                        let ndef = self.b.ins().bor(def, fconst);
                        self.b
                            .ins()
                            .store(MemFlags::new(), ndef, self.state, off + 128);
                    }
                    other => return Err(format!("cranelift backend: bad write policy {other}")),
                }
            }
            Effect::ReadFlag { out, name } => {
                let v = self.read_flag(name)?;
                self.vals.insert(out.id, v);
            }
            Effect::WriteFlag { name, src } => {
                let v = match src {
                    Some(a) => Some(self.truthy(a)?),
                    None => None,
                };
                self.write_flag(name, v)?;
            }
            Effect::WriteFlagSelect {
                name,
                cond,
                yes,
                no,
            } => {
                let c = self.truthy(cond)?;
                let (yv, yd) = match yes {
                    Some(a) => {
                        let v = self.truthy(a)?;
                        (v, self.iconst(types::I8, 1))
                    }
                    None => (self.iconst(types::I8, 0), self.iconst(types::I8, 0)),
                };
                let (nv, nd) = match no {
                    Some(a) => {
                        let v = self.truthy(a)?;
                        (v, self.iconst(types::I8, 1))
                    }
                    None => (self.iconst(types::I8, 0), self.iconst(types::I8, 0)),
                };
                let sv = self.b.ins().select(c, yv, nv);
                let sd = self.b.ins().select(c, yd, nd);
                let idx = Self::flag_idx(name)?;
                let off = FLAG_OFF + (idx as i32) * 8;
                let v64 = self.b.ins().uextend(types::I64, sv);
                let d64 = self.b.ins().uextend(types::I64, sd);
                self.b.ins().store(MemFlags::new(), v64, self.state, off);
                self.b
                    .ins()
                    .store(MemFlags::new(), d64, self.state, off + 48);
            }
            Effect::Alu {
                out,
                alu,
                lhs,
                rhs,
                flags,
            } => {
                let width = bits_of(out.ty)?;
                let v = self.emit_alu(alu, width, lhs, rhs, flags)?;
                self.vals.insert(out.id, v);
            }
            Effect::MulHigh { out, lhs, rhs } => {
                let w = bits_of(out.ty)?;
                if !matches!(w, 32 | 64) || lhs.ty() != out.ty || rhs.ty() != out.ty {
                    return Err("cranelift backend: invalid MulHigh width".into());
                }
                let lv = self.atom(lhs)?;
                let rv = self.atom(rhs)?;
                let hi = if w == 64 {
                    self.b.ins().umulhi(lv, rv)
                } else {
                    let a = self.widen(lv, 32);
                    let b = self.widen(rv, 32);
                    let prod = self.b.ins().imul(a, b);
                    let hi64 = self.b.ins().ushr_imm(prod, 32);
                    self.b.ins().ireduce(types::I32, hi64)
                };
                self.vals.insert(out.id, hi);
            }
            Effect::Div {
                out,
                lhs,
                high,
                rhs,
                signed,
                remainder,
            } => {
                let w = bits_of(out.ty)?;
                if !matches!(w, 16 | 32 | 64)
                    || [lhs, high, rhs].iter().any(|a| a.ty() != out.ty)
                {
                    return Err("cranelift backend: invalid Div width".into());
                }
                let a = self.widen(self.atom(lhs)?, w);
                let h = self.widen(self.atom(high)?, w);
                let d = self.widen(self.atom(rhs)?, w);
                let res = if w == 64 {
                    let flags = u8::from(*signed) | (u8::from(*remainder) << 1);
                    let slot = self.b.create_sized_stack_slot(ir::StackSlotData::new(
                        ir::StackSlotKind::ExplicitSlot,
                        8,
                    ));
                    let out_ptr = self.b.ins().stack_addr(types::I64, slot, 0);
                    let f = self.iconst(types::I64, flags as i64);
                    let call = self.b.ins().call(self.funcs.div, &[a, h, d, f, out_ptr]);
                    let status = self.b.func.dfg.inst_results(call)[0];
                    let zero = self.iconst(types::I32, 0);
                    let ok = self.b.ins().icmp(IntCC::Equal, status, zero);
                    self.guard(ok);
                    self.b.ins().load(types::I64, MemFlags::new(), out_ptr, 0)
                } else {
                    let sh = self.iconst(types::I64, w as i64);
                    let shifted_h = self.b.ins().ishl(h, sh);
                    let concat = self.b.ins().bor(a, shifted_h);
                    let dividend = if *signed && w == 16 {
                        self.b.ins().sextend(types::I64, self.b.ins().ireduce(types::I32, concat))
                    } else {
                        concat
                    };
                    let divisor = if *signed {
                        let ty = clif_type(out.ty)?;
                        self.b.ins().sextend(types::I64, self.b.ins().ireduce(ty, d))
                    } else {
                        d
                    };
                    let zero = self.iconst(types::I64, 0);
                    let dz = self.b.ins().icmp(IntCC::NotEqual, divisor, zero);
                    self.guard(dz);
                    let q = if *signed {
                        self.b.ins().sdiv(dividend, divisor)
                    } else {
                        self.b.ins().udiv(dividend, divisor)
                    };
                    let ty = clif_type(out.ty)?;
                    let q_trunc = if *signed {
                        self.b.ins().sextend(types::I64, self.b.ins().ireduce(ty, q))
                    } else {
                        let m = self.iconst(types::I64, mask(w) as i64);
                        self.b.ins().band(q, m)
                    };
                    let fits = self.b.ins().icmp(IntCC::Equal, q_trunc, q);
                    self.guard(fits);
                    let raw = if *remainder {
                        self.b.ins().isub(dividend, self.b.ins().imul(q, divisor))
                    } else {
                        q
                    };
                    let m = self.iconst(types::I64, mask(w) as i64);
                    let masked = self.b.ins().band(raw, m);
                    if w == 64 {
                        masked
                    } else {
                        self.b.ins().ireduce(ty, masked)
                    }
                };
                self.vals.insert(out.id, res);
            }
            Effect::Cast { out, src, kind } => {
                let v = self.emit_cast(src, out.ty, kind)?;
                self.vals.insert(out.id, v);
            }
            Effect::BoolNot { out, src } => {
                let v = self.truthy(src)?;
                let r = self.b.ins().icmp_imm(IntCC::Equal, v, 0);
                self.vals.insert(out.id, r);
            }
            Effect::Select { out, cond, yes, no } => {
                let c = self.truthy(cond)?;
                let y = self.atom(yes)?;
                let n = self.atom(no)?;
                let r = self.b.ins().select(c, y, n);
                self.vals.insert(out.id, r);
            }
            Effect::Load { out, addr } => {
                let w = bits_of(out.ty)?;
                let a = self.atom(addr)?;
                let a64 = self.widen(a, bits_of(addr.ty()).unwrap_or(64));
                let ty = clif_type(out.ty)?;
                let v = self.load_mem(a64, ty, w / 8);
                self.vals.insert(out.id, v);
            }
            Effect::Store { addr, src } => {
                let w = bits_of(src.ty())?;
                let a = self.atom(addr)?;
                let a64 = self.widen(a, bits_of(addr.ty()).unwrap_or(64));
                let v = self.atom(src)?;
                self.store_mem(a64, v, w / 8);
            }
            Effect::Push64 { stack_reg, src } => {
                let v = self.atom(src)?;
                let v64 = self.widen(v, bits_of(src.ty()).unwrap_or(64));
                self.push64(stack_reg, v64)?;
            }
            Effect::Pop64 { out, stack_reg } => {
                let v = self.peek64(stack_reg)?;
                let sp = self.read_reg64(stack_reg)?;
                let eight = self.iconst(types::I64, 8);
                let sp2 = self.b.ins().iadd(sp, eight);
                self.write_reg64(stack_reg, sp2)?;
                self.vals.insert(out.id, v);
            }
            Effect::CheckTarget { src, expected } => {
                let v = self.atom(src)?;
                let v64 = self.widen(v, bits_of(src.ty()).unwrap_or(64));
                let e = self.iconst(types::I64, *expected as i64);
                let ok = self.b.ins().icmp(IntCC::Equal, v64, e);
                self.guard(ok);
            }
            Effect::FsLoad { out, disp } => {
                let w = bits_of(out.ty)?;
                let addr = self.fs_addr(*disp, w)?;
                let v = self.load_mem(addr, clif_type(out.ty)?, w / 8);
                self.vals.insert(out.id, v);
            }
            Effect::FsStore { disp, src } => {
                let w = bits_of(src.ty())?;
                let addr = self.fs_addr(*disp, w)?;
                let v = self.atom(src)?;
                self.store_mem(addr, v, w / 8);
            }
            other if matches!(
                other,
                Effect::VReadReg { .. }
                    | Effect::VWriteReg { .. }
                    | Effect::VConst { .. }
                    | Effect::VMovD { .. }
                    | Effect::VXor { .. }
                    | Effect::VAnd { .. }
                    | Effect::VOr { .. }
                    | Effect::VUnpackLo8 { .. }
                    | Effect::VUnpackLo16 { .. }
                    | Effect::VUnpackLo64 { .. }
                    | Effect::VPcmpeqB { .. }
                    | Effect::VPaddD { .. }
                    | Effect::VPminUB { .. }
                    | Effect::VPminSW { .. }
                    | Effect::VPsllDImm { .. }
                    | Effect::VPsraDImm { .. }
                    | Effect::VPsrlDImm { .. }
                    | Effect::VAddPD { .. }
                    | Effect::VMulPD { .. }
                    | Effect::VSubPD { .. }
                    | Effect::VPextrW { .. }
                    | Effect::VPmovmskb { .. }
                    | Effect::VF64CmpMask { .. }
                    | Effect::VShuffleLo16 { .. }
                    | Effect::VShuffle32 { .. }
                    | Effect::VLoad { .. }
                    | Effect::VLoadD { .. }
                    | Effect::VLoadQ { .. }
                    | Effect::VMovSD { .. }
                    | Effect::VMovSS { .. }
                    | Effect::VF64Bin { .. }
                    | Effect::VF64Sqrt { .. }
                    | Effect::VF64Cmp { .. }
                    | Effect::VF64FromInt { .. }
                    | Effect::VF64ToInt { .. }
                    | Effect::VF32Bin { .. }
                    | Effect::VF32Sqrt { .. }
                    | Effect::VF32Cmp { .. }
                    | Effect::VF32FromInt { .. }
                    | Effect::VF32ToInt { .. }
                    | Effect::VF64ToF32 { .. }
                    | Effect::VF32ToF64 { .. }
                    | Effect::VF64Round { .. }
                    | Effect::VStoreQ { .. }
                    | Effect::VStoreD { .. }
                    | Effect::VMulUDQ { .. }
                    | Effect::VUnpackLo32 { .. }
                    | Effect::VCmpGt32 { .. }
                    | Effect::VPandN { .. }
                    | Effect::VExtractD { .. }
                    | Effect::VStore { .. }
            ) => self.emit_vector_effect(other),
            other => {
                return Err(format!(
                    "cranelift backend: effect {other:?} is not lowered yet"
                ))
            }
        }
        Ok(())
    }

    fn emit_terminator(&mut self, term: &Terminator) -> Result<(), String> {
        match term {
            Terminator::Goto { target } => {
                let t = self.block_for(target)?;
                self.b.ins().jump(t, &[]);
            }
            Terminator::Branch { cond, yes, no } => {
                let c = self.truthy(cond)?;
                let y = self.block_for(yes)?;
                let n = self.block_for(no)?;
                self.b.ins().brif(c, y, &[], n, &[]);
            }
            Terminator::Call {
                target,
                return_pc,
                stack_reg,
            } => {
                let pc = self.iconst(types::I64, *return_pc as i64);
                self.push64(stack_reg, pc)?;
                let t = self.block_for(target)?;
                self.b.ins().jump(t, &[]);
            }
            Terminator::Ret {
                target,
                expected,
                stack_reg,
            } => {
                let top = self.peek64(stack_reg)?;
                let exp = self.iconst(types::I64, *expected as i64);
                let ok = self.b.ins().icmp(IntCC::Equal, top, exp);
                self.guard(ok);
                let sp = self.read_reg64(stack_reg)?;
                let eight = self.iconst(types::I64, 8);
                let sp2 = self.b.ins().iadd(sp, eight);
                self.write_reg64(stack_reg, sp2)?;
                let t = self.block_for(target)?;
                self.b.ins().jump(t, &[]);
            }
            Terminator::LinkCall {
                target,
                return_pc,
                link_reg,
            } => {
                let pc = self.iconst(types::I64, *return_pc as i64);
                self.write_reg64(link_reg, pc)?;
                let t = self.block_for(target)?;
                self.b.ins().jump(t, &[]);
            }
            Terminator::LinkRet {
                target,
                expected,
                link_reg,
            } => {
                let v = self.read_reg64(link_reg)?;
                let exp = self.iconst(types::I64, *expected as i64);
                let ok = self.b.ins().icmp(IntCC::Equal, v, exp);
                self.guard(ok);
                let t = self.block_for(target)?;
                self.b.ins().jump(t, &[]);
            }
            Terminator::DynamicCall {
                target,
                continuation,
                stack_reg,
            } => {
                let pc = self.iconst(types::I64, continuation.pc as i64);
                self.push64(stack_reg, pc)?;
                let sp = self.read_reg64(stack_reg)?;
                self.push_shadow(MAX_DYNAMIC_SHADOW, pc, sp)?;
                let t = self.block_for(target)?;
                self.b.ins().jump(t, &[]);
            }
            Terminator::DynamicRet { allowed, stack_reg } => {
                let count =
                    self.b
                        .ins()
                        .load(types::I64, MemFlags::new(), self.state, SHADOW_COUNT_OFF);
                let zero = self.iconst(types::I64, 0);
                let has = self.b.ins().icmp(IntCC::NotEqual, count, zero);
                self.guard(has);
                let idx = self.b.ins().iadd_imm(count, -1);
                let base = self.b.ins().ishl_imm(idx, 4);
                let base = self.b.ins().iadd(self.state, base);
                let target_pc = self
                    .b
                    .ins()
                    .load(types::I64, MemFlags::new(), base, SHADOW_OFF);
                let saved_sp = self
                    .b
                    .ins()
                    .load(types::I64, MemFlags::new(), base, SHADOW_OFF + 8);
                let sp = self.read_reg64(stack_reg)?;
                let top = self.load_mem(sp, types::I64, 8);
                let mut ok = self.b.ins().icmp(IntCC::Equal, top, target_pc);
                let ok_sp = self.b.ins().icmp(IntCC::Equal, sp, saved_sp);
                ok = self.b.ins().band(ok, ok_sp);
                for key in allowed {
                    let pc = self.iconst(types::I64, key.pc as i64);
                    let eq = self.b.ins().icmp(IntCC::Equal, target_pc, pc);
                    ok = self.b.ins().bor(ok, eq);
                }
                self.guard(ok);
                let eight = self.iconst(types::I64, 8);
                let sp2 = self.b.ins().iadd(sp, eight);
                self.write_reg64(stack_reg, sp2)?;
                self.b
                    .ins()
                    .store(MemFlags::new(), idx, self.state, SHADOW_COUNT_OFF);
                self.dispatch_chain(target_pc, allowed)?;
            }
            Terminator::IndirectCall {
                target,
                continuation,
                stack_reg,
                allowed,
            } => {
                let t = self.atom(target)?;
                let dst_pc = self.widen(t, bits_of(target.ty()).unwrap_or(64));
                let candidates = self.indirect_candidates(allowed)?;
                // target validity check
                let mut ok = self.iconst(types::I8, 0);
                for key in &candidates {
                    let pc = self.iconst(types::I64, key.pc as i64);
                    let eq = self.b.ins().icmp(IntCC::Equal, dst_pc, pc);
                    ok = self.b.ins().bor(ok, eq);
                }
                self.guard(ok);
                let count =
                    self.b
                        .ins()
                        .load(types::I64, MemFlags::new(), self.state, SHADOW_COUNT_OFF);
                let lim = self.iconst(types::I64, MAX_INDIRECT_SHADOW as i64);
                let okc = self.b.ins().icmp(IntCC::UnsignedLessThan, count, lim);
                self.guard(okc);
                let pc = self.iconst(types::I64, continuation.pc as i64);
                self.push64(stack_reg, pc)?;
                let sp = self.read_reg64(stack_reg)?;
                self.push_shadow(MAX_INDIRECT_SHADOW, pc, sp)?;
                self.dispatch_chain(dst_pc, &candidates)?;
            }
            Terminator::IndirectJump { target, allowed } => {
                let t = self.atom(target)?;
                let dst_pc = self.widen(t, bits_of(target.ty()).unwrap_or(64));
                let candidates = self.indirect_candidates(allowed)?;
                self.dispatch_chain(dst_pc, &candidates)?;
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
                let arity = if matches!(service.as_str(), "read" | "write") {
                    Some(3)
                } else {
                    chimera_codegen::runtime::arity(service)
                };
                if arity != Some(args.len()) || args.iter().any(|a| a.ty() != Ty::Bits(64)) {
                    return Err(format!("cranelift backend: unsupported syscall service {service}"));
                }
                let fn_args: Vec<ir::Value> = args
                    .iter()
                    .map(|a| self.atom(a))
                    .collect::<Result<_, _>>()?;
                let fid = *self
                    .funcs
                    .services
                    .get(service)
                    .ok_or_else(|| format!("cranelift backend: missing service wrapper {service}"))?;
                let call = self.b.ins().call(fid, &fn_args);
                let retval = self.b.func.dfg.inst_results(call)[0];
                self.write_reg64(result_reg, retval)?;
                for (reg, a) in set_regs {
                    let v = self.atom(a)?;
                    let w = bits_of(a.ty())?;
                    let v64 = self.widen(v, w);
                    let m = self.iconst(types::I64, mask(w) as i64);
                    self.write_reg64(reg, self.b.ins().band(v64, m))?;
                }
                for reg in undef_regs {
                    let idx = *self
                        .regs
                        .get(reg)
                        .ok_or_else(|| format!("cranelift backend: undeclared register {reg}"))?;
                    let zero = self.iconst(types::I64, 0);
                    self.b
                        .ins()
                        .store(MemFlags::new(), zero, self.state, REG_DEF_OFF + (idx as i32) * 8);
                }
                for name in undef_flags {
                    let idx = Self::flag_idx(name)?;
                    let zero = self.iconst(types::I64, 0);
                    self.b.ins().store(
                        MemFlags::new(),
                        zero,
                        self.state,
                        FLAG_OFF + (idx as i32) * 8 + 48,
                    );
                }
                let t = self.block_for(next)?;
                self.b.ins().jump(t, &[]);
            }
            Terminator::Exit { status } => {
                let v = self.atom(status)?;
                let v64 = self.widen(v, bits_of(status.ty()).unwrap_or(64));
                let m = self.iconst(types::I64, 0xff);
                let masked = self.b.ins().band(v64, m);
                let s = self.b.ins().ireduce(types::I32, masked);
                self.b.ins().return_(&[s]);
            }
            Terminator::GuestTrap => {
                let t = self.guest_trap;
                self.b.ins().jump(t, &[]);
            }
            Terminator::UnimplementedTrap { text, .. } => {
                let idx = self
                    .unimpl_msgs
                    .iter()
                    .position(|m| m == text)
                    .ok_or("cranelift backend: missing unimplemented message")?;
                let gv = self.b.func.create_global_value(ir::GlobalValueData::Symbol {
                    name: ir::ExternalSymbol::new(format!("chimera_unimplemented_{idx}")),
                    offset: 0,
                    tls: false,
                    colocated: false,
                });
                let msg = self.b.ins().symbol_value(types::I64, gv);
                let len = self.iconst(types::I64, text.len() as i64);
                let call = self.b.ins().call(self.funcs.unimplemented, &[msg, len]);
                let status = self.b.func.dfg.inst_results(call)[0];
                self.b.ins().return_(&[status]);
            }
        }
        Ok(())
    }

    /// Blocks admitted for an indirect target: keys with an empty context, restricted
    /// to `allowed` when non-empty.
    fn indirect_candidates(&self, allowed: &[Key]) -> Result<Vec<Key>, String> {
        if allowed.is_empty() {
            Ok(self
                .blocks
                .keys()
                .filter(|k| k.context.is_empty())
                .cloned()
                .collect())
        } else {
            Ok(allowed
                .iter()
                .filter(|k| k.context.is_empty() && self.blocks.contains_key(k))
                .cloned()
                .collect())
        }
    }
}

