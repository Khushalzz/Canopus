//! Vector (SSE/NEON) effect lowering for the Cranelift backend.
//!
//! All 128-bit SSA values are carried as `I8X16` and bitcast to lane types as
//! needed. Guest vector registers live in the companion runtime's `.state`
//! block with a definedness bit, matching `chimera-codegen`.

use crate::runtime;
use crate::{Lower, VREG_DEF_OFF, VREG_OFF};
use chimera_ir::ir::{Effect, VValue};
use cranelift_codegen::ir::condcodes::{FloatCC, IntCC};
use cranelift_codegen::ir::{Endianness, InstBuilder, MemFlags, Type, types};

const VEC: Type = types::I8X16;

fn bcast_flags() -> MemFlags {
    MemFlags::new().with_endianness(Endianness::Little)
}

fn shuffle_mask(bytes: [u8; 16]) -> [u8; 16] {
    bytes
}

impl<'a> Lower<'a> {
    fn vget(&self, v: &VValue) -> Result<ir::Value, String> {
        self.vvals
            .get(&v.id)
            .copied()
            .ok_or_else(|| format!("cranelift backend: undefined vector value {}", v.id))
    }

    fn vset(&mut self, out: &VValue, v: ir::Value) {
        self.vvals.insert(out.id, v);
    }

    fn vbitcast(&mut self, v: ir::Value, ty: Type) -> ir::Value {
        if self.b.func.dfg.value_type(v) == ty {
            v
        } else {
            self.b.ins().bitcast(bcast_flags(), ty, v)
        }
    }

    fn vconst(&mut self, bytes: [u8; 16]) -> ir::Value {
        let imm = self.b.func.dfg.constants.insert(bytes.into());
        self.b.ins().vconst(VEC, imm)
    }

    fn vshuffle(&mut self, a: ir::Value, b: ir::Value, mask: [u8; 16]) -> ir::Value {
        let imm = self
            .b
            .func
            .dfg
            .constants
            .insert(Vec::from(shuffle_mask(mask)).into());
        self.b.ins().shuffle(a, b, imm)
    }

    fn vzero(&mut self) -> ir::Value {
        self.vconst([0; 16])
    }

    fn vread_reg(&mut self, reg: &str) -> Result<ir::Value, String> {
        let idx = *self
            .vregs
            .get(reg)
            .ok_or_else(|| format!("cranelift backend: undeclared vector register {reg}"))?;
        let off = VREG_OFF + (idx as i32) * 24;
        let def = self
            .b
            .ins()
            .load(types::I64, MemFlags::new(), self.state, off + 16);
        let zero = self.iconst(types::I64, 0);
        let ok = self.b.ins().icmp(IntCC::NotEqual, def, zero);
        self.guard(ok);
        Ok(self.b.ins().load(VEC, MemFlags::new(), self.state, off))
    }

    fn vwrite_reg(&mut self, reg: &str, value: Option<ir::Value>) -> Result<(), String> {
        let idx = *self
            .vregs
            .get(reg)
            .ok_or_else(|| format!("cranelift backend: undeclared vector register {reg}"))?;
        let off = VREG_OFF + (idx as i32) * 24;
        match value {
            Some(v) => {
                self.b.ins().store(MemFlags::new(), v, self.state, off);
                let one = self.iconst(types::I64, 1);
                self.b
                    .ins()
                    .store(MemFlags::new(), one, self.state, off + 16);
            }
            None => {
                let zero = self.iconst(types::I64, 0);
                self.b
                    .ins()
                    .store(MemFlags::new(), zero, self.state, off + 16);
            }
        }
        Ok(())
    }

    fn vmap_addr(&mut self, addr: &Atom, width: u8, align: u8) -> Result<ir::Value, String> {
        let a = self.atom(addr)?;
        let a64 = self.widen(a, super::bits_of(addr.ty()).unwrap_or(64));
        if align > 1 {
            let c = self.iconst(types::I64, align as i64 - 1);
            let rem = self.b.ins().band(a64, c);
            let zero = self.iconst(types::I64, 0);
            let ok = self.b.ins().icmp(IntCC::Equal, rem, zero);
            self.guard(ok);
        }
        let len = self.iconst(types::I64, width as i64);
        let ptr = self.call_map(runtime::map_helper_name("read"), a64, len);
        let zero = self.iconst(types::I64, 0);
        let ok = self.b.ins().icmp(IntCC::NotEqual, ptr, zero);
        self.guard(ok);
        Ok(ptr)
    }

    fn vload_mem(&mut self, addr: &Atom, width: u8, align: u8) -> Result<ir::Value, String> {
        let ptr = self.vmap_addr(addr, width, align)?;
        let ty = match width {
            16 => VEC,
            8 => types::I64,
            4 => types::I32,
            _ => return Err("cranelift backend: bad vector load width".into()),
        };
        let v = self.b.ins().load(ty, MemFlags::new(), ptr, 0);
        Ok(match width {
            16 => v,
            8 => self.vbitcast(self.b.ins().iconcat(v, self.iconst(types::I64, 0)), VEC),
            _ => self.vbitcast(
                self.b
                    .ins()
                    .iconcat(self.b.ins().uextend(types::I64, v), self.iconst(types::I64, 0)),
                VEC,
            ),
        })
    }

    fn vstore_mem(&mut self, addr: &Atom, src: &VValue, width: u8, align: u8) -> Result<(), String> {
        let ptr = self.vmap_addr(addr, width, align)?;
        let v = self.vget(src)?;
        match width {
            16 => self.b.ins().store(MemFlags::new(), v, ptr, 0),
            8 => {
                let low = self
                    .b
                    .ins()
                    .ireduce(types::I64, self.vbitcast(v, types::I64X2));
                self.b.ins().store(MemFlags::new(), low, ptr, 0);
            }
            4 => {
                let low = self
                    .b
                    .ins()
                    .ireduce(types::I32, self.vbitcast(v, types::I32X4));
                self.b.ins().store(MemFlags::new(), low, ptr, 0);
            }
            _ => return Err("cranelift backend: bad vector store width".into()),
        }
        Ok(())
    }

    fn low_lane(&mut self, v: ir::Value, ty: Type) -> ir::Value {
        let vec_ty = match ty {
            types::F64 => types::F64X2,
            types::F32 => types::F32X4,
            types::I64 => types::I64X2,
            _ => types::I32X4,
        };
        self.b
            .ins()
            .extractlane(self.vbitcast(v, vec_ty), 0)
    }

    fn replace_low(&mut self, dst: ir::Value, low: ir::Value, ty: Type) -> ir::Value {
        let vec_ty = match ty {
            types::F64 => types::F64X2,
            types::F32 => types::F32X4,
            _ => types::I64X2,
        };
        self.vbitcast(
            self.b
                .ins()
                .insertlane(self.vbitcast(dst, vec_ty), low, 0),
            VEC,
        )
    }

    fn f_bin(&mut self, lhs: ir::Value, rhs: ir::Value, fop: &str, scalar: Type) -> Result<ir::Value, String> {
        Ok(match fop {
            "add" => self.b.ins().fadd(lhs, rhs),
            "sub" => self.b.ins().fsub(lhs, rhs),
            "mul" => self.b.ins().fmul(lhs, rhs),
            "div" => self.b.ins().fdiv(lhs, rhs),
            "min" => {
                let lt = self.b.ins().fcmp(FloatCC::LessThan, lhs, rhs);
                self.b.ins().select(lt, lhs, rhs)
            }
            "max" => {
                let gt = self.b.ins().fcmp(FloatCC::GreaterThan, lhs, rhs);
                self.b.ins().select(gt, lhs, rhs)
            }
            other => {
                return Err(format!("cranelift backend: unknown vector float op {other}"));
            }
        })
    }

    fn f_cmp_flags(&mut self, lhs: ir::Value, rhs: ir::Value) -> (ir::Value, ir::Value, ir::Value) {
        let unord = self.b.ins().fcmp(FloatCC::Unordered, lhs, rhs);
        let lt = self.b.ins().fcmp(FloatCC::LessThan, lhs, rhs);
        let eq = self.b.ins().fcmp(FloatCC::Equal, lhs, rhs);
        let zf = self.b.ins().bor(eq, unord);
        let cf = self.b.ins().bor(lt, unord);
        (zf, unord, cf)
    }

    fn f_to_int(&mut self, f: ir::Value, out_bits: u8, trunc: bool, scalar: Type) -> ir::Value {
        let rounded = match trunc {
            true => self.b.ins().trunc(f),
            false => self.b.ins().nearest(f),
        };
        let (lo, hi, min_val, int_ty) = if out_bits == 32 {
            (
                self.b.ins().fcvt_from_sint(
                    scalar,
                    self.b.ins().sextend(types::I64, self.iconst(types::I32, i32::MIN as i64)),
                ),
                self.b.ins().fcvt_from_sint(scalar, self.iconst(types::I64, 1i64 << 31)),
                -(1i64 << 31),
                types::I32,
            )
        } else {
            (
                self.b.ins().fcvt_from_sint(scalar, self.iconst(types::I64, i64::MIN)),
                self.b.ins().fcvt_from_uint(scalar, self.iconst(types::I64, i64::MIN)),
                i64::MIN,
                types::I64,
            )
        };
        let ok_lo = self.b.ins().fcmp(FloatCC::GreaterThanOrEqual, rounded, lo);
        let ok_hi = self.b.ins().fcmp(FloatCC::LessThan, rounded, hi);
        let ok = self.b.ins().band(ok_lo, ok_hi);
        let sat = self.b.ins().fcvt_to_sint_sat(int_ty, rounded);
        let indeterminate = self.iconst(int_ty, min_val);
        let res = self.b.ins().select(ok, sat, indeterminate);
        self.widen(res, out_bits)
    }

    pub fn emit_vector_effect(&mut self, effect: &Effect) -> Result<(), String> {
        match effect {
            Effect::VReadReg { out, reg } => {
                let v = self.vread_reg(reg)?;
                self.vset(out, v);
            }
            Effect::VWriteReg { reg, src } => {
                let v = match src {
                    Some(s) => Some(self.vget(s)?),
                    None => None,
                };
                self.vwrite_reg(reg, v)?;
            }
            Effect::VConst { out, data } => {
                let arr: [u8; 16] = data
                    .as_slice()
                    .try_into()
                    .map_err(|_| "cranelift backend: VConst needs 16 bytes".to_string())?;
                let v = self.vconst(arr);
                self.vset(out, v);
            }
            Effect::VMovD { out, src } => {
                let w = super::bits_of(src.ty())?;
                let a = self.atom(src)?;
                let a64 = self.widen(a, w);
                let zero = self.iconst(types::I64, 0);
                let pair = self.b.ins().iconcat(a64, zero);
                let v = self.vbitcast(pair, VEC);
                self.vset(out, v);
            }
            Effect::VXor { out, lhs, rhs } => {
                let (a, b) = (self.vget(lhs)?, self.vget(rhs)?);
                self.vset(out, self.b.ins().bxor(a, b));
            }
            Effect::VAnd { out, lhs, rhs } => {
                let (a, b) = (self.vget(lhs)?, self.vget(rhs)?);
                self.vset(out, self.b.ins().band(a, b));
            }
            Effect::VOr { out, lhs, rhs } => {
                let (a, b) = (self.vget(lhs)?, self.vget(rhs)?);
                self.vset(out, self.b.ins().bor(a, b));
            }
            Effect::VPandN { out, lhs, rhs } => {
                let (a, b) = (self.vget(lhs)?, self.vget(rhs)?);
                self.vset(out, self.b.ins().band_not(b, a));
            }
            Effect::VUnpackLo8 { out, lhs, rhs } => {
                let (a, b) = (self.vget(lhs)?, self.vget(rhs)?);
                let mut mask = [0u8; 16];
                for i in 0..8 {
                    mask[2 * i] = i as u8;
                    mask[2 * i + 1] = (16 + i) as u8;
                }
                self.vset(out, self.vshuffle(a, b, mask));
            }
            Effect::VUnpackLo16 { out, lhs, rhs } => {
                let (a, b) = (self.vget(lhs)?, self.vget(rhs)?);
                let mut mask = [0u8; 16];
                for i in 0..4 {
                    mask[4 * i] = (2 * i) as u8;
                    mask[4 * i + 1] = (2 * i + 1) as u8;
                    mask[4 * i + 2] = (16 + 2 * i) as u8;
                    mask[4 * i + 3] = (17 + 2 * i) as u8;
                }
                self.vset(out, self.vshuffle(a, b, mask));
            }
            Effect::VUnpackLo32 { out, lhs, rhs } => {
                let (a, b) = (self.vget(lhs)?, self.vget(rhs)?);
                let mask = [0, 1, 2, 3, 16, 17, 18, 19, 4, 5, 6, 7, 20, 21, 22, 23];
                self.vset(out, self.vshuffle(a, b, mask));
            }
            Effect::VUnpackLo64 { out, lhs, rhs } => {
                let (a, b) = (self.vget(lhs)?, self.vget(rhs)?);
                let mask = [0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 23];
                self.vset(out, self.vshuffle(a, b, mask));
            }
            Effect::VPcmpeqB { out, lhs, rhs } => {
                let (a, b) = (self.vget(lhs)?, self.vget(rhs)?);
                let r = self.b.ins().icmp(IntCC::Equal, a, b);
                self.vset(out, r);
            }
            Effect::VPaddD { out, lhs, rhs } => {
                let (a, b) = (self.vget(lhs)?, self.vget(rhs)?);
                let r = self
                    .b
                    .ins()
                    .iadd(self.vbitcast(a, types::I32X4), self.vbitcast(b, types::I32X4));
                self.vset(out, self.vbitcast(r, VEC));
            }
            Effect::VPminUB { out, lhs, rhs } => {
                let (a, b) = (self.vget(lhs)?, self.vget(rhs)?);
                self.vset(out, self.b.ins().umin(a, b));
            }
            Effect::VPminSW { out, lhs, rhs } => {
                let (a, b) = (self.vget(lhs)?, self.vget(rhs)?);
                let r = self
                    .b
                    .ins()
                    .smin(self.vbitcast(a, types::I16X8), self.vbitcast(b, types::I16X8));
                self.vset(out, self.vbitcast(r, VEC));
            }
            Effect::VCmpGt32 { out, lhs, rhs } => {
                let (a, b) = (self.vget(lhs)?, self.vget(rhs)?);
                let r = self.b.ins().icmp(
                    IntCC::SignedGreaterThan,
                    self.vbitcast(a, types::I32X4),
                    self.vbitcast(b, types::I32X4),
                );
                self.vset(out, self.vbitcast(r, VEC));
            }
            Effect::VPsllDImm { out, src, imm8 } => {
                let a = self.vget(src)?;
                let r = if *imm8 >= 32 {
                    self.vzero()
                } else {
                    let sh = self.b.ins().splat(types::I32X4, self.iconst(types::I32, *imm8 as i64));
                    let a32 = self.vbitcast(a, types::I32X4);
                    self.vbitcast(self.b.ins().ishl(a32, sh), VEC)
                };
                self.vset(out, r);
            }
            Effect::VPsrlDImm { out, src, imm8 } => {
                let a = self.vget(src)?;
                let r = if *imm8 >= 32 {
                    self.vzero()
                } else {
                    let sh = self.b.ins().splat(types::I32X4, self.iconst(types::I32, *imm8 as i64));
                    let a32 = self.vbitcast(a, types::I32X4);
                    self.vbitcast(self.b.ins().ushr(a32, sh), VEC)
                };
                self.vset(out, r);
            }
            Effect::VPsraDImm { out, src, imm8 } => {
                let a = self.vget(src)?;
                let sh = self
                    .b
                    .ins()
                    .splat(types::I32X4, self.iconst(types::I32, (*imm8).min(31) as i64));
                let a32 = self.vbitcast(a, types::I32X4);
                self.vset(out, self.vbitcast(self.b.ins().sshr(a32, sh), VEC));
            }
            Effect::VAddPD { out, lhs, rhs } => {
                let (a, b) = (self.vget(lhs)?, self.vget(rhs)?);
                let r = self.b.ins().fadd(
                    self.vbitcast(a, types::F64X2),
                    self.vbitcast(b, types::F64X2),
                );
                self.vset(out, self.vbitcast(r, VEC));
            }
            Effect::VMulPD { out, lhs, rhs } => {
                let (a, b) = (self.vget(lhs)?, self.vget(rhs)?);
                let r = self.b.ins().fmul(
                    self.vbitcast(a, types::F64X2),
                    self.vbitcast(b, types::F64X2),
                );
                self.vset(out, self.vbitcast(r, VEC));
            }
            Effect::VSubPD { out, lhs, rhs } => {
                let (a, b) = (self.vget(lhs)?, self.vget(rhs)?);
                let r = self.b.ins().fsub(
                    self.vbitcast(a, types::F64X2),
                    self.vbitcast(b, types::F64X2),
                );
                self.vset(out, self.vbitcast(r, VEC));
            }
            Effect::VPextrW { out, src, imm8 } => {
                let v = self.vget(src)?;
                let lane = self
                    .b
                    .ins()
                    .extractlane(self.vbitcast(v, types::I16X8), (*imm8 & 7) as u8);
                let v64 = self.b.ins().uextend(types::I64, lane);
                let m = self.iconst(types::I64, super::mask(super::bits_of(out.ty)?) as i64);
                let v64 = self.b.ins().band(v64, m);
                let val = if out.ty == chimera_ir::ir::Ty::Bits(64) {
                    v64
                } else {
                    self.b.ins().ireduce(super::clif_type(out.ty)?, v64)
                };
                self.vals.insert(out.id, val);
            }
            Effect::VPmovmskb { out, src } => {
                let v = self.vget(src)?;
                let zero = self.iconst(types::I32, 0);
                let mut acc = zero;
                for i in 0..16u8 {
                    let byte = self.b.ins().extractlane(v, i);
                    let msb = self.b.ins().icmp_imm(IntCC::LessThan, byte, 0);
                    let bit = self.b.ins().ishl(
                        self.b.ins().uextend(types::I32, msb),
                        self.iconst(types::I32, i as i64),
                    );
                    acc = self.b.ins().bor(acc, bit);
                }
                let out_bits = super::bits_of(out.ty)?;
                let val = if out_bits == 64 {
                    self.b.ins().uextend(types::I64, acc)
                } else {
                    acc
                };
                self.vals.insert(out.id, val);
            }
            Effect::VF64CmpMask {
                out,
                dst,
                src,
                imm8,
            } => {
                let (d, s) = (self.vget(dst)?, self.vget(src)?);
                let a = self.low_lane(d, types::F64);
                let b = self.low_lane(s, types::F64);
                let cond = match imm8 & 7 {
                    0 => self.b.ins().fcmp(FloatCC::Equal, a, b),
                    1 => self.b.ins().fcmp(FloatCC::LessThan, a, b),
                    2 => self.b.ins().fcmp(FloatCC::LessThanOrEqual, a, b),
                    3 => self.b.ins().fcmp(FloatCC::Unordered, a, b),
                    4 => self.b.ins().fcmp(FloatCC::NotEqual, a, b),
                    5 => {
                        let lt = self.b.ins().fcmp(FloatCC::LessThan, a, b);
                        self.b.ins().bnot(lt)
                    }
                    6 => {
                        let le = self.b.ins().fcmp(FloatCC::LessThanOrEqual, a, b);
                        self.b.ins().bnot(le)
                    }
                    _ => self.b.ins().fcmp(FloatCC::Ordered, a, b),
                };
                let all = self.iconst(types::I64, -1);
                let zero = self.iconst(types::I64, 0);
                let mask64 = self.b.ins().select(cond, all, zero);
                let low = self.vbitcast(self.b.ins().iconcat(mask64, zero), VEC);
                // low 64 bits from mask, upper 64 bits from dst
                let r = self.vshuffle(d, low, [16, 17, 18, 19, 20, 21, 22, 23, 8, 9, 10, 11, 12, 13, 14, 15]);
                self.vset(out, r);
            }
            Effect::VShuffleLo16 { out, src, imm8 } => {
                let v = self.vget(src)?;
                let mut mask = [0u8; 16];
                for i in 0..4 {
                    let lane = ((imm8 >> (2 * i)) & 3) as u8;
                    mask[2 * i] = 2 * lane;
                    mask[2 * i + 1] = 2 * lane + 1;
                }
                mask[8..].copy_from_slice(&[8, 9, 10, 11, 12, 13, 14, 15]);
                self.vset(out, self.vshuffle(v, v, mask));
            }
            Effect::VShuffle32 { out, src, imm8 } => {
                let v = self.vget(src)?;
                let mut mask = [0u8; 16];
                for i in 0..4 {
                    let lane = ((imm8 >> (2 * i)) & 3) as u8;
                    mask[4 * i..4 * i + 4].copy_from_slice(&[
                        4 * lane,
                        4 * lane + 1,
                        4 * lane + 2,
                        4 * lane + 3,
                    ]);
                }
                self.vset(out, self.vshuffle(v, v, mask));
            }
            Effect::VMovSD { out, dst, src } => {
                let (d, s) = (self.vget(dst)?, self.vget(src)?);
                let mask = [16, 17, 18, 19, 20, 21, 22, 23, 8, 9, 10, 11, 12, 13, 14, 15];
                self.vset(out, self.vshuffle(d, s, mask));
            }
            Effect::VMovSS { out, dst, src } => {
                let (d, s) = (self.vget(dst)?, self.vget(src)?);
                let mask = [16, 17, 18, 19, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
                self.vset(out, self.vshuffle(d, s, mask));
            }
            Effect::VF64Bin { out, fop, lhs, rhs } => {
                let (l, r) = (self.vget(lhs)?, self.vget(rhs)?);
                let a = self.low_lane(l, types::F64);
                let b = self.low_lane(r, types::F64);
                let res = self.f_bin(a, b, fop, types::F64)?;
                self.vset(out, self.replace_low(l, res, types::F64));
            }
            Effect::VF64Sqrt { out, dst, src } => {
                let (d, s) = (self.vget(dst)?, self.vget(src)?);
                let a = self.b.ins().sqrt(self.low_lane(s, types::F64));
                self.vset(out, self.replace_low(d, a, types::F64));
            }
            Effect::VF64Cmp { zf, pf, cf, lhs, rhs } => {
                let (l, r) = (self.vget(lhs)?, self.vget(rhs)?);
                let a = self.low_lane(l, types::F64);
                let b = self.low_lane(r, types::F64);
                let (z, p, c) = self.f_cmp_flags(a, b);
                self.vals.insert(zf.id, z);
                self.vals.insert(pf.id, p);
                self.vals.insert(cf.id, c);
            }
            Effect::VF64FromInt { out, dst, src } => {
                let d = self.vget(dst)?;
                let w = super::bits_of(src.ty())?;
                let a = self.atom(src)?;
                let a = if w == 32 {
                    self.b.ins().sextend(types::I64, a)
                } else {
                    a
                };
                let f = self.b.ins().fcvt_from_sint(types::F64, a);
                self.vset(out, self.replace_low(d, f, types::F64));
            }
            Effect::VF64ToInt { out, src, trunc } => {
                let s = self.vget(src)?;
                let f = self.low_lane(s, types::F64);
                let w = super::bits_of(out.ty)?;
                let res = self.f_to_int(f, w, *trunc, types::F64);
                self.vals.insert(out.id, res);
            }
            Effect::VF32Bin { out, fop, lhs, rhs } => {
                let (l, r) = (self.vget(lhs)?, self.vget(rhs)?);
                let a = self.low_lane(l, types::F32);
                let b = self.low_lane(r, types::F32);
                let res = self.f_bin(a, b, fop, types::F32)?;
                self.vset(out, self.replace_low(l, res, types::F32));
            }
            Effect::VF32Sqrt { out, dst, src } => {
                let (d, s) = (self.vget(dst)?, self.vget(src)?);
                let a = self.b.ins().sqrt(self.low_lane(s, types::F32));
                self.vset(out, self.replace_low(d, a, types::F32));
            }
            Effect::VF32Cmp { zf, pf, cf, lhs, rhs } => {
                let (l, r) = (self.vget(lhs)?, self.vget(rhs)?);
                let a = self.low_lane(l, types::F32);
                let b = self.low_lane(r, types::F32);
                let (z, p, c) = self.f_cmp_flags(a, b);
                self.vals.insert(zf.id, z);
                self.vals.insert(pf.id, p);
                self.vals.insert(cf.id, c);
            }
            Effect::VF32FromInt { out, dst, src } => {
                let d = self.vget(dst)?;
                let w = super::bits_of(src.ty())?;
                let a = self.atom(src)?;
                let a = if w == 32 {
                    a
                } else {
                    self.b.ins().ireduce(types::I32, a)
                };
                let f = self.b.ins().fcvt_from_sint(types::F32, a);
                self.vset(out, self.replace_low(d, f, types::F32));
            }
            Effect::VF32ToInt { out, src, trunc } => {
                let s = self.vget(src)?;
                let f = self.low_lane(s, types::F32);
                let w = super::bits_of(out.ty)?;
                let res = self.f_to_int(f, w, *trunc, types::F32);
                self.vals.insert(out.id, res);
            }
            Effect::VF64ToF32 { out, dst, src } => {
                let (d, s) = (self.vget(dst)?, self.vget(src)?);
                let f = self.b.ins().fdemote(types::F32, self.low_lane(s, types::F64));
                self.vset(out, self.replace_low(d, f, types::F32));
            }
            Effect::VF32ToF64 { out, dst, src } => {
                let (d, s) = (self.vget(dst)?, self.vget(src)?);
                let f = self.b.ins().fpromote(types::F64, self.low_lane(s, types::F32));
                self.vset(out, self.replace_low(d, f, types::F64));
            }
            Effect::VF64Round { out, dst, src, mode } => {
                let (d, s) = (self.vget(dst)?, self.vget(src)?);
                let f = self.low_lane(s, types::F64);
                let r = match mode & 3 {
                    0 => self.b.ins().nearest(f),
                    1 => self.b.ins().floor(f),
                    2 => self.b.ins().ceil(f),
                    _ => self.b.ins().trunc(f),
                };
                self.vset(out, self.replace_low(d, r, types::F64));
            }
            Effect::VMulUDQ { out, lhs, rhs } => {
                let (a, b) = (self.vget(lhs)?, self.vget(rhs)?);
                let a32 = self.vbitcast(a, types::I32X4);
                let b32 = self.vbitcast(b, types::I32X4);
                let mut lanes = [0u64; 2];
                for (i, idx) in [0u8, 2u8].iter().enumerate() {
                    let av = self.b.ins().uextend(types::I64, self.b.ins().extractlane(a32, *idx));
                    let bv = self.b.ins().uextend(types::I64, self.b.ins().extractlane(b32, *idx));
                    lanes[i] = self.b.ins().imul(av, bv);
                }
                let pair = self.b.ins().iconcat(lanes[0], lanes[1]);
                self.vset(out, self.vbitcast(pair, VEC));
            }
            Effect::VExtractD { out, src } => {
                let v = self.vget(src)?;
                let lane = self.b.ins().extractlane(self.vbitcast(v, types::I32X4), 0);
                let wide = self.b.ins().uextend(types::I64, lane);
                let val = if out.ty == chimera_ir::ir::Ty::Bits(64) {
                    wide
                } else {
                    self.b.ins().ireduce(types::I32, wide)
                };
                self.vals.insert(out.id, val);
            }
            Effect::VLoad { out, addr, alignment } => {
                let v = self.vload_mem(addr, 16, *alignment)?;
                self.vset(out, v);
            }
            Effect::VLoadD { out, addr } => {
                let v = self.vload_mem(addr, 4, 1)?;
                self.vset(out, v);
            }
            Effect::VLoadQ { out, addr } => {
                let v = self.vload_mem(addr, 8, 1)?;
                self.vset(out, v);
            }
            Effect::VStore { addr, src, alignment } => {
                self.vstore_mem(addr, src, 16, *alignment)?;
            }
            Effect::VStoreD { addr, src } => {
                self.vstore_mem(addr, src, 4, 1)?;
            }
            Effect::VStoreQ { addr, src } => {
                self.vstore_mem(addr, src, 8, 1)?;
            }
            other => {
                return Err(format!(
                    "cranelift backend: vector effect {other:?} is not lowered yet"
                ))
            }
        }
        Ok(())
    }
}
