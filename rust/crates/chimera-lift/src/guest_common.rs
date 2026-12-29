//! Shared block-local IR builder helpers for non-x86 guest frontends
//! (AArch64 and RV64GC). Both reuse the same `chimera-ir` effect vocabulary
//! and the x86 flag names (`ZF/SF/CF/OF/PF/AF`) as condition-code storage.

use chimera_ir::{Atom, Effect, Ty, Value};

/// Block-local SSA builder shared by the AArch64 and RV64GC lifters.
pub struct Gb {
    pub next_id: u16,
    pub effects: Vec<Effect>,
}

impl Default for Gb {
    fn default() -> Self {
        Self::new()
    }
}

impl Gb {
    pub fn new() -> Self {
        Self {
            next_id: 0,
            effects: Vec::new(),
        }
    }

    pub fn fresh(&mut self, ty: Ty) -> Value {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        Value { id, ty }
    }

    pub fn atom(v: Value) -> Atom {
        Atom::Value { id: v.id, ty: v.ty }
    }

    /// Read a named guest register (low `bits` bits, zero-extended).
    pub fn read_reg(&mut self, name: &str, bits: u8) -> Atom {
        let out = self.fresh(Ty::Bits(bits));
        self.effects.push(Effect::ReadReg {
            out,
            reg: name.to_string(),
            lsb: 0,
        });
        Self::atom(out)
    }

    /// Write a named guest register. `width` is derived from the atom type.
    /// `policy` is `replace` (zero-extends narrow writes), `zero_extend` or `merge`.
    pub fn write_reg(&mut self, name: &str, src: Atom, policy: &str) {
        self.effects.push(Effect::WriteReg {
            reg: name.to_string(),
            src,
            policy: policy.to_string(),
            lsb: 0,
        });
    }

    /// Untyped-flag ALU operation.
    pub fn alu(&mut self, op: &str, lhs: Atom, rhs: Atom, bits: u8) -> Atom {
        let out = self.fresh(Ty::Bits(bits));
        self.effects.push(Effect::Alu {
            out,
            alu: op.to_string(),
            lhs,
            rhs,
            flags: Vec::new(),
        });
        Self::atom(out)
    }

    /// ALU op that also produces `zero`, `sign` and (for add/sub) `carry`/`borrow`
    /// and `overflow` bool values. Architectural flags are not written.
    pub fn alu_flags(&mut self, op: &str, lhs: Atom, rhs: Atom, bits: u8) -> AluFlags {
        let out = self.fresh(Ty::Bits(bits));
        let zf = self.fresh(Ty::Bool);
        let sf = self.fresh(Ty::Bool);
        let mut flags = vec![("zero".to_string(), zf), ("sign".to_string(), sf)];
        let (cf, of) = if matches!(op, "add" | "sub") {
            let cf = self.fresh(Ty::Bool);
            let of = self.fresh(Ty::Bool);
            let cname = if op == "sub" { "borrow" } else { "carry" };
            flags.push((cname.to_string(), cf));
            flags.push(("overflow".to_string(), of));
            (Some(cf), Some(of))
        } else {
            (None, None)
        };
        self.effects.push(Effect::Alu {
            out,
            alu: op.to_string(),
            lhs,
            rhs,
            flags,
        });
        AluFlags {
            result: Self::atom(out),
            zero: Self::atom(zf),
            sign: Self::atom(sf),
            carry: cf.map(Self::atom),
            overflow: of.map(Self::atom),
        }
    }

    pub fn cast(&mut self, src: Atom, kind: &str, bits: u8) -> Atom {
        let out = self.fresh(Ty::Bits(bits));
        self.effects.push(Effect::Cast {
            out,
            src,
            kind: kind.to_string(),
        });
        Self::atom(out)
    }

    /// Zero-extend or truncate `src` to `bits` as required by its type.
    pub fn resize(&mut self, src: Atom, bits: u8) -> Atom {
        match src.ty() {
            Ty::Bits(w) if w == bits => src,
            Ty::Bits(w) if w > bits => self.cast(src, "trunc", bits),
            Ty::Bits(w) if w < bits => self.cast(src, "zext", bits),
            _ => src,
        }
    }

    /// Sign-extend `src` to `bits`.
    pub fn sext(&mut self, src: Atom, bits: u8) -> Atom {
        match src.ty() {
            Ty::Bits(w) if w >= bits => self.resize(src, bits),
            _ => self.cast(src, "sext", bits),
        }
    }

    pub fn bool_not(&mut self, src: Atom) -> Atom {
        let out = self.fresh(Ty::Bool);
        self.effects.push(Effect::BoolNot { out, src });
        Self::atom(out)
    }

    pub fn bool_or(&mut self, a: Atom, b: Atom) -> Atom {
        let out = self.fresh(Ty::Bool);
        self.effects.push(Effect::Select {
            out,
            cond: a,
            yes: Atom::bool(true),
            no: b,
        });
        Self::atom(out)
    }

    pub fn bool_and(&mut self, a: Atom, b: Atom) -> Atom {
        let out = self.fresh(Ty::Bool);
        self.effects.push(Effect::Select {
            out,
            cond: a,
            yes: b,
            no: Atom::bool(false),
        });
        Self::atom(out)
    }

    pub fn bool_xor(&mut self, a: Atom, b: Atom) -> Atom {
        let nb = self.bool_not(b);
        let out = self.fresh(Ty::Bool);
        self.effects.push(Effect::Select {
            out,
            cond: a,
            yes: nb,
            no: b,
        });
        Self::atom(out)
    }

    pub fn select(&mut self, cond: Atom, yes: Atom, no: Atom) -> Atom {
        let out = self.fresh(yes.ty());
        self.effects.push(Effect::Select { out, cond, yes, no });
        Self::atom(out)
    }

    /// Boolean `value == 0` without touching architectural flags.
    pub fn is_zero(&mut self, value: Atom) -> Atom {
        let bits = value.ty().bits().unwrap_or(64);
        let f = self.alu_flags("sub", value, Atom::int(0, bits), bits);
        f.zero
    }

    /// Boolean `value == expected` without touching architectural flags.
    pub fn is_equal(&mut self, value: Atom, expected: u64) -> Atom {
        let bits = value.ty().bits().unwrap_or(64);
        let f = self.alu_flags("sub", value, Atom::int(expected, bits), bits);
        f.zero
    }

    pub fn load(&mut self, addr: Atom, bits: u8) -> Atom {
        let out = self.fresh(Ty::Bits(bits));
        self.effects.push(Effect::Load { out, addr });
        Self::atom(out)
    }

    pub fn store(&mut self, addr: Atom, src: Atom) {
        self.effects.push(Effect::Store { addr, src });
    }

    /// `base + disp` at `bits` width; `disp == 0` returns `base` unchanged.
    pub fn add_imm(&mut self, base: Atom, disp: i64, bits: u8) -> Atom {
        if disp == 0 {
            return base;
        }
        let b = self.resize(base, bits);
        let (op, mag) = if disp < 0 {
            ("sub", disp.unsigned_abs())
        } else {
            ("add", disp as u64)
        };
        self.alu(op, b, Atom::int(mag, bits), bits)
    }

    pub fn read_flag(&mut self, name: &str) -> Atom {
        let out = self.fresh(Ty::Bool);
        self.effects.push(Effect::ReadFlag {
            out,
            name: name.to_string(),
        });
        Self::atom(out)
    }

    pub fn write_flag(&mut self, name: &str, src: Option<Atom>) {
        self.effects.push(Effect::WriteFlag {
            name: name.to_string(),
            src,
        });
    }

    /// Write the four ARM condition flags from an add/sub ALU result.
    /// `carry` is the ARM C flag (carry for add, NOT borrow for sub).
    pub fn write_addsub_flags(&mut self, is_sub: bool, f: &AluFlags) {
        self.write_flag("ZF", Some(f.zero));
        self.write_flag("SF", Some(f.sign));
        let c = if is_sub {
            match &f.carry {
                Some(b) => self.bool_not(*b),
                None => Atom::bool(false),
            }
        } else {
            f.carry.unwrap_or_else(|| Atom::bool(false))
        };
        self.write_flag("CF", Some(c));
        self.write_flag("OF", Some(f.overflow.unwrap_or_else(|| Atom::bool(false))));
        self.write_flag("PF", Some(Atom::bool(false)));
    }

    /// Write ARM NZCV after a logical instruction (C = 0, V = 0).
    pub fn write_logic_flags(&mut self, zero: Atom, sign: Atom) {
        self.write_flag("ZF", Some(zero));
        self.write_flag("SF", Some(sign));
        self.write_flag("CF", Some(Atom::bool(false)));
        self.write_flag("OF", Some(Atom::bool(false)));
        self.write_flag("PF", Some(Atom::bool(false)));
    }
}

pub struct AluFlags {
    pub result: Atom,
    pub zero: Atom,
    pub sign: Atom,
    pub carry: Option<Atom>,
    pub overflow: Option<Atom>,
}

/// AArch64 condition codes against the shared NZCV flag storage.
pub fn arm_cond(gb: &mut Gb, cond: u8) -> Atom {
    let _ = 0u8;
    match cond & 0xf {
        0 => gb.read_flag("ZF"), // EQ
        1 => {
            let f = gb.read_flag("ZF");
            gb.bool_not(f)
        } // NE
        2 => gb.read_flag("CF"), // CS / HS
        3 => {
            let f = gb.read_flag("CF");
            gb.bool_not(f)
        } // CC / LO
        4 => gb.read_flag("SF"), // MI
        5 => {
            let f = gb.read_flag("SF");
            gb.bool_not(f)
        } // PL
        6 => gb.read_flag("OF"), // VS
        7 => {
            let f = gb.read_flag("OF");
            gb.bool_not(f)
        } // VC
        8 => {
            // HI: C && !Z
            let c = gb.read_flag("CF");
            let z = gb.read_flag("ZF");
            let nz = gb.bool_not(z);
            gb.bool_and(c, nz)
        }
        9 => {
            // LS: !C || Z
            let c = gb.read_flag("CF");
            let nc = gb.bool_not(c);
            let z = gb.read_flag("ZF");
            gb.bool_or(nc, z)
        }
        10 => {
            // GE: S == V
            let s = gb.read_flag("SF");
            let v = gb.read_flag("OF");
            let x = gb.bool_xor(s, v);
            gb.bool_not(x)
        }
        11 => {
            // LT: S != V
            let s = gb.read_flag("SF");
            let v = gb.read_flag("OF");
            gb.bool_xor(s, v)
        }
        12 => {
            // GT: !Z && S == V
            let z = gb.read_flag("ZF");
            let nz = gb.bool_not(z);
            let s = gb.read_flag("SF");
            let v = gb.read_flag("OF");
            let x = gb.bool_xor(s, v);
            let eq = gb.bool_not(x);
            gb.bool_and(nz, eq)
        }
        13 => {
            // LE: Z || S != V
            let z = gb.read_flag("ZF");
            let s = gb.read_flag("SF");
            let v = gb.read_flag("OF");
            let x = gb.bool_xor(s, v);
            gb.bool_or(z, x)
        }
        _ => Atom::bool(true), // AL / NV
    }
}
