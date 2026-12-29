//! Pure-Rust IEEE 754 80-bit extended-precision (`x87 F80`) arithmetic engine.
//!
//! Mirrors `v2/lifter/chimera/f80.py` bit-for-bit:
//! - `se`: 16-bit unsigned integer (bit 15 = sign, bits 14..0 = biased exponent, bias 16383)
//! - `sig`: 64-bit unsigned integer with explicit x87 integer bit at bit 63
//! - Rounding: IEEE 754 round-to-nearest-even (x87 default RC=00, PC=11)
//! - Zero `unsafe` code, zero external dependencies.

pub const BIAS: i32 = 16383;
pub const EXP_MAX: u16 = 0x7FFF;
pub const BIT63: u64 = 1u64 << 63;
pub const QNAN_SE: u16 = 0xFFFF;
pub const QNAN_SIG: u64 = 0xC000_0000_0000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum F80Cmp {
    Lt,
    Eq,
    Gt,
    Unordered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct F80 {
    pub se: u16,
    pub sig: u64,
}

impl F80 {
    pub const QNAN: F80 = F80 {
        se: QNAN_SE,
        sig: QNAN_SIG,
    };

    #[inline]
    pub const fn new(se: u16, sig: u64) -> Self {
        Self { se, sig }
    }

    #[inline]
    pub const fn zero(sign: u8) -> Self {
        Self {
            se: ((sign as u16) & 1) << 15,
            sig: 0,
        }
    }

    #[inline]
    pub const fn inf(sign: u8) -> Self {
        Self {
            se: (((sign as u16) & 1) << 15) | EXP_MAX,
            sig: BIT63,
        }
    }

    #[inline]
    pub const fn sign(self) -> u8 {
        ((self.se >> 15) & 1) as u8
    }

    #[inline]
    pub const fn exp(self) -> u16 {
        self.se & 0x7FFF
    }

    #[inline]
    pub const fn is_nan(self) -> bool {
        self.exp() == EXP_MAX && (self.sig & (BIT63 - 1)) != 0
    }

    #[inline]
    pub const fn is_inf(self) -> bool {
        self.exp() == EXP_MAX && self.sig == BIT63
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.exp() == 0 && self.sig == 0
    }

    #[inline]
    pub const fn neg(self) -> Self {
        Self {
            se: self.se ^ 0x8000,
            sig: self.sig,
        }
    }

    #[inline]
    pub const fn abs(self) -> Self {
        Self {
            se: self.se & 0x7FFF,
            sig: self.sig,
        }
    }

    pub const fn to_le_bytes(self) -> [u8; 10] {
        let s = self.sig.to_le_bytes();
        let e = self.se.to_le_bytes();
        [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], e[0], e[1]]
    }

    pub const fn from_le_bytes(b: [u8; 10]) -> Self {
        let sig = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let se = u16::from_le_bytes([b[8], b[9]]);
        Self { se, sig }
    }

    pub fn from_i64(v: i64) -> Self {
        if v == 0 {
            return Self::zero(0);
        }
        let sign = if v < 0 { 1u8 } else { 0u8 };
        let mag = v.unsigned_abs() as u128;
        normalize_and_round_u128(sign, BIAS + 63, mag)
    }

    pub fn to_i64_trunc(self) -> i64 {
        if self.is_nan() || self.is_inf() {
            return i64::MIN;
        }
        if self.is_zero() {
            return 0;
        }
        let (sign, exp, sig) = unpack_finite_nonzero(self);
        let unbiased = exp - BIAS;
        if unbiased < 0 {
            return 0;
        }
        if unbiased > 63 {
            return i64::MIN;
        }
        let shift = (63 - unbiased) as u32;
        let mag = sig >> shift;
        if sign != 0 {
            if mag >= (1u64 << 63) {
                i64::MIN
            } else {
                -(mag as i64)
            }
        } else if mag > (i64::MAX as u64) {
            i64::MIN
        } else {
            mag as i64
        }
    }

    pub fn from_f32_bits(bits: u32) -> Self {
        Self::from_f64_bits((f32::from_bits(bits) as f64).to_bits())
    }

    pub fn to_f32_bits(self) -> u32 {
        (f64::from_bits(self.to_f64_bits()) as f32).to_bits()
    }

    pub fn from_f64_bits(bits: u64) -> Self {
        let sign = ((bits >> 63) & 1) as u8;
        let exp = ((bits >> 52) & 0x7FF) as i32;
        let frac = bits & ((1u64 << 52) - 1);
        if exp == 0x7FF {
            if frac == 0 {
                return Self::inf(sign);
            }
            return Self::new(
                ((sign as u16) << 15) | EXP_MAX,
                BIT63 | (1u64 << 62) | (frac << 11),
            );
        }
        if exp == 0 {
            if frac == 0 {
                return Self::zero(sign);
            }
            return normalize_and_round_u128(sign, (1 - 1023) + BIAS + 11, frac as u128);
        }
        pack(sign, (exp - 1023) + BIAS, BIT63 | (frac << 11))
    }

    pub fn from_f64(v: f64) -> Self {
        Self::from_f64_bits(v.to_bits())
    }

    pub fn to_f64_bits(self) -> u64 {
        let sign = (self.sign() as u64) << 63;
        if self.is_nan() {
            let payload = (self.sig >> 11) & ((1u64 << 52) - 1);
            return sign | (0x7FFu64 << 52) | (1u64 << 51) | payload;
        }
        if self.is_inf() {
            return sign | (0x7FFu64 << 52);
        }
        if self.is_zero() {
            return sign;
        }
        let (_, exp, sig) = unpack_finite_nonzero(self);
        let unbiased = exp - BIAS;
        let mut f64_exp = unbiased + 1023;
        if f64_exp >= 0x7FF {
            return sign | (0x7FFu64 << 52);
        }
        if f64_exp <= 0 {
            let shift = (11 + (1 - f64_exp)) as u32;
            let mant = round_shift_right_u128(sig as u128, shift) as u64;
            if mant >= (1u64 << 52) {
                return sign | (1u64 << 52);
            }
            return sign | mant;
        }
        let mut mant = round_shift_right_u128(sig as u128, 11) as u64;
        if mant >= (1u64 << 53) {
            mant >>= 1;
            f64_exp += 1;
            if f64_exp >= 0x7FF {
                return sign | (0x7FFu64 << 52);
            }
        }
        sign | ((f64_exp as u64) << 52) | (mant & ((1u64 << 52) - 1))
    }

    pub fn to_f64(self) -> f64 {
        f64::from_bits(self.to_f64_bits())
    }

    pub fn f80_add(self, other: Self) -> Self {
        if self.is_nan() || other.is_nan() {
            return propagate_nan(self, Some(other));
        }
        if self.is_inf() || other.is_inf() {
            if self.is_inf() && other.is_inf() && self.sign() != other.sign() {
                return Self::QNAN;
            }
            return if self.is_inf() { self } else { other };
        }
        if self.is_zero() && other.is_zero() {
            return Self::zero(self.sign() & other.sign());
        }
        if self.is_zero() {
            return other;
        }
        if other.is_zero() {
            return self;
        }

        let (mut sa, mut ea, mut ma) = unpack_finite_nonzero(self);
        let (mut sb, mut eb, mut mb) = unpack_finite_nonzero(other);
        if ea < eb || (ea == eb && ma < mb) {
            core::mem::swap(&mut sa, &mut sb);
            core::mem::swap(&mut ea, &mut eb);
            core::mem::swap(&mut ma, &mut mb);
        }

        let diff = (ea - eb) as u32;
        const GUARD: u32 = 3;
        let ma_g = (ma as u128) << GUARD;
        let mb_g = if diff > 66 {
            1u128
        } else if diff == 0 {
            (mb as u128) << GUARD
        } else if diff <= GUARD {
            (mb as u128) << (GUARD - diff)
        } else {
            let rshift = diff - GUARD;
            let mask = (1u128 << rshift) - 1;
            let sticky = if ((mb as u128) & mask) != 0 {
                1u128
            } else {
                0u128
            };
            ((mb as u128) >> rshift) | sticky
        };

        if sa == sb {
            normalize_and_round_u128(sa, ea - (GUARD as i32), ma_g + mb_g)
        } else {
            let res = ma_g - mb_g;
            if res == 0 {
                Self::zero(0)
            } else {
                normalize_and_round_u128(sa, ea - (GUARD as i32), res)
            }
        }
    }

    pub fn f80_sub(self, other: Self) -> Self {
        if self.is_nan() || other.is_nan() {
            return propagate_nan(self, Some(other));
        }
        self.f80_add(other.neg())
    }

    pub fn f80_mul(self, other: Self) -> Self {
        if self.is_nan() || other.is_nan() {
            return propagate_nan(self, Some(other));
        }
        let sign = self.sign() ^ other.sign();
        if (self.is_inf() && other.is_zero()) || (other.is_inf() && self.is_zero()) {
            return Self::QNAN;
        }
        if self.is_inf() || other.is_inf() {
            return Self::inf(sign);
        }
        if self.is_zero() || other.is_zero() {
            return Self::zero(sign);
        }
        let (_, ea, ma) = unpack_finite_nonzero(self);
        let (_, eb, mb) = unpack_finite_nonzero(other);
        let prod = (ma as u128) * (mb as u128);
        normalize_and_round_u128(sign, ea + eb - BIAS - 63, prod)
    }

    pub fn f80_div(self, other: Self) -> Self {
        if self.is_nan() || other.is_nan() {
            return propagate_nan(self, Some(other));
        }
        let sign = self.sign() ^ other.sign();
        if (self.is_inf() && other.is_inf()) || (self.is_zero() && other.is_zero()) {
            return Self::QNAN;
        }
        if self.is_inf() || other.is_zero() {
            return Self::inf(sign);
        }
        if self.is_zero() || other.is_inf() {
            return Self::zero(sign);
        }
        let (_, ea, ma) = unpack_finite_nonzero(self);
        let (_, eb, mb) = unpack_finite_nonzero(other);

        // Compute floor((ma << 66) / mb) and sticky remainder bit via binary long division.
        // ma, mb in [2^63, 2^64 - 1], so quotient is in [2^65, 2^67 - 1], fitting in u128.
        let mut q: u128 = 0;
        let mut rem: u128 = ma as u128;
        let d: u128 = mb as u128;
        if rem >= d {
            rem -= d;
            q = 1;
        }
        for _ in 0..66 {
            rem <<= 1;
            q <<= 1;
            if rem >= d {
                rem -= d;
                q |= 1;
            }
        }
        if rem != 0 {
            q |= 1;
        }
        normalize_and_round_u128(sign, ea - eb + BIAS - 3, q)
    }

    pub fn sqrt(self) -> Self {
        if self.is_nan() {
            return propagate_nan(self, None);
        }
        if self.is_zero() {
            return self;
        }
        if self.sign() != 0 {
            return Self::QNAN;
        }
        if self.is_inf() {
            return self;
        }
        let (_, ea, ma) = unpack_finite_nonzero(self);
        let mut unbiased = ea - BIAS;
        let mut m: u128 = ma as u128;
        if (unbiased & 1) != 0 {
            unbiased -= 1;
            m <<= 1;
        }
        // Compute integer sqrt of (m << 69) using digit-by-digit binary sqrt (exact, no overflow).
        // m < 2^65, so (m << 69) < 2^134 => root < 2^67 (67 bits).
        // Represent radicand as (hi, lo) = (m >> 59, m << 69) in 256-bit? Simpler:
        // Shift m by 63 first (fits in u128: 65 + 63 = 128 bits!) -> gives 64-bit root, then 3 extra steps.
        let mut root: u128 = 0;
        let mut rem: u128 = 0;
        // Process 67 pairs of bits from bit 133..0 of (m << 69).
        // Bit i of (m << 69) is bit (i - 69) of m for i >= 69, else 0.
        for pair in (0..67).rev() {
            let b_hi = pair * 2 + 1;
            let b_lo = pair * 2;
            let hi_bit = if b_hi >= 69 && (b_hi - 69) < 128 {
                (m >> (b_hi - 69)) & 1
            } else {
                0
            };
            let lo_bit = if b_lo >= 69 && (b_lo - 69) < 128 {
                (m >> (b_lo - 69)) & 1
            } else {
                0
            };
            rem = (rem << 2) | (hi_bit << 1) | lo_bit;
            let trial = (root << 2) | 1;
            root <<= 1;
            if rem >= trial {
                rem -= trial;
                root |= 1;
            }
        }
        let sticky = if rem != 0 { 1u128 } else { 0u128 };
        let sig = (root << 1) | sticky;
        let exp_out = (unbiased >> 1) + BIAS - 4;
        normalize_and_round_u128(0, exp_out, sig)
    }

    pub fn cmp_f80(self, other: Self) -> F80Cmp {
        if self.is_nan() || other.is_nan() {
            return F80Cmp::Unordered;
        }
        if self.is_zero() && other.is_zero() {
            return F80Cmp::Eq;
        }
        if self.sign() != other.sign() {
            return if self.sign() != 0 {
                F80Cmp::Lt
            } else {
                F80Cmp::Gt
            };
        }
        if self.is_inf() && other.is_inf() {
            return F80Cmp::Eq;
        }
        if self.is_inf() {
            return if self.sign() != 0 {
                F80Cmp::Lt
            } else {
                F80Cmp::Gt
            };
        }
        if other.is_inf() {
            return if self.sign() != 0 {
                F80Cmp::Gt
            } else {
                F80Cmp::Lt
            };
        }
        let (_, ea, ma) = unpack_finite_nonzero(self);
        let (_, eb, mb) = unpack_finite_nonzero(other);
        if (ea, ma) == (eb, mb) {
            return F80Cmp::Eq;
        }
        let mag_lt = (ea, ma) < (eb, mb);
        if self.sign() != 0 {
            if mag_lt {
                F80Cmp::Gt
            } else {
                F80Cmp::Lt
            }
        } else if mag_lt {
            F80Cmp::Lt
        } else {
            F80Cmp::Gt
        }
    }
}

#[inline]
fn pack(sign: u8, exp: i32, sig: u64) -> F80 {
    F80::new((((sign as u16) & 1) << 15) | ((exp as u16) & 0x7FFF), sig)
}

#[inline]
fn bit_len_u128(val: u128) -> u32 {
    128 - val.leading_zeros()
}

fn round_shift_right_u128(val: u128, shift: u32) -> u128 {
    if shift == 0 {
        return val;
    }
    if shift >= 128 {
        return 0;
    }
    let q = val >> shift;
    let half = 1u128 << (shift - 1);
    let rem = val & ((1u128 << shift) - 1);
    if rem > half || (rem == half && (q & 1) != 0) {
        q + 1
    } else {
        q
    }
}

fn normalize_and_round_u128(sign: u8, mut exp: i32, mut sig: u128) -> F80 {
    if sig == 0 {
        return F80::zero(sign);
    }
    let bl = bit_len_u128(sig);
    let norm_exp = exp + (bl as i32 - 64);

    if norm_exp <= 0 {
        // Single combined shift to avoid IEEE 754 subnormal double rounding.
        let total_shift = 1 - exp;
        if total_shift > 0 {
            sig = round_shift_right_u128(sig, total_shift as u32);
        } else if total_shift < 0 {
            sig <<= (-total_shift) as u32;
        }
        if sig == 0 {
            return F80::zero(sign);
        }
        if sig >= (BIT63 as u128) {
            return pack(sign, 1, BIT63);
        }
        return pack(sign, 0, sig as u64);
    }

    if bl > 64 {
        sig = round_shift_right_u128(sig, bl - 64);
        exp = norm_exp;
        if sig >= (1u128 << 64) {
            sig >>= 1;
            exp += 1;
        }
    } else if bl < 64 {
        sig <<= 64 - bl;
        exp = norm_exp;
    }

    if exp >= (EXP_MAX as i32) {
        return F80::inf(sign);
    }
    pack(sign, exp, sig as u64)
}

fn unpack_finite_nonzero(x: F80) -> (u8, i32, u64) {
    let sign = x.sign();
    let exp = x.exp() as i32;
    let sig = x.sig;
    if exp == 0 {
        let shift = sig.leading_zeros();
        (sign, 1 - (shift as i32), sig << shift)
    } else {
        (sign, exp, sig)
    }
}

fn propagate_nan(a: F80, b: Option<F80>) -> F80 {
    if a.is_nan() {
        return F80::new(a.se, a.sig | (1u64 << 62) | BIT63);
    }
    if let Some(bv) = b {
        if bv.is_nan() {
            return F80::new(bv.se, bv.sig | (1u64 << 62) | BIT63);
        }
    }
    F80::QNAN
}

impl std::ops::Add for F80 {
    type Output = Self;
    fn add(self, other: Self) -> Self {
        self.f80_add(other)
    }
}

impl std::ops::Sub for F80 {
    type Output = Self;
    fn sub(self, other: Self) -> Self {
        self.f80_sub(other)
    }
}

impl std::ops::Mul for F80 {
    type Output = Self;
    fn mul(self, other: Self) -> Self {
        self.f80_mul(other)
    }
}

impl std::ops::Div for F80 {
    type Output = Self;
    fn div(self, other: Self) -> Self {
        self.f80_div(other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_arithmetic_and_conversions() {
        let a = F80::from_f64(1.5);
        let b = F80::from_f64(2.25);
        assert_eq!((a + b).to_f64(), 3.75);
        assert_eq!((b - a).to_f64(), 0.75);
        assert_eq!((a * b).to_f64(), 3.375);
        assert_eq!((b / a).to_f64(), 1.5);
        assert_eq!(F80::from_f64(9.0).sqrt().to_f64(), 3.0);
        assert_eq!(
            F80::from_i64(-123456789012345).to_i64_trunc(),
            -123456789012345
        );
        assert_eq!(F80::from_i64(i64::MIN).to_i64_trunc(), i64::MIN);
        assert_eq!(F80::from_i64(i64::MAX).to_i64_trunc(), i64::MAX);
    }

    #[test]
    fn special_values_and_comparisons() {
        assert!((F80::inf(0) - F80::inf(0)).is_nan());
        assert!((F80::inf(0) * F80::zero(0)).is_nan());
        assert!((F80::zero(0) / F80::zero(0)).is_nan());
        assert!(F80::from_f64(-1.0).sqrt().is_nan());
        assert_eq!(F80::zero(0).cmp_f80(F80::zero(1)), F80Cmp::Eq);
        assert_eq!(F80::QNAN.cmp_f80(F80::from_f64(1.0)), F80Cmp::Unordered);
        let bytes = F80::from_f64(std::f64::consts::PI).to_le_bytes();
        assert_eq!(
            F80::from_le_bytes(bytes),
            F80::from_f64(std::f64::consts::PI)
        );
    }

    #[test]
    fn subnormal_single_rounding_matches_x87_hardware() {
        let a = F80::new(0xBFFF, 1u64 << 63);
        let b = F80::new(0x7FFE, 17653616973036015169u64);
        let q = a / b;
        assert_eq!(q, F80::new(0x8000, 0x2170_0b1c_3f0d_ab83));
    }

    #[test]
    fn softfloat_extf80_reference_vectors() {
        // 64-bit significand precision beyond IEEE-754 binary64 (1.0 + 2^-63)
        let one = F80::new(0x3FFF, 1u64 << 63);
        let ulp63 = F80::new(0x3FFF - 63, 1u64 << 63);
        let sum = one + ulp63;
        assert_eq!(sum, F80::new(0x3FFF, (1u64 << 63) | 1u64));

        // 1.0 / 3.0 exact IEEE-754 extF80 round-to-nearest-even
        let three = F80::from_i64(3);
        let third = one / three;
        assert_eq!(third, F80::new(0x3FFD, 0xAAAA_AAAA_AAAA_AAAB));

        // sqrt(2.0) exact IEEE-754 extF80 round-to-nearest-even
        let two = F80::from_i64(2);
        let root2 = two.sqrt();
        assert_eq!(root2, F80::new(0x3FFF, 0xB504_F333_F9DE_6484));

        // Smallest positive subnormal arithmetic
        let min_sub = F80::new(0x0000, 1u64);
        assert_eq!(min_sub + min_sub, F80::new(0x0000, 2u64));
        assert_eq!(min_sub * two, F80::new(0x0000, 2u64));

        // Signed zero & infinity identities
        let neg_zero = F80::zero(1);
        let pos_zero = F80::zero(0);
        assert_eq!((neg_zero + neg_zero).se, 0x8000);
        assert_eq!((pos_zero + neg_zero).se, 0x0000);
        assert_eq!(neg_zero.sqrt().se, 0x8000);
        assert_eq!((one / neg_zero), F80::inf(1));
        assert_eq!((one / pos_zero), F80::inf(0));

        // Overflow to +Inf
        let max_finite = F80::new(0x7FFE, u64::MAX);
        assert_eq!(max_finite * two, F80::inf(0));
    }
}
