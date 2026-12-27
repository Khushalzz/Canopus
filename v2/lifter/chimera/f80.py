"""Pure-Python IEEE 754 80-bit extended-precision (x87 F80) arithmetic engine.

Representation: ``F80(se, sig)`` where:
- ``se`` is a 16-bit unsigned integer: bit 15 = sign, bits 14..0 = biased exponent (bias 16383).
- ``sig`` is a 64-bit unsigned integer with the explicit x87 integer bit at bit 63.

Rounding mode: IEEE 754 round-to-nearest-even (x87 default RC=00, PC=11).
Canonical QNaN indefinite: ``F80(0xFFFF, 0xC000_0000_0000_0000)``.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
import struct

BIAS = 16383
EXP_MAX = 0x7FFF
MASK64 = (1 << 64) - 1
BIT63 = 1 << 63
QNAN_IND = (0xFFFF, 0xC000_0000_0000_0000)
I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1

CMP_LT = -1
CMP_EQ = 0
CMP_GT = 1
CMP_UNORDERED = 2


@dataclass(frozen=True)
class F80:
    se: int
    sig: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "se", self.se & 0xFFFF)
        object.__setattr__(self, "sig", self.sig & MASK64)

    @property
    def sign(self) -> int:
        return (self.se >> 15) & 1

    @property
    def exp(self) -> int:
        return self.se & 0x7FFF

    def is_nan(self) -> bool:
        return self.exp == EXP_MAX and (self.sig & (BIT63 - 1)) != 0

    def is_inf(self) -> bool:
        return self.exp == EXP_MAX and self.sig == BIT63

    def is_zero(self) -> bool:
        return self.exp == 0 and self.sig == 0

    def to_bytes(self) -> bytes:
        return struct.pack("<QH", self.sig, self.se)

    @classmethod
    def from_bytes(cls, data: bytes) -> "F80":
        if len(data) != 10:
            raise ValueError(f"F80 requires 10 bytes, got {len(data)}")
        sig, se = struct.unpack("<QH", data)
        return cls(se, sig)

    @classmethod
    def qnan(cls) -> "F80":
        return cls(*QNAN_IND)

    @classmethod
    def inf(cls, sign: int = 0) -> "F80":
        return cls(((sign & 1) << 15) | EXP_MAX, BIT63)

    @classmethod
    def zero(cls, sign: int = 0) -> "F80":
        return cls((sign & 1) << 15, 0)


def _pack(sign: int, exp: int, sig: int) -> F80:
    return F80(((sign & 1) << 15) | (exp & 0x7FFF), sig & MASK64)


def _round_shift_right(val: int, shift: int) -> int:
    """Round-to-nearest-even right shift of nonnegative integer *val* by *shift* bits."""
    if shift <= 0:
        return val << (-shift)
    if shift > val.bit_length() + 1:
        return 0
    q = val >> shift
    half = 1 << (shift - 1)
    rem = val & ((1 << shift) - 1)
    if rem > half or (rem == half and (q & 1)):
        q += 1
    return q


def _normalize_and_round(sign: int, exp: int, sig: int) -> F80:
    """Normalize arbitrary positive integer *sig* representing sig * 2^(exp - BIAS - 63) with single rounding."""
    if sig == 0:
        return F80.zero(sign)

    bl = sig.bit_length()
    norm_exp = exp + (bl - 64)

    if norm_exp <= 0:
        # Subnormal (or underflow): single combined shift to avoid double rounding.
        total_shift = (bl - 64) + (1 - norm_exp)  # == 1 - exp
        if total_shift > 0:
            sig = _round_shift_right(sig, total_shift)
        elif total_shift < 0:
            sig <<= -total_shift
        if sig == 0:
            return F80.zero(sign)
        if sig >= BIT63:
            return _pack(sign, 1, BIT63)
        return _pack(sign, 0, sig)

    if bl > 64:
        sig = _round_shift_right(sig, bl - 64)
        exp = norm_exp
        if sig >= (1 << 64):
            sig >>= 1
            exp += 1
    elif bl < 64:
        sig <<= 64 - bl
        exp = norm_exp

    if exp >= EXP_MAX:
        return F80.inf(sign)
    return _pack(sign, exp, sig)


def _unpack_finite_nonzero(x: F80) -> tuple[int, int, int]:
    """Return (sign, unbiased_e_plus_bias, sig) so value = (-1)^s * sig * 2^(exp - BIAS - 63)."""
    sign = x.sign
    exp = x.exp
    sig = x.sig
    if exp == 0:
        # Subnormal: effective exponent is 1, normalize sig to bit 63
        shift = 64 - sig.bit_length()
        return sign, 1 - shift, sig << shift
    return sign, exp, sig


def _propagate_nan(a: F80, b: F80 | None = None) -> F80:
    if a.is_nan():
        return F80(a.se, a.sig | (1 << 62) | BIT63)
    if b is not None and b.is_nan():
        return F80(b.se, b.sig | (1 << 62) | BIT63)
    return F80.qnan()


def neg(x: F80) -> F80:
    return F80(x.se ^ 0x8000, x.sig)


def abs_f80(x: F80) -> F80:
    return F80(x.se & 0x7FFF, x.sig)


def from_i64(v: int) -> F80:
    if v == 0:
        return F80.zero(0)
    sign = 1 if v < 0 else 0
    mag = -v if v < 0 else v
    return _normalize_and_round(sign, BIAS + 63, mag)


def to_i64_trunc(x: F80) -> int:
    if x.is_nan() or x.is_inf():
        return I64_MIN
    if x.is_zero():
        return 0
    sign, exp, sig = _unpack_finite_nonzero(x)
    unbiased = exp - BIAS
    if unbiased < 0:
        return 0
    if unbiased > 63:
        return I64_MIN
    shift = 63 - unbiased
    mag = sig >> shift
    if sign:
        val = -mag
        return val if val >= I64_MIN else I64_MIN
    return mag if mag <= I64_MAX else I64_MIN


def from_f64_bits(bits: int) -> F80:
    bits &= MASK64
    sign = (bits >> 63) & 1
    exp = (bits >> 52) & 0x7FF
    frac = bits & ((1 << 52) - 1)
    if exp == 0x7FF:
        if frac == 0:
            return F80.inf(sign)
        return F80((sign << 15) | EXP_MAX, BIT63 | (1 << 62) | (frac << 11))
    if exp == 0:
        if frac == 0:
            return F80.zero(sign)
        # f64 subnormal -> exact f80 normal
        return _normalize_and_round(sign, (1 - 1023) + BIAS + 11, frac)
    return _pack(sign, (exp - 1023) + BIAS, BIT63 | (frac << 11))


def from_f64(v: float) -> F80:
    return from_f64_bits(struct.unpack("<Q", struct.pack("<d", v))[0])


def to_f64_bits(x: F80) -> int:
    sign = x.sign
    if x.is_nan():
        payload = (x.sig >> 11) & ((1 << 52) - 1)
        return (sign << 63) | (0x7FF << 52) | (1 << 51) | payload
    if x.is_inf():
        return (sign << 63) | (0x7FF << 52)
    if x.is_zero():
        return sign << 63

    _, exp, sig = _unpack_finite_nonzero(x)
    unbiased = exp - BIAS
    f64_exp = unbiased + 1023
    if f64_exp >= 0x7FF:
        return (sign << 63) | (0x7FF << 52)
    if f64_exp <= 0:
        # Subnormal f64
        shift = 11 + (1 - f64_exp)
        mant = _round_shift_right(sig, shift)
        if mant >= (1 << 52):
            return (sign << 63) | (1 << 52)
        return (sign << 63) | mant
    mant = _round_shift_right(sig, 11)
    if mant >= (1 << 53):
        mant >>= 1
        f64_exp += 1
        if f64_exp >= 0x7FF:
            return (sign << 63) | (0x7FF << 52)
    return (sign << 63) | (f64_exp << 52) | (mant & ((1 << 52) - 1))


def to_f64(x: F80) -> float:
    return struct.unpack("<d", struct.pack("<Q", to_f64_bits(x)))[0]


def add(a: F80, b: F80) -> F80:
    if a.is_nan() or b.is_nan():
        return _propagate_nan(a, b)
    if a.is_inf() or b.is_inf():
        if a.is_inf() and b.is_inf() and a.sign != b.sign:
            return F80.qnan()
        return a if a.is_inf() else b
    if a.is_zero() and b.is_zero():
        return F80.zero(a.sign & b.sign)
    if a.is_zero():
        return b
    if b.is_zero():
        return a

    sa, ea, ma = _unpack_finite_nonzero(a)
    sb, eb, mb = _unpack_finite_nonzero(b)

    # Ensure ea >= eb
    if ea < eb or (ea == eb and ma < mb):
        sa, ea, ma, sb, eb, mb = sb, eb, mb, sa, ea, ma

    diff = ea - eb
    if diff > 66:
        # Sticky bit preserves exact rounding without massive shifts
        shifted_mb = 1
        guard_shift = 3
        ma_g = ma << guard_shift
        mb_g = shifted_mb
    else:
        guard_shift = 3
        ma_g = ma << guard_shift
        if diff == 0:
            mb_g = mb << guard_shift
        elif diff <= guard_shift:
            mb_g = mb << (guard_shift - diff)
        else:
            rshift = diff - guard_shift
            sticky = 1 if (mb & ((1 << rshift) - 1)) != 0 else 0
            mb_g = (mb >> rshift) | sticky

    if sa == sb:
        res_sig = ma_g + mb_g
        return _normalize_and_round(sa, ea - guard_shift, res_sig)
    res_sig = ma_g - mb_g
    if res_sig == 0:
        return F80.zero(0)
    return _normalize_and_round(sa, ea - guard_shift, res_sig)


def sub(a: F80, b: F80) -> F80:
    if a.is_nan() or b.is_nan():
        return _propagate_nan(a, b)
    return add(a, neg(b))


def mul(a: F80, b: F80) -> F80:
    if a.is_nan() or b.is_nan():
        return _propagate_nan(a, b)
    sign = a.sign ^ b.sign
    if (a.is_inf() and b.is_zero()) or (b.is_inf() and a.is_zero()):
        return F80.qnan()
    if a.is_inf() or b.is_inf():
        return F80.inf(sign)
    if a.is_zero() or b.is_zero():
        return F80.zero(sign)

    _, ea, ma = _unpack_finite_nonzero(a)
    _, eb, mb = _unpack_finite_nonzero(b)
    prod = ma * mb
    # prod represents value * 2^(126 - (ea - BIAS) - (eb - BIAS))
    return _normalize_and_round(sign, ea + eb - BIAS - 63, prod)


def div(a: F80, b: F80) -> F80:
    if a.is_nan() or b.is_nan():
        return _propagate_nan(a, b)
    sign = a.sign ^ b.sign
    if (a.is_inf() and b.is_inf()) or (a.is_zero() and b.is_zero()):
        return F80.qnan()
    if a.is_inf() or b.is_zero():
        return F80.inf(sign)
    if a.is_zero() or b.is_inf():
        return F80.zero(sign)

    _, ea, ma = _unpack_finite_nonzero(a)
    _, eb, mb = _unpack_finite_nonzero(b)
    # Shift numerator left by 66 bits so quotient has >= 66 bits + sticky bit for exact RNE.
    num = ma << 66
    q, rem = divmod(num, mb)
    if rem:
        q |= 1
    return _normalize_and_round(sign, ea - eb + BIAS - 3, q)


def sqrt_f80(a: F80) -> F80:
    if a.is_nan():
        return _propagate_nan(a)
    if a.is_zero():
        return a
    if a.sign:
        return F80.qnan()
    if a.is_inf():
        return a

    _, ea, ma = _unpack_finite_nonzero(a)
    unbiased = ea - BIAS
    # Make unbiased exponent even: ma * 2^(unbiased - 63)
    if (unbiased & 1) != 0:
        unbiased -= 1
        ma <<= 1
    # Shift so isqrt yields >= 66 bits (shift by 69 -> 133..134 bits -> isqrt has 67 bits)
    scaled = ma << 69
    root = math.isqrt(scaled)
    rem = scaled - root * root
    if rem:
        root = (root << 1) | 1
        exp_out = (unbiased >> 1) + BIAS - 4
    else:
        root <<= 1
        exp_out = (unbiased >> 1) + BIAS - 4
    return _normalize_and_round(0, exp_out, root)


def cmp_f80(a: F80, b: F80) -> int:
    if a.is_nan() or b.is_nan():
        return CMP_UNORDERED
    if a.is_zero() and b.is_zero():
        return CMP_EQ
    if a.sign != b.sign:
        return CMP_LT if a.sign else CMP_GT
    # Same sign
    if a.is_inf() and b.is_inf():
        return CMP_EQ
    if a.is_inf():
        return CMP_LT if a.sign else CMP_GT
    if b.is_inf():
        return CMP_GT if a.sign else CMP_LT
    _, ea, ma = _unpack_finite_nonzero(a)
    _, eb, mb = _unpack_finite_nonzero(b)
    if (ea, ma) == (eb, mb):
        return CMP_EQ
    mag_lt = (ea, ma) < (eb, mb)
    if a.sign:
        return CMP_GT if mag_lt else CMP_LT
    return CMP_LT if mag_lt else CMP_GT
