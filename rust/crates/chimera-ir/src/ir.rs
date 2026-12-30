//! Typed guest IR mirroring `v2/lifter/chimera/ir/schema.py` (contract v1.1).
//!
//! Serialization is a JSON document with tagged effects/terminators so the
//! Python lifter can export lifted programs and the Rust recompiler can ingest
//! them without a hand-written binary bridge.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Scalar type: integer bit width (8/16/32/64) or `bool`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ty {
    Bits(u8),
    Bool,
}

impl Ty {
    /// Width in bits for integer types.
    pub fn bits(self) -> Option<u8> {
        match self {
            Ty::Bits(w) => Some(w),
            Ty::Bool => None,
        }
    }

    /// True when this is a valid integer width.
    pub fn is_bits(self) -> bool {
        matches!(self, Ty::Bits(8 | 16 | 32 | 64))
    }
}

impl Serialize for Ty {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Ty::Bits(w) => serializer.serialize_u8(*w),
            Ty::Bool => serializer.serialize_str("bool"),
        }
    }
}

impl<'de> Deserialize<'de> for Ty {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TyVisitor;
        impl<'de> serde::de::Visitor<'de> for TyVisitor {
            type Value = Ty;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("integer width 8/16/32/64 or the string \"bool\"")
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Ty, E> {
                match v {
                    8 => Ok(Ty::Bits(8)),
                    16 => Ok(Ty::Bits(16)),
                    32 => Ok(Ty::Bits(32)),
                    64 => Ok(Ty::Bits(64)),
                    other => Err(E::custom(format!("invalid integer width {other}"))),
                }
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Ty, E> {
                if v == "bool" {
                    Ok(Ty::Bool)
                } else {
                    Err(E::custom(format!("invalid type {v:?}")))
                }
            }
        }
        deserializer.deserialize_any(TyVisitor)
    }
}

/// Constant payload: bool or unsigned integer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ConstValue {
    /// Boolean constant.
    Bool(bool),
    /// Unsigned integer constant (fits in u64; masked to its type width on use).
    Int(u64),
}

/// SSA operand: a typed constant or a block-local SSA value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "k", rename_all = "snake_case")]
pub enum Atom {
    /// Block-local SSA value reference.
    Value {
        /// Value id.
        id: u16,
        /// Value type.
        ty: Ty,
    },
    /// Typed constant.
    Const {
        /// Constant payload.
        value: ConstValue,
        /// Constant type.
        ty: Ty,
    },
}

impl Atom {
    /// Operand type.
    pub fn ty(&self) -> Ty {
        match self {
            Atom::Value { ty, .. } | Atom::Const { ty, .. } => *ty,
        }
    }

    /// Construct a bits-typed constant.
    pub fn int(value: u64, bits: u8) -> Self {
        Atom::Const {
            value: ConstValue::Int(value),
            ty: Ty::Bits(bits),
        }
    }

    /// Construct a bool constant.
    pub fn bool(value: bool) -> Self {
        Atom::Const {
            value: ConstValue::Bool(value),
            ty: Ty::Bool,
        }
    }
}

/// Block-local SSA value definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Value {
    /// Value id (block-local).
    pub id: u16,
    /// Value type.
    pub ty: Ty,
}

/// Vector SSA value definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VValue {
    /// Vector value id.
    pub id: u16,
}

/// Guest block identity: static PC plus bounded return-context stack.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Key {
    /// Guest machine PC.
    pub pc: u64,
    /// Static return context (call continuation PCs).
    #[serde(default)]
    pub context: Vec<u64>,
}

/// Register declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegDecl {
    /// Register name.
    pub name: String,
    /// Register width in bits.
    #[serde(default = "default_width")]
    pub width: u8,
}

/// Vector register declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VRegDecl {
    /// Vector register name.
    pub name: String,
    /// Vector register width in bits (`128` for XMM, `256` for YMM).
    #[serde(default = "default_vwidth")]
    pub width: u16,
}

fn default_vwidth() -> u16 {
    128
}

fn default_width() -> u8 {
    64
}

fn default_one() -> u8 {
    1
}

fn default_policy() -> String {
    "replace".to_string()
}

/// One IR effect. JSON tag is `"op"` in snake_case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Effect {
    /// Read a register slice into an SSA value.
    ReadReg {
        /// Result value.
        out: Value,
        /// Register name.
        reg: String,
        /// Low bit position.
        #[serde(default)]
        lsb: u8,
    },
    /// Write a register slice from an operand.
    WriteReg {
        /// Register name.
        reg: String,
        /// Source operand.
        src: Atom,
        /// `replace`, `merge` or `zero_extend`.
        #[serde(default = "default_policy")]
        policy: String,
        /// Low bit position.
        #[serde(default)]
        lsb: u8,
    },
    /// Read an architectural flag.
    ReadFlag {
        /// Result value.
        out: Value,
        /// Flag name.
        name: String,
    },
    /// Write an architectural flag (`src = None` marks it undefined).
    WriteFlag {
        /// Flag name.
        name: String,
        /// New value, or `null` for undefined.
        #[serde(default)]
        src: Option<Atom>,
    },
    /// Conditionally update a flag value and definedness together.
    WriteFlagSelect {
        name: String,
        cond: Atom,
        yes: Option<Atom>,
        no: Option<Atom>,
    },
    /// Upper half of an unsigned or signed 32- or 64-bit multiplication.
    MulHigh {
        out: Value,
        lhs: Atom,
        rhs: Atom,
        #[serde(default)]
        signed: bool,
    },
    /// Whole high:low division; zero divisor and overflow trap.
    Div {
        out: Value,
        lhs: Atom,
        high: Atom,
        rhs: Atom,
        signed: bool,
        remainder: bool,
    },
    /// Typed arithmetic / logic operation with optional flag outputs.
    Alu {
        /// Result value.
        out: Value,
        /// `add|sub|and|or|xor|mul|shl|lshr|ashr`.
        #[serde(rename = "alu")]
        alu: String,
        /// Left operand.
        lhs: Atom,
        /// Right operand.
        rhs: Atom,
        /// Flag name -> result value pairs.
        #[serde(default)]
        flags: Vec<(String, Value)>,
    },
    /// Width cast (`trunc`, `zext`, `sext`).
    Cast {
        /// Result value.
        out: Value,
        /// Source operand.
        src: Atom,
        /// Cast kind.
        kind: String,
    },
    /// Boolean negation.
    BoolNot {
        /// Result value.
        out: Value,
        /// Source operand.
        src: Atom,
    },
    /// Conditional select.
    Select {
        /// Result value.
        out: Value,
        /// Boolean condition.
        cond: Atom,
        /// Value when true.
        yes: Atom,
        /// Value when false.
        no: Atom,
    },
    /// Little-endian typed load from guest memory.
    Load {
        /// Result value.
        out: Value,
        /// 64-bit guest virtual address operand.
        addr: Atom,
    },
    /// Compare a guest scalar to one admitted static PC (never a dispatch key).
    CheckTarget {
        /// Guest scalar operand.
        src: Atom,
        /// Expected static PC.
        expected: u64,
    },
    /// Thread-local (FS-relative) load.
    FsLoad {
        /// Result value.
        out: Value,
        /// Signed displacement.
        disp: i64,
    },
    /// Thread-local (FS-relative) store.
    FsStore {
        /// Signed displacement.
        disp: i64,
        /// Value to store.
        src: Atom,
    },
    /// Little-endian typed store to guest memory.
    Store {
        /// 64-bit guest virtual address operand.
        addr: Atom,
        /// Source operand (width from its type).
        src: Atom,
    },
    /// Push 64 bits on the synthetic stack named by `stack_reg`.
    Push64 {
        /// Stack-pointer register name.
        stack_reg: String,
        /// Value operand.
        src: Atom,
    },
    /// Pop 64 bits from the synthetic stack.
    Pop64 {
        /// Result value.
        out: Value,
        /// Stack-pointer register name.
        stack_reg: String,
    },
    /// Read a 128-bit vector register.
    VReadReg {
        /// Result value.
        out: VValue,
        /// Vector register name.
        reg: String,
    },
    /// Write (or undefine) a 128-bit vector register.
    VWriteReg {
        /// Vector register name.
        reg: String,
        /// Source value, or `null` for undefined.
        #[serde(default)]
        src: Option<VValue>,
    },
    /// 16-byte vector constant.
    VConst {
        /// Result value.
        out: VValue,
        /// 16 bytes.
        data: Vec<u8>,
    },
    /// Move a 32-bit scalar into the low lane, zeroing the rest.
    VMovD {
        /// Result value.
        out: VValue,
        /// Source operand.
        src: Atom,
    },
    /// Vector bitwise XOR.
    VXor {
        /// Result value.
        out: VValue,
        /// Left operand.
        lhs: VValue,
        /// Right operand.
        rhs: VValue,
    },
    /// Vector bitwise AND.
    VAnd {
        /// Result value.
        out: VValue,
        /// Left operand.
        lhs: VValue,
        /// Right operand.
        rhs: VValue,
    },
    /// Vector bitwise OR.
    VOr {
        /// Result value.
        out: VValue,
        /// Left operand.
        lhs: VValue,
        /// Right operand.
        rhs: VValue,
    },
    /// Interleave low bytes of two vectors.
    VUnpackLo8 {
        /// Result value.
        out: VValue,
        /// Left operand.
        lhs: VValue,
        /// Right operand.
        rhs: VValue,
    },
    /// Interleave low 16-bit words of two vectors (`punpcklwd`).
    #[serde(rename = "v_unpack_lo16")]
    VUnpackLo16 {
        /// Result value.
        out: VValue,
        /// Left operand.
        lhs: VValue,
        /// Right operand.
        rhs: VValue,
    },
    /// Interleave low 64-bit quadwords of two vectors (`punpcklqdq` / `unpcklpd`).
    #[serde(rename = "v_unpack_lo64")]
    VUnpackLo64 {
        /// Result value.
        out: VValue,
        /// Left operand.
        lhs: VValue,
        /// Right operand.
        rhs: VValue,
    },
    /// Packed 8-bit byte equality comparison (`pcmpeqb`).
    #[serde(rename = "v_pcmpeq_b")]
    VPcmpeqB {
        /// Result value.
        out: VValue,
        /// Left operand.
        lhs: VValue,
        /// Right operand.
        rhs: VValue,
    },
    /// Packed 32-bit integer addition (`paddd`).
    #[serde(rename = "v_padd_d")]
    VPaddD {
        out: VValue,
        lhs: VValue,
        rhs: VValue,
    },
    /// Packed unsigned 8-bit minimum (`pminub`).
    #[serde(rename = "v_pmin_ub")]
    VPminUB {
        out: VValue,
        lhs: VValue,
        rhs: VValue,
    },
    /// Packed signed 16-bit minimum (`pminsw`).
    #[serde(rename = "v_pmin_sw")]
    VPminSW {
        out: VValue,
        lhs: VValue,
        rhs: VValue,
    },
    /// Packed 32-bit logical left shift by immediate (`pslld xmm, imm8`).
    #[serde(rename = "v_psll_d_imm")]
    VPsllDImm { out: VValue, src: VValue, imm8: u8 },
    /// Packed 32-bit arithmetic right shift by immediate (`psrad xmm, imm8`).
    #[serde(rename = "v_psra_d_imm")]
    VPsraDImm { out: VValue, src: VValue, imm8: u8 },
    /// Packed 32-bit logical right shift by immediate (`psrld xmm, imm8`).
    #[serde(rename = "v_psrl_d_imm")]
    VPsrlDImm { out: VValue, src: VValue, imm8: u8 },
    /// Packed 2x f64 addition (`addpd`).
    #[serde(rename = "v_add_pd")]
    VAddPD {
        out: VValue,
        lhs: VValue,
        rhs: VValue,
    },
    /// Packed 2x f64 multiplication (`mulpd`).
    #[serde(rename = "v_mul_pd")]
    VMulPD {
        out: VValue,
        lhs: VValue,
        rhs: VValue,
    },
    /// Packed 2x f64 subtraction (`subpd`).
    #[serde(rename = "v_sub_pd")]
    VSubPD {
        out: VValue,
        lhs: VValue,
        rhs: VValue,
    },
    /// Extract 16-bit word lane zero-extended to GPR (`pextrw r32/r64, xmm, imm8`).
    #[serde(rename = "v_pextr_w")]
    VPextrW { out: Value, src: VValue, imm8: u8 },
    /// Architectural x87 FPU stack operation (backed by soft-float binary128 + exact 80-bit tbyte pack/unpack).
    #[serde(rename = "x87_op")]
    X87Op {
        kind: String,
        #[serde(default)]
        addr: Option<Atom>,
        #[serde(default)]
        mem_size: u8,
        #[serde(default)]
        reg_idx: u8,
        #[serde(default)]
        out: Option<Value>,
    },
    /// Extract MSB of each of 16 bytes into a 16-bit scalar mask (`pmovmskb`).
    #[serde(rename = "v_pmovmskb")]
    VPmovmskb {
        /// Scalar result value (32-bit or 64-bit, zero-extended).
        out: Value,
        /// Source vector.
        src: VValue,
    },
    /// Extract MSB of each of 32 bytes into a 32-bit scalar mask (`vpmovmskb ymm`).
    #[serde(rename = "v_pmovmskb256")]
    VPmovmskb256 {
        /// Scalar result value (32-bit or 64-bit, zero-extended).
        out: Value,
        /// Source 256-bit vector.
        src: VValue,
    },
    /// Scalar f64 predicate comparison mask (`cmpsd` / `cmpeqsd` / `cmpltsd` / `cmpneqsd`).
    #[serde(rename = "v_f64_cmp_mask")]
    VF64CmpMask {
        /// Result vector (low 64 bits all-1s or all-0s, high 64 bits from dst).
        out: VValue,
        /// Destination vector (provides lhs f64 and upper 64 bits).
        dst: VValue,
        /// Source vector (provides rhs f64).
        src: VValue,
        /// SSE2 comparison predicate imm8 (0..=7).
        imm8: u8,
    },
    /// Shuffle low four 16-bit lanes by imm8.
    VShuffleLo16 {
        /// Result value.
        out: VValue,
        /// Source vector.
        src: VValue,
        /// Lane selector.
        imm8: u8,
    },
    /// Shuffle four 32-bit lanes by imm8.
    VShuffle32 {
        /// Result value.
        out: VValue,
        /// Source vector.
        src: VValue,
        /// Lane selector.
        imm8: u8,
    },
    /// 16-byte vector load.
    VLoad {
        /// Result value.
        out: VValue,
        /// Address operand.
        addr: Atom,
        /// Required alignment (1 or 16).
        #[serde(default = "default_one")]
        alignment: u8,
    },
    /// Low 32-bit vector lane load (zeros upper 96 bits).
    VLoadD { out: VValue, addr: Atom },
    /// Low 64-bit vector lane load (zeros upper 64 bits).
    VLoadQ { out: VValue, addr: Atom },
    /// Copy low 64-bit scalar from `src` into `dst`, preserving upper 64 bits of `dst`.
    #[serde(rename = "v_mov_sd", alias = "v_mov_s_d")]
    VMovSD {
        out: VValue,
        dst: VValue,
        src: VValue,
    },
    /// Copy low 32-bit scalar from `src` into `dst`, preserving upper 96 bits of `dst`.
    #[serde(rename = "v_mov_ss", alias = "v_mov_s_s")]
    VMovSS {
        out: VValue,
        dst: VValue,
        src: VValue,
    },
    /// Scalar IEEE-754 f64 binary op (`add|sub|mul|div|min|max`), preserving upper 64 bits of `lhs`.
    #[serde(rename = "v_f64_bin")]
    VF64Bin {
        out: VValue,
        #[serde(rename = "fop")]
        fop: String,
        lhs: VValue,
        rhs: VValue,
    },
    /// Scalar IEEE-754 f64 square root (`sqrtsd`), preserving upper 64 bits of `dst`.
    #[serde(rename = "v_f64_sqrt")]
    VF64Sqrt {
        out: VValue,
        dst: VValue,
        src: VValue,
    },
    /// Scalar IEEE-754 f64 unordered/ordered compare (`ucomisd`/`comisd`) producing x86 ZF, PF, CF.
    #[serde(rename = "v_f64_cmp")]
    VF64Cmp {
        zf: Value,
        pf: Value,
        cf: Value,
        lhs: VValue,
        rhs: VValue,
    },
    /// Signed 32- or 64-bit integer to scalar IEEE-754 f64 (`cvtsi2sd`), preserving upper 64 bits of `dst`.
    #[serde(rename = "v_f64_from_int")]
    VF64FromInt { out: VValue, dst: VValue, src: Atom },
    /// Scalar IEEE-754 f64 to signed 32- or 64-bit integer (`cvttsd2si` if `trunc`, else `cvtsd2si`).
    #[serde(rename = "v_f64_to_int")]
    VF64ToInt {
        out: Value,
        src: VValue,
        trunc: bool,
    },
    /// Scalar IEEE-754 f32 binary op (`add|sub|mul|div|min|max`), preserving upper 96 bits of `lhs`.
    #[serde(rename = "v_f32_bin")]
    VF32Bin {
        out: VValue,
        #[serde(rename = "fop")]
        fop: String,
        lhs: VValue,
        rhs: VValue,
    },
    /// Scalar IEEE-754 f32 square root (`sqrtss`), preserving upper 96 bits of `dst`.
    #[serde(rename = "v_f32_sqrt")]
    VF32Sqrt {
        out: VValue,
        dst: VValue,
        src: VValue,
    },
    /// Scalar IEEE-754 f32 compare (`ucomiss`/`comiss`) producing x86 ZF, PF, CF.
    #[serde(rename = "v_f32_cmp")]
    VF32Cmp {
        zf: Value,
        pf: Value,
        cf: Value,
        lhs: VValue,
        rhs: VValue,
    },
    /// Signed 32- or 64-bit integer to scalar IEEE-754 f32 (`cvtsi2ss`), preserving upper 96 bits of `dst`.
    #[serde(rename = "v_f32_from_int")]
    VF32FromInt { out: VValue, dst: VValue, src: Atom },
    /// Scalar IEEE-754 f32 to signed 32- or 64-bit integer (`cvttss2si` if `trunc`, else `cvtss2si`).
    #[serde(rename = "v_f32_to_int")]
    VF32ToInt {
        out: Value,
        src: VValue,
        trunc: bool,
    },
    /// Scalar IEEE-754 f64 to f32 (`cvtsd2ss`), preserving upper 96 bits of `dst`.
    #[serde(rename = "v_f64_to_f32")]
    VF64ToF32 {
        out: VValue,
        dst: VValue,
        src: VValue,
    },
    /// Scalar IEEE-754 f32 to f64 (`cvtss2sd`), preserving upper 64 bits of `dst`.
    #[serde(rename = "v_f32_to_f64")]
    VF32ToF64 {
        out: VValue,
        dst: VValue,
        src: VValue,
    },
    /// Scalar IEEE-754 f64 round (`roundsd`: 0=nearest, 1=floor, 2=ceil, 3=trunc), preserving upper 64 bits of `dst`.
    #[serde(rename = "v_f64_round")]
    VF64Round {
        out: VValue,
        dst: VValue,
        src: VValue,
        mode: u8,
    },
    /// Low 64-bit vector lane store.
    VStoreQ { addr: Atom, src: VValue },
    /// Low 32-bit vector lane store.
    VStoreD { addr: Atom, src: VValue },
    /// Unsigned multiply of low 32-bit lanes into 64-bit lanes.
    #[serde(rename = "v_mul_udq", alias = "v_mul_u_d_q")]
    VMulUDQ {
        out: VValue,
        lhs: VValue,
        rhs: VValue,
    },
    /// Interleave low 32-bit lanes.
    VUnpackLo32 {
        out: VValue,
        lhs: VValue,
        rhs: VValue,
    },
    /// Signed 32-bit lane greater-than comparison.
    VCmpGt32 {
        out: VValue,
        lhs: VValue,
        rhs: VValue,
    },
    /// Bitwise (~lhs) & rhs.
    #[serde(rename = "v_pandn", alias = "v_pand_n")]
    VPandN {
        out: VValue,
        lhs: VValue,
        rhs: VValue,
    },
    /// Extract low 32-bit vector lane.
    VExtractD { out: Value, src: VValue },
    /// 16-byte vector store.
    VStore {
        /// Address operand.
        addr: Atom,
        /// Source vector.
        src: VValue,
        /// Required alignment (1 or 16).
        #[serde(default = "default_one")]
        alignment: u8,
    },
    /// 80-bit x87 extended operation over `(se, m)` pairs (see `F80_SIGNATURES`
    /// in the Python schema). `rm` operands are the x87 RC field.
    F80 {
        /// Operation name.
        #[serde(rename = "f80", alias = "f80_op")]
        f80_op: String,
        /// Result values, in signature order.
        outs: Vec<Value>,
        /// Operands, in signature order.
        ins: Vec<Atom>,
    },
    /// Scalar bit-manipulation unary op (`ctz`, `clz`, `popcnt`, `bswap`).
    BitOp {
        out: Value,
        bit_op: String,
        src: Atom,
    },
    /// BMI2 parallel bit deposit / extract (`pdep`, `pext`).
    BitDeposit {
        out: Value,
        dep_op: String,
        src: Atom,
        mask: Atom,
    },
    /// Carry-in / borrow-in ALU op (`adc`, `sbb`) with optional flag outputs.
    AluCarry {
        out: Value,
        #[serde(rename = "alu")]
        alu: String,
        lhs: Atom,
        rhs: Atom,
        carry_in: Atom,
        #[serde(default)]
        flags: Vec<(String, Value)>,
    },
    /// Windows x86-64 GS-relative (TEB/PEB) load.
    GsLoad { out: Value, disp: i64 },
    /// Read current FS segment base (Linux x86-64 TLS base).
    ReadFsBase {
        /// 64-bit base address result.
        out: Value,
    },
    /// Read current GS segment base (Win64 TEB / x86-64 GS base).
    ReadGsBase {
        /// 64-bit base address result.
        out: Value,
    },
    /// Windows x86-64 GS-relative (TEB/PEB) store.
    GsStore { disp: i64, src: Atom },
    /// Memory ordering fence (`acquire`, `release`, `acq_rel`, `seq_cst`).
    Fence { ordering: String },
    /// Atomic read-modify-write (`xchg`, `add`, `sub`, `and`, `or`, `xor`), returns old value.
    AtomicRmw {
        out: Value,
        rmw_op: String,
        addr: Atom,
        src: Atom,
    },
    /// Atomic compare-and-exchange (8/16/32/64-bit).
    CmpXchg {
        out: Value,
        exchanged: Value,
        addr: Atom,
        expected: Atom,
        desired: Atom,
    },
    /// Atomic 128-bit compare-and-exchange (`LOCK CMPXCHG16B`, 16-byte aligned).
    CmpXchg128 {
        out_lo: Value,
        out_hi: Value,
        exchanged: Value,
        addr: Atom,
        exp_lo: Atom,
        exp_hi: Atom,
        des_lo: Atom,
        des_hi: Atom,
    },
    /// Deterministic virtual CPUID query (Comet Lake / i5-10400 feature profile).
    Cpuid {
        eax_out: Value,
        ebx_out: Value,
        ecx_out: Value,
        edx_out: Value,
        leaf: Atom,
        subleaf: Atom,
    },
    /// Deterministic virtual XGETBV query (XCR0).
    Xgetbv {
        eax_out: Value,
        edx_out: Value,
        xcr: Atom,
    },
    /// Read 32-bit MXCSR register.
    ReadMxcsr { out: Value },
    /// Write 32-bit MXCSR register.
    WriteMxcsr { src: Atom },
    /// Zero upper 128 bits of all 256-bit YMM registers (`vzeroupper`).
    VZeroUpper,
    /// Zero upper 128 bits of a 256-bit vector value (VEX 128-bit destination zeroing).
    VZeroHigh { out: VValue, src: VValue },
    /// 32-byte (256-bit YMM) vector load.
    VLoad256 {
        out: VValue,
        addr: Atom,
        #[serde(default = "default_one")]
        alignment: u8,
    },
    /// 32-byte (256-bit YMM) vector store.
    VStore256 {
        addr: Atom,
        src: VValue,
        #[serde(default = "default_one")]
        alignment: u8,
    },
    /// Typed reusable packed integer binary op (`add|sub|mul_lo|and|or|xor|andn|min_s|min_u|max_s|max_u|cmpeq|cmpgt_s`).
    VIntBin {
        out: VValue,
        iop: String,
        elem_bits: u8,
        width: u16,
        lhs: VValue,
        rhs: VValue,
    },
    /// Typed reusable packed integer shift (`shl|lshr|ashr`) by scalar count.
    VIntShift {
        out: VValue,
        sop: String,
        elem_bits: u8,
        width: u16,
        src: VValue,
        count: Atom,
    },
    /// Typed reusable packed IEEE-754 float binary op (`add|sub|mul|div|min|max`), 128 or 256-bit.
    VFpBin {
        out: VValue,
        fop: String,
        elem_bits: u8,
        width: u16,
        lhs: VValue,
        rhs: VValue,
    },
    /// Typed reusable packed IEEE-754 float square root (`sqrtps|sqrtpd|vsqrtps|vsqrtpd`), 128 or 256-bit.
    VFpSqrt {
        out: VValue,
        elem_bits: u8,
        width: u16,
        src: VValue,
    },
    /// Typed IEEE-754 fused multiply-add (`fmadd|fmsub|fnmadd|fnmsub`), scalar or 128/256-bit packed.
    VFma {
        out: VValue,
        fma_op: String,
        elem_bits: u8,
        width: u16,
        a: VValue,
        b: VValue,
        c: VValue,
    },
    /// Typed reusable vector shuffle/permute/broadcast (`pshufd|pshufb|shufps|shufpd|perm2i128|broadcast_32|broadcast_64`).
    VShuffle {
        out: VValue,
        kind: String,
        width: u16,
        lhs: VValue,
        rhs: VValue,
        imm8: u8,
    },
}

/// Block terminator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Terminator {
    /// Unconditional jump.
    Goto {
        /// Target block.
        target: Key,
    },
    /// Conditional jump on a bool operand.
    Branch {
        /// Boolean condition operand.
        cond: Atom,
        /// Target when true.
        yes: Key,
        /// Target when false.
        no: Key,
    },
    /// Static call: pushes `return_pc` on the synthetic stack and jumps.
    Call {
        /// Target block.
        target: Key,
        /// Return continuation PC.
        return_pc: u64,
        /// Stack-pointer register.
        stack_reg: String,
    },
    /// Static return: checks continuation and pops.
    Ret {
        /// Target block.
        target: Key,
        /// Expected continuation PC.
        expected: u64,
        /// Stack-pointer register.
        stack_reg: String,
    },
    /// Link-register call (AArch64 style).
    LinkCall {
        /// Target block.
        target: Key,
        /// Return continuation PC.
        return_pc: u64,
        /// Link register name.
        link_reg: String,
    },
    /// Link-register return.
    LinkRet {
        /// Target block.
        target: Key,
        /// Expected continuation PC.
        expected: u64,
        /// Link register name.
        link_reg: String,
    },
    /// Dynamic call: bounded shadow-stack call.
    DynamicCall {
        /// Target block.
        target: Key,
        /// Continuation block.
        continuation: Key,
        /// Stack-pointer register.
        stack_reg: String,
    },
    /// Dynamic return over a bounded allowed continuation set.
    DynamicRet {
        /// Allowed continuation keys.
        allowed: Vec<Key>,
        /// Stack-pointer register.
        stack_reg: String,
    },
    /// Runtime-checked indirect call via sorted admitted target table.
    IndirectCall {
        /// Runtime 64-bit guest target PC atom.
        target: Atom,
        /// Continuation block key pushed to guest and shadow stacks.
        continuation: Key,
        /// Stack-pointer register.
        stack_reg: String,
        /// Optional restricted allowed target keys (empty => any admitted guest block).
        #[serde(default)]
        allowed: Vec<Key>,
    },
    /// Runtime-checked indirect jump (e.g. jump tables, longjmp) via sorted admitted target table.
    IndirectJump {
        /// Runtime 64-bit guest target PC atom.
        target: Atom,
        /// Optional restricted allowed target keys (empty => any admitted guest block).
        #[serde(default)]
        allowed: Vec<Key>,
    },
    /// Modeled Linux service call.
    Syscall {
        /// Service name.
        service: String,
        /// 64-bit argument operands.
        args: Vec<Atom>,
        /// Result register.
        result_reg: String,
        /// Next block.
        next: Key,
        /// Additional register writes.
        #[serde(default)]
        set_regs: Vec<(String, Atom)>,
        /// Registers made undefined.
        #[serde(default)]
        undef_regs: Vec<String>,
        /// Flags made undefined.
        #[serde(default)]
        undef_flags: Vec<String>,
    },
    /// Program exit with status (masked to 8 bits).
    Exit {
        /// Exit status operand.
        status: Atom,
    },
    /// Modeled user-mode HLT trap (status 125).
    GuestTrap,
    /// Opt-in trap for an instruction or service this model lacks. Structurally
    /// distinct from `GuestTrap`; exits 124 instead of 125.
    UnimplementedTrap {
        /// `instruction` or `service`.
        kind: String,
        /// Guest PC of the missing instruction or service.
        pc: u64,
        /// Human-readable description, e.g. `fld xword ptr [rbp - 0x90]`.
        text: String,
    },
}

/// A memory segment image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    /// Guest virtual address.
    pub vaddr: u64,
    /// Backing bytes.
    #[serde(default)]
    pub data: Vec<u8>,
    /// Virtual size.
    pub memsz: u64,
    /// Permission bits (PF_R=4, PF_W=2, PF_X=1).
    pub flags: u8,
}

/// Synthetic guest stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stack {
    /// Base address (lowest).
    pub base: u64,
    /// Size in bytes.
    pub size: u64,
    /// Initialized tail bytes placed at the top of the stack.
    #[serde(default)]
    pub initial: Vec<u8>,
}

impl Stack {
    /// Top (exclusive) address.
    pub fn top(&self) -> u64 {
        self.base + self.size
    }
}

/// One IR basic block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    /// Block identity.
    pub key: Key,
    /// Effect sequence (block-local SSA).
    pub effects: Vec<Effect>,
    /// Terminator.
    pub terminator: Terminator,
}

/// Runtime x86-64 process stack, with optional validated ELF program header table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessEntry {
    /// Guest PHDR address, entry size and entry count.
    pub phdr: Option<(u64, u64, u64)>,
}

/// ABI convention for an external bridged stub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StubAbi {
    /// System V AMD64 (`rdi, rsi, rdx, rcx, r8, r9`, `xmm0..xmm7`).
    Sysv,
    /// Microsoft Win64 (`rcx, rdx, r8, r9`, `xmm0..xmm3`, 32B shadow space).
    Win64,
    /// ARM64 AAPCS64 (`x0..x7`, `x30` link register).
    Aapcs64,
}

/// External library stub resolved at runtime by a native ARM64 bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalStub {
    /// Synthetic stub VA in `WIN32_STUB_BASE` or `LINUX_DYN_STUB_BASE`.
    pub stub_va: u64,
    /// Calling convention of the guest call site.
    pub abi: StubAbi,
    /// Library / DLL name (e.g. `libSDL2-2.0.so.0`, `kernel32.dll`).
    pub library: String,
    /// Exported symbol name (version suffix stripped when normalized).
    pub symbol: String,
    /// Number of integer/pointer arguments (0..=16).
    #[serde(default)]
    pub arg_count: u8,
    /// Number of floating-point arguments passed in XMM registers.
    #[serde(default)]
    pub fp_args: u8,
    /// True if the function returns a floating-point value in `xmm0`.
    #[serde(default)]
    pub has_fp_ret: bool,
}

/// Global data import populated by the runtime (e.g. `R_X86_64_COPY` for `stderr`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestGlobalImport {
    /// Guest virtual address of the slot to initialize before entry.
    pub guest_va: u64,
    /// Symbol name (`stdin`, `stdout`, `stderr`, etc.).
    pub symbol: String,
    /// Library name.
    pub library: String,
    /// Size in bytes (typically 8 for pointer slots).
    pub size: u32,
}

/// An exported symbol in an AOT-precompiled guest plugin DSO (ATLAS `dlopen`/`dlsym`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestPluginExport {
    pub name: String,
    #[serde(default)]
    pub version: String,
    pub va: u64,
}

/// An AOT-precompiled guest plugin DSO registered for runtime `dlopen`/`dlsym`/`dlclose`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestPluginModule {
    pub name: String,
    #[serde(default)]
    pub min_va: u64,
    #[serde(default)]
    pub max_va: u64,
    #[serde(default)]
    pub tls_modid: u64,
    #[serde(default)]
    pub tls_va: u64,
    #[serde(default)]
    pub tls_memsz: u64,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub init_array: Vec<u64>,
    #[serde(default)]
    pub fini_array: Vec<u64>,
    #[serde(default)]
    pub exports: Vec<GuestPluginExport>,
}

/// A whole-guest IR program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Program {
    /// Declared scalar registers.
    pub registers: Vec<RegDecl>,
    /// Initial register values `(name, value, defined_mask)`.
    #[serde(default)]
    pub initial_regs: Vec<(String, u64, u64)>,
    /// Initial flag values `(name, Option<bool>)`.
    #[serde(default)]
    pub initial_flags: Vec<(String, Option<bool>)>,
    /// Mapped segments.
    #[serde(default)]
    pub segments: Vec<Segment>,
    /// Optional synthetic stack.
    #[serde(default)]
    pub stack: Option<Stack>,
    /// Entry block key.
    pub entry: Key,
    /// Blocks.
    pub blocks: Vec<Block>,
    /// Declared vector registers.
    #[serde(default)]
    pub vector_registers: Vec<VRegDecl>,
    /// Initial vector state `(name, Option<16 bytes>)`.
    #[serde(default)]
    pub initial_vectors: Vec<(String, Option<Vec<u8>>)>,
    /// Explicit Linux synthetic-service opt-in.
    #[serde(default)]
    pub linux_runtime: bool,
    /// Native loader constructs the guest stack from host arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_entry: Option<ProcessEntry>,
    /// Read-only host directories a guest may open; absolute, normalized, fixed
    /// at translation time. Empty means no file access.
    #[serde(default)]
    pub permitted_dirs: Vec<String>,
    /// External native-bridge stubs (Win32 IAT or dynamic Linux ELF PLT/GOT).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_stubs: Vec<ExternalStub>,
    /// Global data imports initialized by the host runtime before entry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guest_imports: Vec<GuestGlobalImport>,
    /// Guest constructor VAs (`DT_INIT_ARRAY` / TLS callbacks) run before entry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub init_array: Vec<u64>,
    /// Optional pre-allocated ELF Variant-II static TLS thread pointer (`fs_base`).
    #[serde(default)]
    pub initial_fs_base: u64,
    /// AOT-precompiled guest plugin DSOs available to runtime `dlopen`/`dlsym`/`dlclose`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugin_modules: Vec<GuestPluginModule>,
}

impl Program {
    /// Parse a program from JSON text.
    pub fn from_json(text: &str) -> Result<Program, serde_json::Error> {
        serde_json::from_str(text)
    }

    /// Serialize a program to JSON text.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

/// ALU operations admitted by the IR contract.
pub const ALU_OPS: [&str; 9] = [
    "add", "sub", "and", "or", "xor", "mul", "shl", "lshr", "ashr",
];

/// Flag outputs an ALU op may produce (matching `ALU_FLAGS` in the Python schema).
pub fn alu_flag_allowed(op: &str, flag: &str) -> bool {
    let common = matches!(flag, "zero" | "sign" | "parity");
    match op {
        "add" | "sub" => common || matches!(flag, "carry" | "borrow" | "overflow" | "aux"),
        "and" | "or" | "xor" => common,
        "mul" | "shl" | "lshr" | "ashr" => false,
        _ => false,
    }
}


/// Canonical ABI signature for a relocation-free pure leaf Chimera IR block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PureLeafAbi {
    /// Registers read before being written in this block.
    pub live_in_regs: Vec<String>,
    /// Architectural flags read before being written in this block.
    pub live_in_flags: Vec<String>,
    /// ABI return registers written by this block (`rax`, `rdx`).
    pub live_out_regs: Vec<String>,
    /// Architectural flags with defined values at block exit.
    pub defined_out_flags: Vec<String>,
}

impl Block {
    /// Fail-closed check for a relocation-free pure leaf block suitable for SMT proof-gated reuse.
    /// Returns `(PureLeafAbi, canonical_json)` with `key.pc` stripped for cross-ELF canonicalization,
    /// or `None` if the block has memory ops, calls, syscalls, indirect flow, stack/PC dependence,
    /// or unsupported effects.
    pub fn pure_leaf_canonical_json(&self) -> Option<(PureLeafAbi, String)> {
        match &self.terminator {
            Terminator::Exit { .. } | Terminator::Ret { .. } => {}
            _ => return None,
        }
        let mut live_in_regs = std::collections::BTreeSet::<String>::new();
        let mut written_regs = std::collections::BTreeSet::<String>::new();
        let mut live_in_flags = std::collections::BTreeSet::<String>::new();
        let mut written_flags = std::collections::BTreeSet::<String>::new();
        let mut defined_out_flags = std::collections::BTreeSet::<String>::new();

        for eff in &self.effects {
            match eff {
                Effect::ReadReg { reg, .. } => {
                    if !written_regs.contains(reg) {
                        live_in_regs.insert(reg.clone());
                    }
                }
                Effect::WriteReg { reg, .. } => {
                    written_regs.insert(reg.clone());
                }
                Effect::ReadFlag { name, .. } => {
                    if !written_flags.contains(name) {
                        live_in_flags.insert(name.clone());
                    }
                }
                Effect::WriteFlag { name, src } => {
                    written_flags.insert(name.clone());
                    if src.is_some() {
                        defined_out_flags.insert(name.clone());
                    } else {
                        defined_out_flags.remove(name);
                    }
                }
                Effect::Alu { alu, .. } => {
                    if !matches!(
                        alu.as_str(),
                        "add" | "sub" | "and" | "or" | "xor" | "mul" | "shl" | "lshr" | "ashr"
                    ) {
                        return None;
                    }
                }
                Effect::Cast { kind, .. } => {
                    if !matches!(kind.as_str(), "trunc" | "zext" | "sext") {
                        return None;
                    }
                }
                Effect::Select { .. } | Effect::BoolNot { .. } => {}
                _ => return None,
            }
        }

        if live_in_regs.contains("rsp")
            || live_in_regs.contains("rip")
            || written_regs.contains("rsp")
            || written_regs.contains("rip")
        {
            return None;
        }
        let live_out_regs: Vec<String> = written_regs
            .iter()
            .filter(|r| matches!(r.as_str(), "rax" | "rdx"))
            .cloned()
            .collect();
        if live_out_regs.is_empty() {
            return None;
        }
        let abi = PureLeafAbi {
            live_in_regs: live_in_regs.into_iter().collect(),
            live_in_flags: live_in_flags.into_iter().collect(),
            live_out_regs,
            defined_out_flags: defined_out_flags.into_iter().collect(),
        };
        let mut canon_blk = self.clone();
        canon_blk.key = Key {
            pc: 0,
            context: Vec::new(),
        };
        #[derive(Serialize)]
        struct CanonPayload<'a> {
            abi: &'a PureLeafAbi,
            block: &'a Block,
        }
        let json = serde_json::to_string(&CanonPayload {
            abi: &abi,
            block: &canon_blk,
        })
        .ok()?;
        Some((abi, json))
    }
}
