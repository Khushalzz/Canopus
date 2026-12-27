//! Pure-Rust x86-64 instruction decoder for core integer, control-flow, and x87 FPU ops.

/// 64-bit architectural general-purpose registers (encoding 0..=15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reg64 {
    Rax = 0,
    Rcx = 1,
    Rdx = 2,
    Rbx = 3,
    Rsp = 4,
    Rbp = 5,
    Rsi = 6,
    Rdi = 7,
    R8 = 8,
    R9 = 9,
    R10 = 10,
    R11 = 11,
    R12 = 12,
    R13 = 13,
    R14 = 14,
    R15 = 15,
}

impl Reg64 {
    pub fn from_code(code: u8) -> Self {
        match code & 15 {
            0 => Self::Rax,
            1 => Self::Rcx,
            2 => Self::Rdx,
            3 => Self::Rbx,
            4 => Self::Rsp,
            5 => Self::Rbp,
            6 => Self::Rsi,
            7 => Self::Rdi,
            8 => Self::R8,
            9 => Self::R9,
            10 => Self::R10,
            11 => Self::R11,
            12 => Self::R12,
            13 => Self::R13,
            14 => Self::R14,
            _ => Self::R15,
        }
    }

    pub fn ir_name(self) -> &'static str {
        match self {
            Self::Rax => "rax",
            Self::Rcx => "rcx",
            Self::Rdx => "rdx",
            Self::Rbx => "rbx",
            Self::Rsp => "rsp",
            Self::Rbp => "rbp",
            Self::Rsi => "rsi",
            Self::Rdi => "rdi",
            Self::R8 => "r8",
            Self::R9 => "r9",
            Self::R10 => "r10",
            Self::R11 => "r11",
            Self::R12 => "r12",
            Self::R13 => "r13",
            Self::R14 => "r14",
            Self::R15 => "r15",
        }
    }
}

/// Conditional jump predicates (x86-64 cc nibble).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cond {
    E,   // ZF == 1
    Ne,  // ZF == 0
    B,   // CF == 1
    Ae,  // CF == 0
    L,   // SF != OF
    Ge,  // SF == OF
}

/// Decoded x86-64 operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Nop,
    MovRegImm { dst: Reg64, imm: u64, width: u8 },
    MovRegReg { dst: Reg64, src: Reg64, width: u8 },
    AluRegReg { alu: &'static str, dst: Reg64, src: Reg64, width: u8 },
    AluRegImm { alu: &'static str, dst: Reg64, imm: i64, width: u8 },
    CmpRegReg { lhs: Reg64, rhs: Reg64, width: u8 },
    CmpRegImm { lhs: Reg64, imm: i64, width: u8 },
    Push(Reg64),
    Pop(Reg64),
    JmpRel(i64),
    JccRel { cond: Cond, rel: i64 },
    CallRel(i64),
    CallReg(Reg64),
    Ret,
    Syscall,
    Hlt,
    /// x87 FPU arithmetic on top-of-stack (`st0 = st0 op st(i)`).
    X87Arith { op: &'static str, st_index: u8 },
    /// Unrecognized opcode (carried for strict error or `UnimplementedTrap`).
    Unknown(Vec<u8>),
}

/// One decoded x86-64 instruction with byte length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedInsn {
    pub pc: u64,
    pub len: usize,
    pub op: Op,
}

fn read_i32(bytes: &[u8], off: usize) -> Option<i32> {
    let slice = bytes.get(off..off + 4)?;
    Some(i32::from_le_bytes(slice.try_into().ok()?))
}

fn read_u64(bytes: &[u8], off: usize) -> Option<u64> {
    let slice = bytes.get(off..off + 8)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn cond_from_cc(cc: u8) -> Option<Cond> {
    match cc & 0x0F {
        0x2 => Some(Cond::B),
        0x3 => Some(Cond::Ae),
        0x4 => Some(Cond::E),
        0x5 => Some(Cond::Ne),
        0xC => Some(Cond::L),
        0xD => Some(Cond::Ge),
        _ => None,
    }
}

/// Decode a single x86-64 instruction at `pc` from `bytes`.
pub fn decode_one(pc: u64, bytes: &[u8]) -> Option<DecodedInsn> {
    if bytes.is_empty() {
        return None;
    }
    let mut pos = 0usize;
    let mut rex = 0u8;
    if (bytes[pos] & 0xF0) == 0x40 {
        rex = bytes[pos];
        pos += 1;
        if pos >= bytes.len() {
            return Some(DecodedInsn { pc, len: 1, op: Op::Unknown(bytes[..1].to_vec()) });
        }
    }
    let rex_w = (rex & 0x08) != 0;
    let rex_r = ((rex & 0x04) != 0) as u8;
    let rex_b = ((rex & 0x01) != 0) as u8;
    let width = if rex_w { 64 } else { 32 };
    let b0 = bytes[pos];
    pos += 1;

    match b0 {
        0x90 => Some(DecodedInsn { pc, len: pos, op: Op::Nop }),
        0xC3 => Some(DecodedInsn { pc, len: pos, op: Op::Ret }),
        0xF4 => Some(DecodedInsn { pc, len: pos, op: Op::Hlt }),
        // PUSH r64 (0x50..=0x57)
        0x50..=0x57 => {
            let reg = Reg64::from_code((b0 - 0x50) | (rex_b << 3));
            Some(DecodedInsn { pc, len: pos, op: Op::Push(reg) })
        }
        // POP r64 (0x58..=0x5F)
        0x58..=0x5F => {
            let reg = Reg64::from_code((b0 - 0x58) | (rex_b << 3));
            Some(DecodedInsn { pc, len: pos, op: Op::Pop(reg) })
        }
        // MOV r32/r64, imm32/imm64 (0xB8..=0xBF)
        0xB8..=0xBF => {
            let dst = Reg64::from_code((b0 - 0xB8) | (rex_b << 3));
            if rex_w {
                let imm = read_u64(bytes, pos)?;
                Some(DecodedInsn { pc, len: pos + 8, op: Op::MovRegImm { dst, imm, width: 64 } })
            } else {
                let imm = read_i32(bytes, pos)? as u32 as u64;
                Some(DecodedInsn { pc, len: pos + 4, op: Op::MovRegImm { dst, imm, width: 32 } })
            }
        }
        // JMP rel8
        0xEB => {
            let rel = *bytes.get(pos)? as i8 as i64;
            Some(DecodedInsn { pc, len: pos + 1, op: Op::JmpRel(rel) })
        }
        // JMP rel32
        0xE9 => {
            let rel = read_i32(bytes, pos)? as i64;
            Some(DecodedInsn { pc, len: pos + 4, op: Op::JmpRel(rel) })
        }
        // CALL rel32
        0xE8 => {
            let rel = read_i32(bytes, pos)? as i64;
            Some(DecodedInsn { pc, len: pos + 4, op: Op::CallRel(rel) })
        }
        // Jcc rel8 (0x70..=0x7F)
        0x70..=0x7F => {
            let rel = *bytes.get(pos)? as i8 as i64;
            if let Some(cond) = cond_from_cc(b0 - 0x70) {
                Some(DecodedInsn { pc, len: pos + 1, op: Op::JccRel { cond, rel } })
            } else {
                Some(DecodedInsn { pc, len: pos + 1, op: Op::Unknown(bytes[..pos + 1].to_vec()) })
            }
        }
        // Two-byte 0x0F opcodes: SYSCALL (0x0F 0x05), Jcc rel32 (0x0F 0x80..=0x8F)
        0x0F => {
            let b1 = *bytes.get(pos)?;
            pos += 1;
            match b1 {
                0x05 => Some(DecodedInsn { pc, len: pos, op: Op::Syscall }),
                0x80..=0x8F => {
                    let rel = read_i32(bytes, pos)? as i64;
                    if let Some(cond) = cond_from_cc(b1 - 0x80) {
                        Some(DecodedInsn { pc, len: pos + 4, op: Op::JccRel { cond, rel } })
                    } else {
                        Some(DecodedInsn { pc, len: pos + 4, op: Op::Unknown(bytes[..pos + 4].to_vec()) })
                    }
                }
                _ => Some(DecodedInsn { pc, len: pos, op: Op::Unknown(bytes[..pos].to_vec()) }),
            }
        }
        // Register-to-register ALU / MOV / CMP (ModRM mod == 0b11)
        0x01 | 0x29 | 0x21 | 0x09 | 0x31 | 0x39 | 0x89 => {
            let modrm = *bytes.get(pos)?;
            pos += 1;
            if (modrm >> 6) != 0b11 {
                return Some(DecodedInsn { pc, len: pos, op: Op::Unknown(bytes[..pos].to_vec()) });
            }
            let src = Reg64::from_code(((modrm >> 3) & 7) | (rex_r << 3));
            let dst = Reg64::from_code((modrm & 7) | (rex_b << 3));
            let op = match b0 {
                0x89 => Op::MovRegReg { dst, src, width },
                0x39 => Op::CmpRegReg { lhs: dst, rhs: src, width },
                0x01 => Op::AluRegReg { alu: "add", dst, src, width },
                0x29 => Op::AluRegReg { alu: "sub", dst, src, width },
                0x21 => Op::AluRegReg { alu: "and", dst, src, width },
                0x09 => Op::AluRegReg { alu: "or", dst, src, width },
                0x31 => Op::AluRegReg { alu: "xor", dst, src, width },
                _ => unreachable!(),
            };
            Some(DecodedInsn { pc, len: pos, op })
        }
        // 0x83 /reg r/m, imm8 (ADD/OR/AND/SUB/XOR/CMP)
        0x83 => {
            let modrm = *bytes.get(pos)?;
            pos += 1;
            if (modrm >> 6) != 0b11 {
                return Some(DecodedInsn { pc, len: pos, op: Op::Unknown(bytes[..pos].to_vec()) });
            }
            let imm = *bytes.get(pos)? as i8 as i64;
            pos += 1;
            let dst = Reg64::from_code((modrm & 7) | (rex_b << 3));
            let op = match (modrm >> 3) & 7 {
                0 => Op::AluRegImm { alu: "add", dst, imm, width },
                1 => Op::AluRegImm { alu: "or", dst, imm, width },
                4 => Op::AluRegImm { alu: "and", dst, imm, width },
                5 => Op::AluRegImm { alu: "sub", dst, imm, width },
                6 => Op::AluRegImm { alu: "xor", dst, imm, width },
                7 => Op::CmpRegImm { lhs: dst, imm, width },
                _ => Op::Unknown(bytes[..pos].to_vec()),
            };
            Some(DecodedInsn { pc, len: pos, op })
        }
        // 0xFF /2 CALL r64 (indirect call)
        0xFF => {
            let modrm = *bytes.get(pos)?;
            pos += 1;
            if (modrm >> 6) == 0b11 && ((modrm >> 3) & 7) == 2 {
                let target = Reg64::from_code((modrm & 7) | (rex_b << 3));
                Some(DecodedInsn { pc, len: pos, op: Op::CallReg(target) })
            } else {
                Some(DecodedInsn { pc, len: pos, op: Op::Unknown(bytes[..pos].to_vec()) })
            }
        }
        // x87 FPU 0xD8: FADD/FMUL/FSUB/FDIV st(0), st(i)
        0xD8 => {
            let modrm = *bytes.get(pos)?;
            pos += 1;
            let op = match modrm {
                0xC0..=0xC7 => Op::X87Arith { op: "add", st_index: modrm - 0xC0 },
                0xC8..=0xCF => Op::X87Arith { op: "mul", st_index: modrm - 0xC8 },
                0xE0..=0xE7 => Op::X87Arith { op: "sub", st_index: modrm - 0xE0 },
                0xF0..=0xF7 => Op::X87Arith { op: "div", st_index: modrm - 0xF0 },
                _ => Op::Unknown(bytes[..pos].to_vec()),
            };
            Some(DecodedInsn { pc, len: pos, op })
        }
        _ => Some(DecodedInsn { pc, len: pos, op: Op::Unknown(bytes[..pos].to_vec()) }),
    }
}
