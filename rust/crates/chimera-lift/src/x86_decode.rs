//! Pure-Rust x86-64 instruction decoder for core integer, memory/RIP-relative, control-flow, and x87 FPU ops.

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

/// Memory addressing mode for x86-64 ModRM operands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemAddr {
    BaseDisp {
        base: Reg64,
        disp: i64,
    },
    SibDisp {
        base: Option<Reg64>,
        index: Option<(Reg64, u8)>,
        disp: i64,
    },
    RipRel(i64),
}

/// Conditional jump predicates (x86-64 cc nibble).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cond {
    O,
    No,
    B,
    Ae,
    E,
    Ne,
    Be,
    A,
    S,
    Ns,
    P,
    Np,
    L,
    Ge,
    Le,
    G,
}

/// Decoded x86-64 operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Nop,
    MovRegImm {
        dst: Reg64,
        imm: u64,
        width: u8,
    },
    MovRegReg {
        dst: Reg64,
        src: Reg64,
        width: u8,
    },
    MovRegMem {
        dst: Reg64,
        mem: MemAddr,
        width: u8,
    },
    MovMemReg {
        mem: MemAddr,
        src: Reg64,
        width: u8,
    },
    Lea {
        dst: Reg64,
        mem: MemAddr,
    },
    AluRegReg {
        alu: &'static str,
        dst: Reg64,
        src: Reg64,
        width: u8,
    },
    AluRegImm {
        alu: &'static str,
        dst: Reg64,
        imm: i64,
        width: u8,
    },
    ShiftRegImm {
        alu: &'static str,
        dst: Reg64,
        imm: u8,
        width: u8,
    },
    CmpRegReg {
        lhs: Reg64,
        rhs: Reg64,
        width: u8,
    },
    CmpRegImm {
        lhs: Reg64,
        imm: i64,
        width: u8,
    },
    TestRegReg {
        lhs: Reg64,
        rhs: Reg64,
        width: u8,
    },
    Push(Reg64),
    Pop(Reg64),
    JmpRel(i64),
    JccRel {
        cond: Cond,
        rel: i64,
    },
    CallRel(i64),
    CallReg(Reg64),
    CallRipMem(i64),
    Ret,
    Syscall,
    Hlt,
    X87Arith {
        op: &'static str,
        st_index: u8,
    },
    MovsdRegReg {
        dst: u8,
        src: u8,
    },
    MovsdRegMem {
        dst: u8,
        mem: MemAddr,
    },
    MovsdMemReg {
        mem: MemAddr,
        src: u8,
    },
    F64BinRegReg {
        fop: &'static str,
        dst: u8,
        src: u8,
    },
    SqrtsdRegReg {
        dst: u8,
        src: u8,
    },
    UcomisdRegReg {
        lhs: u8,
        rhs: u8,
    },
    Cvtsi2sdRegReg {
        dst: u8,
        src: Reg64,
        width: u8,
    },
    Cvttsd2siRegReg {
        dst: Reg64,
        src: u8,
        width: u8,
    },
    XorpdRegReg {
        dst: u8,
        src: u8,
    },
    MovapdRegReg {
        dst: u8,
        src: u8,
    },
    MovqXmmReg {
        dst: u8,
        src: Reg64,
        width: u8,
    },
    MovqRegXmm {
        dst: Reg64,
        src: u8,
        width: u8,
    },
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
        0x0 => Some(Cond::O),
        0x1 => Some(Cond::No),
        0x2 => Some(Cond::B),
        0x3 => Some(Cond::Ae),
        0x4 => Some(Cond::E),
        0x5 => Some(Cond::Ne),
        0x6 => Some(Cond::Be),
        0x7 => Some(Cond::A),
        0x8 => Some(Cond::S),
        0x9 => Some(Cond::Ns),
        0xA => Some(Cond::P),
        0xB => Some(Cond::Np),
        0xC => Some(Cond::L),
        0xD => Some(Cond::Ge),
        0xE => Some(Cond::Le),
        0xF => Some(Cond::G),
        _ => None,
    }
}

/// Decode a ModRM memory operand (mod != 0b11), advancing `pos`.
fn decode_mem_modrm_sib(
    bytes: &[u8],
    pos: &mut usize,
    modrm: u8,
    rex_x: u8,
    rex_b: u8,
) -> Option<MemAddr> {
    let md = modrm >> 6;
    let rm_low = modrm & 7;
    if md == 0 && rm_low == 5 {
        let disp = read_i32(bytes, *pos)? as i64;
        *pos += 4;
        return Some(MemAddr::RipRel(disp));
    }
    if rm_low == 4 {
        let sib = *bytes.get(*pos)?;
        *pos += 1;
        let scale = 1u8 << (sib >> 6);
        let index_code = ((sib >> 3) & 7) | (rex_x << 3);
        let base_low = sib & 7;
        let index = if index_code == 4 {
            None
        } else {
            Some((Reg64::from_code(index_code), scale))
        };
        let (base, disp) = if md == 0 && base_low == 5 {
            let d = read_i32(bytes, *pos)? as i64;
            *pos += 4;
            (None, d)
        } else {
            let base_reg = Reg64::from_code(base_low | (rex_b << 3));
            let d = match md {
                0 => 0,
                1 => {
                    let v = *bytes.get(*pos)? as i8 as i64;
                    *pos += 1;
                    v
                }
                2 => {
                    let v = read_i32(bytes, *pos)? as i64;
                    *pos += 4;
                    v
                }
                _ => return None,
            };
            (Some(base_reg), d)
        };
        if index.is_none() {
            if let Some(b) = base {
                return Some(MemAddr::BaseDisp { base: b, disp });
            }
        }
        return Some(MemAddr::SibDisp { base, index, disp });
    }
    let base = Reg64::from_code(rm_low | (rex_b << 3));
    let disp = match md {
        0 => 0,
        1 => {
            let d = *bytes.get(*pos)? as i8 as i64;
            *pos += 1;
            d
        }
        2 => {
            let d = read_i32(bytes, *pos)? as i64;
            *pos += 4;
            d
        }
        _ => return None,
    };
    Some(MemAddr::BaseDisp { base, disp })
}

/// Decode a single x86-64 instruction at `pc` from `bytes`.
pub fn decode_one(pc: u64, bytes: &[u8]) -> Option<DecodedInsn> {
    if bytes.is_empty() {
        return None;
    }
    let mut pos = 0usize;
    if bytes[0] == 0xF0 {
        return Some(DecodedInsn {
            pc,
            len: 1,
            op: Op::Unknown(bytes[..1].to_vec()),
        });
    }
    let mut sse_prefix = 0u8;
    if matches!(bytes[pos], 0xF2 | 0x66) {
        sse_prefix = bytes[pos];
        pos += 1;
        if pos >= bytes.len() {
            return Some(DecodedInsn {
                pc,
                len: 1,
                op: Op::Unknown(bytes[..1].to_vec()),
            });
        }
    }
    let mut rex = 0u8;
    if (bytes[pos] & 0xF0) == 0x40 {
        rex = bytes[pos];
        pos += 1;
        if pos >= bytes.len() {
            return Some(DecodedInsn {
                pc,
                len: 1,
                op: Op::Unknown(bytes[..1].to_vec()),
            });
        }
    }
    let rex_w = (rex & 0x08) != 0;
    let rex_r = ((rex & 0x04) != 0) as u8;
    let rex_x = ((rex & 0x02) != 0) as u8;
    let rex_b = ((rex & 0x01) != 0) as u8;
    let width = if rex_w { 64 } else { 32 };
    let b0 = bytes[pos];
    pos += 1;

    if sse_prefix != 0 {
        if b0 == 0x0F && pos < bytes.len() {
            let b1 = bytes[pos];
            pos += 1;
            if let Some(&modrm) = bytes.get(pos) {
                pos += 1;
                let md = modrm >> 6;
                let reg_code = ((modrm >> 3) & 7) | (rex_r << 3);
                let rm_code = (modrm & 7) | (rex_b << 3);
                if sse_prefix == 0xF2 {
                    match b1 {
                        0x10 => {
                            if md == 3 {
                                return Some(DecodedInsn {
                                    pc,
                                    len: pos,
                                    op: Op::MovsdRegReg {
                                        dst: reg_code,
                                        src: rm_code,
                                    },
                                });
                            }
                            if let Some(mem) =
                                decode_mem_modrm_sib(bytes, &mut pos, modrm, rex_x, rex_b)
                            {
                                return Some(DecodedInsn {
                                    pc,
                                    len: pos,
                                    op: Op::MovsdRegMem { dst: reg_code, mem },
                                });
                            }
                        }
                        0x11 if md != 3 => {
                            if let Some(mem) =
                                decode_mem_modrm_sib(bytes, &mut pos, modrm, rex_x, rex_b)
                            {
                                return Some(DecodedInsn {
                                    pc,
                                    len: pos,
                                    op: Op::MovsdMemReg { mem, src: reg_code },
                                });
                            }
                        }
                        0x58 | 0x5C | 0x59 | 0x5E | 0x5D | 0x5F if md == 3 => {
                            let fop = match b1 {
                                0x58 => "add",
                                0x5C => "sub",
                                0x59 => "mul",
                                0x5E => "div",
                                0x5D => "min",
                                _ => "max",
                            };
                            return Some(DecodedInsn {
                                pc,
                                len: pos,
                                op: Op::F64BinRegReg {
                                    fop,
                                    dst: reg_code,
                                    src: rm_code,
                                },
                            });
                        }
                        0x51 if md == 3 => {
                            return Some(DecodedInsn {
                                pc,
                                len: pos,
                                op: Op::SqrtsdRegReg {
                                    dst: reg_code,
                                    src: rm_code,
                                },
                            });
                        }
                        0x2A if md == 3 => {
                            return Some(DecodedInsn {
                                pc,
                                len: pos,
                                op: Op::Cvtsi2sdRegReg {
                                    dst: reg_code,
                                    src: Reg64::from_code(rm_code),
                                    width,
                                },
                            });
                        }
                        0x2C if md == 3 => {
                            return Some(DecodedInsn {
                                pc,
                                len: pos,
                                op: Op::Cvttsd2siRegReg {
                                    dst: Reg64::from_code(reg_code),
                                    src: rm_code,
                                    width,
                                },
                            });
                        }
                        _ => {}
                    }
                } else if sse_prefix == 0x66 {
                    match b1 {
                        0x2E | 0x2F if md == 3 => {
                            return Some(DecodedInsn {
                                pc,
                                len: pos,
                                op: Op::UcomisdRegReg {
                                    lhs: reg_code,
                                    rhs: rm_code,
                                },
                            });
                        }
                        0x57 if md == 3 => {
                            return Some(DecodedInsn {
                                pc,
                                len: pos,
                                op: Op::XorpdRegReg {
                                    dst: reg_code,
                                    src: rm_code,
                                },
                            });
                        }
                        0x28 if md == 3 => {
                            return Some(DecodedInsn {
                                pc,
                                len: pos,
                                op: Op::MovapdRegReg {
                                    dst: reg_code,
                                    src: rm_code,
                                },
                            });
                        }
                        0x6E if md == 3 => {
                            return Some(DecodedInsn {
                                pc,
                                len: pos,
                                op: Op::MovqXmmReg {
                                    dst: reg_code,
                                    src: Reg64::from_code(rm_code),
                                    width,
                                },
                            });
                        }
                        0x7E if md == 3 => {
                            return Some(DecodedInsn {
                                pc,
                                len: pos,
                                op: Op::MovqRegXmm {
                                    dst: Reg64::from_code(rm_code),
                                    src: reg_code,
                                    width,
                                },
                            });
                        }
                        _ => {}
                    }
                }
            }
        }
        return Some(DecodedInsn {
            pc,
            len: 1,
            op: Op::Unknown(bytes[..1].to_vec()),
        });
    }

    match b0 {
        0x90 => Some(DecodedInsn {
            pc,
            len: pos,
            op: Op::Nop,
        }),
        0xC3 => Some(DecodedInsn {
            pc,
            len: pos,
            op: Op::Ret,
        }),
        0xF4 => Some(DecodedInsn {
            pc,
            len: pos,
            op: Op::Hlt,
        }),
        0x50..=0x57 => {
            let reg = Reg64::from_code((b0 - 0x50) | (rex_b << 3));
            Some(DecodedInsn {
                pc,
                len: pos,
                op: Op::Push(reg),
            })
        }
        0x58..=0x5F => {
            let reg = Reg64::from_code((b0 - 0x58) | (rex_b << 3));
            Some(DecodedInsn {
                pc,
                len: pos,
                op: Op::Pop(reg),
            })
        }
        0xB8..=0xBF => {
            let dst = Reg64::from_code((b0 - 0xB8) | (rex_b << 3));
            if rex_w {
                let imm = read_u64(bytes, pos)?;
                Some(DecodedInsn {
                    pc,
                    len: pos + 8,
                    op: Op::MovRegImm {
                        dst,
                        imm,
                        width: 64,
                    },
                })
            } else {
                let imm = read_i32(bytes, pos)? as u32 as u64;
                Some(DecodedInsn {
                    pc,
                    len: pos + 4,
                    op: Op::MovRegImm {
                        dst,
                        imm,
                        width: 32,
                    },
                })
            }
        }
        0xEB => {
            let rel = *bytes.get(pos)? as i8 as i64;
            Some(DecodedInsn {
                pc,
                len: pos + 1,
                op: Op::JmpRel(rel),
            })
        }
        0xE9 => {
            let rel = read_i32(bytes, pos)? as i64;
            Some(DecodedInsn {
                pc,
                len: pos + 4,
                op: Op::JmpRel(rel),
            })
        }
        0xE8 => {
            let rel = read_i32(bytes, pos)? as i64;
            Some(DecodedInsn {
                pc,
                len: pos + 4,
                op: Op::CallRel(rel),
            })
        }
        0x70..=0x7F => {
            let rel = *bytes.get(pos)? as i8 as i64;
            if let Some(cond) = cond_from_cc(b0 - 0x70) {
                Some(DecodedInsn {
                    pc,
                    len: pos + 1,
                    op: Op::JccRel { cond, rel },
                })
            } else {
                Some(DecodedInsn {
                    pc,
                    len: pos + 1,
                    op: Op::Unknown(bytes[..pos + 1].to_vec()),
                })
            }
        }
        0x0F => {
            let b1 = *bytes.get(pos)?;
            pos += 1;
            match b1 {
                0x05 => Some(DecodedInsn {
                    pc,
                    len: pos,
                    op: Op::Syscall,
                }),
                0x80..=0x8F => {
                    let rel = read_i32(bytes, pos)? as i64;
                    if let Some(cond) = cond_from_cc(b1 - 0x80) {
                        Some(DecodedInsn {
                            pc,
                            len: pos + 4,
                            op: Op::JccRel { cond, rel },
                        })
                    } else {
                        Some(DecodedInsn {
                            pc,
                            len: pos + 4,
                            op: Op::Unknown(bytes[..pos + 4].to_vec()),
                        })
                    }
                }
                _ => Some(DecodedInsn {
                    pc,
                    len: pos,
                    op: Op::Unknown(bytes[..pos].to_vec()),
                }),
            }
        }
        // MOV r/m, r (0x89) — register or memory destination
        0x89 => {
            let modrm = *bytes.get(pos)?;
            pos += 1;
            let src = Reg64::from_code(((modrm >> 3) & 7) | (rex_r << 3));
            if (modrm >> 6) == 0b11 {
                let dst = Reg64::from_code((modrm & 7) | (rex_b << 3));
                Some(DecodedInsn {
                    pc,
                    len: pos,
                    op: Op::MovRegReg { dst, src, width },
                })
            } else if let Some(mem) = decode_mem_modrm_sib(bytes, &mut pos, modrm, rex_x, rex_b) {
                Some(DecodedInsn {
                    pc,
                    len: pos,
                    op: Op::MovMemReg { mem, src, width },
                })
            } else {
                Some(DecodedInsn {
                    pc,
                    len: pos,
                    op: Op::Unknown(bytes[..pos].to_vec()),
                })
            }
        }
        // MOV r, r/m (0x8B) — register or memory source
        0x8B => {
            let modrm = *bytes.get(pos)?;
            pos += 1;
            let dst = Reg64::from_code(((modrm >> 3) & 7) | (rex_r << 3));
            if (modrm >> 6) == 0b11 {
                let src = Reg64::from_code((modrm & 7) | (rex_b << 3));
                Some(DecodedInsn {
                    pc,
                    len: pos,
                    op: Op::MovRegReg { dst, src, width },
                })
            } else if let Some(mem) = decode_mem_modrm_sib(bytes, &mut pos, modrm, rex_x, rex_b) {
                Some(DecodedInsn {
                    pc,
                    len: pos,
                    op: Op::MovRegMem { dst, mem, width },
                })
            } else {
                Some(DecodedInsn {
                    pc,
                    len: pos,
                    op: Op::Unknown(bytes[..pos].to_vec()),
                })
            }
        }
        // LEA r64, [mem] (0x8D)
        0x8D => {
            let modrm = *bytes.get(pos)?;
            pos += 1;
            let dst = Reg64::from_code(((modrm >> 3) & 7) | (rex_r << 3));
            if (modrm >> 6) != 0b11 {
                if let Some(mem) = decode_mem_modrm_sib(bytes, &mut pos, modrm, rex_x, rex_b) {
                    return Some(DecodedInsn {
                        pc,
                        len: pos,
                        op: Op::Lea { dst, mem },
                    });
                }
            }
            Some(DecodedInsn {
                pc,
                len: pos,
                op: Op::Unknown(bytes[..pos].to_vec()),
            })
        }
        // TEST r/m, r (0x85)
        0x85 => {
            let modrm = *bytes.get(pos)?;
            pos += 1;
            if (modrm >> 6) == 0b11 {
                let rhs = Reg64::from_code(((modrm >> 3) & 7) | (rex_r << 3));
                let lhs = Reg64::from_code((modrm & 7) | (rex_b << 3));
                Some(DecodedInsn {
                    pc,
                    len: pos,
                    op: Op::TestRegReg { lhs, rhs, width },
                })
            } else {
                Some(DecodedInsn {
                    pc,
                    len: pos,
                    op: Op::Unknown(bytes[..pos].to_vec()),
                })
            }
        }
        // Register-to-register ALU / CMP
        0x01 | 0x29 | 0x21 | 0x09 | 0x31 | 0x39 => {
            let modrm = *bytes.get(pos)?;
            pos += 1;
            if (modrm >> 6) != 0b11 {
                return Some(DecodedInsn {
                    pc,
                    len: pos,
                    op: Op::Unknown(bytes[..pos].to_vec()),
                });
            }
            let src = Reg64::from_code(((modrm >> 3) & 7) | (rex_r << 3));
            let dst = Reg64::from_code((modrm & 7) | (rex_b << 3));
            let op = match b0 {
                0x39 => Op::CmpRegReg {
                    lhs: dst,
                    rhs: src,
                    width,
                },
                0x01 => Op::AluRegReg {
                    alu: "add",
                    dst,
                    src,
                    width,
                },
                0x29 => Op::AluRegReg {
                    alu: "sub",
                    dst,
                    src,
                    width,
                },
                0x21 => Op::AluRegReg {
                    alu: "and",
                    dst,
                    src,
                    width,
                },
                0x09 => Op::AluRegReg {
                    alu: "or",
                    dst,
                    src,
                    width,
                },
                0x31 => Op::AluRegReg {
                    alu: "xor",
                    dst,
                    src,
                    width,
                },
                _ => unreachable!(),
            };
            Some(DecodedInsn { pc, len: pos, op })
        }
        // 0x83 /reg r/m, imm8
        0x83 => {
            let modrm = *bytes.get(pos)?;
            pos += 1;
            if (modrm >> 6) != 0b11 {
                return Some(DecodedInsn {
                    pc,
                    len: pos,
                    op: Op::Unknown(bytes[..pos].to_vec()),
                });
            }
            let imm = *bytes.get(pos)? as i8 as i64;
            pos += 1;
            let dst = Reg64::from_code((modrm & 7) | (rex_b << 3));
            let op = match (modrm >> 3) & 7 {
                0 => Op::AluRegImm {
                    alu: "add",
                    dst,
                    imm,
                    width,
                },
                1 => Op::AluRegImm {
                    alu: "or",
                    dst,
                    imm,
                    width,
                },
                4 => Op::AluRegImm {
                    alu: "and",
                    dst,
                    imm,
                    width,
                },
                5 => Op::AluRegImm {
                    alu: "sub",
                    dst,
                    imm,
                    width,
                },
                6 => Op::AluRegImm {
                    alu: "xor",
                    dst,
                    imm,
                    width,
                },
                7 => Op::CmpRegImm {
                    lhs: dst,
                    imm,
                    width,
                },
                _ => Op::Unknown(bytes[..pos].to_vec()),
            };
            Some(DecodedInsn { pc, len: pos, op })
        }
        // 0xC1 /reg r/m, imm8 (SHL/SHR/SAR)
        0xC1 => {
            let modrm = *bytes.get(pos)?;
            pos += 1;
            if (modrm >> 6) != 0b11 {
                return Some(DecodedInsn {
                    pc,
                    len: pos,
                    op: Op::Unknown(bytes[..pos].to_vec()),
                });
            }
            let imm = *bytes.get(pos)?;
            pos += 1;
            let dst = Reg64::from_code((modrm & 7) | (rex_b << 3));
            let op = match (modrm >> 3) & 7 {
                4 => Op::ShiftRegImm {
                    alu: "shl",
                    dst,
                    imm,
                    width,
                },
                5 => Op::ShiftRegImm {
                    alu: "lshr",
                    dst,
                    imm,
                    width,
                },
                7 => Op::ShiftRegImm {
                    alu: "ashr",
                    dst,
                    imm,
                    width,
                },
                _ => Op::Unknown(bytes[..pos].to_vec()),
            };
            Some(DecodedInsn { pc, len: pos, op })
        }
        // 0xFF /2 CALL r64 or CALL [rip+disp32] (Win64 IAT call)
        0xFF => {
            let modrm = *bytes.get(pos)?;
            pos += 1;
            if modrm == 0x15 {
                let disp = read_i32(bytes, pos)? as i64;
                pos += 4;
                Some(DecodedInsn {
                    pc,
                    len: pos,
                    op: Op::CallRipMem(disp),
                })
            } else if (modrm >> 6) == 0b11 && ((modrm >> 3) & 7) == 2 {
                let target = Reg64::from_code((modrm & 7) | (rex_b << 3));
                Some(DecodedInsn {
                    pc,
                    len: pos,
                    op: Op::CallReg(target),
                })
            } else {
                Some(DecodedInsn {
                    pc,
                    len: pos,
                    op: Op::Unknown(bytes[..pos].to_vec()),
                })
            }
        }
        // x87 FPU 0xD8
        0xD8 => {
            let modrm = *bytes.get(pos)?;
            pos += 1;
            let op = match modrm {
                0xC0..=0xC7 => Op::X87Arith {
                    op: "add",
                    st_index: modrm - 0xC0,
                },
                0xC8..=0xCF => Op::X87Arith {
                    op: "mul",
                    st_index: modrm - 0xC8,
                },
                0xE0..=0xE7 => Op::X87Arith {
                    op: "sub",
                    st_index: modrm - 0xE0,
                },
                0xF0..=0xF7 => Op::X87Arith {
                    op: "div",
                    st_index: modrm - 0xF0,
                },
                _ => Op::Unknown(bytes[..pos].to_vec()),
            };
            Some(DecodedInsn { pc, len: pos, op })
        }
        _ => Some(DecodedInsn {
            pc,
            len: pos,
            op: Op::Unknown(bytes[..pos].to_vec()),
        }),
    }
}
