//! Direct3D SM4/SM5 DXBC container, signature (`ISGN`/`OSGN`), reflection (`RDEF`),
//! and bytecode (`SHEX`/`SHDR`) parser.
//!
//! Opcode numbers and token bitfields match Microsoft `d3d11TokenizedProgramFormat.hpp`.

use chimera_abi::media::MediaError;

// Official D3D10_SB_OPCODE_TYPE values (low 11 bits of OpcodeToken0).
pub const D3D_OP_ADD: u32 = 0;
pub const D3D_OP_DP3: u32 = 16;
pub const D3D_OP_DP4: u32 = 17;
pub const D3D_OP_EQ: u32 = 24;
pub const D3D_OP_GE: u32 = 29;
pub const D3D_OP_LT: u32 = 49;
pub const D3D_OP_MAD: u32 = 50;
pub const D3D_OP_MIN: u32 = 51;
pub const D3D_OP_MAX: u32 = 52;
pub const D3D_OP_CUSTOMDATA: u32 = 53;
pub const D3D_OP_MOV: u32 = 54;
pub const D3D_OP_MOVC: u32 = 55;
pub const D3D_OP_MUL: u32 = 56;
pub const D3D_OP_NOP: u32 = 58;
pub const D3D_OP_RET: u32 = 62;
pub const D3D_OP_DCL_CONSTANT_BUFFER: u32 = 89;
pub const D3D_OP_DCL_INPUT: u32 = 95;
pub const D3D_OP_DCL_INPUT_SGV: u32 = 96;
pub const D3D_OP_DCL_INPUT_SIV: u32 = 97;
pub const D3D_OP_DCL_INPUT_PS: u32 = 98;
pub const D3D_OP_DCL_INPUT_PS_SGV: u32 = 99;
pub const D3D_OP_DCL_INPUT_PS_SIV: u32 = 100;
pub const D3D_OP_DCL_OUTPUT: u32 = 101;
pub const D3D_OP_DCL_OUTPUT_SGV: u32 = 102;
pub const D3D_OP_DCL_OUTPUT_SIV: u32 = 103;
pub const D3D_OP_DCL_TEMPS: u32 = 104;
pub const D3D_OP_DCL_GLOBAL_FLAGS: u32 = 106;

// D3D_NAME system value identifiers.
pub const D3D_NAME_UNDEFINED: u32 = 0;
pub const D3D_NAME_POSITION: u32 = 1;
pub const D3D_NAME_TARGET: u32 = 64;

const OPCODE_TYPE_MASK: u32 = 0x0000_07FF;
const OPCODE_SATURATE_MASK: u32 = 0x0000_2000;
const OPCODE_LENGTH_SHIFT: u32 = 24;
const OPCODE_LENGTH_MASK: u32 = 0x7F;
const OPCODE_EXTENDED_MASK: u32 = 0x8000_0000;
const GLOBAL_FLAGS_MASK: u32 = 0x00FF_F800;

const OP_TYPE_TEMP: u32 = 0;
const OP_TYPE_INPUT: u32 = 1;
const OP_TYPE_OUTPUT: u32 = 2;
const OP_TYPE_IMMEDIATE32: u32 = 4;
const OP_TYPE_CONSTANT_BUFFER: u32 = 8;
const OP_TYPE_NULL: u32 = 13;

const EXT_OP_MODIFIER: u32 = 1;
const IDX_REPR_IMMEDIATE32: u32 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShaderStage {
    Vertex,
    Fragment,
    Compute,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DxbcChunk {
    pub fourcc: [u8; 4],
    pub offset: usize,
    pub size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureElement {
    pub semantic_name: String,
    pub semantic_index: u32,
    pub system_value_type: u32,
    pub component_type: u32,
    pub register: u32,
    pub mask: u8,
    pub read_write_mask: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdefVariable {
    pub name: String,
    pub start_offset: u32,
    pub size: u32,
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdefConstantBuffer {
    pub name: String,
    pub size_bytes: u32,
    pub flags: u32,
    pub cb_type: u32,
    pub variables: Vec<RdefVariable>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdefBinding {
    pub name: String,
    pub input_type: u32,
    pub return_type: u32,
    pub view_dim: u32,
    pub num_samples: u32,
    pub bind_point: u32,
    pub bind_count: u32,
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdefInfo {
    pub major_version: u8,
    pub minor_version: u8,
    pub program_type: u16,
    pub flags: u32,
    pub creator: String,
    pub constant_buffers: Vec<RdefConstantBuffer>,
    pub bindings: Vec<RdefBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DxbcContainer {
    pub total_size: u32,
    pub chunks: Vec<DxbcChunk>,
    pub input_signature: Vec<SignatureElement>,
    pub output_signature: Vec<SignatureElement>,
    pub rdef: Option<RdefInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperandModifier {
    None,
    Neg,
    Abs,
    AbsNeg,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum OperandKind {
    Temp(u32),
    Input(u32),
    Output(u32),
    ConstantBuffer { slot: u32, element: u32 },
    Immediate32([f32; 4]),
    Null,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Operand {
    pub kind: OperandKind,
    pub write_mask: u8,
    pub swizzle: [u8; 4],
    pub modifier: OperandModifier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CbDecl {
    pub slot: u32,
    pub vec4_count: u32,
    pub dynamic_indexed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoDecl {
    pub register: u32,
    pub mask: u8,
    pub interp_mode: Option<u8>,
    pub sys_value: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DxbcInsn {
    Mov {
        dst: Operand,
        src0: Operand,
        saturate: bool,
    },
    Add {
        dst: Operand,
        src0: Operand,
        src1: Operand,
        saturate: bool,
    },
    Mul {
        dst: Operand,
        src0: Operand,
        src1: Operand,
        saturate: bool,
    },
    Mad {
        dst: Operand,
        src0: Operand,
        src1: Operand,
        src2: Operand,
        saturate: bool,
    },
    Dp3 {
        dst: Operand,
        src0: Operand,
        src1: Operand,
        saturate: bool,
    },
    Dp4 {
        dst: Operand,
        src0: Operand,
        src1: Operand,
        saturate: bool,
    },
    Min {
        dst: Operand,
        src0: Operand,
        src1: Operand,
        saturate: bool,
    },
    Max {
        dst: Operand,
        src0: Operand,
        src1: Operand,
        saturate: bool,
    },
    Movc {
        dst: Operand,
        cond: Operand,
        src_true: Operand,
        src_false: Operand,
        saturate: bool,
    },
    Lt {
        dst: Operand,
        src0: Operand,
        src1: Operand,
    },
    Ge {
        dst: Operand,
        src0: Operand,
        src1: Operand,
    },
    Eq {
        dst: Operand,
        src0: Operand,
        src1: Operand,
    },
    Ret,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DxbcProgram {
    pub stage: ShaderStage,
    pub major_version: u8,
    pub minor_version: u8,
    pub global_flags: u32,
    pub temp_count: u32,
    pub constant_buffers: Vec<CbDecl>,
    pub inputs: Vec<IoDecl>,
    pub outputs: Vec<IoDecl>,
    pub instructions: Vec<DxbcInsn>,
}

fn read_u32(bytes: &[u8], off: usize) -> Result<u32, MediaError> {
    let end = off.checked_add(4).ok_or(MediaError::UnsupportedShader)?;
    let slice = bytes.get(off..end).ok_or(MediaError::UnsupportedShader)?;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

fn read_u16(bytes: &[u8], off: usize) -> Result<u16, MediaError> {
    let end = off.checked_add(2).ok_or(MediaError::UnsupportedShader)?;
    let slice = bytes.get(off..end).ok_or(MediaError::UnsupportedShader)?;
    Ok(u16::from_le_bytes(slice.try_into().unwrap()))
}

fn read_cstr(bytes: &[u8], off: usize) -> Result<String, MediaError> {
    let tail = bytes.get(off..).ok_or(MediaError::UnsupportedShader)?;
    let nul = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or(MediaError::UnsupportedShader)?;
    let s = std::str::from_utf8(&tail[..nul]).map_err(|_| MediaError::UnsupportedShader)?;
    Ok(s.to_owned())
}

/// Parse a Direct3D DXBC container header, chunk directory, and metadata chunks (`ISGN`/`OSGN`/`RDEF`).
pub fn parse_dxbc(bytes: &[u8]) -> Result<DxbcContainer, MediaError> {
    if bytes.len() < 32 || &bytes[0..4] != b"DXBC" {
        return Err(MediaError::UnsupportedShader);
    }
    let total_size = read_u32(bytes, 24)?;
    let total_usize = total_size as usize;
    if total_usize < 32 || total_usize > bytes.len() {
        return Err(MediaError::UnsupportedShader);
    }
    let chunk_count = read_u32(bytes, 28)? as usize;
    let table_bytes = chunk_count
        .checked_mul(4)
        .ok_or(MediaError::UnsupportedShader)?;
    let table_end = 32usize
        .checked_add(table_bytes)
        .ok_or(MediaError::UnsupportedShader)?;
    if table_end > total_usize {
        return Err(MediaError::UnsupportedShader);
    }

    let mut chunks = Vec::with_capacity(chunk_count);
    for i in 0..chunk_count {
        let off = read_u32(bytes, 32 + i * 4)? as usize;
        let hdr_end = off.checked_add(8).ok_or(MediaError::UnsupportedShader)?;
        if off < table_end || hdr_end > total_usize {
            return Err(MediaError::UnsupportedShader);
        }
        let fourcc: [u8; 4] = bytes[off..off + 4].try_into().unwrap();
        let size = read_u32(bytes, off + 4)? as usize;
        let payload_end = hdr_end
            .checked_add(size)
            .ok_or(MediaError::UnsupportedShader)?;
        if payload_end > total_usize {
            return Err(MediaError::UnsupportedShader);
        }
        chunks.push(DxbcChunk {
            fourcc,
            offset: hdr_end,
            size,
        });
    }

    let input_signature = match chunks.iter().find(|c| &c.fourcc == b"ISGN") {
        Some(c) => parse_signature(&bytes[c.offset..c.offset + c.size])?,
        None => Vec::new(),
    };
    let output_signature = match chunks.iter().find(|c| &c.fourcc == b"OSGN") {
        Some(c) => parse_signature(&bytes[c.offset..c.offset + c.size])?,
        None => Vec::new(),
    };
    let rdef = match chunks.iter().find(|c| &c.fourcc == b"RDEF") {
        Some(c) => Some(parse_rdef(&bytes[c.offset..c.offset + c.size])?),
        None => None,
    };

    Ok(DxbcContainer {
        total_size,
        chunks,
        input_signature,
        output_signature,
        rdef,
    })
}

/// Parse an `ISGN` or `OSGN` signature chunk payload.
pub fn parse_signature(payload: &[u8]) -> Result<Vec<SignatureElement>, MediaError> {
    if payload.len() < 8 {
        return Err(MediaError::UnsupportedShader);
    }
    let count = read_u32(payload, 0)? as usize;
    let _offset_field = read_u32(payload, 4)?;
    let entries_end = 8usize
        .checked_add(count.checked_mul(24).ok_or(MediaError::UnsupportedShader)?)
        .ok_or(MediaError::UnsupportedShader)?;
    if entries_end > payload.len() {
        return Err(MediaError::UnsupportedShader);
    }
    let mut elements = Vec::with_capacity(count);
    for i in 0..count {
        let base = 8 + i * 24;
        let name_off = read_u32(payload, base)? as usize;
        let semantic_name = read_cstr(payload, name_off)?;
        let semantic_index = read_u32(payload, base + 4)?;
        let system_value_type = read_u32(payload, base + 8)?;
        let component_type = read_u32(payload, base + 12)?;
        let register = read_u32(payload, base + 16)?;
        let mask = payload[base + 20] & 0x0F;
        let read_write_mask = payload[base + 21] & 0x0F;
        elements.push(SignatureElement {
            semantic_name,
            semantic_index,
            system_value_type,
            component_type,
            register,
            mask,
            read_write_mask,
        });
    }
    Ok(elements)
}

/// Parse an `RDEF` (SM4 or SM5 `RD11`) resource definition chunk payload.
pub fn parse_rdef(payload: &[u8]) -> Result<RdefInfo, MediaError> {
    if payload.len() < 28 {
        return Err(MediaError::UnsupportedShader);
    }
    let cb_count = read_u32(payload, 0)? as usize;
    let cb_offset = read_u32(payload, 4)? as usize;
    let binding_count = read_u32(payload, 8)? as usize;
    let binding_offset = read_u32(payload, 12)? as usize;
    let minor_version = payload[16];
    let major_version = payload[17];
    let program_type = read_u16(payload, 18)?;
    let flags = read_u32(payload, 20)?;
    let creator_offset = read_u32(payload, 24)? as usize;
    let creator = if creator_offset == 0 {
        String::new()
    } else {
        read_cstr(payload, creator_offset)?
    };

    // SM5 extends RDEF with an `RD11` header specifying exact entry strides.
    let (cb_stride, var_stride, binding_stride) =
        if major_version >= 5 && payload.len() >= 60 && &payload[28..32] == b"RD11" {
            let bs = read_u32(payload, 32)? as usize;
            let cs = read_u32(payload, 36)? as usize;
            let vs = read_u32(payload, 44)? as usize;
            if bs < 32 || cs < 24 || vs < 24 {
                return Err(MediaError::UnsupportedShader);
            }
            (cs, vs, bs)
        } else {
            (24usize, 24usize, 32usize)
        };

    let mut constant_buffers = Vec::with_capacity(cb_count);
    for i in 0..cb_count {
        let base = cb_offset
            .checked_add(
                i.checked_mul(cb_stride)
                    .ok_or(MediaError::UnsupportedShader)?,
            )
            .ok_or(MediaError::UnsupportedShader)?;
        if base.checked_add(24).ok_or(MediaError::UnsupportedShader)? > payload.len() {
            return Err(MediaError::UnsupportedShader);
        }
        let name = read_cstr(payload, read_u32(payload, base)? as usize)?;
        let var_count = read_u32(payload, base + 4)? as usize;
        let var_offset = read_u32(payload, base + 8)? as usize;
        let size_bytes = read_u32(payload, base + 12)?;
        let cb_flags = read_u32(payload, base + 16)?;
        let cb_type = read_u32(payload, base + 20)?;

        let mut variables = Vec::with_capacity(var_count);
        for v in 0..var_count {
            let vbase = var_offset
                .checked_add(
                    v.checked_mul(var_stride)
                        .ok_or(MediaError::UnsupportedShader)?,
                )
                .ok_or(MediaError::UnsupportedShader)?;
            if vbase.checked_add(24).ok_or(MediaError::UnsupportedShader)? > payload.len() {
                return Err(MediaError::UnsupportedShader);
            }
            let vname = read_cstr(payload, read_u32(payload, vbase)? as usize)?;
            let start_offset = read_u32(payload, vbase + 4)?;
            let size = read_u32(payload, vbase + 8)?;
            let vflags = read_u32(payload, vbase + 12)?;
            variables.push(RdefVariable {
                name: vname,
                start_offset,
                size,
                flags: vflags,
            });
        }
        constant_buffers.push(RdefConstantBuffer {
            name,
            size_bytes,
            flags: cb_flags,
            cb_type,
            variables,
        });
    }

    let mut bindings = Vec::with_capacity(binding_count);
    for i in 0..binding_count {
        let base = binding_offset
            .checked_add(
                i.checked_mul(binding_stride)
                    .ok_or(MediaError::UnsupportedShader)?,
            )
            .ok_or(MediaError::UnsupportedShader)?;
        if base.checked_add(32).ok_or(MediaError::UnsupportedShader)? > payload.len() {
            return Err(MediaError::UnsupportedShader);
        }
        let name = read_cstr(payload, read_u32(payload, base)? as usize)?;
        bindings.push(RdefBinding {
            name,
            input_type: read_u32(payload, base + 4)?,
            return_type: read_u32(payload, base + 8)?,
            view_dim: read_u32(payload, base + 12)?,
            num_samples: read_u32(payload, base + 16)?,
            bind_point: read_u32(payload, base + 20)?,
            bind_count: read_u32(payload, base + 24)?,
            flags: read_u32(payload, base + 28)?,
        });
    }

    Ok(RdefInfo {
        major_version,
        minor_version,
        program_type,
        flags,
        creator,
        constant_buffers,
        bindings,
    })
}

fn decode_operand(words: &[u32], cur: &mut usize) -> Result<Operand, MediaError> {
    let op_tok = *words.get(*cur).ok_or(MediaError::UnsupportedShader)?;
    *cur += 1;

    let num_comp = op_tok & 0x3;
    let sel_mode = (op_tok >> 2) & 0x3;
    let (write_mask, swizzle) = match num_comp {
        0 => (0u8, [0u8, 1, 2, 3]),
        1 => (0x01u8, [0u8, 0, 0, 0]),
        2 => match sel_mode {
            0 => (((op_tok >> 4) & 0x0F) as u8, [0u8, 1, 2, 3]),
            1 => (
                0x0Fu8,
                [
                    ((op_tok >> 4) & 0x3) as u8,
                    ((op_tok >> 6) & 0x3) as u8,
                    ((op_tok >> 8) & 0x3) as u8,
                    ((op_tok >> 10) & 0x3) as u8,
                ],
            ),
            2 => {
                let c = ((op_tok >> 4) & 0x3) as u8;
                (0x0Fu8, [c, c, c, c])
            }
            _ => return Err(MediaError::UnsupportedShader),
        },
        _ => return Err(MediaError::UnsupportedShader),
    };

    let op_type = (op_tok >> 12) & 0xFF;
    let index_dim = (op_tok >> 20) & 0x3;
    let is_extended = (op_tok & OPCODE_EXTENDED_MASK) != 0;

    let mut modifier = OperandModifier::None;
    if is_extended {
        let ext_tok = *words.get(*cur).ok_or(MediaError::UnsupportedShader)?;
        *cur += 1;
        if (ext_tok & OPCODE_EXTENDED_MASK) != 0 {
            return Err(MediaError::UnsupportedShader);
        }
        let ext_type = ext_tok & 0x3F;
        if ext_type != EXT_OP_MODIFIER {
            return Err(MediaError::UnsupportedShader);
        }
        modifier = match (ext_tok >> 6) & 0xFF {
            0 => OperandModifier::None,
            1 => OperandModifier::Neg,
            2 => OperandModifier::Abs,
            3 => OperandModifier::AbsNeg,
            _ => return Err(MediaError::UnsupportedShader),
        };
    }

    let kind = match op_type {
        OP_TYPE_IMMEDIATE32 => {
            if index_dim != 0 || modifier != OperandModifier::None {
                return Err(MediaError::UnsupportedShader);
            }
            match num_comp {
                2 => {
                    let end = cur.checked_add(4).ok_or(MediaError::UnsupportedShader)?;
                    let imm = words.get(*cur..end).ok_or(MediaError::UnsupportedShader)?;
                    *cur = end;
                    OperandKind::Immediate32([
                        f32::from_bits(imm[0]),
                        f32::from_bits(imm[1]),
                        f32::from_bits(imm[2]),
                        f32::from_bits(imm[3]),
                    ])
                }
                1 => {
                    let v = f32::from_bits(*words.get(*cur).ok_or(MediaError::UnsupportedShader)?);
                    *cur += 1;
                    OperandKind::Immediate32([v, v, v, v])
                }
                _ => return Err(MediaError::UnsupportedShader),
            }
        }
        OP_TYPE_NULL => {
            if index_dim != 0 || modifier != OperandModifier::None {
                return Err(MediaError::UnsupportedShader);
            }
            OperandKind::Null
        }
        OP_TYPE_TEMP | OP_TYPE_INPUT | OP_TYPE_OUTPUT | OP_TYPE_CONSTANT_BUFFER => {
            let mut indices = [0u32; 3];
            for (d, index) in indices.iter_mut().enumerate().take(index_dim as usize) {
                let repr = (op_tok >> (22 + 3 * d)) & 0x7;
                if repr != IDX_REPR_IMMEDIATE32 {
                    return Err(MediaError::UnsupportedShader);
                }
                *index = *words.get(*cur).ok_or(MediaError::UnsupportedShader)?;
                *cur += 1;
            }
            match op_type {
                OP_TYPE_TEMP => {
                    if index_dim != 1 {
                        return Err(MediaError::UnsupportedShader);
                    }
                    OperandKind::Temp(indices[0])
                }
                OP_TYPE_INPUT => {
                    if index_dim != 1 {
                        return Err(MediaError::UnsupportedShader);
                    }
                    OperandKind::Input(indices[0])
                }
                OP_TYPE_OUTPUT => {
                    if index_dim != 1 {
                        return Err(MediaError::UnsupportedShader);
                    }
                    OperandKind::Output(indices[0])
                }
                OP_TYPE_CONSTANT_BUFFER => {
                    if index_dim != 2 {
                        return Err(MediaError::UnsupportedShader);
                    }
                    OperandKind::ConstantBuffer {
                        slot: indices[0],
                        element: indices[1],
                    }
                }
                _ => unreachable!(),
            }
        }
        _ => return Err(MediaError::UnsupportedShader),
    };

    Ok(Operand {
        kind,
        write_mask,
        swizzle,
        modifier,
    })
}

fn validate_dst(dst: &Operand) -> Result<(), MediaError> {
    if dst.modifier != OperandModifier::None {
        return Err(MediaError::UnsupportedShader);
    }
    match dst.kind {
        OperandKind::Temp(_) | OperandKind::Output(_) => {
            if dst.write_mask == 0 {
                return Err(MediaError::UnsupportedShader);
            }
            Ok(())
        }
        OperandKind::Null => Ok(()),
        _ => Err(MediaError::UnsupportedShader),
    }
}

fn validate_src(src: &Operand) -> Result<(), MediaError> {
    match src.kind {
        OperandKind::Null => Err(MediaError::UnsupportedShader),
        _ => Ok(()),
    }
}

/// Decode a complete SM4/SM5 `SHEX` or `SHDR` chunk payload into declarations and instructions.
/// Fails closed on unknown/unsupported opcodes, malformed tokens, or dynamic indexing.
pub fn decode_shex(payload: &[u8]) -> Result<DxbcProgram, MediaError> {
    if payload.len() < 8 || payload.len() % 4 != 0 {
        return Err(MediaError::UnsupportedShader);
    }
    let words: Vec<u32> = payload
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    let ver = words[0];
    let stage = match (ver >> 16) & 0xFFFF {
        0 => ShaderStage::Fragment,
        1 => ShaderStage::Vertex,
        5 => ShaderStage::Compute,
        _ => return Err(MediaError::UnsupportedShader),
    };
    let major_version = ((ver >> 4) & 0xF) as u8;
    let minor_version = (ver & 0xF) as u8;
    if major_version != 4 && major_version != 5 {
        return Err(MediaError::UnsupportedShader);
    }
    let declared_len = words[1] as usize;
    if declared_len < 2 || declared_len > words.len() {
        return Err(MediaError::UnsupportedShader);
    }

    let mut program = DxbcProgram {
        stage,
        major_version,
        minor_version,
        global_flags: 0,
        temp_count: 0,
        constant_buffers: Vec::new(),
        inputs: Vec::new(),
        outputs: Vec::new(),
        instructions: Vec::new(),
    };

    let mut pos = 2usize;
    while pos < declared_len {
        let tok = words[pos];
        let opcode = tok & OPCODE_TYPE_MASK;
        if opcode == D3D_OP_CUSTOMDATA {
            return Err(MediaError::UnsupportedShader);
        }
        let insn_len = ((tok >> OPCODE_LENGTH_SHIFT) & OPCODE_LENGTH_MASK) as usize;
        if insn_len == 0 {
            return Err(MediaError::UnsupportedShader);
        }
        let end = pos
            .checked_add(insn_len)
            .ok_or(MediaError::UnsupportedShader)?;
        if end > declared_len {
            return Err(MediaError::UnsupportedShader);
        }
        let insn_words = &words[pos..end];
        let saturate = (tok & OPCODE_SATURATE_MASK) != 0;
        let mut cur = 1usize;
        if (tok & OPCODE_EXTENDED_MASK) != 0 {
            loop {
                let ext = *insn_words.get(cur).ok_or(MediaError::UnsupportedShader)?;
                cur += 1;
                if (ext & OPCODE_EXTENDED_MASK) == 0 {
                    break;
                }
            }
        }

        match opcode {
            D3D_OP_DCL_GLOBAL_FLAGS => {
                program.global_flags |= tok & GLOBAL_FLAGS_MASK;
            }
            D3D_OP_DCL_TEMPS => {
                let count = *insn_words.get(cur).ok_or(MediaError::UnsupportedShader)?;
                cur += 1;
                program.temp_count = program.temp_count.max(count);
            }
            D3D_OP_DCL_CONSTANT_BUFFER => {
                let op = decode_operand(insn_words, &mut cur)?;
                let (slot, vec4_count) = match op.kind {
                    OperandKind::ConstantBuffer { slot, element } => (slot, element),
                    _ => return Err(MediaError::UnsupportedShader),
                };
                let dynamic_indexed = ((tok >> 11) & 1) != 0;
                program.constant_buffers.push(CbDecl {
                    slot,
                    vec4_count,
                    dynamic_indexed,
                });
            }
            D3D_OP_DCL_INPUT => {
                let op = decode_operand(insn_words, &mut cur)?;
                let reg = match op.kind {
                    OperandKind::Input(r) => r,
                    _ => return Err(MediaError::UnsupportedShader),
                };
                program.inputs.push(IoDecl {
                    register: reg,
                    mask: op.write_mask,
                    interp_mode: None,
                    sys_value: None,
                });
            }
            D3D_OP_DCL_INPUT_PS => {
                let interp = ((tok >> 11) & 0xF) as u8;
                let op = decode_operand(insn_words, &mut cur)?;
                let reg = match op.kind {
                    OperandKind::Input(r) => r,
                    _ => return Err(MediaError::UnsupportedShader),
                };
                program.inputs.push(IoDecl {
                    register: reg,
                    mask: op.write_mask,
                    interp_mode: Some(interp),
                    sys_value: None,
                });
            }
            D3D_OP_DCL_INPUT_SIV | D3D_OP_DCL_INPUT_SGV => {
                let op = decode_operand(insn_words, &mut cur)?;
                let name = *insn_words.get(cur).ok_or(MediaError::UnsupportedShader)? & 0xFFFF;
                cur += 1;
                let reg = match op.kind {
                    OperandKind::Input(r) => r,
                    _ => return Err(MediaError::UnsupportedShader),
                };
                program.inputs.push(IoDecl {
                    register: reg,
                    mask: op.write_mask,
                    interp_mode: None,
                    sys_value: Some(name),
                });
            }
            D3D_OP_DCL_INPUT_PS_SIV | D3D_OP_DCL_INPUT_PS_SGV => {
                let interp = if opcode == D3D_OP_DCL_INPUT_PS_SIV {
                    Some(((tok >> 11) & 0xF) as u8)
                } else {
                    None
                };
                let op = decode_operand(insn_words, &mut cur)?;
                let name = *insn_words.get(cur).ok_or(MediaError::UnsupportedShader)? & 0xFFFF;
                cur += 1;
                let reg = match op.kind {
                    OperandKind::Input(r) => r,
                    _ => return Err(MediaError::UnsupportedShader),
                };
                program.inputs.push(IoDecl {
                    register: reg,
                    mask: op.write_mask,
                    interp_mode: interp,
                    sys_value: Some(name),
                });
            }
            D3D_OP_DCL_OUTPUT => {
                let op = decode_operand(insn_words, &mut cur)?;
                let reg = match op.kind {
                    OperandKind::Output(r) => r,
                    _ => return Err(MediaError::UnsupportedShader),
                };
                program.outputs.push(IoDecl {
                    register: reg,
                    mask: op.write_mask,
                    interp_mode: None,
                    sys_value: None,
                });
            }
            D3D_OP_DCL_OUTPUT_SIV | D3D_OP_DCL_OUTPUT_SGV => {
                let op = decode_operand(insn_words, &mut cur)?;
                let name = *insn_words.get(cur).ok_or(MediaError::UnsupportedShader)? & 0xFFFF;
                cur += 1;
                let reg = match op.kind {
                    OperandKind::Output(r) => r,
                    _ => return Err(MediaError::UnsupportedShader),
                };
                program.outputs.push(IoDecl {
                    register: reg,
                    mask: op.write_mask,
                    interp_mode: None,
                    sys_value: Some(name),
                });
            }
            D3D_OP_NOP => {}
            D3D_OP_RET => {
                program.instructions.push(DxbcInsn::Ret);
            }
            D3D_OP_MOV => {
                let dst = decode_operand(insn_words, &mut cur)?;
                let src0 = decode_operand(insn_words, &mut cur)?;
                validate_dst(&dst)?;
                validate_src(&src0)?;
                program.instructions.push(DxbcInsn::Mov {
                    dst,
                    src0,
                    saturate,
                });
            }
            D3D_OP_ADD | D3D_OP_MUL | D3D_OP_DP3 | D3D_OP_DP4 | D3D_OP_MIN | D3D_OP_MAX
            | D3D_OP_LT | D3D_OP_GE | D3D_OP_EQ => {
                let dst = decode_operand(insn_words, &mut cur)?;
                let src0 = decode_operand(insn_words, &mut cur)?;
                let src1 = decode_operand(insn_words, &mut cur)?;
                validate_dst(&dst)?;
                validate_src(&src0)?;
                validate_src(&src1)?;
                let insn = match opcode {
                    D3D_OP_ADD => DxbcInsn::Add {
                        dst,
                        src0,
                        src1,
                        saturate,
                    },
                    D3D_OP_MUL => DxbcInsn::Mul {
                        dst,
                        src0,
                        src1,
                        saturate,
                    },
                    D3D_OP_DP3 => DxbcInsn::Dp3 {
                        dst,
                        src0,
                        src1,
                        saturate,
                    },
                    D3D_OP_DP4 => DxbcInsn::Dp4 {
                        dst,
                        src0,
                        src1,
                        saturate,
                    },
                    D3D_OP_MIN => DxbcInsn::Min {
                        dst,
                        src0,
                        src1,
                        saturate,
                    },
                    D3D_OP_MAX => DxbcInsn::Max {
                        dst,
                        src0,
                        src1,
                        saturate,
                    },
                    D3D_OP_LT => DxbcInsn::Lt { dst, src0, src1 },
                    D3D_OP_GE => DxbcInsn::Ge { dst, src0, src1 },
                    D3D_OP_EQ => DxbcInsn::Eq { dst, src0, src1 },
                    _ => unreachable!(),
                };
                program.instructions.push(insn);
            }
            D3D_OP_MAD | D3D_OP_MOVC => {
                let dst = decode_operand(insn_words, &mut cur)?;
                let src0 = decode_operand(insn_words, &mut cur)?;
                let src1 = decode_operand(insn_words, &mut cur)?;
                let src2 = decode_operand(insn_words, &mut cur)?;
                validate_dst(&dst)?;
                validate_src(&src0)?;
                validate_src(&src1)?;
                validate_src(&src2)?;
                let insn = if opcode == D3D_OP_MAD {
                    DxbcInsn::Mad {
                        dst,
                        src0,
                        src1,
                        src2,
                        saturate,
                    }
                } else {
                    DxbcInsn::Movc {
                        dst,
                        cond: src0,
                        src_true: src1,
                        src_false: src2,
                        saturate,
                    }
                };
                program.instructions.push(insn);
            }
            _ => return Err(MediaError::UnsupportedShader),
        }

        if cur != insn_words.len() {
            return Err(MediaError::UnsupportedShader);
        }
        pos = end;
    }

    Ok(program)
}
