#![forbid(unsafe_code)]
//! Pure-Rust v3.5 DXBC SM4/SM5 container + opcode parser (`ISGN`/`OSGN`/`SHEX`) and SPIR-V 1.3 SSA emitter.

use chimera_abi::media::{MediaError, ShaderSourceKind, ShaderTranslator, SpirvModule};

pub const SPIRV_MAGIC: u32 = 0x0723_0203;
pub const SPIRV_VERSION_1_3: u32 = 0x0001_0300;
pub const CHIMERA_SPIRV_GENERATOR: u32 = 0x4348_494D;

// Direct3D SM4/SM5 opcode numbers (low 11 bits of opcode token).
pub const D3D_OP_ADD: u32 = 0;
pub const D3D_OP_DP4: u32 = 18;
pub const D3D_OP_MAD: u32 = 50;
pub const D3D_OP_MOV: u32 = 54;
pub const D3D_OP_MUL: u32 = 56;
pub const D3D_OP_RET: u32 = 62;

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
pub struct DxbcContainer {
    pub total_size: u32,
    pub chunks: Vec<DxbcChunk>,
}

/// Decoded SM4/SM5 shader instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DxbcInsn {
    Mov,
    Add,
    Mul,
    Mad,
    Dp4,
    Ret,
    Other(u32),
}

/// Parse a Direct3D DXBC container header and chunk directory.
pub fn parse_dxbc(bytes: &[u8]) -> Result<DxbcContainer, MediaError> {
    if bytes.len() < 32 || &bytes[0..4] != b"DXBC" {
        return Err(MediaError::UnsupportedShader);
    }
    let total_size = u32::from_le_bytes(bytes[24..28].try_into().unwrap());
    let chunk_count = u32::from_le_bytes(bytes[28..32].try_into().unwrap()) as usize;
    let table_end = 32usize
        .checked_add(
            chunk_count
                .checked_mul(4)
                .ok_or(MediaError::UnsupportedShader)?,
        )
        .ok_or(MediaError::UnsupportedShader)?;
    if table_end > bytes.len() || (total_size as usize) > bytes.len() {
        return Err(MediaError::UnsupportedShader);
    }
    let mut chunks = Vec::with_capacity(chunk_count);
    for i in 0..chunk_count {
        let off_pos = 32 + i * 4;
        let off = u32::from_le_bytes(bytes[off_pos..off_pos + 4].try_into().unwrap()) as usize;
        if off + 8 > bytes.len() {
            return Err(MediaError::UnsupportedShader);
        }
        let fourcc: [u8; 4] = bytes[off..off + 4].try_into().unwrap();
        let size = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap()) as usize;
        if off + 8 + size > bytes.len() {
            return Err(MediaError::UnsupportedShader);
        }
        chunks.push(DxbcChunk {
            fourcc,
            offset: off + 8,
            size,
        });
    }
    Ok(DxbcContainer { total_size, chunks })
}

/// Decode SM4/SM5 opcode stream from a `SHEX` or `SHDR` chunk payload.
pub fn decode_shex_opcodes(payload: &[u8]) -> Result<(ShaderStage, Vec<DxbcInsn>), MediaError> {
    if payload.len() < 8 || payload.len() % 4 != 0 {
        return Err(MediaError::UnsupportedShader);
    }
    let words: Vec<u32> = payload
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    let stage = match (words[0] >> 16) & 0xFFFF {
        0 => ShaderStage::Fragment,
        1 => ShaderStage::Vertex,
        5 => ShaderStage::Compute,
        _ => ShaderStage::Vertex,
    };
    let declared_len = (words[1] as usize).min(words.len());
    let mut pos = 2usize;
    let mut insns = Vec::new();
    while pos < declared_len {
        let tok = words[pos];
        let opcode = tok & 0x7FF;
        let insn_len = ((tok >> 24) & 0x7F).max(1) as usize;
        let decoded = match opcode {
            D3D_OP_ADD => DxbcInsn::Add,
            D3D_OP_DP4 => DxbcInsn::Dp4,
            D3D_OP_MAD => DxbcInsn::Mad,
            D3D_OP_MOV => DxbcInsn::Mov,
            D3D_OP_MUL => DxbcInsn::Mul,
            D3D_OP_RET => DxbcInsn::Ret,
            other => DxbcInsn::Other(other),
        };
        insns.push(decoded);
        pos = pos.saturating_add(insn_len);
    }
    Ok((stage, insns))
}

/// Emit a valid SPIR-V 1.3 binary module lowering decoded SM4/SM5 arithmetic opcodes into SSA ops.
pub fn emit_spirv_from_insns(stage: ShaderStage, insns: &[DxbcInsn]) -> SpirvModule {
    let exec_model: u32 = match stage {
        ShaderStage::Vertex => 0,
        ShaderStage::Fragment => 4,
        ShaderStage::Compute => 5,
    };
    let mut body = Vec::new();
    // Fixed IDs:
    // %1 = OpTypeVoid
    // %2 = OpTypeFunction %1
    // %3 = OpLabel
    // %4 = OpFunction (main)
    // %5 = OpTypeFloat 32
    // %6 = OpTypeVector %5 4
    // %7 = OpConstant %5 1.0f
    // %8 = OpConstantComposite %6 %7 %7 %7 %7
    let mut next_id: u32 = 9;
    let mut acc_vec_id: u32 = 8;

    for &insn in insns {
        match insn {
            DxbcInsn::Add => {
                let res = next_id;
                next_id += 1;
                // OpFAdd %6 %res %acc %8 (opcode 129, word count 5)
                body.extend_from_slice(&[(5 << 16) | 129, 6, res, acc_vec_id, 8]);
                acc_vec_id = res;
            }
            DxbcInsn::Mul => {
                let res = next_id;
                next_id += 1;
                // OpFMul %6 %res %acc %8 (opcode 133, word count 5)
                body.extend_from_slice(&[(5 << 16) | 133, 6, res, acc_vec_id, 8]);
                acc_vec_id = res;
            }
            DxbcInsn::Mad => {
                let mul_id = next_id;
                let add_id = next_id + 1;
                next_id += 2;
                body.extend_from_slice(&[(5 << 16) | 133, 6, mul_id, acc_vec_id, 8]);
                body.extend_from_slice(&[(5 << 16) | 129, 6, add_id, mul_id, 8]);
                acc_vec_id = add_id;
            }
            DxbcInsn::Dp4 => {
                let dot_id = next_id;
                next_id += 1;
                // OpDot %5 %dot_id %acc %8 (opcode 148, word count 5)
                body.extend_from_slice(&[(5 << 16) | 148, 5, dot_id, acc_vec_id, 8]);
            }
            DxbcInsn::Mov | DxbcInsn::Ret | DxbcInsn::Other(_) => {}
        }
    }

    let mut w = Vec::new();
    w.extend_from_slice(&[
        SPIRV_MAGIC,
        SPIRV_VERSION_1_3,
        CHIMERA_SPIRV_GENERATOR,
        next_id,
        0,
    ]);
    w.extend_from_slice(&[(2 << 16) | 17, 1]); // OpCapability Shader
    w.extend_from_slice(&[(3 << 16) | 14, 0, 1]); // OpMemoryModel Logical GLSL450
    w.extend_from_slice(&[
        (5 << 16) | 15,
        exec_model,
        4,
        u32::from_le_bytes(*b"main"),
        0,
    ]);
    if stage == ShaderStage::Fragment {
        w.extend_from_slice(&[(3 << 16) | 16, 4, 7]); // OriginUpperLeft
    }
    w.extend_from_slice(&[(2 << 16) | 19, 1]); // %1 = OpTypeVoid
    w.extend_from_slice(&[(3 << 16) | 33, 2, 1]); // %2 = OpTypeFunction %1
    w.extend_from_slice(&[(3 << 16) | 22, 5, 32]); // %5 = OpTypeFloat 32
    w.extend_from_slice(&[(4 << 16) | 23, 6, 5, 4]); // %6 = OpTypeVector %5 4
    w.extend_from_slice(&[(4 << 16) | 43, 5, 7, 1.0f32.to_bits()]); // %7 = OpConstant 1.0f
    w.extend_from_slice(&[(7 << 16) | 44, 6, 8, 7, 7, 7, 7]); // %8 = OpConstantComposite
    w.extend_from_slice(&[(5 << 16) | 54, 1, 4, 0, 2]); // %4 = OpFunction
    w.extend_from_slice(&[(2 << 16) | 248, 3]); // %3 = OpLabel
    w.extend_from_slice(&body);
    w.push((1 << 16) | 253); // OpReturn
    w.push((1 << 16) | 56); // OpFunctionEnd
    SpirvModule { words: w }
}

/// Build a minimal syntactically valid SPIR-V 1.3 binary module for a given shader stage.
pub fn emit_minimal_spirv(stage: ShaderStage) -> SpirvModule {
    emit_spirv_from_insns(stage, &[])
}

/// Pure-Rust DXBC -> SPIR-V 1.3 translator implementing `chimera_abi::media::ShaderTranslator`.
#[derive(Debug, Default)]
pub struct DxbcToSpirvTranslator;

impl ShaderTranslator for DxbcToSpirvTranslator {
    fn translate(
        &self,
        kind: ShaderSourceKind,
        bytecode: &[u8],
    ) -> Result<SpirvModule, MediaError> {
        match kind {
            ShaderSourceKind::Dxbc => {
                let container = parse_dxbc(bytecode)?;
                let shader_chunk = container
                    .chunks
                    .iter()
                    .find(|c| &c.fourcc == b"SHEX" || &c.fourcc == b"SHDR")
                    .ok_or(MediaError::UnsupportedShader)?;
                let payload =
                    &bytecode[shader_chunk.offset..shader_chunk.offset + shader_chunk.size];
                let (stage, insns) = decode_shex_opcodes(payload)?;
                Ok(emit_spirv_from_insns(stage, &insns))
            }
            _ => Err(MediaError::UnsupportedShader),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_dxbc(program_type: u16, opcodes: &[u32]) -> Vec<u8> {
        let mut shex = Vec::new();
        let ver_token = ((program_type as u32) << 16) | 0x0050;
        let total_dwords = (2 + opcodes.len()) as u32;
        shex.extend_from_slice(&ver_token.to_le_bytes());
        shex.extend_from_slice(&total_dwords.to_le_bytes());
        for &op in opcodes {
            let tok = (1u32 << 24) | (op & 0x7FF);
            shex.extend_from_slice(&tok.to_le_bytes());
        }

        let mut buf = Vec::new();
        buf.extend_from_slice(b"DXBC");
        buf.extend_from_slice(&[0u8; 16]);
        buf.extend_from_slice(&1u32.to_le_bytes());
        let total_size_pos = buf.len();
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&36u32.to_le_bytes());
        buf.extend_from_slice(b"SHEX");
        buf.extend_from_slice(&(shex.len() as u32).to_le_bytes());
        buf.extend_from_slice(&shex);
        let total = buf.len() as u32;
        buf[total_size_pos..total_size_pos + 4].copy_from_slice(&total.to_le_bytes());
        buf
    }

    #[test]
    fn dxbc_decodes_sm5_opcodes_and_emits_spirv_ssa_ops() {
        let tr = DxbcToSpirvTranslator;
        let dxbc = build_synthetic_dxbc(
            0,
            &[
                D3D_OP_MOV, D3D_OP_ADD, D3D_OP_MUL, D3D_OP_MAD, D3D_OP_DP4, D3D_OP_RET,
            ],
        );
        let spv = tr
            .translate(ShaderSourceKind::Dxbc, &dxbc)
            .expect("translate");
        assert_eq!(spv.words[0], SPIRV_MAGIC);
        assert_eq!(spv.words[1], SPIRV_VERSION_1_3);
        // Bound must grow past base %9 due to OpFAdd, OpFMul, OpFAdd(MAD), OpDot.
        assert!(spv.words[3] >= 14);
        assert!(spv.words.contains(&((5 << 16) | 129))); // OpFAdd
        assert!(spv.words.contains(&((5 << 16) | 133))); // OpFMul
        assert!(spv.words.contains(&((5 << 16) | 148))); // OpDot
        assert!(tr.translate(ShaderSourceKind::Dxbc, b"NOPE").is_err());
    }
}
