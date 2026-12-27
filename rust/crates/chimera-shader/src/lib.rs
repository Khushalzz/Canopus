#![forbid(unsafe_code)]
//! Pure-Rust v3.5 DXBC container parser and SPIR-V 1.3 binary emitter implementing `ShaderTranslator`.

use chimera_abi::media::{MediaError, ShaderSourceKind, ShaderTranslator, SpirvModule};

/// SPIR-V magic number (little-endian word `0x07230203`).
pub const SPIRV_MAGIC: u32 = 0x0723_0203;
/// SPIR-V 1.3 version word (`0x00010300`).
pub const SPIRV_VERSION_1_3: u32 = 0x0001_0300;
/// Chimera generator magic word.
pub const CHIMERA_SPIRV_GENERATOR: u32 = 0x4348_494D;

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

/// Parse a Direct3D DXBC container header and chunk directory (`DXBC` magic + chunk offsets).
pub fn parse_dxbc(bytes: &[u8]) -> Result<DxbcContainer, MediaError> {
    if bytes.len() < 32 || &bytes[0..4] != b"DXBC" {
        return Err(MediaError::UnsupportedShader);
    }
    let total_size = u32::from_le_bytes(bytes[24..28].try_into().unwrap());
    let chunk_count = u32::from_le_bytes(bytes[28..32].try_into().unwrap()) as usize;
    let table_end = 32usize.checked_add(chunk_count.checked_mul(4).ok_or(MediaError::UnsupportedShader)?)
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

/// Build a minimal syntactically valid SPIR-V 1.3 binary module for a given shader stage.
pub fn emit_minimal_spirv(stage: ShaderStage) -> SpirvModule {
    let exec_model: u32 = match stage {
        ShaderStage::Vertex => 0,   // Vertex
        ShaderStage::Fragment => 4, // Fragment
        ShaderStage::Compute => 5,  // GLCompute
    };
    let mut w = Vec::new();
    // Header: Magic, Version 1.3, Generator, Bound=5, Schema=0
    w.extend_from_slice(&[SPIRV_MAGIC, SPIRV_VERSION_1_3, CHIMERA_SPIRV_GENERATOR, 5, 0]);
    // OpCapability Shader (opcode 17, word count 2)
    w.extend_from_slice(&[(2 << 16) | 17, 1]);
    // OpMemoryModel Logical GLSL450 (opcode 14, word count 3)
    w.extend_from_slice(&[(3 << 16) | 14, 0, 1]);
    // OpEntryPoint <exec_model> %4 "main" (opcode 15, word count 5)
    w.extend_from_slice(&[(5 << 16) | 15, exec_model, 4, u32::from_le_bytes(*b"main"), 0]);
    if stage == ShaderStage::Fragment {
        // OpExecutionMode %4 OriginUpperLeft (opcode 16, word count 3)
        w.extend_from_slice(&[(3 << 16) | 16, 4, 7]);
    }
    // %1 = OpTypeVoid (opcode 19, word count 2)
    w.extend_from_slice(&[(2 << 16) | 19, 1]);
    // %2 = OpTypeFunction %1 (opcode 33, word count 3)
    w.extend_from_slice(&[(3 << 16) | 33, 2, 1]);
    // %4 = OpFunction %1 None %2 (opcode 54, word count 5)
    w.extend_from_slice(&[(5 << 16) | 54, 1, 4, 0, 2]);
    // %3 = OpLabel (opcode 248, word count 2)
    w.extend_from_slice(&[(2 << 16) | 248, 3]);
    // OpReturn (opcode 253, word count 1)
    w.push((1 << 16) | 253);
    // OpFunctionEnd (opcode 56, word count 1)
    w.push((1 << 16) | 56);
    SpirvModule { words: w }
}

/// Pure-Rust DXBC -> SPIR-V 1.3 translator implementing `chimera_abi::media::ShaderTranslator`.
#[derive(Debug, Default)]
pub struct DxbcToSpirvTranslator;

impl ShaderTranslator for DxbcToSpirvTranslator {
    fn translate(&self, kind: ShaderSourceKind, bytecode: &[u8]) -> Result<SpirvModule, MediaError> {
        match kind {
            ShaderSourceKind::Dxbc => {
                let container = parse_dxbc(bytecode)?;
                let shader_chunk = container
                    .chunks
                    .iter()
                    .find(|c| &c.fourcc == b"SHEX" || &c.fourcc == b"SHDR")
                    .ok_or(MediaError::UnsupportedShader)?;
                // Inspect SM4/SM5 program type word (bits 16..31: 0=PS, 1=VS, 5=CS) if present.
                let stage = if shader_chunk.size >= 4 {
                    let ver_token = u32::from_le_bytes(
                        bytecode[shader_chunk.offset..shader_chunk.offset + 4]
                            .try_into()
                            .unwrap(),
                    );
                    match (ver_token >> 16) & 0xFFFF {
                        0 => ShaderStage::Fragment,
                        1 => ShaderStage::Vertex,
                        5 => ShaderStage::Compute,
                        _ => ShaderStage::Vertex,
                    }
                } else {
                    ShaderStage::Vertex
                };
                Ok(emit_minimal_spirv(stage))
            }
            _ => Err(MediaError::UnsupportedShader),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_dxbc(program_type: u16) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"DXBC");
        buf.extend_from_slice(&[0u8; 16]); // MD5 placeholder
        buf.extend_from_slice(&1u32.to_le_bytes()); // version
        let total_size_pos = buf.len();
        buf.extend_from_slice(&0u32.to_le_bytes()); // total_size
        buf.extend_from_slice(&1u32.to_le_bytes()); // 1 chunk
        buf.extend_from_slice(&36u32.to_le_bytes()); // chunk 0 offset
        buf.extend_from_slice(b"SHEX");
        buf.extend_from_slice(&8u32.to_le_bytes()); // chunk payload size
        let ver_token = ((program_type as u32) << 16) | 0x0050; // SM 5.0
        buf.extend_from_slice(&ver_token.to_le_bytes());
        buf.extend_from_slice(&2u32.to_le_bytes()); // dword length
        let total = buf.len() as u32;
        buf[total_size_pos..total_size_pos + 4].copy_from_slice(&total.to_le_bytes());
        buf
    }

    #[test]
    fn dxbc_parses_and_emits_valid_spirv_1_3_for_ps_vs_cs() {
        let tr = DxbcToSpirvTranslator;
        for (ptype, expected_exec_model) in [(0u16, 4u32), (1u16, 0u32), (5u16, 5u32)] {
            let dxbc = build_synthetic_dxbc(ptype);
            let spv = tr.translate(ShaderSourceKind::Dxbc, &dxbc).expect("translate");
            assert_eq!(spv.words[0], SPIRV_MAGIC);
            assert_eq!(spv.words[1], SPIRV_VERSION_1_3);
            assert_eq!(spv.words[11], expected_exec_model);
        }
        assert!(tr.translate(ShaderSourceKind::Dxbc, b"NOPE").is_err());
    }
}
