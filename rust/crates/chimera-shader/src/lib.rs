#![forbid(unsafe_code)]
//! Pure-Rust DXBC SM4/SM5 container + opcode parser (`ISGN`/`OSGN`/`RDEF`/`SHEX`/`SHDR`)
//! and strictly ordered SPIR-V 1.3 binary emitter targeting Vulkan 1.1.

pub mod dxbc;
pub mod spirv;

use chimera_abi::media::{MediaError, ShaderSourceKind, ShaderTranslator, SpirvModule};

pub use dxbc::{
    decode_shex, parse_dxbc, parse_rdef, parse_signature, CbDecl, DxbcChunk, DxbcContainer,
    DxbcInsn, DxbcProgram, IoDecl, Operand, OperandKind, OperandModifier, RdefBinding,
    RdefConstantBuffer, RdefInfo, RdefVariable, ShaderStage, SignatureElement, D3D_NAME_POSITION,
    D3D_NAME_TARGET, D3D_NAME_UNDEFINED, D3D_OP_ADD, D3D_OP_CUSTOMDATA, D3D_OP_DCL_CONSTANT_BUFFER,
    D3D_OP_DCL_GLOBAL_FLAGS, D3D_OP_DCL_INPUT, D3D_OP_DCL_INPUT_PS, D3D_OP_DCL_INPUT_PS_SGV,
    D3D_OP_DCL_INPUT_PS_SIV, D3D_OP_DCL_INPUT_SGV, D3D_OP_DCL_INPUT_SIV, D3D_OP_DCL_OUTPUT,
    D3D_OP_DCL_OUTPUT_SGV, D3D_OP_DCL_OUTPUT_SIV, D3D_OP_DCL_TEMPS, D3D_OP_DP3, D3D_OP_DP4,
    D3D_OP_EQ, D3D_OP_GE, D3D_OP_LT, D3D_OP_MAD, D3D_OP_MAX, D3D_OP_MIN, D3D_OP_MOV, D3D_OP_MOVC,
    D3D_OP_MUL, D3D_OP_NOP, D3D_OP_RET,
};
pub use spirv::{emit_spirv_from_program, CHIMERA_SPIRV_GENERATOR, SPIRV_MAGIC, SPIRV_VERSION_1_3};

/// Full parsed + translated DXBC shader metadata paired with its SPIR-V 1.3 module.
#[derive(Debug, Clone, PartialEq)]
pub struct TranslatedShader {
    pub container: DxbcContainer,
    pub program: DxbcProgram,
    pub spirv: SpirvModule,
}

/// Parse a DXBC container (`ISGN`/`OSGN`/`RDEF`/`SHEX`/`SHDR`) and emit SPIR-V 1.3.
pub fn translate_dxbc(bytecode: &[u8]) -> Result<TranslatedShader, MediaError> {
    let container = parse_dxbc(bytecode)?;
    let shader_chunk = container
        .chunks
        .iter()
        .find(|c| &c.fourcc == b"SHEX" || &c.fourcc == b"SHDR")
        .ok_or(MediaError::UnsupportedShader)?;
    let payload = &bytecode[shader_chunk.offset..shader_chunk.offset + shader_chunk.size];
    let program = decode_shex(payload)?;
    let spirv = emit_spirv_from_program(
        &program,
        &container.input_signature,
        &container.output_signature,
    )?;
    Ok(TranslatedShader {
        container,
        program,
        spirv,
    })
}

/// Build a minimal valid SPIR-V 1.3 binary module for a given shader stage.
pub fn emit_minimal_spirv(stage: ShaderStage) -> SpirvModule {
    let empty = DxbcProgram {
        stage,
        major_version: 5,
        minor_version: 0,
        global_flags: 0,
        temp_count: 0,
        constant_buffers: Vec::new(),
        inputs: Vec::new(),
        outputs: Vec::new(),
        instructions: vec![DxbcInsn::Ret],
    };
    emit_spirv_from_program(&empty, &[], &[]).expect("empty shader is always valid SPIR-V 1.3")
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
            ShaderSourceKind::Dxbc => Ok(translate_dxbc(bytecode)?.spirv),
            _ => Err(MediaError::UnsupportedShader),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op_tok(op: u32, words_len: u32, extra: u32) -> u32 {
        (words_len << 24) | extra | (op & 0x7FF)
    }

    fn op_mask(op_type: u32, mask: u32, dim: u32) -> u32 {
        2u32 | (mask << 4) | (op_type << 12) | (dim << 20)
    }

    fn op_swz(op_type: u32, swz: [u32; 4], dim: u32, ext: bool) -> u32 {
        let s = swz[0] | (swz[1] << 2) | (swz[2] << 4) | (swz[3] << 6);
        2u32 | (1u32 << 2) | (s << 4) | (op_type << 12) | (dim << 20) | ((ext as u32) << 31)
    }

    fn ext_mod(m: u32) -> u32 {
        1u32 | (m << 6)
    }

    fn build_sig_chunk(elems: &[(&str, u32, u32, u32, u32, u8)]) -> Vec<u8> {
        let mut names = Vec::new();
        let mut name_offs = Vec::new();
        let names_base = 8 + elems.len() * 24;
        for &(name, ..) in elems {
            name_offs.push((names_base + names.len()) as u32);
            names.extend_from_slice(name.as_bytes());
            names.push(0);
        }
        while (names_base + names.len()) % 4 != 0 {
            names.push(0);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&(elems.len() as u32).to_le_bytes());
        out.extend_from_slice(&8u32.to_le_bytes());
        for (i, &(_, sem_idx, sys_val, comp_ty, reg, mask)) in elems.iter().enumerate() {
            out.extend_from_slice(&name_offs[i].to_le_bytes());
            out.extend_from_slice(&sem_idx.to_le_bytes());
            out.extend_from_slice(&sys_val.to_le_bytes());
            out.extend_from_slice(&comp_ty.to_le_bytes());
            out.extend_from_slice(&reg.to_le_bytes());
            out.push(mask);
            out.push(mask);
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        out.extend_from_slice(&names);
        out
    }

    fn build_rdef_chunk(cb_name: &str, cb_size: u32, var_name: &str, prog_type: u16) -> Vec<u8> {
        let mut out = vec![0u8; 60];
        out[28..32].copy_from_slice(b"RD11");
        out[32..36].copy_from_slice(&32u32.to_le_bytes());
        out[36..40].copy_from_slice(&24u32.to_le_bytes());
        out[40..44].copy_from_slice(&12u32.to_le_bytes());
        out[44..48].copy_from_slice(&40u32.to_le_bytes());
        out[48..52].copy_from_slice(&16u32.to_le_bytes());
        out[52..56].copy_from_slice(&12u32.to_le_bytes());
        out[16] = 0; // minor
        out[17] = 5; // major
        out[18..20].copy_from_slice(&prog_type.to_le_bytes());

        let cb_off = out.len() as u32;
        out.resize(cb_off as usize + 24, 0);
        let var_off = out.len() as u32;
        out.resize(var_off as usize + 40, 0);
        let bind_off = out.len() as u32;
        out.resize(bind_off as usize + 32, 0);

        let cb_name_off = out.len() as u32;
        out.extend_from_slice(cb_name.as_bytes());
        out.push(0);
        let var_name_off = out.len() as u32;
        out.extend_from_slice(var_name.as_bytes());
        out.push(0);
        let creator_off = out.len() as u32;
        out.extend_from_slice(b"chimera-test\0");
        while out.len() % 4 != 0 {
            out.push(0);
        }

        out[0..4].copy_from_slice(&1u32.to_le_bytes());
        out[4..8].copy_from_slice(&cb_off.to_le_bytes());
        out[8..12].copy_from_slice(&1u32.to_le_bytes());
        out[12..16].copy_from_slice(&bind_off.to_le_bytes());
        out[24..28].copy_from_slice(&creator_off.to_le_bytes());

        let c = cb_off as usize;
        out[c..c + 4].copy_from_slice(&cb_name_off.to_le_bytes());
        out[c + 4..c + 8].copy_from_slice(&1u32.to_le_bytes());
        out[c + 8..c + 12].copy_from_slice(&var_off.to_le_bytes());
        out[c + 12..c + 16].copy_from_slice(&cb_size.to_le_bytes());

        let v = var_off as usize;
        out[v..v + 4].copy_from_slice(&var_name_off.to_le_bytes());
        out[v + 8..v + 12].copy_from_slice(&cb_size.to_le_bytes());

        let b = bind_off as usize;
        out[b..b + 4].copy_from_slice(&cb_name_off.to_le_bytes());
        out[b + 24..b + 28].copy_from_slice(&1u32.to_le_bytes());
        out
    }

    fn wrap_dxbc(chunks: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"DXBC");
        buf.extend_from_slice(&[0u8; 16]);
        buf.extend_from_slice(&1u32.to_le_bytes());
        let total_pos = buf.len();
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
        let offs_pos = buf.len();
        buf.resize(offs_pos + chunks.len() * 4, 0);
        for (i, (fourcc, payload)) in chunks.iter().enumerate() {
            let off = buf.len() as u32;
            buf[offs_pos + i * 4..offs_pos + i * 4 + 4].copy_from_slice(&off.to_le_bytes());
            buf.extend_from_slice(*fourcc);
            buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            buf.extend_from_slice(payload);
        }
        let total = buf.len() as u32;
        buf[total_pos..total_pos + 4].copy_from_slice(&total.to_le_bytes());
        buf
    }

    fn build_shex(program_type: u16, body: &[u32]) -> Vec<u8> {
        let mut words = Vec::with_capacity(2 + body.len());
        words.push(((program_type as u32) << 16) | 0x0050);
        words.push((2 + body.len()) as u32);
        words.extend_from_slice(body);
        let mut out = Vec::with_capacity(words.len() * 4);
        for w in words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }

    fn verify_spirv_structure(words: &[u32]) {
        assert!(words.len() >= 5);
        assert_eq!(words[0], SPIRV_MAGIC);
        assert_eq!(words[1], SPIRV_VERSION_1_3);
        let bound = words[3];
        let mut pos = 5usize;
        while pos < words.len() {
            let tok = words[pos];
            let wc = (tok >> 16) as usize;
            let op = tok & 0xFFFF;
            assert!(wc >= 1 && pos + wc <= words.len(), "bad wc for op {op}");
            if op == 54 {
                assert!(words[pos + 2] < bound);
            }
            pos += wc;
        }
        assert_eq!(pos, words.len());
    }

    #[test]
    fn dxbc_vs_and_all_alu_opcodes_emit_valid_spirv_1_3() {
        let shex = build_shex(
            1, // VS
            &[
                op_tok(D3D_OP_DCL_GLOBAL_FLAGS, 1, 1 << 11),
                op_tok(D3D_OP_DCL_CONSTANT_BUFFER, 4, 0),
                op_mask(8, 0xF, 2),
                0,
                6,
                op_tok(D3D_OP_DCL_INPUT, 3, 0),
                op_mask(1, 0xF, 1),
                0,
                op_tok(D3D_OP_DCL_INPUT, 3, 0),
                op_mask(1, 0xF, 1),
                1,
                op_tok(D3D_OP_DCL_OUTPUT_SIV, 4, 0),
                op_mask(2, 0xF, 1),
                0,
                D3D_NAME_POSITION,
                op_tok(D3D_OP_DCL_OUTPUT, 3, 0),
                op_mask(2, 0xF, 1),
                1,
                op_tok(D3D_OP_DCL_TEMPS, 2, 0),
                3,
                // dp4 o0.x, v0.xyzw, cb0[0].xyzw
                op_tok(D3D_OP_DP4, 8, 0),
                op_mask(2, 0x1, 1),
                0,
                op_swz(1, [0, 1, 2, 3], 1, false),
                0,
                op_swz(8, [0, 1, 2, 3], 2, false),
                0,
                0,
                // dp3 r0.xyz, v0.xyzw, cb0[1].xyzw (negate src0)
                op_tok(D3D_OP_DP3, 9, 0),
                op_mask(0, 0x7, 1),
                0,
                op_swz(1, [0, 1, 2, 3], 1, true),
                ext_mod(1),
                0,
                op_swz(8, [0, 1, 2, 3], 2, false),
                0,
                1,
                // mad_sat r1.xyzw, |v1|.xyzw, cb0[4].xyzw, l(0.1, 0.2, 0.3, 0.4)
                op_tok(D3D_OP_MAD, 14, 1 << 13),
                op_mask(0, 0xF, 1),
                1,
                op_swz(1, [0, 1, 2, 3], 1, true),
                ext_mod(2),
                1,
                op_swz(8, [0, 1, 2, 3], 2, false),
                0,
                4,
                2u32 | (4 << 12),
                0.1f32.to_bits(),
                0.2f32.to_bits(),
                0.3f32.to_bits(),
                0.4f32.to_bits(),
                // lt / ge / eq / movc
                op_tok(D3D_OP_LT, 7, 0),
                op_mask(0, 0xF, 1),
                2,
                op_swz(0, [0, 1, 2, 3], 1, false),
                1,
                op_swz(0, [0, 1, 2, 3], 1, false),
                0,
                op_tok(D3D_OP_GE, 7, 0),
                op_mask(0, 0xF, 1),
                2,
                op_swz(0, [0, 1, 2, 3], 1, false),
                1,
                op_swz(0, [0, 1, 2, 3], 1, false),
                0,
                op_tok(D3D_OP_EQ, 7, 0),
                op_mask(0, 0xF, 1),
                2,
                op_swz(0, [0, 1, 2, 3], 1, false),
                1,
                op_swz(0, [0, 1, 2, 3], 1, false),
                0,
                op_tok(D3D_OP_MOVC, 9, 0),
                op_mask(2, 0xF, 1),
                1,
                op_swz(0, [0, 1, 2, 3], 1, false),
                2,
                op_swz(0, [0, 1, 2, 3], 1, false),
                1,
                op_swz(0, [0, 1, 2, 3], 1, false),
                0,
                // min / max / add / mul / mov
                op_tok(D3D_OP_MIN, 7, 0),
                op_mask(0, 0xF, 1),
                0,
                op_swz(0, [0, 1, 2, 3], 1, false),
                1,
                op_swz(0, [0, 1, 2, 3], 1, false),
                0,
                op_tok(D3D_OP_MAX, 7, 0),
                op_mask(0, 0xF, 1),
                0,
                op_swz(0, [0, 1, 2, 3], 1, false),
                0,
                op_swz(0, [0, 1, 2, 3], 1, false),
                1,
                op_tok(D3D_OP_ADD, 7, 0),
                op_mask(0, 0xF, 1),
                0,
                op_swz(0, [0, 1, 2, 3], 1, false),
                0,
                op_swz(0, [0, 1, 2, 3], 1, false),
                1,
                op_tok(D3D_OP_MUL, 7, 0),
                op_mask(0, 0xF, 1),
                0,
                op_swz(0, [0, 1, 2, 3], 1, false),
                0,
                op_swz(0, [0, 1, 2, 3], 1, false),
                1,
                op_tok(D3D_OP_MOV, 5, 0),
                op_mask(2, 0xE, 1),
                0,
                op_swz(0, [0, 1, 2, 3], 1, false),
                0,
                op_tok(D3D_OP_RET, 1, 0),
            ],
        );

        let isgn = build_sig_chunk(&[("POSITION", 0, 0, 3, 0, 0xF), ("COLOR", 0, 0, 3, 1, 0xF)]);
        let osgn = build_sig_chunk(&[
            ("SV_Position", 0, D3D_NAME_POSITION, 3, 0, 0xF),
            ("COLOR", 0, 0, 3, 1, 0xF),
        ]);
        let rdef = build_rdef_chunk("Params", 96, "mvp", 0xFFFE);
        let dxbc = wrap_dxbc(&[
            (b"RDEF", rdef),
            (b"ISGN", isgn),
            (b"OSGN", osgn),
            (b"SHEX", shex),
        ]);

        let translated = translate_dxbc(&dxbc).expect("translate");
        assert_eq!(translated.program.stage, ShaderStage::Vertex);
        assert_eq!(translated.container.input_signature.len(), 2);
        assert_eq!(translated.container.output_signature.len(), 2);
        assert_eq!(
            translated.container.rdef.as_ref().unwrap().constant_buffers[0].name,
            "Params"
        );
        verify_spirv_structure(&translated.spirv.words);
    }

    #[test]
    fn fails_closed_on_unsupported_opcode_or_bad_container() {
        let tr = DxbcToSpirvTranslator;
        assert!(tr.translate(ShaderSourceKind::Dxbc, b"NOPE").is_err());
        assert!(tr.translate(ShaderSourceKind::Dxil, b"DXBC").is_err());

        // Unsupported opcode 69 (sample) must fail closed, never emit dummy 1.0f shader.
        let bad_shex = build_shex(0, &[op_tok(69, 1, 0), op_tok(D3D_OP_RET, 1, 0)]);
        let bad_dxbc = wrap_dxbc(&[(b"SHEX", bad_shex)]);
        assert!(tr.translate(ShaderSourceKind::Dxbc, &bad_dxbc).is_err());

        // Undeclared temp register must fail closed.
        let bad_reg_shex = build_shex(
            0,
            &[
                op_tok(D3D_OP_MOV, 8, 0),
                op_mask(0, 0xF, 1),
                0,
                2u32 | (4 << 12),
                0,
                0,
                0,
                0,
                op_tok(D3D_OP_RET, 1, 0),
            ],
        );
        let bad_reg_dxbc = wrap_dxbc(&[(b"SHEX", bad_reg_shex)]);
        assert!(tr.translate(ShaderSourceKind::Dxbc, &bad_reg_dxbc).is_err());
    }
}
