//! Strictly ordered SPIR-V 1.3 binary emitter targeting Vulkan 1.1.
//!
//! Emits Adreno-safe SSA patterns matching `glslc`:
//! - No unused vector/bool/uint types or constants.
//! - No `OpLoad` from `Output` storage-class variables (shadowed in `Function` temps).
//! - Uses `OpCompositeInsert` / `OpCompositeExtract` + `OpCompositeConstruct` instead of
//!   cross-vector `OpVectorShuffle` (index >= 4) for partial write masks.
//! - Uses scalar `OpAccessChain` + `OpLoad` + `OpCompositeConstruct` for uniform broadcasts.
//! - Uses the standard 4-member `gl_PerVertex` output block in vertex shaders.

use crate::dxbc::{
    DxbcInsn, DxbcProgram, Operand, OperandKind, OperandModifier, ShaderStage, SignatureElement,
    D3D_NAME_POSITION,
};
use chimera_abi::media::{MediaError, SpirvModule};
use std::collections::BTreeMap;

pub const SPIRV_MAGIC: u32 = 0x0723_0203;
pub const SPIRV_VERSION_1_3: u32 = 0x0001_0300;
pub const CHIMERA_SPIRV_GENERATOR: u32 = 0x4348_494D;

// SPIR-V opcodes.
const OP_NAME: u32 = 5;
const OP_MEMBER_NAME: u32 = 6;
const OP_EXT_INST_IMPORT: u32 = 11;
const OP_EXT_INST: u32 = 12;
const OP_MEMORY_MODEL: u32 = 14;
const OP_ENTRY_POINT: u32 = 15;
const OP_EXECUTION_MODE: u32 = 16;
const OP_CAPABILITY: u32 = 17;
const OP_TYPE_VOID: u32 = 19;
const OP_TYPE_BOOL: u32 = 20;
const OP_TYPE_INT: u32 = 21;
const OP_TYPE_FLOAT: u32 = 22;
const OP_TYPE_VECTOR: u32 = 23;
const OP_TYPE_ARRAY: u32 = 28;
const OP_TYPE_STRUCT: u32 = 30;
const OP_TYPE_POINTER: u32 = 32;
const OP_TYPE_FUNCTION: u32 = 33;
const OP_CONSTANT: u32 = 43;
const OP_CONSTANT_COMPOSITE: u32 = 44;
const OP_FUNCTION: u32 = 54;
const OP_FUNCTION_END: u32 = 56;
const OP_VARIABLE: u32 = 59;
const OP_LOAD: u32 = 61;
const OP_STORE: u32 = 62;
const OP_ACCESS_CHAIN: u32 = 65;
const OP_DECORATE: u32 = 71;
const OP_MEMBER_DECORATE: u32 = 72;
const OP_VECTOR_SHUFFLE: u32 = 79;
const OP_COMPOSITE_CONSTRUCT: u32 = 80;
const OP_COMPOSITE_EXTRACT: u32 = 81;
const OP_COMPOSITE_INSERT: u32 = 82;
const OP_BITCAST: u32 = 124;
const OP_FNEGATE: u32 = 127;
const OP_FADD: u32 = 129;
const OP_FMUL: u32 = 133;
const OP_DOT: u32 = 148;
const OP_SELECT: u32 = 169;
const OP_I_NOT_EQUAL: u32 = 171;
const OP_F_ORD_EQUAL: u32 = 180;
const OP_F_ORD_LESS_THAN: u32 = 184;
const OP_F_ORD_GREATER_THAN_EQUAL: u32 = 190;
const OP_LABEL: u32 = 248;
const OP_RETURN: u32 = 253;

// GLSL.std.450 extended instructions.
const GLSL_FABS: u32 = 4;
const GLSL_FMIN: u32 = 37;
const GLSL_FMAX: u32 = 40;
const GLSL_FCLAMP: u32 = 43;

// SPIR-V enums.
const CAP_SHADER: u32 = 1;
const ADDR_LOGICAL: u32 = 0;
const MEM_GLSL450: u32 = 1;
const EXEC_MODEL_VERTEX: u32 = 0;
const EXEC_MODEL_FRAGMENT: u32 = 4;
const EXEC_MODEL_GL_COMPUTE: u32 = 5;
const EXEC_MODE_ORIGIN_UPPER_LEFT: u32 = 7;
const EXEC_MODE_LOCAL_SIZE: u32 = 17;

const SC_INPUT: u32 = 1;
const SC_UNIFORM: u32 = 2;
const SC_OUTPUT: u32 = 3;
const SC_FUNCTION: u32 = 7;

const DEC_BLOCK: u32 = 2;
const DEC_ARRAY_STRIDE: u32 = 6;
const DEC_BUILTIN: u32 = 11;
const DEC_LOCATION: u32 = 30;
const DEC_BINDING: u32 = 33;
const DEC_DESCRIPTOR_SET: u32 = 34;
const DEC_OFFSET: u32 = 35;

const BUILTIN_POSITION: u32 = 0;
const BUILTIN_POINT_SIZE: u32 = 1;
const BUILTIN_CLIP_DISTANCE: u32 = 3;
const BUILTIN_CULL_DISTANCE: u32 = 4;

fn push_insn(out: &mut Vec<u32>, opcode: u32, operands: &[u32]) {
    let wc = (1 + operands.len()) as u32;
    out.push((wc << 16) | opcode);
    out.extend_from_slice(operands);
}

fn encode_spirv_string(s: &str) -> Vec<u32> {
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    while bytes.len() % 4 != 0 {
        bytes.push(0);
    }
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect()
}

fn single_mask_comp(mask: u8) -> Option<u32> {
    match mask {
        0x1 => Some(0),
        0x2 => Some(1),
        0x4 => Some(2),
        0x8 => Some(3),
        _ => None,
    }
}

fn broadcast_comp(swz: [u8; 4]) -> Option<u32> {
    if swz[0] == swz[1] && swz[1] == swz[2] && swz[2] == swz[3] {
        Some(swz[0] as u32)
    } else {
        None
    }
}

struct SpirvBuilder {
    next_id: u32,
    names: Vec<u32>,
    decorations: Vec<u32>,
    types_consts_globals: Vec<u32>,
    fn_vars: Vec<u32>,
    body: Vec<u32>,
    ext_glsl: u32,
    ty_void: u32,
    ty_fn_void: u32,
    ty_float: u32,
    ty_v4float: u32,
    // Lazily emitted types/pointers/constants to avoid unused declarations.
    ty_bool: Option<u32>,
    ty_v4bool: Option<u32>,
    ty_int: Option<u32>,
    ty_uint: Option<u32>,
    ty_v4uint: Option<u32>,
    ty_v3float: Option<u32>,
    ty_ptr_fn_v4: Option<u32>,
    ty_ptr_in_v4: Option<u32>,
    ty_ptr_out_v4: Option<u32>,
    ty_ptr_unif_v4: Option<u32>,
    ty_ptr_unif_f32: Option<u32>,
    const_i32: BTreeMap<i32, u32>,
    const_u32: BTreeMap<u32, u32>,
    const_f32: BTreeMap<u32, u32>,
    const_v4f32: BTreeMap<[u32; 4], u32>,
    const_v4u32_zero: Option<u32>,
    const_v4u32_ones: Option<u32>,
    array_v4_by_len: BTreeMap<u32, u32>,
}

impl SpirvBuilder {
    fn new() -> Self {
        let mut b = Self {
            next_id: 1,
            names: Vec::new(),
            decorations: Vec::new(),
            types_consts_globals: Vec::new(),
            fn_vars: Vec::new(),
            body: Vec::new(),
            ext_glsl: 0,
            ty_void: 0,
            ty_fn_void: 0,
            ty_float: 0,
            ty_v4float: 0,
            ty_bool: None,
            ty_v4bool: None,
            ty_int: None,
            ty_uint: None,
            ty_v4uint: None,
            ty_v3float: None,
            ty_ptr_fn_v4: None,
            ty_ptr_in_v4: None,
            ty_ptr_out_v4: None,
            ty_ptr_unif_v4: None,
            ty_ptr_unif_f32: None,
            const_i32: BTreeMap::new(),
            const_u32: BTreeMap::new(),
            const_f32: BTreeMap::new(),
            const_v4f32: BTreeMap::new(),
            const_v4u32_zero: None,
            const_v4u32_ones: None,
            array_v4_by_len: BTreeMap::new(),
        };
        b.ext_glsl = b.alloc_id();
        b.ty_void = b.alloc_id();
        push_insn(&mut b.types_consts_globals, OP_TYPE_VOID, &[b.ty_void]);
        b.ty_fn_void = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_TYPE_FUNCTION,
            &[b.ty_fn_void, b.ty_void],
        );
        b.ty_float = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_TYPE_FLOAT,
            &[b.ty_float, 32],
        );
        b.ty_v4float = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_TYPE_VECTOR,
            &[b.ty_v4float, b.ty_float, 4],
        );
        b
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn op_name(&mut self, id: u32, name: &str) {
        let mut ops = vec![id];
        ops.extend(encode_spirv_string(name));
        push_insn(&mut self.names, OP_NAME, &ops);
    }

    fn op_member_name(&mut self, ty_id: u32, member: u32, name: &str) {
        let mut ops = vec![ty_id, member];
        ops.extend(encode_spirv_string(name));
        push_insn(&mut self.names, OP_MEMBER_NAME, &ops);
    }

    fn op_decorate(&mut self, id: u32, decoration: u32, extra: &[u32]) {
        let mut ops = vec![id, decoration];
        ops.extend_from_slice(extra);
        push_insn(&mut self.decorations, OP_DECORATE, &ops);
    }

    fn op_member_decorate(&mut self, ty_id: u32, member: u32, decoration: u32, extra: &[u32]) {
        let mut ops = vec![ty_id, member, decoration];
        ops.extend_from_slice(extra);
        push_insn(&mut self.decorations, OP_MEMBER_DECORATE, &ops);
    }

    fn get_ty_bool(&mut self) -> u32 {
        if let Some(id) = self.ty_bool {
            return id;
        }
        let id = self.alloc_id();
        push_insn(&mut self.types_consts_globals, OP_TYPE_BOOL, &[id]);
        self.ty_bool = Some(id);
        id
    }

    fn get_ty_v4bool(&mut self) -> u32 {
        if let Some(id) = self.ty_v4bool {
            return id;
        }
        let bt = self.get_ty_bool();
        let id = self.alloc_id();
        push_insn(&mut self.types_consts_globals, OP_TYPE_VECTOR, &[id, bt, 4]);
        self.ty_v4bool = Some(id);
        id
    }

    fn get_ty_int(&mut self) -> u32 {
        if let Some(id) = self.ty_int {
            return id;
        }
        let id = self.alloc_id();
        push_insn(&mut self.types_consts_globals, OP_TYPE_INT, &[id, 32, 1]);
        self.ty_int = Some(id);
        id
    }

    fn get_ty_uint(&mut self) -> u32 {
        if let Some(id) = self.ty_uint {
            return id;
        }
        let id = self.alloc_id();
        push_insn(&mut self.types_consts_globals, OP_TYPE_INT, &[id, 32, 0]);
        self.ty_uint = Some(id);
        id
    }

    fn get_ty_v4uint(&mut self) -> u32 {
        if let Some(id) = self.ty_v4uint {
            return id;
        }
        let ut = self.get_ty_uint();
        let id = self.alloc_id();
        push_insn(&mut self.types_consts_globals, OP_TYPE_VECTOR, &[id, ut, 4]);
        self.ty_v4uint = Some(id);
        id
    }

    fn get_ty_v3float(&mut self) -> u32 {
        if let Some(id) = self.ty_v3float {
            return id;
        }
        let id = self.alloc_id();
        push_insn(
            &mut self.types_consts_globals,
            OP_TYPE_VECTOR,
            &[id, self.ty_float, 3],
        );
        self.ty_v3float = Some(id);
        id
    }

    fn get_ptr_fn_v4(&mut self) -> u32 {
        if let Some(id) = self.ty_ptr_fn_v4 {
            return id;
        }
        let id = self.alloc_id();
        push_insn(
            &mut self.types_consts_globals,
            OP_TYPE_POINTER,
            &[id, SC_FUNCTION, self.ty_v4float],
        );
        self.ty_ptr_fn_v4 = Some(id);
        id
    }

    fn get_ptr_in_v4(&mut self) -> u32 {
        if let Some(id) = self.ty_ptr_in_v4 {
            return id;
        }
        let id = self.alloc_id();
        push_insn(
            &mut self.types_consts_globals,
            OP_TYPE_POINTER,
            &[id, SC_INPUT, self.ty_v4float],
        );
        self.ty_ptr_in_v4 = Some(id);
        id
    }

    fn get_ptr_out_v4(&mut self) -> u32 {
        if let Some(id) = self.ty_ptr_out_v4 {
            return id;
        }
        let id = self.alloc_id();
        push_insn(
            &mut self.types_consts_globals,
            OP_TYPE_POINTER,
            &[id, SC_OUTPUT, self.ty_v4float],
        );
        self.ty_ptr_out_v4 = Some(id);
        id
    }

    fn get_ptr_unif_v4(&mut self) -> u32 {
        if let Some(id) = self.ty_ptr_unif_v4 {
            return id;
        }
        let id = self.alloc_id();
        push_insn(
            &mut self.types_consts_globals,
            OP_TYPE_POINTER,
            &[id, SC_UNIFORM, self.ty_v4float],
        );
        self.ty_ptr_unif_v4 = Some(id);
        id
    }

    fn get_ptr_unif_f32(&mut self) -> u32 {
        if let Some(id) = self.ty_ptr_unif_f32 {
            return id;
        }
        let id = self.alloc_id();
        push_insn(
            &mut self.types_consts_globals,
            OP_TYPE_POINTER,
            &[id, SC_UNIFORM, self.ty_float],
        );
        self.ty_ptr_unif_f32 = Some(id);
        id
    }

    fn get_i32(&mut self, val: i32) -> u32 {
        if let Some(&id) = self.const_i32.get(&val) {
            return id;
        }
        let ty = self.get_ty_int();
        let id = self.alloc_id();
        push_insn(
            &mut self.types_consts_globals,
            OP_CONSTANT,
            &[ty, id, val as u32],
        );
        self.const_i32.insert(val, id);
        id
    }

    fn get_u32(&mut self, val: u32) -> u32 {
        if let Some(&id) = self.const_u32.get(&val) {
            return id;
        }
        let ty = self.get_ty_uint();
        let id = self.alloc_id();
        push_insn(&mut self.types_consts_globals, OP_CONSTANT, &[ty, id, val]);
        self.const_u32.insert(val, id);
        id
    }

    fn get_f32(&mut self, val: f32) -> u32 {
        let bits = val.to_bits();
        if let Some(&id) = self.const_f32.get(&bits) {
            return id;
        }
        let id = self.alloc_id();
        push_insn(
            &mut self.types_consts_globals,
            OP_CONSTANT,
            &[self.ty_float, id, bits],
        );
        self.const_f32.insert(bits, id);
        id
    }

    fn get_v4f32(&mut self, vals: [f32; 4]) -> u32 {
        let key = [
            vals[0].to_bits(),
            vals[1].to_bits(),
            vals[2].to_bits(),
            vals[3].to_bits(),
        ];
        if let Some(&id) = self.const_v4f32.get(&key) {
            return id;
        }
        let c0 = self.get_f32(vals[0]);
        let c1 = self.get_f32(vals[1]);
        let c2 = self.get_f32(vals[2]);
        let c3 = self.get_f32(vals[3]);
        let id = self.alloc_id();
        push_insn(
            &mut self.types_consts_globals,
            OP_CONSTANT_COMPOSITE,
            &[self.ty_v4float, id, c0, c1, c2, c3],
        );
        self.const_v4f32.insert(key, id);
        id
    }

    fn get_v4u32_zero(&mut self) -> u32 {
        if let Some(id) = self.const_v4u32_zero {
            return id;
        }
        let ut = self.get_ty_v4uint();
        let u0 = self.get_u32(0);
        let id = self.alloc_id();
        push_insn(
            &mut self.types_consts_globals,
            OP_CONSTANT_COMPOSITE,
            &[ut, id, u0, u0, u0, u0],
        );
        self.const_v4u32_zero = Some(id);
        id
    }

    fn get_v4u32_ones(&mut self) -> u32 {
        if let Some(id) = self.const_v4u32_ones {
            return id;
        }
        let ut = self.get_ty_v4uint();
        let u1 = self.get_u32(0xFFFF_FFFF);
        let id = self.alloc_id();
        push_insn(
            &mut self.types_consts_globals,
            OP_CONSTANT_COMPOSITE,
            &[ut, id, u1, u1, u1, u1],
        );
        self.const_v4u32_ones = Some(id);
        id
    }

    fn get_v4_array_type(&mut self, len: u32) -> u32 {
        if let Some(&id) = self.array_v4_by_len.get(&len) {
            return id;
        }
        let len_id = self.get_u32(len);
        let id = self.alloc_id();
        push_insn(
            &mut self.types_consts_globals,
            OP_TYPE_ARRAY,
            &[id, self.ty_v4float, len_id],
        );
        self.op_decorate(id, DEC_ARRAY_STRIDE, &[16]);
        self.array_v4_by_len.insert(len, id);
        id
    }

    fn emit_ext_glsl(&mut self, inst: u32, args: &[u32]) -> u32 {
        let res = self.alloc_id();
        let mut ops = vec![self.ty_v4float, res, self.ext_glsl, inst];
        ops.extend_from_slice(args);
        push_insn(&mut self.body, OP_EXT_INST, &ops);
        res
    }

    fn apply_saturate(&mut self, val: u32, saturate: bool) -> u32 {
        if !saturate {
            return val;
        }
        let zero = self.get_v4f32([0.0, 0.0, 0.0, 0.0]);
        let one = self.get_v4f32([1.0, 1.0, 1.0, 1.0]);
        self.emit_ext_glsl(GLSL_FCLAMP, &[val, zero, one])
    }

    fn emit_bin_v4(&mut self, opcode: u32, a: u32, b: u32) -> u32 {
        let res = self.alloc_id();
        push_insn(&mut self.body, opcode, &[self.ty_v4float, res, a, b]);
        res
    }

    fn emit_cmp_v4(&mut self, cmp_op: u32, a: u32, b: u32) -> u32 {
        let v4bool = self.get_ty_v4bool();
        let v4uint = self.get_ty_v4uint();
        let u_ones = self.get_v4u32_ones();
        let u_zero = self.get_v4u32_zero();
        let cmp = self.alloc_id();
        push_insn(&mut self.body, cmp_op, &[v4bool, cmp, a, b]);
        let ures = self.alloc_id();
        push_insn(
            &mut self.body,
            OP_SELECT,
            &[v4uint, ures, cmp, u_ones, u_zero],
        );
        let fres = self.alloc_id();
        push_insn(&mut self.body, OP_BITCAST, &[self.ty_v4float, fres, ures]);
        fres
    }

    fn emit_splat_f32(&mut self, scalar_id: u32) -> u32 {
        let v = self.alloc_id();
        push_insn(
            &mut self.body,
            OP_COMPOSITE_CONSTRUCT,
            &[
                self.ty_v4float,
                v,
                scalar_id,
                scalar_id,
                scalar_id,
                scalar_id,
            ],
        );
        v
    }

    fn emit_extract_f32(&mut self, vec_id: u32, comp: u32) -> u32 {
        let s = self.alloc_id();
        push_insn(
            &mut self.body,
            OP_COMPOSITE_EXTRACT,
            &[self.ty_float, s, vec_id, comp],
        );
        s
    }

    fn emit_merge_masked(&mut self, old: u32, val: u32, mask: u8) -> u32 {
        if let Some(comp) = single_mask_comp(mask) {
            let s = self.emit_extract_f32(val, comp);
            let out = self.alloc_id();
            push_insn(
                &mut self.body,
                OP_COMPOSITE_INSERT,
                &[self.ty_v4float, out, s, old, comp],
            );
            return out;
        }
        let mut comps = [0u32; 4];
        for i in 0..4u32 {
            let src = if (mask & (1 << i)) != 0 { val } else { old };
            comps[i as usize] = self.emit_extract_f32(src, i);
        }
        let out = self.alloc_id();
        push_insn(
            &mut self.body,
            OP_COMPOSITE_CONSTRUCT,
            &[self.ty_v4float, out, comps[0], comps[1], comps[2], comps[3]],
        );
        out
    }
}

/// Emit a strictly valid SPIR-V 1.3 binary module targeting Vulkan 1.1 from a decoded DXBC program.
pub fn emit_spirv_from_program(
    program: &DxbcProgram,
    _input_sig: &[SignatureElement],
    output_sig: &[SignatureElement],
) -> Result<SpirvModule, MediaError> {
    let exec_model = match program.stage {
        ShaderStage::Vertex => EXEC_MODEL_VERTEX,
        ShaderStage::Fragment => EXEC_MODEL_FRAGMENT,
        ShaderStage::Compute => EXEC_MODEL_GL_COMPUTE,
    };

    let mut b = SpirvBuilder::new();
    let main_id = b.alloc_id();
    let entry_label = b.alloc_id();
    b.op_name(main_id, "main");

    let mut interface_ids = Vec::new();
    let mut input_vars: BTreeMap<u32, u32> = BTreeMap::new();
    for decl in &program.inputs {
        if input_vars.contains_key(&decl.register) {
            continue;
        }
        if decl.sys_value.is_some() {
            return Err(MediaError::UnsupportedShader);
        }
        let ptr_in = b.get_ptr_in_v4();
        let var_id = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_VARIABLE,
            &[ptr_in, var_id, SC_INPUT],
        );
        b.op_name(var_id, &format!("in_v{}", decl.register));
        b.op_decorate(var_id, DEC_LOCATION, &[decl.register]);
        interface_ids.push(var_id);
        input_vars.insert(decl.register, var_id);
    }

    // Track which output registers receive partial writes or are read back, so we shadow them
    // in a Function-storage-class variable and never emit OpLoad on an Output variable.
    let mut output_needs_shadow: BTreeMap<u32, bool> = BTreeMap::new();
    for insn in &program.instructions {
        let check_src_out = |op: &Operand, map: &mut BTreeMap<u32, bool>| {
            if let OperandKind::Output(reg) = op.kind {
                map.insert(reg, true);
            }
        };
        let dst_opt = match *insn {
            DxbcInsn::Mov { dst, src0, .. } => {
                check_src_out(&src0, &mut output_needs_shadow);
                Some(dst)
            }
            DxbcInsn::Add {
                dst, src0, src1, ..
            }
            | DxbcInsn::Mul {
                dst, src0, src1, ..
            }
            | DxbcInsn::Dp3 {
                dst, src0, src1, ..
            }
            | DxbcInsn::Dp4 {
                dst, src0, src1, ..
            }
            | DxbcInsn::Min {
                dst, src0, src1, ..
            }
            | DxbcInsn::Max {
                dst, src0, src1, ..
            }
            | DxbcInsn::Lt { dst, src0, src1 }
            | DxbcInsn::Ge { dst, src0, src1 }
            | DxbcInsn::Eq { dst, src0, src1 } => {
                check_src_out(&src0, &mut output_needs_shadow);
                check_src_out(&src1, &mut output_needs_shadow);
                Some(dst)
            }
            DxbcInsn::Mad {
                dst,
                src0,
                src1,
                src2,
                ..
            } => {
                check_src_out(&src0, &mut output_needs_shadow);
                check_src_out(&src1, &mut output_needs_shadow);
                check_src_out(&src2, &mut output_needs_shadow);
                Some(dst)
            }
            DxbcInsn::Movc {
                dst,
                cond,
                src_true,
                src_false,
                ..
            } => {
                check_src_out(&cond, &mut output_needs_shadow);
                check_src_out(&src_true, &mut output_needs_shadow);
                check_src_out(&src_false, &mut output_needs_shadow);
                Some(dst)
            }
            DxbcInsn::Ret => None,
        };
        if let Some(dst) = dst_opt {
            if let OperandKind::Output(reg) = dst.kind {
                if dst.write_mask != 0x0F {
                    output_needs_shadow.insert(reg, true);
                }
            }
        }
    }

    let mut output_vars: BTreeMap<u32, (u32, bool)> = BTreeMap::new();
    let mut pos_perv_var: Option<u32> = None;
    for decl in &program.outputs {
        if output_vars.contains_key(&decl.register) {
            continue;
        }
        let sig_sv = output_sig
            .iter()
            .find(|s| s.register == decl.register)
            .map(|s| s.system_value_type);
        let is_pos = program.stage == ShaderStage::Vertex
            && (decl.sys_value == Some(D3D_NAME_POSITION) || sig_sv == Some(D3D_NAME_POSITION));
        if is_pos {
            let perv_var = match pos_perv_var {
                Some(id) => id,
                None => {
                    // Emit standard 4-member gl_PerVertex matching glslc for maximum Adreno compat.
                    let uint_1 = b.get_u32(1);
                    let arr_f1 = b.alloc_id();
                    push_insn(
                        &mut b.types_consts_globals,
                        OP_TYPE_ARRAY,
                        &[arr_f1, b.ty_float, uint_1],
                    );
                    let struct_ty = b.alloc_id();
                    push_insn(
                        &mut b.types_consts_globals,
                        OP_TYPE_STRUCT,
                        &[struct_ty, b.ty_v4float, b.ty_float, arr_f1, arr_f1],
                    );
                    b.op_name(struct_ty, "gl_PerVertex");
                    b.op_member_name(struct_ty, 0, "gl_Position");
                    b.op_member_name(struct_ty, 1, "gl_PointSize");
                    b.op_member_name(struct_ty, 2, "gl_ClipDistance");
                    b.op_member_name(struct_ty, 3, "gl_CullDistance");
                    b.op_member_decorate(struct_ty, 0, DEC_BUILTIN, &[BUILTIN_POSITION]);
                    b.op_member_decorate(struct_ty, 1, DEC_BUILTIN, &[BUILTIN_POINT_SIZE]);
                    b.op_member_decorate(struct_ty, 2, DEC_BUILTIN, &[BUILTIN_CLIP_DISTANCE]);
                    b.op_member_decorate(struct_ty, 3, DEC_BUILTIN, &[BUILTIN_CULL_DISTANCE]);
                    b.op_decorate(struct_ty, DEC_BLOCK, &[]);
                    let ptr_ty = b.alloc_id();
                    push_insn(
                        &mut b.types_consts_globals,
                        OP_TYPE_POINTER,
                        &[ptr_ty, SC_OUTPUT, struct_ty],
                    );
                    let var_id = b.alloc_id();
                    push_insn(
                        &mut b.types_consts_globals,
                        OP_VARIABLE,
                        &[ptr_ty, var_id, SC_OUTPUT],
                    );
                    b.op_name(var_id, "gl_out");
                    interface_ids.push(var_id);
                    pos_perv_var = Some(var_id);
                    var_id
                }
            };
            output_vars.insert(decl.register, (perv_var, true));
        } else {
            if let Some(sv) = decl.sys_value {
                if sv != 0 {
                    return Err(MediaError::UnsupportedShader);
                }
            }
            let ptr_out = b.get_ptr_out_v4();
            let var_id = b.alloc_id();
            push_insn(
                &mut b.types_consts_globals,
                OP_VARIABLE,
                &[ptr_out, var_id, SC_OUTPUT],
            );
            b.op_name(var_id, &format!("out_o{}", decl.register));
            b.op_decorate(var_id, DEC_LOCATION, &[decl.register]);
            interface_ids.push(var_id);
            output_vars.insert(decl.register, (var_id, false));
        }
    }

    // Track max accessed CB element per slot so size-0 CB declarations get an exact array bound.
    let mut cb_declared: BTreeMap<u32, u32> = BTreeMap::new();
    for cb in &program.constant_buffers {
        let prev = cb_declared.get(&cb.slot).copied().unwrap_or(0);
        cb_declared.insert(cb.slot, prev.max(cb.vec4_count));
    }
    let mut cb_max_used: BTreeMap<u32, u32> = BTreeMap::new();
    let check_cb_ref = |op: &Operand, used: &mut BTreeMap<u32, u32>| -> Result<(), MediaError> {
        if let OperandKind::ConstantBuffer { slot, element } = op.kind {
            let declared = cb_declared
                .get(&slot)
                .copied()
                .ok_or(MediaError::UnsupportedShader)?;
            if declared > 0 && element >= declared {
                return Err(MediaError::UnsupportedShader);
            }
            let entry = used.entry(slot).or_insert(0);
            *entry = (*entry).max(element + 1);
        }
        Ok(())
    };
    for insn in &program.instructions {
        match *insn {
            DxbcInsn::Mov { src0, .. } => check_cb_ref(&src0, &mut cb_max_used)?,
            DxbcInsn::Add { src0, src1, .. }
            | DxbcInsn::Mul { src0, src1, .. }
            | DxbcInsn::Dp3 { src0, src1, .. }
            | DxbcInsn::Dp4 { src0, src1, .. }
            | DxbcInsn::Min { src0, src1, .. }
            | DxbcInsn::Max { src0, src1, .. }
            | DxbcInsn::Lt { src0, src1, .. }
            | DxbcInsn::Ge { src0, src1, .. }
            | DxbcInsn::Eq { src0, src1, .. } => {
                check_cb_ref(&src0, &mut cb_max_used)?;
                check_cb_ref(&src1, &mut cb_max_used)?;
            }
            DxbcInsn::Mad {
                src0, src1, src2, ..
            } => {
                check_cb_ref(&src0, &mut cb_max_used)?;
                check_cb_ref(&src1, &mut cb_max_used)?;
                check_cb_ref(&src2, &mut cb_max_used)?;
            }
            DxbcInsn::Movc {
                cond,
                src_true,
                src_false,
                ..
            } => {
                check_cb_ref(&cond, &mut cb_max_used)?;
                check_cb_ref(&src_true, &mut cb_max_used)?;
                check_cb_ref(&src_false, &mut cb_max_used)?;
            }
            DxbcInsn::Ret => {}
        }
    }

    let mut cb_vars: BTreeMap<u32, u32> = BTreeMap::new();
    for (&slot, &decl_len) in &cb_declared {
        let len = if decl_len > 0 {
            decl_len
        } else {
            cb_max_used.get(&slot).copied().unwrap_or(1).max(1)
        };
        let arr_ty = b.get_v4_array_type(len);
        let struct_ty = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_TYPE_STRUCT,
            &[struct_ty, arr_ty],
        );
        b.op_name(struct_ty, &format!("CB{slot}Type"));
        b.op_member_name(struct_ty, 0, "data");
        b.op_member_decorate(struct_ty, 0, DEC_OFFSET, &[0]);
        b.op_decorate(struct_ty, DEC_BLOCK, &[]);
        let ptr_ty = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_TYPE_POINTER,
            &[ptr_ty, SC_UNIFORM, struct_ty],
        );
        let var_id = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_VARIABLE,
            &[ptr_ty, var_id, SC_UNIFORM],
        );
        b.op_name(var_id, &format!("cb{slot}"));
        b.op_decorate(var_id, DEC_DESCRIPTOR_SET, &[0]);
        b.op_decorate(var_id, DEC_BINDING, &[slot]);
        cb_vars.insert(slot, var_id);
    }

    // Declare function-local temporary registers r0..r(N-1) at the top of the entry block.
    let mut temp_vars = Vec::with_capacity(program.temp_count as usize);
    for i in 0..program.temp_count {
        let ptr_fn = b.get_ptr_fn_v4();
        let var_id = b.alloc_id();
        push_insn(&mut b.fn_vars, OP_VARIABLE, &[ptr_fn, var_id, SC_FUNCTION]);
        b.op_name(var_id, &format!("r{i}"));
        let zero = b.get_v4f32([0.0, 0.0, 0.0, 0.0]);
        push_insn(&mut b.body, OP_STORE, &[var_id, zero]);
        temp_vars.push(var_id);
    }

    // Shadow any partially-written or read-back output register in a Function-local variable.
    let mut output_shadows: BTreeMap<u32, u32> = BTreeMap::new();
    for &reg in output_vars.keys() {
        if output_needs_shadow.get(&reg).copied().unwrap_or(false) {
            let ptr_fn = b.get_ptr_fn_v4();
            let shadow_id = b.alloc_id();
            push_insn(
                &mut b.fn_vars,
                OP_VARIABLE,
                &[ptr_fn, shadow_id, SC_FUNCTION],
            );
            b.op_name(shadow_id, &format!("o{reg}_shadow"));
            let zero = b.get_v4f32([0.0, 0.0, 0.0, 0.0]);
            push_insn(&mut b.body, OP_STORE, &[shadow_id, zero]);
            output_shadows.insert(reg, shadow_id);
        }
    }

    let load_src = |b: &mut SpirvBuilder, op: &Operand| -> Result<u32, MediaError> {
        // Fast path matching glslc: scalar load + splat for cbN[elem].xxxx style broadcasts.
        if let OperandKind::ConstantBuffer { slot, element } = op.kind {
            if let Some(comp) = broadcast_comp(op.swizzle) {
                let cb_var = *cb_vars.get(&slot).ok_or(MediaError::UnsupportedShader)?;
                let iz = b.get_i32(0);
                let ie = b.get_i32(element as i32);
                let uc = b.get_u32(comp);
                let ptr_f32 = b.get_ptr_unif_f32();
                let ptr = b.alloc_id();
                push_insn(
                    &mut b.body,
                    OP_ACCESS_CHAIN,
                    &[ptr_f32, ptr, cb_var, iz, ie, uc],
                );
                let s = b.alloc_id();
                push_insn(&mut b.body, OP_LOAD, &[b.ty_float, s, ptr]);
                let vec = b.emit_splat_f32(s);
                return Ok(match op.modifier {
                    OperandModifier::None => vec,
                    OperandModifier::Neg => {
                        let neg = b.alloc_id();
                        push_insn(&mut b.body, OP_FNEGATE, &[b.ty_v4float, neg, vec]);
                        neg
                    }
                    OperandModifier::Abs => b.emit_ext_glsl(GLSL_FABS, &[vec]),
                    OperandModifier::AbsNeg => {
                        let a = b.emit_ext_glsl(GLSL_FABS, &[vec]);
                        let neg = b.alloc_id();
                        push_insn(&mut b.body, OP_FNEGATE, &[b.ty_v4float, neg, a]);
                        neg
                    }
                });
            }
        }

        let base_val = match op.kind {
            OperandKind::Temp(idx) => {
                let ptr = *temp_vars
                    .get(idx as usize)
                    .ok_or(MediaError::UnsupportedShader)?;
                let v = b.alloc_id();
                push_insn(&mut b.body, OP_LOAD, &[b.ty_v4float, v, ptr]);
                v
            }
            OperandKind::Input(reg) => {
                let ptr = *input_vars.get(&reg).ok_or(MediaError::UnsupportedShader)?;
                let v = b.alloc_id();
                push_insn(&mut b.body, OP_LOAD, &[b.ty_v4float, v, ptr]);
                v
            }
            OperandKind::Output(reg) => {
                let shadow = *output_shadows
                    .get(&reg)
                    .ok_or(MediaError::UnsupportedShader)?;
                let v = b.alloc_id();
                push_insn(&mut b.body, OP_LOAD, &[b.ty_v4float, v, shadow]);
                v
            }
            OperandKind::ConstantBuffer { slot, element } => {
                let cb_var = *cb_vars.get(&slot).ok_or(MediaError::UnsupportedShader)?;
                let iz = b.get_i32(0);
                let ie = b.get_i32(element as i32);
                let ptr_v4 = b.get_ptr_unif_v4();
                let ptr = b.alloc_id();
                push_insn(&mut b.body, OP_ACCESS_CHAIN, &[ptr_v4, ptr, cb_var, iz, ie]);
                let v = b.alloc_id();
                push_insn(&mut b.body, OP_LOAD, &[b.ty_v4float, v, ptr]);
                v
            }
            OperandKind::Immediate32(vals) => b.get_v4f32(vals),
            OperandKind::Null => return Err(MediaError::UnsupportedShader),
        };

        let swizzled = if op.swizzle == [0, 1, 2, 3] {
            base_val
        } else if let OperandKind::Immediate32(vals) = op.kind {
            b.get_v4f32([
                vals[op.swizzle[0] as usize],
                vals[op.swizzle[1] as usize],
                vals[op.swizzle[2] as usize],
                vals[op.swizzle[3] as usize],
            ])
        } else if let Some(comp) = broadcast_comp(op.swizzle) {
            let s = b.emit_extract_f32(base_val, comp);
            b.emit_splat_f32(s)
        } else {
            let s = b.alloc_id();
            push_insn(
                &mut b.body,
                OP_VECTOR_SHUFFLE,
                &[
                    b.ty_v4float,
                    s,
                    base_val,
                    base_val,
                    op.swizzle[0] as u32,
                    op.swizzle[1] as u32,
                    op.swizzle[2] as u32,
                    op.swizzle[3] as u32,
                ],
            );
            s
        };

        Ok(match op.modifier {
            OperandModifier::None => swizzled,
            OperandModifier::Neg => {
                let neg = b.alloc_id();
                push_insn(&mut b.body, OP_FNEGATE, &[b.ty_v4float, neg, swizzled]);
                neg
            }
            OperandModifier::Abs => b.emit_ext_glsl(GLSL_FABS, &[swizzled]),
            OperandModifier::AbsNeg => {
                let a = b.emit_ext_glsl(GLSL_FABS, &[swizzled]);
                let neg = b.alloc_id();
                push_insn(&mut b.body, OP_FNEGATE, &[b.ty_v4float, neg, a]);
                neg
            }
        })
    };

    let store_dst = |b: &mut SpirvBuilder, dst: &Operand, val: u32| -> Result<(), MediaError> {
        match dst.kind {
            OperandKind::Null => Ok(()),
            OperandKind::Temp(idx) => {
                let ptr = *temp_vars
                    .get(idx as usize)
                    .ok_or(MediaError::UnsupportedShader)?;
                if dst.write_mask == 0x0F {
                    push_insn(&mut b.body, OP_STORE, &[ptr, val]);
                } else {
                    let old = b.alloc_id();
                    push_insn(&mut b.body, OP_LOAD, &[b.ty_v4float, old, ptr]);
                    let merged = b.emit_merge_masked(old, val, dst.write_mask);
                    push_insn(&mut b.body, OP_STORE, &[ptr, merged]);
                }
                Ok(())
            }
            OperandKind::Output(reg) => {
                if !output_vars.contains_key(&reg) {
                    return Err(MediaError::UnsupportedShader);
                }
                if let Some(&shadow) = output_shadows.get(&reg) {
                    if dst.write_mask == 0x0F {
                        push_insn(&mut b.body, OP_STORE, &[shadow, val]);
                    } else {
                        let old = b.alloc_id();
                        push_insn(&mut b.body, OP_LOAD, &[b.ty_v4float, old, shadow]);
                        let merged = b.emit_merge_masked(old, val, dst.write_mask);
                        push_insn(&mut b.body, OP_STORE, &[shadow, merged]);
                    }
                    return Ok(());
                }
                let &(var_id, is_pos) = &output_vars[&reg];
                let out_ptr = if is_pos {
                    let iz = b.get_i32(0);
                    let ptr_out = b.get_ptr_out_v4();
                    let p = b.alloc_id();
                    push_insn(&mut b.body, OP_ACCESS_CHAIN, &[ptr_out, p, var_id, iz]);
                    p
                } else {
                    var_id
                };
                push_insn(&mut b.body, OP_STORE, &[out_ptr, val]);
                Ok(())
            }
            _ => Err(MediaError::UnsupportedShader),
        }
    };

    let store_dst_scalar = |b: &mut SpirvBuilder,
                            dst: &Operand,
                            scalar_val: u32,
                            saturate: bool|
     -> Result<(), MediaError> {
        let scalar = if saturate {
            let splat = b.emit_splat_f32(scalar_val);
            let clamped = b.apply_saturate(splat, true);
            return store_dst(b, dst, clamped);
        } else {
            scalar_val
        };
        if let Some(comp) = single_mask_comp(dst.write_mask) {
            match dst.kind {
                OperandKind::Null => return Ok(()),
                OperandKind::Temp(idx) => {
                    let ptr = *temp_vars
                        .get(idx as usize)
                        .ok_or(MediaError::UnsupportedShader)?;
                    let old = b.alloc_id();
                    push_insn(&mut b.body, OP_LOAD, &[b.ty_v4float, old, ptr]);
                    let inserted = b.alloc_id();
                    push_insn(
                        &mut b.body,
                        OP_COMPOSITE_INSERT,
                        &[b.ty_v4float, inserted, scalar, old, comp],
                    );
                    push_insn(&mut b.body, OP_STORE, &[ptr, inserted]);
                    return Ok(());
                }
                OperandKind::Output(reg) => {
                    if let Some(&shadow) = output_shadows.get(&reg) {
                        let old = b.alloc_id();
                        push_insn(&mut b.body, OP_LOAD, &[b.ty_v4float, old, shadow]);
                        let inserted = b.alloc_id();
                        push_insn(
                            &mut b.body,
                            OP_COMPOSITE_INSERT,
                            &[b.ty_v4float, inserted, scalar, old, comp],
                        );
                        push_insn(&mut b.body, OP_STORE, &[shadow, inserted]);
                        return Ok(());
                    }
                }
                _ => return Err(MediaError::UnsupportedShader),
            }
        }
        let splat = b.emit_splat_f32(scalar);
        store_dst(b, dst, splat)
    };

    for insn in &program.instructions {
        match *insn {
            DxbcInsn::Mov {
                dst,
                src0,
                saturate,
            } => {
                let v = load_src(&mut b, &src0)?;
                let v = b.apply_saturate(v, saturate);
                store_dst(&mut b, &dst, v)?;
            }
            DxbcInsn::Add {
                dst,
                src0,
                src1,
                saturate,
            } => {
                let a = load_src(&mut b, &src0)?;
                let c = load_src(&mut b, &src1)?;
                let r = b.emit_bin_v4(OP_FADD, a, c);
                let r = b.apply_saturate(r, saturate);
                store_dst(&mut b, &dst, r)?;
            }
            DxbcInsn::Mul {
                dst,
                src0,
                src1,
                saturate,
            } => {
                let a = load_src(&mut b, &src0)?;
                let c = load_src(&mut b, &src1)?;
                let r = b.emit_bin_v4(OP_FMUL, a, c);
                let r = b.apply_saturate(r, saturate);
                store_dst(&mut b, &dst, r)?;
            }
            DxbcInsn::Mad {
                dst,
                src0,
                src1,
                src2,
                saturate,
            } => {
                let a = load_src(&mut b, &src0)?;
                let c = load_src(&mut b, &src1)?;
                let d = load_src(&mut b, &src2)?;
                let m = b.emit_bin_v4(OP_FMUL, a, c);
                let r = b.emit_bin_v4(OP_FADD, m, d);
                let r = b.apply_saturate(r, saturate);
                store_dst(&mut b, &dst, r)?;
            }
            DxbcInsn::Dp3 {
                dst,
                src0,
                src1,
                saturate,
            } => {
                let a = load_src(&mut b, &src0)?;
                let c = load_src(&mut b, &src1)?;
                let v3 = b.get_ty_v3float();
                let a3 = b.alloc_id();
                push_insn(&mut b.body, OP_VECTOR_SHUFFLE, &[v3, a3, a, a, 0, 1, 2]);
                let c3 = b.alloc_id();
                push_insn(&mut b.body, OP_VECTOR_SHUFFLE, &[v3, c3, c, c, 0, 1, 2]);
                let dot = b.alloc_id();
                push_insn(&mut b.body, OP_DOT, &[b.ty_float, dot, a3, c3]);
                store_dst_scalar(&mut b, &dst, dot, saturate)?;
            }
            DxbcInsn::Dp4 {
                dst,
                src0,
                src1,
                saturate,
            } => {
                let a = load_src(&mut b, &src0)?;
                let c = load_src(&mut b, &src1)?;
                let dot = b.alloc_id();
                push_insn(&mut b.body, OP_DOT, &[b.ty_float, dot, a, c]);
                store_dst_scalar(&mut b, &dst, dot, saturate)?;
            }
            DxbcInsn::Min {
                dst,
                src0,
                src1,
                saturate,
            } => {
                let a = load_src(&mut b, &src0)?;
                let c = load_src(&mut b, &src1)?;
                let r = b.emit_ext_glsl(GLSL_FMIN, &[a, c]);
                let r = b.apply_saturate(r, saturate);
                store_dst(&mut b, &dst, r)?;
            }
            DxbcInsn::Max {
                dst,
                src0,
                src1,
                saturate,
            } => {
                let a = load_src(&mut b, &src0)?;
                let c = load_src(&mut b, &src1)?;
                let r = b.emit_ext_glsl(GLSL_FMAX, &[a, c]);
                let r = b.apply_saturate(r, saturate);
                store_dst(&mut b, &dst, r)?;
            }
            DxbcInsn::Movc {
                dst,
                cond,
                src_true,
                src_false,
                saturate,
            } => {
                let cv = load_src(&mut b, &cond)?;
                let tv = load_src(&mut b, &src_true)?;
                let fv = load_src(&mut b, &src_false)?;
                let v4uint = b.get_ty_v4uint();
                let v4bool = b.get_ty_v4bool();
                let u_zero = b.get_v4u32_zero();
                let cu = b.alloc_id();
                push_insn(&mut b.body, OP_BITCAST, &[v4uint, cu, cv]);
                let mask = b.alloc_id();
                push_insn(&mut b.body, OP_I_NOT_EQUAL, &[v4bool, mask, cu, u_zero]);
                let sel = b.alloc_id();
                push_insn(&mut b.body, OP_SELECT, &[b.ty_v4float, sel, mask, tv, fv]);
                let r = b.apply_saturate(sel, saturate);
                store_dst(&mut b, &dst, r)?;
            }
            DxbcInsn::Lt { dst, src0, src1 } => {
                let a = load_src(&mut b, &src0)?;
                let c = load_src(&mut b, &src1)?;
                let r = b.emit_cmp_v4(OP_F_ORD_LESS_THAN, a, c);
                store_dst(&mut b, &dst, r)?;
            }
            DxbcInsn::Ge { dst, src0, src1 } => {
                let a = load_src(&mut b, &src0)?;
                let c = load_src(&mut b, &src1)?;
                let r = b.emit_cmp_v4(OP_F_ORD_GREATER_THAN_EQUAL, a, c);
                store_dst(&mut b, &dst, r)?;
            }
            DxbcInsn::Eq { dst, src0, src1 } => {
                let a = load_src(&mut b, &src0)?;
                let c = load_src(&mut b, &src1)?;
                let r = b.emit_cmp_v4(OP_F_ORD_EQUAL, a, c);
                store_dst(&mut b, &dst, r)?;
            }
            DxbcInsn::Ret => {
                break;
            }
        }
    }

    // Flush shadowed Output registers once right before OpReturn.
    for (&reg, &shadow_id) in &output_shadows {
        let &(var_id, is_pos) = &output_vars[&reg];
        let val = b.alloc_id();
        push_insn(&mut b.body, OP_LOAD, &[b.ty_v4float, val, shadow_id]);
        let out_ptr = if is_pos {
            let iz = b.get_i32(0);
            let ptr_out = b.get_ptr_out_v4();
            let p = b.alloc_id();
            push_insn(&mut b.body, OP_ACCESS_CHAIN, &[ptr_out, p, var_id, iz]);
            p
        } else {
            var_id
        };
        push_insn(&mut b.body, OP_STORE, &[out_ptr, val]);
    }

    // Assemble final SPIR-V 1.3 module strictly in logical section order.
    let mut w = Vec::new();
    w.extend_from_slice(&[
        SPIRV_MAGIC,
        SPIRV_VERSION_1_3,
        CHIMERA_SPIRV_GENERATOR,
        b.next_id,
        0,
    ]);
    // 1. Capabilities.
    push_insn(&mut w, OP_CAPABILITY, &[CAP_SHADER]);
    // 2. ExtInstImport.
    let mut ext_ops = vec![b.ext_glsl];
    ext_ops.extend(encode_spirv_string("GLSL.std.450"));
    push_insn(&mut w, OP_EXT_INST_IMPORT, &ext_ops);
    // 3. MemoryModel.
    push_insn(&mut w, OP_MEMORY_MODEL, &[ADDR_LOGICAL, MEM_GLSL450]);
    // 4. EntryPoint (all Input & Output interface variables).
    let mut ep_ops = vec![exec_model, main_id];
    ep_ops.extend(encode_spirv_string("main"));
    ep_ops.extend(interface_ids);
    push_insn(&mut w, OP_ENTRY_POINT, &ep_ops);
    // 5. ExecutionMode.
    match program.stage {
        ShaderStage::Fragment => {
            push_insn(
                &mut w,
                OP_EXECUTION_MODE,
                &[main_id, EXEC_MODE_ORIGIN_UPPER_LEFT],
            );
        }
        ShaderStage::Compute => {
            push_insn(
                &mut w,
                OP_EXECUTION_MODE,
                &[main_id, EXEC_MODE_LOCAL_SIZE, 1, 1, 1],
            );
        }
        ShaderStage::Vertex => {}
    }
    // 6. Debug Name annotations.
    w.extend_from_slice(&b.names);
    // 7. Decorations.
    w.extend_from_slice(&b.decorations);
    // 8. Types, constants, global variables.
    w.extend_from_slice(&b.types_consts_globals);
    // 9. Entry function.
    push_insn(&mut w, OP_FUNCTION, &[b.ty_void, main_id, 0, b.ty_fn_void]);
    push_insn(&mut w, OP_LABEL, &[entry_label]);
    w.extend_from_slice(&b.fn_vars);
    w.extend_from_slice(&b.body);
    push_insn(&mut w, OP_RETURN, &[]);
    push_insn(&mut w, OP_FUNCTION_END, &[]);
    Ok(SpirvModule { words: w })
}
