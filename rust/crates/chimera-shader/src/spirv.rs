//! Strictly ordered SPIR-V 1.3 binary emitter targeting Vulkan 1.1.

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

struct SpirvBuilder {
    next_id: u32,
    names: Vec<u32>,
    decorations: Vec<u32>,
    types_consts_globals: Vec<u32>,
    fn_vars: Vec<u32>,
    body: Vec<u32>,
    ty_void: u32,
    ty_fn_void: u32,
    ty_bool: u32,
    ty_v4bool: u32,
    ty_int: u32,
    ty_uint: u32,
    ty_v4uint: u32,
    ty_float: u32,
    ty_v3float: u32,
    ty_v4float: u32,
    ty_ptr_fn_v4: u32,
    ty_ptr_in_v4: u32,
    ty_ptr_out_v4: u32,
    ty_ptr_unif_v4: u32,
    const_i32: BTreeMap<i32, u32>,
    const_u32: BTreeMap<u32, u32>,
    const_f32: BTreeMap<u32, u32>,
    const_v4f32: BTreeMap<[u32; 4], u32>,
    const_v4u32_zero: u32,
    const_v4u32_ones: u32,
    const_v4f32_zero: u32,
    const_v4f32_one: u32,
    array_v4_by_len: BTreeMap<u32, u32>,
    ext_glsl: u32,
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
            ty_void: 0,
            ty_fn_void: 0,
            ty_bool: 0,
            ty_v4bool: 0,
            ty_int: 0,
            ty_uint: 0,
            ty_v4uint: 0,
            ty_float: 0,
            ty_v3float: 0,
            ty_v4float: 0,
            ty_ptr_fn_v4: 0,
            ty_ptr_in_v4: 0,
            ty_ptr_out_v4: 0,
            ty_ptr_unif_v4: 0,
            const_i32: BTreeMap::new(),
            const_u32: BTreeMap::new(),
            const_f32: BTreeMap::new(),
            const_v4f32: BTreeMap::new(),
            const_v4u32_zero: 0,
            const_v4u32_ones: 0,
            const_v4f32_zero: 0,
            const_v4f32_one: 0,
            array_v4_by_len: BTreeMap::new(),
            ext_glsl: 0,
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
        b.ty_bool = b.alloc_id();
        push_insn(&mut b.types_consts_globals, OP_TYPE_BOOL, &[b.ty_bool]);
        b.ty_v4bool = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_TYPE_VECTOR,
            &[b.ty_v4bool, b.ty_bool, 4],
        );
        b.ty_int = b.alloc_id();
        push_insn(&mut b.types_consts_globals, OP_TYPE_INT, &[b.ty_int, 32, 1]);
        b.ty_uint = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_TYPE_INT,
            &[b.ty_uint, 32, 0],
        );
        b.ty_v4uint = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_TYPE_VECTOR,
            &[b.ty_v4uint, b.ty_uint, 4],
        );
        b.ty_float = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_TYPE_FLOAT,
            &[b.ty_float, 32],
        );
        b.ty_v3float = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_TYPE_VECTOR,
            &[b.ty_v3float, b.ty_float, 3],
        );
        b.ty_v4float = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_TYPE_VECTOR,
            &[b.ty_v4float, b.ty_float, 4],
        );
        b.ty_ptr_fn_v4 = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_TYPE_POINTER,
            &[b.ty_ptr_fn_v4, SC_FUNCTION, b.ty_v4float],
        );
        b.ty_ptr_in_v4 = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_TYPE_POINTER,
            &[b.ty_ptr_in_v4, SC_INPUT, b.ty_v4float],
        );
        b.ty_ptr_out_v4 = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_TYPE_POINTER,
            &[b.ty_ptr_out_v4, SC_OUTPUT, b.ty_v4float],
        );
        b.ty_ptr_unif_v4 = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_TYPE_POINTER,
            &[b.ty_ptr_unif_v4, SC_UNIFORM, b.ty_v4float],
        );

        let u0 = b.get_u32(0);
        let u1 = b.get_u32(0xFFFF_FFFF);
        b.const_v4u32_zero = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_CONSTANT_COMPOSITE,
            &[b.ty_v4uint, b.const_v4u32_zero, u0, u0, u0, u0],
        );
        b.const_v4u32_ones = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_CONSTANT_COMPOSITE,
            &[b.ty_v4uint, b.const_v4u32_ones, u1, u1, u1, u1],
        );
        b.const_v4f32_zero = b.get_v4f32([0.0, 0.0, 0.0, 0.0]);
        b.const_v4f32_one = b.get_v4f32([1.0, 1.0, 1.0, 1.0]);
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

    fn get_i32(&mut self, val: i32) -> u32 {
        if let Some(&id) = self.const_i32.get(&val) {
            return id;
        }
        let id = self.alloc_id();
        push_insn(
            &mut self.types_consts_globals,
            OP_CONSTANT,
            &[self.ty_int, id, val as u32],
        );
        self.const_i32.insert(val, id);
        id
    }

    fn get_u32(&mut self, val: u32) -> u32 {
        if let Some(&id) = self.const_u32.get(&val) {
            return id;
        }
        let id = self.alloc_id();
        push_insn(
            &mut self.types_consts_globals,
            OP_CONSTANT,
            &[self.ty_uint, id, val],
        );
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
        let zero = self.const_v4f32_zero;
        let one = self.const_v4f32_one;
        self.emit_ext_glsl(GLSL_FCLAMP, &[val, zero, one])
    }

    fn emit_bin_v4(&mut self, opcode: u32, a: u32, b: u32) -> u32 {
        let res = self.alloc_id();
        push_insn(&mut self.body, opcode, &[self.ty_v4float, res, a, b]);
        res
    }

    fn emit_cmp_v4(&mut self, cmp_op: u32, a: u32, b: u32) -> u32 {
        let cmp = self.alloc_id();
        push_insn(&mut self.body, cmp_op, &[self.ty_v4bool, cmp, a, b]);
        let ures = self.alloc_id();
        push_insn(
            &mut self.body,
            OP_SELECT,
            &[
                self.ty_v4uint,
                ures,
                cmp,
                self.const_v4u32_ones,
                self.const_v4u32_zero,
            ],
        );
        let fres = self.alloc_id();
        push_insn(&mut self.body, OP_BITCAST, &[self.ty_v4float, fres, ures]);
        fres
    }

    fn emit_splat_dot(&mut self, dot_id: u32) -> u32 {
        let v = self.alloc_id();
        push_insn(
            &mut self.body,
            OP_COMPOSITE_CONSTRUCT,
            &[self.ty_v4float, v, dot_id, dot_id, dot_id, dot_id],
        );
        v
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
        let var_id = b.alloc_id();
        push_insn(
            &mut b.types_consts_globals,
            OP_VARIABLE,
            &[b.ty_ptr_in_v4, var_id, SC_INPUT],
        );
        b.op_name(var_id, &format!("in_v{}", decl.register));
        b.op_decorate(var_id, DEC_LOCATION, &[decl.register]);
        interface_ids.push(var_id);
        input_vars.insert(decl.register, var_id);
    }

    let mut output_vars: BTreeMap<u32, (u32, bool)> = BTreeMap::new();
    let mut pos_perv_var: Option<u32> = None;
    let mut output_is_partial: BTreeMap<u32, bool> = BTreeMap::new();
    for insn in &program.instructions {
        let dst_opt = match *insn {
            DxbcInsn::Mov { dst, .. }
            | DxbcInsn::Add { dst, .. }
            | DxbcInsn::Mul { dst, .. }
            | DxbcInsn::Mad { dst, .. }
            | DxbcInsn::Dp3 { dst, .. }
            | DxbcInsn::Dp4 { dst, .. }
            | DxbcInsn::Min { dst, .. }
            | DxbcInsn::Max { dst, .. }
            | DxbcInsn::Movc { dst, .. }
            | DxbcInsn::Lt { dst, .. }
            | DxbcInsn::Ge { dst, .. }
            | DxbcInsn::Eq { dst, .. } => Some(dst),
            DxbcInsn::Ret => None,
        };
        if let Some(dst) = dst_opt {
            if let OperandKind::Output(reg) = dst.kind {
                if dst.write_mask != 0x0F {
                    output_is_partial.insert(reg, true);
                }
            }
        }
    }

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
                    let struct_ty = b.alloc_id();
                    push_insn(
                        &mut b.types_consts_globals,
                        OP_TYPE_STRUCT,
                        &[struct_ty, b.ty_v4float],
                    );
                    b.op_name(struct_ty, "gl_PerVertex");
                    b.op_decorate(struct_ty, DEC_BLOCK, &[]);
                    b.op_member_decorate(struct_ty, 0, DEC_BUILTIN, &[BUILTIN_POSITION]);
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
            let var_id = b.alloc_id();
            push_insn(
                &mut b.types_consts_globals,
                OP_VARIABLE,
                &[b.ty_ptr_out_v4, var_id, SC_OUTPUT],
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
        b.op_decorate(struct_ty, DEC_BLOCK, &[]);
        b.op_member_decorate(struct_ty, 0, DEC_OFFSET, &[0]);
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
        let var_id = b.alloc_id();
        push_insn(
            &mut b.fn_vars,
            OP_VARIABLE,
            &[b.ty_ptr_fn_v4, var_id, SC_FUNCTION],
        );
        b.op_name(var_id, &format!("r{i}"));
        let zero = b.const_v4f32_zero;
        push_insn(&mut b.body, OP_STORE, &[var_id, zero]);
        temp_vars.push(var_id);
    }

    // Zero-initialize any output register that receives partial-mask writes so reads are defined.
    let int_zero = b.get_i32(0);
    for (&reg, &(var_id, is_pos)) in &output_vars {
        if output_is_partial.get(&reg).copied().unwrap_or(false) {
            let ptr = if is_pos {
                let p = b.alloc_id();
                push_insn(
                    &mut b.body,
                    OP_ACCESS_CHAIN,
                    &[b.ty_ptr_out_v4, p, var_id, int_zero],
                );
                p
            } else {
                var_id
            };
            let zero = b.const_v4f32_zero;
            push_insn(&mut b.body, OP_STORE, &[ptr, zero]);
        }
    }

    let load_src = |b: &mut SpirvBuilder, op: &Operand| -> Result<u32, MediaError> {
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
                let &(var_id, is_pos) =
                    output_vars.get(&reg).ok_or(MediaError::UnsupportedShader)?;
                let ptr = if is_pos {
                    let iz = b.get_i32(0);
                    let p = b.alloc_id();
                    push_insn(
                        &mut b.body,
                        OP_ACCESS_CHAIN,
                        &[b.ty_ptr_out_v4, p, var_id, iz],
                    );
                    p
                } else {
                    var_id
                };
                let v = b.alloc_id();
                push_insn(&mut b.body, OP_LOAD, &[b.ty_v4float, v, ptr]);
                v
            }
            OperandKind::ConstantBuffer { slot, element } => {
                let cb_var = *cb_vars.get(&slot).ok_or(MediaError::UnsupportedShader)?;
                let iz = b.get_i32(0);
                let ie = b.get_i32(element as i32);
                let ptr = b.alloc_id();
                push_insn(
                    &mut b.body,
                    OP_ACCESS_CHAIN,
                    &[b.ty_ptr_unif_v4, ptr, cb_var, iz, ie],
                );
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
        let ptr = match dst.kind {
            OperandKind::Null => return Ok(()),
            OperandKind::Temp(idx) => *temp_vars
                .get(idx as usize)
                .ok_or(MediaError::UnsupportedShader)?,
            OperandKind::Output(reg) => {
                let &(var_id, is_pos) =
                    output_vars.get(&reg).ok_or(MediaError::UnsupportedShader)?;
                if is_pos {
                    let iz = b.get_i32(0);
                    let p = b.alloc_id();
                    push_insn(
                        &mut b.body,
                        OP_ACCESS_CHAIN,
                        &[b.ty_ptr_out_v4, p, var_id, iz],
                    );
                    p
                } else {
                    var_id
                }
            }
            _ => return Err(MediaError::UnsupportedShader),
        };

        if dst.write_mask == 0x0F {
            push_insn(&mut b.body, OP_STORE, &[ptr, val]);
        } else {
            let old = b.alloc_id();
            push_insn(&mut b.body, OP_LOAD, &[b.ty_v4float, old, ptr]);
            let merged = b.alloc_id();
            let s0 = if (dst.write_mask & 1) != 0 { 4 } else { 0 };
            let s1 = if (dst.write_mask & 2) != 0 { 5 } else { 1 };
            let s2 = if (dst.write_mask & 4) != 0 { 6 } else { 2 };
            let s3 = if (dst.write_mask & 8) != 0 { 7 } else { 3 };
            push_insn(
                &mut b.body,
                OP_VECTOR_SHUFFLE,
                &[b.ty_v4float, merged, old, val, s0, s1, s2, s3],
            );
            push_insn(&mut b.body, OP_STORE, &[ptr, merged]);
        }
        Ok(())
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
                let a3 = b.alloc_id();
                push_insn(
                    &mut b.body,
                    OP_VECTOR_SHUFFLE,
                    &[b.ty_v3float, a3, a, a, 0, 1, 2],
                );
                let c3 = b.alloc_id();
                push_insn(
                    &mut b.body,
                    OP_VECTOR_SHUFFLE,
                    &[b.ty_v3float, c3, c, c, 0, 1, 2],
                );
                let dot = b.alloc_id();
                push_insn(&mut b.body, OP_DOT, &[b.ty_float, dot, a3, c3]);
                let splat = b.emit_splat_dot(dot);
                let r = b.apply_saturate(splat, saturate);
                store_dst(&mut b, &dst, r)?;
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
                let splat = b.emit_splat_dot(dot);
                let r = b.apply_saturate(splat, saturate);
                store_dst(&mut b, &dst, r)?;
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
                let cu = b.alloc_id();
                push_insn(&mut b.body, OP_BITCAST, &[b.ty_v4uint, cu, cv]);
                let mask = b.alloc_id();
                push_insn(
                    &mut b.body,
                    OP_I_NOT_EQUAL,
                    &[b.ty_v4bool, mask, cu, b.const_v4u32_zero],
                );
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
