#![forbid(unsafe_code)]
//! Backend-agnostic GPU command-buffer IR, Adreno 619 pipeline cache, and D3D11 COM-style shims
//! backed by `chimera-shader` DXBC SM4/SM5 metadata parsing and SPIR-V 1.3 translation.

pub mod capability;
pub use capability::{
    select_audio_backend, select_graphics_backend, CapabilityError, GuestGraphicsApi,
    HostAudioBackend, HostGraphicsBackend, VulkanProbe,
};

use chimera_abi::media::{MediaError, SpirvModule};
use chimera_shader::{translate_dxbc, CbDecl, ShaderStage, SignatureElement, D3D_NAME_POSITION};
use std::collections::BTreeMap;
use thiserror::Error;

pub const CHIMERA_VK_CMD_MAGIC: &[u8; 4] = b"CVK1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuApiBackend {
    OpenGlEs32,
    Vulkan11,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VertexFormat {
    R32G32Float,
    R32G32B32Float,
    R32G32B32A32Float,
    R8G8B8A8Unorm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VertexAttribute {
    pub semantic_name: String,
    pub semantic_index: u32,
    pub format: VertexFormat,
    pub slot: u32,
    pub byte_offset: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputLayoutDesc {
    pub attributes: Vec<VertexAttribute>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlendDesc {
    pub blend_enable: bool,
    pub write_mask: u8,
}

impl Default for BlendDesc {
    fn default() -> Self {
        Self {
            blend_enable: false,
            write_mask: 0x0F,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CullMode {
    None,
    Front,
    Back,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RasterizerDesc {
    pub cull_mode: CullMode,
    pub front_ccw: bool,
    pub depth_clip_enable: bool,
}

impl Default for RasterizerDesc {
    fn default() -> Self {
        Self {
            cull_mode: CullMode::None,
            front_ccw: false,
            depth_clip_enable: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CompiledShaderInfo {
    pub id: u64,
    pub stage: ShaderStage,
    pub input_signature: Vec<SignatureElement>,
    pub output_signature: Vec<SignatureElement>,
    pub constant_buffers: Vec<CbDecl>,
    pub spirv: SpirvModule,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GpuCommand {
    CreateBuffer {
        id: u64,
        size: usize,
    },
    UploadBuffer {
        id: u64,
        offset: usize,
        bytes: Vec<u8>,
    },
    CreateTexture2D {
        id: u64,
        width: u32,
        height: u32,
    },
    SetInputLayout {
        layout_id: u64,
        layout: InputLayoutDesc,
    },
    BindVertexBuffer {
        id: u64,
        slot: u32,
        stride: u32,
        offset: u64,
    },
    BindIndexBuffer {
        id: u64,
        offset: u64,
        is_u32: bool,
    },
    BindConstantBuffer {
        stage: ShaderStage,
        slot: u32,
        buffer_id: u64,
    },
    SetBlendState {
        desc: BlendDesc,
    },
    SetRasterizerState {
        desc: RasterizerDesc,
    },
    CreateGraphicsPipeline {
        pipeline_key: u64,
        vs_id: u64,
        ps_id: u64,
        layout_id: Option<u64>,
        blend: BlendDesc,
        raster: RasterizerDesc,
    },
    BeginRenderPass {
        surface_id: u64,
        clear_rgba: [u8; 4],
    },
    BindPipeline {
        pipeline_key: u64,
    },
    DrawIndexed {
        index_count: u32,
        instance_count: u32,
    },
    EndRenderPass,
    Present {
        surface_id: u64,
    },
}

#[derive(Debug, Error)]
pub enum GpuError {
    #[error("unknown buffer resource {0}")]
    UnknownBuffer(u64),
    #[error("unknown shader resource {0}")]
    UnknownShader(u64),
    #[error("unknown input layout {0}")]
    UnknownInputLayout(u64),
    #[error("expected vertex shader for resource {0}")]
    ShaderStageMismatch(u64),
    #[error(
        "input layout missing semantic {semantic_name}{semantic_index} required by vertex shader"
    )]
    InputLayoutMismatch {
        semantic_name: String,
        semantic_index: u32,
    },
    #[error("render pass is not active")]
    NoActiveRenderPass,
    #[error("shader translation error: {0}")]
    Shader(#[from] MediaError),
}

#[derive(Debug, Default)]
pub struct CommandRecorder {
    commands: Vec<GpuCommand>,
}

impl CommandRecorder {
    pub fn push(&mut self, cmd: GpuCommand) {
        self.commands.push(cmd);
    }

    pub fn take_commands(&mut self) -> Vec<GpuCommand> {
        std::mem::take(&mut self.commands)
    }

    pub fn len(&self) -> usize {
        self.commands.len()
    }

    pub fn is_empty(&self) -> bool {
        self.commands.is_empty()
    }
}

#[derive(Debug, Default)]
pub struct PipelineCache {
    compiled: BTreeMap<u64, Vec<u32>>,
    pub hits: u64,
    pub misses: u64,
}

impl PipelineCache {
    pub fn get_or_compile<F>(&mut self, key: u64, build: F) -> &[u32]
    where
        F: FnOnce() -> Vec<u32>,
    {
        if self.compiled.contains_key(&key) {
            self.hits += 1;
        } else {
            self.misses += 1;
            let words = build();
            self.compiled.insert(key, words);
        }
        &self.compiled[&key]
    }
}

pub struct VirtualGpuDevice {
    pub backend: GpuApiBackend,
    buffers: BTreeMap<u64, Vec<u8>>,
    pub draw_calls: u64,
    pub presents: u64,
    pub pipelines_created: u64,
    pub last_blend: BlendDesc,
    pub last_raster: RasterizerDesc,
    pub bound_cbs: BTreeMap<(u8, u32), u64>,
    pub pipelines: PipelineCache,
}

impl VirtualGpuDevice {
    pub fn new(backend: GpuApiBackend) -> Self {
        Self {
            backend,
            buffers: BTreeMap::new(),
            draw_calls: 0,
            presents: 0,
            pipelines_created: 0,
            last_blend: BlendDesc::default(),
            last_raster: RasterizerDesc::default(),
            bound_cbs: BTreeMap::new(),
            pipelines: PipelineCache::default(),
        }
    }

    pub fn submit(&mut self, commands: &[GpuCommand]) -> Result<(), GpuError> {
        let mut in_pass = false;
        for cmd in commands {
            match cmd {
                GpuCommand::CreateBuffer { id, size } => {
                    self.buffers.insert(*id, vec![0u8; *size]);
                }
                GpuCommand::UploadBuffer { id, offset, bytes } => {
                    let buf = self
                        .buffers
                        .get_mut(id)
                        .ok_or(GpuError::UnknownBuffer(*id))?;
                    let end = offset.saturating_add(bytes.len()).min(buf.len());
                    buf[*offset..end].copy_from_slice(&bytes[..end - *offset]);
                }
                GpuCommand::CreateTexture2D { .. } => {}
                GpuCommand::SetInputLayout { .. } => {}
                GpuCommand::BindVertexBuffer { id, .. } => {
                    if !self.buffers.contains_key(id) {
                        return Err(GpuError::UnknownBuffer(*id));
                    }
                }
                GpuCommand::BindIndexBuffer { id, .. } => {
                    if !self.buffers.contains_key(id) {
                        return Err(GpuError::UnknownBuffer(*id));
                    }
                }
                GpuCommand::BindConstantBuffer {
                    stage,
                    slot,
                    buffer_id,
                } => {
                    if !self.buffers.contains_key(buffer_id) {
                        return Err(GpuError::UnknownBuffer(*buffer_id));
                    }
                    let stage_tag = match stage {
                        ShaderStage::Vertex => 0,
                        ShaderStage::Fragment => 1,
                        ShaderStage::Compute => 2,
                    };
                    self.bound_cbs.insert((stage_tag, *slot), *buffer_id);
                }
                GpuCommand::SetBlendState { desc } => {
                    self.last_blend = *desc;
                }
                GpuCommand::SetRasterizerState { desc } => {
                    self.last_raster = *desc;
                }
                GpuCommand::CreateGraphicsPipeline { .. } => {
                    self.pipelines_created += 1;
                }
                GpuCommand::BeginRenderPass { .. } => {
                    in_pass = true;
                }
                GpuCommand::BindPipeline { .. } => {
                    if !in_pass {
                        return Err(GpuError::NoActiveRenderPass);
                    }
                }
                GpuCommand::DrawIndexed { .. } => {
                    if !in_pass {
                        return Err(GpuError::NoActiveRenderPass);
                    }
                    self.draw_calls += 1;
                }
                GpuCommand::EndRenderPass => {
                    in_pass = false;
                }
                GpuCommand::Present { .. } => {
                    self.presents += 1;
                }
            }
        }
        Ok(())
    }
}

/// Serialize a command slice into a compact little-endian binary stream (`CVK1`)
/// suitable for ingestion by `runtime/gpu/chimera_vk_backend.c`.
pub fn export_vk_command_stream(commands: &[GpuCommand]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(CHIMERA_VK_CMD_MAGIC);
    out.extend_from_slice(&(commands.len() as u32).to_le_bytes());
    for cmd in commands {
        match cmd {
            GpuCommand::CreateBuffer { id, size } => {
                out.extend_from_slice(&1u32.to_le_bytes());
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(&(*size as u64).to_le_bytes());
            }
            GpuCommand::UploadBuffer { id, offset, bytes } => {
                out.extend_from_slice(&2u32.to_le_bytes());
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(&(*offset as u64).to_le_bytes());
                out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(bytes);
            }
            GpuCommand::BindVertexBuffer {
                id,
                slot,
                stride,
                offset,
            } => {
                out.extend_from_slice(&3u32.to_le_bytes());
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(&slot.to_le_bytes());
                out.extend_from_slice(&stride.to_le_bytes());
                out.extend_from_slice(&offset.to_le_bytes());
            }
            GpuCommand::BindIndexBuffer { id, offset, is_u32 } => {
                out.extend_from_slice(&4u32.to_le_bytes());
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(&offset.to_le_bytes());
                out.push(u8::from(*is_u32));
            }
            GpuCommand::BindConstantBuffer {
                stage,
                slot,
                buffer_id,
            } => {
                let stage_tag: u32 = match stage {
                    ShaderStage::Vertex => 0,
                    ShaderStage::Fragment => 1,
                    ShaderStage::Compute => 2,
                };
                out.extend_from_slice(&5u32.to_le_bytes());
                out.extend_from_slice(&stage_tag.to_le_bytes());
                out.extend_from_slice(&slot.to_le_bytes());
                out.extend_from_slice(&buffer_id.to_le_bytes());
            }
            GpuCommand::BeginRenderPass {
                surface_id,
                clear_rgba,
            } => {
                out.extend_from_slice(&6u32.to_le_bytes());
                out.extend_from_slice(&surface_id.to_le_bytes());
                out.extend_from_slice(clear_rgba);
            }
            GpuCommand::BindPipeline { pipeline_key } => {
                out.extend_from_slice(&7u32.to_le_bytes());
                out.extend_from_slice(&pipeline_key.to_le_bytes());
            }
            GpuCommand::DrawIndexed {
                index_count,
                instance_count,
            } => {
                out.extend_from_slice(&8u32.to_le_bytes());
                out.extend_from_slice(&index_count.to_le_bytes());
                out.extend_from_slice(&instance_count.to_le_bytes());
            }
            GpuCommand::EndRenderPass => {
                out.extend_from_slice(&9u32.to_le_bytes());
            }
            GpuCommand::Present { surface_id } => {
                out.extend_from_slice(&10u32.to_le_bytes());
                out.extend_from_slice(&surface_id.to_le_bytes());
            }
            GpuCommand::SetBlendState { desc } => {
                out.extend_from_slice(&11u32.to_le_bytes());
                out.push(u8::from(desc.blend_enable));
                out.push(desc.write_mask);
            }
            GpuCommand::SetRasterizerState { desc } => {
                let cull: u8 = match desc.cull_mode {
                    CullMode::None => 0,
                    CullMode::Front => 1,
                    CullMode::Back => 2,
                };
                out.extend_from_slice(&12u32.to_le_bytes());
                out.push(cull);
                out.push(u8::from(desc.front_ccw));
                out.push(u8::from(desc.depth_clip_enable));
            }
            GpuCommand::CreateGraphicsPipeline {
                pipeline_key,
                vs_id,
                ps_id,
                ..
            } => {
                out.extend_from_slice(&13u32.to_le_bytes());
                out.extend_from_slice(&pipeline_key.to_le_bytes());
                out.extend_from_slice(&vs_id.to_le_bytes());
                out.extend_from_slice(&ps_id.to_le_bytes());
            }
            GpuCommand::CreateTexture2D { id, width, height } => {
                out.extend_from_slice(&14u32.to_le_bytes());
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(&width.to_le_bytes());
                out.extend_from_slice(&height.to_le_bytes());
            }
            GpuCommand::SetInputLayout { layout_id, layout } => {
                out.extend_from_slice(&15u32.to_le_bytes());
                out.extend_from_slice(&layout_id.to_le_bytes());
                out.extend_from_slice(&(layout.attributes.len() as u32).to_le_bytes());
            }
        }
    }
    out
}

/// D3D11 COM-style shim (`ID3D11Device` + `ID3D11DeviceContext` + `IDXGISwapChain`)
/// lowering Direct3D 11 calls into `chimera-gpu` commands, validated input layouts,
/// reflection signatures, and SPIR-V 1.3 shaders.
pub struct D3D11ShimContext {
    pub device: VirtualGpuDevice,
    recorder: CommandRecorder,
    next_res_id: u64,
    shaders: BTreeMap<u64, CompiledShaderInfo>,
    input_layouts: BTreeMap<u64, InputLayoutDesc>,
    bound_vs: Option<u64>,
    bound_ps: Option<u64>,
    bound_layout: Option<u64>,
    bound_vb: Option<(u64, u32, u32, u64)>,
    bound_ib: Option<(u64, u64, bool)>,
    bound_vs_cbs: BTreeMap<u32, u64>,
    bound_ps_cbs: BTreeMap<u32, u64>,
    blend_state: BlendDesc,
    raster_state: RasterizerDesc,
    surface_id: u64,
    pub last_vk_stream: Vec<u8>,
}

impl D3D11ShimContext {
    pub fn create_device_and_swapchain(backend: GpuApiBackend, surface_id: u64) -> Self {
        Self {
            device: VirtualGpuDevice::new(backend),
            recorder: CommandRecorder::default(),
            next_res_id: 1,
            shaders: BTreeMap::new(),
            input_layouts: BTreeMap::new(),
            bound_vs: None,
            bound_ps: None,
            bound_layout: None,
            bound_vb: None,
            bound_ib: None,
            bound_vs_cbs: BTreeMap::new(),
            bound_ps_cbs: BTreeMap::new(),
            blend_state: BlendDesc::default(),
            raster_state: RasterizerDesc::default(),
            surface_id,
            last_vk_stream: Vec::new(),
        }
    }

    pub fn create_buffer(&mut self, initial_data: &[u8]) -> u64 {
        let id = self.next_res_id;
        self.next_res_id += 1;
        self.recorder.push(GpuCommand::CreateBuffer {
            id,
            size: initial_data.len(),
        });
        if !initial_data.is_empty() {
            self.recorder.push(GpuCommand::UploadBuffer {
                id,
                offset: 0,
                bytes: initial_data.to_vec(),
            });
        }
        id
    }

    pub fn create_shader_from_dxbc(&mut self, dxbc: &[u8]) -> Result<u64, GpuError> {
        let translated = translate_dxbc(dxbc)?;
        let id = self.next_res_id;
        self.next_res_id += 1;
        let words = translated.spirv.words.clone();
        let _ = self.device.pipelines.get_or_compile(id, || words);
        self.shaders.insert(
            id,
            CompiledShaderInfo {
                id,
                stage: translated.program.stage,
                input_signature: translated.container.input_signature,
                output_signature: translated.container.output_signature,
                constant_buffers: translated.program.constant_buffers,
                spirv: translated.spirv,
            },
        );
        Ok(id)
    }

    pub fn shader_info(&self, id: u64) -> Option<&CompiledShaderInfo> {
        self.shaders.get(&id)
    }

    /// Validate an input layout against the vertex shader's real DXBC `ISGN` signature.
    pub fn create_input_layout(
        &mut self,
        desc: InputLayoutDesc,
        vs_id: u64,
    ) -> Result<u64, GpuError> {
        let vs = self
            .shaders
            .get(&vs_id)
            .ok_or(GpuError::UnknownShader(vs_id))?;
        if vs.stage != ShaderStage::Vertex {
            return Err(GpuError::ShaderStageMismatch(vs_id));
        }
        for sig in &vs.input_signature {
            if sig.system_value_type != 0 && sig.system_value_type != D3D_NAME_POSITION {
                continue;
            }
            let matched = desc.attributes.iter().any(|attr| {
                attr.semantic_name.eq_ignore_ascii_case(&sig.semantic_name)
                    && attr.semantic_index == sig.semantic_index
            });
            if !matched {
                return Err(GpuError::InputLayoutMismatch {
                    semantic_name: sig.semantic_name.clone(),
                    semantic_index: sig.semantic_index,
                });
            }
        }
        let id = self.next_res_id;
        self.next_res_id += 1;
        self.input_layouts.insert(id, desc);
        Ok(id)
    }

    pub fn ia_set_input_layout(&mut self, layout_id: u64) -> Result<(), GpuError> {
        let layout = self
            .input_layouts
            .get(&layout_id)
            .ok_or(GpuError::UnknownInputLayout(layout_id))?
            .clone();
        self.bound_layout = Some(layout_id);
        self.recorder
            .push(GpuCommand::SetInputLayout { layout_id, layout });
        Ok(())
    }

    pub fn ia_set_vertex_buffer(&mut self, slot: u32, buffer_id: u64, stride: u32, offset: u64) {
        self.bound_vb = Some((buffer_id, slot, stride, offset));
    }

    pub fn ia_set_index_buffer(&mut self, buffer_id: u64, offset: u64, is_u32: bool) {
        self.bound_ib = Some((buffer_id, offset, is_u32));
    }

    pub fn vs_set_shader(&mut self, shader_id: u64) {
        self.bound_vs = Some(shader_id);
    }

    pub fn ps_set_shader(&mut self, shader_id: u64) {
        self.bound_ps = Some(shader_id);
    }

    pub fn vs_set_constant_buffer(&mut self, slot: u32, buffer_id: u64) {
        self.bound_vs_cbs.insert(slot, buffer_id);
    }

    pub fn ps_set_constant_buffer(&mut self, slot: u32, buffer_id: u64) {
        self.bound_ps_cbs.insert(slot, buffer_id);
    }

    pub fn om_set_blend_state(&mut self, desc: BlendDesc) {
        self.blend_state = desc;
        self.recorder.push(GpuCommand::SetBlendState { desc });
    }

    pub fn rs_set_state(&mut self, desc: RasterizerDesc) {
        self.raster_state = desc;
        self.recorder.push(GpuCommand::SetRasterizerState { desc });
    }

    pub fn clear_and_draw_indexed(&mut self, clear_rgba: [u8; 4], index_count: u32) {
        let vs_id = self.bound_vs.unwrap_or(0);
        let ps_id = self.bound_ps.unwrap_or(0);
        let pkey = (vs_id << 32) ^ ps_id ^ (self.bound_layout.unwrap_or(0) << 16);
        self.recorder.push(GpuCommand::CreateGraphicsPipeline {
            pipeline_key: pkey,
            vs_id,
            ps_id,
            layout_id: self.bound_layout,
            blend: self.blend_state,
            raster: self.raster_state,
        });
        for (&slot, &buffer_id) in &self.bound_vs_cbs {
            self.recorder.push(GpuCommand::BindConstantBuffer {
                stage: ShaderStage::Vertex,
                slot,
                buffer_id,
            });
        }
        for (&slot, &buffer_id) in &self.bound_ps_cbs {
            self.recorder.push(GpuCommand::BindConstantBuffer {
                stage: ShaderStage::Fragment,
                slot,
                buffer_id,
            });
        }
        if let Some((id, slot, stride, offset)) = self.bound_vb {
            self.recorder.push(GpuCommand::BindVertexBuffer {
                id,
                slot,
                stride,
                offset,
            });
        }
        if let Some((id, offset, is_u32)) = self.bound_ib {
            self.recorder
                .push(GpuCommand::BindIndexBuffer { id, offset, is_u32 });
        }
        self.recorder.push(GpuCommand::BeginRenderPass {
            surface_id: self.surface_id,
            clear_rgba,
        });
        self.recorder
            .push(GpuCommand::BindPipeline { pipeline_key: pkey });
        self.recorder.push(GpuCommand::DrawIndexed {
            index_count,
            instance_count: 1,
        });
        self.recorder.push(GpuCommand::EndRenderPass);
    }

    pub fn present(&mut self) -> Result<(), GpuError> {
        self.recorder.push(GpuCommand::Present {
            surface_id: self.surface_id,
        });
        let cmds = self.recorder.take_commands();
        self.last_vk_stream = export_vk_command_stream(&cmds);
        self.device.submit(&cmds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chimera_shader::{
        D3D_NAME_POSITION, D3D_OP_DCL_CONSTANT_BUFFER, D3D_OP_DCL_GLOBAL_FLAGS, D3D_OP_DCL_INPUT,
        D3D_OP_DCL_INPUT_PS, D3D_OP_DCL_OUTPUT, D3D_OP_DCL_OUTPUT_SIV, D3D_OP_DCL_TEMPS,
        D3D_OP_DP4, D3D_OP_MAD, D3D_OP_MAX, D3D_OP_MIN, D3D_OP_MOV, D3D_OP_MUL, D3D_OP_RET,
        SPIRV_MAGIC, SPIRV_VERSION_1_3,
    };

    fn op_tok(op: u32, len: u32, extra: u32) -> u32 {
        (len << 24) | extra | (op & 0x7FF)
    }

    fn op_mask(op_type: u32, mask: u32, dim: u32) -> u32 {
        2u32 | (mask << 4) | (op_type << 12) | (dim << 20)
    }

    fn op_swz(op_type: u32, swz: [u32; 4], dim: u32) -> u32 {
        let s = swz[0] | (swz[1] << 2) | (swz[2] << 4) | (swz[3] << 6);
        2u32 | (1u32 << 2) | (s << 4) | (op_type << 12) | (dim << 20)
    }

    fn build_sig(elems: &[(&str, u32, u32, u32, u32, u8)]) -> Vec<u8> {
        let mut names = Vec::new();
        let mut offs = Vec::new();
        let base = 8 + elems.len() * 24;
        for &(name, ..) in elems {
            offs.push((base + names.len()) as u32);
            names.extend_from_slice(name.as_bytes());
            names.push(0);
        }
        while (base + names.len()) % 4 != 0 {
            names.push(0);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&(elems.len() as u32).to_le_bytes());
        out.extend_from_slice(&8u32.to_le_bytes());
        for (i, &(_, sidx, sv, cty, reg, mask)) in elems.iter().enumerate() {
            out.extend_from_slice(&offs[i].to_le_bytes());
            out.extend_from_slice(&sidx.to_le_bytes());
            out.extend_from_slice(&sv.to_le_bytes());
            out.extend_from_slice(&cty.to_le_bytes());
            out.extend_from_slice(&reg.to_le_bytes());
            out.push(mask);
            out.push(mask);
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        out.extend_from_slice(&names);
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

    fn build_shex(ptype: u16, body: &[u32]) -> Vec<u8> {
        let mut words = Vec::with_capacity(2 + body.len());
        words.push(((ptype as u32) << 16) | 0x0050);
        words.push((2 + body.len()) as u32);
        words.extend_from_slice(body);
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn make_tri_vs_dxbc() -> Vec<u8> {
        let mut body = vec![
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
            2,
        ];
        for row in 0..4u32 {
            body.extend_from_slice(&[
                op_tok(D3D_OP_DP4, 8, 0),
                op_mask(0, 1 << row, 1),
                0,
                op_swz(1, [0, 1, 2, 3], 1),
                0,
                op_swz(8, [0, 1, 2, 3], 2),
                0,
                row,
            ]);
        }
        body.extend_from_slice(&[
            op_tok(D3D_OP_MOV, 5, 0),
            op_mask(2, 0xF, 1),
            0,
            op_swz(0, [0, 1, 2, 3], 1),
            0,
            op_tok(D3D_OP_MUL, 8, 0),
            op_mask(0, 0xF, 1),
            1,
            op_swz(1, [0, 1, 2, 3], 1),
            1,
            op_swz(8, [0, 1, 2, 3], 2),
            0,
            4,
            op_tok(D3D_OP_MOV, 5, 0),
            op_mask(2, 0xF, 1),
            1,
            op_swz(0, [0, 1, 2, 3], 1),
            1,
            op_tok(D3D_OP_RET, 1, 0),
        ]);
        let isgn = build_sig(&[("POSITION", 0, 0, 3, 0, 0xF), ("COLOR", 0, 0, 3, 1, 0xF)]);
        let osgn = build_sig(&[
            ("SV_Position", 0, D3D_NAME_POSITION, 3, 0, 0xF),
            ("COLOR", 0, 0, 3, 1, 0xF),
        ]);
        wrap_dxbc(&[
            (b"ISGN", isgn),
            (b"OSGN", osgn),
            (b"SHEX", build_shex(1, &body)),
        ])
    }

    fn make_tri_ps_dxbc() -> Vec<u8> {
        let body = vec![
            op_tok(D3D_OP_DCL_GLOBAL_FLAGS, 1, 1 << 11),
            op_tok(D3D_OP_DCL_CONSTANT_BUFFER, 4, 0),
            op_mask(8, 0xF, 2),
            0,
            6,
            op_tok(D3D_OP_DCL_INPUT_PS, 3, 2 << 11),
            op_mask(1, 0xF, 1),
            1,
            op_tok(D3D_OP_DCL_OUTPUT, 3, 0),
            op_mask(2, 0xF, 1),
            0,
            op_tok(D3D_OP_DCL_TEMPS, 2, 0),
            1,
            op_tok(D3D_OP_MAD, 11, 0),
            op_mask(0, 0xF, 1),
            0,
            op_swz(1, [0, 1, 2, 3], 1),
            1,
            op_swz(8, [0, 0, 0, 0], 2),
            0,
            5,
            op_swz(8, [1, 1, 1, 1], 2),
            0,
            5,
            op_tok(D3D_OP_MAX, 8, 0),
            op_mask(0, 0xF, 1),
            0,
            op_swz(0, [0, 1, 2, 3], 1),
            0,
            op_swz(8, [2, 2, 2, 2], 2),
            0,
            5,
            op_tok(D3D_OP_MIN, 8, 0),
            op_mask(0, 0xF, 1),
            0,
            op_swz(0, [0, 1, 2, 3], 1),
            0,
            op_swz(8, [3, 3, 3, 3], 2),
            0,
            5,
            op_tok(D3D_OP_MOV, 5, 0),
            op_mask(2, 0x7, 1),
            0,
            op_swz(0, [0, 1, 2, 3], 1),
            0,
            op_tok(D3D_OP_MOV, 8, 0),
            op_mask(2, 0x8, 1),
            0,
            2u32 | (4 << 12),
            1.0f32.to_bits(),
            1.0f32.to_bits(),
            1.0f32.to_bits(),
            1.0f32.to_bits(),
            op_tok(D3D_OP_RET, 1, 0),
        ];
        let isgn = build_sig(&[("COLOR", 0, 0, 3, 1, 0xF)]);
        let osgn = build_sig(&[("SV_Target", 0, 0, 3, 0, 0xF)]);
        wrap_dxbc(&[
            (b"ISGN", isgn),
            (b"OSGN", osgn),
            (b"SHEX", build_shex(0, &body)),
        ])
    }

    #[test]
    fn d3d11_shim_validates_isgn_translates_dxbc_and_exports_vk_stream() {
        let mut ctx = D3D11ShimContext::create_device_and_swapchain(GpuApiBackend::Vulkan11, 1);
        let vb = ctx.create_buffer(&[0u8; 96]);
        let ib = ctx.create_buffer(&[0u8; 6]);
        let cb = ctx.create_buffer(&[0u8; 96]);
        let vs = ctx
            .create_shader_from_dxbc(&make_tri_vs_dxbc())
            .expect("vs");
        let ps = ctx
            .create_shader_from_dxbc(&make_tri_ps_dxbc())
            .expect("ps");

        let vs_info = ctx.shader_info(vs).unwrap();
        assert_eq!(vs_info.stage, ShaderStage::Vertex);
        assert_eq!(vs_info.input_signature.len(), 2);
        assert_eq!(vs_info.constant_buffers[0].vec4_count, 6);
        assert_eq!(vs_info.spirv.words[0], SPIRV_MAGIC);
        assert_eq!(vs_info.spirv.words[1], SPIRV_VERSION_1_3);

        // Missing COLOR must fail layout validation against ISGN.
        let bad_layout = InputLayoutDesc {
            attributes: vec![VertexAttribute {
                semantic_name: "POSITION".into(),
                semantic_index: 0,
                format: VertexFormat::R32G32B32A32Float,
                slot: 0,
                byte_offset: 0,
            }],
        };
        assert!(matches!(
            ctx.create_input_layout(bad_layout, vs),
            Err(GpuError::InputLayoutMismatch { .. })
        ));

        let good_layout = InputLayoutDesc {
            attributes: vec![
                VertexAttribute {
                    semantic_name: "POSITION".into(),
                    semantic_index: 0,
                    format: VertexFormat::R32G32B32A32Float,
                    slot: 0,
                    byte_offset: 0,
                },
                VertexAttribute {
                    semantic_name: "COLOR".into(),
                    semantic_index: 0,
                    format: VertexFormat::R32G32B32A32Float,
                    slot: 0,
                    byte_offset: 16,
                },
            ],
        };
        let layout_id = ctx.create_input_layout(good_layout, vs).expect("layout");
        ctx.ia_set_input_layout(layout_id).unwrap();
        ctx.ia_set_vertex_buffer(0, vb, 32, 0);
        ctx.ia_set_index_buffer(ib, 0, false);
        ctx.vs_set_shader(vs);
        ctx.ps_set_shader(ps);
        ctx.vs_set_constant_buffer(0, cb);
        ctx.ps_set_constant_buffer(0, cb);
        ctx.om_set_blend_state(BlendDesc {
            blend_enable: false,
            write_mask: 0x0F,
        });
        ctx.rs_set_state(RasterizerDesc::default());
        ctx.clear_and_draw_indexed([13, 20, 38, 255], 3);
        ctx.present().expect("present");

        assert_eq!(ctx.device.draw_calls, 1);
        assert_eq!(ctx.device.presents, 1);
        assert_eq!(ctx.device.pipelines_created, 1);
        assert_eq!(ctx.device.pipelines.misses, 2);
        assert_eq!(ctx.device.bound_cbs.get(&(0, 0)), Some(&cb));
        assert_eq!(ctx.device.bound_cbs.get(&(1, 0)), Some(&cb));
        assert_eq!(&ctx.last_vk_stream[0..4], CHIMERA_VK_CMD_MAGIC);
    }
}
