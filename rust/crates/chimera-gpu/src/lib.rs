#![forbid(unsafe_code)]
//! v3.5 backend-agnostic GPU command-buffer IR, Adreno 619 pipeline cache, and D3D11 COM-style shims.

use chimera_abi::media::{MediaError, ShaderSourceKind, ShaderTranslator};
use chimera_shader::DxbcToSpirvTranslator;
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuApiBackend {
    OpenGlEs32,
    Vulkan11,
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
    pub pipelines: PipelineCache,
}

impl VirtualGpuDevice {
    pub fn new(backend: GpuApiBackend) -> Self {
        Self {
            backend,
            buffers: BTreeMap::new(),
            draw_calls: 0,
            presents: 0,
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

/// D3D11 COM-style shim (`ID3D11Device` + `ID3D11DeviceContext` + `IDXGISwapChain`)
/// lowering Direct3D 11 API calls into `chimera-gpu` commands and SPIR-V shaders.
pub struct D3D11ShimContext {
    pub device: VirtualGpuDevice,
    recorder: CommandRecorder,
    translator: DxbcToSpirvTranslator,
    next_res_id: u64,
    bound_vs: Option<u64>,
    bound_ps: Option<u64>,
    surface_id: u64,
}

impl D3D11ShimContext {
    pub fn create_device_and_swapchain(backend: GpuApiBackend, surface_id: u64) -> Self {
        Self {
            device: VirtualGpuDevice::new(backend),
            recorder: CommandRecorder::default(),
            translator: DxbcToSpirvTranslator,
            next_res_id: 1,
            bound_vs: None,
            bound_ps: None,
            surface_id,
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
        let spv = self.translator.translate(ShaderSourceKind::Dxbc, dxbc)?;
        let id = self.next_res_id;
        self.next_res_id += 1;
        let _ = self.device.pipelines.get_or_compile(id, || spv.words);
        Ok(id)
    }

    pub fn vs_set_shader(&mut self, shader_id: u64) {
        self.bound_vs = Some(shader_id);
    }

    pub fn ps_set_shader(&mut self, shader_id: u64) {
        self.bound_ps = Some(shader_id);
    }

    pub fn clear_and_draw_indexed(&mut self, clear_rgba: [u8; 4], index_count: u32) {
        let pkey = (self.bound_vs.unwrap_or(0) << 32) ^ self.bound_ps.unwrap_or(0);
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
        self.device.submit(&cmds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chimera_shader::{D3D_OP_ADD, D3D_OP_RET};

    fn make_dxbc(ptype: u16) -> Vec<u8> {
        let ver = ((ptype as u32) << 16) | 0x0050;
        let ops = [
            ver,
            4u32,
            (1u32 << 24) | D3D_OP_ADD,
            (1u32 << 24) | D3D_OP_RET,
        ];
        let mut shex = Vec::new();
        for w in ops {
            shex.extend_from_slice(&w.to_le_bytes());
        }
        let mut buf = Vec::new();
        buf.extend_from_slice(b"DXBC");
        buf.extend_from_slice(&[0u8; 16]);
        buf.extend_from_slice(&1u32.to_le_bytes());
        let pos = buf.len();
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&36u32.to_le_bytes());
        buf.extend_from_slice(b"SHEX");
        buf.extend_from_slice(&(shex.len() as u32).to_le_bytes());
        buf.extend_from_slice(&shex);
        let len = buf.len() as u32;
        buf[pos..pos + 4].copy_from_slice(&len.to_le_bytes());
        buf
    }

    #[test]
    fn d3d11_shim_context_translates_dxbc_and_submits_frame() {
        let mut ctx = D3D11ShimContext::create_device_and_swapchain(GpuApiBackend::Vulkan11, 1);
        let _vb = ctx.create_buffer(&[0u8; 48]);
        let vs = ctx.create_shader_from_dxbc(&make_dxbc(1)).expect("vs");
        let ps = ctx.create_shader_from_dxbc(&make_dxbc(0)).expect("ps");
        ctx.vs_set_shader(vs);
        ctx.ps_set_shader(ps);
        ctx.clear_and_draw_indexed([16, 32, 64, 255], 36);
        ctx.present().expect("present");
        assert_eq!(ctx.device.draw_calls, 1);
        assert_eq!(ctx.device.presents, 1);
        assert_eq!(ctx.device.pipelines.misses, 2);
    }
}
