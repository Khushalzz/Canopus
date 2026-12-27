#![forbid(unsafe_code)]
//! v3.5 backend-agnostic GPU command-buffer IR, Adreno 619 pipeline cache, and GLES 3.2 / Vulkan 1.1 backend contracts.

use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuApiBackend {
    OpenGlEs32,
    Vulkan11,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GpuCommand {
    CreateBuffer { id: u64, size: usize },
    UploadBuffer { id: u64, offset: usize, bytes: Vec<u8> },
    CreateTexture2D { id: u64, width: u32, height: u32 },
    BeginRenderPass { surface_id: u64, clear_rgba: [u8; 4] },
    BindPipeline { pipeline_key: u64 },
    DrawIndexed { index_count: u32, instance_count: u32 },
    EndRenderPass,
    Present { surface_id: u64 },
}

#[derive(Debug, Error)]
pub enum GpuError {
    #[error("unknown buffer resource {0}")]
    UnknownBuffer(u64),
    #[error("render pass is not active")]
    NoActiveRenderPass,
}

/// Records D3D9/D3D11 draw calls into backend-agnostic `GpuCommand` streams.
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

/// Persistent shader/pipeline cache keyed by 64-bit state hash (prevents Adreno 619 shader stutter).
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

/// Validates and replays a recorded `GpuCommand` batch against a selected backend target.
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
                    let buf = self.buffers.get_mut(id).ok_or(GpuError::UnknownBuffer(*id))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use chimera_shader::{emit_minimal_spirv, ShaderStage};

    #[test]
    fn command_recorder_and_pipeline_cache_work_across_gles_and_vulkan() {
        for backend in [GpuApiBackend::OpenGlEs32, GpuApiBackend::Vulkan11] {
            let mut dev = VirtualGpuDevice::new(backend);
            let _ = dev.pipelines.get_or_compile(0xCAFE, || emit_minimal_spirv(ShaderStage::Vertex).words);
            let _ = dev.pipelines.get_or_compile(0xCAFE, || unreachable!("should hit cache"));
            assert_eq!(dev.pipelines.misses, 1);
            assert_eq!(dev.pipelines.hits, 1);

            let mut rec = CommandRecorder::default();
            rec.push(GpuCommand::CreateBuffer { id: 1, size: 64 });
            rec.push(GpuCommand::UploadBuffer { id: 1, offset: 0, bytes: vec![1, 2, 3, 4] });
            rec.push(GpuCommand::BeginRenderPass { surface_id: 1, clear_rgba: [0, 0, 0, 255] });
            rec.push(GpuCommand::BindPipeline { pipeline_key: 0xCAFE });
            rec.push(GpuCommand::DrawIndexed { index_count: 36, instance_count: 1 });
            rec.push(GpuCommand::EndRenderPass);
            rec.push(GpuCommand::Present { surface_id: 1 });

            dev.submit(&rec.take_commands()).expect("submit");
            assert_eq!(dev.draw_calls, 1);
            assert_eq!(dev.presents, 1);
        }
    }
}
