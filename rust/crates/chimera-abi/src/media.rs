//! v3.0 Android media contracts: Surface/Vulkan, Shader translation (DXBC/DXIL -> SPIR-V),
//! AAudio sink, and touch/gamepad -> Win32 input events.
//!
//! These trait boundaries decouple the CPU translator from GPU/audio backends so
//! native ARM64 libraries (DXVK, vkd3d-proton, SPIRV-Cross, AAudio) can plug in
//! behind the thunk bridge without changing the IR or codegen.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MediaError {
    #[error("unsupported shader bytecode format")]
    UnsupportedShader,
    #[error("invalid surface dimensions: {width}x{height}")]
    InvalidSurface { width: u32, height: u32 },
    #[error("audio backend unavailable: {0}")]
    AudioUnavailable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShaderSourceKind {
    Dxbc,
    Dxil,
    Glsl,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpirvModule {
    pub words: Vec<u32>,
}

pub trait ShaderTranslator {
    fn translate(&self, kind: ShaderSourceKind, bytecode: &[u8])
        -> Result<SpirvModule, MediaError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceDescriptor {
    pub width: u32,
    pub height: u32,
    pub dpi: u32,
}

pub trait SurfaceBridge {
    fn create_surface(&mut self, desc: SurfaceDescriptor) -> Result<u64, MediaError>;
    fn present(&mut self, surface_id: u64) -> Result<(), MediaError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioFormat {
    pub sample_rate_hz: u32,
    pub channels: u16,
    pub bits_per_sample: u16,
}

pub trait AudioSink {
    fn open(&mut self, format: AudioFormat) -> Result<u64, MediaError>;
    fn write_pcm(&mut self, stream_id: u64, pcm_bytes: &[u8]) -> Result<usize, MediaError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputEvent {
    Key { vk_code: u16, pressed: bool },
    Pointer { x: i32, y: i32, button_mask: u8 },
    GamepadButton { index: u8, mask: u16 },
}

/// Deterministic null/headless surface bridge for CI and console tests.
#[derive(Debug, Default)]
pub struct NullSurfaceBridge {
    next_id: u64,
    pub presents: u64,
}

impl SurfaceBridge for NullSurfaceBridge {
    fn create_surface(&mut self, desc: SurfaceDescriptor) -> Result<u64, MediaError> {
        if desc.width == 0 || desc.height == 0 {
            return Err(MediaError::InvalidSurface {
                width: desc.width,
                height: desc.height,
            });
        }
        self.next_id += 1;
        Ok(self.next_id)
    }

    fn present(&mut self, _surface_id: u64) -> Result<(), MediaError> {
        self.presents += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_surface_bridge_validates_dimensions_and_tracks_presents() {
        let mut bridge = NullSurfaceBridge::default();
        assert!(bridge
            .create_surface(SurfaceDescriptor {
                width: 0,
                height: 720,
                dpi: 320
            })
            .is_err());
        let id = bridge
            .create_surface(SurfaceDescriptor {
                width: 1280,
                height: 720,
                dpi: 320,
            })
            .unwrap();
        bridge.present(id).unwrap();
        assert_eq!(bridge.presents, 1);
    }
}
