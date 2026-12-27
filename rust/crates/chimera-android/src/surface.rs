//! RGBA8888 framebuffer surface implementing `chimera_abi::media::SurfaceBridge` (`BitBlt` / `StretchDIBits` -> `ANativeWindow`).

use chimera_abi::media::{MediaError, SurfaceBridge, SurfaceDescriptor};
use std::collections::BTreeMap;

struct SurfaceState {
    desc: SurfaceDescriptor,
    rgba: Vec<u8>,
    present_count: u64,
    last_frame_fnv1a: u32,
}

fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    for &b in bytes {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Software-backed RGBA8888 surface bridge (mirrors `ANativeWindow_Buffer` layout for host tests and Android blits).
#[derive(Default)]
pub struct SoftwareSurfaceBridge {
    next_id: u64,
    surfaces: BTreeMap<u64, SurfaceState>,
}

impl SoftwareSurfaceBridge {
    /// Blit an RGBA8888 pixel buffer onto a surface (backs Win32 `BitBlt` / `StretchDIBits`).
    pub fn blit_rgba(&mut self, surface_id: u64, rgba: &[u8]) -> Result<(), MediaError> {
        let surf = self
            .surfaces
            .get_mut(&surface_id)
            .ok_or(MediaError::InvalidSurface {
                width: 0,
                height: 0,
            })?;
        let expected = (surf.desc.width as usize) * (surf.desc.height as usize) * 4;
        if rgba.len() != expected {
            return Err(MediaError::InvalidSurface {
                width: surf.desc.width,
                height: surf.desc.height,
            });
        }
        surf.rgba.copy_from_slice(rgba);
        Ok(())
    }

    pub fn last_frame_hash(&self, surface_id: u64) -> Option<u32> {
        self.surfaces.get(&surface_id).map(|s| s.last_frame_fnv1a)
    }

    pub fn present_count(&self, surface_id: u64) -> Option<u64> {
        self.surfaces.get(&surface_id).map(|s| s.present_count)
    }
}

impl SurfaceBridge for SoftwareSurfaceBridge {
    fn create_surface(&mut self, desc: SurfaceDescriptor) -> Result<u64, MediaError> {
        if desc.width == 0 || desc.height == 0 || desc.width > 8192 || desc.height > 8192 {
            return Err(MediaError::InvalidSurface {
                width: desc.width,
                height: desc.height,
            });
        }
        self.next_id += 1;
        let id = self.next_id;
        let len = (desc.width as usize) * (desc.height as usize) * 4;
        self.surfaces.insert(
            id,
            SurfaceState {
                desc,
                rgba: vec![0u8; len],
                present_count: 0,
                last_frame_fnv1a: 0,
            },
        );
        Ok(id)
    }

    fn present(&mut self, surface_id: u64) -> Result<(), MediaError> {
        let surf = self
            .surfaces
            .get_mut(&surface_id)
            .ok_or(MediaError::InvalidSurface {
                width: 0,
                height: 0,
            })?;
        surf.last_frame_fnv1a = fnv1a_32(&surf.rgba);
        surf.present_count += 1;
        Ok(())
    }
}
