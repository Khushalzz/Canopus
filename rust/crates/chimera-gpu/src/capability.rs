//! SPECTRA: Runtime Vulkan & Audio capability probing and backend routing.
//!
//! Enforces real hardware capability floors (e.g. Moto g51 5G Adreno 619 Vulkan 1.1.128 ->
//! DXVK Native 1.10.3 over SDL2, never DXVK 2.x/3.x or VKD3D-Proton which require Vulkan 1.3+)
//! and routes XAudio2 workloads through FAudio (zlib, SDL2 backend, zero Vulkan dependency).

use std::collections::BTreeSet;
use thiserror::Error;

/// Target DirectX / graphics API requested by the guest application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestGraphicsApi {
    Sdl2SoftwareOrGles,
    Direct3D9,
    Direct3D11,
    Direct3D12,
    OpenGl,
}

/// Selected host graphics translation backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostGraphicsBackend {
    /// SDL2 / OpenGL ES 3.2 direct path (no Vulkan required).
    Sdl2Gles32,
    /// DXVK Native v1.10.3 (`DXVK_WSI_DRIVER=SDL2`), Vulkan 1.1 compatible (Adreno 619 floor).
    DxvkNative110,
    /// DXVK 2.x/3.x (requires Vulkan 1.3 + dynamic rendering + extended dynamic state).
    DxvkModern,
    /// Dynamically linked VKD3D-Proton (LGPL-2.1-or-later, requires Vulkan 1.3+).
    Vkd3dProtonDynamic,
    /// Native OpenGL / Zink pass-through.
    OpenGlHost,
}

/// Selected host audio backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostAudioBackend {
    /// FAudio (zlib, XAudio2 implementation over SDL2, zero Vulkan dependency).
    FAudioSdl2,
    /// SDL2_mixer / AAudio PCM ring buffer.
    Sdl2Mixer,
    /// Headless deterministic null sink (CI / non-interactive).
    NullAudio,
}

/// Runtime-probed host Vulkan capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulkanProbe {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub device_name: String,
    pub extensions: BTreeSet<String>,
    pub has_sdl2_audio: bool,
}

impl VulkanProbe {
    pub fn at_least(&self, major: u32, minor: u32) -> bool {
        (self.major, self.minor) >= (major, minor)
    }

    pub fn has_ext(&self, ext: &str) -> bool {
        self.extensions.contains(ext)
    }

    /// Representative profile for Moto g51 5G (Qualcomm Adreno 619, Vulkan 1.1.128).
    pub fn moto_g51_adreno619() -> Self {
        Self {
            major: 1,
            minor: 1,
            patch: 128,
            device_name: "Adreno (TM) 619".into(),
            extensions: BTreeSet::from(["VK_KHR_swapchain".into()]),
            has_sdl2_audio: true,
        }
    }

    /// Representative profile for modern desktop Vulkan 1.3 GPU (e.g. RTX / RDNA2+ / Turnip).
    pub fn desktop_vulkan13() -> Self {
        Self {
            major: 1,
            minor: 3,
            patch: 275,
            device_name: "Desktop Vulkan 1.3 GPU".into(),
            extensions: BTreeSet::from([
                "VK_KHR_swapchain".into(),
                "VK_KHR_dynamic_rendering".into(),
                "VK_EXT_extended_dynamic_state".into(),
            ]),
            has_sdl2_audio: true,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CapabilityError {
    #[error("guest API {api:?} requires Vulkan {req_major}.{req_minor}+, but host '{device}' only exposes Vulkan {got_major}.{got_minor}")]
    VulkanVersionTooOld {
        api: GuestGraphicsApi,
        req_major: u32,
        req_minor: u32,
        got_major: u32,
        got_minor: u32,
        device: String,
    },
    #[error("guest API {api:?} requires missing Vulkan extension '{extension}' on '{device}'")]
    MissingExtension {
        api: GuestGraphicsApi,
        extension: &'static str,
        device: String,
    },
}

/// Select the optimal supported host graphics backend, failing closed when hardware
/// falls below the required Vulkan version or extension floor.
pub fn select_graphics_backend(
    api: GuestGraphicsApi,
    probe: &VulkanProbe,
) -> Result<HostGraphicsBackend, CapabilityError> {
    match api {
        GuestGraphicsApi::Sdl2SoftwareOrGles => Ok(HostGraphicsBackend::Sdl2Gles32),
        GuestGraphicsApi::OpenGl => Ok(HostGraphicsBackend::OpenGlHost),
        GuestGraphicsApi::Direct3D9 | GuestGraphicsApi::Direct3D11 => {
            if probe.at_least(1, 3)
                && probe.has_ext("VK_KHR_dynamic_rendering")
                && probe.has_ext("VK_EXT_extended_dynamic_state")
            {
                Ok(HostGraphicsBackend::DxvkModern)
            } else if probe.at_least(1, 1) {
                Ok(HostGraphicsBackend::DxvkNative110)
            } else {
                Err(CapabilityError::VulkanVersionTooOld {
                    api,
                    req_major: 1,
                    req_minor: 1,
                    got_major: probe.major,
                    got_minor: probe.minor,
                    device: probe.device_name.clone(),
                })
            }
        }
        GuestGraphicsApi::Direct3D12 => {
            if !probe.at_least(1, 3) {
                return Err(CapabilityError::VulkanVersionTooOld {
                    api,
                    req_major: 1,
                    req_minor: 3,
                    got_major: probe.major,
                    got_minor: probe.minor,
                    device: probe.device_name.clone(),
                });
            }
            if !probe.has_ext("VK_KHR_dynamic_rendering") {
                return Err(CapabilityError::MissingExtension {
                    api,
                    extension: "VK_KHR_dynamic_rendering",
                    device: probe.device_name.clone(),
                });
            }
            Ok(HostGraphicsBackend::Vkd3dProtonDynamic)
        }
    }
}

/// Select host audio backend (FAudio for XAudio2 workloads, SDL2_mixer otherwise, NullAudio headless).
pub fn select_audio_backend(needs_xaudio2: bool, probe: &VulkanProbe) -> HostAudioBackend {
    if !probe.has_sdl2_audio {
        HostAudioBackend::NullAudio
    } else if needs_xaudio2 {
        HostAudioBackend::FAudioSdl2
    } else {
        HostAudioBackend::Sdl2Mixer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moto_g51_adreno619_routes_d3d11_to_dxvk_native_110_and_rejects_d3d12() {
        let probe = VulkanProbe::moto_g51_adreno619();
        assert_eq!(
            select_graphics_backend(GuestGraphicsApi::Direct3D11, &probe),
            Ok(HostGraphicsBackend::DxvkNative110)
        );
        assert_eq!(
            select_graphics_backend(GuestGraphicsApi::Direct3D9, &probe),
            Ok(HostGraphicsBackend::DxvkNative110)
        );
        assert!(matches!(
            select_graphics_backend(GuestGraphicsApi::Direct3D12, &probe),
            Err(CapabilityError::VulkanVersionTooOld {
                req_major: 1,
                req_minor: 3,
                got_major: 1,
                got_minor: 1,
                ..
            })
        ));
        assert_eq!(
            select_audio_backend(true, &probe),
            HostAudioBackend::FAudioSdl2
        );
    }

    #[test]
    fn desktop_vulkan13_unlocks_dxvk_modern_and_vkd3d_proton() {
        let probe = VulkanProbe::desktop_vulkan13();
        assert_eq!(
            select_graphics_backend(GuestGraphicsApi::Direct3D11, &probe),
            Ok(HostGraphicsBackend::DxvkModern)
        );
        assert_eq!(
            select_graphics_backend(GuestGraphicsApi::Direct3D12, &probe),
            Ok(HostGraphicsBackend::Vkd3dProtonDynamic)
        );
    }
}
