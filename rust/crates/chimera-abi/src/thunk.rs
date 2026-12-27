//! PE Import Table DLL thunk registry (Win64 -> ARM64 AAPCS64).
//!
//! Instead of lifting Microsoft OS DLL machine code, Chimera intercepts calls at
//! the PE Import Address Table (IAT) and dispatches them to native ARM64 Rust/C
//! implementations. Unknown imports fail closed.

use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ThunkTier {
    /// v2.0 console/process basics (kernel32 stdio, heap, exit).
    V20Console,
    /// v2.5 threading, CRT, files, and NT primitives.
    V25Runtime,
    /// v3.0 windowing, DirectX/Vulkan, audio, and input.
    V30Media,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ThunkId(pub u32);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThunkSpec {
    pub id: ThunkId,
    pub dll: String,
    pub symbol: String,
    pub arg_count: u8,
    pub tier: ThunkTier,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ThunkError {
    #[error("unregistered Win32 import: {dll}!{symbol}")]
    Unregistered { dll: String, symbol: String },
    #[error("duplicate Win32 import registration: {dll}!{symbol}")]
    Duplicate { dll: String, symbol: String },
}

#[derive(Debug, Default)]
pub struct ThunkRegistry {
    by_name: BTreeMap<(String, String), ThunkSpec>,
    next_id: u32,
}

impl ThunkRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Build the default Chimera v2.0/v2.5/v3.0 baseline import table.
    pub fn with_defaults() -> Self {
        let mut reg = Self::new();
        let entries: &[(&str, &str, u8, ThunkTier)] = &[
            // v2.0 console foundation
            ("kernel32.dll", "ExitProcess", 1, ThunkTier::V20Console),
            ("kernel32.dll", "GetStdHandle", 1, ThunkTier::V20Console),
            ("kernel32.dll", "ReadFile", 5, ThunkTier::V20Console),
            ("kernel32.dll", "WriteFile", 5, ThunkTier::V20Console),
            ("kernel32.dll", "GetCommandLineA", 0, ThunkTier::V20Console),
            ("kernel32.dll", "GetCommandLineW", 0, ThunkTier::V20Console),
            ("kernel32.dll", "GetProcessHeap", 0, ThunkTier::V20Console),
            ("kernel32.dll", "HeapAlloc", 3, ThunkTier::V20Console),
            ("kernel32.dll", "HeapFree", 3, ThunkTier::V20Console),
            ("kernel32.dll", "CreateFileA", 7, ThunkTier::V20Console),
            ("kernel32.dll", "CloseHandle", 1, ThunkTier::V20Console),
            // v2.5 runtime & threading
            ("kernel32.dll", "CreateThread", 6, ThunkTier::V25Runtime),
            (
                "kernel32.dll",
                "WaitForSingleObject",
                2,
                ThunkTier::V25Runtime,
            ),
            (
                "kernel32.dll",
                "InitializeCriticalSection",
                1,
                ThunkTier::V25Runtime,
            ),
            (
                "kernel32.dll",
                "EnterCriticalSection",
                1,
                ThunkTier::V25Runtime,
            ),
            (
                "kernel32.dll",
                "LeaveCriticalSection",
                1,
                ThunkTier::V25Runtime,
            ),
            ("ntdll.dll", "RtlCaptureContext", 1, ThunkTier::V25Runtime),
            // v3.0 graphics, windowing, audio
            ("user32.dll", "CreateWindowExW", 12, ThunkTier::V30Media),
            ("dxgi.dll", "CreateDXGIFactory1", 2, ThunkTier::V30Media),
            (
                "d3d11.dll",
                "D3D11CreateDeviceAndSwapChain",
                12,
                ThunkTier::V30Media,
            ),
            ("xaudio2_9.dll", "XAudio2Create", 3, ThunkTier::V30Media),
        ];
        for &(dll, sym, args, tier) in entries {
            reg.register(dll, sym, args, tier)
                .expect("default thunk entries must be unique");
        }
        reg
    }

    pub fn register(
        &mut self,
        dll: &str,
        symbol: &str,
        arg_count: u8,
        tier: ThunkTier,
    ) -> Result<ThunkId, ThunkError> {
        let key = (dll.to_ascii_lowercase(), symbol.to_string());
        if self.by_name.contains_key(&key) {
            return Err(ThunkError::Duplicate {
                dll: key.0,
                symbol: key.1,
            });
        }
        self.next_id += 1;
        let id = ThunkId(self.next_id);
        self.by_name.insert(
            key.clone(),
            ThunkSpec {
                id,
                dll: key.0,
                symbol: key.1,
                arg_count,
                tier,
            },
        );
        Ok(id)
    }

    pub fn resolve(&self, dll: &str, symbol: &str) -> Result<&ThunkSpec, ThunkError> {
        let key = (dll.to_ascii_lowercase(), symbol.to_string());
        self.by_name.get(&key).ok_or(ThunkError::Unregistered {
            dll: key.0,
            symbol: key.1,
        })
    }

    pub fn count_by_tier(&self, tier: ThunkTier) -> usize {
        self.by_name.values().filter(|s| s.tier == tier).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_case_insensitive_dll_and_fails_closed_on_unknown() {
        let reg = ThunkRegistry::with_defaults();
        let spec = reg.resolve("KERNEL32.DLL", "WriteFile").unwrap();
        assert_eq!(spec.arg_count, 5);
        assert_eq!(spec.tier, ThunkTier::V20Console);
        assert!(matches!(
            reg.resolve("kernel32.dll", "NonExistentWin32Api"),
            Err(ThunkError::Unregistered { .. })
        ));
        assert!(reg.count_by_tier(ThunkTier::V25Runtime) >= 5);
        assert!(reg.count_by_tier(ThunkTier::V30Media) >= 4);
    }
}
