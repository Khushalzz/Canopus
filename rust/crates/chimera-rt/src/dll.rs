//! Dynamic PE DLL module registry and export resolver (`LoadLibraryA`, `GetProcAddress`, `FreeLibrary`).

use chimera_abi::thunk::ThunkRegistry;
use chimera_abi::{WIN32_DYNAMIC_STUB_BASE, WIN32_DYNAMIC_STUB_END};
use std::collections::BTreeMap;
use thiserror::Error;

/// Opaque Win32 `HMODULE` handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModuleHandle(pub u64);

#[derive(Debug, Error)]
pub enum DllError {
    #[error("DLL module not found: {0}")]
    ModuleNotFound(String),
    #[error("invalid module handle 0x{0:x}")]
    InvalidHandle(u64),
    #[error("symbol {symbol} not exported by {dll}")]
    SymbolNotFound { dll: String, symbol: String },
    #[error("Win32 dynamic stub range exhausted")]
    StubRangeExhausted,
}

struct LoadedModule {
    name_lower: String,
    exports: BTreeMap<String, u64>,
    ref_count: usize,
    builtin: bool,
}

/// Manages built-in Win32 shim DLLs and dynamically registered guest PE DLLs.
pub struct DllLoader {
    thunks: ThunkRegistry,
    next_handle: u64,
    next_stub_va: u64,
    by_name: BTreeMap<String, ModuleHandle>,
    modules: BTreeMap<ModuleHandle, LoadedModule>,
}

impl Default for DllLoader {
    fn default() -> Self {
        Self::new()
    }
}

impl DllLoader {
    pub fn new() -> Self {
        Self {
            thunks: ThunkRegistry::with_defaults(),
            next_handle: 0x0000_7FF0_0000_0000,
            next_stub_va: WIN32_DYNAMIC_STUB_BASE,
            by_name: BTreeMap::new(),
            modules: BTreeMap::new(),
        }
    }

    fn normalize_dll(name: &str) -> String {
        let lower = name.trim().to_ascii_lowercase();
        if lower.ends_with(".dll") {
            lower
        } else {
            format!("{lower}.dll")
        }
    }

    /// Register a guest-provided DLL with its exported symbol table (e.g., from a parsed PE32+ `.dll`).
    pub fn register_guest_dll(
        &mut self,
        dll_name: &str,
        exports: BTreeMap<String, u64>,
    ) -> ModuleHandle {
        let norm = Self::normalize_dll(dll_name);
        if let Some(&h) = self.by_name.get(&norm) {
            if let Some(m) = self.modules.get_mut(&h) {
                m.exports.extend(exports);
                m.ref_count += 1;
            }
            return h;
        }
        let h = ModuleHandle(self.next_handle);
        self.next_handle += 0x0010_0000;
        self.by_name.insert(norm.clone(), h);
        self.modules.insert(
            h,
            LoadedModule {
                name_lower: norm,
                exports,
                ref_count: 1,
                builtin: false,
            },
        );
        h
    }

    /// `LoadLibraryA` equivalent (case-insensitive, supports built-in Win32 shim DLLs and guest DLLs).
    pub fn load_library(&mut self, dll_name: &str) -> Result<ModuleHandle, DllError> {
        let norm = Self::normalize_dll(dll_name);
        if let Some(&h) = self.by_name.get(&norm) {
            if let Some(m) = self.modules.get_mut(&h) {
                m.ref_count += 1;
            }
            return Ok(h);
        }
        let known_builtin = matches!(
            norm.as_str(),
            "kernel32.dll"
                | "ucrtbase.dll"
                | "msvcrt.dll"
                | "user32.dll"
                | "gdi32.dll"
                | "winmm.dll"
                | "d3d11.dll"
        );
        if !known_builtin {
            return Err(DllError::ModuleNotFound(dll_name.to_string()));
        }
        let h = ModuleHandle(self.next_handle);
        self.next_handle += 0x0010_0000;
        self.by_name.insert(norm.clone(), h);
        self.modules.insert(
            h,
            LoadedModule {
                name_lower: norm,
                exports: BTreeMap::new(),
                ref_count: 1,
                builtin: true,
            },
        );
        Ok(h)
    }

    /// `GetProcAddress` equivalent: returns guest VA or synthetic shim stub VA.
    pub fn get_proc_address(
        &mut self,
        handle: ModuleHandle,
        symbol: &str,
    ) -> Result<u64, DllError> {
        let m = self
            .modules
            .get_mut(&handle)
            .ok_or(DllError::InvalidHandle(handle.0))?;
        if let Some(&va) = m.exports.get(symbol) {
            return Ok(va);
        }
        if m.builtin && self.thunks.resolve(&m.name_lower, symbol).is_ok() {
            if self.next_stub_va >= WIN32_DYNAMIC_STUB_END {
                return Err(DllError::StubRangeExhausted);
            }
            let va = self.next_stub_va;
            self.next_stub_va += 0x10;
            m.exports.insert(symbol.to_string(), va);
            return Ok(va);
        }
        Err(DllError::SymbolNotFound {
            dll: m.name_lower.clone(),
            symbol: symbol.to_string(),
        })
    }

    /// `FreeLibrary` equivalent.
    pub fn free_library(&mut self, handle: ModuleHandle) -> Result<(), DllError> {
        let remove_name = {
            let m = self
                .modules
                .get_mut(&handle)
                .ok_or(DllError::InvalidHandle(handle.0))?;
            m.ref_count = m.ref_count.saturating_sub(1);
            if m.ref_count == 0 {
                Some(m.name_lower.clone())
            } else {
                None
            }
        };
        if let Some(name) = remove_name {
            self.modules.remove(&handle);
            self.by_name.remove(&name);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_stub_range_exhaustion_fails_closed() {
        let mut loader = DllLoader::new();
        let handle = loader.load_library("kernel32").unwrap();
        loader.next_stub_va = WIN32_DYNAMIC_STUB_END;
        assert!(matches!(
            loader.get_proc_address(handle, "ExitProcess"),
            Err(DllError::StubRangeExhausted)
        ));
    }
}
