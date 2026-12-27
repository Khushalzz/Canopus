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
            ("kernel32.dll", "HeapReAlloc", 4, ThunkTier::V20Console),
            ("kernel32.dll", "HeapFree", 3, ThunkTier::V20Console),
            ("kernel32.dll", "GetLastError", 0, ThunkTier::V20Console),
            ("kernel32.dll", "GetStartupInfoA", 1, ThunkTier::V20Console),
            (
                "kernel32.dll",
                "GetModuleFileNameA",
                3,
                ThunkTier::V20Console,
            ),
            ("kernel32.dll", "FormatMessageA", 7, ThunkTier::V20Console),
            (
                "kernel32.dll",
                "SetUnhandledExceptionFilter",
                1,
                ThunkTier::V25Runtime,
            ),
            (
                "kernel32.dll",
                "DeleteCriticalSection",
                1,
                ThunkTier::V25Runtime,
            ),
            ("kernel32.dll", "TlsGetValue", 1, ThunkTier::V25Runtime),
            ("kernel32.dll", "Sleep", 1, ThunkTier::V25Runtime),
            ("kernel32.dll", "VirtualProtect", 4, ThunkTier::V25Runtime),
            ("kernel32.dll", "VirtualQuery", 3, ThunkTier::V25Runtime),
            ("kernel32.dll", "LoadLibraryExA", 3, ThunkTier::V25Runtime),
            ("kernel32.dll", "FreeLibrary", 1, ThunkTier::V25Runtime),
            ("kernel32.dll", "GetProcAddress", 2, ThunkTier::V25Runtime),
            ("kernel32.dll", "IsDBCSLeadByteEx", 2, ThunkTier::V25Runtime),
            (
                "kernel32.dll",
                "MultiByteToWideChar",
                6,
                ThunkTier::V25Runtime,
            ),
            (
                "kernel32.dll",
                "WideCharToMultiByte",
                8,
                ThunkTier::V25Runtime,
            ),
            // msvcrt.dll C runtime thunks (MinGW-w64 / Lua 5.4 PE32+)
            (
                "msvcrt.dll",
                "__C_specific_handler",
                4,
                ThunkTier::V25Runtime,
            ),
            (
                "msvcrt.dll",
                "___lc_codepage_func",
                0,
                ThunkTier::V25Runtime,
            ),
            ("msvcrt.dll", "___mb_cur_max_func", 0, ThunkTier::V25Runtime),
            ("msvcrt.dll", "__getmainargs", 5, ThunkTier::V25Runtime),
            ("msvcrt.dll", "__initenv", 0, ThunkTier::V25Runtime),
            ("msvcrt.dll", "__iob_func", 0, ThunkTier::V25Runtime),
            ("msvcrt.dll", "__set_app_type", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "__setusermatherr", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_acmdln", 0, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_amsg_exit", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_cexit", 0, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_commode", 0, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_difftime64", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_errno", 0, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_fileno", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_fmode", 0, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_gmtime64", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_initterm", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_isatty", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_localtime64", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_lock", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_mktime64", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_onexit", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_pclose", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_popen", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_setjmp", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_time64", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "_unlock", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "abort", 0, ThunkTier::V25Runtime),
            ("msvcrt.dll", "acos", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "asin", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "calloc", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "clearerr", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "clock", 0, ThunkTier::V25Runtime),
            ("msvcrt.dll", "exit", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "fclose", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "feof", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "ferror", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "fflush", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "fgets", 3, ThunkTier::V25Runtime),
            ("msvcrt.dll", "fopen", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "fprintf", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "fputc", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "fputs", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "fread", 4, ThunkTier::V25Runtime),
            ("msvcrt.dll", "free", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "freopen", 3, ThunkTier::V25Runtime),
            ("msvcrt.dll", "fseek", 3, ThunkTier::V25Runtime),
            ("msvcrt.dll", "ftell", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "fwrite", 4, ThunkTier::V25Runtime),
            ("msvcrt.dll", "getc", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "getenv", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "isalnum", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "isalpha", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "iscntrl", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "isgraph", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "islower", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "ispunct", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "isspace", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "isupper", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "isxdigit", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "localeconv", 0, ThunkTier::V25Runtime),
            ("msvcrt.dll", "log10", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "longjmp", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "malloc", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "memchr", 3, ThunkTier::V25Runtime),
            ("msvcrt.dll", "memcmp", 3, ThunkTier::V25Runtime),
            ("msvcrt.dll", "memcpy", 3, ThunkTier::V25Runtime),
            ("msvcrt.dll", "memmove", 3, ThunkTier::V25Runtime),
            ("msvcrt.dll", "memset", 3, ThunkTier::V25Runtime),
            ("msvcrt.dll", "realloc", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "remove", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "rename", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "setlocale", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "setvbuf", 4, ThunkTier::V25Runtime),
            ("msvcrt.dll", "signal", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "strchr", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "strcmp", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "strcoll", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "strerror", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "strftime", 4, ThunkTier::V25Runtime),
            ("msvcrt.dll", "strlen", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "strncmp", 3, ThunkTier::V25Runtime),
            ("msvcrt.dll", "strpbrk", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "strrchr", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "strspn", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "strstr", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "system", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "tan", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "tmpfile", 0, ThunkTier::V25Runtime),
            ("msvcrt.dll", "tmpnam", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "tolower", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "toupper", 1, ThunkTier::V25Runtime),
            ("msvcrt.dll", "ungetc", 2, ThunkTier::V25Runtime),
            ("msvcrt.dll", "vfprintf", 3, ThunkTier::V25Runtime),
            ("msvcrt.dll", "wcslen", 1, ThunkTier::V25Runtime),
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
