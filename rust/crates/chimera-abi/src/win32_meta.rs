//! Typed Win64-to-ARM64 thunk metadata registry.
//!
//! Inspired by `microsoft/win32metadata` and `box64/wrapperhelper` typed signature
//! conventions: every bridged Win32 / CRT / graphics entry carries explicit
//! argument kinds, floating-point register counts, return kind, variadic flag,
//! and maturity tier. `api-ms-win-crt-*.dll` forwarders transparently resolve
//! through `ucrtbase.dll` while unknown DLLs/symbols fail closed.

use crate::thunk::{ThunkError, ThunkTier};
use std::collections::BTreeMap;

/// Semantic kind of a Win64 ABI argument or return value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Win32ArgKind {
    /// Generic guest pointer (`void *`, struct pointer, out-param).
    Ptr,
    /// Null-terminated ANSI/UTF-8 string pointer (`const char *`).
    CStr,
    /// Null-terminated UTF-16LE string pointer (`const wchar_t *`).
    WStr,
    /// 32-bit integer/boolean/DWORD/HRESULT/enum.
    U32,
    /// 64-bit integer/size_t/uintptr_t/LPARAM/WPARAM.
    U64,
    /// IEEE-754 double passed/returned in `XMM0..XMM3`.
    F64,
    /// Opaque Win32 kernel/user/GDI/module handle (`HANDLE`, `HWND`, `HMODULE`, `HDC`).
    Handle,
    /// Guest callback function pointer (`qsort` comparator, `WNDPROC`, `atexit`, etc.).
    Callback,
}

/// Complete typed signature descriptor for a bridged Win32/CRT API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Win32ApiMeta {
    pub dll: String,
    pub symbol: String,
    /// Total fixed parameter count (`arg_kinds.len() as u8`).
    pub arg_count: u8,
    /// Number of floating-point parameters passed in `xmm0..xmm3` (or stack slots).
    pub fp_args: u8,
    /// True when the return value is placed in `xmm0` instead of `rax`.
    pub has_fp_ret: bool,
    pub arg_kinds: Vec<Win32ArgKind>,
    /// `None` denotes a `void` return type.
    pub ret_kind: Option<Win32ArgKind>,
    pub tier: ThunkTier,
    pub is_variadic: bool,
}

impl Win32ApiMeta {
    /// Count of non-floating-point fixed arguments (GPR/stack integer slots).
    pub fn int_arg_count(&self) -> u8 {
        self.arg_kinds
            .iter()
            .filter(|k| **k != Win32ArgKind::F64)
            .count() as u8
    }
}

/// Returns true for Windows Universal CRT API-set forwarders (`api-ms-win-crt-*.dll`).
pub fn is_api_ms_crt_forwarder(dll: &str) -> bool {
    let lower = normalize_dll_name(dll);
    lower.starts_with("api-ms-win-crt-") && lower.ends_with(".dll")
}

/// Returns true for any Windows API-set forwarder (`api-ms-win-*.dll` or `ext-ms-win-*.dll`).
pub fn is_api_ms_forwarder(dll: &str) -> bool {
    let lower = normalize_dll_name(dll);
    (lower.starts_with("api-ms-win-") || lower.starts_with("ext-ms-win-"))
        && lower.ends_with(".dll")
}

/// Lowercase and normalize a DLL name (preserving or appending `.dll`).
pub fn normalize_dll_name(dll: &str) -> String {
    let lower = dll.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return lower;
    }
    if lower.ends_with(".dll") || lower.ends_with(".drv") || lower.ends_with(".ocx") {
        lower
    } else {
        format!("{lower}.dll")
    }
}

/// Canonicalize known forwarder DLL names (maps `api-ms-win-crt-*.dll` to `ucrtbase.dll`).
pub fn canonical_win32_dll(dll: &str) -> String {
    let lower = normalize_dll_name(dll);
    if is_api_ms_crt_forwarder(&lower) {
        "ucrtbase.dll".to_string()
    } else if lower == "kernelbase.dll" {
        "kernel32.dll".to_string()
    } else {
        lower
    }
}

/// Map standard Microsoft `ws2_32.dll` ordinal imports to their canonical symbol names.
pub fn resolve_ws2_ordinal(ordinal: u16) -> Option<&'static str> {
    match ordinal {
        1 => Some("accept"),
        2 => Some("bind"),
        3 => Some("closesocket"),
        4 => Some("connect"),
        5 => Some("getpeername"),
        6 => Some("getsockname"),
        7 => Some("getsockopt"),
        8 => Some("htonl"),
        9 => Some("htons"),
        10 => Some("ioctlsocket"),
        11 => Some("inet_addr"),
        12 => Some("inet_ntoa"),
        13 => Some("listen"),
        14 => Some("ntohl"),
        15 => Some("ntohs"),
        16 => Some("recv"),
        17 => Some("recvfrom"),
        18 => Some("select"),
        19 => Some("send"),
        20 => Some("sendto"),
        21 => Some("setsockopt"),
        22 => Some("shutdown"),
        23 => Some("socket"),
        51 => Some("gethostbyaddr"),
        52 => Some("gethostbyname"),
        57 => Some("gethostname"),
        111 => Some("WSAGetLastError"),
        112 => Some("WSASetLastError"),
        115 => Some("WSAStartup"),
        116 => Some("WSACleanup"),
        151 => Some("__WSAFDIsSet"),
        _ => None,
    }
}

/// True if `dll` names a recognized Windows OS/runtime DLL (never lifted as guest code).
pub fn is_known_os_dll(dll: &str) -> bool {
    let lower = normalize_dll_name(dll);
    if is_api_ms_forwarder(&lower) {
        return true;
    }
    matches!(
        lower.as_str(),
        "kernel32.dll"
            | "kernelbase.dll"
            | "ntdll.dll"
            | "msvcrt.dll"
            | "ucrtbase.dll"
            | "vcruntime140.dll"
            | "vcruntime140_1.dll"
            | "user32.dll"
            | "gdi32.dll"
            | "winmm.dll"
            | "dxgi.dll"
            | "d3d11.dll"
            | "d3d12.dll"
            | "d3dcompiler_47.dll"
            | "sdl2.dll"
            | "sdl2_mixer.dll"
            | "sdl2_image.dll"
            | "sdl2_ttf.dll"
            | "dxcore.dll"
            | "xaudio2_9.dll"
            | "xinput1_4.dll"
            | "advapi32.dll"
            | "shell32.dll"
            | "ole32.dll"
            | "oleaut32.dll"
            | "comdlg32.dll"
            | "ws2_32.dll"
            | "opengl32.dll"
            | "crypt32.dll"
            | "bcrypt.dll"
            | "version.dll"
            | "shlwapi.dll"
            | "imm32.dll"
            | "setupapi.dll"
            | "cfgmgr32.dll"
            | "dwmapi.dll"
            | "uxtheme.dll"
            | "secur32.dll"
            | "iphlpapi.dll"
    )
}

/// Typed metadata registry for Win64 -> ARM64 runtime thunks.
#[derive(Debug, Default, Clone)]
pub struct Win32MetaRegistry {
    by_name: BTreeMap<(String, String), Win32ApiMeta>,
}

type RawMetaEntry = (
    &'static str,
    &'static [Win32ArgKind],
    Option<Win32ArgKind>,
    ThunkTier,
    bool,
);

impl Win32MetaRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &mut self,
        dll: &str,
        symbol: &str,
        arg_kinds: &[Win32ArgKind],
        ret_kind: Option<Win32ArgKind>,
        tier: ThunkTier,
        is_variadic: bool,
    ) -> Result<(), ThunkError> {
        let norm_dll = normalize_dll_name(dll);
        let key = (norm_dll.clone(), symbol.to_string());
        if self.by_name.contains_key(&key) {
            return Err(ThunkError::Duplicate {
                dll: key.0,
                symbol: key.1,
            });
        }
        let fp_args = arg_kinds
            .iter()
            .filter(|k| **k == Win32ArgKind::F64)
            .count() as u8;
        let has_fp_ret = matches!(ret_kind, Some(Win32ArgKind::F64));
        self.by_name.insert(
            key,
            Win32ApiMeta {
                dll: norm_dll,
                symbol: symbol.to_string(),
                arg_count: arg_kinds.len() as u8,
                fp_args,
                has_fp_ret,
                arg_kinds: arg_kinds.to_vec(),
                ret_kind,
                tier,
                is_variadic,
            },
        );
        Ok(())
    }

    fn register_batch_missing(&mut self, dll: &str, entries: &[RawMetaEntry]) {
        for &(sym, args, ret, tier, variadic) in entries {
            if self.resolve(dll, sym).is_err() {
                self.register(dll, sym, args, ret, tier, variadic)
                    .expect("unique missing win32_meta entry");
            }
        }
    }

    fn register_batch(&mut self, dll: &str, entries: &[RawMetaEntry]) {
        for &(sym, args, ret, tier, variadic) in entries {
            self.register(dll, sym, args, ret, tier, variadic)
                .expect("default win32_meta entries must be unique per DLL");
        }
    }

    /// Resolve `(dll, symbol)` with case-insensitive DLL matching and API-set forwarding.
    ///
    /// Returns `ThunkError::Unregistered` when neither the direct DLL nor a known
    /// forwarder (`api-ms-win-crt-*.dll` -> `ucrtbase.dll`, `kernelbase.dll` ->
    /// `kernel32.dll`, `vcruntime140.dll` -> `ucrtbase.dll`) defines the symbol.
    pub fn resolve(&self, dll: &str, symbol: &str) -> Result<&Win32ApiMeta, ThunkError> {
        let norm = normalize_dll_name(dll);
        if let Some(meta) = self.by_name.get(&(norm.clone(), symbol.to_string())) {
            return Ok(meta);
        }
        if is_api_ms_crt_forwarder(&norm) || norm == "vcruntime140.dll" {
            if let Some(meta) = self
                .by_name
                .get(&("ucrtbase.dll".to_string(), symbol.to_string()))
            {
                return Ok(meta);
            }
        }
        if norm == "kernelbase.dll"
            || (norm.starts_with("api-ms-win-core-") && norm.ends_with(".dll"))
        {
            if let Some(meta) = self
                .by_name
                .get(&("kernel32.dll".to_string(), symbol.to_string()))
            {
                return Ok(meta);
            }
        }
        Err(ThunkError::Unregistered {
            dll: norm,
            symbol: symbol.to_string(),
        })
    }

    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    pub fn count_by_tier(&self, tier: ThunkTier) -> usize {
        self.by_name.values().filter(|m| m.tier == tier).count()
    }

    pub fn count_by_dll(&self, dll: &str) -> usize {
        let norm = normalize_dll_name(dll);
        self.by_name.values().filter(|m| m.dll == norm).count()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Win32ApiMeta> {
        self.by_name.values()
    }

    /// Construct the default Canopus v2.2-v2.5 typed Win32/CRT/media metadata registry.
    pub fn with_defaults() -> Self {
        use ThunkTier::{V20Console as T20, V25Runtime as T25, V30Media as T30};
        use Win32ArgKind::{
            CStr as Cs, Callback as Cb, Handle as H, Ptr as P, WStr as Ws, F64, U32, U64,
        };

        let mut reg = Self::new();

        // kernel32.dll
        const KERNEL32: &[RawMetaEntry] = &[
            // Console & process basics
            ("ExitProcess", &[U32], None, T20, false),
            ("TerminateProcess", &[H, U32], Some(U32), T25, false),
            ("GetCurrentProcess", &[], Some(H), T25, false),
            ("GetCurrentProcessId", &[], Some(U32), T25, false),
            ("GetCurrentThreadId", &[], Some(U32), T25, false),
            ("GetStdHandle", &[U32], Some(H), T20, false),
            ("GetConsoleMode", &[H, P], Some(U32), T20, false),
            ("SetConsoleMode", &[H, U32], Some(U32), T20, false),
            ("WriteConsoleA", &[H, P, U32, P, P], Some(U32), T20, false),
            ("WriteConsoleW", &[H, P, U32, P, P], Some(U32), T20, false),
            // Files & I/O
            ("ReadFile", &[H, P, U32, P, P], Some(U32), T20, false),
            ("WriteFile", &[H, P, U32, P, P], Some(U32), T20, false),
            (
                "CreateFileA",
                &[Cs, U32, U32, P, U32, U32, H],
                Some(H),
                T20,
                false,
            ),
            (
                "CreateFileW",
                &[Ws, U32, U32, P, U32, U32, H],
                Some(H),
                T20,
                false,
            ),
            ("CloseHandle", &[H], Some(U32), T20, false),
            ("SetFilePointer", &[H, U32, P, U32], Some(U32), T25, false),
            ("SetFilePointerEx", &[H, U64, P, U32], Some(U32), T25, false),
            ("GetFileSize", &[H, P], Some(U32), T25, false),
            ("GetFileSizeEx", &[H, P], Some(U32), T25, false),
            ("GetFileType", &[H], Some(U32), T25, false),
            ("FlushFileBuffers", &[H], Some(U32), T25, false),
            ("DeleteFileA", &[Cs], Some(U32), T25, false),
            ("MoveFileA", &[Cs, Cs], Some(U32), T25, false),
            ("GetFullPathNameA", &[Cs, U32, P, P], Some(U32), T25, false),
            // Heap & virtual memory
            ("GetProcessHeap", &[], Some(H), T20, false),
            ("HeapAlloc", &[H, U32, U64], Some(P), T20, false),
            ("HeapReAlloc", &[H, U32, P, U64], Some(P), T20, false),
            ("HeapFree", &[H, U32, P], Some(U32), T20, false),
            ("HeapSize", &[H, U32, P], Some(U64), T25, false),
            ("VirtualAlloc", &[P, U64, U32, U32], Some(P), T25, false),
            ("VirtualProtect", &[P, U64, U32, P], Some(U32), T25, false),
            ("VirtualFree", &[P, U64, U32], Some(U32), T25, false),
            ("VirtualQuery", &[P, P, U64], Some(U64), T25, false),
            // Command line, environment, startup, errors
            ("GetCommandLineA", &[], Some(Cs), T20, false),
            ("GetCommandLineW", &[], Some(Ws), T20, false),
            (
                "GetEnvironmentVariableA",
                &[Cs, P, U32],
                Some(U32),
                T25,
                false,
            ),
            (
                "GetEnvironmentVariableW",
                &[Ws, P, U32],
                Some(U32),
                T25,
                false,
            ),
            ("SetEnvironmentVariableA", &[Cs, Cs], Some(U32), T25, false),
            ("GetStartupInfoA", &[P], None, T20, false),
            ("GetStartupInfoW", &[P], None, T20, false),
            ("GetLastError", &[], Some(U32), T20, false),
            ("SetLastError", &[U32], None, T25, false),
            (
                "FormatMessageA",
                &[U32, P, U32, U32, P, U32, P],
                Some(U32),
                T20,
                false,
            ),
            // Modules & dynamic loader
            ("GetModuleHandleA", &[Cs], Some(H), T25, false),
            ("GetModuleHandleW", &[Ws], Some(H), T25, false),
            ("GetModuleFileNameA", &[H, P, U32], Some(U32), T20, false),
            ("GetModuleFileNameW", &[H, P, U32], Some(U32), T20, false),
            ("LoadLibraryA", &[Cs], Some(H), T25, false),
            ("LoadLibraryW", &[Ws], Some(H), T25, false),
            ("LoadLibraryExA", &[Cs, H, U32], Some(H), T25, false),
            ("LoadLibraryExW", &[Ws, H, U32], Some(H), T25, false),
            ("FreeLibrary", &[H], Some(U32), T25, false),
            ("GetProcAddress", &[H, Cs], Some(P), T25, false),
            // TLS, critical sections, threading & synchronization
            ("TlsAlloc", &[], Some(U32), T25, false),
            ("TlsGetValue", &[U32], Some(P), T25, false),
            ("TlsSetValue", &[U32, P], Some(U32), T25, false),
            ("TlsFree", &[U32], Some(U32), T25, false),
            ("InitializeCriticalSection", &[P], None, T25, false),
            (
                "InitializeCriticalSectionAndSpinCount",
                &[P, U32],
                Some(U32),
                T25,
                false,
            ),
            (
                "InitializeCriticalSectionEx",
                &[P, U32, U32],
                Some(U32),
                T25,
                false,
            ),
            ("EnterCriticalSection", &[P], None, T25, false),
            ("TryEnterCriticalSection", &[P], Some(U32), T25, false),
            ("LeaveCriticalSection", &[P], None, T25, false),
            ("DeleteCriticalSection", &[P], None, T25, false),
            (
                "CreateThread",
                &[P, U64, Cb, P, U32, P],
                Some(H),
                T25,
                false,
            ),
            ("WaitForSingleObject", &[H, U32], Some(U32), T25, false),
            ("CreateEventA", &[P, U32, U32, Cs], Some(H), T25, false),
            ("SetEvent", &[H], Some(U32), T25, false),
            ("ResetEvent", &[H], Some(U32), T25, false),
            ("InitOnceExecuteOnce", &[P, Cb, P, P], Some(U32), T25, false),
            ("EncodePointer", &[P], Some(P), T25, false),
            ("DecodePointer", &[P], Some(P), T25, false),
            // Timing
            ("Sleep", &[U32], None, T25, false),
            ("GetTickCount", &[], Some(U32), T25, false),
            ("GetTickCount64", &[], Some(U64), T25, false),
            ("QueryPerformanceCounter", &[P], Some(U32), T25, false),
            ("QueryPerformanceFrequency", &[P], Some(U32), T25, false),
            ("GetSystemTimeAsFileTime", &[P], None, T25, false),
            // Encoding & codepage
            ("IsDBCSLeadByteEx", &[U32, U32], Some(U32), T25, false),
            (
                "MultiByteToWideChar",
                &[U32, U32, Cs, U32, P, U32],
                Some(U32),
                T25,
                false,
            ),
            (
                "WideCharToMultiByte",
                &[U32, U32, Ws, U32, P, U32, Cs, P],
                Some(U32),
                T25,
                false,
            ),
            ("GetACP", &[], Some(U32), T25, false),
            ("GetCPInfo", &[U32, P], Some(U32), T25, false),
            // Diagnostics & SEH
            ("SetUnhandledExceptionFilter", &[Cb], Some(Cb), T25, false),
            ("UnhandledExceptionFilter", &[P], Some(U32), T25, false),
            ("IsDebuggerPresent", &[], Some(U32), T25, false),
            ("IsProcessorFeaturePresent", &[U32], Some(U32), T25, false),
            ("RtlCaptureContext", &[P], None, T25, false),
            ("RtlLookupFunctionEntry", &[U64, P, P], Some(P), T25, false),
            (
                "RtlVirtualUnwind",
                &[U32, U64, U64, P, P, P, P, P],
                Some(P),
                T25,
                false,
            ),
        ];
        reg.register_batch("kernel32.dll", KERNEL32);

        // Shared CRT entries installed for both msvcrt.dll and ucrtbase.dll (api-ms-win-crt-* target).
        const CRT_ENTRIES: &[RawMetaEntry] = &[
            // Allocation
            ("malloc", &[U64], Some(P), T25, false),
            ("calloc", &[U64, U64], Some(P), T25, false),
            ("realloc", &[P, U64], Some(P), T25, false),
            ("free", &[P], None, T25, false),
            ("_aligned_malloc", &[U64, U64], Some(P), T25, false),
            ("_aligned_free", &[P], None, T25, false),
            // Memory & strings
            ("memcpy", &[P, P, U64], Some(P), T25, false),
            ("memmove", &[P, P, U64], Some(P), T25, false),
            ("memset", &[P, U32, U64], Some(P), T25, false),
            ("memcmp", &[P, P, U64], Some(U32), T25, false),
            ("memchr", &[P, U32, U64], Some(P), T25, false),
            ("strlen", &[Cs], Some(U64), T25, false),
            ("wcslen", &[Ws], Some(U64), T25, false),
            ("strcmp", &[Cs, Cs], Some(U32), T25, false),
            ("strncmp", &[Cs, Cs, U64], Some(U32), T25, false),
            ("strchr", &[Cs, U32], Some(P), T25, false),
            ("strrchr", &[Cs, U32], Some(P), T25, false),
            ("strstr", &[Cs, Cs], Some(P), T25, false),
            ("strpbrk", &[Cs, Cs], Some(P), T25, false),
            ("strspn", &[Cs, Cs], Some(U64), T25, false),
            ("strcspn", &[Cs, Cs], Some(U64), T25, false),
            ("strcoll", &[Cs, Cs], Some(U32), T25, false),
            ("strerror", &[U32], Some(Cs), T25, false),
            ("strcpy", &[P, Cs], Some(P), T25, false),
            ("strncpy", &[P, Cs, U64], Some(P), T25, false),
            ("strcat", &[P, Cs], Some(P), T25, false),
            // Process, startup, globals & callbacks
            ("exit", &[U32], None, T25, false),
            ("_exit", &[U32], None, T25, false),
            ("_Exit", &[U32], None, T25, false),
            ("_amsg_exit", &[U32], None, T25, false),
            ("abort", &[], None, T25, false),
            ("atexit", &[Cb], Some(U32), T25, false),
            ("_onexit", &[Cb], Some(Cb), T25, false),
            ("_crt_atexit", &[Cb], Some(U32), T25, false),
            ("_cexit", &[], None, T25, false),
            ("_c_exit", &[], None, T25, false),
            ("_initterm", &[P, P], None, T25, false),
            ("_initterm_e", &[P, P], Some(U32), T25, false),
            ("_initialize_narrow_environment", &[], Some(U32), T25, false),
            ("_configure_narrow_argv", &[U32], Some(U32), T25, false),
            ("_initialize_onexit_table", &[P], Some(U32), T25, false),
            ("_register_onexit_function", &[P, Cb], Some(U32), T25, false),
            ("_execute_onexit_table", &[P], Some(U32), T25, false),
            ("_set_new_mode", &[U32], Some(U32), T25, false),
            ("_set_app_type", &[U32], None, T25, false),
            (
                "_set_invalid_parameter_handler",
                &[Cb],
                Some(Cb),
                T25,
                false,
            ),
            ("_seh_filter_exe", &[U32, P], Some(U32), T25, false),
            ("_configthreadlocale", &[U32], Some(U32), T25, false),
            ("_lock_file", &[P], None, T25, false),
            ("_unlock_file", &[P], None, T25, false),
            ("mbrtowc", &[P, Cs, U64, P], Some(U64), T25, false),
            ("wcrtomb", &[P, U32, P], Some(U64), T25, false),
            ("__intrinsic_setjmp", &[P, P], Some(U32), T25, false),
            ("__set_app_type", &[U32], None, T25, false),
            ("__setusermatherr", &[Cb], None, T25, false),
            ("__C_specific_handler", &[P, P, P, P], Some(U32), T25, false),
            ("___lc_codepage_func", &[], Some(U32), T25, false),
            ("___mb_cur_max_func", &[], Some(U32), T25, false),
            ("__getmainargs", &[P, P, P, U32, P], Some(U32), T25, false),
            ("__p___argc", &[], Some(P), T25, false),
            ("__p___argv", &[], Some(P), T25, false),
            ("__p__acmdln", &[], Some(P), T25, false),
            ("__p__commode", &[], Some(P), T25, false),
            ("__p__fmode", &[], Some(P), T25, false),
            ("__p__environ", &[], Some(P), T25, false),
            ("__initenv", &[], Some(P), T25, false),
            ("_acmdln", &[], Some(P), T25, false),
            ("_commode", &[], Some(P), T25, false),
            ("_fmode", &[], Some(P), T25, false),
            ("_errno", &[], Some(P), T25, false),
            ("__iob_func", &[], Some(P), T25, false),
            ("__acrt_iob_func", &[U32], Some(P), T25, false),
            ("_lock", &[U32], None, T25, false),
            ("_unlock", &[U32], None, T25, false),
            ("_setjmp", &[P, P], Some(U32), T25, false),
            ("longjmp", &[P, U32], None, T25, false),
            ("signal", &[U32, Cb], Some(Cb), T25, false),
            ("qsort", &[P, U64, U64, Cb], None, T25, false),
            ("bsearch", &[P, P, U64, U64, Cb], Some(P), T25, false),
            ("getenv", &[Cs], Some(Cs), T25, false),
            ("system", &[Cs], Some(U32), T25, false),
            // Stdio
            ("puts", &[Cs], Some(U32), T25, false),
            ("putchar", &[U32], Some(U32), T25, false),
            ("fputs", &[Cs, P], Some(U32), T25, false),
            ("fputc", &[U32, P], Some(U32), T25, false),
            ("fwrite", &[P, U64, U64, P], Some(U64), T25, false),
            ("fread", &[P, U64, U64, P], Some(U64), T25, false),
            ("fopen", &[Cs, Cs], Some(P), T25, false),
            ("freopen", &[Cs, Cs, P], Some(P), T25, false),
            ("fclose", &[P], Some(U32), T25, false),
            ("fflush", &[P], Some(U32), T25, false),
            ("fgets", &[P, U32, P], Some(P), T25, false),
            ("fgetc", &[P], Some(U32), T25, false),
            ("getc", &[P], Some(U32), T25, false),
            ("ungetc", &[U32, P], Some(U32), T25, false),
            ("feof", &[P], Some(U32), T25, false),
            ("ferror", &[P], Some(U32), T25, false),
            ("clearerr", &[P], None, T25, false),
            ("fseek", &[P, U64, U32], Some(U32), T25, false),
            ("ftell", &[P], Some(U64), T25, false),
            ("setvbuf", &[P, P, U32, U64], Some(U32), T25, false),
            ("remove", &[Cs], Some(U32), T25, false),
            ("rename", &[Cs, Cs], Some(U32), T25, false),
            ("tmpfile", &[], Some(P), T25, false),
            ("tmpnam", &[P], Some(Cs), T25, false),
            ("_popen", &[Cs, Cs], Some(P), T25, false),
            ("_pclose", &[P], Some(U32), T25, false),
            ("_fileno", &[P], Some(U32), T25, false),
            ("_isatty", &[U32], Some(U32), T25, false),
            // Variadic formatters
            ("printf", &[Cs], Some(U32), T25, true),
            ("fprintf", &[P, Cs], Some(U32), T25, true),
            ("sprintf", &[P, Cs], Some(U32), T25, true),
            ("snprintf", &[P, U64, Cs], Some(U32), T25, true),
            ("vprintf", &[Cs, P], Some(U32), T25, false),
            ("vfprintf", &[P, Cs, P], Some(U32), T25, false),
            ("vsprintf", &[P, Cs, P], Some(U32), T25, false),
            ("vsnprintf", &[P, U64, Cs, P], Some(U32), T25, false),
            (
                "__stdio_common_vfprintf",
                &[U64, P, Cs, P, P],
                Some(U32),
                T25,
                false,
            ),
            (
                "__stdio_common_vsprintf",
                &[U64, P, U64, Cs, P, P],
                Some(U32),
                T25,
                false,
            ),
            // Time & locale
            ("_time64", &[P], Some(U64), T25, false),
            ("_localtime64", &[P], Some(P), T25, false),
            ("_gmtime64", &[P], Some(P), T25, false),
            ("_mktime64", &[P], Some(U64), T25, false),
            ("_difftime64", &[U64, U64], Some(F64), T25, false),
            ("strftime", &[P, U64, Cs, P], Some(U64), T25, false),
            ("clock", &[], Some(U32), T25, false),
            ("localeconv", &[], Some(P), T25, false),
            ("setlocale", &[U32, Cs], Some(Cs), T25, false),
            // Ctype
            ("isalnum", &[U32], Some(U32), T25, false),
            ("isalpha", &[U32], Some(U32), T25, false),
            ("iscntrl", &[U32], Some(U32), T25, false),
            ("isdigit", &[U32], Some(U32), T25, false),
            ("isgraph", &[U32], Some(U32), T25, false),
            ("islower", &[U32], Some(U32), T25, false),
            ("isprint", &[U32], Some(U32), T25, false),
            ("ispunct", &[U32], Some(U32), T25, false),
            ("isspace", &[U32], Some(U32), T25, false),
            ("isupper", &[U32], Some(U32), T25, false),
            ("isxdigit", &[U32], Some(U32), T25, false),
            ("tolower", &[U32], Some(U32), T25, false),
            ("toupper", &[U32], Some(U32), T25, false),
            // Conversion & math
            ("atoi", &[Cs], Some(U32), T25, false),
            ("atol", &[Cs], Some(U32), T25, false),
            ("atoll", &[Cs], Some(U64), T25, false),
            ("atof", &[Cs], Some(F64), T25, false),
            ("strtol", &[Cs, P, U32], Some(U32), T25, false),
            ("strtoul", &[Cs, P, U32], Some(U32), T25, false),
            ("strtoll", &[Cs, P, U32], Some(U64), T25, false),
            ("strtoull", &[Cs, P, U32], Some(U64), T25, false),
            ("strtod", &[Cs, P], Some(F64), T25, false),
            ("abs", &[U32], Some(U32), T25, false),
            ("rand", &[], Some(U32), T25, false),
            ("srand", &[U32], None, T25, false),
            ("sin", &[F64], Some(F64), T25, false),
            ("cos", &[F64], Some(F64), T25, false),
            ("tan", &[F64], Some(F64), T25, false),
            ("asin", &[F64], Some(F64), T25, false),
            ("acos", &[F64], Some(F64), T25, false),
            ("atan", &[F64], Some(F64), T25, false),
            ("atan2", &[F64, F64], Some(F64), T25, false),
            ("sqrt", &[F64], Some(F64), T25, false),
            ("floor", &[F64], Some(F64), T25, false),
            ("ceil", &[F64], Some(F64), T25, false),
            ("fabs", &[F64], Some(F64), T25, false),
            ("pow", &[F64, F64], Some(F64), T25, false),
            ("exp", &[F64], Some(F64), T25, false),
            ("log", &[F64], Some(F64), T25, false),
            ("log10", &[F64], Some(F64), T25, false),
            ("fmod", &[F64, F64], Some(F64), T25, false),
            ("ldexp", &[F64, U32], Some(F64), T25, false),
            ("frexp", &[F64, P], Some(F64), T25, false),
            ("modf", &[F64, P], Some(F64), T25, false),
        ];
        reg.register_batch("msvcrt.dll", CRT_ENTRIES);
        reg.register_batch("ucrtbase.dll", CRT_ENTRIES);

        // ntdll.dll
        const NTDLL: &[RawMetaEntry] = &[
            ("RtlCaptureContext", &[P], None, T25, false),
            ("RtlLookupFunctionEntry", &[U64, P, P], Some(P), T25, false),
            (
                "RtlVirtualUnwind",
                &[U32, U64, U64, P, P, P, P, P],
                Some(P),
                T25,
                false,
            ),
            ("RtlUnwindEx", &[P, P, P, P, P, P], None, T25, false),
            (
                "NtQuerySystemInformation",
                &[U32, P, U32, P],
                Some(U32),
                T25,
                false,
            ),
        ];
        reg.register_batch("ntdll.dll", NTDLL);

        // user32.dll (v3.0 windowing/input)
        const USER32: &[RawMetaEntry] = &[
            ("RegisterClassA", &[P], Some(U32), T30, false),
            ("RegisterClassW", &[P], Some(U32), T30, false),
            ("RegisterClassExA", &[P], Some(U32), T30, false),
            ("RegisterClassExW", &[P], Some(U32), T30, false),
            (
                "CreateWindowExA",
                &[U32, Cs, Cs, U32, U32, U32, U32, U32, H, H, H, P],
                Some(H),
                T30,
                false,
            ),
            (
                "CreateWindowExW",
                &[U32, Ws, Ws, U32, U32, U32, U32, U32, H, H, H, P],
                Some(H),
                T30,
                false,
            ),
            ("DefWindowProcA", &[H, U32, U64, U64], Some(U64), T30, false),
            ("DefWindowProcW", &[H, U32, U64, U64], Some(U64), T30, false),
            ("ShowWindow", &[H, U32], Some(U32), T30, false),
            ("UpdateWindow", &[H], Some(U32), T30, false),
            ("DestroyWindow", &[H], Some(U32), T30, false),
            (
                "PeekMessageA",
                &[P, H, U32, U32, U32],
                Some(U32),
                T30,
                false,
            ),
            (
                "PeekMessageW",
                &[P, H, U32, U32, U32],
                Some(U32),
                T30,
                false,
            ),
            ("GetMessageA", &[P, H, U32, U32], Some(U32), T30, false),
            ("GetMessageW", &[P, H, U32, U32], Some(U32), T30, false),
            ("TranslateMessage", &[P], Some(U32), T30, false),
            ("DispatchMessageA", &[P], Some(U64), T30, false),
            ("DispatchMessageW", &[P], Some(U64), T30, false),
            ("PostQuitMessage", &[U32], None, T30, false),
            ("GetClientRect", &[H, P], Some(U32), T30, false),
            ("GetWindowRect", &[H, P], Some(U32), T30, false),
            ("AdjustWindowRect", &[P, U32, U32], Some(U32), T30, false),
            ("GetSystemMetrics", &[U32], Some(U32), T30, false),
            ("LoadCursorA", &[H, Cs], Some(H), T30, false),
            ("LoadCursorW", &[H, Ws], Some(H), T30, false),
            ("SetWindowTextA", &[H, Cs], Some(U32), T30, false),
            ("SetWindowTextW", &[H, Ws], Some(U32), T30, false),
            ("MessageBoxA", &[H, Cs, Cs, U32], Some(U32), T30, false),
            ("MessageBoxW", &[H, Ws, Ws, U32], Some(U32), T30, false),
            ("GetAsyncKeyState", &[U32], Some(U32), T30, false),
            ("GetKeyState", &[U32], Some(U32), T30, false),
            ("GetCursorPos", &[P], Some(U32), T30, false),
            ("SetCursorPos", &[U32, U32], Some(U32), T30, false),
            ("SetTimer", &[H, U64, U32, Cb], Some(U64), T30, false),
            ("KillTimer", &[H, U64], Some(U32), T30, false),
            ("InvalidateRect", &[H, P, U32], Some(U32), T30, false),
            ("BeginPaint", &[H, P], Some(H), T30, false),
            ("EndPaint", &[H, P], Some(U32), T30, false),
        ];
        reg.register_batch("user32.dll", USER32);

        // gdi32.dll
        const GDI32: &[RawMetaEntry] = &[
            ("GetStockObject", &[U32], Some(H), T30, false),
            ("CreateCompatibleDC", &[H], Some(H), T30, false),
            (
                "CreateCompatibleBitmap",
                &[H, U32, U32],
                Some(H),
                T30,
                false,
            ),
            (
                "CreateDIBSection",
                &[H, P, U32, P, H, U32],
                Some(H),
                T30,
                false,
            ),
            ("SelectObject", &[H, H], Some(H), T30, false),
            ("DeleteObject", &[H], Some(U32), T30, false),
            ("DeleteDC", &[H], Some(U32), T30, false),
            (
                "BitBlt",
                &[H, U32, U32, U32, U32, H, U32, U32, U32],
                Some(U32),
                T30,
                false,
            ),
            (
                "StretchDIBits",
                &[H, U32, U32, U32, U32, U32, U32, U32, U32, P, P, U32, U32],
                Some(U32),
                T30,
                false,
            ),
            ("SetPixel", &[H, U32, U32, U32], Some(U32), T30, false),
            ("ChoosePixelFormat", &[H, P], Some(U32), T30, false),
            ("SetPixelFormat", &[H, U32, P], Some(U32), T30, false),
            ("SwapBuffers", &[H], Some(U32), T30, false),
            ("GetDeviceCaps", &[H, U32], Some(U32), T30, false),
        ];
        reg.register_batch("gdi32.dll", GDI32);

        // winmm.dll
        const WINMM: &[RawMetaEntry] = &[
            ("timeGetTime", &[], Some(U32), T30, false),
            ("timeBeginPeriod", &[U32], Some(U32), T30, false),
            ("timeEndPeriod", &[U32], Some(U32), T30, false),
            (
                "waveOutOpen",
                &[P, U32, P, U64, U64, U32],
                Some(U32),
                T30,
                false,
            ),
            ("waveOutPrepareHeader", &[H, P, U32], Some(U32), T30, false),
            (
                "waveOutUnprepareHeader",
                &[H, P, U32],
                Some(U32),
                T30,
                false,
            ),
            ("waveOutWrite", &[H, P, U32], Some(U32), T30, false),
            ("waveOutClose", &[H], Some(U32), T30, false),
            ("PlaySoundA", &[Cs, H, U32], Some(U32), T30, false),
        ];
        reg.register_batch("winmm.dll", WINMM);

        // dxgi.dll / d3d11.dll / xaudio2_9.dll
        const DXGI: &[RawMetaEntry] = &[
            ("CreateDXGIFactory", &[P, P], Some(U32), T30, false),
            ("CreateDXGIFactory1", &[P, P], Some(U32), T30, false),
            ("CreateDXGIFactory2", &[U32, P, P], Some(U32), T30, false),
        ];
        reg.register_batch("dxgi.dll", DXGI);

        const D3D11: &[RawMetaEntry] = &[
            (
                "D3D11CreateDevice",
                &[P, U32, H, U32, P, U32, U32, P, P, P],
                Some(U32),
                T30,
                false,
            ),
            (
                "D3D11CreateDeviceAndSwapChain",
                &[P, U32, H, U32, P, U32, U32, P, P, P, P, P],
                Some(U32),
                T30,
                false,
            ),
        ];
        reg.register_batch("d3d11.dll", D3D11);

        const XAUDIO2: &[RawMetaEntry] =
            &[("XAudio2Create", &[P, U32, U32], Some(U32), T30, false)];
        reg.register_batch("xaudio2_9.dll", XAUDIO2);

        const D3D12: &[RawMetaEntry] =
            &[("D3D12CreateDevice", &[P, U32, P, P], Some(U32), T30, false)];
        reg.register_batch("d3d12.dll", D3D12);

        const XINPUT: &[RawMetaEntry] = &[("XInputGetState", &[U32, P], Some(U32), T30, false)];
        reg.register_batch("xinput1_4.dll", XINPUT);

        // Additional kernel32.dll symbols required by real Win64 games (e.g., C-Dogs SDL)
        const KERNEL32_EXTRA: &[RawMetaEntry] = &[
            ("FindFirstFileA", &[Cs, P], Some(H), T30, false),
            ("FindNextFileA", &[H, P], Some(U32), T30, false),
            ("FindClose", &[H], Some(U32), T30, false),
            ("SetConsoleTextAttribute", &[H, U32], Some(U32), T30, false),
            ("GetConsoleScreenBufferInfo", &[H, P], Some(U32), T30, false),
            ("InitializeSListHead", &[P], None, T30, false),
            ("IsProcessorFeaturePresent", &[U32], Some(U32), T30, false),
            ("RtlCaptureContext", &[P], None, T30, false),
            ("RtlLookupFunctionEntry", &[U64, P, P], Some(P), T30, false),
            (
                "RtlVirtualUnwind",
                &[U32, U64, U64, P, P, P, P, P],
                Some(P),
                T30,
                false,
            ),
            ("GetModuleHandleW", &[Ws], Some(H), T30, false),
            ("GetSystemTimeAsFileTime", &[P], None, T30, false),
            ("IsDebuggerPresent", &[], Some(U32), T30, false),
            ("SetUnhandledExceptionFilter", &[Cb], Some(P), T30, false),
            ("UnhandledExceptionFilter", &[P], Some(U32), T30, false),
            (
                "MultiByteToWideChar",
                &[U32, U32, Cs, U32, Ws, U32],
                Some(U32),
                T30,
                false,
            ),
        ];
        reg.register_batch_missing("kernel32.dll", KERNEL32_EXTRA);

        // advapi32.dll (registry queries)
        const ADVAPI32: &[RawMetaEntry] = &[
            (
                "RegOpenKeyExA",
                &[H, Cs, U32, U32, P],
                Some(U32),
                T30,
                false,
            ),
            (
                "RegQueryValueExA",
                &[H, Cs, P, P, P, P],
                Some(U32),
                T30,
                false,
            ),
            ("RegCloseKey", &[H], Some(U32), T30, false),
        ];
        reg.register_batch("advapi32.dll", ADVAPI32);

        // ws2_32.dll (Winsock2 / enet networking)
        const WS2_32: &[RawMetaEntry] = &[
            ("WSAStartup", &[U32, P], Some(U32), T30, false),
            ("WSACleanup", &[], Some(U32), T30, false),
            ("WSAGetLastError", &[], Some(U32), T30, false),
            ("WSASetLastError", &[U32], None, T30, false),
            (
                "WSASendTo",
                &[U64, P, U32, P, U32, P, U32, P, Cb],
                Some(U32),
                T30,
                false,
            ),
            (
                "WSARecvFrom",
                &[U64, P, U32, P, P, P, P, P, Cb],
                Some(U32),
                T30,
                false,
            ),
            ("socket", &[U32, U32, U32], Some(U64), T30, false),
            ("bind", &[U64, P, U32], Some(U32), T30, false),
            ("closesocket", &[U64], Some(U32), T30, false),
            ("connect", &[U64, P, U32], Some(U32), T30, false),
            ("listen", &[U64, U32], Some(U32), T30, false),
            ("accept", &[U64, P, P], Some(U64), T30, false),
            ("getsockname", &[U64, P, P], Some(U32), T30, false),
            ("getpeername", &[U64, P, P], Some(U32), T30, false),
            ("getsockopt", &[U64, U32, U32, P, P], Some(U32), T30, false),
            (
                "setsockopt",
                &[U64, U32, U32, P, U32],
                Some(U32),
                T30,
                false,
            ),
            ("ioctlsocket", &[U64, U32, P], Some(U32), T30, false),
            ("shutdown", &[U64, U32], Some(U32), T30, false),
            ("select", &[U32, P, P, P, P], Some(U32), T30, false),
            ("htonl", &[U32], Some(U32), T30, false),
            ("htons", &[U32], Some(U32), T30, false),
            ("ntohl", &[U32], Some(U32), T30, false),
            ("ntohs", &[U32], Some(U32), T30, false),
            ("inet_addr", &[Cs], Some(U32), T30, false),
            ("inet_ntoa", &[U32], Some(Cs), T30, false),
            ("gethostbyname", &[Cs], Some(P), T30, false),
            ("gethostbyaddr", &[P, U32, U32], Some(P), T30, false),
            ("gethostname", &[P, U32], Some(U32), T30, false),
            ("__WSAFDIsSet", &[U64, P], Some(U32), T30, false),
        ];
        reg.register_batch("ws2_32.dll", WS2_32);

        // Additional UCRT / VCRUNTIME140 symbols required by MSVC-compiled Win64 apps
        const UCRT_EXTRA: &[RawMetaEntry] = &[
            (
                "__stdio_common_vsprintf_s",
                &[U64, P, U64, Cs, P, P],
                Some(U32),
                T30,
                false,
            ),
            (
                "__stdio_common_vsscanf",
                &[U64, Cs, U64, Cs, P, P],
                Some(U32),
                T30,
                false,
            ),
            (
                "__stdio_common_vfscanf",
                &[U64, P, Cs, P, P],
                Some(U32),
                T30,
                false,
            ),
            ("_chsize_s", &[U32, U64], Some(U32), T30, false),
            ("_ftelli64", &[P], Some(U64), T30, false),
            ("_fseeki64", &[P, U64, U32], Some(U32), T30, false),
            ("_fileno", &[P], Some(U32), T30, false),
            ("_wfopen_s", &[P, Ws, Ws], Some(U32), T30, false),
            ("rewind", &[P], None, T30, false),
            ("_set_fmode", &[U32], Some(U32), T30, false),
            ("__p__commode", &[], Some(P), T30, false),
            ("_getcwd", &[P, U32], Some(P), T30, false),
            ("_set_new_mode", &[U32], Some(U32), T30, false),
            ("__p___argv", &[], Some(P), T30, false),
            ("__p___argc", &[], Some(P), T30, false),
            ("_get_initial_narrow_environment", &[], Some(P), T30, false),
            ("_c_exit", &[], None, T30, false),
            ("_cexit", &[], None, T30, false),
            (
                "_register_thread_local_exe_atexit_callback",
                &[Cb],
                None,
                T30,
                false,
            ),
            ("perror", &[Cs], None, T30, false),
            ("terminate", &[], None, T30, false),
            ("_set_app_type", &[U32], None, T30, false),
            ("_seh_filter_exe", &[U32, P], Some(U32), T30, false),
            ("_crt_atexit", &[Cb], Some(U32), T30, false),
            ("_register_onexit_function", &[P, Cb], Some(U32), T30, false),
            ("_initialize_onexit_table", &[P], Some(U32), T30, false),
            ("_initialize_narrow_environment", &[], Some(U32), T30, false),
            ("_configure_narrow_argv", &[U32], Some(U32), T30, false),
            ("__setusermatherr", &[Cb], None, T30, false),
            ("cosf", &[F64], Some(F64), T30, false),
            ("sinf", &[F64], Some(F64), T30, false),
            ("sqrtf", &[F64], Some(F64), T30, false),
            ("atan2f", &[F64, F64], Some(F64), T30, false),
            ("floorf", &[F64], Some(F64), T30, false),
            ("roundf", &[F64], Some(F64), T30, false),
            ("atan", &[F64], Some(F64), T30, false),
            ("log", &[F64], Some(F64), T30, false),
            ("pow", &[F64, F64], Some(F64), T30, false),
            ("ldexp", &[F64, U32], Some(F64), T30, false),
            ("strtok", &[P, Cs], Some(P), T30, false),
            ("strncat", &[P, Cs, U64], Some(P), T30, false),
            ("_strdup", &[Cs], Some(P), T30, false),
            (
                "_splitpath_s",
                &[Cs, P, U64, P, U64, P, U64, P, U64],
                Some(U32),
                T30,
                false,
            ),
            ("_fullpath", &[P, Cs, U64], Some(P), T30, false),
            ("_mkdir", &[Cs], Some(U32), T30, false),
            ("_stat64i32", &[Cs, P], Some(U32), T30, false),
            ("_access", &[Cs, U32], Some(U32), T30, false),
            ("clock", &[], Some(U32), T30, false),
            ("_localtime64_s", &[P, P], Some(U32), T30, false),
            ("_localtime64", &[P], Some(P), T30, false),
            ("_difftime64", &[U64, U64], Some(F64), T30, false),
            ("_time64", &[P], Some(U64), T30, false),
            ("_mktime64", &[P], Some(U64), T30, false),
            ("strtof", &[Cs, P], Some(F64), T30, false),
            ("atof", &[Cs], Some(F64), T30, false),
            ("strtoll", &[Cs, P, U32], Some(U64), T30, false),
            ("_mbscmp", &[Cs, Cs], Some(U32), T30, false),
            ("_mbsrchr", &[Cs, U32], Some(P), T30, false),
            ("_mbsnbcmp", &[Cs, Cs, U64], Some(U32), T30, false),
            ("_configthreadlocale", &[U32], Some(U32), T30, false),
            ("__C_specific_handler", &[P, P, P, P], Some(U32), T30, false),
            ("__current_exception", &[], Some(P), T30, false),
            ("__current_exception_context", &[], Some(P), T30, false),
        ];
        reg.register_batch_missing("ucrtbase.dll", UCRT_EXTRA);
        reg.register_batch_missing("msvcrt.dll", UCRT_EXTRA);
        reg.register_batch_missing("vcruntime140.dll", UCRT_EXTRA);

        // SDL2.dll (native ARM64 SDL2 bridge)
        const SDL2_FUNCS: &[RawMetaEntry] = &[
            ("SDL_Init", &[U32], Some(U32), T30, false),
            ("SDL_InitSubSystem", &[U32], Some(U32), T30, false),
            ("SDL_QuitSubSystem", &[U32], None, T30, false),
            ("SDL_WasInit", &[U32], Some(U32), T30, false),
            ("SDL_Quit", &[], None, T30, false),
            ("SDL_VideoQuit", &[], None, T30, false),
            ("SDL_GetError", &[], Some(Cs), T30, false),
            ("SDL_SetError", &[Cs], Some(U32), T30, true),
            ("SDL_ClearError", &[], None, T30, false),
            ("SDL_GetPlatform", &[], Some(Cs), T30, false),
            ("SDL_GetTicks", &[], Some(U32), T30, false),
            ("SDL_GetTicks64", &[], Some(U64), T30, false),
            ("SDL_Delay", &[U32], None, T30, false),
            ("SDL_SetHint", &[Cs, Cs], Some(U32), T30, false),
            ("SDL_malloc", &[U64], Some(P), T30, false),
            ("SDL_realloc", &[P, U64], Some(P), T30, false),
            ("SDL_free", &[P], None, T30, false),
            (
                "SDL_CreateWindow",
                &[Cs, U32, U32, U32, U32, U32],
                Some(H),
                T30,
                false,
            ),
            ("SDL_DestroyWindow", &[H], None, T30, false),
            ("SDL_SetWindowIcon", &[H, P], None, T30, false),
            ("SDL_SetWindowPosition", &[H, U32, U32], None, T30, false),
            ("SDL_GetWindowPosition", &[H, P, P], None, T30, false),
            ("SDL_GetWindowSize", &[H, P, P], None, T30, false),
            ("SDL_SetWindowSize", &[H, U32, U32], None, T30, false),
            ("SDL_SetWindowTitle", &[H, Cs], None, T30, false),
            ("SDL_SetWindowFullscreen", &[H, U32], Some(U32), T30, false),
            (
                "SDL_GetCurrentDisplayMode",
                &[U32, P],
                Some(U32),
                T30,
                false,
            ),
            ("SDL_CreateRenderer", &[H, U32, U32], Some(H), T30, false),
            ("SDL_DestroyRenderer", &[H], None, T30, false),
            ("SDL_GetRendererInfo", &[H, P], Some(U32), T30, false),
            (
                "SDL_RenderSetLogicalSize",
                &[H, U32, U32],
                Some(U32),
                T30,
                false,
            ),
            ("SDL_RenderSetClipRect", &[H, P], Some(U32), T30, false),
            ("SDL_RenderGetClipRect", &[H, P], None, T30, false),
            ("SDL_SetRenderTarget", &[H, H], Some(U32), T30, false),
            (
                "SDL_SetRenderDrawColor",
                &[H, U32, U32, U32, U32],
                Some(U32),
                T30,
                false,
            ),
            (
                "SDL_SetRenderDrawBlendMode",
                &[H, U32],
                Some(U32),
                T30,
                false,
            ),
            ("SDL_RenderClear", &[H], Some(U32), T30, false),
            ("SDL_RenderDrawPoint", &[H, U32, U32], Some(U32), T30, false),
            (
                "SDL_RenderDrawLine",
                &[H, U32, U32, U32, U32],
                Some(U32),
                T30,
                false,
            ),
            ("SDL_RenderDrawRect", &[H, P], Some(U32), T30, false),
            ("SDL_RenderFillRect", &[H, P], Some(U32), T30, false),
            ("SDL_RenderCopy", &[H, H, P, P], Some(U32), T30, false),
            (
                "SDL_RenderCopyEx",
                &[H, H, P, P, F64, P, U32],
                Some(U32),
                T30,
                false,
            ),
            ("SDL_RenderPresent", &[H], None, T30, false),
            (
                "SDL_CreateTexture",
                &[H, U32, U32, U32, U32],
                Some(H),
                T30,
                false,
            ),
            ("SDL_CreateTextureFromSurface", &[H, P], Some(H), T30, false),
            ("SDL_UpdateTexture", &[H, P, P, U32], Some(U32), T30, false),
            ("SDL_SetTextureBlendMode", &[H, U32], Some(U32), T30, false),
            (
                "SDL_SetTextureColorMod",
                &[H, U32, U32, U32],
                Some(U32),
                T30,
                false,
            ),
            ("SDL_SetTextureAlphaMod", &[H, U32], Some(U32), T30, false),
            ("SDL_DestroyTexture", &[H], None, T30, false),
            (
                "SDL_CreateRGBSurfaceWithFormatFrom",
                &[P, U32, U32, U32, U32, U32],
                Some(P),
                T30,
                false,
            ),
            (
                "SDL_ConvertSurfaceFormat",
                &[P, U32, U32],
                Some(P),
                T30,
                false,
            ),
            ("SDL_LockSurface", &[P], Some(U32), T30, false),
            ("SDL_UnlockSurface", &[P], None, T30, false),
            ("SDL_FreeSurface", &[P], None, T30, false),
            ("SDL_AllocFormat", &[U32], Some(P), T30, false),
            ("SDL_FreeFormat", &[P], None, T30, false),
            ("SDL_MapRGB", &[P, U32, U32, U32], Some(U32), T30, false),
            (
                "SDL_MapRGBA",
                &[P, U32, U32, U32, U32],
                Some(U32),
                T30,
                false,
            ),
            ("SDL_GetRGBA", &[U32, P, P, P, P, P], None, T30, false),
            ("SDL_RWFromFile", &[Cs, Cs], Some(P), T30, false),
            ("SDL_RWFromMem", &[P, U32], Some(P), T30, false),
            ("SDL_RWFromConstMem", &[P, U32], Some(P), T30, false),
            ("SDL_RWseek", &[P, U64, U32], Some(U64), T30, false),
            ("SDL_RWtell", &[P], Some(U64), T30, false),
            ("SDL_RWread", &[P, P, U64, U64], Some(U64), T30, false),
            ("SDL_RWclose", &[P], Some(U32), T30, false),
            ("SDL_LoadBMP_RW", &[P, U32], Some(P), T30, false),
            ("SDL_PollEvent", &[P], Some(U32), T30, false),
            ("SDL_PumpEvents", &[], None, T30, false),
            ("SDL_EventState", &[U32, U32], Some(U32), T30, false),
            ("SDL_GetKeyboardState", &[P], Some(P), T30, false),
            ("SDL_GetModState", &[], Some(U32), T30, false),
            ("SDL_GetScancodeName", &[U32], Some(Cs), T30, false),
            ("SDL_GetMouseState", &[P, P], Some(U32), T30, false),
            ("SDL_CaptureMouse", &[U32], Some(U32), T30, false),
            ("SDL_CreateSystemCursor", &[U32], Some(H), T30, false),
            ("SDL_FreeCursor", &[H], None, T30, false),
            ("SDL_ShowCursor", &[U32], Some(U32), T30, false),
            ("SDL_NumJoysticks", &[], Some(U32), T30, false),
            ("SDL_JoystickName", &[H], Some(Cs), T30, false),
            ("SDL_JoystickInstanceID", &[H], Some(U32), T30, false),
            ("SDL_JoystickGetGUID", &[H], Some(U64), T30, false),
            (
                "SDL_JoystickGetGUIDFromString",
                &[Cs],
                Some(U64),
                T30,
                false,
            ),
            (
                "SDL_GameControllerAddMappingsFromRW",
                &[P, U32],
                Some(U32),
                T30,
                false,
            ),
            ("SDL_IsGameController", &[U32], Some(U32), T30, false),
            ("SDL_GameControllerOpen", &[U32], Some(H), T30, false),
            ("SDL_GameControllerName", &[H], Some(Cs), T30, false),
            ("SDL_GameControllerGetJoystick", &[H], Some(H), T30, false),
            ("SDL_GameControllerClose", &[H], None, T30, false),
            (
                "SDL_GameControllerGetAxisFromString",
                &[Cs],
                Some(U32),
                T30,
                false,
            ),
            (
                "SDL_GameControllerGetButtonFromString",
                &[Cs],
                Some(U32),
                T30,
                false,
            ),
            ("SDL_JoystickIsHaptic", &[H], Some(U32), T30, false),
            ("SDL_HapticOpenFromJoystick", &[H], Some(H), T30, false),
            ("SDL_HapticClose", &[H], None, T30, false),
            ("SDL_HapticQuery", &[H], Some(U32), T30, false),
            ("SDL_HapticNewEffect", &[H, P], Some(U32), T30, false),
            ("SDL_HapticRunEffect", &[H, U32, U32], Some(U32), T30, false),
            ("SDL_HapticRumbleInit", &[H], Some(U32), T30, false),
            (
                "SDL_HapticRumblePlay",
                &[H, F64, U32],
                Some(U32),
                T30,
                false,
            ),
            (
                "SDL_BuildAudioCVT",
                &[P, U32, U32, U32, U32, U32, U32],
                Some(U32),
                T30,
                false,
            ),
            ("SDL_ConvertAudio", &[P], Some(U32), T30, false),
            (
                "SDL_OpenAudioDevice",
                &[Cs, U32, P, P, U32],
                Some(U32),
                T30,
                false,
            ),
            ("SDL_CloseAudioDevice", &[U32], None, T30, false),
            ("SDL_PauseAudioDevice", &[U32, U32], None, T30, false),
            ("SDL_GetBasePath", &[], Some(Cs), T30, false),
        ];
        reg.register_batch("sdl2.dll", SDL2_FUNCS);

        // SDL2_mixer.dll (native ARM64 SDL2_mixer bridge)
        const SDL2_MIXER_FUNCS: &[RawMetaEntry] = &[
            ("Mix_Init", &[U32], Some(U32), T30, false),
            ("Mix_Quit", &[], None, T30, false),
            (
                "Mix_OpenAudio",
                &[U32, U32, U32, U32],
                Some(U32),
                T30,
                false,
            ),
            (
                "Mix_OpenAudioDevice",
                &[U32, U32, U32, U32, Cs, U32],
                Some(U32),
                T30,
                false,
            ),
            ("Mix_CloseAudio", &[], None, T30, false),
            ("Mix_QuerySpec", &[P, P, P], Some(U32), T30, false),
            ("Mix_AllocateChannels", &[U32], Some(U32), T30, false),
            ("Mix_LoadWAV", &[Cs], Some(P), T30, false),
            ("Mix_LoadWAV_RW", &[P, U32], Some(P), T30, false),
            ("Mix_QuickLoad_RAW", &[P, U32], Some(P), T30, false),
            ("Mix_FreeChunk", &[P], None, T30, false),
            ("Mix_LoadMUS", &[Cs], Some(P), T30, false),
            ("Mix_LoadMUS_RW", &[P, U32], Some(P), T30, false),
            ("Mix_FreeMusic", &[P], None, T30, false),
            ("Mix_PlayChannel", &[U32, P, U32], Some(U32), T30, false),
            (
                "Mix_PlayChannelTimed",
                &[U32, P, U32, U32],
                Some(U32),
                T30,
                false,
            ),
            ("Mix_PlayMusic", &[P, U32], Some(U32), T30, false),
            ("Mix_HaltChannel", &[U32], Some(U32), T30, false),
            ("Mix_HaltMusic", &[], Some(U32), T30, false),
            ("Mix_Pause", &[U32], None, T30, false),
            ("Mix_Resume", &[U32], None, T30, false),
            ("Mix_PauseMusic", &[], None, T30, false),
            ("Mix_ResumeMusic", &[], None, T30, false),
            ("Mix_PausedMusic", &[], Some(U32), T30, false),
            ("Mix_Playing", &[U32], Some(U32), T30, false),
            ("Mix_PlayingMusic", &[], Some(U32), T30, false),
            ("Mix_Volume", &[U32, U32], Some(U32), T30, false),
            ("Mix_VolumeMusic", &[U32], Some(U32), T30, false),
            ("Mix_SetPosition", &[U32, U32, U32], Some(U32), T30, false),
            (
                "Mix_RegisterEffect",
                &[U32, Cb, Cb, P],
                Some(U32),
                T30,
                false,
            ),
            ("Mix_UnregisterEffect", &[U32, Cb], Some(U32), T30, false),
            ("Mix_ChannelFinished", &[Cb], None, T30, false),
        ];
        reg.register_batch("sdl2_mixer.dll", SDL2_MIXER_FUNCS);

        reg
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_kernel32_crt_media_and_api_ms_forwarders() {
        let reg = Win32MetaRegistry::with_defaults();

        let wf = reg.resolve("KERNEL32.DLL", "WriteFile").unwrap();
        assert_eq!(wf.arg_count, 5);
        assert_eq!(wf.int_arg_count(), 5);
        assert_eq!(wf.fp_args, 0);
        assert!(!wf.has_fp_ret);
        assert_eq!(wf.arg_kinds[0], Win32ArgKind::Handle);
        assert_eq!(wf.tier, ThunkTier::V20Console);

        let sin_meta = reg
            .resolve("api-ms-win-crt-math-l1-1-0.dll", "sin")
            .unwrap();
        assert_eq!(sin_meta.dll, "ucrtbase.dll");
        assert_eq!(sin_meta.arg_count, 1);
        assert_eq!(sin_meta.int_arg_count(), 0);
        assert_eq!(sin_meta.fp_args, 1);
        assert!(sin_meta.has_fp_ret);

        let qsort_meta = reg
            .resolve("api-ms-win-crt-utility-l1-1-0.dll", "qsort")
            .unwrap();
        assert_eq!(qsort_meta.arg_kinds[3], Win32ArgKind::Callback);
        assert!(qsort_meta.ret_kind.is_none());

        let printf_meta = reg
            .resolve("api-ms-win-crt-stdio-l1-1-0.dll", "printf")
            .unwrap();
        assert!(printf_meta.is_variadic);

        let dx = reg
            .resolve("d3d11.dll", "D3D11CreateDeviceAndSwapChain")
            .unwrap();
        assert_eq!(dx.arg_count, 12);
        assert_eq!(dx.tier, ThunkTier::V30Media);

        let cw = reg.resolve("user32.dll", "CreateWindowExW").unwrap();
        assert_eq!(cw.arg_kinds[1], Win32ArgKind::WStr);

        let gdi = reg.resolve("gdi32.dll", "BitBlt").unwrap();
        assert_eq!(gdi.arg_count, 9);

        let mm = reg.resolve("winmm.dll", "timeGetTime").unwrap();
        assert_eq!(mm.ret_kind, Some(Win32ArgKind::U32));

        assert!(reg.resolve("dxgi.dll", "CreateDXGIFactory1").is_ok());
        assert!(matches!(
            reg.resolve("kernel32.dll", "NoSuchApiExists"),
            Err(ThunkError::Unregistered { .. })
        ));
        assert!(matches!(
            reg.resolve("api-ms-win-crt-stdio-l1-1-0.dll", "NoSuchCrtApi"),
            Err(ThunkError::Unregistered { .. })
        ));
    }

    #[test]
    fn covers_all_default_thunk_registry_entries() {
        let thunks = crate::thunk::ThunkRegistry::with_defaults();
        let meta = Win32MetaRegistry::with_defaults();
        let spot_checks = [
            ("kernel32.dll", "ExitProcess"),
            ("kernel32.dll", "GetStdHandle"),
            ("kernel32.dll", "ReadFile"),
            ("kernel32.dll", "WriteFile"),
            ("kernel32.dll", "CreateFileA"),
            ("kernel32.dll", "CloseHandle"),
            ("kernel32.dll", "GetCommandLineA"),
            ("kernel32.dll", "GetCommandLineW"),
            ("kernel32.dll", "GetEnvironmentVariableA"),
            ("kernel32.dll", "GetProcessHeap"),
            ("kernel32.dll", "HeapAlloc"),
            ("kernel32.dll", "HeapReAlloc"),
            ("kernel32.dll", "HeapFree"),
            ("kernel32.dll", "VirtualAlloc"),
            ("kernel32.dll", "VirtualProtect"),
            ("kernel32.dll", "VirtualFree"),
            ("kernel32.dll", "GetModuleHandleA"),
            ("kernel32.dll", "GetProcAddress"),
            ("kernel32.dll", "LoadLibraryA"),
            ("kernel32.dll", "LoadLibraryExA"),
            ("kernel32.dll", "FreeLibrary"),
            ("kernel32.dll", "TlsAlloc"),
            ("kernel32.dll", "TlsGetValue"),
            ("kernel32.dll", "TlsSetValue"),
            ("kernel32.dll", "TlsFree"),
            ("kernel32.dll", "InitializeCriticalSection"),
            ("kernel32.dll", "EnterCriticalSection"),
            ("kernel32.dll", "LeaveCriticalSection"),
            ("kernel32.dll", "DeleteCriticalSection"),
            ("kernel32.dll", "GetLastError"),
            ("kernel32.dll", "SetLastError"),
            ("kernel32.dll", "Sleep"),
            ("kernel32.dll", "GetTickCount64"),
            ("kernel32.dll", "QueryPerformanceCounter"),
            ("kernel32.dll", "MultiByteToWideChar"),
            ("kernel32.dll", "WideCharToMultiByte"),
            ("msvcrt.dll", "qsort"),
            ("msvcrt.dll", "fprintf"),
            ("msvcrt.dll", "printf"),
            ("msvcrt.dll", "__iob_func"),
            ("ucrtbase.dll", "__acrt_iob_func"),
            ("ucrtbase.dll", "_initterm_e"),
            ("api-ms-win-crt-convert-l1-1-0.dll", "mbrtowc"),
            ("api-ms-win-crt-convert-l1-1-0.dll", "wcrtomb"),
            ("api-ms-win-crt-filesystem-l1-1-0.dll", "_lock_file"),
            ("api-ms-win-crt-filesystem-l1-1-0.dll", "_unlock_file"),
            ("api-ms-win-crt-heap-l1-1-0.dll", "_set_new_mode"),
            ("api-ms-win-crt-locale-l1-1-0.dll", "_configthreadlocale"),
            ("api-ms-win-crt-private-l1-1-0.dll", "__intrinsic_setjmp"),
            ("api-ms-win-crt-runtime-l1-1-0.dll", "_seh_filter_exe"),
            (
                "api-ms-win-crt-runtime-l1-1-0.dll",
                "_set_invalid_parameter_handler",
            ),
            ("dxgi.dll", "CreateDXGIFactory1"),
            ("d3d11.dll", "D3D11CreateDeviceAndSwapChain"),
            ("xaudio2_9.dll", "XAudio2Create"),
        ];
        for (dll, sym) in spot_checks {
            assert!(meta.resolve(dll, sym).is_ok(), "missing {dll}!{sym}");
        }
        assert!(
            meta.count_by_tier(ThunkTier::V20Console)
                >= thunks.count_by_tier(ThunkTier::V20Console)
        );
        assert!(
            meta.count_by_tier(ThunkTier::V25Runtime)
                >= thunks.count_by_tier(ThunkTier::V25Runtime)
        );
        assert!(
            meta.count_by_tier(ThunkTier::V30Media) >= thunks.count_by_tier(ThunkTier::V30Media)
        );
        assert!(is_api_ms_crt_forwarder("API-MS-WIN-CRT-HEAP-L1-1-0.DLL"));
        assert!(!is_api_ms_crt_forwarder("win_helper_dll.dll"));
        assert!(is_known_os_dll("kernel32.dll"));
        assert!(!is_known_os_dll("win_helper_dll.dll"));
        assert_eq!(
            canonical_win32_dll("api-ms-win-crt-stdio-l1-1-0.dll"),
            "ucrtbase.dll"
        );
    }
}
