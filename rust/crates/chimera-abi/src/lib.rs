//! `chimera-abi` — OS ABI adaptation, Win32 DLL thunking, sandboxed Windows
//! environment, TEB/PEB/TLS layout builders, TSO/SEH concurrency primitives,
//! and Android media contracts.

#![forbid(unsafe_code)]

pub mod com_vtable;
pub mod concurrency;
pub mod media;
pub mod thunk;
pub mod win32_meta;
pub mod win_env;

pub use com_vtable::{
    build_abi_bridge_plan, lookup_com_method, lookup_com_slot, AbiArgBridge, AbiArgLocation,
    ComMethodDesc, COM_VTABLES,
};
pub use concurrency::{barrier_for_x86_op, Arm64Barrier, SehEntry, SehTable, X86MemOp};
pub use media::{
    AudioFormat, AudioSink, InputEvent, MediaError, NullSurfaceBridge, ShaderSourceKind,
    ShaderTranslator, SpirvModule, SurfaceBridge, SurfaceDescriptor,
};
pub use thunk::{ThunkError, ThunkId, ThunkRegistry, ThunkSpec, ThunkTier};
pub use win32_meta::{
    canonical_win32_dll, is_api_ms_crt_forwarder, is_api_ms_forwarder, is_known_os_dll,
    normalize_dll_name, Win32ApiMeta, Win32ArgKind, Win32MetaRegistry,
};
pub use win_env::{
    LinuxTlsBlock, RegValue, VirtualDrive, VirtualRegistry, WinEnvError, WindowsTebPeb,
};

/// Start of the reserved Win64 dynamic GetProcAddress stub range.
pub const WIN32_DYNAMIC_STUB_BASE: u64 = 0x7008_0000;
/// Exclusive end of the reserved Win64 dynamic GetProcAddress stub range.
pub const WIN32_DYNAMIC_STUB_END: u64 = 0x7010_0000;
