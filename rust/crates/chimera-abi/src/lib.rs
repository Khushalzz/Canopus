//! `chimera-abi` — OS ABI adaptation, Win32 DLL thunking, sandboxed Windows
//! environment, TEB/PEB/TLS layout builders, TSO/SEH concurrency primitives,
//! and Android graphics/audio bridge contracts.

#![forbid(unsafe_code)]

pub mod concurrency;
pub mod media;
pub mod thunk;
pub mod win_env;

pub use concurrency::{barrier_for_x86_op, Arm64Barrier, SehEntry, SehTable, X86MemOp};
pub use media::{
    AudioFormat, AudioSink, InputEvent, MediaError, NullSurfaceBridge, ShaderSourceKind,
    ShaderTranslator, SpirvModule, SurfaceBridge, SurfaceDescriptor,
};
pub use thunk::{ThunkError, ThunkId, ThunkRegistry, ThunkSpec, ThunkTier};
pub use win_env::{
    LinuxTlsBlock, RegValue, VirtualDrive, VirtualRegistry, WinEnvError, WindowsTebPeb,
};
