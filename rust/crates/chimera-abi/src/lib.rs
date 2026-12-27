//! `chimera-abi` — OS ABI adaptation, Win32 DLL thunking, sandboxed Windows
//! environment, TSO/SEH concurrency primitives (v2.5), and Android graphics/audio
//! bridge contracts (v3.0).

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
pub use win_env::{RegValue, VirtualDrive, VirtualRegistry, WinEnvError};
