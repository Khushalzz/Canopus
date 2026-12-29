#![forbid(unsafe_code)]
//! Pure-Rust Win32 runtime layer backing `chimera-abi` thunks.

pub mod aegis;
pub mod dll;
pub mod fs;
pub mod memory;
pub mod threading;

pub use dll::{DllError, DllLoader, ModuleHandle};
pub use fs::{FileError, FileHandle, OpenDisposition, WinFileTable};
pub use memory::{MemError, PageProtect, VirtualHeap};
pub use threading::{CriticalSection, InterlockedCounter, SehDispatcher};

pub use aegis::{
    AegisError, FdOpenFlags, FutexTable, GuestMemorySpace, GuestProcess, GuestProt, VirtualFdTable,
};
