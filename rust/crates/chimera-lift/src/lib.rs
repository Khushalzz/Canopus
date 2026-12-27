#![forbid(unsafe_code)]
//! Pure-Rust x86-64 ELF64 / Windows PE32+ loader and SSA lifter into `chimera-ir`.

pub mod lifter;
pub mod loader;
pub mod x86_decode;

pub use lifter::{IndirectDispatchTable, LiftConfig, LiftError, LiftResult, lift_image};
pub use loader::{BinaryFormat, BoundImport, LoadedImage, LoadError, load_binary};
pub use x86_decode::{Cond, DecodedInsn, Op, Reg64, decode_one};
