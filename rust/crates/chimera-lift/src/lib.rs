#![forbid(unsafe_code)]
//! Pure-Rust x86-64 ELF64 / Windows PE32+ loader and SSA lifter into `chimera-ir`.

pub mod lifter;
pub mod loader;
mod lower;
pub mod x86_decode;

pub use lifter::{lift_image, IndirectDispatchTable, LiftConfig, LiftError, LiftResult};
pub use loader::{load_binary, BinaryFormat, BoundImport, LoadError, LoadedImage};
pub use x86_decode::{decode_one, Cond, DecodedInsn, Op, Reg64};
