//! `chimera-ir` — shared architectural state and typed guest IR for the v2 recompiler.
//!
//! The IR mirrors the Python reference contract (`v2/lifter/chimera/ir/schema.py`) so
//! Python-lifted programs can be exported to JSON, loaded in Rust and either
//! interpreted (differential oracle) or lowered to native code by `chimera-codegen`.
//!
//! Design rules:
//! - Architectural state is explicit: register values carry a defined-bit mask,
//!   flags are `Option<bool>` (undefined is a first-class state), guest memory is
//!   bounded with per-region permissions, and every fault is an explicit error.
//! - No `unsafe` code.

#![forbid(unsafe_code)]

pub mod abi;
pub mod cpuid;
pub mod f80;
pub mod interp;
pub mod ir;
pub mod state;

pub use abi::CallingConvention;
pub use cpuid::{eval_cpuid, eval_xgetbv, VIRTUAL_XCR0};
pub use f80::{F80Cmp, F80};
pub use interp::{evaluate, EvalOptions, EvalResult};
pub use ir::{PureLeafAbi, 
    Atom, Block, ConstValue, Effect, ExternalStub, GuestGlobalImport, GuestPluginExport,
    GuestPluginModule, Key, ProcessEntry, Program, RegDecl, Segment, Stack, StubAbi, Terminator,
    Ty, VRegDecl, Value,
};
pub use state::{ArchState, Fault, Flag, Flags, GuestMemory, MemoryPerms, RegSlot, WritePolicy};
