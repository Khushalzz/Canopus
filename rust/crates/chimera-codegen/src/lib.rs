//! Chimera native AArch64 AOT code generation crate.
//!
//! - **Active default backend (`cranelift_backend`)**: lowers `chimera_ir::Program`
//!   to Cranelift IR and emits genuine native AArch64 ELF `.o` machine code via
//!   `cranelift-object`, then links with `cranelift_rt` into a static Linux ARM64
//!   ELF or 16 KiB-aligned Android ARM64 PIE.
//! - **Legacy reference backend (`legacy_asm`)**: preserved handwritten AArch64
//!   assembly emitter (`emit_aarch64`), selectable only via explicit opt-in
//!   (`--backend legacy-asm`); never used as a silent fallback.
#![forbid(unsafe_code)]

pub mod cranelift_backend;
pub mod cranelift_rt;
pub mod legacy_asm;
mod runtime;
mod startup;

pub use cranelift_backend::{
    compile_aarch64_object, link_aarch64_binary, link_aarch64_binary_with_opts, CraneliftArtifact,
    CraneliftConfig, LinkOptions,
};
pub use legacy_asm::emit_aarch64;
