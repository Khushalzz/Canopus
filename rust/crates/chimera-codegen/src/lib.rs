//! Chimera native AArch64 AOT code generation crate.
//!
//! - **Active default backend (`cranelift_backend`)**: lowers `chimera_ir::Program`
//!   to Cranelift IR and emits genuine native AArch64 ELF `.o` machine code via
//!   `cranelift-object`, with scalable Tarjan-SCC region-based modular compilation
//!   (`region`) and flat `.data.rel.ro` O(log N) PC dispatch, then links with
//!   `cranelift_rt` into a static Linux ARM64 ELF or 16 KiB-aligned Android ARM64 PIE.
//! - **Legacy reference backend (`legacy_asm`)**: preserved handwritten AArch64
//!   assembly emitter (`emit_aarch64`), selectable only via explicit opt-in
//!   (`--backend legacy-asm`); never used as a silent fallback.
#![forbid(unsafe_code)]

pub mod cranelift_backend;
pub mod cranelift_rt;
pub mod legacy_asm;
pub mod region;
mod runtime;
pub mod sha256;
mod startup;

pub use cranelift_backend::{
    compile_aarch64_object, compile_native_object, compile_streaming_native_object,
    expected_elf_machine, link_aarch64_binary, link_aarch64_binary_with_opts,
    link_native_binary_with_opts, read_cgroup_memory_bytes, read_peak_rss_kib,
    validate_elf_exe_bytes, velocity_region_cache_key, velocity_region_cache_key_for_isa,
    velocity_region_cache_key_semantic, velocity_semantic_abi_hash, CraneliftArtifact,
    CraneliftConfig, LinkOptions, NativeTarget, VelocityTelemetry, VELOCITY_IR_SCHEMA_VERSION,
    VELOCITY_RUNTIME_ABI_VERSION,
};
pub use legacy_asm::emit_aarch64;
pub use region::{
    hash_region_blocks, partition_cfg_nodes, partition_program, tarjan_scc, CfgNodeInfo,
    CompilationRegion, Endianness, IsaProfile, RegionPlan,
};
