//! Native Cranelift AOT AArch64 backend for Chimera IR.
//!
//! Lowers `chimera_ir::Program` -> Cranelift IR -> native AArch64 machine code
//! ELF `.o` via `cranelift-object` (works on x86-64 and AArch64 hosts alike),
//! and links with the generated runtime support into a static Linux ARM64 ELF
//! or 16 KiB page-aligned Android ARM64 PIE executable.

use crate::cranelift_rt::{
    emit_runtime_c, flag_index, MAX_REGS, MAX_VREGS, VM_FLAGS_OFF, VM_FS_BASE_OFF, VM_GS_BASE_OFF,
    VM_MXCSR_OFF, VM_REGS_OFF, VM_VREGS_OFF,
};
use crate::region::{hash_region_blocks, partition_program, CompilationRegion, RegionPlan};
use chimera_ir::{Atom, ConstValue, Effect, Key, Program, Terminator, Ty};
use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{
    types, AbiParam, Block as ClBlock, BlockArg, InstBuilder, MemFlags, StackSlot, StackSlotData,
    StackSlotKind, Value as ClValue,
};
use cranelift_codegen::settings::{self, Configurable};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext};
use cranelift_module::{DataDescription, FuncId, Linkage, Module};
use cranelift_object::{ObjectBuilder, ObjectModule};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Instant;
use target_lexicon::Triple;

/// Native destination architecture for the Cranelift AOT backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NativeTarget {
    /// Static Linux AArch64 ELF (`aarch64-unknown-linux-musl`).
    Aarch64Linux,
    /// 16 KiB page-aligned Android ARM64 PIE (`aarch64-linux-android`).
    Aarch64Android,
    /// Static Linux RV64GC ELF (`riscv64gc-unknown-linux-gnu` / musl).
    Riscv64Linux,
    /// Static Linux x86-64 ELF (`x86_64-unknown-linux-musl`), used for reverse translation.
    X86_64Linux,
}

impl NativeTarget {
    /// Parse a user-facing target name (GNU, musl, or canonical triple spelling).
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "aarch64-linux-musl"
            | "aarch64-unknown-linux-musl"
            | "aarch64-linux-gnu"
            | "aarch64-unknown-linux-gnu"
            | "arm64-linux-gnu"
            | "arm64-linux-musl"
            | "arm64-unknown-linux-gnu" => Ok(Self::Aarch64Linux),
            "aarch64-linux-android" => Ok(Self::Aarch64Android),
            "riscv64-linux-gnu"
            | "riscv64-unknown-linux-gnu"
            | "riscv64gc-unknown-linux-gnu"
            | "riscv64gc-linux-gnu"
            | "riscv64-linux-musl"
            | "riscv64-unknown-linux-musl"
            | "riscv64gc-unknown-linux-musl"
            | "riscv64gc-linux-musl" => Ok(Self::Riscv64Linux),
            "x86_64-linux-gnu"
            | "x86_64-unknown-linux-gnu"
            | "x86_64-linux-musl"
            | "x86_64-unknown-linux-musl"
            | "amd64-linux-gnu"
            | "amd64-linux-musl" => Ok(Self::X86_64Linux),
            other => Err(format!(
                "unsupported native target {other} (supported: aarch64-linux-musl, aarch64-linux-android, riscv64-linux-gnu, riscv64-linux-musl, x86_64-linux-gnu, x86_64-linux-musl)"
            )),
        }
    }

    /// Canonical Cranelift/target-lexicon triple string.
    pub fn cranelift_triple(self) -> &'static str {
        match self {
            Self::Aarch64Linux => "aarch64-unknown-linux-musl",
            Self::Aarch64Android => "aarch64-linux-android",
            Self::Riscv64Linux => "riscv64gc-unknown-linux-musl",
            Self::X86_64Linux => "x86_64-unknown-linux-musl",
        }
    }

    /// Zig `-target` triple for cross-linking.
    pub fn zig_target(self) -> &'static str {
        match self {
            Self::Aarch64Linux | Self::Aarch64Android => "aarch64-linux-musl",
            Self::Riscv64Linux => "riscv64-linux-musl",
            Self::X86_64Linux => "x86_64-linux-musl",
        }
    }

    /// ELF `e_machine` value expected in emitted and linked objects.
    pub fn elf_machine(self) -> u16 {
        match self {
            Self::Aarch64Linux | Self::Aarch64Android => 183, // EM_AARCH64
            Self::Riscv64Linux => 243,                        // EM_RISCV
            Self::X86_64Linux => 62,                          // EM_X86_64
        }
    }

    pub fn is_android(self) -> bool {
        matches!(self, Self::Aarch64Android)
    }

    pub fn is_riscv64(self) -> bool {
        matches!(self, Self::Riscv64Linux)
    }

    /// Short human-readable architecture label used in CLI diagnostics.
    pub fn arch_label(self) -> &'static str {
        match self {
            Self::Aarch64Linux | Self::Aarch64Android => "aarch64",
            Self::Riscv64Linux => "riscv64",
            Self::X86_64Linux => "x86_64",
        }
    }
}

/// VELOCITY IR schema identity folded into per-region object cache keys.
pub const VELOCITY_IR_SCHEMA_VERSION: &str = "chimera-ir-v2.5";
/// VELOCITY runtime ABI identity folded into per-region object cache keys.
pub const VELOCITY_RUNTIME_ABI_VERSION: &str = "canopus-rt-abi-v3.1";

/// Stage-level timing, cache, and memory telemetry collected during VELOCITY compilation.
#[derive(Debug, Clone, Default)]
pub struct VelocityTelemetry {
    /// Time spent in Tarjan-SCC region partitioning (ms).
    pub partition_ms: u64,
    /// Time spent compiling/loading Cranelift native objects (ms).
    pub compile_ms: u64,
    /// Total Chimera IR basic blocks compiled.
    pub total_blocks: usize,
    /// Number of Tarjan-SCC compilation regions.
    pub region_count: usize,
    /// Regions satisfied from the deterministic disk-spilled object cache.
    pub cache_hits: usize,
    /// Regions freshly lowered and compiled into native object files.
    pub cache_misses: usize,
    /// Total bytes across disk-spilled per-region `.o` files.
    pub spilled_object_bytes: u64,
    /// Process peak RSS (`VmHWM` from `/proc/self/status`) in KiB, or 0 if unavailable.
    pub peak_rss_kib: u64,
    /// Current cgroup memory usage in bytes, or 0 if unavailable.
    pub cgroup_memory_bytes: u64,
    /// Number of corrupted/truncated cached region `.o` files detected and rebuilt.
    pub corrupt_cache_recoveries: usize,
    /// Effective parallel worker count (`--jobs`, default 1).
    pub jobs: usize,
    /// Proof-gated reuse: total pure relocation-free leaf regions eligible for SMT checking.
    pub proof_eligible_regions: usize,
    /// Proof-gated reuse: exact canonical-IR/byte hits (no Z3 needed).
    pub proof_exact_byte_hits: usize,
    /// Proof-gated reuse: non-identical regions proven UNSAT by Z3 whose target `.o` was reused.
    pub proof_semantic_hits: usize,
    /// Proof-gated reuse: candidates rejected by Z3 SAT.
    pub proof_sat_fallbacks: usize,
    /// Proof-gated reuse: candidates rejected by Z3 unknown/timeout/error.
    pub proof_unknown_or_timeout_fallbacks: usize,
    /// Proof-gated reuse: ineligible regions (mem/call/syscall/multi-block/stack/PC).
    pub proof_ineligible_fallbacks: usize,
    /// Proof-gated reuse: cumulative Z3 proof verification wall time (ms).
    pub proof_overhead_ms: u64,
    /// Proof-gated reuse: total target `.o` bytes reused via exact or semantic hits.
    pub proof_reused_obj_bytes: u64,
    /// Proof-gated reuse: regions where Cranelift codegen was avoided via reuse.
    pub proof_codegen_avoided_regions: usize,
}

/// Read process peak RSS (`VmHWM` in KiB) from `/proc/self/status`.
pub fn read_peak_rss_kib() -> u64 {
    let Ok(text) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            if let Some(num) = rest.split_whitespace().next() {
                if let Ok(v) = num.parse::<u64>() {
                    return v;
                }
            }
        }
    }
    0
}

/// Read cgroup current memory usage in bytes (cgroup v2 or v1 fallback).
pub fn read_cgroup_memory_bytes() -> u64 {
    for path in [
        "/sys/fs/cgroup/memory.current",
        "/sys/fs/cgroup/memory/memory.usage_in_bytes",
    ] {
        if let Ok(text) = fs::read_to_string(path) {
            if let Ok(v) = text.trim().parse::<u64>() {
                return v;
            }
        }
    }
    0
}

/// Deterministic per-region object cache key folding target triple, opt level,
/// IR schema version, runtime ABI version, region ID, and canonical region content hash.
pub fn velocity_region_cache_key(
    target_triple: &str,
    opt_level: &str,
    region_id: usize,
    content_hash: u64,
) -> String {
    velocity_region_cache_key_for_isa(
        &crate::region::IsaProfile::x86_64_linux(),
        target_triple,
        opt_level,
        region_id,
        content_hash,
    )
}

/// ISA-neutral per-region object cache key folding guest ISA profile (name, address width,
/// endianness, min instruction alignment, ABI key), target triple, opt level, IR schema
/// version, runtime ABI version, region ID, and canonical region content hash.
pub fn velocity_region_cache_key_for_isa(
    guest_isa: &crate::region::IsaProfile,
    target_triple: &str,
    opt_level: &str,
    region_id: usize,
    content_hash: u64,
) -> String {
    let fnv_mix = |seed: u64, parts: &[&[u8]]| -> u64 {
        let mut h = seed;
        for part in parts {
            for &b in *part {
                h ^= b as u64;
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
            h ^= 0xff;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h
    };
    let isa_tag = guest_isa.cache_tag();
    let id_bytes = (region_id as u64).to_le_bytes();
    let hash_bytes = content_hash.to_le_bytes();
    let h1 = fnv_mix(
        0xcbf2_9ce4_8422_2325,
        &[
            isa_tag.as_bytes(),
            target_triple.as_bytes(),
            opt_level.as_bytes(),
            VELOCITY_IR_SCHEMA_VERSION.as_bytes(),
            VELOCITY_RUNTIME_ABI_VERSION.as_bytes(),
            &id_bytes,
            &hash_bytes,
        ],
    );
    let h2 = fnv_mix(
        0x8422_2325_cbf2_9ce4,
        &[
            &hash_bytes,
            &id_bytes,
            VELOCITY_RUNTIME_ABI_VERSION.as_bytes(),
            VELOCITY_IR_SCHEMA_VERSION.as_bytes(),
            opt_level.as_bytes(),
            target_triple.as_bytes(),
            isa_tag.as_bytes(),
        ],
    );
    format!("vreg_{region_id:05}_{h1:016x}_{h2:016x}")
}

/// Streaming FNV-1a hasher over the program's semantic import & ABI metadata
/// (register layout, external bridge stubs, global data imports, plugin DSOs, runtime mode).
pub fn velocity_semantic_abi_hash(shell: &Program) -> u64 {
    struct FnvWriter(u64);
    impl std::fmt::Write for FnvWriter {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            for b in s.as_bytes() {
                self.0 ^= *b as u64;
                self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
            }
            Ok(())
        }
    }
    let mut w = FnvWriter(0xcbf2_9ce4_8422_2325);
    let _ = std::fmt::write(
        &mut w,
        format_args!(
            "lr={};bbckpt={};regs={:?};vregs={:?};stubs={:?};gimps={:?};plugs={:?};fs={:#x}",
            shell.linux_runtime,
            std::env::var("CHIMERA_EMIT_BLOCK_CHECKPOINTS").as_deref() == Ok("1"),
            shell.registers,
            shell.vector_registers,
            shell.external_stubs,
            shell.guest_imports,
            shell.plugin_modules,
            shell.initial_fs_base,
        ),
    );
    w.0
}

/// Semantic per-region object cache key folding guest ISA profile, target triple, opt level,
/// semantic import/ABI hash, IR schema version, runtime ABI version, region ID, and content hash.
pub fn velocity_region_cache_key_semantic(
    guest_isa: &crate::region::IsaProfile,
    target_triple: &str,
    opt_level: &str,
    semantic_abi_hash: u64,
    region_id: usize,
    content_hash: u64,
) -> String {
    let mut h = crate::sha256::Sha256::new();
    h.update_len_prefixed("domain", b"canopus-velocity-region-v2");
    h.update_len_prefixed("compiler_pkg_ver", env!("CARGO_PKG_VERSION").as_bytes());
    h.update_len_prefixed("ir_schema", VELOCITY_IR_SCHEMA_VERSION.as_bytes());
    h.update_len_prefixed("rt_abi", VELOCITY_RUNTIME_ABI_VERSION.as_bytes());
    h.update_len_prefixed("guest_isa", guest_isa.cache_tag().as_bytes());
    h.update_len_prefixed("target_triple", target_triple.as_bytes());
    h.update_len_prefixed("opt_level", opt_level.as_bytes());
    h.update_len_prefixed("semantic_abi_hash", &semantic_abi_hash.to_le_bytes());
    h.update_len_prefixed("region_id", &(region_id as u64).to_le_bytes());
    h.update_len_prefixed("content_hash", &content_hash.to_le_bytes());
    let hex = h.finalize_hex();
    format!("vreg_{region_id:05}_{}", &hex[..32])
}

/// Expected ELF `e_machine` constant for a `NativeTarget`.
pub fn expected_elf_machine(target: NativeTarget) -> u16 {
    match target {
        NativeTarget::Aarch64Linux | NativeTarget::Aarch64Android => 183, // EM_AARCH64
        NativeTarget::Riscv64Linux => 243,                                // EM_RISCV
        NativeTarget::X86_64Linux => 62,                                  // EM_X86_64
    }
}

/// Validate ELF64 little-endian relocatable `.o` bytes including `e_machine` and section bounds.
fn validate_elf_obj_bytes(bytes: &[u8], expected_e_machine: u16) -> bool {
    let len = bytes.len();
    if len < 64 {
        return false;
    }
    if &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 {
        return false;
    }
    let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    if e_type != 1 || e_machine != expected_e_machine {
        return false;
    }
    let e_shoff = match bytes[40..48].try_into() {
        Ok(b) => u64::from_le_bytes(b) as usize,
        Err(_) => return false,
    };
    let e_shentsize = u16::from_le_bytes([bytes[58], bytes[59]]) as usize;
    let e_shnum = u16::from_le_bytes([bytes[60], bytes[61]]) as usize;
    if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 {
        return false;
    }
    let Some(sh_total) = e_shentsize.checked_mul(e_shnum) else {
        return false;
    };
    let Some(sh_end) = e_shoff.checked_add(sh_total) else {
        return false;
    };
    if sh_end > len {
        return false;
    }
    for i in 0..e_shnum {
        let off = e_shoff + i * e_shentsize;
        let sh_type = u32::from_le_bytes([
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]);
        let sh_offset = match bytes[off + 24..off + 32].try_into() {
            Ok(b) => u64::from_le_bytes(b) as usize,
            Err(_) => return false,
        };
        let sh_size = match bytes[off + 32..off + 40].try_into() {
            Ok(b) => u64::from_le_bytes(b) as usize,
            Err(_) => return false,
        };
        if sh_type != 8 {
            let Some(sec_end) = sh_offset.checked_add(sh_size) else {
                return false;
            };
            if sec_end > len {
                return false;
            }
        }
    }
    true
}

/// Validate ELF64 little-endian executable or shared library bytes including `e_machine` and phdr bounds.
pub fn validate_elf_exe_bytes(bytes: &[u8], expected_e_machine: u16, shared_lib: bool) -> bool {
    let len = bytes.len();
    if len < 64 {
        return false;
    }
    if &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 {
        return false;
    }
    let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    let type_ok = if shared_lib {
        e_type == 3 // ET_DYN
    } else {
        e_type == 2 || e_type == 3 // ET_EXEC or PIE ET_DYN
    };
    if !type_ok || e_machine != expected_e_machine {
        return false;
    }
    let e_phoff = match bytes[32..40].try_into() {
        Ok(b) => u64::from_le_bytes(b) as usize,
        Err(_) => return false,
    };
    let e_phentsize = u16::from_le_bytes([bytes[54], bytes[55]]) as usize;
    let e_phnum = u16::from_le_bytes([bytes[56], bytes[57]]) as usize;
    if e_phoff == 0 || e_phentsize < 56 || e_phnum == 0 {
        return false;
    }
    let Some(ph_total) = e_phentsize.checked_mul(e_phnum) else {
        return false;
    };
    let Some(ph_end) = e_phoff.checked_add(ph_total) else {
        return false;
    };
    ph_end <= len
}

fn set_private_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("create dir {}: {e}", dir.display()))?;
    set_private_mode(dir, 0o700);
    Ok(())
}

fn make_private_staging_dir(cache_root: &Path) -> Result<PathBuf, String> {
    let base = cache_root.join("staging");
    ensure_private_dir(&base)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = base.join(format!("build_{}_{}", std::process::id(), nanos));
    ensure_private_dir(&dir)?;
    Ok(dir)
}

fn atomic_publish_private(final_path: &Path, tmp_path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(tmp_path, bytes)
        .map_err(|e| format!("write temp cache {}: {e}", tmp_path.display()))?;
    set_private_mode(tmp_path, 0o600);
    fs::rename(tmp_path, final_path).map_err(|e| {
        let _ = fs::remove_file(tmp_path);
        format!("commit cache {}: {e}", final_path.display())
    })
}

/// Read a cached region `.o` ONCE into memory, validate ELF64 + `e_machine` + full-file SHA-256
/// against its `.o.sha256` sidecar, and materialize the exact verified bytes into a private
/// per-build staging directory so downstream linking has zero verify-then-reopen TOCTOU race.
fn read_verified_cached_elf_obj(
    rdir: &Path,
    key: &str,
    expected_e_machine: u16,
    staging_dir: &Path,
) -> Option<(PathBuf, u64, String)> {
    let obj_path = rdir.join(format!("{key}.o"));
    let sha_path = rdir.join(format!("{key}.o.sha256"));
    let bytes = fs::read(&obj_path).ok()?;
    if !validate_elf_obj_bytes(&bytes, expected_e_machine) {
        return None;
    }
    let expected_hex = fs::read_to_string(&sha_path).ok()?;
    let expected_hex = expected_hex.trim();
    if expected_hex.len() != 64 {
        return None;
    }
    let actual_hex = crate::sha256::sha256_hex(&bytes);
    if actual_hex != expected_hex {
        return None;
    }
    let staged = staging_dir.join(format!("{key}.o"));
    fs::write(&staged, &bytes).ok()?;
    set_private_mode(&staged, 0o600);
    Some((staged, bytes.len() as u64, actual_hex))
}

/// Atomically publish a newly compiled region `.o` + `.o.sha256` digest sidecar into `rdir`,
/// and write the exact bytes into the private `staging_dir` for race-free linking.
fn publish_cached_elf_obj(
    rdir: &Path,
    key: &str,
    bytes: &[u8],
    staging_dir: &Path,
    worker_id: usize,
    idx: usize,
) -> Result<(PathBuf, String), String> {
    let pid = std::process::id();
    let digest = crate::sha256::sha256_hex(bytes);
    let obj_path = rdir.join(format!("{key}.o"));
    let sha_path = rdir.join(format!("{key}.o.sha256"));
    let obj_tmp = rdir.join(format!("{key}.o.{pid}.{worker_id}.{idx}.tmp"));
    let sha_tmp = rdir.join(format!("{key}.o.sha256.{pid}.{worker_id}.{idx}.tmp"));

    let _ = atomic_publish_private(&obj_path, &obj_tmp, bytes);
    let _ = atomic_publish_private(&sha_path, &sha_tmp, format!("{digest}\n").as_bytes());

    let staged = staging_dir.join(format!("{key}.o"));
    fs::write(&staged, bytes)
        .map_err(|e| format!("write staged region obj {}: {e}", staged.display()))?;
    set_private_mode(&staged, 0o600);
    Ok((staged, digest))
}

/// Configuration for the native Cranelift AOT backend.
#[derive(Debug, Clone)]
pub struct CraneliftConfig {
    /// Legacy alias: emit position-independent code targeting `aarch64-linux-android` PIE.
    /// When true this overrides `target` with [`NativeTarget::Aarch64Android`].
    pub android: bool,
    /// Native destination target (default: static Linux AArch64).
    pub target: NativeTarget,
    /// Cranelift optimization level (`"none"`, `"speed"`, `"speed_and_size"`).
    pub opt_level: &'static str,
    /// Maximum Chimera IR blocks per compiled Cranelift region function.
    /// Default: `256` (scalable Tarjan-SCC modular AOT). Set `0` for legacy single-function mode.
    pub region_budget: usize,
    /// Optional directory for VELOCITY disk-spilled per-region `.o` caching and selective invalidation.
    /// When `Some(dir)` and `region_count > 1`, each Tarjan-SCC region is compiled into its own
    /// bounded `ObjectModule`, spilled immediately to `<dir>/velocity_regions/<key>.o`, and reused
    /// across incremental rebuilds.
    pub cache_dir: Option<PathBuf>,
    /// Guest ISA profile folded into per-region cache keys (ASCENSION ISA-neutral streaming).
    pub guest_isa: crate::region::IsaProfile,
    /// Bounded parallel region compilation workers (`--jobs N`, default `1`, clamped to `1..=16`).
    pub jobs: usize,
    /// Optional directory for opt-in Z3 proof-gated cross-ELF pure-leaf `.o` reuse (`--proof-reuse-cache`).
    pub proof_reuse_cache: Option<PathBuf>,
    /// Z3 per-pair equivalence proof timeout in ms (`--proof-reuse-timeout-ms`, default 2000).
    pub proof_reuse_timeout_ms: u64,
    /// Path to standalone Z3 verifier script (`tools/z3_leaf_equiv.py`).
    pub proof_reuse_verifier: Option<PathBuf>,
}

impl Default for CraneliftConfig {
    fn default() -> Self {
        Self {
            android: false,
            target: NativeTarget::Aarch64Linux,
            opt_level: "speed",
            region_budget: 256,
            cache_dir: None,
            guest_isa: crate::region::IsaProfile::default(),
            jobs: 1,
            proof_reuse_cache: None,
            proof_reuse_timeout_ms: 2000,
            proof_reuse_verifier: None,
        }
    }
}

impl CraneliftConfig {
    /// Resolve the effective target, honouring the legacy `android` flag.
    pub fn resolved_target(&self) -> NativeTarget {
        if self.android {
            NativeTarget::Aarch64Android
        } else {
            self.target
        }
    }
}

/// Output of Cranelift AOT compilation before final linking.
#[derive(Debug, Clone)]
pub struct CraneliftArtifact {
    /// Native AArch64 ELF relocatable object bytes produced by `cranelift-object`.
    pub object_bytes: Vec<u8>,
    /// Matching C runtime support source to compile and link with `object_bytes`.
    pub runtime_c: String,
    /// Target triple string (`aarch64-unknown-linux-musl` or `aarch64-linux-android`).
    pub target_triple: String,
    /// Number of lowered Chimera IR basic blocks.
    pub block_count: usize,
    /// Number of independently compiled Cranelift region functions.
    pub region_count: usize,
    /// Deterministic FNV-1a content hashes for each compiled region.
    pub region_hashes: Vec<u64>,
    /// Additional disk-spilled per-region `.o` files produced by VELOCITY region caching.
    pub extra_object_paths: Vec<PathBuf>,
    /// Stage-level timing, cache, and memory telemetry.
    pub telemetry: VelocityTelemetry,
    /// Ordered `(region_cache_key, obj_sha256_hex)` for every validated region object.
    pub validated_region_digests: Vec<(String, String)>,
    /// Private per-build staging directory holding verified `.o` copies (no TOCTOU reopen race).
    pub staging_dir: Option<PathBuf>,
}

struct RtFuncs {
    fault: FuncId,
    load: FuncId,
    store: FuncId,
    vload: FuncId,
    vstore: FuncId,
    push64: FuncId,
    pop64: FuncId,
    shadow_push: FuncId,
    shadow_pop: FuncId,
    div: FuncId,
    pdep_pext: FuncId,
    cpuid: FuncId,
    xgetbv: FuncId,
    atomic_rmw: FuncId,
    cmpxchg: FuncId,
    cmpxchg128: FuncId,
    vint_bin: FuncId,
    vint_shift: FuncId,
    vfp_bin: FuncId,
    vfp_sqrt: FuncId,
    vfma: FuncId,
    vshuffle: FuncId,
    vf64_cmp: FuncId,
    vf32_cmp: FuncId,
    vlegacy: FuncId,
    vscalar: FuncId,
    x87: FuncId,
    syscall: FuncId,
    dispatch_stub: FuncId,
    checkpoint_bb: FuncId,
}

fn declare_rt_funcs(module: &mut ObjectModule) -> Result<RtFuncs, String> {
    let mut decl =
        |name: &str, params: &[types::Type], ret: Option<types::Type>| -> Result<FuncId, String> {
            let mut sig = module.make_signature();
            for &p in params {
                sig.params.push(AbiParam::new(p));
            }
            if let Some(r) = ret {
                sig.returns.push(AbiParam::new(r));
            }
            module
                .declare_function(name, Linkage::Import, &sig)
                .map_err(|e| format!("declare {name}: {e}"))
        };
    let i64t = types::I64;
    let i32t = types::I32;
    Ok(RtFuncs {
        fault: decl("chimera_rt_fault", &[i64t, i64t, i64t], None)?,
        load: decl("chimera_rt_load", &[i64t, i64t, i64t, i64t], Some(i64t))?,
        store: decl("chimera_rt_store", &[i64t, i64t, i64t, i64t, i64t], None)?,
        vload: decl(
            "chimera_rt_vload",
            &[i64t, i64t, i64t, i64t, i64t, i64t],
            None,
        )?,
        vstore: decl(
            "chimera_rt_vstore",
            &[i64t, i64t, i64t, i64t, i64t, i64t],
            None,
        )?,
        push64: decl("chimera_rt_push64", &[i64t, i64t, i64t, i64t], None)?,
        pop64: decl("chimera_rt_pop64", &[i64t, i64t, i64t], Some(i64t))?,
        shadow_push: decl("chimera_rt_shadow_push", &[i64t, i64t, i64t, i64t], None)?,
        shadow_pop: decl("chimera_rt_shadow_pop", &[i64t, i64t, i64t], Some(i64t))?,
        div: decl(
            "chimera_rt_div",
            &[i64t, i64t, i64t, i64t, i64t, i64t, i64t],
            Some(i64t),
        )?,
        pdep_pext: decl("chimera_rt_pdep_pext", &[i64t, i64t, i64t], Some(i64t))?,
        cpuid: decl("chimera_rt_cpuid", &[i32t, i32t, i64t], None)?,
        xgetbv: decl("chimera_rt_xgetbv", &[i32t, i64t, i64t], None)?,
        atomic_rmw: decl(
            "chimera_rt_atomic_rmw",
            &[i64t, i64t, i64t, i64t, i64t, i64t],
            Some(i64t),
        )?,
        cmpxchg: decl(
            "chimera_rt_cmpxchg",
            &[i64t, i64t, i64t, i64t, i64t, i64t, i64t],
            Some(i64t),
        )?,
        cmpxchg128: decl(
            "chimera_rt_cmpxchg128",
            &[i64t, i64t, i64t, i64t, i64t, i64t, i64t, i64t],
            None,
        )?,
        vint_bin: decl(
            "chimera_rt_vint_bin",
            &[i64t, i64t, i64t, i32t, i32t, i32t],
            None,
        )?,
        vint_shift: decl(
            "chimera_rt_vint_shift",
            &[i64t, i64t, i64t, i32t, i32t, i32t],
            None,
        )?,
        vfp_bin: decl(
            "chimera_rt_vfp_bin",
            &[i64t, i64t, i64t, i32t, i32t, i32t],
            None,
        )?,
        vfp_sqrt: decl("chimera_rt_vfp_sqrt", &[i64t, i64t, i32t, i32t], None)?,
        vfma: decl(
            "chimera_rt_vfma",
            &[i64t, i64t, i64t, i64t, i32t, i32t, i32t],
            None,
        )?,
        vshuffle: decl(
            "chimera_rt_vshuffle",
            &[i64t, i64t, i64t, i64t, i32t, i32t, i32t],
            None,
        )?,
        vf64_cmp: decl("chimera_rt_vf64_cmp", &[i64t, i64t], Some(i64t))?,
        vf32_cmp: decl("chimera_rt_vf32_cmp", &[i64t, i64t], Some(i64t))?,
        vlegacy: decl("chimera_rt_vlegacy", &[i64t, i64t, i64t, i32t, i32t], None)?,
        vscalar: decl("chimera_rt_vscalar", &[i64t, i32t, i32t], Some(i64t))?,
        x87: decl(
            "chimera_rt_x87",
            &[i64t, i32t, i64t, i32t, i32t, i64t],
            Some(i64t),
        )?,
        syscall: decl(
            "chimera_rt_syscall",
            &[
                i64t, i64t, i64t, i64t, i64t, i64t, i64t, i64t, i64t, i64t, i64t,
            ],
            Some(i64t),
        )?,
        dispatch_stub: decl("chimera_rt_dispatch_stub", &[i64t, i64t, i64t], Some(i64t))?,
        checkpoint_bb: decl("chimera_rt_checkpoint_bb", &[i64t, i64t], None)?,
    })
}

fn ty_width(ty: Ty) -> Result<u8, String> {
    match ty {
        Ty::Bits(w @ (8 | 16 | 32 | 64)) => Ok(w),
        Ty::Bool => Ok(1),
        _ => Err(format!("invalid scalar type {ty:?}")),
    }
}

fn width_mask(w: u8) -> u64 {
    if w >= 64 {
        u64::MAX
    } else {
        (1u64 << w) - 1
    }
}

fn vreg_index(name: &str) -> Result<usize, String> {
    let rest = name
        .strip_prefix("xmm")
        .or_else(|| name.strip_prefix("ymm"))
        .or_else(|| name.strip_prefix('v'))
        .or_else(|| name.strip_prefix('f'))
        .ok_or_else(|| format!("unknown vector register {name}"))?;
    let idx: usize = rest
        .parse()
        .map_err(|_| format!("invalid vector register index {name}"))?;
    if idx >= MAX_VREGS {
        return Err(format!("vector register index out of range: {name}"));
    }
    Ok(idx)
}

fn syscall_id(service: &str) -> Option<u64> {
    match service {
        "write" => Some(1),
        "read" => Some(2),
        "mmap_anon" => Some(3),
        "arch_prctl" => Some(4),
        "set_tid_address" | "getpid" => Some(5),
        "munmap" | "rt_sigaction" | "rt_sigprocmask" | "fadvise_nop" => Some(6),
        "writev_stdio" => Some(7),
        "readv" => Some(8),
        "ioctl_nontty" => Some(9),
        "lseek" => Some(10),
        "poll_stdio" => Some(11),
        "sched_getaffinity" => Some(12),
        "futex_wait_private" | "futex_wake_private" => Some(13),
        "open_denied" => Some(14),
        "open" => Some(15),
        "openat" => Some(16),
        "close" => Some(17),
        "fstat" => Some(18),
        "brk" => Some(19),
        "clock_gettime" => Some(20),
        "linux_raw" => Some(21),
        "linux_raw_generic" => Some(22),
        "linux_raw_i386" => Some(23),
        _ => None,
    }
}

fn iop_code(iop: &str) -> Result<i32, String> {
    Ok(match iop {
        "add" => 0,
        "sub" => 1,
        "mul_lo" => 2,
        "and" => 3,
        "or" => 4,
        "xor" => 5,
        "andn" => 6,
        "min_s" => 7,
        "min_u" => 8,
        "max_s" => 9,
        "max_u" => 10,
        "cmpeq" => 11,
        "cmpgt_s" => 12,
        _ => return Err(format!("unsupported v_int_bin op {iop}")),
    })
}

fn fop_code(fop: &str) -> Result<i32, String> {
    Ok(match fop {
        "add" => 0,
        "sub" => 1,
        "mul" => 2,
        "div" => 3,
        "min" => 4,
        "max" => 5,
        _ => return Err(format!("unsupported v_fp_bin op {fop}")),
    })
}

const MULTI_CTX_DISPATCH_TAG: u64 = 1u64 << 63;

/// Builds a bijective cross-region dispatch ID for every IR block `Key`.
/// - Empty-context blocks and unique-PC context blocks use their exact guest `pc`.
/// - When multiple distinct non-empty contexts share the same `pc`, each clone gets a unique
///   tagged synthetic dispatch ID `(1 << 63) | block_index` so cross-region dispatch never
///   silently aliases or selects a semantically distinct clone.
fn build_key_dispatch_ids(all_keys: &[Key]) -> HashMap<Key, u64> {
    let mut pc_counts: HashMap<u64, usize> = HashMap::with_capacity(all_keys.len());
    for k in all_keys {
        *pc_counts.entry(k.pc).or_insert(0) += 1;
    }
    let mut map = HashMap::with_capacity(all_keys.len());
    for (idx, k) in all_keys.iter().enumerate() {
        let did = if k.context.is_empty() || pc_counts.get(&k.pc).copied().unwrap_or(0) == 1 {
            k.pc
        } else {
            MULTI_CTX_DISPATCH_TAG | (idx as u64)
        };
        map.insert(k.clone(), did);
    }
    map
}

/// Compile a `chimera_ir::Program` into a native ELF object for the configured target via Cranelift.
pub fn compile_native_object(
    program: &Program,
    cfg: &CraneliftConfig,
) -> Result<CraneliftArtifact, String> {
    if program.registers.len() > MAX_REGS {
        return Err(format!(
            "program declares {} registers, exceeding Cranelift VM limit {}",
            program.registers.len(),
            MAX_REGS
        ));
    }
    let mut reg_map: HashMap<String, usize> = HashMap::new();
    for (i, r) in program.registers.iter().enumerate() {
        reg_map.insert(r.name.clone(), i);
    }

    let target = cfg.resolved_target();
    let triple_str = target.cranelift_triple();
    let triple: Triple = triple_str
        .parse()
        .map_err(|e| format!("invalid target triple {triple_str}: {e}"))?;

    let mut flag_builder = settings::builder();
    flag_builder
        .set("opt_level", cfg.opt_level)
        .map_err(|e| format!("opt_level: {e}"))?;
    // Always emit PIC relocations (supported for both static Linux ELF and Android PIE,
    // and avoids cranelift-object's unimplemented non-PIC Aarch64AdrPrelPgHi21 relocation).
    flag_builder
        .set("is_pic", "true")
        .map_err(|e| format!("is_pic: {e}"))?;
    let mut isa_builder = cranelift_codegen::isa::lookup(triple)
        .map_err(|e| format!("{} ISA unavailable in Cranelift: {e}", target.arch_label()))?;
    if target.is_riscv64() {
        // RV64GC = RV64IMAFD + Zicsr + Zifencei. The V (vector) extension is NOT part of
        // RV64GC: keep `has_v` explicitly disabled so Cranelift never emits RVV instructions.
        // Vector semantics in the shared IR are lowered through scalar C runtime helpers.
        isa_builder
            .set("has_v", "false")
            .map_err(|e| format!("has_v: {e}"))?;
    }
    let isa = isa_builder
        .finish(settings::Flags::new(flag_builder))
        .map_err(|e| format!("finish {} ISA: {e}", target.arch_label()))?;

    let obj_builder = ObjectBuilder::new(
        Arc::clone(&isa),
        "chimera_guest",
        cranelift_module::default_libcall_names(),
    )
    .map_err(|e| format!("ObjectBuilder: {e}"))?;
    let mut module = ObjectModule::new(obj_builder);

    let rt = declare_rt_funcs(&mut module)?;

    let all_program_keys: Vec<Key> = program.blocks.iter().map(|b| b.key.clone()).collect();
    let key_dispatch_ids = build_key_dispatch_ids(&all_program_keys);
    let t_part = Instant::now();
    let plan = partition_program(program, cfg.region_budget);
    let partition_ms = t_part.elapsed().as_millis() as u64;
    let region_hashes: Vec<u64> = plan.regions.iter().map(|r| r.content_hash).collect();
    let region_count = plan.regions.len().max(1);
    let t_compile = Instant::now();
    let mut extra_object_paths: Vec<PathBuf> = Vec::new();
    let mut cache_hits: usize = 0;
    let mut cache_misses: usize = 0;
    let mut spilled_object_bytes: u64 = 0;

    // Collect trap diagnostic strings as rodata symbols.
    let mut trap_msgs: Vec<(String, cranelift_module::DataId)> = Vec::new();
    let mut alloc_msg =
        |module: &mut ObjectModule, text: &str| -> Result<cranelift_module::DataId, String> {
            let sym = format!(".Lchimera_msg_{}", trap_msgs.len());
            let did = module
                .declare_data(&sym, Linkage::Local, false, false)
                .map_err(|e| format!("declare msg: {e}"))?;
            let mut dd = DataDescription::new();
            let mut bytes = text.as_bytes().to_vec();
            bytes.push(0);
            dd.define(bytes.into_boxed_slice());
            module
                .define_data(did, &dd)
                .map_err(|e| format!("define msg: {e}"))?;
            trap_msgs.push((sym, did));
            Ok(did)
        };

    // Define `chimera_guest_enter(vm: *mut ChimeraVm, start_pc: u64) -> i64`.
    let mut main_sig = module.make_signature();
    main_sig.params.push(AbiParam::new(types::I64));
    main_sig.params.push(AbiParam::new(types::I64));
    main_sig.returns.push(AbiParam::new(types::I64));
    let main_id = module
        .declare_function("chimera_guest_enter", Linkage::Export, &main_sig)
        .map_err(|e| format!("declare chimera_guest_enter: {e}"))?;
    let rax_idx = reg_map
        .get("rax")
        .or_else(|| reg_map.get("x0"))
        .or_else(|| reg_map.get("a0"))
        .copied()
        .unwrap_or(0);

    let mut ctx = module.make_context();
    let mut fb_ctx = FunctionBuilderContext::new();

    if plan.regions.len() <= 1 {
        // Single-region fast path (monolithic function).
        ctx.func.signature = main_sig;
        let mut block_map: BTreeMap<Key, ClBlock> = BTreeMap::new();
        let mut pc_dispatch_list: Vec<(u64, ClBlock)> = Vec::new();
        {
            let mut b = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
            let entry_cl = b.create_block();
            b.append_block_params_for_function_params(entry_cl);

            for ir_blk in &program.blocks {
                let clb = b.create_block();
                if block_map.insert(ir_blk.key.clone(), clb).is_some() {
                    return Err(format!("duplicate IR block key {:?}", ir_blk.key));
                }
                if let Some(&did) = key_dispatch_ids.get(&ir_blk.key) {
                    pc_dispatch_list.push((did, clb));
                } else if ir_blk.key.context.is_empty() {
                    pc_dispatch_list.push((ir_blk.key.pc, clb));
                }
            }
            pc_dispatch_list.sort_by_key(|(pc, _)| *pc);
            pc_dispatch_list.dedup_by_key(|(pc, _)| *pc);
            let target_entry = *block_map
                .get(&program.entry)
                .ok_or_else(|| "missing IR entry block".to_string())?;

            let rt_refs = import_rt_refs(&mut module, &rt, b.func);
            let scratch_slot =
                b.create_sized_stack_slot(StackSlotData::new(StackSlotKind::ExplicitSlot, 32, 4));
            let shared_dispatch_blk = b.create_block();
            b.append_block_param(shared_dispatch_blk, types::I64);
            b.append_block_param(shared_dispatch_blk, types::I64);

            b.switch_to_block(entry_cl);
            let vm_ptr = b.block_params(entry_cl)[0];
            let start_pc = b.block_params(entry_cl)[1];
            let is_entry = b
                .ins()
                .icmp_imm(IntCC::Equal, start_pc, program.entry.pc as i64);
            let entry_other_blk = b.create_block();
            b.ins()
                .brif(is_entry, target_entry, &[], entry_other_blk, &[]);
            b.switch_to_block(entry_other_blk);
            b.ins().jump(
                shared_dispatch_blk,
                &[BlockArg::Value(start_pc), BlockArg::Value(start_pc)],
            );

            let block_refs: Vec<&chimera_ir::Block> = program.blocks.iter().collect();
            lower_blocks_into_func(
                &mut b,
                &mut module,
                &mut alloc_msg,
                &block_refs,
                &block_map,
                &key_dispatch_ids,
                &reg_map,
                vm_ptr,
                scratch_slot,
                &rt_refs,
                LoweringMode::Monolithic {
                    shared_dispatch_blk,
                },
            )?;

            // Populate shared dispatch block: callback sentinel -> Win32/Linux stub bridge -> O(log N) PC bsearch.
            b.switch_to_block(shared_dispatch_blk);
            let disp_target = b.block_params(shared_dispatch_blk)[0];
            let disp_fault_pc = b.block_params(shared_dispatch_blk)[1];
            let is_cb_ret = b.ins().icmp_imm(IntCC::Equal, disp_target, 0x7FFF_FF00i64);
            let cb_ret_blk = b.create_block();
            let after_cb_blk = b.create_block();
            b.ins().brif(is_cb_ret, cb_ret_blk, &[], after_cb_blk, &[]);
            b.switch_to_block(cb_ret_blk);
            let rax_off = VM_REGS_OFF + (rax_idx as i32) * 16;
            let ret_val = b
                .ins()
                .load(types::I64, MemFlags::trusted(), vm_ptr, rax_off);
            b.ins().return_(&[ret_val]);

            b.switch_to_block(after_cb_blk);
            let ge_w = b.ins().icmp_imm(
                IntCC::UnsignedGreaterThanOrEqual,
                disp_target,
                0x7000_0000i64,
            );
            let lt_w = b
                .ins()
                .icmp_imm(IntCC::UnsignedLessThan, disp_target, 0x7010_0000i64);
            let in_win_stub = b.ins().band(ge_w, lt_w);
            let ge_l = b.ins().icmp_imm(
                IntCC::UnsignedGreaterThanOrEqual,
                disp_target,
                0x7100_0000i64,
            );
            let lt_l = b
                .ins()
                .icmp_imm(IntCC::UnsignedLessThan, disp_target, 0x7110_0000i64);
            let in_lin_stub = b.ins().band(ge_l, lt_l);
            let is_stub = b.ins().bor(in_win_stub, in_lin_stub);
            let stub_blk = b.create_block();
            let bsearch_blk = b.create_block();
            b.ins().brif(is_stub, stub_blk, &[], bsearch_blk, &[]);

            b.switch_to_block(stub_blk);
            let sc = b
                .ins()
                .call(rt_refs.dispatch_stub, &[vm_ptr, disp_target, disp_fault_pc]);
            let next_pc = b.inst_results(sc)[0];
            b.ins().jump(
                shared_dispatch_blk,
                &[BlockArg::Value(next_pc), BlockArg::Value(disp_fault_pc)],
            );

            b.switch_to_block(bsearch_blk);
            emit_pc_bsearch(
                &mut b,
                disp_target,
                &pc_dispatch_list,
                disp_fault_pc,
                rt_refs.fault,
                None,
            );

            b.seal_all_blocks();
            b.finalize();
        }
        module
            .define_function(main_id, &mut ctx)
            .map_err(|e| format!("Cranelift define_function failed: {e}"))?;
        module.clear_context(&mut ctx);
    } else {
        // Multi-region scalable AOT path: compile each Tarjan-SCC region into an independent
        // native AArch64 function, emit a flat sorted `.data.rel.ro` PC->Region table, and
        // emit an O(1)-size `chimera_guest_enter` trampoline with O(log N) binary search.
        let mut region_sig = module.make_signature();
        region_sig.params.push(AbiParam::new(types::I64)); // vm_ptr
        region_sig.params.push(AbiParam::new(types::I64)); // entry_pc
        region_sig.params.push(AbiParam::new(types::I64)); // out_next_pc_ptr
        region_sig.returns.push(AbiParam::new(types::I64)); // 0=continue, 1=exit, 2=fault

        let mut region_func_ids: Vec<FuncId> = Vec::with_capacity(plan.regions.len());
        let mut pc_to_region_fn: Vec<(u64, FuncId)> = Vec::with_capacity(program.blocks.len());

        let spill_dir = if let Some(cdir) = &cfg.cache_dir {
            let rdir = cdir.join("velocity_regions");
            fs::create_dir_all(&rdir)
                .map_err(|e| format!("create velocity_regions dir {}: {e}", rdir.display()))?;
            Some(rdir)
        } else {
            None
        };
        let region_linkage = if spill_dir.is_some() {
            Linkage::Import
        } else {
            Linkage::Local
        };

        for region in &plan.regions {
            let sym = format!("chimera_region_{}", region.id);
            let fid = module
                .declare_function(&sym, region_linkage, &region_sig)
                .map_err(|e| format!("declare {sym}: {e}"))?;
            region_func_ids.push(fid);
            for &bidx in &region.block_indices {
                let k = &program.blocks[bidx].key;
                if let Some(&did) = key_dispatch_ids.get(k) {
                    pc_to_region_fn.push((did, fid));
                }
            }
        }
        pc_to_region_fn.sort_by_key(|(pc, _)| *pc);
        pc_to_region_fn.dedup_by_key(|(pc, _)| *pc);

        let expected_em = expected_elf_machine(cfg.target);
        let nonstream_staging = if let Some(cdir) = &cfg.cache_dir {
            Some(make_private_staging_dir(cdir)?)
        } else {
            None
        };
        if let Some(rdir) = spill_dir {
            ensure_private_dir(&rdir)?;
            let semantic_abi_hash = velocity_semantic_abi_hash(program);
            let sdir = nonstream_staging.as_ref().expect("staging dir");
            for region in &plan.regions {
                let key = velocity_region_cache_key_semantic(
                    &cfg.guest_isa,
                    triple_str,
                    cfg.opt_level,
                    semantic_abi_hash,
                    region.id,
                    region.content_hash,
                );
                if let Some((staged, valid_len, _digest)) =
                    read_verified_cached_elf_obj(&rdir, &key, expected_em, sdir)
                {
                    cache_hits += 1;
                    spilled_object_bytes += valid_len;
                    extra_object_paths.push(staged);
                    continue;
                }
                cache_misses += 1;
                let sym = format!("chimera_region_{}", region.id);
                let robj_builder = ObjectBuilder::new(
                    Arc::clone(&isa),
                    sym.clone(),
                    cranelift_module::default_libcall_names(),
                )
                .map_err(|e| format!("ObjectBuilder {sym}: {e}"))?;
                let mut rmod = ObjectModule::new(robj_builder);
                let r_rt = declare_rt_funcs(&mut rmod)?;
                let rfid = rmod
                    .declare_function(&sym, Linkage::Export, &region_sig)
                    .map_err(|e| format!("declare export {sym}: {e}"))?;
                let mut r_msg_idx = 0usize;
                let mut r_alloc_msg = |m: &mut ObjectModule,
                                       text: &str|
                 -> Result<cranelift_module::DataId, String> {
                    let msym = format!(".Lchimera_r{}_msg_{}", region.id, r_msg_idx);
                    r_msg_idx += 1;
                    let did = m
                        .declare_data(&msym, Linkage::Local, false, false)
                        .map_err(|e| format!("declare msg: {e}"))?;
                    let mut dd = DataDescription::new();
                    let mut bytes = text.as_bytes().to_vec();
                    bytes.push(0);
                    dd.define(bytes.into_boxed_slice());
                    m.define_data(did, &dd)
                        .map_err(|e| format!("define msg: {e}"))?;
                    Ok(did)
                };
                let mut rctx = rmod.make_context();
                rctx.func.signature = region_sig.clone();
                let mut local_block_map: BTreeMap<Key, ClBlock> = BTreeMap::new();
                let mut local_pc_list: Vec<(u64, ClBlock)> = Vec::new();
                {
                    let mut b = FunctionBuilder::new(&mut rctx.func, &mut fb_ctx);
                    let entry_cl = b.create_block();
                    b.append_block_params_for_function_params(entry_cl);

                    let mut region_blocks: Vec<&chimera_ir::Block> =
                        Vec::with_capacity(region.block_indices.len());
                    for &idx in &region.block_indices {
                        let ir_blk = &program.blocks[idx];
                        let clb = b.create_block();
                        if local_block_map.insert(ir_blk.key.clone(), clb).is_some() {
                            return Err(format!("duplicate IR block key {:?}", ir_blk.key));
                        }
                        if let Some(&did) = key_dispatch_ids.get(&ir_blk.key) {
                            local_pc_list.push((did, clb));
                        }
                        region_blocks.push(ir_blk);
                    }
                    local_pc_list.sort_by_key(|(pc, _)| *pc);
                    local_pc_list.dedup_by_key(|(pc, _)| *pc);

                    let rt_refs = import_rt_refs(&mut rmod, &r_rt, b.func);
                    let scratch_slot = b.create_sized_stack_slot(StackSlotData::new(
                        StackSlotKind::ExplicitSlot,
                        32,
                        4,
                    ));

                    b.switch_to_block(entry_cl);
                    let vm_ptr = b.block_params(entry_cl)[0];
                    let entry_pc = b.block_params(entry_cl)[1];
                    let out_next_pc_ptr = b.block_params(entry_cl)[2];

                    emit_pc_bsearch(
                        &mut b,
                        entry_pc,
                        &local_pc_list,
                        entry_pc,
                        rt_refs.fault,
                        Some(out_next_pc_ptr),
                    );

                    lower_blocks_into_func(
                        &mut b,
                        &mut rmod,
                        &mut r_alloc_msg,
                        &region_blocks,
                        &local_block_map,
                        &key_dispatch_ids,
                        &reg_map,
                        vm_ptr,
                        scratch_slot,
                        &rt_refs,
                        LoweringMode::Modular { out_next_pc_ptr },
                    )?;

                    b.seal_all_blocks();
                    b.finalize();
                }
                rmod.define_function(rfid, &mut rctx)
                    .map_err(|e| format!("Cranelift define_function region_{}: {e}", region.id))?;
                rmod.clear_context(&mut rctx);
                let rbytes = rmod
                    .finish()
                    .emit()
                    .map_err(|e| format!("Cranelift emit region_{}: {e}", region.id))?;
                spilled_object_bytes += rbytes.len() as u64;
                let (staged, _digest) =
                    publish_cached_elf_obj(&rdir, &key, &rbytes, sdir, 0, region.id)?;
                extra_object_paths.push(staged);
            }
        } else {
            // In-memory multi-region path: compile each region independently and clear context.
            for (region, &fid) in plan.regions.iter().zip(region_func_ids.iter()) {
                cache_misses += 1;
                ctx.func.signature = region_sig.clone();
                let mut local_block_map: BTreeMap<Key, ClBlock> = BTreeMap::new();
                let mut local_pc_list: Vec<(u64, ClBlock)> = Vec::new();
                {
                    let mut b = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
                    let entry_cl = b.create_block();
                    b.append_block_params_for_function_params(entry_cl);

                    let mut region_blocks: Vec<&chimera_ir::Block> =
                        Vec::with_capacity(region.block_indices.len());
                    for &idx in &region.block_indices {
                        let ir_blk = &program.blocks[idx];
                        let clb = b.create_block();
                        if local_block_map.insert(ir_blk.key.clone(), clb).is_some() {
                            return Err(format!("duplicate IR block key {:?}", ir_blk.key));
                        }
                        if let Some(&did) = key_dispatch_ids.get(&ir_blk.key) {
                            local_pc_list.push((did, clb));
                        }
                        region_blocks.push(ir_blk);
                    }
                    local_pc_list.sort_by_key(|(pc, _)| *pc);
                    local_pc_list.dedup_by_key(|(pc, _)| *pc);

                    let rt_refs = import_rt_refs(&mut module, &rt, b.func);
                    let scratch_slot = b.create_sized_stack_slot(StackSlotData::new(
                        StackSlotKind::ExplicitSlot,
                        32,
                        4,
                    ));

                    b.switch_to_block(entry_cl);
                    let vm_ptr = b.block_params(entry_cl)[0];
                    let entry_pc = b.block_params(entry_cl)[1];
                    let out_next_pc_ptr = b.block_params(entry_cl)[2];

                    emit_pc_bsearch(
                        &mut b,
                        entry_pc,
                        &local_pc_list,
                        entry_pc,
                        rt_refs.fault,
                        Some(out_next_pc_ptr),
                    );

                    lower_blocks_into_func(
                        &mut b,
                        &mut module,
                        &mut alloc_msg,
                        &region_blocks,
                        &local_block_map,
                        &key_dispatch_ids,
                        &reg_map,
                        vm_ptr,
                        scratch_slot,
                        &rt_refs,
                        LoweringMode::Modular { out_next_pc_ptr },
                    )?;

                    b.seal_all_blocks();
                    b.finalize();
                }
                module
                    .define_function(fid, &mut ctx)
                    .map_err(|e| format!("Cranelift define_function region_{}: {e}", region.id))?;
                module.clear_context(&mut ctx);
            }
        }

        // Emit flat sorted `.data.rel.ro` dispatch table: M entries of (u64 pc, fn_ptr region_fn).
        let table_len = pc_to_region_fn.len();
        let table_id = module
            .declare_data(".Lchimera_pc_table", Linkage::Local, false, false)
            .map_err(|e| format!("declare .Lchimera_pc_table: {e}"))?;
        let mut dd = DataDescription::new();
        dd.set_align(8);
        let mut table_bytes = vec![0u8; table_len * 16];
        for (i, &(pc, _)) in pc_to_region_fn.iter().enumerate() {
            table_bytes[i * 16..i * 16 + 8].copy_from_slice(&pc.to_le_bytes());
        }
        dd.define(table_bytes.into_boxed_slice());
        for (i, &(_, fid)) in pc_to_region_fn.iter().enumerate() {
            let fref = module.declare_func_in_data(fid, &mut dd);
            dd.write_function_addr((i * 16 + 8) as u32, fref);
        }
        module
            .define_data(table_id, &dd)
            .map_err(|e| format!("define .Lchimera_pc_table: {e}"))?;

        // Emit O(1)-size `chimera_guest_enter` trampoline with O(log M) binary search loop.
        ctx.func.signature = main_sig;
        {
            let mut b = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
            let entry_cl = b.create_block();
            b.append_block_params_for_function_params(entry_cl);

            let fn_fault = module.declare_func_in_func(rt.fault, b.func);
            let fn_dispatch_stub = module.declare_func_in_func(rt.dispatch_stub, b.func);
            let table_gv = module.declare_data_in_func(table_id, b.func);
            let region_sig_ref = b.import_signature(region_sig);
            let next_pc_slot =
                b.create_sized_stack_slot(StackSlotData::new(StackSlotKind::ExplicitSlot, 8, 3));

            let loop_blk = b.create_block();
            b.append_block_param(loop_blk, types::I64); // cur_pc
            b.append_block_param(loop_blk, types::I64); // last_pc

            b.switch_to_block(entry_cl);
            let vm_ptr = b.block_params(entry_cl)[0];
            let start_pc = b.block_params(entry_cl)[1];
            let next_pc_ptr = b.ins().stack_addr(types::I64, next_pc_slot, 0);
            let table_base = b.ins().global_value(types::I64, table_gv);
            b.ins().jump(
                loop_blk,
                &[BlockArg::Value(start_pc), BlockArg::Value(start_pc)],
            );

            // loop_blk: check callback sentinel -> check stub range -> O(log M) binary search
            b.switch_to_block(loop_blk);
            let cur_pc = b.block_params(loop_blk)[0];
            let last_pc = b.block_params(loop_blk)[1];

            let is_cb_ret = b.ins().icmp_imm(IntCC::Equal, cur_pc, 0x7FFF_FF00i64);
            let cb_ret_blk = b.create_block();
            let after_cb_blk = b.create_block();
            b.ins().brif(is_cb_ret, cb_ret_blk, &[], after_cb_blk, &[]);

            b.switch_to_block(cb_ret_blk);
            let rax_off = VM_REGS_OFF + (rax_idx as i32) * 16;
            let ret_val = b
                .ins()
                .load(types::I64, MemFlags::trusted(), vm_ptr, rax_off);
            b.ins().return_(&[ret_val]);

            b.switch_to_block(after_cb_blk);
            let ge_w = b
                .ins()
                .icmp_imm(IntCC::UnsignedGreaterThanOrEqual, cur_pc, 0x7000_0000i64);
            let lt_w = b
                .ins()
                .icmp_imm(IntCC::UnsignedLessThan, cur_pc, 0x7010_0000i64);
            let in_win_stub = b.ins().band(ge_w, lt_w);
            let ge_l = b
                .ins()
                .icmp_imm(IntCC::UnsignedGreaterThanOrEqual, cur_pc, 0x7100_0000i64);
            let lt_l = b
                .ins()
                .icmp_imm(IntCC::UnsignedLessThan, cur_pc, 0x7110_0000i64);
            let in_lin_stub = b.ins().band(ge_l, lt_l);
            let is_stub = b.ins().bor(in_win_stub, in_lin_stub);
            let stub_blk = b.create_block();
            let bsearch_init_blk = b.create_block();
            b.ins().brif(is_stub, stub_blk, &[], bsearch_init_blk, &[]);

            b.switch_to_block(stub_blk);
            let sc = b.ins().call(fn_dispatch_stub, &[vm_ptr, cur_pc, last_pc]);
            let stub_next = b.inst_results(sc)[0];
            b.ins().jump(
                loop_blk,
                &[BlockArg::Value(stub_next), BlockArg::Value(last_pc)],
            );

            // Binary search loop over flat sorted `.Lchimera_pc_table`
            let bsearch_hdr = b.create_block();
            b.append_block_param(bsearch_hdr, types::I64); // lo
            b.append_block_param(bsearch_hdr, types::I64); // hi
            let bsearch_body = b.create_block();
            let not_found_blk = b.create_block();
            let found_blk = b.create_block();
            let cmp_lt_blk = b.create_block();
            let go_left_blk = b.create_block();
            let go_right_blk = b.create_block();
            let cont_blk = b.create_block();
            let done_blk = b.create_block();

            b.switch_to_block(bsearch_init_blk);
            let z0 = b.ins().iconst(types::I64, 0);
            let n_val = b.ins().iconst(types::I64, table_len as i64);
            b.ins()
                .jump(bsearch_hdr, &[BlockArg::Value(z0), BlockArg::Value(n_val)]);

            b.switch_to_block(bsearch_hdr);
            let lo = b.block_params(bsearch_hdr)[0];
            let hi = b.block_params(bsearch_hdr)[1];
            let empty = b.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, lo, hi);
            b.ins().brif(empty, not_found_blk, &[], bsearch_body, &[]);

            b.switch_to_block(not_found_blk);
            let c125 = b.ins().iconst(types::I64, 125);
            let null = b.ins().iconst(types::I64, 0);
            b.ins().call(fn_fault, &[c125, last_pc, null]);
            b.ins().return_(&[c125]);

            b.switch_to_block(bsearch_body);
            let diff = b.ins().isub(hi, lo);
            let half = b.ins().ushr_imm(diff, 1);
            let mid = b.ins().iadd(lo, half);
            let byte_off = b.ins().ishl_imm(mid, 4);
            let entry_ptr = b.ins().iadd(table_base, byte_off);
            let mid_pc = b.ins().load(types::I64, MemFlags::trusted(), entry_ptr, 0);
            let eq = b.ins().icmp(IntCC::Equal, cur_pc, mid_pc);
            b.ins().brif(eq, found_blk, &[], cmp_lt_blk, &[]);

            b.switch_to_block(cmp_lt_blk);
            let lt = b.ins().icmp(IntCC::UnsignedLessThan, cur_pc, mid_pc);
            b.ins().brif(lt, go_left_blk, &[], go_right_blk, &[]);

            b.switch_to_block(go_left_blk);
            b.ins()
                .jump(bsearch_hdr, &[BlockArg::Value(lo), BlockArg::Value(mid)]);

            b.switch_to_block(go_right_blk);
            let mid_p1 = b.ins().iadd_imm(mid, 1);
            b.ins()
                .jump(bsearch_hdr, &[BlockArg::Value(mid_p1), BlockArg::Value(hi)]);

            b.switch_to_block(found_blk);
            let fn_ptr = b.ins().load(types::I64, MemFlags::trusted(), entry_ptr, 8);
            let rcall =
                b.ins()
                    .call_indirect(region_sig_ref, fn_ptr, &[vm_ptr, cur_pc, next_pc_ptr]);
            let rc = b.inst_results(rcall)[0];
            let out_val = b
                .ins()
                .load(types::I64, MemFlags::trusted(), next_pc_ptr, 0);
            let is_cont = b.ins().icmp_imm(IntCC::Equal, rc, 0);
            b.ins().brif(is_cont, cont_blk, &[], done_blk, &[]);

            b.switch_to_block(cont_blk);
            b.ins().jump(
                loop_blk,
                &[BlockArg::Value(out_val), BlockArg::Value(cur_pc)],
            );

            b.switch_to_block(done_blk);
            b.ins().return_(&[out_val]);

            b.seal_all_blocks();
            b.finalize();
        }
        module
            .define_function(main_id, &mut ctx)
            .map_err(|e| format!("Cranelift define_function chimera_guest_enter: {e}"))?;
        module.clear_context(&mut ctx);
    }

    let product = module.finish();
    let object_bytes = product
        .emit()
        .map_err(|e| format!("Cranelift object emit failed: {e}"))?;

    let compile_ms = t_compile.elapsed().as_millis() as u64;
    if plan.regions.len() <= 1 {
        cache_misses = 1;
    }
    let telemetry = VelocityTelemetry {
        partition_ms,
        compile_ms,
        total_blocks: program.blocks.len(),
        region_count,
        cache_hits,
        cache_misses,
        spilled_object_bytes,
        peak_rss_kib: read_peak_rss_kib(),
        cgroup_memory_bytes: read_cgroup_memory_bytes(),
        corrupt_cache_recoveries: 0,
        jobs: 1,
        ..Default::default()
    };

    let runtime_c = emit_runtime_c(program, &reg_map);
    Ok(CraneliftArtifact {
        object_bytes,
        runtime_c,
        target_triple: triple_str.to_string(),
        block_count: program.blocks.len(),
        region_count,
        region_hashes,
        extra_object_paths,
        telemetry,
        validated_region_digests: Vec::new(),
        staging_dir: None,
    })
}

/// VELOCITY Pass-2 Streaming Compilation: compiles a `RegionPlan` one bounded region at a time
/// by lazily invoking `lift_region(region)` from original guest bytes, streaming a canonical
/// FNV-1a content hash, checking `<cache_dir>/velocity_regions/<key>.o`, compiling and spilling
/// each miss in a short-lived `ObjectModule`, and immediately releasing both IR and Cranelift state.
///
/// Peak memory is bounded to O(region_budget + compact_cfg) regardless of total binary size.
pub fn compile_streaming_native_object<F>(
    shell: &Program,
    plan: &RegionPlan,
    all_keys: &[Key],
    cfg: &CraneliftConfig,
    lift_region: F,
) -> Result<CraneliftArtifact, String>
where
    F: Fn(&CompilationRegion) -> Result<Vec<chimera_ir::Block>, String> + Sync,
{
    if shell.registers.len() > MAX_REGS {
        return Err(format!(
            "program declares {} registers, exceeding Cranelift VM limit {}",
            shell.registers.len(),
            MAX_REGS
        ));
    }
    let mut reg_map: HashMap<String, usize> = HashMap::new();
    for (i, r) in shell.registers.iter().enumerate() {
        reg_map.insert(r.name.clone(), i);
    }

    let target = cfg.resolved_target();
    let triple_str = target.cranelift_triple();
    let triple: Triple = triple_str
        .parse()
        .map_err(|e| format!("invalid target triple {triple_str}: {e}"))?;

    let mut flag_builder = settings::builder();
    flag_builder
        .set("opt_level", cfg.opt_level)
        .map_err(|e| format!("opt_level: {e}"))?;
    flag_builder
        .set("is_pic", "true")
        .map_err(|e| format!("is_pic: {e}"))?;
    let mut isa_builder = cranelift_codegen::isa::lookup(triple)
        .map_err(|e| format!("{} ISA unavailable in Cranelift: {e}", target.arch_label()))?;
    if target.is_riscv64() {
        isa_builder
            .set("has_v", "false")
            .map_err(|e| format!("has_v: {e}"))?;
    }
    let isa = isa_builder
        .finish(settings::Flags::new(flag_builder))
        .map_err(|e| format!("finish {} ISA: {e}", target.arch_label()))?;

    let obj_builder = ObjectBuilder::new(
        Arc::clone(&isa),
        "chimera_guest",
        cranelift_module::default_libcall_names(),
    )
    .map_err(|e| format!("ObjectBuilder: {e}"))?;
    let mut module = ObjectModule::new(obj_builder);
    let rt = declare_rt_funcs(&mut module)?;

    let key_dispatch_ids = build_key_dispatch_ids(all_keys);
    let region_count = plan.regions.len().max(1);
    let t_compile = Instant::now();

    let spill_root = cfg.cache_dir.clone().unwrap_or_else(|| {
        std::env::temp_dir().join(format!("canopus_stream_objs_{}", std::process::id()))
    });
    ensure_private_dir(&spill_root)?;
    let rdir = spill_root.join("velocity_regions");
    ensure_private_dir(&rdir)?;
    let staging_dir = make_private_staging_dir(&spill_root)?;
    let expected_em = expected_elf_machine(cfg.target);

    let mut main_sig = module.make_signature();
    main_sig.params.push(AbiParam::new(types::I64));
    main_sig.params.push(AbiParam::new(types::I64));
    main_sig.returns.push(AbiParam::new(types::I64));
    let main_id = module
        .declare_function("chimera_guest_enter", Linkage::Export, &main_sig)
        .map_err(|e| format!("declare chimera_guest_enter: {e}"))?;
    let rax_idx = reg_map
        .get("rax")
        .or_else(|| reg_map.get("x0"))
        .or_else(|| reg_map.get("a0"))
        .copied()
        .unwrap_or(0);

    let mut region_sig = module.make_signature();
    region_sig.params.push(AbiParam::new(types::I64));
    region_sig.params.push(AbiParam::new(types::I64));
    region_sig.params.push(AbiParam::new(types::I64));
    region_sig.returns.push(AbiParam::new(types::I64));

    let semantic_abi_hash = velocity_semantic_abi_hash(shell);
    let effective_jobs = cfg.jobs.clamp(1, 16);
    let proof_cache_root = cfg.proof_reuse_cache.clone();
    let proof_timeout_ms = cfg.proof_reuse_timeout_ms;
    let proof_verifier = cfg.proof_reuse_verifier.clone();

    struct RegionOutcome {
        idx: usize,
        symbol_name: String,
        content_hash: u64,
        region_key: String,
        obj_sha256: String,
        obj_path: PathBuf,
        obj_bytes: u64,
        cache_hit: bool,
        corrupt_recovered: bool,
        proof_eligible: bool,
        proof_exact_hit: bool,
        proof_semantic_hit: bool,
        proof_sat_fallbacks: usize,
        proof_unknown_fallbacks: usize,
        proof_ineligible: bool,
        proof_overhead_ms: u64,
        proof_reused_bytes: u64,
    }

    let process_one_region = |idx: usize,
                              worker_id: usize,
                              fb_ctx: &mut FunctionBuilderContext|
     -> Result<RegionOutcome, String> {
        let region = &plan.regions[idx];
        // Lazily decode & lift ONLY this region's blocks from original binary bytes.
        let lifted_blocks = lift_region(region)?;
        let content_hash = hash_region_blocks(&lifted_blocks);
        let key = velocity_region_cache_key_semantic(
            &cfg.guest_isa,
            triple_str,
            cfg.opt_level,
            semantic_abi_hash,
            region.id,
            content_hash,
        );
        let obj_path = rdir.join(format!("{key}.o"));
        let mut corrupt_recovered = false;
        if obj_path.exists() {
            if let Some((staged, valid_len, digest)) =
                read_verified_cached_elf_obj(&rdir, &key, expected_em, &staging_dir)
            {
                return Ok(RegionOutcome {
                    idx,
                    symbol_name: format!("chimera_region_{}", region.id),
                    content_hash,
                    region_key: key,
                    obj_sha256: digest,
                    obj_path: staged,
                    obj_bytes: valid_len,
                    cache_hit: true,
                    corrupt_recovered: false,
                    proof_eligible: false,
                    proof_exact_hit: false,
                    proof_semantic_hit: false,
                    proof_sat_fallbacks: 0,
                    proof_unknown_fallbacks: 0,
                    proof_ineligible: false,
                    proof_overhead_ms: 0,
                    proof_reused_bytes: 0,
                });
            }
            corrupt_recovered = true;
        }

        // Opt-in proof-gated cross-ELF semantic reuse for pure relocation-free leaf regions.
        let mut proof_eligible = false;
        let mut proof_ineligible = false;
        let mut proof_sat_fallbacks = 0usize;
        let mut proof_unknown_fallbacks = 0usize;
        let mut proof_overhead_ms = 0u64;
        let mut proof_publish_info: Option<(PathBuf, String, String)> = None;
        let mut sym = format!("chimera_region_{}", region.id);
        let mut is_pure_leaf_direct = false;

        if let Some(ref pdir) = proof_cache_root {
            if lifted_blocks.len() == 1 {
                if let Some((abi, canon_json)) = lifted_blocks[0].pure_leaf_canonical_json() {
                    proof_eligible = true;
                    let bucket_desc = format!(
                        "{}|{}|{}|{}|{}|in:{:?}|out:{:?}|fout:{:?}",
                        cfg.guest_isa.cache_tag(),
                        triple_str,
                        cfg.opt_level,
                        VELOCITY_IR_SCHEMA_VERSION,
                        VELOCITY_RUNTIME_ABI_VERSION,
                        abi.live_in_regs,
                        abi.live_out_regs,
                        abi.defined_out_flags
                    );
                    let bucket_hash = crate::sha256::sha256_hex(bucket_desc.as_bytes());
                    let entry_desc = format!("{bucket_hash}|{canon_json}");
                    let entry_hash = crate::sha256::sha256_hex(entry_desc.as_bytes());
                    let bucket_dir = pdir.join(&bucket_hash[..24]);
                    let _ = fs::create_dir_all(&bucket_dir);

                    // 1. Exact canonical-IR hit (separated from non-identical semantic hits)
                    if let Some((staged, valid_len, digest)) = read_verified_cached_elf_obj(
                        &bucket_dir,
                        &entry_hash,
                        expected_em,
                        &staging_dir,
                    ) {
                        return Ok(RegionOutcome {
                            idx,
                            symbol_name: format!("chimera_proof_leaf_{}", &entry_hash[..16]),
                            content_hash,
                            region_key: key,
                            obj_sha256: digest,
                            obj_path: staged,
                            obj_bytes: valid_len,
                            cache_hit: true,
                            corrupt_recovered: false,
                            proof_eligible: true,
                            proof_exact_hit: true,
                            proof_semantic_hit: false,
                            proof_sat_fallbacks: 0,
                            proof_unknown_fallbacks: 0,
                            proof_ineligible: false,
                            proof_overhead_ms: 0,
                            proof_reused_bytes: valid_len,
                        });
                    }

                    // 2. Non-identical semantic Z3 equivalence check against bucket candidates
                    if let Some(ref verifier_path) = proof_verifier {
                        let cur_ir_tmp = staging_dir.join(format!(
                            "proof_cur_{}_{}_{}.ir.json",
                            std::process::id(),
                            worker_id,
                            idx
                        ));
                        if fs::write(&cur_ir_tmp, canon_json.as_bytes()).is_ok() {
                            let mut cands: Vec<String> = Vec::new();
                            if let Ok(rd) = fs::read_dir(&bucket_dir) {
                                for ent in rd.flatten() {
                                    let fname = ent.file_name().to_string_lossy().to_string();
                                    if let Some(stem) = fname.strip_suffix(".ir.json") {
                                        if stem != entry_hash {
                                            cands.push(stem.to_string());
                                        }
                                    }
                                }
                            }
                            cands.sort();
                            cands.truncate(8);
                            for cand_hash in cands {
                                let cand_ir = bucket_dir.join(format!("{cand_hash}.ir.json"));
                                let t_z3 = std::time::Instant::now();
                                let out = std::process::Command::new("python3")
                                    .arg(verifier_path)
                                    .arg(&cand_ir)
                                    .arg(&cur_ir_tmp)
                                    .arg("--timeout-ms")
                                    .arg(proof_timeout_ms.to_string())
                                    .output();
                                proof_overhead_ms += t_z3.elapsed().as_millis() as u64;
                                match out {
                                    Ok(o) if o.status.success() => {
                                        let verdict =
                                            String::from_utf8_lossy(&o.stdout).trim().to_string();
                                        if verdict == "unsat" {
                                            if let Some((staged, valid_len, digest)) =
                                                read_verified_cached_elf_obj(
                                                    &bucket_dir,
                                                    &cand_hash,
                                                    expected_em,
                                                    &staging_dir,
                                                )
                                            {
                                                let _ = fs::remove_file(&cur_ir_tmp);
                                                return Ok(RegionOutcome {
                                                    idx,
                                                    symbol_name: format!(
                                                        "chimera_proof_leaf_{}",
                                                        &cand_hash[..16]
                                                    ),
                                                    content_hash,
                                                    region_key: key,
                                                    obj_sha256: digest,
                                                    obj_path: staged,
                                                    obj_bytes: valid_len,
                                                    cache_hit: true,
                                                    corrupt_recovered: false,
                                                    proof_eligible: true,
                                                    proof_exact_hit: false,
                                                    proof_semantic_hit: true,
                                                    proof_sat_fallbacks,
                                                    proof_unknown_fallbacks,
                                                    proof_ineligible: false,
                                                    proof_overhead_ms,
                                                    proof_reused_bytes: valid_len,
                                                });
                                            }
                                        } else if verdict == "sat" {
                                            proof_sat_fallbacks += 1;
                                        } else {
                                            proof_unknown_fallbacks += 1;
                                        }
                                    }
                                    _ => {
                                        proof_unknown_fallbacks += 1;
                                    }
                                }
                            }
                            let _ = fs::remove_file(&cur_ir_tmp);
                        }
                    }

                    // Miss: compile as PC-independent pure leaf `.o` and publish into proof bucket
                    sym = format!("chimera_proof_leaf_{}", &entry_hash[..16]);
                    is_pure_leaf_direct = true;
                    proof_publish_info = Some((bucket_dir, entry_hash, canon_json));
                } else {
                    proof_ineligible = true;
                }
            } else {
                proof_ineligible = true;
            }
        }
        let robj_builder = ObjectBuilder::new(
            Arc::clone(&isa),
            sym.clone(),
            cranelift_module::default_libcall_names(),
        )
        .map_err(|e| format!("ObjectBuilder {sym}: {e}"))?;
        let mut rmod = ObjectModule::new(robj_builder);
        let r_rt = declare_rt_funcs(&mut rmod)?;
        let rfid = rmod
            .declare_function(&sym, Linkage::Export, &region_sig)
            .map_err(|e| format!("declare export {sym}: {e}"))?;
        let mut r_msg_idx = 0usize;
        let mut r_alloc_msg =
            |m: &mut ObjectModule, text: &str| -> Result<cranelift_module::DataId, String> {
                let msym = format!(".Lchimera_r{}_msg_{}", region.id, r_msg_idx);
                r_msg_idx += 1;
                let did = m
                    .declare_data(&msym, Linkage::Local, false, false)
                    .map_err(|e| format!("declare msg: {e}"))?;
                let mut dd = DataDescription::new();
                let mut bytes = text.as_bytes().to_vec();
                bytes.push(0);
                dd.define(bytes.into_boxed_slice());
                m.define_data(did, &dd)
                    .map_err(|e| format!("define msg: {e}"))?;
                Ok(did)
            };
        let mut rctx = rmod.make_context();
        rctx.func.signature = region_sig.clone();
        let mut local_block_map: BTreeMap<Key, ClBlock> = BTreeMap::new();
        let mut local_pc_list: Vec<(u64, ClBlock)> = Vec::new();
        {
            let mut b = FunctionBuilder::new(&mut rctx.func, fb_ctx);
            let entry_cl = b.create_block();
            b.append_block_params_for_function_params(entry_cl);

            let mut region_refs: Vec<&chimera_ir::Block> = Vec::with_capacity(lifted_blocks.len());
            for ir_blk in &lifted_blocks {
                let clb = b.create_block();
                if local_block_map.insert(ir_blk.key.clone(), clb).is_some() {
                    return Err(format!("duplicate IR block key {:?}", ir_blk.key));
                }
                if let Some(&did) = key_dispatch_ids.get(&ir_blk.key) {
                    local_pc_list.push((did, clb));
                }
                region_refs.push(ir_blk);
            }
            local_pc_list.sort_by_key(|(pc, _)| *pc);
            local_pc_list.dedup_by_key(|(pc, _)| *pc);

            let rt_refs = import_rt_refs(&mut rmod, &r_rt, b.func);
            let scratch_slot =
                b.create_sized_stack_slot(StackSlotData::new(StackSlotKind::ExplicitSlot, 32, 4));

            b.switch_to_block(entry_cl);
            let vm_ptr = b.block_params(entry_cl)[0];
            let entry_pc = b.block_params(entry_cl)[1];
            let out_next_pc_ptr = b.block_params(entry_cl)[2];

            if is_pure_leaf_direct && lifted_blocks.len() == 1 {
                let target_clb = local_block_map[&lifted_blocks[0].key];
                b.ins().jump(target_clb, &[]);
            } else {
                emit_pc_bsearch(
                    &mut b,
                    entry_pc,
                    &local_pc_list,
                    entry_pc,
                    rt_refs.fault,
                    Some(out_next_pc_ptr),
                );
            }

            lower_blocks_into_func(
                &mut b,
                &mut rmod,
                &mut r_alloc_msg,
                &region_refs,
                &local_block_map,
                &key_dispatch_ids,
                &reg_map,
                vm_ptr,
                scratch_slot,
                &rt_refs,
                LoweringMode::Modular { out_next_pc_ptr },
            )?;

            b.seal_all_blocks();
            b.finalize();
        }
        rmod.define_function(rfid, &mut rctx)
            .map_err(|e| format!("Cranelift define_function region_{}: {e}", region.id))?;
        rmod.clear_context(&mut rctx);
        let rbytes = rmod
            .finish()
            .emit()
            .map_err(|e| format!("Cranelift emit region_{}: {e}", region.id))?;
        let obj_bytes = rbytes.len() as u64;
        let (staged, digest) = if let Some((bdir, ehash, cjson)) = proof_publish_info {
            let (st, dig) =
                publish_cached_elf_obj(&bdir, &ehash, &rbytes, &staging_dir, worker_id, idx)?;
            let ir_tmp = bdir.join(format!(
                ".tmp_{}_{}_{}.ir.json",
                std::process::id(),
                worker_id,
                idx
            ));
            let ir_fin = bdir.join(format!("{ehash}.ir.json"));
            if fs::write(&ir_tmp, cjson.as_bytes()).is_ok() {
                let _ = fs::rename(&ir_tmp, &ir_fin);
            }
            (st, dig)
        } else {
            publish_cached_elf_obj(&rdir, &key, &rbytes, &staging_dir, worker_id, idx)?
        };
        Ok(RegionOutcome {
            idx,
            symbol_name: sym,
            content_hash,
            region_key: key,
            obj_sha256: digest,
            obj_path: staged,
            obj_bytes,
            cache_hit: false,
            corrupt_recovered,
            proof_eligible,
            proof_exact_hit: false,
            proof_semantic_hit: false,
            proof_sat_fallbacks,
            proof_unknown_fallbacks,
            proof_ineligible,
            proof_overhead_ms,
            proof_reused_bytes: 0,
        })
    };

    let mut fb_ctx = FunctionBuilderContext::new();
    let mut outcomes: Vec<RegionOutcome> = Vec::with_capacity(plan.regions.len());

    if effective_jobs <= 1 || plan.regions.len() <= 1 {
        for idx in 0..plan.regions.len() {
            outcomes.push(process_one_region(idx, 0, &mut fb_ctx)?);
        }
    } else {
        let worker_count = effective_jobs.min(plan.regions.len());
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let abort_flag = std::sync::atomic::AtomicBool::new(false);
        let worker_results: Vec<Result<Vec<RegionOutcome>, String>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(worker_count);
            for wid in 0..worker_count {
                let next_idx_ref = &next_idx;
                let abort_ref = &abort_flag;
                let process_ref = &process_one_region;
                let total_regions = plan.regions.len();
                handles.push(s.spawn(move || {
                    let mut local_fb = FunctionBuilderContext::new();
                    let mut local_out = Vec::new();
                    loop {
                        if abort_ref.load(std::sync::atomic::Ordering::Relaxed) {
                            break;
                        }
                        let idx = next_idx_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if idx >= total_regions {
                            break;
                        }
                        match process_ref(idx, wid, &mut local_fb) {
                            Ok(o) => local_out.push(o),
                            Err(e) => {
                                abort_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                                return Err(e);
                            }
                        }
                    }
                    Ok(local_out)
                }));
            }
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err("parallel region worker panicked".to_string()))
                })
                .collect()
        });
        for res in worker_results {
            outcomes.extend(res?);
        }
        // Deterministic region index ordering regardless of worker completion order.
        outcomes.sort_by_key(|o| o.idx);
    }

    let mut pc_to_region_fn: Vec<(u64, FuncId)> = Vec::with_capacity(all_keys.len());
    let mut declared_syms: HashMap<String, FuncId> = HashMap::new();
    let mut region_hashes: Vec<u64> = Vec::with_capacity(outcomes.len());
    let mut validated_region_digests: Vec<(String, String)> = Vec::with_capacity(outcomes.len());
    let mut extra_object_paths: Vec<PathBuf> = Vec::with_capacity(outcomes.len());
    let mut seen_obj_syms: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut cache_hits = 0usize;
    let mut cache_misses = 0usize;
    let mut corrupt_cache_recoveries = 0usize;
    let mut spilled_object_bytes = 0u64;
    let mut proof_eligible_regions = 0usize;
    let mut proof_exact_byte_hits = 0usize;
    let mut proof_semantic_hits = 0usize;
    let mut proof_sat_fallbacks = 0usize;
    let mut proof_unknown_or_timeout_fallbacks = 0usize;
    let mut proof_ineligible_fallbacks = 0usize;
    let mut proof_overhead_ms = 0u64;
    let mut proof_reused_obj_bytes = 0u64;
    let mut proof_codegen_avoided_regions = 0usize;

    for o in outcomes {
        let fid = if let Some(&existing) = declared_syms.get(&o.symbol_name) {
            existing
        } else {
            let f = module
                .declare_function(&o.symbol_name, Linkage::Import, &region_sig)
                .map_err(|e| format!("declare {}: {e}", o.symbol_name))?;
            declared_syms.insert(o.symbol_name.clone(), f);
            f
        };
        let region = &plan.regions[o.idx];
        for &bidx in &region.block_indices {
            if let Some(k) = all_keys.get(bidx) {
                if let Some(&did) = key_dispatch_ids.get(k) {
                    pc_to_region_fn.push((did, fid));
                }
            }
        }
        region_hashes.push(o.content_hash);
        validated_region_digests.push((o.region_key, o.obj_sha256));
        if seen_obj_syms.insert(o.symbol_name.clone()) {
            extra_object_paths.push(o.obj_path);
        }
        spilled_object_bytes += o.obj_bytes;
        if o.cache_hit {
            cache_hits += 1;
        } else {
            cache_misses += 1;
        }
        if o.corrupt_recovered {
            corrupt_cache_recoveries += 1;
        }
        if o.proof_eligible {
            proof_eligible_regions += 1;
        }
        if o.proof_exact_hit {
            proof_exact_byte_hits += 1;
            proof_codegen_avoided_regions += 1;
        }
        if o.proof_semantic_hit {
            proof_semantic_hits += 1;
            proof_codegen_avoided_regions += 1;
        }
        proof_sat_fallbacks += o.proof_sat_fallbacks;
        proof_unknown_or_timeout_fallbacks += o.proof_unknown_fallbacks;
        if o.proof_ineligible {
            proof_ineligible_fallbacks += 1;
        }
        proof_overhead_ms += o.proof_overhead_ms;
        proof_reused_obj_bytes += o.proof_reused_bytes;
    }
    pc_to_region_fn.sort_by_key(|(pc, _)| *pc);
    pc_to_region_fn.dedup_by_key(|(pc, _)| *pc);

    // Emit flat sorted `.data.rel.ro` PC->Region dispatch table.
    let table_len = pc_to_region_fn.len();
    let table_id = module
        .declare_data(".Lchimera_pc_table", Linkage::Local, false, false)
        .map_err(|e| format!("declare .Lchimera_pc_table: {e}"))?;
    let mut dd = DataDescription::new();
    dd.set_align(8);
    let mut table_bytes = vec![0u8; table_len * 16];
    for (i, &(pc, _)) in pc_to_region_fn.iter().enumerate() {
        table_bytes[i * 16..i * 16 + 8].copy_from_slice(&pc.to_le_bytes());
    }
    dd.define(table_bytes.into_boxed_slice());
    for (i, &(_, fid)) in pc_to_region_fn.iter().enumerate() {
        let fref = module.declare_func_in_data(fid, &mut dd);
        dd.write_function_addr((i * 16 + 8) as u32, fref);
    }
    module
        .define_data(table_id, &dd)
        .map_err(|e| format!("define .Lchimera_pc_table: {e}"))?;

    // Emit O(1)-size `chimera_guest_enter` trampoline.
    let mut ctx = module.make_context();
    ctx.func.signature = main_sig;
    {
        let mut b = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry_cl = b.create_block();
        b.append_block_params_for_function_params(entry_cl);

        let fn_fault = module.declare_func_in_func(rt.fault, b.func);
        let fn_dispatch_stub = module.declare_func_in_func(rt.dispatch_stub, b.func);
        let table_gv = module.declare_data_in_func(table_id, b.func);
        let region_sig_ref = b.import_signature(region_sig);
        let next_pc_slot =
            b.create_sized_stack_slot(StackSlotData::new(StackSlotKind::ExplicitSlot, 8, 3));

        let loop_blk = b.create_block();
        b.append_block_param(loop_blk, types::I64);
        b.append_block_param(loop_blk, types::I64);

        b.switch_to_block(entry_cl);
        let vm_ptr = b.block_params(entry_cl)[0];
        let start_pc = b.block_params(entry_cl)[1];
        let next_pc_ptr = b.ins().stack_addr(types::I64, next_pc_slot, 0);
        let table_base = b.ins().global_value(types::I64, table_gv);
        b.ins().jump(
            loop_blk,
            &[BlockArg::Value(start_pc), BlockArg::Value(start_pc)],
        );

        b.switch_to_block(loop_blk);
        let cur_pc = b.block_params(loop_blk)[0];
        let last_pc = b.block_params(loop_blk)[1];

        let is_cb_ret = b.ins().icmp_imm(IntCC::Equal, cur_pc, 0x7FFF_FF00i64);
        let cb_ret_blk = b.create_block();
        let after_cb_blk = b.create_block();
        b.ins().brif(is_cb_ret, cb_ret_blk, &[], after_cb_blk, &[]);

        b.switch_to_block(cb_ret_blk);
        let rax_off = VM_REGS_OFF + (rax_idx as i32) * 16;
        let ret_val = b
            .ins()
            .load(types::I64, MemFlags::trusted(), vm_ptr, rax_off);
        b.ins().return_(&[ret_val]);

        b.switch_to_block(after_cb_blk);
        let ge_w = b
            .ins()
            .icmp_imm(IntCC::UnsignedGreaterThanOrEqual, cur_pc, 0x7000_0000i64);
        let lt_w = b
            .ins()
            .icmp_imm(IntCC::UnsignedLessThan, cur_pc, 0x7010_0000i64);
        let in_win_stub = b.ins().band(ge_w, lt_w);
        let ge_l = b
            .ins()
            .icmp_imm(IntCC::UnsignedGreaterThanOrEqual, cur_pc, 0x7100_0000i64);
        let lt_l = b
            .ins()
            .icmp_imm(IntCC::UnsignedLessThan, cur_pc, 0x7110_0000i64);
        let in_lin_stub = b.ins().band(ge_l, lt_l);
        let is_stub = b.ins().bor(in_win_stub, in_lin_stub);
        let stub_blk = b.create_block();
        let bsearch_init_blk = b.create_block();
        b.ins().brif(is_stub, stub_blk, &[], bsearch_init_blk, &[]);

        b.switch_to_block(stub_blk);
        let sc = b.ins().call(fn_dispatch_stub, &[vm_ptr, cur_pc, last_pc]);
        let stub_next = b.inst_results(sc)[0];
        b.ins().jump(
            loop_blk,
            &[BlockArg::Value(stub_next), BlockArg::Value(last_pc)],
        );

        let bsearch_blk = b.create_block();
        b.append_block_param(bsearch_blk, types::I64);
        b.append_block_param(bsearch_blk, types::I64);
        let miss_blk = b.create_block();
        let hit_blk = b.create_block();
        b.append_block_param(hit_blk, types::I64);

        b.switch_to_block(bsearch_init_blk);
        let zero = b.ins().iconst(types::I64, 0);
        let hi_init = b.ins().iconst(types::I64, table_len as i64);
        b.ins().jump(
            bsearch_blk,
            &[BlockArg::Value(zero), BlockArg::Value(hi_init)],
        );

        b.switch_to_block(bsearch_blk);
        let lo = b.block_params(bsearch_blk)[0];
        let hi = b.block_params(bsearch_blk)[1];
        let cond = b.ins().icmp(IntCC::UnsignedLessThan, lo, hi);
        let body_blk = b.create_block();
        b.ins().brif(cond, body_blk, &[], miss_blk, &[]);

        b.switch_to_block(body_blk);
        let diff = b.ins().isub(hi, lo);
        let half = b.ins().ushr_imm(diff, 1);
        let mid = b.ins().iadd(lo, half);
        let off = b.ins().ishl_imm(mid, 4);
        let entry_ptr = b.ins().iadd(table_base, off);
        let mid_pc = b.ins().load(types::I64, MemFlags::trusted(), entry_ptr, 0);
        let eq = b.ins().icmp(IntCC::Equal, cur_pc, mid_pc);
        let neq_blk = b.create_block();
        b.ins()
            .brif(eq, hit_blk, &[BlockArg::Value(entry_ptr)], neq_blk, &[]);

        b.switch_to_block(neq_blk);
        let lt = b.ins().icmp(IntCC::UnsignedLessThan, cur_pc, mid_pc);
        let mid_p1 = b.ins().iadd_imm(mid, 1);
        let new_lo = b.ins().select(lt, lo, mid_p1);
        let new_hi = b.ins().select(lt, mid, hi);
        b.ins().jump(
            bsearch_blk,
            &[BlockArg::Value(new_lo), BlockArg::Value(new_hi)],
        );

        b.switch_to_block(miss_blk);
        let fcode = b.ins().iconst(types::I64, 125);
        let fmsg = b.ins().iconst(types::I64, 0);
        b.ins().call(fn_fault, &[fcode, last_pc, fmsg]);
        let r125 = b.ins().iconst(types::I64, 125);
        b.ins().return_(&[r125]);

        b.switch_to_block(hit_blk);
        let hit_ptr = b.block_params(hit_blk)[0];
        let fn_ptr = b.ins().load(types::I64, MemFlags::trusted(), hit_ptr, 8);
        let call_res =
            b.ins()
                .call_indirect(region_sig_ref, fn_ptr, &[vm_ptr, cur_pc, next_pc_ptr]);
        let status = b.inst_results(call_res)[0];
        let is_cont = b.ins().icmp_imm(IntCC::Equal, status, 0);
        let cont_blk = b.create_block();
        let done_blk = b.create_block();
        b.ins().brif(is_cont, cont_blk, &[], done_blk, &[]);

        b.switch_to_block(cont_blk);
        let next_pc = b
            .ins()
            .load(types::I64, MemFlags::trusted(), next_pc_ptr, 0);
        b.ins().jump(
            loop_blk,
            &[BlockArg::Value(next_pc), BlockArg::Value(cur_pc)],
        );

        b.switch_to_block(done_blk);
        let is_exit = b.ins().icmp_imm(IntCC::Equal, status, 1);
        let exit_blk = b.create_block();
        let fault_ret_blk = b.create_block();
        b.ins().brif(is_exit, exit_blk, &[], fault_ret_blk, &[]);

        b.switch_to_block(exit_blk);
        let exit_val = b
            .ins()
            .load(types::I64, MemFlags::trusted(), next_pc_ptr, 0);
        b.ins().return_(&[exit_val]);

        b.switch_to_block(fault_ret_blk);
        let fault_val = b
            .ins()
            .load(types::I64, MemFlags::trusted(), next_pc_ptr, 0);
        b.ins().return_(&[fault_val]);

        b.seal_all_blocks();
        b.finalize();
    }
    module
        .define_function(main_id, &mut ctx)
        .map_err(|e| format!("Cranelift define_function chimera_guest_enter: {e}"))?;
    module.clear_context(&mut ctx);

    let product = module.finish();
    let object_bytes = product
        .emit()
        .map_err(|e| format!("Cranelift object emit failed: {e}"))?;

    let compile_ms = t_compile.elapsed().as_millis() as u64;
    let telemetry = VelocityTelemetry {
        partition_ms: 0,
        compile_ms,
        total_blocks: all_keys.len(),
        region_count,
        cache_hits,
        cache_misses,
        spilled_object_bytes,
        peak_rss_kib: read_peak_rss_kib(),
        cgroup_memory_bytes: read_cgroup_memory_bytes(),
        corrupt_cache_recoveries,
        jobs: effective_jobs,
        proof_eligible_regions,
        proof_exact_byte_hits,
        proof_semantic_hits,
        proof_sat_fallbacks,
        proof_unknown_or_timeout_fallbacks,
        proof_ineligible_fallbacks,
        proof_overhead_ms,
        proof_reused_obj_bytes,
        proof_codegen_avoided_regions,
    };
    let runtime_c = emit_runtime_c(shell, &reg_map);
    Ok(CraneliftArtifact {
        object_bytes,
        runtime_c,
        target_triple: triple_str.to_string(),
        block_count: all_keys.len(),
        region_count,
        region_hashes,
        extra_object_paths,
        telemetry,
        validated_region_digests,
        staging_dir: Some(staging_dir),
    })
}

/// Backwards-compatible entry point compiling for the configured (AArch64 by default) target.
pub fn compile_aarch64_object(
    program: &Program,
    cfg: &CraneliftConfig,
) -> Result<CraneliftArtifact, String> {
    compile_native_object(program, cfg)
}

struct RtFuncRefs {
    fault: cranelift_codegen::ir::FuncRef,
    load: cranelift_codegen::ir::FuncRef,
    store: cranelift_codegen::ir::FuncRef,
    vload: cranelift_codegen::ir::FuncRef,
    vstore: cranelift_codegen::ir::FuncRef,
    push64: cranelift_codegen::ir::FuncRef,
    pop64: cranelift_codegen::ir::FuncRef,
    shadow_push: cranelift_codegen::ir::FuncRef,
    shadow_pop: cranelift_codegen::ir::FuncRef,
    div: cranelift_codegen::ir::FuncRef,
    pdep_pext: cranelift_codegen::ir::FuncRef,
    cpuid: cranelift_codegen::ir::FuncRef,
    xgetbv: cranelift_codegen::ir::FuncRef,
    atomic_rmw: cranelift_codegen::ir::FuncRef,
    cmpxchg: cranelift_codegen::ir::FuncRef,
    cmpxchg128: cranelift_codegen::ir::FuncRef,
    vint_bin: cranelift_codegen::ir::FuncRef,
    vint_shift: cranelift_codegen::ir::FuncRef,
    vfp_bin: cranelift_codegen::ir::FuncRef,
    vfp_sqrt: cranelift_codegen::ir::FuncRef,
    vfma: cranelift_codegen::ir::FuncRef,
    vshuffle: cranelift_codegen::ir::FuncRef,
    vf64_cmp: cranelift_codegen::ir::FuncRef,
    vf32_cmp: cranelift_codegen::ir::FuncRef,
    vlegacy: cranelift_codegen::ir::FuncRef,
    vscalar: cranelift_codegen::ir::FuncRef,
    x87: cranelift_codegen::ir::FuncRef,
    syscall: cranelift_codegen::ir::FuncRef,
    dispatch_stub: cranelift_codegen::ir::FuncRef,
    checkpoint_bb: cranelift_codegen::ir::FuncRef,
}

fn import_rt_refs(
    module: &mut ObjectModule,
    rt: &RtFuncs,
    func: &mut cranelift_codegen::ir::Function,
) -> RtFuncRefs {
    RtFuncRefs {
        fault: module.declare_func_in_func(rt.fault, func),
        load: module.declare_func_in_func(rt.load, func),
        store: module.declare_func_in_func(rt.store, func),
        vload: module.declare_func_in_func(rt.vload, func),
        vstore: module.declare_func_in_func(rt.vstore, func),
        push64: module.declare_func_in_func(rt.push64, func),
        pop64: module.declare_func_in_func(rt.pop64, func),
        shadow_push: module.declare_func_in_func(rt.shadow_push, func),
        shadow_pop: module.declare_func_in_func(rt.shadow_pop, func),
        div: module.declare_func_in_func(rt.div, func),
        pdep_pext: module.declare_func_in_func(rt.pdep_pext, func),
        cpuid: module.declare_func_in_func(rt.cpuid, func),
        xgetbv: module.declare_func_in_func(rt.xgetbv, func),
        atomic_rmw: module.declare_func_in_func(rt.atomic_rmw, func),
        cmpxchg: module.declare_func_in_func(rt.cmpxchg, func),
        cmpxchg128: module.declare_func_in_func(rt.cmpxchg128, func),
        vint_bin: module.declare_func_in_func(rt.vint_bin, func),
        vint_shift: module.declare_func_in_func(rt.vint_shift, func),
        vfp_bin: module.declare_func_in_func(rt.vfp_bin, func),
        vfp_sqrt: module.declare_func_in_func(rt.vfp_sqrt, func),
        vfma: module.declare_func_in_func(rt.vfma, func),
        vshuffle: module.declare_func_in_func(rt.vshuffle, func),
        vf64_cmp: module.declare_func_in_func(rt.vf64_cmp, func),
        vf32_cmp: module.declare_func_in_func(rt.vf32_cmp, func),
        vlegacy: module.declare_func_in_func(rt.vlegacy, func),
        vscalar: module.declare_func_in_func(rt.vscalar, func),
        x87: module.declare_func_in_func(rt.x87, func),
        syscall: module.declare_func_in_func(rt.syscall, func),
        dispatch_stub: module.declare_func_in_func(rt.dispatch_stub, func),
        checkpoint_bb: module.declare_func_in_func(rt.checkpoint_bb, func),
    }
}

#[derive(Clone, Copy)]
enum LoweringMode {
    Monolithic { shared_dispatch_blk: ClBlock },
    Modular { out_next_pc_ptr: ClValue },
}

#[allow(clippy::too_many_arguments)]
fn lower_blocks_into_func<F>(
    b: &mut FunctionBuilder<'_>,
    module: &mut ObjectModule,
    alloc_msg: &mut F,
    blocks: &[&chimera_ir::Block],
    block_map: &BTreeMap<Key, ClBlock>,
    key_dispatch_ids: &HashMap<Key, u64>,
    reg_map: &HashMap<String, usize>,
    vm_ptr: ClValue,
    scratch_slot: StackSlot,
    rt_refs: &RtFuncRefs,
    mode: LoweringMode,
) -> Result<(), String>
where
    F: FnMut(&mut ObjectModule, &str) -> Result<cranelift_module::DataId, String>,
{
    let fn_fault = rt_refs.fault;
    let fn_load = rt_refs.load;
    let fn_store = rt_refs.store;
    let fn_vload = rt_refs.vload;
    let fn_vstore = rt_refs.vstore;
    let fn_push64 = rt_refs.push64;
    let fn_pop64 = rt_refs.pop64;
    let fn_shadow_push = rt_refs.shadow_push;
    let fn_shadow_pop = rt_refs.shadow_pop;
    let fn_div = rt_refs.div;
    let fn_pdep_pext = rt_refs.pdep_pext;
    let fn_cpuid = rt_refs.cpuid;
    let fn_xgetbv = rt_refs.xgetbv;
    let fn_atomic_rmw = rt_refs.atomic_rmw;
    let fn_cmpxchg = rt_refs.cmpxchg;
    let fn_cmpxchg128 = rt_refs.cmpxchg128;
    let fn_vint_bin = rt_refs.vint_bin;
    let fn_vint_shift = rt_refs.vint_shift;
    let fn_vfp_bin = rt_refs.vfp_bin;
    let fn_vfp_sqrt = rt_refs.vfp_sqrt;
    let fn_vfma = rt_refs.vfma;
    let fn_vshuffle = rt_refs.vshuffle;
    let fn_vf64_cmp = rt_refs.vf64_cmp;
    let fn_vf32_cmp = rt_refs.vf32_cmp;
    let fn_vlegacy = rt_refs.vlegacy;
    let fn_vscalar = rt_refs.vscalar;
    let fn_x87 = rt_refs.x87;
    let fn_syscall = rt_refs.syscall;

    let emit_fault = |b: &mut FunctionBuilder<'_>, code: i64, pc: u64| {
        let c_val = b.ins().iconst(types::I64, code);
        let p_val = b.ins().iconst(types::I64, pc as i64);
        let null = b.ins().iconst(types::I64, 0);
        b.ins().call(fn_fault, &[c_val, p_val, null]);
    };

    let emit_ret_continue =
        |b: &mut FunctionBuilder<'_>, target_pc: ClValue, fault_pc: ClValue| match mode {
            LoweringMode::Monolithic {
                shared_dispatch_blk,
            } => {
                b.ins().jump(
                    shared_dispatch_blk,
                    &[BlockArg::Value(target_pc), BlockArg::Value(fault_pc)],
                );
            }
            LoweringMode::Modular { out_next_pc_ptr } => {
                b.ins()
                    .store(MemFlags::trusted(), target_pc, out_next_pc_ptr, 0);
                let c0 = b.ins().iconst(types::I64, 0);
                b.ins().return_(&[c0]);
            }
        };

    let emit_ret_exit = |b: &mut FunctionBuilder<'_>, status: ClValue| match mode {
        LoweringMode::Monolithic { .. } => {
            b.ins().return_(&[status]);
        }
        LoweringMode::Modular { out_next_pc_ptr } => {
            b.ins()
                .store(MemFlags::trusted(), status, out_next_pc_ptr, 0);
            let c1 = b.ins().iconst(types::I64, 1);
            b.ins().return_(&[c1]);
        }
    };

    let emit_ret_fault = |b: &mut FunctionBuilder<'_>, code: i64| {
        let cv = b.ins().iconst(types::I64, code);
        match mode {
            LoweringMode::Monolithic { .. } => {
                b.ins().return_(&[cv]);
            }
            LoweringMode::Modular { out_next_pc_ptr } => {
                b.ins().store(MemFlags::trusted(), cv, out_next_pc_ptr, 0);
                let c2 = b.ins().iconst(types::I64, 2);
                b.ins().return_(&[c2]);
            }
        }
    };

    let jump_or_region_exit =
        |b: &mut FunctionBuilder<'_>, target: &Key, label: &str| -> Result<(), String> {
            if let Some(&dst) = block_map.get(target) {
                b.ins().jump(dst, &[]);
                Ok(())
            } else if let Some(&did) = key_dispatch_ids.get(target) {
                match mode {
                    LoweringMode::Monolithic { .. } => Err(format!("missing {label} {target:?}")),
                    LoweringMode::Modular { out_next_pc_ptr } => {
                        let nxt = b.ins().iconst(types::I64, did as i64);
                        b.ins().store(MemFlags::trusted(), nxt, out_next_pc_ptr, 0);
                        let c0 = b.ins().iconst(types::I64, 0);
                        b.ins().return_(&[c0]);
                        Ok(())
                    }
                }
            } else {
                Err(format!("missing {label} {target:?}"))
            }
        };

    let resolve_branch_target = |b: &mut FunctionBuilder<'_>,
                                 target: &Key,
                                 label: &str|
     -> Result<(ClBlock, Option<(ClBlock, u64)>), String> {
        if let Some(&dst) = block_map.get(target) {
            Ok((dst, None))
        } else if let Some(&did) = key_dispatch_ids.get(target) {
            match mode {
                LoweringMode::Monolithic { .. } => Err(format!("missing {label} {target:?}")),
                LoweringMode::Modular { .. } => {
                    let stub = b.create_block();
                    Ok((stub, Some((stub, did))))
                }
            }
        } else {
            Err(format!("missing {label} {target:?}"))
        }
    };
    let fill_region_exit_stub = |b: &mut FunctionBuilder<'_>, pending: Option<(ClBlock, u64)>| {
        if let (Some((stub, target_pc)), LoweringMode::Modular { out_next_pc_ptr }) =
            (pending, mode)
        {
            b.switch_to_block(stub);
            let nxt = b.ins().iconst(types::I64, target_pc as i64);
            b.ins().store(MemFlags::trusted(), nxt, out_next_pc_ptr, 0);
            let c0 = b.ins().iconst(types::I64, 0);
            b.ins().return_(&[c0]);
        }
    };

    let modular_out_ptr = match mode {
        LoweringMode::Monolithic { .. } => None,
        LoweringMode::Modular { out_next_pc_ptr } => Some(out_next_pc_ptr),
    };

    let emit_bb_ckpt = std::env::var("CHIMERA_EMIT_BLOCK_CHECKPOINTS").as_deref() == Ok("1");
    for &ir_blk in blocks {
        let clb = block_map[&ir_blk.key];
        b.switch_to_block(clb);
        let pc = ir_blk.key.pc;
        if emit_bb_ckpt {
            let pc_val = b.ins().iconst(types::I64, pc as i64);
            b.ins().call(rt_refs.checkpoint_bb, &[vm_ptr, pc_val]);
        }
        let mut temps: HashMap<u16, ClValue> = HashMap::new();
        let mut vtemps: HashMap<u16, StackSlot> = HashMap::new();

        let resolve_atom = |b: &mut FunctionBuilder<'_>,
                            temps: &HashMap<u16, ClValue>,
                            a: &Atom|
         -> Result<ClValue, String> {
            match a {
                Atom::Const {
                    value: ConstValue::Int(n),
                    ty,
                } => {
                    let w = ty_width(*ty)?;
                    Ok(b.ins().iconst(types::I64, (*n & width_mask(w)) as i64))
                }
                Atom::Const {
                    value: ConstValue::Bool(v),
                    ..
                } => Ok(b.ins().iconst(types::I64, i64::from(*v))),
                Atom::Value { id, .. } => temps
                    .get(id)
                    .copied()
                    .ok_or_else(|| format!("undefined SSA value {id} in block 0x{pc:x}")),
            }
        };

        let alloc_vslot = |b: &mut FunctionBuilder<'_>,
                           vtemps: &mut HashMap<u16, StackSlot>,
                           vid: u16|
         -> StackSlot {
            let slot =
                b.create_sized_stack_slot(StackSlotData::new(StackSlotKind::ExplicitSlot, 32, 4));
            vtemps.insert(vid, slot);
            slot
        };

        let get_vslot_addr = |b: &mut FunctionBuilder<'_>,
                              vtemps: &HashMap<u16, StackSlot>,
                              vid: u16|
         -> Result<ClValue, String> {
            let slot = *vtemps
                .get(&vid)
                .ok_or_else(|| format!("undefined vector SSA value {vid}"))?;
            Ok(b.ins().stack_addr(types::I64, slot, 0))
        };

        let copy32 = |b: &mut FunctionBuilder<'_>, dst_ptr: ClValue, src_ptr: ClValue| {
            for off in [0i32, 8, 16, 24] {
                let v = b.ins().load(types::I64, MemFlags::trusted(), src_ptr, off);
                b.ins().store(MemFlags::trusted(), v, dst_ptr, off);
            }
        };

        for eff in &ir_blk.effects {
            match eff {
                Effect::ReadReg { out, reg, lsb } => {
                    let idx = *reg_map
                        .get(reg)
                        .ok_or_else(|| format!("undeclared register {reg}"))?;
                    let w = ty_width(out.ty)?;
                    let off = VM_REGS_OFF + (idx as i32) * 16;
                    let raw = b.ins().load(types::I64, MemFlags::trusted(), vm_ptr, off);
                    let shifted = if *lsb > 0 {
                        b.ins().ushr_imm(raw, i64::from(*lsb))
                    } else {
                        raw
                    };
                    let masked = if w < 64 {
                        b.ins().band_imm(shifted, width_mask(w) as i64)
                    } else {
                        shifted
                    };
                    temps.insert(out.id, masked);
                }
                Effect::WriteReg {
                    reg,
                    src,
                    policy,
                    lsb,
                } => {
                    let idx = *reg_map
                        .get(reg)
                        .ok_or_else(|| format!("undeclared register {reg}"))?;
                    let w = ty_width(src.ty())?;
                    let val = resolve_atom(b, &temps, src)?;
                    let off = VM_REGS_OFF + (idx as i32) * 16;
                    let m = width_mask(w);
                    let masked = if w < 64 {
                        b.ins().band_imm(val, m as i64)
                    } else {
                        val
                    };
                    match policy.as_str() {
                        "replace" | "zero_extend" => {
                            b.ins().store(MemFlags::trusted(), masked, vm_ptr, off);
                            let all1 = b.ins().iconst(types::I64, -1i64);
                            b.ins().store(MemFlags::trusted(), all1, vm_ptr, off + 8);
                        }
                        "merge" => {
                            let old = b.ins().load(types::I64, MemFlags::trusted(), vm_ptr, off);
                            let field_mask = m << *lsb;
                            let cleared = b.ins().band_imm(old, (!field_mask) as i64);
                            let ins_v = if *lsb > 0 {
                                b.ins().ishl_imm(masked, i64::from(*lsb))
                            } else {
                                masked
                            };
                            let merged = b.ins().bor(cleared, ins_v);
                            b.ins().store(MemFlags::trusted(), merged, vm_ptr, off);
                            let old_def =
                                b.ins()
                                    .load(types::I64, MemFlags::trusted(), vm_ptr, off + 8);
                            let new_def = b.ins().bor_imm(old_def, field_mask as i64);
                            b.ins().store(MemFlags::trusted(), new_def, vm_ptr, off + 8);
                        }
                        _ => return Err(format!("unsupported write_reg policy {policy}")),
                    }
                }
                Effect::ReadFlag { out, name } => {
                    let fi = flag_index(name).ok_or_else(|| format!("unknown flag {name}"))?;
                    let off = VM_FLAGS_OFF + (fi as i32) * 2;
                    let v8 = b.ins().load(types::I8, MemFlags::trusted(), vm_ptr, off);
                    let v64 = b.ins().uextend(types::I64, v8);
                    temps.insert(out.id, v64);
                }
                Effect::WriteFlag { name, src } => {
                    let fi = flag_index(name).ok_or_else(|| format!("unknown flag {name}"))?;
                    let off = VM_FLAGS_OFF + (fi as i32) * 2;
                    match src {
                        None => {
                            let z = b.ins().iconst(types::I8, 0);
                            b.ins().store(MemFlags::trusted(), z, vm_ptr, off + 1);
                        }
                        Some(a) => {
                            let v = resolve_atom(b, &temps, a)?;
                            let v8 = b.ins().ireduce(types::I8, v);
                            let one = b.ins().iconst(types::I8, 1);
                            b.ins().store(MemFlags::trusted(), v8, vm_ptr, off);
                            b.ins().store(MemFlags::trusted(), one, vm_ptr, off + 1);
                        }
                    }
                }
                Effect::WriteFlagSelect {
                    name,
                    cond,
                    yes,
                    no,
                } => {
                    let fi = flag_index(name).ok_or_else(|| format!("unknown flag {name}"))?;
                    let off = VM_FLAGS_OFF + (fi as i32) * 2;
                    let c = resolve_atom(b, &temps, cond)?;
                    let cz = b.ins().icmp_imm(IntCC::NotEqual, c, 0);
                    let (yv, yd) = match yes {
                        Some(a) => (resolve_atom(b, &temps, a)?, b.ins().iconst(types::I64, 1)),
                        None => (b.ins().iconst(types::I64, 0), b.ins().iconst(types::I64, 0)),
                    };
                    let (nv, nd) = match no {
                        Some(a) => (resolve_atom(b, &temps, a)?, b.ins().iconst(types::I64, 1)),
                        None => (b.ins().iconst(types::I64, 0), b.ins().iconst(types::I64, 0)),
                    };
                    let sv = b.ins().select(cz, yv, nv);
                    let sd = b.ins().select(cz, yd, nd);
                    let sv8 = b.ins().ireduce(types::I8, sv);
                    let sd8 = b.ins().ireduce(types::I8, sd);
                    b.ins().store(MemFlags::trusted(), sv8, vm_ptr, off);
                    b.ins().store(MemFlags::trusted(), sd8, vm_ptr, off + 1);
                }
                Effect::Alu {
                    out,
                    alu,
                    lhs,
                    rhs,
                    flags,
                } => {
                    let w = ty_width(out.ty)?;
                    let m = width_mask(w);
                    let l = resolve_atom(b, &temps, lhs)?;
                    let r = resolve_atom(b, &temps, rhs)?;
                    let l = if w < 64 {
                        b.ins().band_imm(l, m as i64)
                    } else {
                        l
                    };
                    let r = if w < 64 {
                        b.ins().band_imm(r, m as i64)
                    } else {
                        r
                    };
                    let raw = match alu.as_str() {
                        "add" => b.ins().iadd(l, r),
                        "sub" => b.ins().isub(l, r),
                        "and" => b.ins().band(l, r),
                        "or" => b.ins().bor(l, r),
                        "xor" => b.ins().bxor(l, r),
                        "mul" => b.ins().imul(l, r),
                        "shl" => {
                            let sh = b.ins().band_imm(r, i64::from(w - 1));
                            b.ins().ishl(l, sh)
                        }
                        "lshr" => {
                            let sh = b.ins().band_imm(r, i64::from(w - 1));
                            b.ins().ushr(l, sh)
                        }
                        "ashr" => {
                            let sh = b.ins().band_imm(r, i64::from(w - 1));
                            if w < 64 {
                                let sign_sh = i64::from(64 - w);
                                let sext = b.ins().ishl_imm(l, sign_sh);
                                let sext = b.ins().sshr_imm(sext, sign_sh);
                                b.ins().sshr(sext, sh)
                            } else {
                                b.ins().sshr(l, sh)
                            }
                        }
                        _ => return Err(format!("unsupported ALU op {alu}")),
                    };
                    let res = if w < 64 {
                        b.ins().band_imm(raw, m as i64)
                    } else {
                        raw
                    };
                    temps.insert(out.id, res);
                    for (fname, fv) in flags {
                        let fval = emit_alu_flag(b, alu, fname, w, l, r, res)?;
                        temps.insert(fv.id, fval);
                    }
                }
                Effect::AluCarry {
                    out,
                    alu,
                    lhs,
                    rhs,
                    carry_in,
                    flags,
                } => {
                    let w = ty_width(out.ty)?;
                    let m = width_mask(w);
                    let l = resolve_atom(b, &temps, lhs)?;
                    let r = resolve_atom(b, &temps, rhs)?;
                    let cin = resolve_atom(b, &temps, carry_in)?;
                    let cin = b.ins().band_imm(cin, 1);
                    let l = if w < 64 {
                        b.ins().band_imm(l, m as i64)
                    } else {
                        l
                    };
                    let r = if w < 64 {
                        b.ins().band_imm(r, m as i64)
                    } else {
                        r
                    };
                    let (res, carry_bool) = if alu == "adc" {
                        let t1 = b.ins().iadd(l, r);
                        let t2 = b.ins().iadd(t1, cin);
                        let res = if w < 64 {
                            b.ins().band_imm(t2, m as i64)
                        } else {
                            t2
                        };
                        let c = if w < 64 {
                            let sh = b.ins().ushr_imm(t2, i64::from(w));
                            b.ins().icmp_imm(IntCC::NotEqual, sh, 0)
                        } else {
                            let c1 = b.ins().icmp(IntCC::UnsignedLessThan, t1, l);
                            let c2 = b.ins().icmp(IntCC::UnsignedLessThan, t2, t1);
                            b.ins().bor(c1, c2)
                        };
                        (res, c)
                    } else {
                        let t1 = b.ins().isub(l, r);
                        let t2 = b.ins().isub(t1, cin);
                        let res = if w < 64 {
                            b.ins().band_imm(t2, m as i64)
                        } else {
                            t2
                        };
                        let b1 = b.ins().icmp(IntCC::UnsignedLessThan, l, r);
                        let b2 = b.ins().icmp(IntCC::UnsignedLessThan, t1, cin);
                        (res, b.ins().bor(b1, b2))
                    };
                    temps.insert(out.id, res);
                    for (fname, fv) in flags {
                        let fval = if matches!(fname.as_str(), "carry" | "borrow") {
                            b.ins().uextend(types::I64, carry_bool)
                        } else {
                            let base_op = if alu == "adc" { "add" } else { "sub" };
                            emit_alu_flag(b, base_op, fname, w, l, r, res)?
                        };
                        temps.insert(fv.id, fval);
                    }
                }
                Effect::MulHigh {
                    out,
                    lhs,
                    rhs,
                    signed,
                } => {
                    let w = ty_width(out.ty)?;
                    let l = resolve_atom(b, &temps, lhs)?;
                    let r = resolve_atom(b, &temps, rhs)?;
                    let hi = if w == 64 {
                        if *signed {
                            b.ins().smulhi(l, r)
                        } else {
                            b.ins().umulhi(l, r)
                        }
                    } else {
                        let (le, re) = if *signed {
                            let l32 = b.ins().ireduce(types::I32, l);
                            let r32 = b.ins().ireduce(types::I32, r);
                            (
                                b.ins().sextend(types::I64, l32),
                                b.ins().sextend(types::I64, r32),
                            )
                        } else {
                            (
                                b.ins().band_imm(l, 0xffff_ffff),
                                b.ins().band_imm(r, 0xffff_ffff),
                            )
                        };
                        let prod = b.ins().imul(le, re);
                        let sh = b.ins().ushr_imm(prod, 32);
                        b.ins().band_imm(sh, 0xffff_ffff)
                    };
                    temps.insert(out.id, hi);
                }
                Effect::Div {
                    out,
                    lhs,
                    high,
                    rhs,
                    signed,
                    remainder,
                } => {
                    let w = ty_width(out.ty)?;
                    let l = resolve_atom(b, &temps, lhs)?;
                    let h = resolve_atom(b, &temps, high)?;
                    let r = resolve_atom(b, &temps, rhs)?;
                    let wv = b.ins().iconst(types::I64, i64::from(w));
                    let sv = b.ins().iconst(types::I64, i64::from(*signed));
                    let rv = b.ins().iconst(types::I64, i64::from(*remainder));
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    let call = b.ins().call(fn_div, &[l, h, r, wv, sv, rv, pcv]);
                    let res = b.inst_results(call)[0];
                    let masked = if w < 64 {
                        b.ins().band_imm(res, width_mask(w) as i64)
                    } else {
                        res
                    };
                    temps.insert(out.id, masked);
                }
                Effect::BitOp { out, bit_op, src } => {
                    let w = ty_width(out.ty)?;
                    let v = resolve_atom(b, &temps, src)?;
                    let v = if w < 64 {
                        b.ins().band_imm(v, width_mask(w) as i64)
                    } else {
                        v
                    };
                    let res = match bit_op.as_str() {
                        "popcnt" => b.ins().popcnt(v),
                        "ctz" => {
                            if w == 64 {
                                b.ins().ctz(v)
                            } else {
                                let bit = b.ins().iconst(types::I64, 1i64 << w);
                                let ored = b.ins().bor(v, bit);
                                b.ins().ctz(ored)
                            }
                        }
                        "clz" => {
                            if w == 64 {
                                b.ins().clz(v)
                            } else {
                                let c64 = b.ins().clz(v);
                                let adj = b.ins().iconst(types::I64, i64::from(64 - w));
                                b.ins().isub(c64, adj)
                            }
                        }
                        "bswap" => match w {
                            16 => {
                                let v16 = b.ins().ireduce(types::I16, v);
                                let sw = b.ins().bswap(v16);
                                b.ins().uextend(types::I64, sw)
                            }
                            32 => {
                                let v32 = b.ins().ireduce(types::I32, v);
                                let sw = b.ins().bswap(v32);
                                b.ins().uextend(types::I64, sw)
                            }
                            _ => b.ins().bswap(v),
                        },
                        _ => return Err(format!("unsupported bit_op {bit_op}")),
                    };
                    temps.insert(out.id, res);
                }
                Effect::BitDeposit {
                    out,
                    dep_op,
                    src,
                    mask: m_atom,
                } => {
                    let w = ty_width(out.ty)?;
                    let sv = resolve_atom(b, &temps, src)?;
                    let mv = resolve_atom(b, &temps, m_atom)?;
                    let is_pext = b.ins().iconst(types::I64, i64::from(dep_op == "pext"));
                    let call = b.ins().call(fn_pdep_pext, &[sv, mv, is_pext]);
                    let res = b.inst_results(call)[0];
                    let masked = if w < 64 {
                        b.ins().band_imm(res, width_mask(w) as i64)
                    } else {
                        res
                    };
                    temps.insert(out.id, masked);
                }
                Effect::Cast { out, src, kind } => {
                    let sw = ty_width(src.ty())?;
                    let dw = ty_width(out.ty)?;
                    let v = resolve_atom(b, &temps, src)?;
                    let res = match kind.as_str() {
                        "trunc" | "zext" => {
                            if dw < 64 {
                                b.ins().band_imm(v, width_mask(dw) as i64)
                            } else {
                                b.ins().band_imm(v, width_mask(sw) as i64)
                            }
                        }
                        "sext" => {
                            let sh = i64::from(64 - sw);
                            let l = b.ins().ishl_imm(v, sh);
                            let s = b.ins().sshr_imm(l, sh);
                            if dw < 64 {
                                b.ins().band_imm(s, width_mask(dw) as i64)
                            } else {
                                s
                            }
                        }
                        _ => return Err(format!("unsupported cast kind {kind}")),
                    };
                    temps.insert(out.id, res);
                }
                Effect::BoolNot { out, src } => {
                    let v = resolve_atom(b, &temps, src)?;
                    let res = b.ins().bxor_imm(v, 1);
                    let res = b.ins().band_imm(res, 1);
                    temps.insert(out.id, res);
                }
                Effect::Select { out, cond, yes, no } => {
                    let c = resolve_atom(b, &temps, cond)?;
                    let y = resolve_atom(b, &temps, yes)?;
                    let n = resolve_atom(b, &temps, no)?;
                    let cz = b.ins().icmp_imm(IntCC::NotEqual, c, 0);
                    let res = b.ins().select(cz, y, n);
                    temps.insert(out.id, res);
                }
                Effect::Load { out, addr } => {
                    let w = ty_width(out.ty)?;
                    let a = resolve_atom(b, &temps, addr)?;
                    let sz = b.ins().iconst(types::I64, i64::from(w / 8));
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    let call = b.ins().call(fn_load, &[vm_ptr, a, sz, pcv]);
                    temps.insert(out.id, b.inst_results(call)[0]);
                }
                Effect::Store { addr, src } => {
                    let w = ty_width(src.ty())?;
                    let a = resolve_atom(b, &temps, addr)?;
                    let v = resolve_atom(b, &temps, src)?;
                    let sz = b.ins().iconst(types::I64, i64::from(w / 8));
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    b.ins().call(fn_store, &[vm_ptr, a, sz, v, pcv]);
                }
                Effect::ReadFsBase { out } | Effect::ReadGsBase { out } => {
                    let base_off = if matches!(eff, Effect::ReadFsBase { .. }) {
                        VM_FS_BASE_OFF
                    } else {
                        VM_GS_BASE_OFF
                    };
                    let base = b
                        .ins()
                        .load(types::I64, MemFlags::trusted(), vm_ptr, base_off);
                    temps.insert(out.id, base);
                }
                Effect::FsLoad { out, disp } | Effect::GsLoad { out, disp } => {
                    let base_off = if matches!(eff, Effect::FsLoad { .. }) {
                        VM_FS_BASE_OFF
                    } else {
                        VM_GS_BASE_OFF
                    };
                    let w = ty_width(out.ty)?;
                    let base = b
                        .ins()
                        .load(types::I64, MemFlags::trusted(), vm_ptr, base_off);
                    let a = b.ins().iadd_imm(base, *disp);
                    let sz = b.ins().iconst(types::I64, i64::from(w / 8));
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    let call = b.ins().call(fn_load, &[vm_ptr, a, sz, pcv]);
                    temps.insert(out.id, b.inst_results(call)[0]);
                }
                Effect::FsStore { disp, src } | Effect::GsStore { disp, src } => {
                    let base_off = if matches!(eff, Effect::FsStore { .. }) {
                        VM_FS_BASE_OFF
                    } else {
                        VM_GS_BASE_OFF
                    };
                    let w = ty_width(src.ty())?;
                    let base = b
                        .ins()
                        .load(types::I64, MemFlags::trusted(), vm_ptr, base_off);
                    let a = b.ins().iadd_imm(base, *disp);
                    let v = resolve_atom(b, &temps, src)?;
                    let sz = b.ins().iconst(types::I64, i64::from(w / 8));
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    b.ins().call(fn_store, &[vm_ptr, a, sz, v, pcv]);
                }
                Effect::Push64 { stack_reg, src } => {
                    let idx = *reg_map
                        .get(stack_reg)
                        .ok_or_else(|| format!("undeclared stack reg {stack_reg}"))?;
                    let v = resolve_atom(b, &temps, src)?;
                    let ridx = b.ins().iconst(types::I64, idx as i64);
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    b.ins().call(fn_push64, &[vm_ptr, ridx, v, pcv]);
                }
                Effect::Pop64 { out, stack_reg } => {
                    let idx = *reg_map
                        .get(stack_reg)
                        .ok_or_else(|| format!("undeclared stack reg {stack_reg}"))?;
                    let ridx = b.ins().iconst(types::I64, idx as i64);
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    let call = b.ins().call(fn_pop64, &[vm_ptr, ridx, pcv]);
                    temps.insert(out.id, b.inst_results(call)[0]);
                }
                Effect::CheckTarget { src, expected } => {
                    let v = resolve_atom(b, &temps, src)?;
                    let ok = b.ins().icmp_imm(IntCC::Equal, v, *expected as i64);
                    let ok_blk = b.create_block();
                    let bad_blk = b.create_block();
                    b.ins().brif(ok, ok_blk, &[], bad_blk, &[]);
                    b.switch_to_block(bad_blk);
                    emit_fault(b, 125, pc);
                    let c125 = b.ins().iconst(types::I64, 125);
                    b.ins().return_(&[c125]);
                    b.switch_to_block(ok_blk);
                }
                Effect::Fence { .. } => {
                    b.ins().fence();
                }
                Effect::AtomicRmw {
                    out,
                    rmw_op,
                    addr,
                    src,
                } => {
                    let w = ty_width(out.ty)?;
                    let op_id = match rmw_op.as_str() {
                        "xchg" => 0,
                        "add" => 1,
                        "sub" => 2,
                        "and" => 3,
                        "or" => 4,
                        "xor" => 5,
                        "smin" => 6,
                        "smax" => 7,
                        "umin" => 8,
                        "umax" => 9,
                        _ => return Err(format!("unsupported atomic_rmw {rmw_op}")),
                    };
                    let a = resolve_atom(b, &temps, addr)?;
                    let sv = resolve_atom(b, &temps, src)?;
                    let sz = b.ins().iconst(types::I64, i64::from(w / 8));
                    let oid = b.ins().iconst(types::I64, op_id);
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    let call = b.ins().call(fn_atomic_rmw, &[vm_ptr, a, sv, sz, oid, pcv]);
                    temps.insert(out.id, b.inst_results(call)[0]);
                }
                Effect::CmpXchg {
                    out,
                    exchanged,
                    addr,
                    expected,
                    desired,
                } => {
                    let w = ty_width(out.ty)?;
                    let a = resolve_atom(b, &temps, addr)?;
                    let exp = resolve_atom(b, &temps, expected)?;
                    let des = resolve_atom(b, &temps, desired)?;
                    let sz = b.ins().iconst(types::I64, i64::from(w / 8));
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    let sptr = b.ins().stack_addr(types::I64, scratch_slot, 0);
                    let call = b
                        .ins()
                        .call(fn_cmpxchg, &[vm_ptr, a, exp, des, sz, pcv, sptr]);
                    temps.insert(out.id, b.inst_results(call)[0]);
                    let exch = b.ins().load(types::I64, MemFlags::trusted(), sptr, 0);
                    temps.insert(exchanged.id, exch);
                }
                Effect::CmpXchg128 {
                    out_lo,
                    out_hi,
                    exchanged,
                    addr,
                    exp_lo,
                    exp_hi,
                    des_lo,
                    des_hi,
                } => {
                    let a = resolve_atom(b, &temps, addr)?;
                    let el = resolve_atom(b, &temps, exp_lo)?;
                    let eh = resolve_atom(b, &temps, exp_hi)?;
                    let dl = resolve_atom(b, &temps, des_lo)?;
                    let dh = resolve_atom(b, &temps, des_hi)?;
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    let sptr = b.ins().stack_addr(types::I64, scratch_slot, 0);
                    b.ins()
                        .call(fn_cmpxchg128, &[vm_ptr, a, el, eh, dl, dh, pcv, sptr]);
                    let ol = b.ins().load(types::I64, MemFlags::trusted(), sptr, 0);
                    let oh = b.ins().load(types::I64, MemFlags::trusted(), sptr, 8);
                    let ex = b.ins().load(types::I64, MemFlags::trusted(), sptr, 16);
                    temps.insert(out_lo.id, ol);
                    temps.insert(out_hi.id, oh);
                    temps.insert(exchanged.id, ex);
                }
                Effect::Cpuid {
                    eax_out,
                    ebx_out,
                    ecx_out,
                    edx_out,
                    leaf,
                    subleaf,
                } => {
                    let lv = resolve_atom(b, &temps, leaf)?;
                    let sv = resolve_atom(b, &temps, subleaf)?;
                    let l32 = b.ins().ireduce(types::I32, lv);
                    let s32 = b.ins().ireduce(types::I32, sv);
                    let sptr = b.ins().stack_addr(types::I64, scratch_slot, 0);
                    b.ins().call(fn_cpuid, &[l32, s32, sptr]);
                    for (i, dst) in [eax_out, ebx_out, ecx_out, edx_out].iter().enumerate() {
                        let v32 =
                            b.ins()
                                .load(types::I32, MemFlags::trusted(), sptr, (i as i32) * 4);
                        let v64 = b.ins().uextend(types::I64, v32);
                        temps.insert(dst.id, v64);
                    }
                }
                Effect::Xgetbv {
                    eax_out,
                    edx_out,
                    xcr,
                } => {
                    let xv = resolve_atom(b, &temps, xcr)?;
                    let x32 = b.ins().ireduce(types::I32, xv);
                    let sptr = b.ins().stack_addr(types::I64, scratch_slot, 0);
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    b.ins().call(fn_xgetbv, &[x32, sptr, pcv]);
                    let a32 = b.ins().load(types::I32, MemFlags::trusted(), sptr, 0);
                    let d32 = b.ins().load(types::I32, MemFlags::trusted(), sptr, 4);
                    temps.insert(eax_out.id, b.ins().uextend(types::I64, a32));
                    temps.insert(edx_out.id, b.ins().uextend(types::I64, d32));
                }
                Effect::ReadMxcsr { out } => {
                    let m32 = b
                        .ins()
                        .load(types::I32, MemFlags::trusted(), vm_ptr, VM_MXCSR_OFF);
                    temps.insert(out.id, b.ins().uextend(types::I64, m32));
                }
                Effect::WriteMxcsr { src } => {
                    let v = resolve_atom(b, &temps, src)?;
                    let v32 = b.ins().ireduce(types::I32, v);
                    b.ins()
                        .store(MemFlags::trusted(), v32, vm_ptr, VM_MXCSR_OFF);
                }
                // --- Vector effects (128-bit & 256-bit YMM/XMM) ---
                Effect::VReadReg { out, reg } => {
                    let vidx = vreg_index(reg)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dst = b.ins().stack_addr(types::I64, slot, 0);
                    let src = b
                        .ins()
                        .iadd_imm(vm_ptr, i64::from(VM_VREGS_OFF + (vidx as i32) * 32));
                    copy32(b, dst, src);
                }
                Effect::VWriteReg { reg, src } => {
                    let vidx = vreg_index(reg)?;
                    let is_ymm = reg.starts_with("ymm");
                    let dst = b
                        .ins()
                        .iadd_imm(vm_ptr, i64::from(VM_VREGS_OFF + (vidx as i32) * 32));
                    if let Some(sv) = src {
                        let sptr = get_vslot_addr(b, &vtemps, sv.id)?;
                        let lo0 = b.ins().load(types::I64, MemFlags::trusted(), sptr, 0);
                        let lo1 = b.ins().load(types::I64, MemFlags::trusted(), sptr, 8);
                        b.ins().store(MemFlags::trusted(), lo0, dst, 0);
                        b.ins().store(MemFlags::trusted(), lo1, dst, 8);
                        if is_ymm {
                            let hi0 = b.ins().load(types::I64, MemFlags::trusted(), sptr, 16);
                            let hi1 = b.ins().load(types::I64, MemFlags::trusted(), sptr, 24);
                            b.ins().store(MemFlags::trusted(), hi0, dst, 16);
                            b.ins().store(MemFlags::trusted(), hi1, dst, 24);
                        }
                    }
                }
                Effect::VZeroUpper => {
                    let z = b.ins().iconst(types::I64, 0);
                    for vidx in 0..16i32 {
                        let off = VM_VREGS_OFF + vidx * 32;
                        b.ins().store(MemFlags::trusted(), z, vm_ptr, off + 16);
                        b.ins().store(MemFlags::trusted(), z, vm_ptr, off + 24);
                    }
                }
                Effect::VZeroHigh { out, src } => {
                    let sptr = get_vslot_addr(b, &vtemps, src.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dst = b.ins().stack_addr(types::I64, slot, 0);
                    let lo0 = b.ins().load(types::I64, MemFlags::trusted(), sptr, 0);
                    let lo1 = b.ins().load(types::I64, MemFlags::trusted(), sptr, 8);
                    let z = b.ins().iconst(types::I64, 0);
                    b.ins().store(MemFlags::trusted(), lo0, dst, 0);
                    b.ins().store(MemFlags::trusted(), lo1, dst, 8);
                    b.ins().store(MemFlags::trusted(), z, dst, 16);
                    b.ins().store(MemFlags::trusted(), z, dst, 24);
                }
                Effect::VConst { out, data } => {
                    if data.len() != 16 {
                        return Err("v_const requires 16 bytes".into());
                    }
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dst = b.ins().stack_addr(types::I64, slot, 0);
                    let lo = u64::from_le_bytes(data[0..8].try_into().unwrap());
                    let hi = u64::from_le_bytes(data[8..16].try_into().unwrap());
                    let v0 = b.ins().iconst(types::I64, lo as i64);
                    let v1 = b.ins().iconst(types::I64, hi as i64);
                    let z = b.ins().iconst(types::I64, 0);
                    b.ins().store(MemFlags::trusted(), v0, dst, 0);
                    b.ins().store(MemFlags::trusted(), v1, dst, 8);
                    b.ins().store(MemFlags::trusted(), z, dst, 16);
                    b.ins().store(MemFlags::trusted(), z, dst, 24);
                }
                Effect::VMovD { out, src } => {
                    let v = resolve_atom(b, &temps, src)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dst = b.ins().stack_addr(types::I64, slot, 0);
                    let z = b.ins().iconst(types::I64, 0);
                    b.ins().store(MemFlags::trusted(), v, dst, 0);
                    b.ins().store(MemFlags::trusted(), z, dst, 8);
                    b.ins().store(MemFlags::trusted(), z, dst, 16);
                    b.ins().store(MemFlags::trusted(), z, dst, 24);
                }
                Effect::VExtractD { out, src } => {
                    let sptr = get_vslot_addr(b, &vtemps, src.id)?;
                    let w = ty_width(out.ty)?;
                    let raw = b.ins().load(types::I64, MemFlags::trusted(), sptr, 0);
                    let v = if w < 64 {
                        b.ins().band_imm(raw, width_mask(w) as i64)
                    } else {
                        raw
                    };
                    temps.insert(out.id, v);
                }
                Effect::VLoad {
                    out,
                    addr,
                    alignment,
                } => {
                    let a = resolve_atom(b, &temps, addr)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dst = b.ins().stack_addr(types::I64, slot, 0);
                    let sz = b.ins().iconst(types::I64, 16);
                    let al = b.ins().iconst(types::I64, i64::from(*alignment));
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    b.ins().call(fn_vload, &[vm_ptr, a, dst, sz, al, pcv]);
                }
                Effect::VLoad256 {
                    out,
                    addr,
                    alignment,
                } => {
                    let a = resolve_atom(b, &temps, addr)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dst = b.ins().stack_addr(types::I64, slot, 0);
                    let sz = b.ins().iconst(types::I64, 32);
                    let al = b.ins().iconst(types::I64, i64::from(*alignment));
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    b.ins().call(fn_vload, &[vm_ptr, a, dst, sz, al, pcv]);
                }
                Effect::VLoadD { out, addr } | Effect::VLoadQ { out, addr } => {
                    let n = if matches!(eff, Effect::VLoadD { .. }) {
                        4
                    } else {
                        8
                    };
                    let a = resolve_atom(b, &temps, addr)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dst = b.ins().stack_addr(types::I64, slot, 0);
                    let sz = b.ins().iconst(types::I64, n);
                    let al = b.ins().iconst(types::I64, 1);
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    b.ins().call(fn_vload, &[vm_ptr, a, dst, sz, al, pcv]);
                }
                Effect::VStore {
                    addr,
                    src,
                    alignment,
                } => {
                    let a = resolve_atom(b, &temps, addr)?;
                    let sptr = get_vslot_addr(b, &vtemps, src.id)?;
                    let sz = b.ins().iconst(types::I64, 16);
                    let al = b.ins().iconst(types::I64, i64::from(*alignment));
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    b.ins().call(fn_vstore, &[vm_ptr, a, sptr, sz, al, pcv]);
                }
                Effect::VStore256 {
                    addr,
                    src,
                    alignment,
                } => {
                    let a = resolve_atom(b, &temps, addr)?;
                    let sptr = get_vslot_addr(b, &vtemps, src.id)?;
                    let sz = b.ins().iconst(types::I64, 32);
                    let al = b.ins().iconst(types::I64, i64::from(*alignment));
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    b.ins().call(fn_vstore, &[vm_ptr, a, sptr, sz, al, pcv]);
                }
                Effect::VStoreD { addr, src } | Effect::VStoreQ { addr, src } => {
                    let n = if matches!(eff, Effect::VStoreD { .. }) {
                        4
                    } else {
                        8
                    };
                    let a = resolve_atom(b, &temps, addr)?;
                    let sptr = get_vslot_addr(b, &vtemps, src.id)?;
                    let sz = b.ins().iconst(types::I64, n);
                    let al = b.ins().iconst(types::I64, 1);
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    b.ins().call(fn_vstore, &[vm_ptr, a, sptr, sz, al, pcv]);
                }
                Effect::VIntBin {
                    out,
                    iop,
                    elem_bits,
                    width,
                    lhs,
                    rhs,
                } => {
                    let lp = get_vslot_addr(b, &vtemps, lhs.id)?;
                    let rp = get_vslot_addr(b, &vtemps, rhs.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    let op_c = b.ins().iconst(types::I32, i64::from(iop_code(iop)?));
                    let eb_c = b.ins().iconst(types::I32, i64::from(*elem_bits));
                    let w_c = b.ins().iconst(types::I32, i64::from(*width));
                    b.ins().call(fn_vint_bin, &[dp, lp, rp, op_c, eb_c, w_c]);
                }
                Effect::VXor { out, lhs, rhs }
                | Effect::VAnd { out, lhs, rhs }
                | Effect::VOr { out, lhs, rhs }
                | Effect::VPandN { out, lhs, rhs }
                | Effect::VPaddD { out, lhs, rhs }
                | Effect::VPcmpeqB { out, lhs, rhs } => {
                    let (iop, eb) = match eff {
                        Effect::VXor { .. } => ("xor", 64),
                        Effect::VAnd { .. } => ("and", 64),
                        Effect::VOr { .. } => ("or", 64),
                        Effect::VPandN { .. } => ("andn", 64),
                        Effect::VPaddD { .. } => ("add", 32),
                        _ => ("cmpeq", 8),
                    };
                    let lp = get_vslot_addr(b, &vtemps, lhs.id)?;
                    let rp = get_vslot_addr(b, &vtemps, rhs.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    let op_c = b.ins().iconst(types::I32, i64::from(iop_code(iop)?));
                    let eb_c = b.ins().iconst(types::I32, eb);
                    let w_c = b.ins().iconst(types::I32, 128);
                    b.ins().call(fn_vint_bin, &[dp, lp, rp, op_c, eb_c, w_c]);
                }
                Effect::VIntShift {
                    out,
                    sop,
                    elem_bits,
                    width,
                    src,
                    count,
                } => {
                    let sp = get_vslot_addr(b, &vtemps, src.id)?;
                    let cnt = resolve_atom(b, &temps, count)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    let sc = match sop.as_str() {
                        "shl" => 0,
                        "lshr" => 1,
                        "ashr" => 2,
                        _ => return Err(format!("unsupported v_int_shift {sop}")),
                    };
                    let sc_v = b.ins().iconst(types::I32, sc);
                    let eb_c = b.ins().iconst(types::I32, i64::from(*elem_bits));
                    let w_c = b.ins().iconst(types::I32, i64::from(*width));
                    b.ins().call(fn_vint_shift, &[dp, sp, cnt, sc_v, eb_c, w_c]);
                }
                Effect::VFpBin {
                    out,
                    fop,
                    elem_bits,
                    width,
                    lhs,
                    rhs,
                } => {
                    let lp = get_vslot_addr(b, &vtemps, lhs.id)?;
                    let rp = get_vslot_addr(b, &vtemps, rhs.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    let fc = b.ins().iconst(types::I32, i64::from(fop_code(fop)?));
                    let eb_c = b.ins().iconst(types::I32, i64::from(*elem_bits));
                    let w_c = b.ins().iconst(types::I32, i64::from(*width));
                    b.ins().call(fn_vfp_bin, &[dp, lp, rp, fc, eb_c, w_c]);
                }
                Effect::VFpSqrt {
                    out,
                    elem_bits,
                    width,
                    src,
                } => {
                    if !matches!(*elem_bits, 32 | 64) {
                        return Err(format!("unsupported v_fp_sqrt elem_bits {elem_bits}"));
                    }
                    if !matches!(*width, 128 | 256) {
                        return Err(format!("unsupported v_fp_sqrt width {width}"));
                    }
                    let sp = get_vslot_addr(b, &vtemps, src.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    let eb_c = b.ins().iconst(types::I32, i64::from(*elem_bits));
                    let w_c = b.ins().iconst(types::I32, i64::from(*width));
                    b.ins().call(fn_vfp_sqrt, &[dp, sp, eb_c, w_c]);
                }
                Effect::VF64Bin { out, fop, lhs, rhs } => {
                    let lp = get_vslot_addr(b, &vtemps, lhs.id)?;
                    let rp = get_vslot_addr(b, &vtemps, rhs.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    let fc = b.ins().iconst(types::I32, i64::from(fop_code(fop)?));
                    let eb_c = b.ins().iconst(types::I32, 64);
                    let w_c = b.ins().iconst(types::I32, 64);
                    b.ins().call(fn_vfp_bin, &[dp, lp, rp, fc, eb_c, w_c]);
                }
                Effect::VF32Bin { out, fop, lhs, rhs } => {
                    let lp = get_vslot_addr(b, &vtemps, lhs.id)?;
                    let rp = get_vslot_addr(b, &vtemps, rhs.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    let fc = b.ins().iconst(types::I32, i64::from(fop_code(fop)?));
                    let eb_c = b.ins().iconst(types::I32, 32);
                    let w_c = b.ins().iconst(types::I32, 32);
                    b.ins().call(fn_vfp_bin, &[dp, lp, rp, fc, eb_c, w_c]);
                }
                Effect::VAddPD { out, lhs, rhs }
                | Effect::VMulPD { out, lhs, rhs }
                | Effect::VSubPD { out, lhs, rhs } => {
                    let fop = match eff {
                        Effect::VAddPD { .. } => "add",
                        Effect::VMulPD { .. } => "mul",
                        _ => "sub",
                    };
                    let lp = get_vslot_addr(b, &vtemps, lhs.id)?;
                    let rp = get_vslot_addr(b, &vtemps, rhs.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    let fc = b.ins().iconst(types::I32, i64::from(fop_code(fop)?));
                    let eb_c = b.ins().iconst(types::I32, 64);
                    let w_c = b.ins().iconst(types::I32, 128);
                    b.ins().call(fn_vfp_bin, &[dp, lp, rp, fc, eb_c, w_c]);
                }
                Effect::VFma {
                    out,
                    fma_op,
                    elem_bits,
                    width,
                    a,
                    b: vb,
                    c: vc,
                } => {
                    let ap = get_vslot_addr(b, &vtemps, a.id)?;
                    let bp = get_vslot_addr(b, &vtemps, vb.id)?;
                    let cp = get_vslot_addr(b, &vtemps, vc.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    let fc = match fma_op.as_str() {
                        "fmadd" => 0,
                        "fmsub" => 1,
                        "fnmadd" => 2,
                        "fnmsub" => 3,
                        _ => return Err(format!("unsupported v_fma {fma_op}")),
                    };
                    let fc_v = b.ins().iconst(types::I32, fc);
                    let eb_c = b.ins().iconst(types::I32, i64::from(*elem_bits));
                    let w_c = b.ins().iconst(types::I32, i64::from(*width));
                    b.ins().call(fn_vfma, &[dp, ap, bp, cp, fc_v, eb_c, w_c]);
                }
                Effect::VShuffle {
                    out,
                    kind,
                    width,
                    lhs,
                    rhs,
                    imm8,
                } => {
                    let lp = get_vslot_addr(b, &vtemps, lhs.id)?;
                    let rp = get_vslot_addr(b, &vtemps, rhs.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    let kc = match kind.as_str() {
                        "pshufd" => 0,
                        "pshufb" => 1,
                        "broadcast_32" => 2,
                        "broadcast_64" => 3,
                        "perm2i128" => 4,
                        "packuswb" => 5,
                        "packsswb" => 6,
                        "packssdw" => 7,
                        "packusdw" => 8,
                        "punpcklbw" => 9,
                        "punpcklwd" => 10,
                        "punpckldq" => 11,
                        "punpcklqdq" => 12,
                        "punpckhbw" => 13,
                        "punpckhwd" => 14,
                        "punpckhdq" => 15,
                        "punpckhqdq" => 16,
                        "shufps" => 17,
                        "shufpd" => 18,
                        "pshuflw" => 19,
                        "pshufhw" => 20,
                        "palignr" => 21,
                        "movlhps" => 22,
                        "movhlps" => 23,
                        "movddup" => 24,
                        "movsldup" => 25,
                        "movshdup" => 26,
                        "psrldq" => 27,
                        "pslldq" => 28,
                        "pmuludq" => 29,
                        "pmuldq" => 30,
                        "pmulhw" => 31,
                        "pmulhuw" => 32,
                        "pmaddwd" => 33,
                        "cvtdq2pd" => 34,
                        "cvtdq2ps" => 35,
                        "cvtpd2dq" => 36,
                        "cvttpd2dq" => 37,
                        "cvtps2dq" => 38,
                        "cvttps2dq" => 39,
                        "cvtps2pd" => 40,
                        "cvtpd2ps" => 41,
                        "haddpd" => 42,
                        "haddps" => 43,
                        "hsubpd" => 44,
                        "hsubps" => 45,
                        "paddsb" => 46,
                        "paddsw" => 47,
                        "paddusb" => 48,
                        "paddusw" => 49,
                        "psubsb" => 50,
                        "psubsw" => 51,
                        "psubusb" => 52,
                        "psubusw" => 53,
                        "psadbw" => 54,
                        "pclmulqdq" => 55,
                        "aesenc" => 56,
                        "aesenclast" => 57,
                        "aesdec" => 58,
                        "aesdeclast" => 59,
                        "aesimc" => 60,
                        "aeskeygenassist" => 61,
                        "broadcast_8" => 62,
                        "broadcast_16" => 63,
                        "pcmpistri" => 64,
                        "pcmpestri32" => 65,
                        "pcmpestri64" => 66,
                        _ => return Err(format!("unsupported v_shuffle {kind}")),
                    };
                    let k_v = b.ins().iconst(types::I32, kc);
                    let w_c = b.ins().iconst(types::I32, i64::from(*width));
                    let im_c = b.ins().iconst(types::I32, i64::from(*imm8));
                    b.ins()
                        .call(fn_vshuffle, &[vm_ptr, dp, lp, rp, k_v, w_c, im_c]);
                }
                Effect::VF64Cmp {
                    zf,
                    pf,
                    cf,
                    lhs,
                    rhs,
                }
                | Effect::VF32Cmp {
                    zf,
                    pf,
                    cf,
                    lhs,
                    rhs,
                } => {
                    let lp = get_vslot_addr(b, &vtemps, lhs.id)?;
                    let rp = get_vslot_addr(b, &vtemps, rhs.id)?;
                    let fref = if matches!(eff, Effect::VF64Cmp { .. }) {
                        fn_vf64_cmp
                    } else {
                        fn_vf32_cmp
                    };
                    let call = b.ins().call(fref, &[lp, rp]);
                    let bits = b.inst_results(call)[0];
                    let zf_v = b.ins().band_imm(bits, 1);
                    let pf_s = b.ins().ushr_imm(bits, 1);
                    let pf_v = b.ins().band_imm(pf_s, 1);
                    let cf_s = b.ins().ushr_imm(bits, 2);
                    let cf_v = b.ins().band_imm(cf_s, 1);
                    temps.insert(zf.id, zf_v);
                    temps.insert(pf.id, pf_v);
                    temps.insert(cf.id, cf_v);
                }
                Effect::VMovSD { out, dst, src } => {
                    let dp_in = get_vslot_addr(b, &vtemps, dst.id)?;
                    let sp_in = get_vslot_addr(b, &vtemps, src.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    copy32(b, dp, dp_in);
                    let lo = b.ins().load(types::I64, MemFlags::trusted(), sp_in, 0);
                    b.ins().store(MemFlags::trusted(), lo, dp, 0);
                }
                Effect::VMovSS { out, dst, src } => {
                    let dp_in = get_vslot_addr(b, &vtemps, dst.id)?;
                    let sp_in = get_vslot_addr(b, &vtemps, src.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    copy32(b, dp, dp_in);
                    let lo = b.ins().load(types::I32, MemFlags::trusted(), sp_in, 0);
                    b.ins().store(MemFlags::trusted(), lo, dp, 0);
                }
                Effect::VF64FromInt { out, dst, src } => {
                    let dp_in = get_vslot_addr(b, &vtemps, dst.id)?;
                    let sv = resolve_atom(b, &temps, src)?;
                    let sw = ty_width(src.ty())?;
                    let fval = if sw == 32 {
                        let s32 = b.ins().ireduce(types::I32, sv);
                        b.ins().fcvt_from_sint(types::F64, s32)
                    } else {
                        b.ins().fcvt_from_sint(types::F64, sv)
                    };
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    copy32(b, dp, dp_in);
                    b.ins().store(MemFlags::trusted(), fval, dp, 0);
                }
                Effect::VF64ToInt { out, src, .. } => {
                    let sp_in = get_vslot_addr(b, &vtemps, src.id)?;
                    let fv = b.ins().load(types::F64, MemFlags::trusted(), sp_in, 0);
                    let dw = ty_width(out.ty)?;
                    let iv = if dw == 32 {
                        let i32v = b.ins().fcvt_to_sint_sat(types::I32, fv);
                        b.ins().uextend(types::I64, i32v)
                    } else {
                        b.ins().fcvt_to_sint_sat(types::I64, fv)
                    };
                    temps.insert(out.id, iv);
                }
                Effect::VUnpackLo8 { out, lhs, rhs }
                | Effect::VUnpackLo16 { out, lhs, rhs }
                | Effect::VUnpackLo32 { out, lhs, rhs }
                | Effect::VUnpackLo64 { out, lhs, rhs }
                | Effect::VPminUB { out, lhs, rhs }
                | Effect::VPminSW { out, lhs, rhs }
                | Effect::VMulUDQ { out, lhs, rhs }
                | Effect::VCmpGt32 { out, lhs, rhs } => {
                    let kind = match eff {
                        Effect::VUnpackLo8 { .. } => 0,
                        Effect::VUnpackLo16 { .. } => 1,
                        Effect::VUnpackLo32 { .. } => 2,
                        Effect::VUnpackLo64 { .. } => 3,
                        Effect::VPminUB { .. } => 4,
                        Effect::VPminSW { .. } => 5,
                        Effect::VMulUDQ { .. } => 8,
                        _ => 9,
                    };
                    let lp = get_vslot_addr(b, &vtemps, lhs.id)?;
                    let rp = get_vslot_addr(b, &vtemps, rhs.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    let kc = b.ins().iconst(types::I32, kind);
                    let ic = b.ins().iconst(types::I32, 0);
                    b.ins().call(fn_vlegacy, &[dp, lp, rp, kc, ic]);
                }
                Effect::VShuffleLo16 { out, src, imm8 } | Effect::VShuffle32 { out, src, imm8 } => {
                    let kind = if matches!(eff, Effect::VShuffleLo16 { .. }) {
                        6
                    } else {
                        7
                    };
                    let sp = get_vslot_addr(b, &vtemps, src.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    let kc = b.ins().iconst(types::I32, kind);
                    let ic = b.ins().iconst(types::I32, i64::from(*imm8));
                    b.ins().call(fn_vlegacy, &[dp, sp, sp, kc, ic]);
                }
                Effect::VPsllDImm { out, src, imm8 }
                | Effect::VPsraDImm { out, src, imm8 }
                | Effect::VPsrlDImm { out, src, imm8 } => {
                    let sc = match eff {
                        Effect::VPsllDImm { .. } => 0,
                        Effect::VPsrlDImm { .. } => 1,
                        _ => 2,
                    };
                    let sp = get_vslot_addr(b, &vtemps, src.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    let cnt = b.ins().iconst(types::I64, i64::from(*imm8));
                    let sc_v = b.ins().iconst(types::I32, sc);
                    let eb_c = b.ins().iconst(types::I32, 32);
                    let w_c = b.ins().iconst(types::I32, 128);
                    b.ins().call(fn_vint_shift, &[dp, sp, cnt, sc_v, eb_c, w_c]);
                }
                Effect::VF64CmpMask {
                    out,
                    dst,
                    src,
                    imm8,
                } => {
                    let ap = get_vslot_addr(b, &vtemps, dst.id)?;
                    let bp = get_vslot_addr(b, &vtemps, src.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    let kc = b.ins().iconst(types::I32, 10);
                    let ic = b.ins().iconst(types::I32, i64::from(*imm8));
                    b.ins().call(fn_vlegacy, &[dp, ap, bp, kc, ic]);
                }
                Effect::VF64Sqrt { out, dst, src }
                | Effect::VF32Sqrt { out, dst, src }
                | Effect::VF64ToF32 { out, dst, src }
                | Effect::VF32ToF64 { out, dst, src } => {
                    let kind = match eff {
                        Effect::VF64Sqrt { .. } => 11,
                        Effect::VF32Sqrt { .. } => 12,
                        Effect::VF64ToF32 { .. } => 13,
                        _ => 14,
                    };
                    let ap = get_vslot_addr(b, &vtemps, dst.id)?;
                    let bp = get_vslot_addr(b, &vtemps, src.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    let kc = b.ins().iconst(types::I32, kind);
                    let ic = b.ins().iconst(types::I32, 0);
                    b.ins().call(fn_vlegacy, &[dp, ap, bp, kc, ic]);
                }
                Effect::VF64Round {
                    out,
                    dst,
                    src,
                    mode,
                } => {
                    let ap = get_vslot_addr(b, &vtemps, dst.id)?;
                    let bp = get_vslot_addr(b, &vtemps, src.id)?;
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    let kc = b.ins().iconst(types::I32, 15);
                    let ic = b.ins().iconst(types::I32, i64::from(*mode));
                    b.ins().call(fn_vlegacy, &[dp, ap, bp, kc, ic]);
                }
                Effect::VF32FromInt { out, dst, src } => {
                    let ap = get_vslot_addr(b, &vtemps, dst.id)?;
                    let sv = resolve_atom(b, &temps, src)?;
                    let sw = ty_width(src.ty())?;
                    let sval = if sw == 32 {
                        let s32 = b.ins().ireduce(types::I32, sv);
                        b.ins().sextend(types::I64, s32)
                    } else {
                        sv
                    };
                    let f32v = b.ins().fcvt_from_sint(types::F32, sval);
                    let slot = alloc_vslot(b, &mut vtemps, out.id);
                    let dp = b.ins().stack_addr(types::I64, slot, 0);
                    copy32(b, dp, ap);
                    b.ins().store(MemFlags::trusted(), f32v, dp, 0);
                }
                Effect::X87Op {
                    kind,
                    addr,
                    mem_size,
                    reg_idx,
                    out,
                } => {
                    let op_code: i64 = match kind.as_str() {
                        "fninit" => 0,
                        "fnclex" => 1,
                        "fldcw" => 2,
                        "fnstcw" => 3,
                        "fnstsw_mem" => 4,
                        "fnstsw_ax" => 5,
                        "ffree" => 6,
                        "fld_mem" => 10,
                        "fld_st" => 11,
                        "fild" => 12,
                        "fldz" => 13,
                        "fld1" => 14,
                        "fldpi" => 15,
                        "fldl2e" => 16,
                        "fldl2t" => 17,
                        "fldlg2" => 18,
                        "fldln2" => 19,
                        "fst_mem" => 20,
                        "fstp_mem" => 21,
                        "fst_st" => 22,
                        "fstp_st" => 23,
                        "fist" => 24,
                        "fistp" => 25,
                        "fisttp" => 26,
                        "fadd_mem" => 30,
                        "fadd_st0_sti" => 31,
                        "fadd_sti_st0" => 32,
                        "faddp" => 33,
                        "fiadd" => 34,
                        "fsub_mem" => 35,
                        "fsub_st0_sti" => 36,
                        "fsub_sti_st0" => 37,
                        "fsubp" => 38,
                        "fisub" => 39,
                        "fsubr_mem" => 40,
                        "fsubr_st0_sti" => 41,
                        "fsubr_sti_st0" => 42,
                        "fsubrp" => 43,
                        "fisubr" => 44,
                        "fmul_mem" => 45,
                        "fmul_st0_sti" => 46,
                        "fmul_sti_st0" => 47,
                        "fmulp" => 48,
                        "fimul" => 49,
                        "fdiv_mem" => 50,
                        "fdiv_st0_sti" => 51,
                        "fdiv_sti_st0" => 52,
                        "fdivp" => 53,
                        "fidiv" => 54,
                        "fdivr_mem" => 55,
                        "fdivr_st0_sti" => 56,
                        "fdivr_sti_st0" => 57,
                        "fdivrp" => 58,
                        "fidivr" => 59,
                        "fchs" => 60,
                        "fabs" => 61,
                        "fsqrt" => 62,
                        "fsin" => 63,
                        "fcos" => 64,
                        "fsincos" => 65,
                        "fptan" => 66,
                        "fpatan" => 67,
                        "frndint" => 68,
                        "fscale" => 69,
                        "f2xm1" => 70,
                        "fyl2x" => 71,
                        "fxch" => 72,
                        "fprem" => 73,
                        "fprem1" => 74,
                        "fcom_mem" => 80,
                        "fcomp_mem" => 81,
                        "fcom_st" => 82,
                        "fcomp_st" => 83,
                        "fcompp" => 84,
                        "fcomi" => 85,
                        "fcomip" => 86,
                        "ftst" => 87,
                        "fxam" => 88,
                        _ => return Err(format!("unsupported x87 op {kind}")),
                    };
                    let av = match addr {
                        Some(a) => resolve_atom(b, &temps, a)?,
                        None => b.ins().iconst(types::I64, 0),
                    };
                    let opc = b.ins().iconst(types::I32, op_code);
                    let msz = b.ins().iconst(types::I32, i64::from(*mem_size));
                    let rix = b.ins().iconst(types::I32, i64::from(*reg_idx));
                    let pcv = b.ins().iconst(types::I64, pc as i64);
                    let call = b.ins().call(fn_x87, &[vm_ptr, opc, av, msz, rix, pcv]);
                    if let Some(o) = out {
                        temps.insert(o.id, b.inst_results(call)[0]);
                    }
                }
                Effect::VPextrW { out, src, imm8 } => {
                    let sp = get_vslot_addr(b, &vtemps, src.id)?;
                    let kc = b.ins().iconst(types::I32, 0);
                    let ic = b.ins().iconst(types::I32, i64::from(*imm8));
                    let call = b.ins().call(fn_vscalar, &[sp, kc, ic]);
                    temps.insert(out.id, b.inst_results(call)[0]);
                }
                Effect::VPmovmskb { out, src } => {
                    let sp = get_vslot_addr(b, &vtemps, src.id)?;
                    let kc = b.ins().iconst(types::I32, 1);
                    let ic = b.ins().iconst(types::I32, 16);
                    let call = b.ins().call(fn_vscalar, &[sp, kc, ic]);
                    temps.insert(out.id, b.inst_results(call)[0]);
                }
                Effect::VPmovmskb256 { out, src } => {
                    let sp = get_vslot_addr(b, &vtemps, src.id)?;
                    let kc = b.ins().iconst(types::I32, 1);
                    let ic = b.ins().iconst(types::I32, 32);
                    let call = b.ins().call(fn_vscalar, &[sp, kc, ic]);
                    temps.insert(out.id, b.inst_results(call)[0]);
                }
                Effect::VF32ToInt { out, src, trunc } => {
                    let sp = get_vslot_addr(b, &vtemps, src.id)?;
                    let w = ty_width(out.ty)?;
                    let flags = i64::from(*trunc) | if w == 64 { 2 } else { 0 };
                    let kc = b.ins().iconst(types::I32, 2);
                    let ic = b.ins().iconst(types::I32, flags);
                    let call = b.ins().call(fn_vscalar, &[sp, kc, ic]);
                    temps.insert(out.id, b.inst_results(call)[0]);
                }
                other => {
                    return Err(format!(
                        "Cranelift backend does not yet lower effect {:?} at pc=0x{pc:x}",
                        std::mem::discriminant(other)
                    ));
                }
            }
        }

        // Lower block terminator.
        match &ir_blk.terminator {
            Terminator::Goto { target } => {
                jump_or_region_exit(b, target, "goto target")?;
            }
            Terminator::Branch { cond, yes, no } => {
                let c = resolve_atom(b, &temps, cond)?;
                let cz = b.ins().icmp_imm(IntCC::NotEqual, c, 0);
                let (yb, y_stub) = resolve_branch_target(b, yes, "branch yes")?;
                let (nb, n_stub) = resolve_branch_target(b, no, "branch no")?;
                b.ins().brif(cz, yb, &[], nb, &[]);
                fill_region_exit_stub(b, y_stub);
                fill_region_exit_stub(b, n_stub);
            }
            Terminator::Call {
                target,
                return_pc,
                stack_reg,
            } => {
                let idx = *reg_map
                    .get(stack_reg)
                    .ok_or_else(|| format!("undeclared stack reg {stack_reg}"))?;
                let ridx = b.ins().iconst(types::I64, idx as i64);
                let rpc = b.ins().iconst(types::I64, *return_pc as i64);
                let pcv = b.ins().iconst(types::I64, pc as i64);
                b.ins().call(fn_push64, &[vm_ptr, ridx, rpc, pcv]);
                jump_or_region_exit(b, target, "call target")?;
            }
            Terminator::Ret {
                target,
                expected,
                stack_reg,
            } => {
                let idx = *reg_map
                    .get(stack_reg)
                    .ok_or_else(|| format!("undeclared stack reg {stack_reg}"))?;
                let ridx = b.ins().iconst(types::I64, idx as i64);
                let pcv = b.ins().iconst(types::I64, pc as i64);
                let call = b.ins().call(fn_pop64, &[vm_ptr, ridx, pcv]);
                let popped = b.inst_results(call)[0];
                let ok = b.ins().icmp_imm(IntCC::Equal, popped, *expected as i64);
                let (dst, dst_stub) = resolve_branch_target(b, target, "ret target")?;
                let bad_blk = b.create_block();
                b.ins().brif(ok, dst, &[], bad_blk, &[]);
                b.switch_to_block(bad_blk);
                emit_fault(b, 125, pc);
                emit_ret_fault(b, 125);
                fill_region_exit_stub(b, dst_stub);
            }
            Terminator::DynamicCall {
                target,
                continuation,
                stack_reg,
            } => {
                let idx = *reg_map
                    .get(stack_reg)
                    .ok_or_else(|| format!("undeclared stack reg {stack_reg}"))?;
                let ridx = b.ins().iconst(types::I64, idx as i64);
                let cpc = b.ins().iconst(types::I64, continuation.pc as i64);
                let pcv = b.ins().iconst(types::I64, pc as i64);
                b.ins().call(fn_push64, &[vm_ptr, ridx, cpc, pcv]);
                let sp_off = VM_REGS_OFF + (idx as i32) * 16;
                let cur_sp = b
                    .ins()
                    .load(types::I64, MemFlags::trusted(), vm_ptr, sp_off);
                b.ins().call(fn_shadow_push, &[vm_ptr, cpc, cur_sp, pcv]);
                jump_or_region_exit(b, target, "dynamic call target")?;
            }
            Terminator::DynamicRet { allowed, stack_reg } => {
                let idx = *reg_map
                    .get(stack_reg)
                    .ok_or_else(|| format!("undeclared stack reg {stack_reg}"))?;
                let sp_off = VM_REGS_OFF + (idx as i32) * 16;
                let cur_sp = b
                    .ins()
                    .load(types::I64, MemFlags::trusted(), vm_ptr, sp_off);
                let pcv = b.ins().iconst(types::I64, pc as i64);
                let sc = b.ins().call(fn_shadow_pop, &[vm_ptr, cur_sp, pcv]);
                let expected_pc = b.inst_results(sc)[0];
                let ridx = b.ins().iconst(types::I64, idx as i64);
                let popc = b.ins().call(fn_pop64, &[vm_ptr, ridx, pcv]);
                let popped_pc = b.inst_results(popc)[0];
                let same = b.ins().icmp(IntCC::Equal, expected_pc, popped_pc);
                let dispatch_blk = b.create_block();
                let bad_blk = b.create_block();
                b.ins().brif(same, dispatch_blk, &[], bad_blk, &[]);
                b.switch_to_block(bad_blk);
                emit_fault(b, 125, pc);
                emit_ret_fault(b, 125);
                b.switch_to_block(dispatch_blk);
                let _ = allowed;
                emit_ret_continue(b, popped_pc, pcv);
            }
            Terminator::IndirectCall {
                target,
                continuation,
                stack_reg,
                allowed,
            } => {
                let tpc = resolve_atom(b, &temps, target)?;
                let idx = *reg_map
                    .get(stack_reg)
                    .ok_or_else(|| format!("undeclared stack reg {stack_reg}"))?;
                let ridx = b.ins().iconst(types::I64, idx as i64);
                let cpc = b.ins().iconst(types::I64, continuation.pc as i64);
                let pcv = b.ins().iconst(types::I64, pc as i64);
                b.ins().call(fn_push64, &[vm_ptr, ridx, cpc, pcv]);
                let sp_off = VM_REGS_OFF + (idx as i32) * 16;
                let cur_sp = b
                    .ins()
                    .load(types::I64, MemFlags::trusted(), vm_ptr, sp_off);
                b.ins().call(fn_shadow_push, &[vm_ptr, cpc, cur_sp, pcv]);
                let pcv_d = b.ins().iconst(types::I64, pc as i64);
                if allowed.is_empty() || !allowed.iter().all(|k| block_map.contains_key(k)) {
                    emit_ret_continue(b, tpc, pcv_d);
                } else {
                    let mut targets: Vec<(u64, ClBlock)> = allowed
                        .iter()
                        .filter_map(|k| block_map.get(k).map(|&cb| (k.pc, cb)))
                        .collect();
                    targets.sort_by_key(|(p, _)| *p);
                    targets.dedup_by_key(|(p, _)| *p);
                    emit_pc_bsearch(b, tpc, &targets, pcv_d, fn_fault, modular_out_ptr);
                }
            }
            Terminator::IndirectJump { target, allowed } => {
                let tpc = resolve_atom(b, &temps, target)?;
                let pcv_d = b.ins().iconst(types::I64, pc as i64);
                if allowed.is_empty() || !allowed.iter().all(|k| block_map.contains_key(k)) {
                    emit_ret_continue(b, tpc, pcv_d);
                } else {
                    let mut targets: Vec<(u64, ClBlock)> = allowed
                        .iter()
                        .filter_map(|k| block_map.get(k).map(|&cb| (k.pc, cb)))
                        .collect();
                    targets.sort_by_key(|(p, _)| *p);
                    targets.dedup_by_key(|(p, _)| *p);
                    emit_pc_bsearch(b, tpc, &targets, pcv_d, fn_fault, modular_out_ptr);
                }
            }
            Terminator::Syscall {
                service,
                args,
                result_reg,
                next,
                set_regs,
                undef_regs,
                undef_flags,
            } => {
                let sid = syscall_id(service)
                    .ok_or_else(|| format!("unsupported Cranelift syscall {service}"))?;
                let mut call_args = Vec::with_capacity(11);
                call_args.push(vm_ptr);
                call_args.push(b.ins().iconst(types::I64, sid as i64));
                for i in 0..7 {
                    if let Some(a) = args.get(i) {
                        call_args.push(resolve_atom(b, &temps, a)?);
                    } else {
                        call_args.push(b.ins().iconst(types::I64, 0));
                    }
                }
                let next_did = key_dispatch_ids.get(next).copied().unwrap_or(next.pc);
                call_args.push(b.ins().iconst(types::I64, pc as i64));
                call_args.push(b.ins().iconst(types::I64, next_did as i64));
                let call = b.ins().call(fn_syscall, &call_args);
                let rv = b.inst_results(call)[0];
                let ridx = *reg_map
                    .get(result_reg)
                    .ok_or_else(|| format!("undeclared result reg {result_reg}"))?;
                let roff = VM_REGS_OFF + (ridx as i32) * 16;
                b.ins().store(MemFlags::trusted(), rv, vm_ptr, roff);
                let all1 = b.ins().iconst(types::I64, -1i64);
                b.ins().store(MemFlags::trusted(), all1, vm_ptr, roff + 8);
                for (rname, atom) in set_regs {
                    let sidx = *reg_map
                        .get(rname)
                        .ok_or_else(|| format!("undeclared set_reg {rname}"))?;
                    let sv = resolve_atom(b, &temps, atom)?;
                    let soff = VM_REGS_OFF + (sidx as i32) * 16;
                    b.ins().store(MemFlags::trusted(), sv, vm_ptr, soff);
                    b.ins().store(MemFlags::trusted(), all1, vm_ptr, soff + 8);
                }
                let zero = b.ins().iconst(types::I64, 0);
                for rname in undef_regs {
                    if let Some(&uidx) = reg_map.get(rname) {
                        let uoff = VM_REGS_OFF + (uidx as i32) * 16;
                        b.ins().store(MemFlags::trusted(), zero, vm_ptr, uoff + 8);
                    }
                }
                let z8 = b.ins().iconst(types::I8, 0);
                for fname in undef_flags {
                    if let Some(fi) = flag_index(fname) {
                        b.ins().store(
                            MemFlags::trusted(),
                            z8,
                            vm_ptr,
                            VM_FLAGS_OFF + (fi as i32) * 2 + 1,
                        );
                    }
                }
                jump_or_region_exit(b, next, "syscall next")?;
            }
            Terminator::Exit { status } => {
                let st = resolve_atom(b, &temps, status)?;
                let masked = b.ins().band_imm(st, 0xff);
                emit_ret_exit(b, masked);
            }
            Terminator::GuestTrap => {
                emit_fault(b, 125, pc);
                emit_ret_fault(b, 125);
            }
            Terminator::UnimplementedTrap {
                kind,
                pc: tpc,
                text,
            } => {
                let msg = format!("{kind}: {text}");
                let did = alloc_msg(module, &msg)?;
                let gv = module.declare_data_in_func(did, b.func);
                let mptr = b.ins().global_value(types::I64, gv);
                let c124 = b.ins().iconst(types::I64, 124);
                let pcv = b.ins().iconst(types::I64, *tpc as i64);
                b.ins().call(fn_fault, &[c124, pcv, mptr]);
                emit_ret_fault(b, 124);
            }
            Terminator::LinkCall {
                target,
                return_pc,
                link_reg,
            } => {
                // AArch64-style link-register call: record the return PC in the guest link
                // register (e.g. x30) with a fully defined mask, then jump to the statically
                // resolved callee block. The return context lives in the target `Key`.
                let idx = reg_map
                    .get(link_reg)
                    .ok_or_else(|| format!("undeclared link register {link_reg}"))?;
                let off = VM_REGS_OFF + (*idx as i32) * 16;
                let rpc = b.ins().iconst(types::I64, *return_pc as i64);
                b.ins().store(MemFlags::trusted(), rpc, vm_ptr, off);
                let all1 = b.ins().iconst(types::I64, -1i64);
                b.ins().store(MemFlags::trusted(), all1, vm_ptr, off + 8);
                jump_or_region_exit(b, target, "link call target")?;
            }
            Terminator::LinkRet {
                target,
                expected,
                link_reg,
            } => {
                // Verify the guest link register still holds the statically approved return PC
                // before following the resolved continuation (fail closed on mismatch).
                let idx = reg_map
                    .get(link_reg)
                    .ok_or_else(|| format!("undeclared link register {link_reg}"))?;
                let off = VM_REGS_OFF + (*idx as i32) * 16;
                let lv = b.ins().load(types::I64, MemFlags::trusted(), vm_ptr, off);
                let ok = b.ins().icmp_imm(IntCC::Equal, lv, *expected as i64);
                let ok_blk = b.create_block();
                let bad_blk = b.create_block();
                b.ins().brif(ok, ok_blk, &[], bad_blk, &[]);
                b.switch_to_block(bad_blk);
                emit_fault(b, 125, pc);
                emit_ret_fault(b, 125);
                b.switch_to_block(ok_blk);
                jump_or_region_exit(b, target, "link ret target")?;
            }
        }
    }
    Ok(())
}

fn emit_alu_flag(
    b: &mut FunctionBuilder<'_>,
    alu: &str,
    fname: &str,
    w: u8,
    l: ClValue,
    r: ClValue,
    res: ClValue,
) -> Result<ClValue, String> {
    let sign_bit = 1i64 << (w - 1);
    let cond = match fname {
        "zero" => b.ins().icmp_imm(IntCC::Equal, res, 0),
        "sign" => {
            let sb = b.ins().band_imm(res, sign_bit);
            b.ins().icmp_imm(IntCC::NotEqual, sb, 0)
        }
        "parity" => {
            let low8 = b.ins().band_imm(res, 0xff);
            let cnt = b.ins().popcnt(low8);
            let odd = b.ins().band_imm(cnt, 1);
            b.ins().icmp_imm(IntCC::Equal, odd, 0)
        }
        "carry" => {
            if w < 64 {
                let sum = b.ins().iadd(l, r);
                let c = b.ins().ushr_imm(sum, i64::from(w));
                b.ins().icmp_imm(IntCC::NotEqual, c, 0)
            } else {
                b.ins().icmp(IntCC::UnsignedLessThan, res, l)
            }
        }
        "borrow" => b.ins().icmp(IntCC::UnsignedLessThan, l, r),
        "overflow" => {
            if alu == "add" {
                let lr = b.ins().bxor(l, r);
                let nlr = b.ins().bnot(lr);
                let lres = b.ins().bxor(l, res);
                let both = b.ins().band(nlr, lres);
                let sb = b.ins().band_imm(both, sign_bit);
                b.ins().icmp_imm(IntCC::NotEqual, sb, 0)
            } else {
                let lr = b.ins().bxor(l, r);
                let lres = b.ins().bxor(l, res);
                let both = b.ins().band(lr, lres);
                let sb = b.ins().band_imm(both, sign_bit);
                b.ins().icmp_imm(IntCC::NotEqual, sb, 0)
            }
        }
        "aux" => {
            let x = b.ins().bxor(l, r);
            let y = b.ins().bxor(x, res);
            let a = b.ins().band_imm(y, 0x10);
            b.ins().icmp_imm(IntCC::NotEqual, a, 0)
        }
        _ => return Err(format!("unknown ALU flag {fname}")),
    };
    Ok(b.ins().uextend(types::I64, cond))
}

fn emit_pc_bsearch(
    b: &mut FunctionBuilder<'_>,
    target_pc: ClValue,
    targets: &[(u64, ClBlock)],
    fault_pc: ClValue,
    fn_fault: cranelift_codegen::ir::FuncRef,
    modular_out_ptr: Option<ClValue>,
) {
    let emit_miss = |b: &mut FunctionBuilder<'_>| {
        let c125 = b.ins().iconst(types::I64, 125);
        let null = b.ins().iconst(types::I64, 0);
        b.ins().call(fn_fault, &[c125, fault_pc, null]);
        if let Some(out_ptr) = modular_out_ptr {
            b.ins().store(MemFlags::trusted(), c125, out_ptr, 0);
            let c2 = b.ins().iconst(types::I64, 2);
            b.ins().return_(&[c2]);
        } else {
            b.ins().return_(&[c125]);
        }
    };
    if targets.is_empty() {
        emit_miss(b);
        return;
    }
    if targets.len() <= 4 {
        for &(cand_pc, cand_blk) in targets {
            let eq = b.ins().icmp_imm(IntCC::Equal, target_pc, cand_pc as i64);
            let next_chk = b.create_block();
            b.ins().brif(eq, cand_blk, &[], next_chk, &[]);
            b.switch_to_block(next_chk);
        }
        emit_miss(b);
        return;
    }
    let mid = targets.len() / 2;
    let (mid_pc, mid_blk) = targets[mid];
    let lt = b
        .ins()
        .icmp_imm(IntCC::UnsignedLessThan, target_pc, mid_pc as i64);
    let lo_blk = b.create_block();
    let ge_blk = b.create_block();
    b.ins().brif(lt, lo_blk, &[], ge_blk, &[]);

    b.switch_to_block(lo_blk);
    emit_pc_bsearch(
        b,
        target_pc,
        &targets[..mid],
        fault_pc,
        fn_fault,
        modular_out_ptr,
    );

    b.switch_to_block(ge_blk);
    let eq = b.ins().icmp_imm(IntCC::Equal, target_pc, mid_pc as i64);
    let hi_blk = b.create_block();
    b.ins().brif(eq, mid_blk, &[], hi_blk, &[]);

    b.switch_to_block(hi_blk);
    emit_pc_bsearch(
        b,
        target_pc,
        &targets[mid + 1..],
        fault_pc,
        fn_fault,
        modular_out_ptr,
    );
}

/// Extra link options for native bridges (Linux dynamic, Win32, SDL2 Android APK, Vulkan).
#[derive(Debug, Clone, Default)]
pub struct LinkOptions {
    /// Additional C source files compiled and linked alongside the generated runtime.
    pub extra_c_files: Vec<std::path::PathBuf>,
    /// Extra C include directories (`-I`).
    pub include_dirs: Vec<std::path::PathBuf>,
    /// Extra library search directories (`-L`).
    pub lib_dirs: Vec<std::path::PathBuf>,
    /// Extra libraries to link (`-l<name>`).
    pub extra_libs: Vec<String>,
    /// Extra C compiler flags (e.g. `-DCHIMERA_BUILD_SHARED`).
    pub extra_cflags: Vec<String>,
    /// Emit a shared library (`-shared -fPIC`) exporting `canopus_guest_run` instead of an executable.
    pub shared_lib: bool,
}

/// Link a `CraneliftArtifact` into a runnable native AArch64 executable
/// (static Linux musl ELF or 16 KiB page-aligned Android ARM64 PIE).
pub fn link_aarch64_binary(
    artifact: &CraneliftArtifact,
    out_path: &Path,
    compiler: &str,
    android: bool,
) -> Result<(), String> {
    link_aarch64_binary_with_opts(
        artifact,
        out_path,
        compiler,
        android,
        &LinkOptions::default(),
    )
}

/// Link a `CraneliftArtifact` with optional native bridge sources, libraries, or `-shared` output.
///
/// The destination architecture is derived from the artifact's target triple, so one shared
/// linker path serves AArch64 Linux, Android ARM64 PIE, and RV64GC Linux outputs.
pub fn link_native_binary_with_opts(
    artifact: &CraneliftArtifact,
    out_path: &Path,
    compiler: &str,
    opts: &LinkOptions,
) -> Result<(), String> {
    let target = if artifact.target_triple.contains("android") {
        NativeTarget::Aarch64Android
    } else if artifact.target_triple.contains("riscv64") {
        NativeTarget::Riscv64Linux
    } else if artifact.target_triple.contains("x86_64") {
        NativeTarget::X86_64Linux
    } else {
        NativeTarget::Aarch64Linux
    };
    let guest_o = out_path.with_extension("cranelift.o");
    let rt_c = out_path.with_extension("chimera_rt.c");
    fs::write(&guest_o, &artifact.object_bytes).map_err(|e| format!("write guest object: {e}"))?;
    fs::write(&rt_c, &artifact.runtime_c).map_err(|e| format!("write runtime C: {e}"))?;

    let is_zig = Path::new(compiler).file_name().is_some_and(|n| n == "zig");
    let mut cmd = Command::new(compiler);
    if is_zig {
        cmd.args(["cc", "-target", target.zig_target(), "-O2"]);
        if opts.shared_lib {
            cmd.args(["-shared", "-fPIC", "-DCHIMERA_BUILD_SHARED"]);
        } else if opts.extra_libs.is_empty() {
            cmd.args(["-static", "-Wl,--build-id=none"]);
        } else {
            cmd.args(["-Wl,--build-id=none"]);
        }
    } else if target.is_android() {
        cmd.args([
            "-O2",
            "-Wl,-z,noexecstack",
            "-Wl,-z,max-page-size=16384",
            "-Wl,--build-id=none",
        ]);
        if opts.shared_lib {
            cmd.args(["-shared", "-fPIC", "-DCHIMERA_BUILD_SHARED"]);
        } else {
            cmd.arg("-pie");
        }
    } else {
        cmd.args(["-O2", "-pthread", "-Wl,--build-id=none"]);
        if opts.shared_lib {
            cmd.args(["-shared", "-fPIC", "-DCHIMERA_BUILD_SHARED"]);
        } else if opts.extra_libs.is_empty() {
            cmd.arg("-static");
        }
    }
    let inc_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("include");
    cmd.arg("-I").arg(inc_dir);
    for d in &opts.include_dirs {
        cmd.arg("-I").arg(d);
    }
    for f in &opts.extra_cflags {
        cmd.arg(f);
    }
    cmd.arg(&rt_c);
    for cfile in &opts.extra_c_files {
        cmd.arg(cfile);
    }
    let objs_rsp = out_path.with_extension("objs.rsp");
    if artifact.extra_object_paths.is_empty() {
        cmd.arg(&guest_o);
    } else {
        let mut rsp = String::new();
        rsp.push_str(&format!("{}\n", guest_o.display()));
        for p in &artifact.extra_object_paths {
            rsp.push_str(&format!("{}\n", p.display()));
        }
        fs::write(&objs_rsp, rsp).map_err(|e| format!("write objs.rsp: {e}"))?;
        cmd.arg(format!("@{}", objs_rsp.display()));
    }
    for ld in &opts.lib_dirs {
        cmd.arg("-L").arg(ld);
    }
    for lib in &opts.extra_libs {
        cmd.arg(format!("-l{lib}"));
    }
    if !is_zig {
        cmd.arg("-lm");
        if !target.is_android() {
            cmd.arg("-lpthread");
        }
    }
    cmd.arg("-o").arg(out_path);
    let out = cmd
        .output()
        .map_err(|e| format!("invoke linker {compiler}: {e}"))?;
    let _ = fs::remove_file(&guest_o);
    let _ = fs::remove_file(&rt_c);
    let _ = fs::remove_file(&objs_rsp);
    if !out.status.success() {
        return Err(format!(
            "Cranelift {} link failed: {}",
            target.arch_label(),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

/// Link a `CraneliftArtifact` with optional native bridge sources, libraries, or `-shared` output.
pub fn link_aarch64_binary_with_opts(
    artifact: &CraneliftArtifact,
    out_path: &Path,
    compiler: &str,
    android: bool,
    opts: &LinkOptions,
) -> Result<(), String> {
    let mut art = artifact.clone();
    if android && !art.target_triple.contains("android") {
        art.target_triple = NativeTarget::Aarch64Android.cranelift_triple().to_string();
    }
    link_native_binary_with_opts(&art, out_path, compiler, opts)
}
