//! Collision-resistant SHA-256 content-addressed compilation cache for Canopus V4 (P0.2).
//!
//! Incorporates guest executable bytes, guest libraries/DLLs, canonical lifted IR
//! (including resolved segments, relocations, stubs, and entry metadata), compiler/IR/runtime
//! revisions, target ABI, and optimization/security policies. Writes atomically via
//! PID+timestamp-unique temp files and verifies SHA-256 integrity on every cache read.

use chimera_codegen::{CraneliftArtifact, LinkOptions, NativeTarget};
use chimera_ir::Program;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Runtime ABI & implementation identity embedded at compile time so any edit to
/// `cranelift_rt.rs` automatically invalidates stale cached objects.
const RUNTIME_RT_SOURCE: &str = include_str!("../../chimera-codegen/src/cranelift_rt.rs");
const BACKEND_SOURCE: &str = include_str!("../../chimera-codegen/src/cranelift_backend.rs");
const RUNTIME_SPEC_SOURCE: &str = include_str!("../../chimera-codegen/src/runtime.rs");
const CACHE_SCHEMA_VERSION: &str = "canopus-v4-program-cache-v5";
const IR_SCHEMA_VERSION: &str = "chimera-ir-v2.5";

pub use chimera_codegen::sha256::Sha256;

pub struct CacheKeyInputs<'a> {
    pub raw_binary: &'a [u8],
    pub program: &'a Program,
    pub target: &'a str,
    /// Guest ISA identity (x86_64, aarch64, riscv64, x86_64-pe).
    pub guest_isa: &'a str,
    pub do_opt: bool,
    pub region_budget: usize,
    pub lift_mode: &'a str,
    pub recover_seeds: bool,
    pub dynamic_elf: bool,
    pub allow_traps: bool,
    pub max_blocks: usize,
    pub extra_seeds: &'a [u64],
    pub lib_paths: &'a [PathBuf],
    pub dll_dirs: &'a [PathBuf],
}

fn collect_sorted_dep_files(lib_paths: &[PathBuf], dll_dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = lib_paths.to_vec();
    for dir in dll_dirs {
        if let Ok(rd) = fs::read_dir(dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_file() {
                    files.push(p);
                }
            }
        }
    }
    files.sort();
    files.dedup();
    files
}

/// Computes a collision-resistant SHA-256 cache key incorporating all compilation inputs.
pub fn compute_cache_key(inputs: &CacheKeyInputs<'_>) -> String {
    let mut h = Sha256::new();
    h.update_len_prefixed("schema", CACHE_SCHEMA_VERSION.as_bytes());
    h.update_len_prefixed("compiler_ver", env!("CARGO_PKG_VERSION").as_bytes());
    h.update_len_prefixed("ir_schema", IR_SCHEMA_VERSION.as_bytes());
    h.update_len_prefixed("runtime_rt", RUNTIME_RT_SOURCE.as_bytes());
    h.update_len_prefixed("backend_src", BACKEND_SOURCE.as_bytes());
    h.update_len_prefixed("runtime_spec", RUNTIME_SPEC_SOURCE.as_bytes());
    h.update_len_prefixed("target", inputs.target.as_bytes());
    h.update_len_prefixed("guest_isa", inputs.guest_isa.as_bytes());
    let flags = format!(
        "opt={}|rb={}|lm={}|rs={}|dyn={}|traps={}|maxb={}",
        inputs.do_opt,
        inputs.region_budget,
        inputs.lift_mode,
        inputs.recover_seeds,
        inputs.dynamic_elf,
        inputs.allow_traps,
        inputs.max_blocks
    );
    h.update_len_prefixed("flags", flags.as_bytes());

    let mut seeds = inputs.extra_seeds.to_vec();
    seeds.sort_unstable();
    for s in seeds {
        h.update(&s.to_le_bytes());
    }

    h.update_len_prefixed("guest_bin", inputs.raw_binary);

    for dep in collect_sorted_dep_files(inputs.lib_paths, inputs.dll_dirs) {
        if let Ok(bytes) = fs::read(&dep) {
            let name = dep
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            h.update_len_prefixed(&format!("dep:{name}"), &bytes);
        }
    }

    if let Ok(ir_json) = serde_json::to_vec(inputs.program) {
        h.update_len_prefixed("canonical_ir", &ir_json);
    }

    h.finalize_hex()
}

/// Loads and integrity-verifies a cached artifact. Returns `None` on miss or corruption.
pub fn read_verified_cache(cache_dir: &Path, key: &str) -> Option<CraneliftArtifact> {
    let meta_path = cache_dir.join(format!("{key}.meta.json"));
    let obj_path = cache_dir.join(format!("{key}.o"));
    let rt_path = cache_dir.join(format!("{key}.rt.c"));

    let meta_raw = fs::read_to_string(&meta_path).ok()?;
    let meta: serde_json::Value = serde_json::from_str(&meta_raw).ok()?;
    if meta.get("schema")?.as_str()? != CACHE_SCHEMA_VERSION {
        return None;
    }
    let obj_sha = meta.get("obj_sha256")?.as_str()?;
    let rt_sha = meta.get("rt_sha256")?.as_str()?;
    let target_triple = meta.get("target_triple")?.as_str()?.to_string();
    let block_count = meta.get("block_count")?.as_u64()? as usize;
    let region_count = meta.get("region_count")?.as_u64()? as usize;
    let region_hashes: Vec<u64> = meta
        .get("region_hashes")?
        .as_array()?
        .iter()
        .filter_map(|v| v.as_u64())
        .collect();

    let obj_bytes = fs::read(&obj_path).ok()?;
    let rt_str = fs::read_to_string(&rt_path).ok()?;

    if Sha256::digest_hex(&obj_bytes) != obj_sha {
        return None;
    }
    if Sha256::digest_hex(rt_str.as_bytes()) != rt_sha {
        return None;
    }

    let extra_object_paths: Vec<PathBuf> = meta
        .get("extra_object_paths")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|p| p.as_str().map(PathBuf::from))
                .collect()
        })
        .unwrap_or_default();
    if extra_object_paths.iter().any(|p| !p.is_file()) {
        return None;
    }

    Some(CraneliftArtifact {
        object_bytes: obj_bytes,
        runtime_c: rt_str,
        target_triple,
        block_count,
        region_count,
        region_hashes,
        extra_object_paths,
        validated_region_digests: Vec::new(),
        staging_dir: None,
        telemetry: chimera_codegen::VelocityTelemetry::default(),
    })
}

/// Atomically writes a cache entry using unique PID+timestamp temp files and commit-last metadata.
pub fn write_verified_cache(cache_dir: &Path, key: &str, art: &CraneliftArtifact) {
    if fs::create_dir_all(cache_dir).is_err() {
        return;
    }
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_o = cache_dir.join(format!("{key}.{pid}.{nanos}.o.tmp"));
    let tmp_rt = cache_dir.join(format!("{key}.{pid}.{nanos}.rt.tmp"));
    let tmp_meta = cache_dir.join(format!("{key}.{pid}.{nanos}.meta.tmp"));

    let meta = serde_json::json!({
        "schema": CACHE_SCHEMA_VERSION,
        "target_triple": art.target_triple,
        "block_count": art.block_count,
        "region_count": art.region_count,
        "obj_sha256": Sha256::digest_hex(&art.object_bytes),
        "rt_sha256": Sha256::digest_hex(art.runtime_c.as_bytes()),
        "region_hashes": art.region_hashes,
        "extra_object_paths": art
            .extra_object_paths
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect::<Vec<String>>(),
    });
    let Ok(meta_json) = serde_json::to_vec_pretty(&meta) else {
        return;
    };

    if fs::write(&tmp_o, &art.object_bytes).is_ok()
        && fs::write(&tmp_rt, &art.runtime_c).is_ok()
        && fs::write(&tmp_meta, &meta_json).is_ok()
    {
        let _ = fs::rename(&tmp_o, cache_dir.join(format!("{key}.o")));
        let _ = fs::rename(&tmp_rt, cache_dir.join(format!("{key}.rt.c")));
        let _ = fs::rename(&tmp_meta, cache_dir.join(format!("{key}.meta.json")));
    } else {
        let _ = fs::remove_file(&tmp_o);
        let _ = fs::remove_file(&tmp_rt);
        let _ = fs::remove_file(&tmp_meta);
    }
}

fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn query_compiler_identity(compiler: &str) -> String {
    let ver = std::process::Command::new(compiler)
        .arg("--version")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let sysroot = std::process::Command::new(compiler)
        .arg("-print-sysroot")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    format!("cc={compiler}\nver={ver}\nsysroot={sysroot}")
}

/// Complete domain-separated inputs identifying a linked native executable in the VELOCITY cache.
pub struct ExeCacheKeyInputs<'a> {
    pub raw_binary: &'a [u8],
    pub target: &'a str,
    pub guest_isa: &'a str,
    pub android: bool,
    pub do_opt: bool,
    pub emit_block_checkpoints: bool,
    pub region_budget: usize,
    pub lift_mode: &'a str,
    pub recover_seeds: bool,
    pub dynamic_elf: bool,
    pub allow_traps: bool,
    pub max_blocks: usize,
    pub extra_seeds: &'a [u64],
    pub lib_paths: &'a [PathBuf],
    pub dll_dirs: &'a [PathBuf],
    pub plugin_dsos: &'a [PathBuf],
    pub host_bridge_libs: &'a [String],
    pub compiler: &'a str,
    pub link_opts: &'a LinkOptions,
    pub artifact: &'a CraneliftArtifact,
}

/// Computes a domain-separated SHA-256 key for the final linked native executable.
pub fn compute_exe_cache_key(inputs: &ExeCacheKeyInputs<'_>) -> String {
    let mut h = Sha256::new();
    h.update_len_prefixed("domain", b"canopus-velocity-exe-v1");
    h.update_len_prefixed("schema", CACHE_SCHEMA_VERSION.as_bytes());
    h.update_len_prefixed("compiler_ver", env!("CARGO_PKG_VERSION").as_bytes());
    h.update_len_prefixed("ir_schema", IR_SCHEMA_VERSION.as_bytes());
    h.update_len_prefixed("runtime_rt", RUNTIME_RT_SOURCE.as_bytes());
    h.update_len_prefixed("backend_src", BACKEND_SOURCE.as_bytes());
    h.update_len_prefixed("runtime_spec", RUNTIME_SPEC_SOURCE.as_bytes());
    h.update_len_prefixed("target", inputs.target.as_bytes());
    h.update_len_prefixed("target_triple", inputs.artifact.target_triple.as_bytes());
    h.update_len_prefixed("guest_isa", inputs.guest_isa.as_bytes());

    let flags = format!(
        "android={}|opt={}|ckpt={}|rb={}|lm={}|rs={}|dyn={}|traps={}|maxb={}|shared={}",
        inputs.android,
        inputs.do_opt,
        inputs.emit_block_checkpoints,
        inputs.region_budget,
        inputs.lift_mode,
        inputs.recover_seeds,
        inputs.dynamic_elf,
        inputs.allow_traps,
        inputs.max_blocks,
        inputs.link_opts.shared_lib,
    );
    h.update_len_prefixed("flags", flags.as_bytes());

    let mut seeds = inputs.extra_seeds.to_vec();
    seeds.sort_unstable();
    h.update_len_prefixed("seed_count", &(seeds.len() as u64).to_le_bytes());
    for s in seeds {
        h.update(&s.to_le_bytes());
    }

    // Guest binary & dependency contents
    h.update_len_prefixed("guest_bin", inputs.raw_binary);
    for dep in collect_sorted_dep_files(inputs.lib_paths, inputs.dll_dirs) {
        if let Ok(bytes) = fs::read(&dep) {
            let name = dep
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            h.update_len_prefixed(&format!("dep:{name}"), &bytes);
        }
    }
    let mut plugins = inputs.plugin_dsos.to_vec();
    plugins.sort();
    for p in plugins {
        if let Ok(bytes) = fs::read(&p) {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            h.update_len_prefixed(&format!("plugin:{name}"), &bytes);
        }
    }
    for lib in inputs.host_bridge_libs {
        h.update_len_prefixed("host_bridge_lib", lib.as_bytes());
    }

    // Ordered validated region SHA-256 digests + driver object + generated runtime C
    h.update_len_prefixed(
        "region_digest_count",
        &(inputs.artifact.validated_region_digests.len() as u64).to_le_bytes(),
    );
    for (rkey, rsha) in &inputs.artifact.validated_region_digests {
        h.update_len_prefixed("region_key", rkey.as_bytes());
        h.update_len_prefixed("region_sha256", rsha.as_bytes());
    }
    h.update_len_prefixed("driver_obj", &inputs.artifact.object_bytes);
    h.update_len_prefixed("runtime_c", inputs.artifact.runtime_c.as_bytes());

    // Linker, toolchain, sysroot, runtime C sources, and flags
    let cc_id = query_compiler_identity(inputs.compiler);
    h.update_len_prefixed("toolchain", cc_id.as_bytes());
    for env_key in [
        "CFLAGS",
        "LDFLAGS",
        "CPATH",
        "LIBRARY_PATH",
        "COMPILER_PATH",
    ] {
        if let Ok(val) = std::env::var(env_key) {
            h.update_len_prefixed(&format!("env:{env_key}"), val.as_bytes());
        }
    }
    for c_file in &inputs.link_opts.extra_c_files {
        let name = c_file.to_string_lossy();
        h.update_len_prefixed("extra_c_path", name.as_bytes());
        if let Ok(bytes) = fs::read(c_file) {
            h.update_len_prefixed("extra_c_bytes", &bytes);
        }
    }
    for inc in &inputs.link_opts.include_dirs {
        h.update_len_prefixed("inc_dir", inc.to_string_lossy().as_bytes());
    }
    for ldir in &inputs.link_opts.lib_dirs {
        h.update_len_prefixed("lib_dir", ldir.to_string_lossy().as_bytes());
    }
    for lib in &inputs.link_opts.extra_libs {
        h.update_len_prefixed("extra_lib", lib.as_bytes());
    }
    for cflag in &inputs.link_opts.extra_cflags {
        h.update_len_prefixed("extra_cflag", cflag.as_bytes());
    }

    h.finalize_hex()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExeCacheLookup {
    Hit,
    Miss,
    CorruptRecovered,
}

/// Reads a cached executable once into memory, verifies full-bytes SHA-256 and ELF architecture,
/// and atomically materializes the exact verified bytes to `out_path` (no verify-then-reopen TOCTOU).
pub fn try_install_cached_exe(
    cache_dir: &Path,
    exe_key: &str,
    out_path: &Path,
    target: NativeTarget,
    shared_lib: bool,
) -> ExeCacheLookup {
    let exe_dir = cache_dir.join("exe");
    let bin_path = exe_dir.join(format!("{exe_key}.bin"));
    let sha_path = exe_dir.join(format!("{exe_key}.sha256"));

    let bin_exists = bin_path.exists();
    let sha_exists = sha_path.exists();
    if !bin_exists && !sha_exists {
        return ExeCacheLookup::Miss;
    }

    let verified = (|| -> Option<Vec<u8>> {
        let expected_sha = fs::read_to_string(&sha_path).ok()?;
        let expected_sha = expected_sha.trim();
        if expected_sha.len() != 64 {
            return None;
        }
        let bytes = fs::read(&bin_path).ok()?;
        if !chimera_codegen::validate_elf_exe_bytes(
            &bytes,
            chimera_codegen::expected_elf_machine(target),
            shared_lib,
        ) {
            return None;
        }
        if Sha256::digest_hex(&bytes) != expected_sha {
            return None;
        }
        Some(bytes)
    })();

    let Some(bytes) = verified else {
        let _ = fs::remove_file(&bin_path);
        let _ = fs::remove_file(&sha_path);
        return ExeCacheLookup::CorruptRecovered;
    };

    if let Some(parent) = out_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_out = out_path.with_extension(format!("canopus.{pid}.{nanos}.tmp"));
    if fs::write(&tmp_out, &bytes).is_err() {
        let _ = fs::remove_file(&tmp_out);
        return ExeCacheLookup::Miss;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_out, fs::Permissions::from_mode(0o755));
    }
    if fs::rename(&tmp_out, out_path).is_err() {
        let _ = fs::remove_file(&tmp_out);
        return ExeCacheLookup::Miss;
    }
    ExeCacheLookup::Hit
}

/// Atomically publishes a newly linked native executable and its full-bytes SHA-256 digest
/// into the private (`0700`/`0600`) executable cache.
pub fn publish_cached_exe(
    cache_dir: &Path,
    exe_key: &str,
    out_path: &Path,
    target: NativeTarget,
    shared_lib: bool,
) -> bool {
    let exe_dir = cache_dir.join("exe");
    if ensure_private_dir(cache_dir).is_err() || ensure_private_dir(&exe_dir).is_err() {
        return false;
    }
    let Ok(bytes) = fs::read(out_path) else {
        return false;
    };
    if !chimera_codegen::validate_elf_exe_bytes(
        &bytes,
        chimera_codegen::expected_elf_machine(target),
        shared_lib,
    ) {
        return false;
    }
    let digest = Sha256::digest_hex(&bytes);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_bin = exe_dir.join(format!("{exe_key}.{pid}.{nanos}.bin.tmp"));
    let tmp_sha = exe_dir.join(format!("{exe_key}.{pid}.{nanos}.sha256.tmp"));
    let final_bin = exe_dir.join(format!("{exe_key}.bin"));
    let final_sha = exe_dir.join(format!("{exe_key}.sha256"));

    if write_private_file(&tmp_bin, &bytes).is_ok()
        && write_private_file(&tmp_sha, digest.as_bytes()).is_ok()
        && fs::rename(&tmp_bin, &final_bin).is_ok()
        && fs::rename(&tmp_sha, &final_sha).is_ok()
    {
        return true;
    }
    let _ = fs::remove_file(&tmp_bin);
    let _ = fs::remove_file(&tmp_sha);
    false
}

const PREFLIGHT_ALIAS_SCHEMA: &str = "canopus-velocity-preflight-alias-v1";

fn resolve_executable_on_path(cmd: &str) -> Option<PathBuf> {
    let p = Path::new(cmd);
    if p.components().count() > 1 {
        return p.is_file().then(|| p.to_path_buf());
    }
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let cand = dir.join(cmd);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// Complete domain-separated inputs for the M9 exact-input preflight alias cache.
pub struct PreflightAliasInputs<'a> {
    pub raw_binary: &'a [u8],
    pub target: &'a str,
    pub guest_isa: &'a str,
    pub android: bool,
    pub do_opt: bool,
    pub emit_block_checkpoints: bool,
    pub region_budget: usize,
    pub lift_mode: &'a str,
    pub recover_seeds: bool,
    pub dynamic_elf: bool,
    pub allow_traps: bool,
    pub max_blocks: usize,
    pub extra_seeds: &'a [u64],
    pub lib_paths: &'a [PathBuf],
    pub dll_dirs: &'a [PathBuf],
    pub plugin_dsos: &'a [PathBuf],
    pub host_bridge_libs: &'a [String],
    pub compiler: &'a str,
    pub link_opts: &'a LinkOptions,
}

/// Computes a versioned, domain-separated SHA-256 preflight alias key over all inputs.
/// Returns `None` when untracked wrappers/env vars are detected so the caller falls back
/// cleanly to the M8 region+exe cache.
pub fn compute_preflight_alias_key(inputs: &PreflightAliasInputs<'_>) -> Option<String> {
    // Untracked wrapper/environment bypass -> fall back to M8 region+exe cache
    if std::env::var("CHIMERA_DISABLE_PREFLIGHT_CACHE").as_deref() == Ok("1") {
        return None;
    }
    for untracked in ["LD_PRELOAD", "CC_WRAPPER", "RUSTC_WRAPPER"] {
        if std::env::var(untracked)
            .map(|v| !v.is_empty())
            .unwrap_or(false)
        {
            return None;
        }
    }
    let cc_path = resolve_executable_on_path(inputs.compiler)?;
    let cc_canon = fs::canonicalize(&cc_path).unwrap_or_else(|_| cc_path.clone());
    let cc_bytes = fs::read(&cc_canon).ok()?;
    // If compiler is a shell/script wrapper (#!), fall back to M8 region+exe cache
    if cc_bytes.len() < 4 || &cc_bytes[..2] == b"#!" || &cc_bytes[..4] != b"\x7fELF" {
        return None;
    }

    let mut h = Sha256::new();
    h.update_len_prefixed("domain", PREFLIGHT_ALIAS_SCHEMA.as_bytes());
    h.update_len_prefixed("schema", CACHE_SCHEMA_VERSION.as_bytes());
    h.update_len_prefixed("compiler_ver", env!("CARGO_PKG_VERSION").as_bytes());
    h.update_len_prefixed("ir_schema", IR_SCHEMA_VERSION.as_bytes());
    h.update_len_prefixed("runtime_rt", RUNTIME_RT_SOURCE.as_bytes());
    h.update_len_prefixed("backend_src", BACKEND_SOURCE.as_bytes());
    h.update_len_prefixed("runtime_spec", RUNTIME_SPEC_SOURCE.as_bytes());
    h.update_len_prefixed("target", inputs.target.as_bytes());
    h.update_len_prefixed("guest_isa", inputs.guest_isa.as_bytes());

    let flags = format!(
        "android={}|opt={}|ckpt={}|rb={}|lm={}|rs={}|dyn={}|traps={}|maxb={}|shared={}",
        inputs.android,
        inputs.do_opt,
        inputs.emit_block_checkpoints,
        inputs.region_budget,
        inputs.lift_mode,
        inputs.recover_seeds,
        inputs.dynamic_elf,
        inputs.allow_traps,
        inputs.max_blocks,
        inputs.link_opts.shared_lib,
    );
    h.update_len_prefixed("flags", flags.as_bytes());

    let mut seeds = inputs.extra_seeds.to_vec();
    seeds.sort_unstable();
    h.update_len_prefixed("seed_count", &(seeds.len() as u64).to_le_bytes());
    for s in seeds {
        h.update(&s.to_le_bytes());
    }

    // Exact guest bytes
    h.update_len_prefixed("guest_bin", inputs.raw_binary);

    // Preserve EXACT search-path precedence and symlink resolution for lib_paths and dll_dirs
    h.update_len_prefixed(
        "lib_path_count",
        &(inputs.lib_paths.len() as u64).to_le_bytes(),
    );
    for (idx, lp) in inputs.lib_paths.iter().enumerate() {
        h.update_len_prefixed("lib_path_idx", &(idx as u64).to_le_bytes());
        h.update_len_prefixed("lib_path_raw", lp.to_string_lossy().as_bytes());
        let canon = fs::canonicalize(lp).unwrap_or_else(|_| lp.clone());
        h.update_len_prefixed("lib_path_canon", canon.to_string_lossy().as_bytes());
        if lp.is_file() {
            let bytes = fs::read(&canon).ok()?;
            h.update_len_prefixed("lib_file_bytes", &bytes);
        } else if lp.is_dir() {
            // Hash directory entries (name + symlink target + size/content for bounded closure)
            let mut entries: Vec<PathBuf> = fs::read_dir(lp)
                .ok()?
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.contains(".so"))
                        .unwrap_or(false)
                })
                .collect();
            entries.sort();
            h.update_len_prefixed("lib_dir_so_count", &(entries.len() as u64).to_le_bytes());
            if entries.len() > 256 {
                // Large system lib dir (e.g. /lib/x86_64-linux-gnu): hash metadata + symlink target
                // for all .so entries so any symlink/file change invalidates cleanly.
                for ent in &entries {
                    let name = ent
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let target_p = fs::canonicalize(ent).unwrap_or_else(|_| ent.clone());
                    let meta = fs::metadata(&target_p).ok();
                    let sz = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                    let mtime = meta
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    h.update_len_prefixed(
                        "so_ent",
                        format!("{name}|{}|{sz}|{mtime}", target_p.to_string_lossy()).as_bytes(),
                    );
                }
            } else {
                for ent in &entries {
                    let name = ent
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let target_p = fs::canonicalize(ent).unwrap_or_else(|_| ent.clone());
                    h.update_len_prefixed("so_name", name.as_bytes());
                    h.update_len_prefixed("so_target", target_p.to_string_lossy().as_bytes());
                    if let Ok(bytes) = fs::read(&target_p) {
                        h.update_len_prefixed("so_bytes", &bytes);
                    }
                }
            }
        }
    }

    h.update_len_prefixed(
        "dll_dir_count",
        &(inputs.dll_dirs.len() as u64).to_le_bytes(),
    );
    for (idx, dir) in inputs.dll_dirs.iter().enumerate() {
        h.update_len_prefixed("dll_dir_idx", &(idx as u64).to_le_bytes());
        let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
        h.update_len_prefixed("dll_dir_canon", canon.to_string_lossy().as_bytes());
        if let Ok(rd) = fs::read_dir(dir) {
            let mut files: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect();
            files.sort();
            for f in files {
                let fc = fs::canonicalize(&f).unwrap_or_else(|_| f.clone());
                h.update_len_prefixed("dll_file", fc.to_string_lossy().as_bytes());
                if let Ok(b) = fs::read(&fc) {
                    h.update_len_prefixed("dll_bytes", &b);
                }
            }
        }
    }

    for p in inputs.plugin_dsos {
        let pc = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
        h.update_len_prefixed("plugin_path", pc.to_string_lossy().as_bytes());
        let b = fs::read(&pc).ok()?;
        h.update_len_prefixed("plugin_bytes", &b);
    }
    for lib in inputs.host_bridge_libs {
        h.update_len_prefixed("host_bridge_lib", lib.as_bytes());
    }

    // Toolchain binary + version + sysroot + env vars
    h.update_len_prefixed("cc_canon", cc_canon.to_string_lossy().as_bytes());
    h.update_len_prefixed("cc_bin_sha", Sha256::digest_hex(&cc_bytes).as_bytes());
    let cc_id = query_compiler_identity(inputs.compiler);
    h.update_len_prefixed("toolchain", cc_id.as_bytes());
    for env_key in [
        "CFLAGS",
        "LDFLAGS",
        "CPATH",
        "LIBRARY_PATH",
        "COMPILER_PATH",
    ] {
        if let Ok(val) = std::env::var(env_key) {
            h.update_len_prefixed(&format!("env:{env_key}"), val.as_bytes());
        }
    }

    // Link options and runtime C sources/headers
    for c_file in &inputs.link_opts.extra_c_files {
        let fc = fs::canonicalize(c_file).unwrap_or_else(|_| c_file.clone());
        h.update_len_prefixed("extra_c_path", fc.to_string_lossy().as_bytes());
        let bytes = fs::read(&fc).ok()?;
        h.update_len_prefixed("extra_c_bytes", &bytes);
    }
    for inc in &inputs.link_opts.include_dirs {
        h.update_len_prefixed("inc_dir", inc.to_string_lossy().as_bytes());
        let vm_h = inc.join("chimera_vm.h");
        if let Ok(hb) = fs::read(&vm_h) {
            h.update_len_prefixed("chimera_vm_h", &hb);
        }
    }
    for ldir in &inputs.link_opts.lib_dirs {
        h.update_len_prefixed("lib_dir", ldir.to_string_lossy().as_bytes());
    }
    for lib in &inputs.link_opts.extra_libs {
        h.update_len_prefixed("extra_lib", lib.as_bytes());
    }
    for cflag in &inputs.link_opts.extra_cflags {
        h.update_len_prefixed("extra_cflag", cflag.as_bytes());
    }

    Some(h.finalize_hex())
}

/// Attempts a deterministic warm hit via the M9 preflight alias cache:
/// validates alias JSON + full-bytes SHA-256 + ELF e_machine once in memory,
/// and atomically installs the exact verified bytes to `out_path`.
pub fn try_install_preflight_alias(
    cache_dir: &Path,
    preflight_key: &str,
    out_path: &Path,
    target: NativeTarget,
    shared_lib: bool,
) -> (ExeCacheLookup, Option<serde_json::Value>) {
    let alias_path = cache_dir
        .join("preflight")
        .join(format!("{preflight_key}.alias.json"));
    if !alias_path.exists() {
        return (ExeCacheLookup::Miss, None);
    }
    let parsed = (|| -> Option<(String, String, serde_json::Value)> {
        let raw = fs::read_to_string(&alias_path).ok()?;
        let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
        if v.get("schema")?.as_str()? != PREFLIGHT_ALIAS_SCHEMA {
            return None;
        }
        let exe_key = v.get("exe_key")?.as_str()?.to_string();
        let exe_sha256 = v.get("exe_sha256")?.as_str()?.to_string();
        if exe_key.len() != 64 || exe_sha256.len() != 64 {
            return None;
        }
        let summary = v.get("summary").cloned().unwrap_or(serde_json::Value::Null);
        Some((exe_key, exe_sha256, summary))
    })();

    let Some((exe_key, expected_sha, summary)) = parsed else {
        let _ = fs::remove_file(&alias_path);
        return (ExeCacheLookup::CorruptRecovered, None);
    };

    let bin_path = cache_dir.join("exe").join(format!("{exe_key}.bin"));
    let sha_path = cache_dir.join("exe").join(format!("{exe_key}.sha256"));
    let verified = (|| -> Option<Vec<u8>> {
        let sidecar_sha = fs::read_to_string(&sha_path).ok()?;
        if sidecar_sha.trim() != expected_sha {
            return None;
        }
        let bytes = fs::read(&bin_path).ok()?;
        if !chimera_codegen::validate_elf_exe_bytes(
            &bytes,
            chimera_codegen::expected_elf_machine(target),
            shared_lib,
        ) {
            return None;
        }
        if Sha256::digest_hex(&bytes) != expected_sha {
            return None;
        }
        Some(bytes)
    })();

    let Some(bytes) = verified else {
        let _ = fs::remove_file(&alias_path);
        let _ = fs::remove_file(&bin_path);
        let _ = fs::remove_file(&sha_path);
        return (ExeCacheLookup::CorruptRecovered, None);
    };

    if let Some(parent) = out_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_out = out_path.with_extension(format!("canopus.{pid}.{nanos}.tmp"));
    if fs::write(&tmp_out, &bytes).is_err() {
        let _ = fs::remove_file(&tmp_out);
        return (ExeCacheLookup::Miss, None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_out, fs::Permissions::from_mode(0o755));
    }
    if fs::rename(&tmp_out, out_path).is_err() {
        let _ = fs::remove_file(&tmp_out);
        return (ExeCacheLookup::Miss, None);
    }
    (ExeCacheLookup::Hit, Some(summary))
}

/// Atomically publishes a preflight alias entry referencing an already-published exe cache entry.
pub fn publish_preflight_alias(
    cache_dir: &Path,
    preflight_key: &str,
    exe_key: &str,
    out_path: &Path,
    summary: serde_json::Value,
) -> bool {
    let pre_dir = cache_dir.join("preflight");
    if ensure_private_dir(cache_dir).is_err() || ensure_private_dir(&pre_dir).is_err() {
        return false;
    }
    let Ok(bytes) = fs::read(out_path) else {
        return false;
    };
    let digest = Sha256::digest_hex(&bytes);
    let doc = serde_json::json!({
        "schema": PREFLIGHT_ALIAS_SCHEMA,
        "exe_key": exe_key,
        "exe_sha256": digest,
        "summary": summary,
    });
    let Ok(json_bytes) = serde_json::to_vec_pretty(&doc) else {
        return false;
    };
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = pre_dir.join(format!("{preflight_key}.{pid}.{nanos}.alias.tmp"));
    let dst = pre_dir.join(format!("{preflight_key}.alias.json"));
    if write_private_file(&tmp, &json_bytes).is_ok() && fs::rename(&tmp, &dst).is_ok() {
        return true;
    }
    let _ = fs::remove_file(&tmp);
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    fn dummy_program() -> Program {
        serde_json::from_str(
            r#"{"registers":[],"initial_regs":[],"initial_flags":[],"entry":{"block":0,"pc":4198400},"blocks":[]}"#,
        )
        .expect("dummy program json")
    }

    #[test]
    fn sha256_matches_nist_abc_vector() {
        assert_eq!(
            Sha256::digest_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn cache_key_invalidates_on_guest_lib_target_or_opt_change() {
        let dir =
            std::env::temp_dir().join(format!("canopus_cache_key_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let lib_a = dir.join("libfoo.so");
        fs::write(&lib_a, b"version-1").unwrap();

        let prog = dummy_program();
        let base_key = compute_cache_key(&CacheKeyInputs {
            raw_binary: b"elf-bytes",
            program: &prog,
            target: "aarch64-linux-musl",
            guest_isa: "x86_64",
            do_opt: true,
            region_budget: 256,
            lift_mode: "recursive",
            recover_seeds: true,
            dynamic_elf: true,
            allow_traps: false,
            max_blocks: 131072,
            extra_seeds: &[],
            lib_paths: std::slice::from_ref(&lib_a),
            dll_dirs: &[],
        });

        // Mutate guest library contents -> key MUST change
        fs::write(&lib_a, b"version-2").unwrap();
        let key_after_lib = compute_cache_key(&CacheKeyInputs {
            raw_binary: b"elf-bytes",
            program: &prog,
            target: "aarch64-linux-musl",
            guest_isa: "x86_64",
            do_opt: true,
            region_budget: 256,
            lift_mode: "recursive",
            recover_seeds: true,
            dynamic_elf: true,
            allow_traps: false,
            max_blocks: 131072,
            extra_seeds: &[],
            lib_paths: std::slice::from_ref(&lib_a),
            dll_dirs: &[],
        });
        assert_ne!(base_key, key_after_lib);

        // Mutate target ABI -> key MUST change
        let key_after_target = compute_cache_key(&CacheKeyInputs {
            raw_binary: b"elf-bytes",
            program: &prog,
            target: "aarch64-linux-android",
            guest_isa: "x86_64",
            do_opt: true,
            region_budget: 256,
            lift_mode: "recursive",
            recover_seeds: true,
            dynamic_elf: true,
            allow_traps: false,
            max_blocks: 131072,
            extra_seeds: &[],
            lib_paths: std::slice::from_ref(&lib_a),
            dll_dirs: &[],
        });
        assert_ne!(key_after_lib, key_after_target);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_rejects_corrupted_object_bytes() {
        let dir =
            std::env::temp_dir().join(format!("canopus_cache_corrupt_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let art = CraneliftArtifact {
            object_bytes: vec![0x7f, b'E', b'L', b'F', 1, 2, 3, 4],
            runtime_c: "int main(void) { return 0; }\n".into(),
            target_triple: "aarch64-linux-musl".into(),
            block_count: 12,
            region_count: 2,
            region_hashes: vec![0x1111, 0x2222],
            extra_object_paths: Vec::new(),
            validated_region_digests: Vec::new(),
            staging_dir: None,
            telemetry: chimera_codegen::VelocityTelemetry::default(),
        };
        let key = "deadbeef01";
        write_verified_cache(&dir, key, &art);
        let loaded = read_verified_cache(&dir, key).expect("valid cache entry should load");
        assert_eq!(loaded.object_bytes, art.object_bytes);
        assert_eq!(loaded.region_count, 2);

        // Corrupt 1 byte in cached .o -> integrity check MUST reject
        fs::write(
            dir.join(format!("{key}.o")),
            vec![0x7f, b'E', b'L', b'F', 9, 2, 3, 4],
        )
        .unwrap();
        assert!(read_verified_cache(&dir, key).is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
