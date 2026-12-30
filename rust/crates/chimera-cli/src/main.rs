#![forbid(unsafe_code)]
//! Unified pure-Rust Canopus/Chimera compiler CLI (`chimera-compile`).
//!
//! Pipeline: ELF64 (static/dynamic) or Windows PE32+ -> `chimera-lift` (recursive or
//! conservative superset + multi-source CFG recovery) -> `chimera-opt` -> `chimera-codegen`
//! (scalable Tarjan-SCC region-based Cranelift AOT AArch64 default, or `--backend legacy-asm`)
//! -> native AArch64 ELF64 / Android PIE / shared object.

use chimera_codegen::{
    compile_native_object, compile_streaming_native_object, emit_aarch64,
    link_native_binary_with_opts, partition_cfg_nodes, CfgNodeInfo, CraneliftConfig, LinkOptions,
    NativeTarget,
};
use chimera_lift::{
    build_program_shell, discover_cfg_index, discover_cfg_seeds, lift_image, lift_region_blocks,
    lift_superset_region, load_binary, load_pe32_plus_from_path, resolve_dyn_closure,
    write_cfg_index_disk, DynLoadConfig, LiftConfig, PeLoadOptions,
};
use chimera_opt::optimize_program;
use goblin::elf::sym::STT_FUNC;
use goblin::elf::Elf;
use serde_json::json;
use std::{collections::BTreeSet, env, fs, path::PathBuf, process::Command};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Backend {
    Cranelift,
    LegacyAsm,
}

impl Backend {
    fn as_str(self) -> &'static str {
        match self {
            Backend::Cranelift => "cranelift",
            Backend::LegacyAsm => "legacy-asm",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LiftMode {
    Recursive,
    Superset,
}

mod cache;

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let input = PathBuf::from(args.next().ok_or(
        "usage: chimera-compile INPUT --target aarch64-linux-musl|aarch64-linux-android --output OUT [--backend cranelift|legacy-asm] [--cc COMPILER] [--opt] [--dynamic] [--dll-dir DIR] [--region-budget N] [--max-blocks N] [--lift-mode recursive|superset] [--recover-seeds] [--emit-ir PATH] [--emit-obj PATH] [--emit-asm PATH] [--allow-unimplemented-traps] [--json]",
    )?);
    let mut target = "aarch64-linux-musl".to_string();
    let mut output: Option<PathBuf> = None;
    let mut cc: Option<String> = None;
    let mut backend = Backend::Cranelift;
    let mut do_opt = false;
    let mut emit_ir: Option<PathBuf> = None;
    let mut emit_obj: Option<PathBuf> = None;
    let mut cache_dir: Option<PathBuf> = None;
    let mut proof_reuse_cache: Option<PathBuf> = None;
    let mut proof_reuse_timeout_ms: u64 = 2000;
    let mut cache_hit = false;
    let mut emit_asm: Option<PathBuf> = None;
    let mut allow_traps = false;
    let mut json_out = false;
    let mut dynamic_elf = false;
    let mut recover_seeds = false;
    let mut lift_mode = LiftMode::Recursive;
    let mut region_budget: usize = 256;
    let mut jobs: usize = 1;
    let mut max_blocks: usize = 131_072;
    let mut lib_paths: Vec<PathBuf> = Vec::new();
    let mut host_bridge_libs: Vec<String> = Vec::new();
    let mut plugin_dsos: Vec<PathBuf> = Vec::new();
    let mut force_streaming = false;
    let mut dll_dirs: Vec<PathBuf> = Vec::new();
    let mut extra_seeds: Vec<u64> = Vec::new();
    let mut link_opts = LinkOptions::default();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--target" => target = args.next().ok_or("missing --target value")?,
            "--output" | "-o" => {
                output = Some(PathBuf::from(args.next().ok_or("missing --output value")?))
            }
            "--cc" => cc = Some(args.next().ok_or("missing --cc value")?),
            "--backend" => {
                backend = match args.next().ok_or("missing --backend value")?.as_str() {
                    "cranelift" => Backend::Cranelift,
                    "legacy-asm" => Backend::LegacyAsm,
                    other => {
                        return Err(format!(
                            "unsupported backend: {other} (expected cranelift or legacy-asm)"
                        ))
                    }
                };
            }
            "--opt" => do_opt = true,
            "--dynamic" => dynamic_elf = true,
            "--recover-seeds" => recover_seeds = true,
            "--lift-mode" => {
                lift_mode = match args.next().ok_or("missing --lift-mode value")?.as_str() {
                    "recursive" => LiftMode::Recursive,
                    "superset" => LiftMode::Superset,
                    other => {
                        return Err(format!(
                            "unsupported --lift-mode {other} (expected recursive or superset)"
                        ))
                    }
                };
            }
            "--jobs" | "-j" => {
                let raw = args
                    .next()
                    .ok_or("--jobs requires a worker count (1..=16)")?;
                let parsed: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid --jobs value: {raw}"))?;
                if parsed == 0 || parsed > 16 {
                    return Err(format!("--jobs must be between 1 and 16, got {parsed}"));
                }
                jobs = parsed;
            }
            "--region-budget" => {
                region_budget = args
                    .next()
                    .ok_or("missing --region-budget value")?
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --region-budget: {e}"))?;
            }
            "--max-blocks" => {
                max_blocks = args
                    .next()
                    .ok_or("missing --max-blocks value")?
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --max-blocks: {e}"))?;
            }
            "--host-bridge-lib" => {
                host_bridge_libs.push(args.next().ok_or("--host-bridge-lib requires a soname")?)
            }
            "--plugin-dso" => plugin_dsos.push(PathBuf::from(
                args.next()
                    .ok_or("--plugin-dso requires a shared-library path")?,
            )),
            "--streaming" => force_streaming = true,
            "--lib-path" => lib_paths.push(PathBuf::from(
                args.next().ok_or("missing --lib-path value")?,
            )),
            "--dll-dir" => {
                dll_dirs.push(PathBuf::from(args.next().ok_or("missing --dll-dir value")?))
            }
            "--seed" => {
                let s = args.next().ok_or("missing --seed value")?;
                let val = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u64::from_str_radix(h, 16)
                } else {
                    s.parse::<u64>()
                }
                .map_err(|e| format!("invalid --seed {s}: {e}"))?;
                extra_seeds.push(val);
            }
            "--bridge-c" => {
                link_opts.extra_c_files.push(PathBuf::from(
                    args.next().ok_or("missing --bridge-c value")?,
                ));
            }
            "--include-dir" => {
                link_opts.include_dirs.push(PathBuf::from(
                    args.next().ok_or("missing --include-dir value")?,
                ));
            }
            "--lib-dir" => {
                link_opts
                    .lib_dirs
                    .push(PathBuf::from(args.next().ok_or("missing --lib-dir value")?));
            }
            "--link-lib" => {
                link_opts
                    .extra_libs
                    .push(args.next().ok_or("missing --link-lib value")?);
            }
            "--extra-cflag" => {
                link_opts
                    .extra_cflags
                    .push(args.next().ok_or("missing --extra-cflag value")?);
            }
            "--shared" => link_opts.shared_lib = true,
            "--emit-ir" => {
                emit_ir = Some(PathBuf::from(args.next().ok_or("missing --emit-ir value")?))
            }
            "--cache-dir" => {
                cache_dir = Some(PathBuf::from(
                    args.next().ok_or("missing --cache-dir value")?,
                ));
            }
            "--proof-reuse-cache" => {
                proof_reuse_cache = Some(PathBuf::from(
                    args.next().ok_or("missing --proof-reuse-cache value")?,
                ));
            }
            "--proof-reuse-timeout-ms" => {
                let raw = args
                    .next()
                    .ok_or("missing --proof-reuse-timeout-ms value")?;
                proof_reuse_timeout_ms = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --proof-reuse-timeout-ms value: {raw}"))?;
            }
            "--emit-obj" => {
                emit_obj = Some(PathBuf::from(
                    args.next().ok_or("missing --emit-obj value")?,
                ))
            }
            "--emit-asm" => {
                emit_asm = Some(PathBuf::from(
                    args.next().ok_or("missing --emit-asm value")?,
                ))
            }
            "--allow-unimplemented-traps" => allow_traps = true,
            "--emit-block-checkpoints" => std::env::set_var("CHIMERA_EMIT_BLOCK_CHECKPOINTS", "1"),
            "--json" => json_out = true,
            other => return Err(format!("unknown option: {other}")),
        }
    }

    let native_target = NativeTarget::parse(&target)?;
    let android = native_target.is_android();

    let raw = fs::read(&input).map_err(|e| format!("failed to read {}: {e}", input.display()))?;
    let is_pe = raw.len() >= 2 && raw[0] == b'M' && raw[1] == b'Z';
    let is_pe32_plus = if raw.len() >= 0x40 && raw[0] == b'M' && raw[1] == b'Z' {
        let pe_off = u32::from_le_bytes([raw[0x3c], raw[0x3d], raw[0x3e], raw[0x3f]]) as usize;
        raw.get(pe_off + 24..pe_off + 26)
            .map(|m| u16::from_le_bytes([m[0], m[1]]) == 0x020b)
            .unwrap_or(false)
    } else {
        false
    };

    let (
        image,
        ext_stubs,
        guest_imports,
        init_array,
        initial_fs_base,
        loaded_seeds,
        plugin_modules,
    ) = if is_pe32_plus {
        let mut pe_opts = PeLoadOptions::default();
        if let Some(parent) = input.parent() {
            pe_opts.dll_search_dirs.push(parent.to_path_buf());
        }
        pe_opts.dll_search_dirs.extend(dll_dirs.iter().cloned());
        let pe = load_pe32_plus_from_path(&input, &pe_opts)
            .map_err(|e| format!("pe_loader error: {e}"))?;
        let mut seeds: BTreeSet<u64> = BTreeSet::new();
        for &pc in &pe.init_array {
            if pe.image.is_executable(pc) {
                seeds.insert(pc);
            }
        }
        for &(_, entry_pc) in &pe.guest_dll_entries {
            if pe.image.is_executable(entry_pc) {
                seeds.insert(entry_pc);
            }
        }
        for exp in &pe.exports {
            if pe.image.is_executable(exp.va) {
                seeds.insert(exp.va);
            }
        }
        for seh in &pe.seh_entries {
            let va = pe.image.image_base.wrapping_add(u64::from(seh.begin_rva));
            if pe.image.is_executable(va) {
                seeds.insert(va);
            }
        }
        // Recover static function pointers stored in .data/.rdata via PE DIR64 relocations
        // (e.g. callback tables, IAT jump thunks, CRT/library allocator structs).
        for rel in &pe.relocations {
            if rel.kind != chimera_lift::pe_loader::PeRelocationKind::Dir64 {
                continue;
            }
            for seg in &pe.image.segments {
                if rel.va >= seg.vaddr && rel.va + 8 <= seg.vaddr + seg.data.len() as u64 {
                    let off = (rel.va - seg.vaddr) as usize;
                    let target = u64::from_le_bytes(seg.data[off..off + 8].try_into().unwrap());
                    if pe.image.is_executable(target) {
                        seeds.insert(target);
                    }
                    break;
                }
            }
        }
        // Auto-attach Win32 runtime bridge when linking and not already explicitly passed.
        let has_win32_bridge = link_opts.extra_c_files.iter().any(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().contains("chimera_win32_rt"))
        });
        if !has_win32_bridge {
            let repo_win32_rt = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../runtime/win32/chimera_win32_rt.c");
            if repo_win32_rt.exists() {
                link_opts.extra_c_files.push(repo_win32_rt);
            }
            let repo_win32_ucrt = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../runtime/win32/chimera_win32_ucrt_ext.c");
            if repo_win32_ucrt.exists() {
                link_opts.extra_c_files.push(repo_win32_ucrt);
            }
            let repo_dxvk_bridge = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../runtime/win32/chimera_dxvk_vkd3d_bridge.c");
            if repo_dxvk_bridge.exists() {
                link_opts.extra_c_files.push(repo_dxvk_bridge);
            }
        }
        (
            pe.image,
            pe.external_stubs,
            Vec::new(),
            pe.init_array,
            0u64,
            seeds.into_iter().collect::<Vec<_>>(),
            Vec::new(),
        )
    } else if dynamic_elf {
        let mut dcfg = DynLoadConfig::default();
        dcfg.search_paths.extend(lib_paths.iter().cloned());
        dcfg.bridged_libs.extend(host_bridge_libs.iter().cloned());
        dcfg.plugin_dsos.extend(plugin_dsos.iter().cloned());
        let resolved = resolve_dyn_closure(&raw, Some(&input), &dcfg)
            .map_err(|e| format!("dyn_elf error: {e}"))?;
        let mut seeds: BTreeSet<u64> = BTreeSet::new();
        for &pc in &resolved.init_array {
            seeds.insert(pc);
        }
        for lib in &resolved.guest_libraries {
            for &va in lib.exported_symbols.values() {
                if resolved.image.is_executable(va) {
                    seeds.insert(va);
                }
            }
        }
        for pm in &resolved.plugin_modules {
            for &va in &pm.init_array {
                if resolved.image.is_executable(va) {
                    seeds.insert(va);
                }
            }
            for &va in &pm.fini_array {
                if resolved.image.is_executable(va) {
                    seeds.insert(va);
                }
            }
            for ex in &pm.exports {
                if resolved.image.is_executable(ex.va) {
                    seeds.insert(ex.va);
                }
            }
        }
        if let Ok(elf) = Elf::parse(&raw) {
            for sym in &elf.syms {
                if sym.st_type() == STT_FUNC
                    && sym.st_value != 0
                    && resolved.image.is_executable(sym.st_value)
                {
                    seeds.insert(sym.st_value);
                }
            }
        }
        // Auto-attach Linux dynamic runtime bridge when linking and not already passed.
        let has_linux_bridge = link_opts.extra_c_files.iter().any(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().contains("chimera_linux_dyn"))
        });
        if !has_linux_bridge && !link_opts.shared_lib {
            let repo_linux_rt = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../runtime/linux/chimera_linux_dyn.c");
            if repo_linux_rt.exists() {
                link_opts.extra_c_files.push(repo_linux_rt);
            }
            if !host_bridge_libs.is_empty() {
                let repo_typed_ffi = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../../runtime/linux/chimera_typed_ffi.c");
                if repo_typed_ffi.exists() {
                    link_opts.extra_c_files.push(repo_typed_ffi);
                }
                if !link_opts.extra_libs.iter().any(|l| l == "dl") {
                    link_opts.extra_libs.push("dl".to_string());
                }
            }
            let has_vulkan_stubs = resolved
                .external_stubs
                .iter()
                .any(|s| s.library.starts_with("libvulkan"));
            if has_vulkan_stubs {
                let repo_vk_bridge = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../../runtime/linux/chimera_vulkan_bridge.c");
                if repo_vk_bridge.exists() {
                    link_opts.extra_c_files.push(repo_vk_bridge);
                }
                if !link_opts.extra_libs.iter().any(|l| l == "dl") {
                    link_opts.extra_libs.push("dl".to_string());
                }
            }
        }
        (
            resolved.image,
            resolved.external_stubs,
            resolved.guest_imports,
            resolved.init_array,
            resolved.initial_fs_base,
            seeds.into_iter().collect::<Vec<_>>(),
            resolved.plugin_modules,
        )
    } else {
        (
            load_binary(&raw).map_err(|e| format!("load error: {e}"))?,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            0u64,
            Vec::new(),
            Vec::new(),
        )
    };

    let mut preflight_key_opt: Option<String> = None;
    let mut preflight_corrupt_recovered = false;
    let is_x86_guest_pre = matches!(
        image.format,
        chimera_lift::BinaryFormat::Elf64X86_64
            | chimera_lift::BinaryFormat::Elf32X86
            | chimera_lift::BinaryFormat::Pe32PlusX86_64
            | chimera_lift::BinaryFormat::Pe32X86
    );
    let can_preflight = matches!(backend, Backend::Cranelift)
        && matches!(lift_mode, LiftMode::Recursive)
        && emit_ir.is_none()
        && emit_obj.is_none()
        && emit_asm.is_none()
        && is_x86_guest_pre
        && (force_streaming || max_blocks > 16_384);
    if can_preflight {
        if let (Some(cdir), Some(out_path), Some(compiler)) = (&cache_dir, &output, &cc) {
            let t_pre = std::time::Instant::now();
            let emit_ckpts = std::env::var("CHIMERA_EMIT_BLOCK_CHECKPOINTS").as_deref() == Ok("1");
            let pre_guest_isa = match image.format {
                chimera_lift::BinaryFormat::Elf64X86_64 => {
                    chimera_codegen::IsaProfile::x86_64_linux().cache_tag()
                }
                chimera_lift::BinaryFormat::Elf32X86 => {
                    chimera_codegen::IsaProfile::i386_linux().cache_tag()
                }
                chimera_lift::BinaryFormat::Pe32PlusX86_64 => {
                    chimera_codegen::IsaProfile::x86_64_pe().cache_tag()
                }
                chimera_lift::BinaryFormat::Pe32X86 => {
                    chimera_codegen::IsaProfile::i386_pe().cache_tag()
                }
                chimera_lift::BinaryFormat::Elf64Aarch64 => {
                    chimera_codegen::IsaProfile::aarch64_linux().cache_tag()
                }
                chimera_lift::BinaryFormat::Elf64Riscv64 => {
                    chimera_codegen::IsaProfile::riscv64_linux().cache_tag()
                }
            };
            let pre_key = cache::compute_preflight_alias_key(&cache::PreflightAliasInputs {
                raw_binary: &raw,
                target: &target,
                guest_isa: &pre_guest_isa,
                android,
                do_opt,
                emit_block_checkpoints: emit_ckpts,
                region_budget,
                lift_mode: "recursive",
                recover_seeds,
                dynamic_elf,
                allow_traps,
                max_blocks,
                extra_seeds: &extra_seeds,
                lib_paths: &lib_paths,
                dll_dirs: &dll_dirs,
                plugin_dsos: &plugin_dsos,
                host_bridge_libs: &host_bridge_libs,
                compiler,
                link_opts: &link_opts,
            });
            if let Some(pkey) = pre_key {
                let abs_out = if out_path.is_absolute() {
                    out_path.clone()
                } else {
                    env::current_dir()
                        .map_err(|e| e.to_string())?
                        .join(out_path)
                };
                match cache::try_install_preflight_alias(
                    cdir,
                    &pkey,
                    &abs_out,
                    native_target,
                    link_opts.shared_lib,
                ) {
                    (cache::ExeCacheLookup::Hit, summary_opt) => {
                        let preflight_ms = t_pre.elapsed().as_millis() as u64;
                        if json_out {
                            let blocks = summary_opt
                                .as_ref()
                                .and_then(|v| v.get("blocks"))
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0);
                            let regions = summary_opt
                                .as_ref()
                                .and_then(|v| v.get("regions"))
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0);
                            let fmt_lbl = match image.format {
                                chimera_lift::BinaryFormat::Elf32X86 => "elf32-i386",
                                chimera_lift::BinaryFormat::Pe32X86 => "pe32-i386",
                                chimera_lift::BinaryFormat::Pe32PlusX86_64 => "pe32+",
                                chimera_lift::BinaryFormat::Elf64Aarch64 => "elf64-aarch64",
                                chimera_lift::BinaryFormat::Elf64Riscv64 => "elf64-riscv64",
                                chimera_lift::BinaryFormat::Elf64X86_64 => "elf64-x86_64",
                            };
                            println!(
                                "{}",
                                json!({
                                    "ok": true,
                                    "streaming": true,
                                    "format": fmt_lbl,
                                    "backend": backend.as_str(),
                                    "target": target,
                                    "destination_arch": native_target.arch_label(),
                                    "target_triple": native_target.cranelift_triple(),
                                    "blocks": blocks,
                                    "regions": regions,
                                    "cache_hit": true,
                                    "exe_cache_hit": true,
                                    "preflight_alias_hit": true,
                                    "exe_corrupt_recovered": false,
                                    "velocity": {
                                        "preflight_ms": preflight_ms,
                                        "discover_ms": 0,
                                        "partition_ms": 0,
                                        "compile_ms": 0,
                                        "link_ms": 0,
                                        "region_cache_hits": 0,
                                        "region_cache_misses": 0,
                                        "corrupt_cache_recoveries": 0,
                                        "exe_cache_hit": true,
                                        "preflight_alias_hit": true,
                                        "exe_corrupt_recovered": false,
                                        "jobs": jobs,
                                        "spilled_object_bytes": 0,
                                        "peak_rss_kib": chimera_codegen::read_peak_rss_kib(),
                                        "cgroup_memory_bytes": chimera_codegen::read_cgroup_memory_bytes(),
                                    },
                                    "dispatch_entries": blocks,
                                })
                            );
                        }
                        return Ok(());
                    }
                    (cache::ExeCacheLookup::CorruptRecovered, _) => {
                        preflight_corrupt_recovered = true;
                        preflight_key_opt = Some(pkey);
                    }
                    (cache::ExeCacheLookup::Miss, _) => {
                        preflight_key_opt = Some(pkey);
                    }
                }
            }
        }
    }

    let mut pic_jump_tables = 0usize;
    let mut recovered_seed_count = 0usize;
    if recover_seeds {
        let rec = discover_cfg_seeds(&image, Some(&raw), 8192);
        pic_jump_tables = rec.pic_jump_tables_found;
        recovered_seed_count = rec.seeds.len();
        extra_seeds.extend(rec.seeds);
    }

    extra_seeds.extend(loaded_seeds);
    let cfg = LiftConfig {
        max_blocks,
        allow_unimplemented_traps: allow_traps,
        linux_runtime: !is_pe,
        dynamic_calls: is_pe32_plus || dynamic_elf || !extra_seeds.is_empty(),
        extra_seeds: extra_seeds.clone(),
        ..Default::default()
    };

    let format_label = match image.format {
        chimera_lift::BinaryFormat::Elf32X86 => "elf32-i386",
        chimera_lift::BinaryFormat::Pe32X86 => "pe32-i386",
        chimera_lift::BinaryFormat::Pe32PlusX86_64 => "pe32+",
        _ if dynamic_elf => "elf64-dynamic",
        _ => "elf64-static",
    };
    let is_x86_guest = image.format.is_x86();
    let guest_isa_profile = match image.format {
        chimera_lift::BinaryFormat::Elf64X86_64 => chimera_codegen::IsaProfile::x86_64_linux(),
        chimera_lift::BinaryFormat::Elf32X86 => chimera_codegen::IsaProfile::i386_linux(),
        chimera_lift::BinaryFormat::Pe32PlusX86_64 => chimera_codegen::IsaProfile::x86_64_pe(),
        chimera_lift::BinaryFormat::Pe32X86 => chimera_codegen::IsaProfile::i386_pe(),
        chimera_lift::BinaryFormat::Elf64Aarch64 => chimera_codegen::IsaProfile::aarch64_linux(),
        chimera_lift::BinaryFormat::Elf64Riscv64 => chimera_codegen::IsaProfile::riscv64_linux(),
    };
    let use_streaming = matches!(backend, Backend::Cranelift)
        && matches!(lift_mode, LiftMode::Recursive)
        && emit_ir.is_none()
        && is_x86_guest
        && (force_streaming || max_blocks > 16_384);

    if use_streaming {
        if emit_asm.is_some() {
            return Err(
                "--emit-asm is only supported with --backend legacy-asm; use --emit-obj for Cranelift"
                    .into(),
            );
        }
        let t_disc = std::time::Instant::now();
        let cfg_index = discover_cfg_index(&image, &cfg).map_err(|e| format!("lift error: {e}"))?;
        let discover_ms = t_disc.elapsed().as_millis() as u64;
        if let Some(cdir) = &cache_dir {
            let _ = fs::create_dir_all(cdir);
            let _ = write_cfg_index_disk(&cdir.join("cfg_index.bin"), &cfg_index);
        }

        let t_part = std::time::Instant::now();
        let nodes: Vec<CfgNodeInfo> = cfg_index
            .blocks
            .iter()
            .map(|b| CfgNodeInfo {
                key: b.key.clone(),
                successors: b.successors.clone(),
                is_call_root: b.is_call_target,
            })
            .collect();
        let plan = partition_cfg_nodes(&cfg_index.entry, &init_array, &nodes, region_budget);
        let partition_ms = t_part.elapsed().as_millis() as u64;
        let all_keys: Vec<chimera_ir::Key> =
            cfg_index.blocks.iter().map(|b| b.key.clone()).collect();
        drop(nodes);

        let mut shell = build_program_shell(&image, &cfg);
        shell.external_stubs = ext_stubs;
        shell.guest_imports = guest_imports;
        shell.init_array = init_array;
        shell.initial_fs_base = initial_fs_base;
        shell.plugin_modules = plugin_modules.clone();

        let proof_reuse_verifier = if proof_reuse_cache.is_some() {
            if let Ok(p) = env::var("CHIMERA_Z3_LEAF_VERIFIER") {
                Some(PathBuf::from(p))
            } else {
                let mut found = None;
                let cwd_cand = PathBuf::from("tools/z3_leaf_equiv.py");
                if cwd_cand.exists() {
                    found = Some(cwd_cand);
                } else if let Ok(exe) = env::current_exe() {
                    for anc in exe.ancestors() {
                        let c = anc.join("tools/z3_leaf_equiv.py");
                        if c.exists() {
                            found = Some(c);
                            break;
                        }
                    }
                }
                found
            }
        } else {
            None
        };
        let cl_cfg = CraneliftConfig {
            android,
            target: native_target,
            opt_level: if do_opt { "speed" } else { "none" },
            region_budget,
            cache_dir: cache_dir.clone(),
            guest_isa: guest_isa_profile.clone(),
            jobs,
            proof_reuse_cache: proof_reuse_cache.clone(),
            proof_reuse_timeout_ms,
            proof_reuse_verifier,
        };
        let artifact =
            compile_streaming_native_object(&shell, &plan, &all_keys, &cl_cfg, |region| {
                lift_region_blocks(&image, &cfg, &cfg_index, &region.block_indices)
                    .map_err(|e| format!("streaming region {} lift error: {e}", region.id))
            })?;
        let mut link_ms = 0u64;
        let mut exe_cache_hit = false;
        let mut exe_corrupt_recovered = false;
        if let Some(obj_path) = &emit_obj {
            fs::write(obj_path, &artifact.object_bytes).map_err(|e| e.to_string())?;
        }
        if let Some(out_path) = &output {
            if let Some(compiler) = &cc {
                let abs_out = if out_path.is_absolute() {
                    out_path.clone()
                } else {
                    env::current_dir()
                        .map_err(|e| e.to_string())?
                        .join(out_path)
                };
                let t_link = std::time::Instant::now();
                let emit_ckpts =
                    std::env::var("CHIMERA_EMIT_BLOCK_CHECKPOINTS").as_deref() == Ok("1");
                let exe_key = cache_dir.as_ref().map(|_| {
                    cache::compute_exe_cache_key(&cache::ExeCacheKeyInputs {
                        raw_binary: &raw,
                        target: &target,
                        guest_isa: &guest_isa_profile.cache_tag(),
                        android,
                        do_opt,
                        emit_block_checkpoints: emit_ckpts,
                        region_budget,
                        lift_mode: match lift_mode {
                            LiftMode::Recursive => "recursive",
                            LiftMode::Superset => "superset",
                        },
                        recover_seeds,
                        dynamic_elf,
                        allow_traps,
                        max_blocks,
                        extra_seeds: &extra_seeds,
                        lib_paths: &lib_paths,
                        dll_dirs: &dll_dirs,
                        plugin_dsos: &plugin_dsos,
                        host_bridge_libs: &host_bridge_libs,
                        compiler,
                        link_opts: &link_opts,
                        artifact: &artifact,
                    })
                });
                let mut linked_from_cache = false;
                if let (Some(cdir), Some(ekey)) = (&cache_dir, &exe_key) {
                    match cache::try_install_cached_exe(
                        cdir,
                        ekey,
                        &abs_out,
                        native_target,
                        link_opts.shared_lib,
                    ) {
                        cache::ExeCacheLookup::Hit => {
                            linked_from_cache = true;
                            exe_cache_hit = true;
                        }
                        cache::ExeCacheLookup::CorruptRecovered => {
                            exe_corrupt_recovered = true;
                        }
                        cache::ExeCacheLookup::Miss => {}
                    }
                }
                if !linked_from_cache {
                    link_native_binary_with_opts(&artifact, &abs_out, compiler, &link_opts)?;
                    if let (Some(cdir), Some(ekey)) = (&cache_dir, &exe_key) {
                        let _ = cache::publish_cached_exe(
                            cdir,
                            ekey,
                            &abs_out,
                            native_target,
                            link_opts.shared_lib,
                        );
                    }
                }
                if let (Some(cdir), Some(ekey), Some(pkey)) =
                    (&cache_dir, &exe_key, &preflight_key_opt)
                {
                    let _ = cache::publish_preflight_alias(
                        cdir,
                        pkey,
                        ekey,
                        &abs_out,
                        json!({
                            "blocks": all_keys.len(),
                            "regions": artifact.region_count,
                        }),
                    );
                }
                link_ms = t_link.elapsed().as_millis() as u64;
            } else {
                fs::write(out_path, &artifact.object_bytes).map_err(|e| e.to_string())?;
            }
        }
        if let Some(sdir) = &artifact.staging_dir {
            let _ = fs::remove_dir_all(sdir);
        }
        let any_exe_corrupt_recovered = exe_corrupt_recovered || preflight_corrupt_recovered;
        if json_out {
            let v = &artifact.telemetry;
            println!(
                "{}",
                json!({
                    "ok": true,
                    "streaming": true,
                    "format": format_label,
                    "backend": backend.as_str(),
                    "target": target,
                    "destination_arch": native_target.arch_label(),
                    "target_triple": native_target.cranelift_triple(),
                    "blocks": all_keys.len(),
                    "regions": artifact.region_count,
                    "cache_hit": (v.cache_misses == 0 && v.cache_hits > 0) || exe_cache_hit,
                    "exe_cache_hit": exe_cache_hit,
                    "preflight_alias_hit": false,
                    "preflight_corrupt_recovered": preflight_corrupt_recovered,
                    "exe_corrupt_recovered": any_exe_corrupt_recovered,
                    "velocity": {
                        "discover_ms": discover_ms,
                        "partition_ms": partition_ms,
                        "compile_ms": v.compile_ms,
                        "link_ms": link_ms,
                        "region_cache_hits": v.cache_hits,
                        "region_cache_misses": v.cache_misses,
                        "corrupt_cache_recoveries": v.corrupt_cache_recoveries + usize::from(any_exe_corrupt_recovered),
                        "exe_cache_hit": exe_cache_hit,
                        "exe_corrupt_recovered": any_exe_corrupt_recovered,
                        "jobs": v.jobs,
                        "spilled_object_bytes": v.spilled_object_bytes,
                        "peak_rss_kib": chimera_codegen::read_peak_rss_kib(),
                        "cgroup_memory_bytes": chimera_codegen::read_cgroup_memory_bytes(),
                        "proof_reuse": {
                            "enabled": proof_reuse_cache.is_some(),
                            "total_regions": artifact.region_count,
                            "eligible_regions": v.proof_eligible_regions,
                            "exact_byte_hits": v.proof_exact_byte_hits,
                            "semantic_proof_hits": v.proof_semantic_hits,
                            "sat_fallbacks": v.proof_sat_fallbacks,
                            "unknown_or_timeout_fallbacks": v.proof_unknown_or_timeout_fallbacks,
                            "ineligible_fallbacks": v.proof_ineligible_fallbacks,
                            "proof_overhead_ms": v.proof_overhead_ms,
                            "reused_obj_bytes": v.proof_reused_obj_bytes,
                            "codegen_avoided_regions": v.proof_codegen_avoided_regions,
                        },
                    },
                    "dispatch_entries": all_keys.len(),
                    "recovered_seeds": recovered_seed_count,
                    "pic_jump_tables": pic_jump_tables,
                    "unimplemented_pcs": cfg_index.unimplemented_pcs.len(),
                })
            );
        }
        return Ok(());
    }

    let (mut lifted_program, dispatch_entries, unimplemented_pcs) = match lift_mode {
        LiftMode::Recursive => {
            let lifted = lift_image(&image, &cfg).map_err(|e| format!("lift error: {e}"))?;
            (
                lifted.program,
                lifted.dispatch_table.len(),
                lifted.unimplemented_pcs,
            )
        }
        LiftMode::Superset => {
            let exec_seg = image
                .segments
                .iter()
                .find(|s| (s.flags & 1) != 0 && !s.data.is_empty())
                .ok_or("no executable segment available for superset lifting")?;
            let sup = lift_superset_region(
                &image,
                &cfg,
                exec_seg.vaddr,
                exec_seg.data.len().min(65_536),
                max_blocks,
            )
            .map_err(|e| format!("superset lift error: {e}"))?;
            let nblocks = sup.program.blocks.len();
            (sup.program, nblocks, Vec::new())
        }
    };
    lifted_program.external_stubs = ext_stubs;
    lifted_program.guest_imports = guest_imports;
    lifted_program.init_array = init_array;
    lifted_program.initial_fs_base = initial_fs_base;
    lifted_program.plugin_modules = plugin_modules;

    let (program, opt_stats) = if do_opt {
        optimize_program(&lifted_program)
    } else {
        (lifted_program, Default::default())
    };

    if let Some(ir_path) = &emit_ir {
        let ir_json = program.to_json().map_err(|e| e.to_string())?;
        fs::write(ir_path, ir_json).map_err(|e| e.to_string())?;
    }

    let mut region_count = 1usize;
    let mut velocity_telemetry = chimera_codegen::VelocityTelemetry::default();
    match backend {
        Backend::Cranelift => {
            if emit_asm.is_some() {
                return Err(
                    "--emit-asm is only supported with --backend legacy-asm; use --emit-obj for Cranelift"
                        .into(),
                );
            }
            let cl_cfg = CraneliftConfig {
                android,
                target: native_target,
                opt_level: if do_opt { "speed" } else { "none" },
                region_budget,
                cache_dir: cache_dir.clone(),
                guest_isa: guest_isa_profile.clone(),
                jobs,
                ..Default::default()
            };
            let lift_mode_str = match lift_mode {
                LiftMode::Recursive => "recursive",
                LiftMode::Superset => "superset",
            };
            let artifact = if let Some(cdir) = &cache_dir {
                let cache_key = cache::compute_cache_key(&cache::CacheKeyInputs {
                    raw_binary: &raw,
                    program: &program,
                    target: &target,
                    guest_isa: match image.format {
                        chimera_lift::BinaryFormat::Elf64X86_64 => "x86_64",
                        chimera_lift::BinaryFormat::Elf32X86 => "i386",
                        chimera_lift::BinaryFormat::Elf64Aarch64 => "aarch64",
                        chimera_lift::BinaryFormat::Elf64Riscv64 => "riscv64",
                        chimera_lift::BinaryFormat::Pe32PlusX86_64 => "x86_64-pe",
                        chimera_lift::BinaryFormat::Pe32X86 => "i386-pe",
                    },
                    do_opt,
                    region_budget,
                    lift_mode: lift_mode_str,
                    recover_seeds,
                    dynamic_elf,
                    allow_traps,
                    max_blocks,
                    extra_seeds: &extra_seeds,
                    lib_paths: &lib_paths,
                    dll_dirs: &dll_dirs,
                });
                if let Some(art) = cache::read_verified_cache(cdir, &cache_key) {
                    cache_hit = true;
                    art
                } else {
                    let art = compile_native_object(&program, &cl_cfg)?;
                    cache::write_verified_cache(cdir, &cache_key, &art);
                    art
                }
            } else {
                compile_native_object(&program, &cl_cfg)?
            };
            region_count = artifact.region_count;
            velocity_telemetry = artifact.telemetry.clone();
            if let Some(obj_path) = &emit_obj {
                fs::write(obj_path, &artifact.object_bytes).map_err(|e| e.to_string())?;
            }
            if let Some(out_path) = &output {
                if let Some(compiler) = &cc {
                    let abs_out = if out_path.is_absolute() {
                        out_path.clone()
                    } else {
                        env::current_dir()
                            .map_err(|e| e.to_string())?
                            .join(out_path)
                    };
                    link_native_binary_with_opts(&artifact, &abs_out, compiler, &link_opts)?;
                } else {
                    fs::write(out_path, &artifact.object_bytes).map_err(|e| e.to_string())?;
                }
            }
            if let Some(sdir) = &artifact.staging_dir {
                let _ = fs::remove_dir_all(sdir);
            }
        }
        Backend::LegacyAsm => {
            if !matches!(
                native_target,
                NativeTarget::Aarch64Linux | NativeTarget::Aarch64Android
            ) {
                return Err(format!(
                    "legacy-asm backend only supports AArch64 targets, not {target}; use --backend cranelift"
                ));
            }
            if emit_obj.is_some() {
                return Err("--emit-obj is only supported with --backend cranelift".into());
            }
            let asm = emit_aarch64(&program, android)?;
            if let Some(asm_path) = &emit_asm {
                fs::write(asm_path, &asm).map_err(|e| e.to_string())?;
            }

            if let Some(out_path) = &output {
                if let Some(compiler) = &cc {
                    let abs_out = if out_path.is_absolute() {
                        out_path.clone()
                    } else {
                        env::current_dir()
                            .map_err(|e| e.to_string())?
                            .join(out_path)
                    };
                    let asm_tmp = abs_out.with_extension("chimera.S");
                    let obj_tmp = abs_out.with_extension("chimera.o");
                    fs::write(&asm_tmp, &asm).map_err(|e| e.to_string())?;

                    let zig = PathBuf::from(compiler)
                        .file_name()
                        .is_some_and(|n| n == "zig");
                    let mut c = Command::new(compiler);
                    if zig {
                        c.args(["cc", "-target", "aarch64-linux-musl"]);
                    }
                    let st = c
                        .args(["-c", "-x", "assembler", "-o"])
                        .arg(&obj_tmp)
                        .arg(&asm_tmp)
                        .output()
                        .map_err(|e| e.to_string())?;
                    if !st.status.success() {
                        return Err(format!(
                            "assemble failed: {}",
                            String::from_utf8_lossy(&st.stderr)
                        ));
                    }

                    let mut l = Command::new(compiler);
                    if zig {
                        l.args([
                            "cc",
                            "-target",
                            "aarch64-linux-musl",
                            "-nostdlib",
                            "-static",
                            "-Wl,-e,_start",
                        ]);
                    } else if android {
                        l.args(["-pie", "-Wl,-z,noexecstack"]);
                    } else {
                        l.args(["-nostdlib", "-static", "-Wl,-e,_start"]);
                    }
                    let st2 = l
                        .args(["-Wl,--build-id=none", "-o"])
                        .arg(&abs_out)
                        .arg(&obj_tmp)
                        .output()
                        .map_err(|e| e.to_string())?;
                    let _ = fs::remove_file(&asm_tmp);
                    let _ = fs::remove_file(&obj_tmp);
                    if !st2.status.success() {
                        return Err(format!(
                            "link failed: {}",
                            String::from_utf8_lossy(&st2.stderr)
                        ));
                    }
                } else {
                    fs::write(out_path, &asm).map_err(|e| e.to_string())?;
                }
            }
        }
    }

    if json_out {
        println!(
            "{}",
            json!({
                "ok": true,
                "format": format_label,
                "backend": backend.as_str(),
                "target": target,
                "destination_arch": native_target.arch_label(),
                "target_triple": native_target.cranelift_triple(),
                "blocks": program.blocks.len(),
                "regions": region_count,
                "cache_hit": cache_hit,
                "velocity": {
                    "partition_ms": velocity_telemetry.partition_ms,
                    "compile_ms": velocity_telemetry.compile_ms,
                    "region_cache_hits": velocity_telemetry.cache_hits,
                    "region_cache_misses": velocity_telemetry.cache_misses,
                    "spilled_object_bytes": velocity_telemetry.spilled_object_bytes,
                    "peak_rss_kib": velocity_telemetry.peak_rss_kib,
                    "cgroup_memory_bytes": velocity_telemetry.cgroup_memory_bytes,
                },
                "dispatch_entries": dispatch_entries,
                "recovered_seeds": recovered_seed_count,
                "pic_jump_tables": pic_jump_tables,
                "unimplemented_pcs": unimplemented_pcs,
                "opt": {
                    "enabled": do_opt,
                    "constants_folded": opt_stats.constants_folded,
                    "dead_flags_removed": opt_stats.dead_flags_removed,
                    "dead_effects_removed": opt_stats.dead_effects_removed,
                    "unreachable_blocks_removed": opt_stats.unreachable_blocks_removed
                }
            })
        );
    }
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("chimera-compile: {err}");
        std::process::exit(1);
    }
}
