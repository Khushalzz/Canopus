#![forbid(unsafe_code)]
//! Unified pure-Rust Canopus/Chimera compiler CLI (`chimera-compile`).
//!
//! Pipeline: ELF64 (static/dynamic) or Windows PE32+ -> `chimera-lift` (recursive or
//! conservative superset + multi-source CFG recovery) -> `chimera-opt` -> `chimera-codegen`
//! (scalable Tarjan-SCC region-based Cranelift AOT AArch64 default, or `--backend legacy-asm`)
//! -> native AArch64 ELF64 / Android PIE / shared object.

use chimera_codegen::{
    compile_aarch64_object, emit_aarch64, link_aarch64_binary_with_opts, CraneliftConfig,
    LinkOptions,
};
use chimera_lift::{
    discover_cfg_seeds, lift_image, lift_superset_region, load_binary, load_pe32_plus_from_path,
    resolve_dyn_closure, DynLoadConfig, LiftConfig, PeLoadOptions,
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

fn fnv1a_64_update(mut h: u64, data: &[u8]) -> u64 {
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[allow(clippy::too_many_arguments)]
fn compute_obj_cache_key(
    raw: &[u8],
    target: &str,
    do_opt: bool,
    region_budget: usize,
    lift_mode: &str,
    recover_seeds: bool,
    dynamic_elf: bool,
    allow_traps: bool,
) -> String {
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x84222325cbf29ce4;
    let meta = format!(
        "canopus-v3-cache-v1|ver={}|target={}|opt={}|rb={}|lm={}|rs={}|dyn={}|traps={}|len={}",
        env!("CARGO_PKG_VERSION"),
        target,
        do_opt,
        region_budget,
        lift_mode,
        recover_seeds,
        dynamic_elf,
        allow_traps,
        raw.len()
    );
    h1 = fnv1a_64_update(h1, meta.as_bytes());
    h1 = fnv1a_64_update(h1, raw);
    h2 = fnv1a_64_update(h2, raw);
    h2 = fnv1a_64_update(h2, meta.as_bytes());
    format!("{h1:016x}{h2:016x}")
}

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
    let mut cache_hit = false;
    let mut emit_asm: Option<PathBuf> = None;
    let mut allow_traps = false;
    let mut json_out = false;
    let mut dynamic_elf = false;
    let mut recover_seeds = false;
    let mut lift_mode = LiftMode::Recursive;
    let mut region_budget: usize = 256;
    let mut max_blocks: usize = 131_072;
    let mut lib_paths: Vec<PathBuf> = Vec::new();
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
            "--json" => json_out = true,
            other => return Err(format!("unknown option: {other}")),
        }
    }

    let android = match target.as_str() {
        "aarch64-linux-musl" => false,
        "aarch64-linux-android" => true,
        _ => return Err(format!("unsupported target: {target}")),
    };

    let raw = fs::read(&input).map_err(|e| format!("failed to read {}: {e}", input.display()))?;
    let is_pe = raw.len() >= 2 && raw[0] == b'M' && raw[1] == b'Z';
    let format_label = if is_pe {
        "pe32+"
    } else if dynamic_elf {
        "elf64-dynamic"
    } else {
        "elf64-static"
    };

    let (image, ext_stubs, guest_imports, init_array, loaded_seeds) = if is_pe {
        let mut pe_opts = PeLoadOptions::default();
        if let Some(parent) = input.parent() {
            pe_opts.dll_search_dirs.push(parent.to_path_buf());
        }
        pe_opts.dll_search_dirs.extend(dll_dirs);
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
        }
        (
            pe.image,
            pe.external_stubs,
            Vec::new(),
            pe.init_array,
            seeds.into_iter().collect::<Vec<_>>(),
        )
    } else if dynamic_elf {
        let mut dcfg = DynLoadConfig::default();
        dcfg.search_paths.extend(lib_paths);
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
        }
        (
            resolved.image,
            resolved.external_stubs,
            resolved.guest_imports,
            resolved.init_array,
            seeds.into_iter().collect::<Vec<_>>(),
        )
    } else {
        (
            load_binary(&raw).map_err(|e| format!("load error: {e}"))?,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
    };

    let mut pic_jump_tables = 0usize;
    let mut recovered_seed_count = 0usize;
    if recover_seeds && !is_pe {
        let rec = discover_cfg_seeds(&image, Some(&raw), 4096);
        pic_jump_tables = rec.pic_jump_tables_found;
        recovered_seed_count = rec.seeds.len();
        extra_seeds.extend(rec.seeds);
    }

    extra_seeds.extend(loaded_seeds);
    let cfg = LiftConfig {
        max_blocks,
        allow_unimplemented_traps: allow_traps,
        linux_runtime: !is_pe,
        dynamic_calls: is_pe || dynamic_elf || !extra_seeds.is_empty(),
        extra_seeds,
        ..Default::default()
    };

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
                opt_level: if do_opt { "speed" } else { "none" },
                region_budget,
            };
            let lift_mode_str = match lift_mode {
                LiftMode::Recursive => "recursive",
                LiftMode::Superset => "superset",
            };
            let cache_key = compute_obj_cache_key(
                &raw,
                &target,
                do_opt,
                region_budget,
                lift_mode_str,
                recover_seeds,
                dynamic_elf,
                allow_traps,
            );
            let cached_obj_path = cache_dir.as_ref().map(|d| d.join(format!("{cache_key}.o")));
            let cached_rt_path = cache_dir
                .as_ref()
                .map(|d| d.join(format!("{cache_key}.rt.c")));
            let artifact = if let (Some(cp), Some(rp)) = (&cached_obj_path, &cached_rt_path) {
                if cp.exists() && rp.exists() {
                    cache_hit = true;
                    chimera_codegen::CraneliftArtifact {
                        object_bytes: fs::read(cp)
                            .map_err(|e| format!("cache read {}: {e}", cp.display()))?,
                        runtime_c: fs::read_to_string(rp)
                            .map_err(|e| format!("cache read {}: {e}", rp.display()))?,
                        target_triple: target.clone(),
                        block_count: program.blocks.len(),
                        region_count: 1,
                        region_hashes: Vec::new(),
                    }
                } else {
                    let art = compile_aarch64_object(&program, &cl_cfg)?;
                    if let Some(parent) = cp.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let tmp_o = cp.with_extension("o.tmp");
                    let tmp_r = rp.with_extension("c.tmp");
                    if fs::write(&tmp_o, &art.object_bytes).is_ok()
                        && fs::write(&tmp_r, &art.runtime_c).is_ok()
                    {
                        let _ = fs::rename(&tmp_o, cp);
                        let _ = fs::rename(&tmp_r, rp);
                    }
                    art
                }
            } else {
                compile_aarch64_object(&program, &cl_cfg)?
            };
            region_count = artifact.region_count;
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
                    link_aarch64_binary_with_opts(
                        &artifact, &abs_out, compiler, android, &link_opts,
                    )?;
                } else {
                    fs::write(out_path, &artifact.object_bytes).map_err(|e| e.to_string())?;
                }
            }
        }
        Backend::LegacyAsm => {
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
                "blocks": program.blocks.len(),
                "regions": region_count,
            "cache_hit": cache_hit,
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
