#![forbid(unsafe_code)]
//! Unified pure-Rust Chimera compiler CLI (`chimera-compile`).
//!
//! Pipeline: ELF64 / PE32+ bytes -> `chimera-lift` -> `chimera-opt` -> `chimera-codegen`
//! (Cranelift AOT AArch64 default, or `--backend legacy-asm` explicit reference) -> ELF64 / Android PIE.

use chimera_codegen::{
    compile_aarch64_object, emit_aarch64, link_aarch64_binary_with_opts, CraneliftConfig,
    LinkOptions,
};
use chimera_lift::{lift_image, load_binary, resolve_dyn_closure, DynLoadConfig, LiftConfig};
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

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let input = PathBuf::from(args.next().ok_or(
        "usage: chimera-compile INPUT --target aarch64-linux-musl|aarch64-linux-android --output OUT [--backend cranelift|legacy-asm] [--cc COMPILER] [--opt] [--emit-ir PATH] [--emit-obj PATH] [--emit-asm PATH] [--allow-unimplemented-traps] [--json]",
    )?);
    let mut target = "aarch64-linux-musl".to_string();
    let mut output: Option<PathBuf> = None;
    let mut cc: Option<String> = None;
    let mut backend = Backend::Cranelift;
    let mut do_opt = false;
    let mut emit_ir: Option<PathBuf> = None;
    let mut emit_obj: Option<PathBuf> = None;
    let mut emit_asm: Option<PathBuf> = None;
    let mut allow_traps = false;
    let mut json_out = false;
    let mut dynamic_elf = false;
    let mut lib_paths: Vec<PathBuf> = Vec::new();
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
            "--lib-path" => lib_paths.push(PathBuf::from(
                args.next().ok_or("missing --lib-path value")?,
            )),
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
    let (image, ext_stubs, guest_imports, init_array, dyn_seeds) = if dynamic_elf {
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
    extra_seeds.extend(dyn_seeds);
    let cfg = LiftConfig {
        allow_unimplemented_traps: allow_traps,
        dynamic_calls: dynamic_elf || !extra_seeds.is_empty(),
        extra_seeds,
        ..Default::default()
    };
    let mut lifted = lift_image(&image, &cfg).map_err(|e| format!("lift error: {e}"))?;
    lifted.program.external_stubs = ext_stubs;
    lifted.program.guest_imports = guest_imports;
    lifted.program.init_array = init_array;

    let (program, opt_stats) = if do_opt {
        optimize_program(&lifted.program)
    } else {
        (lifted.program.clone(), Default::default())
    };

    if let Some(ir_path) = &emit_ir {
        let ir_json = program.to_json().map_err(|e| e.to_string())?;
        fs::write(ir_path, ir_json).map_err(|e| e.to_string())?;
    }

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
                ..Default::default()
            };
            let artifact = compile_aarch64_object(&program, &cl_cfg)?;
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
                "backend": backend.as_str(),
                "target": target,
                "blocks": program.blocks.len(),
                "dispatch_entries": lifted.dispatch_table.len(),
                "unimplemented_pcs": lifted.unimplemented_pcs,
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
