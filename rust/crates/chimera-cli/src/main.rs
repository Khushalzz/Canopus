#![forbid(unsafe_code)]
//! Unified pure-Rust Chimera compiler CLI (`chimera-compile`).
//!
//! Pipeline: ELF64 / PE32+ bytes -> `chimera-lift` -> `chimera-opt` -> `chimera-codegen`
//! (Cranelift AOT AArch64 default, or `--backend legacy-asm` explicit reference) -> ELF64 / Android PIE.

use chimera_codegen::{compile_aarch64_object, emit_aarch64, link_aarch64_binary, CraneliftConfig};
use chimera_lift::{lift_image, load_binary, LiftConfig};
use chimera_opt::optimize_program;
use serde_json::json;
use std::{env, fs, path::PathBuf, process::Command};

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
    let image = load_binary(&raw).map_err(|e| format!("load error: {e}"))?;
    let cfg = LiftConfig {
        allow_unimplemented_traps: allow_traps,
        ..Default::default()
    };
    let lifted = lift_image(&image, &cfg).map_err(|e| format!("lift error: {e}"))?;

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
                    link_aarch64_binary(&artifact, &abs_out, compiler, android)?;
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
