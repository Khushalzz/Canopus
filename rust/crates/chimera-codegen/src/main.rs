//! Standalone native backend CLI (`chimera-native`). Input is shared IR JSON, not application source.
//!
//! Active default backend is `cranelift` (native AArch64 ELF `.o` via Cranelift AOT).
//! Pass `--backend legacy-asm` to explicitly opt into the preserved handwritten assembly emitter
//! (never used as a silent fallback).
use chimera_codegen::{
    compile_native_object, emit_aarch64, link_native_binary_with_opts, CraneliftConfig,
    LinkOptions, NativeTarget,
};
use chimera_ir::Program;
use chimera_opt::optimize_program;
use std::{env, fs, path::PathBuf, process::Command};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Backend {
    Cranelift,
    LegacyAsm,
}

fn verify_linked_elf(output: &PathBuf, target: NativeTarget) -> Result<(), String> {
    let data = fs::read(output).map_err(|e| e.to_string())?;
    if data.len() < 64 || &data[..7] != b"\x7fELF\x02\x01\x01" {
        return Err("linker did not emit little-endian ELF64".into());
    }
    let machine = u16::from_le_bytes([data[18], data[19]]);
    if machine != target.elf_machine() {
        return Err(format!(
            "linker emitted ELF machine {machine}, expected {} ({})",
            target.elf_machine(),
            target.arch_label()
        ));
    }
    if target.is_android() {
        let phoff = u64::from_le_bytes(data[32..40].try_into().unwrap()) as usize;
        let size = u16::from_le_bytes(data[54..56].try_into().unwrap()) as usize;
        let count = u16::from_le_bytes(data[56..58].try_into().unwrap()) as usize;
        let mut interpreter = false;
        for i in 0..count {
            let off = phoff
                .checked_add(i.checked_mul(size).ok_or("ELF overflow")?)
                .ok_or("ELF overflow")?;
            let ph = data
                .get(off..off + size)
                .ok_or("invalid ELF program headers")?;
            if ph.len() < 56 {
                return Err("invalid ELF64 program header".into());
            }
            if u32::from_le_bytes(ph[..4].try_into().unwrap()) == 3 {
                let start = u64::from_le_bytes(ph[8..16].try_into().unwrap()) as usize;
                let len = u64::from_le_bytes(ph[32..40].try_into().unwrap()) as usize;
                interpreter = data.get(start..start.checked_add(len).ok_or("ELF overflow")?)
                    == Some(b"/system/bin/linker64\0".as_slice());
            }
        }
        if !interpreter || u16::from_le_bytes([data[16], data[17]]) != 3 {
            return Err("Android output must be PIE with /system/bin/linker64".into());
        }
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let input = PathBuf::from(args.next().ok_or(
        "usage: chimera-native INPUT.ir.json --output OUTPUT --target aarch64-linux-musl|aarch64-linux-android|riscv64-linux-gnu|riscv64-linux-musl [--backend cranelift|legacy-asm] [--cc COMPILER] [--emit-obj] [--emit-asm] [--no-opt]",
    )?);
    let mut output = None;
    let mut target = "aarch64-linux-musl".to_string();
    let mut cc = None;
    let mut backend = Backend::Cranelift;
    let mut emit_obj_only = false;
    let mut assembly_only = false;
    let mut enable_opt = true;
    let mut allow_dirs: Vec<String> = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--output" => output = Some(PathBuf::from(args.next().ok_or("missing output")?)),
            "--target" => target = args.next().ok_or("missing target")?,
            "--cc" => cc = Some(args.next().ok_or("missing compiler")?),
            "--backend" => {
                backend = match args.next().ok_or("missing backend")?.as_str() {
                    "cranelift" => Backend::Cranelift,
                    "legacy-asm" => Backend::LegacyAsm,
                    other => {
                        return Err(format!(
                            "unsupported backend {other} (expected cranelift or legacy-asm)"
                        ))
                    }
                };
            }
            "--emit-obj" => emit_obj_only = true,
            "--emit-asm" => assembly_only = true,
            "--no-opt" => enable_opt = false,
            "--allow-dir" => allow_dirs.push(args.next().ok_or("missing --allow-dir")?),
            _ => return Err(format!("unknown option {arg}")),
        }
    }
    let output = output.ok_or("--output required")?;
    if output.exists() {
        return Err("output exists; refusing overwrite".into());
    }
    let native_target = NativeTarget::parse(&target)?;
    let android = native_target.is_android();
    let mut raw_p = Program::from_json(&fs::read_to_string(&input).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    if !allow_dirs.is_empty() {
        raw_p.permitted_dirs.extend(allow_dirs);
    }
    let (p, opt_stats) = if enable_opt {
        optimize_program(&raw_p)
    } else {
        (raw_p, chimera_opt::OptStats::default())
    };

    match backend {
        Backend::Cranelift => {
            if assembly_only {
                return Err(
                    "--emit-asm is only supported with --backend legacy-asm; use --emit-obj for Cranelift AArch64 object output"
                        .into(),
                );
            }
            let cfg = CraneliftConfig {
                android,
                target: native_target,
                opt_level: if enable_opt { "speed" } else { "none" },
                ..Default::default()
            };
            let artifact = compile_native_object(&p, &cfg)?;
            if emit_obj_only {
                fs::write(&output, &artifact.object_bytes).map_err(|e| e.to_string())?;
                println!(
                    "compiled {} IR blocks to {} ELF object {} ({target}; Cranelift AOT)",
                    artifact.block_count,
                    native_target.arch_label(),
                    output.display()
                );
                return Ok(());
            }
            let compiler = cc.ok_or(
                "--cc required (Zig/Clang for Linux; official Android NDK clang driver for Android)",
            )?;
            let driver = PathBuf::from(&compiler);
            let zig = driver.file_name().is_some_and(|n| n == "zig");
            if android && (zig || !compiler.contains("aarch64-linux-android")) {
                return Err("Android requires the official NDK aarch64-linux-android<API>-clang driver; Linux output is not an Android substitute".into());
            }
            link_native_binary_with_opts(&artifact, &output, &compiler, &LinkOptions::default())?;
            verify_linked_elf(&output, native_target)?;
            println!(
                "compiled {} IR blocks (opt: folded={}, dead_flags={}, dead_eff={}, pruned_blocks={}) to {} ({target}); Cranelift AOT {} backend",
                p.blocks.len(),
                opt_stats.constants_folded,
                opt_stats.dead_flags_removed,
                opt_stats.dead_effects_removed,
                opt_stats.unreachable_blocks_removed,
                output.display(),
                native_target.arch_label()
            );
            Ok(())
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
            if emit_obj_only {
                return Err("--emit-obj is only supported with --backend cranelift".into());
            }
            let asm = emit_aarch64(&p, android)?;
            if assembly_only {
                fs::write(&output, asm).map_err(|e| e.to_string())?;
                return Ok(());
            }
            let compiler = cc.ok_or(
                "--cc required (Zig/Clang for Linux; official Android NDK clang driver for Android)",
            )?;
            let driver = PathBuf::from(&compiler);
            let zig = driver.file_name().is_some_and(|n| n == "zig");
            if android && (zig || !compiler.contains("aarch64-linux-android")) {
                return Err("Android requires the official NDK aarch64-linux-android<API>-clang driver; Linux output is not an Android substitute".into());
            }
            let source = output.with_extension("chimera.S");
            if source.exists() {
                return Err("assembly output exists; refusing overwrite".into());
            }
            fs::write(&source, asm).map_err(|e| e.to_string())?;
            let object = output.with_extension("chimera.o");
            if object.exists() {
                return Err("object output exists; refusing overwrite".into());
            }
            let mut compile = Command::new(&compiler);
            if zig {
                compile.args(["cc", "-target", "aarch64-linux-musl"]);
            } else if !android {
                compile.arg("--target=aarch64-linux-gnu");
            }
            let result = compile
                .args(["-c", "-x", "assembler", "-o"])
                .arg(&object)
                .arg(&source)
                .output()
                .map_err(|e| e.to_string())?;
            if !result.status.success() {
                return Err(format!(
                    "ARM64 assembly failed: {}",
                    String::from_utf8_lossy(&result.stderr)
                ));
            }
            let mut link = Command::new(&compiler);
            if zig {
                link.args(["cc", "-target", "aarch64-linux-musl"]);
            } else if !android {
                link.args(["--target=aarch64-linux-gnu", "-fuse-ld=lld"]);
            }
            if android {
                link.args(["-pie", "-Wl,-z,noexecstack"]);
            } else {
                link.args(["-nostdlib", "-static", "-Wl,-e,_start"]);
            }
            let result = link
                .args(["-Wl,--build-id=none", "-o"])
                .arg(&output)
                .arg(&object)
                .output()
                .map_err(|e| e.to_string())?;
            if !result.status.success() {
                return Err(format!(
                    "native link failed: {}",
                    String::from_utf8_lossy(&result.stderr)
                ));
            }
            verify_linked_elf(&output, native_target)?;
            println!(
                "compiled {} IR blocks (opt: folded={}, dead_flags={}, dead_eff={}, pruned_blocks={}) to {} ({target}); legacy-asm reference backend",
                p.blocks.len(),
                opt_stats.constants_folded,
                opt_stats.dead_flags_removed,
                opt_stats.dead_effects_removed,
                opt_stats.unreachable_blocks_removed,
                output.display()
            );
            Ok(())
        }
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("chimera-native: {e}");
        std::process::exit(1);
    }
}
