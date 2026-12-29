#![forbid(unsafe_code)]
//! Unified Canopus V3 CLI (`canopus compile` / `canopus run`).
//!
//! Preserves full backwards compatibility with `chimera-compile` while offering
//! an ergonomic top-level UX:
//!   - `canopus compile <binary> [--target <platform>] [--output <out>] [flags...]`
//!   - `canopus run <binary> [--target <platform>] [-- <guest-args>...]`
//!   - `canopus version`

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

fn find_sibling_bin(name: &str) -> PathBuf {
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let cand = dir.join(name);
            if cand.exists() {
                return cand;
            }
        }
    }
    PathBuf::from(name)
}

fn is_dynamic_elf(path: &Path) -> bool {
    if let Ok(raw) = std::fs::read(path) {
        if raw.len() >= 20 && &raw[0..4] == b"\x7fELF" {
            // Check for PT_DYNAMIC (p_type == 2) in ELF64 program headers
            if let Ok(elf) = goblin::elf::Elf::parse(&raw) {
                return elf
                    .program_headers
                    .iter()
                    .any(|ph| ph.p_type == goblin::elf::program_header::PT_DYNAMIC);
            }
        }
    }
    false
}

fn default_cc() -> Option<String> {
    if let Ok(cc) = env::var("CANOPUS_CC").or_else(|_| env::var("CHIMERA_CC")) {
        return Some(cc);
    }
    let zig_py = Path::new("/usr/local/lib/python3.11/dist-packages/ziglang/zig");
    if zig_py.exists() {
        return Some(zig_py.display().to_string());
    }
    None
}

fn usage() -> &'static str {
    "Canopus V3 Native AOT Binary Translator (v2.5.0-v3-experimental)\n\
     \n\
     Usage:\n\
       canopus compile <binary> [--target aarch64-linux-musl|aarch64-linux-android] [--output OUT] [chimera-compile flags...]\n\
       canopus run <binary> [--target aarch64-linux-musl] [-- <guest-args>...]\n\
       canopus version\n"
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        eprint!("{}", usage());
        return ExitCode::from(if args.is_empty() { 2 } else { 0 });
    }

    match args[0].as_str() {
        "version" | "--version" | "-V" => {
            println!("canopus 2.5.0 (V3 Operation Transcendence experimental)");
            ExitCode::SUCCESS
        }
        "compile" => {
            if args.len() < 2 {
                eprintln!("canopus compile: missing <binary>\n{}", usage());
                return ExitCode::from(2);
            }
            let input = PathBuf::from(&args[1]);
            let mut forwarded: Vec<String> = Vec::new();
            forwarded.push(args[1].clone());
            let rest = &args[2..];
            let has_dynamic = rest.iter().any(|a| a == "--dynamic");
            let has_recover = rest.iter().any(|a| a == "--recover-seeds");
            let has_cc = rest.iter().any(|a| a == "--cc");
            if is_dynamic_elf(&input) && !has_dynamic {
                forwarded.push("--dynamic".into());
            }
            if !has_recover {
                forwarded.push("--recover-seeds".into());
            }
            if !has_cc {
                if let Some(cc) = default_cc() {
                    forwarded.push("--cc".into());
                    forwarded.push(cc);
                }
            }
            forwarded.extend(rest.iter().cloned());

            let compiler = find_sibling_bin("chimera-compile");
            match Command::new(&compiler).args(&forwarded).status() {
                Ok(st) => ExitCode::from(st.code().unwrap_or(1) as u8),
                Err(e) => {
                    eprintln!(
                        "canopus compile: failed to invoke {}: {e}",
                        compiler.display()
                    );
                    ExitCode::from(1)
                }
            }
        }
        "run" => {
            if args.len() < 2 {
                eprintln!("canopus run: missing <binary>\n{}", usage());
                return ExitCode::from(2);
            }
            let input = PathBuf::from(&args[1]);
            let mut compile_flags: Vec<String> = Vec::new();
            let mut guest_args: Vec<String> = Vec::new();
            let mut in_guest = false;
            for a in &args[2..] {
                if !in_guest && a == "--" {
                    in_guest = true;
                } else if in_guest {
                    guest_args.push(a.clone());
                } else {
                    compile_flags.push(a.clone());
                }
            }

            let out_bin = env::temp_dir().join(format!(
                "canopus_run_{}_{}",
                std::process::id(),
                input
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("guest")
            ));

            let mut forwarded: Vec<String> = vec![args[1].clone()];
            if is_dynamic_elf(&input) && !compile_flags.iter().any(|a| a == "--dynamic") {
                forwarded.push("--dynamic".into());
            }
            if !compile_flags.iter().any(|a| a == "--recover-seeds") {
                forwarded.push("--recover-seeds".into());
            }
            if !compile_flags.iter().any(|a| a == "--opt") {
                forwarded.push("--opt".into());
            }
            if !compile_flags.iter().any(|a| a == "--cc") {
                if let Some(cc) = default_cc() {
                    forwarded.push("--cc".into());
                    forwarded.push(cc);
                }
            }
            forwarded.extend(compile_flags);
            forwarded.push("-o".into());
            forwarded.push(out_bin.display().to_string());

            let compiler = find_sibling_bin("chimera-compile");
            let comp_status = match Command::new(&compiler).args(&forwarded).status() {
                Ok(st) => st,
                Err(e) => {
                    eprintln!("canopus run: failed to invoke {}: {e}", compiler.display());
                    return ExitCode::from(1);
                }
            };
            if !comp_status.success() {
                return ExitCode::from(comp_status.code().unwrap_or(1) as u8);
            }

            // On AArch64 hosts execute natively; on non-AArch64 hosts use qemu-aarch64 if available.
            let run_res = if cfg!(target_arch = "aarch64") {
                Command::new(&out_bin).args(&guest_args).status()
            } else {
                Command::new("qemu-aarch64")
                    .arg(&out_bin)
                    .args(&guest_args)
                    .status()
            };
            let _ = std::fs::remove_file(&out_bin);
            match run_res {
                Ok(st) => ExitCode::from(st.code().unwrap_or(1) as u8),
                Err(e) => {
                    eprintln!("canopus run: failed to execute translated binary: {e}");
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!("canopus: unknown subcommand `{other}`\n{}", usage());
            ExitCode::from(2)
        }
    }
}
