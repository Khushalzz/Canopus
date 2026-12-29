#![forbid(unsafe_code)]
//! Unified Canopus V4 CLI (`canopus compile` / `canopus run` / `canopus explain`).
//!
//! Generation IV: Operation Horizon. One shared compiler pipeline
//! (guest machine code -> arch-specific lifter -> shared Canopus IR -> shared
//! optimization -> Cranelift AOT -> native destination code) for three
//! inter-translating Linux architectures: x86-64, AArch64 and RV64GC.
//!
//!   - `canopus compile <binary> --target riscv64-linux-gnu --output OUT [flags...]`
//!   - `canopus run <binary> [--target <platform>] [-- <guest-args>...]`
//!   - `canopus explain <binary> [--target <platform>] [--json]`
//!   - `canopus version`
//!
//! `compile` never invokes an emulator: it only runs the AOT compiler. `run`
//! executes the translated binary natively when the host matches the target,
//! otherwise under the matching `qemu-<arch>` user-mode harness explicitly
//! (reported on stderr) and fails closed when that harness is absent.

use serde_json::{json, Value};
use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const VERSION: &str = "4.0.0";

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

/// Result of inspecting a guest binary header.
#[derive(Debug, Clone)]
struct GuestInfo {
    arch: &'static str,
    format: &'static str,
    bits: u32,
    machine: Option<u16>,
}

fn detect_guest(path: &Path) -> Result<GuestInfo, String> {
    let raw = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if raw.len() >= 2 && raw[0] == b'M' && raw[1] == b'Z' {
        return Ok(GuestInfo {
            arch: "x86_64",
            format: "pe32+",
            bits: 64,
            machine: Some(0x8664),
        });
    }
    if raw.len() < 64 || &raw[0..4] != b"\x7fELF" {
        return Err(format!(
            "{}: unrecognized guest binary (expected ELF64 or PE32+); refusing to guess",
            path.display()
        ));
    }
    let class = raw[4];
    let machine = u16::from_le_bytes([raw[18], raw[19]]);
    if class != 2 {
        return Err(format!(
            "{}: unsupported ELF class {class} (only ELF64 guests are supported)",
            path.display()
        ));
    }
    let arch = match machine {
        62 => "x86_64",
        183 => "aarch64",
        243 => "riscv64",
        other => {
            return Err(format!(
                "{}: unsupported guest ELF machine {other} (supported guests: x86_64=62, aarch64=183, riscv64=243)",
                path.display()
            ))
        }
    };
    Ok(GuestInfo {
        arch,
        format: "elf64",
        bits: 64,
        machine: Some(machine),
    })
}

fn is_dynamic_elf(path: &Path) -> bool {
    if let Ok(raw) = std::fs::read(path) {
        if raw.len() >= 20 && &raw[0..4] == b"\x7fELF" {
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
        if !cc.is_empty() {
            return Some(cc);
        }
    }
    if let Ok(path) = env::var("PATH") {
        for dir in env::split_paths(&path) {
            for name in ["zig", "zig.exe"] {
                let cand = dir.join(name);
                if cand.is_file() {
                    return Some(cand.display().to_string());
                }
            }
        }
    }
    let mut known: Vec<PathBuf> = vec![
        PathBuf::from("/usr/local/lib/python3.11/dist-packages/ziglang/zig"),
        PathBuf::from("/usr/local/bin/zig"),
    ];
    if let Ok(home) = env::var("HOME") {
        known.push(Path::new(&home).join(".local/bin/zig"));
    }
    known
        .into_iter()
        .find(|p| p.is_file())
        .map(|p| p.display().to_string())
}

/// Destination target descriptor.
#[derive(Debug, Clone, Copy)]
struct DestTarget {
    canonical: &'static str,
    arch: &'static str,
    triple: &'static str,
    qemu: &'static str,
}

fn parse_target(name: &str) -> Result<DestTarget, String> {
    let t = match name {
        "aarch64-linux-musl"
        | "aarch64-unknown-linux-musl"
        | "aarch64-linux-gnu"
        | "aarch64-unknown-linux-gnu"
        | "arm64-linux-gnu"
        | "arm64-linux-musl"
        | "arm64-unknown-linux-gnu" => DestTarget {
            canonical: "aarch64-linux-musl",
            arch: "aarch64",
            triple: "aarch64-unknown-linux-musl",
            qemu: "qemu-aarch64",
        },
        "aarch64-linux-android" => DestTarget {
            canonical: "aarch64-linux-android",
            arch: "aarch64",
            triple: "aarch64-linux-android",
            qemu: "qemu-aarch64",
        },
        "riscv64-linux-gnu"
        | "riscv64-unknown-linux-gnu"
        | "riscv64gc-unknown-linux-gnu"
        | "riscv64gc-linux-gnu"
        | "riscv64-linux-musl"
        | "riscv64-unknown-linux-musl"
        | "riscv64gc-unknown-linux-musl"
        | "riscv64gc-linux-musl" => DestTarget {
            canonical: "riscv64-linux-musl",
            arch: "riscv64",
            triple: "riscv64gc-unknown-linux-musl",
            qemu: "qemu-riscv64",
        },
        "x86_64-linux-gnu"
        | "x86_64-unknown-linux-gnu"
        | "x86_64-linux-musl"
        | "x86_64-unknown-linux-musl"
        | "amd64-linux-gnu"
        | "amd64-linux-musl" => DestTarget {
            canonical: "x86_64-linux-musl",
            arch: "x86_64",
            triple: "x86_64-unknown-linux-musl",
            qemu: "qemu-x86_64",
        },
        other => {
            return Err(format!(
                "unsupported target `{other}` (supported: aarch64-linux-musl, aarch64-linux-android, riscv64-linux-gnu, riscv64-linux-musl, x86_64-linux-gnu, x86_64-linux-musl)"
            ))
        }
    };
    Ok(t)
}

fn usage() -> String {
    format!(
        "Canopus V{VERSION} Native AOT Binary Translator (Generation IV: Operation Horizon)\n\
         \n\
         Usage:\n\
         \x20 canopus compile <binary> [--target <triple>] [--output OUT] [--json] [--explain] [flags...]\n\
         \x20 canopus run <binary> [--target <triple>] [-- <guest-args>...]\n\
         \x20 canopus explain <binary> [--target <triple>] [--json]\n\
         \x20 canopus version\n\
         \n\
         Guests:  x86_64 (ELF64 / PE32+), aarch64 (ELF64), riscv64 (ELF64)\n\
         Targets: aarch64-linux-musl, aarch64-linux-android, riscv64-linux-gnu, riscv64-linux-musl,\n\
         \x20        x86_64-linux-gnu, x86_64-linux-musl (default: aarch64-linux-musl)\n\
         \n\
         Pipeline: guest code -> arch lifter -> shared Canopus IR -> shared optimizer ->\n\
         \x20         Cranelift AOT -> native destination ELF. No interpreter, JIT or emulator\n\
         \x20         fallback is ever embedded; qemu-<arch> is used only by `run` as an\n\
         \x20         execution harness when the host cannot execute the destination natively.\n"
    )
}

/// Explanation record: what the compiler will do with this guest binary.
fn explanation(guest: &GuestInfo, dest: DestTarget, dynamic: bool) -> Value {
    let syscall_abi = if guest.format == "pe32+" {
        "win32"
    } else if guest.arch == "x86_64" {
        "linux_raw_x86_64"
    } else {
        "linux_raw_generic"
    };
    json!({
        "tool": "canopus",
        "version": VERSION,
        "guest": {
            "arch": guest.arch,
            "format": guest.format,
            "bits": guest.bits,
            "elf_machine": guest.machine,
            "dynamic": dynamic,
            "syscall_abi": syscall_abi,
        },
        "destination": {
            "arch": dest.arch,
            "target": dest.canonical,
            "triple": dest.triple,
            "elf_machine": match dest.arch { "aarch64" => 183, "riscv64" => 243, _ => 62 },
        },
        "pipeline": [
            "guest-loader",
            "arch-lifter-to-shared-ir",
            "shared-ir-optimizer",
            "cranelift-aot",
            "native-elf-link",
        ],
        "backend": "cranelift",
        "translation_kind": "aot-native",
        "emulator_fallback": false,
        "identity_translation": guest.arch == dest.arch,
        "notes": [
            "RV64GC destination never emits the V (vector) extension.",
            "Guest syscall identities are lowered to the destination ABI by the shared runtime bridge.",
        ],
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        eprint!("{}", usage());
        return ExitCode::from(if args.is_empty() { 2 } else { 0 });
    }

    match args[0].as_str() {
        "version" | "--version" | "-V" => {
            println!("canopus {VERSION} (Generation IV: Operation Horizon)");
            ExitCode::SUCCESS
        }
        "compile" => cmd_compile(&args[1..]),
        "run" => cmd_run(&args[1..]),
        "explain" => cmd_explain(&args[1..]),
        other => {
            eprintln!("canopus: unknown subcommand `{other}`\n{}", usage());
            ExitCode::from(2)
        }
    }
}

/// Split `--flag=value` into `("--flag", Some("value"))`.
fn split_eq(arg: &str) -> (&str, Option<&str>) {
    if arg.starts_with("--") {
        if let Some((k, v)) = arg.split_once('=') {
            return (k, Some(v));
        }
    }
    (arg, None)
}

fn cmd_compile(rest: &[String]) -> ExitCode {
    let Some(first) = rest.first() else {
        eprintln!("canopus compile: missing <binary>\n{}", usage());
        return ExitCode::from(2);
    };
    if first == "-h" || first == "--help" {
        eprint!("{}", usage());
        return ExitCode::SUCCESS;
    }
    let input = PathBuf::from(first);
    let guest = match detect_guest(&input) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("canopus compile: {e}");
            return ExitCode::from(1);
        }
    };

    // Pre-scan target/output/json/explain so we can explain before/after forwarding.
    let mut target_name = "aarch64-linux-musl".to_string();
    let mut output: Option<PathBuf> = None;
    let mut want_json = false;
    let mut want_explain = false;
    let mut forwarded: Vec<String> = vec![first.clone()];
    let mut i = 1;
    while i < rest.len() {
        let (flag, inline) = split_eq(&rest[i]);
        let mut take_value = || -> Result<String, String> {
            if let Some(v) = inline {
                Ok(v.to_string())
            } else {
                i += 1;
                rest.get(i)
                    .cloned()
                    .ok_or_else(|| format!("missing value for {flag}"))
            }
        };
        match flag {
            "--target" => match take_value() {
                Ok(v) => target_name = v,
                Err(e) => {
                    eprintln!("canopus compile: {e}");
                    return ExitCode::from(2);
                }
            },
            "--output" | "-o" => match take_value() {
                Ok(v) => output = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("canopus compile: {e}");
                    return ExitCode::from(2);
                }
            },
            "--json" => want_json = true,
            "--explain" => want_explain = true,
            "--help" | "-h" => {
                eprint!("{}", usage());
                return ExitCode::SUCCESS;
            }
            _ => {
                // Forward unknown/other flags verbatim (with their value if inline).
                if let Some(v) = inline {
                    forwarded.push(format!("{flag}={v}"));
                } else {
                    forwarded.push(rest[i].clone());
                }
            }
        }
        i += 1;
    }

    let dest = match parse_target(&target_name) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("canopus compile: {e}");
            return ExitCode::from(2);
        }
    };
    let dynamic = is_dynamic_elf(&input);
    let explain = explanation(&guest, dest, dynamic);
    if want_explain && !want_json {
        match serde_json::to_string_pretty(&explain) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("canopus compile: failed to render explanation: {e}");
                return ExitCode::from(1);
            }
        }
    }

    // Build forwarded compiler invocation.
    let has_dynamic = rest.iter().any(|a| a == "--dynamic");
    let has_recover = rest.iter().any(|a| a == "--recover-seeds");
    let has_cc = rest.iter().any(|a| a == "--cc" || a.starts_with("--cc="));
    let has_target = forwarded.iter().any(|a| a == "--target");
    let has_output = forwarded
        .iter()
        .any(|a| a == "--output" || a == "-o" || a.starts_with("--output="));

    if dynamic && !has_dynamic {
        forwarded.push("--dynamic".into());
    }
    if !has_recover {
        forwarded.push("--recover-seeds".into());
    }
    if !has_target {
        forwarded.push("--target".into());
        forwarded.push(dest.canonical.to_string());
    }
    if !has_output {
        if let Some(out) = &output {
            forwarded.push("--output".into());
            forwarded.push(out.display().to_string());
        }
    }
    if !has_cc {
        if let Some(cc) = default_cc() {
            forwarded.push("--cc".into());
            forwarded.push(cc);
        }
    }
    if want_json {
        forwarded.push("--json".into());
    }

    let compiler = find_sibling_bin("chimera-compile");
    let run = Command::new(&compiler).args(&forwarded).output();
    let out = match run {
        Ok(o) => o,
        Err(e) => {
            eprintln!(
                "canopus compile: failed to invoke {}: {e}",
                compiler.display()
            );
            return ExitCode::from(1);
        }
    };
    // Relay compiler stderr always; relay stdout unless we are merging JSON.
    if !out.stderr.is_empty() {
        eprint!("{}", String::from_utf8_lossy(&out.stderr));
    }
    if want_json {
        let compiler_json: Option<Value> = serde_json::from_slice(&out.stdout).ok();
        let mut merged = explain.clone();
        if let (Some(Value::Object(map)), Value::Object(expl)) = (compiler_json, &mut merged) {
            for (k, v) in map {
                expl.insert(k, v);
            }
        }
        if let Ok(s) = serde_json::to_string_pretty(&merged) {
            println!("{s}");
        }
    } else if !out.stdout.is_empty() {
        print!("{}", String::from_utf8_lossy(&out.stdout));
    }
    ExitCode::from(out.status.code().unwrap_or(1) as u8)
}

fn cmd_explain(rest: &[String]) -> ExitCode {
    let Some(first) = rest.first() else {
        eprintln!("canopus explain: missing <binary>\n{}", usage());
        return ExitCode::from(2);
    };
    let input = PathBuf::from(first);
    let guest = match detect_guest(&input) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("canopus explain: {e}");
            return ExitCode::from(1);
        }
    };
    let mut target_name = "aarch64-linux-musl".to_string();
    let mut want_json = false;
    let mut i = 1;
    while i < rest.len() {
        let (flag, inline) = split_eq(&rest[i]);
        match flag {
            "--target" => {
                if let Some(v) = inline {
                    target_name = v.to_string();
                } else {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => target_name = v.clone(),
                        None => {
                            eprintln!("canopus explain: missing value for --target");
                            return ExitCode::from(2);
                        }
                    }
                }
            }
            "--json" => want_json = true,
            _ => {}
        }
        i += 1;
    }
    let dest = match parse_target(&target_name) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("canopus explain: {e}");
            return ExitCode::from(2);
        }
    };
    let dynamic = is_dynamic_elf(&input);
    let explain = explanation(&guest, dest, dynamic);
    if want_json {
        match serde_json::to_string_pretty(&explain) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("canopus explain: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        let sys = explain["guest"]["syscall_abi"]
            .as_str()
            .unwrap_or("unknown");
        println!(
            "guest:       {} {} ({} bits, machine {})",
            guest.arch,
            guest.format,
            guest.bits,
            guest
                .machine
                .map(|m| m.to_string())
                .unwrap_or_else(|| "n/a".into())
        );
        println!("syscalls:    {sys}");
        println!(
            "destination: {} ({}, {})",
            dest.arch, dest.canonical, dest.triple
        );
        println!(
            "translation: aot-native via Cranelift, identity={}",
            guest.arch == dest.arch
        );
        println!("pipeline:    guest-loader -> lifter -> shared-ir -> optimizer -> cranelift-aot -> native-elf");
    }
    ExitCode::SUCCESS
}

fn cmd_run(rest: &[String]) -> ExitCode {
    let Some(first) = rest.first() else {
        eprintln!("canopus run: missing <binary>\n{}", usage());
        return ExitCode::from(2);
    };
    if first == "-h" || first == "--help" {
        eprint!("{}", usage());
        return ExitCode::SUCCESS;
    }
    let input = PathBuf::from(first);
    if let Err(e) = detect_guest(&input) {
        eprintln!("canopus run: {e}");
        return ExitCode::from(1);
    }
    let mut compile_flags: Vec<String> = Vec::new();
    let mut guest_args: Vec<String> = Vec::new();
    let mut target_name = "aarch64-linux-musl".to_string();
    let mut in_guest = false;
    let mut i = 1;
    while i < rest.len() {
        let a = &rest[i];
        if !in_guest && a == "--" {
            in_guest = true;
        } else if in_guest {
            guest_args.push(a.clone());
        } else {
            let (flag, inline) = split_eq(a);
            if flag == "--target" {
                if let Some(v) = inline {
                    target_name = v.to_string();
                } else {
                    i += 1;
                    match rest.get(i) {
                        Some(v) => target_name = v.clone(),
                        None => {
                            eprintln!("canopus run: missing value for --target");
                            return ExitCode::from(2);
                        }
                    }
                }
            } else {
                compile_flags.push(a.clone());
            }
        }
        i += 1;
    }
    let dest = match parse_target(&target_name) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("canopus run: {e}");
            return ExitCode::from(2);
        }
    };
    let dynamic = is_dynamic_elf(&input);

    let out_bin = env::temp_dir().join(format!(
        "canopus_run_{}_{}",
        std::process::id(),
        input
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("guest")
    ));

    let mut forwarded: Vec<String> = vec![first.clone()];
    if dynamic && !compile_flags.iter().any(|a| a == "--dynamic") {
        forwarded.push("--dynamic".into());
    }
    if !compile_flags.iter().any(|a| a == "--recover-seeds") {
        forwarded.push("--recover-seeds".into());
    }
    if !compile_flags.iter().any(|a| a == "--opt") {
        forwarded.push("--opt".into());
    }
    if !compile_flags
        .iter()
        .any(|a| a == "--target" || a.starts_with("--target="))
    {
        forwarded.push("--target".into());
        forwarded.push(dest.canonical.to_string());
    }
    if !compile_flags
        .iter()
        .any(|a| a == "--cc" || a.starts_with("--cc="))
    {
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

    // Execute the translated binary: native when the host matches the target,
    // otherwise under the explicit qemu-<arch> user-mode harness. Never fall
    // back silently: if the harness is missing, report and fail.
    let host = env::consts::ARCH;
    let host_matches = host == dest.arch || (host == "x86_64" && dest.arch == "x86_64");
    let run_res = if host_matches {
        Command::new(&out_bin).args(&guest_args).status()
    } else {
        eprintln!(
            "canopus run: host {host} cannot execute {} natively; using execution harness {}",
            dest.arch, dest.qemu
        );
        Command::new(dest.qemu)
            .arg(&out_bin)
            .args(&guest_args)
            .status()
    };
    let _ = std::fs::remove_file(&out_bin);
    match run_res {
        Ok(st) => ExitCode::from(st.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!(
                "canopus run: failed to execute translated {} binary: {e}",
                dest.arch
            );
            ExitCode::from(1)
        }
    }
}
