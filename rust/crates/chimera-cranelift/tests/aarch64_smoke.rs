use chimera_ir::ir::Program;
use chimera_ir::Segment;
use chimera_lift::{lift_image, BinaryFormat, BoundImport, LiftConfig, LoadedImage};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

const STUB: &str = r#"
.text
.p2align 2
.global _start
.type _start, %function
_start:
    adrp x0, chimera_state
    add x0, x0, :lo12:chimera_state
    adrp x1, chimera_mem
    add x1, x1, :lo12:chimera_mem
    bl chimera_entry
    mov x8, #93
    svc #0
.bss
.p2align 3
chimera_state:
    .zero 32768
.p2align 3
chimera_mem:
    .zero 131072
"#;

fn synthetic_image(entry: u64, code: Vec<u8>) -> LoadedImage {
    let len = code.len() as u64;
    LoadedImage {
        format: BinaryFormat::Elf64X86_64,
        entry_pc: entry,
        image_base: entry,
        segments: vec![Segment {
            vaddr: entry,
            data: code,
            memsz: len,
            flags: 5,
        }],
        imports: Vec::new(),
        stub_map: BTreeMap::new(),
    }
}

fn have_tools() -> bool {
    ["zig", "qemu-aarch64"]
        .iter()
        .all(|t| Command::new(t).arg("--version").output().is_ok())
}

/// Translate, link with the tiny aarch64 runtime stub, and run under qemu-aarch64.
/// Returns None when the cross toolchain is not installed (e.g. on Windows CI).
fn run_program(program: &Program) -> Option<i32> {
    if !have_tools() {
        return None;
    }
    let obj = chimera_cranelift::emit_object(program).expect("emit cranelift object");
    let dir: PathBuf = std::env::temp_dir().join(format!(
        "chimera-cranelift-test-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let obj_path = dir.join("prog.o");
    let stub_path = dir.join("stub.S");
    let exe_path = dir.join("prog");
    std::fs::write(&obj_path, &obj).unwrap();
    std::fs::write(&stub_path, STUB).unwrap();
    let link = Command::new("zig")
        .args([
            "cc",
            "-target",
            "aarch64-linux-musl",
            "-nostdlib",
            "-static",
            "-no-pie",
            "-Wl,-e,_start",
            "-o",
        ])
        .arg(&exe_path)
        .arg(&stub_path)
        .arg(&obj_path)
        .output()
        .expect("run zig cc");
    assert!(
        link.status.success(),
        "link failed: {}\n{}",
        String::from_utf8_lossy(&link.stdout),
        String::from_utf8_lossy(&link.stderr)
    );
    let run = Command::new("qemu-aarch64")
        .arg(&exe_path)
        .output()
        .expect("run qemu-aarch64");
    Some(run.status.code().unwrap_or(-1))
}

#[test]
fn cranelift_backend_executes_loop_and_call() {
    // mov eax, 0; mov ecx, 5; loop: add eax, ecx; sub ecx, 1; jnz loop;
    // call helper; ret; nop; helper: add eax, 27; ret  => 42
    let code = vec![
        0xB8, 0x00, 0x00, 0x00, 0x00, 0xB9, 0x05, 0x00, 0x00, 0x00, 0x01, 0xC8, 0x83, 0xE9, 0x01,
        0x75, 0xF9, 0xE8, 0x02, 0x00, 0x00, 0x00, 0xC3, 0x90, 0x83, 0xC0, 0x1B, 0xC3,
    ];
    let img = synthetic_image(0x40_1000, code);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift");
    if let Some(status) = run_program(&lifted.program) {
        assert_eq!(status, 42);
    }
}

#[test]
fn cranelift_backend_executes_memory_lea_shifts_and_win64_iat_exit() {
    // mov eax, 10; shl eax, 2; lea rbx, [rsp - 8]; mov [rbx], eax; mov ecx, [rbx];
    // add ecx, 7; call [rip + 0x0FE6] (ExitProcess)  => 47
    let code = vec![
        0xB8, 0x0A, 0x00, 0x00, 0x00, 0xC1, 0xE0, 0x02, 0x48, 0x8D, 0x5C, 0x24, 0xF8, 0x89, 0x03,
        0x8B, 0x0B, 0x83, 0xC1, 0x07, 0xFF, 0x15, 0xE6, 0x0F, 0x00, 0x00,
    ];
    let mut img = synthetic_image(0x40_4000, code);
    img.format = BinaryFormat::Pe32PlusX86_64;
    img.imports.push(BoundImport {
        dll: "KERNEL32.dll".into(),
        symbol: "ExitProcess".into(),
        iat_va: 0x40_5000,
        stub_va: 0x7000_0000,
        tier: None,
    });
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift");
    if let Some(status) = run_program(&lifted.program) {
        assert_eq!(status, 47);
    }
}

#[test]
fn cranelift_backend_executes_conditional_set_cmov_bsr_and_bswap() {
    // mov eax, 0; mov ecx, 5; cmp ecx, 5; sete al; mov edx, 0; cmp ecx, 4;
    // cmovg edx, ecx; add eax, edx; bsr ecx, ecx; add eax, ecx; mov edi, eax;
    // mov eax, 60; syscall  => 8
    let code: Vec<u8> = vec![
        0xB8, 0, 0, 0, 0, 0xB9, 5, 0, 0, 0, 0x83, 0xF9, 5, 0x0F, 0x94, 0xC0, 0xBA, 0, 0, 0, 0,
        0x83, 0xF9, 4, 0x0F, 0x4F, 0xD1, 0x01, 0xD0, 0x0F, 0xBD, 0xC9, 0x01, 0xC8, 0x89, 0xC7,
        0xB8, 60, 0, 0, 0, 0x0F, 0x05,
    ];
    let img = synthetic_image(0x40_7000, code);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift");
    if let Some(status) = run_program(&lifted.program) {
        assert_eq!(status, 8);
    }

    // mov eax, 0x12345678; bswap eax; mov ecx, eax; shr ecx, 24; mov edi, ecx;
    // mov eax, 60; syscall => 120
    let code: Vec<u8> = vec![
        0xB8, 0x78, 0x56, 0x34, 0x12, 0x0F, 0xC8, 0x89, 0xC1, 0xC1, 0xE9, 24, 0x89, 0xCF, 0xB8, 60,
        0, 0, 0, 0x0F, 0x05,
    ];
    let img = synthetic_image(0x40_8000, code);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift");
    if let Some(status) = run_program(&lifted.program) {
        assert_eq!(status, 120);
    }
}

#[test]
fn cranelift_backend_executes_rotates_and_variable_shifts() {
    // mov eax, 1; rol eax, 4; ror eax, 2; mov edi, eax; mov eax, 60; syscall => 4
    let code: Vec<u8> = vec![
        0xB8, 1, 0, 0, 0, 0xC1, 0xC0, 4, 0xC1, 0xC8, 2, 0x89, 0xC7, 0xB8, 60, 0, 0, 0, 0x0F, 0x05,
    ];
    let img = synthetic_image(0x40_9000, code);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift");
    if let Some(status) = run_program(&lifted.program) {
        assert_eq!(status, 4);
    }

    // mov eax, 3; mov ecx, 2; shl eax, cl; mov edi, eax; mov eax, 60; syscall => 12
    let code: Vec<u8> = vec![
        0xB8, 3, 0, 0, 0, 0xB9, 2, 0, 0, 0, 0xD3, 0xE0, 0x89, 0xC7, 0xB8, 60, 0, 0, 0, 0x0F, 0x05,
    ];
    let img = synthetic_image(0x40_A000, code);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift");
    if let Some(status) = run_program(&lifted.program) {
        assert_eq!(status, 12);
    }
}

#[test]
fn cranelift_backend_fails_closed_on_unlowered_effects() {
    // Linux write service: scalar lowering succeeds, but Syscall is still fail-closed.
    let code: Vec<u8> = vec![
        0xB8, 1, 0, 0, 0, 0xBF, 1, 0, 0, 0, 0xBA, 5, 0, 0, 0, 0x0F, 0x05, // write
        0xB8, 60, 0, 0, 0, 0x0F, 0x05, // exit
    ];
    let img = synthetic_image(0x40_B000, code);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift");
    let err = chimera_cranelift::emit_object(&lifted.program).unwrap_err();
    assert!(err.contains("syscall"), "unexpected error: {err}");
}
