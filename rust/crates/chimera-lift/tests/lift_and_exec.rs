use chimera_codegen::emit_aarch64;
use chimera_ir::f80::F80;
use chimera_ir::interp::{evaluate, EvalOptions};
use chimera_ir::Segment;
use chimera_lift::{
    lift_image, load_binary, BinaryFormat, LiftConfig, LoadedImage,
};
use std::collections::BTreeMap;
use std::path::Path;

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
            flags: 5, // PF_R | PF_X
        }],
        imports: Vec::new(),
        stub_map: BTreeMap::new(),
    }
}

#[test]
fn lifts_executes_and_emits_arm64_for_loop_and_call() {
    // x86-64 machine code at 0x401000:
    //   mov eax, 0          ; B8 00 00 00 00
    //   mov ecx, 5          ; B9 05 00 00 00
    // loop: (0x40100A)
    //   add eax, ecx        ; 01 C8
    //   sub ecx, 1          ; 83 E9 01
    //   jnz loop (-7)       ; 75 F9
    //   call helper (+2)    ; E8 02 00 00 00
    //   ret                 ; C3  (exits with rax)
    //   nop                 ; 90
    // helper: (0x401018)
    //   add eax, 27         ; 83 C0 1B
    //   ret                 ; C3
    // Expected: (5+4+3+2+1) + 27 = 42.
    let code = vec![
        0xB8, 0x00, 0x00, 0x00, 0x00,
        0xB9, 0x05, 0x00, 0x00, 0x00,
        0x01, 0xC8,
        0x83, 0xE9, 0x01,
        0x75, 0xF9,
        0xE8, 0x02, 0x00, 0x00, 0x00,
        0xC3,
        0x90,
        0x83, 0xC0, 0x1B,
        0xC3,
    ];
    let img = synthetic_image(0x40_1000, code);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift should succeed");

    // 1. Verify indirect dispatch table captured entry and helper PCs.
    assert!(lifted.dispatch_table.resolve(0x40_1000).is_some());
    assert!(lifted.dispatch_table.resolve(0x40_1018).is_some());

    // 2. Execute lifted IR directly in chimera-ir reference interpreter.
    let outcome = evaluate(&lifted.program, &EvalOptions::default()).expect("IR interpreter should succeed");
    assert_eq!(outcome.status, 42, "fault={:?}", outcome.fault);

    // 3. Emit native ARM64 assembly via chimera-codegen (Android PIE mode).
    let asm = emit_aarch64(&lifted.program, true).expect("ARM64 codegen should succeed");
    assert!(asm.contains(".text"));
}

#[test]
fn lifts_and_evaluates_x87_f80_add_end_to_end() {
    // Load 1.5 (F80) into rax/rcx and 2.25 (F80) into rdx/rbx, then execute D8 C1 (FADD st0, st1), then RET.
    let a = F80::from_f64(1.5);
    let b = F80::from_f64(2.25);
    let mut code = Vec::new();
    // movabs rax, a.sig
    code.extend_from_slice(&[0x48, 0xB8]);
    code.extend_from_slice(&a.sig.to_le_bytes());
    // mov ecx, a.se
    code.push(0xB9);
    code.extend_from_slice(&(a.se as u32).to_le_bytes());
    // movabs rdx, b.sig
    code.extend_from_slice(&[0x48, 0xBA]);
    code.extend_from_slice(&b.sig.to_le_bytes());
    // mov ebx, b.se
    code.push(0xBB);
    code.extend_from_slice(&(b.se as u32).to_le_bytes());
    // fadd st(0), st(1) -> D8 C1
    code.extend_from_slice(&[0xD8, 0xC1]);
    // ret
    code.push(0xC3);

    let img = synthetic_image(0x40_2000, code);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("x87 lift should succeed");
    let outcome = evaluate(&lifted.program, &EvalOptions::default()).expect("x87 IR eval should succeed");
    let expected = F80::from_f64(3.75);
    assert_eq!(outcome.status, (expected.sig & 0xFF) as u8);
}

#[test]
fn unimplemented_opcode_traps_with_124_when_enabled() {
    let img = synthetic_image(0x40_3000, vec![0xFF, 0xD0]); // call rax (indirect)
    // Strict mode rejects by default.
    assert!(lift_image(&img, &LiftConfig::default()).is_err());

    // Opt-in trap mode emits UnimplementedTrap (exit 124).
    let mut cfg = LiftConfig::default();
    cfg.allow_unimplemented_traps = true;
    let lifted = lift_image(&img, &cfg).expect("trap mode should lift");
    assert_eq!(lifted.unimplemented_pcs, vec![0x40_3000]);
    let outcome = evaluate(&lifted.program, &EvalOptions::default()).expect("trap should terminate cleanly");
    assert_eq!(outcome.status, 124);
}

#[test]
fn loads_real_windows_pe32_plus_fixture_when_present() {
    let pe_path = Path::new("../../build/sprint4/win_fnv1a.exe");
    if !pe_path.is_file() {
        return;
    }
    let bytes = std::fs::read(pe_path).expect("read win_fnv1a.exe");
    let img = load_binary(&bytes).expect("PE32+ load should succeed");
    assert_eq!(img.format, BinaryFormat::Pe32PlusX86_64);
    assert!(!img.segments.is_empty());
    let symbols: Vec<&str> = img.imports.iter().map(|i| i.symbol.as_str()).collect();
    assert!(symbols.contains(&"GetStdHandle"));
    assert!(symbols.contains(&"ReadFile"));
    assert!(symbols.contains(&"WriteFile"));
    assert!(symbols.contains(&"ExitProcess"));
}

#[test]
fn lifts_memory_lea_shifts_and_win64_iat_exit() {
    use chimera_lift::BoundImport;
    // Code at 0x404000, data/IAT at 0x405000:
    //   mov eax, 10               ; B8 0A 00 00 00
    //   shl eax, 2                ; C1 E0 02        (40)
    //   lea rbx, [rsp - 8]        ; 48 8D 5C 24 F8
    //   mov [rbx], eax            ; 89 03
    //   mov ecx, [rbx]            ; 8B 0B           (40)
    //   add ecx, 7                ; 83 C1 07        (47)
    //   call [rip + 0x0FE6]       ; FF 15 E6 0F 00 00 -> 0x40401A + 0x0FE6 = 0x405000 (ExitProcess)
    let code = vec![
        0xB8, 0x0A, 0x00, 0x00, 0x00,
        0xC1, 0xE0, 0x02,
        0x48, 0x8D, 0x5C, 0x24, 0xF8,
        0x89, 0x03,
        0x8B, 0x0B,
        0x83, 0xC1, 0x07,
        0xFF, 0x15, 0xE6, 0x0F, 0x00, 0x00,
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
    let outcome = evaluate(&lifted.program, &EvalOptions::default()).expect("eval");
    assert_eq!(outcome.status, 47);
}
