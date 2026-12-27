use chimera_codegen::emit_aarch64;
use chimera_ir::interp::{evaluate, EvalOptions};
use chimera_ir::Segment;
use chimera_lift::{lift_image, load_binary, BinaryFormat, LiftConfig, LoadedImage};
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
        0xB8, 0x00, 0x00, 0x00, 0x00, 0xB9, 0x05, 0x00, 0x00, 0x00, 0x01, 0xC8, 0x83, 0xE9, 0x01,
        0x75, 0xF9, 0xE8, 0x02, 0x00, 0x00, 0x00, 0xC3, 0x90, 0x83, 0xC0, 0x1B, 0xC3,
    ];
    let img = synthetic_image(0x40_1000, code);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift should succeed");

    // 1. Verify indirect dispatch table captured entry and helper PCs.
    assert!(lifted.dispatch_table.resolve(0x40_1000).is_some());
    assert!(lifted.dispatch_table.resolve(0x40_1018).is_some());

    // 2. Execute lifted IR directly in chimera-ir reference interpreter.
    let outcome =
        evaluate(&lifted.program, &EvalOptions::default()).expect("IR interpreter should succeed");
    assert_eq!(outcome.status, 42, "fault={:?}", outcome.fault);

    // 3. Emit native ARM64 assembly via chimera-codegen (Android PIE mode).
    let asm = emit_aarch64(&lifted.program, true).expect("ARM64 codegen should succeed");
    assert!(asm.contains(".text"));
}

#[test]
fn x87_instruction_is_rejected_until_real_stack_semantics_are_implemented() {
    let img = synthetic_image(0x40_2000, vec![0xD8, 0xC1, 0xC3]);
    assert!(lift_image(&img, &LiftConfig::default()).is_err());
}

#[test]
fn unimplemented_opcode_traps_with_124_when_enabled() {
    let img = synthetic_image(0x40_3000, vec![0xFF, 0xD0]); // call rax (indirect)
                                                            // Strict mode rejects by default.
    assert!(lift_image(&img, &LiftConfig::default()).is_err());

    // Opt-in trap mode emits UnimplementedTrap (exit 124).
    let cfg = LiftConfig {
        allow_unimplemented_traps: true,
        ..Default::default()
    };
    let lifted = lift_image(&img, &cfg).expect("trap mode should lift");
    assert_eq!(lifted.unimplemented_pcs, vec![0x40_3000]);
    let outcome =
        evaluate(&lifted.program, &EvalOptions::default()).expect("trap should terminate cleanly");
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
    let outcome = evaluate(&lifted.program, &EvalOptions::default()).expect("eval");
    assert_eq!(outcome.status, 47);
}

#[test]
fn lifts_scalar_sse2_f64_pipeline_end_to_end() {
    // mov eax, 6; cvtsi2sd xmm0, rax; mov ecx, 7; cvtsi2sd xmm1, rcx;
    // mulsd xmm0, xmm1; cvttsd2si rax, xmm0; mov rdi, rax; syscall (exit 42)
    let code: Vec<u8> = vec![
        0xB8, 6, 0, 0, 0, // mov eax, 6
        0xF2, 0x48, 0x0F, 0x2A, 0xC0, // cvtsi2sd xmm0, rax
        0xB9, 7, 0, 0, 0, // mov ecx, 7
        0xF2, 0x48, 0x0F, 0x2A, 0xC9, // cvtsi2sd xmm1, rcx
        0xF2, 0x0F, 0x59, 0xC1, // mulsd xmm0, xmm1
        0xF2, 0x48, 0x0F, 0x2C, 0xC0, // cvttsd2si rax, xmm0
        0x48, 0x89, 0xC7, // mov rdi, rax
        0x0F, 0x05, // syscall
    ];
    let img = LoadedImage {
        format: BinaryFormat::Elf64X86_64,
        entry_pc: 0x401000,
        image_base: 0x400000,
        segments: vec![chimera_ir::Segment {
            vaddr: 0x401000,
            memsz: code.len() as u64,
            data: code,
            flags: 5,
        }],
        imports: vec![],
        stub_map: Default::default(),
    };
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift f64");
    let (opt, _stats) = chimera_opt::optimize_program(&lifted.program);
    let res = evaluate(&opt, &EvalOptions::default()).expect("eval f64");
    assert_eq!(res.status, 42);
    let asm = emit_aarch64(&opt, false).expect("emit arm64 f64");
    assert!(asm.contains("fmul d0, d0, d1"));
    assert!(asm.contains("fcvtzs x0, d0"));
}

#[test]
fn lifts_dynamic_calls_and_resolves_lua_pe_imports_when_present() {
    // call +2; mov rdi, rax; syscall; mov eax, 99; ret
    let code: Vec<u8> = vec![
        0xE8, 0x05, 0x00, 0x00, 0x00, // call +5 -> 0x40100a
        0x48, 0x89, 0xC7, // mov rdi, rax
        0x0F, 0x05, // syscall
        0xB8, 99, 0, 0, 0,    // mov eax, 99
        0xC3, // ret
    ];
    let img = LoadedImage {
        format: BinaryFormat::Elf64X86_64,
        entry_pc: 0x401000,
        image_base: 0x400000,
        segments: vec![chimera_ir::Segment {
            vaddr: 0x401000,
            memsz: code.len() as u64,
            data: code,
            flags: 5,
        }],
        imports: vec![],
        stub_map: Default::default(),
    };
    let cfg = LiftConfig {
        dynamic_calls: true,
        ..LiftConfig::default()
    };
    let lifted = lift_image(&img, &cfg).expect("lift dynamic calls");
    assert!(lifted
        .program
        .blocks
        .iter()
        .any(|b| matches!(b.terminator, chimera_ir::Terminator::DynamicCall { .. })));
    assert!(lifted
        .program
        .blocks
        .iter()
        .any(|b| matches!(b.terminator, chimera_ir::Terminator::DynamicRet { .. })));
    let asm = emit_aarch64(&lifted.program, false).expect("emit dynamic arm64");
    assert!(asm.contains(".shadow_entries: .zero 16384"));

    // Verify real Lua 5.4.7 PE32+ binary imports resolve 100% in ThunkRegistry when present.
    let lua_pe =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../build/lua/lua-x86.exe");
    if lua_pe.exists() {
        let bytes = std::fs::read(&lua_pe).expect("read lua-x86.exe");
        let loaded = load_binary(&bytes).expect("load lua-x86.exe");
        assert!(!loaded.imports.is_empty());
        let unresolved: Vec<_> = loaded
            .imports
            .iter()
            .filter(|i| i.tier.is_none())
            .map(|i| format!("{}!{}", i.dll, i.symbol))
            .collect();
        assert!(
            unresolved.is_empty(),
            "unresolved Lua PE imports: {unresolved:?}"
        );
    }
}

#[test]
fn lifts_linux_write_and_exit_services() {
    // mov eax, 1; mov edi, 1; lea rsi, [rip+0x10]; mov edx, 5; syscall;
    // mov eax, 60; xor edi, edi; syscall; "hello"
    let mut code: Vec<u8> = vec![
        0xB8, 1, 0, 0, 0, // mov eax, 1 (write)
        0xBF, 1, 0, 0, 0, // mov edi, 1 (stdout)
        0x48, 0x8D, 0x35, 0x10, 0x00, 0x00, 0x00, // lea rsi, [rip+0x10]
        0xBA, 5, 0, 0, 0, // mov edx, 5
        0x0F, 0x05, // syscall
        0xB8, 60, 0, 0, 0, // mov eax, 60 (exit)
        0x31, 0xFF, // xor edi, edi
        0x0F, 0x05, // syscall
    ];
    code.extend_from_slice(b"hello");
    let img = synthetic_image(0x40_1000, code);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift write/exit services");
    assert!(lifted.program.blocks.iter().any(|b| matches!(
        &b.terminator,
        chimera_ir::Terminator::Syscall { service, .. } if service == "write"
    )));
    let outcome = evaluate(&lifted.program, &EvalOptions::default()).expect("eval write/exit");
    assert_eq!(outcome.fault, None);
    assert_eq!(outcome.status, 0);
    assert_eq!(outcome.stdout, b"hello");
    let asm = emit_aarch64(&lifted.program, false).expect("emit arm64 write/exit");
    assert!(asm.contains(".text"));
}

#[test]
fn lifts_fs_tls_load_store() {
    // mov rax, fs:[0x28]; mov fs:[0x30], rax; mov eax, 60; mov edi, 7; syscall
    let code: Vec<u8> = vec![
        0x64, 0x48, 0x8B, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00, // mov rax, fs:[0x28]
        0x64, 0x48, 0x89, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00, // mov fs:[0x30], rax
        0xB8, 60, 0, 0, 0, // mov eax, 60
        0xBF, 7, 0, 0, 0, // mov edi, 7
        0x0F, 0x05, // syscall
    ];
    let img = synthetic_image(0x40_6000, code);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift fs tls");
    let effects = &lifted.program.blocks[0].effects;
    assert!(effects
        .iter()
        .any(|e| matches!(e, chimera_ir::Effect::FsLoad { disp: 0x28, .. })));
    assert!(effects
        .iter()
        .any(|e| matches!(e, chimera_ir::Effect::FsStore { disp: 0x30, .. })));
    // The reference IR interpreter does not model virtual TLS, but ARM64 codegen does.
    let asm = emit_aarch64(&lifted.program, false).expect("emit arm64 fs tls");
    assert!(asm.contains(".text"));

    // Without linux_runtime, virtual FS accesses are rejected.
    let strict = LiftConfig {
        linux_runtime: false,
        ..LiftConfig::default()
    };
    assert!(lift_image(&img, &strict).is_err());
}

#[test]
fn lifts_conditional_set_cmov_bsr_and_byte_swap() {
    // mov eax, 0; mov ecx, 5; cmp ecx, 5; sete al; mov edx, 0; cmp ecx, 4;
    // cmovg edx, ecx; add eax, edx; bsr ecx, ecx; add eax, ecx; mov edi, eax;
    // mov eax, 60; syscall  => 1 + 5 + 2 = 8
    let code: Vec<u8> = vec![
        0xB8, 0, 0, 0, 0, // mov eax, 0
        0xB9, 5, 0, 0, 0, // mov ecx, 5
        0x83, 0xF9, 5, // cmp ecx, 5
        0x0F, 0x94, 0xC0, // sete al
        0xBA, 0, 0, 0, 0, // mov edx, 0
        0x83, 0xF9, 4, // cmp ecx, 4
        0x0F, 0x4F, 0xD1, // cmovg edx, ecx
        0x01, 0xD0, // add eax, edx
        0x0F, 0xBD, 0xC9, // bsr ecx, ecx
        0x01, 0xC8, // add eax, ecx
        0x89, 0xC7, // mov edi, eax
        0xB8, 60, 0, 0, 0, // mov eax, 60
        0x0F, 0x05, // syscall
    ];
    let img = synthetic_image(0x40_7000, code);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift cmov/setcc/bsr");
    let outcome = evaluate(&lifted.program, &EvalOptions::default()).expect("eval cmov/setcc");
    assert_eq!(outcome.status, 8);

    // mov eax, 0x12345678; bswap eax; mov ecx, eax; shr ecx, 24; mov edi, ecx;
    // mov eax, 60; syscall  => 0x78 = 120
    let code: Vec<u8> = vec![
        0xB8, 0x78, 0x56, 0x34, 0x12, // mov eax, 0x12345678
        0x0F, 0xC8, // bswap eax
        0x89, 0xC1, // mov ecx, eax
        0xC1, 0xE9, 24, // shr ecx, 24
        0x89, 0xCF, // mov edi, ecx
        0xB8, 60, 0, 0, 0, // mov eax, 60
        0x0F, 0x05, // syscall
    ];
    let img = synthetic_image(0x40_8000, code);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift bswap");
    let outcome = evaluate(&lifted.program, &EvalOptions::default()).expect("eval bswap");
    assert_eq!(outcome.status, 120);
}

#[test]
fn lifts_rotates_and_variable_shift_counts() {
    // mov eax, 1; rol eax, 4; ror eax, 2; mov edi, eax; mov eax, 60; syscall => 4
    let code: Vec<u8> = vec![
        0xB8, 1, 0, 0, 0, // mov eax, 1
        0xC1, 0xC0, 4, // rol eax, 4
        0xC1, 0xC8, 2, // ror eax, 2
        0x89, 0xC7, // mov edi, eax
        0xB8, 60, 0, 0, 0, // mov eax, 60
        0x0F, 0x05, // syscall
    ];
    let img = synthetic_image(0x40_9000, code);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift rotates");
    let outcome = evaluate(&lifted.program, &EvalOptions::default()).expect("eval rotates");
    assert_eq!(outcome.status, 4);

    // mov eax, 3; mov ecx, 2; shl eax, cl; mov edi, eax; mov eax, 60; syscall => 12
    let code: Vec<u8> = vec![
        0xB8, 3, 0, 0, 0, // mov eax, 3
        0xB9, 2, 0, 0, 0, // mov ecx, 2
        0xD3, 0xE0, // shl eax, cl
        0x89, 0xC7, // mov edi, eax
        0xB8, 60, 0, 0, 0, // mov eax, 60
        0x0F, 0x05, // syscall
    ];
    let img = synthetic_image(0x40_A000, code);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift variable shift");
    let outcome = evaluate(&lifted.program, &EvalOptions::default()).expect("eval variable shift");
    assert_eq!(outcome.status, 12);
}
