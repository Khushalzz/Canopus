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
        phdr: None,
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
fn x87_instruction_lifts_with_architectural_stack_semantics() {
    // fld1 (D9 E8); fld1 (D9 E8); faddp st(1), st(0) (DE C1); ret (C3)
    let res = lift_image(
        &synthetic_image(0x40_3000, vec![0xD9, 0xE8, 0xD9, 0xE8, 0xDE, 0xC1, 0xC3]),
        &LiftConfig::default(),
    )
    .expect("x87 stack instructions should lift cleanly");
    assert!(!res.program.blocks.is_empty());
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
        phdr: None,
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
        phdr: None,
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
fn lifts_and_interprets_sqrtpd_register_and_memory_with_edge_inputs() {
    // 0x402000 layout (RW):
    //   [0..32]   = ymm_in: [4.0, 9.0, 100.0, 121.0] (f64)
    //   [32..48]  = mem_in: [16.0, 25.0] (f64)
    //   [48..64]  = edge_in: [-0.0, -4.0] (f64)
    //   [64..80]  = zero_in: [+0.0, 0.25] (f64)
    //   [80..96]  = f32_in: [4.0f, 9.0f, 16.0f, -1.0f]
    //   [128..160] = out ymm0 after non-VEX sqrtpd xmm0, xmm1 (upper 128 bits preserved)
    //   [160..176] = out xmm2 from memory sqrtpd xmm2, [rdi+32]
    //   [176..192] = out xmm3 from edge sqrtpd xmm3, [rdi+48]
    //   [192..208] = out xmm4 from zero sqrtpd xmm4, [rdi+64]
    //   [224..256] = out ymm5 from VEX vsqrtpd xmm5, xmm1 (upper 128 bits zeroed)
    //   [256..288] = out ymm6 from VEX vsqrtpd ymm6, ymm1 (4 x f64)
    //   [288..304] = out xmm7 from sqrtps xmm7, [rdi+80]
    let mut rw = vec![0u8; 320];
    for (i, v) in [4.0_f64, 9.0, 100.0, 121.0].iter().enumerate() {
        rw[i * 8..(i + 1) * 8].copy_from_slice(&v.to_le_bytes());
    }
    for (i, v) in [16.0_f64, 25.0].iter().enumerate() {
        rw[32 + i * 8..32 + (i + 1) * 8].copy_from_slice(&v.to_le_bytes());
    }
    for (i, v) in [-0.0_f64, -4.0].iter().enumerate() {
        rw[48 + i * 8..48 + (i + 1) * 8].copy_from_slice(&v.to_le_bytes());
    }
    for (i, v) in [0.0_f64, 0.25].iter().enumerate() {
        rw[64 + i * 8..64 + (i + 1) * 8].copy_from_slice(&v.to_le_bytes());
    }
    for (i, v) in [4.0_f32, 9.0, 16.0, -1.0].iter().enumerate() {
        rw[80 + i * 4..80 + (i + 1) * 4].copy_from_slice(&v.to_le_bytes());
    }

    let mut code = vec![
        0xBF, 0x00, 0x20, 0x40, 0x00, // mov edi, 0x402000
        0x31, 0xDB, // xor ebx, ebx (mismatch mask)
        0xC5, 0xFC, 0x10, 0x07, // vmovupd ymm0, [rdi]        ([4, 9, 100, 121])
        0xC5, 0xFC, 0x10, 0x0F, // vmovupd ymm1, [rdi]        ([4, 9, 100, 121])
        0xC5, 0xFC, 0x10, 0x2F, // vmovupd ymm5, [rdi]        (pre-populate upper 128 of ymm5)
        0x66, 0x0F, 0x51,
        0xC1, // sqrtpd xmm0, xmm1          (reg-reg, preserves upper 128 of ymm0)
        0xC5, 0xFC, 0x11, 0x87, 0x80, 0x00, 0x00, 0x00, // vmovupd [rdi+128], ymm0
        0x66, 0x0F, 0x51, 0x57, 0x20, // sqrtpd xmm2, [rdi+32]      (mem operand)
        0x66, 0x0F, 0x11, 0x97, 0xA0, 0x00, 0x00, 0x00, // movupd [rdi+160], xmm2
        0x66, 0x0F, 0x51, 0x5F, 0x30, // sqrtpd xmm3, [rdi+48]      (mem: -0.0, -4.0)
        0x66, 0x0F, 0x11, 0x9F, 0xB0, 0x00, 0x00, 0x00, // movupd [rdi+176], xmm3
        0x66, 0x0F, 0x51, 0x67, 0x40, // sqrtpd xmm4, [rdi+64]      (mem: +0.0, 0.25)
        0x66, 0x0F, 0x11, 0xA7, 0xC0, 0x00, 0x00, 0x00, // movupd [rdi+192], xmm4
        0xC5, 0xF9, 0x51,
        0xE9, // vsqrtpd xmm5, xmm1         (VEX 128-bit zeros upper 128 of ymm5)
        0xC5, 0xFC, 0x11, 0xAF, 0xE0, 0x00, 0x00, 0x00, // vmovupd [rdi+224], ymm5
        0xC5, 0xFD, 0x51, 0xF1, // vsqrtpd ymm6, ymm1         (VEX 256-bit)
        0xC5, 0xFC, 0x11, 0xB7, 0x00, 0x01, 0x00, 0x00, // vmovupd [rdi+256], ymm6
        0x0F, 0x51, 0x7F, 0x50, // sqrtps xmm7, [rdi+80]      (mem 4 x f32)
        0x0F, 0x11, 0xBF, 0x20, 0x01, 0x00, 0x00, // movups [rdi+288], xmm7
    ];

    fn check_u64(code: &mut Vec<u8>, disp: i32, expected: u64, bit: u32) {
        code.extend_from_slice(&[0x48, 0xB8]); // mov rax, imm64
        code.extend_from_slice(&expected.to_le_bytes());
        code.extend_from_slice(&[0x48, 0x39, 0x87]); // cmp [rdi + disp32], rax
        code.extend_from_slice(&disp.to_le_bytes());
        code.extend_from_slice(&[0x74, 0x06]); // je +6
        code.extend_from_slice(&[0x81, 0xCB]); // or ebx, imm32
        code.extend_from_slice(&(1u32 << bit).to_le_bytes());
    }
    fn check_u32(code: &mut Vec<u8>, disp: i32, expected: u32, bit: u32) {
        code.extend_from_slice(&[0xB8]); // mov eax, imm32
        code.extend_from_slice(&expected.to_le_bytes());
        code.extend_from_slice(&[0x39, 0x87]); // cmp [rdi + disp32], eax
        code.extend_from_slice(&disp.to_le_bytes());
        code.extend_from_slice(&[0x74, 0x06]); // je +6
        code.extend_from_slice(&[0x81, 0xCB]); // or ebx, imm32
        code.extend_from_slice(&(1u32 << bit).to_le_bytes());
    }

    // Non-VEX sqrtpd xmm0, xmm1: [2.0, 3.0] and upper 128 bits preserved [100.0, 121.0].
    check_u64(&mut code, 128, 2.0_f64.to_bits(), 0);
    check_u64(&mut code, 136, 3.0_f64.to_bits(), 1);
    check_u64(&mut code, 144, 100.0_f64.to_bits(), 2);
    check_u64(&mut code, 152, 121.0_f64.to_bits(), 3);
    // Memory sqrtpd xmm2, [rdi+32]: [4.0, 5.0].
    check_u64(&mut code, 160, 4.0_f64.to_bits(), 4);
    check_u64(&mut code, 168, 5.0_f64.to_bits(), 5);
    // Edge inputs: -0.0 preserves sign bit, -4.0 produces NaN.
    check_u64(&mut code, 176, (-0.0_f64).to_bits(), 6);
    // ucomisd xmm0, [rdi+184] -> jp if NaN
    code.extend_from_slice(&[0x66, 0x0F, 0x2E, 0x87]);
    code.extend_from_slice(&184i32.to_le_bytes());
    code.extend_from_slice(&[0x7A, 0x06]); // jp +6
    code.extend_from_slice(&[0x81, 0xCB]);
    code.extend_from_slice(&(1u32 << 7).to_le_bytes());
    // Zero / fractional positive inputs: +0.0, 0.5.
    check_u64(&mut code, 192, 0.0_f64.to_bits(), 8);
    check_u64(&mut code, 200, 0.5_f64.to_bits(), 9);
    // VEX vsqrtpd xmm5, xmm1: [2.0, 3.0] and upper 128 bits zeroed.
    check_u64(&mut code, 224, 2.0_f64.to_bits(), 10);
    check_u64(&mut code, 232, 3.0_f64.to_bits(), 11);
    check_u64(&mut code, 240, 0, 12);
    check_u64(&mut code, 248, 0, 13);
    // VEX vsqrtpd ymm6, ymm1: [2.0, 3.0, 10.0, 11.0].
    check_u64(&mut code, 256, 2.0_f64.to_bits(), 14);
    check_u64(&mut code, 264, 3.0_f64.to_bits(), 15);
    check_u64(&mut code, 272, 10.0_f64.to_bits(), 16);
    check_u64(&mut code, 280, 11.0_f64.to_bits(), 17);
    // Packed sqrtps xmm7, [rdi+80]: [2.0f, 3.0f, 4.0f, NaN].
    check_u32(&mut code, 288, 2.0_f32.to_bits(), 18);
    check_u32(&mut code, 292, 3.0_f32.to_bits(), 19);
    check_u32(&mut code, 296, 4.0_f32.to_bits(), 20);
    // ucomiss xmm0, [rdi+300] -> jp if NaN
    code.extend_from_slice(&[0x0F, 0x2E, 0x87]);
    code.extend_from_slice(&300i32.to_le_bytes());
    code.extend_from_slice(&[0x7A, 0x06]); // jp +6
    code.extend_from_slice(&[0x81, 0xCB]);
    code.extend_from_slice(&(1u32 << 21).to_le_bytes());

    // If ebx == 0, return 42; else return 1 + lowest failing bit index.
    code.extend_from_slice(&[
        0xB8, 0x2A, 0x00, 0x00, 0x00, // mov eax, 42
        0x85, 0xDB, // test ebx, ebx
        0x74, 0x05, // jz +5
        0x0F, 0xBC, 0xC3, // bsf eax, ebx
        0xFF, 0xC0, // inc eax
        0xC3, // ret
    ]);

    let img = LoadedImage {
        phdr: None,
        format: BinaryFormat::Elf64X86_64,
        entry_pc: 0x40_1000,
        image_base: 0x40_0000,
        segments: vec![
            Segment {
                vaddr: 0x40_1000,
                memsz: code.len() as u64,
                data: code,
                flags: 5,
            },
            Segment {
                vaddr: 0x40_2000,
                memsz: rw.len() as u64,
                data: rw,
                flags: 6,
            },
        ],
        imports: Vec::new(),
        stub_map: BTreeMap::new(),
    };
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift sqrtpd/vsqrtpd/sqrtps");
    assert!(lifted.unimplemented_pcs.is_empty());

    let res = evaluate(&lifted.program, &EvalOptions::default()).expect("eval sqrtpd");
    assert_eq!(res.fault, None);
    assert_eq!(res.status, 42, "failed check #{}", res.status);
}

#[test]
fn lifts_cdogs_sdl_sqrtpd_block_without_unimplemented_when_present() {
    let cdogs_path = Path::new(
        "/home/etamania/canopus-external/cdogs-2.3.2/C-Dogs.SDL-2.3.2-win64/bin/cdogs-sdl.exe",
    );
    if !cdogs_path.is_file() {
        return;
    }
    let bytes = std::fs::read(cdogs_path).expect("read cdogs-sdl.exe");
    let mut img = load_binary(&bytes).expect("load cdogs-sdl.exe");
    img.entry_pc = 0x1_400a_c2b5;

    let lifted = lift_image(&img, &LiftConfig::default())
        .expect("cdogs-sdl.exe block at 0x1400ac2b5 should lift cleanly");
    assert!(
        lifted.unimplemented_pcs.is_empty(),
        "unexpected unimplemented PCs: {:?}",
        lifted.unimplemented_pcs
    );
    let has_vfp_sqrt = lifted.program.blocks.iter().any(|b| {
        b.effects.iter().any(|e| {
            matches!(
                e,
                chimera_ir::Effect::VFpSqrt {
                    elem_bits: 64,
                    width: 128,
                    ..
                }
            )
        })
    });
    assert!(
        has_vfp_sqrt,
        "expected Effect::VFpSqrt(64, 128) at 0x1400ac2b5"
    );
}
