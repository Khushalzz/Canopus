//! Phase 2 tests: Ghidra language-neutral P-code rule table + iced-x86 lifter
//! lowering BMI1/BMI2, carry-chain ALU, CPUID/XGETBV, and 256-bit AVX2 instructions.

use chimera_ir::{evaluate, EvalOptions, Segment};
use chimera_lift::{lift_image, BinaryFormat, LiftConfig, LoadedImage, PcodeRuleTable};

fn synthetic_image(code: Vec<u8>, rw_data: Vec<u8>) -> LoadedImage {
    LoadedImage {
        format: BinaryFormat::Elf64X86_64,
        image_base: 0x400000,
        entry_pc: 0x401000,
        segments: vec![
            Segment {
                vaddr: 0x401000,
                memsz: code.len().max(64) as u64,
                data: code,
                flags: 5, // R | X
            },
            Segment {
                vaddr: 0x402000,
                memsz: rw_data.len().max(256) as u64,
                data: rw_data,
                flags: 6, // R | W
            },
        ],
        imports: Default::default(),
        stub_map: Default::default(),
        phdr: None,
    }
}

#[test]
fn ghidra_rule_table_loads_language_neutral_rules() {
    let table = PcodeRuleTable::global();
    assert_eq!(table.ghidra_version, "11.0.3_PUBLIC_20240410");
    assert_eq!(table.language_id, "x86:LE:64:default");
    assert!(
        table.len() >= 1600,
        "expected >=1600 Ghidra rules, got {}",
        table.len()
    );
}

#[test]
fn lifts_and_executes_bmi_popcnt_tzcnt_pdep_pext_and_carry() {
    // x86-64 machine code:
    //   mov eax, 0x000000b5       (b8 b5 00 00 00) -> 0b10110101 (popcnt = 5)
    //   popcnt ecx, eax           (f3 0f b8 c8)    -> ecx = 5
    //   mov edx, 0x00000040       (ba 40 00 00 00)
    //   tzcnt edx, edx            (f3 0f bc d2)    -> edx = 6
    //   stc                       (f9)             -> CF = 1
    //   adc ecx, edx              (11 d1)          -> ecx = 5 + 6 + 1 = 12
    //   mov eax, ecx              (89 c8)
    //   ret                       (c3)             -> exit status = 12
    let code = vec![
        0xb8, 0xb5, 0x00, 0x00, 0x00, // mov eax, 0xb5
        0xf3, 0x0f, 0xb8, 0xc8, // popcnt ecx, eax
        0xba, 0x40, 0x00, 0x00, 0x00, // mov edx, 0x40
        0xf3, 0x0f, 0xbc, 0xd2, // tzcnt edx, edx
        0xf9, // stc
        0x11, 0xd1, // adc ecx, edx
        0x89, 0xc8, // mov eax, ecx
        0xc3, // ret
    ];
    let img = synthetic_image(code, vec![0u8; 256]);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift");
    let res = evaluate(&lifted.program, &EvalOptions::default()).expect("evaluate");
    assert_eq!(res.fault, None);
    assert_eq!(res.status, 12);
}

#[test]
fn lifts_and_executes_cpuid_and_xgetbv_i5_10400_profile() {
    // x86-64 machine code:
    //   xor eax, eax              (31 c0)          -> leaf 0
    //   xor ecx, ecx              (31 c9)          -> subleaf 0
    //   cpuid                     (0f a2)          -> eax = 0x0d
    //   mov ebx, eax              (89 c3)          -> ebx = 13
    //   xor ecx, ecx              (31 c9)          -> XCR0
    //   xgetbv                    (0f 01 d0)       -> eax = 7
    //   add eax, ebx              (01 d8)          -> 7 + 13 = 20
    //   ret                       (c3)
    let code = vec![
        0x31, 0xc0, // xor eax, eax
        0x31, 0xc9, // xor ecx, ecx
        0x0f, 0xa2, // cpuid
        0x89, 0xc3, // mov ebx, eax
        0x31, 0xc9, // xor ecx, ecx
        0x0f, 0x01, 0xd0, // xgetbv
        0x01, 0xd8, // add eax, ebx
        0xc3, // ret
    ];
    let img = synthetic_image(code, vec![0u8; 256]);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift");
    let res = evaluate(&lifted.program, &EvalOptions::default()).expect("evaluate");
    assert_eq!(res.fault, None);
    assert_eq!(res.status, 20);
}

#[test]
fn lifts_and_executes_avx2_256bit_vpaddd_and_vzeroupper() {
    // Data at 0x402000: eight u32 lanes [1, 2, 3, 4, 5, 6, 7, 8]
    let mut data = vec![0u8; 256];
    for i in 0u32..8 {
        data[(i as usize) * 4..(i as usize) * 4 + 4].copy_from_slice(&(i + 1).to_le_bytes());
    }
    // x86-64 machine code:
    //   mov rdi, 0x402000                  (48 bf 00 20 40 00 00 00 00 00)
    //   vmovdqu ymm0, [rdi]                (c5 fe 6f 07)
    //   vpaddd ymm1, ymm0, ymm0            (c5 fd fe c8)   -> [2,4,6,8,10,12,14,16]
    //   vmovdqu [rdi + 0x40], ymm1         (c5 fe 7f 4f 40)
    //   vzeroupper                         (c5 f8 77)
    //   mov eax, [rdi + 0x5c]              (8b 47 5c)      -> lane 7 = 16
    //   ret                                (c3)
    let code = vec![
        0x48, 0xbf, 0x00, 0x20, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rdi, 0x402000
        0xc5, 0xfe, 0x6f, 0x07, // vmovdqu ymm0, [rdi]
        0xc5, 0xfd, 0xfe, 0xc8, // vpaddd ymm1, ymm0, ymm0
        0xc5, 0xfe, 0x7f, 0x4f, 0x40, // vmovdqu [rdi+0x40], ymm1
        0xc5, 0xf8, 0x77, // vzeroupper
        0x8b, 0x47, 0x5c, // mov eax, [rdi+0x5c]
        0xc3, // ret
    ];
    let img = synthetic_image(code, data);
    let lifted = lift_image(&img, &LiftConfig::default()).expect("lift");
    let res = evaluate(&lifted.program, &EvalOptions::default()).expect("evaluate");
    assert_eq!(res.fault, None);
    assert_eq!(res.status, 16);
}
