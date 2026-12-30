#![allow(clippy::useless_vec)]
//! End-to-end native Cranelift AOT backend verification:
//! x86-64 machine code -> `chimera-lift` -> `chimera-opt` -> `compile_aarch64_object`
//! -> `link_aarch64_binary` -> native ELF64 AArch64 -> executed under `qemu-aarch64`
//! and compared directly against the `chimera-ir` interpreter oracle.

use chimera_codegen::{compile_aarch64_object, link_aarch64_binary, CraneliftConfig};
use chimera_ir::{
    evaluate, Atom, Block, Effect, EvalOptions, Key, Program, RegDecl, Segment, Stack, Terminator,
    Ty, Value,
};
use chimera_lift::{lift_image, BinaryFormat, LiftConfig, LoadedImage};
use chimera_opt::optimize_program;
use std::path::{Path, PathBuf};
use std::process::Command;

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

fn find_zig_cc() -> Option<String> {
    let candidates = ["/usr/local/lib/python3.11/dist-packages/ziglang/zig", "zig"];
    for cand in candidates {
        if Path::new(cand).exists()
            || Command::new(cand)
                .arg("version")
                .output()
                .is_ok_and(|o| o.status.success())
        {
            return Some(cand.to_string());
        }
    }
    None
}

fn find_aarch64_cc() -> Option<String> {
    if Command::new("aarch64-linux-gnu-gcc")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return Some("aarch64-linux-gnu-gcc".to_string());
    }
    find_zig_cc()
}

fn find_qemu_aarch64() -> Option<String> {
    for cand in ["/usr/bin/qemu-aarch64", "qemu-aarch64"] {
        if Path::new(cand).exists()
            || Command::new(cand)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        {
            return Some(cand.to_string());
        }
    }
    None
}

fn assert_aarch64_elf(bytes: &[u8], expected_e_type: u16) {
    assert!(bytes.len() >= 64, "ELF too short");
    assert_eq!(&bytes[0..4], b"\x7fELF", "not an ELF file");
    assert_eq!(bytes[4], 2, "expected ELFCLASS64");
    assert_eq!(bytes[5], 1, "expected little-endian ELFDATA2LSB");
    let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
    assert_eq!(e_type, expected_e_type, "unexpected ELF e_type");
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    assert_eq!(e_machine, 183, "expected EM_AARCH64 (183), got {e_machine}");
}

fn compile_link_and_run_aarch64(name: &str, prog: &Program) -> (i32, Vec<u8>) {
    let (opt_prog, _) = optimize_program(prog);
    let artifact = compile_aarch64_object(&opt_prog, &CraneliftConfig::default())
        .expect("Cranelift AArch64 compilation should succeed");
    assert_aarch64_elf(&artifact.object_bytes, 1 /* ET_REL */);

    let zig = find_zig_cc().expect("zig cross-linker required for Cranelift E2E test");
    let qemu = find_qemu_aarch64().expect("qemu-aarch64 required for Cranelift E2E test");

    let out_dir = std::env::temp_dir().join("chimera_cranelift_e2e");
    std::fs::create_dir_all(&out_dir).expect("create temp dir");
    let bin_path: PathBuf = out_dir.join(format!("{name}_{}", std::process::id()));
    let _ = std::fs::remove_file(&bin_path);

    link_aarch64_binary(&artifact, &bin_path, &zig, false)
        .expect("Cranelift AArch64 link should succeed");
    let bin_bytes = std::fs::read(&bin_path).expect("read linked AArch64 binary");
    assert_aarch64_elf(&bin_bytes, 2 /* ET_EXEC */);

    let run = Command::new(&qemu)
        .arg(&bin_path)
        .output()
        .expect("execute compiled AArch64 binary under qemu-aarch64");
    let _ = std::fs::remove_file(&bin_path);

    let code = run
        .status
        .code()
        .unwrap_or_else(|| panic!("qemu-aarch64 terminated by signal: {:?}", run.status));
    if code == 124 || code == 125 {
        panic!(
            "AArch64 binary trapped with exit {code}: stderr={}",
            String::from_utf8_lossy(&run.stderr)
        );
    }
    (code, run.stdout)
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "Linux ELF execution requires qemu-user; mandatory on both Linux CI runners"
)]
fn cranelift_e2e_loop_and_call_matches_interpreter() {
    // x86-64:
    //   0x401000: mov edi, 10        (bf 0a 00 00 00)
    //   0x401005: call sum_to_n      (e8 01 00 00 00) -> 0x40100b
    //   0x40100a: ret                (c3)
    //   sum_to_n (0x40100b):
    //   0x40100b: xor eax, eax       (31 c0)
    //   loop (0x40100d):
    //   0x40100d: add eax, edi       (01 f8)
    //   0x40100f: sub edi, 1         (83 ef 01)
    //   0x401012: jnz loop           (75 f9)
    //   0x401014: ret                (c3)
    let code = vec![
        0xbf, 0x0a, 0x00, 0x00, 0x00, // mov edi, 10
        0xe8, 0x01, 0x00, 0x00, 0x00, // call +1
        0xc3, // ret
        0x31, 0xc0, // xor eax, eax
        0x01, 0xf8, // add eax, edi
        0x83, 0xef, 0x01, // sub edi, 1
        0x75, 0xf9, // jnz -7
        0xc3, // ret
    ];
    let lifted = lift_image(
        &synthetic_image(code.to_vec(), vec![0; 64]),
        &LiftConfig::default(),
    )
    .expect("lift loop+call");
    let oracle = evaluate(&lifted.program, &EvalOptions::default()).expect("interp oracle");
    assert_eq!(oracle.status, 55);

    let (native_status, _) = compile_link_and_run_aarch64("loop_call", &lifted.program);
    assert_eq!(native_status, i32::from(oracle.status));
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "Linux ELF execution requires qemu-user; mandatory on both Linux CI runners"
)]
fn cranelift_e2e_bmi_adc_cpuid_xgetbv_matches_interpreter() {
    // x86-64:
    //   mov eax, 0xb5                -> popcnt = 5
    //   popcnt ecx, eax              -> ecx = 5
    //   mov edx, 0x40                -> tzcnt = 6
    //   tzcnt edx, edx               -> edx = 6
    //   stc                          -> CF = 1
    //   adc ecx, edx                 -> ecx = 12
    //   mov r8d, ecx                 -> r8d = 12
    //   mov eax, 7; xor ecx, ecx; cpuid  -> ebx bit 5 (AVX2) = 1
    //   shr ebx, 5; and ebx, 1       -> ebx = 1
    //   add r8d, ebx                 -> r8d = 13
    //   xor ecx, ecx; xgetbv         -> eax = 7 (XCR0: x87|SSE|AVX)
    //   add eax, r8d                 -> eax = 20
    //   ret
    let code = vec![
        0xb8, 0xb5, 0x00, 0x00, 0x00, // mov eax, 0xb5
        0xf3, 0x0f, 0xb8, 0xc8, // popcnt ecx, eax
        0xba, 0x40, 0x00, 0x00, 0x00, // mov edx, 0x40
        0xf3, 0x0f, 0xbc, 0xd2, // tzcnt edx, edx
        0xf9, // stc
        0x11, 0xd1, // adc ecx, edx
        0x41, 0x89, 0xc8, // mov r8d, ecx
        0xb8, 0x07, 0x00, 0x00, 0x00, // mov eax, 7
        0x31, 0xc9, // xor ecx, ecx
        0x0f, 0xa2, // cpuid
        0xc1, 0xeb, 0x05, // shr ebx, 5
        0x83, 0xe3, 0x01, // and ebx, 1
        0x41, 0x01, 0xd8, // add r8d, ebx
        0x31, 0xc9, // xor ecx, ecx
        0x0f, 0x01, 0xd0, // xgetbv
        0x44, 0x01, 0xc0, // add eax, r8d
        0xc3, // ret
    ];
    let lifted = lift_image(
        &synthetic_image(code.to_vec(), vec![0; 64]),
        &LiftConfig::default(),
    )
    .expect("lift bmi+cpuid");
    let oracle = evaluate(&lifted.program, &EvalOptions::default()).expect("interp oracle");
    assert_eq!(oracle.status, 20);

    let (native_status, _) = compile_link_and_run_aarch64("bmi_cpuid", &lifted.program);
    assert_eq!(native_status, i32::from(oracle.status));
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "Linux ELF execution requires qemu-user; mandatory on both Linux CI runners"
)]
fn cranelift_e2e_avx2_256bit_and_vzeroupper_matches_interpreter() {
    // rw_data at 0x402000:
    //   [0..32]  = [1, 2, 3, 4, 5, 6, 7, 8] (u32 LE)
    //   [32..64] = [10, 10, 10, 10, 10, 10, 10, 10] (u32 LE)
    //   vpaddd ymm0, ymm0, ymm1 -> [11, 12, 13, 14, 15, 16, 17, 18]
    //   vmovdqu [rdi+64], ymm0
    //   vzeroupper
    //   return lane 0 + lane 7 = 11 + 18 = 29
    let mut rw = vec![0u8; 128];
    for i in 0..8u32 {
        rw[i as usize * 4..i as usize * 4 + 4].copy_from_slice(&(i + 1).to_le_bytes());
        rw[32 + i as usize * 4..32 + i as usize * 4 + 4].copy_from_slice(&10u32.to_le_bytes());
    }
    let code = vec![
        0xbf, 0x00, 0x20, 0x40, 0x00, // mov edi, 0x402000
        0xc5, 0xfe, 0x6f, 0x07, // vmovdqu ymm0, [rdi]
        0xc5, 0xfe, 0x6f, 0x4f, 0x20, // vmovdqu ymm1, [rdi+32]
        0xc5, 0xfd, 0xfe, 0xc1, // vpaddd ymm0, ymm0, ymm1
        0xc5, 0xfe, 0x7f, 0x47, 0x40, // vmovdqu [rdi+64], ymm0
        0xc5, 0xf8, 0x77, // vzeroupper
        0x8b, 0x47, 0x40, // mov eax, [rdi+64]   (lane 0 = 11)
        0x8b, 0x4f, 0x5c, // mov ecx, [rdi+92]   (lane 7 = 18)
        0x01, 0xc8, // add eax, ecx        (11 + 18 = 29)
        0xc3, // ret
    ];
    let lifted = lift_image(&synthetic_image(code, rw), &LiftConfig::default()).expect("lift avx2");
    let oracle = evaluate(&lifted.program, &EvalOptions::default()).expect("interp oracle");
    assert_eq!(oracle.status, 29);

    let (native_status, _) = compile_link_and_run_aarch64("avx2_vpaddd", &lifted.program);
    assert_eq!(native_status, i32::from(oracle.status));
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "Linux ELF execution requires qemu-user; mandatory on both Linux CI runners"
)]
fn cranelift_e2e_linux_syscall_write_and_exit() {
    use chimera_ir::{Atom, Block, ConstValue, Key, RegDecl, Terminator, Ty};

    let mut rw = vec![0u8; 64];
    rw[0..3].copy_from_slice(b"OK\n");
    let entry = Key {
        pc: 0x401000,
        context: vec![],
    };
    let next_k = Key {
        pc: 0x401010,
        context: vec![],
    };
    let blocks = vec![
        Block {
            key: entry.clone(),
            effects: vec![],
            terminator: Terminator::Syscall {
                service: "write".into(),
                args: vec![
                    Atom::Const {
                        ty: Ty::Bits(64),
                        value: ConstValue::Int(1),
                    },
                    Atom::Const {
                        ty: Ty::Bits(64),
                        value: ConstValue::Int(0x402000),
                    },
                    Atom::Const {
                        ty: Ty::Bits(64),
                        value: ConstValue::Int(3),
                    },
                ],
                result_reg: "rax".into(),
                next: next_k.clone(),
                set_regs: vec![],
                undef_regs: vec![],
                undef_flags: vec![],
            },
        },
        Block {
            key: next_k,
            effects: vec![],
            terminator: Terminator::Exit {
                status: Atom::Const {
                    ty: Ty::Bits(64),
                    value: ConstValue::Int(7),
                },
            },
        },
    ];
    let prog = Program {
        entry,
        registers: vec![
            RegDecl {
                name: "rax".into(),
                width: 64,
            },
            RegDecl {
                name: "rsp".into(),
                width: 64,
            },
        ],
        vector_registers: vec![],
        segments: vec![Segment {
            vaddr: 0x402000,
            memsz: 64,
            data: rw,
            flags: 6,
        }],
        stack: None,
        initial_regs: vec![],
        initial_flags: vec![],
        initial_vectors: vec![],
        process_entry: None,
        blocks,
        linux_runtime: true,
        permitted_dirs: vec![],
        external_stubs: vec![],
        guest_imports: vec![],
        init_array: vec![],
        initial_fs_base: 0,
        plugin_modules: vec![],
    };

    let (native_status, stdout) = compile_link_and_run_aarch64("syscall_write", &prog);
    assert_eq!(native_status, 7);
    assert_eq!(stdout, b"OK\n");
}

#[test]
fn cranelift_android_pic_object_emits_valid_aarch64_elf() {
    let code = vec![0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3]; // mov eax, 42; ret
    let lifted = lift_image(
        &synthetic_image(code.to_vec(), vec![0; 64]),
        &LiftConfig::default(),
    )
    .expect("lift simple");
    let cfg = CraneliftConfig {
        android: true,
        opt_level: "speed",
        ..Default::default()
    };
    let artifact =
        compile_aarch64_object(&lifted.program, &cfg).expect("compile Android PIC object");
    assert_eq!(artifact.target_triple, "aarch64-linux-android");
    assert_aarch64_elf(&artifact.object_bytes, 1 /* ET_REL */);
    assert!(artifact.runtime_c.contains("int main("));
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "Linux ELF execution requires qemu-user; mandatory on both Linux CI runners"
)]
fn cranelift_e2e_scalar_f32_imul_idiv_rep_stos_matches_interpreter() {
    // Exercises newly added iced_lower.rs scalar SSE/SSE2 f32/f64 + integer + rep stosq + repz ret:
    //   mov eax, 7; cvtsi2ss xmm0, eax
    //   mov ecx, 3; cvtsi2ss xmm1, ecx
    //   mulss xmm0, xmm1         -> 21.0f
    //   cvtss2sd xmm0, xmm0      -> 21.0d
    //   addsd xmm0, xmm0         -> 42.0d
    //   cvtsd2ss xmm0, xmm0      -> 42.0f
    //   cvttss2si eax, xmm0      -> 42
    //   imul eax, eax, 2         -> 84
    //   neg eax                  -> -84
    //   cdq; mov ecx, -4; idiv ecx -> 21
    //   lea rdi, [0x402000]; mov rcx, 2; mov rdx, rax; mov eax, 9; rep stosq; mov eax, edx
    //   add eax, [0x402008]      -> 21 + 9 = 30
    //   repz ret
    let code = vec![
        0xb8, 0x07, 0x00, 0x00, 0x00, // mov eax, 7
        0xf3, 0x0f, 0x2a, 0xc0, // cvtsi2ss xmm0, eax
        0xb9, 0x03, 0x00, 0x00, 0x00, // mov ecx, 3
        0xf3, 0x0f, 0x2a, 0xc9, // cvtsi2ss xmm1, ecx
        0xf3, 0x0f, 0x59, 0xc1, // mulss xmm0, xmm1
        0xf3, 0x0f, 0x5a, 0xc0, // cvtss2sd xmm0, xmm0
        0xf2, 0x0f, 0x58, 0xc0, // addsd xmm0, xmm0
        0xf2, 0x0f, 0x5a, 0xc0, // cvtsd2ss xmm0, xmm0
        0xf3, 0x0f, 0x2c, 0xc0, // cvttss2si eax, xmm0
        0x6b, 0xc0, 0x02, // imul eax, eax, 2
        0xf7, 0xd8, // neg eax
        0x99, // cdq
        0xb9, 0xfc, 0xff, 0xff, 0xff, // mov ecx, -4
        0xf7, 0xf9, // idiv ecx
        0x89, 0xc2, // mov edx, eax
        0xbf, 0x00, 0x20, 0x40, 0x00, // mov edi, 0x402000
        0xb9, 0x02, 0x00, 0x00, 0x00, // mov ecx, 2
        0xb8, 0x09, 0x00, 0x00, 0x00, // mov eax, 9
        0xf3, 0x48, 0xab, // rep stosq
        0x89, 0xd0, // mov eax, edx
        0x03, 0x05, 0x00, 0x00, 0x00, 0x00, // dummy replaced below
        0xf3, 0xc3, // repz ret
    ];
    // Fix RIP-relative disp for add eax, [0x402008] (at 0x401049, next=0x40104f) -> disp = 0x402008 - 0x40104f
    let mut code = code;
    let disp_pos = code.len() - 6;
    let next_rip = 0x401000u64 + (disp_pos as u64) + 4;
    let disp = (0x402008i64 - next_rip as i64) as i32;
    code[disp_pos..disp_pos + 4].copy_from_slice(&disp.to_le_bytes());

    let lifted = lift_image(
        &synthetic_image(code.to_vec(), vec![0; 64]),
        &LiftConfig::default(),
    )
    .expect("lift star-like scalar f32/int/rep stosq");
    let oracle = evaluate(&lifted.program, &EvalOptions::default()).expect("interp oracle");
    assert_eq!(oracle.status, 30);

    let (native_status, _) = compile_link_and_run_aarch64("star_ops", &lifted.program);
    assert_eq!(native_status, i32::from(oracle.status));
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "Linux ELF execution requires qemu-user"
)]
fn cranelift_e2e_multi_region_modular_execution_matches_interpreter() {
    // 10-block program with loop + cross-region jumps compiled with region_budget = 2
    // so multiple independent Cranelift region functions + `.Lchimera_pc_table` O(log N)
    // binary-search trampoline are exercised end-to-end on AArch64 under QEMU.
    let mut blocks = Vec::new();
    // Block 0: rax = 0, rcx = 10 -> goto block 1
    blocks.push(Block {
        key: Key {
            pc: 0x401000,
            context: vec![],
        },
        effects: vec![
            Effect::WriteReg {
                reg: "rax".into(),
                src: Atom::int(0, 64),
                policy: "replace".into(),
                lsb: 0,
            },
            Effect::WriteReg {
                reg: "rcx".into(),
                src: Atom::int(10, 64),
                policy: "replace".into(),
                lsb: 0,
            },
        ],
        terminator: Terminator::Goto {
            target: Key {
                pc: 0x401010,
                context: vec![],
            },
        },
    });
    // Blocks 1..=8: chain across regions adding 1..=8 to rax via loop
    for i in 1u64..=8 {
        let pc = 0x401000 + i * 0x10;
        let next_pc = 0x401000 + (i + 1) * 0x10;
        blocks.push(Block {
            key: Key {
                pc,
                context: vec![],
            },
            effects: vec![
                Effect::ReadReg {
                    out: Value {
                        id: 0,
                        ty: Ty::Bits(64),
                    },
                    reg: "rax".into(),
                    lsb: 0,
                },
                Effect::Alu {
                    out: Value {
                        id: 1,
                        ty: Ty::Bits(64),
                    },
                    alu: "add".into(),
                    lhs: Atom::Value {
                        id: 0,
                        ty: Ty::Bits(64),
                    },
                    rhs: Atom::int(i, 64),
                    flags: vec![],
                },
                Effect::WriteReg {
                    reg: "rax".into(),
                    src: Atom::Value {
                        id: 1,
                        ty: Ty::Bits(64),
                    },
                    policy: "replace".into(),
                    lsb: 0,
                },
            ],
            terminator: Terminator::Goto {
                target: Key {
                    pc: next_pc,
                    context: vec![],
                },
            },
        });
    }
    // Block 9: decrement rcx, if rcx != 0 loop back to block 1, else exit(rax)
    blocks.push(Block {
        key: Key {
            pc: 0x401090,
            context: vec![],
        },
        effects: vec![
            Effect::ReadReg {
                out: Value {
                    id: 0,
                    ty: Ty::Bits(64),
                },
                reg: "rcx".into(),
                lsb: 0,
            },
            Effect::Alu {
                out: Value {
                    id: 1,
                    ty: Ty::Bits(64),
                },
                alu: "sub".into(),
                lhs: Atom::Value {
                    id: 0,
                    ty: Ty::Bits(64),
                },
                rhs: Atom::int(1, 64),
                flags: vec![(
                    "zero".into(),
                    Value {
                        id: 2,
                        ty: Ty::Bool,
                    },
                )],
            },
            Effect::WriteReg {
                reg: "rcx".into(),
                src: Atom::Value {
                    id: 1,
                    ty: Ty::Bits(64),
                },
                policy: "replace".into(),
                lsb: 0,
            },
        ],
        terminator: Terminator::Branch {
            cond: Atom::Value {
                id: 2,
                ty: Ty::Bool,
            },
            yes: Key {
                pc: 0x4010a0,
                context: vec![],
            },
            no: Key {
                pc: 0x401010,
                context: vec![],
            },
        },
    });
    // Block 10: exit(rax & 0xff) -> 10 * 36 = 360 -> 360 & 0xff = 104
    blocks.push(Block {
        key: Key {
            pc: 0x4010a0,
            context: vec![],
        },
        effects: vec![Effect::ReadReg {
            out: Value {
                id: 0,
                ty: Ty::Bits(64),
            },
            reg: "rax".into(),
            lsb: 0,
        }],
        terminator: Terminator::Exit {
            status: Atom::Value {
                id: 0,
                ty: Ty::Bits(64),
            },
        },
    });

    let prog = Program {
        entry: Key {
            pc: 0x401000,
            context: vec![],
        },
        registers: vec![
            RegDecl {
                name: "rax".into(),
                width: 64,
            },
            RegDecl {
                name: "rcx".into(),
                width: 64,
            },
            RegDecl {
                name: "rsp".into(),
                width: 64,
            },
        ],
        initial_regs: vec![("rsp".into(), 0x7fff_f000_ff00, u64::MAX)],
        initial_flags: vec![],
        vector_registers: vec![],
        initial_vectors: vec![],
        segments: vec![],
        stack: Some(Stack {
            base: 0x7fff_f000_0000,
            size: 0x10000,
            initial: vec![],
        }),
        blocks,
        linux_runtime: false,
        process_entry: None,
        permitted_dirs: vec![],
        external_stubs: vec![],
        guest_imports: vec![],
        init_array: vec![],
        initial_fs_base: 0,
        plugin_modules: vec![],
    };

    let oracle = evaluate(&prog, &EvalOptions::default()).expect("interp oracle");
    assert_eq!(oracle.status, 104);

    let cfg = CraneliftConfig {
        android: false,
        target: chimera_codegen::NativeTarget::Aarch64Linux,
        opt_level: "speed",
        region_budget: 2,
        cache_dir: None,
        guest_isa: Default::default(),
        jobs: 1,
        proof_reuse_cache: None,
        proof_reuse_timeout_ms: 2000,
        proof_reuse_verifier: None,
    };
    let artifact = compile_aarch64_object(&prog, &cfg).expect("compile multi-region");
    assert!(
        artifact.region_count >= 5,
        "expected >= 5 regions, got {}",
        artifact.region_count
    );
    assert_aarch64_elf(&artifact.object_bytes, 1);

    let zig = find_zig_cc().expect("zig/aarch64 compiler required");
    let out_bin = std::env::temp_dir().join("chimera_v3_multi_region_e2e");
    link_aarch64_binary(&artifact, &out_bin, &zig, false).expect("link multi-region");
    let out = Command::new("qemu-aarch64")
        .arg(&out_bin)
        .output()
        .expect("run qemu-aarch64");
    let _ = std::fs::remove_file(&out_bin);
    assert_eq!(out.status.code(), Some(104));
}

#[test]
fn cranelift_scalability_10k_blocks_modular_aot() {
    let n = 10_000usize;
    let mut blocks = Vec::with_capacity(n);
    for i in 0..n {
        let pc = 0x401000 + (i as u64) * 4;
        let term = if i + 1 < n {
            Terminator::Goto {
                target: Key {
                    pc: pc + 4,
                    context: vec![],
                },
            }
        } else {
            Terminator::Exit {
                status: Atom::int(42, 64),
            }
        };
        blocks.push(Block {
            key: Key {
                pc,
                context: vec![],
            },
            effects: vec![],
            terminator: term,
        });
    }
    let prog = Program {
        entry: Key {
            pc: 0x401000,
            context: vec![],
        },
        registers: vec![
            RegDecl {
                name: "rax".into(),
                width: 64,
            },
            RegDecl {
                name: "rsp".into(),
                width: 64,
            },
        ],
        initial_regs: vec![("rsp".into(), 0x7fff_f000_ff00, u64::MAX)],
        initial_flags: vec![],
        vector_registers: vec![],
        initial_vectors: vec![],
        segments: vec![],
        stack: Some(Stack {
            base: 0x7fff_f000_0000,
            size: 0x10000,
            initial: vec![],
        }),
        blocks,
        linux_runtime: false,
        process_entry: None,
        permitted_dirs: vec![],
        external_stubs: vec![],
        guest_imports: vec![],
        init_array: vec![],
        initial_fs_base: 0,
        plugin_modules: vec![],
    };

    let t0 = std::time::Instant::now();
    let cfg = CraneliftConfig {
        android: false,
        target: chimera_codegen::NativeTarget::Aarch64Linux,
        opt_level: "none",
        region_budget: 256,
        cache_dir: None,
        guest_isa: Default::default(),
        jobs: 1,
        proof_reuse_cache: None,
        proof_reuse_timeout_ms: 2000,
        proof_reuse_verifier: None,
    };
    let artifact = compile_aarch64_object(&prog, &cfg).expect("compile 10k modular blocks");
    let elapsed = t0.elapsed();
    assert_eq!(artifact.block_count, 10_000);
    assert!(artifact.region_count >= 39);
    assert_aarch64_elf(&artifact.object_bytes, 1);
    eprintln!(
        "[V3 scalability] 10,000 blocks -> {} regions, {} bytes .o in {:?}",
        artifact.region_count,
        artifact.object_bytes.len(),
        elapsed
    );
}

#[test]
fn cranelift_e2e_gen4_p6_shift_lea32_avx2_shld_matches_interpreter() {
    // Verifies Gen4 P6 fixes against the reference interpreter on native AArch64:
    // 1. ShiftRegImm ZF update: mov eax, 1; shr eax, 1 -> ZF=1
    // 2. 32-bit LEA zero-extension: mov rax, -1; lea eax, [rax + 1] -> rax == 0 (not 0xffffffff_00000000)
    // 3. Vmovd + Vpbroadcastb + Vpmovmskb (256-bit): 0x80 broadcast -> 0xffffffff -> popcnt == 32
    // 4. Shld: mov eax, 1; mov ebx, 0x80000000; shld eax, ebx, 1 -> eax == 3
    // 5. addr32 call (0x67 e8) -> helper adds 7 -> total 32 + 3 + 7 = 42
    #[rustfmt::skip]
    let code: &[u8] = &[
        // 1. ShiftRegImm ZF check: eax = 1; shr eax, 1; jz +2; mov edi, 99; ret
        0xb8, 0x01, 0x00, 0x00, 0x00,             // mov eax, 1
        0xc1, 0xe8, 0x01,                         // shr eax, 1 (ZF=1)
        0x74, 0x06,                               // je +6
        0xbf, 0x63, 0x00, 0x00, 0x00,             // mov edi, 99
        0xc3,                                     // ret
        // 2. 32-bit LEA zero-extension: mov rax, -1; lea eax, [rax+1]; test rax, rax; jz +6
        0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov rax, -1
        0x8d, 0x40, 0x01,                         // lea eax, [rax + 1] (must zero upper 32 bits!)
        0x48, 0x85, 0xc0,                         // test rax, rax
        0x74, 0x06,                               // je +6
        0xbf, 0x62, 0x00, 0x00, 0x00,             // mov edi, 98
        0xc3,                                     // ret
        // 3. Vmovd + Vpbroadcastb + Vpmovmskb (256-bit) -> popcnt == 32
        0xbe, 0x80, 0x00, 0x00, 0x00,             // mov esi, 0x80
        0xc5, 0xf9, 0x6e, 0xfe,                   // vmovd xmm7, esi
        0xc4, 0xe2, 0x7d, 0x78, 0xff,             // vpbroadcastb ymm7, xmm7
        0xc5, 0xfd, 0xd7, 0xc7,                   // vpmovmskb eax, ymm7 (0xffffffff)
        0xf3, 0x0f, 0xb8, 0xf8,                   // popcnt edi, eax (32)
        // 4. Shld: eax = 1, ebx = 0x80000000, shld eax, ebx, 1 -> eax = 3
        0xb8, 0x01, 0x00, 0x00, 0x00,             // mov eax, 1
        0xbb, 0x00, 0x00, 0x00, 0x80,             // mov ebx, 0x80000000
        0x0f, 0xa4, 0xd8, 0x01,                   // shld eax, ebx, 1 (3)
        0x01, 0xc7,                               // add edi, eax (35)
        // 5. addr32 call +3 -> adds 7 -> eax = 42, then ret
        0x67, 0xe8, 0x03, 0x00, 0x00, 0x00,       // addr32 call +3 (skips mov eax, edi; ret)
        0x89, 0xf8,                               // mov eax, edi
        0xc3,                                     // ret
        // helper: add edi, 7; ret
        0x83, 0xc7, 0x07,                         // add edi, 7
        0xc3,                                     // ret
    ];

    let lifted = lift_image(
        &synthetic_image(code.to_vec(), vec![0; 64]),
        &LiftConfig::default(),
    )
    .expect("lift gen4 p6 test");
    let oracle = evaluate(&lifted.program, &EvalOptions::default()).expect("interp oracle");
    assert_eq!(oracle.status, 42);
    let (native_status, _) = compile_link_and_run_aarch64("gen4_p6_fixes", &lifted.program);
    assert_eq!(native_status, i32::from(oracle.status));
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "Linux ELF execution requires qemu-user; mandatory on both Linux CI runners"
)]
fn cranelift_e2e_sse2_sqrtpd_matches_interpreter() {
    // Verify packed SSE2 sqrtpd across both 64-bit lanes [0..64) and [64..128)
    // for register and memory operands, plus negative/zero edge cases:
    //   rw[0..16]  = [4.0, 9.0]
    //   rw[16..32] = [16.0, 25.0]
    //   rw[32..48] = [-0.0, -4.0]
    //   sqrtpd xmm0, xmm1       -> [2.0, 3.0] -> rw[64..80]
    //   sqrtpd xmm2, [rdi+16]   -> [4.0, 5.0] -> rw[80..96]
    //   sqrtpd xmm3, [rdi+32]   -> [-0.0, NaN] -> rw[96..112]
    //   Return weighted checksum of both lanes from reg + mem + edge checks:
    //     lane0(2)*10 + lane1(3) + mem_lane0(4)*10 + mem_lane1(5) + neg_zero_sign(1) + nan_check(1) = 70
    let mut rw = vec![0u8; 128];
    for (i, v) in [4.0_f64, 9.0, 16.0, 25.0, -0.0, -4.0].iter().enumerate() {
        rw[i * 8..(i + 1) * 8].copy_from_slice(&v.to_le_bytes());
    }
    let code = vec![
        0xbf, 0x00, 0x20, 0x40, 0x00, // mov edi, 0x402000
        0x66, 0x0f, 0x10, 0x0f, // movupd xmm1, [rdi]
        0x66, 0x0f, 0x51, 0xc1, // sqrtpd xmm0, xmm1
        0x66, 0x0f, 0x11, 0x47, 0x40, // movupd [rdi+64], xmm0
        0x66, 0x0f, 0x51, 0x57, 0x10, // sqrtpd xmm2, [rdi+16]
        0x66, 0x0f, 0x11, 0x57, 0x50, // movupd [rdi+80], xmm2
        0x66, 0x0f, 0x51, 0x5f, 0x20, // sqrtpd xmm3, [rdi+32]
        0x66, 0x0f, 0x11, 0x5f, 0x60, // movupd [rdi+96], xmm3
        0xf2, 0x0f, 0x2c, 0x47, 0x40, // cvttsd2si eax, [rdi+64]  (2)
        0x6b, 0xc0, 0x0a, // imul eax, eax, 10         (20)
        0xf2, 0x0f, 0x2c, 0x4f, 0x48, // cvttsd2si ecx, [rdi+72]  (3)
        0x01, 0xc8, // add eax, ecx              (23)
        0xf2, 0x0f, 0x2c, 0x57, 0x50, // cvttsd2si edx, [rdi+80]  (4)
        0x6b, 0xd2, 0x0a, // imul edx, edx, 10         (40)
        0x01, 0xd0, // add eax, edx              (63)
        0xf2, 0x0f, 0x2c, 0x77, 0x58, // cvttsd2si esi, [rdi+88]  (5)
        0x01, 0xf0, // add eax, esi              (68)
        // Verify rw[96..104] == -0.0 (top bit set, rest zero)
        0x48, 0x8b, 0x4f, 0x60, // mov rcx, [rdi+96]
        0x48, 0xc1, 0xe9, 0x3f, // shr rcx, 63
        0x01, 0xc8, // add eax, ecx              (69)
        // Verify rw[104..112] is NaN via ucomisd xmm4, [rdi+104] -> PF=1 (jp +2)
        0x66, 0x0f, 0x2e, 0x67, 0x68, // ucomisd xmm4, [rdi+104]
        0x7b, 0x02, // jnp +2
        0xff, 0xc0, // inc eax                   (70)
        0xc3, // ret
    ];

    let lifted =
        lift_image(&synthetic_image(code, rw), &LiftConfig::default()).expect("lift sqrtpd");
    let oracle = evaluate(&lifted.program, &EvalOptions::default()).expect("interp oracle");
    assert_eq!(oracle.status, 70);

    let (native_status, _) = compile_link_and_run_aarch64("sse2_sqrtpd", &lifted.program);
    assert_eq!(native_status, i32::from(oracle.status));
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "Linux ELF execution requires qemu-user; mandatory on both Linux CI runners"
)]
fn velocity_disk_spilled_cache_and_selective_invalidation_e2e() {
    use chimera_codegen::{
        compile_native_object, link_native_binary_with_opts, LinkOptions, NativeTarget,
    };
    use chimera_ir::{Ty, Value};

    let num_blocks = 60usize;
    let make_prog = |mut_idx: Option<usize>, mut_val: u64| -> Program {
        let mut blocks = Vec::with_capacity(num_blocks);
        for i in 0..num_blocks {
            let pc = 0x401000u64 + (i as u64) * 4;
            let inc = if mut_idx == Some(i) { mut_val } else { 1 };
            let term = if i + 1 < num_blocks {
                Terminator::Goto {
                    target: Key {
                        pc: pc + 4,
                        context: vec![],
                    },
                }
            } else {
                Terminator::Exit {
                    status: Atom::Value {
                        id: 1,
                        ty: Ty::Bits(64),
                    },
                }
            };
            blocks.push(Block {
                key: Key {
                    pc,
                    context: vec![],
                },
                effects: vec![
                    Effect::ReadReg {
                        out: Value {
                            id: 0,
                            ty: Ty::Bits(64),
                        },
                        reg: "rax".into(),
                        lsb: 0,
                    },
                    Effect::Alu {
                        out: Value {
                            id: 1,
                            ty: Ty::Bits(64),
                        },
                        alu: "add".into(),
                        lhs: Atom::Value {
                            id: 0,
                            ty: Ty::Bits(64),
                        },
                        rhs: Atom::int(inc, 64),
                        flags: vec![],
                    },
                    Effect::WriteReg {
                        reg: "rax".into(),
                        src: Atom::Value {
                            id: 1,
                            ty: Ty::Bits(64),
                        },
                        policy: "replace".into(),
                        lsb: 0,
                    },
                ],
                terminator: term,
            });
        }
        Program {
            entry: Key {
                pc: 0x401000,
                context: vec![],
            },
            registers: vec![
                RegDecl {
                    name: "rax".into(),
                    width: 64,
                },
                RegDecl {
                    name: "rsp".into(),
                    width: 64,
                },
            ],
            initial_regs: vec![
                ("rax".into(), 0, u64::MAX),
                ("rsp".into(), 0x7fff_f000_ff00, u64::MAX),
            ],
            initial_flags: vec![],
            vector_registers: vec![],
            initial_vectors: vec![],
            segments: vec![],
            stack: Some(Stack {
                base: 0x7fff_f000_0000,
                size: 0x10000,
                initial: vec![],
            }),
            blocks,
            linux_runtime: false,
            process_entry: None,
            permitted_dirs: vec![],
            external_stubs: vec![],
            guest_imports: vec![],
            init_array: vec![],
            initial_fs_base: 0,
            plugin_modules: vec![],
        }
    };

    let tmp_dir = std::env::temp_dir().join(format!("canopus_velocity_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let cache_dir = tmp_dir.join("cache");
    std::fs::create_dir_all(&cache_dir).unwrap();

    let cfg = CraneliftConfig {
        android: false,
        target: NativeTarget::Aarch64Linux,
        opt_level: "none",
        region_budget: 4,
        cache_dir: Some(cache_dir.clone()),
        guest_isa: Default::default(),
        jobs: 1,
        proof_reuse_cache: None,
        proof_reuse_timeout_ms: 2000,
        proof_reuse_verifier: None,
    };

    // 1. Cold build: all regions miss and spill to disk
    let prog1 = make_prog(None, 1);
    let art_cold = compile_native_object(&prog1, &cfg).expect("cold velocity compile");
    let r = art_cold.region_count;
    assert!(r >= 10, "expected >=10 regions, got {r}");
    assert_eq!(art_cold.telemetry.cache_hits, 0);
    assert_eq!(art_cold.telemetry.cache_misses, r);
    assert_eq!(art_cold.extra_object_paths.len(), r);
    assert!(art_cold.telemetry.spilled_object_bytes > 0);

    // Link via @objs.rsp and execute natively under qemu-aarch64
    let cc = find_aarch64_cc().expect("aarch64 cross-linker required");
    let bin1 = tmp_dir.join("vel_cold.aarch64");
    link_native_binary_with_opts(&art_cold, &bin1, &cc, &LinkOptions::default())
        .expect("link cold spilled binary");
    let out1 = std::process::Command::new("qemu-aarch64")
        .arg(&bin1)
        .output()
        .expect("run cold binary");
    assert_eq!(out1.status.code(), Some(60));

    // 2. Warm build: 100% cache hit
    let art_warm = compile_native_object(&prog1, &cfg).expect("warm velocity compile");
    assert_eq!(art_warm.telemetry.cache_hits, r);
    assert_eq!(art_warm.telemetry.cache_misses, 0);

    // 3. Selective invalidation: mutate 1 block (+1 -> +11, so total becomes 70)
    let prog2 = make_prog(Some(30), 11);
    let art_sel = compile_native_object(&prog2, &cfg).expect("selective velocity compile");
    assert_eq!(art_sel.telemetry.cache_misses, 1);
    assert_eq!(art_sel.telemetry.cache_hits, r - 1);

    let bin2 = tmp_dir.join("vel_sel.aarch64");
    link_native_binary_with_opts(&art_sel, &bin2, &cc, &LinkOptions::default())
        .expect("link selective binary");
    let out2 = std::process::Command::new("qemu-aarch64")
        .arg(&bin2)
        .output()
        .expect("run selective binary");
    assert_eq!(out2.status.code(), Some(70));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "Linux ELF execution requires qemu-user; mandatory on both Linux CI runners"
)]
fn velocity_streaming_vs_monolithic_ir_and_native_parity() {
    use chimera_codegen::{
        compile_native_object, compile_streaming_native_object, link_native_binary_with_opts,
        partition_cfg_nodes, CfgNodeInfo, LinkOptions, NativeTarget,
    };
    use chimera_lift::{build_program_shell, discover_cfg_index, lift_region_blocks};
    use std::collections::BTreeMap;

    // Non-trivial x86-64 program with loop, function call, conditional branch, and exit value.
    #[rustfmt::skip]
    let code: &[u8] = &[
        0x31, 0xc0,                   // xor eax, eax
        0xb9, 0x06, 0x00, 0x00, 0x00, // mov ecx, 6
        // loop (0x401007):
        0xe8, 0x0e, 0x00, 0x00, 0x00, // call helper (+14 -> 0x40101a)
        0x83, 0xe9, 0x01,             // sub ecx, 1
        0x75, 0xf6,                   // jnz loop
        0x89, 0xc7,                   // mov edi, eax
        0xb8, 0x3c, 0x00, 0x00, 0x00, // mov eax, 60 (SYS_exit)
        0x0f, 0x05,                   // syscall
        // helper (0x40101a):
        0x83, 0xc0, 0x07,             // add eax, 7
        0xc3,                         // ret
    ];

    let img = synthetic_image(code.to_vec(), vec![0; 64]);
    let lcfg = LiftConfig {
        dynamic_calls: true,
        ..Default::default()
    };

    // 1. Old monolithic lift
    let mono = lift_image(&img, &lcfg).expect("monolithic lift");
    let mono_map: BTreeMap<Key, (usize, String)> = mono
        .program
        .blocks
        .iter()
        .map(|b| (b.key.clone(), (b.effects.len(), format!("{:?}", b.effects))))
        .collect();

    // 2. New two-pass streaming lift (Pass 1 CFG index -> partition -> Pass 2 lazy region lift)
    let cfg_index = discover_cfg_index(&img, &lcfg).expect("pass-1 discover_cfg_index");
    let nodes: Vec<CfgNodeInfo> = cfg_index
        .blocks
        .iter()
        .map(|b| CfgNodeInfo {
            key: b.key.clone(),
            successors: b.successors.clone(),
            is_call_root: b.is_call_target,
        })
        .collect();
    let plan = partition_cfg_nodes(&cfg_index.entry, &[], &nodes, 2);
    let all_keys: Vec<Key> = cfg_index.blocks.iter().map(|b| b.key.clone()).collect();
    assert_eq!(all_keys.len(), mono.program.blocks.len());

    let mut stream_map: BTreeMap<Key, (usize, String)> = BTreeMap::new();
    for r in &plan.regions {
        let blks = lift_region_blocks(&img, &lcfg, &cfg_index, &r.block_indices)
            .expect("pass-2 lift_region_blocks");
        for b in blks {
            stream_map.insert(b.key.clone(), (b.effects.len(), format!("{:?}", b.effects)));
        }
    }
    assert_eq!(
        mono_map, stream_map,
        "streamed normalized IR must match monolithic IR bit-for-bit"
    );

    // 3. Compare native ARM64 execution: monolithic vs streaming cold vs streaming warm
    let tmp = std::env::temp_dir().join(format!("canopus_stream_parity_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let cdir = tmp.join("cache");
    std::fs::create_dir_all(&cdir).unwrap();

    let cl_mono = CraneliftConfig {
        android: false,
        target: NativeTarget::Aarch64Linux,
        opt_level: "none",
        region_budget: 2,
        cache_dir: None,
        guest_isa: Default::default(),
        jobs: 1,
        proof_reuse_cache: None,
        proof_reuse_timeout_ms: 2000,
        proof_reuse_verifier: None,
    };
    let cc = find_aarch64_cc().expect("aarch64 cross-linker required");
    let art_mono = compile_native_object(&mono.program, &cl_mono).expect("mono compile");
    let bin_mono = tmp.join("mono.aarch64");
    link_native_binary_with_opts(&art_mono, &bin_mono, &cc, &LinkOptions::default())
        .expect("link mono");
    let rc_mono = std::process::Command::new("qemu-aarch64")
        .arg(&bin_mono)
        .status()
        .expect("run mono")
        .code();

    let shell = build_program_shell(&img, &lcfg);
    let cl_stream = CraneliftConfig {
        android: false,
        target: NativeTarget::Aarch64Linux,
        opt_level: "none",
        region_budget: 2,
        cache_dir: Some(cdir),
        guest_isa: Default::default(),
        jobs: 1,
        proof_reuse_cache: None,
        proof_reuse_timeout_ms: 2000,
        proof_reuse_verifier: None,
    };
    let art_cold = compile_streaming_native_object(&shell, &plan, &all_keys, &cl_stream, |r| {
        lift_region_blocks(&img, &lcfg, &cfg_index, &r.block_indices).map_err(|e| e.to_string())
    })
    .expect("streaming cold compile");
    assert_eq!(art_cold.telemetry.cache_hits, 0);
    assert_eq!(art_cold.telemetry.cache_misses, plan.regions.len());

    let art_warm = compile_streaming_native_object(&shell, &plan, &all_keys, &cl_stream, |r| {
        lift_region_blocks(&img, &lcfg, &cfg_index, &r.block_indices).map_err(|e| e.to_string())
    })
    .expect("streaming warm compile");
    assert_eq!(art_warm.telemetry.cache_hits, plan.regions.len());
    assert_eq!(art_warm.telemetry.cache_misses, 0);

    let bin_stream = tmp.join("stream.aarch64");
    link_native_binary_with_opts(&art_warm, &bin_stream, &cc, &LinkOptions::default())
        .expect("link stream");
    let rc_stream = std::process::Command::new("qemu-aarch64")
        .arg(&bin_stream)
        .status()
        .expect("run stream")
        .code();

    assert_eq!(rc_mono, Some(42));
    assert_eq!(rc_stream, rc_mono);
    let _ = std::fs::remove_dir_all(&tmp);
}
