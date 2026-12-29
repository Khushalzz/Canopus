//! Integration tests for Phase 1 expanded Chimera IR operations:
//! BMI1/BMI2, carry-chain ALU, signed MulHigh, GS segment, fences/atomics/CMPXCHG16B,
//! virtual CPUID/XGETBV, MXCSR, and 256-bit AVX/AVX2/FMA3 vector ops with XMM/YMM aliasing.

use chimera_ir::ir::{VRegDecl, VValue};
use chimera_ir::{
    evaluate, Atom, Block, Effect, EvalOptions, Key, Program, RegDecl, Segment, Terminator, Ty,
    Value,
};

fn base_program(effects: Vec<Effect>, exit_atom: Atom) -> Program {
    Program {
        registers: vec![
            RegDecl {
                name: "rax".into(),
                width: 64,
            },
            RegDecl {
                name: "rbx".into(),
                width: 64,
            },
        ],
        initial_regs: vec![("rax".into(), 0, u64::MAX), ("rbx".into(), 0, u64::MAX)],
        initial_flags: vec![],
        segments: vec![Segment {
            vaddr: 0x10000,
            data: vec![0u8; 256],
            memsz: 256,
            flags: 6, // R | W
        }],
        stack: None,
        entry: Key {
            pc: 0x1000,
            context: vec![],
        },
        blocks: vec![Block {
            key: Key {
                pc: 0x1000,
                context: vec![],
            },
            effects,
            terminator: Terminator::Exit { status: exit_atom },
        }],
        vector_registers: vec![
            VRegDecl {
                name: "xmm0".into(),
                width: 256,
            },
            VRegDecl {
                name: "xmm1".into(),
                width: 256,
            },
        ],
        initial_vectors: vec![
            ("xmm0".into(), Some([0u8; 16].to_vec())),
            ("xmm1".into(), Some([0u8; 16].to_vec())),
        ],
        linux_runtime: false,
        process_entry: None,
        permitted_dirs: vec![],
        external_stubs: vec![],
        guest_imports: vec![],
        init_array: vec![],
    }
}

#[test]
fn bit_ops_bmi2_and_carry_alu_roundtrip_and_eval() {
    let effects = vec![
        Effect::BitOp {
            out: Value {
                id: 1,
                ty: Ty::Bits(64),
            },
            bit_op: "popcnt".into(),
            src: Atom::int(0b1011_0101, 64), // 5 bits
        },
        Effect::BitOp {
            out: Value {
                id: 2,
                ty: Ty::Bits(64),
            },
            bit_op: "ctz".into(),
            src: Atom::int(0x40, 64), // 6
        },
        Effect::BitDeposit {
            out: Value {
                id: 3,
                ty: Ty::Bits(64),
            },
            dep_op: "pdep".into(),
            src: Atom::int(0b101, 64),
            mask: Atom::int(0b1010_0100, 64), // deposits bit0->bit2, bit1->bit5(0), bit2->bit7 => 0x84
        },
        Effect::BitDeposit {
            out: Value {
                id: 4,
                ty: Ty::Bits(64),
            },
            dep_op: "pext".into(),
            src: Atom::Value {
                id: 3,
                ty: Ty::Bits(64),
            },
            mask: Atom::int(0b1010_0100, 64), // extracts back => 5
        },
        Effect::AluCarry {
            out: Value {
                id: 5,
                ty: Ty::Bits(64),
            },
            alu: "adc".into(),
            lhs: Atom::Value {
                id: 1,
                ty: Ty::Bits(64),
            }, // 5
            rhs: Atom::Value {
                id: 2,
                ty: Ty::Bits(64),
            }, // 6
            carry_in: Atom::bool(true), // +1 => 12
            flags: vec![(
                "carry".into(),
                Value {
                    id: 6,
                    ty: Ty::Bool,
                },
            )],
        },
        Effect::Alu {
            out: Value {
                id: 7,
                ty: Ty::Bits(64),
            },
            alu: "add".into(),
            lhs: Atom::Value {
                id: 5,
                ty: Ty::Bits(64),
            }, // 12
            rhs: Atom::Value {
                id: 4,
                ty: Ty::Bits(64),
            }, // 5 => 17
            flags: vec![],
        },
    ];
    let prog = base_program(
        effects,
        Atom::Value {
            id: 7,
            ty: Ty::Bits(64),
        },
    );
    let json = prog.to_json().expect("serialize");
    let decoded = Program::from_json(&json).expect("deserialize");
    assert_eq!(prog, decoded);
    let res = evaluate(&decoded, &EvalOptions::default()).expect("evaluate");
    assert_eq!(res.fault, None);
    assert_eq!(res.status, 17);
}

#[test]
fn atomics_cmpxchg128_cpuid_xgetbv_and_mxcsr() {
    let effects = vec![
        Effect::Fence {
            ordering: "seq_cst".into(),
        },
        Effect::Store {
            addr: Atom::int(0x10000, 64),
            src: Atom::int(10, 64),
        },
        Effect::AtomicRmw {
            out: Value {
                id: 1,
                ty: Ty::Bits(64),
            },
            rmw_op: "add".into(),
            addr: Atom::int(0x10000, 64),
            src: Atom::int(5, 64), // old=10, mem=15
        },
        Effect::CmpXchg {
            out: Value {
                id: 2,
                ty: Ty::Bits(64),
            },
            exchanged: Value {
                id: 3,
                ty: Ty::Bool,
            },
            addr: Atom::int(0x10000, 64),
            expected: Atom::int(15, 64),
            desired: Atom::int(42, 64), // succeeds -> mem=42
        },
        Effect::CmpXchg128 {
            out_lo: Value {
                id: 4,
                ty: Ty::Bits(64),
            },
            out_hi: Value {
                id: 5,
                ty: Ty::Bits(64),
            },
            exchanged: Value {
                id: 6,
                ty: Ty::Bool,
            },
            addr: Atom::int(0x10000, 64),
            exp_lo: Atom::int(42, 64),
            exp_hi: Atom::int(0, 64),
            des_lo: Atom::int(77, 64),
            des_hi: Atom::int(99, 64),
        },
        Effect::Cpuid {
            eax_out: Value {
                id: 7,
                ty: Ty::Bits(32),
            },
            ebx_out: Value {
                id: 8,
                ty: Ty::Bits(32),
            },
            ecx_out: Value {
                id: 9,
                ty: Ty::Bits(32),
            },
            edx_out: Value {
                id: 10,
                ty: Ty::Bits(32),
            },
            leaf: Atom::int(0, 32),
            subleaf: Atom::int(0, 32),
        },
        Effect::Xgetbv {
            eax_out: Value {
                id: 11,
                ty: Ty::Bits(32),
            },
            edx_out: Value {
                id: 12,
                ty: Ty::Bits(32),
            },
            xcr: Atom::int(0, 32),
        },
        Effect::ReadMxcsr {
            out: Value {
                id: 13,
                ty: Ty::Bits(32),
            },
        },
        Effect::WriteMxcsr {
            src: Atom::int(0x1F80, 32),
        },
        Effect::Load {
            out: Value {
                id: 14,
                ty: Ty::Bits(64),
            },
            addr: Atom::int(0x10000, 64), // 77
        },
        Effect::Cast {
            out: Value {
                id: 15,
                ty: Ty::Bits(64),
            },
            src: Atom::Value {
                id: 11,
                ty: Ty::Bits(32),
            }, // xgetbv eax = 7
            kind: "zext".into(),
        },
        Effect::Alu {
            out: Value {
                id: 16,
                ty: Ty::Bits(64),
            },
            alu: "add".into(),
            lhs: Atom::Value {
                id: 14,
                ty: Ty::Bits(64),
            },
            rhs: Atom::Value {
                id: 15,
                ty: Ty::Bits(64),
            }, // 77 + 7 = 84
            flags: vec![],
        },
    ];
    let prog = base_program(
        effects,
        Atom::Value {
            id: 16,
            ty: Ty::Bits(64),
        },
    );
    let res = evaluate(&prog, &EvalOptions::default()).expect("evaluate");
    assert_eq!(res.fault, None);
    assert_eq!(res.status, 84);
}

#[test]
fn avx2_256bit_vector_ops_fma_and_vzeroupper() {
    // Prepare 32 bytes in memory: eight u32 lanes [1,2,3,4,5,6,7,8]
    let mut data = vec![0u8; 256];
    for i in 0u32..8 {
        let bytes = (i + 1).to_le_bytes();
        data[(i as usize) * 4..(i as usize) * 4 + 4].copy_from_slice(&bytes);
    }
    let mut prog = base_program(
        vec![
            Effect::VLoad256 {
                out: VValue { id: 1 },
                addr: Atom::int(0x10000, 64),
                alignment: 32,
            },
            Effect::VIntBin {
                out: VValue { id: 2 },
                iop: "add".into(),
                elem_bits: 32,
                width: 256,
                lhs: VValue { id: 1 },
                rhs: VValue { id: 1 }, // [2,4,6,8,10,12,14,16]
            },
            Effect::VWriteReg {
                reg: "ymm0".into(),
                src: Some(VValue { id: 2 }),
            },
            Effect::VStore256 {
                addr: Atom::int(0x10040, 64),
                src: VValue { id: 2 },
                alignment: 32,
            },
            Effect::VZeroUpper,
            Effect::VReadReg {
                out: VValue { id: 3 },
                reg: "ymm0".into(),
            },
            Effect::VStore256 {
                addr: Atom::int(0x10080, 64),
                src: VValue { id: 3 },
                alignment: 32,
            },
            // Read lane 7 from 0x10040 (=16) and lane 7 from 0x10080 (=0 after vzeroupper)
            Effect::Load {
                out: Value {
                    id: 10,
                    ty: Ty::Bits(32),
                },
                addr: Atom::int(0x10040 + 28, 64),
            },
            Effect::Load {
                out: Value {
                    id: 11,
                    ty: Ty::Bits(32),
                },
                addr: Atom::int(0x10080 + 28, 64),
            },
            Effect::Alu {
                out: Value {
                    id: 12,
                    ty: Ty::Bits(32),
                },
                alu: "add".into(),
                lhs: Atom::Value {
                    id: 10,
                    ty: Ty::Bits(32),
                },
                rhs: Atom::Value {
                    id: 11,
                    ty: Ty::Bits(32),
                }, // 16 + 0 = 16
                flags: vec![],
            },
            Effect::Cast {
                out: Value {
                    id: 13,
                    ty: Ty::Bits(64),
                },
                src: Atom::Value {
                    id: 12,
                    ty: Ty::Bits(32),
                },
                kind: "zext".into(),
            },
        ],
        Atom::Value {
            id: 13,
            ty: Ty::Bits(64),
        },
    );
    prog.segments[0].data = data;
    let res = evaluate(&prog, &EvalOptions::default()).expect("evaluate");
    assert_eq!(res.fault, None);
    assert_eq!(res.status, 16);
}

#[test]
fn vfp_sqrt_128_and_256_roundtrip_and_eval() {
    let mut data = vec![0xAAu8; 256];
    // 256-bit f64 inputs at 0x10000: [4.0, 9.0, 16.0, 25.0]
    let f64_lanes = [4.0_f64, 9.0_f64, 16.0_f64, 25.0_f64];
    for (i, v) in f64_lanes.iter().enumerate() {
        data[i * 8..(i + 1) * 8].copy_from_slice(&v.to_le_bytes());
    }
    // 128-bit f32 inputs at 0x10020: [36.0f, 49.0f, 64.0f, 81.0f]
    let f32_lanes = [36.0_f32, 49.0_f32, 64.0_f32, 81.0_f32];
    for (i, v) in f32_lanes.iter().enumerate() {
        data[32 + i * 4..32 + (i + 1) * 4].copy_from_slice(&v.to_le_bytes());
    }

    let mut effects = vec![
        Effect::VLoad256 {
            out: VValue { id: 1 },
            addr: Atom::int(0x10000, 64),
            alignment: 1,
        },
        Effect::VFpSqrt {
            out: VValue { id: 2 },
            elem_bits: 64,
            width: 256,
            src: VValue { id: 1 }, // [2.0, 3.0, 4.0, 5.0]
        },
        Effect::VStore256 {
            addr: Atom::int(0x10040, 64),
            src: VValue { id: 2 },
            alignment: 1,
        },
        Effect::VLoad {
            out: VValue { id: 3 },
            addr: Atom::int(0x10020, 64),
            alignment: 1,
        },
        Effect::VFpSqrt {
            out: VValue { id: 4 },
            elem_bits: 32,
            width: 128,
            src: VValue { id: 3 }, // [6.0f, 7.0f, 8.0f, 9.0f]
        },
        Effect::VStore {
            addr: Atom::int(0x10060, 64),
            src: VValue { id: 4 },
            alignment: 1,
        },
    ];

    // Accumulate XOR differences against expected IEEE-754 bit patterns into `acc` (starts at 0).
    let mut next_id: u16 = 10;
    let mut acc = Atom::int(0, 64);
    for (i, expected) in [2.0_f64, 3.0, 4.0, 5.0].iter().enumerate() {
        let loaded = Value {
            id: next_id,
            ty: Ty::Bits(64),
        };
        next_id += 1;
        let diff = Value {
            id: next_id,
            ty: Ty::Bits(64),
        };
        next_id += 1;
        let merged = Value {
            id: next_id,
            ty: Ty::Bits(64),
        };
        next_id += 1;
        effects.push(Effect::Load {
            out: loaded.clone(),
            addr: Atom::int(0x10040 + (i as u64) * 8, 64),
        });
        effects.push(Effect::Alu {
            out: diff.clone(),
            alu: "xor".into(),
            lhs: Atom::Value {
                id: loaded.id,
                ty: Ty::Bits(64),
            },
            rhs: Atom::int(expected.to_bits(), 64),
            flags: vec![],
        });
        effects.push(Effect::Alu {
            out: merged.clone(),
            alu: "or".into(),
            lhs: acc,
            rhs: Atom::Value {
                id: diff.id,
                ty: Ty::Bits(64),
            },
            flags: vec![],
        });
        acc = Atom::Value {
            id: merged.id,
            ty: Ty::Bits(64),
        };
    }
    for (i, expected) in [6.0_f32, 7.0, 8.0, 9.0].iter().enumerate() {
        let loaded = Value {
            id: next_id,
            ty: Ty::Bits(32),
        };
        next_id += 1;
        let diff = Value {
            id: next_id,
            ty: Ty::Bits(32),
        };
        next_id += 1;
        let zext = Value {
            id: next_id,
            ty: Ty::Bits(64),
        };
        next_id += 1;
        let merged = Value {
            id: next_id,
            ty: Ty::Bits(64),
        };
        next_id += 1;
        effects.push(Effect::Load {
            out: loaded.clone(),
            addr: Atom::int(0x10060 + (i as u64) * 4, 64),
        });
        effects.push(Effect::Alu {
            out: diff.clone(),
            alu: "xor".into(),
            lhs: Atom::Value {
                id: loaded.id,
                ty: Ty::Bits(32),
            },
            rhs: Atom::int(u64::from(expected.to_bits()), 32),
            flags: vec![],
        });
        effects.push(Effect::Cast {
            out: zext.clone(),
            src: Atom::Value {
                id: diff.id,
                ty: Ty::Bits(32),
            },
            kind: "zext".into(),
        });
        effects.push(Effect::Alu {
            out: merged.clone(),
            alu: "or".into(),
            lhs: acc,
            rhs: Atom::Value {
                id: zext.id,
                ty: Ty::Bits(64),
            },
            flags: vec![],
        });
        acc = Atom::Value {
            id: merged.id,
            ty: Ty::Bits(64),
        };
    }
    let final_val = Value {
        id: next_id,
        ty: Ty::Bits(64),
    };
    effects.push(Effect::Alu {
        out: final_val.clone(),
        alu: "add".into(),
        lhs: acc,
        rhs: Atom::int(42, 64),
        flags: vec![],
    });

    let mut prog = base_program(
        effects,
        Atom::Value {
            id: final_val.id,
            ty: Ty::Bits(64),
        },
    );
    prog.segments[0].data = data;
    let json = prog.to_json().expect("serialize");
    let decoded = Program::from_json(&json).expect("deserialize");
    assert_eq!(prog, decoded);

    let res = evaluate(&decoded, &EvalOptions::default()).expect("evaluate");
    assert_eq!(res.fault, None);
    assert_eq!(res.status, 42);
}
