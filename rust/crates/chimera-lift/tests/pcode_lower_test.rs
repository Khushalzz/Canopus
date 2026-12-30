//! PROMETHEUS verification tests for generic Ghidra P-code -> Canopus IR lowering.

use chimera_ir::interp::{evaluate, EvalOptions};
use chimera_ir::ir::{Atom, Block, Effect, Key, Program, RegDecl, Terminator, Ty, Value};
use chimera_lift::pcode_lower::{
    lower_pcode_ops, pcode_template_bswap32, pcode_template_xadd, CallOtherPolicy, PcodeLowerError,
    PcodeOp, PcodeOpcode, Varnode,
};

fn run_effects(setup: Vec<Effect>, lowered: Vec<Effect>, ret_reg: &str) -> u8 {
    let mut effects = setup;
    effects.extend(lowered);
    let out = Value {
        id: 900,
        ty: Ty::Bits(64),
    };
    effects.push(Effect::ReadReg {
        out,
        reg: ret_reg.into(),
        lsb: 0,
    });
    let key = Key {
        pc: 0x401000,
        context: vec![],
    };
    let prog = Program {
        registers: vec![
            RegDecl {
                name: "rax".into(),
                width: 64,
            },
            RegDecl {
                name: "rbx".into(),
                width: 64,
            },
            RegDecl {
                name: "rcx".into(),
                width: 64,
            },
        ],
        initial_regs: vec![
            ("rax".into(), 0, u64::MAX),
            ("rbx".into(), 0, u64::MAX),
            ("rcx".into(), 0, u64::MAX),
        ],
        initial_flags: vec![],
        segments: vec![],
        stack: None,
        entry: key.clone(),
        blocks: vec![Block {
            key,
            effects,
            terminator: Terminator::Exit {
                status: Atom::Value {
                    id: out.id,
                    ty: out.ty,
                },
            },
        }],
        vector_registers: vec![],
        initial_vectors: vec![],
        permitted_dirs: vec![],
        linux_runtime: false,
        process_entry: None,
        external_stubs: vec![],
        guest_imports: vec![],
        init_array: vec![],
        initial_fs_base: 0,
        plugin_modules: vec![],
    };
    let res = evaluate(&prog, &EvalOptions::default()).expect("evaluate lowered p-code");
    if res.fault.is_some() {
        panic!("fault: {:?}", res.fault);
    }
    res.status
}

#[test]
fn pcode_bswap32_template_lowers_and_executes_with_zero_extension() {
    // rax = 0xDEAD_BEEF_1234_5678 -> bswap eax -> rax = 0x0000_0000_7856_3412
    let setup = vec![Effect::WriteReg {
        reg: "rax".into(),
        src: Atom::int(0xDEAD_BEEF_1234_5678, 64),
        policy: "replace".into(),
        lsb: 0,
    }];
    let ops = pcode_template_bswap32("rax");
    let (mut lowered, trap, next_id) =
        lower_pcode_ops(&ops, 10, CallOtherPolicy::Error).expect("lower bswap32");
    assert!(trap.is_none());

    let check_ops = vec![
        PcodeOp::new(
            PcodeOpcode::IntEqual,
            Some(Varnode::unique(1, 1)),
            vec![
                Varnode::register("rax", 8),
                Varnode::constant(0x7856_3412, 8),
            ],
        ),
        PcodeOp::new(
            PcodeOpcode::Copy,
            Some(Varnode::register("rbx", 8)),
            vec![Varnode::unique(1, 1)],
        ),
    ];
    let (check_effs, _, _) =
        lower_pcode_ops(&check_ops, next_id, CallOtherPolicy::Error).expect("lower check");
    lowered.extend(check_effs);

    assert_eq!(run_effects(setup, lowered, "rbx"), 1);
}

#[test]
fn pcode_xadd_template_exchanges_adds_and_sets_carry_overflow_flags() {
    // eax = 0x7FFF_FFFF, ebx = 1 -> xadd eax, ebx => eax = 0x8000_0000, ebx = 0x7FFF_FFFF, CF=0, OF=1, ZF=0, SF=1
    let setup = vec![
        Effect::WriteReg {
            reg: "rax".into(),
            src: Atom::int(0x7FFF_FFFF, 64),
            policy: "replace".into(),
            lsb: 0,
        },
        Effect::WriteReg {
            reg: "rbx".into(),
            src: Atom::int(1, 64),
            policy: "replace".into(),
            lsb: 0,
        },
    ];
    let ops = pcode_template_xadd("rax", "rbx", 4);
    let (mut lowered, trap, next_id) =
        lower_pcode_ops(&ops, 10, CallOtherPolicy::Error).expect("lower xadd");
    assert!(trap.is_none());

    let check_ops = vec![
        PcodeOp::new(
            PcodeOpcode::IntEqual,
            Some(Varnode::unique(20, 1)),
            vec![
                Varnode::register("rax", 8),
                Varnode::constant(0x8000_0000, 8),
            ],
        ),
        PcodeOp::new(
            PcodeOpcode::IntEqual,
            Some(Varnode::unique(21, 1)),
            vec![
                Varnode::register("rbx", 8),
                Varnode::constant(0x7FFF_FFFF, 8),
            ],
        ),
        PcodeOp::new(
            PcodeOpcode::BoolAnd,
            Some(Varnode::unique(22, 1)),
            vec![Varnode::unique(20, 1), Varnode::unique(21, 1)],
        ),
        PcodeOp::new(
            PcodeOpcode::BoolNegate,
            Some(Varnode::unique(23, 1)),
            vec![Varnode::flag("carry")],
        ),
        PcodeOp::new(
            PcodeOpcode::BoolAnd,
            Some(Varnode::unique(24, 1)),
            vec![Varnode::unique(22, 1), Varnode::unique(23, 1)],
        ),
        PcodeOp::new(
            PcodeOpcode::BoolAnd,
            Some(Varnode::unique(25, 1)),
            vec![Varnode::unique(24, 1), Varnode::flag("overflow")],
        ),
        PcodeOp::new(
            PcodeOpcode::BoolAnd,
            Some(Varnode::unique(26, 1)),
            vec![Varnode::unique(25, 1), Varnode::flag("sign")],
        ),
        PcodeOp::new(
            PcodeOpcode::Copy,
            Some(Varnode::register("rcx", 8)),
            vec![Varnode::unique(26, 1)],
        ),
    ];
    let (check_effs, _, _) =
        lower_pcode_ops(&check_ops, next_id, CallOtherPolicy::Error).expect("lower flags check");
    lowered.extend(check_effs);

    assert_eq!(run_effects(setup, lowered, "rcx"), 1);
}

#[test]
fn pcode_callother_fails_closed_by_error_or_trap() {
    let ops = vec![PcodeOp::new(
        PcodeOpcode::CallOther("rdseed".into()),
        None,
        vec![],
    )];
    let err = lower_pcode_ops(&ops, 0, CallOtherPolicy::Error).unwrap_err();
    assert!(matches!(err, PcodeLowerError::UnsupportedCallOther(ref n) if n == "rdseed"));

    let (_effs, trap, _) = lower_pcode_ops(&ops, 0, CallOtherPolicy::EmitTrap).expect("emit trap");
    assert!(matches!(
        trap,
        Some(Terminator::UnimplementedTrap { ref text, .. }) if text.contains("rdseed")
    ));
}
