use chimera_ir::interp::{evaluate, EvalOptions};
use chimera_ir::{Atom, Block, Effect, Key, Program, RegDecl, Terminator, Ty, Value};
use chimera_opt::optimize_program;

#[test]
fn optimizes_constants_dead_flags_and_unreachable_blocks_with_exact_equivalence() {
    let entry = Key {
        pc: 0x1000,
        context: vec![],
    };
    let dead = Key {
        pc: 0x2000,
        context: vec![],
    };
    let prog = Program {
        registers: vec![RegDecl {
            name: "rax".into(),
            width: 64,
        }],
        initial_regs: vec![("rax".into(), 0, u64::MAX)],
        initial_flags: vec![("ZF".into(), Some(false))],
        segments: vec![],
        stack: None,
        entry: entry.clone(),
        blocks: vec![
            Block {
                key: entry,
                effects: vec![
                    // Constant foldable ALU: 10 + 32 = 42
                    Effect::Alu {
                        out: Value {
                            id: 0,
                            ty: Ty::Bits(64),
                        },
                        alu: "add".into(),
                        lhs: Atom::int(10, 64),
                        rhs: Atom::int(32, 64),
                        flags: vec![],
                    },
                    // Dead pure ALU never used anywhere
                    Effect::Alu {
                        out: Value {
                            id: 1,
                            ty: Ty::Bits(64),
                        },
                        alu: "mul".into(),
                        lhs: Atom::int(99, 64),
                        rhs: Atom::int(77, 64),
                        flags: vec![],
                    },
                    // Dead flag write immediately overwritten below
                    Effect::WriteFlag {
                        name: "ZF".into(),
                        src: Some(Atom::bool(true)),
                    },
                    Effect::WriteFlag {
                        name: "ZF".into(),
                        src: Some(Atom::bool(false)),
                    },
                    Effect::WriteReg {
                        reg: "rax".into(),
                        src: Atom::Value {
                            id: 0,
                            ty: Ty::Bits(64),
                        },
                        policy: "replace".into(),
                        lsb: 0,
                    },
                ],
                terminator: Terminator::Exit {
                    status: Atom::Value {
                        id: 0,
                        ty: Ty::Bits(64),
                    },
                },
            },
            Block {
                key: dead,
                effects: vec![],
                terminator: Terminator::GuestTrap,
            },
        ],
        vector_registers: vec![],
        initial_vectors: vec![],
        linux_runtime: false,
        process_entry: None,
        permitted_dirs: vec![],
        external_stubs: vec![],
        guest_imports: vec![],
        init_array: vec![],
        initial_fs_base: 0,
        plugin_modules: vec![],
    };

    let (opt, stats) = optimize_program(&prog);
    assert!(stats.constants_folded >= 1);
    assert_eq!(stats.dead_flags_removed, 1);
    assert!(stats.dead_effects_removed >= 2);
    assert_eq!(stats.unreachable_blocks_removed, 1);
    assert_eq!(opt.blocks.len(), 1);

    // Differential equivalence proof: interpreter produces identical result.
    let before = evaluate(&prog, &EvalOptions::default()).expect("orig eval");
    let after = evaluate(&opt, &EvalOptions::default()).expect("opt eval");
    assert_eq!(before.status, 42);
    assert_eq!(before.status, after.status);
    assert_eq!(before.stdout, after.stdout);
    assert_eq!(before.stderr, after.stderr);
}
