use chimera_ir::{
    evaluate, Atom, Block, ConstValue, Effect, EvalOptions, Key, Program, Terminator, Ty, Value,
};

fn ci(value: u64) -> Atom {
    Atom::Const {
        value: ConstValue::Int(value),
        ty: Ty::Bits(64),
    }
}

#[test]
fn interpreter_evaluates_canonical_f80_comparison_and_json_roundtrips() {
    let entry = Key {
        pc: 0x1000,
        context: vec![],
    };
    let value = |id, width| Value {
        id,
        ty: Ty::Bits(width),
    };
    let atom = |id, width| Atom::Value {
        id,
        ty: Ty::Bits(width),
    };
    let program = Program {
        registers: vec![],
        initial_regs: vec![],
        initial_flags: vec![],
        segments: vec![],
        stack: None,
        entry: entry.clone(),
        blocks: vec![Block {
            key: entry,
            effects: vec![
                Effect::F80 {
                    f80_op: "from_i64".into(),
                    outs: vec![value(1, 16), value(2, 64)],
                    ins: vec![ci(7)],
                },
                Effect::F80 {
                    f80_op: "from_i64".into(),
                    outs: vec![value(3, 16), value(4, 64)],
                    ins: vec![ci(4)],
                },
                Effect::F80 {
                    f80_op: "cmp".into(),
                    outs: vec![value(5, 8)],
                    ins: vec![atom(1, 16), atom(2, 64), atom(3, 16), atom(4, 64)],
                },
                Effect::Cast {
                    out: value(6, 64),
                    src: atom(5, 8),
                    kind: "zext".into(),
                },
            ],
            terminator: Terminator::Exit {
                status: atom(6, 64),
            },
        }],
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
    let json = program.to_json().expect("serialize");
    let parsed = Program::from_json(&json).expect("deserialize");
    let res = evaluate(&parsed, &EvalOptions::default()).expect("evaluate");
    assert_eq!(res.status, 2);
    assert!(res.fault.is_none());
}

#[test]
fn unimplemented_trap_exits_124_distinct_from_guest_hlt_125() {
    let entry = Key {
        pc: 0x1003cf9,
        context: vec![],
    };
    let make_prog = |term: Terminator| Program {
        registers: vec![],
        initial_regs: vec![],
        initial_flags: vec![],
        segments: vec![],
        stack: None,
        entry: entry.clone(),
        blocks: vec![Block {
            key: entry.clone(),
            effects: vec![],
            terminator: term,
        }],
        vector_registers: vec![],
        initial_vectors: vec![],
        linux_runtime: true,
        process_entry: None,
        permitted_dirs: vec![],
        external_stubs: vec![],
        guest_imports: vec![],
        init_array: vec![],
        initial_fs_base: 0,
        plugin_modules: vec![],
    };

    let unimpl = make_prog(Terminator::UnimplementedTrap {
        kind: "instruction".into(),
        pc: 0x1003cf9,
        text: "fld tbyte ptr [rbp - 0x90]".into(),
    });
    let r_unimpl = evaluate(&unimpl, &EvalOptions::default()).unwrap();
    assert_eq!(r_unimpl.status, 124);
    let stderr = String::from_utf8_lossy(&r_unimpl.stderr);
    assert!(stderr.contains("unimplemented instruction at guest 0x1003cf9: fld"));

    let hlt = make_prog(Terminator::GuestTrap);
    let r_hlt = evaluate(&hlt, &EvalOptions::default()).unwrap();
    assert_eq!(r_hlt.status, 125);
}
