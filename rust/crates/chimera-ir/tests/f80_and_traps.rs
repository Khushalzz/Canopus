use chimera_ir::{
    evaluate, Atom, Block, ConstValue, Effect, EvalOptions, Key, Program, RegDecl, Terminator, Ty,
    Value,
};

fn v(id: u16) -> Value {
    Value { id, ty: Ty::Bits(64) }
}

fn va(id: u16) -> Atom {
    Atom::Value { id, ty: Ty::Bits(64) }
}

fn ci(value: u64) -> Atom {
    Atom::Const {
        value: ConstValue::Int(value),
        ty: Ty::Bits(64),
    }
}

#[test]
fn interpreter_evaluates_live_f80_pipeline_and_json_roundtrips() {
    let entry = Key {
        pc: 0x1000,
        context: vec![],
    };
    let program = Program {
        registers: vec![RegDecl {
            name: "rax".into(),
            width: 64,
        }],
        initial_regs: vec![],
        initial_flags: vec![],
        segments: vec![],
        stack: None,
        entry: entry.clone(),
        blocks: vec![Block {
            key: entry,
            effects: vec![
                // a = F80::from_i64(9)
                Effect::F80 {
                    f80_op: "from_i64".into(),
                    outs: vec![v(1), v(2)],
                    ins: vec![ci(9)],
                },
                // r = sqrt(a) = 3.0
                Effect::F80 {
                    f80_op: "sqrt".into(),
                    outs: vec![v(3), v(4)],
                    ins: vec![va(1), va(2)],
                },
                // b = F80::from_i64(4)
                Effect::F80 {
                    f80_op: "from_i64".into(),
                    outs: vec![v(5), v(6)],
                    ins: vec![ci(4)],
                },
                // sum = r + b = 7.0
                Effect::F80 {
                    f80_op: "add".into(),
                    outs: vec![v(7), v(8)],
                    ins: vec![va(3), va(4), va(5), va(6)],
                },
                // status = to_i64_trunc(sum) = 7
                Effect::F80 {
                    f80_op: "to_i64_trunc".into(),
                    outs: vec![v(9)],
                    ins: vec![va(7), va(8)],
                },
            ],
            terminator: Terminator::Exit { status: va(9) },
        }],
        vector_registers: vec![],
        initial_vectors: vec![],
        linux_runtime: false,
        process_entry: None,
    };

    let json = program.to_json().expect("serialize F80 program");
    let parsed = Program::from_json(&json).expect("deserialize F80 program");
    let res = evaluate(&parsed, &EvalOptions::default()).expect("evaluate F80 program");
    assert_eq!(res.status, 7);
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
