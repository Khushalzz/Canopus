//! VELOCITY Milestone 3 scale benchmark:
//! Builds a deterministic multi-region Chimera IR program of N basic blocks,
//! runs cold disk-spilled compilation, warm 100%-hit compilation, and 1-block
//! selective invalidation, printing exact measured stage timings, spilled bytes,
//! peak RSS (`VmHWM`), and cgroup memory usage as JSON.

use chimera_codegen::{
    compile_native_object, read_cgroup_memory_bytes, read_peak_rss_kib, CraneliftConfig,
    NativeTarget,
};
use chimera_ir::{Atom, Block, Effect, Key, Program, RegDecl, Stack, Terminator, Ty, Value};
use std::path::PathBuf;
use std::time::Instant;

fn make_add_effects(inc: u64) -> Vec<Effect> {
    let v0 = Value {
        id: 0,
        ty: Ty::Bits(64),
    };
    let v1 = Value {
        id: 1,
        ty: Ty::Bits(64),
    };
    vec![
        Effect::ReadReg {
            out: v0,
            reg: "rax".into(),
            lsb: 0,
        },
        Effect::Alu {
            out: v1,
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
    ]
}

fn build_synthetic_program(num_blocks: usize) -> Program {
    let mut blocks = Vec::with_capacity(num_blocks);
    for i in 0..num_blocks {
        let pc = 0x401000u64 + (i as u64) * 4;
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
            effects: make_add_effects(1),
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
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let num_blocks: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(50_000);
    let region_budget: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(256);
    let cache_dir = args
        .get(3)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join(format!("velocity_bench_{num_blocks}")));

    let _ = std::fs::remove_dir_all(&cache_dir);
    let t_build = Instant::now();
    let mut prog = build_synthetic_program(num_blocks);
    let build_ir_ms = t_build.elapsed().as_millis() as u64;

    let cfg = CraneliftConfig {
        android: false,
        target: NativeTarget::Aarch64Linux,
        opt_level: "none",
        region_budget,
        cache_dir: Some(cache_dir.clone()),
        guest_isa: Default::default(),
        jobs: 1,
        proof_reuse_cache: None,
        proof_reuse_timeout_ms: 2000,
        proof_reuse_verifier: None,
    };

    // 1. Cold build (all regions compiled and spilled to disk)
    let t_cold = Instant::now();
    let cold = compile_native_object(&prog, &cfg).expect("cold compile");
    let cold_total_ms = t_cold.elapsed().as_millis() as u64;
    let cold_rss_kib = read_peak_rss_kib();
    let cold_cgroup_bytes = read_cgroup_memory_bytes();

    // 2. Warm build (100% cache hit)
    let t_warm = Instant::now();
    let warm = compile_native_object(&prog, &cfg).expect("warm compile");
    let warm_total_ms = t_warm.elapsed().as_millis() as u64;
    let warm_rss_kib = read_peak_rss_kib();

    // 3. Selective invalidation: mutate 1 block in the middle region
    let mut_idx = num_blocks / 2;
    prog.blocks[mut_idx].effects = make_add_effects(7);
    let t_sel = Instant::now();
    let sel = compile_native_object(&prog, &cfg).expect("selective compile");
    let sel_total_ms = t_sel.elapsed().as_millis() as u64;
    let peak_rss_kib = read_peak_rss_kib();
    let cgroup_bytes = read_cgroup_memory_bytes();

    assert_eq!(cold.telemetry.cache_hits, 0);
    assert_eq!(cold.telemetry.cache_misses, cold.region_count);
    assert_eq!(warm.telemetry.cache_hits, warm.region_count);
    assert_eq!(warm.telemetry.cache_misses, 0);
    assert_eq!(sel.telemetry.cache_misses, 1);
    assert_eq!(sel.telemetry.cache_hits, sel.region_count - 1);

    let _ = std::fs::remove_dir_all(&cache_dir);

    println!(
        "{{\"blocks\":{},\"region_budget\":{},\"regions\":{},\"build_ir_ms\":{},\"cold\":{{\"total_ms\":{},\"partition_ms\":{},\"compile_ms\":{},\"hits\":{},\"misses\":{},\"spilled_bytes\":{},\"dispatch_obj_bytes\":{},\"peak_rss_mib\":{:.2},\"cgroup_mib\":{:.2}}},\"warm\":{{\"total_ms\":{},\"partition_ms\":{},\"compile_ms\":{},\"hits\":{},\"misses\":{},\"peak_rss_mib\":{:.2}}},\"selective_invalidation\":{{\"total_ms\":{},\"partition_ms\":{},\"compile_ms\":{},\"hits\":{},\"misses\":{},\"peak_rss_mib\":{:.2},\"cgroup_mib\":{:.2}}}}}",
        num_blocks,
        region_budget,
        cold.region_count,
        build_ir_ms,
        cold_total_ms,
        cold.telemetry.partition_ms,
        cold.telemetry.compile_ms,
        cold.telemetry.cache_hits,
        cold.telemetry.cache_misses,
        cold.telemetry.spilled_object_bytes,
        cold.object_bytes.len(),
        cold_rss_kib as f64 / 1024.0,
        cold_cgroup_bytes as f64 / (1024.0 * 1024.0),
        warm_total_ms,
        warm.telemetry.partition_ms,
        warm.telemetry.compile_ms,
        warm.telemetry.cache_hits,
        warm.telemetry.cache_misses,
        warm_rss_kib as f64 / 1024.0,
        sel_total_ms,
        sel.telemetry.partition_ms,
        sel.telemetry.compile_ms,
        sel.telemetry.cache_hits,
        sel.telemetry.cache_misses,
        peak_rss_kib as f64 / 1024.0,
        cgroup_bytes as f64 / (1024.0 * 1024.0),
    );
}
