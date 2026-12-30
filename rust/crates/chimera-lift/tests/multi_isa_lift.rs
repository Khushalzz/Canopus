//! Multi-ISA frontend tests: AArch64 / RV64GC guest ELF loading, shared-IR
//! lifting, fail-closed RVV rejection, and Cranelift AOT object emission for
//! all three destination architectures (x86-64, AArch64, RV64GC).

use chimera_codegen::{compile_native_object, CraneliftConfig, NativeTarget};
use chimera_lift::{lift_image, load_binary, BinaryFormat, LiftConfig};

fn build_elf(machine: u16, code: &[u8]) -> Vec<u8> {
    let entry: u64 = 0x401000;
    let code_off: usize = 0x100;
    let mut out = vec![0u8; code_off + code.len()];
    // ELF64 header
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    out[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out[18..20].copy_from_slice(&machine.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[24..32].copy_from_slice(&entry.to_le_bytes());
    out[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    out[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    out[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    out[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
                                                      // One PT_LOAD (R|X) covering the code.
    let ph = 64;
    out[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    out[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    out[ph + 8..ph + 16].copy_from_slice(&(code_off as u64).to_le_bytes());
    out[ph + 16..ph + 24].copy_from_slice(&entry.to_le_bytes());
    out[ph + 24..ph + 32].copy_from_slice(&entry.to_le_bytes());
    out[ph + 32..ph + 40].copy_from_slice(&(code.len() as u64).to_le_bytes());
    out[ph + 40..ph + 48].copy_from_slice(&(code.len() as u64).to_le_bytes());
    out[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    out[code_off..].copy_from_slice(code);
    out
}

fn elf_machine(obj: &[u8]) -> u16 {
    assert_eq!(&obj[0..4], b"\x7fELF", "object must be an ELF");
    u16::from_le_bytes([obj[18], obj[19]])
}

fn arm_insns(insns: &[u32]) -> Vec<u8> {
    insns.iter().flat_map(|i| i.to_le_bytes()).collect()
}

fn rv_insns(insns: &[u32]) -> Vec<u8> {
    insns.iter().flat_map(|i| i.to_le_bytes()).collect()
}

#[test]
fn loads_and_lifts_aarch64_and_rv64_elfs() {
    // AArch64: mov x0,#42 ; mov x8,#93 ; svc #0
    let arm = build_elf(183, &arm_insns(&[0xd280_0540, 0xd280_0ba8, 0xd400_0001]));
    let img = load_binary(&arm).expect("load aarch64 elf");
    assert_eq!(img.format, BinaryFormat::Elf64Aarch64);
    let res = lift_image(&img, &LiftConfig::default()).expect("lift aarch64");
    assert!(!res.program.blocks.is_empty());
    assert!(res.program.registers.iter().any(|r| r.name == "sp"));
    assert!(matches!(
        res.program.blocks[0].terminator,
        chimera_ir::Terminator::Exit { .. }
    ));

    // AArch64 with a syscall continuation: mov x0,#42 ; mov x8,#64 ; svc #0 ; b .
    let arm_sys = build_elf(
        183,
        &arm_insns(&[0xd280_0540, 0xd280_0808, 0xd400_0001, 0x1400_0000]),
    );
    let img = load_binary(&arm_sys).expect("load aarch64 syscall elf");
    let res = lift_image(&img, &LiftConfig::default()).expect("lift aarch64 syscall");
    assert!(res.program.blocks.iter().any(|b| matches!(
        &b.terminator,
        chimera_ir::Terminator::Syscall { service, .. } if service == "linux_raw_generic"
    )));

    // RV64: addi a0,x0,42 ; addi a7,x0,93 ; ecall
    let rv = build_elf(243, &rv_insns(&[0x02a0_0513, 0x05d0_0893, 0x0000_0073]));
    let img = load_binary(&rv).expect("load rv64 elf");
    assert_eq!(img.format, BinaryFormat::Elf64Riscv64);
    let res = lift_image(&img, &LiftConfig::default()).expect("lift rv64");
    assert!(!res.program.blocks.is_empty());
    assert!(res.program.registers.iter().any(|r| r.name == "sp"));
    assert!(matches!(
        res.program.blocks[0].terminator,
        chimera_ir::Terminator::Exit { .. }
    ));

    // RV64 with syscall continuation: addi a0,x0,42 ; addi a7,x0,64 ; ecall ; jal x0, 0
    let rv_sys = build_elf(
        243,
        &rv_insns(&[0x02a0_0513, 0x0400_0893, 0x0000_0073, 0x0000_006f]),
    );
    let img = load_binary(&rv_sys).expect("load rv64 syscall elf");
    let res = lift_image(&img, &LiftConfig::default()).expect("lift rv64 syscall");
    assert!(res.program.blocks.iter().any(|b| matches!(
        &b.terminator,
        chimera_ir::Terminator::Syscall { service, .. } if service == "linux_raw_generic"
    )));
}

#[test]
fn compiles_shared_ir_to_three_destination_architectures() {
    let arm = build_elf(
        183,
        &arm_insns(&[0xd280_0540, 0xd280_0808, 0xd400_0001, 0x1400_0000]),
    );
    let img = load_binary(&arm).unwrap();
    let lifted = lift_image(&img, &LiftConfig::default()).unwrap();
    let (opt, _stats) = chimera_opt::optimize_program(&lifted.program);

    for (target, machine) in [
        (NativeTarget::X86_64Linux, 62u16),
        (NativeTarget::Aarch64Linux, 183),
        (NativeTarget::Riscv64Linux, 243),
    ] {
        let cfg = CraneliftConfig {
            target,
            ..CraneliftConfig::default()
        };
        let art = compile_native_object(&opt, &cfg)
            .unwrap_or_else(|e| panic!("compile for {target:?}: {e}"));
        assert_eq!(elf_machine(&art.object_bytes), machine);
        assert!(!art.runtime_c.is_empty());
        assert!(art.region_count >= 1);
    }

    let rv = build_elf(
        243,
        &rv_insns(&[0x02a0_0513, 0x0400_0893, 0x0000_0073, 0x0000_006f]),
    );
    let img = load_binary(&rv).unwrap();
    let lifted = lift_image(&img, &LiftConfig::default()).unwrap();
    for (target, machine) in [
        (NativeTarget::X86_64Linux, 62u16),
        (NativeTarget::Aarch64Linux, 183),
        (NativeTarget::Riscv64Linux, 243),
    ] {
        let cfg = CraneliftConfig {
            target,
            ..CraneliftConfig::default()
        };
        let art = compile_native_object(&lifted.program, &cfg)
            .unwrap_or_else(|e| panic!("compile rv guest for {target:?}: {e}"));
        assert_eq!(elf_machine(&art.object_bytes), machine);
    }
}

#[test]
fn rv64_vector_and_unknown_opcodes_fail_closed() {
    // OP-V (opcode 0x57) must never be accepted: RV64GC has no vector extension.
    let rvv = build_elf(243, &rv_insns(&[0x0000_0057]));
    let img = load_binary(&rvv).unwrap();
    let err = lift_image(&img, &LiftConfig::default()).expect_err("RVV must fail closed");
    assert!(matches!(
        err,
        chimera_lift::LiftError::UnsupportedOpcode { .. }
    ));

    // Unknown AArch64 encoding fails closed as well.
    let bad = build_elf(183, &arm_insns(&[0xffff_ffff]));
    let img = load_binary(&bad).unwrap();
    let err = lift_image(&img, &LiftConfig::default()).expect_err("unknown must fail closed");
    assert!(matches!(
        err,
        chimera_lift::LiftError::UnsupportedOpcode { .. }
    ));
}
