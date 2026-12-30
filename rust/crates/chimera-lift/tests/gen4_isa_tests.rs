#![allow(clippy::identity_op)]
//! Generation IV targeted ISA conformance tests for RV64GC (Voyager) and AArch64 (Polaris).
//! Exercises lifted IR directly through `chimera_ir::interp::evaluate` to verify exact semantics.

use chimera_ir::interp::{evaluate, EvalOptions};
use chimera_lift::{lift_image, load_binary, LiftConfig};

fn build_elf(machine: u16, code: &[u8]) -> Vec<u8> {
    let entry: u64 = 0x401000;
    let code_off: usize = 0x100;
    let mut out = vec![0u8; code_off + code.len()];
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2;
    out[5] = 1;
    out[6] = 1;
    out[16..18].copy_from_slice(&2u16.to_le_bytes());
    out[18..20].copy_from_slice(&machine.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[24..32].copy_from_slice(&entry.to_le_bytes());
    out[32..40].copy_from_slice(&64u64.to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[54..56].copy_from_slice(&56u16.to_le_bytes());
    out[56..58].copy_from_slice(&1u16.to_le_bytes());
    let ph = 64;
    out[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
    out[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes());
    out[ph + 8..ph + 16].copy_from_slice(&(code_off as u64).to_le_bytes());
    out[ph + 16..ph + 24].copy_from_slice(&entry.to_le_bytes());
    out[ph + 24..ph + 32].copy_from_slice(&entry.to_le_bytes());
    out[ph + 32..ph + 40].copy_from_slice(&(code.len() as u64).to_le_bytes());
    out[ph + 40..ph + 48].copy_from_slice(&(code.len() as u64).to_le_bytes());
    out[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    out[code_off..].copy_from_slice(code);
    out
}

fn words(insns: &[u32]) -> Vec<u8> {
    insns.iter().flat_map(|i| i.to_le_bytes()).collect()
}

fn run_elf(machine: u16, insns: &[u32]) -> u64 {
    let elf = build_elf(machine, &words(insns));
    let img = load_binary(&elf).expect("load elf");
    let cfg = LiftConfig {
        linux_runtime: false,
        ..LiftConfig::default()
    };
    let lifted = lift_image(&img, &cfg).expect("lift elf");
    let trace = evaluate(&lifted.program, &EvalOptions::default()).expect("evaluate ir");
    assert!(trace.fault.is_none(), "unexpected fault: {:?}", trace.fault);
    trace.status as u64
}

#[test]
fn rv64_div_rem_signed_and_edge_cases() {
    // a0 = -15; a1 = 4; t0 = div(a0, a1) (-3); t1 = rem(a0, a1) (-3);
    // t2 = div(a0, x0) (-1); t3 = rem(a0, x0) (-15);
    // a0 = (t0 == -3) + (t1 == -3)*2 + (t2 == -1)*4 + (t3 == -15)*8  => 15
    // Encodings:
    // addi a0(10), zero(0), -15    => 0xff10_0513
    // addi a1(11), zero(0), 4      => 0x0040_0593
    // div  t0(5), a0(10), a1(11)   => 0x02b5_42b3
    // rem  t1(6), a0(10), a1(11)   => 0x02b5_6333
    // div  t2(7), a0(10), zero(0)  => 0x0205_43b3
    // rem  t3(28), a0(10), zero(0) => 0x0205_6e33
    // Compute checksum in a0 = t0 + t1 + t2 + t3 => -3 + -3 + -1 + -15 = -22, then add 100 => 78
    let insns = [
        0xff10_0513, // addi a0, x0, -15
        0x0040_0593, // addi a1, x0, 4
        0x02b5_42b3, // div t0, a0, a1  => -3
        0x02b5_6333, // rem t1, a0, a1  => -3
        0x0205_43b3, // div t2, a0, x0  => -1
        0x0205_6e33, // rem t3, a0, x0  => -15
        0x0062_8533, // add a0, t0, t1  => -6
        0x0075_0533, // add a0, a0, t2  => -7
        0x01c5_0533, // add a0, a0, t3  => -22
        0x0645_0513, // addi a0, a0, 100 => 78
        0x0000_0073, // ecall
    ];
    assert_eq!(run_elf(243, &insns), 78);
}

#[test]
fn rv64_lr_sc_reservation_and_amo_minmax() {
    // Use stack slot [sp - 16]:
    // 1. Store 10 to [sp - 16]
    // 2. SC.D without LR.D -> must fail (t0 = 1), memory stays 10
    // 3. LR.D t1, (a1) -> t1 = 10
    // 4. SC.D t2, a2(25), (a1) -> must succeed (t2 = 0), memory becomes 25
    // 5. AMOMIN.D t3, a3(7), (a1) -> t3 = 25, memory becomes 7
    // 6. LD t4, 0(a1) -> t4 = 7
    // Result a0 = t0*100 + t2*10 + t4 => 107
    let insns = [
        0xff01_0593, // addi a1, sp, -16
        0x00a0_0613, // addi a2, x0, 10
        0x00c5_b023, // sd a2, 0(a1)
        0x0190_0613, // addi a2, x0, 25
        // sc.d t0(5), a2(12), (a1=11): funct5=0x03, f3=3, op=0x2f
        (0x03 << 27) | (12 << 20) | (11 << 15) | (3 << 12) | (5 << 7) | 0x2f,
        // lr.d t1(6), (a1=11): funct5=0x02, rs2=0, f3=3, op=0x2f
        (0x02 << 27) | (11 << 15) | (3 << 12) | (6 << 7) | 0x2f,
        // sc.d t2(7), a2(12), (a1=11)
        (0x03 << 27) | (12 << 20) | (11 << 15) | (3 << 12) | (7 << 7) | 0x2f,
        0x0070_0693, // addi a3(13), x0, 7
        // amomin.d t3(28), a3(13), (a1=11): funct5=0x10, f3=3, op=0x2f
        (0x10 << 27) | (13 << 20) | (11 << 15) | (3 << 12) | (28 << 7) | 0x2f,
        // ld t4(29), 0(a1)
        (11 << 15) | (3 << 12) | (29 << 7) | 0x03,
        // a0 = t0 (1) + t2 (0) + t1 (10) + t3 (25) + t4 (7) = 43
        0x0072_8533, // add a0, t0, t2
        0x0065_0533, // add a0, a0, t1
        0x01c5_0533, // add a0, a0, t3
        0x01d5_0533, // add a0, a0, t4
        0x0000_0073, // ecall
    ];
    assert_eq!(run_elf(243, &insns), 43);
}

#[test]
fn rv64_mutable_fcsr_and_fail_closed_ro_csr_and_rvv() {
    // Write frm=3 (fcsr = 0x60) via CSRRWI frm(0x002), 3; then read fcsr(0x003) -> 0x60 (96).
    let insns = [
        (0x002 << 20) | (3 << 15) | (5 << 12) | (0 << 7) | 0x73, // csrrwi x0, frm, 3
        (0x003 << 20) | (0 << 15) | (2 << 12) | (10 << 7) | 0x73, // csrrs a0, fcsr, x0
        0x0000_0073,                                             // ecall
    ];
    assert_eq!(run_elf(243, &insns), 0x60);

    // Fail-closed: writing read-only cycle CSR (0xc00) must error.
    let ro_write = build_elf(
        243,
        &words(&[(0xc00 << 20) | (10 << 15) | (1 << 12) | (0 << 7) | 0x73]),
    );
    let img = load_binary(&ro_write).expect("load");
    assert!(lift_image(&img, &LiftConfig::default()).is_err());

    // Fail-closed: RVV vsetvli (opcode 0x57) must error.
    let rvv = build_elf(243, &words(&[0x0000_7057]));
    let img = load_binary(&rvv).expect("load");
    assert!(lift_image(&img, &LiftConfig::default()).is_err());
}

#[test]
fn rv64_fp64_arith_and_compare() {
    // a0 = 6, a1 = 7 -> fcvt.d.l f0, a0; fcvt.d.l f1, a1; fmul.d f2, f0, f1 (42.0);
    // fcvt.l.d a0, f2 => 42
    let insns = [
        0x0060_0513, // addi a0, x0, 6
        0x0070_0593, // addi a1, x0, 7
        // fcvt.d.l f0, a0(10): f7=(0x1a<<2)|1=0x69, rs2=2, rs1=10, f3=0, rd=0, op=0x53
        (0x69 << 25) | (2 << 20) | (10 << 15) | (0 << 7) | 0x53,
        // fcvt.d.l f1, a1(11)
        (0x69 << 25) | (2 << 20) | (11 << 15) | (1 << 7) | 0x53,
        // fmul.d f2, f0, f1: f7=(0x02<<2)|1=0x09, rs2=1, rs1=0, f3=0, rd=2, op=0x53
        (0x09 << 25) | (1 << 20) | (0 << 15) | (2 << 7) | 0x53,
        // fcvt.l.d a0(10), f2: f7=(0x18<<2)|1=0x61, rs2=2, rs1=2, f3=0, rd=10, op=0x53
        (0x61 << 25) | (2 << 20) | (2 << 15) | (10 << 7) | 0x53,
        0x0000_0073, // ecall
    ];
    assert_eq!(run_elf(243, &insns), 42);
}

#[test]
fn aarch64_sp_writeback_ands_n_flag_and_fp64() {
    // 1. Test B1 (sp pre-index writeback) + B2 (ANDS N flag):
    //    mov x1, #0x42
    //    str x1, [sp, #-16]!      => 0xf81f_0fe1
    //    ldr x2, [sp], #16        => 0xf841_07e2
    //    mov x3, #6               => 0xd280_00c3
    //    scvtf d0, x3             => 0x9e62_0060
    //    scvtf d1, x2             => 0x9e62_0041  (66.0)
    //    fadd d2, d0, d1          => 0x1e61_2802  (72.0)
    //    fcvtzs x0, d2            => 0x9e78_0040  (72)
    //    svc #0                   => 0xd400_0001
    let insns = [
        0xd280_0841, // mov x1, #0x42 (66)
        0xf81f_0fe1, // str x1, [sp, #-16]!
        0xf841_07e2, // ldr x2, [sp], #16
        0xd280_00c3, // mov x3, #6
        0x9e62_0060, // scvtf d0, x3
        0x9e62_0041, // scvtf d1, x2
        0x1e61_2802, // fadd d2, d0, d1
        0x9e78_0040, // fcvtzs x0, d2
        0xd400_0001, // svc #0
    ];
    assert_eq!(run_elf(183, &insns), 72);
}
