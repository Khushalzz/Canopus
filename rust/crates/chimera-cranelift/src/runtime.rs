//! AArch64 companion runtime for the Cranelift backend.
//!
//! The generated assembly carries the guest memory image, the bounded virtual
//! Linux policies (shared verbatim with `chimera-codegen::runtime`), and C-ABI
//! wrappers that Cranelift calls for mapped loads/stores, TLS, division, and
//! syscalls. Sharing the policy assembly keeps the two backends' security and
//! fault semantics identical.

use chimera_codegen::runtime;
use chimera_ir::ir::{Effect, Program, Terminator};
use std::collections::BTreeSet;

fn emit_imm(reg: &str, value: u64) -> String {
    if value == 0 {
        return format!("mov {reg}, #0");
    }
    let mut out = String::new();
    let mut first = true;
    for i in 0..4 {
        let chunk = (value >> (16 * i)) & 0xffff;
        if chunk == 0 {
            continue;
        }
        if first {
            out.push_str(&format!("movz {reg}, #{chunk}, lsl #{}", 16 * i));
            first = false;
        } else {
            out.push_str(&format!("\nmovk {reg}, #{chunk}, lsl #{}", 16 * i));
        }
    }
    if first {
        format!("mov {reg}, #0")
    } else {
        out
    }
}

fn bytes_asm(out: &mut String, data: &[u8]) {
    for chunk in data.chunks(16) {
        out.push_str("  .byte ");
        out.push_str(
            &chunk
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(", "),
        );
        out.push('\n');
    }
}

/// Symbols Cranelift emits relocations against in the runtime assembly.
pub const STATE_SYM: &str = "chimera_rt_state";
pub const TLS_SYM: &str = "chimera_rt_tls_base";
pub const TID_SYM: &str = "chimera_rt_tid_addr";
pub const BUDGET_SYM: &str = "chimera_rt_stdio_budget";
pub const ARENA_HIGH_SYM: &str = "chimera_rt_arena_high";
pub const ARGC_SYM: &str = "chimera_rt_argc";
pub const ARGV_SYM: &str = "chimera_rt_argv";

pub fn map_helper_name(kind: &str) -> String {
    format!("chimera_rt_map_{kind}")
}

pub fn service_name(service: &str) -> String {
    format!("chimera_rt_service_{service}")
}

/// Emit the full AArch64 runtime assembly for `program`.
pub fn emit_runtime_asm(program: &Program) -> Result<String, String> {
    let mut out = String::new();
    out.push_str("// Generated Chimera Cranelift companion runtime (AArch64 Linux).\n");
    out.push_str(".text\n.p2align 2\n");

    let mut services = BTreeSet::new();
    let mut unimplemented: Vec<String> = Vec::new();
    for blk in &program.blocks {
        if let Terminator::Syscall { service, .. } = &blk.terminator {
            services.insert(service.clone());
        }
        if let Terminator::UnimplementedTrap { text, .. } = &blk.terminator {
            if !unimplemented.contains(text) {
                unimplemented.push(text.clone());
            }
        }
    }

    // Fault / diagnostic helpers.
    out.push_str(
        ".global chimera_rt_unimplemented\n.type chimera_rt_unimplemented, %function\n"
        "chimera_rt_unimplemented:\n"
        "  stp x29, x30, [sp, #-16]!\n"
        "  mov x2, x1\n"
        "  mov x1, x0\n"
        "  mov x0, #2\n"
        "  mov x8, #64\n"
        "  svc #0\n"
        "  ldp x29, x30, [sp], #16\n"
        "  mov x0, #124\n"
        "  ret\n",
    );

    // 128/64 division helper: (lo, hi, rhs, flags, out_ptr) -> 0 ok / 1 fault.
    // flags bit0 = signed, bit1 = remainder. Mirrors chimera-codegen's divide_wide.
    out.push_str(
        ".global chimera_rt_div\n.type chimera_rt_div, %function\n"
        "chimera_rt_div:\n"
        "  stp x29, x30, [sp, #-16]!\n"
        "  mov x9, x4\n" // out_ptr
        "  mov x10, x3\n" // flags
        "  cbz x2, .div_fault\n"
        "  and x11, x10, #1\n" // signed
        "  cbz x11, .div_unsigned\n"
        "  asr x4, x1, #63\n"
        "  asr x5, x2, #63\n"
        "  eor x0, x0, x4\n"
        "  eor x1, x1, x4\n"
        "  subs x0, x0, x4\n"
        "  sbc x1, x1, x4\n"
        "  eor x2, x2, x5\n"
        "  sub x2, x2, x5\n"
        "  eor x5, x5, x4\n"
        "  b .div_wide\n"
        ".div_unsigned:\n"
        "  mov x4, #0\n"
        "  mov x5, #0\n"
        ".div_wide:\n"
        "  cmp x1, x2\n"
        "  b.hs .div_fault\n"
        "  cbnz x1, .div_loop_init\n"
        "  udiv x3, x0, x2\n"
        "  msub x1, x3, x2, x0\n"
        "  mov x0, x3\n"
        "  b .div_wide_done\n"
        ".div_loop_init:\n"
        "  mov x3, #64\n"
        ".div_loop:\n"
        "  adds x0, x0, x0\n"
        "  adcs x1, x1, x1\n"
        "  b.cs .div_sub\n"
        "  cmp x1, x2\n"
        "  b.lo .div_next\n"
        ".div_sub:\n"
        "  sub x1, x1, x2\n"
        "  orr x0, x0, #1\n"
        ".div_next:\n"
        "  subs x3, x3, #1\n"
        "  b.ne .div_loop\n"
        ".div_wide_done:\n"
        "  cbz x11, .div_sign_done\n"
        "  mov x3, #0x7fffffffffffffff\n"
        "  sub x3, x3, x5\n"
        "  cmp x0, x3\n"
        "  b.hi .div_fault\n"
        "  eor x0, x0, x5\n"
        "  sub x0, x0, x5\n"
        "  eor x1, x1, x4\n"
        "  sub x1, x1, x4\n"
        ".div_sign_done:\n"
        "  and x12, x10, #2\n"
        "  cbz x12, .div_store\n"
        "  mov x0, x1\n"
        ".div_store:\n"
        "  str x0, [x9]\n"
        "  mov x0, #0\n"
        "  ldp x29, x30, [sp], #16\n"
        "  ret\n"
        ".div_fault:\n"
        "  mov x0, #1\n"
        "  ldp x29, x30, [sp], #16\n"
        "  ret\n",
    );

    // Guest startup stack builder (ported from chimera-codegen::startup::emit).
    if let Some(entry) = &program.process_entry {
        let stack = program.stack.as_ref().ok_or("cranelift backend: missing entry stack")?;
        if !program.linux_runtime
            || stack.size != 65536
            || stack.base % 16 != 0
            || !stack.initial.is_empty()
            || program.initial_regs.iter().any(|r| r.0 == "rsp")
        {
            return Err("cranelift backend: invalid process stack".into());
        }
        let rsp_slot = program
            .registers
            .iter()
            .position(|r| r.name == "rsp")
            .ok_or("cranelift backend: missing rsp register")?
            * 8;
        let mut aux = vec![(6u64, 4096u64), (9, program.entry.pc)];
        if let Some((address, stride, count)) = entry.phdr {
            if stride != 56
                || !(1..=256).contains(&count)
                || address == 0
                || !program.segments.iter().any(|seg| {
                    seg.flags & 4 != 0
                        && address
                            .checked_sub(seg.vaddr)
                            .and_then(|off| off.checked_add(stride * count))
                            .is_some_and(|end| end <= seg.data.len() as u64)
                })
            {
                return Err("cranelift backend: invalid guest PHDR range".into());
            }
            aux.extend([(3, address), (4, stride), (5, count)]);
        }
        out.push_str(
            ".global chimera_rt_startup\n.type chimera_rt_startup, %function\n"
            "chimera_rt_startup:\n"
            "  stp x29, x30, [sp, #-16]!\n"
            "  mov x19, x0\n"
            "  mov x29, x1\n"
            "  adrp x20, chimera_rt_state\n"
            "  add x20, x20, :lo12:chimera_rt_state\n"
            "  adrp x21, chimera_scratch\n"
            "  add x21, x21, :lo12:chimera_scratch\n",
        );
        out.push_str(&emit_imm("x10", stack.base));
        out.push_str(
            "\n  cbz x19, .startup_fault\n"
            "  cmp x19, #128\n"
            "  b.hi .startup_fault\n"
            "  adrp x11, chimera_stack\n"
            "  add x11, x11, :lo12:chimera_stack\n"
            "  mov x9, #65536\n"
            "  mov x12, #0\n"
            "  mov x13, #16384\n"
            ".argv_next:\n"
            "  ldr x14, [x29, x12, lsl #3]\n"
            "  cbz x14, .startup_fault\n"
            "  mov x15, #0\n"
            ".argv_scan:\n"
            "  cbz x13, .startup_fault\n"
            "  sub x13, x13, #1\n"
            "  ldrb w16, [x14, x15]\n"
            "  add x15, x15, #1\n"
            "  cbnz w16, .argv_scan\n"
            "  sub x9, x9, x15\n"
            "  add x16, x10, x9\n"
            "  str x16, [x21, x12, lsl #3]\n"
            "  add x16, x11, x9\n"
            ".argv_copy:\n"
            "  ldrb w17, [x14], #1\n"
            "  strb w17, [x16], #1\n"
            "  cbnz w17, .argv_copy\n"
            "  add x12, x12, #1\n"
            "  cmp x12, x19\n"
            "  b.lo .argv_next\n"
            "  sub x9, x9, #16\n"
            "  add x0, x11, x9\n"
            "  mov x1, #16\n"
            "  mov x2, #0\n"
            "  mov x8, #278\n"
            "  svc #0\n"
            "  cmp x0, #16\n"
            "  b.ne .startup_fault\n"
            "  add x14, x10, x9\n",
        );
        out.push_str(&emit_imm("x12", (3 + 2 * (aux.len() as u64 + 3)) * 8));
        out.push_str(
            "\n  sub x9, x9, x12\n"
            "  sub x9, x9, x19, lsl #3\n"
            "  and x9, x9, #-16\n"
            "  add x12, x10, x9\n"
            "  mov x13, #-1\n",
        );
        out.push_str(&format!(
            "  str x12, [x20, #{rsp_slot}]\n  str x13, [x20, #{}]\n",
            rsp_slot + 8
        ));
        out.push_str(
            "  add x12, x11, x9\n"
            "  str x19, [x12], #8\n"
            "  mov x13, #0\n"
            ".argv_ptr:\n"
            "  ldr x15, [x21, x13, lsl #3]\n"
            "  str x15, [x12], #8\n"
            "  add x13, x13, #1\n"
            "  cmp x13, x19\n"
            "  b.lo .argv_ptr\n"
            "  stp xzr, xzr, [x12], #16\n",
        );
        for (tag, value) in aux {
            out.push_str(&emit_imm("x13", tag));
            out.push('\n');
            out.push_str(&emit_imm("x15", value));
            out.push_str("\n  stp x13, x15, [x12], #16\n");
        }
        out.push_str(
            "  mov x13, #25\n"
            "  stp x13, x14, [x12], #16\n"
            "  mov x13, #31\n"
            "  ldr x15, [x21]\n"
            "  stp x13, x15, [x12], #16\n"
            "  stp xzr, xzr, [x12]\n"
            "  adrp x12, chimera_stack_defined\n"
            "  add x12, x12, :lo12:chimera_stack_defined\n"
            "  mov w13, #1\n"
            ".argv_defined:\n"
            "  strb w13, [x12, x9]\n"
            "  add x9, x9, #1\n"
            "  cmp x9, #65536\n"
            "  b.lo .argv_defined\n"
            "  mov x0, #0\n"
            "  ldp x29, x30, [sp], #16\n"
            "  ret\n"
            ".startup_fault:\n"
            "  mov x0, #1\n"
            "  ldp x29, x30, [sp], #16\n"
            "  ret\n",
        );
    }

    // Memory mapping helpers with the exact region/permission policy of chimera-codegen.
    let mut regions: Vec<(u64, u64, u8, String)> = Vec::new();
    for (i, s) in program.segments.iter().enumerate() {
        let end = s
            .vaddr
            .checked_add(s.memsz)
            .ok_or("cranelift backend: segment overflow")?;
        regions.push((s.vaddr, end, s.flags, format!("chimera_segment_{i}")));
    }
    if let Some(s) = &program.stack {
        let end = s
            .base
            .checked_add(s.size)
            .ok_or("cranelift backend: stack overflow")?;
        regions.push((s.base, end, 6, "chimera_stack".into()));
    }
    let mut total = 0u64;
    for (base, end, _, _) in &regions {
        total = total
            .checked_add(end - base)
            .ok_or("cranelift backend: memory size overflow")?;
    }
    if total > 16 * 1024 * 1024 {
        return Err("cranelift backend: native guest memory exceeds 16 MiB".into());
    }
    for (i, a) in regions.iter().enumerate() {
        if regions[i + 1..]
            .iter()
            .any(|b| a.0 < b.1 && b.0 < a.1)
        {
            return Err("cranelift backend: overlapping guest memory regions".into());
        }
    }
    if program.linux_runtime
        && regions
            .iter()
            .any(|r| r.0 < runtime::ARENA_BASE + runtime::ARENA_SIZE && runtime::ARENA_BASE < r.1)
    {
        return Err("cranelift backend: guest region overlaps virtual mmap arena".into());
    }
    for (helper, permission) in [
        ("read", 4u8),
        ("write", 2),
        ("stack_read", 6),
        ("stack_write", 6),
        ("probe_read", 4),
        ("probe_write", 2),
        ("poll_read", 4),
    ] {
        let probe = helper.starts_with("probe") || helper == "poll_read";
        let probe_fail = format!(".map_probe_fail_{helper}");
        let failure = if probe { probe_fail.as_str() } else { ".fault" };
        let sym = map_helper_name(helper);
        out.push_str(&format!(
            ".global {sym}\n.type {sym}, %function\n{sym}:\n"
        ));
        out.push_str(&format!(
            "  stp x29, x30, [sp, #-32]!\n"
            "  str x28, [sp, #16]\n"
            "  adrp x28, chimera_rt_arena_high\n"
            "  ldr x28, [x28, :lo12:chimera_rt_arena_high]\n"
            "  adds x2, x0, x1\n"
            "  b.cs {failure}\n"
        ));
        for (idx, (base, end, flags, label)) in regions.iter().enumerate() {
            if flags & permission != permission
                || (helper.starts_with("stack") && label != "chimera_stack")
            {
                continue;
            }
            let next = format!(".map_{helper}_next_{idx}");
            out.push_str(&emit_imm("x3", *base));
            out.push_str(&format!(
                "\n  cmp x0, x3\n  b.lo {next}\n"
            ));
            out.push_str(&emit_imm("x4", *end));
            out.push_str(&format!(
                "\n  cmp x2, x4\n  b.hi {next}\n  sub x0, x0, x3\n"
            ));
            if label == "chimera_stack" && !helper.starts_with("probe") && program.process_entry.is_none() {
                let loop_label = format!(".map_{helper}_def_{idx}");
                let done = format!(".map_{helper}_def_done_{idx}");
                out.push_str(&format!(
                    "  adrp x5, chimera_stack_defined\n"
                    "  add x5, x5, :lo12:chimera_stack_defined\n"
                    "  add x5, x5, x0\n"
                    "  mov x6, x1\n"
                    "  cbz x6, {done}\n"
                    "{loop_label}:\n"
                ));
                if helper.ends_with("write") {
                    out.push_str("  mov w7, #1\n  strb w7, [x5], #1\n");
                } else {
                    out.push_str(&format!("  ldrb w7, [x5], #1\n  cbz w7, {failure}\n"));
                }
                out.push_str(&format!(
                    "  subs x6, x6, #1\n  b.ne {loop_label}\n{done}:\n"
                ));
            }
            out.push_str(&format!(
                "  adrp x3, {label}\n  add x3, x3, :lo12:{label}\n"
                "  add x0, x0, x3\n"
                "  ldr x28, [sp, #16]\n  ldp x29, x30, [sp], #32\n  ret\n"
                "{next}:\n"
            ));
        }
        if program.linux_runtime && !helper.starts_with("stack") {
            out.push_str(&emit_imm("x3", runtime::ARENA_BASE));
            out.push_str(&format!(
                "\n  cmp x0, x3\n  b.lo {failure}\n"
                "  sub x0, x0, x3\n"
                "  cmp x0, x28\n  b.hs {failure}\n"
                "  sub x2, x2, x3\n"
                "  lsr x4, x0, #12\n"
                "  adrp x3, chimera_arena_ends\n"
                "  add x3, x3, :lo12:chimera_arena_ends\n"
                "  ldr w4, [x3, x4, lsl #2]\n"
                "  cbz w4, {failure}\n"
                "  cmp x2, x4\n  b.hi {failure}\n"
                "  adrp x3, chimera_arena\n"
                "  add x3, x3, :lo12:chimera_arena\n"
                "  add x0, x0, x3\n"
                "  ldr x28, [sp, #16]\n  ldp x29, x30, [sp], #32\n  ret\n"
            ));
        }
        if probe {
            out.push_str(&format!(
                "{probe_fail}:\n"
                "  mov x0, #0\n"
                "  ldr x28, [sp, #16]\n  ldp x29, x30, [sp], #32\n  ret\n"
            ));
        } else {
            out.push_str("  b .fault\n");
        }
    }

    // Stream services (read/write) use the same bounded policy as chimera-codegen.
    let limit: u64 = 4 * 1024 * 1024;
    out.push_str(".service_write:\n");
    out.push_str(&format!(
        "  cmp x0, #1\n  b.lo .write_bad_fd\n"
        "  cmp x0, #2\n  b.hi .write_bad_fd\n"
        "  cmp x2, #{limit}\n  b.hi .fault\n"
        "  adds x10, x23, x2\n  b.cs .fault\n"
        "  cmp x10, #{limit}\n  b.hi .fault\n"
        "  mov x14, x0\n  mov x15, x2\n"
        "  mov x1, x2\n  bl .map_read\n"
        "  mov x1, x0\n  mov x0, x14\n  mov x2, x15\n"
        "  mov x8, #64\n  svc #0\n"
        "  cmp x0, #0\n  b.lt .fault\n"
        "  add x23, x23, x0\n  ret\n"
        ".write_bad_fd:\n  mov x0, #-9\n  ret\n"
    ));
    out.push_str(".service_read:\n");
    out.push_str(&format!(
        "  cbz x0, .read_fd_ready\n"
        "  cmp x0, #3\n  b.lo .read_bad_fd\n"
        "  cmp x0, #18\n  b.hi .read_bad_fd\n"
        "  sub x4, x0, #3\n"
        "  adrp x5, chimera_guest_fds\n  add x5, x5, :lo12:chimera_guest_fds\n"
        "  ldr w0, [x5, x4, lsl #2]\n"
        "  cbz w0, .read_bad_fd\n"
        "  sub x0, x0, #1\n"
        ".read_fd_ready:\n"
        "  cmp x2, #{limit}\n  b.hi .fault\n"
        "  mov x14, x0\n  mov x15, x2\n  mov x16, x1\n"
        "  mov x0, x16\n  mov x1, x15\n"
        "  bl .map_probe_write\n  cbz x0, .fault\n"
        "  mov x1, x0\n  mov x0, x14\n  mov x2, x15\n"
        "  mov x8, #63\n  svc #0\n"
        "  cmp x0, #0\n  b.le .read_done\n"
        "  mov x17, x0\n  mov x1, x0\n  mov x0, x16\n"
        "  bl .map_write\n  mov x0, x17\n  b .read_done\n"
        ".read_bad_fd:\n  mov x0, #-9\n"
        ".read_done:\n  ret\n"
    ));

    if program.linux_runtime {
        out.push_str(runtime::helpers());
    }

    // C-ABI service wrappers: `chimera_rt_service_<name>(a0..a5) -> i64`.
    // They load the runtime's x20..x28 state from assembly globals before
    // calling the shared policy implementation, then restore callee-saved regs.
    let mut all_services: BTreeSet<String> = services;
    if program.linux_runtime {
        for s in [
            "getpid", "set_tid_address", "close", "brk", "arch_prctl", "munmap", "fstat",
            "clock_gettime", "sched_getaffinity", "writev_stdio", "poll_stdio", "open_denied",
            "open", "ioctl_nontty", "futex_wait_private", "futex_wake_private", "lseek", "readv",
            "openat", "rt_sigaction", "rt_sigprocmask", "mmap_anon",
        ] {
            all_services.insert(s.into());
        }
    }
    for service in all_services {
        let arity = if matches!(service.as_str(), "read" | "write") {
            Some(3)
        } else {
            runtime::arity(&service)
        };
        let Some(arity) = arity else {
            return Err(format!(
                "cranelift backend: unknown syscall service {service}"
            ));
        };
        let sym = service_name(&service);
        out.push_str(&format!(
            ".global {sym}\n.type {sym}, %function\n{sym}:\n"
            "  stp x29, x30, [sp, #-96]!\n"
            "  stp x19, x20, [sp, #16]\n"
            "  stp x21, x22, [sp, #32]\n"
            "  stp x23, x24, [sp, #48]\n"
            "  stp x25, x26, [sp, #64]\n"
            "  stp x27, x28, [sp, #80]\n"
            "  mov x9, x0\n  mov x10, x1\n  mov x11, x2\n"
            "  mov x12, x3\n  mov x13, x4\n  mov x14, x5\n"
        ));
        out.push_str(&load_runtime_regs());
        for (i, reg) in ["x9", "x10", "x11", "x12", "x13", "x14"]
            .iter()
            .take(arity)
            .enumerate()
        {
            out.push_str(&format!("  mov x{i}, {reg}\n"));
        }
        out.push_str(&format!("  bl .service_{service}\n  mov x9, x0\n"));
        for (reg, sym) in [
            ("x23", crate::BUDGET_SYM),
            ("x26", crate::TLS_SYM),
            ("x27", crate::TID_SYM),
            ("x28", crate::ARENA_HIGH_SYM),
        ] {
            out.push_str(&format!(
                "  adrp x10, {sym}\n  str {reg}, [x10, :lo12:{sym}]\n"
            ));
        }
        out.push_str(
            "  ldp x27, x28, [sp, #80]\n"
            "  ldp x25, x26, [sp, #64]\n"
            "  ldp x23, x24, [sp, #48]\n"
            "  ldp x21, x22, [sp, #32]\n"
            "  ldp x19, x20, [sp, #16]\n"
            "  ldp x29, x30, [sp], #96\n"
            "  mov x0, x9\n"
            "  ret\n"
        ));
    }

    // Fault exit: write message to stderr then exit(125).
    out.push_str(
        ".fault:\n"
        "  mov x0, #2\n"
        "  adrp x1, chimera_fault_message\n"
        "  add x1, x1, :lo12:chimera_fault_message\n"
        "  mov x2, #30\n"
        "  mov x8, #64\n"
        "  svc #0\n"
        "  mov x0, #125\n"
        "  mov x8, #93\n"
        "  svc #0\n"
        "  brk #0\n",
    );

    // Read-only data.
    out.push_str(".section .rodata\n.p2align 1\n");
    out.push_str("chimera_fault_message:\n.ascii \"CHIMERA: native runtime fault\\n\"\n");
    for (i, msg) in unimplemented.iter().enumerate() {
        out.push_str(&format!("chimera_unimplemented_{i}:\n"));
        bytes_asm(&mut out, msg.as_bytes());
    }
    out.push_str(".p2align 1\nchimera_allowed_dirs_blob:\n");
    let mut blob: Vec<u8> = Vec::new();
    for d in &program.permitted_dirs {
        let len = d.len() as u16;
        blob.extend_from_slice(&len.to_le_bytes());
        blob.extend_from_slice(d.as_bytes());
    }
    blob.extend_from_slice(&0u16.to_le_bytes());
    bytes_asm(&mut out, &blob);

    // Writable guest state and runtime globals.
    out.push_str(".bss\n.p2align 4\n");
    out.push_str(&format!(".global {STATE_SYM}\n{STATE_SYM}: .zero {}\n", crate::STATE_SIZE));
    out.push_str("chimera_scratch: .zero 32768\n");
    out.push_str(&format!(
        "chimera_vstate: .zero {}\nchimera_vscratch: .zero 32768\n",
        program.vector_registers.len() * 32
    ));
    out.push_str(&format!(".global {TLS_SYM}\n{TLS_SYM}: .zero 8\n"));
    out.push_str(&format!(".global {TID_SYM}\n{TID_SYM}: .zero 8\n"));
    out.push_str(&format!(".global {BUDGET_SYM}\n{BUDGET_SYM}: .zero 8\n"));
    out.push_str(&format!(".global {ARENA_HIGH_SYM}\n{ARENA_HIGH_SYM}: .zero 8\n"));
    out.push_str(&format!(".global {ARGC_SYM}\n{ARGC_SYM}: .zero 8\n"));
    out.push_str(&format!(".global {ARGV_SYM}\n{ARGV_SYM}: .zero 8\n"));
    out.push_str("chimera_arena_ends: .zero 16384\n.p2align 2\nchimera_guest_fds: .zero 64\n");
    out.push_str(&format!(
        "chimera_arena: .zero {}\n",
        runtime::ARENA_SIZE
    ));
    if program.stack.is_some() {
        out.push_str("chimera_stack_defined: .zero 65536\n");
    }

    // Initialized guest memory images.
    out.push_str(".data\n.p2align 4\n");
    for (i, s) in program.segments.iter().enumerate() {
        out.push_str(&format!("chimera_segment_{i}:\n"));
        bytes_asm(&mut out, &s.data);
        out.push_str(&format!("  .zero {}\n", s.memsz - s.data.len() as u64));
    }
    if let Some(s) = &program.stack {
        out.push_str("chimera_stack:\n");
        bytes_asm(&mut out, &s.initial);
        out.push_str(&format!("  .zero {}\n", s.size - s.initial.len() as u64));
    }
    Ok(out)
}

fn load_runtime_regs() -> String {
    let mut s = String::new();
    for (reg, sym) in [
        ("x20", crate::STATE_SYM),
        ("x21", "chimera_scratch"),
        ("x22", "chimera_fuel"),
        ("x23", crate::BUDGET_SYM),
        ("x24", "chimera_vstate"),
        ("x25", "chimera_vscratch"),
        ("x26", crate::TLS_SYM),
        ("x27", crate::TID_SYM),
        ("x28", crate::ARENA_HIGH_SYM),
    ] {
        s.push_str(&format!("  adrp {reg}, {sym}\n  add {reg}, {reg}, :lo12:{sym}\n"));
        if reg == "x22" {
            s.push_str(&format!("  ldr {reg}, [{reg}]\n"));
        } else if matches!(reg, "x23" | "x26" | "x27" | "x28") {
            s.push_str(&format!("  ldr {reg}, [{reg}]\n"));
        }
    }
    s
}

/// Entry stub for linking a full executable: `_start` for static musl, `main` for Android.
pub fn emit_entry_stub(android: bool) -> String {
    let mut out = String::new();
    out.push_str(".text\n.p2align 2\n");
    if android {
        out.push_str(
            ".global main\n.type main, %function\n"
            "main:\n"
            "  stp x29, x30, [sp, #-16]!\n"
            "  mov x29, sp\n"
            "  adrp x9, chimera_rt_argc\n  str x0, [x9, :lo12:chimera_rt_argc]\n"
            "  adrp x9, chimera_rt_argv\n  str x1, [x9, :lo12:chimera_rt_argv]\n",
        );
    } else {
        out.push_str(
            ".global _start\n.type _start, %function\n"
            "_start:\n"
            "  ldr x0, [sp]\n"
            "  add x1, sp, #8\n"
            "  adrp x9, chimera_rt_argc\n  str x0, [x9, :lo12:chimera_rt_argc]\n"
            "  adrp x9, chimera_rt_argv\n  str x1, [x9, :lo12:chimera_rt_argv]\n",
        );
    }
    out.push_str(&format!(
        "  adrp x0, {STATE_SYM}\n  add x0, x0, :lo12:{STATE_SYM}\n"
        "  mov x1, #0\n"
        "  bl chimera_entry\n"
    ));
    if android {
        out.push_str("  ldp x29, x30, [sp], #16\n  ret\n");
    } else {
        out.push_str("  mov x8, #93\n  svc #0\n");
    }
    out.push_str(".bss\nchimera_fuel: .zero 8\n");
    out
}

/// Whether `program` contains any effects the runtime assembly must handle.
pub fn uses_linux_runtime(program: &Program) -> bool {
    program.linux_runtime
        || program.blocks.iter().any(|b| {
            b.effects.iter().any(|e| matches!(e, Effect::FsLoad { .. } | Effect::FsStore { .. }))
                || matches!(&b.terminator, Terminator::Syscall { .. })
        })
}
