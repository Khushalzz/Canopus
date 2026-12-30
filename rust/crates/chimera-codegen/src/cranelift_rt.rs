//! Native C runtime support generator for the Cranelift AOT AArch64 backend.
//!
//! Provides checked guest memory isolation, synthetic stack definedness tracking,
//! bounded shadow stack, deterministic virtual CPUID/XGETBV (i5-10400 profile),
//! legalized 256-bit SIMD/FMA helpers, Linux/Win32 service models, and explicit
//! trap diagnostics (`exit 124` unimplemented, `exit 125` guest fault/HLT).
//!
//! Guest code itself is genuinely compiled to AArch64 machine code by Cranelift
//! (`chimera_guest_main(ChimeraVm *vm) -> int64_t`); no x86 bytes or interpreter
//! loop exist in the compiled output.

use chimera_ir::{Program, StubAbi};
use std::collections::HashMap;
use std::fmt::Write;

/// Byte offsets in `ChimeraVm` shared between Cranelift IR and C runtime.
pub const MAX_REGS: usize = 64;
pub const MAX_VREGS: usize = 32;
pub const VM_REGS_OFF: i32 = 0; // uint64_t regs[64][2] = 1024 bytes
pub const VM_FLAGS_OFF: i32 = 1024; // uint8_t flags[6][2] + 4 pad = 16 bytes
pub const VM_VREGS_OFF: i32 = 1040; // uint8_t vregs[32][32] = 1024 bytes
pub const VM_FS_BASE_OFF: i32 = 2064; // uint64_t fs_base
pub const VM_GS_BASE_OFF: i32 = 2072; // uint64_t gs_base
pub const VM_MXCSR_OFF: i32 = 2080; // uint32_t mxcsr

pub const FLAG_NAMES: [&str; 6] = ["CF", "ZF", "SF", "OF", "PF", "AF"];

pub fn flag_index(name: &str) -> Option<usize> {
    FLAG_NAMES.iter().position(|f| *f == name)
}

/// Emit a self-contained C99 runtime support file for linking with the Cranelift `.o`.
pub fn emit_runtime_c(program: &Program, reg_map: &HashMap<String, usize>) -> String {
    let mut c = String::with_capacity(16384);
    c.push_str(
        r#"/* Generated Chimera Cranelift AOT Runtime Support (AArch64 / RV64GC) */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <math.h>
#include <unistd.h>
#include <sys/uio.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <limits.h>
#include <sys/syscall.h>
#include <sys/time.h>
#ifdef __ANDROID__
#include <android/log.h>
#define CHIMERA_LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "ChimeraRT", __VA_ARGS__)
#else
#define CHIMERA_LOGE(...) ((void)0)
#endif

#define CHIMERA_ARENA_BASE       0x0000600000000000ULL
#define CHIMERA_ARENA_SIZE       (512U * 1024U * 1024U)
#define CHIMERA_ARENA32_BASE     0x0000000050000000ULL
#define CHIMERA_ARENA32_SIZE     (16U * 1024U * 1024U)
#define CHIMERA_SHADOW_MAX       4096U
#define CHIMERA_HOST_REGIONS_MAX 16384U
#define CHIMERA_WIN32_STUB_BASE  0x0000000070000000ULL
#define CHIMERA_WIN32_STUB_END   0x0000000070100000ULL
#define CHIMERA_LINUX_STUB_BASE  0x0000000071000000ULL
#define CHIMERA_LINUX_STUB_END   0x0000000071100000ULL
#define CHIMERA_CALLBACK_RET_PC  0x000000007FFFFF00ULL
#define CHIMERA_PF_X 1U
#define CHIMERA_PF_W 2U
#define CHIMERA_PF_R 4U
#define CHIMERA_ABI_SYSV  0U
#define CHIMERA_ABI_WIN64 1U
#define CHIMERA_ABI_AAPCS64 2U

typedef struct {
    uint64_t base;
    uint64_t len;
    uint8_t  flags;
    uint8_t  active;
    uint16_t tag;
    uint32_t _pad;
} ChimeraHostRegion;

typedef struct {
    uint64_t stub_va;
    uint8_t  abi;
    uint8_t  arg_count;
    uint8_t  fp_args;
    uint8_t  has_fp_ret;
    const char *library;
    const char *symbol;
} ChimeraExtStub;

typedef struct {
    uint64_t regs[64][2];       /* offset 0:    [value, defined_mask] */
    uint8_t  flags[6][2];       /* offset 1024: [value, defined] */
    uint8_t  _flag_pad[4];      /* offset 1036 */
    uint8_t  vregs[32][32];     /* offset 1040: 256-bit YMM/XMM registers */
    uint64_t fs_base;           /* offset 2064 */
    uint64_t gs_base;           /* offset 2072 */
    uint32_t mxcsr;             /* offset 2080 */
    uint32_t _mxcsr_pad;
    uint64_t shadow_pc[CHIMERA_SHADOW_MAX];
    uint64_t shadow_sp[CHIMERA_SHADOW_MAX];
    uint64_t shadow_len;
    uint64_t arena_used;
    uint8_t *arena_mem;
    uint64_t output_bytes;
    uint64_t brk_base;
    uint64_t brk_cur;
    int      guest_fds[16];
    ChimeraHostRegion host_regions[CHIMERA_HOST_REGIONS_MAX];
    uint32_t host_region_count;
    uint32_t exit_requested;
    int64_t  exit_code;
    uint64_t stub_count;
    const ChimeraExtStub *stubs;
    void    *bridge_ctx;
    uint64_t host_stdin_va;
    uint64_t host_stdout_va;
    uint64_t host_stderr_va;
    uint32_t tid;
    uint32_t _tid_pad;
    uint64_t clear_child_tid;
} ChimeraVm;

typedef struct {
    uint64_t vaddr;
    uint64_t memsz;
    uint8_t  flags; /* PF_R=4, PF_W=2, PF_X=1 */
    uint8_t *data;
} ChimeraSeg;

extern int64_t chimera_guest_enter(ChimeraVm *vm, uint64_t start_pc);
int64_t chimera_guest_main(ChimeraVm *vm);
void chimera_rt_push64(ChimeraVm *vm, uint64_t reg_idx, uint64_t val, uint64_t pc);
void chimera_rt_shadow_push(ChimeraVm *vm, uint64_t cont_pc, uint64_t sp, uint64_t pc);

__attribute__((weak))
int chimera_host_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out) {
    (void)vm; (void)stub; (void)pc; (void)next_pc_out;
    return 0;
}

__attribute__((weak))
void chimera_host_init_globals(ChimeraVm *vm) {
    (void)vm;
}

void chimera_rt_fault(int64_t code, uint64_t pc, const char *msg) {
    if (code == 124 && msg) {
        CHIMERA_LOGE("unimplemented %s at guest 0x%llx", msg, (unsigned long long)pc);
        fprintf(stderr, "CHIMERA: unimplemented %s at guest 0x%llx\n", msg, (unsigned long long)pc);
        _exit(124);
    }
    if (msg) {
        CHIMERA_LOGE("guest fault (%lld) at 0x%llx: %s", (long long)code, (unsigned long long)pc, msg);
        fprintf(stderr, "CHIMERA: guest fault at 0x%llx: %s\n", (unsigned long long)pc, msg);
    } else {
        CHIMERA_LOGE("guest fault (%lld) at 0x%llx", (long long)code, (unsigned long long)pc);
        fprintf(stderr, "CHIMERA: guest fault (%lld) at 0x%llx\n", (long long)code, (unsigned long long)pc);
    }
    _exit(125);
}

"#,
    );

    // Emit guest segment initializers.
    for (idx, seg) in program.segments.iter().enumerate() {
        writeln!(c, "static const uint8_t chimera_seg_init_{idx}[] = {{").unwrap();
        if seg.data.is_empty() {
            c.push('0');
        } else {
            for (i, b) in seg.data.iter().enumerate() {
                if i % 16 == 0 {
                    c.push_str("  ");
                }
                write!(c, "0x{b:02x},").unwrap();
                if i % 16 == 15 {
                    c.push('\n');
                }
            }
        }
        c.push_str("\n};\n");
    }

    // Emit permitted_dirs table for sandboxed read-only open/openat.
    writeln!(
        c,
        "#define CHIMERA_PERMITTED_DIR_COUNT {}",
        program.permitted_dirs.len()
    )
    .unwrap();
    c.push_str("static const char *const chimera_permitted_dirs[] = {\n");
    for d in &program.permitted_dirs {
        let escaped = d.replace('\\', "\\\\").replace('"', "\\\"");
        writeln!(c, "    \"{escaped}\", ").unwrap();
    }
    c.push_str("    NULL\n};\n");

    // Emit external stub table metadata.
    writeln!(
        c,
        "#define CHIMERA_EXT_STUB_COUNT {}",
        program.external_stubs.len()
    )
    .unwrap();
    // Emit AOT-precompiled guest plugin module tables for ATLAS dlopen/dlsym/dlclose.
    c.push_str(
        r#"
typedef struct {
    const char *name;
    const char *version;
    uint64_t    va;
} ChimeraPluginExport;

typedef struct {
    const char                *name;
    uint64_t                   min_va;
    uint64_t                   max_va;
    uint64_t                   tls_modid;
    uint64_t                   tls_va;
    uint64_t                   tls_memsz;
    const char *const         *aliases;
    uint32_t                   alias_count;
    const uint64_t            *init_array;
    uint32_t                   init_count;
    const uint64_t            *fini_array;
    uint32_t                   fini_count;
    const ChimeraPluginExport *exports;
    uint32_t                   export_count;
} ChimeraPluginModule;
"#,
    );
    for (midx, pm) in program.plugin_modules.iter().enumerate() {
        write!(
            c,
            "static const char *const chimera_pm_{midx}_aliases[] = {{"
        )
        .unwrap();
        for a in &pm.aliases {
            write!(c, "{a:?}, ").unwrap();
        }
        c.push_str(
            "NULL};
",
        );
        write!(c, "static const uint64_t chimera_pm_{midx}_inits[] = {{").unwrap();
        for &va in &pm.init_array {
            write!(c, "0x{va:016x}ULL, ").unwrap();
        }
        c.push_str(
            "0ULL};
",
        );
        write!(c, "static const uint64_t chimera_pm_{midx}_finis[] = {{").unwrap();
        for &va in &pm.fini_array {
            write!(c, "0x{va:016x}ULL, ").unwrap();
        }
        c.push_str(
            "0ULL};
",
        );
        writeln!(
            c,
            "static const ChimeraPluginExport chimera_pm_{midx}_exports[] = {{"
        )
        .unwrap();
        for ex in &pm.exports {
            writeln!(
                c,
                "    {{ {:?}, {:?}, 0x{:016x}ULL }},",
                ex.name, ex.version, ex.va
            )
            .unwrap();
        }
        c.push_str(
            "    { NULL, NULL, 0ULL }
};
",
        );
    }
    writeln!(c, "const ChimeraPluginModule chimera_plugin_modules[] = {{").unwrap();
    for (midx, pm) in program.plugin_modules.iter().enumerate() {
        writeln!(
            c,
            "    {{ {:?}, 0x{:016x}ULL, 0x{:016x}ULL, 0x{:016x}ULL, 0x{:016x}ULL, 0x{:016x}ULL, chimera_pm_{midx}_aliases, {}, chimera_pm_{midx}_inits, {}, chimera_pm_{midx}_finis, {}, chimera_pm_{midx}_exports, {} }},",
            pm.name,
            pm.min_va,
            pm.max_va,
            pm.tls_modid,
            pm.tls_va,
            pm.tls_memsz,
            pm.aliases.len(),
            pm.init_array.len(),
            pm.fini_array.len(),
            pm.exports.len(),
        )
        .unwrap();
    }
    c.push_str(
        "    { 0 }
};
",
    );
    writeln!(
        c,
        "const uint32_t chimera_plugin_module_count = {}U;",
        program.plugin_modules.len()
    )
    .unwrap();

    if program.external_stubs.is_empty() {
        c.push_str("static const ChimeraExtStub *const chimera_ext_stubs = NULL;\n");
    } else {
        c.push_str("static const ChimeraExtStub chimera_ext_stubs[] = {\n");
        for s in &program.external_stubs {
            let abi_id = match s.abi {
                StubAbi::Sysv => 0u8,
                StubAbi::Win64 => 1u8,
                StubAbi::Aapcs64 => 2u8,
            };
            let lib = s.library.replace('\\', "\\\\").replace('"', "\\\"");
            let sym = s.symbol.replace('\\', "\\\\").replace('"', "\\\"");
            writeln!(
                c,
                "    {{ 0x{:016x}ULL, {abi_id}, {}, {}, {}, \"{lib}\", \"{sym}\" }},",
                s.stub_va,
                s.arg_count,
                s.fp_args,
                u8::from(s.has_fp_ret)
            )
            .unwrap();
        }
        c.push_str("};\n");
    }
    writeln!(c, "#define CHIMERA_ENTRY_PC 0x{:016x}ULL", program.entry.pc).unwrap();
    let rax_idx = reg_map.get("rax").copied().unwrap_or(0);
    let rsp_idx = reg_map.get("rsp").copied().unwrap_or(4);
    let rdx_idx = reg_map.get("rdx").copied().unwrap_or(2);
    let rdi_idx = reg_map.get("rdi").copied().unwrap_or(7);
    let rsi_idx = reg_map.get("rsi").copied().unwrap_or(6);
    writeln!(c, "#define CHIMERA_REG_RAX {rax_idx}").unwrap();
    writeln!(c, "#define CHIMERA_REG_RDX {rdx_idx}").unwrap();
    writeln!(c, "#define CHIMERA_REG_RSP {rsp_idx}").unwrap();
    writeln!(c, "#define CHIMERA_REG_RDI {rdi_idx}").unwrap();
    writeln!(c, "#define CHIMERA_REG_RSI {rsi_idx}").unwrap();
    let is_aarch64_guest = reg_map.contains_key("x30") && reg_map.contains_key("sp");
    let lr_idx = reg_map.get("x30").copied().unwrap_or(0);
    writeln!(
        c,
        "#define CHIMERA_GUEST_IS_AARCH64 {}",
        usize::from(is_aarch64_guest)
    )
    .unwrap();
    writeln!(c, "#define CHIMERA_REG_LR {lr_idx}").unwrap();
    for (macro_name, rname) in [
        ("CHIMERA_TV_RAX", "rax"),
        ("CHIMERA_TV_RBX", "rbx"),
        ("CHIMERA_TV_RCX", "rcx"),
        ("CHIMERA_TV_RDX", "rdx"),
        ("CHIMERA_TV_RSI", "rsi"),
        ("CHIMERA_TV_RDI", "rdi"),
        ("CHIMERA_TV_RBP", "rbp"),
        ("CHIMERA_TV_RSP", "rsp"),
        ("CHIMERA_TV_R8", "r8"),
        ("CHIMERA_TV_R9", "r9"),
        ("CHIMERA_TV_R10", "r10"),
        ("CHIMERA_TV_R11", "r11"),
        ("CHIMERA_TV_R12", "r12"),
        ("CHIMERA_TV_R13", "r13"),
        ("CHIMERA_TV_R14", "r14"),
        ("CHIMERA_TV_R15", "r15"),
    ] {
        let idx: i32 = reg_map.get(rname).map(|&v| v as i32).unwrap_or(-1);
        writeln!(c, "#define {macro_name} {idx}").unwrap();
    }
    c.push_str("int64_t chimera_guest_main(ChimeraVm *vm) { return chimera_guest_enter(vm, CHIMERA_ENTRY_PC); }\n");

    let seg_count = program.segments.len();
    writeln!(c, "#define CHIMERA_SEG_COUNT {seg_count}").unwrap();
    writeln!(c, "static ChimeraSeg chimera_segs[{}];", seg_count.max(1)).unwrap();
    writeln!(
        c,
        "uint32_t chimera_rt_seg_count(void) {{ return (uint32_t)CHIMERA_SEG_COUNT; }}"
    )
    .unwrap();
    writeln!(c, "int chimera_rt_seg_info(uint32_t idx, uint64_t *vaddr_out, uint64_t *memsz_out, uint32_t *flags_out) {{").unwrap();
    writeln!(c, "    if (idx >= (uint32_t)CHIMERA_SEG_COUNT) return 0;").unwrap();
    writeln!(
        c,
        "    if (vaddr_out) *vaddr_out = chimera_segs[idx].vaddr;"
    )
    .unwrap();
    writeln!(
        c,
        "    if (memsz_out) *memsz_out = chimera_segs[idx].memsz;"
    )
    .unwrap();
    writeln!(
        c,
        "    if (flags_out) *flags_out = chimera_segs[idx].flags;"
    )
    .unwrap();
    writeln!(c, "    return 1;").unwrap();
    writeln!(c, "}}").unwrap();

    if let Some(stack) = &program.stack {
        writeln!(c, "#define CHIMERA_HAS_STACK 1").unwrap();
        writeln!(c, "#define CHIMERA_STACK_BASE 0x{:016x}ULL", stack.base).unwrap();
        writeln!(c, "#define CHIMERA_STACK_SIZE 0x{:x}ULL", stack.size).unwrap();
        writeln!(c, "static uint8_t chimera_stack_mem[CHIMERA_STACK_SIZE];").unwrap();
        writeln!(c, "static uint8_t chimera_stack_def[CHIMERA_STACK_SIZE];").unwrap();
    } else {
        writeln!(c, "#define CHIMERA_HAS_STACK 0").unwrap();
        writeln!(c, "#define CHIMERA_STACK_BASE 0ULL").unwrap();
        writeln!(c, "#define CHIMERA_STACK_SIZE 0ULL").unwrap();
    }

    // Checked guest memory translation & helpers
    c.push_str(
        r#"
/* Process-global thread-safe shared guest address space (Canopus V4 P0). */
static pthread_mutex_t   g_chimera_mem_lock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t          *g_chimera_arena_mem = NULL;
static uint64_t          g_chimera_arena_used = 0;
/* AEGIS per-4 KiB logical guest page protections for arena (0xFF = unmapped, bits: 1=R, 2=W, 4=X). */
#define AEGIS_ARENA_PAGES (CHIMERA_ARENA_SIZE / 4096U)
static uint8_t           g_aegis_arena_prot[AEGIS_ARENA_PAGES];
#define AEGIS_ARENA32_PAGES (CHIMERA_ARENA32_SIZE / 4096U)
static uint8_t          *g_chimera_arena32_mem = NULL;
static uint64_t          g_chimera_arena32_used = 0;
static uint8_t           g_aegis_arena32_prot[AEGIS_ARENA32_PAGES];
static int               g_aegis_prot_init = 0;
static ChimeraHostRegion g_chimera_host_regions[CHIMERA_HOST_REGIONS_MAX];
static uint32_t          g_chimera_host_region_count = 0;
static uint32_t          g_aegis_next_tid = 1;
static pthread_mutex_t   g_aegis_fd_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t   g_aegis_futex_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t    g_aegis_futex_conds[64];
static int               g_aegis_futex_inited = 0;

static void aegis_futex_ensure_init(void) {
    if (!__atomic_load_n(&g_aegis_futex_inited, __ATOMIC_ACQUIRE)) {
        pthread_mutex_lock(&g_aegis_futex_lock);
        if (!g_aegis_futex_inited) {
            for (int i = 0; i < 64; i++) pthread_cond_init(&g_aegis_futex_conds[i], NULL);
            __atomic_store_n(&g_aegis_futex_inited, 1, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&g_aegis_futex_lock);
    }
}

static inline uint32_t aegis_futex_bucket(uint64_t addr) {
    return (uint32_t)((addr >> 2) & 63U);
}

static int64_t aegis_futex_wake(uint64_t addr, uint32_t max_wake) {
    if (max_wake == 0) return 0;
    aegis_futex_ensure_init();
    uint32_t b = aegis_futex_bucket(addr);
    pthread_mutex_lock(&g_aegis_futex_lock);
    if (max_wake == 1) {
        pthread_cond_signal(&g_aegis_futex_conds[b]);
    } else {
        pthread_cond_broadcast(&g_aegis_futex_conds[b]);
    }
    pthread_mutex_unlock(&g_aegis_futex_lock);
    return (int64_t)max_wake;
}

static int chimera_is_range_mapped(ChimeraVm *vm, uint64_t addr, uint64_t len) {
    if (len == 0) return 1;
    if (addr + len < addr) return 0;
    uint64_t end = (addr + len + 4095ULL) & ~4095ULL;
    for (uint64_t pg = addr & ~4095ULL; pg < end; pg += 4096ULL) {
        int ok = 0;
#if CHIMERA_HAS_STACK
        if (pg >= (CHIMERA_STACK_BASE & ~4095ULL) && pg + 4096ULL <= ((CHIMERA_STACK_BASE + CHIMERA_STACK_SIZE + 4095ULL) & ~4095ULL)) ok = 1;
#endif
        for (int i = 0; !ok && i < CHIMERA_SEG_COUNT; i++) {
            uint64_t lo = chimera_segs[i].vaddr & ~4095ULL;
            uint64_t hi = (chimera_segs[i].vaddr + chimera_segs[i].memsz + 4095ULL) & ~4095ULL;
            if (pg >= lo && pg + 4096ULL <= hi) ok = 1;
        }
        if (!ok) {
            uint8_t *arena = __atomic_load_n(&g_chimera_arena_mem, __ATOMIC_ACQUIRE);
            uint64_t used  = __atomic_load_n(&g_chimera_arena_used, __ATOMIC_ACQUIRE);
            if (!arena && vm && vm->arena_mem) { arena = vm->arena_mem; used = vm->arena_used; }
            if (arena && pg >= CHIMERA_ARENA_BASE && pg + 4096ULL <= ((CHIMERA_ARENA_BASE + used + 4095ULL) & ~4095ULL)) {
                uint64_t pidx = (pg - CHIMERA_ARENA_BASE) >> 12;
                if (pidx < AEGIS_ARENA_PAGES && __atomic_load_n(&g_aegis_arena_prot[pidx], __ATOMIC_ACQUIRE) != 0xFFU) ok = 1;
            }
        }
        if (!ok) {
            uint8_t *a32 = __atomic_load_n(&g_chimera_arena32_mem, __ATOMIC_ACQUIRE);
            uint64_t u32 = __atomic_load_n(&g_chimera_arena32_used, __ATOMIC_ACQUIRE);
            if (a32 && pg >= CHIMERA_ARENA32_BASE && pg + 4096ULL <= ((CHIMERA_ARENA32_BASE + u32 + 4095ULL) & ~4095ULL)) {
                uint64_t pidx = (pg - CHIMERA_ARENA32_BASE) >> 12;
                if (pidx < AEGIS_ARENA32_PAGES && __atomic_load_n(&g_aegis_arena32_prot[pidx], __ATOMIC_ACQUIRE) != 0xFFU) ok = 1;
            }
        }
        if (!ok) {
            uint32_t hr_count = __atomic_load_n(&g_chimera_host_region_count, __ATOMIC_ACQUIRE);
            for (uint32_t i = 0; i < hr_count; i++) {
                if (!__atomic_load_n(&g_chimera_host_regions[i].active, __ATOMIC_ACQUIRE)) continue;
                uint64_t lo = g_chimera_host_regions[i].base & ~4095ULL;
                uint64_t hi = (g_chimera_host_regions[i].base + g_chimera_host_regions[i].len + 4095ULL) & ~4095ULL;
                if (pg >= lo && pg + 4096ULL <= hi) { ok = 1; break; }
            }
        }
        if (!ok) return 0;
    }
    return 1;
}

static uint8_t *chimera_map_checked(ChimeraVm *vm, uint64_t addr, uint64_t len, int write, uint64_t pc) {
    if (len == 0 || addr + len < addr) chimera_rt_fault(125, pc, "address overflow");
#if CHIMERA_HAS_STACK
    if (addr >= CHIMERA_STACK_BASE && (addr - CHIMERA_STACK_BASE) + len <= CHIMERA_STACK_SIZE) {
        uint64_t off = addr - CHIMERA_STACK_BASE;
        if (write) {
            memset(chimera_stack_def + off, 1, (size_t)len);
        } else {
            for (uint64_t i = 0; i < len; i++) {
                if (!chimera_stack_def[off + i]) chimera_rt_fault(125, pc, "undefined stack read");
            }
        }
        return chimera_stack_mem + off;
    }
#endif
    for (int i = 0; i < CHIMERA_SEG_COUNT; i++) {
        uint64_t lo = chimera_segs[i].vaddr;
        uint64_t sz = chimera_segs[i].memsz;
        if (addr >= lo && (addr - lo) + len <= sz) {
            uint8_t need = write ? 2 : 4;
            if ((chimera_segs[i].flags & need) == 0) {
                chimera_rt_fault(125, pc, write ? "write to non-writable segment" : "read from non-readable segment");
            }
            return chimera_segs[i].data + (addr - lo);
        }
    }
    uint8_t *arena = __atomic_load_n(&g_chimera_arena_mem, __ATOMIC_ACQUIRE);
    uint64_t used  = __atomic_load_n(&g_chimera_arena_used, __ATOMIC_ACQUIRE);
    if (!arena && vm && vm->arena_mem) {
        arena = vm->arena_mem;
        used  = vm->arena_used;
    }
    if (arena && addr >= CHIMERA_ARENA_BASE && (addr - CHIMERA_ARENA_BASE) + len <= used) {
        uint64_t first_pg = (addr - CHIMERA_ARENA_BASE) >> 12;
        uint64_t last_pg  = ((addr + len - 1ULL) - CHIMERA_ARENA_BASE) >> 12;
        uint8_t need = write ? 2U : 1U;
        for (uint64_t pidx = first_pg; pidx <= last_pg && pidx < AEGIS_ARENA_PAGES; pidx++) {
            uint8_t prot = __atomic_load_n(&g_aegis_arena_prot[pidx], __ATOMIC_ACQUIRE);
            if (prot == 0xFFU) {
                chimera_rt_fault(125, pc, "access to unmapped guest page");
            }
            if ((prot & need) == 0U) {
                chimera_rt_fault(125, pc, write ? "write to read-only guest page" : "read from PROT_NONE guest page");
            }
        }
        return arena + (addr - CHIMERA_ARENA_BASE);
    }
    uint8_t *a32 = __atomic_load_n(&g_chimera_arena32_mem, __ATOMIC_ACQUIRE);
    uint64_t u32 = __atomic_load_n(&g_chimera_arena32_used, __ATOMIC_ACQUIRE);
    if (a32 && addr >= CHIMERA_ARENA32_BASE && (addr - CHIMERA_ARENA32_BASE) + len <= u32) {
        uint64_t first_pg = (addr - CHIMERA_ARENA32_BASE) >> 12;
        uint64_t last_pg  = ((addr + len - 1ULL) - CHIMERA_ARENA32_BASE) >> 12;
        uint8_t need = write ? 2U : 1U;
        for (uint64_t pidx = first_pg; pidx <= last_pg && pidx < AEGIS_ARENA32_PAGES; pidx++) {
            uint8_t prot = __atomic_load_n(&g_aegis_arena32_prot[pidx], __ATOMIC_ACQUIRE);
            if (prot == 0xFFU) {
                chimera_rt_fault(125, pc, "access to unmapped 32-bit guest page");
            }
            if ((prot & need) == 0U) {
                chimera_rt_fault(125, pc, write ? "write to read-only 32-bit guest page" : "read from PROT_NONE 32-bit guest page");
            }
        }
        return a32 + (addr - CHIMERA_ARENA32_BASE);
    }
    uint32_t hr_count = __atomic_load_n(&g_chimera_host_region_count, __ATOMIC_ACQUIRE);
    for (uint32_t i = 0; i < hr_count; i++) {
        if (!__atomic_load_n(&g_chimera_host_regions[i].active, __ATOMIC_ACQUIRE)) continue;
        uint64_t base = g_chimera_host_regions[i].base;
        uint64_t rlen = g_chimera_host_regions[i].len;
        if (addr >= base && (addr - base) + len <= rlen) {
            uint8_t need = write ? CHIMERA_PF_W : CHIMERA_PF_R;
            if ((g_chimera_host_regions[i].flags & need) == 0) {
                chimera_rt_fault(125, pc, write ? "write to read-only bridge region" : "read from non-readable bridge region");
            }
            return (uint8_t *)(uintptr_t)addr;
        }
    }
    if (vm) {
        for (uint32_t i = 0; i < vm->host_region_count; i++) {
            const ChimeraHostRegion *r = &vm->host_regions[i];
            if (!r->active) continue;
            if (addr >= r->base && (addr - r->base) + len <= r->len) {
                uint8_t need = write ? CHIMERA_PF_W : CHIMERA_PF_R;
                if ((r->flags & need) == 0) {
                    chimera_rt_fault(125, pc, write ? "write to read-only bridge region" : "read from non-readable bridge region");
                }
                return (uint8_t *)(uintptr_t)addr;
            }
        }
    }
    chimera_rt_fault(125, pc, "unmapped guest memory access");
    return NULL;
}

int chimera_rt_register_host_region(ChimeraVm *vm, uint64_t base, uint64_t len, uint8_t flags, uint16_t tag) {
    if (base == 0 || len == 0 || base + len < base) return -1;
    pthread_mutex_lock(&g_chimera_mem_lock);
    uint32_t count = g_chimera_host_region_count;
    for (uint32_t i = 0; i < count; i++) {
        if (g_chimera_host_regions[i].active && g_chimera_host_regions[i].base == base) {
            g_chimera_host_regions[i].len = len;
            g_chimera_host_regions[i].flags = flags;
            g_chimera_host_regions[i].tag = tag;
            pthread_mutex_unlock(&g_chimera_mem_lock);
            return 0;
        }
    }
    for (uint32_t i = 0; i < count; i++) {
        if (!g_chimera_host_regions[i].active) {
            g_chimera_host_regions[i].base = base;
            g_chimera_host_regions[i].len = len;
            g_chimera_host_regions[i].flags = flags;
            g_chimera_host_regions[i].tag = tag;
            __atomic_store_n(&g_chimera_host_regions[i].active, 1, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&g_chimera_mem_lock);
            return 0;
        }
    }
    if (count >= CHIMERA_HOST_REGIONS_MAX) {
        pthread_mutex_unlock(&g_chimera_mem_lock);
        return -1;
    }
    g_chimera_host_regions[count].base = base;
    g_chimera_host_regions[count].len = len;
    g_chimera_host_regions[count].flags = flags;
    g_chimera_host_regions[count].tag = tag;
    __atomic_store_n(&g_chimera_host_regions[count].active, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_chimera_host_region_count, count + 1, __ATOMIC_RELEASE);
    (void)vm;
    pthread_mutex_unlock(&g_chimera_mem_lock);
    return 0;
}

void chimera_rt_unregister_host_region(ChimeraVm *vm, uint64_t base) {
    (void)vm;
    pthread_mutex_lock(&g_chimera_mem_lock);
    uint32_t count = g_chimera_host_region_count;
    for (uint32_t i = 0; i < count; i++) {
        if (g_chimera_host_regions[i].active && g_chimera_host_regions[i].base == base) {
            __atomic_store_n(&g_chimera_host_regions[i].active, 0, __ATOMIC_RELEASE);
            break;
        }
    }
    while (count > 0 && !g_chimera_host_regions[count - 1].active) {
        count--;
    }
    __atomic_store_n(&g_chimera_host_region_count, count, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_chimera_mem_lock);
}

uint8_t *chimera_rt_host_ptr(ChimeraVm *vm, uint64_t addr, uint64_t len, int write, uint64_t pc) {
    return chimera_map_checked(vm, addr, len, write, pc);
}

uint8_t *chimera_rt_try_host_ptr(ChimeraVm *vm, uint64_t addr, uint64_t len, int write) {
    if (len == 0 || addr + len < addr) return NULL;
#if CHIMERA_HAS_STACK
    if (addr >= CHIMERA_STACK_BASE && (addr - CHIMERA_STACK_BASE) + len <= CHIMERA_STACK_SIZE) {
        uint64_t off = addr - CHIMERA_STACK_BASE;
        if (write) {
            memset(chimera_stack_def + off, 1, (size_t)len);
        } else {
            for (uint64_t i = 0; i < len; i++) {
                if (!chimera_stack_def[off + i]) return NULL;
            }
        }
        return chimera_stack_mem + off;
    }
#endif
    for (int i = 0; i < CHIMERA_SEG_COUNT; i++) {
        uint64_t lo = chimera_segs[i].vaddr;
        uint64_t sz = chimera_segs[i].memsz;
        if (addr >= lo && (addr - lo) + len <= sz) {
            uint8_t need = write ? 2 : 4;
            if ((chimera_segs[i].flags & need) == 0) return NULL;
            return chimera_segs[i].data + (addr - lo);
        }
    }
    uint8_t *arena = __atomic_load_n(&g_chimera_arena_mem, __ATOMIC_ACQUIRE);
    uint64_t used  = __atomic_load_n(&g_chimera_arena_used, __ATOMIC_ACQUIRE);
    if (!arena && vm && vm->arena_mem) {
        arena = vm->arena_mem;
        used  = vm->arena_used;
    }
    if (arena && addr >= CHIMERA_ARENA_BASE && (addr - CHIMERA_ARENA_BASE) + len <= used) {
        uint64_t first_pg = (addr - CHIMERA_ARENA_BASE) >> 12;
        uint64_t last_pg  = ((addr + len - 1ULL) - CHIMERA_ARENA_BASE) >> 12;
        uint8_t need = write ? 2U : 1U;
        for (uint64_t pidx = first_pg; pidx <= last_pg && pidx < AEGIS_ARENA_PAGES; pidx++) {
            uint8_t prot = __atomic_load_n(&g_aegis_arena_prot[pidx], __ATOMIC_ACQUIRE);
            if (prot == 0xFFU || (prot & need) == 0U) return NULL;
        }
        return arena + (addr - CHIMERA_ARENA_BASE);
    }
    uint32_t rcount = __atomic_load_n(&g_chimera_host_region_count, __ATOMIC_ACQUIRE);
    for (uint32_t i = 0; i < rcount; i++) {
        if (!__atomic_load_n(&g_chimera_host_regions[i].active, __ATOMIC_ACQUIRE)) continue;
        uint64_t lo = g_chimera_host_regions[i].base;
        uint64_t sz = g_chimera_host_regions[i].len;
        if (addr >= lo && (addr - lo) + len <= sz) {
            uint8_t need = write ? 2 : 4;
            if ((g_chimera_host_regions[i].flags & need) == 0) return NULL;
            return (uint8_t *)(uintptr_t)addr;
        }
    }
    return NULL;
}

uint64_t chimera_rt_alloc_arena(ChimeraVm *vm, uint64_t size, uint64_t align) {
    if (align < 8) align = 8;
    if (size == 0) return 0;
    pthread_mutex_lock(&g_chimera_mem_lock);
    if (!g_chimera_arena_mem) {
        if (vm && vm->arena_mem) {
            g_chimera_arena_mem = vm->arena_mem;
            g_chimera_arena_used = vm->arena_used;
        } else {
            uint8_t *mem = (uint8_t *)calloc(1, CHIMERA_ARENA_SIZE);
            if (!mem) {
                pthread_mutex_unlock(&g_chimera_mem_lock);
                return 0;
            }
            __atomic_store_n(&g_chimera_arena_mem, mem, __ATOMIC_RELEASE);
        }
    }
    if (!g_aegis_prot_init) {
        memset(g_aegis_arena_prot, 0xFF, sizeof(g_aegis_arena_prot));
        g_aegis_prot_init = 1;
    }
    uint64_t cur = (g_chimera_arena_used + (align - 1)) & ~(align - 1);
    if (cur + size > CHIMERA_ARENA_SIZE || cur + size < cur) {
        pthread_mutex_unlock(&g_chimera_mem_lock);
        return 0;
    }
    uint64_t va = CHIMERA_ARENA_BASE + cur;
    uint64_t next = cur + size;
    uint64_t p0 = cur >> 12;
    uint64_t p1 = (next + 4095ULL) >> 12;
    for (uint64_t p = p0; p < p1 && p < AEGIS_ARENA_PAGES; p++) {
        __atomic_store_n(&g_aegis_arena_prot[p], 3U, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&g_chimera_arena_used, next, __ATOMIC_RELEASE);
    if (vm) {
        vm->arena_mem = g_chimera_arena_mem;
        vm->arena_used = next;
    }
    pthread_mutex_unlock(&g_chimera_mem_lock);
    return va;
}

static uint64_t chimera_rt_alloc_arena32(ChimeraVm *vm, uint64_t size, uint64_t align, uint64_t prot) {
    (void)vm;
    if (align < 4096ULL) align = 4096ULL;
    size = (size + 4095ULL) & ~4095ULL;
    if (size == 0) size = 4096ULL;
    pthread_mutex_lock(&g_chimera_mem_lock);
    if (!g_chimera_arena32_mem) {
        uint8_t *mem = (uint8_t *)calloc(1, CHIMERA_ARENA32_SIZE);
        if (!mem) {
            pthread_mutex_unlock(&g_chimera_mem_lock);
            return 0;
        }
        memset(g_aegis_arena32_prot, 0xFF, sizeof(g_aegis_arena32_prot));
        __atomic_store_n(&g_chimera_arena32_mem, mem, __ATOMIC_RELEASE);
    }
    uint64_t cur = (g_chimera_arena32_used + (align - 1ULL)) & ~(align - 1ULL);
    if (cur + size > CHIMERA_ARENA32_SIZE || cur + size < cur) {
        pthread_mutex_unlock(&g_chimera_mem_lock);
        return 0;
    }
    uint64_t va = CHIMERA_ARENA32_BASE + cur;
    uint64_t next = cur + size;
    uint64_t p0 = cur >> 12;
    uint64_t p1 = (next + 4095ULL) >> 12;
    uint8_t pbits = (uint8_t)(prot & 7ULL);
    for (uint64_t p = p0; p < p1 && p < AEGIS_ARENA32_PAGES; p++) {
        __atomic_store_n(&g_aegis_arena32_prot[p], pbits, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&g_chimera_arena32_used, next, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_chimera_mem_lock);
    return va;
}

char *chimera_rt_copy_cstr(ChimeraVm *vm, uint64_t addr, char *dst, size_t max_len, uint64_t pc) {
    if (!dst || max_len == 0) return NULL;
    size_t i = 0;
    while (i + 1 < max_len) {
        uint8_t *ch = chimera_map_checked(vm, addr + i, 1, 0, pc);
        dst[i] = (char)(*ch);
        if (dst[i] == '\0') return dst;
        i++;
    }
    dst[max_len - 1] = '\0';
    return dst;
}

uint64_t chimera_rt_dispatch_stub(ChimeraVm *vm, uint64_t stub_va, uint64_t pc) {
    for (uint64_t i = 0; i < vm->stub_count; i++) {
        if (vm->stubs[i].stub_va == stub_va) {
            uint64_t next_pc = 0;
            if (chimera_host_thunk(vm, &vm->stubs[i], pc, &next_pc)) {
                if (vm->exit_requested) {
                    vm->regs[0][0] = (uint64_t)vm->exit_code;
                    vm->regs[0][1] = ~0ULL;
                    return CHIMERA_CALLBACK_RET_PC;
                }
                /* Pop shadow-stack entry matching the stub's guest return-address pop. */
                {
                    uint64_t pre_pop_sp = vm->regs[4][0] - 8ULL;
                    while (vm->shadow_len > 0 && vm->shadow_sp[vm->shadow_len - 1] < pre_pop_sp) {
                        vm->shadow_len--;
                    }
                    if (vm->shadow_len > 0 && vm->shadow_sp[vm->shadow_len - 1] == pre_pop_sp
                        && vm->shadow_pc[vm->shadow_len - 1] == next_pc) {
                        vm->shadow_len--;
                    }
                }
                return next_pc;
            }
            CHIMERA_LOGE("unimplemented bridge stub %s!%s at guest 0x%llx",
                vm->stubs[i].library, vm->stubs[i].symbol, (unsigned long long)pc);
            fprintf(stderr, "CHIMERA: unimplemented bridge stub %s!%s at guest 0x%llx\n",
                vm->stubs[i].library, vm->stubs[i].symbol, (unsigned long long)pc);
            _exit(124);
        }
    }
    {
        extern int chimera_host_com_dispatch(ChimeraVm *vm, uint64_t stub_va, uint64_t pc, uint64_t *next_pc_out) __attribute__((weak));
        if (chimera_host_com_dispatch && stub_va >= 0x70080000ULL && stub_va < 0x70100000ULL) {
            uint64_t next_pc = 0;
            if (chimera_host_com_dispatch(vm, stub_va, pc, &next_pc)) {
                return next_pc;
            }
        }
    }
    chimera_rt_fault(124, pc, "unregistered external stub");
    return CHIMERA_CALLBACK_RET_PC;
}

void chimera_plugin_sync_writable(uint64_t min_va, uint64_t max_va, uint64_t tls_va, uint64_t tls_memsz, uint8_t **snap_ptr, size_t *snap_len, int restore) {
    if (min_va >= max_va) return;
    size_t total = 0;
    for (uint32_t i = 0; i < CHIMERA_SEG_COUNT; i++) {
        if ((chimera_segs[i].flags & 2U) == 0U) continue;
        if (chimera_segs[i].vaddr >= min_va && chimera_segs[i].vaddr < max_va) {
            total += (size_t)chimera_segs[i].memsz;
        }
    }
    total += (size_t)tls_memsz;
    if (total == 0) return;
    if (!restore) {
        if (*snap_ptr != NULL) return;
        uint8_t *buf = (uint8_t *)malloc(total);
        if (!buf) return;
        size_t off = 0;
        for (uint32_t i = 0; i < CHIMERA_SEG_COUNT; i++) {
            if ((chimera_segs[i].flags & 2U) == 0U) continue;
            if (chimera_segs[i].vaddr >= min_va && chimera_segs[i].vaddr < max_va) {
                memcpy(buf + off, chimera_segs[i].data, (size_t)chimera_segs[i].memsz);
                off += (size_t)chimera_segs[i].memsz;
            }
        }
        if (tls_va != 0ULL && tls_memsz != 0ULL) {
            for (uint32_t i = 0; i < CHIMERA_SEG_COUNT; i++) {
                if (tls_va >= chimera_segs[i].vaddr && tls_va + tls_memsz <= chimera_segs[i].vaddr + chimera_segs[i].memsz) {
                    memcpy(buf + off, chimera_segs[i].data + (tls_va - chimera_segs[i].vaddr), (size_t)tls_memsz);
                    break;
                }
            }
        }
        *snap_ptr = buf;
        *snap_len = total;
    } else if (*snap_ptr != NULL && *snap_len == total) {
        size_t off = 0;
        for (uint32_t i = 0; i < CHIMERA_SEG_COUNT; i++) {
            if ((chimera_segs[i].flags & 2U) == 0U) continue;
            if (chimera_segs[i].vaddr >= min_va && chimera_segs[i].vaddr < max_va) {
                memcpy(chimera_segs[i].data, *snap_ptr + off, (size_t)chimera_segs[i].memsz);
                off += (size_t)chimera_segs[i].memsz;
            }
        }
        if (tls_va != 0ULL && tls_memsz != 0ULL) {
            for (uint32_t i = 0; i < CHIMERA_SEG_COUNT; i++) {
                if (tls_va >= chimera_segs[i].vaddr && tls_va + tls_memsz <= chimera_segs[i].vaddr + chimera_segs[i].memsz) {
                    memcpy(chimera_segs[i].data + (tls_va - chimera_segs[i].vaddr), *snap_ptr + off, (size_t)tls_memsz);
                    break;
                }
            }
        }
    }
}

int64_t chimera_guest_call_sysv(ChimeraVm *vm, uint64_t fn_pc, int nargs, const uint64_t *args) {
    static const int SYSV_ARG_REGS[6] = { 7, 6, 2, 1, 8, 9 }; /* rdi, rsi, rdx, rcx, r8, r9 */
    uint64_t saved_regs[64][2];
    uint8_t  saved_flags[6][2];
    uint8_t  saved_vregs[32][32];
    uint64_t saved_shadow_len = vm->shadow_len;
    memcpy(saved_regs, vm->regs, sizeof(saved_regs));
    memcpy(saved_flags, vm->flags, sizeof(saved_flags));
    memcpy(saved_vregs, vm->vregs, sizeof(saved_vregs));
#if CHIMERA_GUEST_IS_AARCH64
    for (int i = 0; i < nargs && i < 6; i++) {
        vm->regs[i][0] = args[i];
        vm->regs[i][1] = ~0ULL;
    }
    vm->regs[CHIMERA_REG_LR][0] = CHIMERA_CALLBACK_RET_PC;
    vm->regs[CHIMERA_REG_LR][1] = ~0ULL;
#else
    for (int i = 0; i < nargs && i < 6; i++) {
        vm->regs[SYSV_ARG_REGS[i]][0] = args[i];
        vm->regs[SYSV_ARG_REGS[i]][1] = ~0ULL;
    }
    chimera_rt_push64(vm, CHIMERA_REG_RSP, CHIMERA_CALLBACK_RET_PC, fn_pc);
    chimera_rt_shadow_push(vm, CHIMERA_CALLBACK_RET_PC, vm->regs[CHIMERA_REG_RSP][0], fn_pc);
#endif
    int64_t ret = chimera_guest_enter(vm, fn_pc);
    if (!vm->exit_requested) {
        memcpy(vm->regs, saved_regs, sizeof(saved_regs));
        memcpy(vm->flags, saved_flags, sizeof(saved_flags));
        memcpy(vm->vregs, saved_vregs, sizeof(saved_vregs));
        vm->shadow_len = saved_shadow_len;
    }
    return ret;
}

int64_t chimera_guest_call_win64(ChimeraVm *vm, uint64_t fn_pc, int nargs, const uint64_t *args) {
    static const int WIN64_ARG_REGS[4] = { 1, 2, 8, 9 }; /* rcx, rdx, r8, r9 */
    uint64_t saved_regs[64][2];
    uint8_t  saved_flags[6][2];
    uint8_t  saved_vregs[32][32];
    uint64_t saved_shadow_len = vm->shadow_len;
    memcpy(saved_regs, vm->regs, sizeof(saved_regs));
    memcpy(saved_flags, vm->flags, sizeof(saved_flags));
    memcpy(saved_vregs, vm->vregs, sizeof(saved_vregs));
    for (int i = 0; i < nargs && i < 4; i++) {
        vm->regs[WIN64_ARG_REGS[i]][0] = args[i];
        vm->regs[WIN64_ARG_REGS[i]][1] = ~0ULL;
    }
    /* Reserve 32-byte Win64 shadow space */
    vm->regs[4][0] -= 32;
    chimera_rt_push64(vm, 4, CHIMERA_CALLBACK_RET_PC, fn_pc);
    chimera_rt_shadow_push(vm, CHIMERA_CALLBACK_RET_PC, vm->regs[4][0], fn_pc);
    int64_t ret = chimera_guest_enter(vm, fn_pc);
    if (!vm->exit_requested) {
        memcpy(vm->regs, saved_regs, sizeof(saved_regs));
        memcpy(vm->flags, saved_flags, sizeof(saved_flags));
        memcpy(vm->vregs, saved_vregs, sizeof(saved_vregs));
        vm->shadow_len = saved_shadow_len;
    }
    return ret;
}

uint64_t chimera_rt_load(ChimeraVm *vm, uint64_t addr, uint64_t size, uint64_t pc) {
    uint8_t *p = chimera_map_checked(vm, addr, size, 0, pc);
    uint64_t v = 0;
    memcpy(&v, p, (size_t)size);
    return v;
}

void chimera_rt_store(ChimeraVm *vm, uint64_t addr, uint64_t size, uint64_t val, uint64_t pc) {
    uint8_t *p = chimera_map_checked(vm, addr, size, 1, pc);
    memcpy(p, &val, (size_t)size);
}

void chimera_rt_vload(ChimeraVm *vm, uint64_t addr, uint8_t *dst, uint64_t size, uint64_t align, uint64_t pc) {
    if (align > 1 && (addr & (align - 1)) != 0) chimera_rt_fault(125, pc, "unaligned vector load");
    uint8_t *p = chimera_map_checked(vm, addr, size, 0, pc);
    memset(dst, 0, 32);
    memcpy(dst, p, (size_t)size);
}

void chimera_rt_vstore(ChimeraVm *vm, uint64_t addr, const uint8_t *src, uint64_t size, uint64_t align, uint64_t pc) {
    if (align > 1 && (addr & (align - 1)) != 0) chimera_rt_fault(125, pc, "unaligned vector store");
    uint8_t *p = chimera_map_checked(vm, addr, size, 1, pc);
    memcpy(p, src, (size_t)size);
}

void chimera_rt_push64(ChimeraVm *vm, uint64_t reg_idx, uint64_t val, uint64_t pc) {
    uint64_t sp = vm->regs[reg_idx][0];
    if (vm->regs[reg_idx][1] != ~0ULL || sp < 8) chimera_rt_fault(125, pc, "invalid stack pointer on push");
    sp -= 8;
    chimera_rt_store(vm, sp, 8, val, pc);
    vm->regs[reg_idx][0] = sp;
    vm->regs[reg_idx][1] = ~0ULL;
}

uint64_t chimera_rt_pop64(ChimeraVm *vm, uint64_t reg_idx, uint64_t pc) {
    uint64_t sp = vm->regs[reg_idx][0];
    if (vm->regs[reg_idx][1] != ~0ULL) chimera_rt_fault(125, pc, "invalid stack pointer on pop");
    uint64_t v = chimera_rt_load(vm, sp, 8, pc);
    vm->regs[reg_idx][0] = sp + 8;
    vm->regs[reg_idx][1] = ~0ULL;
    return v;
}

void chimera_rt_shadow_push(ChimeraVm *vm, uint64_t cont_pc, uint64_t sp, uint64_t pc) {
    if (vm->shadow_len >= CHIMERA_SHADOW_MAX) chimera_rt_fault(125, pc, "shadow stack overflow");
    vm->shadow_pc[vm->shadow_len] = cont_pc;
    vm->shadow_sp[vm->shadow_len] = sp;
    vm->shadow_len++;
}

uint64_t chimera_rt_shadow_pop(ChimeraVm *vm, uint64_t expected_sp, uint64_t pc) {
    while (vm->shadow_len > 0 && vm->shadow_sp[vm->shadow_len - 1] < expected_sp) {
        vm->shadow_len--; /* unwind skipped frames across setjmp/longjmp (e.g. Lua pcall) */
    }
    if (vm->shadow_len == 0) chimera_rt_fault(125, pc, "shadow stack underflow");
    vm->shadow_len--;
    if (vm->shadow_sp[vm->shadow_len] != expected_sp) chimera_rt_fault(125, pc, "shadow stack SP mismatch");
    return vm->shadow_pc[vm->shadow_len];
}

uint64_t chimera_rt_div(uint64_t lhs, uint64_t high, uint64_t rhs, uint64_t width, uint64_t is_signed, uint64_t is_rem, uint64_t pc) {
    if (rhs == 0) chimera_rt_fault(125, pc, "divide by zero");
    if (is_signed) {
        __int128 a = (((__int128)high) << width) | (unsigned __int128)lhs;
        if (width < 64) {
            int shift = 128 - (int)(2 * width);
            a = (a << shift) >> shift;
        }
        __int128 b = (__int128)rhs;
        int bshift = 128 - (int)width;
        b = (b << bshift) >> bshift;
        if (b == 0) chimera_rt_fault(125, pc, "divide by zero");
        __int128 q = a / b;
        __int128 r = a % b;
        return (uint64_t)(is_rem ? r : q);
    } else {
        unsigned __int128 a = (((unsigned __int128)high) << width) | (unsigned __int128)lhs;
        unsigned __int128 b = (unsigned __int128)rhs;
        unsigned __int128 q = a / b;
        unsigned __int128 r = a % b;
        return (uint64_t)(is_rem ? r : q);
    }
}

uint64_t chimera_rt_pdep_pext(uint64_t src, uint64_t mask, uint64_t is_pext) {
    uint64_t res = 0, m = mask;
    unsigned k = 0;
    while (m) {
        uint64_t low = m & -m;
        if (is_pext) {
            if (src & low) res |= (1ULL << k);
        } else {
            if ((src >> k) & 1ULL) res |= low;
        }
        m &= m - 1;
        k++;
    }
    return res;
}

void chimera_rt_cpuid(uint32_t leaf, uint32_t subleaf, uint32_t *out4) {
    uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
    static const char brand[48] = "Intel(R) Core(TM) i5-10400 CPU @ 2.90GHz\0\0\0\0\0\0\0";
    if (leaf == 0) {
        eax = 0x0D;
        ebx = 0x756e6547U; /* Genu */
        edx = 0x49656e69U; /* ineI */
        ecx = 0x6c65746eU; /* ntel */
    } else if (leaf == 1) {
        eax = 0x000A0653U;
        ebx = (8U << 8) | (1U << 16);
        ecx = (1U<<0)|(1U<<9)|(1U<<12)|(1U<<13)|(1U<<19)|(1U<<20)|(1U<<22)|(1U<<23)|(1U<<26)|(1U<<27)|(1U<<28);
        edx = (1U<<0)|(1U<<4)|(1U<<8)|(1U<<15)|(1U<<19)|(1U<<23)|(1U<<24)|(1U<<25)|(1U<<26);
    } else if (leaf == 7 && subleaf == 0) {
        ebx = (1U<<3)|(1U<<5)|(1U<<8)|(1U<<9)|(1U<<19);
    } else if (leaf == 0x0D) {
        if (subleaf == 0) { eax = 7; ebx = 832; ecx = 832; edx = 0; }
        else if (subleaf == 1) { eax = 1; }
        else if (subleaf == 2) { eax = 256; ebx = 576; }
    } else if (leaf == 0x80000000U) {
        eax = 0x80000008U;
    } else if (leaf == 0x80000001U) {
        ecx = (1U<<0)|(1U<<5);
        edx = (1U<<11)|(1U<<20)|(1U<<29);
    } else if (leaf >= 0x80000002U && leaf <= 0x80000004U) {
        size_t off = (size_t)(leaf - 0x80000002U) * 16U;
        memcpy(&eax, brand + off + 0, 4);
        memcpy(&ebx, brand + off + 4, 4);
        memcpy(&ecx, brand + off + 8, 4);
        memcpy(&edx, brand + off + 12, 4);
    } else if (leaf == 0x80000008U) {
        eax = 0x00003027U;
    }
    out4[0] = eax; out4[1] = ebx; out4[2] = ecx; out4[3] = edx;
}

void chimera_rt_xgetbv(uint32_t xcr, uint32_t *out2, uint64_t pc) {
    if (xcr != 0) chimera_rt_fault(125, pc, "unsupported XCR in xgetbv");
    out2[0] = 7U;
    out2[1] = 0U;
}

uint64_t chimera_rt_atomic_rmw(ChimeraVm *vm, uint64_t addr, uint64_t src, uint64_t size, uint64_t op_id, uint64_t pc) {
    uint8_t *ptr = chimera_map_checked(vm, addr, size, 1, pc);
    if (size == 8 && ((uintptr_t)ptr & 7U) == 0) {
        uint64_t *p = (uint64_t *)ptr;
        switch (op_id) {
            case 0: return __atomic_exchange_n(p, src, __ATOMIC_SEQ_CST);
            case 1: return __atomic_fetch_add(p, src, __ATOMIC_SEQ_CST);
            case 2: return __atomic_fetch_sub(p, src, __ATOMIC_SEQ_CST);
            case 3: return __atomic_fetch_and(p, src, __ATOMIC_SEQ_CST);
            case 4: return __atomic_fetch_or(p, src, __ATOMIC_SEQ_CST);
            case 5: return __atomic_fetch_xor(p, src, __ATOMIC_SEQ_CST);
            case 6: case 7: case 8: case 9: {
                uint64_t cur = __atomic_load_n(p, __ATOMIC_SEQ_CST);
                for (;;) {
                    uint64_t want = cur;
                    if (op_id == 6) want = ((int64_t)src < (int64_t)cur) ? src : cur;
                    else if (op_id == 7) want = ((int64_t)src > (int64_t)cur) ? src : cur;
                    else if (op_id == 8) want = (src < cur) ? src : cur;
                    else want = (src > cur) ? src : cur;
                    if (__atomic_compare_exchange_n(p, &cur, want, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) return cur;
                }
            }
            default: return __atomic_load_n(p, __ATOMIC_SEQ_CST);
        }
    } else if (size == 4 && ((uintptr_t)ptr & 3U) == 0) {
        uint32_t *p = (uint32_t *)ptr;
        uint32_t s32 = (uint32_t)src;
        switch (op_id) {
            case 0: return (uint64_t)__atomic_exchange_n(p, s32, __ATOMIC_SEQ_CST);
            case 1: return (uint64_t)__atomic_fetch_add(p, s32, __ATOMIC_SEQ_CST);
            case 2: return (uint64_t)__atomic_fetch_sub(p, s32, __ATOMIC_SEQ_CST);
            case 3: return (uint64_t)__atomic_fetch_and(p, s32, __ATOMIC_SEQ_CST);
            case 4: return (uint64_t)__atomic_fetch_or(p, s32, __ATOMIC_SEQ_CST);
            case 5: return (uint64_t)__atomic_fetch_xor(p, s32, __ATOMIC_SEQ_CST);
            case 6: case 7: case 8: case 9: {
                uint32_t cur = __atomic_load_n(p, __ATOMIC_SEQ_CST);
                for (;;) {
                    uint32_t want = cur;
                    if (op_id == 6) want = ((int32_t)s32 < (int32_t)cur) ? s32 : cur;
                    else if (op_id == 7) want = ((int32_t)s32 > (int32_t)cur) ? s32 : cur;
                    else if (op_id == 8) want = (s32 < cur) ? s32 : cur;
                    else want = (s32 > cur) ? s32 : cur;
                    if (__atomic_compare_exchange_n(p, &cur, want, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) return (uint64_t)cur;
                }
            }
            default: return (uint64_t)__atomic_load_n(p, __ATOMIC_SEQ_CST);
        }
    } else if (size == 1) {
        uint8_t *p = ptr;
        uint8_t s8 = (uint8_t)src;
        switch (op_id) {
            case 0: return (uint64_t)__atomic_exchange_n(p, s8, __ATOMIC_SEQ_CST);
            case 1: return (uint64_t)__atomic_fetch_add(p, s8, __ATOMIC_SEQ_CST);
            case 2: return (uint64_t)__atomic_fetch_sub(p, s8, __ATOMIC_SEQ_CST);
            case 3: return (uint64_t)__atomic_fetch_and(p, s8, __ATOMIC_SEQ_CST);
            case 4: return (uint64_t)__atomic_fetch_or(p, s8, __ATOMIC_SEQ_CST);
            case 5: return (uint64_t)__atomic_fetch_xor(p, s8, __ATOMIC_SEQ_CST);
            default: return (uint64_t)__atomic_load_n(p, __ATOMIC_SEQ_CST);
        }
    }
    uint64_t old = chimera_rt_load(vm, addr, size, pc);
    uint64_t nw = old;
    switch (op_id) {
        case 0: nw = src; break;
        case 1: nw = old + src; break;
        case 2: nw = old - src; break;
        case 3: nw = old & src; break;
        case 4: nw = old | src; break;
        case 5: nw = old ^ src; break;
    }
    chimera_rt_store(vm, addr, size, nw, pc);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return old;
}

uint64_t chimera_rt_cmpxchg(ChimeraVm *vm, uint64_t addr, uint64_t expected, uint64_t desired, uint64_t size, uint64_t pc, uint64_t *exch_out) {
    uint8_t *ptr = chimera_map_checked(vm, addr, size, 1, pc);
    if (size == 8 && ((uintptr_t)ptr & 7U) == 0) {
        uint64_t exp = expected;
        int ok = __atomic_compare_exchange_n((uint64_t *)ptr, &exp, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
        *exch_out = ok ? 1ULL : 0ULL;
        return exp;
    } else if (size == 4 && ((uintptr_t)ptr & 3U) == 0) {
        uint32_t exp = (uint32_t)expected;
        int ok = __atomic_compare_exchange_n((uint32_t *)ptr, &exp, (uint32_t)desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
        *exch_out = ok ? 1ULL : 0ULL;
        return (uint64_t)exp;
    } else if (size == 1) {
        uint8_t exp = (uint8_t)expected;
        int ok = __atomic_compare_exchange_n(ptr, &exp, (uint8_t)desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
        *exch_out = ok ? 1ULL : 0ULL;
        return (uint64_t)exp;
    }
    uint64_t cur = chimera_rt_load(vm, addr, size, pc);
    if (cur == expected) {
        chimera_rt_store(vm, addr, size, desired, pc);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        *exch_out = 1;
    } else {
        *exch_out = 0;
    }
    return cur;
}

void chimera_rt_cmpxchg128(ChimeraVm *vm, uint64_t addr, uint64_t exp_lo, uint64_t exp_hi, uint64_t des_lo, uint64_t des_hi, uint64_t pc, uint64_t *out3) {
    if (addr & 15ULL) chimera_rt_fault(125, pc, "unaligned cmpxchg16b");
    pthread_mutex_lock(&g_chimera_mem_lock);
    uint64_t cur_lo = chimera_rt_load(vm, addr, 8, pc);
    uint64_t cur_hi = chimera_rt_load(vm, addr + 8, 8, pc);
    if (cur_lo == exp_lo && cur_hi == exp_hi) {
        chimera_rt_store(vm, addr, 8, des_lo, pc);
        chimera_rt_store(vm, addr + 8, 8, des_hi, pc);
        out3[2] = 1;
    } else {
        out3[2] = 0;
    }
    out3[0] = cur_lo;
    out3[1] = cur_hi;
    pthread_mutex_unlock(&g_chimera_mem_lock);
}

/* Vector 128/256-bit legalized helpers */
void chimera_rt_vint_bin(uint8_t *dst, const uint8_t *lhs, const uint8_t *rhs, uint32_t iop, uint32_t elem_bits, uint32_t width) {
    memset(dst, 0, 32);
    uint32_t nbytes = (width == 256) ? 32U : 16U;
    uint32_t eb = elem_bits / 8U;
    for (uint32_t off = 0; off < nbytes; off += eb) {
        uint64_t lv = 0, rv = 0, ov = 0;
        memcpy(&lv, lhs + off, eb);
        memcpy(&rv, rhs + off, eb);
        int sh = 64 - (int)elem_bits;
        int64_t ls = ((int64_t)(lv << sh)) >> sh;
        int64_t rs = ((int64_t)(rv << sh)) >> sh;
        switch (iop) {
            case 0: ov = lv + rv; break;
            case 1: ov = lv - rv; break;
            case 2: ov = lv * rv; break;
            case 3: ov = lv & rv; break;
            case 4: ov = lv | rv; break;
            case 5: ov = lv ^ rv; break;
            case 6: ov = (~lv) & rv; break;
            case 7: ov = (uint64_t)(ls < rs ? ls : rs); break;
            case 8: ov = (lv < rv ? lv : rv); break;
            case 9: ov = (uint64_t)(ls > rs ? ls : rs); break;
            case 10: ov = (lv > rv ? lv : rv); break;
            case 11: ov = (lv == rv) ? ~0ULL : 0ULL; break;
            case 12: ov = (ls > rs) ? ~0ULL : 0ULL; break;
        }
        memcpy(dst + off, &ov, eb);
    }
}

void chimera_rt_vint_shift(uint8_t *dst, const uint8_t *src, uint64_t cnt, uint32_t sop, uint32_t elem_bits, uint32_t width) {
    memset(dst, 0, 32);
    uint32_t nbytes = (width == 256) ? 32U : 16U;
    uint32_t eb = elem_bits / 8U;
    for (uint32_t off = 0; off < nbytes; off += eb) {
        uint64_t sv = 0, ov = 0;
        memcpy(&sv, src + off, eb);
        if (cnt >= elem_bits) {
            if (sop == 2) {
                int sh = 64 - (int)elem_bits;
                ov = ((((int64_t)(sv << sh)) >> sh) < 0) ? ~0ULL : 0ULL;
            } else {
                ov = 0;
            }
        } else {
            if (sop == 0) ov = sv << cnt;
            else if (sop == 1) ov = sv >> cnt;
            else {
                int sh = 64 - (int)elem_bits;
                ov = (uint64_t)((((int64_t)(sv << sh)) >> sh) >> cnt);
            }
        }
        memcpy(dst + off, &ov, eb);
    }
}

void chimera_rt_vfp_bin(uint8_t *dst, const uint8_t *lhs, const uint8_t *rhs, uint32_t fop, uint32_t elem_bits, uint32_t width) {
    memset(dst, 0, 32);
    uint32_t nbytes = (width == 256) ? 32U : (width == 128 ? 16U : elem_bits / 8U);
    if (width <= 64) memcpy(dst, lhs, 32);
    if (elem_bits == 32) {
        for (uint32_t off = 0; off < nbytes; off += 4) {
            float a, b, r = 0.0f;
            memcpy(&a, lhs + off, 4); memcpy(&b, rhs + off, 4);
            switch (fop) {
                case 0: r = a + b; break;
                case 1: r = a - b; break;
                case 2: r = a * b; break;
                case 3: r = a / b; break;
                case 4: r = (a < b) ? a : b; break;
                case 5: r = (a > b) ? a : b; break;
            }
            memcpy(dst + off, &r, 4);
        }
    } else {
        for (uint32_t off = 0; off < nbytes; off += 8) {
            double a, b, r = 0.0;
            memcpy(&a, lhs + off, 8); memcpy(&b, rhs + off, 8);
            switch (fop) {
                case 0: r = a + b; break;
                case 1: r = a - b; break;
                case 2: r = a * b; break;
                case 3: r = a / b; break;
                case 4: r = (a < b) ? a : b; break;
                case 5: r = (a > b) ? a : b; break;
            }
            memcpy(dst + off, &r, 8);
        }
    }
}

void chimera_rt_vfp_sqrt(uint8_t *dst, const uint8_t *src, uint32_t elem_bits, uint32_t width) {
    memset(dst, 0, 32);
    uint32_t nbytes = (width == 256) ? 32U : (width == 128 ? 16U : elem_bits / 8U);
    if (elem_bits == 32) {
        for (uint32_t off = 0; off < nbytes; off += 4) {
            float a;
            memcpy(&a, src + off, 4);
            float r = sqrtf(a);
            memcpy(dst + off, &r, 4);
        }
    } else {
        for (uint32_t off = 0; off < nbytes; off += 8) {
            double a;
            memcpy(&a, src + off, 8);
            double r = sqrt(a);
            memcpy(dst + off, &r, 8);
        }
    }
}

void chimera_rt_vfma(uint8_t *dst, const uint8_t *a, const uint8_t *b, const uint8_t *c, uint32_t fma_op, uint32_t elem_bits, uint32_t width) {
    if (width <= 64) memcpy(dst, a, 32); else memset(dst, 0, 32);
    uint32_t nbytes = width / 8U;
    if (elem_bits == 32) {
        for (uint32_t off = 0; off < nbytes; off += 4) {
            float fa, fb, fc, r = 0.0f;
            memcpy(&fa, a + off, 4); memcpy(&fb, b + off, 4); memcpy(&fc, c + off, 4);
            switch (fma_op) {
                case 0: r = fmaf(fa, fb, fc); break;
                case 1: r = fmaf(fa, fb, -fc); break;
                case 2: r = fmaf(-fa, fb, fc); break;
                case 3: r = fmaf(-fa, fb, -fc); break;
            }
            memcpy(dst + off, &r, 4);
        }
    } else {
        for (uint32_t off = 0; off < nbytes; off += 8) {
            double fa, fb, fc, r = 0.0;
            memcpy(&fa, a + off, 8); memcpy(&fb, b + off, 8); memcpy(&fc, c + off, 8);
            switch (fma_op) {
                case 0: r = fma(fa, fb, fc); break;
                case 1: r = fma(fa, fb, -fc); break;
                case 2: r = fma(-fa, fb, fc); break;
                case 3: r = fma(-fa, fb, -fc); break;
            }
            memcpy(dst + off, &r, 8);
        }
    }
}

static const uint8_t CHIMERA_AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};
static const uint8_t CHIMERA_AES_ISBOX[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};
static inline uint8_t chimera_gf_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1U) p ^= a;
        uint8_t hi = a & 0x80U;
        a <<= 1;
        if (hi) a ^= 0x1bU;
        b >>= 1;
    }
    return p;
}
static inline void chimera_aes_mixcols(uint8_t st[16]) {
    for (int c = 0; c < 4; c++) {
        uint8_t a0 = st[4*c+0], a1 = st[4*c+1], a2 = st[4*c+2], a3 = st[4*c+3];
        st[4*c+0] = chimera_gf_mul(a0, 2) ^ chimera_gf_mul(a1, 3) ^ a2 ^ a3;
        st[4*c+1] = a0 ^ chimera_gf_mul(a1, 2) ^ chimera_gf_mul(a2, 3) ^ a3;
        st[4*c+2] = a0 ^ a1 ^ chimera_gf_mul(a2, 2) ^ chimera_gf_mul(a3, 3);
        st[4*c+3] = chimera_gf_mul(a0, 3) ^ a1 ^ a2 ^ chimera_gf_mul(a3, 2);
    }
}
static inline void chimera_aes_invmixcols(uint8_t st[16]) {
    for (int c = 0; c < 4; c++) {
        uint8_t a0 = st[4*c+0], a1 = st[4*c+1], a2 = st[4*c+2], a3 = st[4*c+3];
        st[4*c+0] = chimera_gf_mul(a0, 0x0e) ^ chimera_gf_mul(a1, 0x0b) ^ chimera_gf_mul(a2, 0x0d) ^ chimera_gf_mul(a3, 0x09);
        st[4*c+1] = chimera_gf_mul(a0, 0x09) ^ chimera_gf_mul(a1, 0x0e) ^ chimera_gf_mul(a2, 0x0b) ^ chimera_gf_mul(a3, 0x0d);
        st[4*c+2] = chimera_gf_mul(a0, 0x0d) ^ chimera_gf_mul(a1, 0x09) ^ chimera_gf_mul(a2, 0x0e) ^ chimera_gf_mul(a3, 0x0b);
        st[4*c+3] = chimera_gf_mul(a0, 0x0b) ^ chimera_gf_mul(a1, 0x0d) ^ chimera_gf_mul(a2, 0x09) ^ chimera_gf_mul(a3, 0x0e);
    }
}

static uint32_t chimera_sse42_pcmpstri_eval(
    const uint8_t *lhs,
    const uint8_t *rhs,
    uint32_t imm8,
    int is_explicit,
    int is_64len,
    uint64_t raw_len1,
    uint64_t raw_len2
) {
    int is_word   = (imm8 & 1U) != 0U;
    int is_signed = (imm8 & 2U) != 0U;
    uint32_t agg  = (imm8 >> 2) & 3U;
    uint32_t pol  = (imm8 >> 4) & 3U;
    int msb_sel   = (imm8 & 0x40U) != 0U;
    uint32_t N    = is_word ? 8U : 16U;

    int32_t a[16], b[16];
    for (uint32_t i = 0; i < N; i++) {
        if (!is_word) {
            a[i] = is_signed ? (int32_t)(int8_t)lhs[i] : (int32_t)lhs[i];
            b[i] = is_signed ? (int32_t)(int8_t)rhs[i] : (int32_t)rhs[i];
        } else {
            uint16_t ua = (uint16_t)lhs[2U * i] | ((uint16_t)lhs[2U * i + 1U] << 8);
            uint16_t ub = (uint16_t)rhs[2U * i] | ((uint16_t)rhs[2U * i + 1U] << 8);
            a[i] = is_signed ? (int32_t)(int16_t)ua : (int32_t)ua;
            b[i] = is_signed ? (int32_t)(int16_t)ub : (int32_t)ub;
        }
    }

    uint32_t len1 = N, len2 = N;
    if (!is_explicit) {
        for (uint32_t i = 0; i < N; i++) {
            if (a[i] == 0) { len1 = i; break; }
        }
        for (uint32_t j = 0; j < N; j++) {
            if (b[j] == 0) { len2 = j; break; }
        }
    } else {
        uint64_t u1, u2;
        if (is_64len) {
            u1 = ((int64_t)raw_len1 < 0) ? (0ULL - raw_len1) : raw_len1;
            u2 = ((int64_t)raw_len2 < 0) ? (0ULL - raw_len2) : raw_len2;
        } else {
            uint32_t r1 = (uint32_t)raw_len1;
            uint32_t r2 = (uint32_t)raw_len2;
            u1 = ((int32_t)r1 < 0) ? (uint64_t)(0U - r1) : (uint64_t)r1;
            u2 = ((int32_t)r2 < 0) ? (uint64_t)(0U - r2) : (uint64_t)r2;
        }
        len1 = (u1 > (uint64_t)N) ? N : (uint32_t)u1;
        len2 = (u2 > (uint64_t)N) ? N : (uint32_t)u2;
    }

    uint32_t int_res1 = 0U;
    if (agg == 0U) { /* Equal Any */
        for (uint32_t j = 0; j < len2; j++) {
            for (uint32_t i = 0; i < len1; i++) {
                if (a[i] == b[j]) { int_res1 |= (1U << j); break; }
            }
        }
    } else if (agg == 1U) { /* Ranges */
        for (uint32_t j = 0; j < len2; j++) {
            for (uint32_t i = 0; i + 1U < len1; i += 2U) {
                if (b[j] >= a[i] && b[j] <= a[i + 1U]) {
                    int_res1 |= (1U << j);
                    break;
                }
            }
        }
    } else if (agg == 2U) { /* Equal Each */
        for (uint32_t j = 0; j < N; j++) {
            int v1 = (j < len1);
            int v2 = (j < len2);
            if ((v1 && v2 && a[j] == b[j]) || (!v1 && !v2)) {
                int_res1 |= (1U << j);
            }
        }
    } else { /* Equal Ordered (substring) */
        for (uint32_t j = 0; j < N; j++) {
            int ok = 1;
            for (uint32_t k = 0; j + k < N; k++) {
                int v1 = (k < len1);
                int v2 = (j + k < len2);
                if (!v1) {
                    continue; /* past needle end -> TRUE */
                } else if (!v2) {
                    ok = 0; break; /* needle still active, haystack ended -> FALSE */
                } else if (a[k] != b[j + k]) {
                    ok = 0; break;
                }
            }
            if (ok) int_res1 |= (1U << j);
        }
    }

    uint32_t full_mask = (1U << N) - 1U;
    uint32_t int_res2 = int_res1 & full_mask;
    if (pol == 1U) { /* Negative */
        int_res2 = (~int_res1) & full_mask;
    } else if (pol == 3U) { /* Masked Negative (invert only valid src2 lanes) */
        uint32_t valid2_mask = (len2 >= N) ? full_mask : ((1U << len2) - 1U);
        int_res2 = (int_res1 ^ valid2_mask) & full_mask;
    }

    uint32_t index = N;
    if (int_res2 != 0U) {
        if (!msb_sel) {
            index = (uint32_t)__builtin_ctz(int_res2);
        } else {
            index = 31U - (uint32_t)__builtin_clz(int_res2);
        }
    }
    uint32_t cf = (int_res2 != 0U) ? 1U : 0U;
    uint32_t zf = (len2 < N) ? 1U : 0U;
    uint32_t sf = (len1 < N) ? 1U : 0U;
    uint32_t of = (int_res2 & 1U);
    return (index & 0xffU) | (cf << 8) | (zf << 9) | (sf << 10) | (of << 11);
}

void chimera_rt_vshuffle(ChimeraVm *vm, uint8_t *dst, const uint8_t *lhs, const uint8_t *rhs, uint32_t kind, uint32_t width, uint32_t imm8) {
    memset(dst, 0, 32);
    if (kind == 64U || kind == 65U || kind == 66U) {
        int is_explicit = (kind != 64U);
        int is_64len = (kind == 66U);
        uint64_t l1 = (is_explicit && vm) ? vm->regs[CHIMERA_REG_RAX][0] : 0ULL;
        uint64_t l2 = (is_explicit && vm) ? vm->regs[CHIMERA_REG_RDX][0] : 0ULL;
        uint32_t packed = chimera_sse42_pcmpstri_eval(lhs, rhs, imm8, is_explicit, is_64len, l1, l2);
        memcpy(dst, &packed, 4);
        return;
    }
    uint32_t nbytes = (width == 256) ? 32U : 16U;
    if (kind == 0) { /* pshufd */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            for (uint32_t i = 0; i < 4; i++) {
                uint32_t sel = (imm8 >> (i * 2)) & 3U;
                memcpy(dst + l128 + i * 4, lhs + l128 + sel * 4, 4);
            }
        }
    } else if (kind == 1) { /* pshufb */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            for (uint32_t i = 0; i < 16; i++) {
                uint8_t ctrl = rhs[l128 + i];
                dst[l128 + i] = (ctrl & 0x80U) ? 0 : lhs[l128 + (ctrl & 0x0fU)];
            }
        }
    } else if (kind == 62) { /* broadcast_8 */
        memset(dst, lhs[0], nbytes);
    } else if (kind == 63) { /* broadcast_16 */
        for (uint32_t off = 0; off < nbytes; off += 2) memcpy(dst + off, lhs, 2);
    } else if (kind == 2) { /* broadcast_32 */
        for (uint32_t off = 0; off < nbytes; off += 4) memcpy(dst + off, lhs, 4);
    } else if (kind == 3) { /* broadcast_64 */
        for (uint32_t off = 0; off < nbytes; off += 8) memcpy(dst + off, lhs, 8);
    } else if (kind == 4) { /* perm2i128 */
        for (int half = 0; half < 2; half++) {
            uint32_t sel = (imm8 >> (half * 4)) & 0x0fU;
            if (sel & 0x08U) {
                memset(dst + half * 16, 0, 16);
            } else {
                const uint8_t *src = ((sel & 2U) ? rhs : lhs) + ((sel & 1U) ? 16 : 0);
                memcpy(dst + half * 16, src, 16);
            }
        }
    } else if (kind == 5) { /* packuswb: i16 -> sat u8 */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            for (int i = 0; i < 8; i++) {
                int16_t a, b;
                memcpy(&a, lhs + l128 + i * 2, 2);
                memcpy(&b, rhs + l128 + i * 2, 2);
                dst[l128 + i] = a < 0 ? 0 : (a > 255 ? 255 : (uint8_t)a);
                dst[l128 + 8 + i] = b < 0 ? 0 : (b > 255 ? 255 : (uint8_t)b);
            }
        }
    } else if (kind == 6) { /* packsswb: i16 -> sat i8 */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            for (int i = 0; i < 8; i++) {
                int16_t a, b;
                memcpy(&a, lhs + l128 + i * 2, 2);
                memcpy(&b, rhs + l128 + i * 2, 2);
                int8_t sa = a < -128 ? -128 : (a > 127 ? 127 : (int8_t)a);
                int8_t sb = b < -128 ? -128 : (b > 127 ? 127 : (int8_t)b);
                dst[l128 + i] = (uint8_t)sa;
                dst[l128 + 8 + i] = (uint8_t)sb;
            }
        }
    } else if (kind == 7) { /* packssdw: i32 -> sat i16 */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            for (int i = 0; i < 4; i++) {
                int32_t a, b;
                memcpy(&a, lhs + l128 + i * 4, 4);
                memcpy(&b, rhs + l128 + i * 4, 4);
                int16_t sa = a < -32768 ? -32768 : (a > 32767 ? 32767 : (int16_t)a);
                int16_t sb = b < -32768 ? -32768 : (b > 32767 ? 32767 : (int16_t)b);
                memcpy(dst + l128 + i * 2, &sa, 2);
                memcpy(dst + l128 + 8 + i * 2, &sb, 2);
            }
        }
    } else if (kind == 8) { /* packusdw: i32 -> sat u16 */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            for (int i = 0; i < 4; i++) {
                int32_t a, b;
                memcpy(&a, lhs + l128 + i * 4, 4);
                memcpy(&b, rhs + l128 + i * 4, 4);
                uint16_t sa = a < 0 ? 0 : (a > 65535 ? 65535 : (uint16_t)a);
                uint16_t sb = b < 0 ? 0 : (b > 65535 ? 65535 : (uint16_t)b);
                memcpy(dst + l128 + i * 2, &sa, 2);
                memcpy(dst + l128 + 8 + i * 2, &sb, 2);
            }
        }
    } else if (kind >= 9 && kind <= 16) { /* punpck{l,h}{bw,wd,dq,qdq} */
        uint32_t esz = 1U << ((kind - 9U) & 3U);
        uint32_t base_off = (kind >= 13) ? 8U : 0U;
        uint32_t pairs = 8U / esz;
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            for (uint32_t i = 0; i < pairs; i++) {
                memcpy(dst + l128 + (2U * i) * esz, lhs + l128 + base_off + i * esz, esz);
                memcpy(dst + l128 + (2U * i + 1U) * esz, rhs + l128 + base_off + i * esz, esz);
            }
        }
    } else if (kind == 17) { /* shufps */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            memcpy(dst + l128 + 0,  lhs + l128 + ((imm8 >> 0) & 3U) * 4, 4);
            memcpy(dst + l128 + 4,  lhs + l128 + ((imm8 >> 2) & 3U) * 4, 4);
            memcpy(dst + l128 + 8,  rhs + l128 + ((imm8 >> 4) & 3U) * 4, 4);
            memcpy(dst + l128 + 12, rhs + l128 + ((imm8 >> 6) & 3U) * 4, 4);
        }
    } else if (kind == 18) { /* shufpd */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            uint32_t sh = (l128 == 0) ? 0U : 2U;
            memcpy(dst + l128 + 0, lhs + l128 + ((imm8 >> sh) & 1U) * 8, 8);
            memcpy(dst + l128 + 8, rhs + l128 + ((imm8 >> (sh + 1U)) & 1U) * 8, 8);
        }
    } else if (kind == 19) { /* pshuflw */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            for (uint32_t i = 0; i < 4; i++)
                memcpy(dst + l128 + i * 2, lhs + l128 + ((imm8 >> (i * 2)) & 3U) * 2, 2);
            memcpy(dst + l128 + 8, lhs + l128 + 8, 8);
        }
    } else if (kind == 20) { /* pshufhw */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            memcpy(dst + l128, lhs + l128, 8);
            for (uint32_t i = 0; i < 4; i++)
                memcpy(dst + l128 + 8 + i * 2, lhs + l128 + 8 + ((imm8 >> (i * 2)) & 3U) * 2, 2);
        }
    } else if (kind == 21) { /* palignr */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            uint8_t cat[32];
            memcpy(cat, rhs + l128, 16);
            memcpy(cat + 16, lhs + l128, 16);
            for (uint32_t i = 0; i < 16; i++) {
                uint32_t idx = i + imm8;
                dst[l128 + i] = idx < 32 ? cat[idx] : 0;
            }
        }
    } else if (kind == 22) { /* movlhps */
        memcpy(dst, lhs, 8);
        memcpy(dst + 8, rhs, 8);
    } else if (kind == 23) { /* movhlps */
        memcpy(dst, rhs + 8, 8);
        memcpy(dst + 8, lhs + 8, 8);
    } else if (kind == 24) { /* movddup */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            memcpy(dst + l128, lhs + l128, 8);
            memcpy(dst + l128 + 8, lhs + l128, 8);
        }
    } else if (kind == 25) { /* movsldup */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            memcpy(dst + l128 + 0, lhs + l128 + 0, 4);
            memcpy(dst + l128 + 4, lhs + l128 + 0, 4);
            memcpy(dst + l128 + 8, lhs + l128 + 8, 4);
            memcpy(dst + l128 + 12, lhs + l128 + 8, 4);
        }
    } else if (kind == 26) { /* movshdup */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            memcpy(dst + l128 + 0, lhs + l128 + 4, 4);
            memcpy(dst + l128 + 4, lhs + l128 + 4, 4);
            memcpy(dst + l128 + 8, lhs + l128 + 12, 4);
            memcpy(dst + l128 + 12, lhs + l128 + 12, 4);
        }
    } else if (kind == 27) { /* psrldq */
        uint32_t sh = imm8 > 16 ? 16 : imm8;
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16)
            for (uint32_t i = 0; i + sh < 16; i++) dst[l128 + i] = lhs[l128 + i + sh];
    } else if (kind == 28) { /* pslldq */
        uint32_t sh = imm8 > 16 ? 16 : imm8;
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16)
            for (uint32_t i = sh; i < 16; i++) dst[l128 + i] = lhs[l128 + i - sh];
    } else if (kind == 29) { /* pmuludq */
        for (uint32_t off = 0; off < nbytes; off += 8) {
            uint32_t a, b; memcpy(&a, lhs + off, 4); memcpy(&b, rhs + off, 4);
            uint64_t r = (uint64_t)a * (uint64_t)b;
            memcpy(dst + off, &r, 8);
        }
    } else if (kind == 30) { /* pmuldq */
        for (uint32_t off = 0; off < nbytes; off += 8) {
            int32_t a, b; memcpy(&a, lhs + off, 4); memcpy(&b, rhs + off, 4);
            int64_t r = (int64_t)a * (int64_t)b;
            memcpy(dst + off, &r, 8);
        }
    } else if (kind == 31) { /* pmulhw */
        for (uint32_t off = 0; off < nbytes; off += 2) {
            int16_t a, b; memcpy(&a, lhs + off, 2); memcpy(&b, rhs + off, 2);
            int16_t r = (int16_t)(((int32_t)a * (int32_t)b) >> 16);
            memcpy(dst + off, &r, 2);
        }
    } else if (kind == 32) { /* pmulhuw */
        for (uint32_t off = 0; off < nbytes; off += 2) {
            uint16_t a, b; memcpy(&a, lhs + off, 2); memcpy(&b, rhs + off, 2);
            uint16_t r = (uint16_t)(((uint32_t)a * (uint32_t)b) >> 16);
            memcpy(dst + off, &r, 2);
        }
    } else if (kind == 33) { /* pmaddwd */
        for (uint32_t off = 0; off < nbytes; off += 4) {
            int16_t a0, a1, b0, b1;
            memcpy(&a0, lhs + off, 2); memcpy(&a1, lhs + off + 2, 2);
            memcpy(&b0, rhs + off, 2); memcpy(&b1, rhs + off + 2, 2);
            int32_t r = (int32_t)a0 * (int32_t)b0 + (int32_t)a1 * (int32_t)b1;
            memcpy(dst + off, &r, 4);
        }
    } else if (kind == 34) { /* cvtdq2pd */
        uint32_t cnt = (width == 256) ? 4U : 2U;
        for (uint32_t i = 0; i < cnt; i++) {
            int32_t a; memcpy(&a, lhs + i * 4, 4);
            double d = (double)a; memcpy(dst + i * 8, &d, 8);
        }
    } else if (kind == 35) { /* cvtdq2ps */
        for (uint32_t i = 0; i < nbytes / 4; i++) {
            int32_t a; memcpy(&a, lhs + i * 4, 4);
            float f = (float)a; memcpy(dst + i * 4, &f, 4);
        }
    } else if (kind == 36 || kind == 37) { /* cvtpd2dq / cvttpd2dq */
        uint32_t cnt = (width == 256) ? 4U : 2U;
        for (uint32_t i = 0; i < cnt; i++) {
            double d; memcpy(&d, lhs + i * 8, 8);
            int32_t r = (kind == 36) ? (int32_t)lrint(d) : (int32_t)d;
            memcpy(dst + i * 4, &r, 4);
        }
    } else if (kind == 38 || kind == 39) { /* cvtps2dq / cvttps2dq */
        for (uint32_t i = 0; i < nbytes / 4; i++) {
            float f; memcpy(&f, lhs + i * 4, 4);
            int32_t r = (kind == 38) ? (int32_t)lrintf(f) : (int32_t)f;
            memcpy(dst + i * 4, &r, 4);
        }
    } else if (kind == 40) { /* cvtps2pd */
        uint32_t cnt = (width == 256) ? 4U : 2U;
        for (uint32_t i = 0; i < cnt; i++) {
            float f; memcpy(&f, lhs + i * 4, 4);
            double d = (double)f; memcpy(dst + i * 8, &d, 8);
        }
    } else if (kind == 41) { /* cvtpd2ps */
        uint32_t cnt = (width == 256) ? 4U : 2U;
        for (uint32_t i = 0; i < cnt; i++) {
            double d; memcpy(&d, lhs + i * 8, 8);
            float f = (float)d; memcpy(dst + i * 4, &f, 4);
        }
    } else if (kind == 42 || kind == 44) { /* haddpd / hsubpd */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            double a0, a1, b0, b1;
            memcpy(&a0, lhs + l128, 8); memcpy(&a1, lhs + l128 + 8, 8);
            memcpy(&b0, rhs + l128, 8); memcpy(&b1, rhs + l128 + 8, 8);
            double r0 = (kind == 42) ? (a0 + a1) : (a0 - a1);
            double r1 = (kind == 42) ? (b0 + b1) : (b0 - b1);
            memcpy(dst + l128, &r0, 8); memcpy(dst + l128 + 8, &r1, 8);
        }
    } else if (kind == 43 || kind == 45) { /* haddps / hsubps */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            float a[4], b[4], r[4];
            memcpy(a, lhs + l128, 16); memcpy(b, rhs + l128, 16);
            r[0] = (kind == 43) ? (a[0] + a[1]) : (a[0] - a[1]);
            r[1] = (kind == 43) ? (a[2] + a[3]) : (a[2] - a[3]);
            r[2] = (kind == 43) ? (b[0] + b[1]) : (b[0] - b[1]);
            r[3] = (kind == 43) ? (b[2] + b[3]) : (b[2] - b[3]);
            memcpy(dst + l128, r, 16);
        }
    } else if (kind >= 46 && kind <= 53) { /* saturated packed add/sub */
        if (kind == 46 || kind == 50) { /* i8 */
            for (uint32_t i = 0; i < nbytes; i++) {
                int v = (kind == 46) ? ((int)(int8_t)lhs[i] + (int)(int8_t)rhs[i]) : ((int)(int8_t)lhs[i] - (int)(int8_t)rhs[i]);
                dst[i] = (uint8_t)(int8_t)(v < -128 ? -128 : (v > 127 ? 127 : v));
            }
        } else if (kind == 48 || kind == 52) { /* u8 */
            for (uint32_t i = 0; i < nbytes; i++) {
                int v = (kind == 48) ? ((int)lhs[i] + (int)rhs[i]) : ((int)lhs[i] - (int)rhs[i]);
                dst[i] = (uint8_t)(v < 0 ? 0 : (v > 255 ? 255 : v));
            }
        } else if (kind == 47 || kind == 51) { /* i16 */
            for (uint32_t off = 0; off < nbytes; off += 2) {
                int16_t a, b; memcpy(&a, lhs + off, 2); memcpy(&b, rhs + off, 2);
                int32_t v = (kind == 47) ? ((int32_t)a + (int32_t)b) : ((int32_t)a - (int32_t)b);
                int16_t r = (int16_t)(v < -32768 ? -32768 : (v > 32767 ? 32767 : v));
                memcpy(dst + off, &r, 2);
            }
        } else { /* u16 */
            for (uint32_t off = 0; off < nbytes; off += 2) {
                uint16_t a, b; memcpy(&a, lhs + off, 2); memcpy(&b, rhs + off, 2);
                int32_t v = (kind == 49) ? ((int32_t)a + (int32_t)b) : ((int32_t)a - (int32_t)b);
                uint16_t r = (uint16_t)(v < 0 ? 0 : (v > 65535 ? 65535 : v));
                memcpy(dst + off, &r, 2);
            }
        }
    } else if (kind == 54) { /* psadbw / vpsadbw */
        for (uint32_t off = 0; off < nbytes; off += 8) {
            uint16_t sum = 0;
            for (uint32_t i = 0; i < 8; i++) {
                int d = (int)lhs[off + i] - (int)rhs[off + i];
                sum = (uint16_t)(sum + (d < 0 ? -d : d));
            }
            uint64_t out64 = (uint64_t)sum;
            memcpy(dst + off, &out64, 8);
        }
    } else if (kind == 55) { /* pclmulqdq / vpclmulqdq */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            uint64_t a = 0, b = 0;
            memcpy(&a, lhs + l128 + ((imm8 & 1U) ? 8U : 0U), 8);
            memcpy(&b, rhs + l128 + ((imm8 & 0x10U) ? 8U : 0U), 8);
            uint64_t lo = 0, hi = 0;
            for (uint32_t bit = 0; bit < 64; bit++) {
                if ((b >> bit) & 1ULL) {
                    lo ^= (a << bit);
                    if (bit > 0) hi ^= (a >> (64U - bit));
                }
            }
            memcpy(dst + l128 + 0, &lo, 8);
            memcpy(dst + l128 + 8, &hi, 8);
        }
    } else if (kind == 56 || kind == 57) { /* aesenc / aesenclast */
        static const uint8_t sr[16] = {0,5,10,15, 4,9,14,3, 8,13,2,7, 12,1,6,11};
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            uint8_t st[16];
            for (int i = 0; i < 16; i++) st[i] = CHIMERA_AES_SBOX[lhs[l128 + sr[i]]];
            if (kind == 56) chimera_aes_mixcols(st);
            for (int i = 0; i < 16; i++) dst[l128 + i] = st[i] ^ rhs[l128 + i];
        }
    } else if (kind == 58 || kind == 59) { /* aesdec / aesdeclast */
        static const uint8_t isr[16] = {0,13,10,7, 4,1,14,11, 8,5,2,15, 12,9,6,3};
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            uint8_t st[16];
            for (int i = 0; i < 16; i++) st[i] = CHIMERA_AES_ISBOX[lhs[l128 + isr[i]]];
            if (kind == 58) chimera_aes_invmixcols(st);
            for (int i = 0; i < 16; i++) dst[l128 + i] = st[i] ^ rhs[l128 + i];
        }
    } else if (kind == 60) { /* aesimc */
        for (uint32_t l128 = 0; l128 < nbytes; l128 += 16) {
            uint8_t st[16];
            memcpy(st, lhs + l128, 16);
            chimera_aes_invmixcols(st);
            memcpy(dst + l128, st, 16);
        }
    } else if (kind == 61) { /* aeskeygenassist */
        uint32_t x1 = 0, x3 = 0;
        memcpy(&x1, lhs + 4, 4);
        memcpy(&x3, lhs + 12, 4);
        uint32_t s1 = ((uint32_t)CHIMERA_AES_SBOX[x1 & 0xFFU]) |
                      ((uint32_t)CHIMERA_AES_SBOX[(x1 >> 8) & 0xFFU] << 8) |
                      ((uint32_t)CHIMERA_AES_SBOX[(x1 >> 16) & 0xFFU] << 16) |
                      ((uint32_t)CHIMERA_AES_SBOX[(x1 >> 24) & 0xFFU] << 24);
        uint32_t s3 = ((uint32_t)CHIMERA_AES_SBOX[x3 & 0xFFU]) |
                      ((uint32_t)CHIMERA_AES_SBOX[(x3 >> 8) & 0xFFU] << 8) |
                      ((uint32_t)CHIMERA_AES_SBOX[(x3 >> 16) & 0xFFU] << 16) |
                      ((uint32_t)CHIMERA_AES_SBOX[(x3 >> 24) & 0xFFU] << 24);
        uint32_t r1 = ((s1 >> 8) | (s1 << 24)) ^ (uint32_t)(imm8 & 0xFFU);
        uint32_t r3 = ((s3 >> 8) | (s3 << 24)) ^ (uint32_t)(imm8 & 0xFFU);
        memcpy(dst + 0,  &s1, 4);
        memcpy(dst + 4,  &r1, 4);
        memcpy(dst + 8,  &s3, 4);
        memcpy(dst + 12, &r3, 4);
    }
}

void chimera_rt_vlegacy(uint8_t *dst, const uint8_t *a, const uint8_t *b, int32_t kind, int32_t imm) {
    memset(dst, 0, 32);
    switch (kind) {
        case 0: /* VUnpackLo8 */
            for (int i = 0; i < 8; i++) { dst[2*i] = a[i]; dst[2*i+1] = b[i]; }
            break;
        case 1: /* VUnpackLo16 */
            for (int i = 0; i < 4; i++) { memcpy(dst + 4*i, a + 2*i, 2); memcpy(dst + 4*i + 2, b + 2*i, 2); }
            break;
        case 2: /* VUnpackLo32 */
            for (int i = 0; i < 2; i++) { memcpy(dst + 8*i, a + 4*i, 4); memcpy(dst + 8*i + 4, b + 4*i, 4); }
            break;
        case 3: /* VUnpackLo64 */
            memcpy(dst, a, 8); memcpy(dst + 8, b, 8);
            break;
        case 4: /* VPminUB */
            for (int i = 0; i < 16; i++) dst[i] = a[i] < b[i] ? a[i] : b[i];
            break;
        case 5: /* VPminSW */
            for (int i = 0; i < 8; i++) {
                int16_t x, y; memcpy(&x, a + 2*i, 2); memcpy(&y, b + 2*i, 2);
                int16_t r = x < y ? x : y; memcpy(dst + 2*i, &r, 2);
            }
            break;
        case 6: /* VShuffleLo16 */
            memcpy(dst + 8, a + 8, 8);
            for (int i = 0; i < 4; i++) { int s = (imm >> (2*i)) & 3; memcpy(dst + 2*i, a + 2*s, 2); }
            break;
        case 7: /* VShuffle32 */
            for (int i = 0; i < 4; i++) { int s = (imm >> (2*i)) & 3; memcpy(dst + 4*i, a + 4*s, 4); }
            break;
        case 8: /* VMulUDQ */
            for (int i = 0; i < 2; i++) {
                uint32_t x, y; memcpy(&x, a + 8*i, 4); memcpy(&y, b + 8*i, 4);
                uint64_t r = (uint64_t)x * (uint64_t)y; memcpy(dst + 8*i, &r, 8);
            }
            break;
        case 9: /* VCmpGt32 */
            for (int i = 0; i < 4; i++) {
                int32_t x, y; memcpy(&x, a + 4*i, 4); memcpy(&y, b + 4*i, 4);
                uint32_t r = x > y ? 0xffffffffU : 0U; memcpy(dst + 4*i, &r, 4);
            }
            break;
        case 10: { /* VF64CmpMask(dst=a, src=b, imm8) */
            memcpy(dst, a, 16);
            double x, y; memcpy(&x, a, 8); memcpy(&y, b, 8);
            int un = isnan(x) || isnan(y);
            int res = 0;
            switch (imm & 7) {
                case 0: res = !un && x == y; break;
                case 1: res = !un && x < y; break;
                case 2: res = !un && x <= y; break;
                case 3: res = un; break;
                case 4: res = un || x != y; break;
                case 5: res = un || !(x < y); break;
                case 6: res = un || !(x <= y); break;
                case 7: res = !un; break;
            }
            uint64_t mask = res ? ~0ULL : 0ULL;
            memcpy(dst, &mask, 8);
            break;
        }
        case 11: { /* VF64Sqrt(dst=a, src=b) */
            memcpy(dst, a, 16);
            double y; memcpy(&y, b, 8);
            double r = sqrt(y); memcpy(dst, &r, 8);
            break;
        }
        case 12: { /* VF32Sqrt(dst=a, src=b) */
            memcpy(dst, a, 16);
            float y; memcpy(&y, b, 4);
            float r = sqrtf(y); memcpy(dst, &r, 4);
            break;
        }
        case 13: { /* VF64ToF32(dst=a, src=b) */
            memcpy(dst, a, 16);
            double y; memcpy(&y, b, 8);
            float r = (float)y; memcpy(dst, &r, 4);
            break;
        }
        case 14: { /* VF32ToF64(dst=a, src=b) */
            memcpy(dst, a, 16);
            float y; memcpy(&y, b, 4);
            double r = (double)y; memcpy(dst, &r, 8);
            break;
        }
        case 15: { /* VF64Round(dst=a, src=b, mode=imm) */
            memcpy(dst, a, 16);
            double y; memcpy(&y, b, 8);
            double r = y;
            switch (imm & 3) {
                case 0: r = nearbyint(y); break;
                case 1: r = floor(y); break;
                case 2: r = ceil(y); break;
                case 3: r = trunc(y); break;
            }
            memcpy(dst, &r, 8);
            break;
        }
        default: break;
    }
}

uint64_t chimera_rt_vscalar(const uint8_t *src, int32_t kind, int32_t imm) {
    switch (kind) {
        case 0: { /* VPextrW */
            uint16_t v = 0; memcpy(&v, src + ((imm & 7) * 2), 2); return (uint64_t)v;
        }
        case 1: { /* VPmovmskb (16 or 32 bytes) */
            uint64_t m = 0;
            int n = (imm == 32) ? 32 : 16;
            for (int i = 0; i < n; i++) if (src[i] & 0x80) m |= (1ULL << i);
            return m;
        }
        case 2: { /* VF32ToInt (imm: bit0=trunc, bit1=64bit) */
            float x; memcpy(&x, src, 4);
            int is64 = (imm >> 1) & 1;
            int tr = imm & 1;
            if (isnan(x) || isinf(x)) return is64 ? 0x8000000000000000ULL : 0x0000000080000000ULL;
            double v = tr ? trunc((double)x) : nearbyint((double)x);
            if (is64) {
                if (v < -9223372036854775808.0 || v >= 9223372036854775808.0) return 0x8000000000000000ULL;
                return (uint64_t)(int64_t)v;
            } else {
                if (v < -2147483648.0 || v >= 2147483648.0) return 0x0000000080000000ULL;
                return (uint64_t)(uint32_t)(int32_t)v;
            }
        }
        default: return 0;
    }
}

uint64_t chimera_rt_vf64_cmp(const uint8_t *lhs, const uint8_t *rhs) {
    double a, b;
    memcpy(&a, lhs, 8); memcpy(&b, rhs, 8);
    if (isnan(a) || isnan(b)) return 7ULL; /* ZF=1, PF=1, CF=1 */
    if (a == b) return 1ULL;               /* ZF=1 */
    if (a < b) return 4ULL;                /* CF=1 */
    return 0ULL;
}

uint64_t chimera_rt_vf32_cmp(const uint8_t *lhs, const uint8_t *rhs) {
    float a, b;
    memcpy(&a, lhs, 4); memcpy(&b, rhs, 4);
    if (isnan(a) || isnan(b)) return 7ULL;
    if (a == b) return 1ULL;
    if (a < b) return 4ULL;
    return 0ULL;
}

/* Architectural x87 80-bit FPU stack backed by host IEEE-754 binary128 (long double on AArch64)
 * software floating-point (compiler-rt / libgcc) with exact 80-bit tbyte pack/unpack. */
typedef struct {
    long double st[8];
    int top;
    uint16_t fcw;
    uint16_t fsw;
    int initialized;
} ChimeraX87State;

static _Thread_local ChimeraX87State g_x87;

static inline void x87_ensure_init(void) {
    if (!g_x87.initialized) {
        memset(&g_x87, 0, sizeof(g_x87));
        g_x87.fcw = 0x037FU;
        g_x87.fsw = 0x0000U;
        g_x87.top = 0;
        g_x87.initialized = 1;
    }
}
static inline int x87_idx(int i) { return (g_x87.top + (i & 7)) & 7; }
static inline void x87_push(long double v) {
    g_x87.top = (g_x87.top - 1) & 7;
    g_x87.st[g_x87.top] = v;
    g_x87.fsw = (uint16_t)((g_x87.fsw & ~0x3800U) | ((uint16_t)g_x87.top << 11));
}
static inline long double x87_pop(void) {
    long double v = g_x87.st[g_x87.top];
    g_x87.top = (g_x87.top + 1) & 7;
    g_x87.fsw = (uint16_t)((g_x87.fsw & ~0x3800U) | ((uint16_t)g_x87.top << 11));
    return v;
}

static long double x87_unpack_f80(const uint8_t b[10]) {
    uint64_t sig = 0;
    uint16_t se = 0;
    memcpy(&sig, b, 8);
    memcpy(&se, b + 8, 2);
    int sign = (se >> 15) & 1;
    int exp = se & 0x7FFF;
    if (exp == 0x7FFF) {
        if ((sig & 0x7FFFFFFFFFFFFFFFULL) == 0ULL) return sign ? -INFINITY : INFINITY;
        return NAN;
    }
    if (exp == 0 && sig == 0ULL) return sign ? -0.0L : 0.0L;
    int e = (exp == 0) ? (1 - 16383 - 63) : (exp - 16383 - 63);
    long double v = ldexpl((long double)sig, e);
    return sign ? -v : v;
}

static void x87_pack_f80(long double v, uint8_t b[10]) {
    memset(b, 0, 10);
    int sign = signbit(v) ? 1 : 0;
    if (isnan(v)) {
        uint64_t sig = 0xC000000000000000ULL;
        uint16_t se = (uint16_t)((sign << 15) | 0x7FFFU);
        memcpy(b, &sig, 8); memcpy(b + 8, &se, 2);
        return;
    }
    if (isinf(v)) {
        uint64_t sig = 0x8000000000000000ULL;
        uint16_t se = (uint16_t)((sign << 15) | 0x7FFFU);
        memcpy(b, &sig, 8); memcpy(b + 8, &se, 2);
        return;
    }
    if (v == 0.0L) {
        uint16_t se = (uint16_t)(sign << 15);
        memcpy(b + 8, &se, 2);
        return;
    }
    long double av = fabsl(v);
    int exp2 = 0;
    long double frac = frexpl(av, &exp2); /* frac in [0.5, 1.0) */
    int biased = (exp2 - 1) + 16383;
    if (biased >= 0x7FFF) {
        uint64_t sig = 0x8000000000000000ULL;
        uint16_t se = (uint16_t)((sign << 15) | 0x7FFFU);
        memcpy(b, &sig, 8); memcpy(b + 8, &se, 2);
        return;
    }
    if (biased <= 0) {
        long double scaled = ldexpl(frac, 64 + biased - 1);
        uint64_t sig = (uint64_t)llroundl(scaled);
        uint16_t se = (uint16_t)(sign << 15);
        memcpy(b, &sig, 8); memcpy(b + 8, &se, 2);
        return;
    }
    /* Round 64-bit significand to nearest-even */
    long double scaled = ldexpl(frac, 64);
    uint64_t sig = (uint64_t)scaled;
    long double rem = scaled - (long double)sig;
    if (rem > 0.5L || (rem == 0.5L && (sig & 1ULL))) {
        sig++;
        if (sig == 0ULL) { sig = 0x8000000000000000ULL; biased++; }
    }
    uint16_t se = (uint16_t)((sign << 15) | (biased & 0x7FFF));
    memcpy(b, &sig, 8); memcpy(b + 8, &se, 2);
}

static inline long double x87_round80(long double v) {
    uint8_t b[10];
    x87_pack_f80(v, b);
    return x87_unpack_f80(b);
}

static long double x87_load_fp(ChimeraVm *vm, uint64_t addr, uint32_t sz, uint64_t pc) {
    if (sz == 4) {
        uint32_t u = (uint32_t)chimera_rt_load(vm, addr, 4, pc);
        float f; memcpy(&f, &u, 4); return (long double)f;
    } else if (sz == 8) {
        uint64_t u = chimera_rt_load(vm, addr, 8, pc);
        double d; memcpy(&d, &u, 8); return (long double)d;
    } else {
        uint8_t b[10];
        uint64_t lo = chimera_rt_load(vm, addr, 8, pc);
        uint16_t hi = (uint16_t)chimera_rt_load(vm, addr + 8, 2, pc);
        memcpy(b, &lo, 8); memcpy(b + 8, &hi, 2);
        return x87_unpack_f80(b);
    }
}

static void x87_store_fp(ChimeraVm *vm, uint64_t addr, uint32_t sz, long double v, uint64_t pc) {
    if (sz == 4) {
        float f = (float)v; uint32_t u; memcpy(&u, &f, 4);
        chimera_rt_store(vm, addr, 4, (uint64_t)u, pc);
    } else if (sz == 8) {
        double d = (double)v; uint64_t u; memcpy(&u, &d, 8);
        chimera_rt_store(vm, addr, 8, u, pc);
    } else {
        uint8_t b[10]; x87_pack_f80(v, b);
        uint64_t lo = 0; uint16_t hi = 0;
        memcpy(&lo, b, 8); memcpy(&hi, b + 8, 2);
        chimera_rt_store(vm, addr, 8, lo, pc);
        chimera_rt_store(vm, addr + 8, 2, (uint64_t)hi, pc);
    }
}

static long double x87_load_int(ChimeraVm *vm, uint64_t addr, uint32_t sz, uint64_t pc) {
    uint64_t raw = chimera_rt_load(vm, addr, sz, pc);
    if (sz == 2) return (long double)(int16_t)(uint16_t)raw;
    if (sz == 4) return (long double)(int32_t)(uint32_t)raw;
    return (long double)(int64_t)raw;
}

static void x87_store_int(ChimeraVm *vm, uint64_t addr, uint32_t sz, long double v, int trunc_mode, uint64_t pc) {
    uint16_t rc = (g_x87.fcw >> 10) & 3U;
    long double r;
    if (trunc_mode || rc == 3U) r = truncl(v);
    else if (rc == 1U) r = floorl(v);
    else if (rc == 2U) r = ceill(v);
    else r = rintl(v);
    int64_t iv = (int64_t)r;
    if (sz == 2) chimera_rt_store(vm, addr, 2, (uint64_t)(uint16_t)(int16_t)iv, pc);
    else if (sz == 4) chimera_rt_store(vm, addr, 4, (uint64_t)(uint32_t)(int32_t)iv, pc);
    else chimera_rt_store(vm, addr, 8, (uint64_t)iv, pc);
}

static uint64_t x87_compare_flags(long double a, long double b) {
    /* Returns packed (zf << 0) | (pf << 1) | (cf << 2) and updates FSW C3/C2/C0. */
    uint64_t zf = 0, pf = 0, cf = 0;
    if (isnan(a) || isnan(b)) { zf = 1; pf = 1; cf = 1; }
    else if (a == b)          { zf = 1; pf = 0; cf = 0; }
    else if (a < b)           { zf = 0; pf = 0; cf = 1; }
    g_x87.fsw = (uint16_t)((g_x87.fsw & ~0x4500U) | (cf << 8) | (pf << 10) | (zf << 14));
    return zf | (pf << 1) | (cf << 2);
}

uint64_t chimera_rt_x87(ChimeraVm *vm, int32_t op, uint64_t addr, int32_t msz, int32_t ridx, uint64_t pc) {
    x87_ensure_init();
    int i0 = x87_idx(0), ii = x87_idx(ridx);
    switch (op) {
        case 0: /* fninit */
            memset(&g_x87, 0, sizeof(g_x87)); g_x87.fcw = 0x037FU; g_x87.initialized = 1; return 0;
        case 1: /* fnclex */ g_x87.fsw &= 0x7F00U; return 0;
        case 2: /* fldcw */ g_x87.fcw = (uint16_t)chimera_rt_load(vm, addr, 2, pc); return 0;
        case 3: /* fnstcw */ chimera_rt_store(vm, addr, 2, (uint64_t)g_x87.fcw, pc); return 0;
        case 4: /* fnstsw_mem */ chimera_rt_store(vm, addr, 2, (uint64_t)g_x87.fsw, pc); return 0;
        case 5: /* fnstsw_ax */ return (uint64_t)g_x87.fsw;
        case 6: /* ffree */ return 0;
        case 10: /* fld_mem */ x87_push(x87_load_fp(vm, addr, (uint32_t)msz, pc)); return 0;
        case 11: /* fld_st */ x87_push(g_x87.st[ii]); return 0;
        case 12: /* fild */ x87_push(x87_load_int(vm, addr, (uint32_t)msz, pc)); return 0;
        case 13: /* fldz */ x87_push(0.0L); return 0;
        case 14: /* fld1 */ x87_push(1.0L); return 0;
        case 15: /* fldpi */ x87_push(3.14159265358979323846264338327950288L); return 0;
        case 16: /* fldl2e */ x87_push(1.44269504088896340735992468100189214L); return 0;
        case 17: /* fldl2t */ x87_push(3.32192809488736234787031942948939018L); return 0;
        case 18: /* fldlg2 */ x87_push(0.30102999566398119521373889472449303L); return 0;
        case 19: /* fldln2 */ x87_push(0.69314718055994530941723212145817657L); return 0;
        case 20: /* fst_mem */ x87_store_fp(vm, addr, (uint32_t)msz, g_x87.st[i0], pc); return 0;
        case 21: /* fstp_mem */ x87_store_fp(vm, addr, (uint32_t)msz, x87_pop(), pc); return 0;
        case 22: /* fst_st */ g_x87.st[ii] = g_x87.st[i0]; return 0;
        case 23: /* fstp_st */ g_x87.st[ii] = g_x87.st[i0]; (void)x87_pop(); return 0;
        case 24: /* fist */ x87_store_int(vm, addr, (uint32_t)msz, g_x87.st[i0], 0, pc); return 0;
        case 25: /* fistp */ x87_store_int(vm, addr, (uint32_t)msz, x87_pop(), 0, pc); return 0;
        case 26: /* fisttp */ x87_store_int(vm, addr, (uint32_t)msz, x87_pop(), 1, pc); return 0;
        case 30: g_x87.st[i0] = x87_round80(g_x87.st[i0] + x87_load_fp(vm, addr, (uint32_t)msz, pc)); return 0;
        case 31: g_x87.st[i0] = x87_round80(g_x87.st[i0] + g_x87.st[ii]); return 0;
        case 32: g_x87.st[ii] = x87_round80(g_x87.st[ii] + g_x87.st[i0]); return 0;
        case 33: g_x87.st[ii] = x87_round80(g_x87.st[ii] + g_x87.st[i0]); (void)x87_pop(); return 0;
        case 34: g_x87.st[i0] = x87_round80(g_x87.st[i0] + x87_load_int(vm, addr, (uint32_t)msz, pc)); return 0;
        case 35: g_x87.st[i0] = x87_round80(g_x87.st[i0] - x87_load_fp(vm, addr, (uint32_t)msz, pc)); return 0;
        case 36: g_x87.st[i0] = x87_round80(g_x87.st[i0] - g_x87.st[ii]); return 0;
        case 37: g_x87.st[ii] = x87_round80(g_x87.st[ii] - g_x87.st[i0]); return 0;
        case 38: g_x87.st[ii] = x87_round80(g_x87.st[ii] - g_x87.st[i0]); (void)x87_pop(); return 0;
        case 39: g_x87.st[i0] = x87_round80(g_x87.st[i0] - x87_load_int(vm, addr, (uint32_t)msz, pc)); return 0;
        case 40: g_x87.st[i0] = x87_round80(x87_load_fp(vm, addr, (uint32_t)msz, pc) - g_x87.st[i0]); return 0;
        case 41: g_x87.st[i0] = x87_round80(g_x87.st[ii] - g_x87.st[i0]); return 0;
        case 42: g_x87.st[ii] = x87_round80(g_x87.st[i0] - g_x87.st[ii]); return 0;
        case 43: g_x87.st[ii] = x87_round80(g_x87.st[i0] - g_x87.st[ii]); (void)x87_pop(); return 0;
        case 44: g_x87.st[i0] = x87_round80(x87_load_int(vm, addr, (uint32_t)msz, pc) - g_x87.st[i0]); return 0;
        case 45: g_x87.st[i0] = x87_round80(g_x87.st[i0] * x87_load_fp(vm, addr, (uint32_t)msz, pc)); return 0;
        case 46: g_x87.st[i0] = x87_round80(g_x87.st[i0] * g_x87.st[ii]); return 0;
        case 47: g_x87.st[ii] = x87_round80(g_x87.st[ii] * g_x87.st[i0]); return 0;
        case 48: g_x87.st[ii] = x87_round80(g_x87.st[ii] * g_x87.st[i0]); (void)x87_pop(); return 0;
        case 49: g_x87.st[i0] = x87_round80(g_x87.st[i0] * x87_load_int(vm, addr, (uint32_t)msz, pc)); return 0;
        case 50: g_x87.st[i0] = x87_round80(g_x87.st[i0] / x87_load_fp(vm, addr, (uint32_t)msz, pc)); return 0;
        case 51: g_x87.st[i0] = x87_round80(g_x87.st[i0] / g_x87.st[ii]); return 0;
        case 52: g_x87.st[ii] = x87_round80(g_x87.st[ii] / g_x87.st[i0]); return 0;
        case 53: g_x87.st[ii] = x87_round80(g_x87.st[ii] / g_x87.st[i0]); (void)x87_pop(); return 0;
        case 54: g_x87.st[i0] = x87_round80(g_x87.st[i0] / x87_load_int(vm, addr, (uint32_t)msz, pc)); return 0;
        case 55: g_x87.st[i0] = x87_round80(x87_load_fp(vm, addr, (uint32_t)msz, pc) / g_x87.st[i0]); return 0;
        case 56: g_x87.st[i0] = x87_round80(g_x87.st[ii] / g_x87.st[i0]); return 0;
        case 57: g_x87.st[ii] = x87_round80(g_x87.st[i0] / g_x87.st[ii]); return 0;
        case 58: g_x87.st[ii] = x87_round80(g_x87.st[i0] / g_x87.st[ii]); (void)x87_pop(); return 0;
        case 59: g_x87.st[i0] = x87_round80(x87_load_int(vm, addr, (uint32_t)msz, pc) / g_x87.st[i0]); return 0;
        case 60: g_x87.st[i0] = -g_x87.st[i0]; return 0;
        case 61: g_x87.st[i0] = fabsl(g_x87.st[i0]); return 0;
        case 62: g_x87.st[i0] = x87_round80(sqrtl(g_x87.st[i0])); return 0;
        case 63: g_x87.st[i0] = sinl(g_x87.st[i0]); return 0;
        case 64: g_x87.st[i0] = cosl(g_x87.st[i0]); return 0;
        case 65: { long double x = g_x87.st[i0]; g_x87.st[i0] = sinl(x); x87_push(cosl(x)); return 0; }
        case 66: g_x87.st[i0] = tanl(g_x87.st[i0]); x87_push(1.0L); return 0;
        case 67: { long double x = x87_pop(); g_x87.st[x87_idx(0)] = atan2l(g_x87.st[x87_idx(0)], x); return 0; }
        case 68: g_x87.st[i0] = rintl(g_x87.st[i0]); return 0;
        case 69: g_x87.st[i0] = ldexpl(g_x87.st[i0], (int)truncl(g_x87.st[x87_idx(1)])); return 0;
        case 70: g_x87.st[i0] = exp2l(g_x87.st[i0]) - 1.0L; return 0;
        case 71: { long double x = x87_pop(); g_x87.st[x87_idx(0)] *= log2l(x); return 0; }
        case 72: { long double tmp = g_x87.st[i0]; g_x87.st[i0] = g_x87.st[ii]; g_x87.st[ii] = tmp; return 0; }
        case 73: g_x87.st[i0] = x87_round80(fmodl(g_x87.st[i0], g_x87.st[x87_idx(1)])); g_x87.fsw &= (uint16_t)~0x0400U; return 0;
        case 74: g_x87.st[i0] = x87_round80(remainderl(g_x87.st[i0], g_x87.st[x87_idx(1)])); g_x87.fsw &= (uint16_t)~0x0400U; return 0;
        case 80: return x87_compare_flags(g_x87.st[i0], x87_load_fp(vm, addr, (uint32_t)msz, pc));
        case 81: { uint64_t f = x87_compare_flags(g_x87.st[i0], x87_load_fp(vm, addr, (uint32_t)msz, pc)); (void)x87_pop(); return f; }
        case 82: return x87_compare_flags(g_x87.st[i0], g_x87.st[ii]);
        case 83: { uint64_t f = x87_compare_flags(g_x87.st[i0], g_x87.st[ii]); (void)x87_pop(); return f; }
        case 84: { uint64_t f = x87_compare_flags(g_x87.st[i0], g_x87.st[x87_idx(1)]); (void)x87_pop(); (void)x87_pop(); return f; }
        case 85: return x87_compare_flags(g_x87.st[i0], g_x87.st[ii]);
        case 86: { uint64_t f = x87_compare_flags(g_x87.st[i0], g_x87.st[ii]); (void)x87_pop(); return f; }
        case 87: return x87_compare_flags(g_x87.st[i0], 0.0L);
        case 88: return 0;
        default: return 0;
    }
}

/* ===== AEGIS Milestone 7/8: Capability-Scoped Race-Safe Filesystem & Shared OFD Lifecycle ===== */
#define AEGIS_MAX_FDS  64
#define AEGIS_MAX_OFDS 64
typedef struct {
    int      host_fd;      /* > 0 when active, 0 when free */
    int      refcount;     /* guest FD-table references */
    uint32_t pins;         /* in-flight host I/O pins */
    uint64_t gen;          /* monotonic OFD generation */
    uint32_t status_flags; /* guest O_* status flags */
    uint8_t  can_read;
    uint8_t  can_write;
    uint8_t  in_rw;
} AegisOfd;
static uint64_t g_aegis_ofd_gen_seq = 1;
typedef struct {
    int     ofd_idx;       /* >= 0 when active, -1 when free */
    uint8_t cloexec;       /* per-FD FD_CLOEXEC */
} AegisFdEntry;
static AegisOfd     g_aegis_ofds[AEGIS_MAX_OFDS];
static AegisFdEntry g_aegis_fdtab[AEGIS_MAX_FDS];
static int          g_aegis_fdtab_inited = 0;
static int          g_aegis_vfs_inited = 0;
static int          g_aegis_rw_root_fd = -1;
static int          g_aegis_cwd_fd = -1;
static char         g_aegis_rw_root_path[PATH_MAX];
static char         g_aegis_cwd_rel[PATH_MAX];

static void aegis_fdtab_init_locked(void) {
    if (!g_aegis_fdtab_inited) {
        for (int i = 0; i < AEGIS_MAX_FDS; i++) {
            g_aegis_fdtab[i].ofd_idx = -1;
            g_aegis_fdtab[i].cloexec = 0;
        }
        g_aegis_fdtab_inited = 1;
    }
}

static void aegis_vfs_init_once(void) {
    if (__atomic_load_n(&g_aegis_vfs_inited, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&g_chimera_mem_lock);
    aegis_fdtab_init_locked();
    if (!g_aegis_vfs_inited) {
        const char *env = getenv("CHIMERA_SANDBOX_RW_ROOT");
        if (env && env[0] == '/') {
            if (realpath(env, g_aegis_rw_root_path) != NULL) {
                size_t len = strlen(g_aegis_rw_root_path);
                while (len > 1 && g_aegis_rw_root_path[len - 1] == '/') {
                    g_aegis_rw_root_path[--len] = '\0';
                }
                int rfd = open(g_aegis_rw_root_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
                if (rfd >= 0) {
                    g_aegis_rw_root_fd = rfd;
                    g_aegis_cwd_fd = fcntl(rfd, F_DUPFD_CLOEXEC, 3);
                    g_aegis_cwd_rel[0] = '\0';
                }
            }
        }
        __atomic_store_n(&g_aegis_vfs_inited, 1, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&g_chimera_mem_lock);
}

static int aegis_pin_ofd(uint64_t gfd, AegisOfd *out, int *oid_out, uint64_t *gen_out, uint8_t *cloexec_out) {
    if (gfd < 3 || gfd >= (uint64_t)(3 + AEGIS_MAX_FDS)) return 0;
    pthread_mutex_lock(&g_chimera_mem_lock);
    aegis_fdtab_init_locked();
    int oid = g_aegis_fdtab[gfd - 3].ofd_idx;
    if (oid >= 0 && oid < AEGIS_MAX_OFDS && g_aegis_ofds[oid].host_fd > 0) {
        g_aegis_ofds[oid].pins++;
        if (out) *out = g_aegis_ofds[oid];
        if (oid_out) *oid_out = oid;
        if (gen_out) *gen_out = g_aegis_ofds[oid].gen;
        if (cloexec_out) *cloexec_out = g_aegis_fdtab[gfd - 3].cloexec;
        pthread_mutex_unlock(&g_chimera_mem_lock);
        return 1;
    }
    pthread_mutex_unlock(&g_chimera_mem_lock);
    return 0;
}

static void aegis_unpin_ofd(int oid, uint64_t gen) {
    if (oid < 0 || oid >= AEGIS_MAX_OFDS) return;
    int h_to_close = -1;
    pthread_mutex_lock(&g_chimera_mem_lock);
    if (g_aegis_ofds[oid].gen == gen && g_aegis_ofds[oid].pins > 0) {
        g_aegis_ofds[oid].pins--;
        if (g_aegis_ofds[oid].refcount <= 0 && g_aegis_ofds[oid].pins == 0 && g_aegis_ofds[oid].host_fd > 0) {
            h_to_close = g_aegis_ofds[oid].host_fd;
            uint64_t keep_gen = g_aegis_ofds[oid].gen;
            memset(&g_aegis_ofds[oid], 0, sizeof(g_aegis_ofds[oid]));
            g_aegis_ofds[oid].gen = keep_gen;
        }
    }
    pthread_mutex_unlock(&g_chimera_mem_lock);
    if (h_to_close > 0) close(h_to_close);
}

static int aegis_get_ofd(uint64_t gfd, AegisOfd *out, uint8_t *cloexec_out) {
    if (gfd < 3 || gfd >= (uint64_t)(3 + AEGIS_MAX_FDS)) return 0;
    pthread_mutex_lock(&g_chimera_mem_lock);
    aegis_fdtab_init_locked();
    int oid = g_aegis_fdtab[gfd - 3].ofd_idx;
    if (oid >= 0 && oid < AEGIS_MAX_OFDS && g_aegis_ofds[oid].host_fd > 0) {
        if (out) *out = g_aegis_ofds[oid];
        if (cloexec_out) *cloexec_out = g_aegis_fdtab[gfd - 3].cloexec;
        pthread_mutex_unlock(&g_chimera_mem_lock);
        return 1;
    }
    pthread_mutex_unlock(&g_chimera_mem_lock);
    return 0;
}

static int chimera_host_fd(ChimeraVm *vm, uint64_t gfd) {
    (void)vm;
    if (gfd <= 2) return (int)gfd;
    AegisOfd ofd;
    if (aegis_get_ofd(gfd, &ofd, NULL)) return ofd.host_fd;
    return -1;
}

static int aegis_alloc_fd_cap(int hfd, uint8_t in_rw, uint8_t can_read, uint8_t can_write, uint32_t status_flags, uint8_t cloexec) {
    pthread_mutex_lock(&g_chimera_mem_lock);
    aegis_fdtab_init_locked();
    int oid = -1;
    for (int i = 0; i < AEGIS_MAX_OFDS; i++) {
        if (g_aegis_ofds[i].host_fd == 0 && g_aegis_ofds[i].pins == 0) { oid = i; break; }
    }
    int slot = -1;
    for (int i = 0; i < AEGIS_MAX_FDS; i++) {
        if (g_aegis_fdtab[i].ofd_idx < 0) { slot = i; break; }
    }
    if (oid < 0 || slot < 0) {
        pthread_mutex_unlock(&g_chimera_mem_lock);
        return -24;
    }
    g_aegis_ofds[oid].host_fd = hfd;
    g_aegis_ofds[oid].refcount = 1;
    g_aegis_ofds[oid].pins = 0;
    g_aegis_ofds[oid].gen = ++g_aegis_ofd_gen_seq;
    g_aegis_ofds[oid].status_flags = status_flags;
    g_aegis_ofds[oid].can_read = can_read;
    g_aegis_ofds[oid].can_write = can_write;
    g_aegis_ofds[oid].in_rw = in_rw;
    g_aegis_fdtab[slot].ofd_idx = oid;
    g_aegis_fdtab[slot].cloexec = cloexec ? 1 : 0;
    pthread_mutex_unlock(&g_chimera_mem_lock);
    return slot + 3;
}

static int aegis_close_fd(uint64_t gfd) {
    if (gfd <= 2) return 0;
    if (gfd >= 3 && gfd < (uint64_t)(3 + AEGIS_MAX_FDS)) {
        pthread_mutex_lock(&g_chimera_mem_lock);
        aegis_fdtab_init_locked();
        int oid = g_aegis_fdtab[gfd - 3].ofd_idx;
        if (oid >= 0 && oid < AEGIS_MAX_OFDS && g_aegis_ofds[oid].host_fd > 0) {
            g_aegis_fdtab[gfd - 3].ofd_idx = -1;
            g_aegis_fdtab[gfd - 3].cloexec = 0;
            g_aegis_ofds[oid].refcount--;
            int h_to_close = -1;
            if (g_aegis_ofds[oid].refcount <= 0 && g_aegis_ofds[oid].pins == 0) {
                h_to_close = g_aegis_ofds[oid].host_fd;
                uint64_t keep_gen = g_aegis_ofds[oid].gen;
                memset(&g_aegis_ofds[oid], 0, sizeof(g_aegis_ofds[oid]));
                g_aegis_ofds[oid].gen = keep_gen;
            }
            pthread_mutex_unlock(&g_chimera_mem_lock);
            if (h_to_close > 0) close(h_to_close);
            return 0;
        }
        pthread_mutex_unlock(&g_chimera_mem_lock);
    }
    return -9;
}

static int64_t aegis_dup_fd(uint64_t old_gfd, int64_t target_gfd, int min_gfd, uint8_t set_cloexec, int exact_target, int is_dup3) {
    if (old_gfd < 3 || old_gfd >= (uint64_t)(3 + AEGIS_MAX_FDS)) return -9;
    if (exact_target) {
        if (target_gfd < 3 || target_gfd >= (int64_t)(3 + AEGIS_MAX_FDS)) return -9;
    }
    int close_host_fd = -1;
    pthread_mutex_lock(&g_chimera_mem_lock);
    aegis_fdtab_init_locked();
    int oid = g_aegis_fdtab[old_gfd - 3].ofd_idx;
    if (oid < 0 || oid >= AEGIS_MAX_OFDS || g_aegis_ofds[oid].host_fd <= 0) {
        pthread_mutex_unlock(&g_chimera_mem_lock);
        return -9;
    }
    if (exact_target && (uint64_t)target_gfd == old_gfd) {
        pthread_mutex_unlock(&g_chimera_mem_lock);
        return is_dup3 ? -22 : target_gfd;
    }
    int dst_slot = -1;
    if (exact_target) {
        dst_slot = (int)(target_gfd - 3);
        int prev_oid = g_aegis_fdtab[dst_slot].ofd_idx;
        if (prev_oid >= 0 && prev_oid < AEGIS_MAX_OFDS && g_aegis_ofds[prev_oid].host_fd > 0) {
            g_aegis_ofds[prev_oid].refcount--;
            if (g_aegis_ofds[prev_oid].refcount <= 0 && g_aegis_ofds[prev_oid].pins == 0) {
                close_host_fd = g_aegis_ofds[prev_oid].host_fd;
                uint64_t keep_gen = g_aegis_ofds[prev_oid].gen;
                memset(&g_aegis_ofds[prev_oid], 0, sizeof(g_aegis_ofds[prev_oid]));
                g_aegis_ofds[prev_oid].gen = keep_gen;
            }
        }
    } else {
        int start = (min_gfd > 3) ? (min_gfd - 3) : 0;
        for (int i = start; i < AEGIS_MAX_FDS; i++) {
            if (g_aegis_fdtab[i].ofd_idx < 0) { dst_slot = i; break; }
        }
        if (dst_slot < 0) {
            pthread_mutex_unlock(&g_chimera_mem_lock);
            return -24;
        }
    }
    g_aegis_ofds[oid].refcount++;
    g_aegis_fdtab[dst_slot].ofd_idx = oid;
    g_aegis_fdtab[dst_slot].cloexec = set_cloexec ? 1 : 0;
    pthread_mutex_unlock(&g_chimera_mem_lock);
    if (close_host_fd > 0) close(close_host_fd);
    return (int64_t)(dst_slot + 3);
}

static int chimera_path_permitted(const char *path) {
    if (!path || !path[0]) return 0;
    if (strstr(path, "..") != NULL) return 0;
    if (strncmp(path, "/proc", 5) == 0 || strstr(path, "/proc/") != NULL) return 0;
    for (int i = 0; i < CHIMERA_PERMITTED_DIR_COUNT; i++) {
        const char *dir = chimera_permitted_dirs[i];
        size_t dlen = strlen(dir);
        if (dlen > 0 && strncmp(path, dir, dlen) == 0 && (path[dlen] == '/' || path[dlen] == '\0')) {
            return 1;
        }
    }
    return 0;
}

static int aegis_read_guest_path(ChimeraVm *vm, uint64_t path_addr, char *buf, size_t cap, uint64_t pc) {
    if (path_addr == 0) chimera_rt_fault(125, pc, "null guest path pointer");
    size_t n = 0;
    while (n + 1 < cap) {
        uint8_t *ch = chimera_map_checked(vm, path_addr + n, 1, 0, pc);
        buf[n] = (char)(*ch);
        if (buf[n] == '\0') return 0;
        n++;
    }
    buf[cap - 1] = '\0';
    return -36; /* ENAMETOOLONG */
}

static int aegis_path_has_magic_or_escape(const char *p) {
    if (strncmp(p, "/proc", 5) == 0 && (p[5] == '/' || p[5] == '\0')) return 1;
    if (strstr(p, "/proc/") != NULL) return 1;
    if (strncmp(p, "proc/self/fd", 12) == 0) return 1;
    return 0;
}

/* Race-safe component-by-component walk anchored strictly inside CHIMERA_SANDBOX_RW_ROOT.
 * Returns 0 on success: *out_parent_fd is an owned fd (caller must close if *out_owned != 0),
 * and out_leaf holds the final single component (or "." for the directory itself). */
/* M9 WS4: Kernel-enforced openat2 (RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS|RESOLVE_NO_SYMLINKS)
 * with fail-closed fallback to O_NOFOLLOW openat only on ENOSYS. */
typedef struct {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
} AegisOpenHow;

static int aegis_openat2_confined(int dirfd, const char *rel, int flags, mode_t mode) {
#if defined(__linux__)
    AegisOpenHow how;
    how.flags = (uint64_t)(unsigned int)(flags | O_CLOEXEC);
    how.mode = (flags & (O_CREAT | 020000000)) ? (uint64_t)(mode & 07777U) : 0ULL;
    how.resolve = 0x08ULL | 0x02ULL | 0x04ULL; /* RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS */
    long fd = syscall(437L /* SYS_openat2 */, dirfd, rel, &how, (size_t)sizeof(how));
    if (fd >= 0) return (int)fd;
    if (errno == ENOSYS) {
        return openat(dirfd, rel, flags | O_NOFOLLOW | O_CLOEXEC, mode);
    }
    return -1;
#else
    return openat(dirfd, rel, flags | O_NOFOLLOW | O_CLOEXEC, mode);
#endif
}

static int aegis_vfs_resolve_rw(
    int64_t guest_dirfd,
    const char *path,
    int *out_parent_fd,
    int *out_owned,
    char *out_leaf,
    size_t leaf_cap
) {
    aegis_vfs_init_once();
    if (g_aegis_rw_root_fd < 0) return -13; /* EACCES: default read-only sandbox */
    if (!path || !path[0]) return -2; /* ENOENT */
    if (aegis_path_has_magic_or_escape(path)) return -13; /* EACCES */

    int anchor_fd = -1;
    const char *rel = path;
    if (path[0] == '/') {
        size_t rlen = strlen(g_aegis_rw_root_path);
        if (strncmp(path, g_aegis_rw_root_path, rlen) != 0 ||
            (path[rlen] != '/' && path[rlen] != '\0')) {
            return -13; /* EACCES: absolute path outside scratch root */
        }
        anchor_fd = g_aegis_rw_root_fd;
        rel = path + rlen;
        while (*rel == '/') rel++;
    } else if ((int32_t)guest_dirfd == -100) {
        anchor_fd = (g_aegis_cwd_fd >= 0) ? g_aegis_cwd_fd : g_aegis_rw_root_fd;
    } else {
        if (guest_dirfd < 3 || guest_dirfd >= (int64_t)(3 + AEGIS_MAX_FDS)) return -13;
        AegisOfd dir_ofd;
        if (!aegis_get_ofd((uint64_t)guest_dirfd, &dir_ofd, NULL) || dir_ofd.host_fd < 0) return -9; /* EBADF */
        if (!dir_ofd.in_rw) return -13; /* EACCES: dirfd escape */
        anchor_fd = dir_ofd.host_fd;
    }

    int cur_fd = anchor_fd;
    int cur_owned = 0;
    const char *p = rel;
    out_leaf[0] = '.';
    out_leaf[1] = '\0';

    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *seg_start = p;
        while (*p && *p != '/') p++;
        size_t seg_len = (size_t)(p - seg_start);
        if (seg_len == 0 || (seg_len == 1 && seg_start[0] == '.')) continue;
        if (seg_len == 2 && seg_start[0] == '.' && seg_start[1] == '.') {
            if (cur_owned) close(cur_fd);
            return -13; /* EACCES: traversal rejected */
        }
        if (seg_len >= leaf_cap) {
            if (cur_owned) close(cur_fd);
            return -36; /* ENAMETOOLONG */
        }
        const char *rest = p;
        while (*rest == '/') rest++;
        if (*rest == '\0') {
            memcpy(out_leaf, seg_start, seg_len);
            out_leaf[seg_len] = '\0';
            break;
        }
        char comp[256];
        if (seg_len >= sizeof(comp)) {
            if (cur_owned) close(cur_fd);
            return -36;
        }
        memcpy(comp, seg_start, seg_len);
        comp[seg_len] = '\0';
        int next_fd = aegis_openat2_confined(cur_fd, comp, O_RDONLY | O_DIRECTORY, 0);
        if (next_fd < 0) {
            int e = errno;
            if (cur_owned) close(cur_fd);
            if (e == ELOOP || e == EXDEV) return -13; /* EACCES: symlink/escape rejected */
            return -e;
        }
        if (cur_owned) close(cur_fd);
        cur_fd = next_fd;
        cur_owned = 1;
    }

    *out_parent_fd = cur_fd;
    *out_owned = cur_owned;
    return 0;
}

static int aegis_x86_open_flags_to_host(uint64_t xflags) {
    int hf = 0;
    uint64_t acc = xflags & 3ULL;
    if (acc == 0) hf |= O_RDONLY;
    else if (acc == 1) hf |= O_WRONLY;
    else hf |= O_RDWR;
    if (xflags & 0100ULL) hf |= O_CREAT;
    if (xflags & 0200ULL) hf |= O_EXCL;
    if (xflags & 01000ULL) hf |= O_TRUNC;
    if (xflags & 02000ULL) hf |= O_APPEND;
    if (xflags & 04000ULL) hf |= O_NONBLOCK;
    if (xflags & 0200000ULL) hf |= O_DIRECTORY;
    hf |= O_NOFOLLOW | O_CLOEXEC;
    return hf;
}

static void aegis_write_x86_stat(ChimeraVm *vm, uint64_t addr, const struct stat *st, uint64_t pc) {
    uint8_t *out = chimera_map_checked(vm, addr, 144, 1, pc);
    memset(out, 0, 144);
    uint64_t dev = (uint64_t)st->st_dev;
    uint64_t ino = (uint64_t)st->st_ino;
    uint64_t nlink = (uint64_t)st->st_nlink;
    uint32_t mode = (uint32_t)st->st_mode;
    uint32_t uid = (uint32_t)st->st_uid;
    uint32_t gid = (uint32_t)st->st_gid;
    uint64_t rdev = (uint64_t)st->st_rdev;
    int64_t  size = (int64_t)st->st_size;
    int64_t  blksize = (int64_t)st->st_blksize;
    int64_t  blocks = (int64_t)st->st_blocks;
    int64_t  at_s = (int64_t)st->st_atim.tv_sec, at_n = (int64_t)st->st_atim.tv_nsec;
    int64_t  mt_s = (int64_t)st->st_mtim.tv_sec, mt_n = (int64_t)st->st_mtim.tv_nsec;
    int64_t  ct_s = (int64_t)st->st_ctim.tv_sec, ct_n = (int64_t)st->st_ctim.tv_nsec;
    memcpy(out + 0,   &dev, 8);
    memcpy(out + 8,   &ino, 8);
    memcpy(out + 16,  &nlink, 8);
    memcpy(out + 24,  &mode, 4);
    memcpy(out + 28,  &uid, 4);
    memcpy(out + 32,  &gid, 4);
    memcpy(out + 40,  &rdev, 8);
    memcpy(out + 48,  &size, 8);
    memcpy(out + 56,  &blksize, 8);
    memcpy(out + 64,  &blocks, 8);
    memcpy(out + 72,  &at_s, 8);
    memcpy(out + 80,  &at_n, 8);
    memcpy(out + 88,  &mt_s, 8);
    memcpy(out + 96,  &mt_n, 8);
    memcpy(out + 104, &ct_s, 8);
    memcpy(out + 112, &ct_n, 8);
}

static int64_t aegis_do_openat(ChimeraVm *vm, int64_t dirfd, uint64_t path_addr, uint64_t flags, uint64_t mode, uint64_t pc) {
    char buf[1024];
    int rr = aegis_read_guest_path(vm, path_addr, buf, sizeof(buf), pc);
    if (rr < 0) return rr;
    if (aegis_path_has_magic_or_escape(buf)) return -13;
    aegis_vfs_init_once();

    /* First try capability-scoped RW root if configured */
    if (g_aegis_rw_root_fd >= 0) {
        int pfd = -1, owned = 0;
        char leaf[256];
        int res = aegis_vfs_resolve_rw(dirfd, buf, &pfd, &owned, leaf, sizeof(leaf));
        if (res == 0) {
            int hf = aegis_x86_open_flags_to_host(flags);
            int hfd = openat(pfd, leaf, hf, (mode_t)(mode & 07777ULL));
            int e = errno;
            if (owned) close(pfd);
            if (hfd < 0) return (e == ELOOP) ? -13 : -(int64_t)e;
            uint64_t acc = flags & 3ULL;
            uint8_t can_r = (acc == 0 || acc == 2) ? 1 : 0;
            uint8_t can_w = (acc == 1 || acc == 2) ? 1 : 0;
            uint8_t clx = (flags & 02000000ULL) ? 1 : 0;
            int gfd = aegis_alloc_fd_cap(hfd, 1, can_r, can_w, (uint32_t)(flags & 0x3fffULL), clx);
            if (gfd < 0) { close(hfd); return gfd; }
            return (int64_t)gfd;
        }
        /* If write/create requested, never fall through to RO permitted dirs */
        if ((flags & 3ULL) != 0 || (flags & (0100ULL | 01000ULL))) return res;
        /* If path was explicitly rejected for escape/traversal or non-AT_FDCWD, return error */
        if ((int32_t)dirfd != -100 || strstr(buf, "..") != NULL) return res;
    }

    /* Default read-only sandbox fallback (unchanged) */
    if ((flags & 3ULL) != 0 || (flags & (0100ULL | 01000ULL))) return -13;
    if ((int32_t)dirfd != -100) return -13;
    if (!chimera_path_permitted(buf)) return -13;
    int hfd = open(buf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (hfd < 0) return (errno == ELOOP) ? -13 : -(int64_t)errno;
    uint8_t clx = (flags & 02000000ULL) ? 1 : 0;
    int gfd = aegis_alloc_fd_cap(hfd, 0, 1, 0, 0, clx);
    if (gfd < 0) { close(hfd); return gfd; }
    return (int64_t)gfd;
}

static int64_t chimera_do_open(ChimeraVm *vm, uint64_t path_addr, uint64_t flags, uint64_t pc) {
    return aegis_do_openat(vm, -100, path_addr, flags, 0644, pc);
}

static int64_t aegis_do_fstatat(ChimeraVm *vm, int64_t dirfd, uint64_t path_addr, uint64_t stat_addr, uint64_t flags, uint64_t pc) {
    char buf[1024];
    int rr = aegis_read_guest_path(vm, path_addr, buf, sizeof(buf), pc);
    if (rr < 0) return rr;
    if ((flags & 0x1000ULL) != 0 && buf[0] == '\0') {
        int hfd = chimera_host_fd(vm, (uint64_t)dirfd);
        if (hfd < 0) return -9;
        struct stat st;
        if (fstat(hfd, &st) < 0) return -(int64_t)errno;
        aegis_write_x86_stat(vm, stat_addr, &st, pc);
        return 0;
    }
    if (aegis_path_has_magic_or_escape(buf)) return -13;
    int pfd = -1, owned = 0;
    char leaf[256];
    int res = aegis_vfs_resolve_rw(dirfd, buf, &pfd, &owned, leaf, sizeof(leaf));
    if (res < 0) return res;
    struct stat st;
    /* Always inspect with AT_SYMLINK_NOFOLLOW first so symlinks cannot escape root */
    int rc = fstatat(pfd, leaf, &st, AT_SYMLINK_NOFOLLOW);
    int e = errno;
    if (rc == 0 && (flags & 0x100ULL) == 0 && S_ISLNK(st.st_mode)) {
        /* stat (follow symlink) is rejected fail-closed if leaf is a symlink */
        if (owned) close(pfd);
        return -13;
    }
    if (owned) close(pfd);
    if (rc < 0) return -(int64_t)e;
    aegis_write_x86_stat(vm, stat_addr, &st, pc);
    return 0;
}

static int64_t aegis_do_mkdirat(ChimeraVm *vm, int64_t dirfd, uint64_t path_addr, uint64_t mode, uint64_t pc) {
    char buf[1024];
    int rr = aegis_read_guest_path(vm, path_addr, buf, sizeof(buf), pc);
    if (rr < 0) return rr;
    int pfd = -1, owned = 0;
    char leaf[256];
    int res = aegis_vfs_resolve_rw(dirfd, buf, &pfd, &owned, leaf, sizeof(leaf));
    if (res < 0) return res;
    if (strcmp(leaf, ".") == 0) { if (owned) close(pfd); return -17; /* EEXIST */ }
    int rc = mkdirat(pfd, leaf, (mode_t)(mode & 07777ULL));
    int e = errno;
    if (owned) close(pfd);
    return (rc < 0) ? -(int64_t)e : 0;
}

static int64_t aegis_do_unlinkat(ChimeraVm *vm, int64_t dirfd, uint64_t path_addr, uint64_t flags, uint64_t pc) {
    char buf[1024];
    int rr = aegis_read_guest_path(vm, path_addr, buf, sizeof(buf), pc);
    if (rr < 0) return rr;
    int pfd = -1, owned = 0;
    char leaf[256];
    int res = aegis_vfs_resolve_rw(dirfd, buf, &pfd, &owned, leaf, sizeof(leaf));
    if (res < 0) return res;
    if (strcmp(leaf, ".") == 0) { if (owned) close(pfd); return -13; }
    int hflags = (flags & 0x200ULL) ? AT_REMOVEDIR : 0;
    int rc = unlinkat(pfd, leaf, hflags);
    int e = errno;
    if (owned) close(pfd);
    return (rc < 0) ? -(int64_t)e : 0;
}

static int64_t aegis_do_renameat(ChimeraVm *vm, int64_t odirfd, uint64_t opath, int64_t ndirfd, uint64_t npath, uint64_t pc) {
    char obuf[1024], nbuf[1024];
    int rr = aegis_read_guest_path(vm, opath, obuf, sizeof(obuf), pc);
    if (rr < 0) return rr;
    rr = aegis_read_guest_path(vm, npath, nbuf, sizeof(nbuf), pc);
    if (rr < 0) return rr;
    int opfd = -1, oown = 0, npfd = -1, nown = 0;
    char oleaf[256], nleaf[256];
    int res = aegis_vfs_resolve_rw(odirfd, obuf, &opfd, &oown, oleaf, sizeof(oleaf));
    if (res < 0) return res;
    res = aegis_vfs_resolve_rw(ndirfd, nbuf, &npfd, &nown, nleaf, sizeof(nleaf));
    if (res < 0) { if (oown) close(opfd); return res; }
    if (strcmp(oleaf, ".") == 0 || strcmp(nleaf, ".") == 0) {
        if (oown) close(opfd);
        if (nown) close(npfd);
        return -13;
    }
    int rc = renameat(opfd, oleaf, npfd, nleaf);
    int e = errno;
    if (oown) close(opfd);
    if (nown) close(npfd);
    return (rc < 0) ? -(int64_t)e : 0;
}

static int64_t aegis_do_chdir(ChimeraVm *vm, uint64_t path_addr, uint64_t pc) {
    char buf[1024];
    int rr = aegis_read_guest_path(vm, path_addr, buf, sizeof(buf), pc);
    if (rr < 0) return rr;
    int pfd = -1, owned = 0;
    char leaf[256];
    int res = aegis_vfs_resolve_rw(-100, buf, &pfd, &owned, leaf, sizeof(leaf));
    if (res < 0) return res;
    int nfd = openat(pfd, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int e = errno;
    if (owned) close(pfd);
    if (nfd < 0) return (e == ELOOP) ? -13 : -(int64_t)e;
    pthread_mutex_lock(&g_chimera_mem_lock);
    if (g_aegis_cwd_fd >= 0) close(g_aegis_cwd_fd);
    g_aegis_cwd_fd = nfd;
    pthread_mutex_unlock(&g_chimera_mem_lock);
    return 0;
}

static int64_t aegis_mprotect_range(ChimeraVm *vm, uint64_t addr, uint64_t len, uint64_t prot) {
    if ((addr & 4095ULL) != 0) return -22;
    if (len == 0) return 0;
    if (!chimera_is_range_mapped(vm, addr, len)) return -12;
    uint64_t rounded = (len + 4095ULL) & ~4095ULL;
    if (addr >= CHIMERA_ARENA_BASE && (addr - CHIMERA_ARENA_BASE) + rounded <= CHIMERA_ARENA_SIZE) {
        pthread_mutex_lock(&g_chimera_mem_lock);
        uint64_t p0 = (addr - CHIMERA_ARENA_BASE) >> 12;
        uint64_t p1 = p0 + (rounded >> 12);
        uint8_t pbits = (uint8_t)(prot & 7ULL);
        for (uint64_t p = p0; p < p1 && p < AEGIS_ARENA_PAGES; p++) {
            __atomic_store_n(&g_aegis_arena_prot[p], pbits, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&g_chimera_mem_lock);
    } else if (addr >= CHIMERA_ARENA32_BASE && (addr - CHIMERA_ARENA32_BASE) + rounded <= CHIMERA_ARENA32_SIZE) {
        pthread_mutex_lock(&g_chimera_mem_lock);
        uint64_t p0 = (addr - CHIMERA_ARENA32_BASE) >> 12;
        uint64_t p1 = p0 + (rounded >> 12);
        uint8_t pbits = (uint8_t)(prot & 7ULL);
        for (uint64_t p = p0; p < p1 && p < AEGIS_ARENA32_PAGES; p++) {
            __atomic_store_n(&g_aegis_arena32_prot[p], pbits, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&g_chimera_mem_lock);
    }
    return 0;
}

static int64_t aegis_munmap_range(ChimeraVm *vm, uint64_t addr, uint64_t len) {
    if ((addr & 4095ULL) != 0 || len == 0) return -22;
    if (!chimera_is_range_mapped(vm, addr, len)) return -12;
    uint64_t rounded = (len + 4095ULL) & ~4095ULL;
    if (addr >= CHIMERA_ARENA_BASE && (addr - CHIMERA_ARENA_BASE) + rounded <= CHIMERA_ARENA_SIZE) {
        pthread_mutex_lock(&g_chimera_mem_lock);
        uint64_t p0 = (addr - CHIMERA_ARENA_BASE) >> 12;
        uint64_t p1 = p0 + (rounded >> 12);
        for (uint64_t p = p0; p < p1 && p < AEGIS_ARENA_PAGES; p++) {
            __atomic_store_n(&g_aegis_arena_prot[p], 0xFFU, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&g_chimera_mem_lock);
    } else if (addr >= CHIMERA_ARENA32_BASE && (addr - CHIMERA_ARENA32_BASE) + rounded <= CHIMERA_ARENA32_SIZE) {
        pthread_mutex_lock(&g_chimera_mem_lock);
        uint64_t p0 = (addr - CHIMERA_ARENA32_BASE) >> 12;
        uint64_t p1 = p0 + (rounded >> 12);
        for (uint64_t p = p0; p < p1 && p < AEGIS_ARENA32_PAGES; p++) {
            __atomic_store_n(&g_aegis_arena32_prot[p], 0xFFU, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&g_chimera_mem_lock);
    }
    return 0;
}

static int64_t aegis_futex_wait_ex(ChimeraVm *vm, uint64_t addr, uint32_t expected, uint64_t timeout_va, uint64_t pc, int is_32bit) {
    aegis_futex_ensure_init();
    uint8_t *p = chimera_map_checked(vm, addr, 4, 0, pc);
    uint32_t b = aegis_futex_bucket(addr);
    struct timespec abs_ts;
    int has_timeout = 0;
    if (timeout_va != 0) {
        int64_t sec = is_32bit
            ? (int64_t)(int32_t)chimera_rt_load(vm, timeout_va, 4, pc)
            : (int64_t)chimera_rt_load(vm, timeout_va, 8, pc);
        int64_t nsec = is_32bit
            ? (int64_t)(int32_t)chimera_rt_load(vm, timeout_va + 4, 4, pc)
            : (int64_t)chimera_rt_load(vm, timeout_va + 8, 8, pc);
        if (sec < 0 || nsec < 0 || nsec >= 1000000000LL) return -22;
        clock_gettime(CLOCK_REALTIME, &abs_ts);
        abs_ts.tv_sec += (time_t)sec;
        abs_ts.tv_nsec += (long)nsec;
        if (abs_ts.tv_nsec >= 1000000000L) { abs_ts.tv_sec += 1; abs_ts.tv_nsec -= 1000000000L; }
        has_timeout = 1;
    }
    pthread_mutex_lock(&g_aegis_futex_lock);
    uint32_t cur = __atomic_load_n((const uint32_t *)p, __ATOMIC_SEQ_CST);
    if (cur != expected) {
        pthread_mutex_unlock(&g_aegis_futex_lock);
        return -11; /* -EAGAIN */
    }
    int rc = 0;
    if (has_timeout) {
        rc = pthread_cond_timedwait(&g_aegis_futex_conds[b], &g_aegis_futex_lock, &abs_ts);
    } else {
        rc = pthread_cond_wait(&g_aegis_futex_conds[b], &g_aegis_futex_lock);
    }
    pthread_mutex_unlock(&g_aegis_futex_lock);
    return (rc == ETIMEDOUT) ? -110 : 0;
}

static int64_t aegis_futex_wait(ChimeraVm *vm, uint64_t addr, uint32_t expected, uint64_t timeout_va, uint64_t pc) {
    return aegis_futex_wait_ex(vm, addr, expected, timeout_va, pc, 0);
}

typedef struct {
    ChimeraVm *vm;
    uint64_t   start_pc;
} AegisThreadArg;

static void *aegis_thread_trampoline(void *raw) {
    AegisThreadArg *arg = (AegisThreadArg *)raw;
    ChimeraVm *child = arg->vm;
    uint64_t start_pc = arg->start_pc;
    free(arg);
    chimera_guest_enter(child, start_pc);
    if (child->clear_child_tid != 0) {
        uint8_t *p = chimera_map_checked(child, child->clear_child_tid, 4, 1, start_pc);
        __atomic_store_n((uint32_t *)p, 0U, __ATOMIC_SEQ_CST);
        aegis_futex_wake(child->clear_child_tid, 1);
    }
    free(child);
    return NULL;
}

static int64_t aegis_clone_thread_ex(
    ChimeraVm *parent,
    uint64_t flags,
    uint64_t child_stack,
    uint64_t ptid,
    uint64_t ctid,
    uint64_t tls,
    uint64_t pc,
    uint64_t next_pc,
    int is_i386
) {
    /* Require CLONE_VM (0x100) | CLONE_THREAD (0x10000) and non-null child_stack. */
    if ((flags & 0x00010100ULL) != 0x00010100ULL || child_stack == 0) return -38;
    ChimeraVm *child = (ChimeraVm *)calloc(1, sizeof(ChimeraVm));
    AegisThreadArg *arg = (AegisThreadArg *)malloc(sizeof(AegisThreadArg));
    if (!child || !arg) { free(child); free(arg); return -12; }
    memcpy(child, parent, sizeof(ChimeraVm));
    uint32_t new_tid = __atomic_add_fetch(&g_aegis_next_tid, 1U, __ATOMIC_SEQ_CST);
    child->tid = new_tid;
    child->shadow_len = 0;
    child->exit_requested = 0;
    child->regs[CHIMERA_REG_RSP][0] = is_i386 ? (child_stack & 0xffffffffULL) : child_stack;
    child->regs[CHIMERA_REG_RSP][1] = ~0ULL;
    child->regs[CHIMERA_REG_RAX][0] = 0ULL;
    child->regs[CHIMERA_REG_RAX][1] = ~0ULL;
    if (flags & 0x00080000ULL) { /* CLONE_SETTLS */
        if (is_i386) {
            child->gs_base = tls & 0xffffffffULL;
        } else {
            child->fs_base = tls;
        }
    }
    child->clear_child_tid = (flags & 0x00200000ULL) ? ctid : 0ULL; /* CLONE_CHILD_CLEARTID */
    if ((flags & 0x00100000ULL) && ptid != 0) { /* CLONE_PARENT_SETTID */
        chimera_rt_store(parent, ptid, 4, (uint64_t)new_tid, pc);
    }
    if ((flags & 0x01000000ULL) && ctid != 0) { /* CLONE_CHILD_SETTID */
        chimera_rt_store(parent, ctid, 4, (uint64_t)new_tid, pc);
    }
    arg->vm = child;
    arg->start_pc = next_pc;
    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    int rc = pthread_create(&th, &attr, aegis_thread_trampoline, arg);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        free(child);
        free(arg);
        return -(int64_t)rc;
    }
    return (int64_t)new_tid;
}

static int64_t aegis_clone_thread(
    ChimeraVm *parent, uint64_t flags, uint64_t child_stack,
    uint64_t ptid, uint64_t ctid, uint64_t tls, uint64_t pc, uint64_t next_pc
) {
    return aegis_clone_thread_ex(parent, flags, child_stack, ptid, ctid, tls, pc, next_pc, 0);
}

/* Opt-in reusable guest-PC differential state/memory checkpointing (M7 PROMETHEUS).
 * Enabled ONLY when CHIMERA_CHECKPOINT_PCS=0x...,0x... or CHIMERA_CHECKPOINT_SYSCALLS=1 is set. */
static int      g_ckpt_inited = 0;
static int      g_ckpt_all_sys = 0;
static uint64_t g_ckpt_pcs[32];
static int      g_ckpt_pc_count = 0;

static void chimera_ckpt_init_once(void) {
    if (__atomic_load_n(&g_ckpt_inited, __ATOMIC_ACQUIRE)) return;
    const char *all = getenv("CHIMERA_CHECKPOINT_SYSCALLS");
    if (all && all[0] == '1') g_ckpt_all_sys = 1;
    const char *pcs = getenv("CHIMERA_CHECKPOINT_PCS");
    if (pcs && pcs[0]) {
        const char *p = pcs;
        while (*p && g_ckpt_pc_count < 32) {
            while (*p == ' ' || *p == ',') p++;
            if (!*p) break;
            char *end = NULL;
            uint64_t v = strtoull(p, &end, 0);
            if (end == p) break;
            g_ckpt_pcs[g_ckpt_pc_count++] = v;
            p = end;
        }
    }
    __atomic_store_n(&g_ckpt_inited, 1, __ATOMIC_RELEASE);
}

static int g_ckpt_all_pcs = 0;
static uint64_t g_ckpt_mem_va = 0;
static uint64_t g_ckpt_mem_len = 0;
static uint64_t g_ckpt_entry_rsp = 0;
static int g_ckpt_has_entry_rsp = 0;
static uint64_t g_ckpt_seq = 0;
static FILE *g_ckpt_fp = NULL;
static int g_ckpt_ext_inited = 0;

static void chimera_ckpt_ext_init(void) {
    if (__atomic_load_n(&g_ckpt_ext_inited, __ATOMIC_ACQUIRE)) return;
    chimera_ckpt_init_once();
    const char *pcs = getenv("CHIMERA_CHECKPOINT_PCS");
    if (pcs && (strcmp(pcs, "all") == 0 || strcmp(pcs, "*") == 0)) {
        g_ckpt_all_pcs = 1;
    }
    const char *mem = getenv("CHIMERA_CHECKPOINT_MEM");
    if (mem && mem[0]) {
        char *colon = strchr(mem, ':');
        if (colon) {
            g_ckpt_mem_va = strtoull(mem, NULL, 0);
            g_ckpt_mem_len = strtoull(colon + 1, NULL, 0);
        }
    }
    const char *logp = getenv("CHIMERA_CHECKPOINT_LOG");
    if (logp && logp[0]) {
        g_ckpt_fp = fopen(logp, "w");
    }
    __atomic_store_n(&g_ckpt_ext_inited, 1, __ATOMIC_RELEASE);
}

void chimera_rt_checkpoint_bb(ChimeraVm *vm, uint64_t pc) {
    chimera_ckpt_ext_init();
    if (!g_ckpt_all_pcs && g_ckpt_pc_count == 0) return;
    int hit = g_ckpt_all_pcs;
    for (int i = 0; !hit && i < g_ckpt_pc_count; i++) {
        if (g_ckpt_pcs[i] == pc) hit = 1;
    }
    if (!hit) return;
    uint64_t rsp = (CHIMERA_TV_RSP >= 0) ? vm->regs[CHIMERA_TV_RSP][0] : 0ULL;
    if (!g_ckpt_has_entry_rsp) {
        g_ckpt_entry_rsp = rsp;
        g_ckpt_has_entry_rsp = 1;
    }
    int64_t rsp_off = (int64_t)(rsp - g_ckpt_entry_rsp);
    /* Map Chimera flags [CF, ZF, SF, OF, PF, AF] to real x86 RFLAGS bit positions */
    static const uint32_t k_rflag_bits[6] = { 0x001U, 0x040U, 0x080U, 0x800U, 0x004U, 0x010U };
    uint32_t rflags = 0U, flag_def = 0U;
    for (int i = 0; i < 6; i++) {
        if (vm->flags[i][1]) {
            flag_def |= k_rflag_bits[i];
            if (vm->flags[i][0]) rflags |= k_rflag_bits[i];
        }
    }
    uint64_t mem_fnv = 14695981039346656037ULL;
    if (g_ckpt_mem_va && g_ckpt_mem_len > 0 && g_ckpt_mem_len <= 65536ULL) {
        uint8_t *mp = chimera_rt_host_ptr(vm, g_ckpt_mem_va, g_ckpt_mem_len, 0, pc);
        if (mp) {
            for (uint64_t i = 0; i < g_ckpt_mem_len; i++) {
                mem_fnv ^= (uint64_t)mp[i];
                mem_fnv *= 1099511628211ULL;
            }
        }
    }
    static const char *k_rnames[15] = {
        "rax","rbx","rcx","rdx","rsi","rdi","rbp",
        "r8","r9","r10","r11","r12","r13","r14","r15"
    };
    static const int k_ridxs[15] = {
        CHIMERA_TV_RAX, CHIMERA_TV_RBX, CHIMERA_TV_RCX, CHIMERA_TV_RDX,
        CHIMERA_TV_RSI, CHIMERA_TV_RDI, CHIMERA_TV_RBP,
        CHIMERA_TV_R8, CHIMERA_TV_R9, CHIMERA_TV_R10, CHIMERA_TV_R11,
        CHIMERA_TV_R12, CHIMERA_TV_R13, CHIMERA_TV_R14, CHIMERA_TV_R15
    };
    FILE *out = g_ckpt_fp ? g_ckpt_fp : stderr;
    uint64_t seq = g_ckpt_seq++;
    fprintf(out, "{\"seq\":%llu,\"pc\":\"0x%llx\",\"rsp_off\":%lld,\"rflags\":%u,\"flag_def\":%u,\"mem_fnv\":\"0x%016llx\",\"regs\":{",
            (unsigned long long)seq, (unsigned long long)pc, (long long)rsp_off,
            rflags, flag_def, (unsigned long long)mem_fnv);
    for (int i = 0; i < 15; i++) {
        uint64_t v = (k_ridxs[i] >= 0) ? (vm->regs[k_ridxs[i]][0] & vm->regs[k_ridxs[i]][1]) : 0ULL;
        fprintf(out, "%s\"%s\":\"0x%016llx\"", i ? "," : "", k_rnames[i], (unsigned long long)v);
    }
    fprintf(out, "},\"reg_def\":{");
    for (int i = 0; i < 15; i++) {
        uint64_t d = (k_ridxs[i] >= 0) ? vm->regs[k_ridxs[i]][1] : 0ULL;
        fprintf(out, "%s\"%s\":\"0x%016llx\"", i ? "," : "", k_rnames[i], (unsigned long long)d);
    }
    fprintf(out, "}}\n");
    fflush(out);
}

void chimera_rt_checkpoint_check(ChimeraVm *vm, uint64_t pc, uint64_t tag) {
    chimera_ckpt_init_once();
    if (!g_ckpt_all_sys && g_ckpt_pc_count == 0) return;
    int hit = g_ckpt_all_sys;
    for (int i = 0; !hit && i < g_ckpt_pc_count; i++) {
        if (g_ckpt_pcs[i] == pc) hit = 1;
    }
    if (!hit) return;
    uint32_t fbits = 0;
    for (int i = 0; i < 6; i++) {
        if (vm->flags[i][0]) fbits |= (1U << i);
    }
    uint64_t rsp = vm->regs[CHIMERA_REG_RSP][0];
    uint64_t stk_fnv = 14695981039346656037ULL;
    uint8_t *sp_host = chimera_rt_host_ptr(vm, rsp, 64, 0, pc);
    if (sp_host) {
        for (int i = 0; i < 64; i++) {
            stk_fnv ^= (uint64_t)sp_host[i];
            stk_fnv *= 1099511628211ULL;
        }
    }
    fprintf(stderr,
        "[CHIMERA_CKPT] pc=0x%llx tag=%llu rax=0x%llx rdi=0x%llx rsi=0x%llx rdx=0x%llx rsp=0x%llx flags=0x%02x stk_fnv=0x%016llx\n",
        (unsigned long long)pc, (unsigned long long)tag,
        (unsigned long long)vm->regs[CHIMERA_REG_RAX][0],
        (unsigned long long)vm->regs[CHIMERA_REG_RDI][0],
        (unsigned long long)vm->regs[CHIMERA_REG_RSI][0],
        (unsigned long long)vm->regs[CHIMERA_REG_RDX][0],
        (unsigned long long)rsp, fbits, (unsigned long long)stk_fnv);
}

int64_t chimera_rt_vfs_access(ChimeraVm *vm, int64_t dirfd, uint64_t path_va, int mode, uint64_t pc) {
    char abuf[1024];
    int rr = aegis_read_guest_path(vm, path_va, abuf, sizeof(abuf), pc);
    if (rr < 0) return rr;
    if (aegis_path_has_magic_or_escape(abuf)) return -13;
    aegis_vfs_init_once();
    if (g_aegis_rw_root_fd >= 0) {
        int pfd = -1, owned = 0;
        char leaf[256];
        int res = aegis_vfs_resolve_rw(dirfd, abuf, &pfd, &owned, leaf, sizeof(leaf));
        if (res < 0) return res;
        int rc = faccessat(pfd, leaf, mode & 7, AT_SYMLINK_NOFOLLOW);
        int e = errno;
        if (owned) close(pfd);
        return (rc < 0) ? -(int64_t)e : 0;
    }
    /* Read-only sandbox mode: W_OK denied, only permitted RO dirs allowed */
    if ((mode & 2) != 0) return -13;
    if ((int32_t)dirfd != -100) return -13;
    if (!chimera_path_permitted(abuf)) return -13;
    int rc = faccessat(AT_FDCWD, abuf, mode & 7, AT_SYMLINK_NOFOLLOW);
    return (rc < 0) ? -(int64_t)errno : 0;
}

int64_t chimera_rt_syscall(ChimeraVm *vm, uint64_t svc_id, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t pc, uint64_t next_pc) {
    (void)next_pc;
    (void)a4; (void)a5; (void)a6;
    chimera_rt_checkpoint_check(vm, pc, svc_id);
    switch (svc_id) {
        case 1: { /* write(fd, buf, len) */
            int hfd = -1, pin_oid = -1;
            uint64_t pin_gen = 0;
            if (a0 <= 2) {
                if (a0 == 0) return -9;
                hfd = (int)a0;
            } else {
                AegisOfd ofd;
                if (!aegis_pin_ofd(a0, &ofd, &pin_oid, &pin_gen, NULL)) return -9;
                if (!ofd.can_write) { aegis_unpin_ofd(pin_oid, pin_gen); return -9; }
                hfd = ofd.host_fd;
            }
            if (a2 == 0) { if (pin_oid >= 0) aegis_unpin_ofd(pin_oid, pin_gen); return 0; }
            if (a2 > 0x400000ULL || vm->output_bytes + a2 > 0x10000000ULL) {
                if (pin_oid >= 0) aegis_unpin_ofd(pin_oid, pin_gen);
                return -12;
            }
            uint8_t *p = chimera_map_checked(vm, a1, a2, 0, pc);
            ssize_t w = write(hfd, p, (size_t)a2);
            int saved_errno = errno;
            if (pin_oid >= 0) aegis_unpin_ofd(pin_oid, pin_gen);
            if (w < 0) return -(int64_t)saved_errno;
            vm->output_bytes += (uint64_t)w;
            return (int64_t)w;
        }
        case 2: { /* read(fd, buf, len) */
            int hfd = -1, pin_oid = -1;
            uint64_t pin_gen = 0;
            if (a0 <= 2) {
                if (a0 != 0) return -9;
                hfd = 0;
            } else {
                AegisOfd ofd;
                if (!aegis_pin_ofd(a0, &ofd, &pin_oid, &pin_gen, NULL)) return -9;
                if (!ofd.can_read) { aegis_unpin_ofd(pin_oid, pin_gen); return -9; }
                hfd = ofd.host_fd;
            }
            if (a2 == 0) { if (pin_oid >= 0) aegis_unpin_ofd(pin_oid, pin_gen); return 0; }
            uint8_t *p = chimera_map_checked(vm, a1, a2, 1, pc);
            ssize_t r = read(hfd, p, (size_t)a2);
            int saved_errno = errno;
            if (pin_oid >= 0) aegis_unpin_ofd(pin_oid, pin_gen);
            return r < 0 ? -(int64_t)saved_errno : (int64_t)r;
        }
        case 3: { /* mmap(addr=a0, len=a1, prot=a2, flags=a3, fd=a4, off=a5) */
            if (a1 == 0 || a1 > CHIMERA_ARENA_SIZE) return -22;
            uint64_t sz = (a1 + 4095ULL) & ~4095ULL;
            if (a3 != 0 && (a3 & 0x20ULL) == 0) {
                /* File-backed mmap: enforce AEGIS OFD capabilities with atomic pin */
                int32_t gfd = (int32_t)a4;
                if (gfd < 3) return -9;
                AegisOfd ofd;
                int pin_oid = -1;
                uint64_t pin_gen = 0;
                if (!aegis_pin_ofd((uint64_t)gfd, &ofd, &pin_oid, &pin_gen, NULL)) return -9;
                if (!ofd.can_read) { aegis_unpin_ofd(pin_oid, pin_gen); return -13; }
                if ((a3 & 0x01ULL) && (a2 & 0x02ULL) && !ofd.can_write) { aegis_unpin_ofd(pin_oid, pin_gen); return -13; }
                if ((a5 & 4095ULL) != 0) { aegis_unpin_ofd(pin_oid, pin_gen); return -22; }
                uint64_t res = chimera_rt_alloc_arena(vm, sz, 4096);
                if (res == 0) { aegis_unpin_ofd(pin_oid, pin_gen); return -12; }
                uint8_t *dst = chimera_map_checked(vm, res, sz, 1, pc);
                memset(dst, 0, (size_t)sz);
                ssize_t nr = pread(ofd.host_fd, dst, (size_t)a1, (off_t)a5);
                int saved_errno = errno;
                aegis_unpin_ofd(pin_oid, pin_gen);
                if (nr < 0) return -(int64_t)saved_errno;
                aegis_mprotect_range(vm, res, sz, a2 & 7ULL);
                return (int64_t)res;
            }
            if (a5 != 0) return -22;
            uint64_t res = chimera_rt_alloc_arena(vm, sz, 4096);
            if (res == 0) return -12;
            aegis_mprotect_range(vm, res, sz, a2 & 7ULL);
            return (int64_t)res;
        }
        case 4: { /* arch_prctl */
            if (a0 == 0x1002ULL) { vm->fs_base = a1; return 0; }
            if (a0 == 0x1003ULL) { chimera_rt_store(vm, a1, 8, vm->fs_base, pc); return 0; }
            return -22;
        }
        case 5: return 1; /* set_tid_address / getpid */
        case 6: return 0; /* munmap / rt_sigaction / rt_sigprocmask / fadvise_nop */
        case 7: { /* writev_stdio(fd, iov, iovcnt) */
            if (a0 != 1 && a0 != 2) return -9;
            if (a2 > 64) return -22;
            int64_t total = 0;
            for (uint64_t i = 0; i < a2; i++) {
                uint64_t base = chimera_rt_load(vm, a1 + i * 16, 8, pc);
                uint64_t len  = chimera_rt_load(vm, a1 + i * 16 + 8, 8, pc);
                if (len == 0) continue;
                if (len > 0x400000ULL || vm->output_bytes + len > 0x400000ULL) return -12;
                uint8_t *p = chimera_map_checked(vm, base, len, 0, pc);
                ssize_t w = write((int)a0, p, (size_t)len);
                if (w < 0) return -(int64_t)errno;
                vm->output_bytes += (uint64_t)w;
                total += (int64_t)w;
            }
            return total;
        }
        case 8: { /* readv(fd, iov, iovcnt) */
            int hfd = chimera_host_fd(vm, a0);
            if (hfd < 0 || hfd == 1 || hfd == 2) return -9;
            if (a2 > 64) return -22;
            int64_t total = 0;
            for (uint64_t i = 0; i < a2; i++) {
                uint64_t base = chimera_rt_load(vm, a1 + i * 16, 8, pc);
                uint64_t len  = chimera_rt_load(vm, a1 + i * 16 + 8, 8, pc);
                if (len == 0) continue;
                uint8_t *p = chimera_map_checked(vm, base, len, 1, pc);
                ssize_t r = read(hfd, p, (size_t)len);
                if (r < 0) return total > 0 ? total : -(int64_t)errno;
                total += (int64_t)r;
                if ((uint64_t)r < len) break;
            }
            return total;
        }
        case 9: { /* ioctl_nontty(fd, req, arg) */
            if (chimera_host_fd(vm, a0) < 0) return -9;
            return -25; /* ENOTTY */
        }
        case 10: { /* lseek(fd, off, whence) */
            int hfd = chimera_host_fd(vm, a0);
            if (hfd < 0) return -9;
            off_t res = lseek(hfd, (off_t)(int64_t)a1, (int)a2);
            return res < 0 ? -(int64_t)errno : (int64_t)res;
        }
        case 11: { /* poll_stdio(fds, nfds, timeout) */
            if (a1 == 0) return 0;
            if (a1 > 16) return -22;
            struct pollfd pfds[16];
            for (uint64_t i = 0; i < a1; i++) {
                int32_t gfd = (int32_t)chimera_rt_load(vm, a0 + i * 8, 4, pc);
                int16_t ev  = (int16_t)chimera_rt_load(vm, a0 + i * 8 + 4, 2, pc);
                pfds[i].fd = (gfd >= 0) ? chimera_host_fd(vm, (uint64_t)gfd) : -1;
                pfds[i].events = ev;
                pfds[i].revents = 0;
            }
            int rc = poll(pfds, (nfds_t)a1, (int)(int32_t)a2);
            if (rc < 0) return -(int64_t)errno;
            for (uint64_t i = 0; i < a1; i++) {
                chimera_rt_store(vm, a0 + i * 8 + 6, 2, (uint64_t)(uint16_t)pfds[i].revents, pc);
            }
            return (int64_t)rc;
        }
        case 12: { /* sched_getaffinity(pid, cpusetsize, mask) */
            if (a1 == 0) return -22;
            uint8_t *p = chimera_map_checked(vm, a2, a1, 1, pc);
            memset(p, 0, (size_t)a1);
            p[0] = 1; /* 1 online CPU */
            return (int64_t)(a1 < 8 ? a1 : 8);
        }
        case 13: return 0; /* futex_wait_private / futex_wake_private (single-threaded) */
        case 14: { /* open_denied (or sandboxed read-only open when permitted_dirs configured) */
            if (CHIMERA_PERMITTED_DIR_COUNT == 0) return -13;
            if ((int32_t)a0 == -100) return chimera_do_open(vm, a1, a2, pc);
            return chimera_do_open(vm, a0, a1, pc);
        }
        case 15: return aegis_do_openat(vm, -100, a0, a1, a2, pc); /* open(path, flags, mode) */
        case 16: return aegis_do_openat(vm, (int64_t)a0, a1, a2, a3, pc); /* openat(dirfd, path, flags, mode) */
        case 17: return aegis_close_fd(a0); /* close(fd) */
        case 18: { /* fstat(fd, statbuf) -> x86-64 struct stat (144 bytes) */
            int hfd = chimera_host_fd(vm, a0);
            if (hfd < 0) return -9;
            struct stat st;
            if (fstat(hfd, &st) < 0) return -(int64_t)errno;
            aegis_write_x86_stat(vm, a1, &st, pc);
            return 0;
        }
        case 19: { /* brk(addr) */
            const uint64_t brk_cap = 16U * 1024U * 1024U;
            if (vm->brk_base == 0) {
                uint64_t base = chimera_rt_alloc_arena(vm, brk_cap, 4096);
                if (base == 0) return -12;
                vm->brk_base = base;
                vm->brk_cur = base;
            }
            if (a0 >= vm->brk_base && a0 <= vm->brk_base + brk_cap) {
                vm->brk_cur = a0;
            }
            return (int64_t)vm->brk_cur;
        }
        case 20: { /* clock_gettime(clk_id, tp) */
            struct timespec ts;
            if (clock_gettime((clockid_t)a0, &ts) < 0) return -(int64_t)errno;
            chimera_rt_store(vm, a1, 8, (uint64_t)(int64_t)ts.tv_sec, pc);
            chimera_rt_store(vm, a1 + 8, 8, (uint64_t)(int64_t)ts.tv_nsec, pc);
            return 0;
        }
        case 21: { /* linux_raw(nr=a0, rdi=a1, rsi=a2, rdx=a3, r10=a4, r8=a5, r9=a6) */
            switch (a0) {
                case 0: return chimera_rt_syscall(vm, 2, a1, a2, a3, 0, 0, 0, 0, pc, next_pc); /* read */
                case 1: return chimera_rt_syscall(vm, 1, a1, a2, a3, 0, 0, 0, 0, pc, next_pc); /* write */
                case 2: return aegis_do_openat(vm, -100, a1, a2, a3, pc); /* open */
                case 3: return aegis_close_fd(a1); /* close */
                case 4: return aegis_do_fstatat(vm, -100, a1, a2, 0, pc); /* stat */
                case 5: return chimera_rt_syscall(vm, 18, a1, a2, 0, 0, 0, 0, 0, pc, next_pc); /* fstat */
                case 6: return aegis_do_fstatat(vm, -100, a1, a2, 0x100ULL, pc); /* lstat */
                case 7: return chimera_rt_syscall(vm, 11, a1, a2, a3, 0, 0, 0, 0, pc, next_pc); /* poll */
                case 8: return chimera_rt_syscall(vm, 10, a1, a2, a3, 0, 0, 0, 0, pc, next_pc); /* lseek */
                case 9: return chimera_rt_syscall(vm, 3, a1, a2, a3, a4, a5, a6, 0, pc, next_pc); /* mmap */
                case 10: return aegis_mprotect_range(vm, a1, a2, a3); /* mprotect */
                case 11: return aegis_munmap_range(vm, a1, a2); /* munmap */
                case 12: return chimera_rt_syscall(vm, 19, a1, 0, 0, 0, 0, 0, 0, pc, next_pc); /* brk */
                case 13: { /* rt_sigaction */
                    if (a1 == 0 || a1 > 64 || a4 != 8) return -22;
                    if (a3 != 0) { uint8_t *o = chimera_map_checked(vm, a3, 32, 1, pc); memset(o, 0, 32); }
                    return 0;
                }
                case 14: { /* rt_sigprocmask */
                    if (a4 != 8) return -22;
                    if (a3 != 0) { uint8_t *o = chimera_map_checked(vm, a3, 8, 1, pc); memset(o, 0, 8); }
                    return 0;
                }
                case 16: return chimera_rt_syscall(vm, 9, a1, a2, a3, 0, 0, 0, 0, pc, next_pc); /* ioctl */
                case 19: return chimera_rt_syscall(vm, 8, a1, a2, a3, 0, 0, 0, 0, pc, next_pc); /* readv */
                case 20: return chimera_rt_syscall(vm, 7, a1, a2, a3, 0, 0, 0, 0, pc, next_pc); /* writev */
                case 39: return 1; /* getpid */
                case 56: return aegis_clone_thread(vm, a1, a2, a3, a4, a5, pc, next_pc); /* clone */
                case 60: { /* exit (thread-only if spawned child thread) */
                    if (vm->tid > 1U) {
                        if (vm->clear_child_tid != 0) {
                            uint8_t *p = chimera_map_checked(vm, vm->clear_child_tid, 4, 1, pc);
                            __atomic_store_n((uint32_t *)p, 0U, __ATOMIC_SEQ_CST);
                            aegis_futex_wake(vm->clear_child_tid, 1);
                        }
                        free(vm);
                        pthread_exit(NULL);
                    }
                    _exit((int)(a1 & 0xffULL));
                }
                case 231: _exit((int)(a1 & 0xffULL)); /* exit_group */
                case 102: case 104: case 107: case 108: return 1000; /* getuid/getgid/geteuid/getegid */
                case 158: return chimera_rt_syscall(vm, 4, a1, a2, 0, 0, 0, 0, 0, pc, next_pc); /* arch_prctl */
                case 186: return (int64_t)(vm->tid ? vm->tid : 1U); /* gettid */
                case 202: { /* futex */
                    uint32_t op = (uint32_t)(a2 & 0x7fULL);
                    if ((a1 & 3ULL) != 0) return -22;
                    if (op == 0) return aegis_futex_wait(vm, a1, (uint32_t)a3, a4, pc);
                    if (op == 1) return aegis_futex_wake(a1, (uint32_t)a3);
                    return -38;
                }
                case 204: return chimera_rt_syscall(vm, 12, a1, a2, a3, 0, 0, 0, 0, pc, next_pc); /* sched_getaffinity */
                case 218: return 1; /* set_tid_address */
                case 228: return chimera_rt_syscall(vm, 20, a1, a2, 0, 0, 0, 0, 0, pc, next_pc); /* clock_gettime */
                case 17: { /* pread64(fd, buf, count, offset) */
                    AegisOfd ofd;
                    int pin_oid = -1;
                    uint64_t pin_gen = 0;
                    if (!aegis_pin_ofd(a1, &ofd, &pin_oid, &pin_gen, NULL)) return -9;
                    if (!ofd.can_read) { aegis_unpin_ofd(pin_oid, pin_gen); return -9; }
                    if (a3 == 0) { aegis_unpin_ofd(pin_oid, pin_gen); return 0; }
                    if (a3 > 0x1000000ULL) { aegis_unpin_ofd(pin_oid, pin_gen); return -22; }
                    uint8_t *dst = chimera_map_checked(vm, a2, a3, 1, pc);
                    ssize_t r = pread(ofd.host_fd, dst, (size_t)a3, (off_t)a4);
                    int saved_errno = errno;
                    aegis_unpin_ofd(pin_oid, pin_gen);
                    return (r < 0) ? -(int64_t)saved_errno : (int64_t)r;
                }
                case 18: { /* pwrite64(fd, buf, count, offset) */
                    AegisOfd ofd;
                    int pin_oid = -1;
                    uint64_t pin_gen = 0;
                    if (!aegis_pin_ofd(a1, &ofd, &pin_oid, &pin_gen, NULL)) return -9;
                    if (!ofd.can_write) { aegis_unpin_ofd(pin_oid, pin_gen); return -9; }
                    if (a3 == 0) { aegis_unpin_ofd(pin_oid, pin_gen); return 0; }
                    if (a3 > 0x1000000ULL) { aegis_unpin_ofd(pin_oid, pin_gen); return -22; }
                    uint8_t *src = chimera_map_checked(vm, a2, a3, 0, pc);
                    ssize_t w = pwrite(ofd.host_fd, src, (size_t)a3, (off_t)a4);
                    int saved_errno = errno;
                    aegis_unpin_ofd(pin_oid, pin_gen);
                    return (w < 0) ? -(int64_t)saved_errno : (int64_t)w;
                }
                case 24: sched_yield(); return 0; /* sched_yield */
                case 21: return chimera_rt_vfs_access(vm, -100, a1, (int)(a2 & 7ULL), pc); /* access */
                case 32: return aegis_dup_fd(a1, -1, 3, 0, 0, 0); /* dup */
                case 33: return aegis_dup_fd(a1, (int64_t)a2, 3, 0, 1, 0); /* dup2 */
                case 72: { /* fcntl(fd, cmd, arg) */
                    if (a1 <= 2) {
                        if (a2 == 1) return 0;
                        if (a2 == 3) return (a1 == 0) ? 0 : 1;
                        return 0;
                    }
                    AegisOfd ofd;
                    uint8_t clx = 0;
                    if (!aegis_get_ofd(a1, &ofd, &clx)) return -9;
                    if (a2 == 1) return clx ? 1 : 0; /* F_GETFD */
                    if (a2 == 2) { /* F_SETFD */
                        pthread_mutex_lock(&g_chimera_mem_lock);
                        if (a1 >= 3 && a1 < (uint64_t)(3 + AEGIS_MAX_FDS) && g_aegis_fdtab[a1 - 3].ofd_idx >= 0) {
                            g_aegis_fdtab[a1 - 3].cloexec = (a3 & 1ULL) ? 1 : 0;
                        }
                        pthread_mutex_unlock(&g_chimera_mem_lock);
                        return 0;
                    }
                    if (a2 == 3) return (int64_t)ofd.status_flags; /* F_GETFL */
                    if (a2 == 0) return aegis_dup_fd(a1, -1, (int)a3, 0, 0, 0); /* F_DUPFD */
                    if (a2 == 1030) return aegis_dup_fd(a1, -1, (int)a3, 1, 0, 0); /* F_DUPFD_CLOEXEC */
                    return 0;
                }
                case 77: { /* ftruncate(fd, length) */
                    AegisOfd ofd;
                    int pin_oid = -1;
                    uint64_t pin_gen = 0;
                    if (!aegis_pin_ofd(a1, &ofd, &pin_oid, &pin_gen, NULL)) return -9;
                    if (!ofd.can_write) { aegis_unpin_ofd(pin_oid, pin_gen); return -9; }
                    int rc = ftruncate(ofd.host_fd, (off_t)a2);
                    int saved_errno = errno;
                    aegis_unpin_ofd(pin_oid, pin_gen);
                    return (rc < 0) ? -(int64_t)saved_errno : 0;
                }
                case 269: return chimera_rt_vfs_access(vm, (int64_t)a1, a2, (int)(a3 & 7ULL), pc); /* faccessat */
                case 292: { /* dup3(oldfd, newfd, flags) */
                    if (a3 & ~02000000ULL) return -22;
                    return aegis_dup_fd(a1, (int64_t)a2, 3, (a3 & 02000000ULL) ? 1 : 0, 1, 1);
                }
                case 79: { /* getcwd(buf, size) */
                    aegis_vfs_init_once();
                    if (a2 == 0) return -22;
                    const char *cwd = (g_aegis_rw_root_fd >= 0) ? g_aegis_rw_root_path : "/";
                    size_t len = strlen(cwd) + 1;
                    if (len > a2) return -34; /* ERANGE */
                    uint8_t *out = chimera_map_checked(vm, a1, len, 1, pc);
                    memcpy(out, cwd, len);
                    return (int64_t)len;
                }
                case 80: return aegis_do_chdir(vm, a1, pc); /* chdir */
                case 81: { /* fchdir(fd) */
                    AegisOfd ofd;
                    int pin_oid = -1;
                    uint64_t pin_gen = 0;
                    if (!aegis_pin_ofd(a1, &ofd, &pin_oid, &pin_gen, NULL)) return -9;
                    if (!ofd.in_rw) { aegis_unpin_ofd(pin_oid, pin_gen); return -13; }
                    int nfd = fcntl(ofd.host_fd, F_DUPFD_CLOEXEC, 3);
                    int saved_errno = errno;
                    aegis_unpin_ofd(pin_oid, pin_gen);
                    if (nfd < 0) return -(int64_t)saved_errno;
                    pthread_mutex_lock(&g_chimera_mem_lock);
                    if (g_aegis_cwd_fd >= 0) close(g_aegis_cwd_fd);
                    g_aegis_cwd_fd = nfd;
                    pthread_mutex_unlock(&g_chimera_mem_lock);
                    return 0;
                }
                case 82: return aegis_do_renameat(vm, -100, a1, -100, a2, pc); /* rename */
                case 83: return aegis_do_mkdirat(vm, -100, a1, a2, pc); /* mkdir */
                case 84: return aegis_do_unlinkat(vm, -100, a1, 0x200ULL, pc); /* rmdir */
                case 87: return aegis_do_unlinkat(vm, -100, a1, 0, pc); /* unlink */
                case 90: case 91: case 92: case 93: case 94: case 260: case 268: {
                    /* chmod/fchmod/chown/lchown/fchownat/fchmodat: safe no-op if RW root active, else EACCES */
                    aegis_vfs_init_once();
                    return (g_aegis_rw_root_fd >= 0) ? 0 : -13;
                }
                case 95: return 022; /* umask */
                case 96: { /* gettimeofday(tv, tz) */
                    struct timeval tv;
                    gettimeofday(&tv, NULL);
                    if (a1 != 0) {
                        chimera_rt_store(vm, a1, 8, (uint64_t)(int64_t)tv.tv_sec, pc);
                        chimera_rt_store(vm, a1 + 8, 8, (uint64_t)(int64_t)tv.tv_usec, pc);
                    }
                    return 0;
                }
                case 217: { /* getdents64(fd, dirp, count) */
                    int hfd = chimera_host_fd(vm, a1);
                    if (hfd < 0) return -9;
                    if (a3 == 0 || a3 > 0x100000ULL) return -22;
                    uint8_t *out = chimera_map_checked(vm, a2, a3, 1, pc);
                    long r = syscall(SYS_getdents64, hfd, out, (size_t)a3);
                    return (r < 0) ? -(int64_t)errno : (int64_t)r;
                }
                case 257: return aegis_do_openat(vm, (int64_t)a1, a2, a3, a4, pc); /* openat */
                case 258: return aegis_do_mkdirat(vm, (int64_t)a1, a2, a3, pc); /* mkdirat */
                case 262: return aegis_do_fstatat(vm, (int64_t)a1, a2, a3, a4, pc); /* newfstatat */
                case 263: return aegis_do_unlinkat(vm, (int64_t)a1, a2, a3, pc); /* unlinkat */
                case 264: return aegis_do_renameat(vm, (int64_t)a1, a2, (int64_t)a3, a4, pc); /* renameat */
                case 280: { /* utimensat(dirfd, path, times, flags) */
                    aegis_vfs_init_once();
                    if (g_aegis_rw_root_fd < 0) return -13;
                    if (a2 == 0) return 0;
                    char ubuf[1024];
                    int rr = aegis_read_guest_path(vm, a2, ubuf, sizeof(ubuf), pc);
                    if (rr < 0) return rr;
                    int pfd = -1, owned = 0; char leaf[256];
                    int res = aegis_vfs_resolve_rw((int64_t)a1, ubuf, &pfd, &owned, leaf, sizeof(leaf));
                    if (owned) close(pfd);
                    return (res < 0) ? res : 0;
                }
                case 316: return aegis_do_renameat(vm, (int64_t)a1, a2, (int64_t)a3, a4, pc); /* renameat2 */
                case 273: return (a2 == 24) ? 0 : -22; /* set_robust_list */
                case 318: { /* getrandom */
                    if (a2 > 0x10000ULL) return -22;
                    uint8_t *out = chimera_map_checked(vm, a1, a2, 1, pc);
                    for (uint64_t i = 0; i < a2; i++) out[i] = (uint8_t)((0x5Au + i * 31u) & 0xffu);
                    return (int64_t)a2;
                }
                default: return -38; /* ENOSYS: fail closed, never exit silently */
            }
        }
        case 22: { /* linux_raw_generic(nr=a0, a0=a1..a5=a6): asm-generic Linux syscall bridge
                      shared by AArch64 and RV64 guests. Guest syscall identities are
                      translated here and never leak to the host kernel. */
            switch (a0) {
                case 63: return chimera_rt_syscall(vm, 2, a1, a2, a3, 0, 0, 0, 0, pc, next_pc); /* read */
                case 64: return chimera_rt_syscall(vm, 1, a1, a2, a3, 0, 0, 0, 0, pc, next_pc); /* write */
                case 65: return chimera_rt_syscall(vm, 8, a1, a2, a3, 0, 0, 0, 0, pc, next_pc); /* readv */
                case 66: return chimera_rt_syscall(vm, 7, a1, a2, a3, 0, 0, 0, 0, pc, next_pc); /* writev */
                case 56: return chimera_rt_syscall(vm, 16, a1, a2, a3, a4, 0, 0, 0, pc, next_pc); /* openat */
                case 57: return chimera_rt_syscall(vm, 17, a1, 0, 0, 0, 0, 0, 0, pc, next_pc); /* close */
                case 62: return chimera_rt_syscall(vm, 10, a1, a2, a3, 0, 0, 0, 0, pc, next_pc); /* lseek */
                case 29: return chimera_rt_syscall(vm, 9, a1, a2, a3, 0, 0, 0, 0, pc, next_pc); /* ioctl */
                case 80: { /* fstat(fd, statbuf): asm-generic 64-bit struct stat (128 bytes) */
                    int hfd = chimera_host_fd(vm, a1);
                    if (hfd < 0) return -9;
                    struct stat st;
                    if (fstat(hfd, &st) < 0) return -(int64_t)errno;
                    uint8_t *out = chimera_map_checked(vm, a2, 128, 1, pc);
                    memset(out, 0, 128);
                    uint64_t dev = (uint64_t)st.st_dev, ino = (uint64_t)st.st_ino;
                    uint64_t rdev = (uint64_t)st.st_rdev;
                    uint32_t mode = (uint32_t)st.st_mode, nlink = (uint32_t)st.st_nlink;
                    uint32_t uid = (uint32_t)st.st_uid, gid = (uint32_t)st.st_gid;
                    int64_t size = (int64_t)st.st_size, blocks = (int64_t)st.st_blocks;
                    int32_t blksize = (int32_t)st.st_blksize;
                    int64_t at = (int64_t)st.st_atim.tv_sec, mt = (int64_t)st.st_mtim.tv_sec, ct = (int64_t)st.st_ctim.tv_sec;
                    uint64_t atn = (uint64_t)st.st_atim.tv_nsec, mtn = (uint64_t)st.st_mtim.tv_nsec, ctn = (uint64_t)st.st_ctim.tv_nsec;
                    memcpy(out + 0, &dev, 8);
                    memcpy(out + 8, &ino, 8);
                    memcpy(out + 16, &mode, 4);
                    memcpy(out + 20, &nlink, 4);
                    memcpy(out + 24, &uid, 4);
                    memcpy(out + 28, &gid, 4);
                    memcpy(out + 32, &rdev, 8);
                    memcpy(out + 48, &size, 8);
                    memcpy(out + 56, &blksize, 4);
                    memcpy(out + 64, &blocks, 8);
                    memcpy(out + 72, &at, 8);
                    memcpy(out + 80, &atn, 8);
                    memcpy(out + 88, &mt, 8);
                    memcpy(out + 96, &mtn, 8);
                    memcpy(out + 104, &ct, 8);
                    memcpy(out + 112, &ctn, 8);
                    return 0;
                }
                case 222: return chimera_rt_syscall(vm, 3, a1, a2, a3, a4, a5, a6, 0, pc, next_pc); /* mmap */
                case 215: return aegis_munmap_range(vm, a1, a2); /* munmap */
                case 226: return aegis_mprotect_range(vm, a1, a2, a3); /* mprotect */
                case 214: return chimera_rt_syscall(vm, 19, a1, 0, 0, 0, 0, 0, 0, pc, next_pc); /* brk */
                case 96: return 1; /* set_tid_address */
                case 172: return 1; /* getpid */
                case 174: case 175: case 176: case 177: return 1000; /* getuid/geteuid/getgid/getegid */
                case 178: return 1; /* gettid */
                case 93: case 94: _exit((int)(a1 & 0xffULL)); /* exit / exit_group */
                case 113: return chimera_rt_syscall(vm, 20, a1, a2, 0, 0, 0, 0, 0, pc, next_pc); /* clock_gettime */
                case 122: return chimera_rt_syscall(vm, 12, a1, a2, a3, 0, 0, 0, 0, pc, next_pc); /* sched_getaffinity */
                case 98: { /* futex */
                    uint32_t op = (uint32_t)(a2 & 0x7fULL);
                    if ((a1 & 3ULL) != 0) return -22;
                    if (op == 0) return aegis_futex_wait(vm, a1, (uint32_t)a3, a4, pc);
                    if (op == 1) return aegis_futex_wake(a1, (uint32_t)a3);
                    return -38;
                }
                case 134: { /* rt_sigaction */
                    if (a1 == 0 || a1 > 64 || a4 != 8) return -22;
                    if (a3 != 0) { uint8_t *o = chimera_map_checked(vm, a3, 32, 1, pc); memset(o, 0, 32); }
                    return 0;
                }
                case 135: { /* rt_sigprocmask */
                    if (a4 != 8) return -22;
                    if (a3 != 0) { uint8_t *o = chimera_map_checked(vm, a3, 8, 1, pc); memset(o, 0, 8); }
                    return 0;
                }
                case 99: return (a2 == 24) ? 0 : -22; /* set_robust_list */
                case 278: { /* getrandom */
                    if (a2 > 0x10000ULL) return -22;
                    uint8_t *out = chimera_map_checked(vm, a1, a2, 1, pc);
                    for (uint64_t i = 0; i < a2; i++) out[i] = (uint8_t)((0x5Au + i * 31u) & 0xffu);
                    return (int64_t)a2;
                }
                default: return -38; /* ENOSYS: fail closed, never exit silently */
            }
        }
        case 23: { /* linux_raw_i386(nr=a0, ebx=a1, ecx=a2, edx=a3, esi=a4, edi=a5, ebp=a6) */
            switch (a0 & 0xffffffffULL) {
                case 1: { /* exit (thread-only if spawned child thread) */
                    if (vm->tid > 1U) {
                        if (vm->clear_child_tid != 0) {
                            uint8_t *p = chimera_map_checked(vm, vm->clear_child_tid, 4, 1, pc);
                            __atomic_store_n((uint32_t *)p, 0U, __ATOMIC_SEQ_CST);
                            aegis_futex_wake(vm->clear_child_tid, 1);
                        }
                        free(vm);
                        pthread_exit(NULL);
                    }
                    _exit((int)(a1 & 0xffULL));
                }
                case 3: return chimera_rt_syscall(vm, 2, a1 & 0xffffffffULL, a2 & 0xffffffffULL, a3 & 0xffffffffULL, 0, 0, 0, 0, pc, next_pc); /* read */
                case 4: return chimera_rt_syscall(vm, 1, a1 & 0xffffffffULL, a2 & 0xffffffffULL, a3 & 0xffffffffULL, 0, 0, 0, 0, pc, next_pc); /* write */
                case 6: return chimera_rt_syscall(vm, 15, a1 & 0xffffffffULL, 0, 0, 0, 0, 0, 0, pc, next_pc); /* close */
                case 20: return 1; /* getpid */
                case 45: return chimera_rt_syscall(vm, 19, a1 & 0xffffffffULL, 0, 0, 0, 0, 0, 0, pc, next_pc); /* brk */
                case 91: return aegis_munmap_range(vm, a1 & 0xffffffffULL, a2 & 0xffffffffULL); /* munmap */
                case 120: { /* clone(flags=ebx, child_stack=ecx, ptid=edx, tls_user_desc=esi, ctid=edi) */
                    uint64_t cflags = a1 & 0xffffffffULL;
                    uint64_t cstack = a2 & 0xffffffffULL;
                    uint64_t ptid   = a3 & 0xffffffffULL;
                    uint64_t udesc  = a4 & 0xffffffffULL;
                    uint64_t ctid   = a5 & 0xffffffffULL;
                    uint64_t tls_base = 0ULL;
                    if ((cflags & 0x00080000ULL) && udesc != 0ULL) {
                        uint32_t entry_num = (uint32_t)chimera_rt_load(vm, udesc, 4, pc);
                        tls_base = (uint64_t)(uint32_t)chimera_rt_load(vm, udesc + 4ULL, 4, pc);
                        if (entry_num == 0xffffffffU) {
                            chimera_rt_store(vm, udesc, 4, 6ULL, pc);
                        }
                    }
                    return aegis_clone_thread_ex(vm, cflags, cstack, ptid, ctid, tls_base, pc, next_pc, 1);
                }
                case 125: return aegis_mprotect_range(vm, a1 & 0xffffffffULL, a2 & 0xffffffffULL, a3 & 0xffffffffULL); /* mprotect */
                case 146: { /* writev (32-bit iovec: 4-byte base + 4-byte len) */
                    uint64_t fd = a1 & 0xffffffffULL;
                    uint64_t iov = a2 & 0xffffffffULL;
                    uint64_t cnt = a3 & 0xffffffffULL;
                    if (fd != 1 && fd != 2) return -9;
                    if (cnt > 64) return -22;
                    int64_t total = 0;
                    for (uint64_t i = 0; i < cnt; i++) {
                        uint64_t base = chimera_rt_load(vm, iov + i * 8, 4, pc);
                        uint64_t len  = chimera_rt_load(vm, iov + i * 8 + 4, 4, pc);
                        if (len == 0) continue;
                        if (len > 0x400000ULL || vm->output_bytes + len > 0x400000ULL) return -12;
                        uint8_t *p = chimera_map_checked(vm, base, len, 0, pc);
                        ssize_t w = write((int)fd, p, (size_t)len);
                        if (w < 0) return -(int64_t)errno;
                        vm->output_bytes += (uint64_t)w;
                        total += (int64_t)w;
                    }
                    return total;
                }
                case 158: return (int64_t)sched_yield(); /* sched_yield */
                case 162: { /* nanosleep(req32, rem32) */
                    uint64_t req = a1 & 0xffffffffULL;
                    if (req == 0) return -14;
                    struct timespec ts;
                    ts.tv_sec = (time_t)(int32_t)chimera_rt_load(vm, req, 4, pc);
                    ts.tv_nsec = (long)(int32_t)chimera_rt_load(vm, req + 4ULL, 4, pc);
                    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L) return -22;
                    return (nanosleep(&ts, NULL) == 0) ? 0 : -(int64_t)errno;
                }
                case 192: { /* mmap2(addr, len, prot, flags, fd, pgoffset) -> 32-bit guest arena */
                    uint64_t len  = a2 & 0xffffffffULL;
                    uint64_t prot = a3 & 0xffffffffULL;
                    uint64_t va = chimera_rt_alloc_arena32(vm, len, 4096ULL, prot ? prot : 3ULL);
                    return va ? (int64_t)va : -12;
                }
                case 224: return (int64_t)(vm->tid ? vm->tid : 1U); /* gettid */
                case 240: { /* futex(uaddr, op, val, timeout32, uaddr2, val3) */
                    uint64_t uaddr = a1 & 0xffffffffULL;
                    uint32_t op = (uint32_t)(a2 & 0x7fULL);
                    uint32_t val = (uint32_t)(a3 & 0xffffffffULL);
                    uint64_t tmo = a4 & 0xffffffffULL;
                    if (op == 0) return aegis_futex_wait_ex(vm, uaddr, val, tmo, pc, 1);
                    if (op == 1) return aegis_futex_wake(uaddr, val);
                    return -38;
                }
                case 243: { /* set_thread_area(struct user_desc *u_info) */
                    uint64_t uptr = a1 & 0xffffffffULL;
                    if (uptr == 0) return -14;
                    uint32_t entry_num = (uint32_t)chimera_rt_load(vm, uptr, 4, pc);
                    uint32_t base_addr = (uint32_t)chimera_rt_load(vm, uptr + 4, 4, pc);
                    if (entry_num == 0xffffffffU) {
                        chimera_rt_store(vm, uptr, 4, 6ULL, pc);
                    }
                    vm->gs_base = (uint64_t)base_addr;
                    return 0;
                }
                case 252: _exit((int)(a1 & 0xffULL)); /* exit_group */
                case 258: { /* set_tid_address */
                    vm->clear_child_tid = a1 & 0xffffffffULL;
                    return (int64_t)(vm->tid ? vm->tid : 1U);
                }
                case 355: { /* getrandom */
                    uint64_t buf = a1 & 0xffffffffULL;
                    uint64_t len = a2 & 0xffffffffULL;
                    if (len == 0) return 0;
                    if (len > 4096) len = 4096;
                    uint8_t *p = chimera_map_checked(vm, buf, len, 1, pc);
                    for (uint64_t i = 0; i < len; i++) {
                        p[i] = (uint8_t)((0x5aU + i * 37U) & 0xffU);
                    }
                    return (int64_t)len;
                }
                default: return -38;
            }
        }
        default:
            chimera_rt_fault(124, pc, "service");
            return -38;
    }
}

int canopus_guest_run(int argc, char **argv, void *bridge_ctx) {
    (void)argc; (void)argv;
    static ChimeraVm vm;
    memset(&vm, 0, sizeof(vm));
    vm.mxcsr = 0x1F80U;
    vm.tid = 1U;
    vm.stubs = chimera_ext_stubs;
    vm.stub_count = CHIMERA_EXT_STUB_COUNT;
    vm.bridge_ctx = bridge_ctx;
    chimera_host_init_globals(&vm);
"#,
    );

    // Initialize segments in main()
    for (idx, seg) in program.segments.iter().enumerate() {
        writeln!(
            c,
            "    chimera_segs[{idx}].vaddr = 0x{:016x}ULL;",
            seg.vaddr
        )
        .unwrap();
        writeln!(c, "    chimera_segs[{idx}].memsz = 0x{:x}ULL;", seg.memsz).unwrap();
        writeln!(c, "    chimera_segs[{idx}].flags = {};", seg.flags).unwrap();
        writeln!(
            c,
            "    chimera_segs[{idx}].data = (uint8_t *)calloc(1, {});",
            seg.memsz.max(1)
        )
        .unwrap();
        if !seg.data.is_empty() {
            writeln!(
                c,
                "    memcpy(chimera_segs[{idx}].data, chimera_seg_init_{idx}, {});",
                seg.data.len()
            )
            .unwrap();
        }
    }

    // Populate guest global imports (R_X86_64_COPY for stdin/stdout/stderr/optind/etc.).
    if !program.guest_imports.is_empty() {
        writeln!(c, "    extern int chimera_linux_populate_import(ChimeraVm *, uint64_t, const char *, uint64_t) __attribute__((weak));").unwrap();
    }
    for gi in &program.guest_imports {
        let escaped_sym = gi.symbol.replace('\\', "\\\\").replace('"', "\\\"");
        let host_expr = match gi.symbol.as_str() {
            "stdin" => Some("vm.host_stdin_va"),
            "stdout" => Some("vm.host_stdout_va"),
            "stderr" => Some("vm.host_stderr_va"),
            _ => None,
        };
        writeln!(
            c,
            "    if (!chimera_linux_populate_import || !chimera_linux_populate_import(&vm, 0x{:016x}ULL, \"{escaped_sym}\", 0)) {{",
            gi.guest_va
        )
        .unwrap();
        if let Some(expr) = host_expr {
            writeln!(
                c,
                "        if ({expr}) chimera_rt_store(&vm, 0x{:016x}ULL, 8, {expr}, 0);",
                gi.guest_va
            )
            .unwrap();
        }
        writeln!(c, "    }}").unwrap();
    }

    // Initialize initial registers
    for (name, val, def) in &program.initial_regs {
        if let Some(&idx) = reg_map.get(name) {
            writeln!(c, "    vm.regs[{idx}][0] = 0x{val:016x}ULL;").unwrap();
            writeln!(c, "    vm.regs[{idx}][1] = 0x{def:016x}ULL;").unwrap();
        }
    }
    // Initialize initial flags
    for (name, opt_val) in &program.initial_flags {
        if let Some(fi) = flag_index(name) {
            if let Some(b) = opt_val {
                writeln!(
                    c,
                    "    vm.flags[{fi}][0] = {}; vm.flags[{fi}][1] = 1;",
                    u8::from(*b)
                )
                .unwrap();
            }
        }
    }
    // Initialize initial vectors
    for (name, opt_bytes) in &program.initial_vectors {
        if let Some(bytes) = opt_bytes {
            let vidx: usize = name
                .trim_start_matches("xmm")
                .trim_start_matches("ymm")
                .trim_start_matches('v')
                .trim_start_matches('f')
                .parse()
                .unwrap_or(0);
            if vidx < MAX_VREGS {
                for (bi, b) in bytes.iter().take(32).enumerate() {
                    if *b != 0 {
                        writeln!(c, "    vm.vregs[{vidx}][{bi}] = 0x{b:02x};").unwrap();
                    }
                }
            }
        }
    }

    if let (Some(_stack), Some(&rsp_idx)) = (
        &program.stack,
        reg_map.get("rsp").or_else(|| reg_map.get("sp")),
    ) {
        if let Some(pe) = &program.process_entry {
            let mut aux: Vec<(u64, u64)> = vec![
                (6, 4096),
                (9, program.entry.pc),
                (11, 1000),
                (12, 1000),
                (13, 1000),
                (14, 1000),
                (17, 100),
                (23, 0),
            ];
            if let Some((addr, stride, count)) = pe.phdr {
                aux.extend([(3, addr), (4, stride), (5, count)]);
            }
            writeln!(
                c,
                "    /* Build bounded Linux x86-64 guest entry stack (argc/argv/envp/auxv) */"
            )
            .unwrap();
            writeln!(c, "    {{").unwrap();
            writeln!(
                c,
                "        if (argc <= 0 || argc > 128) chimera_rt_fault(125, 0, \"argc\");"
            )
            .unwrap();
            writeln!(c, "        uint64_t gargv[128];").unwrap();
            writeln!(c, "        uint64_t off = CHIMERA_STACK_SIZE;").unwrap();
            writeln!(c, "        for (int i = 0; i < argc; i++) {{").unwrap();
            writeln!(c, "            size_t len = strlen(argv[i]) + 1;").unwrap();
            writeln!(
                c,
                "            if (len > off || len > 16384) chimera_rt_fault(125, 0, \"argv\");"
            )
            .unwrap();
            writeln!(c, "            off -= len;").unwrap();
            writeln!(
                c,
                "            memcpy(chimera_stack_mem + off, argv[i], len);"
            )
            .unwrap();
            writeln!(c, "            gargv[i] = CHIMERA_STACK_BASE + off;").unwrap();
            writeln!(c, "        }}").unwrap();
            writeln!(c, "        off -= 16;").unwrap();
            writeln!(c, "        for (int i = 0; i < 16; i++) chimera_stack_mem[off + i] = (uint8_t)(0xA5 ^ (i * 17));").unwrap();
            writeln!(c, "        uint64_t rand_ptr = CHIMERA_STACK_BASE + off;").unwrap();
            let aux_pairs = aux.len() + 3;
            writeln!(c, "        uint64_t frame_bytes = (3ULL + (uint64_t)argc + 2ULL * {aux_pairs}ULL) * 8ULL;").unwrap();
            writeln!(c, "        off = (off - frame_bytes) & ~15ULL;").unwrap();
            writeln!(c, "        uint64_t guest_rsp = CHIMERA_STACK_BASE + off;").unwrap();
            writeln!(c, "        vm.regs[{rsp_idx}][0] = guest_rsp;").unwrap();
            writeln!(c, "        vm.regs[{rsp_idx}][1] = ~0ULL;").unwrap();
            writeln!(
                c,
                "        uint64_t *sp = (uint64_t *)(chimera_stack_mem + off);"
            )
            .unwrap();
            writeln!(c, "        *sp++ = (uint64_t)argc;").unwrap();
            writeln!(
                c,
                "        for (int i = 0; i < argc; i++) *sp++ = gargv[i];"
            )
            .unwrap();
            writeln!(c, "        *sp++ = 0ULL; /* argv NULL */").unwrap();
            writeln!(c, "        *sp++ = 0ULL; /* envp NULL */").unwrap();
            for (tag, val) in aux {
                writeln!(c, "        *sp++ = {tag}ULL; *sp++ = 0x{val:x}ULL;").unwrap();
            }
            writeln!(
                c,
                "        *sp++ = 25ULL; *sp++ = rand_ptr; /* AT_RANDOM */"
            )
            .unwrap();
            writeln!(
                c,
                "        *sp++ = 31ULL; *sp++ = gargv[0]; /* AT_EXECFN */"
            )
            .unwrap();
            writeln!(c, "        *sp++ = 0ULL;  *sp++ = 0ULL;     /* AT_NULL */").unwrap();
            writeln!(
                c,
                "        memset(chimera_stack_def, 1, CHIMERA_STACK_SIZE);"
            )
            .unwrap();
            writeln!(c, "    }}").unwrap();
        } else if !program.external_stubs.is_empty() {
            writeln!(
                c,
                "    /* Build dynamic guest argc/argv/envp stack for __libc_start_main / Win32 entry */"
            )
            .unwrap();
            writeln!(c, "    {{").unwrap();
            writeln!(
                c,
                "        int dargc = (argc > 0 && argc <= 128) ? argc : 1;"
            )
            .unwrap();
            writeln!(c, "        const char *fallback_argv[1] = {{ \"guest\" }};").unwrap();
            writeln!(c, "        const char *const *dargv = (argc > 0 && argv) ? (const char *const *)argv : fallback_argv;").unwrap();
            writeln!(c, "        uint64_t gargv[128];").unwrap();
            writeln!(c, "        uint64_t off = CHIMERA_STACK_SIZE;").unwrap();
            writeln!(c, "        for (int i = 0; i < dargc; i++) {{").unwrap();
            writeln!(c, "            size_t len = strlen(dargv[i]) + 1;").unwrap();
            writeln!(
                c,
                "            if (len > off || len > 16384) chimera_rt_fault(125, 0, \"argv\");"
            )
            .unwrap();
            writeln!(c, "            off -= len;").unwrap();
            writeln!(
                c,
                "            memcpy(chimera_stack_mem + off, dargv[i], len);"
            )
            .unwrap();
            writeln!(c, "            gargv[i] = CHIMERA_STACK_BASE + off;").unwrap();
            writeln!(c, "        }}").unwrap();
            writeln!(
                c,
                "        uint64_t frame_bytes = (3ULL + (uint64_t)dargc) * 8ULL;"
            )
            .unwrap();
            writeln!(c, "        off = (off - frame_bytes) & ~15ULL;").unwrap();
            writeln!(
                c,
                "        vm.regs[{rsp_idx}][0] = CHIMERA_STACK_BASE + off;"
            )
            .unwrap();
            writeln!(c, "        vm.regs[{rsp_idx}][1] = ~0ULL;").unwrap();
            writeln!(
                c,
                "        uint64_t *sp = (uint64_t *)(chimera_stack_mem + off);"
            )
            .unwrap();
            writeln!(c, "        *sp++ = (uint64_t)dargc;").unwrap();
            writeln!(
                c,
                "        for (int i = 0; i < dargc; i++) *sp++ = gargv[i];"
            )
            .unwrap();
            writeln!(c, "        *sp++ = 0ULL; /* argv NULL */").unwrap();
            writeln!(c, "        *sp++ = 0ULL; /* envp NULL */").unwrap();
            writeln!(
                c,
                "        memset(chimera_stack_def, 1, CHIMERA_STACK_SIZE);"
            )
            .unwrap();
            writeln!(c, "    }}").unwrap();
        } else if let Some(&rsp_idx) = reg_map.get("rsp").or_else(|| reg_map.get("sp")) {
            writeln!(
                c,
                "    if (CHIMERA_STACK_SIZE >= 32ULL && vm.regs[{rsp_idx}][0] == CHIMERA_STACK_BASE + CHIMERA_STACK_SIZE) {{"
            )
            .unwrap();
            writeln!(c, "        vm.regs[{rsp_idx}][0] -= 16ULL;").unwrap();
            writeln!(
                c,
                "        chimera_rt_store(&vm, vm.regs[{rsp_idx}][0], 8, CHIMERA_CALLBACK_RET_PC, CHIMERA_ENTRY_PC);"
            )
            .unwrap();
            writeln!(
                c,
                "        chimera_rt_shadow_push(&vm, CHIMERA_CALLBACK_RET_PC, vm.regs[{rsp_idx}][0], CHIMERA_ENTRY_PC);"
            )
            .unwrap();
            writeln!(c, "    }}").unwrap();
        }
    }

    if let Some(&tpidr_idx) = reg_map.get("tpidr_el0") {
        writeln!(
            c,
            "    /* Seed AArch64 TPIDR_EL0 after TCB init below (reg index {tpidr_idx}) */"
        )
        .unwrap();
    }
    if program.initial_fs_base != 0 {
        writeln!(
            c,
            "    if (vm.fs_base == 0) {{ vm.fs_base = 0x{:016x}ULL; }}",
            program.initial_fs_base
        )
        .unwrap();
    }
    c.push_str(
        r#"    /* Initialize Linux x86-64 TCB (fs_base) with stack canary and Win64 TEB/PEB (gs_base) (Canopus V4 P2). */
    if (vm.fs_base == 0) {
        uint64_t tcb_base = chimera_rt_alloc_arena(&vm, 8192, 16);
        if (tcb_base != 0) {
            uint64_t tcb_va = tcb_base + 4096ULL;
            chimera_rt_store(&vm, tcb_va + 0x00ULL, 8, tcb_va, CHIMERA_ENTRY_PC);
            chimera_rt_store(&vm, tcb_va + 0x28ULL, 8, 0x5A3C9E1F7B2D4800ULL, CHIMERA_ENTRY_PC);
            chimera_rt_store(&vm, tcb_va + 0x30ULL, 8, 0x1122334455667788ULL, CHIMERA_ENTRY_PC);
            vm.fs_base = tcb_va;
        }
    }
    if (vm.gs_base == 0) {
        uint64_t teb_va = chimera_rt_alloc_arena(&vm, 4096, 16);
        uint64_t peb_va = chimera_rt_alloc_arena(&vm, 4096, 16);
        if (teb_va != 0 && peb_va != 0) {
            chimera_rt_store(&vm, teb_va + 0x00ULL, 8, 0xFFFFFFFFFFFFFFFFULL, CHIMERA_ENTRY_PC);
            chimera_rt_store(&vm, teb_va + 0x08ULL, 8, CHIMERA_STACK_BASE + CHIMERA_STACK_SIZE, CHIMERA_ENTRY_PC);
            chimera_rt_store(&vm, teb_va + 0x10ULL, 8, CHIMERA_STACK_BASE, CHIMERA_ENTRY_PC);
            chimera_rt_store(&vm, teb_va + 0x30ULL, 8, teb_va, CHIMERA_ENTRY_PC);
            chimera_rt_store(&vm, teb_va + 0x40ULL, 8, 0x1000ULL, CHIMERA_ENTRY_PC);
            chimera_rt_store(&vm, teb_va + 0x48ULL, 8, 0x1000ULL, CHIMERA_ENTRY_PC);
            chimera_rt_store(&vm, teb_va + 0x60ULL, 8, peb_va, CHIMERA_ENTRY_PC);
            vm.gs_base = teb_va;
        }
    }
    /* Invoke DT_INIT_ARRAY / TLS guest constructors before entry */
"#,
    );
    if let Some(&tpidr_idx) = reg_map.get("tpidr_el0") {
        writeln!(
            c,
            "    if (vm.regs[{tpidr_idx}][0] == 0 && vm.fs_base != 0) {{ vm.regs[{tpidr_idx}][0] = vm.fs_base; vm.regs[{tpidr_idx}][1] = ~0ULL; }}"
        )
        .unwrap();
    }
    if let Some(&tp_idx) = reg_map.get("tp") {
        writeln!(
            c,
            "    if (vm.regs[{tp_idx}][0] == 0 && vm.fs_base != 0) {{ vm.regs[{tp_idx}][0] = vm.fs_base; vm.regs[{tp_idx}][1] = ~0ULL; }}"
        )
        .unwrap();
    }
    for &ctor_pc in &program.init_array {
        writeln!(c, "    if (!vm.exit_requested) (void)chimera_guest_call_sysv(&vm, 0x{ctor_pc:016x}ULL, 0, NULL);").unwrap();
    }
    c.push_str(
        r#"    if (vm.exit_requested) return (int)(vm.exit_code & 0xff);
    int64_t status = chimera_guest_main(&vm);
    return (int)((vm.exit_requested ? vm.exit_code : status) & 0xff);
}

#ifndef CHIMERA_BUILD_SHARED
int main(int argc, char **argv) {
    return canopus_guest_run(argc, argv, NULL);
}
#endif
"#,
    );
    c
}
