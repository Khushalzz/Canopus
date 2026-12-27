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

use chimera_ir::Program;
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
        r#"/* Generated Chimera Cranelift AOT Runtime Support (AArch64) */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <math.h>
#include <unistd.h>
#include <sys/uio.h>

#define CHIMERA_ARENA_BASE 0x0000600000000000ULL
#define CHIMERA_ARENA_SIZE (16U * 1024U * 1024U)
#define CHIMERA_SHADOW_MAX 4096U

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
} ChimeraVm;

typedef struct {
    uint64_t vaddr;
    uint64_t memsz;
    uint8_t  flags; /* PF_R=4, PF_W=2, PF_X=1 */
    uint8_t *data;
} ChimeraSeg;

extern int64_t chimera_guest_main(ChimeraVm *vm);

void chimera_rt_fault(int64_t code, uint64_t pc, const char *msg) {
    if (code == 124 && msg) {
        fprintf(stderr, "CHIMERA: unimplemented %s at guest 0x%llx\n", msg, (unsigned long long)pc);
        _exit(124);
    }
    if (msg) {
        fprintf(stderr, "CHIMERA: guest fault at 0x%llx: %s\n", (unsigned long long)pc, msg);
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

    let seg_count = program.segments.len();
    writeln!(c, "#define CHIMERA_SEG_COUNT {seg_count}").unwrap();
    writeln!(c, "static ChimeraSeg chimera_segs[{}];", seg_count.max(1)).unwrap();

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
    if (vm->arena_mem && addr >= CHIMERA_ARENA_BASE && (addr - CHIMERA_ARENA_BASE) + len <= vm->arena_used) {
        return vm->arena_mem + (addr - CHIMERA_ARENA_BASE);
    }
    chimera_rt_fault(125, pc, "unmapped guest memory access");
    return NULL;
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
    uint64_t old = chimera_rt_load(vm, addr, size, pc);
    uint64_t nw = old;
    switch (op_id) {
        case 0: nw = src; break;         /* xchg */
        case 1: nw = old + src; break;   /* add */
        case 2: nw = old - src; break;   /* sub */
        case 3: nw = old & src; break;   /* and */
        case 4: nw = old | src; break;   /* or */
        case 5: nw = old ^ src; break;   /* xor */
    }
    chimera_rt_store(vm, addr, size, nw, pc);
    return old;
}

uint64_t chimera_rt_cmpxchg(ChimeraVm *vm, uint64_t addr, uint64_t expected, uint64_t desired, uint64_t size, uint64_t pc, uint64_t *exch_out) {
    uint64_t cur = chimera_rt_load(vm, addr, size, pc);
    if (cur == expected) {
        chimera_rt_store(vm, addr, size, desired, pc);
        *exch_out = 1;
    } else {
        *exch_out = 0;
    }
    return cur;
}

void chimera_rt_cmpxchg128(ChimeraVm *vm, uint64_t addr, uint64_t exp_lo, uint64_t exp_hi, uint64_t des_lo, uint64_t des_hi, uint64_t pc, uint64_t *out3) {
    if (addr & 15ULL) chimera_rt_fault(125, pc, "unaligned cmpxchg16b");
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

void chimera_rt_vshuffle(uint8_t *dst, const uint8_t *lhs, const uint8_t *rhs, uint32_t kind, uint32_t width, uint32_t imm8) {
    memset(dst, 0, 32);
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

int64_t chimera_rt_syscall(ChimeraVm *vm, uint64_t svc_id, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t pc) {
    (void)a3; (void)a4; (void)a5;
    switch (svc_id) {
        case 1: { /* write(fd, buf, len) */
            if (a0 != 1 && a0 != 2) return -9;
            if (a2 == 0) return 0;
            if (a2 > 0x400000ULL || vm->output_bytes + a2 > 0x400000ULL) return -12;
            uint8_t *p = chimera_map_checked(vm, a1, a2, 0, pc);
            ssize_t w = write((int)a0, p, (size_t)a2);
            if (w > 0) vm->output_bytes += (uint64_t)w;
            return (int64_t)w;
        }
        case 2: { /* read(fd, buf, len) */
            if (a0 != 0) return -9;
            if (a2 == 0) return 0;
            uint8_t *p = chimera_map_checked(vm, a1, a2, 1, pc);
            return (int64_t)read(0, p, (size_t)a2);
        }
        case 3: { /* mmap_anon */
            if (a1 == 0 || a1 > CHIMERA_ARENA_SIZE) return -22;
            uint64_t sz = (a1 + 4095ULL) & ~4095ULL;
            if (vm->arena_used + sz > CHIMERA_ARENA_SIZE) return -12;
            if (!vm->arena_mem) vm->arena_mem = (uint8_t *)calloc(1, CHIMERA_ARENA_SIZE);
            uint64_t res = CHIMERA_ARENA_BASE + vm->arena_used;
            vm->arena_used += sz;
            return (int64_t)res;
        }
        case 4: { /* arch_prctl */
            if (a0 == 0x1002ULL) { vm->fs_base = a1; return 0; }
            if (a0 == 0x1003ULL) { chimera_rt_store(vm, a1, 8, vm->fs_base, pc); return 0; }
            return -22;
        }
        case 5: return 1; /* set_tid_address / getpid */
        case 6: return 0; /* munmap / close / rt_sigaction / rt_sigprocmask */
        default:
            chimera_rt_fault(124, pc, "service");
            return -38;
    }
}

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    static ChimeraVm vm;
    memset(&vm, 0, sizeof(vm));
    vm.mxcsr = 0x1F80U;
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

    c.push_str(
        r#"    int64_t status = chimera_guest_main(&vm);
    return (int)(status & 0xff);
}
"#,
    );
    c
}
