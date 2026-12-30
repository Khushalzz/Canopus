/* Operation Supernova M10 — WS1 PROMETHEUS
 * Freestanding native x86-64 silicon oracle for x86 shift/rotate semantics:
 * - Operations: SHL, SHR, SAR, ROL, ROR, RCL, RCR
 * - Widths: 8, 16, 32, 64 bits
 * - Counts: all raw 0..255 via CL + representative immediate encodings
 * - Incoming flags: both CF=0/1 and varied PF/AF/ZF/SF/OF patterns via pushfq/popfq
 * - Partial register preservation (8/16-bit) & zero-extension (32-bit)
 * - Memory destination writes & downstream ADC/SBB/SETcc consumers
 *
 * Output: deterministic binary records written to stdout (hash + per-case check),
 * compared bit-for-bit against ARM64 and RV64 AOT translations (streaming & monolithic)
 * using operation-specific architectural defined flag masks.
 */
#include <stdint.h>
#include <stddef.h>

#define FLAG_CF 0x001ULL
#define FLAG_PF 0x004ULL
#define FLAG_AF 0x010ULL
#define FLAG_ZF 0x040ULL
#define FLAG_SF 0x080ULL
#define FLAG_OF 0x800ULL
#define FLAG_ALL6 (FLAG_CF | FLAG_PF | FLAG_AF | FLAG_ZF | FLAG_SF | FLAG_OF)

static inline long sys_write(int fd, const void *buf, size_t len) {
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(1L), "D"((long)fd), "S"(buf), "d"(len)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline void sys_exit_group(int code) {
    __asm__ volatile("syscall" :: "a"(231L), "D"((long)code) : "rcx", "r11", "memory");
    for (;;) {}
}

typedef struct {
    uint64_t out_reg;
    uint64_t out_flags;
} OpRes;

static uint64_t defined_mask(int op, int width, uint8_t raw_cnt) {
    uint8_t mask = (width == 64) ? 63u : 31u;
    uint8_t cnt = raw_cnt & mask;
    if (cnt == 0) {
        return FLAG_ALL6;
    }
    if (op <= 2) {
        /* SHL=0, SHR=1, SAR=2 */
        uint64_t m = FLAG_ZF | FLAG_SF | FLAG_PF;
        if (cnt <= (uint8_t)width) {
            m |= FLAG_CF;
        }
        if (cnt == 1) {
            m |= FLAG_OF;
        }
        return m;
    } else {
        /* ROL=3, ROR=4, RCL=5, RCR=6 */
        uint64_t m = FLAG_ZF | FLAG_SF | FLAG_PF | FLAG_AF | FLAG_CF;
        if (cnt == 1) {
            m |= FLAG_OF;
        }
        return m;
    }
}

#define DEFINE_CL_OP(NAME, INSN, REG_OP) \
static __attribute__((noinline)) OpRes run_##NAME(uint64_t init_rax, uint8_t cl_val, uint64_t in_flags) { \
    OpRes r; \
    uint64_t out_v = init_rax; \
    uint64_t out_f = 0; \
    uint64_t f_set = (in_flags & FLAG_ALL6) | 0x202ULL; \
    __asm__ volatile( \
        "pushq %[fset]\n\t" \
        "popfq\n\t" \
        INSN " %%cl, " REG_OP "\n\t" \
        "pushfq\n\t" \
        "popq %[fout]\n\t" \
        : "+a"(out_v), [fout] "=&r"(out_f) \
        : "c"((uint64_t)cl_val), [fset] "r"(f_set) \
        : "cc" \
    ); \
    r.out_reg = out_v; \
    r.out_flags = out_f & FLAG_ALL6; \
    return r; \
}

DEFINE_CL_OP(shl8,  "shlb", "%%al")
DEFINE_CL_OP(shl16, "shlw", "%%ax")
DEFINE_CL_OP(shl32, "shll", "%%eax")
DEFINE_CL_OP(shl64, "shlq", "%%rax")

DEFINE_CL_OP(shr8,  "shrb", "%%al")
DEFINE_CL_OP(shr16, "shrw", "%%ax")
DEFINE_CL_OP(shr32, "shrl", "%%eax")
DEFINE_CL_OP(shr64, "shrq", "%%rax")

DEFINE_CL_OP(sar8,  "sarb", "%%al")
DEFINE_CL_OP(sar16, "sarw", "%%ax")
DEFINE_CL_OP(sar32, "sarl", "%%eax")
DEFINE_CL_OP(sar64, "sarq", "%%rax")

DEFINE_CL_OP(rol8,  "rolb", "%%al")
DEFINE_CL_OP(rol16, "rolw", "%%ax")
DEFINE_CL_OP(rol32, "roll", "%%eax")
DEFINE_CL_OP(rol64, "rolq", "%%rax")

DEFINE_CL_OP(ror8,  "rorb", "%%al")
DEFINE_CL_OP(ror16, "rorw", "%%ax")
DEFINE_CL_OP(ror32, "rorl", "%%eax")
DEFINE_CL_OP(ror64, "rorq", "%%rax")

DEFINE_CL_OP(rcl8,  "rclb", "%%al")
DEFINE_CL_OP(rcl16, "rclw", "%%ax")
DEFINE_CL_OP(rcl32, "rcll", "%%eax")
DEFINE_CL_OP(rcl64, "rclq", "%%rax")

DEFINE_CL_OP(rcr8,  "rcrb", "%%al")
DEFINE_CL_OP(rcr16, "rcrw", "%%ax")
DEFINE_CL_OP(rcr32, "rcrl", "%%eax")
DEFINE_CL_OP(rcr64, "rcrq", "%%rax")

/* Representative immediate encodings (0, 1, 7, 8, 9, 16, 17, 31, 32, 63, 64, 255) */
#define DEFINE_IMM_OP(NAME, INSN, IMM, REG_OP) \
static __attribute__((noinline)) OpRes run_imm_##NAME##_##IMM(uint64_t init_rax, uint64_t in_flags) { \
    OpRes r; \
    uint64_t out_v = init_rax; \
    uint64_t out_f = 0; \
    uint64_t f_set = (in_flags & FLAG_ALL6) | 0x202ULL; \
    __asm__ volatile( \
        "pushq %[fset]\n\t" \
        "popfq\n\t" \
        INSN " $" #IMM ", " REG_OP "\n\t" \
        "pushfq\n\t" \
        "popq %[fout]\n\t" \
        : "+a"(out_v), [fout] "=&r"(out_f) \
        : [fset] "r"(f_set) \
        : "cc" \
    ); \
    r.out_reg = out_v; \
    r.out_flags = out_f & FLAG_ALL6; \
    return r; \
}

DEFINE_IMM_OP(shl64, "shlq", 0, "%%rax")
DEFINE_IMM_OP(shl64, "shlq", 1, "%%rax")
DEFINE_IMM_OP(shl64, "shlq", 63, "%%rax")
DEFINE_IMM_OP(shl64, "shlq", 64, "%%rax")
DEFINE_IMM_OP(shl32, "shll", 0, "%%eax")
DEFINE_IMM_OP(shl32, "shll", 1, "%%eax")
DEFINE_IMM_OP(shl32, "shll", 31, "%%eax")
DEFINE_IMM_OP(shl32, "shll", 32, "%%eax")
DEFINE_IMM_OP(shr16, "shrw", 1, "%%ax")
DEFINE_IMM_OP(shr16, "shrw", 16, "%%ax")
DEFINE_IMM_OP(sar8,  "sarb", 1, "%%al")
DEFINE_IMM_OP(sar8,  "sarb", 7, "%%al")
DEFINE_IMM_OP(sar8,  "sarb", 8, "%%al")
DEFINE_IMM_OP(rol8,  "rolb", 8, "%%al")
DEFINE_IMM_OP(ror16, "rorw", 1, "%%ax")
DEFINE_IMM_OP(rcl8,  "rclb", 9, "%%al")
DEFINE_IMM_OP(rcr16, "rcrw", 17, "%%ax")
DEFINE_IMM_OP(shl64, "shlq", 255, "%%rax")

/* Memory destination shift/rotate + downstream ADC/SBB/SETcc */
static __attribute__((noinline)) uint64_t run_mem_and_downstream(uint64_t seed, uint8_t cl_val, uint64_t in_flags) {
    uint64_t mem64 = seed;
    uint32_t mem32 = (uint32_t)seed;
    uint16_t mem16 = (uint16_t)seed;
    uint8_t  mem8  = (uint8_t)seed;
    uint64_t f_set = (in_flags & FLAG_ALL6) | 0x202ULL;
    uint64_t acc = 0;

    /* 1. shlq %cl, mem64 followed immediately by adcq + setc + setz */
    uint64_t adc_r = 0x100ULL;
    uint8_t sc = 0, sz = 0;
    __asm__ volatile(
        "pushq %[fset]\n\t"
        "popfq\n\t"
        "shlq %%cl, %[m]\n\t"
        "setc %[sc]\n\t"
        "setz %[sz]\n\t"
        "adcq $0x10, %[adcr]\n\t"
        : [m] "+m"(mem64), [sc] "=q"(sc), [sz] "=q"(sz), [adcr] "+r"(adc_r)
        : "c"((uint64_t)cl_val), [fset] "r"(f_set)
        : "cc"
    );
    acc ^= mem64 ^ (adc_r << 3) ^ ((uint64_t)sc << 57) ^ ((uint64_t)sz << 58);

    /* 2. shrq %cl, mem32 followed by sbbq */
    uint64_t sbb_r = 0x200ULL;
    __asm__ volatile(
        "pushq %[fset]\n\t"
        "popfq\n\t"
        "shrl %%cl, %[m]\n\t"
        "sbbq $0x5, %[sbbr]\n\t"
        : [m] "+m"(mem32), [sbbr] "+r"(sbb_r)
        : "c"((uint64_t)cl_val), [fset] "r"(f_set)
        : "cc"
    );
    acc ^= ((uint64_t)mem32 << 11) ^ (sbb_r << 5);

    /* 3. sarw %cl, mem16 and rclb %cl, mem8 */
    uint8_t ss = 0, sp = 0;
    __asm__ volatile(
        "pushq %[fset]\n\t"
        "popfq\n\t"
        "sarw %%cl, %[m]\n\t"
        "sets %[ss]\n\t"
        "setp %[sp]\n\t"
        : [m] "+m"(mem16), [ss] "=q"(ss), [sp] "=q"(sp)
        : "c"((uint64_t)cl_val), [fset] "r"(f_set)
        : "cc"
    );
    acc ^= ((uint64_t)mem16 << 23) ^ ((uint64_t)ss << 59) ^ ((uint64_t)sp << 60);

    uint64_t adc2 = 0x300ULL;
    __asm__ volatile(
        "pushq %[fset]\n\t"
        "popfq\n\t"
        "rclb %%cl, %[m]\n\t"
        "adcq $0, %[a2]\n\t"
        : [m] "+m"(mem8), [a2] "+r"(adc2)
        : "c"((uint64_t)cl_val), [fset] "r"(f_set)
        : "cc"
    );
    acc ^= ((uint64_t)mem8 << 37) ^ adc2;
    return acc;
}

static inline uint64_t mix64(uint64_t h, uint64_t x) {
    h ^= x;
    h *= 0x100000001b3ULL;
    return h;
}

static OpRes dispatch_cl(int op, int w_idx, uint64_t val, uint8_t cl, uint64_t inf) {
    switch (op * 4 + w_idx) {
        case  0: return run_shl8(val, cl, inf);
        case  1: return run_shl16(val, cl, inf);
        case  2: return run_shl32(val, cl, inf);
        case  3: return run_shl64(val, cl, inf);
        case  4: return run_shr8(val, cl, inf);
        case  5: return run_shr16(val, cl, inf);
        case  6: return run_shr32(val, cl, inf);
        case  7: return run_shr64(val, cl, inf);
        case  8: return run_sar8(val, cl, inf);
        case  9: return run_sar16(val, cl, inf);
        case 10: return run_sar32(val, cl, inf);
        case 11: return run_sar64(val, cl, inf);
        case 12: return run_rol8(val, cl, inf);
        case 13: return run_rol16(val, cl, inf);
        case 14: return run_rol32(val, cl, inf);
        case 15: return run_rol64(val, cl, inf);
        case 16: return run_ror8(val, cl, inf);
        case 17: return run_ror16(val, cl, inf);
        case 18: return run_ror32(val, cl, inf);
        case 19: return run_ror64(val, cl, inf);
        case 20: return run_rcl8(val, cl, inf);
        case 21: return run_rcl16(val, cl, inf);
        case 22: return run_rcl32(val, cl, inf);
        case 23: return run_rcl64(val, cl, inf);
        case 24: return run_rcr8(val, cl, inf);
        case 25: return run_rcr16(val, cl, inf);
        case 26: return run_rcr32(val, cl, inf);
        default: return run_rcr64(val, cl, inf);
    }
}

void __attribute__((noinline, used)) oracle_main(void) {
    /* Per-op, per-width FNV-1a hashes (7*4 = 28 u64s) + imm hash + mem/downstream hash + total cases = 31 u64s */
    uint64_t digest[32];
    for (int i = 0; i < 32; i++) digest[i] = 0xcbf29ce484222325ULL;

    static const uint64_t vals[3] = {
        0xdeadbeef8123c5a5ULL,
        0x7fff80017f808001ULL,
        0x0123456700000000ULL,
    };
    /* Varied incoming flag patterns covering both CF=0 and CF=1, plus AF/PF/ZF/SF/OF variations */
    static const uint64_t in_flags_tbl[4] = {
        0x000ULL,
        FLAG_CF | FLAG_AF | FLAG_OF,
        FLAG_PF | FLAG_ZF | FLAG_SF,
        FLAG_ALL6,
    };
    static const int widths[4] = { 8, 16, 32, 64 };

    uint64_t total_cases = 0;
    for (int op = 0; op < 7; op++) {
        for (int wi = 0; wi < 4; wi++) {
            int w = widths[wi];
            uint64_t h = 0xcbf29ce484222325ULL;
            for (int c = 0; c < 256; c++) {
                uint64_t dmask = defined_mask(op, w, (uint8_t)c);
                for (int vi = 0; vi < 3; vi++) {
                    for (int fi = 0; fi < 4; fi++) {
                        OpRes r = dispatch_cl(op, wi, vals[vi], (uint8_t)c, in_flags_tbl[fi]);
                        h = mix64(h, r.out_reg);
                        h = mix64(h, r.out_flags & dmask);
                        total_cases++;
                    }
                }
            }
            digest[op * 4 + wi] = h;
        }
    }

    /* Immediate encodings */
    uint64_t h_imm = 0xcbf29ce484222325ULL;
    for (int vi = 0; vi < 3; vi++) {
        for (int fi = 0; fi < 4; fi++) {
            uint64_t v = vals[vi];
            uint64_t f = in_flags_tbl[fi];
            OpRes r;
            r = run_imm_shl64_0(v, f);   h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(0, 64, 0));
            r = run_imm_shl64_1(v, f);   h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(0, 64, 1));
            r = run_imm_shl64_63(v, f);  h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(0, 64, 63));
            r = run_imm_shl64_64(v, f);  h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(0, 64, 64));
            r = run_imm_shl32_0(v, f);   h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(0, 32, 0));
            r = run_imm_shl32_1(v, f);   h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(0, 32, 1));
            r = run_imm_shl32_31(v, f);  h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(0, 32, 31));
            r = run_imm_shl32_32(v, f);  h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(0, 32, 32));
            r = run_imm_shr16_1(v, f);   h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(1, 16, 1));
            r = run_imm_shr16_16(v, f);  h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(1, 16, 16));
            r = run_imm_sar8_1(v, f);    h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(2, 8, 1));
            r = run_imm_sar8_7(v, f);    h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(2, 8, 7));
            r = run_imm_sar8_8(v, f);    h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(2, 8, 8));
            r = run_imm_rol8_8(v, f);    h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(3, 8, 8));
            r = run_imm_ror16_1(v, f);   h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(4, 16, 1));
            r = run_imm_rcl8_9(v, f);    h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(5, 8, 9));
            r = run_imm_rcr16_17(v, f);  h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(6, 16, 17));
            r = run_imm_shl64_255(v, f); h_imm = mix64(mix64(h_imm, r.out_reg), r.out_flags & defined_mask(0, 64, 255));
            total_cases += 18;
        }
    }
    digest[28] = h_imm;

    /* Memory operands + downstream ADC/SBB/SETcc */
    uint64_t h_mem = 0xcbf29ce484222325ULL;
    static const uint8_t mem_cnts[12] = { 0, 1, 2, 7, 8, 9, 15, 16, 31, 32, 63, 64 };
    for (int ci = 0; ci < 12; ci++) {
        for (int vi = 0; vi < 3; vi++) {
            for (int fi = 0; fi < 4; fi++) {
                h_mem = mix64(h_mem, run_mem_and_downstream(vals[vi], mem_cnts[ci], in_flags_tbl[fi]));
                total_cases++;
            }
        }
    }
    digest[29] = h_mem;
    digest[30] = total_cases;
    digest[31] = 0x50524f4d31305f4fULL; /* "PROM10_O" */

    sys_write(1, digest, sizeof(digest));
    sys_exit_group(0);
}

void __attribute__((naked)) _start(void) { __asm__ volatile("andq $-16, %rsp\n\tcall oracle_main\n\t"); }
