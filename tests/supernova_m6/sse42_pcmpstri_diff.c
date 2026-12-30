#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    uint64_t rcx;
    uint32_t flags; /* bit0=CF, bit1=PF, bit2=AF, bit3=ZF, bit4=SF, bit5=OF */
} PcmpRes;

static inline uint32_t pack_flags(uint64_t rflags) {
    uint32_t out = 0;
    if (rflags & (1ULL << 0))  out |= 1u;  /* CF */
    if (rflags & (1ULL << 2))  out |= 2u;  /* PF */
    if (rflags & (1ULL << 4))  out |= 4u;  /* AF */
    if (rflags & (1ULL << 6))  out |= 8u;  /* ZF */
    if (rflags & (1ULL << 7))  out |= 16u; /* SF */
    if (rflags & (1ULL << 11)) out |= 32u; /* OF */
    return out;
}

/* Macro to emit a concrete hardware pcmpistri with constant imm8 (0..127),
 * pre-seeding AF/PF/CF/ZF/SF/OF to 1 so we verify AF=0 and PF=0 are actively cleared! */
#define DEF_ISTRI(IMM) \
static __attribute__((noinline)) PcmpRes run_istri_##IMM(const uint8_t *a, const uint8_t *b) { \
    uint64_t rcx_out = 0xdeadbeef12345678ULL; \
    uint64_t rf = 0; \
    __asm__ volatile( \
        "movdqu (%[a]), %%xmm0\n\t" \
        "movdqu (%[b]), %%xmm1\n\t" \
        "movl $0x000000ff, %%eax\n\t" \
        "addl $0x7fffffff, %%eax\n\t" /* sets OF, SF, AF, PF */ \
        "stc\n\t" \
        "pcmpistri $" #IMM ", %%xmm1, %%xmm0\n\t" \
        "pushfq\n\t" \
        "popq %[rf]\n\t" \
        : "=c"(rcx_out), [rf]"=r"(rf) \
        : [a]"r"(a), [b]"r"(b), "0"(rcx_out) \
        : "rax", "xmm0", "xmm1", "cc", "memory" \
    ); \
    PcmpRes r = { rcx_out, pack_flags(rf) }; \
    return r; \
}

#define DEF_ESTRI32(IMM) \
static __attribute__((noinline)) PcmpRes run_estri32_##IMM(const uint8_t *a, const uint8_t *b, uint32_t la, uint32_t ld) { \
    uint64_t rcx_out = 0xdeadbeef12345678ULL; \
    uint64_t rf = 0; \
    __asm__ volatile( \
        "movdqu (%[a]), %%xmm0\n\t" \
        "movdqu (%[b]), %%xmm1\n\t" \
        "pcmpestri $" #IMM ", %%xmm1, %%xmm0\n\t" \
        "pushfq\n\t" \
        "popq %[rf]\n\t" \
        : "=c"(rcx_out), [rf]"=r"(rf) \
        : [a]"r"(a), [b]"r"(b), "a"(la), "d"(ld), "0"(rcx_out) \
        : "xmm0", "xmm1", "cc", "memory" \
    ); \
    PcmpRes r = { rcx_out, pack_flags(rf) }; \
    return r; \
}

#define DEF_ESTRI64(IMM) \
static __attribute__((noinline)) PcmpRes run_estri64_##IMM(const uint8_t *a, const uint8_t *b, uint64_t la, uint64_t ld) { \
    uint64_t rcx_out = 0xdeadbeef12345678ULL; \
    uint64_t rf = 0; \
    __asm__ volatile( \
        "movdqu (%[a]), %%xmm0\n\t" \
        "movdqu (%[b]), %%xmm1\n\t" \
        ".byte 0x66, 0x48, 0x0f, 0x3a, 0x61, 0xc1, " #IMM "\n\t" /* REX.W pcmpestri xmm0, xmm1, IMM */ \
        "pushfq\n\t" \
        "popq %[rf]\n\t" \
        : "=c"(rcx_out), [rf]"=r"(rf) \
        : [a]"r"(a), [b]"r"(b), "a"(la), "d"(ld), "0"(rcx_out) \
        : "xmm0", "xmm1", "cc", "memory" \
    ); \
    PcmpRes r = { rcx_out, pack_flags(rf) }; \
    return r; \
}

/* Instantiate ALL 128 imm8 values (0..127) covering every combination of:
 *   imm8[1:0] = {u8, u16, s8, s16}
 *   imm8[3:2] = {equal_any, ranges, equal_each, equal_ordered}
 *   imm8[5:4] = {pos, neg, masked_pos, masked_neg}
 *   imm8[6]   = {lsb, msb}
 */
#define FOR8(M, B) \
    M(B##0) M(B##1) M(B##2) M(B##3) M(B##4) M(B##5) M(B##6) M(B##7)
#define FOR16(M, H) \
    M(0x##H##0) M(0x##H##1) M(0x##H##2) M(0x##H##3) \
    M(0x##H##4) M(0x##H##5) M(0x##H##6) M(0x##H##7) \
    M(0x##H##8) M(0x##H##9) M(0x##H##a) M(0x##H##b) \
    M(0x##H##c) M(0x##H##d) M(0x##H##e) M(0x##H##f)
#define FOR128(M) \
    FOR16(M, 0) FOR16(M, 1) FOR16(M, 2) FOR16(M, 3) \
    FOR16(M, 4) FOR16(M, 5) FOR16(M, 6) FOR16(M, 7)

#define DEF_BOTH(IMM) DEF_ISTRI(IMM) DEF_ESTRI32(IMM)
FOR128(DEF_BOTH)
DEF_ESTRI64(0x0c)
DEF_ESTRI64(0x1f)
DEF_ESTRI64(0x7d)

typedef PcmpRes (*istri_fn_t)(const uint8_t *, const uint8_t *);
typedef PcmpRes (*estri32_fn_t)(const uint8_t *, const uint8_t *, uint32_t, uint32_t);

#define TBL_I(IMM) run_istri_##IMM,
#define TBL_E(IMM) run_estri32_##IMM,

static const istri_fn_t g_istri_tbl[128] = { FOR128(TBL_I) };
static const estri32_fn_t g_estri32_tbl[128] = { FOR128(TBL_E) };

static uint64_t fnv_mix(uint64_t h, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        h ^= (v >> (i * 8)) & 0xffULL;
        h *= 1099511628211ULL;
    }
    return h;
}

int main(void) {
    /* Rich corpus of boundary, signed/negative, empty, full-16, word, range, and ordered vectors */
    static const uint8_t vecs[8][16] = {
        /* 0: empty (NUL at 0) */
        { 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 },
        /* 1: short ASCII needle "abc\0..." */
        { 'a','b','c',0, 'x','y','z',0, 1,2,3,4, 5,6,7,8 },
        /* 2: haystack containing "abc" at offset 5 and partial "ab" at 14..15 */
        { 'z','z','0','1','2','a','b','c','9','8','7','6','5','4','a','b' },
        /* 3: signed/unsigned range pairs: [-10..10], ['a'..'z'], odd trailing 'A' */
        { 0xf6,0x0a, 'a','z', 'A',0, 0,0, 0,0,0,0, 0,0,0,0 },
        /* 4: signed negative bytes & high unsigned bytes */
        { 0x80,0xff,0xfe,0x00, 0x7f,0x05,0x62,0x01, 0x80,0x7f,0x00,0x00, 0xff,0x01,0x02,0x03 },
        /* 5: 16-bit words (unsigned & signed negative words) */
        { 0x00,0x80, 0xff,0xff, 0x05,0x00, 0x0a,0x00, 0x00,0x00, 0x11,0x22, 0x33,0x44, 0x55,0x66 },
        /* 6: full 16 non-NUL bytes */
        { 'a','b','c','d','e','f','g','h','i','j','k','l','m','n','o','p' },
        /* 7: near-match to 6 differing at byte 15 */
        { 'a','b','c','d','e','f','g','h','i','j','k','l','m','n','o','q' },
    };

    uint64_t h_istri = 14695981039346656037ULL;
    uint32_t istri_cases = 0;
    for (int imm = 0; imm < 128; imm++) {
        for (int i = 0; i < 8; i++) {
            for (int j = 0; j < 8; j++) {
                PcmpRes r = g_istri_tbl[imm](vecs[i], vecs[j]);
                h_istri = fnv_mix(h_istri, r.rcx);
                h_istri = fnv_mix(h_istri, (uint64_t)r.flags);
                istri_cases++;
            }
        }
    }

    static const uint32_t len_cases[7] = {
        0u, 1u, 3u, 8u, 16u, 0xfffffffdu /* -3 */, 0x80000000u /* INT32_MIN */
    };
    uint64_t h_estri32 = 14695981039346656037ULL;
    uint32_t estri32_cases = 0;
    for (int imm = 0; imm < 128; imm++) {
        for (int l1 = 0; l1 < 7; l1++) {
            for (int l2 = 0; l2 < 7; l2++) {
                PcmpRes r = g_estri32_tbl[imm](vecs[(imm + l1) & 7], vecs[(imm + l2 + 1) & 7], len_cases[l1], len_cases[l2]);
                h_estri32 = fnv_mix(h_estri32, r.rcx);
                h_estri32 = fnv_mix(h_estri32, (uint64_t)r.flags);
                estri32_cases++;
            }
        }
    }

    /* REX.W 64-bit explicit lengths including INT64_MIN */
    static const uint64_t len64_cases[5] = {
        0ULL, 3ULL, 16ULL, (uint64_t)(-5LL), 0x8000000000000000ULL /* INT64_MIN */
    };
    uint64_t h_estri64 = 14695981039346656037ULL;
    uint32_t estri64_cases = 0;
    for (int i = 0; i < 5; i++) {
        for (int j = 0; j < 5; j++) {
            PcmpRes r1 = run_estri64_0x0c(vecs[1], vecs[2], len64_cases[i], len64_cases[j]);
            PcmpRes r2 = run_estri64_0x1f(vecs[3], vecs[4], len64_cases[i], len64_cases[j]);
            PcmpRes r3 = run_estri64_0x7d(vecs[5], vecs[6], len64_cases[i], len64_cases[j]);
            h_estri64 = fnv_mix(h_estri64, r1.rcx ^ ((uint64_t)r1.flags << 32));
            h_estri64 = fnv_mix(h_estri64, r2.rcx ^ ((uint64_t)r2.flags << 32));
            h_estri64 = fnv_mix(h_estri64, r3.rcx ^ ((uint64_t)r3.flags << 32));
            estri64_cases += 3;
        }
    }

    printf("SSE42_ISTRI_CASES=%u HASH=0x%016lx\n", istri_cases, (unsigned long)h_istri);
    printf("SSE42_ESTRI32_CASES=%u HASH=0x%016lx\n", estri32_cases, (unsigned long)h_estri32);
    printf("SSE42_ESTRI64_CASES=%u HASH=0x%016lx\n", estri64_cases, (unsigned long)h_estri64);
    return 0;
}
