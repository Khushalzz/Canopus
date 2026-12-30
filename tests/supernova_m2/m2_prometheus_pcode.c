#include <stdint.h>
#include <stddef.h>

static inline long sys1(long n, long a1) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1) : "rcx", "r11", "memory");
    return r;
}
static inline long sys3(long n, long a1, long a2, long a3) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return r;
}
static void write_str(const char *s) {
    size_t n = 0; while (s[n]) n++;
    sys3(1, 1, (long)s, (long)n);
}
static void write_hex64(uint64_t v) {
    char buf[18]; buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 16; i++) {
        unsigned d = (unsigned)((v >> ((15 - i) * 4)) & 0xFULL);
        buf[2 + i] = (char)(d < 10 ? ('0' + d) : ('a' + d - 10));
    }
    sys3(1, 1, (long)buf, 18);
}

void _start(void) {
    volatile uint64_t mem64 = 0x0123456789ABCDEFULL;
    volatile uint32_t mem32 = 0x11223344U;
    uint64_t r64 = 0;
    uint32_t r32 = 0;
    uint64_t out_mem64 = 0;

    /* MOVBE load 64-bit, MOVBE store 64-bit, MOVBE load 32-bit */
    __asm__ volatile("movbeq %1, %0" : "=r"(r64) : "m"(mem64));
    __asm__ volatile("movbeq %1, %0" : "=m"(out_mem64) : "r"(r64));
    __asm__ volatile("movbel %1, %0" : "=r"(r32) : "m"(mem32));

    /* BEXTR 64-bit: extract 16 bits starting at bit 12 from 0xFEDCBA9876543210 */
    uint64_t src64 = 0xFEDCBA9876543210ULL;
    uint64_t ctrl64 = (16ULL << 8) | 12ULL;
    uint64_t bextr_res = 0;
    uint8_t bextr_zf = 0;
    __asm__ volatile(
        "bextrq %3, %2, %0\n\t"
        "setz %1"
        : "=&r"(bextr_res), "=q"(bextr_zf)
        : "r"(src64), "r"(ctrl64)
        : "cc"
    );

    /* BZHI 64-bit: zero high bits from index 20 (CF=0) and index 70 (CF=1) */
    uint64_t bzhi_lo = 0, bzhi_hi = 0;
    uint8_t bzhi_cf0 = 0, bzhi_cf1 = 0;
    uint64_t idx20 = 20, idx70 = 70;
    __asm__ volatile("bzhiq %3, %2, %0; setc %1" : "=&r"(bzhi_lo), "=q"(bzhi_cf0) : "r"(src64), "r"(idx20) : "cc");
    __asm__ volatile("bzhiq %3, %2, %0; setc %1" : "=&r"(bzhi_hi), "=q"(bzhi_cf1) : "r"(src64), "r"(idx70) : "cc");

    write_str("PROMETHEUS_PCODE movbe64="); write_hex64(r64);
    write_str(" roundtrip="); write_hex64(out_mem64);
    write_str(" movbe32="); write_hex64((uint64_t)r32);
    write_str(" bextr="); write_hex64(bextr_res);
    write_str(" bzhi20="); write_hex64(bzhi_lo);
    write_str(" bzhi70="); write_hex64(bzhi_hi);
    write_str(" flags="); write_hex64(((uint64_t)bextr_zf << 8) | ((uint64_t)bzhi_cf0 << 4) | (uint64_t)bzhi_cf1);
    write_str("\n");

    int ok = (r64 == 0xEFCDAB8967452301ULL &&
              out_mem64 == 0x0123456789ABCDEFULL &&
              r32 == 0x44332211U &&
              bextr_res == 0x6543ULL &&
              bextr_zf == 0 &&
              bzhi_lo == 0x43210ULL &&
              bzhi_cf0 == 0 &&
              bzhi_hi == src64 &&
              bzhi_cf1 == 1);
    sys1(231, ok ? 0 : 1);
}
