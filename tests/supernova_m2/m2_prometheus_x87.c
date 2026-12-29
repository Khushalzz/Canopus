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
static void write_f80_hex(const uint8_t b[10]) {
    char buf[20];
    for (int i = 0; i < 10; i++) {
        uint8_t v = b[9 - i]; /* big-endian display of sign_exp:sig */
        unsigned hi = v >> 4, lo = v & 0xF;
        buf[2 * i]     = (char)(hi < 10 ? ('0' + hi) : ('a' + hi - 10));
        buf[2 * i + 1] = (char)(lo < 10 ? ('0' + lo) : ('a' + lo - 10));
    }
    sys3(1, 1, (long)buf, 20);
}

typedef union {
    long double ld;
    uint8_t bytes[10];
} F80Bits;

void _start(void) {
    volatile long double one = 1.0L;
    volatile long double two = 2.0L;
    volatile long double three = 3.0L;
    volatile long double a = 1.5L;
    volatile long double b = 2.25L;
    volatile long double c = 0.625L;

    F80Bits third, root2, chain;
    /* Explicit x87 instructions: fldt, fdivp, fsqrt, fmulp, faddp, fstpt */
    __asm__ volatile("fldt %1; fldt %2; fdivrp; fstpt %0" : "=m"(third.ld) : "m"(one), "m"(three) : "st");
    __asm__ volatile("fldt %1; fsqrt; fstpt %0" : "=m"(root2.ld) : "m"(two) : "st");
    __asm__ volatile("fldt %1; fldt %2; fmulp; fldt %3; faddp; fstpt %0" : "=m"(chain.ld) : "m"(a), "m"(b), "m"(c) : "st");

    write_str("PROMETHEUS_X87 third="); write_f80_hex(third.bytes);
    write_str(" sqrt2="); write_f80_hex(root2.bytes);
    write_str(" chain="); write_f80_hex(chain.bytes);
    write_str("\n");

    /* chain = 1.5 * 2.25 + 0.625 = 4.0L => se=0x4001, sig=0x8000000000000000 */
    int ok = (chain.bytes[9] == 0x40 && chain.bytes[8] == 0x01 && chain.bytes[7] == 0x80);
    sys1(231, ok ? 0 : 1);
}
