#include <stdint.h>

/* Exported scratch memory window hashed by both x86 ptrace oracle and AOT checkpoints */
uint64_t tv_mem[16] = {
    0x1122334455667788ULL, 0x99aabbccddeeff00ULL,
    0x0102030405060708ULL, 0xfedcba9876543210ULL,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
};

__attribute__((noinline))
uint64_t tv_mix_arith(uint64_t a, uint64_t b) {
    uint64_t x = a + b;
    uint64_t y = (x ^ (b << 5)) - (a >> 3);
    if ((int64_t)y < 0) {
        y = (y ^ 0x55aa55aa55aa55aaULL) + 0x1337ULL;
    } else {
        y = (y + 0xdeadbeefULL) ^ (x >> 7);
    }
    return y;
}

__attribute__((noinline))
uint64_t tv_loop_accum(uint64_t n) {
    uint64_t acc = 0x123456789abcdef0ULL;
    for (uint64_t i = 0; i < n; i++) {
        uint64_t v = tv_mix_arith(acc + i, tv_mem[i & 3]);
        tv_mem[4 + (i & 7)] = v;
        acc = (acc ^ v) + (i * 0x9e3779b97f4a7c15ULL);
    }
    return acc;
}

static inline void sys_exit(long code) {
    register long rax __asm__("rax") = 60;
    register long rdi __asm__("rdi") = code;
    __asm__ volatile("syscall" : "+a"(rax) : "r"(rdi) : "rcx", "r11", "memory");
    __builtin_unreachable();
}

void _start(void) {
    uint64_t r = tv_loop_accum(8);
    tv_mem[15] = r;
    sys_exit((long)(r & 0x7fULL));
}
