#include <stdint.h>
extern uint64_t host_unlisted_secret(uint64_t x);
static inline long sys1(long n, long a1) { long r; __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1) : "rcx", "r11", "memory"); return r; }
void _start(void) {
    volatile uint64_t r = host_unlisted_secret(42ULL);
    sys1(231, (long)(r & 0x7f));
}
