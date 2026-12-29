#include <stddef.h>
#include <stdint.h>
extern uint64_t host_compute_and_callback(uint64_t, uint64_t, double, uint8_t *, size_t, uint64_t (*)(uint64_t, void *), void *);
static inline long sys1(long n, long a1) { long r; __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1) : "rcx", "r11", "memory"); return r; }
static inline long sys3(long n, long a1, long a2, long a3) { long r; __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory"); return r; }
static inline long sys6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
    long r; register long r10 __asm__("r10") = a4; register long r8 __asm__("r8") = a5; register long r9 __asm__("r9") = a6;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory"); return r;
}
void _start(void) {
    uint8_t *buf = (uint8_t *)sys6(9, 0, 4096, 3, 0x22, -1, 0);
    sys3(10, (long)buf, 4096, 1 /*PROT_READ only*/);
    (void)host_compute_and_callback(1, 2, 1.0, buf, 8, NULL, NULL);
    sys1(231, 0);
}
