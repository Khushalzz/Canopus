#include <stdint.h>

#define SYS_mmap       9
#define SYS_mprotect  10
#define SYS_exit_group 231
#define PROT_READ      1
#define PROT_WRITE     2
#define MAP_PRIVATE    0x02
#define MAP_ANONYMOUS  0x20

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
static inline long sys6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
    long r;
    register long r10 __asm__("r10") = a4;
    register long r8  __asm__("r8")  = a5;
    register long r9  __asm__("r9")  = a6;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return r;
}

void _start(void) {
    volatile uint64_t *p = (volatile uint64_t *)sys6(
        SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
    );
    p[0] = 0x42ULL;
    sys3(SYS_mprotect, (long)p, 4096, PROT_READ);
    uint64_t v = p[0];
    if (v != 0x42ULL) sys1(SYS_exit_group, 2);
    /* Must fault / be rejected by AEGIS read-only page check */
    p[0] = 0x99ULL;
    sys1(SYS_exit_group, 0);
}
