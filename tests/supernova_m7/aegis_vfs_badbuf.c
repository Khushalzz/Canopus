/* AEGIS VFS invalid guest buffer negative control: expects trap rc=125 */
#include <stdint.h>

static inline int64_t sys4(int64_t nr, int64_t a1, int64_t a2, int64_t a3, int64_t a4) {
    int64_t ret;
    register int64_t r10 __asm__("r10") = a4;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "memory");
    return ret;
}

void _start(void) {
    /* Pass unmapped guest pointer 0x0000deadbeef0000 to openat -> must trap rc=125 */
    int64_t r = sys4(257, -100, (int64_t)0x0000deadbeef0000ULL, 0, 0);
    __asm__ volatile("syscall" :: "a"(231), "D"(r == 0 ? 0 : 1) : "rcx", "r11");
    __builtin_unreachable();
}
