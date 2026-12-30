#include <stdint.h>

#define NR_mprotect   125
#define NR_mmap2      192
#define NR_exit_group 252

static inline int32_t sys1(int32_t nr, uint32_t a1) {
    int32_t ret;
    __asm__ volatile("int $0x80" : "=a"(ret) : "a"(nr), "b"(a1) : "memory");
    return ret;
}
static inline int32_t sys3(int32_t nr, uint32_t a1, uint32_t a2, uint32_t a3) {
    int32_t ret;
    __asm__ volatile("int $0x80" : "=a"(ret) : "a"(nr), "b"(a1), "c"(a2), "d"(a3) : "memory");
    return ret;
}
static inline int32_t sys6(int32_t nr, uint32_t a1, uint32_t a2, uint32_t a3, uint32_t a4, uint32_t a5, uint32_t a6) {
    int32_t ret;
    register uint32_t r_ebp __asm__("ebp") = a6;
    __asm__ volatile("int $0x80"
                     : "=a"(ret)
                     : "a"(nr), "b"(a1), "c"(a2), "d"(a3), "S"(a4), "D"(a5), "r"(r_ebp)
                     : "memory");
    return ret;
}

void _start(void) {
    /* Allocate a 32-bit page, downgrade to PROT_READ (1), then attempt a write -> must fault (rc=125). */
    uint32_t pg = (uint32_t)sys6(NR_mmap2, 0u, 4096u, 3u, 0x22u, 0xffffffffu, 0u);
    volatile uint32_t *p = (volatile uint32_t *)(uintptr_t)pg;
    *p = 0x12345678u;
    (void)sys3(NR_mprotect, pg, 4096u, 1u);
    *p = 0xdeadbeefu; /* MUST FAULT */
    (void)sys1(NR_exit_group, 0u);
    for (;;) {}
}
