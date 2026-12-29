#include <stdint.h>
#include <stddef.h>

#define SYS_write       1
#define SYS_mmap        9
#define SYS_mprotect   10
#define SYS_munmap     11
#define SYS_clone      56
#define SYS_exit       60
#define SYS_arch_prctl 158
#define SYS_gettid     186
#define SYS_futex      202
#define SYS_exit_group 231

#define ARCH_SET_FS    0x1002
#define PROT_READ      1
#define PROT_WRITE     2
#define MAP_PRIVATE    0x02
#define MAP_ANONYMOUS  0x20
#define FUTEX_WAIT     0
#define FUTEX_WAKE     1

#define CLONE_VM             0x00000100ULL
#define CLONE_FS             0x00000200ULL
#define CLONE_FILES          0x00000400ULL
#define CLONE_SIGHAND        0x00000800ULL
#define CLONE_THREAD         0x00010000ULL
#define CLONE_SETTLS         0x00080000ULL
#define CLONE_PARENT_SETTID  0x00100000ULL
#define CLONE_CHILD_CLEARTID 0x00200000ULL
#define CLONE_CHILD_SETTID   0x01000000ULL

static inline long sys1(long n, long a1) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1) : "rcx", "r11", "memory");
    return r;
}
static inline long sys2(long n, long a1, long a2) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
    return r;
}
static inline long sys3(long n, long a1, long a2, long a3) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return r;
}
static inline long sys4(long n, long a1, long a2, long a3, long a4) {
    long r;
    register long r10 __asm__("r10") = a4;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "memory");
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

static inline uint64_t read_fs0(void) {
    uint64_t v;
    __asm__ volatile("movq %%fs:0, %0" : "=r"(v));
    return v;
}

typedef struct {
    volatile uint32_t ready_count;
    volatile uint32_t go_flag;
    volatile uint32_t atomic_sum;
    volatile uint32_t ctid[2];
    volatile uint32_t ptid[2];
    volatile uint64_t tls_seen[2];
    volatile uint64_t alloc_val[2];
    volatile uint32_t tid_seen[2];
} SharedState;

static SharedState *g_shared;

static void write_str(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    sys3(SYS_write, 1, (long)s, (long)n);
}

static void write_hex64(uint64_t v) {
    char buf[18];
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 16; i++) {
        unsigned d = (unsigned)((v >> ((15 - i) * 4)) & 0xFULL);
        buf[2 + i] = (char)(d < 10 ? ('0' + d) : ('a' + d - 10));
    }
    sys3(SYS_write, 1, (long)buf, 18);
}

static void write_u32(uint32_t v) {
    char buf[16];
    int i = 15;
    if (v == 0) {
        buf[i--] = '0';
    } else {
        while (v > 0) {
            buf[i--] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    sys3(SYS_write, 1, (long)(buf + i + 1), 15 - i);
}

static void __attribute__((noinline)) worker_body(int idx) {
    uint64_t my_tls = read_fs0();
    g_shared->tls_seen[idx] = my_tls;
    g_shared->tid_seen[idx] = (uint32_t)sys1(SYS_gettid, 0);

    /* Allocate a private 4 KiB page from the shared guest allocator */
    uint64_t *page = (uint64_t *)sys6(
        SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
    );
    page[0] = my_tls ^ 0x1122334455667788ULL;
    g_shared->alloc_val[idx] = page[0];

    /* Signal ready and wake main via futex */
    uint32_t r = __atomic_add_fetch(&g_shared->ready_count, 1U, __ATOMIC_SEQ_CST);
    if (r == 2U) {
        sys4(SYS_futex, (long)&g_shared->ready_count, FUTEX_WAKE, 1, 0);
    }

    /* Wait for main to set go_flag == 1 */
    while (__atomic_load_n(&g_shared->go_flag, __ATOMIC_ACQUIRE) == 0U) {
        sys4(SYS_futex, (long)&g_shared->go_flag, FUTEX_WAIT, 0, 0);
    }

    /* Concurrent atomic increments */
    for (int i = 0; i < 1000; i++) {
        __atomic_add_fetch(&g_shared->atomic_sum, 1U, __ATOMIC_SEQ_CST);
    }

    /* Unmap private page */
    sys2(SYS_munmap, (long)page, 4096);
    sys1(SYS_exit, 0);
}

static long spawn_worker(void *stack_top, void *tls_block, volatile uint32_t *ptid, volatile uint32_t *ctid, int idx) {
    uint64_t flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
                     CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
    long r = sys6(SYS_clone, (long)flags, (long)stack_top, (long)ptid, (long)ctid, (long)tls_block, 0);
    if (r == 0) {
        worker_body(idx);
    }
    return r;
}

void _start(void) {
    /* Shared state page */
    g_shared = (SharedState *)sys6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    /* Main thread TLS */
    uint64_t *main_tls = (uint64_t *)sys6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    main_tls[0] = 0xCAFE0000ULL;
    sys2(SYS_arch_prctl, ARCH_SET_FS, (long)main_tls);

    /* Worker stacks and TLS blocks */
    uint8_t *stk0 = (uint8_t *)sys6(SYS_mmap, 0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *stk1 = (uint8_t *)sys6(SYS_mmap, 0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint64_t *tls0 = (uint64_t *)sys6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint64_t *tls1 = (uint64_t *)sys6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    tls0[0] = 0xCAFE0001ULL;
    tls1[0] = 0xCAFE0002ULL;

    g_shared->ctid[0] = 1U;
    g_shared->ctid[1] = 1U;
    spawn_worker(stk0 + 65536 - 16, tls0, &g_shared->ptid[0], &g_shared->ctid[0], 0);
    spawn_worker(stk1 + 65536 - 16, tls1, &g_shared->ptid[1], &g_shared->ctid[1], 1);

    /* Wait until both workers are ready */
    while (1) {
        uint32_t cur = __atomic_load_n(&g_shared->ready_count, __ATOMIC_ACQUIRE);
        if (cur >= 2U) break;
        sys4(SYS_futex, (long)&g_shared->ready_count, FUTEX_WAIT, (long)cur, 0);
    }

    /* Release workers */
    __atomic_store_n(&g_shared->go_flag, 1U, __ATOMIC_RELEASE);
    sys4(SYS_futex, (long)&g_shared->go_flag, FUTEX_WAKE, 2, 0);

    /* Join both workers via CLONE_CHILD_CLEARTID futex */
    for (int i = 0; i < 2; i++) {
        while (1) {
            uint32_t v = __atomic_load_n(&g_shared->ctid[i], __ATOMIC_ACQUIRE);
            if (v == 0U) break;
            sys4(SYS_futex, (long)&g_shared->ctid[i], FUTEX_WAIT, (long)v, 0);
        }
    }

    uint64_t mtls = read_fs0();
    int alloc_ok = (g_shared->alloc_val[0] == (0xCAFE0001ULL ^ 0x1122334455667788ULL)) &&
                   (g_shared->alloc_val[1] == (0xCAFE0002ULL ^ 0x1122334455667788ULL));
    int distinct_tids = (g_shared->tid_seen[0] != g_shared->tid_seen[1]) &&
                        (g_shared->tid_seen[0] != (uint32_t)sys1(SYS_gettid, 0));

    write_str("AEGIS_E2E main_tls="); write_hex64(mtls);
    write_str(" w0_tls="); write_hex64(g_shared->tls_seen[0]);
    write_str(" w1_tls="); write_hex64(g_shared->tls_seen[1]);
    write_str(" sum="); write_u32(g_shared->atomic_sum);
    write_str(" alloc_ok="); write_u32((uint32_t)alloc_ok);
    write_str(" distinct_tids="); write_u32((uint32_t)distinct_tids);
    write_str("\n");

    int ok = (mtls == 0xCAFE0000ULL &&
              g_shared->tls_seen[0] == 0xCAFE0001ULL &&
              g_shared->tls_seen[1] == 0xCAFE0002ULL &&
              g_shared->atomic_sum == 2000U &&
              alloc_ok && distinct_tids);
    sys1(SYS_exit_group, ok ? 0 : 1);
}
