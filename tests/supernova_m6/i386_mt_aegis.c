#include <stdint.h>

/* Linux i386 syscall numbers */
#define NR_exit            1
#define NR_write           4
#define NR_clone           120
#define NR_mprotect        125
#define NR_mmap2           192
#define NR_gettid          224
#define NR_futex           240
#define NR_set_thread_area 243
#define NR_exit_group      252

#define CLONE_VM            0x00000100u
#define CLONE_FS            0x00000200u
#define CLONE_FILES         0x00000400u
#define CLONE_SIGHAND       0x00000800u
#define CLONE_THREAD        0x00010000u
#define CLONE_SETTLS        0x00080000u
#define CLONE_PARENT_SETTID 0x00100000u
#define CLONE_CHILD_CLEARTID 0x00200000u
#define CLONE_CHILD_SETTID  0x01000000u

#define FUTEX_WAIT 0u
#define FUTEX_WAKE 1u

struct user_desc_i386 {
    uint32_t entry_number;
    uint32_t base_addr;
    uint32_t limit;
    uint32_t flags;
};

struct timespec32 {
    int32_t tv_sec;
    int32_t tv_nsec;
};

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
static inline int32_t sys4(int32_t nr, uint32_t a1, uint32_t a2, uint32_t a3, uint32_t a4) {
    int32_t ret;
    __asm__ volatile("int $0x80" : "=a"(ret) : "a"(nr), "b"(a1), "c"(a2), "d"(a3), "S"(a4) : "memory");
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

static void write_str(const char *s) {
    uint32_t n = 0;
    while (s[n]) n++;
    (void)sys3(NR_write, 1u, (uint32_t)(uintptr_t)s, n);
}

static void write_hex32(uint32_t v) {
    char buf[10];
    static const char hex[] = "0123456789abcdef";
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 8; i++) {
        buf[2 + i] = hex[(v >> (28 - 4 * i)) & 0xfu];
    }
    (void)sys3(NR_write, 1u, (uint32_t)(uintptr_t)buf, 10u);
}

static void write_i32(int32_t v) {
    char buf[16];
    uint32_t pos = 0;
    uint32_t u;
    if (v < 0) {
        buf[pos++] = '-';
        u = (uint32_t)(-(v + 1)) + 1u;
    } else {
        u = (uint32_t)v;
    }
    char tmp[12];
    uint32_t t = 0;
    do {
        tmp[t++] = (char)('0' + (u % 10u));
        u /= 10u;
    } while (u);
    while (t--) buf[pos++] = tmp[t];
    (void)sys3(NR_write, 1u, (uint32_t)(uintptr_t)buf, pos);
}

static inline uint32_t read_gs0(void) {
    uint32_t v;
    __asm__ volatile("movl %%gs:0, %0" : "=r"(v));
    return v;
}

static inline uint32_t atomic_add_u32(volatile uint32_t *ptr, uint32_t delta) {
    uint32_t prev = delta;
    __asm__ volatile("lock xaddl %0, %1" : "+r"(prev), "+m"(*ptr) : : "memory");
    return prev + delta;
}

typedef uint32_t (*cb_fn_t)(uint32_t, uint32_t);

static uint32_t __attribute__((noinline)) cb_worker_a(uint32_t x, uint32_t tls_tag) {
    return (x * 7u + 3u) ^ tls_tag;
}

static uint32_t __attribute__((noinline)) cb_worker_b(uint32_t x, uint32_t tls_tag) {
    return (x * 13u + 5u) ^ tls_tag;
}

struct worker_arg {
    uint32_t id;
    uint32_t iters;
    cb_fn_t  cb;
    uint32_t *slab;
};

static volatile uint32_t g_shared_sum = 0;
static volatile uint32_t g_tls_ok = 0;
static volatile uint32_t g_ctid[2] = { 1u, 1u };
static volatile uint32_t g_ptid[2] = { 0u, 0u };
static volatile uint32_t g_futex_tmo_word = 42u;
static uint32_t g_tls_blocks[3][16] __attribute__((aligned(16)));
static struct user_desc_i386 g_udesc[3];
static struct worker_arg g_wargs[2];

void __attribute__((used, noinline)) worker_entry(struct worker_arg *arg) {
    uint32_t my_tag = read_gs0();
    uint32_t expected_tag = 0xA000u + arg->id;
    uint32_t local_acc = 0;
    for (uint32_t i = 1; i <= arg->iters; i++) {
        uint32_t v = arg->cb(i, my_tag);
        arg->slab[(arg->id - 1u) * 32u + (i & 31u)] = v;
        local_acc += v;
    }
    if (read_gs0() == expected_tag) {
        (void)atomic_add_u32(&g_tls_ok, 1u);
    }
    (void)atomic_add_u32(&g_shared_sum, local_acc);
    (void)sys1(NR_exit, 0u);
    for (;;) {}
}

/* Spawn i386 thread via int 0x80 clone: child returns eax=0 with esp=child_stack
 * where [child_stack] holds `worker_arg *`. */
static int32_t __attribute__((noinline)) spawn_i386_thread(
    uint32_t flags,
    uint32_t child_stack_top,
    volatile uint32_t *ptid,
    struct user_desc_i386 *udesc,
    volatile uint32_t *ctid,
    struct worker_arg *arg
) {
    uint32_t *sp = (uint32_t *)(uintptr_t)(child_stack_top & ~15u);
    sp -= 4;
    sp[0] = (uint32_t)(uintptr_t)arg;
    uint32_t child_sp = (uint32_t)(uintptr_t)sp;
    int32_t ret;
    __asm__ volatile(
        "int $0x80\n\t"
        "testl %%eax, %%eax\n\t"
        "jnz 1f\n\t"
        "movl (%%esp), %%eax\n\t"
        "pushl %%eax\n\t"
        "call worker_entry\n\t"
        "1:\n\t"
        : "=a"(ret)
        : "a"(NR_clone),
          "b"(flags),
          "c"(child_sp),
          "d"((uint32_t)(uintptr_t)ptid),
          "S"((uint32_t)(uintptr_t)udesc),
          "D"((uint32_t)(uintptr_t)ctid)
        : "memory", "cc"
    );
    return ret;
}

void _start(void) {
    /* 1. Main thread TLS via set_thread_area */
    g_tls_blocks[0][0] = 0x5000u;
    g_udesc[0].entry_number = 0xffffffffu;
    g_udesc[0].base_addr = (uint32_t)(uintptr_t)&g_tls_blocks[0][0];
    g_udesc[0].limit = 0xfffffu;
    g_udesc[0].flags = 0x51u; /* seg_32bit | limit_in_pages | useable */
    int32_t sta_rc = sys1(NR_set_thread_area, (uint32_t)(uintptr_t)&g_udesc[0]);
    uint16_t gs_sel = (uint16_t)((g_udesc[0].entry_number << 3) | 3u);
    __asm__ volatile("movw %0, %%gs" : : "r"(gs_sel));
    uint32_t main_tls = read_gs0();

    /* 2. Allocate 32-bit stacks + shared slab via mmap2 (must fit in 32-bit pointers!) */
    uint32_t stack0 = (uint32_t)sys6(NR_mmap2, 0u, 65536u, 3u, 0x22u, 0xffffffffu, 0u);
    uint32_t stack1 = (uint32_t)sys6(NR_mmap2, 0u, 65536u, 3u, 0x22u, 0xffffffffu, 0u);
    uint32_t slab_va = (uint32_t)sys6(NR_mmap2, 0u, 4096u, 3u, 0x22u, 0xffffffffu, 0u);

    /* 3. Verify 32-bit futex timeout returns -ETIMEDOUT (-110) */
    struct timespec32 ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 5000000; /* 5 ms */
    int32_t tmo_rc = sys4(NR_futex, (uint32_t)(uintptr_t)&g_futex_tmo_word, FUTEX_WAIT, 42u, (uint32_t)(uintptr_t)&ts);

    /* 4. Spawn 2 worker threads with isolated GS TLS + callbacks + CLONE_CHILD_CLEARTID */
    uint32_t cflags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                      CLONE_THREAD | CLONE_SETTLS | CLONE_PARENT_SETTID |
                      CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;

    g_tls_blocks[1][0] = 0xA001u;
    g_udesc[1].entry_number = g_udesc[0].entry_number;
    g_udesc[1].base_addr = (uint32_t)(uintptr_t)&g_tls_blocks[1][0];
    g_udesc[1].limit = 0xfffffu;
    g_udesc[1].flags = 0x51u;

    g_tls_blocks[2][0] = 0xA002u;
    g_udesc[2].entry_number = g_udesc[0].entry_number;
    g_udesc[2].base_addr = (uint32_t)(uintptr_t)&g_tls_blocks[2][0];
    g_udesc[2].limit = 0xfffffu;
    g_udesc[2].flags = 0x51u;

    g_wargs[0].id = 1u;
    g_wargs[0].iters = 64u;
    g_wargs[0].cb = cb_worker_a;
    g_wargs[0].slab = (uint32_t *)(uintptr_t)slab_va;

    g_wargs[1].id = 2u;
    g_wargs[1].iters = 64u;
    g_wargs[1].cb = cb_worker_b;
    g_wargs[1].slab = (uint32_t *)(uintptr_t)slab_va;

    int32_t tid1 = spawn_i386_thread(cflags, stack0 + 65536u, &g_ptid[0], &g_udesc[1], &g_ctid[0], &g_wargs[0]);
    int32_t tid2 = spawn_i386_thread(cflags, stack1 + 65536u, &g_ptid[1], &g_udesc[2], &g_ctid[1], &g_wargs[1]);

    /* 5. Join both workers via futex wait on CLONE_CHILD_CLEARTID words */
    if (tid1 > 0) {
        while (g_ctid[0] != 0u) {
            (void)sys4(NR_futex, (uint32_t)(uintptr_t)&g_ctid[0], FUTEX_WAIT, g_ctid[0], 0u);
        }
    }
    if (tid2 > 0) {
        while (g_ctid[1] != 0u) {
            (void)sys4(NR_futex, (uint32_t)(uintptr_t)&g_ctid[1], FUTEX_WAIT, g_ctid[1], 0u);
        }
    }

    uint32_t slab_xor = 0;
    uint32_t *slab = (uint32_t *)(uintptr_t)slab_va;
    for (uint32_t i = 0; i < 64u; i++) slab_xor ^= slab[i];

    write_str("I386_MT_START\n");
    write_str("STA_RC="); write_i32(sta_rc);
    write_str(" MAIN_TLS="); write_hex32(main_tls);
    write_str(" MAIN_TLS_AFTER="); write_hex32(read_gs0());
    write_str("\n");
    write_str("MMAP32_OK="); write_i32((stack0 > 0x10000u && stack1 > 0x10000u && slab_va > 0x10000u) ? 1 : 0);
    write_str(" FUTEX_TMO="); write_i32(tmo_rc);
    write_str(" SPAWN_OK="); write_i32((tid1 > 0 && tid2 > 0 && tid1 != tid2) ? 1 : 0);
    write_str("\n");
    write_str("TLS_ISOLATED="); write_i32((int32_t)g_tls_ok);
    write_str(" SUM="); write_hex32(g_shared_sum);
    write_str(" SLAB_XOR="); write_hex32(slab_xor);
    write_str("\n");
    (void)sys1(NR_exit_group, 0u);
    for (;;) {}
}
