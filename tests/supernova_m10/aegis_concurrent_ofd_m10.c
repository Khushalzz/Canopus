#include <stdint.h>

#define SYS_read       0
#define SYS_write      1
#define SYS_close      3
#define SYS_lseek      8
#define SYS_mmap       9
#define SYS_munmap     11
#define SYS_pread64    17
#define SYS_sched_yield 24
#define SYS_dup        32
#define SYS_dup2       33
#define SYS_clone      56
#define SYS_exit       60
#define SYS_rename     82
#define SYS_unlink     87
#define SYS_symlink    88
#define SYS_arch_prctl 158
#define SYS_futex      202
#define SYS_exit_group 231
#define SYS_openat     257

#define AT_FDCWD       (-100)
#define O_RDONLY       0
#define O_WRONLY       1
#define O_RDWR         2
#define O_CREAT        0100
#define O_TRUNC        01000
#define O_APPEND       02000

#define PROT_READ      1
#define PROT_WRITE     2
#define MAP_PRIVATE    0x02
#define MAP_ANONYMOUS  0x20

#define CLONE_VM            0x00000100
#define CLONE_FS            0x00000200
#define CLONE_FILES         0x00000400
#define CLONE_SIGHAND       0x00000800
#define CLONE_THREAD        0x00010000
#define CLONE_SETTLS        0x00080000
#define CLONE_PARENT_SETTID 0x00100000
#define CLONE_CHILD_CLEARTID 0x00200000
#define CLONE_CHILD_SETTID  0x01000000

#define FUTEX_WAIT     0
#define FUTEX_WAKE     1
#define ARCH_SET_FS    0x1002

static inline int64_t sc6(int64_t nr, int64_t a0, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5) {
    register int64_t rax __asm__("rax") = nr;
    register int64_t rdi __asm__("rdi") = a0;
    register int64_t rsi __asm__("rsi") = a1;
    register int64_t rdx __asm__("rdx") = a2;
    register int64_t r10 __asm__("r10") = a3;
    register int64_t r8  __asm__("r8")  = a4;
    register int64_t r9  __asm__("r9")  = a5;
    __asm__ volatile("syscall"
                     : "+a"(rax)
                     : "r"(rdi), "r"(rsi), "r"(rdx), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return rax;
}

static void w_str(const char *s) {
    int64_t n = 0;
    while (s[n]) n++;
    sc6(SYS_write, 1, (int64_t)s, n, 0, 0, 0);
}

static void w_num(int64_t v) {
    char buf[32];
    int i = 0;
    if (v < 0) { w_str("-"); v = -v; }
    if (v == 0) { w_str("0"); return; }
    while (v > 0) { buf[i++] = (char)('0' + (v % 10)); v /= 10; }
    while (i > 0) { char c = buf[--i]; sc6(SYS_write, 1, (int64_t)&c, 1, 0, 0, 0); }
}

typedef struct {
    uint32_t seq_start;
    uint32_t seq_end;
    uint16_t tid;
    uint16_t op;      /* 1=pread_t1, 2=close_reopen_t1, 3=pread_t2, 4=dup2_t2, 5=open_race_t5 */
    int32_t  fd;
    int32_t  ret;
    uint32_t tag;     /* ASCII byte0 or uniform check: 0x41='A', 0x42='B', 0x53='S'(safe), 0x48='H'(sentinel!), 0xFF=torn */
} HistEv;

#define MAX_HIST 2048
#define ROUNDS   64

typedef struct {
    uint32_t seed;
    volatile uint32_t seq;
    volatile uint32_t hist_n;
    volatile uint32_t phase;
    volatile uint32_t ready;
    volatile uint32_t go;
    volatile uint32_t ptid[2];
    volatile uint32_t ctid[2];
    int64_t fd_a;
    int64_t fd_b;
    int64_t slot_fd;
    int64_t app_fd0;
    int64_t app_fd1;
    char sentinel_path[256];
    HistEv hist[MAX_HIST];
} Shared;

static Shared *g_sh;

static uint32_t next_seq(void) {
    return __atomic_add_fetch(&g_sh->seq, 1U, __ATOMIC_SEQ_CST);
}

static void rec_ev(uint16_t tid, uint16_t op, int32_t fd, uint32_t s0, uint32_t s1, int32_t ret, uint32_t tag) {
    uint32_t idx = __atomic_fetch_add(&g_sh->hist_n, 1U, __ATOMIC_SEQ_CST);
    if (idx < MAX_HIST) {
        g_sh->hist[idx].seq_start = s0;
        g_sh->hist[idx].seq_end = s1;
        g_sh->hist[idx].tid = tid;
        g_sh->hist[idx].op = op;
        g_sh->hist[idx].fd = fd;
        g_sh->hist[idx].ret = ret;
        g_sh->hist[idx].tag = tag;
    }
}

static uint32_t classify_16(const char *buf, int64_t n) {
    if (n != 16) return 0;
    char c0 = buf[0];
    for (int i = 1; i < 16; i++) {
        if (buf[i] != c0) return 0xFF; /* torn! */
    }
    return (uint32_t)(uint8_t)c0;
}

static uint32_t xorshift(uint32_t *st) {
    uint32_t x = *st;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *st = x;
    return x;
}

static void spin_delay(uint32_t *rng) {
    uint32_t k = xorshift(rng) & 31U;
    for (volatile uint32_t i = 0; i < k; i++) {}
    if ((k & 7U) == 0) sc6(SYS_sched_yield, 0, 0, 0, 0, 0, 0);
}

static void worker_run(int idx) {
    uint32_t rng = g_sh->seed ^ (uint32_t)(0x9E3779B9U * (uint32_t)(idx + 1));
    uint32_t ph = g_sh->phase;

    __atomic_add_fetch(&g_sh->ready, 1U, __ATOMIC_SEQ_CST);
    sc6(SYS_futex, (int64_t)&g_sh->ready, FUTEX_WAKE, 1, 0, 0, 0);
    while (__atomic_load_n(&g_sh->go, __ATOMIC_ACQUIRE) == 0U) {
        sc6(SYS_futex, (int64_t)&g_sh->go, FUTEX_WAIT, 0, 0, 0, 0);
    }

    if (ph == 1U) {
        /* T1: Close-while-pinned + FD reuse */
        if (idx == 0) {
            for (int r = 0; r < ROUNDS; r++) {
                char buf[16];
                uint32_t s0 = next_seq();
                int64_t n = sc6(SYS_pread64, g_sh->slot_fd, (int64_t)buf, 16, 0, 0, 0);
                uint32_t s1 = next_seq();
                uint32_t tag = (n == 16) ? classify_16(buf, n) : 0U;
                rec_ev(0, 1, (int32_t)g_sh->slot_fd, s0, s1, (int32_t)n, tag);
                spin_delay(&rng);
            }
        } else {
            for (int r = 0; r < ROUNDS; r++) {
                uint32_t s0 = next_seq();
                sc6(SYS_close, g_sh->slot_fd, 0, 0, 0, 0, 0);
                int64_t nfd = sc6(SYS_openat, AT_FDCWD, (int64_t)((r & 1) ? "file_b.dat" : "file_a.dat"), O_RDONLY, 0, 0, 0);
                uint32_t s1 = next_seq();
                rec_ev(1, 2, (int32_t)nfd, s0, s1, (int32_t)nfd, (r & 1) ? 'B' : 'A');
                if (nfd >= 0 && nfd != g_sh->slot_fd) {
                    sc6(SYS_dup2, nfd, g_sh->slot_fd, 0, 0, 0, 0);
                    sc6(SYS_close, nfd, 0, 0, 0, 0, 0);
                }
                spin_delay(&rng);
            }
        }
    } else if (ph == 2U) {
        /* T2: Atomic dup2 over active slot_fd -> pread must NEVER get EBADF */
        if (idx == 0) {
            for (int r = 0; r < ROUNDS; r++) {
                char buf[16];
                uint32_t s0 = next_seq();
                int64_t n = sc6(SYS_pread64, g_sh->slot_fd, (int64_t)buf, 16, 0, 0, 0);
                uint32_t s1 = next_seq();
                uint32_t tag = (n == 16) ? classify_16(buf, n) : 0U;
                rec_ev(0, 3, (int32_t)g_sh->slot_fd, s0, s1, (int32_t)n, tag);
                spin_delay(&rng);
            }
        } else {
            for (int r = 0; r < ROUNDS; r++) {
                int64_t src = (r & 1) ? g_sh->fd_b : g_sh->fd_a;
                uint32_t s0 = next_seq();
                int64_t rc = sc6(SYS_dup2, src, g_sh->slot_fd, 0, 0, 0, 0);
                uint32_t s1 = next_seq();
                rec_ev(1, 4, (int32_t)g_sh->slot_fd, s0, s1, (int32_t)rc, (r & 1) ? 'B' : 'A');
                spin_delay(&rng);
            }
        }
    } else if (ph == 3U) {
        /* T3: O_APPEND concurrent unique 8-byte records via dup'd FDs */
        int64_t fd = (idx == 0) ? g_sh->app_fd0 : g_sh->app_fd1;
        for (int r = 0; r < 32; r++) {
            char rec[8];
            rec[0] = 'T';
            rec[1] = (char)('0' + idx);
            rec[2] = '_';
            rec[3] = (char)('0' + ((r / 100) % 10));
            rec[4] = (char)('0' + ((r / 10) % 10));
            rec[5] = (char)('0' + (r % 10));
            rec[6] = 'X';
            rec[7] = '\n';
            sc6(SYS_write, fd, (int64_t)rec, 8, 0, 0, 0);
            spin_delay(&rng);
        }
    } else if (ph == 5U) {
        /* T5: Symlink/rename scratch race with host sentinel */
        if (idx == 0) {
            for (int r = 0; r < ROUNDS; r++) {
                sc6(SYS_unlink, (int64_t)"race_tmp", 0, 0, 0, 0, 0);
                if (r & 1) {
                    sc6(SYS_symlink, (int64_t)g_sh->sentinel_path, (int64_t)"race_tmp", 0, 0, 0, 0);
                } else {
                    int64_t sf = sc6(SYS_openat, AT_FDCWD, (int64_t)"race_tmp", O_WRONLY | O_CREAT | O_TRUNC, 0644, 0, 0);
                    if (sf >= 0) {
                        sc6(SYS_write, sf, (int64_t)"SAFE_SCRATCH_M10", 16, 0, 0, 0);
                        sc6(SYS_close, sf, 0, 0, 0, 0, 0);
                    }
                }
                sc6(SYS_rename, (int64_t)"race_tmp", (int64_t)"race_target", 0, 0, 0, 0);
                spin_delay(&rng);
            }
        } else {
            for (int r = 0; r < ROUNDS; r++) {
                uint32_t s0 = next_seq();
                int64_t fd = sc6(SYS_openat, AT_FDCWD, (int64_t)((r & 1) ? "escape_link" : "race_target"), O_RDONLY, 0, 0, 0);
                uint32_t tag = 0;
                if (fd >= 0) {
                    char buf[16];
                    int64_t n = sc6(SYS_read, fd, (int64_t)buf, 16, 0, 0, 0);
                    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
                    if (n >= 4 && buf[0] == 'S' && buf[1] == 'A' && buf[2] == 'F' && buf[3] == 'E') tag = 'S';
                    else if (n >= 4 && buf[0] == 'H' && buf[1] == 'O' && buf[2] == 'S' && buf[3] == 'T') tag = 'H';
                    else tag = 'U';
                }
                uint32_t s1 = next_seq();
                rec_ev(1, 5, (int32_t)fd, s0, s1, (int32_t)fd, tag);
                spin_delay(&rng);
            }
        }
    }
    sc6(SYS_exit, 0, 0, 0, 0, 0, 0);
}

__attribute__((used, noinline)) void worker_entry_0(void) { worker_run(0); }
__attribute__((used, noinline)) void worker_entry_1(void) { worker_run(1); }

static __attribute__((noinline)) int64_t spawn_worker_0(
    uint64_t flags, void *stack_top, volatile uint32_t *ptid, volatile uint32_t *ctid, void *tls
) {
    int64_t ret;
    register uint64_t r_flags __asm__("rdi") = flags;
    register void *r_stk __asm__("rsi") = stack_top;
    register volatile uint32_t *r_ptid __asm__("rdx") = ptid;
    register volatile uint32_t *r_ctid __asm__("r10") = ctid;
    register void *r_tls __asm__("r8") = tls;
    __asm__ volatile(
        "movq $56, %%rax\n\t"
        "syscall\n\t"
        "testq %%rax, %%rax\n\t"
        "jnz 1f\n\t"
        "xorq %%rbp, %%rbp\n\t"
        "andq $-16, %%rsp\n\t"
        "call worker_entry_0\n\t"
        "movq $60, %%rax\n\t"
        "xorq %%rdi, %%rdi\n\t"
        "syscall\n\t"
        "1:\n\t"
        : "=a"(ret)
        : "r"(r_flags), "r"(r_stk), "r"(r_ptid), "r"(r_ctid), "r"(r_tls)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static __attribute__((noinline)) int64_t spawn_worker_1(
    uint64_t flags, void *stack_top, volatile uint32_t *ptid, volatile uint32_t *ctid, void *tls
) {
    int64_t ret;
    register uint64_t r_flags __asm__("rdi") = flags;
    register void *r_stk __asm__("rsi") = stack_top;
    register volatile uint32_t *r_ptid __asm__("rdx") = ptid;
    register volatile uint32_t *r_ctid __asm__("r10") = ctid;
    register void *r_tls __asm__("r8") = tls;
    __asm__ volatile(
        "movq $56, %%rax\n\t"
        "syscall\n\t"
        "testq %%rax, %%rax\n\t"
        "jnz 1f\n\t"
        "xorq %%rbp, %%rbp\n\t"
        "andq $-16, %%rsp\n\t"
        "call worker_entry_1\n\t"
        "movq $60, %%rax\n\t"
        "xorq %%rdi, %%rdi\n\t"
        "syscall\n\t"
        "1:\n\t"
        : "=a"(ret)
        : "r"(r_flags), "r"(r_stk), "r"(r_ptid), "r"(r_ctid), "r"(r_tls)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static void run_two_workers(uint32_t phase, uint8_t *stk0, uint8_t *stk1, uint64_t *tls0, uint64_t *tls1) {
    g_sh->phase = phase;
    g_sh->ready = 0;
    g_sh->go = 0;
    g_sh->ctid[0] = 1;
    g_sh->ctid[1] = 1;
    uint64_t flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
                     CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
    spawn_worker_0(flags, stk0 + 65536 - 16, &g_sh->ptid[0], &g_sh->ctid[0], tls0);
    spawn_worker_1(flags, stk1 + 65536 - 16, &g_sh->ptid[1], &g_sh->ctid[1], tls1);

    while (__atomic_load_n(&g_sh->ready, __ATOMIC_ACQUIRE) < 2U) {
        uint32_t cur = __atomic_load_n(&g_sh->ready, __ATOMIC_ACQUIRE);
        if (cur >= 2U) break;
        sc6(SYS_futex, (int64_t)&g_sh->ready, FUTEX_WAIT, (int64_t)cur, 0, 0, 0);
    }
    __atomic_store_n(&g_sh->go, 1U, __ATOMIC_RELEASE);
    sc6(SYS_futex, (int64_t)&g_sh->go, FUTEX_WAKE, 2, 0, 0, 0);

    for (int i = 0; i < 2; i++) {
        while (1) {
            uint32_t v = __atomic_load_n(&g_sh->ctid[i], __ATOMIC_ACQUIRE);
            if (v == 0U) break;
            sc6(SYS_futex, (int64_t)&g_sh->ctid[i], FUTEX_WAIT, (int64_t)v, 0, 0, 0);
        }
    }
}

void _start(void) {
    g_sh = (Shared *)sc6(SYS_mmap, 0, (int64_t)sizeof(Shared) + 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    g_sh->seed = 1337U;
    uint64_t *mtls = (uint64_t *)sc6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    sc6(SYS_arch_prctl, ARCH_SET_FS, (int64_t)mtls, 0, 0, 0, 0);

    uint8_t *stk0 = (uint8_t *)sc6(SYS_mmap, 0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *stk1 = (uint8_t *)sc6(SYS_mmap, 0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint64_t *tls0 = (uint64_t *)sc6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint64_t *tls1 = (uint64_t *)sc6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    /* Read optional seed.txt and sentinel_path.txt */
    int64_t sfd = sc6(SYS_openat, AT_FDCWD, (int64_t)"seed.txt", O_RDONLY, 0, 0, 0);
    if (sfd >= 0) {
        char sbuf[32];
        int64_t sn = sc6(SYS_read, sfd, (int64_t)sbuf, 31, 0, 0, 0);
        sc6(SYS_close, sfd, 0, 0, 0, 0, 0);
        if (sn > 0) {
            uint32_t v = 0;
            for (int64_t i = 0; i < sn && sbuf[i] >= '0' && sbuf[i] <= '9'; i++) v = v * 10U + (uint32_t)(sbuf[i] - '0');
            if (v > 0) g_sh->seed = v;
        }
    }
    int64_t pfd = sc6(SYS_openat, AT_FDCWD, (int64_t)"sentinel_path.txt", O_RDONLY, 0, 0, 0);
    if (pfd >= 0) {
        int64_t pn = sc6(SYS_read, pfd, (int64_t)g_sh->sentinel_path, 250, 0, 0, 0);
        sc6(SYS_close, pfd, 0, 0, 0, 0, 0);
        while (pn > 0 && (g_sh->sentinel_path[pn - 1] == '\n' || g_sh->sentinel_path[pn - 1] == '\r')) pn--;
        if (pn > 0) g_sh->sentinel_path[pn] = '\0';
    }

    /* Setup file_a.dat ('A'*64) and file_b.dat ('B'*64) */
    char fa[64], fb[64];
    for (int i = 0; i < 64; i++) { fa[i] = 'A'; fb[i] = 'B'; }
    int64_t f = sc6(SYS_openat, AT_FDCWD, (int64_t)"file_a.dat", O_WRONLY | O_CREAT | O_TRUNC, 0644, 0, 0);
    sc6(SYS_write, f, (int64_t)fa, 64, 0, 0, 0);
    sc6(SYS_close, f, 0, 0, 0, 0, 0);
    f = sc6(SYS_openat, AT_FDCWD, (int64_t)"file_b.dat", O_WRONLY | O_CREAT | O_TRUNC, 0644, 0, 0);
    sc6(SYS_write, f, (int64_t)fb, 64, 0, 0, 0);
    sc6(SYS_close, f, 0, 0, 0, 0, 0);

    /* Negative control: dup2(closed_fd, closed_fd) must return -EBADF (-9) */
    int64_t dup2_bad = sc6(SYS_dup2, 99, 99, 0, 0, 0, 0);

    g_sh->fd_a = sc6(SYS_openat, AT_FDCWD, (int64_t)"file_a.dat", O_RDONLY, 0, 0, 0);
    g_sh->fd_b = sc6(SYS_openat, AT_FDCWD, (int64_t)"file_b.dat", O_RDONLY, 0, 0, 0);
    g_sh->slot_fd = sc6(SYS_dup, g_sh->fd_a, 0, 0, 0, 0, 0);

    /* T1: close-while-pinned + FD reuse */
    run_two_workers(1U, stk0, stk1, tls0, tls1);
    /* Ensure slot_fd is valid before T2 */
    sc6(SYS_dup2, g_sh->fd_a, g_sh->slot_fd, 0, 0, 0, 0);

    /* T2: atomic dup2 */
    run_two_workers(2U, stk0, stk1, tls0, tls1);

    /* T3: O_APPEND concurrent unique records + shared offset */
    g_sh->app_fd0 = sc6(SYS_openat, AT_FDCWD, (int64_t)"append.dat", O_RDWR | O_CREAT | O_TRUNC | O_APPEND, 0644, 0, 0);
    g_sh->app_fd1 = sc6(SYS_dup, g_sh->app_fd0, 0, 0, 0, 0, 0);
    run_two_workers(3U, stk0, stk1, tls0, tls1);
    int64_t off0 = sc6(SYS_lseek, g_sh->app_fd0, 0, 1, 0, 0, 0); /* SEEK_CUR */
    int64_t off1 = sc6(SYS_lseek, g_sh->app_fd1, 0, 1, 0, 0, 0);
    sc6(SYS_close, g_sh->app_fd0, 0, 0, 0, 0, 0);
    sc6(SYS_close, g_sh->app_fd1, 0, 0, 0, 0, 0);

    /* T4: mmap lifetime across close */
    int64_t mfd = sc6(SYS_openat, AT_FDCWD, (int64_t)"mmap_src.dat", O_RDWR | O_CREAT | O_TRUNC, 0644, 0, 0);
    sc6(SYS_write, mfd, (int64_t)"CANOPUS_MMAP_SURVIVES_CLOSE_M10!", 32, 0, 0, 0);
    int64_t mptr = sc6(SYS_mmap, 0, 4096, PROT_READ, MAP_PRIVATE, mfd, 0);
    sc6(SYS_close, mfd, 0, 0, 0, 0, 0);
    int mmap_ok = 0;
    if (mptr > 0) {
        const char *exp = "CANOPUS_MMAP_SURVIVES_CLOSE_M10!";
        const volatile char *got = (const volatile char *)(uintptr_t)mptr;
        mmap_ok = 1;
        for (int i = 0; i < 32; i++) {
            if (got[i] != exp[i]) { mmap_ok = 0; break; }
        }
        sc6(SYS_munmap, mptr, 4096, 0, 0, 0, 0);
    }

    /* T5: symlink/rename scratch race with sentinel */
    if (g_sh->sentinel_path[0]) {
        run_two_workers(5U, stk0, stk1, tls0, tls1);
    }

    sc6(SYS_close, g_sh->slot_fd, 0, 0, 0, 0, 0);
    sc6(SYS_close, g_sh->fd_a, 0, 0, 0, 0, 0);
    sc6(SYS_close, g_sh->fd_b, 0, 0, 0, 0, 0);

    w_str("SUMMARY seed="); w_num(g_sh->seed);
    w_str(" dup2_bad="); w_num(dup2_bad);
    w_str(" app_off0="); w_num(off0);
    w_str(" app_off1="); w_num(off1);
    w_str(" mmap_ok="); w_num(mmap_ok);
    w_str(" hist_n="); w_num(g_sh->hist_n);
    w_str("\n");

    uint32_t hn = g_sh->hist_n;
    if (hn > MAX_HIST) hn = MAX_HIST;
    for (uint32_t i = 0; i < hn; i++) {
        HistEv *e = &g_sh->hist[i];
        w_str("EV ");
        w_num(e->op); w_str(" ");
        w_num(e->tid); w_str(" ");
        w_num(e->seq_start); w_str(" ");
        w_num(e->seq_end); w_str(" ");
        w_num(e->ret); w_str(" ");
        w_num(e->tag); w_str("\n");
    }

    sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
}
