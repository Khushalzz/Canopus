#include <stdint.h>
#include <stddef.h>

extern uint64_t guest_dso_ctor_order(void);
extern uint64_t guest_dso_dispatch(uint64_t (*cb)(uint64_t), uint64_t x);
extern uint64_t guest_dso_read_tls(void);
extern uint64_t guest_dso_read_base_tls(void);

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
static void write_hex64(uint64_t v) {
    char buf[18]; buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 16; i++) {
        unsigned d = (unsigned)((v >> ((15 - i) * 4)) & 0xFULL);
        buf[2 + i] = (char)(d < 10 ? ('0' + d) : ('a' + d - 10));
    }
    sys3(1, 1, (long)buf, 18);
}

__thread uint64_t g_app_tls __attribute__((tls_model("initial-exec"))) = 0x7055ULL;

static uint64_t __attribute__((noinline)) local_cb(uint64_t x) {
    return x * 3ULL + 7ULL;
}

void _start(void) {
    uint64_t (*fp)(uint64_t) = local_cb;
    uint64_t dispatched = guest_dso_dispatch(fp, 42ULL);
    uint64_t dso_tls = guest_dso_read_tls();
    uint64_t base_tls = guest_dso_read_base_tls();
    uint64_t app_tls = g_app_tls;
    uint64_t order = guest_dso_ctor_order();

    write_str("ATLAS_DYN_E2E order="); write_hex64(order);
    write_str(" base_tls="); write_hex64(base_tls);
    write_str(" dso_tls="); write_hex64(dso_tls);
    write_str(" app_tls="); write_hex64(app_tls);
    write_str(" dispatched="); write_hex64(dispatched);
    write_str("\n");

    /* expected: order=12 (0xc), base_tls=0x2111, dso_tls=0x1244, app_tls=0x7055,
       dispatched = 0x85 + 0x5150c0de + 0x1244 + 0x2111 = 0x5150f4b8 */
    int ok = (order == 12ULL && base_tls == 0x2111ULL && dso_tls == 0x1244ULL &&
              app_tls == 0x7055ULL && dispatched == 0x5150F4B8ULL);
    sys1(231, ok ? 0 : 1);
}
