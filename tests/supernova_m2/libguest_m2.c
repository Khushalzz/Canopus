#include <stdint.h>

extern uint64_t base_bump_order(uint64_t step);
extern uint64_t base_read_tls(void);

static uint64_t g_ctor_order = 0;
static uint64_t g_ctor_magic = 0;
__thread uint64_t g_dso_tls __attribute__((tls_model("initial-exec"))) = 0x1000ULL;

__attribute__((constructor))
static void m2_dso_ctor(void) {
    /* libguest_m2_base constructor must run first (order==1) -> becomes 12 */
    g_ctor_order = base_bump_order(2ULL);
    g_ctor_magic = 0x5150C0DEULL;
    g_dso_tls += 0x234ULL; /* becomes 0x1234 */
}

uint64_t guest_dso_ctor_order(void) {
    return g_ctor_order;
}

uint64_t guest_dso_dispatch(uint64_t (*cb)(uint64_t), uint64_t x) {
    uint64_t r = cb(x);
    g_dso_tls += 0x10ULL; /* becomes 0x1244 */
    return r + g_ctor_magic + g_dso_tls + base_read_tls();
}

uint64_t guest_dso_read_tls(void) {
    return g_dso_tls;
}

uint64_t guest_dso_read_base_tls(void) {
    return base_read_tls();
}
