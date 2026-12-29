#include <stdint.h>

static uint64_t g_base_order = 0;
__thread uint64_t g_base_tls __attribute__((tls_model("initial-exec"))) = 0x2000ULL;

__attribute__((constructor))
static void m2_base_ctor(void) {
    g_base_order = 1ULL;
    g_base_tls += 0x111ULL; /* 0x2111 */
}

uint64_t base_bump_order(uint64_t step) {
    g_base_order = g_base_order * 10ULL + step;
    return g_base_order;
}

uint64_t base_read_tls(void) {
    return g_base_tls;
}
