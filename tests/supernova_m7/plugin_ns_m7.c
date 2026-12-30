#include <stdint.h>

static __thread int64_t g_tls_accum = 100;

int64_t ns_add_tls(int64_t delta) {
    g_tls_accum += delta;
    return g_tls_accum;
}

int64_t ns_get_tls(void) {
    return g_tls_accum;
}
