#include <stdint.h>
#include <stdio.h>

static int g_init_count = 0;
static int g_fini_count = 0;
static __thread uint64_t t_plugin_tls = 0x1000ULL;

__attribute__((constructor))
static void plugin_ctor(void) {
    g_init_count += 1;
    printf("PLUGIN_CTOR=%d\n", g_init_count);
    fflush(stdout);
}

__attribute__((destructor))
static void plugin_dtor(void) {
    g_fini_count += 1;
    printf("PLUGIN_DTOR=%d\n", g_fini_count);
    fflush(stdout);
}

typedef uint64_t (*guest_cb_t)(uint64_t);

uint64_t plugin_compute(uint64_t x, guest_cb_t cb) {
    t_plugin_tls += x * 3ULL;
    uint64_t cbr = cb ? cb(x + 7ULL) : 0ULL;
    return t_plugin_tls ^ cbr ^ ((uint64_t)g_init_count << 16);
}

uint64_t plugin_get_counts(void) {
    return ((uint64_t)(uint32_t)g_init_count << 8) | (uint64_t)(uint32_t)g_fini_count;
}
