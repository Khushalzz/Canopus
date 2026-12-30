#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>

typedef uint64_t (*guest_cb_t)(uint64_t);
typedef uint64_t (*compute_fn_t)(uint64_t, guest_cb_t);
typedef uint64_t (*counts_fn_t)(void);

static uint64_t host_guest_callback(uint64_t v) {
    return v * 11ULL + 5ULL;
}

int main(void) {
    printf("APP_START\n");
    fflush(stdout);

    /* 1. Negative control: unknown module must fail closed */
    void *bad = dlopen("libunknown_uncompiled_m6.so", RTLD_NOW);
    const char *bad_err = dlerror();
    printf("UNKNOWN_OPEN=%d HAS_ERR=%d\n", bad != NULL ? 1 : 0, bad_err != NULL ? 1 : 0);

    /* 2. First runtime load after startup */
    void *h1 = dlopen("libplugin_m6.so", RTLD_NOW);
    if (!h1) {
        printf("DLOPEN1_FAIL=%s\n", dlerror());
        return 1;
    }
    compute_fn_t fn1 = (compute_fn_t)dlvsym(h1, "plugin_compute", "PLUGIN_V1");
    counts_fn_t cnt1 = (counts_fn_t)dlsym(h1, "plugin_get_counts");
    if (!fn1 || !cnt1) {
        printf("DLSYM1_FAIL\n");
        return 2;
    }
    uint64_t r1 = fn1(10ULL, host_guest_callback);
    uint64_t c1 = cnt1();
    printf("RUN1=0x%016lx CNT1=0x%lx\n", (unsigned long)r1, (unsigned long)c1);

    /* 3. Unload (triggers destructor) */
    int cl1 = dlclose(h1);
    printf("CLOSE1=%d\n", cl1);

    /* 4. Reload (re-triggers constructor, preserves TLS / re-runs compute) */
    void *h2 = dlopen("libplugin_m6.so", RTLD_NOW);
    if (!h2) {
        printf("DLOPEN2_FAIL\n");
        return 3;
    }
    compute_fn_t fn2 = (compute_fn_t)dlsym(h2, "plugin_compute");
    counts_fn_t cnt2 = (counts_fn_t)dlsym(h2, "plugin_get_counts");
    uint64_t r2 = fn2(20ULL, host_guest_callback);
    uint64_t c2 = cnt2();
    printf("RUN2=0x%016lx CNT2=0x%lx\n", (unsigned long)r2, (unsigned long)c2);
    int cl2 = dlclose(h2);
    printf("CLOSE2=%d\n", cl2);
    return 0;
}
