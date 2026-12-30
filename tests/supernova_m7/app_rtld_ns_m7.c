#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef int64_t (*add_fn_t)(int64_t);

struct WorkerArg {
    add_fn_t fn;
    int64_t step;
    int iters;
    int64_t result;
};

static void *worker_main(void *arg) {
    struct WorkerArg *w = (struct WorkerArg *)arg;
    int64_t last = 0;
    for (int i = 0; i < w->iters; i++) {
        last = w->fn(w->step);
    }
    w->result = last;
    return NULL;
}

int main(void) {
    /* 1. Load RTLD_LOCAL: handle lookup succeeds, RTLD_DEFAULT lookup must return NULL */
    void *h1 = dlopen("libplugin_ns_m7.so", RTLD_NOW | RTLD_LOCAL);
    if (!h1) {
        fprintf(stderr, "dlopen LOCAL failed: %s\n", dlerror());
        return 10;
    }
    add_fn_t fn_local = (add_fn_t)dlsym(h1, "ns_add_tls");
    void *def_local = dlsym(RTLD_DEFAULT, "ns_add_tls");
    if (!fn_local) {
        fprintf(stderr, "dlsym handle failed\n");
        return 11;
    }
    if (def_local != NULL) {
        fprintf(stderr, "RTLD_LOCAL leaked into RTLD_DEFAULT\n");
        return 12;
    }
    int64_t v1 = fn_local(7);
    if (v1 != 107) {
        fprintf(stderr, "unexpected local tls=%lld\n", (long long)v1);
        return 13;
    }
    if (dlclose(h1) != 0) {
        fprintf(stderr, "dlclose 1 failed\n");
        return 14;
    }

    /* 2. Reload with RTLD_GLOBAL: RTLD_DEFAULT must now resolve the symbol */
    void *h2 = dlopen("libplugin_ns_m7.so", RTLD_NOW | RTLD_GLOBAL);
    if (!h2) {
        fprintf(stderr, "dlopen GLOBAL failed: %s\n", dlerror());
        return 20;
    }
    add_fn_t fn_global = (add_fn_t)dlsym(RTLD_DEFAULT, "ns_add_tls");
    if (!fn_global) {
        fprintf(stderr, "RTLD_GLOBAL not visible in RTLD_DEFAULT\n");
        return 21;
    }

    /* 3. Concurrent pthreads exercising plugin TLS */
    pthread_t threads[4];
    struct WorkerArg args[4];
    for (int t = 0; t < 4; t++) {
        args[t].fn = fn_global;
        args[t].step = t + 1;
        args[t].iters = 25;
        args[t].result = 0;
        if (pthread_create(&threads[t], NULL, worker_main, &args[t]) != 0) {
            fprintf(stderr, "pthread_create %d failed\n", t);
            return 30;
        }
    }
    for (int t = 0; t < 4; t++) {
        pthread_join(threads[t], NULL);
    }

    printf("LOCAL_ISO=OK GLOBAL_VIS=OK T0=%lld T1=%lld T2=%lld T3=%lld\n",
           (long long)args[0].result, (long long)args[1].result,
           (long long)args[2].result, (long long)args[3].result);

    if (dlclose(h2) != 0) {
        fprintf(stderr, "dlclose 2 failed\n");
        return 40;
    }
    return 0;
}
