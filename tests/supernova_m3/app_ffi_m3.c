#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

extern uint64_t host_compute_and_callback(
    uint64_t a,
    uint64_t b,
    double scale,
    uint8_t *buf,
    size_t len,
    uint64_t (*cb)(uint64_t, void *),
    void *ctx
);

__thread uint64_t g_guest_tls __attribute__((tls_model("initial-exec"))) = 0xBEEF0000ULL;

typedef struct {
    uint64_t multiplier;
    uint64_t bonus;
} GuestCtx;

static uint64_t __attribute__((noinline)) guest_callback(uint64_t val, void *raw_ctx) {
    GuestCtx *c = (GuestCtx *)raw_ctx;
    g_guest_tls += 0x0042ULL;
    return val * c->multiplier + c->bonus + (g_guest_tls & 0xFFFFULL);
}

int main(void) {
    uint8_t *buf = (uint8_t *)malloc(4096);
    for (int i = 0; i < 8; i++) buf[i] = (uint8_t)(10 + i);
    GuestCtx ctx = { 3ULL, 11ULL };

    uint64_t res = host_compute_and_callback(17ULL, 25ULL, 2.5, buf, 8, guest_callback, &ctx);
    uint64_t tls_after = g_guest_tls;
    uint64_t bsum = 0;
    for (int i = 0; i < 8; i++) bsum += buf[i];

    printf("ATLAS_FFI_E2E res=0x%016llx bsum=0x%016llx tls=0x%016llx\n",
           (unsigned long long)res, (unsigned long long)bsum, (unsigned long long)tls_after);
    /* scaled=(17+25)*2.5=105, bsum=200, val=305, cb=305*3+11+0x42=992, res=105+200+992=1297 (0x511) */
    return (tls_after == 0xBEEF0042ULL && bsum == 200ULL && res == 1297ULL) ? 0 : 1;
}
