#include <stddef.h>
#include <stdint.h>

/* Host-native DSO function: accepts scalar integers, double FP, writable buffer,
 * callback function pointer, and opaque context pointer. Mutates buffer and calls
 * back into the caller's callback. */
uint64_t host_compute_and_callback(
    uint64_t a,
    uint64_t b,
    double scale,
    uint8_t *buf,
    size_t len,
    uint64_t (*cb)(uint64_t, void *),
    void *ctx
) {
    uint64_t sum = 0;
    for (size_t i = 0; i < len; i++) {
        buf[i] = (uint8_t)((buf[i] + (uint8_t)(i * 3U) + 1U) & 0xFFU);
        sum += buf[i];
    }
    uint64_t scaled = (uint64_t)((double)(a + b) * scale);
    uint64_t cb_res = cb ? cb(scaled + sum, ctx) : 0ULL;
    return scaled + sum + cb_res;
}

uint64_t host_unlisted_secret(uint64_t x) {
    return x ^ 0xDEADBEEFULL;
}
