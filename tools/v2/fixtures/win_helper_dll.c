/* Minimal freestanding x86-64 Windows PE32+ DLL exporting chimera_mix32. */
#include <stdint.h>

__declspec(dllexport) uint32_t chimera_mix32(uint32_t x) {
    x ^= x >> 16;
    x *= 0x7FEB352Du;
    x ^= x >> 15;
    x *= 0x846CA68Bu;
    x ^= x >> 16;
    return x;
}

int __stdcall DllMain(void *hinst, uint32_t reason, void *reserved) {
    (void)hinst;
    (void)reason;
    (void)reserved;
    return 1;
}
