/* Freestanding x86-64 Windows PE32+ fixture: Adler-32 + 32-round XTEA block cipher MAC. */
#include <stdint.h>

typedef void *HANDLE;
typedef uint32_t DWORD;
typedef int BOOL;

#define STD_INPUT_HANDLE  ((DWORD)-10)
#define STD_OUTPUT_HANDLE ((DWORD)-11)

__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle);
__declspec(dllimport) BOOL __stdcall ReadFile(HANDLE h, void *buf, DWORD len, DWORD *read, void *ov);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE h, const void *buf, DWORD len, DWORD *written, void *ov);
__declspec(dllimport) void __stdcall ExitProcess(uint32_t code);

static uint32_t adler32_calc(const uint8_t *buf, uint32_t len) {
    uint32_t a = 1;
    uint32_t b = 0;
    for (uint32_t i = 0; i < len; ++i) {
        a = (a + buf[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    return (b << 16) | a;
}

static uint32_t xtea_mix(uint32_t v0, uint32_t v1) {
    const uint32_t key[4] = {0x13579BDFu, 0x2468ACE0u, 0xCAFEBABEu, 0xDEADBEEFu};
    uint32_t sum = 0;
    for (uint32_t i = 0; i < 32; ++i) {
        v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + key[sum & 3u]);
        sum += 0x9E3779B9u;
        v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + key[(sum >> 11) & 3u]);
    }
    return v0 ^ v1;
}

static char hex_digit(uint32_t v) {
    return (char)(v < 10 ? ('0' + v) : ('a' + (v - 10)));
}

static uint32_t write_u32_dec(char *dst, uint32_t v) {
    char tmp[16];
    uint32_t n = 0;
    if (v == 0) {
        dst[0] = '0';
        return 1;
    }
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    for (uint32_t i = 0; i < n; ++i) dst[i] = tmp[n - 1 - i];
    return n;
}

void start(void) {
    HANDLE h_in = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE h_out = GetStdHandle(STD_OUTPUT_HANDLE);
    uint8_t in_buf[256];
    DWORD nread = 0;
    ReadFile(h_in, in_buf, 256, &nread, 0);

    uint32_t adl = adler32_calc(in_buf, nread);
    uint32_t mac = xtea_mix(adl, nread);

    char out[64];
    uint32_t p = 0;
    const char *p1 = "adler32=";
    for (uint32_t i = 0; p1[i]; ++i) out[p++] = p1[i];
    { uint32_t _v = adl; for (int _i = 0; _i < 8; ++_i) { out[p++] = hex_digit((_v >> 28) & 0xFu); _v <<= 4; } }
    const char *p2 = " xtea=";
    for (uint32_t i = 0; p2[i]; ++i) out[p++] = p2[i];
    { uint32_t _v = mac; for (int _i = 0; _i < 8; ++_i) { out[p++] = hex_digit((_v >> 28) & 0xFu); _v <<= 4; } }
    const char *p3 = " len=";
    for (uint32_t i = 0; p3[i]; ++i) out[p++] = p3[i];
    p += write_u32_dec(out + p, nread);
    out[p++] = '\n';

    DWORD written = 0;
    WriteFile(h_out, out, p, &written, 0);
    ExitProcess(0);
}
