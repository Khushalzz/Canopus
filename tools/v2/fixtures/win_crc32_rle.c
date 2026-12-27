/* Freestanding x86-64 Windows PE32+ fixture: IEEE 802.3 CRC32 + lossless RLE round-trip. */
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

static uint32_t crc32_ieee(const uint8_t *buf, uint32_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)buf[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

static uint32_t rle_roundtrip_ok(const uint8_t *src, uint32_t len) {
    uint8_t enc[512];
    uint8_t dec[256];
    uint32_t ep = 0;
    uint32_t i = 0;
    while (i < len) {
        uint8_t val = src[i];
        uint32_t run = 1;
        while (i + run < len && src[i + run] == val && run < 255) {
            run++;
        }
        enc[ep++] = (uint8_t)run;
        enc[ep++] = val;
        i += run;
    }
    uint32_t dp = 0;
    for (uint32_t j = 0; j < ep; j += 2) {
        uint32_t run = enc[j];
        uint8_t val = enc[j + 1];
        for (uint32_t k = 0; k < run; ++k) {
            dec[dp++] = val;
        }
    }
    if (dp != len) return 0;
    for (uint32_t k = 0; k < len; ++k) {
        if (dec[k] != src[k]) return 0;
    }
    return 1;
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

    uint32_t crc = crc32_ieee(in_buf, nread);
    uint32_t ok = rle_roundtrip_ok(in_buf, nread);

    char out[64];
    uint32_t p = 0;
    const char *p1 = "crc32=";
    for (uint32_t i = 0; p1[i]; ++i) out[p++] = p1[i];
    { uint32_t _v = crc; for (int _i = 0; _i < 8; ++_i) { out[p++] = hex_digit((_v >> 28) & 0xFu); _v <<= 4; } }
    const char *p2 = " rle_ok=";
    for (uint32_t i = 0; p2[i]; ++i) out[p++] = p2[i];
    out[p++] = ok ? '1' : '0';
    const char *p3 = " len=";
    for (uint32_t i = 0; p3[i]; ++i) out[p++] = p3[i];
    p += write_u32_dec(out + p, nread);
    out[p++] = '\n';

    DWORD written = 0;
    WriteFile(h_out, out, p, &written, 0);
    ExitProcess(0);
}
