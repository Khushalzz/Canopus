/* Real freestanding x86-64 Windows PE32+ console utility:
 * Reads bytes from Win32 stdin, computes FNV-1a 32-bit hash, and writes
 * "fnv1a=<8-hex> len=<dec>\n" to Win32 stdout using only kernel32.dll.
 */
#include <stdint.h>
#include <windows.h>

static void hex32(uint32_t v, char *out) {
    static const char HEX[16] = "0123456789abcdef";
    for (int i = 7; i >= 0; --i) {
        out[i] = HEX[v & 0xFu];
        v >>= 4;
    }
}

static uint32_t dec_u32(uint32_t v, char *out) {
    char tmp[16];
    uint32_t n = 0;
    if (v == 0) {
        out[0] = '0';
        return 1;
    }
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    for (uint32_t i = 0; i < n; ++i) {
        out[i] = tmp[n - 1u - i];
    }
    return n;
}

void start(void) {
    HANDLE hin = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hout = GetStdHandle(STD_OUTPUT_HANDLE);

    unsigned char buf[256];
    DWORD got = 0;
    uint32_t h = 2166136261u;
    uint32_t total = 0;

    if (ReadFile(hin, buf, sizeof(buf), &got, NULL) && got > 0) {
        for (DWORD i = 0; i < got; ++i) {
            h ^= (uint32_t)buf[i];
            h *= 16777619u;
        }
        total = (uint32_t)got;
    }

    char line[64];
    line[0] = 'f'; line[1] = 'n'; line[2] = 'v'; line[3] = '1'; line[4] = 'a'; line[5] = '=';
    hex32(h, line + 6);
    line[14] = ' '; line[15] = 'l'; line[16] = 'e'; line[17] = 'n'; line[18] = '=';
    uint32_t dlen = dec_u32(total, line + 19);
    line[19 + dlen] = '\n';

    DWORD written = 0;
    WriteFile(hout, line, 20u + dlen, &written, NULL);
    ExitProcess(0);
}
