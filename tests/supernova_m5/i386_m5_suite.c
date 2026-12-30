typedef unsigned int uint32_t;
typedef int int32_t;
typedef unsigned short uint16_t;
typedef unsigned int uintptr_t;

static inline int32_t sys_write(int32_t fd, const void *buf, uint32_t len) {
    int32_t ret;
    __asm__ volatile(
        "int $0x80"
        : "=a"(ret)
        : "a"(4), "b"(fd), "c"(buf), "d"(len)
        : "memory"
    );
    return ret;
}

static inline void sys_exit_group(int32_t code) {
    __asm__ volatile(
        "int $0x80"
        :
        : "a"(252), "b"(code)
    );
    __builtin_unreachable();
}

struct i386_user_desc {
    uint32_t entry_number;
    uint32_t base_addr;
    uint32_t limit;
    uint32_t flags;
};

static inline int32_t sys_set_thread_area(struct i386_user_desc *desc) {
    int32_t ret;
    __asm__ volatile(
        "int $0x80"
        : "=a"(ret)
        : "a"(243), "b"(desc)
        : "memory"
    );
    return ret;
}

static uint32_t g_tls_block[16];
static uint32_t g_data_buf[8] = { 11, 22, 33, 44, 55, 66, 77, 88 };

__attribute__((noinline, cdecl))
static uint32_t cdecl_mix(uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    uint32_t acc = a ^ (b * 3u);
    for (uint32_t i = 0; i < 4; i++) {
        acc = (acc + c + i * 7u) ^ (d >> i);
    }
    return acc;
}

__attribute__((noinline, stdcall))
static uint32_t stdcall_sum(uint32_t a, uint32_t b, uint32_t c) {
    return (a * 5u) + (b * 7u) + (c * 11u);
}

__attribute__((noinline, fastcall))
static uint32_t fastcall_fold(uint32_t a, uint32_t b, uint32_t c) {
    return ((a << 3) ^ b) + (c * 13u);
}

typedef uint32_t (*cb32_t)(uint32_t, uint32_t);

__attribute__((noinline))
static uint32_t cb_mul_add(uint32_t x, uint32_t y) {
    return x * 3u + y + 1u;
}

__attribute__((noinline))
static uint32_t apply_callback(const uint32_t *arr, uint32_t n, cb32_t fn) {
    uint32_t acc = 0;
    for (uint32_t i = 0; i < n; i++) {
        acc = fn(acc, arr[i]);
    }
    return acc;
}

static void write_hex32(char *out, uint32_t v) {
    static const char hex[] = "0123456789abcdef";
    for (int i = 7; i >= 0; i--) {
        out[i] = hex[v & 0xfu];
        v >>= 4;
    }
}

void _start(void) {
    /* 1. Calling conventions: cdecl, stdcall (ret 12), fastcall (ECX/EDX + ret 4) */
    uint32_t r_cdecl = cdecl_mix(0x1234u, 0x5678u, 0x9abcu, 0xdef0u);
    uint32_t r_stdcall = stdcall_sum(10u, 20u, 30u);
    uint32_t r_fastcall = fastcall_fold(0x41u, 0x22u, 9u);

    /* 2. Indirect function pointer callback + checked 32-bit memory */
    volatile cb32_t fp = cb_mul_add;
    uint32_t r_cb = apply_callback(g_data_buf, 8u, fp);

    /* 3. Checked 32-bit TLS via set_thread_area + gs:[offset] */
    g_tls_block[0] = (uint32_t)(uintptr_t)g_tls_block;
    g_tls_block[1] = 0x13572468u;
    g_tls_block[2] = 0u;
    struct i386_user_desc desc;
    desc.entry_number = (uint32_t)-1;
    desc.base_addr = (uint32_t)(uintptr_t)g_tls_block;
    desc.limit = 0x0fffffu;
    desc.flags = 0x51u; /* seg_32bit | contents=0 | read_exec_only=0 | limit_in_pages | useable */
    int32_t tls_rc = sys_set_thread_area(&desc);
    uint32_t r_tls = 0;
    if (tls_rc == 0) {
        uint16_t gs_sel = (uint16_t)((desc.entry_number << 3) | 3u);
        __asm__ volatile("movw %0, %%gs" :: "r"(gs_sel));
        __asm__ volatile("movl %%gs:4, %0" : "=r"(r_tls));
        uint32_t updated = r_tls ^ 0x00ff00ffu;
        __asm__ volatile("movl %0, %%gs:8" :: "r"(updated));
        r_tls = g_tls_block[2];
    }

    char line[96];
    const char *p0 = "I386_M5 cdecl=";
    int k = 0;
    for (int i = 0; p0[i]; i++) line[k++] = p0[i];
    write_hex32(line + k, r_cdecl); k += 8;
    const char *p1 = " std=";
    for (int i = 0; p1[i]; i++) line[k++] = p1[i];
    write_hex32(line + k, r_stdcall); k += 8;
    const char *p2 = " fast=";
    for (int i = 0; p2[i]; i++) line[k++] = p2[i];
    write_hex32(line + k, r_fastcall); k += 8;
    const char *p3 = " cb=";
    for (int i = 0; p3[i]; i++) line[k++] = p3[i];
    write_hex32(line + k, r_cb); k += 8;
    const char *p4 = " tls=";
    for (int i = 0; p4[i]; i++) line[k++] = p4[i];
    write_hex32(line + k, r_tls); k += 8;
    line[k++] = '\n';

    sys_write(1, line, (uint32_t)k);
    sys_exit_group(0);
}
