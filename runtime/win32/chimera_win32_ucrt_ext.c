/* Canopus v2.8 — Operation Eclipse
 * Extended Win32 / UCRT / VCRUNTIME140 / ADVAPI32 / WINMM / WS2_32 bridge.
 *
 * Supplies reusable, general-purpose Windows x64 runtime APIs needed by
 * modern MSVC/UCRT PE32+ applications (filesystem enumeration, stat64i32,
 * __stdio_common_* formatting/scanning, float math, time64, multibyte,
 * registry reads, Winsock2 POSIX sockets, and WinMM timers) without
 * duplicating host-thunk definitions or game-specific logic.
 */
#define _POSIX_C_SOURCE 200809L

#include "chimera_vm.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* Shared helpers exported by chimera_win32_rt.c */
extern uint64_t    chimera_win32_alloc(ChimeraVm *vm, size_t size, size_t align, int zero);
extern void        chimera_win32_free(ChimeraVm *vm, uint64_t va);
extern int         chimera_win32_resolve_path(ChimeraVm *vm, const char *win_path, char *out, size_t out_sz);
extern FILE       *chimera_win32_resolve_file(ChimeraVm *vm, uint64_t fp_va);
extern uint64_t    chimera_win32_register_file(ChimeraVm *vm, FILE *fp);
extern void        chimera_win32_set_last_error(ChimeraVm *vm, uint32_t err);
extern const char *chimera_win32_drive_root(ChimeraVm *vm);
extern uint64_t    chimera_win32_get_module_handle(ChimeraVm *vm, const char *name);
extern uint64_t    chimera_win32_crt_environ_va(ChimeraVm *vm);

#define WIN32_ERROR_SUCCESS          0U
#define WIN32_ERROR_FILE_NOT_FOUND   2U
#define WIN32_ERROR_NO_MORE_FILES    18U
#define WIN32_ERROR_INVALID_HANDLE   6U
#define WIN32_INVALID_HANDLE_VALUE   0xFFFFFFFFFFFFFFFFULL

#define WIN32_FILE_ATTRIBUTE_DIRECTORY 0x00000010U
#define WIN32_FILE_ATTRIBUTE_NORMAL    0x00000080U

#define MAX_FIND_HANDLES 64U
#define FIND_HANDLE_BASE 0x0000000000004000ULL

typedef struct {
    int active;
    DIR *dir;
    char dir_path[PATH_MAX];
    char pattern[260];
} Win32FindSlot;

static Win32FindSlot g_find_slots[MAX_FIND_HANDLES];
static int g_wsa_last_error = 0;
static uint64_t g_strtok_va = 0;
static uint64_t g_strtok_pos = 0;
static uint64_t g_cur_exc_va = 0;
static uint64_t g_cur_exc_ctx_va = 0;
static uint64_t g_localtime_va = 0;
static uint64_t g_strerror_va = 0;

static int streq_ci(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static int starts_with_ci(const char *s, const char *prefix) {
    if (!s || !prefix) return 0;
    while (*prefix) {
        if (tolower((unsigned char)*s) != tolower((unsigned char)*prefix)) return 0;
        s++;
        prefix++;
    }
    return 1;
}

static uint64_t w64_arg(ChimeraVm *vm, uint64_t rsp, int idx, uint64_t pc) {
    static const int REGS[4] = {
        CHIMERA_REG_RCX, CHIMERA_REG_RDX, CHIMERA_REG_R8, CHIMERA_REG_R9
    };
    if (idx < 4) return vm->regs[REGS[idx]][0];
    return chimera_rt_load(vm, rsp + 0x28ULL + (uint64_t)(idx - 4) * 8ULL, 8, pc);
}

static double w64_arg_f64(ChimeraVm *vm, uint64_t rsp, int idx, uint64_t pc) {
    double d = 0.0;
    if (idx < 4) {
        memcpy(&d, vm->vregs[idx], 8);
        return d;
    }
    uint64_t bits = chimera_rt_load(vm, rsp + 0x28ULL + (uint64_t)(idx - 4) * 8ULL, 8, pc);
    memcpy(&d, &bits, 8);
    return d;
}

static float w64_arg_f32(ChimeraVm *vm, uint64_t rsp, int idx, uint64_t pc) {
    float f = 0.0f;
    if (idx < 4) {
        memcpy(&f, vm->vregs[idx], 4);
        return f;
    }
    uint32_t bits = (uint32_t)chimera_rt_load(vm, rsp + 0x28ULL + (uint64_t)(idx - 4) * 8ULL, 4, pc);
    memcpy(&f, &bits, 4);
    return f;
}

static void w64_ret_u64(ChimeraVm *vm, uint64_t v) {
    vm->regs[CHIMERA_REG_RAX][0] = v;
    vm->regs[CHIMERA_REG_RAX][1] = ~0ULL;
}

static void w64_ret_f64(ChimeraVm *vm, double d) {
    memset(vm->vregs[0], 0, 32);
    memcpy(vm->vregs[0], &d, 8);
}

static void w64_ret_f32(ChimeraVm *vm, float f) {
    memset(vm->vregs[0], 0, 32);
    memcpy(vm->vregs[0], &f, 4);
}

static void wr_u16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void wr_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void wr_u64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static uint16_t rd_u16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t rd_u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rd_u64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static uint64_t unix_to_filetime(time_t sec, long nsec) {
    if (sec < 0) sec = 0;
    return ((uint64_t)sec + 11644473600ULL) * 10000000ULL + (uint64_t)(nsec / 100L);
}

/* Case-insensitive Windows wildcard matching (* and ?) */
static int win32_wildcard_match(const char *pat, const char *str) {
    if (!pat || !str) return 0;
    if (strcmp(pat, "*") == 0 || strcmp(pat, "*.*") == 0) return 1;
    while (*pat) {
        if (*pat == '*') {
            while (*pat == '*') pat++;
            if (*pat == '\0') return 1;
            while (*str) {
                if (win32_wildcard_match(pat, str)) return 1;
                str++;
            }
            return 0;
        } else if (*pat == '?') {
            if (*str == '\0') return 0;
            pat++;
            str++;
        } else {
            if (tolower((unsigned char)*pat) != tolower((unsigned char)*str)) return 0;
            pat++;
            str++;
        }
    }
    return *str == '\0';
}

/* Populate Windows WIN32_FIND_DATAA (320 bytes) */
static void fill_find_data_a(uint8_t *dst, const char *dir_path, const char *name) {
    memset(dst, 0, 320);
    char full[PATH_MAX];
    snprintf(full, sizeof(full), "%s/%s", dir_path, name);
    struct stat st;
    uint32_t attr = WIN32_FILE_ATTRIBUTE_NORMAL;
    uint64_t fsz = 0;
    uint64_t mtime = unix_to_filetime(0, 0);
    if (stat(full, &st) == 0) {
        if (S_ISDIR(st.st_mode)) attr = WIN32_FILE_ATTRIBUTE_DIRECTORY;
        fsz = (uint64_t)st.st_size;
        mtime = unix_to_filetime(st.st_mtime, 0);
    }
    wr_u32(dst + 0, attr);
    wr_u32(dst + 4, (uint32_t)(mtime & 0xFFFFFFFFULL));
    wr_u32(dst + 8, (uint32_t)(mtime >> 32));
    wr_u32(dst + 12, (uint32_t)(mtime & 0xFFFFFFFFULL));
    wr_u32(dst + 16, (uint32_t)(mtime >> 32));
    wr_u32(dst + 20, (uint32_t)(mtime & 0xFFFFFFFFULL));
    wr_u32(dst + 24, (uint32_t)(mtime >> 32));
    wr_u32(dst + 28, (uint32_t)(fsz >> 32));
    wr_u32(dst + 32, (uint32_t)(fsz & 0xFFFFFFFFULL));
    strncpy((char *)(dst + 44), name, 259);
    dst[44 + 259] = '\0';
}

static int find_next_entry(Win32FindSlot *slot, uint8_t *dst) {
    struct dirent *de;
    while ((de = readdir(slot->dir)) != NULL) {
        if (win32_wildcard_match(slot->pattern, de->d_name)) {
            fill_find_data_a(dst, slot->dir_path, de->d_name);
            return 1;
        }
    }
    return 0;
}

/* Format using Win64 va_list (pointer to 8-byte slots in guest memory) */
static int ucrt_vformat_guest(ChimeraVm *vm, const char *fmt, uint64_t valist_va,
                              char *out, size_t out_sz, uint64_t pc) {
    size_t pos = 0;
    uint64_t arg_idx = 0;
    const char *p = fmt;
    while (*p && pos + 1 < out_sz) {
        if (*p != '%') {
            out[pos++] = *p++;
            continue;
        }
        p++;
        if (*p == '%') {
            out[pos++] = '%';
            p++;
            continue;
        }
        char spec[64];
        size_t sl = 0;
        spec[sl++] = '%';
        while (*p && (*p == '-' || *p == '+' || *p == ' ' || *p == '#' || *p == '0') && sl + 4 < sizeof(spec)) {
            spec[sl++] = *p++;
        }
        if (*p == '*') {
            p++;
            int w = (int)chimera_rt_load(vm, valist_va + (arg_idx++) * 8ULL, 8, pc);
            int wn = snprintf(spec + sl, sizeof(spec) - sl - 4, "%d", w);
            if (wn > 0) sl += (size_t)wn;
        } else {
            while (*p && isdigit((unsigned char)*p) && sl + 4 < sizeof(spec)) spec[sl++] = *p++;
        }
        if (*p == '.' && sl + 4 < sizeof(spec)) {
            spec[sl++] = *p++;
            if (*p == '*') {
                p++;
                int pr = (int)chimera_rt_load(vm, valist_va + (arg_idx++) * 8ULL, 8, pc);
                int pn = snprintf(spec + sl, sizeof(spec) - sl - 4, "%d", pr);
                if (pn > 0) sl += (size_t)pn;
            } else {
                while (*p && isdigit((unsigned char)*p) && sl + 4 < sizeof(spec)) spec[sl++] = *p++;
            }
        }
        int is_ll = 0;
        if (*p == 'l') {
            p++;
            if (*p == 'l') { is_ll = 1; p++; }
        } else if (*p == 'z' || *p == 'I') {
            if (*p == 'I' && p[1] == '6' && p[2] == '4') p += 3;
            else p++;
            is_ll = 1;
        } else if (*p == 'h') {
            p++;
            if (*p == 'h') p++;
        }
        char conv = *p ? *p++ : '\0';
        char tmp[2048];
        int written = 0;
        uint64_t raw = valist_va ? chimera_rt_load(vm, valist_va + (arg_idx++) * 8ULL, 8, pc) : 0;
        if (conv == 's') {
            char sbuf[1024];
            const char *str = "(null)";
            if (raw != 0) str = chimera_rt_copy_cstr(vm, raw, sbuf, sizeof(sbuf), pc);
            spec[sl++] = 's';
            spec[sl] = '\0';
            written = snprintf(tmp, sizeof(tmp), spec, str);
        } else if (conv == 'c') {
            spec[sl++] = 'c';
            spec[sl] = '\0';
            written = snprintf(tmp, sizeof(tmp), spec, (int)(raw & 0xFFU));
        } else if (conv == 'd' || conv == 'i') {
            long long v = is_ll ? (long long)raw : (long long)(int32_t)raw;
            spec[sl++] = 'l'; spec[sl++] = 'l'; spec[sl++] = conv; spec[sl] = '\0';
            written = snprintf(tmp, sizeof(tmp), spec, v);
        } else if (conv == 'u' || conv == 'x' || conv == 'X' || conv == 'o') {
            unsigned long long v = is_ll ? (unsigned long long)raw : (unsigned long long)(uint32_t)raw;
            spec[sl++] = 'l'; spec[sl++] = 'l'; spec[sl++] = conv; spec[sl] = '\0';
            written = snprintf(tmp, sizeof(tmp), spec, v);
        } else if (conv == 'p') {
            spec[sl++] = 'p'; spec[sl] = '\0';
            written = snprintf(tmp, sizeof(tmp), spec, (void *)(uintptr_t)raw);
        } else if (conv == 'f' || conv == 'F' || conv == 'g' || conv == 'G' || conv == 'e' || conv == 'E') {
            double dv = 0.0;
            memcpy(&dv, &raw, 8);
            spec[sl++] = conv; spec[sl] = '\0';
            written = snprintf(tmp, sizeof(tmp), spec, dv);
        } else if (conv != '\0') {
            tmp[0] = '%'; tmp[1] = conv; tmp[2] = '\0'; written = 2;
        }
        if (written > 0) {
            size_t avail = out_sz - 1U - pos;
            size_t take = (size_t)written < avail ? (size_t)written : avail;
            memcpy(out + pos, tmp, take);
            pos += take;
        }
    }
    out[pos] = '\0';
    return (int)pos;
}

/* Basic guest vsscanf using Win64 va_list */
static int ucrt_vscan_str(ChimeraVm *vm, const char *input, const char *fmt, uint64_t valist_va, uint64_t pc) {
    const char *s = input;
    const char *f = fmt;
    int assigned = 0;
    uint64_t arg_idx = 0;
    while (*f) {
        if (isspace((unsigned char)*f)) {
            while (isspace((unsigned char)*s)) s++;
            while (isspace((unsigned char)*f)) f++;
            continue;
        }
        if (*f != '%') {
            if (*s != *f) break;
            s++; f++;
            continue;
        }
        f++;
        if (*f == '%') {
            if (*s != '%') break;
            s++; f++;
            continue;
        }
        int suppress = 0;
        if (*f == '*') { suppress = 1; f++; }
        int width = 0;
        while (isdigit((unsigned char)*f)) { width = width * 10 + (*f - '0'); f++; }
        int is_long = 0, is_ll = 0, is_short = 0;
        if (*f == 'l') { f++; if (*f == 'l') { is_ll = 1; f++; } else is_long = 1; }
        else if (*f == 'h') { f++; is_short = 1; if (*f == 'h') f++; }
        else if (*f == 'z') { f++; is_ll = 1; }
        char conv = *f ? *f++ : '\0';
        uint64_t ptr_va = suppress ? 0 : chimera_rt_load(vm, valist_va + (arg_idx++) * 8ULL, 8, pc);
        if (conv == 'd' || conv == 'i' || conv == 'u' || conv == 'x' || conv == 'X' || conv == 'o') {
            while (isspace((unsigned char)*s)) s++;
            if (!*s) break;
            int base = (conv == 'x' || conv == 'X') ? 16 : (conv == 'o' ? 8 : (conv == 'i' ? 0 : 10));
            char *endp = NULL;
            long long val = strtoll(s, &endp, base);
            if (endp == s) break;
            s = endp;
            if (!suppress && ptr_va) {
                if (is_ll) wr_u64(chimera_rt_host_ptr(vm, ptr_va, 8, 1, pc), (uint64_t)val);
                else if (is_short) wr_u16(chimera_rt_host_ptr(vm, ptr_va, 2, 1, pc), (uint16_t)val);
                else wr_u32(chimera_rt_host_ptr(vm, ptr_va, 4, 1, pc), (uint32_t)val);
                assigned++;
            }
        } else if (conv == 'f' || conv == 'g' || conv == 'e' || conv == 'F' || conv == 'G' || conv == 'E') {
            while (isspace((unsigned char)*s)) s++;
            if (!*s) break;
            char *endp = NULL;
            double val = strtod(s, &endp);
            if (endp == s) break;
            s = endp;
            if (!suppress && ptr_va) {
                if (is_long || is_ll) {
                    memcpy(chimera_rt_host_ptr(vm, ptr_va, 8, 1, pc), &val, 8);
                } else {
                    float fv = (float)val;
                    memcpy(chimera_rt_host_ptr(vm, ptr_va, 4, 1, pc), &fv, 4);
                }
                assigned++;
            }
        } else if (conv == 's') {
            while (isspace((unsigned char)*s)) s++;
            if (!*s) break;
            int max_w = width > 0 ? width : 511;
            char buf[512];
            int k = 0;
            while (*s && !isspace((unsigned char)*s) && k < max_w && k < 511) buf[k++] = *s++;
            buf[k] = '\0';
            if (!suppress && ptr_va) {
                memcpy(chimera_rt_host_ptr(vm, ptr_va, (size_t)k + 1U, 1, pc), buf, (size_t)k + 1U);
                assigned++;
            }
        } else if (conv == 'c') {
            int cnt = width > 0 ? width : 1;
            if (!*s) break;
            for (int k = 0; k < cnt && *s; k++) {
                if (!suppress && ptr_va) {
                    *chimera_rt_host_ptr(vm, ptr_va + (uint64_t)k, 1, 1, pc) = (uint8_t)*s;
                }
                s++;
            }
            if (!suppress) assigned++;
        } else {
            break;
        }
    }
    return assigned;
}

static int dispatch_ws2_32(ChimeraVm *vm, const char *sym, uint64_t rsp, uint64_t pc) {
    if (strcmp(sym, "WSAStartup") == 0) {
        uint16_t req_ver = (uint16_t)w64_arg(vm, rsp, 0, pc);
        uint64_t data_va = w64_arg(vm, rsp, 1, pc);
        if (data_va) {
            uint8_t *p = chimera_rt_host_ptr(vm, data_va, 408, 1, pc);
            memset(p, 0, 408);
            wr_u16(p + 0, req_ver ? req_ver : 0x0202);
            wr_u16(p + 2, 0x0202);
            strncpy((char *)(p + 4), "Canopus WinSock 2.2", 256);
        }
        g_wsa_last_error = 0;
        w64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "WSACleanup") == 0) {
        w64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "WSAGetLastError") == 0) {
        w64_ret_u64(vm, (uint64_t)(uint32_t)g_wsa_last_error);
        return 1;
    }
    if (strcmp(sym, "WSASetLastError") == 0) {
        g_wsa_last_error = (int32_t)w64_arg(vm, rsp, 0, pc);
        w64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "htons") == 0) {
        w64_ret_u64(vm, (uint64_t)htons((uint16_t)w64_arg(vm, rsp, 0, pc)));
        return 1;
    }
    if (strcmp(sym, "ntohs") == 0) {
        w64_ret_u64(vm, (uint64_t)ntohs((uint16_t)w64_arg(vm, rsp, 0, pc)));
        return 1;
    }
    if (strcmp(sym, "htonl") == 0) {
        w64_ret_u64(vm, (uint64_t)htonl((uint32_t)w64_arg(vm, rsp, 0, pc)));
        return 1;
    }
    if (strcmp(sym, "ntohl") == 0) {
        w64_ret_u64(vm, (uint64_t)ntohl((uint32_t)w64_arg(vm, rsp, 0, pc)));
        return 1;
    }
    if (strcmp(sym, "socket") == 0) {
        int af = (int32_t)w64_arg(vm, rsp, 0, pc);
        int type = (int32_t)w64_arg(vm, rsp, 1, pc);
        int proto = (int32_t)w64_arg(vm, rsp, 2, pc);
        int fd = socket(af, type, proto);
        if (fd < 0) { g_wsa_last_error = 10047; w64_ret_u64(vm, ~0ULL); }
        else { w64_ret_u64(vm, (uint64_t)(uint32_t)fd); }
        return 1;
    }
    if (strcmp(sym, "closesocket") == 0) {
        int fd = (int32_t)w64_arg(vm, rsp, 0, pc);
        int r = (fd >= 0) ? close(fd) : -1;
        w64_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "bind") == 0 || strcmp(sym, "connect") == 0) {
        int fd = (int32_t)w64_arg(vm, rsp, 0, pc);
        uint64_t sa_va = w64_arg(vm, rsp, 1, pc);
        int namelen = (int32_t)w64_arg(vm, rsp, 2, pc);
        if (fd < 0 || !sa_va || namelen <= 0 || namelen > 256) {
            g_wsa_last_error = 10022;
            w64_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        uint8_t sa_buf[256];
        memcpy(sa_buf, chimera_rt_host_ptr(vm, sa_va, (size_t)namelen, 0, pc), (size_t)namelen);
        int r = strcmp(sym, "bind") == 0
            ? bind(fd, (const struct sockaddr *)sa_buf, (socklen_t)namelen)
            : connect(fd, (const struct sockaddr *)sa_buf, (socklen_t)namelen);
        if (r < 0) g_wsa_last_error = (errno == EINPROGRESS) ? 10035 : 10049;
        w64_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "setsockopt") == 0 || strcmp(sym, "getsockopt") == 0) {
        /* Map common SOL_SOCKET (0xFFFF -> SOL_SOCKET) options safely */
        int fd = (int32_t)w64_arg(vm, rsp, 0, pc);
        int level = (int32_t)w64_arg(vm, rsp, 1, pc);
        int optname = (int32_t)w64_arg(vm, rsp, 2, pc);
        uint64_t val_va = w64_arg(vm, rsp, 3, pc);
        if (level == 0xFFFF) level = SOL_SOCKET;
        if (strcmp(sym, "setsockopt") == 0) {
            int optlen = (int32_t)w64_arg(vm, rsp, 4, pc);
            int host_opt = optname;
            if (level == SOL_SOCKET) {
                if (optname == 0x0004) host_opt = SO_REUSEADDR;
                else if (optname == 0x0020) host_opt = SO_BROADCAST;
                else if (optname == 0x1001) host_opt = SO_SNDBUF;
                else if (optname == 0x1002) host_opt = SO_RCVBUF;
            }
            if (fd >= 0 && val_va && optlen > 0 && optlen <= 64) {
                uint8_t tmp[64];
                memcpy(tmp, chimera_rt_host_ptr(vm, val_va, (size_t)optlen, 0, pc), (size_t)optlen);
                (void)setsockopt(fd, level, host_opt, tmp, (socklen_t)optlen);
            }
            w64_ret_u64(vm, 0);
        } else {
            w64_ret_u64(vm, 0);
        }
        return 1;
    }
    if (strcmp(sym, "ioctlsocket") == 0) {
        int fd = (int32_t)w64_arg(vm, rsp, 0, pc);
        uint32_t cmd = (uint32_t)w64_arg(vm, rsp, 1, pc);
        uint64_t argp_va = w64_arg(vm, rsp, 2, pc);
        if (fd >= 0 && cmd == 0x8004667EU && argp_va) { /* FIONBIO */
            uint32_t nb = rd_u32(chimera_rt_host_ptr(vm, argp_va, 4, 0, pc));
            int fl = fcntl(fd, F_GETFL, 0);
            if (fl >= 0) fcntl(fd, F_SETFL, nb ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK));
        }
        w64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "getsockname") == 0) {
        int fd = (int32_t)w64_arg(vm, rsp, 0, pc);
        uint64_t sa_va = w64_arg(vm, rsp, 1, pc);
        uint64_t len_va = w64_arg(vm, rsp, 2, pc);
        if (fd >= 0 && sa_va && len_va) {
            socklen_t sl = (socklen_t)rd_u32(chimera_rt_host_ptr(vm, len_va, 4, 0, pc));
            if (sl > 256) sl = 256;
            uint8_t buf[256];
            memset(buf, 0, sizeof(buf));
            int r = getsockname(fd, (struct sockaddr *)buf, &sl);
            if (r == 0) {
                memcpy(chimera_rt_host_ptr(vm, sa_va, sl, 1, pc), buf, sl);
                wr_u32(chimera_rt_host_ptr(vm, len_va, 4, 1, pc), (uint32_t)sl);
            }
            w64_ret_u64(vm, (uint64_t)(int64_t)r);
            return 1;
        }
        w64_ret_u64(vm, (uint64_t)(int64_t)-1);
        return 1;
    }
    if (strcmp(sym, "select") == 0) {
        /* Non-blocking poll stub: return 0 (no sockets ready) */
        w64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "__WSAFDIsSet") == 0 || strcmp(sym, "shutdown") == 0) {
        w64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "gethostbyname") == 0 || strcmp(sym, "gethostbyaddr") == 0) {
        g_wsa_last_error = 11001;
        w64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "WSASendTo") == 0 || strcmp(sym, "WSARecvFrom") == 0) {
        g_wsa_last_error = 10035; /* WSAEWOULDBLOCK */
        w64_ret_u64(vm, (uint64_t)(int64_t)-1);
        return 1;
    }
    return 0;
}

static int dispatch_kernel32_ext(ChimeraVm *vm, const char *sym, uint64_t rsp, uint64_t pc) {
    if (strcmp(sym, "FindFirstFileA") == 0) {
        uint64_t pat_va = w64_arg(vm, rsp, 0, pc);
        uint64_t data_va = w64_arg(vm, rsp, 1, pc);
        char win_pat[PATH_MAX];
        chimera_rt_copy_cstr(vm, pat_va, win_pat, sizeof(win_pat), pc);
        /* Split into dir + wildcard basename */
        char dir_part[PATH_MAX];
        char base_part[260];
        const char *slash = NULL;
        for (const char *q = win_pat; *q; q++) {
            if (*q == '/' || *q == '\\') slash = q;
        }
        if (slash) {
            size_t dlen = (size_t)(slash - win_pat);
            if (dlen >= sizeof(dir_part)) dlen = sizeof(dir_part) - 1;
            memcpy(dir_part, win_pat, dlen);
            dir_part[dlen] = '\0';
            strncpy(base_part, slash + 1, sizeof(base_part) - 1);
            base_part[sizeof(base_part) - 1] = '\0';
        } else {
            strcpy(dir_part, ".");
            strncpy(base_part, win_pat, sizeof(base_part) - 1);
            base_part[sizeof(base_part) - 1] = '\0';
        }
        char host_dir[PATH_MAX];
        if (chimera_win32_resolve_path(vm, dir_part[0] ? dir_part : ".", host_dir, sizeof(host_dir)) != 0) {
            chimera_win32_set_last_error(vm, WIN32_ERROR_FILE_NOT_FOUND);
            w64_ret_u64(vm, WIN32_INVALID_HANDLE_VALUE);
            return 1;
        }
        DIR *d = opendir(host_dir);
        if (!d) {
            chimera_win32_set_last_error(vm, WIN32_ERROR_FILE_NOT_FOUND);
            w64_ret_u64(vm, WIN32_INVALID_HANDLE_VALUE);
            return 1;
        }
        for (uint32_t i = 0; i < MAX_FIND_HANDLES; i++) {
            if (!g_find_slots[i].active) {
                g_find_slots[i].active = 1;
                g_find_slots[i].dir = d;
                strncpy(g_find_slots[i].dir_path, host_dir, sizeof(g_find_slots[i].dir_path) - 1);
                strncpy(g_find_slots[i].pattern, base_part[0] ? base_part : "*", sizeof(g_find_slots[i].pattern) - 1);
                uint8_t *dst = chimera_rt_host_ptr(vm, data_va, 320, 1, pc);
                if (find_next_entry(&g_find_slots[i], dst)) {
                    chimera_win32_set_last_error(vm, WIN32_ERROR_SUCCESS);
                    w64_ret_u64(vm, FIND_HANDLE_BASE + i);
                } else {
                    closedir(d);
                    g_find_slots[i].active = 0;
                    chimera_win32_set_last_error(vm, WIN32_ERROR_FILE_NOT_FOUND);
                    w64_ret_u64(vm, WIN32_INVALID_HANDLE_VALUE);
                }
                return 1;
            }
        }
        closedir(d);
        w64_ret_u64(vm, WIN32_INVALID_HANDLE_VALUE);
        return 1;
    }
    if (strcmp(sym, "FindNextFileA") == 0) {
        uint64_t h = w64_arg(vm, rsp, 0, pc);
        uint64_t data_va = w64_arg(vm, rsp, 1, pc);
        if (h >= FIND_HANDLE_BASE && h < FIND_HANDLE_BASE + MAX_FIND_HANDLES) {
            Win32FindSlot *slot = &g_find_slots[h - FIND_HANDLE_BASE];
            if (slot->active && slot->dir) {
                uint8_t *dst = chimera_rt_host_ptr(vm, data_va, 320, 1, pc);
                if (find_next_entry(slot, dst)) {
                    w64_ret_u64(vm, 1);
                    return 1;
                }
            }
        }
        chimera_win32_set_last_error(vm, WIN32_ERROR_NO_MORE_FILES);
        w64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "FindClose") == 0) {
        uint64_t h = w64_arg(vm, rsp, 0, pc);
        if (h >= FIND_HANDLE_BASE && h < FIND_HANDLE_BASE + MAX_FIND_HANDLES) {
            Win32FindSlot *slot = &g_find_slots[h - FIND_HANDLE_BASE];
            if (slot->active) {
                if (slot->dir) closedir(slot->dir);
                slot->dir = NULL;
                slot->active = 0;
                w64_ret_u64(vm, 1);
                return 1;
            }
        }
        w64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "GetSystemTimeAsFileTime") == 0) {
        uint64_t out_va = w64_arg(vm, rsp, 0, pc);
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        uint64_t ft = unix_to_filetime(ts.tv_sec, ts.tv_nsec);
        if (out_va) {
            uint8_t *p = chimera_rt_host_ptr(vm, out_va, 8, 1, pc);
            wr_u32(p + 0, (uint32_t)(ft & 0xFFFFFFFFULL));
            wr_u32(p + 4, (uint32_t)(ft >> 32));
        }
        w64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "InitializeSListHead") == 0) {
        uint64_t hdr_va = w64_arg(vm, rsp, 0, pc);
        if (hdr_va) memset(chimera_rt_host_ptr(vm, hdr_va, 16, 1, pc), 0, 16);
        w64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "GetModuleHandleW") == 0) {
        uint64_t wva = w64_arg(vm, rsp, 0, pc);
        if (wva == 0) {
            w64_ret_u64(vm, chimera_win32_get_module_handle(vm, NULL));
            return 1;
        }
        char name[128];
        size_t i = 0;
        while (i + 1 < sizeof(name)) {
            uint16_t ch = (uint16_t)chimera_rt_load(vm, wva + i * 2ULL, 2, pc);
            if (ch == 0) break;
            name[i++] = (char)(ch & 0x7FU);
        }
        name[i] = '\0';
        w64_ret_u64(vm, chimera_win32_get_module_handle(vm, name));
        return 1;
    }
    if (strcmp(sym, "GetConsoleScreenBufferInfo") == 0) {
        uint64_t info_va = w64_arg(vm, rsp, 1, pc);
        if (info_va) {
            uint8_t *p = chimera_rt_host_ptr(vm, info_va, 22, 1, pc);
            memset(p, 0, 22);
            wr_u16(p + 0, 80); wr_u16(p + 2, 25);   /* dwSize */
            wr_u16(p + 8, 0x07);                    /* wAttributes */
            wr_u16(p + 14, 79); wr_u16(p + 16, 24); /* srWindow */
            wr_u16(p + 18, 80); wr_u16(p + 20, 25); /* dwMaximumWindowSize */
        }
        w64_ret_u64(vm, 1);
        return 1;
    }
    if (strcmp(sym, "SetConsoleTextAttribute") == 0) {
        w64_ret_u64(vm, 1);
        return 1;
    }
    if (strcmp(sym, "UnhandledExceptionFilter") == 0) {
        w64_ret_u64(vm, 1);
        return 1;
    }
    if (strcmp(sym, "RtlCaptureContext") == 0 ||
        strcmp(sym, "RtlLookupFunctionEntry") == 0 ||
        strcmp(sym, "RtlVirtualUnwind") == 0) {
        w64_ret_u64(vm, 0);
        return 1;
    }
    return 0;
}

static int dispatch_crt_ext(ChimeraVm *vm, const char *sym, uint64_t rsp, uint64_t pc) {
    /* VCRUNTIME140 exception helpers */
    if (strcmp(sym, "__C_specific_handler") == 0) {
        w64_ret_u64(vm, 1); /* ExceptionContinueSearch */
        return 1;
    }
    if (strcmp(sym, "__current_exception") == 0) {
        if (!g_cur_exc_va) g_cur_exc_va = chimera_win32_alloc(vm, 16, 16, 1);
        w64_ret_u64(vm, g_cur_exc_va);
        return 1;
    }
    if (strcmp(sym, "__current_exception_context") == 0) {
        if (!g_cur_exc_ctx_va) g_cur_exc_ctx_va = chimera_win32_alloc(vm, 16, 16, 1);
        w64_ret_u64(vm, g_cur_exc_ctx_va);
        return 1;
    }

    /* UCRT startup / lifecycle */
    if (strcmp(sym, "_configure_narrow_argv") == 0 ||
        strcmp(sym, "_initialize_narrow_environment") == 0 ||
        strcmp(sym, "_set_new_mode") == 0 ||
        strcmp(sym, "_configthreadlocale") == 0 ||
        strcmp(sym, "_set_app_type") == 0 ||
        strcmp(sym, "_set_fmode") == 0 ||
        strcmp(sym, "_register_thread_local_exe_atexit_callback") == 0 ||
        strcmp(sym, "_seh_filter_exe") == 0) {
        w64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "_get_initial_narrow_environment") == 0) {
        w64_ret_u64(vm, chimera_win32_crt_environ_va(vm));
        return 1;
    }
    if (strcmp(sym, "_initialize_onexit_table") == 0) {
        uint64_t tbl_va = w64_arg(vm, rsp, 0, pc);
        if (tbl_va) memset(chimera_rt_host_ptr(vm, tbl_va, 24, 1, pc), 0, 24);
        w64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "_register_onexit_function") == 0) {
        w64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "terminate") == 0) {
        vm->exit_requested = 1;
        vm->exit_code = 3;
        w64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "strerror") == 0) {
        int errnum = (int32_t)w64_arg(vm, rsp, 0, pc);
        const char *msg = strerror(errnum);
        if (!msg) msg = "unknown error";
        if (!g_strerror_va) g_strerror_va = chimera_win32_alloc(vm, 256, 16, 1);
        uint8_t *dst = chimera_rt_host_ptr(vm, g_strerror_va, 256, 1, pc);
        strncpy((char *)dst, msg, 255);
        dst[255] = '\0';
        w64_ret_u64(vm, g_strerror_va);
        return 1;
    }
    if (strcmp(sym, "perror") == 0) {
        uint64_t sva = w64_arg(vm, rsp, 0, pc);
        char sbuf[256];
        if (sva) {
            chimera_rt_copy_cstr(vm, sva, sbuf, sizeof(sbuf), pc);
            fprintf(stderr, "%s: %s\n", sbuf, strerror(errno));
        } else {
            fprintf(stderr, "%s\n", strerror(errno));
        }
        w64_ret_u64(vm, 0);
        return 1;
    }

    /* UCRT __stdio_common_* formatting & scanning */
    if (strcmp(sym, "__stdio_common_vsprintf") == 0 ||
        strcmp(sym, "__stdio_common_vsprintf_s") == 0) {
        uint64_t buf_va = w64_arg(vm, rsp, 1, pc);
        size_t buf_cnt = (size_t)w64_arg(vm, rsp, 2, pc);
        uint64_t fmt_va = w64_arg(vm, rsp, 3, pc);
        uint64_t valist_va = w64_arg(vm, rsp, 5, pc);
        char fmt[2048];
        char out[16384];
        chimera_rt_copy_cstr(vm, fmt_va, fmt, sizeof(fmt), pc);
        int n = ucrt_vformat_guest(vm, fmt, valist_va, out, sizeof(out), pc);
        if (buf_va != 0 && buf_cnt > 0) {
            size_t copy_n = (size_t)n < (buf_cnt - 1U) ? (size_t)n : (buf_cnt - 1U);
            uint8_t *dst = chimera_rt_host_ptr(vm, buf_va, copy_n + 1U, 1, pc);
            if (copy_n > 0) memcpy(dst, out, copy_n);
            dst[copy_n] = '\0';
        }
        w64_ret_u64(vm, (uint64_t)(int64_t)n);
        return 1;
    }
    if (strcmp(sym, "__stdio_common_vfprintf") == 0) {
        FILE *fp = chimera_win32_resolve_file(vm, w64_arg(vm, rsp, 1, pc));
        uint64_t fmt_va = w64_arg(vm, rsp, 2, pc);
        uint64_t valist_va = w64_arg(vm, rsp, 4, pc);
        if (!fp) { w64_ret_u64(vm, (uint64_t)(int64_t)-1); return 1; }
        char fmt[2048];
        char out[16384];
        chimera_rt_copy_cstr(vm, fmt_va, fmt, sizeof(fmt), pc);
        int n = ucrt_vformat_guest(vm, fmt, valist_va, out, sizeof(out), pc);
        if (n > 0) {
            fwrite(out, 1, (size_t)n, fp);
            fflush(fp);
            if (fp == stdout || fp == stderr) vm->output_bytes += (uint64_t)n;
        }
        w64_ret_u64(vm, (uint64_t)(int64_t)n);
        return 1;
    }
    if (strcmp(sym, "__stdio_common_vsscanf") == 0) {
        uint64_t buf_va = w64_arg(vm, rsp, 1, pc);
        uint64_t fmt_va = w64_arg(vm, rsp, 3, pc);
        uint64_t valist_va = w64_arg(vm, rsp, 5, pc);
        char inp[4096], fmt[1024];
        chimera_rt_copy_cstr(vm, buf_va, inp, sizeof(inp), pc);
        chimera_rt_copy_cstr(vm, fmt_va, fmt, sizeof(fmt), pc);
        w64_ret_u64(vm, (uint64_t)(int64_t)ucrt_vscan_str(vm, inp, fmt, valist_va, pc));
        return 1;
    }
    if (strcmp(sym, "__stdio_common_vfscanf") == 0) {
        FILE *fp = chimera_win32_resolve_file(vm, w64_arg(vm, rsp, 1, pc));
        uint64_t fmt_va = w64_arg(vm, rsp, 2, pc);
        uint64_t valist_va = w64_arg(vm, rsp, 4, pc);
        if (!fp) { w64_ret_u64(vm, (uint64_t)(int64_t)EOF); return 1; }
        char line[4096], fmt[1024];
        if (!fgets(line, sizeof(line), fp)) { w64_ret_u64(vm, (uint64_t)(int64_t)EOF); return 1; }
        chimera_rt_copy_cstr(vm, fmt_va, fmt, sizeof(fmt), pc);
        w64_ret_u64(vm, (uint64_t)(int64_t)ucrt_vscan_str(vm, line, fmt, valist_va, pc));
        return 1;
    }

    /* Stdio file ops */
    if (strcmp(sym, "fseek") == 0 || strcmp(sym, "_fseeki64") == 0) {
        FILE *fp = chimera_win32_resolve_file(vm, w64_arg(vm, rsp, 0, pc));
        int64_t off = (strcmp(sym, "fseek") == 0) ? (int64_t)(int32_t)w64_arg(vm, rsp, 1, pc) : (int64_t)w64_arg(vm, rsp, 1, pc);
        int whence = (int32_t)w64_arg(vm, rsp, 2, pc);
        int r = fp ? fseeko(fp, (off_t)off, whence) : -1;
        w64_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "ftell") == 0 || strcmp(sym, "_ftelli64") == 0) {
        FILE *fp = chimera_win32_resolve_file(vm, w64_arg(vm, rsp, 0, pc));
        int64_t pos = fp ? (int64_t)ftello(fp) : -1;
        w64_ret_u64(vm, (uint64_t)pos);
        return 1;
    }
    if (strcmp(sym, "rewind") == 0) {
        FILE *fp = chimera_win32_resolve_file(vm, w64_arg(vm, rsp, 0, pc));
        if (fp) rewind(fp);
        w64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "_chsize_s") == 0) {
        int fd = (int32_t)w64_arg(vm, rsp, 0, pc);
        int64_t sz = (int64_t)w64_arg(vm, rsp, 1, pc);
        int r = (fd >= 0 && sz >= 0 && ftruncate(fd, (off_t)sz) == 0) ? 0 : EBADF;
        w64_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "_wfopen_s") == 0) {
        uint64_t out_fp_va = w64_arg(vm, rsp, 0, pc);
        uint64_t wpath_va = w64_arg(vm, rsp, 1, pc);
        uint64_t wmode_va = w64_arg(vm, rsp, 2, pc);
        char path[PATH_MAX], mode[32], host_path[PATH_MAX];
        size_t i = 0;
        while (i + 1 < sizeof(path)) {
            uint16_t ch = (uint16_t)chimera_rt_load(vm, wpath_va + i * 2ULL, 2, pc);
            if (!ch) break;
            path[i++] = (char)(ch & 0x7FU);
        }
        path[i] = '\0';
        i = 0;
        while (i + 1 < sizeof(mode)) {
            uint16_t ch = (uint16_t)chimera_rt_load(vm, wmode_va + i * 2ULL, 2, pc);
            if (!ch) break;
            mode[i++] = (char)(ch & 0x7FU);
        }
        mode[i] = '\0';
        if (chimera_win32_resolve_path(vm, path, host_path, sizeof(host_path)) != 0) {
            if (out_fp_va) wr_u64(chimera_rt_host_ptr(vm, out_fp_va, 8, 1, pc), 0);
            w64_ret_u64(vm, ENOENT);
            return 1;
        }
        FILE *fp = fopen(host_path, mode);
        if (!fp) {
            if (out_fp_va) wr_u64(chimera_rt_host_ptr(vm, out_fp_va, 8, 1, pc), 0);
            w64_ret_u64(vm, (uint64_t)errno);
            return 1;
        }
        uint64_t slot_va = chimera_win32_register_file(vm, fp);
        if (out_fp_va) wr_u64(chimera_rt_host_ptr(vm, out_fp_va, 8, 1, pc), slot_va);
        w64_ret_u64(vm, slot_va ? 0 : EMFILE);
        return 1;
    }

    /* Filesystem */
    if (strcmp(sym, "_access") == 0) {
        char path[PATH_MAX], host_path[PATH_MAX];
        chimera_rt_copy_cstr(vm, w64_arg(vm, rsp, 0, pc), path, sizeof(path), pc);
        int mode = (int32_t)w64_arg(vm, rsp, 1, pc);
        int amode = F_OK;
        if (mode & 4) amode |= R_OK;
        if (mode & 2) amode |= W_OK;
        if (chimera_win32_resolve_path(vm, path, host_path, sizeof(host_path)) != 0) {
            w64_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        w64_ret_u64(vm, (uint64_t)(int64_t)access(host_path, amode));
        return 1;
    }
    if (strcmp(sym, "_mkdir") == 0) {
        char path[PATH_MAX], host_path[PATH_MAX];
        chimera_rt_copy_cstr(vm, w64_arg(vm, rsp, 0, pc), path, sizeof(path), pc);
        if (chimera_win32_resolve_path(vm, path, host_path, sizeof(host_path)) != 0) {
            w64_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        int r = mkdir(host_path, 0755);
        w64_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "_getcwd") == 0) {
        uint64_t buf_va = w64_arg(vm, rsp, 0, pc);
        int maxlen = (int32_t)w64_arg(vm, rsp, 1, pc);
        char cwd[PATH_MAX];
        strcpy(cwd, "C:\\");
        char host_cwd[PATH_MAX];
        const char *root = chimera_win32_drive_root(vm);
        if (getcwd(host_cwd, sizeof(host_cwd)) && root && root[0]) {
            size_t rlen = strlen(root);
            if (strncmp(host_cwd, root, rlen) == 0 && (host_cwd[rlen] == '/' || host_cwd[rlen] == '\0')) {
                const char *sub = host_cwd + rlen;
                while (*sub == '/') sub++;
                if (*sub) {
                    snprintf(cwd, sizeof(cwd), "C:\\%s", sub);
                    for (char *q = cwd; *q; q++) if (*q == '/') *q = '\\';
                }
            }
        }
        size_t len = strlen(cwd) + 1U;
        if (buf_va == 0) {
            size_t alloc_n = (maxlen > (int)len) ? (size_t)maxlen : len;
            buf_va = chimera_win32_alloc(vm, alloc_n, 16, 1);
            if (!buf_va) { w64_ret_u64(vm, 0); return 1; }
        } else if (maxlen <= (int)strlen(cwd)) {
            w64_ret_u64(vm, 0);
            return 1;
        }
        memcpy(chimera_rt_host_ptr(vm, buf_va, len, 1, pc), cwd, len);
        w64_ret_u64(vm, buf_va);
        return 1;
    }
    if (strcmp(sym, "_fullpath") == 0) {
        uint64_t abs_va = w64_arg(vm, rsp, 0, pc);
        uint64_t rel_va = w64_arg(vm, rsp, 1, pc);
        size_t max_len = (size_t)w64_arg(vm, rsp, 2, pc);
        char rel[PATH_MAX], host_path[PATH_MAX], win_out[PATH_MAX];
        chimera_rt_copy_cstr(vm, rel_va, rel, sizeof(rel), pc);
        if (chimera_win32_resolve_path(vm, rel, host_path, sizeof(host_path)) != 0) {
            strncpy(win_out, rel, sizeof(win_out) - 1);
            win_out[sizeof(win_out) - 1] = '\0';
        } else {
            const char *root = chimera_win32_drive_root(vm);
            size_t rlen = strlen(root);
            const char *sub = (strncmp(host_path, root, rlen) == 0) ? host_path + rlen : host_path;
            while (*sub == '/') sub++;
            snprintf(win_out, sizeof(win_out), "C:\\%s", sub);
            for (char *q = win_out; *q; q++) if (*q == '/') *q = '\\';
        }
        size_t need = strlen(win_out) + 1U;
        if (abs_va == 0) {
            abs_va = chimera_win32_alloc(vm, need, 16, 1);
            if (!abs_va) { w64_ret_u64(vm, 0); return 1; }
        } else if (max_len < need) {
            w64_ret_u64(vm, 0);
            return 1;
        }
        memcpy(chimera_rt_host_ptr(vm, abs_va, need, 1, pc), win_out, need);
        w64_ret_u64(vm, abs_va);
        return 1;
    }
    if (strcmp(sym, "_splitpath_s") == 0) {
        char path[PATH_MAX];
        chimera_rt_copy_cstr(vm, w64_arg(vm, rsp, 0, pc), path, sizeof(path), pc);
        uint64_t drv_va = w64_arg(vm, rsp, 1, pc); size_t drv_n = (size_t)w64_arg(vm, rsp, 2, pc);
        uint64_t dir_va = w64_arg(vm, rsp, 3, pc); size_t dir_n = (size_t)w64_arg(vm, rsp, 4, pc);
        uint64_t fn_va  = w64_arg(vm, rsp, 5, pc); size_t fn_n  = (size_t)w64_arg(vm, rsp, 6, pc);
        uint64_t ext_va = w64_arg(vm, rsp, 7, pc); size_t ext_n = (size_t)w64_arg(vm, rsp, 8, pc);
        const char *p = path;
        char drv[4] = "", dir[PATH_MAX] = "", fn[260] = "", ext[64] = "";
        if (isalpha((unsigned char)p[0]) && p[1] == ':') {
            drv[0] = p[0]; drv[1] = ':'; drv[2] = '\0';
            p += 2;
        }
        const char *last_slash = NULL;
        for (const char *q = p; *q; q++) if (*q == '/' || *q == '\\') last_slash = q;
        const char *fname = p;
        if (last_slash) {
            size_t dl = (size_t)(last_slash - p + 1);
            if (dl >= sizeof(dir)) dl = sizeof(dir) - 1;
            memcpy(dir, p, dl); dir[dl] = '\0';
            fname = last_slash + 1;
        }
        const char *dot = strrchr(fname, '.');
        if (dot) {
            size_t fl = (size_t)(dot - fname);
            if (fl >= sizeof(fn)) fl = sizeof(fn) - 1;
            memcpy(fn, fname, fl); fn[fl] = '\0';
            strncpy(ext, dot, sizeof(ext) - 1);
        } else {
            strncpy(fn, fname, sizeof(fn) - 1);
        }
        if (drv_va && drv_n) { strncpy((char *)chimera_rt_host_ptr(vm, drv_va, drv_n, 1, pc), drv, drv_n - 1); }
        if (dir_va && dir_n) { strncpy((char *)chimera_rt_host_ptr(vm, dir_va, dir_n, 1, pc), dir, dir_n - 1); }
        if (fn_va  && fn_n)  { strncpy((char *)chimera_rt_host_ptr(vm, fn_va,  fn_n,  1, pc), fn,  fn_n  - 1); }
        if (ext_va && ext_n) { strncpy((char *)chimera_rt_host_ptr(vm, ext_va, ext_n, 1, pc), ext, ext_n - 1); }
        w64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "_stat64i32") == 0) {
        char path[PATH_MAX], host_path[PATH_MAX];
        chimera_rt_copy_cstr(vm, w64_arg(vm, rsp, 0, pc), path, sizeof(path), pc);
        uint64_t st_va = w64_arg(vm, rsp, 1, pc);
        if (chimera_win32_resolve_path(vm, path, host_path, sizeof(host_path)) != 0) {
            w64_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        struct stat st;
        if (stat(host_path, &st) != 0) {
            w64_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        /* Windows struct _stat64i32 (48 bytes on x64) */
        uint8_t *dst = chimera_rt_host_ptr(vm, st_va, 48, 1, pc);
        memset(dst, 0, 48);
        uint16_t wmode = 0;
        if (S_ISDIR(st.st_mode)) wmode |= 0x4000U;
        if (S_ISREG(st.st_mode)) wmode |= 0x8000U;
        wmode |= (uint16_t)(st.st_mode & 0777U);
        wr_u32(dst + 0, (uint32_t)st.st_dev);
        wr_u16(dst + 4, (uint16_t)st.st_ino);
        wr_u16(dst + 6, wmode);
        wr_u16(dst + 8, (uint16_t)st.st_nlink);
        wr_u32(dst + 20, (uint32_t)st.st_size);
        wr_u64(dst + 24, (uint64_t)st.st_atime);
        wr_u64(dst + 32, (uint64_t)st.st_mtime);
        wr_u64(dst + 40, (uint64_t)st.st_ctime);
        w64_ret_u64(vm, 0);
        return 1;
    }

    /* Float & double math */
    if (strcmp(sym, "sinf") == 0)  { w64_ret_f32(vm, sinf(w64_arg_f32(vm, rsp, 0, pc))); return 1; }
    if (strcmp(sym, "cosf") == 0)  { w64_ret_f32(vm, cosf(w64_arg_f32(vm, rsp, 0, pc))); return 1; }
    if (strcmp(sym, "sqrtf") == 0) { w64_ret_f32(vm, sqrtf(w64_arg_f32(vm, rsp, 0, pc))); return 1; }
    if (strcmp(sym, "floorf") == 0){ w64_ret_f32(vm, floorf(w64_arg_f32(vm, rsp, 0, pc))); return 1; }
    if (strcmp(sym, "roundf") == 0){ w64_ret_f32(vm, roundf(w64_arg_f32(vm, rsp, 0, pc))); return 1; }
    if (strcmp(sym, "atan2f") == 0){ w64_ret_f32(vm, atan2f(w64_arg_f32(vm, rsp, 0, pc), w64_arg_f32(vm, rsp, 1, pc))); return 1; }
    if (strcmp(sym, "atan") == 0)  { w64_ret_f64(vm, atan(w64_arg_f64(vm, rsp, 0, pc))); return 1; }
    if (strcmp(sym, "log") == 0)   { w64_ret_f64(vm, log(w64_arg_f64(vm, rsp, 0, pc))); return 1; }
    if (strcmp(sym, "pow") == 0)   { w64_ret_f64(vm, pow(w64_arg_f64(vm, rsp, 0, pc), w64_arg_f64(vm, rsp, 1, pc))); return 1; }
    if (strcmp(sym, "ldexp") == 0) { w64_ret_f64(vm, ldexp(w64_arg_f64(vm, rsp, 0, pc), (int32_t)w64_arg(vm, rsp, 1, pc))); return 1; }

    /* Convert */
    if (strcmp(sym, "atof") == 0) {
        char buf[128];
        chimera_rt_copy_cstr(vm, w64_arg(vm, rsp, 0, pc), buf, sizeof(buf), pc);
        w64_ret_f64(vm, atof(buf));
        return 1;
    }
    if (strcmp(sym, "strtof") == 0) {
        uint64_t sva = w64_arg(vm, rsp, 0, pc);
        uint64_t end_va = w64_arg(vm, rsp, 1, pc);
        char buf[256];
        chimera_rt_copy_cstr(vm, sva, buf, sizeof(buf), pc);
        char *endp = NULL;
        float f = strtof(buf, &endp);
        if (end_va) wr_u64(chimera_rt_host_ptr(vm, end_va, 8, 1, pc), endp ? (sva + (uint64_t)(endp - buf)) : sva);
        w64_ret_f32(vm, f);
        return 1;
    }
    if (strcmp(sym, "strtoll") == 0) {
        uint64_t sva = w64_arg(vm, rsp, 0, pc);
        uint64_t end_va = w64_arg(vm, rsp, 1, pc);
        int base = (int32_t)w64_arg(vm, rsp, 2, pc);
        char buf[256];
        chimera_rt_copy_cstr(vm, sva, buf, sizeof(buf), pc);
        char *endp = NULL;
        long long v = strtoll(buf, &endp, base);
        if (end_va) wr_u64(chimera_rt_host_ptr(vm, end_va, 8, 1, pc), endp ? (sva + (uint64_t)(endp - buf)) : sva);
        w64_ret_u64(vm, (uint64_t)v);
        return 1;
    }

    /* String / ctype / multibyte */
    if (strcmp(sym, "strcpy") == 0) {
        uint64_t dst_va = w64_arg(vm, rsp, 0, pc);
        char src[4096];
        chimera_rt_copy_cstr(vm, w64_arg(vm, rsp, 1, pc), src, sizeof(src), pc);
        size_t len = strlen(src) + 1U;
        memcpy(chimera_rt_host_ptr(vm, dst_va, len, 1, pc), src, len);
        w64_ret_u64(vm, dst_va);
        return 1;
    }
    if (strcmp(sym, "strncpy") == 0) {
        uint64_t dst_va = w64_arg(vm, rsp, 0, pc);
        uint64_t src_va = w64_arg(vm, rsp, 1, pc);
        size_t n = (size_t)w64_arg(vm, rsp, 2, pc);
        if (n > 0) {
            char src[4096];
            chimera_rt_copy_cstr(vm, src_va, src, sizeof(src), pc);
            uint8_t *dst = chimera_rt_host_ptr(vm, dst_va, n, 1, pc);
            strncpy((char *)dst, src, n);
        }
        w64_ret_u64(vm, dst_va);
        return 1;
    }
    if (strcmp(sym, "strncat") == 0) {
        uint64_t dst_va = w64_arg(vm, rsp, 0, pc);
        char dst_s[4096], src_s[4096];
        chimera_rt_copy_cstr(vm, dst_va, dst_s, sizeof(dst_s), pc);
        chimera_rt_copy_cstr(vm, w64_arg(vm, rsp, 1, pc), src_s, sizeof(src_s), pc);
        size_t n = (size_t)w64_arg(vm, rsp, 2, pc);
        size_t dlen = strlen(dst_s);
        size_t slen = strlen(src_s);
        if (slen > n) slen = n;
        uint8_t *dst = chimera_rt_host_ptr(vm, dst_va + dlen, slen + 1U, 1, pc);
        memcpy(dst, src_s, slen);
        dst[slen] = '\0';
        w64_ret_u64(vm, dst_va);
        return 1;
    }
    if (strcmp(sym, "_strdup") == 0) {
        char src[4096];
        chimera_rt_copy_cstr(vm, w64_arg(vm, rsp, 0, pc), src, sizeof(src), pc);
        size_t len = strlen(src) + 1U;
        uint64_t va = chimera_win32_alloc(vm, len, 16, 0);
        if (va) memcpy(chimera_rt_host_ptr(vm, va, len, 1, pc), src, len);
        w64_ret_u64(vm, va);
        return 1;
    }
    if (strcmp(sym, "strtok") == 0) {
        uint64_t sva = w64_arg(vm, rsp, 0, pc);
        char delim[128];
        chimera_rt_copy_cstr(vm, w64_arg(vm, rsp, 1, pc), delim, sizeof(delim), pc);
        if (sva != 0) { g_strtok_va = sva; g_strtok_pos = 0; }
        if (!g_strtok_va) { w64_ret_u64(vm, 0); return 1; }
        uint64_t cur = g_strtok_va + g_strtok_pos;
        /* Skip leading delimiters */
        for (;;) {
            uint8_t c = *chimera_rt_host_ptr(vm, cur, 1, 0, pc);
            if (c == 0) { g_strtok_va = 0; w64_ret_u64(vm, 0); return 1; }
            if (!strchr(delim, (int)c)) break;
            cur++; g_strtok_pos++;
        }
        uint64_t tok = cur;
        for (;;) {
            uint8_t c = *chimera_rt_host_ptr(vm, cur, 1, 0, pc);
            if (c == 0) { g_strtok_va = 0; break; }
            if (strchr(delim, (int)c)) {
                *chimera_rt_host_ptr(vm, cur, 1, 1, pc) = 0;
                g_strtok_pos = (cur - g_strtok_va) + 1U;
                break;
            }
            cur++;
        }
        w64_ret_u64(vm, tok);
        return 1;
    }
    if (strcmp(sym, "isdigit") == 0) { w64_ret_u64(vm, (uint64_t)isdigit((int)(w64_arg(vm, rsp, 0, pc) & 0xFFU))); return 1; }
    if (strcmp(sym, "tolower") == 0) { w64_ret_u64(vm, (uint64_t)tolower((int)(w64_arg(vm, rsp, 0, pc) & 0xFFU))); return 1; }
    if (strcmp(sym, "toupper") == 0) { w64_ret_u64(vm, (uint64_t)toupper((int)(w64_arg(vm, rsp, 0, pc) & 0xFFU))); return 1; }
    if (strcmp(sym, "_mbscmp") == 0) {
        char a[1024], b[1024];
        chimera_rt_copy_cstr(vm, w64_arg(vm, rsp, 0, pc), a, sizeof(a), pc);
        chimera_rt_copy_cstr(vm, w64_arg(vm, rsp, 1, pc), b, sizeof(b), pc);
        w64_ret_u64(vm, (uint64_t)(int64_t)strcmp(a, b));
        return 1;
    }
    if (strcmp(sym, "_mbsnbcmp") == 0) {
        char a[1024], b[1024];
        chimera_rt_copy_cstr(vm, w64_arg(vm, rsp, 0, pc), a, sizeof(a), pc);
        chimera_rt_copy_cstr(vm, w64_arg(vm, rsp, 1, pc), b, sizeof(b), pc);
        size_t n = (size_t)w64_arg(vm, rsp, 2, pc);
        w64_ret_u64(vm, (uint64_t)(int64_t)strncmp(a, b, n));
        return 1;
    }
    if (strcmp(sym, "_mbsrchr") == 0) {
        uint64_t sva = w64_arg(vm, rsp, 0, pc);
        int ch = (int)(w64_arg(vm, rsp, 1, pc) & 0xFFU);
        char buf[1024];
        chimera_rt_copy_cstr(vm, sva, buf, sizeof(buf), pc);
        char *f = strrchr(buf, ch);
        w64_ret_u64(vm, f ? (sva + (uint64_t)(f - buf)) : 0);
        return 1;
    }

    /* Time64 */
    if (strcmp(sym, "_difftime64") == 0) {
        int64_t t1 = (int64_t)w64_arg(vm, rsp, 0, pc);
        int64_t t0 = (int64_t)w64_arg(vm, rsp, 1, pc);
        w64_ret_f64(vm, (double)(t1 - t0));
        return 1;
    }
    if (strcmp(sym, "_localtime64") == 0 || strcmp(sym, "_localtime64_s") == 0) {
        int is_s = (strcmp(sym, "_localtime64_s") == 0);
        uint64_t tm_va = is_s ? w64_arg(vm, rsp, 0, pc) : 0;
        uint64_t t_va  = is_s ? w64_arg(vm, rsp, 1, pc) : w64_arg(vm, rsp, 0, pc);
        time_t tv = t_va ? (time_t)rd_u64(chimera_rt_host_ptr(vm, t_va, 8, 0, pc)) : time(NULL);
        struct tm tmv;
        memset(&tmv, 0, sizeof(tmv));
        localtime_r(&tv, &tmv);
        if (!is_s) {
            if (!g_localtime_va) g_localtime_va = chimera_win32_alloc(vm, 64, 16, 1);
            tm_va = g_localtime_va;
        }
        if (tm_va) {
            /* Windows struct tm is 9 int32_t fields (36 bytes) */
            uint8_t *p = chimera_rt_host_ptr(vm, tm_va, 36, 1, pc);
            wr_u32(p + 0,  (uint32_t)tmv.tm_sec);
            wr_u32(p + 4,  (uint32_t)tmv.tm_min);
            wr_u32(p + 8,  (uint32_t)tmv.tm_hour);
            wr_u32(p + 12, (uint32_t)tmv.tm_mday);
            wr_u32(p + 16, (uint32_t)tmv.tm_mon);
            wr_u32(p + 20, (uint32_t)tmv.tm_year);
            wr_u32(p + 24, (uint32_t)tmv.tm_wday);
            wr_u32(p + 28, (uint32_t)tmv.tm_yday);
            wr_u32(p + 32, (uint32_t)tmv.tm_isdst);
        }
        w64_ret_u64(vm, is_s ? 0ULL : tm_va);
        return 1;
    }
    if (strcmp(sym, "_mktime64") == 0) {
        uint64_t tm_va = w64_arg(vm, rsp, 0, pc);
        if (!tm_va) { w64_ret_u64(vm, (uint64_t)(int64_t)-1); return 1; }
        const uint8_t *p = chimera_rt_host_ptr(vm, tm_va, 36, 0, pc);
        struct tm tmv;
        memset(&tmv, 0, sizeof(tmv));
        tmv.tm_sec  = (int32_t)rd_u32(p + 0);
        tmv.tm_min  = (int32_t)rd_u32(p + 4);
        tmv.tm_hour = (int32_t)rd_u32(p + 8);
        tmv.tm_mday = (int32_t)rd_u32(p + 12);
        tmv.tm_mon  = (int32_t)rd_u32(p + 16);
        tmv.tm_year = (int32_t)rd_u32(p + 20);
        tmv.tm_isdst = (int32_t)rd_u32(p + 32);
        w64_ret_u64(vm, (uint64_t)(int64_t)mktime(&tmv));
        return 1;
    }

    /* Utility */
    if (strcmp(sym, "rand") == 0) {
        w64_ret_u64(vm, (uint64_t)(rand() & 0x7FFF));
        return 1;
    }
    if (strcmp(sym, "srand") == 0) {
        srand((unsigned int)w64_arg(vm, rsp, 0, pc));
        w64_ret_u64(vm, 0);
        return 1;
    }
    return 0;
}

int chimera_win32_dispatch_ucrt_ext(ChimeraVm *vm, const char *dll, const char *sym, uint64_t rsp, uint64_t pc) {
    if (!vm || !dll || !sym) return 0;

    if (streq_ci(dll, "kernel32.dll") || streq_ci(dll, "kernelbase.dll") ||
        starts_with_ci(dll, "api-ms-win-core-")) {
        return dispatch_kernel32_ext(vm, sym, rsp, pc);
    }
    if (streq_ci(dll, "msvcrt.dll") || streq_ci(dll, "ucrtbase.dll") ||
        streq_ci(dll, "vcruntime140.dll") || starts_with_ci(dll, "api-ms-win-crt-")) {
        return dispatch_crt_ext(vm, sym, rsp, pc);
    }
    if (streq_ci(dll, "ws2_32.dll")) {
        return dispatch_ws2_32(vm, sym, rsp, pc);
    }
    if (streq_ci(dll, "advapi32.dll")) {
        if (strcmp(sym, "RegOpenKeyExA") == 0 || strcmp(sym, "RegQueryValueExA") == 0) {
            w64_ret_u64(vm, WIN32_ERROR_FILE_NOT_FOUND);
            return 1;
        }
        if (strcmp(sym, "RegCloseKey") == 0) {
            w64_ret_u64(vm, WIN32_ERROR_SUCCESS);
            return 1;
        }
    }
    if (streq_ci(dll, "winmm.dll")) {
        if (strcmp(sym, "timeBeginPeriod") == 0 || strcmp(sym, "timeEndPeriod") == 0) {
            w64_ret_u64(vm, 0);
            return 1;
        }
        if (strcmp(sym, "timeGetTime") == 0) {
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            uint64_t ms = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
            w64_ret_u64(vm, (uint32_t)ms);
            return 1;
        }
    }
    return 0;
}
