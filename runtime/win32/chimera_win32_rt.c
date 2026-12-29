/* Canopus v2.2-v2.5 Win32 / MSVCRT / UCRT native ARM64 runtime bridge.
 *
 * Implements:
 * - chimera_host_init_globals(ChimeraVm *vm): allocates and registers Windows
 *   x86-64 TEB/PEB (GS:), CRT globals (_iob, _errno, _fmode, _commode, cmdline),
 *   and a coalescing heap slab as bounded ChimeraHostRegions.
 * - chimera_host_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc,
 *   uint64_t *next_pc_out): Win64 ABI argument marshalling, shadow stack pop,
 *   LastError (gs:[0x68]), sandboxed C:\ filesystem, kernel32 + msvcrt/ucrtbase
 *   + api-ms-win-crt-* thunks, and re-entrant qsort/_initterm callbacks.
 */
#define _POSIX_C_SOURCE 200809L

#include "chimera_vm.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

extern uint64_t chimera_rt_shadow_pop(ChimeraVm *vm, uint64_t expected_sp, uint64_t pc);

/* Win32 constants */
#define WIN32_TEB_SIZE               0x2000U
#define WIN32_PEB_SIZE               0x1000U
#define WIN32_TEB_OFF_STACK_BASE     0x0008U
#define WIN32_TEB_OFF_STACK_LIMIT    0x0010U
#define WIN32_TEB_OFF_SELF           0x0030U
#define WIN32_TEB_OFF_PID            0x0040U
#define WIN32_TEB_OFF_TID            0x0048U
#define WIN32_TEB_OFF_PEB            0x0060U
#define WIN32_TEB_OFF_LAST_ERROR     0x0068U
#define WIN32_TEB_OFF_TLS_SLOTS      0x1480U
#define WIN32_TLS_SLOT_COUNT         64U

#define WIN32_PEB_OFF_IMAGE_BASE     0x0010U
#define WIN32_PEB_OFF_OS_MAJOR       0x0118U
#define WIN32_PEB_OFF_OS_MINOR       0x011CU
#define WIN32_PEB_OFF_OS_BUILD       0x0120U

#define WIN32_DEFAULT_IMAGE_BASE     0x0000000140000000ULL
#define WIN32_DEFAULT_STACK_LIMIT    0x00007FFFF0000000ULL
#define WIN32_DEFAULT_STACK_BASE     0x00007FFFF0010000ULL
#define WIN32_PROCESS_HEAP_HANDLE    0x00000000BEEF0000ULL
#define WIN32_HANDLE_STDIN           0x0000000000000100ULL
#define WIN32_HANDLE_STDOUT          0x0000000000000101ULL
#define WIN32_HANDLE_STDERR          0x0000000000000102ULL
#define WIN32_HANDLE_FILE_BASE       0x0000000000000200ULL
#define WIN32_INVALID_HANDLE_VALUE   0xFFFFFFFFFFFFFFFFULL

#define WIN32_STD_INPUT_HANDLE       0xFFFFFFF6U /* (DWORD)-10 */
#define WIN32_STD_OUTPUT_HANDLE      0xFFFFFFF5U /* (DWORD)-11 */
#define WIN32_STD_ERROR_HANDLE       0xFFFFFFF4U /* (DWORD)-12 */

#define WIN32_ERROR_SUCCESS          0U
#define WIN32_ERROR_FILE_NOT_FOUND   2U
#define WIN32_ERROR_PATH_NOT_FOUND   3U
#define WIN32_ERROR_ACCESS_DENIED    5U
#define WIN32_ERROR_INVALID_HANDLE   6U
#define WIN32_ERROR_NOT_ENOUGH_MEM   8U
#define WIN32_ERROR_INVALID_PARAM    87U
#define WIN32_ERROR_INSUFFICIENT_BUF 122U
#define WIN32_ERROR_MOD_NOT_FOUND    126U
#define WIN32_ERROR_PROC_NOT_FOUND   127U
#define WIN32_ERROR_ENVVAR_NOT_FOUND 203U

#define WIN32_GENERIC_READ           0x80000000U
#define WIN32_GENERIC_WRITE          0x40000000U
#define WIN32_CREATE_NEW             1U
#define WIN32_CREATE_ALWAYS          2U
#define WIN32_OPEN_EXISTING          3U
#define WIN32_OPEN_ALWAYS            4U
#define WIN32_TRUNCATE_EXISTING      5U

#define WIN32_MEM_RELEASE            0x00008000U
#define WIN32_HEAP_ZERO_MEMORY       0x00000008U

#define WIN32_RT_CTX_MAGIC           0x57333243U /* "W32C" */
#define WIN32_MAX_FILES              256U
#define WIN32_IOB_SLOT_SIZE          48U /* matches x64 msvcrt _iobuf size */
#define WIN32_HEAP_SLAB_SIZE         (256U * 1024U * 1024U)
#define WIN32_HEAP_TAG               0x5748U
#define WIN32_TEB_TAG                0x5754U
#define WIN32_PEB_TAG                0x5750U
#define WIN32_CRT_TAG                0x5743U
#define WIN32_MAX_MODULES            32U
#define WIN32_MAX_ONEXIT             64U
#define WIN32_MAX_FMT_OUT            16384U
#define WIN32_HEAP_NUM_BINS          24U
#define WIN32_HEAP_MAGIC_USED        0x4855U
#define WIN32_HEAP_MAGIC_FREE        0x4846U
#define WIN32_HEAP_BIN_TAIL          0xFFU

typedef struct Win32HeapHdr {
    uint64_t size;                 /* payload bytes (16-byte multiple) */
    uint64_t user_off;             /* offset from slab base to payload */
    struct Win32HeapHdr *prev_phys;
    struct Win32HeapHdr *next_free;
    struct Win32HeapHdr *prev_free;
    uint16_t magic;
    uint8_t  in_use;
    uint8_t  bin_idx;
    uint32_t _pad;
} Win32HeapHdr;

_Static_assert(sizeof(Win32HeapHdr) % 16U == 0U, "Win32HeapHdr must be 16-byte aligned");

typedef struct {
    FILE *fp;
    int   active;
    int   is_std;
    int   std_fd;
} Win32FileSlot;

typedef struct {
    char     name[128];
    uint64_t handle;
    int      ref_count;
} Win32ModuleSlot;

typedef struct {
    uint8_t  iob[3][WIN32_IOB_SLOT_SIZE];
    int32_t  errno_val;
    int32_t  fmode_val;
    int32_t  commode_val;
    int32_t  argc_val;
    uint64_t argv_ptr;
    uint64_t argv_ptrs[4];
    uint64_t environ_ptrs[2];
    uint64_t acmdln_ptr;
    char     cmdline_a[256];
    uint16_t cmdline_w[256];
    char     module_path[256];
    char     decimal_point[4];
    char     empty_str[4];
    uint8_t  lconv_buf[160];
    char     env_buf[512];
} Win32CrtGlobals;

typedef struct {
    uint32_t         magic;
    uint32_t         _magic_pad;
    uint8_t          teb[WIN32_TEB_SIZE] __attribute__((aligned(16)));
    uint8_t          peb[WIN32_PEB_SIZE] __attribute__((aligned(16)));
    uint64_t         static_tls_ptrs[64] __attribute__((aligned(16)));
    uint8_t          static_tls_block[8192] __attribute__((aligned(16)));
    Win32CrtGlobals  crt;
    uint8_t         *heap_slab;
    uint64_t         heap_slab_size;
    Win32HeapHdr    *heap_tail;
    Win32HeapHdr    *heap_free_bins[WIN32_HEAP_NUM_BINS];
    uint8_t          tls_used[WIN32_TLS_SLOT_COUNT];
    Win32FileSlot    files[WIN32_MAX_FILES];
    Win32ModuleSlot  modules[WIN32_MAX_MODULES];
    uint64_t         onexit_fns[WIN32_MAX_ONEXIT];
    uint32_t         onexit_count;
    char             drive_root[512];
    int              initialized;
} Win32RtCtx;

static Win32RtCtx g_default_win32_ctx;

static Win32RtCtx *win32_ctx(ChimeraVm *vm) {
    if (vm && vm->bridge_ctx) {
        uint32_t m = *(const uint32_t *)vm->bridge_ctx;
        if (m == WIN32_RT_CTX_MAGIC) {
            return (Win32RtCtx *)vm->bridge_ctx;
        }
    }
    return &g_default_win32_ctx;
}

static void write_u16_le(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void write_u32_le(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void write_u64_le(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static uint32_t read_u32_le(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t read_u64_le(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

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

static int is_crt_dll(const char *lib) {
    return streq_ci(lib, "msvcrt.dll") ||
           streq_ci(lib, "ucrtbase.dll") ||
           streq_ci(lib, "vcruntime140.dll") ||
           starts_with_ci(lib, "api-ms-win-crt-");
}

static int is_kernel_dll(const char *lib) {
    return streq_ci(lib, "kernel32.dll") ||
           streq_ci(lib, "kernelbase.dll") ||
           starts_with_ci(lib, "api-ms-win-core-");
}

/* Win64 ABI helpers */
static uint64_t win64_arg_u64(ChimeraVm *vm, uint64_t rsp, int idx, uint64_t pc) {
    static const int ARG_REGS[4] = {
        CHIMERA_REG_RCX, CHIMERA_REG_RDX, CHIMERA_REG_R8, CHIMERA_REG_R9
    };
    if (idx < 4) {
        return vm->regs[ARG_REGS[idx]][0];
    }
    return chimera_rt_load(vm, rsp + 0x28ULL + (uint64_t)(idx - 4) * 8ULL, 8, pc);
}

static double win64_arg_f64(ChimeraVm *vm, uint64_t rsp, int idx, uint64_t pc) {
    double d = 0.0;
    if (idx < 4) {
        memcpy(&d, vm->vregs[idx], 8);
        return d;
    }
    uint64_t bits = chimera_rt_load(vm, rsp + 0x28ULL + (uint64_t)(idx - 4) * 8ULL, 8, pc);
    memcpy(&d, &bits, 8);
    return d;
}

static void win64_ret_u64(ChimeraVm *vm, uint64_t val) {
    vm->regs[CHIMERA_REG_RAX][0] = val;
    vm->regs[CHIMERA_REG_RAX][1] = ~0ULL;
}

static void win64_ret_f64(ChimeraVm *vm, double d) {
    memset(vm->vregs[0], 0, 32);
    memcpy(vm->vregs[0], &d, 8);
}

static void win32_set_last_error(ChimeraVm *vm, uint32_t err) {
    Win32RtCtx *ctx = win32_ctx(vm);
    write_u32_le(ctx->teb + WIN32_TEB_OFF_LAST_ERROR, err);
}

static uint32_t win32_get_last_error(ChimeraVm *vm) {
    Win32RtCtx *ctx = win32_ctx(vm);
    return read_u32_le(ctx->teb + WIN32_TEB_OFF_LAST_ERROR);
}

/* Sandboxed C:\ path mapper (rejects UNC, foreign drives, NUL, and .. escape) */
static int win32_resolve_path(const Win32RtCtx *ctx, const char *win_path, char *out, size_t out_sz) {
    if (!win_path || !out || out_sz == 0) return -1;
    while (*win_path == ' ' || *win_path == '\t') win_path++;
    if (win_path[0] == '\0') return -1;
    if (win_path[0] == '\\' && win_path[1] == '\\') return -1; /* UNC / device path */

    const char *rest = win_path;
    if (((win_path[0] >= 'A' && win_path[0] <= 'Z') ||
         (win_path[0] >= 'a' && win_path[0] <= 'z')) &&
        win_path[1] == ':') {
        if (toupper((unsigned char)win_path[0]) != 'C') return -1;
        rest = win_path + 2;
    }

    char rel[512];
    size_t seg_starts[64];
    int depth = 0;
    size_t rel_len = 0;
    rel[0] = '\0';

    const char *p = rest;
    while (*p) {
        while (*p == '/' || *p == '\\') p++;
        if (*p == '\0') break;
        const char *start = p;
        while (*p && *p != '/' && *p != '\\') p++;
        size_t slen = (size_t)(p - start);
        if (slen == 1 && start[0] == '.') continue;
        if (slen == 2 && start[0] == '.' && start[1] == '.') {
            if (depth == 0) return -1; /* escape blocked */
            depth--;
            rel_len = seg_starts[depth];
            rel[rel_len] = '\0';
            continue;
        }
        if (depth >= 64) return -1;
        if (rel_len + 1 + slen + 1 >= sizeof(rel)) return -1;
        seg_starts[depth++] = rel_len;
        if (rel_len > 0) rel[rel_len++] = '/';
        memcpy(rel + rel_len, start, slen);
        rel_len += slen;
        rel[rel_len] = '\0';
    }

    int n;
    if (rel_len == 0) {
        n = snprintf(out, out_sz, "%s", ctx->drive_root);
    } else {
        n = snprintf(out, out_sz, "%s/%s", ctx->drive_root, rel);
    }
    if (n < 0 || (size_t)n >= out_sz) return -1;
    return 0;
}

/* Slab allocator (single registered ChimeraHostRegion avoids exhausting region slots) */
static pthread_mutex_t g_win32_heap_mu = PTHREAD_MUTEX_INITIALIZER;

static inline uint8_t win32_heap_bin(uint64_t sz) {
    if (sz <= 256U) {
        uint32_t b = (uint32_t)(sz > 16U ? (sz - 1U) >> 4 : 0U);
        return (uint8_t)(b < 16U ? b : 15U);
    }
    uint8_t b = 16U;
    uint64_t lim = 512U;
    while (b + 1U < WIN32_HEAP_NUM_BINS && sz > lim) {
        lim <<= 1;
        b++;
    }
    return b;
}

static inline Win32HeapHdr *win32_heap_next_phys(Win32RtCtx *ctx, Win32HeapHdr *h) {
    uint8_t *end = (uint8_t *)(h + 1) + h->size;
    if (end >= ctx->heap_slab + ctx->heap_slab_size) return NULL;
    return (Win32HeapHdr *)end;
}

static void win32_heap_bin_insert(Win32RtCtx *ctx, Win32HeapHdr *h) {
    uint8_t b = win32_heap_bin(h->size);
    h->in_use = 0;
    h->magic = WIN32_HEAP_MAGIC_FREE;
    h->bin_idx = b;
    h->prev_free = NULL;
    h->next_free = ctx->heap_free_bins[b];
    if (ctx->heap_free_bins[b]) ctx->heap_free_bins[b]->prev_free = h;
    ctx->heap_free_bins[b] = h;
}

static void win32_heap_bin_remove(Win32RtCtx *ctx, Win32HeapHdr *h) {
    uint8_t b = h->bin_idx;
    if (b >= WIN32_HEAP_NUM_BINS) return;
    if (h->prev_free) {
        h->prev_free->next_free = h->next_free;
    } else if (ctx->heap_free_bins[b] == h) {
        ctx->heap_free_bins[b] = h->next_free;
    }
    if (h->next_free) h->next_free->prev_free = h->prev_free;
    h->prev_free = NULL;
    h->next_free = NULL;
    h->bin_idx = WIN32_HEAP_BIN_TAIL;
}

static int win32_heap_block_fits(Win32HeapHdr *cur, size_t req, size_t align, uint64_t *aligned_out, uint64_t *pad_out) {
    uint64_t payload_va = (uint64_t)(uintptr_t)(cur + 1);
    uint64_t aligned_va = (payload_va + (align - 1U)) & ~(uint64_t)(align - 1U);
    uint64_t pad = aligned_va - payload_va;
    if (pad > 0U && pad < sizeof(Win32HeapHdr)) {
        uint64_t min_va = payload_va + sizeof(Win32HeapHdr);
        aligned_va = (min_va + (align - 1U)) & ~(uint64_t)(align - 1U);
        pad = aligned_va - payload_va;
    }
    if (cur->size < (uint64_t)req + pad) return 0;
    *aligned_out = aligned_va;
    *pad_out = pad;
    return 1;
}

static uint64_t win32_heap_carve(Win32RtCtx *ctx, Win32HeapHdr *cur, uint64_t aligned_va, uint64_t pad,
                                     size_t req, size_t orig_size, int zero) {
    if (pad > 0U) {
        Win32HeapHdr *mid = (Win32HeapHdr *)(uintptr_t)(aligned_va - sizeof(Win32HeapHdr));
        Win32HeapHdr *orig_next = win32_heap_next_phys(ctx, cur);
        int was_tail = (cur == ctx->heap_tail);
        mid->size = cur->size - pad;
        mid->user_off = (uint64_t)((uint8_t *)(mid + 1) - ctx->heap_slab);
        mid->prev_phys = cur;
        mid->next_free = NULL;
        mid->prev_free = NULL;
        mid->magic = WIN32_HEAP_MAGIC_FREE;
        mid->in_use = 0;
        mid->bin_idx = WIN32_HEAP_BIN_TAIL;
        cur->size = pad - sizeof(Win32HeapHdr);
        if (orig_next) orig_next->prev_phys = mid;
        win32_heap_bin_insert(ctx, cur);
        if (was_tail) ctx->heap_tail = mid;
        cur = mid;
    }
    uint64_t rem = cur->size - (uint64_t)req;
    int cur_was_tail = (cur == ctx->heap_tail);
    if (rem >= sizeof(Win32HeapHdr) + (cur_was_tail ? 0U : 16U)) {
        Win32HeapHdr *nxt = (Win32HeapHdr *)((uint8_t *)(cur + 1) + req);
        Win32HeapHdr *orig_next = win32_heap_next_phys(ctx, cur);
        nxt->size = rem - sizeof(Win32HeapHdr);
        nxt->user_off = (uint64_t)((uint8_t *)(nxt + 1) - ctx->heap_slab);
        nxt->prev_phys = cur;
        nxt->next_free = NULL;
        nxt->prev_free = NULL;
        nxt->magic = WIN32_HEAP_MAGIC_FREE;
        nxt->in_use = 0;
        nxt->bin_idx = WIN32_HEAP_BIN_TAIL;
        if (orig_next) orig_next->prev_phys = nxt;
        cur->size = (uint64_t)req;
        if (cur_was_tail) {
            ctx->heap_tail = nxt;
        } else {
            win32_heap_bin_insert(ctx, nxt);
        }
    } else if (cur_was_tail) {
        ctx->heap_tail = NULL;
    }
    cur->in_use = 1;
    cur->magic = WIN32_HEAP_MAGIC_USED;
    cur->bin_idx = WIN32_HEAP_BIN_TAIL;
    cur->next_free = NULL;
    cur->prev_free = NULL;
    if (zero) memset((void *)(uintptr_t)aligned_va, 0, orig_size);
    return aligned_va;
}

static uint64_t win32_slab_alloc_locked(ChimeraVm *vm, Win32RtCtx *ctx, size_t size, size_t align, int zero) {
    if (size == 0) size = 1;
    if (align < 16) align = 16;
    if (align > 4096) align = 4096;

    size_t req = (size + 15U) & ~(size_t)15U;
    uint8_t start_bin = win32_heap_bin(req);

    /* Fast path: inspect up to 8 candidates per non-empty bin starting at start_bin */
    for (uint8_t b = start_bin; b < WIN32_HEAP_NUM_BINS; ++b) {
        Win32HeapHdr *cur = ctx->heap_free_bins[b];
        int steps = 0;
        while (cur && steps < 8) {
            uint64_t aligned_va = 0, pad = 0;
            if (win32_heap_block_fits(cur, req, align, &aligned_va, &pad)) {
                win32_heap_bin_remove(ctx, cur);
                return win32_heap_carve(ctx, cur, aligned_va, pad, req, size, zero);
            }
            cur = cur->next_free;
            steps++;
        }
    }

    /* Fast path: carve directly from tail wilderness chunk in O(1) */
    if (ctx->heap_tail) {
        uint64_t aligned_va = 0, pad = 0;
        if (win32_heap_block_fits(ctx->heap_tail, req, align, &aligned_va, &pad)) {
            return win32_heap_carve(ctx, ctx->heap_tail, aligned_va, pad, req, size, zero);
        }
    }

    /* Exhaustive free-bin fallback before leaving the 256 MiB slab */
    for (uint8_t b = start_bin; b < WIN32_HEAP_NUM_BINS; ++b) {
        Win32HeapHdr *cur = ctx->heap_free_bins[b];
        int steps = 0;
        while (cur) {
            if (steps >= 8) {
                uint64_t aligned_va = 0, pad = 0;
                if (win32_heap_block_fits(cur, req, align, &aligned_va, &pad)) {
                    win32_heap_bin_remove(ctx, cur);
                    return win32_heap_carve(ctx, cur, aligned_va, pad, req, size, zero);
                }
            }
            cur = cur->next_free;
            steps++;
        }
    }

    /* Fallback for oversized/exhausted allocations: standalone registered region */
    void *raw = NULL;
    if (align > 16U) {
        if (posix_memalign(&raw, align, req) != 0) raw = NULL;
        if (raw && zero) memset(raw, 0, req);
    } else {
        raw = zero ? calloc(1, req) : malloc(req);
    }
    if (!raw) return 0;
    uint64_t va = (uint64_t)(uintptr_t)raw;
    if (chimera_rt_register_host_region(vm, va, req, CHIMERA_PF_R | CHIMERA_PF_W, WIN32_HEAP_TAG) != 0) {
        free(raw);
        return 0;
    }
    return va;
}

static uint64_t win32_slab_alloc(ChimeraVm *vm, size_t size, size_t align, int zero) {
    Win32RtCtx *ctx = win32_ctx(vm);
    pthread_mutex_lock(&g_win32_heap_mu);
    uint64_t va = win32_slab_alloc_locked(vm, ctx, size, align, zero);
    pthread_mutex_unlock(&g_win32_heap_mu);
    return va;
}

static Win32HeapHdr *win32_slab_find(Win32RtCtx *ctx, uint64_t va) {
    uint64_t slab_base = (uint64_t)(uintptr_t)ctx->heap_slab;
    if (!ctx->heap_slab || va < slab_base + sizeof(Win32HeapHdr) || va >= slab_base + ctx->heap_slab_size) {
        return NULL;
    }
    Win32HeapHdr *h = ((Win32HeapHdr *)(uintptr_t)va) - 1;
    if ((uint64_t)(uintptr_t)h < slab_base || h->magic != WIN32_HEAP_MAGIC_USED || !h->in_use) return NULL;
    return h;
}

static int win32_slab_free_locked(ChimeraVm *vm, Win32RtCtx *ctx, uint64_t va) {
    if (va == 0) return 1;
    uint64_t slab_base = (uint64_t)(uintptr_t)ctx->heap_slab;
    if (ctx->heap_slab && va >= slab_base + sizeof(Win32HeapHdr) && va < slab_base + ctx->heap_slab_size) {
        Win32HeapHdr *h = win32_slab_find(ctx, va);
        if (!h) return 0;
        h->in_use = 0;
        h->magic = WIN32_HEAP_MAGIC_FREE;
        h->bin_idx = WIN32_HEAP_BIN_TAIL;
        if (h->prev_phys && !h->prev_phys->in_use) {
            Win32HeapHdr *left = h->prev_phys;
            win32_heap_bin_remove(ctx, left);
            left->size += sizeof(Win32HeapHdr) + h->size;
            Win32HeapHdr *right = win32_heap_next_phys(ctx, left);
            if (right) right->prev_phys = left;
            h = left;
        }
        Win32HeapHdr *right = win32_heap_next_phys(ctx, h);
        if (right && !right->in_use) {
            if (right == ctx->heap_tail) {
                h->size += sizeof(Win32HeapHdr) + right->size;
                ctx->heap_tail = h;
            } else {
                win32_heap_bin_remove(ctx, right);
                h->size += sizeof(Win32HeapHdr) + right->size;
                Win32HeapHdr *after = win32_heap_next_phys(ctx, h);
                if (after) after->prev_phys = h;
            }
        }
        if (ctx->heap_tail == NULL && win32_heap_next_phys(ctx, h) == NULL) {
            ctx->heap_tail = h;
        }
        if (h != ctx->heap_tail) {
            win32_heap_bin_insert(ctx, h);
        }
        return 1;
    }

    /* Check if it was a standalone fallback region */
    for (uint32_t i = 0; i < vm->host_region_count; i++) {
        if (vm->host_regions[i].active &&
            vm->host_regions[i].tag == WIN32_HEAP_TAG &&
            vm->host_regions[i].base == va) {
            chimera_rt_unregister_host_region(vm, va);
            free((void *)(uintptr_t)va);
            return 1;
        }
    }
    return 0;
}

static int win32_slab_free(ChimeraVm *vm, uint64_t va) {
    if (va == 0) return 1;
    Win32RtCtx *ctx = win32_ctx(vm);
    pthread_mutex_lock(&g_win32_heap_mu);
    int rc = win32_slab_free_locked(vm, ctx, va);
    pthread_mutex_unlock(&g_win32_heap_mu);
    return rc;
}

static uint64_t win32_slab_realloc(ChimeraVm *vm, uint64_t old_va, size_t new_size, int zero) {
    if (old_va == 0) return win32_slab_alloc(vm, new_size, 16, zero);
    Win32RtCtx *ctx = win32_ctx(vm);
    pthread_mutex_lock(&g_win32_heap_mu);
    Win32HeapHdr *h = win32_slab_find(ctx, old_va);
    size_t old_sz = 0;
    if (h) {
        old_sz = (size_t)h->size;
        if (new_size <= old_sz) {
            pthread_mutex_unlock(&g_win32_heap_mu);
            return old_va;
        }
    } else {
        for (uint32_t i = 0; i < vm->host_region_count; i++) {
            if (vm->host_regions[i].active &&
                vm->host_regions[i].tag == WIN32_HEAP_TAG &&
                vm->host_regions[i].base == old_va) {
                old_sz = (size_t)vm->host_regions[i].len;
                break;
            }
        }
    }
    uint64_t nva = win32_slab_alloc_locked(vm, ctx, new_size, 16, zero);
    if (!nva) {
        pthread_mutex_unlock(&g_win32_heap_mu);
        return 0;
    }
    if (old_sz > 0) {
        size_t copy_n = old_sz < new_size ? old_sz : new_size;
        memcpy((void *)(uintptr_t)nva, (const void *)(uintptr_t)old_va, copy_n);
    }
    win32_slab_free_locked(vm, ctx, old_va);
    pthread_mutex_unlock(&g_win32_heap_mu);
    return nva;
}

/* FILE* translation supporting both msvcrt _iob[0..2] and dynamically opened files */
static FILE *win32_resolve_file(ChimeraVm *vm, uint64_t fp_va) {
    Win32RtCtx *ctx = win32_ctx(vm);
    uint64_t iob_base = (uint64_t)(uintptr_t)&ctx->crt.iob[0][0];
    if (fp_va == iob_base) return stdin;
    if (fp_va == iob_base + WIN32_IOB_SLOT_SIZE) return stdout;
    if (fp_va == iob_base + 2U * WIN32_IOB_SLOT_SIZE) return stderr;
    for (uint32_t i = 0; i < WIN32_MAX_FILES; i++) {
        if (ctx->files[i].active) {
            uint64_t slot_va = (uint64_t)(uintptr_t)&ctx->files[i];
            if (fp_va == slot_va) {
                return ctx->files[i].fp;
            }
        }
    }
    return NULL;
}

static uint64_t win32_alloc_file_slot(ChimeraVm *vm, FILE *fp) {
    Win32RtCtx *ctx = win32_ctx(vm);
    for (uint32_t i = 0; i < WIN32_MAX_FILES; i++) {
        if (!ctx->files[i].active) {
            ctx->files[i].active = 1;
            ctx->files[i].fp = fp;
            ctx->files[i].is_std = 0;
            ctx->files[i].std_fd = -1;
            return (uint64_t)(uintptr_t)&ctx->files[i];
        }
    }
    return 0;
}

static FILE *win32_handle_to_fp(ChimeraVm *vm, uint64_t handle) {
    Win32RtCtx *ctx = win32_ctx(vm);
    if (handle == WIN32_HANDLE_STDIN) return stdin;
    if (handle == WIN32_HANDLE_STDOUT) return stdout;
    if (handle == WIN32_HANDLE_STDERR) return stderr;
    if (handle >= WIN32_HANDLE_FILE_BASE && handle < WIN32_HANDLE_FILE_BASE + WIN32_MAX_FILES) {
        uint64_t idx = handle - WIN32_HANDLE_FILE_BASE;
        if (ctx->files[idx].active) return ctx->files[idx].fp;
    }
    return NULL;
}

static uint64_t win32_get_module_handle(ChimeraVm *vm, const char *name) {
    Win32RtCtx *ctx = win32_ctx(vm);
    if (!name || name[0] == '\0') {
        return read_u64_le(ctx->peb + WIN32_PEB_OFF_IMAGE_BASE);
    }
    for (uint32_t i = 0; i < WIN32_MAX_MODULES; i++) {
        if (ctx->modules[i].ref_count > 0 && streq_ci(ctx->modules[i].name, name)) {
            return ctx->modules[i].handle;
        }
    }
    return 0;
}

static uint64_t win32_load_module(ChimeraVm *vm, const char *name) {
    Win32RtCtx *ctx = win32_ctx(vm);
    if (!name || name[0] == '\0') return 0;
    for (uint32_t i = 0; i < WIN32_MAX_MODULES; i++) {
        if (ctx->modules[i].ref_count > 0 && streq_ci(ctx->modules[i].name, name)) {
            ctx->modules[i].ref_count++;
            return ctx->modules[i].handle;
        }
    }
    if (!is_kernel_dll(name) && !is_crt_dll(name) &&
        !streq_ci(name, "user32.dll") && !streq_ci(name, "gdi32.dll") &&
        !streq_ci(name, "winmm.dll") && !streq_ci(name, "dxgi.dll") &&
        !streq_ci(name, "d3d11.dll") && !streq_ci(name, "sdl2.dll") &&
        !streq_ci(name, "sdl2_mixer.dll") && !streq_ci(name, "ws2_32.dll") &&
        !streq_ci(name, "advapi32.dll")) {
        win32_set_last_error(vm, WIN32_ERROR_MOD_NOT_FOUND);
        return 0;
    }
    for (uint32_t i = 0; i < WIN32_MAX_MODULES; i++) {
        if (ctx->modules[i].ref_count == 0) {
            strncpy(ctx->modules[i].name, name, sizeof(ctx->modules[i].name) - 1);
            ctx->modules[i].name[sizeof(ctx->modules[i].name) - 1] = '\0';
            ctx->modules[i].handle = 0x00007FF000100000ULL + ((uint64_t)i * 0x10000ULL);
            ctx->modules[i].ref_count = 1;
            return ctx->modules[i].handle;
        }
    }
    return 0;
}

/* Basic Win64 printf/fprintf/snprintf formatter reading guest args safely */
static int win32_format_guest(ChimeraVm *vm, uint64_t rsp, const char *fmt, int first_arg_idx,
                              char *out, size_t out_sz, uint64_t pc) {
    size_t pos = 0;
    int arg_i = first_arg_idx;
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
        while (*p && (*p == '-' || *p == '+' || *p == ' ' || *p == '#' || *p == '0') && sl + 2 < sizeof(spec)) {
            spec[sl++] = *p++;
        }
        while (*p && isdigit((unsigned char)*p) && sl + 2 < sizeof(spec)) {
            spec[sl++] = *p++;
        }
        if (*p == '.' && sl + 2 < sizeof(spec)) {
            spec[sl++] = *p++;
            while (*p && isdigit((unsigned char)*p) && sl + 2 < sizeof(spec)) {
                spec[sl++] = *p++;
            }
        }
        int is_long = 0;
        int is_ll = 0;
        if (*p == 'l') {
            p++;
            if (*p == 'l') { is_ll = 1; p++; }
            else { is_long = 1; }
        } else if (*p == 'z' || *p == 'I') {
            if (*p == 'I' && p[1] == '6' && p[2] == '4') p += 3;
            else p++;
            is_ll = 1;
        } else if (*p == 'h') {
            p++;
            if (*p == 'h') p++;
        }
        char conv = *p ? *p++ : '\0';
        char tmp[1024];
        int written = 0;
        if (conv == 's') {
            uint64_t sva = win64_arg_u64(vm, rsp, arg_i++, pc);
            char sbuf[1024];
            const char *str = "(null)";
            if (sva != 0) {
                str = chimera_rt_copy_cstr(vm, sva, sbuf, sizeof(sbuf), pc);
            }
            spec[sl++] = 's';
            spec[sl] = '\0';
            written = snprintf(tmp, sizeof(tmp), spec, str);
        } else if (conv == 'c') {
            int ch = (int)(win64_arg_u64(vm, rsp, arg_i++, pc) & 0xFFU);
            spec[sl++] = 'c';
            spec[sl] = '\0';
            written = snprintf(tmp, sizeof(tmp), spec, ch);
        } else if (conv == 'd' || conv == 'i') {
            long long v = (is_ll || is_long)
                ? (long long)win64_arg_u64(vm, rsp, arg_i++, pc)
                : (long long)(int32_t)win64_arg_u64(vm, rsp, arg_i++, pc);
            spec[sl++] = 'l'; spec[sl++] = 'l'; spec[sl++] = conv; spec[sl] = '\0';
            written = snprintf(tmp, sizeof(tmp), spec, v);
        } else if (conv == 'u' || conv == 'x' || conv == 'X' || conv == 'o') {
            unsigned long long v = (is_ll || is_long)
                ? (unsigned long long)win64_arg_u64(vm, rsp, arg_i++, pc)
                : (unsigned long long)(uint32_t)win64_arg_u64(vm, rsp, arg_i++, pc);
            spec[sl++] = 'l'; spec[sl++] = 'l'; spec[sl++] = conv; spec[sl] = '\0';
            written = snprintf(tmp, sizeof(tmp), spec, v);
        } else if (conv == 'p') {
            unsigned long long v = (unsigned long long)win64_arg_u64(vm, rsp, arg_i++, pc);
            spec[sl++] = 'p'; spec[sl] = '\0';
            written = snprintf(tmp, sizeof(tmp), spec, (void *)(uintptr_t)v);
        } else if (conv == 'f' || conv == 'F' || conv == 'g' || conv == 'G' || conv == 'e' || conv == 'E') {
            double dv = win64_arg_f64(vm, rsp, arg_i++, pc);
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

/* Re-entrant heapsort for CRT qsort (no recursion, no global state) */
static void win32_qsort_swap(uint8_t *base, size_t i, size_t j, size_t size) {
    if (i == j) return;
    uint8_t *a = base + i * size;
    uint8_t *b = base + j * size;
    for (size_t k = 0; k < size; k++) {
        uint8_t t = a[k];
        a[k] = b[k];
        b[k] = t;
    }
}

static int64_t win32_qsort_cmp(ChimeraVm *vm, uint64_t base_va, size_t i, size_t j,
                               size_t size, uint64_t cmp_pc) {
    uint64_t args[2] = { base_va + i * size, base_va + j * size };
    int64_t r = chimera_guest_call_win64(vm, cmp_pc, 2, args);
    return (int64_t)(int32_t)(r & 0xFFFFFFFFU);
}

static void win32_qsort_sift(ChimeraVm *vm, uint64_t base_va, uint8_t *host_base,
                             size_t root, size_t end, size_t size, uint64_t cmp_pc) {
    while (root * 2U + 1U < end) {
        size_t child = root * 2U + 1U;
        if (child + 1U < end && win32_qsort_cmp(vm, base_va, child, child + 1U, size, cmp_pc) < 0) {
            child++;
        }
        if (vm->exit_requested) return;
        if (win32_qsort_cmp(vm, base_va, root, child, size, cmp_pc) < 0) {
            win32_qsort_swap(host_base, root, child, size);
            root = child;
        } else {
            return;
        }
    }
}

static void win32_qsort_guest(ChimeraVm *vm, uint64_t base_va, uint8_t *host_base,
                              size_t nmemb, size_t size, uint64_t cmp_pc) {
    if (nmemb < 2U || size == 0U || cmp_pc == 0U) return;
    for (size_t i = nmemb / 2U; i > 0; i--) {
        win32_qsort_sift(vm, base_va, host_base, i - 1U, nmemb, size, cmp_pc);
        if (vm->exit_requested) return;
    }
    for (size_t end = nmemb; end > 1U; end--) {
        win32_qsort_swap(host_base, 0, end - 1U, size);
        win32_qsort_sift(vm, base_va, host_base, 0, end - 1U, size, cmp_pc);
        if (vm->exit_requested) return;
    }
}

static uint64_t win32_monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* Initialize Windows TEB, PEB, CRT globals, and coalescing heap slab. */
void chimera_host_init_globals(ChimeraVm *vm) {
    if (!vm) return;
    Win32RtCtx *ctx = win32_ctx(vm);
    memset(ctx, 0, sizeof(*ctx));
    ctx->magic = WIN32_RT_CTX_MAGIC;

    const char *env_root = getenv("CHIMERA_WIN32_ROOT");
    const char *asset_root = getenv("CANOPUS_ASSET_DIR");
    if (env_root && env_root[0] != '\0') {
        strncpy(ctx->drive_root, env_root, sizeof(ctx->drive_root) - 1);
    } else if (asset_root && asset_root[0] != '\0') {
        strncpy(ctx->drive_root, asset_root, sizeof(ctx->drive_root) - 1);
    } else {
        strncpy(ctx->drive_root, "/tmp/canopus-c", sizeof(ctx->drive_root) - 1);
    }
    {
        char real_root[PATH_MAX];
        if (realpath(ctx->drive_root, real_root) != NULL && strlen(real_root) < sizeof(ctx->drive_root)) {
            snprintf(ctx->drive_root, sizeof(ctx->drive_root), "%s", real_root);
        }
    }
    size_t dr_len = strlen(ctx->drive_root);
    while (dr_len > 1 && ctx->drive_root[dr_len - 1] == '/') {
        ctx->drive_root[--dr_len] = '\0';
    }

    uint64_t teb_va = (uint64_t)(uintptr_t)ctx->teb;
    uint64_t peb_va = (uint64_t)(uintptr_t)ctx->peb;
    uint64_t pid = (uint64_t)getpid();
    if (pid == 0) pid = 1040;

    write_u64_le(ctx->teb + WIN32_TEB_OFF_STACK_BASE, WIN32_DEFAULT_STACK_BASE);
    write_u64_le(ctx->teb + WIN32_TEB_OFF_STACK_LIMIT, WIN32_DEFAULT_STACK_LIMIT);
    write_u64_le(ctx->teb + WIN32_TEB_OFF_SELF, teb_va);
    write_u64_le(ctx->teb + WIN32_TEB_OFF_PID, pid);
    write_u64_le(ctx->teb + WIN32_TEB_OFF_TID, pid + 4ULL);
    write_u64_le(ctx->teb + 0x58U, (uint64_t)(uintptr_t)ctx->static_tls_ptrs);
    for (size_t i = 0; i < 64; i++) {
        ctx->static_tls_ptrs[i] = (uint64_t)(uintptr_t)ctx->static_tls_block;
    }
    write_u64_le(ctx->teb + WIN32_TEB_OFF_PEB, peb_va);
    write_u32_le(ctx->teb + WIN32_TEB_OFF_LAST_ERROR, WIN32_ERROR_SUCCESS);

    write_u64_le(ctx->peb + WIN32_PEB_OFF_IMAGE_BASE, WIN32_DEFAULT_IMAGE_BASE);
    write_u32_le(ctx->peb + WIN32_PEB_OFF_OS_MAJOR, 10U);
    write_u32_le(ctx->peb + WIN32_PEB_OFF_OS_MINOR, 0U);
    write_u16_le(ctx->peb + WIN32_PEB_OFF_OS_BUILD, 22631U);

    strncpy(ctx->crt.cmdline_a, "canopus.exe", sizeof(ctx->crt.cmdline_a) - 1);
    for (size_t i = 0; ctx->crt.cmdline_a[i] != '\0'; i++) {
        ctx->crt.cmdline_w[i] = (uint16_t)(unsigned char)ctx->crt.cmdline_a[i];
    }
    strncpy(ctx->crt.module_path, "C:\\canopus.exe", sizeof(ctx->crt.module_path) - 1);
    ctx->crt.acmdln_ptr = (uint64_t)(uintptr_t)ctx->crt.cmdline_a;
    ctx->crt.argc_val = 1;
    ctx->crt.argv_ptr = (uint64_t)(uintptr_t)ctx->crt.argv_ptrs;
    ctx->crt.argv_ptrs[0] = (uint64_t)(uintptr_t)ctx->crt.cmdline_a;
    ctx->crt.argv_ptrs[1] = 0;
    ctx->crt.environ_ptrs[0] = 0;
    strcpy(ctx->crt.decimal_point, ".");
    uint64_t dp_va = (uint64_t)(uintptr_t)ctx->crt.decimal_point;
    uint64_t em_va = (uint64_t)(uintptr_t)ctx->crt.empty_str;
    write_u64_le(ctx->crt.lconv_buf + 0, dp_va);
    for (size_t off = 8; off + 8 <= 80; off += 8) {
        write_u64_le(ctx->crt.lconv_buf + off, em_va);
    }

    vm->gs_base = teb_va;
    chimera_rt_register_host_region(vm, teb_va, WIN32_TEB_SIZE, CHIMERA_PF_R | CHIMERA_PF_W, WIN32_TEB_TAG);
    chimera_rt_register_host_region(vm, peb_va, WIN32_PEB_SIZE, CHIMERA_PF_R | CHIMERA_PF_W, WIN32_PEB_TAG);
    chimera_rt_register_host_region(vm, (uint64_t)(uintptr_t)ctx->static_tls_ptrs, sizeof(ctx->static_tls_ptrs),
                                    CHIMERA_PF_R | CHIMERA_PF_W, WIN32_TEB_TAG);
    chimera_rt_register_host_region(vm, (uint64_t)(uintptr_t)ctx->static_tls_block, sizeof(ctx->static_tls_block),
                                    CHIMERA_PF_R | CHIMERA_PF_W, WIN32_TEB_TAG);
    chimera_rt_register_host_region(vm, (uint64_t)(uintptr_t)&ctx->crt, sizeof(ctx->crt),
                                    CHIMERA_PF_R | CHIMERA_PF_W, WIN32_CRT_TAG);
    chimera_rt_register_host_region(vm, (uint64_t)(uintptr_t)&ctx->files[0], sizeof(ctx->files),
                                    CHIMERA_PF_R | CHIMERA_PF_W, WIN32_CRT_TAG);

    ctx->heap_slab = (uint8_t *)calloc(1, WIN32_HEAP_SLAB_SIZE);
    if (ctx->heap_slab) {
        ctx->heap_slab_size = WIN32_HEAP_SLAB_SIZE;
        memset(ctx->heap_free_bins, 0, sizeof(ctx->heap_free_bins));
        ctx->heap_tail = (Win32HeapHdr *)ctx->heap_slab;
        ctx->heap_tail->size = WIN32_HEAP_SLAB_SIZE - sizeof(Win32HeapHdr);
        ctx->heap_tail->user_off = sizeof(Win32HeapHdr);
        ctx->heap_tail->prev_phys = NULL;
        ctx->heap_tail->next_free = NULL;
        ctx->heap_tail->prev_free = NULL;
        ctx->heap_tail->magic = WIN32_HEAP_MAGIC_FREE;
        ctx->heap_tail->in_use = 0;
        ctx->heap_tail->bin_idx = WIN32_HEAP_BIN_TAIL;
        chimera_rt_register_host_region(vm, (uint64_t)(uintptr_t)ctx->heap_slab,
                                        WIN32_HEAP_SLAB_SIZE, CHIMERA_PF_R | CHIMERA_PF_W, WIN32_HEAP_TAG);
    }

    vm->host_stdin_va = (uint64_t)(uintptr_t)&ctx->crt.iob[0][0];
    vm->host_stdout_va = (uint64_t)(uintptr_t)&ctx->crt.iob[1][0];
    vm->host_stderr_va = (uint64_t)(uintptr_t)&ctx->crt.iob[2][0];
    ctx->initialized = 1;
}

static int dispatch_kernel32(ChimeraVm *vm, const char *sym, uint64_t rsp, uint64_t pc) {
    Win32RtCtx *ctx = win32_ctx(vm);

    if (strcmp(sym, "ExitProcess") == 0 || strcmp(sym, "TerminateProcess") == 0) {
        uint64_t code = strcmp(sym, "ExitProcess") == 0
            ? win64_arg_u64(vm, rsp, 0, pc)
            : win64_arg_u64(vm, rsp, 1, pc);
        vm->exit_requested = 1;
        vm->exit_code = (int64_t)(uint32_t)code;
        win64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "GetCurrentProcess") == 0) {
        win64_ret_u64(vm, WIN32_INVALID_HANDLE_VALUE);
        return 1;
    }
    if (strcmp(sym, "GetCurrentProcessId") == 0) {
        win64_ret_u64(vm, (uint32_t)read_u64_le(ctx->teb + WIN32_TEB_OFF_PID));
        return 1;
    }
    if (strcmp(sym, "GetCurrentThreadId") == 0) {
        win64_ret_u64(vm, (uint32_t)read_u64_le(ctx->teb + WIN32_TEB_OFF_TID));
        return 1;
    }
    if (strcmp(sym, "GetStdHandle") == 0) {
        uint32_t which = (uint32_t)win64_arg_u64(vm, rsp, 0, pc);
        if (which == WIN32_STD_INPUT_HANDLE) win64_ret_u64(vm, WIN32_HANDLE_STDIN);
        else if (which == WIN32_STD_OUTPUT_HANDLE) win64_ret_u64(vm, WIN32_HANDLE_STDOUT);
        else if (which == WIN32_STD_ERROR_HANDLE) win64_ret_u64(vm, WIN32_HANDLE_STDERR);
        else { win32_set_last_error(vm, WIN32_ERROR_INVALID_HANDLE); win64_ret_u64(vm, WIN32_INVALID_HANDLE_VALUE); }
        return 1;
    }
    if (strcmp(sym, "ReadFile") == 0) {
        uint64_t h = win64_arg_u64(vm, rsp, 0, pc);
        uint64_t buf_va = win64_arg_u64(vm, rsp, 1, pc);
        uint32_t len = (uint32_t)win64_arg_u64(vm, rsp, 2, pc);
        uint64_t got_va = win64_arg_u64(vm, rsp, 3, pc);
        FILE *fp = win32_handle_to_fp(vm, h);
        if (!fp) {
            win32_set_last_error(vm, WIN32_ERROR_INVALID_HANDLE);
            win64_ret_u64(vm, 0);
            return 1;
        }
        uint32_t nread = 0;
        if (len > 0) {
            uint8_t *dst = chimera_rt_host_ptr(vm, buf_va, len, 1, pc);
            if (fp == stdin) {
                ssize_t r = read(STDIN_FILENO, dst, len);
                if (r > 0) nread = (uint32_t)r;
            } else {
                nread = (uint32_t)fread(dst, 1, len, fp);
            }
        }
        if (got_va) {
            uint8_t *gp = chimera_rt_host_ptr(vm, got_va, 4, 1, pc);
            write_u32_le(gp, nread);
        }
        win32_set_last_error(vm, WIN32_ERROR_SUCCESS);
        win64_ret_u64(vm, 1);
        return 1;
    }
    if (strcmp(sym, "WriteFile") == 0) {
        uint64_t h = win64_arg_u64(vm, rsp, 0, pc);
        uint64_t buf_va = win64_arg_u64(vm, rsp, 1, pc);
        uint32_t len = (uint32_t)win64_arg_u64(vm, rsp, 2, pc);
        uint64_t wr_va = win64_arg_u64(vm, rsp, 3, pc);
        FILE *fp = win32_handle_to_fp(vm, h);
        if (!fp) {
            win32_set_last_error(vm, WIN32_ERROR_INVALID_HANDLE);
            win64_ret_u64(vm, 0);
            return 1;
        }
        uint32_t nw = 0;
        if (len > 0) {
            uint8_t *src = chimera_rt_host_ptr(vm, buf_va, len, 0, pc);
            nw = (uint32_t)fwrite(src, 1, len, fp);
            fflush(fp);
            if (fp == stdout || fp == stderr) vm->output_bytes += nw;
        }
        if (wr_va) {
            uint8_t *wp = chimera_rt_host_ptr(vm, wr_va, 4, 1, pc);
            write_u32_le(wp, nw);
        }
        win32_set_last_error(vm, WIN32_ERROR_SUCCESS);
        win64_ret_u64(vm, 1);
        return 1;
    }
    if (strcmp(sym, "CreateFileA") == 0) {
        uint64_t path_va = win64_arg_u64(vm, rsp, 0, pc);
        uint32_t access = (uint32_t)win64_arg_u64(vm, rsp, 1, pc);
        uint32_t disp = (uint32_t)win64_arg_u64(vm, rsp, 4, pc);
        char wpath[512];
        char hpath[1024];
        chimera_rt_copy_cstr(vm, path_va, wpath, sizeof(wpath), pc);
        if (win32_resolve_path(ctx, wpath, hpath, sizeof(hpath)) != 0) {
            win32_set_last_error(vm, WIN32_ERROR_ACCESS_DENIED);
            win64_ret_u64(vm, WIN32_INVALID_HANDLE_VALUE);
            return 1;
        }
        const char *mode = "rb";
        int rd = (access & WIN32_GENERIC_READ) != 0;
        int wr = (access & WIN32_GENERIC_WRITE) != 0;
        if (disp == WIN32_CREATE_ALWAYS || disp == WIN32_CREATE_NEW || disp == WIN32_TRUNCATE_EXISTING) {
            mode = rd ? "w+b" : "wb";
        } else if (disp == WIN32_OPEN_ALWAYS) {
            mode = wr ? "a+b" : "rb";
        } else {
            mode = wr ? "r+b" : "rb";
        }
        FILE *fp = fopen(hpath, mode);
        if (!fp) {
            win32_set_last_error(vm, WIN32_ERROR_FILE_NOT_FOUND);
            win64_ret_u64(vm, WIN32_INVALID_HANDLE_VALUE);
            return 1;
        }
        for (uint32_t i = 0; i < WIN32_MAX_FILES; i++) {
            if (!ctx->files[i].active) {
                ctx->files[i].active = 1;
                ctx->files[i].fp = fp;
                win32_set_last_error(vm, WIN32_ERROR_SUCCESS);
                win64_ret_u64(vm, WIN32_HANDLE_FILE_BASE + i);
                return 1;
            }
        }
        fclose(fp);
        win32_set_last_error(vm, WIN32_ERROR_NOT_ENOUGH_MEM);
        win64_ret_u64(vm, WIN32_INVALID_HANDLE_VALUE);
        return 1;
    }
    if (strcmp(sym, "CloseHandle") == 0) {
        uint64_t h = win64_arg_u64(vm, rsp, 0, pc);
        if (h == WIN32_HANDLE_STDIN || h == WIN32_HANDLE_STDOUT || h == WIN32_HANDLE_STDERR) {
            win64_ret_u64(vm, 1);
            return 1;
        }
        if (h >= WIN32_HANDLE_FILE_BASE && h < WIN32_HANDLE_FILE_BASE + WIN32_MAX_FILES) {
            uint64_t idx = h - WIN32_HANDLE_FILE_BASE;
            if (ctx->files[idx].active) {
                fclose(ctx->files[idx].fp);
                ctx->files[idx].fp = NULL;
                ctx->files[idx].active = 0;
                win32_set_last_error(vm, WIN32_ERROR_SUCCESS);
                win64_ret_u64(vm, 1);
                return 1;
            }
        }
        win32_set_last_error(vm, WIN32_ERROR_INVALID_HANDLE);
        win64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "GetCommandLineA") == 0) {
        win64_ret_u64(vm, (uint64_t)(uintptr_t)ctx->crt.cmdline_a);
        return 1;
    }
    if (strcmp(sym, "GetCommandLineW") == 0) {
        win64_ret_u64(vm, (uint64_t)(uintptr_t)ctx->crt.cmdline_w);
        return 1;
    }
    if (strcmp(sym, "GetEnvironmentVariableA") == 0) {
        uint64_t name_va = win64_arg_u64(vm, rsp, 0, pc);
        uint64_t buf_va = win64_arg_u64(vm, rsp, 1, pc);
        uint32_t sz = (uint32_t)win64_arg_u64(vm, rsp, 2, pc);
        char name[128];
        chimera_rt_copy_cstr(vm, name_va, name, sizeof(name), pc);
        const char *val = getenv(name);
        if (!val) {
            win32_set_last_error(vm, WIN32_ERROR_ENVVAR_NOT_FOUND);
            win64_ret_u64(vm, 0);
            return 1;
        }
        size_t vlen = strlen(val);
        if (sz == 0 || vlen + 1U > sz) {
            win64_ret_u64(vm, (uint64_t)(vlen + 1U));
            return 1;
        }
        if (buf_va) {
            uint8_t *dst = chimera_rt_host_ptr(vm, buf_va, vlen + 1U, 1, pc);
            memcpy(dst, val, vlen + 1U);
        }
        win32_set_last_error(vm, WIN32_ERROR_SUCCESS);
        win64_ret_u64(vm, (uint64_t)vlen);
        return 1;
    }
    if (strcmp(sym, "GetProcessHeap") == 0) {
        win64_ret_u64(vm, WIN32_PROCESS_HEAP_HANDLE);
        return 1;
    }
    if (strcmp(sym, "HeapAlloc") == 0) {
        uint32_t flags = (uint32_t)win64_arg_u64(vm, rsp, 1, pc);
        size_t sz = (size_t)win64_arg_u64(vm, rsp, 2, pc);
        uint64_t p = win32_slab_alloc(vm, sz, 16, (flags & WIN32_HEAP_ZERO_MEMORY) != 0);
        if (!p) win32_set_last_error(vm, WIN32_ERROR_NOT_ENOUGH_MEM);
        win64_ret_u64(vm, p);
        return 1;
    }
    if (strcmp(sym, "HeapReAlloc") == 0) {
        uint32_t flags = (uint32_t)win64_arg_u64(vm, rsp, 1, pc);
        uint64_t old_va = win64_arg_u64(vm, rsp, 2, pc);
        size_t sz = (size_t)win64_arg_u64(vm, rsp, 3, pc);
        uint64_t p = win32_slab_realloc(vm, old_va, sz, (flags & WIN32_HEAP_ZERO_MEMORY) != 0);
        if (!p) win32_set_last_error(vm, WIN32_ERROR_NOT_ENOUGH_MEM);
        win64_ret_u64(vm, p);
        return 1;
    }
    if (strcmp(sym, "HeapFree") == 0) {
        uint64_t p = win64_arg_u64(vm, rsp, 2, pc);
        win64_ret_u64(vm, win32_slab_free(vm, p) ? 1U : 0U);
        return 1;
    }
    if (strcmp(sym, "VirtualAlloc") == 0) {
        size_t sz = (size_t)win64_arg_u64(vm, rsp, 1, pc);
        if (sz == 0) {
            win32_set_last_error(vm, WIN32_ERROR_INVALID_PARAM);
            win64_ret_u64(vm, 0);
            return 1;
        }
        size_t rounded = (sz + 4095U) & ~(size_t)4095U;
        uint64_t p = win32_slab_alloc(vm, rounded, 4096, 1);
        if (!p) win32_set_last_error(vm, WIN32_ERROR_NOT_ENOUGH_MEM);
        win64_ret_u64(vm, p);
        return 1;
    }
    if (strcmp(sym, "VirtualFree") == 0) {
        uint64_t addr = win64_arg_u64(vm, rsp, 0, pc);
        uint32_t ftype = (uint32_t)win64_arg_u64(vm, rsp, 2, pc);
        if (ftype & WIN32_MEM_RELEASE) {
            win32_slab_free(vm, addr);
        }
        win64_ret_u64(vm, 1);
        return 1;
    }
    if (strcmp(sym, "VirtualQuery") == 0) {
        uint64_t addr = win64_arg_u64(vm, rsp, 0, pc);
        uint64_t buf_va = win64_arg_u64(vm, rsp, 1, pc);
        uint64_t len = win64_arg_u64(vm, rsp, 2, pc);
        if (buf_va != 0 && len >= 48) {
            uint64_t base = addr & ~0xFFFULL;
            chimera_rt_store(vm, buf_va + 0,  8, base, pc);          /* BaseAddress */
            chimera_rt_store(vm, buf_va + 8,  8, base, pc);          /* AllocationBase */
            chimera_rt_store(vm, buf_va + 16, 4, 0x40ULL, pc);       /* PAGE_EXECUTE_READWRITE */
            chimera_rt_store(vm, buf_va + 24, 8, 0x10000ULL, pc);    /* RegionSize */
            chimera_rt_store(vm, buf_va + 32, 4, 0x1000ULL, pc);     /* MEM_COMMIT */
            chimera_rt_store(vm, buf_va + 36, 4, 0x40ULL, pc);       /* Protect */
            chimera_rt_store(vm, buf_va + 40, 4, 0x1000000ULL, pc);  /* MEM_IMAGE */
            win64_ret_u64(vm, 48ULL);
        } else {
            win64_ret_u64(vm, 0ULL);
        }
        return 1;
    }
        if (strcmp(sym, "VirtualProtect") == 0) {
        uint64_t old_prot_va = win64_arg_u64(vm, rsp, 3, pc);
        if (old_prot_va) {
            uint8_t *op = chimera_rt_host_ptr(vm, old_prot_va, 4, 1, pc);
            write_u32_le(op, 0x04U); /* PAGE_READWRITE */
        }
        win64_ret_u64(vm, 1);
        return 1;
    }
    if (strcmp(sym, "GetLastError") == 0) {
        win64_ret_u64(vm, win32_get_last_error(vm));
        return 1;
    }
    if (strcmp(sym, "SetLastError") == 0) {
        win32_set_last_error(vm, (uint32_t)win64_arg_u64(vm, rsp, 0, pc));
        win64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "TlsAlloc") == 0) {
        for (uint32_t i = 0; i < WIN32_TLS_SLOT_COUNT; i++) {
            if (!ctx->tls_used[i]) {
                ctx->tls_used[i] = 1;
                write_u64_le(ctx->teb + WIN32_TEB_OFF_TLS_SLOTS + i * 8U, 0);
                win64_ret_u64(vm, i);
                return 1;
            }
        }
        win32_set_last_error(vm, WIN32_ERROR_NOT_ENOUGH_MEM);
        win64_ret_u64(vm, 0xFFFFFFFFU);
        return 1;
    }
    if (strcmp(sym, "TlsGetValue") == 0) {
        uint32_t idx = (uint32_t)win64_arg_u64(vm, rsp, 0, pc);
        if (idx >= WIN32_TLS_SLOT_COUNT) {
            win32_set_last_error(vm, WIN32_ERROR_INVALID_PARAM);
            win64_ret_u64(vm, 0);
            return 1;
        }
        win32_set_last_error(vm, WIN32_ERROR_SUCCESS);
        win64_ret_u64(vm, read_u64_le(ctx->teb + WIN32_TEB_OFF_TLS_SLOTS + idx * 8U));
        return 1;
    }
    if (strcmp(sym, "TlsSetValue") == 0) {
        uint32_t idx = (uint32_t)win64_arg_u64(vm, rsp, 0, pc);
        uint64_t val = win64_arg_u64(vm, rsp, 1, pc);
        if (idx >= WIN32_TLS_SLOT_COUNT) {
            win32_set_last_error(vm, WIN32_ERROR_INVALID_PARAM);
            win64_ret_u64(vm, 0);
            return 1;
        }
        write_u64_le(ctx->teb + WIN32_TEB_OFF_TLS_SLOTS + idx * 8U, val);
        win32_set_last_error(vm, WIN32_ERROR_SUCCESS);
        win64_ret_u64(vm, 1);
        return 1;
    }
    if (strcmp(sym, "TlsFree") == 0) {
        uint32_t idx = (uint32_t)win64_arg_u64(vm, rsp, 0, pc);
        if (idx >= WIN32_TLS_SLOT_COUNT || !ctx->tls_used[idx]) {
            win32_set_last_error(vm, WIN32_ERROR_INVALID_PARAM);
            win64_ret_u64(vm, 0);
            return 1;
        }
        ctx->tls_used[idx] = 0;
        write_u64_le(ctx->teb + WIN32_TEB_OFF_TLS_SLOTS + idx * 8U, 0);
        win64_ret_u64(vm, 1);
        return 1;
    }
    if (strcmp(sym, "InitializeCriticalSection") == 0 ||
        strcmp(sym, "EnterCriticalSection") == 0 ||
        strcmp(sym, "LeaveCriticalSection") == 0 ||
        strcmp(sym, "DeleteCriticalSection") == 0) {
        /* Single-threaded guest execution model: deterministic no-op */
        win64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "Sleep") == 0) {
        uint32_t ms = (uint32_t)win64_arg_u64(vm, rsp, 0, pc);
        if (ms > 0) {
            struct timespec ts;
            ts.tv_sec = (time_t)(ms / 1000U);
            ts.tv_nsec = (long)(ms % 1000U) * 1000000L;
            nanosleep(&ts, NULL);
        }
        win64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "GetTickCount") == 0) {
        win64_ret_u64(vm, (uint32_t)(win32_monotonic_ns() / 1000000ULL));
        return 1;
    }
    if (strcmp(sym, "GetTickCount64") == 0) {
        win64_ret_u64(vm, win32_monotonic_ns() / 1000000ULL);
        return 1;
    }
    if (strcmp(sym, "QueryPerformanceCounter") == 0) {
        uint64_t out_va = win64_arg_u64(vm, rsp, 0, pc);
        if (out_va) {
            uint8_t *p = chimera_rt_host_ptr(vm, out_va, 8, 1, pc);
            write_u64_le(p, win32_monotonic_ns());
        }
        win64_ret_u64(vm, 1);
        return 1;
    }
    if (strcmp(sym, "QueryPerformanceFrequency") == 0) {
        uint64_t out_va = win64_arg_u64(vm, rsp, 0, pc);
        if (out_va) {
            uint8_t *p = chimera_rt_host_ptr(vm, out_va, 8, 1, pc);
            write_u64_le(p, 1000000000ULL);
        }
        win64_ret_u64(vm, 1);
        return 1;
    }
    if (strcmp(sym, "GetModuleHandleA") == 0) {
        uint64_t nva = win64_arg_u64(vm, rsp, 0, pc);
        char name[128];
        const char *ptr = NULL;
        if (nva != 0) ptr = chimera_rt_copy_cstr(vm, nva, name, sizeof(name), pc);
        uint64_t h = win32_get_module_handle(vm, ptr);
        if (!h) win32_set_last_error(vm, WIN32_ERROR_MOD_NOT_FOUND);
        win64_ret_u64(vm, h);
        return 1;
    }
    if (strcmp(sym, "GetModuleFileNameA") == 0) {
        uint64_t buf_va = win64_arg_u64(vm, rsp, 1, pc);
        uint32_t sz = (uint32_t)win64_arg_u64(vm, rsp, 2, pc);
        size_t plen = strlen(ctx->crt.module_path);
        if (sz == 0) { win64_ret_u64(vm, 0); return 1; }
        size_t copy_n = plen < (size_t)(sz - 1U) ? plen : (size_t)(sz - 1U);
        uint8_t *dst = chimera_rt_host_ptr(vm, buf_va, copy_n + 1U, 1, pc);
        memcpy(dst, ctx->crt.module_path, copy_n);
        dst[copy_n] = '\0';
        win64_ret_u64(vm, (uint64_t)copy_n);
        return 1;
    }
    if (strcmp(sym, "GetStartupInfoA") == 0) {
        uint64_t si_va = win64_arg_u64(vm, rsp, 0, pc);
        if (si_va) {
            uint8_t *si = chimera_rt_host_ptr(vm, si_va, 104, 1, pc);
            memset(si, 0, 104);
            write_u32_le(si, 104U); /* cb */
        }
        win64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "IsDBCSLeadByteEx") == 0) {
        win64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "MultiByteToWideChar") == 0) {
        uint64_t src_va = win64_arg_u64(vm, rsp, 2, pc);
        int32_t src_len = (int32_t)win64_arg_u64(vm, rsp, 3, pc);
        uint64_t dst_va = win64_arg_u64(vm, rsp, 4, pc);
        int32_t dst_len = (int32_t)win64_arg_u64(vm, rsp, 5, pc);
        if (!src_va) {
            win32_set_last_error(vm, WIN32_ERROR_INVALID_PARAM);
            win64_ret_u64(vm, 0);
            return 1;
        }
        char sbuf[1024];
        size_t n = 0;
        if (src_len < 0) {
            chimera_rt_copy_cstr(vm, src_va, sbuf, sizeof(sbuf), pc);
            n = strlen(sbuf) + 1U;
        } else {
            n = (size_t)src_len;
            if (n > sizeof(sbuf)) n = sizeof(sbuf);
            if (n > 0) memcpy(sbuf, chimera_rt_host_ptr(vm, src_va, n, 0, pc), n);
        }
        if (dst_len == 0) {
            win64_ret_u64(vm, (uint64_t)n);
            return 1;
        }
        if ((size_t)dst_len < n) {
            win32_set_last_error(vm, WIN32_ERROR_INSUFFICIENT_BUF);
            win64_ret_u64(vm, 0);
            return 1;
        }
        uint8_t *dst = chimera_rt_host_ptr(vm, dst_va, n * 2U, 1, pc);
        for (size_t i = 0; i < n; i++) {
            write_u16_le(dst + i * 2U, (uint16_t)(unsigned char)sbuf[i]);
        }
        win64_ret_u64(vm, (uint64_t)n);
        return 1;
    }
    if (strcmp(sym, "WideCharToMultiByte") == 0) {
        uint64_t src_va = win64_arg_u64(vm, rsp, 2, pc);
        int32_t src_len = (int32_t)win64_arg_u64(vm, rsp, 3, pc);
        uint64_t dst_va = win64_arg_u64(vm, rsp, 4, pc);
        int32_t dst_len = (int32_t)win64_arg_u64(vm, rsp, 5, pc);
        if (!src_va) {
            win32_set_last_error(vm, WIN32_ERROR_INVALID_PARAM);
            win64_ret_u64(vm, 0);
            return 1;
        }
        size_t n = 0;
        if (src_len < 0) {
            while (n < 1023U) {
                uint8_t *cp = chimera_rt_host_ptr(vm, src_va + n * 2U, 2, 0, pc);
                uint16_t ch = (uint16_t)(cp[0] | (cp[1] << 8));
                n++;
                if (ch == 0) break;
            }
        } else {
            n = (size_t)src_len;
        }
        if (dst_len == 0) {
            win64_ret_u64(vm, (uint64_t)n);
            return 1;
        }
        if ((size_t)dst_len < n) {
            win32_set_last_error(vm, WIN32_ERROR_INSUFFICIENT_BUF);
            win64_ret_u64(vm, 0);
            return 1;
        }
        uint8_t *src = chimera_rt_host_ptr(vm, src_va, n * 2U, 0, pc);
        uint8_t *dst = chimera_rt_host_ptr(vm, dst_va, n, 1, pc);
        for (size_t i = 0; i < n; i++) {
            uint16_t ch = (uint16_t)(src[i * 2U] | (src[i * 2U + 1U] << 8));
            dst[i] = (ch < 0x80U) ? (uint8_t)ch : (uint8_t)'?';
        }
        win64_ret_u64(vm, (uint64_t)n);
        return 1;
    }
    if (strcmp(sym, "SetUnhandledExceptionFilter") == 0) {
        win64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "LoadLibraryA") == 0 || strcmp(sym, "LoadLibraryExA") == 0) {
        uint64_t nva = win64_arg_u64(vm, rsp, 0, pc);
        char name[128];
        chimera_rt_copy_cstr(vm, nva, name, sizeof(name), pc);
        win64_ret_u64(vm, win32_load_module(vm, name));
        return 1;
    }
    if (strcmp(sym, "FreeLibrary") == 0) {
        uint64_t h = win64_arg_u64(vm, rsp, 0, pc);
        for (uint32_t i = 0; i < WIN32_MAX_MODULES; i++) {
            if (ctx->modules[i].ref_count > 0 && ctx->modules[i].handle == h) {
                ctx->modules[i].ref_count--;
                win64_ret_u64(vm, 1);
                return 1;
            }
        }
        win64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "GetProcAddress") == 0) {
        uint64_t h = win64_arg_u64(vm, rsp, 0, pc);
        uint64_t sva = win64_arg_u64(vm, rsp, 1, pc);
        if (sva <= 0xFFFFULL) {
            win32_set_last_error(vm, WIN32_ERROR_PROC_NOT_FOUND);
            win64_ret_u64(vm, 0);
            return 1;
        }
        char sname[128];
        chimera_rt_copy_cstr(vm, sva, sname, sizeof(sname), pc);
        const char *mod_name = NULL;
        for (uint32_t i = 0; i < WIN32_MAX_MODULES; i++) {
            if (ctx->modules[i].ref_count > 0 && ctx->modules[i].handle == h) {
                mod_name = ctx->modules[i].name;
                break;
            }
        }
        if (mod_name) {
            for (uint64_t i = 0; i < vm->stub_count; i++) {
                if (streq_ci(vm->stubs[i].library, mod_name) &&
                    strcmp(vm->stubs[i].symbol, sname) == 0) {
                    win64_ret_u64(vm, vm->stubs[i].stub_va);
                    return 1;
                }
            }
        }
        win32_set_last_error(vm, WIN32_ERROR_PROC_NOT_FOUND);
        win64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "IsDebuggerPresent") == 0 || strcmp(sym, "IsProcessorFeaturePresent") == 0) {
        win64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "GetFileType") == 0) {
        uint64_t h = win64_arg_u64(vm, rsp, 0, pc);
        if (h == WIN32_HANDLE_STDIN || h == WIN32_HANDLE_STDOUT || h == WIN32_HANDLE_STDERR) {
            win64_ret_u64(vm, 2U); /* FILE_TYPE_CHAR */
        } else {
            win64_ret_u64(vm, 1U); /* FILE_TYPE_DISK */
        }
        return 1;
    }
    return 0;
}

static int dispatch_crt(ChimeraVm *vm, const char *sym, uint64_t rsp, uint64_t pc) {
    Win32RtCtx *ctx = win32_ctx(vm);

    /* Allocation */
    if (strcmp(sym, "malloc") == 0) {
        win64_ret_u64(vm, win32_slab_alloc(vm, (size_t)win64_arg_u64(vm, rsp, 0, pc), 16, 0));
        return 1;
    }
    if (strcmp(sym, "calloc") == 0) {
        size_t n = (size_t)win64_arg_u64(vm, rsp, 0, pc);
        size_t s = (size_t)win64_arg_u64(vm, rsp, 1, pc);
        if (s != 0 && n > SIZE_MAX / s) { win64_ret_u64(vm, 0); return 1; }
        win64_ret_u64(vm, win32_slab_alloc(vm, n * s, 16, 1));
        return 1;
    }
    if (strcmp(sym, "realloc") == 0) {
        win64_ret_u64(vm, win32_slab_realloc(vm, win64_arg_u64(vm, rsp, 0, pc),
                                             (size_t)win64_arg_u64(vm, rsp, 1, pc), 0));
        return 1;
    }
    if (strcmp(sym, "free") == 0) {
        win32_slab_free(vm, win64_arg_u64(vm, rsp, 0, pc));
        win64_ret_u64(vm, 0);
        return 1;
    }

    /* Memory & string primitives */
    if (strcmp(sym, "memcpy") == 0 || strcmp(sym, "memmove") == 0) {
        uint64_t d = win64_arg_u64(vm, rsp, 0, pc);
        uint64_t s = win64_arg_u64(vm, rsp, 1, pc);
        size_t n = (size_t)win64_arg_u64(vm, rsp, 2, pc);
        if (n > 0) {
            uint8_t *dp = chimera_rt_host_ptr(vm, d, n, 1, pc);
            uint8_t *sp = chimera_rt_host_ptr(vm, s, n, 0, pc);
            memmove(dp, sp, n);
        }
        win64_ret_u64(vm, d);
        return 1;
    }
    if (strcmp(sym, "memset") == 0) {
        uint64_t d = win64_arg_u64(vm, rsp, 0, pc);
        int val = (int)(win64_arg_u64(vm, rsp, 1, pc) & 0xFFU);
        size_t n = (size_t)win64_arg_u64(vm, rsp, 2, pc);
        if (n > 0) {
            memset(chimera_rt_host_ptr(vm, d, n, 1, pc), val, n);
        }
        win64_ret_u64(vm, d);
        return 1;
    }
    if (strcmp(sym, "memcmp") == 0) {
        uint64_t a = win64_arg_u64(vm, rsp, 0, pc);
        uint64_t b = win64_arg_u64(vm, rsp, 1, pc);
        size_t n = (size_t)win64_arg_u64(vm, rsp, 2, pc);
        int r = (n == 0) ? 0 : memcmp(chimera_rt_host_ptr(vm, a, n, 0, pc),
                                      chimera_rt_host_ptr(vm, b, n, 0, pc), n);
        win64_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "memchr") == 0) {
        uint64_t p = win64_arg_u64(vm, rsp, 0, pc);
        int c = (int)(win64_arg_u64(vm, rsp, 1, pc) & 0xFFU);
        size_t n = (size_t)win64_arg_u64(vm, rsp, 2, pc);
        if (n == 0) { win64_ret_u64(vm, 0); return 1; }
        uint8_t *hp = chimera_rt_host_ptr(vm, p, n, 0, pc);
        void *f = memchr(hp, c, n);
        win64_ret_u64(vm, f ? p + (uint64_t)((uint8_t *)f - hp) : 0);
        return 1;
    }
    if (strcmp(sym, "strlen") == 0) {
        uint64_t s = win64_arg_u64(vm, rsp, 0, pc);
        char buf[4096];
        chimera_rt_copy_cstr(vm, s, buf, sizeof(buf), pc);
        win64_ret_u64(vm, strlen(buf));
        return 1;
    }
    if (strcmp(sym, "strcmp") == 0) {
        char a[2048], b[2048];
        chimera_rt_copy_cstr(vm, win64_arg_u64(vm, rsp, 0, pc), a, sizeof(a), pc);
        chimera_rt_copy_cstr(vm, win64_arg_u64(vm, rsp, 1, pc), b, sizeof(b), pc);
        win64_ret_u64(vm, (uint64_t)(int64_t)strcmp(a, b));
        return 1;
    }
    if (strcmp(sym, "strncmp") == 0) {
        char a[2048], b[2048];
        chimera_rt_copy_cstr(vm, win64_arg_u64(vm, rsp, 0, pc), a, sizeof(a), pc);
        chimera_rt_copy_cstr(vm, win64_arg_u64(vm, rsp, 1, pc), b, sizeof(b), pc);
        size_t n = (size_t)win64_arg_u64(vm, rsp, 2, pc);
        win64_ret_u64(vm, (uint64_t)(int64_t)strncmp(a, b, n));
        return 1;
    }
    if (strcmp(sym, "strchr") == 0 || strcmp(sym, "strrchr") == 0) {
        uint64_t sva = win64_arg_u64(vm, rsp, 0, pc);
        int ch = (int)(win64_arg_u64(vm, rsp, 1, pc) & 0xFFU);
        char buf[4096];
        chimera_rt_copy_cstr(vm, sva, buf, sizeof(buf), pc);
        char *found = strcmp(sym, "strchr") == 0 ? strchr(buf, ch) : strrchr(buf, ch);
        win64_ret_u64(vm, found ? sva + (uint64_t)(found - buf) : 0);
        return 1;
    }
    if (strcmp(sym, "strstr") == 0) {
        uint64_t hva = win64_arg_u64(vm, rsp, 0, pc);
        char h[4096], n[1024];
        chimera_rt_copy_cstr(vm, hva, h, sizeof(h), pc);
        chimera_rt_copy_cstr(vm, win64_arg_u64(vm, rsp, 1, pc), n, sizeof(n), pc);
        char *found = strstr(h, n);
        win64_ret_u64(vm, found ? hva + (uint64_t)(found - h) : 0);
        return 1;
    }

    /* Exit, startup, CRT globals & callbacks */
    if (strcmp(sym, "exit") == 0 || strcmp(sym, "_exit") == 0 ||
        strcmp(sym, "_Exit") == 0 || strcmp(sym, "_amsg_exit") == 0) {
        vm->exit_requested = 1;
        vm->exit_code = (int64_t)(int32_t)win64_arg_u64(vm, rsp, 0, pc);
        win64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "abort") == 0) {
        vm->exit_requested = 1;
        vm->exit_code = 134;
        win64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "_errno") == 0) {
        win64_ret_u64(vm, (uint64_t)(uintptr_t)&ctx->crt.errno_val);
        return 1;
    }
    if (strcmp(sym, "__iob_func") == 0) {
        win64_ret_u64(vm, (uint64_t)(uintptr_t)&ctx->crt.iob[0][0]);
        return 1;
    }
    if (strcmp(sym, "__acrt_iob_func") == 0) {
        uint32_t idx = (uint32_t)win64_arg_u64(vm, rsp, 0, pc);
        if (idx > 2U) idx = 1U;
        win64_ret_u64(vm, (uint64_t)(uintptr_t)&ctx->crt.iob[idx][0]);
        return 1;
    }
    if (strcmp(sym, "_fmode") == 0 || strcmp(sym, "__p__fmode") == 0) {
        win64_ret_u64(vm, (uint64_t)(uintptr_t)&ctx->crt.fmode_val);
        return 1;
    }
    if (strcmp(sym, "_commode") == 0 || strcmp(sym, "__p__commode") == 0) {
        win64_ret_u64(vm, (uint64_t)(uintptr_t)&ctx->crt.commode_val);
        return 1;
    }
    if (strcmp(sym, "_acmdln") == 0 || strcmp(sym, "__p__acmdln") == 0) {
        win64_ret_u64(vm, (uint64_t)(uintptr_t)&ctx->crt.acmdln_ptr);
        return 1;
    }
    if (strcmp(sym, "__p___argc") == 0) {
        win64_ret_u64(vm, (uint64_t)(uintptr_t)&ctx->crt.argc_val);
        return 1;
    }
    if (strcmp(sym, "__p___argv") == 0) {
        win64_ret_u64(vm, (uint64_t)(uintptr_t)&ctx->crt.argv_ptr);
        return 1;
    }
    if (strcmp(sym, "__p__environ") == 0 || strcmp(sym, "__initenv") == 0) {
        win64_ret_u64(vm, (uint64_t)(uintptr_t)ctx->crt.environ_ptrs);
        return 1;
    }
    if (strcmp(sym, "_initterm") == 0) {
        uint64_t start = win64_arg_u64(vm, rsp, 0, pc);
        uint64_t end = win64_arg_u64(vm, rsp, 1, pc);
        for (uint64_t cur = start; cur + 8ULL <= end; cur += 8ULL) {
            uint64_t fn = chimera_rt_load(vm, cur, 8, pc);
            if (fn != 0) {
                chimera_guest_call_win64(vm, fn, 0, NULL);
                if (vm->exit_requested) break;
            }
        }
        win64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "_initterm_e") == 0) {
        uint64_t start = win64_arg_u64(vm, rsp, 0, pc);
        uint64_t end = win64_arg_u64(vm, rsp, 1, pc);
        int64_t rc = 0;
        for (uint64_t cur = start; cur + 8ULL <= end; cur += 8ULL) {
            uint64_t fn = chimera_rt_load(vm, cur, 8, pc);
            if (fn != 0) {
                rc = chimera_guest_call_win64(vm, fn, 0, NULL);
                if (vm->exit_requested || (int32_t)rc != 0) break;
            }
        }
        win64_ret_u64(vm, (uint64_t)(int64_t)(int32_t)rc);
        return 1;
    }
    if (strcmp(sym, "__getmainargs") == 0) {
        uint64_t p_argc = win64_arg_u64(vm, rsp, 0, pc);
        uint64_t p_argv = win64_arg_u64(vm, rsp, 1, pc);
        uint64_t p_env  = win64_arg_u64(vm, rsp, 2, pc);
        uint64_t argv0_va = chimera_rt_alloc_arena(vm, 32, 8);
        uint64_t argv_va  = chimera_rt_alloc_arena(vm, 32, 8);
        uint64_t env_va   = chimera_rt_alloc_arena(vm, 16, 8);
        const char *prog = "guest.exe";
        for (size_t i = 0; i <= strlen(prog); i++) {
            chimera_rt_store(vm, argv0_va + i, 1, (uint8_t)prog[i], pc);
        }
        chimera_rt_store(vm, argv_va, 8, argv0_va, pc);
        chimera_rt_store(vm, argv_va + 8, 8, 0ULL, pc);
        chimera_rt_store(vm, env_va, 8, 0ULL, pc);
        if (p_argc) chimera_rt_store(vm, p_argc, 4, 1ULL, pc);
        if (p_argv) chimera_rt_store(vm, p_argv, 8, argv_va, pc);
        if (p_env)  chimera_rt_store(vm, p_env,  8, env_va, pc);
        win64_ret_u64(vm, 0ULL);
        return 1;
    }
    if (strcmp(sym, "___lc_codepage_func") == 0) {
        win64_ret_u64(vm, 65001ULL); /* UTF-8 */
        return 1;
    }
    if (strcmp(sym, "___mb_cur_max_func") == 0) {
        win64_ret_u64(vm, 1ULL);
        return 1;
    }
    if (strcmp(sym, "signal") == 0) {
        win64_ret_u64(vm, 0ULL);
        return 1;
    }
    if (strcmp(sym, "_amsg_exit") == 0) {
        vm->exit_requested = 1;
        vm->exit_code = (int64_t)win64_arg_u64(vm, rsp, 0, pc);
        win64_ret_u64(vm, 0ULL);
        return 1;
    }
    if (strcmp(sym, "localeconv") == 0) {
        static uint64_t g_lconv_va = 0;
        if (!g_lconv_va) {
            g_lconv_va = chimera_rt_alloc_arena(vm, 128, 8);
            uint64_t dot_va = chimera_rt_alloc_arena(vm, 8, 8);
            uint64_t emp_va = chimera_rt_alloc_arena(vm, 8, 8);
            chimera_rt_store(vm, dot_va, 1, '.', pc);
            chimera_rt_store(vm, dot_va + 1, 1, 0, pc);
            chimera_rt_store(vm, emp_va, 1, 0, pc);
            chimera_rt_store(vm, g_lconv_va, 8, dot_va, pc);
            for (uint64_t off = 8; off < 80; off += 8) {
                chimera_rt_store(vm, g_lconv_va + off, 8, emp_va, pc);
            }
        }
        win64_ret_u64(vm, g_lconv_va);
        return 1;
    }
        if (strcmp(sym, "__set_app_type") == 0 || strcmp(sym, "__setusermatherr") == 0 ||
        strcmp(sym, "_lock") == 0 || strcmp(sym, "_unlock") == 0) {
        win64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "_onexit") == 0 || strcmp(sym, "_crt_atexit") == 0 || strcmp(sym, "atexit") == 0) {
        uint64_t fn = win64_arg_u64(vm, rsp, 0, pc);
        if (fn && ctx->onexit_count < WIN32_MAX_ONEXIT) {
            ctx->onexit_fns[ctx->onexit_count++] = fn;
        }
        win64_ret_u64(vm, strcmp(sym, "_onexit") == 0 ? fn : 0ULL);
        return 1;
    }
    if (strcmp(sym, "_cexit") == 0 || strcmp(sym, "_c_exit") == 0) {
        while (ctx->onexit_count > 0 && strcmp(sym, "_cexit") == 0) {
            uint64_t fn = ctx->onexit_fns[--ctx->onexit_count];
            chimera_guest_call_win64(vm, fn, 0, NULL);
            if (vm->exit_requested) break;
        }
        win64_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "qsort") == 0) {
        uint64_t base_va = win64_arg_u64(vm, rsp, 0, pc);
        size_t nmemb = (size_t)win64_arg_u64(vm, rsp, 1, pc);
        size_t size = (size_t)win64_arg_u64(vm, rsp, 2, pc);
        uint64_t cmp_pc = win64_arg_u64(vm, rsp, 3, pc);
        if (nmemb >= 2U && size > 0U && base_va != 0U) {
            uint8_t *host_base = chimera_rt_host_ptr(vm, base_va, nmemb * size, 1, pc);
            win32_qsort_guest(vm, base_va, host_base, nmemb, size, cmp_pc);
        }
        win64_ret_u64(vm, 0);
        return 1;
    }

    /* Stdio */
    if (strcmp(sym, "puts") == 0) {
        char buf[4096];
        chimera_rt_copy_cstr(vm, win64_arg_u64(vm, rsp, 0, pc), buf, sizeof(buf), pc);
        int r = puts(buf);
        fflush(stdout);
        vm->output_bytes += strlen(buf) + 1U;
        win64_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "fputs") == 0) {
        char buf[4096];
        chimera_rt_copy_cstr(vm, win64_arg_u64(vm, rsp, 0, pc), buf, sizeof(buf), pc);
        FILE *fp = win32_resolve_file(vm, win64_arg_u64(vm, rsp, 1, pc));
        if (!fp) { win64_ret_u64(vm, (uint64_t)(int64_t)EOF); return 1; }
        int r = fputs(buf, fp);
        fflush(fp);
        if (fp == stdout || fp == stderr) vm->output_bytes += strlen(buf);
        win64_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "fputc") == 0 || strcmp(sym, "putchar") == 0) {
        int ch = (int)(win64_arg_u64(vm, rsp, 0, pc) & 0xFFU);
        FILE *fp = strcmp(sym, "putchar") == 0 ? stdout : win32_resolve_file(vm, win64_arg_u64(vm, rsp, 1, pc));
        if (!fp) { win64_ret_u64(vm, (uint64_t)(int64_t)EOF); return 1; }
        int r = fputc(ch, fp);
        fflush(fp);
        if (fp == stdout || fp == stderr) vm->output_bytes += 1U;
        win64_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "fwrite") == 0) {
        uint64_t ptr = win64_arg_u64(vm, rsp, 0, pc);
        size_t sz = (size_t)win64_arg_u64(vm, rsp, 1, pc);
        size_t nm = (size_t)win64_arg_u64(vm, rsp, 2, pc);
        FILE *fp = win32_resolve_file(vm, win64_arg_u64(vm, rsp, 3, pc));
        if (!fp || sz == 0 || nm == 0) { win64_ret_u64(vm, 0); return 1; }
        uint8_t *src = chimera_rt_host_ptr(vm, ptr, sz * nm, 0, pc);
        size_t w = fwrite(src, sz, nm, fp);
        fflush(fp);
        if (fp == stdout || fp == stderr) vm->output_bytes += w * sz;
        win64_ret_u64(vm, w);
        return 1;
    }
    if (strcmp(sym, "fread") == 0) {
        uint64_t ptr = win64_arg_u64(vm, rsp, 0, pc);
        size_t sz = (size_t)win64_arg_u64(vm, rsp, 1, pc);
        size_t nm = (size_t)win64_arg_u64(vm, rsp, 2, pc);
        FILE *fp = win32_resolve_file(vm, win64_arg_u64(vm, rsp, 3, pc));
        if (!fp || sz == 0 || nm == 0) { win64_ret_u64(vm, 0); return 1; }
        uint8_t *dst = chimera_rt_host_ptr(vm, ptr, sz * nm, 1, pc);
        size_t r = fread(dst, sz, nm, fp);
        win64_ret_u64(vm, r);
        return 1;
    }
    if (strcmp(sym, "fopen") == 0) {
        char wpath[512], mode[32], hpath[1024];
        chimera_rt_copy_cstr(vm, win64_arg_u64(vm, rsp, 0, pc), wpath, sizeof(wpath), pc);
        chimera_rt_copy_cstr(vm, win64_arg_u64(vm, rsp, 1, pc), mode, sizeof(mode), pc);
        if (win32_resolve_path(ctx, wpath, hpath, sizeof(hpath)) != 0) {
            errno = EACCES;
            ctx->crt.errno_val = errno;
            win64_ret_u64(vm, 0);
            return 1;
        }
        FILE *fp = fopen(hpath, mode);
        if (!fp) {
            ctx->crt.errno_val = errno;
            win64_ret_u64(vm, 0);
            return 1;
        }
        uint64_t slot_va = win32_alloc_file_slot(vm, fp);
        if (!slot_va) { fclose(fp); }
        win64_ret_u64(vm, slot_va);
        return 1;
    }
    if (strcmp(sym, "fclose") == 0) {
        uint64_t fp_va = win64_arg_u64(vm, rsp, 0, pc);
        for (uint32_t i = 0; i < WIN32_MAX_FILES; i++) {
            if (ctx->files[i].active && fp_va == (uint64_t)(uintptr_t)&ctx->files[i]) {
                int r = fclose(ctx->files[i].fp);
                ctx->files[i].fp = NULL;
                ctx->files[i].active = 0;
                chimera_rt_unregister_host_region(vm, fp_va);
                win64_ret_u64(vm, (uint64_t)(int64_t)r);
                return 1;
            }
        }
        win64_ret_u64(vm, (uint64_t)(int64_t)EOF);
        return 1;
    }
    if (strcmp(sym, "fflush") == 0) {
        uint64_t fp_va = win64_arg_u64(vm, rsp, 0, pc);
        if (fp_va == 0) { win64_ret_u64(vm, (uint64_t)(int64_t)fflush(NULL)); return 1; }
        FILE *fp = win32_resolve_file(vm, fp_va);
        win64_ret_u64(vm, (uint64_t)(int64_t)(fp ? fflush(fp) : EOF));
        return 1;
    }
    if (strcmp(sym, "fgets") == 0) {
        uint64_t buf_va = win64_arg_u64(vm, rsp, 0, pc);
        int n = (int)win64_arg_u64(vm, rsp, 1, pc);
        FILE *fp = win32_resolve_file(vm, win64_arg_u64(vm, rsp, 2, pc));
        if (!fp || n <= 0) { win64_ret_u64(vm, 0); return 1; }
        uint8_t *dst = chimera_rt_host_ptr(vm, buf_va, (uint64_t)n, 1, pc);
        char *r = fgets((char *)dst, n, fp);
        win64_ret_u64(vm, r ? buf_va : 0);
        return 1;
    }
    if (strcmp(sym, "feof") == 0) {
        FILE *fp = win32_resolve_file(vm, win64_arg_u64(vm, rsp, 0, pc));
        win64_ret_u64(vm, fp ? (uint64_t)feof(fp) : 1ULL);
        return 1;
    }
    if (strcmp(sym, "ferror") == 0) {
        FILE *fp = win32_resolve_file(vm, win64_arg_u64(vm, rsp, 0, pc));
        win64_ret_u64(vm, fp ? (uint64_t)ferror(fp) : 1ULL);
        return 1;
    }
    if (strcmp(sym, "_fileno") == 0) {
        FILE *fp = win32_resolve_file(vm, win64_arg_u64(vm, rsp, 0, pc));
        win64_ret_u64(vm, (uint64_t)(int64_t)(fp ? fileno(fp) : -1));
        return 1;
    }
    if (strcmp(sym, "_isatty") == 0) {
        int fd = (int)win64_arg_u64(vm, rsp, 0, pc);
        win64_ret_u64(vm, (uint64_t)isatty(fd));
        return 1;
    }
    if (strcmp(sym, "printf") == 0 || strcmp(sym, "fprintf") == 0) {
        int is_fp = (strcmp(sym, "fprintf") == 0);
        FILE *fp = is_fp ? win32_resolve_file(vm, win64_arg_u64(vm, rsp, 0, pc)) : stdout;
        uint64_t fmt_va = win64_arg_u64(vm, rsp, is_fp ? 1 : 0, pc);
        if (!fp) { win64_ret_u64(vm, (uint64_t)(int64_t)-1); return 1; }
        char fmt[2048];
        char out[WIN32_MAX_FMT_OUT];
        chimera_rt_copy_cstr(vm, fmt_va, fmt, sizeof(fmt), pc);
        int n = win32_format_guest(vm, rsp, fmt, is_fp ? 2 : 1, out, sizeof(out), pc);
        if (n > 0) {
            fwrite(out, 1, (size_t)n, fp);
            fflush(fp);
            if (fp == stdout || fp == stderr) vm->output_bytes += (uint64_t)n;
        }
        win64_ret_u64(vm, (uint64_t)(int64_t)n);
        return 1;
    }
    if (strcmp(sym, "getenv") == 0) {
        char name[128];
        chimera_rt_copy_cstr(vm, win64_arg_u64(vm, rsp, 0, pc), name, sizeof(name), pc);
        const char *v = getenv(name);
        if (!v) { win64_ret_u64(vm, 0); return 1; }
        strncpy(ctx->crt.env_buf, v, sizeof(ctx->crt.env_buf) - 1);
        ctx->crt.env_buf[sizeof(ctx->crt.env_buf) - 1] = '\0';
        win64_ret_u64(vm, (uint64_t)(uintptr_t)ctx->crt.env_buf);
        return 1;
    }
    if (strcmp(sym, "_time64") == 0) {
        uint64_t out_va = win64_arg_u64(vm, rsp, 0, pc);
        int64_t t = (int64_t)time(NULL);
        if (out_va) {
            write_u64_le(chimera_rt_host_ptr(vm, out_va, 8, 1, pc), (uint64_t)t);
        }
        win64_ret_u64(vm, (uint64_t)t);
        return 1;
    }
    if (strcmp(sym, "clock") == 0) {
        win64_ret_u64(vm, (uint32_t)(win32_monotonic_ns() / 1000000ULL));
        return 1;
    }
    if (strcmp(sym, "localeconv") == 0) {
        win64_ret_u64(vm, (uint64_t)(uintptr_t)ctx->crt.lconv_buf);
        return 1;
    }
    if (strcmp(sym, "setlocale") == 0) {
        win64_ret_u64(vm, (uint64_t)(uintptr_t)ctx->crt.empty_str);
        return 1;
    }

    /* Math & conversion */
    if (strcmp(sym, "sin") == 0) { win64_ret_f64(vm, sin(win64_arg_f64(vm, rsp, 0, pc))); return 1; }
    if (strcmp(sym, "cos") == 0) { win64_ret_f64(vm, cos(win64_arg_f64(vm, rsp, 0, pc))); return 1; }
    if (strcmp(sym, "tan") == 0) { win64_ret_f64(vm, tan(win64_arg_f64(vm, rsp, 0, pc))); return 1; }
    if (strcmp(sym, "sqrt") == 0) { win64_ret_f64(vm, sqrt(win64_arg_f64(vm, rsp, 0, pc))); return 1; }
    if (strcmp(sym, "floor") == 0) { win64_ret_f64(vm, floor(win64_arg_f64(vm, rsp, 0, pc))); return 1; }
    if (strcmp(sym, "ceil") == 0) { win64_ret_f64(vm, ceil(win64_arg_f64(vm, rsp, 0, pc))); return 1; }
    if (strcmp(sym, "log10") == 0) { win64_ret_f64(vm, log10(win64_arg_f64(vm, rsp, 0, pc))); return 1; }
    if (strcmp(sym, "acos") == 0) { win64_ret_f64(vm, acos(win64_arg_f64(vm, rsp, 0, pc))); return 1; }
    if (strcmp(sym, "asin") == 0) { win64_ret_f64(vm, asin(win64_arg_f64(vm, rsp, 0, pc))); return 1; }
    if (strcmp(sym, "atoi") == 0) {
        char buf[128];
        chimera_rt_copy_cstr(vm, win64_arg_u64(vm, rsp, 0, pc), buf, sizeof(buf), pc);
        win64_ret_u64(vm, (uint64_t)(int64_t)atoi(buf));
        return 1;
    }
    if (strcmp(sym, "strtod") == 0) {
        uint64_t sva = win64_arg_u64(vm, rsp, 0, pc);
        uint64_t end_va = win64_arg_u64(vm, rsp, 1, pc);
        char buf[256];
        chimera_rt_copy_cstr(vm, sva, buf, sizeof(buf), pc);
        char *endp = NULL;
        double d = strtod(buf, &endp);
        if (end_va) {
            uint64_t guest_end = endp ? (sva + (uint64_t)(endp - buf)) : sva;
            write_u64_le(chimera_rt_host_ptr(vm, end_va, 8, 1, pc), guest_end);
        }
        win64_ret_f64(vm, d);
        return 1;
    }
    if (strcmp(sym, "strtol") == 0) {
        uint64_t sva = win64_arg_u64(vm, rsp, 0, pc);
        uint64_t end_va = win64_arg_u64(vm, rsp, 1, pc);
        int base = (int)win64_arg_u64(vm, rsp, 2, pc);
        char buf[256];
        chimera_rt_copy_cstr(vm, sva, buf, sizeof(buf), pc);
        char *endp = NULL;
        long v = strtol(buf, &endp, base);
        if (end_va) {
            uint64_t guest_end = endp ? (sva + (uint64_t)(endp - buf)) : sva;
            write_u64_le(chimera_rt_host_ptr(vm, end_va, 8, 1, pc), guest_end);
        }
        win64_ret_u64(vm, (uint64_t)(int64_t)(int32_t)v);
        return 1;
    }

    return 0;
}

/* Shared helpers exported for chimera_win32_ucrt_ext.c and SDL2 bridge */
uint64_t chimera_win32_alloc(ChimeraVm *vm, size_t size, size_t align, int zero) {
    if (!win32_ctx(vm)->initialized) chimera_host_init_globals(vm);
    return win32_slab_alloc(vm, size, align, zero);
}

void chimera_win32_free(ChimeraVm *vm, uint64_t va) {
    if (!win32_ctx(vm)->initialized) return;
    win32_slab_free(vm, va);
}


/* Reusable Win32 free-list heap entrypoints for host bridges (SDL2 surfaces, SDL_malloc). */
uint64_t chimera_win32_heap_alloc(ChimeraVm *vm, size_t size) {
    if (!win32_ctx(vm)->initialized) chimera_host_init_globals(vm);
    return win32_slab_alloc(vm, size, 16, 1);
}

uint64_t chimera_win32_heap_realloc(ChimeraVm *vm, uint64_t old_va, size_t new_size) {
    if (!win32_ctx(vm)->initialized) chimera_host_init_globals(vm);
    return win32_slab_realloc(vm, old_va, new_size, 0);
}

void chimera_win32_heap_free(ChimeraVm *vm, uint64_t va) {
    if (!win32_ctx(vm)->initialized) return;
    win32_slab_free(vm, va);
}

int chimera_win32_resolve_path(ChimeraVm *vm, const char *win_path, char *out, size_t out_sz) {
    Win32RtCtx *ctx = win32_ctx(vm);
    if (!ctx->initialized) chimera_host_init_globals(vm);
    return win32_resolve_path(ctx, win_path, out, out_sz);
}

FILE *chimera_win32_resolve_file(ChimeraVm *vm, uint64_t fp_va) {
    if (!win32_ctx(vm)->initialized) chimera_host_init_globals(vm);
    return win32_resolve_file(vm, fp_va);
}

uint64_t chimera_win32_register_file(ChimeraVm *vm, FILE *fp) {
    if (!win32_ctx(vm)->initialized) chimera_host_init_globals(vm);
    return win32_alloc_file_slot(vm, fp);
}

void chimera_win32_set_last_error(ChimeraVm *vm, uint32_t err) {
    if (!win32_ctx(vm)->initialized) chimera_host_init_globals(vm);
    win32_set_last_error(vm, err);
}

const char *chimera_win32_drive_root(ChimeraVm *vm) {
    Win32RtCtx *ctx = win32_ctx(vm);
    if (!ctx->initialized) chimera_host_init_globals(vm);
    return ctx->drive_root;
}

uint64_t chimera_win32_get_module_handle(ChimeraVm *vm, const char *name) {
    if (!win32_ctx(vm)->initialized) chimera_host_init_globals(vm);
    return win32_get_module_handle(vm, name);
}

uint64_t chimera_win32_crt_environ_va(ChimeraVm *vm) {
    Win32RtCtx *ctx = win32_ctx(vm);
    if (!ctx->initialized) chimera_host_init_globals(vm);
    return (uint64_t)(uintptr_t)ctx->crt.environ_ptrs;
}

__attribute__((weak))
extern int chimera_sdl2_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out);

__attribute__((weak))
extern int chimera_win32_dispatch_ucrt_ext(ChimeraVm *vm, const char *dll, const char *sym, uint64_t rsp, uint64_t pc);

__attribute__((weak))
extern int chimera_win32_dispatch_media(ChimeraVm *vm, const char *dll, const char *sym, uint64_t rsp, uint64_t pc);

__attribute__((weak))
extern int chimera_linux_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out);

int chimera_win32_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out) {
    if (!vm || !stub || !next_pc_out || stub->abi != CHIMERA_ABI_WIN64) {
        return 0;
    }
    if (!win32_ctx(vm)->initialized) {
        chimera_host_init_globals(vm);
    }

    /* Route SDL2.dll and SDL2_mixer.dll directly to native ARM64 SDL2 bridge. */
    if (streq_ci(stub->library, "sdl2.dll") || streq_ci(stub->library, "sdl2_mixer.dll")) {
        if (chimera_sdl2_thunk && chimera_sdl2_thunk(vm, stub, pc, next_pc_out)) {
            return 1;
        }
        return 0;
    }

    uint64_t rsp = vm->regs[CHIMERA_REG_RSP][0];
    int handled = 0;
    if (is_kernel_dll(stub->library)) {
        handled = dispatch_kernel32(vm, stub->symbol, rsp, pc);
        if (!handled && chimera_win32_dispatch_ucrt_ext) {
            handled = chimera_win32_dispatch_ucrt_ext(vm, stub->library, stub->symbol, rsp, pc);
        }
    } else if (is_crt_dll(stub->library)) {
        handled = dispatch_crt(vm, stub->symbol, rsp, pc);
        if (!handled && chimera_win32_dispatch_ucrt_ext) {
            handled = chimera_win32_dispatch_ucrt_ext(vm, stub->library, stub->symbol, rsp, pc);
        }
    } else {
        if (chimera_win32_dispatch_ucrt_ext) {
            handled = chimera_win32_dispatch_ucrt_ext(vm, stub->library, stub->symbol, rsp, pc);
        }
        if (!handled && chimera_win32_dispatch_media) {
            handled = chimera_win32_dispatch_media(vm, stub->library, stub->symbol, rsp, pc);
        }
    }
    if (!handled) {
        return 0;
    }
    if (vm->exit_requested) {
        *next_pc_out = CHIMERA_CALLBACK_RET_PC;
        return 1;
    }
    uint64_t expected_sp = vm->regs[CHIMERA_REG_RSP][0];
    uint64_t shadow_ret = chimera_rt_shadow_pop(vm, expected_sp, pc);
    uint64_t popped_pc = chimera_rt_pop64(vm, CHIMERA_REG_RSP, pc);
    if (shadow_ret != popped_pc) {
        chimera_rt_fault(125, pc, "win32 thunk shadow stack return mismatch");
    }
    *next_pc_out = popped_pc;
    return 1;
}

#ifndef CHIMERA_WIN32_NO_HOST_THUNK
int chimera_host_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out) {
    if (!vm || !stub || !next_pc_out) return 0;
    if (stub->abi == CHIMERA_ABI_WIN64) {
        return chimera_win32_thunk(vm, stub, pc, next_pc_out);
    }
    if (chimera_sdl2_thunk && chimera_sdl2_thunk(vm, stub, pc, next_pc_out)) return 1;
    if (chimera_linux_thunk && chimera_linux_thunk(vm, stub, pc, next_pc_out)) return 1;
    return 0;
}
#endif
