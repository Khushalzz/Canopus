/* Canopus v2.4-v2.8 Android SDL2 & SDL2_mixer native bridge implementation.
 *
 * Bridges both SysV AMD64 (Linux ELF) and Microsoft x64 (Windows PE32+) guest
 * calls to genuine native ARM64 libSDL2.so (release-2.32.2, hardware OpenGL ES
 * rendering) and libSDL2_mixer.so (release-2.8.1, live Android audio).
 */
#define _POSIX_C_SOURCE 200809L

#include "chimera_sdl2_bridge.h"

#include <SDL.h>
#if (defined(CHIMERA_HAVE_SDL2_MIXER) && CHIMERA_HAVE_SDL2_MIXER) || \
    (defined(CHIMERA_ENABLE_SDL2_MIXER) && CHIMERA_ENABLE_SDL2_MIXER) || \
    (!defined(CHIMERA_HAVE_SDL2_MIXER) && !defined(CHIMERA_ENABLE_SDL2_MIXER) && \
     defined(__has_include) && __has_include(<SDL_mixer.h>))
#define CHIMERA_HAS_SDL_MIXER 1
#include <SDL_mixer.h>
#else
#define CHIMERA_HAS_SDL_MIXER 0
#endif

#include <ctype.h>
#include <dlfcn.h>
#include <limits.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __ANDROID__
#include <android/log.h>
#define SDL_LOGI(...) __android_log_print(ANDROID_LOG_INFO,  "CanopusSDL2", __VA_ARGS__)
#define SDL_LOGW(...) __android_log_print(ANDROID_LOG_WARN,  "CanopusSDL2", __VA_ARGS__)
#define SDL_LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "CanopusSDL2", __VA_ARGS__)
#else
#define SDL_LOGI(...) do { fprintf(stderr, "[CanopusSDL2] " __VA_ARGS__); fputc('\n', stderr); } while (0)
#define SDL_LOGW(...) do { fprintf(stderr, "[CanopusSDL2 WARN] " __VA_ARGS__); fputc('\n', stderr); } while (0)
#define SDL_LOGE(...) do { fprintf(stderr, "[CanopusSDL2 ERR] " __VA_ARGS__); fputc('\n', stderr); } while (0)
#endif

/* LP64 / LLP64 layout parity checks against x86-64 SDL2 2.x ABI. */
_Static_assert(sizeof(SDL_Event) == 56, "SDL_Event must be 56 bytes");
_Static_assert(sizeof(SDL_Rect) == 16, "SDL_Rect must be 16 bytes");
_Static_assert(sizeof(SDL_Point) == 8, "SDL_Point must be 8 bytes");
_Static_assert(offsetof(SDL_Surface, format) == 8, "SDL_Surface.format offset mismatch");
_Static_assert(sizeof(SDL_AudioSpec) == 32, "SDL_AudioSpec must be 32 bytes");
_Static_assert(sizeof(SDL_RendererInfo) == 88, "SDL_RendererInfo must be 88 bytes");
_Static_assert(SDL_NUM_SCANCODES == 512, "SDL_NUM_SCANCODES expected to be 512");
_Static_assert(offsetof(SDL_RWops, size) == 0 && offsetof(SDL_RWops, close) == 32 && offsetof(SDL_RWops, type) == 40,
               "SDL_RWops layout must match x86-64 SDL2 2.x ABI");

#define CHIMERA_SDL2_MAX_SURFACES  4096U
#define CHIMERA_SDL2_MAX_RWOPS     512U
#define CHIMERA_SDL2_MAX_HOSTALLOC 4096U

#define CHIMERA_SDL_RW_STUB_BASE  0x70090000ULL
#define CHIMERA_SDL_RW_STUB_SIZE  0x70090000ULL
#define CHIMERA_SDL_RW_STUB_SEEK  0x70090010ULL
#define CHIMERA_SDL_RW_STUB_READ  0x70090020ULL
#define CHIMERA_SDL_RW_STUB_WRITE 0x70090030ULL
#define CHIMERA_SDL_RW_STUB_CLOSE 0x70090040ULL
#define CHIMERA_SDL_RW_STUB_END   0x70090050ULL
#define CHIMERA_SDL2_MAX_AUDIO     8U
#define CHIMERA_SDL2_MAX_EFFECTS   32U
#define CHIMERA_SDL2_ERR_BUF_SIZE  1024U
#define CHIMERA_SDL2_RING_CAP      (128U * 1024U)
#define CHIMERA_SDL2_FALLBACK_HEAP (64U * 1024U * 1024U)
#define CHIMERA_TAG_SDL_FALLBACK   0x5309U

typedef struct {
    int in_use;
    SDL_Surface *surf;
    SDL_PixelFormat *fmt;
    SDL_Palette *pal;
    SDL_Color *colors;
    void *pixels;
    int pixels_tracked;
    uint64_t guest_pixels_va;
} TrackedSurface;

typedef struct BridgeHeapHdr {
    size_t size;
    int in_use;
    struct BridgeHeapHdr *next;
} BridgeHeapHdr;

typedef struct {
    int in_use;
    SDL_RWops *rw;
    SDL_RWops *guest_rw;
    uint64_t guest_va;
} TrackedRwops;

typedef struct {
    int in_use;
    uint64_t ptr;
    int is_wav;
} TrackedHostAlloc;

typedef struct {
    int active;
    int paused;
    int has_callback;
    int is_win64;
    SDL_AudioDeviceID dev;
    ChimeraVm *vm;
    ChimeraSdl2Ctx *owner;
    pthread_t guest_thread;
    uint64_t guest_cb_pc;
    uint64_t guest_userdata;
    uint64_t guest_stream_va;
    uint32_t chunk_len;
    uint8_t silence;
    pthread_mutex_t mu;
    uint8_t *ring;
    uint32_t ring_cap;
    uint32_t ring_r;
    uint32_t ring_w;
    uint32_t ring_avail;
    int in_callback;
} AudioSlot;

typedef struct {
    int active;
    int channel;
    int is_win64;
    ChimeraVm *vm;
    ChimeraSdl2Ctx *owner;
    pthread_t guest_thread;
    uint64_t guest_effect_pc;
    uint64_t guest_done_pc;
    uint64_t guest_arg;
    uint64_t guest_buf_va;
    uint32_t guest_buf_cap;
} MixEffectSlot;

struct ChimeraSdl2Ctx {
    uint32_t magic;
    pthread_mutex_t mu;
    char asset_dir[PATH_MAX];
    int gl_msaa_requested;
    int presented_once;
    uint64_t present_count;
    uint64_t guest_keystate_va;
    uint64_t guest_err_va;
    uint64_t guest_str_va;
    uint64_t last_basepath_va;
    ChimeraVm *last_vm;
    ChimeraSdl2RtOps ops;
    int ops_ready;
    uint64_t (*win32_heap_alloc)(ChimeraVm *vm, size_t size);
    uint64_t (*win32_heap_realloc)(ChimeraVm *vm, uint64_t old_va, size_t new_size);
    void     (*win32_heap_free)(ChimeraVm *vm, uint64_t va);
    uint8_t *fallback_heap;
    BridgeHeapHdr *fallback_heap_head;
    TrackedSurface surfaces[CHIMERA_SDL2_MAX_SURFACES];
    TrackedRwops rwops[CHIMERA_SDL2_MAX_RWOPS];
    TrackedHostAlloc host_allocs[CHIMERA_SDL2_MAX_HOSTALLOC];
    AudioSlot audio[CHIMERA_SDL2_MAX_AUDIO];
    MixEffectSlot mix_effects[CHIMERA_SDL2_MAX_EFFECTS];
};

static pthread_mutex_t g_fallback_mu = PTHREAD_MUTEX_INITIALIZER;
static ChimeraSdl2Ctx *g_fallback_ctx = NULL;

__attribute__((weak))
extern uint64_t chimera_rt_shadow_pop(ChimeraVm *vm, uint64_t expected_sp, uint64_t pc);
__attribute__((weak))
extern int64_t chimera_guest_call_win64(ChimeraVm *vm, uint64_t fn_pc, int nargs, const uint64_t *args);
__attribute__((weak))
extern uint64_t chimera_win32_heap_alloc(ChimeraVm *vm, size_t size);
__attribute__((weak))
extern uint64_t chimera_win32_heap_realloc(ChimeraVm *vm, uint64_t old_va, size_t new_size);
__attribute__((weak))
extern void chimera_win32_heap_free(ChimeraVm *vm, uint64_t va);

static void resolve_win32_heap_ops(ChimeraSdl2Ctx *ctx, void *guest_dl_handle) {
    if (!ctx) return;
    if (!ctx->win32_heap_alloc && guest_dl_handle) {
        ctx->win32_heap_alloc = (uint64_t (*)(ChimeraVm *, size_t))dlsym(guest_dl_handle, "chimera_win32_heap_alloc");
        ctx->win32_heap_realloc = (uint64_t (*)(ChimeraVm *, uint64_t, size_t))dlsym(guest_dl_handle, "chimera_win32_heap_realloc");
        ctx->win32_heap_free = (void (*)(ChimeraVm *, uint64_t))dlsym(guest_dl_handle, "chimera_win32_heap_free");
    }
    if (!ctx->win32_heap_alloc) {
        ctx->win32_heap_alloc = chimera_win32_heap_alloc
            ? chimera_win32_heap_alloc
            : (uint64_t (*)(ChimeraVm *, size_t))dlsym(RTLD_DEFAULT, "chimera_win32_heap_alloc");
    }
    if (!ctx->win32_heap_realloc) {
        ctx->win32_heap_realloc = chimera_win32_heap_realloc
            ? chimera_win32_heap_realloc
            : (uint64_t (*)(ChimeraVm *, uint64_t, size_t))dlsym(RTLD_DEFAULT, "chimera_win32_heap_realloc");
    }
    if (!ctx->win32_heap_free) {
        ctx->win32_heap_free = chimera_win32_heap_free
            ? chimera_win32_heap_free
            : (void (*)(ChimeraVm *, uint64_t))dlsym(RTLD_DEFAULT, "chimera_win32_heap_free");
    }
}

static void init_default_ops(ChimeraSdl2Ctx *ctx) {
#ifndef CHIMERA_SDL2_DYNAMIC_RT
    ctx->ops.pop64 = chimera_rt_pop64;
    ctx->ops.load = chimera_rt_load;
    ctx->ops.shadow_pop = chimera_rt_shadow_pop;
    ctx->ops.register_host_region = chimera_rt_register_host_region;
    ctx->ops.unregister_host_region = chimera_rt_unregister_host_region;
    ctx->ops.host_ptr = chimera_rt_host_ptr;
    ctx->ops.alloc_arena = chimera_rt_alloc_arena;
    ctx->ops.copy_cstr = chimera_rt_copy_cstr;
    ctx->ops.guest_call_sysv = chimera_guest_call_sysv;
    ctx->ops.guest_call_win64 = chimera_guest_call_win64;
    ctx->ops_ready = 1;
    resolve_win32_heap_ops(ctx, NULL);
#else
    resolve_win32_heap_ops(ctx, NULL);
#endif
}

static void normalize_dir_slash(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) return;
    dst[0] = '\0';
    if (!src || src[0] == '\0') return;
    size_t n = strlen(src);
    if (n >= dst_sz - 2) n = dst_sz - 2;
    memcpy(dst, src, n);
    if (n > 0 && dst[n - 1] != '/') dst[n++] = '/';
    dst[n] = '\0';
}

ChimeraSdl2Ctx *chimera_sdl2_ctx_create(const char *asset_dir) {
    ChimeraSdl2Ctx *ctx = (ChimeraSdl2Ctx *)calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;
    ctx->magic = CHIMERA_SDL2_CTX_MAGIC;
    pthread_mutex_init(&ctx->mu, NULL);
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_AUDIO; ++i) pthread_mutex_init(&ctx->audio[i].mu, NULL);
    init_default_ops(ctx);
    if (asset_dir && asset_dir[0] != '\0') {
        normalize_dir_slash(ctx->asset_dir, sizeof(ctx->asset_dir), asset_dir);
    } else {
        const char *env_dir = getenv("CANOPUS_ASSET_DIR");
        if (env_dir && env_dir[0] != '\0') normalize_dir_slash(ctx->asset_dir, sizeof(ctx->asset_dir), env_dir);
    }
    return ctx;
}

void chimera_sdl2_set_asset_dir(ChimeraSdl2Ctx *ctx, const char *asset_dir) {
    if (!ctx || ctx->magic != CHIMERA_SDL2_CTX_MAGIC) return;
    pthread_mutex_lock(&ctx->mu);
    normalize_dir_slash(ctx->asset_dir, sizeof(ctx->asset_dir), asset_dir);
    pthread_mutex_unlock(&ctx->mu);
}

void chimera_sdl2_bind_ops(ChimeraSdl2Ctx *ctx, const ChimeraSdl2RtOps *ops) {
    if (!ctx || !ops) return;
    ctx->ops = *ops;
    ctx->ops_ready = (ops->pop64 && ops->register_host_region && ops->unregister_host_region &&
                      ops->host_ptr && ops->alloc_arena && ops->copy_cstr && ops->guest_call_sysv);
}

int chimera_sdl2_bind_guest(ChimeraSdl2Ctx *ctx, void *guest_dl_handle) {
    if (!ctx || !guest_dl_handle) return -1;
#ifdef CHIMERA_SDL2_DYNAMIC_RT
    ChimeraSdl2RtOps ops;
    memset(&ops, 0, sizeof(ops));
    ops.pop64 = (uint64_t (*)(ChimeraVm *, uint64_t, uint64_t))dlsym(guest_dl_handle, "chimera_rt_pop64");
    ops.load = (uint64_t (*)(ChimeraVm *, uint64_t, uint64_t, uint64_t))dlsym(guest_dl_handle, "chimera_rt_load");
    ops.shadow_pop = (uint64_t (*)(ChimeraVm *, uint64_t, uint64_t))dlsym(guest_dl_handle, "chimera_rt_shadow_pop");
    ops.register_host_region = (int (*)(ChimeraVm *, uint64_t, uint64_t, uint8_t, uint16_t))dlsym(guest_dl_handle, "chimera_rt_register_host_region");
    ops.unregister_host_region = (void (*)(ChimeraVm *, uint64_t))dlsym(guest_dl_handle, "chimera_rt_unregister_host_region");
    ops.host_ptr = (uint8_t *(*)(ChimeraVm *, uint64_t, uint64_t, int, uint64_t))dlsym(guest_dl_handle, "chimera_rt_host_ptr");
    ops.alloc_arena = (uint64_t (*)(ChimeraVm *, uint64_t, uint64_t))dlsym(guest_dl_handle, "chimera_rt_alloc_arena");
    ops.copy_cstr = (char *(*)(ChimeraVm *, uint64_t, char *, size_t, uint64_t))dlsym(guest_dl_handle, "chimera_rt_copy_cstr");
    ops.guest_call_sysv = (int64_t (*)(ChimeraVm *, uint64_t, int, const uint64_t *))dlsym(guest_dl_handle, "chimera_guest_call_sysv");
    ops.guest_call_win64 = (int64_t (*)(ChimeraVm *, uint64_t, int, const uint64_t *))dlsym(guest_dl_handle, "chimera_guest_call_win64");
    chimera_sdl2_bind_ops(ctx, &ops);
    resolve_win32_heap_ops(ctx, guest_dl_handle);
    if (!ctx->ops_ready) {
        SDL_LOGE("chimera_sdl2_bind_guest: missing one or more chimera_rt_* exports in guest .so");
        return -1;
    }
    return 0;
#else
    (void)guest_dl_handle;
    init_default_ops(ctx);
    return ctx->ops_ready ? 0 : -1;
#endif
}

static void close_audio_slot_locked(AudioSlot *slot) {
    if (!slot->active) return;
    SDL_AudioDeviceID dev = slot->dev;
    slot->active = 0;
    slot->dev = 0;
    if (dev != 0) SDL_CloseAudioDevice(dev);
    pthread_mutex_lock(&slot->mu);
    free(slot->ring);
    slot->ring = NULL;
    slot->ring_cap = slot->ring_r = slot->ring_w = slot->ring_avail = 0;
    slot->has_callback = 0;
    slot->guest_cb_pc = 0;
    pthread_mutex_unlock(&slot->mu);
}

void chimera_sdl2_ctx_destroy(ChimeraSdl2Ctx *ctx) {
    if (!ctx || ctx->magic != CHIMERA_SDL2_CTX_MAGIC) return;
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_AUDIO; ++i) {
        close_audio_slot_locked(&ctx->audio[i]);
        pthread_mutex_destroy(&ctx->audio[i].mu);
    }
    free(ctx->fallback_heap);
    ctx->fallback_heap = NULL;
    ctx->fallback_heap_head = NULL;
    pthread_mutex_destroy(&ctx->mu);
    ctx->magic = 0;
    free(ctx);
}

static ChimeraSdl2Ctx *get_ctx(ChimeraVm *vm) {
    if (vm->bridge_ctx) {
        ChimeraSdl2Ctx *cand = (ChimeraSdl2Ctx *)vm->bridge_ctx;
        if (cand->magic == CHIMERA_SDL2_CTX_MAGIC) return cand;
    }
    pthread_mutex_lock(&g_fallback_mu);
    if (!g_fallback_ctx) {
        const char *dir = getenv("CANOPUS_ASSET_DIR");
#ifdef __ANDROID__
        if (!dir || dir[0] == '\0') dir = SDL_AndroidGetInternalStoragePath();
#endif
        g_fallback_ctx = chimera_sdl2_ctx_create(dir);
    }
    ChimeraSdl2Ctx *res = g_fallback_ctx;
    pthread_mutex_unlock(&g_fallback_mu);
    return res;
}

/* ---------- Reusable ABI-aware adapters (SysV AMD64 & Microsoft x64) ---------- */

static inline uint64_t abi_arg_u64(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, int is_win64, int idx, uint64_t rsp, uint64_t pc) {
    if (is_win64) {
        static const int WMAP[4] = { CHIMERA_REG_RCX, CHIMERA_REG_RDX, CHIMERA_REG_R8, CHIMERA_REG_R9 };
        if (idx >= 0 && idx < 4) return vm->regs[WMAP[idx]][0];
        if (idx >= 4 && ctx->ops.load) {
            return ctx->ops.load(vm, rsp + 0x28ULL + (uint64_t)(idx - 4) * 8ULL, 8, pc);
        }
        return 0;
    } else {
        static const int SMAP[6] = {
            CHIMERA_REG_RDI, CHIMERA_REG_RSI, CHIMERA_REG_RDX,
            CHIMERA_REG_RCX, CHIMERA_REG_R8,  CHIMERA_REG_R9
        };
        if (idx >= 0 && idx < 6) return vm->regs[SMAP[idx]][0];
        if (idx >= 6 && ctx->ops.load) {
            return ctx->ops.load(vm, rsp + 8ULL + (uint64_t)(idx - 6) * 8ULL, 8, pc);
        }
        return 0;
    }
}

static inline double abi_arg_f64(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, int is_win64, int fp_idx, int win_slot, uint64_t rsp, uint64_t pc) {
    double d = 0.0;
    if (is_win64) {
        if (win_slot >= 0 && win_slot < 4) {
            memcpy(&d, vm->vregs[win_slot], sizeof(double));
            return d;
        }
        if (win_slot >= 4 && ctx->ops.load) {
            uint64_t bits = ctx->ops.load(vm, rsp + 0x28ULL + (uint64_t)(win_slot - 4) * 8ULL, 8, pc);
            memcpy(&d, &bits, sizeof(double));
            return d;
        }
        return 0.0;
    }
    if (fp_idx >= 0 && fp_idx < 8) memcpy(&d, vm->vregs[fp_idx], sizeof(double));
    return d;
}

static inline float abi_arg_f32(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, int is_win64, int fp_idx, int win_slot, uint64_t rsp, uint64_t pc) {
    float f = 0.0f;
    if (is_win64) {
        if (win_slot >= 0 && win_slot < 4) {
            memcpy(&f, vm->vregs[win_slot], sizeof(float));
            return f;
        }
        if (win_slot >= 4 && ctx->ops.load) {
            uint32_t bits = (uint32_t)ctx->ops.load(vm, rsp + 0x28ULL + (uint64_t)(win_slot - 4) * 8ULL, 4, pc);
            memcpy(&f, &bits, sizeof(float));
            return f;
        }
        return 0.0f;
    }
    if (fp_idx >= 0 && fp_idx < 8) memcpy(&f, vm->vregs[fp_idx], sizeof(float));
    return f;
}

static inline void abi_ret_u64(ChimeraVm *vm, uint64_t val) {
    vm->regs[CHIMERA_REG_RAX][0] = val;
    vm->regs[CHIMERA_REG_RAX][1] = ~0ULL;
}
static inline void abi_ret_i32(ChimeraVm *vm, int32_t val) { abi_ret_u64(vm, (uint64_t)(int64_t)val); }
static inline void abi_ret_u32(ChimeraVm *vm, uint32_t val) { abi_ret_u64(vm, (uint64_t)val); }
static inline void abi_ret_ptr(ChimeraVm *vm, const void *ptr) { abi_ret_u64(vm, (uint64_t)(uintptr_t)ptr); }

static inline int64_t abi_call_guest(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, int is_win64, uint64_t fn_pc, int nargs, const uint64_t *args) {
    if (is_win64 && ctx->ops.guest_call_win64) {
        return ctx->ops.guest_call_win64(vm, fn_pc, nargs, args);
    }
    if (ctx->ops.guest_call_sysv) {
        return ctx->ops.guest_call_sysv(vm, fn_pc, nargs, args);
    }
    return 0;
}

static inline int is_in_arena(uint64_t va) {
    return va >= CHIMERA_ARENA_BASE && va < (CHIMERA_ARENA_BASE + CHIMERA_ARENA_SIZE);
}

static char *copy_cstr_opt(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, uint64_t va, char *buf, size_t max_len, uint64_t pc) {
    return (va == 0) ? NULL : ctx->ops.copy_cstr(vm, va, buf, max_len, pc);
}

static uint64_t ensure_arena_buf(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, uint64_t *slot_va, uint64_t size) {
    if (*slot_va == 0) *slot_va = ctx->ops.alloc_arena(vm, size, 16);
    return *slot_va;
}

static uint64_t copy_const_cstr_to_guest(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, const char *s, uint64_t pc) {
    if (!s) return 0;
    uint64_t va = ensure_arena_buf(ctx, vm, &ctx->guest_str_va, 512);
    if (!va) return 0;
    uint8_t *dst = ctx->ops.host_ptr(vm, va, 512, 1, pc);
    if (!dst) return 0;
    size_t n = strlen(s);
    if (n >= 512) n = 511;
    memcpy(dst, s, n);
    dst[n] = '\0';
    return va;
}

static void normalize_win_path(const char *in, char *out, size_t out_sz) {
    if (!in || !out || out_sz == 0) return;
    const char *p = in;
    if (isalpha((unsigned char)p[0]) && p[1] == ':') p += 2;
    size_t seg_starts[64];
    int depth = 0;
    size_t out_len = 0;
    out[0] = '\0';
    while (*p) {
        while (*p == '\\' || *p == '/') p++;
        if (*p == '\0') break;
        const char *start = p;
        while (*p && *p != '\\' && *p != '/') p++;
        size_t slen = (size_t)(p - start);
        if (slen == 1 && start[0] == '.') continue;
        if (slen == 2 && start[0] == '.' && start[1] == '.') {
            if (depth > 0) {
                depth--;
                out_len = seg_starts[depth];
                out[out_len] = '\0';
            }
            continue;
        }
        if (depth >= 64 || out_len + 1 + slen + 1 >= out_sz) break;
        seg_starts[depth++] = out_len;
        if (out_len > 0) out[out_len++] = '/';
        memcpy(out + out_len, start, slen);
        out_len += slen;
        out[out_len] = '\0';
    }
}

static uint64_t bridge_fallback_alloc_locked(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, size_t size) {
    if (size == 0) size = 16;
    size_t req = (size + 15U) & ~(size_t)15U;
    if (!ctx->fallback_heap) {
        ctx->fallback_heap = (uint8_t *)calloc(1, CHIMERA_SDL2_FALLBACK_HEAP);
        if (!ctx->fallback_heap) {
            SDL_LOGE("SDL_malloc fallback slab calloc(%u) failed", CHIMERA_SDL2_FALLBACK_HEAP);
            return 0;
        }
        if (ctx->ops.register_host_region(vm, (uint64_t)(uintptr_t)ctx->fallback_heap,
                                          CHIMERA_SDL2_FALLBACK_HEAP,
                                          CHIMERA_PF_R | CHIMERA_PF_W, CHIMERA_TAG_SDL_FALLBACK) != 0) {
            SDL_LOGE("SDL_malloc fallback slab register_host_region failed (CHIMERA_HOST_REGIONS_MAX exceeded)");
            free(ctx->fallback_heap);
            ctx->fallback_heap = NULL;
            return 0;
        }
        ctx->fallback_heap_head = (BridgeHeapHdr *)ctx->fallback_heap;
        ctx->fallback_heap_head->size = CHIMERA_SDL2_FALLBACK_HEAP - sizeof(BridgeHeapHdr);
        ctx->fallback_heap_head->in_use = 0;
        ctx->fallback_heap_head->next = NULL;
    }
    BridgeHeapHdr *cur = ctx->fallback_heap_head;
    while (cur) {
        if (!cur->in_use && cur->size >= req) {
            size_t rem = cur->size - req;
            if (rem > sizeof(BridgeHeapHdr) + 32U) {
                BridgeHeapHdr *nxt = (BridgeHeapHdr *)((uint8_t *)(cur + 1) + req);
                nxt->size = rem - sizeof(BridgeHeapHdr);
                nxt->in_use = 0;
                nxt->next = cur->next;
                cur->next = nxt;
                cur->size = req;
            }
            cur->in_use = 1;
            return (uint64_t)(uintptr_t)(cur + 1);
        }
        cur = cur->next;
    }
    SDL_LOGE("SDL_malloc fallback slab exhausted (req=%zu)", req);
    return 0;
}

static void bridge_fallback_free_locked(ChimeraSdl2Ctx *ctx, uint64_t va) {
    if (!va || !ctx->fallback_heap) return;
    uint64_t base = (uint64_t)(uintptr_t)ctx->fallback_heap;
    if (va < base + sizeof(BridgeHeapHdr) || va >= base + CHIMERA_SDL2_FALLBACK_HEAP) return;
    BridgeHeapHdr *h = ((BridgeHeapHdr *)(uintptr_t)va) - 1;
    h->in_use = 0;
    BridgeHeapHdr *cur = ctx->fallback_heap_head;
    while (cur && cur->next) {
        uint8_t *end = (uint8_t *)(cur + 1) + cur->size;
        if (!cur->in_use && !cur->next->in_use && end == (uint8_t *)cur->next) {
            cur->size += sizeof(BridgeHeapHdr) + cur->next->size;
            cur->next = cur->next->next;
            continue;
        }
        cur = cur->next;
    }
}

static uint64_t bridge_guest_alloc(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, size_t sz) {
    if (sz == 0) sz = 1;
    resolve_win32_heap_ops(ctx, NULL);
    if (ctx->win32_heap_alloc) {
        uint64_t va = ctx->win32_heap_alloc(vm, sz);
        if (!va) SDL_LOGE("chimera_win32_heap_alloc(%zu) failed", sz);
        return va;
    }
    pthread_mutex_lock(&ctx->mu);
    uint64_t va = bridge_fallback_alloc_locked(ctx, vm, sz);
    pthread_mutex_unlock(&ctx->mu);
    return va;
}

static uint64_t bridge_guest_realloc(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, uint64_t old_va, size_t sz, uint64_t pc) {
    if (sz == 0) sz = 1;
    if (old_va && is_in_arena(old_va)) {
        uint64_t nva = bridge_guest_alloc(ctx, vm, sz);
        if (nva) {
            uint64_t avail = (CHIMERA_ARENA_BASE + CHIMERA_ARENA_SIZE) - old_va;
            size_t copy_n = sz < avail ? sz : (size_t)avail;
            const uint8_t *src = ctx->ops.host_ptr(vm, old_va, copy_n, 0, pc);
            uint8_t *dst = ctx->ops.host_ptr(vm, nva, copy_n, 1, pc);
            if (src && dst) memcpy(dst, src, copy_n);
        }
        return nva;
    }
    resolve_win32_heap_ops(ctx, NULL);
    if (ctx->win32_heap_realloc) {
        uint64_t va = ctx->win32_heap_realloc(vm, old_va, sz);
        if (!va) SDL_LOGE("chimera_win32_heap_realloc(0x%llx, %zu) failed", (unsigned long long)old_va, sz);
        return va;
    }
    pthread_mutex_lock(&ctx->mu);
    uint64_t base = (uint64_t)(uintptr_t)ctx->fallback_heap;
    size_t old_sz = 0;
    if (ctx->fallback_heap && old_va >= base + sizeof(BridgeHeapHdr) &&
        old_va < base + CHIMERA_SDL2_FALLBACK_HEAP) {
        BridgeHeapHdr *h = ((BridgeHeapHdr *)(uintptr_t)old_va) - 1;
        old_sz = h->size;
        if (sz <= old_sz) {
            pthread_mutex_unlock(&ctx->mu);
            return old_va;
        }
    }
    uint64_t nva = bridge_fallback_alloc_locked(ctx, vm, sz);
    if (nva && old_sz > 0) {
        size_t copy_n = old_sz < sz ? old_sz : sz;
        memcpy((void *)(uintptr_t)nva, (const void *)(uintptr_t)old_va, copy_n);
    }
    if (nva && old_va) bridge_fallback_free_locked(ctx, old_va);
    pthread_mutex_unlock(&ctx->mu);
    return nva;
}

static void bridge_guest_free(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, uint64_t va) {
    if (!va || is_in_arena(va)) return;
    resolve_win32_heap_ops(ctx, NULL);
    if (ctx->win32_heap_free) {
        ctx->win32_heap_free(vm, va);
        return;
    }
    pthread_mutex_lock(&ctx->mu);
    bridge_fallback_free_locked(ctx, va);
    pthread_mutex_unlock(&ctx->mu);
}

static void sync_keystate(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, int *out_numkeys, uint64_t pc) {
    int n = 0;
    const Uint8 *ks = SDL_GetKeyboardState(&n);
    if (out_numkeys) *out_numkeys = n;
    uint64_t va = ensure_arena_buf(ctx, vm, &ctx->guest_keystate_va, SDL_NUM_SCANCODES);
    if (!va || !ks) return;
    uint8_t *dst = ctx->ops.host_ptr(vm, va, SDL_NUM_SCANCODES, 1, pc);
    if (!dst) return;
    int copy_n = n < 0 ? 0 : (n > SDL_NUM_SCANCODES ? SDL_NUM_SCANCODES : n);
    memcpy(dst, ks, (size_t)copy_n);
    if (copy_n < SDL_NUM_SCANCODES) memset(dst + copy_n, 0, (size_t)(SDL_NUM_SCANCODES - copy_n));
}

static uint64_t track_rwops(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, SDL_RWops *rw, uint64_t pc) {
    if (!rw) return 0;
    uint64_t gva = bridge_guest_alloc(ctx, vm, sizeof(SDL_RWops));
    SDL_RWops *grw = gva ? (SDL_RWops *)ctx->ops.host_ptr(vm, gva, sizeof(SDL_RWops), 1, pc) : NULL;
    if (grw) {
        memset(grw, 0, sizeof(*grw));
        grw->size  = (Sint64 (SDLCALL *)(SDL_RWops *))(uintptr_t)CHIMERA_SDL_RW_STUB_SIZE;
        grw->seek  = (Sint64 (SDLCALL *)(SDL_RWops *, Sint64, int))(uintptr_t)CHIMERA_SDL_RW_STUB_SEEK;
        grw->read  = (size_t (SDLCALL *)(SDL_RWops *, void *, size_t, size_t))(uintptr_t)CHIMERA_SDL_RW_STUB_READ;
        grw->write = (size_t (SDLCALL *)(SDL_RWops *, const void *, size_t, size_t))(uintptr_t)CHIMERA_SDL_RW_STUB_WRITE;
        grw->close = (int    (SDLCALL *)(SDL_RWops *))(uintptr_t)CHIMERA_SDL_RW_STUB_CLOSE;
        grw->type  = rw->type;
        grw->hidden.unknown.data1 = (void *)rw;
    } else {
        gva = (uint64_t)(uintptr_t)rw;
        if (ctx->ops.register_host_region(vm, gva, sizeof(SDL_RWops),
                                          CHIMERA_PF_R | CHIMERA_PF_W, CHIMERA_TAG_SDL_RWOPS) != 0) {
            SDL_LOGE("track_rwops: register_host_region(%p) failed (CHIMERA_HOST_REGIONS_MAX exceeded)", (void *)rw);
        }
    }
    int stored = 0;
    pthread_mutex_lock(&ctx->mu);
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_RWOPS; ++i) {
        if (!ctx->rwops[i].in_use) {
            ctx->rwops[i].in_use = 1;
            ctx->rwops[i].rw = rw;
            ctx->rwops[i].guest_rw = grw;
            ctx->rwops[i].guest_va = gva;
            stored = 1;
            break;
        }
    }
    pthread_mutex_unlock(&ctx->mu);
    if (!stored) SDL_LOGE("track_rwops: CHIMERA_SDL2_MAX_RWOPS (%u) exhausted", CHIMERA_SDL2_MAX_RWOPS);
    return gva;
}

static SDL_RWops *unwrap_rwops(ChimeraSdl2Ctx *ctx, uint64_t va) {
    if (!ctx || !va) return NULL;
    SDL_RWops *res = NULL;
    pthread_mutex_lock(&ctx->mu);
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_RWOPS; ++i) {
        if (ctx->rwops[i].in_use &&
            (ctx->rwops[i].guest_va == va || (uint64_t)(uintptr_t)ctx->rwops[i].rw == va)) {
            res = ctx->rwops[i].rw;
            break;
        }
    }
    pthread_mutex_unlock(&ctx->mu);
    if (res) return res;
    SDL_LOGW("unwrap_rwops: untracked RWops 0x%llx", (unsigned long long)va);
    return (SDL_RWops *)(uintptr_t)va;
}

static void untrack_rwops(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, uint64_t va) {
    if (!ctx || !va) return;
    uint64_t free_va = 0;
    uint64_t unreg_va = 0;
    pthread_mutex_lock(&ctx->mu);
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_RWOPS; ++i) {
        if (ctx->rwops[i].in_use &&
            (ctx->rwops[i].guest_va == va || (uint64_t)(uintptr_t)ctx->rwops[i].rw == va)) {
            if (ctx->rwops[i].guest_rw) {
                free_va = ctx->rwops[i].guest_va;
            } else {
                unreg_va = (uint64_t)(uintptr_t)ctx->rwops[i].rw;
            }
            ctx->rwops[i].in_use = 0;
            ctx->rwops[i].rw = NULL;
            ctx->rwops[i].guest_rw = NULL;
            ctx->rwops[i].guest_va = 0;
            break;
        }
    }
    pthread_mutex_unlock(&ctx->mu);
    if (free_va) bridge_guest_free(ctx, vm, free_va);
    if (unreg_va) ctx->ops.unregister_host_region(vm, unreg_va);
}

static void track_surface_opts(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, SDL_Surface *surf, int pixels_already_mapped) {
    if (!surf) return;
    SDL_PixelFormat *fmt = surf->format;
    SDL_Palette *pal = fmt ? fmt->palette : NULL;
    SDL_Color *colors = (pal && pal->ncolors > 0) ? pal->colors : NULL;
    void *pixels = (!pixels_already_mapped && surf->pixels && surf->h > 0 && surf->pitch > 0) ? surf->pixels : NULL;

    int fmt_seen = 0, pal_seen = 0, col_seen = 0, pix_seen = 0, stored = 0;
    pthread_mutex_lock(&ctx->mu);
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_SURFACES; ++i) {
        if (!ctx->surfaces[i].in_use) continue;
        if (fmt && ctx->surfaces[i].fmt == fmt) fmt_seen = 1;
        if (pal && ctx->surfaces[i].pal == pal) pal_seen = 1;
        if (colors && ctx->surfaces[i].colors == colors) col_seen = 1;
        if (pixels && ctx->surfaces[i].pixels_tracked && ctx->surfaces[i].pixels == pixels) pix_seen = 1;
    }
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_SURFACES; ++i) {
        if (!ctx->surfaces[i].in_use) {
            ctx->surfaces[i].in_use = 1;
            ctx->surfaces[i].surf = surf;
            ctx->surfaces[i].fmt = fmt;
            ctx->surfaces[i].pal = pal;
            ctx->surfaces[i].colors = colors;
            ctx->surfaces[i].pixels = pixels;
            ctx->surfaces[i].pixels_tracked = (pixels != NULL);
            stored = 1;
            break;
        }
    }
    pthread_mutex_unlock(&ctx->mu);
    if (!stored) SDL_LOGE("track_surface: CHIMERA_SDL2_MAX_SURFACES (%u) exhausted", CHIMERA_SDL2_MAX_SURFACES);

    if (ctx->ops.register_host_region(vm, (uint64_t)(uintptr_t)surf, sizeof(SDL_Surface),
                                      CHIMERA_PF_R | CHIMERA_PF_W, CHIMERA_TAG_SDL_SURFACE) != 0) {
        SDL_LOGE("track_surface: register_host_region(surf=%p) failed", (void *)surf);
    }
    if (fmt && !fmt_seen) {
        if (ctx->ops.register_host_region(vm, (uint64_t)(uintptr_t)fmt, sizeof(SDL_PixelFormat),
                                          CHIMERA_PF_R, CHIMERA_TAG_SDL_FORMAT) != 0) {
            SDL_LOGE("track_surface: register_host_region(fmt=%p) failed", (void *)fmt);
        }
    }
    if (pal && !pal_seen) {
        if (ctx->ops.register_host_region(vm, (uint64_t)(uintptr_t)pal, sizeof(SDL_Palette),
                                          CHIMERA_PF_R, CHIMERA_TAG_SDL_PALETTE) != 0) {
            SDL_LOGE("track_surface: register_host_region(pal=%p) failed", (void *)pal);
        }
    }
    if (colors && !col_seen) {
        if (ctx->ops.register_host_region(vm, (uint64_t)(uintptr_t)colors,
                                          (uint64_t)pal->ncolors * sizeof(SDL_Color),
                                          CHIMERA_PF_R, CHIMERA_TAG_SDL_COLORS) != 0) {
            SDL_LOGE("track_surface: register_host_region(colors=%p) failed", (void *)colors);
        }
    }
    if (pixels && !pix_seen) {
        if (ctx->ops.register_host_region(vm, (uint64_t)(uintptr_t)pixels,
                                          (uint64_t)surf->h * (uint64_t)surf->pitch,
                                          CHIMERA_PF_R | CHIMERA_PF_W, CHIMERA_TAG_SDL_PIXELS) != 0) {
            SDL_LOGE("track_surface: register_host_region(pixels=%p) failed", pixels);
        }
    }
}

static void track_surface(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, SDL_Surface *surf) {
    track_surface_opts(ctx, vm, surf, 0);
}

static void untrack_surface_ext(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, SDL_Surface *surf, uint64_t *guest_pixels_va_out) {
    if (guest_pixels_va_out) *guest_pixels_va_out = 0;
    if (!surf) return;
    SDL_PixelFormat *fmt = NULL;
    SDL_Palette *pal = NULL;
    SDL_Color *colors = NULL;
    void *pixels = NULL;
    int pixels_tracked = 0;
    int fmt_shared = 0, pal_shared = 0, col_shared = 0, pix_shared = 0;
    pthread_mutex_lock(&ctx->mu);
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_SURFACES; ++i) {
        if (ctx->surfaces[i].in_use && ctx->surfaces[i].surf == surf) {
            fmt = ctx->surfaces[i].fmt;
            pal = ctx->surfaces[i].pal;
            colors = ctx->surfaces[i].colors;
            pixels = ctx->surfaces[i].pixels;
            pixels_tracked = ctx->surfaces[i].pixels_tracked;
            if (guest_pixels_va_out) *guest_pixels_va_out = ctx->surfaces[i].guest_pixels_va;
            memset(&ctx->surfaces[i], 0, sizeof(ctx->surfaces[i]));
            break;
        }
    }
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_SURFACES; ++i) {
        if (!ctx->surfaces[i].in_use) continue;
        if (fmt && ctx->surfaces[i].fmt == fmt) fmt_shared = 1;
        if (pal && ctx->surfaces[i].pal == pal) pal_shared = 1;
        if (colors && ctx->surfaces[i].colors == colors) col_shared = 1;
        if (pixels_tracked && pixels && ctx->surfaces[i].pixels_tracked && ctx->surfaces[i].pixels == pixels) pix_shared = 1;
    }
    pthread_mutex_unlock(&ctx->mu);
    ctx->ops.unregister_host_region(vm, (uint64_t)(uintptr_t)surf);
    if (pixels_tracked && pixels && !pix_shared) ctx->ops.unregister_host_region(vm, (uint64_t)(uintptr_t)pixels);
    if (fmt && !fmt_shared) ctx->ops.unregister_host_region(vm, (uint64_t)(uintptr_t)fmt);
    if (pal && !pal_shared) ctx->ops.unregister_host_region(vm, (uint64_t)(uintptr_t)pal);
    if (colors && !col_shared) ctx->ops.unregister_host_region(vm, (uint64_t)(uintptr_t)colors);
}

static void set_surface_guest_pixels(ChimeraSdl2Ctx *ctx, SDL_Surface *surf, uint64_t gva) {
    if (!surf || !gva) return;
    pthread_mutex_lock(&ctx->mu);
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_SURFACES; ++i) {
        if (ctx->surfaces[i].in_use && ctx->surfaces[i].surf == surf) {
            ctx->surfaces[i].guest_pixels_va = gva;
            break;
        }
    }
    pthread_mutex_unlock(&ctx->mu);
}

static void track_host_alloc(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, uint64_t ptr, uint64_t len, uint8_t flags, uint16_t tag, int is_wav) {
    if (!ptr || !len) return;
    if (ctx->ops.register_host_region(vm, ptr, len, flags, tag) != 0) {
        SDL_LOGE("track_host_alloc: register_host_region(0x%llx, %llu) failed",
                 (unsigned long long)ptr, (unsigned long long)len);
    }
    int stored = 0;
    pthread_mutex_lock(&ctx->mu);
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_HOSTALLOC; ++i) {
        if (!ctx->host_allocs[i].in_use) {
            ctx->host_allocs[i].in_use = 1;
            ctx->host_allocs[i].ptr = ptr;
            ctx->host_allocs[i].is_wav = is_wav;
            stored = 1;
            break;
        }
    }
    pthread_mutex_unlock(&ctx->mu);
    if (!stored) SDL_LOGE("track_host_alloc: CHIMERA_SDL2_MAX_HOSTALLOC (%u) exhausted", CHIMERA_SDL2_MAX_HOSTALLOC);
}

static int untrack_host_alloc(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, uint64_t ptr, int expect_wav) {
    int found = 0;
    pthread_mutex_lock(&ctx->mu);
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_HOSTALLOC; ++i) {
        if (ctx->host_allocs[i].in_use && ctx->host_allocs[i].ptr == ptr) {
            if (expect_wav < 0 || ctx->host_allocs[i].is_wav == expect_wav) {
                found = 1;
                memset(&ctx->host_allocs[i], 0, sizeof(ctx->host_allocs[i]));
            }
            break;
        }
    }
    pthread_mutex_unlock(&ctx->mu);
    if (found) ctx->ops.unregister_host_region(vm, ptr);
    return found;
}

/* ---------- Audio callback trampoline & ring buffer ---------- */

static void SDLCALL chimera_sdl2_audio_trampoline(void *userdata, Uint8 *stream, int len) {
    AudioSlot *slot = (AudioSlot *)userdata;
    if (!slot || !stream || len <= 0) return;

    if (slot->active && slot->owner && slot->owner->ops_ready &&
        pthread_equal(pthread_self(), slot->guest_thread) &&
        !slot->in_callback && slot->guest_stream_va != 0 &&
        (uint32_t)len <= slot->chunk_len) {
        slot->in_callback = 1;
        uint64_t args[3] = { slot->guest_userdata, slot->guest_stream_va, (uint64_t)(uint32_t)len };
        uint8_t *gbuf = slot->owner->ops.host_ptr(slot->vm, slot->guest_stream_va, (uint64_t)len, 1, slot->guest_cb_pc);
        if (gbuf) memset(gbuf, slot->silence, (size_t)len);
        (void)abi_call_guest(slot->owner, slot->vm, slot->is_win64, slot->guest_cb_pc, 3, args);
        if (gbuf) memcpy(stream, gbuf, (size_t)len);
        slot->in_callback = 0;
        return;
    }

    pthread_mutex_lock(&slot->mu);
    uint32_t want = (uint32_t)len;
    uint32_t take = (slot->ring && slot->ring_avail < want) ? slot->ring_avail : (slot->ring ? want : 0);
    if (take > 0) {
        uint32_t first = slot->ring_cap - slot->ring_r;
        if (first > take) first = take;
        memcpy(stream, slot->ring + slot->ring_r, first);
        if (take > first) memcpy(stream + first, slot->ring, take - first);
        slot->ring_r = (slot->ring_r + take) % slot->ring_cap;
        slot->ring_avail -= take;
    }
    pthread_mutex_unlock(&slot->mu);
    if (take < want) memset(stream + take, slot->silence, (size_t)(want - take));
}

void chimera_sdl2_pump_audio(ChimeraVm *vm) {
    if (!vm) return;
    ChimeraSdl2Ctx *ctx = get_ctx(vm);
    if (!ctx || !ctx->ops_ready) return;

    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_AUDIO; ++i) {
        AudioSlot *slot = &ctx->audio[i];
        if (!slot->active || slot->paused || !slot->has_callback || slot->in_callback) continue;
        if (slot->vm != vm || slot->guest_stream_va == 0 || slot->chunk_len == 0) continue;

        for (int iter = 0; iter < 4; ++iter) {
            pthread_mutex_lock(&slot->mu);
            uint32_t free_space = (slot->ring && slot->ring_cap > slot->ring_avail)
                ? (slot->ring_cap - slot->ring_avail) : 0;
            uint32_t target_cap = (slot->ring_cap * 3U) / 4U;
            int need = (slot->ring && slot->ring_avail < target_cap && free_space >= slot->chunk_len);
            pthread_mutex_unlock(&slot->mu);
            if (!need) break;

            uint8_t *gbuf = ctx->ops.host_ptr(vm, slot->guest_stream_va, slot->chunk_len, 1, slot->guest_cb_pc);
            if (!gbuf) break;
            memset(gbuf, slot->silence, slot->chunk_len);

            slot->in_callback = 1;
            uint64_t args[3] = { slot->guest_userdata, slot->guest_stream_va, (uint64_t)slot->chunk_len };
            (void)abi_call_guest(ctx, vm, slot->is_win64, slot->guest_cb_pc, 3, args);
            slot->in_callback = 0;

            pthread_mutex_lock(&slot->mu);
            if (slot->ring && (slot->ring_cap - slot->ring_avail) >= slot->chunk_len) {
                uint32_t first = slot->ring_cap - slot->ring_w;
                if (first > slot->chunk_len) first = slot->chunk_len;
                memcpy(slot->ring + slot->ring_w, gbuf, first);
                if (slot->chunk_len > first) memcpy(slot->ring, gbuf + first, slot->chunk_len - first);
                slot->ring_w = (slot->ring_w + slot->chunk_len) % slot->ring_cap;
                slot->ring_avail += slot->chunk_len;
            }
            pthread_mutex_unlock(&slot->mu);
        }
    }
}

static AudioSlot *find_audio_slot(ChimeraSdl2Ctx *ctx, SDL_AudioDeviceID dev) {
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_AUDIO; ++i) {
        if (ctx->audio[i].active && ctx->audio[i].dev == dev) return &ctx->audio[i];
    }
    return NULL;
}

#if CHIMERA_HAS_SDL_MIXER
/* Thread-safe SDL2_mixer effect trampoline: only invokes guest callback on
 * the guest thread so ChimeraVm state is never raced from SDL2's audio thread. */
static void SDLCALL chimera_mix_effect_trampoline(int chan, void *stream, int len, void *udata) {
    MixEffectSlot *slot = (MixEffectSlot *)udata;
    if (!slot || !slot->active || !stream || len <= 0) return;
    if (!slot->owner || !slot->owner->ops_ready || !slot->guest_effect_pc) return;
    if (!pthread_equal(pthread_self(), slot->guest_thread)) {
        /* Running on background AAudio/OpenSLES thread: preserve PCM stream safely without racing ChimeraVm. */
        return;
    }
    if (slot->guest_buf_va == 0 || (uint32_t)len > slot->guest_buf_cap) return;
    uint8_t *gbuf = slot->owner->ops.host_ptr(slot->vm, slot->guest_buf_va, (uint64_t)len, 1, slot->guest_effect_pc);
    if (!gbuf) return;
    memcpy(gbuf, stream, (size_t)len);
    uint64_t args[4] = { (uint64_t)(int64_t)chan, slot->guest_buf_va, (uint64_t)(int64_t)len, slot->guest_arg };
    (void)abi_call_guest(slot->owner, slot->vm, slot->is_win64, slot->guest_effect_pc, 4, args);
    memcpy(stream, gbuf, (size_t)len);
}

static void SDLCALL chimera_mix_effect_done_trampoline(int chan, void *udata) {
    MixEffectSlot *slot = (MixEffectSlot *)udata;
    if (!slot) return;
    if (slot->active && slot->owner && slot->owner->ops_ready && slot->guest_done_pc &&
        pthread_equal(pthread_self(), slot->guest_thread)) {
        uint64_t args[2] = { (uint64_t)(int64_t)chan, slot->guest_arg };
        (void)abi_call_guest(slot->owner, slot->vm, slot->is_win64, slot->guest_done_pc, 2, args);
    }
    slot->active = 0;
}
#endif

static SDL_RWops *open_rw_with_fallback(ChimeraSdl2Ctx *ctx, const char *path, const char *mode) {
    char norm[PATH_MAX];
    normalize_win_path(path, norm, sizeof(norm));
    SDL_RWops *rw = SDL_RWFromFile(norm, mode);
    if (rw) return rw;
    rw = SDL_RWFromFile(path, mode);
    if (rw) return rw;
    if (norm[0] != '/' && ctx->asset_dir[0] != '\0') {
        char joined[PATH_MAX];
        int n = snprintf(joined, sizeof(joined), "%s%s", ctx->asset_dir, norm);
        if (n > 0 && (size_t)n < sizeof(joined)) {
            rw = SDL_RWFromFile(joined, mode);
            if (rw) return rw;
        }
    }
    return NULL;
}

static int resolve_file_with_fallback(ChimeraSdl2Ctx *ctx, const char *path, char *out, size_t out_sz) {
    char norm[PATH_MAX];
    normalize_win_path(path, norm, sizeof(norm));
    FILE *fp = fopen(norm, "rb");
    if (fp) { fclose(fp); snprintf(out, out_sz, "%s", norm); return 1; }
    if (ctx->asset_dir[0] != '\0') {
        int n = snprintf(out, out_sz, "%s%s", ctx->asset_dir, norm);
        if (n > 0 && (size_t)n < out_sz) {
            fp = fopen(out, "rb");
            if (fp) { fclose(fp); return 1; }
        }
    }
    snprintf(out, out_sz, "%s", norm);
    return 0;
}

int chimera_sdl2_has_symbol(const char *symbol) {
    static const char *const SYMS[] = {
        /* Core & lifecycle */
        "SDL_Init", "SDL_Quit", "SDL_VideoQuit", "SDL_GL_SetAttribute",
        "SDL_SetHint", "SDL_ShowCursor", "SDL_GetTicks", "SDL_Delay",
        "SDL_GetBasePath", "SDL_GetError", "SDL_SetError", "SDL_GetPlatform",
        "SDL_malloc", "SDL_realloc", "SDL_free",
        /* Window & renderer (hardware OpenGL ES) */
        "SDL_CreateWindow", "SDL_DestroyWindow", "SDL_SetWindowIcon",
        "SDL_GetWindowPosition", "SDL_SetWindowPosition", "SDL_GetWindowSize",
        "SDL_GetCurrentDisplayMode",
        "SDL_CreateRenderer", "SDL_DestroyRenderer", "SDL_GetRendererInfo",
        "SDL_RenderSetLogicalSize", "SDL_SetRenderDrawColor", "SDL_SetRenderDrawBlendMode",
        "SDL_SetRenderTarget", "SDL_RenderSetClipRect", "SDL_RenderGetClipRect",
        "SDL_RenderClear", "SDL_RenderPresent",
        "SDL_RenderDrawPoint", "SDL_RenderDrawLine", "SDL_RenderDrawRect", "SDL_RenderFillRect",
        "SDL_RenderCopy", "SDL_RenderCopyEx",
        /* Textures, surfaces & pixel formats */
        "SDL_CreateTexture", "SDL_CreateTextureFromSurface", "SDL_UpdateTexture", "SDL_DestroyTexture",
        "SDL_SetTextureAlphaMod", "SDL_SetTextureBlendMode", "SDL_SetTextureColorMod",
        "SDL_AllocFormat", "SDL_FreeFormat", "SDL_MapRGB", "SDL_MapRGBA", "SDL_GetRGBA",
        "SDL_CreateRGBSurfaceWithFormatFrom", "SDL_ConvertSurfaceFormat",
        "SDL_LockSurface", "SDL_UnlockSurface", "SDL_LoadBMP_RW", "SDL_FreeSurface", "SDL_SetColorKey",
        /* RWops */
        "SDL_RWFromFile", "SDL_RWFromMem", "SDL_RWFromConstMem",
        "SDL_RWread", "SDL_RWwrite", "SDL_RWseek", "SDL_RWtell", "SDL_RWsize", "SDL_RWclose",
        /* Events, keyboard, mouse, cursor, gamepads, haptics */
        "SDL_PollEvent", "SDL_PumpEvents", "SDL_EventState",
        "SDL_GetKeyboardState", "SDL_GetModState", "SDL_GetScancodeName",
        "SDL_GetMouseState", "SDL_CaptureMouse", "SDL_CreateSystemCursor", "SDL_FreeCursor",
        "SDL_NumJoysticks", "SDL_IsGameController",
        "SDL_GameControllerOpen", "SDL_GameControllerClose", "SDL_GameControllerName",
        "SDL_GameControllerGetJoystick", "SDL_GameControllerAddMappingsFromRW",
        "SDL_GameControllerGetAxisFromString", "SDL_GameControllerGetButtonFromString",
        "SDL_JoystickName", "SDL_JoystickInstanceID", "SDL_JoystickGetGUID", "SDL_JoystickGetGUIDFromString",
        "SDL_JoystickIsHaptic", "SDL_HapticOpenFromJoystick", "SDL_HapticClose",
        "SDL_HapticQuery", "SDL_HapticRumbleInit", "SDL_HapticRumblePlay",
        "SDL_HapticNewEffect", "SDL_HapticRunEffect",
        /* SDL2 audio */
        "SDL_OpenAudioDevice", "SDL_CloseAudioDevice", "SDL_PauseAudioDevice",
        "SDL_QueueAudio", "SDL_GetQueuedAudioSize", "SDL_ClearQueuedAudio",
        "SDL_LockAudioDevice", "SDL_UnlockAudioDevice",
        "SDL_LoadWAV_RW", "SDL_FreeWAV", "SDL_MixAudio",
        "SDL_BuildAudioCVT", "SDL_ConvertAudio",
        /* SDL2_mixer */
        "Mix_Init", "Mix_Quit", "Mix_OpenAudioDevice", "Mix_CloseAudio", "Mix_QuerySpec",
        "Mix_AllocateChannels", "Mix_LoadWAV", "Mix_LoadWAV_RW", "Mix_QuickLoad_RAW", "Mix_FreeChunk",
        "Mix_LoadMUS", "Mix_LoadMUS_RW", "Mix_FreeMusic",
        "Mix_PlayChannel", "Mix_HaltChannel", "Mix_Pause", "Mix_Resume", "Mix_Playing", "Mix_Volume",
        "Mix_PlayMusic", "Mix_HaltMusic", "Mix_PauseMusic", "Mix_ResumeMusic",
        "Mix_PausedMusic", "Mix_PlayingMusic", "Mix_VolumeMusic",
        "Mix_SetPosition", "Mix_RegisterEffect",
        NULL
    };
    if (!symbol) return 0;
    for (int i = 0; SYMS[i]; ++i) {
        if (strcmp(symbol, SYMS[i]) == 0) return 1;
    }
    return 0;
}

int chimera_sdl2_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out) {
    if (!vm || !stub || !stub->symbol || !next_pc_out) return 0;
    ChimeraSdl2Ctx *ctx = get_ctx(vm);
    if (!ctx || !ctx->ops_ready) return 0;
    ctx->last_vm = vm;

    const char *sym = stub->symbol;
    const int is_win64 = (stub->abi == CHIMERA_ABI_WIN64);
    const uint64_t rsp = vm->regs[CHIMERA_REG_RSP][0];

#define ARG(i) abi_arg_u64(ctx, vm, is_win64, (i), rsp, pc)

    if (strcmp(sym, "SDL_Init") == 0) {
        Uint32 flags = (Uint32)ARG(0);
#ifdef __ANDROID__
        SDL_SetHint(SDL_HINT_RENDER_DRIVER, "opengles2");
        SDL_SetHint(SDL_HINT_ORIENTATIONS, "LandscapeLeft LandscapeRight");
#endif
        int rc = SDL_Init(flags);
        SDL_LOGI("SDL_Init(0x%x, abi=%s) -> %d", flags, is_win64 ? "win64" : "sysv", rc);
        abi_ret_i32(vm, rc);
    } else if (strcmp(sym, "SDL_Quit") == 0) {
        for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_AUDIO; ++i) close_audio_slot_locked(&ctx->audio[i]);
        SDL_Quit();
        SDL_LOGI("SDL_Quit() frames=%llu", (unsigned long long)ctx->present_count);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_VideoQuit") == 0) {
        SDL_QuitSubSystem(SDL_INIT_VIDEO);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_GL_SetAttribute") == 0) {
        SDL_GLattr attr = (SDL_GLattr)(int32_t)ARG(0);
        int val = (int32_t)ARG(1);
        if (attr == SDL_GL_MULTISAMPLEBUFFERS || attr == SDL_GL_MULTISAMPLESAMPLES) {
            ctx->gl_msaa_requested = 1;
            abi_ret_i32(vm, 0);
        } else {
            abi_ret_i32(vm, SDL_GL_SetAttribute(attr, val));
        }
    } else if (strcmp(sym, "SDL_CreateWindow") == 0) {
        char title[256];
        const char *t = copy_cstr_opt(ctx, vm, ARG(0), title, sizeof(title), pc);
        int x = (int32_t)ARG(1), y = (int32_t)ARG(2), w = (int32_t)ARG(3), h = (int32_t)ARG(4);
        Uint32 flags = (Uint32)ARG(5);
#ifdef __ANDROID__
        flags = (flags & ~SDL_WINDOW_FULLSCREEN) | SDL_WINDOW_FULLSCREEN_DESKTOP;
        x = SDL_WINDOWPOS_UNDEFINED;
        y = SDL_WINDOWPOS_UNDEFINED;
#endif
        SDL_Window *win = SDL_CreateWindow(t ? t : "Canopus", x, y, w, h, flags);
        SDL_LOGI("SDL_CreateWindow('%s', %dx%d, 0x%x) -> %p", t ? t : "", w, h, flags, (void *)win);
        abi_ret_ptr(vm, win);
    } else if (strcmp(sym, "SDL_DestroyWindow") == 0) {
        SDL_Window *win = (SDL_Window *)(uintptr_t)ARG(0);
        if (win) SDL_DestroyWindow(win);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_GetWindowPosition") == 0) {
        SDL_Window *win = (SDL_Window *)(uintptr_t)ARG(0);
        uint64_t x_va = ARG(1), y_va = ARG(2);
        int wx = 0, wy = 0;
        if (win) SDL_GetWindowPosition(win, &wx, &wy);
        if (x_va) memcpy(ctx->ops.host_ptr(vm, x_va, 4, 1, pc), &wx, 4);
        if (y_va) memcpy(ctx->ops.host_ptr(vm, y_va, 4, 1, pc), &wy, 4);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_SetWindowPosition") == 0) {
        SDL_Window *win = (SDL_Window *)(uintptr_t)ARG(0);
        if (win) SDL_SetWindowPosition(win, (int32_t)ARG(1), (int32_t)ARG(2));
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_GetWindowSize") == 0) {
        SDL_Window *win = (SDL_Window *)(uintptr_t)ARG(0);
        uint64_t w_va = ARG(1), h_va = ARG(2);
        int ww = 0, wh = 0;
        if (win) SDL_GetWindowSize(win, &ww, &wh);
        if (w_va) memcpy(ctx->ops.host_ptr(vm, w_va, 4, 1, pc), &ww, 4);
        if (h_va) memcpy(ctx->ops.host_ptr(vm, h_va, 4, 1, pc), &wh, 4);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_GetCurrentDisplayMode") == 0) {
        int disp_idx = (int32_t)ARG(0);
        uint64_t mode_va = ARG(1);
        SDL_DisplayMode mode;
        memset(&mode, 0, sizeof(mode));
        int rc = SDL_GetCurrentDisplayMode(disp_idx, &mode);
        if (rc == 0 && mode_va) {
            memcpy(ctx->ops.host_ptr(vm, mode_va, sizeof(SDL_DisplayMode), 1, pc), &mode, sizeof(SDL_DisplayMode));
        }
        abi_ret_i32(vm, rc);
    } else if (strcmp(sym, "SDL_CreateRenderer") == 0) {
        SDL_Window *win = (SDL_Window *)(uintptr_t)ARG(0);
        int idx = (int32_t)ARG(1);
        Uint32 flags = (Uint32)ARG(2);
        SDL_Renderer *ren = SDL_CreateRenderer(win, idx, flags | SDL_RENDERER_ACCELERATED);
        if (!ren) ren = SDL_CreateRenderer(win, idx, flags);
        if (ren) {
            SDL_RendererInfo info;
            if (SDL_GetRendererInfo(ren, &info) == 0) {
                SDL_LOGI("SDL_CreateRenderer -> %p driver='%s' flags=0x%x", (void *)ren, info.name ? info.name : "?", info.flags);
            }
        } else {
            SDL_LOGE("SDL_CreateRenderer failed: %s", SDL_GetError());
        }
        abi_ret_ptr(vm, ren);
    } else if (strcmp(sym, "SDL_DestroyRenderer") == 0) {
        SDL_Renderer *ren = (SDL_Renderer *)(uintptr_t)ARG(0);
        if (ren) SDL_DestroyRenderer(ren);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_GetRendererInfo") == 0) {
        SDL_Renderer *ren = (SDL_Renderer *)(uintptr_t)ARG(0);
        uint64_t info_va = ARG(1);
        SDL_RendererInfo info;
        memset(&info, 0, sizeof(info));
        int rc = SDL_GetRendererInfo(ren, &info);
        if (rc == 0 && info_va) {
            uint64_t name_va = copy_const_cstr_to_guest(ctx, vm, info.name ? info.name : "opengles2", pc);
            info.name = (const char *)(uintptr_t)name_va;
            uint8_t *dst = ctx->ops.host_ptr(vm, info_va, sizeof(SDL_RendererInfo), 1, pc);
            if (dst) memcpy(dst, &info, sizeof(SDL_RendererInfo));
        }
        abi_ret_i32(vm, rc);
    } else if (strcmp(sym, "SDL_RenderSetLogicalSize") == 0) {
        abi_ret_i32(vm, SDL_RenderSetLogicalSize((SDL_Renderer *)(uintptr_t)ARG(0), (int32_t)ARG(1), (int32_t)ARG(2)));
    } else if (strcmp(sym, "SDL_SetHint") == 0) {
        char name[128], value[256];
        const char *n = copy_cstr_opt(ctx, vm, ARG(0), name, sizeof(name), pc);
        const char *v = copy_cstr_opt(ctx, vm, ARG(1), value, sizeof(value), pc);
        abi_ret_i32(vm, (n && v) ? (int32_t)SDL_SetHint(n, v) : 0);
    } else if (strcmp(sym, "SDL_ShowCursor") == 0) {
        abi_ret_i32(vm, SDL_ShowCursor((int32_t)ARG(0)));
    } else if (strcmp(sym, "SDL_SetRenderDrawColor") == 0) {
        abi_ret_i32(vm, SDL_SetRenderDrawColor((SDL_Renderer *)(uintptr_t)ARG(0),
            (Uint8)ARG(1), (Uint8)ARG(2), (Uint8)ARG(3), (Uint8)ARG(4)));
    } else if (strcmp(sym, "SDL_SetRenderDrawBlendMode") == 0) {
        abi_ret_i32(vm, SDL_SetRenderDrawBlendMode((SDL_Renderer *)(uintptr_t)ARG(0), (SDL_BlendMode)(int32_t)ARG(1)));
    } else if (strcmp(sym, "SDL_SetRenderTarget") == 0) {
        abi_ret_i32(vm, SDL_SetRenderTarget((SDL_Renderer *)(uintptr_t)ARG(0), (SDL_Texture *)(uintptr_t)ARG(1)));
    } else if (strcmp(sym, "SDL_RenderSetClipRect") == 0) {
        uint64_t rva = ARG(1);
        SDL_Rect rect;
        if (rva) memcpy(&rect, ctx->ops.host_ptr(vm, rva, sizeof(SDL_Rect), 0, pc), sizeof(SDL_Rect));
        abi_ret_i32(vm, SDL_RenderSetClipRect((SDL_Renderer *)(uintptr_t)ARG(0), rva ? &rect : NULL));
    } else if (strcmp(sym, "SDL_RenderGetClipRect") == 0) {
        uint64_t rva = ARG(1);
        SDL_Rect rect;
        memset(&rect, 0, sizeof(rect));
        SDL_RenderGetClipRect((SDL_Renderer *)(uintptr_t)ARG(0), &rect);
        if (rva) memcpy(ctx->ops.host_ptr(vm, rva, sizeof(SDL_Rect), 1, pc), &rect, sizeof(SDL_Rect));
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_RenderClear") == 0) {
        abi_ret_i32(vm, SDL_RenderClear((SDL_Renderer *)(uintptr_t)ARG(0)));
    } else if (strcmp(sym, "SDL_RenderPresent") == 0) {
        SDL_RenderPresent((SDL_Renderer *)(uintptr_t)ARG(0));
        ctx->present_count++;
        if (!ctx->presented_once) {
            ctx->presented_once = 1;
            SDL_LOGI("First SDL_RenderPresent completed on hardware OpenGL ES");
        }
        chimera_sdl2_pump_audio(vm);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_RenderDrawPoint") == 0) {
        abi_ret_i32(vm, SDL_RenderDrawPoint((SDL_Renderer *)(uintptr_t)ARG(0), (int32_t)ARG(1), (int32_t)ARG(2)));
    } else if (strcmp(sym, "SDL_RenderDrawLine") == 0) {
        abi_ret_i32(vm, SDL_RenderDrawLine((SDL_Renderer *)(uintptr_t)ARG(0),
            (int32_t)ARG(1), (int32_t)ARG(2), (int32_t)ARG(3), (int32_t)ARG(4)));
    } else if (strcmp(sym, "SDL_RenderDrawRect") == 0) {
        uint64_t rva = ARG(1);
        SDL_Rect rect;
        if (rva) memcpy(&rect, ctx->ops.host_ptr(vm, rva, sizeof(SDL_Rect), 0, pc), sizeof(SDL_Rect));
        abi_ret_i32(vm, SDL_RenderDrawRect((SDL_Renderer *)(uintptr_t)ARG(0), rva ? &rect : NULL));
    } else if (strcmp(sym, "SDL_RenderFillRect") == 0) {
        uint64_t rva = ARG(1);
        SDL_Rect rect;
        if (rva) memcpy(&rect, ctx->ops.host_ptr(vm, rva, sizeof(SDL_Rect), 0, pc), sizeof(SDL_Rect));
        abi_ret_i32(vm, SDL_RenderFillRect((SDL_Renderer *)(uintptr_t)ARG(0), rva ? &rect : NULL));
    } else if (strcmp(sym, "SDL_RenderCopy") == 0) {
        uint64_t src_va = ARG(2), dst_va = ARG(3);
        SDL_Rect sr, dr;
        const uint8_t *sp = src_va ? ctx->ops.host_ptr(vm, src_va, sizeof(SDL_Rect), 0, pc) : NULL;
        const uint8_t *dp = dst_va ? ctx->ops.host_ptr(vm, dst_va, sizeof(SDL_Rect), 0, pc) : NULL;
        if (sp) memcpy(&sr, sp, sizeof(SDL_Rect));
        if (dp) memcpy(&dr, dp, sizeof(SDL_Rect));
        abi_ret_i32(vm, SDL_RenderCopy((SDL_Renderer *)(uintptr_t)ARG(0), (SDL_Texture *)(uintptr_t)ARG(1),
                                       sp ? &sr : NULL, dp ? &dr : NULL));
    } else if (strcmp(sym, "SDL_RenderCopyEx") == 0) {
        /* SysV: ren=rdi(0), tex=rsi(1), src=rdx(2), dst=rcx(3), angle=xmm0, center=r8(4), flip=r9(5)
         * Win64: ren=rcx(0), tex=rdx(1), src=r8(2), dst=r9(3), angle=stack(4), center=stack(5), flip=stack(6) */
        SDL_Renderer *ren = (SDL_Renderer *)(uintptr_t)ARG(0);
        SDL_Texture *tex = (SDL_Texture *)(uintptr_t)ARG(1);
        uint64_t src_va = ARG(2), dst_va = ARG(3);
        double angle = abi_arg_f64(ctx, vm, is_win64, 0, 4, rsp, pc);
        uint64_t ctr_va = ARG(is_win64 ? 5 : 4);
        SDL_RendererFlip flip = (SDL_RendererFlip)(int32_t)ARG(is_win64 ? 6 : 5);
        SDL_Rect sr, dr; SDL_Point cp;
        const uint8_t *sp = src_va ? ctx->ops.host_ptr(vm, src_va, sizeof(SDL_Rect), 0, pc) : NULL;
        const uint8_t *dp = dst_va ? ctx->ops.host_ptr(vm, dst_va, sizeof(SDL_Rect), 0, pc) : NULL;
        const uint8_t *cp_ptr = ctr_va ? ctx->ops.host_ptr(vm, ctr_va, sizeof(SDL_Point), 0, pc) : NULL;
        if (sp) memcpy(&sr, sp, sizeof(SDL_Rect));
        if (dp) memcpy(&dr, dp, sizeof(SDL_Rect));
        if (cp_ptr) memcpy(&cp, cp_ptr, sizeof(SDL_Point));
        abi_ret_i32(vm, SDL_RenderCopyEx(ren, tex, sp ? &sr : NULL, dp ? &dr : NULL,
                                         angle, cp_ptr ? &cp : NULL, flip));
    } else if (strcmp(sym, "SDL_CreateTexture") == 0) {
        SDL_Renderer *ren = (SDL_Renderer *)(uintptr_t)ARG(0);
        Uint32 fmt = (Uint32)ARG(1);
        int access = (int32_t)ARG(2);
        int w = (int32_t)ARG(3), h = (int32_t)ARG(4);
        SDL_Texture *tex = SDL_CreateTexture(ren, fmt, access, w, h);
        if (!tex) {
            SDL_LOGW("SDL_CreateTexture(fmt=0x%x, access=%d, %dx%d) failed: %s", fmt, access, w, h, SDL_GetError());
        }
        abi_ret_ptr(vm, tex);
    } else if (strcmp(sym, "SDL_CreateTextureFromSurface") == 0) {
        SDL_Texture *tex = SDL_CreateTextureFromSurface((SDL_Renderer *)(uintptr_t)ARG(0), (SDL_Surface *)(uintptr_t)ARG(1));
        if (!tex) {
            SDL_LOGW("SDL_CreateTextureFromSurface failed: %s", SDL_GetError());
        }
        abi_ret_ptr(vm, tex);
    } else if (strcmp(sym, "SDL_UpdateTexture") == 0) {
        SDL_Texture *tex = (SDL_Texture *)(uintptr_t)ARG(0);
        uint64_t rect_va = ARG(1), pix_va = ARG(2);
        int pitch = (int32_t)ARG(3);
        SDL_Rect rect;
        int has_rect = 0;
        if (rect_va) {
            const uint8_t *rp = ctx->ops.host_ptr(vm, rect_va, sizeof(SDL_Rect), 0, pc);
            if (rp) { memcpy(&rect, rp, sizeof(SDL_Rect)); has_rect = 1; }
        }
        Uint32 qfmt = 0;
        int tw = 0, th = 0;
        int qrc = tex ? SDL_QueryTexture(tex, &qfmt, NULL, &tw, &th) : -1;
        int copy_w = has_rect ? rect.w : tw;
        int copy_h = has_rect ? rect.h : th;
        int bpp = (qrc == 0 && qfmt != 0) ? SDL_BYTESPERPIXEL(qfmt) : 4;
        if (bpp <= 0) bpp = 4;
        uint64_t bytes = 0;
        if (copy_w > 0 && copy_h > 0 && pitch > 0) {
            uint64_t row_bytes = (uint64_t)copy_w * (uint64_t)bpp;
            if (row_bytes > (uint64_t)pitch) row_bytes = (uint64_t)pitch;
            bytes = (uint64_t)(copy_h - 1) * (uint64_t)pitch + row_bytes;
        }
        const void *pixels = (pix_va && bytes > 0) ? ctx->ops.host_ptr(vm, pix_va, bytes, 0, pc) : NULL;
        int rc = SDL_UpdateTexture(tex, has_rect ? &rect : NULL, pixels, pitch);
        if (rc != 0) SDL_LOGW("SDL_UpdateTexture(%p) failed: %s", (void *)tex, SDL_GetError());
        abi_ret_i32(vm, rc);
    } else if (strcmp(sym, "SDL_DestroyTexture") == 0) {
        SDL_Texture *tex = (SDL_Texture *)(uintptr_t)ARG(0);
        if (tex) SDL_DestroyTexture(tex);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_SetTextureAlphaMod") == 0) {
        abi_ret_i32(vm, SDL_SetTextureAlphaMod((SDL_Texture *)(uintptr_t)ARG(0), (Uint8)ARG(1)));
    } else if (strcmp(sym, "SDL_SetTextureBlendMode") == 0) {
        abi_ret_i32(vm, SDL_SetTextureBlendMode((SDL_Texture *)(uintptr_t)ARG(0), (SDL_BlendMode)(int32_t)ARG(1)));
    } else if (strcmp(sym, "SDL_SetTextureColorMod") == 0) {
        abi_ret_i32(vm, SDL_SetTextureColorMod((SDL_Texture *)(uintptr_t)ARG(0), (Uint8)ARG(1), (Uint8)ARG(2), (Uint8)ARG(3)));
    } else if (strcmp(sym, "SDL_AllocFormat") == 0) {
        SDL_PixelFormat *fmt = SDL_AllocFormat((Uint32)ARG(0));
        if (fmt) {
            if (ctx->ops.register_host_region(vm, (uint64_t)(uintptr_t)fmt, sizeof(SDL_PixelFormat),
                                              CHIMERA_PF_R, CHIMERA_TAG_SDL_FORMAT) != 0) {
                SDL_LOGE("SDL_AllocFormat: register_host_region(%p) failed", (void *)fmt);
            }
        }
        abi_ret_ptr(vm, fmt);
    } else if (strcmp(sym, "SDL_FreeFormat") == 0) {
        SDL_PixelFormat *fmt = (SDL_PixelFormat *)(uintptr_t)ARG(0);
        if (fmt) {
            ctx->ops.unregister_host_region(vm, (uint64_t)(uintptr_t)fmt);
            SDL_FreeFormat(fmt);
        }
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_MapRGB") == 0) {
        abi_ret_u32(vm, SDL_MapRGB((const SDL_PixelFormat *)(uintptr_t)ARG(0), (Uint8)ARG(1), (Uint8)ARG(2), (Uint8)ARG(3)));
    } else if (strcmp(sym, "SDL_MapRGBA") == 0) {
        abi_ret_u32(vm, SDL_MapRGBA((const SDL_PixelFormat *)(uintptr_t)ARG(0),
            (Uint8)ARG(1), (Uint8)ARG(2), (Uint8)ARG(3), (Uint8)ARG(4)));
    } else if (strcmp(sym, "SDL_GetRGBA") == 0) {
        Uint32 pixel = (Uint32)ARG(0);
        const SDL_PixelFormat *fmt = (const SDL_PixelFormat *)(uintptr_t)ARG(1);
        uint64_t r_va = ARG(2), g_va = ARG(3), b_va = ARG(4), a_va = ARG(5);
        Uint8 r = 0, g = 0, b = 0, a = 0;
        if (fmt) SDL_GetRGBA(pixel, fmt, &r, &g, &b, &a);
        if (r_va) *ctx->ops.host_ptr(vm, r_va, 1, 1, pc) = r;
        if (g_va) *ctx->ops.host_ptr(vm, g_va, 1, 1, pc) = g;
        if (b_va) *ctx->ops.host_ptr(vm, b_va, 1, 1, pc) = b;
        if (a_va) *ctx->ops.host_ptr(vm, a_va, 1, 1, pc) = a;
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_CreateRGBSurfaceWithFormatFrom") == 0) {
        uint64_t pix_va = ARG(0);
        int w = (int32_t)ARG(1), h = (int32_t)ARG(2), depth = (int32_t)ARG(3), pitch = (int32_t)ARG(4);
        Uint32 format = (Uint32)ARG(5);
        int bpp = SDL_BYTESPERPIXEL(format);
        if (bpp <= 0) bpp = (depth > 0 ? (depth + 7) / 8 : 4);
        uint64_t need = 0;
        if (pix_va && w > 0 && h > 0 && pitch > 0) {
            uint64_t row_bytes = (uint64_t)w * (uint64_t)bpp;
            if (row_bytes > (uint64_t)pitch) row_bytes = (uint64_t)pitch;
            need = (uint64_t)(h - 1) * (uint64_t)pitch + row_bytes;
        }
        void *pixels = (pix_va && need > 0) ? ctx->ops.host_ptr(vm, pix_va, need, 1, pc) : NULL;
        SDL_Surface *surf = SDL_CreateRGBSurfaceWithFormatFrom(pixels, w, h, depth, pitch, format);
        int already_mapped = (pixels != NULL && pix_va == (uint64_t)(uintptr_t)pixels);
        track_surface_opts(ctx, vm, surf, already_mapped);
        abi_ret_ptr(vm, surf);
    } else if (strcmp(sym, "SDL_ConvertSurfaceFormat") == 0) {
        SDL_Surface *conv = SDL_ConvertSurfaceFormat((SDL_Surface *)(uintptr_t)ARG(0), (Uint32)ARG(1), (Uint32)ARG(2));
        SDL_Surface *surf = conv;
        uint64_t gpx_va = 0;
        if (conv && conv->pixels && conv->h > 0 && conv->pitch > 0) {
            size_t sz = (size_t)conv->h * (size_t)conv->pitch;
            gpx_va = bridge_guest_alloc(ctx, vm, sz);
            void *gpx = gpx_va ? (void *)ctx->ops.host_ptr(vm, gpx_va, (uint64_t)sz, 1, pc) : NULL;
            if (gpx) {
                memcpy(gpx, conv->pixels, sz);
                SDL_Surface *wrap = SDL_CreateRGBSurfaceWithFormatFrom(
                    gpx, conv->w, conv->h, conv->format->BitsPerPixel, conv->pitch, conv->format->format);
                if (wrap) {
                    Uint32 ck = 0;
                    if (SDL_GetColorKey(conv, &ck) == 0) SDL_SetColorKey(wrap, SDL_TRUE, ck);
                    SDL_BlendMode bm = SDL_BLENDMODE_NONE;
                    if (SDL_GetSurfaceBlendMode(conv, &bm) == 0) SDL_SetSurfaceBlendMode(wrap, bm);
                    SDL_FreeSurface(conv);
                    surf = wrap;
                } else {
                    bridge_guest_free(ctx, vm, gpx_va);
                    gpx_va = 0;
                }
            } else if (gpx_va) {
                bridge_guest_free(ctx, vm, gpx_va);
                gpx_va = 0;
            }
        }
        track_surface_opts(ctx, vm, surf, gpx_va != 0);
        if (surf && gpx_va) set_surface_guest_pixels(ctx, surf, gpx_va);
        abi_ret_ptr(vm, surf);
    } else if (strcmp(sym, "SDL_LockSurface") == 0) {
        abi_ret_i32(vm, SDL_LockSurface((SDL_Surface *)(uintptr_t)ARG(0)));
    } else if (strcmp(sym, "SDL_UnlockSurface") == 0) {
        SDL_UnlockSurface((SDL_Surface *)(uintptr_t)ARG(0));
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_LoadBMP_RW") == 0) {
        uint64_t rw_va = ARG(0);
        SDL_RWops *rw = unwrap_rwops(ctx, rw_va);
        int freesrc = (int32_t)ARG(1);
        SDL_Surface *surf = rw ? SDL_LoadBMP_RW(rw, freesrc) : NULL;
        if (freesrc && rw_va) untrack_rwops(ctx, vm, rw_va);
        track_surface(ctx, vm, surf);
        abi_ret_ptr(vm, surf);
    } else if (strcmp(sym, "SDL_FreeSurface") == 0) {
        SDL_Surface *surf = (SDL_Surface *)(uintptr_t)ARG(0);
        if (surf) {
            uint64_t gpx_va = 0;
            untrack_surface_ext(ctx, vm, surf, &gpx_va);
            SDL_FreeSurface(surf);
            if (gpx_va) bridge_guest_free(ctx, vm, gpx_va);
        }
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_SetColorKey") == 0) {
        abi_ret_i32(vm, SDL_SetColorKey((SDL_Surface *)(uintptr_t)ARG(0), (int32_t)ARG(1), (Uint32)ARG(2)));
    } else if (strcmp(sym, "SDL_SetWindowIcon") == 0) {
        SDL_Window *win = (SDL_Window *)(uintptr_t)ARG(0);
        SDL_Surface *icon = (SDL_Surface *)(uintptr_t)ARG(1);
        if (win && icon) SDL_SetWindowIcon(win, icon);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_RWFromFile") == 0) {
        char path[PATH_MAX], mode[32];
        const char *p = copy_cstr_opt(ctx, vm, ARG(0), path, sizeof(path), pc);
        const char *m = copy_cstr_opt(ctx, vm, ARG(1), mode, sizeof(mode), pc);
        SDL_RWops *rw = (p && m) ? open_rw_with_fallback(ctx, p, m) : NULL;
        abi_ret_u64(vm, track_rwops(ctx, vm, rw, pc));
    } else if (strcmp(sym, "SDL_RWFromMem") == 0 || strcmp(sym, "SDL_RWFromConstMem") == 0) {
        uint64_t mem_va = ARG(0);
        int size = (int32_t)ARG(1);
        int write_req = (strcmp(sym, "SDL_RWFromMem") == 0) ? 1 : 0;
        void *mem = (mem_va && size > 0) ? ctx->ops.host_ptr(vm, mem_va, (uint64_t)size, write_req, pc) : NULL;
        SDL_RWops *rw = mem
            ? (write_req ? SDL_RWFromMem(mem, size) : SDL_RWFromConstMem(mem, size))
            : NULL;
        abi_ret_u64(vm, track_rwops(ctx, vm, rw, pc));
    } else if (strcmp(sym, "SDL_RWread") == 0) {
        SDL_RWops *rw = unwrap_rwops(ctx, ARG(0));
        uint64_t ptr_va = ARG(1);
        size_t size = (size_t)ARG(2), maxnum = (size_t)ARG(3);
        size_t total = (size != 0 && maxnum > SIZE_MAX / size) ? 0 : (size * maxnum);
        void *dst = (ptr_va && total > 0) ? ctx->ops.host_ptr(vm, ptr_va, total, 1, pc) : NULL;
        abi_ret_u64(vm, (rw && dst) ? (uint64_t)SDL_RWread(rw, dst, size, maxnum) : 0ULL);
    } else if (strcmp(sym, "SDL_RWwrite") == 0) {
        SDL_RWops *rw = unwrap_rwops(ctx, ARG(0));
        uint64_t ptr_va = ARG(1);
        size_t size = (size_t)ARG(2), num = (size_t)ARG(3);
        size_t total = (size != 0 && num > SIZE_MAX / size) ? 0 : (size * num);
        const void *src = (ptr_va && total > 0) ? ctx->ops.host_ptr(vm, ptr_va, total, 0, pc) : NULL;
        abi_ret_u64(vm, (rw && src) ? (uint64_t)SDL_RWwrite(rw, src, size, num) : 0ULL);
    } else if (strcmp(sym, "SDL_RWseek") == 0) {
        SDL_RWops *rw = unwrap_rwops(ctx, ARG(0));
        abi_ret_u64(vm, rw ? (uint64_t)SDL_RWseek(rw, (Sint64)ARG(1), (int32_t)ARG(2)) : (uint64_t)-1);
    } else if (strcmp(sym, "SDL_RWtell") == 0) {
        SDL_RWops *rw = unwrap_rwops(ctx, ARG(0));
        abi_ret_u64(vm, rw ? (uint64_t)SDL_RWtell(rw) : (uint64_t)-1);
    } else if (strcmp(sym, "SDL_RWsize") == 0) {
        SDL_RWops *rw = unwrap_rwops(ctx, ARG(0));
        abi_ret_u64(vm, rw ? (uint64_t)SDL_RWsize(rw) : (uint64_t)-1);
    } else if (strcmp(sym, "SDL_RWclose") == 0) {
        uint64_t rw_va = ARG(0);
        SDL_RWops *rw = unwrap_rwops(ctx, rw_va);
        int rc = rw ? SDL_RWclose(rw) : -1;
        if (rw_va) untrack_rwops(ctx, vm, rw_va);
        abi_ret_i32(vm, rc);
    } else if (strcmp(sym, "SDL_PollEvent") == 0) {
        uint64_t ev_va = ARG(0);
        SDL_Event ev;
        memset(&ev, 0, sizeof(ev));
        int rc = SDL_PollEvent(ev_va ? &ev : NULL);
        if (rc && ev_va) memcpy(ctx->ops.host_ptr(vm, ev_va, sizeof(SDL_Event), 1, pc), &ev, sizeof(SDL_Event));
        sync_keystate(ctx, vm, NULL, pc);
        chimera_sdl2_pump_audio(vm);
        abi_ret_i32(vm, rc);
    } else if (strcmp(sym, "SDL_PumpEvents") == 0) {
        SDL_PumpEvents();
        sync_keystate(ctx, vm, NULL, pc);
        chimera_sdl2_pump_audio(vm);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_EventState") == 0) {
        abi_ret_u32(vm, (uint32_t)SDL_EventState((Uint32)ARG(0), (int32_t)ARG(1)));
    } else if (strcmp(sym, "SDL_GetKeyboardState") == 0) {
        uint64_t nk_va = ARG(0);
        int n = 0;
        sync_keystate(ctx, vm, &n, pc);
        if (nk_va) memcpy(ctx->ops.host_ptr(vm, nk_va, sizeof(int32_t), 1, pc), &n, sizeof(int32_t));
        abi_ret_u64(vm, ctx->guest_keystate_va);
    } else if (strcmp(sym, "SDL_GetModState") == 0) {
        abi_ret_u32(vm, (uint32_t)SDL_GetModState());
    } else if (strcmp(sym, "SDL_GetScancodeName") == 0) {
        const char *name = SDL_GetScancodeName((SDL_Scancode)(int32_t)ARG(0));
        abi_ret_u64(vm, copy_const_cstr_to_guest(ctx, vm, name ? name : "", pc));
    } else if (strcmp(sym, "SDL_GetMouseState") == 0) {
        uint64_t x_va = ARG(0), y_va = ARG(1);
        int mx = 0, my = 0;
        Uint32 buttons = SDL_GetMouseState(&mx, &my);
        if (x_va) memcpy(ctx->ops.host_ptr(vm, x_va, 4, 1, pc), &mx, 4);
        if (y_va) memcpy(ctx->ops.host_ptr(vm, y_va, 4, 1, pc), &my, 4);
        abi_ret_u32(vm, buttons);
    } else if (strcmp(sym, "SDL_CaptureMouse") == 0) {
        abi_ret_i32(vm, SDL_CaptureMouse((SDL_bool)(int32_t)ARG(0)));
    } else if (strcmp(sym, "SDL_CreateSystemCursor") == 0) {
        abi_ret_ptr(vm, SDL_CreateSystemCursor((SDL_SystemCursor)(int32_t)ARG(0)));
    } else if (strcmp(sym, "SDL_FreeCursor") == 0) {
        SDL_Cursor *cur = (SDL_Cursor *)(uintptr_t)ARG(0);
        if (cur) SDL_FreeCursor(cur);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_NumJoysticks") == 0) {
        abi_ret_i32(vm, SDL_NumJoysticks());
    } else if (strcmp(sym, "SDL_IsGameController") == 0) {
        abi_ret_i32(vm, (int32_t)SDL_IsGameController((int32_t)ARG(0)));
    } else if (strcmp(sym, "SDL_GameControllerOpen") == 0) {
        abi_ret_ptr(vm, SDL_GameControllerOpen((int32_t)ARG(0)));
    } else if (strcmp(sym, "SDL_GameControllerClose") == 0) {
        SDL_GameController *gc = (SDL_GameController *)(uintptr_t)ARG(0);
        if (gc) SDL_GameControllerClose(gc);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_GameControllerName") == 0) {
        const char *name = SDL_GameControllerName((SDL_GameController *)(uintptr_t)ARG(0));
        abi_ret_u64(vm, name ? copy_const_cstr_to_guest(ctx, vm, name, pc) : 0ULL);
    } else if (strcmp(sym, "SDL_GameControllerGetJoystick") == 0) {
        abi_ret_ptr(vm, SDL_GameControllerGetJoystick((SDL_GameController *)(uintptr_t)ARG(0)));
    } else if (strcmp(sym, "SDL_GameControllerAddMappingsFromRW") == 0) {
        uint64_t rw_va = ARG(0);
        SDL_RWops *rw = unwrap_rwops(ctx, rw_va);
        int freesrc = (int32_t)ARG(1);
        int rc = rw ? SDL_GameControllerAddMappingsFromRW(rw, freesrc) : -1;
        if (freesrc && rw_va) untrack_rwops(ctx, vm, rw_va);
        abi_ret_i32(vm, rc);
    } else if (strcmp(sym, "SDL_GameControllerGetAxisFromString") == 0) {
        char buf[64];
        const char *s = copy_cstr_opt(ctx, vm, ARG(0), buf, sizeof(buf), pc);
        abi_ret_i32(vm, s ? (int32_t)SDL_GameControllerGetAxisFromString(s) : (int32_t)SDL_CONTROLLER_AXIS_INVALID);
    } else if (strcmp(sym, "SDL_GameControllerGetButtonFromString") == 0) {
        char buf[64];
        const char *s = copy_cstr_opt(ctx, vm, ARG(0), buf, sizeof(buf), pc);
        abi_ret_i32(vm, s ? (int32_t)SDL_GameControllerGetButtonFromString(s) : (int32_t)SDL_CONTROLLER_BUTTON_INVALID);
    } else if (strcmp(sym, "SDL_JoystickName") == 0) {
        const char *name = SDL_JoystickName((SDL_Joystick *)(uintptr_t)ARG(0));
        abi_ret_u64(vm, name ? copy_const_cstr_to_guest(ctx, vm, name, pc) : 0ULL);
    } else if (strcmp(sym, "SDL_JoystickInstanceID") == 0) {
        abi_ret_i32(vm, (int32_t)SDL_JoystickInstanceID((SDL_Joystick *)(uintptr_t)ARG(0)));
    } else if (strcmp(sym, "SDL_JoystickGetGUID") == 0) {
        /* 16-byte struct return: Win64 uses hidden sret pointer in arg 0; SysV returns in RAX:RDX */
        SDL_JoystickGUID guid;
        memset(&guid, 0, sizeof(guid));
        if (is_win64) {
            uint64_t sret_va = ARG(0);
            SDL_Joystick *joy = (SDL_Joystick *)(uintptr_t)ARG(1);
            if (joy) guid = SDL_JoystickGetGUID(joy);
            if (sret_va) memcpy(ctx->ops.host_ptr(vm, sret_va, 16, 1, pc), &guid, 16);
            abi_ret_u64(vm, sret_va);
        } else {
            SDL_Joystick *joy = (SDL_Joystick *)(uintptr_t)ARG(0);
            if (joy) guid = SDL_JoystickGetGUID(joy);
            uint64_t lo = 0, hi = 0;
            memcpy(&lo, &guid.data[0], 8);
            memcpy(&hi, &guid.data[8], 8);
            abi_ret_u64(vm, lo);
            vm->regs[CHIMERA_REG_RDX][0] = hi;
            vm->regs[CHIMERA_REG_RDX][1] = ~0ULL;
        }
    } else if (strcmp(sym, "SDL_JoystickGetGUIDFromString") == 0) {
        SDL_JoystickGUID guid;
        memset(&guid, 0, sizeof(guid));
        char buf[64];
        if (is_win64) {
            uint64_t sret_va = ARG(0);
            const char *s = copy_cstr_opt(ctx, vm, ARG(1), buf, sizeof(buf), pc);
            if (s) guid = SDL_JoystickGetGUIDFromString(s);
            if (sret_va) memcpy(ctx->ops.host_ptr(vm, sret_va, 16, 1, pc), &guid, 16);
            abi_ret_u64(vm, sret_va);
        } else {
            const char *s = copy_cstr_opt(ctx, vm, ARG(0), buf, sizeof(buf), pc);
            if (s) guid = SDL_JoystickGetGUIDFromString(s);
            uint64_t lo = 0, hi = 0;
            memcpy(&lo, &guid.data[0], 8);
            memcpy(&hi, &guid.data[8], 8);
            abi_ret_u64(vm, lo);
            vm->regs[CHIMERA_REG_RDX][0] = hi;
            vm->regs[CHIMERA_REG_RDX][1] = ~0ULL;
        }
    } else if (strcmp(sym, "SDL_JoystickIsHaptic") == 0) {
        abi_ret_i32(vm, SDL_JoystickIsHaptic((SDL_Joystick *)(uintptr_t)ARG(0)));
    } else if (strcmp(sym, "SDL_HapticOpenFromJoystick") == 0) {
        abi_ret_ptr(vm, SDL_HapticOpenFromJoystick((SDL_Joystick *)(uintptr_t)ARG(0)));
    } else if (strcmp(sym, "SDL_HapticClose") == 0) {
        SDL_Haptic *hap = (SDL_Haptic *)(uintptr_t)ARG(0);
        if (hap) SDL_HapticClose(hap);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_HapticQuery") == 0) {
        SDL_Haptic *hap = (SDL_Haptic *)(uintptr_t)ARG(0);
        abi_ret_u32(vm, hap ? SDL_HapticQuery(hap) : 0U);
    } else if (strcmp(sym, "SDL_HapticRumbleInit") == 0) {
        SDL_Haptic *hap = (SDL_Haptic *)(uintptr_t)ARG(0);
        abi_ret_i32(vm, hap ? SDL_HapticRumbleInit(hap) : -1);
    } else if (strcmp(sym, "SDL_HapticRumblePlay") == 0) {
        SDL_Haptic *hap = (SDL_Haptic *)(uintptr_t)ARG(0);
        float strength = abi_arg_f32(ctx, vm, is_win64, 0, 1, rsp, pc);
        Uint32 length = (Uint32)ARG(is_win64 ? 2 : 1);
        abi_ret_i32(vm, hap ? SDL_HapticRumblePlay(hap, strength, length) : -1);
    } else if (strcmp(sym, "SDL_HapticNewEffect") == 0) {
        SDL_Haptic *hap = (SDL_Haptic *)(uintptr_t)ARG(0);
        uint64_t eff_va = ARG(1);
        SDL_HapticEffect eff;
        memset(&eff, 0, sizeof(eff));
        if (eff_va) memcpy(&eff, ctx->ops.host_ptr(vm, eff_va, sizeof(SDL_HapticEffect), 0, pc), sizeof(SDL_HapticEffect));
        abi_ret_i32(vm, (hap && eff_va) ? SDL_HapticNewEffect(hap, &eff) : -1);
    } else if (strcmp(sym, "SDL_HapticRunEffect") == 0) {
        SDL_Haptic *hap = (SDL_Haptic *)(uintptr_t)ARG(0);
        abi_ret_i32(vm, hap ? SDL_HapticRunEffect(hap, (int32_t)ARG(1), (Uint32)ARG(2)) : -1);
    } else if (strcmp(sym, "SDL_GetTicks") == 0) {
        abi_ret_u32(vm, SDL_GetTicks());
    } else if (strcmp(sym, "SDL_Delay") == 0) {
        chimera_sdl2_pump_audio(vm);
        SDL_Delay((Uint32)ARG(0));
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_GetPlatform") == 0) {
        abi_ret_u64(vm, copy_const_cstr_to_guest(ctx, vm, SDL_GetPlatform(), pc));
    } else if (strcmp(sym, "SDL_GetBasePath") == 0) {
        const char *dir = ctx->asset_dir[0] != '\0' ? ctx->asset_dir : "./";
        size_t len = strlen(dir) + 1;
        uint64_t va = bridge_guest_alloc(ctx, vm, len);
        if (!va) va = ctx->ops.alloc_arena(vm, (uint64_t)len, 16);
        if (va) {
            uint8_t *dst = ctx->ops.host_ptr(vm, va, (uint64_t)len, 1, pc);
            if (dst) memcpy(dst, dir, len);
            ctx->last_basepath_va = va;
        }
        abi_ret_u64(vm, va);
    } else if (strcmp(sym, "SDL_GetError") == 0) {
        const char *err = SDL_GetError();
        if (!err) err = "";
        uint64_t va = ensure_arena_buf(ctx, vm, &ctx->guest_err_va, CHIMERA_SDL2_ERR_BUF_SIZE);
        uint8_t *dst = va ? ctx->ops.host_ptr(vm, va, CHIMERA_SDL2_ERR_BUF_SIZE, 1, pc) : NULL;
        if (dst) {
            size_t n = strlen(err);
            if (n >= CHIMERA_SDL2_ERR_BUF_SIZE) n = CHIMERA_SDL2_ERR_BUF_SIZE - 1;
            memcpy(dst, err, n);
            dst[n] = '\0';
        }
        abi_ret_u64(vm, va);
    } else if (strcmp(sym, "SDL_SetError") == 0) {
        char buf[512];
        const char *s = copy_cstr_opt(ctx, vm, ARG(0), buf, sizeof(buf), pc);
        abi_ret_i32(vm, SDL_SetError("%s", s ? s : ""));
    } else if (strcmp(sym, "SDL_malloc") == 0) {
        size_t sz = (size_t)ARG(0);
        abi_ret_u64(vm, bridge_guest_alloc(ctx, vm, sz));
    } else if (strcmp(sym, "SDL_realloc") == 0) {
        uint64_t old_va = ARG(0);
        size_t sz = (size_t)ARG(1);
        abi_ret_u64(vm, bridge_guest_realloc(ctx, vm, old_va, sz, pc));
    } else if (strcmp(sym, "SDL_free") == 0) {
        uint64_t mem_va = ARG(0);
        if (mem_va != 0 && !is_in_arena(mem_va)) {
            if (untrack_host_alloc(ctx, vm, mem_va, -1)) SDL_free((void *)(uintptr_t)mem_va);
            else bridge_guest_free(ctx, vm, mem_va);
        }
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_OpenAudioDevice") == 0) {
        char devname[256];
        const char *dn = copy_cstr_opt(ctx, vm, ARG(0), devname, sizeof(devname), pc);
        int iscapture = (int32_t)ARG(1);
        uint64_t desired_va = ARG(2), obtained_va = ARG(3);
        int allowed_changes = (int32_t)ARG(4);
        SDL_AudioSpec desired, obtained;
        memset(&desired, 0, sizeof(desired));
        memset(&obtained, 0, sizeof(obtained));
        if (desired_va != 0) memcpy(&desired, ctx->ops.host_ptr(vm, desired_va, sizeof(SDL_AudioSpec), 0, pc), sizeof(SDL_AudioSpec));
        uint64_t guest_cb_pc = (uint64_t)(uintptr_t)desired.callback;
        uint64_t guest_userdata = (uint64_t)(uintptr_t)desired.userdata;
        AudioSlot *slot = NULL;
        for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_AUDIO; ++i) {
            if (!ctx->audio[i].active) { slot = &ctx->audio[i]; break; }
        }
        if (!slot) {
            SDL_LOGE("SDL_OpenAudioDevice: max audio slots exhausted");
            abi_ret_u32(vm, 0);
        } else {
            SDL_AudioSpec host_desired = desired;
            slot->owner = ctx; slot->vm = vm; slot->paused = 1; slot->is_win64 = is_win64;
            if (guest_cb_pc != 0) {
                slot->guest_thread = pthread_self();
                slot->guest_cb_pc = guest_cb_pc;
                slot->guest_userdata = guest_userdata;
                slot->has_callback = 1;
                host_desired.callback = chimera_sdl2_audio_trampoline;
                host_desired.userdata = slot;
            } else {
                slot->has_callback = 0;
                host_desired.callback = NULL;
                host_desired.userdata = NULL;
            }
            SDL_AudioDeviceID dev = SDL_OpenAudioDevice(dn, iscapture, desired_va ? &host_desired : NULL, &obtained, allowed_changes);
            if (dev != 0) {
                slot->active = 1; slot->dev = dev; slot->silence = obtained.silence;
                slot->chunk_len = obtained.size ? obtained.size : 4096U;
                if (guest_cb_pc != 0) {
                    uint32_t cap = slot->chunk_len * 8U;
                    if (cap < CHIMERA_SDL2_RING_CAP) cap = CHIMERA_SDL2_RING_CAP;
                    pthread_mutex_lock(&slot->mu);
                    slot->ring = (uint8_t *)calloc(1, cap);
                    slot->ring_cap = slot->ring ? cap : 0;
                    slot->ring_r = slot->ring_w = slot->ring_avail = 0;
                    pthread_mutex_unlock(&slot->mu);
                    slot->guest_stream_va = ctx->ops.alloc_arena(vm, slot->chunk_len > 65536U ? slot->chunk_len : 65536U, 16);
                }
                if (obtained_va != 0) {
                    SDL_AudioSpec guest_obt = obtained;
                    guest_obt.callback = (SDL_AudioCallback)(uintptr_t)guest_cb_pc;
                    guest_obt.userdata = (void *)(uintptr_t)guest_userdata;
                    memcpy(ctx->ops.host_ptr(vm, obtained_va, sizeof(SDL_AudioSpec), 1, pc), &guest_obt, sizeof(SDL_AudioSpec));
                }
            } else {
                slot->has_callback = 0; slot->guest_cb_pc = 0;
            }
            abi_ret_u32(vm, (uint32_t)dev);
        }
    } else if (strcmp(sym, "SDL_CloseAudioDevice") == 0) {
        SDL_AudioDeviceID dev = (SDL_AudioDeviceID)ARG(0);
        AudioSlot *slot = find_audio_slot(ctx, dev);
        if (slot) close_audio_slot_locked(slot);
        else if (dev != 0) SDL_CloseAudioDevice(dev);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_PauseAudioDevice") == 0) {
        SDL_AudioDeviceID dev = (SDL_AudioDeviceID)ARG(0);
        int pause_on = (int32_t)ARG(1);
        AudioSlot *slot = find_audio_slot(ctx, dev);
        if (slot) slot->paused = (pause_on != 0);
        if (!pause_on) chimera_sdl2_pump_audio(vm);
        SDL_PauseAudioDevice(dev, pause_on);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_QueueAudio") == 0) {
        SDL_AudioDeviceID dev = (SDL_AudioDeviceID)ARG(0);
        Uint32 len = (Uint32)ARG(2);
        const void *data = (len > 0) ? ctx->ops.host_ptr(vm, ARG(1), len, 0, pc) : NULL;
        abi_ret_i32(vm, SDL_QueueAudio(dev, data, len));
    } else if (strcmp(sym, "SDL_GetQueuedAudioSize") == 0) {
        abi_ret_u32(vm, SDL_GetQueuedAudioSize((SDL_AudioDeviceID)ARG(0)));
    } else if (strcmp(sym, "SDL_ClearQueuedAudio") == 0) {
        SDL_ClearQueuedAudio((SDL_AudioDeviceID)ARG(0));
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_LockAudioDevice") == 0) {
        SDL_LockAudioDevice((SDL_AudioDeviceID)ARG(0));
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_UnlockAudioDevice") == 0) {
        SDL_UnlockAudioDevice((SDL_AudioDeviceID)ARG(0));
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_LoadWAV_RW") == 0) {
        uint64_t src_va = ARG(0);
        SDL_RWops *src = unwrap_rwops(ctx, src_va);
        int freesrc = (int32_t)ARG(1);
        uint64_t spec_va = ARG(2), buf_ptr_va = ARG(3), len_ptr_va = ARG(4);
        SDL_AudioSpec spec;
        memset(&spec, 0, sizeof(spec));
        Uint8 *wav_buf = NULL;
        Uint32 wav_len = 0;
        SDL_AudioSpec *res = src ? SDL_LoadWAV_RW(src, freesrc, &spec, &wav_buf, &wav_len) : NULL;
        if (freesrc && src_va) untrack_rwops(ctx, vm, src_va);
        if (res && wav_buf) {
            track_host_alloc(ctx, vm, (uint64_t)(uintptr_t)wav_buf, wav_len, CHIMERA_PF_R, CHIMERA_TAG_SDL_WAVBUF, 1);
            if (spec_va != 0) memcpy(ctx->ops.host_ptr(vm, spec_va, sizeof(SDL_AudioSpec), 1, pc), &spec, sizeof(SDL_AudioSpec));
            if (buf_ptr_va != 0) { uint64_t bva = (uint64_t)(uintptr_t)wav_buf; memcpy(ctx->ops.host_ptr(vm, buf_ptr_va, sizeof(uint64_t), 1, pc), &bva, sizeof(uint64_t)); }
            if (len_ptr_va != 0) memcpy(ctx->ops.host_ptr(vm, len_ptr_va, sizeof(Uint32), 1, pc), &wav_len, sizeof(Uint32));
            abi_ret_u64(vm, spec_va);
        } else {
            abi_ret_u64(vm, 0);
        }
    } else if (strcmp(sym, "SDL_FreeWAV") == 0) {
        uint64_t buf_va = ARG(0);
        if (buf_va != 0 && untrack_host_alloc(ctx, vm, buf_va, 1)) SDL_FreeWAV((Uint8 *)(uintptr_t)buf_va);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_MixAudio") == 0) {
        Uint32 len = (Uint32)ARG(2);
        if (len > 0) {
            Uint8 *dst = (Uint8 *)ctx->ops.host_ptr(vm, ARG(0), len, 1, pc);
            const Uint8 *src = (const Uint8 *)ctx->ops.host_ptr(vm, ARG(1), len, 0, pc);
            SDL_MixAudio(dst, src, len, (int32_t)ARG(3));
        }
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_BuildAudioCVT") == 0) {
        uint64_t cvt_va = ARG(0);
        SDL_AudioCVT cvt;
        memset(&cvt, 0, sizeof(cvt));
        int rc = SDL_BuildAudioCVT(&cvt, (SDL_AudioFormat)ARG(1), (Uint8)ARG(2), (int32_t)ARG(3),
                                   (SDL_AudioFormat)ARG(4), (Uint8)ARG(5), (int32_t)ARG(6));
        if (cvt_va) memcpy(ctx->ops.host_ptr(vm, cvt_va, sizeof(SDL_AudioCVT), 1, pc), &cvt, sizeof(SDL_AudioCVT));
        abi_ret_i32(vm, rc);
    } else if (strcmp(sym, "SDL_ConvertAudio") == 0) {
        uint64_t cvt_va = ARG(0);
        SDL_AudioCVT cvt;
        if (!cvt_va) { abi_ret_i32(vm, -1); }
        else {
            memcpy(&cvt, ctx->ops.host_ptr(vm, cvt_va, sizeof(SDL_AudioCVT), 0, pc), sizeof(SDL_AudioCVT));
            uint64_t gbuf_va = (uint64_t)(uintptr_t)cvt.buf;
            size_t total_len = (size_t)cvt.len * (size_t)(cvt.len_mult > 0 ? cvt.len_mult : 1);
            cvt.buf = (gbuf_va && total_len > 0) ? (Uint8 *)ctx->ops.host_ptr(vm, gbuf_va, total_len, 1, pc) : NULL;
            int rc = cvt.buf ? SDL_ConvertAudio(&cvt) : -1;
            cvt.buf = (Uint8 *)(uintptr_t)gbuf_va;
            memcpy(ctx->ops.host_ptr(vm, cvt_va, sizeof(SDL_AudioCVT), 1, pc), &cvt, sizeof(SDL_AudioCVT));
            abi_ret_i32(vm, rc);
        }
#if CHIMERA_HAS_SDL_MIXER
    /* ---------- Live Audio: Official SDL2_mixer (release-2.8.1) ---------- */
    } else if (strcmp(sym, "Mix_Init") == 0) {
        int rc = Mix_Init((int32_t)ARG(0));
        SDL_LOGI("Mix_Init(0x%x) -> 0x%x", (unsigned)ARG(0), (unsigned)rc);
        abi_ret_i32(vm, rc);
    } else if (strcmp(sym, "Mix_Quit") == 0) {
        Mix_Quit();
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "Mix_OpenAudioDevice") == 0) {
        char dev[256];
        const char *dn = copy_cstr_opt(ctx, vm, ARG(4), dev, sizeof(dev), pc);
        int rc = Mix_OpenAudioDevice((int32_t)ARG(0), (Uint16)ARG(1), (int32_t)ARG(2),
                                     (int32_t)ARG(3), dn, (int32_t)ARG(5));
        SDL_LOGI("Mix_OpenAudioDevice(freq=%d, fmt=0x%x, ch=%d, chunk=%d) -> %d",
                 (int32_t)ARG(0), (unsigned)(Uint16)ARG(1), (int32_t)ARG(2), (int32_t)ARG(3), rc);
        abi_ret_i32(vm, rc);
    } else if (strcmp(sym, "Mix_CloseAudio") == 0) {
        Mix_CloseAudio();
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "Mix_QuerySpec") == 0) {
        uint64_t f_va = ARG(0), fmt_va = ARG(1), ch_va = ARG(2);
        int freq = 0, ch = 0; Uint16 fmt = 0;
        int rc = Mix_QuerySpec(&freq, &fmt, &ch);
        if (f_va) memcpy(ctx->ops.host_ptr(vm, f_va, 4, 1, pc), &freq, 4);
        if (fmt_va) memcpy(ctx->ops.host_ptr(vm, fmt_va, 2, 1, pc), &fmt, 2);
        if (ch_va) memcpy(ctx->ops.host_ptr(vm, ch_va, 4, 1, pc), &ch, 4);
        abi_ret_i32(vm, rc);
    } else if (strcmp(sym, "Mix_AllocateChannels") == 0) {
        abi_ret_i32(vm, Mix_AllocateChannels((int32_t)ARG(0)));
    } else if (strcmp(sym, "Mix_LoadWAV") == 0) {
        char path[PATH_MAX], resolved[PATH_MAX];
        const char *p = copy_cstr_opt(ctx, vm, ARG(0), path, sizeof(path), pc);
        Mix_Chunk *chunk = NULL;
        if (p) {
            resolve_file_with_fallback(ctx, p, resolved, sizeof(resolved));
            chunk = Mix_LoadWAV(resolved);
        }
        abi_ret_ptr(vm, chunk);
    } else if (strcmp(sym, "Mix_LoadWAV_RW") == 0) {
        uint64_t rw_va = ARG(0);
        SDL_RWops *rw = unwrap_rwops(ctx, rw_va);
        int freesrc = (int32_t)ARG(1);
        Mix_Chunk *chunk = rw ? Mix_LoadWAV_RW(rw, freesrc) : NULL;
        if (freesrc && rw_va) untrack_rwops(ctx, vm, rw_va);
        abi_ret_ptr(vm, chunk);
    } else if (strcmp(sym, "Mix_QuickLoad_RAW") == 0) {
        uint64_t mem_va = ARG(0);
        Uint32 len = (Uint32)ARG(1);
        Uint8 *mem = (mem_va && len > 0) ? (Uint8 *)ctx->ops.host_ptr(vm, mem_va, len, 0, pc) : NULL;
        abi_ret_ptr(vm, mem ? Mix_QuickLoad_RAW(mem, len) : NULL);
    } else if (strcmp(sym, "Mix_FreeChunk") == 0) {
        Mix_Chunk *c = (Mix_Chunk *)(uintptr_t)ARG(0);
        if (c) Mix_FreeChunk(c);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "Mix_LoadMUS") == 0) {
        char path[PATH_MAX], resolved[PATH_MAX];
        const char *p = copy_cstr_opt(ctx, vm, ARG(0), path, sizeof(path), pc);
        Mix_Music *mus = NULL;
        if (p) {
            resolve_file_with_fallback(ctx, p, resolved, sizeof(resolved));
            mus = Mix_LoadMUS(resolved);
        }
        abi_ret_ptr(vm, mus);
    } else if (strcmp(sym, "Mix_LoadMUS_RW") == 0) {
        uint64_t rw_va = ARG(0);
        SDL_RWops *rw = unwrap_rwops(ctx, rw_va);
        int freesrc = (int32_t)ARG(1);
        Mix_Music *mus = rw ? Mix_LoadMUS_RW(rw, freesrc) : NULL;
        if (freesrc && rw_va) untrack_rwops(ctx, vm, rw_va);
        abi_ret_ptr(vm, mus);
    } else if (strcmp(sym, "Mix_FreeMusic") == 0) {
        Mix_Music *m = (Mix_Music *)(uintptr_t)ARG(0);
        if (m) Mix_FreeMusic(m);
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "Mix_PlayChannel") == 0) {
        abi_ret_i32(vm, Mix_PlayChannel((int32_t)ARG(0), (Mix_Chunk *)(uintptr_t)ARG(1), (int32_t)ARG(2)));
    } else if (strcmp(sym, "Mix_HaltChannel") == 0) {
        abi_ret_i32(vm, Mix_HaltChannel((int32_t)ARG(0)));
    } else if (strcmp(sym, "Mix_Pause") == 0) {
        Mix_Pause((int32_t)ARG(0));
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "Mix_Resume") == 0) {
        Mix_Resume((int32_t)ARG(0));
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "Mix_Playing") == 0) {
        abi_ret_i32(vm, Mix_Playing((int32_t)ARG(0)));
    } else if (strcmp(sym, "Mix_Volume") == 0) {
        abi_ret_i32(vm, Mix_Volume((int32_t)ARG(0), (int32_t)ARG(1)));
    } else if (strcmp(sym, "Mix_PlayMusic") == 0) {
        abi_ret_i32(vm, Mix_PlayMusic((Mix_Music *)(uintptr_t)ARG(0), (int32_t)ARG(1)));
    } else if (strcmp(sym, "Mix_HaltMusic") == 0) {
        abi_ret_i32(vm, Mix_HaltMusic());
    } else if (strcmp(sym, "Mix_PauseMusic") == 0) {
        Mix_PauseMusic();
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "Mix_ResumeMusic") == 0) {
        Mix_ResumeMusic();
        abi_ret_u64(vm, 0);
    } else if (strcmp(sym, "Mix_PausedMusic") == 0) {
        abi_ret_i32(vm, Mix_PausedMusic());
    } else if (strcmp(sym, "Mix_PlayingMusic") == 0) {
        abi_ret_i32(vm, Mix_PlayingMusic());
    } else if (strcmp(sym, "Mix_VolumeMusic") == 0) {
        abi_ret_i32(vm, Mix_VolumeMusic((int32_t)ARG(0)));
    } else if (strcmp(sym, "Mix_SetPosition") == 0) {
        abi_ret_i32(vm, Mix_SetPosition((int32_t)ARG(0), (Sint16)ARG(1), (Uint8)ARG(2)));
    } else if (strcmp(sym, "Mix_RegisterEffect") == 0) {
        int chan = (int32_t)ARG(0);
        uint64_t f_pc = ARG(1), d_pc = ARG(2), uarg = ARG(3);
        MixEffectSlot *slot = NULL;
        for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_EFFECTS; ++i) {
            if (!ctx->mix_effects[i].active) { slot = &ctx->mix_effects[i]; break; }
        }
        if (!slot) {
            abi_ret_i32(vm, 0);
        } else {
            slot->active = 1;
            slot->channel = chan;
            slot->is_win64 = is_win64;
            slot->vm = vm;
            slot->owner = ctx;
            slot->guest_thread = pthread_self();
            slot->guest_effect_pc = f_pc;
            slot->guest_done_pc = d_pc;
            slot->guest_arg = uarg;
            if (!slot->guest_buf_va) {
                slot->guest_buf_cap = 32768U;
                slot->guest_buf_va = ctx->ops.alloc_arena(vm, slot->guest_buf_cap, 16);
            }
            int rc = Mix_RegisterEffect(chan, chimera_mix_effect_trampoline,
                                        d_pc ? chimera_mix_effect_done_trampoline : NULL, slot);
            if (!rc) slot->active = 0;
            abi_ret_i32(vm, rc);
        }
#endif
    } else {
        return 0;
    }

#undef ARG

    if (is_win64 && ctx->ops.shadow_pop) {
        uint64_t expected_sp = vm->regs[CHIMERA_REG_RSP][0];
        (void)ctx->ops.shadow_pop(vm, expected_sp, pc);
    }
    *next_pc_out = ctx->ops.pop64(vm, CHIMERA_REG_RSP, pc);
    return 1;
}

__attribute__((visibility("default")))
int chimera_host_com_dispatch(ChimeraVm *vm, uint64_t stub_va, uint64_t pc, uint64_t *next_pc_out) {
    if (!vm || !next_pc_out) return 0;
    if (stub_va < CHIMERA_SDL_RW_STUB_BASE || stub_va >= CHIMERA_SDL_RW_STUB_END) return 0;
    ChimeraSdl2Ctx *ctx = get_ctx(vm);
    if (!ctx || !ctx->ops_ready) return 0;
    ctx->last_vm = vm;

    const int is_win64 = 1;
    const uint64_t rsp = vm->regs[CHIMERA_REG_RSP][0];
    uint64_t rw_va = abi_arg_u64(ctx, vm, is_win64, 0, rsp, pc);
    SDL_RWops *rw = unwrap_rwops(ctx, rw_va);

    switch (stub_va) {
        case CHIMERA_SDL_RW_STUB_SIZE:
            abi_ret_u64(vm, rw ? (uint64_t)SDL_RWsize(rw) : (uint64_t)-1);
            break;
        case CHIMERA_SDL_RW_STUB_SEEK:
            abi_ret_u64(vm, rw ? (uint64_t)SDL_RWseek(rw,
                                                     (Sint64)abi_arg_u64(ctx, vm, is_win64, 1, rsp, pc),
                                                     (int32_t)abi_arg_u64(ctx, vm, is_win64, 2, rsp, pc))
                               : (uint64_t)-1);
            break;
        case CHIMERA_SDL_RW_STUB_READ: {
            uint64_t ptr_va = abi_arg_u64(ctx, vm, is_win64, 1, rsp, pc);
            size_t sz = (size_t)abi_arg_u64(ctx, vm, is_win64, 2, rsp, pc);
            size_t maxnum = (size_t)abi_arg_u64(ctx, vm, is_win64, 3, rsp, pc);
            size_t total = (sz != 0 && maxnum > SIZE_MAX / sz) ? 0 : (sz * maxnum);
            void *dst = (ptr_va && total > 0) ? ctx->ops.host_ptr(vm, ptr_va, total, 1, pc) : NULL;
            abi_ret_u64(vm, (rw && dst) ? (uint64_t)SDL_RWread(rw, dst, sz, maxnum) : 0ULL);
            break;
        }
        case CHIMERA_SDL_RW_STUB_WRITE: {
            uint64_t ptr_va = abi_arg_u64(ctx, vm, is_win64, 1, rsp, pc);
            size_t sz = (size_t)abi_arg_u64(ctx, vm, is_win64, 2, rsp, pc);
            size_t num = (size_t)abi_arg_u64(ctx, vm, is_win64, 3, rsp, pc);
            size_t total = (sz != 0 && num > SIZE_MAX / sz) ? 0 : (sz * num);
            const void *src = (ptr_va && total > 0) ? ctx->ops.host_ptr(vm, ptr_va, total, 0, pc) : NULL;
            abi_ret_u64(vm, (rw && src) ? (uint64_t)SDL_RWwrite(rw, src, sz, num) : 0ULL);
            break;
        }
        case CHIMERA_SDL_RW_STUB_CLOSE: {
            int rc = rw ? SDL_RWclose(rw) : -1;
            if (rw_va) untrack_rwops(ctx, vm, rw_va);
            abi_ret_i32(vm, rc);
            break;
        }
        default:
            return 0;
    }

    if (ctx->ops.shadow_pop) {
        (void)ctx->ops.shadow_pop(vm, rsp, pc);
    }
    *next_pc_out = ctx->ops.pop64(vm, CHIMERA_REG_RSP, pc);
    return 1;
}

#ifdef CHIMERA_SDL2_PROVIDE_HOST_THUNK
__attribute__((weak))
extern int chimera_linux_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out);
__attribute__((weak))
extern int chimera_win32_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out);

int chimera_host_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out) {
    if (!vm || !stub || !next_pc_out) return 0;
    if (stub->abi == CHIMERA_ABI_WIN64) {
        if (chimera_win32_thunk && chimera_win32_thunk(vm, stub, pc, next_pc_out)) return 1;
        if (chimera_sdl2_thunk(vm, stub, pc, next_pc_out)) return 1;
        return 0;
    }
    if (chimera_sdl2_thunk(vm, stub, pc, next_pc_out)) return 1;
    if (chimera_linux_thunk && chimera_linux_thunk(vm, stub, pc, next_pc_out)) return 1;
    return 0;
}
#endif
