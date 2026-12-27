/* Canopus v2.4 Android SDL2 native bridge implementation.
 *
 * Bridges all 31 SDL2 symbols imported by Jake Besworth's Naquadah Asteroids
 * (`star` x86-64 Linux ELF) plus 11 SDL2 audio symbols (including a
 * thread-safe guest callback trampoline via chimera_guest_call_sysv) to
 * genuine ARM64 libSDL2.so (release-2.32.2).
 */
#define _POSIX_C_SOURCE 200809L

#include "chimera_sdl2_bridge.h"

#include <SDL.h>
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

/* LP64 layout parity checks against x86-64 System V SDL2 2.x ABI. */
_Static_assert(sizeof(SDL_Event) == 56, "SDL_Event must be 56 bytes on LP64");
_Static_assert(sizeof(SDL_Rect) == 16, "SDL_Rect must be 16 bytes on LP64");
_Static_assert(sizeof(SDL_Point) == 8, "SDL_Point must be 8 bytes on LP64");
_Static_assert(offsetof(SDL_Surface, format) == 8, "SDL_Surface.format offset mismatch");
_Static_assert(sizeof(SDL_AudioSpec) == 32, "SDL_AudioSpec must be 32 bytes on LP64");
_Static_assert(SDL_NUM_SCANCODES == 512, "SDL_NUM_SCANCODES expected to be 512");

#define CHIMERA_SDL2_MAX_SURFACES  256U
#define CHIMERA_SDL2_MAX_RWOPS     64U
#define CHIMERA_SDL2_MAX_HOSTALLOC 128U
#define CHIMERA_SDL2_MAX_AUDIO     8U
#define CHIMERA_SDL2_ERR_BUF_SIZE  1024U
#define CHIMERA_SDL2_RING_CAP      (128U * 1024U)

typedef struct {
    int in_use;
    SDL_Surface *surf;
    SDL_PixelFormat *fmt;
    SDL_Palette *pal;
    SDL_Color *colors;
    void *pixels;
} TrackedSurface;

typedef struct {
    int in_use;
    SDL_RWops *rw;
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

struct ChimeraSdl2Ctx {
    uint32_t magic;
    pthread_mutex_t mu;
    char asset_dir[PATH_MAX];
    int gl_msaa_requested;
    int presented_once;
    uint64_t present_count;
    uint64_t guest_keystate_va;
    uint64_t guest_err_va;
    uint64_t last_basepath_va;
    ChimeraVm *last_vm;
    ChimeraSdl2RtOps ops;
    int ops_ready;
    TrackedSurface surfaces[CHIMERA_SDL2_MAX_SURFACES];
    TrackedRwops rwops[CHIMERA_SDL2_MAX_RWOPS];
    TrackedHostAlloc host_allocs[CHIMERA_SDL2_MAX_HOSTALLOC];
    AudioSlot audio[CHIMERA_SDL2_MAX_AUDIO];
};

static pthread_mutex_t g_fallback_mu = PTHREAD_MUTEX_INITIALIZER;
static ChimeraSdl2Ctx *g_fallback_ctx = NULL;

static void init_default_ops(ChimeraSdl2Ctx *ctx) {
#ifndef CHIMERA_SDL2_DYNAMIC_RT
    ctx->ops.pop64 = chimera_rt_pop64;
    ctx->ops.register_host_region = chimera_rt_register_host_region;
    ctx->ops.unregister_host_region = chimera_rt_unregister_host_region;
    ctx->ops.host_ptr = chimera_rt_host_ptr;
    ctx->ops.alloc_arena = chimera_rt_alloc_arena;
    ctx->ops.copy_cstr = chimera_rt_copy_cstr;
    ctx->ops.guest_call_sysv = chimera_guest_call_sysv;
    ctx->ops_ready = 1;
#else
    (void)ctx;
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
    ops.register_host_region = (int (*)(ChimeraVm *, uint64_t, uint64_t, uint8_t, uint16_t))dlsym(guest_dl_handle, "chimera_rt_register_host_region");
    ops.unregister_host_region = (void (*)(ChimeraVm *, uint64_t))dlsym(guest_dl_handle, "chimera_rt_unregister_host_region");
    ops.host_ptr = (uint8_t *(*)(ChimeraVm *, uint64_t, uint64_t, int, uint64_t))dlsym(guest_dl_handle, "chimera_rt_host_ptr");
    ops.alloc_arena = (uint64_t (*)(ChimeraVm *, uint64_t, uint64_t))dlsym(guest_dl_handle, "chimera_rt_alloc_arena");
    ops.copy_cstr = (char *(*)(ChimeraVm *, uint64_t, char *, size_t, uint64_t))dlsym(guest_dl_handle, "chimera_rt_copy_cstr");
    ops.guest_call_sysv = (int64_t (*)(ChimeraVm *, uint64_t, int, const uint64_t *))dlsym(guest_dl_handle, "chimera_guest_call_sysv");
    chimera_sdl2_bind_ops(ctx, &ops);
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

static inline uint64_t sysv_arg(const ChimeraVm *vm, int idx) {
    static const int MAP[6] = {
        CHIMERA_REG_RDI, CHIMERA_REG_RSI, CHIMERA_REG_RDX,
        CHIMERA_REG_RCX, CHIMERA_REG_R8,  CHIMERA_REG_R9
    };
    return (idx >= 0 && idx < 6) ? vm->regs[MAP[idx]][0] : 0;
}

static inline double sysv_fp_arg_f64(const ChimeraVm *vm, int idx) {
    double d = 0.0;
    if (idx >= 0 && idx < 8) memcpy(&d, vm->vregs[idx], sizeof(double));
    return d;
}

static inline void sysv_ret_u64(ChimeraVm *vm, uint64_t val) {
    vm->regs[CHIMERA_REG_RAX][0] = val;
    vm->regs[CHIMERA_REG_RAX][1] = ~0ULL;
}
static inline void sysv_ret_i32(ChimeraVm *vm, int32_t val) { sysv_ret_u64(vm, (uint64_t)(int64_t)val); }
static inline void sysv_ret_u32(ChimeraVm *vm, uint32_t val) { sysv_ret_u64(vm, (uint64_t)val); }
static inline void sysv_ret_ptr(ChimeraVm *vm, const void *ptr) { sysv_ret_u64(vm, (uint64_t)(uintptr_t)ptr); }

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

static void track_rwops(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, SDL_RWops *rw) {
    if (!rw) return;
    ctx->ops.register_host_region(vm, (uint64_t)(uintptr_t)rw, sizeof(SDL_RWops),
                                  CHIMERA_PF_R | CHIMERA_PF_W, CHIMERA_TAG_SDL_RWOPS);
    pthread_mutex_lock(&ctx->mu);
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_RWOPS; ++i) {
        if (!ctx->rwops[i].in_use) { ctx->rwops[i].in_use = 1; ctx->rwops[i].rw = rw; break; }
    }
    pthread_mutex_unlock(&ctx->mu);
}

static void untrack_rwops(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, SDL_RWops *rw) {
    if (!rw) return;
    ctx->ops.unregister_host_region(vm, (uint64_t)(uintptr_t)rw);
    pthread_mutex_lock(&ctx->mu);
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_RWOPS; ++i) {
        if (ctx->rwops[i].in_use && ctx->rwops[i].rw == rw) {
            ctx->rwops[i].in_use = 0; ctx->rwops[i].rw = NULL; break;
        }
    }
    pthread_mutex_unlock(&ctx->mu);
}

static void track_surface(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, SDL_Surface *surf) {
    if (!surf) return;
    SDL_PixelFormat *fmt = surf->format;
    SDL_Palette *pal = fmt ? fmt->palette : NULL;
    SDL_Color *colors = (pal && pal->ncolors > 0) ? pal->colors : NULL;
    void *pixels = (surf->pixels && surf->h > 0 && surf->pitch > 0) ? surf->pixels : NULL;
    ctx->ops.register_host_region(vm, (uint64_t)(uintptr_t)surf, sizeof(SDL_Surface),
                                  CHIMERA_PF_R | CHIMERA_PF_W, CHIMERA_TAG_SDL_SURFACE);
    if (fmt) ctx->ops.register_host_region(vm, (uint64_t)(uintptr_t)fmt, sizeof(SDL_PixelFormat),
                                           CHIMERA_PF_R, CHIMERA_TAG_SDL_FORMAT);
    if (pal) ctx->ops.register_host_region(vm, (uint64_t)(uintptr_t)pal, sizeof(SDL_Palette),
                                           CHIMERA_PF_R, CHIMERA_TAG_SDL_PALETTE);
    if (colors) ctx->ops.register_host_region(vm, (uint64_t)(uintptr_t)colors,
                                              (uint64_t)pal->ncolors * sizeof(SDL_Color),
                                              CHIMERA_PF_R, CHIMERA_TAG_SDL_COLORS);
    if (pixels) ctx->ops.register_host_region(vm, (uint64_t)(uintptr_t)pixels,
                                              (uint64_t)surf->h * (uint64_t)surf->pitch,
                                              CHIMERA_PF_R | CHIMERA_PF_W, CHIMERA_TAG_SDL_PIXELS);
    pthread_mutex_lock(&ctx->mu);
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_SURFACES; ++i) {
        if (!ctx->surfaces[i].in_use) {
            ctx->surfaces[i].in_use = 1;
            ctx->surfaces[i].surf = surf;
            ctx->surfaces[i].fmt = fmt;
            ctx->surfaces[i].pal = pal;
            ctx->surfaces[i].colors = colors;
            ctx->surfaces[i].pixels = pixels;
            break;
        }
    }
    pthread_mutex_unlock(&ctx->mu);
}

static void untrack_surface(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, SDL_Surface *surf) {
    if (!surf) return;
    SDL_PixelFormat *fmt = NULL;
    SDL_Palette *pal = NULL;
    SDL_Color *colors = NULL;
    void *pixels = NULL;
    int fmt_shared = 0, pal_shared = 0, col_shared = 0;
    pthread_mutex_lock(&ctx->mu);
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_SURFACES; ++i) {
        if (ctx->surfaces[i].in_use && ctx->surfaces[i].surf == surf) {
            fmt = ctx->surfaces[i].fmt;
            pal = ctx->surfaces[i].pal;
            colors = ctx->surfaces[i].colors;
            pixels = ctx->surfaces[i].pixels;
            memset(&ctx->surfaces[i], 0, sizeof(ctx->surfaces[i]));
            break;
        }
    }
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_SURFACES; ++i) {
        if (!ctx->surfaces[i].in_use) continue;
        if (fmt && ctx->surfaces[i].fmt == fmt) fmt_shared = 1;
        if (pal && ctx->surfaces[i].pal == pal) pal_shared = 1;
        if (colors && ctx->surfaces[i].colors == colors) col_shared = 1;
    }
    pthread_mutex_unlock(&ctx->mu);
    ctx->ops.unregister_host_region(vm, (uint64_t)(uintptr_t)surf);
    if (pixels) ctx->ops.unregister_host_region(vm, (uint64_t)(uintptr_t)pixels);
    if (fmt && !fmt_shared) ctx->ops.unregister_host_region(vm, (uint64_t)(uintptr_t)fmt);
    if (pal && !pal_shared) ctx->ops.unregister_host_region(vm, (uint64_t)(uintptr_t)pal);
    if (colors && !col_shared) ctx->ops.unregister_host_region(vm, (uint64_t)(uintptr_t)colors);
}

static void track_host_alloc(ChimeraSdl2Ctx *ctx, ChimeraVm *vm, uint64_t ptr, uint64_t len, uint8_t flags, uint16_t tag, int is_wav) {
    if (!ptr || !len) return;
    ctx->ops.register_host_region(vm, ptr, len, flags, tag);
    pthread_mutex_lock(&ctx->mu);
    for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_HOSTALLOC; ++i) {
        if (!ctx->host_allocs[i].in_use) {
            ctx->host_allocs[i].in_use = 1;
            ctx->host_allocs[i].ptr = ptr;
            ctx->host_allocs[i].is_wav = is_wav;
            break;
        }
    }
    pthread_mutex_unlock(&ctx->mu);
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
        (void)slot->owner->ops.guest_call_sysv(slot->vm, slot->guest_cb_pc, 3, args);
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
            (void)ctx->ops.guest_call_sysv(vm, slot->guest_cb_pc, 3, args);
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

int chimera_sdl2_has_symbol(const char *symbol) {
    static const char *const SYMS[] = {
        "SDL_Init", "SDL_Quit", "SDL_GL_SetAttribute",
        "SDL_CreateWindow", "SDL_DestroyWindow",
        "SDL_CreateRenderer", "SDL_DestroyRenderer",
        "SDL_RenderSetLogicalSize", "SDL_SetHint", "SDL_ShowCursor",
        "SDL_SetRenderDrawColor", "SDL_RenderClear", "SDL_RenderPresent",
        "SDL_RenderFillRect", "SDL_RenderCopyEx",
        "SDL_RWFromFile", "SDL_LoadBMP_RW", "SDL_FreeSurface",
        "SDL_SetColorKey", "SDL_MapRGB", "SDL_SetWindowIcon",
        "SDL_CreateTextureFromSurface", "SDL_DestroyTexture",
        "SDL_PollEvent", "SDL_PumpEvents", "SDL_GetKeyboardState",
        "SDL_GetTicks", "SDL_Delay", "SDL_GetBasePath", "SDL_GetError",
        "SDL_free",
        "SDL_OpenAudioDevice", "SDL_CloseAudioDevice", "SDL_PauseAudioDevice",
        "SDL_QueueAudio", "SDL_GetQueuedAudioSize", "SDL_ClearQueuedAudio",
        "SDL_LockAudioDevice", "SDL_UnlockAudioDevice",
        "SDL_LoadWAV_RW", "SDL_FreeWAV", "SDL_MixAudio",
        NULL
    };
    if (!symbol) return 0;
    for (int i = 0; SYMS[i]; ++i) {
        if (strcmp(symbol, SYMS[i]) == 0) return 1;
    }
    return 0;
}

static SDL_RWops *open_rw_with_fallback(ChimeraSdl2Ctx *ctx, const char *path, const char *mode) {
    SDL_RWops *rw = SDL_RWFromFile(path, mode);
    if (rw) return rw;
    if (path && path[0] != '/' && ctx->asset_dir[0] != '\0') {
        char joined[PATH_MAX];
        int n = snprintf(joined, sizeof(joined), "%s%s", ctx->asset_dir, path);
        if (n > 0 && (size_t)n < sizeof(joined)) {
            SDL_ClearError();
            rw = SDL_RWFromFile(joined, mode);
            if (rw) { SDL_LOGI("SDL_RWFromFile fallback opened %s", joined); return rw; }
        }
    }
    SDL_LOGW("SDL_RWFromFile(%s, %s) failed: %s", path ? path : "(null)", mode ? mode : "(null)", SDL_GetError());
    return NULL;
}

int chimera_sdl2_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out) {
    if (!vm || !stub || !stub->symbol || !next_pc_out) return 0;
    const char *sym = stub->symbol;
    if (strncmp(sym, "SDL_", 4) != 0 || !chimera_sdl2_has_symbol(sym)) return 0;

    ChimeraSdl2Ctx *ctx = get_ctx(vm);
    if (!ctx || !ctx->ops_ready) {
        SDL_LOGE("SDL2 bridge context not bound to ChimeraVm runtime helpers");
        return 0;
    }
    ctx->last_vm = vm;

    if (strcmp(sym, "SDL_Init") == 0) {
        Uint32 flags = (Uint32)sysv_arg(vm, 0);
        int rc = SDL_Init(flags);
        SDL_LOGI("SDL_Init(0x%x) -> %d%s%s", flags, rc, rc < 0 ? " err=" : "", rc < 0 ? SDL_GetError() : "");
        sysv_ret_i32(vm, rc);
    } else if (strcmp(sym, "SDL_Quit") == 0) {
        SDL_LOGI("SDL_Quit()");
        for (uint32_t i = 0; i < CHIMERA_SDL2_MAX_AUDIO; ++i) close_audio_slot_locked(&ctx->audio[i]);
        SDL_Quit();
        sysv_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_GL_SetAttribute") == 0) {
        SDL_GLattr attr = (SDL_GLattr)(int32_t)sysv_arg(vm, 0);
        int val = (int32_t)sysv_arg(vm, 1);
        if ((attr == SDL_GL_MULTISAMPLEBUFFERS || attr == SDL_GL_MULTISAMPLESAMPLES) && val > 0) ctx->gl_msaa_requested = 1;
        sysv_ret_i32(vm, SDL_GL_SetAttribute(attr, val));
    } else if (strcmp(sym, "SDL_CreateWindow") == 0) {
        char title[256];
        const char *t = copy_cstr_opt(ctx, vm, sysv_arg(vm, 0), title, sizeof(title), pc);
        int x = (int32_t)sysv_arg(vm, 1), y = (int32_t)sysv_arg(vm, 2);
        int w = (int32_t)sysv_arg(vm, 3), h = (int32_t)sysv_arg(vm, 4);
        Uint32 flags = (Uint32)sysv_arg(vm, 5);
        SDL_Window *win = SDL_CreateWindow(t ? t : "Canopus", x, y, w, h, flags);
        if (!win && ctx->gl_msaa_requested) {
            SDL_LOGW("SDL_CreateWindow failed with MSAA (%s); retrying without MSAA", SDL_GetError());
            SDL_ClearError();
            SDL_GL_SetAttribute(SDL_GL_MULTISAMPLEBUFFERS, 0);
            SDL_GL_SetAttribute(SDL_GL_MULTISAMPLESAMPLES, 0);
            win = SDL_CreateWindow(t ? t : "Canopus", x, y, w, h, flags);
        }
        SDL_LOGI("SDL_CreateWindow('%s', %d, %d, 0x%x) -> %p%s%s",
                 t ? t : "", w, h, flags, (void *)win, win ? "" : " err=", win ? "" : SDL_GetError());
        sysv_ret_ptr(vm, win);
    } else if (strcmp(sym, "SDL_DestroyWindow") == 0) {
        SDL_DestroyWindow((SDL_Window *)(uintptr_t)sysv_arg(vm, 0));
        sysv_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_CreateRenderer") == 0) {
        SDL_Window *win = (SDL_Window *)(uintptr_t)sysv_arg(vm, 0);
        int index = (int32_t)sysv_arg(vm, 1);
        Uint32 flags = (Uint32)sysv_arg(vm, 2);
        SDL_Renderer *r = SDL_CreateRenderer(win, index, flags);
        if (!r) { SDL_ClearError(); r = SDL_CreateRenderer(win, index, 0); }
        if (!r) { SDL_ClearError(); r = SDL_CreateRenderer(win, index, SDL_RENDERER_SOFTWARE); }
        SDL_LOGI("SDL_CreateRenderer(%p, %d, 0x%x) -> %p", (void *)win, index, flags, (void *)r);
        sysv_ret_ptr(vm, r);
    } else if (strcmp(sym, "SDL_DestroyRenderer") == 0) {
        SDL_DestroyRenderer((SDL_Renderer *)(uintptr_t)sysv_arg(vm, 0));
        sysv_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_RenderSetLogicalSize") == 0) {
        sysv_ret_i32(vm, SDL_RenderSetLogicalSize(
            (SDL_Renderer *)(uintptr_t)sysv_arg(vm, 0), (int32_t)sysv_arg(vm, 1), (int32_t)sysv_arg(vm, 2)));
    } else if (strcmp(sym, "SDL_SetHint") == 0) {
        char name[256], value[256];
        const char *n = copy_cstr_opt(ctx, vm, sysv_arg(vm, 0), name, sizeof(name), pc);
        const char *v = copy_cstr_opt(ctx, vm, sysv_arg(vm, 1), value, sizeof(value), pc);
        sysv_ret_i32(vm, (int32_t)SDL_SetHint(n ? n : "", v ? v : ""));
    } else if (strcmp(sym, "SDL_ShowCursor") == 0) {
        sysv_ret_i32(vm, SDL_ShowCursor((int32_t)sysv_arg(vm, 0)));
    } else if (strcmp(sym, "SDL_SetRenderDrawColor") == 0) {
        sysv_ret_i32(vm, SDL_SetRenderDrawColor(
            (SDL_Renderer *)(uintptr_t)sysv_arg(vm, 0),
            (Uint8)sysv_arg(vm, 1), (Uint8)sysv_arg(vm, 2), (Uint8)sysv_arg(vm, 3), (Uint8)sysv_arg(vm, 4)));
    } else if (strcmp(sym, "SDL_RenderClear") == 0) {
        sysv_ret_i32(vm, SDL_RenderClear((SDL_Renderer *)(uintptr_t)sysv_arg(vm, 0)));
    } else if (strcmp(sym, "SDL_RenderPresent") == 0) {
        SDL_RenderPresent((SDL_Renderer *)(uintptr_t)sysv_arg(vm, 0));
        ctx->present_count++;
        if (!ctx->presented_once) { ctx->presented_once = 1; SDL_LOGI("First frame presented via SDL_RenderPresent!"); }
        chimera_sdl2_pump_audio(vm);
        sysv_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_RenderFillRect") == 0) {
        SDL_Renderer *r = (SDL_Renderer *)(uintptr_t)sysv_arg(vm, 0);
        uint64_t rect_va = sysv_arg(vm, 1);
        SDL_Rect rect;
        const SDL_Rect *rp = NULL;
        if (rect_va != 0) {
            memcpy(&rect, ctx->ops.host_ptr(vm, rect_va, sizeof(SDL_Rect), 0, pc), sizeof(SDL_Rect));
            rp = &rect;
        }
        sysv_ret_i32(vm, SDL_RenderFillRect(r, rp));
    } else if (strcmp(sym, "SDL_RenderCopyEx") == 0) {
        SDL_Renderer *r = (SDL_Renderer *)(uintptr_t)sysv_arg(vm, 0);
        SDL_Texture *tex = (SDL_Texture *)(uintptr_t)sysv_arg(vm, 1);
        uint64_t src_va = sysv_arg(vm, 2), dst_va = sysv_arg(vm, 3);
        double angle = sysv_fp_arg_f64(vm, 0);
        uint64_t ctr_va = sysv_arg(vm, 4);
        SDL_RendererFlip flip = (SDL_RendererFlip)(int32_t)sysv_arg(vm, 5);
        SDL_Rect srcrect, dstrect;
        SDL_Point center;
        const SDL_Rect *sp = NULL, *dp = NULL;
        const SDL_Point *cp = NULL;
        if (src_va != 0) { memcpy(&srcrect, ctx->ops.host_ptr(vm, src_va, sizeof(SDL_Rect), 0, pc), sizeof(SDL_Rect)); sp = &srcrect; }
        if (dst_va != 0) { memcpy(&dstrect, ctx->ops.host_ptr(vm, dst_va, sizeof(SDL_Rect), 0, pc), sizeof(SDL_Rect)); dp = &dstrect; }
        if (ctr_va != 0) { memcpy(&center, ctx->ops.host_ptr(vm, ctr_va, sizeof(SDL_Point), 0, pc), sizeof(SDL_Point)); cp = &center; }
        sysv_ret_i32(vm, SDL_RenderCopyEx(r, tex, sp, dp, angle, cp, flip));
    } else if (strcmp(sym, "SDL_RWFromFile") == 0) {
        char path[PATH_MAX], mode[32];
        const char *p = copy_cstr_opt(ctx, vm, sysv_arg(vm, 0), path, sizeof(path), pc);
        const char *m = copy_cstr_opt(ctx, vm, sysv_arg(vm, 1), mode, sizeof(mode), pc);
        SDL_RWops *rw = open_rw_with_fallback(ctx, p ? p : "", m ? m : "rb");
        track_rwops(ctx, vm, rw);
        sysv_ret_ptr(vm, rw);
    } else if (strcmp(sym, "SDL_LoadBMP_RW") == 0) {
        SDL_RWops *src = (SDL_RWops *)(uintptr_t)sysv_arg(vm, 0);
        int freesrc = (int32_t)sysv_arg(vm, 1);
        SDL_Surface *surf = SDL_LoadBMP_RW(src, freesrc);
        if (freesrc && src) untrack_rwops(ctx, vm, src);
        if (surf) {
            track_surface(ctx, vm, surf);
            SDL_LOGI("SDL_LoadBMP_RW -> %p (%dx%d, format=%p)", (void *)surf, surf->w, surf->h, (void *)surf->format);
        } else {
            SDL_LOGW("SDL_LoadBMP_RW failed: %s", SDL_GetError());
        }
        sysv_ret_ptr(vm, surf);
    } else if (strcmp(sym, "SDL_FreeSurface") == 0) {
        SDL_Surface *surf = (SDL_Surface *)(uintptr_t)sysv_arg(vm, 0);
        if (surf) { untrack_surface(ctx, vm, surf); SDL_FreeSurface(surf); }
        sysv_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_SetColorKey") == 0) {
        sysv_ret_i32(vm, SDL_SetColorKey(
            (SDL_Surface *)(uintptr_t)sysv_arg(vm, 0), (int32_t)sysv_arg(vm, 1), (Uint32)sysv_arg(vm, 2)));
    } else if (strcmp(sym, "SDL_MapRGB") == 0) {
        const SDL_PixelFormat *fmt = (const SDL_PixelFormat *)ctx->ops.host_ptr(vm, sysv_arg(vm, 0), sizeof(SDL_PixelFormat), 0, pc);
        sysv_ret_u32(vm, SDL_MapRGB(fmt, (Uint8)sysv_arg(vm, 1), (Uint8)sysv_arg(vm, 2), (Uint8)sysv_arg(vm, 3)));
    } else if (strcmp(sym, "SDL_SetWindowIcon") == 0) {
        SDL_SetWindowIcon((SDL_Window *)(uintptr_t)sysv_arg(vm, 0), (SDL_Surface *)(uintptr_t)sysv_arg(vm, 1));
        sysv_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_CreateTextureFromSurface") == 0) {
        SDL_Texture *tex = SDL_CreateTextureFromSurface(
            (SDL_Renderer *)(uintptr_t)sysv_arg(vm, 0), (SDL_Surface *)(uintptr_t)sysv_arg(vm, 1));
        if (!tex) SDL_LOGW("SDL_CreateTextureFromSurface failed: %s", SDL_GetError());
        sysv_ret_ptr(vm, tex);
    } else if (strcmp(sym, "SDL_DestroyTexture") == 0) {
        SDL_DestroyTexture((SDL_Texture *)(uintptr_t)sysv_arg(vm, 0));
        sysv_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_PollEvent") == 0) {
        uint64_t ev_va = sysv_arg(vm, 0);
        SDL_Event ev;
        memset(&ev, 0, sizeof(ev));
        int rc = (ev_va != 0) ? SDL_PollEvent(&ev) : SDL_PollEvent(NULL);
        if (rc != 0 && ev_va != 0) {
            if ((ev.type == SDL_KEYDOWN || ev.type == SDL_KEYUP) && ev.key.keysym.sym == SDLK_AC_BACK) {
                ev.key.keysym.sym = SDLK_ESCAPE;
                ev.key.keysym.scancode = SDL_SCANCODE_ESCAPE;
            }
            memcpy(ctx->ops.host_ptr(vm, ev_va, sizeof(SDL_Event), 1, pc), &ev, sizeof(SDL_Event));
        }
        sync_keystate(ctx, vm, NULL, pc);
        chimera_sdl2_pump_audio(vm);
        sysv_ret_i32(vm, rc);
    } else if (strcmp(sym, "SDL_PumpEvents") == 0) {
        SDL_PumpEvents();
        sync_keystate(ctx, vm, NULL, pc);
        chimera_sdl2_pump_audio(vm);
        sysv_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_GetKeyboardState") == 0) {
        uint64_t numkeys_va = sysv_arg(vm, 0);
        int n = 0;
        sync_keystate(ctx, vm, &n, pc);
        if (numkeys_va != 0) {
            int32_t n32 = (int32_t)n;
            memcpy(ctx->ops.host_ptr(vm, numkeys_va, sizeof(int32_t), 1, pc), &n32, sizeof(int32_t));
        }
        sysv_ret_u64(vm, ctx->guest_keystate_va);
    } else if (strcmp(sym, "SDL_GetTicks") == 0) {
        sysv_ret_u32(vm, SDL_GetTicks());
    } else if (strcmp(sym, "SDL_Delay") == 0) {
        chimera_sdl2_pump_audio(vm);
        SDL_Delay((Uint32)sysv_arg(vm, 0));
        sysv_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_GetBasePath") == 0) {
        char base[PATH_MAX];
        base[0] = '\0';
        pthread_mutex_lock(&ctx->mu);
        if (ctx->asset_dir[0] != '\0') normalize_dir_slash(base, sizeof(base), ctx->asset_dir);
        pthread_mutex_unlock(&ctx->mu);
        if (base[0] == '\0') {
            const char *env_dir = getenv("CANOPUS_ASSET_DIR");
            if (env_dir && env_dir[0] != '\0') normalize_dir_slash(base, sizeof(base), env_dir);
        }
        if (base[0] == '\0') {
            char *sdl_bp = SDL_GetBasePath();
            if (sdl_bp) { normalize_dir_slash(base, sizeof(base), sdl_bp); SDL_free(sdl_bp); }
        }
#ifdef __ANDROID__
        if (base[0] == '\0') {
            const char *int_dir = SDL_AndroidGetInternalStoragePath();
            if (int_dir) normalize_dir_slash(base, sizeof(base), int_dir);
        }
#endif
        if (base[0] == '\0') {
            sysv_ret_u64(vm, 0);
        } else {
            size_t len = strlen(base) + 1;
            uint64_t va = ctx->ops.alloc_arena(vm, (uint64_t)len, 16);
            if (va != 0) {
                memcpy(ctx->ops.host_ptr(vm, va, (uint64_t)len, 1, pc), base, len);
                ctx->last_basepath_va = va;
                SDL_LOGI("SDL_GetBasePath() -> '%s' (guest 0x%llx)", base, (unsigned long long)va);
            }
            sysv_ret_u64(vm, va);
        }
    } else if (strcmp(sym, "SDL_GetError") == 0) {
        const char *err = SDL_GetError();
        if (!err) err = "";
        uint64_t va = ensure_arena_buf(ctx, vm, &ctx->guest_err_va, CHIMERA_SDL2_ERR_BUF_SIZE);
        if (va != 0) {
            uint8_t *dst = ctx->ops.host_ptr(vm, va, CHIMERA_SDL2_ERR_BUF_SIZE, 1, pc);
            size_t n = strlen(err);
            if (n >= CHIMERA_SDL2_ERR_BUF_SIZE) n = CHIMERA_SDL2_ERR_BUF_SIZE - 1;
            memcpy(dst, err, n);
            dst[n] = '\0';
        }
        sysv_ret_u64(vm, va);
    } else if (strcmp(sym, "SDL_free") == 0) {
        uint64_t mem_va = sysv_arg(vm, 0);
        if (mem_va != 0 && !is_in_arena(mem_va)) {
            if (untrack_host_alloc(ctx, vm, mem_va, -1)) SDL_free((void *)(uintptr_t)mem_va);
            else SDL_LOGW("SDL_free ignoring untracked pointer 0x%llx", (unsigned long long)mem_va);
        }
        sysv_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_OpenAudioDevice") == 0) {
        char devname[256];
        const char *dn = copy_cstr_opt(ctx, vm, sysv_arg(vm, 0), devname, sizeof(devname), pc);
        int iscapture = (int32_t)sysv_arg(vm, 1);
        uint64_t desired_va = sysv_arg(vm, 2), obtained_va = sysv_arg(vm, 3);
        int allowed_changes = (int32_t)sysv_arg(vm, 4);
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
            sysv_ret_u32(vm, 0);
        } else {
            SDL_AudioSpec host_desired = desired;
            slot->owner = ctx; slot->vm = vm; slot->paused = 1;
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
                SDL_LOGI("SDL_OpenAudioDevice -> dev=%u freq=%d ch=%u fmt=0x%x cb=0x%llx",
                         dev, obtained.freq, obtained.channels, obtained.format, (unsigned long long)guest_cb_pc);
            } else {
                SDL_LOGW("SDL_OpenAudioDevice failed: %s", SDL_GetError());
                slot->has_callback = 0; slot->guest_cb_pc = 0;
            }
            sysv_ret_u32(vm, (uint32_t)dev);
        }
    } else if (strcmp(sym, "SDL_CloseAudioDevice") == 0) {
        SDL_AudioDeviceID dev = (SDL_AudioDeviceID)sysv_arg(vm, 0);
        AudioSlot *slot = find_audio_slot(ctx, dev);
        if (slot) close_audio_slot_locked(slot);
        else if (dev != 0) SDL_CloseAudioDevice(dev);
        sysv_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_PauseAudioDevice") == 0) {
        SDL_AudioDeviceID dev = (SDL_AudioDeviceID)sysv_arg(vm, 0);
        int pause_on = (int32_t)sysv_arg(vm, 1);
        AudioSlot *slot = find_audio_slot(ctx, dev);
        if (slot) slot->paused = (pause_on != 0);
        if (!pause_on) chimera_sdl2_pump_audio(vm);
        SDL_PauseAudioDevice(dev, pause_on);
        sysv_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_QueueAudio") == 0) {
        SDL_AudioDeviceID dev = (SDL_AudioDeviceID)sysv_arg(vm, 0);
        Uint32 len = (Uint32)sysv_arg(vm, 2);
        const void *data = (len > 0) ? ctx->ops.host_ptr(vm, sysv_arg(vm, 1), len, 0, pc) : NULL;
        sysv_ret_i32(vm, SDL_QueueAudio(dev, data, len));
    } else if (strcmp(sym, "SDL_GetQueuedAudioSize") == 0) {
        sysv_ret_u32(vm, SDL_GetQueuedAudioSize((SDL_AudioDeviceID)sysv_arg(vm, 0)));
    } else if (strcmp(sym, "SDL_ClearQueuedAudio") == 0) {
        SDL_ClearQueuedAudio((SDL_AudioDeviceID)sysv_arg(vm, 0));
        sysv_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_LockAudioDevice") == 0) {
        SDL_LockAudioDevice((SDL_AudioDeviceID)sysv_arg(vm, 0));
        sysv_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_UnlockAudioDevice") == 0) {
        SDL_UnlockAudioDevice((SDL_AudioDeviceID)sysv_arg(vm, 0));
        sysv_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_LoadWAV_RW") == 0) {
        SDL_RWops *src = (SDL_RWops *)(uintptr_t)sysv_arg(vm, 0);
        int freesrc = (int32_t)sysv_arg(vm, 1);
        uint64_t spec_va = sysv_arg(vm, 2), buf_ptr_va = sysv_arg(vm, 3), len_ptr_va = sysv_arg(vm, 4);
        SDL_AudioSpec spec;
        memset(&spec, 0, sizeof(spec));
        Uint8 *wav_buf = NULL;
        Uint32 wav_len = 0;
        SDL_AudioSpec *res = SDL_LoadWAV_RW(src, freesrc, &spec, &wav_buf, &wav_len);
        if (freesrc && src) untrack_rwops(ctx, vm, src);
        if (res && wav_buf) {
            track_host_alloc(ctx, vm, (uint64_t)(uintptr_t)wav_buf, wav_len, CHIMERA_PF_R, CHIMERA_TAG_SDL_WAVBUF, 1);
            if (spec_va != 0) memcpy(ctx->ops.host_ptr(vm, spec_va, sizeof(SDL_AudioSpec), 1, pc), &spec, sizeof(SDL_AudioSpec));
            if (buf_ptr_va != 0) { uint64_t bva = (uint64_t)(uintptr_t)wav_buf; memcpy(ctx->ops.host_ptr(vm, buf_ptr_va, sizeof(uint64_t), 1, pc), &bva, sizeof(uint64_t)); }
            if (len_ptr_va != 0) memcpy(ctx->ops.host_ptr(vm, len_ptr_va, sizeof(Uint32), 1, pc), &wav_len, sizeof(Uint32));
            sysv_ret_u64(vm, spec_va);
        } else {
            sysv_ret_u64(vm, 0);
        }
    } else if (strcmp(sym, "SDL_FreeWAV") == 0) {
        uint64_t buf_va = sysv_arg(vm, 0);
        if (buf_va != 0) {
            if (untrack_host_alloc(ctx, vm, buf_va, 1)) SDL_FreeWAV((Uint8 *)(uintptr_t)buf_va);
            else SDL_LOGW("SDL_FreeWAV ignoring untracked buffer 0x%llx", (unsigned long long)buf_va);
        }
        sysv_ret_u64(vm, 0);
    } else if (strcmp(sym, "SDL_MixAudio") == 0) {
        Uint32 len = (Uint32)sysv_arg(vm, 2);
        if (len > 0) {
            Uint8 *dst = (Uint8 *)ctx->ops.host_ptr(vm, sysv_arg(vm, 0), len, 1, pc);
            const Uint8 *src = (const Uint8 *)ctx->ops.host_ptr(vm, sysv_arg(vm, 1), len, 0, pc);
            SDL_MixAudio(dst, src, len, (int32_t)sysv_arg(vm, 3));
        }
        sysv_ret_u64(vm, 0);
    } else {
        return 0;
    }

    *next_pc_out = ctx->ops.pop64(vm, CHIMERA_REG_RSP, pc);
    return 1;
}

#ifdef CHIMERA_SDL2_PROVIDE_HOST_THUNK
__attribute__((weak))
extern int chimera_linux_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out);

int chimera_host_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out) {
    if (chimera_sdl2_thunk(vm, stub, pc, next_pc_out)) return 1;
    if (chimera_linux_thunk && chimera_linux_thunk(vm, stub, pc, next_pc_out)) return 1;
    return 0;
}
#endif
