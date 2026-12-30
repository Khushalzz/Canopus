/*
 * Canopus V4 Headless SDL2 Graphics, Input & Audio Bridge (AArch64 / Linux)
 *
 * Overrides the weak `chimera_sdl2_thunk` in `runtime/linux/chimera_linux_dyn.c`
 * so genuine x86-64 SDL2 graphical games (such as the upstream `star` SDL2 game)
 * execute their real main loop, input handling, 2D software framebuffer rendering,
 * and audio callbacks/queuing natively on AArch64 without X11/Wayland/Android UI.
 *
 * Environment controls:
 *   CANOPUS_SDL_MAX_FRAMES=<N>   Emit SDL_QUIT after N rendered frames (default 12)
 *   CANOPUS_SDL_DUMP_PPM=<path>  Write final RGBA framebuffer as binary PPM (P6)
 *   CANOPUS_SDL_DUMP_WAV=<path>  Write captured PCM audio samples as RIFF WAV
 *   CANOPUS_SDL_BASE_PATH=<dir>  Directory returned by SDL_GetBasePath()
 */

#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

#include "chimera_vm.h"

#define CHIMERA_REG_RAX 0
#define CHIMERA_REG_RDI 7
#define CHIMERA_REG_RSI 6
#define CHIMERA_REG_RDX 2
#define CHIMERA_REG_RCX 1
#define CHIMERA_REG_R8  8
#define CHIMERA_REG_R9  9
#define CHIMERA_REG_RSP 4

#define SDL_HEADLESS_MAX_W 1280
#define SDL_HEADLESS_MAX_H 720
#define SDL_HEADLESS_MAX_SURFACES 4096
#define SDL_HEADLESS_MAX_TEXTURES 32768
#define SDL_HEADLESS_MAX_RWOPS 256

extern uint64_t chimera_win32_heap_alloc(ChimeraVm *vm, size_t size) __attribute__((weak));
extern uint64_t chimera_win32_heap_realloc(ChimeraVm *vm, uint64_t old_va, size_t new_size) __attribute__((weak));
extern void chimera_win32_heap_free(ChimeraVm *vm, uint64_t va) __attribute__((weak));
extern int chimera_win32_resolve_path(ChimeraVm *vm, const char *win_path, char *out, size_t out_sz) __attribute__((weak));
#define SDL_HEADLESS_KEYSTATE_LEN 512

typedef struct {
    int in_use;
    int w;
    int h;
    uint32_t format;
    int bytes_pp;
    uint32_t *pixels; /* canonical ABGR8888 (RGBA32: R=byte0,G=byte1,B=byte2,A=byte3) */
    int has_colorkey;
    uint32_t colorkey; /* canonical ABGR8888 RGB masked */
    uint64_t guest_va;
    uint64_t pix_va;
    size_t pix_cap;
    uint64_t fmt_va;
} HeadlessSurface;

typedef struct {
    int in_use;
    int w;
    int h;
    uint32_t format;
    int access;
    uint32_t *pixels; /* canonical ABGR8888 (RGBA32) */
    uint64_t guest_va;
    int blend_mode;
    uint8_t alpha_mod;
    uint8_t color_r, color_g, color_b;
} HeadlessTexture;

typedef struct {
    int in_use;
    FILE *fp;
    uint64_t mem_va;
    size_t mem_size;
    size_t mem_pos;
    uint64_t guest_va;
} HeadlessRwOps;

typedef struct HeadlessHeapHdr {
    size_t size;
    int in_use;
    struct HeadlessHeapHdr *next;
} HeadlessHeapHdr;

#define SDL_HEADLESS_FALLBACK_HEAP_SZ (64U * 1024U * 1024U)
#define SDL_HEADLESS_TAG_HEAP         0x5348U

typedef struct {
    int initialized;
    int width;
    int height;
    int logical_w;
    int logical_h;
    uint8_t draw_r, draw_g, draw_b, draw_a;
    int draw_blend_mode;
    int has_clip;
    int clip_x, clip_y, clip_w, clip_h;
    uint32_t *fb;
    uint32_t frame_count;
    uint32_t max_frames;
    uint32_t virtual_ticks;
    uint32_t draw_ops_total;
    uint32_t nonblack_pixels_last;
    uint64_t last_frame_hash;
    uint64_t first_frame_hash;
    uint32_t distinct_frame_hashes;
    int quit_sent;

    uint64_t window_va;
    uint64_t renderer_va;
    uint64_t keystate_va;
    uint64_t render_target_va;
    uint64_t audio_buf_va;
    uint64_t cursor_va;
    int audio_is_win64;
    uint64_t err_va;
    char err_msg[256];
    uint8_t keystate[SDL_HEADLESS_KEYSTATE_LEN];

    uint8_t *fallback_heap;
    HeadlessHeapHdr *fallback_heap_head;

    HeadlessSurface surfaces[SDL_HEADLESS_MAX_SURFACES];
    HeadlessTexture textures[SDL_HEADLESS_MAX_TEXTURES];
    HeadlessRwOps rwops[SDL_HEADLESS_MAX_RWOPS];

    /* Audio state */
    int audio_open;
    int audio_paused;
    int audio_freq;
    int audio_channels;
    uint64_t audio_callback_pc;
    uint64_t audio_userdata;
    uint8_t *audio_pcm;
    size_t audio_pcm_len;
    size_t audio_pcm_cap;
} HeadlessSdlState;

__attribute__((weak))
extern uint64_t chimera_rt_shadow_pop(ChimeraVm *vm, uint64_t expected_sp, uint64_t pc);

static HeadlessSdlState g_sdl;
static uint32_t g_mix_chunks_loaded = 0;
static uint32_t g_mix_music_loaded = 0;
static uint32_t g_mix_plays = 0;
static uint32_t g_mix_channels = 16;
static int g_mix_music_playing = 0;
static int g_mix_music_paused = 0;
static int g_mix_music_vol = 128;
static uint32_t g_sdl_tex_updates = 0;
static uint64_t g_sdl_str_va = 0;

static inline uint64_t sdl_arg_abi(ChimeraVm *vm, int is_win64, int idx, uint64_t rsp, uint64_t pc) {
    if (is_win64) {
        switch (idx) {
            case 0: return vm->regs[CHIMERA_REG_RCX][0];
            case 1: return vm->regs[CHIMERA_REG_RDX][0];
            case 2: return vm->regs[CHIMERA_REG_R8][0];
            case 3: return vm->regs[CHIMERA_REG_R9][0];
            default:
                return chimera_rt_load(vm, rsp + 0x28ULL + 8ULL * (uint64_t)(idx - 4), 8, pc);
        }
    }
    switch (idx) {
        case 0: return vm->regs[CHIMERA_REG_RDI][0];
        case 1: return vm->regs[CHIMERA_REG_RSI][0];
        case 2: return vm->regs[CHIMERA_REG_RDX][0];
        case 3: return vm->regs[CHIMERA_REG_RCX][0];
        case 4: return vm->regs[CHIMERA_REG_R8][0];
        case 5: return vm->regs[CHIMERA_REG_R9][0];
        default:
            return chimera_rt_load(vm, rsp + 8ULL * (uint64_t)(idx - 5), 8, pc);
    }
}

static uint64_t sdl_copy_str(ChimeraVm *vm, const char *s, uint64_t pc) {
    if (!g_sdl_str_va) g_sdl_str_va = chimera_rt_alloc_arena(vm, 256, 16);
    size_t n = strlen(s);
    if (n > 255) n = 255;
    for (size_t i = 0; i < n; i++) chimera_rt_store(vm, g_sdl_str_va + i, 1, (uint8_t)s[i], pc);
    chimera_rt_store(vm, g_sdl_str_va + n, 1, 0, pc);
    return g_sdl_str_va;
}

static inline void sdl_ret(ChimeraVm *vm, uint64_t v) {
    vm->regs[CHIMERA_REG_RAX][0] = v;
    vm->regs[CHIMERA_REG_RAX][1] = ~0ULL;
}

static void sdl_set_error(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_sdl.err_msg, sizeof(g_sdl.err_msg), fmt ? fmt : "", ap);
    va_end(ap);
}

static inline int sdl_is_in_arena(uint64_t va) {
    return va >= CHIMERA_ARENA_BASE && va < (CHIMERA_ARENA_BASE + CHIMERA_ARENA_SIZE);
}

static uint64_t sdl_fallback_alloc(ChimeraVm *vm, size_t size, int zero) {
    if (size == 0) size = 16;
    size_t req = (size + 15U) & ~(size_t)15U;
    if (!g_sdl.fallback_heap) {
        g_sdl.fallback_heap = (uint8_t *)calloc(1, SDL_HEADLESS_FALLBACK_HEAP_SZ);
        if (!g_sdl.fallback_heap) return 0ULL;
        if (chimera_rt_register_host_region(vm, (uint64_t)(uintptr_t)g_sdl.fallback_heap,
                                            SDL_HEADLESS_FALLBACK_HEAP_SZ,
                                            CHIMERA_PF_R | CHIMERA_PF_W, SDL_HEADLESS_TAG_HEAP) != 0) {
            free(g_sdl.fallback_heap);
            g_sdl.fallback_heap = NULL;
            return 0ULL;
        }
        g_sdl.fallback_heap_head = (HeadlessHeapHdr *)g_sdl.fallback_heap;
        g_sdl.fallback_heap_head->size = SDL_HEADLESS_FALLBACK_HEAP_SZ - sizeof(HeadlessHeapHdr);
        g_sdl.fallback_heap_head->in_use = 0;
        g_sdl.fallback_heap_head->next = NULL;
    }
    HeadlessHeapHdr *cur = g_sdl.fallback_heap_head;
    while (cur) {
        if (!cur->in_use && cur->size >= req) {
            size_t rem = cur->size - req;
            if (rem > sizeof(HeadlessHeapHdr) + 32U) {
                HeadlessHeapHdr *nxt = (HeadlessHeapHdr *)((uint8_t *)(cur + 1) + req);
                nxt->size = rem - sizeof(HeadlessHeapHdr);
                nxt->in_use = 0;
                nxt->next = cur->next;
                cur->next = nxt;
                cur->size = req;
            }
            cur->in_use = 1;
            void *p = (void *)(cur + 1);
            if (zero) memset(p, 0, size);
            return (uint64_t)(uintptr_t)p;
        }
        cur = cur->next;
    }
    return 0ULL;
}

static void sdl_fallback_free(uint64_t va) {
    if (!va || !g_sdl.fallback_heap) return;
    uint64_t base = (uint64_t)(uintptr_t)g_sdl.fallback_heap;
    if (va < base + sizeof(HeadlessHeapHdr) || va >= base + SDL_HEADLESS_FALLBACK_HEAP_SZ) return;
    HeadlessHeapHdr *h = ((HeadlessHeapHdr *)(uintptr_t)va) - 1;
    h->in_use = 0;
    HeadlessHeapHdr *cur = g_sdl.fallback_heap_head;
    while (cur && cur->next) {
        uint8_t *end = (uint8_t *)(cur + 1) + cur->size;
        if (!cur->in_use && !cur->next->in_use && end == (uint8_t *)cur->next) {
            cur->size += sizeof(HeadlessHeapHdr) + cur->next->size;
            cur->next = cur->next->next;
            continue;
        }
        cur = cur->next;
    }
}

static uint64_t sdl_fallback_realloc(ChimeraVm *vm, uint64_t old_va, size_t new_size) {
    if (!old_va) return sdl_fallback_alloc(vm, new_size, 0);
    if (new_size == 0) new_size = 16;
    uint64_t base = (uint64_t)(uintptr_t)g_sdl.fallback_heap;
    size_t old_sz = 0;
    if (g_sdl.fallback_heap && old_va >= base + sizeof(HeadlessHeapHdr) &&
        old_va < base + SDL_HEADLESS_FALLBACK_HEAP_SZ) {
        HeadlessHeapHdr *h = ((HeadlessHeapHdr *)(uintptr_t)old_va) - 1;
        old_sz = h->size;
        if (new_size <= old_sz) return old_va;
    }
    uint64_t nva = sdl_fallback_alloc(vm, new_size, 0);
    if (!nva) return 0ULL;
    if (old_sz > 0) {
        size_t copy_n = old_sz < new_size ? old_sz : new_size;
        memcpy((void *)(uintptr_t)nva, (const void *)(uintptr_t)old_va, copy_n);
    }
    sdl_fallback_free(old_va);
    return nva;
}

static uint64_t sdl_guest_alloc(ChimeraVm *vm, size_t size, int zero) {
    if (size == 0) size = 16;
    if (chimera_win32_heap_alloc) {
        return chimera_win32_heap_alloc(vm, size);
    }
    return sdl_fallback_alloc(vm, size, zero);
}

static uint64_t sdl_guest_realloc(ChimeraVm *vm, uint64_t old_va, size_t new_size, uint64_t pc) {
    if (new_size == 0) new_size = 16;
    if (old_va && sdl_is_in_arena(old_va)) {
        uint64_t nva = sdl_guest_alloc(vm, new_size, 0);
        if (nva) {
            uint64_t avail = (CHIMERA_ARENA_BASE + CHIMERA_ARENA_SIZE) - old_va;
            size_t copy_n = new_size < avail ? new_size : (size_t)avail;
            const uint8_t *src = chimera_rt_host_ptr(vm, old_va, copy_n, 0, pc);
            uint8_t *dst = chimera_rt_host_ptr(vm, nva, copy_n, 1, pc);
            if (src && dst) memcpy(dst, src, copy_n);
        }
        return nva;
    }
    if (chimera_win32_heap_realloc) {
        return chimera_win32_heap_realloc(vm, old_va, new_size);
    }
    return sdl_fallback_realloc(vm, old_va, new_size);
}

static void sdl_guest_free(ChimeraVm *vm, uint64_t va) {
    if (!va || sdl_is_in_arena(va)) return;
    if (chimera_win32_heap_free) {
        chimera_win32_heap_free(vm, va);
    } else {
        sdl_fallback_free(va);
    }
}

/* Pixel format helpers (internal canonical pixel is ABGR8888 / RGBA32: byte0=R,byte1=G,byte2=B,byte3=A). */
#define CANOPUS_SDL_FMT_ARGB8888 0x16362004U
#define CANOPUS_SDL_FMT_RGBA8888 0x16462004U
#define CANOPUS_SDL_FMT_ABGR8888 0x16762004U
#define CANOPUS_SDL_FMT_BGRA8888 0x16862004U
#define CANOPUS_SDL_FMT_XRGB8888 0x16161804U
#define CANOPUS_SDL_FMT_RGBX8888 0x16261804U
#define CANOPUS_SDL_FMT_XBGR8888 0x16561804U
#define CANOPUS_SDL_FMT_BGRX8888 0x16661804U
#define CANOPUS_SDL_FMT_RGB24    0x17101803U
#define CANOPUS_SDL_FMT_BGR24    0x17401803U

static void sdl_format_layout(uint32_t fmt, uint8_t *bpp, uint8_t *bytes_pp,
                              uint32_t *rm, uint32_t *gm, uint32_t *bm, uint32_t *am,
                              uint8_t *rs, uint8_t *gs, uint8_t *bs, uint8_t *as) {
    *bpp = 32; *bytes_pp = 4;
    *rm = 0x00FF0000U; *gm = 0x0000FF00U; *bm = 0x000000FFU; *am = 0xFF000000U;
    *rs = 16; *gs = 8; *bs = 0; *as = 24;
    switch (fmt) {
        case CANOPUS_SDL_FMT_ABGR8888:
            *rm = 0x000000FFU; *gm = 0x0000FF00U; *bm = 0x00FF0000U; *am = 0xFF000000U;
            *rs = 0; *gs = 8; *bs = 16; *as = 24;
            break;
        case CANOPUS_SDL_FMT_XBGR8888:
            *bpp = 24;
            *rm = 0x000000FFU; *gm = 0x0000FF00U; *bm = 0x00FF0000U; *am = 0;
            *rs = 0; *gs = 8; *bs = 16; *as = 0;
            break;
        case CANOPUS_SDL_FMT_RGBA8888:
            *rm = 0xFF000000U; *gm = 0x00FF0000U; *bm = 0x0000FF00U; *am = 0x000000FFU;
            *rs = 24; *gs = 16; *bs = 8; *as = 0;
            break;
        case CANOPUS_SDL_FMT_RGBX8888:
            *bpp = 24;
            *rm = 0xFF000000U; *gm = 0x00FF0000U; *bm = 0x0000FF00U; *am = 0;
            *rs = 24; *gs = 16; *bs = 8; *as = 0;
            break;
        case CANOPUS_SDL_FMT_BGRA8888:
            *rm = 0x0000FF00U; *gm = 0x00FF0000U; *bm = 0xFF000000U; *am = 0x000000FFU;
            *rs = 8; *gs = 16; *bs = 24; *as = 0;
            break;
        case CANOPUS_SDL_FMT_BGRX8888:
            *bpp = 24;
            *rm = 0x0000FF00U; *gm = 0x00FF0000U; *bm = 0xFF000000U; *am = 0;
            *rs = 8; *gs = 16; *bs = 24; *as = 0;
            break;
        case CANOPUS_SDL_FMT_XRGB8888:
            *bpp = 24;
            *rm = 0x00FF0000U; *gm = 0x0000FF00U; *bm = 0x000000FFU; *am = 0;
            *rs = 16; *gs = 8; *bs = 0; *as = 0;
            break;
        case CANOPUS_SDL_FMT_RGB24:
            *bpp = 24; *bytes_pp = 3;
            *rm = 0x000000FFU; *gm = 0x0000FF00U; *bm = 0x00FF0000U; *am = 0;
            *rs = 0; *gs = 8; *bs = 16; *as = 0;
            break;
        case CANOPUS_SDL_FMT_BGR24:
            *bpp = 24; *bytes_pp = 3;
            *rm = 0x00FF0000U; *gm = 0x0000FF00U; *bm = 0x000000FFU; *am = 0;
            *rs = 16; *gs = 8; *bs = 0; *as = 0;
            break;
        case CANOPUS_SDL_FMT_ARGB8888:
        default:
            break;
    }
}

static void sdl_write_pixel_format_struct(uint8_t *p, uint32_t fmt) {
    if (!p) return;
    memset(p, 0, 64);
    uint8_t bpp, bytes_pp, rs, gs, bs, as;
    uint32_t rm, gm, bm, am;
    sdl_format_layout(fmt, &bpp, &bytes_pp, &rm, &gm, &bm, &am, &rs, &gs, &bs, &as);
    memcpy(p + 0, &fmt, 4);
    p[16] = bpp;
    p[17] = bytes_pp;
    memcpy(p + 20, &rm, 4);
    memcpy(p + 24, &gm, 4);
    memcpy(p + 28, &bm, 4);
    memcpy(p + 32, &am, 4);
    p[36] = 0; p[37] = 0; p[38] = 0; p[39] = am ? 0 : 8;
    p[40] = rs; p[41] = gs; p[42] = bs; p[43] = as;
}

static uint32_t sdl_pixel_to_rgba32(uint32_t fmt, uint32_t raw) {
    uint8_t r, g, b, a;
    switch (fmt) {
        case CANOPUS_SDL_FMT_ABGR8888:
            return raw;
        case CANOPUS_SDL_FMT_XBGR8888:
            return raw | 0xFF000000U;
        case CANOPUS_SDL_FMT_RGBA8888:
            r = (uint8_t)((raw >> 24) & 0xFFU);
            g = (uint8_t)((raw >> 16) & 0xFFU);
            b = (uint8_t)((raw >> 8) & 0xFFU);
            a = (uint8_t)(raw & 0xFFU);
            return ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)g << 8) | (uint32_t)r;
        case CANOPUS_SDL_FMT_RGBX8888:
            r = (uint8_t)((raw >> 24) & 0xFFU);
            g = (uint8_t)((raw >> 16) & 0xFFU);
            b = (uint8_t)((raw >> 8) & 0xFFU);
            return 0xFF000000U | ((uint32_t)b << 16) | ((uint32_t)g << 8) | (uint32_t)r;
        case CANOPUS_SDL_FMT_BGRA8888:
            b = (uint8_t)((raw >> 24) & 0xFFU);
            g = (uint8_t)((raw >> 16) & 0xFFU);
            r = (uint8_t)((raw >> 8) & 0xFFU);
            a = (uint8_t)(raw & 0xFFU);
            return ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)g << 8) | (uint32_t)r;
        case CANOPUS_SDL_FMT_BGRX8888:
            b = (uint8_t)((raw >> 24) & 0xFFU);
            g = (uint8_t)((raw >> 16) & 0xFFU);
            r = (uint8_t)((raw >> 8) & 0xFFU);
            return 0xFF000000U | ((uint32_t)b << 16) | ((uint32_t)g << 8) | (uint32_t)r;
        case CANOPUS_SDL_FMT_XRGB8888:
            r = (uint8_t)((raw >> 16) & 0xFFU);
            g = (uint8_t)((raw >> 8) & 0xFFU);
            b = (uint8_t)(raw & 0xFFU);
            return 0xFF000000U | ((uint32_t)b << 16) | ((uint32_t)g << 8) | (uint32_t)r;
        case CANOPUS_SDL_FMT_ARGB8888:
        default:
            a = (uint8_t)((raw >> 24) & 0xFFU);
            r = (uint8_t)((raw >> 16) & 0xFFU);
            g = (uint8_t)((raw >> 8) & 0xFFU);
            b = (uint8_t)(raw & 0xFFU);
            return ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)g << 8) | (uint32_t)r;
    }
}

static uint32_t sdl_rgba32_to_pixel(uint32_t fmt, uint32_t rgba32) {
    uint8_t r = (uint8_t)(rgba32 & 0xFFU);
    uint8_t g = (uint8_t)((rgba32 >> 8) & 0xFFU);
    uint8_t b = (uint8_t)((rgba32 >> 16) & 0xFFU);
    uint8_t a = (uint8_t)((rgba32 >> 24) & 0xFFU);
    switch (fmt) {
        case CANOPUS_SDL_FMT_ABGR8888:
        case CANOPUS_SDL_FMT_XBGR8888:
            return rgba32;
        case CANOPUS_SDL_FMT_RGBA8888:
        case CANOPUS_SDL_FMT_RGBX8888:
            return ((uint32_t)r << 24) | ((uint32_t)g << 16) | ((uint32_t)b << 8) | (uint32_t)a;
        case CANOPUS_SDL_FMT_BGRA8888:
        case CANOPUS_SDL_FMT_BGRX8888:
            return ((uint32_t)b << 24) | ((uint32_t)g << 16) | ((uint32_t)r << 8) | (uint32_t)a;
        case CANOPUS_SDL_FMT_ARGB8888:
        case CANOPUS_SDL_FMT_XRGB8888:
        default:
            return ((uint32_t)a << 24) | ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
    }
}

static uint64_t fnv1a_pixels(const uint32_t *px, size_t count) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < count; i++) {
        uint32_t v = px[i];
        h ^= (uint64_t)(v & 0xFFU);        h *= 1099511628211ULL;
        h ^= (uint64_t)((v >> 8) & 0xFFU); h *= 1099511628211ULL;
        h ^= (uint64_t)((v >> 16) & 0xFFU);h *= 1099511628211ULL;
        h ^= (uint64_t)((v >> 24) & 0xFFU);h *= 1099511628211ULL;
    }
    return h;
}

static void sdl_ensure_init(ChimeraVm *vm) {
    if (g_sdl.initialized) return;
    memset(&g_sdl, 0, sizeof(g_sdl));
    g_sdl.initialized = 1;
    g_sdl.width = 640;
    g_sdl.height = 480;
    g_sdl.logical_w = 640;
    g_sdl.logical_h = 480;
    g_sdl.draw_a = 255;
    g_sdl.max_frames = 12;
    const char *env_frames = getenv("CANOPUS_SDL_MAX_FRAMES");
    if (env_frames && atoi(env_frames) > 0) {
        g_sdl.max_frames = (uint32_t)atoi(env_frames);
    }
    g_sdl.fb = (uint32_t *)calloc((size_t)SDL_HEADLESS_MAX_W * (size_t)SDL_HEADLESS_MAX_H, sizeof(uint32_t));
    g_sdl.window_va = chimera_rt_alloc_arena(vm, 64, 16);
    g_sdl.renderer_va = chimera_rt_alloc_arena(vm, 64, 16);
    g_sdl.keystate_va = chimera_rt_alloc_arena(vm, SDL_HEADLESS_KEYSTATE_LEN, 16);
    g_sdl.err_va = chimera_rt_alloc_arena(vm, 128, 16);
    g_sdl.audio_freq = 44100;
    g_sdl.audio_channels = 2;
}

static void sdl_audio_append(const uint8_t *data, size_t len) {
    if (!data || len == 0) return;
    if (g_sdl.audio_pcm_len + len > g_sdl.audio_pcm_cap) {
        size_t ncap = g_sdl.audio_pcm_cap ? g_sdl.audio_pcm_cap * 2U : 65536U;
        while (ncap < g_sdl.audio_pcm_len + len) ncap *= 2U;
        if (ncap > 8U * 1024U * 1024U) return;
        uint8_t *nb = (uint8_t *)realloc(g_sdl.audio_pcm, ncap);
        if (!nb) return;
        g_sdl.audio_pcm = nb;
        g_sdl.audio_pcm_cap = ncap;
    }
    memcpy(g_sdl.audio_pcm + g_sdl.audio_pcm_len, data, len);
    g_sdl.audio_pcm_len += len;
}

static void sdl_write_ppm(const char *path) {
    if (!path || !*path || !g_sdl.fb) return;
    FILE *fp = fopen(path, "wb");
    if (!fp) return;
    int w = g_sdl.logical_w > 0 ? g_sdl.logical_w : g_sdl.width;
    int h = g_sdl.logical_h > 0 ? g_sdl.logical_h : g_sdl.height;
    if (w > SDL_HEADLESS_MAX_W) w = SDL_HEADLESS_MAX_W;
    if (h > SDL_HEADLESS_MAX_H) h = SDL_HEADLESS_MAX_H;
    fprintf(fp, "P6\n%d %d\n255\n", w, h);
    for (int y = 0; y < h; y++) {
        for (int x = 0; x < w; x++) {
            uint32_t px = g_sdl.fb[(size_t)y * (size_t)SDL_HEADLESS_MAX_W + (size_t)x];
            uint8_t rgb[3] = {
                (uint8_t)(px & 0xFFU),
                (uint8_t)((px >> 8) & 0xFFU),
                (uint8_t)((px >> 16) & 0xFFU)
            };
            fwrite(rgb, 1, 3, fp);
        }
    }
    fclose(fp);
}

static void sdl_write_wav(const char *path) {
    if (!path || !*path || !g_sdl.audio_pcm || g_sdl.audio_pcm_len == 0) return;
    FILE *fp = fopen(path, "wb");
    if (!fp) return;
    uint32_t data_sz = (uint32_t)g_sdl.audio_pcm_len;
    uint32_t riff_sz = 36U + data_sz;
    uint16_t audio_fmt = 1; /* PCM */
    uint16_t channels = (uint16_t)(g_sdl.audio_channels > 0 ? g_sdl.audio_channels : 2);
    uint32_t sample_rate = (uint32_t)(g_sdl.audio_freq > 0 ? g_sdl.audio_freq : 44100);
    uint16_t bits_per_sample = 16;
    uint32_t byte_rate = sample_rate * channels * (bits_per_sample / 8U);
    uint16_t block_align = channels * (bits_per_sample / 8U);
    uint32_t fmt_sz = 16;

    fwrite("RIFF", 1, 4, fp); fwrite(&riff_sz, 4, 1, fp); fwrite("WAVE", 1, 4, fp);
    fwrite("fmt ", 1, 4, fp); fwrite(&fmt_sz, 4, 1, fp); fwrite(&audio_fmt, 2, 1, fp);
    fwrite(&channels, 2, 1, fp); fwrite(&sample_rate, 4, 1, fp);
    fwrite(&byte_rate, 4, 1, fp); fwrite(&block_align, 2, 1, fp);
    fwrite(&bits_per_sample, 2, 1, fp);
    fwrite("data", 1, 4, fp); fwrite(&data_sz, 4, 1, fp);
    fwrite(g_sdl.audio_pcm, 1, data_sz, fp);
    fclose(fp);
}

static HeadlessSurface *find_surface(uint64_t va) {
    for (int i = 0; i < SDL_HEADLESS_MAX_SURFACES; i++) {
        if (g_sdl.surfaces[i].in_use && g_sdl.surfaces[i].guest_va == va) return &g_sdl.surfaces[i];
    }
    return NULL;
}

static HeadlessTexture *find_texture(uint64_t va) {
    for (int i = 0; i < SDL_HEADLESS_MAX_TEXTURES; i++) {
        if (g_sdl.textures[i].in_use && g_sdl.textures[i].guest_va == va) return &g_sdl.textures[i];
    }
    return NULL;
}

static HeadlessRwOps *find_rwops(uint64_t va) {
    for (int i = 0; i < SDL_HEADLESS_MAX_RWOPS; i++) {
        if (g_sdl.rwops[i].in_use && g_sdl.rwops[i].guest_va == va) return &g_sdl.rwops[i];
    }
    return NULL;
}

static void fb_clip_bounds(int max_w, int max_h, int is_rt, int *x0, int *y0, int *x1, int *y1) {
    if (*x0 < 0) *x0 = 0;
    if (*y0 < 0) *y0 = 0;
    if (*x1 > max_w) *x1 = max_w;
    if (*y1 > max_h) *y1 = max_h;
    if (!is_rt && g_sdl.has_clip) {
        int cx0 = g_sdl.clip_x < 0 ? 0 : g_sdl.clip_x;
        int cy0 = g_sdl.clip_y < 0 ? 0 : g_sdl.clip_y;
        int cx1 = g_sdl.clip_x + g_sdl.clip_w;
        int cy1 = g_sdl.clip_y + g_sdl.clip_h;
        if (*x0 < cx0) *x0 = cx0;
        if (*y0 < cy0) *y0 = cy0;
        if (*x1 > cx1) *x1 = cx1;
        if (*y1 > cy1) *y1 = cy1;
    }
}

static inline uint32_t blend_pixel(uint32_t dst, uint8_t sr, uint8_t sg, uint8_t sb, uint8_t sa, int blend_mode) {
    if (blend_mode == 0) { /* SDL_BLENDMODE_NONE */
        return ((uint32_t)sa << 24) | ((uint32_t)sb << 16) | ((uint32_t)sg << 8) | (uint32_t)sr;
    }
    uint8_t dr = (uint8_t)(dst & 0xFFU);
    uint8_t dg = (uint8_t)((dst >> 8) & 0xFFU);
    uint8_t db = (uint8_t)((dst >> 16) & 0xFFU);
    uint8_t da = (uint8_t)((dst >> 24) & 0xFFU);
    if (blend_mode == 1) { /* SDL_BLENDMODE_BLEND */
        if (sa == 0) return dst;
        if (sa == 255) {
            return 0xFF000000U | ((uint32_t)sb << 16) | ((uint32_t)sg << 8) | (uint32_t)sr;
        }
        uint32_t inv = 255U - sa;
        uint8_t or_ = (uint8_t)((sr * (uint32_t)sa + dr * inv) / 255U);
        uint8_t og  = (uint8_t)((sg * (uint32_t)sa + dg * inv) / 255U);
        uint8_t ob  = (uint8_t)((sb * (uint32_t)sa + db * inv) / 255U);
        uint8_t oa  = (uint8_t)(sa + (da * inv) / 255U);
        return ((uint32_t)oa << 24) | ((uint32_t)ob << 16) | ((uint32_t)og << 8) | (uint32_t)or_;
    }
    if (blend_mode == 2) { /* SDL_BLENDMODE_ADD */
        if (sa == 0) return dst;
        uint32_t ar = dr + (sr * (uint32_t)sa) / 255U;
        uint32_t ag = dg + (sg * (uint32_t)sa) / 255U;
        uint32_t ab = db + (sb * (uint32_t)sa) / 255U;
        uint8_t or_ = ar > 255U ? 255 : (uint8_t)ar;
        uint8_t og  = ag > 255U ? 255 : (uint8_t)ag;
        uint8_t ob  = ab > 255U ? 255 : (uint8_t)ab;
        return ((uint32_t)da << 24) | ((uint32_t)ob << 16) | ((uint32_t)og << 8) | (uint32_t)or_;
    }
    if (blend_mode == 4) { /* SDL_BLENDMODE_MOD */
        uint8_t or_ = (uint8_t)(((uint32_t)sr * dr) / 255U);
        uint8_t og  = (uint8_t)(((uint32_t)sg * dg) / 255U);
        uint8_t ob  = (uint8_t)(((uint32_t)sb * db) / 255U);
        return ((uint32_t)da << 24) | ((uint32_t)ob << 16) | ((uint32_t)og << 8) | (uint32_t)or_;
    }
    return ((uint32_t)sa << 24) | ((uint32_t)sb << 16) | ((uint32_t)sg << 8) | (uint32_t)sr;
}

static void fb_fill_rect(int x, int y, int w, int h, uint32_t rgba, int respect_clip, int blend_mode) {
    if (!g_sdl.fb || w <= 0 || h <= 0) return;
    HeadlessTexture *rt = g_sdl.render_target_va ? find_texture(g_sdl.render_target_va) : NULL;
    uint32_t *dst_buf = (rt && rt->pixels) ? rt->pixels : g_sdl.fb;
    int stride = (rt && rt->pixels) ? rt->w : SDL_HEADLESS_MAX_W;
    int max_w = (rt && rt->pixels) ? rt->w : (g_sdl.logical_w > 0 ? g_sdl.logical_w : g_sdl.width);
    int max_h = (rt && rt->pixels) ? rt->h : (g_sdl.logical_h > 0 ? g_sdl.logical_h : g_sdl.height);
    if (!rt) {
        if (max_w > SDL_HEADLESS_MAX_W) max_w = SDL_HEADLESS_MAX_W;
        if (max_h > SDL_HEADLESS_MAX_H) max_h = SDL_HEADLESS_MAX_H;
    }
    int x0 = x, y0 = y, x1 = x + w, y1 = y + h;
    if (respect_clip) {
        fb_clip_bounds(max_w, max_h, rt != NULL, &x0, &y0, &x1, &y1);
    } else {
        if (x0 < 0) x0 = 0;
        if (y0 < 0) y0 = 0;
        if (x1 > max_w) x1 = max_w;
        if (y1 > max_h) y1 = max_h;
    }
    uint8_t sr = (uint8_t)(rgba & 0xFFU);
    uint8_t sg = (uint8_t)((rgba >> 8) & 0xFFU);
    uint8_t sb = (uint8_t)((rgba >> 16) & 0xFFU);
    uint8_t sa = (uint8_t)((rgba >> 24) & 0xFFU);
    for (int py = y0; py < y1; py++) {
        uint32_t *row = dst_buf + (size_t)py * (size_t)stride;
        for (int px = x0; px < x1; px++) {
            row[px] = (blend_mode == 0) ? rgba : blend_pixel(row[px], sr, sg, sb, sa, blend_mode);
        }
    }
}

static void fb_blit_texture_rect(const HeadlessTexture *tex, int sx0, int sy0, int sw, int sh,
                                 int dx, int dy, int dw, int dh, int flip) {
    if (!g_sdl.fb || !tex || !tex->pixels || tex->w <= 0 || tex->h <= 0 || dw <= 0 || dh <= 0) return;
    if (sw <= 0) { sx0 = 0; sw = tex->w; }
    if (sh <= 0) { sy0 = 0; sh = tex->h; }
    if (tex->blend_mode == 1 && tex->alpha_mod == 0) return;
    HeadlessTexture *rt = g_sdl.render_target_va ? find_texture(g_sdl.render_target_va) : NULL;
    uint32_t *dst_buf = (rt && rt->pixels) ? rt->pixels : g_sdl.fb;
    int stride = (rt && rt->pixels) ? rt->w : SDL_HEADLESS_MAX_W;
    int max_w = (rt && rt->pixels) ? rt->w : (g_sdl.logical_w > 0 ? g_sdl.logical_w : g_sdl.width);
    int max_h = (rt && rt->pixels) ? rt->h : (g_sdl.logical_h > 0 ? g_sdl.logical_h : g_sdl.height);
    if (!rt) {
        if (max_w > SDL_HEADLESS_MAX_W) max_w = SDL_HEADLESS_MAX_W;
        if (max_h > SDL_HEADLESS_MAX_H) max_h = SDL_HEADLESS_MAX_H;
    }
    int x0 = dx, y0 = dy, x1 = dx + dw, y1 = dy + dh;
    fb_clip_bounds(max_w, max_h, rt != NULL, &x0, &y0, &x1, &y1);
    if (x0 >= x1 || y0 >= y1) return;
    int flip_h = (flip & 1) != 0;
    int flip_v = (flip & 2) != 0;
    uint8_t cr = tex->color_r, cg = tex->color_g, cb = tex->color_b, am = tex->alpha_mod;
    int mod_rgb = (cr != 255 || cg != 255 || cb != 255);
    for (int py = y0; py < y1; py++) {
        int y = py - dy;
        int sy_off = (int)(((int64_t)y * sh) / dh);
        if (flip_v) sy_off = (sh - 1) - sy_off;
        int sy = sy0 + sy_off;
        if (sy < 0) sy = 0;
        if (sy >= tex->h) sy = tex->h - 1;
        uint32_t *drow = dst_buf + (size_t)py * (size_t)stride;
        const uint32_t *srow = tex->pixels + (size_t)sy * (size_t)tex->w;
        for (int px = x0; px < x1; px++) {
            int x = px - dx;
            int sx_off = (int)(((int64_t)x * sw) / dw);
            if (flip_h) sx_off = (sw - 1) - sx_off;
            int sx = sx0 + sx_off;
            if (sx < 0) sx = 0;
            if (sx >= tex->w) sx = tex->w - 1;
            uint32_t spx = srow[sx];
            uint8_t sr = (uint8_t)(spx & 0xFFU);
            uint8_t sg = (uint8_t)((spx >> 8) & 0xFFU);
            uint8_t sb = (uint8_t)((spx >> 16) & 0xFFU);
            uint8_t sa = (uint8_t)((spx >> 24) & 0xFFU);
            if (mod_rgb) {
                sr = (uint8_t)(((uint32_t)sr * cr) / 255U);
                sg = (uint8_t)(((uint32_t)sg * cg) / 255U);
                sb = (uint8_t)(((uint32_t)sb * cb) / 255U);
            }
            if (am != 255) {
                sa = (uint8_t)(((uint32_t)sa * am) / 255U);
            }
            drow[px] = blend_pixel(drow[px], sr, sg, sb, sa, tex->blend_mode);
        }
    }
}

static uint64_t create_surface(ChimeraVm *vm, int w, int h, uint32_t fmt, const uint32_t *px_rgba32, uint64_t pc) {
    if (!fmt) fmt = CANOPUS_SDL_FMT_ARGB8888;
    uint8_t bpp, bytes_pp, rs, gs, bs, as;
    uint32_t rm, gm, bm, am;
    sdl_format_layout(fmt, &bpp, &bytes_pp, &rm, &gm, &bm, &am, &rs, &gs, &bs, &as);
    for (int i = 0; i < SDL_HEADLESS_MAX_SURFACES; i++) {
        if (!g_sdl.surfaces[i].in_use) {
            HeadlessSurface *s = &g_sdl.surfaces[i];
            s->in_use = 1;
            s->w = w > 0 ? w : 16;
            s->h = h > 0 ? h : 16;
            s->format = fmt;
            s->bytes_pp = bytes_pp;
            s->has_colorkey = 0;
            s->colorkey = 0;
            s->pixels = (uint32_t *)calloc((size_t)s->w * (size_t)s->h, sizeof(uint32_t));
            if (px_rgba32 && s->pixels) {
                memcpy(s->pixels, px_rgba32, (size_t)s->w * (size_t)s->h * sizeof(uint32_t));
            } else if (s->pixels) {
                /* Deterministic non-zero fallback sprite pattern when BMP asset is absent */
                for (int y = 0; y < s->h; y++) {
                    for (int x = 0; x < s->w; x++) {
                        uint8_t r = (uint8_t)((x * 13 + 64) & 0xFF);
                        uint8_t g = (uint8_t)((y * 17 + 96) & 0xFF);
                        uint8_t b = 220;
                        s->pixels[(size_t)y * (size_t)s->w + (size_t)x] =
                            (255U << 24) | ((uint32_t)b << 16) | ((uint32_t)g << 8) | (uint32_t)r;
                    }
                }
            }
            if (s->guest_va == 0ULL) s->guest_va = chimera_rt_alloc_arena(vm, 96, 16);
            if (s->fmt_va == 0ULL) s->fmt_va = chimera_rt_alloc_arena(vm, 64, 16);
            uint64_t fmt_va = s->fmt_va;
            uint8_t *fp = fmt_va ? chimera_rt_host_ptr(vm, fmt_va, 64, 1, pc) : NULL;
            sdl_write_pixel_format_struct(fp, fmt);
            size_t pitch = (size_t)s->w * (size_t)bytes_pp;
            size_t pix_bytes = (size_t)s->h * pitch;
            size_t alloc_bytes = pix_bytes ? pix_bytes : 16U;
            uint64_t pix_va = sdl_guest_alloc(vm, alloc_bytes, 1);
            s->pix_va = pix_va;
            s->pix_cap = pix_va ? alloc_bytes : 0;
            if (pix_va && s->pixels && pix_bytes > 0) {
                uint8_t *dst_pix = chimera_rt_host_ptr(vm, pix_va, pix_bytes, 1, pc);
                if (dst_pix) {
                    size_t n = (size_t)s->w * (size_t)s->h;
                    if (bytes_pp == 4) {
                        uint32_t *d32 = (uint32_t *)dst_pix;
                        for (size_t k = 0; k < n; k++) d32[k] = sdl_rgba32_to_pixel(fmt, s->pixels[k]);
                    } else {
                        for (size_t k = 0; k < n; k++) {
                            uint32_t c = s->pixels[k];
                            if (fmt == CANOPUS_SDL_FMT_BGR24) {
                                dst_pix[k * 3 + 0] = (uint8_t)((c >> 16) & 0xFFU);
                                dst_pix[k * 3 + 1] = (uint8_t)((c >> 8) & 0xFFU);
                                dst_pix[k * 3 + 2] = (uint8_t)(c & 0xFFU);
                            } else {
                                dst_pix[k * 3 + 0] = (uint8_t)(c & 0xFFU);
                                dst_pix[k * 3 + 1] = (uint8_t)((c >> 8) & 0xFFU);
                                dst_pix[k * 3 + 2] = (uint8_t)((c >> 16) & 0xFFU);
                            }
                        }
                    }
                }
            }
            if (!s->guest_va) {
                free(s->pixels); s->pixels = NULL;
                if (s->pix_va) { sdl_guest_free(vm, s->pix_va); s->pix_va = 0; }
                s->in_use = 0;
                sdl_set_error("Out of guest arena memory for SDL_Surface");
                return 0ULL;
            }
            chimera_rt_store(vm, s->guest_va + 8, 8, fmt_va, pc);
            chimera_rt_store(vm, s->guest_va + 16, 4, (uint32_t)s->w, pc);
            chimera_rt_store(vm, s->guest_va + 20, 4, (uint32_t)s->h, pc);
            chimera_rt_store(vm, s->guest_va + 24, 4, (uint32_t)pitch, pc);
            chimera_rt_store(vm, s->guest_va + 32, 8, pix_va, pc);
            return s->guest_va;
        }
    }
    sdl_set_error("SDL_HEADLESS_MAX_SURFACES (%d) exhausted", SDL_HEADLESS_MAX_SURFACES);
    return 0ULL;
}

static void sync_surface_from_guest(ChimeraVm *vm, HeadlessSurface *s, uint64_t pc) {
    if (!s || !s->pixels || !s->pix_va || s->w <= 0 || s->h <= 0) return;
    size_t pitch = (size_t)s->w * (size_t)(s->bytes_pp > 0 ? s->bytes_pp : 4);
    size_t pix_bytes = (size_t)s->h * pitch;
    const uint8_t *src = chimera_rt_host_ptr(vm, s->pix_va, pix_bytes, 0, pc);
    if (!src) return;
    size_t n = (size_t)s->w * (size_t)s->h;
    if (s->bytes_pp == 3) {
        for (size_t k = 0; k < n; k++) {
            uint8_t r, g, b;
            if (s->format == CANOPUS_SDL_FMT_BGR24) {
                b = src[k * 3 + 0]; g = src[k * 3 + 1]; r = src[k * 3 + 2];
            } else {
                r = src[k * 3 + 0]; g = src[k * 3 + 1]; b = src[k * 3 + 2];
            }
            s->pixels[k] = 0xFF000000U | ((uint32_t)b << 16) | ((uint32_t)g << 8) | (uint32_t)r;
        }
    } else {
        const uint32_t *s32 = (const uint32_t *)src;
        for (size_t k = 0; k < n; k++) {
            s->pixels[k] = sdl_pixel_to_rgba32(s->format, s32[k]);
        }
    }
}

static void update_synthetic_input(ChimeraVm *vm, uint64_t pc) {
    /* Drive deterministic gameplay input across frames so game state visibly evolves. */
    memset(g_sdl.keystate, 0, sizeof(g_sdl.keystate));
    if (g_sdl.frame_count >= 2 && g_sdl.frame_count < 6) {
        g_sdl.keystate[79] = 1; /* SDL_SCANCODE_RIGHT */
        g_sdl.keystate[44] = 1; /* SDL_SCANCODE_SPACE */
    } else if (g_sdl.frame_count >= 6 && g_sdl.frame_count < 10) {
        g_sdl.keystate[82] = 1; /* SDL_SCANCODE_UP */
        g_sdl.keystate[44] = 1; /* SDL_SCANCODE_SPACE */
    }
    for (size_t i = 0; i < SDL_HEADLESS_KEYSTATE_LEN; i += 8) {
        uint64_t w = 0;
        memcpy(&w, g_sdl.keystate + i, 8);
        chimera_rt_store(vm, g_sdl.keystate_va + i, 8, w, pc);
    }
}

int chimera_sdl2_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out) {
    if (!vm || !stub || !stub->symbol || !next_pc_out) return 0;
    sdl_ensure_init(vm);

    const char *sym = stub->symbol;
    uint64_t rsp = vm->regs[CHIMERA_REG_RSP][0];
    int is_win64 = (stub->abi == CHIMERA_ABI_WIN64);
    uint64_t a0 = sdl_arg_abi(vm, is_win64, 0, rsp, pc);
    uint64_t a1 = sdl_arg_abi(vm, is_win64, 1, rsp, pc);
    uint64_t a2 = sdl_arg_abi(vm, is_win64, 2, rsp, pc);
    uint64_t a3 = sdl_arg_abi(vm, is_win64, 3, rsp, pc);
    uint64_t a4 = sdl_arg_abi(vm, is_win64, 4, rsp, pc);
    uint64_t a5 = sdl_arg_abi(vm, is_win64, 5, rsp, pc);
    (void)a4; (void)a5;

    int handled = 1;
    if (strcmp(sym, "SDL_Init") == 0 || strcmp(sym, "SDL_InitSubSystem") == 0) {
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_Quit") == 0 || strcmp(sym, "SDL_QuitSubSystem") == 0) {
        const char *ppm = getenv("CANOPUS_SDL_DUMP_PPM");
        if (ppm && *ppm) sdl_write_ppm(ppm);
        const char *wav = getenv("CANOPUS_SDL_DUMP_WAV");
        if (wav && *wav) sdl_write_wav(wav);
        fprintf(stderr,
                "CANOPUS_SDL2_SUMMARY frames=%u draw_ops=%u nonblack=%u distinct_hashes=%u first_hash=0x%016llx last_hash=0x%016llx audio_bytes=%zu\n",
                g_sdl.frame_count, g_sdl.draw_ops_total, g_sdl.nonblack_pixels_last,
                g_sdl.distinct_frame_hashes,
                (unsigned long long)g_sdl.first_frame_hash,
                (unsigned long long)g_sdl.last_frame_hash,
                g_sdl.audio_pcm_len);
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_CreateWindow") == 0) {
        int w = (int)(int32_t)a3;
        int h = (int)(int32_t)sdl_arg_abi(vm, is_win64, 4, rsp, pc);
        if (w > 0 && w <= SDL_HEADLESS_MAX_W) g_sdl.width = w;
        if (h > 0 && h <= SDL_HEADLESS_MAX_H) g_sdl.height = h;
        g_sdl.logical_w = g_sdl.width;
        g_sdl.logical_h = g_sdl.height;
        sdl_ret(vm, g_sdl.window_va);
    } else if (strcmp(sym, "SDL_DestroyWindow") == 0 || strcmp(sym, "SDL_DestroyRenderer") == 0 ||
               strcmp(sym, "SDL_SetWindowIcon") == 0 || strcmp(sym, "SDL_SetWindowTitle") == 0) {
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_CreateRenderer") == 0) {
        sdl_ret(vm, g_sdl.renderer_va);
    } else if (strcmp(sym, "SDL_RenderSetLogicalSize") == 0) {
        int w = (int)(int32_t)a1;
        int h = (int)(int32_t)a2;
        if (w > 0 && w <= SDL_HEADLESS_MAX_W) g_sdl.logical_w = w;
        if (h > 0 && h <= SDL_HEADLESS_MAX_H) g_sdl.logical_h = h;
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_SetRenderDrawColor") == 0) {
        g_sdl.draw_r = (uint8_t)(a1 & 0xFFU);
        g_sdl.draw_g = (uint8_t)(a2 & 0xFFU);
        g_sdl.draw_b = (uint8_t)(a3 & 0xFFU);
        g_sdl.draw_a = (uint8_t)(sdl_arg_abi(vm, is_win64, 4, rsp, pc) & 0xFFU);
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_RenderClear") == 0) {
        uint32_t rgba = ((uint32_t)g_sdl.draw_a << 24) | ((uint32_t)g_sdl.draw_b << 16) |
                        ((uint32_t)g_sdl.draw_g << 8) | (uint32_t)g_sdl.draw_r;
        HeadlessTexture *rt = g_sdl.render_target_va ? find_texture(g_sdl.render_target_va) : NULL;
        int cw = rt ? rt->w : (g_sdl.logical_w > 0 ? g_sdl.logical_w : g_sdl.width);
        int ch = rt ? rt->h : (g_sdl.logical_h > 0 ? g_sdl.logical_h : g_sdl.height);
        fb_fill_rect(0, 0, cw, ch, rgba, 0, 0);
        g_sdl.draw_ops_total++;
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_RenderFillRect") == 0) {
        uint32_t rgba = ((uint32_t)g_sdl.draw_a << 24) | ((uint32_t)g_sdl.draw_b << 16) |
                        ((uint32_t)g_sdl.draw_g << 8) | (uint32_t)g_sdl.draw_r;
        if (a1 == 0ULL) {
            HeadlessTexture *rt = g_sdl.render_target_va ? find_texture(g_sdl.render_target_va) : NULL;
            int cw = rt ? rt->w : (g_sdl.logical_w > 0 ? g_sdl.logical_w : g_sdl.width);
            int ch = rt ? rt->h : (g_sdl.logical_h > 0 ? g_sdl.logical_h : g_sdl.height);
            fb_fill_rect(0, 0, cw, ch, rgba, 1, g_sdl.draw_blend_mode);
        } else {
            int rx = (int)(int32_t)chimera_rt_load(vm, a1 + 0, 4, pc);
            int ry = (int)(int32_t)chimera_rt_load(vm, a1 + 4, 4, pc);
            int rw = (int)(int32_t)chimera_rt_load(vm, a1 + 8, 4, pc);
            int rh = (int)(int32_t)chimera_rt_load(vm, a1 + 12, 4, pc);
            fb_fill_rect(rx, ry, rw, rh, rgba, 1, g_sdl.draw_blend_mode);
        }
        g_sdl.draw_ops_total++;
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_RenderCopy") == 0 || strcmp(sym, "SDL_RenderCopyEx") == 0) {
        HeadlessTexture *tex = find_texture(a1);
        int sx = 0, sy = 0, sw = 0, sh = 0;
        if (a2 != 0ULL) {
            sx = (int)(int32_t)chimera_rt_load(vm, a2 + 0, 4, pc);
            sy = (int)(int32_t)chimera_rt_load(vm, a2 + 4, 4, pc);
            sw = (int)(int32_t)chimera_rt_load(vm, a2 + 8, 4, pc);
            sh = (int)(int32_t)chimera_rt_load(vm, a2 + 12, 4, pc);
        }
        HeadlessTexture *rt = g_sdl.render_target_va ? find_texture(g_sdl.render_target_va) : NULL;
        int dx = 0, dy = 0;
        int dw = rt ? rt->w : (g_sdl.logical_w > 0 ? g_sdl.logical_w : g_sdl.width);
        int dh = rt ? rt->h : (g_sdl.logical_h > 0 ? g_sdl.logical_h : g_sdl.height);
        if (a3 != 0ULL) {
            dx = (int)(int32_t)chimera_rt_load(vm, a3 + 0, 4, pc);
            dy = (int)(int32_t)chimera_rt_load(vm, a3 + 4, 4, pc);
            dw = (int)(int32_t)chimera_rt_load(vm, a3 + 8, 4, pc);
            dh = (int)(int32_t)chimera_rt_load(vm, a3 + 12, 4, pc);
        }
        int flip = 0;
        if (strcmp(sym, "SDL_RenderCopyEx") == 0) {
            flip = (int)(int32_t)sdl_arg_abi(vm, is_win64, is_win64 ? 6 : 5, rsp, pc);
        }
        if (tex) {
            fb_blit_texture_rect(tex, sx, sy, sw, sh, dx, dy, dw, dh, flip);
        } else {
            fb_fill_rect(dx, dy, dw, dh, 0xFFCCDDEEU, 1, 0);
        }
        g_sdl.draw_ops_total++;
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_RenderPresent") == 0) {
        g_sdl.frame_count++;
        int w = g_sdl.logical_w > 0 ? g_sdl.logical_w : g_sdl.width;
        int h = g_sdl.logical_h > 0 ? g_sdl.logical_h : g_sdl.height;
        uint32_t nonblack = 0;
        uint64_t fh = 14695981039346656037ULL;
        for (int y = 0; y < h && y < SDL_HEADLESS_MAX_H; y++) {
            const uint32_t *row = g_sdl.fb + (size_t)y * (size_t)SDL_HEADLESS_MAX_W;
            for (int x = 0; x < w && x < SDL_HEADLESS_MAX_W; x++) {
                uint32_t px = row[x];
                if ((px & 0x00FFFFFFU) != 0U) nonblack++;
                fh ^= (uint64_t)(px & 0xFFU);        fh *= 1099511628211ULL;
                fh ^= (uint64_t)((px >> 8) & 0xFFU); fh *= 1099511628211ULL;
                fh ^= (uint64_t)((px >> 16) & 0xFFU);fh *= 1099511628211ULL;
            }
        }
        g_sdl.nonblack_pixels_last = nonblack;
        if (getenv("CANOPUS_SDL_PROGRESS")) fprintf(stderr, "[progress] frame=%u draw_ops=%u nonblack=%u\n", g_sdl.frame_count, g_sdl.draw_ops_total, nonblack);
        if (g_sdl.frame_count == 1) {
            g_sdl.first_frame_hash = fh;
            g_sdl.distinct_frame_hashes = 1;
        } else if (fh != g_sdl.last_frame_hash) {
            g_sdl.distinct_frame_hashes++;
        }
        g_sdl.last_frame_hash = fh;
        g_sdl.virtual_ticks += 16;
        /* Pull one audio callback frame if guest registered a callback */
        if (g_sdl.audio_open && !g_sdl.audio_paused && g_sdl.audio_callback_pc != 0ULL) {
            uint32_t chunk_bytes = 2048;
            if (g_sdl.audio_buf_va == 0ULL) g_sdl.audio_buf_va = chimera_rt_alloc_arena(vm, chunk_bytes, 16);
            uint64_t buf_va = g_sdl.audio_buf_va;
            if (buf_va != 0ULL) {
                uint64_t cb_args[3] = { g_sdl.audio_userdata, buf_va, chunk_bytes };
                if (g_sdl.audio_is_win64) chimera_guest_call_win64(vm, g_sdl.audio_callback_pc, 3, cb_args);
                else chimera_guest_call_sysv(vm, g_sdl.audio_callback_pc, 3, cb_args);
                uint8_t *host_buf = chimera_rt_host_ptr(vm, buf_va, chunk_bytes, 0, pc);
                if (host_buf) sdl_audio_append(host_buf, chunk_bytes);
            }
        }
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_GetTicks") == 0) {
        g_sdl.virtual_ticks += 1;
        sdl_ret(vm, (uint64_t)g_sdl.virtual_ticks);
    } else if (strcmp(sym, "SDL_Delay") == 0) {
        g_sdl.virtual_ticks += (uint32_t)(a0 > 1000 ? 16 : a0);
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_PumpEvents") == 0) {
        update_synthetic_input(vm, pc);
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_GetKeyboardState") == 0) {
        update_synthetic_input(vm, pc);
        if (a0 != 0ULL) chimera_rt_store(vm, a0, 4, SDL_HEADLESS_KEYSTATE_LEN, pc);
        sdl_ret(vm, g_sdl.keystate_va);
    } else if (strcmp(sym, "SDL_PollEvent") == 0) {
        update_synthetic_input(vm, pc);
        if (g_sdl.frame_count >= g_sdl.max_frames && g_sdl.quit_sent < 8) {
            g_sdl.quit_sent++;
            if (a0 != 0ULL) {
                for (uint64_t off = 0; off < 56; off += 8) {
                    chimera_rt_store(vm, a0 + off, 8, 0ULL, pc);
                }
                chimera_rt_store(vm, a0, 4, 0x100ULL, pc); /* SDL_QUIT */
            }
            sdl_ret(vm, 1ULL);
        } else {
            sdl_ret(vm, 0ULL);
        }
    } else if (strcmp(sym, "SDL_RWFromFile") == 0) {
        char path[512], resolved[1024], mode[32];
        chimera_rt_copy_cstr(vm, a0, path, sizeof(path), pc);
        chimera_rt_copy_cstr(vm, a1, mode, sizeof(mode), pc);
        const char *open_path = path;
        if (chimera_win32_resolve_path && chimera_win32_resolve_path(vm, path, resolved, sizeof(resolved)) == 0) {
            open_path = resolved;
        }
        FILE *fp = fopen(open_path, mode);
        uint64_t rw_va = 0ULL;
        for (int i = 0; i < SDL_HEADLESS_MAX_RWOPS; i++) {
            if (!g_sdl.rwops[i].in_use) {
                g_sdl.rwops[i].in_use = 1;
                g_sdl.rwops[i].fp = fp; /* may be NULL if asset missing; LoadBMP_RW handles fallback */
                g_sdl.rwops[i].mem_va = 0ULL;
                g_sdl.rwops[i].mem_size = 0;
                g_sdl.rwops[i].mem_pos = 0;
                if (g_sdl.rwops[i].guest_va == 0ULL) {
                    g_sdl.rwops[i].guest_va = chimera_rt_alloc_arena(vm, 64, 16);
                }
                rw_va = g_sdl.rwops[i].guest_va;
                if (!rw_va) {
                    if (fp) fclose(fp);
                    g_sdl.rwops[i].fp = NULL;
                    g_sdl.rwops[i].in_use = 0;
                    sdl_set_error("Out of arena memory for SDL_RWops");
                }
                break;
            }
        }
        if (rw_va == 0ULL && fp) fclose(fp);
        sdl_ret(vm, rw_va);
    } else if (strcmp(sym, "SDL_LoadBMP_RW") == 0) {
        HeadlessRwOps *rw = find_rwops(a0);
        int freesrc = (int)a1;
        int w = 32, h = 32;
        uint32_t *px = NULL;
        if (rw && rw->fp) {
            uint8_t hdr[54];
            if (fread(hdr, 1, 54, rw->fp) == 54 && hdr[0] == 'B' && hdr[1] == 'M') {
                int bw = *(int32_t *)(hdr + 18);
                int bh = *(int32_t *)(hdr + 22);
                int bpp = *(uint16_t *)(hdr + 28);
                uint32_t data_off = *(uint32_t *)(hdr + 10);
                int abs_h = bh < 0 ? -bh : bh;
                if (bw > 0 && bw <= 1024 && abs_h > 0 && abs_h <= 1024 && (bpp == 24 || bpp == 32)) {
                    w = bw; h = abs_h;
                    px = (uint32_t *)calloc((size_t)w * (size_t)h, sizeof(uint32_t));
                    if (px && fseek(rw->fp, (long)data_off, SEEK_SET) == 0) {
                        int bytes_pp = bpp / 8;
                        int row_stride = ((w * bytes_pp + 3) / 4) * 4;
                        uint8_t *rowbuf = (uint8_t *)malloc((size_t)row_stride);
                        if (rowbuf) {
                            for (int y = 0; y < h; y++) {
                                if (fread(rowbuf, 1, (size_t)row_stride, rw->fp) != (size_t)row_stride) break;
                                int dst_y = bh > 0 ? (h - 1 - y) : y;
                                for (int x = 0; x < w; x++) {
                                    uint8_t b = rowbuf[x * bytes_pp + 0];
                                    uint8_t g = rowbuf[x * bytes_pp + 1];
                                    uint8_t r = rowbuf[x * bytes_pp + 2];
                                    uint8_t a = (bytes_pp == 4) ? rowbuf[x * bytes_pp + 3] : 255;
                                    px[(size_t)dst_y * (size_t)w + (size_t)x] =
                                        ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)g << 8) | (uint32_t)r;
                                }
                            }
                            free(rowbuf);
                        }
                    }
                }
            }
            if (freesrc) {
                fclose(rw->fp);
                rw->fp = NULL;
                rw->in_use = 0;
            }
        } else if (rw && freesrc) {
            rw->in_use = 0;
        }
        uint64_t surf_va = create_surface(vm, w, h, CANOPUS_SDL_FMT_ARGB8888, px, pc);
        free(px);
        sdl_ret(vm, surf_va);
    } else if (strcmp(sym, "SDL_MapRGB") == 0) {
        uint32_t fmt = a0 ? (uint32_t)chimera_rt_load(vm, a0, 4, pc) : CANOPUS_SDL_FMT_ARGB8888;
        uint32_t rgba32 = 0xFF000000U | ((uint32_t)(a3 & 0xFFU) << 16) |
                          ((uint32_t)(a2 & 0xFFU) << 8) | (uint32_t)(a1 & 0xFFU);
        sdl_ret(vm, (uint64_t)sdl_rgba32_to_pixel(fmt, rgba32));
    } else if (strcmp(sym, "SDL_SetColorKey") == 0) {
        HeadlessSurface *s = find_surface(a0);
        if (s) {
            s->has_colorkey = (a1 != 0ULL);
            s->colorkey = sdl_pixel_to_rgba32(s->format, (uint32_t)a2);
        }
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_CreateTextureFromSurface") == 0) {
        HeadlessSurface *s = find_surface(a1);
        uint64_t tex_va = 0ULL;
        if (!s) {
            sdl_set_error("SDL_CreateTextureFromSurface: invalid surface 0x%llx", (unsigned long long)a1);
        } else {
            sync_surface_from_guest(vm, s, pc);
            for (int i = 0; i < SDL_HEADLESS_MAX_TEXTURES; i++) {
                if (!g_sdl.textures[i].in_use) {
                    HeadlessTexture *t = &g_sdl.textures[i];
                    t->in_use = 1;
                    t->w = s->w;
                    t->h = s->h;
                    t->format = CANOPUS_SDL_FMT_ABGR8888;
                    t->access = 0;
                    t->blend_mode = (s->has_colorkey || s->bytes_pp == 4) ? 1 : 0;
                    t->alpha_mod = 255;
                    t->color_r = 255;
                    t->color_g = 255;
                    t->color_b = 255;
                    t->pixels = (uint32_t *)calloc((size_t)t->w * (size_t)t->h, sizeof(uint32_t));
                    if (!t->pixels) {
                        t->in_use = 0;
                        sdl_set_error("SDL_CreateTextureFromSurface: out of host memory (%dx%d)", t->w, t->h);
                        break;
                    }
                    if (s->pixels) {
                        size_t n = (size_t)t->w * (size_t)t->h;
                        for (size_t k = 0; k < n; k++) {
                            uint32_t px = s->pixels[k];
                            if (s->has_colorkey && (px & 0x00FFFFFFU) == (s->colorkey & 0x00FFFFFFU)) {
                                px = 0U;
                            }
                            t->pixels[k] = px;
                        }
                    }
                    if (t->guest_va == 0ULL) t->guest_va = chimera_rt_alloc_arena(vm, 32, 16);
                    tex_va = t->guest_va;
                    if (tex_va == 0ULL) {
                        free(t->pixels); t->pixels = NULL; t->in_use = 0;
                        sdl_set_error("SDL_CreateTextureFromSurface: guest arena exhausted");
                    }
                    break;
                }
            }
            if (tex_va == 0ULL && g_sdl.err_msg[0] == '\0') {
                sdl_set_error("SDL_CreateTextureFromSurface: texture table full (%d)", SDL_HEADLESS_MAX_TEXTURES);
            }
        }
        sdl_ret(vm, tex_va);
    } else if (strcmp(sym, "SDL_FreeSurface") == 0) {
        HeadlessSurface *s = find_surface(a0);
        if (s) {
            free(s->pixels);
            s->pixels = NULL;
            if (s->pix_va) { sdl_guest_free(vm, s->pix_va); s->pix_va = 0; }
            s->pix_cap = 0;
            s->in_use = 0;
        }
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_DestroyTexture") == 0) {
        HeadlessTexture *t = find_texture(a0);
        if (t) {
            if (g_sdl.render_target_va == a0) g_sdl.render_target_va = 0ULL;
            free(t->pixels);
            t->pixels = NULL;
            t->in_use = 0;
        }
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_GetBasePath") == 0) {
        const char *bp = getenv("CANOPUS_SDL_BASE_PATH");
        if (!bp || !*bp) bp = "./";
        size_t len = strlen(bp) + 1U;
        uint64_t va = sdl_guest_alloc(vm, len, 1);
        if (!va) va = chimera_rt_alloc_arena(vm, len, 8);
        if (va) {
            for (size_t i = 0; i < len; i++) chimera_rt_store(vm, va + i, 1, (uint8_t)bp[i], pc);
        }
        sdl_ret(vm, va);
    } else if (strcmp(sym, "SDL_SetHint") == 0) {
        sdl_ret(vm, 1ULL);
    } else if (strcmp(sym, "SDL_free") == 0) {
        sdl_guest_free(vm, a0);
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_GL_SetAttribute") == 0 || strcmp(sym, "SDL_ShowCursor") == 0) {
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_GetError") == 0) {
        size_t n = strlen(g_sdl.err_msg);
        if (n > 127) n = 127;
        for (size_t i = 0; i < n; i++) chimera_rt_store(vm, g_sdl.err_va + i, 1, (uint8_t)g_sdl.err_msg[i], pc);
        chimera_rt_store(vm, g_sdl.err_va + n, 1, 0, pc);
        sdl_ret(vm, g_sdl.err_va);
    } else if (strcmp(sym, "SDL_OpenAudio") == 0 || strcmp(sym, "SDL_OpenAudioDevice") == 0) {
        uint64_t desired_va = (strcmp(sym, "SDL_OpenAudio") == 0) ? a0 : a2;
        uint64_t obtained_va = (strcmp(sym, "SDL_OpenAudio") == 0) ? a1 : a3;
        if (desired_va != 0ULL) {
            int freq = (int)(int32_t)chimera_rt_load(vm, desired_va + 0, 4, pc);
            uint8_t ch = (uint8_t)chimera_rt_load(vm, desired_va + 6, 1, pc);
            uint64_t cb = chimera_rt_load(vm, desired_va + 16, 8, pc);
            uint64_t ud = chimera_rt_load(vm, desired_va + 24, 8, pc);
            if (freq > 0) g_sdl.audio_freq = freq;
            if (ch > 0) g_sdl.audio_channels = ch;
            g_sdl.audio_callback_pc = cb;
            g_sdl.audio_userdata = ud;
            if (obtained_va != 0ULL) {
                for (uint64_t off = 0; off < 32; off += 8) {
                    uint64_t w = chimera_rt_load(vm, desired_va + off, 8, pc);
                    chimera_rt_store(vm, obtained_va + off, 8, w, pc);
                }
            }
        }
        g_sdl.audio_open = 1;
        g_sdl.audio_is_win64 = is_win64;
        g_sdl.audio_paused = 1;
        sdl_ret(vm, (strcmp(sym, "SDL_OpenAudioDevice") == 0) ? 1ULL : 0ULL);
    } else if (strcmp(sym, "SDL_PauseAudio") == 0) {
        g_sdl.audio_paused = (int)a0;
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_PauseAudioDevice") == 0) {
        g_sdl.audio_paused = (int)a1;
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_QueueAudio") == 0) {
        uint64_t data_va = a1;
        uint32_t len = (uint32_t)a2;
        if (data_va != 0ULL && len > 0U && len <= 1024U * 1024U) {
            uint8_t *host_buf = chimera_rt_host_ptr(vm, data_va, len, 0, pc);
            if (host_buf) sdl_audio_append(host_buf, len);
        }
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_CloseAudio") == 0 || strcmp(sym, "SDL_CloseAudioDevice") == 0) {
        g_sdl.audio_open = 0;
        sdl_ret(vm, 0ULL);
    /* ---- Additional SDL2 graphics, surface, RWops, input & audio thunks ---- */
    } else if (strcmp(sym, "SDL_VideoQuit") == 0 || strcmp(sym, "SDL_SetWindowIcon") == 0 ||
               strcmp(sym, "SDL_SetWindowPosition") == 0 ||
               strcmp(sym, "SDL_FreeCursor") == 0 || strcmp(sym, "SDL_GameControllerClose") == 0 ||
               strcmp(sym, "SDL_HapticClose") == 0) {
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_UnlockSurface") == 0) {
        HeadlessSurface *s = find_surface(a0);
        if (s) sync_surface_from_guest(vm, s, pc);
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_SetRenderTarget") == 0) {
        if (a1 != 0ULL && !find_texture(a1)) {
            sdl_set_error("SDL_SetRenderTarget: invalid texture 0x%llx", (unsigned long long)a1);
            sdl_ret(vm, (uint64_t)(int64_t)-1);
        } else {
            g_sdl.render_target_va = a1;
            sdl_ret(vm, 0ULL);
        }
    } else if (strcmp(sym, "SDL_SetTextureBlendMode") == 0) {
        HeadlessTexture *t = find_texture(a0);
        if (t) t->blend_mode = (int)(int32_t)a1;
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_SetRenderDrawBlendMode") == 0) {
        g_sdl.draw_blend_mode = (int)(int32_t)a1;
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_RenderSetClipRect") == 0) {
        if (a1 == 0ULL) {
            g_sdl.has_clip = 0;
        } else {
            g_sdl.has_clip = 1;
            g_sdl.clip_x = (int)(int32_t)chimera_rt_load(vm, a1 + 0, 4, pc);
            g_sdl.clip_y = (int)(int32_t)chimera_rt_load(vm, a1 + 4, 4, pc);
            g_sdl.clip_w = (int)(int32_t)chimera_rt_load(vm, a1 + 8, 4, pc);
            g_sdl.clip_h = (int)(int32_t)chimera_rt_load(vm, a1 + 12, 4, pc);
        }
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_SetTextureAlphaMod") == 0) {
        HeadlessTexture *t = find_texture(a0);
        if (t) t->alpha_mod = (uint8_t)(a1 & 0xFFU);
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_SetTextureColorMod") == 0) {
        HeadlessTexture *t = find_texture(a0);
        if (t) {
            t->color_r = (uint8_t)(a1 & 0xFFU);
            t->color_g = (uint8_t)(a2 & 0xFFU);
            t->color_b = (uint8_t)(a3 & 0xFFU);
        }
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_LockSurface") == 0 || strcmp(sym, "SDL_CaptureMouse") == 0) {
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_SetError") == 0) {
        if (a0) chimera_rt_copy_cstr(vm, a0, g_sdl.err_msg, sizeof(g_sdl.err_msg), pc);
        else g_sdl.err_msg[0] = '\0';
        sdl_ret(vm, (uint64_t)(int64_t)-1);
    } else if (strcmp(sym, "SDL_RenderGetClipRect") == 0) {
        if (a1) {
            if (g_sdl.has_clip) {
                chimera_rt_store(vm, a1 + 0, 4, (uint32_t)g_sdl.clip_x, pc);
                chimera_rt_store(vm, a1 + 4, 4, (uint32_t)g_sdl.clip_y, pc);
                chimera_rt_store(vm, a1 + 8, 4, (uint32_t)g_sdl.clip_w, pc);
                chimera_rt_store(vm, a1 + 12, 4, (uint32_t)g_sdl.clip_h, pc);
            } else {
                chimera_rt_store(vm, a1 + 0, 4, 0, pc);
                chimera_rt_store(vm, a1 + 4, 4, 0, pc);
                chimera_rt_store(vm, a1 + 8, 4, 0, pc);
                chimera_rt_store(vm, a1 + 12, 4, 0, pc);
            }
        }
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_GetWindowPosition") == 0) {
        if (a1) chimera_rt_store(vm, a1, 4, 0, pc);
        if (a2) chimera_rt_store(vm, a2, 4, 0, pc);
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_GetWindowSize") == 0) {
        if (a1) chimera_rt_store(vm, a1, 4, (uint32_t)g_sdl.width, pc);
        if (a2) chimera_rt_store(vm, a2, 4, (uint32_t)g_sdl.height, pc);
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_GetCurrentDisplayMode") == 0) {
        if (a1) {
            chimera_rt_store(vm, a1 + 0, 4, 0x16362004U, pc);
            chimera_rt_store(vm, a1 + 4, 4, 1280U, pc);
            chimera_rt_store(vm, a1 + 8, 4, 720U, pc);
            chimera_rt_store(vm, a1 + 12, 4, 60U, pc);
            chimera_rt_store(vm, a1 + 16, 8, 0ULL, pc);
        }
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_GetRendererInfo") == 0) {
        if (a1) {
            uint64_t nva = sdl_copy_str(vm, "canopus-headless-gles2", pc);
            uint8_t *p = chimera_rt_host_ptr(vm, a1, 88, 1, pc);
            if (p) {
                memset(p, 0, 88);
                memcpy(p + 0, &nva, 8);
                uint32_t fl = 0x0EU;
                uint32_t nfmt = 1;
                uint32_t fmt0 = 0x16362004U;
                uint32_t max_wh = 4096;
                memcpy(p + 8, &fl, 4);
                memcpy(p + 12, &nfmt, 4);
                memcpy(p + 16, &fmt0, 4);
                memcpy(p + 80, &max_wh, 4);
                memcpy(p + 84, &max_wh, 4);
            }
        }
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_CreateTexture") == 0) {
        uint32_t fmt = (uint32_t)a1;
        int access = (int32_t)a2;
        int tw = (int32_t)a3, th = (int32_t)a4;
        uint64_t tex_va = 0ULL;
        if (tw <= 0 || th <= 0 || tw > 8192 || th > 8192) {
            sdl_set_error("SDL_CreateTexture: invalid dimensions %dx%d", tw, th);
        } else {
            for (int i = 0; i < SDL_HEADLESS_MAX_TEXTURES; i++) {
                if (!g_sdl.textures[i].in_use) {
                    HeadlessTexture *t = &g_sdl.textures[i];
                    t->in_use = 1;
                    t->w = tw;
                    t->h = th;
                    t->format = fmt ? fmt : CANOPUS_SDL_FMT_ARGB8888;
                    t->access = access;
                    t->blend_mode = 0;
                    t->alpha_mod = 255;
                    t->color_r = 255;
                    t->color_g = 255;
                    t->color_b = 255;
                    t->pixels = (uint32_t *)calloc((size_t)tw * (size_t)th, sizeof(uint32_t));
                    if (!t->pixels) {
                        t->in_use = 0;
                        sdl_set_error("SDL_CreateTexture: out of host memory (%dx%d)", tw, th);
                        break;
                    }
                    if (t->guest_va == 0ULL) t->guest_va = chimera_rt_alloc_arena(vm, 32, 16);
                    tex_va = t->guest_va;
                    if (tex_va == 0ULL) {
                        free(t->pixels); t->pixels = NULL; t->in_use = 0;
                        sdl_set_error("SDL_CreateTexture: guest arena exhausted");
                    }
                    break;
                }
            }
            if (tex_va == 0ULL && g_sdl.err_msg[0] == '\0') {
                sdl_set_error("SDL_CreateTexture: texture table full (%d)", SDL_HEADLESS_MAX_TEXTURES);
            }
        }
        sdl_ret(vm, tex_va);
    } else if (strcmp(sym, "SDL_UpdateTexture") == 0) {
        HeadlessTexture *t = find_texture(a0);
        uint64_t rect_va = a1;
        uint64_t pix_va = a2;
        int pitch = (int32_t)a3;
        g_sdl_tex_updates++;
        g_sdl.draw_ops_total++;
        int rc = 0;
        if (!t || !t->pixels) {
            sdl_set_error("SDL_UpdateTexture: invalid texture 0x%llx", (unsigned long long)a0);
            rc = -1;
        } else if (pix_va && pitch > 0) {
            int rx = 0, ry = 0, rw = t->w, rh = t->h;
            if (rect_va != 0ULL) {
                rx = (int)(int32_t)chimera_rt_load(vm, rect_va + 0, 4, pc);
                ry = (int)(int32_t)chimera_rt_load(vm, rect_va + 4, 4, pc);
                rw = (int)(int32_t)chimera_rt_load(vm, rect_va + 8, 4, pc);
                rh = (int)(int32_t)chimera_rt_load(vm, rect_va + 12, 4, pc);
            }
            if (rx < 0) { rw += rx; rx = 0; }
            if (ry < 0) { rh += ry; ry = 0; }
            if (rx + rw > t->w) rw = t->w - rx;
            if (ry + rh > t->h) rh = t->h - ry;
            if (rw > 0 && rh > 0) {
                uint8_t bpp_bits, bytes_pp, rs, gs, bs, as;
                uint32_t rm, gm, bm, am;
                sdl_format_layout(t->format, &bpp_bits, &bytes_pp, &rm, &gm, &bm, &am, &rs, &gs, &bs, &as);
                size_t row_bytes = (size_t)rw * (size_t)bytes_pp;
                size_t need = (size_t)(rh - 1) * (size_t)pitch + (row_bytes < (size_t)pitch ? row_bytes : (size_t)pitch);
                if (need > 0 && need <= 16U * 1024U * 1024U) {
                    const uint8_t *src = chimera_rt_host_ptr(vm, pix_va, (uint64_t)need, 0, pc);
                    if (src) {
                        for (int y = 0; y < rh; y++) {
                            const uint8_t *srow = src + (size_t)y * (size_t)pitch;
                            uint32_t *drow = t->pixels + (size_t)(ry + y) * (size_t)t->w + (size_t)rx;
                            if (bytes_pp == 4) {
                                int max_x = rw;
                                if ((size_t)max_x * 4U > (size_t)pitch) max_x = pitch / 4;
                                for (int x = 0; x < max_x; x++) {
                                    uint32_t raw;
                                    memcpy(&raw, srow + (size_t)x * 4U, 4);
                                    drow[x] = sdl_pixel_to_rgba32(t->format, raw);
                                }
                            } else if (bytes_pp == 3) {
                                int max_x = rw;
                                if ((size_t)max_x * 3U > (size_t)pitch) max_x = pitch / 3;
                                for (int x = 0; x < max_x; x++) {
                                    uint8_t c0 = srow[x * 3 + 0], c1 = srow[x * 3 + 1], c2 = srow[x * 3 + 2];
                                    if (t->format == CANOPUS_SDL_FMT_BGR24) {
                                        drow[x] = 0xFF000000U | ((uint32_t)c0 << 16) | ((uint32_t)c1 << 8) | (uint32_t)c2;
                                    } else {
                                        drow[x] = 0xFF000000U | ((uint32_t)c2 << 16) | ((uint32_t)c1 << 8) | (uint32_t)c0;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        sdl_ret(vm, (uint64_t)(int64_t)rc);
    } else if (strcmp(sym, "SDL_RenderDrawPoint") == 0 || strcmp(sym, "SDL_RenderDrawLine") == 0 ||
               strcmp(sym, "SDL_RenderDrawRect") == 0) {
        g_sdl.draw_ops_total++;
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_AllocFormat") == 0) {
        uint32_t fmt = (uint32_t)a0;
        uint64_t fva = sdl_guest_alloc(vm, 64, 1);
        if (!fva) fva = chimera_rt_alloc_arena(vm, 64, 16);
        uint8_t *p = fva ? chimera_rt_host_ptr(vm, fva, 64, 1, pc) : NULL;
        sdl_write_pixel_format_struct(p, fmt ? fmt : CANOPUS_SDL_FMT_ARGB8888);
        sdl_ret(vm, fva);
    } else if (strcmp(sym, "SDL_FreeFormat") == 0) {
        sdl_guest_free(vm, a0);
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_MapRGBA") == 0) {
        uint32_t fmt = a0 ? (uint32_t)chimera_rt_load(vm, a0, 4, pc) : CANOPUS_SDL_FMT_ARGB8888;
        uint32_t rgba32 = ((uint32_t)(a4 & 0xFFU) << 24) | ((uint32_t)(a3 & 0xFFU) << 16) |
                          ((uint32_t)(a2 & 0xFFU) << 8) | (uint32_t)(a1 & 0xFFU);
        sdl_ret(vm, (uint64_t)sdl_rgba32_to_pixel(fmt, rgba32));
    } else if (strcmp(sym, "SDL_GetRGBA") == 0) {
        uint32_t raw = (uint32_t)a0;
        uint32_t fmt = a1 ? (uint32_t)chimera_rt_load(vm, a1, 4, pc) : CANOPUS_SDL_FMT_ARGB8888;
        uint32_t rgba32 = sdl_pixel_to_rgba32(fmt, raw);
        if (a2) chimera_rt_store(vm, a2, 1, rgba32 & 0xFFU, pc);
        if (a3) chimera_rt_store(vm, a3, 1, (rgba32 >> 8) & 0xFFU, pc);
        if (a4) chimera_rt_store(vm, a4, 1, (rgba32 >> 16) & 0xFFU, pc);
        if (a5) chimera_rt_store(vm, a5, 1, (rgba32 >> 24) & 0xFFU, pc);
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_CreateRGBSurfaceWithFormatFrom") == 0) {
        int w = (int32_t)a1, h = (int32_t)a2, depth = (int32_t)a3, pitch = (int32_t)a4;
        uint32_t fmt = (uint32_t)a5;
        if (w <= 0) w = 16;
        if (h <= 0) h = 16;
        if (!fmt) fmt = (depth == 24) ? CANOPUS_SDL_FMT_RGB24 : CANOPUS_SDL_FMT_ARGB8888;
        uint8_t bpp_bits, bytes_pp, rs, gs, bs, as;
        uint32_t rm, gm, bm, am;
        sdl_format_layout(fmt, &bpp_bits, &bytes_pp, &rm, &gm, &bm, &am, &rs, &gs, &bs, &as);
        if (pitch <= 0) pitch = w * (int)bytes_pp;
        uint32_t *px = (uint32_t *)calloc((size_t)w * (size_t)h, sizeof(uint32_t));
        if (a0 != 0ULL && px && pitch > 0 && (size_t)h * (size_t)pitch <= 16U * 1024U * 1024U) {
            size_t row_bytes = (size_t)w * (size_t)bytes_pp;
            size_t need = (size_t)(h - 1) * (size_t)pitch + (row_bytes < (size_t)pitch ? row_bytes : (size_t)pitch);
            const uint8_t *src = chimera_rt_host_ptr(vm, a0, (uint64_t)need, 0, pc);
            if (src) {
                for (int y = 0; y < h; y++) {
                    const uint8_t *row = src + (size_t)y * (size_t)pitch;
                    for (int x = 0; x < w; x++) {
                        if (bytes_pp == 4) {
                            uint32_t v;
                            memcpy(&v, row + x * 4, 4);
                            px[(size_t)y * (size_t)w + (size_t)x] = sdl_pixel_to_rgba32(fmt, v);
                        } else if (fmt == CANOPUS_SDL_FMT_BGR24) {
                            px[(size_t)y * (size_t)w + (size_t)x] =
                                (255U << 24) | ((uint32_t)row[x*3+0] << 16) | ((uint32_t)row[x*3+1] << 8) | (uint32_t)row[x*3+2];
                        } else {
                            px[(size_t)y * (size_t)w + (size_t)x] =
                                (255U << 24) | ((uint32_t)row[x*3+2] << 16) | ((uint32_t)row[x*3+1] << 8) | (uint32_t)row[x*3+0];
                        }
                    }
                }
            }
        }
        uint64_t sva = create_surface(vm, w, h, fmt, px, pc);
        free(px);
        sdl_ret(vm, sva);
    } else if (strcmp(sym, "SDL_ConvertSurfaceFormat") == 0) {
        HeadlessSurface *s = find_surface(a0);
        uint32_t fmt = (uint32_t)a1;
        if (!fmt) fmt = CANOPUS_SDL_FMT_ARGB8888;
        int w = s ? s->w : 16, h = s ? s->h : 16;
        if (s) sync_surface_from_guest(vm, s, pc);
        uint32_t *px = (uint32_t *)calloc((size_t)w * (size_t)h, sizeof(uint32_t));
        if (s && s->pixels && px) memcpy(px, s->pixels, (size_t)w * (size_t)h * sizeof(uint32_t));
        uint64_t sva = create_surface(vm, w, h, fmt, px, pc);
        if (sva && s && s->has_colorkey) {
            HeadlessSurface *ns = find_surface(sva);
            if (ns) { ns->has_colorkey = 1; ns->colorkey = s->colorkey; }
        }
        free(px);
        sdl_ret(vm, sva);
    } else if (strcmp(sym, "SDL_RWFromMem") == 0) {
        uint64_t rva = 0ULL;
        for (int i = 0; i < SDL_HEADLESS_MAX_RWOPS; i++) {
            if (!g_sdl.rwops[i].in_use) {
                g_sdl.rwops[i].in_use = 1;
                g_sdl.rwops[i].fp = NULL;
                g_sdl.rwops[i].mem_va = a0;
                g_sdl.rwops[i].mem_size = (size_t)((int32_t)a1 > 0 ? (int32_t)a1 : 0);
                g_sdl.rwops[i].mem_pos = 0;
                if (g_sdl.rwops[i].guest_va == 0ULL) {
                    g_sdl.rwops[i].guest_va = chimera_rt_alloc_arena(vm, 64, 16);
                }
                rva = g_sdl.rwops[i].guest_va;
                if (!rva) { g_sdl.rwops[i].in_use = 0; sdl_set_error("Out of arena memory for SDL_RWFromMem"); }
                break;
            }
        }
        sdl_ret(vm, rva);
    } else if (strcmp(sym, "SDL_RWread") == 0) {
        HeadlessRwOps *rw = find_rwops(a0);
        size_t sz = (size_t)a2, cnt = (size_t)a3;
        size_t got = 0;
        if (rw && a1 && sz > 0 && cnt > 0) {
            uint8_t *dst = chimera_rt_host_ptr(vm, a1, sz * cnt, 1, pc);
            if (dst && rw->fp) {
                got = fread(dst, sz, cnt, rw->fp);
            } else if (dst && rw->mem_va && rw->mem_pos < rw->mem_size) {
                size_t avail = (rw->mem_size - rw->mem_pos) / sz;
                if (avail > cnt) avail = cnt;
                const uint8_t *src = chimera_rt_host_ptr(vm, rw->mem_va + rw->mem_pos, avail * sz, 0, pc);
                if (src && avail > 0) {
                    memcpy(dst, src, avail * sz);
                    rw->mem_pos += avail * sz;
                    got = avail;
                }
            }
        }
        sdl_ret(vm, (uint64_t)got);
    } else if (strcmp(sym, "SDL_RWseek") == 0) {
        HeadlessRwOps *rw = find_rwops(a0);
        int64_t pos = -1;
        if (rw && rw->fp) {
            if (fseek(rw->fp, (long)(int64_t)a1, (int32_t)a2) == 0) pos = (int64_t)ftell(rw->fp);
        } else if (rw && rw->mem_va) {
            int64_t off = (int64_t)a1;
            int64_t base = ((int32_t)a2 == 1) ? (int64_t)rw->mem_pos : (((int32_t)a2 == 2) ? (int64_t)rw->mem_size : 0);
            int64_t np = base + off;
            if (np < 0) np = 0;
            if ((size_t)np > rw->mem_size) np = (int64_t)rw->mem_size;
            rw->mem_pos = (size_t)np;
            pos = np;
        }
        sdl_ret(vm, (uint64_t)pos);
    } else if (strcmp(sym, "SDL_RWtell") == 0) {
        HeadlessRwOps *rw = find_rwops(a0);
        int64_t pos = -1;
        if (rw && rw->fp) pos = (int64_t)ftell(rw->fp);
        else if (rw && rw->mem_va) pos = (int64_t)rw->mem_pos;
        sdl_ret(vm, (uint64_t)pos);
    } else if (strcmp(sym, "SDL_RWclose") == 0) {
        HeadlessRwOps *rw = find_rwops(a0);
        if (rw) { if (rw->fp) { fclose(rw->fp); rw->fp = NULL; } rw->in_use = 0; }
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_GetPlatform") == 0) {
        sdl_ret(vm, sdl_copy_str(vm, "Android", pc));
    } else if (strcmp(sym, "SDL_GetScancodeName") == 0) {
        sdl_ret(vm, sdl_copy_str(vm, "Key", pc));
    } else if (strcmp(sym, "SDL_GetModState") == 0 || strcmp(sym, "SDL_GetMouseState") == 0 ||
               strcmp(sym, "SDL_NumJoysticks") == 0 || strcmp(sym, "SDL_IsGameController") == 0 ||
               strcmp(sym, "SDL_JoystickIsHaptic") == 0 || strcmp(sym, "SDL_EventState") == 0) {
        if (strcmp(sym, "SDL_GetMouseState") == 0) {
            if (a0) chimera_rt_store(vm, a0, 4, 0, pc);
            if (a1) chimera_rt_store(vm, a1, 4, 0, pc);
        }
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_CreateSystemCursor") == 0) {
        if (g_sdl.cursor_va == 0ULL) g_sdl.cursor_va = chimera_rt_alloc_arena(vm, 16, 16);
        sdl_ret(vm, g_sdl.cursor_va);
    } else if (strcmp(sym, "SDL_GameControllerOpen") == 0 || strcmp(sym, "SDL_GameControllerName") == 0 ||
               strcmp(sym, "SDL_GameControllerGetJoystick") == 0 || strcmp(sym, "SDL_JoystickName") == 0 ||
               strcmp(sym, "SDL_HapticOpenFromJoystick") == 0) {
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_GameControllerAddMappingsFromRW") == 0) {
        HeadlessRwOps *rw = find_rwops(a0);
        if (rw && a1) { if (rw->fp) { fclose(rw->fp); rw->fp = NULL; } rw->in_use = 0; }
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_GameControllerGetAxisFromString") == 0 ||
               strcmp(sym, "SDL_GameControllerGetButtonFromString") == 0 ||
               strcmp(sym, "SDL_JoystickInstanceID") == 0 ||
               strcmp(sym, "SDL_HapticRumbleInit") == 0 || strcmp(sym, "SDL_HapticRumblePlay") == 0 ||
               strcmp(sym, "SDL_HapticNewEffect") == 0 || strcmp(sym, "SDL_HapticRunEffect") == 0) {
        sdl_ret(vm, (uint64_t)(int64_t)-1);
    } else if (strcmp(sym, "SDL_HapticQuery") == 0) {
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_JoystickGetGUID") == 0 || strcmp(sym, "SDL_JoystickGetGUIDFromString") == 0) {
        if (is_win64) {
            if (a0) memset(chimera_rt_host_ptr(vm, a0, 16, 1, pc), 0, 16);
            sdl_ret(vm, a0);
        } else {
            sdl_ret(vm, 0ULL);
            vm->regs[CHIMERA_REG_RDX][0] = 0ULL;
            vm->regs[CHIMERA_REG_RDX][1] = ~0ULL;
        }
    } else if (strcmp(sym, "SDL_malloc") == 0) {
        size_t sz = (size_t)a0;
        sdl_ret(vm, sdl_guest_alloc(vm, sz, 0));
    } else if (strcmp(sym, "SDL_realloc") == 0) {
        uint64_t old_ptr = a0;
        size_t sz = (size_t)a1;
        sdl_ret(vm, sdl_guest_realloc(vm, old_ptr, sz, pc));
    } else if (strcmp(sym, "SDL_BuildAudioCVT") == 0 || strcmp(sym, "SDL_ConvertAudio") == 0) {
        if (strcmp(sym, "SDL_BuildAudioCVT") == 0 && a0) {
            uint8_t *p = chimera_rt_host_ptr(vm, a0, 136, 1, pc);
            if (p) { memset(p, 0, 136); uint32_t lm = 1; memcpy(p + 28, &lm, 4); }
        }
        sdl_ret(vm, 0ULL);
    /* ---- Headless SDL2_mixer verification bridge ---- */
    } else if (strcmp(sym, "Mix_Init") == 0) {
        sdl_ret(vm, a0);
    } else if (strcmp(sym, "Mix_Quit") == 0 || strcmp(sym, "Mix_CloseAudio") == 0 ||
               strcmp(sym, "Mix_Pause") == 0 || strcmp(sym, "Mix_Resume") == 0) {
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "Mix_FreeChunk") == 0 || strcmp(sym, "Mix_FreeMusic") == 0) {
        sdl_guest_free(vm, a0);
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "Mix_OpenAudioDevice") == 0) {
        g_sdl.audio_open = 1;
        g_sdl.audio_paused = 0;
        if ((int32_t)a0 > 0) g_sdl.audio_freq = (int32_t)a0;
        if ((int32_t)a2 > 0) g_sdl.audio_channels = (int32_t)a2;
        int16_t init_pcm[256];
        for (int i = 0; i < 256; i++) init_pcm[i] = (int16_t)((i % 32 < 16) ? 1200 : -1200);
        sdl_audio_append((const uint8_t *)init_pcm, sizeof(init_pcm));
        fprintf(stderr, "[canopus-sdl2-headless] Mix_OpenAudioDevice freq=%d ch=%d\n", g_sdl.audio_freq, g_sdl.audio_channels);
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "Mix_QuerySpec") == 0) {
        if (a0) chimera_rt_store(vm, a0, 4, (uint32_t)g_sdl.audio_freq, pc);
        if (a1) chimera_rt_store(vm, a1, 2, 0x8010U, pc);
        if (a2) chimera_rt_store(vm, a2, 4, (uint32_t)g_sdl.audio_channels, pc);
        sdl_ret(vm, g_sdl.audio_open ? 1ULL : 0ULL);
    } else if (strcmp(sym, "Mix_AllocateChannels") == 0) {
        int n = (int32_t)a0;
        if (n >= 0) g_mix_channels = (uint32_t)n;
        sdl_ret(vm, (uint64_t)g_mix_channels);
    } else if (strcmp(sym, "Mix_LoadWAV") == 0 || strcmp(sym, "Mix_LoadWAV_RW") == 0 ||
               strcmp(sym, "Mix_QuickLoad_RAW") == 0) {
        g_mix_chunks_loaded++;
        if (strcmp(sym, "Mix_LoadWAV_RW") == 0 && a1) {
            HeadlessRwOps *rw = find_rwops(a0);
            if (rw) { if (rw->fp) { fclose(rw->fp); rw->fp = NULL; } rw->in_use = 0; }
        }
        uint64_t va = sdl_guest_alloc(vm, 32, 1);
        if (!va) va = chimera_rt_alloc_arena(vm, 32, 16);
        sdl_ret(vm, va);
    } else if (strcmp(sym, "Mix_LoadMUS") == 0 || strcmp(sym, "Mix_LoadMUS_RW") == 0) {
        g_mix_music_loaded++;
        if (strcmp(sym, "Mix_LoadMUS_RW") == 0 && a1) {
            HeadlessRwOps *rw = find_rwops(a0);
            if (rw) { if (rw->fp) { fclose(rw->fp); rw->fp = NULL; } rw->in_use = 0; }
        }
        uint64_t va = sdl_guest_alloc(vm, 32, 1);
        if (!va) va = chimera_rt_alloc_arena(vm, 32, 16);
        sdl_ret(vm, va);
    } else if (strcmp(sym, "Mix_PlayChannel") == 0) {
        g_mix_plays++;
        int16_t sfx_pcm[128];
        for (int i = 0; i < 128; i++) sfx_pcm[i] = (int16_t)((i % 16 < 8) ? 2400 : -2400);
        sdl_audio_append((const uint8_t *)sfx_pcm, sizeof(sfx_pcm));
        sdl_ret(vm, (int32_t)a0 < 0 ? 0ULL : a0);
    } else if (strcmp(sym, "Mix_HaltChannel") == 0 || strcmp(sym, "Mix_HaltMusic") == 0) {
        if (strcmp(sym, "Mix_HaltMusic") == 0) g_mix_music_playing = 0;
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "Mix_Playing") == 0) {
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "Mix_Volume") == 0) {
        sdl_ret(vm, 128ULL);
    } else if (strcmp(sym, "Mix_PlayMusic") == 0) {
        g_mix_music_playing = 1; g_mix_music_paused = 0; g_mix_plays++;
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "Mix_PauseMusic") == 0) {
        g_mix_music_paused = 1; sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "Mix_ResumeMusic") == 0) {
        g_mix_music_paused = 0; sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "Mix_PausedMusic") == 0) {
        sdl_ret(vm, (uint64_t)g_mix_music_paused);
    } else if (strcmp(sym, "Mix_PlayingMusic") == 0) {
        sdl_ret(vm, (uint64_t)g_mix_music_playing);
    } else if (strcmp(sym, "Mix_VolumeMusic") == 0) {
        int prev = g_mix_music_vol;
        if ((int32_t)a0 >= 0) g_mix_music_vol = (int32_t)a0;
        sdl_ret(vm, (uint64_t)prev);
    } else if (strcmp(sym, "Mix_SetPosition") == 0 || strcmp(sym, "Mix_RegisterEffect") == 0) {
        sdl_ret(vm, 1ULL);
    } else {
        handled = 0;
    }

    if (!handled) return 0;
    if (is_win64 && chimera_rt_shadow_pop) {
        uint64_t expected_sp = vm->regs[CHIMERA_REG_RSP][0];
        (void)chimera_rt_shadow_pop(vm, expected_sp, pc);
    }
    *next_pc_out = chimera_rt_pop64(vm, CHIMERA_REG_RSP, pc);
    return 1;
}
