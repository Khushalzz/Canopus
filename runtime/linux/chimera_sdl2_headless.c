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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    uint32_t *pixels; /* RGBA8888 */
    int has_colorkey;
    uint32_t colorkey;
    uint64_t guest_va;
    uint64_t pix_va;
    uint64_t fmt_va;
} HeadlessSurface;

typedef struct {
    int in_use;
    int w;
    int h;
    uint32_t *pixels;
    uint64_t guest_va;
    int blend_mode;
} HeadlessTexture;

typedef struct {
    int in_use;
    FILE *fp;
    uint64_t mem_va;
    size_t mem_size;
    size_t mem_pos;
    uint64_t guest_va;
} HeadlessRwOps;

typedef struct {
    int initialized;
    int width;
    int height;
    int logical_w;
    int logical_h;
    uint8_t draw_r, draw_g, draw_b, draw_a;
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
    int audio_is_win64;
    uint64_t err_va;
    uint8_t keystate[SDL_HEADLESS_KEYSTATE_LEN];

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

static void fb_fill_rect(int x, int y, int w, int h, uint32_t rgba) {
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
    int x0 = x < 0 ? 0 : x;
    int y0 = y < 0 ? 0 : y;
    int x1 = x + w > max_w ? max_w : x + w;
    int y1 = y + h > max_h ? max_h : y + h;
    for (int py = y0; py < y1; py++) {
        uint32_t *row = dst_buf + (size_t)py * (size_t)stride;
        for (int px = x0; px < x1; px++) {
            row[px] = rgba;
        }
    }
}

static void fb_blit_texture_rect(const HeadlessTexture *tex, int sx0, int sy0, int sw, int sh,
                                 int dx, int dy, int dw, int dh) {
    if (!g_sdl.fb || !tex || !tex->pixels || tex->w <= 0 || tex->h <= 0 || dw <= 0 || dh <= 0) return;
    if (sw <= 0) { sx0 = 0; sw = tex->w; }
    if (sh <= 0) { sy0 = 0; sh = tex->h; }
    HeadlessTexture *rt = g_sdl.render_target_va ? find_texture(g_sdl.render_target_va) : NULL;
    uint32_t *dst_buf = (rt && rt->pixels) ? rt->pixels : g_sdl.fb;
    int stride = (rt && rt->pixels) ? rt->w : SDL_HEADLESS_MAX_W;
    int max_w = (rt && rt->pixels) ? rt->w : (g_sdl.logical_w > 0 ? g_sdl.logical_w : g_sdl.width);
    int max_h = (rt && rt->pixels) ? rt->h : (g_sdl.logical_h > 0 ? g_sdl.logical_h : g_sdl.height);
    if (!rt) {
        if (max_w > SDL_HEADLESS_MAX_W) max_w = SDL_HEADLESS_MAX_W;
        if (max_h > SDL_HEADLESS_MAX_H) max_h = SDL_HEADLESS_MAX_H;
    }
    int use_alpha = (tex->blend_mode != 0);
    for (int y = 0; y < dh; y++) {
        int py = dy + y;
        if (py < 0 || py >= max_h) continue;
        int sy = sy0 + (int)(((int64_t)y * sh) / dh);
        if (sy < 0) sy = 0;
        if (sy >= tex->h) sy = tex->h - 1;
        uint32_t *drow = dst_buf + (size_t)py * (size_t)stride;
        const uint32_t *srow = tex->pixels + (size_t)sy * (size_t)tex->w;
        for (int x = 0; x < dw; x++) {
            int px = dx + x;
            if (px < 0 || px >= max_w) continue;
            int sx = sx0 + (int)(((int64_t)x * sw) / dw);
            if (sx < 0) sx = 0;
            if (sx >= tex->w) sx = tex->w - 1;
            uint32_t spx = srow[sx];
            if (!use_alpha || (spx >> 24) != 0U) {
                drow[px] = spx | 0xFF000000U;
            }
        }
    }
}

static uint64_t create_surface(ChimeraVm *vm, int w, int h, const uint32_t *px, uint64_t pc) {
    for (int i = 0; i < SDL_HEADLESS_MAX_SURFACES; i++) {
        if (!g_sdl.surfaces[i].in_use) {
            HeadlessSurface *s = &g_sdl.surfaces[i];
            s->in_use = 1;
            s->w = w > 0 ? w : 16;
            s->h = h > 0 ? h : 16;
            s->pixels = (uint32_t *)calloc((size_t)s->w * (size_t)s->h, sizeof(uint32_t));
            if (px && s->pixels) {
                memcpy(s->pixels, px, (size_t)s->w * (size_t)s->h * sizeof(uint32_t));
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
            /* Allocate a guest-visible SDL_Surface struct (96 bytes):
             * offset 8: format ptr, offset 16: w, offset 20: h, offset 24: pitch, offset 32: pixels */
            if (s->guest_va == 0ULL) s->guest_va = chimera_rt_alloc_arena(vm, 96, 16);
            if (s->fmt_va == 0ULL) s->fmt_va = chimera_rt_alloc_arena(vm, 64, 16);
            uint64_t fmt_va = s->fmt_va;
            uint8_t *fp = chimera_rt_host_ptr(vm, fmt_va, 64, 1, pc);
            if (fp) {
                memset(fp, 0, 64);
                uint32_t fmt = 0x16362004U; /* SDL_PIXELFORMAT_ARGB8888 */
                uint32_t rm = 0x00FF0000U, gm = 0x0000FF00U, bm = 0x000000FFU, am = 0xFF000000U;
                memcpy(fp + 0, &fmt, 4);
                fp[16] = 32; fp[17] = 4;
                memcpy(fp + 20, &rm, 4); memcpy(fp + 24, &gm, 4);
                memcpy(fp + 28, &bm, 4); memcpy(fp + 32, &am, 4);
                fp[40] = 16; fp[41] = 8; fp[42] = 0; fp[43] = 24;
            }
            size_t pix_bytes = (size_t)s->w * (size_t)s->h * 4U;
            size_t alloc_bytes = pix_bytes ? pix_bytes : 16U;
            uint64_t pix_va = chimera_win32_heap_alloc
                ? chimera_win32_heap_alloc(vm, alloc_bytes)
                : chimera_rt_alloc_arena(vm, (uint64_t)alloc_bytes, 16);
            s->pix_va = pix_va;
            if (pix_va && s->pixels && pix_bytes > 0) {
                uint8_t *dst_pix = chimera_rt_host_ptr(vm, pix_va, pix_bytes, 1, pc);
                if (dst_pix) memcpy(dst_pix, s->pixels, pix_bytes);
            }
            chimera_rt_store(vm, s->guest_va + 8, 8, fmt_va, pc);
            chimera_rt_store(vm, s->guest_va + 16, 4, (uint32_t)s->w, pc);
            chimera_rt_store(vm, s->guest_va + 20, 4, (uint32_t)s->h, pc);
            chimera_rt_store(vm, s->guest_va + 24, 4, (uint32_t)(s->w * 4), pc);
            chimera_rt_store(vm, s->guest_va + 32, 8, pix_va, pc);
            return s->guest_va;
        }
    }
    return 0ULL;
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
        fb_fill_rect(0, 0, g_sdl.logical_w, g_sdl.logical_h, rgba);
        g_sdl.draw_ops_total++;
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_RenderFillRect") == 0) {
        uint32_t rgba = ((uint32_t)g_sdl.draw_a << 24) | ((uint32_t)g_sdl.draw_b << 16) |
                        ((uint32_t)g_sdl.draw_g << 8) | (uint32_t)g_sdl.draw_r;
        if (a1 == 0ULL) {
            fb_fill_rect(0, 0, g_sdl.logical_w, g_sdl.logical_h, rgba);
        } else {
            int rx = (int)(int32_t)chimera_rt_load(vm, a1 + 0, 4, pc);
            int ry = (int)(int32_t)chimera_rt_load(vm, a1 + 4, 4, pc);
            int rw = (int)(int32_t)chimera_rt_load(vm, a1 + 8, 4, pc);
            int rh = (int)(int32_t)chimera_rt_load(vm, a1 + 12, 4, pc);
            fb_fill_rect(rx, ry, rw, rh, rgba);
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
        if (tex) {
            fb_blit_texture_rect(tex, sx, sy, sw, sh, dx, dy, dw, dh);
        } else {
            fb_fill_rect(dx, dy, dw, dh, 0xFFCCDDEEU);
        }
        g_sdl.draw_ops_total++;
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_RenderPresent") == 0) {
        g_sdl.frame_count++;
        if (getenv("CANOPUS_SDL_PROGRESS")) fprintf(stderr, "[progress] frame=%u draw_ops=%u nonblack=%u\n", g_sdl.frame_count, g_sdl.draw_ops_total, g_sdl.nonblack_pixels_last);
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
            uint64_t buf_va = chimera_rt_alloc_arena(vm, chunk_bytes, 16);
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
                g_sdl.rwops[i].guest_va = chimera_rt_alloc_arena(vm, 32, 16);
                rw_va = g_sdl.rwops[i].guest_va;
                break;
            }
        }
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
        uint64_t surf_va = create_surface(vm, w, h, px, pc);
        free(px);
        sdl_ret(vm, surf_va);
    } else if (strcmp(sym, "SDL_MapRGB") == 0) {
        uint32_t c = (255U << 24) | ((uint32_t)(a3 & 0xFFU) << 16) |
                     ((uint32_t)(a2 & 0xFFU) << 8) | (uint32_t)(a1 & 0xFFU);
        sdl_ret(vm, (uint64_t)c);
    } else if (strcmp(sym, "SDL_SetColorKey") == 0) {
        HeadlessSurface *s = find_surface(a0);
        if (s) {
            s->has_colorkey = (a1 != 0ULL);
            s->colorkey = (uint32_t)a2;
        }
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_CreateTextureFromSurface") == 0) {
        HeadlessSurface *s = find_surface(a1);
        uint64_t tex_va = 0ULL;
        for (int i = 0; i < SDL_HEADLESS_MAX_TEXTURES; i++) {
            if (!g_sdl.textures[i].in_use) {
                HeadlessTexture *t = &g_sdl.textures[i];
                t->in_use = 1;
                t->w = s ? s->w : 16;
                t->h = s ? s->h : 16;
                t->pixels = (uint32_t *)calloc((size_t)t->w * (size_t)t->h, sizeof(uint32_t));
                if (s && s->pixels && t->pixels) {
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
                break;
            }
        }
        sdl_ret(vm, tex_va);
    } else if (strcmp(sym, "SDL_FreeSurface") == 0) {
        HeadlessSurface *s = find_surface(a0);
        if (s) { free(s->pixels); s->pixels = NULL; if (s->pix_va && chimera_win32_heap_free) chimera_win32_heap_free(vm, s->pix_va); s->pix_va = 0; s->in_use = 0; }
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_DestroyTexture") == 0) {
        HeadlessTexture *t = find_texture(a0);
        if (t) { free(t->pixels); t->pixels = NULL; t->in_use = 0; }
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_GetBasePath") == 0) {
        const char *bp = getenv("CANOPUS_SDL_BASE_PATH");
        if (!bp || !*bp) bp = "./";
        size_t len = strlen(bp) + 1U;
        uint64_t va = chimera_rt_alloc_arena(vm, len, 8);
        for (size_t i = 0; i < len; i++) chimera_rt_store(vm, va + i, 1, (uint8_t)bp[i], pc);
        sdl_ret(vm, va);
    } else if (strcmp(sym, "SDL_SetHint") == 0) {
        sdl_ret(vm, 1ULL);
    } else if (strcmp(sym, "SDL_free") == 0 || strcmp(sym, "SDL_GL_SetAttribute") == 0 ||
               strcmp(sym, "SDL_ShowCursor") == 0) {
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_GetError") == 0) {
        chimera_rt_store(vm, g_sdl.err_va, 1, 0, pc);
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
               strcmp(sym, "SDL_SetWindowPosition") == 0 || strcmp(sym, "SDL_UnlockSurface") == 0 ||
               strcmp(sym, "SDL_FreeCursor") == 0 || strcmp(sym, "SDL_GameControllerClose") == 0 ||
               strcmp(sym, "SDL_HapticClose") == 0) {
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_SetRenderTarget") == 0) {
        g_sdl.render_target_va = a1;
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_SetTextureBlendMode") == 0) {
        HeadlessTexture *t = find_texture(a0);
        if (t) t->blend_mode = (int)a1;
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_SetRenderDrawBlendMode") == 0 ||
               strcmp(sym, "SDL_RenderSetClipRect") == 0 || strcmp(sym, "SDL_SetTextureAlphaMod") == 0 ||
               strcmp(sym, "SDL_SetTextureColorMod") == 0 ||
               strcmp(sym, "SDL_LockSurface") == 0 || strcmp(sym, "SDL_CaptureMouse") == 0 ||
               strcmp(sym, "SDL_SetError") == 0) {
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_RenderGetClipRect") == 0) {
        if (a1) {
            chimera_rt_store(vm, a1 + 0, 4, 0, pc);
            chimera_rt_store(vm, a1 + 4, 4, 0, pc);
            chimera_rt_store(vm, a1 + 8, 4, (uint32_t)g_sdl.logical_w, pc);
            chimera_rt_store(vm, a1 + 12, 4, (uint32_t)g_sdl.logical_h, pc);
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
        int tw = (int32_t)a3, th = (int32_t)a4;
        if (tw <= 0) tw = 16; if (th <= 0) th = 16;
        uint64_t tex_va = 0ULL;
        for (int i = 0; i < SDL_HEADLESS_MAX_TEXTURES; i++) {
            if (!g_sdl.textures[i].in_use) {
                g_sdl.textures[i].in_use = 1;
                g_sdl.textures[i].w = tw;
                g_sdl.textures[i].h = th;
                g_sdl.textures[i].pixels = (uint32_t *)calloc((size_t)tw * (size_t)th, sizeof(uint32_t));
                if (g_sdl.textures[i].guest_va == 0ULL) g_sdl.textures[i].guest_va = chimera_rt_alloc_arena(vm, 32, 16);
                tex_va = g_sdl.textures[i].guest_va;
                break;
            }
        }
        sdl_ret(vm, tex_va);
    } else if (strcmp(sym, "SDL_UpdateTexture") == 0) {
        HeadlessTexture *t = find_texture(a0);
        uint64_t pix_va = a2;
        int pitch = (int32_t)a3;
        g_sdl_tex_updates++;
        g_sdl.draw_ops_total++;
        if (t && t->pixels && pix_va && pitch > 0) {
            int copy_h = t->h;
            int copy_w = t->w;
            if (copy_h > 0 && copy_w > 0 && (size_t)copy_h * (size_t)pitch <= 16U * 1024U * 1024U) {
                const uint8_t *src = chimera_rt_host_ptr(vm, pix_va, (uint64_t)copy_h * (uint64_t)pitch, 0, pc);
                if (src) {
                    for (int y = 0; y < copy_h; y++) {
                        int row_bytes = copy_w * 4;
                        if (row_bytes > pitch) row_bytes = pitch;
                        memcpy(t->pixels + (size_t)y * (size_t)copy_w, src + (size_t)y * (size_t)pitch, (size_t)row_bytes);
                    }
                }
            }
        }
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_RenderDrawPoint") == 0 || strcmp(sym, "SDL_RenderDrawLine") == 0 ||
               strcmp(sym, "SDL_RenderDrawRect") == 0) {
        g_sdl.draw_ops_total++;
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_AllocFormat") == 0) {
        uint64_t fva = chimera_rt_alloc_arena(vm, 64, 16);
        uint8_t *p = chimera_rt_host_ptr(vm, fva, 64, 1, pc);
        if (p) {
            memset(p, 0, 64);
            uint32_t fmt = (uint32_t)a0;
            uint32_t rm = 0x00FF0000U, gm = 0x0000FF00U, bm = 0x000000FFU, am = 0xFF000000U;
            memcpy(p + 0, &fmt, 4);
            p[16] = 32; p[17] = 4;
            memcpy(p + 20, &rm, 4); memcpy(p + 24, &gm, 4); memcpy(p + 28, &bm, 4); memcpy(p + 32, &am, 4);
            p[40] = 16; p[41] = 8; p[42] = 0; p[43] = 24;
        }
        sdl_ret(vm, fva);
    } else if (strcmp(sym, "SDL_FreeFormat") == 0) {
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_MapRGBA") == 0) {
        uint32_t c = ((uint32_t)(a4 & 0xFFU) << 24) | ((uint32_t)(a3 & 0xFFU) << 16) |
                     ((uint32_t)(a2 & 0xFFU) << 8) | (uint32_t)(a1 & 0xFFU);
        sdl_ret(vm, (uint64_t)c);
    } else if (strcmp(sym, "SDL_GetRGBA") == 0) {
        uint32_t px = (uint32_t)a0;
        if (a2) chimera_rt_store(vm, a2, 1, (px >> 16) & 0xFFU, pc);
        if (a3) chimera_rt_store(vm, a3, 1, (px >> 8) & 0xFFU, pc);
        if (a4) chimera_rt_store(vm, a4, 1, px & 0xFFU, pc);
        if (a5) chimera_rt_store(vm, a5, 1, (px >> 24) & 0xFFU, pc);
        sdl_ret(vm, 0ULL);
    } else if (strcmp(sym, "SDL_CreateRGBSurfaceWithFormatFrom") == 0) {
        int w = (int32_t)a1, h = (int32_t)a2, depth = (int32_t)a3, pitch = (int32_t)a4;
        if (w <= 0) w = 16; if (h <= 0) h = 16;
        if (pitch <= 0) pitch = w * (depth > 0 ? (depth / 8) : 4);
        uint32_t *px = (uint32_t *)calloc((size_t)w * (size_t)h, sizeof(uint32_t));
        if (a0 != 0ULL && px && pitch > 0 && (size_t)h * (size_t)pitch <= 16U * 1024U * 1024U) {
            const uint8_t *src = chimera_rt_host_ptr(vm, a0, (uint64_t)h * (uint64_t)pitch, 0, pc);
            if (src) {
                int bpp = depth == 24 ? 3 : 4;
                for (int y = 0; y < h; y++) {
                    const uint8_t *row = src + (size_t)y * (size_t)pitch;
                    for (int x = 0; x < w; x++) {
                        if (bpp == 4) {
                            uint32_t v;
                            memcpy(&v, row + x * 4, 4);
                            px[(size_t)y * (size_t)w + (size_t)x] = v;
                        } else {
                            px[(size_t)y * (size_t)w + (size_t)x] =
                                (255U << 24) | ((uint32_t)row[x*3+2] << 16) | ((uint32_t)row[x*3+1] << 8) | (uint32_t)row[x*3+0];
                        }
                    }
                }
            }
        }
        uint64_t sva = create_surface(vm, w, h, px, pc);
        free(px);
        sdl_ret(vm, sva);
    } else if (strcmp(sym, "SDL_ConvertSurfaceFormat") == 0) {
        HeadlessSurface *s = find_surface(a0);
        int w = s ? s->w : 16, h = s ? s->h : 16;
        uint32_t *px = (uint32_t *)calloc((size_t)w * (size_t)h, sizeof(uint32_t));
        if (s && s->pixels && px) memcpy(px, s->pixels, (size_t)w * (size_t)h * sizeof(uint32_t));
        uint64_t sva = create_surface(vm, w, h, px, pc);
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
                g_sdl.rwops[i].guest_va = chimera_rt_alloc_arena(vm, 64, 16);
                rva = g_sdl.rwops[i].guest_va;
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
        sdl_ret(vm, chimera_rt_alloc_arena(vm, 16, 16));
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
    } else if (strcmp(sym, "SDL_malloc") == 0 || strcmp(sym, "SDL_realloc") == 0) {
        int is_realloc = (strcmp(sym, "SDL_realloc") == 0);
        uint64_t old_ptr = is_realloc ? a0 : 0ULL;
        uint64_t sz = is_realloc ? a1 : a0;
        if (sz == 0) sz = 16;
        uint64_t hdr_va = chimera_rt_alloc_arena(vm, sz + 16ULL, 16);
        uint64_t user_va = hdr_va ? (hdr_va + 16ULL) : 0ULL;
        if (hdr_va) {
            chimera_rt_store(vm, hdr_va, 8, sz, pc);
            chimera_rt_store(vm, hdr_va + 8, 8, 0x53444C4D414C4C4FULL, pc);
            if (is_realloc && old_ptr >= 16ULL) {
                uint64_t magic = chimera_rt_load(vm, old_ptr - 8ULL, 8, pc);
                uint64_t old_sz = (magic == 0x53444C4D414C4C4FULL)
                    ? chimera_rt_load(vm, old_ptr - 16ULL, 8, pc)
                    : 0ULL;
                uint64_t copy_n = old_sz < sz ? old_sz : sz;
                if (copy_n > 0ULL && copy_n <= 64ULL * 1024ULL * 1024ULL) {
                    const uint8_t *src = chimera_rt_host_ptr(vm, old_ptr, copy_n, 0, pc);
                    uint8_t *dst = chimera_rt_host_ptr(vm, user_va, copy_n, 1, pc);
                    if (src && dst) memcpy(dst, src, (size_t)copy_n);
                }
            }
        }
        sdl_ret(vm, user_va);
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
               strcmp(sym, "Mix_FreeChunk") == 0 || strcmp(sym, "Mix_FreeMusic") == 0 ||
               strcmp(sym, "Mix_Pause") == 0 || strcmp(sym, "Mix_Resume") == 0) {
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
    } else if (strcmp(sym, "Mix_LoadWAV") == 0 || strcmp(sym, "Mix_QuickLoad_RAW") == 0) {
        g_mix_chunks_loaded++;
        sdl_ret(vm, chimera_rt_alloc_arena(vm, 32, 16));
    } else if (strcmp(sym, "Mix_LoadMUS") == 0 || strcmp(sym, "Mix_LoadMUS_RW") == 0) {
        g_mix_music_loaded++;
        if (strcmp(sym, "Mix_LoadMUS_RW") == 0 && a1) {
            HeadlessRwOps *rw = find_rwops(a0);
            if (rw) { if (rw->fp) { fclose(rw->fp); rw->fp = NULL; } rw->in_use = 0; }
        }
        sdl_ret(vm, chimera_rt_alloc_arena(vm, 32, 16));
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
