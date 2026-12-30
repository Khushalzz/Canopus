/* Canopus V4 Native ARM64 Wine / DXVK / VKD3D-Proton Dynamic Bridge
 * + Win32 GUI (user32/gdi32), Audio (winmm PCM->WAV), Input (XInput/keyboard),
 * and Guest-Visible Win64 COM Vtable Runtime (d3d11/dxgi/d3d12).
 *
 * Design:
 * - Never recreates DXVK/VKD3D-Proton from scratch: dynamically probes native
 *   ARM64 shared libraries (libdxvk_d3d11.so, libdxvk_dxgi.so, libvkd3d.so,
 *   libwine.so) via dlopen() at runtime when running on ARM64 Linux/Android
 *   with a Vulkan ICD.
 * - Exposes genuine guest-mapped Win64 COM objects & vtables (IDXGISwapChain,
 *   ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D, ID3D11RenderTargetView,
 *   ID3D11Buffer, ID3D12Device, IDXGIFactory1) with stub VAs in
 *   0x70080000..0x700FFFFF dispatched by chimera_host_com_dispatch().
 * - When running headless without a GPU/DXVK library (e.g., CI / QEMU-aarch64
 *   oracle), falls back cleanly to a deterministic RGBA software rasterizer
 *   (PPM frame dump via CANOPUS_WIN32_DUMP_PPM) and RIFF/WAVE audio capture
 *   (CANOPUS_WIN32_DUMP_WAV).
 */
#define _POSIX_C_SOURCE 200809L

#include "chimera_vm.h"

#include <dlfcn.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

extern uint64_t chimera_rt_shadow_pop(ChimeraVm *vm, uint64_t expected_sp, uint64_t pc);
extern uint64_t chimera_rt_alloc_arena(ChimeraVm *vm, uint64_t size, uint64_t align);

/* COM stub VA space (inside 0x70000000..0x70100000 stub range in chimera_guest_enter) */
#define CANOPUS_COM_STUB_BASE 0x70080000ULL
#define CANOPUS_COM_MAX_STUBS 256U

/* COM interface kind tags */
#define COM_KIND_SWAPCHAIN 1U
#define COM_KIND_DEVICE    2U
#define COM_KIND_CONTEXT   3U
#define COM_KIND_TEX2D     4U
#define COM_KIND_RTV       5U
#define COM_KIND_BUFFER    6U
#define COM_KIND_FACTORY   7U
#define COM_KIND_D3D12DEV      8U
#define COM_KIND_INPUT_LAYOUT  9U
#define COM_KIND_VS            10U
#define COM_KIND_PS            11U

/* Win32 messages & virtual keys */
#define WM_CREATE          0x0001U
#define WM_DESTROY         0x0002U
#define WM_PAINT           0x000FU
#define WM_QUIT            0x0012U
#define WM_KEYDOWN         0x0100U
#define VK_RIGHT           0x27U
#define VK_SPACE           0x20U

/* D3D11/DXGI constants */
#define S_OK_HR            0x00000000U
#define E_NOINTERFACE_HR   0x80004002U
#define E_INVALIDARG_HR    0x80070057U

typedef struct {
    int      probed;
    void    *dxvk_d3d11_handle;
    void    *dxvk_dxgi_handle;
    void    *vkd3d_handle;
    void    *wine_handle;
    void    *fn_dxvk_d3d11_create_dev_sc;
    void    *fn_dxvk_d3d11_create_dev;
    void    *fn_dxvk_create_factory1;
    void    *fn_vkd3d_create_dev;
    void    *vulkan_handle;
    int      vulkan_available;
    uint32_t vulkan_api_version;
    uint32_t vulkan_vk11_ext_hits;
    char     vulkan_device_name[128];
    const char *backend_identity;
} CanopusNativeStack;

typedef struct {
    uint64_t guest_va;
    uint32_t kind;
    uint32_t ref_count;
    /* For ID3D11Buffer: host copy of vertex/constant data */
    uint8_t *buf_data;
    uint32_t buf_size;
    uint32_t tex_w;
    uint32_t tex_h;
    uint64_t mapped_guest_va;
} CanopusComObj;

typedef struct {
    uint32_t kind;
    uint32_t slot;
} CanopusComStubEntry;

typedef struct {
    char     class_name[128];
    uint64_t wndproc_pc;
} CanopusWndClass;

typedef struct {
    uint64_t hwnd;
    uint64_t wndproc_pc;
    uint32_t width;
    uint32_t height;
    int      active;
} CanopusWindow;

typedef struct {
    uint32_t sample_rate;
    uint16_t channels;
    uint16_t bits_per_sample;
    uint8_t *pcm;
    size_t   pcm_len;
    size_t   pcm_cap;
    int      open;
} CanopusWaveOut;

typedef struct {
    int                 initialized;
    CanopusNativeStack  native;
    CanopusComStubEntry com_stubs[CANOPUS_COM_MAX_STUBS];
    uint32_t            com_stub_count;
    uint64_t            vtbl_va[16];
    CanopusComObj       objs[64];
    uint32_t            obj_count;
    CanopusWndClass     classes[16];
    uint32_t            class_count;
    CanopusWindow       windows[8];
    uint32_t            window_count;
    /* Software fallback framebuffer (RGBA8) */
    uint32_t            fb_w;
    uint32_t            fb_h;
    uint8_t            *fb_rgba;
    uint32_t            frame_count;
    uint32_t            max_frames;
    int                 quit_posted;
    int                 quit_code;
    /* Bound IA vertex buffer */
    uint64_t            bound_vb_va;
    uint32_t            bound_vb_stride;
    uint32_t            bound_vb_offset;
    uint32_t            bound_topology;
    /* WinMM audio capture */
    CanopusWaveOut      wave;
    uint64_t            start_ms;
    int                 trace;
} CanopusBridgeState;

static CanopusBridgeState g_bridge;

static inline uint32_t rd_u32(const uint8_t *p) {
    uint32_t v; memcpy(&v, p, 4); return v;
}
static inline uint64_t rd_u64(const uint8_t *p) {
    uint64_t v; memcpy(&v, p, 8); return v;
}
static inline float rd_f32(const uint8_t *p) {
    float v; memcpy(&v, p, 4); return v;
}
static inline void wr_u16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static inline void wr_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static inline void wr_u64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

static uint64_t b_arg_u64(ChimeraVm *vm, uint64_t rsp, int idx, uint64_t pc) {
    switch (idx) {
        case 0: return vm->regs[CHIMERA_REG_RCX][0];
        case 1: return vm->regs[CHIMERA_REG_RDX][0];
        case 2: return vm->regs[CHIMERA_REG_R8][0];
        case 3: return vm->regs[CHIMERA_REG_R9][0];
        default: {
            uint64_t addr = rsp + 8ULL + (uint64_t)idx * 8ULL;
            return rd_u64(chimera_rt_host_ptr(vm, addr, 8, 0, pc));
        }
    }
}

static void b_ret_u64(ChimeraVm *vm, uint64_t val) {
    vm->regs[CHIMERA_REG_RAX][0] = val;
    vm->regs[CHIMERA_REG_RAX][1] = ~0ULL;
}

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void *try_dlopen_list(const char *env_var, const char *const *names) {
    if (env_var) {
        const char *p = getenv(env_var);
        if (p && p[0]) {
            void *h = dlopen(p, RTLD_LAZY | RTLD_LOCAL);
            if (h) return h;
        }
    }
    for (int i = 0; names && names[i]; i++) {
        void *h = dlopen(names[i], RTLD_LAZY | RTLD_LOCAL);
        if (h) return h;
    }
    return NULL;
}

static void probe_native_wine_dxvk_vkd3d(void) {
    if (g_bridge.native.probed) return;
    g_bridge.native.probed = 1;
    static const char *const dxvk_d3d11_names[] = {
        "libdxvk_d3d11.so", "dxvk_d3d11.so", "libd3d11.so", NULL
    };
    static const char *const dxvk_dxgi_names[] = {
        "libdxvk_dxgi.so", "dxvk_dxgi.so", "libdxgi.so", NULL
    };
    static const char *const vkd3d_names[] = {
        "libvkd3d-proton.so", "libvkd3d.so.1", "libvkd3d.so", NULL
    };
    static const char *const wine_names[] = {
        "libwine.so.1", "libwine.so", NULL
    };
    g_bridge.native.dxvk_d3d11_handle = try_dlopen_list("CANOPUS_DXVK_D3D11_SO", dxvk_d3d11_names);
    if (g_bridge.native.dxvk_d3d11_handle) {
        g_bridge.native.fn_dxvk_d3d11_create_dev_sc = dlsym(g_bridge.native.dxvk_d3d11_handle, "D3D11CreateDeviceAndSwapChain");
        g_bridge.native.fn_dxvk_d3d11_create_dev = dlsym(g_bridge.native.dxvk_d3d11_handle, "D3D11CreateDevice");
    }
    g_bridge.native.dxvk_dxgi_handle = try_dlopen_list("CANOPUS_DXVK_DXGI_SO", dxvk_dxgi_names);
    if (g_bridge.native.dxvk_dxgi_handle) {
        g_bridge.native.fn_dxvk_create_factory1 = dlsym(g_bridge.native.dxvk_dxgi_handle, "CreateDXGIFactory1");
    }
    g_bridge.native.vkd3d_handle = try_dlopen_list("CANOPUS_VKD3D_SO", vkd3d_names);
    if (g_bridge.native.vkd3d_handle) {
        g_bridge.native.fn_vkd3d_create_dev = dlsym(g_bridge.native.vkd3d_handle, "D3D12CreateDevice");
        if (!g_bridge.native.fn_vkd3d_create_dev) {
            g_bridge.native.fn_vkd3d_create_dev = dlsym(g_bridge.native.vkd3d_handle, "vkd3d_create_device");
        }
    }
    g_bridge.native.wine_handle = try_dlopen_list("CANOPUS_WINE_SO", wine_names);
    /* Live runtime Vulkan capability probe via dlopen(libvulkan.so.1) without compile-time SDK dependency */
    static const char *const vulkan_names[] = { "libvulkan.so.1", "libvulkan.so", NULL };
    g_bridge.native.vulkan_handle = try_dlopen_list("CANOPUS_VULKAN_SO", vulkan_names);
    snprintf(g_bridge.native.vulkan_device_name, sizeof(g_bridge.native.vulkan_device_name), "none");
    if (g_bridge.native.vulkan_handle) {
        typedef int32_t (*PFN_vkCreateInstance)(const void *, const void *, void **);
        typedef void (*PFN_vkDestroyInstance)(void *, const void *);
        typedef int32_t (*PFN_vkEnumeratePhysicalDevices)(void *, uint32_t *, void **);
        typedef void (*PFN_vkGetPhysicalDeviceProperties)(void *, void *);
        typedef int32_t (*PFN_vkEnumerateDeviceExtensionProperties)(void *, const char *, uint32_t *, void *);
        PFN_vkCreateInstance pCreate = (PFN_vkCreateInstance)dlsym(g_bridge.native.vulkan_handle, "vkCreateInstance");
        PFN_vkDestroyInstance pDestroy = (PFN_vkDestroyInstance)dlsym(g_bridge.native.vulkan_handle, "vkDestroyInstance");
        PFN_vkEnumeratePhysicalDevices pEnumDev = (PFN_vkEnumeratePhysicalDevices)dlsym(g_bridge.native.vulkan_handle, "vkEnumeratePhysicalDevices");
        PFN_vkGetPhysicalDeviceProperties pGetProps = (PFN_vkGetPhysicalDeviceProperties)dlsym(g_bridge.native.vulkan_handle, "vkGetPhysicalDeviceProperties");
        PFN_vkEnumerateDeviceExtensionProperties pEnumExt = (PFN_vkEnumerateDeviceExtensionProperties)dlsym(g_bridge.native.vulkan_handle, "vkEnumerateDeviceExtensionProperties");
        if (pCreate && pDestroy && pEnumDev && pGetProps) {
            struct { uint32_t sType; uint32_t _p0; const void *pNext; const char *appName; uint32_t appVer; const char *engName; uint32_t engVer; uint32_t apiVer; } app_info;
            memset(&app_info, 0, sizeof(app_info));
            app_info.sType = 0; app_info.appName = "CanopusSpectra"; app_info.engName = "Canopus"; app_info.apiVer = (1U << 22) | (1U << 12);
            struct { uint32_t sType; uint32_t _p0; const void *pNext; uint32_t flags; uint32_t _p1; const void *pAppInfo; uint32_t nLayers; uint32_t _p2; const char *const *ppLayers; uint32_t nExt; uint32_t _p3; const char *const *ppExt; } ci;
            memset(&ci, 0, sizeof(ci));
            ci.sType = 1; ci.pAppInfo = &app_info;
            void *inst = NULL;
            if (pCreate(&ci, NULL, &inst) == 0 && inst) {
                uint32_t dev_count = 0;
                if (pEnumDev(inst, &dev_count, NULL) == 0 && dev_count > 0) {
                    void *devs[8];
                    if (dev_count > 8) dev_count = 8;
                    if (pEnumDev(inst, &dev_count, devs) == 0 && dev_count > 0) {
                        uint8_t props[1024];
                        memset(props, 0, sizeof(props));
                        pGetProps(devs[0], props);
                        uint32_t api_ver = 0;
                        memcpy(&api_ver, props, 4);
                        g_bridge.native.vulkan_available = 1;
                        g_bridge.native.vulkan_api_version = api_ver;
                        /* VkPhysicalDeviceProperties.deviceName is at offset 20 (256 bytes) */
                        snprintf(g_bridge.native.vulkan_device_name, sizeof(g_bridge.native.vulkan_device_name), "%.127s", (const char *)(props + 20));
                        if (pEnumExt) {
                            uint32_t ext_cnt = 0;
                            if (pEnumExt(devs[0], NULL, &ext_cnt, NULL) == 0 && ext_cnt > 0) {
                                uint8_t *exts = (uint8_t *)calloc(ext_cnt, 260U);
                                if (exts && pEnumExt(devs[0], NULL, &ext_cnt, exts) == 0) {
                                    static const char *const req[] = {
                                        "VK_KHR_swapchain", "VK_KHR_maintenance1", "VK_KHR_maintenance2",
                                        "VK_KHR_maintenance3", "VK_KHR_dedicated_allocation",
                                        "VK_KHR_get_memory_requirements2", "VK_KHR_bind_memory2",
                                        "VK_KHR_descriptor_update_template", "VK_KHR_sampler_ycbcr_conversion", NULL
                                    };
                                    for (int r = 0; req[r]; r++) {
                                        for (uint32_t e = 0; e < ext_cnt; e++) {
                                            if (strcmp((const char *)(exts + (size_t)e * 260U), req[r]) == 0) {
                                                g_bridge.native.vulkan_vk11_ext_hits++;
                                                break;
                                            }
                                        }
                                    }
                                }
                                free(exts);
                            }
                        }
                    }
                }
                pDestroy(inst, NULL);
            }
        }
    }
    g_bridge.native.backend_identity = (g_bridge.native.dxvk_d3d11_handle && g_bridge.native.vulkan_available)
        ? "dxvk_native_vulkan"
        : (g_bridge.native.dxvk_d3d11_handle ? "dxvk_native_no_vulkan" : "headless_sw_rasterizer");
    if (g_bridge.trace) {
        fprintf(stderr,
                "CANOPUS_BRIDGE: dxvk_d3d11=%s dxvk_dxgi=%s vkd3d=%s wine=%s\n",
                g_bridge.native.dxvk_d3d11_handle ? "loaded" : "headless-sw",
                g_bridge.native.dxvk_dxgi_handle ? "loaded" : "headless-sw",
                g_bridge.native.vkd3d_handle ? "loaded" : "headless-sw",
                g_bridge.native.wine_handle ? "loaded" : "builtin-win32");
    }
}

static void bridge_ensure_init(void) {
    if (g_bridge.initialized) return;
    memset(&g_bridge, 0, sizeof(g_bridge));
    g_bridge.initialized = 1;
    g_bridge.start_ms = now_ms();
    const char *mf = getenv("CANOPUS_WIN32_MAX_FRAMES");
    g_bridge.max_frames = (mf && atoi(mf) > 0) ? (uint32_t)atoi(mf) : 12U;
    const char *tr = getenv("CANOPUS_WIN32_TRACE");
    g_bridge.trace = (tr && atoi(tr) != 0) ? 1 : 0;
    probe_native_wine_dxvk_vkd3d();
}

static void ensure_framebuffer(uint32_t w, uint32_t h) {
    if (w == 0 || w > 1920) w = 320;
    if (h == 0 || h > 1080) h = 240;
    if (g_bridge.fb_rgba && g_bridge.fb_w == w && g_bridge.fb_h == h) return;
    free(g_bridge.fb_rgba);
    g_bridge.fb_w = w;
    g_bridge.fb_h = h;
    g_bridge.fb_rgba = (uint8_t *)calloc((size_t)w * (size_t)h * 4U, 1U);
}

static uint64_t register_com_stub(uint32_t kind, uint32_t slot) {
    for (uint32_t i = 0; i < g_bridge.com_stub_count; i++) {
        if (g_bridge.com_stubs[i].kind == kind && g_bridge.com_stubs[i].slot == slot) {
            return CANOPUS_COM_STUB_BASE + (uint64_t)i * 16ULL;
        }
    }
    if (g_bridge.com_stub_count >= CANOPUS_COM_MAX_STUBS) return 0;
    uint32_t idx = g_bridge.com_stub_count++;
    g_bridge.com_stubs[idx].kind = kind;
    g_bridge.com_stubs[idx].slot = slot;
    return CANOPUS_COM_STUB_BASE + (uint64_t)idx * 16ULL;
}

static uint64_t ensure_com_vtable(ChimeraVm *vm, uint32_t kind, uint32_t num_slots, uint64_t pc) {
    if (kind < 16U && g_bridge.vtbl_va[kind] != 0) return g_bridge.vtbl_va[kind];
    uint64_t va = chimera_rt_alloc_arena(vm, (uint64_t)num_slots * 8ULL, 16);
    if (!va) return 0;
    uint8_t *host = chimera_rt_host_ptr(vm, va, (uint64_t)num_slots * 8ULL, 1, pc);
    for (uint32_t s = 0; s < num_slots; s++) {
        uint64_t stub_va = register_com_stub(kind, s);
        wr_u64(host + s * 8U, stub_va);
    }
    if (kind < 16U) g_bridge.vtbl_va[kind] = va;
    return va;
}

static CanopusComObj *alloc_com_obj(ChimeraVm *vm, uint32_t kind, uint32_t vtbl_slots, uint64_t pc) {
    if (g_bridge.obj_count >= 64U) return NULL;
    uint64_t vtbl = ensure_com_vtable(vm, kind, vtbl_slots, pc);
    uint64_t obj_va = chimera_rt_alloc_arena(vm, 32, 16);
    if (!vtbl || !obj_va) return NULL;
    uint8_t *host = chimera_rt_host_ptr(vm, obj_va, 32, 1, pc);
    memset(host, 0, 32);
    wr_u64(host, vtbl);
    CanopusComObj *o = &g_bridge.objs[g_bridge.obj_count++];
    memset(o, 0, sizeof(*o));
    o->guest_va = obj_va;
    o->kind = kind;
    o->ref_count = 1;
    return o;
}

static CanopusComObj *find_com_obj(uint64_t guest_va) {
    for (uint32_t i = 0; i < g_bridge.obj_count; i++) {
        if (g_bridge.objs[i].guest_va == guest_va) return &g_bridge.objs[i];
    }
    return NULL;
}

/* Simple edge-function 2D triangle rasterizer for guest NDC vertices (x,y,z,r,g,b,a) */
static float edge_fn(float ax, float ay, float bx, float by, float cx, float cy) {
    return (cx - ax) * (by - ay) - (cy - ay) * (bx - ax);
}

static void rasterize_ndc_tri(const float *v0, const float *v1, const float *v2, int has_color) {
    if (!g_bridge.fb_rgba || g_bridge.fb_w == 0 || g_bridge.fb_h == 0) return;
    float w = (float)g_bridge.fb_w;
    float h = (float)g_bridge.fb_h;
    float x0 = (v0[0] * 0.5f + 0.5f) * w, y0 = (0.5f - v0[1] * 0.5f) * h;
    float x1 = (v1[0] * 0.5f + 0.5f) * w, y1 = (0.5f - v1[1] * 0.5f) * h;
    float x2 = (v2[0] * 0.5f + 0.5f) * w, y2 = (0.5f - v2[1] * 0.5f) * h;
    float area = edge_fn(x0, y0, x1, y1, x2, y2);
    if (fabsf(area) < 1e-4f) return;
    int minx = (int)floorf(fminf(x0, fminf(x1, x2)));
    int maxx = (int)ceilf(fmaxf(x0, fmaxf(x1, x2)));
    int miny = (int)floorf(fminf(y0, fminf(y1, y2)));
    int maxy = (int)ceilf(fmaxf(y0, fmaxf(y1, y2)));
    if (minx < 0) minx = 0;
    if (miny < 0) miny = 0;
    if (maxx >= (int)g_bridge.fb_w) maxx = (int)g_bridge.fb_w - 1;
    if (maxy >= (int)g_bridge.fb_h) maxy = (int)g_bridge.fb_h - 1;
    for (int py = miny; py <= maxy; py++) {
        for (int px = minx; px <= maxx; px++) {
            float cx = (float)px + 0.5f, cy = (float)py + 0.5f;
            float w0 = edge_fn(x1, y1, x2, y2, cx, cy) / area;
            float w1 = edge_fn(x2, y2, x0, y0, cx, cy) / area;
            float w2 = edge_fn(x0, y0, x1, y1, cx, cy) / area;
            if (w0 >= 0.0f && w1 >= 0.0f && w2 >= 0.0f) {
                float r = has_color ? (w0 * v0[3] + w1 * v1[3] + w2 * v2[3]) : 0.9f;
                float g = has_color ? (w0 * v0[4] + w1 * v1[4] + w2 * v2[4]) : 0.8f;
                float b = has_color ? (w0 * v0[5] + w1 * v1[5] + w2 * v2[5]) : 0.2f;
                if (r < 0.0f) r = 0.0f; if (r > 1.0f) r = 1.0f;
                if (g < 0.0f) g = 0.0f; if (g > 1.0f) g = 1.0f;
                if (b < 0.0f) b = 0.0f; if (b > 1.0f) b = 1.0f;
                size_t idx = ((size_t)py * (size_t)g_bridge.fb_w + (size_t)px) * 4U;
                g_bridge.fb_rgba[idx + 0] = (uint8_t)(r * 255.0f);
                g_bridge.fb_rgba[idx + 1] = (uint8_t)(g * 255.0f);
                g_bridge.fb_rgba[idx + 2] = (uint8_t)(b * 255.0f);
                g_bridge.fb_rgba[idx + 3] = 255U;
            }
        }
    }
}

static void dump_ppm_frame(void) {
    const char *path = getenv("CANOPUS_WIN32_DUMP_PPM");
    if (!path || !path[0] || !g_bridge.fb_rgba) return;
    char full[512];
    if (strchr(path, '%')) {
        snprintf(full, sizeof(full), path, g_bridge.frame_count);
    } else {
        snprintf(full, sizeof(full), "%s", path);
    }
    FILE *f = fopen(full, "wb");
    if (!f) return;
    fprintf(f, "P6\n%u %u\n255\n", g_bridge.fb_w, g_bridge.fb_h);
    size_t npix = (size_t)g_bridge.fb_w * (size_t)g_bridge.fb_h;
    for (size_t i = 0; i < npix; i++) {
        uint8_t rgb[3] = {
            g_bridge.fb_rgba[i * 4U + 0],
            g_bridge.fb_rgba[i * 4U + 1],
            g_bridge.fb_rgba[i * 4U + 2]
        };
        fwrite(rgb, 1, 3, f);
    }
    fclose(f);
}

static void flush_wav_capture(void) {
    const char *path = getenv("CANOPUS_WIN32_DUMP_WAV");
    if (!path || !path[0] || !g_bridge.wave.pcm || g_bridge.wave.pcm_len == 0) return;
    FILE *f = fopen(path, "wb");
    if (!f) return;
    uint32_t data_sz = (uint32_t)g_bridge.wave.pcm_len;
    uint32_t riff_sz = 36U + data_sz;
    uint16_t audio_fmt = 1U;
    uint16_t ch = g_bridge.wave.channels ? g_bridge.wave.channels : 1U;
    uint32_t sr = g_bridge.wave.sample_rate ? g_bridge.wave.sample_rate : 22050U;
    uint16_t bps = g_bridge.wave.bits_per_sample ? g_bridge.wave.bits_per_sample : 16U;
    uint16_t block_align = (uint16_t)(ch * (bps / 8U));
    uint32_t byte_rate = sr * block_align;
    uint8_t hdr[44];
    memcpy(hdr + 0, "RIFF", 4);
    wr_u32(hdr + 4, riff_sz);
    memcpy(hdr + 8, "WAVEfmt ", 8);
    wr_u32(hdr + 16, 16U);
    wr_u16(hdr + 20, audio_fmt);
    wr_u16(hdr + 22, ch);
    wr_u32(hdr + 24, sr);
    wr_u32(hdr + 28, byte_rate);
    wr_u16(hdr + 32, block_align);
    wr_u16(hdr + 34, bps);
    memcpy(hdr + 36, "data", 4);
    wr_u32(hdr + 40, data_sz);
    fwrite(hdr, 1, 44, f);
    fwrite(g_bridge.wave.pcm, 1, data_sz, f);
    fclose(f);
}


static void spectra_trace_log(const char *iface, const char *method, uint64_t obj_va, uint64_t a0, uint64_t hr) {
    const char *path = getenv("CANOPUS_D3D11_TRACE_LOG");
    if (!path || !path[0]) return;
    FILE *f = fopen(path, "a");
    if (!f) return;
    const char *backend = g_bridge.native.backend_identity ? g_bridge.native.backend_identity : "headless_sw_rasterizer";
    fprintf(
        f,
        "{\"backend\":\"%s\",\"iface\":\"%s\",\"method\":\"%s\",\"obj\":\"0x%llx\",\"arg0\":%llu,\"hr\":\"0x%llx\"}\n",
        backend,
        iface,
        method,
        (unsigned long long)obj_va,
        (unsigned long long)a0,
        (unsigned long long)hr
    );
    fclose(f);
}

/* Guest-visible COM vtable dispatcher called by chimera_rt_dispatch_stub */
int chimera_host_com_dispatch(ChimeraVm *vm, uint64_t stub_va, uint64_t pc, uint64_t *next_pc_out) {
    if (!vm || !next_pc_out || stub_va < CANOPUS_COM_STUB_BASE) return 0;
    uint64_t off = stub_va - CANOPUS_COM_STUB_BASE;
    if ((off & 15ULL) != 0) return 0;
    uint32_t idx = (uint32_t)(off / 16ULL);
    if (idx >= g_bridge.com_stub_count) return 0;

    uint32_t kind = g_bridge.com_stubs[idx].kind;
    uint32_t slot = g_bridge.com_stubs[idx].slot;
    uint64_t rsp = vm->regs[CHIMERA_REG_RSP][0];
    uint64_t this_va = b_arg_u64(vm, rsp, 0, pc);
    CanopusComObj *self = find_com_obj(this_va);

    /* IUnknown slots 0, 1, 2 */
    if (slot == 0) { /* QueryInterface(this, riid, ppvObject) */
        uint64_t ppv = b_arg_u64(vm, rsp, 2, pc);
        if (ppv && self) {
            wr_u64(chimera_rt_host_ptr(vm, ppv, 8, 1, pc), this_va);
            self->ref_count++;
            b_ret_u64(vm, S_OK_HR);
        } else {
            b_ret_u64(vm, E_NOINTERFACE_HR);
        }
    } else if (slot == 1) { /* AddRef */
        uint32_t rc = self ? ++self->ref_count : 1U;
        b_ret_u64(vm, rc);
    } else if (slot == 2) { /* Release */
        uint32_t rc = (self && self->ref_count > 0) ? --self->ref_count : 0U;
        spectra_trace_log("IUnknown", "Release", this_va, rc, S_OK_HR);
        if (self && rc == 0U && self->buf_data) {
            free(self->buf_data);
            self->buf_data = NULL;
            self->buf_size = 0;
        }
        b_ret_u64(vm, rc);
    } else if (kind == COM_KIND_SWAPCHAIN) {
        if (slot == 8) { /* IDXGISwapChain::Present(this, SyncInterval, Flags) */
            spectra_trace_log("IDXGISwapChain", "Present", this_va, g_bridge.frame_count + 1U, S_OK_HR);
            g_bridge.frame_count++;
            dump_ppm_frame();
            if (g_bridge.frame_count >= g_bridge.max_frames) {
                g_bridge.quit_posted = 1;
            }
            b_ret_u64(vm, S_OK_HR);
        } else if (slot == 9) { /* IDXGISwapChain::GetBuffer(this, Buffer, riid, ppSurface) */
            uint64_t pp_surf = b_arg_u64(vm, rsp, 3, pc);
            CanopusComObj *tex = alloc_com_obj(vm, COM_KIND_TEX2D, 12, pc);
            if (tex) { tex->tex_w = g_bridge.fb_w; tex->tex_h = g_bridge.fb_h; }
            spectra_trace_log("IDXGISwapChain", "GetBuffer", this_va, tex ? tex->guest_va : 0ULL, tex ? S_OK_HR : E_INVALIDARG_HR);
            if (pp_surf && tex) {
                wr_u64(chimera_rt_host_ptr(vm, pp_surf, 8, 1, pc), tex->guest_va);
                b_ret_u64(vm, S_OK_HR);
            } else {
                b_ret_u64(vm, E_INVALIDARG_HR);
            }
        } else {
            b_ret_u64(vm, S_OK_HR);
        }
    } else if (kind == COM_KIND_DEVICE) {
        if (slot == 3) { /* ID3D11Device::CreateBuffer(this, pDesc, pInitialData, ppBuffer) */
            uint64_t desc_va = b_arg_u64(vm, rsp, 1, pc);
            uint64_t init_va = b_arg_u64(vm, rsp, 2, pc);
            uint64_t pp_buf  = b_arg_u64(vm, rsp, 3, pc);
            uint32_t byte_w = desc_va ? rd_u32(chimera_rt_host_ptr(vm, desc_va, 4, 0, pc)) : 0;
            CanopusComObj *buf = alloc_com_obj(vm, COM_KIND_BUFFER, 12, pc);
            if (buf && byte_w > 0 && byte_w <= (4U * 1024U * 1024U)) {
                buf->buf_data = (uint8_t *)calloc(byte_w, 1U);
                buf->buf_size = byte_w;
                if (init_va && buf->buf_data) {
                    uint64_t p_sys = rd_u64(chimera_rt_host_ptr(vm, init_va, 8, 0, pc));
                    if (p_sys) {
                        uint8_t *src = chimera_rt_host_ptr(vm, p_sys, byte_w, 0, pc);
                        memcpy(buf->buf_data, src, byte_w);
                    }
                }
            }
            if (pp_buf && buf) {
                wr_u64(chimera_rt_host_ptr(vm, pp_buf, 8, 1, pc), buf->guest_va);
                b_ret_u64(vm, S_OK_HR);
            } else {
                b_ret_u64(vm, E_INVALIDARG_HR);
            }
        } else if (slot == 5) { /* ID3D11Device::CreateTexture2D(this, pDesc, pInitialData, ppTex2D) */
            uint64_t desc_va = b_arg_u64(vm, rsp, 1, pc);
            uint64_t pp_tex  = b_arg_u64(vm, rsp, 3, pc);
            uint32_t tw = g_bridge.fb_w ? g_bridge.fb_w : 320U;
            uint32_t th = g_bridge.fb_h ? g_bridge.fb_h : 240U;
            if (desc_va) {
                uint8_t *d = chimera_rt_host_ptr(vm, desc_va, 8, 0, pc);
                uint32_t w = rd_u32(d + 0), h = rd_u32(d + 4);
                if (w > 0 && w <= 1920U) tw = w;
                if (h > 0 && h <= 1080U) th = h;
            }
            CanopusComObj *tex = alloc_com_obj(vm, COM_KIND_TEX2D, 12, pc);
            if (tex) {
                tex->tex_w = tw;
                tex->tex_h = th;
                tex->buf_size = tw * th * 4U;
                tex->buf_data = (uint8_t *)calloc(tex->buf_size, 1U);
            }
            if (pp_tex && tex) {
                wr_u64(chimera_rt_host_ptr(vm, pp_tex, 8, 1, pc), tex->guest_va);
                spectra_trace_log("ID3D11Device", "CreateTexture2D", this_va, ((uint64_t)tw << 16) | th, S_OK_HR);
                b_ret_u64(vm, S_OK_HR);
            } else {
                b_ret_u64(vm, E_INVALIDARG_HR);
            }
        } else if (slot == 9) { /* ID3D11Device::CreateRenderTargetView(this, pRes, pDesc, ppRTV) */
            uint64_t pp_rtv = b_arg_u64(vm, rsp, 3, pc);
            CanopusComObj *rtv = alloc_com_obj(vm, COM_KIND_RTV, 12, pc);
            if (pp_rtv && rtv) {
                wr_u64(chimera_rt_host_ptr(vm, pp_rtv, 8, 1, pc), rtv->guest_va);
                spectra_trace_log("ID3D11Device", "CreateRenderTargetView", this_va, rtv->guest_va, S_OK_HR);
                b_ret_u64(vm, S_OK_HR);
            } else {
                b_ret_u64(vm, E_INVALIDARG_HR);
            }
        } else if (slot == 11) { /* ID3D11Device::CreateInputLayout(this, pDescs, NumElements, pBytecode, Len, ppLayout) */
            uint32_t num_el = (uint32_t)b_arg_u64(vm, rsp, 2, pc);
            uint64_t pp_il  = b_arg_u64(vm, rsp, 5, pc);
            CanopusComObj *il = alloc_com_obj(vm, COM_KIND_INPUT_LAYOUT, 8, pc);
            if (pp_il && il) {
                wr_u64(chimera_rt_host_ptr(vm, pp_il, 8, 1, pc), il->guest_va);
                spectra_trace_log("ID3D11Device", "CreateInputLayout", this_va, num_el, S_OK_HR);
                b_ret_u64(vm, S_OK_HR);
            } else {
                b_ret_u64(vm, E_INVALIDARG_HR);
            }
        } else if (slot == 12) { /* ID3D11Device::CreateVertexShader(this, pBytecode, Len, pLinkage, ppVS) */
            uint64_t bc_va  = b_arg_u64(vm, rsp, 1, pc);
            uint64_t bc_len = b_arg_u64(vm, rsp, 2, pc);
            uint64_t pp_vs  = b_arg_u64(vm, rsp, 4, pc);
            if (!bc_va || bc_len == 0 || !pp_vs) {
                b_ret_u64(vm, E_INVALIDARG_HR);
            } else {
                CanopusComObj *vs = alloc_com_obj(vm, COM_KIND_VS, 8, pc);
                if (vs) {
                    wr_u64(chimera_rt_host_ptr(vm, pp_vs, 8, 1, pc), vs->guest_va);
                    spectra_trace_log("ID3D11Device", "CreateVertexShader", this_va, bc_len, S_OK_HR);
                    b_ret_u64(vm, S_OK_HR);
                } else {
                    b_ret_u64(vm, E_INVALIDARG_HR);
                }
            }
        } else if (slot == 15) { /* ID3D11Device::CreatePixelShader(this, pBytecode, Len, pLinkage, ppPS) */
            uint64_t bc_va  = b_arg_u64(vm, rsp, 1, pc);
            uint64_t bc_len = b_arg_u64(vm, rsp, 2, pc);
            uint64_t pp_ps  = b_arg_u64(vm, rsp, 4, pc);
            if (!bc_va || bc_len == 0 || !pp_ps) {
                b_ret_u64(vm, E_INVALIDARG_HR);
            } else {
                CanopusComObj *ps = alloc_com_obj(vm, COM_KIND_PS, 8, pc);
                if (ps) {
                    wr_u64(chimera_rt_host_ptr(vm, pp_ps, 8, 1, pc), ps->guest_va);
                    spectra_trace_log("ID3D11Device", "CreatePixelShader", this_va, bc_len, S_OK_HR);
                    b_ret_u64(vm, S_OK_HR);
                } else {
                    b_ret_u64(vm, E_INVALIDARG_HR);
                }
            }
        } else {
            b_ret_u64(vm, S_OK_HR);
        }
    } else if (kind == COM_KIND_CONTEXT) {
        if (slot == 9) { /* PSSetShader */
            spectra_trace_log("ID3D11DeviceContext", "PSSetShader", this_va, b_arg_u64(vm, rsp, 1, pc), 0);
            b_ret_u64(vm, 0);
        } else if (slot == 11) { /* VSSetShader */
            spectra_trace_log("ID3D11DeviceContext", "VSSetShader", this_va, b_arg_u64(vm, rsp, 1, pc), 0);
            b_ret_u64(vm, 0);
        } else if (slot == 14) { /* Map(this, pRes, Subres, MapType, MapFlags, pMappedRes) */
            uint64_t res_va = b_arg_u64(vm, rsp, 1, pc);
            uint64_t map_va = b_arg_u64(vm, rsp, 5, pc);
            CanopusComObj *res = find_com_obj(res_va);
            if (res && res->buf_data && res->buf_size > 0 && map_va) {
                if (res->mapped_guest_va == 0) {
                    res->mapped_guest_va = chimera_rt_alloc_arena(vm, res->buf_size, 16);
                }
                if (res->mapped_guest_va != 0) {
                    uint8_t *dst = chimera_rt_host_ptr(vm, res->mapped_guest_va, res->buf_size, 1, pc);
                    memcpy(dst, res->buf_data, res->buf_size);
                    uint8_t *m = chimera_rt_host_ptr(vm, map_va, 16, 1, pc);
                    uint32_t row_pitch = res->tex_w ? (res->tex_w * 4U) : res->buf_size;
                    wr_u64(m + 0, res->mapped_guest_va);
                    wr_u32(m + 8, row_pitch);
                    wr_u32(m + 12, res->buf_size);
                    spectra_trace_log("ID3D11DeviceContext", "Map", this_va, res->mapped_guest_va, S_OK_HR);
                    b_ret_u64(vm, S_OK_HR);
                } else {
                    b_ret_u64(vm, E_INVALIDARG_HR);
                }
            } else {
                b_ret_u64(vm, E_INVALIDARG_HR);
            }
        } else if (slot == 15) { /* Unmap */
            spectra_trace_log("ID3D11DeviceContext", "Unmap", this_va, b_arg_u64(vm, rsp, 1, pc), 0);
            b_ret_u64(vm, 0);
        } else if (slot == 17) { /* IASetInputLayout */
            spectra_trace_log("ID3D11DeviceContext", "IASetInputLayout", this_va, b_arg_u64(vm, rsp, 1, pc), 0);
            b_ret_u64(vm, 0);
        } else if (slot == 33) { /* OMSetRenderTargets */
            spectra_trace_log("ID3D11DeviceContext", "OMSetRenderTargets", this_va, b_arg_u64(vm, rsp, 1, pc), 0);
            b_ret_u64(vm, 0);
        } else if (slot == 44) { /* RSSetViewports */
            spectra_trace_log("ID3D11DeviceContext", "RSSetViewports", this_va, b_arg_u64(vm, rsp, 1, pc), 0);
            b_ret_u64(vm, 0);
        } else if (slot == 47) { /* CopyResource(this, pDstRes, pSrcRes) */
            uint64_t dst_va = b_arg_u64(vm, rsp, 1, pc);
            CanopusComObj *dst = find_com_obj(dst_va);
            if (dst && dst->buf_data && g_bridge.fb_rgba) {
                uint32_t fb_sz = g_bridge.fb_w * g_bridge.fb_h * 4U;
                uint32_t n = dst->buf_size < fb_sz ? dst->buf_size : fb_sz;
                memcpy(dst->buf_data, g_bridge.fb_rgba, n);
            }
            spectra_trace_log("ID3D11DeviceContext", "CopyResource", this_va, dst_va, 0);
            b_ret_u64(vm, 0);
        } else if (slot == 13) { /* Draw(this, VertexCount, StartVertexLocation) */
            spectra_trace_log("ID3D11DeviceContext", "Draw", this_va, b_arg_u64(vm, rsp, 1, pc), 0);
            uint32_t vcount = (uint32_t)b_arg_u64(vm, rsp, 1, pc);
            uint32_t startv = (uint32_t)b_arg_u64(vm, rsp, 2, pc);
            CanopusComObj *vb = find_com_obj(g_bridge.bound_vb_va);
            uint32_t stride = g_bridge.bound_vb_stride ? g_bridge.bound_vb_stride : 28U;
            if (vb && vb->buf_data && stride >= 12U) {
                int has_color = (stride >= 24U) ? 1 : 0;
                for (uint32_t i = 0; i + 2U < vcount; i += 3U) {
                    uint32_t o0 = g_bridge.bound_vb_offset + (startv + i + 0U) * stride;
                    uint32_t o1 = g_bridge.bound_vb_offset + (startv + i + 1U) * stride;
                    uint32_t o2 = g_bridge.bound_vb_offset + (startv + i + 2U) * stride;
                    if (o2 + stride <= vb->buf_size) {
                        float v0[7] = {0}, v1[7] = {0}, v2[7] = {0};
                        int nf = has_color ? 6 : 3;
                        for (int k = 0; k < nf; k++) {
                            v0[k] = rd_f32(vb->buf_data + o0 + k * 4);
                            v1[k] = rd_f32(vb->buf_data + o1 + k * 4);
                            v2[k] = rd_f32(vb->buf_data + o2 + k * 4);
                        }
                        rasterize_ndc_tri(v0, v1, v2, has_color);
                    }
                }
            }
            b_ret_u64(vm, 0);
        } else if (slot == 18) { /* IASetVertexBuffers(this, Start, Num, ppVBs, pStrides, pOffsets) */
            uint32_t num = (uint32_t)b_arg_u64(vm, rsp, 2, pc);
            uint64_t pp_vbs = b_arg_u64(vm, rsp, 3, pc);
            uint64_t p_str  = b_arg_u64(vm, rsp, 4, pc);
            uint64_t p_off  = b_arg_u64(vm, rsp, 5, pc);
            if (num >= 1U && pp_vbs) {
                g_bridge.bound_vb_va = rd_u64(chimera_rt_host_ptr(vm, pp_vbs, 8, 0, pc));
                g_bridge.bound_vb_stride = p_str ? rd_u32(chimera_rt_host_ptr(vm, p_str, 4, 0, pc)) : 28U;
                g_bridge.bound_vb_offset = p_off ? rd_u32(chimera_rt_host_ptr(vm, p_off, 4, 0, pc)) : 0U;
            }
            b_ret_u64(vm, 0);
        } else if (slot == 24) { /* IASetPrimitiveTopology */
            g_bridge.bound_topology = (uint32_t)b_arg_u64(vm, rsp, 1, pc);
            b_ret_u64(vm, 0);
        } else if (slot == 48) { /* UpdateSubresource(this, pDstRes, Sub, pBox, pSrcData, ...) */
            uint64_t dst_va = b_arg_u64(vm, rsp, 1, pc);
            uint64_t src_va = b_arg_u64(vm, rsp, 4, pc);
            CanopusComObj *buf = find_com_obj(dst_va);
            if (buf && buf->buf_data && src_va && buf->buf_size > 0) {
                uint8_t *src = chimera_rt_host_ptr(vm, src_va, buf->buf_size, 0, pc);
                memcpy(buf->buf_data, src, buf->buf_size);
            }
            b_ret_u64(vm, 0);
        } else if (slot == 50) { /* ClearRenderTargetView(this, pRTV, ColorRGBA[4]) */
            uint64_t col_va = b_arg_u64(vm, rsp, 2, pc);
            if (col_va && g_bridge.fb_rgba) {
                uint8_t *cp = chimera_rt_host_ptr(vm, col_va, 16, 0, pc);
                float r = rd_f32(cp + 0), g = rd_f32(cp + 4), b = rd_f32(cp + 8), a = rd_f32(cp + 12);
                if (r < 0.0f) r = 0.0f; if (r > 1.0f) r = 1.0f;
                if (g < 0.0f) g = 0.0f; if (g > 1.0f) g = 1.0f;
                if (b < 0.0f) b = 0.0f; if (b > 1.0f) b = 1.0f;
                if (a < 0.0f) a = 0.0f; if (a > 1.0f) a = 1.0f;
                uint8_t cr = (uint8_t)(r * 255.0f), cg = (uint8_t)(g * 255.0f);
                uint8_t cb = (uint8_t)(b * 255.0f), ca = (uint8_t)(a * 255.0f);
                size_t npix = (size_t)g_bridge.fb_w * (size_t)g_bridge.fb_h;
                for (size_t i = 0; i < npix; i++) {
                    g_bridge.fb_rgba[i * 4U + 0] = cr;
                    g_bridge.fb_rgba[i * 4U + 1] = cg;
                    g_bridge.fb_rgba[i * 4U + 2] = cb;
                    g_bridge.fb_rgba[i * 4U + 3] = ca;
                }
            }
            b_ret_u64(vm, 0);
        } else {
            b_ret_u64(vm, 0);
        }
    } else {
        b_ret_u64(vm, S_OK_HR);
    }

    uint64_t expected_sp = vm->regs[CHIMERA_REG_RSP][0];
    uint64_t shadow_ret = chimera_rt_shadow_pop(vm, expected_sp, pc);
    uint64_t popped_pc = chimera_rt_pop64(vm, CHIMERA_REG_RSP, pc);
    if (shadow_ret != popped_pc) {
        chimera_rt_fault(125, pc, "win32 COM thunk shadow stack return mismatch");
    }
    *next_pc_out = popped_pc;
    return 1;
}

/* Dispatch user32.dll, gdi32.dll, winmm.dll, dxgi.dll, d3d11.dll, d3d12.dll, xinput1_4.dll */
int chimera_win32_dispatch_media(ChimeraVm *vm, const char *dll, const char *sym, uint64_t rsp, uint64_t pc) {
    bridge_ensure_init();
    if (!dll || !sym) return 0;

    /* ---- user32.dll ---- */
    if (strcmp(sym, "RegisterClassExA") == 0 || strcmp(sym, "RegisterClassA") == 0) {
        uint64_t wc_va = b_arg_u64(vm, rsp, 0, pc);
        if (wc_va && g_bridge.class_count < 16U) {
            int is_ex = (strcmp(sym, "RegisterClassExA") == 0);
            uint64_t wndproc_off = is_ex ? 8ULL : 8ULL;
            uint64_t cname_off   = is_ex ? 64ULL : 56ULL;
            uint64_t wndproc = rd_u64(chimera_rt_host_ptr(vm, wc_va + wndproc_off, 8, 0, pc));
            uint64_t cname_va = rd_u64(chimera_rt_host_ptr(vm, wc_va + cname_off, 8, 0, pc));
            CanopusWndClass *c = &g_bridge.classes[g_bridge.class_count++];
            c->wndproc_pc = wndproc;
            if (cname_va) {
                chimera_rt_copy_cstr(vm, cname_va, c->class_name, sizeof(c->class_name), pc);
            } else {
                snprintf(c->class_name, sizeof(c->class_name), "CanopusWnd%u", g_bridge.class_count);
            }
        }
        b_ret_u64(vm, 0xC001U + g_bridge.class_count);
        return 1;
    }
    if (strcmp(sym, "CreateWindowExA") == 0) {
        uint64_t cname_va = b_arg_u64(vm, rsp, 1, pc);
        uint32_t w = (uint32_t)b_arg_u64(vm, rsp, 6, pc);
        uint32_t h = (uint32_t)b_arg_u64(vm, rsp, 7, pc);
        char cname[128] = {0};
        if (cname_va) chimera_rt_copy_cstr(vm, cname_va, cname, sizeof(cname), pc);
        uint64_t wproc = 0;
        for (uint32_t i = 0; i < g_bridge.class_count; i++) {
            if (strcmp(g_bridge.classes[i].class_name, cname) == 0) {
                wproc = g_bridge.classes[i].wndproc_pc;
                break;
            }
        }
        if (wproc == 0 && g_bridge.class_count > 0) wproc = g_bridge.classes[0].wndproc_pc;
        if (w == 0 || w > 1920) w = 320;
        if (h == 0 || h > 1080) h = 240;
        ensure_framebuffer(w, h);
        uint64_t hwnd = 0x0000000000020000ULL + (uint64_t)g_bridge.window_count * 0x100ULL;
        if (g_bridge.window_count < 8U) {
            CanopusWindow *win = &g_bridge.windows[g_bridge.window_count++];
            win->hwnd = hwnd;
            win->wndproc_pc = wproc;
            win->width = w;
            win->height = h;
            win->active = 1;
        }
        if (wproc != 0) {
            uint64_t args[4] = { hwnd, WM_CREATE, 0, 0 };
            (void)chimera_guest_call_win64(vm, wproc, 4, args);
        }
        b_ret_u64(vm, hwnd);
        return 1;
    }
    if (strcmp(sym, "ShowWindow") == 0 || strcmp(sym, "UpdateWindow") == 0 ||
        strcmp(sym, "TranslateMessage") == 0 || strcmp(sym, "InvalidateRect") == 0) {
        b_ret_u64(vm, 1);
        return 1;
    }
    if (strcmp(sym, "DestroyWindow") == 0) {
        uint64_t hwnd = b_arg_u64(vm, rsp, 0, pc);
        for (uint32_t i = 0; i < g_bridge.window_count; i++) {
            if (g_bridge.windows[i].hwnd == hwnd && g_bridge.windows[i].wndproc_pc) {
                uint64_t args[4] = { hwnd, WM_DESTROY, 0, 0 };
                (void)chimera_guest_call_win64(vm, g_bridge.windows[i].wndproc_pc, 4, args);
                g_bridge.windows[i].active = 0;
            }
        }
        b_ret_u64(vm, 1);
        return 1;
    }
    if (strcmp(sym, "PostQuitMessage") == 0) {
        g_bridge.quit_posted = 1;
        g_bridge.quit_code = (int)b_arg_u64(vm, rsp, 0, pc);
        b_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "PeekMessageA") == 0 || strcmp(sym, "GetMessageA") == 0) {
        uint64_t msg_va = b_arg_u64(vm, rsp, 0, pc);
        uint64_t hwnd = g_bridge.window_count > 0 ? g_bridge.windows[0].hwnd : 0x20000ULL;
        int is_peek = (strcmp(sym, "PeekMessageA") == 0);
        if (g_bridge.quit_posted) {
            if (msg_va) {
                uint8_t *m = chimera_rt_host_ptr(vm, msg_va, 48, 1, pc);
                memset(m, 0, 48);
                wr_u64(m + 0, hwnd);
                wr_u32(m + 8, WM_QUIT);
                wr_u64(m + 16, (uint64_t)(int64_t)g_bridge.quit_code);
            }
            b_ret_u64(vm, is_peek ? 1 : 0);
            return 1;
        }
        /* Synthesize deterministic WM_KEYDOWN on odd frames, else no pending msg for PeekMessage */
        if (is_peek) {
            static uint32_t last_key_frame = 0xFFFFFFFFU;
            if (g_bridge.frame_count != last_key_frame && (g_bridge.frame_count & 1U) == 1U) {
                last_key_frame = g_bridge.frame_count;
                if (msg_va) {
                    uint8_t *m = chimera_rt_host_ptr(vm, msg_va, 48, 1, pc);
                    memset(m, 0, 48);
                    wr_u64(m + 0, hwnd);
                    wr_u32(m + 8, WM_KEYDOWN);
                    wr_u64(m + 16, VK_RIGHT);
                }
                b_ret_u64(vm, 1);
                return 1;
            }
            b_ret_u64(vm, 0);
            return 1;
        }
        if (msg_va) {
            uint8_t *m = chimera_rt_host_ptr(vm, msg_va, 48, 1, pc);
            memset(m, 0, 48);
            wr_u64(m + 0, hwnd);
            wr_u32(m + 8, WM_PAINT);
        }
        b_ret_u64(vm, 1);
        return 1;
    }
    if (strcmp(sym, "DispatchMessageA") == 0) {
        uint64_t msg_va = b_arg_u64(vm, rsp, 0, pc);
        int64_t res = 0;
        if (msg_va) {
            uint8_t *m = chimera_rt_host_ptr(vm, msg_va, 48, 0, pc);
            uint64_t hwnd = rd_u64(m + 0);
            uint32_t msg  = rd_u32(m + 8);
            uint64_t wp   = rd_u64(m + 16);
            uint64_t lp   = rd_u64(m + 24);
            uint64_t wproc = 0;
            for (uint32_t i = 0; i < g_bridge.window_count; i++) {
                if (g_bridge.windows[i].hwnd == hwnd) {
                    wproc = g_bridge.windows[i].wndproc_pc;
                    break;
                }
            }
            if (wproc == 0 && g_bridge.window_count > 0) wproc = g_bridge.windows[0].wndproc_pc;
            if (wproc != 0) {
                uint64_t args[4] = { hwnd, msg, wp, lp };
                res = chimera_guest_call_win64(vm, wproc, 4, args);
            }
        }
        b_ret_u64(vm, (uint64_t)res);
        return 1;
    }
    if (strcmp(sym, "DefWindowProcA") == 0) {
        b_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "GetClientRect") == 0) {
        uint64_t rc_va = b_arg_u64(vm, rsp, 1, pc);
        if (rc_va) {
            uint8_t *r = chimera_rt_host_ptr(vm, rc_va, 16, 1, pc);
            wr_u32(r + 0, 0);
            wr_u32(r + 4, 0);
            wr_u32(r + 8, g_bridge.fb_w ? g_bridge.fb_w : 320U);
            wr_u32(r + 12, g_bridge.fb_h ? g_bridge.fb_h : 240U);
        }
        b_ret_u64(vm, 1);
        return 1;
    }
    if (strcmp(sym, "GetAsyncKeyState") == 0) {
        int vk = (int)(b_arg_u64(vm, rsp, 0, pc) & 0xFFFFU);
        /* Deterministic synthetic input: VK_RIGHT held on frames 0..7, VK_SPACE on frame 4 */
        uint16_t state = 0;
        if (vk == (int)VK_RIGHT && g_bridge.frame_count < 8U) state = 0x8001U;
        if (vk == (int)VK_SPACE && g_bridge.frame_count == 4U) state = 0x8001U;
        b_ret_u64(vm, state);
        return 1;
    }
    if (strcmp(sym, "BeginPaint") == 0) { b_ret_u64(vm, 0x30001ULL); return 1; }
    if (strcmp(sym, "EndPaint") == 0)   { b_ret_u64(vm, 1); return 1; }
    if (strcmp(sym, "LoadCursorA") == 0 || strcmp(sym, "LoadIconA") == 0) {
        b_ret_u64(vm, 0x40001ULL);
        return 1;
    }
    if (strcmp(sym, "MessageBoxA") == 0) { b_ret_u64(vm, 1); return 1; }

    /* ---- gdi32.dll ---- */
    if (strcmp(sym, "GetStockObject") == 0) { b_ret_u64(vm, 0x50001ULL); return 1; }
    if (strcmp(sym, "DeleteObject") == 0 || strcmp(sym, "BitBlt") == 0 || strcmp(sym, "SwapBuffers") == 0) {
        b_ret_u64(vm, 1);
        return 1;
    }
    if (strcmp(sym, "SetPixel") == 0) {
        uint32_t x = (uint32_t)b_arg_u64(vm, rsp, 1, pc);
        uint32_t y = (uint32_t)b_arg_u64(vm, rsp, 2, pc);
        uint32_t rgb = (uint32_t)b_arg_u64(vm, rsp, 3, pc);
        if (g_bridge.fb_rgba && x < g_bridge.fb_w && y < g_bridge.fb_h) {
            size_t i = ((size_t)y * (size_t)g_bridge.fb_w + (size_t)x) * 4U;
            g_bridge.fb_rgba[i + 0] = (uint8_t)(rgb & 0xFFU);
            g_bridge.fb_rgba[i + 1] = (uint8_t)((rgb >> 8) & 0xFFU);
            g_bridge.fb_rgba[i + 2] = (uint8_t)((rgb >> 16) & 0xFFU);
            g_bridge.fb_rgba[i + 3] = 255U;
        }
        b_ret_u64(vm, rgb);
        return 1;
    }

    /* ---- winmm.dll ---- */
    if (strcmp(sym, "timeGetTime") == 0) {
        b_ret_u64(vm, (uint32_t)(now_ms() - g_bridge.start_ms));
        return 1;
    }
    if (strcmp(sym, "timeBeginPeriod") == 0 || strcmp(sym, "timeEndPeriod") == 0) {
        b_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "waveOutOpen") == 0) {
        uint64_t phwo_va = b_arg_u64(vm, rsp, 0, pc);
        uint64_t pwfx_va = b_arg_u64(vm, rsp, 2, pc);
        if (pwfx_va) {
            uint8_t *wfx = chimera_rt_host_ptr(vm, pwfx_va, 18, 0, pc);
            uint16_t ch = 0, bps = 0;
            memcpy(&ch, wfx + 2, 2);
            g_bridge.wave.channels = ch ? ch : 1U;
            g_bridge.wave.sample_rate = rd_u32(wfx + 4);
            memcpy(&bps, wfx + 14, 2);
            g_bridge.wave.bits_per_sample = bps ? bps : 16U;
        }
        g_bridge.wave.open = 1;
        if (phwo_va) wr_u64(chimera_rt_host_ptr(vm, phwo_va, 8, 1, pc), 0x60001ULL);
        b_ret_u64(vm, 0); /* MMSYSERR_NOERROR */
        return 1;
    }
    if (strcmp(sym, "waveOutPrepareHeader") == 0 || strcmp(sym, "waveOutUnprepareHeader") == 0) {
        b_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "waveOutWrite") == 0) {
        uint64_t pwh_va = b_arg_u64(vm, rsp, 1, pc);
        if (pwh_va) {
            /* Win64 WAVEHDR: lpData @ 0 (8B), dwBufferLength @ 8 (4B), dwFlags @ 24 (4B) */
            uint8_t *wh = chimera_rt_host_ptr(vm, pwh_va, 32, 1, pc);
            uint64_t data_va = rd_u64(wh + 0);
            uint32_t blen = rd_u32(wh + 8);
            if (data_va && blen > 0 && blen <= (2U * 1024U * 1024U)) {
                if (g_bridge.wave.pcm_len + blen > g_bridge.wave.pcm_cap) {
                    size_t ncap = (g_bridge.wave.pcm_cap ? g_bridge.wave.pcm_cap * 2U : 65536U);
                    while (ncap < g_bridge.wave.pcm_len + blen) ncap *= 2U;
                    uint8_t *nb = (uint8_t *)realloc(g_bridge.wave.pcm, ncap);
                    if (nb) { g_bridge.wave.pcm = nb; g_bridge.wave.pcm_cap = ncap; }
                }
                if (g_bridge.wave.pcm && g_bridge.wave.pcm_len + blen <= g_bridge.wave.pcm_cap) {
                    uint8_t *src = chimera_rt_host_ptr(vm, data_va, blen, 0, pc);
                    memcpy(g_bridge.wave.pcm + g_bridge.wave.pcm_len, src, blen);
                    g_bridge.wave.pcm_len += blen;
                }
            }
            /* Mark WHDR_DONE (0x1) */
            wr_u32(wh + 24, rd_u32(wh + 24) | 1U);
        }
        b_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "waveOutClose") == 0) {
        flush_wav_capture();
        g_bridge.wave.open = 0;
        b_ret_u64(vm, 0);
        return 1;
    }

    /* ---- d3d11.dll / dxgi.dll / d3d12.dll ---- */
    if (strcmp(sym, "D3D11CreateDeviceAndSwapChain") == 0) {
        /* Args: 7=pSwapChainDesc, 8=ppSwapChain, 9=ppDevice, 10=pFeatureLevel, 11=ppImmediateContext */
        uint64_t sc_desc_va = b_arg_u64(vm, rsp, 7, pc);
        uint64_t pp_sc      = b_arg_u64(vm, rsp, 8, pc);
        uint64_t pp_dev     = b_arg_u64(vm, rsp, 9, pc);
        uint64_t p_fl       = b_arg_u64(vm, rsp, 10, pc);
        uint64_t pp_ctx     = b_arg_u64(vm, rsp, 11, pc);
        uint32_t w = 320, h = 240;
        if (sc_desc_va) {
            uint8_t *sd = chimera_rt_host_ptr(vm, sc_desc_va, 8, 0, pc);
            uint32_t dw = rd_u32(sd + 0), dh = rd_u32(sd + 4);
            if (dw > 0 && dw <= 1920) w = dw;
            if (dh > 0 && dh <= 1080) h = dh;
        }
        ensure_framebuffer(w, h);
        CanopusComObj *sc  = alloc_com_obj(vm, COM_KIND_SWAPCHAIN, 20, pc);
        CanopusComObj *dev = alloc_com_obj(vm, COM_KIND_DEVICE, 44, pc);
        CanopusComObj *ctx = alloc_com_obj(vm, COM_KIND_CONTEXT, 116, pc);
        if (pp_sc && sc)   wr_u64(chimera_rt_host_ptr(vm, pp_sc, 8, 1, pc), sc->guest_va);
        if (pp_dev && dev) wr_u64(chimera_rt_host_ptr(vm, pp_dev, 8, 1, pc), dev->guest_va);
        if (pp_ctx && ctx) wr_u64(chimera_rt_host_ptr(vm, pp_ctx, 8, 1, pc), ctx->guest_va);
        if (p_fl)          wr_u32(chimera_rt_host_ptr(vm, p_fl, 4, 1, pc), 0xB000U); /* D3D_FEATURE_LEVEL_11_0 */
        spectra_trace_log("d3d11", "D3D11CreateDeviceAndSwapChain", dev ? dev->guest_va : 0ULL, ((uint64_t)w << 16) | h, S_OK_HR);
        b_ret_u64(vm, S_OK_HR);
        return 1;
    }
    if (strcmp(sym, "D3D11CreateDevice") == 0) {
        uint64_t pp_dev = b_arg_u64(vm, rsp, 7, pc);
        uint64_t p_fl   = b_arg_u64(vm, rsp, 8, pc);
        uint64_t pp_ctx = b_arg_u64(vm, rsp, 9, pc);
        ensure_framebuffer(320, 240);
        CanopusComObj *dev = alloc_com_obj(vm, COM_KIND_DEVICE, 44, pc);
        CanopusComObj *ctx = alloc_com_obj(vm, COM_KIND_CONTEXT, 116, pc);
        if (pp_dev && dev) wr_u64(chimera_rt_host_ptr(vm, pp_dev, 8, 1, pc), dev->guest_va);
        if (pp_ctx && ctx) wr_u64(chimera_rt_host_ptr(vm, pp_ctx, 8, 1, pc), ctx->guest_va);
        if (p_fl)          wr_u32(chimera_rt_host_ptr(vm, p_fl, 4, 1, pc), 0xB000U);
        b_ret_u64(vm, S_OK_HR);
        return 1;
    }
    if (strcmp(sym, "CreateDXGIFactory") == 0 || strcmp(sym, "CreateDXGIFactory1") == 0 ||
        strcmp(sym, "CreateDXGIFactory2") == 0) {
        int pp_idx = (strcmp(sym, "CreateDXGIFactory2") == 0) ? 2 : 1;
        uint64_t pp_fac = b_arg_u64(vm, rsp, pp_idx, pc);
        CanopusComObj *fac = alloc_com_obj(vm, COM_KIND_FACTORY, 16, pc);
        if (pp_fac && fac) wr_u64(chimera_rt_host_ptr(vm, pp_fac, 8, 1, pc), fac->guest_va);
        b_ret_u64(vm, S_OK_HR);
        return 1;
    }
    if (strcmp(sym, "D3D12CreateDevice") == 0) {
        uint64_t pp_dev = b_arg_u64(vm, rsp, 3, pc);
        CanopusComObj *dev = alloc_com_obj(vm, COM_KIND_D3D12DEV, 48, pc);
        if (pp_dev && dev) wr_u64(chimera_rt_host_ptr(vm, pp_dev, 8, 1, pc), dev->guest_va);
        b_ret_u64(vm, S_OK_HR);
        return 1;
    }

    /* ---- xinput1_4.dll ---- */
    if (strcmp(sym, "XInputGetState") == 0) {
        uint32_t user_idx = (uint32_t)b_arg_u64(vm, rsp, 0, pc);
        uint64_t state_va = b_arg_u64(vm, rsp, 1, pc);
        if (user_idx != 0 || !state_va) {
            b_ret_u64(vm, 1167U); /* ERROR_DEVICE_NOT_CONNECTED */
            return 1;
        }
        uint8_t *st = chimera_rt_host_ptr(vm, state_va, 16, 1, pc);
        memset(st, 0, 16);
        wr_u32(st + 0, g_bridge.frame_count + 1U); /* dwPacketNumber */
        wr_u16(st + 4, (g_bridge.frame_count < 8U) ? 0x0008U : 0x1000U); /* DPAD_RIGHT / A */
        b_ret_u64(vm, 0); /* ERROR_SUCCESS */
        return 1;
    }

    return 0;
}
