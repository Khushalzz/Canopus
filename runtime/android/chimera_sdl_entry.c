/* Canopus v2.4-v2.8 Android SDL_main host entry point (compiled into libcanopus_host.so).
 *
 * Invoked by SDL2's Java SDLActivity -> nativeRunMain("libcanopus_host.so", "SDL_main", args).
 * Locates the APK-extracted assets directory, creates <filesDir>/logs,
 * sets CANOPUS_ASSET_DIR / CHIMERA_WIN32_ROOT and chdir(), dynamically loads
 * libcanopus_guest.so, and transfers control to canopus_guest_run(argc, argv, bridge_ctx).
 *
 * Supports both Linux x86-64 ELF (SysV AMD64) and Windows x86-64 PE32+ (Win64)
 * translated guests through a single unified ABI-aware chimera_host_thunk router.
 */
#define _POSIX_C_SOURCE 200809L

#include "chimera_sdl2_bridge.h"

#include <SDL.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __ANDROID__
#include <android/log.h>
#define HOST_LOGI(...) __android_log_print(ANDROID_LOG_INFO,  "CanopusHost", __VA_ARGS__)
#define HOST_LOGW(...) __android_log_print(ANDROID_LOG_WARN,  "CanopusHost", __VA_ARGS__)
#define HOST_LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "CanopusHost", __VA_ARGS__)

static int g_stdio_pipe[2] = { -1, -1 };

static void *stdio_log_thread(void *arg) {
    (void)arg;
    char buf[1024];
    size_t pos = 0;
    for (;;) {
        char ch;
        ssize_t r = read(g_stdio_pipe[0], &ch, 1);
        if (r <= 0) break;
        if (ch == '\n' || pos + 1 >= sizeof(buf)) {
            buf[pos] = '\0';
            if (pos > 0) __android_log_print(ANDROID_LOG_INFO, "CanopusStdio", "%s", buf);
            pos = 0;
        } else if (ch != '\r') {
            buf[pos++] = ch;
        }
    }
    if (pos > 0) {
        buf[pos] = '\0';
        __android_log_print(ANDROID_LOG_INFO, "CanopusStdio", "%s", buf);
    }
    return NULL;
}

static void redirect_stdio_to_logcat(void) {
    static int started = 0;
    if (started) return;
    started = 1;
    if (pipe(g_stdio_pipe) != 0) return;
    setvbuf(stdout, NULL, _IOLBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    dup2(g_stdio_pipe[1], STDOUT_FILENO);
    dup2(g_stdio_pipe[1], STDERR_FILENO);
    pthread_t th;
    if (pthread_create(&th, NULL, stdio_log_thread, NULL) == 0) {
        pthread_detach(th);
    }
}
#else
#define HOST_LOGI(...) do { fprintf(stderr, "[CanopusHost] " __VA_ARGS__); fputc('\n', stderr); } while (0)
#define HOST_LOGW(...) do { fprintf(stderr, "[CanopusHost WARN] " __VA_ARGS__); fputc('\n', stderr); } while (0)
#define HOST_LOGE(...) do { fprintf(stderr, "[CanopusHost ERR] " __VA_ARGS__); fputc('\n', stderr); } while (0)
#endif

typedef int (*canopus_guest_run_fn)(int argc, char **argv, void *bridge_ctx);
typedef ChimeraSdl2Ctx *(*guest_ctx_create_fn)(const char *asset_dir);
typedef void (*guest_ctx_destroy_fn)(ChimeraSdl2Ctx *ctx);
typedef int (*win32_thunk_fn)(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out);

/* Optional weak hooks implemented when linked statically alongside host. */
__attribute__((weak))
extern int chimera_linux_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out);
__attribute__((weak))
extern int chimera_win32_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out);

static win32_thunk_fn g_dyn_win32_thunk = NULL;

/* Unified ABI-aware host thunk dispatcher combining Win32/UCRT, SDL2/SDL2_mixer, and Linux libc. */
int chimera_host_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out) {
    if (!vm || !stub || !next_pc_out) return 0;
    if (stub->abi == CHIMERA_ABI_WIN64) {
        if (chimera_win32_thunk && chimera_win32_thunk(vm, stub, pc, next_pc_out)) return 1;
        if (g_dyn_win32_thunk && g_dyn_win32_thunk(vm, stub, pc, next_pc_out)) return 1;
        if (chimera_sdl2_thunk(vm, stub, pc, next_pc_out)) return 1;
        return 0;
    }
    if (chimera_sdl2_thunk(vm, stub, pc, next_pc_out)) return 1;
    if (chimera_linux_thunk && chimera_linux_thunk(vm, stub, pc, next_pc_out)) return 1;
    return 0;
}

static void ensure_dir(const char *path) {
    if (!path || path[0] == '\0') return;
    if (mkdir(path, 0700) != 0 && errno != EEXIST) {
        HOST_LOGW("mkdir(%s) failed: %s", path, strerror(errno));
    }
}

int SDL_main(int argc, char **argv) {
#ifdef __ANDROID__
    redirect_stdio_to_logcat();
#endif
    char asset_dir[PATH_MAX];
    asset_dir[0] = '\0';

    const char *env_dir = getenv("CANOPUS_ASSET_DIR");
    if (env_dir && env_dir[0] != '\0') {
        snprintf(asset_dir, sizeof(asset_dir), "%s", env_dir);
    } else if (argc >= 2 && argv[1] && argv[1][0] != '\0' && access(argv[1], F_OK) == 0) {
        snprintf(asset_dir, sizeof(asset_dir), "%s", argv[1]);
    }
#ifdef __ANDROID__
    if (asset_dir[0] == '\0') {
        const char *int_dir = SDL_AndroidGetInternalStoragePath();
        if (int_dir && int_dir[0] != '\0') {
            snprintf(asset_dir, sizeof(asset_dir), "%s", int_dir);
        }
    }
#endif

    if (asset_dir[0] != '\0') {
        char real_asset[PATH_MAX];
        if (realpath(asset_dir, real_asset) != NULL) {
            snprintf(asset_dir, sizeof(asset_dir), "%s", real_asset);
        }
        size_t n = strlen(asset_dir);
        if (n > 0 && asset_dir[n - 1] != '/' && n + 1 < sizeof(asset_dir)) {
            asset_dir[n++] = '/';
            asset_dir[n] = '\0';
        }
        setenv("CANOPUS_ASSET_DIR", asset_dir, 1);
        setenv("CHIMERA_WIN32_ROOT", asset_dir, 1);

        char logs_dir[PATH_MAX];
        if (snprintf(logs_dir, sizeof(logs_dir), "%slogs", asset_dir) < (int)sizeof(logs_dir)) {
            ensure_dir(logs_dir);
        }
        char cwd_dir[PATH_MAX];
        snprintf(cwd_dir, sizeof(cwd_dir), "%s", asset_dir);
        char bin_dir[PATH_MAX];
        struct stat st;
        if (snprintf(bin_dir, sizeof(bin_dir), "%sbin", asset_dir) < (int)sizeof(bin_dir) &&
            stat(bin_dir, &st) == 0 && S_ISDIR(st.st_mode)) {
            snprintf(cwd_dir, sizeof(cwd_dir), "%s", bin_dir);
        }
        if (chdir(cwd_dir) != 0) {
            HOST_LOGW("chdir(%s) failed: %s", cwd_dir, strerror(errno));
        } else {
            HOST_LOGI("Working directory=%s CANOPUS_ASSET_DIR=%s", cwd_dir, asset_dir);
        }
    } else {
        HOST_LOGW("No asset directory resolved; relying on process cwd");
    }

    /* Locate libcanopus_guest.so (already loaded or dlopen from APK nativeLibraryDir). */
    void *guest_handle = NULL;
    canopus_guest_run_fn guest_run = (canopus_guest_run_fn)dlsym(RTLD_DEFAULT, "canopus_guest_run");
    if (!guest_run) {
        guest_handle = dlopen("libcanopus_guest.so", RTLD_NOW | RTLD_GLOBAL);
        if (!guest_handle) {
            HOST_LOGE("dlopen(libcanopus_guest.so) failed: %s", dlerror());
            return 127;
        }
        guest_run = (canopus_guest_run_fn)dlsym(guest_handle, "canopus_guest_run");
        if (!guest_run) {
            HOST_LOGE("dlsym(canopus_guest_run) failed: %s", dlerror());
            dlclose(guest_handle);
            return 127;
        }
    }

    void *ctx_lookup = guest_handle ? guest_handle : RTLD_DEFAULT;
    g_dyn_win32_thunk = (win32_thunk_fn)dlsym(ctx_lookup, "chimera_win32_thunk");

    /* If libcanopus_guest.so compiled its own chimera_sdl2_bridge.c directly,
     * prefer its ctx_create/destroy so ABI structs always match 1:1.
     * Note: when libcanopus_guest.so links against libcanopus_host.so (-lcanopus_host),
     * dlsym(guest_handle, ...) searches DT_NEEDED and returns the host symbols; compare
     * function pointers so we still bind dynamic RT ops in that case. */
    guest_ctx_create_fn g_create = (guest_ctx_create_fn)dlsym(ctx_lookup, "chimera_sdl2_ctx_create");
    guest_ctx_destroy_fn g_destroy = (guest_ctx_destroy_fn)dlsym(ctx_lookup, "chimera_sdl2_ctx_destroy");

    ChimeraSdl2Ctx *ctx = NULL;
    int ctx_from_guest = 0;
    if (g_create && g_destroy &&
        g_create != chimera_sdl2_ctx_create &&
        g_destroy != chimera_sdl2_ctx_destroy) {
        ctx = g_create(asset_dir);
        ctx_from_guest = 1;
        HOST_LOGI("Using guest-linked ChimeraSdl2Ctx");
    } else {
        ctx = chimera_sdl2_ctx_create(asset_dir);
        void *bind_handle = guest_handle ? guest_handle : RTLD_DEFAULT;
        if (!ctx || chimera_sdl2_bind_guest(ctx, bind_handle) != 0) {
            HOST_LOGE("Failed to bind dynamic RT ops from libcanopus_guest.so");
            if (ctx) chimera_sdl2_ctx_destroy(ctx);
            if (guest_handle) dlclose(guest_handle);
            return 127;
        }
        HOST_LOGI("Using host ChimeraSdl2Ctx (dynamic RT bindings)");
    }

    const char *guest_name = getenv("CANOPUS_GUEST_NAME");
    if (!guest_name || guest_name[0] == '\0') {
        if (argc >= 3 && argv[2] && argv[2][0] != '\0') {
            guest_name = argv[2];
        } else {
            guest_name = "star";
        }
    }
    char *guest_argv[2] = { (char *)guest_name, NULL };
    HOST_LOGI("Entering canopus_guest_run(argc=1, argv=['%s'], bridge_ctx=%p)", guest_name, (void *)ctx);
    int rc = guest_run(1, guest_argv, ctx);
    HOST_LOGI("canopus_guest_run returned %d", rc);

    if (ctx) {
        if (ctx_from_guest) {
            g_destroy(ctx);
        } else {
            chimera_sdl2_ctx_destroy(ctx);
        }
    }
    if (guest_handle) {
        dlclose(guest_handle);
    }
    return rc;
}
