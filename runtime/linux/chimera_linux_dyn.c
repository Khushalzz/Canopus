/* Linux dynamic ELF SysV AMD64 native bridge runtime for Canopus v2.2-v2.5.
 *
 * Implements:
 * - `chimera_host_init_globals(ChimeraVm *vm)`: registers bounded host-backed
 *   `stdin`/`stdout`/`stderr`, `errno`, `struct tm`, and `asctime` slots.
 * - `chimera_linux_populate_import(...)`: populates `R_X86_64_COPY` global slots
 *   after guest segment initialization.
 * - `chimera_host_thunk(...)`: SysV AMD64 libc / libm / pthread bridge with weak
 *   `chimera_sdl2_thunk` and `chimera_vulkan_thunk` hooks for native graphics.
 *
 * Targets both `zig cc -target aarch64-linux-musl` and Android NDK r30
 * `aarch64-linux-android28-clang` (`-I rust/crates/chimera-codegen/include -O2 -Wall -Wextra`).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L

#include "chimera_vm.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <getopt.h>
#include <wchar.h>
#include <wctype.h>
#include <regex.h>
#include <sys/xattr.h>
#if defined(__GLIBC__)
#include <stdio_ext.h>
#endif

#define CHIMERA_REGION_TAG_STDIO  0x1100U
#define CHIMERA_REGION_TAG_ERRNO  0x1101U
#define CHIMERA_REGION_TAG_TIME   0x1102U

#define CHIMERA_FILE_HANDLE_BASE  0x0000000072000001ULL
#define CHIMERA_MAX_FILES         64U

/* Guest-mapped glibc _IO_FILE shadow: offset 0 = _flags (_IO_EOF_SEEN=0x10, _IO_ERR_SEEN=0x20). */
typedef struct {
    uint32_t _flags;
    uint32_t _pad;
    uint64_t _reserved[27]; /* 224 bytes total, covers glibc _IO_FILE layout */
} ChimeraGlibcFile;
#define CHIMERA_MAX_HEAP_BLOCKS   8192U
#define CHIMERA_MAX_FMT_LEN       16384U
#define CHIMERA_MAX_CSTR_LEN      65536U

/* x86-64 glibc `struct tm` layout (56 bytes). */
typedef struct {
    int32_t  tm_sec;
    int32_t  tm_min;
    int32_t  tm_hour;
    int32_t  tm_mday;
    int32_t  tm_mon;
    int32_t  tm_year;
    int32_t  tm_wday;
    int32_t  tm_yday;
    int32_t  tm_isdst;
    int32_t  _pad;
    int64_t  tm_gmtoff;
    uint64_t tm_zone;
} ChimeraX86Tm;

typedef struct {
    uint64_t va;
    uint64_t size;
    uint64_t cap;
    uint8_t  in_use;
} ChimeraHeapBlock;


/* ATLAS AOT-precompiled guest plugin module registry (dlopen/dlsym/dlvsym/dlclose/dlerror). */
typedef struct {
    const char *name;
    const char *version;
    uint64_t    va;
} ChimeraPluginExport;

typedef struct {
    const char                *name;
    uint64_t                   min_va;
    uint64_t                   max_va;
    uint64_t                   tls_modid;
    uint64_t                   tls_va;
    uint64_t                   tls_memsz;
    const char *const         *aliases;
    uint32_t                   alias_count;
    const uint64_t            *init_array;
    uint32_t                   init_count;
    const uint64_t            *fini_array;
    uint32_t                   fini_count;
    const ChimeraPluginExport *exports;
    uint32_t                   export_count;
} ChimeraPluginModule;

extern const ChimeraPluginModule chimera_plugin_modules[] __attribute__((weak));
extern const uint32_t chimera_plugin_module_count __attribute__((weak));
extern int64_t chimera_guest_call_sysv(ChimeraVm *vm, uint64_t fn_pc, int nargs, const uint64_t *args);
extern void chimera_plugin_sync_writable(uint64_t min_va, uint64_t max_va, uint64_t tls_va, uint64_t tls_memsz, uint8_t **snap_ptr, size_t *snap_len, int restore) __attribute__((weak));

#define CHIMERA_DL_HANDLE_BASE 0x0000000077000001ULL
#define CHIMERA_MAX_PLUGINS    64U
static uint32_t g_plugin_refcounts[CHIMERA_MAX_PLUGINS];
static uint8_t  g_plugin_global[CHIMERA_MAX_PLUGINS];
extern int64_t chimera_rt_vfs_access(ChimeraVm *vm, int64_t dirfd, uint64_t path_va, int mode, uint64_t pc) __attribute__((weak));
static pthread_mutex_t g_atlas_plugin_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_plugin_reload_gen[64];

static uint8_t *g_plugin_snaps[CHIMERA_MAX_PLUGINS];
static size_t   g_plugin_snap_lens[CHIMERA_MAX_PLUGINS];
static char     g_dlerror_msg[256];
static int      g_dlerror_pending = 0;
static uint64_t g_dlerror_guest_va = 0;

static void atlas_set_dlerror(const char *msg) {
    snprintf(g_dlerror_msg, sizeof(g_dlerror_msg), "%s", msg ? msg : "dl error");
    g_dlerror_pending = 1;
}

static const char *atlas_basename(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? (slash + 1) : path;
}

/* Weak hooks allowing Android/desktop SDL2 and Vulkan bridges to plug straight in. */
__attribute__((weak))
int chimera_sdl2_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out) {
    (void)vm;
    (void)stub;
    (void)pc;
    (void)next_pc_out;
    return 0;
}

__attribute__((weak))
__attribute__((weak)) int chimera_vulkan_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out) {
    (void)vm;
    (void)stub;
    (void)pc;
    (void)next_pc_out;
    return 0;
}

/* Process-scoped & thread-local host-backed ABI slots (Canopus V4 P0). */
static uint64_t          g_stdio_slots[3];
static FILE             *g_files[CHIMERA_MAX_FILES];
static ChimeraGlibcFile  g_glibc_files[CHIMERA_MAX_FILES];
static _Thread_local int32_t  g_tls_errno = 0;
static _Thread_local int      g_tls_errno_registered = 0;
static _Thread_local uint64_t g_chimera_guest_tid = 0x1000ULL;
#define g_errno_slot (g_tls_errno)

static ChimeraX86Tm      g_tm_slot;
static char              g_asctime_buf[64];
static char              g_tz_name[8] = "UTC";
static ChimeraHeapBlock  g_heap_blocks[CHIMERA_MAX_HEAP_BLOCKS];
static uint32_t          g_heap_count = 0;
static pthread_mutex_t   g_heap_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t          g_rand_state = 1U;
static int               g_globals_inited = 0;

/* Real host POSIX multithreading, TLS keys & synchronization tables (Canopus V4 P0). */
#define CHIMERA_MAX_THREADS     64U
#define CHIMERA_MAX_SYNC        256U
#define CHIMERA_MAX_TLS_KEYS    64U
#define CHIMERA_THREAD_STACK_SZ (128U * 1024U)
#define CHIMERA_MAIN_GUEST_TID  0x1000ULL

typedef struct {
    ChimeraVm vm;
    uint64_t  start_pc;
    uint64_t  arg;
    uint64_t  stack_base;
    uint64_t  guest_tid;
    uint32_t  generation;
    pthread_t host_tid;
    int       active;
    int       detached;
    int       finished;
    int       joining;
} ChimeraGuestThread;

typedef struct {
    uint64_t        guest_va;
    pthread_mutex_t mtx;
    int             inited;
} ChimeraMutexEntry;

typedef struct {
    uint64_t       guest_va;
    pthread_cond_t cond;
    int            inited;
} ChimeraCondEntry;

typedef struct {
    int      in_use;
    uint32_t generation;
    uint64_t destructor_pc;
} ChimeraTlsKey;

static pthread_mutex_t    g_v3_rt_lock = PTHREAD_MUTEX_INITIALIZER;
static ChimeraGuestThread g_guest_threads[CHIMERA_MAX_THREADS];
static uint64_t           g_stack_pool[CHIMERA_MAX_THREADS];
static uint32_t           g_stack_pool_count = 0;
static ChimeraMutexEntry  g_mutex_table[CHIMERA_MAX_SYNC];
typedef struct {
    uint64_t         guest_va;
    pthread_rwlock_t rw;
    int              inited;
} ChimeraRwlockEntry;
static ChimeraRwlockEntry g_rwlock_table[CHIMERA_MAX_SYNC];

static pthread_rwlock_t *chimera_get_or_init_rwlock(uint64_t guest_va) {
    pthread_mutex_lock(&g_v3_rt_lock);
    for (uint32_t i = 0; i < CHIMERA_MAX_SYNC; i++) {
        if (g_rwlock_table[i].inited && g_rwlock_table[i].guest_va == guest_va) {
            pthread_rwlock_t *r = &g_rwlock_table[i].rw;
            pthread_mutex_unlock(&g_v3_rt_lock);
            return r;
        }
    }
    for (uint32_t i = 0; i < CHIMERA_MAX_SYNC; i++) {
        if (!g_rwlock_table[i].inited) {
            g_rwlock_table[i].guest_va = guest_va;
            pthread_rwlock_init(&g_rwlock_table[i].rw, NULL);
            g_rwlock_table[i].inited = 1;
            pthread_rwlock_t *r = &g_rwlock_table[i].rw;
            pthread_mutex_unlock(&g_v3_rt_lock);
            return r;
        }
    }
    pthread_mutex_unlock(&g_v3_rt_lock);
    return NULL;
}

static int chimera_destroy_rwlock(uint64_t guest_va) {
    pthread_mutex_lock(&g_v3_rt_lock);
    for (uint32_t i = 0; i < CHIMERA_MAX_SYNC; i++) {
        if (g_rwlock_table[i].inited && g_rwlock_table[i].guest_va == guest_va) {
            int rc = pthread_rwlock_destroy(&g_rwlock_table[i].rw);
            g_rwlock_table[i].inited = 0;
            g_rwlock_table[i].guest_va = 0;
            pthread_mutex_unlock(&g_v3_rt_lock);
            return rc;
        }
    }
    pthread_mutex_unlock(&g_v3_rt_lock);
    return 0;
}
static ChimeraCondEntry   g_cond_table[CHIMERA_MAX_SYNC];
static ChimeraTlsKey      g_tls_keys[CHIMERA_MAX_TLS_KEYS];
static _Thread_local uint64_t g_tls_values[CHIMERA_MAX_TLS_KEYS];
static _Thread_local uint32_t g_tls_gens[CHIMERA_MAX_TLS_KEYS];
#define CHIMERA_MAX_DYN_TLS_MODS 64U
static _Thread_local uint64_t g_dyn_tls_blocks[CHIMERA_MAX_DYN_TLS_MODS];
static _Thread_local uint64_t t_dyn_tls_blocks[CHIMERA_MAX_DYN_TLS_MODS];
static _Thread_local uint32_t t_dyn_tls_gen[CHIMERA_MAX_DYN_TLS_MODS];

static uint64_t chimera_tls_errno_va(ChimeraVm *vm) {
    if (!g_tls_errno_registered) {
        (void)chimera_rt_register_host_region(
            vm, (uint64_t)(uintptr_t)&g_tls_errno, sizeof(g_tls_errno),
            CHIMERA_PF_R | CHIMERA_PF_W, CHIMERA_REGION_TAG_ERRNO);
        g_tls_errno_registered = 1;
    }
    return (uint64_t)(uintptr_t)&g_tls_errno;
}

/* Standard glibc C-locale ctype tables (Canopus V4 P2). */
static uint16_t  g_ctype_b_storage[384];
static uint64_t  g_ctype_b_ptr = 0;
static int32_t   g_ctype_tolower_storage[384];
static uint64_t  g_ctype_tolower_ptr = 0;
static int32_t   g_ctype_toupper_storage[384];
static uint64_t  g_ctype_toupper_ptr = 0;
static char      g_locale_c_str[8] = "C";
static char      g_codeset_str[16] = "ANSI_X3.4-1968";
static int       g_ctype_tables_inited = 0;

static void ensure_ctype_tables(ChimeraVm *vm) {
    if (g_ctype_tables_inited) return;
    pthread_mutex_lock(&g_v3_rt_lock);
    if (!g_ctype_tables_inited) {
        /* glibc x86-64 bitmasks: upper=0x100, lower=0x200, alpha=0x400, digit=0x800,
         * xdigit=0x1000, space=0x2000, print=0x4000, graph=0x8000, blank=0x1, cntrl=0x2, punct=0x4, alnum=0x8 */
        for (int c = -128; c < 256; c++) {
            int idx = c + 128;
            uint16_t m = 0;
            if (c >= 0 && c < 128) {
                if (isupper(c))  m |= 0x0100;
                if (islower(c))  m |= 0x0200;
                if (isalpha(c))  m |= 0x0400;
                if (isdigit(c))  m |= 0x0800;
                if (isxdigit(c)) m |= 0x1000;
                if (isspace(c))  m |= 0x2000;
                if (isprint(c))  m |= 0x4000;
                if (isgraph(c))  m |= 0x8000;
                if (c == ' ' || c == '\t') m |= 0x0001;
                if (iscntrl(c))  m |= 0x0002;
                if (ispunct(c))  m |= 0x0004;
                if (isalnum(c))  m |= 0x0008;
            }
            g_ctype_b_storage[idx] = m;
            g_ctype_tolower_storage[idx] = (c >= 'A' && c <= 'Z') ? (c + 32) : c;
            g_ctype_toupper_storage[idx] = (c >= 'a' && c <= 'z') ? (c - 32) : c;
        }
        g_ctype_b_ptr = (uint64_t)(uintptr_t)&g_ctype_b_storage[128];
        g_ctype_tolower_ptr = (uint64_t)(uintptr_t)&g_ctype_tolower_storage[128];
        g_ctype_toupper_ptr = (uint64_t)(uintptr_t)&g_ctype_toupper_storage[128];
        (void)chimera_rt_register_host_region(vm, (uint64_t)(uintptr_t)g_ctype_b_storage, sizeof(g_ctype_b_storage), CHIMERA_PF_R, 0x1110U);
        (void)chimera_rt_register_host_region(vm, (uint64_t)(uintptr_t)&g_ctype_b_ptr, sizeof(g_ctype_b_ptr), CHIMERA_PF_R, 0x1110U);
        (void)chimera_rt_register_host_region(vm, (uint64_t)(uintptr_t)g_ctype_tolower_storage, sizeof(g_ctype_tolower_storage), CHIMERA_PF_R, 0x1110U);
        (void)chimera_rt_register_host_region(vm, (uint64_t)(uintptr_t)&g_ctype_tolower_ptr, sizeof(g_ctype_tolower_ptr), CHIMERA_PF_R, 0x1110U);
        (void)chimera_rt_register_host_region(vm, (uint64_t)(uintptr_t)g_ctype_toupper_storage, sizeof(g_ctype_toupper_storage), CHIMERA_PF_R, 0x1110U);
        (void)chimera_rt_register_host_region(vm, (uint64_t)(uintptr_t)&g_ctype_toupper_ptr, sizeof(g_ctype_toupper_ptr), CHIMERA_PF_R, 0x1110U);
        (void)chimera_rt_register_host_region(vm, (uint64_t)(uintptr_t)g_locale_c_str, sizeof(g_locale_c_str), CHIMERA_PF_R, 0x1110U);
        (void)chimera_rt_register_host_region(vm, (uint64_t)(uintptr_t)g_codeset_str, sizeof(g_codeset_str), CHIMERA_PF_R, 0x1110U);
        g_ctype_tables_inited = 1;
    }
    pthread_mutex_unlock(&g_v3_rt_lock);
}

static uint64_t g_guest_optind_va = 0;
static uint64_t g_guest_optarg_va = 0;
static uint64_t g_guest_opterr_va = 0;
static uint64_t g_guest_optopt_va = 0;

static uint64_t chimera_alloc_thread_stack_locked(ChimeraVm *vm) {
    if (g_stack_pool_count > 0) {
        return g_stack_pool[--g_stack_pool_count];
    }
    return chimera_rt_alloc_arena(vm, CHIMERA_THREAD_STACK_SZ, 16);
}

static void chimera_free_thread_stack_locked(uint64_t stack_base) {
    if (stack_base != 0 && g_stack_pool_count < CHIMERA_MAX_THREADS) {
        g_stack_pool[g_stack_pool_count++] = stack_base;
    }
}

static pthread_mutex_t *chimera_get_or_init_mutex(uint64_t guest_va) {
    pthread_mutex_lock(&g_v3_rt_lock);
    for (uint32_t i = 0; i < CHIMERA_MAX_SYNC; i++) {
        if (g_mutex_table[i].inited && g_mutex_table[i].guest_va == guest_va) {
            pthread_mutex_t *m = &g_mutex_table[i].mtx;
            pthread_mutex_unlock(&g_v3_rt_lock);
            return m;
        }
    }
    for (uint32_t i = 0; i < CHIMERA_MAX_SYNC; i++) {
        if (!g_mutex_table[i].inited) {
            g_mutex_table[i].guest_va = guest_va;
            pthread_mutex_init(&g_mutex_table[i].mtx, NULL);
            g_mutex_table[i].inited = 1;
            pthread_mutex_t *m = &g_mutex_table[i].mtx;
            pthread_mutex_unlock(&g_v3_rt_lock);
            return m;
        }
    }
    pthread_mutex_unlock(&g_v3_rt_lock);
    return NULL;
}

static int chimera_destroy_mutex(uint64_t guest_va) {
    if (guest_va == 0) return EINVAL;
    pthread_mutex_lock(&g_v3_rt_lock);
    for (uint32_t i = 0; i < CHIMERA_MAX_SYNC; i++) {
        if (g_mutex_table[i].inited && g_mutex_table[i].guest_va == guest_va) {
            int rc = pthread_mutex_destroy(&g_mutex_table[i].mtx);
            if (rc == 0) {
                g_mutex_table[i].inited = 0;
                g_mutex_table[i].guest_va = 0;
            }
            pthread_mutex_unlock(&g_v3_rt_lock);
            return rc;
        }
    }
    pthread_mutex_unlock(&g_v3_rt_lock);
    return 0;
}

static pthread_cond_t *chimera_get_or_init_cond(uint64_t guest_va) {
    pthread_mutex_lock(&g_v3_rt_lock);
    for (uint32_t i = 0; i < CHIMERA_MAX_SYNC; i++) {
        if (g_cond_table[i].inited && g_cond_table[i].guest_va == guest_va) {
            pthread_cond_t *c = &g_cond_table[i].cond;
            pthread_mutex_unlock(&g_v3_rt_lock);
            return c;
        }
    }
    for (uint32_t i = 0; i < CHIMERA_MAX_SYNC; i++) {
        if (!g_cond_table[i].inited) {
            g_cond_table[i].guest_va = guest_va;
            pthread_cond_init(&g_cond_table[i].cond, NULL);
            g_cond_table[i].inited = 1;
            pthread_cond_t *c = &g_cond_table[i].cond;
            pthread_mutex_unlock(&g_v3_rt_lock);
            return c;
        }
    }
    pthread_mutex_unlock(&g_v3_rt_lock);
    return NULL;
}

static int chimera_destroy_cond(uint64_t guest_va) {
    if (guest_va == 0) return EINVAL;
    pthread_mutex_lock(&g_v3_rt_lock);
    for (uint32_t i = 0; i < CHIMERA_MAX_SYNC; i++) {
        if (g_cond_table[i].inited && g_cond_table[i].guest_va == guest_va) {
            int rc = pthread_cond_destroy(&g_cond_table[i].cond);
            if (rc == 0) {
                g_cond_table[i].inited = 0;
                g_cond_table[i].guest_va = 0;
            }
            pthread_mutex_unlock(&g_v3_rt_lock);
            return rc;
        }
    }
    pthread_mutex_unlock(&g_v3_rt_lock);
    return 0;
}

static void *chimera_guest_thread_entry(void *opaque) {
    ChimeraGuestThread *t = (ChimeraGuestThread *)opaque;
    g_chimera_guest_tid = t->guest_tid;
    g_tls_errno = 0;
    g_tls_errno_registered = 0;
    memset(g_tls_values, 0, sizeof(g_tls_values));
    memset(g_tls_gens, 0, sizeof(g_tls_gens));

    int64_t ret = chimera_guest_enter(&t->vm, t->start_pc);

    if (g_tls_errno_registered) {
        chimera_rt_unregister_host_region(&t->vm, (uint64_t)(uintptr_t)&g_tls_errno);
        g_tls_errno_registered = 0;
    }

    pthread_mutex_lock(&g_v3_rt_lock);
    t->finished = 1;
    if (t->detached) {
        chimera_free_thread_stack_locked(t->stack_base);
        t->stack_base = 0;
        t->active = 0;
        t->detached = 0;
        t->finished = 0;
        t->joining = 0;
    }
    pthread_mutex_unlock(&g_v3_rt_lock);
    return (void *)(uintptr_t)(uint64_t)ret;
}

static inline void sync_glibc_file_flags(uint32_t idx) {
    if (idx < CHIMERA_MAX_FILES && g_files[idx]) {
        uint32_t f = 0;
        if (feof(g_files[idx]))   f |= 0x10U; /* _IO_EOF_SEEN */
        if (ferror(g_files[idx])) f |= 0x20U; /* _IO_ERR_SEEN */
        g_glibc_files[idx]._flags = f;
    }
}

static void ensure_stdio_table(void) {
    if (!g_globals_inited) {
        memset(g_glibc_files, 0, sizeof(g_glibc_files));
        g_stdio_slots[0] = (uint64_t)(uintptr_t)&g_glibc_files[0];
        g_stdio_slots[1] = (uint64_t)(uintptr_t)&g_glibc_files[1];
        g_stdio_slots[2] = (uint64_t)(uintptr_t)&g_glibc_files[2];
        memset(g_files, 0, sizeof(g_files));
        g_files[0] = stdin;
        g_files[1] = stdout;
        g_files[2] = stderr;
        setvbuf(stdout, NULL, _IONBF, 0);
        g_errno_slot = 0;
        memset(&g_tm_slot, 0, sizeof(g_tm_slot));
        memset(g_asctime_buf, 0, sizeof(g_asctime_buf));
        g_globals_inited = 1;
    }
}

void chimera_host_init_globals(ChimeraVm *vm) {
    if (!vm) {
        return;
    }
    ensure_stdio_table();
    g_heap_count = 0;
    memset(g_heap_blocks, 0, sizeof(g_heap_blocks));
    g_rand_state = 1U;
    g_errno_slot = 0;

    vm->host_stdin_va  = (uint64_t)(uintptr_t)&g_stdio_slots[0];
    vm->host_stdout_va = (uint64_t)(uintptr_t)&g_stdio_slots[1];
    vm->host_stderr_va = (uint64_t)(uintptr_t)&g_stdio_slots[2];

    (void)chimera_rt_register_host_region(
        vm, (uint64_t)(uintptr_t)g_stdio_slots, sizeof(g_stdio_slots),
        CHIMERA_PF_R, CHIMERA_REGION_TAG_STDIO);
    (void)chimera_rt_register_host_region(
        vm, (uint64_t)(uintptr_t)g_glibc_files, sizeof(g_glibc_files),
        CHIMERA_PF_R | CHIMERA_PF_W, CHIMERA_REGION_TAG_STDIO);
    g_chimera_guest_tid = CHIMERA_MAIN_GUEST_TID;
    g_tls_errno_registered = 0;
    (void)chimera_tls_errno_va(vm);
    (void)chimera_rt_register_host_region(
        vm, (uint64_t)(uintptr_t)&g_tm_slot, sizeof(g_tm_slot),
        CHIMERA_PF_R | CHIMERA_PF_W, CHIMERA_REGION_TAG_TIME);
    (void)chimera_rt_register_host_region(
        vm, (uint64_t)(uintptr_t)g_asctime_buf, sizeof(g_asctime_buf),
        CHIMERA_PF_R | CHIMERA_PF_W, CHIMERA_REGION_TAG_TIME);
    (void)chimera_rt_register_host_region(
        vm, (uint64_t)(uintptr_t)g_tz_name, sizeof(g_tz_name),
        CHIMERA_PF_R, CHIMERA_REGION_TAG_TIME);
}

/* Optional helper invoked after segment init to populate R_X86_64_COPY slots. */
int chimera_linux_populate_import(ChimeraVm *vm, uint64_t guest_va, const char *symbol, uint64_t pc) {
    if (!vm || !symbol) {
        return 0;
    }
    ensure_stdio_table();
    uint64_t val = 0;
    if (strcmp(symbol, "stdin") == 0) {
        val = g_stdio_slots[0];
    } else if (strcmp(symbol, "stdout") == 0) {
        val = g_stdio_slots[1];
    } else if (strcmp(symbol, "stderr") == 0) {
        val = g_stdio_slots[2];
    } else if (strcmp(symbol, "optind") == 0) {
        g_guest_optind_va = guest_va;
        chimera_rt_store(vm, guest_va, 4, 1ULL, pc);
        return 1;
    } else if (strcmp(symbol, "opterr") == 0) {
        g_guest_opterr_va = guest_va;
        chimera_rt_store(vm, guest_va, 4, 1ULL, pc);
        return 1;
    } else if (strcmp(symbol, "optopt") == 0) {
        g_guest_optopt_va = guest_va;
        chimera_rt_store(vm, guest_va, 4, 0ULL, pc);
        return 1;
    } else if (strcmp(symbol, "optarg") == 0) {
        g_guest_optarg_va = guest_va;
        chimera_rt_store(vm, guest_va, 8, 0ULL, pc);
        return 1;
    } else if (strcmp(symbol, "__libc_single_threaded") == 0) {
        static uint8_t g_single_threaded = 0;
        static int g_single_threaded_reg = 0;
        if (!g_single_threaded_reg) {
            (void)chimera_rt_register_host_region(vm, (uint64_t)(uintptr_t)&g_single_threaded,
                sizeof(g_single_threaded), CHIMERA_PF_R | CHIMERA_PF_W, 0x1112U);
            g_single_threaded_reg = 1;
        }
        chimera_rt_store(vm, guest_va, 8, (uint64_t)(uintptr_t)&g_single_threaded, pc);
        return 1;
    } else {
        return 0;
    }
    chimera_rt_store(vm, guest_va, 8, val, pc);
    return 1;
}

static __thread int g_chimera_cur_abi_aapcs64 = 0;

static inline uint64_t sysv_get_arg(ChimeraVm *vm, int idx, uint64_t rsp_at_entry, uint64_t pc) {
    if (g_chimera_cur_abi_aapcs64) {
        if (idx >= 0 && idx < 8) return vm->regs[idx][0];
        uint64_t slot = rsp_at_entry + (uint64_t)(idx - 8) * 8ULL;
        return chimera_rt_load(vm, slot, 8, pc);
    }
    switch (idx) {
        case 0: return vm->regs[CHIMERA_REG_RDI][0];
        case 1: return vm->regs[CHIMERA_REG_RSI][0];
        case 2: return vm->regs[CHIMERA_REG_RDX][0];
        case 3: return vm->regs[CHIMERA_REG_RCX][0];
        case 4: return vm->regs[CHIMERA_REG_R8][0];
        case 5: return vm->regs[CHIMERA_REG_R9][0];
        default: {
            uint64_t slot = rsp_at_entry + 8ULL + (uint64_t)(idx - 6) * 8ULL;
            return chimera_rt_load(vm, slot, 8, pc);
        }
    }
}

static inline double sysv_get_fp_arg(const ChimeraVm *vm, int idx) {
    double d = 0.0;
    if (idx >= 0 && idx < 8) {
        memcpy(&d, vm->vregs[idx], sizeof(double));
    }
    return d;
}

static inline void sysv_set_ret_u64(ChimeraVm *vm, uint64_t val) {
    int r = g_chimera_cur_abi_aapcs64 ? 0 : CHIMERA_REG_RAX;
    vm->regs[r][0] = val;
    vm->regs[r][1] = ~0ULL;
}

static inline void sysv_set_ret_f64(ChimeraVm *vm, double val) {
    memset(vm->vregs[0], 0, sizeof(vm->vregs[0]));
    memcpy(vm->vregs[0], &val, sizeof(double));
}

static FILE *resolve_file_handle(uint64_t handle, uint32_t *idx_out) {
    ensure_stdio_table();
    for (uint32_t i = 0; i < 3U; i++) {
        if (handle == (uint64_t)(uintptr_t)&g_stdio_slots[i]) {
            if (idx_out) *idx_out = i;
            return g_files[i];
        }
    }
    uint64_t base = (uint64_t)(uintptr_t)&g_glibc_files[0];
    uint64_t end  = base + sizeof(g_glibc_files);
    if (handle >= base && handle < end && ((handle - base) % sizeof(ChimeraGlibcFile)) == 0) {
        uint32_t idx = (uint32_t)((handle - base) / sizeof(ChimeraGlibcFile));
        if (idx < CHIMERA_MAX_FILES && g_files[idx]) {
            if (idx_out) *idx_out = idx;
            return g_files[idx];
        }
    }
    if (handle >= CHIMERA_FILE_HANDLE_BASE) {
        uint64_t idx = handle - CHIMERA_FILE_HANDLE_BASE;
        if (idx < CHIMERA_MAX_FILES && g_files[idx]) {
            if (idx_out) *idx_out = (uint32_t)idx;
            return g_files[idx];
        }
    }
    return NULL;
}

static uint64_t alloc_file_slot(FILE *fp) {
    ensure_stdio_table();
    if (!fp) {
        return 0;
    }
    pthread_mutex_lock(&g_v3_rt_lock);
    for (uint32_t i = 3; i < CHIMERA_MAX_FILES; i++) {
        if (!g_files[i]) {
            g_files[i] = fp;
            memset(&g_glibc_files[i], 0, sizeof(g_glibc_files[i]));
            uint64_t va = (uint64_t)(uintptr_t)&g_glibc_files[i];
            pthread_mutex_unlock(&g_v3_rt_lock);
            return va;
        }
    }
    pthread_mutex_unlock(&g_v3_rt_lock);
    (void)fclose(fp);
    g_errno_slot = EMFILE;
    return 0;
}

static uint64_t align_up_16(uint64_t v) {
    uint64_t m = (v + 15ULL) & ~15ULL;
    return m < 16ULL ? 16ULL : m;
}

static uint64_t heap_malloc_locked(ChimeraVm *vm, uint64_t size) {
    if (size > CHIMERA_ARENA_SIZE) {
        g_errno_slot = ENOMEM;
        return 0;
    }
    uint64_t need = align_up_16(size == 0 ? 16ULL : size);
    int best = -1;
    uint64_t best_cap = UINT64_MAX;
    for (uint32_t i = 0; i < g_heap_count; i++) {
        if (!g_heap_blocks[i].in_use && g_heap_blocks[i].cap >= need && g_heap_blocks[i].cap < best_cap) {
            best = (int)i;
            best_cap = g_heap_blocks[i].cap;
        }
    }
    if (best >= 0) {
        g_heap_blocks[best].in_use = 1;
        g_heap_blocks[best].size = size;
        if (g_heap_blocks[best].cap >= need + 32ULL && g_heap_count < CHIMERA_MAX_HEAP_BLOCKS) {
            uint64_t rem_va = g_heap_blocks[best].va + need;
            uint64_t rem_cap = g_heap_blocks[best].cap - need;
            g_heap_blocks[best].cap = need;
            g_heap_blocks[g_heap_count].va = rem_va;
            g_heap_blocks[g_heap_count].size = 0;
            g_heap_blocks[g_heap_count].cap = rem_cap;
            g_heap_blocks[g_heap_count].in_use = 0;
            g_heap_count++;
        }
        return g_heap_blocks[best].va;
    }
    if (g_heap_count >= CHIMERA_MAX_HEAP_BLOCKS) {
        g_errno_slot = ENOMEM;
        return 0;
    }
    uint64_t va = chimera_rt_alloc_arena(vm, need, 16);
    if (!va) {
        g_errno_slot = ENOMEM;
        return 0;
    }
    g_heap_blocks[g_heap_count].va = va;
    g_heap_blocks[g_heap_count].size = size;
    g_heap_blocks[g_heap_count].cap = need;
    g_heap_blocks[g_heap_count].in_use = 1;
    g_heap_count++;
    return va;
}

static uint64_t heap_malloc(ChimeraVm *vm, uint64_t size) {
    pthread_mutex_lock(&g_heap_lock);
    uint64_t va = heap_malloc_locked(vm, size);
    pthread_mutex_unlock(&g_heap_lock);
    return va;
}

static int heap_find_live_locked(uint64_t va) {
    for (uint32_t i = 0; i < g_heap_count; i++) {
        if (g_heap_blocks[i].in_use && g_heap_blocks[i].va == va) {
            return (int)i;
        }
    }
    return -1;
}

static void heap_free(ChimeraVm *vm, uint64_t va, uint64_t pc) {
    (void)vm;
    if (va == 0) {
        return;
    }
    pthread_mutex_lock(&g_heap_lock);
    int idx = heap_find_live_locked(va);
    if (idx < 0) {
        pthread_mutex_unlock(&g_heap_lock);
        chimera_rt_fault(125, pc, "invalid or double free");
        return;
    }
    g_heap_blocks[idx].in_use = 0;
    g_heap_blocks[idx].size = 0;
    /* Coalesce adjacent free block if directly following this block. */
    uint64_t end_va = g_heap_blocks[idx].va + g_heap_blocks[idx].cap;
    for (uint32_t i = 0; i < g_heap_count; i++) {
        if ((int)i != idx && !g_heap_blocks[i].in_use && g_heap_blocks[i].cap > 0 && g_heap_blocks[i].va == end_va) {
            g_heap_blocks[idx].cap += g_heap_blocks[i].cap;
            g_heap_blocks[i].cap = 0;
            g_heap_blocks[i].va = 0;
            break;
        }
    }
    pthread_mutex_unlock(&g_heap_lock);
}

static uint64_t heap_realloc(ChimeraVm *vm, uint64_t va, uint64_t new_size, uint64_t pc) {
    if (va == 0) {
        return heap_malloc(vm, new_size);
    }
    if (new_size == 0) {
        heap_free(vm, va, pc);
        return 0;
    }
    pthread_mutex_lock(&g_heap_lock);
    int idx = heap_find_live_locked(va);
    if (idx < 0) {
        pthread_mutex_unlock(&g_heap_lock);
        chimera_rt_fault(125, pc, "invalid realloc pointer");
        return 0;
    }
    uint64_t need = align_up_16(new_size);
    if (g_heap_blocks[idx].cap >= need) {
        g_heap_blocks[idx].size = new_size;
        pthread_mutex_unlock(&g_heap_lock);
        return va;
    }
    uint64_t old_size = g_heap_blocks[idx].size;
    uint64_t new_va = heap_malloc_locked(vm, new_size);
    if (!new_va) {
        pthread_mutex_unlock(&g_heap_lock);
        return 0;
    }
    pthread_mutex_unlock(&g_heap_lock);

    uint64_t copy_n = old_size < new_size ? old_size : new_size;
    if (copy_n > 0) {
        uint8_t *src = chimera_rt_host_ptr(vm, va, copy_n, 0, pc);
        uint8_t *dst = chimera_rt_host_ptr(vm, new_va, copy_n, 1, pc);
        memcpy(dst, src, (size_t)copy_n);
    }
    heap_free(vm, va, pc);
    return new_va;
}

static size_t guest_strlen(ChimeraVm *vm, uint64_t addr, size_t max_len, uint64_t pc) {
    size_t n = 0;
    while (n < max_len) {
        uint8_t *ch = chimera_rt_host_ptr(vm, addr + (uint64_t)n, 1, 0, pc);
        if (*ch == 0) {
            return n;
        }
        n++;
    }
    chimera_rt_fault(125, pc, "unterminated guest string");
    return max_len;
}

static void fmt_append(char *dst, size_t dst_cap, size_t *total, const char *src, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (dst && *total + 1 < dst_cap) {
            dst[*total] = src[i];
        }
        (*total)++;
    }
}

static size_t chimera_format_guest(
    ChimeraVm *vm,
    uint64_t fmt_va,
    char *dst,
    size_t dst_cap,
    int arg_idx,
    int fp_idx,
    uint64_t rsp_at_entry,
    uint64_t pc
) {
    char fmt_buf[4096];
    chimera_rt_copy_cstr(vm, fmt_va, fmt_buf, sizeof(fmt_buf), pc);

    size_t total = 0;
    const char *p = fmt_buf;
    while (*p != '\0' && total < CHIMERA_MAX_FMT_LEN) {
        if (*p != '%') {
            fmt_append(dst, dst_cap, &total, p, 1);
            p++;
            continue;
        }
        p++;
        if (*p == '%') {
            fmt_append(dst, dst_cap, &total, "%", 1);
            p++;
            continue;
        }

        char spec[64];
        size_t slen = 0;
        spec[slen++] = '%';
        while (*p && strchr("-+ #0", *p) && slen + 8 < sizeof(spec)) {
            spec[slen++] = *p++;
        }
        if (*p == '*') {
            int w = (int)sysv_get_arg(vm, arg_idx++, rsp_at_entry, pc);
            int wn = snprintf(spec + slen, sizeof(spec) - slen - 8, "%d", w);
            if (wn > 0) slen += (size_t)wn;
            p++;
        } else {
            while (*p && isdigit((unsigned char)*p) && slen + 8 < sizeof(spec)) {
                spec[slen++] = *p++;
            }
        }
        if (*p == '.') {
            spec[slen++] = *p++;
            if (*p == '*') {
                int pr = (int)sysv_get_arg(vm, arg_idx++, rsp_at_entry, pc);
                int pn = snprintf(spec + slen, sizeof(spec) - slen - 8, "%d", pr);
                if (pn > 0) slen += (size_t)pn;
                p++;
            } else {
                while (*p && isdigit((unsigned char)*p) && slen + 8 < sizeof(spec)) {
                    spec[slen++] = *p++;
                }
            }
        }
        int len_mod = 0; /* 0=default, 1=l, 2=ll, 3=h, 4=hh, 5=z */
        if (*p == 'l') {
            p++;
            if (*p == 'l') { len_mod = 2; p++; } else { len_mod = 1; }
        } else if (*p == 'h') {
            p++;
            if (*p == 'h') { len_mod = 4; p++; } else { len_mod = 3; }
        } else if (*p == 'z' || *p == 't' || *p == 'j') {
            len_mod = 5;
            p++;
        }

        char conv = *p;
        if (conv == '\0') {
            break;
        }
        p++;

        char tmp[512];
        int n = 0;
        if (conv == 'd' || conv == 'i') {
            uint64_t raw = sysv_get_arg(vm, arg_idx++, rsp_at_entry, pc);
            spec[slen++] = 'l'; spec[slen++] = 'l'; spec[slen++] = 'd'; spec[slen] = '\0';
            long long sv = (len_mod == 1 || len_mod == 2 || len_mod == 5)
                ? (long long)raw
                : (len_mod == 3 ? (long long)(int16_t)raw
                   : (len_mod == 4 ? (long long)(int8_t)raw : (long long)(int32_t)raw));
            n = snprintf(tmp, sizeof(tmp), spec, sv);
            if (n > 0) fmt_append(dst, dst_cap, &total, tmp, (size_t)n < sizeof(tmp) ? (size_t)n : sizeof(tmp) - 1);
        } else if (conv == 'u' || conv == 'o' || conv == 'x' || conv == 'X') {
            uint64_t raw = sysv_get_arg(vm, arg_idx++, rsp_at_entry, pc);
            spec[slen++] = 'l'; spec[slen++] = 'l'; spec[slen++] = conv; spec[slen] = '\0';
            unsigned long long uv = (len_mod == 1 || len_mod == 2 || len_mod == 5)
                ? (unsigned long long)raw
                : (len_mod == 3 ? (unsigned long long)(uint16_t)raw
                   : (len_mod == 4 ? (unsigned long long)(uint8_t)raw : (unsigned long long)(uint32_t)raw));
            n = snprintf(tmp, sizeof(tmp), spec, uv);
            if (n > 0) fmt_append(dst, dst_cap, &total, tmp, (size_t)n < sizeof(tmp) ? (size_t)n : sizeof(tmp) - 1);
        } else if (conv == 'p') {
            uint64_t raw = sysv_get_arg(vm, arg_idx++, rsp_at_entry, pc);
            spec[slen++] = 'p'; spec[slen] = '\0';
            n = snprintf(tmp, sizeof(tmp), spec, (void *)(uintptr_t)raw);
            if (n > 0) fmt_append(dst, dst_cap, &total, tmp, (size_t)n < sizeof(tmp) ? (size_t)n : sizeof(tmp) - 1);
        } else if (conv == 'c') {
            int ch = (int)(unsigned char)sysv_get_arg(vm, arg_idx++, rsp_at_entry, pc);
            spec[slen++] = 'c'; spec[slen] = '\0';
            n = snprintf(tmp, sizeof(tmp), spec, ch);
            if (n > 0) fmt_append(dst, dst_cap, &total, tmp, (size_t)n < sizeof(tmp) ? (size_t)n : sizeof(tmp) - 1);
        } else if (conv == 's') {
            uint64_t sva = sysv_get_arg(vm, arg_idx++, rsp_at_entry, pc);
            char sbuf[4096];
            const char *sptr = "(null)";
            if (sva != 0) {
                chimera_rt_copy_cstr(vm, sva, sbuf, sizeof(sbuf), pc);
                sptr = sbuf;
            }
            spec[slen++] = 's'; spec[slen] = '\0';
            char big[4200];
            n = snprintf(big, sizeof(big), spec, sptr);
            if (n > 0) fmt_append(dst, dst_cap, &total, big, (size_t)n < sizeof(big) ? (size_t)n : sizeof(big) - 1);
        } else if (strchr("fFeEgG", conv) != NULL) {
            double fv = sysv_get_fp_arg(vm, fp_idx++);
            spec[slen++] = conv; spec[slen] = '\0';
            n = snprintf(tmp, sizeof(tmp), spec, fv);
            if (n > 0) fmt_append(dst, dst_cap, &total, tmp, (size_t)n < sizeof(tmp) ? (size_t)n : sizeof(tmp) - 1);
        } else {
            fmt_append(dst, dst_cap, &total, "%", 1);
            fmt_append(dst, dst_cap, &total, &conv, 1);
        }
    }

    if (dst && dst_cap > 0) {
        size_t term = total < dst_cap - 1 ? total : dst_cap - 1;
        dst[term] = '\0';
    }
    return total;
}

static void swap_guest_bytes(uint8_t *a, uint8_t *b, uint64_t size) {
    uint8_t tmp[256];
    uint64_t off = 0;
    while (off < size) {
        uint64_t chunk = size - off;
        if (chunk > sizeof(tmp)) chunk = sizeof(tmp);
        memcpy(tmp, a + off, (size_t)chunk);
        memcpy(a + off, b + off, (size_t)chunk);
        memcpy(b + off, tmp, (size_t)chunk);
        off += chunk;
    }
}

static int qsort_cmp(ChimeraVm *vm, uint64_t compar, uint64_t base, uint64_t i, uint64_t j, uint64_t size) {
    uint64_t args[2] = { base + i * size, base + j * size };
    int64_t r = chimera_guest_call_sysv(vm, compar, 2, args);
    return (int)(int32_t)(uint32_t)r;
}

static void qsort_sift_down(
    ChimeraVm *vm, uint64_t base, uint64_t start, uint64_t end, uint64_t size, uint64_t compar, uint64_t pc
) {
    uint64_t root = start;
    while (root * 2 + 1 <= end) {
        if (vm->exit_requested) return;
        uint64_t child = root * 2 + 1;
        uint64_t swap_idx = root;
        if (qsort_cmp(vm, compar, base, swap_idx, child, size) < 0) {
            swap_idx = child;
        }
        if (vm->exit_requested) return;
        if (child + 1 <= end && qsort_cmp(vm, compar, base, swap_idx, child + 1, size) < 0) {
            swap_idx = child + 1;
        }
        if (vm->exit_requested) return;
        if (swap_idx == root) {
            return;
        }
        uint8_t *pa = chimera_rt_host_ptr(vm, base + root * size, size, 1, pc);
        uint8_t *pb = chimera_rt_host_ptr(vm, base + swap_idx * size, size, 1, pc);
        swap_guest_bytes(pa, pb, size);
        root = swap_idx;
    }
}

static void guest_heapsort(
    ChimeraVm *vm, uint64_t base, uint64_t nmemb, uint64_t size, uint64_t compar, uint64_t pc
) {
    if (nmemb < 2 || size == 0) {
        return;
    }
    if (nmemb > (UINT64_MAX / size)) {
        chimera_rt_fault(125, pc, "qsort size overflow");
        return;
    }
    /* Validate entire array range up front. */
    (void)chimera_rt_host_ptr(vm, base, nmemb * size, 1, pc);
    for (uint64_t start = nmemb / 2; start > 0; start--) {
        if (vm->exit_requested) return;
        qsort_sift_down(vm, base, start - 1, nmemb - 1, size, compar, pc);
    }
    for (uint64_t end = nmemb - 1; end > 0; end--) {
        if (vm->exit_requested) return;
        uint8_t *p0 = chimera_rt_host_ptr(vm, base, size, 1, pc);
        uint8_t *pe = chimera_rt_host_ptr(vm, base + end * size, size, 1, pc);
        swap_guest_bytes(p0, pe, size);
        qsort_sift_down(vm, base, 0, end - 1, size, compar, pc);
    }
}


/* ---- M9 WS2: Process-scoped opaque regex_t registry (zero raw native struct casting) ---- */
#define CHIMERA_REGEX_MAX 512U
#define CHIMERA_REGEX_MAGIC 0x5245ULL
#define CHIMERA_REGEX_MAX_PAT (4U * 1024U * 1024U)
#define CHIMERA_REGEX_MAX_STR (16U * 1024U * 1024U)
#define CHIMERA_REGEX_GUEST_SZ 64U

typedef struct {
    int in_use;
    uint64_t guest_va;
    uint32_t generation;
    regex_t host_re;
    unsigned char host_translate[256];
    int has_translate;
} ChimeraRegexSlot;

static pthread_mutex_t g_chimera_regex_lock = PTHREAD_MUTEX_INITIALIZER;
static ChimeraRegexSlot g_chimera_regex_slots[CHIMERA_REGEX_MAX];
static uint32_t g_chimera_regex_gen = 1U;

static uint64_t regex_make_token(uint32_t gen, uint32_t idx) {
    return (CHIMERA_REGEX_MAGIC << 48) | (((uint64_t)gen & 0xffffffffULL) << 16) | ((uint64_t)idx & 0xffffULL);
}

static int regex_decode_token(uint64_t tok, uint32_t *gen_out, uint32_t *idx_out) {
    if ((tok >> 48) != CHIMERA_REGEX_MAGIC) return 0;
    uint32_t idx = (uint32_t)(tok & 0xffffULL);
    if (idx >= CHIMERA_REGEX_MAX) return 0;
    *idx_out = idx;
    *gen_out = (uint32_t)((tok >> 16) & 0xffffffffULL);
    return 1;
}

static int regex_guest_read(ChimeraVm *vm, uint64_t va, void *dst, size_t len) {
    if (len == 0) return 1;
    uint8_t *p = chimera_rt_try_host_ptr(vm, va, (uint64_t)len, 0);
    if (!p) return 0;
    memcpy(dst, p, len);
    return 1;
}

static int regex_guest_write(ChimeraVm *vm, uint64_t va, const void *src, size_t len) {
    if (len == 0) return 1;
    uint8_t *p = chimera_rt_try_host_ptr(vm, va, (uint64_t)len, 1);
    if (!p) return 0;
    memcpy(p, src, len);
    return 1;
}

static int regex_read_cstr_bounded(ChimeraVm *vm, uint64_t va, char **out_buf, size_t max_len) {
    if (va == 0) return 0;
    size_t cap = 256;
    char *buf = (char *)malloc(cap);
    if (!buf) return 0;
    size_t n = 0;
    while (n < max_len) {
        uint8_t *p = chimera_rt_try_host_ptr(vm, va + (uint64_t)n, 1, 0);
        if (!p) { free(buf); return 0; }
        if (n + 1 >= cap) {
            cap *= 2;
            char *nb = (char *)realloc(buf, cap);
            if (!nb) { free(buf); return 0; }
            buf = nb;
        }
        buf[n] = (char)*p;
        if (*p == '\0') {
            *out_buf = buf;
            return 1;
        }
        n++;
    }
    free(buf);
    return 0;
}

static ChimeraRegexSlot *regex_lookup_locked(ChimeraVm *vm, uint64_t guest_re_va, uint8_t guest_buf[CHIMERA_REGEX_GUEST_SZ]) {
    if (guest_re_va == 0) return NULL;
    if (!regex_guest_read(vm, guest_re_va, guest_buf, CHIMERA_REGEX_GUEST_SZ)) return NULL;
    uint64_t tok = 0;
    memcpy(&tok, guest_buf + 0, 8);
    uint32_t gen = 0, idx = 0;
    if (!regex_decode_token(tok, &gen, &idx)) return NULL;
    ChimeraRegexSlot *sl = &g_chimera_regex_slots[idx];
    if (!sl->in_use || sl->guest_va != guest_re_va || sl->generation != gen) return NULL;
    return sl;
}

static ChimeraRegexSlot *regex_alloc_slot_locked(uint64_t guest_re_va, uint32_t *idx_out) {
    for (uint32_t i = 0; i < CHIMERA_REGEX_MAX; i++) {
        if (g_chimera_regex_slots[i].in_use && g_chimera_regex_slots[i].guest_va == guest_re_va) {
            regfree(&g_chimera_regex_slots[i].host_re);
            memset(&g_chimera_regex_slots[i].host_re, 0, sizeof(regex_t));
            g_chimera_regex_slots[i].has_translate = 0;
            g_chimera_regex_slots[i].generation = ++g_chimera_regex_gen;
            *idx_out = i;
            return &g_chimera_regex_slots[i];
        }
    }
    for (uint32_t i = 0; i < CHIMERA_REGEX_MAX; i++) {
        if (!g_chimera_regex_slots[i].in_use) {
            memset(&g_chimera_regex_slots[i], 0, sizeof(ChimeraRegexSlot));
            g_chimera_regex_slots[i].in_use = 1;
            g_chimera_regex_slots[i].guest_va = guest_re_va;
            g_chimera_regex_slots[i].generation = ++g_chimera_regex_gen;
            *idx_out = i;
            return &g_chimera_regex_slots[i];
        }
    }
    return NULL;
}

#if defined(__GLIBC__)
static int regex_marshal_regs_out(ChimeraVm *vm, uint64_t guest_regs_va, uint8_t regs_alloc_mode, const struct re_registers *hregs) {
    if (guest_regs_va == 0) return 1;
    uint8_t gregs[24];
    if (!regex_guest_read(vm, guest_regs_va, gregs, 24)) return 0;
    uint32_t g_num = 0;
    uint64_t g_start = 0, g_end = 0;
    memcpy(&g_num, gregs + 0, 4);
    memcpy(&g_start, gregs + 8, 8);
    memcpy(&g_end, gregs + 16, 8);

    uint32_t h_num = hregs->num_regs;
    if (h_num > 4096U) return 0;
    uint32_t out_num = h_num;

    if (regs_alloc_mode == REGS_FIXED) {
        if (g_num == 0 || g_start == 0 || g_end == 0) return 0;
        if (out_num > g_num) out_num = g_num;
    } else {
        if (regs_alloc_mode == REGS_UNALLOCATED || g_num < h_num || g_start == 0 || g_end == 0) {
            uint64_t bytes = (uint64_t)(h_num > 0 ? h_num : 1U) * 4ULL;
            uint64_t ns = chimera_rt_alloc_arena(vm, bytes, 8);
            uint64_t ne = chimera_rt_alloc_arena(vm, bytes, 8);
            if (!ns || !ne) return 0;
            g_start = ns;
            g_end = ne;
            g_num = h_num;
            memcpy(gregs + 0, &g_num, 4);
            memcpy(gregs + 8, &g_start, 8);
            memcpy(gregs + 16, &g_end, 8);
            if (!regex_guest_write(vm, guest_regs_va, gregs, 24)) return 0;
        }
    }
    for (uint32_t i = 0; i < out_num; i++) {
        int32_t sv = (int32_t)hregs->start[i];
        int32_t ev = (int32_t)hregs->end[i];
        if (!regex_guest_write(vm, g_start + (uint64_t)i * 4ULL, &sv, 4)) return 0;
        if (!regex_guest_write(vm, g_end + (uint64_t)i * 4ULL, &ev, 4)) return 0;
    }
    if (regs_alloc_mode == REGS_FIXED) {
        for (uint32_t i = out_num; i < g_num; i++) {
            int32_t neg1 = -1;
            if (!regex_guest_write(vm, g_start + (uint64_t)i * 4ULL, &neg1, 4)) return 0;
            if (!regex_guest_write(vm, g_end + (uint64_t)i * 4ULL, &neg1, 4)) return 0;
        }
    }
    return 1;
}
#endif


static int aegis_dyn_path_allowed_rw(const char *path) {
    const char *root = getenv("CHIMERA_SANDBOX_RW_ROOT");
    if (!root || !root[0] || !path || !path[0]) return 0;
    if (strstr(path, "..") != NULL) return 0;
    char rbuf[PATH_MAX];
    if (!realpath(root, rbuf)) return 0;
    size_t rlen = strlen(rbuf);
    /* Resolve parent directory of target path */
    char pcopy[PATH_MAX];
    if (strlen(path) >= sizeof(pcopy)) return 0;
    strcpy(pcopy, path);
    char *slash = strrchr(pcopy, '/');
    char dirbuf[PATH_MAX];
    if (slash) {
        if (slash == pcopy) {
            strcpy(dirbuf, "/");
        } else {
            *slash = '\0';
            if (!realpath(pcopy, dirbuf)) return 0;
        }
    } else {
        if (!realpath(".", dirbuf)) return 0;
    }
    if (strncmp(dirbuf, rbuf, rlen) != 0) return 0;
    if (dirbuf[rlen] != '\0' && dirbuf[rlen] != '/') return 0;
    return 1;
}

static void chimera_stub_trace_log(const char *lib, const char *sym) {
    static int init = 0;
    static FILE *fp = NULL;
    static pthread_mutex_t lk = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&lk);
    if (!init) {
        init = 1;
        const char *p = getenv("CHIMERA_STUB_TRACE");
        if (p && p[0]) fp = fopen(p, "a");
    }
    if (fp) {
        fprintf(fp, "%s!%s\n", lib ? lib : "", sym ? sym : "");
        fflush(fp);
    }
    pthread_mutex_unlock(&lk);
}

static int dispatch_libc_or_libm(
    ChimeraVm *vm,
    const char *sym,
    uint64_t rsp_at_entry,
    uint64_t pc
) {
    uint64_t a0 = sysv_get_arg(vm, 0, rsp_at_entry, pc);
    uint64_t a1 = sysv_get_arg(vm, 1, rsp_at_entry, pc);
    uint64_t a2 = sysv_get_arg(vm, 2, rsp_at_entry, pc);
    uint64_t a3 = sysv_get_arg(vm, 3, rsp_at_entry, pc);
    uint64_t a4 = sysv_get_arg(vm, 4, rsp_at_entry, pc);
    uint64_t a5 = sysv_get_arg(vm, 5, rsp_at_entry, pc);

    /* Lifecycle / startup */
    if (strcmp(sym, "__libc_start_main") == 0) {
        uint64_t main_pc = a0;
        int32_t argc = (int32_t)a1;
        uint64_t argv_va = a2;
        uint64_t envp_va = 0;
        if (argv_va != 0 && argc >= 0 && argc < 4096) {
            envp_va = argv_va + (uint64_t)(argc + 1) * 8ULL;
        }
        uint64_t main_args[3] = { (uint64_t)(int64_t)argc, argv_va, envp_va };
        int64_t ret = chimera_guest_call_sysv(vm, main_pc, 3, main_args);
        if (!vm->exit_requested) {
            vm->exit_requested = 1;
            vm->exit_code = (int64_t)(int32_t)(uint32_t)ret;
        }
        sysv_set_ret_u64(vm, (uint64_t)vm->exit_code);
        return 1;
    }
    if (strcmp(sym, "exit") == 0 || strcmp(sym, "_exit") == 0) {
        vm->exit_requested = 1;
        vm->exit_code = (int64_t)(int32_t)(uint32_t)a0;
        sysv_set_ret_u64(vm, (uint64_t)vm->exit_code);
        return 1;
    }
    if (strcmp(sym, "__gmon_start__") == 0) {
        sysv_set_ret_u64(vm, 0);
        return 1;
    }

    /* Bounded guest-registered heap */
    if (strcmp(sym, "malloc") == 0) {
        sysv_set_ret_u64(vm, heap_malloc(vm, a0));
        return 1;
    }
    if (strcmp(sym, "calloc") == 0) {
        if (a0 != 0 && a1 > UINT64_MAX / a0) {
            g_errno_slot = ENOMEM;
            sysv_set_ret_u64(vm, 0);
            return 1;
        }
        uint64_t total = a0 * a1;
        uint64_t ptr = heap_malloc(vm, total);
        if (ptr && total > 0) {
            uint8_t *hp = chimera_rt_host_ptr(vm, ptr, total, 1, pc);
            memset(hp, 0, (size_t)total);
        }
        sysv_set_ret_u64(vm, ptr);
        return 1;
    }
    if (strcmp(sym, "realloc") == 0) {
        sysv_set_ret_u64(vm, heap_realloc(vm, a0, a1, pc));
        return 1;
    }
    if (strcmp(sym, "free") == 0) {
        heap_free(vm, a0, pc);
        sysv_set_ret_u64(vm, 0);
        return 1;
    }

    /* String and memory routines */
    if (strcmp(sym, "strlen") == 0) {
        sysv_set_ret_u64(vm, (uint64_t)guest_strlen(vm, a0, CHIMERA_MAX_CSTR_LEN, pc));
        return 1;
    }
    if (strcmp(sym, "strcpy") == 0) {
        size_t slen = guest_strlen(vm, a1, CHIMERA_MAX_CSTR_LEN - 1U, pc);
        uint8_t *src = chimera_rt_host_ptr(vm, a1, slen + 1U, 0, pc);
        uint8_t *dst = chimera_rt_host_ptr(vm, a0, slen + 1U, 1, pc);
        memcpy(dst, src, slen + 1U);
        sysv_set_ret_u64(vm, a0);
        return 1;
    }
    if (strcmp(sym, "__strcpy_chk") == 0) {
        size_t slen = guest_strlen(vm, a1, CHIMERA_MAX_CSTR_LEN - 1U, pc);
        if (a2 != UINT64_MAX && slen + 1U > a2) {
            chimera_rt_fault(125, pc, "__strcpy_chk buffer overflow");
            return 1;
        }
        uint8_t *src = chimera_rt_host_ptr(vm, a1, slen + 1U, 0, pc);
        uint8_t *dst = chimera_rt_host_ptr(vm, a0, slen + 1U, 1, pc);
        memcpy(dst, src, slen + 1U);
        sysv_set_ret_u64(vm, a0);
        return 1;
    }
    if (strcmp(sym, "__strcat_chk") == 0) {
        size_t dlen = guest_strlen(vm, a0, CHIMERA_MAX_CSTR_LEN - 1U, pc);
        size_t slen = guest_strlen(vm, a1, CHIMERA_MAX_CSTR_LEN - 1U, pc);
        if (a2 != UINT64_MAX && dlen + slen + 1U > a2) {
            chimera_rt_fault(125, pc, "__strcat_chk buffer overflow");
            return 1;
        }
        uint8_t *src = chimera_rt_host_ptr(vm, a1, slen + 1U, 0, pc);
        uint8_t *dst = chimera_rt_host_ptr(vm, a0 + (uint64_t)dlen, slen + 1U, 1, pc);
        memcpy(dst, src, slen + 1U);
        sysv_set_ret_u64(vm, a0);
        return 1;
    }
    if (strcmp(sym, "strncpy") == 0) {
        uint64_t n = a2;
        if (n > 0) {
            uint8_t *dst = chimera_rt_host_ptr(vm, a0, n, 1, pc);
            uint64_t i = 0;
            int hit_nul = 0;
            while (i < n) {
                uint8_t ch = 0;
                if (!hit_nul) {
                    ch = *chimera_rt_host_ptr(vm, a1 + i, 1, 0, pc);
                    if (ch == 0) hit_nul = 1;
                }
                dst[i++] = ch;
            }
        }
        sysv_set_ret_u64(vm, a0);
        return 1;
    }
    if (strcmp(sym, "strcmp") == 0) {
        size_t i = 0;
        while (i < CHIMERA_MAX_CSTR_LEN) {
            uint8_t c1 = *chimera_rt_host_ptr(vm, a0 + i, 1, 0, pc);
            uint8_t c2 = *chimera_rt_host_ptr(vm, a1 + i, 1, 0, pc);
            if (c1 != c2 || c1 == 0) {
                sysv_set_ret_u64(vm, (uint64_t)(int64_t)((int)c1 - (int)c2));
                return 1;
            }
            i++;
        }
        sysv_set_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "strncmp") == 0) {
        uint64_t i = 0;
        while (i < a2) {
            uint8_t c1 = *chimera_rt_host_ptr(vm, a0 + i, 1, 0, pc);
            uint8_t c2 = *chimera_rt_host_ptr(vm, a1 + i, 1, 0, pc);
            if (c1 != c2 || c1 == 0) {
                sysv_set_ret_u64(vm, (uint64_t)(int64_t)((int)c1 - (int)c2));
                return 1;
            }
            i++;
        }
        sysv_set_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "memcpy") == 0) {
        if (a2 > 0) {
            uint8_t *dst = chimera_rt_host_ptr(vm, a0, a2, 1, pc);
            uint8_t *src = chimera_rt_host_ptr(vm, a1, a2, 0, pc);
            memcpy(dst, src, (size_t)a2);
        }
        sysv_set_ret_u64(vm, a0);
        return 1;
    }
    if (strcmp(sym, "memmove") == 0) {
        if (a2 > 0) {
            uint8_t *dst = chimera_rt_host_ptr(vm, a0, a2, 1, pc);
            uint8_t *src = chimera_rt_host_ptr(vm, a1, a2, 0, pc);
            memmove(dst, src, (size_t)a2);
        }
        sysv_set_ret_u64(vm, a0);
        return 1;
    }
    if (strcmp(sym, "memset") == 0) {
        if (a2 > 0) {
            uint8_t *dst = chimera_rt_host_ptr(vm, a0, a2, 1, pc);
            memset(dst, (int)(unsigned char)a1, (size_t)a2);
        }
        sysv_set_ret_u64(vm, a0);
        return 1;
    }
    if (strcmp(sym, "memcmp") == 0 || strcmp(sym, "bcmp") == 0) {
        int res = 0;
        if (a2 > 0) {
            const uint8_t *lhs = chimera_rt_host_ptr(vm, a0, a2, 0, pc);
            const uint8_t *rhs = chimera_rt_host_ptr(vm, a1, a2, 0, pc);
            res = memcmp(lhs, rhs, (size_t)a2);
        }
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)res);
        return 1;
    }
    if (strcmp(sym, "memchr") == 0) {
        uint64_t found = 0;
        if (a2 > 0) {
            const uint8_t *buf = chimera_rt_host_ptr(vm, a0, a2, 0, pc);
            const void *hit = memchr(buf, (int)(unsigned char)a1, (size_t)a2);
            if (hit != NULL) {
                found = a0 + (uint64_t)((const uint8_t *)hit - buf);
            }
        }
        sysv_set_ret_u64(vm, found);
        return 1;
    }

    /* Formatted output & stdio */
    if (strcmp(sym, "__snprintf_chk") == 0) {
        uint64_t maxlen = a1;
        uint64_t dstlen = a3;
        if (dstlen != UINT64_MAX && maxlen > dstlen) {
            chimera_rt_fault(125, pc, "__snprintf_chk buffer overflow");
            return 1;
        }
        char out[CHIMERA_MAX_FMT_LEN];
        size_t cap = maxlen < sizeof(out) ? (size_t)maxlen : sizeof(out);
        size_t total = chimera_format_guest(vm, a4, out, cap, 5, 0, rsp_at_entry, pc);
        if (maxlen > 0) {
            size_t copy_n = total < cap ? total + 1U : cap;
            if (copy_n > maxlen) copy_n = (size_t)maxlen;
            uint8_t *dst = chimera_rt_host_ptr(vm, a0, copy_n, 1, pc);
            memcpy(dst, out, copy_n);
            dst[copy_n - 1] = 0;
        }
        sysv_set_ret_u64(vm, (uint64_t)total);
        return 1;
    }
    if (strcmp(sym, "__vfprintf_chk") == 0 || strcmp(sym, "vfprintf") == 0) {
        int is_chk = (strcmp(sym, "__vfprintf_chk") == 0);
        FILE *fp = resolve_file_handle(a0, NULL);
        if (!fp) { g_errno_slot = EBADF; sysv_set_ret_u64(vm, (uint64_t)-1); return 1; }
        uint64_t fmt_va = is_chk ? a2 : a1;
        uint64_t ap_va  = is_chk ? a3 : a2;
        char fmt[2048];
        chimera_rt_copy_cstr(vm, fmt_va, fmt, sizeof(fmt), pc);
        uint32_t gp_off = 48, fp_off = 176;
        uint64_t ovf_area = 0, reg_area = 0;
        uint8_t va_raw[24];
        if (ap_va != 0 && regex_guest_read(vm, ap_va, va_raw, 24)) {
            memcpy(&gp_off, va_raw + 0, 4);
            memcpy(&fp_off, va_raw + 4, 4);
            memcpy(&ovf_area, va_raw + 8, 8);
            memcpy(&reg_area, va_raw + 16, 8);
        }
        char out[CHIMERA_MAX_FMT_LEN];
        size_t opos = 0;
        for (const char *p = fmt; *p && opos + 1 < sizeof(out); ) {
            if (*p != '%') { out[opos++] = *p++; continue; }
            p++;
            if (*p == '%') { out[opos++] = '%'; p++; continue; }
            while (*p == '-' || *p == '+' || *p == ' ' || *p == '#' || *p == '0') p++;
            while (*p >= '0' && *p <= '9') p++;
            if (*p == '.') { p++; while (*p >= '0' && *p <= '9') p++; }
            int is_long = 0;
            while (*p == 'l' || *p == 'z' || *p == 'h') { if (*p == 'l' || *p == 'z') is_long = 1; p++; }
            char spec = *p ? *p++ : '\0';
            uint64_t val = 0;
            if (gp_off <= 40 && reg_area != 0) {
                (void)regex_guest_read(vm, reg_area + gp_off, &val, 8);
                gp_off += 8;
            } else if (ovf_area != 0) {
                (void)regex_guest_read(vm, ovf_area, &val, 8);
                ovf_area += 8;
            }
            char tmp[512];
            int n = 0;
            if (spec == 's') {
                if (val == 0) { n = snprintf(tmp, sizeof(tmp), "(null)"); }
                else {
                    char *sarg = NULL;
                    if (regex_read_cstr_bounded(vm, val, &sarg, 4096)) {
                        n = snprintf(tmp, sizeof(tmp), "%s", sarg);
                        free(sarg);
                    } else { n = snprintf(tmp, sizeof(tmp), "(badptr)"); }
                }
            } else if (spec == 'd' || spec == 'i') {
                n = is_long ? snprintf(tmp, sizeof(tmp), "%lld", (long long)(int64_t)val)
                            : snprintf(tmp, sizeof(tmp), "%d", (int)(int32_t)val);
            } else if (spec == 'u') {
                n = is_long ? snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)val)
                            : snprintf(tmp, sizeof(tmp), "%u", (unsigned)(uint32_t)val);
            } else if (spec == 'x' || spec == 'X' || spec == 'p') {
                n = snprintf(tmp, sizeof(tmp), spec == 'X' ? "%llX" : "%llx", (unsigned long long)val);
            } else if (spec == 'c') {
                tmp[0] = (char)val; tmp[1] = '\0'; n = 1;
            }
            if (n > 0) {
                size_t cn = (size_t)n;
                if (opos + cn >= sizeof(out)) cn = sizeof(out) - 1 - opos;
                memcpy(out + opos, tmp, cn);
                opos += cn;
            }
        }
        out[opos] = '\0';
        if (opos > 0) (void)fwrite(out, 1, opos, fp);
        sysv_set_ret_u64(vm, (uint64_t)opos);
        return 1;
    }
    if (strcmp(sym, "__fprintf_chk") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        if (!fp) { g_errno_slot = EBADF; sysv_set_ret_u64(vm, (uint64_t)-1); return 1; }
        char out[CHIMERA_MAX_FMT_LEN];
        size_t total = chimera_format_guest(vm, a2, out, sizeof(out), 3, 0, rsp_at_entry, pc);
        size_t wr_len = total < sizeof(out) - 1U ? total : sizeof(out) - 1U;
        size_t wr = fwrite(out, 1, wr_len, fp);
        if (wr < wr_len) g_errno_slot = errno;
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)wr);
        return 1;
    }
    if (strcmp(sym, "fprintf") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        if (!fp) { g_errno_slot = EBADF; sysv_set_ret_u64(vm, (uint64_t)-1); return 1; }
        char out[CHIMERA_MAX_FMT_LEN];
        size_t total = chimera_format_guest(vm, a1, out, sizeof(out), 2, 0, rsp_at_entry, pc);
        size_t wr_len = total < sizeof(out) - 1U ? total : sizeof(out) - 1U;
        size_t wr = fwrite(out, 1, wr_len, fp);
        if (wr < wr_len) g_errno_slot = errno;
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)wr);
        return 1;
    }
    if (strcmp(sym, "printf") == 0) {
        char out[CHIMERA_MAX_FMT_LEN];
        size_t total = chimera_format_guest(vm, a0, out, sizeof(out), 1, 0, rsp_at_entry, pc);
        size_t wr_len = total < sizeof(out) - 1U ? total : sizeof(out) - 1U;
        ensure_stdio_table();
        size_t wr = fwrite(out, 1, wr_len, g_files[1]);
        if (wr < wr_len) g_errno_slot = errno;
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)wr);
        return 1;
    }
    if (strcmp(sym, "puts") == 0) {
        size_t len = guest_strlen(vm, a0, CHIMERA_MAX_CSTR_LEN, pc);
        ensure_stdio_table();
        if (len > 0) {
            uint8_t *src = chimera_rt_host_ptr(vm, a0, len, 0, pc);
            (void)fwrite(src, 1, len, g_files[1]);
        }
        int r = fputc('\n', g_files[1]);
        sysv_set_ret_u64(vm, r == EOF ? (uint64_t)-1 : (uint64_t)(len + 1U));
        return 1;
    }
    if (strcmp(sym, "putchar") == 0) {
        ensure_stdio_table();
        int r = fputc((int)(unsigned char)a0, g_files[1]);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "putc") == 0 || strcmp(sym, "fputc") == 0 || strcmp(sym, "_IO_putc") == 0) {
        FILE *fp = resolve_file_handle(a1, NULL);
        if (!fp) { g_errno_slot = EBADF; sysv_set_ret_u64(vm, (uint64_t)(int64_t)EOF); return 1; }
        int r = fputc((int)(unsigned char)a0, fp);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "fputs") == 0) {
        FILE *fp = resolve_file_handle(a1, NULL);
        if (!fp) { g_errno_slot = EBADF; sysv_set_ret_u64(vm, (uint64_t)(int64_t)EOF); return 1; }
        size_t len = guest_strlen(vm, a0, CHIMERA_MAX_CSTR_LEN, pc);
        if (len > 0) {
            uint8_t *src = chimera_rt_host_ptr(vm, a0, len, 0, pc);
            if (fwrite(src, 1, len, fp) != len) {
                sysv_set_ret_u64(vm, (uint64_t)(int64_t)EOF);
                return 1;
            }
        }
        sysv_set_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "getchar") == 0) {
        ensure_stdio_table();
        int r = fgetc(g_files[0]);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "getc") == 0 || strcmp(sym, "fgetc") == 0 || strcmp(sym, "_IO_getc") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        if (!fp) { g_errno_slot = EBADF; sysv_set_ret_u64(vm, (uint64_t)(int64_t)EOF); return 1; }
        int r = fgetc(fp);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "ungetc") == 0) {
        FILE *fp = resolve_file_handle(a1, NULL);
        if (!fp) { g_errno_slot = EBADF; sysv_set_ret_u64(vm, (uint64_t)(int64_t)EOF); return 1; }
        int r = ungetc((int)a0, fp);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "fwrite") == 0) {
        FILE *fp = resolve_file_handle(a3, NULL);
        if (!fp) { g_errno_slot = EBADF; sysv_set_ret_u64(vm, 0); return 1; }
        if (a1 == 0 || a2 == 0) { sysv_set_ret_u64(vm, 0); return 1; }
        if (a2 > UINT64_MAX / a1) { sysv_set_ret_u64(vm, 0); return 1; }
        uint64_t total = a1 * a2;
        uint8_t *src = chimera_rt_host_ptr(vm, a0, total, 0, pc);
        size_t wr = fwrite(src, (size_t)a1, (size_t)a2, fp);
        if (wr < (size_t)a2) g_errno_slot = errno;
        sysv_set_ret_u64(vm, (uint64_t)wr);
        return 1;
    }
    if (strcmp(sym, "fread") == 0) {
        FILE *fp = resolve_file_handle(a3, NULL);
        if (!fp) { g_errno_slot = EBADF; sysv_set_ret_u64(vm, 0); return 1; }
        if (a1 == 0 || a2 == 0) { sysv_set_ret_u64(vm, 0); return 1; }
        if (a2 > UINT64_MAX / a1) { sysv_set_ret_u64(vm, 0); return 1; }
        uint64_t total = a1 * a2;
        uint8_t *dst = chimera_rt_host_ptr(vm, a0, total, 1, pc);
        size_t rd = fread(dst, (size_t)a1, (size_t)a2, fp);
        if (rd < (size_t)a2 && ferror(fp)) g_errno_slot = errno;
        sysv_set_ret_u64(vm, (uint64_t)rd);
        return 1;
    }
    if (strcmp(sym, "fopen") == 0) {
        char path[4096];
        char mode[32];
        chimera_rt_copy_cstr(vm, a0, path, sizeof(path), pc);
        chimera_rt_copy_cstr(vm, a1, mode, sizeof(mode), pc);
        if (strchr(mode, 'w') || strchr(mode, 'a') || strchr(mode, '+')) {
            if (!aegis_dyn_path_allowed_rw(path)) {
                g_errno_slot = EROFS;
                sysv_set_ret_u64(vm, 0);
                return 1;
            }
        }
        FILE *fp = fopen(path, mode);
        if (!fp) {
            g_errno_slot = errno;
            sysv_set_ret_u64(vm, 0);
            return 1;
        }
        sysv_set_ret_u64(vm, alloc_file_slot(fp));
        return 1;
    }
    if (strcmp(sym, "freopen") == 0) {
        uint32_t idx = 0;
        FILE *fp = resolve_file_handle(a2, &idx);
        if (!fp) { g_errno_slot = EBADF; sysv_set_ret_u64(vm, 0); return 1; }
        char path[4096];
        char mode[32];
        chimera_rt_copy_cstr(vm, a0, path, sizeof(path), pc);
        chimera_rt_copy_cstr(vm, a1, mode, sizeof(mode), pc);
        FILE *nfp = freopen(path, mode, fp);
        if (!nfp) {
            g_errno_slot = errno;
            sysv_set_ret_u64(vm, 0);
            return 1;
        }
        g_files[idx] = nfp;
        sysv_set_ret_u64(vm, a2);
        return 1;
    }
    if (strcmp(sym, "fseek") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        if (!fp) { sysv_set_ret_u64(vm, (uint64_t)-1LL); return 1; }
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)fseek(fp, (long)a1, (int)a2));
        return 1;
    }
    if (strcmp(sym, "ftell") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        if (!fp) { sysv_set_ret_u64(vm, (uint64_t)-1LL); return 1; }
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)ftell(fp));
        return 1;
    }
    if (strcmp(sym, "fclose") == 0) {
        uint32_t idx = 0;
        FILE *fp = resolve_file_handle(a0, &idx);
        if (!fp) { g_errno_slot = EBADF; sysv_set_ret_u64(vm, (uint64_t)-1); return 1; }
        int r = fclose(fp);
        if (r != 0) g_errno_slot = errno;
        if (idx >= 3) {
            g_files[idx] = NULL;
        } else {
            g_files[idx] = (idx == 0) ? stdin : ((idx == 1) ? stdout : stderr);
        }
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }

    /* Random / time */
    if (strcmp(sym, "srand") == 0) {
        g_rand_state = (uint32_t)a0;
        sysv_set_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "rand") == 0) {
        g_rand_state = g_rand_state * 1103515245U + 12345U;
        uint32_t r = (g_rand_state >> 16) & 0x7fffU;
        sysv_set_ret_u64(vm, (uint64_t)r);
        return 1;
    }
    if (strcmp(sym, "time") == 0) {
        time_t now = time(NULL);
        if (a0 != 0) {
            chimera_rt_store(vm, a0, 8, (uint64_t)(int64_t)now, pc);
        }
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)now);
        return 1;
    }
    if (strcmp(sym, "localtime") == 0) {
        time_t t = (time_t)(int64_t)chimera_rt_load(vm, a0, 8, pc);
        struct tm *ht = localtime(&t);
        if (!ht) {
            sysv_set_ret_u64(vm, 0);
            return 1;
        }
        g_tm_slot.tm_sec   = ht->tm_sec;
        g_tm_slot.tm_min   = ht->tm_min;
        g_tm_slot.tm_hour  = ht->tm_hour;
        g_tm_slot.tm_mday  = ht->tm_mday;
        g_tm_slot.tm_mon   = ht->tm_mon;
        g_tm_slot.tm_year  = ht->tm_year;
        g_tm_slot.tm_wday  = ht->tm_wday;
        g_tm_slot.tm_yday  = ht->tm_yday;
        g_tm_slot.tm_isdst = ht->tm_isdst;
        g_tm_slot._pad     = 0;
        g_tm_slot.tm_gmtoff = 0;
        g_tm_slot.tm_zone   = (uint64_t)(uintptr_t)g_tz_name;
        sysv_set_ret_u64(vm, (uint64_t)(uintptr_t)&g_tm_slot);
        return 1;
    }
    if (strcmp(sym, "asctime") == 0) {
        uint8_t *tp = chimera_rt_host_ptr(vm, a0, sizeof(ChimeraX86Tm), 0, pc);
        ChimeraX86Tm xtm;
        memcpy(&xtm, tp, sizeof(xtm));
        struct tm htm;
        memset(&htm, 0, sizeof(htm));
        htm.tm_sec   = xtm.tm_sec;
        htm.tm_min   = xtm.tm_min;
        htm.tm_hour  = xtm.tm_hour;
        htm.tm_mday  = xtm.tm_mday;
        htm.tm_mon   = xtm.tm_mon;
        htm.tm_year  = xtm.tm_year;
        htm.tm_wday  = xtm.tm_wday;
        htm.tm_yday  = xtm.tm_yday;
        htm.tm_isdst = xtm.tm_isdst;
        const char *s = asctime(&htm);
        if (!s) {
            sysv_set_ret_u64(vm, 0);
            return 1;
        }
        size_t len = strlen(s);
        if (len >= sizeof(g_asctime_buf)) len = sizeof(g_asctime_buf) - 1U;
        memcpy(g_asctime_buf, s, len);
        g_asctime_buf[len] = '\0';
        sysv_set_ret_u64(vm, (uint64_t)(uintptr_t)g_asctime_buf);
        return 1;
    }

    /* Sorting with re-entrant guest comparator callback */
    if (strcmp(sym, "qsort") == 0) {
        guest_heapsort(vm, a0, a1, a2, a3, pc);
        sysv_set_ret_u64(vm, 0);
        return 1;
    }

    /* libm double-precision math */
    if (strcmp(sym, "sin") == 0)   { sysv_set_ret_f64(vm, sin(sysv_get_fp_arg(vm, 0))); return 1; }
    if (strcmp(sym, "cos") == 0)   { sysv_set_ret_f64(vm, cos(sysv_get_fp_arg(vm, 0))); return 1; }
    if (strcmp(sym, "tan") == 0)   { sysv_set_ret_f64(vm, tan(sysv_get_fp_arg(vm, 0))); return 1; }
    if (strcmp(sym, "sqrt") == 0)  { sysv_set_ret_f64(vm, sqrt(sysv_get_fp_arg(vm, 0))); return 1; }
    if (strcmp(sym, "pow") == 0)   { sysv_set_ret_f64(vm, pow(sysv_get_fp_arg(vm, 0), sysv_get_fp_arg(vm, 1))); return 1; }
    if (strcmp(sym, "floor") == 0) { sysv_set_ret_f64(vm, floor(sysv_get_fp_arg(vm, 0))); return 1; }
    if (strcmp(sym, "ceil") == 0)  { sysv_set_ret_f64(vm, ceil(sysv_get_fp_arg(vm, 0))); return 1; }

    /* Real host POSIX multithreading, lifecycle, TLS keys & synchronization (Canopus V4 P0) */
    if (strcmp(sym, "pthread_create") == 0) {
        if (a0 == 0 || a2 == 0) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        pthread_mutex_lock(&g_v3_rt_lock);
        uint32_t slot = CHIMERA_MAX_THREADS;
        for (uint32_t i = 0; i < CHIMERA_MAX_THREADS; i++) {
            if (!g_guest_threads[i].active) { slot = i; g_guest_threads[i].active = 1; break; }
        }
        if (slot >= CHIMERA_MAX_THREADS) {
            pthread_mutex_unlock(&g_v3_rt_lock);
            sysv_set_ret_u64(vm, (uint64_t)EAGAIN);
            return 1;
        }
        uint64_t stack_base = chimera_alloc_thread_stack_locked(vm);
        if (stack_base == 0) {
            g_guest_threads[slot].active = 0;
            pthread_mutex_unlock(&g_v3_rt_lock);
            sysv_set_ret_u64(vm, (uint64_t)ENOMEM);
            return 1;
        }
        uint64_t stack_top = (stack_base + CHIMERA_THREAD_STACK_SZ - 16ULL) & ~15ULL;

        ChimeraGuestThread *gt = &g_guest_threads[slot];
        gt->generation += 1U;
        if (gt->generation == 0) gt->generation = 1U;
        gt->guest_tid = ((uint64_t)gt->generation << 16) | (CHIMERA_MAIN_GUEST_TID + 1ULL + (uint64_t)slot);
        gt->stack_base = stack_base;
        gt->detached = 0;
        gt->finished = 0;
        gt->joining = 0;

        memset(&gt->vm, 0, sizeof(ChimeraVm));
        gt->vm.mxcsr = 0x1F80U;
        {
            uint64_t ctcb = chimera_rt_alloc_arena(vm, 256, 16);
            if (ctcb != 0) {
                chimera_rt_store(vm, ctcb + 0x00ULL, 8, ctcb, pc);
                chimera_rt_store(vm, ctcb + 0x28ULL, 8, 0x5A3C9E1F7B2D4800ULL, pc);
                gt->vm.fs_base = ctcb;
            }
        }
        gt->vm.stubs = vm->stubs;
        gt->vm.stub_count = vm->stub_count;
        gt->vm.bridge_ctx = vm->bridge_ctx;
        gt->vm.host_stdin_va = vm->host_stdin_va;
        gt->vm.host_stdout_va = vm->host_stdout_va;
        gt->vm.host_stderr_va = vm->host_stderr_va;
        for (int r = 0; r < 16; r++) { gt->vm.regs[r][0] = 0; gt->vm.regs[r][1] = ~0ULL; }
        gt->vm.regs[CHIMERA_REG_RDI][0] = a3;
        gt->vm.regs[CHIMERA_REG_RSP][0] = stack_top - 8ULL;
        chimera_rt_store(&gt->vm, stack_top - 8ULL, 8, CHIMERA_CALLBACK_RET_PC, pc);
        gt->vm.shadow_pc[0] = CHIMERA_CALLBACK_RET_PC;
        gt->vm.shadow_sp[0] = stack_top - 8ULL;
        gt->vm.shadow_len = 1;
        gt->start_pc = a2;
        gt->arg = a3;
        uint64_t guest_tid = gt->guest_tid;
        /* Store TID before thread launch so child pthread_self() == *tid immediately. */
        chimera_rt_store(vm, a0, 8, guest_tid, pc);
        pthread_mutex_unlock(&g_v3_rt_lock);

        int rc = pthread_create(&gt->host_tid, NULL, chimera_guest_thread_entry, gt);
        if (rc != 0) {
            pthread_mutex_lock(&g_v3_rt_lock);
            chimera_free_thread_stack_locked(gt->stack_base);
            gt->stack_base = 0;
            gt->active = 0;
            pthread_mutex_unlock(&g_v3_rt_lock);
            sysv_set_ret_u64(vm, (uint64_t)rc);
            return 1;
        }
        sysv_set_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "pthread_join") == 0) {
        uint64_t low = a0 & 0xFFFFULL;
        uint32_t gen = (uint32_t)(a0 >> 16);
        if (low < CHIMERA_MAIN_GUEST_TID + 1ULL || low >= CHIMERA_MAIN_GUEST_TID + 1ULL + CHIMERA_MAX_THREADS) {
            sysv_set_ret_u64(vm, (uint64_t)ESRCH);
            return 1;
        }
        uint32_t slot = (uint32_t)(low - (CHIMERA_MAIN_GUEST_TID + 1ULL));
        pthread_mutex_lock(&g_v3_rt_lock);
        ChimeraGuestThread *gt = &g_guest_threads[slot];
        if (!gt->active || gt->generation != gen) {
            pthread_mutex_unlock(&g_v3_rt_lock);
            sysv_set_ret_u64(vm, (uint64_t)ESRCH);
            return 1;
        }
        if (gt->detached || gt->joining) {
            pthread_mutex_unlock(&g_v3_rt_lock);
            sysv_set_ret_u64(vm, (uint64_t)EINVAL);
            return 1;
        }
        gt->joining = 1;
        pthread_t host_tid = gt->host_tid;
        pthread_mutex_unlock(&g_v3_rt_lock);

        void *res = NULL;
        int rc = pthread_join(host_tid, &res);
        if (rc == 0) {
            if (a1 != 0) {
                chimera_rt_store(vm, a1, 8, (uint64_t)(uintptr_t)res, pc);
            }
            pthread_mutex_lock(&g_v3_rt_lock);
            chimera_free_thread_stack_locked(gt->stack_base);
            gt->stack_base = 0;
            gt->active = 0;
            gt->detached = 0;
            gt->finished = 0;
            gt->joining = 0;
            pthread_mutex_unlock(&g_v3_rt_lock);
        }
        sysv_set_ret_u64(vm, (uint64_t)rc);
        return 1;
    }
    if (strcmp(sym, "pthread_detach") == 0) {
        uint64_t low = a0 & 0xFFFFULL;
        uint32_t gen = (uint32_t)(a0 >> 16);
        if (low < CHIMERA_MAIN_GUEST_TID + 1ULL || low >= CHIMERA_MAIN_GUEST_TID + 1ULL + CHIMERA_MAX_THREADS) {
            sysv_set_ret_u64(vm, (uint64_t)ESRCH);
            return 1;
        }
        uint32_t slot = (uint32_t)(low - (CHIMERA_MAIN_GUEST_TID + 1ULL));
        pthread_mutex_lock(&g_v3_rt_lock);
        ChimeraGuestThread *gt = &g_guest_threads[slot];
        if (!gt->active || gt->generation != gen) {
            pthread_mutex_unlock(&g_v3_rt_lock);
            sysv_set_ret_u64(vm, (uint64_t)ESRCH);
            return 1;
        }
        if (gt->detached || gt->joining) {
            pthread_mutex_unlock(&g_v3_rt_lock);
            sysv_set_ret_u64(vm, (uint64_t)EINVAL);
            return 1;
        }
        gt->detached = 1;
        pthread_t host_tid = gt->host_tid;
        int already_done = gt->finished;
        if (already_done) {
            chimera_free_thread_stack_locked(gt->stack_base);
            gt->stack_base = 0;
            gt->active = 0;
            gt->detached = 0;
            gt->finished = 0;
        }
        pthread_mutex_unlock(&g_v3_rt_lock);
        int rc = pthread_detach(host_tid);
        sysv_set_ret_u64(vm, (uint64_t)rc);
        return 1;
    }
    if (strcmp(sym, "pthread_self") == 0) {
        sysv_set_ret_u64(vm, g_chimera_guest_tid);
        return 1;
    }
    if (strcmp(sym, "__getauxval") == 0 || strcmp(sym, "getauxval") == 0) {
        sysv_set_ret_u64(vm, (a0 == 6ULL) ? 4096ULL : 0ULL);
        return 1;
    }
    if (strcmp(sym, "pthread_equal") == 0) {
        sysv_set_ret_u64(vm, a0 == a1 ? 1ULL : 0ULL);
        return 1;
    }
    if (strcmp(sym, "pthread_rwlock_init") == 0) {
        if (a0 == 0) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        pthread_rwlock_t *r = chimera_get_or_init_rwlock(a0);
        sysv_set_ret_u64(vm, r ? 0ULL : (uint64_t)ENOMEM);
        return 1;
    }
    if (strcmp(sym, "pthread_rwlock_rdlock") == 0) {
        if (a0 == 0) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        pthread_rwlock_t *r = chimera_get_or_init_rwlock(a0);
        sysv_set_ret_u64(vm, r ? (uint64_t)pthread_rwlock_rdlock(r) : (uint64_t)ENOMEM);
        return 1;
    }
    if (strcmp(sym, "pthread_rwlock_wrlock") == 0) {
        if (a0 == 0) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        pthread_rwlock_t *r = chimera_get_or_init_rwlock(a0);
        sysv_set_ret_u64(vm, r ? (uint64_t)pthread_rwlock_wrlock(r) : (uint64_t)ENOMEM);
        return 1;
    }
    if (strcmp(sym, "pthread_rwlock_tryrdlock") == 0) {
        if (a0 == 0) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        pthread_rwlock_t *r = chimera_get_or_init_rwlock(a0);
        sysv_set_ret_u64(vm, r ? (uint64_t)pthread_rwlock_tryrdlock(r) : (uint64_t)ENOMEM);
        return 1;
    }
    if (strcmp(sym, "pthread_rwlock_trywrlock") == 0) {
        if (a0 == 0) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        pthread_rwlock_t *r = chimera_get_or_init_rwlock(a0);
        sysv_set_ret_u64(vm, r ? (uint64_t)pthread_rwlock_trywrlock(r) : (uint64_t)ENOMEM);
        return 1;
    }
    if (strcmp(sym, "pthread_rwlock_unlock") == 0) {
        if (a0 == 0) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        pthread_rwlock_t *r = chimera_get_or_init_rwlock(a0);
        sysv_set_ret_u64(vm, r ? (uint64_t)pthread_rwlock_unlock(r) : (uint64_t)EINVAL);
        return 1;
    }
    if (strcmp(sym, "pthread_rwlock_destroy") == 0) {
        if (a0 == 0) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        sysv_set_ret_u64(vm, (uint64_t)chimera_destroy_rwlock(a0));
        return 1;
    }
    if (strcmp(sym, "pthread_rwlockattr_init") == 0 || strcmp(sym, "pthread_rwlockattr_destroy") == 0) {
        sysv_set_ret_u64(vm, 0ULL);
        return 1;
    }
    if (strcmp(sym, "pthread_mutex_init") == 0) {
        if (a0 == 0) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        pthread_mutex_t *m = chimera_get_or_init_mutex(a0);
        sysv_set_ret_u64(vm, m ? 0ULL : (uint64_t)ENOMEM);
        return 1;
    }
    if (strcmp(sym, "pthread_mutex_lock") == 0) {
        if (a0 == 0) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        pthread_mutex_t *m = chimera_get_or_init_mutex(a0);
        sysv_set_ret_u64(vm, m ? (uint64_t)pthread_mutex_lock(m) : (uint64_t)EINVAL);
        return 1;
    }
    if (strcmp(sym, "pthread_mutex_trylock") == 0) {
        if (a0 == 0) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        pthread_mutex_t *m = chimera_get_or_init_mutex(a0);
        sysv_set_ret_u64(vm, m ? (uint64_t)pthread_mutex_trylock(m) : (uint64_t)EINVAL);
        return 1;
    }
    if (strcmp(sym, "pthread_mutex_unlock") == 0) {
        if (a0 == 0) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        pthread_mutex_t *m = chimera_get_or_init_mutex(a0);
        sysv_set_ret_u64(vm, m ? (uint64_t)pthread_mutex_unlock(m) : (uint64_t)EINVAL);
        return 1;
    }
    if (strcmp(sym, "pthread_mutex_destroy") == 0) {
        sysv_set_ret_u64(vm, (uint64_t)chimera_destroy_mutex(a0));
        return 1;
    }
    if (strcmp(sym, "pthread_cond_init") == 0) {
        if (a0 == 0) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        pthread_cond_t *c = chimera_get_or_init_cond(a0);
        sysv_set_ret_u64(vm, c ? 0ULL : (uint64_t)ENOMEM);
        return 1;
    }
    if (strcmp(sym, "pthread_cond_wait") == 0) {
        pthread_cond_t *c = chimera_get_or_init_cond(a0);
        pthread_mutex_t *m = chimera_get_or_init_mutex(a1);
        sysv_set_ret_u64(vm, (c && m) ? (uint64_t)pthread_cond_wait(c, m) : (uint64_t)EINVAL);
        return 1;
    }
    if (strcmp(sym, "pthread_cond_signal") == 0) {
        pthread_cond_t *c = chimera_get_or_init_cond(a0);
        sysv_set_ret_u64(vm, c ? (uint64_t)pthread_cond_signal(c) : (uint64_t)EINVAL);
        return 1;
    }
    if (strcmp(sym, "pthread_cond_broadcast") == 0) {
        pthread_cond_t *c = chimera_get_or_init_cond(a0);
        sysv_set_ret_u64(vm, c ? (uint64_t)pthread_cond_broadcast(c) : (uint64_t)EINVAL);
        return 1;
    }
    if (strcmp(sym, "pthread_cond_destroy") == 0) {
        sysv_set_ret_u64(vm, (uint64_t)chimera_destroy_cond(a0));
        return 1;
    }
    if (strcmp(sym, "pthread_key_create") == 0) {
        if (a0 == 0) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        pthread_mutex_lock(&g_v3_rt_lock);
        uint32_t k = CHIMERA_MAX_TLS_KEYS;
        for (uint32_t i = 0; i < CHIMERA_MAX_TLS_KEYS; i++) {
            if (!g_tls_keys[i].in_use) {
                g_tls_keys[i].in_use = 1;
                g_tls_keys[i].generation += 1U;
                if (g_tls_keys[i].generation == 0) g_tls_keys[i].generation = 1U;
                g_tls_keys[i].destructor_pc = a1;
                k = i;
                break;
            }
        }
        pthread_mutex_unlock(&g_v3_rt_lock);
        if (k >= CHIMERA_MAX_TLS_KEYS) {
            sysv_set_ret_u64(vm, (uint64_t)EAGAIN);
            return 1;
        }
        chimera_rt_store(vm, a0, 4, (uint64_t)k, pc);
        sysv_set_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "pthread_key_delete") == 0) {
        uint32_t k = (uint32_t)a0;
        if (k >= CHIMERA_MAX_TLS_KEYS) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        pthread_mutex_lock(&g_v3_rt_lock);
        int ok = g_tls_keys[k].in_use;
        g_tls_keys[k].in_use = 0;
        g_tls_keys[k].destructor_pc = 0;
        pthread_mutex_unlock(&g_v3_rt_lock);
        sysv_set_ret_u64(vm, ok ? 0ULL : (uint64_t)EINVAL);
        return 1;
    }
    if (strcmp(sym, "pthread_setspecific") == 0) {
        uint32_t k = (uint32_t)a0;
        if (k >= CHIMERA_MAX_TLS_KEYS) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        pthread_mutex_lock(&g_v3_rt_lock);
        int ok = g_tls_keys[k].in_use;
        uint32_t gen = g_tls_keys[k].generation;
        pthread_mutex_unlock(&g_v3_rt_lock);
        if (!ok) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        g_tls_values[k] = a1;
        g_tls_gens[k] = gen;
        sysv_set_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "pthread_getspecific") == 0) {
        uint32_t k = (uint32_t)a0;
        if (k >= CHIMERA_MAX_TLS_KEYS) { sysv_set_ret_u64(vm, 0); return 1; }
        pthread_mutex_lock(&g_v3_rt_lock);
        int ok = g_tls_keys[k].in_use;
        uint32_t gen = g_tls_keys[k].generation;
        pthread_mutex_unlock(&g_v3_rt_lock);
        sysv_set_ret_u64(vm, (ok && g_tls_gens[k] == gen) ? g_tls_values[k] : 0ULL);
        return 1;
    }
    if (strcmp(sym, "pthread_once") == 0) {
        if (a0 == 0 || a1 == 0) { sysv_set_ret_u64(vm, (uint64_t)EINVAL); return 1; }
        pthread_mutex_lock(&g_v3_rt_lock);
        uint32_t state = (uint32_t)chimera_rt_load(vm, a0, 4, pc);
        int run_it = (state == 0);
        if (run_it) {
            chimera_rt_store(vm, a0, 4, 2ULL, pc);
        }
        pthread_mutex_unlock(&g_v3_rt_lock);
        if (run_it) {
            (void)chimera_guest_call_sysv(vm, a1, 0, NULL);
        }
        sysv_set_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "__errno_location") == 0) {
        sysv_set_ret_u64(vm, chimera_tls_errno_va(vm));
        return 1;
    }

    /* Extended POSIX / glibc compatibility bridges (Canopus V4 P2) */
    if (strcmp(sym, "strchr") == 0 || strcmp(sym, "rawmemchr") == 0) {
        size_t slen = guest_strlen(vm, a0, CHIMERA_MAX_CSTR_LEN - 1U, pc);
        const char *s = (const char *)chimera_rt_host_ptr(vm, a0, slen + 1U, 0, pc);
        const char *hit = strchr(s, (int)(unsigned char)a1);
        sysv_set_ret_u64(vm, hit ? (a0 + (uint64_t)(hit - s)) : 0ULL);
        return 1;
    }
    if (strcmp(sym, "strrchr") == 0) {
        size_t slen = guest_strlen(vm, a0, CHIMERA_MAX_CSTR_LEN - 1U, pc);
        const char *s = (const char *)chimera_rt_host_ptr(vm, a0, slen + 1U, 0, pc);
        const char *hit = strrchr(s, (int)(unsigned char)a1);
        sysv_set_ret_u64(vm, hit ? (a0 + (uint64_t)(hit - s)) : 0ULL);
        return 1;
    }
    if (strcmp(sym, "stpcpy") == 0) {
        size_t slen = guest_strlen(vm, a1, CHIMERA_MAX_CSTR_LEN - 1U, pc);
        const uint8_t *src = chimera_rt_host_ptr(vm, a1, slen + 1U, 0, pc);
        uint8_t *dst = chimera_rt_host_ptr(vm, a0, slen + 1U, 1, pc);
        memcpy(dst, src, slen + 1U);
        sysv_set_ret_u64(vm, a0 + (uint64_t)slen);
        return 1;
    }
    if (strcmp(sym, "__memcpy_chk") == 0) {
        if (a2 > 0) {
            uint8_t *dst = chimera_rt_host_ptr(vm, a0, a2, 1, pc);
            const uint8_t *src = chimera_rt_host_ptr(vm, a1, a2, 0, pc);
            memcpy(dst, src, (size_t)a2);
        }
        sysv_set_ret_u64(vm, a0);
        return 1;
    }
    if (strcmp(sym, "__memmove_chk") == 0) {
        if (a2 > 0) {
            uint8_t *dst = chimera_rt_host_ptr(vm, a0, a2, 1, pc);
            const uint8_t *src = chimera_rt_host_ptr(vm, a1, a2, 0, pc);
            memmove(dst, src, (size_t)a2);
        }
        sysv_set_ret_u64(vm, a0);
        return 1;
    }
    if (strcmp(sym, "reallocarray") == 0) {
        if (a1 != 0 && a2 > UINT64_MAX / a1) {
            g_errno_slot = ENOMEM;
            sysv_set_ret_u64(vm, 0);
            return 1;
        }
        sysv_set_ret_u64(vm, heap_realloc(vm, a0, a1 * a2, pc));
        return 1;
    }
    if (strcmp(sym, "setlocale") == 0) {
        ensure_ctype_tables(vm);
        if (a1 != 0) {
            char *loc = NULL;
            if (!regex_read_cstr_bounded(vm, a1, &loc, 128)) {
                sysv_set_ret_u64(vm, 0);
                return 1;
            }
            int ok = (loc[0] == '\0' || strcmp(loc, "C") == 0 || strcmp(loc, "POSIX") == 0);
            free(loc);
            if (!ok) {
                sysv_set_ret_u64(vm, 0);
                return 1;
            }
        }
        sysv_set_ret_u64(vm, (uint64_t)(uintptr_t)g_locale_c_str);
        return 1;
    }
    if (strcmp(sym, "strcoll") == 0) {
        char *s1 = NULL, *s2 = NULL;
        if (!regex_read_cstr_bounded(vm, a0, &s1, CHIMERA_REGEX_MAX_STR) ||
            !regex_read_cstr_bounded(vm, a1, &s2, CHIMERA_REGEX_MAX_STR)) {
            free(s1);
            free(s2);
            g_errno_slot = EFAULT;
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)0);
            return 1;
        }
        const unsigned char *p1 = (const unsigned char *)s1;
        const unsigned char *p2 = (const unsigned char *)s2;
        while (*p1 && *p1 == *p2) { p1++; p2++; }
        int cmp = (int)*p1 - (int)*p2;
        free(s1);
        free(s2);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)(int64_t)cmp);
        return 1;
    }
#if defined(__GLIBC__)
    if (strcmp(sym, "re_set_syntax") == 0) {
        pthread_mutex_lock(&g_chimera_regex_lock);
        reg_syntax_t prev = re_set_syntax((reg_syntax_t)a0);
        pthread_mutex_unlock(&g_chimera_regex_lock);
        sysv_set_ret_u64(vm, (uint64_t)prev);
        return 1;
    }
    if (strcmp(sym, "re_compile_pattern") == 0) {
        uint64_t pat_va = a0;
        size_t pat_len = (size_t)a1;
        uint64_t buf_va = a2;
        if (pat_len > CHIMERA_REGEX_MAX_PAT || buf_va == 0) {
            const char *msg = "Invalid pattern length or buffer";
            uint64_t gmsg = chimera_rt_alloc_arena(vm, strlen(msg) + 1, 8);
            if (gmsg) regex_guest_write(vm, gmsg, msg, strlen(msg) + 1);
            sysv_set_ret_u64(vm, gmsg);
            return 1;
        }
        uint8_t gbuf[CHIMERA_REGEX_GUEST_SZ];
        if (!regex_guest_read(vm, buf_va, gbuf, CHIMERA_REGEX_GUEST_SZ)) {
            const char *msg = "Invalid guest regex_t";
            uint64_t gmsg = chimera_rt_alloc_arena(vm, strlen(msg) + 1, 8);
            if (gmsg) regex_guest_write(vm, gmsg, msg, strlen(msg) + 1);
            sysv_set_ret_u64(vm, gmsg);
            return 1;
        }
        char *pat = (char *)malloc(pat_len + 1);
        if (!pat) {
            const char *msg = "Memory exhausted";
            uint64_t gmsg = chimera_rt_alloc_arena(vm, strlen(msg) + 1, 8);
            if (gmsg) regex_guest_write(vm, gmsg, msg, strlen(msg) + 1);
            sysv_set_ret_u64(vm, gmsg);
            return 1;
        }
        if (pat_len > 0 && !regex_guest_read(vm, pat_va, pat, pat_len)) {
            free(pat);
            const char *msg = "Invalid pattern pointer";
            uint64_t gmsg = chimera_rt_alloc_arena(vm, strlen(msg) + 1, 8);
            if (gmsg) regex_guest_write(vm, gmsg, msg, strlen(msg) + 1);
            sysv_set_ret_u64(vm, gmsg);
            return 1;
        }
        pat[pat_len] = '\0';

        uint64_t g_translate_va = 0;
        memcpy(&g_translate_va, gbuf + 40, 8);
        uint8_t g_bits = gbuf[56];

        pthread_mutex_lock(&g_chimera_regex_lock);
        uint32_t idx = 0;
        ChimeraRegexSlot *sl = regex_alloc_slot_locked(buf_va, &idx);
        if (!sl) {
            pthread_mutex_unlock(&g_chimera_regex_lock);
            free(pat);
            const char *msg = "Regex registry full";
            uint64_t gmsg = chimera_rt_alloc_arena(vm, strlen(msg) + 1, 8);
            if (gmsg) regex_guest_write(vm, gmsg, msg, strlen(msg) + 1);
            sysv_set_ret_u64(vm, gmsg);
            return 1;
        }
        memset(&sl->host_re, 0, sizeof(regex_t));
        if (g_translate_va != 0) {
            if (regex_guest_read(vm, g_translate_va, sl->host_translate, 256)) {
                sl->has_translate = 1;
                sl->host_re.translate = sl->host_translate;
            }
        }
        sl->host_re.no_sub = (g_bits >> 4) & 1U;
        sl->host_re.not_bol = (g_bits >> 5) & 1U;
        sl->host_re.not_eol = (g_bits >> 6) & 1U;
        sl->host_re.newline_anchor = (g_bits >> 7) & 1U;

        const char *err = re_compile_pattern(pat, pat_len, &sl->host_re);
        free(pat);
        if (err != NULL) {
            regfree(&sl->host_re);
            sl->in_use = 0;
            pthread_mutex_unlock(&g_chimera_regex_lock);
            size_t elen = strlen(err) + 1;
            uint64_t gmsg = chimera_rt_alloc_arena(vm, elen, 8);
            if (gmsg) regex_guest_write(vm, gmsg, err, elen);
            sysv_set_ret_u64(vm, gmsg);
            return 1;
        }
        uint64_t tok = regex_make_token(sl->generation, idx);
        uint64_t zero = 0;
        uint64_t syn = (uint64_t)sl->host_re.syntax;
        uint64_t nsub = (uint64_t)sl->host_re.re_nsub;
        memcpy(gbuf + 0, &tok, 8);
        memcpy(gbuf + 8, &zero, 8);
        memcpy(gbuf + 16, &zero, 8);
        memcpy(gbuf + 24, &syn, 8);
        memcpy(gbuf + 48, &nsub, 8);
        if (!regex_guest_write(vm, buf_va, gbuf, CHIMERA_REGEX_GUEST_SZ)) {
            regfree(&sl->host_re);
            sl->in_use = 0;
            pthread_mutex_unlock(&g_chimera_regex_lock);
            const char *msg = "Failed to write guest regex_t";
            uint64_t gmsg = chimera_rt_alloc_arena(vm, strlen(msg) + 1, 8);
            if (gmsg) regex_guest_write(vm, gmsg, msg, strlen(msg) + 1);
            sysv_set_ret_u64(vm, gmsg);
            return 1;
        }
        pthread_mutex_unlock(&g_chimera_regex_lock);
        sysv_set_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "re_search") == 0 || strcmp(sym, "re_match") == 0) {
        int is_search = (strcmp(sym, "re_search") == 0);
        uint64_t buf_va = a0;
        uint64_t str_va = a1;
        int64_t size_s = (int64_t)(int32_t)a2;
        int64_t start_s = (int64_t)(int32_t)a3;
        int64_t range_s = is_search ? (int64_t)(int32_t)a4 : 0;
        uint64_t regs_va = is_search ? a5 : a4;
        if (size_s < 0 || (uint64_t)size_s > CHIMERA_REGEX_MAX_STR ||
            start_s < 0 || start_s > size_s) {
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-2);
            return 1;
        }
        char *str = (char *)malloc((size_t)size_s + 1);
        if (!str) { sysv_set_ret_u64(vm, (uint64_t)(int64_t)-2); return 1; }
        if (size_s > 0 && !regex_guest_read(vm, str_va, str, (size_t)size_s)) {
            free(str);
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-2);
            return 1;
        }
        str[size_s] = '\0';

        pthread_mutex_lock(&g_chimera_regex_lock);
        uint8_t gbuf[CHIMERA_REGEX_GUEST_SZ];
        ChimeraRegexSlot *sl = regex_lookup_locked(vm, buf_va, gbuf);
        if (!sl) {
            pthread_mutex_unlock(&g_chimera_regex_lock);
            free(str);
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-2);
            return 1;
        }
        uint8_t g_bits = gbuf[56];
        uint8_t g_regs_mode = (g_bits >> 1) & 3U;
        sl->host_re.not_bol = (g_bits >> 5) & 1U;
        sl->host_re.not_eol = (g_bits >> 6) & 1U;
        sl->host_re.newline_anchor = (g_bits >> 7) & 1U;
        sl->host_re.regs_allocated = REGS_REALLOCATE;

        struct re_registers hregs;
        memset(&hregs, 0, sizeof(hregs));
        regoff_t res = is_search
            ? re_search(&sl->host_re, str, (regoff_t)size_s, (regoff_t)start_s, (regoff_t)range_s, regs_va ? &hregs : NULL)
            : re_match(&sl->host_re, str, (regoff_t)size_s, (regoff_t)start_s, regs_va ? &hregs : NULL);
        pthread_mutex_unlock(&g_chimera_regex_lock);
        free(str);

        if (res >= 0 && regs_va != 0) {
            if (!regex_marshal_regs_out(vm, regs_va, g_regs_mode, &hregs)) {
                free(hregs.start);
                free(hregs.end);
                sysv_set_ret_u64(vm, (uint64_t)(int64_t)-2);
                return 1;
            }
        }
        free(hregs.start);
        free(hregs.end);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)(int64_t)res);
        return 1;
    }
    if (strcmp(sym, "re_search_2") == 0 || strcmp(sym, "re_match_2") == 0) {
        int is_search = (strcmp(sym, "re_search_2") == 0);
        uint64_t buf_va = a0;
        uint64_t s1_va = a1;
        int64_t sz1 = (int64_t)(int32_t)a2;
        uint64_t s2_va = a3;
        int64_t sz2 = (int64_t)(int32_t)a4;
        int64_t start_s = (int64_t)(int32_t)a5;
        uint64_t sp = vm->regs[4][0];
        int64_t range_s = 0;
        uint64_t regs_va = 0;
        int64_t stop_s = 0;
        if (is_search) {
            range_s = (int64_t)(int32_t)chimera_rt_load(vm, sp + 8ULL, 8, pc);
            regs_va = chimera_rt_load(vm, sp + 16ULL, 8, pc);
            stop_s = (int64_t)(int32_t)chimera_rt_load(vm, sp + 24ULL, 8, pc);
        } else {
            regs_va = chimera_rt_load(vm, sp + 8ULL, 8, pc);
            stop_s = (int64_t)(int32_t)chimera_rt_load(vm, sp + 16ULL, 8, pc);
        }
        if (sz1 < 0 || sz2 < 0 || (uint64_t)sz1 + (uint64_t)sz2 > CHIMERA_REGEX_MAX_STR ||
            start_s < 0 || stop_s < 0 || stop_s > sz1 + sz2 || start_s > stop_s) {
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-2);
            return 1;
        }
        char *b1 = (char *)malloc((size_t)sz1 + 1);
        char *b2 = (char *)malloc((size_t)sz2 + 1);
        if (!b1 || !b2) { free(b1); free(b2); sysv_set_ret_u64(vm, (uint64_t)(int64_t)-2); return 1; }
        if ((sz1 > 0 && !regex_guest_read(vm, s1_va, b1, (size_t)sz1)) ||
            (sz2 > 0 && !regex_guest_read(vm, s2_va, b2, (size_t)sz2))) {
            free(b1); free(b2); sysv_set_ret_u64(vm, (uint64_t)(int64_t)-2); return 1;
        }
        b1[sz1] = '\0'; b2[sz2] = '\0';

        pthread_mutex_lock(&g_chimera_regex_lock);
        uint8_t gbuf[CHIMERA_REGEX_GUEST_SZ];
        ChimeraRegexSlot *sl = regex_lookup_locked(vm, buf_va, gbuf);
        if (!sl) {
            pthread_mutex_unlock(&g_chimera_regex_lock);
            free(b1); free(b2); sysv_set_ret_u64(vm, (uint64_t)(int64_t)-2); return 1;
        }
        uint8_t g_bits = gbuf[56];
        uint8_t g_regs_mode = (g_bits >> 1) & 3U;
        sl->host_re.not_bol = (g_bits >> 5) & 1U;
        sl->host_re.not_eol = (g_bits >> 6) & 1U;
        sl->host_re.newline_anchor = (g_bits >> 7) & 1U;
        sl->host_re.regs_allocated = REGS_REALLOCATE;

        struct re_registers hregs;
        memset(&hregs, 0, sizeof(hregs));
        regoff_t res = is_search
            ? re_search_2(&sl->host_re, b1, (regoff_t)sz1, b2, (regoff_t)sz2, (regoff_t)start_s, (regoff_t)range_s, regs_va ? &hregs : NULL, (regoff_t)stop_s)
            : re_match_2(&sl->host_re, b1, (regoff_t)sz1, b2, (regoff_t)sz2, (regoff_t)start_s, regs_va ? &hregs : NULL, (regoff_t)stop_s);
        pthread_mutex_unlock(&g_chimera_regex_lock);
        free(b1); free(b2);

        if (res >= 0 && regs_va != 0) {
            if (!regex_marshal_regs_out(vm, regs_va, g_regs_mode, &hregs)) {
                free(hregs.start); free(hregs.end);
                sysv_set_ret_u64(vm, (uint64_t)(int64_t)-2);
                return 1;
            }
        }
        free(hregs.start); free(hregs.end);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)(int64_t)res);
        return 1;
    }
#endif
    if (strcmp(sym, "regcomp") == 0) {
        uint64_t preg_va = a0;
        uint64_t pat_va = a1;
        int cflags = (int)(int32_t)a2;
        char *pat = NULL;
        if (preg_va == 0 || !regex_read_cstr_bounded(vm, pat_va, &pat, CHIMERA_REGEX_MAX_PAT)) {
            free(pat);
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)REG_BADPAT);
            return 1;
        }
        uint8_t gbuf[CHIMERA_REGEX_GUEST_SZ];
        memset(gbuf, 0, sizeof(gbuf));
        pthread_mutex_lock(&g_chimera_regex_lock);
        uint32_t idx = 0;
        ChimeraRegexSlot *sl = regex_alloc_slot_locked(preg_va, &idx);
        if (!sl) {
            pthread_mutex_unlock(&g_chimera_regex_lock);
            free(pat);
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)REG_ESPACE);
            return 1;
        }
        int rc = regcomp(&sl->host_re, pat, cflags);
        free(pat);
        if (rc != 0) {
            sl->in_use = 0;
            pthread_mutex_unlock(&g_chimera_regex_lock);
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)(int64_t)rc);
            return 1;
        }
        uint64_t tok = regex_make_token(sl->generation, idx);
        uint64_t nsub = (uint64_t)sl->host_re.re_nsub;
        memcpy(gbuf + 0, &tok, 8);
        memcpy(gbuf + 48, &nsub, 8);
        if (!regex_guest_write(vm, preg_va, gbuf, CHIMERA_REGEX_GUEST_SZ)) {
            regfree(&sl->host_re);
            sl->in_use = 0;
            pthread_mutex_unlock(&g_chimera_regex_lock);
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)REG_ESPACE);
            return 1;
        }
        pthread_mutex_unlock(&g_chimera_regex_lock);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)0);
        return 1;
    }
    if (strcmp(sym, "regexec") == 0) {
        uint64_t preg_va = a0;
        uint64_t str_va = a1;
        size_t nmatch = (size_t)a2;
        uint64_t pmatch_va = a3;
        int eflags = (int)(int32_t)a4;
        if (nmatch > 4096U) { sysv_set_ret_u64(vm, (uint64_t)(int64_t)REG_NOMATCH); return 1; }
        char *str = NULL;
        if (!regex_read_cstr_bounded(vm, str_va, &str, CHIMERA_REGEX_MAX_STR)) {
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)REG_NOMATCH);
            return 1;
        }
        regmatch_t *hm = NULL;
        if (nmatch > 0 && pmatch_va != 0) {
            hm = (regmatch_t *)calloc(nmatch, sizeof(regmatch_t));
            if (!hm) { free(str); sysv_set_ret_u64(vm, (uint64_t)(int64_t)REG_ESPACE); return 1; }
        }
        pthread_mutex_lock(&g_chimera_regex_lock);
        uint8_t gbuf[CHIMERA_REGEX_GUEST_SZ];
        ChimeraRegexSlot *sl = regex_lookup_locked(vm, preg_va, gbuf);
        if (!sl) {
            pthread_mutex_unlock(&g_chimera_regex_lock);
            free(hm); free(str);
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)REG_BADPAT);
            return 1;
        }
        int rc = regexec(&sl->host_re, str, hm ? nmatch : 0, hm, eflags);
        pthread_mutex_unlock(&g_chimera_regex_lock);
        free(str);
        if (rc == 0 && hm != NULL) {
            for (size_t i = 0; i < nmatch; i++) {
                int32_t pair[2] = { (int32_t)hm[i].rm_so, (int32_t)hm[i].rm_eo };
                if (!regex_guest_write(vm, pmatch_va + (uint64_t)i * 8ULL, pair, 8)) {
                    free(hm);
                    sysv_set_ret_u64(vm, (uint64_t)(int64_t)REG_ESPACE);
                    return 1;
                }
            }
        }
        free(hm);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)(int64_t)rc);
        return 1;
    }
    if (strcmp(sym, "regerror") == 0) {
        int errcode = (int)(int32_t)a0;
        uint64_t preg_va = a1;
        uint64_t errbuf_va = a2;
        size_t errbuf_sz = (size_t)a3;
        if (errbuf_sz > 65536U) errbuf_sz = 65536U;
        char tmp[512];
        pthread_mutex_lock(&g_chimera_regex_lock);
        const regex_t *hre = NULL;
        uint8_t gbuf[CHIMERA_REGEX_GUEST_SZ];
        if (preg_va != 0) {
            ChimeraRegexSlot *sl = regex_lookup_locked(vm, preg_va, gbuf);
            if (sl) hre = &sl->host_re;
        }
        size_t need = regerror(errcode, hre, tmp, sizeof(tmp));
        pthread_mutex_unlock(&g_chimera_regex_lock);
        if (errbuf_va != 0 && errbuf_sz > 0) {
            size_t copy_n = need < errbuf_sz ? need : errbuf_sz;
            if (copy_n > sizeof(tmp)) copy_n = sizeof(tmp);
            if (copy_n > 0) {
                char out[512];
                memcpy(out, tmp, copy_n);
                out[copy_n - 1] = '\0';
                (void)regex_guest_write(vm, errbuf_va, out, copy_n);
            }
        }
        sysv_set_ret_u64(vm, (uint64_t)need);
        return 1;
    }
    if (strcmp(sym, "regfree") == 0) {
        uint64_t preg_va = a0;
        pthread_mutex_lock(&g_chimera_regex_lock);
        uint8_t gbuf[CHIMERA_REGEX_GUEST_SZ];
        ChimeraRegexSlot *sl = regex_lookup_locked(vm, preg_va, gbuf);
        if (sl) {
            regfree(&sl->host_re);
            memset(&sl->host_re, 0, sizeof(regex_t));
            sl->in_use = 0;
            sl->guest_va = 0;
            uint64_t zero = 0;
            (void)regex_guest_write(vm, preg_va, &zero, 8);
        }
        pthread_mutex_unlock(&g_chimera_regex_lock);
        sysv_set_ret_u64(vm, 0);
        return 1;
    }
    if (strcmp(sym, "bindtextdomain") == 0 || strcmp(sym, "textdomain") == 0) {
        sysv_set_ret_u64(vm, a1 != 0 ? a1 : a0);
        return 1;
    }
    if (strcmp(sym, "dcgettext") == 0 || strcmp(sym, "gettext") == 0) {
        sysv_set_ret_u64(vm, strcmp(sym, "dcgettext") == 0 ? a1 : a0);
        return 1;
    }
    if (strcmp(sym, "dcngettext") == 0) {
        sysv_set_ret_u64(vm, a3 == 1 ? a1 : a2);
        return 1;
    }
    if (strcmp(sym, "__ctype_get_mb_cur_max") == 0) {
        sysv_set_ret_u64(vm, 1ULL);
        return 1;
    }
    if (strcmp(sym, "__ctype_b_loc") == 0) {
        ensure_ctype_tables(vm);
        sysv_set_ret_u64(vm, (uint64_t)(uintptr_t)&g_ctype_b_ptr);
        return 1;
    }
    if (strcmp(sym, "__ctype_tolower_loc") == 0) {
        ensure_ctype_tables(vm);
        sysv_set_ret_u64(vm, (uint64_t)(uintptr_t)&g_ctype_tolower_ptr);
        return 1;
    }
    if (strcmp(sym, "__ctype_toupper_loc") == 0) {
        ensure_ctype_tables(vm);
        sysv_set_ret_u64(vm, (uint64_t)(uintptr_t)&g_ctype_toupper_ptr);
        return 1;
    }
    if (strcmp(sym, "nl_langinfo") == 0) {
        ensure_ctype_tables(vm);
        sysv_set_ret_u64(vm, (uint64_t)(uintptr_t)g_codeset_str);
        return 1;
    }
    if (strcmp(sym, "iswprint") == 0) { sysv_set_ret_u64(vm, isprint((int)(a0 & 0xff)) ? 1ULL : 0ULL); return 1; }
    if (strcmp(sym, "iswspace") == 0) { sysv_set_ret_u64(vm, isspace((int)(a0 & 0xff)) ? 1ULL : 0ULL); return 1; }
    if (strcmp(sym, "iswcntrl") == 0) { sysv_set_ret_u64(vm, iscntrl((int)(a0 & 0xff)) ? 1ULL : 0ULL); return 1; }
    if (strcmp(sym, "btowc") == 0) { sysv_set_ret_u64(vm, (a0 <= 0x7fULL) ? a0 : 0xFFFFFFFFULL); return 1; }
    if (strcmp(sym, "wcwidth") == 0) { sysv_set_ret_u64(vm, isprint((int)(a0 & 0xff)) ? 1ULL : 0ULL); return 1; }
    if (strcmp(sym, "mbsinit") == 0) { sysv_set_ret_u64(vm, 1ULL); return 1; }
    if (strcmp(sym, "mbrtowc") == 0) {
        if (a1 == 0 || a2 == 0) { sysv_set_ret_u64(vm, 0ULL); return 1; }
        uint8_t b = *chimera_rt_host_ptr(vm, a1, 1, 0, pc);
        if (a0 != 0) chimera_rt_store(vm, a0, 4, (uint64_t)b, pc);
        sysv_set_ret_u64(vm, b == 0 ? 0ULL : 1ULL);
        return 1;
    }
    if (strcmp(sym, "__cxa_atexit") == 0 || strcmp(sym, "__cxa_finalize") == 0 ||
        strcmp(sym, "posix_fadvise") == 0 || strcmp(sym, "setvbuf") == 0) {
        sysv_set_ret_u64(vm, 0ULL);
        return 1;
    }
    if (strcmp(sym, "__fpending") == 0 || strcmp(sym, "__freading") == 0) {
        sysv_set_ret_u64(vm, 0ULL);
        return 1;
    }
    if (strcmp(sym, "getpagesize") == 0) { sysv_set_ret_u64(vm, 4096ULL); return 1; }
    if (strcmp(sym, "sysconf") == 0) {
        if (a0 == 30ULL) { sysv_set_ret_u64(vm, 4096ULL); return 1; } /* _SC_PAGESIZE */
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
        return 1;
    }
    if (strcmp(sym, "getenv") == 0) {
        char name[256];
        chimera_rt_copy_cstr(vm, a0, name, sizeof(name), pc);
        const char *val = getenv(name);
        if (!val) { sysv_set_ret_u64(vm, 0ULL); return 1; }
        size_t n = strlen(val) + 1U;
        uint64_t gva = heap_malloc(vm, n);
        if (gva) {
            memcpy(chimera_rt_host_ptr(vm, gva, n, 1, pc), val, n);
        }
        sysv_set_ret_u64(vm, gva);
        return 1;
    }
    if (strcmp(sym, "__uflow") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        int ch = fp ? fgetc(fp) : EOF;
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)ch);
        return 1;
    }
    if (strcmp(sym, "strerror") == 0) {
        const char *msg = strerror((int)(int32_t)a0);
        if (!msg) msg = "Unknown error";
        size_t len = strlen(msg) + 1;
        uint64_t gva = chimera_rt_alloc_arena(vm, len, 8);
        if (gva) (void)regex_guest_write(vm, gva, msg, len);
        sysv_set_ret_u64(vm, gva);
        return 1;
    }
    if (strcmp(sym, "fsetxattr") == 0) {
        const char *root = getenv("CHIMERA_SANDBOX_RW_ROOT");
        if (!root || !root[0]) { g_errno_slot = EROFS; sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1); return 1; }
        int fd = (int)(int32_t)a0;
        char *name = NULL;
        size_t sz = (size_t)a3;
        int flags = (int)(int32_t)a4;
        if (!regex_read_cstr_bounded(vm, a1, &name, 512) || sz > 65536U) {
            free(name); g_errno_slot = EFAULT; sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1); return 1;
        }
        uint8_t *buf = sz > 0 ? (uint8_t *)malloc(sz) : NULL;
        if (sz > 0 && (!buf || !regex_guest_read(vm, a2, buf, sz))) {
            free(buf); free(name); g_errno_slot = EFAULT; sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1); return 1;
        }
        int rc = fsetxattr(fd, name, buf, sz, flags);
        if (rc < 0) g_errno_slot = errno;
        free(buf); free(name);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)rc);
        return 1;
    }
    if (strcmp(sym, "fremovexattr") == 0) {
        const char *root = getenv("CHIMERA_SANDBOX_RW_ROOT");
        if (!root || !root[0]) { g_errno_slot = EROFS; sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1); return 1; }
        int fd = (int)(int32_t)a0;
        char *name = NULL;
        if (!regex_read_cstr_bounded(vm, a1, &name, 512)) {
            g_errno_slot = EFAULT; sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1); return 1;
        }
        int rc = fremovexattr(fd, name);
        if (rc < 0) g_errno_slot = errno;
        free(name);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)rc);
        return 1;
    }
    if (strcmp(sym, "fgetxattr") == 0) {
        int fd = (int)(int32_t)a0;
        char *name = NULL;
        size_t sz = (size_t)a3;
        if (!regex_read_cstr_bounded(vm, a1, &name, 512) || sz > 65536U) {
            free(name);
            g_errno_slot = EFAULT;
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        uint8_t *buf = sz > 0 ? (uint8_t *)malloc(sz) : NULL;
        if (sz > 0 && !buf) { free(name); g_errno_slot = ENOMEM; sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1); return 1; }
        ssize_t n = fgetxattr(fd, name, buf, sz);
        if (n < 0) {
            g_errno_slot = errno;
        } else if (n > 0 && a2 != 0 && sz > 0) {
            if (!regex_guest_write(vm, a2, buf, (size_t)n)) {
                g_errno_slot = EFAULT;
                n = -1;
            }
        }
        free(buf);
        free(name);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)n);
        return 1;
    }
    if (strcmp(sym, "getxattr") == 0 || strcmp(sym, "lgetxattr") == 0) {
        int is_l = (sym[0] == 'l');
        char *path = NULL, *name = NULL;
        size_t sz = (size_t)a3;
        if (!regex_read_cstr_bounded(vm, a0, &path, PATH_MAX) ||
            !regex_read_cstr_bounded(vm, a1, &name, 512) || sz > 65536U) {
            free(path); free(name);
            g_errno_slot = EFAULT;
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        uint8_t *buf = sz > 0 ? (uint8_t *)malloc(sz) : NULL;
        if (sz > 0 && !buf) { free(path); free(name); g_errno_slot = ENOMEM; sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1); return 1; }
        ssize_t n = is_l ? lgetxattr(path, name, buf, sz) : getxattr(path, name, buf, sz);
        if (n < 0) {
            g_errno_slot = errno;
        } else if (n > 0 && a2 != 0 && sz > 0) {
            if (!regex_guest_write(vm, a2, buf, (size_t)n)) {
                g_errno_slot = EFAULT;
                n = -1;
            }
        }
        free(buf);
        free(path);
        free(name);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)n);
        return 1;
    }
    if (strcmp(sym, "umask") == 0) {
        mode_t prev = umask((mode_t)a0);
        sysv_set_ret_u64(vm, (uint64_t)prev);
        return 1;
    }
    if (strcmp(sym, "mkstemp") == 0 || strcmp(sym, "mkstemp64") == 0 ||
        strcmp(sym, "mkostemp") == 0 || strcmp(sym, "mkostemp64") == 0) {
        int is_o = (strncmp(sym, "mkostemp", 8) == 0);
        char *tmpl = NULL;
        if (!regex_read_cstr_bounded(vm, a0, &tmpl, PATH_MAX)) {
            g_errno_slot = EFAULT;
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        if (!aegis_dyn_path_allowed_rw(tmpl)) {
            free(tmpl);
            g_errno_slot = EROFS;
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        int fd = is_o ? mkostemp(tmpl, (int)(int32_t)a1) : mkstemp(tmpl);
        if (fd < 0) {
            g_errno_slot = errno;
            free(tmpl);
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        (void)regex_guest_write(vm, a0, tmpl, strlen(tmpl) + 1);
        free(tmpl);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)fd);
        return 1;
    }
    if (strcmp(sym, "fdopen") == 0) {
        int fd = (int)(int32_t)a0;
        char *mode = NULL;
        if (!regex_read_cstr_bounded(vm, a1, &mode, 32)) {
            g_errno_slot = EFAULT;
            sysv_set_ret_u64(vm, 0);
            return 1;
        }
        FILE *fp = fdopen(fd, mode);
        free(mode);
        if (!fp) {
            g_errno_slot = errno;
            sysv_set_ret_u64(vm, 0);
            return 1;
        }
        sysv_set_ret_u64(vm, alloc_file_slot(fp));
        return 1;
    }
    if (strcmp(sym, "fchmod") == 0) {
        int rc = fchmod((int)(int32_t)a0, (mode_t)a1);
        if (rc < 0) g_errno_slot = errno;
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)rc);
        return 1;
    }
    if (strcmp(sym, "fchown") == 0) {
        int rc = fchown((int)(int32_t)a0, (uid_t)a1, (gid_t)a2);
        if (rc < 0) g_errno_slot = errno;
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)rc);
        return 1;
    }
    if (strcmp(sym, "rename") == 0) {
        char *oldp = NULL, *newp = NULL;
        if (!regex_read_cstr_bounded(vm, a0, &oldp, PATH_MAX) ||
            !regex_read_cstr_bounded(vm, a1, &newp, PATH_MAX)) {
            free(oldp); free(newp);
            g_errno_slot = EFAULT;
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        if (!aegis_dyn_path_allowed_rw(oldp) || !aegis_dyn_path_allowed_rw(newp)) {
            free(oldp); free(newp);
            g_errno_slot = EROFS;
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        int rc = rename(oldp, newp);
        if (rc < 0) g_errno_slot = errno;
        free(oldp); free(newp);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)rc);
        return 1;
    }
    if (strcmp(sym, "unlink") == 0) {
        char *p = NULL;
        if (!regex_read_cstr_bounded(vm, a0, &p, PATH_MAX)) {
            g_errno_slot = EFAULT;
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        if (!aegis_dyn_path_allowed_rw(p)) {
            free(p);
            g_errno_slot = EROFS;
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        int rc = unlink(p);
        if (rc < 0) g_errno_slot = errno;
        free(p);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)rc);
        return 1;
    }
    if (strcmp(sym, "fputc_unlocked") == 0 || strcmp(sym, "__overflow") == 0) {
        FILE *fp = resolve_file_handle(strcmp(sym, "__overflow") == 0 ? a0 : a1, NULL);
        int ch = (int)(unsigned char)(strcmp(sym, "__overflow") == 0 ? a1 : a0);
        if (!fp) { sysv_set_ret_u64(vm, (uint64_t)(int64_t)EOF); return 1; }
        int r = fputc(ch, fp);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "fputs_unlocked") == 0) {
        size_t slen = guest_strlen(vm, a0, CHIMERA_MAX_CSTR_LEN - 1U, pc);
        const char *s = (const char *)chimera_rt_host_ptr(vm, a0, slen + 1U, 0, pc);
        FILE *fp = resolve_file_handle(a1, NULL);
        if (!fp) { sysv_set_ret_u64(vm, (uint64_t)(int64_t)EOF); return 1; }
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)fputs(s, fp));
        return 1;
    }
    if (strcmp(sym, "fread_unlocked") == 0) {
        uint32_t fidx = 0;
        FILE *fp = resolve_file_handle(a3, &fidx);
        if (!fp || a1 == 0 || a2 == 0) { sysv_set_ret_u64(vm, 0ULL); return 1; }
        uint64_t total = a1 * a2;
        uint8_t *dst = chimera_rt_host_ptr(vm, a0, total, 1, pc);
        size_t got = fread(dst, (size_t)a1, (size_t)a2, fp);
        sync_glibc_file_flags(fidx);
        sysv_set_ret_u64(vm, (uint64_t)got);
        return 1;
    }
    if (strcmp(sym, "fwrite_unlocked") == 0) {
        uint32_t fidx = 0;
        FILE *fp = resolve_file_handle(a3, &fidx);
        if (!fp || a1 == 0 || a2 == 0) { sysv_set_ret_u64(vm, 0ULL); return 1; }
        uint64_t total = a1 * a2;
        const uint8_t *src = chimera_rt_host_ptr(vm, a0, total, 0, pc);
        size_t put = fwrite(src, (size_t)a1, (size_t)a2, fp);
        sync_glibc_file_flags(fidx);
        sysv_set_ret_u64(vm, (uint64_t)put);
        return 1;
    }
    if (strcmp(sym, "clearerr_unlocked") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        if (fp) clearerr(fp);
        sysv_set_ret_u64(vm, 0ULL);
        return 1;
    }
    if (strcmp(sym, "feof") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        sysv_set_ret_u64(vm, fp ? (uint64_t)feof(fp) : 1ULL);
        return 1;
    }
    if (strcmp(sym, "ferror") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        sysv_set_ret_u64(vm, fp ? (uint64_t)ferror(fp) : 1ULL);
        return 1;
    }
    if (strcmp(sym, "fileno") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        sysv_set_ret_u64(vm, fp ? (uint64_t)(int64_t)fileno(fp) : (uint64_t)(int64_t)-1);
        return 1;
    }
    if (strcmp(sym, "fseeko") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        int r = fp ? fseeko(fp, (off_t)(int64_t)a1, (int)a2) : -1;
        if (r < 0) g_errno_slot = errno;
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "read") == 0) {
        if (a2 == 0) { sysv_set_ret_u64(vm, 0ULL); return 1; }
        uint8_t *dst = chimera_rt_host_ptr(vm, a1, a2, 1, pc);
        ssize_t n = read((int)a0, dst, (size_t)a2);
        if (n < 0) g_errno_slot = errno;
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)n);
        return 1;
    }
    if (strcmp(sym, "write") == 0) {
        if (a2 == 0) { sysv_set_ret_u64(vm, 0ULL); return 1; }
        const uint8_t *src = chimera_rt_host_ptr(vm, a1, a2, 0, pc);
        ssize_t n = write((int)a0, src, (size_t)a2);
        if (n < 0) g_errno_slot = errno;
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)n);
        return 1;
    }
    if (strcmp(sym, "close") == 0) {
        int r = close((int)a0);
        if (r < 0) g_errno_slot = errno;
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "lseek") == 0) {
        off_t r = lseek((int)a0, (off_t)(int64_t)a1, (int)a2);
        if (r < 0) g_errno_slot = errno;
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)r);
        return 1;
    }
    if (strcmp(sym, "open") == 0) {
        char path[1024];
        chimera_rt_copy_cstr(vm, a0, path, sizeof(path), pc);
        int fd = open(path, (int)a1, (mode_t)a2);
        if (fd < 0) g_errno_slot = errno;
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)fd);
        return 1;
    }
    if (strcmp(sym, "__printf_chk") == 0) {
        char out[CHIMERA_MAX_FMT_LEN];
        size_t n = chimera_format_guest(vm, a1, out, sizeof(out), 2, 0, rsp_at_entry, pc);
        size_t wlen = n < sizeof(out) - 1U ? n : sizeof(out) - 1U;
        if (wlen > 0) (void)fwrite(out, 1, wlen, stdout);
        sysv_set_ret_u64(vm, (uint64_t)n);
        return 1;
    }
    if (strcmp(sym, "__fprintf_chk") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        char out[CHIMERA_MAX_FMT_LEN];
        size_t n = chimera_format_guest(vm, a2, out, sizeof(out), 3, 0, rsp_at_entry, pc);
        size_t wlen = n < sizeof(out) - 1U ? n : sizeof(out) - 1U;
        if (fp && wlen > 0) (void)fwrite(out, 1, wlen, fp);
        sysv_set_ret_u64(vm, (uint64_t)n);
        return 1;
    }
    if (strcmp(sym, "__sprintf_chk") == 0) {
        char out[CHIMERA_MAX_FMT_LEN];
        size_t n = chimera_format_guest(vm, a3, out, sizeof(out), 4, 0, rsp_at_entry, pc);
        size_t wlen = n < sizeof(out) - 1U ? n : sizeof(out) - 1U;
        uint8_t *dst = chimera_rt_host_ptr(vm, a0, wlen + 1U, 1, pc);
        memcpy(dst, out, wlen);
        dst[wlen] = 0;
        sysv_set_ret_u64(vm, (uint64_t)n);
        return 1;
    }
    if (strcmp(sym, "getopt_long") == 0) {
        int g_argc = (int)a0;
        if (g_argc < 0) g_argc = 0;
        if (g_argc > 64) g_argc = 64;
        char *h_argv[65];
        uint64_t g_argv_vas[65];
        char arg_bufs[64][256];
        for (int i = 0; i < g_argc; i++) {
            uint64_t pva = chimera_rt_load(vm, a1 + (uint64_t)i * 8ULL, 8, pc);
            g_argv_vas[i] = pva;
            chimera_rt_copy_cstr(vm, pva, arg_bufs[i], sizeof(arg_bufs[i]), pc);
            h_argv[i] = arg_bufs[i];
        }
        h_argv[g_argc] = NULL;
        char optstr[256];
        chimera_rt_copy_cstr(vm, a2, optstr, sizeof(optstr), pc);
        struct option longopts[64];
        char longnames[64][64];
        int nlong = 0;
        if (a3 != 0) {
            while (nlong < 63) {
                uint64_t base = a3 + (uint64_t)nlong * 32ULL;
                uint64_t name_va = chimera_rt_load(vm, base, 8, pc);
                int has_arg = (int)chimera_rt_load(vm, base + 8ULL, 4, pc);
                uint64_t flag_va = chimera_rt_load(vm, base + 16ULL, 8, pc);
                int val = (int)chimera_rt_load(vm, base + 24ULL, 4, pc);
                if (name_va == 0 && has_arg == 0 && flag_va == 0 && val == 0) break;
                chimera_rt_copy_cstr(vm, name_va, longnames[nlong], sizeof(longnames[nlong]), pc);
                longopts[nlong].name = longnames[nlong];
                longopts[nlong].has_arg = has_arg;
                longopts[nlong].flag = NULL;
                longopts[nlong].val = val;
                nlong++;
            }
        }
        memset(&longopts[nlong], 0, sizeof(struct option));
        if (g_guest_optind_va) optind = (int)chimera_rt_load(vm, g_guest_optind_va, 4, pc);
        if (g_guest_opterr_va) opterr = (int)chimera_rt_load(vm, g_guest_opterr_va, 4, pc);
        int longidx = 0;
        int rc = getopt_long(g_argc, h_argv, optstr, longopts, &longidx);
        if (g_guest_optind_va) chimera_rt_store(vm, g_guest_optind_va, 4, (uint64_t)(uint32_t)optind, pc);
        if (g_guest_optopt_va) chimera_rt_store(vm, g_guest_optopt_va, 4, (uint64_t)(uint32_t)optopt, pc);
        if (g_guest_optarg_va) {
            uint64_t oa_va = 0;
            if (optarg) {
                for (int i = 0; i < g_argc; i++) {
                    if (optarg >= arg_bufs[i] && optarg < arg_bufs[i] + sizeof(arg_bufs[i])) {
                        oa_va = g_argv_vas[i] + (uint64_t)(optarg - arg_bufs[i]);
                        break;
                    }
                }
            }
            chimera_rt_store(vm, g_guest_optarg_va, 8, oa_va, pc);
        }
        if (a4 != 0 && rc >= 0) chimera_rt_store(vm, a4, 4, (uint64_t)(uint32_t)longidx, pc);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)rc);
        return 1;
    }
    if (strcmp(sym, "strtoimax") == 0 || strcmp(sym, "strtoumax") == 0) {
        char buf[128];
        chimera_rt_copy_cstr(vm, a0, buf, sizeof(buf), pc);
        char *endp = NULL;
        uint64_t val = (strcmp(sym, "strtoimax") == 0)
            ? (uint64_t)strtoll(buf, &endp, (int)a2)
            : (uint64_t)strtoull(buf, &endp, (int)a2);
        if (a1 != 0) {
            uint64_t off = endp ? (uint64_t)(endp - buf) : 0ULL;
            chimera_rt_store(vm, a1, 8, a0 + off, pc);
        }
        sysv_set_ret_u64(vm, val);
        return 1;
    }
    if (strcmp(sym, "fstat") == 0 || strcmp(sym, "stat") == 0 || strcmp(sym, "lstat") == 0 ||
        strcmp(sym, "__fxstat") == 0 || strcmp(sym, "__xstat") == 0 || strcmp(sym, "__lxstat") == 0) {
        struct stat st;
        memset(&st, 0, sizeof(st));
        int rc = -1;
        uint64_t dst_va = 0;
        if (strcmp(sym, "fstat") == 0) {
            rc = fstat((int)a0, &st);
            dst_va = a1;
        } else if (strcmp(sym, "__fxstat") == 0) {
            rc = fstat((int)a1, &st);
            dst_va = a2;
        } else {
            char pathbuf[1024];
            uint64_t pva = (sym[0] == '_') ? a1 : a0;
            dst_va = (sym[0] == '_') ? a2 : a1;
            chimera_rt_copy_cstr(vm, pva, pathbuf, sizeof(pathbuf), pc);
            if (strcmp(sym, "lstat") == 0 || strcmp(sym, "__lxstat") == 0) {
                rc = lstat(pathbuf, &st);
            } else {
                rc = stat(pathbuf, &st);
            }
        }
        if (rc == 0 && dst_va != 0) {
            /* Marshal host struct stat -> x86-64 Linux struct stat (144 bytes). */
            uint8_t xst[144];
            memset(xst, 0, sizeof(xst));
            uint64_t v64;
            uint32_t v32;
            v64 = (uint64_t)st.st_dev;     memcpy(xst + 0,   &v64, 8);
            v64 = (uint64_t)st.st_ino;     memcpy(xst + 8,   &v64, 8);
            v64 = (uint64_t)st.st_nlink;   memcpy(xst + 16,  &v64, 8);
            v32 = (uint32_t)st.st_mode;    memcpy(xst + 24,  &v32, 4);
            v32 = (uint32_t)st.st_uid;     memcpy(xst + 28,  &v32, 4);
            v32 = (uint32_t)st.st_gid;     memcpy(xst + 32,  &v32, 4);
            v64 = (uint64_t)st.st_rdev;    memcpy(xst + 40,  &v64, 8);
            v64 = (uint64_t)st.st_size;    memcpy(xst + 48,  &v64, 8);
            v64 = (uint64_t)st.st_blksize; memcpy(xst + 56,  &v64, 8);
            v64 = (uint64_t)st.st_blocks;  memcpy(xst + 64,  &v64, 8);
            v64 = (uint64_t)st.st_atime;   memcpy(xst + 72,  &v64, 8);
            v64 = (uint64_t)st.st_mtime;   memcpy(xst + 88,  &v64, 8);
            v64 = (uint64_t)st.st_ctime;   memcpy(xst + 104, &v64, 8);
            for (size_t i = 0; i < sizeof(xst); i += 8) {
                uint64_t word = 0;
                memcpy(&word, xst + i, 8);
                chimera_rt_store(vm, dst_va + i, 8, word, pc);
            }
        }
        g_tls_errno = (rc < 0) ? errno : 0;
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)rc);
        return 1;
    }
    if (strcmp(sym, "isatty") == 0) {
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)isatty((int)a0));
        return 1;
    }
    if (strcmp(sym, "getpagesize") == 0) {
        sysv_set_ret_u64(vm, 4096ULL);
        return 1;
    }
    if (strcmp(sym, "sysconf") == 0) {
        long v = sysconf((int)a0);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)v);
        return 1;
    }
    if (strcmp(sym, "ferror_unlocked") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        sysv_set_ret_u64(vm, fp ? (uint64_t)(uint32_t)ferror(fp) : 0ULL);
        return 1;
    }
    if (strcmp(sym, "feof_unlocked") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        sysv_set_ret_u64(vm, fp ? (uint64_t)(uint32_t)feof(fp) : 0ULL);
        return 1;
    }
    if (strcmp(sym, "fflush") == 0 || strcmp(sym, "fflush_unlocked") == 0) {
        FILE *fp = a0 ? resolve_file_handle(a0, NULL) : NULL;
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)fflush(fp));
        return 1;
    }
    if (strcmp(sym, "fileno_unlocked") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        sysv_set_ret_u64(vm, fp ? (uint64_t)(int64_t)fileno(fp) : (uint64_t)(int64_t)-1);
        return 1;
    }
    if (strcmp(sym, "getopt") == 0) {
        int argc_g = (int)a0;
        if (argc_g < 0) argc_g = 0;
        if (argc_g > 64) argc_g = 64;
        char arg_bufs[64][256];
        char *argv_ptrs[65];
        uint64_t argv_vas[64];
        for (int i = 0; i < argc_g; i++) {
            uint64_t p = chimera_rt_load(vm, a1 + (uint64_t)i * 8ULL, 8, pc);
            argv_vas[i] = p;
            chimera_rt_copy_cstr(vm, p, arg_bufs[i], sizeof(arg_bufs[i]), pc);
            argv_ptrs[i] = arg_bufs[i];
        }
        argv_ptrs[argc_g] = NULL;
        char optstr[256];
        chimera_rt_copy_cstr(vm, a2, optstr, sizeof(optstr), pc);
        if (g_guest_optind_va) optind = (int)chimera_rt_load(vm, g_guest_optind_va, 4, pc);
        if (g_guest_opterr_va) opterr = (int)chimera_rt_load(vm, g_guest_opterr_va, 4, pc);
        int rc = getopt(argc_g, argv_ptrs, optstr);
        if (g_guest_optind_va) chimera_rt_store(vm, g_guest_optind_va, 4, (uint64_t)(uint32_t)optind, pc);
        if (g_guest_optopt_va) chimera_rt_store(vm, g_guest_optopt_va, 4, (uint64_t)(uint32_t)optopt, pc);
        if (g_guest_optarg_va) {
            uint64_t oa_va = 0;
            if (optarg) {
                for (int i = 0; i < argc_g; i++) {
                    if (optarg >= arg_bufs[i] && optarg < arg_bufs[i] + sizeof(arg_bufs[i])) {
                        oa_va = argv_vas[i] + (uint64_t)(optarg - arg_bufs[i]);
                        break;
                    }
                }
            }
            chimera_rt_store(vm, g_guest_optarg_va, 8, oa_va, pc);
        }
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)rc);
        return 1;
    }
    if (strcmp(sym, "__tls_get_addr") == 0) {
        uint64_t ti_module = chimera_rt_load(vm, a0, 8, pc);
        uint64_t ti_offset = chimera_rt_load(vm, a0 + 8ULL, 8, pc);
        if (ti_module >= CHIMERA_MAX_DYN_TLS_MODS) {
            chimera_rt_fault(125, pc, "__tls_get_addr module id out of range");
            return 1;
        }
        uint32_t nplugs = (&chimera_plugin_module_count != NULL) ? chimera_plugin_module_count : 0U;
        for (uint32_t i = 0; i < nplugs; i++) {
            if (chimera_plugin_modules[i].tls_modid == ti_module && chimera_plugin_modules[i].tls_va != 0ULL) {
                uint32_t cur_gen = (i < 64U) ? (g_plugin_reload_gen[i] + 1U) : 1U;
                if (t_dyn_tls_blocks[ti_module] == 0ULL || t_dyn_tls_gen[ti_module] != cur_gen) {
                    uint64_t sz = chimera_plugin_modules[i].tls_memsz;
                    if (sz < 4096ULL) sz = 4096ULL;
                    pthread_mutex_lock(&g_atlas_plugin_lock);
                    uint64_t blk = chimera_rt_alloc_arena(vm, sz, 64ULL);
                    uint8_t *dst = chimera_rt_host_ptr(vm, blk, sz, 1, pc);
                    if (dst) {
                        memset(dst, 0, (size_t)sz);
                        uint64_t csz = chimera_plugin_modules[i].tls_memsz;
                        if (csz > 0ULL) {
                            uint8_t *src = chimera_rt_host_ptr(vm, chimera_plugin_modules[i].tls_va, csz, 0, pc);
                            if (src) memcpy(dst, src, (size_t)csz);
                        }
                    }
                    pthread_mutex_unlock(&g_atlas_plugin_lock);
                    t_dyn_tls_blocks[ti_module] = blk;
                    t_dyn_tls_gen[ti_module] = cur_gen;
                }
                sysv_set_ret_u64(vm, t_dyn_tls_blocks[ti_module] + ti_offset);
                return 1;
            }
        }
        if (t_dyn_tls_blocks[ti_module] == 0ULL) {
            pthread_mutex_lock(&g_atlas_plugin_lock);
            uint64_t blk = chimera_rt_alloc_arena(vm, 4096ULL, 64ULL);
            uint8_t *hp = chimera_rt_host_ptr(vm, blk, 4096ULL, 1, pc);
            if (hp) memset(hp, 0, 4096U);
            pthread_mutex_unlock(&g_atlas_plugin_lock);
            t_dyn_tls_blocks[ti_module] = blk;
        }
        sysv_set_ret_u64(vm, t_dyn_tls_blocks[ti_module] + ti_offset);
        return 1;
    }
    if (strcmp(sym, "_dl_find_object") == 0) {
        uint64_t target_addr = a0;
        uint64_t result_va = a1;
        uint32_t nsegs = chimera_rt_seg_count();
        int found = 0;
        for (uint32_t i = 0; i < nsegs; i++) {
            uint64_t sv = 0, sm = 0;
            uint32_t sf = 0;
            if (!chimera_rt_seg_info(i, &sv, &sm, &sf) || sm < 64ULL) continue;
            uint8_t *hdr = chimera_rt_host_ptr(vm, sv, 64ULL, 0, pc);
            if (!hdr) continue;
            if (hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F' || hdr[4] != 2) continue;
            uint64_t e_phoff = 0;
            uint16_t e_phentsize = 0, e_phnum = 0;
            memcpy(&e_phoff, hdr + 32, 8);
            memcpy(&e_phentsize, hdr + 54, 2);
            memcpy(&e_phnum, hdr + 56, 2);
            if (e_phnum == 0 || e_phentsize != 56 || e_phoff + (uint64_t)e_phnum * 56ULL > sm) continue;
            uint64_t min_raw_load = UINT64_MAX;
            uint64_t max_raw_load = 0;
            uint64_t raw_eh_va = 0;
            int has_eh = 0;
            for (uint16_t p_idx = 0; p_idx < e_phnum; p_idx++) {
                uint8_t *ph = chimera_rt_host_ptr(vm, sv + e_phoff + (uint64_t)p_idx * 56ULL, 56ULL, 0, pc);
                if (!ph) break;
                uint32_t p_type = 0;
                uint64_t p_vaddr = 0, p_memsz = 0;
                memcpy(&p_type, ph, 4);
                memcpy(&p_vaddr, ph + 16, 8);
                memcpy(&p_memsz, ph + 40, 8);
                if (p_type == 1U) {
                    if (p_vaddr < min_raw_load) min_raw_load = p_vaddr;
                    if (p_vaddr + p_memsz > max_raw_load) max_raw_load = p_vaddr + p_memsz;
                } else if (p_type == 0x6474e550U) {
                    raw_eh_va = p_vaddr;
                    has_eh = 1;
                }
            }
            if (min_raw_load == UINT64_MAX) continue;
            uint64_t bias = sv - min_raw_load;
            uint64_t map_start = bias + min_raw_load;
            uint64_t map_end = bias + max_raw_load;
            if (target_addr >= map_start && target_addr < map_end) {
                uint8_t *rbuf = chimera_rt_host_ptr(vm, result_va, 64ULL, 1, pc);
                if (rbuf) {
                    memset(rbuf, 0, 64U);
                    uint64_t eh_va = has_eh ? (bias + raw_eh_va) : 0ULL;
                    memcpy(rbuf + 8,  &map_start, 8);
                    memcpy(rbuf + 16, &map_end, 8);
                    memcpy(rbuf + 32, &eh_va, 8);
                }
                found = 1;
                break;
            }
        }
        sysv_set_ret_u64(vm, found ? 0ULL : (uint64_t)(int64_t)-1);
        return 1;
    }
    if (strcmp(sym, "dl_iterate_phdr") == 0) {
        uint64_t cb_pc = a0;
        uint64_t user_data = a1;
        uint32_t nsegs = chimera_rt_seg_count();
        uint64_t info_va = chimera_rt_alloc_arena(vm, 64ULL, 16ULL);
        uint64_t empty_name_va = chimera_rt_alloc_arena(vm, 16ULL, 8ULL);
        chimera_rt_store(vm, empty_name_va, 1, 0, pc);
        int64_t last_rc = 0;
        uint64_t mod_id = 0;
        for (uint32_t i = 0; i < nsegs; i++) {
            uint64_t sv = 0, sm = 0;
            uint32_t sf = 0;
            if (!chimera_rt_seg_info(i, &sv, &sm, &sf) || sm < 64ULL) continue;
            uint8_t *hdr = chimera_rt_host_ptr(vm, sv, 64ULL, 0, pc);
            if (!hdr) continue;
            if (hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F') continue;
            if (hdr[4] != 2) continue; /* ELFCLASS64 */
            uint64_t e_phoff = 0;
            uint16_t e_phentsize = 0, e_phnum = 0;
            memcpy(&e_phoff, hdr + 32, 8);
            memcpy(&e_phentsize, hdr + 54, 2);
            memcpy(&e_phnum, hdr + 56, 2);
            if (e_phnum == 0 || e_phentsize != 56) continue;
            if (e_phoff + (uint64_t)e_phnum * 56ULL > sm) continue;
            /* Determine load bias: seg_vaddr - first PT_LOAD p_vaddr */
            uint64_t min_load_va = UINT64_MAX;
            for (uint16_t p = 0; p < e_phnum; p++) {
                uint8_t *ph = chimera_rt_host_ptr(vm, sv + e_phoff + (uint64_t)p * 56ULL, 56ULL, 0, pc);
                if (!ph) break;
                uint32_t p_type = 0;
                uint64_t p_vaddr = 0;
                memcpy(&p_type, ph, 4);
                memcpy(&p_vaddr, ph + 16, 8);
                if (p_type == 1U && p_vaddr < min_load_va) min_load_va = p_vaddr;
            }
            uint64_t dlpi_addr = (min_load_va == UINT64_MAX) ? sv : (sv - min_load_va);
            mod_id++;
            /* Populate struct dl_phdr_info (x86-64 glibc layout, 64 bytes) */
            uint8_t *ibuf = chimera_rt_host_ptr(vm, info_va, 64ULL, 1, pc);
            if (!ibuf) break;
            memset(ibuf, 0, 64U);
            uint64_t dlpi_phdr = sv + e_phoff;
            memcpy(ibuf + 0,  &dlpi_addr, 8);
            memcpy(ibuf + 8,  &empty_name_va, 8);
            memcpy(ibuf + 16, &dlpi_phdr, 8);
            memcpy(ibuf + 24, &e_phnum, 2);
            memcpy(ibuf + 32, &mod_id, 8);
            memcpy(ibuf + 48, &mod_id, 8);
            uint64_t cb_args[3] = { info_va, 64ULL, user_data };
            last_rc = chimera_guest_call_sysv(vm, cb_pc, 3, cb_args);

            if (last_rc != 0) break;
        }
        sysv_set_ret_u64(vm, (uint64_t)last_rc);
        return 1;
    }
    if (strcmp(sym, "dlopen") == 0) {
        if (a0 == 0) {
            atlas_set_dlerror("dlopen(NULL) main-program handle not supported");
            sysv_set_ret_u64(vm, 0ULL);
            return 1;
        }
        char req[512];
        chimera_rt_copy_cstr(vm, a0, req, sizeof(req), pc);
        const char *req_base = atlas_basename(req);
        uint32_t nmods = (&chimera_plugin_module_count != NULL) ? chimera_plugin_module_count : 0U;
        if (nmods > CHIMERA_MAX_PLUGINS) nmods = CHIMERA_MAX_PLUGINS;
        int found = -1;
        for (uint32_t i = 0; i < nmods; i++) {
            const ChimeraPluginModule *m = &chimera_plugin_modules[i];
            if (m->name && (strcmp(m->name, req) == 0 || strcmp(m->name, req_base) == 0)) {
                found = (int)i;
                break;
            }
            for (uint32_t a = 0; a < m->alias_count; a++) {
                if (m->aliases[a] && (strcmp(m->aliases[a], req) == 0 || strcmp(m->aliases[a], req_base) == 0)) {
                    found = (int)i;
                    break;
                }
            }
            if (found >= 0) break;
        }
        if (found < 0) {
            atlas_set_dlerror("ATLAS fail-closed: unknown or uncompiled guest plugin module");
            sysv_set_ret_u64(vm, 0ULL);
            return 1;
        }
        uint32_t idx = (uint32_t)found;
        pthread_mutex_lock(&g_atlas_plugin_lock);
        uint32_t new_rc = ++g_plugin_refcounts[idx];
        if ((a1 & 0x100ULL) != 0ULL) {
            g_plugin_global[idx] = 1U;
        }
        int run_init = (new_rc == 1U);
        if (run_init && chimera_plugin_sync_writable) {
            const ChimeraPluginModule *m = &chimera_plugin_modules[idx];
            chimera_plugin_sync_writable(m->min_va, m->max_va, m->tls_va, m->tls_memsz, &g_plugin_snaps[idx], &g_plugin_snap_lens[idx], 0);
        }
        pthread_mutex_unlock(&g_atlas_plugin_lock);
        if (run_init) {
            const ChimeraPluginModule *m = &chimera_plugin_modules[idx];
            for (uint32_t k = 0; k < m->init_count; k++) {
                if (m->init_array[k] != 0ULL) {
                    chimera_guest_call_sysv(vm, m->init_array[k], 0, NULL);
                }
            }
        }
        g_dlerror_pending = 0;
        sysv_set_ret_u64(vm, CHIMERA_DL_HANDLE_BASE + (uint64_t)idx);
        return 1;
    }
    if (strcmp(sym, "dlsym") == 0 || strcmp(sym, "dlvsym") == 0) {
        uint32_t nmods = (&chimera_plugin_module_count != NULL) ? chimera_plugin_module_count : 0U;
        if (nmods > CHIMERA_MAX_PLUGINS) nmods = CHIMERA_MAX_PLUGINS;
        char qsym[256];
        char qver[128];
        chimera_rt_copy_cstr(vm, a1, qsym, sizeof(qsym), pc);
        int want_ver = (strcmp(sym, "dlvsym") == 0 && a2 != 0ULL);
        if (want_ver) {
            chimera_rt_copy_cstr(vm, a2, qver, sizeof(qver), pc);
        } else {
            qver[0] = '\0';
        }
        uint64_t found_va = 0ULL;
        if (a0 == 0ULL) {
            /* RTLD_DEFAULT: search ONLY open plugins loaded with RTLD_GLOBAL (namespace isolation) */
            pthread_mutex_lock(&g_atlas_plugin_lock);
            for (uint32_t i = 0; i < nmods && found_va == 0ULL; i++) {
                if (g_plugin_refcounts[i] == 0U || g_plugin_global[i] == 0U) continue;
                const ChimeraPluginModule *m = &chimera_plugin_modules[i];
                for (uint32_t e = 0; e < m->export_count; e++) {
                    const ChimeraPluginExport *ex = &m->exports[e];
                    if (!ex->name || strcmp(ex->name, qsym) != 0) continue;
                    if (want_ver) {
                        if (ex->version && strcmp(ex->version, qver) == 0) { found_va = ex->va; break; }
                    } else {
                        found_va = ex->va; break;
                    }
                }
            }
            pthread_mutex_unlock(&g_atlas_plugin_lock);
            if (found_va == 0ULL) {
                atlas_set_dlerror("dlsym(RTLD_DEFAULT): symbol not in global namespace");
            } else {
                g_dlerror_pending = 0;
            }
            sysv_set_ret_u64(vm, found_va);
            return 1;
        }
        if (a0 < CHIMERA_DL_HANDLE_BASE || (a0 - CHIMERA_DL_HANDLE_BASE) >= (uint64_t)nmods) {
            atlas_set_dlerror("dlsym: invalid plugin handle");
            sysv_set_ret_u64(vm, 0ULL);
            return 1;
        }
        uint32_t idx = (uint32_t)(a0 - CHIMERA_DL_HANDLE_BASE);
        pthread_mutex_lock(&g_atlas_plugin_lock);
        uint32_t cur_rc = g_plugin_refcounts[idx];
        pthread_mutex_unlock(&g_atlas_plugin_lock);
        if (cur_rc == 0U) {
            atlas_set_dlerror("dlsym: plugin module is closed");
            sysv_set_ret_u64(vm, 0ULL);
            return 1;
        }
        const ChimeraPluginModule *m = &chimera_plugin_modules[idx];
        for (uint32_t e = 0; e < m->export_count; e++) {
            const ChimeraPluginExport *ex = &m->exports[e];
            if (!ex->name || strcmp(ex->name, qsym) != 0) continue;
            if (want_ver) {
                if (ex->version && strcmp(ex->version, qver) == 0) {
                    found_va = ex->va;
                    break;
                }
            } else {
                found_va = ex->va;
                break;
            }
        }
        if (found_va == 0ULL) {
            atlas_set_dlerror("dlsym: symbol not found in guest plugin");
        } else {
            g_dlerror_pending = 0;
        }
        sysv_set_ret_u64(vm, found_va);
        return 1;
    }
    if (strcmp(sym, "dlclose") == 0) {
        uint32_t nmods = (&chimera_plugin_module_count != NULL) ? chimera_plugin_module_count : 0U;
        if (nmods > CHIMERA_MAX_PLUGINS) nmods = CHIMERA_MAX_PLUGINS;
        if (a0 < CHIMERA_DL_HANDLE_BASE || (a0 - CHIMERA_DL_HANDLE_BASE) >= (uint64_t)nmods) {
            atlas_set_dlerror("dlclose: invalid plugin handle");
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        uint32_t idx = (uint32_t)(a0 - CHIMERA_DL_HANDLE_BASE);
        pthread_mutex_lock(&g_atlas_plugin_lock);
        if (g_plugin_refcounts[idx] == 0U) {
            pthread_mutex_unlock(&g_atlas_plugin_lock);
            atlas_set_dlerror("dlclose: plugin already closed");
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        uint32_t rem_rc = --g_plugin_refcounts[idx];
        if (rem_rc == 0U) {
            g_plugin_global[idx] = 0U;
        }
        pthread_mutex_unlock(&g_atlas_plugin_lock);
        if (rem_rc == 0U) {
            const ChimeraPluginModule *m = &chimera_plugin_modules[idx];
            for (uint32_t k = m->fini_count; k > 0U; k--) {
                if (m->fini_array[k - 1U] != 0ULL) {
                    chimera_guest_call_sysv(vm, m->fini_array[k - 1U], 0, NULL);
                }
            }
            pthread_mutex_lock(&g_atlas_plugin_lock);
            if (idx < 64U) g_plugin_reload_gen[idx]++;
            if (chimera_plugin_sync_writable) {
                chimera_plugin_sync_writable(m->min_va, m->max_va, m->tls_va, m->tls_memsz, &g_plugin_snaps[idx], &g_plugin_snap_lens[idx], 1);
            }
            pthread_mutex_unlock(&g_atlas_plugin_lock);
        }
        g_dlerror_pending = 0;
        sysv_set_ret_u64(vm, 0ULL);
        return 1;
    }
    if (strcmp(sym, "strstr") == 0) {
        size_t hlen = guest_strlen(vm, a0, CHIMERA_MAX_CSTR_LEN, pc);
        size_t nlen = guest_strlen(vm, a1, CHIMERA_MAX_CSTR_LEN, pc);
        if (nlen == 0) { sysv_set_ret_u64(vm, a0); return 1; }
        const char *h = (const char *)chimera_rt_host_ptr(vm, a0, hlen + 1, 0, pc);
        const char *n = (const char *)chimera_rt_host_ptr(vm, a1, nlen + 1, 0, pc);
        const char *f = strstr(h, n);
        sysv_set_ret_u64(vm, f ? (a0 + (uint64_t)(f - h)) : 0ULL);
        return 1;
    }
#if defined(__GLIBC__)
    if (strcmp(sym, "__fwriting") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        sysv_set_ret_u64(vm, fp ? (uint64_t)(int64_t)__fwriting(fp) : 0ULL);
        return 1;
    }
    if (strcmp(sym, "__freadable") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        sysv_set_ret_u64(vm, fp ? (uint64_t)(int64_t)__freadable(fp) : 0ULL);
        return 1;
    }
    if (strcmp(sym, "__fwritable") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        sysv_set_ret_u64(vm, fp ? (uint64_t)(int64_t)__fwritable(fp) : 0ULL);
        return 1;
    }
    if (strcmp(sym, "__fpending") == 0) {
        FILE *fp = resolve_file_handle(a0, NULL);
        sysv_set_ret_u64(vm, fp ? (uint64_t)__fpending(fp) : 0ULL);
        return 1;
    }
#endif
    if (strcmp(sym, "__fsetlocking") == 0) {
        sysv_set_ret_u64(vm, 1ULL); /* FSETLOCKING_INTERNAL */
        return 1;
    }
    if (strcmp(sym, "__getdelim") == 0 || strcmp(sym, "getdelim") == 0 || strcmp(sym, "getline") == 0) {
        int is_getline = (strcmp(sym, "getline") == 0);
        uint64_t lineptr_va = a0;
        uint64_t n_va = a1;
        int delim = is_getline ? '\n' : (int)(int32_t)a2;
        uint64_t fp_va = is_getline ? a2 : a3;
        FILE *fp = resolve_file_handle(fp_va, NULL);
        if (!fp || lineptr_va == 0ULL || n_va == 0ULL) {
            g_errno_slot = EINVAL;
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        char *hbuf = NULL;
        size_t hcap = 0;
        ssize_t nread = getdelim(&hbuf, &hcap, delim, fp);
        if (nread < 0) {
            free(hbuf);
            if (ferror(fp)) g_errno_slot = errno;
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        uint64_t cur_ptr = 0, cur_cap = 0;
        memcpy(&cur_ptr, chimera_rt_host_ptr(vm, lineptr_va, 8, 0, pc), 8);
        memcpy(&cur_cap, chimera_rt_host_ptr(vm, n_va, 8, 0, pc), 8);
        uint64_t need = (uint64_t)nread + 1ULL;
        if (cur_ptr == 0ULL || cur_cap < need) {
            uint64_t new_cap = need < 128ULL ? 128ULL : need;
            uint64_t new_ptr = cur_ptr ? heap_realloc(vm, cur_ptr, new_cap, pc) : heap_malloc(vm, new_cap);
            if (new_ptr == 0ULL) {
                free(hbuf);
                g_errno_slot = ENOMEM;
                sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
                return 1;
            }
            cur_ptr = new_ptr;
            cur_cap = new_cap;
            memcpy(chimera_rt_host_ptr(vm, lineptr_va, 8, 1, pc), &cur_ptr, 8);
            memcpy(chimera_rt_host_ptr(vm, n_va, 8, 1, pc), &cur_cap, 8);
        }
        uint8_t *dst = chimera_rt_host_ptr(vm, cur_ptr, need, 1, pc);
        memcpy(dst, hbuf, (size_t)nread);
        dst[nread] = 0;
        free(hbuf);
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)nread);
        return 1;
    }
    if (strcmp(sym, "access") == 0 || strcmp(sym, "faccessat") == 0) {
        int is_at = (strcmp(sym, "faccessat") == 0);
        int64_t dirfd = is_at ? (int64_t)(int32_t)a0 : -100;
        uint64_t path_va = is_at ? a1 : a0;
        int mode = (int)((is_at ? a2 : a1) & 7ULL);
        if (!chimera_rt_vfs_access) {
            g_errno_slot = EACCES;
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
            return 1;
        }
        int64_t rc = chimera_rt_vfs_access(vm, dirfd, path_va, mode, pc);
        if (rc < 0) {
            g_errno_slot = (int)(-rc);
            sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
        } else {
            sysv_set_ret_u64(vm, 0ULL);
        }
        return 1;
    }
    if (strcmp(sym, "statfs") == 0 || strcmp(sym, "statfs64") == 0 || strcmp(sym, "fstatfs") == 0) {
        errno = ENOENT;
        sysv_set_ret_u64(vm, (uint64_t)(int64_t)-1);
        return 1;
    }
    if (strcmp(sym, "dlerror") == 0) {
        if (!g_dlerror_pending) {
            sysv_set_ret_u64(vm, 0ULL);
            return 1;
        }
        g_dlerror_pending = 0;
        if (g_dlerror_guest_va == 0ULL) {
            g_dlerror_guest_va = chimera_rt_alloc_arena(vm, sizeof(g_dlerror_msg), 8);
        }
        uint8_t *hp = chimera_rt_host_ptr(vm, g_dlerror_guest_va, sizeof(g_dlerror_msg), 1, pc);
        if (hp) {
            memcpy(hp, g_dlerror_msg, sizeof(g_dlerror_msg));
        }
        sysv_set_ret_u64(vm, g_dlerror_guest_va);
        return 1;
    }
    if (strcmp(sym, "__cxa_thread_atexit_impl") == 0) {
        sysv_set_ret_u64(vm, 0ULL);
        return 1;
    }
    if (strcmp(sym, "secure_getenv") == 0) {
        char key[256];
        chimera_rt_copy_cstr(vm, a0, key, sizeof(key), pc);
        const char *val = getenv(key);
        if (!val) {
            sysv_set_ret_u64(vm, 0ULL);
        } else {
            size_t n = strlen(val) + 1;
            uint64_t gv = chimera_rt_alloc_arena(vm, n, 8);
            uint8_t *hp = chimera_rt_host_ptr(vm, gv, n, 1, pc);
            if (hp) memcpy(hp, val, n);
            sysv_set_ret_u64(vm, gv);
        }
        return 1;
    }
    if (strcmp(sym, "__stack_chk_fail") == 0 || strcmp(sym, "abort") == 0) {
        chimera_rt_fault(125, pc, sym);
        return 1;
    }

    return 0;
}

__attribute__((weak)) int chimera_typed_ffi_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out) { (void)vm; (void)stub; (void)pc; (void)next_pc_out; return 0; }

int chimera_host_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out) {
    if (!vm || !stub || !stub->symbol || !next_pc_out) {
        return 0;
    }
    const char *lib = stub->library ? stub->library : "";
    chimera_stub_trace_log(lib, stub->symbol);
    if (stub->abi == CHIMERA_ABI_AAPCS64) {
        if (strncmp(lib, "libvulkan", 9) == 0) {
            return chimera_vulkan_thunk(vm, stub, pc, next_pc_out);
        }
        ensure_stdio_table();
        int prev_abi = g_chimera_cur_abi_aapcs64;
        g_chimera_cur_abi_aapcs64 = 1;
        uint64_t sp_at_entry = vm->regs[31][0];
        int ok = dispatch_libc_or_libm(vm, stub->symbol, sp_at_entry, pc);
        g_chimera_cur_abi_aapcs64 = prev_abi;
        if (!ok) return 0;
        *next_pc_out = vm->exit_requested ? CHIMERA_CALLBACK_RET_PC : vm->regs[30][0];
        return 1;
    }
    if (stub->abi != CHIMERA_ABI_SYSV) {
        return 0;
    }
    if (strncmp(lib, "libSDL2", 7) == 0) {
        return chimera_sdl2_thunk(vm, stub, pc, next_pc_out);
    }
    if (strncmp(lib, "libvulkan", 9) == 0) {
        return chimera_vulkan_thunk(vm, stub, pc, next_pc_out);
    }
    if (chimera_typed_ffi_thunk(vm, stub, pc, next_pc_out)) {
        return 1;
    }

    ensure_stdio_table();
    uint64_t rsp_at_entry = vm->regs[CHIMERA_REG_RSP][0];
    if (!dispatch_libc_or_libm(vm, stub->symbol, rsp_at_entry, pc)) {
        return 0;
    }
    if (!vm->exit_requested) {
        *next_pc_out = chimera_rt_pop64(vm, CHIMERA_REG_RSP, pc);
    } else {
        *next_pc_out = CHIMERA_CALLBACK_RET_PC;
    }
    return 1;
}
