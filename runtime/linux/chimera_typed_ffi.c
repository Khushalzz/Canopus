/* ATLAS Milestone 3: Explicit Typed Host-Native FFI Bridge (Allowlist + Checked Buffers + TLS-Preserving Callbacks).
 *
 * Security & correctness invariants:
 * - Only explicitly allowlisted (soname, symbol, abi, signature) entries from
 *   CANOPUS_TYPED_FFI_MANIFEST are admitted. Unlisted symbols or unsupported ABIs
 *   fail closed (return 0 -> exit 124).
 * - Guest buffer pointers are validated through AEGIS chimera_rt_host_ptr() with
 *   exact length and read/write permission checks before invoking the host DSO.
 * - Host-to-guest callbacks dispatch back into translated native guest code via
 *   chimera_guest_call_sysv() with full ChimeraVm state and per-thread fs_base TLS
 *   preserved. Never interprets guest machine code.
 */
#define _POSIX_C_SOURCE 200809L

#include "chimera_vm.h"

#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CANOPUS_FFI_MAX_RULES 64

typedef struct {
    char  soname[96];
    char  symbol[96];
    char  abi[32];
    char  sig[64];
    char  host_path[256];
    void *dl_handle;
    void *fn_ptr;
} TypedFfiRule;

static TypedFfiRule g_ffi_rules[CANOPUS_FFI_MAX_RULES];
static int          g_ffi_rule_count = 0;
static int          g_ffi_loaded = 0;

static void ffi_load_manifest_once(void) {
    if (g_ffi_loaded) return;
    g_ffi_loaded = 1;
    const char *path = getenv("CANOPUS_TYPED_FFI_MANIFEST");
    if (!path || !path[0]) return;
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[640];
    while (fgets(line, sizeof(line), f) && g_ffi_rule_count < CANOPUS_FFI_MAX_RULES) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0 || line[0] == '#') continue;
        char *p1 = strchr(line, '|');
        if (!p1) continue;
        *p1++ = '\0';
        char *p2 = strchr(p1, '|');
        if (!p2) continue;
        *p2++ = '\0';
        char *p3 = strchr(p2, '|');
        if (!p3) continue;
        *p3++ = '\0';
        char *p4 = strchr(p3, '|');
        if (!p4) continue;
        *p4++ = '\0';

        TypedFfiRule *r = &g_ffi_rules[g_ffi_rule_count++];
        memset(r, 0, sizeof(*r));
        snprintf(r->soname, sizeof(r->soname), "%s", line);
        snprintf(r->symbol, sizeof(r->symbol), "%s", p1);
        snprintf(r->abi, sizeof(r->abi), "%s", p2);
        snprintf(r->sig, sizeof(r->sig), "%s", p3);
        snprintf(r->host_path, sizeof(r->host_path), "%s", p4);
    }
    fclose(f);
}

static TypedFfiRule *ffi_find_rule(const char *soname, const char *symbol) {
    ffi_load_manifest_once();
    for (int i = 0; i < g_ffi_rule_count; i++) {
        TypedFfiRule *r = &g_ffi_rules[i];
        if (strcmp(r->symbol, symbol) == 0 &&
            (r->soname[0] == '*' || strcmp(r->soname, soname) == 0)) {
            return r;
        }
    }
    return NULL;
}

static void *ffi_resolve_host_fn(TypedFfiRule *r) {
    if (r->fn_ptr) return r->fn_ptr;
    if (!r->dl_handle) {
        r->dl_handle = dlopen(r->host_path, RTLD_NOW | RTLD_LOCAL);
        if (!r->dl_handle) {
            fprintf(stderr, "CHIMERA typed-ffi: dlopen(%s) failed: %s\n", r->host_path, dlerror());
            return NULL;
        }
    }
    r->fn_ptr = dlsym(r->dl_handle, r->symbol);
    if (!r->fn_ptr) {
        fprintf(stderr, "CHIMERA typed-ffi: dlsym(%s) failed: %s\n", r->symbol, dlerror());
    }
    return r->fn_ptr;
}

/* Thread-local guest callback context so host-native DSO callbacks preserve
 * ChimeraVm state and per-thread fs_base TLS cleanly without any interpreter. */
typedef struct {
    ChimeraVm *vm;
    uint64_t   guest_cb_pc;
} FfiCallbackSlot;

static _Thread_local FfiCallbackSlot g_tls_cb = { NULL, 0 };

static uint64_t canopus_ffi_cb_trampoline(uint64_t val, void *ctx_opaque) {
    if (!g_tls_cb.vm || g_tls_cb.guest_cb_pc == 0) return 0ULL;
    uint64_t args[2] = { val, (uint64_t)(uintptr_t)ctx_opaque };
    return (uint64_t)chimera_guest_call_sysv(g_tls_cb.vm, g_tls_cb.guest_cb_pc, 2, args);
}

static double vm_read_xmm0_f64(const ChimeraVm *vm) {
    double d = 0.0;
    memcpy(&d, vm->vregs[0], sizeof(d));
    return d;
}

static double vm_read_xmm1_f64(const ChimeraVm *vm) {
    double d = 0.0;
    memcpy(&d, vm->vregs[1], sizeof(d));
    return d;
}

static void vm_write_xmm0_f64(ChimeraVm *vm, double d) {
    memset(vm->vregs[0], 0, sizeof(vm->vregs[0]));
    memcpy(vm->vregs[0], &d, sizeof(d));
}

typedef uint64_t (*HostComputeCbFn)(
    uint64_t a,
    uint64_t b,
    double scale,
    uint8_t *buf,
    size_t len,
    uint64_t (*cb)(uint64_t, void *),
    void *ctx
);
typedef double (*HostF64BinFn)(double x, double y);
typedef uint64_t (*HostBufRoFn)(const uint8_t *buf, size_t len);

int chimera_typed_ffi_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out) {
    if (!vm || !stub || !stub->symbol || !next_pc_out) return 0;
    const char *lib = stub->library ? stub->library : "";
    TypedFfiRule *rule = ffi_find_rule(lib, stub->symbol);
    if (!rule) {
        return 0; /* Not allowlisted -> fail closed */
    }
    if (strcmp(rule->abi, "sysv_amd64") != 0) {
        fprintf(stderr, "CHIMERA typed-ffi: rejected unsupported ABI '%s' for %s\n", rule->abi, stub->symbol);
        return 0;
    }
    void *fn = ffi_resolve_host_fn(rule);
    if (!fn) return 0;

    if (strcmp(rule->sig, "u64(u64,u64,f64,buf_rw,len,cb_u64_u64_ctx,ctx)") == 0) {
        uint64_t a         = vm->regs[CHIMERA_REG_RDI][0];
        uint64_t b         = vm->regs[CHIMERA_REG_RSI][0];
        double   scale     = vm_read_xmm0_f64(vm);
        uint64_t buf_va    = vm->regs[CHIMERA_REG_RDX][0];
        uint64_t buf_len   = vm->regs[CHIMERA_REG_RCX][0];
        uint64_t cb_pc     = vm->regs[CHIMERA_REG_R8][0];
        uint64_t ctx_va    = vm->regs[CHIMERA_REG_R9][0];
        if (buf_len == 0 || buf_len > (16ULL * 1024ULL * 1024ULL)) {
            chimera_rt_fault(125, pc, "typed-ffi invalid buffer length");
        }
        /* AEGIS-checked writable guest pointer (rejects unmapped or PROT_READ pages with exit 125) */
        uint8_t *host_buf = chimera_rt_host_ptr(vm, buf_va, buf_len, 1, pc);

        FfiCallbackSlot prev = g_tls_cb;
        g_tls_cb.vm = vm;
        g_tls_cb.guest_cb_pc = cb_pc;

        HostComputeCbFn host_fn = (HostComputeCbFn)fn;
        uint64_t ret = host_fn(
            a, b, scale, host_buf, (size_t)buf_len,
            cb_pc ? canopus_ffi_cb_trampoline : NULL,
            (void *)(uintptr_t)ctx_va
        );

        g_tls_cb = prev;
        vm->regs[CHIMERA_REG_RAX][0] = ret;
        vm->regs[CHIMERA_REG_RAX][1] = ~0ULL;
    } else if (strcmp(rule->sig, "f64(f64,f64)") == 0) {
        double x = vm_read_xmm0_f64(vm);
        double y = vm_read_xmm1_f64(vm);
        HostF64BinFn host_fn = (HostF64BinFn)fn;
        vm_write_xmm0_f64(vm, host_fn(x, y));
    } else if (strcmp(rule->sig, "u64(buf_ro,len)") == 0) {
        uint64_t buf_va  = vm->regs[CHIMERA_REG_RDI][0];
        uint64_t buf_len = vm->regs[CHIMERA_REG_RSI][0];
        if (buf_len == 0 || buf_len > (16ULL * 1024ULL * 1024ULL)) {
            chimera_rt_fault(125, pc, "typed-ffi invalid buffer length");
        }
        const uint8_t *host_buf = chimera_rt_host_ptr(vm, buf_va, buf_len, 0, pc);
        HostBufRoFn host_fn = (HostBufRoFn)fn;
        vm->regs[CHIMERA_REG_RAX][0] = host_fn(host_buf, (size_t)buf_len);
        vm->regs[CHIMERA_REG_RAX][1] = ~0ULL;
    } else {
        fprintf(stderr, "CHIMERA typed-ffi: rejected unsupported signature '%s' for %s\n", rule->sig, stub->symbol);
        return 0;
    }

    if (!vm->exit_requested) {
        *next_pc_out = chimera_rt_pop64(vm, CHIMERA_REG_RSP, pc);
    } else {
        *next_pc_out = CHIMERA_CALLBACK_RET_PC;
    }
    return 1;
}
