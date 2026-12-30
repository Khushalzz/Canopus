/* Shared ChimeraVm ABI header for Cranelift AOT AArch64 runtime & native bridges.
 *
 * Byte offsets MUST match `rust/crates/chimera-codegen/src/cranelift_rt.rs`.
 */
#ifndef CHIMERA_VM_H
#define CHIMERA_VM_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CHIMERA_ARENA_BASE       0x0000600000000000ULL
#define CHIMERA_ARENA_SIZE       (512U * 1024U * 1024U)
#define CHIMERA_SHADOW_MAX       4096U
#define CHIMERA_HOST_REGIONS_MAX 16384U

#define CHIMERA_WIN32_STUB_BASE  0x0000000070000000ULL
#define CHIMERA_WIN32_STUB_END   0x0000000070100000ULL
#define CHIMERA_LINUX_STUB_BASE  0x0000000071000000ULL
#define CHIMERA_LINUX_STUB_END   0x0000000071100000ULL
#define CHIMERA_STUB_STRIDE      0x10ULL
#define CHIMERA_CALLBACK_RET_PC  0x000000007FFFFF00ULL

#define CHIMERA_PF_X 1U
#define CHIMERA_PF_W 2U
#define CHIMERA_PF_R 4U

#define CHIMERA_ABI_SYSV  0U
#define CHIMERA_ABI_WIN64 1U
#define CHIMERA_ABI_AAPCS64 2U

/* Guest register indices match cranelift_backend.rs declaration order (rax=0..r15=15). */
enum {
    CHIMERA_REG_RAX = 0,
    CHIMERA_REG_RCX = 1,
    CHIMERA_REG_RDX = 2,
    CHIMERA_REG_RBX = 3,
    CHIMERA_REG_RSP = 4,
    CHIMERA_REG_RBP = 5,
    CHIMERA_REG_RSI = 6,
    CHIMERA_REG_RDI = 7,
    CHIMERA_REG_R8  = 8,
    CHIMERA_REG_R9  = 9,
    CHIMERA_REG_R10 = 10,
    CHIMERA_REG_R11 = 11,
    CHIMERA_REG_R12 = 12,
    CHIMERA_REG_R13 = 13,
    CHIMERA_REG_R14 = 14,
    CHIMERA_REG_R15 = 15
};

typedef struct {
    uint64_t base;
    uint64_t len;
    uint8_t  flags; /* CHIMERA_PF_R | CHIMERA_PF_W | CHIMERA_PF_X */
    uint8_t  active;
    uint16_t tag;
    uint32_t _pad;
} ChimeraHostRegion;

typedef struct {
    uint64_t stub_va;
    uint8_t  abi;        /* CHIMERA_ABI_SYSV or CHIMERA_ABI_WIN64 */
    uint8_t  arg_count;
    uint8_t  fp_args;
    uint8_t  has_fp_ret;
    const char *library;
    const char *symbol;
} ChimeraExtStub;

typedef struct {
    uint64_t regs[64][2];       /* offset 0:    [value, defined_mask] */
    uint8_t  flags[6][2];       /* offset 1024: [value, defined] */
    uint8_t  _flag_pad[4];      /* offset 1036 */
    uint8_t  vregs[32][32];     /* offset 1040: 256-bit YMM/XMM registers */
    uint64_t fs_base;           /* offset 2064 */
    uint64_t gs_base;           /* offset 2072 */
    uint32_t mxcsr;             /* offset 2080 */
    uint32_t _mxcsr_pad;
    uint64_t shadow_pc[CHIMERA_SHADOW_MAX];
    uint64_t shadow_sp[CHIMERA_SHADOW_MAX];
    uint64_t shadow_len;
    uint64_t arena_used;
    uint8_t *arena_mem;
    uint64_t output_bytes;
    uint64_t brk_base;
    uint64_t brk_cur;
    int      guest_fds[16];
    /* Extended bridge state for dynamic Linux / Win32 / SDL2 / GPU runtimes */
    ChimeraHostRegion host_regions[CHIMERA_HOST_REGIONS_MAX];
    uint32_t host_region_count;
    uint32_t exit_requested;
    int64_t  exit_code;
    uint64_t stub_count;
    const ChimeraExtStub *stubs;
    void    *bridge_ctx;        /* opaque per-runtime context (SDL2 / Win32 / GPU) */
    uint64_t host_stdin_va;
    uint64_t host_stdout_va;
    uint64_t host_stderr_va;
} ChimeraVm;

/* Core runtime helpers provided by cranelift_rt.c */
void     chimera_rt_fault(int64_t code, uint64_t pc, const char *msg);
uint64_t chimera_rt_load(ChimeraVm *vm, uint64_t addr, uint64_t size, uint64_t pc);
void     chimera_rt_store(ChimeraVm *vm, uint64_t addr, uint64_t size, uint64_t val, uint64_t pc);
uint64_t chimera_rt_pop64(ChimeraVm *vm, uint64_t reg_idx, uint64_t pc);
void     chimera_rt_push64(ChimeraVm *vm, uint64_t reg_idx, uint64_t val, uint64_t pc);
int      chimera_rt_register_host_region(ChimeraVm *vm, uint64_t base, uint64_t len, uint8_t flags, uint16_t tag);
void     chimera_rt_unregister_host_region(ChimeraVm *vm, uint64_t base);
uint8_t *chimera_rt_host_ptr(ChimeraVm *vm, uint64_t addr, uint64_t len, int write, uint64_t pc);
uint8_t *chimera_rt_try_host_ptr(ChimeraVm *vm, uint64_t addr, uint64_t len, int write);
uint64_t chimera_rt_alloc_arena(ChimeraVm *vm, uint64_t size, uint64_t align);
char    *chimera_rt_copy_cstr(ChimeraVm *vm, uint64_t addr, char *dst, size_t max_len, uint64_t pc);
uint32_t chimera_rt_seg_count(void);
int      chimera_rt_seg_info(uint32_t idx, uint64_t *vaddr_out, uint64_t *memsz_out, uint32_t *flags_out);

/* Guest entrypoints emitted by Cranelift AOT backend */
int64_t  chimera_guest_main(ChimeraVm *vm);
int64_t  chimera_guest_enter(ChimeraVm *vm, uint64_t start_pc);

/* Optional native bridge hook implemented by linux/win32/sdl2/gpu runtimes.
 * Returns 1 if handled (writing return PC to *next_pc_out), 0 if unknown. */
int      chimera_host_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out);

/* Re-entrant callback helper for native bridges (qsort, atexit, SDL audio, WNDPROC). */
int64_t  chimera_guest_call_sysv(ChimeraVm *vm, uint64_t fn_pc, int nargs, const uint64_t *args);
int64_t  chimera_guest_call_win64(ChimeraVm *vm, uint64_t fn_pc, int nargs, const uint64_t *args);

#ifdef __cplusplus
}
#endif

#endif /* CHIMERA_VM_H */
