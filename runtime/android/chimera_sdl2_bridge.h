/* Canopus v2.4-v2.8 Android SDL2 & SDL2_mixer native bridge header.
 *
 * Bridges both SysV AMD64 (ELF) and Microsoft x64 (PE32+) guest calls to
 * native ARM64 libSDL2.so (release-2.32.2) and libSDL2_mixer.so (release-2.8.1).
 */
#ifndef CHIMERA_SDL2_BRIDGE_H
#define CHIMERA_SDL2_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#include "chimera_vm.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CHIMERA_SDL2_CTX_MAGIC 0x43485332U /* "CHS2" */

/* Region tags for chimera_rt_register_host_region diagnostics. */
#define CHIMERA_TAG_SDL_SURFACE  0x5301U
#define CHIMERA_TAG_SDL_FORMAT   0x5302U
#define CHIMERA_TAG_SDL_PALETTE  0x5303U
#define CHIMERA_TAG_SDL_COLORS   0x5304U
#define CHIMERA_TAG_SDL_PIXELS   0x5305U
#define CHIMERA_TAG_SDL_RWOPS    0x5306U
#define CHIMERA_TAG_SDL_WAVBUF   0x5307U
#define CHIMERA_TAG_SDL_HOSTBUF  0x5308U

typedef struct ChimeraSdl2Ctx ChimeraSdl2Ctx;

/* Runtime helper vtable used when building libcanopus_host.so standalone
 * (-DCHIMERA_SDL2_DYNAMIC_RT) so it has zero unresolved chimera_rt_* symbols. */
typedef struct {
    uint64_t (*pop64)(ChimeraVm *vm, uint64_t reg_idx, uint64_t pc);
    uint64_t (*load)(ChimeraVm *vm, uint64_t addr, uint64_t size, uint64_t pc);
    uint64_t (*shadow_pop)(ChimeraVm *vm, uint64_t expected_sp, uint64_t pc);
    int      (*register_host_region)(ChimeraVm *vm, uint64_t base, uint64_t len, uint8_t flags, uint16_t tag);
    void     (*unregister_host_region)(ChimeraVm *vm, uint64_t base);
    uint8_t *(*host_ptr)(ChimeraVm *vm, uint64_t addr, uint64_t len, int write, uint64_t pc);
    uint64_t (*alloc_arena)(ChimeraVm *vm, uint64_t size, uint64_t align);
    char    *(*copy_cstr)(ChimeraVm *vm, uint64_t addr, char *dst, size_t max_len, uint64_t pc);
    int64_t  (*guest_call_sysv)(ChimeraVm *vm, uint64_t fn_pc, int nargs, const uint64_t *args);
    int64_t  (*guest_call_win64)(ChimeraVm *vm, uint64_t fn_pc, int nargs, const uint64_t *args);
} ChimeraSdl2RtOps;

ChimeraSdl2Ctx *chimera_sdl2_ctx_create(const char *asset_dir);
void            chimera_sdl2_ctx_destroy(ChimeraSdl2Ctx *ctx);
void            chimera_sdl2_set_asset_dir(ChimeraSdl2Ctx *ctx, const char *asset_dir);

/* Bind runtime helpers from a dlopen()'d libcanopus_guest.so handle when
 * compiled with -DCHIMERA_SDL2_DYNAMIC_RT. No-op in direct-link mode. */
int             chimera_sdl2_bind_guest(ChimeraSdl2Ctx *ctx, void *guest_dl_handle);
void            chimera_sdl2_bind_ops(ChimeraSdl2Ctx *ctx, const ChimeraSdl2RtOps *ops);

/* Drain any callback-driven audio devices on the guest thread via the active
 * guest ABI (SysV or Win64), feeding lock-protected ring buffers consumed by
 * SDL2's AAudio/OpenSLES audio thread. Safe to call frequently. */
void            chimera_sdl2_pump_audio(ChimeraVm *vm);

/* Main ABI-aware SDL2 & SDL2_mixer thunk entry point (SysV AMD64 and Win64).
 * Returns 1 if stub->symbol was handled (writing return PC to *next_pc_out),
 * or 0 if the symbol is not an implemented SDL2 / SDL2_mixer bridge entry. */
int             chimera_sdl2_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out);

/* Returns 1 if symbol name matches one of the bridged SDL2 or SDL2_mixer functions. */
int             chimera_sdl2_has_symbol(const char *symbol);

#ifdef __cplusplus
}
#endif

#endif /* CHIMERA_SDL2_BRIDGE_H */
