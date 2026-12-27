# Canopus v2.2–v2.5 Shared ABI & Runtime Contract

This contract coordinates parallel work across Linux dynamic linking, Windows PE32+/Win32, Android SDL2 APK packaging, and Vulkan/DXBC graphics tracks without rewriting shared compiler boundaries.

## 1. Unified Stub & Guest Address Space

| Range | Purpose | Calling Convention |
|---|---|---|
| `0x0400_0000`–`0x0FFF_FFFF` | Relocated guest-to-guest shared libraries (`.so` / `.dll` lifted by Canopus to native ARM64) | Guest native (`SysV` or `Win64`) |
| `0x7000_0000`–`0x7007_FFFF` | Win32 / UCRT / MSVCRT / DXGI / D3D11 / XAudio2 IAT stubs (stride `0x10`) | `Win64` (`rcx, rdx, r8, r9`, `xmm0..xmm3`, 32B shadow space) |
| `0x7008_0000`–`0x700F_FFFF` | Reserved Win32 dynamic DLL symbol stubs (stride `0x10`) | `Win64` | 
| `0x7100_0000`–`0x710F_FFFF` | Linux dynamic ELF PLT/GOT native bridge stubs (`libc`, `libm`, `pthread`, `SDL2`, `vulkan`; stride `0x10`) | `SysV AMD64` (`rdi, rsi, rdx, rcx, r8, r9`, `xmm0..xmm7`) |
| `0x7FFF_FF00` | Sentinel return PC for re-entrant host-to-guest callbacks (`chimera_guest_call`) | Runtime trap return |

Unregistered stub VAs fail closed (`exit 124`). Unmapped guest memory accesses fail closed (`exit 125`).

## 2. `ChimeraVm` Layout (`rust/crates/chimera-codegen/include/chimera_vm.h`)

Offsets shared verbatim between Cranelift IR and C runtime bridges:
- `0`: `uint64_t regs[64][2]` (`[value, defined_mask]`)
- `1024`: `uint8_t flags[6][2]` + 4 pad bytes
- `1040`: `uint8_t vregs[32][32]` (256-bit YMM/XMM)
- `2064`: `uint64_t fs_base` (Linux TLS)
- `2072`: `uint64_t gs_base` (Windows TEB/PEB)
- `2080`: `uint32_t mxcsr`

Native bridges may register explicitly bounded host-backed structs (e.g., `SDL_Surface`, `SDL_PixelFormat`, `SDL_GetKeyboardState` buffer, `FILE*` shims, TEB/PEB pages) via `chimera_rt_register_host_region(vm, ptr, len, flags)`. Guest reads/writes outside segments, stack, arena, and registered regions fail closed.

## 3. Shared IR Extensions (Backwards-Compatible `#[serde(default)]`)

`chimera_ir::Program` carries optional metadata:
- `external_stubs: Vec<ExternalStub>` (`stub_va`, `abi`: `"sysv"` | `"win64"`, `library`, `symbol`, `arg_count`, `fp_args`, `has_fp_ret`)
- `guest_imports: Vec<GuestGlobalImport>` (e.g., `R_X86_64_COPY` symbols such as `stderr`/`stdout`/`stdin` initialized before entry)
- `init_array: Vec<u64>` (guest constructors invoked before `main`)

## 4. Re-Entrant Execution & Library Linking

- `chimera_guest_main(ChimeraVm *vm)` executes from `program.entry.pc`.
- `chimera_guest_enter(ChimeraVm *vm, uint64_t start_pc)` dispatches into any lifted basic-block PC (used by `__libc_start_main`, `qsort`, `atexit`, `SDL_AudioSpec.callback`, `WNDPROC`, `DllMain`).
- `chimera_host_thunk(ChimeraVm *vm, uint64_t stub_va, uint64_t pc)` returns the next guest PC (usually popped return address) after marshalling arguments and writing return values to `rax`/`xmm0`.
- Android APK target links `libcanopus_guest.so` with `-shared -fPIC -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack` exporting `canopus_guest_run(int argc, char **argv)`.

## 5. External Component Reuse & Attribution

- `weizhiao/Relink` (`MIT/Apache-2.0`): reference design for ELF dynamic loading, relocation planning, and TLS layout (ported cleanly to Rust 1.88 / edition 2021).
- `libsdl-org/SDL` (`release-2.32.2`, `zlib`): native ARM64 `libSDL2.so` and Android `SDLActivity`.
- `KhronosGroup/SPIRV-Tools` (`Apache-2.0`): `spirv-val` / `spirv-opt` verification for translated DXBC shaders.
- `jakebesworth/SDL2-Game` (`MIT`): independently sourced precompiled x86-64 Linux ELF (`star`) + BMP assets for end-to-end APK verification.
