# Canopus v2.2–v2.5 Sprint Recovery & Integration Status

Branch: `develop/v2.5-integration` (base `main` @ `7e8ceeb`; `main` untouched). All 4 specialist branches are merged into `develop/v2.5-integration`.

## Merged Milestones

| Branch | Commit | Status | Evidence |
|---|---|---|---|
| `develop/v2.5-integration` | `a84729e` | Merged/Pushed | Shared ABI (`docs/v2/V25-SHARED-ABI.md`, `chimera_vm.h`), `ExternalStub`/`GuestGlobalImport`/`init_array`, `chimera_guest_enter`, stub dispatch, `LinkOptions` |
| `develop/v2.5-integration` | `14b5811` | Merged/Pushed | Scalar SSE/SSE2 f32/f64, `imul`/`idiv`/`neg`/`not`/shifts, `rep stos`, `repz ret`, `CallRipMem`, `guest_imports` (6/6 `cranelift_e2e` QEMU) |
| `track/android-sdl2` | `2d1a7dd` | Merged | Official `libSDL2.so` (`release-2.32.2`, 16 KiB aligned), 42-symbol SDL2+audio bridge, `CanopusGameActivity` touch overlay, `tools/v2/build_star_apk.py` |
| `track/linux-dyn` | `745098a` | Merged | Relink-inspired `dyn_elf.rs` + `chimera_linux_dyn.c` (15/15 `chimera-lift` tests, `star` 49 PLT + `stderr` + guest `.so` reloc) |
| `track/win32-pe` | `829bca7` | Merged (`4285c0d`) | Typed `win32_meta.rs`, `pe_loader.rs` (reloc/`.pdata`/TLS/guest DLL), `chimera_win32_rt.c` (114/114 Lua PE32+ imports resolved fail-closed; `verify_win32_pe_v22.py` passing) |
| `develop/v2.5-integration` | `e2a9811`, `1ebdae7` | **Live on `ZD2224M2ZX`!** | Pure-Rust `chimera-compile` translated unmodified x86-64 `star` ELF -> ARM64 `libcanopus_guest.so` (467 Cranelift blocks, 0 traps) -> signed 16 KiB APK (`canopus-star-arm64.apk`): **Score 0 -> 2, Pause displayed, 0 faults after 25s** (`evidence/v2/star-android/`) |
| `track/gpu-vulkan` | `18bf017` | Merged (`9207c84`) | `chimera-shader` DXBC SM5 -> SPIR-V 1.3 (`spirv-val` PASS incl. real Microsoft `fxc.exe`!), `chimera_vk_backend.c` + `vk_dxbc_verify-android`. On Adreno 619: `ref_vs + tri_ps` **bit-exact PASS** (`18.09%`, `fnv1a64=0xc187b11d25842110`); `tri_vs` still `0%` (`evidence/v2/gpu-vulkan/adreno619-receipt.json`) |

## Exact Blockers / Next Steps for Next Session

1. **Adreno 619 `tri_vs.spv` (`0%` coverage):** Binary-search the remaining diff between `/tmp/ref_vs.dis` and `/tmp/tri_vs.dis` on `ZD2224M2ZX` (likely `OpEntryPoint` / `OpDecorate` / `OpConstant` ordering or `gl_PerVertex` var order; `FMin`/`FMax` vs `FClamp` already ruled out; `tri_ps.spv` is bit-exact PASS).
2. **Win32 `chimera-cli` wiring:** Route `MZ` inputs through `pe_loader::load_pe32_plus_from_path`, link `runtime/win32/chimera_win32_rt.c` + `-lm`, run `win_fnv1a.exe` / `win_crc32_rle.exe` / `win_combo_test.exe` (+ `win_helper_dll.dll`) vs Windows host oracle; add remaining UCRT handlers (`__stdio_common_vfprintf`, `__intrinsic_setjmp`/`longjmp`, `fseek`/`ftell`, `_lock_file`/`_unlock_file`) for full `lua-x86.exe`.
3. **Android audio proof:** `star` itself imports zero audio symbols; translate a small x86-64 SDL2 audio binary (`SDL_OpenAudioDevice`/`SDL_QueueAudio`/callback) through Canopus and verify audible playback on `ZD2224M2ZX`.
4. **Full regression before merging to `main`:** Run `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`, and `pytest -q` (and `v2/lifter` suite). Keep `main` frozen until green.
5. **Address-space correction:** Win32 dynamic DLL symbol stubs now reserve `0x7008_0000`–`0x700F_FFFF`, leaving IAT and Linux PLT stub ranges disjoint. This does not imply full dynamic DLL execution support.

## Quick Environment Setup (WSL Ubuntu)

```bash
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
export JAVA_HOME="$HOME/canopus-tools/jdk-17"
export ANDROID_SDK_ROOT="$HOME/canopus-tools/android-sdk"
export ANDROID_NDK_HOME="$HOME/canopus-tools/android-ndk-r30"
# Worktrees: ~/canopus (develop/v2.5-integration), ~/canopus-wt-{linux,win32,android,gpu}
# Built libs: ~/canopus/build/android-sdl2/libs/arm64-v8a/libSDL2.so
# Built guest: ~/canopus/build/star-android/libcanopus_guest.so
# Built APK: ~/canopus/build/apk/canopus-star-arm64.apk
```
