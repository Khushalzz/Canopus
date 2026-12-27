# Canopus v2.2–v2.5 Sprint Recovery & Integration Status

Branch: `develop/v2.5-integration` (base `main` @ `7e8ceeb`; `main` untouched).

## Completed & Merged Milestones

| Branch | Commit | Status | Verified Artifact / Evidence |
|---|---|---|---|
| `develop/v2.5-integration` | `a84729e` | Merged/Pushed | Shared ABI contract (`docs/v2/V25-SHARED-ABI.md`, `chimera_vm.h`), `ExternalStub`/`GuestGlobalImport`/`init_array`, `chimera_guest_enter`, stub dispatch, `LinkOptions` |
| `develop/v2.5-integration` | `14b5811` | Merged/Pushed | Scalar SSE/SSE2 f32/f64, `imul`/`idiv`/`neg`/`not`/shifts, `rep stos`, `repz ret`, `CallRipMem`, `guest_imports` (6/6 `cranelift_e2e` QEMU) |
| `track/android-sdl2` | `2d1a7dd` | Merged | Official `libSDL2.so` (`release-2.32.2`, 16 KiB aligned), 42-symbol SDL2+audio bridge, `CanopusGameActivity` touch controls, `tools/v2/build_star_apk.py` |
| `track/linux-dyn` | `745098a` | Merged | Relink-inspired `dyn_elf.rs` + `chimera_linux_dyn.c` (15/15 `chimera-lift` tests, `star` 49 PLT + `stderr` + guest `.so` relocation) |
| `track/win32-pe` | `829bca7` | Merged (`4285c0d`) | Typed `win32_meta.rs`, `pe_loader.rs` (reloc/`.pdata`/TLS/guest DLL), `chimera_win32_rt.c` (114/114 Lua PE32+ imports resolved fail-closed; `verify_win32_pe_v22.py` passing) |
| `develop/v2.5-integration` | `e2a9811` + fix | **Live on `ZD2224M2ZX`!** | Pure-Rust `chimera-compile` translated unmodified x86-64 `star` ELF -> ARM64 `libcanopus_guest.so` (467 Cranelift blocks, 0 traps) -> signed 16 KiB APK (`canopus-star-arm64.apk`) running live on `moto g51 5G`: **Score 0 -> 2, Pause displayed, 0 faults after 25s** (`evidence/v2/star-android/`) |
| `track/gpu-vulkan` | `84a6ebe` / `2f89a9e` | In progress (1 fix left) | Real Adreno 619 Vulkan 1.1.128: `chimera_vk_backend.c` + DXBC **`tri_ps.spv` bit-exact PASS** (`18.09%`, `fnv1a64=0xc187b11d25842110`). `tri_vs.spv` still returning `0%` (being fixed vs `glslc ref_vs.spv`). |

## Exact Reproducible Commands

```bash
# Environment (WSL Ubuntu)
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
export JAVA_HOME="$HOME/canopus-tools/jdk-17"
export ANDROID_SDK_ROOT="$HOME/canopus-tools/android-sdk"
export ANDROID_NDK_HOME="$HOME/canopus-tools/android-ndk-r30"

# 1. Build chimera-compile & translate star x86-64 ELF -> ARM64 libcanopus_guest.so
cd ~/canopus/rust && cargo build --offline -p chimera-cli
./target/debug/chimera-compile ~/canopus-external/star_bin/SDL2-game-linux/star \
  --dynamic --shared --target aarch64-linux-android \
  --cc "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang" \
  --opt \
  --bridge-c ~/canopus/runtime/linux/chimera_linux_dyn.c \
  --bridge-c ~/canopus/runtime/android/chimera_sdl2_bridge.c \
  --include-dir ~/canopus/runtime/android \
  --include-dir ~/canopus-external/sdl2/include \
  --lib-dir ~/canopus/build/android-sdl2/libs/arm64-v8a \
  --link-lib SDL2 --link-lib dl --link-lib log --link-lib android \
  --output ~/canopus/build/star-android/libcanopus_guest.so --json

# 2. Package & install 16 KiB signed ARM64 APK
cd ~/canopus && python3 tools/v2/build_star_apk.py \
  --guest-so build/star-android/libcanopus_guest.so \
  --out build/apk/canopus-star-arm64.apk \
  --assets-dir ~/canopus-external/star_bin/SDL2-game-linux/assets
adb -s ZD2224M2ZX install -r build/apk/canopus-star-arm64.apk
adb -s ZD2224M2ZX shell am start -n dev.chimera.host/dev.chimera.host.CanopusGameActivity
```

## Remaining Work / Next Steps for Resume

1. **GPU (`track/gpu-vulkan`):** Finish `tri_vs.spv` fix vs `ref_vs.spv`, merge `track/gpu-vulkan`, re-run `vk_dxbc_verify-android` on `ZD2224M2ZX` Adreno 619 GPU.
2. **Win32 (`chimera-cli` wiring):** Route `MZ` inputs through `pe_loader::load_pe32_plus_from_path`, link `runtime/win32/chimera_win32_rt.c` + `-lm`, run `win_fnv1a.exe` / `win_crc32_rle.exe` / `win_combo_test.exe` (with `win_helper_dll.dll`) end-to-end vs native Windows host oracle; add remaining UCRT handlers (`__stdio_common_vfprintf`, `__intrinsic_setjmp`/`longjmp`, `fseek`/`ftell`, `_lock_file`/`_unlock_file`) for full `lua-x86.exe`.
3. **Android audio verification:** Translate an independent x86-64 SDL2 audio binary (using `SDL_OpenAudioDevice`/`SDL_QueueAudio`/callback) through Canopus and verify audible playback/buffer drain on `ZD2224M2ZX`.
4. **Full regression before bumping/merging to `main`:** Run `cargo fmt`, `cargo clippy -- -D warnings`, `cargo test --workspace --locked`, and `pytest -q` (and `v2/lifter` suite). Keep `main` untouched until complete.
5. **Minor pre-existing note:** `rust/crates/chimera-rt/src/dll.rs` uses `next_stub_va: 0x7100_0000` which overlaps Linux stub range in `V25-SHARED-ABI.md` (`0x7000_0000` is Win32).
