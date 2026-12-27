> Historical engineering proposal. Branch names, version labels and status claims below describe the original planning checkpoint, not current releases. See the [unified roadmap](../README.md).

# Branch 1: `v2/sprint4-clean` (v2.0 Release Gate)

**Goal:** Translate a real freestanding x86-64 Windows PE32+ executable (`win_fnv1a.exe`) into a standalone Android `arm64-v8a` PIE binary and verify byte-for-byte execution on physical Moto G51 hardware.

## Completed Commits

- `ea2cf5e` — Stage 1: `docs/v2/SPRINT4-PLAN.md`, `chimera_compile.py` 16KB alignment / zero `DT_TEXTREL` / atomic staging / strict header validation, expanded CLI tests.
- `7638f18` — Stage 2: Raised DBT `MAX_BLOCKS` from `512` to `4096` with validated `max_blocks`; added `Facts.maybe_defined` join tracking without weakening must-defined `has()`.
- `a86f5bd` — Stage 3: Pure Python (`v2/lifter/chimera/f80.py`) and pure Rust (`rust/crates/chimera-ir/src/f80.rs`) IEEE 754 80-bit `F80` engine verified bit-for-bit against 1,152 native x86-64 `long double` hardware vectors.
- `c87457f` — v2.5/v3.0 Foundation: Added `rust/crates/chimera-abi` (`thunk.rs`, `win_env.rs`, `concurrency.rs`, `media.rs`).
- `b934cb3` — Stage 4: Wired live `Effect::F80` evaluation and `Terminator::UnimplementedTrap` (exit `124`) into `chimera-ir` and `chimera-codegen` (`cargo test --workspace` 40/40 passing).

## Remaining Stage 5 Tasks

1. **Android NDK r30 Link Fix:**
   - Ensure full NDK r30 `aarch64-linux-android28-clang` toolchain is present and resolve relative/absolute output path handling in `chimera_compile.py` and `chimera-codegen/src/main.rs`.
   - Rebuild `chimera-native` (`cargo build --locked -p chimera-codegen`) and compile `build/sprint4/win_fnv1a-android` via `python3 -m chimera compile`.
2. **Android ELF & Seccomp Preflight:**
   - Verify `ET_DYN`, `/system/bin/linker64`, `PT_LOAD` alignment `>= 16384`, zero `DT_TEXTREL`, and `DT_NEEDED` = `libc.so` only (`llvm-readelf -d`).
   - Run `printf "hello" | qemu-aarch64 -strace build/sprint4/win_fnv1a-arm64` and verify every raw AArch64 syscall number is permitted under Android API 28+ Bionic seccomp.
3. **Automated Parity Script & Receipt:**
   - Commit `tools/v2/fixtures/win_fnv1a.c` (Win32 `kernel32.dll`: `GetStdHandle`, `ReadFile`, `WriteFile`, `ExitProcess`).
   - Add `tools/v2/verify_win_pe_sprint4.py` to compile `.c -> .exe`, translate to `aarch64-linux-musl` + `aarch64-linux-android`, run `qemu-aarch64` parity on 4+ vectors (`0`, `5`, `48`, `256` raw bytes `0x00..0xFF`), validate Android ELF headers, and write `evidence/v2/sprint4/win-pe-host-parity.json`.

## Physical Hardware Exit Gate (Moto G51)

```bash
adb push build/sprint4/win_fnv1a-android /data/local/tmp/chimera-sprint4/win_fnv1a-android
adb shell chmod +x /data/local/tmp/chimera-sprint4/win_fnv1a-android
printf "" | adb shell /data/local/tmp/chimera-sprint4/win_fnv1a-android       # expect 811c9dc5
printf "hello" | adb shell /data/local/tmp/chimera-sprint4/win_fnv1a-android  # expect 4f9f2cab
```

Record the physical Android receipt in `evidence/v2/sprint4/android-win-pe.json` before tagging v2.0.
