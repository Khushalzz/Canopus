# Chimera Master Roadmap: v2.0 -> v2.5 -> v3.0 -> v3.5

Branch-gated engineering plan for evolving Chimera from a verified AOT ARM64 recompiler into a 100% pure-Rust native Windows-on-Android execution engine (CPU, Win32 OS ABI, threads, 2D GUI, audio, and 3D GPU/shaders).

## Non-Negotiable Invariants

1. **`main` stays untouched (v1.7.0).** All v2/v2.5/v3 work lives on dedicated feature branches until its hardware exit gate passes.
2. **Zero third-party emulator wrapping.** No QEMU, Box64, FEX, or Rosetta performs guest execution in production. `qemu-aarch64` is a host observation oracle only, never a substitute for physical Android verification.
3. **Never weaken admission or validation.** Unsupported instructions or services fail loudly (`UnimplementedTrap`, exit `124`) or require explicit experimental flags; no silent UB or skipped checks.
4. **100% Pure Rust Core.** All new crates enforce `#![forbid(unsafe_code)]` except at explicit, minimal FFI boundaries (`chimera-rt`, Android NDK `ANativeWindow`/`AAudio`/Vulkan bindings).
5. **Physical Android Hardware Gate.** Target reference device: Moto G51 5G (`arm64-v8a` / `aarch64`, Adreno 619, Android 12 / SDK 31, ADB `/data/local/tmp`).

## Branch Matrix & Execution Order

| Track | Branch | Version | Core Deliverable | Depends On | Spec File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | `v2/sprint4-clean` | **v2.0** | Real Windows PE32+ (`win_fnv1a.exe`) native on Android | `cf9c2e5` | [v2.0-branch-sprint4-clean.md](./v2.0-branch-sprint4-clean.md) |
| **2** | `v2.5/rust-lifter` | **v2.5** | Pure-Rust `chimera-lift` (`iced-x86` + `goblin`), x87/SSE2, hybrid AOT+JIT | Track 1 | [v2.5-branch-rust-lifter.md](./v2.5-branch-rust-lifter.md) |
| **3** | `v2.5/win32-runtime` | **v2.5** | `chimera-rt` Win32 CRT, virtual `C:\`, DLL loader, threads/TSO/SEH | Track 1 (parallel w/ 2) | [v2.5-branch-win32-runtime.md](./v2.5-branch-win32-runtime.md) |
| **4** | `v3.0/android-surface-audio` | **v3.0** | `user32`/`gdi32` -> `ANativeWindow`, `AAudio` ring buffer, touch/XInput | Track 3 | [v3.0-branch-android-surface-audio.md](./v3.0-branch-android-surface-audio.md) |
| **5** | `v3.5/gpu-shaders` | **v3.5** | `chimera-gpu` (GLES 3.2 -> Vulkan 1.1) + `chimera-shader` (DXBC/DXIL -> SPIR-V) | Track 4 | [v3.5-branch-gpu-shaders.md](./v3.5-branch-gpu-shaders.md) |

## Target Rust Workspace Layout

```text
rust/crates/
  chimera-core      # Stable metadata & error types (v1.7)
  chimera-binary    # ELF/PE/Mach-O/APK/WASM inspector (v1.7)
  chimera-ir        # Typed SSA IR, 80-bit F80 engine, interpreter (v2.0)
  chimera-codegen   # AArch64 native emitter & ELF64/Android PIE linker (v2.0)
  chimera-abi       # Win32 thunk registry, virtual C:, TSO/SEH, media traits (v2.5/v3.0 foundation)
  chimera-lift      # [Branch 2] Pure-Rust x86-64/PE32+/ELF64 lifter + hybrid JIT fallback
  chimera-rt        # [Branch 3] Live AArch64 Win32 runtime shims, DLL loader, threads, SEH
  chimera-android   # [Branch 4] ANativeWindow/AHardwareBuffer, AAudio, Android input & APK shell
  chimera-gpu       # [Branch 5] Internal GPU command-buffer IR, GLES 3.2 & Vulkan 1.1 backends
  chimera-shader    # [Branch 5] Pure-Rust DXBC / DXIL -> SPIR-V shader translator
```

## Current Verified State

- **Active branch:** `v2/sprint4-clean` (forked from physical-Android-verified `cf9c2e5`).
- **Committed milestones:**
  - `ea2cf5e` — Stage 1: CLI hardening (16KB `PT_LOAD`, zero `DT_TEXTREL`, atomic staging, strict headers).
  - `7638f18` — Stage 2: DBT block cap raised to `4096` + conditional join `maybe_defined` tracking.
  - `a86f5bd` — Stage 3: Standalone Python & Rust 80-bit `F80` engine (1,152 hardware x87 vectors matched bit-for-bit).
  - `c87457f` — v2.5/v3.0 Foundation: `chimera-abi` crate (thunks, virtual `C:\` & Registry, TSO/SEH, media traits).
  - `b934cb3` — Stage 4: Live `Effect::F80` evaluation + `UnimplementedTrap` (`exit 124`) in `chimera-ir` and `chimera-codegen`.
- **In progress:** Stage 5 (`win_fnv1a.exe` -> `win_fnv1a-arm64` verified 4/4 on `qemu-aarch64`; Android NDK r30 link + seccomp audit + receipt pending).
