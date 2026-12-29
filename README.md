<div align="center">

<img src="docs/assets/banner.svg" alt="CANOPUS — Beyond Architecture" width="100%">

# Canopus

**One program, any platform.**

Next-generation cross-architecture compiler and runtime

Recompile existing binaries for hardware they were never built for.

[![Version](https://img.shields.io/badge/v2.5.0-experimental-77BDEB?style=flat-square)](docs/releases/v2.5.0.md)
[![Rust](https://img.shields.io/badge/Rust-1.88%2B-F4A261?style=flat-square&logo=rust)](rust/)
[![Cranelift](https://img.shields.io/badge/Cranelift-AArch64-9DB7DF?style=flat-square)](rust/crates/chimera-codegen/)
[![Android](https://img.shields.io/badge/Android-ARM64-93C6A5?style=flat-square&logo=android)](docs/v2/V25-RECOVERY.md)
[![CI](https://github.com/Khushalzz/Canopus/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Khushalzz/Canopus/actions/workflows/ci.yml)
[![Rust CI](https://github.com/Khushalzz/Canopus/actions/workflows/rust.yml/badge.svg?branch=main)](https://github.com/Khushalzz/Canopus/actions/workflows/rust.yml)

[Architecture](#architecture) · [Quick start](#quick-start) · [Verification](#verified-milestones) · [Compatibility](#compatibility) · [Roadmap](#roadmap) · [Releases](https://github.com/Khushalzz/Canopus/releases)

</div>

---

## Beyond Architecture

Canopus (formerly Chimera) is an experimental binary recompilation platform named after the ancient Decree of Canopus and visually inspired by the star Canopus. It lifts existing machine code into a typed intermediate representation, optimizes that representation, and emits native code for another instruction set. Its first major target is **x86-64 Linux applications → ARM64 Linux and Android**, with Windows PE and graphics compatibility under active development.

**No application source code is required for the demonstrated binary translation path. No external CPU emulator, guest interpreter or runtime JIT is needed to execute the admitted AOT output.** Native compatibility libraries are used where supported.

The v2.5 integration demonstrates an independently sourced, dynamically linked x86-64 graphical application running through the **Rust-only compiler frontend and Cranelift AOT backend on physical ARM64 Android**. This is a bounded compatibility milestone, not a claim of universal app or game support.

| Native Android CLI | Rust-only graphical application | GPU execution |
|:--:|:--:|:--:|
| **34/34** sbase tr cases | **467** translated IR blocks | **Bit-exact** DXBC pixel shader |
| **11/11** Lua cases | **0** unimplemented PCs in the lifted program | Physical Adreno 619 |

These results are recorded at their respective checkpoints. They are not new regression totals for the version bump. See the [release verification status](docs/releases/v2.5.0.md).

## Roadmap

### Canopus — The Grand Roadmap 🌌

From the original execution engine to a universal native binary compiler.

**Current public release: v2.5.0 — Beyond Architecture.** The codenames for earlier releases are retrospective labels. Transcendence and Convergence are development milestones, not published releases; future versions describe engineering objectives, not existing capabilities.

<h3>Generation I — Foundations</h3>
<table width="100%">
<thead><tr><th align="left">Release</th><th align="left">Engineering milestone<br><img src="docs/assets/roadmap/milestone-width.svg" width="548" height="1" alt=""></th></tr></thead>
<tbody>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/genesis.svg" width="240" alt="v1.0 — Genesis"></td><td valign="middle">Universal execution interface<br><sub>Historical</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/odyssey.svg" width="240" alt="v1.5 — Odyssey"></td><td valign="middle">Cross-platform backend integration<br><sub>Historical</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/constellation.svg" width="240" alt="v1.6 — Constellation"></td><td valign="middle">Expanded architecture and OS compatibility<br><sub>Historical</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/rebirth.svg" width="240" alt="v1.7 — Rebirth"></td><td valign="middle">Rust-powered core and binary inspection<br><sub>Historical</sub></td></tr>
</tbody>
</table>
<h3>Generation II — Native Recompilation</h3>
<table width="100%">
<thead><tr><th align="left">Release</th><th align="left">Engineering milestone<br><img src="docs/assets/roadmap/milestone-width.svg" width="548" height="1" alt=""></th></tr></thead>
<tbody>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/prometheus.svg" width="240" alt="v2.0 — Prometheus"></td><td valign="middle">First native binary recompilation on Android<br><sub>Demonstrated</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/ignition.svg" width="240" alt="v2.1 — Ignition"></td><td valign="middle">Lua, floating-point and Linux compatibility<br><sub>Demonstrated subset</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/beyond-architecture.svg" width="240" alt="v2.5 — Beyond Architecture"></td><td valign="middle">First native Android game<br><sub>Current experimental release</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/transcendence.svg" width="240" alt="v2.6 — Transcendence"></td><td valign="middle">Modular Cranelift AOT and multithreading<br><sub><a href="https://github.com/Khushalzz/Canopus/tree/develop/v3-transcendence">Development branch</a></sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/convergence.svg" width="240" alt="v2.7 — Convergence"></td><td valign="middle">Dynamic linking, Windows CRT, graphics and audio<br><sub><a href="https://github.com/Khushalzz/Canopus/tree/develop/v4-convergence">Development branch</a></sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/catalyst.svg" width="240" alt="v2.7.1 — Catalyst"></td><td valign="middle">Remaining runtime and compatibility fixes<br><sub>In development</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/eclipse.svg" width="240" alt="v2.8 — Eclipse"></td><td valign="middle">Windows gaming and hardware graphics<br><sub>Planned</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/ascension.svg" width="240" alt="v2.9 — Ascension"></td><td valign="middle">x86-32 support, optimization and stability<br><sub>Planned</sub></td></tr>
</tbody>
</table>
<h3>Generation III — Architectural Mastery</h3>
<table width="100%">
<thead><tr><th align="left">Release</th><th align="left">Engineering milestone<br><img src="docs/assets/roadmap/milestone-width.svg" width="548" height="1" alt=""></th></tr></thead>
<tbody>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/singularity.svg" width="240" alt="v3.0 — Singularity"></td><td valign="middle">Mature x86-32/64 → ARM64<br><sub>Planned</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/parallax.svg" width="240" alt="v3.1 — Parallax"></td><td valign="middle">ARM64 lifting infrastructure<br><sub>Planned</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/inversion.svg" width="240" alt="v3.2 — Inversion"></td><td valign="middle">Initial ARM64 → x86-64 compilation<br><sub>Planned</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/reflection.svg" width="240" alt="v3.3 — Reflection"></td><td valign="middle">Reverse-direction OS and ABI compatibility<br><sub>Planned</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/symmetry.svg" width="240" alt="v3.4 — Symmetry"></td><td valign="middle">Bidirectional compatibility and optimization<br><sub>Planned</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/equinox.svg" width="240" alt="v3.5 — Equinox"></td><td valign="middle">Mature bidirectional x86 ↔ ARM translation<br><sub>Planned</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/pathfinder.svg" width="240" alt="v3.6–3.9 — Pathfinder"></td><td valign="middle">RISC-V backend development<br><sub>Planned</sub></td></tr>
</tbody>
</table>
<h3>Generation IV — Architectural Expansion</h3>
<table width="100%">
<thead><tr><th align="left">Release</th><th align="left">Engineering milestone<br><img src="docs/assets/roadmap/milestone-width.svg" width="548" height="1" alt=""></th></tr></thead>
<tbody>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/horizon.svg" width="240" alt="v4.0 — Horizon"></td><td valign="middle">x86 → RISC-V native recompilation<br><sub>Planned</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/frontier.svg" width="240" alt="v4.1 — Frontier"></td><td valign="middle">RISC-V runtime compatibility<br><sub>Planned</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/voyager.svg" width="240" alt="v4.2 — Voyager"></td><td valign="middle">RISC-V guest lifting<br><sub>Planned</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/polaris.svg" width="240" alt="v4.3 — Polaris"></td><td valign="middle">ARM ↔ RISC-V translation<br><sub>Planned</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/nexus.svg" width="240" alt="v4.5 — Nexus"></td><td valign="middle">Interconnected translation across all three ISA families<br><sub>Planned</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/infinity.svg" width="240" alt="v4.9 — Infinity"></td><td valign="middle">Generalized architecture and OS extension infrastructure<br><sub>Planned</sub></td></tr>
</tbody>
</table>

The intermediate v2.2–v2.4 integration work is grouped under the v2.5 milestone. The internal V3 and V4 branch names are retained for continuity; their intended release versions are v2.6 and v2.7 respectively.

**Development checkpoint evidence (not part of the v2.5 release):**

- **Transcendence:** Modular AOT compilation, PIE/stripped-binary recovery groundwork, PE32+ native translation, experimental POSIX threads, differential fuzzing, and 22/22 recorded compiler-campaign fixtures under the QEMU host oracle. [V3 verification receipts](https://github.com/Khushalzz/Canopus/tree/develop/v3-transcendence/evidence/v3).
- **Convergence:** Shared allocator and thread lifecycle improvements, SHA-256 compilation cache, dynamic GNU coreutils, a standard-CRT Windows test program, headless SDL2 rendering and PCM audio capture. Six of seven recorded application/test entries passed; `wc -l` remains unsupported in this checkpoint. [V4 compatibility matrix](https://github.com/Khushalzz/Canopus/blob/develop/v4-convergence/evidence/v4/compat_matrix.json).
- **Catalyst:** Finish the remaining shared-memory, cache identity, floating-point, Android linking and compatibility defects. Hardware graphics, Windows GUI/DirectX integration and physical Android verification of the new development builds remain open.

Milestones become release candidates only after their documented correctness and execution gates pass. Native application evidence, QEMU-host observations and future targets must remain distinct.

See the [technical roadmap](docs/roadmap/README.md), [handover](docs/v2/HANDOVER.md), [known blockers](docs/v2/V25-RECOVERY.md) and [changelog](CHANGELOG.md).

## Architecture

### From executable bytes to native machine code

```mermaid
flowchart LR
    A["x86-64 ELF / PE subset"] --> B["Rust lifter · iced-x86"]
    B --> C["Typed Chimera IR"]
    C --> D["IR optimization"]
    D --> E["Cranelift AOT"]
    E --> F["AArch64 object"]
    F --> G["Native linker"]
    G --> H["ARM64 executable / shared object"]
    P["Python reference frontend"] -.-> C
    Q["Independent x86 / QEMU oracle"] -. differential verification .-> H
```

The Rust frontend handles admitted ELF binaries, including the demonstrated dynamic ELF path. The Python frontend remains available for broader reference lifting and historical application workflows. The handwritten ARM64 backend remains an explicit reference option; Cranelift is the default Rust CLI backend. PE/Win32 runtime integration is not yet complete.

### Native execution and platform services

```mermaid
flowchart TD
    A["AOT ARM64 guest code"] --> B["Checked guest state & ABI stubs"]
    B --> C["Linux ELF / libc bridge"]
    B -. in development .-> D["PE / Win32 bridge"]
    C --> E["Native ARM64 SDL2"]
    C --> F["Android / Bionic"]
    E --> G["GLES · display · input"]
    E -. audio bridge, unverified .-> H["Audio"]
    I["DXBC shader translator"] --> J["Validated SPIR-V"]
    J --> K["Native Vulkan backend"]
    G --> L["Physical Android GPU"]
    K --> L
```

The GPU shader verification path is separate from the demonstrated SDL game. The native application uses SDL/GLES; the Vulkan shader test validates a specific translated pixel shader with a reference vertex shader.

| Subsystem | Implementation |
|:--|:--|
| Decoder and lifter | [chimera-lift](rust/crates/chimera-lift/) · iced-x86, offline Ghidra-derived rule metadata, control-flow recovery, ELF and PE loader research |
| Intermediate representation | [chimera-ir](rust/crates/chimera-ir/) · typed architectural effects, register/flag state, vector operations, checked memory, reference evaluation |
| Optimization | [chimera-opt](rust/crates/chimera-opt/) · constant folding, dead flags and SSA simplification |
| Native backend | [chimera-codegen](rust/crates/chimera-codegen/) · Cranelift AOT, relocatable AArch64 objects, explicit legacy assembly backend, native guest state runtime |
| Compiler CLI | [chimera-cli](rust/crates/chimera-cli/) · pure-Rust binary compilation |
| ABI and runtime | [chimera-abi](rust/crates/chimera-abi/), [chimera-rt](rust/crates/chimera-rt/), [runtime/](runtime/) · guest/native thunk contracts and platform services |
| Android | [chimera-android](rust/crates/chimera-android/), [Android host](android/) · SDL2 bridge, native shared-library execution and packaging |
| Graphics | [chimera-shader](rust/crates/chimera-shader/), [chimera-gpu](rust/crates/chimera-gpu/) · DXBC/SPIR-V, Vulkan verification backend |
| Inspector and routing | [chimera-core](rust/crates/chimera-core/), [chimera-binary](rust/crates/chimera-binary/), [chimera-bindings](rust/crates/chimera-bindings/), [chimera/](chimera/) · typed inspection, optional PyO3 bindings and legacy execution routes |

**13 Rust crates** · Rust 2021 · minimum Rust 1.88 · locked dependencies. The shared [ABI contract](docs/v2/V25-SHARED-ABI.md) defines registered guest memory, native stub ranges, calling conventions and re-entrant execution.

## Verified milestones

| Workload | Translation and verification | Evidence |
|:--|:--|:--|
| sbase tr | Linux x86-64 static ELF → ARM64; 34/34 physical Android cases, 44/44 host differential cases at the original checkpoint | [Device receipt](evidence/v2/sprint4/apps/tr-android-receipt.json) · [Provenance](evidence/v2/sprint4/apps/tr-provenance.json) |
| Lua 5.4.7 | Linux x86-64 ELF → ARM64; 11/11 physical Android cases, 12/12 host functional parity and two explicit unsupported-path boundaries | [Device receipt](evidence/v2/lua/lua-android-receipt.json) · [Parity](evidence/v2/lua/parity-report.json) |
| Dynamic SDL application | Original precompiled x86-64 ELF `star` → Rust lifter → Cranelift AOT → native Android ARM64 shared object. 49 PLT entries, 467 blocks, zero unimplemented PCs in the lifted program. Interactive input and GLES rendering recorded on hardware. | [Device receipt](evidence/v2/star-android/android-receipt.json) · [Integration commit](https://github.com/Khushalzz/Canopus/commit/1ebdae7) |
| DXBC SM5 pixel shader | Translated pixel shader + reference vertex shader executes on Vulkan 1.1.128 with bit-exact readback against the reference. Both translated shaders together still fail rendering. | [GPU receipt](evidence/v2/gpu-vulkan/adreno619-receipt.json) |
| Windows runtime | PE32+ loader, relocations, imports, TLS metadata, Win32 bridge; reported 114/114 Lua PE imports resolved. Full Windows Lua execution not established. | [Recovery notes](docs/v2/V25-RECOVERY.md) · [Verification harness](tools/v2/verify_win32_pe_v22.py) |

Device: Moto g51 5G, Android 12, ARM64, Adreno 619. The graphical application remained active for 25+ seconds with no recorded runtime faults and responded to input. It does not exercise audio. The game APK, assets and screenshots are not separately packaged or showcased here; screenshots remain in repository evidence.

Historical CLI application tests used the Python reference frontend and native Rust codegen. The v2.5 graphical test used the pure-Rust frontend. See [Cranelift handover](docs/v2/CRANELIFT_HANDOVER.md) for the backend migration. Tests under QEMU are independent host observations, never evidence of physical Android execution by themselves.

## Quick start

### Build the native compiler

Use a Linux or WSL development host, Rust 1.88+, and an appropriate linker (Zig or Android NDK). Use the default branch for the latest integrated release, or the version tag for reproducible builds.

```bash
git clone https://github.com/Khushalzz/Canopus.git
cd Canopus
cargo build --manifest-path rust/Cargo.toml --locked --release -p chimera-cli
```

The binary is `rust/target/release/chimera-compile`. For an admitted x86-64 ELF, emit an optimized native AArch64 object:

```bash
rust/target/release/chimera-compile ./input-x86 \
  --target aarch64-linux-musl --opt --output ./output-arm64.o
```

The output is an object when no linker is provided. To produce an Android executable using an installed NDK:

```bash
export NDK_CC="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang"

rust/target/release/chimera-compile ./input-x86 \
  --target aarch64-linux-android --cc "$NDK_CC" \
  --opt --output ./input-arm64-android
```

Dynamic ELF guests use the explicit `--dynamic` mode, configured guest library paths, and permitted native bridges as appropriate. See the [Linux dynamic runtime guide](runtime/linux/README.md), [Android build tooling](tools/v2/build_star_apk.py) and [recovery instructions](docs/v2/V25-RECOVERY.md). Generic dynamic binaries are not guaranteed to be supported.

### Reference frontend and legacy CLI

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev,inspect]'
python -m pip install -r v2/lifter/requirements.txt
cargo build --manifest-path rust/Cargo.toml --locked --release -p chimera-codegen
chimera compile --help
chimera inspect /bin/ls
```

The Python package and inspector keep the historical names `chimera-exec`, `chimera` and `chimera-mcp` for backwards compatibility. An inspector wheel does not supply the complete native compiler or Android toolchain. See [releases](https://github.com/Khushalzz/Canopus/releases) for available source and verified artifacts.

### Verification

```bash
cargo fmt --manifest-path rust/Cargo.toml --all --check
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets --locked -- -D warnings
cargo test --manifest-path rust/Cargo.toml --workspace --locked
CHIMERA_INSPECT_BACKEND=python pytest -q

# Reference lifter (requires its optional dependencies and native/cross toolchains)
(cd v2/lifter && PYTHONPATH=.:tests python -m unittest discover -s tests -p 'test_*.py')
```

Use the [recovery document](docs/v2/V25-RECOVERY.md) for the device-specific verification procedure. Never infer application correctness from successful compilation alone.

## Compatibility

| Capability | Status |
|:--|:--|
| Linux x86-64 static CLI → ARM64 | **Verified subset** — tr and Lua |
| Linux x86-64 dynamic ELF → ARM64 | **Verified subset** — SDL application, native library bridges |
| Pure-Rust AOT frontend and Cranelift | **Verified for selected workloads**; broader parity remains open |
| Android ARM64 native application packaging and input | **Verified subset** |
| Hardware GLES | **Verified** for the SDL application |
| Vulkan and DXBC pixel shader | **Verified subset** — specific pixel shader and reference vertex shader |
| Full DXBC vertex + pixel pipeline | **Experimental** — vertex rendering issue remains |
| SDL2 audio and callbacks | **Experimental** — bridge implemented, physical audio not demonstrated |
| PE32+ Windows application execution | **Experimental** — loader and thunk model, CLI wiring and real application verification pending |
| x87/F80, wider SIMD and CPU coverage | **Incomplete** — unsupported operations remain explicit |
| Threads, dynamic ABI, arbitrary libraries | **Incomplete** — not a full OS replacement |
| General DirectX, modern commercial games, other target ISAs | **Roadmap** |

The checked translation runtime is not a formally audited security sandbox. Only translate and run authorized, vetted software. Unknown instructions, unmapped memory or unsupported services must refuse admission or trap where implemented. A successful test is evidence for its tested path, not every possible input.

## Technology and attribution

Canopus owns the binary lifting and IR integration, optimization pipeline, native code generation integration, checked execution model, guest library resolution, ABI bridges and verification harnesses. It builds on established open-source engineering:

| Technology | Role |
|:--|:--|
| [iced-x86](https://github.com/icedland/iced) | Rust x86 decoder |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | Offline processor-rule metadata; no runtime Ghidra dependency |
| [Cranelift](https://github.com/bytecodealliance/wasmtime/tree/main/cranelift) | Native AArch64 object emission |
| [Goblin](https://github.com/m4b/goblin) | Executable metadata parsing |
| [Relink](https://github.com/weizhiao/Relink) | ELF linker design reference, not a shipped dependency |
| [SDL2](https://github.com/libsdl-org/SDL) | Native Android graphics and input; audio bridge under verification |
| [SPIRV-Tools](https://github.com/KhronosGroup/SPIRV-Tools) | Shader validation |
| Android NDK and Vulkan/GLES | Native linking and hardware platform services |

Wine, DXVK and VKD3D are possible future integration technologies; they are not claimed as shipped components of this release. See [NOTICE](NOTICE) for attribution and upstream licensing.

## Legacy runtime mesh

Canopus also retains the earlier inspect/explain/plan/run, setup and MCP functionality. That external execution path can use explicitly selected platform runtimes; it is distinct from the AOT compiler. The [previous technical README](https://github.com/Khushalzz/Canopus/blob/7e8ceeb4bbf4887e80952fc86f8e3f99ab298e0f/README.md) documents the historical route matrix, inspection benchmarks and security policy.

---

<div align="center">

<img src="docs/assets/logo.svg" alt="Canopus star emblem" width="64">

**Canopus — Beyond Architecture**

An experimental systems-engineering project.

</div>
