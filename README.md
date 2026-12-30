<div align="center">

<img src="docs/assets/banner.svg" alt="CANOPUS — Beyond Architecture" width="100%">

# Canopus

**Experimental static binary recompilation and compatibility tools**

Translate supported executables into native code for another CPU architecture.

[![Version](https://img.shields.io/badge/tag-v2.5.0-77BDEB?style=flat-square)](docs/releases/v2.5.0.md)
[![Supernova](https://img.shields.io/badge/development-Supernova%20M10%20partial-93C6A5?style=flat-square)](https://github.com/Khushalzz/Canopus/tree/supernova/integration)
[![Rust](https://img.shields.io/badge/Rust-1.88%2B-F4A261?style=flat-square&logo=rust)](rust/)
[![Cranelift](https://img.shields.io/badge/Cranelift-AArch64-9DB7DF?style=flat-square)](rust/crates/chimera-codegen/)
[![Android](https://img.shields.io/badge/Android-ARM64-93C6A5?style=flat-square&logo=android)](docs/v2/V25-RECOVERY.md)
[![CI](https://github.com/Khushalzz/Canopus/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Khushalzz/Canopus/actions/workflows/ci.yml)
[![Rust CI](https://github.com/Khushalzz/Canopus/actions/workflows/rust.yml/badge.svg?branch=main)](https://github.com/Khushalzz/Canopus/actions/workflows/rust.yml)

[Supernova](#operation-supernova) · [Architecture](#architecture) · [Quick start](#quick-start) · [Verification](#verified-milestones) · [Compatibility](#compatibility) · [Roadmap](#roadmap) · [Releases](https://github.com/Khushalzz/Canopus/releases)

</div>

---

## Beyond Architecture

Canopus (formerly Chimera) is an experimental binary recompilation platform named after the ancient Decree of Canopus and visually inspired by the star Canopus. It lifts existing machine code into a typed intermediate representation, optimizes that representation, and emits native code for another instruction set. The compiler targets selected routes between x86-64, AArch64 and RV64GC, with experimental Linux, Windows PE and Android runtime support. The [compatibility matrix](docs/supernova/COMPATIBILITY_MATRIX.json) records bounded workloads and the [M10 receipt](docs/supernova/M10_VERIFICATION_RECEIPT.json) records outstanding failures.

The demonstrated AOT path starts from compiled binaries and emits native code ahead of time. The output uses Canopus runtime services and supported host libraries. Unsupported paths may fail compilation or, when explicitly admitted as traps, fault at runtime. Independent host tests may use QEMU as an oracle.

A recorded integration test demonstrates an independently sourced, dynamically linked x86-64 graphical application running through the **Rust compiler frontend and Cranelift AOT backend on physical ARM64 Android**. This is a bounded compatibility milestone, not a claim of universal app or game support.

| Native Android CLI | Rust-only graphical application | GPU execution |
|:--:|:--:|:--:|
| **34/34** sbase tr cases | **467** translated IR blocks | **Bit-exact** DXBC pixel shader |
| **11/11** Lua cases | **0** unimplemented PCs in the lifted program | Physical Adreno 619 |

These are historical, workload-specific results. The shader test uses a translated pixel shader with a reference vertex shader. They have not been rerun as part of this README update.

## What Canopus does today

Canopus has two connected components:

- **Native AOT compiler** — the Rust `chimera-compile` tool lifts admitted machine code into Chimera IR and emits native code with Cranelift. The output links against platform runtime and library bridges where needed.
- **Inspector and execution tools** — the Python `chimera` CLI and `chimera-mcp` inspect binaries and can plan or run supported routes using separately installed external tools. These routes have their own host and dependency requirements.

### Current capabilities

| Area | Demonstrated scope | Current boundaries |
|:--|:--|:--|
| Linux command-line programs | Selected x86-64 Linux workloads, including sbase, Lua, SQLite, BusyBox and GNU utilities, have been translated to AArch64 and RV64GC and checked against their recorded reference outputs. See the [compatibility matrix](docs/supernova/COMPATIBILITY_MATRIX.json). | Results apply to the tested inputs and environments. The matrix records 7-Zip compilation and library-bridge blockers. The [M10 receipt](docs/supernova/M10_VERIFICATION_RECEIPT.json) records an OpenSSL runtime fault and an unmapped-memory fault in an upstream Vulkan sample's image encoder. |
| SDL applications on Android | The x86-64 Linux SDL application `star` was translated to an Android ARM64 shared object and tested with display and input on a physical phone. [Receipt](evidence/v2/star-android/android-receipt.json) | This is a bounded application test. General game, audio, network and dynamically generated code support remain open. |
| Windows PE games on Android | The original x86-64 Windows C-Dogs SDL executable was translated to an Android ARM64 APK. A physical phone displayed menus, initialized audio and reached player join. [Receipt](evidence/v2/cdogs-android/android-receipt.json) | Player join did not complete in the recorded test. Active gameplay and in-game audio remain unverified. General Win32 API and application coverage are incomplete. |
| ARM64 and RISC-V guests | Selected AOT fixtures cover six directed combinations among x86-64, AArch64 and RV64GC. An AArch64 Linux guest Vulkan compute path was tested on x86-64 with software Vulkan. [M2 receipt](docs/supernova/M2_VERIFICATION_RECEIPT.json) · [M9 receipt](docs/supernova/M9_VERIFICATION_RECEIPT.json) | These are selected tests, not general application or Android APK support. Translating an APK requires Android application, managed-code, native-library and JNI integration beyond CPU lifting. |
| Graphics and audio | A translated DXBC pixel shader was verified on an Adreno 619 with a reference vertex shader. C-Dogs used native SDL/GLES and initialized SDL_mixer on hardware. [Shader receipt](evidence/v2/gpu-vulkan/adreno619-receipt.json) · [Game receipt](evidence/v2/cdogs-android/android-receipt.json) | The complete translated vertex/pixel pipeline, general DirectX game rendering, physical DXVK integration and in-game audio remain open. The D3D11 sample uses a software graphics path. |
| Inspection and external execution | The Python CLI and MCP provide inspection, planning and supported execution routes for various binary formats and installed runtimes. See `chimera --help` and the [historical route reference](https://github.com/Khushalzz/Canopus/blob/7e8ceeb4bbf4887e80952fc86f8e3f99ab298e0f/README.md). | Available inspection details and execution routes depend on format, host, installed tools and supported integrations. An external runtime route does not establish native AOT compatibility. |

The local checkout includes Supernova work through M10 on `main` (merge `d49d36b`). The [M10 receipt](docs/supernova/M10_VERIFICATION_RECEIPT.json) records **partial completion with explicit blockers** against its stated tested commit. Historical device and workload receipts retain their original scope and are not fresh test results for the current checkout. The local repository contains the v2.5.0 tag. The release document describes its publication gates and does not itself assert that they passed.

## Operation Supernova

M9 recorded BusyBox 20/20 selected workloads, GNU `sed` stream and in-place cases, and an AArch64-to-x86-64 Vulkan bridge test using software Vulkan. M10 added further shift, runtime and compute checks, while its upstream Vulkan application and OpenSSL workloads remained blocked. Its final receipt also records a failing Rust workspace test, two failing verification scripts, and a legacy regression suite that was not run. Later commits describe fixes, but the receipt does not verify those fixes on the current checkout. See the [M9 receipt](docs/supernova/M9_VERIFICATION_RECEIPT.json) and [M10 receipt](docs/supernova/M10_VERIFICATION_RECEIPT.json) for exact workloads, environments and tested commits.

The [Supernova status document](docs/roadmap/SUPERNOVA-STATUS.md) preserves the pre-merge development checkpoint; its branch and M10 status statements predate the merge into `main`.

## Roadmap

### Canopus — The Grand Roadmap 🌌

From the original execution engine to a universal native binary compiler.

**Current workspace version: 2.5.0.** The default branch includes the Supernova development work; M10 is recorded as partial with explicit blockers. Roadmap versions below name engineering objectives, not additional published releases. “Demonstrated subset” denotes a verified, bounded implementation, not completion of the entire version.

<h3>Generation I — Foundations</h3>
<table width="100%">
<thead><tr><th align="left">Roadmap label</th><th align="left">Engineering milestone<br><img src="docs/assets/roadmap/milestone-width.svg" width="548" height="1" alt=""></th></tr></thead>
<tbody>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/genesis.svg" width="240" alt="v1.0 — Genesis"></td><td valign="middle">Universal execution interface<br><sub>Historical</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/odyssey.svg" width="240" alt="v1.5 — Odyssey"></td><td valign="middle">Cross-platform backend integration<br><sub>Historical</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/constellation.svg" width="240" alt="v1.6 — Constellation"></td><td valign="middle">Expanded architecture and OS compatibility<br><sub>Historical</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/rebirth.svg" width="240" alt="v1.7 — Rebirth"></td><td valign="middle">Rust-powered core and binary inspection<br><sub>Historical</sub></td></tr>
</tbody>
</table>
<h3>Generation II — Native Recompilation</h3>
<table width="100%">
<thead><tr><th align="left">Roadmap label</th><th align="left">Engineering milestone<br><img src="docs/assets/roadmap/milestone-width.svg" width="548" height="1" alt=""></th></tr></thead>
<tbody>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/prometheus.svg" width="240" alt="v2.0 — Prometheus"></td><td valign="middle">First native binary recompilation on Android<br><sub>Demonstrated</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/ignition.svg" width="240" alt="v2.1 — Ignition"></td><td valign="middle">Lua, floating-point and Linux compatibility<br><sub>Demonstrated subset</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/beyond-architecture.svg" width="240" alt="v2.5 — Beyond Architecture"></td><td valign="middle">Native Android SDL application<br><sub>Experimental v2.5.0 tag</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/transcendence.svg" width="240" alt="v2.6 — Transcendence"></td><td valign="middle">Modular Cranelift AOT and multithreading<br><sub>Demonstrated subset — modular AOT, thread runtime and bounded parallel compilation</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/convergence.svg" width="240" alt="v2.7 — Convergence"></td><td valign="middle">Dynamic linking, Windows CRT, graphics and audio<br><sub>Demonstrated subset — dynamic ELF, C++ DSOs and typed FFI</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/catalyst.svg" width="240" alt="v2.7.1 — Catalyst"></td><td valign="middle">Remaining runtime and compatibility fixes<br><sub>In progress — memory, TLS, FD/VFS and cache fixes verified; broader coverage remains open</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/eclipse.svg" width="240" alt="v2.8 — Eclipse"></td><td valign="middle">Windows gaming and hardware graphics<br><sub>Partial hardware verification — C-Dogs menu/input, GLES and audio initialization; active gameplay and physical DXVK open</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/ascension.svg" width="240" alt="v2.9 — Ascension"></td><td valign="middle">x86-32 support, optimization and stability<br><sub>Demonstrated subset — i386 ELF32/PE32, threading and warm-cache improvements (M5–M9); broad parity open</sub></td></tr>
</tbody>
</table>
<h3>Generation III — Architectural Mastery</h3>
<table width="100%">
<thead><tr><th align="left">Roadmap label</th><th align="left">Engineering milestone<br><img src="docs/assets/roadmap/milestone-width.svg" width="548" height="1" alt=""></th></tr></thead>
<tbody>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/singularity.svg" width="240" alt="v3.0 — Singularity"></td><td valign="middle">Mature x86-32/64 → ARM64<br><sub>Demonstrated subset — x86-32/64 → ARM64; mature compatibility remains open</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/parallax.svg" width="240" alt="v3.1 — Parallax"></td><td valign="middle">ARM64 lifting infrastructure<br><sub>Demonstrated — AArch64 lifting on selected cross-ISA fixtures</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/inversion.svg" width="240" alt="v3.2 — Inversion"></td><td valign="middle">Initial ARM64 → x86-64 compilation<br><sub>Demonstrated subset — AArch64 → x86-64, including Vulkan bridge (M9)</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/reflection.svg" width="240" alt="v3.3 — Reflection"></td><td valign="middle">Reverse-direction OS and ABI compatibility<br><sub>Partial — selected reverse-direction Linux/ABI paths; broad OS compatibility open</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/symmetry.svg" width="240" alt="v3.4 — Symmetry"></td><td valign="middle">Bidirectional compatibility and optimization<br><sub>Partial — bidirectional AOT matrix and bounded optimization; broader workload parity open</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/equinox.svg" width="240" alt="v3.5 — Equinox"></td><td valign="middle">Mature bidirectional x86 ↔ ARM translation<br><sub>Core demonstrated — bidirectional x86-64 ↔ ARM64; maturity not established</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/pathfinder.svg" width="240" alt="v3.6–3.9 — Pathfinder"></td><td valign="middle">RISC-V backend development<br><sub>Demonstrated subset — RV64GC lifting and native emissions</sub></td></tr>
</tbody>
</table>
<h3>Generation IV — Architectural Expansion</h3>
<table width="100%">
<thead><tr><th align="left">Roadmap label</th><th align="left">Engineering milestone<br><img src="docs/assets/roadmap/milestone-width.svg" width="548" height="1" alt=""></th></tr></thead>
<tbody>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/horizon.svg" width="240" alt="v4.0 — Horizon"></td><td valign="middle">x86 → RISC-V native recompilation<br><sub>Demonstrated subset — x86-64 → RV64GC native ELF</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/frontier.svg" width="240" alt="v4.1 — Frontier"></td><td valign="middle">RISC-V runtime compatibility<br><sub>Demonstrated subset — RV64GC Linux runtime, dynamic ELF and stock utilities</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/voyager.svg" width="240" alt="v4.2 — Voyager"></td><td valign="middle">RISC-V guest lifting<br><sub>Demonstrated subset — RV64GC guest lifting</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/polaris.svg" width="240" alt="v4.3 — Polaris"></td><td valign="middle">ARM ↔ RISC-V translation<br><sub>Demonstrated subset — AArch64 ↔ RV64GC</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/nexus.svg" width="240" alt="v4.5 — Nexus"></td><td valign="middle">Interconnected translation across all three ISA families<br><sub>Core demonstrated — 6/6 directed ISA combinations (M2); wider applications open</sub></td></tr>
<tr><td width="240" valign="middle"><img src="docs/assets/roadmap/infinity.svg" width="240" alt="v4.9 — Infinity"></td><td valign="middle">Generalized architecture and OS extension infrastructure<br><sub>Partial infrastructure — shared runtime and generic P-code lowering; generalized OS/ISA support remains open</sub></td></tr>
</tbody>
</table>

These roadmap labels describe engineering goals. Their status labels summarize scoped historical evidence and do not establish that a future version has been released.

Historical checkpoint results and remaining work are documented in the [technical roadmap](docs/roadmap/README.md), [handover](docs/v2/HANDOVER.md), [blocker ledger](docs/v2/BLOCKERS.md) and [Supernova receipts](docs/supernova/).

## Architecture

### From executable bytes to native machine code

The following diagram shows the x86-64 to ARM64 route. Other architecture pairs have selected fixture coverage.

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

The Rust compiler includes ELF and PE loading, instruction lifting, control-flow recovery and native code generation. The Python lifter provides a reference implementation and historical workflows. Cranelift is the default backend, with a legacy AArch64 assembly option. Each architecture and runtime path supports a bounded subset.

### Native execution and platform services

```mermaid
flowchart TD
    A["AOT ARM64 guest code"] --> B["Checked guest state & ABI stubs"]
    B --> C["Linux ELF / libc bridge"]
    B --> D["PE / Win32 bridge · partial"]
    C --> E["Native ARM64 SDL2"]
    D --> E
    C --> F["Android / Bionic"]
    E --> G["GLES · display · input"]
    E --> H["Audio · initialization recorded"]
    I["DXBC shader translator"] --> J["Validated SPIR-V"]
    J --> K["Native Vulkan backend"]
    G --> L["Physical Android GPU"]
    K --> L
```

The SDL applications use native SDL/GLES bridges. The separate Vulkan shader test validates one translated pixel shader with a reference vertex shader. General graphics compatibility remains incomplete.

| Subsystem | Implementation |
|:--|:--|
| Decoder and lifter | [chimera-lift](rust/crates/chimera-lift/) · x86-64, AArch64 and RV64GC lifting infrastructure; iced-x86, P-code lowering, control-flow recovery and ELF/PE loaders |
| Intermediate representation | [chimera-ir](rust/crates/chimera-ir/) · typed architectural effects, register/flag state, vector operations, checked memory, reference evaluation |
| Optimization | [chimera-opt](rust/crates/chimera-opt/) · constant folding, dead flags and SSA simplification |
| Native backend | [chimera-codegen](rust/crates/chimera-codegen/) · Cranelift AOT for selected target architectures, relocatable objects, legacy AArch64 assembly backend and guest state runtime |
| Compiler CLI | [chimera-cli](rust/crates/chimera-cli/) · pure-Rust binary compilation |
| ABI and runtime | [chimera-abi](rust/crates/chimera-abi/), [chimera-rt](rust/crates/chimera-rt/), [runtime/](runtime/) · guest/native thunk contracts and platform services |
| Android | [chimera-android](rust/crates/chimera-android/), [Android host](android/) · SDL2 bridge, native shared-library execution and packaging |
| Graphics | [chimera-shader](rust/crates/chimera-shader/), [chimera-gpu](rust/crates/chimera-gpu/) · DXBC/SPIR-V, Vulkan verification backend |
| Inspector and routing | [chimera-core](rust/crates/chimera-core/), [chimera-binary](rust/crates/chimera-binary/), [chimera-bindings](rust/crates/chimera-bindings/), [chimera/](chimera/) · binary inspection, optional PyO3 bindings and external execution routes |

**13 Rust crates** · Rust 2021 · minimum Rust 1.88 · locked dependencies. The shared [ABI contract](docs/v2/V25-SHARED-ABI.md) defines registered guest memory, native stub ranges, calling conventions and re-entrant execution.

## Verified milestones

| Workload | Translation and verification | Evidence |
|:--|:--|:--|
| sbase tr | Linux x86-64 static ELF → ARM64; 34/34 physical Android cases, 44/44 host differential cases at the original checkpoint | [Device receipt](evidence/v2/sprint4/apps/tr-android-receipt.json) · [Provenance](evidence/v2/sprint4/apps/tr-provenance.json) |
| Lua 5.4.7 | Linux x86-64 ELF → ARM64; 11/11 physical Android cases, 12/12 host functional parity and two explicit unsupported-path boundaries | [Device receipt](evidence/v2/lua/lua-android-receipt.json) · [Parity](evidence/v2/lua/parity-report.json) |
| Dynamic SDL application | Original precompiled x86-64 ELF `star` → Rust lifter → Cranelift AOT → native Android ARM64 shared object. 49 PLT entries, 467 blocks, zero unimplemented PCs in the lifted program. Interactive input and GLES rendering recorded on hardware. | [Device receipt](evidence/v2/star-android/android-receipt.json) · [Integration commit](https://github.com/Khushalzz/Canopus/commit/1ebdae7) |
| DXBC SM5 pixel shader | Translated pixel shader + reference vertex shader executes on Vulkan 1.1.128 with bit-exact readback against the reference. Both translated shaders together still fail rendering. | [GPU receipt](evidence/v2/gpu-vulkan/adreno619-receipt.json) |
| Windows runtime | PE32+ loader, relocations, imports, TLS metadata, Win32 bridge; reported 114/114 Lua PE imports resolved. Full Windows Lua execution not established. | [Recovery notes](docs/v2/V25-RECOVERY.md) · [Verification harness](tools/v2/verify_win32_pe_v22.py) |
| C-Dogs SDL (Eclipse) | Original Win64 PE32+ input → Cranelift AOT → native ARM64 Android APK; 50,251 blocks; GLES, mixer initialization, active audio track and menu navigation recorded. Player join and active gameplay not verified. | [Device receipt](evidence/v2/cdogs-android/android-receipt.json) |

Device: Moto g51 5G, Android 12, ARM64, Adreno 619. The `star` application remained active for 25+ seconds with no recorded runtime faults and responded to input. It does not exercise audio. The game APK, assets and screenshots are not separately packaged or showcased here; screenshots remain in repository evidence.

Historical CLI application tests used the Python reference frontend and native Rust codegen. The v2.5 graphical test used the pure-Rust frontend. See [Cranelift handover](docs/v2/CRANELIFT_HANDOVER.md) for the backend migration. Tests under QEMU are independent host observations, never evidence of physical Android execution by themselves.

## Quick start

### Build the native compiler

Use a Linux or WSL development host and Rust 1.88+. A suitable cross-linker is needed when linking an executable. The default branch contains experimental development work; use a tag to check out a historical version.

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

### Python CLI, MCP and reference frontend

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev,inspect]'
python -m pip install -r v2/lifter/requirements.txt
cargo build --manifest-path rust/Cargo.toml --locked --release -p chimera-codegen
chimera compile --help
chimera inspect /bin/ls
```

The Python package and inspector keep the historical names `chimera-exec`, `chimera` and `chimera-mcp` for backwards compatibility. An inspector wheel does not supply the complete native compiler or Android toolchain. See the [release page](https://github.com/Khushalzz/Canopus/releases) for published artifacts and their descriptions.

### Verification

```bash
cargo fmt --manifest-path rust/Cargo.toml --all --check
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets --locked -- -D warnings
cargo test --manifest-path rust/Cargo.toml --workspace --locked
CHIMERA_INSPECT_BACKEND=python pytest -q

# Reference lifter (requires its optional dependencies and native/cross toolchains)
(cd v2/lifter && PYTHONPATH=.:tests python -m unittest discover -s tests -p 'test_*.py')
```

These commands are verification steps to run on the current checkout. The historical [M10 receipt](docs/supernova/M10_VERIFICATION_RECEIPT.json) reports failures in the locked workspace test and two verification scripts, and records one legacy suite as not run. Later fixes have not been independently rerun for this README. See the [recovery document](docs/v2/V25-RECOVERY.md) for device-specific procedures.

## Compatibility

The table combines historical release, Eclipse and Supernova evidence. Each receipt is scoped to its recorded workload and tested commit.

| Capability | Status |
|:--|:--|
| Linux x86-64 static CLI → ARM64 | **Verified subset** — tr and Lua |
| Linux x86-64 dynamic ELF → ARM64 | **Verified subset** — SDL application, native library bridges |
| Pure-Rust AOT frontend and Cranelift | **Verified for selected workloads**; broader parity remains open |
| Android ARM64 native application packaging and input | **Verified subset** |
| Hardware GLES | **Verified subset** — `star` and C-Dogs recorded on one physical device |
| Vulkan and DXBC pixel shader | **Verified subset** — specific pixel shader and reference vertex shader |
| Full DXBC vertex + pixel pipeline | **Experimental** — vertex rendering issue remains |
| SDL2 audio and callbacks | **Partial hardware evidence (Eclipse)** — C-Dogs mixer initialization and active AudioFlinger track; in-game music/SFX not yet verified |
| PE32+ Windows application execution | **Verified subset (Eclipse)** — C-Dogs Win64 executable reached interactive Android menus; full gameplay and general Win32 coverage remain open |
| x87/F80, wider SIMD and CPU coverage | **Verified subsets (Supernova)** — native x87 reference vectors and SSE4.2 differential cases; full ISA coverage not established |
| Threads and dynamic ABI | **Verified subsets (Supernova)** — pthreads/TLS, C++ DSO exceptions, plugin loading and i386 multithreading; arbitrary library support remains incomplete |
| Cross-ISA coverage | **6/6 selected routes (Supernova)** — x86-64, AArch64 and RV64GC; no claim of general OS/app compatibility |
| General DirectX, physical DXVK, modern commercial games | **Open** — M9 software Vulkan bridge is not physical DXVK |

The checked translation runtime is not a formally audited security sandbox. Only translate and run authorized, vetted software. Unknown instructions, unmapped memory or unsupported services must refuse admission or trap where implemented. A successful test is evidence for its tested path, not every possible input.

## Technology and attribution

Canopus owns the binary lifting and IR integration, optimization pipeline, native code generation integration, checked execution model, guest library resolution, ABI bridges and verification harnesses. It builds on established open-source engineering:

| Technology | Role |
|:--|:--|
| [iced-x86](https://github.com/icedland/iced) | Rust x86 decoder |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | Offline processor-rule metadata; no runtime Ghidra dependency |
| [Cranelift](https://github.com/bytecodealliance/wasmtime/tree/main/cranelift) | Native object generation for selected target architectures |
| [Goblin](https://github.com/m4b/goblin) | Executable metadata parsing |
| [Relink](https://github.com/weizhiao/Relink) | ELF linker design reference, not a shipped dependency |
| [SDL2](https://github.com/libsdl-org/SDL) | Native Android graphics, input and audio integration |
| [SPIRV-Tools](https://github.com/KhronosGroup/SPIRV-Tools) | Shader validation |
| Android NDK and Vulkan/GLES | Native linking and hardware platform services |

The Python execution tools can discover or configure supported external Wine, DXVK and VKD3D routes. These external components have separate installation and compatibility requirements. See [NOTICE](NOTICE) for attribution and upstream licensing.

## Website

This checkout has a local `web/` directory for the website. It is currently untracked and is not included in the repository checkout for other users.

## Inspector and external runtime routes

The Python CLI and MCP provide inspect, explain, plan, run and setup functionality. That external execution path can use explicitly selected platform runtimes; it is distinct from the AOT compiler. The [previous technical README](https://github.com/Khushalzz/Canopus/blob/7e8ceeb4bbf4887e80952fc86f8e3f99ab298e0f/README.md) documents the historical route matrix, inspection benchmarks and security policy.

---

<div align="center">

<img src="docs/assets/logo.svg" alt="Canopus star emblem" width="64">

**Canopus — Beyond Architecture**

An experimental systems-engineering project.

</div>
