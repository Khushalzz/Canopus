<div align="center">

<img src="docs/assets/banner.svg" alt="Chimera" width="100%">

# Chimera

**Universal cross-architecture binary recompiler**

Recompile existing binaries for architectures they were never built for.

<img alt="v2.1.0 experimental release" src="https://img.shields.io/badge/v2.1.0-experimental-E67D48?style=flat-square">
<img alt="Rust 1.88+" src="https://img.shields.io/badge/Rust-1.88%2B-E67D48?style=flat-square&logo=rust">
<img alt="Python 3.10+" src="https://img.shields.io/badge/Python-3.10%2B-383D45?style=flat-square&logo=python">
<a href="https://github.com/Khushalzz/Chimera/actions/workflows/ci.yml"><img alt="Core CI" src="https://github.com/Khushalzz/Chimera/actions/workflows/ci.yml/badge.svg?branch=develop/v2"></a>
<a href="https://github.com/Khushalzz/Chimera/actions/workflows/rust.yml"><img alt="Rust core CI" src="https://github.com/Khushalzz/Chimera/actions/workflows/rust.yml/badge.svg?branch=develop/v2"></a>

[Quick start](#quick-start) · [Native Android demonstration](#native-android-demonstration) · [Architecture](#architecture) · [Compatibility](#native-compatibility) · [Benchmarks](#benchmarks) · [Roadmap](#roadmap)

</div>

---

## Overview

Chimera lifts existing executable machine code into a typed intermediate representation (IR), models guest CPU and operating-system behavior, and emits native target code. The long-term goal is universal cross-architecture recompilation; the demonstrated v2.0 scope is **experimental x86-64 ELF/PE32+ → ARM64**. It is not a general-purpose emulator, Windows compatibility layer, or arbitrary application converter.

The verified pipeline combines a Python binary frontend with Rust IR and native ARM64 code generation. The resulting Android executable is native ARM64 machine code linked against the Android runtime; it does not launch QEMU, Wine, Python, or an AI model to translate guest instructions at execution time. The existing v1.7 external runtime mesh remains available as a separate execution path.

| Physical Android | ARM64 oracle | Historical lifter suite | Host Python regression |
|:--:|:--:|:--:|:--:|
| **34/34** | **44/44** | **410/410** | **541 passed per backend** |
| Native device cases | Linux ARM64 differential cases | v2 lifter | 2 skipped per backend |

Verified translation checkpoint: [50c94ee](https://github.com/Khushalzz/Chimera/commit/50c94ee) on `develop/v2` ([v2.0.0 release](https://github.com/Khushalzz/Chimera/releases/tag/v2.0.0)). Local test counts are recorded by the development session; physical Android receipts and GitHub Actions CI runs are separate evidence.

## Native Android demonstration

The flagship application is [sbase tr](https://git.suckless.org/sbase), an independently sourced MIT-licensed text processing utility, pinned at upstream revision `52f075d1fbaea818ae220cf90f800cde38d7fe44`. Chimera translated its compiled x86-64 Linux ELF, not its source code.

```mermaid
flowchart LR
    A[x86-64 ELF] --> B[Python binary lifter]
    B --> C[Typed IR]
    C --> D[Rust ARM64 codegen]
    D --> E[Android NDK linker]
    E --> F[Native ARM64 PIE]
    F --> G[Physical Android]
    A -. reference behavior .-> H[Differential oracle]
    G -. stdout stderr exit .-> H
```

| Artifact | Verified checkpoint |
|:--|:--|
| Original x86-64 ELF SHA-256 | `439140a9c524665307500708f5ec907075882c843d1e068a4d950567c7b4592b` |
| Lifted program | 5,576 blocks, 23,411 effects |
| Linux ARM64 output | 1,651,632 bytes |
| Android ARM64 output | 1,280,432 bytes; PIE; 16 KiB LOAD alignment |
| Android output SHA-256 | `6ccc8549fac3e0c5855c5d694223bf69b65c1027880237baf4f1b3432a4c5e13` |
| Physical device | Moto G51 5G, Android 12, ARM64 |

One recorded Android case used arguments `a-z A-Z`, with input bytes corresponding to `hello world\n`. The actual stdout was `HELLO WORLD\n`, stderr was empty, and exit status was 0. All 34 cases matched the expectations including error paths, UTF-8, binary bytes and randomized inputs. The receipt records matching host/device hashes; its compiler_commit field is null, so it is associated with the checkpoint containing the evidence rather than an independently embedded compiler commit identifier.

[Android execution receipt](evidence/v2/sprint4/apps/tr-android-receipt.json) · [Upstream provenance](evidence/v2/sprint4/apps/tr-provenance.json) · [Upstream license](evidence/v2/sprint4/apps/tr/LICENSE-sbase.txt) · [Reproduce the demo](docs/v2/TR-ANDROID.md)

### Second application — Lua 5.4.7 (v2.1.0)

Chimera also translates an independently built x86-64 [Lua 5.4.7](https://www.lua.org/) interpreter into native ARM64. The Linux x86-64 static ELF guest (`lua-x86`, SHA-256 `221433fe390fbe40d83aa52125b8a2e2ccd07b2a9891c712ac342bcc217cf469`, 3,002,096 bytes) is lifted once; ARM64 outputs are produced only by binary translation, never by compiling Lua for ARM.

| Artifact | Verified checkpoint |
|:--|:--|
| Android ARM64 PIE | `lua-arm64-android`, 14,215,848 bytes, SHA-256 `32d92d7d64876207f494f82c9d55e5647d9c5b9337fa2301b147428fa31af761` |
| Host differential oracle | `12/12` cases byte-identical (`qemu-aarch64 7.2.22` vs native `lua-x86`), plus `2/2` fail-closed exit-124 boundaries (`unpckhpd` in `math.sin`, x87 `fild` in `strtod`) |
| Physical Android | `11/11` cases on Moto G51 5G (`ZD2224M2ZX`, Android 12 / SDK 31, `arm64-v8a`), including `closures_mt.lua`, `hello_sort.lua`, `coroutines_pcall.lua`; host/device hashes match |
| Known boundaries | x87 `fld`/`fild`/`fstp`, remaining packed-double SSE2, and Windows PE admission of `lua-x86.exe` fail closed |

[Android receipt](evidence/v2/lua/lua-android-receipt.json) · [Parity report](evidence/v2/lua/parity-report.json) · [Provenance](evidence/v2/lua/lua-provenance.json) · [Android manifest](evidence/v2/lua/android-manifest.json) · [Differential harness](evidence/v2/lua/run_lua_diff.py)

## Quick start

### Build the experimental compiler from a checkout

On a Linux/WSL development host with Rust 1.88+, CPython 3.10+, and the appropriate target linker:

```bash
git clone --branch develop/v2 https://github.com/Khushalzz/Chimera.git
cd Chimera
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
python -m pip install -r v2/lifter/requirements.txt
cargo build --manifest-path rust/Cargo.toml --locked -p chimera-codegen
chimera compile --help
```

Set `ANDROID_NDK_HOME` to the installed Android NDK (r30 was used for the verified milestone). Given the independently built, matching x86-64 input:

```bash
chimera compile ./tr-x86 --target aarch64-linux-android \
  --output ./tr-arm64-android --dynamic-calls --allow-unsupported-traps
```

For authorized ADB-connected ARM64 Android hardware:

```bash
adb push ./tr-arm64-android /data/local/tmp/chimera-tr
adb shell 'chmod 700 /data/local/tmp/chimera-tr'
adb shell "printf 'hello world\\n' | /data/local/tmp/chimera-tr a-z A-Z"
```

Expected output for the recorded basic case: `HELLO WORLD`. See the [demo guide](docs/v2/TR-ANDROID.md) for hashes and Termux steps.

> **EXPERIMENTAL:** The demonstrated build opts into dynamic calls and explicit unsupported-path traps. Unknown instructions/services terminate with a diagnostic (exit 124) when reached. Do not treat successful compilation as a guarantee of every input or path.

### Install the packaged runtime/inspector

The Python-only install and ABI3 Rust wheels package the CLI, inspector and runtime mesh. Native compilation currently requires the full source checkout, Python lifter, built codegen executable and target linker. Do not assume an inspector wheel alone is a portable compiler distribution.

Stable v1.7 packages remain archived at [v1.7.0](https://github.com/Khushalzz/Chimera/releases/tag/v1.7.0) (`main` stays at `10ba1dc`); experimental `2.0.0` wheels, the Python-only distribution, and the verified `sbase tr` Android bundle are published at [v2.0.0](https://github.com/Khushalzz/Chimera/releases/tag/v2.0.0).

```bash
python -m pip install "git+https://github.com/Khushalzz/Chimera.git@v2.0.0"
chimera --version
chimera inspect /bin/ls
```

## Architecture

| Layer | Implementation | Scope |
|:--|:--|:--|
| Binary frontend | [v2/lifter](v2/lifter/) and [tools/v2](tools/v2/) | Python ELF/PE loaders, x86 decode, typed IR export |
| Shared semantics | [chimera-ir](rust/crates/chimera-ir/) | Typed IR, register/flag state, checked memory and reference evaluation |
| Native emission | [chimera-codegen](rust/crates/chimera-codegen/) | ARM64 selection, checked runtime, linking |
| Compiler experiments | [chimera-lift](rust/crates/chimera-lift/), [chimera-opt](rust/crates/chimera-opt/), [chimera-cli](rust/crates/chimera-cli/) | Restricted Rust-native pipeline and optimizer, not the full demonstrated frontend |
| ABI/runtime | [chimera-abi](rust/crates/chimera-abi/), [chimera-rt](rust/crates/chimera-rt/) | ABI models and restricted runtime services |
| Android/graphics research | [chimera-android](rust/crates/chimera-android/), [chimera-shader](rust/crates/chimera-shader/), [chimera-gpu](rust/crates/chimera-gpu/), [Android host](android/) | Early packaging/media/shader/GPU components; no complete APK or live game claim |
| Inspection | [chimera-core](rust/crates/chimera-core/), [chimera-binary](rust/crates/chimera-binary/), [chimera-bindings](rust/crates/chimera-bindings/) | Native metadata parser and optional ABI3 extension |
| External execution | [chimera](chimera/) | Python CLI, MCP, routing and sandbox policy |

13 Rust crates. Rust 2021, minimum supported Rust 1.88, locked dependencies. The v1.7 inspection extension's `native_translation` capability flag remains false: the v2 compiler is a separate checkout-based CLI pipeline, not an implicit feature of the inspector.

## Native compatibility

| Path | Evidence / status |
|:--|:--|
| x86-64 static-musl ELF → Android ARM64 | **Physically verified** for sbase tr (34 cases) and Lua 5.4.7 (11 cases); earlier owned CLI fixtures also have device evidence |
| x86-64 static-musl ELF → Linux ARM64 | **Oracle verified** for sbase tr, Lua 5.4.7 (12/12 functional + 2 fail-closed trap boundaries) and selected fixtures |
| x86-64 PE32+ → ARM64 | **Host/oracle verified subset** of owned console fixtures; no arbitrary Windows/CRT application claim |
| Strict x87/F80 and scalar floating point | **Incomplete**; exact subset and explicit refusal/traps only |
| mmap/stdio/close/futex | **Restricted runtime**; checked anonymous mappings and selected stdio operations; futex wake does not establish threading support |
| General dynamic linking, native file access, TLS and threads | **Incomplete**; no general loader or full Linux ABI |
| APKs, GUI, Direct3D games | **Experimental research**; no installable APK or physical GPU parity claim |
| Other target ISAs | **Research/roadmap**; no universal recompilation claim |

The sbase output has explicitly trapped unexecuted `fld`, `movsd`, `lseek` (syscall 8) and syscall 19 paths. Strict x87 is still open. Dynamic calls use a checked bounded shadow stack; runtime limits and modeled system calls are not a full guest operating system.

[Current blockers](docs/v2/BLOCKERS.md) · [Handover](docs/v2/HANDOVER.md) · [Roadmap](docs/roadmap/README.md)

## Legacy execution and inspection

The previous external runtime mesh is retained, with its own historical verification and security policy. The following sections describe that separate feature set, not native recompilation.

### 3. Inspect, plan, and execute

On Linux with Bubblewrap installed and functional:

```bash
chimera inspect /bin/ls
chimera explain /bin/ls -- --version
chimera plan /bin/echo --backend native
chimera run /bin/echo --trust-input --sandbox=bwrap -- "hello from Chimera"
```

On Windows, using an OS-provided executable (trusted and **unsandboxed**):

```powershell
chimera inspect C:/Windows/System32/whoami.exe
chimera explain C:/Windows/System32/whoami.exe
chimera run C:/Windows/System32/whoami.exe --trust-input
```

Inspect and explain first. Only use `--trust-input` for a vetted, authorized artifact. Put guest arguments after `--`. Missing runtimes, disallowed routes, or unsatisfied policy may prevent execution.

### Runtime command surface

| Command | Function |
|:--|:--|
| `chimera compile` | Experimental checkout-based native compiler. |
| `chimera inspect` / `probe` | Read executable metadata without launching the guest. |
| `chimera explain` | Show deterministic route selection, prerequisites and admission. |
| `chimera plan` | Plan an explicitly requested backend without launching. |
| `chimera run` | Run an explicitly trusted artifact through one selected backend. |
| `chimera capabilities --matrix` | Evaluate the route registry against host capabilities and stored evidence. |
| `chimera capabilities --validate-receipts` | Validate recorded verification evidence. |
| `chimera setup` | Plan or explicitly apply scoped user-local Ubuntu runtime setup. |
| `chimera register-binfmt` | Inspect or dry-run Linux binfmt_misc registration policy. |
| `chimera mcp` / `chimera-mcp` | Start the local stdio MCP server. |

## External runtime architecture

<p align="center">
<img src="docs/assets/architecture.svg" alt="Chimera architecture: CLI and MCP share backend selection; Rust and Python inspect artifacts into TargetSpec; host and execution policy inform routing to external runtimes" width="100%">
</p>

| Stage | Responsibility | Implementation |
|:--|:--|:--|
| Inspection | Identify executable format, architectures, metadata, dependencies, and warnings. | [Rust binary core](rust/crates/chimera-binary/) or [Python inspector](chimera/artifact_inspection.py) |
| Model | Return normalized inspection information through a typed contract. | [chimera-core](rust/crates/chimera-core/), [PyO3 bindings](rust/crates/chimera-bindings/), [Python bridge](chimera/rust_core.py) |
| Host intelligence | Detect platform, ISA, installed tools, runtime availability and capabilities. | [Host capabilities](chimera/host_capabilities.py), [runtime discovery](chimera/runtime_discovery.py) |
| Routing | Select an eligible execution path and surface refusals deterministically. | [Router](chimera/router.py) |
| Admission and launch | Enforce applicable execution policy, dispatch the selected backend, observe process results. | [Runner](chimera/runner.py), [sandbox](chimera/sandbox.py), platform adapters |
| Verification | Distinguish actual execution evidence from declared or unavailable routes. | [Mesh registry](chimera/mesh_registry.py), [lab](lab/), [receipts](evidence/) |
| Integration | Provide a common interface for developers and authorized local agents. | [CLI](chimera/__main__.py), [MCP server](chimera/mcp_server.py) |

The optional Rust candidate-ranking API is a foundation; the released execution router remains Python. A selected runtime is not silently replaced if it fails. Lab receipts record proof from designated verification workloads rather than treating every successful plan as execution evidence.

## Rust inspection core

The v1.7.0 release introduces a bounded native inspection layer. It provides typed metadata, structured errors, read limits, and a stable Python interface without replacing the existing runtime mesh.

### Cargo workspace

| Crate | Purpose |
|:--|:--|
| [`chimera-core`](rust/crates/chimera-core/) | Typed artifact models, structured errors and candidate-ranking API. |
| [`chimera-binary`](rust/crates/chimera-binary/) | Read-only ELF, PE, Mach-O, APK, WASM and DOS metadata inspection. |
| [`chimera-bindings`](rust/crates/chimera-bindings/) | PyO3 ABI3 native extension, imported as `chimera._chimera_rust`. |

Rust 2021 edition · Rust 1.88 minimum · locked dependency graph. Uses Goblin, wasmparser, Serde, thiserror and PyO3. See [Cargo workspace](rust/Cargo.toml) and [lockfile](rust/Cargo.lock).

### Binary formats

| Format | Inspection scope | Execution boundary |
|:--|:--|:--|
| **ELF** | Class, endianness, architecture, headers and bounded dependency metadata. | Native Linux or an eligible external runtime; dynamic guests need compatible loaders/sysroots. |
| **PE** | Windows architecture, image metadata and bounded normal-import hints. | Windows native/OS emulation or Wine routes; optional Python parser can expose additional metadata. |
| **Mach-O** | Thin and universal slices, platform and dependency information. | Native macOS or scoped Rosetta and other adapters. |
| **APK** | ZIP directory metadata, native ABI hints; Python supplements manifest information. | Eligible Android/ADB/Emulator paths, subject to device and install policy. |
| **WASM** | Module/component recognition, WASI metadata and bounded parsing. | Scoped WASI preview1 runtime models; recognition does not imply executable support. |
| **DOS MZ** | DOS executable header metadata. | Scoped DOSBox routes; the verified guest fixture is a DOS `.COM` program, separate from MZ inspection. |

### Backend selection

| `CHIMERA_INSPECT_BACKEND` | Result |
|:--|:--|
| `auto` (default) | Use the Rust extension if importable; otherwise use Python. |
| `rust` | Require the native extension. Fail explicitly if unavailable. |
| `python` | Select the Python inspector, useful for selective-read ELF workloads. |

```bash
CHIMERA_INSPECT_BACKEND=rust chimera inspect ./app
CHIMERA_INSPECT_BACKEND=python chimera inspect ./app
```

PowerShell:

```powershell
$env:CHIMERA_INSPECT_BACKEND = "rust"
chimera inspect .\app.exe
Remove-Item Env:CHIMERA_INSPECT_BACKEND
```

A Rust parsing rejection is terminal for that request, not an invitation to retry through another parser. The default Rust input ceiling is 512 MiB; format-specific limits cover metadata strings, tables, and ZIP entries. The APK native inspection path does not extract members. Metadata and warnings are not proof that an artifact is safe or executable.

## Benchmarks

**Measured, not assumed.** Rust's current inspector has a native implementation, but not every workload benefits from it. The v1.7.0 performance record includes both favorable and unfavorable results.

<p align="center">
<img src="docs/assets/benchmarks.svg" alt="Warm ELF inspection benchmark on a logarithmic axis: 1 KiB Python 33.47 microseconds, Rust 31.01 microseconds; 32 MiB Python 33.59 microseconds, Rust 16.85 milliseconds" width="100%">
</p>

| Workload | Samples per backend | Python median | Rust median |
|:--|--:|--:|--:|
| Cold, 1 KiB ELF, first inspection | 12 | 2.92 ms | 3.41 ms |
| Cold, 32 MiB ELF, first inspection | 12 | 3.12 ms | 19.87 ms |
| Cold, 1 KiB ELF, subprocess wall | 12 | 78.52 ms | 82.60 ms |
| Cold, 32 MiB ELF, subprocess wall | 12 | 71.76 ms | 94.90 ms |
| Warm, 1 KiB ELF | 1,000 | 33.47 µs | **31.01 µs** |
| Warm, 32 MiB ELF | 40 | **33.59 µs** | 16.85 ms |
| Mixed batch throughput | 40 | **25,802 files/s** | 1,714 files/s |
| Cold, large ELF, peak process RSS | 12 | **15.11 MiB** | 47.00 MiB |

Measured on a Debian 13 x86-64 cloud VM (AMD EPYC 9V74, five visible CPUs), CPython 3.12.14, Rust 1.101.0; benchmark code commit `313f622`, on 2026-12-26. Both backends inspected the same synthetic 1 KiB dynamic ELF and its 32 MiB sparse, zero-padded counterpart. Cold means a new Python process, not an evicted OS page cache; mixed batches contain 31 small files and one large file. RSS includes the interpreter.

- **Small ELF:** warm Rust and Python latency is similar on this host (Rust ~7% lower).
- **Large ELF:** Rust is roughly 502× slower in the measured warm case because it reads the full bounded file while Python reads selected ranges.
- **Binding overhead:** a median 270 ns native `core_info_json` call; 2.02 µs raw Rust JSON inspection of the small ELF; 16.76 µs through the Python wrapper returning a TargetSpec.
- **Optimization target:** selective bounded Rust ELF reads, regression parity, lower peak memory and repeatable comparisons. This work is planned for v1.7.1, not a shipped optimization.

```bash
python scripts/benchmark_rust_inspection.py --rustc-version "$(rustc --version)" \
  --output evidence/phase3/inspection-benchmark.json
```

[Benchmark methodology](docs/phase3-benchmarks.md) · [Raw measurements](evidence/phase3/inspection-benchmark.json) · [Benchmark script](scripts/benchmark_rust_inspection.py)

These are metadata-inspection measurements, **not guest execution speed, game frame rates, CPU translation throughput, or native-versus-emulated application benchmarks**.

## External runtime compatibility

The registry contains 177 route descriptors. It describes what is modeled, which runtimes are available, and whether a route has credible execution evidence. The actual host evaluation is authoritative.

```bash
chimera capabilities --matrix --all-hosts --format markdown
chimera capabilities --matrix --all-hosts --strict
chimera capabilities --validate-receipts
```

The registry uses **exactly five status labels**:

| Status | Meaning |
|---|---|
| **Verified** | Matching real execution evidence, with valid ancestry, for the relevant host context. |
| **Implemented but unverified** | Implemented route without matching live execution proof. |
| **Experimental** | Limited or exploratory route; not a production compatibility claim. |
| **Runtime unavailable** | Required runtime, device or host capability is missing on the evaluating machine. |
| **Unsupported** | Route is rejected or outside the supported scope. |

`--all-hosts` retains static status for other hosts. Historical cross-host receipts are reported separately and do not make a runtime available locally. See the [full compatibility report](docs/phase2-compatibility-report.md).

### 17 receipt-backed routes

These are **historically verified executions on the recorded hosts**, not 17 universally available routes. Every row links to a schema-1 receipt; 21 receipts include repeated Windows probes.

| Recorded host → target | Runtime | Proven workload / evidence |
|---|---|---|
| Windows x64 → Windows x64 | Native | OS console [`whoami.exe`](evidence/w8/github-actions/windows-x86_64-to-windows-x86_64-native__whoami.exe.json) / [`hostname.exe`](evidence/w8/github-actions/windows-x86_64-to-windows-x86_64-native__hostname.exe.json) |
| Linux x64 → Linux x64 | Native | [Self-authored static CLI fixture](evidence/w8/github-actions/linux-x86_64-to-linux-x86_64-native__hello-linux-x86_64-native.json) |
| Linux ARM64 → Linux ARM64 | Native | [Self-authored static CLI fixture](evidence/w8/github-actions/linux-aarch64-to-linux-aarch64-native__hello-linux-aarch64-native.json) |
| Linux x64 → Linux ARM64 | QEMU-user | [Static CLI fixture](evidence/w8/github-actions/linux-to-linux-aarch64-qemu__hello-linux-aarch64.json) |
| Linux x64 → Linux ARM32 | QEMU-user | [Static CLI fixture](evidence/w8/github-actions/linux-to-linux-arm-qemu__hello-linux-arm.json) |
| Linux x64 → Linux i386 | QEMU-user | [Static CLI fixture](evidence/w8/github-actions/linux-to-linux-i386-qemu__hello-linux-x86.json) |
| Linux x64 → Linux RISC-V 64 | QEMU-user | [Static CLI fixture](evidence/w8/github-actions/linux-to-linux-riscv64-qemu__hello-linux-riscv64.json) |
| Linux x64 → Linux MIPS64 | QEMU-user | [Static CLI fixture](evidence/w8/github-actions/linux-to-linux-mips64-qemu__hello-linux-mips64.json) |
| Linux x64 → Linux PPC64LE | QEMU-user | [Static CLI fixture](evidence/w8/github-actions/linux-to-linux-ppc64le-qemu__hello-linux-ppc64le.json) |
| Linux x64 → Linux S390X | QEMU-user | [Static CLI fixture](evidence/w8/github-actions/linux-to-linux-s390x-qemu__hello-linux-s390x.json) |
| Linux x64 → Windows x64 | Wine 9.0 | [Static PE CLI fixture](evidence/w8/github-actions/linux-x86_64-to-windows-x86_64-wine__hello-windows-x86_64.exe.json) |
| Linux x64 → Windows i386 | Wine 9.0 WoW64 | [Static PE CLI fixture](evidence/w8/github-actions/linux-x86_64-to-windows-i386-wine__hello-windows-x86.exe.json) |
| macOS ARM64 → macOS ARM64 | Native | [Mach-O CLI fixture](evidence/w8/github-actions/darwin-aarch64-to-macos-aarch64-mac-native__hello-macos-aarch64.json) |
| macOS ARM64 → macOS x64 | Rosetta 2 | [Mach-O CLI fixture](evidence/w8/github-actions/darwin-aarch64-to-macos-x86_64-rosetta-macos__hello-macos-x86_64.json) |
| Linux x64 → x86 QEMU-system probe | QEMU-system 8.2.2 TCG | [32-bit Multiboot bare-metal serial marker + expected exit 1](evidence/w5/linux-x86_64-to-linux-x86_64-qemu-system__guest-serial.json) |
| Linux x64 → DOS | DOSBox 0.74-3 | [Guest-written `RESULT.TXT`, exact bytes + exit 0](evidence/w9/linux-x86_64-to-dos-dosbox__dos-lab.json) |
| macOS ARM64 → iOS Simulator ARM64 | Xcode / `xcrun simctl` | [Self-authored app, stdout marker + exit 0, iOS 26.5.0](evidence/w7/darwin-aarch64-to-ios-simulator-aarch64__chimera-ios-sim.json) |

The QEMU-system route's registry ID uses `linux-x86_64`; its receipt proves a **32-bit bare-metal fixture**, not a full Linux boot or Linux application compatibility. DOSBox is verified by guest file bytes, never host stdout or exit status alone. The iOS receipt proves a Simulator fixture, not production app compatibility.

### 2 release-documented WSL2 routes (no schema-1 receipts)

| Recorded route | Workload | Evidence category |
|---|---|---|
| Windows → Linux x64 via WSL2 | `sha256sum` | [Historical v1.5.0 release documentation](docs/verification-v1.5.0.md) |
| Windows → Linux ARM64 via WSL2 + QEMU-user | ARM64 `sqlite3` | [Historical v1.5.0 release documentation](docs/verification-v1.5.0.md) |

Together with the 17 receipt-backed routes, these yield **19 historically verified route entries**, not 19 receipt-backed routes. Earlier [WSLg/DXVK graphics evidence](docs/gpu-preflight-proof.md) remains historical and is not a new mesh-wide game or graphics claim.

### Expanded mesh: integrations versus proof

The labels below describe scoped route families; individual route status is authoritative in `chimera capabilities`.

| Integration / model | Honest release scope |
|---|---|
| Native, QEMU-user, Wine | **Verified** executions above; additional host/ISA pairs are **Implemented but unverified**, **Experimental** or **Unsupported**. Dynamic guests need matching loaders/sysroots. |
| Android / ADB / Emulator | Scoped local adapters **Implemented but unverified**; Waydroid / Android Translation Layer **Experimental**; hosted AI execution and remote-TCP ADB **Unsupported**. |
| macOS / Rosetta / Darling / Lima / OrbStack | Native ARM64 + Rosetta fixture **Verified**; Lima routes **Implemented but unverified**; Darling and OrbStack **Experimental**. No Darling GUI guarantee. |
| Wine / WSL2 / DXVK / VKD3D-Proton | Wine CLI fixtures **Verified**; WSL2 historical documentation above; graphics inventory/bridge preflight is not game validation or native DirectX support. |
| QEMU-system / KVM / Hyper-V / AVF / microVM | Bare-metal TCG probe **Verified**; other routes **Implemented but unverified** or **Experimental**. A VM boot never proves in-guest application compatibility. |
| FEX / Box64 / Box86 / felix86 | Supported host pairs **Implemented but unverified**, with limited **Experimental** variants and explicit **Unsupported** pairs. Need ARM/RISC-V-host receipts. |
| iOS Simulator / physical device | ARM64 Simulator fixture **Verified**; other Simulator context **Implemented but unverified**; paired physical devices **Experimental**. DRM, iOS on Linux/Windows and full-system QEMU iOS **Unsupported**. |
| DOSBox | Exact guest-output fixture **Verified** historically; broader descriptors **Experimental**. Windows PE through DOSBox **Unsupported**. |
| WASM / WASI | WASI preview1 adapters **Implemented but unverified**; non-WASI and component/preview2 execution **Unsupported**. |
| BSD / illumos / Solaris | Guest-image/full-system modeling **Implemented but unverified** or **Experimental**; unsupported direct foreign-OS execution remains **Unsupported**. |
| App classification / runtime discovery | Read-only inspection, dependency hints, ranking and manual installation recommendations; not an additional execution backend or proof. |

Any otherwise eligible route may be **Runtime unavailable** on a machine missing its prerequisites. No claim is made for arbitrary applications, games, GUI workloads, production iOS apps or every one of the 177 descriptors.

## Runtime discovery and setup

```bash
python -m chimera.runtime_discovery --format markdown
python -m chimera.runtime_discovery --target-format ELF --guest-os linux --guest-arch aarch64 --policy balanced
chimera capabilities --matrix --all-hosts --format markdown
```

Discovery is read-only. Installation recommendations are manual; Chimera does not silently install runtimes or enable virtualization.

On supported Ubuntu 24.04 x64 hosts, the separate signed-package helper can provision user-local QEMU-user-static and minimal ARM64/RISC-V SQLite sysroots:

```bash
chimera setup --plan
chimera setup --trust-sources
chimera setup --trust-sources --latest-signed
```

Apply requires Ubuntu archive keyring, `apt-helper` and `dpkg-deb`; other distributions should use their own package manager. MCP setup apply additionally requires startup `--allow-setup`, `execute: true` and `trust_sources: true`.

## Connect your AI agent

Example stdio JSON configuration for clients using `mcpServers` (for example Claude Code `.mcp.json` or Cursor `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "chimera": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/Khushalzz/Chimera@v1.7.0", "chimera-mcp", "--allow-root", "/path/to/approved/artifacts", "--allow-executable", "/path/to/approved/artifacts/my-app"]
    }
  }
}
```

For Codex (`config.toml`):

```toml
[mcp_servers.chimera]
command = "uvx"
args = ["--from", "git+https://github.com/Khushalzz/Chimera@v1.7.0", "chimera-mcp", "--allow-root", "/path/to/approved/artifacts", "--allow-executable", "/path/to/approved/artifacts/my-app"]
```

Use real absolute approved paths (forward-slash Windows paths are accepted). Omit `--allow-executable` for planning only. Never allow a filesystem root.

| MCP tool | Purpose |
|---|---|
| `inspect` | Offline binary metadata |
| `explain` | Deterministic route plan |
| `run` | Plan by default; execute only with explicit authorization |
| `setup` | Plan by default; offline setup only with explicit authorization |

See [SKILL.md](SKILL.md). Supported MCP protocol versions: 2025-11-25, 2025-06-18 and 2025-03-26.

## Security model

Chimera is a local execution tool, not a promise that an unknown executable is safe. Inspection does not launch the guest; execution is intentionally opt-in.

| Control | Boundary |
|:--|:--|
| Explicit trust | CLI requires `--trust-input`; MCP actual execution requires approval of the exact artifact and arguments plus `execute: true` and `trust_input: true`. |
| Filesystem scope | MCP requires approved roots and rejects a filesystem root; paths are checked for containment. |
| Integrity | Approved MCP executables are SHA-256 hashed on server startup and checked again before execution. |
| Process isolation | Supported non-graphics Linux native/QEMU-user MCP execution defaults to fail-closed Bubblewrap; missing sandbox prerequisites are refused. |
| Launch discipline | Bounded process execution, sanitized child environment, literal arguments and no shell; no implicit fallback after a selected runtime fails. |
| Setup policy | Runtime recommendations are read-only; explicit trust and authorization are required for supported setup apply. |

**Important:** Wine, WSL2, graphics, and experimental adapters are not protected by Chimera's supported Linux Bubblewrap sandbox. Other MCP routes require explicit consent to startup `--unsandboxed` mode. Do not use this mode to run untrusted software. The native parser's bounds reduce exposure to malformed inputs; they do not establish malware resistance or replace OS isolation.

See [sandbox implementation](chimera/sandbox.py), [MCP contract](SKILL.md), [runtime setup](docs/runtime-setup.md), and [compatibility report](docs/phase2-compatibility-report.md).

## Historical verification

Chimera tracks three distinct types of evidence: source-level regression tests, wheel installation tests, and observable guest execution. Passing one does not imply the others.

### Rust foundation — Phase 3

| Verification | Recorded result |
|:--|:--|
| Native Rust workspace | 15 tests passed, formatting, locked compile, strict Clippy |
| Minimum supported Rust | Locked all-targets check on Rust 1.88.0 |
| CPython with explicit Rust backend | 465 passed, 4 skipped |
| CPython with explicit Python backend | 465 passed, 4 skipped |
| Clean Python-only install | 443 passed, 26 skipped |
| Hosted Linux x86-64 / ARM64 | Both full regression suites and installed wheels |
| Hosted Windows x86-64 / macOS ARM64 | Portable inspection suites and installed wheels |

The [Phase 3 CI run](https://github.com/Khushalzz/Chimera/actions/runs/51931163005) passed all four platform jobs, plus minimum-Rust and Python-only checks at code checkpoint `3cc44d9`. These are recorded Phase 3 results; the live CI badges at the top reflect develop/v2. The four wheels are published in the [v1.7.0 release](https://github.com/Khushalzz/Chimera/releases/tag/v1.7.0).

### External runtime mesh — Phase 2

The [cross-platform campaign](https://github.com/Khushalzz/Chimera/actions/runs/51819530953) passed Linux x86-64, Linux ARM64, Windows, QEMU-system, DOSBox, combined macOS native/Rosetta/iOS Simulator, and the matrix-report job at `580bbec`. The release record includes 21 validated receipts on 17 distinct routes. Two release-documented WSL2 routes are kept separately.

Each receipt records relevant host/runtime details, the workload and observable result, exit status, evidence commit and its limits. Historical receipts are retained as historical records; they do not assert current-host availability or arbitrary application support.

Three local Windows receipts mark privacy redactions while preserving output digests and execution metadata. Live QEMU-user tests may skip when their runtimes are unavailable; skips are not counted as live execution proof.

[Phase 3 verification record](docs/phase3-progress.md) · [Compatibility report](docs/phase2-compatibility-report.md) · [Receipt directory](evidence/) · [Rust workflow](.github/workflows/rust.yml) · [Lab workflow](.github/workflows/phase2-lab.yml)

## Build and develop

```bash
git clone --branch develop/v2 https://github.com/Khushalzz/Chimera.git
cd Chimera
python -m pip install -e ".[dev]"
python -m pytest -q
```

Build the optional Rust wheel from source with Rust 1.88+ and Maturin:

```bash
python -m pip install maturin
maturin build --release --locked --out dist
python -m pip install --force-reinstall dist/*.whl
python -I -c "from chimera import rust_core; print(rust_core.load_extension().__file__)"
```

Workspace checks:

```bash
cd rust
cargo fmt --all --check
cargo check --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Return to the repository root before running the Python suite. With the compiled extension installed, use both backends to check differential behavior:

```bash
CHIMERA_INSPECT_BACKEND=rust python -m pytest -q
CHIMERA_INSPECT_BACKEND=python python -m pytest -q
```

On PowerShell, set the equivalent environment variable before each test run. A normal `pip install .` builds the Python-only distribution. The release wheels include the native module and Python package under the same distribution name, `chimera-exec`.

### Repository structure

```text
rust/
  crates/
    chimera-core/        Typed models, errors, candidate ranking
    chimera-binary/      Bounded native metadata inspectors
    chimera-bindings/    PyO3 ABI3 extension
chimera/                 CLI, MCP, router, runtime adapters and sandbox policy
tests/                   Regression, differential and integration tests
lab/                     Self-authored runtime verification fixtures
evidence/                Execution receipts and measured benchmark samples
docs/                    Architecture, backend guides and release records
archive/lifter-research/ Historical translation research, outside default tests
```

## Roadmap

The established [v2.0–v2.9 roadmap](docs/roadmap/README.md) retains Linux compatibility, Windows compatibility, Rust-native compilation, Android packaging, graphics, games, runtime completeness, performance and hardening.

Starting in v2.1, pursue automated compatibility learning: source-assisted paired-binary research, trace-guided AOT with a future bounded JIT, and strict static analysis. Candidate fixes must pass differential semantic tests and unseen workloads. This is a planned development methodology, not an existing trained AI system.

## Contributing

Read [AGENTS.md](AGENTS.md) and the [active handover](docs/v2/HANDOVER.md). Work on develop/v2 or short-lived feature branches; main preserves the stable v1.7 history. Report a pinned input, actual commands, observed versus expected output and the smallest reproducible failure. Do not weaken tests or specialize translation to expected outputs.

[Changelog](CHANGELOG.md) · [GitHub Issues](https://github.com/Khushalzz/Chimera/issues) · [Releases](https://github.com/Khushalzz/Chimera/releases)

<div align="center">
<img src="docs/assets/logo.svg" alt="Chimera" width="62">

**CHIMERA** · Native recompilation, verified behavior
</div>
