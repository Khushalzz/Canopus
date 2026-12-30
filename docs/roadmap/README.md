# Canopus — development roadmap and release gates

**Latest tagged release:** v2.5.0. **Default branch:** `main` (Eclipse checkpoint plus public documentation). **Active compiler development:** [`supernova/integration`](https://github.com/Khushalzz/Canopus/tree/supernova/integration), latest receipt-backed checkpoint M9. Specialist branches remain available for research. Canopus was previously named Chimera.

See the [current Supernova tracker](SUPERNOVA-STATUS.md) for the evidence-based mapping of Generation II Ascension, III Equinox and IV Infinity, and the [Grand Roadmap](../../README.md#roadmap) for the version codenames. The table below preserves the original 2.x release gates; it is not the latest branch status or a new version assignment.

## Original 2.x release gates

| Version | Goal | Required evidence before release |
|---|---|---|
| 2.0 | Experimental native recompiler foundation | Unified compiler/IR contracts, regression suite, reproducible ELF/PE subset; physical Android execution of an independently sourced CLI; document unsupported paths |
| 2.1 | Linux application compatibility | Strict x87 admission and exact semantics, broader musl startup/stdio/syscalls, bounded guest file access; genuine Linux utilities |
| 2.2 | Windows application compatibility | PE32+, validated imports, CRT/DLL/Win32 services; independent Windows utility parity and device execution |
| 2.3 | Rust-native compiler pipeline | Rust lifter + optimizer + native emitter end to end, differential results against reference; bounded fallback and truthful unsupported paths |
| 2.4 | Android application packaging and media | Installable APK, native interaction, real rendering/audio/input on hardware |
| 2.5 | Graphics and shader compatibility | Validated shader interfaces and semantics, real GPU-backed D3D/GLES/Vulkan rendering, device evidence |
| 2.6 | Broader application and game compatibility (priority) | Independently sourced, licensed PC applications and a terminal or graphical game with reproducible device runs |
| 2.7 | Runtime completeness | Wider ABI and thread correctness, memory safety and resource-limit checks |
| 2.8 | Performance | Representative cold/warm execution and memory measurements versus native/reference baselines |
| 2.9 | Hardening and portability | Full regression and fuzzing, documented compatibility matrix and packaging across supported hosts |

These are scope targets, not promised dates or a claim that all components are complete. Reserve 3.0 for a later independently justified architectural milestone.

## Historical v2.5 integration checkpoint

See [v2.5 recovery](../v2/V25-RECOVERY.md) and [release notes](../releases/v2.5.0.md). Dynamic Linux ELF, Rust-only AOT compilation, Android SDL graphics/input and a translated Vulkan pixel shader have recorded hardware evidence. Windows application wiring, physical audio, translated vertex shader rendering, strict x87 and wider runtime compatibility remain open. Milestone numbers indicate shipped experimental scope, not completion of every original goal. Next priority: more independently sourced PC games and utilities, including Windows support, broader CPU coverage and verified audio.

## Historical integration status and rules

The following entries describe earlier checkpoints; refer to the latest recovery for current limitations.

- Preserves the earlier Step 5/Astra/Gemini physical-Android checkpoint `cf9c2e5`, GLM branch `5f77e2b`, and recovered Gemini source history `d2234e0`. The latter corresponds to sandbox tip `84ab0ee`.
- Standalone F80 kernels, typed IR, explicit unsupported traps, restricted optimizer/lifter, Win32/media/GPU/shader scaffolds and Android native host source are retained. An implementation or cross-compiled library is not proof of application compatibility, a live GPU renderer or a working APK.
- The merged F80 representation uses the shared Python/Rust contract; the interpreter currently admits exact integer/f64 conversions and comparisons only. Full rounding, state and exception semantics, strict x87 lifting, and native lowering remain open. Rust code generation rejects permitted guest directories until its checked native file runtime is implemented.
- Preserve the Python reference implementation, all historical evidence and stable v1.7 behavior. Never silently lower unsupported instructions to guesses. Use QEMU only as an independent execution oracle, not in the final native execution path.
- Previously recorded receipts apply to their original commits and environment; rerun the unified branch before claiming new parity. No release until milestone gates have passed.
- Verified `develop/v2` application checkpoint: independently compiled x86-64 `sbase tr` translated to ARM64 (`--dynamic-calls --allow-unsupported-traps`; unexecuted `vfprintf` `fld`/`movsd` and `lseek`/`syscall 19` branches explicitly trapped exit `124`) passed `34/34` test cases natively on physical Android (`moto g51 5G`, `evidence/v2/sprint4/apps/tr-android-receipt.json`).

## Development methodology from v2.1

Preserve the release milestones above; the following three tracks are planned engineering methods, not new version numbers or shipped AI capabilities.

- **Source-assisted research:** pin licensed third-party source, build paired x86-64/ARM64 binaries, compare semantics and derive reusable rules. Final translation consumes only the input executable; the paired output is an oracle, not a substitute.
- **Trace-guided AOT and bounded JIT:** observe paths using native x86/QEMU reference executions, improve indirect dispatch and runtime modeling; use an internal bounded JIT fallback only when implemented and verified.
- **Strict static compilation:** improve CFG recovery, x87/F80 semantics, syscall/ABI behavior and static admission independently of traces.

Automate the cycle: select application → compile references → translate → differential test → diagnose → propose fix → validate semantics → test unseen inputs and applications → commit reusable improvements. Score correct semantics and new compatibility; reject regressions, output hardcoding, source-dependent translation or copying target reference machine code. Keep train/development and held-out app corpora separate. Performance is measured only after correctness. No external CPU emulator or AI service is required in the final translated executable. A reward-driven agent loop is a proposal, not a trained or implemented model.

## Historical design specifications

Retained for engineering context, not as separate active development tracks:
- [Initial release gate](history/release-gate.md)
- [Rust lifter](history/rust-lifter.md)
- [Windows runtime](history/win32-runtime.md)
- [Android surface and audio](history/android-media.md)
- [GPU and shader architecture](history/gpu-shaders.md)

See [v2 handover](../v2/HANDOVER.md) and [blockers](../v2/BLOCKERS.md) for earlier commands and evidence.
