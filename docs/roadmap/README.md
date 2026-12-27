# Chimera 2.x — unified development roadmap

**Active development:** `develop/v2`. **Stable release:** `main` (v1.7.0). The previous sandbox v2.5/v3.0/v3.5 labels were research-track names, not released versions. Their source and history are consolidated here; all future public milestones use the 2.x sequence. The v2.0 application milestone is verified; release publication is separate from the development checkpoint.

## Release milestones

| Version | Goal | Required evidence before release |
|---|---|---|
| 2.0 | Experimental native recompiler foundation | Unified compiler/IR contracts, regression suite, reproducible ELF/PE subset; physical Android execution of an independently sourced CLI; document unsupported paths |
| 2.1 | Linux application compatibility | Strict x87 admission and exact semantics, broader musl startup/stdio/syscalls, bounded guest file access; genuine Linux utilities |
| 2.2 | Windows application compatibility | PE32+, validated imports, CRT/DLL/Win32 services; independent Windows utility parity and device execution |
| 2.3 | Rust-native compiler pipeline | Rust lifter + optimizer + native emitter end to end, differential results against reference; bounded fallback and truthful unsupported paths |
| 2.4 | Android application packaging and media | Installable APK, native interaction, real rendering/audio/input on hardware |
| 2.5 | Graphics and shader compatibility | Validated shader interfaces and semantics, real GPU-backed D3D/GLES/Vulkan rendering, device evidence |
| 2.6 | Real application and game demos | Independently sourced, licensed PC applications and a terminal or graphical game with reproducible device runs |
| 2.7 | Runtime completeness | Wider ABI and thread correctness, memory safety and resource-limit checks |
| 2.8 | Performance | Representative cold/warm execution and memory measurements versus native/reference baselines |
| 2.9 | Hardening and portability | Full regression and fuzzing, documented compatibility matrix and packaging across supported hosts |

These are scope targets, not promised dates or a claim that all components are complete. Reserve 3.0 for a later independently justified architectural milestone.

## Integration status and rules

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
