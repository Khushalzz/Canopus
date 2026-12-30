# Operation Supernova — development status

**Receipt-backed checkpoint:** M9 (2026-12-30). **Active development:** [`supernova/integration`](https://github.com/Khushalzz/Canopus/tree/supernova/integration). **Tagged release:** v2.5.0. **Default branch:** Eclipse checkpoint plus public documentation; Supernova source is not merged here.

Supernova accelerates the Grand Roadmap toward Generation II (Ascension), Generation III (Equinox) and Generation IV (Infinity). A milestone receipt proves the scoped workloads and checks recorded in it. It does not imply general application support, production readiness, or that a roadmap version is released.

## Verified checkpoint ledger

| Milestone | Recorded development results | Remaining qualification |
|---|---|---|
| M0 Horizon | x86 lifting, TLS, AVX2 and page-protection corrections | Not full ISA coverage |
| M1 Unification | Unified Horizon and Eclipse, preserving existing Android/Windows evidence | Historical receipts retain their original scopes |
| M2 Runtime and lifting | Guest runtime, pthreads/futexes, ELF TLS/DSO loader, P-code fallback and exact x87 vectors; six directed ISA combinations | Selected AOT matrix, not general application parity |
| M3 Atlas / Spectra / Velocity | Typed FFI and callbacks, D3D11 sample, bounded region cache; 350k blocks compiled under 468 MiB peak RSS | Sample used software rasterizer; synthetic scaling workload |
| M4 Real binary scaling | Stock BusyBox compiled at roughly 341 MiB ARM64 peak RSS, 10/11 applets; genuine C++ exceptions across DSOs | `sort` was blocked, repaired in M5 |
| M5 Ascension | BusyBox 11/11, generalized indirect recovery, i386 ELF32/PE32 AOT fixtures | Not a complete 32-bit Windows loader |
| M6 Advanced runtime | Guest plugin loading, i386 threads, SSE4.2 differential verification (14,539 cases), genuine Lavapipe offscreen rendering | Selected fixtures and software Vulkan |
| M7 Linux compatibility | BusyBox 20/20, stock GNU `sha256sum`, VFS and bounded parallel compilation | Broader dynamic Linux software still needs verification |
| M8 Validation and cache | Real x86 ptrace differential validation, bounded IR equivalence, SHA-256 cache integrity and shared-FD lifecycle | Stock GNU `sed` still blocked in this checkpoint |
| M9 Integration | Stock GNU `sed` 8/8 stream workloads and writable in-place edit; AArch64→x86-64 Vulkan 1.1 bridge with exact 4096-byte readback; sub-second warm BusyBox compilation; further sandbox hardening | C/POSIX locale only, software Vulkan, shift-by-zero flag gap recorded |
| M10 | In progress | No integrated verification receipt yet; do not claim completion |

The [M9 checkpoint](https://github.com/Khushalzz/Canopus/commit/c4294270fd0bb733240df1278e93d27b75c61ce4) contains the cumulative [verification receipts](https://github.com/Khushalzz/Canopus/tree/c4294270fd0bb733240df1278e93d27b75c61ce4/docs/supernova) and archived progress ledger. The GitHub import preserved source trees and merge relationships; original tested SHAs are retained in receipts.

## Grand Roadmap coverage

| Track | Evidence-based state | What remains |
|---|---|---|
| Generation I — Foundations | Historical releases established the interface, external-runtime mesh and Rust inspector | Continued maintenance |
| Generation II — Ascension (v2.9) | Native Rust AOT, ELF/PE experiments, guest loading/ABI services, threads, i386 ELF32/PE32 fixtures, physical Android APK and SDL evidence | General Win32/PE32 compatibility, wider Android apps, active game verification, real GPU-backed DirectX |
| Generation III — Equinox (v3.5) | AArch64 guest lifting, bidirectional x86-64/AArch64 compilation and selected reverse ABI paths | Mature bidirectional OS and library coverage, representative app corpus |
| Generation IV — Infinity (v4.9) | RV64GC target and guest lifting; all six directed ISA combinations verified on selected AOT fixtures; shared runtime and P-code infrastructure | Broader ISA/OS extension coverage, performance and correctness across representative apps, portability |
| Cross-cutting validation | Bounded differential/SMT validation, executable caching and VFS policies | Independent regression and fuzz testing, production hardening, proof scope and performance measurements |

The six-direction fixture matrix is in the [M2 receipt](https://github.com/Khushalzz/Canopus/blob/c4294270fd0bb733240df1278e93d27b75c61ce4/docs/supernova/M2_VERIFICATION_RECEIPT.json). These are native-code output observations under a host reference harness, not physical-device verification for every ISA.

## Real software evidence

- [Compatibility matrix](https://github.com/Khushalzz/Canopus/blob/c4294270fd0bb733240df1278e93d27b75c61ce4/docs/supernova/COMPATIBILITY_MATRIX.json): sbase, Lua, SQLite, BusyBox and coreutils subsets; includes unresolved 7-Zip limitations.
- [M9 receipt](https://github.com/Khushalzz/Canopus/blob/c4294270fd0bb733240df1278e93d27b75c61ce4/docs/supernova/M9_VERIFICATION_RECEIPT.json): unchanged GNU `sed` with real guest DSOs and the tested C/POSIX locale behavior. Cached BusyBox median wall times 366.4 ms ARM64 and 440.76 ms RV64 are warm compilation-cache measurements, not application execution speedups.
- [Physical C-Dogs SDL receipt](../../evidence/v2/cdogs-android/android-receipt.json): original Win64 executable, 50,251 translated blocks, Android APK on Moto g51 5G, first frame, hardware GLES, successful mixer initialization, active audio track and menu navigation. Player join remained blocked; active gameplay and in-game audio were not verified.
- [Physical Android Vulkan shader receipt](../../evidence/v2/gpu-vulkan/adreno619-receipt.json): translated DXBC pixel shader with reference vertex shader. Full translated vertex/pixel pipeline and physical DXVK are not established.

## M10 acceptance criteria

M10 remains open. Its intended outcomes are:

- PROMETHEUS: fix and hardware-reference-check shift/rotate flags.
- SPECTRA: translate an unchanged third-party Vulkan compute sample and verify output independently; distinguish software Vulkan from physical GPU runs.
- VELOCITY: investigate proof-gated semantic reuse across genuinely different binaries, reporting verification overhead, reuse rate and net compilation savings; improve cold compilation. Identical-byte cache hits do not count as semantic reuse.
- AEGIS: complete concurrent FD/shared-offset stress testing and isolation checks without weakening safeguards.
- ATLAS: execute stock OpenSSL against real hash, encryption/decryption and certificate-parsing workloads.
- Publish the actual regression results, failed workloads and unresolved blockers before marking the milestone complete.

M11 and beyond will be scoped using M10 evidence rather than assigned artificial release dates. Prefer real application execution, research evaluation against prior art and reproducible independent tests to additional synthetic-only demonstrations.

## Release boundary

New compiler code and receipt-backed development work remain on the Supernova branch until an explicit integration decision and appropriate release gate. This public documentation is not a version bump, code merge, or fresh rerun of historical test receipts. No universal application-support percentage or new research claim is established by the milestones alone.
