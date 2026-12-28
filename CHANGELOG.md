# Changelog

## [2.5.0] — Canopus: Beyond Architecture (experimental)

- Rebrand the project as Canopus; keep the existing package, crate, CLI and MCP identifiers for compatibility.
- Demonstrate pure-Rust x86-64 dynamic ELF lifting and Cranelift AOT ARM64 code generation for an independent SDL graphical application, with physical Android graphics and input verification.
- Add dynamic ELF dependency/relocation support, native Linux libc/SDL bridge, Android lifecycle and packaging support, and shared ABI dispatch metadata.
- Expand PE32+ loader and native Win32 runtime groundwork. Windows end-to-end application execution remains experimental and CLI integration is pending.
- Validate selected DXBC SM5 shaders as SPIR-V and execute a translated pixel shader on physical Adreno 619 Vulkan hardware with bit-exact readback; translated vertex shader rendering remains unresolved.
- Audio bridge is implemented but physical audio remains unverified. The game APK and screenshots are not standalone release attachments.
- Preserve prior sbase tr and Lua device evidence, including explicit unsupported-path limits.
- Release publication is gated on final integrated regression. See [release notes](docs/releases/v2.5.0.md) and [recovery](docs/v2/V25-RECOVERY.md).

## [2.1.0] — Lua 5.4.7 on Native ARM64 — 2026-12-27

- Translate independently sourced Lua 5.4.7 x86-64 binaries to native ARM64: `lua-x86` (static x86-64 ELF, zig 0.17.1, SHA-256 `221433fe390fbe40d83aa52125b8a2e2ccd07b2a9891c712ac342bcc217cf469`, 3,002,096 bytes) is lifted once and emitted as `lua-arm64-musl` and the Android PIE `lua-arm64-android` (14,215,848 bytes, SHA-256 `32d92d7d64876207f494f82c9d55e5647d9c5b9337fa2301b147428fa31af761`).
- Extend `chimera-ir`, `chimera-opt`, `chimera-codegen`, `chimera-abi` and `chimera-lift` with scalar IEEE-754 f32/f64 lowering, SSE2/NEON SIMD ops, indirect call/jump dispatch for Android PIE, bounded `--allow-dir` file runtime (`openat`/`readv`/`lseek`/`fstat`/`ioctl`/`brk`/`rt_sigaction`), and 108/108 `KERNEL32.dll` + `msvcrt.dll` thunk resolution for `lua-x86.exe`.
- Differential parity (`qemu-aarch64 7.2.22` vs native `lua-x86`, `evidence/v2/lua/parity-report.json`): 12/12 corpus and CLI cases byte-identical, plus 2/2 fail-closed exit-124 boundaries (`unpckhpd` in `math.sin`, x87 `fild` in musl `strtod`).
- Physical Android verification (`evidence/v2/lua/lua-android-receipt.json`): 11/11 cases passed on `moto g51 5G` (`ZD2224M2ZX`, Android 12 / SDK 31, `arm64-v8a`), including `closures_mt.lua`, `hello_sort.lua` and `coroutines_pcall.lua`; host and device artifact hashes match. The receipt now records `compiler_commit` `7d13caf`.
- Resolve the `closures_mt.lua` stack-padding fault by zero-filling the modeled OS stack for real `process_entry` programs while keeping strict `.stack_defined` validation for synthetic IR tests.
- Sync `evidence/v2/lua/lua-provenance.json` with the actual `lua-x86` binary recorded by `parity-report.json` and `SHA256SUMS` (previously stale after rebuild).
- Known boundaries unchanged: x87 `fld`/`fild`/`fstp` (floating-point literals, `%f`), remaining packed-double SSE2 (`unpckhpd`, `shufpd`, `cvttpd2dq`), and Windows PE admission of `lua-x86.exe` (MinGW `.tls` directory) still fail closed.

## [2.0.0] — Experimental Native Recompiler — 2026-12-27

- Restore and extend the binary lifter, typed IR and Rust native ARM64 code generator; preserve the v1.7 runtime mesh.
- Introduce the checkout-based `chimera compile` ELF/PE32+ command and Android ARM64 linking.
- Translate independently sourced x86-64 sbase tr; record 34/34 physical Android cases and 44/44 host differential cases at checkpoint `50c94ee`.
- Add checked dynamic calls/returns, expanded scalar and dispatch handling, bounded Linux runtime services and explicit unsupported-path traps.
- Publish Python-only source/wheel distributions, CI-built ABI3 inspector wheels (`x86_64`, `aarch64`, `win_amd64`, `macos_arm64`), and the verified native `sbase tr` Android demo kit (`tr-arm64-android`, `tr-x86`, provenance, license notices, hardware receipt, and SHA-256 sums); packaged wheels contain only the inspector/runtime CLI (`chimera compile` requires a source checkout).
- Preserve historical research and introduce the planned automated compatibility-learning methodology for v2.1 onward.
- Strict x87, general guest OS compatibility, full Rust frontend and APK/graphics support remain incomplete. No universal application claim.


## [1.7.0] — Rust Core Foundation — 2026-12-26

- Add an optional CPython 3.10+ ABI3 Rust inspector for ELF, PE, Mach-O, APK, WASM, and DOS MZ metadata. Select the inspector with `CHIMERA_INSPECT_BACKEND`.
- Add locked Rust checks, differential tests, optional platform wheels, and reproducible inspection benchmarks. The standard Python installation continues to use Setuptools.
- Document the large-ELF inspection regression, the Python backend override, and the v1.7.1 selective-read plan.

## [1.6.0] — Universal External Runtime Mesh — 2026-12-25

### Added

- Unified compatibility registry: 177 route descriptors using exactly five labels — **Verified**, **Implemented but unverified**, **Experimental**, **Runtime unavailable**, **Unsupported** — with current-host availability separate from historical evidence.
- 21 valid schema-1 execution receipts covering 17 distinct routes; two additional WSL2 routes are historical release-document records, not receipt files.
- Scoped external mesh integrations for multi-architecture QEMU-user, Android/ADB/Waydroid, macOS/Rosetta/Darling/Lima/OrbStack, Wine/WSL2 graphics bridges, QEMU-system and virtualization/microVM backends, FEX/Box64/Box86/felix86, iOS Simulator/device, DOSBox, WASI and foreign-OS guest-image modeling. An integration is not a verification claim.
- Read-only application classification, dependency/graphics hints, deterministic runtime discovery, policy-based ranking and manual installation recommendations.
- Genuine hosted-runner proof for an x86 QEMU-system bare-metal serial fixture, exact DOSBox guest-written output, and a self-authored ARM64 iOS Simulator app.
- Consistent package, CLI (`chimera --version`), registry and MCP version metadata; three release-metadata regression tests.
- Updated README with pinned zero-clone Git/uvx usage, receipt-linked compatibility, explicit limitations and the preserved dark brand assets.

### Fixed

- QEMU x86 `-kernel` fixture: replaced an invalid raw 16-bit flat image with a 32-bit Multiboot v1 image, correct address/header checksum and expected `isa-debug-exit` status.
- DOSBox positional command order, artifact-directory working directory and plan-target checks. The DOS `.COM` fixture now uses PSP-aware `ORG 0x100` pointers and failure exits, with exact `RESULT.TXT` bytes required for proof. Exit status alone is never accepted.
- iOS Simulator non-PTY console launch, bounded discovery/boot/cleanup, boot ownership reporting, stage diagnostics and realistic fixture timing/signing. User artifacts are not re-signed.
- macOS native, Rosetta and iOS Simulator verification now share one Apple runner; the iOS job remains on macOS.
- Cross-platform pytest imports, Hyper-V test-only PowerShell mocks and AVF fixture executable bits without weakening product checks.
- Lab plan refusals return failure; verification jobs no longer hide failures through `continue-on-error`. Targeted dispatch supports affected-job retries.

### Security

- Preserved explicit execution trust, executable digests, allowed-root/path containment, sanitized child environments, bounded no-shell execution and fail-closed supported Linux Bubblewrap/MCP behavior.
- Preserved archived-lifter refusals and default exclusion of translation research. No Rust migration, new implementation phase, fallback routing or automatic runtime installation.
- Sanitized personal machine paths from public documentation. Three local Windows receipts explicitly mark privacy redactions and retain original stdout digests, artifact hashes, evidence commit SHAs and execution results. Hosted Windows receipts remain unredacted.
- Release tagging and publication are gated by local checks and core CI on the final release commit; existing live cross-platform evidence is reused only for unchanged execution behavior.

### Known limitations

- Most registered routes are not receipt-backed; status depends on host/runtime/device prerequisites. Static descriptors never establish universal compatibility.
- Static CLI fixtures, a bare-metal VM probe and a Simulator app do not demonstrate arbitrary applications, GUI/game compatibility, full guest-OS application support or production iOS compatibility.
- KVM/Hyper-V/AVF, ARM/RISC-V accelerated translators, WASI and BSD/illumos/Solaris guest-image routes still require live host-specific receipts. Physical iOS devices remain **Experimental**.
- WSL2's two historical release records were not rerun in the restricted Windows development environment. No security-policy bypass was attempted.
- LoongArch64 fixture compilation was unavailable in the Ubuntu 24.04 lab toolchain. Graphics discovery/preflight is not comprehensive GPU enumeration or game validation.
- Bubblewrap does not protect Wine, graphics, WSL2 bridges or experimental adapters; trusted unsandboxed execution remains a risk.

### Verification references

- [Completed cross-platform campaign 51819530953](https://github.com/Khushalzz/Chimera/actions/runs/51819530953).
- [Pre-release main core CI 51821697722](https://github.com/Khushalzz/Chimera/actions/runs/51821697722).
- [Release notes and validation](docs/release-v1.6.0.md), [compatibility report](docs/phase2-compatibility-report.md), [execution receipts](evidence/).

## Historical releases

The existing [v1.5.0 release evidence](docs/verification-v1.5.0.md) and its recorded commit SHAs are preserved unchanged as historical records.

[1.7.0]: https://github.com/Khushalzz/Chimera/releases/tag/v1.7.0
[1.6.0]: https://github.com/Khushalzz/Chimera/releases/tag/v1.6.0
