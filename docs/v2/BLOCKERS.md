# Canopus — Blocker Ledger

> **Historical v2.0 integration caveats:** strict x87 remains blocked, native F80 lowering and bounded native file access are incomplete, and the GPU/media prototypes require genuine device verification. See [unified roadmap](../roadmap/README.md). The earlier entries below retain their historical context.

## Current v2.5 blockers

See [V25-RECOVERY.md](V25-RECOVERY.md): Win32 compiler integration, audio playback proof, Vulkan vertex shader discrepancy, runtime address-space overlap and final regression. Strict x87 and broader ABI/thread coverage remain open. Historical blockers below retain their original scope.

## Sprint III current blockers, superseding older entries

Strict admission stops at x87 FLD in printf, allocator 0x1003cf9 and argv 0x1003a59. Both commands exited 1 in WSL.

```bash
cd ~/chimera
source ~/venvs/lifter/bin/activate
for a in alloc argv; do
  python tools/v2/ir_export.py --elf build/sprint2/musl-$a-original --out build/s3/$a-strict.json --allow-vector --linux-runtime --guest-entry
done
```

Opt-in --allow-unsupported-traps emits terminal faults for unimplemented instructions or services. The tested paths succeed. The trap PC sets include ordinary HLT and are listed in the receipts. General x87, arbitrary syscall semantics, recursive continuations and the DBT ceiling remain open. Static limits are 32 continuation frames, 100,000 blocks and 800,000 transfers. Repeated continuations reject. Guest stack checks remain independent. Anonymous mappings have a monotone 16 MiB budget. Single-thread only. B10 and B11 remain open.

Ordered by impact on real executable admission. Each entry: status, evidence, next action.

| ID | Blocker | Status | Evidence | Owner |
|---|---|---|---|---|
| B1 | Archived lifter incomplete after `7010b7d` archive move (`__main__.py`, `runner.py`, `metadata.py` absent from `archive/lifter-research/chimera/`) | **Resolved** (`f1b0bbe` restored from `61113d6` into `v2/lifter/`) | `docs/v2/BASELINE.md` | Main |
| B2 | Musl saved-register target lost across memset/joins | String probe resolved with bounded historical-target whitelist and runtime guards; argv/allocation expansion pending | evidence/v2/musl-aot-sprint2.json | Solo |
| B3 | Conditional register definedness at joins (e.g. BSR zero-input: destination undefined, only ZF defined) | **Resolved in v2 lifter** (`Facts.join` strict must-defined + `maybe_defined`, `BSR`/`BSF` runtime select) | `v2/lifter/tests/test_stage2_dbt_and_joins.py` | Main |
| B4 | DBT 512-block cap blocks larger guests (mini-libc argv 1566 blocks, alloc 652 blocks) | **Resolved in v2 lifter** (`dbt.MAX_BLOCKS = 4096` with bounded per-block/step limits) | `v2/lifter/tests/test_stage2_dbt_and_joins.py` | Main |
| B5 | GCC emits `endbr64` | Resolved in restored v2 lifter (`b64f06f`); archive unchanged | exact encoding no-op admission | Solo |
| B6 | TLS / static TLS loader not integrated into main admission path | **Integrated in v2 lifter/tools** (`allow_tls_metadata=True` gated on `linux_entry and allow_linux_runtime`) | `v2/lifter/tests/test_static_tls_loader.py` | Main |
| B7 | Windows PE loading, relocations, imports, Win64 ABI and Win32 APIs | Limited foundation integrated (`d1fccdb`); real application compatibility open | v2/lifter/chimera/{pe_loader,pe_reloc,win32_abi,win32_imports}.py | Solo |
| B8 | Rust native ARM64 backend | Scalar/vector/NEON/TLS/startup runtime, `DynamicCall`/`DynamicRet` shadow stack, `close`/`futex_wake_private`/`mmap_anon` hint, `100M` step budget, and full native `sbase tr` parity achieved; broader instruction/file runtime migration continues in `v2.1+` | `rust/crates/chimera-codegen`; `evidence/v2/sprint4/apps/tr-android-receipt.json` | Main |
| B9 | Android NDK/Bionic executable emission | API 28 ARM64 PIE emission (`16KB` `PT_LOAD` align, `/system/bin/linker64`) verified natively on Android 12 hardware for `sbase tr` | `tr-arm64-android` SHA-256 `6ccc8549...`; `tr-android-receipt.json` | Main |
| B10 | Physical ARM64 Android device hardware execution of an independently sourced CLI | **Verified for `sbase tr` on `moto g51 5G` (`ZD2224M2ZX`, Android 12 / SDK 31, `arm64-v8a`)**: `34/34` native cases passed | `evidence/v2/sprint4/apps/tr-android-receipt.json` | Main |
| B11 | `v2.0.0` release readiness & scope gate | Experimental `v2.0` real-CLI physical Android gate met via `--dynamic-calls --allow-unsupported-traps` (unexecuted x87/`lseek`/`syscall 19` branches trapped `124`); strict non-trap `x87` (`v2.1`), Win32 PE real-app (`v2.2`), and explicit user authorization required before merging to `main` / tagging `v2.0.0` | `docs/roadmap/README.md`; `tr-android-receipt.json` | Main |

## Latest semantic milestone

- Original `SHL r14,CL`, `DIV ECX`, locked byte CMPXCHG, XADD and FS-store barriers are lowered. Allocator now stops at the independent static call-depth limit (`0x1003367`, depth 8); argv has advanced through XADD into vector admission.
- CL-shift AF and count>1 OF remain conditionally undefined; later reads are rejected unless a defining instruction intervenes. DIV/IDIV zero and overflow are explicit traps.
- Full native argv/allocator execution and compile-once runtime arguments remain open. No physical Android claim.


- Real musl string: working through Python frontend + Rust native ARM64 backend (3 input cases); Android NDK artifact linked, hardware not verified.
- Broader musl: allocator reaches unsupported `DIV ECX` at `0x1005c84`; stdio requires a new admission run after tested BT/LOCK CMPXCHG support.
- Dynamic CL shifts do not yet expose conditional flag-definedness; any flag use before another defining instruction is rejected.
- Rust frontend still consumes Python-exported binary IR. Linux process arguments remain compile-time embedded. Windows OS model remains standard-stream-only and single-threaded; no general DLL/file/heap/Win32 compatibility claim.
- NDK artifacts do not resolve B10/B11. Original Windows executable execution is still unverified.

## Non-negotiable correctness rules
- Never drop admission/validation checks to make unsupported binaries appear compatible.
- Unknown indirect targets, unknown states and violated resource limits fail explicitly.
- QEMU-user on x86 host is an independent observation oracle only; never the translation mechanism, never Android evidence.

## Lua 5.4.7 (`v2.1`–`v2.2`) Open Boundaries
- **x87 `fld`/`fild`/`fstp` in musl `strtod`/`printf`:** Floating-point literals (`2.5`) and `%f` formatting trap fail-closed with exit `124` until `Effect::F80` native lowering is implemented in `chimera-codegen`.
- **Remaining SSE2 packed-double ops (`unpckhpd`, `shufpd`, `cvttpd2dq`):** Hit in musl `libm` (`math.sin`); trap fail-closed with exit `124`.
- **`closures_mt.lua` file-load fault (`125`) — RESOLVED:** Caused by byte-level `.stack_defined` trapping inside `map_read` on C struct padding holes (`luaX_next` `movups` copying `Token { int token; /*4B pad*/ SemInfo; }`). Real `process_entry` programs now model OS zero-filled stack while synthetic IR tests keep strict `.stack_defined` validation.
- **Windows PE32+ `lua-x86.exe`:** 108/108 `KERNEL32.dll` + `msvcrt.dll` imports resolve in `chimera-abi/src/thunk.rs`, but `v2/lifter` PE admission currently rejects MinGW's `.tls` data directory (`unsupported tls data directory is present`) and `--allow-unsupported-traps` is not yet enabled for PE inputs.
