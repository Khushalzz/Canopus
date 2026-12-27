# Canopus 2.x — Active Handover

**Release integration:** `develop/v2.5-integration`; release candidate 2.5.0. **Next active development:** `develop/v2` after verified consolidation. Preserve main until green regression.

Latest checkpoint: [V25-RECOVERY.md](V25-RECOVERY.md), [shared ABI](V25-SHARED-ABI.md), [release gate](../releases/v2.5.0.md).

The sections below retain earlier checkpoint commands and evidence; they are not current branch-routing or release instructions.

Historical pre-consolidation handover notes (`v2/android-recompiler`, `sprint/*`, `worker-*`) are preserved in [HANDOVER-HISTORICAL.md](HANDOVER-HISTORICAL.md).

## Canonical Architecture & Directory Ownership

See [AGENTS.md](../../AGENTS.md) for the full ownership rules, testing gates, and release policy.

- `chimera/`: Python orchestration CLI (`chimera`), stdio MCP server (`chimera-mcp`), Phase 2 mesh registry, and Python/Rust FFI wrapper (`chimera/rust_core.py`).
- `rust/`: 13-crate Rust workspace (`chimera-core`, `chimera-binary`, `chimera-bindings`, `chimera-ir`, `chimera-codegen`, `chimera-abi`, `chimera-lift`, `chimera-opt`, `chimera-cli`, `chimera-rt`, `chimera-android`, `chimera-shader`, `chimera-gpu`). `chimera-codegen` (`chimera-native`) is the active native emitter for v2.0; `chimera-{lift,opt,rt,android,shader,gpu}` contain early/scaffolded 2.x crates — keep all crates building and passing tests, prioritize CPU translation and application compatibility before expanding graphics.
- `v2/lifter/`: Python reference lifter, IR schema/interpreter, DBT, C lowerer, and x86/ARM/PE loaders.
- `tools/v2/`: Unified `chimera_compile.py`, `ir_export.py`, `android_run.py`, and verification harnesses.
- `android/`: Android NDK host scaffolding (`chimera-host`).
- `tests/`: Root Python regression suite (`pytest`).
- `evidence/` & `docs/roadmap/`: Execution receipts, branch cleanup inventory, and unified v2.0–v2.9 roadmap.
- `archive/` & `lab/`: Preserved historical v1/Phase 2 research and lab fixtures (manual CI workflow `phase2-lab.yml`).

## Environment (WSL2 Ubuntu 24.04, user `etamania`)

```bash
cd ~/chimera
git fetch origin --prune
git switch develop/v2 || git switch --track origin/develop/v2
git pull --ff-only
```

Tools in WSL2:
- Python venv (`pytest`, `pefile`, `ziglang`): `~/venvs/lifter/bin/python`
- Rust toolchain (`1.88.0`, `cargo`, `rustfmt`): `~/.cargo/bin/cargo`
- Official Android NDK r30 cache: `~/chimera/build/sprint2/android-ndk-r30/`
- Durable branch archive bundle: `/home/etamania/chimera-archives/chimera-unmerged-branches-20261227.bundle`

## Verification Commands

```bash
# 1. Rust workspace (fmt, check with -D warnings, clippy, locked workspace tests)
cd ~/chimera/rust
cargo fmt --all --check
RUSTFLAGS="-D warnings" cargo check --workspace --all-targets --locked
cargo test --workspace --locked

# 2. Root Python regression suite (Python backend)
cd ~/chimera
CHIMERA_INSPECT_BACKEND=python ~/venvs/lifter/bin/python -m pytest -q

# 3. Root Rust extension verification (when _chimera_rust is built)
cargo build --manifest-path rust/Cargo.toml --release -p chimera-bindings --locked

# 4. v2/lifter unit suite
cd ~/chimera/v2/lifter
PYTHONPATH=.:tests ~/venvs/lifter/bin/python -m unittest discover -s tests -v
```

## Latest Application & Physical-Device Milestone (`develop/v2`)

- **Target binary:** Independently sourced Linux x86-64 `sbase tr` (upstream commit `52f075d1fbaea818ae220cf90f800cde38d7fe44`, MIT, compiled statically with `zig cc -target x86_64-linux-musl -static -fno-pie -no-pie -O2`, SHA-256 `439140a9c524665307500708f5ec907075882c843d1e068a4d950567c7b4592b` per `evidence/v2/sprint4/apps/tr-provenance.json`).
- **Compiler pipeline & generalizations (`v2/lifter`, `rust/crates/chimera-codegen`, `tools/v2`):**
  - Trace-guided generalization (zero source-code recompilation of `tr` for ARM64): added `cdqe`, 8/16-bit immediate shifts (`shl`/`sal`/`shr`/`sar`), `.rodata` strided callback table dispatch (`rodata_table_candidates`), stack-slot history across `push`/`pop`/`store_relative`, opt-in `--dynamic-calls` (`Terminator::DynamicCall`/`DynamicRet` with runtime shadow-stack validation), bounded `100_000_000` step budget, non-NULL `mmap_anon` hint without `MAP_FIXED`, and `close` / `futex_wake_private` services.
  - Built reproducible ARM64 executables (`5576` IR blocks, `23411` effects) for both `aarch64-linux-musl` and `aarch64-linux-android` (`tools/v2/chimera_compile.py ... --dynamic-calls --allow-unsupported-traps`). Unexecuted `vfprintf`/stdio branches (`fld`, `movsd`, `syscall 8 (lseek)`, `syscall 19`) remain explicitly trap-guarded (`exit 124`).
- **Parity & Physical Android Receipt:**
  - `qemu-aarch64` differential oracle (`tr-arm64-musl` vs `tr-x86`): `44/44` cases matched (`24` structured including `4KB`/`16KB`/`32KB` + `20` randomized).
  - Physical Android ADB run (`moto g51 5G`, Android 12 / SDK 31, `arm64-v8a`) via `tools/v2/android_run.py`: **`34/34` passed (`0` failed)**, recorded in `evidence/v2/sprint4/apps/tr-android-receipt.json` (`tr-arm64-android` SHA-256 `6ccc8549fac3e0c5855c5d694223bf69b65c1027880237baf4f1b3432a4c5e13` verified on-device).

## Immediate Priorities Toward `v2.0.0` Release

1. Keep CI green on `develop/v2` (`ci.yml` and `rust.yml`) with release-candidate metadata `2.0.0` until packaging and publication complete; keep `main` (`v1.7.0`) untouched.
2. After experimental v2.0 publication, expand strict admission beyond `--allow-unsupported-traps` (strict x87/F80 lowering, remaining stdio/lseek syscalls) and advance real Windows PE / Linux utility parity (`v2.1`/`v2.2`).

## Chimera v2.1–v2.2 Progress — Lua 5.4.7 (`agent/agent-lua-rust-20261227-0944-e3a9`)

- **Tag:** `v2.1.0` on `develop/v2`; `main` remains frozen at `v1.7.0` (`10ba1dc`).
- **Pinned upstream Lua 5.4.7 guest inputs** (`evidence/v2/lua/lua-provenance.json`, MIT `LICENSE`):
  - Linux x86-64 static ELF `build/lua/lua-x86` (`zig 0.17.1`, `-O2`, SHA-256 `221433fe390fbe40d83aa52125b8a2e2ccd07b2a9891c712ac342bcc217cf469`, `3,002,096` bytes).
  - Windows x86-64 PE32+ `build/lua/lua-x86.exe` (`x86_64-w64-mingw32-gcc`, `-O2 -s`, 108 imports across `KERNEL32.dll` + `msvcrt.dll`, SHA-256 `21df00126663a1c6797d430555cf5f1f0f0711369255c53d5ee81af9f550c094`).
- **Rust compiler pipeline advances (`chimera-ir`, `chimera-opt`, `chimera-codegen`, `chimera-abi`, `chimera-lift`):**
  - Wired `chimera-opt` directly into `chimera-native`.
  - Added scalar IEEE-754 `f64`/`f32` IR effects and ARM64 lowering, plus SSE2/NEON SIMD ops (`VPcmpeqB`, `VPmovmskb`, `VUnpackLo16`, `VUnpackLo64`, `VF64CmpMask`, `VPaddD`, `VPminUB`, `VPminSW`, `VPsllDImm`, `VPsraDImm`, `VPsrlDImm`, `VAddPD`, `VMulPD`, `VSubPD`, `VPextrW`).
  - Added `Terminator::IndirectCall` & `Terminator::IndirectJump` with Android-PIE-safe zero-relocation O(log N) binary-search `.dispatch_indirect_target` and shadow-stack downward unwinding for `setjmp`/`longjmp`.
  - Added bounded `--allow-dir` checked Linux file runtime (`openat`/`open`/`read`/`readv`/`lseek`/`fstat`/`close`/`ioctl`/`brk`/`rt_sigaction`/`rt_sigprocmask`/`clock_gettime`/`getpid`).
  - Resolved 108/108 `lua-x86.exe` `KERNEL32.dll` + `msvcrt.dll` imports in `chimera-abi/src/thunk.rs` and expanded `chimera-lift` (SIB, 16 conditions, scalar SSE2, `DynamicCall`, `.rodata` jump targets).
  - Bounded abstract-state widening (`widen_dynamic` after 3 visits/PC) + stderr progress logging reduced `lua-x86` lifting from >6 minutes (non-convergent) to **~27–28s** (`71,437` IR blocks, `281,638` effects; **53–56s** total end-to-end compile+link).
- **Live differential verification (`qemu-aarch64 7.2.22` vs native `lua-x86`, `evidence/v2/lua/parity-report.json`):**
  - `12/12` corpus & CLI differential cases passed identically (`-v`, arithmetic/bitwise, loops/Fibonacci, `closures_mt.lua`, `hello_sort.lua`, `coroutines_pcall.lua`, strings/patterns, `math.sqrt`/`math.floor`/`math.ceil`, GC stress, stdin script, unseen quicksort, and `--allow-dir` sandbox EACCES denial on `/etc/hosts`), plus `2/2` fail-closed `124` boundaries verified (`unpckhpd` in `math.sin`, x87 `fild` in musl `strtod`).
- **Android PIE build (`lua-arm64-android`, `evidence/v2/lua/android-manifest.json`):**
  - Linked with official Android NDK r30 `aarch64-linux-android28-clang`: `ET_DYN`, `/system/bin/linker64`, `16 KiB` `PT_LOAD` alignment, `BIND_NOW` + `PIE`, zero `DT_TEXTREL`, `--allow-dir /data/local/tmp/chimera-lua`. Verified natively on physical Android hardware (`moto g51 5G` `ZD2224M2ZX`, Android 12 / SDK 31, `arm64-v8a`, `11/11` cases passed including `closures_mt.lua`, `hello_sort.lua`, `coroutines_pcall.lua`) in `evidence/v2/lua/lua-android-receipt.json`.
