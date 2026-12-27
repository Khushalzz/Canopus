# Chimera 2.x — Active Handover (`develop/v2`)

**Active branch:** `develop/v2` (unified 2.x development).
**Stable branch:** `main` (v1.7.0 — untouched; never commit 2.x work to `main`).
**Package versions:** Python `2.0.0` (`pyproject.toml`, `chimera/__init__.py`), Rust workspace `2.0.0` (`rust/Cargo.toml`), normalized to `2.0.0` across the PyO3 FFI boundary.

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
