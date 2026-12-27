# Chimera 2.x — Active Handover (`develop/v2`)

**Active branch:** `develop/v2` (unified 2.x development).
**Stable branch:** `main` (v1.7.0 — untouched; never commit 2.x work to `main`).
**Package versions:** Python `2.0.0a0` (`pyproject.toml`, `chimera/__init__.py`), Rust workspace `2.0.0-alpha.0` (`rust/Cargo.toml`), normalized to `2.0.0a0` across the PyO3 FFI boundary.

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

## Immediate Priorities Toward `v2.0.0`

1. Keep CI green on `develop/v2` (`ci.yml` and `rust.yml`).
2. Advance CPU translation & real-application parity (`tools/v2/chimera_compile.py`, `v2/lifter`, `rust/crates/chimera-codegen`) toward independent Linux musl & Windows PE utilities.
3. Physical ARM64 Android/Termux execution (`B10`/`B11` via `tools/v2/android_run.py`) — **mandatory before tagging or publishing `v2.0.0`**.
