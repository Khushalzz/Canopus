# Canopus — Agent & Contributor Instructions

## Branch & Release Policy

1. **Release integration:** Work on `develop/v2.5-integration` while preparing v2.5.0. After verified release integration, `develop/v2` is the canonical development branch. Retain existing specialist branches for historical research; new work uses temporary feature worktrees.
2. **Release branch policy:** Preserve `main` until regression gates pass and the user authorizes release. Never force-push it or discard divergent history. Tag/publish only the exact verified commit. v2.5.0 is experimental, with documented feature limitations.
3. **Release-candidate versioning:**
   - Rust workspace (`rust/Cargo.toml`): `2.5.0` (`CORE_VERSION = env!("CARGO_PKG_VERSION")`).
   - Python package (`pyproject.toml`, `chimera/__init__.py`): `2.5.0`.
   - Boundary invariant: `rust/crates/chimera-core::normalize_python_version` and `chimera/rust_core.py::normalize_version` normalize Cargo SemVer prereleases to PEP 440 at the Python/Rust boundary so `rust_core.core_info()["version"] == chimera.__version__ == importlib.metadata.version("chimera-exec")` always holds strictly.
   - Never hardcode legacy or prerelease versions in version-coupled tests, MCP checks, or CI assertions; read `chimera.__version__` / package metadata dynamically.

## Canonical Directory Ownership

| Path | Purpose | Status & Rules |
|---|---|---|
| `chimera/` | Production CLI (`chimera`), stdio MCP server (`chimera-mcp`), Phase 2 mesh registry, `rust_core` FFI wrapper | Active. Maintain v1.7 CLI/MCP backwards compatibility and security invariants (strict allowlists, `bwrap`, no silent Rust->Python fallback). |
| `rust/` | 13-crate Rust workspace (`chimera-core`, `chimera-binary`, `chimera-bindings`, `chimera-ir`, `chimera-codegen`, `chimera-abi`, `chimera-lift`, `chimera-opt`, `chimera-cli`, `chimera-rt`, `chimera-android`, `chimera-shader`, `chimera-gpu`) | Active. Keep `cargo fmt`, `cargo test --workspace --locked`, and `RUSTFLAGS="-D warnings" cargo check` green. Prioritize CPU translation, IR/codegen, and application compatibility before expanding GPU/shader work. Do not misrepresent early/scaffolded crates (`chimera-{lift,opt,rt,android,shader,gpu}`) as complete application/GPU compatibility. |
| `v2/lifter/` | Reference Python lifter, typed IR schema/interpreter, DBT, C lowerer, ELF/PE loaders | Active v2.0 translation & differential oracle engine. |
| `tools/v2/` | Unified compilation CLI (`chimera_compile.py`), IR exporter (`ir_export.py`), Android ADB harness (`android_run.py`), verification scripts | Active v2.0 tooling. |
| `android/` | Android NDK host scaffolding (`chimera-host`) | Active scaffold; requires physical hardware evidence before claiming Android runtime parity. |
| `tests/` | Root Python regression, differential Rust/Python, MCP, and `tools/v2` unit tests | Active. Run `pytest -q` before pushing. |
| `evidence/` | Recorded receipts (Phase 2 mesh JSONs under `evidence/{integration,w5,w7,w8,w9}/`, v2 receipts under `evidence/v2/`) | Preserved evidence. Never fabricate receipts or retroactively edit recorded outputs. |
| `docs/roadmap/` | Unified v2.0–v2.9 roadmap, branch cleanup inventory, historical specs (`docs/roadmap/history/`) | Canonical roadmap. |
| `docs/v2/` | Active handover (`HANDOVER.md`), blockers (`BLOCKERS.md`), and historical checkpoint archive (`HANDOVER-HISTORICAL.md`) | Keep `HANDOVER.md` aligned with `develop/v2`. |
| `archive/`, `lab/` | Historical v1/Phase 2 research and lab fixtures | Preserved; `phase2-lab.yml` is manual-only (`workflow_dispatch`). |

## Non-Negotiable Correctness & Verification Rules

1. **Fail closed on unsupported behavior:** Never silently lower unsupported instructions, registers, flags, syscalls, or permissions to guesses. Unknown indirect targets, undefined state, and violated resource bounds must fail explicitly.
2. **QEMU is an oracle only:** QEMU-user may be used on x86_64 hosts as an independent observation oracle, never as the final native execution mechanism and never as a substitute for physical Android hardware evidence.
3. **No weakened tests:** Fix genuine bugs and integration mismatches instead of deleting assertions, skipping failing tests, or relaxing validation checks.
4. **Required checks before pushing to `develop/v2`:**
   - `cd rust && cargo fmt --all --check && cargo test --workspace --locked`
   - `CHIMERA_INSPECT_BACKEND=python pytest -q` (and with `_chimera_rust` when modifying Rust core/bindings)
   - Relevant `v2/lifter` tests (`cd v2/lifter && PYTHONPATH=.:tests python -m unittest ...`) when modifying `v2/lifter/` or `tools/v2/`.
5. **Release gates (`v2.0.0`):**
   - `v2.0.0` requires passing unified Rust + Python regressions, documented unsupported paths, reproducible ELF/PE subset, **and physical ARM64 Android/Termux execution of an independently sourced CLI (`B10`/`B11`)**. Hardware unavailability blocks tagging/publishing `v2.0.0`, not repository stabilization or `develop/v2` development.
