# Chimera v2.0 — Sprint 4 Plan (`v2/sprint4-clean`)

> Historical sprint plan. Use the [unified 2.x roadmap](../roadmap/README.md) for current branch names and release scope.

**Base commit:** `cf9c2e5` (*Sprint 4: verify physical Android S3 execution and add unified chimera compile CLI*)  
**Branch:** `v2/sprint4-clean` (clean fork off `cf9c2e5`; `main` stays on stable `v1.7.0`)  
**Release target:** `v2.0.0-preview.1` — **1 real unmodified x86-64 Windows console `.exe` running natively on physical Android ARM64 hardware** (`moto g51 5G`, `arm64-v8a`, Android 12 / SDK 31) alongside the verified musl baseline.

---

## Core Engineering Rule

**Never let the shared IR schema get ahead of working implementations.**  
Every stage below is a self-contained vertical slice with an explicit pass gate. Do not start the next stage until the current stage is green in Python, Rust, and (where applicable) on physical Android hardware over ADB.

---

## Stage 1 — Lock the `chimera compile` CLI Floor

**Goal:** Eliminate silent validation and CLI edge-case bugs before building deeper compiler layers.

- Enforce **16KB Android `PT_LOAD` alignment** (`16384`) inside `validate_compiled_executable()` in `tools/v2/chimera_compile.py`.
- Reject `--guest-arg` when passed without `--specialize-argv` (`invalid_options`) instead of silently dropping arguments.
- Remove the non-atomic `output_path.unlink()` before `os.replace(stage_out, output_path)`.
- Catch `subprocess.TimeoutExpired` around `chimera-native` and surface a structured `CompileError("codegen_error", ...)` so `--json` mode stays valid.
- Harden format/output checks: reject non-executable ELF (`ET_REL`), verify PE32+ optional header (`0x20b`) and reject DLLs, check `e_entry` against `p_filesz`, and fix `.chimera.S` / `.chimera.o` staging for dotted output filenames.
- Add unit tests in `tests/test_chimera_compile.py` covering each fix without requiring prebuilt `build/sprint2/` fixtures.

**Exit gate:** `pytest tests/test_chimera_compile.py` passes cleanly on a fresh checkout; existing 4 musl binaries (`chimera-string`, `chimera-argv`, `chimera-alloc`, `chimera-input`) still match `evidence/v2/sprint4/android-s3.json`.

---

## Stage 2 — Join Definedness (`B3`) and DBT Block Scaling (`B4`)

**Goal:** Clear the two structural lifter blockers that stop real, non-trivial executables.

- **Conditional register/flag definedness at joins (`B3`):** Track conditionally undefined results across control-flow joins (e.g., `BSR` zero-input where destination is undefined and only `ZF` is defined) and fail closed on reads before redefinition.
- **Verified DBT scaling (`B4`):** Raise the 512-block DBT cap safely while preserving strict per-block, continuation-depth, and monotone memory-budget limits.

**Exit gate:** Focused lifter regression suite passes, including dedicated join-definedness and multi-hundred-block DBT scaling tests; zero checks weakened or bypassed.

---

## Stage 3 — Standalone 80-Bit `F80` Math Engine (Python + Rust)

**Goal:** Build and cross-verify the full IEEE 80-bit extended-precision (`x87`) math library **before** touching the shared IR schema.

- Implement pure-Python `f80` and pure-Rust `chimera-f80` (or module inside `chimera-ir` / runtime crate) over `(sign_exp, mantissa)` pairs: `add`, `sub`, `mul`, `div`, `cmp`, `sqrt`/rounding modes, `f64`/`i64` conversions, subnormals, `Inf`, and `NaN` propagation.
- Write a differential fuzz harness comparing Python `f80` against Rust `f80` (and native x86-64 x87 hardware where available) across corner cases.

**Exit gate:** Bit-for-bit parity between Python and Rust `F80` across thousands of randomized and boundary test vectors; zero IR files modified yet.

---

## Stage 4 — Wire `F80` and Trap Diagnostics into IR, Lifter, and ARM64 Codegen

**Goal:** Unblock strict musl admission (`alloc` at `0x1003cf9`, `argv` at `0x1003a59`) with clean failure diagnostics.

- Add `F80` effects and distinct `UnimplementedTrap` (exit `124`) vs. `GuestTrap` / `HLT` (exit `125`) to `v2/lifter/chimera/ir/schema.py`, the reference interpreter, and `rust/crates/chimera-ir`.
- Lift required x87 instructions (`fld`, `fstp`, `faddp`, etc.) in `v2/lifter/chimera/x86_lifter.py`.
- Lower `F80` effects to the verified Rust 80-bit runtime helpers in `rust/crates/chimera-codegen`.
- Report `guest_halt`, `unimplemented_instruction`, and `unimplemented_service` separately in `chimera compile --json`.

**Exit gate:** `cargo test --workspace --locked` passes; strict `chimera compile` (no `--allow-unsupported-traps`) succeeds on `musl-alloc-original` and `musl-argv-original` and matches native x86-64 outputs.

---

## Stage 5 — Bounded Syscalls and Win32 PE Console Support (`B7`)

**Goal:** Admit and lower one real, unmodified, single-threaded x86-64 Windows console `.exe`.

- Select one concrete open-source Windows x86-64 console `.exe` (C/MinGW text, hash, or compression utility) as the driving target—no synthetic-only scope creep.
- Extend `v2/lifter/chimera/{pe_loader,pe_reloc,win32_abi,win32_imports}.py` strictly for the Win32 imports required by the target (expected set: `GetCommandLineA/W`, `GetStdHandle`, `ReadFile`, `WriteFile`, `HeapAlloc`/`HeapFree`, `CreateFileA` gated by `--allow-dir`, `ExitProcess`).
- Wire matching bounded read-only file syscalls (`openat`, `lseek`, `fstat`, `readv`, `close`) gated behind explicit `--allow-dir` in both the Python reference and ARM64 runtime.
- Enable PE runtime argv and strict validation in `tools/v2/chimera_compile.py`.

**Exit gate:** The unmodified Windows `.exe` compiles cleanly via `chimera compile --target aarch64-linux-musl` and `--target aarch64-linux-android`, passing byte-for-byte differential parity against native Windows / Wine execution.

---

## Stage 6 — Physical Android Verification and `v2.0.0-preview.1` Tag

**Goal:** Satisfy the hardware release gate (`B10`/`B11`) with reproducible ADB receipts.

- Push the compiled Android ARM64 binary of the real Windows `.exe` plus the 4 baseline musl binaries to `/data/local/tmp/chimera-v2-preview1/` on the `moto g51 5G` over ADB.
- Record SHA-256 hashes, argv/stdin test cases, exit codes, and byte-exact stdout/stderr in `evidence/v2/sprint4/android-v2-preview1.json`.
- Update release notes to state verified scope and explicit non-goals (single-threaded only, no GUI/DLL/general Win32, no standalone APK packaging).

**Exit gate:** 100% pass rate on physical Android hardware over ADB, committed receipt, and clean `v2.0.0-preview.1` tag.

---

## Explicitly Deferred to `v2.1+`

- Full Rust frontend rewrite (keep Python lifter + `chimera-native` Rust ARM64 backend through `v2.0`).
- Multi-threading, general Win32 GUI/DLL loading, and arbitrary host filesystem access.
- Terminal/SDL game demo (`Phase G`), bounded JIT fallback (`Phase H`), and standalone APK packaging (`Phase I`).
