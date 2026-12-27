> Historical engineering proposal. Branch names, version labels and status claims below describe the original planning checkpoint, not current releases. See the [unified roadmap](../README.md).

# Branch 2: `v2.5/rust-lifter` (100% Pure-Rust Compiler Engine)

**Forks from:** `v2/sprint4-clean` (after Stage 5 host parity passes)  
**Goal:** Replace the Python lifter with a single native Rust compiler pipeline (`chimera-lift` -> `chimera-ir` -> `chimera-opt` -> `chimera-codegen`), expand x86-64 ISA coverage (x87 + SSE2/AVX2), and add a hybrid AOT + runtime dynamic-branch fallback.

## Architecture & Crates

### 1. New Crate: `rust/crates/chimera-lift` (`#![forbid(unsafe_code)]`)
- **Decoder:** `iced-x86` for complete, allocation-light x86-64 instruction decoding (integer, x87, SSE/SSE2/AVX2, BMI1/BMI2).
- **Binary Loaders:** `goblin` for ELF64 (Linux static/musl) and PE32+ (Windows x86-64, relocations, IAT/ILT import tables, `.pdata` exception directory).
- **CFG & SSA Lifter:**
  - Port block-local SSA construction, partial-register aliasing (`AL`/`AX`/`EAX`/`RAX`), lazy flag materialization, and `Facts.maybe_defined` join tracking from `v2/lifter/chimera/x86_lifter.py`.
  - Emit `chimera_ir::Program` directly in memory (eliminating JSON round-trip overhead while keeping `--emit-ir` JSON export for debugging and differential tests).

### 2. Full x87 & Vector Lowering
- **x87 FPU:** Lower `FLD`, `FSTP`, `FADD`, `FSUB`, `FMUL`, `FDIV`, `FCOMI`, `FILD`, `FISTP`, `FXCH`, `FLDCW`/`FNSTCW` directly into `chimera_ir::Effect::F80` backed by our bit-exact 80-bit `f80.rs` engine.
- **SSE2 / AVX2 -> ARM64 NEON:**
  - Expand `chimera-ir` vector ops (`VAdd`, `VSub`, `VMul`, `VShuffle`, `VPcmpeq`, `VPmovmskb`, `VLoad`/`VStore` aligned & unaligned).
  - Lower 128-bit XMM ops directly to ARM64 `v0..v15` NEON registers; split 256-bit YMM ops cleanly into paired 128-bit NEON ops in `chimera-codegen`.

### 3. Hybrid AOT + Runtime Dynamic Fallback
- **Static AOT Fast Path:** Lift all statically reachable `.text` blocks up to configurable cap (default `16384` blocks, zero artificial 512 ceiling).
- **Indirect Branch Dispatch Table:** Emit a sorted `(guest_rip, host_label)` binary-search trampoline for indirect `call reg` / `jmp [mem]` targets (vtables, function pointers, switch tables).
- **Dynamic Code Cache / JIT Fallback:** When an indirect target or self-modifying code page misses the AOT dispatch table, trap into a bounded runtime lifter/cache rather than aborting immediately (opt-in strict mode still traps with `UnimplementedTrap` exit `124`).

### 4. Unified Single-Binary CLI (`chimera-cli`)
- Replace `python3 -m chimera compile` with native `chimera compile <input> --target <target> -o <output>`.
- Keep the Python lifter frozen in `v2/lifter/` as a differential test oracle until parity is 100% proven.

## Milestones & Verification

1. **M2.1:** `chimera-lift` crate scaffold + PE32+ / ELF64 loader + integer ALU/branch lifter passing all `win_fnv1a.exe` and Sprint 3 ELF fixtures.
2. **M2.2:** x87 lifter lowering + differential proof against native x86-64 `long double` binaries.
3. **M2.3:** SSE2/NEON vector lowering + real SIMD checksum/compression fixture (`crc32`/`lz4` inner loop).
4. **M2.4:** Indirect-branch trampoline + hybrid JIT fallback test on a vtable / function-pointer C++ fixture.

## Exit Gate

- Differential test suite proves identical stdout/exit-code between Python lifter and Rust `chimera-lift` on every v2.0 ELF and PE fixture.
- `cargo test --workspace` passes with zero warnings and zero `unsafe` in `chimera-lift` / `chimera-ir`.
- Cold compile time improves by >= 10x vs Python pipeline on `win_fnv1a.exe`.
