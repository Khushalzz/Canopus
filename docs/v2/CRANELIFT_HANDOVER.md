# Chimera v2.1 — Expanded ISA/IR, Ghidra-Assisted Rust Lifter & Native Cranelift AOT Backend

**Branch:** `develop/v2` (local commits only; `main` untouched at `v1.7.0`/`10ba1dc`)  
**Base commit:** `4c3dbf2`

## Milestone Commits

1. **`4dc7f9b` — Phase 1: Shared Chimera IR Expansion (Rust + Python in lockstep)**
   - Added deterministic Intel Core i5-10400 (Comet Lake, `0x000A_0653`, GenuineIntel) virtual `CPUID` and `XGETBV` (`XCR0 = 0x7`) in `rust/crates/chimera-ir/src/cpuid.rs` (advertises SSE..SSE4.2, POPCNT, MOVBE, CMPXCHG16B, OSXSAVE, AVX, AVX2, BMI1, BMI2, FMA, ADX; explicitly omits AVX-512/VMX/SMX/SGX).
   - Expanded `chimera-ir` (`ir.rs`, `state.rs`, `interp.rs`, `chimera-opt`) and mirrored in Python (`v2/lifter/chimera/ir/schema.py`, `tools/v2/ir_export.py`):
     - `VRegDecl.width` (`128` / `256` with XMM/YMM aliasing), `MulHigh.signed`.
     - Orthogonal `Effect` variants: `BitOp` (`ctz|clz|popcnt|bswap`), `BitDeposit` (`pdep|pext`), `AluCarry` (`adc|sbb`), `GsLoad`/`GsStore`, `Fence`, `AtomicRmw`, `CmpXchg`, `CmpXchg128`, `Cpuid`, `Xgetbv`, `ReadMxcsr`/`WriteMxcsr`, `VZeroUpper`, `VZeroHigh`, `VLoad256`/`VStore256`, `VIntBin`, `VIntShift`, `VFpBin`, `VFma`, `VShuffle`.
     - Added `fs_base`, `gs_base`, `mxcsr` (default `0x1F80`) to `ArchState`.

2. **`ecd2837` — Phase 2: Ghidra-Assisted Rust Lifter (`chimera-lift`)**
   - Pinned `iced-x86 = "=1.21.0"`.
   - Added `rust/crates/chimera-lift/src/pcode_rules.rs` embedding `v2/lifter/chimera/ghidra_pcode_rules.json` (1,691 language-neutral rules from Ghidra `11.0.3_PUBLIC_20240410`, `x86:LE:64:default`).
   - Added `rust/crates/chimera-lift/src/iced_lower.rs` fail-closed fallback lowerer in `lifter.rs` for NOP/ENDBR64, fences/PAUSE, CLC/STC/CMC, CPUID/XGETBV, LDMXCSR/STMXCSR, indirect JMP/CALL, FS:/GS: MOV, MOVSX/MOVZX/MOVSXD, CBW/CWDE/CDQE/CDQ/CQO, POPCNT/TZCNT/LZCNT/BSWAP, BMI1/BMI2 (`PDEP`, `PEXT`, `ANDN`, `BLSI`, `BLSMSK`, `BLSR`, `SHLX`/`SHRX`/`SARX`, `RORX`, `MULX`), `ADC`/`SBB`/`ADCX`/`ADOX`, `CMOVcc`/`SETcc`, atomics (`CMPXCHG`, `CMPXCHG16B`, `XADD`, `XCHG`), and 128/256-bit SSE/AVX/AVX2/FMA3 + `VZEROUPPER`. x87 and AVX-512/EVEX remain strictly fail-closed.

3. **`083f628` — Phase 3: Native Cranelift AOT AArch64 Backend (`chimera-codegen` + `chimera-cli`)**
   - Pinned `cranelift-{codegen,frontend,module,object} = "=0.124.0"` and `target-lexicon = "=0.13.3"` (fresh implementation; zero DeepSeek Cranelift code).
   - Implemented `cranelift_backend.rs` + `cranelift_rt.rs` lowering `Chimera IR -> Cranelift IR -> native AArch64 ELF .o -> static Linux ARM64 ELF or 16 KiB-aligned Android ARM64 PIE`.
   - Preserved the previous handwritten AArch64 assembly emitter as `legacy_asm.rs`, selectable only via explicit `--backend legacy-asm` (no silent fallback).
   - Switched both `chimera-native` and `chimera-compile` CLIs to Cranelift AOT by default.

4. **`45bc84f` — Phase 4–5: Windows TEB/PEB (`GS:`) & Linux TLS (`FS:`) ABI Groundwork (`chimera-abi`)**
   - Added `WindowsTebPeb` (TEB self `gs:[0x30]`, PEB `gs:[0x60]`, stack limits `gs:[0x08]`/`gs:[0x10]`, PID/TID `gs:[0x40]`/`gs:[0x48]`, `LastErrorValue` `gs:[0x68]`, TLS slots `gs:[0x1480]`) and `LinuxTlsBlock` (`fs:[0x00]` self, `fs:[0x28]` stack canary).

## Verification Results

- **`cargo fmt --manifest-path rust/Cargo.toml --all -- --check`**: PASS
- **`cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings`**: PASS (0 warnings)
- **`cargo test --manifest-path rust/Cargo.toml --workspace`**: **75 passed, 0 failed** (including 5 end-to-end Cranelift AArch64 tests in `cranelift_e2e.rs` compiled with Zig and executed under `/usr/bin/qemu-aarch64` matching `chimera-ir::evaluate`)
- **Python lifter tests (`v2/lifter/tests/test_pcode_families.py`)**: **16 passed, 5 subtests passed, 0 failed**
- **Independent x86-64 C -> AArch64 End-to-End Oracle Verification**:
  - Compiled non-folded C program (`fib(10) + __builtin_popcount(0xB5) = 60`) with `zig cc -target x86_64-linux-musl -O1 -mpopcnt -nostdlib -static`.
  - Native x86-64 exit code: `60`.
  - Rust frontend (`chimera-compile --opt`) -> Cranelift AOT -> `qemu-aarch64` exit code: `60` (12 IR blocks, 85 dead flags removed).
  - Python frontend (`tools/v2/ir_export.py --linux-runtime`) -> `chimera-native` (Cranelift AOT) -> `qemu-aarch64` exit code: `60` (47 IR blocks, 253 effects).

## Remaining Scope / Limitations

- x87 floating-point arithmetic and AVX-512/EVEX instructions remain intentionally fail-closed (exit 124/125) until full x87 rounding/exception semantics and 512-bit ZMM state are modeled.
- Full Android NDK PIE linking requires an official Android NDK `aarch64-linux-android<API>-clang` driver (PIC `aarch64-linux-android` ELF `.o` emission is verified directly in CI/tests).
- Win32/SDL2/Vulkan runtime shims in `chimera-abi`, `chimera-rt`, `chimera-android`, `chimera-gpu`, and `chimera-shader` provide tested host/headless contracts ready for native NDK library binding.
