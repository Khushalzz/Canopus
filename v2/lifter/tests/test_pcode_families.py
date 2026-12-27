"""Differential oracle, fail-closed, and regression tests for Ghidra P-code families."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from chimera.elf import load_elf
from chimera.ir import reference, schema as ir
from chimera import pcode_rules
from chimera.x86_lifter import Unimplemented, Unsupported, lift_x86_image

REPO_ROOT = Path(__file__).resolve().parents[3]
GEN_SCRIPT = REPO_ROOT / "v2" / "lifter" / "scripts" / "gen_pcode_rules.py"
RULES_JSON = REPO_ROOT / "v2" / "lifter" / "chimera" / "ghidra_pcode_rules.json"


def _compile_asm_elf(asm_body: str, tmpdir: Path, name: str = "prog") -> Path:
    """Assemble and link a tiny static no-pie x86-64 Linux ELF from Intel-syntax asm."""
    s_path = tmpdir / f"{name}.s"
    elf_path = tmpdir / name
    src = (
        ".intel_syntax noprefix\n"
        ".section .text\n"
        ".global _start\n"
        "_start:\n"
        f"{asm_body}\n"
        "    mov eax, 60\n"
        "    syscall\n"
    )
    s_path.write_text(src, encoding="utf-8")
    subprocess.run(
        ["gcc", "-nostdlib", "-static", "-no-pie", str(s_path), "-o", str(elf_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    return elf_path


def _run_native_oracle(elf_path: Path) -> tuple[int, bytes]:
    """Execute the guest x86-64 ELF natively (or via qemu-x86_64) as ground-truth oracle."""
    proc = subprocess.run([str(elf_path)], capture_output=True, timeout=10)
    return proc.returncode, proc.stdout


def _lift_and_eval(
    elf_path: Path,
    *,
    allow_vector: bool = False,
    allow_linux_runtime: bool = True,
    allow_unsupported_traps: bool = False,
    allow_x87: bool = False,
    max_steps: int = 200000,
) -> reference.EvalResult:
    image = load_elf(elf_path)
    program = lift_x86_image(
        image,
        linux_entry=True,
        allow_vector=allow_vector,
        allow_linux_runtime=allow_linux_runtime,
        allow_unsupported_traps=allow_unsupported_traps,
        allow_x87=allow_x87,
    )
    ir.validate(program)
    return reference.evaluate(program, max_steps=max_steps)


class TestRuleTableContract(unittest.TestCase):
    def test_language_neutral_keys_and_check_mode(self) -> None:
        data = json.loads(RULES_JSON.read_text(encoding="utf-8"))
        self.assertEqual(data["language_id"], "x86:LE:64:default")
        self.assertIn("ghidra_version", data)
        self.assertGreater(len(data["rules"]), 1000)
        # Verify language-neutral key structure (not capstone-id primary key)
        sample = data["rules"][0]
        for field in ("key", "mnemonic", "operand_signature", "prefix_class", "encoding_family", "capstone_id", "status"):
            self.assertIn(field, sample)
        self.assertTrue(
            sample["key"].startswith(f"{sample['mnemonic']}|"),
            f"unexpected key format: {sample['key']}",
        )
        # Run generator --check if exported JSON is present, or verify file parses cleanly
        export_json = Path("/tmp/ghidra-pcode-dl/x86_64_pcode_export.json")
        if export_json.exists():
            res = subprocess.run(
                [sys.executable, str(GEN_SCRIPT), "--input", str(export_json), "--output", str(RULES_JSON), "--check"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)


class TestPopcntFamily(unittest.TestCase):
    def test_popcnt_16_32_64_and_flags_oracle(self) -> None:
        asm = """
            sub rsp, 32
            mov rax, 0xF0F0A55A12345678
            mov qword ptr [rsp], rax
            # 64-bit reg popcnt
            popcnt rbx, rax
            # 64-bit mem popcnt
            popcnt rcx, qword ptr [rsp]
            # 32-bit reg popcnt
            mov edx, 0x80000001
            popcnt esi, edx
            # 16-bit reg popcnt (nonzero -> ZF=0)
            mov r8w, 0x00FF
            popcnt r9w, r8w
            setz r10b
            movzx r10, r10b
            # 64-bit zero -> ZF=1, CF=OF=SF=AF=PF=0
            xor r11, r11
            xor r15, r15
            sub r15, 1
            popcnt r12, r11
            setz r13b
            setc r14b
            movzx r13, r13b
            movzx r14, r14b
            # Combine all results into rdi exit status
            mov rdi, rbx
            add rdi, rcx
            add rdi, rsi
            movzx r9, r9w
            add rdi, r9
            add rdi, r10
            add rdi, r12
            shl r13, 1
            add rdi, r13
            add rdi, r14
            and rdi, 0xFF
        """
        with tempfile.TemporaryDirectory() as td:
            elf = _compile_asm_elf(asm, Path(td), "popcnt")
            exp_status, _ = _run_native_oracle(elf)
            got = _lift_and_eval(elf)
            self.assertIsNone(got.fault)
            self.assertEqual(got.status, exp_status)


class TestLockAluFamily(unittest.TestCase):
    def test_lock_add_sub_and_or_xor_inc_dec_oracle(self) -> None:
        asm = """
            sub rsp, 32
            mov qword ptr [rsp], 10
            lock add qword ptr [rsp], 25
            lock sub qword ptr [rsp], 5
            lock or qword ptr [rsp], 0x40
            lock and qword ptr [rsp], 0x5F
            lock xor qword ptr [rsp], 0x0F
            lock inc qword ptr [rsp]
            lock dec qword ptr [rsp]
            lock inc dword ptr [rsp]
            mov rdi, qword ptr [rsp]
            and rdi, 0xFF
        """
        with tempfile.TemporaryDirectory() as td:
            elf = _compile_asm_elf(asm, Path(td), "lock_alu")
            exp_status, _ = _run_native_oracle(elf)
            got = _lift_and_eval(elf)
            self.assertIsNone(got.fault)
            self.assertEqual(got.status, exp_status)


class TestX87Family(unittest.TestCase):
    def test_x87_default_off_fails_closed_and_traps_124(self) -> None:
        asm = """
            sub rsp, 16
            mov dword ptr [rsp], 7
            fild dword ptr [rsp]
            fistp dword ptr [rsp]
            mov edi, dword ptr [rsp]
        """
        with tempfile.TemporaryDirectory() as td:
            elf = _compile_asm_elf(asm, Path(td), "x87_off")
            image = load_elf(elf)
            # Default allow_x87=False MUST raise Unimplemented(kind='instruction')
            with self.assertRaises(Unimplemented) as ctx:
                lift_x86_image(image, linux_entry=True, allow_linux_runtime=True)
            self.assertEqual(ctx.exception.kind, "instruction")
            self.assertTrue(ctx.exception.text)
            # In trap mode, default allow_x87=False exits 124
            got = _lift_and_eval(elf, allow_unsupported_traps=True, allow_x87=False)
            self.assertEqual(got.status, 124)

    def test_x87_arith_stack_cmp_cw_oracle(self) -> None:
        asm = """
            sub rsp, 64
            fninit
            fwait
            fnop
            # Store and reload CW
            fnstcw word ptr [rsp+48]
            fldcw word ptr [rsp+48]
            # Load integers 10 and 6, compute ((10 + 6) * 3 - 12) / 4 = 9, sqrt(9) = 3
            mov dword ptr [rsp], 10
            mov dword ptr [rsp+4], 6
            mov dword ptr [rsp+8], 3
            mov dword ptr [rsp+12], 12
            mov dword ptr [rsp+16], 4
            fild dword ptr [rsp]
            fiadd dword ptr [rsp+4]
            fimul dword ptr [rsp+8]
            fisub dword ptr [rsp+12]
            fidiv dword ptr [rsp+16]
            fsqrt
            # Test fchs + fabs
            fchs
            fabs
            # Push 1.0, add -> 4.0, store as f64 and reload as f64
            fld1
            faddp st(1), st(0)
            fstp qword ptr [rsp+24]
            fld qword ptr [rsp+24]
            # Compare with fldz using fcomip -> 4.0 > 0.0 -> ZF=0, CF=0 -> ja taken
            fldz
            fxch st(1)
            fcomip st(0), st(1)
            fstp st(0)
            seta r8b
            movzx r8, r8b
            # Also test fldpi + fisttp -> 3
            fldpi
            fisttp dword ptr [rsp+32]
            mov edi, dword ptr [rsp+32]
            # Result: 3 + (1 << 4) = 19
            shl r8, 4
            add rdi, r8
            # Also check fnstsw ax does not fault
            fnstsw ax
            and rdi, 0xFF
        """
        with tempfile.TemporaryDirectory() as td:
            elf = _compile_asm_elf(asm, Path(td), "x87_arith")
            exp_status, _ = _run_native_oracle(elf)
            got = _lift_and_eval(elf, allow_x87=True)
            self.assertIsNone(got.fault)
            self.assertEqual(got.status, exp_status)

    def test_x87_transcendental_stays_fail_closed(self) -> None:
        asm = """
            fld1
            fsin
            fstp st(0)
            xor edi, edi
        """
        with tempfile.TemporaryDirectory() as td:
            elf = _compile_asm_elf(asm, Path(td), "x87_fsin")
            image = load_elf(elf)
            with self.assertRaises(Unimplemented) as ctx:
                lift_x86_image(image, linux_entry=True, allow_linux_runtime=True, allow_x87=True)
            self.assertEqual(ctx.exception.kind, "instruction")
            self.assertTrue(ctx.exception.text)


class TestStringOpsFamily(unittest.TestCase):
    def test_rep_stos_movs_lods_cmps_scas_oracle(self) -> None:
        asm = """
            sub rsp, 128
            # 1) rep stosb: fill 16 bytes at [rsp] with 0x41 ('A')
            lea rdi, [rsp]
            mov al, 0x41
            mov rcx, 16
            rep stosb
            # 2) rep movsq: copy 16 bytes from [rsp] to [rsp+32]
            lea rsi, [rsp]
            lea rdi, [rsp+32]
            mov rcx, 2
            rep movsq
            # 3) Mutate byte 10 of copy to 0x42 ('B')
            mov byte ptr [rsp+42], 0x42
            # 4) repe cmpsb: find mismatch index (should stop after byte 10 -> rcx = 5)
            lea rsi, [rsp]
            lea rdi, [rsp+32]
            mov rcx, 16
            repe cmpsb
            mov r8, rcx
            # 5) repne scasb: search for 0x42 in [rsp+32..rsp+48] (stops after index 10 -> rcx = 5)
            lea rdi, [rsp+32]
            mov al, 0x42
            mov rcx, 16
            repne scasb
            mov r9, rcx
            # 6) lodsb: load byte 10 (0x42) into al
            lea rsi, [rsp+42]
            xor eax, eax
            lodsb
            mov r10, rax
            # 7) rep movsb with rcx=0 is a no-op
            xor rcx, rcx
            rep movsb
            # Combine: (r8 + r9 + r10) & 0xFF = (5 + 5 + 66) = 76
            mov rdi, r8
            add rdi, r9
            add rdi, r10
            and rdi, 0xFF
        """
        with tempfile.TemporaryDirectory() as td:
            elf = _compile_asm_elf(asm, Path(td), "string_ops")
            exp_status, _ = _run_native_oracle(elf)
            got = _lift_and_eval(elf)
            self.assertIsNone(got.fault)
            self.assertEqual(got.status, exp_status)

    def test_string_op_segment_override_fails_closed(self) -> None:
        asm = """
            sub rsp, 32
            lea rsi, [rsp]
            lea rdi, [rsp+16]
            mov rcx, 4
            .byte 0x64, 0xf3, 0xa4
            xor edi, edi
        """
        with tempfile.TemporaryDirectory() as td:
            elf = _compile_asm_elf(asm, Path(td), "string_fs")
            image = load_elf(elf)
            with self.assertRaises(Unimplemented) as ctx:
                lift_x86_image(image, linux_entry=True, allow_linux_runtime=True)
            self.assertEqual(ctx.exception.kind, "instruction")
            self.assertTrue(ctx.exception.text)


class TestPackedDoubleSSE2AndFailClosed(unittest.TestCase):
    def test_packed_double_existing_effects_oracle(self) -> None:
        asm = """
            sub rsp, 64
            # Put 2.0 (0x4000000000000000) and 3.0 (0x4008000000000000) in [rsp]
            mov rax, 0x4000000000000000
            mov rbx, 0x4008000000000000
            mov qword ptr [rsp], rax
            mov qword ptr [rsp+8], rbx
            movupd xmm0, xmmword ptr [rsp]
            movupd xmm1, xmmword ptr [rsp]
            addpd xmm0, xmm1          # [4.0, 6.0]
            mulpd xmm0, xmm1          # [8.0, 18.0]
            subpd xmm0, xmm1          # [6.0, 15.0]
            unpcklpd xmm0, xmm1       # [6.0, 2.0]
            xorpd xmm2, xmm2
            orpd xmm2, xmm0
            andpd xmm2, xmm0
            cvttsd2si rdi, xmm2       # 6
        """
        with tempfile.TemporaryDirectory() as td:
            elf = _compile_asm_elf(asm, Path(td), "packed_double")
            exp_status, _ = _run_native_oracle(elf)
            got = _lift_and_eval(elf, allow_vector=True, allow_linux_runtime=True)
            self.assertIsNone(got.fault)
            self.assertEqual(got.status, exp_status)

    def test_avx_and_unmapped_pcode_fail_closed(self) -> None:
        cases = [
            ("avx_vaddps", ".byte 0xc5, 0xf8, 0x58, 0xc1\nxor edi, edi"),
            ("avx_vpxor", ".byte 0xc5, 0xf9, 0xef, 0xc0\nxor edi, edi"),
            ("wbinvd", "wbinvd\nxor edi, edi"),
            ("rdtsc", "rdtsc\nxor edi, edi"),
            ("sse_shufpd", "shufpd xmm0, xmm1, 1\nxor edi, edi"),
        ]
        for name, body in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as td:
                elf = _compile_asm_elf(body, Path(td), name)
                image = load_elf(elf)
                with self.assertRaises(Unimplemented) as ctx:
                    lift_x86_image(image, linux_entry=True, allow_vector=True, allow_linux_runtime=True)
                self.assertEqual(ctx.exception.kind, "instruction")
                self.assertTrue(ctx.exception.text)
                got = _lift_and_eval(elf, allow_vector=True, allow_linux_runtime=True, allow_unsupported_traps=True)
                self.assertEqual(got.status, 124)


class TestAlreadySupportedRegressions(unittest.TestCase):
    def test_existing_families_regression_oracle(self) -> None:
        asm = """
            sub rsp, 32
            # cmovcc + setcc
            mov rax, 5
            mov rbx, 9
            cmp rax, rbx
            cmovl rax, rbx
            setl cl
            movzx rcx, cl
            # bt / bts / btr / btc
            mov rdx, 0x10
            bt rdx, 4
            setc r8b
            bts rdx, 0
            btr rdx, 4
            btc rdx, 1
            # bsf / bsr
            bsf r9, rdx
            bsr r10, rdx
            # bswap
            mov r11d, 0x01020304
            bswap r11d
            and r11, 0xFF
            # cdq / cqo / movsxd
            mov eax, -3
            cdq
            movsxd r12, eax
            cqo
            and r12, 0xFF
            # lock cmpxchg + lock xadd
            mov qword ptr [rsp], 20
            mov rax, 20
            mov r13, 30
            lock cmpxchg qword ptr [rsp], r13
            mov r14, 7
            lock xadd qword ptr [rsp], r14
            mov r15, qword ptr [rsp]
            # Combine
            movzx r8, r8b
            mov rdi, rcx
            add rdi, r8
            add rdi, rdx
            add rdi, r9
            add rdi, r10
            add rdi, r11
            add rdi, r12
            add rdi, r15
            and rdi, 0xFF
        """
        with tempfile.TemporaryDirectory() as td:
            elf = _compile_asm_elf(asm, Path(td), "regressions")
            exp_status, _ = _run_native_oracle(elf)
            got = _lift_and_eval(elf, allow_vector=True, allow_linux_runtime=True)
            self.assertIsNone(got.fault)
            self.assertEqual(got.status, exp_status)




class TestTier1WindowsNonAvx(unittest.TestCase):
    def test_tier1_flags_sahf_lahf_pushfq_popfq_oracle(self) -> None:
        asm = """
            sub rsp, 32
            stc
            cmc                 # CF = 0
            cmc                 # CF = 1
            setc r8b
            clc                 # CF = 0
            setc r9b
            # lahf / sahf roundtrip
            mov rax, 0
            sub rax, 1          # CF=1, SF=1, ZF=0, PF=1, AF=1
            lahf                # AH gets flags
            mov r10, rax
            shr r10, 8
            and r10, 0xD5       # SF|ZF|AF|PF|CF
            clc
            sahf                # restore flags from AH
            setc r11b
            # pushfq / popfq roundtrip
            pushfq
            clc
            popfq
            setc r12b
            movzx r8, r8b
            movzx r9, r9b
            movzx r11, r11b
            movzx r12, r12b
            mov rdi, r8
            shl rdi, 1
            add rdi, r9
            shl rdi, 1
            add rdi, r11
            shl rdi, 1
            add rdi, r12
            add rdi, r10
            and rdi, 0xFF
        """
        with tempfile.TemporaryDirectory() as td:
            elf = _compile_asm_elf(asm, Path(td), "tier1_flags")
            exp_status, _ = _run_native_oracle(elf)
            got = _lift_and_eval(elf)
            self.assertIsNone(got.fault)
            self.assertEqual(got.status, exp_status)

    def test_tier1_rcl_rcr_imm_and_cl_oracle(self) -> None:
        asm = """
            sub rsp, 32
            # 64-bit rcl by 1 with CF=1
            stc
            mov rax, 0x8000000000000001
            rcl rax, 1
            setc r8b
            # 64-bit rcr by imm8 (3)
            rcr rax, 3
            setc r9b
            # 32-bit rcl by cl (dynamic)
            stc
            mov ebx, 0xA55A1234
            mov cl, 5
            rcl ebx, cl
            setc r10b
            # 16-bit rcr by cl (dynamic, wraps mod 17)
            mov dx, 0x1357
            mov cl, 20
            rcr dx, cl
            setc r11b
            # 8-bit rcl on memory by imm8
            mov byte ptr [rsp], 0x85
            stc
            rcl byte ptr [rsp], 2
            movzx r12, byte ptr [rsp]
            # Combine
            movzx r8, r8b
            movzx r9, r9b
            movzx r10, r10b
            movzx r11, r11b
            mov rdi, rax
            xor rdi, rbx
            movzx rdx, dx
            xor rdi, rdx
            add rdi, r12
            add rdi, r8
            add rdi, r9
            add rdi, r10
            add rdi, r11
            and rdi, 0xFF
        """
        with tempfile.TemporaryDirectory() as td:
            elf = _compile_asm_elf(asm, Path(td), "tier1_rcl_rcr")
            exp_status, _ = _run_native_oracle(elf)
            got = _lift_and_eval(elf)
            self.assertIsNone(got.fault)
            self.assertEqual(got.status, exp_status)

    def test_tier1_cmpxchg16b_and_cmpxchg8b_oracle(self) -> None:
        asm = """
            sub rsp, 64
            and rsp, -16
            # Initialize 16-byte cell [rsp] = (lo=11, hi=22)
            mov qword ptr [rsp], 11
            mov qword ptr [rsp+8], 22
            # 1) Mismatch cmpxchg16b (expected 10:22 -> fails, loads 11:22 into rax:rdx, ZF=0)
            mov rax, 10
            mov rdx, 22
            mov rbx, 33
            mov rcx, 44
            lock cmpxchg16b xmmword ptr [rsp]
            setz r8b
            # 2) Match cmpxchg16b (rax:rdx now 11:22 -> succeeds, stores 33:44, ZF=1)
            lock cmpxchg16b xmmword ptr [rsp]
            setz r9b
            # 3) Match cmpxchg8b on [rsp+16] = (lo=5, hi=6) -> replace with (7, 8)
            mov dword ptr [rsp+16], 5
            mov dword ptr [rsp+20], 6
            mov eax, 5
            mov edx, 6
            mov ebx, 7
            mov ecx, 8
            lock cmpxchg8b qword ptr [rsp+16]
            setz r10b
            # Combine
            movzx r8, r8b
            movzx r9, r9b
            movzx r10, r10b
            mov rdi, qword ptr [rsp]
            add rdi, qword ptr [rsp+8]
            mov r11d, dword ptr [rsp+16]
            add rdi, r11
            mov r12d, dword ptr [rsp+20]
            add rdi, r12
            add rdi, r8
            add rdi, r9
            add rdi, r10
            and rdi, 0xFF
        """
        with tempfile.TemporaryDirectory() as td:
            elf = _compile_asm_elf(asm, Path(td), "tier1_cmpxchg_wide")
            exp_status, _ = _run_native_oracle(elf)
            got = _lift_and_eval(elf)
            self.assertIsNone(got.fault)
            self.assertEqual(got.status, exp_status)

    def test_tier1_loops_fences_nt_stores_mxcsr_oracle(self) -> None:
        asm = """
            sub rsp, 64
            and rsp, -16
            # Fences & hints
            pause
            mfence
            lfence
            sfence
            prefetcht0 byte ptr [rsp]
            # MXCSR store / modify / load / store
            stmxcsr dword ptr [rsp]
            mov eax, dword ptr [rsp]
            or eax, 0x2000
            mov dword ptr [rsp+4], eax
            ldmxcsr dword ptr [rsp+4]
            stmxcsr dword ptr [rsp+8]
            mov r8d, dword ptr [rsp+8]
            shr r8d, 8
            and r8d, 0xFF
            # Non-temporal stores (movnti + movntdq)
            mov r9, 42
            movnti qword ptr [rsp+16], r9
            movq xmm0, r9
            movntdq xmmword ptr [rsp+32], xmm0
            # loop + jrcxz
            xor r10, r10
            mov rcx, 5
        L_loop1:
            add r10, rcx
            loop L_loop1
            jrcxz L_after_zero
            add r10, 100
        L_after_zero:
            mov rdi, r10
            add rdi, qword ptr [rsp+16]
            add rdi, qword ptr [rsp+32]
            add rdi, r8
            and rdi, 0xFF
        """
        with tempfile.TemporaryDirectory() as td:
            elf = _compile_asm_elf(asm, Path(td), "tier1_loops_mxcsr")
            exp_status, _ = _run_native_oracle(elf)
            got = _lift_and_eval(elf, allow_vector=True, allow_linux_runtime=True)
            self.assertIsNone(got.fault)
            self.assertEqual(got.status, exp_status)

    def test_tier1_cpuid_and_xgetbv_sse42_capped_contract(self) -> None:
        asm = """
            # Leaf 1: verify SSE4.2 (bit 20) and POPCNT (bit 23) are set, AVX (bit 28) is 0
            mov eax, 1
            cpuid
            mov r8d, ecx
            # Check SSE4.2 (bit 20) -> 1
            mov r9d, r8d
            shr r9d, 20
            and r9d, 1
            # Check POPCNT (bit 23) -> 1
            mov r10d, r8d
            shr r10d, 23
            and r10d, 1
            # Check AVX (bit 28) -> 0
            mov r11d, r8d
            shr r11d, 28
            and r11d, 1
            # Check xgetbv(0) -> eax = 3 (x87 + SSE, no AVX bit 2)
            xor ecx, ecx
            xgetbv
            mov rdi, rax
            shl rdi, 3
            shl r9, 2
            shl r10, 1
            add rdi, r9
            add rdi, r10
            add rdi, r11
            # Expected: (3 << 3) + (1 << 2) + (1 << 1) + 0 = 24 + 4 + 2 = 30
        """
        with tempfile.TemporaryDirectory() as td:
            elf = _compile_asm_elf(asm, Path(td), "tier1_cpuid")
            got = _lift_and_eval(elf)
            self.assertIsNone(got.fault)
            self.assertEqual(got.status, 30)


if __name__ == "__main__":
    unittest.main()
