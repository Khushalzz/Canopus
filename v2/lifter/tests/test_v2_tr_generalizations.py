import struct
import unittest

from chimera.c_lowerer import emit_c
from chimera.elf import ElfImage, PF_R, PF_X, Segment
from chimera.ir import schema as ir
from chimera.ir.reference import ir_eval
from chimera.x86_lifter import Unsupported, lift_x86_image


def make_image(code_hex: str, rodata: bytes = b"", rodata_addr: int = 0x2000) -> ElfImage:
    code = bytes.fromhex(code_hex)
    segments = [Segment(0x1000, code, len(code), PF_R | PF_X)]
    if rodata:
        segments.append(Segment(rodata_addr, rodata, len(rodata), PF_R))
    return ElfImage(0x1000, tuple(segments))


def run_linux_bytes(code_hex: str, **kwargs):
    p = lift_x86_image(make_image(code_hex), allow_linux_runtime=True, **kwargs)
    return p, ir_eval(p)


class TestTrGeneralizations(unittest.TestCase):
    def test_cdqe_sign_extends_eax_to_rax(self):
        # mov eax, -5 (0xfffffffb); cdqe -> rax = 0xfffffffffffffffb; add rax, 12 -> 7; exit(7)
        code = (
            "b8fbffffff"  # mov eax, -5
            "4898"        # cdqe
            "4883c00c"    # add rax, 12
            "4889c7"      # mov rdi, rax
            "b83c000000"  # mov eax, 60
            "0f05"        # syscall
        )
        _, res = run_linux_bytes(code)
        self.assertEqual((res.status, res.fault), (7, None))

    def test_eight_and_sixteen_bit_immediate_shifts_preserve_upper_bits(self):
        code = (
            "48b80300000000003412"  # movabs rax, 0x1234000000000003
            "c0e004"                # shl al, 4 -> 0x1234000000000030
            "4889c7"                # mov rdi, rax
            "48c1ef30"              # shr rdi, 48 -> 0x1234
            "4881ef34120000"        # sub rdi, 0x1234 -> 0 if high bits preserved
            "0fb6c0"                # movzx eax, al -> 0x30
            "4801c7"                # add rdi, rax -> 0x30
            "b83c000000"            # mov eax, 60
            "0f05"
        )
        _, res = run_linux_bytes(code)
        self.assertEqual((res.status, res.fault), (0x30, None))

        code_r15 = (
            "41bf05000000"  # mov r15d, 5
            "41c0e704"      # shl r15b, 4 -> 0x80
            "4c89ff"        # mov rdi, r15
            "b83c000000"    # mov eax, 60
            "0f05"
        )
        _, res2 = run_linux_bytes(code_r15)
        self.assertEqual((res2.status, res2.fault), (0x50, None))

    def test_close_and_futex_wake_private_syscalls(self):
        code_close = (
            "bf01000000"  # mov edi, 1
            "b803000000"  # mov eax, 3 (close)
            "0f05"
            "4889c3"      # mov rbx, rax
            "bf09000000"  # mov edi, 9
            "b803000000"  # mov eax, 3 (close)
            "0f05"
            "4801c3"      # add rbx, rax -> -9
            "48f7db"      # neg rbx -> 9
            "4889df"      # mov rdi, rbx
            "b83c000000"
            "0f05"
        )
        p, res = run_linux_bytes(code_close)
        self.assertEqual((res.status, res.fault), (9, None))
        syscalls = [b.terminator.service for b in p.blocks if isinstance(b.terminator, ir.Syscall)]
        self.assertEqual(syscalls.count("close"), 2)
        c_src = emit_c(p)
        self.assertIn("<=2 ? UINT64_C(0) : (uint64_t)-9", c_src)

        code_futex_wake = (
            "4883ec10"        # sub rsp, 16
            "c7042400000000"  # mov dword ptr [rsp], 0
            "4889e7"          # mov rdi, rsp
            "be81000000"      # mov esi, 129 (FUTEX_WAKE_PRIVATE)
            "ba01000000"      # mov edx, 1
            "b8ca000000"      # mov eax, 202 (futex)
            "0f05"
            "4889c7"          # mov rdi, rax
            "b83c000000"
            "0f05"
        )
        pf, rf = run_linux_bytes(code_futex_wake)
        self.assertEqual((rf.status, rf.fault), (0, None))
        self.assertIn("futex_wake_private", [b.terminator.service for b in pf.blocks if isinstance(b.terminator, ir.Syscall)])

        code_futex_wait = (
            "4883ec10"
            "4889e7"
            "be80000000"  # mov esi, 128 (FUTEX_WAIT_PRIVATE)
            "ba00000000"
            "b8ca000000"
            "0f05"
        )
        with self.assertRaises(Unsupported):
            lift_x86_image(make_image(code_futex_wait), allow_linux_runtime=True)

    def test_dynamic_calls_and_stack_slot_and_rodata_dispatch(self):
        # 1) DynamicCall / DynamicRet roundtrip
        code = (
            "e80c000000"  # 0x1000: call +12 -> 0x1011
            "4883c70a"    # 0x1005: add rdi, 10
            "b83c000000"  # 0x1009: mov eax, 60
            "0f05"        # 0x100e: syscall
            "90"          # 0x1010: nop
            "bf20000000"  # 0x1011: mov edi, 32
            "c3"          # 0x1016: ret
        )
        p, res = run_linux_bytes(code, call_mode="dynamic")
        self.assertEqual((res.status, res.fault), (42, None))
        self.assertTrue(any(isinstance(b.terminator, ir.DynamicCall) for b in p.blocks))
        self.assertTrue(any(isinstance(b.terminator, ir.DynamicRet) for b in p.blocks))

        # 2) Strided .rodata table dispatch via runtime base pointer (`add rsi, rbx`)
        #    and stack-slot indirect call (`mov [rbp-8], rcx; call [rbp-8]`).
        # Entry table at 0x2000: two 16-byte structs (tag, fn_ptr):
        #   [0]: (1, 0x1080)
        #   [1]: (2, 0x1086)
        rodata = struct.pack("<QQQQ", 1, 0x1080, 2, 0x1086)
        buf = bytearray()
        buf += bytes.fromhex("31ed 4531e4 55 4889e5 4883ec20")    # prologue
        buf += bytes.fromhex("48bb") + struct.pack("<Q", 0x2000)  # movabs rbx, 0x2000
        buf += bytes.fromhex("31ff 4889e6 ba01000000 31c0 0f05")  # read(0, rsp, 1) -> rax unknown
        buf += bytes.fromhex("4885c0 7404")                       # test rax, rax; jz +4
        buf += bytes.fromhex("4883c310")                          # add rbx, 16 (keeps rodata_hint {0x2000})
        buf += bytes.fromhex("ff5308")                            # call qword ptr [rbx + 8] (.rodata strided dispatch!)
        # Returned with rdi set by target (11 or 37); now also save multi-candidate rcx to [rbp-8] and call [rbp-8]!
        buf += bytes.fromhex("48b9") + struct.pack("<Q", 0x1080)  # movabs rcx, 0x1080
        buf += bytes.fromhex("4885ff 740a")                       # test rdi, rdi; jz +10
        buf += bytes.fromhex("48b9") + struct.pack("<Q", 0x1086)  # movabs rcx, 0x1086
        buf += bytes.fromhex("48894df8")                          # mov [rbp-8], rcx (joins candidates {0x1080, 0x1086}!)
        buf += bytes.fromhex("4989fc")                            # save rdi in r12
        buf += bytes.fromhex("ff55f8")                            # call qword ptr [rbp-8]
        buf += bytes.fromhex("4c01e7")                            # add rdi, r12 (11 + 37 = 48!)
        buf += bytes.fromhex("b83c000000 0f05")                   # exit(rdi)
        assert len(buf) <= 0x80
        buf += b"\x90" * (0x80 - len(buf))
        buf += bytes.fromhex("bf0b000000 c3")                     # 0x1080: mov edi, 11; ret
        buf += bytes.fromhex("bf25000000 c3")                     # 0x1086: mov edi, 37; ret
        img = ElfImage(
            0x1000,
            (
                Segment(0x1000, bytes(buf), len(buf), PF_R | PF_X),
                Segment(0x2000, rodata, len(rodata), PF_R),
            ),
        )
        prog = lift_x86_image(img, allow_read=True, allow_linux_runtime=True, call_mode="dynamic")
        res0 = ir_eval(prog, stdin=b"")
        self.assertEqual((res0.status, res0.fault), (48, None))
        res1 = ir_eval(prog, stdin=b"x")
        self.assertEqual((res1.status, res1.fault), (74, None))


if __name__ == "__main__":
    unittest.main()
