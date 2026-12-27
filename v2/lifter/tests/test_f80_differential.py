"""Differential tests for pure-Python F80 against native x86-64 hardware x87 (long double)."""
from __future__ import annotations

import platform
import random
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from chimera import f80


C_ORACLE = r"""
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static long double load_f80(uint16_t se, uint64_t sig) {
    unsigned char buf[16];
    memset(buf, 0, sizeof(buf));
    memcpy(buf, &sig, 8);
    memcpy(buf + 8, &se, 2);
    long double v;
    memcpy(&v, buf, sizeof(v));
    return v;
}

static void dump_f80(long double v) {
    unsigned char buf[16];
    memcpy(buf, &v, sizeof(buf));
    uint64_t sig;
    uint16_t se;
    memcpy(&sig, buf, 8);
    memcpy(&se, buf + 8, 2);
    printf("%04x %016llx\n", (unsigned)se, (unsigned long long)sig);
}

int main(void) {
    char op[16];
    unsigned se1, se2;
    unsigned long long sig1, sig2;
    while (scanf("%15s %x %llx %x %llx", op, &se1, &sig1, &se2, &sig2) == 5) {
        long double a = load_f80((uint16_t)se1, (uint64_t)sig1);
        long double b = load_f80((uint16_t)se2, (uint64_t)sig2);
        if (strcmp(op, "add") == 0) dump_f80(a + b);
        else if (strcmp(op, "sub") == 0) dump_f80(a - b);
        else if (strcmp(op, "mul") == 0) dump_f80(a * b);
        else if (strcmp(op, "div") == 0) dump_f80(a / b);
        else if (strcmp(op, "sqrt") == 0) dump_f80(sqrtl(a));
        else if (strcmp(op, "to_f64") == 0) {
            double d = (double)a;
            uint64_t bits;
            memcpy(&bits, &d, 8);
            printf("0000 %016llx\n", (unsigned long long)bits);
        } else if (strcmp(op, "from_f64") == 0) {
            double d;
            uint64_t bits = (uint64_t)sig1;
            memcpy(&d, &bits, 8);
            dump_f80((long double)d);
        }
    }
    return 0;
}
"""


class TestF80Differential(unittest.TestCase):
    def test_exact_roundtrips_and_edge_cases(self) -> None:
        self.assertEqual(f80.from_i64(0), f80.F80.zero(0))
        self.assertEqual(f80.to_i64_trunc(f80.from_i64(0)), 0)
        for val in (1, -1, 42, -42, (1 << 63) - 1, -(1 << 63), 1234567890123456789):
            self.assertEqual(f80.to_i64_trunc(f80.from_i64(val)), val)
        self.assertEqual(f80.to_i64_trunc(f80.F80.inf(0)), f80.I64_MIN)
        self.assertEqual(f80.to_i64_trunc(f80.F80.qnan()), f80.I64_MIN)
        self.assertEqual(f80.cmp_f80(f80.F80.zero(0), f80.F80.zero(1)), f80.CMP_EQ)
        self.assertEqual(f80.cmp_f80(f80.F80.qnan(), f80.from_f64(1.0)), f80.CMP_UNORDERED)
        raw = f80.from_f64(3.141592653589793).to_bytes()
        self.assertEqual(len(raw), 10)
        self.assertEqual(f80.F80.from_bytes(raw), f80.from_f64(3.141592653589793))

    def test_differential_against_native_x86_64_x87_hardware(self) -> None:
        if platform.machine() != "x86_64" or shutil.which("gcc") is None:
            self.skipTest("requires x86_64 host with gcc for hardware x87 oracle")

        with tempfile.TemporaryDirectory() as td:
            c_file = Path(td) / "oracle.c"
            exe = Path(td) / "oracle"
            c_file.write_text(C_ORACLE, encoding="utf-8")
            subprocess.run(["gcc", "-O2", str(c_file), "-lm", "-o", str(exe)], check=True)

            rng = random.Random(0xC413E2A)
            specials = [
                f80.F80.zero(0),
                f80.F80.zero(1),
                f80.from_f64(1.0),
                f80.from_f64(-1.0),
                f80.from_f64(0.5),
                f80.from_f64(3.141592653589793),
                f80.from_f64(1e-308),
                f80.from_f64(5e-324),  # smallest f64 subnormal
                f80.from_f64(1e308),
                f80.F80(0x0000, 1),  # smallest f80 subnormal
                f80.F80(0x0000, (1 << 63) - 1),  # largest f80 subnormal
                f80.F80(0x0001, f80.BIT63),  # smallest f80 normal
                f80.F80(0x7FFE, f80.MASK64),  # largest finite f80
                f80.F80.inf(0),
                f80.F80.inf(1),
                f80.F80.qnan(),
            ]
            # Add 60 randomized normal/subnormal values
            vals = list(specials)
            for _ in range(60):
                sign = rng.randint(0, 1)
                exp = rng.choice([0, 1, 2, 16380, 16383, 16384, 16390, 0x7FFD, 0x7FFE, rng.randint(1, 0x7FFE)])
                sig = rng.getrandbits(64)
                if exp > 0:
                    sig |= f80.BIT63
                else:
                    sig &= f80.BIT63 - 1
                vals.append(f80.F80((sign << 15) | exp, sig))

            queries: list[str] = []
            expected: list[tuple[str, f80.F80, f80.F80, tuple[int, int] | None]] = []

            for i in range(250):
                a = rng.choice(vals)
                b = rng.choice(vals)
                for op, fn in (("add", f80.add), ("sub", f80.sub), ("mul", f80.mul), ("div", f80.div)):
                    res = fn(a, b)
                    queries.append(f"{op} {a.se:x} {a.sig:x} {b.se:x} {b.sig:x}")
                    expected.append((op, a, b, None if res.is_nan() else (res.se, res.sig)))

            for a in vals:
                res = f80.sqrt_f80(a)
                queries.append(f"sqrt {a.se:x} {a.sig:x} 0 0")
                expected.append(("sqrt", a, f80.F80.zero(0), None if res.is_nan() else (res.se, res.sig)))

                f64_bits = f80.to_f64_bits(a)
                queries.append(f"to_f64 {a.se:x} {a.sig:x} 0 0")
                is_f64_nan = ((f64_bits >> 52) & 0x7FF) == 0x7FF and (f64_bits & ((1 << 52) - 1)) != 0
                expected.append(("to_f64", a, f80.F80.zero(0), None if is_f64_nan else (0, f64_bits)))

            proc = subprocess.run(
                [str(exe)],
                input="\n".join(queries) + "\n",
                capture_output=True,
                text=True,
                check=True,
            )
            lines = proc.stdout.strip().splitlines()
            self.assertEqual(len(lines), len(expected))

            for idx, (line, (op, a, b, exp_val)) in enumerate(zip(lines, expected)):
                hw_se_s, hw_sig_s = line.split()
                hw_se = int(hw_se_s, 16)
                hw_sig = int(hw_sig_s, 16)
                if exp_val is None:
                    # Verify hardware also produced NaN
                    if op == "to_f64":
                        self.assertTrue(((hw_sig >> 52) & 0x7FF) == 0x7FF and (hw_sig & ((1 << 52) - 1)) != 0,
                                        f"case {idx} {op} expected NaN, got {hw_sig:#x}")
                    else:
                        self.assertTrue(f80.F80(hw_se, hw_sig).is_nan(),
                                        f"case {idx} {op}({a}, {b}) expected NaN, got ({hw_se:#x}, {hw_sig:#x})")
                else:
                    self.assertEqual(
                        (hw_se, hw_sig),
                        exp_val,
                        f"mismatch on case {idx} {op}({a}, {b}): hw=({hw_se:#x},{hw_sig:#x}) py=({exp_val[0]:#x},{exp_val[1]:#x})",
                    )


if __name__ == "__main__":
    unittest.main()
