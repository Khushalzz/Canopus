"""Stage 2 regression tests: DBT block scaling (B4) and join definedness (B3)."""
from __future__ import annotations

import unittest

from chimera import dbt
from chimera.ir import schema as ir
from chimera.x86_lifter import Facts


def _linear_program(num_blocks: int) -> ir.Program:
    regs = (ir.RegDecl("rax", 64),)
    blocks = []
    for i in range(num_blocks):
        key = ir.Key(0x1000 + i * 4, ())
        if i + 1 < num_blocks:
            term = ir.Goto(ir.Key(0x1000 + (i + 1) * 4, ()))
        else:
            term = ir.Exit(ir.Const(0, 64))
        blocks.append(ir.Block(key, (), term))
    return ir.Program(regs, (), (), (), None, ir.Key(0x1000, ()), tuple(blocks))


class TestStage2DbtAndJoins(unittest.TestCase):
    def test_dbt_default_block_cap_allows_over_512_and_respects_custom_limit(self) -> None:
        self.assertGreaterEqual(dbt.MAX_BLOCKS, 4096)
        prog_700 = _linear_program(700)
        # Previously rejected at 512; now admitted under verified 4096 cap.
        dbt.admit(prog_700)
        # Tighter caller-specified cap still fails closed.
        with self.assertRaisesRegex(dbt.DBTUnsupported, "DBT block cap exceeded"):
            dbt.admit(prog_700, max_blocks=512)
        with self.assertRaisesRegex(ValueError, "invalid DBT block budget"):
            dbt.admit(prog_700, max_blocks=0)

    def test_facts_join_tracks_maybe_defined_without_weakening_must_defined(self) -> None:
        left = Facts(defined=frozenset({"rax", "rbx"}))
        right = Facts(defined=frozenset({"rax", "rcx"}))
        joined = left.join(right)
        # Must-defined intersection is strictly preserved.
        self.assertEqual(joined.defined, frozenset({"rax"}))
        self.assertTrue(joined.has("rax"))
        self.assertFalse(joined.has("rbx"))
        self.assertFalse(joined.has("rcx"))
        # Conditional (one-sided) definitions are tracked separately in maybe_defined.
        self.assertEqual(joined.maybe_defined, frozenset({"rbx", "rcx"}))
        self.assertTrue(joined.may_have("rbx"))
        self.assertTrue(joined.may_have("rcx"))
        self.assertFalse(joined.may_have("rdx"))


if __name__ == "__main__":
    unittest.main()
