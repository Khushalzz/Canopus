"""SENTINEL: Z3 QF_BV SMT translation-validation positive & negative controls."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "tools" / "v3" / "z3_validator.py"


def test_sentinel_z3_self_test_battery():
    proc = subprocess.run(
        [sys.executable, str(VALIDATOR), "--self-test"],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(proc.stdout)
    assert data["all_passed"] is True
    cases = {c["name"]: c for c in data["cases"]}
    assert cases["positive_algebraic_identity"]["observed"] == "UNSAT"
    assert cases["negative_wrong_constant_fold"]["observed"] == "SAT"
    assert "counterexample" in cases["negative_wrong_constant_fold"]
    assert cases["negative_dropped_live_zf_flag"]["observed"] == "SAT"
    assert cases["negative_broken_32bit_zero_extend"]["observed"] == "SAT"
    assert cases["unmodeled_memory_load_explicit"]["observed"] == "UNMODELED"
