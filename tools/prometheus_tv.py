#!/usr/bin/env python3
"""PROMETHEUS M8: Differential Checkpoint Comparator, First-Divergence Localizer & Mutant Test."""
import json
import sys


def load_jsonl(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def compare_traces(oracle, candidate, label):
    """Compare candidate trace against native x86-64 ptrace oracle.
    Only checks bits marked defined in candidate's `reg_def` and `flag_def` masks,
    plus normalized `rsp_off` and watched memory `mem_fnv`.
    Returns None on full match, or a structured first-divergence dict.
    """
    n = min(len(oracle), len(candidate))
    for i in range(n):
        o = oracle[i]
        c = candidate[i]
        if o["pc"] != c["pc"]:
            return {
                "label": label,
                "seq": i,
                "kind": "pc_mismatch",
                "oracle_pc": o["pc"],
                "candidate_pc": c["pc"],
            }
        if o["rsp_off"] != c["rsp_off"]:
            return {
                "label": label,
                "seq": i,
                "pc": o["pc"],
                "kind": "rsp_off_mismatch",
                "oracle": o["rsp_off"],
                "candidate": c["rsp_off"],
            }
        if o["mem_fnv"] != c["mem_fnv"]:
            return {
                "label": label,
                "seq": i,
                "pc": o["pc"],
                "kind": "mem_fnv_mismatch",
                "oracle": o["mem_fnv"],
                "candidate": c["mem_fnv"],
            }
        fmask = c.get("flag_def", 0) & 0x8C1
        if (o["rflags"] & fmask) != (c["rflags"] & fmask):
            diff_bits = (o["rflags"] ^ c["rflags"]) & fmask
            return {
                "label": label,
                "seq": i,
                "pc": o["pc"],
                "kind": "flag_mismatch",
                "flag_def_mask": hex(fmask),
                "oracle_rflags": hex(o["rflags"] & fmask),
                "candidate_rflags": hex(c["rflags"] & fmask),
                "xor_bits": hex(diff_bits),
            }
        reg_def = c.get("reg_def", {})
        for rname, dhex in reg_def.items():
            dmask = int(dhex, 16)
            if dmask == 0:
                continue
            ov = int(o["regs"][rname], 16) & dmask
            cv = int(c["regs"][rname], 16) & dmask
            if ov != cv:
                return {
                    "label": label,
                    "seq": i,
                    "pc": o["pc"],
                    "kind": "reg_mismatch",
                    "register": rname,
                    "defined_mask": hex(dmask),
                    "oracle_val": hex(ov),
                    "candidate_val": hex(cv),
                    "xor_bits": hex(ov ^ cv),
                }
    if len(oracle) != len(candidate):
        return {
            "label": label,
            "seq": n,
            "kind": "length_mismatch",
            "oracle_len": len(oracle),
            "candidate_len": len(candidate),
        }
    return None


def main():
    if len(sys.argv) < 4:
        print("usage: prometheus_tv.py <oracle.jsonl> <arm64.jsonl> <rv64.jsonl> [report.json]", file=sys.stderr)
        sys.exit(2)
    oracle = load_jsonl(sys.argv[1])
    arm64 = load_jsonl(sys.argv[2])
    rv64 = load_jsonl(sys.argv[3])
    assert len(oracle) >= 4, f"Too few oracle checkpoints: {len(oracle)}"

    div_arm = compare_traces(oracle, arm64, "arm64_aot")
    div_rv = compare_traces(oracle, rv64, "rv64_aot")

    # Test-only mutant 1: flip 1 bit in a defined register at checkpoint #3
    mut_reg = json.loads(json.dumps(arm64))
    target_seq = min(3, len(mut_reg) - 1)
    mut_rname = next(r for r, d in mut_reg[target_seq]["reg_def"].items() if int(d, 16) != 0)
    orig_v = int(mut_reg[target_seq]["regs"][mut_rname], 16)
    mut_reg[target_seq]["regs"][mut_rname] = f"0x{(orig_v ^ 1):016x}"
    div_mut_reg = compare_traces(oracle, mut_reg, "mutant_1bit_reg")

    # Test-only mutant 2: flip 1 defined arithmetic flag bit at first checkpoint with flag_def != 0
    mut_flg = json.loads(json.dumps(arm64))
    flg_seq = next(i for i, e in enumerate(mut_flg) if (e.get("flag_def", 0) & 0x8C1) != 0)
    fbit = (mut_flg[flg_seq]["flag_def"] & 0x8C1) & -(mut_flg[flg_seq]["flag_def"] & 0x8C1)
    mut_flg[flg_seq]["rflags"] ^= fbit
    div_mut_flg = compare_traces(oracle, mut_flg, "mutant_1bit_flag")

    report = {
        "oracle_checkpoints": len(oracle),
        "arm64_checkpoints": len(arm64),
        "rv64_checkpoints": len(rv64),
        "arm64_divergence": div_arm,
        "rv64_divergence": div_rv,
        "arm64_status": "PASS" if div_arm is None else "FAIL",
        "rv64_status": "PASS" if div_rv is None else "FAIL",
        "mutant_1bit_reg_detection": {
            "injected_seq": target_seq,
            "injected_reg": mut_rname,
            "detected": div_mut_reg is not None and div_mut_reg["seq"] == target_seq and div_mut_reg["register"] == mut_rname and div_mut_reg["xor_bits"] == "0x1",
            "divergence": div_mut_reg,
        },
        "mutant_1bit_flag_detection": {
            "injected_seq": flg_seq,
            "injected_flag_bit": hex(fbit),
            "detected": div_mut_flg is not None and div_mut_flg["seq"] == flg_seq and div_mut_flg["kind"] == "flag_mismatch" and div_mut_flg["xor_bits"] == hex(fbit),
            "divergence": div_mut_flg,
        },
        "minimal_replay_hint": f"CHIMERA_CHECKPOINT_PCS={oracle[target_seq]['pc']} CHIMERA_CHECKPOINT_MEM=<va:len> qemu-aarch64 -L /usr/aarch64-linux-gnu <bin>",
    }
    if len(sys.argv) >= 5:
        with open(sys.argv[4], "w") as f:
            json.dump(report, f, indent=2)
    print(json.dumps(report, indent=2))
    assert div_arm is None, f"ARM64 diverged: {div_arm}"
    assert div_rv is None, f"RV64 diverged: {div_rv}"
    assert report["mutant_1bit_reg_detection"]["detected"], "Failed to detect 1-bit reg mutant"
    assert report["mutant_1bit_flag_detection"]["detected"], "Failed to detect 1-bit flag mutant"


if __name__ == "__main__":
    main()
