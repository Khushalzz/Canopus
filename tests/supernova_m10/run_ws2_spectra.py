#!/usr/bin/env python3
"""Operation Supernova M10 — WS2 SPECTRA Verification Suite:
Real AArch64 guest Vulkan 1.1 compute shader execution AOT -> x86-64 Mesa Lavapipe.
Compares AOT guest vs independent native x86-64 Vulkan oracle AND independent CPU oracle
across 3 datasets (3 x 1,024 uint32_t elements, 64 workgroups x 16 threads), verifies
compute negative controls (nested ptrs, SPIR-V, descriptor ranges, stale/cross-device handles),
and preserves M9's 32-call fill + 8 negatives.
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CLI = REPO / "rust/target/release/chimera-compile"

def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

def elf_e_machine(p: Path) -> int:
    b = p.read_bytes()
    assert b[:4] == b"\x7fELF", f"not ELF: {p}"
    return struct.unpack("<H", b[18:20])[0]

def run_cmd(cmd, env=None, timeout=180):
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout)
    return p.returncode, p.stdout, p.stderr

def cpu_oracle_dataset(ds: int):
    """Independent CPU oracle matching compute_transform.comp."""
    edges = [0x00000000, 0x00000001, 0xffffffff, 0x80000000,
             0x7fffffff, 0xdeadbeef, 0xcafebabe, 0x01020304]
    out = []
    for idx in range(1024):
        if ds == 0:
            x = ((idx * 2654435761) ^ 0x13579bdf) & 0xffffffff
        elif ds == 1:
            x = ((0xaaaaaaaa if (idx & 1) else 0x55555555) + idx * 17) & 0xffffffff
        else:
            x = (edges[idx & 7] ^ ((idx << 12) & 0xffffffff)) & 0xffffffff
        x = (x ^ (((idx * 0x9e3779b9) + 0x517cc1b7) & 0xffffffff)) & 0xffffffff
        x = (x ^ (x >> 16)) & 0xffffffff
        x = (x * 0x85ebca6b) & 0xffffffff
        x = (x ^ (x >> 13)) & 0xffffffff
        x = (x * 0xc2b2ae35) & 0xffffffff
        x = (x ^ (x >> 16)) & 0xffffffff
        out.append(x)
    h = 2166136261
    for w in out:
        for shift in (0, 8, 16, 24):
            h = ((h ^ ((w >> shift) & 0xff)) * 16777619) & 0xffffffff
    return {
        "dataset": ds,
        "fnv1a": f"0x{h:08x}",
        "e0": f"0x{out[0]:08x}",
        "e511": f"0x{out[511]:08x}",
        "e1023": f"0x{out[1023]:08x}",
    }

def main():
    out_json = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/m10_work/ws2_spectra_report.json")
    out_json.parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="m10_ws2_spectra_"))
    try:
        spv_path = REPO / "tests/supernova_m10/compute_transform.spv"
        rc_val, _, err_val = run_cmd(["spirv-val", "--target-env", "vulkan1.0", str(spv_path)])
        assert rc_val == 0, f"spirv-val failed: {err_val}"

        # 1. Build AArch64 libvulkan.so.1 stub (47 symbols)
        stub_so = work / "libvulkan.so.1"
        rc, _, err = run_cmd([
            "aarch64-linux-gnu-gcc", "-O2", "-fPIC", "-shared", "-Wl,-soname,libvulkan.so.1",
            "-o", str(stub_so), str(REPO / "tests/supernova_m10/vk_stub_compute_aarch64.c"),
        ])
        assert rc == 0, err

        # 2. Build AArch64 guest compute ELF + native x86-64 Vulkan compute oracle
        guest_elf = work / "vk_guest_compute_m10.aarch64"
        oracle_elf = work / "vk_oracle_compute_m10.x86_64"
        rc, _, err = run_cmd([
            "aarch64-linux-gnu-gcc", "-O1", "-DFREESTANDING_START", "-nostdlib", "-fno-builtin", "-no-pie",
            "-o", str(guest_elf), str(REPO / "tests/supernova_m10/vk_guest_compute_m10.c"),
            str(stub_so), "-Wl,-rpath,$ORIGIN",
        ])
        assert rc == 0, err
        rc, _, err = run_cmd([
            "gcc", "-O1", "-no-pie", "-o", str(oracle_elf),
            str(REPO / "tests/supernova_m10/vk_guest_compute_m10.c"),
            "/lib/x86_64-linux-gnu/libvulkan.so.1",
        ])
        assert rc == 0, err

        assert elf_e_machine(guest_elf) == 183
        assert elf_e_machine(oracle_elf) == 62

        # 3. AOT-translate AArch64 guest -> x86-64 host
        aot_elf = work / "vk_aot_compute_m10.x86_64"
        rc, _, err = run_cmd([
            str(CLI), str(guest_elf), "--dynamic", "--streaming", "--allow-unimplemented-traps", "--recover-seeds",
            "--host-bridge-lib", "libvulkan.so.1", "--link-lib", "dl",
            "--target", "x86_64-linux-gnu", "--cc", "gcc", "-o", str(aot_elf),
        ])
        assert rc == 0, f"AOT compute compile failed: {err}"
        assert elf_e_machine(aot_elf) == 62

        # 4. Run native Vulkan oracle & AOT guest (with CHIMERA_VK_TRACE)
        trace_path = work / "vk_compute_trace.jsonl"
        env_aot = os.environ.copy()
        env_aot["CHIMERA_VK_TRACE"] = str(trace_path)
        orc_rc, orc_out, orc_err = run_cmd([str(oracle_elf)])
        aot_rc, aot_out, aot_err = run_cmd([str(aot_elf)], env=env_aot)
        assert orc_rc == 0, f"oracle failed: rc={orc_rc} out={orc_out} err={orc_err}"
        assert aot_rc == 0, f"aot failed: rc={aot_rc} out={aot_out} err={aot_err}"
        assert orc_out == aot_out, f"stdout mismatch!\nORACLE:\n{orc_out}\nAOT:\n{aot_out}"

        # 5. Verify all 3 datasets against independent CPU oracle
        cpu_checks = []
        for ds in range(3):
            exp = cpu_oracle_dataset(ds)
            expected_line = f"DATASET {ds} fnv1a={exp['fnv1a']} e0={exp['e0']} e511={exp['e511']} e1023={exp['e1023']}"
            assert expected_line in aot_out, f"CPU oracle mismatch for ds={ds}: expected {expected_line}\ngot:\n{aot_out}"
            cpu_checks.append(exp)

        trace_recs = [json.loads(line) for line in trace_path.read_text().splitlines() if line.strip()]
        traced_syms = [r["symbol"] for r in trace_recs]
        for req_sym in [
            "vkCreateShaderModule", "vkCreateDescriptorSetLayout", "vkCreatePipelineLayout",
            "vkCreateComputePipelines", "vkCreateDescriptorPool", "vkAllocateDescriptorSets",
            "vkUpdateDescriptorSets", "vkCmdBindPipeline", "vkCmdBindDescriptorSets", "vkCmdDispatch",
        ]:
            assert req_sym in traced_syms, f"missing traced compute call {req_sym}"
        assert all(r["detail"] != "REJECTED" for r in trace_recs), "unexpected REJECTED call in positive compute run"

        # 6. Compute negative controls
        neg_guest = work / "vk_guest_compute_neg_m10.aarch64"
        neg_aot = work / "vk_aot_compute_neg_m10.x86_64"
        rc, _, err = run_cmd([
            "aarch64-linux-gnu-gcc", "-O1", "-nostdlib", "-fno-builtin", "-no-pie",
            "-o", str(neg_guest), str(REPO / "tests/supernova_m10/vk_guest_compute_negatives_m10.c"),
            str(stub_so), "-Wl,-rpath,$ORIGIN",
        ])
        assert rc == 0, err
        rc, _, err = run_cmd([
            str(CLI), str(neg_guest), "--dynamic", "--streaming", "--allow-unimplemented-traps", "--recover-seeds",
            "--host-bridge-lib", "libvulkan.so.1", "--link-lib", "dl",
            "--target", "x86_64-linux-gnu", "--cc", "gcc", "-o", str(neg_aot),
        ])
        assert rc == 0, err
        neg_trace = work / "vk_neg_trace.jsonl"
        env_neg = os.environ.copy()
        env_neg["CHIMERA_VK_TRACE"] = str(neg_trace)
        neg_rc, neg_out, neg_err = run_cmd([str(neg_aot)], env=env_neg)
        assert neg_rc == 0 and "NEG_COMPUTE_SUMMARY failures=0" in neg_out and "POST_NEG_CREATE PASS" in neg_out, (neg_rc, neg_out, neg_err)
        neg_trace_recs = [json.loads(line) for line in neg_trace.read_text().splitlines() if line.strip()]
        rejected_updates = [r for r in neg_trace_recs if r["symbol"] == "vkUpdateDescriptorSets" and r["detail"] == "REJECTED"]
        assert len(rejected_updates) == 2, f"expected 2 REJECTED vkUpdateDescriptorSets (oob + stale), got {len(rejected_updates)}"

        # 7. Preserve M9 fill (32 calls) + M9 8 negatives
        m9_fill_g = work / "vk_guest_fill_m9.aarch64"
        m9_fill_o = work / "vk_oracle_fill_m9.x86_64"
        m9_fill_a = work / "vk_aot_fill_m9.x86_64"
        m9_neg_g = work / "vk_guest_neg_m9.aarch64"
        m9_neg_a = work / "vk_aot_neg_m9.x86_64"
        run_cmd(["aarch64-linux-gnu-gcc", "-O1", "-DFREESTANDING_START", "-nostdlib", "-fno-builtin", "-no-pie",
                 "-o", str(m9_fill_g), str(REPO / "tests/supernova_m9/vk_guest_fill_m9.c"), str(stub_so), "-Wl,-rpath,$ORIGIN"])
        run_cmd(["gcc", "-O1", "-no-pie", "-o", str(m9_fill_o), str(REPO / "tests/supernova_m9/vk_guest_fill_m9.c"), "/lib/x86_64-linux-gnu/libvulkan.so.1"])
        run_cmd(["aarch64-linux-gnu-gcc", "-O1", "-nostdlib", "-fno-builtin", "-no-pie",
                 "-o", str(m9_neg_g), str(REPO / "tests/supernova_m9/vk_guest_negatives_m9.c"), str(stub_so), "-Wl,-rpath,$ORIGIN"])
        run_cmd([str(CLI), str(m9_fill_g), "--dynamic", "--streaming", "--allow-unimplemented-traps", "--recover-seeds",
                 "--host-bridge-lib", "libvulkan.so.1", "--link-lib", "dl", "--target", "x86_64-linux-gnu", "--cc", "gcc", "-o", str(m9_fill_a)])
        run_cmd([str(CLI), str(m9_neg_g), "--dynamic", "--streaming", "--allow-unimplemented-traps", "--recover-seeds",
                 "--host-bridge-lib", "libvulkan.so.1", "--link-lib", "dl", "--target", "x86_64-linux-gnu", "--cc", "gcc", "-o", str(m9_neg_a)])
        m9_trace = work / "m9_trace.jsonl"
        env_m9 = os.environ.copy(); env_m9["CHIMERA_VK_TRACE"] = str(m9_trace)
        m9o_rc, m9o_out, _ = run_cmd([str(m9_fill_o)])
        m9a_rc, m9a_out, _ = run_cmd([str(m9_fill_a)], env=env_m9)
        m9n_rc, m9n_out, _ = run_cmd([str(m9_neg_a)])
        m9_calls = len([l for l in m9_trace.read_text().splitlines() if l.strip()])
        assert m9o_rc == m9a_rc == 0 and m9o_out == m9a_out and m9_calls == 32 and m9n_rc == 0 and "NEG_SUMMARY failures=0" in m9n_out

        dev_line = [l for l in aot_out.splitlines() if l.startswith("DEVICE ")][0]
        report = {
            "workstream": "WS2_SPECTRA_AARCH64_VULKAN_COMPUTE_AOT",
            "backend_label": "Mesa Lavapipe software Vulkan 1.1 (llvmpipe) only; not physical GPU or DXVK; zero CPU shader emulation in bridge",
            "driver_device_name": dev_line.replace("DEVICE ", ""),
            "spirv_fixture": {
                "path": "tests/supernova_m10/compute_transform.spv",
                "sha256": sha256_file(spv_path),
                "size_bytes": spv_path.stat().st_size,
                "spirv_val_passed": True,
                "workgroups": "64 x 1 x 1 (local_size_x=16, 1024 invocations/dataset)",
            },
            "guest_e_machine": 183,
            "oracle_e_machine": 62,
            "aot_e_machine": 62,
            "exact_vulkan_oracle_match": True,
            "exact_cpu_oracle_match": True,
            "datasets_verified": cpu_checks,
            "traced_compute_calls_count": len(trace_recs),
            "compute_negative_controls": [l for l in neg_out.splitlines() if l.startswith("NEG_COMPUTE") or l.startswith("POST_NEG")],
            "compute_void_rejected_updates": len(rejected_updates),
            "m9_preserved": {
                "fill_oracle_match": True,
                "traced_calls": m9_calls,
                "negatives_failures": 0,
            },
        }
        out_json.write_text(json.dumps(report, indent=2))
        print(json.dumps({
            "driver": report["driver_device_name"],
            "exact_vulkan_oracle_match": True,
            "exact_cpu_oracle_match": True,
            "datasets_verified": len(cpu_checks),
            "traced_compute_calls": len(trace_recs),
            "compute_negatives_pass": True,
            "compute_void_rejected_updates": len(rejected_updates),
            "m9_preserved_32_calls_8_negs": True,
        }, indent=2))
    finally:
        shutil.rmtree(work, ignore_errors=True)

if __name__ == "__main__":
    main()
