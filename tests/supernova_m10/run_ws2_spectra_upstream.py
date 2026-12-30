#!/usr/bin/env python3
"""M10 WS2 SPECTRA — Unchanged upstream Erkaman/vulkan_minimal_compute AArch64 -> x86-64 Lavapipe."""
import hashlib, json, os, subprocess, time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CLI = REPO / "rust/target/release/chimera-compile"
UP = Path("/tmp/m10_spectra_upstream")
REPORT = Path("/tmp/m10_work/ws2_spectra_upstream_report.json")


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def elf_machine(p: Path) -> int:
    b = p.read_bytes()
    return int.from_bytes(b[18:20], "little")


def main():
    aot_dir = UP / "aot_run"
    aot_dir.mkdir(parents=True, exist_ok=True)
    aot_bin = aot_dir / "vk_minimal_aot"
    trace_path = aot_dir / "vk_trace.jsonl"
    aot_png = aot_dir / "mandelbrot.png"
    native_png = UP / "mandelbrot.png"
    guest_elf = UP / "aarch64_build/guest_vk_minimal_aarch64"
    native_elf = UP / "native_vk_compute"
    for f in (aot_bin, trace_path, aot_png):
        if f.exists():
            f.unlink()

    t0 = time.perf_counter()
    c = subprocess.run([
        str(CLI), str(guest_elf),
        "--dynamic", "--streaming", "--allow-unimplemented-traps",
        "--host-bridge-lib", "libvulkan.so.1", "--link-lib", "dl",
        "--target", "x86_64-linux-gnu", "--cc", "gcc",
        "-o", str(aot_bin),
    ], capture_output=True, text=True)
    compile_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    assert c.returncode == 0, f"compile failed: {c.stderr}"

    env = os.environ.copy()
    env["CHIMERA_VK_TRACE"] = str(trace_path)
    t1 = time.perf_counter()
    r = subprocess.run([str(aot_bin)], cwd=str(aot_dir), env=env, capture_output=True, text=True, timeout=180)
    run_ms = round((time.perf_counter() - t1) * 1000.0, 2)

    trace_lines = [json.loads(line) for line in trace_path.read_text().splitlines() if line.strip()] if trace_path.exists() else []
    nonzero_vk = [t for t in trace_lines if t.get("result", 0) != 0 or t.get("detail") == "REJECTED"]

    native_sha = sha256_file(native_png)
    aot_exists = aot_png.exists()
    aot_sha = sha256_file(aot_png) if aot_exists else None
    exact_match = aot_exists and (aot_sha == native_sha)

    rep = {
        "upstream_repo": "https://github.com/Erkaman/vulkan_minimal_compute.git",
        "upstream_commit": "e82aa8e7ccf603c42c81e8bd422808e6522a50a8",
        "vulkan_backend": "Mesa Lavapipe software Vulkan only (not physical GPU / DXVK)",
        "src_main_cpp_sha256": sha256_file(UP / "src/main.cpp"),
        "shaders_comp_spv_sha256": sha256_file(UP / "shaders/comp.spv"),
        "guest_elf_e_machine": elf_machine(guest_elf),
        "native_oracle_e_machine": elf_machine(native_elf),
        "aot_elf_e_machine": elf_machine(aot_bin),
        "compile_ms": compile_ms,
        "run_ms": run_ms,
        "exit_code": r.returncode,
        "stderr_tail": r.stderr[-400:],
        "vk_trace_calls": len(trace_lines),
        "vk_nonzero_or_rejected": nonzero_vk,
        "native_png_bytes": native_png.stat().st_size,
        "native_png_sha256": native_sha,
        "aot_png_exists": aot_exists,
        "aot_png_bytes": aot_png.stat().st_size if aot_exists else 0,
        "aot_png_sha256": aot_sha,
        "exact_png_sha256_match": exact_match,
        "all_pass": (r.returncode == 0 and exact_match and len(nonzero_vk) == 0),
    }
    REPORT.write_text(json.dumps(rep, indent=2) + "\n")
    print(json.dumps(rep, indent=2))


if __name__ == "__main__":
    main()
