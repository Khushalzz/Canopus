#!/usr/bin/env python3
"""Generate real SM5 DXBC shaders, translate via chimera-shader (`dxbc2spv`),
validate with NDK r30 `spirv-val --target-env vulkan1.1`, and cross-compile
`runtime/gpu/vk_dxbc_verify.c` for Android ARM64 (API 28, 16 KiB aligned PIE).
"""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILD_DIR = ROOT / "build" / "gpu"
NDK_DIR = Path("/home/etamania/chimera/build/sprint2/android-ndk-r30")
SHADER_TOOLS = NDK_DIR / "shader-tools" / "linux-x86_64"
SPIRV_VAL = SHADER_TOOLS / "spirv-val"
SPIRV_DIS = SHADER_TOOLS / "spirv-dis"
ANDROID_CLANG = (
    NDK_DIR
    / "toolchains"
    / "llvm"
    / "prebuilt"
    / "linux-x86_64"
    / "bin"
    / "aarch64-linux-android28-clang"
)

# Official D3D10_SB_OPCODE_TYPE constants (d3d11TokenizedProgramFormat.hpp).
OP_ADD = 0
OP_DP3 = 16
OP_DP4 = 17
OP_EQ = 24
OP_GE = 29
OP_LT = 49
OP_MAD = 50
OP_MIN = 51
OP_MAX = 52
OP_MOV = 54
OP_MOVC = 55
OP_MUL = 56
OP_RET = 62
OP_DCL_CONSTANT_BUFFER = 89
OP_DCL_INPUT = 95
OP_DCL_INPUT_PS = 98
OP_DCL_OUTPUT = 101
OP_DCL_OUTPUT_SIV = 103
OP_DCL_TEMPS = 104
OP_DCL_GLOBAL_FLAGS = 106

D3D_NAME_POSITION = 1
D3D_OP_TYPE_TEMP = 0
D3D_OP_TYPE_INPUT = 1
D3D_OP_TYPE_OUTPUT = 2
D3D_OP_TYPE_IMM32 = 4
D3D_OP_TYPE_CB = 8

MOD_NEG = 1
MOD_ABS = 2


def f32_bits(val: float) -> int:
    return struct.unpack("<I", struct.pack("<f", val))[0]


def op_tok(opcode: int, length_words: int, extra: int = 0) -> int:
    return ((length_words & 0x7F) << 24) | extra | (opcode & 0x7FF)


def op_mask(op_type: int, mask: int, dim: int) -> int:
    return 2 | ((mask & 0xF) << 4) | (op_type << 12) | (dim << 20)


def op_swz(op_type: int, swz: tuple[int, int, int, int], dim: int, ext: bool = False) -> int:
    s = swz[0] | (swz[1] << 2) | (swz[2] << 4) | (swz[3] << 6)
    return 2 | (1 << 2) | (s << 4) | (op_type << 12) | (dim << 20) | ((1 if ext else 0) << 31)


def ext_mod(mod: int) -> int:
    return 1 | (mod << 6)


def imm4(x: float, y: float, z: float, w: float) -> list[int]:
    return [2 | (D3D_OP_TYPE_IMM32 << 12), f32_bits(x), f32_bits(y), f32_bits(z), f32_bits(w)]


def insn(opcode: int, words: list[int], extra: int = 0) -> list[int]:
    return [op_tok(opcode, 1 + len(words), extra)] + words


def build_sig_chunk(elems: list[tuple[str, int, int, int, int, int]]) -> bytes:
    names = bytearray()
    name_offs: list[int] = []
    names_base = 8 + len(elems) * 24
    for name, *_ in elems:
        name_offs.append(names_base + len(names))
        names.extend(name.encode("ascii") + b"\x00")
    while (names_base + len(names)) % 4 != 0:
        names.append(0)
    out = bytearray(struct.pack("<II", len(elems), 8))
    for i, (_, sem_idx, sys_val, comp_type, reg, mask) in enumerate(elems):
        out.extend(
            struct.pack("<IIIIIBBH", name_offs[i], sem_idx, sys_val, comp_type, reg, mask, mask, 0)
        )
    out.extend(names)
    return bytes(out)


def build_rdef_chunk(cb_name: str, cb_size: int, vars_spec: list[tuple[str, int, int]], prog_type: int) -> bytes:
    out = bytearray(60)
    out[28:32] = b"RD11"
    struct.pack_into("<IIIIII", out, 32, 32, 24, 12, 40, 16, 12)
    out[16] = 0
    out[17] = 5
    struct.pack_into("<H", out, 18, prog_type)

    cb_off = len(out)
    out.extend(bytearray(24))
    var_off = len(out)
    out.extend(bytearray(40 * len(vars_spec)))
    bind_off = len(out)
    out.extend(bytearray(32))

    cb_name_off = len(out)
    out.extend(cb_name.encode("ascii") + b"\x00")
    var_name_offs: list[int] = []
    for vname, _, _ in vars_spec:
        var_name_offs.append(len(out))
        out.extend(vname.encode("ascii") + b"\x00")
    creator_off = len(out)
    out.extend(b"canopus-verify_vulkan_dxbc\x00")
    while len(out) % 4 != 0:
        out.append(0)

    struct.pack_into("<II", out, 0, 1, cb_off)
    struct.pack_into("<II", out, 8, 1, bind_off)
    struct.pack_into("<I", out, 24, creator_off)

    struct.pack_into("<IIIIII", out, cb_off, cb_name_off, len(vars_spec), var_off, cb_size, 0, 0)
    for idx, (_, start_off, sz) in enumerate(vars_spec):
        struct.pack_into("<IIII", out, var_off + idx * 40, var_name_offs[idx], start_off, sz, 0)
    struct.pack_into("<IIIIIIII", out, bind_off, cb_name_off, 0, 0, 0, 0, 0, 1, 0)
    return bytes(out)


def build_shex(program_type: int, body: list[int]) -> bytes:
    words = [((program_type & 0xFFFF) << 16) | 0x0050, 2 + len(body)] + body
    return struct.pack(f"<{len(words)}I", *words)


def wrap_dxbc(chunks: list[tuple[bytes, bytes]]) -> bytes:
    header_size = 32 + 4 * len(chunks)
    body = bytearray()
    offs: list[int] = []
    for fourcc, payload in chunks:
        offs.append(header_size + len(body))
        body.extend(fourcc)
        body.extend(struct.pack("<I", len(payload)))
        body.extend(payload)
    total = header_size + len(body)
    hdr = bytearray()
    hdr.extend(b"DXBC")
    hdr.extend(b"\x00" * 16)
    hdr.extend(struct.pack("<III", 1, total, len(chunks)))
    for off in offs:
        hdr.extend(struct.pack("<I", off))
    return bytes(hdr + body)


def make_tri_vs_dxbc() -> bytes:
    """SM5 Vertex Shader: dp4 MVP transform + cb0[4] tint + clamp [0,1]."""
    body: list[int] = []
    body += insn(OP_DCL_GLOBAL_FLAGS, [], 1 << 11)
    body += insn(OP_DCL_CONSTANT_BUFFER, [op_mask(D3D_OP_TYPE_CB, 0xF, 2), 0, 6])
    body += insn(OP_DCL_INPUT, [op_mask(D3D_OP_TYPE_INPUT, 0xF, 1), 0])
    body += insn(OP_DCL_INPUT, [op_mask(D3D_OP_TYPE_INPUT, 0xF, 1), 1])
    body += insn(OP_DCL_OUTPUT_SIV, [op_mask(D3D_OP_TYPE_OUTPUT, 0xF, 1), 0, D3D_NAME_POSITION])
    body += insn(OP_DCL_OUTPUT, [op_mask(D3D_OP_TYPE_OUTPUT, 0xF, 1), 1])
    body += insn(OP_DCL_TEMPS, [2])
    # dp4 r0.{x,y,z,w}, v0.xyzw, cb0[row].xyzw
    for row in range(4):
        body += insn(
            OP_DP4,
            [
                op_mask(D3D_OP_TYPE_TEMP, 1 << row, 1),
                0,
                op_swz(D3D_OP_TYPE_INPUT, (0, 1, 2, 3), 1),
                0,
                op_swz(D3D_OP_TYPE_CB, (0, 1, 2, 3), 2),
                0,
                row,
            ],
        )
    # mov o0.xyzw, r0.xyzw
    body += insn(
        OP_MOV,
        [op_mask(D3D_OP_TYPE_OUTPUT, 0xF, 1), 0, op_swz(D3D_OP_TYPE_TEMP, (0, 1, 2, 3), 1), 0],
    )
    # mul r1.xyzw, v1.xyzw, cb0[4].xyzw
    body += insn(
        OP_MUL,
        [
            op_mask(D3D_OP_TYPE_TEMP, 0xF, 1),
            1,
            op_swz(D3D_OP_TYPE_INPUT, (0, 1, 2, 3), 1),
            1,
            op_swz(D3D_OP_TYPE_CB, (0, 1, 2, 3), 2),
            0,
            4,
        ],
    )
    # min r1.xyzw, r1.xyzw, l(1,1,1,1)
    body += insn(
        OP_MIN,
        [
            op_mask(D3D_OP_TYPE_TEMP, 0xF, 1),
            1,
            op_swz(D3D_OP_TYPE_TEMP, (0, 1, 2, 3), 1),
            1,
        ]
        + imm4(1.0, 1.0, 1.0, 1.0),
    )
    # max o1.xyzw, r1.xyzw, l(0,0,0,0)
    body += insn(
        OP_MAX,
        [
            op_mask(D3D_OP_TYPE_OUTPUT, 0xF, 1),
            1,
            op_swz(D3D_OP_TYPE_TEMP, (0, 1, 2, 3), 1),
            1,
        ]
        + imm4(0.0, 0.0, 0.0, 0.0),
    )
    body += insn(OP_RET, [])

    rdef = build_rdef_chunk("Params", 96, [("mvp", 0, 64), ("tint", 64, 16), ("params", 80, 16)], 0xFFFE)
    isgn = build_sig_chunk([("POSITION", 0, 0, 3, 0, 0xF), ("COLOR", 0, 0, 3, 1, 0xF)])
    osgn = build_sig_chunk([("SV_Position", 0, D3D_NAME_POSITION, 3, 0, 0xF), ("COLOR", 0, 0, 3, 1, 0xF)])
    return wrap_dxbc([(b"RDEF", rdef), (b"ISGN", isgn), (b"OSGN", osgn), (b"SHEX", build_shex(1, body))])


def make_tri_ps_dxbc() -> bytes:
    """SM5 Pixel Shader: mad(v1, cb0[5].x, cb0[5].y), clamp [z, w], partial masks."""
    body: list[int] = []
    body += insn(OP_DCL_GLOBAL_FLAGS, [], 1 << 11)
    body += insn(OP_DCL_CONSTANT_BUFFER, [op_mask(D3D_OP_TYPE_CB, 0xF, 2), 0, 6])
    body += insn(OP_DCL_INPUT_PS, [op_mask(D3D_OP_TYPE_INPUT, 0xF, 1), 1], 2 << 11)
    body += insn(OP_DCL_OUTPUT, [op_mask(D3D_OP_TYPE_OUTPUT, 0xF, 1), 0])
    body += insn(OP_DCL_TEMPS, [1])
    # mad r0.xyzw, v1.xyzw, cb0[5].xxxx, cb0[5].yyyy
    body += insn(
        OP_MAD,
        [
            op_mask(D3D_OP_TYPE_TEMP, 0xF, 1),
            0,
            op_swz(D3D_OP_TYPE_INPUT, (0, 1, 2, 3), 1),
            1,
            op_swz(D3D_OP_TYPE_CB, (0, 0, 0, 0), 2),
            0,
            5,
            op_swz(D3D_OP_TYPE_CB, (1, 1, 1, 1), 2),
            0,
            5,
        ],
    )
    # max r0.xyzw, r0.xyzw, cb0[5].zzzz
    body += insn(
        OP_MAX,
        [
            op_mask(D3D_OP_TYPE_TEMP, 0xF, 1),
            0,
            op_swz(D3D_OP_TYPE_TEMP, (0, 1, 2, 3), 1),
            0,
            op_swz(D3D_OP_TYPE_CB, (2, 2, 2, 2), 2),
            0,
            5,
        ],
    )
    # min r0.xyzw, r0.xyzw, cb0[5].wwww
    body += insn(
        OP_MIN,
        [
            op_mask(D3D_OP_TYPE_TEMP, 0xF, 1),
            0,
            op_swz(D3D_OP_TYPE_TEMP, (0, 1, 2, 3), 1),
            0,
            op_swz(D3D_OP_TYPE_CB, (3, 3, 3, 3), 2),
            0,
            5,
        ],
    )
    # mov o0.xyz, r0.xyz
    body += insn(
        OP_MOV,
        [op_mask(D3D_OP_TYPE_OUTPUT, 0x7, 1), 0, op_swz(D3D_OP_TYPE_TEMP, (0, 1, 2, 3), 1), 0],
    )
    # mov o0.w, l(1,1,1,1)
    body += insn(OP_MOV, [op_mask(D3D_OP_TYPE_OUTPUT, 0x8, 1), 0] + imm4(1.0, 1.0, 1.0, 1.0))
    body += insn(OP_RET, [])

    rdef = build_rdef_chunk("Params", 96, [("mvp", 0, 64), ("tint", 64, 16), ("params", 80, 16)], 0xFFFF)
    isgn = build_sig_chunk([("COLOR", 0, 0, 3, 1, 0xF)])
    osgn = build_sig_chunk([("SV_Target", 0, 0, 3, 0, 0xF)])
    return wrap_dxbc([(b"RDEF", rdef), (b"ISGN", isgn), (b"OSGN", osgn), (b"SHEX", build_shex(0, body))])


def make_ops_ps_dxbc() -> bytes:
    """Extra SM5 PS exercising dp3, lt, ge, eq, movc, add, abs, neg, saturate."""
    body: list[int] = []
    body += insn(OP_DCL_INPUT_PS, [op_mask(D3D_OP_TYPE_INPUT, 0xF, 1), 0], 2 << 11)
    body += insn(OP_DCL_OUTPUT, [op_mask(D3D_OP_TYPE_OUTPUT, 0xF, 1), 0])
    body += insn(OP_DCL_TEMPS, [3])
    body += insn(
        OP_DP3,
        [
            op_mask(D3D_OP_TYPE_TEMP, 0xF, 1),
            0,
            op_swz(D3D_OP_TYPE_INPUT, (0, 1, 2, 3), 1, ext=True),
            ext_mod(MOD_ABS),
            0,
        ]
        + imm4(0.3, 0.59, 0.11, 0.0),
    )
    body += insn(
        OP_ADD,
        [
            op_mask(D3D_OP_TYPE_TEMP, 0xF, 1),
            0,
            op_swz(D3D_OP_TYPE_TEMP, (0, 1, 2, 3), 1, ext=True),
            ext_mod(MOD_NEG),
            0,
        ]
        + imm4(1.0, 1.0, 1.0, 1.0),
        extra=1 << 13,  # saturate
    )
    body += insn(OP_LT, [op_mask(D3D_OP_TYPE_TEMP, 0xF, 1), 1, op_swz(D3D_OP_TYPE_TEMP, (0, 1, 2, 3), 1), 0] + imm4(0.5, 0.5, 0.5, 0.5))
    body += insn(OP_GE, [op_mask(D3D_OP_TYPE_TEMP, 0xF, 1), 2, op_swz(D3D_OP_TYPE_TEMP, (0, 1, 2, 3), 1), 0] + imm4(0.2, 0.2, 0.2, 0.2))
    body += insn(OP_EQ, [op_mask(D3D_OP_TYPE_TEMP, 0xF, 1), 2, op_swz(D3D_OP_TYPE_TEMP, (0, 1, 2, 3), 1), 1, op_swz(D3D_OP_TYPE_TEMP, (0, 1, 2, 3), 1), 2])
    body += insn(
        OP_MOVC,
        [
            op_mask(D3D_OP_TYPE_OUTPUT, 0xF, 1),
            0,
            op_swz(D3D_OP_TYPE_TEMP, (0, 1, 2, 3), 1),
            2,
            op_swz(D3D_OP_TYPE_TEMP, (0, 1, 2, 3), 1),
            0,
        ]
        + imm4(0.0, 0.0, 0.0, 1.0),
    )
    body += insn(OP_RET, [])
    isgn = build_sig_chunk([("COLOR", 0, 0, 3, 0, 0xF)])
    osgn = build_sig_chunk([("SV_Target", 0, 0, 3, 0, 0xF)])
    return wrap_dxbc([(b"ISGN", isgn), (b"OSGN", osgn), (b"SHEX", build_shex(0, body))])


def verify_arm64_elf(path: Path) -> None:
    data = path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise RuntimeError(f"{path}: not ELF64 little-endian")
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if e_type != 3:  # ET_DYN (PIE)
        raise RuntimeError(f"{path}: expected ET_DYN (PIE), got {e_type}")
    if e_machine != 183:  # EM_AARCH64
        raise RuntimeError(f"{path}: expected EM_AARCH64 (183), got {e_machine}")
    e_phoff, _, _, _, e_phentsize, e_phnum = struct.unpack_from("<QQIHHH", data, 32)
    loads = 0
    min_align = None
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type = struct.unpack_from("<I", data, off)[0]
        if p_type == 1:  # PT_LOAD
            p_align = struct.unpack_from("<Q", data, off + 48)[0]
            loads += 1
            min_align = p_align if min_align is None else min(min_align, p_align)
            if p_align < 0x4000:
                raise RuntimeError(f"{path}: PT_LOAD p_align=0x{p_align:x} < 0x4000")
    if loads == 0 or min_align is None:
        raise RuntimeError(f"{path}: no PT_LOAD segments found")
    print(f"elf-check PASS: {path.name} EM_AARCH64 ET_DYN(PIE) PT_LOAD={loads} min_align=0x{min_align:x}")


def main() -> int:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", str(ROOT / "rust" / "target-gpu")))
    env = os.environ.copy()
    env["CARGO_BUILD_JOBS"] = "2"
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cargo = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / "cargo")

    subprocess.run(
        [cargo, "build", "-p", "chimera-shader", "--bin", "dxbc2spv"],
        cwd=ROOT / "rust",
        env=env,
        check=True,
    )
    dxbc2spv = target_dir / "debug" / "dxbc2spv"

    shaders = [
        ("tri_vs", make_tri_vs_dxbc()),
        ("tri_ps", make_tri_ps_dxbc()),
        ("ops_ps", make_ops_ps_dxbc()),
    ]
    for name, blob in shaders:
        dxbc_path = BUILD_DIR / f"{name}.dxbc"
        spv_path = BUILD_DIR / f"{name}.spv"
        dxbc_path.write_bytes(blob)
        subprocess.run([str(dxbc2spv), str(dxbc_path), str(spv_path)], check=True)
        if SPIRV_VAL.exists():
            subprocess.run([str(SPIRV_VAL), "--target-env", "vulkan1.1", str(spv_path)], check=True)
            print(f"spirv-val PASS (vulkan1.1): {spv_path.name}")
        else:
            print(f"warning: spirv-val not found at {SPIRV_VAL}", file=sys.stderr)

    if "--dis" in sys.argv and SPIRV_DIS.exists():
        for name, _ in shaders:
            print(f"=== {name}.spv ===")
            subprocess.run([str(SPIRV_DIS), str(BUILD_DIR / f"{name}.spv")], check=True)

    glslc = SHADER_TOOLS / "glslc"
    if glslc.exists():
        ref_vert = BUILD_DIR / "ref.vert"
        ref_frag = BUILD_DIR / "ref.frag"
        ref_vert.write_text(
            "#version 450\n"
            "layout(location=0) in vec4 in_v0;\n"
            "layout(location=1) in vec4 in_v1;\n"
            "layout(location=1) out vec4 out_o1;\n"
            "layout(std140,set=0,binding=0) uniform CB0 { vec4 data[6]; } cb0;\n"
            "void main() {\n"
            "  gl_Position = vec4(dot(in_v0, cb0.data[0]), dot(in_v0, cb0.data[1]),"
            " dot(in_v0, cb0.data[2]), dot(in_v0, cb0.data[3]));\n"
            "  out_o1 = clamp(in_v1 * cb0.data[4], 0.0, 1.0);\n"
            "}\n"
        )
        ref_frag.write_text(
            "#version 450\n"
            "layout(location=1) in vec4 in_v1;\n"
            "layout(location=0) out vec4 out_o0;\n"
            "layout(std140,set=0,binding=0) uniform CB0 { vec4 data[6]; } cb0;\n"
            "void main() {\n"
            "  vec4 c = clamp(in_v1 * cb0.data[5].x + cb0.data[5].y, cb0.data[5].z, cb0.data[5].w);\n"
            "  out_o0 = vec4(c.xyz, 1.0);\n"
            "}\n"
        )
        subprocess.run(
            [str(glslc), "--target-env=vulkan1.1", "-fshader-stage=vert", str(ref_vert), "-o", str(BUILD_DIR / "ref_vs.spv")],
            check=True,
        )
        subprocess.run(
            [str(glslc), "--target-env=vulkan1.1", "-fshader-stage=frag", str(ref_frag), "-o", str(BUILD_DIR / "ref_ps.spv")],
            check=True,
        )

    out_bin = BUILD_DIR / "vk_dxbc_verify-android"
    if not ANDROID_CLANG.exists():
        raise RuntimeError(f"NDK clang missing: {ANDROID_CLANG}")
    subprocess.run(
        [
            str(ANDROID_CLANG),
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-O2",
            "-pie",
            "-Wl,-z,max-page-size=16384",
            f"-I{ROOT / 'runtime' / 'gpu'}",
            f"-I{ROOT / 'rust' / 'crates' / 'chimera-codegen' / 'include'}",
            str(ROOT / "runtime" / "gpu" / "chimera_vk_backend.c"),
            str(ROOT / "runtime" / "gpu" / "vk_dxbc_verify.c"),
            "-lvulkan",
            "-llog",
            "-lm",
            "-o",
            str(out_bin),
        ],
        check=True,
    )
    verify_arm64_elf(out_bin)
    print(f"Artifacts ready in {BUILD_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
