#!/usr/bin/env python3
r"""Canopus v2.2-v2.5 Windows PE32+ & Win32 runtime verification harness.

Builds real x86-64 Windows PE32+ binaries via `zig cc -target x86_64-windows-gnu`:
- `win_fnv1a.exe`
- `win_crc32_rle.exe`
- `win_adler32_xtea.exe`
- `win_helper_dll.dll`
- `win_combo_test.exe` (calls both `win_helper_dll.dll!chimera_mix32` and `kernel32.dll`)
- `lua-x86.exe` (Lua 5.4.7 compiled from tarball when available)

Also verifies:
1. `runtime/win32/chimera_win32_rt.c` compiles cleanly (`-O2 -Wall -Wextra -Werror`)
   for both `aarch64-linux-musl` and Android NDK r30 `aarch64-linux-android28-clang`.
2. An AArch64 QEMU runtime test executes `chimera_host_init_globals` + `chimera_host_thunk`
   across TEB/PEB, kernel32, msvcrt/ucrtbase/api-ms-win-crt-*, sandboxed `C:\`,
   5th-arg stack extraction (`[rsp+0x28]`), FP XMM args/returns, and re-entrant `qsort`.
3. `cargo test -p chimera-abi -p chimera-lift` passes (unless `--skip-cargo`).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "tools" / "v2" / "fixtures"
WIN32_RT_C = REPO_ROOT / "runtime" / "win32" / "chimera_win32_rt.c"
INCLUDE_DIR = REPO_ROOT / "rust" / "crates" / "chimera-codegen" / "include"
DEFAULT_NDK_CLANG = Path(
    "/home/etamania/chimera/build/sprint2/android-ndk-r30/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang"
)
DEFAULT_LUA_TAR = Path("/home/etamania/chimera-lua-wt/build/lua/lua-5.4.7.tar.gz")


HARNESS_C = r"""
#include "chimera_vm.h"
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "HARNESS CHECK FAILED line %d: %s\n", __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

extern void chimera_host_init_globals(ChimeraVm *vm);

/* Minimal runtime helpers matching cranelift_rt.c semantics for standalone QEMU tests */
void chimera_rt_fault(int64_t code, uint64_t pc, const char *msg) {
    fprintf(stderr, "HARNESS FAULT %lld at 0x%llx: %s\n",
            (long long)code, (unsigned long long)pc, msg ? msg : "?");
    exit((int)code);
}

int chimera_rt_register_host_region(ChimeraVm *vm, uint64_t base, uint64_t len, uint8_t flags, uint16_t tag) {
    if (!vm || base == 0 || len == 0 || base + len < base) return -1;
    for (uint32_t i = 0; i < vm->host_region_count; i++) {
        if (vm->host_regions[i].active && vm->host_regions[i].base == base) {
            vm->host_regions[i].len = len;
            vm->host_regions[i].flags = flags;
            vm->host_regions[i].tag = tag;
            return 0;
        }
    }
    for (uint32_t i = 0; i < vm->host_region_count; i++) {
        if (!vm->host_regions[i].active) {
            vm->host_regions[i].base = base;
            vm->host_regions[i].len = len;
            vm->host_regions[i].flags = flags;
            vm->host_regions[i].tag = tag;
            vm->host_regions[i].active = 1;
            return 0;
        }
    }
    if (vm->host_region_count >= CHIMERA_HOST_REGIONS_MAX) return -1;
    uint32_t idx = vm->host_region_count++;
    vm->host_regions[idx].base = base;
    vm->host_regions[idx].len = len;
    vm->host_regions[idx].flags = flags;
    vm->host_regions[idx].tag = tag;
    vm->host_regions[idx].active = 1;
    return 0;
}

void chimera_rt_unregister_host_region(ChimeraVm *vm, uint64_t base) {
    for (uint32_t i = 0; i < vm->host_region_count; i++) {
        if (vm->host_regions[i].active && vm->host_regions[i].base == base) {
            vm->host_regions[i].active = 0;
            return;
        }
    }
}

uint8_t *chimera_rt_host_ptr(ChimeraVm *vm, uint64_t addr, uint64_t len, int write, uint64_t pc) {
    uint8_t need = write ? CHIMERA_PF_W : CHIMERA_PF_R;
    if (len == 0) return (uint8_t *)(uintptr_t)addr;
    for (uint32_t i = 0; i < vm->host_region_count; i++) {
        ChimeraHostRegion *r = &vm->host_regions[i];
        if (!r->active || (r->flags & need) != need) continue;
        if (addr >= r->base && addr + len >= addr && addr + len <= r->base + r->len) {
            return (uint8_t *)(uintptr_t)addr;
        }
    }
    chimera_rt_fault(125, pc, "unmapped region in harness");
    return NULL;
}

uint64_t chimera_rt_load(ChimeraVm *vm, uint64_t addr, uint64_t size, uint64_t pc) {
    uint8_t *p = chimera_rt_host_ptr(vm, addr, size, 0, pc);
    uint64_t v = 0;
    memcpy(&v, p, (size_t)size);
    return v;
}

void chimera_rt_store(ChimeraVm *vm, uint64_t addr, uint64_t size, uint64_t val, uint64_t pc) {
    uint8_t *p = chimera_rt_host_ptr(vm, addr, size, 1, pc);
    memcpy(p, &val, (size_t)size);
}

uint64_t chimera_rt_pop64(ChimeraVm *vm, uint64_t reg_idx, uint64_t pc) {
    uint64_t sp = vm->regs[reg_idx][0];
    uint64_t v = chimera_rt_load(vm, sp, 8, pc);
    vm->regs[reg_idx][0] = sp + 8;
    vm->regs[reg_idx][1] = ~0ULL;
    return v;
}

void chimera_rt_push64(ChimeraVm *vm, uint64_t reg_idx, uint64_t val, uint64_t pc) {
    uint64_t sp = vm->regs[reg_idx][0] - 8;
    chimera_rt_store(vm, sp, 8, val, pc);
    vm->regs[reg_idx][0] = sp;
    vm->regs[reg_idx][1] = ~0ULL;
}

uint64_t chimera_rt_shadow_pop(ChimeraVm *vm, uint64_t expected_sp, uint64_t pc) {
    CHECK(vm->shadow_len > 0);
    vm->shadow_len--;
    if (vm->shadow_sp[vm->shadow_len] != expected_sp) {
        chimera_rt_fault(125, pc, "shadow sp mismatch");
    }
    return vm->shadow_pc[vm->shadow_len];
}

char *chimera_rt_copy_cstr(ChimeraVm *vm, uint64_t addr, char *dst, size_t max_len, uint64_t pc) {
    size_t i = 0;
    while (i + 1 < max_len) {
        dst[i] = (char)chimera_rt_load(vm, addr + i, 1, pc);
        if (dst[i] == '\0') return dst;
        i++;
    }
    dst[max_len - 1] = '\0';
    return dst;
}

static uint64_t g_fake_cmp_pc = 0x140009000ULL;
static uint64_t g_fake_init_pc = 0x140009100ULL;
static int g_init_calls = 0;

int64_t chimera_guest_call_win64(ChimeraVm *vm, uint64_t fn_pc, int nargs, const uint64_t *args) {
    (void)vm;
    if (fn_pc == g_fake_cmp_pc && nargs == 2) {
        int32_t a = *(const int32_t *)(uintptr_t)args[0];
        int32_t b = *(const int32_t *)(uintptr_t)args[1];
        return (int64_t)((a > b) - (a < b));
    }
    if (fn_pc == g_fake_init_pc) {
        g_init_calls++;
        return 0;
    }
    return -1;
}

static uint8_t g_stack[65536];
static ChimeraVm g_vm;

static uint64_t call_stub(const char *lib, const char *sym, int nargs, const uint64_t *args, double d0) {
    uint64_t sp = (uint64_t)(uintptr_t)(g_stack + sizeof(g_stack) - 256);
    g_vm.regs[CHIMERA_REG_RSP][0] = sp;
    g_vm.regs[CHIMERA_REG_RSP][1] = ~0ULL;
    static const int REGS[4] = { CHIMERA_REG_RCX, CHIMERA_REG_RDX, CHIMERA_REG_R8, CHIMERA_REG_R9 };
    for (int i = 0; i < 4; i++) {
        g_vm.regs[REGS[i]][0] = (i < nargs) ? args[i] : 0;
        g_vm.regs[REGS[i]][1] = ~0ULL;
    }
    for (int i = 4; i < nargs; i++) {
        /* Before CALL pushes return address, 5th arg (idx=4) lives at sp + 0x20 (becomes rsp + 0x28). */
        chimera_rt_store(&g_vm, sp + 0x20ULL + (uint64_t)(i - 4) * 8ULL, 8, args[i], 0x140001000ULL);
    }
    memset(g_vm.vregs[0], 0, 32);
    memcpy(g_vm.vregs[0], &d0, 8);

    uint64_t ret_pc = 0x140001234ULL;
    chimera_rt_push64(&g_vm, CHIMERA_REG_RSP, ret_pc, 0x140001000ULL);
    g_vm.shadow_pc[g_vm.shadow_len] = ret_pc;
    g_vm.shadow_sp[g_vm.shadow_len] = g_vm.regs[CHIMERA_REG_RSP][0];
    g_vm.shadow_len++;

    ChimeraExtStub st = { 0x70000000ULL, CHIMERA_ABI_WIN64, (uint8_t)nargs, 0, 0, lib, sym };
    uint64_t next_pc = 0;
    int ok = chimera_host_thunk(&g_vm, &st, 0x140001000ULL, &next_pc);
    CHECK(ok == 1);
    if (!g_vm.exit_requested) {
        CHECK(next_pc == ret_pc);
        CHECK(g_vm.regs[CHIMERA_REG_RSP][0] == sp);
    }
    return g_vm.regs[CHIMERA_REG_RAX][0];
}

int main(void) {
    memset(&g_vm, 0, sizeof(g_vm));
    chimera_rt_register_host_region(&g_vm, (uint64_t)(uintptr_t)g_stack, sizeof(g_stack),
                                    CHIMERA_PF_R | CHIMERA_PF_W, 1);
    chimera_host_init_globals(&g_vm);

    /* 1. Verify TEB & PEB offsets */
    uint64_t teb = g_vm.gs_base;
    CHECK(teb != 0);
    CHECK(chimera_rt_load(&g_vm, teb + 0x30, 8, 0) == teb);
    uint64_t peb = chimera_rt_load(&g_vm, teb + 0x60, 8, 0);
    CHECK(peb != 0);
    CHECK(chimera_rt_load(&g_vm, peb + 0x10, 8, 0) == 0x140000000ULL);
    CHECK(chimera_rt_load(&g_vm, peb + 0x118, 4, 0) == 10U);
    CHECK(chimera_rt_load(&g_vm, peb + 0x120, 2, 0) == 22631U);

    /* 2. LastError + TLS */
    uint64_t a1[6];
    a1[0] = 1234; call_stub("kernel32.dll", "SetLastError", 1, a1, 0.0);
    CHECK(call_stub("kernel32.dll", "GetLastError", 0, NULL, 0.0) == 1234);
    uint64_t slot = call_stub("kernel32.dll", "TlsAlloc", 0, NULL, 0.0);
    CHECK(slot < 64);
    a1[0] = slot; a1[1] = 0xCAFEBABE12345678ULL;
    CHECK(call_stub("kernel32.dll", "TlsSetValue", 2, a1, 0.0) == 1);
    CHECK(call_stub("kernel32.dll", "TlsGetValue", 1, a1, 0.0) == 0xCAFEBABE12345678ULL);
    CHECK(chimera_rt_load(&g_vm, teb + 0x1480 + slot * 8, 8, 0) == 0xCAFEBABE12345678ULL);
    CHECK(call_stub("kernel32.dll", "TlsFree", 1, a1, 0.0) == 1);

    /* 3. Heap & VirtualAlloc */
    uint64_t heap = call_stub("kernel32.dll", "GetProcessHeap", 0, NULL, 0.0);
    a1[0] = heap; a1[1] = 8; a1[2] = 64;
    uint64_t p = call_stub("kernel32.dll", "HeapAlloc", 3, a1, 0.0);
    CHECK(p != 0);
    a1[0] = heap; a1[1] = 0; a1[2] = p; a1[3] = 256;
    uint64_t p2 = call_stub("kernel32.dll", "HeapReAlloc", 4, a1, 0.0);
    CHECK(p2 != 0);
    a1[0] = heap; a1[1] = 0; a1[2] = p2;
    CHECK(call_stub("kernel32.dll", "HeapFree", 3, a1, 0.0) == 1);
    a1[0] = 0; a1[1] = 8192; a1[2] = 0x3000; a1[3] = 0x04;
    uint64_t vp = call_stub("kernel32.dll", "VirtualAlloc", 4, a1, 0.0);
    CHECK(vp != 0 && (vp % 4096) == 0);
    a1[0] = vp; a1[1] = 0; a1[2] = 0x8000;
    CHECK(call_stub("kernel32.dll", "VirtualFree", 3, a1, 0.0) == 1);

    /* 4. Sandboxed C:\ filesystem (valid write/read + OPEN_EXISTING miss + .. / D: / UNC blocks) */
    const char *root = getenv("CHIMERA_WIN32_ROOT");
    CHECK(root != NULL);
    a1[0] = 1024;
    uint64_t sbuf = call_stub("msvcrt.dll", "malloc", 1, a1, 0.0);
    CHECK(sbuf != 0);
    const char *bad_paths[] = { "C:\\..\\escape.txt", "D:\\secret.txt", "\\\\.\\PhysicalDrive0" };
    for (int i = 0; i < 3; i++) {
        strcpy((char *)(uintptr_t)sbuf, bad_paths[i]);
        a1[0] = sbuf; a1[1] = 0x80000000U; a1[2] = 0; a1[3] = 0; a1[4] = 3;
        uint64_t h = call_stub("kernel32.dll", "CreateFileA", 5, a1, 0.0);
        CHECK(h == 0xFFFFFFFFFFFFFFFFULL);
    }
    strcpy((char *)(uintptr_t)sbuf, "C:\\missing.txt");
    a1[0] = sbuf; a1[1] = 0x40000000U; a1[2] = 0; a1[3] = 0; a1[4] = 3; /* OPEN_EXISTING */
    CHECK(call_stub("kernel32.dll", "CreateFileA", 5, a1, 0.0) == 0xFFFFFFFFFFFFFFFFULL);

    strcpy((char *)(uintptr_t)sbuf, "C:\\hello.txt");
    a1[0] = sbuf; a1[1] = 0x40000000U; a1[2] = 0; a1[3] = 0; a1[4] = 2; /* CREATE_ALWAYS */
    uint64_t fh = call_stub("kernel32.dll", "CreateFileA", 5, a1, 0.0);
    CHECK(fh != 0xFFFFFFFFFFFFFFFFULL);
    const char *msg = "win32-ok";
    uint64_t data_va = sbuf + 256;
    uint64_t wr_va = sbuf + 512;
    strcpy((char *)(uintptr_t)data_va, msg);
    a1[0] = fh; a1[1] = data_va; a1[2] = (uint64_t)strlen(msg); a1[3] = wr_va; a1[4] = 0;
    CHECK(call_stub("kernel32.dll", "WriteFile", 5, a1, 0.0) == 1);
    CHECK(*(uint32_t *)(uintptr_t)wr_va == strlen(msg));
    a1[0] = fh; CHECK(call_stub("kernel32.dll", "CloseHandle", 1, a1, 0.0) == 1);

    /* 5. CRT api-ms-win-crt-* forwarder + math + stdio + printf */
    a1[0] = 0; double sr = 0.0;
    call_stub("api-ms-win-crt-math-l1-1-0.dll", "sqrt", 1, a1, 9.0);
    memcpy(&sr, g_vm.vregs[0], 8);
    CHECK(fabs(sr - 3.0) < 1e-9);
    strcpy((char *)(uintptr_t)sbuf, "3.25");
    a1[0] = sbuf; a1[1] = 0;
    call_stub("ucrtbase.dll", "strtod", 2, a1, 0.0);
    memcpy(&sr, g_vm.vregs[0], 8);
    CHECK(fabs(sr - 3.25) < 1e-9);

    /* 6. MultiByteToWideChar / WideCharToMultiByte */
    strcpy((char *)(uintptr_t)sbuf, "abc");
    uint64_t wbuf = sbuf + 128;
    uint64_t rbuf = sbuf + 256;
    uint64_t mb_args[6] = { 65001, 0, sbuf, 4, wbuf, 8 };
    CHECK(call_stub("kernel32.dll", "MultiByteToWideChar", 6, mb_args, 0.0) == 4);
    uint64_t wc_args[6] = { 65001, 0, wbuf, 4, rbuf, 8 };
    CHECK(call_stub("kernel32.dll", "WideCharToMultiByte", 6, wc_args, 0.0) == 4);
    CHECK(strcmp((const char *)(uintptr_t)rbuf, "abc") == 0);

    /* 7. qsort via re-entrant chimera_guest_call_win64 */
    int32_t *arr = (int32_t *)(uintptr_t)(sbuf + 512);
    arr[0] = 9; arr[1] = 2; arr[2] = 7; arr[3] = 1; arr[4] = 5;
    uint64_t qs[4] = { (uint64_t)(uintptr_t)arr, 5, 4, g_fake_cmp_pc };
    call_stub("msvcrt.dll", "qsort", 4, qs, 0.0);
    CHECK(arr[0] == 1 && arr[1] == 2 && arr[2] == 5 && arr[3] == 7 && arr[4] == 9);

    /* 8. _initterm via re-entrant chimera_guest_call_win64 */
    uint64_t *fns = (uint64_t *)(uintptr_t)(sbuf + 640);
    fns[0] = g_fake_init_pc; fns[1] = 0; fns[2] = g_fake_init_pc;
    uint64_t it[2] = { (uint64_t)(uintptr_t)fns, (uint64_t)(uintptr_t)(fns + 3) };
    call_stub("api-ms-win-crt-runtime-l1-1-0.dll", "_initterm", 2, it, 0.0);
    CHECK(g_init_calls == 2);

    /* 9. _iob_func / __acrt_iob_func / printf / ExitProcess */
    uint64_t iob0 = call_stub("msvcrt.dll", "__iob_func", 0, NULL, 0.0);
    uint64_t one = 1;
    CHECK(call_stub("ucrtbase.dll", "__acrt_iob_func", 1, &one, 0.0) == iob0 + 48);
    strcpy((char *)(uintptr_t)sbuf, "fmt=%s:%d:%llx\n");
    strcpy((char *)(uintptr_t)(sbuf + 64), "ok");
    uint64_t pf[4] = { sbuf, sbuf + 64, 7, 0x123456789ULL };
    call_stub("msvcrt.dll", "printf", 4, pf, 0.0);

    a1[0] = sbuf; call_stub("msvcrt.dll", "free", 1, a1, 0.0);
    a1[0] = 42; call_stub("kernel32.dll", "ExitProcess", 1, a1, 0.0);
    CHECK(g_vm.exit_requested == 1 && g_vm.exit_code == 42);
    printf("WIN32_RT_HARNESS_PASS\n");
    return 0;
}
"""

COMBO_EXE_C = r"""
#include <stdint.h>
typedef void *HANDLE;
typedef uint32_t DWORD;
typedef int BOOL;

__declspec(dllimport) uint32_t chimera_mix32(uint32_t x);
__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle);
__declspec(dllimport) BOOL __stdcall ReadFile(HANDLE h, void *buf, DWORD len, DWORD *read, void *ov);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE h, const void *buf, DWORD len, DWORD *written, void *ov);
__declspec(dllimport) void __stdcall ExitProcess(uint32_t code);

static char hex_digit(uint32_t v) {
    return (char)(v < 10 ? ('0' + v) : ('a' + (v - 10)));
}

void start(void) {
    HANDLE hin = GetStdHandle((DWORD)-10);
    HANDLE hout = GetStdHandle((DWORD)-11);
    uint8_t buf[64];
    DWORD got = 0;
    ReadFile(hin, buf, sizeof(buf), &got, 0);
    uint32_t seed = 0x12345678u ^ got;
    for (DWORD i = 0; i < got; ++i) seed = seed * 131u + buf[i];
    uint32_t mixed = chimera_mix32(seed);
    char out[32];
    uint32_t p = 0;
    const char *hdr = "mix=";
    for (int i = 0; hdr[i]; ++i) out[p++] = hdr[i];
    for (int i = 0; i < 8; ++i) out[p++] = hex_digit((mixed >> (28 - i * 4)) & 0xFu);
    out[p++] = '\n';
    DWORD wr = 0;
    WriteFile(hout, out, p, &wr, 0);
    ExitProcess(0);
}
"""


def find_zig() -> str:
    zig = shutil.which("zig")
    if zig:
        return zig
    home_zig = Path.home() / ".local" / "bin" / "zig"
    if home_zig.exists():
        return str(home_zig)
    raise RuntimeError("zig not found in PATH or ~/.local/bin/zig")


def find_win_inc(zig: str) -> Path:
    zig_bin = Path(zig).resolve()
    for parent in zig_bin.parents:
        cand = parent / "lib" / "libc" / "include" / "any-windows-any"
        if (cand / "windows.h").exists():
            return cand
    raise RuntimeError(f"could not locate Zig any-windows-any/windows.h relative to {zig_bin}")


def run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=True)


def parse_pe_summary(path: Path) -> dict:
    data = path.read_bytes()
    if data[:2] != b"MZ":
        return {"error": "not MZ"}
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off : pe_off + 4] != b"PE\0\0":
        return {"error": "not PE"}
    machine, num_sec = struct.unpack_from("<HH", data, pe_off + 4)
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    is_pe32_plus = magic == 0x20B and machine == 0x8664
    dd_off = opt_off + 112

    def dd(idx: int) -> tuple[int, int]:
        return struct.unpack_from("<II", data, dd_off + idx * 8)

    secs = []
    sec_off = opt_off + opt_sz
    for i in range(num_sec):
        s = sec_off + i * 40
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", data, s + 8)
        secs.append((va, max(vsz, rsz), rptr, rsz))

    def rva2off(rva: int) -> int | None:
        for va, sz, rptr, rsz in secs:
            if va <= rva < va + sz and (rva - va) < rsz:
                return rptr + (rva - va)
        return None

    def cstr(off: int) -> str:
        end = data.index(b"\0", off)
        return data[off:end].decode("ascii", "replace")

    imports: dict[str, list[str]] = {}
    imp_rva, _ = dd(1)
    if imp_rva:
        d = rva2off(imp_rva)
        while d is not None:
            oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", data, d)
            if name_rva == 0 and ft == 0:
                break
            dll = cstr(rva2off(name_rva)).lower()
            syms = []
            t = rva2off(oft if oft else ft)
            while t is not None:
                val = struct.unpack_from("<Q", data, t)[0]
                if val == 0:
                    break
                if val & (1 << 63):
                    syms.append(f"ORD:{val & 0xFFFF}")
                else:
                    hn = rva2off(val & 0x7FFFFFFF)
                    syms.append(cstr(hn + 2))
                t += 8
            imports[dll] = syms
            d += 20

    exports: list[str] = []
    exp_rva, _ = dd(0)
    if exp_rva:
        eoff = rva2off(exp_rva)
        if eoff is not None:
            nnames = struct.unpack_from("<I", data, eoff + 24)[0]
            npt_rva = struct.unpack_from("<I", data, eoff + 32)[0]
            npt_off = rva2off(npt_rva)
            if npt_off is not None:
                for i in range(nnames):
                    nrva = struct.unpack_from("<I", data, npt_off + i * 4)[0]
                    noff = rva2off(nrva)
                    if noff is not None:
                        exports.append(cstr(noff))

    _, exc_sz = dd(3)
    _, reloc_sz = dd(5)
    _, tls_sz = dd(9)
    return {
        "file": path.name,
        "bytes": len(data),
        "pe32_plus_x86_64": is_pe32_plus,
        "sections": num_sec,
        "has_pdata": exc_sz > 0,
        "pdata_entries": exc_sz // 12,
        "has_reloc": reloc_sz > 0,
        "has_tls": tls_sz > 0,
        "exports": exports,
        "imports": imports,
        "import_count": sum(len(v) for v in imports.values()),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work-dir", type=Path, default=Path("/tmp/canopus-win32-verify"))
    ap.add_argument("--report", type=Path, default=None)
    ap.add_argument("--skip-cargo", action="store_true")
    ap.add_argument("--lua-tar", type=Path, default=DEFAULT_LUA_TAR)
    args = ap.parse_args()

    work = args.work_dir
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)

    zig = find_zig()
    win_inc = find_win_inc(zig)
    report: dict = {"zig": zig, "fixtures": {}, "runtime_compile": {}, "qemu_harness": {}, "cargo_test": {}}
    failed = False

    # 1. Build PE32+ fixtures + helper DLL + combo EXE
    dll_path = work / "win_helper_dll.dll"
    lib_path = work / "win_helper_dll.lib"
    r = run([
        zig, "cc", "-target", "x86_64-windows-gnu", "-O2", "-shared",
        "-ffreestanding", "-fno-stack-protector", "-nostdlib",
        "-Wl,-e,DllMain", str(FIXTURES_DIR / "win_helper_dll.c"), "-o", str(dll_path),
    ])
    if r.returncode != 0:
        print(f"FAIL win_helper_dll.dll:\n{r.stderr}", file=sys.stderr)
        return 1
    report["fixtures"]["win_helper_dll.dll"] = parse_pe_summary(dll_path)

    for name, extra in [
        ("win_fnv1a", ["-isystem", str(win_inc)]),
        ("win_crc32_rle", []),
        ("win_adler32_xtea", []),
    ]:
        out = work / f"{name}.exe"
        r = run([
            zig, "cc", "-target", "x86_64-windows-gnu", "-O2",
            "-ffreestanding", "-fno-stack-protector", "-nostdlib",
            *extra,
            "-Wl,-e,start", "-Wl,--subsystem,console",
            str(FIXTURES_DIR / f"{name}.c"), "-lkernel32", "-o", str(out),
        ])
        if r.returncode != 0:
            print(f"FAIL {name}.exe:\n{r.stderr}", file=sys.stderr)
            failed = True
            report["fixtures"][f"{name}.exe"] = {"error": r.stderr}
        else:
            report["fixtures"][f"{name}.exe"] = parse_pe_summary(out)

    combo_c = work / "win_combo_test.c"
    combo_c.write_text(COMBO_EXE_C)
    combo_exe = work / "win_combo_test.exe"
    r = run([
        zig, "cc", "-target", "x86_64-windows-gnu", "-O2",
        "-ffreestanding", "-fno-stack-protector", "-nostdlib",
        "-Wl,-e,start", "-Wl,--subsystem,console", "-Wl,--dynamicbase",
        str(combo_c), str(lib_path), "-lkernel32", "-o", str(combo_exe),
    ])
    if r.returncode != 0:
        print(f"FAIL win_combo_test.exe:\n{r.stderr}", file=sys.stderr)
        failed = True
        report["fixtures"]["win_combo_test.exe"] = {"error": r.stderr}
    else:
        report["fixtures"]["win_combo_test.exe"] = parse_pe_summary(combo_exe)

    # 2. Try building Lua 5.4.7 PE32+
    if args.lua_tar.exists():
        lua_extract = work / "lua-src"
        lua_extract.mkdir()
        with tarfile.open(args.lua_tar, "r:gz") as tf:
            tf.extractall(lua_extract)
        lua_src_dir = lua_extract / "lua-5.4.7" / "src"
        cfiles = sorted(str(p) for p in lua_src_dir.glob("*.c") if p.name != "luac.c")
        lua_exe = work / "lua-x86.exe"
        r = run([
            zig, "cc", "-target", "x86_64-windows-gnu", "-O2", "-fno-stack-protector",
            *cfiles, "-lm", "-o", str(lua_exe),
        ])
        if r.returncode == 0:
            report["fixtures"]["lua-x86.exe"] = parse_pe_summary(lua_exe)
        else:
            report["fixtures"]["lua-x86.exe"] = {"error": r.stderr[:2000]}
    else:
        report["fixtures"]["lua-x86.exe"] = {"skipped": f"missing {args.lua_tar}"}

    # 3. Compile chimera_win32_rt.c for musl & Android NDK r30
    musl_obj = work / "chimera_win32_rt_musl.o"
    r = run([
        zig, "cc", "-target", "aarch64-linux-musl", "-c",
        "-I", str(INCLUDE_DIR), "-O2", "-Wall", "-Wextra", "-Werror",
        str(WIN32_RT_C), "-o", str(musl_obj),
    ])
    report["runtime_compile"]["musl"] = {"ok": r.returncode == 0, "stderr": r.stderr}
    if r.returncode != 0:
        failed = True

    if DEFAULT_NDK_CLANG.exists():
        ndk_obj = work / "chimera_win32_rt_android.o"
        r = run([
            str(DEFAULT_NDK_CLANG), "-c",
            "-I", str(INCLUDE_DIR), "-O2", "-Wall", "-Wextra", "-Werror",
            str(WIN32_RT_C), "-o", str(ndk_obj),
        ])
        report["runtime_compile"]["ndk_r30"] = {"ok": r.returncode == 0, "stderr": r.stderr}
        if r.returncode != 0:
            failed = True
    else:
        report["runtime_compile"]["ndk_r30"] = {"skipped": str(DEFAULT_NDK_CLANG)}

    # 4. Run AArch64 QEMU runtime harness
    qemu = shutil.which("qemu-aarch64")
    if qemu and report["runtime_compile"]["musl"]["ok"]:
        harness_c = work / "win32_rt_harness.c"
        harness_bin = work / "win32_rt_harness.elf"
        harness_c.write_text(HARNESS_C)
        r = run([
            zig, "cc", "-target", "aarch64-linux-musl", "-O2", "-Wall", "-Wextra",
            "-I", str(INCLUDE_DIR),
            str(harness_c), str(musl_obj), "-lm", "-o", str(harness_bin),
        ])
        if r.returncode != 0:
            failed = True
            report["qemu_harness"] = {"ok": False, "stage": "link", "stderr": r.stderr}
        else:
            c_root = work / "sandbox-c"
            c_root.mkdir()
            env = os.environ.copy()
            env["CHIMERA_WIN32_ROOT"] = str(c_root)
            rq = run([qemu, str(harness_bin)], env=env)
            hello = c_root / "hello.txt"
            escaped = work / "escape.txt"
            hello_content = hello.read_text(errors="replace") if hello.exists() else ""
            ok = (
                rq.returncode == 0
                and "WIN32_RT_HARNESS_PASS" in rq.stdout
                and hello.exists()
                and hello_content == "win32-ok"
                and not escaped.exists()
            )
            report["qemu_harness"] = {
                "ok": ok,
                "returncode": rq.returncode,
                "stdout": rq.stdout,
                "stderr": rq.stderr,
                "hello_exists": hello.exists(),
                "hello_content": hello_content,
                "escape_blocked": not escaped.exists(),
            }
            if not ok:
                failed = True
    else:
        report["qemu_harness"] = {"skipped": "qemu-aarch64 or musl object unavailable"}

    # 5. Cargo tests
    if not args.skip_cargo:
        env = os.environ.copy()
        env["CARGO_BUILD_JOBS"] = "2"
        env["CARGO_TARGET_DIR"] = str(Path.home() / "canopus-wt-win32" / "rust" / "target-win32")
        env["PATH"] = f"{Path.home() / '.cargo' / 'bin'}:{Path.home() / '.local' / 'bin'}:{env.get('PATH', '')}"
        lua_exe = work / "lua-x86.exe"
        if lua_exe.exists():
            env["CANOPUS_LUA_PE_PATH"] = str(lua_exe)
        rc = run(["cargo", "test", "-p", "chimera-abi", "-p", "chimera-lift"], cwd=REPO_ROOT / "rust", env=env)
        report["cargo_test"] = {
            "ok": rc.returncode == 0,
            "returncode": rc.returncode,
            "tail": (rc.stdout + "\n" + rc.stderr)[-2000:],
        }
        if rc.returncode != 0:
            failed = True

    report_path = args.report or (work / "report.json")
    report_path.write_text(json.dumps(report, indent=2))
    print(f"Report written to {report_path}")
    for fname, info in report["fixtures"].items():
        if "error" in info:
            print(f"  FIXTURE {fname}: ERROR")
        elif "skipped" in info:
            print(f"  FIXTURE {fname}: SKIPPED")
        else:
            print(
                f"  FIXTURE {fname}: OK ({info['bytes']}B, imports={info['import_count']}, "
                f"exports={len(info['exports'])}, pdata={info['pdata_entries']}, "
                f"reloc={info['has_reloc']}, tls={info['has_tls']})"
            )
    print(f"  RUNTIME musl: {report['runtime_compile']['musl']['ok']}")
    print(f"  RUNTIME ndk_r30: {report['runtime_compile']['ndk_r30'].get('ok', 'skipped')}")
    print(f"  QEMU harness: {report['qemu_harness'].get('ok', 'skipped')}")
    if not args.skip_cargo:
        print(f"  CARGO test: {report['cargo_test']['ok']}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
