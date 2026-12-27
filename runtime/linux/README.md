# Canopus Linux Dynamic ELF Bridge (`runtime/linux`)

Implements the SysV AMD64 native bridge declared in
[`rust/crates/chimera-codegen/include/chimera_vm.h`](../../rust/crates/chimera-codegen/include/chimera_vm.h)
and [`docs/v2/V25-SHARED-ABI.md`](../../docs/v2/V25-SHARED-ABI.md).

## Components

- `chimera_linux_dyn.c`:
  - `chimera_host_init_globals(ChimeraVm *vm)`: registers bounded host-backed slots for
    `stdin`/`stdout`/`stderr` handles, `errno`, `struct tm` (x86-64 56-byte layout),
    `asctime` output buffer, and `"UTC"` timezone string.
  - `chimera_linux_populate_import(vm, guest_va, symbol, pc)`: helper for populating
    `R_X86_64_COPY` global slots (`stdin`, `stdout`, `stderr`) after guest segments are loaded.
  - `chimera_host_thunk(vm, stub, pc, next_pc_out)`:
    - Delegates `libSDL2*` stubs to weak `chimera_sdl2_thunk`.
    - Delegates `libvulkan*` stubs to weak `chimera_vulkan_thunk`.
    - Bridges `libc`, `libm`, and cooperative single-threaded `pthread_mutex_*` /
      `__errno_location` stubs using guest-checked pointers and a 64 MiB arena-backed
      free-list heap (`malloc`/`calloc`/`realloc`/`free`).
    - Executes guest callbacks (`__libc_start_main` -> `main`, `qsort` comparator) via
      `chimera_guest_call_sysv`.

## Build Checks

```bash
# musl AArch64
zig cc -target aarch64-linux-musl -I rust/crates/chimera-codegen/include \
  -O2 -Wall -Wextra -c runtime/linux/chimera_linux_dyn.c -o /tmp/chimera_linux_dyn_musl.o

# Android NDK r30 AArch64 (API 28)
$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang \
  -I rust/crates/chimera-codegen/include -O2 -Wall -Wextra \
  -c runtime/linux/chimera_linux_dyn.c -o /tmp/chimera_linux_dyn_android.o
```

Link with `-lm` when producing a final executable or `libcanopus_guest.so`.
