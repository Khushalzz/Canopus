> Historical engineering proposal. Branch names, version labels and status claims below describe the original planning checkpoint, not current releases. See the [unified roadmap](../README.md).

# Branch 3: `v2.5/win32-runtime` (Real Windows CLI, DLLs & Multi-Threading)

**Forks from:** `v2/sprint4-clean` (can run in parallel with Branch 2, merges after M2.1)  
**Goal:** Turn `chimera-abi` trait definitions into a live AArch64-linked Win32 runtime (`chimera-rt`) capable of running real multi-file, multi-threaded Windows console applications with companion DLLs natively on Android.

## Architecture & Crates

### 1. New Crate: `rust/crates/chimera-rt`
Links into translated Android/Linux AArch64 binaries (or as a shared `libchimera_rt.so`) and implements the `chimera-abi` thunk dispatch table.

### 2. Core Win32 Subsystems

| Subsystem | Target DLLs & APIs | Android / POSIX Backing |
| :--- | :--- | :--- |
| **Memory & Heap** | `VirtualAlloc`, `VirtualFree`, `VirtualProtect`, `GetProcessHeap`, `HeapAlloc`, `HeapReAlloc`, `HeapFree`, `HeapSize` | `mmap` / `munmap` / `mprotect` (page-aligned 16KB safe) + arena/bump/dlmalloc heap table |
| **CRT & Process** | `GetCommandLineA/W`, `GetEnvironmentVariableA/W`, `GetModuleHandleA/W`, `GetProcAddress`, `GetLastError`/`SetLastError`, `GetSystemTimeAsFileTime`, `QueryPerformanceCounter`, `ucrtbase`/`msvcrt` core math/string/stdio shims | Per-thread TEB/TLS slot for `LastError`, `clock_gettime(CLOCK_MONOTONIC)`, argv/env bridge |
| **Virtual `C:\` & Filesystem** | `CreateFileA/W`, `ReadFile`, `WriteFile`, `CloseHandle`, `SetFilePointerEx`, `GetFileSizeEx`, `GetFileAttributesA/W`, `CreateDirectoryA/W`, `DeleteFileA/W`, `FindFirstFileA`/`FindNextFileA` | Backed by `chimera_abi::win_env::VirtualFs` sandboxed to Android app data dir (`/data/local/tmp/chimera-prefix/drive_c` or app files dir) with strict path-traversal rejection |
| **Registry** | `RegOpenKeyExA/W`, `RegQueryValueExA/W`, `RegSetValueExA/W`, `RegCloseKey` | Backed by `chimera_abi::win_env::RegistryStore` (in-memory + optional JSON persistence) |
| **Dynamic PE DLL Loader** | `LoadLibraryA/W`, `FreeLibrary`, `GetProcAddress` | Maps companion `.dll` PE32+ sections, applies base relocations, binds IAT recursively (chimera-rt thunks first, then guest `.dll` exports), runs `DllMain(DLL_PROCESS_ATTACH)` |
| **Concurrency, TSO & SEH** | `CreateThread`, `WaitForSingleObject`, `WaitForMultipleObjects`, `InitializeCriticalSection`/`Enter`/`Leave`, `AcquireSRWLockExclusive`, `CreateEventA`, `Sleep`, `Interlocked*` | `pthread_create` + guest stack/TEB init, Linux `futex`, ARM64 `ldar`/`stlr`/`dmb ish` TSO lowering per `chimera_abi::concurrency::MemoryOrderPolicy`, and Win64 `.pdata` SEH unwind handler |

### 3. x86-64 TSO -> ARM64 Memory Model Lowering
- Emit `ldar` / `stlr` for atomic / `LOCK`-prefixed instructions (`LOCK CMPXCHG`, `LOCK XADD`, `XCHG`).
- Support configurable `TsoPolicy`:
  - `Strict` (default for multi-threaded apps): `dmb ishld` / `dmb ishst` fences on cross-thread shared loads/stores.
  - `RelaxedSingleThread`: zero barrier overhead when `CreateThread` has never been invoked.

## Milestones & Verification

1. **M3.1:** `chimera-rt` memory (`VirtualAlloc`/`HeapAlloc`) + file I/O (`CreateFileA`/`ReadFile`/`WriteFile` on sandboxed virtual `C:\`) verified via `qemu-aarch64`.
2. **M3.2:** Dynamic PE `.dll` loader test: host `.exe` calls `LoadLibraryA("helper.dll")` + `GetProcAddress` + invokes exported function.
3. **M3.3:** Multi-threaded stress test: 4 Windows `CreateThread` workers hammering a `CRITICAL_SECTION` + `InterlockedIncrement` counter with zero race errors under AArch64 weak ordering.
4. **M3.4:** Win64 `.pdata` SEH test: guest triggers structured exception / stack unwind and recovers cleanly.

## Exit Gate

- A real multi-threaded Windows CLI utility (e.g., `lz4.exe` or multi-threaded compressor/hasher reading and writing real files on virtual `C:\`) executes natively on Moto G51 with byte-for-byte parity against native Windows/Wine output.
