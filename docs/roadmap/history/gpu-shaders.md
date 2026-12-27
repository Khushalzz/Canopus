> Historical engineering proposal. Branch names, version labels and status claims below describe the original planning checkpoint, not current releases. See the [unified roadmap](../README.md).

# Branch 5: `v3.5/gpu-shaders` (3D Graphics & Shader Compiler on Adreno 619)

**Forks from:** `v3.0/android-surface-audio`  
**Goal:** Build Chimera's native Rust 3D graphics translation stack for Android (Moto G51 / Qualcomm Adreno 619): fast OpenGL ES 3.2 bring-up for D3D9 first, followed by a pure-Rust DXBC/DXIL -> SPIR-V shader compiler and Vulkan 1.1 backend for D3D11.

## Architecture & Crates

### 1. New Crate: `rust/crates/chimera-gpu`
Defines a clean, backend-agnostic internal GPU command-buffer IR (`GpuCommand`: buffer upload, texture upload, render pass, pipeline bind, draw indexed, present) so Direct3D frontends are decoupled from Android GPU drivers.

### 2. Phase 5A: `d3d9.dll` -> OpenGL ES 3.2 (Fast Bring-Up on Adreno 619)
- **Why GLES 3.2 first:** Lowest driver/validation surface on Moto G51 Adreno 619, fast iteration for verifying vertex buffers, textures, depth testing, and swapchains on `ANativeWindow` via EGL.
- **Scope:**
  - `Direct3DCreate9`, `IDirect3D9::CreateDevice`, `Clear`, `BeginScene`/`EndScene`, `Present`, `CreateVertexBuffer`, `CreateIndexBuffer`, `CreateTexture`, `SetTransform` (fixed-function emulation via minimal GLSL ES 3.00 uber-shader), `DrawPrimitive`, `DrawIndexedPrimitive`.
  - Basic D3D9 Shader Model 2.0/3.0 bytecode -> GLSL ES 3.00 translator.

### 3. Phase 5B: `chimera-shader` (DXBC / DXIL -> SPIR-V) + `d3d11.dll` -> Vulkan 1.1
- **New Crate: `rust/crates/chimera-shader` (`#![forbid(unsafe_code)]`):**
  - Parse Direct3D DXBC container chunks (`SHDR`/`SHEX`, `ISGN`, `OSGN`, `RDEF`) and DXIL bitcode.
  - Lower into typed shader SSA IR -> emit valid **SPIR-V 1.3** binary modules (validated on host via `spirv-val` in CI/tests).
  - Support vertex (`vs_4_0`/`vs_5_0`), pixel (`ps_4_0`/`ps_5_0`), and compute (`cs_5_0`) stages, constant buffers (`cbuffer`), sampled textures (`t#`/`s#`), and control flow.
- **Vulkan 1.1 Backend (`chimera-gpu::vulkan`):**
  - `VK_KHR_android_surface` swapchain bound to `ANativeWindow`.
  - Adreno 619-tuned memory allocator (device-local vs host-visible staging ring), descriptor pool cache, and persistent `VkPipelineCache` stored on disk to eliminate shader-compile stutter.
  - `dxgi.dll` + `d3d11.dll` COM vtable shims (`D3D11CreateDeviceAndSwapChain`, `ID3D11Device`, `ID3D11DeviceContext`, `IDXGISwapChain`).

## Milestones & Verification

1. **M5.1:** `chimera-gpu` command-buffer IR + host headless unit tests (resource lifecycle, state hashing).
2. **M5.2:** `d3d9.dll` -> EGL / OpenGL ES 3.2 spinning textured 3D cube running natively on Moto G51.
3. **M5.3:** `chimera-shader` DXBC -> SPIR-V translator passing `spirv-val` across 20+ real HLSL vertex/pixel/compute shader fixtures on host.
4. **M5.4:** `d3d11.dll` -> Vulkan 1.1 backend rendering textured 3D + post-process pixel shader benchmark on Moto G51 Adreno 619.

## Exit Gate

- Real x86-64 Windows D3D9 and D3D11 `.exe` 3D benchmarks (translated natively to ARM64 by Chimera, zero emulator wrapping) render cleanly on Moto G51 Adreno 619 with verified frame hashes and shader validation logs.
