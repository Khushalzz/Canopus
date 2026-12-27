> Historical engineering proposal. Branch names, version labels and status claims below describe the original planning checkpoint, not current releases. See the [unified roadmap](../README.md).

# Branch 4: `v3.0/android-surface-audio` (2D GUI, Audio & Input on Android)

**Forks from:** `v2.5/win32-runtime`  
**Goal:** Bring up real windowed Win32 2D applications with live low-latency audio and touch/gamepad/keyboard input natively on Android (Moto G51), wiring the traits already defined in `chimera-abi::media`.

## Architecture & Crates

### 1. New Crate: `rust/crates/chimera-android`
Thin Android NDK JNI / `NativeActivity` host shell + safe Rust wrappers over:
- `ANativeWindow` & `AHardwareBuffer` (display presentation)
- `AAudio` (real-time PCM audio output)
- `AInputQueue` (touch, hardware keys, Bluetooth/USB gamepads)

### 2. Win32 GUI Bridge (`user32.dll` + `gdi32.dll`)
- **Window & Message Pump:** `RegisterClassExA/W`, `CreateWindowExA/W`, `ShowWindow`, `PeekMessageA/W`, `GetMessageA/W`, `TranslateMessage`, `DispatchMessageA/W`, `DefWindowProcA/W`, `PostQuitMessage`.
- **Software Framebuffer Presentation:**
  - `GetDC` / `ReleaseDC`, `CreateCompatibleDC`, `CreateDIBSection`, `BitBlt`, `StretchDIBits`, `InvalidateRect`.
  - Present guest RGBA/BGRA DIB buffers directly into `ANativeWindow_lock` / `ANativeWindow_unlockAndPost` (implementing `chimera_abi::media::SurfaceBridge`) with zero-copy `AHardwareBuffer` swap when formats match.

### 3. Audio Bridge (`winmm.dll` + `WASAPI`)
- Implement `chimera_abi::media::AudioSink` backed by an `AAudioStream` (`AAUDIO_PERFORMANCE_MODE_LOW_LATENCY`, 48 kHz stereo `f32`/`i16`).
- Lock-free SPSC ring buffer between guest audio thread and `AAudio` callback to eliminate underruns/glitches.
- Initial Win32 APIs: `waveOutOpen`, `waveOutPrepareHeader`, `waveOutWrite`, `waveOutClose` (plus `IAudioClient` / `IAudioRenderClient` stubs for WASAPI apps).

### 4. Input Bridge (`user32.dll` + `xinput1_4.dll`)
- Translate `chimera_abi::media::InputEvent` from Android `AInputEvent`:
  - Touch screen -> Win32 mouse (`WM_LBUTTONDOWN`, `WM_MOUSEMOVE`, `WM_LBUTTONUP`) + optional on-screen virtual overlay.
  - External / virtual keyboard -> `WM_KEYDOWN` / `WM_KEYUP` / `WM_CHAR` with Windows VK scan-code table.
  - Android `AMOTION_EVENT_AXIS_*` / `AKEYCODE_BUTTON_*` -> `XInputGetState` (`XINPUT_STATE` bitmask + thumbsticks/triggers).

## Milestones & Verification

1. **M4.1:** Host headless verification using `NullSurfaceBridge` + synthetic event queue: Win32 message loop + `StretchDIBits` writes deterministic RGBA frame hashes.
2. **M4.2:** Android `NativeActivity` APK shell (`chimera-android`) builds cleanly with NDK r30 and presents a live test pattern at 60 FPS on Moto G51.
3. **M4.3:** `AAudio` sine-wave + PCM ring-buffer verification on Moto G51 with < 40 ms measured latency.
4. **M4.4:** End-to-end Win32 2D framebuffer + `waveOut` audio demo compiled from x86-64 C -> `.exe` -> native ARM64 running inside the Android host shell.

## Exit Gate

- A real Win32 2D software-rendered interactive app/game with sound runs at **60 FPS** with working touch/gamepad input and glitch-free `AAudio` on Moto G51.
