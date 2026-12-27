#![forbid(unsafe_code)]
//! v3.0 Android display surface, Win32 `user32`/`gdi32` window pump, `AAudio` PCM ring buffer, and input bridge.

pub mod audio;
pub mod input;
pub mod surface;
pub mod window;

pub use audio::RingBufferAudioSink;
pub use input::{InputBridge, XInputState};
pub use surface::SoftwareSurfaceBridge;
pub use window::{
    Win32Msg, WindowHandle, WindowManager, WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN, WM_MOUSEMOVE,
    WM_QUIT,
};
