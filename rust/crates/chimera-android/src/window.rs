//! Win32 `user32.dll` window manager and message pump (`CreateWindowExA`, `PeekMessageA`, `PostQuitMessage`).

use std::collections::{BTreeMap, VecDeque};

pub const WM_QUIT: u32 = 0x0012;
pub const WM_KEYDOWN: u32 = 0x0100;
pub const WM_KEYUP: u32 = 0x0101;
pub const WM_MOUSEMOVE: u32 = 0x0200;
pub const WM_LBUTTONDOWN: u32 = 0x0201;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowHandle(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Win32Msg {
    pub hwnd: WindowHandle,
    pub message: u32,
    pub wparam: u64,
    pub lparam: i64,
}

#[derive(Debug, Clone)]
pub struct WindowInfo {
    pub title: String,
    pub width: u32,
    pub height: u32,
    pub surface_id: u64,
}

/// Manages Win32 top-level windows and their FIFO message queue.
#[derive(Default)]
pub struct WindowManager {
    next_hwnd: u64,
    windows: BTreeMap<WindowHandle, WindowInfo>,
    queue: VecDeque<Win32Msg>,
}

impl WindowManager {
    pub fn create_window(
        &mut self,
        title: impl Into<String>,
        width: u32,
        height: u32,
        surface_id: u64,
    ) -> WindowHandle {
        self.next_hwnd += 1;
        let hwnd = WindowHandle(0x0001_0000 + self.next_hwnd);
        self.windows.insert(
            hwnd,
            WindowInfo {
                title: title.into(),
                width,
                height,
                surface_id,
            },
        );
        hwnd
    }

    pub fn post_message(&mut self, msg: Win32Msg) {
        self.queue.push_back(msg);
    }

    pub fn post_quit(&mut self, hwnd: WindowHandle, exit_code: i32) {
        self.queue.push_back(Win32Msg {
            hwnd,
            message: WM_QUIT,
            wparam: exit_code as u64,
            lparam: 0,
        });
    }

    /// `PeekMessageA` with `PM_REMOVE`.
    pub fn peek_message(&mut self) -> Option<Win32Msg> {
        self.queue.pop_front()
    }

    pub fn get_window(&self, hwnd: WindowHandle) -> Option<&WindowInfo> {
        self.windows.get(&hwnd)
    }
}
