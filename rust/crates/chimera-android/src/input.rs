//! Android touch/keyboard/gamepad -> Win32 `WM_*` messages and `XINPUT_STATE` bridge.

use crate::window::{
    Win32Msg, WindowHandle, WindowManager, WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN, WM_MOUSEMOVE,
};
use chimera_abi::media::InputEvent;

/// Win32 `XINPUT_STATE` snapshot for `XInputGetState`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XInputState {
    pub packet_number: u32,
    pub buttons: u16,
    pub left_trigger: u8,
    pub right_trigger: u8,
    pub thumb_lx: i16,
    pub thumb_ly: i16,
}

/// Bridges Android `InputEvent`s into Win32 window messages and XInput pad states.
#[derive(Default)]
pub struct InputBridge {
    pads: [XInputState; 4],
}

impl InputBridge {
    pub fn dispatch(&mut self, event: InputEvent, hwnd: WindowHandle, wm: &mut WindowManager) {
        match event {
            InputEvent::Key { vk_code, pressed } => {
                wm.post_message(Win32Msg {
                    hwnd,
                    message: if pressed { WM_KEYDOWN } else { WM_KEYUP },
                    wparam: vk_code as u64,
                    lparam: 0,
                });
            }
            InputEvent::Pointer { x, y, button_mask } => {
                let lparam = ((y as u32 as u64) << 16 | (x as u32 as u64 & 0xFFFF)) as i64;
                let msg = if (button_mask & 1) != 0 {
                    WM_LBUTTONDOWN
                } else {
                    WM_MOUSEMOVE
                };
                wm.post_message(Win32Msg {
                    hwnd,
                    message: msg,
                    wparam: button_mask as u64,
                    lparam,
                });
            }
            InputEvent::GamepadButton { index, mask } => {
                if let Some(pad) = self.pads.get_mut(index as usize) {
                    pad.buttons = mask;
                    pad.packet_number = pad.packet_number.wrapping_add(1);
                }
            }
        }
    }

    pub fn xinput_get_state(&self, user_index: u8) -> Option<XInputState> {
        self.pads.get(user_index as usize).copied()
    }
}
