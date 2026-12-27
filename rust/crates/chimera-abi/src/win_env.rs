//! Sandboxed Windows filesystem (`C:\`) path mapper, minimal in-memory Registry,
//! Windows x86-64 TEB/PEB (`GS:`) segment materializer, and Linux x86-64 TLS (`FS:`) block.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WinEnvError {
    #[error("unsupported or unsafe Windows path: {0}")]
    UnsafePath(String),
    #[error("path escapes virtual drive root: {0}")]
    PathEscape(String),
}

/// Maps Windows drive paths (`C:\foo\bar`) strictly inside a sandboxed host/Android directory.
#[derive(Debug, Clone)]
pub struct VirtualDrive {
    drive_letter: char,
    host_root: PathBuf,
}

impl VirtualDrive {
    pub fn new(drive_letter: char, host_root: impl Into<PathBuf>) -> Self {
        Self {
            drive_letter: drive_letter.to_ascii_uppercase(),
            host_root: host_root.into(),
        }
    }

    pub fn resolve(&self, win_path: &str) -> Result<PathBuf, WinEnvError> {
        let trimmed = win_path.trim();
        if trimmed.is_empty() || trimmed.starts_with(r"\\") || trimmed.contains('\0') {
            return Err(WinEnvError::UnsafePath(win_path.to_string()));
        }
        let rest = if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
            let letter = trimmed.as_bytes()[0].to_ascii_uppercase() as char;
            if letter != self.drive_letter {
                return Err(WinEnvError::UnsafePath(win_path.to_string()));
            }
            &trimmed[2..]
        } else {
            trimmed
        };

        let normalized = rest.replace('\\', "/");
        let mut rel = PathBuf::new();
        for comp in Path::new(&normalized).components() {
            match comp {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(seg) => rel.push(seg),
                Component::ParentDir => {
                    if !rel.pop() {
                        return Err(WinEnvError::PathEscape(win_path.to_string()));
                    }
                }
                Component::Prefix(_) => return Err(WinEnvError::UnsafePath(win_path.to_string())),
            }
        }
        Ok(self.host_root.join(rel))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegValue {
    Dword(u32),
    Qword(u64),
    Sz(String),
    Binary(Vec<u8>),
}

/// Minimal in-memory Windows Registry stub (`HKLM` / `HKCU`) for runtime queries.
#[derive(Debug, Default)]
pub struct VirtualRegistry {
    values: BTreeMap<(String, String), RegValue>,
}

impl VirtualRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, key: &str, name: &str, value: RegValue) {
        self.values
            .insert((key.to_ascii_uppercase(), name.to_ascii_uppercase()), value);
    }

    pub fn get(&self, key: &str, name: &str) -> Option<&RegValue> {
        self.values
            .get(&(key.to_ascii_uppercase(), name.to_ascii_uppercase()))
    }
}

/// Windows x86-64 Thread Environment Block (TEB) + Process Environment Block (PEB)
/// layout helper for `GS:` segment addressing.
///
/// Key x86-64 Windows TEB offsets populated:
/// - `0x0008`: `StackBase` (high end of guest stack)
/// - `0x0010`: `StackLimit` (low end of guest stack)
/// - `0x0030`: `NtTib.Self` (linear address of the TEB itself, `gs_base`)
/// - `0x0040`: `ClientId.UniqueProcess` (`pid`)
/// - `0x0048`: `ClientId.UniqueThread` (`tid`)
/// - `0x0060`: `ProcessEnvironmentBlock` (`peb_base`)
/// - `0x0068`: `LastErrorValue` (`u32`)
/// - `0x1480`: `TlsSlots[64]` (`64 * 8` bytes)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsTebPeb {
    pub teb_base: u64,
    pub peb_base: u64,
    pub image_base: u64,
    pub stack_base: u64,
    pub stack_limit: u64,
    pub pid: u64,
    pub tid: u64,
    pub last_error: u32,
}

impl WindowsTebPeb {
    pub const TEB_SIZE: usize = 0x2000;
    pub const PEB_SIZE: usize = 0x1000;
    pub const OFF_STACK_BASE: usize = 0x0008;
    pub const OFF_STACK_LIMIT: usize = 0x0010;
    pub const OFF_TEB_SELF: usize = 0x0030;
    pub const OFF_CLIENT_PID: usize = 0x0040;
    pub const OFF_CLIENT_TID: usize = 0x0048;
    pub const OFF_PEB_PTR: usize = 0x0060;
    pub const OFF_LAST_ERROR: usize = 0x0068;
    pub const OFF_TLS_SLOTS: usize = 0x1480;
    pub const PEB_OFF_IMAGE_BASE: usize = 0x0010;
    pub const PEB_OFF_OS_MAJOR: usize = 0x0118;
    pub const PEB_OFF_OS_MINOR: usize = 0x011C;
    pub const PEB_OFF_OS_BUILD: usize = 0x0120;

    /// Build a zero-initialized TEB page image populated with standard x86-64 fields.
    pub fn build_teb_bytes(&self) -> Vec<u8> {
        let mut buf = vec![0u8; Self::TEB_SIZE];
        let write_u64 = |b: &mut [u8], off: usize, v: u64| {
            b[off..off + 8].copy_from_slice(&v.to_le_bytes());
        };
        let write_u32 = |b: &mut [u8], off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        write_u64(&mut buf, Self::OFF_STACK_BASE, self.stack_base);
        write_u64(&mut buf, Self::OFF_STACK_LIMIT, self.stack_limit);
        write_u64(&mut buf, Self::OFF_TEB_SELF, self.teb_base);
        write_u64(&mut buf, Self::OFF_CLIENT_PID, self.pid);
        write_u64(&mut buf, Self::OFF_CLIENT_TID, self.tid);
        write_u64(&mut buf, Self::OFF_PEB_PTR, self.peb_base);
        write_u32(&mut buf, Self::OFF_LAST_ERROR, self.last_error);
        buf
    }

    /// Build a zero-initialized PEB page image advertising Windows 10/11 (10.0.22631).
    pub fn build_peb_bytes(&self) -> Vec<u8> {
        let mut buf = vec![0u8; Self::PEB_SIZE];
        buf[Self::PEB_OFF_IMAGE_BASE..Self::PEB_OFF_IMAGE_BASE + 8]
            .copy_from_slice(&self.image_base.to_le_bytes());
        buf[Self::PEB_OFF_OS_MAJOR..Self::PEB_OFF_OS_MAJOR + 4]
            .copy_from_slice(&10u32.to_le_bytes());
        buf[Self::PEB_OFF_OS_MINOR..Self::PEB_OFF_OS_MINOR + 4]
            .copy_from_slice(&0u32.to_le_bytes());
        buf[Self::PEB_OFF_OS_BUILD..Self::PEB_OFF_OS_BUILD + 2]
            .copy_from_slice(&22631u16.to_le_bytes());
        buf
    }
}

/// Linux x86-64 Thread Control Block (`FS:` base) layout helper for musl/glibc TLS.
///
/// Key x86-64 Linux TCB offsets populated:
/// - `0x00`: `self` pointer (`fs_base`)
/// - `0x28`: `stack_guard` (stack protector canary read via `mov rax, fs:[0x28]`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxTlsBlock {
    pub fs_base: u64,
    pub stack_canary: u64,
}

impl LinuxTlsBlock {
    pub const TCB_SIZE: usize = 0x1000;
    pub const OFF_SELF: usize = 0x00;
    pub const OFF_STACK_CANARY: usize = 0x28;

    pub fn build_tcb_bytes(&self) -> Vec<u8> {
        let mut buf = vec![0u8; Self::TCB_SIZE];
        buf[Self::OFF_SELF..Self::OFF_SELF + 8].copy_from_slice(&self.fs_base.to_le_bytes());
        buf[Self::OFF_STACK_CANARY..Self::OFF_STACK_CANARY + 8]
            .copy_from_slice(&self.stack_canary.to_le_bytes());
        buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_c_drive_and_blocks_escapes() {
        let drive = VirtualDrive::new('C', "/data/local/tmp/chimera-c");
        assert_eq!(
            drive.resolve(r"C:\Users\app\config.ini").unwrap(),
            PathBuf::from("/data/local/tmp/chimera-c/Users/app/config.ini")
        );
        assert!(matches!(
            drive.resolve(r"C:\Users\..\..\etc\passwd"),
            Err(WinEnvError::PathEscape(_))
        ));
        assert!(matches!(
            drive.resolve(r"\\.\PhysicalDrive0"),
            Err(WinEnvError::UnsafePath(_))
        ));
        assert!(matches!(
            drive.resolve(r"D:\secret.txt"),
            Err(WinEnvError::UnsafePath(_))
        ));
    }

    #[test]
    fn registry_is_case_insensitive() {
        let mut reg = VirtualRegistry::new();
        reg.set(r"HKLM\Software\Chimera", "Version", RegValue::Dword(2));
        assert_eq!(
            reg.get(r"hklm\software\chimera", "version"),
            Some(&RegValue::Dword(2))
        );
    }

    #[test]
    fn windows_teb_peb_populates_standard_gs_offsets() {
        let layout = WindowsTebPeb {
            teb_base: 0x0000_7ff0_0001_0000,
            peb_base: 0x0000_7ff0_0002_0000,
            image_base: 0x0000_0001_4000_0000,
            stack_base: 0x0000_0000_0080_0000,
            stack_limit: 0x0000_0000_007f_0000,
            pid: 1040,
            tid: 1044,
            last_error: 0,
        };
        let teb = layout.build_teb_bytes();
        let peb = layout.build_peb_bytes();
        assert_eq!(
            u64::from_le_bytes(teb[0x30..0x38].try_into().unwrap()),
            layout.teb_base
        );
        assert_eq!(
            u64::from_le_bytes(teb[0x60..0x68].try_into().unwrap()),
            layout.peb_base
        );
        assert_eq!(
            u64::from_le_bytes(teb[0x40..0x48].try_into().unwrap()),
            1040
        );
        assert_eq!(
            u64::from_le_bytes(teb[0x48..0x50].try_into().unwrap()),
            1044
        );
        assert_eq!(
            u64::from_le_bytes(peb[0x10..0x18].try_into().unwrap()),
            layout.image_base
        );
        assert_eq!(
            u32::from_le_bytes(peb[0x118..0x11c].try_into().unwrap()),
            10
        );
    }

    #[test]
    fn linux_tls_block_populates_self_and_canary() {
        let tls = LinuxTlsBlock {
            fs_base: 0x0000_7000_0000_0000,
            stack_canary: 0xdead_beef_cafe_0000,
        };
        let tcb = tls.build_tcb_bytes();
        assert_eq!(
            u64::from_le_bytes(tcb[0x00..0x08].try_into().unwrap()),
            tls.fs_base
        );
        assert_eq!(
            u64::from_le_bytes(tcb[0x28..0x30].try_into().unwrap()),
            tls.stack_canary
        );
    }
}
