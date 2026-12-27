//! Sandboxed Windows filesystem (`C:\`) path mapper and minimal in-memory Registry (v2.5).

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

/// Minimal in-memory Windows Registry stub (`HKLM` / `HKCU`) for v2.5 runtime queries.
#[derive(Debug, Default)]
pub struct VirtualRegistry {
    values: BTreeMap<(String, String), RegValue>,
}

impl VirtualRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, key: &str, name: &str, value: RegValue) {
        self.values.insert(
            (key.to_ascii_uppercase(), name.to_ascii_uppercase()),
            value,
        );
    }

    pub fn get(&self, key: &str, name: &str) -> Option<&RegValue> {
        self.values
            .get(&(key.to_ascii_uppercase(), name.to_ascii_uppercase()))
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
}
