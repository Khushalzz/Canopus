//! Sandboxed Win32 file handle table (`CreateFileA`, `ReadFile`, `WriteFile`, `SetFilePointerEx`, `CloseHandle`).

use chimera_abi::win_env::{VirtualDrive, WinEnvError};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use thiserror::Error;

/// Opaque Win32 `HANDLE` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileHandle(pub u64);

/// Win32 `CreateFileA` creation disposition subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenDisposition {
    CreateAlways,
    OpenExisting,
    OpenAlways,
}

#[derive(Debug, Error)]
pub enum FileError {
    #[error("virtual drive path error: {0}")]
    Path(#[from] WinEnvError),
    #[error("host I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid Win32 file handle 0x{0:x}")]
    InvalidHandle(u64),
}

/// Sandboxed Win32 file table mapped onto a host directory representing `C:\`.
pub struct WinFileTable {
    drive_c: VirtualDrive,
    next_handle: u64,
    files: BTreeMap<FileHandle, File>,
}

impl WinFileTable {
    pub fn new(host_c_root: impl Into<PathBuf>) -> Self {
        Self {
            drive_c: VirtualDrive::new('C', host_c_root),
            next_handle: 0x100,
            files: BTreeMap::new(),
        }
    }

    /// Resolve a Windows path under `C:\` and open/create the sandboxed host file.
    pub fn create_file(
        &mut self,
        win_path: &str,
        disposition: OpenDisposition,
        writable: bool,
    ) -> Result<FileHandle, FileError> {
        let host_path = self.drive_c.resolve(win_path)?;
        if writable {
            if let Some(parent) = host_path.parent() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(writable);
        match disposition {
            OpenDisposition::CreateAlways => {
                opts.create(true).truncate(true);
            }
            OpenDisposition::OpenExisting => {}
            OpenDisposition::OpenAlways => {
                opts.create(true);
            }
        }
        let file = opts.open(&host_path)?;
        let handle = FileHandle(self.next_handle);
        self.next_handle += 4;
        self.files.insert(handle, file);
        Ok(handle)
    }

    pub fn write_file(&mut self, handle: FileHandle, data: &[u8]) -> Result<usize, FileError> {
        let f = self
            .files
            .get_mut(&handle)
            .ok_or(FileError::InvalidHandle(handle.0))?;
        Ok(f.write(data)?)
    }

    pub fn read_file(&mut self, handle: FileHandle, buf: &mut [u8]) -> Result<usize, FileError> {
        let f = self
            .files
            .get_mut(&handle)
            .ok_or(FileError::InvalidHandle(handle.0))?;
        Ok(f.read(buf)?)
    }

    pub fn set_file_pointer(
        &mut self,
        handle: FileHandle,
        pos: SeekFrom,
    ) -> Result<u64, FileError> {
        let f = self
            .files
            .get_mut(&handle)
            .ok_or(FileError::InvalidHandle(handle.0))?;
        Ok(f.seek(pos)?)
    }

    pub fn close_handle(&mut self, handle: FileHandle) -> Result<(), FileError> {
        self.files
            .remove(&handle)
            .map(|_| ())
            .ok_or(FileError::InvalidHandle(handle.0))
    }
}
