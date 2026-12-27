//! 16KB-page-aligned Win32 virtual memory and heap allocator (`VirtualAlloc` / `HeapAlloc`).

use std::collections::BTreeMap;
use thiserror::Error;

/// Android 15+ and ARM64 16KB page granularity.
pub const PAGE_GRANULARITY: u64 = 16 * 1024;
const DEFAULT_HEAP_BASE: u64 = 0x0000_0001_0000_0000;

/// Win32 page protection flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageProtect {
    ReadOnly,
    ReadWrite,
    ReadExecute,
    ReadWriteExecute,
}

impl PageProtect {
    pub fn writable(self) -> bool {
        matches!(self, Self::ReadWrite | Self::ReadWriteExecute)
    }
}

#[derive(Debug, Error)]
pub enum MemError {
    #[error("zero-sized allocation is not permitted")]
    ZeroSize,
    #[error("invalid or already-freed guest allocation 0x{0:x}")]
    InvalidAddress(u64),
    #[error("out-of-bounds memory access at 0x{addr:x} (len {len})")]
    OutOfBounds { addr: u64, len: usize },
    #[error("write to read-only guest allocation at 0x{0:x}")]
    WriteProtected(u64),
}

struct Region {
    protect: PageProtect,
    bytes: Vec<u8>,
}

/// Pure-Rust guest virtual memory and Win32 heap manager.
pub struct VirtualHeap {
    next_va: u64,
    regions: BTreeMap<u64, Region>,
}

impl Default for VirtualHeap {
    fn default() -> Self {
        Self::new(DEFAULT_HEAP_BASE)
    }
}

impl VirtualHeap {
    pub fn new(base_va: u64) -> Self {
        let aligned = (base_va + PAGE_GRANULARITY - 1) & !(PAGE_GRANULARITY - 1);
        Self {
            next_va: aligned.max(PAGE_GRANULARITY),
            regions: BTreeMap::new(),
        }
    }

    /// `VirtualAlloc` equivalent: returns a 16KB-aligned zero-initialized region.
    pub fn virtual_alloc(&mut self, size: usize, protect: PageProtect) -> Result<u64, MemError> {
        if size == 0 {
            return Err(MemError::ZeroSize);
        }
        let rounded = ((size as u64 + PAGE_GRANULARITY - 1) / PAGE_GRANULARITY) * PAGE_GRANULARITY;
        let va = self.next_va;
        self.next_va = self.next_va.saturating_add(rounded);
        self.regions.insert(
            va,
            Region {
                protect,
                bytes: vec![0u8; rounded as usize],
            },
        );
        Ok(va)
    }

    /// `VirtualFree` / `HeapFree` equivalent.
    pub fn virtual_free(&mut self, va: u64) -> Result<(), MemError> {
        self.regions
            .remove(&va)
            .map(|_| ())
            .ok_or(MemError::InvalidAddress(va))
    }

    /// `VirtualProtect` equivalent.
    pub fn virtual_protect(
        &mut self,
        va: u64,
        protect: PageProtect,
    ) -> Result<PageProtect, MemError> {
        let reg = self
            .regions
            .get_mut(&va)
            .ok_or(MemError::InvalidAddress(va))?;
        let old = reg.protect;
        reg.protect = protect;
        Ok(old)
    }

    /// Write bytes into a mapped writable region.
    pub fn write(&mut self, va: u64, data: &[u8]) -> Result<(), MemError> {
        let (&base, reg) = self
            .regions
            .range_mut(..=va)
            .next_back()
            .ok_or(MemError::InvalidAddress(va))?;
        if !reg.protect.writable() {
            return Err(MemError::WriteProtected(va));
        }
        let off = (va - base) as usize;
        let end = off.checked_add(data.len()).ok_or(MemError::OutOfBounds {
            addr: va,
            len: data.len(),
        })?;
        if end > reg.bytes.len() {
            return Err(MemError::OutOfBounds {
                addr: va,
                len: data.len(),
            });
        }
        reg.bytes[off..end].copy_from_slice(data);
        Ok(())
    }

    /// Read bytes from a mapped region.
    pub fn read(&self, va: u64, len: usize) -> Result<&[u8], MemError> {
        let (&base, reg) = self
            .regions
            .range(..=va)
            .next_back()
            .ok_or(MemError::InvalidAddress(va))?;
        let off = (va - base) as usize;
        let end = off
            .checked_add(len)
            .ok_or(MemError::OutOfBounds { addr: va, len })?;
        if end > reg.bytes.len() {
            return Err(MemError::OutOfBounds { addr: va, len });
        }
        Ok(&reg.bytes[off..end])
    }

    pub fn active_regions(&self) -> usize {
        self.regions.len()
    }
}
