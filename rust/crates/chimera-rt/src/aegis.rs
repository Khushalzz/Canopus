//! AEGIS: Thread-safe unified guest process runtime backed by `rustix` and `cap-std`.
//!
//! Provides:
//! - Logical 4 KiB guest page-permission tracking (`READ | WRITE | EXEC`) decoupled from
//!   the host OS page size (e.g. 16 KiB on Android 15+ / ARM64, queried via `rustix`).
//! - Thread-safe coalescing free-list virtual memory allocator (`mmap`, `munmap`, `mprotect`, `brk`)
//!   with per-page permission enforcement on every read, write, and instruction fetch.
//! - Kernel-enforced capability-scoped `VirtualFdTable` backed by `cap-std::fs::Dir`
//!   (blocking `..` traversal AND symlink escapes) with shared-offset `dup`/`dup2`/`fcntl`.
//! - Thread-safe `FutexTable` (`FUTEX_WAIT` / `FUTEX_WAKE`) with lost-wakeup protection.
//! - Narrow syscall argument zero-extension normalizer (FEX-2604 seccomp safety pattern).

use cap_std::ambient_authority;
use cap_std::fs::{Dir, File as CapFile, OpenOptions as CapOpenOptions};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Architectural guest page size (x86-64 / ARM64 / RV64 logical 4 KiB page).
pub const GUEST_PAGE_SIZE: u64 = 4096;
const GUEST_PAGE_MASK: u64 = GUEST_PAGE_SIZE - 1;
const DEFAULT_MMAP_BASE: u64 = 0x0000_7000_0000_0000;
const DEFAULT_BRK_BASE: u64 = 0x0000_0000_1000_0000;
const DEFAULT_BRK_LIMIT: u64 = 0x0000_0000_5000_0000;

/// POSIX-style per-page protection bitflags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GuestProt(u8);

impl GuestProt {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXEC: Self = Self(1 << 2);
    pub const RW: Self = Self((1 << 0) | (1 << 1));
    pub const RX: Self = Self((1 << 0) | (1 << 2));
    pub const RWX: Self = Self((1 << 0) | (1 << 1) | (1 << 2));

    pub const fn from_posix_bits(bits: u32) -> Self {
        Self((bits & 0x7) as u8)
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

#[derive(Debug, Error)]
pub enum AegisError {
    #[error("zero-sized memory operation is not permitted")]
    ZeroSize,
    #[error("address 0x{0:x} is not aligned to 4 KiB guest page boundary")]
    UnalignedAddress(u64),
    #[error("guest page at 0x{0:x} is not mapped")]
    UnmappedPage(u64),
    #[error("permission fault at 0x{addr:x}: required {required:?}, actual {actual:?}")]
    PermissionFault {
        addr: u64,
        required: GuestProt,
        actual: GuestProt,
    },
    #[error("address range [0x{start:x}, 0x{end:x}) overlaps existing mapping")]
    MappingOverlap { start: u64, end: u64 },
    #[error("virtual address space exhausted")]
    OutOfAddressSpace,
    #[error("invalid file descriptor {0}")]
    BadFd(i32),
    #[error("capability sandbox rejected path or I/O: {0}")]
    SandboxIo(#[from] std::io::Error),
    #[error("futex value mismatch (EAGAIN): expected {expected}, observed {observed}")]
    FutexAgain { expected: u32, observed: u32 },
    #[error("futex wait timed out (ETIMEDOUT)")]
    FutexTimedOut,
}

#[derive(Clone)]
struct GuestPage {
    prot: GuestProt,
    data: Box<[u8; GUEST_PAGE_SIZE as usize]>,
}

impl GuestPage {
    fn new(prot: GuestProt) -> Self {
        Self {
            prot,
            data: Box::new([0u8; GUEST_PAGE_SIZE as usize]),
        }
    }
}

/// Thread-safe logical 4 KiB guest address space with coalescing free-list reuse.
pub struct GuestMemorySpace {
    pages: BTreeMap<u64, GuestPage>,
    /// Coalesced free virtual-address ranges: `start_va -> byte_len` (always 4 KiB aligned).
    free_ranges: BTreeMap<u64, u64>,
    mmap_bump: u64,
    brk_start: u64,
    brk_cur: u64,
    brk_limit: u64,
}

impl Default for GuestMemorySpace {
    fn default() -> Self {
        Self::new(DEFAULT_BRK_BASE, DEFAULT_MMAP_BASE)
    }
}

impl GuestMemorySpace {
    pub fn new(brk_base: u64, mmap_base: u64) -> Self {
        let brk_aligned = align_up(brk_base.max(GUEST_PAGE_SIZE));
        let mmap_aligned = align_up(mmap_base.max(brk_aligned + 0x0100_0000));
        Self {
            pages: BTreeMap::new(),
            free_ranges: BTreeMap::new(),
            mmap_bump: mmap_aligned,
            brk_start: brk_aligned,
            brk_cur: brk_aligned,
            brk_limit: brk_aligned.saturating_add(DEFAULT_BRK_LIMIT - DEFAULT_BRK_BASE),
        }
    }

    /// Map `len` bytes (rounded up to 4 KiB) with `prot` permissions.
    ///
    /// When `fixed` is `false`, allocates from the coalescing free-list first (reusing
    /// previously `munmap`ped address ranges without overlap) before advancing `mmap_bump`.
    pub fn mmap(
        &mut self,
        hint: Option<u64>,
        len: usize,
        prot: GuestProt,
        fixed: bool,
    ) -> Result<u64, AegisError> {
        if len == 0 {
            return Err(AegisError::ZeroSize);
        }
        let rounded = align_up(len as u64);
        let base = if fixed {
            let addr = hint.ok_or(AegisError::UnalignedAddress(0))?;
            if (addr & GUEST_PAGE_MASK) != 0 {
                return Err(AegisError::UnalignedAddress(addr));
            }
            // Remove any overlapping free-list segments if fixed lands in free_ranges.
            self.carve_free_range(addr, rounded);
            addr
        } else if let Some(h) = hint.filter(|&a| a != 0 && (a & GUEST_PAGE_MASK) == 0) {
            if !self.range_has_mapped_pages(h, rounded) {
                self.carve_free_range(h, rounded);
                h
            } else {
                self.alloc_va_range(rounded)?
            }
        } else {
            self.alloc_va_range(rounded)?
        };

        let page_count = rounded / GUEST_PAGE_SIZE;
        for i in 0..page_count {
            let pva = base + i * GUEST_PAGE_SIZE;
            self.pages.insert(pva, GuestPage::new(prot));
        }
        Ok(base)
    }

    /// Unmap `[addr, addr + align_up(len))` and return the range to the coalescing free-list.
    pub fn munmap(&mut self, addr: u64, len: usize) -> Result<usize, AegisError> {
        if len == 0 {
            return Err(AegisError::ZeroSize);
        }
        if (addr & GUEST_PAGE_MASK) != 0 {
            return Err(AegisError::UnalignedAddress(addr));
        }
        let rounded = align_up(len as u64);
        let page_count = rounded / GUEST_PAGE_SIZE;
        let mut removed = 0usize;
        for i in 0..page_count {
            let pva = addr + i * GUEST_PAGE_SIZE;
            if self.pages.remove(&pva).is_some() {
                removed += 1;
            }
        }
        if removed > 0 && addr >= self.brk_limit {
            self.insert_and_coalesce_free_range(addr, rounded);
        }
        Ok(removed)
    }

    /// Update per-4 KiB logical page permissions for `[addr, addr + align_up(len))`.
    /// Fails closed with `UnmappedPage` if any page in the range is unmapped (leaving
    /// prior permissions unmodified).
    pub fn mprotect(&mut self, addr: u64, len: usize, prot: GuestProt) -> Result<(), AegisError> {
        if len == 0 {
            return Err(AegisError::ZeroSize);
        }
        if (addr & GUEST_PAGE_MASK) != 0 {
            return Err(AegisError::UnalignedAddress(addr));
        }
        let rounded = align_up(len as u64);
        let page_count = rounded / GUEST_PAGE_SIZE;
        for i in 0..page_count {
            let pva = addr + i * GUEST_PAGE_SIZE;
            if !self.pages.contains_key(&pva) {
                return Err(AegisError::UnmappedPage(pva));
            }
        }
        for i in 0..page_count {
            let pva = addr + i * GUEST_PAGE_SIZE;
            if let Some(page) = self.pages.get_mut(&pva) {
                page.prot = prot;
            }
        }
        Ok(())
    }

    /// POSIX `brk`: query current break (`new_brk == 0`) or grow/shrink heap pages.
    pub fn brk(&mut self, new_brk: u64) -> u64 {
        if new_brk == 0 || new_brk < self.brk_start || new_brk > self.brk_limit {
            return self.brk_cur;
        }
        let old_top = align_up(self.brk_cur);
        let new_top = align_up(new_brk);
        if new_top > old_top {
            let mut pva = old_top;
            while pva < new_top {
                self.pages
                    .entry(pva)
                    .or_insert_with(|| GuestPage::new(GuestProt::RW));
                pva += GUEST_PAGE_SIZE;
            }
        } else if new_top < old_top {
            let mut pva = new_top;
            while pva < old_top {
                self.pages.remove(&pva);
                pva += GUEST_PAGE_SIZE;
            }
        }
        self.brk_cur = new_brk;
        self.brk_cur
    }

    /// Read bytes enforcing `GuestProt::READ` on every touched 4 KiB guest page.
    pub fn read_bytes(&self, va: u64, out: &mut [u8]) -> Result<(), AegisError> {
        self.read_with_perm(va, out, GuestProt::READ)
    }

    /// Fetch instruction bytes enforcing `GuestProt::EXEC` on every touched 4 KiB guest page.
    pub fn fetch_exec_bytes(&self, va: u64, out: &mut [u8]) -> Result<(), AegisError> {
        self.read_with_perm(va, out, GuestProt::EXEC)
    }

    fn read_with_perm(
        &self,
        va: u64,
        out: &mut [u8],
        required: GuestProt,
    ) -> Result<(), AegisError> {
        let mut cursor = va;
        let mut written = 0usize;
        while written < out.len() {
            let pva = cursor & !GUEST_PAGE_MASK;
            let poff = (cursor & GUEST_PAGE_MASK) as usize;
            let page = self.pages.get(&pva).ok_or(AegisError::UnmappedPage(pva))?;
            if !page.prot.contains(required) {
                return Err(AegisError::PermissionFault {
                    addr: cursor,
                    required,
                    actual: page.prot,
                });
            }
            let chunk = (GUEST_PAGE_SIZE as usize - poff).min(out.len() - written);
            out[written..written + chunk].copy_from_slice(&page.data[poff..poff + chunk]);
            written += chunk;
            cursor = cursor.wrapping_add(chunk as u64);
        }
        Ok(())
    }

    /// Write bytes enforcing `GuestProt::WRITE` on every touched 4 KiB guest page.
    /// Pre-validates all pages so a permission fault never leaves a partial write.
    pub fn write_bytes(&mut self, va: u64, data: &[u8]) -> Result<(), AegisError> {
        // Pre-validate atomicity across page boundaries.
        let mut check_cur = va;
        let mut remaining = data.len();
        while remaining > 0 {
            let pva = check_cur & !GUEST_PAGE_MASK;
            let poff = (check_cur & GUEST_PAGE_MASK) as usize;
            let page = self.pages.get(&pva).ok_or(AegisError::UnmappedPage(pva))?;
            if !page.prot.contains(GuestProt::WRITE) {
                return Err(AegisError::PermissionFault {
                    addr: check_cur,
                    required: GuestProt::WRITE,
                    actual: page.prot,
                });
            }
            let chunk = (GUEST_PAGE_SIZE as usize - poff).min(remaining);
            remaining -= chunk;
            check_cur = check_cur.wrapping_add(chunk as u64);
        }

        let mut cursor = va;
        let mut offset = 0usize;
        while offset < data.len() {
            let pva = cursor & !GUEST_PAGE_MASK;
            let poff = (cursor & GUEST_PAGE_MASK) as usize;
            let page = self
                .pages
                .get_mut(&pva)
                .ok_or(AegisError::UnmappedPage(pva))?;
            let chunk = (GUEST_PAGE_SIZE as usize - poff).min(data.len() - offset);
            page.data[poff..poff + chunk].copy_from_slice(&data[offset..offset + chunk]);
            offset += chunk;
            cursor = cursor.wrapping_add(chunk as u64);
        }
        Ok(())
    }

    pub fn read_u32_le(&self, va: u64) -> Result<u32, AegisError> {
        let mut buf = [0u8; 4];
        self.read_bytes(va, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    pub fn write_u32_le(&mut self, va: u64, val: u32) -> Result<(), AegisError> {
        self.write_bytes(va, &val.to_le_bytes())
    }

    pub fn mapped_page_count(&self) -> usize {
        self.pages.len()
    }

    pub fn free_range_count(&self) -> usize {
        self.free_ranges.len()
    }

    fn range_has_mapped_pages(&self, base: u64, len: u64) -> bool {
        let end = base.saturating_add(len);
        self.pages.range(base..end).next().is_some()
    }

    fn alloc_va_range(&mut self, rounded: u64) -> Result<u64, AegisError> {
        // First-fit from coalesced free ranges.
        let found = self
            .free_ranges
            .iter()
            .find(|(_, &size)| size >= rounded)
            .map(|(&start, &size)| (start, size));
        if let Some((start, size)) = found {
            self.free_ranges.remove(&start);
            if size > rounded {
                self.free_ranges.insert(start + rounded, size - rounded);
            }
            return Ok(start);
        }
        let va = self.mmap_bump;
        self.mmap_bump = self
            .mmap_bump
            .checked_add(rounded)
            .ok_or(AegisError::OutOfAddressSpace)?;
        Ok(va)
    }

    fn insert_and_coalesce_free_range(&mut self, mut start: u64, mut len: u64) {
        // Merge with immediate predecessor if adjacent.
        if let Some((&prev_start, &prev_len)) = self.free_ranges.range(..start).next_back() {
            if prev_start.saturating_add(prev_len) == start {
                self.free_ranges.remove(&prev_start);
                start = prev_start;
                len = len.saturating_add(prev_len);
            }
        }
        // Merge with immediate successor if adjacent.
        let end = start.saturating_add(len);
        if let Some(next_len) = self.free_ranges.remove(&end) {
            len = len.saturating_add(next_len);
        }
        self.free_ranges.insert(start, len);
    }

    fn carve_free_range(&mut self, start: u64, len: u64) {
        let end = start.saturating_add(len);
        let overlapping: Vec<(u64, u64)> = self
            .free_ranges
            .iter()
            .filter(|(&fs, &fl)| fs < end && fs.saturating_add(fl) > start)
            .map(|(&fs, &fl)| (fs, fl))
            .collect();
        for (fs, fl) in overlapping {
            self.free_ranges.remove(&fs);
            let fe = fs.saturating_add(fl);
            if fs < start {
                self.free_ranges.insert(fs, start - fs);
            }
            if fe > end {
                self.free_ranges.insert(end, fe - end);
            }
        }
    }
}

/// POSIX file open flags for `VirtualFdTable`.
#[derive(Debug, Clone, Copy, Default)]
pub struct FdOpenFlags {
    pub read: bool,
    pub write: bool,
    pub create: bool,
    pub truncate: bool,
    pub append: bool,
    pub cloexec: bool,
}

#[derive(Clone)]
struct FdEntry {
    file: Arc<Mutex<CapFile>>,
    cloexec: bool,
}

/// Capability-scoped POSIX FD table backed by `cap-std::fs::Dir`.
///
/// Because every path open goes through `cap_std::fs::Dir::open_with`, both `..`
/// traversal AND symlinks pointing outside the sandbox root are rejected by the OS/cap-std.
pub struct VirtualFdTable {
    root: Dir,
    entries: BTreeMap<i32, FdEntry>,
}

impl VirtualFdTable {
    pub fn open_sandbox_root(root_path: impl AsRef<Path>) -> Result<Self, AegisError> {
        let root = Dir::open_ambient_dir(root_path.as_ref(), ambient_authority())?;
        Ok(Self {
            root,
            entries: BTreeMap::new(),
        })
    }

    fn next_free_fd(&self, min_fd: i32) -> i32 {
        let mut fd = min_fd.max(3);
        while self.entries.contains_key(&fd) {
            fd += 1;
        }
        fd
    }

    pub fn open(&mut self, rel_path: &str, flags: FdOpenFlags) -> Result<i32, AegisError> {
        let mut opts = CapOpenOptions::new();
        opts.read(flags.read)
            .write(flags.write)
            .create(flags.create)
            .truncate(flags.truncate)
            .append(flags.append);
        let file = self.root.open_with(rel_path, &opts)?;
        let fd = self.next_free_fd(3);
        self.entries.insert(
            fd,
            FdEntry {
                file: Arc::new(Mutex::new(file)),
                cloexec: flags.cloexec,
            },
        );
        Ok(fd)
    }

    pub fn read(&self, fd: i32, buf: &mut [u8]) -> Result<usize, AegisError> {
        let entry = self.entries.get(&fd).ok_or(AegisError::BadFd(fd))?;
        let mut guard = entry.file.lock().expect("fd lock poisoned");
        Ok(guard.read(buf)?)
    }

    pub fn write(&self, fd: i32, data: &[u8]) -> Result<usize, AegisError> {
        let entry = self.entries.get(&fd).ok_or(AegisError::BadFd(fd))?;
        let mut guard = entry.file.lock().expect("fd lock poisoned");
        Ok(guard.write(data)?)
    }

    pub fn lseek(&self, fd: i32, pos: SeekFrom) -> Result<u64, AegisError> {
        let entry = self.entries.get(&fd).ok_or(AegisError::BadFd(fd))?;
        let mut guard = entry.file.lock().expect("fd lock poisoned");
        Ok(guard.seek(pos)?)
    }

    /// POSIX `dup`: allocates lowest available FD >= 3 sharing the same open file description.
    pub fn dup(&mut self, old_fd: i32) -> Result<i32, AegisError> {
        let entry = self.entries.get(&old_fd).ok_or(AegisError::BadFd(old_fd))?;
        let new_fd = self.next_free_fd(3);
        self.entries.insert(
            new_fd,
            FdEntry {
                file: Arc::clone(&entry.file),
                cloexec: false,
            },
        );
        Ok(new_fd)
    }

    /// POSIX `dup2`: duplicates `old_fd` onto `new_fd`, atomically closing `new_fd` if open.
    pub fn dup2(&mut self, old_fd: i32, new_fd: i32) -> Result<i32, AegisError> {
        if new_fd < 0 {
            return Err(AegisError::BadFd(new_fd));
        }
        let entry = self.entries.get(&old_fd).ok_or(AegisError::BadFd(old_fd))?;
        if old_fd == new_fd {
            return Ok(new_fd);
        }
        self.entries.insert(
            new_fd,
            FdEntry {
                file: Arc::clone(&entry.file),
                cloexec: false,
            },
        );
        Ok(new_fd)
    }

    /// POSIX `fcntl(F_DUPFD)`: duplicates `old_fd` to lowest available FD >= `min_fd`.
    pub fn fcntl_dupfd(
        &mut self,
        old_fd: i32,
        min_fd: i32,
        cloexec: bool,
    ) -> Result<i32, AegisError> {
        let entry = self.entries.get(&old_fd).ok_or(AegisError::BadFd(old_fd))?;
        let new_fd = self.next_free_fd(min_fd);
        self.entries.insert(
            new_fd,
            FdEntry {
                file: Arc::clone(&entry.file),
                cloexec,
            },
        );
        Ok(new_fd)
    }

    pub fn fcntl_getfd(&self, fd: i32) -> Result<bool, AegisError> {
        self.entries
            .get(&fd)
            .map(|e| e.cloexec)
            .ok_or(AegisError::BadFd(fd))
    }

    pub fn fcntl_setfd(&mut self, fd: i32, cloexec: bool) -> Result<(), AegisError> {
        let entry = self.entries.get_mut(&fd).ok_or(AegisError::BadFd(fd))?;
        entry.cloexec = cloexec;
        Ok(())
    }

    pub fn close(&mut self, fd: i32) -> Result<(), AegisError> {
        self.entries
            .remove(&fd)
            .map(|_| ())
            .ok_or(AegisError::BadFd(fd))
    }
}

struct FutexWaiter {
    cond: Condvar,
    woken_gen: Mutex<u64>,
}

/// Thread-safe Linux-compatible futex wait/wake table keyed by guest virtual address.
#[derive(Default)]
pub struct FutexTable {
    buckets: Mutex<HashMap<u64, Arc<FutexWaiter>>>,
}

impl FutexTable {
    fn bucket(&self, guest_addr: u64) -> Arc<FutexWaiter> {
        let mut map = self.buckets.lock().expect("futex map poisoned");
        Arc::clone(map.entry(guest_addr).or_insert_with(|| {
            Arc::new(FutexWaiter {
                cond: Condvar::new(),
                woken_gen: Mutex::new(0),
            })
        }))
    }

    /// `FUTEX_WAIT`: atomically checks `*guest_addr == expected` in `mem`, sleeping until woken
    /// or `timeout` elapses. Returns `FutexAgain` if value already differs (preventing lost wakeups).
    pub fn wait(
        &self,
        mem: &RwLock<GuestMemorySpace>,
        guest_addr: u64,
        expected: u32,
        timeout: Option<Duration>,
    ) -> Result<(), AegisError> {
        let waiter = self.bucket(guest_addr);
        let mut gen_guard = waiter.woken_gen.lock().expect("futex gen poisoned");
        let observed = mem
            .read()
            .expect("mem lock poisoned")
            .read_u32_le(guest_addr)?;
        if observed != expected {
            return Err(AegisError::FutexAgain { expected, observed });
        }
        let start_gen = *gen_guard;
        let deadline = timeout.map(|d| Instant::now() + d);
        while *gen_guard == start_gen {
            if let Some(dl) = deadline {
                let now = Instant::now();
                if now >= dl {
                    return Err(AegisError::FutexTimedOut);
                }
                let (next_guard, res) = waiter
                    .cond
                    .wait_timeout(gen_guard, dl.saturating_duration_since(now))
                    .expect("futex cond poisoned");
                gen_guard = next_guard;
                if res.timed_out() && *gen_guard == start_gen {
                    return Err(AegisError::FutexTimedOut);
                }
            } else {
                gen_guard = waiter.cond.wait(gen_guard).expect("futex cond poisoned");
            }
        }
        Ok(())
    }

    /// `FUTEX_WAKE`: wakes up to `max_wake` waiters on `guest_addr`.
    pub fn wake(&self, guest_addr: u64, max_wake: usize) -> usize {
        if max_wake == 0 {
            return 0;
        }
        let waiter = self.bucket(guest_addr);
        let mut gen_guard = waiter.woken_gen.lock().expect("futex gen poisoned");
        *gen_guard = gen_guard.wrapping_add(1);
        if max_wake == 1 {
            waiter.cond.notify_one();
            1
        } else {
            waiter.cond.notify_all();
            max_wake
        }
    }
}

/// Unified, thread-safe guest process context (AEGIS core).
pub struct GuestProcess {
    pub memory: RwLock<GuestMemorySpace>,
    pub fds: Mutex<VirtualFdTable>,
    pub futexes: FutexTable,
    host_page_size: usize,
    host_pid: u32,
}

impl GuestProcess {
    pub fn new(sandbox_root: impl AsRef<Path>) -> Result<Arc<Self>, AegisError> {
        let fds = VirtualFdTable::open_sandbox_root(sandbox_root)?;
        Ok(Arc::new(Self {
            memory: RwLock::new(GuestMemorySpace::default()),
            fds: Mutex::new(fds),
            futexes: FutexTable::default(),
            host_page_size: host_os_page_size(),
            host_pid: host_os_pid(),
        }))
    }

    pub fn host_page_size(&self) -> usize {
        self.host_page_size
    }

    pub fn host_pid(&self) -> u32 {
        self.host_pid
    }
}

/// Query real host OS page size via `rustix::param::page_size` (Linux/Android/Unix).
pub fn host_os_page_size() -> usize {
    #[cfg(unix)]
    {
        rustix::param::page_size()
    }
    #[cfg(not(unix))]
    {
        4096
    }
}

/// Query host PID via `rustix::process::getpid`.
pub fn host_os_pid() -> u32 {
    #[cfg(unix)]
    {
        rustix::process::getpid().as_raw_nonzero().get() as u32
    }
    #[cfg(not(unix))]
    {
        std::process::id()
    }
}

/// Query monotonic clock nanoseconds via `rustix::time::clock_gettime`.
pub fn monotonic_time_ns() -> u64 {
    #[cfg(unix)]
    {
        let ts = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Zero-extend narrow 32-bit guest syscall arguments before host dispatch (FEX-2604 pattern).
/// Prevents garbage upper-32-bit register values from triggering Docker seccomp or EINVAL.
#[inline]
pub const fn normalize_syscall_u32(raw_guest_reg: u64) -> u64 {
    (raw_guest_reg as u32) as u64
}

#[inline]
const fn align_up(v: u64) -> u64 {
    (v + GUEST_PAGE_MASK) & !GUEST_PAGE_MASK
}
