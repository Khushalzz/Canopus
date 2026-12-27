//! Multi-threaded Win32 synchronization, Interlocked TSO atomics, and Win64 `.pdata` SEH dispatch.

use chimera_abi::concurrency::{barrier_for_x86_op, Arm64Barrier, SehEntry, SehTable, X86MemOp};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Mutex, MutexGuard};

/// Win32 `CRITICAL_SECTION` wrapper over Rust `Mutex<T>`.
pub struct CriticalSection<T> {
    inner: Mutex<T>,
}

impl<T> CriticalSection<T> {
    pub fn new(value: T) -> Self {
        Self {
            inner: Mutex::new(value),
        }
    }

    pub fn enter(&self) -> MutexGuard<'_, T> {
        self.inner.lock().expect("critical section poisoned")
    }
}

/// Win32 `Interlocked*` 64-bit atomic counter with strict x86-64 TSO (`SeqCst`) semantics.
pub struct InterlockedCounter {
    val: AtomicI64,
    multi_threaded: AtomicBool,
}

impl InterlockedCounter {
    pub fn new(initial: i64) -> Self {
        Self {
            val: AtomicI64::new(initial),
            multi_threaded: AtomicBool::new(false),
        }
    }

    pub fn mark_multi_threaded(&self) {
        self.multi_threaded.store(true, Ordering::Release);
    }

    pub fn increment(&self) -> i64 {
        self.val.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn compare_exchange(&self, expected: i64, desired: i64) -> Result<i64, i64> {
        self.val
            .compare_exchange(expected, desired, Ordering::SeqCst, Ordering::SeqCst)
    }

    pub fn load(&self) -> i64 {
        self.val.load(Ordering::SeqCst)
    }

    /// Query the ARM64 barrier required for an x86-64 memory op under current threading state.
    pub fn required_arm64_barrier(&self, op: X86MemOp) -> Arm64Barrier {
        barrier_for_x86_op(op, self.multi_threaded.load(Ordering::Acquire))
    }
}

/// Win64 `.pdata` Structured Exception Handling (SEH) runtime dispatcher.
pub struct SehDispatcher {
    image_base: u64,
    table: SehTable,
}

impl SehDispatcher {
    pub fn new(image_base: u64, entries: Vec<SehEntry>) -> Self {
        Self {
            image_base,
            table: SehTable::from_entries(entries),
        }
    }

    /// Resolve the Win64 SEH handler guest VA for a faulting instruction pointer `fault_rip`.
    pub fn resolve_handler(&self, fault_rip: u64) -> Option<u64> {
        let rva = u32::try_from(fault_rip.checked_sub(self.image_base)?).ok()?;
        let entry = self.table.lookup(rva)?;
        Some(self.image_base.saturating_add(entry.handler_rva as u64))
    }
}
