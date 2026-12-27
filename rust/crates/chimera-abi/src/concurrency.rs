//! x86-64 TSO -> ARM64 weak-memory barrier policy and Win64 SEH unwind table (v2.5).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X86MemOp {
    PlainLoad,
    PlainStore,
    LockedRmw,
    Fence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arm64Barrier {
    None,
    /// Acquire load (`LDAR`) or release store (`STLR`) semantics.
    AcquireRelease,
    /// Full inner-shareable data memory barrier (`DMB ISH`).
    DmbIsh,
}

/// Choose the ARM64 ordering barrier needed to preserve x86-64 TSO semantics.
pub const fn barrier_for_x86_op(op: X86MemOp, multi_threaded: bool) -> Arm64Barrier {
    if !multi_threaded {
        return Arm64Barrier::None;
    }
    match op {
        X86MemOp::PlainLoad | X86MemOp::PlainStore => Arm64Barrier::AcquireRelease,
        X86MemOp::LockedRmw | X86MemOp::Fence => Arm64Barrier::DmbIsh,
    }
}

/// Win64 `.pdata` Structured Exception Handling (SEH) runtime function entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SehEntry {
    pub begin_rva: u32,
    pub end_rva: u32,
    pub handler_rva: u32,
}

#[derive(Debug, Default)]
pub struct SehTable {
    entries: Vec<SehEntry>,
}

impl SehTable {
    pub fn from_entries(mut entries: Vec<SehEntry>) -> Self {
        entries.sort_by_key(|e| e.begin_rva);
        Self { entries }
    }

    pub fn lookup(&self, rva: u32) -> Option<SehEntry> {
        let idx = self.entries.partition_point(|e| e.begin_rva <= rva);
        if idx == 0 {
            return None;
        }
        let cand = self.entries[idx - 1];
        if rva >= cand.begin_rva && rva < cand.end_rva {
            Some(cand)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn barrier_policy_respects_single_vs_multi_threaded() {
        assert_eq!(
            barrier_for_x86_op(X86MemOp::PlainLoad, false),
            Arm64Barrier::None
        );
        assert_eq!(
            barrier_for_x86_op(X86MemOp::PlainLoad, true),
            Arm64Barrier::AcquireRelease
        );
        assert_eq!(
            barrier_for_x86_op(X86MemOp::LockedRmw, true),
            Arm64Barrier::DmbIsh
        );
    }

    #[test]
    fn seh_table_resolves_rva_ranges() {
        let table = SehTable::from_entries(vec![
            SehEntry {
                begin_rva: 0x2000,
                end_rva: 0x2100,
                handler_rva: 0x9000,
            },
            SehEntry {
                begin_rva: 0x1000,
                end_rva: 0x1200,
                handler_rva: 0x8000,
            },
        ]);
        assert_eq!(table.lookup(0x1050).unwrap().handler_rva, 0x8000);
        assert!(table.lookup(0x1200).is_none());
        assert_eq!(table.lookup(0x20FF).unwrap().handler_rva, 0x9000);
    }
}
