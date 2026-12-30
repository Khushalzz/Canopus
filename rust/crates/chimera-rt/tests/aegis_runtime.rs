//! AEGIS integration tests: thread-safe memory/free-list reuse, 4 KiB sub-page permission
//! enforcement decoupled from host page size, cap-std symlink-escape defense, POSIX FD
//! semantics (`dup`/`dup2`/`fcntl`), and multi-threaded futex synchronization.

use chimera_rt::aegis::{
    host_os_page_size, monotonic_time_ns, normalize_syscall_u32, AegisError, FdOpenFlags,
    GuestProcess, GuestProt, GUEST_PAGE_SIZE,
};
use std::collections::BTreeSet;
use std::io::SeekFrom;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("canopus_aegis_{tag}_{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn aegis_concurrent_mmap_munmap_has_zero_overlap_and_reuses_freed_ranges() {
    let root = temp_dir("mmap_conc");
    let proc = GuestProcess::new(&root).expect("create guest process");

    // Verify rustix host queries return sane values.
    assert!(proc.host_page_size() >= 4096);
    assert_eq!(proc.host_page_size(), host_os_page_size());
    assert!(proc.host_pid() > 0);
    assert!(monotonic_time_ns() > 0);
    assert_eq!(normalize_syscall_u32(0xDEAD_BEEF_0000_0003), 3);

    // 8 threads concurrently mmap 4 KiB each, write unique patterns, verify no overlap.
    let mut handles = Vec::new();
    for tid in 0u8..8 {
        let p = Arc::clone(&proc);
        handles.push(thread::spawn(move || {
            let mut addrs = Vec::new();
            for iter in 0u8..8 {
                let va = p
                    .memory
                    .write()
                    .unwrap()
                    .mmap(None, GUEST_PAGE_SIZE as usize, GuestProt::RW, false)
                    .expect("mmap");
                let marker = [tid, iter, 0xA5, 0x5A];
                p.memory.write().unwrap().write_bytes(va, &marker).unwrap();
                let mut check = [0u8; 4];
                p.memory.read().unwrap().read_bytes(va, &mut check).unwrap();
                assert_eq!(check, marker);
                addrs.push(va);
            }
            addrs
        }));
    }

    let mut all_addrs = BTreeSet::new();
    for h in handles {
        for va in h.join().unwrap() {
            assert!(all_addrs.insert(va), "duplicate overlapping VA 0x{va:x}");
        }
    }
    assert_eq!(all_addrs.len(), 64);

    // Unmap two adjacent 4 KiB pages and verify coalescing + reuse on an 8 KiB mmap.
    let first_two: Vec<u64> = all_addrs.iter().take(2).copied().collect();
    if first_two[0] + GUEST_PAGE_SIZE == first_two[1] {
        let mut mem = proc.memory.write().unwrap();
        mem.munmap(first_two[0], GUEST_PAGE_SIZE as usize).unwrap();
        mem.munmap(first_two[1], GUEST_PAGE_SIZE as usize).unwrap();
        assert_eq!(
            mem.free_range_count(),
            1,
            "adjacent freed ranges must coalesce"
        );
        let reused = mem
            .mmap(None, (GUEST_PAGE_SIZE * 2) as usize, GuestProt::RW, false)
            .unwrap();
        assert_eq!(
            reused, first_two[0],
            "8 KiB mmap must reuse coalesced 8 KiB range"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn aegis_enforces_4kb_subpage_permissions_and_atomic_writes() {
    let root = temp_dir("mprotect_4kb");
    let proc = GuestProcess::new(&root).expect("create guest process");

    // Allocate a 16 KiB block (4 logical 4 KiB guest pages).
    let base = proc
        .memory
        .write()
        .unwrap()
        .mmap(None, (GUEST_PAGE_SIZE * 4) as usize, GuestProt::RW, false)
        .unwrap();

    // Mark only page 1 (offset +4 KiB) READ-ONLY, and page 2 (offset +8 KiB) RX.
    {
        let mut mem = proc.memory.write().unwrap();
        mem.write_bytes(base + GUEST_PAGE_SIZE - 2, &[0x11, 0x22, 0x33, 0x44])
            .unwrap();
        mem.mprotect(
            base + GUEST_PAGE_SIZE,
            GUEST_PAGE_SIZE as usize,
            GuestProt::READ,
        )
        .unwrap();
        mem.mprotect(
            base + GUEST_PAGE_SIZE * 2,
            GUEST_PAGE_SIZE as usize,
            GuestProt::RX,
        )
        .unwrap();
    }

    // Cross-page write spanning page 0 (RW) into page 1 (RO) must fail atomically without mutating page 0!
    {
        let mut mem = proc.memory.write().unwrap();
        let err = mem
            .write_bytes(base + GUEST_PAGE_SIZE - 2, &[0xAA, 0xBB, 0xCC, 0xDD])
            .unwrap_err();
        assert!(matches!(err, AegisError::PermissionFault { .. }));
        let mut verify = [0u8; 4];
        mem.read_bytes(base + GUEST_PAGE_SIZE - 2, &mut verify)
            .unwrap();
        assert_eq!(verify, [0x11, 0x22, 0x33, 0x44]);

        // Exec fetch on RW page 0 must fault; exec fetch on RX page 2 must succeed.
        let mut insn = [0u8; 4];
        assert!(matches!(
            mem.fetch_exec_bytes(base, &mut insn),
            Err(AegisError::PermissionFault { .. })
        ));
        mem.fetch_exec_bytes(base + GUEST_PAGE_SIZE * 2, &mut insn)
            .expect("RX page must allow exec fetch");

        // brk grows and shrinks cleanly.
        let b0 = mem.brk(0);
        let b1 = mem.brk(b0 + 8192);
        assert_eq!(b1, b0 + 8192);
        mem.write_u32_le(b0 + 4096, 0xCAFE_BABE).unwrap();
        assert_eq!(mem.read_u32_le(b0 + 4096).unwrap(), 0xCAFE_BABE);
        assert_eq!(mem.brk(b0), b0);
        assert!(matches!(
            mem.read_u32_le(b0 + 4096),
            Err(AegisError::UnmappedPage(_))
        ));
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn aegis_cap_std_blocks_traversal_and_symlink_escape_and_supports_dup2_fcntl() {
    let root = temp_dir("cap_fs");
    let outside = temp_dir("cap_outside");
    let secret = outside.join("secret.txt");
    std::fs::write(&secret, b"TOP_SECRET").unwrap();

    #[cfg(unix)]
    {
        let escape_link = root.join("escape_link");
        std::os::unix::fs::symlink(&secret, &escape_link).unwrap();
    }

    let proc = GuestProcess::new(&root).expect("create guest process");
    let mut fds = proc.fds.lock().unwrap();

    // Traversal `../` must be rejected by cap-std.
    let ro = FdOpenFlags {
        read: true,
        ..Default::default()
    };
    assert!(fds.open("../secret.txt", ro).is_err());

    // Symlink pointing outside sandbox root must ALSO be rejected by cap-std!
    #[cfg(unix)]
    {
        assert!(
            fds.open("escape_link", ro).is_err(),
            "cap-std must block symlink escape outside sandbox root"
        );
    }

    // Normal sandboxed file create + write + dup2 shared offset + fcntl cloexec.
    let rw = FdOpenFlags {
        read: true,
        write: true,
        create: true,
        truncate: true,
        ..Default::default()
    };
    let fd1 = fds.open("hello.txt", rw).unwrap();
    assert_eq!(fds.write(fd1, b"CanopusAEGIS").unwrap(), 12);
    let fd2 = fds.dup2(fd1, 10).unwrap();
    assert_eq!(fd2, 10);
    // Seeking via fd2 moves the shared file offset for fd1.
    assert_eq!(fds.lseek(fd2, SeekFrom::Start(7)).unwrap(), 7);
    let mut tail = [0u8; 5];
    assert_eq!(fds.read(fd1, &mut tail).unwrap(), 5);
    assert_eq!(&tail, b"AEGIS");

    // fcntl FD_CLOEXEC
    assert!(!fds.fcntl_getfd(fd2).unwrap());
    fds.fcntl_setfd(fd2, true).unwrap();
    assert!(fds.fcntl_getfd(fd2).unwrap());
    let fd3 = fds.fcntl_dupfd(fd2, 20, true).unwrap();
    assert_eq!(fd3, 20);
    assert!(fds.fcntl_getfd(fd3).unwrap());

    fds.close(fd1).unwrap();
    fds.close(fd2).unwrap();
    fds.close(fd3).unwrap();
    drop(fds);

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn aegis_futex_wait_wake_and_eagain_lost_wakeup_guard() {
    let root = temp_dir("futex");
    let proc = GuestProcess::new(&root).expect("create guest process");
    let addr = proc
        .memory
        .write()
        .unwrap()
        .mmap(None, GUEST_PAGE_SIZE as usize, GuestProt::RW, false)
        .unwrap();
    proc.memory.write().unwrap().write_u32_le(addr, 1).unwrap();

    // EAGAIN when expected != observed.
    let err = proc
        .futexes
        .wait(&proc.memory, addr, 0, Some(Duration::from_millis(50)))
        .unwrap_err();
    assert!(matches!(
        err,
        AegisError::FutexAgain {
            expected: 0,
            observed: 1
        }
    ));

    // Real two-thread wait/wake synchronization.
    let p_wait = Arc::clone(&proc);
    let waiter = thread::spawn(move || {
        p_wait
            .futexes
            .wait(&p_wait.memory, addr, 1, Some(Duration::from_secs(2)))
            .expect("waiter must be woken")
    });
    thread::sleep(Duration::from_millis(20));
    proc.memory.write().unwrap().write_u32_le(addr, 2).unwrap();
    assert_eq!(proc.futexes.wake(addr, 1), 1);
    waiter.join().unwrap();

    let _ = std::fs::remove_dir_all(&root);
}
