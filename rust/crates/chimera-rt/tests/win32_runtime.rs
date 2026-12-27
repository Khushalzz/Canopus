use chimera_abi::concurrency::{Arm64Barrier, SehEntry, X86MemOp};
use chimera_rt::{
    CriticalSection, DllLoader, InterlockedCounter, OpenDisposition, PageProtect, SehDispatcher,
    VirtualHeap, WinFileTable,
};
use std::collections::BTreeMap;
use std::io::SeekFrom;
use std::sync::Arc;
use std::thread;

#[test]
fn virtual_heap_enforces_16kb_alignment_protection_and_double_free() {
    let mut heap = VirtualHeap::default();
    let va = heap
        .virtual_alloc(100, PageProtect::ReadWrite)
        .expect("alloc");
    assert_eq!(va % (16 * 1024), 0);
    heap.write(va, b"chimera-rt").expect("write");
    assert_eq!(heap.read(va, 10).expect("read"), b"chimera-rt");

    heap.virtual_protect(va, PageProtect::ReadOnly)
        .expect("protect");
    assert!(heap.write(va, b"x").is_err());

    heap.virtual_free(va).expect("free");
    assert!(heap.virtual_free(va).is_err());
}

#[test]
fn sandboxed_virtual_drive_c_file_io_and_traversal_block() {
    let tmp = std::env::temp_dir().join("chimera_rt_drive_c_test");
    let _ = std::fs::remove_dir_all(&tmp);
    let mut ft = WinFileTable::new(&tmp);

    // Path traversal outside C:\ must be rejected.
    assert!(ft
        .create_file(r"C:\..\..\etc\passwd", OpenDisposition::OpenExisting, false)
        .is_err());

    let h = ft
        .create_file(r"C:\work\hello.txt", OpenDisposition::CreateAlways, true)
        .expect("create");
    assert_eq!(ft.write_file(h, b"win32-on-android").expect("write"), 16);
    assert_eq!(ft.set_file_pointer(h, SeekFrom::Start(0)).expect("seek"), 0);
    let mut buf = [0u8; 32];
    let n = ft.read_file(h, &mut buf).expect("read");
    assert_eq!(&buf[..n], b"win32-on-android");
    ft.close_handle(h).expect("close");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn dll_loader_resolves_builtin_thunks_and_guest_dll_exports() {
    let mut loader = DllLoader::new();
    let k32 = loader.load_library("KERNEL32.DLL").expect("kernel32");
    let exit_va = loader
        .get_proc_address(k32, "ExitProcess")
        .expect("ExitProcess");
    assert_eq!(exit_va, chimera_abi::WIN32_DYNAMIC_STUB_BASE);
    assert_eq!(
        loader.get_proc_address(k32, "ExitProcess").unwrap(),
        exit_va
    );
    assert!(exit_va < chimera_abi::WIN32_DYNAMIC_STUB_END);

    let mut helper_exports = BTreeMap::new();
    helper_exports.insert("fnv1a_step".to_string(), 0x0001_8000_1200);
    let helper = loader.register_guest_dll("helper.dll", helper_exports);
    assert_eq!(
        loader
            .get_proc_address(helper, "fnv1a_step")
            .expect("guest export"),
        0x0001_8000_1200
    );
    loader.free_library(helper).expect("free");
    assert!(loader.get_proc_address(helper, "fnv1a_step").is_err());
}

#[test]
fn multithreaded_critical_section_interlocked_and_seh_dispatch() {
    let cs = Arc::new(CriticalSection::new(0u64));
    let atomic = Arc::new(InterlockedCounter::new(0));
    atomic.mark_multi_threaded();
    assert_ne!(
        atomic.required_arm64_barrier(X86MemOp::LockedRmw),
        Arm64Barrier::None
    );

    let mut handles = Vec::new();
    for _ in 0..4 {
        let cs_c = Arc::clone(&cs);
        let at_c = Arc::clone(&atomic);
        handles.push(thread::spawn(move || {
            for _ in 0..5_000 {
                *cs_c.enter() += 1;
                at_c.increment();
            }
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }
    assert_eq!(*cs.enter(), 20_000);
    assert_eq!(atomic.load(), 20_000);

    let seh = SehDispatcher::new(
        0x0001_4000_0000,
        vec![SehEntry {
            begin_rva: 0x1000,
            end_rva: 0x1200,
            handler_rva: 0x2500,
        }],
    );
    assert_eq!(
        seh.resolve_handler(0x0001_4000_1080),
        Some(0x0001_4000_2500)
    );
    assert_eq!(seh.resolve_handler(0x0001_4000_3000), None);
}
