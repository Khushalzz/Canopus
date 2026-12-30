use chimera_ir::{Segment, StubAbi};
use chimera_lift::{
    is_linux_stub_va, parse_dyn_elf, resolve_dyn_closure, resolve_plt_stub_map,
    resolve_plt_thunk_at, strip_symbol_version, BinaryFormat, DynElfError, DynLoadConfig,
    LoadedImage, GUEST_SO_BASE, GUEST_SO_END, LINUX_DYN_STUB_BASE, LINUX_DYN_STUB_END,
    LINUX_DYN_STUB_STRIDE,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const STAR_PATH: &str = "/tmp/star_inspect/SDL2-game-linux/star";
const STAR_TARBALL: &str = "/home/etamania/canopus-external/sdl2-game/dist/SDL2-game-linux.tar.gz";

fn load_star_bytes() -> (PathBuf, Vec<u8>, Option<PathBuf>) {
    if let Some(path) = std::env::var_os("CANOPUS_STAR_PATH") {
        let path = PathBuf::from(path);
        let bytes = fs::read(&path).expect("read configured star ELF");
        return (path, bytes, None);
    }
    let star_path = PathBuf::from(STAR_PATH);
    if star_path.exists() {
        let bytes = fs::read(&star_path).expect("read star ELF");
        return (star_path, bytes, None);
    }
    let tarball = Path::new(STAR_TARBALL);
    assert!(
        tarball.exists(),
        "expected star binary at {STAR_PATH} or tarball at {STAR_TARBALL}"
    );
    let tmp = temp_test_dir("star_extract");
    let status = Command::new("tar")
        .args([
            "-xzf",
            STAR_TARBALL,
            "-C",
            tmp.to_str().unwrap(),
            "SDL2-game-linux/star",
        ])
        .status()
        .expect("extract star from tarball");
    assert!(status.success(), "tar failed extracting star");
    let extracted = tmp.join("SDL2-game-linux").join("star");
    let bytes = fs::read(&extracted).expect("read extracted star ELF");
    (extracted, bytes, Some(tmp))
}

fn temp_test_dir(prefix: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "canopus_dyn_elf_test_{prefix}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn command_ok(name: &str, arg: &str) -> bool {
    Command::new(name)
        .arg(arg)
        .output()
        .is_ok_and(|out| out.status.success())
}

fn find_x86_64_cc() -> Option<(String, Vec<&'static str>)> {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) && command_ok("gcc", "--version") {
        return Some(("gcc".to_string(), vec![]));
    }
    if cfg!(target_os = "linux") && command_ok("x86_64-linux-gnu-gcc", "--version") {
        return Some(("x86_64-linux-gnu-gcc".to_string(), vec![]));
    }
    if command_ok("zig", "version") {
        return Some(("zig".to_string(), vec!["cc", "-target", "x86_64-linux-gnu"]));
    }
    None
}

#[test]
fn parses_and_resolves_star_dynamic_elf() {
    let (star_path, bytes, cleanup_dir) = load_star_bytes();
    let star_path = star_path.as_path();

    let info = parse_dyn_elf(&bytes).expect("parse_dyn_elf should succeed on star");
    assert!(!info.is_shared_object);
    assert_eq!(info.entry_pc, 0x40_22b0);
    assert_eq!(info.interp.as_deref(), Some("/lib64/ld-linux-x86-64.so.2"));
    assert_eq!(
        info.needed,
        vec!["libc.so.6".to_string(), "libSDL2-2.0.so.0".to_string()]
    );
    assert!(info.has_gnu_hash);
    assert_eq!(info.rela_plt.len(), 49, "star has 49 .rela.plt entries");
    assert_eq!(info.init_array, vec![0x40_2380]);
    assert_eq!(info.fini_array, vec![0x40_2360]);

    // Verify R_X86_64_COPY for stderr (type 5) is present.
    let copy_rel = info
        .rela_dyn
        .iter()
        .find(|r| r.r_type == chimera_lift::dyn_elf::R_X86_64_COPY)
        .expect("star should contain R_X86_64_COPY for stderr");
    assert_eq!(copy_rel.offset, 0x60_41c0);
    assert_eq!(info.sym_name(copy_rel.sym_idx), "stderr");

    // Verify version stripping on imported symbols.
    let malloc_sym = info
        .syms
        .iter()
        .find(|s| s.name == "malloc")
        .expect("star should import malloc");
    assert_eq!(malloc_sym.version.as_deref(), Some("GLIBC_2.2.5"));
    assert_eq!(malloc_sym.version_lib.as_deref(), Some("libc.so.6"));

    let fprintf_chk_sym = info
        .syms
        .iter()
        .find(|s| s.name == "__fprintf_chk")
        .expect("star should import __fprintf_chk");
    assert_eq!(fprintf_chk_sym.version.as_deref(), Some("GLIBC_2.3.4"));
    assert_eq!(fprintf_chk_sym.version_lib.as_deref(), Some("libc.so.6"));

    // Verify weak undefined symbols are identified.
    let gmon_sym = info
        .syms
        .iter()
        .find(|s| s.name == "__gmon_start__")
        .expect("star should reference weak __gmon_start__");
    assert!(gmon_sym.is_weak());

    // Resolve closure: libc.so.6 and libSDL2-2.0.so.0 are bridged native libraries.
    let resolved = resolve_dyn_closure(&bytes, Some(star_path), &DynLoadConfig::default())
        .expect("resolve_dyn_closure should succeed for star");
    assert!(resolved.guest_libraries.is_empty());
    assert_eq!(
        resolved.bridged_libraries,
        vec!["libc.so.6".to_string(), "libSDL2-2.0.so.0".to_string()]
    );

    // 48 non-weak PLT entries become synthetic SysV stubs; weak __gmon_start__ resolves to 0.
    assert_eq!(resolved.external_stubs.len(), 48);
    assert!(resolved
        .unresolved_weak
        .iter()
        .any(|s| s == "__gmon_start__"));
    for (idx, stub) in resolved.external_stubs.iter().enumerate() {
        assert_eq!(stub.abi, StubAbi::Sysv);
        assert_eq!(
            stub.stub_va,
            LINUX_DYN_STUB_BASE + (idx as u64) * LINUX_DYN_STUB_STRIDE
        );
        assert!(is_linux_stub_va(stub.stub_va));
        assert!(
            !stub.symbol.contains('@'),
            "version suffix not stripped: {}",
            stub.symbol
        );
    }

    // Check libc vs SDL2 library ownership.
    let sdl_init = resolved
        .external_stubs
        .iter()
        .find(|s| s.symbol == "SDL_Init")
        .expect("SDL_Init stub missing");
    assert_eq!(sdl_init.library, "libSDL2-2.0.so.0");
    let start_main = resolved
        .external_stubs
        .iter()
        .find(|s| s.symbol == "__libc_start_main")
        .expect("__libc_start_main stub missing");
    assert_eq!(start_main.library, "libc.so.6");

    // Check __gmon_start__ GOT/PLT slots were patched to 0.
    let gmon_got = resolved
        .image
        .read_bytes(0x60_3ff8, 8)
        .expect("read __gmon_start__ GOT slot");
    assert_eq!(u64::from_le_bytes(gmon_got.try_into().unwrap()), 0);
    let gmon_plt_got = resolved
        .image
        .read_bytes(0x60_4040, 8)
        .expect("read __gmon_start__ GOT.PLT slot");
    assert_eq!(u64::from_le_bytes(gmon_plt_got.try_into().unwrap()), 0);

    // Check R_X86_64_COPY import emitted for stderr.
    assert_eq!(resolved.guest_imports.len(), 1);
    assert_eq!(resolved.guest_imports[0].symbol, "stderr");
    assert_eq!(resolved.guest_imports[0].library, "libc.so.6");
    assert_eq!(resolved.guest_imports[0].guest_va, 0x60_41c0);
    assert_eq!(resolved.guest_imports[0].size, 8);

    // Check init_array preserved.
    assert_eq!(resolved.init_array, vec![0x40_2380]);

    // Verify PLT thunk map recognizes all 48 bridged PLT entries (e.g. SDL_FreeSurface@plt at 0x401160).
    assert_eq!(resolved.plt_stub_map.len(), 48);
    let sdl_free_stub = resolve_plt_thunk_at(&resolved.image, 0x40_1160)
        .expect("SDL_FreeSurface@plt should resolve to synthetic stub");
    assert_eq!(
        resolved
            .stub_map
            .get(&sdl_free_stub)
            .map(|(l, s)| (l.as_str(), s.as_str())),
        Some(("libSDL2-2.0.so.0", "SDL_FreeSurface"))
    );
    assert!(resolve_plt_thunk_at(&resolved.image, 0x40_11b0).is_none()); // weak __gmon_start__ -> 0
    if let Some(dir) = cleanup_dir {
        let _ = fs::remove_dir_all(dir);
    }
}

#[test]
fn resolves_synthetic_guest_shared_library_and_fails_closed_when_missing() {
    let Some((cc, prefix_args)) = find_x86_64_cc() else {
        panic!("expected gcc or zig cc for synthetic x86_64 dynamic ELF test");
    };

    let dir = temp_test_dir("guest_so");
    let lib_c = dir.join("helper.c");
    let app_c = dir.join("app.c");
    let lib_so = dir.join("libhelper.so");
    let app_bin = dir.join("app");

    fs::write(
        &lib_c,
        r#"
int helper_magic = 42;
/* Keep the constructor observable under both GCC and Clang optimization. */
static volatile int helper_ctor_flag = 0;

__attribute__((constructor))
static void helper_init(void) {
    helper_ctor_flag = 7;
}

extern void *malloc(unsigned long);

int helper_compute(int x) {
    return x * 3 + helper_magic + helper_ctor_flag;
}

void *helper_alloc(unsigned long n) {
    return malloc(n);
}

int (*helper_get_fn(void))(int) {
    return &helper_compute;
}
"#,
    )
    .expect("write helper.c");

    fs::write(
        &app_c,
        r#"
extern int helper_magic;
extern int helper_compute(int x);
extern void *helper_alloc(unsigned long n);
extern int (*helper_get_fn(void))(int);

__attribute__((weak)) extern int optional_missing_hook(void);

int main(void) {
    int (*fn)(int) = helper_get_fn();
    void *p = helper_alloc(32);
    int v = fn(helper_magic) + helper_compute(2) + (p != 0 ? 1 : 0);
    if (optional_missing_hook) v += optional_missing_hook();
    return v & 0xff;
}
"#,
    )
    .expect("write app.c");

    let mut cmd_so = Command::new(&cc);
    cmd_so.args(&prefix_args);
    let out_so = cmd_so
        .args([
            "-shared",
            "-fPIC",
            "-O2",
            "-Wl,-soname,libhelper.so",
            "-o",
            lib_so.to_str().unwrap(),
            lib_c.to_str().unwrap(),
        ])
        .output()
        .expect("compile libhelper.so");
    assert!(
        out_so.status.success(),
        "failed to compile libhelper.so: {}",
        String::from_utf8_lossy(&out_so.stderr)
    );

    let mut cmd_app = Command::new(&cc);
    cmd_app.args(&prefix_args);
    let out_app = cmd_app
        .args([
            "-O2",
            "-no-pie",
            "-Wl,-rpath,$ORIGIN",
            app_c.to_str().unwrap(),
            "-L",
            dir.to_str().unwrap(),
            "-Wl,--no-as-needed",
            "-lhelper",
            "-o",
            app_bin.to_str().unwrap(),
        ])
        .output()
        .expect("compile app");
    assert!(
        out_app.status.success(),
        "failed to compile app: {}",
        String::from_utf8_lossy(&out_app.stderr)
    );

    let app_bytes = fs::read(&app_bin).expect("read app");

    // 1. Resolve with search_paths pointing at dir: libhelper.so must relocate into [0x0400_0000, 0x1000_0000).
    let cfg = DynLoadConfig {
        search_paths: vec![dir.clone()],
        ..DynLoadConfig::default()
    };
    let resolved = resolve_dyn_closure(&app_bytes, Some(&app_bin), &cfg)
        .expect("resolve_dyn_closure should succeed with libhelper.so");

    assert_eq!(resolved.guest_libraries.len(), 1);
    let hlib = &resolved.guest_libraries[0];
    assert_eq!(hlib.name, "libhelper.so");
    assert!(hlib.min_va >= GUEST_SO_BASE && hlib.max_va <= GUEST_SO_END);
    assert!(hlib.exported_symbols.contains_key("helper_compute"));
    assert!(hlib.exported_symbols.contains_key("helper_magic"));
    assert!(
        !hlib.init_array.is_empty(),
        "expected helper_init in DT_INIT_ARRAY"
    );
    for &ctor in &hlib.init_array {
        assert!(
            ctor >= hlib.min_va && ctor < hlib.max_va,
            "relocated ctor 0x{ctor:x} outside guest .so bounds [0x{:x}, 0x{:x})",
            hlib.min_va,
            hlib.max_va
        );
    }

    // Weak symbol optional_missing_hook must resolve to 0.
    assert!(resolved
        .unresolved_weak
        .iter()
        .any(|s| s == "optional_missing_hook"));

    // libc.so.6 malloc imported by libhelper.so must receive a synthetic stub in [0x7100_0000, 0x7110_0000).
    assert!(resolved
        .external_stubs
        .iter()
        .any(|s| s.library == "libc.so.6" && s.symbol == "malloc"));

    // Verify app's GOT/PLT slot for helper_compute was patched directly to libhelper.so VA (NOT a native stub!).
    let helper_compute_va = hlib.exported_symbols["helper_compute"];
    let app_info = parse_dyn_elf(&app_bytes).expect("parse app");
    if let Some(rel) = app_info
        .rela_plt
        .iter()
        .chain(app_info.rela_dyn.iter())
        .find(|r| app_info.sym_name(r.sym_idx) == "helper_compute")
    {
        let slot = resolved
            .image
            .read_bytes(rel.offset, 8)
            .expect("read helper_compute GOT slot");
        let patched = u64::from_le_bytes(slot.try_into().unwrap());
        assert_eq!(patched, helper_compute_va);
        assert!(!is_linux_stub_va(patched));
    }

    // Verify app's R_X86_64_COPY relocation for helper_magic copied the initial value 42 from libhelper.so.
    if let Some(copy_rel) = app_info.rela_dyn.iter().find(|r| {
        r.r_type == chimera_lift::dyn_elf::R_X86_64_COPY
            && app_info.sym_name(r.sym_idx) == "helper_magic"
    }) {
        let copied = resolved
            .image
            .read_bytes(copy_rel.offset, 4)
            .expect("read copy-relocated helper_magic");
        assert_eq!(i32::from_le_bytes(copied.try_into().unwrap()), 42);
    }

    // Verify merged image contains executable bytes from libhelper.so.
    assert!(resolved.image.is_executable(helper_compute_va));

    // Verify lookup_exported works on parsed libhelper.so via GNU/SysV hash.
    let so_bytes = fs::read(&lib_so).expect("read libhelper.so");
    let so_info = parse_dyn_elf(&so_bytes).expect("parse libhelper.so");
    assert!(so_info.lookup_exported("helper_compute").is_some());
    assert!(so_info
        .lookup_exported("definitely_absent_symbol")
        .is_none());

    // 2. Fail closed when libhelper.so is removed from search paths and exe_path is omitted.
    fs::remove_file(&lib_so).expect("remove libhelper.so");
    let isolated_dir = temp_test_dir("empty");
    let fail_cfg = DynLoadConfig {
        search_paths: vec![isolated_dir.clone()],
        ..DynLoadConfig::default()
    };
    let err = resolve_dyn_closure(&app_bytes, None, &fail_cfg)
        .expect_err("missing libhelper.so must fail closed");
    match err {
        DynElfError::MissingLibrary { needed, .. } => assert_eq!(needed, "libhelper.so"),
        other => panic!("expected MissingLibrary, got {other:?}"),
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&isolated_dir);
}

#[test]
fn plt_thunk_recognizer_handles_standard_bnd_and_endbr64() {
    let stub_std = LINUX_DYN_STUB_BASE;
    let stub_bnd = LINUX_DYN_STUB_BASE + LINUX_DYN_STUB_STRIDE;
    let stub_cet = LINUX_DYN_STUB_BASE + 2 * LINUX_DYN_STUB_STRIDE;

    let mut code = Vec::new();
    // 0x401000: ff 25 fa 0f 00 00 -> slot 0x402000 (stub_std)
    code.extend_from_slice(&[0xff, 0x25, 0xfa, 0x0f, 0x00, 0x00]);
    code.extend_from_slice(&[0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90]);
    // 0x401010: f2 ff 25 f1 0f 00 00 -> slot 0x402008 (stub_bnd)
    code.extend_from_slice(&[0xf2, 0xff, 0x25, 0xf1, 0x0f, 0x00, 0x00]);
    code.extend_from_slice(&[0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90]);
    // 0x401020: f3 0f 1e fa ff 25 e6 0f 00 00 -> slot 0x402010 (stub_cet)
    code.extend_from_slice(&[0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25, 0xe6, 0x0f, 0x00, 0x00]);

    let mut got = Vec::new();
    got.extend_from_slice(&stub_std.to_le_bytes());
    got.extend_from_slice(&stub_bnd.to_le_bytes());
    got.extend_from_slice(&stub_cet.to_le_bytes());

    let mut stub_map = BTreeMap::new();
    stub_map.insert(stub_std, ("libc.so.6".into(), "puts".into()));
    stub_map.insert(stub_bnd, ("libc.so.6".into(), "malloc".into()));
    stub_map.insert(stub_cet, ("libSDL2-2.0.so.0".into(), "SDL_Init".into()));

    let img = LoadedImage {
        format: BinaryFormat::Elf64X86_64,
        entry_pc: 0x40_1000,
        image_base: 0x40_1000,
        segments: vec![
            Segment {
                vaddr: 0x40_1000,
                memsz: code.len() as u64,
                data: code,
                flags: 5,
            },
            Segment {
                vaddr: 0x40_2000,
                memsz: got.len() as u64,
                data: got,
                flags: 6,
            },
        ],
        imports: Vec::new(),
        stub_map,
        phdr: None,
    };

    let map = resolve_plt_stub_map(&img);
    assert_eq!(map.get(&0x40_1000), Some(&stub_std));
    assert_eq!(map.get(&0x40_1010), Some(&stub_bnd));
    assert_eq!(map.get(&0x40_1020), Some(&stub_cet));
    assert_eq!(map.len(), 3);
    assert!(!is_linux_stub_va(LINUX_DYN_STUB_END));
    assert_eq!(strip_symbol_version("malloc@@GLIBC_2.2.5"), "malloc");
    assert_eq!(
        strip_symbol_version("__fprintf_chk@GLIBC_2.3.4"),
        "__fprintf_chk"
    );
    assert_eq!(strip_symbol_version("SDL_Init"), "SDL_Init");
}

#[test]
fn rejects_invalid_and_non_dynamic_elf() {
    assert!(matches!(
        parse_dyn_elf(b"not an elf"),
        Err(DynElfError::InvalidElf(_))
    ));
    let mut fake_static = vec![0u8; 64 + 56];
    fake_static[0..4].copy_from_slice(b"\x7fELF");
    fake_static[4] = 2; // ELFCLASS64
    fake_static[5] = 1; // ELFDATA2LSB
    fake_static[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    fake_static[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    fake_static[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    fake_static[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    fake_static[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
                                                              // PT_LOAD at offset 0, vaddr 0x400000, filesz 64, memsz 64
    fake_static[64..68].copy_from_slice(&1u32.to_le_bytes());
    fake_static[68..72].copy_from_slice(&5u32.to_le_bytes());
    fake_static[80..88].copy_from_slice(&0x40_0000u64.to_le_bytes());
    fake_static[96..104].copy_from_slice(&64u64.to_le_bytes());
    fake_static[104..112].copy_from_slice(&64u64.to_le_bytes());
    assert!(matches!(
        parse_dyn_elf(&fake_static),
        Err(DynElfError::NotDynamic)
    ));
}

#[test]
fn atlas_m4_resolves_real_cpp_libstdcxx_verdef_unique_and_eh_frame() {
    let libstdcxx = Path::new("/usr/lib/x86_64-linux-gnu/libstdc++.so.6");
    if !libstdcxx.exists() {
        return;
    }
    let bytes = std::fs::read(libstdcxx).expect("read libstdc++.so.6");
    let info = parse_dyn_elf(&bytes).expect("parse libstdc++.so.6");
    assert!(
        info.eh_frame_hdr.is_some(),
        "libstdc++.so.6 must expose PT_GNU_EH_FRAME"
    );
    assert!(
        info.tls_template.is_some(),
        "libstdc++.so.6 must expose PT_TLS"
    );
    let has_verdef_sym = info.syms.iter().any(|s| {
        s.is_defined()
            && s.version
                .as_deref()
                .is_some_and(|v| v.starts_with("GLIBCXX_"))
    });
    assert!(
        has_verdef_sym,
        "DT_VERDEF must populate GLIBCXX_* versions on defined exports"
    );
    let has_gnu_unique = info
        .syms
        .iter()
        .any(|s| s.bind == chimera_lift::dyn_elf::STB_GNU_UNIQUE && s.is_exported());
    assert!(
        has_gnu_unique,
        "STB_GNU_UNIQUE C++ guard/facet exports must be recognized"
    );
}
