//! Integration tests for `pe_loader`: compiles real PE32+ `.exe`/`.dll` binaries
//! with `zig cc -target x86_64-windows-gnu` (including guest DLL imports, base
//! relocations, `.pdata` SEH entries, TLS callbacks, and fail-closed unknown imports).

use chimera_ir::StubAbi;
use chimera_lift::{
    load_pe32_plus, load_pe32_plus_with_dlls, load_pe32_plus_with_options, BinaryFormat, LoadError,
    PeLoadOptions, GUEST_DLL_BASE, GUEST_DLL_END,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

fn scratch_dir(label: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "canopus-pe-test-{label}-{}-{}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn find_zig() -> Option<String> {
    let name = if cfg!(windows) { "zig.exe" } else { "zig" };
    for dir in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
        let candidate = dir.join(name);
        if candidate.is_file()
            && Command::new(&candidate)
                .arg("version")
                .output()
                .is_ok_and(|out| out.status.success())
        {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let cand = format!("{home}/.local/bin/zig");
        if Path::new(&cand).exists() {
            return Some(cand);
        }
    }
    None
}

fn find_win_inc(zig: &str) -> Option<PathBuf> {
    let canon = fs::canonicalize(zig).ok()?;
    for parent in canon.ancestors() {
        let cand = parent.join("lib/libc/include/any-windows-any");
        if cand.join("windows.h").exists() {
            return Some(cand);
        }
    }
    None
}

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../tools/v2/fixtures")
}

fn compile_pe_exe(zig: &str, src: &Path, out: &Path, extra_args: &[&str]) {
    let status = Command::new(zig)
        .args([
            "cc",
            "-target",
            "x86_64-windows-gnu",
            "-O2",
            "-fno-stack-protector",
            "-nostdlib",
        ])
        .args(["-Wl,-e,start", "-Wl,--subsystem,console"])
        .args(extra_args)
        .arg(src)
        .arg("-lkernel32")
        .arg("-o")
        .arg(out)
        .status()
        .expect("invoke zig cc");
    assert!(status.success(), "zig cc failed for {}", src.display());
}

fn compile_pe_dll(zig: &str, src: &Path, out: &Path) {
    let status = Command::new(zig)
        .args([
            "cc",
            "-target",
            "x86_64-windows-gnu",
            "-O2",
            "-shared",
            "-ffreestanding",
            "-fno-stack-protector",
            "-nostdlib",
            "-Wl,-e,DllMain",
        ])
        .arg(src)
        .arg("-o")
        .arg(out)
        .status()
        .expect("invoke zig cc for dll");
    assert!(status.success(), "zig cc dll failed for {}", src.display());
}

#[test]
fn loads_real_pe32_plus_fixtures_and_helper_dll() {
    let Some(zig) = find_zig() else {
        eprintln!("skipping: zig not available");
        return;
    };
    let fx = fixture_dir();
    let dir = scratch_dir("fixtures");

    for name in ["win_fnv1a", "win_crc32_rle", "win_adler32_xtea"] {
        let exe = dir.join(format!("{name}.exe"));
        let mut extra = vec!["-ffreestanding"];
        let inc_storage: String;
        if name == "win_fnv1a" {
            let inc = find_win_inc(&zig).expect("zig any-windows-any include dir");
            inc_storage = inc.to_string_lossy().into_owned();
            extra.push("-isystem");
            extra.push(&inc_storage);
        }
        compile_pe_exe(&zig, &fx.join(format!("{name}.c")), &exe, &extra);
        let raw = fs::read(&exe).unwrap();
        let loaded = load_pe32_plus(&raw).expect("load fixture PE32+");
        assert_eq!(loaded.image.format, BinaryFormat::Pe32PlusX86_64);
        assert!(loaded.image.is_executable(loaded.image.entry_pc));
        assert!(loaded
            .external_stubs
            .iter()
            .all(|s| s.abi == StubAbi::Win64));
        for sym in ["GetStdHandle", "ReadFile", "WriteFile", "ExitProcess"] {
            assert!(
                loaded.external_stubs.iter().any(|s| s.symbol == sym),
                "{name}.exe missing stub {sym}"
            );
        }
        // Verify IAT slot holds the synthetic stub VA.
        for imp in &loaded.image.imports {
            let slot = loaded.image.read_bytes(imp.iat_va, 8).expect("IAT mapped");
            let val = u64::from_le_bytes(slot.try_into().unwrap());
            assert_eq!(val, imp.stub_va);
        }
    }

    // Build win_helper_dll.dll and check export table.
    let dll = dir.join("win_helper_dll.dll");
    compile_pe_dll(&zig, &fx.join("win_helper_dll.c"), &dll);
    let dll_bytes = fs::read(&dll).unwrap();
    let loaded_dll = load_pe32_plus(&dll_bytes).expect("load win_helper_dll.dll");
    let mix_va = loaded_dll
        .find_export("chimera_mix32")
        .expect("chimera_mix32 export");
    assert!(loaded_dll.image.is_executable(mix_va));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn binds_guest_dll_imports_relocations_pdata_and_tls_callbacks() {
    let Some(zig) = find_zig() else {
        eprintln!("skipping: zig not available");
        return;
    };
    let fx = fixture_dir();
    let dir = scratch_dir("dll_tls");

    let dll_path = dir.join("win_helper_dll.dll");
    compile_pe_dll(&zig, &fx.join("win_helper_dll.c"), &dll_path);
    let lib_path = dir.join("win_helper_dll.lib");

    // Probe EXE exercising: guest DLL call + kernel32 imports + .pdata SEH + TLS callback + DIR64 reloc.
    let probe_c = dir.join("probe.c");
    fs::write(
        &probe_c,
        r#"
#include <stdint.h>
typedef void *HANDLE;
typedef uint32_t DWORD;
typedef int BOOL;

__declspec(dllimport) uint32_t chimera_mix32(uint32_t x);
__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD n);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE h, const void *b, DWORD n, DWORD *w, void *o);
__declspec(dllimport) void __stdcall ExitProcess(uint32_t code);

static volatile uint32_t g_tls_ran = 0;

static void __stdcall my_tls_cb(void *hinst, DWORD reason, void *reserved) {
    (void)hinst; (void)reason; (void)reserved;
    g_tls_ran = 1u;
}

typedef void (__stdcall *PIMAGE_TLS_CALLBACK)(void *, DWORD, void *);
typedef struct {
    uint64_t StartAddressOfRawData;
    uint64_t EndAddressOfRawData;
    uint64_t AddressOfIndex;
    uint64_t AddressOfCallBacks;
    uint32_t SizeOfZeroFill;
    uint32_t Characteristics;
} IMAGE_TLS_DIRECTORY64;

static uint32_t tls_index = 0;
static uint8_t tls_raw[16] = {1, 2, 3, 4};
static PIMAGE_TLS_CALLBACK tls_callbacks[2] = { my_tls_cb, 0 };

__attribute__((used, section(".rdata")))
const IMAGE_TLS_DIRECTORY64 _tls_used = {
    (uint64_t)tls_raw,
    (uint64_t)(tls_raw + sizeof(tls_raw)),
    (uint64_t)&tls_index,
    (uint64_t)tls_callbacks,
    0,
    0
};

static const char *g_banner = "OK\n";
static volatile uint64_t g_fn_ptr = (uint64_t)&my_tls_cb;

void start(void) {
    uint32_t m = chimera_mix32(0x12345678u);
    DWORD wr = 0;
    WriteFile(GetStdHandle((DWORD)-11), g_banner, 3, &wr, 0);
    ExitProcess((m ^ g_tls_ran ^ (uint32_t)(g_fn_ptr != 0)) & 0x7Fu);
}
"#,
    )
    .unwrap();

    let exe_path = dir.join("probe.exe");
    let status = Command::new(&zig)
        .args([
            "cc",
            "-target",
            "x86_64-windows-gnu",
            "-O2",
            "-ffreestanding",
            "-fno-stack-protector",
            "-nostdlib",
            "-Wl,-e,start",
            "-Wl,--subsystem,console",
            "-Wl,--dynamicbase",
            "-Wl,--export-all-symbols",
        ])
        .arg(&probe_c)
        .arg(&lib_path)
        .arg("-lkernel32")
        .arg("-o")
        .arg(&exe_path)
        .status()
        .expect("compile probe.exe");
    assert!(status.success(), "probe.exe compile failed");

    let exe_bytes = fs::read(&exe_path).unwrap();
    let dll_bytes = fs::read(&dll_path).unwrap();

    // Load with forced image base to actively apply DIR64 relocations.
    let mut opts = PeLoadOptions {
        forced_image_base: Some(0x0000_0001_5000_0000),
        ..Default::default()
    };
    opts.guest_dll_bytes
        .insert("win_helper_dll.dll".into(), dll_bytes);
    let loaded = load_pe32_plus_with_options(&exe_bytes, &opts).expect("load probe with guest dll");

    // 1. Guest DLL loaded into 0x0400_0000..0x1000_0000 and directly bound (no ExternalStub!).
    assert_eq!(loaded.guest_dlls.len(), 1);
    let helper = &loaded.guest_dlls[0];
    assert!(helper.image_base >= GUEST_DLL_BASE && helper.image_base < GUEST_DLL_END);
    let mix_va = helper.exports["chimera_mix32"].va;
    let mix_imp = loaded
        .image
        .imports
        .iter()
        .find(|i| i.symbol == "chimera_mix32")
        .expect("chimera_mix32 import bound");
    assert_eq!(mix_imp.stub_va, mix_va);
    let iat_bytes = loaded.image.read_bytes(mix_imp.iat_va, 8).unwrap();
    assert_eq!(u64::from_le_bytes(iat_bytes.try_into().unwrap()), mix_va);
    assert!(loaded.image.is_executable(mix_va));
    assert!(!loaded
        .external_stubs
        .iter()
        .any(|s| s.symbol == "chimera_mix32"));

    // 2. Relocations parsed and applied at forced_image_base.
    assert!(
        !loaded.relocations.is_empty(),
        "expected DIR64 relocations in probe.exe"
    );
    assert!(loaded.relocations.iter().any(|r| r.delta != 0));

    // 3. .pdata SEH entries parsed (if emitted by toolchain).
    let seh = loaded.seh_table();
    if !loaded.seh_entries.is_empty() {
        let first = loaded.seh_entries[0];
        assert_eq!(
            seh.lookup(first.begin_rva).unwrap().handler_rva,
            first.handler_rva
        );
    }

    // 4. OS imports emitted as Win64 stubs in 0x7000_0000+.
    assert!(loaded
        .external_stubs
        .iter()
        .any(|s| s.library == "kernel32.dll" && s.symbol == "WriteFile"));

    // 5. TLS callback check (if lld-link populated IMAGE_DIRECTORY_ENTRY_TLS from _tls_used).
    if let Some(tls) = &loaded.tls {
        assert!(!tls.callbacks.is_empty());
        assert!(loaded.init_array.contains(&tls.callbacks[0]));
        assert!(loaded.image.is_executable(tls.callbacks[0]));
    }

    // Also verify the convenience in-memory helper works with default base.
    let loaded_default = load_pe32_plus_with_dlls(
        &exe_bytes,
        &[("WIN_HELPER_DLL.DLL", &fs::read(&dll_path).unwrap())],
    )
    .expect("case-insensitive guest DLL lookup");
    assert_eq!(loaded_default.guest_dlls.len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fails_closed_on_unknown_os_import() {
    let Some(zig) = find_zig() else {
        eprintln!("skipping: zig not available");
        return;
    };
    let dir = scratch_dir("unknown");

    // Export a fake symbol from a throwaway DLL so the EXE actually imports fakeos.dll!NoSuchWin32Func.
    let fake_c = dir.join("fakeos.c");
    fs::write(
        &fake_c,
        "__declspec(dllexport) int NoSuchWin32Func(int x) { return x + 1; }\nint __stdcall DllMain(void *h, unsigned r, void *p){(void)h;(void)r;(void)p;return 1;}\n",
    )
    .unwrap();
    let fake_dll = dir.join("fakeos.dll");
    compile_pe_dll(&zig, &fake_c, &fake_dll);
    let fake_lib = dir.join("fakeos.lib");

    let exe_c = dir.join("bad.c");
    fs::write(
        &exe_c,
        "__declspec(dllimport) int NoSuchWin32Func(int x);\nvoid start(void){ (void)NoSuchWin32Func(1); }\n",
    )
    .unwrap();
    let exe_path = dir.join("bad.exe");
    let status = Command::new(&zig)
        .args([
            "cc",
            "-target",
            "x86_64-windows-gnu",
            "-O2",
            "-ffreestanding",
            "-fno-stack-protector",
            "-nostdlib",
            "-Wl,-e,start",
            "-Wl,--subsystem,console",
        ])
        .arg(&exe_c)
        .arg(&fake_lib)
        .arg("-o")
        .arg(&exe_path)
        .status()
        .expect("compile bad.exe");
    assert!(status.success());

    let raw = fs::read(&exe_path).unwrap();
    let err = load_pe32_plus(&raw).expect_err("unknown OS import must fail closed");
    assert!(
        matches!(err, LoadError::Unsupported(ref msg) if msg.contains("NoSuchWin32Func")),
        "unexpected error: {err:?}"
    );

    // Loading with allow_unknown_os_imports = true succeeds for diagnostics.
    let diag = load_pe32_plus_with_options(
        &raw,
        &PeLoadOptions {
            allow_unknown_os_imports: true,
            ..Default::default()
        },
    )
    .expect("diagnostic opt-in should succeed");
    assert_eq!(diag.external_stubs.len(), 1);
    assert_eq!(diag.external_stubs[0].symbol, "NoSuchWin32Func");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn loads_lua54_pe32_plus_with_all_api_ms_forwarders_when_provided() {
    let lua_path = std::env::var("CANOPUS_LUA_PE_PATH")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .or_else(|| {
            let p = PathBuf::from("/tmp/canopus-win32-probe2/lua-x86.exe");
            p.exists().then_some(p)
        });
    let Some(path) = lua_path else {
        eprintln!("skipping: lua-x86.exe not built (set CANOPUS_LUA_PE_PATH)");
        return;
    };
    let raw = fs::read(&path).expect("read lua-x86.exe");
    let loaded =
        load_pe32_plus(&raw).expect("lua-x86.exe must load fail-closed with zero unknown imports");
    assert_eq!(loaded.image.format, BinaryFormat::Pe32PlusX86_64);
    assert!(loaded.image.is_executable(loaded.image.entry_pc));
    assert!(
        loaded.external_stubs.len() >= 100,
        "expected >=100 Win64 stubs for lua-x86.exe"
    );
    assert!(loaded
        .external_stubs
        .iter()
        .all(|s| s.abi == StubAbi::Win64));
    assert!(loaded
        .external_stubs
        .iter()
        .any(|s| s.library == "ucrtbase.dll" && s.symbol == "__acrt_iob_func"));
    assert!(
        !loaded.seh_entries.is_empty(),
        "expected .pdata SEH entries in lua-x86.exe"
    );
}
