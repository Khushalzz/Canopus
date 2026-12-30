//! Dynamic ELF64 x86-64 parser, ahead-of-time dependency closure resolver,
//! guest-to-guest `.so` relocator, and PLT-to-stub recognizer.
//!
//! Reference design informed by `weizhiao/Relink` (MIT/Apache-2.0): virtual-address
//! mapped `PT_DYNAMIC` parsing, GNU/SysV hash symbol lookup, and structured x86-64
//! relocation planning. Clean-room pure-Rust port targeting Rust 1.88 / edition 2021
//! with zero `unsafe` code (`#![forbid(unsafe_code)]`).

use crate::loader::{BinaryFormat, LoadedImage};
use chimera_ir::{
    ExternalStub, GuestGlobalImport, GuestPluginExport, GuestPluginModule, Segment, StubAbi,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Base VA for Linux dynamic ELF native-bridge stubs (`V25-SHARED-ABI.md`).
pub const LINUX_DYN_STUB_BASE: u64 = 0x7100_0000;
/// Exclusive end VA for Linux dynamic ELF native-bridge stubs.
pub const LINUX_DYN_STUB_END: u64 = 0x7110_0000;
/// Stride between consecutive Linux dynamic bridge stubs.
pub const LINUX_DYN_STUB_STRIDE: u64 = 0x10;

/// Base VA for relocated guest-to-guest `.so` libraries (`V25-SHARED-ABI.md`).
pub const GUEST_SO_BASE: u64 = 0x0400_0000;
/// Exclusive end VA for relocated guest-to-guest `.so` libraries.
pub const GUEST_SO_END: u64 = 0x1000_0000;
/// Alignment between relocated guest `.so` modules (64 KiB covers 16 KiB Android pages).
pub const GUEST_SO_ALIGN: u64 = 0x1_0000;

/// Default base VA for PIE (`ET_DYN`) main executables.
pub const DEFAULT_PIE_BASE: u64 = 0x0040_0000;

/// Canonical native-bridge shared library sonames.
pub const BRIDGED_NATIVE_LIBS: [&str; 9] = [
    "libc.so.6",
    "libm.so.6",
    "libpthread.so.0",
    "libdl.so.2",
    "ld-linux-x86-64.so.2",
    "ld-linux-aarch64.so.1",
    "libSDL2-2.0.so.0",
    "libSDL2_mixer-2.0.so.0",
    "libvulkan.so.1",
];

// ELF64 header constants.
const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const SHN_UNDEF: u16 = 0;

// Program header types.
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_TLS: u32 = 7;
const PT_GNU_EH_FRAME: u32 = 0x6474_e550;

// Dynamic tags.
const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_PLTRELSZ: i64 = 2;
const DT_PLTGOT: i64 = 3;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_RELAENT: i64 = 9;
const DT_STRSZ: i64 = 10;
const DT_SYMENT: i64 = 11;
const DT_INIT: i64 = 12;
const DT_FINI: i64 = 13;
const DT_SONAME: i64 = 14;
const DT_RPATH: i64 = 15;
const DT_PLTREL: i64 = 20;
const DT_JMPREL: i64 = 23;
const DT_INIT_ARRAY: i64 = 25;
const DT_FINI_ARRAY: i64 = 26;
const DT_INIT_ARRAYSZ: i64 = 27;
const DT_FINI_ARRAYSZ: i64 = 28;
const DT_RUNPATH: i64 = 29;
const DT_GNU_HASH: i64 = 0x6fff_fef5;
const DT_VERSYM: i64 = 0x6fff_fff0;
const DT_VERDEF: i64 = 0x6fff_fffc;
const DT_VERDEFNUM: i64 = 0x6fff_fffd;
const DT_VERNEED: i64 = 0x6fff_fffe;
const DT_VERNEEDNUM: i64 = 0x6fff_ffff;

// x86-64 relocation types.
pub const R_X86_64_NONE: u32 = 0;
pub const R_X86_64_64: u32 = 1;
pub const R_X86_64_COPY: u32 = 5;
pub const R_X86_64_GLOB_DAT: u32 = 6;
pub const R_X86_64_JUMP_SLOT: u32 = 7;
pub const R_X86_64_RELATIVE: u32 = 8;
pub const R_X86_64_DTPMOD64: u32 = 16;
pub const R_X86_64_DTPOFF64: u32 = 17;
pub const R_X86_64_TPOFF64: u32 = 18;
pub const R_X86_64_IRELATIVE: u32 = 37;
pub const R_AARCH64_NONE: u32 = 0;
pub const R_AARCH64_ABS64: u32 = 257;
pub const R_AARCH64_COPY: u32 = 1024;
pub const R_AARCH64_GLOB_DAT: u32 = 1025;
pub const R_AARCH64_JUMP_SLOT: u32 = 1026;
pub const R_AARCH64_RELATIVE: u32 = 1027;
pub const R_AARCH64_IRELATIVE: u32 = 1032;

// Symbol binding and type.
pub const STB_LOCAL: u8 = 0;
pub const STB_GLOBAL: u8 = 1;
pub const STB_WEAK: u8 = 2;
pub const STB_GNU_UNIQUE: u8 = 10;
pub const STT_NOTYPE: u8 = 0;
pub const STT_OBJECT: u8 = 1;
pub const STT_FUNC: u8 = 2;
pub const STT_GNU_IFUNC: u8 = 10;

// Safety ceilings against malformed inputs.
const MAX_DYN_ENTRIES: usize = 4096;
const MAX_PHDRS: usize = 256;
const MAX_RELOCS: usize = 131_072;
const MAX_SYMS: usize = 131_072;
const MAX_VER_ENTRIES: usize = 4096;
const MAX_PATCH_SEGMENT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_COPY_SIZE: u64 = 1024 * 1024;

/// Dynamic ELF parsing / linking errors (fail-closed).
#[derive(Debug, Error)]
pub enum DynElfError {
    #[error("invalid ELF binary: {0}")]
    InvalidElf(String),
    #[error("unsupported ELF format or architecture: {0}")]
    Unsupported(String),
    #[error("binary has no PT_DYNAMIC segment (not dynamically linked)")]
    NotDynamic,
    #[error("malformed dynamic table or hash structure: {0}")]
    MalformedDynamic(String),
    #[error("missing required shared library `{needed}` (required by `{required_by}`)")]
    MissingLibrary { needed: String, required_by: String },
    #[error("failed to read shared library `{path}`: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("guest shared library address space exhausted while placing `{library}`")]
    GuestSpaceExhausted { library: String },
    #[error("linux dynamic bridge stub range exhausted while binding `{symbol}`")]
    StubSpaceExhausted { symbol: String },
    #[error("segment VA overlap between modules at [0x{start:x}, 0x{end:x})")]
    SegmentOverlap { start: u64, end: u64 },
    #[error("unresolved non-weak symbol `{symbol}` referenced by `{module}`")]
    UnresolvedSymbol { module: String, symbol: String },
    #[error("unsupported relocation type {r_type} at 0x{offset:x} in `{module}` ({symbol})")]
    UnsupportedRelocation {
        module: String,
        r_type: u32,
        offset: u64,
        symbol: String,
    },
    #[error("relocation target 0x{addr:x} (size {size}) is not mapped writable in `{module}`")]
    UnmappedRelocTarget {
        module: String,
        addr: u64,
        size: usize,
    },
}

/// Configuration for ahead-of-time dynamic closure resolution.
#[derive(Debug, Clone)]
pub struct DynLoadConfig {
    /// Directories searched in order for guest-to-guest `.so` libraries.
    pub search_paths: Vec<PathBuf>,
    /// Sonames handled by the native ARM64 runtime bridge.
    pub bridged_libs: Vec<String>,
    /// Load base for PIE (`ET_DYN`) root executables.
    pub pie_base: u64,
    /// Start VA of the guest-to-guest `.so` arena.
    pub guest_so_base: u64,
    /// Exclusive end VA of the guest-to-guest `.so` arena.
    pub guest_so_end: u64,
    /// Precompiled guest plugin DSOs loaded for runtime `dlopen`/`dlsym`/`dlclose`.
    pub plugin_dsos: Vec<PathBuf>,
}

impl Default for DynLoadConfig {
    fn default() -> Self {
        Self {
            search_paths: Vec::new(),
            bridged_libs: BRIDGED_NATIVE_LIBS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            pie_base: DEFAULT_PIE_BASE,
            guest_so_base: GUEST_SO_BASE,
            guest_so_end: GUEST_SO_END,
            plugin_dsos: Vec::new(),
        }
    }
}

impl DynLoadConfig {
    /// True when `lib_name` is handled by the native ARM64 bridge.
    pub fn is_bridged(&self, lib_name: &str) -> bool {
        self.bridged_libs.iter().any(|b| b == lib_name)
    }
}

/// One parsed ELF64 dynamic symbol entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfDynSym {
    pub index: usize,
    pub raw_name: String,
    /// Symbol name with any `@VERSION` / `@@VERSION` suffix stripped.
    pub name: String,
    /// Optional version requirement from `.gnu.version` / `.gnu.version_r`.
    pub version: Option<String>,
    /// Library soname owning `version` in `DT_VERNEED`, if known.
    pub version_lib: Option<String>,
    /// True when the GNU `.gnu.version` hidden bit (`0x8000`) is set.
    pub version_hidden: bool,
    pub value: u64,
    pub size: u64,
    pub bind: u8,
    pub sym_type: u8,
    pub shndx: u16,
}

impl ElfDynSym {
    /// True if this symbol is defined (not `SHN_UNDEF`).
    pub fn is_defined(&self) -> bool {
        self.shndx != SHN_UNDEF
    }

    /// True if this symbol is exported for dynamic lookup.
    pub fn is_exported(&self) -> bool {
        self.is_defined()
            && (self.bind == STB_GLOBAL || self.bind == STB_WEAK || self.bind == STB_GNU_UNIQUE)
    }

    /// True if this is a weak binding (`STB_WEAK`).
    pub fn is_weak(&self) -> bool {
        self.bind == STB_WEAK
    }
}

/// One parsed ELF64 `RELA` relocation record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfRela {
    pub offset: u64,
    pub r_type: u32,
    pub sym_idx: usize,
    pub addend: i64,
}

/// Parsed dynamic metadata for a single ELF64 x86-64 module.
#[derive(Debug, Clone)]
pub struct DynElfInfo {
    pub e_machine: u16,
    pub is_shared_object: bool,
    pub entry_pc: u64,
    pub interp: Option<String>,
    pub soname: Option<String>,
    pub needed: Vec<String>,
    pub rpath: Option<String>,
    pub runpath: Option<String>,
    pub pltgot_va: Option<u64>,
    pub init_va: Option<u64>,
    pub fini_va: Option<u64>,
    pub init_array_va: Option<u64>,
    pub init_array_sz: u64,
    pub fini_array_va: Option<u64>,
    pub fini_array_sz: u64,
    pub init_array: Vec<u64>,
    pub fini_array: Vec<u64>,
    /// Optional ELF PT_TLS template: (init_bytes, memsz, align).
    pub tls_template: Option<(Vec<u8>, u64, u64)>,
    /// Optional ELF PT_GNU_EH_FRAME header: (relocated_va, memsz).
    pub eh_frame_hdr: Option<(u64, u64)>,
    pub has_gnu_hash: bool,
    pub has_sysv_hash: bool,
    pub syms: Vec<ElfDynSym>,
    pub rela_dyn: Vec<ElfRela>,
    pub rela_plt: Vec<ElfRela>,
    pub segments: Vec<Segment>,
    gnu_hash: Option<GnuHashTable>,
    sysv_hash: Option<SysvHashTable>,
}

impl DynElfInfo {
    /// Look up a defined exported symbol by unversioned name using GNU hash, SysV hash,
    /// or fallback linear scan when neither hash table is present.
    pub fn lookup_exported(&self, name: &str) -> Option<&ElfDynSym> {
        let query = strip_symbol_version(name);
        if let Some(gh) = &self.gnu_hash {
            if let Some(idx) = gh.lookup(&self.syms, query) {
                let sym = self.syms.get(idx)?;
                if sym.is_exported() {
                    return Some(sym);
                }
            }
            return None;
        }
        if let Some(sh) = &self.sysv_hash {
            if let Some(idx) = sh.lookup(&self.syms, query) {
                let sym = self.syms.get(idx)?;
                if sym.is_exported() {
                    return Some(sym);
                }
            }
            return None;
        }
        self.syms
            .iter()
            .find(|s| s.is_exported() && s.name == query)
    }

    /// Return the unversioned symbol name referenced by a relocation index.
    pub fn sym_name(&self, sym_idx: usize) -> &str {
        self.syms
            .get(sym_idx)
            .map(|s| s.name.as_str())
            .unwrap_or("")
    }
}

/// Metadata describing a relocated guest-to-guest `.so` module.
#[derive(Debug, Clone)]
pub struct GuestLibrary {
    pub name: String,
    pub path: PathBuf,
    pub load_bias: u64,
    pub min_va: u64,
    pub max_va: u64,
    pub segments: Vec<Segment>,
    pub init_array: Vec<u64>,
    pub fini_array: Vec<u64>,
    pub eh_frame_hdr: Option<(u64, u64)>,
    pub exported_symbols: BTreeMap<String, u64>,
}

/// Result of ahead-of-time dynamic closure resolution and relocation.
#[derive(Debug, Clone)]
pub struct ResolvedDynClosure {
    /// Combined guest image (root + relocated guest `.so` segments, patched GOT/PLT/data, stub map).
    pub image: LoadedImage,
    /// Parsed dynamic metadata for the root executable (unrelocated VAs as parsed).
    pub root_info: DynElfInfo,
    /// Relocated guest-to-guest `.so` modules in BFS load order.
    pub guest_libraries: Vec<GuestLibrary>,
    /// Bridged native library sonames encountered in the dependency closure.
    pub bridged_libraries: Vec<String>,
    /// Synthetic SysV native-bridge stub declarations for `Program::external_stubs`.
    pub external_stubs: Vec<ExternalStub>,
    /// Global data imports (e.g. `R_X86_64_COPY` for `stderr`) for `Program::guest_imports`.
    pub guest_imports: Vec<GuestGlobalImport>,
    /// Relocated guest constructor pointers (`DT_INIT_ARRAY`), dependencies first.
    pub init_array: Vec<u64>,
    /// Relocated guest destructor pointers (`DT_FINI_ARRAY`).
    pub fini_array: Vec<u64>,
    /// Undefined weak symbols resolved to `0`.
    pub unresolved_weak: Vec<String>,
    /// Map from synthetic stub VA (`0x7100_0000..`) to `(library, symbol)`.
    pub stub_map: BTreeMap<u64, (String, String)>,
    /// Map from PLT thunk guest VA to resolved native-bridge stub VA.
    pub plt_stub_map: BTreeMap<u64, u64>,
    /// Initial Variant-II static TLS thread pointer (`fs_base`), or 0 if no PT_TLS.
    pub initial_fs_base: u64,
    /// AOT-precompiled guest plugin DSOs available to runtime `dlopen`/`dlsym`/`dlclose`.
    pub plugin_modules: Vec<GuestPluginModule>,
}

/// Return true if `va` lies inside `[0x7100_0000, 0x7110_0000)`.
pub fn is_linux_stub_va(va: u64) -> bool {
    (LINUX_DYN_STUB_BASE..LINUX_DYN_STUB_END).contains(&va)
}

/// Return true if `lib_name` is in the canonical bridged native library list.
pub fn is_bridged_native_lib(lib_name: &str) -> bool {
    BRIDGED_NATIVE_LIBS.contains(&lib_name)
}

/// Strip ELF symbol version suffixes (`foo@@GLIBC_2.2.5` or `foo@GLIBC_2.3.4` -> `foo`).
pub fn strip_symbol_version(raw: &str) -> &str {
    match raw.find('@') {
        Some(pos) => &raw[..pos],
        None => raw,
    }
}

/// GNU hash function (`djb2` variant used by `DT_GNU_HASH`).
pub fn gnu_hash(name: &str) -> u32 {
    let mut h: u32 = 5381;
    for b in name.bytes() {
        h = h.wrapping_mul(33).wrapping_add(u32::from(b));
    }
    h
}

/// Traditional SysV ELF hash function (used by `DT_HASH`).
pub fn sysv_hash(name: &str) -> u32 {
    let mut h: u32 = 0;
    for b in name.bytes() {
        h = (h << 4).wrapping_add(u32::from(b));
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

#[derive(Debug, Clone)]
struct GnuHashTable {
    nbucket: u32,
    symbias: u32,
    nshift: u32,
    blooms: Vec<u64>,
    buckets: Vec<u32>,
    chains: Vec<u32>,
}

impl GnuHashTable {
    fn parse(segs: &[Segment], start_va: u64) -> Result<Self, DynElfError> {
        let nbucket = read_u32_va(segs, start_va)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT_GNU_HASH header".into()))?;
        let symbias = read_u32_va(segs, start_va.wrapping_add(4))
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT_GNU_HASH symbias".into()))?;
        let nbloom = read_u32_va(segs, start_va.wrapping_add(8))
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT_GNU_HASH nbloom".into()))?;
        let nshift = read_u32_va(segs, start_va.wrapping_add(12))
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT_GNU_HASH nshift".into()))?;

        if nbloom == 0 || !nbloom.is_power_of_two() {
            return Err(DynElfError::MalformedDynamic(
                "DT_GNU_HASH bloom filter size must be non-zero power of two".into(),
            ));
        }
        if nbucket == 0 {
            return Err(DynElfError::MalformedDynamic(
                "DT_GNU_HASH bucket table is empty".into(),
            ));
        }

        let blooms_va = start_va
            .checked_add(16)
            .ok_or_else(|| DynElfError::MalformedDynamic("DT_GNU_HASH address overflow".into()))?;
        let mut blooms = Vec::with_capacity(nbloom.min(65_536) as usize);
        for i in 0..(nbloom as u64) {
            let va = blooms_va
                .checked_add(i.checked_mul(8).ok_or_else(|| {
                    DynElfError::MalformedDynamic("DT_GNU_HASH bloom overflow".into())
                })?)
                .ok_or_else(|| {
                    DynElfError::MalformedDynamic("DT_GNU_HASH bloom overflow".into())
                })?;
            let w = read_u64_va(segs, va).ok_or_else(|| {
                DynElfError::MalformedDynamic("truncated DT_GNU_HASH bloom array".into())
            })?;
            blooms.push(w);
        }

        let buckets_va = blooms_va
            .checked_add((nbloom as u64).checked_mul(8).ok_or_else(|| {
                DynElfError::MalformedDynamic("DT_GNU_HASH buckets overflow".into())
            })?)
            .ok_or_else(|| DynElfError::MalformedDynamic("DT_GNU_HASH buckets overflow".into()))?;
        let mut buckets = Vec::with_capacity(nbucket.min(65_536) as usize);
        let mut max_bucket: u32 = 0;
        for i in 0..(nbucket as u64) {
            let va = buckets_va
                .checked_add(i.checked_mul(4).ok_or_else(|| {
                    DynElfError::MalformedDynamic("DT_GNU_HASH bucket offset overflow".into())
                })?)
                .ok_or_else(|| {
                    DynElfError::MalformedDynamic("DT_GNU_HASH bucket offset overflow".into())
                })?;
            let b = read_u32_va(segs, va).ok_or_else(|| {
                DynElfError::MalformedDynamic("truncated DT_GNU_HASH buckets array".into())
            })?;
            if b > max_bucket {
                max_bucket = b;
            }
            buckets.push(b);
        }

        let chains_va = buckets_va
            .checked_add((nbucket as u64).checked_mul(4).ok_or_else(|| {
                DynElfError::MalformedDynamic("DT_GNU_HASH chains overflow".into())
            })?)
            .ok_or_else(|| DynElfError::MalformedDynamic("DT_GNU_HASH chains overflow".into()))?;

        let mut chains = Vec::new();
        if max_bucket != 0 {
            if max_bucket < symbias {
                return Err(DynElfError::MalformedDynamic(format!(
                    "DT_GNU_HASH bucket index {max_bucket} precedes symbias {symbias}"
                )));
            }
            let min_chains = (max_bucket - symbias) as usize;
            let mut idx: usize = 0;
            loop {
                if idx >= MAX_SYMS {
                    return Err(DynElfError::MalformedDynamic(
                        "DT_GNU_HASH chain exceeds safety limit".into(),
                    ));
                }
                let va = chains_va
                    .checked_add((idx as u64) * 4)
                    .ok_or_else(|| DynElfError::MalformedDynamic("DT_GNU_HASH overflow".into()))?;
                let c = read_u32_va(segs, va).ok_or_else(|| {
                    DynElfError::MalformedDynamic("truncated DT_GNU_HASH chains".into())
                })?;
                chains.push(c);
                if idx >= min_chains && (c & 1) != 0 {
                    break;
                }
                idx += 1;
            }
        }

        Ok(Self {
            nbucket,
            symbias,
            nshift,
            blooms,
            buckets,
            chains,
        })
    }

    fn max_sym_count(&self) -> usize {
        (self.symbias as usize).saturating_add(self.chains.len())
    }

    fn lookup(&self, syms: &[ElfDynSym], name: &str) -> Option<usize> {
        let hash = gnu_hash(name);
        let word_bits = 64u32;
        let bloom_idx = ((hash / word_bits) as usize) & (self.blooms.len() - 1);
        let filter = self.blooms[bloom_idx];
        let mask1 = 1u64 << (hash % word_bits);
        if (filter & mask1) == 0 {
            return None;
        }
        let mask2 = 1u64 << ((hash >> self.nshift) % word_bits);
        if (filter & mask2) == 0 {
            return None;
        }

        let bucket_idx = (hash % self.nbucket) as usize;
        let chain_start = *self.buckets.get(bucket_idx)? as usize;
        if chain_start == 0 {
            return None;
        }
        let symbias = self.symbias as usize;
        let mut chain_idx = chain_start.checked_sub(symbias)?;
        let mut sym_idx = chain_start;

        loop {
            let chain_hash = *self.chains.get(chain_idx)?;
            if (hash | 1) == (chain_hash | 1) {
                let sym = syms.get(sym_idx)?;
                if sym.name == name {
                    return Some(sym_idx);
                }
            }
            if (chain_hash & 1) != 0 {
                break;
            }
            chain_idx = chain_idx.checked_add(1)?;
            sym_idx = sym_idx.checked_add(1)?;
        }
        None
    }
}

#[derive(Debug, Clone)]
struct SysvHashTable {
    nbucket: u32,
    nchain: u32,
    buckets: Vec<u32>,
    chains: Vec<u32>,
}

impl SysvHashTable {
    fn parse(segs: &[Segment], start_va: u64) -> Result<Self, DynElfError> {
        let nbucket = read_u32_va(segs, start_va)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT_HASH header".into()))?;
        let nchain = read_u32_va(segs, start_va.wrapping_add(4))
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT_HASH nchain".into()))?;
        if nbucket == 0 || nchain > MAX_SYMS as u32 {
            return Err(DynElfError::MalformedDynamic(
                "invalid DT_HASH bucket or chain count".into(),
            ));
        }

        let buckets_va = start_va
            .checked_add(8)
            .ok_or_else(|| DynElfError::MalformedDynamic("DT_HASH overflow".into()))?;
        let mut buckets = Vec::with_capacity(nbucket.min(65_536) as usize);
        for i in 0..(nbucket as u64) {
            let b = read_u32_va(segs, buckets_va + i * 4)
                .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT_HASH buckets".into()))?;
            buckets.push(b);
        }

        let chains_va = buckets_va
            .checked_add((nbucket as u64) * 4)
            .ok_or_else(|| DynElfError::MalformedDynamic("DT_HASH overflow".into()))?;
        let mut chains = Vec::with_capacity(nchain.min(65_536) as usize);
        for i in 0..(nchain as u64) {
            let c = read_u32_va(segs, chains_va + i * 4)
                .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT_HASH chains".into()))?;
            chains.push(c);
        }

        Ok(Self {
            nbucket,
            nchain,
            buckets,
            chains,
        })
    }

    fn max_sym_count(&self) -> usize {
        self.nchain as usize
    }

    fn lookup(&self, syms: &[ElfDynSym], name: &str) -> Option<usize> {
        let hash = sysv_hash(name);
        let mut idx = *self.buckets.get((hash % self.nbucket) as usize)? as usize;
        let mut steps = 0usize;
        while idx != 0 {
            if steps >= self.chains.len() {
                return None;
            }
            let sym = syms.get(idx)?;
            if sym.name == name {
                return Some(idx);
            }
            idx = *self.chains.get(idx)? as usize;
            steps += 1;
        }
        None
    }
}

/// Raw parsed ELF64 module prior to relocation.
struct RawDynModule {
    is_shared_object: bool,
    e_machine: u16,
    e_entry: u64,
    ph_loads: Vec<(u64, u64, u64, u8, Vec<u8>)>, // (p_vaddr, p_memsz, p_align, flags, file_bytes)
    pt_dynamic: Option<(u64, u64)>,              // (p_offset, p_filesz)
    pt_interp: Option<(u64, u64)>,               // (p_offset, p_filesz)
    pt_tls: Option<(Vec<u8>, u64, u64)>,         // (init_bytes, memsz, align)
    pt_eh_frame: Option<(u64, u64)>,             // (vaddr, memsz)
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let s = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let s = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let s = bytes.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_i64_le(bytes: &[u8], off: usize) -> Option<i64> {
    read_u64_le(bytes, off).map(|v| v as i64)
}

fn read_bytes_va(segs: &[Segment], va: u64, len: usize) -> Option<&[u8]> {
    let end_va = va.checked_add(len as u64)?;
    for seg in segs {
        let seg_end = seg.vaddr.checked_add(seg.data.len() as u64)?;
        if va >= seg.vaddr && end_va <= seg_end {
            let off = (va - seg.vaddr) as usize;
            return Some(&seg.data[off..off + len]);
        }
    }
    None
}

fn read_u16_va(segs: &[Segment], va: u64) -> Option<u16> {
    let s = read_bytes_va(segs, va, 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_va(segs: &[Segment], va: u64) -> Option<u32> {
    let s = read_bytes_va(segs, va, 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_va(segs: &[Segment], va: u64) -> Option<u64> {
    let s = read_bytes_va(segs, va, 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_i64_va(segs: &[Segment], va: u64) -> Option<i64> {
    read_u64_va(segs, va).map(|v| v as i64)
}

fn read_cstr_from_slice(slice: &[u8]) -> Result<String, DynElfError> {
    let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    std::str::from_utf8(&slice[..nul])
        .map(|s| s.to_string())
        .map_err(|e| DynElfError::MalformedDynamic(format!("non-UTF-8 string in ELF: {e}")))
}

fn read_strtab_entry(
    segs: &[Segment],
    strtab_va: u64,
    strsz: u64,
    off: u64,
) -> Result<String, DynElfError> {
    if off >= strsz {
        return Err(DynElfError::MalformedDynamic(format!(
            "string table offset 0x{off:x} >= DT_STRSZ 0x{strsz:x}"
        )));
    }
    let avail = (strsz - off) as usize;
    let va = strtab_va
        .checked_add(off)
        .ok_or_else(|| DynElfError::MalformedDynamic("strtab VA overflow".into()))?;
    let bytes = read_bytes_va(segs, va, avail)
        .ok_or_else(|| DynElfError::MalformedDynamic(format!("unmapped strtab VA 0x{va:x}")))?;
    read_cstr_from_slice(bytes)
}

fn ensure_writable_and_write(
    segs: &mut [Segment],
    module: &str,
    addr: u64,
    data: &[u8],
) -> Result<(), DynElfError> {
    let end =
        addr.checked_add(data.len() as u64)
            .ok_or_else(|| DynElfError::UnmappedRelocTarget {
                module: module.into(),
                addr,
                size: data.len(),
            })?;
    for seg in segs {
        let seg_end = seg.vaddr.saturating_add(seg.memsz);
        if addr >= seg.vaddr && end <= seg_end {
            let need = (end - seg.vaddr) as usize;
            if seg.data.len() < need {
                if seg.memsz > MAX_PATCH_SEGMENT_BYTES {
                    return Err(DynElfError::UnmappedRelocTarget {
                        module: module.into(),
                        addr,
                        size: data.len(),
                    });
                }
                seg.data.resize(need, 0);
            }
            let off = (addr - seg.vaddr) as usize;
            seg.data[off..off + data.len()].copy_from_slice(data);
            return Ok(());
        }
    }
    Err(DynElfError::UnmappedRelocTarget {
        module: module.into(),
        addr,
        size: data.len(),
    })
}

fn align_down(v: u64, align: u64) -> u64 {
    if align <= 1 {
        v
    } else {
        v & !(align - 1)
    }
}

fn align_up(v: u64, align: u64) -> Option<u64> {
    if align <= 1 {
        Some(v)
    } else {
        let mask = align - 1;
        v.checked_add(mask).map(|x| x & !mask)
    }
}

fn parse_raw_elf64(bytes: &[u8]) -> Result<RawDynModule, DynElfError> {
    if bytes.len() < 64 || bytes[0..4] != ELF_MAGIC {
        return Err(DynElfError::InvalidElf(
            "missing ELF magic or truncated header".into(),
        ));
    }
    if bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        return Err(DynElfError::Unsupported(
            "expected ELF64 little-endian".into(),
        ));
    }
    let e_type =
        read_u16_le(bytes, 16).ok_or_else(|| DynElfError::InvalidElf("truncated e_type".into()))?;
    let e_machine = read_u16_le(bytes, 18)
        .ok_or_else(|| DynElfError::InvalidElf("truncated e_machine".into()))?;
    if e_machine != EM_X86_64 && e_machine != EM_AARCH64 {
        return Err(DynElfError::Unsupported(format!(
            "expected EM_X86_64 (62) or EM_AARCH64 (183), got {e_machine}"
        )));
    }
    let is_shared_object = match e_type {
        ET_EXEC => false,
        ET_DYN => true,
        other => {
            return Err(DynElfError::Unsupported(format!(
                "expected ET_EXEC or ET_DYN, got e_type={other}"
            )));
        }
    };
    let e_entry = read_u64_le(bytes, 24)
        .ok_or_else(|| DynElfError::InvalidElf("truncated e_entry".into()))?;
    let e_phoff = read_u64_le(bytes, 32)
        .ok_or_else(|| DynElfError::InvalidElf("truncated e_phoff".into()))?;
    let e_phentsize = read_u16_le(bytes, 54)
        .ok_or_else(|| DynElfError::InvalidElf("truncated e_phentsize".into()))?
        as usize;
    let e_phnum = read_u16_le(bytes, 56)
        .ok_or_else(|| DynElfError::InvalidElf("truncated e_phnum".into()))?
        as usize;

    if e_phentsize < 56 || e_phnum > MAX_PHDRS {
        return Err(DynElfError::InvalidElf(
            "invalid program header table geometry".into(),
        ));
    }

    let mut ph_loads = Vec::new();
    let mut pt_dynamic = None;
    let mut pt_interp = None;
    let mut pt_tls = None;
    let mut pt_eh_frame = None;

    for i in 0..e_phnum {
        let off = (e_phoff as usize)
            .checked_add(
                i.checked_mul(e_phentsize)
                    .ok_or_else(|| DynElfError::InvalidElf("phdr offset overflow".into()))?,
            )
            .ok_or_else(|| DynElfError::InvalidElf("phdr offset overflow".into()))?;
        let p_type = read_u32_le(bytes, off)
            .ok_or_else(|| DynElfError::InvalidElf("truncated phdr".into()))?;
        let p_flags = read_u32_le(bytes, off + 4)
            .ok_or_else(|| DynElfError::InvalidElf("truncated phdr".into()))?;
        let p_offset = read_u64_le(bytes, off + 8)
            .ok_or_else(|| DynElfError::InvalidElf("truncated phdr".into()))?;
        let p_vaddr = read_u64_le(bytes, off + 16)
            .ok_or_else(|| DynElfError::InvalidElf("truncated phdr".into()))?;
        let p_filesz = read_u64_le(bytes, off + 32)
            .ok_or_else(|| DynElfError::InvalidElf("truncated phdr".into()))?;
        let p_memsz = read_u64_le(bytes, off + 40)
            .ok_or_else(|| DynElfError::InvalidElf("truncated phdr".into()))?;
        let p_align = read_u64_le(bytes, off + 48)
            .ok_or_else(|| DynElfError::InvalidElf("truncated phdr".into()))?;

        match p_type {
            PT_LOAD if p_memsz > 0 => {
                let fend = p_offset
                    .checked_add(p_filesz)
                    .ok_or_else(|| DynElfError::InvalidElf("PT_LOAD file range overflow".into()))?;
                if fend as usize > bytes.len() {
                    return Err(DynElfError::InvalidElf(format!(
                        "PT_LOAD exceeds file size (0x{fend:x} > 0x{:x})",
                        bytes.len()
                    )));
                }
                let fdata = bytes[p_offset as usize..fend as usize].to_vec();
                ph_loads.push((p_vaddr, p_memsz, p_align, (p_flags & 7) as u8, fdata));
            }
            PT_DYNAMIC => {
                pt_dynamic = Some((p_offset, p_filesz));
            }
            PT_INTERP => {
                pt_interp = Some((p_offset, p_filesz));
            }
            PT_TLS => {
                let fend = p_offset
                    .checked_add(p_filesz)
                    .ok_or_else(|| DynElfError::InvalidElf("PT_TLS file range overflow".into()))?;
                if fend as usize > bytes.len() {
                    return Err(DynElfError::InvalidElf("PT_TLS exceeds file size".into()));
                }
                let tdata = bytes[p_offset as usize..fend as usize].to_vec();
                pt_tls = Some((tdata, p_memsz, p_align.max(1)));
            }
            PT_GNU_EH_FRAME => {
                pt_eh_frame = Some((p_vaddr, p_memsz));
            }
            _ => {}
        }
    }

    if ph_loads.is_empty() {
        return Err(DynElfError::InvalidElf(
            "ELF has no PT_LOAD segments".into(),
        ));
    }

    Ok(RawDynModule {
        is_shared_object,
        e_machine,
        e_entry,
        ph_loads,
        pt_dynamic,
        pt_interp,
        pt_tls,
        pt_eh_frame,
    })
}

fn parse_rela_table(
    segs: &[Segment],
    table_va: u64,
    table_sz: u64,
    ent_sz: u64,
) -> Result<Vec<ElfRela>, DynElfError> {
    if table_sz == 0 {
        return Ok(Vec::new());
    }
    if ent_sz != 24 || !table_sz.is_multiple_of(ent_sz) {
        return Err(DynElfError::MalformedDynamic(format!(
            "invalid RELA table geometry (size={table_sz}, ent={ent_sz})"
        )));
    }
    let count = (table_sz / ent_sz) as usize;
    if count > MAX_RELOCS {
        return Err(DynElfError::MalformedDynamic(
            "RELA table exceeds safety limit".into(),
        ));
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let va = table_va
            .checked_add((i as u64) * 24)
            .ok_or_else(|| DynElfError::MalformedDynamic("RELA VA overflow".into()))?;
        let offset = read_u64_va(segs, va)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated RELA offset".into()))?;
        let info = read_u64_va(segs, va + 8)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated RELA info".into()))?;
        let addend = read_i64_va(segs, va + 16)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated RELA addend".into()))?;
        out.push(ElfRela {
            offset,
            r_type: (info & 0xffff_ffff) as u32,
            sym_idx: (info >> 32) as usize,
            addend,
        });
    }
    Ok(out)
}

fn parse_verneed_map(
    segs: &[Segment],
    verneed_va: u64,
    verneed_num: u64,
    strtab_va: u64,
    strsz: u64,
) -> Result<BTreeMap<u16, (String, String)>, DynElfError> {
    let mut map = BTreeMap::new();
    let mut cur = verneed_va;
    let mut total_aux = 0usize;
    for i in 0..verneed_num {
        if i as usize >= MAX_VER_ENTRIES {
            break;
        }
        let vn_cnt = read_u16_va(segs, cur + 2)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT_VERNEED entry".into()))?;
        let vn_file = read_u32_va(segs, cur + 4)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT_VERNEED file".into()))?;
        let vn_aux = read_u32_va(segs, cur + 8)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT_VERNEED aux".into()))?;
        let vn_next = read_u32_va(segs, cur + 12)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT_VERNEED next".into()))?;
        let lib_name = read_strtab_entry(segs, strtab_va, strsz, u64::from(vn_file))?;

        let mut aux_cur = cur
            .checked_add(u64::from(vn_aux))
            .ok_or_else(|| DynElfError::MalformedDynamic("DT_VERNEED aux overflow".into()))?;
        for _ in 0..vn_cnt {
            if total_aux >= MAX_VER_ENTRIES {
                return Err(DynElfError::MalformedDynamic(
                    "DT_VERNEED aux entries exceed safety limit".into(),
                ));
            }
            total_aux += 1;
            let vna_other = read_u16_va(segs, aux_cur + 6)
                .ok_or_else(|| DynElfError::MalformedDynamic("truncated Vernaux entry".into()))?;
            let vna_name = read_u32_va(segs, aux_cur + 8)
                .ok_or_else(|| DynElfError::MalformedDynamic("truncated Vernaux name".into()))?;
            let vna_next = read_u32_va(segs, aux_cur + 12)
                .ok_or_else(|| DynElfError::MalformedDynamic("truncated Vernaux next".into()))?;
            let ver_name = read_strtab_entry(segs, strtab_va, strsz, u64::from(vna_name))?;
            map.insert(vna_other & 0x7fff, (lib_name.clone(), ver_name));
            if vna_next == 0 {
                break;
            }
            aux_cur = aux_cur
                .checked_add(u64::from(vna_next))
                .ok_or_else(|| DynElfError::MalformedDynamic("Vernaux next overflow".into()))?;
        }
        if vn_next == 0 {
            break;
        }
        cur = cur
            .checked_add(u64::from(vn_next))
            .ok_or_else(|| DynElfError::MalformedDynamic("DT_VERNEED next overflow".into()))?;
    }
    Ok(map)
}

fn parse_verdef_map(
    segs: &[Segment],
    verdef_va: u64,
    verdef_num: u64,
    strtab_va: u64,
    strsz: u64,
) -> Result<BTreeMap<u16, String>, DynElfError> {
    let mut map = BTreeMap::new();
    let mut cur = verdef_va;
    for i in 0..verdef_num {
        if i as usize >= MAX_VER_ENTRIES {
            break;
        }
        let vd_ndx = read_u16_va(segs, cur + 4)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT_VERDEF ndx".into()))?;
        let vd_cnt = read_u16_va(segs, cur + 6)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT_VERDEF cnt".into()))?;
        let vd_aux = read_u32_va(segs, cur + 12)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT_VERDEF aux".into()))?;
        let vd_next = read_u32_va(segs, cur + 16)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT_VERDEF next".into()))?;
        if vd_cnt > 0 {
            let aux_va = cur
                .checked_add(u64::from(vd_aux))
                .ok_or_else(|| DynElfError::MalformedDynamic("DT_VERDEF aux overflow".into()))?;
            let vda_name = read_u32_va(segs, aux_va)
                .ok_or_else(|| DynElfError::MalformedDynamic("truncated Verdaux name".into()))?;
            let ver_name = read_strtab_entry(segs, strtab_va, strsz, u64::from(vda_name))?;
            map.insert(vd_ndx & 0x7fff, ver_name);
        }
        if vd_next == 0 {
            break;
        }
        cur = cur
            .checked_add(u64::from(vd_next))
            .ok_or_else(|| DynElfError::MalformedDynamic("DT_VERDEF next overflow".into()))?;
    }
    Ok(map)
}

fn read_ptr_array(segs: &[Segment], array_va: u64, array_sz: u64) -> Result<Vec<u64>, DynElfError> {
    if array_sz == 0 {
        return Ok(Vec::new());
    }
    if array_sz % 8 != 0 {
        return Err(DynElfError::MalformedDynamic(format!(
            "pointer array size 0x{array_sz:x} is not 8-byte aligned"
        )));
    }
    let count = (array_sz / 8) as usize;
    if count > MAX_DYN_ENTRIES {
        return Err(DynElfError::MalformedDynamic(
            "init/fini array exceeds safety limit".into(),
        ));
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let va = array_va
            .checked_add((i as u64) * 8)
            .ok_or_else(|| DynElfError::MalformedDynamic("init/fini array VA overflow".into()))?;
        let ptr = read_u64_va(segs, va)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated init/fini array".into()))?;
        if ptr != 0 && ptr != u64::MAX {
            out.push(ptr);
        }
    }
    Ok(out)
}

fn parse_dyn_info_with_bias(
    bytes: &[u8],
    raw: &RawDynModule,
    load_bias: u64,
) -> Result<DynElfInfo, DynElfError> {
    let (dyn_off, dyn_sz) = raw.pt_dynamic.ok_or(DynElfError::NotDynamic)?;
    let dyn_end = dyn_off
        .checked_add(dyn_sz)
        .ok_or_else(|| DynElfError::MalformedDynamic("PT_DYNAMIC overflow".into()))?;
    if dyn_end as usize > bytes.len() || dyn_sz % 16 != 0 {
        return Err(DynElfError::MalformedDynamic(
            "invalid PT_DYNAMIC bounds".into(),
        ));
    }

    let interp = if let Some((ioff, isz)) = raw.pt_interp {
        let iend = ioff
            .checked_add(isz)
            .ok_or_else(|| DynElfError::MalformedDynamic("PT_INTERP overflow".into()))?;
        if iend as usize > bytes.len() {
            return Err(DynElfError::MalformedDynamic(
                "PT_INTERP out of bounds".into(),
            ));
        }
        Some(read_cstr_from_slice(&bytes[ioff as usize..iend as usize])?)
    } else {
        None
    };

    let segments: Vec<Segment> = raw
        .ph_loads
        .iter()
        .map(|(vaddr, memsz, _, flags, data)| Segment {
            vaddr: vaddr.wrapping_add(load_bias),
            data: data.clone(),
            memsz: *memsz,
            flags: *flags,
        })
        .collect();

    let dyn_count = (dyn_sz / 16) as usize;
    if dyn_count > MAX_DYN_ENTRIES {
        return Err(DynElfError::MalformedDynamic(
            "too many DT_* entries".into(),
        ));
    }

    let mut needed_offs = Vec::new();
    let mut soname_off = None;
    let mut rpath_off = None;
    let mut runpath_off = None;
    let mut strtab_va = None;
    let mut strsz = None;
    let mut symtab_va = None;
    let mut syment = 24u64;
    let mut rela_va = None;
    let mut rela_sz = 0u64;
    let mut rela_ent = 24u64;
    let mut jmprel_va = None;
    let mut pltrel_sz = 0u64;
    let mut pltrel_type = None;
    let mut pltgot_va = None;
    let mut init_va = None;
    let mut fini_va = None;
    let mut init_array_va = None;
    let mut init_array_sz = 0u64;
    let mut fini_array_va = None;
    let mut fini_array_sz = 0u64;
    let mut gnu_hash_va = None;
    let mut sysv_hash_va = None;
    let mut versym_va = None;
    let mut verneed_va = None;
    let mut verneed_num = 0u64;
    let mut verdef_va = None;
    let mut verdef_num = 0u64;

    let bias_va = |v: u64| v.wrapping_add(load_bias);

    for i in 0..dyn_count {
        let off = dyn_off as usize + i * 16;
        let tag = read_i64_le(bytes, off)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT tag".into()))?;
        let val = read_u64_le(bytes, off + 8)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated DT val".into()))?;
        match tag {
            DT_NULL => break,
            DT_NEEDED => needed_offs.push(val),
            DT_SONAME => soname_off = Some(val),
            DT_RPATH => rpath_off = Some(val),
            DT_RUNPATH => runpath_off = Some(val),
            DT_STRTAB => strtab_va = Some(bias_va(val)),
            DT_STRSZ => strsz = Some(val),
            DT_SYMTAB => symtab_va = Some(bias_va(val)),
            DT_SYMENT => syment = val,
            DT_RELA => rela_va = Some(bias_va(val)),
            DT_RELASZ => rela_sz = val,
            DT_RELAENT => rela_ent = val,
            DT_JMPREL => jmprel_va = Some(bias_va(val)),
            DT_PLTRELSZ => pltrel_sz = val,
            DT_PLTREL => pltrel_type = Some(val as i64),
            DT_PLTGOT => pltgot_va = Some(bias_va(val)),
            DT_INIT => init_va = Some(bias_va(val)),
            DT_FINI => fini_va = Some(bias_va(val)),
            DT_INIT_ARRAY => init_array_va = Some(bias_va(val)),
            DT_INIT_ARRAYSZ => init_array_sz = val,
            DT_FINI_ARRAY => fini_array_va = Some(bias_va(val)),
            DT_FINI_ARRAYSZ => fini_array_sz = val,
            DT_GNU_HASH => gnu_hash_va = Some(bias_va(val)),
            DT_HASH => sysv_hash_va = Some(bias_va(val)),
            DT_VERSYM => versym_va = Some(bias_va(val)),
            DT_VERNEED => verneed_va = Some(bias_va(val)),
            DT_VERNEEDNUM => verneed_num = val,
            DT_VERDEF => verdef_va = Some(bias_va(val)),
            DT_VERDEFNUM => verdef_num = val,
            _ => {}
        }
    }

    let strtab_va =
        strtab_va.ok_or_else(|| DynElfError::MalformedDynamic("missing DT_STRTAB".into()))?;
    let strsz = strsz.ok_or_else(|| DynElfError::MalformedDynamic("missing DT_STRSZ".into()))?;
    let symtab_va =
        symtab_va.ok_or_else(|| DynElfError::MalformedDynamic("missing DT_SYMTAB".into()))?;
    if syment != 24 {
        return Err(DynElfError::MalformedDynamic(format!(
            "expected DT_SYMENT=24 for ELF64, got {syment}"
        )));
    }

    let mut needed = Vec::with_capacity(needed_offs.len());
    for off in needed_offs {
        needed.push(read_strtab_entry(&segments, strtab_va, strsz, off)?);
    }
    let soname = match soname_off {
        Some(off) => Some(read_strtab_entry(&segments, strtab_va, strsz, off)?),
        None => None,
    };
    let rpath = match rpath_off {
        Some(off) => Some(read_strtab_entry(&segments, strtab_va, strsz, off)?),
        None => None,
    };
    let runpath = match runpath_off {
        Some(off) => Some(read_strtab_entry(&segments, strtab_va, strsz, off)?),
        None => None,
    };

    let rela_dyn = match rela_va {
        Some(va) => parse_rela_table(&segments, va, rela_sz, rela_ent)?,
        None => Vec::new(),
    };
    let rela_plt = match jmprel_va {
        Some(va) if pltrel_sz > 0 => {
            if let Some(pt) = pltrel_type {
                if pt != DT_RELA {
                    return Err(DynElfError::MalformedDynamic(format!(
                        "expected DT_PLTREL=DT_RELA (7), got {pt}"
                    )));
                }
            }
            parse_rela_table(&segments, va, pltrel_sz, 24)?
        }
        _ => Vec::new(),
    };

    let gnu_hash = match gnu_hash_va {
        Some(va) => Some(GnuHashTable::parse(&segments, va)?),
        None => None,
    };
    let sysv_hash = match sysv_hash_va {
        Some(va) => Some(SysvHashTable::parse(&segments, va)?),
        None => None,
    };

    let mut sym_count = 0usize;
    if let Some(gh) = &gnu_hash {
        sym_count = sym_count.max(gh.max_sym_count());
    }
    if let Some(sh) = &sysv_hash {
        sym_count = sym_count.max(sh.max_sym_count());
    }
    for r in rela_dyn.iter().chain(rela_plt.iter()) {
        if r.sym_idx != 0 {
            sym_count = sym_count.max(r.sym_idx + 1);
        }
    }
    if sym_count == 0 && strtab_va > symtab_va {
        let diff = (strtab_va - symtab_va) / 24;
        sym_count = (diff as usize).min(MAX_SYMS);
    }
    if sym_count > MAX_SYMS {
        return Err(DynElfError::MalformedDynamic(
            "dynsym count exceeds safety limit".into(),
        ));
    }

    let verneed_map = match (verneed_va, verneed_num) {
        (Some(va), n) if n > 0 => parse_verneed_map(&segments, va, n, strtab_va, strsz)?,
        _ => BTreeMap::new(),
    };
    let verdef_map = match (verdef_va, verdef_num) {
        (Some(va), n) if n > 0 => parse_verdef_map(&segments, va, n, strtab_va, strsz)?,
        _ => BTreeMap::new(),
    };

    let mut syms = Vec::with_capacity(sym_count);
    for idx in 0..sym_count {
        let va = symtab_va
            .checked_add((idx as u64) * 24)
            .ok_or_else(|| DynElfError::MalformedDynamic("DT_SYMTAB VA overflow".into()))?;
        let st_name = read_u32_va(&segments, va)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated Elf64_Sym".into()))?;
        let st_info = read_bytes_va(&segments, va + 4, 1)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated Elf64_Sym".into()))?[0];
        let st_shndx = read_u16_va(&segments, va + 6)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated Elf64_Sym".into()))?;
        let st_value = read_u64_va(&segments, va + 8)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated Elf64_Sym".into()))?;
        let st_size = read_u64_va(&segments, va + 16)
            .ok_or_else(|| DynElfError::MalformedDynamic("truncated Elf64_Sym".into()))?;

        let raw_name = if st_name == 0 {
            String::new()
        } else {
            read_strtab_entry(&segments, strtab_va, strsz, u64::from(st_name))?
        };
        let name = strip_symbol_version(&raw_name).to_string();

        let (version, version_lib, version_hidden) = if let Some(vs_va) = versym_va {
            if let Some(raw_ver) = read_u16_va(&segments, vs_va + (idx as u64) * 2) {
                let ver_idx = raw_ver & 0x7fff;
                let hidden = (raw_ver & 0x8000) != 0;
                if st_shndx != SHN_UNDEF {
                    if let Some(ver) = verdef_map.get(&ver_idx) {
                        (Some(ver.clone()), soname.clone(), hidden)
                    } else {
                        (None, None, hidden)
                    }
                } else if let Some((lib, ver)) = verneed_map.get(&ver_idx) {
                    (Some(ver.clone()), Some(lib.clone()), hidden)
                } else {
                    (None, None, hidden)
                }
            } else {
                (None, None, false)
            }
        } else {
            (None, None, false)
        };

        syms.push(ElfDynSym {
            index: idx,
            raw_name,
            name,
            version,
            version_lib,
            version_hidden,
            value: st_value,
            size: st_size,
            bind: st_info >> 4,
            sym_type: st_info & 0x0f,
            shndx: st_shndx,
        });
    }

    let init_array = match init_array_va {
        Some(va) => read_ptr_array(&segments, va, init_array_sz)?,
        None => Vec::new(),
    };
    let fini_array = match fini_array_va {
        Some(va) => read_ptr_array(&segments, va, fini_array_sz)?,
        None => Vec::new(),
    };

    Ok(DynElfInfo {
        is_shared_object: raw.is_shared_object,
        e_machine: raw.e_machine,
        entry_pc: raw.e_entry.wrapping_add(load_bias),
        interp,
        soname,
        needed,
        rpath,
        runpath,
        pltgot_va,
        init_va,
        fini_va,
        init_array_va,
        init_array_sz,
        fini_array_va,
        fini_array_sz,
        init_array,
        fini_array,
        tls_template: raw.pt_tls.clone(),
        eh_frame_hdr: raw.pt_eh_frame.map(|(v, sz)| (bias_va(v), sz)),
        has_gnu_hash: gnu_hash.is_some(),
        has_sysv_hash: sysv_hash.is_some(),
        syms,
        rela_dyn,
        rela_plt,
        segments,
        gnu_hash,
        sysv_hash,
    })
}

/// Parse `PT_DYNAMIC`, `PT_INTERP`, symbol/hash/version tables, relocations, and init/fini arrays
/// from an ELF64 x86-64 dynamic executable or shared object.
pub fn parse_dyn_elf(bytes: &[u8]) -> Result<DynElfInfo, DynElfError> {
    let raw = parse_raw_elf64(bytes)?;
    parse_dyn_info_with_bias(bytes, &raw, 0)
}

fn module_va_span(raw: &RawDynModule) -> Result<(u64, u64), DynElfError> {
    let mut min_va = u64::MAX;
    let mut max_va = 0u64;
    for (vaddr, memsz, align, _, _) in &raw.ph_loads {
        let a = (*align).max(0x1000);
        let lo = align_down(*vaddr, a.min(GUEST_SO_ALIGN));
        let hi = vaddr
            .checked_add(*memsz)
            .ok_or_else(|| DynElfError::InvalidElf("PT_LOAD VA end overflow".into()))?;
        let hi = align_up(hi, GUEST_SO_ALIGN)
            .ok_or_else(|| DynElfError::InvalidElf("PT_LOAD alignment overflow".into()))?;
        min_va = min_va.min(lo);
        max_va = max_va.max(hi);
    }
    if min_va >= max_va {
        return Err(DynElfError::InvalidElf("empty PT_LOAD span".into()));
    }
    Ok((min_va, max_va))
}

fn expand_search_paths(
    cfg_paths: &[PathBuf],
    exe_dir: Option<&Path>,
    rpath: Option<&str>,
    runpath: Option<&str>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    for p in cfg_paths {
        push_unique(p.clone());
    }
    for raw_list in [runpath, rpath].into_iter().flatten() {
        for part in raw_list.split(':') {
            if part.is_empty() {
                continue;
            }
            if part.contains("$ORIGIN") {
                if let Some(dir) = exe_dir {
                    push_unique(PathBuf::from(
                        part.replace("$ORIGIN", &dir.to_string_lossy()),
                    ));
                }
            } else {
                push_unique(PathBuf::from(part));
            }
        }
    }
    if let Some(dir) = exe_dir {
        push_unique(dir.to_path_buf());
    }
    out
}

fn infer_bridged_library(sym: &ElfDynSym, bridged_needed: &[String]) -> String {
    if let Some(vlib) = &sym.version_lib {
        if bridged_needed.iter().any(|b| b == vlib) {
            return vlib.clone();
        }
    }
    let name = sym.name.as_str();
    let pick = |target: &str| -> Option<String> {
        bridged_needed
            .iter()
            .find(|b| b.as_str() == target)
            .cloned()
    };
    if name.starts_with("SDL_") {
        if let Some(l) = pick("libSDL2-2.0.so.0") {
            return l;
        }
    }
    if name.starts_with("Mix_") {
        if let Some(l) = pick("libSDL2_mixer-2.0.so.0") {
            return l;
        }
    }
    if name.starts_with("vk") {
        if let Some(l) = pick("libvulkan.so.1") {
            return l;
        }
    }
    if name.starts_with("pthread_") {
        if let Some(l) = pick("libpthread.so.0") {
            return l;
        }
    }
    if matches!(
        name,
        "dlopen" | "dlsym" | "dlvsym" | "dlclose" | "dlerror" | "dladdr"
    ) {
        if let Some(l) = pick("libdl.so.2") {
            return l;
        }
    }
    if matches!(
        name,
        "sin"
            | "cos"
            | "tan"
            | "asin"
            | "acos"
            | "atan"
            | "atan2"
            | "sqrt"
            | "pow"
            | "floor"
            | "ceil"
            | "fabs"
            | "fmod"
            | "log"
            | "log10"
            | "exp"
            | "round"
            | "sinf"
            | "cosf"
            | "tanf"
            | "sqrtf"
            | "powf"
            | "floorf"
            | "ceilf"
            | "fabsf"
    ) {
        if let Some(l) = pick("libm.so.6") {
            return l;
        }
    }
    if sym.version_lib.is_none() {
        if let Some(custom) = bridged_needed
            .iter()
            .find(|b| !is_bridged_native_lib(b.as_str()))
        {
            return custom.clone();
        }
    }
    if let Some(l) = pick("libc.so.6") {
        return l;
    }
    bridged_needed
        .first()
        .cloned()
        .unwrap_or_else(|| "libc.so.6".to_string())
}

fn infer_stub_signature(symbol: &str) -> (u8, u8, bool) {
    match symbol {
        "__libc_start_main" => (7, 0, false),
        "exit"
        | "_exit"
        | "srand"
        | "time"
        | "localtime"
        | "asctime"
        | "strlen"
        | "puts"
        | "putchar"
        | "fclose"
        | "malloc"
        | "free"
        | "SDL_Init"
        | "SDL_Delay"
        | "SDL_ShowCursor"
        | "SDL_FreeSurface"
        | "SDL_DestroyTexture"
        | "SDL_DestroyRenderer"
        | "SDL_DestroyWindow"
        | "SDL_RenderClear"
        | "SDL_RenderPresent"
        | "SDL_PollEvent"
        | "SDL_GetKeyboardState"
        | "SDL_free"
        | "SDL_LoadBMP_RW" => (1, 0, false),
        "rand" | "SDL_GetTicks" | "SDL_GetError" | "SDL_GetBasePath" | "SDL_PumpEvents"
        | "SDL_Quit" | "__errno_location" => (0, 0, false),
        "calloc"
        | "realloc"
        | "strcmp"
        | "strcpy"
        | "fopen"
        | "SDL_RWFromFile"
        | "SDL_SetWindowIcon"
        | "SDL_SetHint"
        | "SDL_GL_SetAttribute"
        | "SDL_RenderFillRect"
        | "SDL_CreateTextureFromSurface" => (2, 0, false),
        "strncpy"
        | "strncmp"
        | "memcpy"
        | "memmove"
        | "memset"
        | "__strcpy_chk"
        | "__strcat_chk"
        | "freopen"
        | "SDL_CreateRenderer"
        | "SDL_RenderSetLogicalSize"
        | "SDL_SetColorKey" => (3, 0, false),
        "fwrite" | "fread" | "qsort" | "SDL_MapRGB" => (4, 0, false),
        "SDL_SetRenderDrawColor" | "__snprintf_chk" => (5, 0, false),
        "SDL_CreateWindow" => (6, 0, false),
        "SDL_RenderCopyEx" => (7, 1, false),
        "sin" | "cos" | "tan" | "sqrt" | "floor" | "ceil" => (0, 1, true),
        "pow" => (0, 2, true),
        _ => (6, 0, false),
    }
}

struct LoadedModuleWork {
    name: String,
    path: Option<PathBuf>,
    load_bias: u64,
    min_va: u64,
    max_va: u64,
    info: DynElfInfo,
    is_plugin: bool,
}

#[derive(Clone, Copy)]
struct ExportedDef {
    va: u64,
    bind: u8,
}

fn check_no_segment_overlap(segs: &[Segment]) -> Result<(), DynElfError> {
    let mut ranges: Vec<(u64, u64)> = segs
        .iter()
        .filter(|s| s.memsz > 0)
        .map(|s| (s.vaddr, s.vaddr.saturating_add(s.memsz)))
        .collect();
    ranges.sort_unstable();
    for pair in ranges.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(DynElfError::SegmentOverlap {
                start: pair[1].0,
                end: pair[0].1.min(pair[1].1),
            });
        }
    }
    Ok(())
}

/// Resolve an ELF64 x86-64 dynamic executable's full dependency closure ahead of time.
///
/// - Bridged native libraries receive synthetic SysV stubs in `[0x7100_0000, 0x7110_0000)`.
/// - Guest-to-guest `.so` libraries found in `cfg.search_paths` (plus `DT_RUNPATH`/`DT_RPATH`
///   and `exe_dir`) are relocated into `[cfg.guest_so_base, cfg.guest_so_end)` and merged so
///   their machine code is lifted & recompiled alongside the executable.
/// - Missing non-bridged libraries, unresolved strong symbols, overlaps, and unsupported
///   relocations fail closed with `DynElfError`.
pub fn resolve_dyn_closure(
    root_bytes: &[u8],
    exe_path: Option<&Path>,
    cfg: &DynLoadConfig,
) -> Result<ResolvedDynClosure, DynElfError> {
    let raw_root = parse_raw_elf64(root_bytes)?;
    let root_info_unreloc = parse_dyn_info_with_bias(root_bytes, &raw_root, 0)?;

    let root_bias = if raw_root.is_shared_object {
        let (min_va, _) = module_va_span(&raw_root)?;
        cfg.pie_base.wrapping_sub(min_va)
    } else {
        0
    };
    let root_info = parse_dyn_info_with_bias(root_bytes, &raw_root, root_bias)?;
    let (root_min_raw, root_max_raw) = module_va_span(&raw_root)?;
    let root_min = root_min_raw.wrapping_add(root_bias);
    let root_max = root_max_raw.wrapping_add(root_bias);

    let root_name = exe_path
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "<main>".to_string());
    let exe_dir = exe_path.and_then(|p| p.parent());

    let mut modules: Vec<LoadedModuleWork> = vec![LoadedModuleWork {
        name: root_name.clone(),
        path: exe_path.map(Path::to_path_buf),
        load_bias: root_bias,
        min_va: root_min,
        max_va: root_max,
        info: root_info,
        is_plugin: false,
    }];

    let mut bridged_libraries: Vec<String> = Vec::new();
    let mut bridged_set: BTreeSet<String> = BTreeSet::new();
    let mut loaded_guest_set: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<(String, String, Vec<PathBuf>)> = VecDeque::new();

    let root_search = expand_search_paths(
        &cfg.search_paths,
        exe_dir,
        modules[0].info.rpath.as_deref(),
        modules[0].info.runpath.as_deref(),
    );
    for dep in &modules[0].info.needed {
        queue.push_back((dep.clone(), root_name.clone(), root_search.clone()));
    }

    let mut next_guest_va = align_up(cfg.guest_so_base, GUEST_SO_ALIGN).ok_or_else(|| {
        DynElfError::GuestSpaceExhausted {
            library: root_name.clone(),
        }
    })?;

    while let Some((needed, required_by, search_dirs)) = queue.pop_front() {
        if cfg.is_bridged(&needed) {
            if bridged_set.insert(needed.clone()) {
                bridged_libraries.push(needed);
            }
            continue;
        }
        if loaded_guest_set.contains(&needed) {
            continue;
        }

        let found_path = search_dirs
            .iter()
            .map(|d| d.join(&needed))
            .find(|cand| cand.is_file())
            .ok_or_else(|| DynElfError::MissingLibrary {
                needed: needed.clone(),
                required_by: required_by.clone(),
            })?;

        let so_bytes = fs::read(&found_path).map_err(|source| DynElfError::Io {
            path: found_path.display().to_string(),
            source,
        })?;
        let raw_so = parse_raw_elf64(&so_bytes)?;
        if !raw_so.is_shared_object {
            return Err(DynElfError::Unsupported(format!(
                "dependency `{needed}` is not an ET_DYN shared object"
            )));
        }

        let (min_raw, max_raw) = module_va_span(&raw_so)?;
        let span = max_raw - min_raw;
        let placed_end =
            next_guest_va
                .checked_add(span)
                .ok_or_else(|| DynElfError::GuestSpaceExhausted {
                    library: needed.clone(),
                })?;
        if placed_end > cfg.guest_so_end {
            return Err(DynElfError::GuestSpaceExhausted {
                library: needed.clone(),
            });
        }
        let load_bias = next_guest_va.wrapping_sub(min_raw);
        let so_info = parse_dyn_info_with_bias(&so_bytes, &raw_so, load_bias)?;
        let so_dir = found_path.parent();
        let child_search = expand_search_paths(
            &cfg.search_paths,
            so_dir,
            so_info.rpath.as_deref(),
            so_info.runpath.as_deref(),
        );
        for dep in &so_info.needed {
            queue.push_back((dep.clone(), needed.clone(), child_search.clone()));
        }

        if let Some(soname) = &so_info.soname {
            loaded_guest_set.insert(soname.clone());
        }
        loaded_guest_set.insert(needed.clone());
        modules.push(LoadedModuleWork {
            name: needed,
            path: Some(found_path),
            load_bias,
            min_va: next_guest_va,
            max_va: placed_end,
            info: so_info,
            is_plugin: false,
        });
        next_guest_va = placed_end;
    }

    // Load AOT-precompiled guest plugin DSOs (--plugin-dso) into the unified guest VA space.
    for plugin_path in &cfg.plugin_dsos {
        let p_bytes = fs::read(plugin_path).map_err(|source| DynElfError::Io {
            path: plugin_path.display().to_string(),
            source,
        })?;
        let raw_p = parse_raw_elf64(&p_bytes)?;
        if !raw_p.is_shared_object {
            return Err(DynElfError::Unsupported(format!(
                "plugin `{}` is not an ET_DYN shared object",
                plugin_path.display()
            )));
        }
        next_guest_va = align_up(next_guest_va, GUEST_SO_ALIGN).ok_or_else(|| {
            DynElfError::GuestSpaceExhausted {
                library: plugin_path.display().to_string(),
            }
        })?;
        let (min_raw, max_raw) = module_va_span(&raw_p)?;
        let span = max_raw - min_raw;
        let placed_end =
            next_guest_va
                .checked_add(span)
                .ok_or_else(|| DynElfError::GuestSpaceExhausted {
                    library: plugin_path.display().to_string(),
                })?;
        if placed_end > cfg.guest_so_end {
            return Err(DynElfError::GuestSpaceExhausted {
                library: plugin_path.display().to_string(),
            });
        }
        let load_bias = next_guest_va.wrapping_sub(min_raw);
        let p_info = parse_dyn_info_with_bias(&p_bytes, &raw_p, load_bias)?;
        let p_name = p_info.soname.clone().unwrap_or_else(|| {
            plugin_path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| plugin_path.display().to_string())
        });
        let p_dir = plugin_path.parent();
        let child_search = expand_search_paths(
            &cfg.search_paths,
            p_dir,
            p_info.rpath.as_deref(),
            p_info.runpath.as_deref(),
        );
        for dep in &p_info.needed {
            queue.push_back((dep.clone(), p_name.clone(), child_search.clone()));
        }
        if let Some(soname) = &p_info.soname {
            loaded_guest_set.insert(soname.clone());
        }
        loaded_guest_set.insert(p_name.clone());
        modules.push(LoadedModuleWork {
            name: p_name,
            path: Some(plugin_path.clone()),
            load_bias,
            min_va: next_guest_va,
            max_va: placed_end,
            info: p_info,
            is_plugin: true,
        });
        next_guest_va = placed_end;

        while let Some((needed, required_by, search_dirs)) = queue.pop_front() {
            if cfg.is_bridged(&needed) {
                if bridged_set.insert(needed.clone()) {
                    bridged_libraries.push(needed);
                }
                continue;
            }
            if loaded_guest_set.contains(&needed) {
                continue;
            }
            let found_path = search_dirs
                .iter()
                .map(|d| d.join(&needed))
                .find(|cand| cand.is_file())
                .ok_or_else(|| DynElfError::MissingLibrary {
                    needed: needed.clone(),
                    required_by: required_by.clone(),
                })?;
            let so_bytes = fs::read(&found_path).map_err(|source| DynElfError::Io {
                path: found_path.display().to_string(),
                source,
            })?;
            let raw_so = parse_raw_elf64(&so_bytes)?;
            next_guest_va = align_up(next_guest_va, GUEST_SO_ALIGN).ok_or_else(|| {
                DynElfError::GuestSpaceExhausted {
                    library: needed.clone(),
                }
            })?;
            let (dmin, dmax) = module_va_span(&raw_so)?;
            let dspan = dmax - dmin;
            let dend = next_guest_va.checked_add(dspan).ok_or_else(|| {
                DynElfError::GuestSpaceExhausted {
                    library: needed.clone(),
                }
            })?;
            let dbias = next_guest_va.wrapping_sub(dmin);
            let dinfo = parse_dyn_info_with_bias(&so_bytes, &raw_so, dbias)?;
            let dsearch = expand_search_paths(
                &cfg.search_paths,
                found_path.parent(),
                dinfo.rpath.as_deref(),
                dinfo.runpath.as_deref(),
            );
            for dep in &dinfo.needed {
                queue.push_back((dep.clone(), needed.clone(), dsearch.clone()));
            }
            if let Some(soname) = &dinfo.soname {
                loaded_guest_set.insert(soname.clone());
            }
            loaded_guest_set.insert(needed.clone());
            modules.push(LoadedModuleWork {
                name: needed,
                path: Some(found_path),
                load_bias: dbias,
                min_va: next_guest_va,
                max_va: dend,
                info: dinfo,
                is_plugin: false,
            });
            next_guest_va = dend;
        }
    }

    // Build global symbol tables (unversioned default + GNU versioned) in ELF load order.
    let mut global_exports: BTreeMap<String, ExportedDef> = BTreeMap::new();
    let mut global_exports_versioned: BTreeMap<(String, String), ExportedDef> = BTreeMap::new();
    let is_strong = |bind: u8| bind == STB_GLOBAL || bind == STB_GNU_UNIQUE;
    for m in &modules {
        for sym in &m.info.syms {
            if !sym.is_exported() || sym.name.is_empty() {
                continue;
            }
            let va = sym.value.wrapping_add(m.load_bias);
            let candidate = ExportedDef { va, bind: sym.bind };
            if let Some(ref ver) = sym.version {
                let vkey = (sym.name.clone(), ver.clone());
                match global_exports_versioned.get(&vkey) {
                    None => {
                        global_exports_versioned.insert(vkey, candidate);
                    }
                    Some(existing) if existing.bind == STB_WEAK && is_strong(sym.bind) => {
                        global_exports_versioned.insert(vkey, candidate);
                    }
                    Some(_) => {}
                }
            }
            if !sym.version_hidden {
                match global_exports.get(&sym.name) {
                    None => {
                        global_exports.insert(sym.name.clone(), candidate);
                    }
                    Some(existing) if existing.bind == STB_WEAK && is_strong(sym.bind) => {
                        global_exports.insert(sym.name.clone(), candidate);
                    }
                    Some(_) => {}
                }
            } else {
                global_exports.entry(sym.name.clone()).or_insert(candidate);
            }
        }
    }

    let mut stub_map: BTreeMap<u64, (String, String)> = BTreeMap::new();
    let mut stub_by_sym: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut external_stubs: Vec<ExternalStub> = Vec::new();
    let mut guest_imports: Vec<GuestGlobalImport> = Vec::new();
    let mut unresolved_weak: Vec<String> = Vec::new();
    let mut weak_seen: BTreeSet<String> = BTreeSet::new();
    let mut next_stub_va = LINUX_DYN_STUB_BASE;
    let root_is_aarch64 = modules[0].info.e_machine == EM_AARCH64;

    let alloc_stub = |sym: &ElfDynSym,
                      bridged: &[String],
                      next_va: &mut u64,
                      smap: &mut BTreeMap<u64, (String, String)>,
                      sby: &mut BTreeMap<(String, String), u64>,
                      stubs: &mut Vec<ExternalStub>|
     -> Result<u64, DynElfError> {
        let lib = infer_bridged_library(sym, bridged);
        let key = (lib.clone(), sym.name.clone());
        if let Some(&existing) = sby.get(&key) {
            return Ok(existing);
        }
        if *next_va >= LINUX_DYN_STUB_END {
            return Err(DynElfError::StubSpaceExhausted {
                symbol: sym.name.clone(),
            });
        }
        let va = *next_va;
        *next_va += LINUX_DYN_STUB_STRIDE;
        let (arg_count, fp_args, has_fp_ret) = infer_stub_signature(&sym.name);
        sby.insert(key.clone(), va);
        smap.insert(va, key);
        stubs.push(ExternalStub {
            stub_va: va,
            abi: if root_is_aarch64 {
                StubAbi::Aapcs64
            } else {
                StubAbi::Sysv
            },
            library: lib,
            symbol: sym.name.clone(),
            arg_count,
            fp_args,
            has_fp_ret,
        });
        Ok(va)
    };

    // Apply relocations across root and all guest .so modules.
    // Build x86-64 Variant-II static TLS layout across all loaded modules with PT_TLS.
    let mut tls_tp_offsets: Vec<Option<i64>> = vec![None; modules.len()];
    let mut total_tls_size: u64 = 0;
    for (idx, m) in modules.iter().enumerate() {
        if let Some((_, memsz, align)) = &m.info.tls_template {
            let al = (*align).max(1);
            total_tls_size = (total_tls_size + *memsz + al - 1) & !(al - 1);
            tls_tp_offsets[idx] = Some(-(total_tls_size as i64));
        }
    }
    let mut static_tls_segment: Option<Segment> = None;
    let mut initial_fs_base: u64 = 0;
    if total_tls_size > 0 {
        let tls_block_aligned = (total_tls_size + 0xfff) & !0xfff;
        let max_mod_va = modules
            .iter()
            .map(|m| m.max_va)
            .max()
            .unwrap_or(0x4000_0000);
        let tls_seg_va = ((max_mod_va + 0x10000) + 0xfff) & !0xfff;
        let tp_va = tls_seg_va + tls_block_aligned;
        let total_seg_len = (tls_block_aligned + 4096) as usize;
        let mut buf = vec![0u8; total_seg_len];
        for (idx, m) in modules.iter().enumerate() {
            if let (Some(tp_off), Some((tdata, _, _))) = (tls_tp_offsets[idx], &m.info.tls_template)
            {
                let start = (tls_block_aligned as i64 + tp_off) as usize;
                let end = start + tdata.len();
                if end <= buf.len() {
                    buf[start..end].copy_from_slice(tdata);
                }
            }
        }
        // Populate Variant-II TCB at tp_va: self-pointer (+0x00), stack canary (+0x28), pointer guard (+0x30).
        let tcb_off = tls_block_aligned as usize;
        buf[tcb_off..tcb_off + 8].copy_from_slice(&tp_va.to_le_bytes());
        buf[tcb_off + 0x28..tcb_off + 0x30]
            .copy_from_slice(&0x5A3C_9E1F_7B2D_4800u64.to_le_bytes());
        buf[tcb_off + 0x30..tcb_off + 0x38]
            .copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        static_tls_segment = Some(Segment {
            vaddr: tls_seg_va,
            memsz: total_seg_len as u64,
            data: buf,
            flags: 6, // PF_R | PF_W
        });
        initial_fs_base = tp_va;
    }

    // We snapshot immutable segment slices from guest modules to satisfy R_X86_64_COPY cleanly.
    let copy_sources: Vec<Vec<Segment>> = modules.iter().map(|m| m.info.segments.clone()).collect();

    for mod_idx in 0..modules.len() {
        let mod_name = modules[mod_idx].name.clone();
        let load_bias = modules[mod_idx].load_bias;
        let all_relocs: Vec<ElfRela> = modules[mod_idx]
            .info
            .rela_dyn
            .iter()
            .chain(modules[mod_idx].info.rela_plt.iter())
            .cloned()
            .collect();

        for rel in all_relocs {
            let reloc_va = rel.offset.wrapping_add(load_bias);
            match rel.r_type {
                R_X86_64_NONE => {}
                R_X86_64_RELATIVE | R_AARCH64_RELATIVE => {
                    let val = load_bias.wrapping_add(rel.addend as u64);
                    ensure_writable_and_write(
                        &mut modules[mod_idx].info.segments,
                        &mod_name,
                        reloc_va,
                        &val.to_le_bytes(),
                    )?;
                }
                R_X86_64_COPY | R_AARCH64_COPY => {
                    if mod_idx != 0 {
                        return Err(DynElfError::UnsupportedRelocation {
                            module: mod_name,
                            r_type: rel.r_type,
                            offset: rel.offset,
                            symbol: modules[mod_idx].info.sym_name(rel.sym_idx).to_string(),
                        });
                    }
                    let sym = modules[mod_idx]
                        .info
                        .syms
                        .get(rel.sym_idx)
                        .cloned()
                        .ok_or_else(|| {
                            DynElfError::MalformedDynamic("R_X86_64_COPY bad sym_idx".into())
                        })?;
                    // Look for definition in any loaded guest .so (excluding module 0).
                    let guest_def = modules.iter().enumerate().skip(1).find_map(|(di, dm)| {
                        let dsym = dm.info.lookup_exported(&sym.name)?;
                        Some((di, dsym.value.wrapping_add(dm.load_bias), dsym.size))
                    });
                    if let Some((def_mod_idx, def_va, def_size)) = guest_def {
                        let copy_len = sym.size.max(def_size);
                        if copy_len > MAX_COPY_SIZE {
                            return Err(DynElfError::MalformedDynamic(format!(
                                "R_X86_64_COPY size 0x{copy_len:x} exceeds limit for `{}`",
                                sym.name
                            )));
                        }
                        let src_bytes =
                            read_bytes_va(&copy_sources[def_mod_idx], def_va, copy_len as usize)
                                .ok_or_else(|| {
                                    DynElfError::MalformedDynamic(format!(
                                        "R_X86_64_COPY source 0x{def_va:x} unmapped for `{}`",
                                        sym.name
                                    ))
                                })?;
                        ensure_writable_and_write(
                            &mut modules[mod_idx].info.segments,
                            &mod_name,
                            reloc_va,
                            src_bytes,
                        )?;
                    } else if sym.is_weak() {
                        if weak_seen.insert(sym.name.clone()) {
                            unresolved_weak.push(sym.name);
                        }
                    } else if !bridged_libraries.is_empty() {
                        let lib = infer_bridged_library(&sym, &bridged_libraries);
                        let sz = if sym.size == 0 { 8 } else { sym.size as u32 };
                        let zeros = vec![0u8; sz as usize];
                        ensure_writable_and_write(
                            &mut modules[mod_idx].info.segments,
                            &mod_name,
                            reloc_va,
                            &zeros,
                        )?;
                        guest_imports.push(GuestGlobalImport {
                            guest_va: reloc_va,
                            symbol: sym.name,
                            library: lib,
                            size: sz,
                        });
                    } else {
                        return Err(DynElfError::UnresolvedSymbol {
                            module: mod_name,
                            symbol: sym.name,
                        });
                    }
                }
                R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT | R_X86_64_64 | R_AARCH64_GLOB_DAT
                | R_AARCH64_JUMP_SLOT | R_AARCH64_ABS64 => {
                    if rel.sym_idx == 0 {
                        let val = rel.addend as u64;
                        ensure_writable_and_write(
                            &mut modules[mod_idx].info.segments,
                            &mod_name,
                            reloc_va,
                            &val.to_le_bytes(),
                        )?;
                        continue;
                    }
                    let sym = modules[mod_idx]
                        .info
                        .syms
                        .get(rel.sym_idx)
                        .cloned()
                        .ok_or_else(|| {
                            DynElfError::MalformedDynamic("relocation bad sym_idx".into())
                        })?;
                    let versioned_def = sym
                        .version
                        .as_ref()
                        .and_then(|v| global_exports_versioned.get(&(sym.name.clone(), v.clone())));
                    let target_va = if sym.bind == STB_LOCAL && sym.is_defined() {
                        sym.value.wrapping_add(load_bias)
                    } else if let Some(def) =
                        versioned_def.or_else(|| global_exports.get(&sym.name))
                    {
                        def.va
                    } else if sym.is_weak() {
                        if weak_seen.insert(sym.name.clone()) {
                            unresolved_weak.push(sym.name.clone());
                        }
                        0
                    } else if !bridged_libraries.is_empty() {
                        if (rel.r_type == R_X86_64_GLOB_DAT || rel.r_type == R_AARCH64_GLOB_DAT)
                            && sym.sym_type == 1
                        {
                            let lib = infer_bridged_library(&sym, &bridged_libraries);
                            guest_imports.push(GuestGlobalImport {
                                guest_va: reloc_va,
                                symbol: sym.name.clone(),
                                library: lib,
                                size: 8,
                            });
                            ensure_writable_and_write(
                                &mut modules[mod_idx].info.segments,
                                &mod_name,
                                reloc_va,
                                &0u64.to_le_bytes(),
                            )?;
                            continue;
                        }
                        if (rel.r_type == R_X86_64_64 || rel.r_type == R_AARCH64_ABS64)
                            && rel.addend != 0
                        {
                            return Err(DynElfError::UnsupportedRelocation {
                                module: mod_name,
                                r_type: rel.r_type,
                                offset: rel.offset,
                                symbol: sym.name,
                            });
                        }
                        alloc_stub(
                            &sym,
                            &bridged_libraries,
                            &mut next_stub_va,
                            &mut stub_map,
                            &mut stub_by_sym,
                            &mut external_stubs,
                        )?
                    } else {
                        return Err(DynElfError::UnresolvedSymbol {
                            module: mod_name,
                            symbol: sym.name,
                        });
                    };

                    let final_val = if (rel.r_type == R_X86_64_64 || rel.r_type == R_AARCH64_ABS64)
                        && target_va != 0
                    {
                        target_va.wrapping_add(rel.addend as u64)
                    } else {
                        target_va
                    };
                    ensure_writable_and_write(
                        &mut modules[mod_idx].info.segments,
                        &mod_name,
                        reloc_va,
                        &final_val.to_le_bytes(),
                    )?;
                }
                R_X86_64_TPOFF64 => {
                    let sym_opt = modules[mod_idx].info.syms.get(rel.sym_idx).cloned();
                    let (def_mod_idx, sym_val) =
                        if let Some(sym) = sym_opt.as_ref().filter(|s| !s.name.is_empty()) {
                            let mut found = None;
                            for (mi, m) in modules.iter().enumerate() {
                                if let Some(sdef) = m
                                    .info
                                    .syms
                                    .iter()
                                    .find(|s| s.name == sym.name && s.is_defined())
                                {
                                    found = Some((mi, sdef.value));
                                    break;
                                }
                            }
                            found.unwrap_or((mod_idx, sym.value))
                        } else {
                            (mod_idx, 0u64)
                        };
                    let tp_base = tls_tp_offsets
                        .get(def_mod_idx)
                        .and_then(|o| *o)
                        .ok_or_else(|| {
                            DynElfError::MalformedDynamic(format!(
                                "R_X86_64_TPOFF64 in `{mod_name}` references module without PT_TLS"
                            ))
                        })?;
                    let val = tp_base
                        .wrapping_add(sym_val as i64)
                        .wrapping_add(rel.addend) as u64;
                    ensure_writable_and_write(
                        &mut modules[mod_idx].info.segments,
                        &mod_name,
                        reloc_va,
                        &val.to_le_bytes(),
                    )?;
                }
                R_X86_64_DTPMOD64 => {
                    let sym_opt = modules[mod_idx].info.syms.get(rel.sym_idx).cloned();
                    let def_mod_idx =
                        if let Some(sym) = sym_opt.as_ref().filter(|s| !s.name.is_empty()) {
                            modules
                                .iter()
                                .position(|m| {
                                    m.info
                                        .syms
                                        .iter()
                                        .any(|s| s.name == sym.name && s.is_defined())
                                })
                                .unwrap_or(mod_idx)
                        } else {
                            mod_idx
                        };
                    let mod_id = (def_mod_idx as u64) + 1;
                    ensure_writable_and_write(
                        &mut modules[mod_idx].info.segments,
                        &mod_name,
                        reloc_va,
                        &mod_id.to_le_bytes(),
                    )?;
                }
                R_X86_64_DTPOFF64 => {
                    let sym_opt = modules[mod_idx].info.syms.get(rel.sym_idx).cloned();
                    let sym_val = if let Some(sym) = sym_opt.as_ref().filter(|s| !s.name.is_empty())
                    {
                        modules
                            .iter()
                            .find_map(|m| {
                                m.info
                                    .syms
                                    .iter()
                                    .find(|s| s.name == sym.name && s.is_defined())
                                    .map(|s| s.value)
                            })
                            .unwrap_or(sym.value)
                    } else {
                        0u64
                    };
                    let val = (sym_val as i64).wrapping_add(rel.addend) as u64;
                    ensure_writable_and_write(
                        &mut modules[mod_idx].info.segments,
                        &mod_name,
                        reloc_va,
                        &val.to_le_bytes(),
                    )?;
                }
                R_X86_64_IRELATIVE | R_AARCH64_IRELATIVE => {
                    return Err(DynElfError::UnsupportedRelocation {
                        module: mod_name,
                        r_type: rel.r_type,
                        offset: rel.offset,
                        symbol: format!("IFUNC:{}", modules[mod_idx].info.sym_name(rel.sym_idx)),
                    });
                }
                _ => {
                    return Err(DynElfError::UnsupportedRelocation {
                        module: mod_name,
                        r_type: rel.r_type,
                        offset: rel.offset,
                        symbol: modules[mod_idx].info.sym_name(rel.sym_idx).to_string(),
                    });
                }
            }
        }

        // Re-read DT_INIT_ARRAY / DT_FINI_ARRAY after R_X86_64_RELATIVE patching.
        if let Some(ia_va) = modules[mod_idx].info.init_array_va {
            let ia_sz = modules[mod_idx].info.init_array_sz;
            modules[mod_idx].info.init_array =
                read_ptr_array(&modules[mod_idx].info.segments, ia_va, ia_sz)?;
        }
        if let Some(fa_va) = modules[mod_idx].info.fini_array_va {
            let fa_sz = modules[mod_idx].info.fini_array_sz;
            modules[mod_idx].info.fini_array =
                read_ptr_array(&modules[mod_idx].info.segments, fa_va, fa_sz)?;
        }
    }

    // Collect merged segments and init/fini arrays (dependencies first, root last).
    let mut merged_segments = Vec::new();
    let mut init_array = Vec::new();
    let mut fini_array = Vec::new();

    for m in &modules {
        merged_segments.extend(m.info.segments.clone());
    }
    if let Some(tls_seg) = static_tls_segment {
        merged_segments.push(tls_seg);
    }
    check_no_segment_overlap(&merged_segments)?;

    for m in modules.iter().rev() {
        if !m.is_plugin {
            init_array.extend_from_slice(&m.info.init_array);
        }
    }
    for m in &modules {
        if !m.is_plugin {
            fini_array.extend_from_slice(&m.info.fini_array);
        }
    }
    let mut plugin_modules: Vec<GuestPluginModule> = Vec::new();
    for (midx, m) in modules.iter().enumerate() {
        if !m.is_plugin {
            continue;
        }
        let mut aliases: Vec<String> = Vec::new();
        aliases.push(m.name.clone());
        if let Some(soname) = &m.info.soname {
            if !aliases.contains(soname) {
                aliases.push(soname.clone());
            }
        }
        if let Some(pth) = &m.path {
            let full = pth.display().to_string();
            if !aliases.contains(&full) {
                aliases.push(full);
            }
            if let Some(fname) = pth.file_name().map(|n| n.to_string_lossy().to_string()) {
                if !aliases.contains(&fname) {
                    aliases.push(fname);
                }
            }
        }
        let mut exports: Vec<GuestPluginExport> = Vec::new();
        for sym in &m.info.syms {
            if sym.is_exported() && !sym.name.is_empty() {
                exports.push(GuestPluginExport {
                    name: sym.name.clone(),
                    version: sym.version.clone().unwrap_or_default(),
                    va: sym.value.wrapping_add(m.load_bias),
                });
            }
        }
        plugin_modules.push(GuestPluginModule {
            name: m.name.clone(),
            min_va: m.min_va,
            max_va: m.max_va,
            tls_modid: (midx as u64) + 1,
            tls_va: if let Some(off) = tls_tp_offsets[midx] {
                initial_fs_base.wrapping_add(off as u64)
            } else {
                0
            },
            tls_memsz: m.info.tls_template.as_ref().map(|t| t.1).unwrap_or(0),
            aliases,
            init_array: m.info.init_array.clone(),
            fini_array: m.info.fini_array.clone(),
            exports,
        });
    }

    let mut guest_libraries = Vec::with_capacity(modules.len().saturating_sub(1));
    for m in modules.iter().skip(1) {
        let mut exported_symbols = BTreeMap::new();
        for sym in &m.info.syms {
            if sym.is_exported() && !sym.name.is_empty() {
                exported_symbols
                    .entry(sym.name.clone())
                    .or_insert_with(|| sym.value.wrapping_add(m.load_bias));
            }
        }
        guest_libraries.push(GuestLibrary {
            name: m.name.clone(),
            path: m.path.clone().unwrap_or_default(),
            load_bias: m.load_bias,
            min_va: m.min_va,
            max_va: m.max_va,
            segments: m.info.segments.clone(),
            init_array: m.info.init_array.clone(),
            fini_array: m.info.fini_array.clone(),
            eh_frame_hdr: m.info.eh_frame_hdr,
            exported_symbols,
        });
    }

    let image = LoadedImage {
        format: if root_is_aarch64 {
            BinaryFormat::Elf64Aarch64
        } else {
            BinaryFormat::Elf64X86_64
        },
        entry_pc: modules[0].info.entry_pc,
        image_base: modules[0].min_va,
        segments: merged_segments,
        imports: Vec::new(),
        stub_map: stub_map.clone(),
        phdr: None,
    };
    let plt_stub_map = resolve_plt_stub_map(&image);

    Ok(ResolvedDynClosure {
        image,
        root_info: root_info_unreloc,
        guest_libraries,
        bridged_libraries,
        external_stubs,
        guest_imports,
        init_array,
        fini_array,
        unresolved_weak,
        stub_map,
        plt_stub_map,
        initial_fs_base,
        plugin_modules,
    })
}

/// If `pc` starts a PLT thunk (`jmp [rip + disp32]`, optionally prefixed by `endbr64` or `bnd`)
/// whose target GOT slot holds a Linux dynamic bridge stub VA in `[0x7100_0000, 0x7110_0000)`,
/// return that stub VA.
pub fn resolve_plt_thunk_at(image: &LoadedImage, pc: u64) -> Option<u64> {
    let bytes = image.read_bytes(pc, 10)?;
    let (disp_off, insn_len) = if bytes.len() >= 6 && bytes[0] == 0xff && bytes[1] == 0x25 {
        (2usize, 6u64)
    } else if bytes.len() >= 7 && bytes[0] == 0xf2 && bytes[1] == 0xff && bytes[2] == 0x25 {
        (3usize, 7u64)
    } else if bytes.len() >= 10
        && bytes[0] == 0xf3
        && bytes[1] == 0x0f
        && bytes[2] == 0x1e
        && bytes[3] == 0xfa
        && bytes[4] == 0xff
        && bytes[5] == 0x25
    {
        (6usize, 10u64)
    } else {
        return None;
    };

    let disp = i32::from_le_bytes([
        bytes[disp_off],
        bytes[disp_off + 1],
        bytes[disp_off + 2],
        bytes[disp_off + 3],
    ]) as i64;
    let slot_va = (pc.wrapping_add(insn_len) as i64).wrapping_add(disp) as u64;
    if slot_va % 8 != 0 {
        return None;
    }
    let ptr_bytes = image.read_bytes(slot_va, 8)?;
    if ptr_bytes.len() < 8 {
        return None;
    }
    let target_va = u64::from_le_bytes([
        ptr_bytes[0],
        ptr_bytes[1],
        ptr_bytes[2],
        ptr_bytes[3],
        ptr_bytes[4],
        ptr_bytes[5],
        ptr_bytes[6],
        ptr_bytes[7],
    ]);
    if is_linux_stub_va(target_va)
        && (image.stub_map.is_empty() || image.stub_map.contains_key(&target_va))
    {
        Some(target_va)
    } else {
        None
    }
}

/// Scan executable segments of `image` for PLT thunks targeting Linux native-bridge stubs
/// (`[0x7100_0000, 0x7110_0000)`), returning `BTreeMap<plt_va, stub_va>`.
pub fn resolve_plt_stub_map(image: &LoadedImage) -> BTreeMap<u64, u64> {
    let mut map = BTreeMap::new();
    for seg in &image.segments {
        if (seg.flags & 1) == 0 || seg.data.len() < 6 {
            continue;
        }
        let mut off = 0usize;
        while off + 6 <= seg.data.len() {
            let pc = seg.vaddr.wrapping_add(off as u64);
            if let Some(stub_va) = resolve_plt_thunk_at(image, pc) {
                map.insert(pc, stub_va);
                // Advance past the thunk opcode to avoid re-matching the inner `ff 25` after endbr64/bnd.
                let step = if seg.data[off] == 0xf3 {
                    10
                } else if seg.data[off] == 0xf2 {
                    7
                } else {
                    6
                };
                off += step;
            } else {
                off += 1;
            }
        }
    }
    map
}
