//! Enhanced Windows PE32+ x86-64 loader with base relocations, exports,
//! `.pdata` SEH tables, TLS callbacks, guest-to-guest DLL loading (`0x0400_0000+`),
//! and fail-closed Win64 IAT stub binding (`0x7000_0000+`).

use crate::loader::{
    BinaryFormat, BoundImport, LoadError, LoadedImage, WIN32_STUB_BASE, WIN32_STUB_STRIDE,
};
use chimera_abi::concurrency::{SehEntry, SehTable};
use chimera_abi::win32_meta::{
    canonical_win32_dll, is_known_os_dll, normalize_dll_name, resolve_ws2_ordinal,
    Win32MetaRegistry,
};
use chimera_ir::{ExternalStub, Segment, StubAbi};
use goblin::pe::export::{ExportAddressTableEntry, Reexport};
use goblin::pe::header::COFF_MACHINE_X86_64;
use goblin::pe::relocation::{
    IMAGE_REL_BASED_ABSOLUTE, IMAGE_REL_BASED_DIR64, IMAGE_REL_BASED_HIGHLOW,
};
use goblin::pe::PE;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Start virtual address reserved for relocated guest-to-guest DLLs (V25-SHARED-ABI.md).
pub const GUEST_DLL_BASE: u64 = 0x0400_0000;
/// Exclusive end virtual address reserved for guest-to-guest DLLs.
pub const GUEST_DLL_END: u64 = 0x1000_0000;
/// Alignment stride between relocated guest DLLs (1 MiB).
pub const GUEST_DLL_STRIDE: u64 = 0x0010_0000;
/// Exclusive end of the synthetic Win32 stub range.
pub const WIN32_STUB_END: u64 = chimera_abi::WIN32_DYNAMIC_STUB_BASE;
/// Writable guest data segment for MSVCRT/UCRT imported data variables (`_fmode`, `_commode`, etc.).
pub const WIN32_CRT_DATA_BASE: u64 = 0x6F00_0000;
const WIN32_CRT_DATA_SIZE: usize = 0x1000;
const WIN32_CRT_DATA_STRIDE: u64 = 64;

fn is_crt_data_import(dll: &str, symbol: &str) -> bool {
    let norm = normalize_dll_name(dll);
    let is_crt = norm == "msvcrt.dll"
        || norm == "ucrtbase.dll"
        || norm.starts_with("api-ms-win-crt-")
        || norm.starts_with("vcruntime")
        || norm.starts_with("msvcr");
    if !is_crt {
        return false;
    }
    matches!(
        symbol,
        "_fmode"
            | "_commode"
            | "_acmdln"
            | "_wcmdln"
            | "_environ"
            | "__initenv"
            | "__winitenv"
            | "__argc"
            | "__argv"
            | "__wargv"
            | "_iob"
            | "_daylight"
            | "_timezone"
            | "_tzname"
            | "_pctype"
            | "__mb_cur_max"
            | "_sys_nerr"
            | "_sys_errlist"
    )
}

const MAX_ZERO_PAD_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TLS_CALLBACKS: usize = 256;

/// Supported PE base relocation kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeRelocationKind {
    /// 64-bit absolute virtual address fixup (`IMAGE_REL_BASED_DIR64`, type 10).
    Dir64,
    /// 32-bit absolute virtual address fixup (`IMAGE_REL_BASED_HIGHLOW`, type 3).
    HighLow,
}

/// Parsed PE base relocation entry (with relocated VA and applied delta).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeRelocation {
    pub rva: u32,
    pub va: u64,
    pub kind: PeRelocationKind,
    pub delta: i64,
}

/// Exported symbol from a PE32+ executable or DLL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeExport {
    pub name: String,
    pub ordinal: u16,
    pub rva: u32,
    pub va: u64,
    pub reexport: Option<String>,
}

/// Parsed PE32+ TLS directory (`IMAGE_TLS_DIRECTORY64`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeTlsInfo {
    pub start_raw_data_va: u64,
    pub end_raw_data_va: u64,
    pub address_of_index_va: u64,
    pub callbacks_array_va: u64,
    pub size_of_zero_fill: u32,
    /// Relocated non-null TLS callback function VAs (added to `init_array`).
    pub callbacks: Vec<u64>,
}

/// Metadata for a guest `.dll` mapped into `GUEST_DLL_BASE..GUEST_DLL_END`.
#[derive(Debug, Clone)]
pub struct LoadedGuestDll {
    pub name: String,
    pub image_base: u64,
    pub entry_pc: u64,
    pub size_of_image: u64,
    pub exports: BTreeMap<String, PeExport>,
    pub exports_by_ordinal: BTreeMap<u16, PeExport>,
    pub relocations: Vec<PeRelocation>,
    pub seh_entries: Vec<SehEntry>,
    pub tls: Option<PeTlsInfo>,
}

/// Options controlling PE32+ loading and guest DLL resolution.
#[derive(Debug, Clone, Default)]
pub struct PeLoadOptions {
    /// Directories searched case-insensitively for guest `.dll` dependencies.
    pub dll_search_dirs: Vec<PathBuf>,
    /// Preloaded in-memory guest DLL images (lowercased name -> raw PE32+ bytes).
    pub guest_dll_bytes: BTreeMap<String, Vec<u8>>,
    /// When `false` (default), unknown OS DLL symbols fail closed with `LoadError::Unsupported`.
    pub allow_unknown_os_imports: bool,
    /// Optional override for the main module load base (exercises relocation logic on EXEs).
    pub forced_image_base: Option<u64>,
}

/// Fully loaded PE32+ image plus relocations, exports, `.pdata` SEH, TLS, guest DLLs, and stubs.
#[derive(Debug, Clone)]
pub struct PeLoadedImage {
    pub image: LoadedImage,
    pub external_stubs: Vec<ExternalStub>,
    pub exports: Vec<PeExport>,
    pub relocations: Vec<PeRelocation>,
    pub seh_entries: Vec<SehEntry>,
    pub tls: Option<PeTlsInfo>,
    /// TLS `AddressOfCallBacks` VAs (main image + guest DLLs) to invoke before entry.
    pub init_array: Vec<u64>,
    /// `(dll_image_base, dll_entry_pc)` pairs for guest DLL `DllMain(hinst, DLL_PROCESS_ATTACH, NULL)`.
    pub guest_dll_entries: Vec<(u64, u64)>,
    pub guest_dlls: Vec<LoadedGuestDll>,
    pub size_of_image: u64,
}

impl PeLoadedImage {
    /// Build a binary-searchable `SehTable` from parsed `.pdata` entries.
    pub fn seh_table(&self) -> SehTable {
        SehTable::from_entries(self.seh_entries.clone())
    }

    /// Look up an exported symbol from the main image or any loaded guest DLL.
    pub fn find_export(&self, name: &str) -> Option<u64> {
        if let Some(exp) = self.exports.iter().find(|e| e.name == name) {
            return Some(exp.va);
        }
        for dll in &self.guest_dlls {
            if let Some(exp) = dll.exports.get(name) {
                return Some(exp.va);
            }
        }
        None
    }
}

struct LoaderState {
    opts: PeLoadOptions,
    meta: Win32MetaRegistry,
    next_dll_base: u64,
    next_stub_va: u64,
    next_crt_data_va: u64,
    crt_data_used: bool,
    stub_index_by_key: BTreeMap<(String, String), u64>,
    external_stubs: Vec<ExternalStub>,
    stub_map: BTreeMap<u64, (String, String)>,
    loaded_dll_indices: BTreeMap<String, usize>,
    loading_in_progress: BTreeSet<String>,
    guest_dlls: Vec<LoadedGuestDll>,
    guest_dll_entries: Vec<(u64, u64)>,
    all_segments: Vec<Segment>,
    init_array: Vec<u64>,
}

struct ParsedModule {
    image_base: u64,
    entry_pc: u64,
    size_of_image: u64,
    segments: Vec<Segment>,
    imports: Vec<BoundImport>,
    exports: Vec<PeExport>,
    relocations: Vec<PeRelocation>,
    seh_entries: Vec<SehEntry>,
    tls: Option<PeTlsInfo>,
}

fn align_up(value: u64, align: u64) -> u64 {
    if align <= 1 {
        return value;
    }
    let rem = value % align;
    if rem == 0 {
        value
    } else {
        value.saturating_add(align - rem)
    }
}

fn read_seg_u64(segments: &[Segment], va: u64) -> Option<u64> {
    for seg in segments {
        let end = seg.vaddr.checked_add(seg.data.len() as u64)?;
        if va >= seg.vaddr && va.saturating_add(8) <= end {
            let off = (va - seg.vaddr) as usize;
            let bytes: [u8; 8] = seg.data[off..off + 8].try_into().ok()?;
            return Some(u64::from_le_bytes(bytes));
        }
    }
    None
}

fn write_seg_u64(segments: &mut [Segment], va: u64, val: u64) -> bool {
    for seg in segments {
        let end = match seg.vaddr.checked_add(seg.data.len() as u64) {
            Some(e) => e,
            None => continue,
        };
        if va >= seg.vaddr && va.saturating_add(8) <= end {
            let off = (va - seg.vaddr) as usize;
            seg.data[off..off + 8].copy_from_slice(&val.to_le_bytes());
            return true;
        }
    }
    false
}

fn read_seg_u32(segments: &[Segment], va: u64) -> Option<u32> {
    for seg in segments {
        let end = seg.vaddr.checked_add(seg.data.len() as u64)?;
        if va >= seg.vaddr && va.saturating_add(4) <= end {
            let off = (va - seg.vaddr) as usize;
            let bytes: [u8; 4] = seg.data[off..off + 4].try_into().ok()?;
            return Some(u32::from_le_bytes(bytes));
        }
    }
    None
}

fn write_seg_u32(segments: &mut [Segment], va: u64, val: u32) -> bool {
    for seg in segments {
        let end = match seg.vaddr.checked_add(seg.data.len() as u64) {
            Some(e) => e,
            None => continue,
        };
        if va >= seg.vaddr && va.saturating_add(4) <= end {
            let off = (va - seg.vaddr) as usize;
            seg.data[off..off + 4].copy_from_slice(&val.to_le_bytes());
            return true;
        }
    }
    false
}

fn relocate_if_in_image(va: u64, preferred_base: u64, size_of_image: u64, delta_u64: u64) -> u64 {
    if va != 0
        && delta_u64 != 0
        && va >= preferred_base
        && va < preferred_base.saturating_add(size_of_image)
    {
        va.wrapping_add(delta_u64)
    } else {
        va
    }
}

fn build_sections(bytes: &[u8], pe: &PE<'_>, actual_base: u64) -> Vec<Segment> {
    let mut segments = Vec::new();
    for sec in &pe.sections {
        let va = actual_base.saturating_add(sec.virtual_address as u64);
        let memsz = sec.virtual_size.max(sec.size_of_raw_data) as u64;
        if memsz == 0 {
            continue;
        }
        let foff = sec.pointer_to_raw_data as usize;
        let fsz = sec.size_of_raw_data as usize;
        let mut data = if fsz > 0 && foff.saturating_add(fsz) <= bytes.len() {
            bytes[foff..foff + fsz].to_vec()
        } else if fsz > 0 && foff < bytes.len() {
            bytes[foff..].to_vec()
        } else {
            Vec::new()
        };
        if (data.len() as u64) < memsz && memsz <= MAX_ZERO_PAD_BYTES {
            data.resize(memsz as usize, 0);
        }
        let ch = sec.characteristics;
        let mut flags = 0u8;
        if (ch & 0x4000_0000) != 0 {
            flags |= 4; // PF_R
        }
        if (ch & 0x8000_0000) != 0 {
            flags |= 2; // PF_W
        }
        if (ch & 0x2000_0000) != 0 {
            flags |= 1; // PF_X
        }
        segments.push(Segment {
            vaddr: va,
            data,
            memsz,
            flags,
        });
    }
    segments
}

fn apply_relocations(
    pe: &PE<'_>,
    segments: &mut [Segment],
    preferred_base: u64,
    actual_base: u64,
) -> (Vec<PeRelocation>, BTreeSet<u64>) {
    let mut relocations = Vec::new();
    let mut patched_dir64_vas = BTreeSet::new();
    let delta_u64 = actual_base.wrapping_sub(preferred_base);
    let delta_i64 = delta_u64 as i64;

    let Some(reloc_data) = pe.relocation_data.as_ref() else {
        return (relocations, patched_dir64_vas);
    };

    for block_res in reloc_data.blocks() {
        let Ok(block) = block_res else {
            continue;
        };
        for chunk in block.bytes.as_chunks::<2>().0 {
            let word = u16::from_le_bytes(*chunk);
            let rtype = word >> 12;
            let off = (word & 0x0FFF) as u32;
            if rtype == IMAGE_REL_BASED_ABSOLUTE {
                continue;
            }
            let rva = block.rva.wrapping_add(off);
            let va = actual_base.wrapping_add(rva as u64);
            match rtype {
                IMAGE_REL_BASED_DIR64 => {
                    if delta_u64 != 0 {
                        if let Some(orig) = read_seg_u64(segments, va) {
                            write_seg_u64(segments, va, orig.wrapping_add(delta_u64));
                            patched_dir64_vas.insert(va);
                        }
                    }
                    relocations.push(PeRelocation {
                        rva,
                        va,
                        kind: PeRelocationKind::Dir64,
                        delta: delta_i64,
                    });
                }
                IMAGE_REL_BASED_HIGHLOW => {
                    if delta_u64 != 0 {
                        if let Some(orig) = read_seg_u32(segments, va) {
                            write_seg_u32(segments, va, orig.wrapping_add(delta_u64 as u32));
                        }
                    }
                    relocations.push(PeRelocation {
                        rva,
                        va,
                        kind: PeRelocationKind::HighLow,
                        delta: delta_i64,
                    });
                }
                _ => {}
            }
        }
    }

    (relocations, patched_dir64_vas)
}

fn parse_exports(pe: &PE<'_>, actual_base: u64) -> Vec<PeExport> {
    let ordinal_base = pe
        .export_data
        .as_ref()
        .map(|d| d.export_directory_table.ordinal_base as u16)
        .unwrap_or(1);
    let eat = pe
        .export_data
        .as_ref()
        .map(|d| d.export_address_table.as_slice())
        .unwrap_or(&[]);

    let mut out = Vec::with_capacity(pe.exports.len());
    for (idx, exp) in pe.exports.iter().enumerate() {
        let ordinal = eat
            .iter()
            .position(|entry| match *entry {
                ExportAddressTableEntry::ExportRVA(r)
                | ExportAddressTableEntry::ForwarderRVA(r) => r as usize == exp.rva,
            })
            .map(|pos| ordinal_base.wrapping_add(pos as u16))
            .unwrap_or_else(|| ordinal_base.wrapping_add(idx as u16));
        let reexport = exp.reexport.as_ref().map(|re| match re {
            Reexport::DLLName { export, lib } => format!("{lib}.{export}"),
            Reexport::DLLOrdinal { ordinal, lib } => format!("{lib}.#{ordinal}"),
        });
        let name = exp
            .name
            .map(|n| n.to_string())
            .unwrap_or_else(|| format!("#{ordinal}"));
        let rva = exp.rva as u32;
        let va = actual_base.wrapping_add(rva as u64);
        out.push(PeExport {
            name,
            ordinal,
            rva,
            va,
            reexport,
        });
    }
    out
}

fn parse_seh(pe: &PE<'_>) -> Vec<SehEntry> {
    let mut entries = Vec::new();
    let Some(exc) = pe.exception_data.as_ref() else {
        return entries;
    };
    for rf_res in exc.functions() {
        let Ok(rf) = rf_res else {
            continue;
        };
        if rf.begin_address == 0 || rf.end_address <= rf.begin_address {
            continue;
        }
        entries.push(SehEntry {
            begin_rva: rf.begin_address,
            end_rva: rf.end_address,
            handler_rva: rf.unwind_info_address,
        });
    }
    entries
}

fn parse_tls(
    pe: &PE<'_>,
    segments: &[Segment],
    preferred_base: u64,
    actual_base: u64,
    size_of_image: u64,
    patched_dir64_vas: &BTreeSet<u64>,
) -> Option<PeTlsInfo> {
    let tls = pe.tls_data.as_ref()?;
    let dir = &tls.image_tls_directory;
    let delta_u64 = actual_base.wrapping_sub(preferred_base);

    let start_raw_data_va = relocate_if_in_image(
        dir.start_address_of_raw_data,
        preferred_base,
        size_of_image,
        delta_u64,
    );
    let end_raw_data_va = relocate_if_in_image(
        dir.end_address_of_raw_data,
        preferred_base,
        size_of_image,
        delta_u64,
    );
    let address_of_index_va = relocate_if_in_image(
        dir.address_of_index,
        preferred_base,
        size_of_image,
        delta_u64,
    );
    let callbacks_array_va = relocate_if_in_image(
        dir.address_of_callbacks,
        preferred_base,
        size_of_image,
        delta_u64,
    );

    let mut callbacks = Vec::new();
    if callbacks_array_va != 0 {
        let mut cur = callbacks_array_va;
        let mut read_from_mem = false;
        for _ in 0..MAX_TLS_CALLBACKS {
            let Some(val) = read_seg_u64(segments, cur) else {
                break;
            };
            read_from_mem = true;
            if val == 0 {
                break;
            }
            let cb_va = if patched_dir64_vas.contains(&cur) {
                val
            } else {
                relocate_if_in_image(val, preferred_base, size_of_image, delta_u64)
            };
            if cb_va != 0 {
                callbacks.push(cb_va);
            }
            cur = cur.saturating_add(8);
        }
        if !read_from_mem {
            for &raw_cb in &tls.callbacks {
                if raw_cb != 0 {
                    callbacks.push(relocate_if_in_image(
                        raw_cb,
                        preferred_base,
                        size_of_image,
                        delta_u64,
                    ));
                }
            }
        }
    }

    Some(PeTlsInfo {
        start_raw_data_va,
        end_raw_data_va,
        address_of_index_va,
        callbacks_array_va,
        size_of_zero_fill: dir.size_of_zero_fill,
        callbacks,
    })
}

fn find_guest_dll_bytes(opts: &PeLoadOptions, dll_name: &str) -> Option<Vec<u8>> {
    let norm = normalize_dll_name(dll_name);
    if let Some(raw) = opts.guest_dll_bytes.get(&norm) {
        return Some(raw.clone());
    }
    if let Some(raw) = opts
        .guest_dll_bytes
        .iter()
        .find(|(k, _)| normalize_dll_name(k) == norm)
        .map(|(_, v)| v.clone())
    {
        return Some(raw);
    }
    for dir in &opts.dll_search_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let fname_str = file_name.to_string_lossy();
            if normalize_dll_name(&fname_str) == norm {
                if let Ok(bytes) = fs::read(entry.path()) {
                    return Some(bytes);
                }
            }
        }
    }
    None
}

fn parse_pe64(bytes: &[u8]) -> Result<PE<'_>, LoadError> {
    if !bytes.starts_with(b"MZ") {
        return Err(LoadError::Unsupported(
            "expected PE32+ x86-64 image (missing MZ magic)".into(),
        ));
    }
    let pe = PE::parse(bytes).map_err(|e| LoadError::Parse(e.to_string()))?;
    if !pe.is_64 || pe.header.coff_header.machine != COFF_MACHINE_X86_64 {
        return Err(LoadError::Unsupported(
            "expected PE32+ x86-64 executable or DLL".into(),
        ));
    }
    Ok(pe)
}

impl LoaderState {
    fn allocate_stub(
        &mut self,
        dll: &str,
        symbol: &str,
    ) -> Result<(u64, Option<chimera_abi::thunk::ThunkTier>), LoadError> {
        let canon_dll = canonical_win32_dll(dll);
        let key = (canon_dll.clone(), symbol.to_string());
        if let Some(&existing) = self.stub_index_by_key.get(&key) {
            let tier = self.meta.resolve(dll, symbol).ok().map(|m| m.tier);
            return Ok((existing, tier));
        }
        if is_crt_data_import(dll, symbol) {
            let data_va = self.next_crt_data_va;
            if data_va + WIN32_CRT_DATA_STRIDE > WIN32_CRT_DATA_BASE + WIN32_CRT_DATA_SIZE as u64 {
                return Err(LoadError::Unsupported(
                    "Win32 CRT data import region exhausted".into(),
                ));
            }
            self.next_crt_data_va = data_va + WIN32_CRT_DATA_STRIDE;
            self.crt_data_used = true;
            self.stub_index_by_key.insert(key, data_va);
            return Ok((data_va, None));
        }

        let resolved = self.meta.resolve(dll, symbol);
        let (stub_dll, arg_count, fp_args, has_fp_ret, tier) = match resolved {
            Ok(meta) => (
                meta.dll.clone(),
                meta.int_arg_count(),
                meta.fp_args,
                meta.has_fp_ret,
                Some(meta.tier),
            ),
            Err(_) if self.opts.allow_unknown_os_imports => (canon_dll.clone(), 0, 0, false, None),
            Err(_) => {
                return Err(LoadError::Unsupported(format!(
                    "unknown Win32 import: {}!{symbol}",
                    normalize_dll_name(dll)
                )));
            }
        };

        let stub_va = self.next_stub_va;
        if stub_va >= WIN32_STUB_END {
            return Err(LoadError::Unsupported(
                "Win32 synthetic stub space exhausted".into(),
            ));
        }
        self.next_stub_va = stub_va.saturating_add(WIN32_STUB_STRIDE);

        self.stub_index_by_key.insert(key, stub_va);
        self.stub_map
            .insert(stub_va, (stub_dll.clone(), symbol.to_string()));
        self.external_stubs.push(ExternalStub {
            stub_va,
            abi: StubAbi::Win64,
            library: stub_dll,
            symbol: symbol.to_string(),
            arg_count,
            fp_args,
            has_fp_ret,
        });
        Ok((stub_va, tier))
    }

    fn ensure_guest_dll_loaded(&mut self, dll_name: &str) -> Result<Option<usize>, LoadError> {
        let norm = normalize_dll_name(dll_name);
        if let Some(&idx) = self.loaded_dll_indices.get(&norm) {
            return Ok(Some(idx));
        }
        if self.loading_in_progress.contains(&norm) {
            return Ok(None);
        }
        let Some(dll_bytes) = find_guest_dll_bytes(&self.opts, &norm) else {
            return Ok(None);
        };

        let pe = parse_pe64(&dll_bytes)?;
        let size_of_image = pe
            .header
            .optional_header
            .as_ref()
            .map(|oh| oh.windows_fields.size_of_image as u64)
            .unwrap_or(GUEST_DLL_STRIDE);
        let span = align_up(size_of_image.max(1), GUEST_DLL_STRIDE);
        let dll_base = align_up(self.next_dll_base, GUEST_DLL_STRIDE);
        if dll_base.saturating_add(span) > GUEST_DLL_END {
            return Err(LoadError::Unsupported(format!(
                "guest DLL address space exhausted while loading {norm}"
            )));
        }
        self.next_dll_base = dll_base.saturating_add(span);

        self.loading_in_progress.insert(norm.clone());
        let parsed = self.load_module(&dll_bytes, &pe, dll_base, true)?;
        self.loading_in_progress.remove(&norm);

        let mut exports = BTreeMap::new();
        let mut exports_by_ordinal = BTreeMap::new();
        for exp in parsed.exports {
            exports.insert(exp.name.clone(), exp.clone());
            exports_by_ordinal.insert(exp.ordinal, exp);
        }

        if let Some(ref tls) = parsed.tls {
            self.init_array.extend(tls.callbacks.iter().copied());
        }
        if pe.entry != 0 {
            self.guest_dll_entries.push((dll_base, parsed.entry_pc));
        }
        self.all_segments.extend(parsed.segments);

        let idx = self.guest_dlls.len();
        self.loaded_dll_indices.insert(norm.clone(), idx);
        self.guest_dlls.push(LoadedGuestDll {
            name: norm,
            image_base: dll_base,
            entry_pc: parsed.entry_pc,
            size_of_image: parsed.size_of_image,
            exports,
            exports_by_ordinal,
            relocations: parsed.relocations,
            seh_entries: parsed.seh_entries,
            tls: parsed.tls,
        });
        Ok(Some(idx))
    }

    fn resolve_guest_export(
        &mut self,
        dll_idx: usize,
        symbol: &str,
        ordinal: u16,
    ) -> Result<Option<(u64, Option<chimera_abi::thunk::ThunkTier>)>, LoadError> {
        let exp = {
            let dll = &self.guest_dlls[dll_idx];
            if let Some(e) = dll.exports.get(symbol) {
                Some(e.clone())
            } else if symbol.starts_with("ORDINAL ") || symbol.is_empty() {
                dll.exports_by_ordinal.get(&ordinal).cloned()
            } else {
                None
            }
        };
        let Some(exp) = exp else {
            return Ok(None);
        };
        if let Some(ref reexp) = exp.reexport {
            if let Some((fwd_lib, fwd_sym)) = reexp.split_once('.') {
                let fwd_dll = normalize_dll_name(fwd_lib);
                if let Some(target_idx) = self.ensure_guest_dll_loaded(&fwd_dll)? {
                    if let Some(res) = self.resolve_guest_export(target_idx, fwd_sym, 0)? {
                        return Ok(Some(res));
                    }
                }
                let (stub_va, tier) = self.allocate_stub(&fwd_dll, fwd_sym)?;
                return Ok(Some((stub_va, tier)));
            }
        }
        Ok(Some((exp.va, None)))
    }

    fn load_module(
        &mut self,
        bytes: &[u8],
        pe: &PE<'_>,
        actual_base: u64,
        _is_dll: bool,
    ) -> Result<ParsedModule, LoadError> {
        let preferred_base = pe.image_base;
        let size_of_image = pe
            .header
            .optional_header
            .as_ref()
            .map(|oh| oh.windows_fields.size_of_image as u64)
            .unwrap_or(0);
        let entry_pc = actual_base.saturating_add(pe.entry as u64);

        let mut segments = build_sections(bytes, pe, actual_base);
        let (relocations, patched_dir64_vas) =
            apply_relocations(pe, &mut segments, preferred_base, actual_base);
        let exports = parse_exports(pe, actual_base);
        let seh_entries = parse_seh(pe);
        let tls = parse_tls(
            pe,
            &segments,
            preferred_base,
            actual_base,
            size_of_image,
            &patched_dir64_vas,
        );

        let mut imports = Vec::with_capacity(pe.imports.len());
        for imp in &pe.imports {
            let iat_va = actual_base.saturating_add(imp.offset as u64);
            let raw_sym = imp.name.as_ref();
            let resolved_sym_owned: String;
            let sym: &str = if (raw_sym.starts_with("ORDINAL ") || raw_sym.is_empty())
                && normalize_dll_name(imp.dll) == "ws2_32.dll"
            {
                if let Some(ws_name) = resolve_ws2_ordinal(imp.ordinal) {
                    ws_name
                } else {
                    resolved_sym_owned = format!("ORD#{}", imp.ordinal);
                    &resolved_sym_owned
                }
            } else {
                raw_sym
            };

            let host_bridged = is_known_os_dll(imp.dll);
            if !host_bridged {
                if let Some(dll_idx) = self.ensure_guest_dll_loaded(imp.dll)? {
                    let target_va = self
                        .resolve_guest_export(dll_idx, sym, imp.ordinal)?
                        .ok_or_else(|| {
                            LoadError::Unsupported(format!(
                                "guest DLL {} does not export {sym} (ordinal {})",
                                imp.dll, imp.ordinal
                            ))
                        })?;
                    write_seg_u64(&mut segments, iat_va, target_va.0);
                    imports.push(BoundImport {
                        dll: normalize_dll_name(imp.dll),
                        symbol: sym.to_string(),
                        iat_va,
                        stub_va: target_va.0,
                        tier: target_va.1,
                    });
                    continue;
                }
            }
            let (stub_va, tier) = self.allocate_stub(imp.dll, sym)?;
            write_seg_u64(&mut segments, iat_va, stub_va);
            imports.push(BoundImport {
                dll: normalize_dll_name(imp.dll),
                symbol: sym.to_string(),
                iat_va,
                stub_va,
                tier,
            });
        }

        Ok(ParsedModule {
            image_base: actual_base,
            entry_pc,
            size_of_image,
            segments,
            imports,
            exports,
            relocations,
            seh_entries,
            tls,
        })
    }
}

/// Load a PE32+ x86-64 executable or DLL with default fail-closed options.
pub fn load_pe32_plus(bytes: &[u8]) -> Result<PeLoadedImage, LoadError> {
    load_pe32_plus_with_options(bytes, &PeLoadOptions::default())
}

/// Load a PE32+ x86-64 image with in-memory guest DLL dependencies (useful in tests).
pub fn load_pe32_plus_with_dlls(
    bytes: &[u8],
    guest_dlls: &[(&str, &[u8])],
) -> Result<PeLoadedImage, LoadError> {
    let mut opts = PeLoadOptions::default();
    for &(name, raw) in guest_dlls {
        opts.guest_dll_bytes
            .insert(normalize_dll_name(name), raw.to_vec());
    }
    load_pe32_plus_with_options(bytes, &opts)
}

/// Load a PE32+ x86-64 image from disk, automatically adding its parent directory to DLL search paths.
pub fn load_pe32_plus_from_path(
    path: impl AsRef<Path>,
    opts: &PeLoadOptions,
) -> Result<PeLoadedImage, LoadError> {
    let path = path.as_ref();
    let bytes = fs::read(path).map_err(|e| LoadError::Parse(format!("{}: {e}", path.display())))?;
    let mut eff = opts.clone();
    if let Some(parent) = path.parent() {
        if !eff.dll_search_dirs.iter().any(|p| p == parent) {
            eff.dll_search_dirs.push(parent.to_path_buf());
        }
    }
    load_pe32_plus_with_options(&bytes, &eff)
}

/// Load a PE32+ x86-64 image with explicit relocation, search path, and stub policy options.
pub fn load_pe32_plus_with_options(
    bytes: &[u8],
    opts: &PeLoadOptions,
) -> Result<PeLoadedImage, LoadError> {
    let pe = parse_pe64(bytes)?;
    let actual_base = opts.forced_image_base.unwrap_or(pe.image_base);

    let mut state = LoaderState {
        opts: opts.clone(),
        meta: Win32MetaRegistry::with_defaults(),
        next_dll_base: GUEST_DLL_BASE,
        next_stub_va: WIN32_STUB_BASE,
        next_crt_data_va: WIN32_CRT_DATA_BASE,
        crt_data_used: false,
        stub_index_by_key: BTreeMap::new(),
        external_stubs: Vec::new(),
        stub_map: BTreeMap::new(),
        loaded_dll_indices: BTreeMap::new(),
        loading_in_progress: BTreeSet::new(),
        guest_dlls: Vec::new(),
        guest_dll_entries: Vec::new(),
        all_segments: Vec::new(),
        init_array: Vec::new(),
    };

    let main_mod = state.load_module(bytes, &pe, actual_base, pe.is_lib)?;
    if let Some(ref tls) = main_mod.tls {
        let mut combined = tls.callbacks.clone();
        combined.extend(state.init_array.iter().copied());
        state.init_array = combined;
    }

    let mut combined_segments = main_mod.segments;
    // Map PE headers at image_base (real Windows maps SizeOfHeaders as read-only at ImageBase;
    // standard MinGW/MSVC CRT startup inspects MZ/PE headers via __ImageBase).
    let hdr_len = pe
        .header
        .optional_header
        .as_ref()
        .map(|oh| oh.windows_fields.size_of_headers as usize)
        .unwrap_or(0x1000)
        .min(bytes.len())
        .max(0x200.min(bytes.len()));
    if hdr_len > 0
        && !combined_segments
            .iter()
            .any(|seg| seg.vaddr == main_mod.image_base)
    {
        combined_segments.insert(
            0,
            Segment {
                vaddr: main_mod.image_base,
                memsz: hdr_len as u64,
                data: bytes[..hdr_len].to_vec(),
                flags: 4, // PF_R
            },
        );
    }
    if state.crt_data_used {
        combined_segments.push(Segment {
            vaddr: WIN32_CRT_DATA_BASE,
            memsz: WIN32_CRT_DATA_SIZE as u64,
            data: vec![0u8; WIN32_CRT_DATA_SIZE],
            flags: 6, // PF_R | PF_W
        });
    }
    combined_segments.extend(state.all_segments);

    let image = LoadedImage {
        format: BinaryFormat::Pe32PlusX86_64,
        entry_pc: main_mod.entry_pc,
        image_base: main_mod.image_base,
        segments: combined_segments,
        imports: main_mod.imports,
        stub_map: state.stub_map,
        phdr: None,
    };

    Ok(PeLoadedImage {
        image,
        external_stubs: state.external_stubs,
        exports: main_mod.exports,
        relocations: main_mod.relocations,
        seh_entries: main_mod.seh_entries,
        tls: main_mod.tls,
        init_array: state.init_array,
        guest_dll_entries: state.guest_dll_entries,
        guest_dlls: state.guest_dlls,
        size_of_image: main_mod.size_of_image,
    })
}
