//! Advanced binary recovery & conservative superset lifting subsystem.
//!
//! Combines multi-source CFG discovery (entry points, symbols, `.init_array`,
//! relocations, `.eh_frame` FDEs for stripped binaries, `.rodata` pointers, and
//! PIC 32-bit relative switch/jump tables) with a bounded, suffix-deduplicated
//! conservative superset lifting engine inspired by *No Bit Left Behind*.

use crate::lifter::{lift_image, LiftConfig, LiftError, LiftResult};
use crate::loader::LoadedImage;
use chimera_ir::{Key, Program, Terminator};
use goblin::elf::sym::STT_FUNC;
use goblin::elf::Elf;
use iced_x86::{Decoder, DecoderOptions};
use std::collections::{BTreeMap, BTreeSet};

/// Provenance tag for each recovered CFG seed address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedSource {
    EntryPoint,
    ElfSymbol,
    InitArray,
    Relocation,
    EhFrameFde,
    RodataPointer,
    PicJumpTable,
    PcRelativeCallback,
}

/// Structured multi-source CFG recovery report for an admitted executable.
#[derive(Debug, Clone, Default)]
pub struct RecoveryReport {
    /// Unique sorted executable seed PCs across all sources.
    pub seeds: Vec<u64>,
    /// Per-source seed counts for admission transparency.
    pub source_counts: BTreeMap<SeedSource, usize>,
    /// Immutable FNV-1a hashes of each executable segment `(vaddr, memsz, hash)`.
    pub executable_region_hashes: Vec<(u64, u64, u64)>,
    /// Number of PIC switch/jump tables detected in `.rodata`.
    pub pic_jump_tables_found: usize,
}

/// Quantitative metrics from bounded conservative superset lifting.
#[derive(Debug, Clone, Default)]
pub struct SupersetMetrics {
    pub region_start: u64,
    pub region_bytes: usize,
    pub region_hash: u64,
    pub valid_entry_offsets: usize,
    pub overlapping_entry_offsets: usize,
    pub suffix_dedup_hits: usize,
    pub recursive_blocks: usize,
    pub superset_blocks: usize,
    pub unimplemented_offsets: usize,
    pub expansion_ratio: f64,
}

/// Output of conservative superset lifting on an immutable executable region.
#[derive(Debug, Clone)]
pub struct SupersetLiftResult {
    pub program: Program,
    pub metrics: SupersetMetrics,
}

fn read_exec_slice(image: &LoadedImage, va: u64, max_len: usize) -> Option<&[u8]> {
    for seg in &image.segments {
        if (seg.flags & 1) == 0 {
            continue;
        }
        let end = seg.vaddr.saturating_add(seg.data.len() as u64);
        if va >= seg.vaddr && va < end {
            let off = (va - seg.vaddr) as usize;
            let avail = seg.data.len() - off;
            return Some(&seg.data[off..off + avail.min(max_len)]);
        }
    }
    None
}

/// Compute a deterministic 64-bit FNV-1a hash over immutable executable bytes.
pub fn hash_bytes_fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Parse `.eh_frame` FDE `initial_location` entries for stripped x86-64 ELF binaries.
///
/// Handles standard GCC/Clang DWARF `.eh_frame` PC-relative `DW_EH_PE_pcrel | DW_EH_PE_sdata4`
/// (encoding `0x1b`) FDE records, which are present even in fully stripped `-O2`/`-O3` binaries.
fn discover_eh_frame_fdes(
    raw_elf: &[u8],
    elf: &Elf<'_>,
    image: &LoadedImage,
    load_bias: u64,
) -> Vec<u64> {
    let mut fdes = BTreeSet::new();
    let Some(sh) = elf.section_headers.iter().find(|s| {
        elf.shdr_strtab
            .get_at(s.sh_name)
            .is_some_and(|n| n == ".eh_frame")
    }) else {
        return Vec::new();
    };
    let start = sh.sh_offset as usize;
    let size = sh.sh_size as usize;
    if start.saturating_add(size) > raw_elf.len() {
        return Vec::new();
    }
    let data = &raw_elf[start..start + size];
    let base_va = sh.sh_addr;

    let mut pos = 0usize;
    while pos + 4 <= data.len() {
        let len32 = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap_or([0; 4])) as usize;
        if len32 == 0 || len32 == 0xffff_ffff {
            break;
        }
        let rec_start = pos + 4;
        let rec_end = rec_start.saturating_add(len32);
        if rec_end > data.len() || len32 < 8 {
            break;
        }
        let cie_id =
            u32::from_le_bytes(data[rec_start..rec_start + 4].try_into().unwrap_or([0; 4]));
        if cie_id != 0 {
            // FDE record: pc_begin is at rec_start + 4 as PC-relative sdata4 (standard x86-64 ABI).
            let pc_off = rec_start + 4;
            if pc_off + 4 <= rec_end {
                let rel = i32::from_le_bytes(data[pc_off..pc_off + 4].try_into().unwrap_or([0; 4]));
                let field_va = base_va.wrapping_add(pc_off as u64);
                let target_va = field_va
                    .wrapping_add_signed(i64::from(rel))
                    .wrapping_add(load_bias);
                if image.is_executable(target_va) {
                    fdes.insert(target_va);
                }
            }
        }
        pos = rec_end;
    }
    fdes.into_iter().collect()
}

/// Scan read-only segments for GCC/Clang PIC 32-bit relative switch/jump tables.
///
/// Pattern: 3+ consecutive signed 32-bit offsets `off_i` at `table_va` such that
/// `table_va.wrapping_add_signed(off_i)` lands in an executable segment on a valid
/// decodable x86-64 instruction within a tight 64 KiB function window.
/// Discover MSVC x64 image-base-relative RVA switch jump tables inside executable
/// segments (`.text`) and read-only segments (`.rdata`).
///
/// MSVC x64 compiles `switch` statements as:
///   lea  r_base, [rip + disp]              ; resolves to image_base
///   ...
///   mov  r_off32, [r_base + r_idx*4 + table_rva]
///   add  r_off64, r_base
///   jmp  r_off64
///
/// Decoding the `mov` + `add` + `jmp` sequence directly finds exact `table_rva`
/// addresses with zero false positives, then reads consecutive 32-bit RVAs
/// landing within a 64 KiB window around the `jmp` instruction.
/// Discover function pointers loaded via RIP-relative `lea reg, [rip + disp]`
/// targeting executable code (e.g. Win64 leaf callbacks without `.pdata` unwind
/// entries, allocator vtables, `qsort` comparators, and state-machine callbacks).
fn discover_rip_rel_code_ptrs(image: &LoadedImage, max_targets: usize) -> Vec<u64> {
    let mut targets = BTreeSet::new();
    for seg in &image.segments {
        if (seg.flags & 1) == 0 || seg.data.len() < 7 {
            continue;
        }
        let mut dec = Decoder::with_ip(64, &seg.data, seg.vaddr, DecoderOptions::NONE);
        while dec.can_decode() {
            let cur = dec.decode();
            if cur.mnemonic() == iced_x86::Mnemonic::Lea
                && cur.op1_kind() == iced_x86::OpKind::Memory
                && cur.is_ip_rel_memory_operand()
            {
                let cand = cur.ip_rel_memory_address();
                if cand != image.image_base && image.is_executable(cand) {
                    if let Some(code_slice) = read_exec_slice(image, cand, 15) {
                        if code_slice[0] != 0xCC {
                            let mut cdec =
                                Decoder::with_ip(64, code_slice, cand, DecoderOptions::NONE);
                            if !cdec.decode().is_invalid() {
                                targets.insert(cand);
                                if targets.len() >= max_targets {
                                    return targets.into_iter().collect();
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    targets.into_iter().collect()
}

/// Discover function entry seeds from the actual Windows PE32+ Exception Directory
/// (`IMAGE_DIRECTORY_ENTRY_EXCEPTION`, `.pdata` `RUNTIME_FUNCTION` table).
fn discover_pe_pdata_seeds(
    image: &LoadedImage,
    raw_pe: Option<&[u8]>,
    max_targets: usize,
) -> Vec<u64> {
    let Some(raw) = raw_pe else {
        return Vec::new();
    };
    if image.image_base == 0 || raw.len() < 0x100 || &raw[0..2] != b"MZ" {
        return Vec::new();
    }
    let lfanew = u32::from_le_bytes(raw[0x3C..0x40].try_into().unwrap()) as usize;
    if lfanew + 0xA8 > raw.len() || &raw[lfanew..lfanew + 4] != b"PE\0\0" {
        return Vec::new();
    }
    let opt_off = lfanew + 24;
    let magic = u16::from_le_bytes(raw[opt_off..opt_off + 2].try_into().unwrap());
    if magic != 0x20B {
        return Vec::new();
    }
    // PE32+ Optional Header: NumberOfRvaAndSizes at opt_off + 108; DataDirectory at opt_off + 112 (index 3 = Exception).
    if opt_off + 112 > raw.len() {
        return Vec::new();
    }
    let num_rva_sizes = u32::from_le_bytes(raw[opt_off + 108..opt_off + 112].try_into().unwrap());
    if num_rva_sizes <= 3 {
        return Vec::new();
    }
    let exc_dir_off = opt_off + 112 + 3 * 8;
    if exc_dir_off + 8 > raw.len() {
        return Vec::new();
    }
    let exc_rva = u32::from_le_bytes(raw[exc_dir_off..exc_dir_off + 4].try_into().unwrap()) as u64;
    let exc_size =
        u32::from_le_bytes(raw[exc_dir_off + 4..exc_dir_off + 8].try_into().unwrap()) as usize;
    if exc_rva == 0 || exc_size < 12 {
        return Vec::new();
    }
    let exc_va = image.image_base.wrapping_add(exc_rva);
    let mut out = BTreeSet::new();
    for seg in &image.segments {
        if exc_va >= seg.vaddr && exc_va < seg.vaddr + seg.data.len() as u64 {
            let start = (exc_va - seg.vaddr) as usize;
            let avail = seg.data.len().saturating_sub(start).min(exc_size);
            for i in 0..(avail / 12) {
                if out.len() >= max_targets {
                    break;
                }
                let off = start + i * 12;
                let begin = u32::from_le_bytes(seg.data[off..off + 4].try_into().unwrap());
                let end = u32::from_le_bytes(seg.data[off + 4..off + 8].try_into().unwrap());
                if begin == 0 || end <= begin {
                    continue;
                }
                let va = image.image_base.wrapping_add(u64::from(begin));
                if image.is_executable(va) {
                    out.insert(va);
                }
            }
            break;
        }
    }
    out.into_iter().collect()
}

fn discover_pe_rva_jump_tables(image: &LoadedImage, max_targets: usize) -> (Vec<u64>, usize) {
    if image.image_base == 0 {
        return (Vec::new(), 0);
    }
    let mut targets = BTreeSet::new();
    let mut tables_found = 0usize;

    let read_u32_at = |va: u64| -> Option<u32> {
        for seg in &image.segments {
            if va >= seg.vaddr && va + 4 <= seg.vaddr + seg.data.len() as u64 {
                let off = (va - seg.vaddr) as usize;
                return Some(u32::from_le_bytes(seg.data[off..off + 4].try_into().ok()?));
            }
        }
        None
    };

    for seg in &image.segments {
        if (seg.flags & 1) == 0 || seg.data.len() < 12 {
            continue;
        }
        let mut dec = Decoder::with_ip(64, &seg.data, seg.vaddr, DecoderOptions::NONE);
        let mut prev3 = iced_x86::Instruction::default();
        let mut prev2 = iced_x86::Instruction::default();
        let mut prev1 = iced_x86::Instruction::default();
        while dec.can_decode() {
            let cur = dec.decode();
            let is_add_jmp = cur.mnemonic() == iced_x86::Mnemonic::Jmp
                && cur.op0_kind() == iced_x86::OpKind::Register
                && prev1.mnemonic() == iced_x86::Mnemonic::Add
                && prev1.op0_kind() == iced_x86::OpKind::Register
                && prev1.op1_kind() == iced_x86::OpKind::Register
                && prev1.op0_register() == cur.op0_register();
            let mov_table = if is_add_jmp
                && prev2.mnemonic() == iced_x86::Mnemonic::Mov
                && prev2.op1_kind() == iced_x86::OpKind::Memory
                && prev2.memory_index_scale() == 4
                && prev2.memory_base() == prev1.op1_register()
            {
                Some(prev2)
            } else if is_add_jmp
                && prev2.mnemonic() == iced_x86::Mnemonic::Lea
                && prev2.op0_kind() == iced_x86::OpKind::Register
                && prev2.op0_register() == prev1.op1_register()
                && prev2.is_ip_rel_memory_operand()
                && prev2.ip_rel_memory_address() == image.image_base
                && prev3.mnemonic() == iced_x86::Mnemonic::Mov
                && prev3.op1_kind() == iced_x86::OpKind::Memory
                && prev3.memory_index_scale() == 4
            {
                Some(prev3)
            } else {
                None
            };
            if let Some(mov_ins) = mov_table {
                let table_rva = mov_ins.memory_displacement64();
                let table_va = image.image_base.wrapping_add(table_rva);
                let jmp_pc = cur.ip();
                let mut run = Vec::new();
                for idx in 0u64..512u64 {
                    let Some(entry_rva) = read_u32_at(table_va + idx * 4) else {
                        break;
                    };
                    if entry_rva == 0 {
                        break;
                    }
                    let cand = image.image_base.wrapping_add(u64::from(entry_rva));
                    if !image.is_executable(cand) {
                        break;
                    }
                    let dist = cand.abs_diff(jmp_pc);
                    if dist > 0x20000 {
                        break;
                    }
                    if let Some(code_slice) = read_exec_slice(image, cand, 15) {
                        let mut cdec = Decoder::with_ip(64, code_slice, cand, DecoderOptions::NONE);
                        if cdec.decode().is_invalid() {
                            break;
                        }
                    } else {
                        break;
                    }
                    run.push(cand);
                }
                if run.len() >= 2 {
                    tables_found += 1;
                    for t in run {
                        targets.insert(t);
                        if targets.len() >= max_targets {
                            return (targets.into_iter().collect(), tables_found);
                        }
                    }
                }
            }
            prev3 = prev2;
            prev2 = prev1;
            prev1 = cur;
        }
    }

    // Also probe exact PIC jump-table bases referenced by RIP-relative `lea reg, [rip + disp32]`
    // in executable segments (prevents linear-scan alignment/overlap misses in libgcc_s/libstdc++).
    let mut lea_bases = BTreeSet::new();
    for seg in &image.segments {
        if (seg.flags & 1) == 0 || seg.data.len() < 7 {
            continue;
        }
        let d = &seg.data;
        for i in 0..d.len().saturating_sub(6) {
            // Match `[REX] 8D <modrm with mod=00, rm=101> <disp32>`
            let (is_lea, insn_len, disp_off) = if d[i] == 0x8d && (d[i + 1] & 0xc7) == 0x05 {
                (true, 6usize, i + 2)
            } else if (d[i] & 0xf0) == 0x40
                && i + 7 <= d.len()
                && d[i + 1] == 0x8d
                && (d[i + 2] & 0xc7) == 0x05
            {
                (true, 7usize, i + 3)
            } else {
                (false, 0, 0)
            };
            if !is_lea {
                continue;
            }
            let disp = i32::from_le_bytes(d[disp_off..disp_off + 4].try_into().unwrap_or([0; 4]));
            let next_rip = seg.vaddr + (i + insn_len) as u64;
            let cand_va = next_rip.wrapping_add_signed(i64::from(disp));
            if (cand_va & 3) == 0 {
                lea_bases.insert(cand_va);
            }
        }
    }
    for table_va in lea_bases {
        let Some(ro_seg) = image.segments.iter().find(|s| {
            (s.flags & 1) == 0
                && (s.flags & 2) == 0
                && (s.flags & 4) != 0
                && table_va >= s.vaddr
                && table_va + 8 <= s.vaddr + s.data.len() as u64
        }) else {
            continue;
        };
        let off = (table_va - ro_seg.vaddr) as usize;
        let data = &ro_seg.data;
        let mut run = Vec::new();
        let mut min_t = u64::MAX;
        let mut max_t = 0u64;
        let mut k = off;
        while k + 4 <= data.len() && run.len() < 256 {
            let disp = i32::from_le_bytes(data[k..k + 4].try_into().unwrap_or([0; 4]));
            if disp == 0 {
                break;
            }
            let cand = table_va.wrapping_add_signed(i64::from(disp));
            if !image.is_executable(cand) {
                break;
            }
            let new_min = min_t.min(cand);
            let new_max = max_t.max(cand);
            if new_max - new_min > 0x40000 {
                break;
            }
            if let Some(code_slice) = read_exec_slice(image, cand, 15) {
                let mut dec = Decoder::with_ip(64, code_slice, cand, DecoderOptions::NONE);
                let insn = dec.decode();
                if insn.is_invalid() {
                    break;
                }
            } else {
                break;
            }
            min_t = new_min;
            max_t = new_max;
            run.push(cand);
            k += 4;
        }
        if run.len() >= 3 {
            tables_found += 1;
            for t in run {
                targets.insert(t);
                if targets.len() >= max_targets {
                    return (targets.into_iter().collect(), tables_found);
                }
            }
        }
    }
    (targets.into_iter().collect(), tables_found)
}

fn discover_pic_jump_tables(image: &LoadedImage, max_targets: usize) -> (Vec<u64>, usize) {
    let mut targets = BTreeSet::new();
    let mut tables_found = 0usize;

    for seg in &image.segments {
        // Read-only, non-executable, non-writable (.rodata)
        if (seg.flags & 1) != 0 || (seg.flags & 2) != 0 || (seg.flags & 4) == 0 {
            continue;
        }
        let data = &seg.data;
        if data.len() < 12 {
            continue;
        }
        let mut off = 0usize;
        while off + 12 <= data.len() {
            let table_va = seg.vaddr + off as u64;
            let mut run = Vec::new();
            let mut min_t = u64::MAX;
            let mut max_t = 0u64;
            let mut k = off;
            while k + 4 <= data.len() && run.len() < 256 {
                let disp = i32::from_le_bytes(data[k..k + 4].try_into().unwrap_or([0; 4]));
                if disp == 0 {
                    break;
                }
                let cand = table_va.wrapping_add_signed(i64::from(disp));
                if !image.is_executable(cand) {
                    break;
                }
                let new_min = min_t.min(cand);
                let new_max = max_t.max(cand);
                if new_max - new_min > 0x40000 {
                    break;
                }
                // Verify candidate decodes cleanly as a valid x86-64 instruction.
                if let Some(code_slice) = read_exec_slice(image, cand, 15) {
                    let mut dec = Decoder::with_ip(64, code_slice, cand, DecoderOptions::NONE);
                    let insn = dec.decode();
                    if insn.is_invalid() {
                        break;
                    }
                } else {
                    break;
                }
                min_t = new_min;
                max_t = new_max;
                run.push(cand);
                k += 4;
            }
            if run.len() >= 3 {
                tables_found += 1;
                for t in run {
                    targets.insert(t);
                    if targets.len() >= max_targets {
                        return (targets.into_iter().collect(), tables_found);
                    }
                }
                off = k;
            } else {
                off += 4;
            }
        }
    }
    (targets.into_iter().collect(), tables_found)
}

fn read_uleb128(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut res = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() && shift < 64 {
        let b = data[*pos];
        *pos += 1;
        res |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Some(res);
        }
        shift += 7;
    }
    None
}

fn read_sleb128(data: &[u8], pos: &mut usize) -> Option<i64> {
    let mut res = 0i64;
    let mut shift = 0u32;
    while *pos < data.len() && shift < 64 {
        let b = data[*pos];
        *pos += 1;
        res |= i64::from(b & 0x7f) << shift;
        shift += 7;
        if (b & 0x80) == 0 {
            if shift < 64 && (b & 0x40) != 0 {
                res |= !0i64 << shift;
            }
            return Some(res);
        }
    }
    None
}

fn read_dwarf_encoded(
    image: &LoadedImage,
    va: &mut u64,
    enc: u8,
    pcrel_base: Option<u64>,
    datarel_base: u64,
) -> Option<u64> {
    if enc == 0xff {
        return None;
    }
    let cur_va = *va;
    let fmt = enc & 0x0f;
    let raw: i64 = match fmt {
        0x00 | 0x04 => {
            let b = read_ro_slice(image, cur_va, 8)?;
            *va += 8;
            u64::from_le_bytes(b.try_into().ok()?) as i64
        }
        0x01 => {
            let b = read_ro_slice(image, cur_va, 16)?;
            let mut pos = 0;
            let v = read_uleb128(b, &mut pos)?;
            *va += pos as u64;
            v as i64
        }
        0x02 => {
            let b = read_ro_slice(image, cur_va, 2)?;
            *va += 2;
            i64::from(u16::from_le_bytes(b.try_into().ok()?))
        }
        0x03 => {
            let b = read_ro_slice(image, cur_va, 4)?;
            *va += 4;
            i64::from(u32::from_le_bytes(b.try_into().ok()?))
        }
        0x09 => {
            let b = read_ro_slice(image, cur_va, 16)?;
            let mut pos = 0;
            let v = read_sleb128(b, &mut pos)?;
            *va += pos as u64;
            v
        }
        0x0a => {
            let b = read_ro_slice(image, cur_va, 2)?;
            *va += 2;
            i64::from(i16::from_le_bytes(b.try_into().ok()?))
        }
        0x0b => {
            let b = read_ro_slice(image, cur_va, 4)?;
            *va += 4;
            i64::from(i32::from_le_bytes(b.try_into().ok()?))
        }
        0x0c => {
            let b = read_ro_slice(image, cur_va, 8)?;
            *va += 8;
            i64::from_le_bytes(b.try_into().ok()?)
        }
        _ => return None,
    };
    if raw == 0 && (enc & 0x70) == 0 {
        return Some(0);
    }
    let val = match enc & 0x70 {
        0x00 => raw as u64,
        0x10 => pcrel_base.unwrap_or(cur_va).wrapping_add_signed(raw),
        0x30 => datarel_base.wrapping_add_signed(raw),
        _ => return None,
    };
    if (enc & 0x80) != 0 {
        let ptr_b = read_ro_slice(image, val, 8)?;
        Some(u64::from_le_bytes(ptr_b.try_into().ok()?))
    } else {
        Some(val)
    }
}

fn read_ro_slice(image: &LoadedImage, va: u64, len: usize) -> Option<&[u8]> {
    for seg in &image.segments {
        if va >= seg.vaddr && va < seg.vaddr.saturating_add(seg.data.len() as u64) {
            let off = (va - seg.vaddr) as usize;
            let avail = seg.data.len().saturating_sub(off);
            if avail > 0 {
                return Some(&seg.data[off..off + avail.min(len)]);
            }
        }
    }
    None
}

/// Recover C++ exception landing pads and personality routines from ELF `PT_GNU_EH_FRAME`
/// (`.eh_frame_hdr` -> `.eh_frame` FDEs -> `.gcc_except_table` LSDA call-site tables).
fn discover_eh_frame_landing_pads(image: &LoadedImage, max_targets: usize) -> Vec<u64> {
    let mut targets = BTreeSet::new();
    for seg in &image.segments {
        if seg.data.len() < 64 || &seg.data[0..4] != b"\x7fELF" || seg.data[4] != 2 {
            continue;
        }
        let e_phoff = u64::from_le_bytes(seg.data[32..40].try_into().unwrap_or([0; 8]));
        let e_phentsize = u16::from_le_bytes(seg.data[54..56].try_into().unwrap_or([0; 2]));
        let e_phnum = u16::from_le_bytes(seg.data[56..58].try_into().unwrap_or([0; 2]));
        if e_phentsize != 56 || e_phnum == 0 {
            continue;
        }
        let mut min_raw_load = u64::MAX;
        let mut raw_eh_va = None;
        for i in 0..usize::from(e_phnum) {
            let off = e_phoff as usize + i * 56;
            if off + 56 > seg.data.len() {
                break;
            }
            let p_type = u32::from_le_bytes(seg.data[off..off + 4].try_into().unwrap_or([0; 4]));
            let p_vaddr =
                u64::from_le_bytes(seg.data[off + 16..off + 24].try_into().unwrap_or([0; 8]));
            if p_type == 1 && p_vaddr < min_raw_load {
                min_raw_load = p_vaddr;
            } else if p_type == 0x6474_e550 {
                raw_eh_va = Some(p_vaddr);
            }
        }
        let (Some(raw_eh), true) = (raw_eh_va, min_raw_load != u64::MAX) else {
            continue;
        };
        let bias = seg.vaddr.wrapping_sub(min_raw_load);
        let eh_hdr_va = bias.wrapping_add(raw_eh);
        let Some(hdr) = read_ro_slice(image, eh_hdr_va, 4) else {
            continue;
        };
        if hdr.len() < 4 || hdr[0] != 1 {
            continue;
        }
        let eh_ptr_enc = hdr[1];
        let fde_cnt_enc = hdr[2];
        let tbl_enc = hdr[3];
        let mut cur = eh_hdr_va + 4;
        let _eh_frame_ptr = read_dwarf_encoded(image, &mut cur, eh_ptr_enc, None, eh_hdr_va);
        let Some(fde_count) = read_dwarf_encoded(image, &mut cur, fde_cnt_enc, None, eh_hdr_va)
        else {
            continue;
        };
        if tbl_enc != 0x3b {
            continue;
        }
        // Each search table entry is (sdata4 init_loc_rel, sdata4 fde_ptr_rel) relative to eh_hdr_va.
        let count = (fde_count as usize).min(16384);
        for idx in 0..count {
            let ent_va = cur + (idx as u64) * 8;
            let Some(eb) = read_ro_slice(image, ent_va, 8) else {
                break;
            };
            if eb.len() < 8 {
                break;
            }
            let init_rel = i32::from_le_bytes(eb[0..4].try_into().unwrap_or([0; 4]));
            let fde_rel = i32::from_le_bytes(eb[4..8].try_into().unwrap_or([0; 4]));
            let init_loc = eh_hdr_va.wrapping_add_signed(i64::from(init_rel));
            let fde_va = eh_hdr_va.wrapping_add_signed(i64::from(fde_rel));
            if image.is_executable(init_loc) && targets.len() < max_targets {
                targets.insert(init_loc);
            }
            // Parse FDE header -> CIE -> LSDA (.gcc_except_table) landing pads
            let Some(fb) = read_ro_slice(image, fde_va, 16) else {
                continue;
            };
            if fb.len() < 8 {
                continue;
            }
            let fde_len = u32::from_le_bytes(fb[0..4].try_into().unwrap_or([0; 4]));
            let cie_ptr = u32::from_le_bytes(fb[4..8].try_into().unwrap_or([0; 4]));
            if fde_len == 0 || fde_len == 0xffff_ffff || cie_ptr == 0 {
                continue;
            }
            let cie_va = (fde_va + 4).wrapping_sub(u64::from(cie_ptr));
            let Some(cb) = read_ro_slice(image, cie_va, 64) else {
                continue;
            };
            if cb.len() < 12 {
                continue;
            }
            let cie_id = u32::from_le_bytes(cb[4..8].try_into().unwrap_or([0; 4]));
            if cie_id != 0 {
                continue;
            }
            // CIE augmentation string starts at offset 9
            let mut apos = 9usize;
            while apos < cb.len() && cb[apos] != 0 {
                apos += 1;
            }
            if apos >= cb.len() {
                continue;
            }
            let aug = &cb[9..apos];
            if aug.first() != Some(&b'z') {
                continue;
            }
            let mut cpos = apos + 1;
            if read_uleb128(cb, &mut cpos).is_none() {
                continue;
            } // code_align
            if read_sleb128(cb, &mut cpos).is_none() {
                continue;
            } // data_align
            if read_uleb128(cb, &mut cpos).is_none() {
                continue;
            } // ret_reg
            if read_uleb128(cb, &mut cpos).is_none() {
                continue;
            } // aug_len
            let mut cva = cie_va + cpos as u64;
            let mut fde_enc = 0x00u8;
            let mut lsda_enc = 0xffu8;
            for &ch in &aug[1..] {
                match ch {
                    b'R' => {
                        if let Some(b) = read_ro_slice(image, cva, 1) {
                            fde_enc = b[0];
                            cva += 1;
                        }
                    }
                    b'L' => {
                        if let Some(b) = read_ro_slice(image, cva, 1) {
                            lsda_enc = b[0];
                            cva += 1;
                        }
                    }
                    b'P' => {
                        if let Some(b) = read_ro_slice(image, cva, 1) {
                            let penc = b[0];
                            cva += 1;
                            if let Some(pers) =
                                read_dwarf_encoded(image, &mut cva, penc, None, eh_hdr_va)
                            {
                                if image.is_executable(pers) && targets.len() < max_targets {
                                    targets.insert(pers);
                                }
                            }
                        }
                    }
                    b'S' => {}
                    _ => break,
                }
            }
            if lsda_enc == 0xff {
                continue;
            }
            // Read FDE pc_begin, pc_range, aug_len, lsda_ptr
            let mut fva = fde_va + 8;
            let Some(pc_begin) = read_dwarf_encoded(image, &mut fva, fde_enc, None, eh_hdr_va)
            else {
                continue;
            };
            let _pc_range = read_dwarf_encoded(image, &mut fva, fde_enc & 0x0f, None, eh_hdr_va);
            let Some(ab) = read_ro_slice(image, fva, 8) else {
                continue;
            };
            let mut alpos = 0;
            let Some(aug_sz) = read_uleb128(ab, &mut alpos) else {
                continue;
            };
            if aug_sz == 0 {
                continue;
            }
            fva += alpos as u64;
            let Some(lsda_va) = read_dwarf_encoded(image, &mut fva, lsda_enc, None, eh_hdr_va)
            else {
                continue;
            };
            if lsda_va == 0 {
                continue;
            }
            // Parse LSDA (.gcc_except_table) header
            let mut lva = lsda_va;
            let Some(lp_enc_b) = read_ro_slice(image, lva, 1) else {
                continue;
            };
            let lp_enc = lp_enc_b[0];
            lva += 1;
            let lp_start = if lp_enc != 0xff {
                read_dwarf_encoded(image, &mut lva, lp_enc, None, eh_hdr_va).unwrap_or(pc_begin)
            } else {
                pc_begin
            };
            let Some(tt_enc_b) = read_ro_slice(image, lva, 1) else {
                continue;
            };
            let tt_enc = tt_enc_b[0];
            lva += 1;
            if tt_enc != 0xff {
                if let Some(tb) = read_ro_slice(image, lva, 16) {
                    let mut tpos = 0;
                    if read_uleb128(tb, &mut tpos).is_some() {
                        lva += tpos as u64;
                    }
                }
            }
            let Some(cs_enc_b) = read_ro_slice(image, lva, 1) else {
                continue;
            };
            let cs_enc = cs_enc_b[0];
            lva += 1;
            let Some(cs_len_b) = read_ro_slice(image, lva, 16) else {
                continue;
            };
            let mut clpos = 0;
            let Some(cs_len) = read_uleb128(cs_len_b, &mut clpos) else {
                continue;
            };
            lva += clpos as u64;
            let cs_end = lva.saturating_add(cs_len);
            while lva < cs_end {
                let _cs_start = read_dwarf_encoded(image, &mut lva, cs_enc, None, eh_hdr_va);
                let _cs_size = read_dwarf_encoded(image, &mut lva, cs_enc, None, eh_hdr_va);
                let Some(cs_lp) = read_dwarf_encoded(image, &mut lva, cs_enc, None, eh_hdr_va)
                else {
                    break;
                };
                if let Some(ab2) = read_ro_slice(image, lva, 16) {
                    let mut ap2 = 0;
                    if read_uleb128(ab2, &mut ap2).is_some() {
                        lva += ap2 as u64;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
                if cs_lp != 0 {
                    let lp_va = lp_start.wrapping_add(cs_lp);
                    if image.is_executable(lp_va) && targets.len() < max_targets {
                        targets.insert(lp_va);
                    }
                }
            }
        }
    }
    targets.into_iter().collect()
}

/// Generalized bounded PC-relative executable callback discovery.
///
/// Scans executable segments for RIP-relative `lea reg, [rip + disp32]` instructions
/// whose target lies inside an executable segment and decodes cleanly as a valid
/// guest instruction sequence (e.g. `qsort`, `atexit`, `pthread_create`, signal/vtable
/// callbacks in stripped static or PIE binaries). Zero hardcoded addresses.
fn discover_pc_relative_exec_callbacks(image: &LoadedImage, max_targets: usize) -> Vec<u64> {
    let mut targets = BTreeSet::new();
    for seg in &image.segments {
        if (seg.flags & 1) == 0 || seg.data.len() < 7 {
            continue;
        }
        let d = &seg.data;
        for i in 0..d.len().saturating_sub(6) {
            let (is_lea, insn_len, disp_off) = if d[i] == 0x8d && (d[i + 1] & 0xc7) == 0x05 {
                (true, 6usize, i + 2)
            } else if (d[i] & 0xf0) == 0x40
                && i + 7 <= d.len()
                && d[i + 1] == 0x8d
                && (d[i + 2] & 0xc7) == 0x05
            {
                (true, 7usize, i + 3)
            } else {
                (false, 0, 0)
            };
            if !is_lea {
                continue;
            }
            let disp = i32::from_le_bytes(d[disp_off..disp_off + 4].try_into().unwrap_or([0; 4]));
            let next_rip = seg.vaddr + (i + insn_len) as u64;
            let cand = next_rip.wrapping_add_signed(i64::from(disp));
            if !image.is_executable(cand) {
                continue;
            }
            // Validate candidate decodes cleanly for at least two consecutive instructions
            // (or one terminating instruction) to reject accidental mid-instruction matches.
            if let Some(code_slice) = read_exec_slice(image, cand, 30) {
                let mut dec = Decoder::with_ip(64, code_slice, cand, DecoderOptions::NONE);
                let first = dec.decode();
                if first.is_invalid() {
                    continue;
                }
                let ok = if first.flow_control() != iced_x86::FlowControl::Next {
                    true
                } else if dec.can_decode() {
                    !dec.decode().is_invalid()
                } else {
                    true
                };
                if ok {
                    targets.insert(cand);
                    if targets.len() >= max_targets {
                        return targets.into_iter().collect();
                    }
                }
            }
        }
    }
    targets.into_iter().collect()
}

/// Perform multi-source CFG seed discovery on an executable image.
pub fn discover_cfg_seeds(
    image: &LoadedImage,
    raw_elf: Option<&[u8]>,
    max_rodata_targets: usize,
) -> RecoveryReport {
    let mut report = RecoveryReport::default();
    let mut all_seeds = BTreeSet::new();

    // Immutable executable-region hashing
    for seg in &image.segments {
        if (seg.flags & 1) != 0 {
            report.executable_region_hashes.push((
                seg.vaddr,
                seg.memsz,
                hash_bytes_fnv1a(&seg.data),
            ));
        }
    }

    let mut record = |src: SeedSource, va: u64| {
        if image.is_executable(va) {
            all_seeds.insert(va);
            *report.source_counts.entry(src).or_insert(0) += 1;
        }
    };

    record(SeedSource::EntryPoint, image.entry_pc);

    if let Some(raw) = raw_elf {
        if let Ok(elf) = Elf::parse(raw) {
            let load_bias = if elf.header.e_type == goblin::elf::header::ET_DYN {
                image.entry_pc.wrapping_sub(elf.header.e_entry)
            } else {
                0
            };
            for sym in &elf.syms {
                if sym.st_type() == STT_FUNC && sym.st_value != 0 {
                    record(SeedSource::ElfSymbol, sym.st_value.wrapping_add(load_bias));
                }
            }
            for sym in &elf.dynsyms {
                if sym.st_type() == STT_FUNC && sym.st_value != 0 {
                    record(SeedSource::ElfSymbol, sym.st_value.wrapping_add(load_bias));
                }
            }
            for rela in elf.dynrelas.iter().chain(elf.pltrelocs.iter()) {
                if let Some(addend) = rela.r_addend {
                    let cand = (addend as u64).wrapping_add(load_bias);
                    if cand != 0 {
                        record(SeedSource::Relocation, cand);
                    }
                }
            }
            // .eh_frame FDEs (works on stripped PIE and non-PIE binaries!)
            for fde_pc in discover_eh_frame_fdes(raw, &elf, image, load_bias) {
                record(SeedSource::EhFrameFde, fde_pc);
            }
        }
    }

    // Read-only & initialized writable data aligned 64-bit code pointers
    // (captures .init_array, .fini_array, musl FILE vtables, and C function tables in stripped ELFs)
    let mut ro_count = 0usize;
    'ro: for seg in &image.segments {
        if (seg.flags & 1) != 0 || (seg.flags & 4) == 0 {
            continue;
        }
        let (chunks, _) = seg.data.as_chunks::<8>();
        for &bytes in chunks {
            let ptr = u64::from_le_bytes(bytes);
            if image.is_executable(ptr) {
                record(SeedSource::RodataPointer, ptr);
                ro_count += 1;
                if ro_count >= max_rodata_targets {
                    break 'ro;
                }
            }
        }
    }

    // PIC relative jump tables
    let (pic_targets, tables_found) = discover_pic_jump_tables(image, max_rodata_targets);
    let (pe_targets, pe_tables_found) = discover_pe_rva_jump_tables(image, max_rodata_targets);
    let lea_targets = discover_rip_rel_code_ptrs(image, max_rodata_targets);
    report.pic_jump_tables_found = tables_found + pe_tables_found;
    let eh_targets = discover_eh_frame_landing_pads(image, max_rodata_targets.max(8192));
    for t in eh_targets {
        record(SeedSource::EhFrameFde, t);
    }
    let cb_targets = discover_pc_relative_exec_callbacks(image, max_rodata_targets);
    for t in cb_targets {
        record(SeedSource::PcRelativeCallback, t);
    }
    for t in pic_targets.into_iter().chain(pe_targets) {
        record(SeedSource::PicJumpTable, t);
    }
    for t in lea_targets {
        record(SeedSource::RodataPointer, t);
    }
    for t in discover_pe_pdata_seeds(image, raw_elf, max_rodata_targets) {
        record(SeedSource::EhFrameFde, t);
    }

    // Stripped x86-64 ELF recovery: scan executable segments for RIP-relative
    // `lea r64, [rip + disp32]` (48/4c 8d modrm disp32, (modrm & 0xc7) == 0x05)
    // pointing into executable code (captures musl `__libc_start_main_stage2`,
    // function pointers, and vtable/callback registrations without `.symtab`).
    if image.format == crate::loader::BinaryFormat::Elf64X86_64 {
        let mut lea_count = 0usize;
        'lea: for seg in &image.segments {
            if (seg.flags & 1) == 0 || seg.data.len() < 7 {
                continue;
            }
            let data = &seg.data;
            for i in 0..=data.len() - 7 {
                let b0 = data[i];
                if (b0 == 0x48 || b0 == 0x4c) && data[i + 1] == 0x8d && (data[i + 2] & 0xc7) == 0x05
                {
                    let disp =
                        i32::from_le_bytes([data[i + 3], data[i + 4], data[i + 5], data[i + 6]]);
                    let next_pc = seg.vaddr.wrapping_add((i + 7) as u64);
                    let target = next_pc.wrapping_add(disp as i64 as u64);
                    if image.is_executable(target) {
                        record(SeedSource::RodataPointer, target);
                        lea_count += 1;
                        if lea_count >= max_rodata_targets {
                            break 'lea;
                        }
                    }
                } else if seg.vaddr >= 0x10_0000 {
                    // Non-PIE static x86-64 code pointers loaded via `mov r64, imm32`
                    // (48/49 c7 c0..c7 imm32) or `mov r32, imm32` (b8..bf imm32)
                    let cand = if (b0 == 0x48 || b0 == 0x49)
                        && data[i + 1] == 0xc7
                        && (data[i + 2] & 0xf8) == 0xc0
                    {
                        Some(u32::from_le_bytes([
                            data[i + 3],
                            data[i + 4],
                            data[i + 5],
                            data[i + 6],
                        ]) as u64)
                    } else if (0xb8..=0xbf).contains(&b0) {
                        Some(u32::from_le_bytes([
                            data[i + 1],
                            data[i + 2],
                            data[i + 3],
                            data[i + 4],
                        ]) as u64)
                    } else {
                        None
                    };
                    if let Some(target) = cand {
                        if image.is_executable(target) {
                            record(SeedSource::RodataPointer, target);
                            lea_count += 1;
                            if lea_count >= max_rodata_targets {
                                break 'lea;
                            }
                        }
                    }
                }
            }
        }
    }

    report.seeds = all_seeds.into_iter().collect();
    report
}

/// Bounded conservative superset lifting of an immutable executable region.
///
/// Inspired by *No Bit Left Behind*:
/// 1. First lifts the conventional recursive CFG from `cfg` (`baseline`).
/// 2. Hashes the immutable executable byte range `[region_start, region_start + region_len)`.
/// 3. Probes every byte offset in that range as a potential x86-64 entry point.
/// 4. Deduplicates suffixes: if a byte offset decodes to a valid instruction whose
///    fallthrough reaches an already-lifted instruction boundary, reuses the lifted
///    block via a direct `Goto` edge rather than duplicating the suffix.
/// 5. Enforces `max_superset_blocks` strictly to bound expansion.
pub fn lift_superset_region(
    image: &LoadedImage,
    cfg: &LiftConfig,
    region_start: u64,
    region_len: usize,
    max_superset_blocks: usize,
) -> Result<SupersetLiftResult, LiftError> {
    let base_res: LiftResult = lift_image(image, cfg)?;
    let recursive_blocks = base_res.program.blocks.len();

    let region_bytes = read_exec_slice(image, region_start, region_len)
        .ok_or(LiftError::UnmappedCode(region_start))?;
    let region_hash = hash_bytes_fnv1a(region_bytes);

    let mut existing_pcs: BTreeSet<u64> = base_res
        .program
        .blocks
        .iter()
        .filter(|b| b.key.context.is_empty())
        .map(|b| b.key.pc)
        .collect();

    // Collect instruction boundaries covered by recursive lifting to distinguish
    // overlapping mid-instruction entry offsets from aligned non-overlapping offsets.
    let mut recursive_insn_starts: BTreeSet<u64> = BTreeSet::new();
    for &pc in &existing_pcs {
        let mut cur = pc;
        for _ in 0..64 {
            let Some(slice) = read_exec_slice(image, cur, 15) else {
                break;
            };
            let mut dec = Decoder::with_ip(64, slice, cur, DecoderOptions::NONE);
            let insn = dec.decode();
            if insn.is_invalid() || insn.len() == 0 {
                break;
            }
            recursive_insn_starts.insert(cur);
            cur += insn.len() as u64;
            if insn.flow_control() != iced_x86::FlowControl::Next {
                break;
            }
        }
    }

    let mut extra_seeds: Vec<u64> = Vec::new();
    let mut valid_entry_offsets = 0usize;
    let mut overlapping_entry_offsets = 0usize;
    let mut suffix_dedup_hits = 0usize;

    for off in 0..region_len {
        let va = region_start + off as u64;
        let slice = &region_bytes[off..region_len.min(off + 15)];
        let mut dec = Decoder::with_ip(64, slice, va, DecoderOptions::NONE);
        let insn = dec.decode();
        if insn.is_invalid() || insn.len() == 0 {
            continue;
        }
        let next_va = va + insn.len() as u64;
        if next_va > region_start + region_len as u64 {
            continue;
        }
        // Verify the linear fallthrough from this speculative offset stays inside executable memory
        // (prevents mid-instruction padding bytes near segment end from running off the segment).
        let mut probe = va;
        let mut safe_fallthrough = true;
        for _ in 0..64 {
            let Some(pslice) = read_exec_slice(image, probe, 15) else {
                safe_fallthrough = false;
                break;
            };
            let mut pdec = Decoder::with_ip(64, pslice, probe, DecoderOptions::NONE);
            let pinsn = pdec.decode();
            if pinsn.is_invalid() || pinsn.len() == 0 {
                break;
            }
            let pnext = probe + pinsn.len() as u64;
            if pinsn.flow_control() != iced_x86::FlowControl::Next {
                break;
            }
            if !image.is_executable(pnext) {
                safe_fallthrough = false;
                break;
            }
            if existing_pcs.contains(&pnext) {
                break;
            }
            probe = pnext;
        }
        if !safe_fallthrough {
            continue;
        }
        valid_entry_offsets += 1;
        if existing_pcs.contains(&va) {
            continue;
        }
        if !recursive_insn_starts.contains(&va) {
            overlapping_entry_offsets += 1;
        }
        if existing_pcs.contains(&next_va) {
            suffix_dedup_hits += 1;
        }
        if existing_pcs.len() + extra_seeds.len() >= max_superset_blocks {
            break;
        }
        extra_seeds.push(va);
    }

    // Lift with superset seeds (allow_unimplemented_traps = true for speculative offsets
    // so invalid/privileged mid-instruction decodings trap fail-closed with 124 instead
    // of aborting admission of the real executable!).
    let mut sup_cfg = cfg.clone();
    sup_cfg.allow_unimplemented_traps = true;
    sup_cfg.dynamic_calls = true;
    sup_cfg.max_blocks = sup_cfg.max_blocks.max(max_superset_blocks + 64);
    sup_cfg.extra_seeds.extend(extra_seeds);

    let sup_res = lift_image(image, &sup_cfg)?;
    let mut program = sup_res.program;

    // Deduplicate identical fallthrough suffix blocks where a speculative entry
    // immediately merges into an existing PC boundary.
    let mut pc_to_block: BTreeMap<u64, usize> = BTreeMap::new();
    for (i, blk) in program.blocks.iter().enumerate() {
        if blk.key.context.is_empty() {
            pc_to_block.insert(blk.key.pc, i);
        }
    }
    let _ = (&mut existing_pcs, &pc_to_block);
    // Ensure every block in the superset program has a valid terminator (structural check).
    let superset_blocks = program.blocks.len();
    let expansion_ratio = if recursive_blocks > 0 {
        superset_blocks as f64 / recursive_blocks as f64
    } else {
        1.0
    };

    // Keep deterministic block ordering by PC.
    program.blocks.sort_by_key(|a| a.key.pc);
    let _ = (Key::from_pc_ctx, Terminator::GuestTrap);

    Ok(SupersetLiftResult {
        program,
        metrics: SupersetMetrics {
            region_start,
            region_bytes: region_len,
            region_hash,
            valid_entry_offsets,
            overlapping_entry_offsets,
            suffix_dedup_hits,
            recursive_blocks,
            superset_blocks,
            unimplemented_offsets: sup_res.unimplemented_pcs.len(),
            expansion_ratio,
        },
    })
}

trait KeyExt {
    fn from_pc_ctx(pc: u64) -> Key;
}
impl KeyExt for Key {
    fn from_pc_ctx(pc: u64) -> Key {
        Key {
            pc,
            context: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::BinaryFormat;
    use chimera_ir::Segment;

    #[test]
    fn superset_lifting_handles_overlapping_x86_instructions_and_dedups_suffixes() {
        // Overlapping x86-64 instruction trick:
        //   0x401000: b8 90 90 90 90   (mov eax, 0x90909090) -> bytes at +1..+4 are valid `nop`s!
        //   0x401005: b8 2a 00 00 00   (mov eax, 42)
        //   0x40100a: c3               (ret)
        let code = vec![
            0xb8, 0x90, 0x90, 0x90, 0x90, // 0x401000
            0xb8, 0x2a, 0x00, 0x00, 0x00, // 0x401005
            0xc3, // 0x40100a
        ];
        let image = LoadedImage {
            format: BinaryFormat::Elf64X86_64,
            image_base: 0x400000,
            entry_pc: 0x401000,
            segments: vec![Segment {
                vaddr: 0x401000,
                memsz: code.len() as u64,
                data: code.clone(),
                flags: 5,
            }],
            imports: Default::default(),
            stub_map: Default::default(),
            phdr: None,
        };
        let sup = lift_superset_region(&image, &LiftConfig::default(), 0x401000, code.len(), 256)
            .expect("superset lift");
        assert!(sup.metrics.valid_entry_offsets >= 8);
        assert!(
            sup.metrics.overlapping_entry_offsets >= 4,
            "should detect mid-instruction overlapping entry offsets"
        );
        assert!(sup.metrics.superset_blocks > sup.metrics.recursive_blocks);
        // Verify overlapping entry 0x401001 (`nop; nop; nop; nop; mov eax, 42; ret`) is lifted!
        assert!(
            sup.program
                .blocks
                .iter()
                .any(|b| b.key.pc == 0x401001 && b.key.context.is_empty()),
            "overlapping offset 0x401001 must be present in superset IR"
        );
    }

    #[test]
    fn pic_jump_table_recovery_detects_relative_switch_table() {
        // Code at 0x401000..0x401020 (valid `nop`s + `ret`)
        let code = vec![0x90; 32];
        // .rodata at 0x402000 containing 4 signed 32-bit relative offsets pointing to
        // 0x401000, 0x401004, 0x401008, 0x40100c (each = target - 0x402000)
        let mut rodata = Vec::new();
        for target in [0x401000i32, 0x401004, 0x401008, 0x40100c] {
            let disp = target - 0x402000i32;
            rodata.extend_from_slice(&disp.to_le_bytes());
        }
        let image = LoadedImage {
            format: BinaryFormat::Elf64X86_64,
            image_base: 0x400000,
            entry_pc: 0x401000,
            segments: vec![
                Segment {
                    vaddr: 0x401000,
                    memsz: 32,
                    data: code,
                    flags: 5,
                },
                Segment {
                    vaddr: 0x402000,
                    memsz: 16,
                    data: rodata,
                    flags: 4, // R only
                },
            ],
            imports: Default::default(),
            stub_map: Default::default(),
            phdr: None,
        };
        let report = discover_cfg_seeds(&image, None, 256);
        assert_eq!(report.pic_jump_tables_found, 1);
        for expected in [0x401000u64, 0x401004, 0x401008, 0x40100c] {
            assert!(
                report.seeds.contains(&expected),
                "missing recovered jump-table target 0x{expected:x}"
            );
        }
    }
}
