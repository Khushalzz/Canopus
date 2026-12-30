//! ELF64 and Windows PE32+ binary loader into flat guest `Segment` memory + IAT stub bindings.

use chimera_abi::thunk::{ThunkRegistry, ThunkTier};
use chimera_ir::Segment;
use goblin::{elf::Elf, pe::PE};
use std::collections::BTreeMap;
use thiserror::Error;

/// Base virtual address for synthetic Win32 import stubs (matches Python lifter convention).
pub const WIN32_STUB_BASE: u64 = 0x7000_0000;
/// Stride between consecutive synthetic Win32 import stubs.
pub const WIN32_STUB_STRIDE: u64 = 0x10;

/// Detected input binary format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryFormat {
    Elf64X86_64,
    Elf32X86,
    Elf64Aarch64,
    Elf64Riscv64,
    Pe32PlusX86_64,
    Pe32X86,
}

impl BinaryFormat {
    /// True for x86 / x86-64 guest images (ELF32, ELF64, PE32, PE32+).
    pub const fn is_x86(self) -> bool {
        matches!(
            self,
            Self::Elf64X86_64 | Self::Elf32X86 | Self::Pe32PlusX86_64 | Self::Pe32X86
        )
    }

    /// Architectural bitness (`32` for i386 ELF32/PE32, `64` for 64-bit formats).
    pub const fn bitness(self) -> u32 {
        match self {
            Self::Elf32X86 | Self::Pe32X86 => 32,
            Self::Elf64X86_64 | Self::Elf64Aarch64 | Self::Elf64Riscv64 | Self::Pe32PlusX86_64 => {
                64
            }
        }
    }

    /// True for Windows PE images (PE32 or PE32+).
    pub const fn is_pe(self) -> bool {
        matches!(self, Self::Pe32PlusX86_64 | Self::Pe32X86)
    }
}

/// A resolved Win32 IAT import entry bound to a synthetic stub address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundImport {
    pub dll: String,
    pub symbol: String,
    pub iat_va: u64,
    pub stub_va: u64,
    pub tier: Option<ThunkTier>,
}

/// Loaded guest executable image ready for CFG lifting.
#[derive(Debug, Clone)]
pub struct LoadedImage {
    pub format: BinaryFormat,
    pub entry_pc: u64,
    pub image_base: u64,
    pub segments: Vec<Segment>,
    pub imports: Vec<BoundImport>,
    pub stub_map: BTreeMap<u64, (String, String)>,
    /// Guest program-header table `(address, entry_size, count)` when the
    /// ELF header table is covered by a loaded segment (Linux process entry).
    pub phdr: Option<(u64, u64, u64)>,
}

impl LoadedImage {
    /// Read a slice of bytes starting at guest virtual address `va`.
    pub fn read_bytes(&self, va: u64, max_len: usize) -> Option<&[u8]> {
        for seg in &self.segments {
            let end = seg.vaddr.checked_add(seg.data.len() as u64)?;
            if va >= seg.vaddr && va < end {
                let off = (va - seg.vaddr) as usize;
                let avail = seg.data.len() - off;
                let take = avail.min(max_len);
                return Some(&seg.data[off..off + take]);
            }
        }
        None
    }

    /// True if `va` falls inside an executable segment (`PF_X = 1`).
    pub fn is_executable(&self, va: u64) -> bool {
        self.segments
            .iter()
            .any(|s| (s.flags & 1) != 0 && va >= s.vaddr && va < s.vaddr.saturating_add(s.memsz))
    }
}

/// Loader failure reasons.
#[derive(Debug, Error)]
pub enum LoadError {
    #[error("failed to parse binary: {0}")]
    Parse(String),
    #[error("unsupported binary format or architecture: {0}")]
    Unsupported(String),
}

/// Parse an ELF64 or PE32+ x86-64 binary from raw bytes.
pub fn load_binary(bytes: &[u8]) -> Result<LoadedImage, LoadError> {
    if bytes.starts_with(b"\x7fELF") {
        let elf = Elf::parse(bytes).map_err(|e| LoadError::Parse(e.to_string()))?;
        {
            let format = match (elf.is_64, elf.header.e_machine) {
                (true, goblin::elf::header::EM_X86_64) => BinaryFormat::Elf64X86_64,
                (false, goblin::elf::header::EM_386) => BinaryFormat::Elf32X86,
                (true, 183) => BinaryFormat::Elf64Aarch64,
                (true, 243) => BinaryFormat::Elf64Riscv64,
                (is_64, other) => {
                    return Err(LoadError::Unsupported(format!(
                        "unsupported ELF{} machine {other}",
                        if is_64 { 64 } else { 32 }
                    )))
                }
            };
            let mut segments = Vec::new();
            for ph in &elf.program_headers {
                if ph.p_type != goblin::elf::program_header::PT_LOAD || ph.p_memsz == 0 {
                    continue;
                }
                let foff = ph.p_offset as usize;
                let fsz = ph.p_filesz as usize;
                let data = if fsz > 0 && foff.saturating_add(fsz) <= bytes.len() {
                    bytes[foff..foff + fsz].to_vec()
                } else {
                    Vec::new()
                };
                segments.push(Segment {
                    vaddr: ph.p_vaddr,
                    data,
                    memsz: ph.p_memsz,
                    flags: (ph.p_flags & 7) as u8,
                });
            }
            // Resolve the program-header table's virtual address when the ELF
            // header table bytes live inside a loaded segment (normal static
            // layout). This feeds AT_PHDR/AT_PHENT/AT_PHNUM for guest startup.
            let phdr = if elf.header.e_phoff == 0 || elf.header.e_phnum == 0 {
                None
            } else {
                let phoff = elf.header.e_phoff;
                let table_end =
                    phoff.saturating_add(elf.header.e_phnum as u64 * elf.header.e_phentsize as u64);
                elf.program_headers
                    .iter()
                    .filter(|p| {
                        p.p_type == goblin::elf::program_header::PT_LOAD
                            && p.p_filesz > 0
                            && phoff >= p.p_offset
                            && table_end <= p.p_offset + p.p_filesz
                    })
                    .map(|p| {
                        (
                            p.p_vaddr + (phoff - p.p_offset),
                            elf.header.e_phentsize as u64,
                            elf.header.e_phnum as u64,
                        )
                    })
                    .next()
            };
            Ok(LoadedImage {
                format,
                entry_pc: elf.entry,
                image_base: segments.first().map(|s| s.vaddr).unwrap_or(0),
                segments,
                imports: Vec::new(),
                stub_map: BTreeMap::new(),
                phdr,
            })
        }
    } else if bytes.starts_with(b"MZ") {
        let pe = PE::parse(bytes).map_err(|e| LoadError::Parse(e.to_string()))?;
        {
            let pe_format = match (pe.is_64, pe.header.coff_header.machine) {
                (true, goblin::pe::header::COFF_MACHINE_X86_64) => BinaryFormat::Pe32PlusX86_64,
                (false, goblin::pe::header::COFF_MACHINE_X86) => BinaryFormat::Pe32X86,
                (is_64, machine) => {
                    return Err(LoadError::Unsupported(format!(
                        "unsupported PE{} machine 0x{machine:04x}",
                        if is_64 { "32+" } else { "32" }
                    )))
                }
            };
            let iat_slot_size: u64 = if pe.is_64 { 8 } else { 4 };
            let image_base = pe.image_base;
            let entry_pc = image_base.saturating_add(pe.entry as u64);
            let mut segments = Vec::new();
            for sec in &pe.sections {
                let va = image_base.saturating_add(sec.virtual_address as u64);
                let memsz = (sec.virtual_size.max(sec.size_of_raw_data)) as u64;
                if memsz == 0 {
                    continue;
                }
                let foff = sec.pointer_to_raw_data as usize;
                let fsz = sec.size_of_raw_data as usize;
                let mut data = if fsz > 0 && foff.saturating_add(fsz) <= bytes.len() {
                    bytes[foff..foff + fsz].to_vec()
                } else {
                    Vec::new()
                };
                // Zero-pad up to virtual size if small enough to hold IAT patches cleanly.
                if (data.len() as u64) < memsz && memsz <= 4 * 1024 * 1024 {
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

            let registry = ThunkRegistry::with_defaults();
            let mut imports = Vec::new();
            let mut stub_map = BTreeMap::new();
            for (idx, imp) in pe.imports.iter().enumerate() {
                let iat_va = image_base.saturating_add(imp.offset as u64);
                let stub_va = WIN32_STUB_BASE + (idx as u64) * WIN32_STUB_STRIDE;
                if stub_va >= chimera_abi::WIN32_DYNAMIC_STUB_BASE {
                    return Err(LoadError::Unsupported(
                        "Win32 IAT stub range exhausted".into(),
                    ));
                }
                let tier = registry
                    .resolve(imp.dll, imp.name.as_ref())
                    .ok()
                    .map(|t| t.tier);
                // Patch the 32-bit or 64-bit IAT slot in the loaded image to point to our synthetic stub.
                for seg in &mut segments {
                    if iat_va >= seg.vaddr
                        && iat_va + iat_slot_size <= seg.vaddr + seg.data.len() as u64
                    {
                        let off = (iat_va - seg.vaddr) as usize;
                        if iat_slot_size == 8 {
                            seg.data[off..off + 8].copy_from_slice(&stub_va.to_le_bytes());
                        } else {
                            seg.data[off..off + 4].copy_from_slice(&(stub_va as u32).to_le_bytes());
                        }
                        break;
                    }
                }
                stub_map.insert(stub_va, (imp.dll.to_string(), imp.name.to_string()));
                imports.push(BoundImport {
                    dll: imp.dll.to_string(),
                    symbol: imp.name.to_string(),
                    iat_va,
                    stub_va,
                    tier,
                });
            }

            Ok(LoadedImage {
                format: pe_format,
                entry_pc,
                image_base,
                segments,
                imports,
                stub_map,
                phdr: None,
            })
        }
    } else {
        Err(LoadError::Unsupported(
            "only ELF32/ELF64 and PE32/PE32+ x86/x86-64/AArch64/RISC-V64 are supported".into(),
        ))
    }
}
