#![forbid(unsafe_code)]
//! Pure-Rust x86-64 ELF64 / Windows PE32+ loader and SSA lifter into `chimera-ir`.

pub mod aarch64;
pub mod dyn_elf;
pub mod guest_common;
pub mod iced_lower;
pub mod lifter;
pub mod loader;
pub mod pcode_lower;
pub mod pcode_rules;
pub mod pe_loader;
pub mod recovery;
pub mod riscv64;
pub mod x86_decode;

pub use dyn_elf::{
    is_bridged_native_lib, is_linux_stub_va, parse_dyn_elf, resolve_dyn_closure,
    resolve_plt_stub_map, resolve_plt_thunk_at, strip_symbol_version, DynElfError, DynElfInfo,
    DynLoadConfig, ElfDynSym, ElfRela, GuestLibrary, ResolvedDynClosure, BRIDGED_NATIVE_LIBS,
    GUEST_SO_BASE, GUEST_SO_END, LINUX_DYN_STUB_BASE, LINUX_DYN_STUB_END, LINUX_DYN_STUB_STRIDE,
};
pub use lifter::{
    build_program_shell, discover_cfg_index, discover_rodata_jump_targets, lift_image,
    lift_region_blocks, write_cfg_index_disk, CfgBlockMeta, CfgIndex, IndirectDispatchTable,
    LiftConfig, LiftError, LiftResult,
};
pub use loader::{load_binary, BinaryFormat, BoundImport, LoadError, LoadedImage};
pub use pcode_rules::{PcodeRule, PcodeRuleTable};
pub use pe_loader::{
    load_pe32_plus, load_pe32_plus_from_path, load_pe32_plus_with_dlls,
    load_pe32_plus_with_options, LoadedGuestDll, PeExport, PeLoadOptions, PeLoadedImage,
    PeRelocation, PeRelocationKind, PeTlsInfo, GUEST_DLL_BASE, GUEST_DLL_END, GUEST_DLL_STRIDE,
};
pub use recovery::{
    discover_cfg_seeds, hash_bytes_fnv1a, lift_superset_region, RecoveryReport, SeedSource,
    SupersetLiftResult, SupersetMetrics,
};
pub use x86_decode::{decode_one, Cond, DecodedInsn, Op, Reg64};

pub use pcode_lower::{
    lower_pcode_ops, CallOtherPolicy, PcodeLowerError, PcodeLowerer, PcodeOp, PcodeOpcode, Varnode,
    VarnodeSpace,
};
