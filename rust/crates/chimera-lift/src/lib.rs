#![forbid(unsafe_code)]
//! Pure-Rust x86-64 ELF64 / Windows PE32+ loader and SSA lifter into `chimera-ir`.

pub mod iced_lower;
pub mod lifter;
pub mod loader;
pub mod pcode_rules;
pub mod pe_loader;
pub mod x86_decode;

pub use lifter::{lift_image, IndirectDispatchTable, LiftConfig, LiftError, LiftResult};
pub use loader::{load_binary, BinaryFormat, BoundImport, LoadError, LoadedImage};
pub use pcode_rules::{PcodeRule, PcodeRuleTable};
pub use pe_loader::{
    load_pe32_plus, load_pe32_plus_from_path, load_pe32_plus_with_dlls,
    load_pe32_plus_with_options, LoadedGuestDll, PeExport, PeLoadOptions, PeLoadedImage,
    PeRelocation, PeRelocationKind, PeTlsInfo, GUEST_DLL_BASE, GUEST_DLL_END, GUEST_DLL_STRIDE,
};
pub use x86_decode::{decode_one, Cond, DecodedInsn, Op, Reg64};
