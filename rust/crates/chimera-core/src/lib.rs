//! `chimera-core` — typed models, structured errors and the pure candidate
//! planner shared by the Chimera Rust inspector and its Python bindings.
//!
//! This crate contains no `unsafe` code.
//!
//! Phase 3 scope: binary inspection and planning *models* only. The native
//! binary translator (decoder / IR / JIT / AOT) is **not** implemented here.

#![forbid(unsafe_code)]

pub mod error;
pub mod model;
pub mod planner;

pub use error::{ChimeraError, ErrorCode, Result};
pub use model::{
    Arch, BinaryKind, CandidateAssessment, CompatibilityStatus, DescriptorCounts, DosDetails,
    Endianness, ExecutableFormat, ExecutionPlan, HostCapabilities, InspectionDetails, MachSlice,
    OperatingSystem, RuntimeCandidate, TargetSpec, WasmDetails,
};
pub use planner::rank_candidates;

/// Version of the Rust core crates (`chimera-core`, `chimera-binary`,
/// `chimera-bindings` share one workspace version).
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Name reported as the inspection engine when the Rust core answered.
pub const ENGINE_NAME: &str = "chimera-rust-core";

/// Normalize a Cargo workspace SemVer string (e.g. `2.0.0-alpha.0`) to PEP 440
/// (`2.0.0a0`) for Python packaging and boundary comparisons.
pub fn normalize_python_version(semver: &str) -> String {
    let base = semver.split('+').next().unwrap_or(semver);
    if let Some((core, pre)) = base.split_once('-') {
        let converted = if let Some(n) = pre.strip_prefix("alpha.") {
            format!("a{n}")
        } else if pre == "alpha" {
            "a0".to_string()
        } else if let Some(n) = pre.strip_prefix("beta.") {
            format!("b{n}")
        } else if pre == "beta" {
            "b0".to_string()
        } else if let Some(n) = pre.strip_prefix("rc.") {
            format!("rc{n}")
        } else if pre == "rc" {
            "rc0".to_string()
        } else if let Some(n) = pre.strip_prefix("dev.") {
            format!(".dev{n}")
        } else if pre == "dev" {
            ".dev0".to_string()
        } else {
            return base.to_string();
        };
        format!("{core}{converted}")
    } else {
        base.to_string()
    }
}

#[cfg(test)]
mod version_tests {
    use super::*;

    #[test]
    fn normalizes_semver_prereleases_to_pep440() {
        assert_eq!(normalize_python_version("2.0.0-alpha.0"), "2.0.0a0");
        assert_eq!(normalize_python_version("2.0.0-beta.2"), "2.0.0b2");
        assert_eq!(normalize_python_version("2.0.0-rc.1"), "2.0.0rc1");
        assert_eq!(normalize_python_version("2.0.0-dev.3"), "2.0.0.dev3");
        assert_eq!(normalize_python_version("1.7.0"), "1.7.0");
        let python_version = include_str!("../../../../pyproject.toml")
            .lines()
            .find_map(|line| {
                line.strip_prefix("version = \"")
                    .and_then(|value| value.strip_suffix('"'))
            })
            .expect("Python package version");
        assert_eq!(normalize_python_version(CORE_VERSION), python_version);
    }
}
