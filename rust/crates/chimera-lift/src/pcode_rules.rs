//! Language-neutral Ghidra P-code rule table loader for the Rust lifter.
//!
//! Consumes `v2/lifter/chimera/ghidra_pcode_rules.json` directly using the shared
//! `mnemonic|operand_signature|prefix_class|encoding_family` key format so Rust
//! (`iced-x86`) and Python (`capstone`) share one offline Ghidra SLEIGH export.

use iced_x86::{EncodingKind, Instruction, Mnemonic, OpKind, Register};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::OnceLock;

const GHIDRA_RULES_JSON: &str =
    include_str!("../../../../v2/lifter/chimera/ghidra_pcode_rules.json");

#[derive(Debug, Clone, Deserialize)]
pub struct PcodeRule {
    pub key: String,
    pub mnemonic: String,
    pub operand_signature: String,
    pub prefix_class: String,
    pub encoding_family: String,
    pub status: String,
    #[serde(default)]
    pub constructor_id: String,
    #[serde(default)]
    pub opt_in_gate: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PcodeRuleFile {
    ghidra_version: String,
    language_id: String,
    rules: Vec<PcodeRule>,
}

pub struct PcodeRuleTable {
    pub ghidra_version: String,
    pub language_id: String,
    by_key: HashMap<String, PcodeRule>,
    by_mnemonic: HashMap<String, Vec<String>>,
}

static GLOBAL_RULES: OnceLock<PcodeRuleTable> = OnceLock::new();

impl PcodeRuleTable {
    /// Load and index the embedded Ghidra P-code rule table once per process.
    pub fn global() -> &'static Self {
        GLOBAL_RULES.get_or_init(|| {
            let parsed: PcodeRuleFile = serde_json::from_str(GHIDRA_RULES_JSON)
                .expect("embedded ghidra_pcode_rules.json must be valid JSON");
            let mut by_key = HashMap::with_capacity(parsed.rules.len());
            let mut by_mnemonic: HashMap<String, Vec<String>> = HashMap::new();
            for rule in parsed.rules {
                by_mnemonic
                    .entry(rule.mnemonic.clone())
                    .or_default()
                    .push(rule.key.clone());
                by_key.insert(rule.key.clone(), rule);
            }
            Self {
                ghidra_version: parsed.ghidra_version,
                language_id: parsed.language_id,
                by_key,
                by_mnemonic,
            }
        })
    }

    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }

    pub fn lookup_key(&self, key: &str) -> Option<&PcodeRule> {
        self.by_key.get(key)
    }

    /// Look up the Ghidra rule matching an `iced_x86::Instruction`.
    pub fn lookup_iced(&self, insn: &Instruction) -> Option<&PcodeRule> {
        let key = rule_key_for_iced(insn);
        if let Some(r) = self.by_key.get(&key) {
            return Some(r);
        }
        // Fallback: mnemonic + prefix_class match if operand signature differs slightly.
        let mnem = format!("{:?}", insn.mnemonic()).to_ascii_lowercase();
        let keys = self.by_mnemonic.get(&mnem)?;
        let prefix = prefix_class_for_iced(insn);
        keys.iter()
            .filter_map(|k| self.by_key.get(k))
            .find(|r| r.prefix_class == prefix)
            .or_else(|| keys.first().and_then(|k| self.by_key.get(k)))
    }
}

/// Compute the language-neutral `prefix_class` for an `iced_x86::Instruction`.
pub fn prefix_class_for_iced(insn: &Instruction) -> &'static str {
    if insn.has_lock_prefix() {
        "lock"
    } else if insn.has_repe_prefix() {
        "repe"
    } else if insn.has_repne_prefix() {
        "repne"
    } else {
        "none"
    }
}

/// Compute the language-neutral `encoding_family` for an `iced_x86::Instruction`.
pub fn encoding_family_for_iced(insn: &Instruction) -> &'static str {
    match insn.encoding() {
        EncodingKind::Legacy => "legacy",
        EncodingKind::VEX => "vex",
        EncodingKind::EVEX => "evex",
        EncodingKind::XOP => "xop",
        EncodingKind::D3NOW => "3dnow",
        EncodingKind::MVEX => "mvex",
        _ => "other",
    }
}

fn operand_sig_token(insn: &Instruction, idx: u32) -> String {
    match insn.op_kind(idx) {
        OpKind::Register => {
            let r = insn.op_register(idx);
            if r.is_xmm() {
                "xmm".into()
            } else if r.is_ymm() {
                "ymm".into()
            } else if r.is_zmm() {
                "zmm".into()
            } else if r.is_st() {
                "st".into()
            } else if r.is_mm() {
                "mm".into()
            } else if r.is_gpr() {
                format!("r{}", r.size() * 8)
            } else if r.is_segment_register() {
                "sreg".into()
            } else {
                "reg".into()
            }
        }
        OpKind::Memory => format!("m{}", insn.memory_size().size() * 8),
        OpKind::Immediate8 | OpKind::Immediate8_2nd => "imm8".into(),
        OpKind::Immediate16 => "imm16".into(),
        OpKind::Immediate32 | OpKind::Immediate8to32 => "imm32".into(),
        OpKind::Immediate64 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => "imm64".into(),
        OpKind::Immediate8to16 => "imm16".into(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => "rel".into(),
        _ => "op".into(),
    }
}

/// Compute the canonical language-neutral key `mnemonic|operand_signature|prefix_class|encoding_family`.
pub fn rule_key_for_iced(insn: &Instruction) -> String {
    let mnem = format!("{:?}", insn.mnemonic()).to_ascii_lowercase();
    let ops: Vec<String> = (0..insn.op_count())
        .map(|i| operand_sig_token(insn, i))
        .collect();
    let sig = ops.join(",");
    let prefix = prefix_class_for_iced(insn);
    let enc = encoding_family_for_iced(insn);
    format!("{mnem}|{sig}|{prefix}|{enc}")
}

/// Returns true if an `iced_x86` instruction is an x87 floating-point instruction.
pub fn is_x87_instruction(insn: &Instruction) -> bool {
    let mnem = format!("{:?}", insn.mnemonic());
    if matches!(
        insn.mnemonic(),
        Mnemonic::Fld
            | Mnemonic::Fst
            | Mnemonic::Fstp
            | Mnemonic::Fild
            | Mnemonic::Fist
            | Mnemonic::Fistp
            | Mnemonic::Fisttp
            | Mnemonic::Fadd
            | Mnemonic::Faddp
            | Mnemonic::Fiadd
            | Mnemonic::Fsub
            | Mnemonic::Fsubp
            | Mnemonic::Fsubr
            | Mnemonic::Fsubrp
            | Mnemonic::Fmul
            | Mnemonic::Fmulp
            | Mnemonic::Fdiv
            | Mnemonic::Fdivp
            | Mnemonic::Fdivr
            | Mnemonic::Fdivrp
            | Mnemonic::Fcom
            | Mnemonic::Fcomp
            | Mnemonic::Fcompp
            | Mnemonic::Fucom
            | Mnemonic::Fucomp
            | Mnemonic::Fucompp
            | Mnemonic::Fcomi
            | Mnemonic::Fcomip
            | Mnemonic::Fucomi
            | Mnemonic::Fucomip
            | Mnemonic::Fxch
            | Mnemonic::Fchs
            | Mnemonic::Fabs
            | Mnemonic::Fsqrt
            | Mnemonic::Fldz
            | Mnemonic::Fld1
            | Mnemonic::Fnstsw
            | Mnemonic::Fstsw
            | Mnemonic::Fnstcw
            | Mnemonic::Fldcw
            | Mnemonic::Fninit
            | Mnemonic::Finit
            | Mnemonic::Fsin
            | Mnemonic::Fcos
            | Mnemonic::Fsincos
            | Mnemonic::Fptan
            | Mnemonic::Fpatan
            | Mnemonic::Frndint
            | Mnemonic::Fscale
            | Mnemonic::F2xm1
            | Mnemonic::Fyl2x
            | Mnemonic::Fldpi
            | Mnemonic::Fldl2e
            | Mnemonic::Fldl2t
            | Mnemonic::Fldlg2
            | Mnemonic::Fldln2
            | Mnemonic::Ffree
            | Mnemonic::Ftst
            | Mnemonic::Fxam
            | Mnemonic::Fnclex
            | Mnemonic::Fclex
            | Mnemonic::Wait
            | Mnemonic::Fnop
            | Mnemonic::Fisub
            | Mnemonic::Fisubr
            | Mnemonic::Fimul
            | Mnemonic::Fidiv
            | Mnemonic::Fidivr
            | Mnemonic::Fstcw
            | Mnemonic::Fprem
            | Mnemonic::Fprem1
    ) {
        return true;
    }
    (0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::Register && insn.op_register(i).is_st())
        || mnem.starts_with("Fn") && insn.op_count() == 0
}

/// Map an `iced_x86::Register` GPR to `(canonical_64bit_name, width_bits, lsb_bit)`.
pub fn gpr_info(reg: Register) -> Option<(&'static str, u8, u8)> {
    let full = reg.full_register();
    let name = match full {
        Register::RAX => "rax",
        Register::RCX => "rcx",
        Register::RDX => "rdx",
        Register::RBX => "rbx",
        Register::RSP => "rsp",
        Register::RBP => "rbp",
        Register::RSI => "rsi",
        Register::RDI => "rdi",
        Register::R8 => "r8",
        Register::R9 => "r9",
        Register::R10 => "r10",
        Register::R11 => "r11",
        Register::R12 => "r12",
        Register::R13 => "r13",
        Register::R14 => "r14",
        Register::R15 => "r15",
        _ => return None,
    };
    let lsb = match reg {
        Register::AH | Register::CH | Register::DH | Register::BH => 8,
        _ => 0,
    };
    let width = (reg.size() * 8) as u8;
    Some((name, width, lsb))
}

/// Map an XMM/YMM register to `(index 0..15, is_ymm)`.
pub fn vec_reg_info(reg: Register) -> Option<(u8, bool)> {
    if reg.is_xmm() {
        Some(((reg.number() & 15) as u8, false))
    } else if reg.is_ymm() {
        Some(((reg.number() & 15) as u8, true))
    } else {
        None
    }
}
