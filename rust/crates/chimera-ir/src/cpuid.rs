//! Deterministic virtual CPUID and XGETBV model for Chimera.
//!
//! Models an Intel Core i5-10400 (Comet Lake-S, family 6, model 0xA5, stepping 3)
//! user-mode feature profile, strictly capped to features actually implemented
//! in Chimera IR, the lifter, and the Cranelift AOT backend.
//!
//! Explicitly NOT advertised: AVX-512, VMX, SMX, SGX, TSX, MPX, PKU, SHA, VAES,
//! or any privileged/kernel-mode extensions.

/// Vendor string: `"GenuineIntel"`.
const VENDOR_EBX: u32 = u32::from_le_bytes(*b"Genu");
const VENDOR_EDX: u32 = u32::from_le_bytes(*b"ineI");
const VENDOR_ECX: u32 = u32::from_le_bytes(*b"ntel");

/// Brand string (48 bytes, padded with NULs): `"Intel(R) Core(TM) i5-10400 CPU @ 2.90GHz"`
const BRAND_BYTES: &[u8; 48] = b"Intel(R) Core(TM) i5-10400 CPU @ 2.90GHz\0\0\0\0\0\0\0\0";

/// Virtual XCR0 value: x87 (bit 0) + SSE (bit 1) + AVX (bit 2) = `0x7`.
pub const VIRTUAL_XCR0: u64 = 0x7;

/// Evaluate virtual `CPUID` for `(leaf, subleaf)` -> `(eax, ebx, ecx, edx)`.
pub fn eval_cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    match leaf {
        // Basic CPUID information: max basic leaf = 0x0D, GenuineIntel.
        0x0000_0000 => (0x0000_000D, VENDOR_EBX, VENDOR_ECX, VENDOR_EDX),

        // Processor Info and Feature Bits (Comet Lake-S: Family 6, Model 0xA5, Stepping 3).
        // EAX = 0x000A_0653
        0x0000_0001 => {
            let eax = 0x000A_0653;
            // EBX: CLFLUSH line size = 8 (64B) in bits 15:8, 1 logical processor in bits 23:16.
            let ebx = (8 << 8) | (1 << 16);
            // ECX features:
            // bit 0: SSE3, bit 9: SSSE3, bit 12: FMA, bit 13: CMPXCHG16B,
            // bit 19: SSE4.1, bit 20: SSE4.2, bit 22: MOVBE, bit 23: POPCNT,
            // bit 26: XSAVE, bit 27: OSXSAVE, bit 28: AVX
            let ecx = (1 << 0)
                | (1 << 9)
                | (1 << 12)
                | (1 << 13)
                | (1 << 19)
                | (1 << 20)
                | (1 << 22)
                | (1 << 23)
                | (1 << 26)
                | (1 << 27)
                | (1 << 28);
            // EDX features:
            // bit 0: FPU, bit 4: TSC, bit 8: CX8, bit 15: CMOV,
            // bit 19: CLFLUSH, bit 23: MMX, bit 24: FXSR, bit 25: SSE, bit 26: SSE2
            let edx = (1 << 0)
                | (1 << 4)
                | (1 << 8)
                | (1 << 15)
                | (1 << 19)
                | (1 << 23)
                | (1 << 24)
                | (1 << 25)
                | (1 << 26);
            (eax, ebx, ecx, edx)
        }

        // Structured Extended Feature Flags Enumeration.
        0x0000_0007 => {
            if subleaf == 0 {
                // EBX features:
                // bit 3: BMI1, bit 5: AVX2, bit 8: BMI2, bit 9: ERMS, bit 19: ADX
                // Explicitly NO AVX-512 (bits 16..31 clear).
                let ebx = (1 << 3) | (1 << 5) | (1 << 8) | (1 << 9) | (1 << 19);
                (0, ebx, 0, 0)
            } else {
                (0, 0, 0, 0)
            }
        }

        // Processor Extended State Enumeration (XSAVE / XCR0).
        0x0000_000D => match subleaf {
            0 => (
                VIRTUAL_XCR0 as u32,
                832, // current XSAVE area size for x87+SSE+AVX
                832, // max XSAVE area size
                (VIRTUAL_XCR0 >> 32) as u32,
            ),
            1 => (1, 0, 0, 0),     // XSAVEOPT
            2 => (256, 576, 0, 0), // YMM_Hi128 state size/offset
            _ => (0, 0, 0, 0),
        },

        // Extended Function CPUID Information: max extended leaf = 0x8000_0008.
        0x8000_0000 => (0x8000_0008, 0, 0, 0),

        // Extended Processor Info and Feature Bits.
        0x8000_0001 => {
            // ECX: bit 0: LAHF/SAHF in 64-bit, bit 5: LZCNT/ABM
            let ecx = (1 << 0) | (1 << 5);
            // EDX: bit 11: SYSCALL/SYSRET, bit 20: NX, bit 29: LM (64-bit)
            let edx = (1 << 11) | (1 << 20) | (1 << 29);
            (0, 0, ecx, edx)
        }

        // Brand String leaves 0x8000_0002..=0x8000_0004.
        0x8000_0002..=0x8000_0004 => {
            let chunk = ((leaf - 0x8000_0002) as usize) * 16;
            let w = |off: usize| -> u32 {
                u32::from_le_bytes([
                    BRAND_BYTES[chunk + off],
                    BRAND_BYTES[chunk + off + 1],
                    BRAND_BYTES[chunk + off + 2],
                    BRAND_BYTES[chunk + off + 3],
                ])
            };
            (w(0), w(4), w(8), w(12))
        }

        // Virtual/Physical Address Sizes: 39-bit physical, 48-bit linear (Comet Lake).
        0x8000_0008 => (0x0000_3027, 0, 0, 0),

        // Unknown leaves return zeros.
        _ => (0, 0, 0, 0),
    }
}

/// Evaluate virtual `XGETBV` for `xcr` (ECX). Only XCR0 (`0`) is supported.
pub fn eval_xgetbv(xcr: u32) -> Option<(u32, u32)> {
    if xcr == 0 {
        Some((VIRTUAL_XCR0 as u32, (VIRTUAL_XCR0 >> 32) as u32))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpuid_reports_i5_10400_without_avx512() {
        let (max_leaf, ebx, ecx, edx) = eval_cpuid(0, 0);
        assert_eq!(max_leaf, 0x0D);
        assert_eq!(&ebx.to_le_bytes(), b"Genu");
        assert_eq!(&edx.to_le_bytes(), b"ineI");
        assert_eq!(&ecx.to_le_bytes(), b"ntel");

        let (eax1, _, ecx1, edx1) = eval_cpuid(1, 0);
        assert_eq!(eax1, 0x000A_0653);
        assert_ne!(ecx1 & (1 << 28), 0); // AVX
        assert_ne!(ecx1 & (1 << 12), 0); // FMA
        assert_ne!(ecx1 & (1 << 23), 0); // POPCNT
        assert_ne!(edx1 & (1 << 26), 0); // SSE2

        let (_, ebx7, _, _) = eval_cpuid(7, 0);
        assert_ne!(ebx7 & (1 << 3), 0); // BMI1
        assert_ne!(ebx7 & (1 << 5), 0); // AVX2
        assert_ne!(ebx7 & (1 << 8), 0); // BMI2
        assert_eq!(ebx7 & (1 << 16), 0); // NO AVX-512F

        assert_eq!(eval_xgetbv(0), Some((0x7, 0)));
        assert_eq!(eval_xgetbv(1), None);
    }
}
