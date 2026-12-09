//! System call stubs in raw bytes (PM-GGUF-015).
//!
//! Machine code has no file signature, but a program reaches the kernel only
//! through its platform's call convention: a small constant is loaded into the
//! call-number register and one instruction enters the kernel. A stub is a
//! kernel instruction with such a load at most a few bytes before it. One stub
//! occurs by chance in random bytes; two of the same convention in one region
//! is the finding. The conventions and byte patterns are facts of the
//! instruction sets (System V AMD64 ABI A.2.1, Linux `syscall(2)`, XNU
//! `syscall_sw.h`); the idea and thresholds follow gguf-radar
//! `find_syscall_stubs` (MIT, reimplemented, see `THIRD_PARTY_NOTICES.md`).

/// One byte of a pattern: the bits the encoding fixes, and their value.
type Masked = (u8, u8);

const ANY: Masked = (0x00, 0x00);

/// x86 loads of a call number (the same bytes in 32-bit and 64-bit code).
const X86_LOADS: &[&[Masked]] = &[
    // push imm8 (below 0x80); pop eax
    &[(0xFF, 0x6A), (0x80, 0x00), (0xFF, 0x58)],
    // mov eax, imm32 with the value at most 0x1ff (top byte 00 or the macOS class 02)
    &[(0xFF, 0xB8), ANY, (0xFE, 0x00), (0xFF, 0x00), (0xFD, 0x00)],
    // mov eax, imm32 (c7 c0 form)
    &[
        (0xFF, 0xC7),
        (0xFF, 0xC0),
        ANY,
        (0xFE, 0x00),
        (0xFF, 0x00),
        (0xFF, 0x00),
    ],
    // xor eax, eax; mov al, imm8
    &[(0xFD, 0x31), (0xFF, 0xC0), (0xFF, 0xB0), ANY],
];

/// `AArch64` `movz` of a value below 2048 into x8 (Linux).
const A64_X8: &[&[Masked]] = &[&[(0x1F, 0x08), ANY, (0xFF, 0x80), (0x7F, 0x52)]];
/// `AArch64` `movz` of a value below 2048 into x16 (macOS).
const A64_X16: &[&[Masked]] = &[&[(0x1F, 0x10), ANY, (0xFF, 0x80), (0x7F, 0x52)]];

/// One call convention.
struct Convention {
    label: &'static str,
    loads: &'static [&'static [Masked]],
    kernel: &'static [u8],
    /// Greatest number of bytes between the end of the load and the kernel instruction.
    max_gap: usize,
    /// 1 on x86; 4 on `AArch64`, where every instruction has four bytes.
    gap_step: usize,
}

const CONVENTIONS: [Convention; 4] = [
    Convention {
        label: "x86-64 syscall",
        loads: X86_LOADS,
        kernel: &[0x0F, 0x05],
        max_gap: 12,
        gap_step: 1,
    },
    Convention {
        label: "x86 int 0x80",
        loads: X86_LOADS,
        kernel: &[0xCD, 0x80],
        max_gap: 12,
        gap_step: 1,
    },
    Convention {
        label: "AArch64 svc #0",
        loads: A64_X8,
        kernel: &[0x01, 0x00, 0x00, 0xD4],
        max_gap: 12,
        gap_step: 4,
    },
    Convention {
        label: "AArch64 svc #0x80",
        loads: A64_X16,
        kernel: &[0x01, 0x10, 0x00, 0xD4],
        max_gap: 12,
        gap_step: 4,
    },
];

/// Stubs of one convention that make a finding.
pub(super) const MIN_STUBS: u32 = 2;

/// A convention with at least [`MIN_STUBS`] stubs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct StubHit {
    pub label: &'static str,
    /// Offset of the first stub's load, relative to the scanned bytes.
    pub first_load: usize,
}

fn matches(bytes: &[u8], at: usize, pattern: &[Masked]) -> bool {
    let Some(window) = bytes.get(at..at.saturating_add(pattern.len())) else {
        return false;
    };
    window.len() == pattern.len() && window.iter().zip(pattern).all(|(b, (mask, value))| b & mask == *value)
}

/// The start of a load that ends exactly at `end`, if any.
fn load_ending_at(bytes: &[u8], end: usize, loads: &[&[Masked]]) -> Option<usize> {
    loads.iter().find_map(|load| {
        let start = end.checked_sub(load.len())?;
        matches(bytes, start, load).then_some(start)
    })
}

/// The lowest start of a load at most `max_gap` bytes before `kernel_at`.
fn stub_load(bytes: &[u8], kernel_at: usize, c: &Convention) -> Option<usize> {
    (0..=c.max_gap)
        .step_by(c.gap_step)
        .filter_map(|gap| {
            kernel_at
                .checked_sub(gap)
                .and_then(|end| load_ending_at(bytes, end, c.loads))
        })
        .min()
}

/// The first convention, in table order, with at least two stubs in `bytes`.
pub(super) fn find_stubs(bytes: &[u8]) -> Option<StubHit> {
    CONVENTIONS.iter().find_map(|c| {
        let mut count = 0u32;
        let mut first = None;
        for (at, window) in bytes.windows(c.kernel.len()).enumerate() {
            if window != c.kernel {
                continue;
            }
            if let Some(load) = stub_load(bytes, at, c) {
                if first.is_none() {
                    first = Some(load);
                }
                count = count.saturating_add(1);
                if count >= MIN_STUBS {
                    return first.map(|first_load| StubHit {
                        label: c.label,
                        first_load,
                    });
                }
            }
        }
        None
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `mov eax, 60; syscall` (`exit` on x86-64 Linux), bytes only.
    const X64_STUB: [u8; 7] = [0xB8, 0x3C, 0x00, 0x00, 0x00, 0x0F, 0x05];

    #[test]
    fn two_x86_64_stubs_are_found_one_is_not() {
        let mut bytes = vec![0x11u8; 64];
        bytes.extend_from_slice(&X64_STUB);
        assert_eq!(find_stubs(&bytes), None);
        bytes.extend_from_slice(&[0x22; 9]);
        bytes.extend_from_slice(&X64_STUB);
        assert_eq!(
            find_stubs(&bytes),
            Some(StubHit {
                label: "x86-64 syscall",
                first_load: 64
            })
        );
    }

    #[test]
    fn kernel_instruction_without_load_is_not_a_stub() {
        let bytes = [0x0F, 0x05, 0x90, 0x0F, 0x05, 0x90, 0x0F, 0x05];
        assert_eq!(find_stubs(&bytes), None);
    }

    #[test]
    fn aarch64_linux_stubs_found_with_gap() {
        // movz w8, #93; nop; svc #0, twice.
        let stub = [0xA8, 0x0B, 0x80, 0x52, 0x1F, 0x20, 0x03, 0xD5, 0x01, 0x00, 0x00, 0xD4];
        let mut bytes = stub.to_vec();
        bytes.extend_from_slice(&stub);
        assert_eq!(find_stubs(&bytes).map(|h| h.label), Some("AArch64 svc #0"));
    }
}
