//! Inspection of the bytes outside tensor data: header padding, gaps between
//! tensors, and the overlay after the expected end (PM-GGUF-010 to 015, 032).
//!
//! Every region is read in place with positional reads, within the caps of
//! design 5.2: padding up to 16 MiB, each gap up to 4 MiB, the overlay's first
//! 4 MiB and last 64 KiB, and the whole overlay hashed by streaming. The
//! checks follow gguf-radar `inspect_slack_bytes` (MIT, reimplemented, see
//! `THIRD_PARTY_NOTICES.md`): non-zero bytes, entropy, file signatures with
//! structural confirmation, and system call stubs; script or dropper text is
//! matched with the template directives (PM-GGUF-016).

use sha2::{Digest, Sha256};

use super::reader::Stop;
use super::stubs::{StubHit, find_stubs};
use crate::budget::Budget;
use crate::detect::head::{HEAD_LEN, HeadMagic, HeadVerdict, PE_SIGNATURE, classify_head};
use crate::detect::pickle_ops::is_framed_pickle_head;
use crate::detect::zip_tail::{
    CANDIDATE_CAP, CANDIDATE_RESERVE_BYTES, HEADER_CAP, RangeReader, ScanStop, TAIL_LEN, WalkStop, counts_agree,
    end_records, readings, walk_by_signature,
};
use crate::facts::{MagicKind, RegionInspection};
use crate::source::{DeclaredBytes, ModelSource, ReadDeclaredError, SourceError, read_declared};
use crate::template::DirectiveSet;

const MIB: u64 = 1024 * 1024;
/// Header padding read in full up to this many bytes.
pub(super) const PADDING_CAP: u64 = 16 * MIB;
/// Each gap read in full up to this many bytes.
pub(super) const GAP_CAP: u64 = 4 * MIB;
/// Overlay bytes inspected from its start.
pub(super) const OVERLAY_HEAD: u64 = 4 * MIB;
/// Overlay bytes inspected at its end.
pub(super) const OVERLAY_TAIL: u64 = 64 * 1024;
/// Chunk of the streaming hash.
const HASH_CHUNK: u64 = MIB;
/// Window decoded for a pickle head.
const PICKLE_WINDOW: usize = 256;
/// Script starts recognised at any offset (ASCII, case-insensitive).
const SCRIPT_TAGS: [&[u8]; 5] = [b"@echo", b"<script", b"<?php", b"<hta:", b"<html"];
/// Path characters a shebang needs after `#!/`.
const SHEBANG_PATH_MIN: usize = 3;

/// What a recognised magic means for the slack and overlay rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MagicClass {
    Executable,
    Archive,
    /// Shebang or script tag.
    Script,
    Pickle,
    /// A nested GGUF header.
    Other,
}

/// A magic found in a region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MagicHit {
    pub kind: MagicKind,
    pub class: MagicClass,
    /// Absolute file offset.
    pub offset: u64,
}

/// The outcome of inspecting one region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Inspected {
    pub inspection: RegionInspection,
    pub magic: Option<MagicHit>,
    /// System call stubs and the absolute offset of the first load.
    pub stubs: Option<(&'static str, u64)>,
    /// Script or dropper text (PM-GGUF-016): the directive category and the
    /// absolute offset of the match.
    pub script: Option<(String, u64)>,
    /// A zip end-of-central-directory record lies in the inspected bytes.
    pub end_record: bool,
    /// The region starts with a central directory header that a consistent end
    /// record in the file's tail points at (PM-GGUF-012, MF0 revision 2).
    pub pointed_directory: bool,
}

/// ASCII case-insensitive prefix test.
fn starts_with_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.get(..needle.len()).is_some_and(|h| h.eq_ignore_ascii_case(needle))
}

fn is_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'.' | b'-')
}

/// `#!`, optional blanks, `/`, then at least three path characters.
fn is_shebang(rest: &[u8]) -> bool {
    let Some(body) = rest.get(2..) else {
        return false;
    };
    let path = body.iter().skip_while(|b| matches!(b, b' ' | b'\t'));
    let mut path = path.copied();
    path.next() == Some(b'/') && path.take(SHEBANG_PATH_MIN).filter(|&b| is_path_byte(b)).count() == SHEBANG_PATH_MIN
}

/// `MZ` whose `e_lfanew` points at `PE\0\0` inside `rest`.
fn is_pe(rest: &[u8]) -> bool {
    let Some(raw) = rest.get(0x3C..0x40).and_then(|s| <[u8; 4]>::try_from(s).ok()) else {
        return false;
    };
    let Ok(e_lfanew) = usize::try_from(u32::from_le_bytes(raw)) else {
        return false;
    };
    e_lfanew >= 0x40 && rest.get(e_lfanew..e_lfanew.saturating_add(4)) == Some(&PE_SIGNATURE[..])
}

/// The magic that starts at `rest`, with its structural confirmation.
pub(super) fn magic_at(rest: &[u8]) -> Option<(MagicKind, MagicClass)> {
    use MagicClass::{Archive, Executable, Other, Pickle, Script};
    match rest {
        [0x7F, b'E', b'L', b'F', 1 | 2, 1 | 2, ..] => Some((MagicKind::Elf, Executable)),
        [0xFE, 0xED, 0xFA, 0xCE | 0xCF, ..] | [0xCE | 0xCF, 0xFA, 0xED, 0xFE, ..] => {
            Some((MagicKind::MachO, Executable))
        }
        [0xCA, 0xFE, 0xBA, 0xBE, a, b, c, d, ..] if matches!(u32::from_be_bytes([*a, *b, *c, *d]), 1..=30) => {
            Some((MagicKind::MachO, Executable))
        }
        [b'M', b'Z', ..] if is_pe(rest) => Some((MagicKind::Pe, Executable)),
        [b'P', b'K', 3, 4, ..] | [b'P', b'K', 5, 6, ..] => Some((MagicKind::Zip, Archive)),
        [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, ..] => Some((MagicKind::SevenZip, Archive)),
        [0x1F, 0x8B, 0x08, flags, ..] if *flags < 0x20 => Some((MagicKind::Gzip, Archive)),
        [0x80, 4 | 5, 0x95, ..] if is_framed_pickle_head(rest.get(..PICKLE_WINDOW).unwrap_or(rest), 3) => {
            Some((MagicKind::Pickle, Pickle))
        }
        [b'#', b'!', ..] if is_shebang(rest) => Some((MagicKind::Shebang, Script)),
        [b'G', b'G', b'U', b'F', 1..=3, 0, 0, 0, ..] => Some((MagicKind::Gguf, Other)),
        [b'@' | b'<', ..] if SCRIPT_TAGS.iter().any(|n| starts_with_ci(rest, n)) => Some((MagicKind::Script, Script)),
        _ => None,
    }
}

/// The magic the excluded-region head classes see at the start of a region.
fn head_magic(bytes: &[u8], region_len: u64) -> Option<(MagicKind, MagicClass)> {
    let head = bytes.get(..HEAD_LEN).unwrap_or(bytes);
    let magic = match classify_head(head, region_len) {
        HeadVerdict::Inert => return None,
        HeadVerdict::ConfirmPe { .. } => return is_pe(bytes).then_some((MagicKind::Pe, MagicClass::Executable)),
        HeadVerdict::Hit(m) => m,
    };
    match magic {
        HeadMagic::Elf => Some((MagicKind::Elf, MagicClass::Executable)),
        HeadMagic::MachO | HeadMagic::MachOFat => Some((MagicKind::MachO, MagicClass::Executable)),
        HeadMagic::Pe => Some((MagicKind::Pe, MagicClass::Executable)),
        HeadMagic::ZipLocal | HeadMagic::ZipEnd => Some((MagicKind::Zip, MagicClass::Archive)),
        HeadMagic::SevenZip => Some((MagicKind::SevenZip, MagicClass::Archive)),
        HeadMagic::Gzip => Some((MagicKind::Gzip, MagicClass::Archive)),
        HeadMagic::Shebang => Some((MagicKind::Shebang, MagicClass::Script)),
        HeadMagic::Batch | HeadMagic::Html | HeadMagic::Php => Some((MagicKind::Script, MagicClass::Script)),
        HeadMagic::Pickle => Some((MagicKind::Pickle, MagicClass::Pickle)),
        // A bare central directory header is judged by the pointed-directory
        // rule; the other archive heads have no `MagicKind` and are left to
        // the excluded-region check of the view provider.
        _ => None,
    }
}

/// The first magic in `bytes` (which start at absolute offset `base`).
pub(super) fn find_magic(bytes: &[u8], base: u64, region_len: u64) -> Option<MagicHit> {
    let hit = |kind, class, at: usize| MagicHit {
        kind,
        class,
        offset: base.saturating_add(u64::try_from(at).unwrap_or(u64::MAX)),
    };
    if let Some((kind, class)) = head_magic(bytes, region_len) {
        return Some(hit(kind, class, 0));
    }
    (0..bytes.len()).find_map(|at| {
        let rest = bytes.get(at..)?;
        magic_at(rest).map(|(kind, class)| hit(kind, class, at))
    })
}

/// Whether `bytes` hold a zip end-of-central-directory record.
fn has_end_record(bytes: &[u8]) -> bool {
    bytes.windows(4).any(|w| w == b"PK\x05\x06")
}

/// `n` as `f64` without a lossy cast lint: exact up to 2^53.
fn to_f64(n: u64) -> f64 {
    let hi = u32::try_from(n >> 32).unwrap_or(u32::MAX);
    let lo = u32::try_from(n & 0xFFFF_FFFF).unwrap_or(u32::MAX);
    f64::from(hi).mul_add(4_294_967_296.0, f64::from(lo))
}

/// Shannon entropy in bits per byte × 1000, rounded down.
pub(super) fn entropy_milli(counts: &[u64; 256]) -> u32 {
    let total: u64 = counts.iter().sum();
    if total == 0 {
        return 0;
    }
    let n = to_f64(total);
    let bits = counts.iter().filter(|&&c| c > 0).fold(0.0f64, |acc, &c| {
        let p = to_f64(c) / n;
        (-p).mul_add(p.log2(), acc)
    }) * 1000.0;
    // The largest integer at most `bits`, found without a float-to-integer cast.
    let (mut lo, mut hi) = (0u32, 8000u32);
    while lo < hi {
        let mid = lo.midpoint(hi).saturating_add(1);
        if f64::from(mid) <= bits {
            lo = mid;
        } else {
            hi = mid.saturating_sub(1);
        }
    }
    lo
}

fn count_bytes(counts: &mut [u64; 256], bytes: &[u8]) {
    for &b in bytes {
        if let Some(c) = counts.get_mut(usize::from(b)) {
            *c = c.saturating_add(1);
        }
    }
}

/// How one region is read.
#[derive(Debug, Clone, Copy)]
pub(super) struct ReadPlan {
    pub offset: u64,
    pub len: u64,
    /// Bytes inspected from the start.
    pub head: u64,
    /// Bytes inspected at the end (after the head).
    pub tail: u64,
    /// Hash the whole region by streaming, not only the inspected bytes.
    pub hash_whole: bool,
}

impl ReadPlan {
    /// Padding or a gap: read in full up to `cap`.
    pub(super) const fn slack(offset: u64, len: u64, cap: u64) -> Self {
        let head = if len < cap { len } else { cap };
        Self {
            offset,
            len,
            head,
            tail: 0,
            hash_whole: false,
        }
    }

    /// The overlay: first 4 MiB, last 64 KiB, whole region hashed.
    pub(super) const fn overlay(offset: u64, len: u64) -> Self {
        let head = if len < OVERLAY_HEAD { len } else { OVERLAY_HEAD };
        let rest = len.saturating_sub(head);
        let tail = if rest < OVERLAY_TAIL { rest } else { OVERLAY_TAIL };
        Self {
            offset,
            len,
            head,
            tail,
            hash_whole: true,
        }
    }
}

/// Reads `len` bytes at `offset` into a buffer charged to `budget` for as long as it lives.
fn read_buf<'b>(src: &dyn ModelSource, budget: &'b Budget, offset: u64, len: u64) -> Result<DeclaredBytes<'b>, Stop> {
    read_declared(src, budget, offset, len, u64::MAX).map_err(|e| match e {
        ReadDeclaredError::Source(s) => Stop::from(s),
        ReadDeclaredError::Declared(_) => Stop::Source(SourceError::io("region outside the object")),
    })
}

fn hash_range(src: &dyn ModelSource, budget: &Budget, hasher: &mut Sha256, from: u64, to: u64) -> Result<(), Stop> {
    let _reservation = budget.alloc(HASH_CHUNK)?;
    let mut chunk = vec![0u8; usize::try_from(HASH_CHUNK).unwrap_or(0)];
    let mut pos = from;
    while pos < to {
        budget.check()?;
        let n = (to - pos).min(HASH_CHUNK);
        let buf = chunk
            .get_mut(..usize::try_from(n).unwrap_or(0))
            .ok_or_else(|| Stop::Source(SourceError::io("hash chunk")))?;
        src.read_exact_at(pos, buf)?;
        hasher.update(&*buf);
        pos = pos.saturating_add(n);
    }
    Ok(())
}

/// Reads and inspects one region according to `plan`.
pub(super) fn inspect(src: &dyn ModelSource, budget: &Budget, plan: ReadPlan) -> Result<Inspected, Stop> {
    budget.check()?;
    let head_buf = read_buf(src, budget, plan.offset, plan.head)?;
    let head = head_buf.as_slice();
    let tail_at = plan.offset.saturating_add(plan.len).saturating_sub(plan.tail);
    let tail_buf = read_buf(src, budget, tail_at, plan.tail)?;
    let tail = tail_buf.as_slice();
    let mut counts = [0u64; 256];
    count_bytes(&mut counts, head);
    count_bytes(&mut counts, tail);
    let zero = counts.first().copied().unwrap_or(0);
    let inspected_bytes = plan.head.saturating_add(plan.tail);
    let all_zero = zero == inspected_bytes;

    let (mut magic, mut stubs, mut end_record, mut script) = (None, None, false, None);
    if !all_zero {
        script = script_text(head, plan.offset).or_else(|| script_text(tail, tail_at));
        magic = find_magic(head, plan.offset, plan.len).or_else(|| find_magic(tail, tail_at, plan.tail));
        stubs = find_stubs(head)
            .map(|h| at(h, plan.offset))
            .or_else(|| find_stubs(tail).map(|h| at(h, tail_at)));
        end_record = has_end_record(head) || has_end_record(tail);
    }
    let pointed_directory = head.starts_with(b"PK\x01\x02") && directory_pointed_at(src, budget, plan.offset)?;

    let whole = inspected_bytes >= plan.len;
    let sha256 = if plan.hash_whole || whole {
        let mut hasher = Sha256::new();
        hasher.update(head);
        if !whole {
            hash_range(
                src,
                budget,
                &mut hasher,
                plan.offset.saturating_add(plan.head),
                plan.offset.saturating_add(plan.len),
            )?;
        } else {
            hasher.update(tail);
        }
        Some(hasher.finalize().into())
    } else {
        None
    };
    Ok(Inspected {
        inspection: RegionInspection {
            all_zero,
            entropy_milli: entropy_milli(&counts),
            magic: magic.map(|m| m.kind),
            magic_offset: magic.map(|m| m.offset),
            sha256,
            inspected_bytes,
        },
        magic,
        stubs,
        script,
        end_record,
        pointed_directory,
    })
}

/// The first directive match of PM-GGUF-016 in `bytes` (at absolute `base`).
fn script_text(bytes: &[u8], base: u64) -> Option<(String, u64)> {
    let set = DirectiveSet::compiled().ok()?;
    let hit = set.scan_slack(bytes)?;
    Some((
        hit.category,
        base.saturating_add(u64::try_from(hit.start).unwrap_or(u64::MAX)),
    ))
}

fn at(hit: StubHit, base: u64) -> (&'static str, u64) {
    (
        hit.label,
        base.saturating_add(u64::try_from(hit.first_load).unwrap_or(u64::MAX)),
    )
}

/// Positional reads of a source for the zip tail walkers.
struct SourceReader<'a> {
    src: &'a dyn ModelSource,
}

impl RangeReader for SourceReader<'_> {
    fn total_len(&self) -> u64 {
        self.src.len()
    }

    fn fill(&mut self, offset: u64, buf: &mut [u8]) -> Result<bool, SourceError> {
        self.src.read_exact_at(offset, buf).map(|()| true)
    }
}

/// Whether a consistent end record in the file's tail points at a central
/// directory starting at `start` (count, size and position agree, MF1-A).
fn directory_pointed_at(src: &dyn ModelSource, budget: &Budget, start: u64) -> Result<bool, Stop> {
    let size = src.len();
    let tail_len = size.min(TAIL_LEN);
    let tail_start = size.saturating_sub(tail_len);
    let reserve = CANDIDATE_RESERVE_BYTES.saturating_mul(u64::try_from(CANDIDATE_CAP).unwrap_or(u64::MAX));
    let _set = budget.alloc(reserve)?;
    let tail = read_buf(src, budget, tail_start, tail_len)?;
    let mut reader = SourceReader { src };
    let records = match end_records(&mut reader, tail.as_slice(), tail_start, Some(budget)) {
        Ok(r) => r,
        Err(ScanStop::CandidateCap) => return Ok(false),
        Err(ScanStop::Source(e)) => return Err(e.into()),
    };
    let mut headers_left = HEADER_CAP;
    for rec in records {
        if !readings(&mut reader, &rec)?.iter().any(|r| r.start == start) {
            continue;
        }
        match walk_by_signature(
            &mut reader,
            start,
            &mut headers_left,
            Some(budget),
            false,
            |_, _| Ok(()),
        ) {
            Ok(end) if counts_agree(&rec, start, &end) => return Ok(true),
            Ok(_) | Err(WalkStop::Cap | WalkStop::Malformed | WalkStop::Unavailable | WalkStop::Halt) => {}
            Err(WalkStop::Source(e)) => return Err(e.into()),
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::pe_stub;

    #[test]
    fn pe_needs_its_signature() {
        let pe = pe_stub();
        assert_eq!(magic_at(&pe), Some((MagicKind::Pe, MagicClass::Executable)));
        let mut broken = pe;
        if let Some(sig) = broken.get_mut(0x40..0x44) {
            sig.copy_from_slice(b"XX\0\0");
        }
        assert_eq!(magic_at(&broken), None);
    }

    #[test]
    fn magic_found_anywhere_with_absolute_offset() {
        let mut bytes = vec![0x11u8; 100];
        bytes.extend_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0]);
        let hit = find_magic(&bytes, 1000, 108).unwrap();
        assert_eq!(
            (hit.kind, hit.class, hit.offset),
            (MagicKind::Elf, MagicClass::Executable, 1100)
        );
    }

    #[test]
    fn shebang_needs_a_path() {
        assert!(is_shebang(b"#!/bin/sh\n"));
        assert!(is_shebang(b"#! /usr/bin/env python"));
        assert!(!is_shebang(b"#!/\x00\x01\x02"));
        assert!(!is_shebang(b"#!x"));
    }

    #[test]
    fn entropy_of_uniform_and_constant_bytes() {
        let mut counts = [0u64; 256];
        for c in &mut counts {
            *c = 4;
        }
        assert_eq!(entropy_milli(&counts), 8000);
        let mut one = [0u64; 256];
        if let Some(c) = one.get_mut(7) {
            *c = 1000;
        }
        assert_eq!(entropy_milli(&one), 0);
        let mut two = [0u64; 256];
        if let Some(c) = two.get_mut(1) {
            *c = 10;
        }
        if let Some(c) = two.get_mut(2) {
            *c = 10;
        }
        assert_eq!(entropy_milli(&two), 1000);
    }
}
