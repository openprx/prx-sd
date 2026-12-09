//! Legacy (pre-zip) `PyTorch` layouts (P011 5.2 table).
//!
//! - The legacy file: five pickles back to back (magic number, protocol
//!   version, system information, the object, the storage keys), then raw
//!   storage bytes. The five pickles are one child for the pickle engine,
//!   which checks the magic (PM-PKL-041); the storage bytes are never read.
//! - The 0.1.1 tar: members `sys_info`, `pickle`, `storages`, `tensors`.
//!   `sys_info` and `pickle` are pickles; `storages` and `tensors` start
//!   with a pickle followed by raw data, and only that leading pickle is a
//!   child.

use super::read::{ChildSpec, DataRef, Method, declared_limit, emit};
use super::tar::TarEntry;
use super::zip::unsafe_name;
use super::{ChildHint, ChildSink, Out, Rule, container, label, note};
use crate::budget::{Budget, Limit};
use crate::detect::pickle_ops::{RunEnd, decode_run};
use crate::facts::{ContainerKind, FormatFacts, MemberFacts, MemberRole, ModelFacts, ModelFormat};
use crate::finding::Analysis;
use crate::pickle::MAX_PICKLE_BYTES;
use crate::source::{ModelSource, read_declared};

/// Pickles of the legacy layout.
pub const LEGACY_STREAMS: usize = 5;
/// Bytes probed for the leading pickle of a 0.1.1 `storages` or `tensors` member.
const LEADING_PICKLE_PROBE: u64 = 1024 * 1024;
/// First window read for the legacy pickles; doubled while a pickle runs past it.
const FIRST_WINDOW: u64 = 1024 * 1024;
/// The legacy magic number `0x1950a86a20f9469cfc6c` as `LONG1` writes it.
const MAGIC_LE: [u8; 10] = [0x6c, 0xfc, 0x9c, 0x46, 0xf9, 0x20, 0x6a, 0xa8, 0x50, 0x19];
/// Why a legacy file with fewer pickles is incomplete.
const FEWER_STREAMS: &str = "legacy layout has fewer than five pickles";

/// Whether the file starts with the legacy magic pickle (`PROTO`, `LONG1` 10 bytes, magic).
pub fn is_legacy_pickle(head: &[u8]) -> bool {
    match head {
        [0x80, 2..=5, 0x8a, 0x0a, rest @ ..] => rest.get(..10) == Some(MAGIC_LE.as_slice()),
        _ => false,
    }
}

/// The pickles found at the start of a legacy file and where the storage bytes start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyLayout {
    /// `[start, end)` of each pickle, at most five.
    pub streams: Vec<(u64, u64)>,
    /// Offset of the first byte after the last pickle.
    pub end: u64,
}

fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The pickles in `bytes`, and whether one ran past the end of `bytes`.
fn scan(bytes: &[u8], b: &Budget) -> Result<(LegacyLayout, bool), Limit> {
    let mut streams = Vec::with_capacity(LEGACY_STREAMS);
    let mut pos = 0usize;
    let mut short = false;
    while streams.len() < LEGACY_STREAMS {
        b.check()?;
        let Some(rest) = bytes.get(pos..).filter(|r| !r.is_empty()) else {
            short = true;
            break;
        };
        let run = decode_run(rest);
        if run.end != RunEnd::Stop {
            short = matches!(run.end, RunEnd::Truncated | RunEnd::Exhausted);
            break;
        }
        let end = pos.saturating_add(run.consumed);
        streams.push((len64(pos), len64(end)));
        pos = end;
    }
    Ok((
        LegacyLayout {
            streams,
            end: len64(pos),
        },
        short,
    ))
}

/// Finds the five pickles of a legacy file (fewer when one does not end in
/// `STOP`). The storage bytes after them are not read: the window grows only
/// while a pickle runs past it.
pub fn legacy_pickles(src: &dyn ModelSource, b: &Budget) -> Result<LegacyLayout, Limit> {
    let want = src.len().min(MAX_PICKLE_BYTES);
    let mut window = want.min(FIRST_WINDOW);
    loop {
        let held = read_declared(src, b, 0, window, MAX_PICKLE_BYTES).map_err(declared_limit)?;
        let (layout, short) = scan(held.as_slice(), b)?;
        if !short || window >= want {
            return Ok(layout);
        }
        window = window.saturating_mul(2).min(want);
    }
}

fn plain_member(name: &[u8], role: MemberRole, header: u64, offset: u64, len: u64) -> MemberFacts {
    MemberFacts {
        name: label(name),
        role,
        method: 0,
        local_header: header,
        data: (offset, len),
        compressed: len,
        uncompressed: len,
        crc_ok: None,
        local_central_mismatch: false,
        first_bytes_magic: None,
    }
}

/// Analyses a legacy `PyTorch` file: the five pickles and the storage bytes after them.
pub fn analyse(src: &dyn ModelSource, b: &Budget, mut facts: ModelFacts) -> Analysis<ModelFacts> {
    facts.format = ModelFormat::PytorchLegacy;
    let mut out = Out::default();
    let mut ctr = container(ContainerKind::PytorchLegacy);
    let layout = match legacy_pickles(src, b) {
        Ok(layout) => layout,
        Err(limit) => {
            out.limit(limit);
            facts.detail = FormatFacts::Container(ctr);
            return out.into_analysis(facts);
        }
    };
    for (index, &(start, end)) in layout.streams.iter().enumerate() {
        let name = format!("pickle {index}");
        let len = end.saturating_sub(start);
        ctr.members
            .push(plain_member(name.as_bytes(), MemberRole::Pickle, start, start, len));
    }
    if layout.end < src.len() {
        let len = src.len().saturating_sub(layout.end);
        ctr.members.push(plain_member(
            b"storages",
            MemberRole::Storage,
            layout.end,
            layout.end,
            len,
        ));
    }
    if layout.streams.len() < LEGACY_STREAMS {
        out.limit(Limit::unsupported(FEWER_STREAMS));
    }
    facts.detail = FormatFacts::Container(ctr);
    out.into_analysis(facts)
}

/// Hands the five pickles of a legacy file to `sink` as one child.
pub fn unpack(src: &dyn ModelSource, b: &Budget, sink: &mut dyn ChildSink) -> Result<(), Limit> {
    let layout = legacy_pickles(src, b)?;
    let mut first = None;
    if layout.end > 0 {
        let spec = ChildSpec {
            name: "legacy pickles",
            hint: Some(ChildHint::LegacyPytorch),
            declared: Some(layout.end),
            cap: MAX_PICKLE_BYTES,
        };
        let data = DataRef {
            offset: 0,
            compressed: layout.end,
            method: Method::Stored,
        };
        if let Err(e) = emit(sink, b, src, &spec, data) {
            note(&mut first, e.limit())?;
        }
    }
    if layout.streams.len() < LEGACY_STREAMS {
        note(&mut first, Limit::unsupported(FEWER_STREAMS))?;
    }
    first.map_or(Ok(()), Err)
}

/// Analyses a 0.1.1 tar (`sys_info`, `pickle`, `storages`, `tensors`).
pub fn analyse_tar(mut facts: ModelFacts, entries: &[TarEntry]) -> Analysis<ModelFacts> {
    facts.format = ModelFormat::PytorchLegacy;
    let mut out = Out::default();
    let mut ctr = container(ContainerKind::PytorchLegacy);
    for e in entries {
        let role = match e.clean_name() {
            b"sys_info" | b"pickle" => MemberRole::Pickle,
            b"storages" | b"tensors" => MemberRole::Storage,
            _ => MemberRole::Other,
        };
        if unsafe_name(&e.name) || e.is_link() {
            out.add(Rule::UnsafeMemberName, e.header, None, &e.name);
        }
        ctr.members.push(plain_member(&e.name, role, e.header, e.offset, e.len));
    }
    facts.detail = FormatFacts::Container(ctr);
    out.into_analysis(facts)
}

/// Hands the pickles of a 0.1.1 tar to `sink`.
pub fn unpack_tar(
    src: &dyn ModelSource,
    b: &Budget,
    entries: &[TarEntry],
    sink: &mut dyn ChildSink,
) -> Result<(), Limit> {
    let mut first = None;
    for (name, offset, len) in tar_pickles(src, b, entries)? {
        let spec = ChildSpec {
            name: &name,
            hint: Some(ChildHint::Pickle),
            declared: Some(len),
            cap: MAX_PICKLE_BYTES,
        };
        let data = DataRef {
            offset,
            compressed: len,
            method: Method::Stored,
        };
        if let Err(e) = emit(sink, b, src, &spec, data) {
            note(&mut first, e.limit())?;
        }
    }
    first.map_or(Ok(()), Err)
}

/// Whether tar members form the 0.1.1 layout.
pub fn is_tar_layout(entries: &[TarEntry]) -> bool {
    let has = |n: &[u8]| entries.iter().any(|e| e.clean_name() == n);
    has(b"pickle") && (has(b"storages") || has(b"tensors"))
}

/// The pickle children of a 0.1.1 tar: `(name, offset, len)`.
pub fn tar_pickles(src: &dyn ModelSource, b: &Budget, entries: &[TarEntry]) -> Result<Vec<(String, u64, u64)>, Limit> {
    let mut out = Vec::new();
    for e in entries.iter().filter(|e| e.is_file()) {
        match e.clean_name() {
            b"sys_info" | b"pickle" => {
                out.push((label(e.clean_name()), e.offset, e.len));
            }
            b"storages" | b"tensors" => {
                let probe = e.len.min(LEADING_PICKLE_PROBE);
                let held = read_declared(src, b, e.offset, probe, LEADING_PICKLE_PROBE).map_err(declared_limit)?;
                let run = decode_run(held.as_slice());
                if run.end == RunEnd::Stop {
                    let len = u64::try_from(run.consumed).unwrap_or(u64::MAX);
                    out.push((label(e.clean_name()), e.offset, len));
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_magic_head() {
        let mut head = vec![0x80, 0x02, 0x8a, 0x0a];
        head.extend_from_slice(&MAGIC_LE);
        head.push(b'.');
        assert!(is_legacy_pickle(&head));
        assert!(!is_legacy_pickle(b"\x80\x02}q\x00."));
    }
}
