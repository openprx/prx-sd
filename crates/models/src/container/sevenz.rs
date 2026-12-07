//! A `PyTorch` archive wrapped in 7z (P011 5.2 table, PM-CTR-007).
//!
//! The archive is read with `sevenz-rust2` on one thread with a bounded
//! decoder memory. Entries are decompressed in order (solid blocks cannot be
//! skipped into); an entry above the child budget stops the run before it is
//! decompressed, and every decompressed byte is charged to the inflate budget.
//! An entry that starts as a `PyTorch` zip or a pickle is the wrapped model
//! and becomes a child.

use std::io::{self, Read};

use sevenz_rust2::{ArchiveEntry, ArchiveReader, Password};

use super::read::{ChildSpec, SourceCursor, emit_reader, stream_error_of};
use super::{ChildHint, ChildSink, Out, Rule, container, label, note, same_kind};
use crate::budget::{Budget, Limit, StepKind};
use crate::detect::pickle_ops::is_framed_pickle_head;
use crate::facts::{ContainerKind, FormatFacts, MagicKind, MemberFacts, MemberRole, ModelFacts, ModelFormat};
use crate::finding::Analysis;
use crate::source::ModelSource;

/// 7z signature.
pub const MAGIC: &[u8] = b"7z\xBC\xAF\x27\x1C";
/// Largest entry decompressed into a child (P011 5.2 table).
pub const CHILD_BUDGET: u64 = 512 * 1024 * 1024;
/// Decoder memory allowed to the 7z reader, charged to the budget up front.
const DECODER_MEMORY: u64 = 64 * 1024 * 1024;
/// Bytes of each entry read to recognise it.
const ENTRY_HEAD: usize = 512;
const LOCAL_LEN: usize = 30;

/// One entry as the visitors see it.
struct Entry {
    name: String,
    size: u64,
    compressed: u64,
}

fn unreadable() -> Limit {
    Limit::unsupported("7z archive could not be read")
}

fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// What an entry's first bytes make it.
fn wrapped_hint(head: &[u8]) -> Option<ChildHint> {
    if super::legacy::is_legacy_pickle(head) {
        return Some(ChildHint::LegacyPytorch);
    }
    if is_framed_pickle_head(head, 3) {
        return Some(ChildHint::Pickle);
    }
    torch_zip_head(head).then_some(ChildHint::Archive)
}

/// A zip whose first local header names a `PyTorch` or `TorchScript` member.
fn torch_zip_head(head: &[u8]) -> bool {
    if !head.starts_with(b"PK\x03\x04") {
        return false;
    }
    let name_len = head
        .get(26..28)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map_or(0, |b| usize::from(u16::from_le_bytes(b)));
    let Some(name) = head.get(LOCAL_LEN..LOCAL_LEN.saturating_add(name_len)) else {
        return false;
    };
    let (_, rest) = super::zip::split_top(name);
    matches!(
        rest,
        Some(b"data.pkl" | b"version" | b"byteorder" | b"constants.pkl" | b".format_version")
    ) || rest.is_some_and(|r| r.starts_with(b"code/") || r.starts_with(b"data/"))
}

/// Up to `n` bytes from `r`.
fn read_up_to(r: &mut dyn Read, n: usize) -> Result<Vec<u8>, Limit> {
    let mut buf = vec![0u8; n];
    let mut got = 0usize;
    while got < n {
        let Some(slot) = buf.get_mut(got..) else {
            break;
        };
        match r.read(slot) {
            Ok(0) => break,
            Ok(k) => got = got.saturating_add(k),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(stream_error_of(&e).limit()),
        }
    }
    buf.truncate(got);
    Ok(buf)
}

type Visit<'v> = dyn FnMut(&Entry, &[u8], &mut dyn Read) -> Result<(), Limit> + 'v;

fn visit_entry(b: &Budget, entry: &ArchiveEntry, r: &mut dyn Read, visit: &mut Visit<'_>) -> Result<(), Limit> {
    if entry.is_directory || !entry.has_stream {
        return Ok(());
    }
    b.check()?;
    if entry.size > CHILD_BUDGET {
        return Err(Limit::InputBytes {
            limit_bytes: CHILD_BUDGET,
        });
    }
    let head = read_up_to(r, ENTRY_HEAD)?;
    let e = Entry {
        name: label(entry.name().as_bytes()),
        size: entry.size,
        compressed: entry.compressed_size,
    };
    visit(&e, &head, r)
}

/// Opens the archive and calls `visit` per file entry with its first bytes
/// and the rest of its stream. The visitor charges what it decompresses.
fn walk(src: &dyn ModelSource, b: &Budget, visit: &mut Visit<'_>) -> Result<(), Limit> {
    let held = b.alloc(DECODER_MEMORY)?;
    let kb = usize::try_from(DECODER_MEMORY / 1024).unwrap_or(usize::MAX);
    let mut reader = ArchiveReader::new_with_memory_limit(SourceCursor::new(src), Password::empty(), kb)
        .map_err(|_| unreadable())?;
    reader.set_thread_count(1);
    b.step(StepKind::ZipEntries, len64(reader.archive().files.len()))?;
    let mut stop = None;
    let result = reader.for_each_entries(|entry, r| {
        Ok(visit_entry(b, entry, r, visit)
            .map_err(|limit| stop = Some(limit))
            .is_ok())
    });
    drop(held);
    if let Some(l) = stop {
        return Err(l);
    }
    result.map_err(|_| unreadable())
}

const fn magic_of(hint: Option<ChildHint>) -> Option<MagicKind> {
    match hint {
        Some(ChildHint::Archive) => Some(MagicKind::Zip),
        Some(ChildHint::Pickle | ChildHint::LegacyPytorch) => Some(MagicKind::Pickle),
        _ => None,
    }
}

/// Analyses a 7z archive: its entries, and PM-CTR-007 when one is a wrapped model.
pub fn analyse(src: &dyn ModelSource, b: &Budget, mut facts: ModelFacts) -> Analysis<ModelFacts> {
    let mut out = Out::default();
    let mut ctr = container(ContainerKind::SevenZipTorch);
    let mut wrapped = Vec::new();
    let mut visit = |e: &Entry, head: &[u8], _: &mut dyn Read| -> Result<(), Limit> {
        b.step(StepKind::Inflate, e.size)?;
        let hint = wrapped_hint(head);
        if hint.is_some() {
            wrapped.push(e.name.clone());
        }
        ctr.members.push(MemberFacts {
            name: e.name.clone(),
            role: if matches!(hint, Some(ChildHint::Pickle | ChildHint::LegacyPytorch)) {
                MemberRole::Pickle
            } else {
                MemberRole::Other
            },
            method: 0,
            local_header: 0,
            data: (0, 0),
            compressed: e.compressed,
            uncompressed: e.size,
            crc_ok: None,
            local_central_mismatch: false,
            first_bytes_magic: magic_of(hint),
        });
        Ok(())
    };
    if let Err(limit) = walk(src, b, &mut visit) {
        out.limit(limit);
    }
    for name in &wrapped {
        out.add(Rule::SevenZipWrapped, 0, None, name.as_bytes());
    }
    if !wrapped.is_empty() {
        facts.format = ModelFormat::SevenZipTorch;
        facts.detail = FormatFacts::Container(ctr);
    }
    out.into_analysis(facts)
}

/// Hands every wrapped model entry of a 7z archive to `sink`.
pub fn unpack(src: &dyn ModelSource, b: &Budget, facts: &ModelFacts, sink: &mut dyn ChildSink) -> Result<(), Limit> {
    same_kind(facts, ContainerKind::SevenZipTorch)?;
    let mut first = None;
    let mut visit = |e: &Entry, head: &[u8], r: &mut dyn Read| -> Result<(), Limit> {
        let Some(hint) = wrapped_hint(head) else {
            return b.step(StepKind::Inflate, e.size);
        };
        let spec = ChildSpec {
            name: &e.name,
            hint: Some(hint),
            declared: Some(e.size),
            cap: CHILD_BUDGET,
        };
        if let Err(err) = emit_reader(sink, b, r, &spec, head) {
            note(&mut first, err.limit())?;
        }
        Ok(())
    };
    walk(src, b, &mut visit)?;
    first.map_or(Ok(()), Err)
}
