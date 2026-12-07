//! Container engine tests (plan P011 batch MF3, design MF0 section 14).
//!
//! Every archive is built here in memory: stored and deflated zips with exact
//! control over both headers, ustar tars, a 7z written by `sevenz-rust2`,
//! and legacy `PyTorch` files from opcode bytes. Pickles carry only the
//! command `true` or the marker string; storages are synthetic float data;
//! embedded executables are header-only stubs. Nothing is executed and no
//! member name is ever used as a path.

use std::io::{Cursor, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::*;
use crate::budget::{BudgetLimits, StepCaps, StepKind};
use crate::catalogue::{Catalogue, Severity};
use crate::detect::{Anchor, Family, identify};
use crate::facts::{MagicKind, MemberFacts, MemberRole, PickleFacts};
use crate::pickle::{PickleContext, analyse_pickle};
use crate::source::SliceSource;
use crate::testutil::{EMPTY_DICT_PICKLE, MARKER, binunicode, call_pickle, crc32, eocd, marker_pickle, pe_stub};

// ---------------------------------------------------------------- builders

fn budget_with(caps: StepCaps) -> Arc<Budget> {
    Budget::new(BudgetLimits::from_engine_limits(
        Instant::now() + Duration::from_mins(1),
        1 << 31,
        0,
        caps,
    ))
}

fn budget() -> Arc<Budget> {
    budget_with(StepCaps::DEFAULT)
}

fn len32(n: usize) -> u32 {
    u32::try_from(n).unwrap()
}

fn len16(n: usize) -> u16 {
    u16::try_from(n).unwrap()
}

/// Synthetic float data: inert for the head check (as in the excluded-region tests).
fn floats(bytes: usize) -> Vec<u8> {
    (0..u32::try_from(bytes / 4).unwrap())
        .flat_map(|k| f32::from_bits(0x3C00_0000 + k).to_le_bytes())
        .collect()
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// `data.pkl` of the `PyTorch` layout: a list of persistent loads
/// `('storage', torch.FloatStorage, key, 'cpu', 4)`.
fn storage_pickle(keys: &[&str]) -> Vec<u8> {
    let mut p = b"\x80\x02](".to_vec();
    for key in keys {
        p.push(b'(');
        p.extend_from_slice(&binunicode(b"storage"));
        p.extend_from_slice(b"ctorch\nFloatStorage\n");
        p.extend_from_slice(&binunicode(key.as_bytes()));
        p.extend_from_slice(&binunicode(b"cpu"));
        p.extend_from_slice(b"K\x04tQ");
    }
    p.extend_from_slice(b"e.");
    p
}

/// One zip member with control over both headers.
#[derive(Debug, Clone, Default)]
struct Entry {
    name: Vec<u8>,
    data: Vec<u8>,
    deflate: bool,
    /// General-purpose flags of both headers.
    flags: u16,
    local_flags: Option<u16>,
    local_name: Option<Vec<u8>>,
    /// CRC written in both headers instead of the real one.
    crc: Option<u32>,
    symlink: bool,
    /// Added to both declared sizes in both headers.
    size_extra: u32,
    /// Local header sizes as ZIP64 escapes with this value in the extra field.
    local_zip64: Option<u64>,
}

impl Entry {
    fn new(name: &str, data: &[u8]) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            data: data.to_vec(),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Default)]
struct TestZip {
    prefix: Vec<u8>,
    entries: Vec<Entry>,
    trailer: Vec<u8>,
    entries_field: Option<u64>,
}

impl TestZip {
    fn new(entries: Vec<Entry>) -> Self {
        Self {
            entries,
            ..Self::default()
        }
    }

    fn build(&self) -> Vec<u8> {
        let mut out = self.prefix.clone();
        let mut central = Vec::new();
        for e in &self.entries {
            let offset = len32(out.len());
            let payload = if e.deflate { deflate(&e.data) } else { e.data.clone() };
            let crc = e.crc.unwrap_or_else(|| crc32(&e.data));
            let comp_size = len32(payload.len()) + e.size_extra;
            let full_size = len32(e.data.len()) + e.size_extra;
            let method: u16 = if e.deflate { 8 } else { 0 };
            let lname = e.local_name.clone().unwrap_or_else(|| e.name.clone());
            let mut extra = Vec::new();
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&e.local_flags.unwrap_or(e.flags).to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&[0, 0, 0x21, 0]);
            out.extend_from_slice(&crc.to_le_bytes());
            if let Some(v) = e.local_zip64 {
                out.extend_from_slice(&u32::MAX.to_le_bytes());
                out.extend_from_slice(&u32::MAX.to_le_bytes());
                extra.extend_from_slice(&[1, 0, 16, 0]);
                extra.extend_from_slice(&v.to_le_bytes());
                extra.extend_from_slice(&v.to_le_bytes());
            } else {
                out.extend_from_slice(&comp_size.to_le_bytes());
                out.extend_from_slice(&full_size.to_le_bytes());
            }
            out.extend_from_slice(&len16(lname.len()).to_le_bytes());
            out.extend_from_slice(&len16(extra.len()).to_le_bytes());
            out.extend_from_slice(&lname);
            out.extend_from_slice(&extra);
            out.extend_from_slice(&payload);

            let (made_by, attr): (u16, u32) = if e.symlink { (0x031E, 0o120_777 << 16) } else { (20, 0) };
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&made_by.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&e.flags.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&[0, 0, 0x21, 0]);
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&comp_size.to_le_bytes());
            central.extend_from_slice(&full_size.to_le_bytes());
            central.extend_from_slice(&len16(e.name.len()).to_le_bytes());
            central.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]); // extra, comment, disk, internal attr
            central.extend_from_slice(&attr.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(&e.name);
        }
        let cd_start = u64::try_from(out.len()).unwrap();
        let cd_size = u64::try_from(central.len()).unwrap();
        let count = u64::try_from(self.entries.len()).unwrap();
        out.extend_from_slice(&central);
        out.extend_from_slice(&eocd(self.entries_field.unwrap_or(count), cd_size, cd_start, b""));
        out.extend_from_slice(&self.trailer);
        out
    }
}

/// A `PyTorch` zip: `data.pkl` naming `keys`, `version`, and a float storage per key.
fn torch_entries(keys: &[&str], storage_len: usize) -> Vec<Entry> {
    let mut v = vec![
        Entry::new("archive/data.pkl", &storage_pickle(keys)),
        Entry::new("archive/version", b"3\n"),
    ];
    for k in keys {
        v.push(Entry::new(&format!("archive/data/{k}"), &floats(storage_len)));
    }
    v
}

/// One ustar member.
fn tar_member(out: &mut Vec<u8>, name: &str, data: &[u8]) {
    let mut h = vec![0u8; 512];
    h.get_mut(..name.len()).unwrap().copy_from_slice(name.as_bytes());
    h.get_mut(100..108).unwrap().copy_from_slice(b"0000644\0");
    let size = format!("{:011o}\0", data.len());
    h.get_mut(124..136).unwrap().copy_from_slice(size.as_bytes());
    *h.get_mut(156).unwrap() = b'0';
    h.get_mut(257..263).unwrap().copy_from_slice(b"ustar\0");
    h.get_mut(263..265).unwrap().copy_from_slice(b"00");
    out.extend_from_slice(&h);
    out.extend_from_slice(data);
    out.resize(out.len().div_ceil(512) * 512, 0);
}

fn tar(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in members {
        tar_member(&mut out, name, data);
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

/// A legacy `PyTorch` file: magic, protocol, system info, the object, the storage keys, storage bytes.
fn legacy_file(object: &[u8]) -> (Vec<u8>, u64) {
    let mut v = b"\x80\x02\x8a\x0a".to_vec();
    v.extend_from_slice(&[0x6c, 0xfc, 0x9c, 0x46, 0xf9, 0x20, 0x6a, 0xa8, 0x50, 0x19]);
    v.push(b'.');
    v.extend_from_slice(b"\x80\x02M\xe9\x03.");
    v.extend_from_slice(EMPTY_DICT_PICKLE);
    v.extend_from_slice(object);
    v.extend_from_slice(b"\x80\x02]q\x00.");
    let end = u64::try_from(v.len()).unwrap();
    v.extend_from_slice(&floats(4096));
    (v, end)
}

/// A child as the sink saw it: label, hint, declared size, bytes.
type Child = (String, Option<ChildHint>, Option<u64>, Vec<u8>);

/// Children as the sink saw them.
#[derive(Debug, Default)]
struct Sink {
    children: Vec<Child>,
    open: Option<Child>,
    streamed: usize,
}

impl ChildSink for Sink {
    fn child(
        &mut self,
        name: &str,
        kind_hint: Option<ChildHint>,
        declared: Option<u64>,
        bytes: &[u8],
    ) -> Result<(), Limit> {
        assert!(bytes.len() <= CHILD_INLINE_MAX);
        assert!(self.open.is_none());
        self.children
            .push((name.to_string(), kind_hint, declared, bytes.to_vec()));
        Ok(())
    }

    fn begin(&mut self, name: &str, kind_hint: Option<ChildHint>, declared: Option<u64>) -> Result<(), Limit> {
        assert!(self.open.is_none());
        self.open = Some((name.to_string(), kind_hint, declared, Vec::new()));
        Ok(())
    }

    fn write(&mut self, chunk: &[u8]) -> Result<(), Limit> {
        self.open.as_mut().unwrap().3.extend_from_slice(chunk);
        Ok(())
    }

    fn end(&mut self) -> Result<(), Limit> {
        let child = self.open.take().unwrap();
        self.streamed += 1;
        self.children.push(child);
        Ok(())
    }
}

impl Sink {
    fn names(&self) -> Vec<&str> {
        self.children.iter().map(|c| c.0.as_str()).collect()
    }

    fn get(&self, name: &str) -> &Child {
        self.children.iter().find(|c| c.0 == name).unwrap()
    }
}

fn analyse(bytes: &[u8], p: Profile) -> Analysis<ModelFacts> {
    let src = SliceSource::new(bytes.to_vec(), "model");
    analyse_container(&src, &budget(), p)
}

fn unpack(bytes: &[u8], facts: &ModelFacts) -> (Sink, Result<(), Limit>) {
    let src = SliceSource::new(bytes.to_vec(), "model");
    let mut sink = Sink::default();
    let r = unpack_container(&src, &budget(), facts, &mut sink);
    (sink, r)
}

fn ids(a: &Analysis<ModelFacts>) -> Vec<&str> {
    a.findings.iter().map(|f| f.rule().as_str()).collect()
}

fn keys_of<'a>(a: &'a Analysis<ModelFacts>, id: &str) -> Vec<&'a str> {
    a.findings
        .iter()
        .filter(|f| f.rule().as_str() == id)
        .filter_map(|f| f.evidence().key())
        .collect()
}

fn container_of(a: &Analysis<ModelFacts>) -> &ContainerFacts {
    match &a.facts.detail {
        FormatFacts::Container(c) => c,
        other => panic!("not a container: {other:?}"),
    }
}

fn member<'a>(a: &'a Analysis<ModelFacts>, name: &str) -> &'a MemberFacts {
    container_of(a).members.iter().find(|m| m.name == name).unwrap()
}

fn gap(a: &Analysis<ModelFacts>) -> Option<CoverageGap> {
    match &a.facts.coverage {
        CoverageFacts::NotValidated { reason } => Some(*reason),
        CoverageFacts::Validated { .. } => None,
    }
}

fn severity(id: &str) -> Severity {
    Catalogue::compiled()
        .unwrap()
        .get(id)
        .unwrap()
        .effective_severity()
        .unwrap()
}

// ------------------------------------------------------------ PyTorch zip

#[test]
fn pytorch_zip_is_classified_viewed_and_unpacked() {
    let bytes = TestZip::new(torch_entries(&["0"], 4096)).build();
    let a = analyse(&bytes, Profile::Standard);
    assert_eq!(a.facts.format, ModelFormat::PytorchZip);
    assert_eq!(ids(&a), Vec::<&str>::new());
    assert_eq!(a.incomplete, None);
    let c = container_of(&a);
    assert_eq!(c.kind, ContainerKind::PytorchZip);
    assert_eq!(c.prefix.as_deref(), Some("archive"));
    assert_eq!(member(&a, "archive/data/0").role, MemberRole::Storage);
    assert_eq!(member(&a, "archive/data.pkl").crc_ok, Some(true));
    let CoverageFacts::Validated {
        tensor_bytes,
        view,
        delegated,
    } = &a.facts.coverage
    else {
        panic!("{:?}", a.facts.coverage);
    };
    assert_eq!(*tensor_bytes, 4096);
    assert_eq!(delegated.len(), 1);
    let covered: u64 = view.iter().chain(delegated).map(|(_, l)| l).sum::<u64>() + tensor_bytes;
    assert_eq!(covered, u64::try_from(bytes.len()).unwrap());

    let (sink, r) = unpack(&bytes, &a.facts);
    assert_eq!(r, Ok(()));
    assert_eq!(sink.names(), vec!["archive/data.pkl"]);
    let child = sink.get("archive/data.pkl");
    assert_eq!(child.1, Some(ChildHint::Pickle));
    assert_eq!(child.1.and_then(ChildHint::pickle_origin), Some(PickleOrigin::Archive));
    assert_eq!(child.3, storage_pickle(&["0"]));
}

#[test]
fn deflated_members_are_inflated_for_children() {
    let mut entries = torch_entries(&["0"], 64);
    entries.first_mut().unwrap().deflate = true;
    let bytes = TestZip::new(entries).build();
    let a = analyse(&bytes, Profile::Standard);
    assert_eq!(ids(&a), Vec::<&str>::new());
    assert_eq!(member(&a, "archive/data.pkl").crc_ok, Some(true));
    let (sink, r) = unpack(&bytes, &a.facts);
    assert_eq!(r, Ok(()));
    assert_eq!(sink.get("archive/data.pkl").3, storage_pickle(&["0"]));
}

#[test]
fn crc_mismatch_member_still_scanned() {
    let mut entries = torch_entries(&["0"], 64);
    entries.first_mut().unwrap().crc = Some(0x1234_5678);
    let bytes = TestZip::new(entries).build();
    let a = analyse(&bytes, Profile::Standard);
    assert_eq!(keys_of(&a, "PM-CTR-003"), vec!["archive/data.pkl"]);
    assert_eq!(member(&a, "archive/data.pkl").crc_ok, Some(false));
    let (sink, r) = unpack(&bytes, &a.facts);
    assert_eq!(r, Ok(()));
    assert_eq!(sink.get("archive/data.pkl").3, storage_pickle(&["0"]));
}

#[test]
fn local_central_name_mismatch_flagged() {
    // CVE-2025-1944: the local header names another file than the central one.
    let mut entries = torch_entries(&["0"], 64);
    entries.first_mut().unwrap().local_name = Some(b"archive/other.pkl".to_vec());
    let bytes = TestZip::new(entries).build();
    let a = analyse(&bytes, Profile::Standard);
    assert_eq!(keys_of(&a, "PM-CTR-001"), vec!["archive/data.pkl"]);
    assert!(member(&a, "archive/data.pkl").local_central_mismatch);
    assert_eq!(gap(&a), Some(CoverageGap::StructureInvalid));
    // The member is read where the central directory says, as PyTorch does.
    let (sink, r) = unpack(&bytes, &a.facts);
    assert_eq!(r, Ok(()));
    assert_eq!(sink.get("archive/data.pkl").3, storage_pickle(&["0"]));
}

#[test]
fn flag_bits_do_not_stop_scan() {
    // CVE-2025-1945: an encryption bit makes zipfile refuse the member; miniz reads it.
    let mut entries = torch_entries(&["0"], 64);
    entries.first_mut().unwrap().flags = 0x0001;
    let bytes = TestZip::new(entries).build();
    let a = analyse(&bytes, Profile::Standard);
    assert_eq!(keys_of(&a, "PM-CTR-002"), vec!["archive/data.pkl"]);
    let (sink, r) = unpack(&bytes, &a.facts);
    assert_eq!(r, Ok(()));
    assert_eq!(sink.get("archive/data.pkl").3, storage_pickle(&["0"]));

    // Local flags that differ from the central ones are the same differential.
    let mut entries = torch_entries(&["0"], 64);
    entries.first_mut().unwrap().local_flags = Some(0x0800);
    let a = analyse(&TestZip::new(entries).build(), Profile::Standard);
    assert_eq!(keys_of(&a, "PM-CTR-002"), vec!["archive/data.pkl"]);
}

#[test]
fn traversal_member_names_never_used_as_paths() {
    let mut entries = torch_entries(&["0"], 64);
    entries.push(Entry::new("../../escape.pkl", &marker_pickle()));
    entries.push(Entry::new("C:evil.pkl", &marker_pickle()));
    entries.push(Entry::new("archive/nul\0.pkl", &marker_pickle()));
    let mut link = Entry::new("archive/link", b"/etc/passwd");
    link.symlink = true;
    entries.push(link);
    let bytes = TestZip::new(entries).build();
    let a = analyse(&bytes, Profile::Standard);
    let flagged = keys_of(&a, "PM-CTR-004");
    assert_eq!(flagged.len(), 4, "{flagged:?}");
    assert!(flagged.contains(&"../../escape.pkl"));
    assert!(flagged.contains(&"archive/link"));
    assert!(flagged.iter().all(|k| !k.contains('\0')));
    assert_eq!(keys_of(&a, "PM-CTR-006").len(), 3);

    let (sink, r) = unpack(&bytes, &a.facts);
    assert_eq!(r, Ok(()));
    // Names are labels only: escaped, and handed to the sink, never opened.
    assert!(sink.names().contains(&"../../escape.pkl"));
    assert!(sink.names().iter().all(|n| !n.contains('\0')));
    assert!(!sink.names().contains(&"archive/link"));
}

#[test]
fn zip_bomb_bounded() {
    // Ratio guard: 4 MiB of zeros deflate to a few KiB.
    let mut entries = torch_entries(&["0"], 64);
    let first = entries.first_mut().unwrap();
    first.data = vec![0u8; 4 * 1024 * 1024];
    first.deflate = true;
    let bytes = TestZip::new(entries).build();
    assert!(bytes.len() < 64 * 1024);
    let a = analyse(&bytes, Profile::Standard);
    assert_eq!(keys_of(&a, "PM-CTR-008"), vec!["archive/data.pkl"]);
    assert!(a.incomplete.is_some());
    assert_eq!(gap(&a), Some(CoverageGap::AnalysisLimit));
    let (_, r) = unpack(&bytes, &a.facts);
    assert!(r.is_err());

    // Total inflate budget.
    let mut entries = torch_entries(&["0"], 64);
    let first = entries.first_mut().unwrap();
    first.data = floats(64 * 1024);
    first.deflate = true;
    let bytes = TestZip::new(entries).build();
    let src = SliceSource::new(bytes, "model");
    let b = budget_with(StepCaps::DEFAULT.with_steps(StepKind::Inflate, 16 * 1024));
    let a = analyse_container(&src, &b, Profile::Standard);
    assert_eq!(keys_of(&a, "PM-CTR-008"), vec!["archive/data.pkl"]);
    assert_eq!(
        a.incomplete,
        Some(Limit::Steps {
            what: StepKind::Inflate,
            limit: 16 * 1024
        })
    );
}

#[test]
fn storages_not_read_in_quick_profile() {
    let bytes = TestZip::new(torch_entries(&["0"], 4 * 1024 * 1024)).build();
    for (p, read_all) in [
        (Profile::Quick, false),
        (Profile::Standard, false),
        (Profile::Deep, true),
    ] {
        let b = budget();
        let src = SliceSource::new(bytes.clone(), "model").with_budget(Arc::clone(&b));
        let a = analyse_container(&src, &b, p);
        assert_eq!(a.incomplete, None, "{p:?}");
        if read_all {
            assert!(b.bytes_read() >= 4 * 1024 * 1024, "{p:?}: {}", b.bytes_read());
            assert_eq!(member(&a, "archive/data/0").crc_ok, Some(true));
        } else {
            assert!(b.bytes_read() < 1024 * 1024, "{p:?}: {}", b.bytes_read());
            assert_eq!(member(&a, "archive/data/0").crc_ok, None);
        }
    }
}

// ------------------------------------------------------- ModelZip view

#[test]
fn model_zip_overlapping_members_partial() {
    // The storage's declared data runs over the next member's local header and data.
    let mut entries = vec![
        Entry::new("archive/data/0", &floats(64)),
        Entry::new("archive/data.pkl", &storage_pickle(&["0"])),
        Entry::new("archive/version", b"3\n"),
    ];
    let next_len = 30 + "archive/data.pkl".len() + storage_pickle(&["0"]).len();
    entries.first_mut().unwrap().size_extra = len32(next_len);
    let a = analyse(&TestZip::new(entries).build(), Profile::Standard);
    assert_eq!(gap(&a), Some(CoverageGap::TensorOverlap));
}

#[test]
fn model_zip_data_descriptor_member_partial() {
    let mut entries = torch_entries(&["0"], 64);
    entries.get_mut(2).unwrap().flags = 0x0008;
    let a = analyse(&TestZip::new(entries).build(), Profile::Standard);
    assert_eq!(gap(&a), Some(CoverageGap::StructureInvalid));
}

#[test]
fn model_zip_encrypted_member_partial() {
    let mut entries = torch_entries(&["0"], 64);
    entries.get_mut(2).unwrap().flags = 0x0001;
    let a = analyse(&TestZip::new(entries).build(), Profile::Standard);
    assert_eq!(gap(&a), Some(CoverageGap::StructureInvalid));
    assert_eq!(keys_of(&a, "PM-CTR-002"), vec!["archive/data/0"]);
}

#[test]
fn model_zip_zip64_size_disagreement_partial() {
    let mut entries = torch_entries(&["0"], 64);
    entries.get_mut(2).unwrap().local_zip64 = Some(65);
    let a = analyse(&TestZip::new(entries).build(), Profile::Standard);
    assert_eq!(gap(&a), Some(CoverageGap::StructureInvalid));
    assert_eq!(keys_of(&a, "PM-CTR-001"), vec!["archive/data/0"]);
}

#[test]
fn bytes_after_eocd_are_in_view() {
    let mut z = TestZip::new(torch_entries(&["0"], 64));
    z.trailer = b"trailing bytes after the end record".to_vec();
    let bytes = z.build();
    let size = u64::try_from(bytes.len()).unwrap();
    let tail_start = size - u64::try_from(z.trailer.len()).unwrap();
    let a = analyse(&bytes, Profile::Standard);
    let CoverageFacts::Validated { view, .. } = &a.facts.coverage else {
        panic!("{:?}", a.facts.coverage);
    };
    assert!(
        view.iter().any(|&(off, len)| off <= tail_start && off + len == size),
        "{view:?}"
    );
}

#[test]
fn model_zip_second_end_record_in_member_partial() {
    // A second archive hidden in the storage data, past its first 64 bytes:
    // its end record is in the tail, its entry inside the excluded storage.
    let name = "archive/data/0";
    let data_at = u64::try_from(30 + name.len()).unwrap();
    let mut storage = floats(64);
    let hidden = crate::testutil::ZipBuilder::new()
        .stored("evil.pkl", &marker_pickle())
        .build_at(data_at + 64);
    storage.extend_from_slice(&hidden);
    storage.extend_from_slice(&floats(64));
    let entries = vec![
        Entry::new(name, &storage),
        Entry::new("archive/data.pkl", &storage_pickle(&["0"])),
        Entry::new("archive/version", b"3\n"),
    ];
    let a = analyse(&TestZip::new(entries).build(), Profile::Standard);
    assert_eq!(a.facts.format, ModelFormat::PytorchZip);
    assert_eq!(gap(&a), Some(CoverageGap::ExcludedNotInert));
}

#[test]
fn fake_storage_member_with_elf_magic_is_high() {
    let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
    elf.extend_from_slice(&[0u8; 56]);
    let entries = vec![
        Entry::new("archive/data.pkl", &storage_pickle(&["0"])),
        Entry::new("archive/data/0", &elf),
    ];
    let a = analyse(&TestZip::new(entries).build(), Profile::Standard);
    assert_eq!(keys_of(&a, "PM-CTR-012"), vec!["archive/data/0"]);
    assert_eq!(member(&a, "archive/data/0").first_bytes_magic, Some(MagicKind::Elf));
    assert_eq!(gap(&a), Some(CoverageGap::ExcludedNotInert));
    assert_eq!(severity("PM-CTR-012"), Severity::High);

    // A header-only PE stub is confirmed through e_lfanew.
    let entries = vec![
        Entry::new("archive/data.pkl", &storage_pickle(&["0"])),
        Entry::new("archive/data/0", &pe_stub()),
    ];
    let a = analyse(&TestZip::new(entries).build(), Profile::Standard);
    assert_eq!(keys_of(&a, "PM-CTR-012"), vec!["archive/data/0"]);
    assert_eq!(member(&a, "archive/data/0").first_bytes_magic, Some(MagicKind::Pe));
}

#[test]
fn unreferenced_storage_member_is_review() {
    let mut entries = torch_entries(&["0"], 64);
    entries.push(Entry::new("archive/data/1", &floats(64)));
    let a = analyse(&TestZip::new(entries).build(), Profile::Standard);
    assert_eq!(keys_of(&a, "PM-CTR-011"), vec!["archive/data/1"]);
    assert_eq!(severity("PM-CTR-011"), Severity::Medium);
}

#[test]
fn reordered_model_zip_is_zip_and_both_extractors_run() {
    let mut entries = vec![Entry::new("notes.txt", b"prx-sd-test-marker\n")];
    entries.extend(torch_entries(&["0"], 64));
    let bytes = TestZip::new(entries).build();
    let size = u64::try_from(bytes.len()).unwrap();
    let id = identify(&bytes, size, None);
    assert!(id.families.contains(&Family::Zip));
    assert!(
        !id.candidates
            .iter()
            .any(|c| c.format == ModelFormat::PytorchZip && c.anchor == Anchor::Start)
    );
    // model-unpack decides from the central directory, not the first local header.
    let a = analyse(&bytes, Profile::Standard);
    assert_eq!(a.facts.format, ModelFormat::PytorchZip);
    let (sink, r) = unpack(&bytes, &a.facts);
    assert_eq!(r, Ok(()));
    assert_eq!(sink.names(), vec!["archive/data.pkl"]);
}

#[test]
fn model_unpack_refuses_central_count_mismatch() {
    let mut z = TestZip::new(torch_entries(&["0"], 64));
    z.entries_field = Some(4);
    let bytes = z.build();
    let a = analyse(&bytes, Profile::Standard);
    assert!(matches!(a.incomplete, Some(Limit::Unsupported(_))));
    assert_eq!(gap(&a), Some(CoverageGap::AnalysisLimit));
    let (sink, r) = unpack(&bytes, &a.facts);
    assert!(matches!(r, Err(Limit::Unsupported(_))));
    // What the walk found is still handed out; the run is incomplete.
    assert_eq!(sink.names(), vec!["archive/data.pkl"]);
}

#[test]
fn plain_zip_has_no_children_and_no_findings() {
    let entries = vec![Entry::new("readme.txt", b"hello"), Entry::new("../x.txt", b"x")];
    let bytes = TestZip::new(entries).build();
    let a = analyse(&bytes, Profile::Standard);
    assert_eq!(container_of(&a).kind, ContainerKind::PlainZip);
    assert_eq!(ids(&a), Vec::<&str>::new());
    assert_eq!(a.incomplete, None);
    assert_eq!(gap(&a), Some(CoverageGap::FormatHasNoView));
    let (sink, r) = unpack(&bytes, &a.facts);
    assert_eq!(r, Ok(()));
    assert_eq!(sink.names(), Vec::<&str>::new());
}

#[test]
fn polyglot_zip_with_pickle_head_is_flagged() {
    let mut z = TestZip::new(torch_entries(&["0"], 64));
    z.prefix = storage_pickle(&[]);
    let a = analyse(&z.build(), Profile::Standard);
    assert!(ids(&a).contains(&"PM-CTR-005"), "{:?}", ids(&a));
}

#[test]
fn torchscript_code_children_emitted() {
    let code = b"def forward(self, x):\n    return x\n";
    let entries = vec![
        Entry::new("model/data.pkl", EMPTY_DICT_PICKLE),
        Entry::new("model/constants.pkl", b"\x80\x02).".as_slice()),
        Entry::new("model/code/__torch__/m.py", code),
        Entry::new("model/code/__torch__/m.py.debug_pkl", b"\x80\x02).".as_slice()),
        Entry::new("model/version", b"3\n"),
    ];
    let bytes = TestZip::new(entries).build();
    let a = analyse(&bytes, Profile::Standard);
    assert_eq!(a.facts.format, ModelFormat::Torchscript);
    assert_eq!(ids(&a), vec!["PM-CTR-009"]);
    let (sink, r) = unpack(&bytes, &a.facts);
    assert_eq!(r, Ok(()));
    assert_eq!(
        sink.names(),
        vec![
            "model/data.pkl",
            "model/constants.pkl",
            "model/code/__torch__/m.py",
            "model/code/__torch__/m.py.debug_pkl"
        ]
    );
    let c = sink.get("model/code/__torch__/m.py");
    assert_eq!(c.1, Some(ChildHint::Code));
    assert_eq!(c.3, code.to_vec());
}

#[test]
fn keras_and_npz_members_are_children() {
    let weights = b"\x89HDF\r\n\x1a\n-synthetic-".to_vec();
    let entries = vec![
        Entry::new("metadata.json", br#"{"keras_version": "3.0.0"}"#),
        Entry::new("config.json", br#"{"class_name": "Sequential"}"#),
        Entry::new("model.weights.h5", &weights),
    ];
    let bytes = TestZip::new(entries).build();
    let a = analyse(&bytes, Profile::Standard);
    assert_eq!(a.facts.format, ModelFormat::Keras3);
    let (sink, r) = unpack(&bytes, &a.facts);
    assert_eq!(r, Ok(()));
    assert_eq!(sink.get("config.json").1, Some(ChildHint::Config));
    assert_eq!(sink.get("model.weights.h5").1, Some(ChildHint::Hdf5));
    assert_eq!(sink.children.len(), 3);

    let npy = b"\x93NUMPY\x01\x00\x76\x00{'descr': '<f4', 'fortran_order': False, 'shape': (1,), }".to_vec();
    let entries = vec![Entry::new("arr_0.npy", &npy), Entry::new("arr_1.npy", &npy)];
    let bytes = TestZip::new(entries).build();
    let a = analyse(&bytes, Profile::Standard);
    assert_eq!(a.facts.format, ModelFormat::Npz);
    let (sink, _) = unpack(&bytes, &a.facts);
    assert_eq!(sink.names(), vec!["arr_0.npy", "arr_1.npy"]);
    assert!(sink.children.iter().all(|c| c.1 == Some(ChildHint::Npy)));
}

#[test]
fn large_children_are_streamed() {
    let big = floats(3 * 1024 * 1024);
    let entries = vec![
        Entry::new("metadata.json", b"{}"),
        Entry::new("config.json", b"{}"),
        Entry::new("model.weights.h5", &big),
    ];
    let bytes = TestZip::new(entries).build();
    let a = analyse(&bytes, Profile::Standard);
    let (sink, r) = unpack(&bytes, &a.facts);
    assert_eq!(r, Ok(()));
    assert_eq!(sink.streamed, 1);
    assert_eq!(sink.get("model.weights.h5").3, big);
}

#[test]
fn llamafile_embedded_gguf_carved() {
    let mut gguf = b"GGUF\x03\x00\x00\x00".to_vec();
    gguf.extend_from_slice(&[0u8; 24]);
    let mut prefix = pe_stub();
    prefix.resize(4096, 0);
    let mut z = TestZip::new(vec![
        Entry::new(".args", b"-m\nmodel.gguf\n"),
        Entry::new("model.gguf", &gguf),
    ]);
    z.prefix = prefix;
    let bytes = z.build();
    let a = analyse(&bytes, Profile::Standard);
    assert_eq!(a.facts.format, ModelFormat::Llamafile);
    assert_eq!(ids(&a), vec!["PM-CTR-010"]);
    let (sink, r) = unpack(&bytes, &a.facts);
    assert_eq!(r, Ok(()));
    assert_eq!(sink.names(), vec!["model.gguf"]);
    let child = sink.get("model.gguf");
    assert_eq!(child.1, Some(ChildHint::Gguf));
    assert_eq!(child.3, gguf);
}

// ------------------------------------------------------- legacy PyTorch

#[test]
fn legacy_torch_five_pickles_scanned() {
    let (bytes, end) = legacy_file(&call_pickle("os", "system", "true"));
    let a = analyse(&bytes, Profile::Standard);
    assert_eq!(a.facts.format, ModelFormat::PytorchLegacy);
    assert_eq!(a.incomplete, None);
    let c = container_of(&a);
    assert_eq!(c.members.iter().filter(|m| m.role == MemberRole::Pickle).count(), 5);
    assert_eq!(c.members.last().map(|m| m.role), Some(MemberRole::Storage));

    let (sink, r) = unpack(&bytes, &a.facts);
    assert_eq!(r, Ok(()));
    let child = sink.children.first().unwrap();
    assert_eq!(child.1, Some(ChildHint::LegacyPytorch));
    assert_eq!(u64::try_from(child.3.len()).unwrap(), end);
    // The pickle engine runs all five streams of the child.
    let origin = child.1.and_then(ChildHint::pickle_origin).unwrap();
    let src = SliceSource::new(child.3.clone(), "legacy pickles");
    let scanned = analyse_pickle(&src, &budget(), PickleContext::new(Profile::Standard, origin));
    let FormatFacts::Pickle(PickleFacts { streams, .. }) = &scanned.facts.detail else {
        panic!("{:?}", scanned.facts.detail);
    };
    assert_eq!(*streams, 5);
    assert!(scanned.findings.iter().any(|f| f.rule().as_str() == "PM-PKL-001"));
}

#[test]
fn legacy_tar_pickles_are_children() {
    let mut storages = b"\x80\x02K\x00.".to_vec();
    storages.extend_from_slice(&floats(1024));
    let bytes = tar(&[
        ("sys_info", EMPTY_DICT_PICKLE),
        ("pickle", marker_pickle().as_slice()),
        ("storages", storages.as_slice()),
        ("tensors", b"\x80\x02K\x00.".as_slice()),
    ]);
    let a = analyse(&bytes, Profile::Standard);
    assert_eq!(a.facts.format, ModelFormat::PytorchLegacy);
    let (sink, r) = unpack(&bytes, &a.facts);
    assert_eq!(r, Ok(()));
    assert_eq!(sink.names(), vec!["sys_info", "pickle", "storages", "tensors"]);
    assert_eq!(sink.get("pickle").3, marker_pickle());
    // Only the leading pickle of `storages`, never the storage bytes.
    assert_eq!(sink.get("storages").3, b"\x80\x02K\x00.".to_vec());
}

// ------------------------------------------------------------- 7z, OCI

#[test]
fn seven_zip_wrapped_torch_scanned() {
    let inner = TestZip::new(torch_entries(&["0"], 64)).build();
    let mut w = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    w.push_archive_entry(sevenz_rust2::ArchiveEntry::new_file("model.pt"), Some(inner.as_slice()))
        .unwrap();
    let bytes = w.finish().unwrap().into_inner();
    let a = analyse(&bytes, Profile::Standard);
    assert_eq!(a.facts.format, ModelFormat::SevenZipTorch);
    assert_eq!(keys_of(&a, "PM-CTR-007"), vec!["model.pt"]);
    let (sink, r) = unpack(&bytes, &a.facts);
    assert_eq!(r, Ok(()));
    let child = sink.get("model.pt");
    assert_eq!(child.1, Some(ChildHint::Archive));
    assert_eq!(child.3, inner);
    // The child is a PyTorch zip of its own.
    let a = analyse(&child.3, Profile::Standard);
    assert_eq!(a.facts.format, ModelFormat::PytorchZip);
    let (inner_sink, _) = unpack(&child.3, &a.facts);
    assert_eq!(inner_sink.names(), vec!["archive/data.pkl"]);
}

#[test]
fn seven_zip_without_model_has_no_children() {
    let mut w = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    w.push_archive_entry(
        sevenz_rust2::ArchiveEntry::new_file("notes.txt"),
        Some(MARKER.as_bytes()),
    )
    .unwrap();
    let bytes = w.finish().unwrap().into_inner();
    let a = analyse(&bytes, Profile::Standard);
    assert_eq!(ids(&a), Vec::<&str>::new());
    assert_eq!(a.incomplete, None);
    let (sink, r) = unpack(&bytes, &a.facts);
    assert_eq!(r, Ok(()));
    assert_eq!(sink.names(), Vec::<&str>::new());
}

#[test]
fn oci_model_layers_are_children() {
    let layer_hex = "b".repeat(64);
    let manifest_hex = "a".repeat(64);
    let layer = floats(2048);
    let manifest = format!(
        r#"{{"schemaVersion":2,"config":{{"mediaType":"application/vnd.kitops.modelkit.config.v1+json","digest":"sha256:{}","size":2}},"layers":[{{"mediaType":"application/vnd.kitops.modelkit.model.v1.tar","digest":"sha256:{layer_hex}","size":{}}}]}}"#,
        "c".repeat(64),
        layer.len()
    );
    let index = format!(
        r#"{{"schemaVersion":2,"manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:{manifest_hex}","size":{}}}]}}"#,
        manifest.len()
    );
    let layer_path = format!("blobs/sha256/{layer_hex}");
    let manifest_path = format!("blobs/sha256/{manifest_hex}");
    let bytes = tar(&[
        ("oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#.as_slice()),
        ("index.json", index.as_bytes()),
        (manifest_path.as_str(), manifest.as_bytes()),
        (layer_path.as_str(), layer.as_slice()),
    ]);
    let a = analyse(&bytes, Profile::Standard);
    assert_eq!(a.facts.format, ModelFormat::OciLayout);
    assert_eq!(member(&a, &layer_path).role, MemberRole::Weights);
    let (sink, r) = unpack(&bytes, &a.facts);
    assert_eq!(r, Ok(()));
    let name = format!("sha256:{layer_hex}");
    assert_eq!(sink.names(), vec![name.as_str()]);
    let child = sink.get(&name);
    assert_eq!(child.1, Some(ChildHint::OciLayer));
    assert_eq!(child.3, layer);
}

// ---------------------------------------------------------------- general

#[test]
fn unpack_refuses_a_layout_other_than_its_facts() {
    let (legacy, _) = legacy_file(EMPTY_DICT_PICKLE);
    let legacy_facts = analyse(&legacy, Profile::Standard).facts;
    let zip = TestZip::new(torch_entries(&["0"], 64)).build();
    let (sink, r) = unpack(&zip, &legacy_facts);
    assert!(matches!(r, Err(Limit::Unsupported(_))));
    assert_eq!(sink.names(), Vec::<&str>::new());
}

#[test]
fn not_a_container_is_incomplete() {
    let a = analyse(b"plain text, not an archive", Profile::Standard);
    assert!(matches!(a.incomplete, Some(Limit::Unsupported(_))));
    let (_, r) = unpack(b"plain text, not an archive", &a.facts);
    assert!(r.is_err());
}

#[test]
fn every_container_rule_is_in_the_catalogue() {
    let catalogue = Catalogue::compiled().unwrap();
    for rule in Rule::ALL {
        let entry = catalogue.get(rule.id()).unwrap();
        assert_eq!(entry.engine, "model-container", "{}", rule.id());
    }
}
