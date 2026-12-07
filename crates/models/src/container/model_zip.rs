//! The model zip layouts: classification from the central directory, the
//! PM-CTR findings, the `ModelZip` view (design 6.2) and the children.

use std::collections::HashSet;

use super::read::{ChildSpec, DataRef, Method, StreamError, Streamed, emit, member_bytes, stream_member};
use super::zip::{Central, Member, ZipArchive, has_suffix, role, split_top, unsafe_name};
use super::{
    CODE_CAP, CONFIG_CAP, ChildHint, ChildSink, Out, Rule, VIEW_CAP, label, model_format, no_view, note, same_kind,
};
use crate::budget::{Budget, Limit};
use crate::detect::excluded::{ExcludedCheck, NotInert, OwnDirectory, check_excluded_regions};
use crate::detect::head::{HEAD_LEN, HeadClass, HeadMagic, HeadVerdict, PE_SIGNATURE, classify_head};
use crate::detect::pickle_ops::is_framed_pickle_head;
use crate::facts::{
    ContainerFacts, ContainerKind, CoverageFacts, CoverageGap, FormatFacts, MagicKind, MemberFacts, MemberRole,
    ModelFacts, Profile, Region, RegionKind,
};
use crate::finding::Analysis;
use crate::pickle::{MAX_PICKLE_BYTES, PickleContext, PickleOrigin, analyse_pickle};
use crate::source::{ModelSource, SliceSource};

/// Members between two deadline checks.
const CHECK_EVERY: usize = 1024;
/// Why a directory that disagrees with its end record is refused (MF1-A).
const DIRECTORY_MISMATCH: &str = "central directory disagrees with its end record";

/// The layout of a zip, read from its central directory.
pub struct Classified {
    pub kind: ContainerKind,
    /// Root directory of the `PyTorch` layout.
    pub prefix: Option<Vec<u8>>,
    /// Role of each member, in directory order.
    pub roles: Vec<MemberRole>,
}

/// The root that holds `data.pkl` (else `constants.pkl`).
fn find_prefix(z: &ZipArchive<'_>) -> Option<Vec<u8>> {
    [b"data.pkl".as_slice(), b"constants.pkl"].iter().find_map(|wanted| {
        z.members.iter().find_map(|m| {
            let (top, Some(rest)) = split_top(&m.central.name) else {
                return None;
            };
            (rest == *wanted && !top.is_empty()).then(|| top.to_vec())
        })
    })
}

/// Storages and code count only inside the layout root.
fn member_role(name: &[u8], prefix: Option<&[u8]>) -> MemberRole {
    if name.ends_with(b"/") {
        return MemberRole::Other;
    }
    let inside = prefix == Some(split_top(name).0);
    match role(name) {
        MemberRole::Storage | MemberRole::Code if !inside => MemberRole::Other,
        other => other,
    }
}

fn is_executable(head: &[u8], size: u64) -> bool {
    match classify_head(head, size) {
        HeadVerdict::Hit(m) => m.class() == HeadClass::Executable,
        HeadVerdict::ConfirmPe { .. } => true,
        HeadVerdict::Inert => false,
    }
}

fn kind_of(z: &ZipArchive<'_>, head: &[u8], size: u64, prefix: Option<&[u8]>, roles: &[MemberRole]) -> ContainerKind {
    let names = || z.members.iter().map(|m| m.central.name.as_slice());
    if is_executable(head, size) && names().any(|n| has_suffix(n, b".gguf")) {
        return ContainerKind::Llamafile;
    }
    if let Some(p) = prefix {
        let constants = names().any(|n| split_top(n) == (p, Some(b"constants.pkl".as_slice())));
        return if constants || roles.contains(&MemberRole::Code) {
            ContainerKind::Torchscript
        } else {
            ContainerKind::PytorchZip
        };
    }
    if names().any(|n| matches!(n, b"config.json" | b"metadata.json" | b"model.weights.h5")) {
        return ContainerKind::Keras3;
    }
    let mut files = names().filter(|n| !n.ends_with(b"/")).peekable();
    if files.peek().is_some() && files.all(|n| has_suffix(n, b".npy")) {
        return ContainerKind::Npz;
    }
    ContainerKind::PlainZip
}

/// Reads the layout from the central directory (R-4: never from the first local header).
pub fn classify(z: &ZipArchive<'_>, head: &[u8], size: u64) -> Classified {
    let prefix = find_prefix(z);
    let roles: Vec<MemberRole> = z
        .members
        .iter()
        .map(|m| member_role(&m.central.name, prefix.as_deref()))
        .collect();
    let kind = kind_of(z, head, size, prefix.as_deref(), &roles);
    Classified { kind, prefix, roles }
}

/// A pickle the layout expects (PM-CTR-006 counts the others and repeats).
fn expected_pickle(kind: ContainerKind, prefix: Option<&[u8]>, name: &[u8]) -> bool {
    let (top, Some(rest)) = split_top(name) else {
        return false;
    };
    if prefix != Some(top) {
        return false;
    }
    match kind {
        ContainerKind::PytorchZip => rest == b"data.pkl",
        ContainerKind::Torchscript => {
            matches!(rest, b"data.pkl" | b"constants.pkl" | b"bytecode.pkl")
                || (rest.starts_with(b"code/") && has_suffix(rest, b".debug_pkl"))
        }
        _ => false,
    }
}

const fn is_child(role: MemberRole) -> bool {
    matches!(
        role,
        MemberRole::Pickle | MemberRole::Code | MemberRole::Config | MemberRole::Weights | MemberRole::Npy
    )
}

const fn cap_of(role: MemberRole) -> u64 {
    match role {
        MemberRole::Pickle => MAX_PICKLE_BYTES,
        MemberRole::Code => CODE_CAP,
        MemberRole::Config => CONFIG_CAP,
        _ => u64::MAX,
    }
}

fn hint_of(role: MemberRole, name: &[u8]) -> Option<ChildHint> {
    match role {
        MemberRole::Pickle => Some(ChildHint::Pickle),
        MemberRole::Code => Some(ChildHint::Code),
        MemberRole::Config => Some(ChildHint::Config),
        MemberRole::Npy => Some(ChildHint::Npy),
        MemberRole::Weights if has_suffix(name, b".gguf") => Some(ChildHint::Gguf),
        MemberRole::Weights => Some(ChildHint::Hdf5),
        _ => None,
    }
}

const fn magic_kind(m: HeadMagic) -> Option<MagicKind> {
    match m {
        HeadMagic::Elf => Some(MagicKind::Elf),
        HeadMagic::MachO | HeadMagic::MachOFat => Some(MagicKind::MachO),
        HeadMagic::Pe => Some(MagicKind::Pe),
        HeadMagic::ZipLocal | HeadMagic::ZipCentral | HeadMagic::ZipEnd => Some(MagicKind::Zip),
        HeadMagic::SevenZip => Some(MagicKind::SevenZip),
        HeadMagic::Gzip => Some(MagicKind::Gzip),
        HeadMagic::Shebang => Some(MagicKind::Shebang),
        HeadMagic::Batch | HeadMagic::Html | HeadMagic::Php => Some(MagicKind::Script),
        HeadMagic::Pickle => Some(MagicKind::Pickle),
        HeadMagic::Rar | HeadMagic::Bzip2 | HeadMagic::Xz | HeadMagic::Cab => None,
    }
}

/// The start of the zip also reads as a pickle, a tar or a GGUF (PM-CTR-005).
fn polyglot(head: &[u8]) -> bool {
    is_framed_pickle_head(head, 3) || super::tar::is_tar(head) || head.starts_with(b"GGUF")
}

fn member_facts(m: &Member, role: MemberRole) -> MemberFacts {
    MemberFacts {
        name: label(&m.central.name),
        role,
        method: m.central.method,
        local_header: m.local.as_ref().map_or(m.central.local_raw, |l| l.offset),
        data: m.data().map_or((0, 0), |d| (d.offset, d.compressed)),
        compressed: m.central.compressed,
        uncompressed: m.central.uncompressed,
        crc_ok: None,
        local_central_mismatch: m.mismatch(),
        first_bytes_magic: None,
    }
}

fn member_offset(m: &Member) -> u64 {
    m.local.as_ref().map_or(m.central.pos, |l| l.offset)
}

/// Whether the bytes produced match the central CRC, when all of them were produced.
fn crc_state(s: Streamed, c: &Central) -> Option<bool> {
    (s.len == c.uncompressed).then_some(s.crc == c.crc)
}

/// The member walk of one analysis.
struct Walk<'a> {
    src: &'a dyn ModelSource,
    b: &'a Budget,
    profile: Profile,
    c: &'a Classified,
    out: Out,
    /// Storage keys of `data.pkl`, when its analysis completed.
    pids: Option<Vec<String>>,
    data_pkl_read: bool,
    seen: HashSet<Vec<u8>>,
}

impl Walk<'_> {
    fn member(&mut self, m: &Member, role: MemberRole, mf: &mut MemberFacts) {
        self.names(m);
        match role {
            MemberRole::Pickle | MemberRole::Code | MemberRole::Config => self.read_small(m, role, mf),
            MemberRole::Storage => self.storage(m, mf),
            _ => {}
        }
        if role == MemberRole::Pickle {
            self.extra_pickle(m);
        }
    }

    fn names(&mut self, m: &Member) {
        let at = member_offset(m);
        let name = &m.central.name;
        if m.mismatch() {
            self.out.add(Rule::LocalCentralMismatch, at, None, name);
        }
        if m.flag_differential() {
            self.out.add(Rule::ReaderFlagDifferential, at, None, name);
        }
        if unsafe_name(name) || m.is_symlink() {
            self.out.add(Rule::UnsafeMemberName, m.central.pos, None, name);
        }
    }

    fn extra_pickle(&mut self, m: &Member) {
        let name = &m.central.name;
        if !expected_pickle(self.c.kind, self.c.prefix.as_deref(), name) || !self.seen.insert(name.clone()) {
            self.out.add(Rule::ExtraPickleMember, member_offset(m), None, name);
        }
    }

    fn is_data_pkl(&self, name: &[u8]) -> bool {
        matches!(self.c.kind, ContainerKind::PytorchZip | ContainerKind::Torchscript)
            && split_top(name)
                == (
                    self.c.prefix.as_deref().unwrap_or_default(),
                    Some(b"data.pkl".as_slice()),
                )
    }

    fn stream_error(&mut self, m: &Member, e: &StreamError) {
        if matches!(e, StreamError::Bomb(_)) {
            self.out
                .add(Rule::DecompressionBomb, member_offset(m), None, &m.central.name);
        }
        self.out.limit(e.limit());
    }

    /// Pickle, code and config members are inflated in full (CRC, bomb guard);
    /// `data.pkl` is kept for its storage keys.
    fn read_small(&mut self, m: &Member, role: MemberRole, mf: &mut MemberFacts) {
        let Some(data) = m.data() else {
            return;
        };
        let cap = cap_of(role);
        let keep = role == MemberRole::Pickle && !self.data_pkl_read && self.is_data_pkl(&m.central.name);
        let result = if keep {
            self.data_pkl_read = true;
            member_bytes(self.src, self.b, data, cap).map(|(bytes, s)| {
                self.persistent_ids(bytes);
                s
            })
        } else {
            stream_member(self.src, self.b, data, cap, |_| Ok(()))
        };
        let s = match result {
            Ok(s) => s,
            Err(e) => {
                self.stream_error(m, &e);
                return;
            }
        };
        mf.crc_ok = crc_state(s, &m.central);
        if role == MemberRole::Pickle && mf.crc_ok == Some(false) {
            self.out
                .add(Rule::PickleCrcMismatch, member_offset(m), None, &m.central.name);
        }
        if s.len >= cap && m.central.uncompressed > cap {
            self.out.limit(Limit::InputBytes { limit_bytes: cap });
        }
    }

    /// Runs the pickle VM over `data.pkl` for its storage keys only; its
    /// findings belong to the pickle engine, which gets the member as a child.
    fn persistent_ids(&mut self, bytes: Vec<u8>) {
        let src = SliceSource::new(bytes, "data.pkl");
        let a = analyse_pickle(&src, self.b, PickleContext::new(self.profile, PickleOrigin::Archive));
        if a.incomplete.is_none()
            && let FormatFacts::Pickle(p) = a.facts.detail
        {
            self.pids = Some(p.persistent_ids);
        }
    }

    /// First bytes of a storage (PM-CTR-012); the deep profile sweeps it.
    fn storage(&mut self, m: &Member, mf: &mut MemberFacts) {
        let Some(data) = m.data() else {
            return;
        };
        let head = match member_bytes(self.src, self.b, data, HEAD_LEN as u64) {
            Ok((head, _)) => head,
            Err(e) => {
                self.stream_error(m, &e);
                return;
            }
        };
        let magic = self.head_magic(&head, data, m.central.uncompressed);
        mf.first_bytes_magic = magic.and_then(magic_kind);
        if magic.is_some_and(|h| matches!(h.class(), HeadClass::Executable | HeadClass::Archive)) {
            self.out.add(
                Rule::StorageExecutableMagic,
                data.offset,
                Some(data.compressed),
                &m.central.name,
            );
        }
        if self.profile == Profile::Deep {
            let swept = stream_member(self.src, self.b, data, u64::MAX, |_| Ok(()));
            mf.crc_ok = swept.as_ref().ok().and_then(|&s| crc_state(s, &m.central));
            if let Err(e) = &swept {
                self.stream_error(m, e);
            }
        }
    }

    fn head_magic(&self, head: &[u8], data: DataRef, extent_len: u64) -> Option<HeadMagic> {
        match classify_head(head, extent_len) {
            HeadVerdict::Hit(h) => Some(h),
            HeadVerdict::Inert => None,
            HeadVerdict::ConfirmPe { e_lfanew } => {
                let stored = data.method == Method::Stored;
                let inside = e_lfanew.checked_add(4).is_some_and(|end| end <= data.compressed);
                let mut sig = [0u8; 4];
                let read = stored
                    && inside
                    && self
                        .src
                        .read_exact_at(data.offset.saturating_add(e_lfanew), &mut sig)
                        .is_ok();
                (read && sig == PE_SIGNATURE).then_some(HeadMagic::Pe)
            }
        }
    }

    /// Findings on the layout as a whole.
    fn layout(&mut self, z: &ZipArchive<'_>, head: &[u8]) {
        if polyglot(head) {
            self.out.add(Rule::Polyglot, 0, None, b"");
        }
        match self.c.kind {
            ContainerKind::Torchscript if self.c.roles.contains(&MemberRole::Code) => {
                self.out.add(Rule::Torchscript, z.cd_start, None, b"code/");
            }
            ContainerKind::Llamafile => self.out.add(Rule::Llamafile, 0, None, b""),
            _ => {}
        }
        self.unreferenced(z);
    }

    /// Storages no persistent id of `data.pkl` names (PM-CTR-011).
    fn unreferenced(&mut self, z: &ZipArchive<'_>) {
        let Some(pids) = self.pids.take() else {
            return;
        };
        let keys: HashSet<&[u8]> = pids.iter().map(String::as_bytes).collect();
        for (m, &role) in z.members.iter().zip(&self.c.roles) {
            let key = split_top(&m.central.name)
                .1
                .and_then(|rest| rest.strip_prefix(b"data/"));
            if role == MemberRole::Storage
                && let Some(key) = key
                && !keys.contains(key)
            {
                self.out
                    .add(Rule::UnreferencedStorage, member_offset(m), None, &m.central.name);
            }
        }
    }
}

/// Analyses an opened zip.
pub fn analyse(
    src: &dyn ModelSource,
    b: &Budget,
    mut facts: ModelFacts,
    z: &ZipArchive<'_>,
    head: &[u8],
) -> Analysis<ModelFacts> {
    let layout = classify(z, head, src.len());
    facts.format = model_format(layout.kind);
    let model = layout.kind != ContainerKind::PlainZip;
    let mut walk = Walk {
        src,
        b,
        profile: facts.profile,
        c: &layout,
        out: Out::default(),
        pids: None,
        data_pkl_read: false,
        seen: HashSet::new(),
    };
    if !z.consistent {
        walk.out.limit(Limit::unsupported(DIRECTORY_MISMATCH));
    }
    let mut members = Vec::with_capacity(z.members.len());
    for (index, (m, &role)) in z.members.iter().zip(&layout.roles).enumerate() {
        if index.is_multiple_of(CHECK_EVERY)
            && let Err(limit) = b.check()
        {
            walk.out.limit(limit);
            facts.truncated = true;
            break;
        }
        let mut mf = member_facts(m, role);
        if model {
            walk.member(m, role, &mut mf);
        }
        members.push(mf);
    }
    if model {
        walk.layout(z, head);
        let children: Vec<bool> = layout.roles.iter().map(|&r| is_child(r)).collect();
        let (coverage, regions) = view(src, b, z, &layout, &children, walk.out.incomplete.is_some());
        facts.coverage = coverage;
        facts.regions = regions;
    }
    facts.detail = FormatFacts::Container(ContainerFacts {
        kind: layout.kind,
        prefix: layout.prefix.as_deref().map(label),
        members,
        central_dir: (z.cd_start, z.cd_end.saturating_sub(z.cd_start)),
    });
    walk.out.into_analysis(facts)
}

/// `(offset, length)` extents of the members selected by `pick`, with their index.
fn extents(z: &ZipArchive<'_>, pick: impl Fn(usize, &Member) -> bool) -> Vec<(usize, (u64, u64))> {
    z.members
        .iter()
        .enumerate()
        .filter(|&(i, m)| pick(i, m))
        .filter_map(|(i, m)| m.data().map(|d| (i, (d.offset, d.compressed))))
        .collect()
}

/// The parts of `[0, size)` outside every extent, as `(offset, length)`.
fn complement(size: u64, extents: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut spans: Vec<(u64, u64)> = extents
        .iter()
        .map(|&(off, len)| (off.min(size), off.saturating_add(len).min(size)))
        .filter(|(s, e)| s < e)
        .collect();
    spans.sort_unstable();
    let mut out = Vec::new();
    let mut cur = 0u64;
    for (s, e) in spans {
        if s > cur {
            out.push((cur, s.saturating_sub(cur)));
        }
        cur = cur.max(e);
    }
    if cur < size {
        out.push((cur, size.saturating_sub(cur)));
    }
    out
}

/// An excluded extent overlaps another member (local header or data), the
/// central directory or an end record.
fn overlaps(z: &ZipArchive<'_>, excluded: &HashSet<usize>) -> bool {
    let mut spans: Vec<(u64, u64, bool)> = Vec::with_capacity(z.members.len().saturating_add(3));
    for (i, m) in z.members.iter().enumerate() {
        if let (Some(l), Some((_, end))) = (&m.local, m.data_range()) {
            spans.push((l.offset, end, excluded.contains(&i)));
        }
    }
    spans.push((z.cd_start, z.cd_end, false));
    for rec in std::iter::once(&z.record).chain(&z.companions) {
        spans.push((rec.pos, rec.pos.saturating_add(rec.record_len()), false));
    }
    spans.retain(|(s, e, _)| s < e);
    spans.sort_unstable();
    let (mut max_end, mut max_excluded_end) = (0u64, 0u64);
    for (s, e, is_excluded) in spans {
        if s < max_excluded_end || (is_excluded && s < max_end) {
            return true;
        }
        max_end = max_end.max(e);
        if is_excluded {
            max_excluded_end = max_excluded_end.max(e);
        }
    }
    false
}

fn regions(view: &[(u64, u64)], delegated: &[(usize, (u64, u64))]) -> Vec<Region> {
    let region = |kind, (offset, len): (u64, u64)| Region {
        kind,
        offset,
        len,
        inspected: None,
    };
    let mut out: Vec<Region> = view.iter().map(|&r| region(RegionKind::ZipSkeleton, r)).collect();
    let mut members: Vec<&(usize, (u64, u64))> = delegated.iter().filter(|(_, (_, len))| *len > 0).collect();
    members.sort_unstable_by_key(|(_, (off, _))| *off);
    let mut end = 0u64;
    for &&(i, r) in &members {
        if r.0 >= end {
            let index = u32::try_from(i).unwrap_or(u32::MAX);
            out.push(region(RegionKind::ZipMember { index }, r));
            end = r.0.saturating_add(r.1);
        }
    }
    out.sort_unstable_by_key(|r| r.offset);
    out
}

/// The `ModelZip` view and why it is partial, if it is (design 6.2).
fn view(
    src: &dyn ModelSource,
    b: &Budget,
    z: &ZipArchive<'_>,
    layout: &Classified,
    children: &[bool],
    incomplete: bool,
) -> (CoverageFacts, Vec<Region>) {
    let storage = |i: usize| layout.roles.get(i) == Some(&MemberRole::Storage);
    let excluded = extents(z, |i, m| storage(i) && m.central.method == 0);
    let delegated = extents(z, |i, _| children.get(i).copied().unwrap_or(false));
    let all: Vec<(u64, u64)> = excluded.iter().chain(&delegated).map(|&(_, r)| r).collect();
    let view = complement(src.len(), &all);
    let regions = regions(&view, &delegated);
    let gap = partial(src, b, z, &excluded, &view, incomplete);
    let coverage = match gap {
        Some(reason) => no_view(reason),
        None => CoverageFacts::Validated {
            tensor_bytes: excluded.iter().map(|(_, (_, len))| *len).sum(),
            view,
            delegated: delegated.iter().map(|&(_, r)| r).collect(),
        },
    };
    (coverage, regions)
}

fn partial(
    src: &dyn ModelSource,
    b: &Budget,
    z: &ZipArchive<'_>,
    excluded: &[(usize, (u64, u64))],
    view: &[(u64, u64)],
    incomplete: bool,
) -> Option<CoverageGap> {
    if incomplete {
        return Some(CoverageGap::AnalysisLimit);
    }
    if !z.consistent || z.members.iter().any(|m| m.local.is_none() || m.mismatch()) {
        return Some(CoverageGap::StructureInvalid);
    }
    let indices: HashSet<usize> = excluded.iter().map(|&(i, _)| i).collect();
    if indices
        .iter()
        .any(|&i| z.members.get(i).is_some_and(Member::untrusted_bits))
    {
        return Some(CoverageGap::StructureInvalid);
    }
    if overlaps(z, &indices) {
        return Some(CoverageGap::TensorOverlap);
    }
    if view.iter().map(|&(_, len)| len).sum::<u64>() > VIEW_CAP {
        return Some(CoverageGap::HeaderOverViewCap);
    }
    let ext: Vec<(u64, u64)> = excluded.iter().map(|&(_, r)| r).collect();
    let own = OwnDirectory {
        end_record: z.record.pos,
        cd_start: z.cd_start,
    };
    match check_excluded_regions(src, b, &ext, Some(own)) {
        Ok(ExcludedCheck::Inert) => None,
        Ok(ExcludedCheck::NotInert(NotInert::Budget(_))) | Err(_) => Some(CoverageGap::AnalysisLimit),
        Ok(ExcludedCheck::NotInert(_)) => Some(CoverageGap::ExcludedNotInert),
    }
}

/// Hands every pickle, code, config, weights and `.npy` member of a model
/// layout to `sink`; a plain zip has no children.
pub fn unpack(
    src: &dyn ModelSource,
    b: &Budget,
    facts: &ModelFacts,
    z: &ZipArchive<'_>,
    head: &[u8],
    sink: &mut dyn ChildSink,
) -> Result<(), Limit> {
    let layout = classify(z, head, src.len());
    same_kind(facts, layout.kind)?;
    if layout.kind == ContainerKind::PlainZip {
        return Ok(());
    }
    let mut first = None;
    for (m, &role) in z.members.iter().zip(&layout.roles) {
        if is_child(role) {
            b.check()?;
            child(src, b, m, role, sink, &mut first)?;
        }
    }
    if !z.consistent {
        note(&mut first, Limit::unsupported(DIRECTORY_MISMATCH))?;
    }
    first.map_or(Ok(()), Err)
}

fn child(
    src: &dyn ModelSource,
    b: &Budget,
    m: &Member,
    role: MemberRole,
    sink: &mut dyn ChildSink,
    first: &mut Option<Limit>,
) -> Result<(), Limit> {
    let Some(data) = m.data() else {
        return note(first, Limit::unsupported("member without a local header"));
    };
    let cap = cap_of(role);
    let name = label(&m.central.name);
    let spec = ChildSpec {
        name: &name,
        hint: hint_of(role, &m.central.name),
        declared: Some(m.central.uncompressed),
        cap,
    };
    match emit(sink, b, src, &spec, data) {
        Ok(s) if s.len >= cap && m.central.uncompressed > cap => note(first, Limit::InputBytes { limit_bytes: cap }),
        Ok(_) => Ok(()),
        Err(e) => note(first, e.limit()),
    }
}
