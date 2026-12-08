//! Archive and container formats (plan P011 batch MF3, design MF0 4.3, 6.2).
//!
//! [`analyse_container`] (engine `model-container`) reads the structure of a
//! model archive and reports the PM-CTR rules; [`unpack_container`] (engine
//! `model-unpack`) hands the members other engines analyse to a
//! [`ChildSink`]. Layouts:
//!
//! - zip: `PyTorch` (`<prefix>/data.pkl`, storages under `<prefix>/data/`),
//!   `TorchScript` (`code/**`, `constants.pkl`), Keras 3, `.npz`, and the
//!   llamafile (an executable with a zip holding a GGUF). The walker mirrors
//!   `PyTorchStreamReader`, so it reads on where `zipfile` stops; every
//!   divergence is a finding;
//! - the legacy `PyTorch` file (five pickles after the magic number) and the
//!   0.1.1 tar;
//! - a `PyTorch` archive wrapped in 7z;
//! - an OCI image layout tar with `ModelKit` or `ModelPack` layers.
//!
//! Member names are labels only and are never used as paths. Tensor storages
//! are never children; in the quick and standard profiles only their first
//! bytes are read. A cap reached anywhere makes the analysis incomplete.

mod legacy;
mod model_zip;
mod oci;
mod read;
mod sevenz;
mod tar;
mod zip;

#[cfg(test)]
mod tests;

use crate::budget::{Budget, Limit};
use crate::facts::{
    ContainerFacts, ContainerKind, CoverageFacts, CoverageGap, FormatFacts, ModelFacts, ModelFormat, Profile,
};
use crate::finding::{Analysis, Evidence, LengthCap, ModelFinding, RuleId, RuleKey, sanitise_bytes};
use crate::pickle::PickleOrigin;
use crate::source::ModelSource;
use read::read_head;

/// Largest child handed over in one [`ChildSink::child`] call; larger
/// children are streamed through [`ChildSink::begin`], `write` and `end`.
pub const CHILD_INLINE_MAX: usize = 1024 * 1024;
/// Largest `TorchScript` code file handed out (P011 5.2 table).
pub const CODE_CAP: u64 = 16 * 1024 * 1024;
/// Largest Keras `config.json` or `metadata.json` handed out (P011 5.2 table).
pub const CONFIG_CAP: u64 = 64 * 1024 * 1024;
/// Largest view (zip skeleton and members read in place), design 6.2.
pub const VIEW_CAP: u64 = 64 * 1024 * 1024;
/// Bytes read from the start of the object to tell the layouts apart.
const HEAD_PROBE: usize = 512;
/// Longest child label.
const LABEL_MAX: usize = 256;

/// What a child is expected to be, for the consumer's dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChildHint {
    /// A pickle member of an archive.
    Pickle,
    /// The five pickles of a legacy `PyTorch` file.
    LegacyPytorch,
    /// `TorchScript` code.
    Code,
    /// A JSON configuration (Keras `config.json`, `metadata.json`).
    Config,
    /// Keras weights (`model.weights.h5`).
    Hdf5,
    /// An `.npz` member.
    Npy,
    /// A GGUF file (llamafile).
    Gguf,
    /// An archive (the member of a 7z wrapper).
    Archive,
    /// An OCI model layer.
    OciLayer,
}

impl ChildHint {
    /// The pickle context a pickle child is analysed with.
    pub const fn pickle_origin(self) -> Option<PickleOrigin> {
        match self {
            Self::Pickle => Some(PickleOrigin::Archive),
            Self::LegacyPytorch => Some(PickleOrigin::LegacyPytorchMagic),
            _ => None,
        }
    }
}

/// Receiver of children (design 4.3).
pub trait ChildSink {
    /// `name` is a label only. `bytes` for children up to 1 MiB; larger children are streamed
    /// through `write` after `begin`.
    fn child(
        &mut self,
        name: &str,
        kind_hint: Option<ChildHint>,
        declared: Option<u64>,
        bytes: &[u8],
    ) -> Result<(), Limit>;
    fn begin(&mut self, name: &str, kind_hint: Option<ChildHint>, declared: Option<u64>) -> Result<(), Limit>;
    fn write(&mut self, chunk: &[u8]) -> Result<(), Limit>;
    fn end(&mut self) -> Result<(), Limit>;
}

/// The PM-CTR rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    LocalCentralMismatch,
    ReaderFlagDifferential,
    PickleCrcMismatch,
    UnsafeMemberName,
    Polyglot,
    ExtraPickleMember,
    SevenZipWrapped,
    DecompressionBomb,
    Torchscript,
    Llamafile,
    UnreferencedStorage,
    StorageExecutableMagic,
}

impl Rule {
    #[cfg(test)]
    const ALL: [Self; 12] = [
        Self::LocalCentralMismatch,
        Self::ReaderFlagDifferential,
        Self::PickleCrcMismatch,
        Self::UnsafeMemberName,
        Self::Polyglot,
        Self::ExtraPickleMember,
        Self::SevenZipWrapped,
        Self::DecompressionBomb,
        Self::Torchscript,
        Self::Llamafile,
        Self::UnreferencedStorage,
        Self::StorageExecutableMagic,
    ];

    const fn id(self) -> &'static str {
        match self {
            Self::LocalCentralMismatch => "PM-CTR-001",
            Self::ReaderFlagDifferential => "PM-CTR-002",
            Self::PickleCrcMismatch => "PM-CTR-003",
            Self::UnsafeMemberName => "PM-CTR-004",
            Self::Polyglot => "PM-CTR-005",
            Self::ExtraPickleMember => "PM-CTR-006",
            Self::SevenZipWrapped => "PM-CTR-007",
            Self::DecompressionBomb => "PM-CTR-008",
            Self::Torchscript => "PM-CTR-009",
            Self::Llamafile => "PM-CTR-010",
            Self::UnreferencedStorage => "PM-CTR-011",
            Self::StorageExecutableMagic => "PM-CTR-012",
        }
    }
}

/// Findings and the first limit of one run.
#[derive(Debug, Default)]
struct Out {
    findings: Vec<ModelFinding>,
    incomplete: Option<Limit>,
}

impl Out {
    fn add(&mut self, rule: Rule, offset: u64, len: Option<u64>, key: &[u8]) {
        if let Some(id) = RuleId::new(rule.id()) {
            let evidence = Evidence::default()
                .at(offset, len)
                .with_key(&String::from_utf8_lossy(key));
            self.findings.push(ModelFinding::new(RuleKey::Compiled(id), evidence));
        }
    }

    fn limit(&mut self, l: Limit) {
        if self.incomplete.is_none() {
            self.incomplete = Some(l);
        }
    }

    fn into_analysis(self, facts: ModelFacts) -> Analysis<ModelFacts> {
        Analysis {
            facts,
            findings: self.findings,
            incomplete: self.incomplete,
        }
    }
}

/// A member name as a child label: escaped and capped.
fn label(name: &[u8]) -> String {
    sanitise_bytes(name, LengthCap::Bytes(LABEL_MAX))
}

/// A deadline or a cancellation ends the whole run; other limits end one member.
const fn fatal(l: &Limit) -> bool {
    matches!(l, Limit::Time { .. } | Limit::Cancelled)
}

/// Keeps the first limit; returns it at once when it is fatal.
fn note(first: &mut Option<Limit>, l: Limit) -> Result<(), Limit> {
    if fatal(&l) {
        return Err(l);
    }
    if first.is_none() {
        *first = Some(l);
    }
    Ok(())
}

const fn no_view(reason: CoverageGap) -> CoverageFacts {
    CoverageFacts::NotValidated { reason }
}

const fn model_format(kind: ContainerKind) -> ModelFormat {
    match kind {
        ContainerKind::PytorchZip => ModelFormat::PytorchZip,
        ContainerKind::Torchscript => ModelFormat::Torchscript,
        ContainerKind::Keras3 => ModelFormat::Keras3,
        ContainerKind::Npz => ModelFormat::Npz,
        ContainerKind::PytorchLegacy => ModelFormat::PytorchLegacy,
        ContainerKind::SevenZipTorch => ModelFormat::SevenZipTorch,
        ContainerKind::Llamafile => ModelFormat::Llamafile,
        ContainerKind::OciLayout => ModelFormat::OciLayout,
        ContainerKind::PlainZip => ModelFormat::NotAnalysed,
    }
}

/// Container facts with no members.
const fn container(kind: ContainerKind) -> ContainerFacts {
    ContainerFacts {
        kind,
        prefix: None,
        members: Vec::new(),
        central_dir: (0, 0),
    }
}

/// The layout found at the start or the end of the object.
enum Layout<'b> {
    SevenZip,
    Legacy,
    Tar(Vec<tar::TarEntry>),
    Zip(zip::ZipArchive<'b>, Vec<u8>),
    Malformed(&'static str),
    None,
}

fn detect<'b>(src: &dyn ModelSource, b: &'b Budget) -> Result<Layout<'b>, Limit> {
    let head = read_head(src, 0, HEAD_PROBE)?;
    if head.starts_with(sevenz::MAGIC) {
        return Ok(Layout::SevenZip);
    }
    if legacy::is_legacy_pickle(&head) {
        return Ok(Layout::Legacy);
    }
    if tar::is_tar(&head) {
        return tar::entries(src, b).map(Layout::Tar);
    }
    Ok(match zip::open(src, b)? {
        zip::ZipOpen::Zip(z) => Layout::Zip(z, head),
        zip::ZipOpen::Malformed(reason) => Layout::Malformed(reason),
        zip::ZipOpen::NotZip => Layout::None,
    })
}

/// Analyses the archive or container that fills `src`.
pub fn analyse_container(src: &dyn ModelSource, b: &Budget, p: Profile) -> Analysis<ModelFacts> {
    let mut facts = ModelFacts::new(
        ModelFormat::NotAnalysed,
        src.len(),
        p,
        no_view(CoverageGap::FormatHasNoView),
    );
    let mut out = Out::default();
    match detect(src, b) {
        Err(l) => out.limit(l),
        Ok(Layout::None) => out.limit(Limit::unsupported("not a model container")),
        Ok(Layout::Malformed(reason)) => {
            facts.coverage = no_view(CoverageGap::StructureInvalid);
            out.limit(Limit::unsupported(reason));
        }
        Ok(Layout::Zip(z, head)) => return model_zip::analyse(src, b, facts, &z, &head),
        Ok(Layout::Legacy) => return legacy::analyse(src, b, facts),
        Ok(Layout::Tar(entries)) => return analyse_tar(src, b, facts, &entries),
        Ok(Layout::SevenZip) => return sevenz::analyse(src, b, facts),
    }
    out.into_analysis(facts)
}

fn analyse_tar(
    src: &dyn ModelSource,
    b: &Budget,
    facts: ModelFacts,
    entries: &[tar::TarEntry],
) -> Analysis<ModelFacts> {
    if legacy::is_tar_layout(entries) {
        return legacy::analyse_tar(facts, entries);
    }
    if oci::is_layout(entries) {
        return oci::analyse(src, b, facts, entries);
    }
    Out::default().into_analysis(facts)
}

/// The container kind recorded in `facts`, if any.
const fn recorded_kind(facts: &ModelFacts) -> Option<ContainerKind> {
    match &facts.detail {
        FormatFacts::Container(c) => Some(c.kind),
        _ => None,
    }
}

/// Refuses to unpack a layout other than the one the facts describe.
fn same_kind(facts: &ModelFacts, found: ContainerKind) -> Result<(), Limit> {
    match recorded_kind(facts) {
        Some(kind) if kind != found => Err(Limit::unsupported("container layout differs from its facts")),
        _ => Ok(()),
    }
}

/// Hands the members of the archive in `src` that other engines analyse to
/// `sink`.
///
/// The layout is read again from the bytes (the central directory
/// for a zip, never the first local header, R-4) and must agree with
/// `facts`. A member over its cap or a refused directory makes the run end
/// with that limit after every other child is out.
pub fn unpack_container(
    src: &dyn ModelSource,
    b: &Budget,
    facts: &ModelFacts,
    sink: &mut dyn ChildSink,
) -> Result<(), Limit> {
    match detect(src, b)? {
        Layout::Zip(z, head) => model_zip::unpack(src, b, facts, &z, &head, sink),
        Layout::Legacy => {
            same_kind(facts, ContainerKind::PytorchLegacy)?;
            legacy::unpack(src, b, sink)
        }
        Layout::Tar(entries) if legacy::is_tar_layout(&entries) => {
            same_kind(facts, ContainerKind::PytorchLegacy)?;
            legacy::unpack_tar(src, b, &entries, sink)
        }
        Layout::Tar(entries) if oci::is_layout(&entries) => {
            same_kind(facts, ContainerKind::OciLayout)?;
            oci::unpack(src, b, &entries, sink)
        }
        Layout::Tar(_) => Ok(()),
        Layout::None => Err(Limit::unsupported("not a model container")),
        Layout::SevenZip => sevenz::unpack(src, b, facts, sink),
        Layout::Malformed(reason) => Err(Limit::unsupported(reason)),
    }
}
