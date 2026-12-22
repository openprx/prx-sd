//! GGUF analysis (plan P011 MF5, design 5.2, MF0 4.1 and 6.6): the parser
//! behind the `model-gguf` engine.
//!
//! One pass over the header builds [`GgufFacts`]: the key-value list in file
//! order with duplicates kept (first-wins and last-wins views through
//! [`GgufFacts::first_wins`] and [`GgufFacts::last_wins`]), the tensor table,
//! the alignment and the data offset. From the tensor extents follow the
//! regions outside tensor data (header padding, gaps, overlay), which are read
//! in place and inspected; the metadata is checked against the tensor shapes
//! and the tokenizer arrays for reachable UNUSED tokens. Every read goes
//! through a [`ModelSource`] and every allocation whose size comes from the
//! file is charged to the [`Budget`]; there is no path that maps or buffers
//! the whole file.
//!
//! Profiles (MF0 6.6):
//!
//! - `quick` reads the header, the tokenizer arrays, the regions and the
//!   file's first and last 64 KiB; never tensor data;
//! - `standard` adds the quantisation block checks, which read the data of
//!   tensors with a dead-bit layout in bounded chunks;
//! - `deep` runs as `standard` and records `standard` in the facts: the full
//!   tensor sweep of the deep profile is not part of this batch.
//!
//! Ideas, thresholds and caps are reimplemented from gguf-radar (MIT), canary
//! (MIT) and gguf-guard (Apache-2.0, ideas); see `THIRD_PARTY_NOTICES.md`.

#[cfg(feature = "crypto")]
pub(crate) mod canon;
mod header;
mod meta;
mod quant;
mod reader;
mod regions;
mod stubs;
mod tokens;
pub mod types;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

pub use types::{GgmlType, TypeTable, TypeTableError};

use crate::budget::{Budget, Limit, Reservation};
use crate::detect::{Family, identify_source};
use crate::facts::{
    CoverageFacts, CoverageGap, FormatFacts, GgufFacts, KvEntry, KvValue, ModelFacts, ModelFormat, Profile, Region,
    RegionKind, TensorEntry,
};
use crate::finding::{Analysis, Evidence, ModelFinding, RuleId, RuleKey};
use crate::source::{ModelSource, SourceError};
use header::{Header, Magic, RawTensor};
use reader::{Cursor, Stop};
use regions::{Inspected, MagicClass, ReadPlan};

const MIB: u64 = 1024 * 1024;
/// GGUF header (key-value list and tensor table) larger than this is a budget
/// limit (design 5.2).
pub const HEADER_MAX: u64 = 256 * MIB;
/// The R-1 view (`[0, data_offset)`) is complete only up to this size.
pub const VIEW_CAP: u64 = 64 * MIB;
/// `general.alignment` above this is PM-GGUF-004.
pub const ALIGNMENT_MAX: u64 = 4096;
/// The alignment when `general.alignment` is absent.
pub const DEFAULT_ALIGNMENT: u64 = 32;
/// An overlay at least this long, without a header, is PM-GGUF-013.
const OVERLAY_LARGE: u64 = 64 * 1024;
/// Overlay entropy (bits per byte × 1000) from which PM-GGUF-013 applies.
const OVERLAY_ENTROPY_MILLI: u32 = 6500;
/// Findings kept per rule; the evidence of the first ones is enough.
const PER_RULE_CAP: u32 = 32;
/// Facts bytes charged to the budget in one reservation.
const ACCOUNT_STEP: u64 = 64 * 1024;

/// The rule ids this module emits.
mod rules {
    pub(super) const MAGIC_VERSION: &str = "PM-GGUF-001";
    pub(super) const IMPLAUSIBLE: &str = "PM-GGUF-002";
    pub(super) const DUPLICATE: &str = "PM-GGUF-003";
    pub(super) const ALIGNMENT: &str = "PM-GGUF-004";
    pub(super) const BLOCK_MISMATCH: &str = "PM-GGUF-005";
    pub(super) const OVERLAP: &str = "PM-GGUF-006";
    pub(super) const PAST_END: &str = "PM-GGUF-007";
    pub(super) const SLACK_MAGIC: &str = "PM-GGUF-010";
    pub(super) const SLACK_NON_ZERO: &str = "PM-GGUF-011";
    pub(super) const OVERLAY_EXECUTABLE: &str = "PM-GGUF-012";
    pub(super) const OVERLAY_HIGH_ENTROPY: &str = "PM-GGUF-013";
    pub(super) const OVERLAY: &str = "PM-GGUF-014";
    pub(super) const SYSCALL_STUBS: &str = "PM-GGUF-015";
    pub(super) const SLACK_SCRIPT: &str = "PM-GGUF-016";
    pub(super) const DEAD_BLOCK: &str = "PM-GGUF-020";
    pub(super) const IMPOSSIBLE_BLOCKS: &str = "PM-GGUF-021";
    pub(super) const NEGATIVE_ZERO: &str = "PM-GGUF-022";
    pub(super) const METADATA_MISMATCH: &str = "PM-GGUF-030";
    pub(super) const UNUSED_TOKENS: &str = "PM-GGUF-031";
    pub(super) const ZIP_POLYGLOT: &str = "PM-GGUF-032";
    pub(super) const UNSAFE_KEY: &str = "PM-GGUF-033";
    pub(super) const LEGACY: &str = "PM-GGUF-035";
    pub(super) const UNUSED_TOKEN_LIMIT: &str = "PM-GGUF-036";

    /// Every id above, for the catalogue test.
    #[cfg(test)]
    pub(super) const ALL: [&str; 23] = [
        MAGIC_VERSION,
        IMPLAUSIBLE,
        DUPLICATE,
        ALIGNMENT,
        BLOCK_MISMATCH,
        OVERLAP,
        PAST_END,
        SLACK_MAGIC,
        SLACK_NON_ZERO,
        OVERLAY_EXECUTABLE,
        OVERLAY_HIGH_ENTROPY,
        OVERLAY,
        SYSCALL_STUBS,
        SLACK_SCRIPT,
        DEAD_BLOCK,
        IMPOSSIBLE_BLOCKS,
        NEGATIVE_ZERO,
        METADATA_MISMATCH,
        UNUSED_TOKENS,
        ZIP_POLYGLOT,
        UNSAFE_KEY,
        LEGACY,
        UNUSED_TOKEN_LIMIT,
    ];
}

/// Findings of one analysis, at most [`PER_RULE_CAP`] per rule.
#[derive(Debug, Default)]
struct Sink {
    findings: Vec<ModelFinding>,
    per_rule: BTreeMap<&'static str, u32>,
}

impl Sink {
    fn push(&mut self, id: &'static str, evidence: Evidence) {
        let Some(rule) = RuleId::new(id) else {
            return;
        };
        let n = self.per_rule.entry(id).or_insert(0);
        if *n >= PER_RULE_CAP {
            return;
        }
        *n = n.saturating_add(1);
        self.findings.push(ModelFinding::new(RuleKey::Compiled(rule), evidence));
    }
}

/// Memory account of the facts kept: charged to the budget in steps and held
/// until the analysis returns.
struct Account<'b> {
    budget: &'b Budget,
    held: Vec<Reservation<'b>>,
    pending: u64,
}

impl<'b> Account<'b> {
    const fn new(budget: &'b Budget) -> Self {
        Self {
            budget,
            held: Vec::new(),
            pending: 0,
        }
    }

    /// Charges `bytes` of facts about to be kept.
    fn charge(&mut self, bytes: u64) -> Result<(), Limit> {
        self.pending = self.pending.saturating_add(bytes);
        if self.pending >= ACCOUNT_STEP {
            let r = self.budget.alloc(self.pending)?;
            self.held.push(r);
            self.pending = 0;
        }
        Ok(())
    }
}

impl GgufFacts {
    /// The entry a first-wins loader (llama.cpp `gguf_find_key`) reads for `key`.
    pub fn first_wins(&self, key: &str) -> Option<&KvEntry> {
        meta::first(&self.kv, key)
    }

    /// The entry a last-wins loader (a map filled in file order) reads for `key`.
    pub fn last_wins(&self, key: &str) -> Option<&KvEntry> {
        meta::last(&self.kv, key)
    }
}

/// The names of the ggml types `tensors` use, as `types` names them, sorted
/// by id.
fn type_names(tensors: &[TensorEntry], types: &TypeTable) -> Vec<(u32, String)> {
    let ids: std::collections::BTreeSet<u32> = tensors.iter().map(|t| t.ggml_type).collect();
    ids.into_iter()
        .filter_map(|id| types.get(id).map(|t| (id, t.name.clone())))
        .collect()
}

static COMPILED_TYPES: OnceLock<Result<TypeTable, TypeTableError>> = OnceLock::new();

/// The compiled type table, parsed once.
pub fn compiled_types() -> Result<&'static TypeTable, &'static TypeTableError> {
    COMPILED_TYPES.get_or_init(TypeTable::compiled).as_ref()
}

/// Analyses a GGUF (or legacy GGML) object with the compiled type table.
///
/// Budget refusals make the result incomplete (`Analysis::incomplete`) with
/// the facts and findings found so far; an i/o error or a changed source is
/// returned as the error (design 6.4: `Failed { Io }`, `SourceChanged`).
pub fn analyse_gguf(src: &dyn ModelSource, b: &Budget, p: Profile) -> Result<Analysis<ModelFacts>, SourceError> {
    compiled_types().map_or_else(
        |_| {
            Ok(Analysis {
                facts: not_analysed(src.len(), p),
                findings: Vec::new(),
                incomplete: Some(Limit::unsupported("ggml type table does not load")),
            })
        },
        |types| analyse_gguf_with(src, b, p, types),
    )
}

/// [`analyse_gguf`] with an explicit type table (a signed set's table).
pub fn analyse_gguf_with(
    src: &dyn ModelSource,
    b: &Budget,
    p: Profile,
    types: &TypeTable,
) -> Result<Analysis<ModelFacts>, SourceError> {
    let mut run = Run {
        src,
        budget: b,
        profile: p,
        types,
        sink: Sink::default(),
        facts: not_analysed(src.len(), effective(p)),
        incomplete: None,
        acct: Account::new(b),
        coverage_done: false,
    };
    match run.go() {
        Ok(()) => {}
        Err(Stop::Limit(l)) => {
            // A limit before the coverage was decided leaves the layout unvalidated.
            if run.facts.format == ModelFormat::Gguf && !run.coverage_done {
                run.facts.coverage = CoverageFacts::NotValidated {
                    reason: CoverageGap::AnalysisLimit,
                };
            }
            if run.incomplete.is_none() {
                run.incomplete = Some(l);
            }
        }
        Err(Stop::Source(e)) => return Err(e),
    }
    Ok(Analysis {
        facts: run.facts,
        findings: run.sink.findings,
        incomplete: run.incomplete,
    })
}

/// The profile the facts record: `deep` runs as `standard` in this batch.
const fn effective(p: Profile) -> Profile {
    match p {
        Profile::Quick => Profile::Quick,
        Profile::Standard | Profile::Deep => Profile::Standard,
    }
}

const fn not_analysed(size: u64, p: Profile) -> ModelFacts {
    ModelFacts::new(
        ModelFormat::NotAnalysed,
        size,
        p,
        CoverageFacts::NotValidated {
            reason: CoverageGap::StructureInvalid,
        },
    )
}

/// `x` rounded up to a multiple of `a` (`a` > 0).
const fn align_up(x: u64, a: u64) -> Option<u64> {
    x.div_ceil(a).checked_mul(a)
}

/// The resolved alignment and what is wrong with it.
struct Alignment {
    value: u64,
    /// Not a power of two, above the cap, not an integer, or the views differ.
    invalid: bool,
}

/// Validated layout facts of the tensors.
#[derive(Debug, Default)]
struct Extents {
    unknown_type: Option<u32>,
    out_of_bounds: bool,
    overlap: bool,
    invalid: bool,
    /// `(start, end, index)` of known, non-empty extents clipped to the file, sorted.
    spans: Vec<(u64, u64, usize)>,
    tensor_bytes: u64,
}

struct Run<'a> {
    src: &'a dyn ModelSource,
    budget: &'a Budget,
    profile: Profile,
    types: &'a TypeTable,
    sink: Sink,
    facts: ModelFacts,
    incomplete: Option<Limit>,
    acct: Account<'a>,
    /// The coverage facts are final.
    coverage_done: bool,
}

impl Run<'_> {
    fn go(&mut self) -> Result<(), Stop> {
        let mut cur = Cursor::new(self.src, self.budget)?;
        if self.src.len() < 4 {
            return Ok(());
        }
        let mut m = [0u8; 4];
        cur.read_into(&mut m)
            .map_err(|_| Stop::Source(SourceError::io("short read")))?;
        match header::magic(m) {
            Magic::Other => return Ok(()),
            Magic::Legacy => {
                self.facts.format = ModelFormat::GgmlLegacy;
                self.facts.coverage = CoverageFacts::NotValidated {
                    reason: CoverageGap::FormatHasNoView,
                };
                self.sink.push(
                    rules::LEGACY,
                    Evidence::default()
                        .at(0, Some(4))
                        .with_excerpt(b"legacy GGML-family magic"),
                );
                return Ok(());
            }
            Magic::Gguf | Magic::Swapped => {}
        }
        self.facts.format = ModelFormat::Gguf;
        let swapped = header::magic(m) == Magic::Swapped;
        let head = header::parse(&mut cur, self.budget, &mut self.acct, &mut self.sink, swapped)?;
        let v1 = head.version == 1;
        let big_endian = head.byte_swapped;
        self.facts.truncated = head.capped;
        self.facts.regions.push(Region {
            kind: RegionKind::Header,
            offset: 0,
            len: head.end,
            inspected: None,
        });
        let complete = head.complete;
        let alignment = self.alignment(&head.kv);
        let data_offset = align_up(head.end, alignment.value).unwrap_or(u64::MAX);
        let (tensors, extents) = self.tensors(&head.tensors, data_offset, alignment.value)?;
        self.store(head, tensors, &alignment, data_offset);
        self.templates_and_meta(complete);
        if !complete {
            return Ok(());
        }
        self.regions(&extents, data_offset, alignment.value)?;
        self.polyglot()?;
        self.coverage(&extents, &alignment, data_offset);
        self.unused_tokens(&mut cur, v1)?;
        drop(cur);
        if self.profile >= Profile::Standard {
            self.blocks(&extents, big_endian)?;
        }
        Ok(())
    }

    /// `general.alignment` through both views; PM-GGUF-003 and 004.
    fn alignment(&mut self, kv: &[KvEntry]) -> Alignment {
        let key = "general.alignment";
        let (Some(first), Some(last)) = (meta::first(kv, key), meta::last(kv, key)) else {
            return Alignment {
                value: DEFAULT_ALIGNMENT,
                invalid: false,
            };
        };
        let value_of = |e: &KvEntry| match e.value {
            KvValue::Int(v) => u64::try_from(v).ok(),
            _ => None,
        };
        let views_differ = value_of(first) != value_of(last);
        let value = value_of(first);
        let bad = value.is_none_or(|v| !v.is_power_of_two() || v > ALIGNMENT_MAX);
        if bad {
            let text = format!("general.alignment is {}", meta::show(&first.value));
            self.sink.push(
                rules::ALIGNMENT,
                Evidence::default()
                    .at(first.offset, None)
                    .with_key(key)
                    .with_excerpt(text.as_bytes()),
            );
        }
        Alignment {
            value: value.filter(|&v| v > 0).unwrap_or(DEFAULT_ALIGNMENT),
            invalid: bad || views_differ,
        }
    }

    /// Tensor entries with sizes and absolute offsets; PM-GGUF-005, 006, 007.
    fn tensors(
        &mut self,
        raw: &[RawTensor],
        data_offset: u64,
        alignment: u64,
    ) -> Result<(Vec<TensorEntry>, Extents), Stop> {
        let size = self.src.len();
        let mut ex = Extents::default();
        let mut out = Vec::with_capacity(raw.len());
        for (index, t) in raw.iter().enumerate() {
            self.acct
                .charge(u64::try_from(t.name.len()).unwrap_or(u64::MAX).saturating_add(96))?;
            let offset = data_offset.checked_add(t.rel_offset);
            let byte_len = self.tensor_len(t, &mut ex);
            if !t.rel_offset.is_multiple_of(alignment) {
                ex.invalid = true;
            }
            let end = offset.zip(byte_len).and_then(|(o, l)| o.checked_add(l));
            let past_end = match (offset, byte_len, end) {
                (None, _, _) => true,
                (Some(_), Some(_), e) => e.is_none_or(|e| e > size),
                (Some(o), None, _) => meta::elements(&t.dims).is_some_and(|n| n > 0) && o >= size,
            };
            if past_end {
                ex.out_of_bounds = true;
                let text = format!(
                    "tensor at relative offset {} runs past the end of the file",
                    t.rel_offset
                );
                self.sink.push(
                    rules::PAST_END,
                    Evidence::default()
                        .at(t.entry, None)
                        .with_tensor(&t.name)
                        .with_excerpt(text.as_bytes()),
                );
            }
            if let (Some(o), Some(l)) = (offset, byte_len)
                && l > 0
                && o < size
            {
                let clipped = o.saturating_add(l).min(size);
                ex.spans.push((o, clipped, index));
                ex.tensor_bytes = ex.tensor_bytes.saturating_add(l);
            }
            out.push(TensorEntry {
                name: t.name.clone(),
                ggml_type: t.ggml_type,
                dims: t.dims.clone(),
                offset: offset.unwrap_or(u64::MAX),
                byte_len,
            });
        }
        ex.spans.sort_unstable();
        ex.overlap = self.overlaps(&ex, &out);
        Ok((out, ex))
    }

    /// Byte length from the type table; PM-GGUF-005; unknown type is incomplete.
    fn tensor_len(&mut self, t: &RawTensor, ex: &mut Extents) -> Option<u64> {
        let Some(n) = meta::elements(&t.dims) else {
            ex.invalid = true;
            self.sink.push(
                rules::IMPLAUSIBLE,
                Evidence::default()
                    .at(t.entry, None)
                    .with_tensor(&t.name)
                    .with_excerpt(b"element count overflows"),
            );
            return None;
        };
        let Some(ty) = self.types.get(t.ggml_type) else {
            if ex.unknown_type.is_none() {
                ex.unknown_type = Some(t.ggml_type);
                let detail = format!("ggml type {}; update Sylvode SD signatures", t.ggml_type);
                if self.incomplete.is_none() {
                    self.incomplete = Some(Limit::unsupported(&detail));
                }
            }
            return None;
        };
        let be = u64::from(ty.block_elements);
        if !n.is_multiple_of(be) {
            let text = format!("{n} elements, block size {be}");
            self.sink.push(
                rules::BLOCK_MISMATCH,
                Evidence::default()
                    .at(t.entry, None)
                    .with_tensor(&t.name)
                    .with_excerpt(text.as_bytes()),
            );
        }
        let len = (n / be).checked_mul(u64::from(ty.block_bytes));
        if len.is_none() {
            ex.invalid = true;
        }
        len
    }

    /// PM-GGUF-006; whether any extents overlap.
    fn overlaps(&mut self, ex: &Extents, tensors: &[TensorEntry]) -> bool {
        let mut any = false;
        let mut covered: Option<(u64, usize)> = None;
        for &(start, end, index) in &ex.spans {
            if let Some((until, owner)) = covered
                && start < until
            {
                any = true;
                let a = tensors.get(owner).map_or("", |t| t.name.as_str());
                let b = tensors.get(index).map_or("", |t| t.name.as_str());
                let text = format!("{a} and {b} overlap");
                self.sink.push(
                    rules::OVERLAP,
                    Evidence::default()
                        .at(start, Some(until.saturating_sub(start)))
                        .with_tensor(b)
                        .with_excerpt(text.as_bytes()),
                );
            }
            if covered.is_none_or(|(until, _)| end > until) {
                covered = Some((end, index));
            }
        }
        any
    }

    /// Builds the format facts and PM-GGUF-003 and 033.
    fn store(&mut self, header: Header, tensors: Vec<TensorEntry>, alignment: &Alignment, data_offset: u64) {
        let duplicate_keys = duplicates(header.kv.iter().map(|e| e.key.as_str()));
        let duplicate_tensor_names = duplicates(tensors.iter().map(|t| t.name.as_str()));
        for key in &duplicate_keys {
            let (Some(f), Some(l)) = (meta::first(&header.kv, key), meta::last(&header.kv, key)) else {
                continue;
            };
            let text = format!(
                "first-wins: {}; last-wins: {}",
                meta::show(&f.value),
                meta::show(&l.value)
            );
            self.sink.push(
                rules::DUPLICATE,
                Evidence::default()
                    .at(l.offset, None)
                    .with_key(key)
                    .with_excerpt(text.as_bytes()),
            );
        }
        for name in &duplicate_tensor_names {
            self.sink.push(
                rules::DUPLICATE,
                Evidence::default()
                    .with_tensor(name)
                    .with_excerpt(b"tensor name occurs more than once"),
            );
        }
        meta::key_names(&header.kv, &mut self.sink);
        self.facts.summary = meta::summary(&header.kv, &tensors, header.n_tensors, self.types);
        self.facts.detail = FormatFacts::Gguf(GgufFacts {
            version: header.version,
            byte_swapped: header.byte_swapped,
            n_kv: header.n_kv,
            n_tensors: header.n_tensors,
            alignment: alignment.value,
            data_offset,
            kv: header.kv,
            duplicate_keys,
            type_names: type_names(&tensors, self.types),
            tensors,
            duplicate_tensor_names,
        });
    }

    fn templates_and_meta(&mut self, complete: bool) {
        let FormatFacts::Gguf(g) = &self.facts.detail else {
            return;
        };
        let templates = meta::templates(&g.kv);
        if complete {
            meta::consistency(&g.kv, &g.tensors, &mut self.sink);
        }
        self.facts.templates = templates;
    }

    /// Header padding, gaps and overlay, each inspected; PM-GGUF-010 to 015.
    fn regions(&mut self, ex: &Extents, data_offset: u64, alignment: u64) -> Result<(), Stop> {
        let size = self.src.len();
        let header_end = self.facts.regions.first().map_or(0, |r| r.len);
        let first_start = ex.spans.first().map_or(data_offset, |s| s.0).min(size);
        let mut planned: Vec<(RegionKind, u64, u64)> = Vec::new();
        if first_start > header_end {
            planned.push((
                RegionKind::HeaderPadding,
                header_end,
                first_start.saturating_sub(header_end),
            ));
        }
        if ex.unknown_type.is_none() {
            let mut covered: Option<(u64, usize)> = None;
            for &(start, end, index) in &ex.spans {
                if let Some((until, owner)) = covered
                    && start > until
                {
                    let after_tensor = u32::try_from(owner).unwrap_or(u32::MAX);
                    planned.push((RegionKind::Gap { after_tensor }, until, start.saturating_sub(until)));
                }
                if covered.is_none_or(|(until, _)| end > until) {
                    covered = Some((end, index));
                }
            }
            let expected_end = covered.map_or(data_offset, |(until, _)| until.max(data_offset));
            if expected_end < size {
                planned.push((RegionKind::Overlay, expected_end, size.saturating_sub(expected_end)));
            }
        }
        for (kind, offset, len) in planned {
            self.acct.charge(128)?;
            let plan = match kind {
                RegionKind::Overlay => ReadPlan::overlay(offset, len),
                RegionKind::HeaderPadding => ReadPlan::slack(offset, len, regions::PADDING_CAP),
                _ => ReadPlan::slack(offset, len, regions::GAP_CAP),
            };
            let seen = regions::inspect(self.src, self.budget, plan)?;
            self.region_rules(kind, offset, len, alignment, &seen);
            self.facts.regions.push(Region {
                kind,
                offset,
                len,
                inspected: Some(seen.inspection),
            });
        }
        Ok(())
    }

    fn region_rules(&mut self, kind: RegionKind, offset: u64, len: u64, alignment: u64, seen: &Inspected) {
        let i = &seen.inspection;
        let mut e = Evidence::default().at(offset, Some(len));
        if let Some(d) = &i.sha256 {
            e = e.with_region_sha256(d);
        }
        let magic = seen
            .magic
            .map(|m| (m.class, format!("{:?} header at offset {}", m.kind, m.offset)));
        let exe_or_archive = seen.pointed_directory
            || magic
                .as_ref()
                .is_some_and(|(c, _)| matches!(c, MagicClass::Executable | MagicClass::Archive));
        let what = magic.as_ref().map_or_else(
            || {
                if seen.pointed_directory {
                    "central directory pointed at by the tail end record".to_owned()
                } else {
                    format!(
                        "entropy {}.{:03} bits per byte",
                        i.entropy_milli / 1000,
                        i.entropy_milli % 1000
                    )
                }
            },
            |(_, t)| t.clone(),
        );
        let rule = if kind == RegionKind::Overlay {
            if exe_or_archive {
                Some(rules::OVERLAY_EXECUTABLE)
            } else if !i.all_zero && (i.entropy_milli >= OVERLAY_ENTROPY_MILLI || len >= OVERLAY_LARGE) {
                Some(rules::OVERLAY_HIGH_ENTROPY)
            } else if !i.all_zero || len >= alignment {
                Some(rules::OVERLAY)
            } else {
                None
            }
        } else if i.all_zero {
            None
        } else if exe_or_archive || magic.as_ref().is_some_and(|(c, _)| *c != MagicClass::Other) {
            Some(rules::SLACK_MAGIC)
        } else {
            Some(rules::SLACK_NON_ZERO)
        };
        if let Some(rule) = rule {
            self.sink.push(rule, e.clone().with_excerpt(what.as_bytes()));
        }
        if let Some((label, at)) = seen.stubs {
            let text = format!("{label} stubs, first at offset {at}");
            self.sink
                .push(rules::SYSCALL_STUBS, e.clone().with_excerpt(text.as_bytes()));
        }
        if let Some((category, at)) = &seen.script {
            let text = format!("{category} text at offset {at}");
            self.sink.push(rules::SLACK_SCRIPT, e.with_excerpt(text.as_bytes()));
        }
    }

    /// PM-GGUF-032: the file also reads as a zip archive.
    fn polyglot(&mut self) -> Result<(), Stop> {
        let id = identify_source(self.src, self.budget, None)?;
        if id.families.contains(&Family::Zip) {
            self.sink.push(
                rules::ZIP_POLYGLOT,
                Evidence::default().with_excerpt(b"the file also reads as a zip archive"),
            );
        }
        Ok(())
    }

    fn coverage(&mut self, ex: &Extents, alignment: &Alignment, data_offset: u64) {
        let reason = if data_offset > VIEW_CAP {
            Some(CoverageGap::HeaderOverViewCap)
        } else if ex.unknown_type.is_some() {
            Some(CoverageGap::UnknownTensorType)
        } else if ex.out_of_bounds {
            Some(CoverageGap::TensorOutOfBounds)
        } else if ex.overlap {
            Some(CoverageGap::TensorOverlap)
        } else if ex.invalid || alignment.invalid || self.facts.truncated {
            Some(CoverageGap::StructureInvalid)
        } else {
            None
        };
        self.facts.coverage = reason.map_or_else(
            || CoverageFacts::Validated {
                tensor_bytes: ex.tensor_bytes,
                view: vec![(0, data_offset.min(self.src.len()))],
                delegated: self
                    .facts
                    .regions
                    .iter()
                    .filter(|r| r.kind != RegionKind::Header)
                    .map(|r| (r.offset, r.len))
                    .collect(),
            },
            |reason| CoverageFacts::NotValidated { reason },
        );
        self.coverage_done = true;
    }

    fn unused_tokens(&mut self, cur: &mut Cursor<'_>, v1: bool) -> Result<(), Stop> {
        let FormatFacts::Gguf(g) = &self.facts.detail else {
            return Ok(());
        };
        tokens::check(cur, self.budget, &mut self.acct, &g.kv, v1, &mut self.sink)
    }

    /// Standard profile: block checks of every tensor with a dead-bit layout.
    fn blocks(&mut self, ex: &Extents, big_endian: bool) -> Result<(), Stop> {
        let FormatFacts::Gguf(g) = &self.facts.detail else {
            return Ok(());
        };
        let _reservation = self.budget.alloc(quant::CHUNK_BYTES)?;
        let mut chunk = vec![0u8; usize::try_from(quant::CHUNK_BYTES).unwrap_or(0)];
        let size = self.src.len();
        for &(start, _, index) in &ex.spans {
            let Some(t) = g.tensors.get(index) else {
                continue;
            };
            let (Some(len), Some(layout)) = (t.byte_len, self.types.get(t.ggml_type).and_then(|ty| ty.layout)) else {
                continue;
            };
            if start.checked_add(len).is_none_or(|end| end > size) {
                continue;
            }
            let r = quant::TensorRef {
                name: &t.name,
                offset: start,
                byte_len: len,
                layout,
            };
            quant::check_tensor(self.src, self.budget, r, big_endian, &mut chunk, &mut self.sink)?;
        }
        Ok(())
    }
}

/// Names that occur more than once, sorted, each once.
fn duplicates<'s>(names: impl Iterator<Item = &'s str>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut dup = BTreeSet::new();
    for n in names {
        if !seen.insert(n) {
            dup.insert(n);
        }
    }
    dup.into_iter().map(str::to_owned).collect()
}
