//! safetensors analysis (plan P011 MF7, design 5.2 and 6.6): the parser behind
//! the `model-safetensors` engine.
//!
//! The header is read as a bounded, duplicate-key-aware JSON object ([`header`])
//! and checked against what the reference loader enforces, reimplemented from
//! its behaviour (Apache-2.0, no code copied): the header length against the
//! file and the 100,000,000-byte cap, UTF-8 JSON with space padding only,
//! offsets that are sorted, contiguous and cover the data area exactly, and
//! `end - start == dtype x shape` with `checked_mul` and the sub-byte rule.
//! Bytes after the data area are inspected in place (PM-ST-005, PM-ST-006).
//! Tensor data is never read.
//!
//! [`analyse_safetensors_index`] reads `model.safetensors.index.json` against
//! the folder (PM-ST-010).

mod header;
mod index;
mod layout;

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;

pub(crate) use header::command_pattern;
pub use index::{ShardContext, ShardTensors, analyse_safetensors_index};

use crate::budget::{Budget, Limit};
use crate::detect::head::{HEAD_LEN, HeadClass, HeadMagic, HeadVerdict, PE_SIGNATURE, classify_head};
use crate::facts::{
    CoverageFacts, CoverageGap, FormatFacts, ModelFacts, ModelFormat, Profile, Region, RegionKind, SafetensorsFacts,
    StTensor,
};
use crate::finding::{Analysis, Evidence, LengthCap, sanitise};
use crate::repo::{Sink, is_invisible};
use crate::source::{ModelSource, SourceError};
use header::{Entries, HeaderError, Item};

const MIB: u64 = 1024 * 1024;
/// The reference loader's header cap.
pub const HEADER_MAX: u64 = 100_000_000;
/// The view (`[0, 8 + header_len)`) is complete only up to this size.
const VIEW_CAP: u64 = 64 * MIB;
/// The parsed header is charged this many times its text.
const JSON_FACTOR: u64 = 4;
/// Metadata value bytes kept in the facts.
const META_KEEP: usize = 4096;
/// Metadata entries and quant types kept in the facts.
const META_ENTRIES: usize = 10_000;
const QUANT_TYPES: usize = 16;
/// Duplicate-key names kept in the facts.
const DUP_KEEP: usize = 1000;

/// Why a run stopped early.
enum Stop {
    Limit(Limit),
    Source(SourceError),
}

impl From<Limit> for Stop {
    fn from(l: Limit) -> Self {
        Self::Limit(l)
    }
}

impl From<SourceError> for Stop {
    fn from(e: SourceError) -> Self {
        match e {
            SourceError::Limit(l) => Self::Limit(l),
            other => Self::Source(other),
        }
    }
}

/// Analyses a safetensors object.
///
/// Budget refusals make the result incomplete with the facts and findings so
/// far; an i/o error or a changed source is the error. `p` is recorded; the
/// profiles differ only for other formats.
pub fn analyse_safetensors(src: &dyn ModelSource, b: &Budget, p: Profile) -> Result<Analysis<ModelFacts>, SourceError> {
    let mut run = Run {
        src,
        b,
        sink: Sink::default(),
        st: SafetensorsFacts {
            header_len: 0,
            tensors: Vec::new(),
            metadata: Vec::new(),
            duplicate_keys: Vec::new(),
            data_area: (0, 0),
        },
        facts: ModelFacts::new(
            ModelFormat::Safetensors,
            src.len(),
            p,
            CoverageFacts::NotValidated {
                reason: CoverageGap::StructureInvalid,
            },
        ),
        gap: None,
        incomplete: None,
        params: Some(0),
        quant: Vec::new(),
        trailing: None,
    };
    match run.go() {
        Ok(()) => {}
        Err(Stop::Limit(l)) => {
            run.gap.get_or_insert(CoverageGap::AnalysisLimit);
            run.incomplete.get_or_insert(l);
        }
        Err(Stop::Source(e)) => return Err(e),
    }
    Ok(run.finish())
}

struct Run<'a> {
    src: &'a dyn ModelSource,
    b: &'a Budget,
    sink: Sink,
    st: SafetensorsFacts,
    facts: ModelFacts,
    /// The first reason the extents are not validated.
    gap: Option<CoverageGap>,
    incomplete: Option<Limit>,
    params: Option<u64>,
    quant: Vec<String>,
    /// Start of the bytes after the data area, when there are any.
    trailing: Option<u64>,
}

/// Evidence naming a key and a text.
fn evidence(key: &str, text: &str) -> Evidence {
    Evidence::default().with_key(key).with_excerpt(text.as_bytes())
}

fn name_of(s: &str) -> String {
    sanitise(s, LengthCap::Bytes(256))
}

impl Run<'_> {
    fn go(&mut self) -> Result<(), Stop> {
        let size = self.src.len();
        if size < 8 {
            self.sink
                .push("PM-ST-001", evidence("header_len", "the file is shorter than 8 bytes"));
            self.gap = Some(CoverageGap::StructureInvalid);
            return Ok(());
        }
        let mut len_bytes = [0u8; 8];
        self.src.read_exact_at(0, &mut len_bytes)?;
        let n = u64::from_le_bytes(len_bytes);
        self.st.header_len = n;
        let header_end = n.checked_add(8).filter(|e| *e <= size);
        let Some(header_end) = header_end.filter(|_| n <= HEADER_MAX) else {
            let why = if n > HEADER_MAX {
                format!("header length {n} is over {HEADER_MAX}")
            } else {
                format!("header length {n} runs past the file ({size} bytes)")
            };
            self.sink.push("PM-ST-001", evidence("header_len", &why));
            self.gap = Some(CoverageGap::StructureInvalid);
            return Ok(());
        };
        self.st.data_area = (header_end, size.saturating_sub(header_end));
        self.facts.regions.push(Region {
            kind: RegionKind::Header,
            offset: 0,
            len: header_end,
            inspected: None,
        });
        if header_end > VIEW_CAP {
            self.gap = Some(CoverageGap::HeaderOverViewCap);
        }
        let bytes = crate::source::read_declared(self.src, self.b, 8, n, HEADER_MAX).map_err(|e| match e {
            crate::source::ReadDeclaredError::Source(e) => Stop::from(e),
            crate::source::ReadDeclaredError::Declared(_) => Stop::Limit(Limit::unsupported("header length")),
        })?;
        let _dom = self.b.alloc(bytes.reserved().saturating_mul(JSON_FACTOR))?;
        let entries = match header::parse(bytes.as_slice(), true) {
            Ok(e) => e,
            Err(e) => {
                self.bad_header(e, header_end);
                return Ok(());
            }
        };
        drop(bytes);
        self.entries(entries)?;
        self.layout()
    }

    fn bad_header(&mut self, error: HeaderError, header_end: u64) {
        self.gap.get_or_insert(CoverageGap::StructureInvalid);
        let (what, at) = match error {
            HeaderError::NotObject => ("the header does not start with '{'", 8),
            HeaderError::Json => ("the header is not a valid UTF-8 JSON object", 8),
            HeaderError::Padding { at } => ("bytes other than spaces follow the header object", at.saturating_add(8)),
        };
        let at_end = at.min(header_end);
        self.sink.push(
            "PM-ST-002",
            Evidence::default().at(at_end, None).with_excerpt(what.as_bytes()),
        );
    }

    fn entries(&mut self, entries: Entries) -> Result<(), Stop> {
        let names = header::duplicates(entries.0.iter().map(|(k, _)| k.as_str()));
        self.duplicates("", &names);
        for (name, item) in entries.0 {
            self.b.check()?;
            if name == "__metadata__" {
                self.metadata(&item);
            } else {
                self.tensor(&name, item);
            }
        }
        Ok(())
    }

    fn duplicates(&mut self, scope: &str, keys: &[String]) {
        for k in keys {
            let full = if scope.is_empty() {
                name_of(k)
            } else {
                name_of(&format!("{scope}/{k}"))
            };
            self.sink.push("PM-ST-003", Evidence::default().with_key(&full));
            if self.st.duplicate_keys.len() < DUP_KEEP {
                self.st.duplicate_keys.push(full);
            }
        }
    }

    /// PM-ST-009 and PM-ST-011 over `__metadata__`.
    fn metadata(&mut self, item: &Item) {
        let Item::Map(map) = item else {
            self.sink
                .push("PM-ST-009", evidence("__metadata__", "not a map of strings"));
            return;
        };
        let keys = header::duplicates(map.iter().map(|(k, _)| k.as_str()));
        self.duplicates("__metadata__", &keys);
        for (key, value) in map {
            let Some(text) = value.as_str() else {
                let shown = sanitise(&value.to_string(), LengthCap::Chars(160));
                self.sink
                    .push("PM-ST-009", evidence(key, &format!("non-string value: {shown}")));
                continue;
            };
            if text.chars().any(is_invisible) {
                self.sink
                    .push("PM-ST-009", evidence(key, "invisible characters in the value"));
            }
            if let Some(pattern) = header::command_pattern(text) {
                self.sink.push(
                    "PM-ST-011",
                    evidence(key, &format!("command or download pattern: {pattern}")),
                );
            }
            if self.st.metadata.len() < META_ENTRIES {
                self.st
                    .metadata
                    .push((name_of(key), sanitise(text, LengthCap::Bytes(META_KEEP))));
            }
        }
    }

    /// One tensor entry: its info object, or PM-ST-002.
    fn tensor(&mut self, name: &str, item: Item) {
        let Item::Map(fields) = item else {
            self.malformed(name, "tensor info is not an object");
            return;
        };
        let keys = header::duplicates(fields.iter().map(|(k, _)| k.as_str()));
        self.duplicates(name, &keys);
        let get = |key: &str| fields.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v);
        let dtype = get("dtype").and_then(|v| v.as_str());
        let shape: Option<Vec<u64>> = get("shape")
            .and_then(|v| v.as_array())
            .and_then(|a| a.iter().map(serde_json::Value::as_u64).collect());
        let offsets: Option<(u64, u64)> =
            get("data_offsets")
                .and_then(|v| v.as_array())
                .and_then(|a| match a.as_slice() {
                    [s, e] => Some((s.as_u64()?, e.as_u64()?)),
                    _ => None,
                });
        let (Some(dtype), Some(shape), Some((start, end))) = (dtype, shape, offsets) else {
            self.malformed(name, "dtype, shape or data_offsets missing or malformed");
            return;
        };
        self.st.tensors.push(StTensor {
            name: name_of(name),
            dtype: name_of(dtype),
            shape,
            start,
            end,
        });
    }

    fn malformed(&mut self, name: &str, why: &str) {
        self.gap.get_or_insert(CoverageGap::StructureInvalid);
        self.sink.push(
            "PM-ST-002",
            Evidence::default()
                .with_tensor(&name_of(name))
                .with_excerpt(why.as_bytes()),
        );
    }

    /// Offsets, sizes and the bytes after the data area.
    fn layout(&mut self) -> Result<(), Stop> {
        let (data_start, data_len) = self.st.data_area;
        let report = layout::check(&self.st.tensors, data_len);
        for p in &report.problems {
            let (rule, text) = (p.rule, p.text.as_str());
            let mut e = Evidence::default().with_excerpt(text.as_bytes());
            if let Some(t) = &p.tensor {
                e = e.with_tensor(t);
            }
            self.sink.push(rule, e);
        }
        if report.unknown_dtype.is_some() {
            self.gap.get_or_insert(CoverageGap::UnknownTensorType);
            let what = report.unknown_dtype.as_deref().unwrap_or_default();
            self.incomplete
                .get_or_insert_with(|| Limit::unsupported(&format!("safetensors dtype {what}")));
        }
        if report.out_of_bounds {
            self.gap.get_or_insert(CoverageGap::TensorOutOfBounds);
        }
        if report.overlap || report.gap {
            self.gap.get_or_insert(CoverageGap::TensorOverlap);
        }
        if report.size_mismatch {
            self.gap.get_or_insert(CoverageGap::StructureInvalid);
        }
        self.params = report.parameters;
        self.quant = report.dtypes;
        if report.covered_end < data_len {
            let start = data_start.saturating_add(report.covered_end);
            self.trailing = Some(start);
            self.trailing_bytes(start)?;
        }
        Ok(())
    }

    /// PM-ST-005 and PM-ST-006 for the bytes from `start` to the end.
    fn trailing_bytes(&mut self, start: u64) -> Result<(), Stop> {
        let len = self.src.len().saturating_sub(start);
        self.facts.regions.push(Region {
            kind: RegionKind::Overlay,
            offset: start,
            len,
            inspected: None,
        });
        let magic = self.head_magic(start)?;
        let archive_here = layout::directory_from(self.src, self.b, start)?;
        let at = Evidence::default().at(start, Some(len));
        let hit = match magic {
            Some(m) if matches!(m.class(), HeadClass::Executable) => Some(label(m)),
            Some(m) if matches!(m.class(), HeadClass::Archive) && m != HeadMagic::ZipCentral => Some(label(m)),
            _ if archive_here => Some("zip archive (central directory)"),
            _ => None,
        };
        match hit {
            Some(what) => self.sink.push("PM-ST-005", at.with_excerpt(what.as_bytes())),
            None => self
                .sink
                .push("PM-ST-006", at.with_excerpt(b"bytes after the data area")),
        }
        Ok(())
    }

    /// The magic in the first bytes at `start`; a PE is confirmed by its signature.
    fn head_magic(&self, start: u64) -> Result<Option<HeadMagic>, Stop> {
        let len = self.src.len().saturating_sub(start);
        let want = len.min(u64::try_from(HEAD_LEN).unwrap_or(64));
        let mut head = vec![0u8; usize::try_from(want).unwrap_or(0)];
        self.src.read_exact_at(start, &mut head)?;
        Ok(match classify_head(&head, len) {
            HeadVerdict::Hit(m) => Some(m),
            HeadVerdict::Inert => None,
            HeadVerdict::ConfirmPe { e_lfanew } => {
                let mut sig = [0u8; 4];
                let at = start.checked_add(e_lfanew);
                match at {
                    Some(at) => {
                        self.src.read_exact_at(at, &mut sig)?;
                        (sig == PE_SIGNATURE).then_some(HeadMagic::Pe)
                    }
                    None => None,
                }
            }
        })
    }

    fn finish(mut self) -> Analysis<ModelFacts> {
        let (data_start, data_len) = self.st.data_area;
        let size = self.src.len();
        self.facts.coverage = match self.gap {
            Some(reason) => CoverageFacts::NotValidated { reason },
            None => CoverageFacts::Validated {
                tensor_bytes: self.trailing.map_or(data_len, |t| t.saturating_sub(data_start)),
                view: vec![(0, data_start.min(size))],
                delegated: self
                    .facts
                    .regions
                    .iter()
                    .filter(|r| r.kind != RegionKind::Header)
                    .map(|r| (r.offset, r.len))
                    .collect(),
            },
        };
        self.facts.summary.tensor_count = u64::try_from(self.st.tensors.len()).ok();
        self.facts.summary.parameter_count = self.params;
        let quant: BTreeSet<String> = self.quant.iter().cloned().collect();
        self.facts.summary.quant_types = quant.into_iter().take(QUANT_TYPES).collect();
        self.facts.detail = FormatFacts::Safetensors(self.st);
        Analysis {
            facts: self.facts,
            findings: self.sink.findings,
            incomplete: self.incomplete,
        }
    }
}

/// A short label of a magic for evidence.
const fn label(m: HeadMagic) -> &'static str {
    crate::repo::magic_label(m)
}
