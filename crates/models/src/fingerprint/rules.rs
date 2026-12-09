//! The diff of two manifests and the PM-FP rules (plan P011 6.10, design MF0
//! 4.5.5, rulings MF0-D4, MF1-D2).
//!
//! A comparison against an applicable reference gives exactly one rule:
//!
//! - roots equal: PM-FP-005 (Info), which lowers nothing; its text adds "file
//!   bytes outside tensors differ" when the physical digest differs or a byte
//!   outside the header and the tensors is non-zero;
//! - roots differ and the reference has `require_match`: PM-FP-004;
//! - otherwise the most specific of PM-FP-003 (only metadata differs),
//!   PM-FP-002 (layout equal, a strict subset of tensor digests differs) and
//!   PM-FP-001.
//!
//! The rule's first finding summarises the comparison; one finding per changed
//! tensor follows, at most [`TENSOR_FINDINGS_MAX`].
//!
//! Callers go through [`check`] (or `fingerprint_against`, which also computes
//! the fingerprint): without a fingerprint, for any reason, a `require_match`
//! reference raises PM-FP-004 with the reason (fail closed).

use std::collections::BTreeMap;

use super::manifest::{Manifest, ManifestTensor};
use super::verify::Reference;
use super::{Fingerprint, FingerprintError};
use crate::finding::{Evidence, ModelFinding, RuleId, RuleKey};

/// Tensor findings kept per comparison.
const TENSOR_FINDINGS_MAX: usize = 32;

const MISMATCH: &str = "PM-FP-001";
const TARGETED_EDIT: &str = "PM-FP-002";
const METADATA_ONLY: &str = "PM-FP-003";
const REQUIRED_MISMATCH: &str = "PM-FP-004";
const MATCH: &str = "PM-FP-005";

/// How a tensor differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeltaKind {
    /// Only in the local file.
    Added,
    /// Only in the reference.
    Removed,
    /// Same name, dtype and shape; other bytes.
    Content,
    /// Same name; other dtype or shape.
    Shape,
}

/// One differing tensor. `occurrence` counts earlier tensors of the same
/// name in record order (0 for the first), so duplicates compare pairwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TensorDelta {
    pub name: String,
    pub occurrence: u32,
    pub kind: DeltaKind,
}

/// The difference between two manifests.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent equality flags of the digests a manifest carries"
)]
pub struct FingerprintDiff {
    pub format_equal: bool,
    pub root_equal: bool,
    pub layout_equal: bool,
    pub physical_equal: bool,
    pub metadata_equal: bool,
    pub file_equal: bool,
    /// Differing tensors: local order, then tensors only in the reference.
    pub tensors: Vec<TensorDelta>,
}

impl FingerprintDiff {
    /// Same tensors and metadata, other placement in the file.
    pub const fn is_repack(&self) -> bool {
        self.root_equal && !self.physical_equal
    }

    /// Only the metadata differs.
    pub const fn is_metadata_only(&self) -> bool {
        self.format_equal && !self.metadata_equal && self.tensors.is_empty()
    }
}

type Keyed<'a> = BTreeMap<(&'a str, u32), &'a ManifestTensor>;

fn keyed(tensors: &[ManifestTensor]) -> (Keyed<'_>, Vec<(&str, u32)>) {
    let mut map = BTreeMap::new();
    let mut order = Vec::with_capacity(tensors.len());
    let mut seen: BTreeMap<&str, u32> = BTreeMap::new();
    for t in tensors {
        let n = seen.entry(t.name.as_str()).or_insert(0);
        let key = (t.name.as_str(), *n);
        *n = n.saturating_add(1);
        map.insert(key, t);
        order.push(key);
    }
    (map, order)
}

/// Compares two manifests tensor by tensor.
pub fn diff(local: &Manifest, reference: &Manifest) -> FingerprintDiff {
    let (mine, my_order) = keyed(&local.tensors);
    let (theirs, their_order) = keyed(&reference.tensors);
    let mut tensors = Vec::new();
    for key in &my_order {
        let kind = match (mine.get(key), theirs.get(key)) {
            (Some(a), Some(b)) if a.dtype != b.dtype || a.shape != b.shape => Some(DeltaKind::Shape),
            (Some(a), Some(b)) if a.digest != b.digest || a.len != b.len => Some(DeltaKind::Content),
            (Some(_), Some(_)) => None,
            _ => Some(DeltaKind::Added),
        };
        if let Some(kind) = kind {
            tensors.push(TensorDelta {
                name: key.0.to_owned(),
                occurrence: key.1,
                kind,
            });
        }
    }
    for key in their_order.iter().filter(|k| !mine.contains_key(*k)) {
        tensors.push(TensorDelta {
            name: key.0.to_owned(),
            occurrence: key.1,
            kind: DeltaKind::Removed,
        });
    }
    FingerprintDiff {
        format_equal: local.format == reference.format,
        root_equal: local.root == reference.root,
        layout_equal: local.layout == reference.layout,
        physical_equal: local.physical == reference.physical,
        metadata_equal: local.metadata == reference.metadata,
        file_equal: local.file_sha256 == reference.file_sha256,
        tensors,
    }
}

/// Whether a signed manifest selects itself as the reference of a file.
///
/// Plan P011 9.1: the layout and the source revision match and the file
/// digest does not (a re-uploaded or edited copy). A name match alone never
/// selects a reference. Pinned local references apply by path (the caller).
pub fn applies(local: &Manifest, reference: &Manifest, revision: Option<&str>) -> bool {
    let reference_revision = reference.source.as_ref().and_then(|s| s.revision.as_deref());
    local.layout == reference.layout
        && revision.is_some()
        && reference_revision == revision
        && local.file_sha256 != reference.file_sha256
}

/// The result of comparing a fingerprint with a reference (inside the crate;
/// callers use [`check`]).
#[derive(Debug)]
pub(super) struct Comparison {
    pub diff: FingerprintDiff,
    /// Set on a match when bytes outside the tensors differ (4.5.5).
    pub outside_tensors_differ: bool,
    pub findings: Vec<ModelFinding>,
}

fn finding(id: &'static str, evidence: Evidence) -> Option<ModelFinding> {
    RuleId::new(id).map(|rule| ModelFinding::new(RuleKey::Compiled(rule), evidence))
}

const fn kind_text(kind: DeltaKind) -> &'static [u8] {
    match kind {
        DeltaKind::Added => b"tensor not in the reference",
        DeltaKind::Removed => b"reference tensor missing",
        DeltaKind::Content => b"tensor bytes differ from the reference",
        DeltaKind::Shape => b"tensor dtype or shape differs from the reference",
    }
}

/// The rule of a mismatch.
fn mismatch_rule(diff: &FingerprintDiff, reference: &Reference) -> &'static str {
    let total = reference.manifest().tensors.len();
    if reference.require_match() {
        REQUIRED_MISMATCH
    } else if diff.is_metadata_only() {
        METADATA_ONLY
    } else if diff.format_equal
        && diff.layout_equal
        && !diff.tensors.is_empty()
        && diff.tensors.len() < total
        && diff.tensors.iter().all(|t| t.kind == DeltaKind::Content)
    {
        TARGETED_EDIT
    } else {
        MISMATCH
    }
}

/// Compares `fp` with an applicable reference and raises the PM-FP rule.
pub(super) fn compare(fp: &Fingerprint, reference: &Reference) -> Comparison {
    let local = Manifest::of(fp, None);
    let diff = diff(&local, reference.manifest());
    let mut findings = Vec::new();
    if diff.root_equal {
        let outside = !diff.physical_equal || fp.outside_nonzero;
        let mut text = format!("tensor content and metadata match reference {}", reference.name());
        if outside {
            text.push_str("; file bytes outside tensors differ");
        }
        findings.extend(finding(
            MATCH,
            Evidence::default()
                .with_key(reference.name())
                .with_excerpt(text.as_bytes()),
        ));
        return Comparison {
            diff,
            outside_tensors_differ: outside,
            findings,
        };
    }
    let id = mismatch_rule(&diff, reference);
    let text = format!(
        "{} of {} tensors differ from reference {}; metadata {}",
        diff.tensors.len(),
        reference.manifest().tensors.len(),
        reference.name(),
        if diff.metadata_equal { "equal" } else { "differs" },
    );
    findings.extend(finding(
        id,
        Evidence::default()
            .with_key(reference.name())
            .with_excerpt(text.as_bytes()),
    ));
    for delta in diff.tensors.iter().take(TENSOR_FINDINGS_MAX) {
        findings.extend(finding(
            id,
            Evidence::default()
                .with_key(reference.name())
                .with_tensor(&delta.name)
                .with_excerpt(kind_text(delta.kind)),
        ));
    }
    Comparison {
        diff,
        outside_tensors_differ: false,
        findings,
    }
}

/// What checking a file against a reference gave.
#[derive(Debug)]
pub struct Checked {
    /// The diff, when a fingerprint was computed.
    pub diff: Option<FingerprintDiff>,
    /// Set on a match when bytes outside the tensors differ (4.5.5).
    pub outside_tensors_differ: bool,
    /// The PM-FP findings: the comparison's rule when there is a fingerprint;
    /// PM-FP-004 with the reason when there is none under a `require_match`
    /// reference; otherwise none (the caller reports the incomplete analysis
    /// from the error).
    pub findings: Vec<ModelFinding>,
}

/// Checks a fingerprint result against an applicable reference: the one way
/// callers get PM-FP findings, so the fail-closed rule cannot be left out.
///
/// With a fingerprint, the comparison of the module documentation. Without
/// one, under a reference with `require_match`, every reason (input the
/// fingerprint cannot cover, a budget limit, a changed source, an i/o or
/// provider error) raises PM-FP-004 with that reason (fail closed, F1 and R2-5
/// rulings): input that defeats the fingerprint cannot turn a required match
/// into a coverage gap. This includes facts cut at a cap: a large legitimate
/// model whose analysis hits a cap has no fingerprint, so under a pin it
/// raises PM-FP-004 (High) until the caps allow its full analysis.
pub fn check(result: &Result<Fingerprint, FingerprintError>, reference: &Reference) -> Checked {
    match result {
        Ok(fp) => {
            let c = compare(fp, reference);
            Checked {
                diff: Some(c.diff),
                outside_tensors_differ: c.outside_tensors_differ,
                findings: c.findings,
            }
        }
        Err(error) => Checked {
            diff: None,
            outside_tensors_differ: false,
            findings: no_fingerprint_under(reference, error),
        },
    }
}

/// PM-FP-004 for a missing fingerprint under `require_match`; nothing
/// otherwise.
fn no_fingerprint_under(reference: &Reference, error: &FingerprintError) -> Vec<ModelFinding> {
    if !reference.require_match() {
        return Vec::new();
    }
    let text = format!(
        "no fingerprint under reference {} which requires a match: {error}",
        reference.name()
    );
    finding(
        REQUIRED_MISMATCH,
        Evidence::default()
            .with_key(reference.name())
            .with_excerpt(text.as_bytes()),
    )
    .into_iter()
    .collect()
}
