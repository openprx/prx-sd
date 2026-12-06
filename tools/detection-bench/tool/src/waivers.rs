//! False-positive waivers (design 12.3, F10), `tools/detection-bench/fp-waivers.toml`.
//!
//! A waiver names exactly one finding. Its scope is one SHA-256, or one
//! `lineage_prefix` that names a single package or image lineage: the prefix
//! must contain `!/` and at least one path segment after it, and no
//! wildcards. Expired waivers stop applying. A waiver never covers a
//! malicious-corpus object.

use detection_bench_schema::enums::CorpusKind;
use detection_bench_schema::forms::{Date, Id, Lineage, Name};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWaiver {
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    lineage_prefix: Option<String>,
    finding: String,
    reason: String,
    triage: String,
    added_by_batch: String,
    reviewed_by: String,
    expires: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[serde(default)]
    waiver: Vec<RawWaiver>,
}

/// The scope of one waiver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    Sha256(Id),
    /// Raw (decoded) lineage prefix bytes.
    LineagePrefix(Vec<u8>),
}

/// One validated waiver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiver {
    pub scope: Scope,
    pub finding: Name,
    pub expires: Date,
}

/// Why a waiver file was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaiverError {
    Parse,
    /// Neither or both of `sha256` and `lineage_prefix`.
    Scope(usize),
    /// A prefix that does not name one lineage.
    Prefix(usize),
    Field(usize),
}

impl std::fmt::Display for WaiverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse => f.write_str("waiver file does not parse"),
            Self::Scope(i) => write!(f, "waiver {i}: exactly one of sha256 and lineage_prefix is required"),
            Self::Prefix(i) => write!(f, "waiver {i}: lineage_prefix must name one lineage"),
            Self::Field(i) => write!(f, "waiver {i}: a field is outside its form"),
        }
    }
}

impl std::error::Error for WaiverError {}

/// Checks that a prefix names exactly one package or image lineage.
pub fn prefix_names_one_lineage(prefix: &str) -> bool {
    if prefix.contains(['*', '?', '[', ']', '{', '}']) || prefix.contains("..") {
        return false;
    }
    let Some((base, path)) = prefix.split_once("!/") else {
        return false;
    };
    // The base is one object (`<source>@sha256:<64 hex>` or similar, no
    // second level) and the path has at least one non-empty segment.
    !base.is_empty()
        && !base.contains("!/")
        && base.contains('@')
        && path.split('/').any(|s| !s.is_empty())
        && Lineage::encode(prefix.as_bytes()).is_ok()
}

/// Parses and validates a waiver file.
pub fn parse(text: &str) -> Result<Vec<Waiver>, WaiverError> {
    let raw: RawFile = toml::from_str(text).map_err(|_| WaiverError::Parse)?;
    let mut out = Vec::with_capacity(raw.waiver.len());
    for (i, w) in raw.waiver.into_iter().enumerate() {
        let scope = match (w.sha256, w.lineage_prefix) {
            (Some(s), None) => Scope::Sha256(Id::new(s).map_err(|_| WaiverError::Field(i))?),
            (None, Some(p)) => {
                if !prefix_names_one_lineage(&p) {
                    return Err(WaiverError::Prefix(i));
                }
                Scope::LineagePrefix(p.into_bytes())
            }
            _ => return Err(WaiverError::Scope(i)),
        };
        let finding = Name::new(w.finding).map_err(|_| WaiverError::Field(i))?;
        let expires = Date::new(w.expires).map_err(|_| WaiverError::Field(i))?;
        if w.reason.trim().is_empty()
            || w.triage.trim().is_empty()
            || w.added_by_batch.trim().is_empty()
            || w.reviewed_by.trim().is_empty()
        {
            return Err(WaiverError::Field(i));
        }
        out.push(Waiver {
            scope,
            finding,
            expires,
        });
    }
    Ok(out)
}

impl Waiver {
    /// True if the waiver covers finding `name` on object `id` at `lineage`,
    /// on `today`.
    pub fn covers(&self, kind: CorpusKind, id: &Id, lineage: &Lineage, name: &Name, today: &Date) -> bool {
        if matches!(kind, CorpusKind::Malware | CorpusKind::ModelMalicious) {
            return false;
        }
        if self.expires.days_since_epoch() < today.days_since_epoch() || &self.finding != name {
            return false;
        }
        match &self.scope {
            Scope::Sha256(s) => s == id,
            Scope::LineagePrefix(p) => lineage.decode().starts_with(p),
        }
    }
}

/// The waiver covering every name of a hit, if all are covered: returns the
/// finding of the first waiver used.
pub fn waived_by(
    waivers: &[Waiver],
    kind: CorpusKind,
    id: &Id,
    lineage: &Lineage,
    names: &[Name],
    today: &Date,
) -> Option<Name> {
    if names.is_empty() {
        return None;
    }
    let mut first = None;
    for n in names {
        let w = waivers.iter().find(|w| w.covers(kind, id, lineage, n, today))?;
        first.get_or_insert_with(|| w.finding.clone());
    }
    first
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    const ENTRY: &str = r#"
finding = "EICAR-Test-File"
reason = "the package ships the EICAR string for its own tests"
triage = "ClamAV: same name; OSV: no MAL entry"
added_by_batch = "H2"
reviewed_by = "reviewer 2026-12-09"
expires = "2027-06-30"
"#;

    fn one(scope: &str) -> Result<Vec<Waiver>, WaiverError> {
        parse(&format!("[[waiver]]\n{scope}\n{ENTRY}"))
    }

    #[test]
    fn waiver_prefix_must_name_one_lineage() {
        let d = format!("fat-debian@sha256:{}", "a".repeat(64));
        assert!(one(&format!("lineage_prefix = \"{d}!/usr/share/clamav-testfiles/\"")).is_ok());
        for bad in [
            d.clone(),
            format!("{d}!/"),
            format!("{d}!/usr/*/x"),
            format!("{d}!/usr/../x"),
            "!/usr/share".to_owned(),
            "fat-debian!/usr/share".to_owned(),
        ] {
            let r = one(&format!("lineage_prefix = \"{bad}\""));
            assert!(matches!(r, Err(WaiverError::Prefix(0))), "{bad}: {r:?}");
        }
        assert!(matches!(one(""), Err(WaiverError::Scope(0))));
        let both = format!("sha256 = \"{}\"\nlineage_prefix = \"{d}!/usr/x\"", "b".repeat(64));
        assert!(matches!(one(&both), Err(WaiverError::Scope(0))));
    }

    #[test]
    fn waiver_applies_to_clean_unexpired_named_finding_only() {
        let id = Id::new("b".repeat(64)).unwrap();
        let w = one(&format!("sha256 = \"{}\"", "b".repeat(64))).unwrap();
        let lin = Lineage::new("x").unwrap();
        let name = Name::new("EICAR-Test-File").unwrap();
        let other = Name::new("Other").unwrap();
        let today = Date::new("2026-12-09").unwrap();
        let later = Date::new("2027-07-01").unwrap();
        assert!(w[0].covers(CorpusKind::Clean, &id, &lin, &name, &today));
        assert!(!w[0].covers(CorpusKind::Malware, &id, &lin, &name, &today));
        assert!(!w[0].covers(CorpusKind::Clean, &id, &lin, &other, &today));
        assert!(!w[0].covers(CorpusKind::Clean, &id, &lin, &name, &later));
        assert_eq!(
            waived_by(&w, CorpusKind::Clean, &id, &lin, &[name.clone(), other], &today),
            None
        );
        assert_eq!(
            waived_by(&w, CorpusKind::Clean, &id, &lin, std::slice::from_ref(&name), &today),
            Some(name)
        );
    }
}
