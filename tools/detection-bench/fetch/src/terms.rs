//! Per-delivery terms flags (design 5.4, M9, F12).
//!
//! The default `ml_use` for `mb` and `mb-daily` is compiled in as `forbidden`. `SOURCES.md` can relax it only
//! with a `consent_ref`; a relaxation without one is a hard error. Other sources default to `unknown`, which
//! counts as `forbidden`, until the owner records a reading.

use detection_bench_schema::enums::{HashPublication, MlUse};
use detection_bench_schema::manifest::Terms;
use detection_bench_schema::sources::{SourceEntry, SourcesFile};

/// The compiled-in ML default for `MalwareBazaar` sources.
pub const MB_DEFAULT_ML_USE: MlUse = MlUse::Forbidden;

/// Sources whose ML use may be relaxed only with written consent.
pub const CONSENT_SOURCES: &[&str] = &["mb", "mb-daily"];

/// Why a source cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TermsError {
    #[error("source_missing")]
    Missing,
    #[error("source_disabled")]
    Disabled,
    #[error("ml_relaxation_without_consent_ref")]
    ConsentRequired,
    #[error("benchmark_use_not_accepted")]
    NoBenchmark,
}

/// The enabled entry for `source`, or the reason it cannot be used.
pub fn entry<'a>(sources: &'a SourcesFile, source: &str) -> Result<&'a SourceEntry, TermsError> {
    let e = sources.get(source).ok_or(TermsError::Missing)?;
    if !e.enabled {
        return Err(TermsError::Disabled);
    }
    if !e.benchmark {
        return Err(TermsError::NoBenchmark);
    }
    Ok(e)
}

/// The terms every delivery from `entry` carries.
pub fn effective_terms(entry: &SourceEntry) -> Result<Terms, TermsError> {
    let consent_source = CONSENT_SOURCES.contains(&entry.id.as_str());
    let default = if consent_source {
        MB_DEFAULT_ML_USE
    } else {
        MlUse::Unknown
    };
    let ml_use = entry.ml_use.unwrap_or(default);
    if consent_source && ml_use == MlUse::Allowed && entry.consent_ref.is_none() {
        return Err(TermsError::ConsentRequired);
    }
    Ok(Terms {
        benchmark: entry.benchmark,
        ml_use,
        consent_ref: entry.consent_ref.clone(),
        hash_publication: entry.hash_publication.unwrap_or(HashPublication::Unknown),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn sources_toml(extra_mb: &str) -> String {
        format!(
            "schema = \"prx-sources/1\"\n\n[[source]]\nid = \"mb\"\nenabled = true\n\
             terms_url = \"https://abuse.ch/terms-of-use/\"\nterms_read = \"2026-12-07\"\naccepted_by = \"owner\"\n\
             benchmark = true\nhash_publication = \"allowed\"\n{extra_mb}\n\n[[source]]\nid = \"pypi\"\nenabled = true\n\
             terms_url = \"https://pypi.org/policy/terms-of-use/\"\nterms_read = \"2026-12-07\"\n\
             accepted_by = \"owner\"\nbenchmark = true\n\n[[source]]\nid = \"os\"\nenabled = false\n\
             terms_url = \"https://github.com/objective-see/Malware\"\nterms_read = \"2026-12-07\"\n\
             accepted_by = \"owner\"\nbenchmark = true\n"
        )
    }

    #[test]
    fn ml_flag_cannot_be_relaxed_without_consent_ref() {
        // Default: forbidden for mb, unknown for others.
        let s = SourcesFile::parse(&sources_toml("")).unwrap();
        assert_eq!(
            effective_terms(entry(&s, "mb").unwrap()).unwrap().ml_use,
            MlUse::Forbidden
        );
        assert_eq!(
            effective_terms(entry(&s, "pypi").unwrap()).unwrap().ml_use,
            MlUse::Unknown
        );
        assert!(!MlUse::Unknown.permits_ml());
        // Relaxation without a consent_ref is a hard error.
        let s = SourcesFile::parse(&sources_toml("ml_use = \"allowed\"")).unwrap();
        assert_eq!(
            effective_terms(entry(&s, "mb").unwrap()),
            Err(TermsError::ConsentRequired)
        );
        // With a consent_ref it is accepted, and the reference is copied into every delivery.
        let s = SourcesFile::parse(&sources_toml(
            "ml_use = \"allowed\"\nconsent_ref = \"spamhaus-2027-01-15\"",
        ))
        .unwrap();
        let t = effective_terms(entry(&s, "mb").unwrap()).unwrap();
        assert_eq!(t.ml_use, MlUse::Allowed);
        assert_eq!(t.consent_ref.unwrap().as_str(), "spamhaus-2027-01-15");
        // Missing and disabled sources are refused.
        assert_eq!(entry(&s, "vs").unwrap_err(), TermsError::Missing);
        assert_eq!(entry(&s, "os").unwrap_err(), TermsError::Disabled);
    }
}
