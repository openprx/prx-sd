//! `prx-bench-tool validate <kind> <file>`: checks one harness document
//! against its schema and string forms (design 11.1) and prints only
//! `valid=yes` or a refusal reason.

use detection_bench_schema::baseline::BaselineFile;
use detection_bench_schema::canonical::parse_document;
use detection_bench_schema::delta::DeltaFile;
use detection_bench_schema::manifest::parse_manifest;
use detection_bench_schema::resolved::parse_resolved;
use detection_bench_schema::results::ResultsFile;
use detection_bench_schema::sources::{SourcesFile, extract_front_matter};

use crate::runlog;

/// The document kinds `validate` knows.
pub const KINDS: [&str; 7] = [
    "results", "baseline", "delta", "manifest", "resolved", "sources", "run-log",
];

/// Validates `bytes` as `kind`.
pub fn validate(kind: &str, bytes: &[u8]) -> Result<(), &'static str> {
    let ok = match kind {
        "results" => parse_document::<ResultsFile>(bytes).is_ok(),
        "baseline" => parse_document::<BaselineFile>(bytes).is_ok(),
        "delta" => parse_document::<DeltaFile>(bytes).is_ok(),
        "manifest" => parse_manifest(bytes).is_ok(),
        "resolved" => parse_resolved(bytes).is_ok(),
        "sources" => {
            std::str::from_utf8(bytes).is_ok_and(|t| SourcesFile::parse(extract_front_matter(t).unwrap_or(t)).is_ok())
        }
        "run-log" => runlog::valid_file(bytes),
        _ => return Err("unknown_kind"),
    };
    if ok { Ok(()) } else { Err("schema") }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::results_fixture;
    use detection_bench_schema::canonical::write_document;

    #[test]
    fn validate_checks_kind_and_schema() {
        let bytes = write_document(&mut results_fixture()).unwrap();
        assert_eq!(validate("results", &bytes), Ok(()));
        assert_eq!(validate("baseline", &bytes), Err("schema"));
        assert_eq!(validate("nope", &bytes), Err("unknown_kind"));
        assert_eq!(validate("run-log", b""), Ok(()));
    }
}
