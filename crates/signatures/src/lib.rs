// This crate uses unsafe for LMDB environment initialization (heed).
// All unsafe blocks have SAFETY comments.
#![allow(unsafe_code)]

//! Signature management crate for prx-sd.
//!
//! Provides hash computation, an LMDB-backed signature database, YARA rule
//! scanning with the built-in rules compiled from the binary, the advisory
//! YARA load summary, parsers for `ClamAV` signature formats (CVD, NDB, LDB,
//! HDB, HSB), and a `ClamAV` CVD importer.

pub mod clamav;
pub mod database;
pub mod embedded;
pub mod formats;
pub mod hash;
pub mod hash_signatures;
pub mod provenance;
pub mod rule_digest;
pub mod rule_walk;
pub mod summary;
pub mod yara;

pub use clamav::{ClamavImportStats, import_cvd, import_cvd_bytes, import_hash_file};
pub use database::{DbStats, HashImportCounts, SignatureDatabase, read_stats_read_only};
pub use embedded::{EMBEDDED_HASHES, EMBEDDED_RULE_FILES, EmbeddedRuleFile, embedded_sha256_entries};
pub use hash::{DigestStream, FileDigests, HashEntry, HashKind, HashListParse, file_digests, parse_hash_list};
pub use hash_signatures::HashSignatures;
pub use rule_walk::FileIdentity;
pub use summary::{SummaryStatus, YaraSummary};
pub use yara::{
    FailedRuleFile, PatternMatches, RuleIdentity, RuleTier, ScanLimits, TierScan, YaraEngine, YaraLoadReport,
    YaraMatch, YaraRoots, YaraScan, YaraScanStatus, compiles_alone,
};
