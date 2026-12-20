//! Validation of a set in staging (P007-update-format 5.8 and 6.4 step 13).
//!
//! `signatures` is validated here: every hash list parses completely and the
//! set database `db/` is built from it, every YARA file compiles, every IOC
//! list is UTF-8 text (what the IOC loaders read). Files under `overrides/`
//! refuse the set: the override schema (P010 D7) is not defined yet, so this
//! client cannot check the scope rule of 5.8.1 and installs none.
//!
//! `trust-data` and `models` are validated by their consumers' validators
//! (`prx_sd_trust::validate_trust_tree`, the P010 D6 and P011 parsers),
//! passed in by the caller. A kind without a validator is refused.

use std::fmt::Write as _;
use std::path::Path;

use prx_sd_signatures::{HashEntry, YaraEngine, parse_hash_list};

use crate::SetKind;
use crate::error::sanitize;
use crate::fsx::Dir;
use crate::index::Index;

/// Most validation items reported.
const MAX_ITEMS: usize = 20;
/// Hash entries imported per write transaction.
const IMPORT_BATCH: usize = 50_000;

/// A consumer's validator for a kind's tree in staging.
pub trait KindValidator: Send + Sync {
    /// Checks the unpacked tree (`tree` is the staging `tree/` directory,
    /// private to this process). Returns the problems found.
    fn validate(&self, kind: SetKind, tree: &Path) -> Result<(), Vec<String>>;
}

/// The consumer validators of one run.
#[derive(Clone, Copy, Default)]
pub struct Validators<'a> {
    pub trust_data: Option<&'a dyn KindValidator>,
    pub models: Option<&'a dyn KindValidator>,
}

impl std::fmt::Debug for Validators<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Validators")
            .field("trust_data", &self.trust_data.is_some())
            .field("models", &self.models.is_some())
            .finish()
    }
}

/// The detail text of a validation failure: at most 20 sanitised items.
pub fn detail(items: &[String]) -> String {
    let shown: Vec<String> = items.iter().take(MAX_ITEMS).map(|i| sanitize(i)).collect();
    let mut text = shown.join("; ");
    if items.len() > MAX_ITEMS {
        let _ = write!(text, "; and {} more", items.len() - MAX_ITEMS);
    }
    text
}

/// Validates the staging set (`staging` holds `tree/`; `db/` is created
/// there for `signatures`).
pub fn validate(
    kind: SetKind,
    staging: &Dir,
    tree: &Dir,
    index: &Index,
    validators: &Validators<'_>,
) -> Result<(), Vec<String>> {
    match kind {
        SetKind::Signatures => validate_signatures(staging, tree, index),
        SetKind::TrustData => run_consumer(kind, validators.trust_data, tree),
        SetKind::Models => run_consumer(kind, validators.models, tree),
    }
}

fn run_consumer(kind: SetKind, validator: Option<&dyn KindValidator>, tree: &Dir) -> Result<(), Vec<String>> {
    let Some(validator) = validator else {
        return Err(vec![format!("no validator for {kind} is configured")]);
    };
    validator.validate(kind, tree.path())
}

fn read_text(tree: &Dir, path: &str, cap: u64) -> Result<String, String> {
    let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
    let dir = tree
        .open_path(parent)
        .ok()
        .flatten()
        .ok_or_else(|| format!("{path}: unreadable"))?;
    let bytes = dir
        .read_capped(name, cap)
        .ok()
        .flatten()
        .ok_or_else(|| format!("{path}: unreadable"))?;
    String::from_utf8(bytes).map_err(|_| format!("{path}: not UTF-8 text"))
}

fn validate_signatures(staging: &Dir, tree: &Dir, index: &Index) -> Result<(), Vec<String>> {
    let cap = SetKind::Signatures.limits().single_file;
    let mut problems = Vec::new();
    let mut entries: Vec<HashEntry> = Vec::new();
    let mut has_yara = false;
    let mut has_ioc = false;
    for path in index.files.keys() {
        let top = path.split('/').next().unwrap_or_default();
        match top {
            "hashes" => match read_text(tree, path, cap) {
                Ok(text) => {
                    let parsed = parse_hash_list(&text);
                    if parsed.rejected > 0 {
                        problems.push(format!("{path}: {} lines do not parse", parsed.rejected));
                    }
                    entries.extend(parsed.entries);
                }
                Err(p) => problems.push(p),
            },
            "ioc" => {
                has_ioc = true;
                if let Err(p) = read_text(tree, path, cap) {
                    problems.push(p);
                }
            }
            "overrides" => problems.push(format!("{path}: rule overrides are not supported by this client")),
            "yara" => has_yara = true,
            _ => {}
        }
    }
    if entries.is_empty() && !has_yara && !has_ioc {
        problems.push("empty signature set: must contain at least one hash, YARA rule, or IOC".to_string());
    }
    if has_yara {
        match YaraEngine::load_rules(&tree.child_path("yara")) {
            Ok(engine) => {
                let report = engine.load_report();
                if report.failed_count > 0 {
                    problems.extend(
                        report
                            .sanitized()
                            .failed_files
                            .iter()
                            .map(|f| format!("{} does not compile: {}", f.path, f.error)),
                    );
                    if problems.is_empty() {
                        problems.push("YARA rules do not compile".to_string());
                    }
                }
            }
            Err(_) => problems.push("YARA rules could not be loaded".to_string()),
        }
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    build_db(staging, &entries).map_err(|e| vec![format!("set database: {e}")])
}

fn build_db(staging: &Dir, entries: &[HashEntry]) -> anyhow::Result<()> {
    // The staging directory was created by this process with mode 0700 and
    // `db/` does not exist yet, so the LMDB primitive's path-based open
    // cannot be redirected; the engine opens the installed copy through
    // prx_sd_core::open_signature_db (batch 6).
    #[allow(clippy::disallowed_methods)] // a fresh database in this process's own staging directory
    let db = prx_sd_signatures::SignatureDatabase::open(&staging.child_path("db"))?;
    for chunk in entries.chunks(IMPORT_BATCH) {
        db.import_entries(chunk)?;
    }
    drop(db);
    Ok(())
}
