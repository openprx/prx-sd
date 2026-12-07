//! Audit logging for remediation actions.
//!
//! Stores threat audit records in JSON Lines format (.jsonl), with one
//! record per line, rotated by date. Supports querying records by date
//! range and generating summary statistics.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

use crate::{RemediationAction, ThreatAuditRecord};

/// Characters that make a JSON line meaningful to a shell; the audit writer
/// never emits them raw (P008 batch 2 design 4.3 R3, audit N4).
pub const SHELL_METACHARACTERS: &[char] = &['`', '$', ';', '|', '&', '<', '>'];

/// Longest audit line [`is_product_record_line`] accepts, in bytes (P002
/// contract A7).
pub const MAX_RECORD_LINE: usize = 64 * 1024;

/// Whether `c` is written as a `\u` escape by the audit writer.
fn escaped_in_record(c: char) -> bool {
    SHELL_METACHARACTERS.contains(&c) || c.is_control()
}

/// The JSON line (without its newline) the audit writer emits for `record`.
///
/// The shell metacharacters and every control character are
/// written as `\u` escapes (valid JSON, the same decoded data), so a line
/// the product wrote never holds them raw, whatever a file name contains
/// (audit N4).
pub fn record_line(record: &ThreatAuditRecord) -> Result<String> {
    let json = serde_json::to_string(record).context("failed to serialize audit record")?;
    // These characters occur only inside JSON strings (never in the
    // structure or in numbers), so escaping them in place keeps the JSON
    // valid and its decoded data unchanged.
    let mut line = String::with_capacity(json.len());
    for c in json.chars() {
        if escaped_in_record(c) {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                let _ = write!(line, "\\u{unit:04x}");
            }
        } else {
            line.push(c);
        }
    }
    Ok(line)
}

/// Whether `line` (without its newline) is an audit record exactly as the
/// audit writer emits it (design 4.3 R3).
///
/// At most [`MAX_RECORD_LINE`] bytes,
/// no raw shell metacharacter or control character, and a JSON object that
/// deserialises as a [`ThreatAuditRecord`] with no field the record type
/// does not write (unknown or extra fields are rejected by comparing the
/// line with the record written back).
pub fn is_product_record_line(line: &str) -> bool {
    if line.len() > MAX_RECORD_LINE || line.chars().any(escaped_in_record) {
        return false;
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
        return false;
    };
    let Ok(record) = serde_json::from_value::<ThreatAuditRecord>(value.clone()) else {
        return false;
    };
    record_fields_as_written(&record) && serde_json::to_value(&record).is_ok_and(|written| written == value)
}

/// Verdict words the product writes into `threat_level`.
pub const RECORD_THREAT_LEVELS: &[&str] = &["malicious", "suspicious", "clean"];

/// Words the product writes into `detection_type`: the detection layers of
/// `prx-sd-core` (`DetectionType`, written with `{:?}`) and `Unknown`.
pub const RECORD_DETECTION_TYPES: &[&str] = &["Hash", "YaraRule", "Heuristic", "Behavioral", "Unknown"];

/// Longest `threat_name` a product record carries, in bytes.
pub const MAX_RECORD_THREAT_NAME: usize = 1024;
/// Longest `file_path` a product record carries, in bytes.
pub const MAX_RECORD_FILE_PATH: usize = 4096;
/// Longest `hostname` a product record carries, in bytes.
pub const MAX_RECORD_HOSTNAME: usize = 255;
/// Longest `platform` a product record carries, in bytes.
pub const MAX_RECORD_PLATFORM: usize = 64;

/// Whether the fields of `record` have the forms the product writes (audit
/// F2): known verdict and layer words, an `id` in canonical UUID form, and
/// bounded free-text fields. This narrows what text the audit log can hold
/// while skipped; `threat_name` and `file_path` still hold free text by
/// necessity (a detected name, a file path).
fn record_fields_as_written(record: &ThreatAuditRecord) -> bool {
    RECORD_THREAT_LEVELS.contains(&record.threat_level.as_str())
        && RECORD_DETECTION_TYPES.contains(&record.detection_type.as_str())
        && uuid::Uuid::parse_str(&record.id).is_ok_and(|id| id.hyphenated().to_string() == record.id)
        && record.threat_name.len() <= MAX_RECORD_THREAT_NAME
        && record.file_path.len() <= MAX_RECORD_FILE_PATH
        && record.hostname.len() <= MAX_RECORD_HOSTNAME
        && record.platform.len() <= MAX_RECORD_PLATFORM
}

/// Audit logger that writes threat records to date-partitioned JSONL files.
pub struct AuditLogger {
    log_dir: PathBuf,
}

/// Summary statistics from the audit log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditSummary {
    pub total_threats: u64,
    pub total_quarantined: u64,
    pub total_processes_killed: u64,
    pub total_persistence_cleaned: u64,
    pub by_threat_level: HashMap<String, u64>,
}

/// Why an audit record was not written (P002 batch 1e-2b-1 audit MF-1).
///
/// Returned inside the error of [`AuditLogger::log`]; the record is skipped
/// and nothing is written. Callers log the error and carry on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuditRefused {
    /// The audit directory or the day file is a symbolic link, or a link on
    /// the way is in a directory that is not trusted.
    Symlink { path: PathBuf },
    /// The audit directory or the day file is of another type (a FIFO, a
    /// device, ...).
    NotARegularFile { path: PathBuf },
    /// The day file has more than one name.
    HardLinked { path: PathBuf, links: u64 },
    /// Running as root, the audit directory or the day file is not owned by
    /// root.
    ForeignOwner { path: PathBuf, uid: u32 },
    /// A directory on the way changed while it was being opened.
    Changed { path: PathBuf },
}

impl std::fmt::Display for AuditRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Symlink { path } => write!(
                f,
                "audit record not written: symbolic link not followed: {}",
                path.display()
            ),
            Self::NotARegularFile { path } => {
                write!(
                    f,
                    "audit record not written: not a regular file or directory: {}",
                    path.display()
                )
            }
            Self::HardLinked { path, links } => {
                write!(
                    f,
                    "audit record not written: the file has {links} names: {}",
                    path.display()
                )
            }
            Self::ForeignOwner { path, uid } => write!(
                f,
                "audit record not written: owned by uid {uid}, not by root: {}",
                path.display()
            ),
            Self::Changed { path } => {
                write!(
                    f,
                    "audit record not written: path changed while it was opened: {}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for AuditRefused {}

impl AuditLogger {
    /// Create a new audit logger writing to the given directory.
    ///
    /// Creates nothing: [`Self::log`] creates the directory when it writes
    /// the first record.
    #[allow(clippy::unnecessary_wraps)] // the signature callers use
    pub const fn new(log_dir: PathBuf) -> Result<Self> {
        Ok(Self { log_dir })
    }

    /// Append a threat audit record to `audit-YYYY-MM-DD.jsonl`.
    ///
    /// On Unix the directory is reached with the descriptor walk of
    /// `prx_sd_safefs` and the file is opened relative to it: the record is
    /// never written through a symbolic link (at the audit directory, at the
    /// day file, or in a directory on the way that is not trusted), never
    /// into a file with more than one name or a file that is not regular,
    /// and, as root, never into a directory or file not owned by root. In
    /// those cases nothing is written and the error carries an
    /// [`AuditRefused`]. A missing directory is created with mode `0700` and
    /// a missing day file exclusively with mode `0600`.
    pub fn log(&self, record: &ThreatAuditRecord) -> Result<()> {
        let date = record.timestamp.format("%Y-%m-%d");
        let filename = format!("audit-{date}.jsonl");
        let mut line = record_line(record)?;
        line.push('\n');
        append_guarded(&self.log_dir, &filename, line.as_bytes())?;
        tracing::debug!(id = record.id.as_str(), file = ?self.log_dir.join(&filename), "wrote audit record");
        Ok(())
    }

    /// Read audit records for a date range (inclusive on both ends).
    ///
    /// Reads all `.jsonl` files whose dates fall within `[from, to]` and
    /// returns the deserialized records.
    pub fn query(&self, from: NaiveDate, to: NaiveDate) -> Result<Vec<ThreatAuditRecord>> {
        let mut records = Vec::new();
        let mut current = from;

        while current <= to {
            let filename = format!("audit-{current}.jsonl");
            let filepath = self.log_dir.join(&filename);

            if filepath.exists() {
                let file =
                    fs::File::open(&filepath).with_context(|| format!("failed to open: {}", filepath.display()))?;
                let reader = BufReader::new(file);

                for line_result in reader.lines() {
                    let line = match line_result {
                        Ok(l) => l,
                        Err(e) => {
                            tracing::warn!(
                                file = %filepath.display(),
                                error = %e,
                                "failed to read line from audit log"
                            );
                            continue;
                        }
                    };
                    if line.trim().is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<ThreatAuditRecord>(&line) {
                        Ok(record) => records.push(record),
                        Err(e) => {
                            tracing::warn!(
                                file = %filepath.display(),
                                error = %e,
                                "failed to parse audit record"
                            );
                        }
                    }
                }
            }

            current = match current.succ_opt() {
                Some(d) => d,
                None => break,
            };
        }

        Ok(records)
    }

    /// Generate summary statistics from all audit log files in the directory.
    pub fn summary(&self) -> Result<AuditSummary> {
        let mut total_threats: u64 = 0;
        let mut total_quarantined: u64 = 0;
        let mut total_processes_killed: u64 = 0;
        let mut total_persistence_cleaned: u64 = 0;
        let mut by_threat_level: HashMap<String, u64> = HashMap::new();

        let dir_entries = fs::read_dir(&self.log_dir)
            .with_context(|| format!("failed to read audit dir: {}", self.log_dir.display()))?;

        for entry in dir_entries {
            let Ok(entry) = entry else {
                continue;
            };
            let path = entry.path();
            let name = path
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().to_string());

            let is_jsonl = std::path::Path::new(&name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"));
            if !name.starts_with("audit-") || !is_jsonl {
                continue;
            }

            let Ok(file) = fs::File::open(&path) else {
                continue;
            };
            let reader = BufReader::new(file);

            for line_result in reader.lines() {
                let Ok(line) = line_result else {
                    continue;
                };
                if line.trim().is_empty() {
                    continue;
                }
                let record: ThreatAuditRecord = match serde_json::from_str(&line) {
                    Ok(r) => r,
                    Err(_) => continue,
                };

                total_threats += 1;
                *by_threat_level.entry(record.threat_level.clone()).or_insert(0) += 1;

                for action_result in &record.actions_taken {
                    if !action_result.success {
                        continue;
                    }
                    match &action_result.action {
                        RemediationAction::Quarantined { .. } => {
                            total_quarantined += 1;
                        }
                        RemediationAction::ProcessKilled { .. } => {
                            total_processes_killed += 1;
                        }
                        RemediationAction::PersistenceCleaned { .. } => {
                            total_persistence_cleaned += 1;
                        }
                        _ => {}
                    }
                }
            }
        }

        Ok(AuditSummary {
            total_threats,
            total_quarantined,
            total_processes_killed,
            total_persistence_cleaned,
            by_threat_level,
        })
    }
}

/// Append `bytes` to `name` in `log_dir` under the rules of
/// [`AuditLogger::log`] (Unix).
#[cfg(unix)]
fn append_guarded(log_dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    use std::ffi::OsStr;
    use std::os::unix::fs::MetadataExt;

    use prx_sd_safefs::fsat::{self, CreatePolicy, EntryKind, OpenError, OpenFileError, WalkError};

    let refused = |r: AuditRefused| anyhow::Error::new(r);
    let euid = fsat::effective_uid();
    let absolute =
        std::path::absolute(log_dir).with_context(|| format!("failed to make path absolute: {}", log_dir.display()))?;
    let (Some(parent), Some(dir_name)) = (absolute.parent(), absolute.file_name()) else {
        return Err(refused(AuditRefused::NotARegularFile { path: absolute }));
    };
    let walked = fsat::walk(parent, euid).map_err(|e| match e {
        WalkError::Symlink { at, .. } | WalkError::TooManyLinks { at } => refused(AuditRefused::Symlink { path: at }),
        WalkError::NotADirectory { at } => refused(AuditRefused::NotARegularFile { path: at }),
        WalkError::Changed { at } => refused(AuditRefused::Changed { path: at }),
        other => anyhow::Error::new(other).context("failed to open audit log directory"),
    })?;
    let never = |_| false;
    let policy = CreatePolicy::new(euid, &never);
    let create_error = |e: fsat::CreateError| match e {
        fsat::CreateError::Changed { at } => refused(AuditRefused::Changed { path: at }),
        other => anyhow::Error::new(other).context("failed to create audit log directory"),
    };
    let parent_dir =
        fsat::create_missing_dirs(walked.deepest, &walked.physical, &walked.missing, &policy).map_err(create_error)?;
    let dir_path = parent_dir.physical().join(dir_name);
    let kind = fsat::entry_kind(parent_dir.dir(), dir_name)
        .with_context(|| format!("failed to inspect: {}", dir_path.display()))?;
    let dir = match kind {
        EntryKind::Missing => {
            let base = parent_dir
                .dir()
                .try_clone()
                .with_context(|| format!("failed to open: {}", parent_dir.physical().display()))?;
            fsat::create_missing_dirs(base, parent_dir.physical(), &[dir_name.to_os_string()], &policy)
                .map_err(create_error)?
                .into_dir()
        }
        EntryKind::Directory => fsat::open_existing_dir(parent_dir.dir(), dir_name, euid).map_err(|e| match e {
            OpenError::Changed => refused(AuditRefused::Changed { path: dir_path.clone() }),
            OpenError::Io(source) => {
                anyhow::Error::new(source).context(format!("failed to open: {}", dir_path.display()))
            }
        })?,
        EntryKind::Symlink => return Err(refused(AuditRefused::Symlink { path: dir_path })),
        EntryKind::RegularFile | EntryKind::Other => {
            return Err(refused(AuditRefused::NotARegularFile { path: dir_path }));
        }
    };
    if euid == 0 && dir.uid() != 0 {
        return Err(refused(AuditRefused::ForeignOwner {
            path: dir_path,
            uid: dir.uid(),
        }));
    }

    let name = OsStr::new(name);
    let file_path = dir_path.join(name);
    let file = match fsat::open_append_nofollow(&dir, name) {
        Ok(f) => f,
        Err(OpenFileError::Missing) => match fsat::create_file_exclusive(&dir, name) {
            Ok(f) => f,
            // Created by another writer in between: append to it.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => fsat::open_append_nofollow(&dir, name)
                .map_err(|e| anyhow::anyhow!("failed to open audit log {}: {e}", file_path.display()))?,
            Err(e) => {
                return Err(
                    anyhow::Error::new(e).context(format!("failed to create audit log: {}", file_path.display()))
                );
            }
        },
        Err(OpenFileError::Symlink) => return Err(refused(AuditRefused::Symlink { path: file_path })),
        Err(OpenFileError::Io(e)) => {
            return Err(anyhow::Error::new(e).context(format!("failed to open audit log: {}", file_path.display())));
        }
    };
    let meta = file
        .metadata()
        .with_context(|| format!("failed to stat audit log: {}", file_path.display()))?;
    if !meta.is_file() {
        return Err(refused(AuditRefused::NotARegularFile { path: file_path }));
    }
    if meta.nlink() != 1 {
        return Err(refused(AuditRefused::HardLinked {
            path: file_path,
            links: meta.nlink(),
        }));
    }
    if euid == 0 && meta.uid() != 0 {
        return Err(refused(AuditRefused::ForeignOwner {
            path: file_path,
            uid: meta.uid(),
        }));
    }
    (&file)
        .write_all(bytes)
        .with_context(|| format!("failed to write to audit log: {}", file_path.display()))
}

/// Path-based append on platforms without the descriptor walk (not hardened
/// against junction or reparse-point swaps, P002 batch 1e design 2.8).
#[cfg(not(unix))]
fn append_guarded(log_dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    fs::create_dir_all(log_dir).with_context(|| format!("failed to create audit log dir: {}", log_dir.display()))?;
    let path = log_dir.join(name);
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("failed to open audit log: {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("failed to write to audit log: {}", path.display()))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::items_after_statements)]
mod tests {
    use super::*;
    use crate::{RemediationAction, RemediationResult};

    fn make_record(threat_level: &str, actions: Vec<RemediationResult>, date: &str) -> ThreatAuditRecord {
        let timestamp = chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d")
            .expect("parse date")
            .and_hms_opt(12, 0, 0)
            .expect("hms")
            .and_utc();
        ThreatAuditRecord {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp,
            file_path: "/tmp/malware.exe".to_string(),
            threat_name: "TestThreat".to_string(),
            threat_level: threat_level.to_string(),
            detection_type: "hash".to_string(),
            actions_taken: actions,
            platform: "linux".to_string(),
            hostname: "testhost".to_string(),
        }
    }

    #[test]
    fn audit_record_with_dollar_in_path_stays_excluded() {
        // Audit N4: a hostile file name cannot put a raw shell metacharacter
        // or control character into the log, so the log keeps passing R3.
        let dir = tempfile::tempdir().expect("create tempdir");
        let logger = AuditLogger::new(dir.path().to_path_buf()).expect("create logger");
        let mut record = make_record(
            "malicious",
            vec![RemediationResult::failure(
                RemediationAction::ReportOnly,
                "e;r|r\u{7}".to_string(),
            )],
            "2025-06-15",
        );
        record.file_path = "/tmp/a$(id)`b`;c|d&e<f>g\u{1b}[2J\u{85}\n.sh".to_string();
        record.threat_name = "Linux_Trojan_Kinsing".to_string();
        record.detection_type = "YaraRule".to_string();
        logger.log(&record).expect("log record");
        let content = std::fs::read_to_string(dir.path().join("audit-2025-06-15.jsonl")).expect("read log");
        let line = content.strip_suffix('\n').expect("one line");
        assert!(!line.contains('\n'));
        for c in SHELL_METACHARACTERS {
            assert!(!line.contains(*c), "raw {c:?} in {line}");
        }
        assert!(!line.chars().any(char::is_control), "{line}");
        assert!(line.contains("\\u0024"), "{line}");
        assert!(is_product_record_line(line), "{line}");
        // Same decoded data.
        let parsed: ThreatAuditRecord = serde_json::from_str(line).expect("parse");
        assert_eq!(parsed.file_path, record.file_path);
        assert_eq!(parsed.actions_taken[0].error, record.actions_taken[0].error);
    }

    #[test]
    fn foreign_or_raw_lines_are_not_product_records() {
        let mut record = make_record("malicious", vec![], "2025-06-15");
        record.detection_type = "Hash".to_string();
        let line = record_line(&record).expect("line");
        assert!(is_product_record_line(&line));
        // A raw metacharacter (not escaped as the writer does).
        let raw = line.replace("/tmp/malware.exe", "/tmp/$(id)");
        assert!(serde_json::from_str::<ThreatAuditRecord>(&raw).is_ok());
        assert!(!is_product_record_line(&raw));
        // An unknown field.
        let extra = line.replacen('{', "{\"cmd\":\"x\",", 1);
        assert!(serde_json::from_str::<ThreatAuditRecord>(&extra).is_ok());
        assert!(!is_product_record_line(&extra));
        // Not a record, too long, or a control character.
        assert!(!is_product_record_line("{\"a\": 1}"));
        assert!(!is_product_record_line("echo hi"));
        assert!(!is_product_record_line(&format!("{line}\t")));
        let long = line.replace("testhost", &"h".repeat(MAX_RECORD_LINE));
        assert!(!is_product_record_line(&long));
    }

    #[test]
    fn record_fields_must_have_the_written_forms() {
        // Audit F2: values the product never writes are foreign.
        let mut base = make_record("malicious", vec![], "2025-06-15");
        base.detection_type = "YaraRule".to_string();
        let ok = |r: &ThreatAuditRecord| is_product_record_line(&record_line(r).expect("line"));
        assert!(ok(&base));
        for level in RECORD_THREAT_LEVELS {
            let mut r = base.clone();
            r.threat_level = (*level).to_string();
            assert!(ok(&r), "{level}");
        }
        for kind in RECORD_DETECTION_TYPES {
            let mut r = base.clone();
            r.detection_type = (*kind).to_string();
            assert!(ok(&r), "{kind}");
        }
        type Edit = fn(&mut ThreatAuditRecord);
        let edits: [(&str, Edit); 9] = [
            ("level word", |r| r.threat_level = "payload text".to_string()),
            ("layer word", |r| r.detection_type = "hash".to_string()),
            ("id not a UUID", |r| r.id = "payload text".to_string()),
            ("id upper case", |r| r.id = r.id.to_uppercase()),
            ("id simple form", |r| r.id = r.id.replace('-', "")),
            ("threat name", |r| {
                r.threat_name = "n".repeat(MAX_RECORD_THREAT_NAME + 1);
            }),
            ("file path", |r| r.file_path = "p".repeat(MAX_RECORD_FILE_PATH + 1)),
            ("hostname", |r| r.hostname = "h".repeat(MAX_RECORD_HOSTNAME + 1)),
            ("platform", |r| r.platform = "p".repeat(MAX_RECORD_PLATFORM + 1)),
        ];
        for (what, edit) in edits {
            let mut r = base.clone();
            edit(&mut r);
            assert!(!ok(&r), "{what}");
        }
        let mut at_bounds = base;
        at_bounds.threat_name = "n".repeat(MAX_RECORD_THREAT_NAME);
        at_bounds.file_path = "p".repeat(MAX_RECORD_FILE_PATH);
        at_bounds.hostname = "h".repeat(MAX_RECORD_HOSTNAME);
        at_bounds.platform = "p".repeat(MAX_RECORD_PLATFORM);
        assert!(ok(&at_bounds));
    }

    #[test]
    fn new_creates_nothing_and_log_creates_the_directory() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let log_dir = dir.path().join("audit_logs");
        let logger = AuditLogger::new(log_dir.clone()).expect("create logger");
        assert!(!log_dir.exists());
        logger
            .log(&make_record("malicious", vec![], "2026-03-15"))
            .expect("log");
        assert!(log_dir.is_dir());
    }

    #[test]
    fn log_writes_jsonl_to_date_partitioned_file() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let logger = AuditLogger::new(dir.path().to_path_buf()).expect("create logger");

        let record = make_record(
            "malicious",
            vec![RemediationResult::success(RemediationAction::ReportOnly)],
            "2025-06-15",
        );
        logger.log(&record).expect("log record");

        let log_file = dir.path().join("audit-2025-06-15.jsonl");
        assert!(log_file.exists());

        let content = std::fs::read_to_string(&log_file).expect("read log");
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 1);

        let parsed: ThreatAuditRecord = serde_json::from_str(lines[0]).expect("parse record");
        assert_eq!(parsed.threat_name, "TestThreat");
        assert_eq!(parsed.threat_level, "malicious");
    }

    #[test]
    fn query_with_date_range_returns_correct_records() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let logger = AuditLogger::new(dir.path().to_path_buf()).expect("create logger");

        let r1 = make_record(
            "malicious",
            vec![RemediationResult::success(RemediationAction::ReportOnly)],
            "2025-06-10",
        );
        let r2 = make_record(
            "suspicious",
            vec![RemediationResult::success(RemediationAction::Blocked)],
            "2025-06-12",
        );
        let r3 = make_record(
            "malicious",
            vec![RemediationResult::success(RemediationAction::Deleted)],
            "2025-06-15",
        );

        logger.log(&r1).expect("log r1");
        logger.log(&r2).expect("log r2");
        logger.log(&r3).expect("log r3");

        // Query only 10th to 12th
        let from = NaiveDate::from_ymd_opt(2025, 6, 10).expect("from date");
        let to = NaiveDate::from_ymd_opt(2025, 6, 12).expect("to date");
        let results = logger.query(from, to).expect("query");
        assert_eq!(results.len(), 2);

        // Query all three
        let to_all = NaiveDate::from_ymd_opt(2025, 6, 15).expect("to date");
        let all = logger.query(from, to_all).expect("query all");
        assert_eq!(all.len(), 3);
    }

    #[test]
    fn summary_aggregates_counts_correctly() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let logger = AuditLogger::new(dir.path().to_path_buf()).expect("create logger");

        let r1 = make_record(
            "malicious",
            vec![
                RemediationResult::success(RemediationAction::Quarantined {
                    quarantine_id: "q1".to_string(),
                }),
                RemediationResult::success(RemediationAction::ProcessKilled {
                    pid: 1234,
                    name: "evil".to_string(),
                }),
            ],
            "2025-06-10",
        );
        let r2 = make_record(
            "suspicious",
            vec![RemediationResult::success(RemediationAction::ReportOnly)],
            "2025-06-10",
        );
        let r3 = make_record(
            "malicious",
            vec![RemediationResult::success(RemediationAction::PersistenceCleaned {
                persistence_type: crate::PersistenceType::Crontab,
                detail: "removed cron entry".to_string(),
            })],
            "2025-06-11",
        );

        logger.log(&r1).expect("log r1");
        logger.log(&r2).expect("log r2");
        logger.log(&r3).expect("log r3");

        let summary = logger.summary().expect("summary");
        assert_eq!(summary.total_threats, 3);
        assert_eq!(summary.total_quarantined, 1);
        assert_eq!(summary.total_processes_killed, 1);
        assert_eq!(summary.total_persistence_cleaned, 1);
        assert_eq!(*summary.by_threat_level.get("malicious").unwrap_or(&0), 2);
        assert_eq!(*summary.by_threat_level.get("suspicious").unwrap_or(&0), 1);
    }

    #[test]
    fn empty_log_directory_returns_empty_results() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let logger = AuditLogger::new(dir.path().to_path_buf()).expect("create logger");

        let from = NaiveDate::from_ymd_opt(2025, 1, 1).expect("from");
        let to = NaiveDate::from_ymd_opt(2025, 12, 31).expect("to");
        let results = logger.query(from, to).expect("query");
        assert!(results.is_empty());

        let summary = logger.summary().expect("summary");
        assert_eq!(summary.total_threats, 0);
    }

    #[test]
    fn corrupted_jsonl_line_is_skipped_gracefully() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let logger = AuditLogger::new(dir.path().to_path_buf()).expect("create logger");

        // Write a valid record first
        let record = make_record(
            "malicious",
            vec![RemediationResult::success(RemediationAction::ReportOnly)],
            "2025-06-10",
        );
        logger.log(&record).expect("log record");

        // Append a corrupted line to the same file
        let log_file = dir.path().join("audit-2025-06-10.jsonl");
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_file)
            .expect("open log");
        use std::io::Write;
        writeln!(file, "{{this is not valid json}}").expect("write bad line");
        // Write another valid record line manually
        writeln!(file, "{}", serde_json::to_string(&record).expect("serialize")).expect("write good line");

        let from = NaiveDate::from_ymd_opt(2025, 6, 10).expect("from");
        let to = NaiveDate::from_ymd_opt(2025, 6, 10).expect("to");
        let results = logger.query(from, to).expect("query");
        // Should get 2 valid records, skipping the corrupted line
        assert_eq!(results.len(), 2);

        let summary = logger.summary().expect("summary");
        assert_eq!(summary.total_threats, 2);
    }

    #[cfg(unix)]
    mod guarded {
        use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
        use std::path::Path;

        use super::*;

        const DAY: &str = "2026-03-15";
        const DAY_FILE: &str = "audit-2026-03-15.jsonl";

        fn record() -> ThreatAuditRecord {
            make_record("malicious", vec![], DAY)
        }

        fn refusal(result: Result<()>) -> AuditRefused {
            let err = result.expect_err("the record must be skipped");
            err.downcast_ref::<AuditRefused>()
                .cloned()
                .unwrap_or_else(|| panic!("expected an AuditRefused, got: {err:#}"))
        }

        fn base() -> (tempfile::TempDir, std::path::PathBuf) {
            let tmp = tempfile::tempdir().expect("tempdir");
            let path = tmp.path().canonicalize().expect("canonicalize");
            (tmp, path)
        }

        #[test]
        fn audit_log_refuses_symlinked_day_file() {
            let (_tmp, base) = base();
            let audit = base.join("audit");
            fs::create_dir(&audit).expect("mkdir");
            let outside = base.join("victim.txt");
            fs::write(&outside, b"original line\n").expect("write");
            std::os::unix::fs::symlink(&outside, audit.join(DAY_FILE)).expect("symlink");
            let logger = AuditLogger::new(audit.clone()).expect("logger");
            assert_eq!(
                refusal(logger.log(&record())),
                AuditRefused::Symlink {
                    path: audit.join(DAY_FILE)
                }
            );
            assert_eq!(fs::read(&outside).expect("read"), b"original line\n");
        }

        #[test]
        fn audit_log_refuses_symlinked_audit_dir() {
            let (_tmp, base) = base();
            let outside = base.join("outside");
            fs::create_dir(&outside).expect("mkdir");
            let audit = base.join("audit");
            std::os::unix::fs::symlink(&outside, &audit).expect("symlink");
            let logger = AuditLogger::new(audit.clone()).expect("logger");
            assert_eq!(refusal(logger.log(&record())), AuditRefused::Symlink { path: audit });
            assert_eq!(fs::read_dir(&outside).expect("read_dir").count(), 0);
        }

        #[test]
        fn audit_log_refuses_hard_linked_day_file() {
            let (_tmp, base) = base();
            let audit = base.join("audit");
            fs::create_dir(&audit).expect("mkdir");
            let other = base.join("other.txt");
            fs::write(&other, b"original line\n").expect("write");
            fs::hard_link(&other, audit.join(DAY_FILE)).expect("hard link");
            let logger = AuditLogger::new(audit.clone()).expect("logger");
            assert_eq!(
                refusal(logger.log(&record())),
                AuditRefused::HardLinked {
                    path: audit.join(DAY_FILE),
                    links: 2
                }
            );
            assert_eq!(fs::read(&other).expect("read"), b"original line\n");
        }

        fn mkfifo(path: &Path) {
            nix::unistd::mkfifo(path, nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");
        }

        #[test]
        fn audit_log_fifo_day_file_returns_without_blocking() {
            let (_tmp, base) = base();
            let audit = base.join("audit");
            fs::create_dir(&audit).expect("mkdir");
            let fifo = audit.join(DAY_FILE);
            mkfifo(&fifo);
            let (tx, rx) = std::sync::mpsc::channel();
            let (dir, path) = (audit, fifo.clone());
            std::thread::spawn(move || {
                let logger = AuditLogger::new(dir).expect("logger");
                // No reader: the open fails at once.
                let without_reader = logger.log(&record()).is_err();
                // With a reader: opened, then refused as not a regular file,
                // and nothing reaches the reader.
                let mut reader = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(nix::libc::O_NONBLOCK)
                    .open(&path)
                    .expect("open reader");
                let with_reader = logger
                    .log(&record())
                    .err()
                    .and_then(|e| e.downcast_ref::<AuditRefused>().cloned());
                let mut buf = [0u8; 16];
                let leaked = std::io::Read::read(&mut reader, &mut buf).unwrap_or(0);
                let _ = tx.send((without_reader, with_reader, leaked));
            });
            let (without_reader, with_reader, leaked) = rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("log blocked on a FIFO");
            assert!(without_reader);
            assert_eq!(with_reader, Some(AuditRefused::NotARegularFile { path: fifo.clone() }));
            assert_eq!(leaked, 0, "nothing written into the FIFO");
            assert!(fs::symlink_metadata(&fifo).expect("stat").file_type().is_fifo());
        }

        #[test]
        fn audit_log_appends_in_normal_case() {
            let (_tmp, base) = base();
            let audit = base.join("data").join("audit");
            let logger = AuditLogger::new(audit.clone()).expect("logger");
            logger.log(&record()).expect("first record");
            logger.log(&record()).expect("second record");
            let text = fs::read_to_string(audit.join(DAY_FILE)).expect("read");
            assert_eq!(text.lines().count(), 2);
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(audit.join(DAY_FILE)).expect("stat").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            assert_eq!(fs::metadata(&audit).expect("stat").permissions().mode() & 0o777, 0o700);
        }

        #[cfg(target_os = "linux")]
        #[test]
        #[ignore = "needs root"]
        fn root_audit_log_refuses_foreign_owned_dir_and_file() {
            assert_eq!(prx_sd_safefs::fsat::effective_uid(), 0, "run as root");
            let (_tmp, base) = base();
            // A data directory owned by an unprivileged user, as with a root
            // daemon on a user's data directory.
            let data = base.join("data");
            fs::create_dir(&data).expect("mkdir");
            std::os::unix::fs::chown(&data, Some(65534), Some(65534)).expect("chown");
            let audit = data.join("audit");
            fs::create_dir(&audit).expect("mkdir");
            std::os::unix::fs::chown(&audit, Some(65534), Some(65534)).expect("chown");
            let logger = AuditLogger::new(audit.clone()).expect("logger");
            assert_eq!(
                refusal(logger.log(&record())),
                AuditRefused::ForeignOwner {
                    path: audit.clone(),
                    uid: 65534
                }
            );
            assert!(!audit.join(DAY_FILE).exists());
            // A root-owned directory with a day file owned by the user.
            std::os::unix::fs::chown(&audit, Some(0), Some(0)).expect("chown");
            fs::write(audit.join(DAY_FILE), b"").expect("write");
            std::os::unix::fs::chown(audit.join(DAY_FILE), Some(65534), Some(65534)).expect("chown");
            assert_eq!(
                refusal(logger.log(&record())),
                AuditRefused::ForeignOwner {
                    path: audit.join(DAY_FILE),
                    uid: 65534
                }
            );
            assert_eq!(fs::read(audit.join(DAY_FILE)).expect("read"), b"");
        }
    }
}
