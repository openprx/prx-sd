//! The advisory YARA load summary `<data_dir>/yara-summary.json` (P008
//! batch 2 design 6.3).
//!
//! Compiling the downloaded rule set takes tens of seconds, so `sd info`
//! and the SDK show the [`YaraLoadReport`] of the last engine build instead
//! of compiling. The file lies in a directory its owner (and every process
//! of that owner) can write: it is **advisory**, no decision depends on it
//! except health hints, and every string read from it is sanitised when it
//! is displayed ([`display_text`], [`YaraLoadReport::sanitized`]).
//!
//! A summary is *stale* when the fingerprint over the product version, the
//! built-in rule sources and the rule files the loader would consider (root,
//! relative path, size, modification time, inode and change time) no longer
//! matches, when the product version differs, or when the file is missing,
//! unreadable, larger than [`MAX_SUMMARY_BYTES`] or of an unknown format.

use std::io::{self, Read as _};
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::embedded::{EmbeddedRuleFile, embedded_sources_digest};
use crate::rule_walk::{self, FileIdentity, WalkSkips};
use crate::yara::{ROOT_LOCAL, ROOT_MANAGED, YaraLoadReport};

/// File name of the summary in the data directory.
pub const SUMMARY_FILE: &str = "yara-summary.json";

/// The only summary format this build reads and writes.
pub const SUMMARY_FORMAT: u32 = 1;

/// Largest summary file that is read.
pub const MAX_SUMMARY_BYTES: u64 = 1024 * 1024;

/// Version of this build, recorded in and compared with the summary.
pub const PRODUCT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The content of `yara-summary.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct YaraSummary {
    pub format: u32,
    pub written_at: DateTime<Utc>,
    pub product_version: String,
    /// Hex SHA-256 ([`fingerprint`]).
    pub fingerprint: String,
    pub report: YaraLoadReport,
}

impl YaraSummary {
    /// A summary of `report`, taken now, for the rule files that had
    /// `fingerprint` when the build started.
    pub fn new(report: YaraLoadReport, fingerprint: String) -> Self {
        Self {
            format: SUMMARY_FORMAT,
            written_at: Utc::now(),
            product_version: PRODUCT_VERSION.to_string(),
            fingerprint,
            report,
        }
    }
}

/// What reading the summary of a data directory found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SummaryStatus {
    /// No usable summary: missing, unreadable, too large or of an unknown
    /// format ("not yet counted").
    Missing,
    /// A summary whose fingerprint or product version no longer matches
    /// ("as of <time>; rule files changed since").
    Stale(YaraSummary),
    /// A summary that matches the rule files as they are now.
    Current(YaraSummary),
}

/// `s` with every control character (C0, DEL and C1, so ANSI escape
/// sequences lose their introducer) and every bidirectional formatting
/// character replaced by U+FFFD, safe to print on a terminal.
pub fn display_text(s: &str) -> String {
    s.chars()
        .map(|c| {
            let bidi =
                matches!(c, '\u{200e}' | '\u{200f}' | '\u{061c}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
            if c.is_control() || bidi { '\u{fffd}' } else { c }
        })
        .collect()
}

/// What an engine build for an untrusted data directory loads, known
/// without compiling (design 5.5).
///
/// The built-in files only. The rule count
/// comes from parsing the built-in sources, which all compile (test
/// `every_embedded_rule_file_compiles`).
pub fn builtin_only_report(embedded: &[EmbeddedRuleFile]) -> YaraLoadReport {
    let files = u64::try_from(embedded.len()).unwrap_or(u64::MAX);
    let rules: usize = embedded
        .iter()
        .map(|f| crate::rule_digest::parse_rule_source(f.content.as_bytes()).rules)
        .sum();
    YaraLoadReport {
        untrusted_data_dir: true,
        embedded_files: files,
        compiled_files: files,
        compiled_rules: u64::try_from(rules).unwrap_or(u64::MAX),
        ..YaraLoadReport::default()
    }
}

/// Hex form of a digest.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut acc, b| {
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

/// Feed one length-prefixed part into `hasher`.
fn part(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Feed the parts of a file identity the fingerprint covers into `hasher`:
/// size, modification time, inode and change time.
fn identity_part(hasher: &mut Sha256, id: &FileIdentity) {
    hasher.update(id.size.to_le_bytes());
    hasher.update(id.mtime_ns.to_le_bytes());
    hasher.update(id.ino.to_le_bytes());
    hasher.update(id.ctime_ns.to_le_bytes());
}

/// The fingerprint of the rule state a build would load.
///
/// SHA-256 over `product_version`, the digest of `embedded`, and for
/// `managed` (`yara/`)
/// and `local` (`yara-local/`) every rule file the loader would consider, in
/// walk order, as (root, relative path, size, modification time, inode,
/// change time). A file whose identity cannot be read enters with its path
/// and a marker. Costs one walk with an open and `fstat` per file.
pub fn fingerprint(
    product_version: &str,
    embedded: &[EmbeddedRuleFile],
    managed: Option<&Path>,
    local: Option<&Path>,
) -> String {
    let mut hasher = Sha256::new();
    part(&mut hasher, product_version.as_bytes());
    part(&mut hasher, &embedded_sources_digest(embedded));
    for (label, root) in [(ROOT_MANAGED, managed), (ROOT_LOCAL, local)] {
        let Some(root) = root else { continue };
        let mut skips = WalkSkips::default();
        let walked = rule_walk::walk(root, &mut skips, &mut |rel, file| {
            part(&mut hasher, label.as_bytes());
            part(&mut hasher, rel.to_string_lossy().as_bytes());
            match file.identity() {
                Ok(id) => identity_part(&mut hasher, &id),
                Err(_) => part(&mut hasher, b"unreadable"),
            }
        });
        if walked.is_err() {
            part(&mut hasher, label.as_bytes());
            part(&mut hasher, b"root unreadable");
        }
        hasher.update(skips.symlinks.to_le_bytes());
        hasher.update(skips.untrusted_dirs.to_le_bytes());
    }
    hex(&hasher.finalize())
}

/// Read and parse the summary of `data_dir`; `None` when it is missing,
/// unreadable, larger than [`MAX_SUMMARY_BYTES`], not a summary or of
/// another format.
pub fn read_summary(data_dir: &Path) -> Option<YaraSummary> {
    let file = open_summary(data_dir)?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_SUMMARY_BYTES {
        tracing::debug!(len = metadata.len(), "YARA summary not a regular file or too large");
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_SUMMARY_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_SUMMARY_BYTES {
        return None;
    }
    let summary: YaraSummary = serde_json::from_slice(&bytes).ok()?;
    (summary.format == SUMMARY_FORMAT).then_some(summary)
}

/// Open the summary file of `data_dir` for reading. On Unix the name is
/// opened in the resolved directory without following a link and without
/// blocking, so a link or a FIFO planted at the name cannot redirect or hang
/// the reader; the caller checks the type on the descriptor.
#[cfg(unix)]
fn open_summary(data_dir: &Path) -> Option<std::fs::File> {
    use prx_sd_safefs::fsat::{self, OpenFileError};

    let resolved = std::fs::canonicalize(data_dir).ok()?;
    let walked = fsat::walk(&resolved, fsat::effective_uid()).ok()?;
    if !walked.missing.is_empty() {
        return None;
    }
    match fsat::open_file_nofollow(&walked.deepest, std::ffi::OsStr::new(SUMMARY_FILE)) {
        Ok(file) => Some(file),
        Err(OpenFileError::Missing) => None,
        Err(e) => {
            tracing::debug!(error = %e, "YARA summary unreadable");
            None
        }
    }
}

/// Open the summary file of `data_dir` for reading.
#[cfg(not(unix))]
fn open_summary(data_dir: &Path) -> Option<std::fs::File> {
    match std::fs::File::open(data_dir.join(SUMMARY_FILE)) {
        Ok(file) => Some(file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            tracing::debug!(error = %e, "YARA summary unreadable");
            None
        }
    }
}

/// The summary of `data_dir` judged against `current_fingerprint` and
/// `product_version`.
pub fn summary_status(data_dir: &Path, current_fingerprint: &str, product_version: &str) -> SummaryStatus {
    match read_summary(data_dir) {
        None => SummaryStatus::Missing,
        Some(summary) if summary.fingerprint == current_fingerprint && summary.product_version == product_version => {
            SummaryStatus::Current(summary)
        }
        Some(summary) => SummaryStatus::Stale(summary),
    }
}

/// Whether a process may write the summary of a data directory: only when
/// the directory is trusted (design 4.4) and owned by the process's
/// effective user (design 6.3).
pub const fn may_write_summary(data_dir_trusted: bool, data_dir_owner: u32, euid: u32) -> bool {
    data_dir_trusted && data_dir_owner == euid
}

/// Write `summary` to `data_dir` when [`may_write_summary`] allows it.
///
/// `data_dir_trusted` is the caller's trust decision for the whole path (design 4.4). Returns
/// whether it was written.
///
/// On Unix the directory is walked with descriptors (`fsat`), the summary is
/// written to an exclusively created temporary file (mode `0600`) in it,
/// synced, and renamed over `yara-summary.json` in the same held directory,
/// which replaces a link with that name without following it; then the
/// directory is synced.
#[cfg(unix)]
pub fn write_summary(data_dir: &Path, data_dir_trusted: bool, summary: &YaraSummary) -> io::Result<bool> {
    use std::ffi::OsString;
    use std::io::Write as _;

    use prx_sd_safefs::fsat;

    let euid = fsat::effective_uid();
    let absolute = std::path::absolute(data_dir)?;
    let walked = fsat::walk(&absolute, euid).map_err(|e| io::Error::other(e.to_string()))?;
    if !walked.missing.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "data directory does not exist"));
    }
    let dir = walked.deepest;
    if !may_write_summary(data_dir_trusted && dir.trusted(), dir.uid(), euid) {
        tracing::debug!("YARA summary not written: data directory not trusted or not owned by this user");
        return Ok(false);
    }
    let json = serde_json::to_vec_pretty(summary).map_err(io::Error::other)?;
    let tmp = OsString::from(format!(".{SUMMARY_FILE}.{}.tmp", std::process::id()));
    let file = fsat::create_file_exclusive(&dir, &tmp)?;
    let written = (|| {
        (&file).write_all(&json)?;
        file.sync_all()?;
        fsat::rename_within(&dir, &tmp, std::ffi::OsStr::new(SUMMARY_FILE))
    })();
    if let Err(e) = written {
        let _ = fsat::unlink_if_same(&dir, &tmp, &file);
        return Err(e);
    }
    fsat::sync_dir(&dir)?;
    Ok(true)
}

/// Write `summary` to `data_dir` when the caller found the data directory
/// trusted: a temporary file in the directory, then a rename over
/// `yara-summary.json`. Returns whether it was written.
#[cfg(not(unix))]
pub fn write_summary(data_dir: &Path, data_dir_trusted: bool, summary: &YaraSummary) -> io::Result<bool> {
    if !data_dir_trusted {
        return Ok(false);
    }
    let json = serde_json::to_vec_pretty(summary).map_err(io::Error::other)?;
    let tmp = data_dir.join(format!(".{SUMMARY_FILE}.{}.tmp", std::process::id()));
    if let Err(e) = std::fs::write(&tmp, &json).and_then(|()| std::fs::rename(&tmp, data_dir.join(SUMMARY_FILE))) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(true)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::embedded::EMBEDDED_RULE_FILES;
    use crate::yara::FailedRuleFile;

    struct Dirs {
        dir: tempfile::TempDir,
    }

    impl Dirs {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(dir.path().join("yara/elastic")).unwrap();
            std::fs::create_dir_all(dir.path().join("yara-local")).unwrap();
            std::fs::write(dir.path().join("yara/elastic/a.yar"), "rule A { condition: false }").unwrap();
            Self { dir }
        }
        fn path(&self) -> &Path {
            self.dir.path()
        }
        fn fp(&self) -> String {
            self.fp_version(PRODUCT_VERSION)
        }
        fn fp_version(&self, version: &str) -> String {
            fingerprint(
                version,
                EMBEDDED_RULE_FILES,
                Some(&self.path().join("yara")),
                Some(&self.path().join("yara-local")),
            )
        }
        fn write(&self) -> YaraSummary {
            let report = YaraLoadReport {
                compiled_files: 6,
                compiled_rules: 40,
                ..YaraLoadReport::default()
            };
            let summary = YaraSummary::new(report, self.fp());
            assert!(write_summary(self.path(), true, &summary).unwrap());
            summary
        }
        fn status(&self) -> SummaryStatus {
            summary_status(self.path(), &self.fp(), PRODUCT_VERSION)
        }
    }

    fn is_current(status: &SummaryStatus) -> bool {
        matches!(status, SummaryStatus::Current(_))
    }

    fn is_stale(status: &SummaryStatus) -> bool {
        matches!(status, SummaryStatus::Stale(_))
    }

    #[test]
    fn builtin_only_report_matches_an_untrusted_build() {
        let engine = crate::yara::YaraEngine::load(&crate::yara::YaraRoots {
            managed: None,
            local: None,
            embedded: EMBEDDED_RULE_FILES,
            untrusted_data_dir: true,
        })
        .unwrap();
        assert_eq!(&builtin_only_report(EMBEDDED_RULE_FILES), engine.load_report());
    }

    #[test]
    fn summary_roundtrip() {
        let dirs = Dirs::new();
        assert_eq!(dirs.status(), SummaryStatus::Missing);
        let written = dirs.write();
        assert_eq!(read_summary(dirs.path()), Some(written.clone()));
        assert_eq!(dirs.status(), SummaryStatus::Current(written));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(dirs.path().join(SUMMARY_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "{mode:o}");
            // No temporary file left behind.
            let names: Vec<_> = std::fs::read_dir(dirs.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| n.contains(".tmp"))
                .collect();
            assert!(names.is_empty(), "{names:?}");
        }
    }

    #[test]
    fn summary_stale_after_rule_file_change() {
        // Every identity field the design names enters the fingerprint: a
        // change of any one alone changes it (inode and change time cannot
        // be changed alone on a real file; their file-level cases follow in
        // `summary_stale_after_rule_file_change_inode_and_ctime`).
        let digest_of = |id: &FileIdentity| {
            let mut hasher = Sha256::new();
            identity_part(&mut hasher, id);
            hasher.finalize()
        };
        let base = FileIdentity {
            dev: 1,
            ino: 2,
            size: 3,
            mtime_ns: 4,
            ctime_ns: 5,
        };
        for (field, changed) in [
            ("size", FileIdentity { size: 30, ..base }),
            ("mtime", FileIdentity { mtime_ns: 40, ..base }),
            ("inode", FileIdentity { ino: 20, ..base }),
            ("ctime", FileIdentity { ctime_ns: 50, ..base }),
        ] {
            assert_ne!(digest_of(&base), digest_of(&changed), "{field}");
        }

        let file = |d: &Dirs| d.path().join("yara/elastic/a.yar");
        // Size.
        let dirs = Dirs::new();
        dirs.write();
        std::fs::write(file(&dirs), "rule A { condition: true }  ").unwrap();
        assert!(is_stale(&dirs.status()));
        // Modification time, same size.
        let dirs = Dirs::new();
        dirs.write();
        let f = std::fs::OpenOptions::new().write(true).open(file(&dirs)).unwrap();
        f.set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000))
            .unwrap();
        drop(f);
        assert!(is_stale(&dirs.status()));
        // New file.
        let dirs = Dirs::new();
        dirs.write();
        std::fs::write(dirs.path().join("yara/b.yar"), "rule B { condition: false }").unwrap();
        assert!(is_stale(&dirs.status()));
    }

    /// Inode and change time: an emptied, backdated replacement with the
    /// same size and modification time is still noticed.
    #[cfg(unix)]
    #[test]
    fn summary_stale_after_rule_file_change_inode_and_ctime() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let mtime_of = |p: &Path| {
            let m = std::fs::metadata(p).unwrap();
            std::time::UNIX_EPOCH
                + std::time::Duration::new(
                    u64::try_from(m.mtime()).unwrap(),
                    u32::try_from(m.mtime_nsec()).unwrap(),
                )
        };
        // Inode via replace: same size, same modification time, new inode.
        let dirs = Dirs::new();
        let path = dirs.path().join("yara/elastic/a.yar");
        let mtime = mtime_of(&path);
        dirs.write();
        let tmp = dirs.path().join("yara/elastic/a.tmp");
        std::fs::write(&tmp, "rule Z { condition: false }").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&tmp)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        std::fs::rename(&tmp, &path).unwrap();
        assert_eq!(mtime_of(&path), mtime);
        assert!(is_stale(&dirs.status()));
        // Change time via chmod: content, size, mtime and inode unchanged.
        let dirs = Dirs::new();
        let path = dirs.path().join("yara/elastic/a.yar");
        dirs.write();
        let before = std::fs::metadata(&path).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let after = std::fs::metadata(&path).unwrap();
        assert_eq!(
            (before.ino(), before.size(), before.mtime_nsec()),
            (after.ino(), after.size(), after.mtime_nsec())
        );
        assert!(is_stale(&dirs.status()));
    }

    #[test]
    fn summary_stale_when_yara_local_changes() {
        let dirs = Dirs::new();
        dirs.write();
        assert!(is_current(&dirs.status()));
        std::fs::write(dirs.path().join("yara-local/mine.yar"), "rule M { condition: false }").unwrap();
        assert!(is_stale(&dirs.status()));
    }

    #[test]
    fn summary_stale_after_version_change() {
        let dirs = Dirs::new();
        dirs.write();
        assert!(is_stale(&summary_status(
            dirs.path(),
            &dirs.fp_version("9.9.9"),
            "9.9.9"
        )));
        // The version alone, with a matching fingerprint, also marks it.
        assert!(is_stale(&summary_status(dirs.path(), &dirs.fp(), "9.9.9")));
        assert_ne!(dirs.fp(), dirs.fp_version("9.9.9"));
    }

    #[test]
    fn summary_not_written_unless_owner_and_trusted() {
        assert!(may_write_summary(true, 501, 501));
        assert!(may_write_summary(true, 0, 0));
        assert!(!may_write_summary(false, 501, 501));
        assert!(!may_write_summary(true, 501, 0), "root never writes a user's directory");
        assert!(!may_write_summary(true, 0, 501));
        assert!(!may_write_summary(true, 502, 501));
        // An untrusted caller decision writes nothing.
        let dirs = Dirs::new();
        let summary = YaraSummary::new(YaraLoadReport::default(), dirs.fp());
        assert!(!write_summary(dirs.path(), false, &summary).unwrap());
        assert!(!dirs.path().join(SUMMARY_FILE).exists());
    }

    #[cfg(unix)]
    #[test]
    fn summary_not_written_into_directory_writable_by_others() {
        use std::os::unix::fs::PermissionsExt as _;
        let dirs = Dirs::new();
        std::fs::set_permissions(dirs.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let summary = YaraSummary::new(YaraLoadReport::default(), dirs.fp());
        assert!(!write_summary(dirs.path(), true, &summary).unwrap());
        assert!(!dirs.path().join(SUMMARY_FILE).exists());
    }

    #[cfg(unix)]
    #[test]
    fn summary_write_replaces_symlink_without_following() {
        let dirs = Dirs::new();
        let outside = tempfile::tempdir().unwrap();
        let victim = outside.path().join("victim.txt");
        std::fs::write(&victim, "keep me").unwrap();
        std::os::unix::fs::symlink(&victim, dirs.path().join(SUMMARY_FILE)).unwrap();
        dirs.write();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");
        let meta = std::fs::symlink_metadata(dirs.path().join(SUMMARY_FILE)).unwrap();
        assert!(meta.file_type().is_file(), "{meta:?}");
        assert!(read_summary(dirs.path()).is_some());
    }

    #[test]
    fn oversized_summary_is_unreadable() {
        let dirs = Dirs::new();
        let written = dirs.write();
        // Pad a valid summary past the bound: still valid JSON.
        let mut json = serde_json::to_string(&written).unwrap();
        json.push_str(&" ".repeat(usize::try_from(MAX_SUMMARY_BYTES).unwrap()));
        std::fs::write(dirs.path().join(SUMMARY_FILE), &json).unwrap();
        assert_eq!(read_summary(dirs.path()), None);
        assert_eq!(dirs.status(), SummaryStatus::Missing);
        // Unknown format and garbage are unreadable too.
        let mut other = written;
        other.format = 2;
        std::fs::write(dirs.path().join(SUMMARY_FILE), serde_json::to_vec(&other).unwrap()).unwrap();
        assert_eq!(read_summary(dirs.path()), None);
        std::fs::write(dirs.path().join(SUMMARY_FILE), b"{not json").unwrap();
        assert_eq!(read_summary(dirs.path()), None);
    }

    #[cfg(unix)]
    #[test]
    fn summary_at_a_fifo_or_link_is_not_read() {
        let dirs = Dirs::new();
        let written = dirs.write();
        // A link to a valid summary elsewhere is not followed.
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::rename(dirs.path().join(SUMMARY_FILE), elsewhere.path().join(SUMMARY_FILE)).unwrap();
        std::os::unix::fs::symlink(elsewhere.path().join(SUMMARY_FILE), dirs.path().join(SUMMARY_FILE)).unwrap();
        assert_eq!(read_summary(elsewhere.path()), Some(written));
        assert_eq!(read_summary(dirs.path()), None);
        // A FIFO at the name neither hangs nor counts.
        std::fs::remove_file(dirs.path().join(SUMMARY_FILE)).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(dirs.path().join(SUMMARY_FILE))
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(read_summary(dirs.path()), None);
        assert_eq!(dirs.status(), SummaryStatus::Missing);
    }

    #[test]
    fn summary_strings_sanitised_on_display() {
        let dirs = Dirs::new();
        let evil = "yara/\u{1b}[2J\u{1b}]0;owned\u{7}x\u{202e}gpj.yar";
        let report = YaraLoadReport {
            failed_count: 1,
            failed_files: vec![FailedRuleFile {
                path: evil.to_string(),
                error: "error\u{1b}[31m red\u{9b}31m".to_string(),
            }],
            superseded_files: vec![evil.to_string()],
            legacy_files_ignored: vec![evil.to_string()],
            ..YaraLoadReport::default()
        };
        // A forged file, as the owner of the directory could write it.
        let forged = YaraSummary::new(report, dirs.fp());
        std::fs::write(dirs.path().join(SUMMARY_FILE), serde_json::to_vec(&forged).unwrap()).unwrap();
        let read = read_summary(dirs.path()).unwrap();
        let shown = read.report.sanitized();
        let texts = [
            &shown.failed_files[0].path,
            &shown.failed_files[0].error,
            &shown.superseded_files[0],
            &shown.legacy_files_ignored[0],
        ];
        for text in texts {
            assert!(!text.chars().any(char::is_control), "{text:?}");
            assert!(!text.contains('\u{202e}'), "{text:?}");
        }
        assert_eq!(
            shown.failed_files[0].path,
            "yara/\u{fffd}[2J\u{fffd}]0;owned\u{fffd}x\u{fffd}gpj.yar"
        );
        assert_eq!(display_text("plain/path.yar"), "plain/path.yar");
    }
}
