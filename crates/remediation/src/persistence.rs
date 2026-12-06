//! Report-only persistence scan (P010 decision L0-D1).
//!
//! Persistence cleanup used to rewrite crontabs, shell rc files and init
//! scripts as root with path-based reads and writes that follow symbolic
//! links, and removed every line or file that merely contained the detected
//! path. Until the safe remediation rework it only reports what that cleanup
//! would have removed, with the exact file and line, and changes nothing:
//!
//! - every file is reached with a descriptor walk ([`fsat::walk`]) and
//!   opened relative to it without following a link at its own name
//!   ([`fsat::open_file_nofollow`]; `O_NONBLOCK`, so a FIFO cannot hang the
//!   scan);
//! - only a regular file of at most [`MAX_TEXT_LEN`] bytes is read;
//! - nothing is written, renamed, removed, disabled or unloaded.
//!
//! The matching rule is the one the cleanup used (a line that contains the
//! detected path), so the report lists exactly what the cleanup would have
//! removed.

use std::ffi::OsStr;
use std::io::Read;
use std::path::{Path, PathBuf};

use prx_sd_safefs::fsat;

use crate::{PersistenceType, RemediationAction, RemediationResult};

/// What every persistence result says: the entry was found and reported,
/// and nothing was changed.
pub const NOT_CHANGED: &str = "reported, not changed";

/// The error text of every persistence result.
pub const REPORT_ONLY_ERROR: &str =
    "reported, not changed: persistence cleanup is report-only; remove the entry by hand";

/// Largest file the scan reads, in bytes. Larger files are skipped.
pub const MAX_TEXT_LEN: u64 = 1024 * 1024;

/// Longest excerpt of a matching line shown in a finding, in characters.
const MAX_SHOWN_CHARS: usize = 400;

/// What the old cleanup would have removed for one finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WouldRemove {
    /// Line `line` (1-based) of the shared file `file`.
    Line { file: PathBuf, line: usize, text: String },
    /// The whole file `file`; `line` is its first line naming the path.
    File { file: PathBuf, line: usize, text: String },
    /// The macOS login item `name`, whose path is `path`.
    LoginItem { name: String, path: String },
}

/// One persistence entry that names the detected file.
#[derive(Debug, Clone)]
pub struct PersistenceFinding {
    pub persistence_type: PersistenceType,
    pub would_remove: WouldRemove,
}

impl PersistenceFinding {
    /// The finding as one line: "reported, not changed: would remove ...".
    pub fn detail(&self) -> String {
        match &self.would_remove {
            WouldRemove::Line { file, line, text } => format!(
                "{NOT_CHANGED}: would remove line {line} of {}: {}",
                file.display(),
                excerpt(text)
            ),
            WouldRemove::File { file, line, text } => format!(
                "{NOT_CHANGED}: would remove file {} (line {line}: {})",
                file.display(),
                excerpt(text)
            ),
            WouldRemove::LoginItem { name, path } => {
                format!(
                    "{NOT_CHANGED}: would remove login item {} ({})",
                    excerpt(name),
                    excerpt(path)
                )
            }
        }
    }

    /// The finding as a remediation result: a `PersistenceCleaned` action
    /// that did not succeed, because nothing was cleaned.
    pub fn to_result(&self) -> RemediationResult {
        RemediationResult::failure(
            RemediationAction::PersistenceCleaned {
                persistence_type: self.persistence_type.clone(),
                detail: self.detail(),
            },
            REPORT_ONLY_ERROR.to_string(),
        )
    }
}

/// At most [`MAX_SHOWN_CHARS`] characters of `text`.
fn excerpt(text: &str) -> String {
    let mut chars = text.chars();
    let shown: String = chars.by_ref().take(MAX_SHOWN_CHARS).collect();
    if chars.next().is_some() {
        format!("{shown}...")
    } else {
        shown
    }
}

/// Read `path` as text: walked with descriptors, opened without following a
/// link at its name, and only when it is a regular file of at most
/// [`MAX_TEXT_LEN`] bytes. `None` when it is absent or refused.
pub fn read_text(path: &Path) -> Option<String> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return None;
    };
    let dir = walk_dir(parent)?;
    read_in(&dir, name, path)
}

/// The descriptor of the existing directory `dir`, or `None`.
fn walk_dir(dir: &Path) -> Option<fsat::Dir> {
    match fsat::walk(dir, fsat::effective_uid()) {
        Ok(walked) if walked.missing.is_empty() => Some(walked.deepest),
        Ok(_) => None,
        Err(e) => {
            tracing::debug!(dir = %dir.display(), error = ?e, "persistence report: directory not walked");
            None
        }
    }
}

/// Read the entry `name` of `dir` (shown as `shown`) under the rules of
/// [`read_text`].
fn read_in(dir: &fsat::Dir, name: &OsStr, shown: &Path) -> Option<String> {
    let file = match fsat::open_file_nofollow(dir, name) {
        Ok(file) => file,
        Err(fsat::OpenFileError::Missing) => return None,
        Err(fsat::OpenFileError::Symlink) => {
            tracing::warn!(file = %shown.display(), "persistence report: symbolic link not followed, not read");
            return None;
        }
        Err(e) => {
            tracing::debug!(file = %shown.display(), error = %e, "persistence report: not opened");
            return None;
        }
    };
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        tracing::debug!(file = %shown.display(), "persistence report: not a regular file, not read");
        return None;
    }
    if metadata.len() > MAX_TEXT_LEN {
        tracing::warn!(file = %shown.display(), size = metadata.len(), "persistence report: file too large, not read");
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_TEXT_LEN + 1).read_to_end(&mut bytes).ok()?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_TEXT_LEN) {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The lines of `content` that contain `pattern`, numbered from 1.
fn matching_lines<'a>(content: &'a str, pattern: &'a str) -> impl Iterator<Item = (usize, &'a str)> + 'a {
    content
        .lines()
        .enumerate()
        .filter(move |(_, line)| line.contains(pattern))
        .map(|(i, line)| (i.saturating_add(1), line))
}

/// Collects the findings for one detected path.
pub struct Scan<'a> {
    pattern: &'a str,
    findings: Vec<PersistenceFinding>,
}

impl<'a> Scan<'a> {
    /// A scan for entries that name `pattern` (the detected path).
    pub const fn new(pattern: &'a str) -> Self {
        Self {
            pattern,
            findings: Vec::new(),
        }
    }

    /// Lines of the shared file `file` that name the path (the cleanup
    /// removed those lines).
    pub fn lines(&mut self, file: &Path, persistence_type: &PersistenceType) {
        if self.pattern.is_empty() {
            return;
        }
        if let Some(content) = read_text(file) {
            self.push_lines(file, &content, persistence_type);
        }
    }

    /// Lines naming the path in every file of `dir` (the cleanup removed
    /// those lines).
    pub fn lines_in_dir(&mut self, dir: &Path, persistence_type: &PersistenceType) {
        self.each_file_in(
            dir,
            |_| Some(persistence_type.clone()),
            |scan, ptype, file, content| scan.push_lines(file, content, &ptype),
        );
    }

    /// Every file of `dir` for which `select` returns a type and that names
    /// the path (the cleanup removed or disabled the whole file).
    pub fn files_in_dir(&mut self, dir: &Path, select: impl Fn(&OsStr) -> Option<PersistenceType>) {
        self.each_file_in(dir, select, |scan, ptype, file, content| {
            if let Some((line, text)) = matching_lines(content, scan.pattern).next() {
                scan.findings.push(PersistenceFinding {
                    persistence_type: ptype,
                    would_remove: WouldRemove::File {
                        file: file.to_path_buf(),
                        line,
                        text: text.to_string(),
                    },
                });
            }
        });
    }

    /// Add a finding that did not come from a file.
    pub fn push(&mut self, finding: PersistenceFinding) {
        self.findings.push(finding);
    }

    /// The findings, in scan order.
    pub fn finish(self) -> Vec<PersistenceFinding> {
        self.findings
    }

    fn push_lines(&mut self, file: &Path, content: &str, persistence_type: &PersistenceType) {
        for (line, text) in matching_lines(content, self.pattern) {
            self.findings.push(PersistenceFinding {
                persistence_type: persistence_type.clone(),
                would_remove: WouldRemove::Line {
                    file: file.to_path_buf(),
                    line,
                    text: text.to_string(),
                },
            });
        }
    }

    /// Read every entry of `dir` (sorted by name) for which `select`
    /// returns a type, and hand its content to `found`.
    fn each_file_in(
        &mut self,
        dir: &Path,
        select: impl Fn(&OsStr) -> Option<PersistenceType>,
        mut found: impl FnMut(&mut Self, PersistenceType, &Path, &str),
    ) {
        if self.pattern.is_empty() {
            return;
        }
        let Some(held) = walk_dir(dir) else {
            return;
        };
        let mut names = match fsat::list_names(&held) {
            Ok(names) => names,
            Err(e) => {
                tracing::debug!(dir = %dir.display(), error = %e, "persistence report: directory not listed");
                return;
            }
        };
        names.sort();
        for name in &names {
            let Some(ptype) = select(name) else {
                continue;
            };
            let file = dir.join(name);
            if let Some(content) = read_in(&held, name, &file) {
                found(self, ptype, &file, &content);
            }
        }
    }
}

/// Helpers shared by the report tests of the platform modules.
#[cfg(test)]
pub(crate) mod test_support {
    use std::collections::BTreeMap;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};

    /// Content, mode, mtime (seconds, nanoseconds) and link target.
    pub type Facts = (Vec<u8>, u32, i64, i64, Option<PathBuf>);

    pub fn write(path: &Path, content: &str) {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(path, content).expect("write");
    }

    /// [`Facts`] of every entry under `dir`, without following links.
    pub fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Facts> {
        let mut out = BTreeMap::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for entry in std::fs::read_dir(&d).expect("read_dir") {
                let p = entry.expect("entry").path();
                let m = std::fs::symlink_metadata(&p).expect("lstat");
                if m.is_dir() {
                    stack.push(p.clone());
                }
                let content = if m.is_file() {
                    std::fs::read(&p).expect("read")
                } else {
                    Vec::new()
                };
                let link = m
                    .file_type()
                    .is_symlink()
                    .then(|| std::fs::read_link(&p).expect("readlink"));
                #[allow(clippy::useless_conversion)] // u16 on macOS, u32 on Linux
                let mode = u32::from(m.mode());
                out.insert(p, (content, mode, m.mtime(), m.mtime_nsec(), link));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding() -> PersistenceFinding {
        PersistenceFinding {
            persistence_type: PersistenceType::Crontab,
            would_remove: WouldRemove::Line {
                file: PathBuf::from("/etc/crontab"),
                line: 12,
                text: "* * * * * root /opt/evil".to_string(),
            },
        }
    }

    #[test]
    fn result_says_reported_not_changed_and_did_not_succeed() {
        let result = finding().to_result();
        assert!(!result.success);
        assert_eq!(result.error.as_deref(), Some(REPORT_ONLY_ERROR));
        assert!(REPORT_ONLY_ERROR.starts_with(NOT_CHANGED));
        let RemediationAction::PersistenceCleaned {
            persistence_type,
            detail,
        } = result.action
        else {
            panic!("expected PersistenceCleaned");
        };
        assert!(matches!(persistence_type, PersistenceType::Crontab));
        assert_eq!(
            detail,
            "reported, not changed: would remove line 12 of /etc/crontab: * * * * * root /opt/evil"
        );
    }

    #[test]
    fn long_lines_are_cut_in_the_detail() {
        let long = "x".repeat(MAX_SHOWN_CHARS + 50);
        let shown = excerpt(&long);
        assert_eq!(shown.chars().count(), MAX_SHOWN_CHARS + 3);
        assert!(shown.ends_with("..."));
        assert_eq!(excerpt("short"), "short");
    }

    #[test]
    fn oversized_file_is_not_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("big");
        let mut content = "/opt/evil\n".to_string();
        content.push_str(&"#".repeat(usize::try_from(MAX_TEXT_LEN).expect("fits")));
        std::fs::write(&file, &content).expect("write");
        assert!(read_text(&file).is_none());
        let mut scan = Scan::new("/opt/evil");
        scan.lines(&file, &PersistenceType::ShellRc);
        assert!(scan.finish().is_empty());
    }

    #[test]
    fn empty_pattern_reports_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("rc");
        std::fs::write(&file, "anything\n").expect("write");
        let mut scan = Scan::new("");
        scan.lines(&file, &PersistenceType::ShellRc);
        scan.lines_in_dir(dir.path(), &PersistenceType::ShellRc);
        scan.files_in_dir(dir.path(), |_| Some(PersistenceType::ShellRc));
        assert!(scan.finish().is_empty());
    }
}
