//! The one gate for opening the signature database of a data directory
//! (P008 batch 2 design 16.3 and 16.4, Amendment N11).
//!
//! No process opens the LMDB environment of a data directory it does not
//! trust: opening it creates and writes files by path (`data.mdb`,
//! `lock.mdb`, a write transaction), following any link put there, so a
//! planted link or hard link would make the process create or overwrite a
//! file elsewhere. In a trusted directory the database is opened only after
//! the entry check: `signatures/`, `data.mdb` and `lock.mdb` are checked on
//! descriptors, following no link. Every open in a shipped binary goes
//! through [`open_signature_db`].

use std::fmt;
use std::path::Path;

use anyhow::Result;
use prx_sd_signatures::{DbStats, SignatureDatabase};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::datadir::DataDirTrust;

/// Why the signature database of the data directory is not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum HashDbOffReason {
    /// The data directory is not trusted for this process.
    DataDirUntrusted,
    /// The data directory is trusted, but `signatures/`, `data.mdb` or
    /// `lock.mdb` failed the entry check.
    DatabaseUntrusted,
}

/// Whether a scan engine uses the signature database of its data directory.
/// Serialised like `ExclusionState`: `"used"`, or `{"not_used": "<reason>"}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum HashDbState {
    /// The database is opened and looked up (also for an engine without a
    /// data directory).
    #[default]
    Used,
    /// Only the built-in hashes are looked up.
    NotUsed { reason: HashDbOffReason },
}

impl Serialize for HashDbState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        match self {
            Self::Used => serializer.serialize_str("used"),
            Self::NotUsed { reason } => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("not_used", reason)?;
                map.end()
            }
        }
    }
}

/// The wire forms of [`HashDbState`].
#[derive(Deserialize)]
#[serde(untagged)]
enum HashDbStateRepr {
    Word(String),
    NotUsed { not_used: HashDbOffReason },
}

impl<'de> Deserialize<'de> for HashDbState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match HashDbStateRepr::deserialize(deserializer)? {
            HashDbStateRepr::Word(word) if word == "used" => Ok(Self::Used),
            HashDbStateRepr::Word(word) => Err(serde::de::Error::unknown_variant(&word, &["used", "not_used"])),
            HashDbStateRepr::NotUsed { not_used } => Ok(Self::NotUsed { reason: not_used }),
        }
    }
}

/// What the entry check found wrong with an entry of `signatures/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureDbProblem {
    /// A symbolic link.
    Symlink,
    /// `signatures` is not a directory.
    NotADirectory,
    /// `data.mdb` or `lock.mdb` is not a regular file.
    NotARegularFile,
    /// Owned by neither root nor the effective user.
    ForeignOwner { owner: u32 },
    /// Writable by group or others.
    WritableByOthers,
    /// On a file system whose ownership claims are not believed.
    UntrustedMount,
    /// With effective uid 0: the file has other hard links.
    HardLinked,
    /// Windows: a reparse point (link or junction).
    ReparsePoint,
    /// The data directory itself no longer passes the trust decision that
    /// judged it: it is gone, was replaced by another directory, or it or a
    /// directory above it can now be changed by another user (audit F-1; a
    /// daemon reloads on a decision made at its start). Reported for the
    /// entry `""`, but its text names the data directory.
    DataDirChanged,
}

impl SignatureDbProblem {
    /// The problem text of design 16.7, without the owner's uid (the
    /// [`fmt::Display`] form names it: `belongs to uid <owner>`).
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Symlink => "is a symbolic link",
            Self::NotADirectory => "is not a directory",
            Self::NotARegularFile => "is not a regular file",
            Self::ForeignOwner { .. } => "belongs to another user",
            Self::WritableByOthers => "is writable by group or others",
            Self::UntrustedMount => "is on a file system whose ownership is not trusted",
            Self::HardLinked => "has other hard links",
            Self::ReparsePoint => "is a reparse point",
            Self::DataDirChanged => DATA_DIR_CHANGED,
        }
    }
}

/// The text of [`SignatureDbProblem::DataDirChanged`], which stands alone
/// (it is about the data directory, not an entry of `signatures/`).
const DATA_DIR_CHANGED: &str = "the data directory is gone, was replaced, or can now be changed by another user";

impl fmt::Display for SignatureDbProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForeignOwner { owner } => write!(f, "belongs to uid {owner}"),
            other => f.write_str(other.describe()),
        }
    }
}

/// The entry of `signatures/` that failed the check (`""` for the directory
/// itself, `"data.mdb"`, `"lock.mdb"`) and why.
pub type SignatureDbDetail = (&'static str, SignatureDbProblem);

/// `signatures/<entry> <problem>`, as the texts T3, S2 and D2 of design
/// 16.7 name it; for [`SignatureDbProblem::DataDirChanged`] its own text.
pub fn describe_detail((entry, problem): SignatureDbDetail) -> String {
    if problem == SignatureDbProblem::DataDirChanged {
        DATA_DIR_CHANGED.to_string()
    } else {
        format!("signatures/{entry} {problem}")
    }
}

/// An entry check that failed: the entry, its problem, and the owner
/// (`st_uid`) of what failed when it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Failure {
    detail: SignatureDbDetail,
    owner: Option<u32>,
}

impl Failure {
    const fn new(entry: &'static str, problem: SignatureDbProblem, owner: Option<u32>) -> Self {
        Self {
            detail: (entry, problem),
            owner,
        }
    }
}

/// What [`open_signature_db`] decided.
pub enum SignatureDbOpen {
    /// The database, opened after the trust decision and the entry check.
    Opened(SignatureDatabase),
    /// Not opened, and nothing below the data directory was created.
    NotUsed {
        reason: HashDbOffReason,
        /// For [`HashDbOffReason::DatabaseUntrusted`], the entry and its
        /// problem.
        detail: Option<SignatureDbDetail>,
        /// For [`HashDbOffReason::DatabaseUntrusted`], the owner (`st_uid`)
        /// of the entry that failed, when it was read (Unix).
        owner: Option<u32>,
    },
}

impl SignatureDbOpen {
    /// The state a scan engine reports for this outcome.
    pub const fn state(&self) -> HashDbState {
        match self {
            Self::Opened(_) => HashDbState::Used,
            Self::NotUsed { reason, .. } => HashDbState::NotUsed { reason: *reason },
        }
    }
}

impl fmt::Debug for SignatureDbOpen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Opened(_) => f.write_str("Opened"),
            Self::NotUsed { reason, detail, owner } => f
                .debug_struct("NotUsed")
                .field("reason", reason)
                .field("detail", detail)
                .field("owner", owner)
                .finish(),
        }
    }
}

/// Open the signature database of the data directory `trust` judged, the
/// one gate of design 16.4:
///
/// - not trusted: [`SignatureDbOpen::NotUsed`] with
///   [`HashDbOffReason::DataDirUntrusted`]; nothing below the directory is
///   opened, created or inspected;
/// - trusted, and the data directory still passes the decision (audit
///   F-1: it exists, is the directory that was judged, and it and its
///   ancestors pass the rules of design 4.4 again), and `signatures/`,
///   `data.mdb` and `lock.mdb` pass the entry check:
///   [`SignatureDatabase::open`] of `<trusted dir>/signatures`. A missing
///   `signatures/` is created first, mode `0700` whatever the umask (audit
///   F-5);
/// - trusted, and either check fails: `NotUsed` with
///   [`HashDbOffReason::DatabaseUntrusted`] and the entry and problem
///   ([`SignatureDbProblem::DataDirChanged`] for the data directory);
///   nothing is opened or created.
///
/// The check runs at every call, so a reload on an old decision is checked
/// again. An LMDB error, or an entry that cannot be inspected, is an error.
pub fn open_signature_db(trust: &DataDirTrust) -> Result<SignatureDbOpen> {
    let Some(dir) = trust.trusted_dir() else {
        return Ok(SignatureDbOpen::NotUsed {
            reason: HashDbOffReason::DataDirUntrusted,
            detail: None,
            owner: None,
        });
    };
    open_checked(&dir.join("signatures"), Some(trust))
}

/// What [`read_signature_stats`] found.
#[derive(Debug, Clone)]
pub enum SignatureStatsRead {
    /// The statistics of the database, read through a read-only handle;
    /// `None` when there is no database (`signatures/`, `data.mdb` or
    /// `lock.mdb` missing). Nothing was created.
    Read(Option<DbStats>),
    /// Not opened, exactly as [`SignatureDbOpen::NotUsed`].
    NotUsed {
        reason: HashDbOffReason,
        detail: Option<SignatureDbDetail>,
        owner: Option<u32>,
    },
}

/// Whether [`entry_check`] creates a missing `signatures/` of a judged data
/// directory (the read-write open) or leaves it missing (the read-only
/// statistics, which create nothing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Create {
    Missing,
    Nothing,
}

impl SignatureStatsRead {
    /// The state a scan engine built now would report.
    pub const fn state(&self) -> HashDbState {
        match self {
            Self::Read(_) => HashDbState::Used,
            Self::NotUsed { reason, .. } => HashDbState::NotUsed { reason: *reason },
        }
    }
}

/// The statistics of the signature database of the data directory `trust`
/// judged, read without creating or writing anything (P002 batch 1e design
/// 6, contract A6).
///
/// The same gate as [`open_signature_db`] (the trust
/// decision, the re-check of the judged directory, then the entry check of
/// design 16.4; a missing `signatures/` is not created), then
/// [`prx_sd_signatures::read_stats_read_only`] instead of the read-write
/// open.
///
/// The read-only environment must not overlap a read-write open of the same
/// directory in this process (heed refuses the second with other flags):
/// the SDK holds its engine-cache lock across this call.
pub fn read_signature_stats(trust: &DataDirTrust) -> Result<SignatureStatsRead> {
    let Some(dir) = trust.trusted_dir() else {
        return Ok(SignatureStatsRead::NotUsed {
            reason: HashDbOffReason::DataDirUntrusted,
            detail: None,
            owner: None,
        });
    };
    let sig_dir = dir.join("signatures");
    if let Some(failure) = entry_check(&sig_dir, Some(trust), Create::Nothing)? {
        return Ok(SignatureStatsRead::NotUsed {
            reason: HashDbOffReason::DatabaseUntrusted,
            detail: Some(failure.detail),
            owner: failure.owner,
        });
    }
    #[allow(clippy::disallowed_methods)] // the gate's read-only twin (audit F-1): the checks above have passed
    let stats = prx_sd_signatures::read_stats_read_only(&sig_dir)?;
    Ok(SignatureStatsRead::Read(stats))
}

/// The entry check, then the open, for the signature directory `sig_dir` of
/// an engine built without a data directory (library use and tests; every
/// shipped binary builds its engines on a trust decision and goes through
/// [`open_signature_db`]).
pub(crate) fn open_signature_db_without_data_dir(sig_dir: &Path) -> Result<SignatureDbOpen> {
    open_checked(sig_dir, None)
}

/// [`entry_check`] of `sig_dir` (against the decision `judged` when there
/// is one), then the open when it passes.
fn open_checked(sig_dir: &Path, judged: Option<&DataDirTrust>) -> Result<SignatureDbOpen> {
    if let Some(failure) = entry_check(sig_dir, judged, Create::Missing)? {
        return Ok(SignatureDbOpen::NotUsed {
            reason: HashDbOffReason::DatabaseUntrusted,
            detail: Some(failure.detail),
            owner: failure.owner,
        });
    }
    // Normally created by the entry check already; this covers the parents
    // of an engine without a data directory. Mode 0700 whatever the umask
    // (audit F-5); an existing directory is left as it is.
    create_private_dir(sig_dir)?;
    #[allow(clippy::disallowed_methods)] // the one gate (design 16.3): the checks above have passed
    let db = SignatureDatabase::open(sig_dir)?;
    Ok(SignatureDbOpen::Opened(db))
}

/// Create `dir` and its missing parents with mode `0700` (Unix; a umask can
/// only take bits away, so never group or other write), or leave an
/// existing one as it is.
fn create_private_dir(dir: &Path) -> Result<()> {
    use anyhow::Context as _;
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(dir)
        .with_context(|| format!("failed to create {}", dir.display()))
}

/// The LMDB files of a signature directory.
const DB_FILES: [&str; 2] = ["data.mdb", "lock.mdb"];

/// Why an entry with this owner and mode fails the ownership part of the
/// entry check for effective uid `euid`; `None` when it passes. Owner root
/// or `euid`, and not writable by group or others.
#[cfg(unix)]
#[allow(clippy::verbose_bit_mask)] // the group and other write bits, spelled as the design states them
const fn ownership_problem(uid: u32, mode: u32, euid: u32) -> Option<SignatureDbProblem> {
    if uid != 0 && uid != euid {
        Some(SignatureDbProblem::ForeignOwner { owner: uid })
    } else if mode & 0o022 != 0 {
        Some(SignatureDbProblem::WritableByOthers)
    } else {
        None
    }
}

/// Why `data.mdb` or `lock.mdb` with these facts fails the entry check for
/// effective uid `euid`; `None` when it passes. A regular file owned by root
/// or `euid`, not writable by group or others, and with euid 0 exactly one
/// link (A28's rule; for other users the link count is not checked).
#[cfg(unix)]
const fn db_file_problem(
    kind: prx_sd_safefs::fsat::EntryKind,
    uid: u32,
    mode: u32,
    nlink: u64,
    euid: u32,
) -> Option<SignatureDbProblem> {
    use prx_sd_safefs::fsat::EntryKind;
    match kind {
        EntryKind::Symlink => Some(SignatureDbProblem::Symlink),
        EntryKind::RegularFile => match ownership_problem(uid, mode, euid) {
            Some(problem) => Some(problem),
            None if euid == 0 && nlink != 1 => Some(SignatureDbProblem::HardLinked),
            None => None,
        },
        EntryKind::Missing | EntryKind::Directory | EntryKind::Other => Some(SignatureDbProblem::NotARegularFile),
    }
}

/// The entry check of design 16.4 (Unix): the parent of `sig_dir` is walked
/// from `/` with descriptors, then, relative to it and following no link,
/// `signatures` (when present) must be a directory owned by root or the
/// effective user, not writable by group or others, on a trusted mount, and
/// `data.mdb` and `lock.mdb` (when present) must pass [`db_file_problem`].
/// `None` when everything present passes.
#[cfg(unix)]
fn entry_check(sig_dir: &Path, judged: Option<&DataDirTrust>, create: Create) -> Result<Option<Failure>> {
    use anyhow::Context as _;
    use prx_sd_safefs::fsat::{self, EntryKind, OpenError};

    let (Some(parent), Some(name)) = (sig_dir.parent(), sig_dir.file_name()) else {
        anyhow::bail!("signature directory {} has no parent", sig_dir.display());
    };
    let euid = fsat::effective_uid();
    let walked = match fsat::walk(parent, euid) {
        Ok(walked) => walked,
        // The judged directory can no longer be reached safely.
        Err(_) if judged.is_some() => return Ok(Some(Failure::new("", SignatureDbProblem::DataDirChanged, None))),
        Err(e) => anyhow::bail!("cannot check the signature directory {}: {e}", sig_dir.display()),
    };
    match judged {
        Some(trust) => {
            if let Some(failure) = data_dir_changed(&walked, trust, euid) {
                return Ok(Some(failure));
            }
        }
        // Nothing exists to check: the open creates the directories.
        None if !walked.missing.is_empty() => return Ok(None),
        None => {}
    }
    let parent = walked.deepest;
    let inspect = |what: &str, e: std::io::Error| {
        anyhow::Error::new(e).context(format!("cannot inspect {what} of {}", sig_dir.display()))
    };
    let facts = match fsat::entry_facts(&parent, name).map_err(|e| inspect("the signature directory", e))? {
        Some(facts) => facts,
        // Created here, relative to the checked data directory, mode 0700
        // whatever the umask (audit F-5); then checked like any other.
        None if judged.is_some() && create == Create::Missing => {
            fsat::make_dir(&parent, name).map_err(|e| inspect("the new signature directory", e))?;
            fsat::entry_facts(&parent, name)
                .map_err(|e| inspect("the signature directory", e))?
                .ok_or_else(|| anyhow::anyhow!("the new signature directory of {} vanished", sig_dir.display()))?
        }
        None => return Ok(None),
    };
    match facts.kind {
        EntryKind::Directory => {}
        EntryKind::Symlink => return Ok(Some(Failure::new("", SignatureDbProblem::Symlink, Some(facts.uid)))),
        EntryKind::Missing | EntryKind::RegularFile | EntryKind::Other => {
            return Ok(Some(Failure::new(
                "",
                SignatureDbProblem::NotADirectory,
                Some(facts.uid),
            )));
        }
    }
    let sigs = match fsat::open_existing_dir(&parent, name, euid) {
        Ok(dir) => dir,
        // Replaced by a link or another type since the check above.
        Err(OpenError::Changed) => return Ok(Some(Failure::new("", SignatureDbProblem::Symlink, None))),
        Err(OpenError::Io(e)) => return Err(inspect("the signature directory", e)),
    };
    if !sigs.mount_trusted() {
        return Ok(Some(Failure::new(
            "",
            SignatureDbProblem::UntrustedMount,
            Some(sigs.uid()),
        )));
    }
    if let Some(problem) = ownership_problem(sigs.uid(), sigs.mode(), euid) {
        return Ok(Some(Failure::new("", problem, Some(sigs.uid()))));
    }
    for file in DB_FILES {
        let facts = fsat::entry_facts(&sigs, std::ffi::OsStr::new(file))
            .with_context(|| format!("cannot inspect signatures/{file} of {}", sig_dir.display()))?;
        if let Some(facts) = facts
            && let Some(problem) = db_file_problem(facts.kind, facts.uid, facts.mode, facts.nlink, euid)
        {
            return Ok(Some(Failure::new(file, problem, Some(facts.uid))));
        }
    }
    Ok(None)
}

/// Whether the data directory the walk reached no longer passes the
/// decision `trust` (audit F-1): a part of it is missing (it is gone), it
/// is another directory than the one judged (replaced), or it or a
/// directory above it fails the rules of design 4.4 now
/// ([`crate::datadir::data_dir_untrusted_reason`],
/// [`crate::datadir::ancestor_trusted`], as `DataDirTrust::assess` applies
/// them). The failure carries the data directory's owner when it was read.
#[cfg(unix)]
fn data_dir_changed(walked: &prx_sd_safefs::fsat::Walked, trust: &DataDirTrust, euid: u32) -> Option<Failure> {
    use crate::datadir::{ancestor_trusted, data_dir_untrusted_reason};
    let changed = |owner| Some(Failure::new("", SignatureDbProblem::DataDirChanged, owner));
    if !walked.missing.is_empty() {
        return changed(None);
    }
    let dir = walked.deepest.info();
    let replaced = trust
        .identity()
        .is_some_and(|(dev, ino)| (dev, ino) != (dir.id.dev, dir.id.ino));
    let ancestors_fail = walked
        .chain
        .split_last()
        .is_some_and(|(_, ancestors)| ancestors.iter().any(|a| !ancestor_trusted(a.uid, a.mode, euid)));
    if replaced || ancestors_fail || data_dir_untrusted_reason(dir.uid, dir.mode, dir.mount_trusted, euid).is_some() {
        return changed(Some(dir.uid));
    }
    None
}

/// The entry check of design 16.4 (Windows): `signatures`, `data.mdb` and
/// `lock.mdb` must not be reparse points, `signatures` must be a directory
/// and the database files regular files. There is no owner or link-count
/// rule (the profile-based trust of design 4.4).
#[cfg(windows)]
fn entry_check(sig_dir: &Path, _judged: Option<&DataDirTrust>, _create: Create) -> Result<Option<Failure>> {
    use std::os::windows::fs::MetadataExt as _;
    /// `FILE_ATTRIBUTE_REPARSE_POINT`.
    const REPARSE_POINT: u32 = 0x0400;

    // `symlink_metadata` opens with `FILE_FLAG_OPEN_REPARSE_POINT |
    // FILE_FLAG_BACKUP_SEMANTICS`: a reparse point is inspected, never
    // followed.
    let facts = |path: &Path| match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow::Error::new(e).context(format!("cannot inspect {}", path.display()))),
    };
    let Some(meta) = facts(sig_dir)? else {
        return Ok(None);
    };
    if meta.file_attributes() & REPARSE_POINT != 0 {
        return Ok(Some(Failure::new("", SignatureDbProblem::ReparsePoint, None)));
    }
    if !meta.is_dir() {
        return Ok(Some(Failure::new("", SignatureDbProblem::NotADirectory, None)));
    }
    for file in DB_FILES {
        if let Some(meta) = facts(&sig_dir.join(file))? {
            if meta.file_attributes() & REPARSE_POINT != 0 {
                return Ok(Some(Failure::new(file, SignatureDbProblem::ReparsePoint, None)));
            }
            if !meta.is_file() {
                return Ok(Some(Failure::new(file, SignatureDbProblem::NotARegularFile, None)));
            }
        }
    }
    Ok(None)
}

/// The entry check on platforms without the descriptor walk: no symbolic
/// link, the right types.
#[cfg(not(any(unix, windows)))]
fn entry_check(sig_dir: &Path, _judged: Option<&DataDirTrust>, _create: Create) -> Result<Option<Failure>> {
    let facts = |path: &Path| match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow::Error::new(e).context(format!("cannot inspect {}", path.display()))),
    };
    let Some(meta) = facts(sig_dir)? else {
        return Ok(None);
    };
    if meta.file_type().is_symlink() {
        return Ok(Some(Failure::new("", SignatureDbProblem::Symlink, None)));
    }
    if !meta.is_dir() {
        return Ok(Some(Failure::new("", SignatureDbProblem::NotADirectory, None)));
    }
    for file in DB_FILES {
        if let Some(meta) = facts(&sig_dir.join(file))? {
            if meta.file_type().is_symlink() {
                return Ok(Some(Failure::new(file, SignatureDbProblem::Symlink, None)));
            }
            if !meta.is_file() {
                return Ok(Some(Failure::new(file, SignatureDbProblem::NotARegularFile, None)));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
#[path = "sigdb_tests.rs"]
mod sigdb_tests;
