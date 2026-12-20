//! The encrypted vault: add, restore, delete and list (P002 batch 1e design
//! 2.5 to 2.7, 4.1, 14.2 item 6, 14.3, 14.8).
//!
//! On Unix every vault file is reached relative to the vault and metadata
//! directory descriptors held since [`Quarantine::new`], and a file is
//! quarantined from the descriptor of its parent reached by the descriptor
//! walk of `prx_sd_safefs` (module `store`). On other platforms the vault
//! keeps path-based code that is not hardened against junction or
//! reparse-point swaps (module `path_fallback`, design 2.8).

#![deny(clippy::disallowed_methods)]

use std::fmt;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use prx_sd_crypto::{CryptoError, Hasher};
use prx_sd_safefs::FileStamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto_v2::{self, VaultKeys, hex_array};
#[cfg(not(unix))]
use crate::path_fallback::{Area, Source, Store, VaultLock, lock_unavailable};
#[cfg(unix)]
use crate::store::{Area, Source, Store, VaultLock, lock_unavailable};
#[cfg(unix)]
use crate::target;
use crate::target::{RestoreOptions, RestoreReport, RestoreTo};

/// Unique identifier for a quarantined file.
pub type QuarantineId = Uuid;

/// The metadata format this version writes: 3, the crypto-v2 entries of
/// P010 C0 design 4.1 (formats 1 and 2 are the crypto-v1 entries, still
/// read and migrated).
pub const META_FORMAT_VERSION: u32 = 3;

/// The suite of a crypto-v2 entry (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`).
pub const VAULT_SUITE: u16 = prx_sd_crypto::SUITE_ID;

/// Largest metadata file read (design 2.7).
pub const MAX_META_LEN: u64 = 1 << 20;

/// Largest encrypted file read (design 2.7).
pub const MAX_ENCRYPTED_LEN: u64 = 4 << 30;

/// Length of the AES-GCM authentication tag of a crypto-v1 ciphertext.
const TAG_LEN: u64 = crate::legacy_v1::TAG_LEN;

/// Largest source file an add accepts: the largest whose ciphertext a
/// restore reads back ([`MAX_ENCRYPTED_LEN`] minus the tag).
pub const MAX_SOURCE_LEN: u64 = MAX_ENCRYPTED_LEN - TAG_LEN;

const fn format_v1() -> u32 {
    1
}

/// Owner, group, mode and modification time of a file when it was
/// quarantined, from the `fstat` of the descriptor it was read from
/// (design 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceAttributes {
    /// Owner (`st_uid`).
    pub uid: u32,
    /// Group (`st_gid`).
    pub gid: u32,
    /// `st_mode & 0o7777` as found; a restore strips bits, the record does
    /// not.
    pub mode: u32,
    /// Modification time, when it could be read.
    pub mtime: Option<DateTime<Utc>>,
}

/// The crypto section of a format-3 record (P010 C0 design 4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoSection {
    /// The suite; only [`VAULT_SUITE`] (1) is read.
    pub suite: u16,
    /// Plaintext bytes per segment; only 1 MiB is read.
    pub segment_size: u64,
    /// The fresh random salt of the seal that wrote the ciphertext.
    #[serde(with = "hex_array")]
    pub entry_salt: [u8; 32],
}

impl CryptoSection {
    /// The section of a new seal with `entry_salt`.
    pub const fn new(entry_salt: [u8; 32]) -> Self {
        Self {
            suite: VAULT_SUITE,
            segment_size: crypto_v2::SEGMENT_SIZE,
            entry_salt,
        }
    }
}

/// The crypto-v1 parameters a format-3 record carries while its migration
/// is incomplete.
///
/// (P010 C0 design 4.4, 4.5 invariant I2): the legacy `.enc`
/// still exists and this nonce decrypts it. Not bound to the ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigratedFrom {
    /// Format of the record the entry came from: 1 or 2.
    pub format_version: u32,
    /// AES-GCM nonce of the legacy ciphertext.
    #[serde(with = "hex_array")]
    pub nonce: [u8; 12],
}

/// Metadata stored alongside each quarantined file.
///
/// Untrusted data when the vault is not root's: its owner can write it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineMeta {
    /// Original path of the file before quarantine.
    pub original_path: PathBuf,
    /// Name of the detected threat.
    pub threat_name: String,
    /// Timestamp when the file was quarantined.
    pub quarantine_time: DateTime<Utc>,
    /// SHA-256 hash of the original (unencrypted) file contents.
    pub sha256: String,
    /// Size of the original file in bytes.
    pub file_size: u64,
    /// AES-256-GCM nonce of a crypto-v1 entry: required in formats 1 and
    /// 2, absent in format 3 (P010 C0 design 4.4, F-C10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<[u8; 12]>,
    /// Format of this record: 1 for entries written before batch 1e-2 (the
    /// field is absent there), 2 for crypto-v1 entries with owner and mode,
    /// [`META_FORMAT_VERSION`] for new ones. A restore refuses a format
    /// newer than this version knows.
    #[serde(default = "format_v1")]
    pub format_version: u32,
    /// Owner, group, mode and modification time of the original; `None` for
    /// format 1 and on platforms without them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceAttributes>,
    /// Crypto section of a format-3 record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crypto: Option<CryptoSection>,
    /// Legacy parameters of a format-3 record whose migration is
    /// incomplete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migrated_from: Option<MigratedFrom>,
}

/// How the ciphertext of a record is opened, from its format (P010 C0
/// design 4.4, 4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordCrypto {
    /// Formats 1 and 2: AES-256-GCM `<id>.enc` with this nonce.
    V1 { nonce: [u8; 12] },
    /// Format 3: segmented `<id>.e3` with this salt, and while the
    /// migration is incomplete the legacy parameters of `<id>.enc`.
    V3 {
        entry_salt: [u8; 32],
        legacy: Option<MigratedFrom>,
    },
}

/// The ciphertext rules of `meta`, or the format to report as
/// [`crate::RestoreDenied::UnsupportedFormat`]: a format newer than this
/// version, a format-1 or format-2 record without `nonce` or with a
/// `crypto` or `migrated_from` section (no version writes one; audit C2
/// FU-1), a format-3 record
/// with a top-level `nonce`, without `crypto`, with another suite or segment
/// size, or with a `migrated_from` of another format (design 4.4).
pub(crate) fn record_crypto(meta: &QuarantineMeta) -> Result<RecordCrypto, u32> {
    let version = meta.format_version;
    match (version, meta.nonce, meta.crypto) {
        (1 | 2, Some(nonce), None) if meta.migrated_from.is_none() => Ok(RecordCrypto::V1 { nonce }),
        (3, None, Some(crypto))
            if crypto.suite == VAULT_SUITE
                && crypto.segment_size == crypto_v2::SEGMENT_SIZE
                && meta.migrated_from.is_none_or(|m| matches!(m.format_version, 1 | 2)) =>
        {
            Ok(RecordCrypto::V3 {
                entry_salt: crypto.entry_salt,
                legacy: meta.migrated_from,
            })
        }
        _ => Err(version),
    }
}

/// Retries of root's non-blocking lock on a vault it does not own (Lead
/// decision, Amendment C2-MF1).
#[cfg(unix)]
pub(crate) const ROOT_LOCK_RETRIES: u32 = 5;

/// Delay between two of those attempts.
#[cfg(unix)]
pub(crate) const ROOT_LOCK_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(200);

/// Name of the crypto-v1 ciphertext of entry `id`.
pub(crate) fn enc_name(id: QuarantineId) -> String {
    format!("{id}.enc")
}

/// Name of the crypto-v2 ciphertext of entry `id`.
pub(crate) fn e3_name(id: QuarantineId) -> String {
    format!("{id}.e3")
}

/// Name of the record of entry `id` in `meta/`.
pub(crate) fn meta_name(id: QuarantineId) -> String {
    format!("{id}.json")
}

/// Whether `err` is a refused decryption ([`CryptoError::Decrypt`]) or a
/// missing file: the cases in which a restore of an incomplete migration
/// falls back to the legacy ciphertext (design 4.5, state R3).
pub(crate) fn decrypt_failed_or_missing(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<CryptoError>() == Some(&CryptoError::Decrypt)
            || cause
                .downcast_ref::<io::Error>()
                .is_some_and(|io| io.kind() == io::ErrorKind::NotFound)
    })
}

/// Summary statistics for the quarantine vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineStats {
    /// Number of files currently quarantined.
    pub count: usize,
    /// Total size of all original files (before encryption).
    pub total_size: u64,
    /// Encrypted files without metadata (regular `<uuid>.e3` and
    /// `<uuid>.enc` files left by a crash between the two writes of an add,
    /// as removed by [`Quarantine::delete_orphaned_files`]; design 15.4).
    #[serde(default)]
    pub orphaned_files: u64,
    /// Crypto-v1 entries, and migrations that still hold the legacy file
    /// (P010 C0 design 4.5 states R1 to R4); `sd quarantine migrate`
    /// reseals them.
    #[serde(default)]
    pub legacy_entries: u64,
    /// Entries whose ciphertext is missing or does not have the recorded
    /// length (states R6 with an invalid `.e3`, and R8).
    #[serde(default)]
    pub damaged_entries: u64,
}

/// Bounds of a listing of a vault (P008 batch 2b-F2, audit FU-6).
///
/// A vault in a data directory that is not trusted can hold whatever
/// another user planted there, so its read-only listing reads only a
/// bounded part of it: at most [`Self::max_names`] names of each of its two
/// directories (in directory order), at most [`Self::max_entries`]
/// metadata records of those, and at most [`Self::max_meta_len`] bytes of
/// each record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListLimits {
    /// Most names read from the metadata directory, and from the vault
    /// directory for the count of orphaned files.
    pub max_names: usize,
    /// Most metadata records read.
    pub max_entries: usize,
    /// Most bytes read from one metadata record; a larger record is
    /// skipped.
    pub max_meta_len: u64,
}

impl ListLimits {
    /// The bounds of a read-only listing of a vault in a data directory
    /// that is not trusted: 10 000 names per directory, 1 000 records,
    /// 64 KiB per record. At most about 64 MiB is read, whatever the vault
    /// holds. The time is bounded too: [`Quarantine::list_limited`] reads
    /// at most 10 000 names and 1 000 records; [`Quarantine::stats_limited`]
    /// reads the metadata directory twice (for the records, then for the
    /// orphan count) and the vault directory once, so at most 30 000 names,
    /// 1 000 records and 10 000 type checks of vault entries, plus at most
    /// two `statat` lookups per record read (the entry's `.enc` and `.e3`
    /// for the legacy and damaged counts), so 2 000 more. A record the
    /// product writes is well under 64 KiB (a path, a threat name, a hash
    /// and a few numbers).
    pub const UNTRUSTED: Self = Self {
        max_names: 10_000,
        max_entries: 1_000,
        max_meta_len: 64 * 1024,
    };

    /// No bound but [`MAX_META_LEN`] per record: the listing of a vault the
    /// caller trusts.
    pub const NONE: Self = Self {
        max_names: usize::MAX,
        max_entries: usize::MAX,
        max_meta_len: MAX_META_LEN,
    };

    /// The bounds of a listing of the vault of a data directory, from its
    /// trust decision: [`Self::NONE`] when the data directory is trusted,
    /// [`Self::UNTRUSTED`] otherwise. The one choice the CLI and the SDK
    /// make (P008 batch 2b-F2, audit F-3; contract A32).
    #[must_use]
    pub const fn for_data_dir(trusted: bool) -> Self {
        if trusted { Self::NONE } else { Self::UNTRUSTED }
    }
}

/// A listing of a vault under [`ListLimits`].
#[derive(Debug, Clone)]
pub struct VaultListing {
    /// The entries read, newest first.
    pub entries: Vec<(QuarantineId, QuarantineMeta)>,
    /// A bound of the [`ListLimits`] was reached: the vault holds more than
    /// was read.
    pub truncated: bool,
    /// Records that were read but skipped: a link, a FIFO, larger than the
    /// bound, or unparsable.
    pub skipped: u64,
}

/// The stage of an add at which a non-refusal error happened (design 15.5).
///
/// Attached as context so that front ends can map a permission error to the
/// operation that needed it. Recover it with
/// `err.downcast_ref::<AddStage>()`; refusals ([`QuarantineDenied`]) carry
/// no stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddStage {
    /// Walking to the file, opening it or reading it.
    ReadSource,
    /// Writing into the vault (free space, `<id>.enc`, `meta/<id>.json`).
    WriteVault,
    /// Removing the original after the entry was written; the entry was
    /// removed again and nothing was quarantined.
    RemoveOriginal,
}

impl fmt::Display for AddStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ReadSource => "reading the file to quarantine",
            Self::WriteVault => "writing the quarantine vault",
            Self::RemoveOriginal => {
                "removing the original from its directory (the new entry was removed again; nothing was quarantined)"
            }
        })
    }
}

/// Attach `stage` to an add error that is not a refusal.
fn at_stage(stage: AddStage) -> impl FnOnce(anyhow::Error) -> anyhow::Error {
    move |e| {
        if e.downcast_ref::<QuarantineDenied>().is_some() {
            e
        } else {
            e.context(stage)
        }
    }
}

/// Whether `name` in the vault directory is an encrypted entry file: a
/// canonical (lowercase, hyphenated) UUID followed by `.e3` or `.enc`.
fn entry_file_id(name: &str) -> Option<QuarantineId> {
    let stem = name.strip_suffix(".e3").or_else(|| name.strip_suffix(".enc"))?;
    let id = stem.parse::<QuarantineId>().ok()?;
    (id.hyphenated().to_string() == stem).then_some(id)
}

/// An add refused by the vault's own checks (design 7.1). Nothing was
/// written to the vault, and the file was left where it was.
///
/// Returned inside the [`anyhow::Error`] of [`Quarantine::add`] and
/// [`Quarantine::quarantine`]; callers recover it with
/// `err.downcast_ref::<QuarantineDenied>()`. A caller never retries a
/// refused add with another method.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum QuarantineDenied {
    /// The path contains a `..` component.
    ParentDirComponent { path: PathBuf },
    /// The file, or a directory on its path, is a symbolic link that is not
    /// followed: the file itself, a link in a directory that is not trusted,
    /// a dangling link, or a loop.
    Symlink { path: PathBuf },
    /// The file, or a component that must be a directory, is of another
    /// type (a FIFO, a device, a directory, ...).
    NotARegularFile { path: PathBuf },
    /// Running as root, the file has other names, and either its owner does
    /// not own the parent directory or the parent is writable by group or
    /// others (design 2.5 step 4).
    HardLinked { path: PathBuf, links: u64 },
    /// The file at the name changed or was replaced while it was being
    /// quarantined, or is not the one that was scanned (an expected stamp
    /// did not match).
    SourceChanged { path: PathBuf },
    /// Writing the entry would leave the vault's file system below its
    /// free-space floor (design 2.7). `path` is the vault directory.
    VaultFull { path: PathBuf, available: u64, needed: u64 },
    /// The file is larger than this add accepts: at most what a restore can
    /// read back ([`MAX_SOURCE_LEN`]), or less when the caller set
    /// [`AddOptions::max_len`]. `size` is from the opened descriptor, `limit`
    /// the limit that applied; nothing was read.
    SourceTooLarge { path: PathBuf, size: u64, limit: u64 },
    /// Running as root, the vault is not root's (design 15.3), and either it
    /// has no single non-root owner or the file (owner `source_uid`, from the
    /// opened descriptor) is not that owner's. `path` is the vault directory,
    /// `file` the physical path of the file; nothing was read.
    UntrustedVault {
        path: PathBuf,
        file: PathBuf,
        source_uid: u32,
        vault_uid: Option<u32>,
    },
}

impl QuarantineDenied {
    /// The path the refusal is about.
    pub fn path(&self) -> &Path {
        match self {
            Self::ParentDirComponent { path }
            | Self::Symlink { path }
            | Self::NotARegularFile { path }
            | Self::HardLinked { path, .. }
            | Self::SourceChanged { path }
            | Self::VaultFull { path, .. }
            | Self::SourceTooLarge { path, .. }
            | Self::UntrustedVault { path, .. } => path,
        }
    }

    /// A stable name of the refusal class, for logs (design 2.5).
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::ParentDirComponent { .. } => "parent_dir_component",
            Self::Symlink { .. } => "symlink",
            Self::NotARegularFile { .. } => "not_a_regular_file",
            Self::HardLinked { .. } => "hard_linked",
            Self::SourceChanged { .. } => "source_changed",
            Self::VaultFull { .. } => "vault_full",
            Self::SourceTooLarge { .. } => "source_too_large",
            Self::UntrustedVault { .. } => "untrusted_vault",
        }
    }
}

impl fmt::Display for QuarantineDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParentDirComponent { path } => write!(
                f,
                "not quarantined: the path contains a '..' component, which is not allowed: {}",
                path.display()
            ),
            Self::Symlink { path } => write!(
                f,
                "not quarantined: symbolic link not followed (the file itself, or a link in a directory others \
                 can change, dangling or looping): {}",
                path.display()
            ),
            Self::NotARegularFile { path } => write!(f, "not quarantined: not a regular file: {}", path.display()),
            Self::HardLinked { path, links } => write!(
                f,
                "not quarantined: the file has {links} names, and as root a file with other names is moved only \
                 from a directory that its owner alone can write: {}",
                path.display()
            ),
            Self::SourceChanged { path } => write!(
                f,
                "not quarantined: the file changed or was replaced while it was being quarantined, or is not the \
                 one that was scanned; it was left in place: {}",
                path.display()
            ),
            Self::VaultFull {
                path,
                available,
                needed,
            } => write!(
                f,
                "not quarantined: the vault's file system would fall below its free-space floor ({available} bytes \
                 available, {needed} needed): {}",
                path.display()
            ),
            Self::SourceTooLarge { path, size, limit } => write!(
                f,
                "not quarantined: the file is larger than this add accepts ({size} bytes, at most {limit}); it was \
                 left in place: {}",
                path.display()
            ),
            Self::UntrustedVault {
                path,
                file,
                source_uid,
                vault_uid: Some(_),
            } => write!(
                f,
                "not quarantined: as root, the quarantine vault {} is not root's, and this file (owner uid \
                 {source_uid}) is not its owner's; it was left in place: {}",
                path.display(),
                file.display()
            ),
            Self::UntrustedVault {
                path,
                file,
                vault_uid: None,
                ..
            } => write!(
                f,
                "not quarantined: as root, the quarantine vault {} is not root's and has no single owner; it was \
                 left in place: {}",
                path.display(),
                file.display()
            ),
        }
    }
}

impl std::error::Error for QuarantineDenied {}

/// The error for an existing vault key of the wrong length (design 15.4):
/// never regenerated silently, because existing entries would become
/// undecryptable; the text names the recovery step.
pub(crate) fn short_key_error(len: usize, shown: &Path) -> anyhow::Error {
    anyhow::anyhow!(
        "invalid vault key length: expected 32 bytes, got {len}: {}. If the vault holds no entries (`sd \
         quarantine list` is empty), remove this file and the key is created again; otherwise restore it from a \
         backup.",
        shown.display()
    )
}

pub(crate) fn denied(reason: QuarantineDenied) -> anyhow::Error {
    anyhow::Error::new(reason)
}

/// Options for [`Quarantine::add`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AddOptions {
    /// The stamp of the descriptor that was scanned. With it, the add
    /// refuses with [`QuarantineDenied::SourceChanged`] unless both the
    /// opened file and the entry checked before the unlink carry exactly
    /// this stamp (design 14.2 item 6).
    pub expect: Option<FileStamp>,
    /// The largest file this add accepts, below [`MAX_SOURCE_LEN`] (design
    /// 15.2 item 2): callers that act on a scan result or a policy pass the
    /// scan configuration's `max_file_size`. A larger file is
    /// [`QuarantineDenied::SourceTooLarge`] before anything is read.
    pub max_len: Option<u64>,
}

impl AddOptions {
    /// Default options: no expected stamp (an add of whatever regular file
    /// is at the name, design 2.5) and the vault's own size limit.
    pub const fn new() -> Self {
        Self {
            expect: None,
            max_len: None,
        }
    }

    /// Quarantine only the file that carries `stamp`.
    #[must_use]
    pub const fn expect(mut self, stamp: FileStamp) -> Self {
        self.expect = Some(stamp);
        self
    }

    /// Set the expected stamp to `stamp`: with `Some`, quarantine only the
    /// file that carries it; `expect_if(None)` clears a stamp set earlier
    /// with [`Self::expect`], so the add becomes unbound (design 15.3,
    /// accepted deviation). Callers pass `ScanResult::file_stamp` unchanged.
    #[must_use]
    pub const fn expect_if(mut self, stamp: Option<FileStamp>) -> Self {
        self.expect = stamp;
        self
    }

    /// Accept no file larger than `max_len` bytes.
    #[must_use]
    pub const fn max_len(mut self, max_len: u64) -> Self {
        self.max_len = Some(max_len);
        self
    }
}

/// The size limit of an add: the smaller of the caller's `max_len` and the
/// vault's limit (design 15.2 item 2).
pub(crate) const fn effective_limit(max_len: Option<u64>, vault_limit: u64) -> u64 {
    match max_len {
        Some(max) if max < vault_limit => max,
        _ => vault_limit,
    }
}

/// The one buffer of an add (design 15.2 item 1): reserved once, fallibly,
/// for `size` plaintext bytes plus the tag that in-place encryption appends,
/// so the bounded read (at most `size + 1` bytes) and the encryption never
/// grow it. A failed reservation is an error, never an abort.
pub(crate) fn reserve_add_buffer(size: u64, shown: &Path) -> Result<Vec<u8>> {
    let mut buffer = Vec::new();
    let reserved = usize::try_from(size.saturating_add(TAG_LEN))
        .ok()
        .and_then(|len| buffer.try_reserve_exact(len).ok());
    if reserved.is_none() {
        anyhow::bail!(
            "not enough memory to quarantine {size} bytes; the file was left in place: {}",
            shown.display()
        );
    }
    Ok(buffer)
}

#[cfg(test)]
thread_local! {
    /// Bytes the last add on this thread read from its source (design 15.2,
    /// audit 1e-2b-1 round 3 F3-1).
    pub(crate) static LAST_ADD_READ: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// The bounded read of an add (design 2.5 step 5, 15.2): at most `size + 1`
/// bytes from `reader` into `buffer`, which is grown (fallibly) only when it
/// has less capacity than that. A file that grows while it is read is never
/// pulled into memory beyond `size + 1` bytes, and any length other than
/// exactly `size` is [`QuarantineDenied::SourceChanged`] for `shown`.
pub(crate) fn read_opened(mut reader: impl Read, size: u64, shown: &Path, buffer: &mut Vec<u8>) -> Result<()> {
    let too_large = || anyhow::anyhow!("not enough memory to quarantine {size} bytes: {}", shown.display());
    let want = usize::try_from(size.saturating_add(1)).map_err(|_| too_large())?;
    buffer.clear();
    buffer.try_reserve_exact(want).map_err(|_| too_large())?;
    buffer.resize(want, 0);
    let mut filled = 0usize;
    while filled < want {
        let Some(rest) = buffer.get_mut(filled..) else {
            break;
        };
        match reader.read(rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n).min(want),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                buffer.clear();
                return Err(anyhow::Error::new(e).context(format!("failed to read file: {}", shown.display())));
            }
        }
    }
    buffer.truncate(filled);
    if filled as u64 != size {
        tracing::warn!(path = ?shown, "quarantine refused: the file changed size while it was read");
        return Err(denied(QuarantineDenied::SourceChanged {
            path: shown.to_path_buf(),
        }));
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// The entry whose inspection by the statistics fails in tests on this
    /// thread (an error other than "not found" from a `statat`).
    pub(crate) static INSPECT_FAILS_FOR: std::cell::Cell<Option<QuarantineId>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// Effective uid used instead of the real one by the root-add rule
    /// (design 15.3) in tests on this thread, so the rule is driven through
    /// `add` without root.
    pub(crate) static RULE_EUID_OVERRIDE: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// The effective uid the root-add rule and the migration owner check decide
/// for.
#[cfg(unix)]
pub(crate) fn rule_euid() -> u32 {
    #[cfg(test)]
    if let Some(euid) = RULE_EUID_OVERRIDE.with(std::cell::Cell::get) {
        return euid;
    }
    prx_sd_safefs::fsat::effective_uid()
}

/// What a successful add did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AddReport {
    /// The new entry.
    pub id: QuarantineId,
    /// Other names the file still has after its quarantined name was
    /// removed (design 14.3); its content stays reachable through them.
    /// Always 0 on platforms without link counts.
    pub other_links: u64,
    /// SHA-256 digest of the exact bytes read from the opened descriptor and
    /// sealed into the vault.
    pub sha256: [u8; 32],
}

impl AddReport {
    /// Lowercase hexadecimal SHA-256 digest of the quarantined bytes.
    #[must_use]
    pub fn sha256_hex(&self) -> String {
        crypto_v2::to_hex(&self.sha256)
    }
}

/// The free-space floor for a file system of `total` bytes: 5 % of it, at
/// most 1 GiB (design 2.7).
pub(crate) const fn space_floor(total: u64) -> u64 {
    let five_percent = total / 20;
    if five_percent < (1 << 30) {
        five_percent
    } else {
        1 << 30
    }
}

#[cfg(test)]
thread_local! {
    /// Floor used instead of [`space_floor`] by tests on this thread.
    pub(crate) static FLOOR_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// Source size limit used instead of [`MAX_SOURCE_LEN`] by tests on this
    /// thread, so the boundary is tested without gigabyte files.
    pub(crate) static SOURCE_LIMIT_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// The largest source an add accepts ([`MAX_SOURCE_LEN`]).
#[allow(clippy::missing_const_for_fn)] // reads a thread-local under cfg(test)
pub(crate) fn source_limit() -> u64 {
    #[cfg(test)]
    if let Some(limit) = SOURCE_LIMIT_OVERRIDE.with(std::cell::Cell::get) {
        return limit;
    }
    MAX_SOURCE_LEN
}

#[allow(clippy::missing_const_for_fn)] // reads a thread-local under cfg(test)
fn floor_for(total: u64) -> u64 {
    #[cfg(test)]
    if let Some(floor) = FLOOR_OVERRIDE.with(std::cell::Cell::get) {
        return floor;
    }
    space_floor(total)
}

/// Encrypted quarantine vault for malicious files.
///
/// New entries (metadata format 3, P010 C0 design 4) are sealed with the
/// AES-128-GCM of the product suite in 1 MiB segments, under a key derived
/// per entry and seal from the vault key, with the entry's identity, hash,
/// path, owner and mode bound into every segment. Entries of formats 1 and
/// 2 (AES-256-GCM under the vault key) are still restored and are resealed
/// by [`Quarantine::migrate`]. Metadata is stored as JSON sidecar files.
pub struct Quarantine {
    pub(crate) store: Store,
    pub(crate) keys: VaultKeys,
}

impl Quarantine {
    /// Create or open a quarantine vault at the given directory.
    ///
    /// On Unix the directory is walked from `/` with directory descriptors
    /// and its missing components are created one level at a time with mode
    /// `0700`, each verified to be the one this call created; a directory
    /// another process put at a missing name first is used only when it is
    /// on the same device as its parent, owned by the effective user and not
    /// writable by group or others (design 13.4, 14.8). The vault and `meta/`
    /// directories are held open for the life of the value, so every later
    /// read, write and unlink stays in them whatever happens to their paths.
    /// The key is created exclusively with mode `0600`, or read with
    /// `O_NOFOLLOW | O_NONBLOCK` and accepted only when it is a regular file
    /// of exactly 32 bytes. A failed call removes only the directories and
    /// the key it created.
    #[allow(clippy::needless_pass_by_value)] // public signature kept for existing callers
    pub fn new(vault_dir: PathBuf) -> Result<Self> {
        Self::with_store(Store::open(&vault_dir)?)
    }

    fn with_store(store: Store) -> Result<Self> {
        let keys = VaultKeys::derive(store.key())?;
        Ok(Self { store, keys })
    }

    /// Open an existing vault for reading only (P008 batch 2b-F): the
    /// vault directory, `meta/` and the key are opened as [`Self::new`]
    /// opens them, but nothing is created, so listing a vault in a data
    /// directory that is not trusted writes nothing into it. `Ok(None)` when
    /// the vault directory does not exist; an error when it exists without
    /// `meta/` or without a key.
    pub fn open_existing(vault_dir: &Path) -> Result<Option<Self>> {
        Store::open_existing(vault_dir)?.map(Self::with_store).transpose()
    }

    /// Path of the vault directory (physical on Unix, as walked by
    /// [`Self::new`]).
    pub fn vault_dir(&self) -> &Path {
        self.store.path()
    }

    /// Whether this vault can be trusted by the effective user (design 2.7):
    /// always for a non-root process; as root only when the vault and
    /// `meta/` directories are on file systems whose ownership is believed,
    /// owned by root and not writable by group or others, and the key is
    /// owned by root. On platforms without these checks: `false`.
    pub const fn is_trusted(&self) -> bool {
        self.store.trusted()
    }

    /// The vault's single non-root owner (design 15.3): the uid that owns the
    /// vault directory, `meta/` and the key, with both directories writable
    /// by nobody else and on file systems whose ownership is believed; all
    /// from the descriptors and the key's `fstat` of [`Self::new`]. As root
    /// with [`Self::is_trusted`] false, only files owned by this uid are
    /// added. `None` for a vault without such an owner and on platforms
    /// without these checks.
    pub const fn single_owner(&self) -> Option<u32> {
        self.store.single_owner()
    }

    /// Quarantine a file: encrypt it, store metadata, and delete the original.
    ///
    /// Same as [`Self::add`] with default options; returns the new entry's
    /// [`QuarantineId`].
    pub fn quarantine(&self, path: &Path, threat_name: &str) -> Result<QuarantineId> {
        self.add(path, threat_name, AddOptions::new()).map(|report| report.id)
    }

    /// Quarantine a file (design 2.5 with 14.2 item 6 and 14.3).
    ///
    /// `path` is made absolute against the physical current directory
    /// (`prx_sd_safefs::ops::make_absolute`: only leading `..` components are
    /// popped); any other `..` component is refused. On Unix:
    /// 1. the parent is walked from `/` with directory descriptors (a
    ///    symbolic link on the way is followed only in a trusted directory);
    /// 2. the file is opened relative to the walked parent with
    ///    `O_NOFOLLOW | O_NONBLOCK` and must be a regular file; with
    ///    `options.expect`, its stamp must equal the expected one;
    /// 3. a file larger than the effective limit (the smaller of
    ///    `options.max_len` and [`MAX_SOURCE_LEN`]) is refused; as root, a
    ///    file with other names is accepted only when its owner owns the
    ///    parent and the parent is writable by its owner alone; as root, into
    ///    a vault that is not root's, only a file owned by the vault's single
    ///    owner is accepted ([`Self::single_owner`], design 15.3);
    /// 4. the content is read from that descriptor into one buffer reserved
    ///    fallibly for it, encrypted in place, and written
    ///    with exclusive creates relative to the held vault directories,
    ///    unless that would cross the free-space floor;
    /// 5. the name is unlinked only while it still refers to the file that
    ///    was read (with `options.expect`: still carries the expected stamp);
    ///    otherwise the new entry is removed again.
    ///
    /// A refusal is a [`QuarantineDenied`] inside the returned error; the
    /// file is left in place and the vault has no new entry. Nothing ever
    /// falls back to a path-based read, copy or delete. On other platforms
    /// the same steps run with path-based calls (design 2.8).
    pub fn add(&self, path: &Path, threat_name: &str, options: AddOptions) -> Result<AddReport> {
        // A trailing separator or `/.` names a directory (audit 1e-2b-2 F-1).
        if prx_sd_safefs::ops::ends_in_separator(path) {
            return Err(denied(QuarantineDenied::NotARegularFile {
                path: path.to_path_buf(),
            }));
        }
        let original_path = prx_sd_safefs::ops::make_absolute(path)
            .with_context(|| format!("failed to make path absolute: {}", path.display()))
            .map_err(at_stage(AddStage::ReadSource))?;
        if original_path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(denied(QuarantineDenied::ParentDirComponent { path: original_path }));
        }

        let limit = effective_limit(options.max_len, source_limit());
        let source = Source::open(&original_path, options.expect, limit).map_err(at_stage(AddStage::ReadSource))?;
        #[cfg(unix)]
        self.check_root_add(&source)?;
        // From the size of the opened descriptor, before anything is read or
        // allocated; checked again below with the exact lengths.
        self.check_free_space(sealed_or_max(source.size()))
            .map_err(at_stage(AddStage::WriteVault))?;
        let mut buffer = reserve_add_buffer(source.size(), source.path())?;
        source.read_into(&mut buffer).map_err(at_stage(AddStage::ReadSource))?;
        let id = Uuid::new_v4();

        let mut hasher = Hasher::new();
        hasher.update(&buffer);
        let sha256_bytes = hasher.finish().context("failed to hash the file")?;
        let sha256 = crypto_v2::to_hex(&sha256_bytes);
        let file_size = buffer.len() as u64;

        let meta = QuarantineMeta {
            original_path,
            threat_name: threat_name.to_string(),
            quarantine_time: Utc::now(),
            sha256,
            file_size,
            nonce: None,
            format_version: META_FORMAT_VERSION,
            source: source.attributes(),
            crypto: Some(CryptoSection::new(crypto_v2::fresh_salt()?)),
            migrated_from: None,
        };
        let (meta_json, sealed) = self.seal_record(id, &meta)?;

        self.check_free_space(sealed_or_max(file_size).saturating_add(meta_json.len() as u64))
            .map_err(at_stage(AddStage::WriteVault))?;

        // The vault lock covers both creates and the removal of the source,
        // so `clear` or a delete never sees the new `.e3` without its record
        // (P010 C0 design 4.5, Amendment C2-MF1).
        let _lock = self.lock_foreground().map_err(at_stage(AddStage::WriteVault))?;
        // The plaintext buffer is sealed segment by segment straight into the
        // file: one buffer of the file size plus one segment per add.
        let enc = self
            .store
            .create_with(Area::Vault, &e3_name(id), |file| {
                let mut out = file;
                crypto_v2::seal_into(&mut out, &sealed.entry, &sealed.bound, &buffer)
            })
            .map_err(at_stage(AddStage::WriteVault))?;
        drop(buffer);
        let meta_file = match self.store.create(Area::Meta, &meta_name(id), &meta_json) {
            Ok(f) => f,
            Err(e) => {
                self.store.discard(&enc);
                return Err(at_stage(AddStage::WriteVault)(e));
            }
        };
        self.store.sync_dirs();

        let shown = source.path().to_path_buf();
        let other_links = match source.remove(options.expect) {
            Ok(n) => n,
            Err(e) => {
                self.store.discard(&meta_file);
                self.store.discard(&enc);
                self.store.sync_dirs();
                return Err(at_stage(AddStage::RemoveOriginal)(e));
            }
        };

        tracing::info!(id = %id, path = ?shown, threat = threat_name, "file quarantined");
        if other_links > 0 {
            tracing::warn!(
                id = %id,
                path = ?shown,
                other_links,
                "quarantined one name of a file that has other names; its content is still on disk under them"
            );
        }
        Ok(AddReport {
            id,
            other_links,
            sha256: sha256_bytes,
        })
    }

    /// Serialise the format-3 record `meta` of entry `id`, parse it back and
    /// derive from the parsed value the bound metadata and the entry keys
    /// its ciphertext is sealed with (P010 C0 design 4.4, F-C9).
    pub(crate) fn seal_record(&self, id: QuarantineId, meta: &QuarantineMeta) -> Result<(Vec<u8>, SealParams)> {
        let json = serde_json::to_vec_pretty(meta).context("failed to serialize quarantine metadata")?;
        let parsed: QuarantineMeta =
            serde_json::from_slice(&json).context("failed to parse the serialized quarantine metadata")?;
        let salt = parsed
            .crypto
            .map(|c| c.entry_salt)
            .context("format-3 record without crypto section")?;
        let bound = crypto_v2::bound_meta(&id, &parsed)?;
        let entry = self.keys.entry(&id, &salt)?;
        Ok((json, SealParams { bound, entry }))
    }

    /// The root-add rule of design 15.3, on the owner of the opened source.
    #[cfg(unix)]
    fn check_root_add(&self, source: &Source) -> Result<()> {
        let source_uid = source.owner();
        match crate::store::root_add_permitted(rule_euid(), self.store.owner_facts(), source_uid) {
            Ok(()) => Ok(()),
            Err(vault_uid) => {
                tracing::warn!(
                    path = ?source.path(),
                    vault = ?self.store.path(),
                    source_uid,
                    vault_uid,
                    "quarantine refused: as root, the vault is not root's and the file is not its owner's"
                );
                Err(denied(QuarantineDenied::UntrustedVault {
                    path: self.store.path().to_path_buf(),
                    file: source.path().to_path_buf(),
                    source_uid,
                    vault_uid,
                }))
            }
        }
    }

    fn check_free_space(&self, len: u64) -> Result<()> {
        let Some(space) = self.store.free_space()? else {
            return Ok(());
        };
        let floor = floor_for(space.total);
        if space.available.saturating_sub(len) < floor || space.available < len {
            return Err(denied(QuarantineDenied::VaultFull {
                path: self.store.path().to_path_buf(),
                available: space.available,
                needed: len.saturating_add(floor),
            }));
        }
        Ok(())
    }

    /// Restore a quarantined file to the specified path without overwriting.
    ///
    /// Same as [`Self::restore_with_options`] with [`RestoreTo::Path`] and
    /// default options: an existing file at `to` is refused.
    pub fn restore(&self, id: QuarantineId, to: &Path) -> Result<()> {
        self.restore_with_options(id, RestoreTo::Path(to), RestoreOptions::default())
            .map(|_| ())
    }

    /// Restore a quarantined file to its recorded original path or to `to`.
    ///
    /// Decrypts the file and writes it, creating missing parent directories.
    /// The quarantine entry is **not** removed; call [`Self::delete`]
    /// separately if desired. Returns what was written, with the physical
    /// path of the restored file and its owner, group and mode.
    ///
    /// On Unix the metadata is read first (relative to the held vault
    /// directories, with `O_NOFOLLOW | O_NONBLOCK`, as a regular file within
    /// its size cap); an entry written by a newer metadata format is refused
    /// ([`crate::RestoreDenied::UnsupportedFormat`]). The target is then
    /// resolved once, from `/`, one component at a time with directory
    /// descriptors, before anything is decrypted or created; a refusal is a
    /// [`crate::RestoreDenied`] inside the returned error:
    /// - relative paths and paths containing `..` components are rejected;
    /// - a symbolic link on the path is followed only in a directory owned by
    ///   root or the caller, not writable by others, on a file system whose
    ///   ownership is trusted; elsewhere, and when dangling, it is refused,
    ///   with the link's facts;
    /// - the path as requested, every directory the walk opened (by identity)
    ///   and the physical path are checked against the system deny list;
    /// - as root (design 4.3): the original path from a vault that is not
    ///   root's is refused; a root-owned deepest directory that is not sticky
    ///   and world-writable needs `options.root_owned_directory`; an owner
    ///   change to a user who could not read the file before, or on a file
    ///   system whose ownership is not trusted, needs `options.owner_change`;
    ///   a token that does not match the current directory is ignored;
    /// - an existing symbolic link or non-regular file at the target is
    ///   refused, and an existing regular file unless `options.overwrite`.
    ///
    /// Every create, write and rename then acts relative to the directory
    /// descriptors of the walk: missing directories are created with mode
    /// `0700`, the file exclusively with mode `0600`; as root both are then
    /// given the planned owner and group; the file gets its final mode
    /// (design 4.2), the recorded modification time and, on macOS,
    /// `com.apple.quarantine`. A change detected while writing returns
    /// [`crate::RestoreDenied::TargetChanged`] after removing only what this
    /// call created. On other platforms every restore is refused with
    /// [`crate::RestoreDenied::UnsupportedPlatform`] before the metadata is
    /// read.
    pub fn restore_with_options(
        &self,
        id: QuarantineId,
        to: RestoreTo<'_>,
        options: RestoreOptions,
    ) -> Result<RestoreReport> {
        #[cfg(unix)]
        {
            let _lock = self.lock_foreground()?;
            let meta = self.load_meta(id, MAX_META_LEN)?;
            let rules = self.checked_record_crypto(id, &meta)?;
            let (target_path, original) = match to {
                RestoreTo::Original => (meta.original_path.as_path(), true),
                RestoreTo::Path(path) => (path, false),
            };
            let request = target::Request {
                euid: prx_sd_safefs::fsat::effective_uid(),
                deny: crate::deny::deny_list(),
                options,
                original,
                vault_trusted: self.store.trusted(),
                vault_path: self.store.path(),
                record: meta.source,
            };
            let resolved = target::resolve(target_path, &request)?;

            // The whole plaintext, verified against the record's SHA-256,
            // before anything is written to the target.
            let plaintext = self.decrypt_entry(id, &meta, rules)?;

            tracing::debug!(id = %id, to = ?resolved.path(), "restoring from quarantine");
            let report = target::write(resolved, &plaintext)?;
            tracing::info!(id = %id, to = ?report.path, "file restored from quarantine");
            Ok(report)
        }
        #[cfg(not(unix))]
        {
            let _ = (id, options);
            let shown = match to {
                RestoreTo::Path(path) => path,
                RestoreTo::Original => self.store.path(),
            };
            Err(crate::path_fallback::restore_refused(shown))
        }
    }

    /// The checked ciphertext rules of `meta` (entry `id`); a record this
    /// version does not read is [`crate::RestoreDenied::UnsupportedFormat`].
    #[cfg(unix)] // restore is Unix only (design 2.8)
    pub(crate) fn checked_record_crypto(&self, id: QuarantineId, meta: &QuarantineMeta) -> Result<RecordCrypto> {
        record_crypto(meta).map_err(|version| {
            anyhow::Error::new(crate::RestoreDenied::UnsupportedFormat {
                path: self.store.meta_path().join(meta_name(id)),
                version,
            })
        })
    }

    /// The plaintext of entry `id`, fully decrypted and checked against the
    /// record's SHA-256 (P010 C0 design 4.3, 4.5). A format-3 entry whose
    /// migration is incomplete (states R3, R4) is opened from `<id>.e3`
    /// and, when that is missing or does not decrypt, from the legacy
    /// `<id>.enc` with `migrated_from.nonce`.
    #[cfg(unix)] // restore is Unix only (design 2.8)
    pub(crate) fn decrypt_entry(
        &self,
        id: QuarantineId,
        meta: &QuarantineMeta,
        rules: RecordCrypto,
    ) -> Result<Vec<u8>> {
        match rules {
            RecordCrypto::V1 { nonce } => self.decrypt_legacy(id, meta, &nonce),
            RecordCrypto::V3 { entry_salt, legacy } => match (self.decrypt_v3(id, meta, &entry_salt), legacy) {
                (Ok(plaintext), _) => Ok(plaintext),
                (Err(e), Some(from)) if decrypt_failed_or_missing(&e) => {
                    tracing::warn!(
                        id = %id,
                        error = %format!("{e:#}"),
                        "migration incomplete: restoring from the legacy ciphertext"
                    );
                    self.decrypt_legacy(id, meta, &from.nonce)
                }
                (Err(e), _) => Err(e),
            },
        }
    }

    /// The crypto-v1 ciphertext `<id>.enc`, decrypted with `nonce` and
    /// checked against the record's SHA-256.
    #[cfg(unix)] // restore is Unix only (design 2.8)
    pub(crate) fn decrypt_legacy(&self, id: QuarantineId, meta: &QuarantineMeta, nonce: &[u8; 12]) -> Result<Vec<u8>> {
        let cap = meta.file_size.saturating_add(TAG_LEN).min(MAX_ENCRYPTED_LEN);
        // One buffer, decrypted in place (design 15.2 item 1).
        let data = self.store.read(Area::Vault, &enc_name(id), cap)?;
        crate::legacy_v1::decrypt(self.store.key(), nonce, data, &meta.sha256)
    }

    /// The crypto-v2 ciphertext `<id>.e3` under the reader rules of design
    /// 4.3, with the bound metadata built from `meta` as parsed.
    #[cfg(unix)] // restore is Unix only (design 2.8)
    pub(crate) fn decrypt_v3(&self, id: QuarantineId, meta: &QuarantineMeta, entry_salt: &[u8; 32]) -> Result<Vec<u8>> {
        let Some(opened) = self.store.open_regular(Area::Vault, &e3_name(id))? else {
            return Err(
                anyhow::Error::new(io::Error::from(io::ErrorKind::NotFound)).context(format!(
                    "vault file not found: {}",
                    self.store.path().join(e3_name(id)).display()
                )),
            );
        };
        self.open_v3_from(id, meta, entry_salt, &opened.file, opened.len)
    }

    /// Open a crypto-v2 ciphertext read from `file` of `len` bytes.
    pub(crate) fn open_v3_from(
        &self,
        id: QuarantineId,
        meta: &QuarantineMeta,
        entry_salt: &[u8; 32],
        file: impl Read,
        len: u64,
    ) -> Result<Vec<u8>> {
        if meta.file_size > MAX_SOURCE_LEN {
            anyhow::bail!(
                "vault entry is larger than allowed ({} bytes, at most {MAX_SOURCE_LEN})",
                meta.file_size
            );
        }
        let sha256 = crypto_v2::parse_hex::<32>(&meta.sha256).context("vault record has no valid SHA-256")?;
        let bound = crypto_v2::bound_meta(&id, meta)?;
        let entry = self.keys.entry(&id, entry_salt)?;
        crypto_v2::open_from(file, len, &entry, &bound, meta.file_size, &sha256)
    }

    /// The vault lock for a foreground operation (P010 C0 design 4.5,
    /// F-C8): `None`, with a warning, when the file system has no lock.
    pub(crate) fn lock_foreground(&self) -> Result<Option<VaultLock>> {
        match self.lock() {
            Ok(lock) => Ok(Some(lock)),
            Err(e) if lock_unavailable(&e) => {
                tracing::warn!(
                    vault = ?self.store.path(),
                    error = %e,
                    "vault lock unavailable on this file system; proceeding without it"
                );
                Ok(None)
            }
            Err(e) => {
                Err(anyhow::Error::new(e).context(format!("failed to lock vault: {}", self.store.path().display())))
            }
        }
    }

    /// The vault lock; under `cfg(test)` a thread-local seam reports it
    /// unavailable. Root acting on a vault it does not trust (one it does
    /// not own) takes it without waiting, retried [`ROOT_LOCK_RETRIES`]
    /// times [`ROOT_LOCK_RETRY_DELAY`] apart, so the vault's owner cannot
    /// stall a root thread; when the retries run out the error is of kind
    /// [`io::ErrorKind::WouldBlock`] (P010 C0 design 4.5, Amendment C2-MF1).
    pub(crate) fn lock(&self) -> io::Result<VaultLock> {
        #[cfg(test)]
        if LOCK_UNAVAILABLE.with(std::cell::Cell::get) {
            return Err(unavailable_for_test());
        }
        #[cfg(unix)]
        if self.root_on_foreign_vault() {
            return self.lock_bounded();
        }
        self.store.lock()
    }

    /// The vault lock without waiting: the bounded non-blocking retry of
    /// [`Self::lock`] whoever the caller is ([`io::ErrorKind::WouldBlock`]
    /// when it runs out). Used by the root service's background migration.
    /// On platforms without the non-blocking lock it waits like
    /// [`Self::lock`].
    pub(crate) fn lock_without_waiting(&self) -> io::Result<VaultLock> {
        #[cfg(test)]
        if LOCK_UNAVAILABLE.with(std::cell::Cell::get) {
            return Err(unavailable_for_test());
        }
        self.lock_bounded()
    }

    /// The non-blocking lock is not available here: wait like
    /// [`Self::lock`].
    #[cfg(not(unix))]
    fn lock_bounded(&self) -> io::Result<VaultLock> {
        self.store.lock()
    }

    /// Whether this process acts as root on a vault root does not trust.
    #[cfg(unix)]
    fn root_on_foreign_vault(&self) -> bool {
        let facts = self.store.owner_facts();
        rule_euid() == 0 && !crate::store::vault_trusted(0, &facts.vault, &facts.meta, facts.key_uid)
    }

    /// The non-blocking lock with its bounded retry.
    #[cfg(unix)]
    fn lock_bounded(&self) -> io::Result<VaultLock> {
        let mut retries = 0u32;
        loop {
            match self.store.try_lock() {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && retries < ROOT_LOCK_RETRIES => {
                    retries += 1;
                    std::thread::sleep(ROOT_LOCK_RETRY_DELAY);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        format!(
                            "the vault is busy: another process holds its lock (tried {} times)",
                            ROOT_LOCK_RETRIES + 1
                        ),
                    ));
                }
                other => return other,
            }
        }
    }

    /// Permanently delete a quarantined file and its metadata.
    ///
    /// `<id>.e3`, `<id>.enc`, `meta/<id>.json` and `meta/<id>.json.migrate`
    /// are unlinked relative to the held vault directories under the vault
    /// lock (P010 C0 design 4.5, F-C8), so a delete cannot race a migration
    /// that would bring the entry back; a name that does not exist is not an
    /// error.
    pub fn delete(&self, id: QuarantineId) -> Result<()> {
        let _lock = self.lock_foreground()?;
        self.store.remove(Area::Vault, &e3_name(id))?;
        self.store.remove(Area::Vault, &enc_name(id))?;
        self.store.remove(Area::Meta, &meta_name(id))?;
        self.store.remove(Area::Meta, &format!("{}.migrate", meta_name(id)))?;
        tracing::info!(id = %id, "quarantine entry deleted");
        Ok(())
    }

    /// List all quarantined files and their metadata, newest first.
    ///
    /// Names are read through the held metadata directory; an entry whose
    /// metadata cannot be read (a link, a FIFO, oversized, unparsable) is
    /// skipped with a warning.
    pub fn list(&self) -> Result<Vec<(QuarantineId, QuarantineMeta)>> {
        Ok(self.list_limited(ListLimits::NONE)?.entries)
    }

    /// [`Self::list`] within `limits` (audit FU-6): at most
    /// `limits.max_names` names of the metadata directory are read, and of
    /// the metadata records among them (`<uuid>.json`) at most
    /// `limits.max_entries`, each up to `limits.max_meta_len` bytes. The
    /// entries are those read, newest first.
    pub fn list_limited(&self, limits: ListLimits) -> Result<VaultListing> {
        let (names, mut truncated) = self.store.names(Area::Meta, limits.max_names)?;
        let mut entries = Vec::new();
        let mut read = 0usize;
        let mut skipped = 0u64;
        for name in names {
            let Some(stem) = name.strip_suffix(".json") else {
                continue;
            };
            let Ok(id) = stem.parse::<QuarantineId>() else {
                continue;
            };
            if read >= limits.max_entries {
                truncated = true;
                break;
            }
            read += 1;
            match self.load_meta(id, limits.max_meta_len) {
                Ok(meta) => entries.push((id, meta)),
                Err(e) => {
                    skipped += 1;
                    tracing::warn!(id = %id, error = %format!("{e:#}"), "failed to load quarantine metadata");
                }
            }
        }
        entries.sort_by_key(|e| std::cmp::Reverse(e.1.quarantine_time));
        Ok(VaultListing {
            entries,
            truncated,
            skipped,
        })
    }

    /// Get summary statistics for the quarantine vault.
    pub fn stats(&self) -> Result<QuarantineStats> {
        Ok(self.stats_limited(ListLimits::NONE)?.0)
    }

    /// [`Self::stats`] within `limits` (audit FU-6), with the listing it
    /// counted. The listing is truncated when either directory holds more
    /// names than `limits.max_names`; orphaned files are then counted only
    /// among the names read, and not at all when the metadata directory
    /// holds more (an entry file whose record was not read is not an
    /// orphan).
    pub fn stats_limited(&self, limits: ListLimits) -> Result<(QuarantineStats, VaultListing)> {
        let mut listing = self.list_limited(limits)?;
        let (orphans, more) = self.orphans_within(limits)?;
        listing.truncated |= more;
        let mut legacy_entries = 0u64;
        let mut damaged_entries = 0u64;
        for (id, meta) in &listing.entries {
            // An entry whose files cannot be inspected counts as damaged; it
            // never fails the statistics of the whole vault (audit C2 SF-2).
            let health = self.entry_health(*id, meta).unwrap_or_else(|e| {
                tracing::warn!(id = %id, error = %format!("{e:#}"), "quarantine entry cannot be inspected");
                EntryHealth::Damaged
            });
            match health {
                EntryHealth::Legacy => legacy_entries += 1,
                EntryHealth::Damaged => damaged_entries += 1,
                EntryHealth::Current | EntryHealth::Unsupported => {}
            }
        }
        let stats = QuarantineStats {
            count: listing.entries.len(),
            total_size: listing
                .entries
                .iter()
                .fold(0u64, |sum, (_, m)| sum.saturating_add(m.file_size)),
            orphaned_files: orphans.len() as u64,
            legacy_entries,
            damaged_entries,
        };
        Ok((stats, listing))
    }

    /// The state of entry `id` for the statistics (P010 C0 design 4.5,
    /// recovery table), from its record and at most two `statat` calls;
    /// nothing is decrypted, so an `.e3` of the recorded length counts as
    /// current.
    fn entry_health(&self, id: QuarantineId, meta: &QuarantineMeta) -> Result<EntryHealth> {
        #[cfg(test)]
        if INSPECT_FAILS_FOR.with(std::cell::Cell::get) == Some(id) {
            anyhow::bail!("inspection of entry {id} failed (test seam)");
        }
        let Ok(rules) = record_crypto(meta) else {
            return Ok(EntryHealth::Unsupported);
        };
        let enc = self.store.regular_len(Area::Vault, &enc_name(id))?.is_some();
        Ok(match rules {
            RecordCrypto::V1 { .. } | RecordCrypto::V3 { legacy: Some(_), .. } if enc => EntryHealth::Legacy,
            RecordCrypto::V1 { .. } => EntryHealth::Damaged,
            RecordCrypto::V3 { .. } => {
                let e3 = self.store.regular_len(Area::Vault, &e3_name(id))?;
                if e3.is_some() && e3 == crypto_v2::sealed_len(meta.file_size) {
                    EntryHealth::Current
                } else {
                    EntryHealth::Damaged
                }
            }
        })
    }

    /// Encrypted entry files without metadata (design 15.4): regular files
    /// in the vault directory, read and inspected through its descriptor,
    /// whose name is a canonical UUID followed by `.e3` or `.enc` and that
    /// have no `meta/<uuid>.json` (P010 C0 design 4.5 state R9). An id with
    /// both files is listed once. Left by a crash between the two writes of an add;
    /// nothing removes them automatically. Exactly what
    /// [`Self::delete_orphaned_files`] removes (a link or a directory with
    /// such a name is neither counted nor removed; audit 1e-3 F-4).
    pub fn orphaned_files(&self) -> Result<Vec<QuarantineId>> {
        let mut ids: Vec<QuarantineId> = self
            .orphans_within(ListLimits::NONE)?
            .0
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        ids.dedup();
        Ok(ids)
    }

    /// [`Self::orphaned_files`] among the first `limits.max_names` names of
    /// each directory, and whether either holds more. Nothing is counted
    /// when the metadata directory holds more.
    fn orphans_within(&self, limits: ListLimits) -> Result<(Vec<(QuarantineId, String)>, bool)> {
        let (meta, meta_more) = self.store.names(Area::Meta, limits.max_names)?;
        if meta_more {
            return Ok((Vec::new(), true));
        }
        let with_meta: std::collections::HashSet<String> = meta.into_iter().collect();
        let (vault, vault_more) = self.store.names(Area::Vault, limits.max_names)?;
        let mut orphans = Vec::new();
        for name in vault {
            let Some(id) = entry_file_id(&name) else {
                continue;
            };
            if !with_meta.contains(&meta_name(id)) && self.store.is_regular(Area::Vault, &name)? {
                orphans.push((id, name));
            }
        }
        orphans.sort_unstable();
        Ok((orphans, vault_more))
    }

    /// Remove the encrypted entry files without metadata (design 15.4), each
    /// relative to the held vault directory, under the vault lock, and only
    /// while its name is a regular file and the entry still has no record
    /// (a link or another type is left). Returns how many were removed.
    pub fn delete_orphaned_files(&self) -> Result<u64> {
        let mut removed = 0u64;
        for (id, name) in self.orphans_within(ListLimits::NONE)?.0 {
            let _lock = self.lock_foreground()?;
            if self.store.regular_len(Area::Meta, &meta_name(id))?.is_some() {
                continue;
            }
            if self.store.remove_regular(Area::Vault, &name)? {
                tracing::info!(id = %id, file = name, "orphaned quarantine file removed");
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Load metadata for a specific quarantine ID, at most `cap` bytes.
    pub(crate) fn load_meta(&self, id: QuarantineId, cap: u64) -> Result<QuarantineMeta> {
        let name = meta_name(id);
        let data = self.store.read(Area::Meta, &name, cap)?;
        serde_json::from_slice(&data).with_context(|| {
            format!(
                "failed to parse quarantine metadata: {}",
                self.store.meta_path().join(&name).display()
            )
        })
    }
}

/// The bound metadata and entry keys of one seal
/// ([`Quarantine::seal_record`]).
pub(crate) struct SealParams {
    pub(crate) bound: Vec<u8>,
    pub(crate) entry: crypto_v2::EntryKeys,
}

/// The state of an entry for [`QuarantineStats`].
enum EntryHealth {
    /// A crypto-v2 entry whose ciphertext has the recorded length.
    Current,
    /// A crypto-v1 entry, or a migration that still holds the legacy file.
    Legacy,
    /// The ciphertext the record needs is missing or of another length.
    Damaged,
    /// A record this version does not read.
    Unsupported,
}

/// Length of the sealed file of `file_size` bytes, saturated.
fn sealed_or_max(file_size: u64) -> u64 {
    crypto_v2::sealed_len(file_size).unwrap_or(u64::MAX)
}

#[cfg(test)]
thread_local! {
    /// Makes the vault lock unavailable for operations on this thread, as
    /// on a file system without `flock` (design 4.5).
    pub(crate) static LOCK_UNAVAILABLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The error a file system without locks gives.
#[cfg(test)]
fn unavailable_for_test() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(rustix::io::Errno::NOLCK.raw_os_error())
    }
    #[cfg(not(unix))]
    {
        io::Error::from(io::ErrorKind::Unsupported)
    }
}

#[cfg(test)]
#[cfg(unix)]
#[path = "vault_tests.rs"]
mod tests;
