//! B0 default protection surfaces (P000 B0 design 6.2, A34): what the trust
//! index says about a program.
//!
//! This batch (B0-L1) reads the local trust store directly. The service's
//! agent socket (B0-L7) takes over `trust_explain` and `trust_list` and adds
//! `trust_allow`, `trust_revoke`, the prompts and recovery; the types here
//! stay. Paths and package names in these types are untrusted text: front
//! ends sanitise them before display.

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use prx_sd_trust::explain::{self, Explanation};
use prx_sd_trust::index::{ActiveAllowlist, TrustIndex};
use prx_sd_trust::pattern::Homes;
use prx_sd_trust::{ObjectSets, Origin, Provenance, StoreError, TrustClass, TrustReason, TrustStore};
use serde::{Deserialize, Serialize};

use crate::error::{Operation, SdkError};
use crate::privilege::{self, Privilege};
use crate::{Sdk, blocking};

/// Most entries [`Sdk::trust_list`] returns.
pub const TRUST_LIST_MAX: usize = 10_000;

/// The trust class of a program (design 1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TrustClassView {
    Platform,
    PackageVerified,
    PackageScript,
    Notarized,
    SignedAllowlist,
    Learned,
    UserAllowed,
    Untrusted,
}

impl From<TrustClass> for TrustClassView {
    fn from(class: TrustClass) -> Self {
        match class {
            TrustClass::Platform => Self::Platform,
            TrustClass::PackageVerified => Self::PackageVerified,
            TrustClass::PackageScript => Self::PackageScript,
            TrustClass::Notarized => Self::Notarized,
            TrustClass::SignedAllowlist => Self::SignedAllowlist,
            TrustClass::Learned => Self::Learned,
            TrustClass::UserAllowed => Self::UserAllowed,
            // `Untrusted`, and any class a later layout adds until it is
            // mapped here (fail-safe).
            _ => Self::Untrusted,
        }
    }
}

/// Where a program came from (design 1.3), reduced for display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum OriginView {
    /// Downloaded; the URL is reduced to the host.
    Download {
        host: Option<String>,
    },
    PackageManager {
        manager: String,
        package: String,
        version: String,
    },
    AppStore {
        store: String,
    },
    RemovableMedia {
        fs_uuid: String,
    },
    LocalBuild,
    Extracted,
    NetworkPipe,
    /// Present at the first-run baseline.
    Baseline {
        baseline_id: u32,
    },
    Unknown,
    /// Written inside its folder by a trusted application's own updater.
    SelfUpdate,
}

impl From<&Origin> for OriginView {
    fn from(origin: &Origin) -> Self {
        match origin {
            Origin::Download { host, .. } => Self::Download {
                host: host.as_ref().map(|h| h.as_str().to_owned()),
            },
            Origin::PackageManager {
                manager,
                package,
                version,
            } => Self::PackageManager {
                manager: manager.as_str().to_owned(),
                package: package.as_str().to_owned(),
                version: version.as_str().to_owned(),
            },
            Origin::AppStore { store } => Self::AppStore {
                store: store.as_str().to_owned(),
            },
            Origin::RemovableMedia { fs_uuid } => Self::RemovableMedia {
                fs_uuid: fs_uuid.as_str().to_owned(),
            },
            Origin::LocalBuild { .. } => Self::LocalBuild,
            Origin::Extracted { .. } => Self::Extracted,
            Origin::NetworkPipe { .. } => Self::NetworkPipe,
            Origin::Baseline { baseline_id } => Self::Baseline {
                baseline_id: *baseline_id,
            },
            Origin::SelfUpdate { .. } => Self::SelfUpdate,
            _ => Self::Unknown,
        }
    }
}

/// The stable code of a reason, for the front end's catalogue.
const fn reason_code(reason: TrustReason) -> &'static str {
    match reason {
        TrustReason::Platform => "platform",
        TrustReason::PackageVerified => "package_verified",
        TrustReason::PackageScript => "package_script",
        TrustReason::Notarized => "notarized",
        TrustReason::SignedAllowlist => "signed_allowlist",
        TrustReason::Learned | TrustReason::SelfUpdate => "learned",
        TrustReason::UserAllowed => "user_allowed",
        TrustReason::Modified => "modified",
        TrustReason::BaselineDetected => "baseline_detected",
        TrustReason::Revoked => "revoked",
        // `Untrusted`, and any reason a later layout adds until it is
        // mapped here (fail-safe).
        _ => "untrusted",
    }
}

const fn time_of(ms: i64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp_millis(ms)
}

/// What the trust index says about one path (`sd trust explain`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TrustExplanation {
    pub class: TrustClassView,
    /// Stable reason code (`package_verified`, `modified`, ...).
    pub reason: String,
    pub origin: OriginView,
    /// `None` when the index has no record of the identity.
    pub first_seen: Option<DateTime<Utc>>,
    /// Object sets the path is in.
    pub sets: Vec<String>,
    /// SHA-256 recorded with the identity, hex.
    pub sha256: Option<String>,
    /// Identity bits of a trusted identity (`INTERP`, `SHELL`, ...).
    pub identity_bits: Vec<String>,
    /// Uids whose `user-allowed` grant the caller may see (its own, root's).
    pub granted_by: Vec<u32>,
    /// The index holds nothing for this file: no trust index exists yet
    /// (the baseline has not run), or the file's filesystem is not in the
    /// calibrated filesystem table.
    pub index_missing: bool,
}

/// One identity in the trust index (`sd trust list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TrustEntry {
    /// The path the identity was first seen at (sanitised, untrusted text).
    pub first_path: String,
    pub class: TrustClassView,
    pub reason: String,
    pub sha256: Option<String>,
    pub first_seen: Option<DateTime<Utc>>,
    /// For a `user-allowed` grant: the granting uid.
    pub granted_by: Option<u32>,
}

/// Which entries [`Sdk::trust_list`] returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TrustFilter {
    pub class: Option<TrustClassView>,
    /// At most this many, capped at [`TRUST_LIST_MAX`].
    pub limit: usize,
}

impl Default for TrustFilter {
    fn default() -> Self {
        Self {
            class: None,
            limit: 1000,
        }
    }
}

impl TrustFilter {
    /// Entries of one class.
    #[must_use]
    pub const fn with_class(mut self, class: TrustClassView) -> Self {
        self.class = Some(class);
        self
    }

    /// At most `limit` entries.
    #[must_use]
    pub const fn with_limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }
}

fn store_error(err: &StoreError, dir: &Path) -> SdkError {
    if err.io_kind() == Some(std::io::ErrorKind::PermissionDenied) {
        SdkError::permission(Operation::ReadDataDir, Some(dir))
    } else {
        SdkError::Corrupt {
            what: "trust store",
            detail: err.to_string(),
        }
    }
}

fn caller_uid() -> u32 {
    match privilege::current() {
        Privilege::User { uid } => uid,
        // Root, and platforms without uids.
        _ => 0,
    }
}

/// The home directory of `uid` from the passwd database (NSS).
#[cfg(unix)]
fn home_of(uid: u32) -> Option<PathBuf> {
    nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
        .ok()
        .flatten()
        .map(|u| u.dir)
}

#[cfg(not(unix))]
const fn home_of(_uid: u32) -> Option<PathBuf> {
    None
}

fn open_store(data_dir: &Path) -> Result<Option<(TrustStore, PathBuf)>, SdkError> {
    let dir = explain::store_dir(data_dir);
    if !dir.is_dir() {
        return Ok(None);
    }
    TrustStore::open(&dir)
        .map(|s| Some((s, dir.clone())))
        .map_err(|e| store_error(&e, &dir))
}

fn view_of(e: &Explanation) -> TrustExplanation {
    let p: Option<&Provenance> = e.provenance.as_ref();
    TrustExplanation {
        class: e.class.into(),
        reason: reason_code(e.reason).to_owned(),
        origin: p.map_or(OriginView::Unknown, |p| OriginView::from(&p.origin)),
        first_seen: p.and_then(|p| time_of(p.first_seen_ms)),
        sets: e.sets.iter().map(|s| (*s).to_owned()).collect(),
        sha256: p.and_then(|p| p.sha256).map(|s| s.to_hex()),
        identity_bits: e.bits.iter().map(|s| (*s).to_owned()).collect(),
        granted_by: e.grants.iter().map(|(uid, _)| *uid).collect(),
        index_missing: false,
    }
}

/// The explanation of a file the index cannot hold: `untrusted`.
fn not_indexed(sets: &ObjectSets, path: &Path) -> TrustExplanation {
    TrustExplanation {
        class: TrustClassView::Untrusted,
        reason: reason_code(TrustReason::Untrusted).to_owned(),
        origin: OriginView::Unknown,
        first_seen: None,
        sets: sets.sets_of(path).names().iter().map(|s| (*s).to_owned()).collect(),
        sha256: None,
        identity_bits: Vec::new(),
        granted_by: Vec::new(),
        index_missing: true,
    }
}

impl Sdk {
    /// What the trust index says about `path` for the calling user: class,
    /// reason, origin, first-seen time and the object sets it is in. The
    /// file is opened for reading, so a caller learns nothing about files it
    /// cannot read; grants of other users are not shown (S5). An identity
    /// the index does not hold is `untrusted`.
    pub async fn trust_explain(&self, path: &Path) -> Result<TrustExplanation, SdkError> {
        if !path.is_absolute() {
            return Err(SdkError::invalid("path", "not an absolute path"));
        }
        let path = path.to_path_buf();
        let data_dir = self.data_dir();
        blocking(move || {
            let sets = ObjectSets::compiled(&Homes::system());
            let Some((store, dir)) = open_store(&data_dir)? else {
                std::fs::File::open(&path).map_err(|e| SdkError::io("open", e, Operation::ReadFile, Some(&path)))?;
                return Ok(not_indexed(&sets, &path));
            };
            // The signed allowlist is honoured only from a verified set; the
            // set loader arrives with the update kind (P007), so none is
            // active here and `signed-allowlist` reads as `untrusted`.
            match explain::explain(&store, &sets, ActiveAllowlist::default(), &path, caller_uid()) {
                Ok(e) => Ok(view_of(&e)),
                Err(prx_sd_trust::index::IndexError::Io(e)) => {
                    Err(SdkError::io("open", e, Operation::ReadFile, Some(&path)))
                }
                // The saved filesystem table is from another boot: nothing
                // can be keyed until the service calibrates again. The
                // filesystem is not in the calibrated table, holds no trust
                // (`FS_NOTRUST`) or has no stable identity: no key, so nothing
                // is indexed for the file.
                Err(
                    prx_sd_trust::index::IndexError::Store(prx_sd_trust::StoreError::FsTableOtherBoot)
                    | prx_sd_trust::index::IndexError::Key(
                        prx_sd_trust::KeyError::UnknownFilesystem
                        | prx_sd_trust::KeyError::NoTrust
                        | prx_sd_trust::KeyError::NoStableIdentity,
                    ),
                ) => Ok(not_indexed(&sets, &path)),
                Err(prx_sd_trust::index::IndexError::Store(e)) => Err(store_error(&e, &dir)),
                Err(e) => Err(SdkError::NotSupported {
                    what: "trust identity",
                    hint: e.to_string(),
                }),
            }
        })
        .await
    }

    /// Identities in the trust index. Root sees every record; another user
    /// sees only its own `user-allowed` grants (S5).
    pub async fn trust_list(&self, filter: TrustFilter) -> Result<Vec<TrustEntry>, SdkError> {
        let data_dir = self.data_dir();
        let limit = filter.limit.min(TRUST_LIST_MAX);
        blocking(move || {
            let Some((store, dir)) = open_store(&data_dir)? else {
                return Ok(Vec::new());
            };
            let uid = caller_uid();
            let wanted = |class: TrustClassView| filter.class.is_none_or(|c| c == class);
            // Every entry shows what the index decides (classify), never the
            // raw stored class (audit S13).
            let index = TrustIndex::new(&store, ActiveAllowlist::default());
            let own_home = home_of(uid);
            let mut out = Vec::new();
            let grants = store.grants(TRUST_LIST_MAX).map_err(|e| store_error(&e, &dir))?;
            for (id, grant_uid, grant) in grants {
                if out.len() >= limit {
                    break;
                }
                if (uid != 0 && grant_uid != uid) || !wanted(TrustClassView::UserAllowed) {
                    continue;
                }
                let p = store.provenance(&id).map_err(|e| store_error(&e, &dir))?;
                // The recorded path may come from another user's sighting: a
                // user sees it only inside their own home (audit S13).
                let first_path = p
                    .as_ref()
                    .map(|p| p.first_path.as_str().to_owned())
                    .filter(|shown| uid == 0 || own_home.as_ref().is_some_and(|h| Path::new(shown).starts_with(h)))
                    .unwrap_or_default();
                out.push(TrustEntry {
                    first_path,
                    class: TrustClassView::UserAllowed,
                    reason: reason_code(TrustReason::UserAllowed).to_owned(),
                    sha256: p.as_ref().and_then(|p| p.sha256).map(|s| s.to_hex()),
                    first_seen: time_of(grant.at_ms),
                    granted_by: Some(grant_uid),
                });
            }
            if uid != 0 {
                return Ok(out);
            }
            let records = store
                .provenance_records(TRUST_LIST_MAX)
                .map_err(|e| store_error(&e, &dir))?;
            for (id, p) in records {
                if out.len() >= limit {
                    break;
                }
                let classified = index.classify(&id, 0).map_err(|e| store_error(&e, &dir))?;
                let class = TrustClassView::from(classified.class);
                if !wanted(class) {
                    continue;
                }
                out.push(TrustEntry {
                    first_path: p.first_path.as_str().to_owned(),
                    class,
                    reason: reason_code(classified.reason).to_owned(),
                    sha256: p.sha256.map(|s| s.to_hex()),
                    first_seen: time_of(p.first_seen_ms),
                    granted_by: None,
                });
            }
            Ok(out)
        })
        .await
    }
}

#[cfg(all(test, unix))]
mod tests;
