//! Signature update job (contract section 4.6, amendments A18 and A23).
//!
//! The job reads the latest commit of the signature repository, and when it
//! differs from the local one (or `force` is set) downloads the repository
//! tarball, extracts it into staging directories inside the data directory
//! and swaps the new `yara/` and `ioc/` trees in by rename. `hashes/` is
//! imported into the signature database; `signatures/commit_sha` is written
//! last.
//!
//! The archive is untrusted. Every entry is checked on the name the tar
//! reader resolves (GNU long names and pax `path` included) before anything
//! is written: no absolute path, no `..`, regular files and directories only,
//! and the download and the unpacked stream are capped. A refused archive
//! leaves `yara/` and `ioc/` untouched. Data-directory writes act relative to
//! directory descriptors and never follow a symbolic link
//! (`prx_sd_safefs::fsat`).

#[cfg(unix)]
mod archive;
#[cfg(unix)]
mod http;
#[cfg(unix)]
mod install;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::Sdk;
#[cfg(unix)]
use crate::blocking;
use crate::error::SdkError;
use crate::job::Job;
#[cfg(unix)]
use crate::job::{CancelToken, JobKind};
use crate::settings::validate_url_field;

/// GitHub API endpoint for the latest commit on `main` of the public
/// signature repository.
#[cfg(unix)]
const GITHUB_COMMITS_API_URL: &str = "https://api.github.com/repos/sylvode/sd-signatures/commits?per_page=1&sha=main";

/// Start of the tarball URL of one commit of the public signature
/// repository (`<prefix><commit>.tar.gz`).
#[cfg(unix)]
const GITHUB_TARBALL_URL_PREFIX: &str = "https://github.com/sylvode/sd-signatures/archive/";

const MIB: u64 = 1024 * 1024;

/// Default cap on the downloaded (compressed) archive: 512 MiB.
pub const DEFAULT_MAX_DOWNLOAD: u64 = 512 * MIB;

/// Default cap on the unpacked archive stream: 2 GiB.
pub const DEFAULT_MAX_UNPACKED: u64 = 2048 * MIB;

/// What a signature update does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateRequest {
    /// Only compare the local and the remote commit; change nothing on disk.
    pub check_only: bool,
    /// Download and install even when the local commit is the remote one.
    pub force: bool,
}

/// Stage of the install step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum InstallStage {
    Yara,
    Ioc,
    Hashes,
}

/// Event of a signature update job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum UpdateEvent {
    /// The job started and asks for the remote commit.
    Checking,
    /// The remote commit is known.
    ///
    /// Untrusted text (`message_first_line`, `commit`): sanitise before
    /// display.
    RemoteVersion {
        commit: String,
        committed_at: Option<DateTime<Utc>>,
        message_first_line: String,
        local_commit: Option<String>,
    },
    /// Bytes of the archive received so far; at most one event every 100 ms.
    Downloading { received: u64, total: Option<u64> },
    /// The archive is downloaded and being checked and extracted.
    Extracting,
    /// An install stage started (`done` 0) or finished (`done` the number of
    /// files for `yara` and `ioc`, of hashes imported for `hashes`). From the
    /// first `Installing` event on, cancelling no longer stops the job.
    Installing { stage: InstallStage, done: u64 },
    /// The final event: the same value [`Job::wait`] returns.
    Finished(UpdateOutcome),
}

/// Result of a signature update job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
#[non_exhaustive]
pub enum UpdateOutcome {
    /// The local commit is the remote one; nothing was downloaded.
    UpToDate { commit: String },
    /// `check_only`: the remote commit differs from the local one.
    UpdateAvailable { local: Option<String>, remote: String },
    /// The signatures of `commit` are installed.
    Updated {
        commit: String,
        yara_files: u64,
        ioc_files: u64,
        hashes_imported: u64,
    },
}

/// Where signature updates come from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum SignatureSource {
    /// The public `sylvode/sd-signatures` repository on GitHub.
    #[default]
    #[serde(rename = "github_default")]
    GitHubDefault,
    /// Another server with the same two endpoints (tests). Each URL must be
    /// `https://`, or `http://` for a loopback host.
    Custom {
        /// Returns a JSON array of commits, newest first, in the GitHub
        /// commits API format.
        commits_api_url: String,
        /// Returns the gzip-compressed tarball of that commit. Asked as
        /// given: unlike the public repository, whose tarball is asked for
        /// by the commit id read, this URL names no commit.
        tarball_url: String,
    },
}

/// Size limits of a signature update. The defaults are the contract's caps;
/// a value above a default is lowered to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct UpdateLimits {
    /// Largest accepted download (compressed archive), in bytes.
    pub max_download: u64,
    /// Largest accepted unpacked archive stream, in bytes.
    pub max_unpacked: u64,
}

impl Default for UpdateLimits {
    fn default() -> Self {
        Self {
            max_download: DEFAULT_MAX_DOWNLOAD,
            max_unpacked: DEFAULT_MAX_UNPACKED,
        }
    }
}

impl UpdateLimits {
    /// Limits with the given caps (each lowered to its default if above it).
    pub const fn new(max_download: u64, max_unpacked: u64) -> Self {
        Self {
            max_download,
            max_unpacked,
        }
        .clamped()
    }

    /// The limits, each at most its default.
    pub(crate) const fn clamped(self) -> Self {
        Self {
            max_download: if self.max_download < DEFAULT_MAX_DOWNLOAD {
                self.max_download
            } else {
                DEFAULT_MAX_DOWNLOAD
            },
            max_unpacked: if self.max_unpacked < DEFAULT_MAX_UNPACKED {
                self.max_unpacked
            } else {
                DEFAULT_MAX_UNPACKED
            },
        }
    }
}

/// A running signature update.
pub type UpdateJob = Job<UpdateEvent, UpdateOutcome>;

/// Where the tarball of a source comes from.
#[cfg(unix)]
#[derive(Debug, Clone)]
enum Tarball {
    /// `<prefix><commit>.tar.gz`: the archive of exactly the commit read
    /// (audit 2026-12-14 F3).
    PerCommit(&'static str),
    /// One URL, whatever the commit.
    Fixed(String),
}

/// The two endpoints of a source, validated.
#[cfg(unix)]
#[derive(Debug, Clone)]
struct Endpoints {
    commits: String,
    tarball: Tarball,
}

/// Refuse a custom source whose URLs are neither `https://` nor loopback
/// `http://`. Runs on every platform, so the input check does not depend on
/// whether the update job is supported.
fn validate_source(source: &SignatureSource) -> Result<(), SdkError> {
    if let SignatureSource::Custom {
        commits_api_url,
        tarball_url,
    } = source
    {
        validate_url_field("signature_source", commits_api_url)?;
        validate_url_field("signature_source", tarball_url)?;
    }
    Ok(())
}

#[cfg(unix)]
impl Endpoints {
    fn of(source: &SignatureSource) -> Result<Self, SdkError> {
        validate_source(source)?;
        Ok(match source {
            SignatureSource::GitHubDefault => Self {
                commits: GITHUB_COMMITS_API_URL.to_string(),
                tarball: Tarball::PerCommit(GITHUB_TARBALL_URL_PREFIX),
            },
            SignatureSource::Custom {
                commits_api_url,
                tarball_url,
            } => Self {
                commits: commits_api_url.clone(),
                tarball: Tarball::Fixed(tarball_url.clone()),
            },
        })
    }

    /// The tarball URL of `commit`, a commit id `http::latest_commit`
    /// checked.
    fn tarball_of(&self, commit: &str) -> String {
        match &self.tarball {
            Tarball::PerCommit(prefix) => format!("{prefix}{commit}.tar.gz"),
            Tarball::Fixed(url) => url.clone(),
        }
    }
}

impl Sdk {
    /// Start a signature update.
    ///
    /// Returns at once; the job reports progress as [`UpdateEvent`]s and ends
    /// with [`UpdateEvent::Finished`]. One update runs at a time: a second
    /// call while one runs returns [`SdkError::Busy`]. Must be called within
    /// a tokio runtime.
    ///
    /// Errors of the job: [`SdkError::NotSupported`] when `config.json` sets
    /// `update_server_url` (the legacy update server; use `sd update`);
    /// [`SdkError::Refused`] with `ArchiveEntryEscapes`, `ArchiveEntryLink`
    /// or `ArchiveTooLarge` for an archive that fails a check, and with
    /// `Symlink` when `yara`, `ioc` or `signatures` in the data directory is
    /// a symbolic link; [`SdkError::Corrupt`] for an archive that cannot be
    /// read (a truncated download included); [`SdkError::Network`];
    /// [`SdkError::Cancelled`] when cancelled before installing. Every
    /// refusal and every failure before the install step leaves `yara/` and
    /// `ioc/` as they were.
    ///
    /// Running as root (effective uid 0), the job refuses with
    /// [`Refusal::UntrustedDataDir`](crate::Refusal::UntrustedDataDir)
    /// unless every directory of the data directory's physical path (links
    /// resolved, from `/` down to it, or to its nearest existing ancestor
    /// when it does not exist), and `signatures/`, `yara/` and `ioc/` when
    /// present, is on a trusted mount (not `nosuid`, FUSE or
    /// ownership-ignoring), owned by root and not writable by group or
    /// others, with no sticky-directory exception; and `signatures/data.mdb`
    /// and `signatures/lock.mdb`, when present, are regular files owned by
    /// root, not writable by group or others, with one link. The error's
    /// path is the physical path of the first offending entry. The check
    /// runs before the configuration is read and before any request (so
    /// `check_only` is refused too), again on the descriptors staging keeps,
    /// and again right before the signature database is opened.
    ///
    /// For every caller, a symbolic link at `signatures/data.mdb` or
    /// `signatures/lock.mdb` is refused with `Symlink`, another non-regular
    /// file there with `NotARegularFile`; the signature database is verified
    /// and opened only through the physical path of the data directory the
    /// job walked and holds (a path that resolves to another `signatures/`
    /// by then is refused with `TargetChanged`), and the paths in the job's
    /// errors are physical paths.
    ///
    /// A custom [`SignatureSource`] whose URL is neither `https://` nor
    /// loopback `http://` is refused here with [`SdkError::InvalidInput`].
    pub fn start_signature_update(&self, req: UpdateRequest) -> Result<UpdateJob, SdkError> {
        validate_source(&self.inner.signature_source)?;
        self.start_update_job(req)
    }

    #[cfg(not(unix))]
    fn start_update_job(&self, _req: UpdateRequest) -> Result<UpdateJob, SdkError> {
        Err(SdkError::NotSupported {
            what: "signature update",
            hint: "run `sd update`".to_string(),
        })
    }

    #[cfg(unix)]
    fn start_update_job(&self, req: UpdateRequest) -> Result<UpdateJob, SdkError> {
        let endpoints = Endpoints::of(&self.inner.signature_source)?;
        let sdk = self.clone();
        self.inner.jobs.start(
            JobKind::SignatureUpdate,
            move |ctx| run(sdk, req, endpoints, ctx.events, ctx.cancel),
            UpdateEvent::Finished,
        )
    }
}

#[cfg(unix)]
impl Sdk {
    /// The effective uid the root rule of an update decides on: the real
    /// one, or the one a unit test injected.
    #[cfg(test)]
    fn guard_euid(&self) -> u32 {
        let injected = *self.inner.guard_euid.lock();
        injected.unwrap_or_else(prx_sd_safefs::fsat::effective_uid)
    }

    #[cfg(not(test))]
    #[allow(clippy::unused_self)] // the unit-test variant reads the injected uid from `self`
    fn guard_euid(&self) -> u32 {
        prx_sd_safefs::fsat::effective_uid()
    }
}

/// Run `fut` unless the job is cancelled first.
#[cfg(unix)]
async fn unless_cancelled<T>(
    cancel: &CancelToken,
    fut: impl Future<Output = Result<T, SdkError>>,
) -> Result<T, SdkError> {
    tokio::select! {
        result = fut => result,
        () = cancel.cancelled() => Err(SdkError::Cancelled),
    }
}

/// The job body.
#[cfg(unix)]
async fn run(
    sdk: Sdk,
    req: UpdateRequest,
    endpoints: Endpoints,
    events: tokio::sync::mpsc::Sender<UpdateEvent>,
    cancel: CancelToken,
) -> Result<UpdateOutcome, SdkError> {
    let _ = events.send(UpdateEvent::Checking).await;

    // Root rule first: nothing is read from a foreign-owned data directory
    // and no request is made before it.
    let guard_euid = sdk.guard_euid();
    {
        let data_dir = sdk.inner.paths.data_dir.as_path().to_path_buf();
        blocking(move || install::check_root_guard(&data_dir, guard_euid)).await?;
    }

    let config = sdk.inner.paths.config_file.as_path().to_path_buf();
    if blocking(move || crate::settings::configured_update_server_url(&config))
        .await?
        .is_some()
    {
        return Err(SdkError::NotSupported {
            what: "legacy update server",
            hint: "clear update_server_url in config.json to use the signed default source, or use `sd update --from-dir <dir>`"
                .to_string(),
        });
    }

    let data_dir = sdk.inner.paths.data_dir.as_path().to_path_buf();
    let local = {
        let data_dir = data_dir.clone();
        blocking(move || Ok(install::read_local_commit(&data_dir))).await?
    };

    let client = http::client()?;
    let remote = unless_cancelled(&cancel, http::latest_commit(&client, &endpoints.commits)).await?;
    let _ = events
        .send(UpdateEvent::RemoteVersion {
            commit: remote.sha.clone(),
            committed_at: remote.committed_at,
            message_first_line: remote.message_first_line.clone(),
            local_commit: local.clone(),
        })
        .await;

    let up_to_date = local.as_deref() == Some(remote.sha.as_str());
    if up_to_date && !req.force {
        return Ok(UpdateOutcome::UpToDate { commit: remote.sha });
    }
    if req.check_only {
        return Ok(if up_to_date {
            UpdateOutcome::UpToDate { commit: remote.sha }
        } else {
            UpdateOutcome::UpdateAvailable {
                local,
                remote: remote.sha,
            }
        });
    }
    if cancel.is_cancelled() {
        return Err(SdkError::Cancelled);
    }

    let limits = sdk.inner.update_limits;
    let tarball_url = endpoints.tarball_of(&remote.sha);
    let (staging, archive_file) = blocking(move || install::Staging::create(&data_dir, guard_euid)).await?;
    let downloaded = http::download(
        &client,
        &tarball_url,
        archive_file,
        limits.max_download,
        &events,
        &cancel,
    )
    .await;
    if let Err(e) = downloaded {
        blocking(move || {
            staging.cleanup();
            Ok(())
        })
        .await?;
        return Err(e);
    }

    let _ = events.send(UpdateEvent::Extracting).await;
    let commit = remote.sha;
    let work_events = events.clone();
    let work_cancel = cancel.clone();
    let installed_commit = commit.clone();
    let result = blocking(move || {
        let result = staging.extract_and_install(&commit, limits.max_unpacked, &work_cancel, &work_events);
        staging.cleanup();
        result
    })
    .await;
    // The install may have changed the rules or the database even when a
    // later stage failed: the next scan builds a fresh engine.
    sdk.invalidate_engine();

    // Persist durable stage-2 UpdatePipelineReceipt and ReloadLedger ONLY after
    // atomic installation succeeds (failed/refused/cancelled updates must leave
    // the data directory completely untouched) (R4-10).
    if result.is_ok() {
        let receipt_dir = sdk.inner.paths.data_dir.as_path().to_path_buf();
        let prev_after = local;
        let _ = blocking(move || {
            let now = chrono::Utc::now();
            let ledger_path = receipt_dir.join("reload-ledger.json");
            let receipt_path = receipt_dir.join("update-receipt.json");
            let mut ledger = prx_sd_updater::ReloadLedger::load(&ledger_path).unwrap_or_default();
            let update_id = format!("sdk-upd-{}", now.timestamp());
            ledger.record_desired(&installed_commit);
            ledger.record_installed_with_id(&update_id, &installed_commit);
            let _ = ledger.save_atomic(&ledger_path);
            let receipt =
                prx_sd_updater::UpdatePipelineReceipt::installed_atomically(&installed_commit, prev_after, now);
            let _ = receipt.save_atomic(&receipt_path);
            Ok(())
        })
        .await;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every entry below `dir`, links not followed: relative path and file
    /// contents (`None` for a directory, the target for a link).
    #[cfg(unix)]
    fn snapshot(dir: &std::path::Path) -> Vec<(std::path::PathBuf, Option<Vec<u8>>)> {
        walkdir::WalkDir::new(dir)
            .min_depth(1)
            .sort_by_file_name()
            .into_iter()
            .map(|e| {
                let e = e.unwrap();
                let ft = e.file_type();
                let value = if ft.is_symlink() {
                    Some(
                        std::fs::read_link(e.path())
                            .unwrap()
                            .into_os_string()
                            .into_encoded_bytes(),
                    )
                } else if ft.is_file() {
                    Some(std::fs::read(e.path()).unwrap())
                } else {
                    None
                };
                (e.path().strip_prefix(dir).unwrap().to_path_buf(), value)
            })
            .collect()
    }

    #[cfg(unix)]
    /// A temporary directory for a data directory fixture. Run as root, it is
    /// placed where the root rule (contract A28: every directory from `/` owned
    /// by root and not writable by group or others, no sticky exception) holds:
    /// the system temporary directory when it qualifies, otherwise `HOME` or the
    /// directory of the test binary. A `TMPDIR` below `/tmp` (mode 1777) does
    /// not qualify, and the product rightly refuses it as root.
    fn root_safe_tempdir() -> tempfile::TempDir {
        if prx_sd_safefs::fsat::effective_uid() != 0 {
            return tempfile::tempdir().unwrap();
        }
        let qualifies = |dir: &std::path::Path| {
            prx_sd_safefs::fsat::walk(dir, 0)
                .is_ok_and(|walked| walked.missing.is_empty() && walked.chain.iter().all(|info| info.trusted))
        };
        let exe_dir = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
        let candidates = [
            Some(std::env::temp_dir()),
            std::env::var_os("HOME").map(std::path::PathBuf::from),
            Some(exe_dir),
        ];
        let base = candidates
            .into_iter()
            .flatten()
            .find(|dir| qualifies(dir))
            .unwrap_or_else(|| {
                panic!(
                    "run as root, the test needs TMPDIR, HOME or the target directory on a path only root can change"
                )
            });
        tempfile::tempdir_in(base).unwrap()
    }

    /// MF-1 with an injected effective uid of 0 (the rule only; every file
    /// operation still runs as the real user): a data directory owned by
    /// another user is refused before any request, and nothing changes.
    #[cfg(unix)]
    #[tokio::test]
    async fn root_on_a_user_owned_data_directory_is_refused_before_any_request() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let tmp = root_safe_tempdir();
        let data = tmp.path().canonicalize().unwrap().join("data");
        std::fs::create_dir_all(data.join("signatures")).unwrap();
        std::fs::create_dir_all(data.join("yara")).unwrap();
        std::fs::write(data.join("signatures/commit_sha"), "2".repeat(40)).unwrap();
        // The audit's planted link: LMDB would create its target.
        let target = tmp.path().canonicalize().unwrap().join("victim-data.mdb");
        std::os::unix::fs::symlink(&target, data.join("signatures/data.mdb")).unwrap();
        if prx_sd_safefs::fsat::effective_uid() == 0 {
            // Run as root (container): give the tree to a user.
            for p in [&data, &data.join("signatures"), &data.join("yara")] {
                std::os::unix::fs::chown(p, Some(1000), Some(1000)).unwrap();
            }
        }
        let source = SignatureSource::Custom {
            commits_api_url: format!("{base}/commits"),
            tarball_url: format!("{base}/tarball.tar.gz"),
        };
        let sdk = Sdk::open(crate::SdkOptions::new(&data).with_signature_source(source)).unwrap();
        *sdk.inner.guard_euid.lock() = Some(0);
        let before = snapshot(&data);

        let job = sdk.start_signature_update(UpdateRequest::default()).unwrap();
        let result = tokio::time::timeout(std::time::Duration::from_secs(60), job.wait())
            .await
            .unwrap();
        // The first directory on the path that is not root's alone (in the
        // temporary directory's tree) is named, with its owner.
        match result {
            Err(SdkError::Refused {
                reason: crate::Refusal::UntrustedDataDir { owner: got, .. },
                path: Some(path),
                ..
            }) => {
                assert!(data.starts_with(path.as_path()), "{path:?}");
                let meta = std::fs::metadata(path.as_path()).unwrap();
                assert_eq!(got, std::os::unix::fs::MetadataExt::uid(&meta), "{path:?}");
            }
            other => panic!("expected UntrustedDataDir, got {other:?}"),
        }
        let accepted = tokio::time::timeout(std::time::Duration::from_millis(300), listener.accept()).await;
        assert!(accepted.is_err(), "a request was made");
        assert_eq!(snapshot(&data), before);
        assert!(!target.exists());

        // The same data directory without the injected uid updates as usual
        // up to the network (here: nothing listens any more). Run as root
        // (container), the directory is first given back to root and the
        // planted link removed: for the real root they are what the first
        // half refused, at the start of the job.
        if prx_sd_safefs::fsat::effective_uid() == 0 {
            for p in [&data, &data.join("signatures"), &data.join("yara")] {
                std::os::unix::fs::chown(p, Some(0), Some(0)).unwrap();
            }
            std::fs::remove_file(data.join("signatures/data.mdb")).unwrap();
        }
        drop(listener);
        *sdk.inner.guard_euid.lock() = None;
        let job = sdk.start_signature_update(UpdateRequest::default()).unwrap();
        let result = tokio::time::timeout(std::time::Duration::from_secs(60), job.wait())
            .await
            .unwrap();
        assert!(matches!(result, Err(SdkError::Network { .. })), "{result:?}");
    }

    /// The nearest existing ancestor decides when the data directory does
    /// not exist yet.
    #[cfg(unix)]
    #[test]
    fn root_guard_uses_the_nearest_existing_ancestor() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let missing = root.join("not/yet");
        let result = install::check_root_guard(&missing, 0);
        match result {
            Err(SdkError::Refused {
                reason: crate::Refusal::UntrustedDataDir { .. },
                path: Some(path),
                ..
            }) => assert!(root.starts_with(path.as_path()), "{path:?}"),
            Ok(()) => assert_eq!(prx_sd_safefs::fsat::effective_uid(), 0, "accepted for a non-root tree"),
            other => panic!("unexpected {other:?}"),
        }
        assert!(install::check_root_guard(&missing, 1000).is_ok());
        assert!(!root.join("not").exists());
    }

    #[test]
    fn limits_are_never_raised_above_the_defaults() {
        let raised = UpdateLimits::new(u64::MAX, u64::MAX);
        assert_eq!(raised, UpdateLimits::default());
        let lowered = UpdateLimits::new(10, 20);
        assert_eq!((lowered.max_download, lowered.max_unpacked), (10, 20));
        let field_by_field = UpdateLimits {
            max_download: u64::MAX,
            ..UpdateLimits::default()
        };
        assert_eq!(field_by_field.clamped(), UpdateLimits::default());
    }

    #[test]
    fn events_and_outcomes_round_trip_through_json() {
        let events = [
            UpdateEvent::Checking,
            UpdateEvent::RemoteVersion {
                commit: "ab".repeat(20),
                committed_at: Some(DateTime::from_timestamp(1_700_000_000, 0).unwrap()),
                message_first_line: "sync: \u{1b}[31m".to_string(),
                local_commit: None,
            },
            UpdateEvent::Downloading {
                received: 5,
                total: Some(10),
            },
            UpdateEvent::Extracting,
            UpdateEvent::Installing {
                stage: InstallStage::Hashes,
                done: 3,
            },
            UpdateEvent::Finished(UpdateOutcome::Updated {
                commit: "c".to_string(),
                yara_files: 1,
                ioc_files: 2,
                hashes_imported: 3,
            }),
            UpdateEvent::Finished(UpdateOutcome::UpdateAvailable {
                local: None,
                remote: "r".to_string(),
            }),
        ];
        for event in events {
            let json = serde_json::to_value(&event).unwrap();
            let back: UpdateEvent = serde_json::from_value(json).unwrap();
            assert_eq!(back, event);
        }
        let finished = serde_json::to_value(UpdateEvent::Finished(UpdateOutcome::UpToDate {
            commit: "c".to_string(),
        }))
        .unwrap();
        assert_eq!(finished.get("type"), Some(&serde_json::json!("finished")));
        assert_eq!(finished.get("outcome"), Some(&serde_json::json!("up_to_date")));
        assert_eq!(
            serde_json::to_value(SignatureSource::GitHubDefault).unwrap(),
            serde_json::json!({"type": "github_default"})
        );
    }

    #[test]
    fn custom_source_urls_must_be_https_or_loopback_http() {
        let custom = |url: &str| SignatureSource::Custom {
            commits_api_url: url.to_string(),
            tarball_url: url.to_string(),
        };
        assert!(validate_source(&custom("https://example.org/x")).is_ok());
        assert!(validate_source(&custom("http://127.0.0.1:9/x")).is_ok());
        assert!(validate_source(&custom("http://[::1]:9/x")).is_ok());
        for bad in [
            "http://example.org/x",
            "http://10.0.0.1/x",
            "ftp://127.0.0.1/x",
            "https://user:pw@example.org/x",
            "not a url",
        ] {
            assert!(
                matches!(
                    validate_source(&custom(bad)),
                    Err(SdkError::InvalidInput {
                        field: "signature_source",
                        ..
                    })
                ),
                "{bad} accepted"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn endpoints_follow_the_source() {
        let endpoints = Endpoints::of(&SignatureSource::GitHubDefault).unwrap();
        assert!(endpoints.commits.starts_with("https://"));
        // Audit 2026-12-14 F3: the public tarball is the commit read, never
        // the moving head of `main`.
        let commit = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            endpoints.tarball_of(commit),
            format!("https://github.com/sylvode/sd-signatures/archive/{commit}.tar.gz")
        );
        let custom = Endpoints::of(&SignatureSource::Custom {
            commits_api_url: "http://127.0.0.1:9/c".to_string(),
            tarball_url: "http://127.0.0.1:9/t".to_string(),
        })
        .unwrap();
        assert_eq!(custom.commits, "http://127.0.0.1:9/c");
        assert_eq!(custom.tarball_of(commit), "http://127.0.0.1:9/t");
        assert!(
            Endpoints::of(&SignatureSource::Custom {
                commits_api_url: "http://example.org/c".to_string(),
                tarball_url: "https://example.org/t".to_string(),
            })
            .is_err()
        );
    }
}
