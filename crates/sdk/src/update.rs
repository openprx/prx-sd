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

use crate::error::SdkError;
use crate::job::Job;
#[cfg(unix)]
use crate::job::{CancelToken, JobKind};
use crate::settings::validate_url_field;
use crate::{Sdk, blocking};

/// GitHub API endpoint for the latest commit on `main` of the public
/// signature repository.
const GITHUB_COMMITS_API_URL: &str =
    "https://api.github.com/repos/openprx/prx-sd-signatures/commits?per_page=1&sha=main";

/// Tarball of the `main` branch of the public signature repository.
const GITHUB_TARBALL_URL: &str = "https://github.com/openprx/prx-sd-signatures/archive/refs/heads/main.tar.gz";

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
    /// The public `openprx/prx-sd-signatures` repository on GitHub.
    #[default]
    #[serde(rename = "github_default")]
    GitHubDefault,
    /// Another server with the same two endpoints (tests). Each URL must be
    /// `https://`, or `http://` for a loopback host.
    Custom {
        /// Returns a JSON array of commits, newest first, in the GitHub
        /// commits API format.
        commits_api_url: String,
        /// Returns the gzip-compressed tarball of that commit.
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

/// The two endpoints of a source, validated.
#[derive(Debug, Clone)]
struct Endpoints {
    commits: String,
    tarball: String,
}

impl Endpoints {
    fn of(source: &SignatureSource) -> Result<Self, SdkError> {
        match source {
            SignatureSource::GitHubDefault => Ok(Self {
                commits: GITHUB_COMMITS_API_URL.to_string(),
                tarball: GITHUB_TARBALL_URL.to_string(),
            }),
            SignatureSource::Custom {
                commits_api_url,
                tarball_url,
            } => {
                validate_url_field("signature_source", commits_api_url)?;
                validate_url_field("signature_source", tarball_url)?;
                Ok(Self {
                    commits: commits_api_url.clone(),
                    tarball: tarball_url.clone(),
                })
            }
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
    /// A custom [`SignatureSource`] whose URL is neither `https://` nor
    /// loopback `http://` is refused here with [`SdkError::InvalidInput`].
    pub fn start_signature_update(&self, req: UpdateRequest) -> Result<UpdateJob, SdkError> {
        let endpoints = Endpoints::of(&self.inner.signature_source)?;
        self.start_update_job(req, endpoints)
    }

    #[cfg(not(unix))]
    fn start_update_job(&self, _req: UpdateRequest, _endpoints: Endpoints) -> Result<UpdateJob, SdkError> {
        Err(SdkError::NotSupported {
            what: "signature update",
            hint: "run `sd update`".to_string(),
        })
    }

    #[cfg(unix)]
    fn start_update_job(&self, req: UpdateRequest, endpoints: Endpoints) -> Result<UpdateJob, SdkError> {
        let sdk = self.clone();
        self.inner.jobs.start(
            JobKind::SignatureUpdate,
            move |ctx| run(sdk, req, endpoints, ctx.events, ctx.cancel),
            UpdateEvent::Finished,
        )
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

    let config = sdk.inner.paths.config_file.as_path().to_path_buf();
    if blocking(move || crate::settings::configured_update_server_url(&config))
        .await?
        .is_some()
    {
        return Err(SdkError::NotSupported {
            what: "legacy update server",
            hint: "run `sd update`".to_string(),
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
    let (staging, archive_file) = blocking(move || install::Staging::create(&data_dir)).await?;
    let downloaded = http::download(
        &client,
        &endpoints.tarball,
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
    let result = blocking(move || {
        let result = staging.extract_and_install(&commit, limits.max_unpacked, &work_cancel, &work_events);
        staging.cleanup();
        result
    })
    .await;
    // The install may have changed the rules or the database even when a
    // later stage failed: the next scan builds a fresh engine.
    sdk.invalidate_engine();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(Endpoints::of(&custom("https://example.org/x")).is_ok());
        assert!(Endpoints::of(&custom("http://127.0.0.1:9/x")).is_ok());
        assert!(Endpoints::of(&custom("http://[::1]:9/x")).is_ok());
        for bad in [
            "http://example.org/x",
            "http://10.0.0.1/x",
            "ftp://127.0.0.1/x",
            "https://user:pw@example.org/x",
            "not a url",
        ] {
            assert!(
                matches!(
                    Endpoints::of(&custom(bad)),
                    Err(SdkError::InvalidInput {
                        field: "signature_source",
                        ..
                    })
                ),
                "{bad} accepted"
            );
        }
        let endpoints = Endpoints::of(&SignatureSource::GitHubDefault).unwrap();
        assert!(endpoints.commits.starts_with("https://"));
        assert!(endpoints.tarball.starts_with("https://"));
    }
}
