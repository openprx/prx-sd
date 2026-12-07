//! Adblock: filter list status, DNS blocking through the hosts file, list
//! sync, URL checks and the block log.
//!
//! Every call makes one trust decision for the data directory
//! ([`DataDirTrust`], P008 batch 2b-F2) and works only in the directory it
//! judged. The lists, the configuration, the flag and the log of a data
//! directory that is not trusted can be planted by another user, so the
//! calls that write into it, download what it names, change the hosts file
//! from it or act on its lists (`adblock_enable`, `adblock_disable`,
//! `adblock_sync`, `adblock_check`) are refused there with
//! [`Refusal::DataDirNotTrusted`] before anything else happens, and the
//! calls that only show it (`adblock_status`, `adblock_log`) read it
//! without following a link, within their caps, and load no list.

mod hosts;

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use chrono::{DateTime, Utc};
use prx_sd_core::DataDirTrust;
use prx_sd_realtime::DnsFilter;
use prx_sd_realtime::adblock_filter::{self, AdblockCategory as EngineCategory, AdblockFilterManager};
use prx_sd_realtime::dns_filter::is_valid_block_domain;
use serde::{Deserialize, Serialize};

use crate::error::{Operation, Refusal, SdkError};
use crate::path::SdkPath;
use crate::{Sdk, blocking};

/// Longest `url_or_domain` accepted by [`Sdk::adblock_check`].
const MAX_CHECK_INPUT: usize = 2048;

/// Most bytes of the block log that [`Sdk::adblock_log`] reads.
const LOG_TAIL_BYTES: u64 = 1024 * 1024;

/// Most entries [`Sdk::adblock_log`] returns.
const LOG_MAX_ENTRIES: u32 = 1000;

/// Category of a filter list or of a blocked request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AdblockCategory {
    Ads,
    Tracking,
    Malware,
    Social,
    Annoyances,
    Unknown,
}

impl From<&EngineCategory> for AdblockCategory {
    fn from(category: &EngineCategory) -> Self {
        match category {
            EngineCategory::Ads => Self::Ads,
            EngineCategory::Tracking => Self::Tracking,
            EngineCategory::Malware => Self::Malware,
            EngineCategory::Social => Self::Social,
            EngineCategory::Annoyances => Self::Annoyances,
            EngineCategory::Unknown => Self::Unknown,
        }
    }
}

/// One configured filter list.
///
/// Untrusted text: sanitise before display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FilterList {
    pub name: String,
    pub url: String,
    pub category: AdblockCategory,
    pub enabled: bool,
    /// A cache file for this list exists.
    pub cached: bool,
}

/// State of the adblock feature, read from the local cache (no network).
///
/// Untrusted text: sanitise before display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AdblockStatus {
    /// DNS blocking was enabled through [`Sdk::adblock_enable`] (or `sd adblock enable`).
    pub enabled: bool,
    pub lists: Vec<FilterList>,
    /// Rules in all enabled cached lists.
    pub total_rules: u64,
    /// Time of the last sync as recorded on disk.
    pub last_sync: Option<String>,
    /// The hosts file that enable and disable edit.
    pub hosts_file: SdkPath,
    /// The data directory is not trusted for this user: the configured
    /// lists are shown as its configuration names them, none is read or
    /// counted (`cached` is false, `total_rules` 0), and nothing in it is
    /// used or changed. Show the client's notice for an untrusted data
    /// directory. Absent in older payloads: false (contract A32).
    #[serde(default)]
    pub untrusted_data_dir: bool,
}

/// Result of [`Sdk::adblock_enable`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AdblockEnableReport {
    /// Domains written to the hosts file.
    pub domains_blocked: u64,
    /// Filter lists loaded.
    pub lists: u64,
}

/// Result of [`Sdk::adblock_sync`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AdblockSyncReport {
    /// Lists downloaded successfully.
    pub lists_synced: u64,
    /// Rules in all enabled lists after the sync.
    pub total_rules: u64,
}

/// Result of [`Sdk::adblock_check`].
///
/// Untrusted text: sanitise before display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AdblockVerdict {
    pub blocked: bool,
    /// Category the engine reports for a block; `Unknown` when not blocked.
    /// The engine keeps no per-list match, so this is the category of the
    /// last loaded list.
    pub category: AdblockCategory,
    /// The matching filter as the engine describes it; empty when not blocked.
    pub filter: String,
    /// The matching rule, when blocked.
    pub matched_rule: Option<String>,
}

/// One line of the block log.
///
/// Untrusted text: sanitise before display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AdblockLogEntry {
    /// `None` when the record has no valid RFC 3339 timestamp.
    pub timestamp: Option<DateTime<Utc>>,
    pub domain: String,
    pub url: String,
    pub category: String,
    pub source: String,
    pub action: String,
}

fn engine_error(context: &'static str, err: &anyhow::Error, operation: Operation, path: &Path) -> SdkError {
    SdkError::engine(context, err, operation, Some(path))
}

fn check_input(input: &str) -> Result<(), SdkError> {
    const FIELD: &str = "url_or_domain";
    if input.is_empty() {
        return Err(SdkError::invalid(FIELD, "empty"));
    }
    if input.len() > MAX_CHECK_INPUT {
        return Err(SdkError::invalid(FIELD, format!("at most {MAX_CHECK_INPUT} bytes")));
    }
    if input.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(SdkError::invalid(
            FIELD,
            "must not contain whitespace or control characters",
        ));
    }
    Ok(())
}

/// Parse the tail of a block log: newest first, malformed lines skipped.
/// `tail` is the last bytes of the file; when `partial_start` is set its
/// first line may be cut and is dropped.
fn parse_log_tail(tail: &[u8], partial_start: bool, limit: usize) -> Vec<AdblockLogEntry> {
    let mut lines = tail.split(|b| *b == b'\n');
    if partial_start {
        lines.next();
    }
    let text = |record: &serde_json::Value, key: &str| {
        record
            .get(key)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    lines
        .rev()
        .filter_map(|line| {
            let record: serde_json::Value = serde_json::from_slice(line).ok()?;
            record.is_object().then_some(())?;
            Some(AdblockLogEntry {
                timestamp: record
                    .get("timestamp")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
                    .map(|t| t.with_timezone(&Utc)),
                domain: text(&record, "domain"),
                url: text(&record, "url"),
                category: text(&record, "category"),
                source: text(&record, "source"),
                action: text(&record, "action"),
            })
        })
        .take(limit)
        .collect()
}

/// The block log of the data directory `trust` judged, newest first: in a
/// trusted directory a link or another file type at its name gives an
/// empty list; in one that is not trusted it is opened as
/// [`DataDirTrust::open_file`] opens it. Only the last [`LOG_TAIL_BYTES`]
/// are read either way.
fn read_log_tail(trust: &DataDirTrust, limit: usize) -> Result<Vec<AdblockLogEntry>, SdkError> {
    let Some(work) = trust.work_dir() else {
        return Ok(Vec::new());
    };
    let path = work.join(LOG_FILE);
    let io = |context: &str, e: std::io::Error| SdkError::io(context, e, Operation::ReadDataDir, Some(&path));
    let file = if trust.is_trusted() {
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => return Ok(Vec::new()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io("inspect the adblock log", e)),
        }
        std::fs::File::open(&path).map_err(|e| io("open the adblock log", e))?
    } else {
        match trust.open_file(LOG_FILE).map_err(|e| io("open the adblock log", e))? {
            Some(file) => file,
            None => return Ok(Vec::new()),
        }
    };
    tail_entries(file, limit).map_err(|e| io("read the adblock log", e))
}

/// The entries in the last [`LOG_TAIL_BYTES`] of `file`, newest first.
fn tail_entries(mut file: std::fs::File, limit: usize) -> std::io::Result<Vec<AdblockLogEntry>> {
    let len = file.metadata()?.len();
    let start = len.saturating_sub(LOG_TAIL_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut tail = Vec::new();
    file.take(LOG_TAIL_BYTES).read_to_end(&mut tail)?;
    Ok(parse_log_tail(&tail, start > 0, limit))
}

/// The block log, relative to the data directory.
const LOG_FILE: &str = "adblock/blocked_log.jsonl";

/// The effective uid that the root exception of [`Sdk::adblock_disable`]
/// decides on.
#[cfg(unix)]
fn effective_uid() -> u32 {
    prx_sd_safefs::fsat::effective_uid()
}

/// No root to recognise: the root exception of [`Sdk::adblock_disable`]
/// never applies.
#[cfg(not(unix))]
const fn effective_uid() -> u32 {
    u32::MAX
}

/// [`Sdk::adblock_disable`] for a process with effective uid `euid`. The
/// trust decision comes first. A trusted data directory: the marked lines
/// leave the hosts file and the flag is removed. Root (`euid` 0) on an
/// untrusted one: only the marked lines leave the hosts file, under the
/// same hosts-file rules, and the decision is the only access to the data
/// directory (contract A32). Anyone else on an untrusted one:
/// [`Refusal::DataDirNotTrusted`] before the hosts file is looked at.
fn disable_blocking(data_dir: &Path, hosts_file: &Path, euid: u32) -> Result<(), SdkError> {
    let trust = DataDirTrust::assess(data_dir);
    if !trust.is_trusted() && euid == 0 {
        hosts::ensure_writable(hosts_file)?;
        hosts::apply(hosts_file, hosts::remove_block)?;
        return Ok(());
    }
    let dir = trusted_adblock_dir(&trust)?;
    hosts::ensure_writable(hosts_file)?;
    hosts::apply(hosts_file, hosts::remove_block)?;
    let flag = dir.join("enabled");
    match std::fs::remove_file(&flag) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SdkError::io(
            "remove the adblock flag",
            e,
            Operation::WriteDataDir,
            Some(&flag),
        )),
    }
}

/// The adblock directory of the data directory `trust` judged, for a call
/// that writes into it, downloads what it names, changes the hosts file
/// from it or acts on its lists; [`Refusal::DataDirNotTrusted`] when the
/// data directory is not trusted.
fn trusted_adblock_dir(trust: &DataDirTrust) -> Result<std::path::PathBuf, SdkError> {
    trust
        .trusted_dir()
        .map(|dir| dir.join("adblock"))
        .ok_or_else(|| SdkError::Refused {
            reason: Refusal::DataDirNotTrusted,
            path: Some(SdkPath::from(trust.given())),
            detail: None,
        })
}

/// [`Sdk::adblock_status`] of a data directory that is not trusted: its
/// configuration (the defaults when it is missing, unreadable, a link or
/// corrupt) and flag, each read as [`DataDirTrust::open_file`] opens it;
/// no list is read.
fn untrusted_status(trust: &DataDirTrust, hosts_file: SdkPath) -> AdblockStatus {
    let config = trust
        .read_file("adblock/adblock_config.json")
        .ok()
        .flatten()
        .and_then(|text| serde_json::from_str::<adblock_filter::AdblockConfig>(&text).ok())
        .unwrap_or_default();
    let last_sync = trust.open_file("adblock/last_sync").ok().flatten().and_then(|file| {
        let mut buf = Vec::new();
        file.take(256).read_to_end(&mut buf).ok()?;
        Some(String::from_utf8_lossy(&buf).trim().to_string())
    });
    AdblockStatus {
        enabled: trust.open_file("adblock/enabled").is_ok_and(|flag| flag.is_some()),
        lists: config
            .sources
            .into_iter()
            .map(|source| FilterList {
                category: AdblockCategory::from(&source.category),
                name: source.name,
                url: source.url,
                enabled: source.enabled,
                cached: false,
            })
            .collect(),
        total_rules: 0,
        last_sync,
        hosts_file,
        untrusted_data_dir: true,
    }
}

impl Sdk {
    /// State of the adblock feature. Reads only the local cache: no network
    /// access, nothing is created on disk. For a data directory that is not
    /// trusted, only its configuration and flag are read, without following
    /// a link, and [`AdblockStatus::untrusted_data_dir`] is set.
    pub async fn adblock_status(&self) -> Result<AdblockStatus, SdkError> {
        let data_dir = self.inner.paths.data_dir.as_path().to_path_buf();
        let hosts_file = SdkPath::from(self.inner.hosts_file.clone());
        blocking(move || {
            let trust = DataDirTrust::assess(&data_dir);
            let Some(work) = trust.trusted_dir() else {
                return Ok(untrusted_status(&trust, hosts_file));
            };
            let dir = work.join("adblock");
            let overview = adblock_filter::cached_overview(&dir)
                .map_err(|e| engine_error("read the adblock cache", &e, Operation::ReadDataDir, &dir))?;
            let lists = overview
                .lists
                .into_iter()
                .map(|l| FilterList {
                    name: l.source.name,
                    url: l.source.url,
                    category: AdblockCategory::from(&l.source.category),
                    enabled: l.source.enabled,
                    cached: l.cached,
                })
                .collect();
            Ok(AdblockStatus {
                enabled: std::fs::metadata(dir.join("enabled")).is_ok(),
                lists,
                total_rules: overview.total_rules as u64,
                last_sync: overview.last_sync,
                hosts_file,
                untrusted_data_dir: false,
            })
        })
        .await
    }

    /// Download stale lists, then write the blocked domains to the hosts
    /// file and record the `enabled` flag.
    ///
    /// Refused with [`Refusal::DataDirNotTrusted`] before anything else for
    /// a data directory that is not trusted: its lists could have been
    /// planted by another user. Needs write access to the hosts file:
    /// without it the call returns [`SdkError::PermissionDenied`] before any
    /// download or change, and the flag is written only after the hosts
    /// file. A symbolic link or a non-regular file at the hosts path is
    /// refused. Calling it twice gives the same file as calling it once.
    pub async fn adblock_enable(&self) -> Result<AdblockEnableReport, SdkError> {
        let data_dir = self.inner.paths.data_dir.as_path().to_path_buf();
        let hosts_file = self.inner.hosts_file.clone();
        let _guard = self.inner.adblock_lock.lock().await;
        blocking(move || {
            let dir = trusted_adblock_dir(&DataDirTrust::assess(&data_dir))?;
            hosts::ensure_writable(&hosts_file)?;
            std::fs::create_dir_all(&dir)
                .map_err(|e| SdkError::io("create the adblock directory", e, Operation::WriteDataDir, Some(&dir)))?;

            let manager = AdblockFilterManager::init(&dir)
                .map_err(|e| engine_error("load the adblock lists", &e, Operation::WriteDataDir, &dir))?;
            let lists = manager.stats().list_count as u64;
            let filter = DnsFilter::from_adblock_lists(&dir)
                .map_err(|e| engine_error("read the adblock lists", &e, Operation::ReadDataDir, &dir))?;
            let domains: Vec<&str> = filter
                .domains_sorted()
                .into_iter()
                .filter(|d| is_valid_block_domain(d))
                .collect();
            if domains.is_empty() {
                return Err(SdkError::NotFound {
                    what: "blocklist domains",
                    id: "no filter list could be downloaded or read from the cache".to_string(),
                });
            }

            hosts::apply(&hosts_file, |original| hosts::install_block(original, &domains))?;

            let flag = dir.join("enabled");
            adblock_filter::write_replacing(&flag, b"true")
                .map_err(|e| SdkError::io("write the adblock flag", e, Operation::WriteDataDir, Some(&flag)))?;
            Ok(AdblockEnableReport {
                domains_blocked: domains.len() as u64,
                lists,
            })
        })
        .await
    }

    /// Remove every line the product wrote from the hosts file and clear the
    /// `enabled` flag. Every other line stays byte for byte as it was.
    ///
    /// Same trust, privilege and symbolic-link rules as
    /// [`Sdk::adblock_enable`], with one exception (contract A32, audit
    /// F-5): as root on a data directory that is not trusted, only the
    /// product's marked lines are removed from the hosts file; nothing in
    /// the data directory is read, and the flag stays.
    pub async fn adblock_disable(&self) -> Result<(), SdkError> {
        let data_dir = self.inner.paths.data_dir.as_path().to_path_buf();
        let hosts_file = self.inner.hosts_file.clone();
        let _guard = self.inner.adblock_lock.lock().await;
        blocking(move || disable_blocking(&data_dir, &hosts_file, effective_uid())).await
    }

    /// Download every enabled list again (network). Fails with
    /// [`SdkError::Network`] when no list could be downloaded. Does not
    /// touch the hosts file; call [`Sdk::adblock_enable`] to apply new lists.
    /// Refused with [`Refusal::DataDirNotTrusted`] for a data directory that
    /// is not trusted: its configuration names what is downloaded.
    pub async fn adblock_sync(&self) -> Result<AdblockSyncReport, SdkError> {
        let data_dir = self.inner.paths.data_dir.as_path().to_path_buf();
        let _guard = self.inner.adblock_lock.lock().await;
        blocking(move || {
            let dir = trusted_adblock_dir(&DataDirTrust::assess(&data_dir))?;
            let mut manager = AdblockFilterManager::load_cached(&dir)
                .map_err(|e| engine_error("read the adblock cache", &e, Operation::ReadDataDir, &dir))?;
            let wanted = manager.config().sources.iter().filter(|s| s.enabled).count();
            let synced = manager
                .sync()
                .map_err(|e| engine_error("sync the adblock lists", &e, Operation::WriteDataDir, &dir))?;
            if wanted > 0 && synced == 0 {
                return Err(SdkError::Network {
                    context: "adblock sync".to_string(),
                    message: "no filter list could be downloaded".to_string(),
                });
            }
            Ok(AdblockSyncReport {
                lists_synced: synced as u64,
                total_rules: manager.stats().total_rules as u64,
            })
        })
        .await
    }

    /// Check a URL or bare domain against the cached lists (no network).
    ///
    /// The input is 1 to 2 048 bytes without whitespace or control
    /// characters; a bare domain is checked as `https://<domain>/`. Refused
    /// with [`Refusal::DataDirNotTrusted`] for a data directory that is not
    /// trusted: a verdict from lists another user could have planted means
    /// nothing.
    pub async fn adblock_check(&self, url_or_domain: &str) -> Result<AdblockVerdict, SdkError> {
        check_input(url_or_domain)?;
        let url = if url_or_domain.contains("://") {
            url_or_domain.to_string()
        } else {
            format!("https://{url_or_domain}/")
        };
        let data_dir = self.inner.paths.data_dir.as_path().to_path_buf();
        blocking(move || {
            let dir = trusted_adblock_dir(&DataDirTrust::assess(&data_dir))?;
            let manager = AdblockFilterManager::load_cached(&dir)
                .map_err(|e| engine_error("read the adblock cache", &e, Operation::ReadDataDir, &dir))?;
            let result = manager.check_url(&url, &url, "document");
            Ok(AdblockVerdict {
                blocked: result.blocked,
                category: AdblockCategory::from(&result.category),
                filter: result.filter_name,
                matched_rule: result.matched_rule,
            })
        })
        .await
    }

    /// The newest entries of the block log, newest first, at most `limit`
    /// (capped at 1 000). Reads at most the last 1 MiB of the log and skips
    /// malformed lines. A missing log gives an empty list. In a data
    /// directory that is not trusted the log is opened without following a
    /// link (an error for a link or another file type); the entries are
    /// then text another user could have written, and the client shows its
    /// notice for an untrusted data directory.
    pub async fn adblock_log(&self, limit: u32) -> Result<Vec<AdblockLogEntry>, SdkError> {
        let data_dir = self.inner.paths.data_dir.as_path().to_path_buf();
        let limit = limit.min(LOG_MAX_ENTRIES) as usize;
        if limit == 0 {
            return Ok(Vec::new());
        }
        blocking(move || read_log_tail(&DataDirTrust::assess(&data_dir), limit)).await
    }
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    const HOSTS: &[u8] = b"127.0.0.1 localhost\n# own line\n";
    const BLOCKED: &[u8] = b"127.0.0.1 localhost\n# own line\n0.0.0.0 ads.example.com # prx-sd-dns-filter\n";

    /// An untrusted data directory (mode 0777) with the `enabled` flag and a
    /// configuration, and a hosts file holding `hosts`, beside it.
    fn untrusted(hosts: &[u8]) -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let data_dir = root.join("data");
        std::fs::create_dir_all(data_dir.join("adblock")).unwrap();
        std::fs::write(data_dir.join("adblock/enabled"), b"true").unwrap();
        std::fs::write(data_dir.join("adblock/adblock_config.json"), b"{}").unwrap();
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let hosts_file = root.join("hosts");
        std::fs::write(&hosts_file, hosts).unwrap();
        (tmp, data_dir, hosts_file)
    }

    #[test]
    fn root_disable_on_an_untrusted_data_dir_cleans_only_the_hosts_file() {
        // Contract A32, audit F-5: the gate open with an injected uid 0.
        let (_tmp, data_dir, hosts_file) = untrusted(BLOCKED);
        assert!(!DataDirTrust::assess(&data_dir).is_trusted());
        disable_blocking(&data_dir, &hosts_file, 0).unwrap();
        assert_eq!(std::fs::read(&hosts_file).unwrap(), HOSTS, "every other line kept");
        assert!(data_dir.join("adblock/enabled").is_file(), "the flag stays");
        // Without a marked section the hosts file is left as it is.
        let before = std::fs::metadata(&hosts_file).unwrap();
        disable_blocking(&data_dir, &hosts_file, 0).unwrap();
        let after = std::fs::metadata(&hosts_file).unwrap();
        assert_eq!(std::fs::read(&hosts_file).unwrap(), HOSTS);
        assert_eq!(
            std::os::unix::fs::MetadataExt::ino(&before),
            std::os::unix::fs::MetadataExt::ino(&after),
            "not rewritten"
        );
    }

    #[test]
    fn root_disable_keeps_the_hosts_file_rules() {
        // A link at the hosts file is refused as on a trusted directory.
        let (tmp, data_dir, hosts_file) = untrusted(BLOCKED);
        let link = tmp.path().canonicalize().unwrap().join("hosts-link");
        std::os::unix::fs::symlink(&hosts_file, &link).unwrap();
        assert!(disable_blocking(&data_dir, &link, 0).is_err());
        assert_eq!(std::fs::read(&hosts_file).unwrap(), BLOCKED);
    }

    #[test]
    fn other_users_are_refused_on_an_untrusted_data_dir_before_the_hosts_file() {
        let (_tmp, data_dir, hosts_file) = untrusted(BLOCKED);
        match disable_blocking(&data_dir, &hosts_file, 501) {
            Err(SdkError::Refused {
                reason: Refusal::DataDirNotTrusted,
                path: Some(path),
                detail: None,
            }) => assert_eq!(path.as_path(), data_dir),
            other => panic!("expected the DataDirNotTrusted refusal, got {other:?}"),
        }
        assert_eq!(std::fs::read(&hosts_file).unwrap(), BLOCKED);
        assert!(data_dir.join("adblock/enabled").is_file());
    }

    #[test]
    fn disable_on_a_trusted_data_dir_also_clears_the_flag() {
        let (_tmp, data_dir, hosts_file) = untrusted(BLOCKED);
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        if !DataDirTrust::assess(&data_dir).is_trusted() {
            // TMPDIR on a path another user can change: nothing to compare.
            return;
        }
        disable_blocking(&data_dir, &hosts_file, effective_uid()).unwrap();
        assert_eq!(std::fs::read(&hosts_file).unwrap(), HOSTS);
        assert!(!data_dir.join("adblock/enabled").exists());
    }

    #[test]
    fn adblock_status_reads_without_the_untrusted_flag() {
        // Contract A32: `untrusted_data_dir` defaults when absent.
        let status: AdblockStatus = serde_json::from_str(
            r#"{"enabled": false, "lists": [], "total_rules": 0, "last_sync": null, "hosts_file": "/etc/hosts"}"#,
        )
        .unwrap();
        assert!(!status.untrusted_data_dir);
    }
}
