//! Adblock: filter list status, DNS blocking through the hosts file, list
//! sync, URL checks and the block log.

mod hosts;

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use chrono::{DateTime, Utc};
use prx_sd_realtime::DnsFilter;
use prx_sd_realtime::adblock_filter::{self, AdblockCategory as EngineCategory, AdblockFilterManager};
use prx_sd_realtime::dns_filter::is_valid_block_domain;
use serde::{Deserialize, Serialize};

use crate::error::{Operation, SdkError};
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

fn read_log_tail(path: &Path, limit: usize) -> Result<Vec<AdblockLogEntry>, SdkError> {
    let io = |context: &str, e: std::io::Error| SdkError::io(context, e, Operation::ReadDataDir, Some(path));
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Ok(Vec::new()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io("inspect the adblock log", e)),
    }
    let mut file = std::fs::File::open(path).map_err(|e| io("open the adblock log", e))?;
    let len = file.metadata().map_err(|e| io("inspect the adblock log", e))?.len();
    let start = len.saturating_sub(LOG_TAIL_BYTES);
    file.seek(SeekFrom::Start(start))
        .map_err(|e| io("read the adblock log", e))?;
    let mut tail = Vec::new();
    file.take(LOG_TAIL_BYTES)
        .read_to_end(&mut tail)
        .map_err(|e| io("read the adblock log", e))?;
    Ok(parse_log_tail(&tail, start > 0, limit))
}

impl Sdk {
    /// State of the adblock feature. Reads only the local cache: no network
    /// access, nothing is created on disk.
    pub async fn adblock_status(&self) -> Result<AdblockStatus, SdkError> {
        let dir = self.inner.paths.adblock.as_path().to_path_buf();
        let hosts_file = SdkPath::from(self.inner.hosts_file.clone());
        blocking(move || {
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
            })
        })
        .await
    }

    /// Download stale lists, then write the blocked domains to the hosts
    /// file and record the `enabled` flag.
    ///
    /// Needs write access to the hosts file: without it the call returns
    /// [`SdkError::PermissionDenied`] before any download or change, and the
    /// flag is written only after the hosts file. A symbolic link or a
    /// non-regular file at the hosts path is refused. Calling it twice gives
    /// the same file as calling it once.
    pub async fn adblock_enable(&self) -> Result<AdblockEnableReport, SdkError> {
        let dir = self.inner.paths.adblock.as_path().to_path_buf();
        let hosts_file = self.inner.hosts_file.clone();
        let _guard = self.inner.adblock_lock.lock().await;
        blocking(move || {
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
    /// Same privilege and symbolic-link rules as [`Sdk::adblock_enable`].
    pub async fn adblock_disable(&self) -> Result<(), SdkError> {
        let dir = self.inner.paths.adblock.as_path().to_path_buf();
        let hosts_file = self.inner.hosts_file.clone();
        let _guard = self.inner.adblock_lock.lock().await;
        blocking(move || {
            hosts::ensure_writable(&hosts_file)?;
            hosts::apply(&hosts_file, hosts::remove_block)?;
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
        })
        .await
    }

    /// Download every enabled list again (network). Fails with
    /// [`SdkError::Network`] when no list could be downloaded. Does not
    /// touch the hosts file; call [`Sdk::adblock_enable`] to apply new lists.
    pub async fn adblock_sync(&self) -> Result<AdblockSyncReport, SdkError> {
        let dir = self.inner.paths.adblock.as_path().to_path_buf();
        let _guard = self.inner.adblock_lock.lock().await;
        blocking(move || {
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
    /// characters; a bare domain is checked as `https://<domain>/`.
    pub async fn adblock_check(&self, url_or_domain: &str) -> Result<AdblockVerdict, SdkError> {
        check_input(url_or_domain)?;
        let url = if url_or_domain.contains("://") {
            url_or_domain.to_string()
        } else {
            format!("https://{url_or_domain}/")
        };
        let dir = self.inner.paths.adblock.as_path().to_path_buf();
        blocking(move || {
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
    /// malformed lines. A missing log gives an empty list.
    pub async fn adblock_log(&self, limit: u32) -> Result<Vec<AdblockLogEntry>, SdkError> {
        let path = self.inner.paths.adblock.as_path().join("blocked_log.jsonl");
        let limit = limit.min(LOG_MAX_ENTRIES) as usize;
        if limit == 0 {
            return Ok(Vec::new());
        }
        blocking(move || read_log_tail(&path, limit)).await
    }
}
