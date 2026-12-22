//! Ad/tracker/malware domain filtering powered by Brave's adblock-rust engine.
//!
//! Features:
//! - Auto-download filter lists from well-known sources
//! - Local cache with staleness detection
//! - Periodic background sync
//! - Persistent storage (lists saved to disk, loaded on startup)
//!
//! ```rust,ignore
//! use prx_sd_realtime::adblock_filter::AdblockFilterManager;
//!
//! // One-line setup: downloads lists if stale, loads from cache otherwise
//! let mgr = AdblockFilterManager::init("/home/user/.prx-sd/adblock")?;
//! assert!(mgr.check_domain("ads.doubleclick.net"));
//! ```

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use adblock::Engine;
use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

// ── Public types ────────────────────────────────────────────────────────────

/// Result of checking a URL against the adblock engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdblockResult {
    pub blocked: bool,
    pub filter_name: String,
    pub matched_rule: Option<String>,
    pub important: bool,
    pub category: AdblockCategory,
}

/// Category of blocked content.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AdblockCategory {
    Ads,
    Tracking,
    Malware,
    Social,
    Annoyances,
    Unknown,
}

/// Statistics about the loaded filter engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdblockStats {
    pub list_count: usize,
    pub list_names: Vec<String>,
    pub total_rules: usize,
    pub cache_dir: String,
    pub last_sync: Option<String>,
}

/// Descriptor for a remote filter list source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterListSource {
    pub name: String,
    pub url: String,
    pub category: AdblockCategory,
    pub enabled: bool,
}

/// Persistent configuration for which lists to use.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdblockConfig {
    pub sources: Vec<FilterListSource>,
    /// How often to check for updates (seconds). Default 86400 (24h).
    pub sync_interval_secs: u64,
    /// Enable/disable the entire adblock engine.
    pub enabled: bool,
}

impl Default for AdblockConfig {
    fn default() -> Self {
        Self {
            sources: default_sources(),
            sync_interval_secs: 86400,
            enabled: true,
        }
    }
}

/// Largest filter list accepted from the network or read from the cache.
const MAX_LIST_BYTES: u64 = 64 * 1024 * 1024;

/// Largest `adblock_config.json` that is read.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// A configured list source with what the local cache holds for it.
#[derive(Debug, Clone)]
pub struct CachedList {
    pub source: FilterListSource,
    /// A cache file exists for this list.
    pub cached: bool,
    /// Rules in the cache file (0 when not cached).
    pub rules: usize,
}

/// What the local cache holds, read without any network access.
#[derive(Debug, Clone)]
pub struct CachedOverview {
    pub config: AdblockConfig,
    pub lists: Vec<CachedList>,
    /// Rules of all enabled lists (0 when the engine is disabled by config).
    pub total_rules: usize,
    pub last_sync: Option<String>,
}

/// Read the cached state under `cache_dir` without downloading or creating
/// anything. A missing or corrupt config gives the defaults.
pub fn cached_overview(cache_dir: &Path) -> Result<CachedOverview> {
    let config = read_config(cache_dir)?;
    let lists_dir = cache_dir.join("lists");
    let mut lists = Vec::with_capacity(config.sources.len());
    let mut total_rules = 0usize;
    for source in &config.sources {
        let content = read_cached_list(&lists_dir.join(sanitize_filename(&source.name)));
        let rules = content.as_deref().map_or(0, |c| list_rules(c).len());
        if source.enabled && config.enabled {
            total_rules += rules;
        }
        lists.push(CachedList {
            source: source.clone(),
            cached: content.is_some(),
            rules,
        });
    }
    Ok(CachedOverview {
        config,
        lists,
        total_rules,
        last_sync: read_last_sync(cache_dir),
    })
}

// ── Default sources ─────────────────────────────────────────────────────────

fn default_sources() -> Vec<FilterListSource> {
    vec![
        FilterListSource {
            name: "EasyList".into(),
            url: "https://easylist.to/easylist/easylist.txt".into(),
            category: AdblockCategory::Ads,
            enabled: true,
        },
        FilterListSource {
            name: "EasyPrivacy".into(),
            url: "https://easylist.to/easylist/easyprivacy.txt".into(),
            category: AdblockCategory::Tracking,
            enabled: true,
        },
        FilterListSource {
            name: "Peter Lowe".into(),
            url: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&mimetype=plaintext".into(),
            category: AdblockCategory::Tracking,
            enabled: true,
        },
        FilterListSource {
            name: "CyberHost Malware".into(),
            url: "https://lists.cyberhost.uk/malware.txt".into(),
            category: AdblockCategory::Malware,
            enabled: true,
        },
        FilterListSource {
            name: "Fabriziosalmi Blacklist".into(),
            url: "https://raw.githubusercontent.com/fabriziosalmi/blacklists/main/custom/blacklist.txt".into(),
            category: AdblockCategory::Malware,
            enabled: true,
        },
    ]
}

// ── Manager ─────────────────────────────────────────────────────────────────

/// High-level adblock filter manager with auto-download, local cache, and sync.
pub struct AdblockFilterManager {
    engine: Engine,
    config: AdblockConfig,
    cache_dir: PathBuf,
    loaded_lists: Vec<(String, AdblockCategory, usize)>,
}

impl AdblockFilterManager {
    /// Initialize the manager:
    /// 1. Load config from `cache_dir/adblock_config.json` (or create default)
    /// 2. For each enabled source, check if local cache exists and is fresh
    /// 3. If stale or missing, download from URL and save to disk
    /// 4. Build the adblock engine from all cached lists
    pub fn init(cache_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(cache_dir)
            .with_context(|| format!("failed to create adblock cache dir: {}", cache_dir.display()))?;

        let lists_dir = cache_dir.join("lists");
        std::fs::create_dir_all(&lists_dir)?;

        // Load or create config
        let config_path = cache_dir.join("adblock_config.json");
        let config = if std::fs::symlink_metadata(&config_path).is_ok_and(|m| m.is_file()) {
            read_config(cache_dir)?
        } else {
            let config = AdblockConfig::default();
            let json = serde_json::to_string_pretty(&config).context("failed to serialize adblock config")?;
            // Replaces whatever is there (a link, a special file) instead of following it.
            write_replacing(&config_path, json.as_bytes()).ok();
            config
        };

        if !config.enabled {
            tracing::info!("adblock engine disabled by config");
            return Ok(Self {
                engine: Engine::from_filter_set(FilterSet::new(false), true),
                config,
                cache_dir: cache_dir.to_path_buf(),
                loaded_lists: Vec::new(),
            });
        }

        // Sync each enabled source
        let max_age = Duration::from_secs(config.sync_interval_secs);
        for source in &config.sources {
            if !source.enabled {
                continue;
            }
            let cached = lists_dir.join(sanitize_filename(&source.name));
            if is_fresh(&cached, max_age) {
                tracing::debug!(list = %source.name, "cache fresh, skipping download");
            } else {
                tracing::info!(list = %source.name, url = %source.url, "downloading filter list");
                match download_list(&source.url) {
                    Ok(content) => {
                        if let Err(e) = write_replacing(&cached, content.as_bytes()) {
                            tracing::warn!(list = %source.name, "failed to cache: {e}");
                        } else {
                            tracing::info!(
                                list = %source.name,
                                bytes = content.len(),
                                "cached filter list"
                            );
                        }
                    }
                    Err(e) => {
                        tracing::warn!(list = %source.name, "download failed: {e}");
                        // Fall through — will use stale cache if it exists
                    }
                }
            }
        }

        // Build engine from all cached files
        let mut filter_set = FilterSet::new(false);
        let mut loaded = Vec::new();

        for source in &config.sources {
            if !source.enabled {
                continue;
            }
            let cached = lists_dir.join(sanitize_filename(&source.name));
            if !cached.exists() {
                tracing::warn!(list = %source.name, "no cached data, skipping");
                continue;
            }
            let Some(content) = read_cached_list(&cached) else {
                tracing::warn!(list = %source.name, "failed to read cache");
                continue;
            };

            let rules = list_rules(&content);
            let count = rules.len();
            filter_set.add_filters(&rules, ParseOptions::default());
            loaded.push((source.name.clone(), source.category.clone(), count));
            tracing::info!(list = %source.name, rules = count, "loaded filter list");
        }

        let total: usize = loaded.iter().map(|(_, _, c)| c).sum();
        tracing::info!(lists = loaded.len(), rules = total, "adblock engine ready");

        // Write last-sync timestamp
        let sync_path = cache_dir.join("last_sync");
        let now = chrono::Utc::now().to_rfc3339();
        write_replacing(&sync_path, now.as_bytes()).ok();

        Ok(Self {
            engine: Engine::from_filter_set(filter_set, true),
            config,
            cache_dir: cache_dir.to_path_buf(),
            loaded_lists: loaded,
        })
    }

    /// Load the manager from the local cache only: reads
    /// `adblock_config.json` and `lists/`, never downloads and creates
    /// nothing on disk. A missing or corrupt config gives the defaults.
    pub fn load_cached(cache_dir: &Path) -> Result<Self> {
        let config = read_config(cache_dir)?;
        let mut mgr = Self {
            engine: Engine::from_filter_set(FilterSet::new(false), true),
            config,
            cache_dir: cache_dir.to_path_buf(),
            loaded_lists: Vec::new(),
        };
        if mgr.config.enabled {
            mgr.rebuild_engine();
        }
        Ok(mgr)
    }

    /// Force re-download all lists and rebuild the engine.
    ///
    /// Creates the cache directory and the default config when they are
    /// missing, so it works after [`AdblockFilterManager::load_cached`].
    pub fn sync(&mut self) -> Result<usize> {
        let lists_dir = self.cache_dir.join("lists");
        std::fs::create_dir_all(&lists_dir).with_context(|| format!("failed to create {}", lists_dir.display()))?;
        if !self.cache_dir.join("adblock_config.json").exists() {
            self.save_config()?;
        }

        let mut downloaded = 0usize;
        for source in &self.config.sources {
            if !source.enabled {
                continue;
            }
            let cached = lists_dir.join(sanitize_filename(&source.name));
            match download_list(&source.url) {
                Ok(content) => {
                    write_replacing(&cached, content.as_bytes())
                        .with_context(|| format!("failed to cache {}", source.name))?;
                    downloaded += 1;
                }
                Err(e) => {
                    tracing::warn!(list = %source.name, "sync download failed: {e}");
                }
            }
        }

        // Rebuild engine
        self.rebuild_engine();

        let sync_path = self.cache_dir.join("last_sync");
        let now = chrono::Utc::now().to_rfc3339();
        write_replacing(&sync_path, now.as_bytes()).ok();

        Ok(downloaded)
    }

    /// Rebuild the engine from local cache (no network).
    fn rebuild_engine(&mut self) {
        let lists_dir = self.cache_dir.join("lists");
        let mut filter_set = FilterSet::new(false);
        let mut loaded = Vec::new();

        for source in &self.config.sources {
            if !source.enabled {
                continue;
            }
            let cached = lists_dir.join(sanitize_filename(&source.name));
            if let Some(content) = read_cached_list(&cached) {
                let rules = list_rules(&content);
                let count = rules.len();
                filter_set.add_filters(&rules, ParseOptions::default());
                loaded.push((source.name.clone(), source.category.clone(), count));
            }
        }

        self.engine = Engine::from_filter_set(filter_set, true);
        self.loaded_lists = loaded;
    }

    /// Add a custom filter list source and immediately download+cache it.
    pub fn add_source(&mut self, name: &str, url: &str, category: AdblockCategory) -> Result<usize> {
        self.config.sources.push(FilterListSource {
            name: name.to_string(),
            url: url.to_string(),
            category,
            enabled: true,
        });
        self.save_config()?;

        let lists_dir = self.cache_dir.join("lists");
        let cached = lists_dir.join(sanitize_filename(name));
        let content = download_list(url)?;
        write_replacing(&cached, content.as_bytes())?;

        self.rebuild_engine();

        let count = self
            .loaded_lists
            .iter()
            .find(|(n, _, _)| n == name)
            .map_or(0, |(_, _, c)| *c);
        Ok(count)
    }

    /// Remove a filter list source.
    pub fn remove_source(&mut self, name: &str) -> Result<()> {
        self.config.sources.retain(|s| s.name != name);
        self.save_config()?;

        let cached = self.cache_dir.join("lists").join(sanitize_filename(name));
        std::fs::remove_file(&cached).ok();

        self.rebuild_engine();
        Ok(())
    }

    /// Check if a URL should be blocked.
    pub fn check_url(&self, url: &str, source_url: &str, request_type: &str) -> AdblockResult {
        let Ok(request) = Request::new(url, source_url, request_type) else {
            return AdblockResult {
                blocked: false,
                filter_name: String::new(),
                matched_rule: None,
                important: false,
                category: AdblockCategory::Unknown,
            };
        };

        let result = self.engine.check_network_request(&request);

        AdblockResult {
            blocked: result.matched,
            filter_name: result.filter.as_ref().map_or_default(|f| format!("{f:?}")),
            matched_rule: result.filter.map(|f| format!("{f:?}")),
            important: result.important,
            category: if result.matched {
                self.loaded_lists
                    .last()
                    .map_or(AdblockCategory::Unknown, |(_, c, _)| c.clone())
            } else {
                AdblockCategory::Unknown
            },
        }
    }

    /// Quick domain check.
    pub fn check_domain(&self, domain: &str) -> bool {
        let url = format!("https://{domain}/");
        self.check_url(&url, &url, "document").blocked
    }

    /// Get engine statistics.
    pub fn stats(&self) -> AdblockStats {
        let sync_time = read_last_sync(&self.cache_dir);

        AdblockStats {
            list_count: self.loaded_lists.len(),
            list_names: self.loaded_lists.iter().map(|(n, _, _)| n.clone()).collect(),
            total_rules: self.loaded_lists.iter().map(|(_, _, c)| c).sum(),
            cache_dir: self.cache_dir.display().to_string(),
            last_sync: sync_time,
        }
    }

    /// Get the current config.
    pub const fn config(&self) -> &AdblockConfig {
        &self.config
    }

    /// Save config to disk.
    fn save_config(&self) -> Result<()> {
        let path = self.cache_dir.join("adblock_config.json");
        let json = serde_json::to_string_pretty(&self.config)?;
        write_replacing(&path, json.as_bytes()).context("failed to save adblock config")?;
        Ok(())
    }
}

// ── Helpers ─────────────────────────────────────────────────────────────────

fn sanitize_filename(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{clean}.txt")
}

/// A regular file (not a link) younger than `max_age`. A link or special
/// file is never fresh, so it is replaced by the next download.
fn is_fresh(path: &Path, max_age: Duration) -> bool {
    std::fs::symlink_metadata(path)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .and_then(|m| m.modified().ok())
        .is_some_and(|modified| SystemTime::now().duration_since(modified).unwrap_or(Duration::MAX) < max_age)
}

/// Append `line` and a newline to the log at `path`, creating it when missing.
///
/// On Unix the file is opened with `O_NOFOLLOW | O_NONBLOCK`, so a symbolic
/// link at `path` is not followed and a FIFO does not block the open; the
/// opened descriptor must then be a regular file. A link, FIFO, device or
/// directory is skipped with a warning and `Ok(())`: a log line is never
/// worth failing a command for, and never goes anywhere but a regular file.
/// Other open or write errors are returned.
pub fn append_line_no_follow(path: &Path, line: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK).bits());
    }
    let mut file = match options.open(path) {
        Ok(f) => f,
        #[cfg(unix)]
        Err(e) if matches!(e.raw_os_error(), Some(code) if code == nix::errno::Errno::ELOOP as i32 || code == nix::errno::Errno::ENXIO as i32) =>
        {
            tracing::warn!(path = %path.display(), "log path is a link or a FIFO, line not written");
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    if !file.metadata()?.file_type().is_file() {
        tracing::warn!(path = %path.display(), "log path is not a regular file, line not written");
        return Ok(());
    }
    // One write call, so concurrent appenders do not interleave a line.
    let mut bytes = Vec::with_capacity(line.len() + 1);
    bytes.extend_from_slice(line.as_bytes());
    bytes.push(b'\n');
    file.write_all(&bytes)
}

/// Write `bytes` to `path` without following a link at `path`.
///
/// The bytes go to a new temporary file in the same directory (create-new,
/// mode 0600 on Unix), which is flushed and renamed over `path`. An existing
/// symbolic link or file at `path` is replaced, never written through. On an
/// error the temporary file is removed and `path` is untouched. Use this for
/// every write into a directory an unprivileged user can plant links in.
pub fn write_replacing(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent directory"))?;
    let mut tmp = tempfile::Builder::new().prefix(".prx-sd-").tempfile_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Whether a list may be downloaded from `url`: `https`, or plain `http` for
/// a loopback host only.
fn list_url_allowed(url: &reqwest::Url) -> bool {
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => url.host_str().is_some_and(|host| {
            let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
            bare.eq_ignore_ascii_case("localhost") || bare.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
        }),
        _ => false,
    }
}

fn download_list(url: &str) -> Result<String> {
    use std::io::Read;

    let parsed = reqwest::Url::parse(url).with_context(|| "invalid filter list URL".to_string())?;
    if !list_url_allowed(&parsed) {
        anyhow::bail!("filter list URLs must use https (plain http only for loopback)");
    }

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() < 5 && list_url_allowed(attempt.url()) {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }))
        .build()
        .context("failed to create HTTP client")?;

    let resp = client
        .get(parsed)
        .header("User-Agent", "Sylvode-SD/0.2 adblock-sync")
        .send()
        .with_context(|| format!("failed to download {url}"))?;

    if !resp.status().is_success() {
        anyhow::bail!("HTTP {} for {url}", resp.status());
    }

    let mut body = Vec::new();
    resp.take(MAX_LIST_BYTES + 1)
        .read_to_end(&mut body)
        .with_context(|| format!("failed to read body from {url}"))?;
    if body.len() as u64 > MAX_LIST_BYTES {
        anyhow::bail!("filter list from {url} is larger than {MAX_LIST_BYTES} bytes");
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Rules of a list: every line that is not blank or a `!` comment.
fn list_rules(content: &str) -> Vec<String> {
    content
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('!')
        })
        .map(std::string::ToString::to_string)
        .collect()
}

/// Read a cache file of at most [`MAX_LIST_BYTES`]; `None` when it is missing,
/// unreadable or larger. Symbolic links are not followed.
fn read_cached_list(path: &Path) -> Option<String> {
    use std::io::Read;
    if !std::fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_LIST_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_LIST_BYTES {
        tracing::warn!(path = %path.display(), "cached filter list too large, skipped");
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Read the config without creating it; defaults when missing or corrupt.
fn read_config(cache_dir: &Path) -> Result<AdblockConfig> {
    use std::io::Read;
    let path = cache_dir.join("adblock_config.json");
    match std::fs::symlink_metadata(&path) {
        Ok(m) if m.is_file() => {}
        Ok(_) => {
            tracing::warn!("adblock config is not a regular file, using defaults");
            return Ok(AdblockConfig::default());
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(AdblockConfig::default()),
        Err(e) => return Err(e).context("failed to read adblock config"),
    }
    let file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(AdblockConfig::default()),
        Err(e) => return Err(e).context("failed to read adblock config"),
    };
    let mut buf = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut buf)
        .context("failed to read adblock config")?;
    if buf.len() as u64 > MAX_CONFIG_BYTES {
        tracing::warn!("oversized adblock config, using defaults");
        return Ok(AdblockConfig::default());
    }
    Ok(serde_json::from_slice(&buf).unwrap_or_else(|_| {
        tracing::warn!("corrupt adblock config, using defaults");
        AdblockConfig::default()
    }))
}

fn read_last_sync(cache_dir: &Path) -> Option<String> {
    use std::io::Read;
    let path = cache_dir.join("last_sync");
    if !std::fs::symlink_metadata(&path).ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    std::fs::File::open(path).ok()?.take(256).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).trim().to_string())
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unreadable_literal
    )]
    use super::*;

    fn test_cache_dir() -> tempfile::TempDir {
        tempfile::tempdir().expect("create temp dir")
    }

    #[test]
    fn init_creates_dirs_and_config() {
        let dir = test_cache_dir();
        let mgr = AdblockFilterManager::init(dir.path());
        // May fail due to network — that's ok, just check dir structure
        if let Ok(mgr) = mgr {
            assert!(dir.path().join("lists").is_dir());
            assert!(dir.path().join("adblock_config.json").exists());
            let config: AdblockConfig =
                serde_json::from_str(&std::fs::read_to_string(dir.path().join("adblock_config.json")).unwrap())
                    .unwrap();
            assert!(config.enabled);
            assert_eq!(config.sources.len(), 5);
            let _ = mgr.stats();
        }
    }

    #[test]
    fn disabled_config_skips_everything() {
        let dir = test_cache_dir();
        let config = AdblockConfig {
            enabled: false,
            ..Default::default()
        };
        let json = serde_json::to_string(&config).unwrap();
        std::fs::create_dir_all(dir.path().join("lists")).unwrap();
        std::fs::write(dir.path().join("adblock_config.json"), json).unwrap();

        let mgr = AdblockFilterManager::init(dir.path()).unwrap();
        assert_eq!(mgr.stats().list_count, 0);
        assert!(!mgr.check_domain("anything.com"));
    }

    #[test]
    fn load_from_local_cache() {
        let dir = test_cache_dir();
        let lists_dir = dir.path().join("lists");
        std::fs::create_dir_all(&lists_dir).unwrap();

        // Pre-populate cache with a tiny list
        std::fs::write(lists_dir.join("TestList.txt"), "||evil.ads.com^\n||tracker.bad.org^\n").unwrap();

        let config = AdblockConfig {
            sources: vec![FilterListSource {
                name: "TestList".into(),
                url: "https://example.com/nonexistent".into(),
                category: AdblockCategory::Ads,
                enabled: true,
            }],
            sync_interval_secs: 999999, // don't try to re-download
            enabled: true,
        };
        let json = serde_json::to_string(&config).unwrap();
        std::fs::write(dir.path().join("adblock_config.json"), json).unwrap();

        let mgr = AdblockFilterManager::init(dir.path()).unwrap();
        assert_eq!(mgr.stats().list_count, 1);
        assert!(mgr.stats().total_rules >= 2);
        assert!(mgr.check_domain("evil.ads.com"));
        assert!(mgr.check_domain("tracker.bad.org"));
        assert!(!mgr.check_domain("safe.example.com"));
    }

    #[test]
    fn sanitize_filename_works() {
        assert_eq!(sanitize_filename("EasyList"), "EasyList.txt");
        assert_eq!(sanitize_filename("Peter Lowe's List"), "Peter_Lowe_s_List.txt");
        assert_eq!(sanitize_filename("a/b\\c:d"), "a_b_c_d.txt");
    }

    #[test]
    fn is_fresh_nonexistent() {
        assert!(!is_fresh(Path::new("/nonexistent"), Duration::from_secs(3600)));
    }

    #[test]
    fn default_config_has_5_sources() {
        let config = AdblockConfig::default();
        assert_eq!(config.sources.len(), 5);
        assert!(config.enabled);
        assert_eq!(config.sync_interval_secs, 86400);
    }

    #[test]
    fn check_url_invalid_returns_not_blocked() {
        let dir = test_cache_dir();
        std::fs::create_dir_all(dir.path().join("lists")).unwrap();
        let config = AdblockConfig {
            sources: vec![],
            enabled: true,
            sync_interval_secs: 99999,
        };
        std::fs::write(
            dir.path().join("adblock_config.json"),
            serde_json::to_string(&config).unwrap(),
        )
        .unwrap();
        let mgr = AdblockFilterManager::init(dir.path()).unwrap();
        let result = mgr.check_url("not-a-url", "", "");
        assert!(!result.blocked);
    }

    #[test]
    fn load_cached_creates_nothing_and_reads_cache() {
        let dir = test_cache_dir();
        let cache = dir.path().join("adblock");
        let mgr = AdblockFilterManager::load_cached(&cache).unwrap();
        assert!(!cache.exists());
        assert_eq!(mgr.stats().list_count, 0);

        let lists_dir = cache.join("lists");
        std::fs::create_dir_all(&lists_dir).unwrap();
        std::fs::write(lists_dir.join("EasyList.txt"), "! c\n||evil.ads.com^\n").unwrap();
        let mgr = AdblockFilterManager::load_cached(&cache).unwrap();
        assert_eq!(mgr.stats().list_count, 1);
        assert!(mgr.check_domain("evil.ads.com"));
        let overview = cached_overview(&cache).unwrap();
        assert_eq!(overview.total_rules, 1);
        assert!(overview.lists.iter().any(|l| l.source.name == "EasyList" && l.cached));
        assert!(
            overview
                .lists
                .iter()
                .any(|l| l.source.name == "EasyPrivacy" && !l.cached)
        );
        assert!(overview.last_sync.is_none());
    }

    #[test]
    fn list_urls_must_be_https_or_loopback_http() {
        let ok = |u: &str| list_url_allowed(&reqwest::Url::parse(u).unwrap());
        assert!(ok("https://example.com/list.txt"));
        assert!(ok("http://127.0.0.1:8080/list.txt"));
        assert!(ok("http://localhost/list.txt"));
        assert!(ok("http://[::1]/list.txt"));
        assert!(!ok("http://example.com/list.txt"));
        assert!(!ok("ftp://example.com/list.txt"));
        assert!(!ok("file:///etc/passwd"));
        assert!(download_list("http://example.com/list.txt").is_err());
        assert!(download_list("not a url").is_err());
    }

    #[test]
    fn write_replacing_creates_replaces_and_leaves_nothing_behind() {
        let dir = test_cache_dir();
        let path = dir.path().join("f");
        write_replacing(&path, b"one").unwrap();
        write_replacing(&path, b"two").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[cfg(unix)]
    #[test]
    fn write_replacing_replaces_a_link_without_following_it() {
        let dir = test_cache_dir();
        let outside = dir.path().join("outside");
        std::fs::write(&outside, "keep").unwrap();
        let dangling = dir.path().join("missing");
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        for target in [&outside, &dangling] {
            let link = sub.join("l");
            std::os::unix::fs::symlink(target, &link).unwrap();
            write_replacing(&link, b"new").unwrap();
            assert!(std::fs::symlink_metadata(&link).unwrap().is_file());
            assert_eq!(std::fs::read(&link).unwrap(), b"new");
            std::fs::remove_file(&link).unwrap();
        }
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep");
        assert!(!dangling.exists());
    }

    #[test]
    fn write_replacing_failure_leaves_target_and_no_temporary_file() {
        let dir = test_cache_dir();
        // The target is a non-empty directory: the rename must fail.
        let target = dir.path().join("t");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("x"), "x").unwrap();
        assert!(write_replacing(&target, b"data").is_err());
        assert!(target.join("x").is_file());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        assert!(write_replacing(Path::new("relative-no-parent"), b"x").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn linked_or_special_files_are_neither_fresh_nor_read() {
        let dir = test_cache_dir();
        let real = dir.path().join("real");
        std::fs::write(&real, "||a.example.com^\n").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(is_fresh(&real, Duration::from_secs(60)));
        assert!(!is_fresh(&link, Duration::from_secs(60)));
        assert!(read_cached_list(&link).is_none());
        assert!(read_cached_list(&real).is_some());
    }

    #[test]
    fn append_line_appends_and_creates() {
        let dir = test_cache_dir();
        let path = dir.path().join("log.jsonl");
        append_line_no_follow(&path, "{\"a\":1}").unwrap();
        append_line_no_follow(&path, "{\"a\":2}").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"a\":1}\n{\"a\":2}\n");
    }

    #[cfg(unix)]
    #[test]
    fn append_line_skips_links_fifos_and_devices() {
        let dir = test_cache_dir();
        let outside = dir.path().join("outside");
        std::fs::write(&outside, "keep").unwrap();
        let dangling = dir.path().join("missing");
        for target in [&outside, &dangling] {
            let link = dir.path().join("l");
            std::os::unix::fs::symlink(target, &link).unwrap();
            append_line_no_follow(&link, "x").unwrap();
            assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
            std::fs::remove_file(&link).unwrap();
        }
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep");
        assert!(!dangling.exists());

        let fifo = dir.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
        append_line_no_follow(&fifo, "x").unwrap();

        // A FIFO with a reader is opened, found not to be a regular file, skipped.
        let _reader = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits())
                .open(&fifo)
                .unwrap()
        };
        append_line_no_follow(&fifo, "x").unwrap();

        append_line_no_follow(Path::new("/dev/null"), "x").unwrap();
        assert!(
            append_line_no_follow(dir.path(), "x").is_err(),
            "a directory is not a log"
        );
    }
}
