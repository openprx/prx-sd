//! Scan settings in `config.json`.
//!
//! The file has two layouts today: `first_run_setup` writes a flat serialised
//! `ScanConfig` at top level, while `sd config set` writes nested keys such as
//! `scan.max_file_size` (and `scan.threads` for the thread count). Reading
//! prefers top-level keys, falls back to the nested `scan` object, then to the
//! defaults. Writing patches the existing document: every key that is not
//! patched, known or not, keeps its value.
//!
//! Every read and write of `config.json` and of the data directory goes
//! through `prx_sd_safefs::ops` (P002 batch 1e design 6 and 13.9; product
//! rule D11): the path-call check denies path-based calls in this module.

#![deny(clippy::disallowed_methods)]

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use prx_sd_core::config::TIMEOUT_PER_FILE_MS_RANGE;
use prx_sd_core::config_file::{
    ARCHIVE_DEPTH, ARCHIVES, EXCLUDES, Extras, Field, HEURISTIC, MAX_FILE_SIZE, MAX_SCAN_THREADS, SCAN_FIELDS,
    SCAN_THREADS, TIMEOUT, VT_KEY, apply_file_settings, nested, typed,
};
use prx_sd_core::{DataDirTrust, ScanConfig};
use prx_sd_safefs::ops::{self, ModeRule, OwnerRule, WriteAttrs};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{Operation, SdkError};
use crate::path::SdkPath;
use crate::{Sdk, blocking};

const KIB: u64 = 1024;
const MAX_EXCLUDES: usize = 1_000;
const MAX_EXCLUDE_LEN: usize = 4_096;
const MAX_URL_LEN: usize = 2_048;
const MAX_KEY_LEN: usize = 256;
/// Largest `config.json` read; a larger file is [`SdkError::Corrupt`].
const CONFIG_MAX: u64 = 1024 * KIB;

/// Layout of `config.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ConfigLayout {
    /// Settings at top level (written by first-run setup and by the SDK).
    Flat,
    /// Settings only in the nested `scan` object (written by `sd config set`).
    Nested,
    /// Both.
    Mixed,
    /// No config file.
    Absent,
}

/// Where the settings came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SettingsSource {
    pub file: SdkPath,
    pub exists: bool,
    pub layout: ConfigLayout,
}

/// Effective scan settings. The `VirusTotal` key itself is never returned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Settings {
    pub max_file_size: u64,
    pub scan_threads: u32,
    pub timeout_per_file_ms: u64,
    pub heuristic_threshold: u32,
    pub scan_archives: bool,
    pub max_archive_depth: u32,
    /// Untrusted text: sanitise before display.
    pub exclude_paths: Vec<String>,
    /// Untrusted text: sanitise before display.
    pub update_server_url: Option<String>,
    /// Whether a `VirusTotal` key is stored. SDK scans do not use it (no
    /// `VirusTotal` lookups from the SDK yet); the CLI does.
    pub vt_api_key_set: bool,
    pub source: SettingsSource,
}

/// Per-field adoption status separating requested, persisted, and loaded engine values (R4-09 / H5-01..H5-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FieldAdoptionState {
    Adopted,
    SavedNotAdopted,
    PendingLiveReload,
    ConsumerUnsupported,
    DisabledByDependency,
    RedactedConfigured,
    Unset,
}

/// Detailed per-field adoption breakdown inside [`SettingsApplyReceipt`] and health snapshots.
///
/// Secrets (such as `vt_api_key`) are never placed in `requested`, `saved`, or `loaded`;
/// only presence (`"set"` / `"unset"`) and consumer usage are reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FieldAdoptionStatus {
    pub field: String,
    pub requested: Option<String>,
    pub saved: Option<String>,
    pub loaded: Option<String>,
    pub source: String,
    pub consumer: String,
    pub instance_id: String,
    pub generation: u64,
    pub observed_at_unix: u64,
    pub state: FieldAdoptionState,
    pub reason: Option<String>,
}

/// Explicit distinction between saving `config.json` on disk and confirming
/// live runtime application (R2-04 / R4-09 / S3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SettingsApplyState {
    /// Saved atomically to `config.json`, but the scan engine did not adopt one or
    /// more fields (for example because the data directory is untrusted on a
    /// `nosuid`/shared filesystem, or a field was clamped/ignored by the engine).
    SavedNotAdoptedByEngine,
    /// Saved atomically to `config.json` and adopted by the local SDK engine,
    /// while a background service has not yet confirmed live reload.
    SavedPendingLiveReload,
    /// Saved atomically to `config.json` and verified adopted across all applicable
    /// scan fields by the local SDK engine with no running background service requiring reload.
    SavedAndAppliedToLocalEngine,
}

/// Structured receipt returned by [`Sdk::save_settings_with_receipt`].
///
/// Ensures UI/CLI callers never conflate disk persistence or cache invalidation
/// with verified local engine adoption or live service reload (R2-04 / R4-09).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SettingsApplyReceipt {
    pub saved_to_disk: bool,
    pub local_engine_invalidated: bool,
    pub live_service_confirmed: bool,
    pub effective_max_file_size: u64,
    pub apply_state: SettingsApplyState,
    pub note: String,
    pub settings: Settings,
    #[serde(default)]
    pub per_field_adoption: Vec<FieldAdoptionStatus>,
    #[serde(default)]
    pub mismatched_fields: Vec<String>,
}

impl SettingsApplyReceipt {
    /// Whether the local SDK scan engine actually adopted the saved config file
    /// across every applicable scan field rather than ignoring/clamping it.
    #[must_use]
    pub const fn local_engine_adopted(&self) -> bool {
        !matches!(self.apply_state, SettingsApplyState::SavedNotAdoptedByEngine)
    }

    /// Build a synthetic adopted receipt for unit tests that construct `Settings` directly.
    #[must_use]
    pub fn adopted_for_settings(settings: Settings) -> Self {
        let effective_max_file_size = settings.max_file_size;
        Self {
            saved_to_disk: true,
            local_engine_invalidated: true,
            live_service_confirmed: false,
            effective_max_file_size,
            apply_state: SettingsApplyState::SavedAndAppliedToLocalEngine,
            note: "Saved to config.json and adopted by local engine.".to_string(),
            settings,
            per_field_adoption: Vec::new(),
            mismatched_fields: Vec::new(),
        }
    }

    /// Consume the receipt, returning [`Settings`] only when the local engine
    /// actually adopted the saved config file (R2-04).
    pub fn into_adopted_settings(self) -> Result<Settings, SdkError> {
        if self.local_engine_adopted() {
            Ok(self.settings)
        } else {
            Err(SdkError::invalid("data_dir", self.note))
        }
    }
}

/// Change to the `VirusTotal` API key.
///
/// Input only: it implements `Deserialize` but deliberately not `Serialize`,
/// so the key cannot end up in serialised logs or traces, and its `Debug`
/// output is redacted. The same holds for [`SettingsPatch`], which carries it.
///
/// ```compile_fail
/// fn needs_serialize<T: serde::Serialize>() {}
/// needs_serialize::<prx_sd_sdk::SecretUpdate>();
/// ```
///
/// ```compile_fail
/// fn needs_serialize<T: serde::Serialize>() {}
/// needs_serialize::<prx_sd_sdk::SettingsPatch>();
/// ```
///
/// (Control: the same check compiles for an output type.)
///
/// ```
/// fn needs_serialize<T: serde::Serialize>() {}
/// needs_serialize::<prx_sd_sdk::Settings>();
/// ```
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretUpdate {
    Set(String),
    Clear,
}

impl std::fmt::Debug for SecretUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Set(_) => f.write_str("Set(<redacted>)"),
            Self::Clear => f.write_str("Clear"),
        }
    }
}

/// Fields to change; `None` leaves a field unchanged. Input only (no
/// `Serialize`), because it can carry the API key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct SettingsPatch {
    pub max_file_size: Option<u64>,
    pub scan_threads: Option<u32>,
    pub timeout_per_file_ms: Option<u64>,
    pub heuristic_threshold: Option<u32>,
    pub scan_archives: Option<bool>,
    pub max_archive_depth: Option<u32>,
    pub exclude_paths: Option<Vec<String>>,
    /// `Some(None)` removes the custom update server. On the wire, an absent
    /// field leaves it unchanged and `null` removes it.
    #[serde(default, deserialize_with = "present_or_null")]
    pub update_server_url: Option<Option<String>>,
    pub vt_api_key: Option<SecretUpdate>,
}

/// Deserialise a field that is present (possibly `null`) as `Some(..)`; an
/// absent field falls back to `None` through `#[serde(default)]`.
#[allow(clippy::option_option)] // Matches the contract's `Option<Option<String>>` patch field.
fn present_or_null<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

// The keys and their reading are shared with every other consumer of
// `config.json` (`prx_sd_core::config_file`, P012-4).
const UPDATE_URL: Field = Field {
    flat: "update_server_url",
    nested: None,
};

fn layout_of(doc: &Map<String, Value>) -> ConfigLayout {
    let flat = SCAN_FIELDS
        .iter()
        .any(|f| doc.get(f.flat).is_some_and(|v| !v.is_null()));
    let nested = nested(doc).is_some_and(|scan| {
        SCAN_FIELDS
            .iter()
            .filter_map(|f| f.nested)
            .any(|key| scan.get(key).is_some_and(|v| !v.is_null()))
    });
    match (flat, nested) {
        (false, true) => ConfigLayout::Nested,
        (true, true) => ConfigLayout::Mixed,
        _ => ConfigLayout::Flat,
    }
}

fn settings_from(doc: &Map<String, Value>, file: &Path, exists: bool) -> Settings {
    let defaults = ScanConfig::default();
    let default_threads = u32::try_from(defaults.scan_threads).unwrap_or(u32::MAX);
    let vt_key: String = typed(doc, &VT_KEY, String::new());
    Settings {
        max_file_size: typed(doc, &MAX_FILE_SIZE, defaults.max_file_size),
        scan_threads: typed(doc, &SCAN_THREADS, default_threads),
        timeout_per_file_ms: typed(doc, &TIMEOUT, defaults.timeout_per_file_ms),
        heuristic_threshold: typed(doc, &HEURISTIC, defaults.heuristic_threshold),
        scan_archives: typed(doc, &ARCHIVES, defaults.scan_archives),
        max_archive_depth: typed(doc, &ARCHIVE_DEPTH, defaults.max_archive_depth),
        exclude_paths: typed(doc, &EXCLUDES, defaults.exclude_paths),
        update_server_url: typed(doc, &UPDATE_URL, None),
        vt_api_key_set: !vt_key.is_empty(),
        source: SettingsSource {
            file: SdkPath::from(file),
            exists,
            layout: if exists { layout_of(doc) } else { ConfigLayout::Absent },
        },
    }
}

/// The parsed document, or `None` when the file does not exist.
fn load(file: &Path) -> Result<Option<Map<String, Value>>, SdkError> {
    // Read without following a link at the name, without opening a FIFO or
    // device, and at most `CONFIG_MAX` bytes (design 12.1).
    let read = ops::read_regular_file(file, CONFIG_MAX)
        .map_err(|e| SdkError::from_op("failed to read config", e, Operation::ReadDataDir, "config.json"))?;
    let Some(read) = read else {
        return Ok(None);
    };
    let text = String::from_utf8(read.bytes).map_err(|e| SdkError::Corrupt {
        what: "config.json",
        detail: e.to_string(),
    })?;
    let value: Value = serde_json::from_str(&text).map_err(|e| SdkError::Corrupt {
        what: "config.json",
        detail: e.to_string(),
    })?;
    match value {
        Value::Object(map) => Ok(Some(map)),
        _ => Err(SdkError::Corrupt {
            what: "config.json",
            detail: "top level is not a JSON object".to_string(),
        }),
    }
}

/// The `update_server_url` stored in `config.json`, when it is a non-empty
/// string. A missing file means none; a file that is not a JSON object is
/// [`SdkError::Corrupt`].
#[cfg(unix)]
pub fn configured_update_server_url(file: &Path) -> Result<Option<String>, SdkError> {
    let Some(doc) = load(file)? else {
        return Ok(None);
    };
    let url: Option<String> = typed(&doc, &UPDATE_URL, None);
    Ok(url.filter(|u| !u.is_empty()))
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn check_range<T: PartialOrd + std::fmt::Display + Copy>(
    field: &'static str,
    value: T,
    min: T,
    max: T,
) -> Result<(), SdkError> {
    if value < min || value > max {
        return Err(SdkError::invalid(field, format!("must be between {min} and {max}")));
    }
    Ok(())
}

pub fn validate_excludes(excludes: &[String]) -> Result<(), SdkError> {
    if excludes.len() > MAX_EXCLUDES {
        return Err(SdkError::invalid(
            "exclude_paths",
            format!("at most {MAX_EXCLUDES} entries"),
        ));
    }
    for entry in excludes {
        if entry.is_empty() {
            return Err(SdkError::invalid("exclude_paths", "entries must not be empty"));
        }
        if entry.len() > MAX_EXCLUDE_LEN {
            return Err(SdkError::invalid(
                "exclude_paths",
                format!("entries are at most {MAX_EXCLUDE_LEN} bytes"),
            ));
        }
        if entry.contains('\0') {
            return Err(SdkError::invalid("exclude_paths", "entries must not contain NUL"));
        }
    }
    Ok(())
}

pub fn is_loopback(host: &str) -> bool {
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    bare.eq_ignore_ascii_case("localhost") || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn validate_url(url: &str) -> Result<(), SdkError> {
    validate_url_field("update_server_url", url)
}

/// `https://`, or `http://` for a loopback host; at most 2 048 bytes; no user
/// information. Errors name `field`.
pub fn validate_url_field(field: &'static str, url: &str) -> Result<(), SdkError> {
    if url.len() > MAX_URL_LEN {
        return Err(SdkError::invalid(field, format!("at most {MAX_URL_LEN} bytes")));
    }
    let parsed = reqwest::Url::parse(url).map_err(|e| SdkError::invalid(field, e.to_string()))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SdkError::invalid(field, "must not contain user information"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| SdkError::invalid(field, "has no host"))?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if is_loopback(host) => Ok(()),
        "http" => Err(SdkError::invalid(
            field,
            "plain http is allowed only for loopback hosts",
        )),
        _ => Err(SdkError::invalid(field, "must use https")),
    }
}

fn validate_key(key: &str) -> Result<(), SdkError> {
    if key.is_empty() || key.len() > MAX_KEY_LEN || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(SdkError::invalid(
            "vt_api_key",
            format!("must be 1 to {MAX_KEY_LEN} printable ASCII characters"),
        ));
    }
    Ok(())
}

fn validate(patch: &SettingsPatch) -> Result<(), SdkError> {
    if let Some(v) = patch.heuristic_threshold {
        check_range("heuristic_threshold", v, 0, 100)?;
    }
    if let Some(v) = patch.scan_threads {
        check_range("scan_threads", v, 1, MAX_SCAN_THREADS)?;
    }
    if let Some(v) = patch.max_archive_depth {
        check_range("max_archive_depth", v, 0, 16)?;
    }
    if let Some(v) = patch.max_file_size {
        check_range(
            "max_file_size",
            v,
            *prx_sd_core::config_file::MAX_FILE_SIZE_RANGE.start(),
            *prx_sd_core::config_file::MAX_FILE_SIZE_RANGE.end(),
        )?;
    }
    if let Some(v) = patch.timeout_per_file_ms {
        check_range(
            "timeout_per_file_ms",
            v,
            *TIMEOUT_PER_FILE_MS_RANGE.start(),
            *TIMEOUT_PER_FILE_MS_RANGE.end(),
        )?;
    }
    if let Some(excludes) = &patch.exclude_paths {
        validate_excludes(excludes)?;
    }
    if let Some(Some(url)) = &patch.update_server_url {
        validate_url(url)?;
    }
    if let Some(SecretUpdate::Set(key)) = &patch.vt_api_key {
        validate_key(key)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Write
// ---------------------------------------------------------------------------

/// Set a field at top level and, where the nested `scan` object already holds
/// it, there too.
fn put(doc: &mut Map<String, Value>, field: &Field, value: Value) {
    if let Some(key) = field.nested
        && let Some(scan) = doc.get_mut("scan").and_then(Value::as_object_mut)
        && scan.contains_key(key)
    {
        scan.insert(key.to_string(), value.clone());
    }
    doc.insert(field.flat.to_string(), value);
}

fn apply(doc: &mut Map<String, Value>, patch: SettingsPatch) {
    if let Some(v) = patch.max_file_size {
        put(doc, &MAX_FILE_SIZE, Value::from(v));
    }
    if let Some(v) = patch.scan_threads {
        put(doc, &SCAN_THREADS, Value::from(v));
    }
    if let Some(v) = patch.timeout_per_file_ms {
        put(doc, &TIMEOUT, Value::from(v));
    }
    if let Some(v) = patch.heuristic_threshold {
        put(doc, &HEURISTIC, Value::from(v));
    }
    if let Some(v) = patch.scan_archives {
        put(doc, &ARCHIVES, Value::from(v));
    }
    if let Some(v) = patch.max_archive_depth {
        put(doc, &ARCHIVE_DEPTH, Value::from(v));
    }
    if let Some(v) = patch.exclude_paths {
        put(doc, &EXCLUDES, Value::from(v));
    }
    match patch.update_server_url {
        Some(Some(url)) => put(doc, &UPDATE_URL, Value::from(url)),
        // Keep the key (as null) if it was there, so the layout is unchanged.
        Some(None) if doc.contains_key(UPDATE_URL.flat) => put(doc, &UPDATE_URL, Value::Null),
        Some(None) | None => {}
    }
    match patch.vt_api_key {
        Some(SecretUpdate::Set(key)) => put(doc, &VT_KEY, Value::from(key)),
        // An empty key disables VirusTotal and keeps the flat layout
        // deserialisable as `ScanConfig`.
        Some(SecretUpdate::Clear) => put(doc, &VT_KEY, Value::from("")),
        None => {}
    }
}

/// A new file starts from the same document first-run setup writes.
fn default_document(data_dir: &Path) -> Result<Map<String, Value>, SdkError> {
    let config = ScanConfig::default()
        .with_signatures_dir(data_dir.join("signatures"))
        .with_yara_rules_dir(data_dir.join("yara"))
        .with_quarantine_dir(data_dir.join("quarantine"));
    match serde_json::to_value(config) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(SdkError::Engine {
            context: "default config".to_string(),
            message: "not a JSON object".to_string(),
        }),
        Err(e) => Err(SdkError::Engine {
            context: "default config".to_string(),
            message: e.to_string(),
        }),
    }
}

/// Write `doc` to `file` atomically through
/// `prx_sd_safefs::ops::write_file_atomically` (P002 batch 1e design 6,
/// contract A8): the data directory is walked without following an
/// untrusted link, the temporary file is created exclusively relative to it
/// with mode 0600, synced, renamed over `config.json`, and the directory is
/// synced. As root the file keeps the owner of the existing `config.json`
/// (a new one gets the data directory's owner), so `sudo sd tui` never
/// leaves a root-owned configuration in a user's data directory.
fn write_atomically(file: &Path, doc: &Map<String, Value>) -> Result<(), SdkError> {
    let json = serde_json::to_string_pretty(doc).map_err(|e| SdkError::Engine {
        context: "serialise config".to_string(),
        message: e.to_string(),
    })?;
    let attrs = WriteAttrs {
        mode: ModeRule::Fixed(0o600),
        owner: OwnerRule::KeepExistingElseDirectory,
    };
    ops::write_file_atomically(file, json.as_bytes(), attrs)
        .map_err(|e| SdkError::from_op("failed to replace config", e, Operation::WriteDataDir, "config.json"))
}

fn save_blocking(data_dir: &Path, file: &Path, patch: SettingsPatch) -> Result<Settings, SdkError> {
    validate(&patch)?;
    let mut doc = match load(file)? {
        Some(doc) => doc,
        None => default_document(data_dir)?,
    };
    apply(&mut doc, patch);
    // Missing levels are created 0700 relative to walked descriptors.
    ops::create_dir_all(data_dir).map_err(|e| {
        SdkError::from_op(
            "failed to create data directory",
            e,
            Operation::WriteDataDir,
            "data directory",
        )
    })?;
    write_atomically(file, &doc)?;
    Ok(settings_from(&doc, file, true))
}

/// The engine configuration for a scan.
///
/// The effective settings over the data
/// directory's own locations, and the YARA level overrides (`yara_levels`,
/// invalid entries skipped with a warning). The `VirusTotal` key is
/// deliberately left out: SDK scans do not use it, so it is not kept in the
/// long-lived cached engine either.
///
/// The trust of the data directory is decided first, once (P008 batch 2
/// design 5.5, audit M1): for an untrusted data directory `config.json` is
/// not read, the defaults apply, and the engine built from the configuration
/// compiles the built-in rules only and is report-only. For a trusted one,
/// `file` is read below the directory the decision judged, and the
/// configuration carries that decision and its locations, so the engine
/// neither decides again nor reads through the path as given.
pub fn load_scan_config(data_dir: &Path, file: &Path) -> Result<ScanConfig, SdkError> {
    let trust = Arc::new(DataDirTrust::assess(data_dir));
    let doc = match (trust.trusted_dir(), file.strip_prefix(data_dir)) {
        (Some(work), Ok(rest)) => load(&work.join(rest))?.unwrap_or_default(),
        (Some(_), Err(_)) => {
            tracing::warn!(file = ?file, "configuration file outside the data directory not read");
            Map::new()
        }
        (None, _) => {
            tracing::debug!("config.json of an untrusted data directory not read");
            Map::new()
        }
    };
    let mut config = ScanConfig::default().with_data_dir_trust(trust);
    // The TUI's Settings screen is where a user keeps their exclusions; the
    // SDK never gives the VirusTotal key to the engine.
    apply_file_settings(
        &mut config,
        &doc,
        Extras {
            exclude_paths: true,
            vt_api_key: false,
        },
    );
    Ok(config)
}

impl Sdk {
    /// Effective scan settings from `config.json`.
    pub async fn settings(&self) -> Result<Settings, SdkError> {
        let file = self.inner.paths.config_file.as_path().to_path_buf();
        blocking(move || {
            Ok(load(&file)?.map_or_else(
                || settings_from(&Map::new(), &file, false),
                |doc| settings_from(&doc, &file, true),
            ))
        })
        .await
    }

    /// Validate and apply `patch` to `config.json`, keeping every other key.
    ///
    /// Refuses a file that is not valid JSON ([`SdkError::Corrupt`]) and never
    /// overwrites it. The write is atomic and, on Unix, leaves the file with
    /// mode 0600. Returns the settings after the change.
    pub async fn save_settings(&self, patch: SettingsPatch) -> Result<Settings, SdkError> {
        // The owned guard moves into the blocking write, so the lock is held
        // until the write ends even when the caller drops this future (batch
        // 1d audit P2-1); the engine is marked stale there too.
        let guard = Arc::clone(&self.inner.config_lock).lock_owned().await;
        let sdk = self.clone();
        blocking(move || {
            #[cfg(test)]
            sdk.inner.test_hooks.save_gate.pass();
            let settings = save_blocking(
                sdk.inner.paths.data_dir.as_path(),
                sdk.inner.paths.config_file.as_path(),
                patch,
            )?;
            // The next scan builds an engine with the new settings; a
            // running scan keeps its engine.
            sdk.invalidate_engine();
            drop(guard);
            Ok(settings)
        })
        .await
    }

    /// Save `patch` atomically and return an explicit [`SettingsApplyReceipt`]
    /// separating disk save, cache invalidation, per-field verified local engine
    /// adoption across ALL scan settings (checking data-directory trust and actual
    /// loaded `ScanConfig`), and live service reload confirmation (R2-04 / R4-09 / S3).
    pub async fn save_settings_with_receipt(&self, patch: SettingsPatch) -> Result<SettingsApplyReceipt, SdkError> {
        let settings = self.save_settings(patch).await?;
        let data_dir = self.inner.paths.data_dir.as_path().to_path_buf();
        let config_file = self.inner.paths.config_file.as_path().to_path_buf();
        let (dir_trusted, loaded_cfg) = blocking(move || {
            let trusted = DataDirTrust::assess(&data_dir).trusted_dir().is_some();
            let cfg = load_scan_config(&data_dir, &config_file)?;
            Ok((trusted, cfg))
        })
        .await?;
        let svc = self.service_status().await.ok();
        let service_running = svc.as_ref().is_some_and(|st| {
            matches!(st.system_service, crate::SystemService::Verified(_))
                || matches!(st.state, crate::ServiceState::Running { .. })
        });
        let (per_field_adoption, mismatched_fields) =
            evaluate_per_field_adoption(&settings, &loaded_cfg, dir_trusted, service_running);
        let local_engine_adopted = dir_trusted && mismatched_fields.is_empty();
        let (apply_state, note) = if !local_engine_adopted {
            let detail = if dir_trusted {
                format!(
                    "Saved to config.json, but the local scan engine did not adopt field(s) [{}].",
                    mismatched_fields.join(", ")
                )
            } else {
                format!(
                    "Saved to config.json, but the scan engine did not adopt it (data directory untrusted); mismatched fields: [{}], engine effective max_file_size remains {} bytes.",
                    mismatched_fields.join(", "),
                    loaded_cfg.max_file_size
                )
            };
            (SettingsApplyState::SavedNotAdoptedByEngine, detail)
        } else if service_running {
            (
                SettingsApplyState::SavedPendingLiveReload,
                "Saved to config.json and verified adopted across all scan fields by local SDK engine; running background service has not confirmed reload yet."
                    .to_string(),
            )
        } else {
            (
                SettingsApplyState::SavedAndAppliedToLocalEngine,
                "Saved to config.json and verified adopted across all scan fields by local SDK engine; next scan applies the new settings."
                    .to_string(),
            )
        };
        Ok(SettingsApplyReceipt {
            saved_to_disk: true,
            local_engine_invalidated: true,
            // Disk write alone NEVER proves a separate daemon reloaded config.
            live_service_confirmed: false,
            effective_max_file_size: loaded_cfg.max_file_size,
            apply_state,
            note,
            settings,
            per_field_adoption,
            mismatched_fields,
        })
    }
}

/// Evaluate per-field adoption across all 7 scan settings, `yara_levels`,
/// `update_server_url`, and redacted `vt_api_key` presence (R4-09 / H5-01..H5-03).
pub fn evaluate_per_field_adoption(
    settings: &Settings,
    loaded_cfg: &ScanConfig,
    dir_trusted: bool,
    service_running: bool,
) -> (Vec<FieldAdoptionStatus>, Vec<String>) {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let instance_id = format!("sdk-pid-{}", std::process::id());
    let source = if dir_trusted {
        format!("config.json ({:?})", settings.source.layout)
    } else {
        "builtin_defaults (data_dir_untrusted)".to_string()
    };

    let mut fields = Vec::with_capacity(10);
    let mut mismatched = Vec::new();

    let mut push_scan = |name: &str, saved: String, loaded: String, matches_val: bool, disabled: bool| {
        let (state, reason) = if disabled {
            (
                FieldAdoptionState::DisabledByDependency,
                Some("scan_archives is disabled; max_archive_depth is preserved but inactive".to_string()),
            )
        } else if !dir_trusted {
            mismatched.push(name.to_string());
            (
                FieldAdoptionState::SavedNotAdopted,
                Some("data directory is untrusted; engine uses built-in defaults".to_string()),
            )
        } else if !matches_val {
            mismatched.push(name.to_string());
            (
                FieldAdoptionState::SavedNotAdopted,
                Some(format!("saved={saved} differs from engine loaded={loaded}")),
            )
        } else if service_running {
            (
                FieldAdoptionState::PendingLiveReload,
                Some("adopted by next local SDK scan; running service has not confirmed reload".to_string()),
            )
        } else {
            (FieldAdoptionState::Adopted, None)
        };
        fields.push(FieldAdoptionStatus {
            field: name.to_string(),
            requested: Some(saved.clone()),
            saved: Some(saved),
            loaded: Some(loaded),
            source: source.clone(),
            consumer: "sdk_scan_engine".to_string(),
            instance_id: instance_id.clone(),
            generation: 1,
            observed_at_unix: now_unix,
            state,
            reason,
        });
    };

    push_scan(
        "max_file_size",
        settings.max_file_size.to_string(),
        loaded_cfg.max_file_size.to_string(),
        loaded_cfg.max_file_size == settings.max_file_size,
        false,
    );
    let loaded_threads = u32::try_from(loaded_cfg.scan_threads).unwrap_or(u32::MAX);
    push_scan(
        "scan_threads",
        settings.scan_threads.to_string(),
        loaded_threads.to_string(),
        loaded_threads == settings.scan_threads,
        false,
    );
    push_scan(
        "timeout_per_file_ms",
        settings.timeout_per_file_ms.to_string(),
        loaded_cfg.timeout_per_file_ms.to_string(),
        loaded_cfg.timeout_per_file_ms == settings.timeout_per_file_ms,
        false,
    );
    push_scan(
        "heuristic_threshold",
        settings.heuristic_threshold.to_string(),
        loaded_cfg.heuristic_threshold.to_string(),
        loaded_cfg.heuristic_threshold == settings.heuristic_threshold,
        false,
    );
    push_scan(
        "scan_archives",
        settings.scan_archives.to_string(),
        loaded_cfg.scan_archives.to_string(),
        loaded_cfg.scan_archives == settings.scan_archives,
        false,
    );
    push_scan(
        "max_archive_depth",
        settings.max_archive_depth.to_string(),
        loaded_cfg.max_archive_depth.to_string(),
        loaded_cfg.max_archive_depth == settings.max_archive_depth,
        !settings.scan_archives && !loaded_cfg.scan_archives,
    );
    // Count-only comparison for exclude_paths to avoid echoing full paths in health summaries.
    let saved_ex = settings.exclude_paths.len();
    let loaded_ex = loaded_cfg.exclude_paths.len();
    let ex_match = settings
        .exclude_paths
        .iter()
        .all(|p| loaded_cfg.exclude_paths.contains(p));
    push_scan(
        "exclude_paths",
        format!("{saved_ex} configured"),
        format!("{loaded_ex} effective"),
        ex_match,
        false,
    );

    // update_server_url: custom URLs are currently rejected by both SDK and CLI.
    let (url_state, url_reason) = match settings.update_server_url.as_deref() {
        Some(u) if !u.trim().is_empty() => (
            FieldAdoptionState::ConsumerUnsupported,
            Some("custom update_server_url is rejected by both SDK and CLI; clear it to use the signed default source or use --from-dir".to_string()),
        ),
        _ => (FieldAdoptionState::Unset, None),
    };
    fields.push(FieldAdoptionStatus {
        field: "update_server_url".to_string(),
        requested: settings.update_server_url.clone(),
        saved: settings.update_server_url.clone(),
        loaded: None,
        source: source.clone(),
        consumer: "updater".to_string(),
        instance_id: instance_id.clone(),
        generation: 1,
        observed_at_unix: now_unix,
        state: url_state,
        reason: url_reason,
    });

    // vt_api_key: redacted presence only; SDK never forwards VT keys to the scan engine.
    let vt_present = if settings.vt_api_key_set { "set" } else { "unset" };
    fields.push(FieldAdoptionStatus {
        field: "vt_api_key".to_string(),
        requested: Some(vt_present.to_string()),
        saved: Some(vt_present.to_string()),
        loaded: Some("not_used_by_sdk_engine".to_string()),
        source: source.clone(),
        consumer: "cli_optional_cloud_lookup".to_string(),
        instance_id: instance_id.clone(),
        generation: 1,
        observed_at_unix: now_unix,
        state: if settings.vt_api_key_set {
            FieldAdoptionState::RedactedConfigured
        } else {
            FieldAdoptionState::Unset
        },
        reason: Some("secret value is redacted; SDK scans do not transmit VirusTotal keys".to_string()),
    });

    // yara_levels: report override count from the loaded ScanConfig.
    let yara_override_count = loaded_cfg.yara_levels.rules.len() + loaded_cfg.yara_levels.sources.len();
    fields.push(FieldAdoptionStatus {
        field: "yara_levels".to_string(),
        requested: None,
        saved: Some(format!("{yara_override_count} active overrides")),
        loaded: Some(format!(
            "{} rule overrides, {} source overrides",
            loaded_cfg.yara_levels.rules.len(),
            loaded_cfg.yara_levels.sources.len()
        )),
        source,
        consumer: "sdk_scan_engine".to_string(),
        instance_id,
        generation: 1,
        observed_at_unix: now_unix,
        state: if !dir_trusted {
            FieldAdoptionState::SavedNotAdopted
        } else if yara_override_count > 0 {
            FieldAdoptionState::Adopted
        } else {
            FieldAdoptionState::Unset
        },
        reason: (!dir_trusted).then(|| "data directory untrusted; built-in YARA levels active".to_string()),
    });

    (fields, mismatched)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    #[allow(clippy::unwrap_used)]
    fn out_of_range_timeout_on_read_keeps_the_default() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.json");
        std::fs::write(&file, r#"{"scan": {"timeout_per_file_ms": 5}}"#).unwrap();
        assert_eq!(load_scan_config(dir.path(), &file).unwrap().timeout_per_file_ms, 30_000);
        std::fs::write(&file, r#"{"timeout_per_file_ms": 2000}"#).unwrap();
        assert_eq!(load_scan_config(dir.path(), &file).unwrap().timeout_per_file_ms, 2000);
        for (ms, expected) in [(100, 100), (600_000, 600_000), (99, 30_000), (600_001, 30_000)] {
            std::fs::write(&file, format!(r#"{{"timeout_per_file_ms": {ms}}}"#)).unwrap();
            assert_eq!(
                load_scan_config(dir.path(), &file).unwrap().timeout_per_file_ms,
                expected,
                "{ms}"
            );
        }
    }

    #[test]
    fn url_validation() {
        assert!(validate_url("https://updates.example.org/x").is_ok());
        assert!(validate_url("http://127.0.0.1:8080/").is_ok());
        assert!(validate_url("http://[::1]/").is_ok());
        assert!(validate_url("http://localhost/").is_ok());
        assert!(validate_url("http://example.org/").is_err());
        assert!(validate_url("ftp://example.org/").is_err());
        assert!(validate_url("https://user:pw@example.org/").is_err());
        assert!(validate_url("https://user@example.org/").is_err());
        assert!(validate_url(&format!("https://example.org/{}", "a".repeat(2_100))).is_err());
        assert!(validate_url("not a url").is_err());
    }

    #[test]
    fn key_validation() {
        assert!(validate_key("abc123").is_ok());
        assert!(validate_key("").is_err());
        assert!(validate_key("has space").is_err());
        assert!(validate_key("ctl\u{1b}").is_err());
        assert!(validate_key(&"k".repeat(257)).is_err());
    }

    #[test]
    fn settings_patch_deserialises_the_secret() {
        let patch: SettingsPatch = serde_json::from_str(r#"{"vt_api_key": {"set": "abc"}}"#).unwrap();
        assert_eq!(patch.vt_api_key, Some(SecretUpdate::Set("abc".to_string())));
        let patch: SettingsPatch = serde_json::from_str(r#"{"vt_api_key": "clear"}"#).unwrap();
        assert_eq!(patch.vt_api_key, Some(SecretUpdate::Clear));
        assert_eq!(patch.update_server_url, None);
        let patch: SettingsPatch = serde_json::from_str(r#"{"update_server_url": null}"#).unwrap();
        assert_eq!(patch.update_server_url, Some(None));
        let patch: SettingsPatch = serde_json::from_str(r#"{"update_server_url": "https://u.example"}"#).unwrap();
        assert_eq!(patch.update_server_url, Some(Some("https://u.example".to_string())));
    }

    #[test]
    fn secret_update_debug_redacts() {
        assert_eq!(
            format!("{:?}", SecretUpdate::Set("hunter2".to_string())),
            "Set(<redacted>)"
        );
    }

    #[test]
    fn load_scan_config_reads_yara_levels() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.json");
        fs::write(
            &file,
            r#"{"yara_levels": {"rules": {"R": "info", "Bad*": "info"}, "sources": {"icewater": {"max": "low"}}}}"#,
        )
        .unwrap();
        let config = load_scan_config(dir.path(), &file).unwrap();
        assert_eq!(config.yara_levels.rules.len(), 1);
        assert_eq!(config.yara_levels.sources.len(), 1);

        // Absent key, or no file: no overrides.
        fs::write(&file, "{}").unwrap();
        assert!(load_scan_config(dir.path(), &file).unwrap().yara_levels.is_empty());
        let missing = dir.path().join("missing.json");
        assert!(load_scan_config(dir.path(), &missing).unwrap().yara_levels.is_empty());
    }

    #[test]
    fn load_scan_config_reports_an_unparsable_file_to_the_caller() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.json");
        // Trailing comma: a syntax slip must not drop the overrides silently.
        fs::write(
            &file,
            r#"{"vt_api_key": "SECRET", "yara_levels": {"rules": {"R": "info",}}}"#,
        )
        .unwrap();
        match load_scan_config(dir.path(), &file) {
            Err(SdkError::Corrupt { what, detail }) => {
                assert_eq!(what, "config.json");
                assert!(detail.contains("line 1 column"), "{detail}");
                assert!(!detail.contains("SECRET"), "{detail}");
            }
            other => panic!("expected Corrupt, got {other:?}"),
        }
    }

    /// Audit M1: given a data directory path through a link, the SDK's
    /// configuration carries one trust decision and takes every location
    /// from the directory it judged.
    #[cfg(unix)]
    #[test]
    fn scan_config_locations_come_from_the_judged_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().canonicalize().unwrap().join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("config.json"), r#"{"max_file_size": 7}"#).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let config = load_scan_config(&link, &link.join("config.json")).unwrap();
        assert_eq!(config.max_file_size, 7);
        assert_eq!(config.product_data_dir.as_deref(), Some(real.as_path()));
        assert_eq!(config.signatures_dir, real.join("signatures"));
        assert_eq!(config.yara_rules_dir, real.join("yara"));
        assert_eq!(config.quarantine_dir, real.join("quarantine"));
        let trust = config.data_dir_trust.as_deref().unwrap();
        assert!(trust.is_trusted());
        assert_eq!(trust.work_dir(), Some(real.as_path()));
    }

    #[cfg(unix)]
    #[test]
    fn untrusted_data_dir_config_json_not_read_by_sdk() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().canonicalize().unwrap().join("d");
        fs::create_dir(&dd).unwrap();
        let file = dd.join("config.json");
        fs::write(
            &file,
            r#"{"exclude_paths": ["/"], "max_file_size": 7, "yara_levels": {"rules": {"R": "info"}}}"#,
        )
        .unwrap();
        let trusted = load_scan_config(&dd, &file).unwrap();
        assert_eq!(trusted.exclude_paths, ["/"]);
        assert_eq!(trusted.product_data_dir.as_deref(), Some(dd.as_path()));
        fs::set_permissions(&dd, fs::Permissions::from_mode(0o777)).unwrap();
        let untrusted = load_scan_config(&dd, &file).unwrap();
        assert_eq!(untrusted.exclude_paths, [] as [std::string::String; 0]);
        assert!(untrusted.yara_levels.is_empty());
        assert_eq!(untrusted.max_file_size, ScanConfig::default().max_file_size);
        assert_eq!(untrusted.product_data_dir.as_deref(), Some(dd.as_path()));
    }

    /// Design 6 (batch 1d audit P2-1, settings half): the settings lock is
    /// held by the blocking write, not by the caller's future: dropping the
    /// future while the write waits keeps the lock until the write ends, and
    /// the next save sees the first one's result.
    // The test thread blocks on the gate while the spawned caller runs: a
    // current-thread runtime would never poll that caller.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn save_settings_lock_outlives_dropped_future() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().canonicalize().unwrap().join("data");
        let sdk = Sdk::open(crate::SdkOptions::new(data_dir)).unwrap();
        let gate = &sdk.inner.test_hooks.save_gate;
        gate.close();
        let first = tokio::spawn({
            let sdk = sdk.clone();
            async move {
                sdk.save_settings(SettingsPatch {
                    max_file_size: Some(4096),
                    ..SettingsPatch::default()
                })
                .await
            }
        });
        assert!(
            gate.wait_for_waiter(std::time::Duration::from_secs(30)),
            "the save did not start"
        );
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert!(
            sdk.inner.config_lock.try_lock().is_err(),
            "the lock was released with the dropped future"
        );
        gate.open();
        let second = sdk
            .save_settings(SettingsPatch {
                scan_archives: Some(false),
                ..SettingsPatch::default()
            })
            .await
            .unwrap();
        assert_eq!(
            second.max_file_size, 4096,
            "the first write did not complete before the second"
        );
        assert!(!second.scan_archives);
    }

    /// Contract A8: a symbolic link at `config.json` is neither followed
    /// for reading nor written through; its target keeps its content.
    #[cfg(unix)]
    #[tokio::test]
    async fn save_settings_refuses_symlinked_config() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let data_dir = base.join("data");
        fs::create_dir(&data_dir).unwrap();
        let outside = base.join("outside.json");
        fs::write(&outside, "{}").unwrap();
        std::os::unix::fs::symlink(&outside, data_dir.join("config.json")).unwrap();
        let sdk = Sdk::open(crate::SdkOptions::new(data_dir)).unwrap();
        let result = sdk
            .save_settings(SettingsPatch {
                max_file_size: Some(4096),
                ..SettingsPatch::default()
            })
            .await;
        assert!(
            matches!(
                result,
                Err(SdkError::Refused {
                    reason: crate::Refusal::Symlink,
                    ..
                })
            ),
            "{result:?}"
        );
        assert_eq!(fs::read_to_string(&outside).unwrap(), "{}");
    }

    /// Audit F-5: a refused `config.json` says which file and why, for the
    /// engine build (`load_scan_config`) as for a save: a symbolic link and
    /// a directory are refusals naming its path, a file over 1 MiB is
    /// corrupt with the limit and its size.
    #[cfg(unix)]
    #[tokio::test]
    async fn config_refusals_name_the_file_and_the_reason() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().canonicalize().unwrap().join("data");
        fs::create_dir(&data_dir).unwrap();
        let file = data_dir.join("config.json");
        let sdk = Sdk::open(crate::SdkOptions::new(data_dir.clone())).unwrap();
        let save = || {
            sdk.save_settings(SettingsPatch {
                scan_archives: Some(false),
                ..SettingsPatch::default()
            })
        };
        let names_file = |e: &SdkError| {
            let text = e.to_string();
            assert!(text.contains("config.json"), "{text}");
        };

        std::os::unix::fs::symlink(data_dir.join("elsewhere.json"), &file).unwrap();
        for err in [
            save().await.unwrap_err(),
            load_scan_config(&data_dir, &file).unwrap_err(),
        ] {
            assert!(
                matches!(&err, SdkError::Refused { reason: crate::Refusal::Symlink, path: Some(p), .. } if p.as_path() == file),
                "{err:?}"
            );
            names_file(&err);
        }
        fs::remove_file(&file).unwrap();

        fs::create_dir(&file).unwrap();
        let err = save().await.unwrap_err();
        assert!(
            matches!(&err, SdkError::Refused { reason: crate::Refusal::NotARegularFile, path: Some(p), .. } if p.as_path() == file),
            "{err:?}"
        );
        names_file(&err);
        fs::remove_dir(&file).unwrap();

        fs::File::create(&file).unwrap().set_len(CONFIG_MAX + 1).unwrap();
        for err in [
            save().await.unwrap_err(),
            load_scan_config(&data_dir, &file).unwrap_err(),
        ] {
            match &err {
                SdkError::Corrupt { what, detail } => {
                    assert_eq!(*what, "config.json");
                    assert!(detail.contains(&format!("larger than {CONFIG_MAX} bytes")), "{detail}");
                    assert!(detail.contains(&format!("{} bytes", CONFIG_MAX + 1)), "{detail}");
                }
                other => panic!("{other:?}"),
            }
            names_file(&err);
        }
        // Nothing was written in any case.
        assert_eq!(fs::metadata(&file).unwrap().len(), CONFIG_MAX + 1);
    }

    #[tokio::test]
    async fn r2_04_save_settings_receipt_separates_disk_save_from_live_service_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let sdk = Sdk::open(crate::SdkOptions::new(dir.path())).unwrap();

        // Invalid patch fails cleanly without writing config.json.
        let bad = SettingsPatch {
            heuristic_threshold: Some(150),
            ..SettingsPatch::default()
        };
        assert!(sdk.save_settings_with_receipt(bad).await.is_err());
        assert!(!dir.path().join("config.json").exists());

        // Valid patch saves atomically and never fakes live_service_confirmed=true.
        let good = SettingsPatch {
            heuristic_threshold: Some(72),
            ..SettingsPatch::default()
        };
        let receipt = sdk.save_settings_with_receipt(good).await.unwrap();
        assert!(receipt.saved_to_disk);
        assert!(receipt.local_engine_invalidated);
        assert!(!receipt.live_service_confirmed);
        assert_eq!(receipt.settings.heuristic_threshold, 72);
    }
}
