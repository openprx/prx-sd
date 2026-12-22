//! The scan settings of `config.json`, read the same way by every consumer
//! (P012-4, audit B03).
//!
//! `sd scan`, `sd scan-usb`, `sd scan-memory`, `sd monitor`, `sd daemon`,
//! `sd trust baseline` and the SDK (and through it the TUI) build their engine
//! configuration with [`apply_file_settings`], so a key in `config.json`
//! means the same thing in each of them. The caller reads the file only when
//! the data directory is trusted (P008 batch 2 design 5.5).
//!
//! The file has two layouts: first-run setup and the SDK write the keys at
//! the top level, `sd config set scan.<key>` writes them in a nested `scan`
//! object. A key is read at the top level first, then in `scan`; `null` counts
//! as absent.
//!
//! | Top-level key | Nested key | Applied by |
//! |---|---|---|
//! | `max_file_size` | `scan.max_file_size` | every consumer |
//! | `scan_threads` | `scan.threads` | every consumer (at most [`MAX_SCAN_THREADS`]) |
//! | `timeout_per_file_ms` | `scan.timeout_per_file_ms` | every consumer (in [`TIMEOUT_PER_FILE_MS_RANGE`]) |
//! | `heuristic_threshold` | `scan.heuristic_threshold` | every consumer |
//! | `scan_archives` | `scan.scan_archives` | every consumer |
//! | `max_archive_depth` | `scan.max_archive_depth` | every consumer |
//! | `yara_levels` | none | every consumer |
//! | `exclude_paths` | `scan.exclude_paths` | when [`Extras::exclude_paths`] is set |
//! | `vt_api_key` | `scan.vt_api_key` | when [`Extras::vt_api_key`] is set |
//!
//! A value of the wrong type, or a timeout outside its range, is skipped with
//! a warning in the log and the value the configuration had stays.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::config::{ScanConfig, TIMEOUT_PER_FILE_MS_RANGE};
use crate::yara_levels::YaraLevels;

/// A setting as stored: its top-level key and its key in the nested `scan`
/// object, if it has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    /// The top-level key.
    pub flat: &'static str,
    /// The key in the nested `scan` object.
    pub nested: Option<&'static str>,
}

/// Canonical validated byte range for `max_file_size` across Core, CLI, SDK,
/// and TUI (`1 KiB..=4 GiB`, R2-13).
pub const MAX_FILE_SIZE_RANGE: std::ops::RangeInclusive<u64> = 1024..=(4 * 1024 * 1024 * 1024);

/// `max_file_size`: the largest file scanned, in bytes.
pub const MAX_FILE_SIZE: Field = Field {
    flat: "max_file_size",
    nested: Some("max_file_size"),
};
/// `scan_threads` (nested `scan.threads`).
pub const SCAN_THREADS: Field = Field {
    flat: "scan_threads",
    nested: Some("threads"),
};
/// `timeout_per_file_ms`: the disk YARA tier's time limit (design 7.2).
pub const TIMEOUT: Field = Field {
    flat: "timeout_per_file_ms",
    nested: Some("timeout_per_file_ms"),
};
/// `heuristic_threshold`.
pub const HEURISTIC: Field = Field {
    flat: "heuristic_threshold",
    nested: Some("heuristic_threshold"),
};
/// `scan_archives`.
pub const ARCHIVES: Field = Field {
    flat: "scan_archives",
    nested: Some("scan_archives"),
};
/// `max_archive_depth`.
pub const ARCHIVE_DEPTH: Field = Field {
    flat: "max_archive_depth",
    nested: Some("max_archive_depth"),
};
/// `exclude_paths`.
pub const EXCLUDES: Field = Field {
    flat: "exclude_paths",
    nested: Some("exclude_paths"),
};
/// `vt_api_key`.
pub const VT_KEY: Field = Field {
    flat: "vt_api_key",
    nested: Some("vt_api_key"),
};

/// The scan settings, in the order of the table above.
pub const SCAN_FIELDS: [&Field; 8] = [
    &MAX_FILE_SIZE,
    &SCAN_THREADS,
    &TIMEOUT,
    &HEURISTIC,
    &ARCHIVES,
    &ARCHIVE_DEPTH,
    &EXCLUDES,
    &VT_KEY,
];

/// Most scan threads taken from the file; a larger value is cut to this.
pub const MAX_SCAN_THREADS: u32 = 1024;

/// The nested `scan` object, when there is one.
pub fn nested(doc: &Map<String, Value>) -> Option<&Map<String, Value>> {
    doc.get("scan").and_then(Value::as_object)
}

/// The stored value of a field: top level first, then nested; `null` counts
/// as absent.
pub fn lookup<'a>(doc: &'a Map<String, Value>, field: &Field) -> Option<&'a Value> {
    let flat = doc.get(field.flat).filter(|v| !v.is_null());
    flat.or_else(|| {
        field
            .nested
            .and_then(|key| nested(doc)?.get(key))
            .filter(|v| !v.is_null())
    })
}

/// The stored value of a field as `T`; `default` when it is absent, or, with
/// a warning in the log, when it has the wrong type.
pub fn typed<T: serde::de::DeserializeOwned>(doc: &Map<String, Value>, field: &Field, default: T) -> T {
    match lookup(doc, field) {
        None => default,
        Some(value) => serde_json::from_value(value.clone()).unwrap_or_else(|e| {
            tracing::warn!(key = field.flat, error = %e, "config.json: ignoring a value of the wrong type");
            default
        }),
    }
}

/// `timeout_per_file_ms` of the file. `Ok(None)` when it is not set; `Err`
/// with the warning when the value is not an integer in
/// [`TIMEOUT_PER_FILE_MS_RANGE`].
pub fn timeout_ms(doc: &Map<String, Value>) -> Result<Option<u64>, String> {
    let Some(value) = lookup(doc, &TIMEOUT) else {
        return Ok(None);
    };
    match value.as_u64() {
        Some(ms) if TIMEOUT_PER_FILE_MS_RANGE.contains(&ms) => Ok(Some(ms)),
        _ => Err(format!(
            "config.json: timeout_per_file_ms must be an integer from {} to {} (milliseconds); using the default of {} ms",
            TIMEOUT_PER_FILE_MS_RANGE.start(),
            TIMEOUT_PER_FILE_MS_RANGE.end(),
            ScanConfig::default().timeout_per_file_ms
        )),
    }
}

/// The `exclude_paths` entries of the file: its non-empty strings; anything
/// else in the list is skipped. A value that is not a list is skipped with a
/// warning.
pub fn exclude_paths(doc: &Map<String, Value>) -> Vec<String> {
    match lookup(doc, &EXCLUDES) {
        None => Vec::new(),
        Some(Value::Array(entries)) => entries
            .iter()
            .filter_map(Value::as_str)
            .filter(|e| !e.is_empty())
            .map(str::to_string)
            .collect(),
        Some(_) => {
            tracing::warn!("config.json: exclude_paths is not a list; ignored");
            Vec::new()
        }
    }
}

/// The `yara_levels` of the file, `None` when the key is absent; invalid
/// entries are skipped, each with a warning in the log.
pub fn yara_levels(doc: &Map<String, Value>) -> Option<YaraLevels> {
    let value = doc.get("yara_levels")?;
    let (levels, warnings) = YaraLevels::from_config_value(value);
    for warning in &warnings {
        tracing::warn!("config.json: {warning}");
    }
    Some(levels)
}

/// What a consumer takes from `config.json` besides the settings every
/// consumer applies.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Extras {
    /// Add `exclude_paths` to the configuration's exclusions. The CLI sets it
    /// only for root's own configuration (P008 batch 2 design 4.9: a user's
    /// `config.json` is writable by user-level malware); the SDK sets it, as
    /// the TUI's Settings screen is where a user keeps their exclusions.
    pub exclude_paths: bool,
    /// Set `vt_api_key`: `sd scan`, whose file targets and `--no-recursive`
    /// scans query `VirusTotal` (only the single-file path of the engine does).
    /// The SDK never gives the key to the engine.
    pub vt_api_key: bool,
}

/// Apply the scan settings of `doc` to `config`; a key that is absent keeps
/// the value `config` has. See the module documentation for the keys.
pub fn apply_file_settings(config: &mut ScanConfig, doc: &Map<String, Value>, extras: Extras) {
    config.max_file_size = typed(doc, &MAX_FILE_SIZE, config.max_file_size);
    let threads = typed(
        doc,
        &SCAN_THREADS,
        u32::try_from(config.scan_threads).unwrap_or(MAX_SCAN_THREADS),
    );
    config.scan_threads = usize::try_from(threads.min(MAX_SCAN_THREADS)).unwrap_or(1);
    match timeout_ms(doc) {
        Ok(Some(ms)) => config.timeout_per_file_ms = ms,
        Ok(None) => {}
        Err(warning) => tracing::warn!("{warning}"),
    }
    config.heuristic_threshold = typed(doc, &HEURISTIC, config.heuristic_threshold);
    config.scan_archives = typed(doc, &ARCHIVES, config.scan_archives);
    config.max_archive_depth = typed(doc, &ARCHIVE_DEPTH, config.max_archive_depth);
    if let Some(levels) = yara_levels(doc) {
        config.yara_levels = levels;
    }
    if extras.exclude_paths {
        config.exclude_paths.extend(exclude_paths(doc));
    }
    if extras.vt_api_key {
        let key: String = typed(doc, &VT_KEY, String::new());
        if !key.is_empty() {
            config.vt_api_key = key;
        }
    }
}

/// Where an effective setting value originated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingSource {
    Default,
    TopLevel,
    NestedAlias,
}

/// Which subsystem consumes a setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingScope {
    Scan,
    Monitor,
    Realtime,
    Quarantine,
    Update,
    Integration,
}

/// Effective configuration metadata for one field (stored vs effective,
/// origin, consumer scope, restart requirement, and redaction status).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveFieldReport {
    pub key: String,
    pub stored: Option<Value>,
    pub effective: Value,
    pub source: SettingSource,
    pub scope: SettingScope,
    pub restart_required: bool,
    pub redacted: bool,
}

/// Immutable security or program keys that can never be overridden via config.
const IMMUTABLE_KEYS: &[&str] = &[
    "data_dir_trust",
    "trust_override",
    "disable_signature_verify",
    "bypass_trust",
];

fn is_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("api_key") || lower.contains("secret") || lower.contains("password") || lower.contains("token")
}

/// Redact credential values in a JSON config tree before display or logging.
///
/// Non-empty secret strings become `"[SET]"`; empty/null values remain `null`.
#[must_use]
pub fn redact_config_for_display(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_secret_key(k) {
                    let redacted = match v {
                        Value::String(s) if !s.trim().is_empty() => Value::String("[SET]".to_string()),
                        Value::Null | Value::String(_) => Value::Null,
                        _ => Value::String("[SET]".to_string()),
                    };
                    out.insert(k.clone(), redacted);
                } else {
                    out.insert(k.clone(), redact_config_for_display(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_config_for_display).collect()),
        other => other.clone(),
    }
}

/// Remove a key from the nested `scan` object if present, pruning `scan` if it
/// becomes empty.
fn remove_nested_scan_key(doc: &mut Map<String, Value>, nested_key: &str) {
    let remove_scan = if let Some(Value::Object(scan)) = doc.get_mut("scan") {
        scan.remove(nested_key);
        scan.is_empty()
    } else {
        false
    };
    if remove_scan {
        doc.remove("scan");
    }
}

/// Set a nested key under `<section>.<field>`, creating `<section>` if needed.
fn set_section_key(doc: &mut Map<String, Value>, section: &str, field: &str, value: Value) {
    let entry = doc
        .entry(section.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !entry.is_object() {
        *entry = Value::Object(Map::new());
    }
    if let Some(obj) = entry.as_object_mut() {
        obj.insert(field.to_string(), value);
    }
}

/// Validate and apply a single configuration patch to `doc`.
///
/// Normalizes scan aliases to canonical top-level keys, preserves existing
/// unknown extension keys, and rejects new unknown keys, immutable keys, or
/// invalid types and ranges.
#[allow(clippy::too_many_lines)]
pub fn apply_validated_patch(
    doc: &mut Map<String, Value>,
    key: &str,
    value: &Value,
) -> Result<EffectiveFieldReport, String> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return Err("configuration key must not be empty".to_string());
    }
    if IMMUTABLE_KEYS.iter().any(|k| k.eq_ignore_ascii_case(trimmed)) {
        return Err(format!("configuration key '{trimmed}' is immutable and cannot be set"));
    }

    match trimmed {
        "max_file_size" | "scan.max_file_size" => {
            let n = value
                .as_u64()
                .filter(|n| MAX_FILE_SIZE_RANGE.contains(n))
                .ok_or_else(|| {
                    format!(
                        "max_file_size must be an integer between {} and {} (bytes)",
                        MAX_FILE_SIZE_RANGE.start(),
                        MAX_FILE_SIZE_RANGE.end()
                    )
                })?;
            doc.insert("max_file_size".to_string(), Value::from(n));
            remove_nested_scan_key(doc, "max_file_size");
            Ok(EffectiveFieldReport {
                key: "max_file_size".to_string(),
                stored: Some(Value::from(n)),
                effective: Value::from(n),
                source: SettingSource::TopLevel,
                scope: SettingScope::Scan,
                restart_required: false,
                redacted: false,
            })
        }
        "scan_threads" | "scan.threads" => {
            let effective = match &value {
                Value::Null => Value::Null,
                v => {
                    let n = v
                        .as_u64()
                        .filter(|&n| (1..=u64::from(MAX_SCAN_THREADS)).contains(&n))
                        .ok_or_else(|| {
                            format!("scan_threads must be null or an integer between 1 and {MAX_SCAN_THREADS}")
                        })?;
                    Value::from(n)
                }
            };
            if effective.is_null() {
                doc.remove("scan_threads");
            } else {
                doc.insert("scan_threads".to_string(), effective.clone());
            }
            remove_nested_scan_key(doc, "threads");
            Ok(EffectiveFieldReport {
                key: "scan_threads".to_string(),
                stored: (!effective.is_null()).then(|| effective.clone()),
                effective,
                source: SettingSource::TopLevel,
                scope: SettingScope::Scan,
                restart_required: false,
                redacted: false,
            })
        }
        "timeout_per_file_ms" | "scan.timeout_per_file_ms" => {
            let ms = value
                .as_u64()
                .filter(|ms| TIMEOUT_PER_FILE_MS_RANGE.contains(ms))
                .ok_or_else(|| {
                    format!(
                        "timeout_per_file_ms must be an integer between {} and {}",
                        TIMEOUT_PER_FILE_MS_RANGE.start(),
                        TIMEOUT_PER_FILE_MS_RANGE.end()
                    )
                })?;
            doc.insert("timeout_per_file_ms".to_string(), Value::from(ms));
            remove_nested_scan_key(doc, "timeout_per_file_ms");
            Ok(EffectiveFieldReport {
                key: "timeout_per_file_ms".to_string(),
                stored: Some(Value::from(ms)),
                effective: Value::from(ms),
                source: SettingSource::TopLevel,
                scope: SettingScope::Scan,
                restart_required: false,
                redacted: false,
            })
        }
        "heuristic_threshold" | "scan.heuristic_threshold" => {
            // Heuristic suspicious floor is 30; malicious threshold must exceed it (31..=100).
            const SUSPICIOUS_FLOOR: u64 = 30;
            let n = value
                .as_u64()
                .filter(|&n| (SUSPICIOUS_FLOOR + 1..=100).contains(&n))
                .ok_or_else(|| {
                    format!(
                        "heuristic_threshold must be an integer between {} and 100 (strictly above suspicious floor {SUSPICIOUS_FLOOR})",
                        SUSPICIOUS_FLOOR + 1
                    )
                })?;
            doc.insert("heuristic_threshold".to_string(), Value::from(n));
            remove_nested_scan_key(doc, "heuristic_threshold");
            Ok(EffectiveFieldReport {
                key: "heuristic_threshold".to_string(),
                stored: Some(Value::from(n)),
                effective: Value::from(n),
                source: SettingSource::TopLevel,
                scope: SettingScope::Scan,
                restart_required: false,
                redacted: false,
            })
        }
        "scan_archives" | "scan.scan_archives" => {
            let b = value
                .as_bool()
                .ok_or_else(|| "scan_archives must be a boolean (true/false)".to_string())?;
            doc.insert("scan_archives".to_string(), Value::from(b));
            remove_nested_scan_key(doc, "scan_archives");
            Ok(EffectiveFieldReport {
                key: "scan_archives".to_string(),
                stored: Some(Value::from(b)),
                effective: Value::from(b),
                source: SettingSource::TopLevel,
                scope: SettingScope::Scan,
                restart_required: false,
                redacted: false,
            })
        }
        "max_archive_depth" | "scan.max_archive_depth" => {
            let n = value
                .as_u64()
                .filter(|&n| n <= 32)
                .ok_or_else(|| "max_archive_depth must be an integer between 0 and 32".to_string())?;
            doc.insert("max_archive_depth".to_string(), Value::from(n));
            remove_nested_scan_key(doc, "max_archive_depth");
            Ok(EffectiveFieldReport {
                key: "max_archive_depth".to_string(),
                stored: Some(Value::from(n)),
                effective: Value::from(n),
                source: SettingSource::TopLevel,
                scope: SettingScope::Scan,
                restart_required: false,
                redacted: false,
            })
        }
        "exclude_paths" | "scan.exclude_paths" => {
            let arr = value
                .as_array()
                .ok_or_else(|| "exclude_paths must be a JSON array of non-empty strings".to_string())?;
            let mut clean = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "exclude_paths entries must be non-empty strings".to_string())?;
                clean.push(Value::String(s.to_string()));
            }
            let stored = Value::Array(clean);
            doc.insert("exclude_paths".to_string(), stored.clone());
            remove_nested_scan_key(doc, "exclude_paths");
            Ok(EffectiveFieldReport {
                key: "exclude_paths".to_string(),
                stored: Some(stored.clone()),
                effective: stored,
                source: SettingSource::TopLevel,
                scope: SettingScope::Scan,
                restart_required: false,
                redacted: false,
            })
        }
        "vt_api_key" | "scan.vt_api_key" => {
            let stored_str = match &value {
                Value::Null => None,
                Value::String(s) if s.trim().is_empty() => None,
                Value::String(s) => Some(s.clone()),
                _ => return Err("vt_api_key must be a string or null".to_string()),
            };
            if let Some(s) = &stored_str {
                doc.insert("vt_api_key".to_string(), Value::String(s.clone()));
            } else {
                doc.remove("vt_api_key");
            }
            remove_nested_scan_key(doc, "vt_api_key");
            let redacted_val = stored_str
                .as_ref()
                .map_or(Value::Null, |_| Value::String("[SET]".to_string()));
            Ok(EffectiveFieldReport {
                key: "vt_api_key".to_string(),
                stored: Some(redacted_val.clone()),
                effective: redacted_val,
                source: SettingSource::TopLevel,
                scope: SettingScope::Integration,
                restart_required: false,
                redacted: true,
            })
        }
        "realtime.network_fs" => {
            let b = value
                .as_bool()
                .ok_or_else(|| "realtime.network_fs must be a boolean".to_string())?;
            set_section_key(doc, "realtime", "network_fs", Value::from(b));
            Ok(EffectiveFieldReport {
                key: "realtime.network_fs".to_string(),
                stored: Some(Value::from(b)),
                effective: Value::from(b),
                source: SettingSource::TopLevel,
                scope: SettingScope::Realtime,
                restart_required: true,
                redacted: false,
            })
        }
        "monitor.block_mode" => {
            let b = value
                .as_bool()
                .ok_or_else(|| "monitor.block_mode must be a boolean".to_string())?;
            set_section_key(doc, "monitor", "block_mode", Value::from(b));
            Ok(EffectiveFieldReport {
                key: "monitor.block_mode".to_string(),
                stored: Some(Value::from(b)),
                effective: Value::from(b),
                source: SettingSource::TopLevel,
                scope: SettingScope::Monitor,
                restart_required: true,
                redacted: false,
            })
        }
        "monitor.channel_capacity" => {
            let n = value
                .as_u64()
                .filter(|&n| (64..=1_048_576).contains(&n))
                .ok_or_else(|| "monitor.channel_capacity must be an integer between 64 and 1048576".to_string())?;
            set_section_key(doc, "monitor", "channel_capacity", Value::from(n));
            Ok(EffectiveFieldReport {
                key: "monitor.channel_capacity".to_string(),
                stored: Some(Value::from(n)),
                effective: Value::from(n),
                source: SettingSource::TopLevel,
                scope: SettingScope::Monitor,
                restart_required: true,
                redacted: false,
            })
        }
        "quarantine.auto_quarantine" => {
            let b = value
                .as_bool()
                .ok_or_else(|| "quarantine.auto_quarantine must be a boolean".to_string())?;
            set_section_key(doc, "quarantine", "auto_quarantine", Value::from(b));
            Ok(EffectiveFieldReport {
                key: "quarantine.auto_quarantine".to_string(),
                stored: Some(Value::from(b)),
                effective: Value::from(b),
                source: SettingSource::TopLevel,
                scope: SettingScope::Quarantine,
                restart_required: true,
                redacted: false,
            })
        }
        "quarantine.max_vault_size_mb" => {
            let n = value
                .as_u64()
                .filter(|&n| n > 0)
                .ok_or_else(|| "quarantine.max_vault_size_mb must be a positive integer".to_string())?;
            set_section_key(doc, "quarantine", "max_vault_size_mb", Value::from(n));
            Ok(EffectiveFieldReport {
                key: "quarantine.max_vault_size_mb".to_string(),
                stored: Some(Value::from(n)),
                effective: Value::from(n),
                source: SettingSource::TopLevel,
                scope: SettingScope::Quarantine,
                restart_required: true,
                redacted: false,
            })
        }
        "update_server_url" => {
            let val = match &value {
                Value::Null => Value::Null,
                Value::String(s) if s.trim().is_empty() => Value::Null,
                Value::String(s)
                    if s.starts_with("https://")
                        || s.starts_with("http://127.0.0.1")
                        || s.starts_with("http://localhost") =>
                {
                    Value::String(s.clone())
                }
                _ => {
                    return Err(
                        "update_server_url must be null, an https:// URL, or a loopback http:// URL".to_string(),
                    );
                }
            };
            if val.is_null() {
                doc.remove("update_server_url");
            } else {
                doc.insert("update_server_url".to_string(), val.clone());
            }
            Ok(EffectiveFieldReport {
                key: "update_server_url".to_string(),
                stored: (!val.is_null()).then(|| val.clone()),
                effective: val,
                source: SettingSource::TopLevel,
                scope: SettingScope::Update,
                restart_required: true,
                redacted: false,
            })
        }
        other => Err(format!("unknown configuration key '{other}'")),
    }
}

/// Produce an effective settings report for every canonical scan setting.
///
/// Reports stored value, effective value, source (`default` / `top_level` /
/// `nested_alias`), scope, restart requirement, and redaction status.
#[must_use]
pub fn effective_report(doc: &Map<String, Value>) -> Vec<EffectiveFieldReport> {
    let mut cfg = ScanConfig::default();
    apply_file_settings(
        &mut cfg,
        doc,
        Extras {
            exclude_paths: true,
            vt_api_key: true,
        },
    );
    let source_of = |field: &Field| -> (Option<Value>, SettingSource) {
        if let Some(v) = doc.get(field.flat).filter(|v| !v.is_null()) {
            return (Some(v.clone()), SettingSource::TopLevel);
        }
        if let Some(v) = field.nested.and_then(|k| nested(doc)?.get(k)).filter(|v| !v.is_null()) {
            return (Some(v.clone()), SettingSource::NestedAlias);
        }
        (None, SettingSource::Default)
    };
    let (max_s, max_src) = source_of(&MAX_FILE_SIZE);
    let (thr_s, thr_src) = source_of(&SCAN_THREADS);
    let (to_s, to_src) = source_of(&TIMEOUT);
    let (h_s, h_src) = source_of(&HEURISTIC);
    let (archives_stored, archives_source) = source_of(&ARCHIVES);
    let (depth_stored, depth_source) = source_of(&ARCHIVE_DEPTH);
    let (ex_s, ex_src) = source_of(&EXCLUDES);
    let (vt_s, vt_src) = source_of(&VT_KEY);
    let vt_set = !cfg.vt_api_key.is_empty();

    vec![
        EffectiveFieldReport {
            key: "max_file_size".to_string(),
            stored: max_s,
            effective: Value::from(cfg.max_file_size),
            source: max_src,
            scope: SettingScope::Scan,
            restart_required: false,
            redacted: false,
        },
        EffectiveFieldReport {
            key: "scan_threads".to_string(),
            stored: thr_s,
            effective: Value::from(cfg.scan_threads),
            source: thr_src,
            scope: SettingScope::Scan,
            restart_required: false,
            redacted: false,
        },
        EffectiveFieldReport {
            key: "timeout_per_file_ms".to_string(),
            stored: to_s,
            effective: Value::from(cfg.timeout_per_file_ms),
            source: to_src,
            scope: SettingScope::Scan,
            restart_required: false,
            redacted: false,
        },
        EffectiveFieldReport {
            key: "heuristic_threshold".to_string(),
            stored: h_s,
            effective: Value::from(cfg.heuristic_threshold),
            source: h_src,
            scope: SettingScope::Scan,
            restart_required: false,
            redacted: false,
        },
        EffectiveFieldReport {
            key: "scan_archives".to_string(),
            stored: archives_stored,
            effective: Value::from(cfg.scan_archives),
            source: archives_source,
            scope: SettingScope::Scan,
            restart_required: false,
            redacted: false,
        },
        EffectiveFieldReport {
            key: "max_archive_depth".to_string(),
            stored: depth_stored,
            effective: Value::from(cfg.max_archive_depth),
            source: depth_source,
            scope: SettingScope::Scan,
            restart_required: false,
            redacted: false,
        },
        EffectiveFieldReport {
            key: "exclude_paths".to_string(),
            stored: ex_s,
            effective: Value::Array(cfg.exclude_paths.into_iter().map(Value::String).collect()),
            source: ex_src,
            scope: SettingScope::Scan,
            restart_required: false,
            redacted: false,
        },
        EffectiveFieldReport {
            key: "vt_api_key".to_string(),
            stored: vt_s.map(|_| Value::String("[SET]".to_string())),
            effective: if vt_set {
                Value::String("[SET]".to_string())
            } else {
                Value::Null
            },
            source: vt_src,
            scope: SettingScope::Integration,
            restart_required: false,
            redacted: true,
        },
    ]
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn doc(value: &Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    fn applied(value: &Value, extras: Extras) -> ScanConfig {
        let mut config = ScanConfig::default();
        apply_file_settings(&mut config, &doc(value), extras);
        config
    }

    #[test]
    fn every_scan_setting_is_read_flat_or_nested() {
        let flat = applied(
            &json!({
                "max_file_size": 1000, "scan_threads": 3, "timeout_per_file_ms": 2000,
                "heuristic_threshold": 45, "scan_archives": false, "max_archive_depth": 1,
                "yara_levels": {"rules": {"R": "info"}}
            }),
            Extras::default(),
        );
        let nested = applied(
            &json!({"scan": {
                "max_file_size": 1000, "threads": 3, "timeout_per_file_ms": 2000,
                "heuristic_threshold": 45, "scan_archives": false, "max_archive_depth": 1
            }, "yara_levels": {"rules": {"R": "info"}}}),
            Extras::default(),
        );
        for config in [&flat, &nested] {
            assert_eq!(config.max_file_size, 1000);
            assert_eq!(config.scan_threads, 3);
            assert_eq!(config.timeout_per_file_ms, 2000);
            assert_eq!(config.heuristic_threshold, 45);
            assert!(!config.scan_archives);
            assert_eq!(config.max_archive_depth, 1);
            assert_eq!(config.yara_levels.rules.len(), 1);
        }
        // The top-level key wins; null counts as absent.
        let both = applied(
            &json!({"max_file_size": 7, "heuristic_threshold": null, "scan": {"max_file_size": 9, "heuristic_threshold": 50}}),
            Extras::default(),
        );
        assert_eq!(both.max_file_size, 7);
        assert_eq!(both.heuristic_threshold, 50);
    }

    #[test]
    fn absent_or_wrong_values_keep_what_the_configuration_had() {
        let defaults = ScanConfig::default();
        let config = applied(
            &json!({"max_file_size": "big", "scan_threads": -1, "scan_archives": "yes", "timeout_per_file_ms": 50}),
            Extras::default(),
        );
        assert_eq!(config.max_file_size, defaults.max_file_size);
        assert_eq!(config.scan_threads, defaults.scan_threads);
        assert_eq!(config.scan_archives, defaults.scan_archives);
        assert_eq!(config.timeout_per_file_ms, defaults.timeout_per_file_ms);
        assert_eq!(
            applied(&json!({"scan_threads": 100_000}), Extras::default()).scan_threads,
            1024
        );

        // A value already set (for example from a flag) stays when the key is absent.
        let mut config = ScanConfig::default().with_max_file_size(5);
        apply_file_settings(&mut config, &doc(&json!({})), Extras::default());
        assert_eq!(config.max_file_size, 5);
    }

    #[test]
    fn timeout_is_range_checked() {
        let read = |v: Value| timeout_ms(&doc(&v));
        assert_eq!(read(json!({})), Ok(None));
        assert_eq!(read(json!({"timeout_per_file_ms": 2000})), Ok(Some(2000)));
        assert_eq!(read(json!({"scan": {"timeout_per_file_ms": 5000}})), Ok(Some(5000)));
        assert_eq!(
            read(json!({"timeout_per_file_ms": 100, "scan": {"timeout_per_file_ms": 5000}})),
            Ok(Some(100))
        );
        assert_eq!(read(json!({"timeout_per_file_ms": 600_000})), Ok(Some(600_000)));
        for bad in [
            json!(99),
            json!(600_001),
            json!(0),
            json!(-5),
            json!("2000"),
            json!(2.5),
        ] {
            let warning = read(json!({ "timeout_per_file_ms": bad })).unwrap_err();
            assert!(warning.contains("from 100 to 600000"), "{warning}");
        }
    }

    #[test]
    fn exclusions_and_the_virustotal_key_only_when_asked() {
        let value = json!({"exclude_paths": ["/a", "", 5, "/b"], "scan": {"vt_api_key": "k"}});
        let plain = applied(&value, Extras::default());
        assert_eq!(plain.exclude_paths, Vec::<String>::new());
        assert_eq!(plain.vt_api_key, "");

        let both = applied(
            &value,
            Extras {
                exclude_paths: true,
                vt_api_key: true,
            },
        );
        assert_eq!(both.exclude_paths, ["/a", "/b"]);
        assert_eq!(both.vt_api_key, "k");

        // Added to the exclusions already there (for example from --exclude).
        let mut config = ScanConfig {
            exclude_paths: vec!["/flag".into()],
            ..ScanConfig::default()
        };
        apply_file_settings(
            &mut config,
            &doc(&json!({"scan": {"exclude_paths": ["/c"]}})),
            Extras {
                exclude_paths: true,
                vt_api_key: false,
            },
        );
        assert_eq!(config.exclude_paths, ["/flag", "/c"]);
        assert_eq!(
            exclude_paths(&doc(&json!({"exclude_paths": "/a"}))),
            Vec::<String>::new()
        );
    }

    #[test]
    fn validated_patch_normalizes_aliases_preserves_extensions_and_rejects_bad_writes() {
        let mut map = doc(&json!({
            "custom_extension": {"keep": true},
            "scan": {"max_file_size": 1000, "heuristic_threshold": 55}
        }));
        // Patching nested alias normalizes to top-level and removes duplicate nested key.
        let rep = apply_validated_patch(&mut map, "scan.max_file_size", &json!(2048)).unwrap();
        assert_eq!(rep.key, "max_file_size");
        assert_eq!(map.get("max_file_size"), Some(&json!(2048)));
        assert!(map.get("scan").unwrap().get("max_file_size").is_none());
        // Unknown extension keys already in file are preserved untouched.
        assert_eq!(map.get("custom_extension"), Some(&json!({"keep": true})));

        // Reject invalid heuristic threshold (<= 30 suspicious floor), unknown new keys, and immutable keys.
        assert!(apply_validated_patch(&mut map, "heuristic_threshold", &json!(30)).is_err());
        assert!(apply_validated_patch(&mut map, "heuristic_threshold", &json!(101)).is_err());
        assert!(apply_validated_patch(&mut map, "new_unknown_key", &json!(1)).is_err());
        assert!(apply_validated_patch(&mut map, "disable_signature_verify", &json!(true)).is_err());

        // Redaction masks credentials without leaking plaintext.
        let vt_rep = apply_validated_patch(&mut map, "vt_api_key", &json!("super-secret-vt")).unwrap();
        assert!(vt_rep.redacted);
        assert_eq!(vt_rep.effective, json!("[SET]"));
        let shown = redact_config_for_display(&Value::Object(map.clone()));
        assert!(!shown.to_string().contains("super-secret-vt"));
        assert_eq!(shown.get("vt_api_key"), Some(&json!("[SET]")));
    }
}
