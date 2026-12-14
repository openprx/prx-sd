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
}
