use std::collections::BTreeMap;

use colored::Colorize;
use prx_sd_core::{
    ExclusionArea, ExclusionState, HashDbState, Incomplete, Limit, ScanCoverage, ScanResult, Severity,
    SignatureDbDetail, SkipReason, ThreatLevel, WalkPlan,
};
use serde::Serialize;

/// Human-readable description of a [`SkipReason`].
#[must_use]
pub fn skip_reason_text(reason: &SkipReason) -> String {
    match reason {
        SkipReason::DefaultExclusion { area } => format!("default exclusion ({area:?})"),
        SkipReason::UserExclusion => "excluded by user rule".to_string(),
        SkipReason::TooLarge { limit } => format!("file exceeds size limit ({limit} bytes)"),
        _ => "skipped".to_string(),
    }
}

/// Unified display verdict for a single [`ScanResult`] across CLI text, HTML
/// reports, and real-time monitor output.
///
/// Always checks [`ScanResult::skipped`] before inspecting `threat_level`, so
/// a skipped file (oversized or excluded) is never projected as `Clean`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectedVerdict {
    Skipped(SkipReason),
    Incomplete(ThreatLevel),
    Clean,
    Suspicious,
    Malicious,
}

/// Project `result` into its canonical display verdict.
#[must_use]
pub fn project_result(result: &ScanResult) -> ProjectedVerdict {
    if let Some(reason) = &result.skipped {
        return ProjectedVerdict::Skipped(reason.clone());
    }
    if !result.incomplete.is_empty() {
        return ProjectedVerdict::Incomplete(result.threat_level);
    }
    match result.threat_level {
        ThreatLevel::Clean => ProjectedVerdict::Clean,
        ThreatLevel::Suspicious => ProjectedVerdict::Suspicious,
        ThreatLevel::Malicious => ProjectedVerdict::Malicious,
    }
}

/// Print a single scan result to stdout with optional ANSI colour.
pub fn print_scan_result(result: &ScanResult, colored: bool) {
    let level_str = match project_result(result) {
        ProjectedVerdict::Skipped(_) => {
            if colored {
                "SKIPPED".yellow().to_string()
            } else {
                "SKIPPED".to_string()
            }
        }
        ProjectedVerdict::Incomplete(ThreatLevel::Malicious) => {
            if colored {
                "MALICIOUS (INCOMPLETE)".red().bold().to_string()
            } else {
                "MALICIOUS (INCOMPLETE)".to_string()
            }
        }
        ProjectedVerdict::Incomplete(_) => {
            if colored {
                "SUSPICIOUS (INCOMPLETE)".yellow().bold().to_string()
            } else {
                "SUSPICIOUS (INCOMPLETE)".to_string()
            }
        }
        ProjectedVerdict::Clean => {
            if colored {
                "CLEAN".green().to_string()
            } else {
                "CLEAN".to_string()
            }
        }
        ProjectedVerdict::Suspicious => {
            if colored {
                "SUSPICIOUS".yellow().bold().to_string()
            } else {
                "SUSPICIOUS".to_string()
            }
        }
        ProjectedVerdict::Malicious => {
            if colored {
                "MALICIOUS".red().bold().to_string()
            } else {
                "MALICIOUS".to_string()
            }
        }
    };

    let threat_info = result.threat_name.as_deref().unwrap_or("-");

    let detection = result
        .detection_type
        .as_ref()
        .map_or_else(|| "-".to_string(), std::string::ToString::to_string);

    let safe_path = prx_sd_tui::terminal_safe_path(&result.path);
    let safe_threat = prx_sd_signatures::summary::display_text(threat_info);
    println!(
        "  [{level_str}] {safe_path} | {safe_threat} ({detection}) [{} ms]",
        result.scan_time_ms,
    );

    for detail in &result.details {
        let safe_detail = prx_sd_signatures::summary::display_text(detail);
        println!("         {}", safe_detail.dimmed());
    }
}

/// The counts of one scan run: the `summary` object of `sd scan
/// --json-object` and the text summary (P008 batch 2 design 4.9). Skipped
/// files are counted by reason and are not part of `scanned`, so
/// `scanned == clean + suspicious + malicious + errors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanTotals {
    pub scanned: usize,
    pub clean: usize,
    pub suspicious: usize,
    pub malicious: usize,
    pub errors: usize,
    /// Directories or entries that could not be traversed during the walk
    /// (separate from `scanned` / `errors`).
    pub walk_errors: usize,
    pub skipped_default_exclusion: usize,
    pub skipped_user_exclusion: usize,
    pub skipped_too_large: usize,
    /// Scanned files whose scan did not cover everything (a time limit, the
    /// size limit, an engine that failed; design 7.3, P010 E1); each is also
    /// counted in `suspicious` or `malicious`.
    pub incomplete: usize,
    /// Coverage classification over the requested scope.
    pub coverage: ScanCoverage,
    /// Those files by reason ([`IncompleteReason::of`]).
    #[serde(skip)]
    pub incomplete_by_reason: BTreeMap<IncompleteReason, usize>,
    /// Masked re-scans run by the self-match check (design 15.1).
    pub self_match_rescans: u64,
    /// Wall-clock time of those re-scans, in milliseconds.
    pub self_match_rescan_ms: u64,
    pub exclusions: ExclusionState,
    /// Whether the signature database of the data directory was used, or
    /// only the built-in hashes (design 16.5).
    pub hash_db: HashDbState,
    /// The entry of `signatures/` that failed the entry check; text only.
    #[serde(skip)]
    pub hash_db_detail: Option<SignatureDbDetail>,
}

impl Default for ScanTotals {
    fn default() -> Self {
        Self {
            scanned: 0,
            clean: 0,
            suspicious: 0,
            malicious: 0,
            errors: 0,
            walk_errors: 0,
            skipped_default_exclusion: 0,
            skipped_user_exclusion: 0,
            skipped_too_large: 0,
            incomplete: 0,
            coverage: ScanCoverage::Unknown,
            incomplete_by_reason: BTreeMap::new(),
            self_match_rescans: 0,
            self_match_rescan_ms: 0,
            exclusions: ExclusionState::Active,
            hash_db: HashDbState::Used,
            hash_db_detail: None,
        }
    }
}

/// Why one file's scan is incomplete, as the summary counts it. The order
/// is the order of the summary lines and the precedence when a file has
/// several entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IncompleteReason {
    /// A YARA tier, the memory scan budget, or an engine hit a time limit.
    TimeLimit,
    /// The file is (or grew) larger than an engine accepts.
    SizeLimit,
    /// The hash lookup failed (the signature database could not be read).
    HashDatabase,
    /// Another engine failed or was not available.
    EngineUnavailable,
    /// A YARA rule tier failed.
    YaraError,
    /// Any other limit (input, memory, nesting, the file changed, ...).
    OtherLimit,
}

impl IncompleteReason {
    /// The reason of one entry.
    fn of_entry(entry: &Incomplete) -> Self {
        if entry.is_time_limit() {
            return Self::TimeLimit;
        }
        match entry {
            Incomplete::YaraError { .. } => Self::YaraError,
            Incomplete::Engine { limit, .. } | Incomplete::Object { limit } => match limit {
                Limit::Size { .. } => Self::SizeLimit,
                Limit::EngineUnavailable { engine } if engine.as_str() == "hash" => Self::HashDatabase,
                Limit::EngineUnavailable { .. } => Self::EngineUnavailable,
                _ => Self::OtherLimit,
            },
            _ => Self::OtherLimit,
        }
    }

    /// The reason a file with `entries` is counted under: the first in
    /// summary order among its entries; `None` when it is complete.
    pub fn of(entries: &[Incomplete]) -> Option<Self> {
        entries.iter().map(Self::of_entry).min()
    }

    /// The words in the summary line `Incomplete (<label>): N`.
    pub const fn label(self) -> &'static str {
        match self {
            Self::TimeLimit => "time limit",
            Self::SizeLimit => "size limit",
            Self::HashDatabase => "hash database",
            Self::EngineUnavailable => "engine unavailable",
            Self::YaraError => "YARA error",
            Self::OtherLimit => "other limit",
        }
    }
}

/// The incomplete files among `entries` (one slice per file), by reason.
pub fn incomplete_counts<'a>(entries: impl Iterator<Item = &'a [Incomplete]>) -> BTreeMap<IncompleteReason, usize> {
    let mut counts = BTreeMap::new();
    for reason in entries.filter_map(IncompleteReason::of) {
        *counts.entry(reason).or_insert(0) += 1;
    }
    counts
}

/// The summary lines for incomplete files (design 7.3), one per reason that
/// has files, in reason order; none when every file is complete.
pub fn incomplete_lines(counts: &BTreeMap<IncompleteReason, usize>) -> Vec<String> {
    counts
        .iter()
        .map(|(reason, n)| format!("Incomplete ({}): {n}", reason.label()))
        .collect()
}

impl ScanTotals {
    /// Totals of `results` (skipped results included, counted as skipped),
    /// the skips of the walks in `plan`, and `errors` files that could not
    /// be scanned.
    pub fn new(results: &[ScanResult], plan: WalkPlan, errors: usize, exclusions: ExclusionState) -> Self {
        let mut totals = Self {
            scanned: errors,
            clean: 0,
            suspicious: 0,
            malicious: 0,
            errors,
            walk_errors: plan.walk_errors,
            skipped_default_exclusion: plan.skipped_default_exclusion,
            skipped_user_exclusion: plan.skipped_user_exclusion,
            skipped_too_large: plan.skipped_too_large,
            incomplete: 0,
            coverage: ScanCoverage::Complete,
            incomplete_by_reason: BTreeMap::new(),
            self_match_rescans: 0,
            self_match_rescan_ms: 0,
            exclusions,
            hash_db: HashDbState::Used,
            hash_db_detail: None,
        };
        totals.incomplete_by_reason = incomplete_counts(
            results
                .iter()
                .filter(|r| r.skipped.is_none())
                .map(|r| r.incomplete.as_slice()),
        );
        totals.incomplete = totals.incomplete_by_reason.values().sum();
        let mut named_target_skipped = false;
        for r in results {
            totals.self_match_rescans += u64::from(r.self_match_rescans);
            totals.self_match_rescan_ms = totals.self_match_rescan_ms.saturating_add(r.self_match_rescan_ms);
            match &r.skipped {
                Some(SkipReason::DefaultExclusion { .. }) => {
                    named_target_skipped = true;
                    totals.skipped_default_exclusion += 1;
                }
                Some(SkipReason::UserExclusion) => {
                    named_target_skipped = true;
                    totals.skipped_user_exclusion += 1;
                }
                Some(_) => {
                    named_target_skipped = true;
                    totals.skipped_too_large += 1;
                }
                None => {
                    totals.scanned += 1;
                    match r.threat_level {
                        ThreatLevel::Clean => totals.clean += 1,
                        ThreatLevel::Suspicious => totals.suspicious += 1,
                        ThreatLevel::Malicious => totals.malicious += 1,
                    }
                }
            }
        }
        totals.coverage = ScanCoverage::derive(
            false,
            totals.errors,
            totals.walk_errors,
            totals.incomplete,
            totals.skipped_too_large,
            named_target_skipped,
        );
        totals
    }

    /// These totals with the hash database state of the engine that
    /// scanned (design 16.5).
    #[must_use]
    pub const fn with_hash_db(mut self, state: HashDbState, detail: Option<SignatureDbDetail>) -> Self {
        self.hash_db = state;
        self.hash_db_detail = detail;
        self
    }

    /// The summary lines about incomplete and skipped files, the exclusion
    /// state and the hash database (S1 and S2 of design 16.7), each only
    /// when it has something to say (design 4.9, 7.3).
    pub fn skip_lines(&self) -> Vec<String> {
        let mut lines = incomplete_lines(&self.incomplete_by_reason);
        for (label, n) in [
            ("Skipped (default exclusions)", self.skipped_default_exclusion),
            ("Skipped (excluded)", self.skipped_user_exclusion),
            ("Skipped (too large)", self.skipped_too_large),
        ] {
            if n > 0 {
                lines.push(format!("{label}: {n}"));
            }
        }
        if let ExclusionState::Off { reason } = self.exclusions {
            lines.push(format!("Default exclusions off: {}", reason.describe()));
        }
        if let Some(line) = hash_db_line(self.hash_db, self.hash_db_detail) {
            lines.push(line);
        }
        lines
    }
}

/// The summary line S1 or S2 of design 16.7 when the signature database was
/// not used; `None` when it was.
pub fn hash_db_line(state: HashDbState, detail: Option<SignatureDbDetail>) -> Option<String> {
    match state {
        HashDbState::NotUsed {
            reason: prx_sd_core::HashDbOffReason::DataDirUntrusted,
        } => Some("Signature database not used: data directory not trusted (built-in hashes only)".to_string()),
        HashDbState::NotUsed { .. } => Some(format!(
            "Signature database not used: {} (built-in hashes only)",
            detail.map_or_else(|| "signatures/".to_string(), prx_sd_core::describe_detail)
        )),
        _ => None,
    }
}

/// The text line for an explicit target that was not scanned (design 4.9).
pub fn skipped_target_line(result: &ScanResult) -> Option<String> {
    let shown = untrusted_path(result.path.as_os_str());
    Some(match result.skipped.as_ref()? {
        SkipReason::DefaultExclusion { area } => format!(
            "Skipped: {shown} is product data ({}); use --no-default-exclusions to scan it",
            area_label(*area)
        ),
        SkipReason::UserExclusion => format!("Skipped: {shown} matches an exclude pattern"),
        SkipReason::TooLarge { limit } => {
            format!(
                "Skipped: {shown} is larger than the size limit ({})",
                format_bytes(*limit)
            )
        }
        _ => format!("Skipped: {shown}"),
    })
}

/// The words for an excluded area in text output.
const fn area_label(area: ExclusionArea) -> &'static str {
    match area {
        ExclusionArea::Rules => "rule files",
        ExclusionArea::UpdateStaging => "update staging",
        ExclusionArea::AuditLog => "audit log",
        ExclusionArea::AppleRuleStore => "Apple rule store",
        _ => "product data",
    }
}

/// Print the summary of a scan run: `results` are the scanned results (no
/// skipped ones), `totals` the counts of the run.
pub fn print_scan_summary(results: &[ScanResult], totals: &ScanTotals, elapsed_ms: u64) {
    let ScanTotals {
        scanned: total,
        clean,
        suspicious,
        malicious,
        ..
    } = *totals;

    println!("{}", "Scan Summary".cyan().bold());
    println!("  Total scanned: {total}");
    println!("  Clean:         {}", format!("{clean}").green());
    if suspicious > 0 {
        println!("  Suspicious:    {}", format!("{suspicious}").yellow().bold());
    } else {
        println!("  Suspicious:    {suspicious}");
    }
    if malicious > 0 {
        println!("  Malicious:     {}", format!("{malicious}").red().bold());
    } else {
        println!("  Malicious:     {malicious}");
    }
    if totals.errors > 0 {
        println!("  Errors:        {}", totals.errors);
    }
    if totals.walk_errors > 0 {
        println!("  Walk errors:   {}", totals.walk_errors);
    }
    let observations = observation_only_count(results);
    if observations > 0 {
        println!("  Observations (info only): {observations}");
    }
    for line in totals.skip_lines() {
        println!("  {line}");
    }
    println!("  Time elapsed:  {}", format_duration(elapsed_ms));
}

/// Clean results that carry informational detections (for example packer
/// identifiers): recorded, not threats.
fn observation_only_count(results: &[ScanResult]) -> usize {
    results
        .iter()
        .filter(|r| r.threat_level == ThreatLevel::Clean && r.detections.iter().any(|d| d.severity == Severity::Info))
        .count()
}

/// Print a simple ASCII table to stdout.
///
/// Columns are auto-sized to the widest value in each column (including the
/// header). Padding of two spaces is added between columns.
pub fn print_table(headers: &[&str], rows: &[Vec<String>]) {
    if headers.is_empty() {
        return;
    }

    // Determine column widths.
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                *w = (*w).max(cell.len());
            }
        }
    }

    // Header line.
    let header_line: String = headers
        .iter()
        .enumerate()
        .map(|(i, h)| {
            let w = widths.get(i).copied().unwrap_or(0);
            format!("{h:<w$}")
        })
        .collect::<Vec<_>>()
        .join("  ");
    println!("{}", header_line.bold());

    // Separator.
    let sep: String = widths.iter().map(|&w| "-".repeat(w)).collect::<Vec<_>>().join("  ");
    println!("{sep}");

    // Rows.
    for row in rows {
        let line: String = row
            .iter()
            .enumerate()
            .map(|(i, cell)| {
                let w = widths.get(i).copied().unwrap_or(0);
                format!("{cell:<w$}")
            })
            .collect::<Vec<_>>()
            .join("  ");
        println!("{line}");
    }
}

/// Format a byte count into a human-readable string (B, KB, MB, GB, TB).
#[allow(clippy::cast_precision_loss)] // Precision loss is acceptable for display formatting.
pub fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;
    const TB: u64 = 1024 * GB;

    if bytes >= TB {
        format!("{:.2} TB", bytes as f64 / TB as f64)
    } else if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.2} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.2} KB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// Format a duration in milliseconds into a human-readable string.
#[allow(clippy::cast_precision_loss)] // Precision loss is acceptable for display formatting.
pub fn format_duration(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms} ms")
    } else if ms < 60_000 {
        let secs = ms as f64 / 1_000.0;
        format!("{secs:.2} s")
    } else if ms < 3_600_000 {
        let mins = ms / 60_000;
        let secs = (ms % 60_000) / 1_000;
        format!("{mins}m {secs}s")
    } else {
        let hours = ms / 3_600_000;
        let mins = (ms % 3_600_000) / 60_000;
        format!("{hours}h {mins}m")
    }
}

/// Whether `c` is shown as an escape by [`untrusted_path`]: C0, DEL and C1
/// controls, the bidirectional controls, the invisible format characters
/// and the tag characters (plan 6.7, design 14.4).
const fn is_hidden_char(c: char) -> bool {
    matches!(
        c,
        '\u{0}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{ad}'
            | '\u{61c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}'
    )
}

/// Push `c` to `out`, as an escape when it is hidden ([`is_hidden_char`]):
/// controls below U+00A0 as `\x1b`, the others as `\u{202e}`.
fn push_escaped(out: &mut String, c: char) {
    use std::fmt::Write as _;
    if is_hidden_char(c) && u32::from(c) < 0xa0 {
        let _ = write!(out, "\\x{:02x}", u32::from(c));
    } else if is_hidden_char(c) {
        let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
    } else {
        out.push(c);
    }
}

/// A message that may carry untrusted text (an error chain naming paths)
/// for terminal output: the hidden characters of [`is_hidden_char`] escaped
/// as in [`untrusted_path`], without quotes.
pub fn untrusted_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        push_escaped(&mut out, c);
    }
    out
}

/// An attacker-influenced path (a link target, a suggested path) for
/// terminal output (design 14.4): wrapped in double quotes; `"` and `\`
/// escaped with a backslash; controls below U+00A0 as `\x1b`, the other
/// hidden characters of [`is_hidden_char`] as `\u{202e}`; bytes that are
/// not valid UTF-8 as `\xNN`.
pub fn untrusted_path(path: &std::ffi::OsStr) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("\"");
    for chunk in path.as_encoded_bytes().utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                c => push_escaped(&mut out, c),
            }
        }
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn format_bytes_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.00 KB");
        assert_eq!(format_bytes(1_048_576), "1.00 MB");
        assert_eq!(format_bytes(1_073_741_824), "1.00 GB");
        assert_eq!(format_bytes(1_099_511_627_776), "1.00 TB");
    }

    #[test]
    fn observation_only_count_counts_clean_results_with_info() {
        use prx_sd_core::{Detection, DetectionType, LevelSource};
        let info = Detection::new(DetectionType::YaraRule, Severity::Info, LevelSource::RuleSeverity, "P");
        let results = vec![
            ScanResult::clean("/a", 0),
            ScanResult::clean("/b", 0).with_detection(info.clone()),
            ScanResult::detected("/c", ThreatLevel::Suspicious, DetectionType::YaraRule, "S", vec![], 0)
                .with_detection(info),
        ];
        assert_eq!(observation_only_count(&results), 1);
    }

    #[test]
    fn totals_count_skips_apart_from_scanned() {
        use prx_sd_core::{DetectionType, ExclusionOffReason};
        let mut plan = WalkPlan::default();
        plan.skipped_default_exclusion = 4;
        plan.skipped_user_exclusion = 1;
        let skipped = ScanResult::skipped(
            "/d/yara/r.yar",
            SkipReason::DefaultExclusion {
                area: ExclusionArea::Rules,
            },
        );
        let mut rescanned =
            ScanResult::detected("/c", ThreatLevel::Suspicious, DetectionType::YaraRule, "S", vec![], 0);
        rescanned.self_match_rescans = 2;
        let results = vec![
            ScanResult::clean("/a", 0),
            rescanned,
            skipped.clone(),
            ScanResult::skipped("/big", SkipReason::TooLarge { limit: 10 }),
        ];
        let totals = ScanTotals::new(&results, plan, 1, ExclusionState::Active);
        assert_eq!(
            (
                totals.scanned,
                totals.clean,
                totals.suspicious,
                totals.malicious,
                totals.errors
            ),
            (3, 1, 1, 0, 1)
        );
        assert_eq!(totals.skipped_default_exclusion, 5);
        assert_eq!(totals.skipped_user_exclusion, 1);
        assert_eq!(totals.skipped_too_large, 1);
        assert_eq!(
            totals.skip_lines(),
            [
                "Skipped (default exclusions): 5",
                "Skipped (excluded): 1",
                "Skipped (too large): 1"
            ]
        );
        let json = serde_json::to_value(&totals).unwrap();
        assert_eq!(json["exclusions"], "active");
        assert_eq!(json["incomplete"], 0);
        assert_eq!(json["self_match_rescans"], 2);
        let off = ScanTotals::new(
            &[],
            WalkPlan::default(),
            0,
            ExclusionState::Off {
                reason: ExclusionOffReason::DisabledForRun,
            },
        );
        assert_eq!(off.skip_lines(), ["Default exclusions off: disabled for this run"]);
        assert_eq!(serde_json::to_value(&off).unwrap()["hash_db"], "used");
        // Design 16.7 S1 and S2, and the JSON of design 16.5.
        let untrusted = off.clone().with_hash_db(
            HashDbState::NotUsed {
                reason: prx_sd_core::HashDbOffReason::DataDirUntrusted,
            },
            None,
        );
        assert_eq!(
            untrusted.skip_lines().last().unwrap(),
            "Signature database not used: data directory not trusted (built-in hashes only)"
        );
        assert_eq!(
            serde_json::to_value(&untrusted).unwrap()["hash_db"],
            serde_json::json!({"not_used": "data_dir_untrusted"})
        );
        let db = off.clone().with_hash_db(
            HashDbState::NotUsed {
                reason: prx_sd_core::HashDbOffReason::DatabaseUntrusted,
            },
            Some(("lock.mdb", prx_sd_core::SignatureDbProblem::HardLinked)),
        );
        assert_eq!(
            db.skip_lines().last().unwrap(),
            "Signature database not used: signatures/lock.mdb has other hard links (built-in hashes only)"
        );
        let json = serde_json::to_value(&db).unwrap();
        assert_eq!(json["hash_db"], serde_json::json!({"not_used": "database_untrusted"}));
        assert!(json.get("hash_db_detail").is_none());
        assert_eq!(
            serde_json::to_value(&off).unwrap()["exclusions"],
            serde_json::json!({"off": "disabled_for_run"})
        );
        assert_eq!(
            skipped_target_line(&skipped).unwrap(),
            "Skipped: \"/d/yara/r.yar\" is product data (rule files); use --no-default-exclusions to scan it"
        );
        assert!(skipped_target_line(&results[0]).is_none());
    }

    #[test]
    fn totals_count_incomplete_files() {
        use prx_sd_core::{DetectionType, RuleTier};
        let time_limit = Incomplete::YaraTimeLimit {
            tier: RuleTier::Disk,
            limit_ms: 2000,
        };
        let mut timed_out = ScanResult::clean("/t", 0);
        timed_out.mark_incomplete(vec![time_limit.clone()]);
        let mut malicious = ScanResult::detected("/m", ThreatLevel::Malicious, DetectionType::YaraRule, "E", vec![], 0);
        malicious.mark_incomplete(vec![
            time_limit,
            Incomplete::YaraError {
                tier: RuleTier::Builtin,
            },
        ]);
        let mut failed = ScanResult::clean("/f", 0);
        failed.mark_incomplete(vec![Incomplete::YaraError { tier: RuleTier::Disk }]);
        failed.self_match_rescan_ms = 7;
        let results = vec![ScanResult::clean("/a", 0), timed_out, malicious, failed];
        let totals = ScanTotals::new(&results, WalkPlan::default(), 0, ExclusionState::Active);
        assert_eq!((totals.suspicious, totals.malicious, totals.incomplete), (2, 1, 3));
        assert_eq!(
            totals.skip_lines(),
            ["Incomplete (time limit): 2", "Incomplete (YARA error): 1"]
        );
        let json = serde_json::to_value(&totals).unwrap();
        assert_eq!(json["incomplete"], 3);
        assert_eq!(json["self_match_rescan_ms"], 7);
        assert!(json.get("incomplete_by_reason").is_none());
    }

    #[test]
    fn incomplete_files_are_counted_by_their_real_reason() {
        use prx_sd_core::{EngineId, Limit, RuleTier};
        let id = |s: &str| EngineId::new(s).unwrap();
        let unavailable = |s: &str| Incomplete::Engine {
            engine: id(s),
            limit: Limit::EngineUnavailable { engine: id(s) },
        };
        let size = Limit::Size { size: 20, limit: 10 };
        let files: Vec<Vec<Incomplete>> = vec![
            vec![],
            vec![unavailable("hash")],
            vec![unavailable("heuristic")],
            vec![
                Incomplete::Engine {
                    engine: id("yara-x"),
                    limit: size.clone(),
                },
                Incomplete::Object { limit: size },
            ],
            vec![Incomplete::YaraError { tier: RuleTier::Disk }],
            vec![Incomplete::Object {
                limit: Limit::SourceChanged,
            }],
            // A time limit takes precedence over any other entry.
            vec![
                unavailable("hash"),
                Incomplete::Engine {
                    engine: id("heuristic"),
                    limit: Limit::Time { limit_ms: 5000 },
                },
            ],
        ];
        let counts = incomplete_counts(files.iter().map(Vec::as_slice));
        assert_eq!(counts.values().sum::<usize>(), 6);
        assert_eq!(
            incomplete_lines(&counts),
            [
                "Incomplete (time limit): 1",
                "Incomplete (size limit): 1",
                "Incomplete (hash database): 1",
                "Incomplete (engine unavailable): 1",
                "Incomplete (YARA error): 1",
                "Incomplete (other limit): 1",
            ]
        );
    }

    #[test]
    fn format_duration_units() {
        assert_eq!(format_duration(50), "50 ms");
        assert_eq!(format_duration(1_500), "1.50 s");
        assert_eq!(format_duration(90_000), "1m 30s");
        assert_eq!(format_duration(3_660_000), "1h 1m");
    }

    #[test]
    fn untrusted_path_escapes_controls_bidi_and_invalid_bytes() {
        use std::ffi::OsStr;
        let show = |s: &str| untrusted_path(OsStr::new(s));
        assert_eq!(show("/tmp/plain dir/x.txt"), r#""/tmp/plain dir/x.txt""#);
        assert_eq!(show("a\u{1b}[2Jb"), r#""a\x1b[2Jb""#);
        assert_eq!(show("new\nline\ttab\u{7f}\u{85}"), r#""new\x0aline\x09tab\x7f\x85""#);
        assert_eq!(show("evil\u{202e}txt.exe"), r#""evil\u{202e}txt.exe""#);
        for c in [
            '\u{61c}',
            '\u{200e}',
            '\u{200f}',
            '\u{202a}',
            '\u{2066}',
            '\u{2069}',
            '\u{ad}',
            '\u{180e}',
            '\u{200b}',
            '\u{200d}',
            '\u{2028}',
            '\u{2029}',
            '\u{2060}',
            '\u{2064}',
            '\u{feff}',
            '\u{fff9}',
            '\u{fffb}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            let shown = show(&format!("a{c}b"));
            assert_eq!(shown, format!("\"a\\u{{{:x}}}b\"", u32::from(c)), "{c:?}");
        }
        assert_eq!(show(r#"q"uote\back"#), r#""q\"uote\\back""#);
        // Visible non-ASCII stays as it is.
        assert_eq!(show("/home/用户/é"), "\"/home/用户/é\"");
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let raw = OsStr::from_bytes(b"bad\xff\xfename");
            assert_eq!(untrusted_path(raw), r#""bad\xff\xfename""#);
        }
    }
}
