use colored::Colorize;
use prx_sd_core::{ScanResult, Severity, ThreatLevel};

/// Print a single scan result to stdout with optional ANSI colour.
pub fn print_scan_result(result: &ScanResult, colored: bool) {
    let level_str = match result.threat_level {
        ThreatLevel::Clean => {
            if colored {
                "CLEAN".green().to_string()
            } else {
                "CLEAN".to_string()
            }
        }
        ThreatLevel::Suspicious => {
            if colored {
                "SUSPICIOUS".yellow().bold().to_string()
            } else {
                "SUSPICIOUS".to_string()
            }
        }
        ThreatLevel::Malicious => {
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

    println!(
        "  [{level_str}] {} | {threat_info} ({detection}) [{} ms]",
        result.path.display(),
        result.scan_time_ms,
    );

    for detail in &result.details {
        println!("         {}", detail.dimmed());
    }
}

/// Print a summary line for a batch of scan results.
pub fn print_scan_summary(results: &[ScanResult], elapsed_ms: u64) {
    let total = results.len();
    let clean = results.iter().filter(|r| r.threat_level == ThreatLevel::Clean).count();
    let suspicious = results
        .iter()
        .filter(|r| r.threat_level == ThreatLevel::Suspicious)
        .count();
    let malicious = results
        .iter()
        .filter(|r| r.threat_level == ThreatLevel::Malicious)
        .count();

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
    let observations = observation_only_count(results);
    if observations > 0 {
        println!("  Observations (info only): {observations}");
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
