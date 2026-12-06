//! Screen 1, Status (plan 6.2): the overall verdict derived from the health
//! warnings, each warning with the keys that fix it, the service state, the
//! signature database, the quarantine, threat records per day and the
//! recent threats. Every name and path from the SDK is drawn as
//! [`SafeText`].
//!
//! The dashboard is fetched only when the poll gate allows it
//! (`owner::poll_gate`); otherwise the screen says why and shows the
//! service state and the capabilities alone.

use chrono::{DateTime, FixedOffset, Utc};
use prx_sd_sdk::{AlertRecord, Dashboard, HealthWarning};

use crate::app::{App, Load};
use crate::cli_commands;
use crate::i18n::render::{Painted, Painter, Run};
use crate::i18n::sdk::{Localize, owner_hint};
use crate::i18n::{Msg, msg};
use crate::owner::{Gate, sudo_tui_command};
use crate::sanitize::SafeText;
use crate::theme::Token;

/// The overall verdict (plan 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overall {
    Protected,
    AttentionNeeded,
    AtRisk,
    /// The dashboard is not loaded (gated, failed or still loading).
    NotChecked,
}

/// How serious a health warning is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Attention,
    Risk,
}

/// Signatures older than this many days put the installation at risk.
const STALE_RISK_DAYS: u64 = 30;

/// The severity of a warning. Without current signatures or rules the
/// engine misses threats (risk); the rest needs attention.
pub const fn severity(warning: &HealthWarning) -> Severity {
    match warning {
        HealthWarning::SignaturesNeverUpdated | HealthWarning::SignatureDbUnreadable | HealthWarning::NoYaraRules => {
            Severity::Risk
        }
        HealthWarning::SignaturesStale { days } if *days >= STALE_RISK_DAYS => Severity::Risk,
        _ => Severity::Attention,
    }
}

/// What fixes a warning: the screen key, then the action key, or a hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fix {
    Keys(&'static str, Option<&'static str>),
    Hint(Msg),
}

/// The fix of a warning (keys of the screens that batches 4b to 4f build).
pub fn fix(warning: &HealthWarning, app: &App) -> Option<Fix> {
    match warning {
        HealthWarning::SignaturesNeverUpdated
        | HealthWarning::SignaturesStale { .. }
        | HealthWarning::NoYaraRules
        | HealthWarning::SignatureDbUnreadable => Some(Fix::Keys("5", Some("u"))),
        HealthWarning::ServiceNotDetected | HealthWarning::StalePidFile { .. } => Some(Fix::Keys("4", None)),
        HealthWarning::DataDirNotWritable | HealthWarning::QuarantineUnreadable => {
            Some(Fix::Hint(owner_hint(&app.hint)))
        }
        _ => None,
    }
}

/// The overall verdict of the current state.
pub fn overall(app: &App) -> Overall {
    let Load::Loaded(dashboard) = &app.status_screen.dashboard else {
        return Overall::NotChecked;
    };
    let worst = dashboard.health.iter().map(severity).max();
    match worst {
        Some(Severity::Risk) => Overall::AtRisk,
        None if app.status_screen.conditions.is_empty() => Overall::Protected,
        Some(Severity::Attention) | None => Overall::AttentionNeeded,
    }
}

/// Draw the Status screen's body.
pub fn render(app: &App, p: &Painter<'_>, frame: &mut ratatui::Frame<'_>, area: ratatui::layout::Rect) {
    let w = usize::from(area.width);
    let all = lines(app, p, w);
    let rows = usize::from(area.height);
    let offset = app.status_screen.offset.min(all.len().saturating_sub(rows));
    let shown: Vec<Painted> = all.into_iter().skip(offset).take(rows).collect();
    frame.render_widget(p.paragraph(shown), area);
}

fn text(p: &Painter<'_>, m: &Msg, token: Token, w: usize) -> Painted {
    p.fit(vec![p.run(m, token)], w)
}

fn indented(p: &Painter<'_>, runs: Vec<Run>, w: usize) -> Painted {
    let mut all = vec![Run::Pad(2, Token::Surface)];
    all.extend(runs);
    p.fit(all, w)
}

/// Every line of the body, top to bottom.
pub fn lines(app: &App, p: &Painter<'_>, w: usize) -> Vec<Painted> {
    let s = &app.status_screen;
    let mut out = Vec::new();
    let (word, token) = match overall(app) {
        Overall::Protected => (msg::status_overall_protected(), Token::VerdictClean),
        Overall::AttentionNeeded => (msg::status_overall_attention(), Token::VerdictSuspicious),
        Overall::AtRisk => (msg::status_overall_at_risk(), Token::VerdictMalicious),
        Overall::NotChecked => (msg::status_overall_not_checked(), Token::Warning),
    };
    out.push(text(p, &word, token, w));
    out.push(Painted::default());

    // Health: conditions, the gate, the warnings.
    out.push(text(p, &msg::status_health_heading(), Token::Accent, w));
    let mut problems = 0usize;
    for condition in &s.conditions {
        problems += 1;
        out.push(indented(
            p,
            vec![
                Run::Text(SafeText::new("!"), Token::Warning),
                Run::Pad(1, Token::Surface),
                p.run(condition, Token::Text),
            ],
            w,
        ));
    }
    if let Some(gate) = s.gate {
        problems += 1;
        out.push(indented(
            p,
            vec![
                Run::Text(SafeText::new("!"), Token::Warning),
                Run::Pad(1, Token::Surface),
                p.run(&gate_msg(app, gate), Token::Text),
            ],
            w,
        ));
    }
    match &s.dashboard {
        Load::Loaded(d) => {
            for warning in &d.health {
                problems += 1;
                out.push(warning_line(app, p, warning, w));
            }
        }
        Load::Failed(parts) => {
            problems += 1;
            let mut runs = vec![
                Run::Text(SafeText::new("!!"), Token::Error),
                Run::Pad(1, Token::Surface),
            ];
            runs.push(p.run(&msg::status_dashboard_failed(), Token::Text));
            for part in parts {
                runs.push(p.run(&msg::common_detail_joiner(), Token::Text));
                runs.push(p.run(part, Token::Text));
            }
            out.push(indented(p, runs, w));
        }
        Load::Loading | Load::NotLoaded if s.gate.is_none() => {
            out.push(indented(p, vec![p.run(&msg::status_loading(), Token::TextMuted)], w));
        }
        Load::Loading | Load::NotLoaded => {}
    }
    if problems == 0 && matches!(s.dashboard, Load::Loaded(_)) {
        out.push(indented(p, vec![p.run(&msg::status_health_ok(), Token::Success)], w));
    }
    for note in &s.notes {
        out.push(indented(
            p,
            vec![
                p.run(&msg::status_note_label(), Token::Accent),
                Run::Pad(1, Token::Surface),
                p.run(note, Token::Text),
            ],
            w,
        ));
    }
    out.push(Painted::default());

    // Service, from the header (verified), and what this process may do.
    let (service, service_token) = app.service_msg();
    out.push(text(p, &service, service_token, w));
    if let Some(caps) = &s.capabilities {
        let yes_no = |b: bool| if b { msg::status_yes() } else { msg::status_no() };
        out.push(p.fit(
            vec![
                p.run(&msg::status_capability_data_dir(), Token::TextMuted),
                p.run(&yes_no(caps.data_dir_writable), Token::Text),
                Run::Pad(3, Token::Surface),
                p.run(&msg::status_capability_hosts(), Token::TextMuted),
                p.run(&yes_no(caps.hosts_file_writable), Token::Text),
            ],
            w,
        ));
    }
    if let Load::Loaded(d) = &s.dashboard {
        out.extend(dashboard_lines(app, p, d, w));
    }
    out
}

fn gate_msg(app: &App, gate: Gate) -> Msg {
    match gate {
        Gate::ReadOnly => msg::status_gate_read_only(&SafeText::new(cli_commands::READ_ONLY_FLAG)),
        Gate::ForeignOwner { owner: 0 } => msg::status_gate_root_owned(&sudo_tui_command(&app.hint.data_dir)),
        Gate::ForeignOwner { owner } => {
            msg::status_gate_foreign_owner(u64::from(owner), &SafeText::new(cli_commands::TUI))
        }
        Gate::OwnerUnknown => msg::status_gate_owner_unknown(),
    }
}

fn warning_line(app: &App, p: &Painter<'_>, warning: &HealthWarning, w: usize) -> Painted {
    let (mark, token) = match severity(warning) {
        Severity::Risk => ("!!", Token::Error),
        Severity::Attention => ("!", Token::Warning),
    };
    let mut runs = vec![
        Run::Text(SafeText::new(mark), token),
        Run::Pad(1, Token::Surface),
        p.run(&warning.msg(), Token::Text),
    ];
    match fix(warning, app) {
        Some(Fix::Keys(screen, action)) => {
            runs.push(p.run(&msg::common_detail_joiner(), Token::TextMuted));
            let keys_msg = action.map_or_else(
                || msg::status_fix_keys(&SafeText::new(screen)),
                |action| msg::status_fix_keys_then(&SafeText::new(screen), &SafeText::new(action)),
            );
            runs.push(p.run(&keys_msg, Token::KeyHint));
        }
        Some(Fix::Hint(hint)) => {
            runs.push(p.run(&msg::common_detail_joiner(), Token::TextMuted));
            runs.push(p.run(&hint, Token::TextMuted));
        }
        None => {}
    }
    indented(p, runs, w)
}

/// `YYYY-MM-DD HH:MM` in local time (plan 6.10).
fn when(time: DateTime<Utc>, offset: FixedOffset) -> SafeText {
    SafeText::new(&time.with_timezone(&offset).format("%Y-%m-%d %H:%M").to_string())
}

/// A size in binary units, one decimal: value and unit symbol.
fn size(bytes: u64) -> (SafeText, SafeText) {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes;
    let mut tenths = 0u64;
    let mut unit = 0usize;
    while value >= 1024 && unit + 1 < UNITS.len() {
        tenths = (value % 1024) * 10 / 1024;
        value /= 1024;
        unit += 1;
    }
    let shown = if unit == 0 {
        value.to_string()
    } else {
        format!("{value}.{tenths}")
    };
    (
        SafeText::new(&shown),
        SafeText::new(UNITS.get(unit).copied().unwrap_or("B")),
    )
}

fn dashboard_lines(app: &App, p: &Painter<'_>, dash: &Dashboard, w: usize) -> Vec<Painted> {
    let s = &app.status_screen;
    let mut out = Vec::new();
    let label = |m: Msg| p.run(&m, Token::TextMuted);
    match &dash.engine.signature_db {
        Some(db) => {
            out.push(p.fit(
                vec![
                    label(msg::status_signatures_label()),
                    p.run(
                        &msg::status_signatures(db.version, db.sha256_count, db.md5_count),
                        Token::Text,
                    ),
                ],
                w,
            ));
            let updated = match (db.last_update, s.loaded_at) {
                (Some(at), Some(now)) => msg::status_updated_ago(
                    &when(at, s.utc_offset),
                    u64::try_from((now - at).num_days()).unwrap_or(0),
                ),
                (Some(at), None) => msg::status_updated(&when(at, s.utc_offset)),
                (None, _) => msg::status_updated_never(),
            };
            out.push(p.fit(
                vec![label(msg::status_updated_label()), p.run(&updated, Token::Text)],
                w,
            ));
        }
        None => out.push(p.fit(
            vec![
                label(msg::status_signatures_label()),
                p.run(&msg::status_signatures_none(), Token::Warning),
            ],
            w,
        )),
    }
    let mut rules = vec![
        label(msg::status_yara_label()),
        p.run(&msg::status_count(dash.engine.yara_rule_files), Token::Text),
    ];
    if let Some(commit) = &dash.engine.signatures_commit {
        rules.push(Run::Pad(3, Token::Surface));
        rules.push(label(msg::status_commit_label()));
        rules.push(Run::Text(
            SafeText::new_capped(commit).truncate_end(12, p.marker()),
            Token::Text,
        ));
    }
    out.push(p.fit(rules, w));
    let quarantine = dash
        .engine
        .quarantine
        .as_ref()
        .map_or_else(msg::status_quarantine_none, |stats| {
            let (value, unit) = size(stats.total_size);
            msg::status_quarantine(stats.count, &value, &unit)
        });
    out.push(p.fit(
        vec![
            label(msg::status_quarantine_label()),
            p.run(&quarantine, Token::Text),
            Run::Pad(3, Token::Surface),
            label(msg::status_adblock_label()),
            p.run(
                &if dash.adblock_enabled {
                    msg::status_on()
                } else {
                    msg::status_off()
                },
                Token::Text,
            ),
        ],
        w,
    ));
    // Threat records per day: a sparkline (Unicode) and the numbers.
    let counts: Vec<u64> = dash.threat_records_by_day.iter().map(|c| c.count).collect();
    let mut per_day = vec![label(msg::status_per_day_label())];
    if !app.ascii {
        per_day.push(Run::Text(SafeText::new(&sparkline(&counts)), Token::Progress));
        per_day.push(Run::Pad(2, Token::Surface));
    }
    let numbers = counts.iter().map(u64::to_string).collect::<Vec<_>>().join(" ");
    per_day.push(Run::Text(SafeText::new(&numbers), Token::Text));
    out.push(p.fit(per_day, w));
    out.push(Painted::default());
    out.push(p.fit(vec![p.run(&msg::status_recent_heading(), Token::Accent)], w));
    if dash.recent_threats.is_empty() {
        out.push(indented(
            p,
            vec![p.run(&msg::status_recent_none(), Token::TextMuted)],
            w,
        ));
    }
    for record in &dash.recent_threats {
        out.push(threat_line(app, p, record, w));
    }
    out
}

/// Eight levels of block elements.
fn sparkline(counts: &[u64]) -> String {
    const BARS: [char; 8] = [
        '\u{2581}', '\u{2582}', '\u{2583}', '\u{2584}', '\u{2585}', '\u{2586}', '\u{2587}', '\u{2588}',
    ];
    let max = counts.iter().copied().max().unwrap_or(0).max(1);
    counts
        .iter()
        .map(|&c| {
            let level = usize::try_from(c.saturating_mul(7) / max).unwrap_or(7);
            BARS.get(level).copied().unwrap_or('\u{2588}')
        })
        .collect()
}

/// Date, verdict word, threat name, path (middle-truncated).
fn threat_line(app: &App, p: &Painter<'_>, record: &AlertRecord, w: usize) -> Painted {
    let verdict_token = match record.verdict {
        prx_sd_sdk::Verdict::Malicious => Token::VerdictMalicious,
        prx_sd_sdk::Verdict::Suspicious => Token::VerdictSuspicious,
        prx_sd_sdk::Verdict::Clean => Token::VerdictClean,
    };
    let date = when(record.timestamp, app.status_screen.utc_offset);
    let (verdict, _) = p.text(&record.verdict.msg());
    let name = SafeText::new_capped(&record.threat_name).truncate_end(28, p.marker());
    let used = 2 + date.width() + 2 + verdict.width() + 2 + name.width() + 2;
    let path =
        SafeText::from_path(record.file_path.as_path()).truncate_middle(w.saturating_sub(used).max(8), p.marker());
    indented(
        p,
        vec![
            Run::Text(date, Token::TextMuted),
            Run::Pad(2, Token::Surface),
            Run::Text(verdict, verdict_token),
            Run::Pad(2, Token::Surface),
            Run::Text(name, Token::Text),
            Run::Pad(2, Token::Surface),
            Run::Text(path, Token::Text),
        ],
        w,
    )
}

#[cfg(test)]
pub mod tests {
    use prx_sd_sdk::Dashboard;

    use super::*;
    use crate::app::tests::{fixture, sublime};
    use crate::i18n::{Catalog, Locale};

    /// A dashboard from JSON (the SDK types are `#[non_exhaustive]`).
    pub fn dashboard(health: &str, threats: &str) -> Box<Dashboard> {
        let json = format!(
            r#"{{
            "engine": {{
                "version": "9.9.9", "data_dir": "/home/user/.prx-sd",
                "signature_db": {{"version": 7, "sha256_count": 1200, "md5_count": 300,
                                  "last_update": "2026-11-20T08:00:00Z"}},
                "signatures_commit": "0123456789abcdef", "yara_rule_files": 38,
                "quarantine": {{"count": 3, "total_size": 1572864}},
                "platform": {{"os": "linux", "arch": "x86_64"}},
                "privilege": {{"type": "user", "uid": 1000}}
            }},
            "service": {{"pid_file": "/home/user/.prx-sd/prx-sd.pid", "state": {{"type": "not_detected"}}}},
            "recent_threats": [{threats}],
            "threat_records_by_day": [
                {{"date": "2026-11-27", "count": 0}}, {{"date": "2026-11-28", "count": 2}},
                {{"date": "2026-11-29", "count": 0}}, {{"date": "2026-11-30", "count": 5}},
                {{"date": "2026-12-01", "count": 1}}, {{"date": "2026-12-02", "count": 0}},
                {{"date": "2026-12-03", "count": 3}}
            ],
            "adblock_enabled": false,
            "health": [{health}]
        }}"#
        );
        Box::new(serde_json::from_str(&json).unwrap())
    }

    /// A threat record from JSON.
    pub fn threat(path: &str, name: &str, verdict: &str) -> String {
        serde_json::json!({
            "id": "q1", "timestamp": "2026-12-03T09:30:00Z", "file_path": path,
            "threat_name": name, "verdict": verdict, "detection": "hash",
            "actions": [], "hostname": "h"
        })
        .to_string()
    }

    /// Every health warning has a message in every locale, a severity and,
    /// where one exists, the keys or the hint that fix it (batch 3b
    /// acceptance).
    #[test]
    fn status_screen_maps_every_health_warning() {
        let catalog = Catalog::new();
        let app = fixture(Locale::En, sublime());
        let all = [
            HealthWarning::SignaturesNeverUpdated,
            HealthWarning::SignaturesStale { days: 12 },
            HealthWarning::SignaturesStale { days: 40 },
            HealthWarning::NoYaraRules,
            HealthWarning::SignatureDbUnreadable,
            HealthWarning::ServiceNotDetected,
            HealthWarning::StalePidFile { pid: 7 },
            HealthWarning::DataDirNotWritable,
            HealthWarning::QuarantineUnreadable,
        ];
        let expected_fix = [
            Some(Fix::Keys("5", Some("u"))),
            Some(Fix::Keys("5", Some("u"))),
            Some(Fix::Keys("5", Some("u"))),
            Some(Fix::Keys("5", Some("u"))),
            Some(Fix::Keys("5", Some("u"))),
            Some(Fix::Keys("4", None)),
            Some(Fix::Keys("4", None)),
        ];
        for (i, warning) in all.iter().enumerate() {
            for locale in Locale::ALL {
                let text = catalog.plain(locale, &warning.msg());
                assert!(
                    !text.trim().is_empty() && !text.contains("errors-"),
                    "{warning:?} {locale:?}"
                );
            }
            let fix = fix(warning, &app);
            match expected_fix.get(i) {
                Some(expected) => assert_eq!(&fix, expected, "{warning:?}"),
                None => assert!(matches!(fix, Some(Fix::Hint(_))), "{warning:?}"),
            }
        }
        // Severity drives the overall verdict.
        let mut app = fixture(Locale::En, sublime());
        assert_eq!(overall(&app), Overall::NotChecked);
        app.status_screen.dashboard = Load::Loaded(dashboard("", ""));
        assert_eq!(overall(&app), Overall::Protected);
        app.status_screen.dashboard = Load::Loaded(dashboard(r#"{"type":"signatures_stale","days":12}"#, ""));
        assert_eq!(overall(&app), Overall::AttentionNeeded);
        app.status_screen.dashboard = Load::Loaded(dashboard(
            r#"{"type":"service_not_detected"},{"type":"signatures_never_updated"}"#,
            "",
        ));
        assert_eq!(overall(&app), Overall::AtRisk);
        // A persistent condition alone needs attention.
        app.status_screen.dashboard = Load::Loaded(dashboard("", ""));
        app.status_screen.conditions.push(msg::common_badge_read_only());
        assert_eq!(overall(&app), Overall::AttentionNeeded);
        // Every warning is drawn, with its fix keys.
        app.status_screen.dashboard = Load::Loaded(dashboard(
            r#"{"type":"signatures_never_updated"},{"type":"signatures_stale","days":12},{"type":"no_yara_rules"},
               {"type":"signature_db_unreadable"},{"type":"service_not_detected"},{"type":"stale_pid_file","pid":7},
               {"type":"data_dir_not_writable"},{"type":"quarantine_unreadable"}"#,
            "",
        ));
        let shown = crate::render_tests::render_text(&app, 140, 50);
        for warning in &all {
            if matches!(warning, HealthWarning::SignaturesStale { days: 40 }) {
                continue;
            }
            let text = catalog.plain(Locale::En, &warning.msg());
            assert!(shown.contains(&text), "{text} not shown:\n{shown}");
        }
        assert!(shown.contains("5, then u") && shown.contains("uid 1000"), "{shown}");
    }

    #[test]
    fn sizes_and_sparkline() {
        assert_eq!(size(512).0, SafeText::new("512"));
        assert_eq!(size(1_572_864), (SafeText::new("1.5"), SafeText::new("MiB")));
        assert_eq!(sparkline(&[0, 7, 14]), "\u{2581}\u{2584}\u{2588}");
        assert_eq!(sparkline(&[0, 0]), "\u{2581}\u{2581}");
    }
}
