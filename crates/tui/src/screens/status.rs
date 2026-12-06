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
use prx_sd_sdk::{AlertRecord, Dashboard, HealthWarning, ServiceState};

use crate::app::{App, Load, ServiceView};
use crate::cli_commands;
use crate::i18n::render::{Painted, Painter, Run};
use crate::i18n::sdk::{Localize, owner_hint};
use crate::i18n::{Msg, msg};
use crate::owner::{Gate, sudo_tui_command};
use crate::sanitize::SafeText;
use crate::theme::Token;
use crate::wrap::wrap_styled;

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

/// The overall verdict of the current state. The service counts only in
/// its verified form (`app.header.service`, batch 3a audit R3-2): a PID file
/// that could not be verified, a failed or pending check, or a service that
/// is not running is never "protected", even if the dashboard, which reads
/// the PID file without those checks, reports no service warning (batch 3b
/// audit M2).
pub fn overall(app: &App) -> Overall {
    let Load::Loaded(dashboard) = &app.status_screen.dashboard else {
        return Overall::NotChecked;
    };
    let worst = dashboard.health.iter().map(severity).max();
    let service_verified = matches!(app.header.service, ServiceView::Verified { .. });
    match worst {
        Some(Severity::Risk) => Overall::AtRisk,
        None if app.status_screen.conditions.is_empty() && service_verified => Overall::Protected,
        Some(Severity::Attention) | None => Overall::AttentionNeeded,
    }
}

/// A health line for the verified service state when it is not "running"
/// and the dashboard has no warning that says so, so that the verdict is
/// never "attention needed" without a reason on the screen.
fn service_problem(app: &App, dashboard: &Dashboard) -> Option<Msg> {
    let reported = dashboard.health.iter().any(|w| {
        matches!(
            w,
            HealthWarning::ServiceNotDetected | HealthWarning::StalePidFile { .. }
        )
    });
    match &app.header.service {
        ServiceView::Unverified { pid } => Some(msg::status_service_unverified(u64::from(*pid))),
        ServiceView::Failed => Some(msg::status_service_unknown()),
        ServiceView::Known(ServiceState::StalePidFile { pid }) if !reported => {
            Some(HealthWarning::StalePidFile { pid: *pid }.msg())
        }
        ServiceView::Known(_) if !reported => Some(HealthWarning::ServiceNotDetected.msg()),
        ServiceView::Verified { .. } | ServiceView::Checking | ServiceView::Known(_) => None,
    }
}

/// Draw the Status screen's body; returns whether rows are hidden above
/// and below (for the scroll marks).
pub fn render(app: &App, p: &Painter<'_>, frame: &mut ratatui::Frame<'_>, area: ratatui::layout::Rect) -> (bool, bool) {
    let w = usize::from(area.width);
    let all = lines(app, p, w);
    let total = all.len();
    let rows = usize::from(area.height);
    let offset = app.status_screen.offset.min(total.saturating_sub(rows));
    let shown: Vec<Painted> = all.into_iter().skip(offset).take(rows).collect();
    p.render(frame, shown, area);
    (offset > 0, offset + rows < total)
}

/// Whether the body has more lines than `area` shows.
pub fn overflows(app: &App, p: &Painter<'_>, area: ratatui::layout::Rect) -> bool {
    lines(app, p, usize::from(area.width)).len() > usize::from(area.height)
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

    // Health: conditions, the gate, the warnings; each wraps, with the
    // continuation under the text (batch 3b UI review P2-5).
    out.push(text(p, &msg::status_health_heading(), Token::Accent, w));
    let mut problems = 0usize;
    for condition in &s.conditions {
        problems += 1;
        out.extend(problem_line(p, "!", Token::Warning, condition, None, w));
    }
    if let Some(gate) = s.gate {
        problems += 1;
        out.extend(problem_line(p, "!", Token::Warning, &gate_msg(app, gate), None, w));
    }
    match &s.dashboard {
        Load::Loaded(d) => {
            for warning in &d.health {
                problems += 1;
                let mark = match severity(warning) {
                    Severity::Risk => ("!!", Token::Error),
                    Severity::Attention => ("!", Token::Warning),
                };
                out.extend(problem_line(p, mark.0, mark.1, &warning.msg(), fix(warning, app), w));
            }
            if let Some(problem) = service_problem(app, d) {
                problems += 1;
                out.extend(problem_line(
                    p,
                    "!",
                    Token::Warning,
                    &problem,
                    Some(Fix::Keys("4", None)),
                    w,
                ));
            }
        }
        Load::Failed(parts) => {
            problems += 1;
            let mut detail = p.text(&msg::status_dashboard_failed()).0;
            for part in parts {
                detail.append(&p.text(&msg::common_detail_joiner()).0);
                detail.append(&p.text(part).0);
            }
            out.extend(hanging(p, ("!!", Token::Error), &[(&detail, Token::Text)], w));
        }
        Load::Loading | Load::NotLoaded if s.gate.is_none() => {
            out.push(indented(p, vec![p.run(&msg::status_loading(), Token::TextMuted)], w));
        }
        Load::Loading | Load::NotLoaded => {}
    }
    if problems == 0 && matches!(s.dashboard, Load::Loaded(_)) {
        out.push(indented(p, vec![p.run(&msg::status_health_ok(), Token::Success)], w));
    }
    let (label, _) = p.text(&msg::status_note_label());
    for note in &s.notes {
        let (note, _) = p.text(note);
        out.extend(hanging_label(p, &label, &note, w));
    }
    out.push(Painted::default());

    // Service, from the header (verified), and what this process may do.
    // An unverified service gets the full sentence; the header has only
    // room for the short form (batch 3b UI review R3-P2-1).
    let (service, service_token) = match &app.header.service {
        ServiceView::Unverified { pid } => (msg::status_service_row_unverified(u64::from(*pid)), Token::Warning),
        _ => app.service_msg(),
    };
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

/// A health line: the severity mark, the message and what fixes it,
/// wrapped under the message.
fn problem_line(p: &Painter<'_>, mark: &str, token: Token, message: &Msg, fix: Option<Fix>, w: usize) -> Vec<Painted> {
    let (mut body, _) = p.text(message);
    let tail = match fix {
        Some(Fix::Keys(screen, action)) => {
            let keys_msg = action.map_or_else(
                || msg::status_fix_keys(&SafeText::new(screen)),
                |action| msg::status_fix_keys_then(&SafeText::new(screen), &SafeText::new(action)),
            );
            Some((p.text(&keys_msg).0, Token::KeyHint))
        }
        Some(Fix::Hint(hint)) => Some((p.text(&hint).0, Token::TextMuted)),
        None => None,
    };
    let mut pieces = Vec::new();
    if let Some((tail, tail_token)) = &tail {
        body.append(&p.text(&msg::common_detail_joiner()).0);
        pieces.push((&body, Token::Text));
        pieces.push((tail, *tail_token));
    } else {
        pieces.push((&body, Token::Text));
    }
    hanging(p, (mark, token), &pieces, w)
}

/// Lines indented by two cells that start with `mark` and a space; the text
/// wraps, and continuation lines start under its first character.
fn hanging(p: &Painter<'_>, mark: (&str, Token), pieces: &[(&SafeText, Token)], w: usize) -> Vec<Painted> {
    let mark_text = SafeText::new(mark.0);
    let indent = 2 + mark_text.width() + 1;
    hanging_runs(
        p,
        vec![Run::Text(mark_text, mark.1), Run::Pad(1, Token::Surface)],
        indent,
        pieces,
        w,
    )
}

/// A note: its label, then the text, wrapped under the text.
fn hanging_label(p: &Painter<'_>, label: &SafeText, note: &SafeText, w: usize) -> Vec<Painted> {
    let indent = 2 + label.width() + 1;
    hanging_runs(
        p,
        vec![Run::Text(label.clone(), Token::Accent), Run::Pad(1, Token::Surface)],
        indent,
        &[(note, Token::Text)],
        w,
    )
}

fn hanging_runs(
    p: &Painter<'_>,
    lead: Vec<Run>,
    indent: usize,
    pieces: &[(&SafeText, Token)],
    w: usize,
) -> Vec<Painted> {
    let width = w.saturating_sub(indent).max(1);
    let mut lead = Some(lead);
    wrap_styled(pieces, &[], width)
        .into_iter()
        .map(|line| {
            let mut runs = vec![Run::Pad(2, Token::Surface)];
            match lead.take() {
                Some(first) => runs.extend(first),
                None => runs.push(Run::Pad(indent - 2, Token::Surface)),
            }
            runs.extend(line.into_iter().map(|(text, token)| Run::Text(text, token)));
            p.fit(runs, w)
        })
        .collect()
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
            // The SDK counts the signatures as updated once an update has
            // installed a commit (`HealthWarning::SignaturesNeverUpdated`
            // otherwise). Before that, the database holds only the built-in
            // set, and its `last_update` is the time that set was imported,
            // not an update: no version and no age are shown for it (batch
            // 3b UI review P1-1).
            let builtin_only = dash.engine.signatures_commit.is_none();
            let summary = if builtin_only {
                msg::status_signatures_builtin(db.sha256_count, db.md5_count)
            } else {
                msg::status_signatures(db.version, db.sha256_count, db.md5_count)
            };
            out.push(p.fit(
                vec![label(msg::status_signatures_label()), p.run(&summary, Token::Text)],
                w,
            ));
            let updated = match (builtin_only, db.last_update, s.loaded_at) {
                (true, _, _) => msg::status_updated_never_builtin(),
                (false, Some(at), Some(now)) => msg::status_updated_ago(
                    &when(at, s.utc_offset),
                    u64::try_from((now - at).num_days()).unwrap_or(0),
                ),
                (false, Some(at), None) => msg::status_updated(&when(at, s.utc_offset)),
                (false, None, _) => msg::status_updated_never(),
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

    /// A dashboard from JSON (the SDK types are `#[non_exhaustive]`). The
    /// engine summary agrees with the health warnings, as the SDK's would:
    /// no commit when the signatures were never updated, no rule files when
    /// there are none (batch 3b UI review P3-5).
    pub fn dashboard(health: &str, threats: &str) -> Box<Dashboard> {
        let commit = if health.contains("signatures_never_updated") {
            "null"
        } else {
            r#""0123456789abcdef""#
        };
        let rules = if health.contains("no_yara_rules") { 0 } else { 38 };
        let json = format!(
            r#"{{
            "engine": {{
                "version": "9.9.9", "data_dir": "/home/user/.prx-sd",
                "signature_db": {{"version": 7, "sha256_count": 1200, "md5_count": 300,
                                  "last_update": "2026-11-20T08:00:00Z"}},
                "signatures_commit": {commit}, "yara_rule_files": {rules},
                "quarantine": {{"count": 3, "total_size": 1572864}},
                "platform": {{"os": "linux", "arch": "x86_64"}},
                "privilege": {{"type": "user", "uid": 1000}}
            }},
            "service": {{
                "pid_file": "/home/user/.prx-sd/prx-sd.pid",
                "state": {{"type": "not_detected"}},
                "system_service": {{"type": "absent"}}
            }},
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
        app.header.service = running();
        app.status_screen.dashboard = Load::Loaded(dashboard("", ""));
        assert_eq!(overall(&app), Overall::Protected);
        app.status_screen.dashboard = Load::Loaded(dashboard(r#"{"type":"signatures_stale","days":12}"#, ""));
        assert_eq!(overall(&app), Overall::AttentionNeeded);
        app.status_screen.dashboard = Load::Loaded(dashboard(
            r#"{"type":"service_not_detected"},{"type":"signatures_never_updated"}"#,
            "",
        ));
        assert_eq!(overall(&app), Overall::AtRisk);
        // A persistent condition that changes what the screen means needs
        // attention on its own (NO_COLOR is a note: see the test below).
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

    /// A service verified through its status socket, as only the test fake
    /// builds it in batch 3b (service verification, interim rule I1).
    fn running() -> ServiceView {
        ServiceView::Verified { pid: 4242, since: None }
    }

    /// A PID file that names a live process which could not be verified as
    /// the service (here PID 1, written by malware running as the user)
    /// never yields "protected", whatever the dashboard says; nor does a
    /// failed or pending check, or a service the verified view sees as not
    /// running (batch 3b audit M2). The reason is on the screen.
    #[test]
    fn status_verdict_not_protected_when_service_unverified() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        // The auditor's input: a loaded dashboard, no health warning, no
        // condition, and an unverified PID.
        app.status_screen.dashboard = Load::Loaded(dashboard("", ""));
        app.header.service = ServiceView::Unverified { pid: 1 };
        assert_ne!(overall(&app), Overall::Protected);
        assert_eq!(overall(&app), Overall::AttentionNeeded);
        let shown = crate::render_tests::render_text(&app, 120, 40);
        let reason = catalog.plain(Locale::En, &msg::status_service_unverified(1));
        assert!(shown.contains(&reason), "{reason} not shown:\n{shown}");
        assert!(!shown.contains("PROTECTED"), "{shown}");
        for service in [
            ServiceView::Failed,
            ServiceView::Checking,
            ServiceView::Known(ServiceState::NotDetected),
            ServiceView::Known(ServiceState::StalePidFile { pid: 9 }),
            // Never built by the source, and not evidence if it were.
            ServiceView::Known(ServiceState::Running { pid: 4242, since: None }),
        ] {
            app.header.service = service.clone();
            assert_eq!(overall(&app), Overall::AttentionNeeded, "{service:?}");
        }
        // A service warning the dashboard already reports is not repeated.
        app.header.service = ServiceView::Known(ServiceState::NotDetected);
        app.status_screen.dashboard = Load::Loaded(dashboard(r#"{"type":"service_not_detected"}"#, ""));
        let shown = crate::render_tests::render_text(&app, 120, 40);
        let text = catalog.plain(Locale::En, &HealthWarning::ServiceNotDetected.msg());
        assert_eq!(shown.matches(&text).count(), 1, "{shown}");
        app.header.service = running();
        app.status_screen.dashboard = Load::Loaded(dashboard("", ""));
        assert_eq!(overall(&app), Overall::Protected);
    }

    /// The round-2 audit input, on every platform: the caller's own PID
    /// file, mode 0644, holding the test process's own (live) pid, read
    /// through the real `SdkSource`. A PID file alone never yields
    /// "protected"; the header says "not verified" (service verification,
    /// interim rule I4).
    #[cfg(unix)]
    #[tokio::test]
    async fn status_verdict_not_protected_on_pid_file_alone() {
        use crate::source::Source;
        let catalog = Catalog::new();
        let me = std::process::id();
        let dir = tempfile::tempdir().unwrap();
        let source = crate::source::tests::sdk_with_pid_file(dir.path(), me, 0o644);
        let mut app = fixture(Locale::En, sublime());
        app.header.service = source.service().await.unwrap();
        // Everything else healthy: no warning, no condition.
        app.status_screen.dashboard = Load::Loaded(dashboard("", ""));
        assert_eq!(overall(&app), Overall::AttentionNeeded);
        let shown = crate::render_tests::render_text(&app, 120, 40);
        assert!(!shown.contains("PROTECTED"), "{shown}");
        let header = catalog.plain(Locale::En, &msg::common_header_service_unverified(u64::from(me)));
        assert!(header.contains("not verified"), "{header}");
        assert!(shown.contains(&header), "{header} not shown:\n{shown}");
        let reason = catalog.plain(Locale::En, &msg::status_service_unverified(u64::from(me)));
        assert!(shown.contains(&reason), "{reason} not shown:\n{shown}");
    }

    /// With a live PID file the header shows the short form and the Status
    /// body the full sentence, in its service row and in the health list,
    /// in `en` and `zh-CN` (batch 3b UI review R3-P2-1 and R3-P3-1, wording
    /// decided by the Lead).
    #[test]
    fn status_unverified_service_header_short_body_full() {
        let catalog = Catalog::new();
        for locale in [Locale::En, Locale::ZhCn] {
            let mut app = fixture(locale, sublime());
            app.status_screen.dashboard = Load::Loaded(dashboard("", ""));
            app.header.service = ServiceView::Unverified { pid: 60648 };
            let header = catalog.plain(locale, &msg::common_header_service_unverified(60648));
            let row = catalog.plain(locale, &msg::status_service_row_unverified(60648));
            let reason = catalog.plain(locale, &msg::status_service_unverified(60648));
            let shown = crate::render_tests::render_text(&app, 80, 24);
            let lines: Vec<&str> = shown.lines().collect();
            assert!(lines.first().unwrap().contains(&header), "{locale:?}:\n{shown}");
            assert!(lines.iter().skip(1).any(|l| l.contains(&row)), "{locale:?}:\n{shown}");
            assert!(shown.contains(&reason), "{locale:?}:\n{shown}");
            assert!(
                !lines.iter().skip(1).any(|l| l.contains(&header)),
                "{locale:?}:\n{shown}"
            );
        }
        let en = |m| catalog.plain(Locale::En, &m);
        assert_eq!(
            en(msg::common_header_service_unverified(7)),
            "Service: not verified (PID 7)"
        );
        assert_eq!(
            en(msg::status_service_unverified(7)),
            "The background service is running but not verified (PID 7)"
        );
        assert_eq!(
            en(msg::status_service_row_unverified(7)),
            "Service: running but not verified (PID 7)"
        );
        let zh = |m| catalog.plain(Locale::ZhCn, &m);
        assert_eq!(zh(msg::common_header_service_unverified(7)), "服务：未验证（PID 7）");
        assert_eq!(zh(msg::status_service_unverified(7)), "后台服务运行中，未验证（PID 7）");
        assert_eq!(
            zh(msg::status_service_row_unverified(7)),
            "服务：运行中，未验证（PID 7）"
        );
    }

    /// `NO_COLOR` only changes the presentation: on a healthy installation
    /// the verdict stays "protected", and the theme lock is a note, outside
    /// the health list and without a warning marker (batch 3b UI review
    /// P1-2).
    #[test]
    fn status_no_color_is_a_note_and_keeps_protected() {
        let catalog = Catalog::new();
        for locale in [Locale::En, Locale::ZhCn] {
            let mut app = fixture(locale, sublime());
            app.header.service = running();
            app.status_screen.dashboard = Load::Loaded(dashboard("", ""));
            app.status_screen.notes.push(msg::common_no_color_theme_locked());
            assert_eq!(overall(&app), Overall::Protected);
            let shown = crate::render_tests::render_text(&app, 120, 40);
            let protected = catalog.plain(locale, &msg::status_overall_protected());
            assert!(shown.contains(&protected), "{shown}");
            let note = catalog.plain(locale, &msg::common_no_color_theme_locked());
            let label = catalog.plain(locale, &msg::status_note_label());
            let line = shown.lines().find(|l| l.contains(&note)).unwrap();
            assert!(line.contains(&label), "{line}");
            assert!(!line.contains('!'), "{line}");
            // The health list says there is no problem.
            let ok = catalog.plain(locale, &msg::status_health_ok());
            assert!(shown.contains(&ok), "{shown}");
        }
    }

    /// Before the first signature update the age line agrees with the
    /// "never updated" warning: no time, no relative age, no version number,
    /// even though the database records when the built-in set was imported
    /// (batch 3b UI review P1-1).
    #[test]
    fn status_never_updated_shows_no_update_time() {
        let catalog = Catalog::new();
        for locale in [Locale::En, Locale::ZhCn] {
            let mut app = fixture(locale, sublime());
            app.status_screen.loaded_at = Some("2026-11-20T09:00:00Z".parse().unwrap());
            let dash = dashboard(r#"{"type":"signatures_never_updated"}"#, "");
            assert!(dash.engine.signature_db.as_ref().unwrap().last_update.is_some());
            app.status_screen.dashboard = Load::Loaded(dash);
            let shown = crate::render_tests::render_text(&app, 120, 40);
            let never = catalog.plain(locale, &msg::status_updated_never_builtin());
            assert!(shown.contains(&never), "{shown}");
            for age in ["today", "ago", "2026-11-20", "version 7", "今天", "天前", "版本"] {
                assert!(!shown.contains(age), "{age:?} shown:\n{shown}");
            }
        }
    }

    #[test]
    fn sizes_and_sparkline() {
        assert_eq!(size(512).0, SafeText::new("512"));
        assert_eq!(size(1_572_864), (SafeText::new("1.5"), SafeText::new("MiB")));
        assert_eq!(sparkline(&[0, 7, 14]), "\u{2581}\u{2584}\u{2588}");
        assert_eq!(sparkline(&[0, 0]), "\u{2581}\u{2581}");
    }
}
