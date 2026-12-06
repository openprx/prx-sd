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
use prx_sd_sdk::{AlertRecord, Dashboard, DetectOnlyReason, Enforcement, HealthWarning, Privilege, ServiceState};

use crate::app::{App, Load, ServiceView};
use crate::cli_commands;
use crate::i18n::render::{Painted, Painter, Run};
use crate::i18n::sdk::{Localize, owner_hint};
use crate::i18n::{Msg, msg};
use crate::owner::{Gate, sudo_tui_command, tui_command};
use crate::sanitize::SafeText;
use crate::theme::Token;
use crate::wrap::wrap_styled;

/// The overall verdict (plan 6.2; batch 4g TUI part, "Verdict rule").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overall {
    Protected,
    /// A verified service watches this data directory but does not block;
    /// nothing else needs attention.
    Monitoring,
    AttentionNeeded,
    AtRisk,
    /// The dashboard is not loaded (gated, failed or still loading), or the
    /// service check is still pending.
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
/// engine misses threats (risk), as it does when an untrusted data directory
/// limits it to the built-in rules; the rest needs attention, the service
/// warnings (`ServiceNotVerified`, `ServiceUsesOtherDataDir`,
/// `ServiceWatchesNothing`, `ServiceDetectOnly`) included.
pub const fn severity(warning: &HealthWarning) -> Severity {
    match warning {
        HealthWarning::SignaturesNeverUpdated
        | HealthWarning::SignatureDbUnreadable
        | HealthWarning::NoYaraRules
        | HealthWarning::DataDirUntrusted => Severity::Risk,
        HealthWarning::SignaturesStale { days } if *days >= STALE_RISK_DAYS => Severity::Risk,
        _ => Severity::Attention,
    }
}

/// What fixes a warning: the screen key, then the action key, or a hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fix {
    Keys(&'static str, Option<&'static str>),
    /// The screen key that explains the warning; nothing there changes it
    /// yet (batch 4g UI review P1-2).
    Details(&'static str),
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
        HealthWarning::ServiceNotVerified { .. }
        | HealthWarning::ServiceWatchesNothing
        | HealthWarning::ServiceDetectOnly { .. } => Some(Fix::Details("4")),
        HealthWarning::ServiceUsesOtherDataDir { data_dir } => {
            Some(Fix::Hint(msg::status_fix_run(&run_on_dir(app, data_dir.as_path()))))
        }
        // The failed files are listed with the rules on the Signatures screen.
        HealthWarning::YaraRuleFilesFailed { .. } => Some(Fix::Keys("5", None)),
        // Every engine build counts the rules; a scan builds one.
        HealthWarning::YaraCountsStale | HealthWarning::YaraCountsMissing => Some(Fix::Keys("2", None)),
        HealthWarning::DataDirNotWritable | HealthWarning::QuarantineUnreadable | HealthWarning::DataDirUntrusted => {
            Some(Fix::Hint(owner_hint(&app.hint)))
        }
        _ => None,
    }
}

/// The command that opens the TUI on `dir`: with `sudo` when root owns the
/// directory and the TUI is not root, else as is.
fn run_on_dir(app: &App, dir: &std::path::Path) -> SafeText {
    if app.status_screen.owner_of(dir) == Some(0) && app.header.privilege != Privilege::Root {
        sudo_tui_command(dir)
    } else {
        tui_command(dir)
    }
}

/// Whether a warning is about the service (the service part of the
/// health, contract A29b C4).
const fn is_service_warning(warning: &HealthWarning) -> bool {
    matches!(
        warning,
        HealthWarning::ServiceNotDetected
            | HealthWarning::StalePidFile { .. }
            | HealthWarning::ServiceNotVerified { .. }
            | HealthWarning::ServiceUsesOtherDataDir { .. }
            | HealthWarning::ServiceWatchesNothing
            | HealthWarning::ServiceDetectOnly { .. }
    )
}

/// The overall verdict of the current state (batch 4g TUI part, "Verdict
/// rule"; contract A29b C8). The health and the service view are two probes
/// at different moments; the service is judged again here, so a
/// disagreement can only lose PROTECTED or MONITORING, never produce them:
///
/// 1. dashboard not loaded, or the service check pending: NOT CHECKED;
/// 2. any risk warning: AT RISK;
/// 3. PROTECTED only with no warning, no condition, and a verified service
///    for this data directory that watches at least one scope and blocks;
/// 4. MONITORING only when the one warning is `ServiceDetectOnly`, with no
///    condition and such a service that does not block;
/// 5. otherwise ATTENTION NEEDED.
pub fn overall(app: &App) -> Overall {
    let Load::Loaded(dashboard) = &app.status_screen.dashboard else {
        return Overall::NotChecked;
    };
    if app.header.service == ServiceView::Checking {
        return Overall::NotChecked;
    }
    let health = &dashboard.health;
    if health.iter().any(|w| severity(w) == Severity::Risk) {
        return Overall::AtRisk;
    }
    let no_condition = app.status_screen.conditions.is_empty();
    let blocks = app
        .header
        .service
        .good()
        .map(|proof| proof.enforcement == Enforcement::Blocking);
    if health.is_empty() && no_condition && blocks == Some(true) {
        return Overall::Protected;
    }
    if matches!(health.as_slice(), [HealthWarning::ServiceDetectOnly { .. }]) && no_condition && blocks == Some(false) {
        return Overall::Monitoring;
    }
    Overall::AttentionNeeded
}

/// The reason a verified service gives for not blocking, as the SDK derives
/// it (contract A29b C4); `None` when it blocks.
fn detect_only_reason(proof: &prx_sd_sdk::ServiceProof) -> Option<DetectOnlyReason> {
    match proof.enforcement {
        Enforcement::Blocking => None,
        Enforcement::DetectOnly => Some(proof.detect_only_reason.unwrap_or(DetectOnlyReason::Unspecified)),
        _ => Some(DetectOnlyReason::NotReported),
    }
}

/// The warnings the SDK derives from a verified service (contract A29b
/// C4, in that order): other data directory, watching nothing, detect only.
fn verified_warnings(proof: &prx_sd_sdk::ServiceProof) -> Vec<HealthWarning> {
    let mut out = Vec::new();
    if !proof.data_dir_matches {
        out.push(HealthWarning::ServiceUsesOtherDataDir {
            data_dir: proof.data_dir.clone(),
        });
    }
    if proof.watching == 0 {
        out.push(HealthWarning::ServiceWatchesNothing);
    }
    if let Some(reason) = detect_only_reason(proof) {
        out.push(HealthWarning::ServiceDetectOnly { reason });
    }
    out
}

/// The service part of the health list, from the live service view (polled
/// every few seconds), not from the dashboard, which is an older probe
/// (batch 4g UI review P1-1): the warnings the SDK would report for the
/// view, each with its fix. A service that did not pass its check names
/// the reason. Only while the first service check is pending does the
/// dashboard's own service part stand in.
fn service_lines(app: &App, p: &Painter<'_>, dashboard: &Dashboard) -> Vec<(Msg, Option<Fix>)> {
    let line = |warning: &HealthWarning| (warning.msg(), fix(warning, app));
    let one = |warning: HealthWarning| vec![line(&warning)];
    match &app.header.service {
        ServiceView::Checking => dashboard
            .health
            .iter()
            .filter(|w| is_service_warning(w))
            .map(line)
            .collect(),
        ServiceView::Failed => vec![(msg::status_service_unknown(), Some(Fix::Details("4")))],
        ServiceView::Verified(proof) => verified_warnings(proof).iter().map(line).collect(),
        ServiceView::Untrusted { reason, .. } => vec![(
            msg::status_service_untrusted(&p.text(&reason.msg()).0),
            Some(Fix::Details("4")),
        )],
        ServiceView::Unsupported { pid } => one(HealthWarning::ServiceNotVerified { pid: *pid }),
        ServiceView::Unverified { pid } | ServiceView::Known(ServiceState::Running { pid, .. }) => {
            one(HealthWarning::ServiceNotVerified { pid: Some(*pid) })
        }
        ServiceView::Known(ServiceState::StalePidFile { pid }) => one(HealthWarning::StalePidFile { pid: *pid }),
        ServiceView::Known(_) => one(HealthWarning::ServiceNotDetected),
    }
}

/// Whether only the dashboard's older service part keeps the verdict down:
/// nothing else is wrong and the live view is a good service, but the
/// dashboard reported another service state. The verdict keeps the worse
/// reading (it is judged on the dashboard, rules 3 and 4), and the health
/// list says the state is read again; the event loop fetches the dashboard
/// again whenever the service view changes.
fn service_part_stale(app: &App, dashboard: &Dashboard) -> bool {
    let Some(proof) = app.header.service.good() else {
        return false;
    };
    if !app.status_screen.conditions.is_empty() || dashboard.health.iter().any(|w| !is_service_warning(w)) {
        return false;
    }
    match detect_only_reason(proof) {
        None => !dashboard.health.is_empty(),
        Some(_) => !matches!(dashboard.health.as_slice(), [HealthWarning::ServiceDetectOnly { .. }]),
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
    let verdict = overall(app);
    let (word, token) = match verdict {
        Overall::Protected => (msg::status_overall_protected(), Token::VerdictClean),
        Overall::Monitoring => (msg::status_overall_monitoring(), Token::Accent),
        Overall::AttentionNeeded => (msg::status_overall_attention(), Token::VerdictSuspicious),
        Overall::AtRisk => (msg::status_overall_at_risk(), Token::VerdictMalicious),
        Overall::NotChecked => (msg::status_overall_not_checked(), Token::Warning),
    };
    // Bold in every theme, the colourless one included, so the verdict
    // never ranks with the headings (batch 4g UI review P2-2).
    out.push(text(p, &word, token, w).bold());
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
            // The service part goes where the SDK puts it (contract A29b
            // C4): in place of the dashboard's own, else before the data
            // directory and quarantine warnings.
            let at = d
                .health
                .iter()
                .position(is_service_warning)
                .or_else(|| {
                    d.health.iter().position(|w| {
                        matches!(
                            w,
                            HealthWarning::DataDirNotWritable | HealthWarning::QuarantineUnreadable
                        )
                    })
                })
                .unwrap_or(d.health.len());
            let mut service = Some(service_lines(app, p, d));
            let mut draw_service = |out: &mut Vec<Painted>, problems: &mut usize| {
                for (problem, problem_fix) in service.take().unwrap_or_default() {
                    *problems += 1;
                    out.extend(problem_line(p, "!", Token::Warning, &problem, problem_fix, w));
                }
            };
            for (i, warning) in d.health.iter().enumerate() {
                if i == at {
                    draw_service(&mut out, &mut problems);
                }
                if is_service_warning(warning) {
                    continue;
                }
                problems += 1;
                let mark = match severity(warning) {
                    Severity::Risk => ("!!", Token::Error),
                    Severity::Attention => ("!", Token::Warning),
                };
                out.extend(problem_line(p, mark.0, mark.1, &warning.msg(), fix(warning, app), w));
            }
            draw_service(&mut out, &mut problems);
            if service_part_stale(app, d) {
                problems += 1;
                out.extend(problem_line(
                    p,
                    "!",
                    Token::Warning,
                    &msg::status_service_rechecking(),
                    None,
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
    // "No problems found." exactly under PROTECTED; while the service check
    // is pending the state is still being read.
    if verdict == Overall::Protected {
        out.push(indented(p, vec![p.run(&msg::status_health_ok(), Token::Success)], w));
    } else if problems == 0 && matches!(s.dashboard, Load::Loaded(_)) {
        out.push(indented(p, vec![p.run(&msg::status_loading(), Token::TextMuted)], w));
    }
    let (label, _) = p.text(&msg::status_note_label());
    // The system note would repeat a health line that names the service's
    // other data directory, with its command.
    let system_note = s
        .system_note
        .as_ref()
        .filter(|_| s.other_service_dir(&app.header.service).is_none());
    for note in s.notes.iter().chain(system_note) {
        let (note, _) = p.text(note);
        out.extend(hanging_label(p, &label, &note, w));
    }
    out.push(Painted::default());

    // Service, from the header (verified), and what this process may do.
    out.extend(service_rows(app, p, w));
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

/// The service rows below the health list. A verified service shows its
/// pid and back end, then its protection mode, scope and version; an
/// unverified one gets the full sentence (the header has only room for the
/// short form, batch 3b UI review R3-P2-1). The service's data directory is
/// not repeated: its health line names it when it differs.
fn service_rows(app: &App, p: &Painter<'_>, w: usize) -> Vec<Painted> {
    let label = |m: Msg| p.run(&m, Token::TextMuted);
    match &app.header.service {
        ServiceView::Verified(proof) => {
            let backend = SafeText::new_capped(&proof.backend).truncate_end(16, p.marker());
            let version = SafeText::new_capped(&proof.version).truncate_end(24, p.marker());
            let mode_token = if proof.enforcement == Enforcement::Blocking {
                Token::Success
            } else {
                Token::Warning
            };
            vec![
                text(
                    p,
                    &msg::status_service_row_verified(u64::from(proof.pid), &backend),
                    Token::Text,
                    w,
                ),
                p.fit(
                    vec![
                        label(msg::status_service_mode_label()),
                        p.run(&proof.enforcement.msg(), mode_token),
                        Run::Pad(3, Token::Surface),
                        label(msg::status_service_watching_label()),
                        p.run(&msg::status_count(u64::from(proof.watching)), Token::Text),
                        Run::Pad(3, Token::Surface),
                        label(msg::status_service_version_label()),
                        Run::Text(version, Token::Text),
                    ],
                    w,
                ),
            ]
        }
        ServiceView::Untrusted { reason, .. } => vec![text(
            p,
            &msg::status_service_row_untrusted(&p.text(&reason.msg()).0),
            Token::Warning,
            w,
        )],
        ServiceView::Unsupported { .. } => {
            vec![text(p, &msg::status_service_row_unsupported(), Token::Warning, w)]
        }
        ServiceView::Unverified { pid } => vec![text(
            p,
            &msg::status_service_row_unverified(u64::from(*pid)),
            Token::Warning,
            w,
        )],
        ServiceView::Known(_) | ServiceView::Checking | ServiceView::Failed => {
            let (service, token) = app.service_msg();
            vec![text(p, &service, token, w)]
        }
    }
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
        Some(Fix::Details(screen)) => Some((
            p.text(&msg::status_fix_keys_details(&SafeText::new(screen))).0,
            Token::KeyHint,
        )),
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
    use prx_sd_sdk::ServiceProofFailure;

    use crate::app::tests::{blocking_service, fixture, sublime, verified};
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
            HealthWarning::YaraRuleFilesFailed { count: 1 },
            HealthWarning::YaraRuleFilesFailed { count: 3 },
            HealthWarning::YaraCountsStale,
            HealthWarning::YaraCountsMissing,
            HealthWarning::DataDirNotWritable,
            HealthWarning::QuarantineUnreadable,
            HealthWarning::DataDirUntrusted,
        ];
        let expected_fix = [
            Some(Fix::Keys("5", Some("u"))),
            Some(Fix::Keys("5", Some("u"))),
            Some(Fix::Keys("5", Some("u"))),
            Some(Fix::Keys("5", Some("u"))),
            Some(Fix::Keys("5", Some("u"))),
            Some(Fix::Keys("4", None)),
            Some(Fix::Keys("4", None)),
            Some(Fix::Keys("5", None)),
            Some(Fix::Keys("5", None)),
            Some(Fix::Keys("2", None)),
            Some(Fix::Keys("2", None)),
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
        app.header.service = blocking_service();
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
               {"type":"yara_rule_files_failed","count":1},{"type":"yara_rule_files_failed","count":3},
               {"type":"yara_counts_stale"},{"type":"yara_counts_missing"},
               {"type":"data_dir_not_writable"},{"type":"quarantine_unreadable"},{"type":"data_dir_untrusted"}"#,
            "",
        ));
        // The dashboard's service part is drawn while the first service
        // check is pending; after it, the live view's part replaces it.
        app.header.service = ServiceView::Checking;
        let shown = crate::render_tests::render_text(&app, 140, 60);
        for warning in &all {
            if matches!(warning, HealthWarning::SignaturesStale { days: 40 }) {
                continue;
            }
            let text = catalog.plain(Locale::En, &warning.msg());
            assert!(shown.contains(&text), "{text} not shown:\n{shown}");
        }
        assert!(shown.contains("5, then u") && shown.contains("uid 1000"), "{shown}");
        // The new YARA warnings carry their keys: 5 for failed rule files,
        // 2 (a scan recounts) for stale or missing counts.
        for (warning, keys) in [
            ("One YARA rule file failed to load", "press 5"),
            ("3 YARA rule files failed to load", "press 5"),
            ("The YARA rule counts are out of date", "press 2"),
            ("The YARA rules have not been counted yet", "press 2"),
        ] {
            let line = shown
                .lines()
                .find(|l| l.contains(warning))
                .unwrap_or_else(|| panic!("{warning}:\n{shown}"));
            assert!(line.contains(keys), "{line}");
        }
        assert_eq!(severity(&HealthWarning::DataDirUntrusted), Severity::Risk);
        assert_eq!(severity(&HealthWarning::YaraCountsMissing), Severity::Attention);
    }

    /// The health warnings of the service part as the SDK reports them, by
    /// their JSON form.
    const DETECT_BLOCK_OFF: &str = r#"{"type":"service_detect_only","reason":"block_off"}"#;
    const DETECT_NOT_REPORTED: &str = r#"{"type":"service_detect_only","reason":"not_reported"}"#;
    const OTHER_DIR: &str = r#"{"type":"service_uses_other_data_dir","data_dir":"/etc/prx-sd"}"#;
    const WATCHES_NOTHING: &str = r#"{"type":"service_watches_nothing"}"#;
    const ATTENTION: &str = r#"{"type":"signatures_stale","days":12}"#;
    const RISK: &str = r#"{"type":"no_yara_rules"}"#;

    /// Rows V1 to V8 of the plan's matrix: name, service view, and the
    /// service part of the health the SDK gives for it, in order.
    fn v_rows() -> Vec<(&'static str, ServiceView, Vec<&'static str>)> {
        vec![
            ("V1", blocking_service(), vec![]),
            (
                "V2",
                verified(true, 2, "detect_only", Some("block_off")),
                vec![DETECT_BLOCK_OFF],
            ),
            ("V3", verified(true, 2, "unknown", None), vec![DETECT_NOT_REPORTED]),
            ("V4", verified(true, 0, "blocking", None), vec![WATCHES_NOTHING]),
            (
                "V5",
                verified(true, 0, "detect_only", Some("block_off")),
                vec![WATCHES_NOTHING, DETECT_BLOCK_OFF],
            ),
            ("V6", verified(false, 2, "blocking", None), vec![OTHER_DIR]),
            (
                "V7",
                verified(false, 2, "detect_only", Some("block_off")),
                vec![OTHER_DIR, DETECT_BLOCK_OFF],
            ),
            (
                "V8 blocking",
                verified(false, 0, "blocking", None),
                vec![OTHER_DIR, WATCHES_NOTHING],
            ),
            (
                "V8 unknown",
                verified(false, 0, "unknown", None),
                vec![OTHER_DIR, WATCHES_NOTHING, DETECT_NOT_REPORTED],
            ),
        ]
    }

    /// Rows N1 to N9 and X1 of the plan's matrix: name, service view, and
    /// the service part of the health the SDK gives for it.
    fn n_rows() -> Vec<(&'static str, ServiceView, Vec<&'static str>)> {
        let stalled = ServiceProofFailure::Stalled;
        let not_verified_7 = r#"{"type":"service_not_verified","pid":7}"#;
        let not_verified = r#"{"type":"service_not_verified","pid":null}"#;
        let stale = r#"{"type":"stale_pid_file","pid":7}"#;
        vec![
            (
                "N1",
                ServiceView::Untrusted {
                    reason: stalled,
                    pid: Some(7),
                },
                vec![not_verified_7],
            ),
            (
                "N2",
                ServiceView::Untrusted {
                    reason: stalled,
                    pid: None,
                },
                vec![stale, not_verified],
            ),
            (
                "N3",
                ServiceView::Untrusted {
                    reason: stalled,
                    pid: None,
                },
                vec![not_verified],
            ),
            ("N4", ServiceView::Unverified { pid: 7 }, vec![not_verified_7]),
            (
                "N5",
                ServiceView::Known(ServiceState::StalePidFile { pid: 7 }),
                vec![stale],
            ),
            (
                "N6",
                ServiceView::Known(ServiceState::NotDetected),
                vec![r#"{"type":"service_not_detected"}"#],
            ),
            ("N7", ServiceView::Unsupported { pid: Some(7) }, vec![not_verified_7]),
            ("N8", ServiceView::Unsupported { pid: None }, vec![stale, not_verified]),
            ("N9", ServiceView::Unsupported { pid: None }, vec![not_verified]),
            // The dashboard's own probe may have seen any of these.
            (
                "X1 not detected",
                ServiceView::Failed,
                vec![r#"{"type":"service_not_detected"}"#],
            ),
            ("X1 detect only", ServiceView::Failed, vec![DETECT_BLOCK_OFF]),
            ("X1 none", ServiceView::Failed, vec![]),
        ]
    }

    /// An app on the Status screen with `service`, the health `parts` and,
    /// when `condition`, one condition.
    fn verdict_app(service: &ServiceView, parts: &[&str], condition: bool) -> App {
        let mut app = fixture(Locale::En, sublime());
        app.header.service = service.clone();
        app.status_screen.dashboard = Load::Loaded(dashboard(&parts.join(","), ""));
        if condition {
            app.status_screen.conditions.push(msg::common_badge_read_only());
        }
        app
    }

    /// The extra inputs the matrix rows are crossed with: name, extra
    /// health warning, condition.
    const EXTRAS: [(&str, Option<&str>, bool); 4] = [
        ("nothing else", None, false),
        ("attention", Some(ATTENTION), false),
        ("risk", Some(RISK), false),
        ("condition", None, true),
    ];

    /// The health of a row with an extra warning: signature warnings come
    /// before the service part (contract A29b C4).
    fn with_extra(service_part: &[&'static str], extra: Option<&'static str>) -> Vec<&'static str> {
        extra.into_iter().chain(service_part.iter().copied()).collect()
    }

    /// Rule 3 (contract A29b C8): rows V1 to V8 crossed with nothing else,
    /// an attention warning, a risk warning and a condition; only V1 with
    /// nothing else is PROTECTED. The same rows with a health that has not
    /// caught up (empty: the dashboard's probe ran before the service view
    /// changed) are never PROTECTED unless the service blocks.
    #[test]
    fn status_verdict_protected_only_with_blocking_enforcement() {
        for (row, service, service_part) in v_rows() {
            for (extra_name, extra, condition) in EXTRAS {
                let app = verdict_app(&service, &with_extra(&service_part, extra), condition);
                let expected = match (row, extra_name) {
                    (_, "risk") => Overall::AtRisk,
                    ("V1", "nothing else") => Overall::Protected,
                    ("V2" | "V3", "nothing else") => Overall::Monitoring,
                    _ => Overall::AttentionNeeded,
                };
                assert_eq!(overall(&app), expected, "{row} / {extra_name}");
            }
            // Skewed: no warning at all, whatever the view says.
            let app = verdict_app(&service, &[], false);
            let protected = overall(&app) == Overall::Protected;
            assert_eq!(protected, row == "V1", "{row} with an empty health");
        }
        // Each enforcement value on an otherwise good service.
        for (enforcement, reason) in [("detect_only", Some("verdict_unavailable")), ("unknown", None)] {
            let app = verdict_app(&verified(true, 3, enforcement, reason), &[], false);
            assert_ne!(overall(&app), Overall::Protected, "{enforcement}");
        }
    }

    /// Rule 4 (contract A29b C8): V2 with each wire reason and V3 alone are
    /// MONITORING; an extra attention warning or a condition makes them
    /// ATTENTION NEEDED, a risk warning AT RISK; a health of exactly
    /// `[ServiceDetectOnly]` with a service that is untrusted, unverified,
    /// watching nothing, for another directory or blocking is ATTENTION
    /// NEEDED.
    #[test]
    fn status_verdict_monitoring_only_for_detect_only_alone() {
        let mut alone: Vec<(String, ServiceView, String)> = [
            "no_auth_source",
            "block_off",
            "verdict_unavailable",
            "partial_coverage",
            "unconfined_workers",
        ]
        .into_iter()
        .map(|reason| {
            (
                format!("V2 {reason}"),
                verified(true, 2, "detect_only", Some(reason)),
                format!(r#"{{"type":"service_detect_only","reason":"{reason}"}}"#),
            )
        })
        .collect();
        alone.push((
            "V3".into(),
            verified(true, 2, "unknown", None),
            DETECT_NOT_REPORTED.into(),
        ));
        for (name, service, warning) in &alone {
            for (extra_name, extra, condition) in EXTRAS {
                let parts: Vec<&str> = extra.into_iter().chain([warning.as_str()]).collect();
                let app = verdict_app(service, &parts, condition);
                let expected = match extra_name {
                    "nothing else" => Overall::Monitoring,
                    "risk" => Overall::AtRisk,
                    _ => Overall::AttentionNeeded,
                };
                assert_eq!(overall(&app), expected, "{name} / {extra_name}");
            }
            // A second service warning with it.
            let app = verdict_app(service, &[WATCHES_NOTHING, warning], false);
            assert_eq!(overall(&app), Overall::AttentionNeeded, "{name} twice");
        }
        // The health alone does not decide: the service is judged again.
        for (name, service) in [
            (
                "untrusted",
                ServiceView::Untrusted {
                    reason: ServiceProofFailure::Timeout,
                    pid: None,
                },
            ),
            ("unverified", ServiceView::Unverified { pid: 7 }),
            ("unsupported", ServiceView::Unsupported { pid: None }),
            ("not detected", ServiceView::Known(ServiceState::NotDetected)),
            ("failed", ServiceView::Failed),
            ("watching nothing", verified(true, 0, "detect_only", Some("block_off"))),
            ("other directory", verified(false, 2, "detect_only", Some("block_off"))),
            ("blocking", blocking_service()),
        ] {
            let app = verdict_app(&service, &[DETECT_BLOCK_OFF], false);
            assert_eq!(overall(&app), Overall::AttentionNeeded, "{name}");
        }
    }

    /// The 4g test (kept): rows N1 to N9, X1, V4 and V6, with the health
    /// the SDK gives and with an empty one; none is PROTECTED or
    /// MONITORING.
    #[test]
    fn status_verdict_protected_only_with_verified_service() {
        let mut rows = n_rows();
        rows.extend(v_rows().into_iter().filter(|(name, ..)| matches!(*name, "V4" | "V6")));
        for (name, service, service_part) in rows {
            for parts in [service_part, vec![]] {
                let app = verdict_app(&service, &parts, false);
                let verdict = overall(&app);
                assert!(
                    !matches!(verdict, Overall::Protected | Overall::Monitoring),
                    "{name} {parts:?}: {verdict:?}"
                );
            }
        }
    }

    /// Row X2: while the service check is pending the verdict is NOT
    /// CHECKED, whatever the health says.
    #[test]
    fn status_verdict_not_checked_while_service_checking() {
        for parts in [vec![], vec![ATTENTION], vec![RISK], vec![DETECT_BLOCK_OFF]] {
            for condition in [false, true] {
                let app = verdict_app(&ServiceView::Checking, &parts, condition);
                assert_eq!(overall(&app), Overall::NotChecked, "{parts:?} {condition}");
                let shown = crate::render_tests::render_text(&app, 140, 60);
                assert!(shown.contains("NOT CHECKED"), "{shown}");
                assert!(!shown.contains("No problems found."), "{shown}");
            }
        }
    }

    /// Lines of a rendered screen that carry a problem mark.
    fn problem_lines(shown: &str) -> usize {
        shown
            .lines()
            .filter(|l| l.contains(" ! ") || l.contains(" !! "))
            .count()
    }

    /// The verdict always has its reason (batch 4g TUI part, invariant): for
    /// every row of the matrix, with the health the SDK gives and with an
    /// empty one, ATTENTION NEEDED and MONITORING show at least one problem
    /// line, and "No problems found." appears if and only if the verdict is
    /// PROTECTED.
    #[test]
    fn status_verdict_always_has_reason() {
        let catalog = Catalog::new();
        let ok = catalog.plain(Locale::En, &msg::status_health_ok());
        let mut rows = v_rows();
        rows.extend(n_rows());
        rows.push(("X2", ServiceView::Checking, vec![]));
        for (name, service, service_part) in rows {
            for parts in [service_part, vec![]] {
                for condition in [false, true] {
                    let app = verdict_app(&service, &parts, condition);
                    let verdict = overall(&app);
                    let shown = crate::render_tests::render_text(&app, 140, 60);
                    if matches!(verdict, Overall::AttentionNeeded | Overall::Monitoring) {
                        assert!(problem_lines(&shown) >= 1, "{name} {parts:?}: no reason\n{shown}");
                    }
                    assert_eq!(
                        shown.contains(&ok),
                        verdict == Overall::Protected,
                        "{name} {parts:?} {verdict:?}\n{shown}"
                    );
                }
            }
        }
    }

    /// Twelve cells of the plan's service-view table: a verified socket
    /// ignores the PID file; otherwise the PID file adds its pid only when
    /// it names a live process, and never makes the service verified.
    #[test]
    fn service_view_maps_every_status() {
        use prx_sd_sdk::SystemService;
        let status = |system: &SystemService, state: &ServiceState| -> prx_sd_sdk::ServiceStatus {
            serde_json::from_value(serde_json::json!({
                "pid_file": "/home/user/.prx-sd/prx-sd.pid",
                "state": state,
                "system_service": system,
            }))
            .unwrap()
        };
        let p = crate::app::tests::proof(true, 1, "blocking", None);
        let failure = ServiceProofFailure::PeerNotRoot;
        let running = ServiceState::Running { pid: 7, since: None };
        let stale = ServiceState::StalePidFile { pid: 8 };
        let none = ServiceState::NotDetected;
        let verified_socket = SystemService::Verified(p.clone());
        let untrusted = SystemService::Untrusted { reason: failure };
        let cells = [
            (&verified_socket, &running, ServiceView::Verified(p.clone())),
            (&verified_socket, &stale, ServiceView::Verified(p.clone())),
            (&verified_socket, &none, ServiceView::Verified(p)),
            (&SystemService::Absent, &running, ServiceView::Unverified { pid: 7 }),
            (&SystemService::Absent, &stale, ServiceView::Known(stale.clone())),
            (&SystemService::Absent, &none, ServiceView::Known(none.clone())),
            (
                &untrusted,
                &running,
                ServiceView::Untrusted {
                    reason: failure,
                    pid: Some(7),
                },
            ),
            (
                &untrusted,
                &stale,
                ServiceView::Untrusted {
                    reason: failure,
                    pid: None,
                },
            ),
            (
                &untrusted,
                &none,
                ServiceView::Untrusted {
                    reason: failure,
                    pid: None,
                },
            ),
            (
                &SystemService::Unsupported,
                &running,
                ServiceView::Unsupported { pid: Some(7) },
            ),
            (
                &SystemService::Unsupported,
                &stale,
                ServiceView::Unsupported { pid: None },
            ),
            (
                &SystemService::Unsupported,
                &none,
                ServiceView::Unsupported { pid: None },
            ),
        ];
        for (system, state, expected) in cells {
            assert_eq!(
                crate::source::service_view(&status(system, state)),
                expected,
                "{system:?} / {state:?}"
            );
        }
    }

    /// The service part of the health list follows the live service view,
    /// whatever service part the dashboard (an older probe) reported (batch
    /// 4g UI review P1-1): every view gives the lines the SDK would report
    /// for it, a service that failed its check names the reason, and a
    /// stale service line from the dashboard is never drawn. When only the
    /// dashboard's service part keeps a good service from its verdict, a
    /// "checking again" line says so.
    #[test]
    fn status_service_part_follows_the_view() {
        let catalog = Catalog::new();
        let en = |m: &Msg| catalog.plain(Locale::En, m);
        let warning_text = |w: HealthWarning| en(&w.msg());
        let rechecking = en(&msg::status_service_rechecking());
        let stalled = en(&ServiceProofFailure::Stalled.msg());
        let not_detected_text = warning_text(HealthWarning::ServiceNotDetected);
        let block_off_text = warning_text(HealthWarning::ServiceDetectOnly {
            reason: DetectOnlyReason::BlockOff,
        });
        // Name, view, lines it gives, whether it is a good service.
        let mut cases: Vec<(String, ServiceView, Vec<String>, bool)> = vec![
            (
                "other directory".into(),
                verified(false, 2, "blocking", None),
                vec![warning_text(HealthWarning::ServiceUsesOtherDataDir {
                    data_dir: prx_sd_sdk::SdkPath::from(std::path::Path::new("/etc/prx-sd")),
                })],
                false,
            ),
            (
                "watching nothing".into(),
                verified(true, 0, "detect_only", Some("block_off")),
                vec![
                    warning_text(HealthWarning::ServiceWatchesNothing),
                    block_off_text.clone(),
                ],
                false,
            ),
            (
                "not reported".into(),
                verified(true, 2, "unknown", None),
                vec![warning_text(HealthWarning::ServiceDetectOnly {
                    reason: DetectOnlyReason::NotReported,
                })],
                true,
            ),
            (
                "detect only without a reason".into(),
                verified(true, 2, "detect_only", None),
                vec![warning_text(HealthWarning::ServiceDetectOnly {
                    reason: DetectOnlyReason::Unspecified,
                })],
                true,
            ),
            (
                "untrusted".into(),
                ServiceView::Untrusted {
                    reason: ServiceProofFailure::Stalled,
                    pid: Some(7),
                },
                vec![en(&msg::status_service_untrusted(&SafeText::new(&stalled)))],
                false,
            ),
            (
                "unsupported".into(),
                ServiceView::Unsupported { pid: None },
                vec![warning_text(HealthWarning::ServiceNotVerified { pid: None })],
                false,
            ),
            (
                "unverified".into(),
                ServiceView::Unverified { pid: 7 },
                vec![warning_text(HealthWarning::ServiceNotVerified { pid: Some(7) })],
                false,
            ),
            (
                "stale".into(),
                ServiceView::Known(ServiceState::StalePidFile { pid: 7 }),
                vec![warning_text(HealthWarning::StalePidFile { pid: 7 })],
                false,
            ),
            (
                "not detected".into(),
                ServiceView::Known(ServiceState::NotDetected),
                vec![not_detected_text.clone()],
                false,
            ),
            (
                "failed".into(),
                ServiceView::Failed,
                vec![en(&msg::status_service_unknown())],
                false,
            ),
            ("blocking".into(), blocking_service(), vec![], true),
        ];
        for (wire, reason) in [
            ("no_auth_source", DetectOnlyReason::NoAuthSource),
            ("block_off", DetectOnlyReason::BlockOff),
            ("verdict_unavailable", DetectOnlyReason::VerdictUnavailable),
            ("partial_coverage", DetectOnlyReason::PartialCoverage),
            ("unconfined_workers", DetectOnlyReason::UnconfinedWorkers),
        ] {
            cases.push((
                format!("detect only {wire}"),
                verified(true, 2, "detect_only", Some(wire)),
                vec![warning_text(HealthWarning::ServiceDetectOnly { reason })],
                true,
            ));
        }
        let health_cases: [(&str, &[&str]); 3] = [
            ("none", &[]),
            ("not detected", &[r#"{"type":"service_not_detected"}"#]),
            ("detect only", &[DETECT_BLOCK_OFF]),
        ];
        for (name, service, lines, good) in &cases {
            for (health_name, health) in health_cases {
                let app = verdict_app(service, health, false);
                let blocks = service.good().is_some_and(|p| p.enforcement == Enforcement::Blocking);
                // What the dashboard reported matches the view's own part.
                let matches = if blocks {
                    health.is_empty()
                } else {
                    health == [DETECT_BLOCK_OFF]
                };
                let stale = *good && !matches;
                // Wide enough that no line wraps.
                let shown = crate::render_tests::render_text(&app, 220, 60);
                let label = format!("{name} / health {health_name}");
                assert_eq!(
                    problem_lines(&shown),
                    lines.len() + usize::from(stale),
                    "{label}:\n{shown}"
                );
                for line in lines {
                    assert_eq!(shown.matches(line.as_str()).count(), 1, "{label}: {line}\n{shown}");
                }
                assert_eq!(shown.contains(&rechecking), stale, "{label}:\n{shown}");
                if !lines.contains(&not_detected_text) {
                    assert!(!shown.contains(&not_detected_text), "{label}: stale line\n{shown}");
                }
                if !lines.contains(&block_off_text) {
                    assert!(!shown.contains(&block_off_text), "{label}: stale line\n{shown}");
                }
            }
        }
        // While the first service check is pending, the dashboard's own
        // service part stands in.
        let app = verdict_app(&ServiceView::Checking, &[DETECT_BLOCK_OFF], false);
        let shown = crate::render_tests::render_text(&app, 220, 60);
        assert!(shown.contains(&block_off_text), "{shown}");
        assert_eq!(overall(&app), Overall::NotChecked);
    }

    /// Detect only, then the service stops answering, then it answers
    /// again, with no `r` in between (the dashboard keeps its first
    /// reading): the verdict and the health list follow the service view
    /// at each step (batch 4g UI review P1-1).
    #[test]
    fn status_follows_service_through_stop_and_resume_without_refresh() {
        let catalog = Catalog::new();
        let en = |m: &Msg| catalog.plain(Locale::En, m);
        let detect_only = en(&HealthWarning::ServiceDetectOnly {
            reason: DetectOnlyReason::NoAuthSource,
        }
        .msg());
        let timeout = en(&msg::status_service_untrusted(&SafeText::new(&en(
            &ServiceProofFailure::Timeout.msg(),
        ))));
        let details = en(&msg::status_fix_keys_details(&SafeText::new("4")));
        let running = verified(true, 1, "detect_only", Some("no_auth_source"));
        let mut app = verdict_app(
            &running,
            &[r#"{"type":"service_detect_only","reason":"no_auth_source"}"#],
            false,
        );
        let steps = [
            ("detect only", running.clone(), Overall::Monitoring, &detect_only),
            (
                "not answering",
                ServiceView::Untrusted {
                    reason: ServiceProofFailure::Timeout,
                    pid: Some(3),
                },
                Overall::AttentionNeeded,
                &timeout,
            ),
            ("answering again", running, Overall::Monitoring, &detect_only),
        ];
        for (name, view, verdict, line) in steps {
            app.handle_message(crate::app::Message::Service(Ok(view)));
            assert_eq!(overall(&app), verdict, "{name}");
            let shown = crate::render_tests::render_text(&app, 220, 40);
            assert_eq!(problem_lines(&shown), 1, "{name}:\n{shown}");
            assert!(shown.contains(&format!("{line}: {details}")), "{name}:\n{shown}");
            let other = if line == &detect_only { &timeout } else { &detect_only };
            assert!(!shown.contains(other.as_str()), "{name}: stale line\n{shown}");
        }
    }

    /// Row V6 on a host with `/etc/prx-sd`: the health line names the
    /// service's data directory with the command that opens it, and the
    /// system data directory note, which would say the same, is left out.
    /// The command has `sudo` only when root owns the directory and the TUI
    /// is not root.
    #[test]
    fn status_other_data_dir_hint_replaces_system_note() {
        let catalog = Catalog::new();
        for locale in [Locale::En, Locale::ZhCn] {
            let note = msg::common_system_data_dir(
                &SafeText::new(cli_commands::SYSTEM_DATA_DIR),
                &sudo_tui_command(std::path::Path::new(cli_commands::SYSTEM_DATA_DIR)),
            );
            let mut app = verdict_app(&verified(false, 2, "blocking", None), &[OTHER_DIR], false);
            app.locale = locale;
            app.status_screen.system_note = Some(note.clone());
            app.status_screen.service_dir_owner = Some(("/etc/prx-sd".into(), Some(0)));
            let shown = crate::render_tests::render_text(&app, 140, 60);
            let line = shown
                .lines()
                .find(|l| l.contains("/etc/prx-sd") && l.contains(" ! "))
                .unwrap_or_else(|| panic!("{locale:?}: no line\n{shown}"));
            assert!(
                line.contains("sudo sd tui --data-dir /etc/prx-sd"),
                "{locale:?}: {line}"
            );
            let note_text = catalog.plain(locale, &note);
            assert!(!shown.contains(&note_text), "{locale:?}:\n{shown}");

            // Root, or a directory root does not own: no `sudo`.
            for (privilege, owner) in [
                (prx_sd_sdk::Privilege::Root, Some(0)),
                (prx_sd_sdk::Privilege::User { uid: 1000 }, Some(1000)),
                (prx_sd_sdk::Privilege::User { uid: 1000 }, None),
            ] {
                app.header.privilege = privilege;
                app.status_screen.service_dir_owner = Some(("/etc/prx-sd".into(), owner));
                let shown = crate::render_tests::render_text(&app, 140, 60);
                assert!(shown.contains("sd tui --data-dir /etc/prx-sd"), "{shown}");
                assert!(!shown.contains("sudo"), "{privilege:?} {owner:?}:\n{shown}");
            }

            // Without the warning the note is back.
            app.header.service = blocking_service();
            app.status_screen.dashboard = Load::Loaded(dashboard("", ""));
            let shown = crate::render_tests::render_text(&app, 140, 60);
            assert!(shown.contains(&note_text), "{locale:?}:\n{shown}");
        }
        // The fix of every service warning.
        let app = fixture(Locale::En, sublime());
        for warning in [
            HealthWarning::ServiceNotVerified { pid: Some(1) },
            HealthWarning::ServiceNotVerified { pid: None },
            HealthWarning::ServiceWatchesNothing,
            HealthWarning::ServiceDetectOnly {
                reason: DetectOnlyReason::BlockOff,
            },
        ] {
            assert_eq!(fix(&warning, &app), Some(Fix::Details("4")), "{warning:?}");
        }
    }

    /// The run hint and the `sudo` hints carry the directory as one shell
    /// word (batch 4g TUI audit F2): a path with spaces and one with shell
    /// characters are single-quoted, with and without `sudo`.
    #[test]
    fn status_run_hints_quote_the_directory() {
        let catalog = Catalog::new();
        let spaced = "/srv/prx sd";
        let hostile = "/srv/a;$(id)`x`";
        for (dir, owner, privilege, expect) in [
            (
                spaced,
                Some(0),
                prx_sd_sdk::Privilege::User { uid: 1000 },
                "sudo sd tui --data-dir '/srv/prx sd'",
            ),
            (
                spaced,
                Some(0),
                prx_sd_sdk::Privilege::Root,
                "sd tui --data-dir '/srv/prx sd'",
            ),
            (
                hostile,
                Some(0),
                prx_sd_sdk::Privilege::User { uid: 1000 },
                "sudo sd tui --data-dir '/srv/a;$(id)`x`'",
            ),
            (
                hostile,
                None,
                prx_sd_sdk::Privilege::User { uid: 1000 },
                "sd tui --data-dir '/srv/a;$(id)`x`'",
            ),
        ] {
            let mut app = fixture(Locale::En, sublime());
            app.header.privilege = privilege;
            let mut p = crate::app::tests::proof(false, 2, "blocking", None);
            p.data_dir = prx_sd_sdk::SdkPath::from(std::path::Path::new(dir));
            app.header.service = ServiceView::Verified(p);
            app.status_screen.service_dir_owner = Some((dir.into(), owner));
            let warning = HealthWarning::ServiceUsesOtherDataDir {
                data_dir: prx_sd_sdk::SdkPath::from(std::path::Path::new(dir)),
            };
            let Some(Fix::Hint(hint)) = fix(&warning, &app) else {
                panic!("{dir}: no hint");
            };
            let text = catalog.plain(Locale::En, &hint);
            assert!(text.contains(expect), "{dir} {owner:?}: {text}");
            if !expect.starts_with("sudo") {
                assert!(!text.contains("sudo"), "{text}");
            }
        }
        // The gate line for a root-owned data directory.
        let mut app = fixture(Locale::En, sublime());
        app.hint.data_dir = spaced.into();
        app.hint.owner = Some(0);
        app.status_screen.gate = Some(Gate::ForeignOwner { owner: 0 });
        app.status_screen.dashboard = Load::NotLoaded;
        let shown = crate::render_tests::render_text(&app, 160, 40);
        assert!(shown.contains("sudo sd tui --data-dir '/srv/prx sd'"), "{shown}");
    }

    /// NOT CHECKED always says why (batch 4g TUI part rework): gated by
    /// owner or `--read-only`, still loading, failed, or loaded while the
    /// service check is pending; each shows a problem line or the "reading"
    /// line, never an empty health list and never "No problems found.".
    #[test]
    fn status_not_checked_always_shows_a_reason() {
        let catalog = Catalog::new();
        let loading = catalog.plain(Locale::En, &msg::status_loading());
        let ok = catalog.plain(Locale::En, &msg::status_health_ok());
        let gates = [
            Some(Gate::ForeignOwner { owner: 0 }),
            Some(Gate::ForeignOwner { owner: 1000 }),
            Some(Gate::ReadOnly),
            Some(Gate::OwnerUnknown),
            None,
        ];
        let loads = || {
            [
                Load::NotLoaded,
                Load::Loading,
                Load::Failed(vec![msg::status_no()]),
                Load::Loaded(dashboard("", "")),
                Load::Loaded(dashboard(DETECT_BLOCK_OFF, "")),
            ]
        };
        let services = [
            ServiceView::Checking,
            verified(true, 2, "detect_only", Some("block_off")),
            blocking_service(),
        ];
        let mut seen = 0;
        for gate in gates {
            for load in loads() {
                for service in &services {
                    let mut app = fixture(Locale::En, sublime());
                    app.status_screen.gate = gate;
                    app.status_screen.dashboard = load.clone();
                    app.header.service = service.clone();
                    if overall(&app) != Overall::NotChecked {
                        continue;
                    }
                    seen += 1;
                    let shown = crate::render_tests::render_text(&app, 160, 40);
                    assert!(
                        problem_lines(&shown) >= 1 || shown.contains(&loading),
                        "{gate:?} {service:?}: no reason\n{shown}"
                    );
                    assert!(!shown.contains(&ok), "{shown}");
                }
            }
        }
        // 5 gates x 3 unloaded states x 3 services, plus 5 x 2 loaded with
        // the service check pending.
        assert_eq!(seen, 55);
    }

    /// A PID file that names a live process which could not be verified as
    /// the service (here PID 1, written by malware running as the user)
    /// never yields "protected", whatever the dashboard says; nor does a
    /// failed check, or a service that is not running (batch 3b audit M2).
    /// The reason is on the screen.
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
        let reason = catalog.plain(Locale::En, &HealthWarning::ServiceNotVerified { pid: Some(1) }.msg());
        assert!(shown.contains(&reason), "{reason} not shown:\n{shown}");
        assert!(!shown.contains("PROTECTED"), "{shown}");
        for service in [
            ServiceView::Failed,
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
        app.header.service = blocking_service();
        app.status_screen.dashboard = Load::Loaded(dashboard("", ""));
        assert_eq!(overall(&app), Overall::Protected);
    }

    /// The round-2 audit input, on every platform: the caller's own PID
    /// file, mode 0644, holding the test process's own (live) pid, read
    /// through the real `SdkSource` and `service_view(&ServiceStatus)`
    /// (nothing serves the system status socket here). A PID file alone is
    /// never verified and never yields "protected"; the header says "not
    /// verified".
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
        assert_eq!(app.header.service, ServiceView::Unverified { pid: me });
        // Everything else healthy: no warning, no condition.
        app.status_screen.dashboard = Load::Loaded(dashboard("", ""));
        assert_eq!(overall(&app), Overall::AttentionNeeded);
        let shown = crate::render_tests::render_text(&app, 120, 40);
        assert!(!shown.contains("PROTECTED") && !shown.contains("MONITORING"), "{shown}");
        let header = catalog.plain(Locale::En, &msg::common_header_service_unverified(u64::from(me)));
        assert!(header.contains("not verified"), "{header}");
        assert!(shown.contains(&header), "{header} not shown:\n{shown}");
        let reason = catalog.plain(Locale::En, &HealthWarning::ServiceNotVerified { pid: Some(me) }.msg());
        assert!(shown.contains(&reason), "{reason} not shown:\n{shown}");
    }

    /// With a live PID file the header shows the short form and the Status
    /// body the full sentence, in its service row and in the health list,
    /// in `en` and `zh-CN` (batch 3b UI review R3-P2-1 and R3-P3-1, wording
    /// decided by the Lead).
    #[test]
    fn status_unverified_service_header_short_body_full() {
        let catalog = Catalog::new();
        let not_verified = |pid| HealthWarning::ServiceNotVerified { pid: Some(pid) }.msg();
        for locale in [Locale::En, Locale::ZhCn] {
            let mut app = fixture(locale, sublime());
            app.status_screen.dashboard = Load::Loaded(dashboard("", ""));
            app.header.service = ServiceView::Unverified { pid: 60648 };
            let header = catalog.plain(locale, &msg::common_header_service_unverified(60648));
            let row = catalog.plain(locale, &msg::status_service_row_unverified(60648));
            let reason = catalog.plain(locale, &not_verified(60648));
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
            en(not_verified(7)),
            "The protection service is running but not verified (PID 7)"
        );
        assert_eq!(
            en(msg::status_service_row_unverified(7)),
            "Service: running but not verified (PID 7)"
        );
        let zh = |m| catalog.plain(Locale::ZhCn, &m);
        assert_eq!(zh(msg::common_header_service_unverified(7)), "服务：未验证（PID 7）");
        assert_eq!(zh(not_verified(7)), "防护服务正在运行，但未经验证（PID 7）");
        assert_eq!(
            zh(msg::status_service_row_unverified(7)),
            "服务：运行中，未验证（PID 7）"
        );
    }

    /// The service rows of a verified service: pid and back end, then the
    /// protection mode (in the success style only when blocking), scope and
    /// version; untrusted and unsupported services say so with the reason.
    #[test]
    fn status_service_rows_for_verified_and_untrusted() {
        let mut app = verdict_app(
            &verified(true, 3, "detect_only", Some("block_off")),
            &[DETECT_BLOCK_OFF],
            false,
        );
        let shown = crate::render_tests::render_text(&app, 120, 40);
        assert!(shown.contains("Service: running (PID 4242, fanotify)"), "{shown}");
        assert!(
            shown.contains("Protection mode: detect only") && shown.contains("Watching: 3"),
            "{shown}"
        );
        assert!(shown.contains("Version: 0.2.3"), "{shown}");
        assert!(shown.contains("MONITORING (DETECT ONLY)"), "{shown}");
        app.header.service = ServiceView::Untrusted {
            reason: ServiceProofFailure::Timeout,
            pid: None,
        };
        let shown = crate::render_tests::render_text(&app, 120, 40);
        assert!(
            shown.contains("Service: not verified") && shown.contains("it did not answer in time"),
            "{shown}"
        );
        app.header.service = ServiceView::Unsupported { pid: None };
        let shown = crate::render_tests::render_text(&app, 120, 40);
        assert!(
            shown.contains("Service: cannot be verified on this platform"),
            "{shown}"
        );
        // Untrusted text from the service is drawn safely and cut.
        let mut proof = crate::app::tests::proof(true, 1, "blocking", None);
        proof.backend = "fan\u{1b}[2Jotify".into();
        proof.version = "9".repeat(200);
        app.header.service = ServiceView::Verified(proof);
        let shown = crate::render_tests::render_text(&app, 120, 40);
        assert!(!shown.contains('\u{1b}') && !shown.contains(&"9".repeat(30)), "{shown}");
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
            app.header.service = blocking_service();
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
