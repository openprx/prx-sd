//! Screen 5, Signatures (plan 6.2 and 6.6): the engine version, the
//! signature database (version, counts, last update), the local commit, the
//! YARA rule files and what is wrong with them, and the update flow: check
//! the public repository, show the remote commit against the local one,
//! confirm, download with staged progress, outcome.
//!
//! The update is a job of the SDK (`Sdk::start_signature_update`); the
//! screen keeps what the job reports and never blocks on it. When
//! `update_server_url` is set the SDK refuses the job, and the screen says
//! that the TUI uses the public repository only and `sd update` is needed.
//! Commit hashes and messages are untrusted text and drawn as `SafeText`.

use chrono::{DateTime, FixedOffset, Utc};
use prx_sd_sdk::{
    CancelToken, EngineInfo, HealthWarning, InstallStage, JobKind, SdkError, UpdateEvent, UpdateOutcome, UpdateRequest,
};
use ratatui::Frame;
use ratatui::layout::Rect;

use crate::app::{App, Dialog, DialogKind, Effect, Load, Modal, StatusKind};
use crate::cli_commands;
use crate::i18n::render::{Painted, Painter, Run};
use crate::i18n::sdk::{Localize, error_parts};
use crate::i18n::{Msg, msg};
use crate::keys;
use crate::requests::{Call, Reply, Request, UpdateItem};
use crate::sanitize::SafeText;
use crate::screens::{size, when};
use crate::theme::Token;
use crate::wrap::wrap;

/// The public repository the update comes from.
pub const SOURCE_REPO: &str = "https://github.com/openprx/prx-sd-signatures";
/// Characters of a commit hash shown.
const COMMIT_CHARS: usize = 12;
/// Width of the progress gauge between its brackets.
const GAUGE_WIDTH: usize = 24;

/// The remote commit a check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    pub(crate) commit: String,
    pub(crate) committed_at: Option<DateTime<Utc>>,
    pub(crate) message: String,
    pub(crate) local: Option<String>,
}

/// Where the update stands.
#[derive(Debug, Clone)]
pub enum Update {
    Idle,
    /// The job started and asks for the remote commit.
    Checking,
    /// The remote commit differs from the local one.
    Available {
        local: Option<String>,
        remote: String,
    },
    UpToDate {
        commit: String,
    },
    Downloading {
        received: u64,
        total: Option<u64>,
    },
    Extracting,
    Installing {
        stage: InstallStage,
        done: u64,
    },
    Updated {
        commit: String,
        yara_files: u64,
        ioc_files: u64,
        hashes_imported: u64,
    },
    Cancelled,
    Failed(Vec<Msg>),
}

impl Update {
    /// A job is running.
    pub const fn active(&self) -> bool {
        matches!(
            self,
            Self::Checking | Self::Downloading { .. } | Self::Extracting | Self::Installing { .. }
        )
    }

    /// A job is running that can still be cancelled (not from the install
    /// step on).
    pub const fn cancellable(&self) -> bool {
        matches!(self, Self::Checking | Self::Downloading { .. } | Self::Extracting)
    }
}

/// The Signatures screen's state.
#[derive(Debug, Clone)]
pub struct SignaturesScreen {
    pub(crate) info: Load<Box<EngineInfo>>,
    /// A read of the engine summary is in flight.
    pub(crate) info_pending: bool,
    /// When the summary arrived (ages are computed from it, so drawing stays
    /// a pure function of the state).
    pub(crate) info_at: Option<DateTime<Utc>>,
    pub(crate) update: Update,
    pub(crate) remote: Option<Remote>,
    pub(crate) cancel: Option<CancelToken>,
    /// `u` without a check first: ask when the check has found a new
    /// version.
    pub(crate) confirm_after_check: bool,
    pub(crate) utc_offset: FixedOffset,
}

impl SignaturesScreen {
    pub(crate) const fn new(utc_offset: FixedOffset) -> Self {
        Self {
            info: Load::NotLoaded,
            info_pending: false,
            info_at: None,
            update: Update::Idle,
            remote: None,
            cancel: None,
            confirm_after_check: false,
            utc_offset,
        }
    }
}

fn short(commit: &str) -> SafeText {
    // The first characters of the commit, sanitised after the cut.
    SafeText::new(&commit.chars().take(COMMIT_CHARS).collect::<String>())
}

impl App {
    /// The screen was shown: read what it shows (the engine summary only
    /// when the poll gate allows it, as for the dashboard) and the settings
    /// (for the update server).
    pub(crate) fn signatures_shown(&mut self) {
        self.signatures_load_info();
        self.settings_load();
    }

    /// Ask for the engine summary.
    pub(crate) fn signatures_load_info(&mut self) {
        if self.signatures.info_pending || self.status_screen.gate.is_some() {
            return;
        }
        if !matches!(self.signatures.info, Load::Loaded(_)) {
            self.signatures.info = Load::Loading;
        }
        self.signatures.info_pending = true;
        self.outbox.push(Request::Call(Call::EngineInfo));
    }

    fn signatures_start(&mut self, check_only: bool, force: bool) {
        self.signatures.update = Update::Checking;
        self.signatures.remote = None;
        self.set_job(JobKind::SignatureUpdate, None);
        self.outbox
            .push(Request::StartUpdate(UpdateRequest { check_only, force }));
    }

    /// `c`: compare the local commit with the public repository.
    pub(crate) fn signatures_check(&mut self) -> Effect {
        self.signatures.confirm_after_check = false;
        self.signatures_start(true, false);
        Effect::Redraw
    }

    /// `u`: ask, with the local and the remote commit, then update. Without
    /// a check first, the check runs and the question follows its result.
    pub(crate) fn signatures_update(&mut self) -> Effect {
        match self.signatures.update.clone() {
            Update::Available { local, remote } => {
                self.open_update_dialog(local, remote, false);
            }
            Update::UpToDate { commit } => {
                let local = self.signatures.remote.as_ref().and_then(|r| r.local.clone());
                self.open_update_dialog(local.or_else(|| Some(commit.clone())), commit, true);
            }
            _ => {
                self.signatures.confirm_after_check = true;
                self.signatures_start(true, false);
            }
        }
        Effect::Redraw
    }

    fn open_update_dialog(&mut self, local: Option<String>, remote: String, force: bool) {
        self.modal = Modal::Dialog(Box::new(Dialog::new(DialogKind::UpdateConfirm {
            local,
            remote,
            force,
        })));
    }

    /// The update was confirmed: download and install.
    pub(crate) fn signatures_update_confirmed(&mut self, force: bool) -> Effect {
        self.signatures_start(false, force);
        Effect::Redraw
    }

    /// `x`: cancel the running check or download.
    pub(crate) fn signatures_cancel(&self) -> Effect {
        if let Some(cancel) = &self.signatures.cancel {
            cancel.cancel();
        }
        Effect::Redraw
    }

    /// The job exists: keep its cancel token.
    pub(crate) fn signatures_started(&mut self, cancel: CancelToken) {
        self.signatures.cancel = Some(cancel);
    }

    /// Cancel the update when the TUI ends.
    pub(crate) fn signatures_cancel_on_exit(&self) {
        if let Some(cancel) = &self.signatures.cancel {
            cancel.cancel();
        }
    }

    /// An item of the running update.
    pub(crate) fn handle_update_item(&mut self, item: UpdateItem) -> Effect {
        match item {
            UpdateItem::Event(event) => self.update_event(event),
            UpdateItem::Ended(Ok(outcome)) => {
                if !self.signatures.update.active() {
                    return Effect::None;
                }
                self.update_finished(outcome);
                Effect::Redraw
            }
            UpdateItem::Ended(Err(err)) => {
                self.update_failed(&err);
                Effect::Redraw
            }
        }
    }

    fn update_event(&mut self, event: UpdateEvent) -> Effect {
        if !self.signatures.update.active() {
            return Effect::None;
        }
        match event {
            UpdateEvent::RemoteVersion {
                commit,
                committed_at,
                message_first_line,
                local_commit,
            } => {
                self.signatures.remote = Some(Remote {
                    commit,
                    committed_at,
                    message: message_first_line,
                    local: local_commit,
                });
            }
            UpdateEvent::Downloading { received, total } => {
                self.signatures.update = Update::Downloading { received, total };
                let percent = total
                    .filter(|t| *t > 0)
                    .map(|t| u8::try_from((received.saturating_mul(100) / t).min(100)).unwrap_or(100));
                self.set_job(JobKind::SignatureUpdate, percent);
            }
            UpdateEvent::Extracting => {
                self.signatures.update = Update::Extracting;
                self.set_job(JobKind::SignatureUpdate, None);
            }
            UpdateEvent::Installing { stage, done } => {
                self.signatures.update = Update::Installing { stage, done };
            }
            UpdateEvent::Finished(outcome) => self.update_finished(outcome),
            // An event this version does not know: nothing to show.
            _ => {}
        }
        Effect::Redraw
    }

    fn update_finished(&mut self, outcome: UpdateOutcome) {
        self.signatures.cancel = None;
        self.end_job(JobKind::SignatureUpdate);
        match outcome {
            UpdateOutcome::UpToDate { commit } => self.signatures.update = Update::UpToDate { commit },
            UpdateOutcome::UpdateAvailable { local, remote } => {
                self.signatures.update = Update::Available {
                    local: local.clone(),
                    remote: remote.clone(),
                };
                if std::mem::take(&mut self.signatures.confirm_after_check) {
                    // After a check: never over what the user is doing.
                    self.offer_dialog(Dialog::new(DialogKind::UpdateConfirm {
                        local,
                        remote,
                        force: false,
                    }));
                }
            }
            UpdateOutcome::Updated {
                commit,
                yara_files,
                ioc_files,
                hashes_imported,
            } => {
                tracing::info!(yara_files, ioc_files, hashes_imported, "signatures updated");
                self.push_status(StatusKind::Info, vec![msg::signatures_updated_status(&short(&commit))]);
                self.signatures.update = Update::Updated {
                    commit,
                    yara_files,
                    ioc_files,
                    hashes_imported,
                };
                self.signatures_load_info();
            }
            _ => {
                tracing::warn!("signature update outcome without a message in this version");
                self.signatures.update = Update::Failed(vec![msg::errors_unknown_value()]);
            }
        }
    }

    fn update_failed(&mut self, err: &SdkError) {
        self.signatures.cancel = None;
        self.signatures.confirm_after_check = false;
        self.end_job(JobKind::SignatureUpdate);
        if matches!(err, SdkError::Cancelled) {
            self.signatures.update = Update::Cancelled;
            return;
        }
        tracing::warn!(error = %err, "signature update failed");
        let parts = error_parts(err, &self.hint);
        self.push_status(StatusKind::Error, parts.clone());
        self.signatures.update = Update::Failed(parts);
    }

    /// The result of reading the engine summary.
    pub(crate) fn handle_engine_info(&mut self, result: Result<Box<EngineInfo>, SdkError>) -> Effect {
        self.signatures.info_pending = false;
        match result {
            Ok(info) => {
                self.signatures.info = Load::Loaded(info);
                self.signatures.info_at = Some(Utc::now());
            }
            Err(err) => {
                tracing::warn!(error = %err, "reading the engine summary failed");
                let parts = error_parts(&err, &self.hint);
                self.push_status(StatusKind::Error, parts.clone());
                self.signatures.info = Load::Failed(parts);
            }
        }
        Effect::Redraw
    }

    /// The reply to a call of this screen (and the end of the chain of
    /// handlers: a reply that no screen knows changes nothing).
    pub(crate) fn handle_signatures_reply(&mut self, reply: Reply) -> Effect {
        match reply {
            Reply::EngineInfoLoaded(result) => self.handle_engine_info(result),
            _ => Effect::None,
        }
    }
}

fn legacy_server(app: &App) -> bool {
    app.settings.update_server_url().is_some()
}

/// Why `c` and `u` are unavailable, if they are.
fn update_blocked(app: &App) -> Option<Msg> {
    if let Some(reason) = crate::screens::gate_reason(app) {
        return Some(reason);
    }
    if app.signatures.update.active() {
        return Some(msg::palette_reason_update_running());
    }
    legacy_server(app).then(msg::palette_reason_legacy_server)
}

pub fn check_unavailable(app: &App) -> Option<Msg> {
    update_blocked(app)
}

pub fn update_unavailable(app: &App) -> Option<Msg> {
    update_blocked(app)
}

pub fn cancel_unavailable(app: &App) -> Option<Msg> {
    if app.signatures.update.cancellable() {
        None
    } else if matches!(app.signatures.update, Update::Installing { .. }) {
        Some(msg::palette_reason_update_installing())
    } else {
        Some(msg::palette_reason_no_update_to_cancel())
    }
}

// ---------------------------------------------------------------------
// Drawing
// ---------------------------------------------------------------------

/// `label value`, the labels padded to a common width.
fn field_line(p: &Painter<'_>, label: &Msg, label_width: usize, value: Vec<Run>, w: usize) -> Painted {
    let text = p.text(label).0;
    let pad = label_width.saturating_sub(text.width()) + crate::screens::label_gap(&text);
    let mut runs = vec![Run::Text(text, Token::TextMuted), Run::Pad(pad, Token::Surface)];
    runs.extend(value);
    p.fit(runs, w)
}

const fn text_run(text: SafeText) -> Run {
    Run::Text(text, Token::Text)
}

fn info_lines(app: &App, p: &Painter<'_>, w: usize, info: &EngineInfo) -> Vec<Painted> {
    let s = &app.signatures;
    let labels = [
        msg::signatures_label_engine(),
        msg::signatures_label_database(),
        msg::signatures_label_updated(),
        msg::signatures_label_commit(),
        msg::signatures_label_yara(),
        msg::signatures_label_health(),
    ];
    let lw = labels.iter().map(|l| p.width(l)).max().unwrap_or(10);
    let mut out = vec![field_line(
        p,
        &msg::signatures_label_engine(),
        lw,
        vec![text_run(SafeText::new_capped(&info.version))],
        w,
    )];
    // Database.
    let db = info.signature_db.as_ref().map_or_else(
        || p.run(&msg::signatures_database_none(), Token::Warning),
        |db| {
            p.run(
                &msg::signatures_database(db.version, db.sha256_count, db.md5_count),
                Token::Text,
            )
        },
    );
    out.push(field_line(p, &msg::signatures_label_database(), lw, vec![db], w));
    // Last update, with its age.
    let updated = info.signature_db.as_ref().and_then(|d| d.last_update).map_or_else(
        || vec![p.run(&msg::signatures_never(), Token::Warning)],
        |at| {
            let mut runs = vec![text_run(when(at, s.utc_offset))];
            if let Some(now) = s.info_at {
                let days = u64::try_from((now - at).num_days().max(0)).unwrap_or(0);
                runs.push(Run::Pad(2, Token::Surface));
                runs.push(p.run(&msg::signatures_age_days(days), Token::TextMuted));
            }
            runs
        },
    );
    out.push(field_line(p, &msg::signatures_label_updated(), lw, updated, w));
    let commit = info.signatures_commit.as_deref().map_or_else(
        || p.run(&msg::signatures_commit_none(), Token::Warning),
        |c| Run::Text(short(c), Token::Text),
    );
    out.push(field_line(p, &msg::signatures_label_commit(), lw, vec![commit], w));
    // YARA rules.
    let mut yara = vec![p.run(&msg::signatures_yara_files(info.yara_rule_files), Token::Text)];
    if let Some(rules) = &info.yara {
        yara.push(Run::Pad(2, Token::Surface));
        yara.push(p.run(&msg::signatures_yara_compiled(rules.compiled_rules), Token::TextMuted));
        if rules.failed_count > 0 {
            yara.push(Run::Pad(2, Token::Surface));
            yara.push(p.run(&msg::signatures_yara_failed(rules.failed_count), Token::Warning));
        }
    }
    out.push(field_line(p, &msg::signatures_label_yara(), lw, yara, w));
    // Health: what is wrong with the signatures themselves.
    let mut problems: Vec<HealthWarning> = Vec::new();
    if info.signature_db.is_none() || info.signatures_commit.is_none() {
        problems.push(HealthWarning::SignaturesNeverUpdated);
    }
    if info.yara_rule_files == 0 {
        problems.push(HealthWarning::NoYaraRules);
    }
    if problems.is_empty() {
        out.push(field_line(
            p,
            &msg::signatures_label_health(),
            lw,
            vec![p.run(&msg::signatures_health_ok(), Token::Success)],
            w,
        ));
    }
    for problem in problems {
        out.push(field_line(
            p,
            &msg::signatures_label_health(),
            lw,
            vec![p.run(&problem.msg(), Token::Warning)],
            w,
        ));
    }
    out
}

fn gauge(p: &Painter<'_>, received: u64, total: u64) -> Vec<Run> {
    let percent = (received.saturating_mul(100) / total.max(1)).min(100);
    let filled = usize::try_from(percent).unwrap_or(100) * GAUGE_WIDTH / 100;
    let (r_value, r_unit) = size(received);
    let (t_value, t_unit) = size(total);
    vec![
        Run::Text(SafeText::new("["), Token::TextMuted),
        Run::Text(SafeText::new(&"#".repeat(filled)), Token::Progress),
        Run::Text(SafeText::new(&"-".repeat(GAUGE_WIDTH - filled)), Token::TextDim),
        Run::Text(SafeText::new("]"), Token::TextMuted),
        Run::Pad(1, Token::Surface),
        p.run(&msg::signatures_percent(percent), Token::Text),
        Run::Pad(2, Token::Surface),
        p.run(
            &msg::signatures_downloaded(&r_value, &r_unit, &t_value, &t_unit),
            Token::TextMuted,
        ),
    ]
}

fn wrapped(p: &Painter<'_>, parts: &[Msg], token: Token, w: usize, lead: Option<Run>) -> Vec<Painted> {
    let mut text = SafeText::default();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            text.append(&p.text(&msg::common_detail_joiner()).0);
        }
        text.append(&p.text(part).0);
    }
    let lead_width = lead.as_ref().map_or(0, |l| l.width() + 1);
    let mut lead = lead;
    wrap(&text, &cli_commands::KEEP_WHOLE, w.saturating_sub(lead_width).max(1))
        .into_iter()
        .map(|line| {
            let mut runs = lead.take().map_or_else(
                || vec![Run::Pad(lead_width, Token::Surface)],
                |first| vec![first, Run::Pad(1, Token::Surface)],
            );
            runs.push(Run::Text(line, token));
            p.fit(runs, w)
        })
        .collect()
}

fn update_lines(app: &App, p: &Painter<'_>, w: usize) -> Vec<Painted> {
    let s = &app.signatures;
    let mut out = vec![p.fit(vec![p.run(&msg::signatures_update_heading(), Token::Accent)], w)];
    if legacy_server(app) {
        out.extend(wrapped(
            p,
            &[msg::signatures_legacy_server(&SafeText::new(cli_commands::UPDATE))],
            Token::Warning,
            w,
            None,
        ));
    }
    let line = |m: Msg, token: Token| p.fit(vec![p.run(&m, token)], w);
    match &s.update {
        Update::Idle => {
            // The notice above says why `c` and `u` do nothing.
            if !legacy_server(app) {
                out.push(line(
                    msg::signatures_idle(&SafeText::new(keys::CHECK), &SafeText::new(keys::UPDATE)),
                    Token::TextMuted,
                ));
            }
        }
        Update::Checking => out.push(line(msg::signatures_checking(), Token::Progress)),
        Update::Available { .. } => out.push(line(
            msg::signatures_available(&SafeText::new(keys::UPDATE)),
            Token::Warning,
        )),
        Update::UpToDate { commit } => out.push(line(msg::signatures_up_to_date(&short(commit)), Token::Success)),
        Update::Downloading { received, total } => {
            let mut runs = vec![
                p.run(&msg::signatures_stage_downloading(), Token::Progress),
                Run::Pad(2, Token::Surface),
            ];
            match total {
                Some(total) if *total > 0 => runs.extend(gauge(p, *received, *total)),
                _ => {
                    let (value, unit) = size(*received);
                    runs.push(p.run(&msg::signatures_downloaded_unknown(&value, &unit), Token::Text));
                }
            }
            out.push(p.fit(runs, w));
        }
        Update::Extracting => out.push(line(msg::signatures_stage_extracting(), Token::Progress)),
        Update::Installing { stage, done } => {
            let m = match stage {
                InstallStage::Yara => msg::signatures_stage_yara(*done),
                InstallStage::Ioc => msg::signatures_stage_ioc(*done),
                InstallStage::Hashes => msg::signatures_stage_hashes(*done),
                _ => msg::signatures_stage_installing(*done),
            };
            out.push(line(m, Token::Progress));
            out.push(line(msg::signatures_installing_note(), Token::TextMuted));
        }
        Update::Updated {
            commit,
            yara_files,
            ioc_files,
            hashes_imported,
        } => {
            out.push(line(msg::signatures_updated(&short(commit)), Token::Success).bold());
            out.push(line(
                msg::signatures_updated_counts(*yara_files, *ioc_files, *hashes_imported),
                Token::Text,
            ));
        }
        Update::Cancelled => out.push(line(msg::signatures_cancelled(), Token::Warning)),
        Update::Failed(parts) => out.extend(crate::screens::error_block(p, parts, w)),
    }
    out.extend(version_lines(s, p, w));
    out
}

/// The remote commit against the local one, once a check has found it.
fn version_lines(s: &SignaturesScreen, p: &Painter<'_>, w: usize) -> Vec<Painted> {
    let mut out = Vec::new();
    let show_versions = matches!(
        s.update,
        Update::Available { .. }
            | Update::UpToDate { .. }
            | Update::Downloading { .. }
            | Update::Extracting
            | Update::Installing { .. }
            | Update::Updated { .. }
    );
    if let (true, Some(remote)) = (show_versions, &s.remote) {
        // The installed commit is in the summary above: this line shows
        // the one it replaced after an update, and is left out when it
        // would repeat the summary.
        let installed = match &s.info {
            Load::Loaded(info) => info.signatures_commit.as_deref(),
            _ => None,
        };
        let local_label = if matches!(s.update, Update::Updated { .. }) {
            msg::signatures_label_previous()
        } else {
            msg::signatures_label_local()
        };
        let labels = [msg::signatures_label_remote(), local_label.clone()];
        let lw = labels.iter().map(|l| p.width(l)).max().unwrap_or(8);
        let mut value = vec![Run::Text(short(&remote.commit), Token::Text)];
        if let Some(at) = remote.committed_at {
            value.push(Run::Pad(2, Token::Surface));
            value.push(Run::Text(when(at, s.utc_offset), Token::TextMuted));
        }
        out.push(field_line(p, &msg::signatures_label_remote(), lw, value, w));
        if !remote.message.is_empty() {
            let message = SafeText::new_capped(&remote.message);
            out.push(field_line(
                p,
                &msg::signatures_label_message(),
                lw,
                vec![Run::Text(
                    message.truncate_end(w.saturating_sub(lw + 1), p.marker()),
                    Token::Text,
                )],
                w,
            ));
        }
        let local = remote.local.as_deref().map_or_else(
            || p.run(&msg::signatures_commit_none(), Token::Warning),
            |c| Run::Text(short(c), Token::Text),
        );
        if remote.local.as_deref() != installed {
            out.push(field_line(p, &local_label, lw, vec![local], w));
        }
    }
    out
}

/// Every line of the body for `area`'s size.
pub fn lines(app: &App, p: &Painter<'_>, w: usize, h: usize) -> Vec<Painted> {
    let s = &app.signatures;
    let mut out: Vec<Painted> = Vec::new();
    if let Some(gate) = app.status_screen.gate {
        out.extend(wrapped(
            p,
            &[crate::screens::status::gate_msg(app, gate)],
            Token::Warning,
            w,
            Some(Run::Text(SafeText::new("!"), Token::Warning)),
        ));
    } else {
        match &s.info {
            Load::NotLoaded | Load::Loading => {
                out.push(p.fit(vec![p.run(&msg::signatures_loading(), Token::Progress)], w));
            }
            Load::Failed(parts) => out.extend(crate::screens::error_block(p, parts, w)),
            Load::Loaded(info) => out.extend(info_lines(app, p, w, info)),
        }
    }
    out.push(Painted::default());
    out.extend(update_lines(app, p, w));
    out.truncate(h);
    out
}

/// Draw the Signatures screen's body.
pub fn render(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let all = lines(app, p, usize::from(area.width), usize::from(area.height));
    p.render(frame, all, area);
}

/// The texts of the update confirmation (6.6: local and remote commit,
/// source repository).
pub fn confirm_parts(local: Option<&str>, remote: &str, force: bool) -> Vec<Vec<Msg>> {
    let local = local.map_or_else(msg::signatures_confirm_local_none, |c| {
        msg::signatures_confirm_local(&short(c))
    });
    let mut body = vec![
        vec![local],
        vec![msg::signatures_confirm_remote(&short(remote))],
        vec![msg::signatures_confirm_source(&SafeText::new(SOURCE_REPO))],
    ];
    if force {
        body.push(vec![msg::signatures_confirm_force()]);
    }
    body
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "tests compare the visible text")]
pub mod tests {
    use super::*;
    use crate::app::Message;
    use crate::app::tests::{ch, fixture, sublime};
    use crate::i18n::{Catalog, Locale};
    use crate::owner::Gate;
    use crate::render_tests::render_text;
    use crate::requests::UpdateItem;
    use crate::screen::Screen;
    use crate::screens::settings::tests::settings;

    const LOCAL: &str = "0123456789abcdef0123456789abcdef01234567";
    const REMOTE: &str = "fedcba9876543210fedcba9876543210fedcba98";

    /// An engine summary from JSON (the SDK type is non-exhaustive).
    pub fn info(commit: Option<&str>, yara_files: u64) -> Box<EngineInfo> {
        Box::new(
            serde_json::from_value(serde_json::json!({
                "version": "0.2.3",
                "data_dir": "/home/user/.prx-sd",
                "signature_db": commit.map(|_| serde_json::json!({
                    "version": 7, "sha256_count": 1200, "md5_count": 300,
                    "last_update": "2026-11-20T08:00:00Z"
                })),
                "signatures_commit": commit,
                "yara_rule_files": yara_files,
                "yara": null,
                "quarantine": null,
                "platform": {"os": "linux", "arch": "x86_64"},
                "privilege": {"type": "user", "uid": 1000},
            }))
            .unwrap(),
        )
    }

    pub fn signatures_app(locale: Locale) -> App {
        let mut app = fixture(locale, sublime());
        app.screen = Screen::Signatures;
        app.handle_message(Message::Reply(Reply::EngineInfoLoaded(Ok(info(Some(LOCAL), 38)))));
        // The age is computed from the arrival of the summary: fixed.
        app.signatures.info_at = DateTime::parse_from_rfc3339("2026-12-02T08:00:00Z")
            .ok()
            .map(|t| t.with_timezone(&Utc));
        app.handle_message(Message::Reply(Reply::SettingsLoaded(Ok(Box::new(settings(
            "flat",
            true,
            None,
            &[],
        ))))));
        app
    }

    fn event(app: &mut App, event: UpdateEvent) -> Effect {
        app.handle_message(Message::Update(UpdateItem::Event(event)))
    }

    fn remote_version(commit: &str, local: Option<&str>) -> UpdateEvent {
        UpdateEvent::RemoteVersion {
            commit: commit.into(),
            committed_at: DateTime::parse_from_rfc3339("2026-12-01T10:30:00Z")
                .ok()
                .map(|t| t.with_timezone(&Utc)),
            message_first_line: "sync: update signatures (2026-12-01)".into(),
            local_commit: local.map(Into::into),
        }
    }

    fn available(app: &mut App) {
        app.handle_key(ch('c'), &Catalog::new());
        app.take_requests();
        app.signatures_started(CancelToken::default());
        event(app, UpdateEvent::Checking);
        event(app, remote_version(REMOTE, Some(LOCAL)));
        event(
            app,
            UpdateEvent::Finished(UpdateOutcome::UpdateAvailable {
                local: Some(LOCAL.into()),
                remote: REMOTE.into(),
            }),
        );
    }

    /// The Signatures screen's states for the pseudo-locale test: fixture
    /// data without ASCII letters (commits of digits, a message of Cyrillic
    /// letters).
    pub fn pseudo_states() -> Vec<App> {
        let digits = |n: char| n.to_string().repeat(40);
        let catalog = Catalog::new();
        let mut base = signatures_app(Locale::EnXa);
        base.handle_message(Message::Reply(Reply::EngineInfoLoaded(Ok(info(
            Some(&digits('1')),
            38,
        )))));
        let mut states = vec![base.clone()];
        let mut never = base.clone();
        never.handle_message(Message::Reply(Reply::EngineInfoLoaded(Ok(info(None, 0)))));
        states.push(never);
        let mut loading = fixture(Locale::EnXa, sublime());
        loading.screen = Screen::Signatures;
        loading.signatures.info = Load::Loading;
        states.push(loading);
        let mut failed_info = fixture(Locale::EnXa, sublime());
        failed_info.screen = Screen::Signatures;
        failed_info.handle_message(Message::Reply(Reply::EngineInfoLoaded(Err(SdkError::Corrupt {
            what: "signature database",
            detail: "\u{436}".into(),
        }))));
        states.push(failed_info);
        let mut gated = base.clone();
        gated.status_screen.gate = Some(Gate::ReadOnly);
        states.push(gated);

        let remote = |commit: &str| UpdateEvent::RemoteVersion {
            commit: commit.into(),
            committed_at: None,
            message_first_line: "\u{436}".into(),
            local_commit: Some(digits('1')),
        };
        let mut checking = base.clone();
        checking.handle_key(ch('c'), &catalog);
        checking.signatures_started(CancelToken::default());
        states.push(checking.clone());
        let mut avail = checking.clone();
        event(&mut avail, remote(&digits('2')));
        event(
            &mut avail,
            UpdateEvent::Finished(UpdateOutcome::UpdateAvailable {
                local: Some(digits('1')),
                remote: digits('2'),
            }),
        );
        states.push(avail.clone());
        let mut dialog = avail.clone();
        dialog.handle_key(ch('u'), &catalog);
        states.push(dialog);
        let mut up = checking.clone();
        event(
            &mut up,
            UpdateEvent::Finished(UpdateOutcome::UpToDate { commit: digits('1') }),
        );
        states.push(up.clone());
        let mut force = up;
        force.handle_key(ch('u'), &catalog);
        states.push(force);
        let mut running = avail.clone();
        running.handle_key(ch('u'), &catalog);
        running.handle_key(ch('y'), &catalog);
        running.signatures_started(CancelToken::default());
        event(&mut running, remote(&digits('2')));
        event(
            &mut running,
            UpdateEvent::Downloading {
                received: 3_145_728,
                total: Some(6_291_456),
            },
        );
        states.push(running.clone());
        let mut unknown = running.clone();
        event(
            &mut unknown,
            UpdateEvent::Downloading {
                received: 1_048_576,
                total: None,
            },
        );
        states.push(unknown);
        let mut extracting = running.clone();
        event(&mut extracting, UpdateEvent::Extracting);
        states.push(extracting);
        for stage in [InstallStage::Yara, InstallStage::Ioc, InstallStage::Hashes] {
            let mut installing = running.clone();
            event(&mut installing, UpdateEvent::Installing { stage, done: 12 });
            states.push(installing);
        }
        let mut done = running.clone();
        event(
            &mut done,
            UpdateEvent::Finished(UpdateOutcome::Updated {
                commit: digits('2'),
                yara_files: 40,
                ioc_files: 5,
                hashes_imported: 1234,
            }),
        );
        states.push(done);
        let mut failed = running.clone();
        failed.handle_message(Message::Update(UpdateItem::Ended(Err(SdkError::Network {
            context: "\u{436}".into(),
            message: "\u{436}".into(),
        }))));
        states.push(failed);
        let mut cancelled = running;
        cancelled.handle_message(Message::Update(UpdateItem::Ended(Err(SdkError::Cancelled))));
        states.push(cancelled);
        let mut legacy = base;
        legacy.handle_message(Message::Reply(Reply::SettingsLoaded(Ok(Box::new(settings(
            "flat",
            false,
            Some("https://\u{436}.\u{436}/"),
            &[],
        ))))));
        states.push(legacy);
        states
    }

    fn only_request(app: &mut App) -> Request {
        let mut requests = app.take_requests();
        assert_eq!(requests.len(), 1, "{requests:?}");
        requests.remove(0)
    }

    #[test]
    fn signatures_snapshots_summary_update_stages_and_dialogs() {
        let catalog = Catalog::new();
        for (name, locale, w, h) in [
            ("en_80x24", Locale::En, 80, 24),
            ("en_120x40", Locale::En, 120, 40),
            ("zh_cn_80x24", Locale::ZhCn, 80, 24),
            ("en_xa_80x24", Locale::EnXa, 80, 24),
        ] {
            insta::assert_snapshot!(
                format!("signatures_summary_{name}"),
                render_text(&signatures_app(locale), w, h)
            );
        }
        let mut app = signatures_app(Locale::En);
        app.handle_key(ch('c'), &catalog);
        app.signatures_started(CancelToken::default());
        insta::assert_snapshot!("signatures_checking_en_80x24", render_text(&app, 80, 24));
        let mut checked = signatures_app(Locale::En);
        available(&mut checked);
        insta::assert_snapshot!("signatures_available_en_80x24", render_text(&checked, 80, 24));
        let mut zh = signatures_app(Locale::ZhCn);
        available(&mut zh);
        insta::assert_snapshot!("signatures_available_zh_cn_80x24", render_text(&zh, 80, 24));
        let mut dialog = checked.clone();
        dialog.handle_key(ch('u'), &catalog);
        insta::assert_snapshot!("signatures_confirm_dialog_en_80x24", render_text(&dialog, 80, 24));
        // Progress stages.
        let mut running = checked.clone();
        running.handle_key(ch('u'), &catalog);
        running.handle_key(ch('y'), &catalog);
        running.signatures_started(CancelToken::default());
        event(&mut running, remote_version(REMOTE, Some(LOCAL)));
        event(
            &mut running,
            UpdateEvent::Downloading {
                received: 3_145_728,
                total: Some(6_291_456),
            },
        );
        insta::assert_snapshot!("signatures_downloading_en_80x24", render_text(&running, 80, 24));
        event(&mut running, UpdateEvent::Extracting);
        insta::assert_snapshot!("signatures_extracting_en_80x24", render_text(&running, 80, 24));
        event(
            &mut running,
            UpdateEvent::Installing {
                stage: InstallStage::Yara,
                done: 12,
            },
        );
        insta::assert_snapshot!("signatures_installing_en_80x24", render_text(&running, 80, 24));
        event(
            &mut running,
            UpdateEvent::Finished(UpdateOutcome::Updated {
                commit: REMOTE.into(),
                yara_files: 40,
                ioc_files: 5,
                hashes_imported: 1234,
            }),
        );
        insta::assert_snapshot!("signatures_updated_en_80x24", render_text(&running, 80, 24));
        let mut up = signatures_app(Locale::En);
        up.handle_key(ch('c'), &catalog);
        up.signatures_started(CancelToken::default());
        event(
            &mut up,
            UpdateEvent::Finished(UpdateOutcome::UpToDate { commit: LOCAL.into() }),
        );
        insta::assert_snapshot!("signatures_up_to_date_en_80x24", render_text(&up, 80, 24));
        // The legacy-server notice.
        let mut legacy = signatures_app(Locale::En);
        legacy.handle_message(Message::Reply(Reply::SettingsLoaded(Ok(Box::new(settings(
            "flat",
            false,
            Some("https://updates.example.org/"),
            &[],
        ))))));
        insta::assert_snapshot!("signatures_legacy_server_en_80x24", render_text(&legacy, 80, 24));
        // Failure.
        let mut failed = signatures_app(Locale::En);
        failed.handle_key(ch('c'), &catalog);
        failed.handle_message(Message::Update(UpdateItem::Ended(Err(SdkError::Network {
            context: "github".into(),
            message: "connection refused".into(),
        }))));
        insta::assert_snapshot!("signatures_failed_en_80x24", render_text(&failed, 80, 24));
    }

    /// The states every screen has: loading, empty (never updated), error,
    /// refused (the poll gate, the update server) and the update states.
    #[test]
    fn signatures_screen_shows_its_loading_empty_error_and_refused_states() {
        let catalog = Catalog::new();
        // Entering the screen asks for the summary and the settings, once.
        let mut app = fixture(Locale::En, sublime());
        assert_eq!(app.handle_key(ch('5'), &catalog), Effect::Redraw);
        let requests = app.take_requests();
        assert!(matches!(
            requests.as_slice(),
            [Request::Call(Call::EngineInfo), Request::Call(Call::SettingsLoad)]
        ));
        assert!(render_text(&app, 80, 24).contains("Reading the signature summary"));
        app.handle_key(ch('1'), &catalog);
        app.handle_key(ch('5'), &catalog);
        assert!(app.take_requests().is_empty(), "no second read while one is in flight");
        // Nothing installed: the health says so.
        app.handle_message(Message::Reply(Reply::EngineInfoLoaded(Ok(info(None, 0)))));
        let shown = render_text(&app, 100, 30);
        assert!(shown.contains("none installed") && shown.contains("never"), "{shown}");
        assert!(
            shown.contains("signatures never updated") || shown.contains("never"),
            "{shown}"
        );
        // Error.
        let mut broken = fixture(Locale::En, sublime());
        broken.screen = Screen::Signatures;
        broken.handle_message(Message::Reply(Reply::EngineInfoLoaded(Err(SdkError::Corrupt {
            what: "signature database",
            detail: "bad".into(),
        }))));
        assert!(render_text(&broken, 100, 30).contains("Error:"));
        // Refused: the poll gate keeps the summary from being read.
        let mut gated = fixture(Locale::En, sublime());
        gated.status_screen.gate = Some(Gate::ForeignOwner { owner: 1000 });
        gated.handle_key(ch('5'), &catalog);
        assert!(
            !gated
                .take_requests()
                .iter()
                .any(|r| matches!(r, Request::Call(Call::EngineInfo)))
        );
        let shown = render_text(&gated, 100, 30);
        assert!(shown.contains("1000"), "{shown}");
    }

    #[test]
    fn check_then_update_with_confirmation_and_staged_progress() {
        let catalog = Catalog::new();
        let mut app = signatures_app(Locale::En);
        assert_eq!(app.handle_key(ch('c'), &catalog), Effect::Redraw);
        let Request::StartUpdate(req) = only_request(&mut app) else {
            panic!("no update request");
        };
        assert!(req.check_only && !req.force);
        assert!(matches!(app.signatures.update, Update::Checking));
        assert_eq!(app.jobs.len(), 1);
        // While it runs, `c` and `u` wait; `x` cancels.
        assert_eq!(app.handle_key(ch('c'), &catalog), Effect::Redraw);
        assert_eq!(app.handle_key(ch('u'), &catalog), Effect::Redraw);
        assert!(app.take_requests().is_empty());
        app.signatures_started(CancelToken::default());
        event(&mut app, UpdateEvent::Checking);
        event(&mut app, remote_version(REMOTE, Some(LOCAL)));
        event(
            &mut app,
            UpdateEvent::Finished(UpdateOutcome::UpdateAvailable {
                local: Some(LOCAL.into()),
                remote: REMOTE.into(),
            }),
        );
        assert!(matches!(app.signatures.update, Update::Available { .. }));
        assert_eq!(app.jobs, Vec::new());
        let shown = render_text(&app, 120, 40);
        assert!(shown.contains("A new version is available"), "{shown}");
        assert!(
            shown.contains("fedcba987654") && shown.contains("0123456789ab"),
            "{shown}"
        );
        assert!(shown.contains("sync: update signatures"), "{shown}");

        // `u` asks, with the local and the remote commit and the source.
        assert_eq!(app.handle_key(ch('u'), &catalog), Effect::Redraw);
        let shown = render_text(&app, 120, 40);
        for expected in [
            "Local commit: 0123456789ab",
            "Remote commit: fedcba987654",
            "https://github.com/openprx/prx-sd-signatures",
        ] {
            assert!(shown.contains(expected), "{expected}\n{shown}");
        }
        let Modal::Dialog(dialog) = &app.modal else {
            panic!("no dialog");
        };
        assert_eq!(dialog.focus, crate::app::Button::Cancel);
        assert_eq!(app.handle_paste("y\n"), Effect::None);
        assert!(app.take_requests().is_empty());
        assert_eq!(app.handle_key(ch('n'), &catalog), Effect::Redraw);
        assert!(app.take_requests().is_empty());
        app.handle_key(ch('u'), &catalog);
        assert_eq!(app.handle_key(ch('y'), &catalog), Effect::Redraw);
        let Request::StartUpdate(req) = only_request(&mut app) else {
            panic!("no update request");
        };
        assert!(!req.check_only && !req.force);

        // Staged progress, with the cancel key only before the install step.
        let token = CancelToken::default();
        app.signatures_started(token.clone());
        event(&mut app, remote_version(REMOTE, Some(LOCAL)));
        event(
            &mut app,
            UpdateEvent::Downloading {
                received: 1_048_576,
                total: Some(4_194_304),
            },
        );
        assert_eq!(app.jobs.first().and_then(|j| j.progress), Some(25));
        let shown = render_text(&app, 100, 30);
        assert!(
            shown.contains("Downloading") && shown.contains("25%") && shown.contains("1.0 MiB of 4.0 MiB"),
            "{shown}"
        );
        assert!(cancel_unavailable(&app).is_none());
        event(&mut app, UpdateEvent::Extracting);
        assert!(render_text(&app, 100, 30).contains("unpacking"));
        for (stage, expected) in [
            (InstallStage::Yara, "Installing the YARA rules (3 files)"),
            (InstallStage::Ioc, "Installing the indicator lists (3 files)"),
            (InstallStage::Hashes, "Importing the hashes (3)"),
        ] {
            event(&mut app, UpdateEvent::Installing { stage, done: 3 });
            assert!(render_text(&app, 100, 30).contains(expected), "{expected}");
        }
        assert!(
            cancel_unavailable(&app).is_some(),
            "cancelling stops at the install step"
        );
        // Cancelling during the install step changes nothing.
        app.handle_key(ch('x'), &catalog);
        assert!(!token.is_cancelled());
        event(
            &mut app,
            UpdateEvent::Finished(UpdateOutcome::Updated {
                commit: REMOTE.into(),
                yara_files: 40,
                ioc_files: 5,
                hashes_imported: 1234,
            }),
        );
        assert!(matches!(app.signatures.update, Update::Updated { .. }));
        assert_eq!(app.jobs, Vec::new());
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Info));
        // The summary is read again.
        assert!(matches!(only_request(&mut app), Request::Call(Call::EngineInfo)));
        let shown = render_text(&app, 120, 40);
        assert!(
            shown.contains("Updated to commit fedcba987654") && shown.contains("1234 hashes imported"),
            "{shown}"
        );
        // The job's own end after `Finished` changes nothing.
        assert_eq!(
            app.handle_message(Message::Update(UpdateItem::Ended(Ok(UpdateOutcome::UpToDate {
                commit: "x".into()
            })))),
            Effect::None
        );
    }

    #[test]
    fn update_without_a_check_checks_first_and_asks_when_a_version_is_found() {
        let catalog = Catalog::new();
        let mut app = signatures_app(Locale::En);
        app.handle_key(ch('u'), &catalog);
        let Request::StartUpdate(req) = only_request(&mut app) else {
            panic!("no update request");
        };
        assert!(req.check_only, "the check comes first");
        assert!(matches!(app.modal, Modal::None));
        app.signatures_started(CancelToken::default());
        event(&mut app, remote_version(REMOTE, Some(LOCAL)));
        event(
            &mut app,
            UpdateEvent::Finished(UpdateOutcome::UpdateAvailable {
                local: Some(LOCAL.into()),
                remote: REMOTE.into(),
            }),
        );
        assert!(
            matches!(&app.modal, Modal::Dialog(d) if matches!(d.kind, DialogKind::UpdateConfirm { force: false, .. }))
        );
        app.handle_key(ch('n'), &catalog);

        // Up to date: no question; `u` then offers to install again, and
        // says so.
        let mut app = signatures_app(Locale::En);
        app.handle_key(ch('u'), &catalog);
        app.take_requests();
        app.signatures_started(CancelToken::default());
        event(
            &mut app,
            UpdateEvent::Finished(UpdateOutcome::UpToDate { commit: LOCAL.into() }),
        );
        assert!(matches!(app.modal, Modal::None));
        assert!(render_text(&app, 100, 30).contains("up to date"));
        app.handle_key(ch('u'), &catalog);
        // The dialog wraps its text: look at the dialog, and at a word of it.
        assert!(
            matches!(&app.modal, Modal::Dialog(d) if matches!(d.kind, DialogKind::UpdateConfirm { force: true, .. }))
        );
        assert!(render_text(&app, 100, 30).contains("again"));
        app.handle_key(ch('y'), &catalog);
        let Request::StartUpdate(req) = only_request(&mut app) else {
            panic!("no update request");
        };
        assert!(!req.check_only && req.force);
    }

    #[test]
    fn cancel_failure_and_cancelled_end_of_the_job() {
        let catalog = Catalog::new();
        let mut app = signatures_app(Locale::En);
        app.handle_key(ch('c'), &catalog);
        app.take_requests();
        let token = CancelToken::default();
        app.signatures_started(token.clone());
        assert_eq!(app.handle_key(ch('x'), &catalog), Effect::Redraw);
        assert!(token.is_cancelled());
        app.handle_message(Message::Update(UpdateItem::Ended(Err(SdkError::Cancelled))));
        assert!(matches!(app.signatures.update, Update::Cancelled));
        assert_eq!(app.jobs, Vec::new());
        assert!(render_text(&app, 100, 30).contains("Update cancelled; nothing was changed"));
        // Nothing to cancel any more.
        assert!(cancel_unavailable(&app).is_some());
        // A failure is an error with its headline.
        app.handle_key(ch('c'), &catalog);
        app.take_requests();
        app.handle_message(Message::Update(UpdateItem::Ended(Err(SdkError::Network {
            context: "download".into(),
            message: "timed out".into(),
        }))));
        assert!(matches!(app.signatures.update, Update::Failed(_)));
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Error));
        let shown = render_text(&app, 100, 30);
        assert!(
            shown.contains("Error:") && shown.contains("download: timed out"),
            "{shown}"
        );
        // A job that cannot start ends at once.
        let mut app = signatures_app(Locale::En);
        app.handle_key(ch('c'), &catalog);
        app.handle_message(Message::Update(UpdateItem::Ended(Err(SdkError::Busy {
            job: JobKind::SignatureUpdate,
        }))));
        assert_eq!(app.jobs, Vec::new());
        // Ending the TUI cancels the job.
        let mut app = signatures_app(Locale::En);
        app.handle_key(ch('c'), &catalog);
        let token = CancelToken::default();
        app.signatures_started(token.clone());
        app.cancel_jobs();
        assert!(token.is_cancelled());
    }

    #[test]
    fn an_update_server_in_the_configuration_blocks_both_actions_and_is_explained() {
        let catalog = Catalog::new();
        let mut app = signatures_app(Locale::En);
        app.handle_message(Message::Reply(Reply::SettingsLoaded(Ok(Box::new(settings(
            "flat",
            false,
            Some("https://updates.example.org/"),
            &[],
        ))))));
        let shown = render_text(&app, 100, 30);
        assert!(
            shown.contains("update_server_url") && shown.contains("sd update"),
            "{shown}"
        );
        for key in ['c', 'u'] {
            assert_eq!(app.handle_key(ch(key), &catalog), Effect::Redraw);
            assert!(app.take_requests().is_empty());
            assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Warning));
        }
        let hints = crate::registry::footer_hints(&app);
        assert!(
            hints
                .iter()
                .find(|h| h.key == keys::CHECK)
                .unwrap()
                .unavailable
                .is_some()
        );
        // An empty URL is no server.
        app.handle_message(Message::Reply(Reply::SettingsLoaded(Ok(Box::new(settings(
            "flat",
            false,
            Some(""),
            &[],
        ))))));
        assert!(!render_text(&app, 100, 30).contains("update_server_url"));
        app.handle_key(ch('c'), &catalog);
        assert_eq!(app.take_requests().len(), 1);
    }

    #[test]
    fn read_only_mode_allows_the_check_and_hides_the_update() {
        let catalog = Catalog::new();
        let mut app = signatures_app(Locale::En);
        app.read_only = true;
        app.handle_key(ch('u'), &catalog);
        assert!(app.take_requests().is_empty());
        assert!(matches!(app.modal, Modal::None));
        let status = app.current_status().unwrap();
        assert_eq!(
            catalog.plain(Locale::En, status.parts.last().unwrap()),
            "read-only mode"
        );
        app.handle_key(ch('c'), &catalog);
        let Request::StartUpdate(req) = only_request(&mut app) else {
            panic!("no update request");
        };
        assert!(req.check_only);
        // After a check, the question is still not asked in read-only mode.
        app.signatures_started(CancelToken::default());
        event(&mut app, remote_version(REMOTE, Some(LOCAL)));
        event(
            &mut app,
            UpdateEvent::Finished(UpdateOutcome::UpdateAvailable {
                local: Some(LOCAL.into()),
                remote: REMOTE.into(),
            }),
        );
        app.handle_key(ch('u'), &catalog);
        assert!(matches!(app.modal, Modal::None));
    }

    /// The screen has no text input: a paste is ignored, and a dialog is
    /// never answered by one.
    #[test]
    fn paste_never_confirms_signatures() {
        let catalog = Catalog::new();
        let mut app = signatures_app(Locale::En);
        for text in ["y", "n", "\n", "u", "c"] {
            assert_eq!(app.handle_paste(text), Effect::None, "{text:?}");
        }
        assert!(app.take_requests().is_empty());
        available(&mut app);
        app.handle_key(ch('u'), &catalog);
        assert!(matches!(app.modal, Modal::Dialog(_)));
        for text in ["y", "n", "\n", "\r\n", "delete"] {
            assert_eq!(app.handle_paste(text), Effect::None, "{text:?}");
        }
        assert!(matches!(app.modal, Modal::Dialog(_)));
        assert!(app.take_requests().is_empty());
    }

    #[test]
    fn hostile_text_renders_without_raw_controls_on_the_signatures_screen() {
        for raw in crate::sanitize::tests::hostile_paths() {
            let name = raw.to_string_lossy().into_owned();
            let mut app = signatures_app(Locale::En);
            let mut hostile = info(Some(&name), 3);
            hostile.version.clone_from(&name);
            app.handle_message(Message::Reply(Reply::EngineInfoLoaded(Ok(hostile))));
            app.handle_key(ch('c'), &Catalog::new());
            app.take_requests();
            app.signatures_started(CancelToken::default());
            event(
                &mut app,
                UpdateEvent::RemoteVersion {
                    commit: name.clone(),
                    committed_at: None,
                    message_first_line: name.clone(),
                    local_commit: Some(name.clone()),
                },
            );
            event(
                &mut app,
                UpdateEvent::Finished(UpdateOutcome::UpdateAvailable {
                    local: Some(name.clone()),
                    remote: name.clone(),
                }),
            );
            for (w, h) in [(120, 40), (80, 24), (60, 16)] {
                render_text(&app, w, h);
            }
            app.handle_key(ch('u'), &Catalog::new());
            for (w, h) in [(120, 40), (80, 24), (60, 16)] {
                render_text(&app, w, h);
            }
            app.locale = Locale::ZhCn;
            render_text(&app, 80, 24);
            app.modal = Modal::None;
            app.handle_message(Message::Update(UpdateItem::Ended(Err(SdkError::Network {
                context: name.clone(),
                message: name,
            }))));
            render_text(&app, 80, 24);
        }
    }

    /// Audit MF-4: under the poll gate the Signatures screen reads no
    /// settings and starts no check or update.
    #[test]
    fn signatures_gated_sends_no_settings_load_and_no_update() {
        use crate::owner::Gate;
        let catalog = Catalog::new();
        for gate in [Gate::ForeignOwner { owner: 1000 }, Gate::OwnerUnknown, Gate::ReadOnly] {
            let mut app = fixture(Locale::En, sublime());
            app.status_screen.gate = Some(gate);
            app.handle_key(ch('5'), &catalog);
            assert!(app.take_requests().is_empty(), "{gate:?}: a read was sent");
            for key in ['c', 'u'] {
                app.handle_key(ch(key), &catalog);
                assert!(app.take_requests().is_empty(), "{gate:?} {key}");
                assert!(matches!(app.modal, Modal::None));
            }
        }
    }

    /// Audit MF-2: the update confirmation after a check never opens over
    /// the palette; it waits for it to close.
    #[test]
    fn update_confirm_after_a_check_waits_for_the_palette() {
        let catalog = Catalog::new();
        let mut app = signatures_app(Locale::En);
        app.handle_key(ch('u'), &catalog);
        app.take_requests();
        app.signatures_started(CancelToken::default());
        app.handle_key(ch(':'), &catalog);
        assert!(matches!(app.modal, Modal::Palette(_)));
        event(&mut app, remote_version(REMOTE, Some(LOCAL)));
        event(
            &mut app,
            UpdateEvent::Finished(UpdateOutcome::UpdateAvailable {
                local: Some(LOCAL.into()),
                remote: REMOTE.into(),
            }),
        );
        assert!(matches!(app.modal, Modal::Palette(_)), "the palette was replaced");
        assert_eq!(app.pending_dialogs.len(), 1);
        // A `y` typed in the palette's filter is text, not an answer.
        app.handle_key(ch('y'), &catalog);
        assert!(app.take_requests().is_empty());
        app.handle_key(crate::app::tests::press(crossterm::event::KeyCode::Esc), &catalog);
        assert!(matches!(&app.modal, Modal::Dialog(d) if matches!(d.kind, DialogKind::UpdateConfirm { .. })));
        assert!(app.take_requests().is_empty());
    }

    /// Audit F-R2-2: an update confirmation confirmed while an update runs
    /// starts nothing (it would only be answered `Busy`).
    #[test]
    fn update_confirmation_is_checked_again_when_confirmed() {
        let catalog = Catalog::new();
        let mut app = signatures_app(Locale::En);
        available(&mut app);
        app.handle_key(ch('u'), &catalog);
        assert!(matches!(app.modal, Modal::Dialog(_)));
        app.signatures.update = Update::Extracting;
        assert_eq!(app.handle_key(ch('y'), &catalog), Effect::Redraw);
        assert!(app.take_requests().is_empty());
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Warning));
        assert!(matches!(app.signatures.update, Update::Extracting));
    }

    #[test]
    fn idle_footer_shows_check_and_update_and_not_cancel() {
        let app = signatures_app(Locale::En);
        let hints = crate::registry::footer_hints(&app);
        assert!(hints.iter().any(|h| h.key == keys::CHECK));
        assert!(!hints.iter().any(|h| h.key == keys::CANCEL));
    }

    /// An update in its install step.
    fn installing_app(locale: Locale) -> App {
        let catalog = Catalog::new();
        let mut app = signatures_app(locale);
        available(&mut app);
        app.handle_key(ch('u'), &catalog);
        app.handle_key(ch('y'), &catalog);
        app.signatures_started(CancelToken::default());
        event(&mut app, remote_version(REMOTE, Some(LOCAL)));
        event(&mut app, UpdateEvent::Extracting);
        event(
            &mut app,
            UpdateEvent::Installing {
                stage: InstallStage::Yara,
                done: 12,
            },
        );
        app
    }

    /// UI review P2: the install step cannot be stopped, and the screen, the
    /// `x` key and the quit confirmation say so.
    #[test]
    fn installing_says_it_cannot_be_stopped() {
        use crate::i18n::msg as m;
        let catalog = Catalog::new();
        for (name, locale) in [("en", Locale::En), ("zh_cn", Locale::ZhCn)] {
            let mut app = installing_app(locale);
            assert!(matches!(app.signatures.update, Update::Installing { .. }));
            let shown = render_text(&app, 120, 40);
            let note = catalog.plain(locale, &m::signatures_installing_note());
            assert!(shown.contains(&note), "{note}: {shown}");
            // `x`: the reason, not "nothing to cancel".
            app.handle_key(ch('x'), &catalog);
            let shown = render_text(&app, 120, 40);
            let reason = catalog.plain(locale, &m::palette_reason_update_installing());
            let nothing = catalog.plain(locale, &m::palette_reason_no_update_to_cancel());
            assert!(shown.contains(&reason), "{reason}: {shown}");
            assert!(!shown.contains(&nothing), "{nothing}: {shown}");
            // `q`: the confirmation does not claim that quitting stops it.
            app.handle_key(ch('q'), &catalog);
            assert!(matches!(app.modal, crate::app::Modal::Confirm(_)));
            insta::assert_snapshot!(
                format!("signatures_quit_installing_{name}_80x24"),
                render_text(&app, 80, 24)
            );
            let dialog = crate::render_tests::dialog_text(&app, 80, 24);
            let installing = crate::render_tests::squash(&catalog.plain(locale, &m::common_confirm_job_installing()));
            assert!(dialog.contains(&installing), "{installing}: {dialog}");
            let stops = crate::render_tests::squash(&catalog.plain(locale, &m::common_confirm_job_running()));
            assert!(!dialog.contains(&stops), "{stops}: {dialog}");
        }
    }

    /// UI review P2-9 and P2-10: after an update the comparison shows the
    /// previous commit; before it, the installed commit is not repeated.
    #[test]
    fn comparison_does_not_repeat_the_installed_commit_and_names_the_previous_one() {
        let checked = {
            let mut app = signatures_app(Locale::En);
            available(&mut app);
            render_text(&app, 80, 24)
        };
        assert_eq!(checked.matches("Local commit:").count(), 1, "{checked}");
        let app = installing_app(Locale::En);
        let mut app = app;
        event(
            &mut app,
            UpdateEvent::Finished(UpdateOutcome::Updated {
                commit: REMOTE.into(),
                yara_files: 40,
                ioc_files: 5,
                hashes_imported: 1234,
            }),
        );
        let shown = render_text(&app, 80, 24);
        assert!(!shown.contains("Local commit: 0123456789ab"), "{shown}");
    }

    /// UI review P1-1: the confirmation at the smallest size.
    #[test]
    fn update_dialog_at_60x16_snapshots() {
        let catalog = Catalog::new();
        for (name, locale) in [("en", Locale::En), ("zh_cn", Locale::ZhCn)] {
            let mut app = signatures_app(locale);
            available(&mut app);
            app.handle_key(ch('u'), &catalog);
            assert!(matches!(app.modal, crate::app::Modal::Dialog(_)));
            insta::assert_snapshot!(
                format!("signatures_confirm_dialog_{name}_60x16"),
                render_text(&app, 60, 16)
            );
        }
    }

    /// UI review P2: the legacy-server footer keeps `c` and `u`, dimmed, with
    /// the one reason, at 80 columns in both languages.
    #[test]
    fn legacy_server_footer_keeps_check_and_update_dimmed() {
        use crate::i18n::msg as m;
        let catalog = Catalog::new();
        for (name, locale) in [("en", Locale::En), ("zh_cn", Locale::ZhCn)] {
            let mut legacy = signatures_app(locale);
            legacy.handle_message(Message::Reply(Reply::SettingsLoaded(Ok(Box::new(settings(
                "flat",
                false,
                Some("https://updates.example.org/"),
                &[],
            ))))));
            let shown = render_text(&legacy, 80, 24);
            insta::assert_snapshot!(format!("signatures_legacy_footer_{name}_80x24"), shown.clone());
            let reason = catalog.plain(locale, &m::palette_reason_legacy_server());
            let footer: String = shown
                .lines()
                .skip_while(|row| !row.starts_with('\u{2514}'))
                .collect::<Vec<_>>()
                .join(" ");
            assert!(footer.contains(&reason), "{reason}: {shown}");
            let tokens: Vec<&str> = footer.split_whitespace().collect();
            assert!(
                tokens.contains(&keys::CHECK) && tokens.contains(&keys::UPDATE),
                "{shown}"
            );
        }
    }
}
