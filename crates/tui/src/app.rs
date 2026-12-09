//! Application state and its update function.
//!
//! State update and rendering are separate: [`App::handle_key`] and
//! [`App::handle_message`] change the state and return an [`Effect`] for the
//! event loop; `widgets::render` is a pure function of the state. Keys are
//! looked up in the action registry (`registry.rs`), so what the footer, Help
//! and the palette show is what the keys do.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, FixedOffset, Utc};
use crossterm::event::{KeyEvent, KeyEventKind};
use prx_sd_sdk::{
    Capabilities, Dashboard, DirConfirmation, Enforcement, Finding, HealthWarning, JobKind, OwnerChangeConfirmation,
    OwnerChangeReason, Privilege, QuarantineEntry, RestoreOptions, RestoreTarget, SdkError, SdkPath, ServiceProof,
    ServiceProofFailure, ServiceState, SettingsPatch,
};

use crate::ExitStatus;
use crate::i18n::sdk::{Localize, error_parts};
use crate::i18n::{Catalog, Locale, Msg, msg};
use crate::input::TextInput;
use crate::keys;
use crate::log::{LogBuffer, LogLevel};
use crate::owner::{Gate, HintContext};
use crate::palette::PaletteState;
use crate::registry::{self, Action, Command};
use crate::requests::{Reply, Request, ScanItem, UpdateItem};
use crate::sanitize::SafeText;
use crate::screen::Screen;
use crate::screens::network::{Change, NetworkScreen};
use crate::screens::quarantine::QuarantineScreen;
use crate::screens::scan::ScanScreen;
use crate::screens::settings::{ChangeLine, SettingsScreen};
use crate::screens::signatures::SignaturesScreen;
use crate::theme::{Theme, Token};

/// What the event loop should do after an update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Nothing changed.
    None,
    /// The state changed; draw a new frame.
    Redraw,
    /// Clear the terminal and draw everything again (`Ctrl-L`).
    Clear,
    /// Restore the terminal and stop the process (`Ctrl-Z`, Unix).
    Suspend,
    /// Fetch the Status screen's data again, then redraw.
    Refresh,
    /// Leave the TUI.
    Quit(ExitStatus),
}

/// Results of background work, sent to the event loop.
#[derive(Debug)]
pub enum Message {
    /// The verified service state.
    Service(Result<ServiceView, SdkError>),
    /// Result of `Sdk::dashboard`.
    Dashboard(Result<Box<Dashboard>, SdkError>),
    /// Result of `Sdk::capabilities`.
    Capabilities(Capabilities),
    /// Owner of the data directory of a service verified for another one,
    /// read off the UI thread within a bound; `None` when the lookup failed
    /// or ran out of time (batch 4g TUI audit F1).
    ServiceDirOwner {
        dir: std::path::PathBuf,
        owner: Option<u32>,
    },
    /// An item of the running scan.
    Scan(ScanItem),
    /// An item of the running signature update.
    Update(UpdateItem),
    /// The result of a one-shot call of a screen.
    Reply(Reply),
}

/// The service state shown in the header and judged by the verdict (plan
/// batch 4g TUI part, "Service view"). Built by `source::service_view`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceView {
    Checking,
    /// No status socket; the PID file says stale or not detected (never
    /// running: that is [`Self::Unverified`]).
    Known(ServiceState),
    /// A root service proved itself through its status socket. Only from
    /// `SystemService::Verified`; the PID file is ignored. The only view
    /// that can count as running.
    Verified(ServiceProof),
    /// No status socket; the PID file names a live process. Same-user code
    /// can write any PID file, so this is never evidence.
    Unverified {
        pid: u32,
    },
    /// The status socket is there but failed a check; `pid` when the PID
    /// file says running.
    Untrusted {
        reason: ServiceProofFailure,
        pid: Option<u32>,
    },
    /// No status socket on this platform; `pid` when the PID file says
    /// running.
    Unsupported {
        pid: Option<u32>,
    },
    /// `Sdk::service_status` failed.
    Failed,
}

impl ServiceView {
    /// The proof of a verified service for this data directory that watches
    /// at least one scope ("good" in the verdict rule), whatever its
    /// enforcement.
    pub const fn good(&self) -> Option<&ServiceProof> {
        match self {
            Self::Verified(proof) if proof.data_dir_matches && proof.watching >= 1 => Some(proof),
            _ => None,
        }
    }

    /// The service's data directory when the service is verified for
    /// another one.
    fn other_data_dir(&self) -> Option<&std::path::Path> {
        match self {
            Self::Verified(proof) if !proof.data_dir_matches => Some(proof.data_dir.as_path()),
            _ => None,
        }
    }
}

/// Severity of a status message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    Info,
    Warning,
    Error,
}

/// A status message: a label and messages joined by the catalogue's joiner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub(crate) kind: StatusKind,
    pub(crate) parts: Vec<Msg>,
}

/// Status messages kept at most (batch 3a audit P2-11).
pub const STATUS_CAPACITY: usize = 64;

/// The status messages: a bounded queue with the status-line policy of the
/// batch 3a UI review (P2-2): the newest error is shown before any warning,
/// `Esc` dismisses the shown message, and when the queue is full the oldest
/// warning (or note) is dropped first, an error only when no warning is
/// left. Every message is also handed to the log (see [`Self::take_unlogged`]).
#[derive(Debug, Clone, Default)]
pub struct StatusQueue {
    items: VecDeque<Status>,
    unlogged: VecDeque<Status>,
}

impl StatusQueue {
    pub(crate) fn push(&mut self, kind: StatusKind, parts: Vec<Msg>) {
        let status = Status { kind, parts };
        if self.items.len() >= STATUS_CAPACITY {
            let drop_at = self.items.iter().position(|s| s.kind != StatusKind::Error).unwrap_or(0);
            self.items.remove(drop_at);
        }
        self.items.push_back(status.clone());
        if self.unlogged.len() >= STATUS_CAPACITY {
            self.unlogged.pop_front();
        }
        self.unlogged.push_back(status);
    }

    fn current_index(&self) -> Option<usize> {
        self.items
            .iter()
            .rposition(|s| s.kind == StatusKind::Error)
            .or_else(|| self.items.len().checked_sub(1))
    }

    /// The message to show: the newest error, else the newest message.
    pub(crate) fn current(&self) -> Option<&Status> {
        self.current_index().and_then(|i| self.items.get(i))
    }

    /// Messages queued besides the shown one.
    pub(crate) fn more(&self) -> usize {
        self.items.len().saturating_sub(1)
    }

    /// Remove the shown message.
    pub(crate) fn dismiss(&mut self) -> bool {
        self.current_index().and_then(|i| self.items.remove(i)).is_some()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.items.len()
    }

    /// Every queued message, oldest first.
    #[cfg(test)]
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Status> {
        self.items.iter()
    }

    /// The messages not yet written to the log.
    pub(crate) fn take_unlogged(&mut self) -> Vec<Status> {
        self.unlogged.drain(..).collect()
    }
}

/// A running job (plan 6.3, "jobs outlive screens"): a scan, a signature
/// update, an ad-block list sync (the Protection screen, batch 4f, adds the
/// session monitor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub(crate) kind: JobKind,
    /// Percent done, when known.
    pub(crate) progress: Option<u8>,
}

/// The screen that owns a job of `kind`.
pub const fn job_screen(kind: JobKind) -> Screen {
    match kind {
        JobKind::SignatureUpdate => Screen::Signatures,
        JobKind::AdblockSync => Screen::Network,
        JobKind::SessionMonitor => Screen::Protection,
        _ => Screen::Scan,
    }
}

/// A modal over the screen.
#[derive(Debug, Clone, Default)]
pub enum Modal {
    #[default]
    None,
    Palette(PaletteState),
    Help {
        offset: usize,
    },
    Confirm(Confirm),
    /// A confirmation of a screen's action (plan 6.6).
    Dialog(Box<Dialog>),
}

/// A confirmation dialog of a screen's action: the same buttons as
/// [`Confirm`], focus on Cancel, `y` confirms, `n` or `Esc` cancels. A dialog
/// can have a text field (`typed`): the word that enables the confirm button
/// of "delete all", the alternate target of a restore. While the field has
/// the keyboard (`field`), every printable key is text; `Tab` cycles through
/// the buttons and the field, and `Esc` or `Enter` leave the field.
#[derive(Debug, Clone)]
pub struct Dialog {
    pub(crate) kind: DialogKind,
    pub(crate) focus: Button,
    pub(crate) typed: Option<TextInput>,
    /// The text field has the keyboard.
    pub(crate) field: bool,
    /// From this time on `y` and `Enter` may confirm (see [`ARM_DELAY`]).
    pub(crate) armed_at: Instant,
    /// First visible line of the body when it does not fit the terminal.
    pub(crate) scroll: usize,
    /// How far the body can scroll, set by the last drawing.
    pub(crate) scroll_max: Arc<AtomicUsize>,
}

/// One step of a restore: the entry, where it goes and what the user has
/// confirmed so far. A refusal that needs another answer opens the next
/// dialog with the options extended by its token.
#[derive(Debug, Clone)]
pub struct RestoreStep {
    pub(crate) entry: Box<QuarantineEntry>,
    pub(crate) target: RestoreTarget,
    pub(crate) options: RestoreOptions,
}

/// The facts of a `NeedsConfirmation { OwnerChange }` refusal.
#[derive(Debug, Clone, Copy)]
pub struct OwnerChange {
    pub(crate) from: Option<u32>,
    pub(crate) to: u32,
    pub(crate) recorded_mode: Option<u32>,
    pub(crate) reason: OwnerChangeReason,
    pub(crate) token: OwnerChangeConfirmation,
}

/// What a [`Dialog`] confirms, with the data it needs.
#[derive(Debug, Clone)]
pub enum DialogKind {
    /// Quarantine the file of the finding in row `row` of the table.
    QuarantineFinding { row: usize, finding: Box<Finding> },
    /// Restore an entry; the dialog's field is the alternate target (empty:
    /// the recorded path). `untrusted_vault`: the vault is not root's, so
    /// the recorded path is not used and a target is required.
    RestoreStart {
        entry: Box<QuarantineEntry>,
        untrusted_vault: bool,
    },
    /// The target exists: replace it?
    RestoreOverwrite { step: RestoreStep, path: SdkPath },
    /// The target directory is owned by root.
    RestoreRootOwned {
        step: RestoreStep,
        dir: SdkPath,
        token: DirConfirmation,
    },
    /// The restored file would change owner.
    RestoreOwnerChange {
        step: RestoreStep,
        dir: SdkPath,
        change: OwnerChange,
    },
    /// Delete one entry for good.
    DeleteOne { entry: Box<QuarantineEntry> },
    /// Delete every entry; the field takes the word `delete`.
    DeleteAll { count: u64, total_size: u64 },
    /// Download and install signatures; `force`: they are installed again
    /// although the local commit is the remote one.
    UpdateConfirm {
        local: Option<String>,
        remote: String,
        force: bool,
    },
    /// Save the settings: what changes, and the patch to send.
    SaveSettings {
        changes: Vec<ChangeLine>,
        patch: Box<SettingsPatch>,
    },
    /// Throw away what was edited in the settings form.
    DiscardSettings,
    /// Turn ad blocking on: the hosts file it writes and the rules of the
    /// lists on disk (plan 6.6).
    AdblockEnable { hosts_file: SdkPath, rules: u64 },
    /// Turn ad blocking off: the hosts file it edits and the rules of the
    /// enabled lists (`None` when the lists were not read).
    AdblockDisable { hosts_file: SdkPath, rules: Option<u64> },
}

/// How long a confirmation dialog ignores `y` and `Enter` after it appears,
/// so that a key typed before it showed cannot answer it (audit MF-2). Long
/// enough for key repeat and type-ahead, short enough not to be noticed.
/// Tests run without it; the guard is tested by setting `armed_at`.
#[cfg(not(test))]
pub const ARM_DELAY: Duration = Duration::from_millis(400);
#[cfg(test)]
pub const ARM_DELAY: Duration = Duration::ZERO;

/// A confirmation dialog (plan 6.6): focus starts on Cancel, `y` confirms,
/// `n` or `Esc` cancels, `Enter` activates the focused button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Confirm {
    pub(crate) kind: ConfirmKind,
    pub(crate) focus: Button,
    /// From this time on `y` and `Enter` may confirm.
    pub(crate) armed_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmKind {
    /// Quit while a job runs; the exit status to use.
    QuitDuringJob(ExitStatus),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Button {
    Cancel,
    Confirm,
}

/// The Status screen's data.
#[derive(Debug, Clone)]
pub enum Load<T> {
    NotLoaded,
    Loading,
    Loaded(T),
    Failed(Vec<Msg>),
}

/// The Status screen.
#[derive(Debug, Clone)]
pub struct StatusScreen {
    /// Why the dashboard is not fetched, if it is not.
    pub(crate) gate: Option<Gate>,
    pub(crate) dashboard: Load<Box<Dashboard>>,
    pub(crate) capabilities: Option<Capabilities>,
    /// Conditions that change what the screen means, shown as health lines
    /// for as long as they hold (batch 3a UI review R2-P1-1 item 3).
    pub(crate) conditions: Vec<Msg>,
    /// Notes that are not problems (the system service's data directory).
    pub(crate) notes: Vec<Msg>,
    /// When the dashboard arrived (ages are computed from it, so drawing
    /// stays a pure function of the state).
    pub(crate) loaded_at: Option<DateTime<Utc>>,
    /// The note that the system service keeps its data in `/etc/prx-sd`;
    /// not shown while the health already names the service's other data
    /// directory.
    pub(crate) system_note: Option<Msg>,
    /// Owner of the data directory of a service verified for another one:
    /// the directory and the result of the last lookup, which the event loop
    /// runs off the UI thread ([`App::owner_lookup_due`]); a failed lookup
    /// (`None`) is tried again at the next service poll.
    pub(crate) service_dir_owner: Option<(std::path::PathBuf, Option<u32>)>,
    /// Offset of local time, for the dates shown.
    pub(crate) utc_offset: FixedOffset,
    pub(crate) offset: usize,
}

impl StatusScreen {
    pub(crate) const fn new(gate: Option<Gate>, utc_offset: FixedOffset) -> Self {
        Self {
            gate,
            dashboard: Load::NotLoaded,
            capabilities: None,
            conditions: Vec::new(),
            notes: Vec::new(),
            system_note: None,
            service_dir_owner: None,
            loaded_at: None,
            utc_offset,
            offset: 0,
        }
    }

    /// The service's other data directory, from the live service view (the
    /// health list draws its service part from it), or from the health while
    /// the first service check is pending.
    pub(crate) fn other_service_dir<'a>(&'a self, service: &'a ServiceView) -> Option<&'a std::path::Path> {
        if *service != ServiceView::Checking {
            return service.other_data_dir();
        }
        match &self.dashboard {
            Load::Loaded(d) => d.health.iter().find_map(|w| match w {
                HealthWarning::ServiceUsesOtherDataDir { data_dir } => Some(data_dir.as_path()),
                _ => None,
            }),
            _ => None,
        }
    }

    /// The owner of `dir`, if [`Self::service_dir_owner`] holds it.
    pub(crate) fn owner_of(&self, dir: &std::path::Path) -> Option<u32> {
        self.service_dir_owner
            .as_ref()
            .filter(|(known, _)| known == dir)
            .and_then(|(_, owner)| *owner)
    }
}

/// The Logs screen.
#[derive(Debug, Clone)]
pub struct LogsView {
    pub(crate) buffer: Arc<LogBuffer>,
    pub(crate) level: LogLevel,
    pub(crate) follow: bool,
    /// Rows scrolled up from the newest record (0 while following).
    pub(crate) offset: usize,
}

impl LogsView {
    pub(crate) const fn new(buffer: Arc<LogBuffer>) -> Self {
        Self {
            buffer,
            level: LogLevel::Info,
            follow: true,
            offset: 0,
        }
    }
}

/// Header data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub(crate) version: SafeText,
    pub(crate) data_dir: SafeText,
    pub(crate) privilege: Privilege,
    pub(crate) service: ServiceView,
}

/// The whole state of the TUI.
#[derive(Debug, Clone)]
pub struct App {
    pub(crate) screen: Screen,
    /// Active locale; changing it re-renders the next frame in that language.
    pub(crate) locale: Locale,
    pub(crate) theme: Theme,
    pub(crate) ascii: bool,
    pub(crate) read_only: bool,
    pub(crate) header: Header,
    pub(crate) status: StatusQueue,
    pub(crate) modal: Modal,
    pub(crate) jobs: Vec<Job>,
    /// The focused job indicator in the header (`Tab`), if any.
    pub(crate) focus: Option<usize>,
    pub(crate) status_screen: StatusScreen,
    pub(crate) scan: ScanScreen,
    pub(crate) quarantine: QuarantineScreen,
    pub(crate) signatures: SignaturesScreen,
    pub(crate) settings: SettingsScreen,
    pub(crate) network: NetworkScreen,
    pub(crate) logs: LogsView,
    /// What permission hints may suggest.
    pub(crate) hint: HintContext,
    /// Calls and jobs the screens asked for; the event loop carries them
    /// out ([`Self::take_requests`]).
    pub(crate) outbox: Vec<Request>,
    /// Dialogs that arrived while another modal or an input had the
    /// keyboard (an SDK follow-up, the update confirmation after a check);
    /// opened one at a time when the keyboard is free (audit MF-2).
    pub(crate) pending_dialogs: VecDeque<Dialog>,
    /// The guard interval of the confirmations ([`ARM_DELAY`]; tests set it).
    pub(crate) arm_delay: Duration,
}

impl App {
    /// Show a status message.
    pub(crate) fn push_status(&mut self, kind: StatusKind, parts: Vec<Msg>) {
        self.status.push(kind, parts);
    }

    /// The status message to show.
    #[cfg(test)]
    pub(crate) fn current_status(&self) -> Option<&Status> {
        self.status.current()
    }

    /// Handle a key press.
    pub(crate) fn handle_key(&mut self, key: KeyEvent, catalog: &Catalog) -> Effect {
        let effect = self.handle_key_now(key, catalog);
        self.with_queued_dialog(effect)
    }

    /// Open the next queued dialog when nothing else has the keyboard.
    fn with_queued_dialog(&mut self, effect: Effect) -> Effect {
        if self.flush_dialogs() && effect == Effect::None {
            Effect::Redraw
        } else {
            effect
        }
    }

    /// Show a dialog that was not asked for by the key just pressed (it
    /// follows an SDK reply): at once only when no modal is open, no input
    /// has the keyboard and none is queued before it; else after them.
    pub(crate) fn offer_dialog(&mut self, dialog: Dialog) {
        self.pending_dialogs.push_back(dialog);
        self.flush_dialogs();
    }

    /// Open the first queued dialog if the keyboard is free; `true` when one
    /// opened. It is armed from the moment it opens.
    pub(crate) fn flush_dialogs(&mut self) -> bool {
        if !matches!(self.modal, Modal::None) || self.input_focused() {
            return false;
        }
        let Some(mut dialog) = self.pending_dialogs.pop_front() else {
            return false;
        };
        dialog.armed_at = Instant::now() + self.arm_delay;
        self.modal = Modal::Dialog(Box::new(dialog));
        true
    }

    fn handle_key_now(&mut self, key: KeyEvent, catalog: &Catalog) -> Effect {
        if key.kind != KeyEventKind::Press {
            return Effect::None;
        }
        let Some(name) = keys::name_of(&key) else {
            return Effect::None;
        };
        // `Ctrl-C` quits at once, whatever is open (plan 6.3).
        if name == keys::QUIT_NOW {
            return Effect::Quit(ExitStatus::Interrupted);
        }
        match self.modal {
            Modal::Palette(_) => return self.palette_key(&name, key, catalog),
            Modal::Help { .. } => return self.help_key(&name),
            Modal::Confirm(_) => return self.confirm_key(&name),
            Modal::Dialog(_) => return self.dialog_key(&name, &key),
            Modal::None => {}
        }
        // A focused text input takes every printable key.
        if let Some(effect) = self.input_key(&name, &key) {
            return effect;
        }
        if let Some(effect) = self.focus_key(&name) {
            return effect;
        }
        if name == keys::ESC && self.screen == Screen::Quarantine && self.quarantine_clear_filter() {
            return Effect::Redraw;
        }
        // On the Settings screen `Esc` discards edits when there are any
        // (after a confirmation), and dismisses the status message otherwise.
        if name == keys::ESC && self.screen == Screen::Settings && !self.settings.dirty() {
            return self.run_command(Command::Dismiss);
        }
        match registry::action_for_key(self.screen, &name) {
            Some(action) => self.invoke(action),
            None => self.scroll_key(&name),
        }
    }

    /// Text pasted outside a text input is ignored; in the palette's filter
    /// it is inserted (never confirming or activating anything).
    pub(crate) fn handle_paste(&mut self, text: &str) -> Effect {
        if matches!(self.modal, Modal::None) && self.input_focused() {
            return self.input_paste(text);
        }
        match &mut self.modal {
            Modal::Palette(state) => {
                state.insert(text);
                Effect::Redraw
            }
            // Only a dialog that asks for a typed word has an input; a
            // pasted `y`, `n` or newline never answers any dialog.
            Modal::Dialog(dialog) => match &mut dialog.typed {
                Some(input) if dialog.field => {
                    let capped = input.insert(text);
                    if capped {
                        self.push_input_capped();
                    }
                    Effect::Redraw
                }
                _ => Effect::None,
            },
            _ => Effect::None,
        }
    }

    /// The status note for text that did not fit an input.
    pub(crate) fn push_input_capped(&mut self) {
        self.push_status(
            StatusKind::Warning,
            vec![msg::common_input_capped(crate::screens::count(crate::input::MAX_CHARS))],
        );
    }

    /// Whether a text input of the current screen has the keyboard.
    const fn input_focused(&self) -> bool {
        match self.screen {
            Screen::Scan => self.scan.editing,
            Screen::Quarantine => self.quarantine.filtering,
            Screen::Settings => self.settings.editing,
            Screen::Network => self.network.editing,
            _ => false,
        }
    }

    /// Keys while a text input has the keyboard; `None` when none has, or
    /// when the key is a global chord the input leaves alone.
    fn input_key(&mut self, name: &str, key: &KeyEvent) -> Option<Effect> {
        match self.screen {
            Screen::Scan if self.scan.editing => self.scan_input_key(name, key),
            Screen::Quarantine if self.quarantine.filtering => self.quarantine_filter_key(name, key),
            Screen::Settings if self.settings.editing => self.settings_input_key(name, key),
            Screen::Network if self.network.editing => self.network_input_key(name, key),
            _ => None,
        }
    }

    fn input_paste(&mut self, text: &str) -> Effect {
        match self.screen {
            Screen::Scan => self.scan_paste(text),
            Screen::Quarantine => self.quarantine_paste(text),
            Screen::Settings => self.settings_paste(text),
            Screen::Network => self.network_paste(text),
            _ => Effect::None,
        }
    }

    /// Run an action: unavailable ones report their reason; destructive ones
    /// ask first while a job runs.
    pub(crate) fn invoke(&mut self, action: &'static Action) -> Effect {
        if let Some(reason) = action.unavailable(self) {
            self.push_status(StatusKind::Warning, vec![(action.title)(), reason]);
            return Effect::Redraw;
        }
        if action.destructive && (!self.jobs.is_empty() || self.settings.dirty()) {
            let status = match action.command {
                Command::QuitNow => ExitStatus::Interrupted,
                _ => ExitStatus::Quit,
            };
            self.modal = Modal::Confirm(Confirm {
                kind: ConfirmKind::QuitDuringJob(status),
                focus: Button::Cancel,
                armed_at: Instant::now() + self.arm_delay,
            });
            return Effect::Redraw;
        }
        self.run_command(action.command)
    }

    fn run_command(&mut self, command: Command) -> Effect {
        match command {
            Command::Go(screen) => self.go(screen),
            Command::Previous => self.go(self.screen.previous()),
            Command::Next => self.go(self.screen.next()),
            Command::Palette => {
                self.modal = Modal::Palette(PaletteState::default());
                Effect::Redraw
            }
            Command::Help => {
                self.modal = Modal::Help { offset: 0 };
                Effect::Redraw
            }
            Command::Quit => Effect::Quit(ExitStatus::Quit),
            Command::QuitNow => Effect::Quit(ExitStatus::Interrupted),
            Command::Redraw => Effect::Clear,
            Command::Suspend => Effect::Suspend,
            Command::Dismiss => {
                if self.status.dismiss() {
                    Effect::Redraw
                } else {
                    Effect::None
                }
            }
            Command::GoToJob(kind) => {
                self.focus = None;
                self.go(job_screen(kind));
                Effect::Redraw
            }
            Command::StatusRefresh => Effect::Refresh,
            Command::ScanStart => self.scan_start(),
            Command::ScanTarget => self.scan_target(),
            Command::ScanRecursive => self.scan_toggle_recursive(),
            Command::ScanReportClean => self.scan_toggle_report_clean(),
            Command::ScanCancel => self.scan_cancel(),
            Command::ScanQuarantine => self.scan_quarantine(),
            Command::ScanDetails => self.scan_toggle_details(),
            Command::ScanErrors => self.scan_toggle_errors(),
            Command::QuarantineRestore => self.quarantine_restore(),
            Command::QuarantineDelete => self.quarantine_delete(),
            Command::QuarantineDeleteAll => self.quarantine_delete_all(),
            Command::QuarantineFilter => self.quarantine_filter(),
            Command::SignaturesCheck => self.signatures_check(),
            Command::SignaturesUpdate => self.signatures_update(),
            Command::SignaturesCancel => self.signatures_cancel(),
            Command::SettingsEdit => self.settings_edit(),
            Command::SettingsSave => self.settings_save(),
            Command::SettingsDiscard => self.settings_discard(),
            Command::SettingsClearKey => self.settings_clear_key(),
            Command::NetworkEnable => self.network_enable(),
            Command::NetworkDisable => self.network_disable(),
            Command::NetworkSync => self.network_sync(),
            Command::NetworkCheck => self.network_check(),
            Command::LogsLevel => {
                self.logs.level = self.logs.level.next();
                self.logs.offset = 0;
                Effect::Redraw
            }
            Command::LogsFollow => {
                self.logs.follow = !self.logs.follow;
                self.logs.offset = 0;
                Effect::Redraw
            }
        }
    }

    fn go(&mut self, screen: Screen) -> Effect {
        if screen == self.screen {
            Effect::None
        } else {
            self.switch_to(screen);
            Effect::Redraw
        }
    }

    /// Show `screen`; a screen that reads from the SDK asks for its data
    /// when it is shown.
    pub(crate) fn switch_to(&mut self, screen: Screen) {
        self.screen = screen;
        self.screen_shown();
    }

    /// The current screen was shown (switched to, or the first screen).
    pub(crate) fn screen_shown(&mut self) {
        match self.screen {
            Screen::Quarantine => self.quarantine_load(),
            Screen::Signatures => self.signatures_shown(),
            Screen::Settings => self.settings_load(),
            Screen::Network => self.network_load(),
            _ => {}
        }
    }

    /// `Tab`/`Shift-Tab` move the focus through the job indicators; `Enter`
    /// on one returns to its job's screen; `Esc` leaves the indicators.
    fn focus_key(&mut self, name: &str) -> Option<Effect> {
        let n = self.jobs.len();
        match (name, self.focus) {
            (keys::TAB, _) if n > 0 => {
                self.focus = match self.focus {
                    None => Some(0),
                    Some(i) if i + 1 < n => Some(i + 1),
                    Some(_) => None,
                };
                Some(Effect::Redraw)
            }
            (keys::SHIFT_TAB, _) if n > 0 => {
                self.focus = match self.focus {
                    None => n.checked_sub(1),
                    Some(0) => None,
                    Some(i) => Some(i - 1),
                };
                Some(Effect::Redraw)
            }
            (keys::ENTER, Some(i)) => {
                let kind = self.jobs.get(i).map(|j| j.kind)?;
                Some(self.run_command(Command::GoToJob(kind)))
            }
            (keys::ESC, Some(_)) => {
                self.focus = None;
                Some(Effect::Redraw)
            }
            _ => None,
        }
    }

    fn help_key(&mut self, name: &str) -> Effect {
        let Modal::Help { offset } = &mut self.modal else {
            return Effect::None;
        };
        match name {
            keys::ESC | keys::HELP | keys::QUIT => {
                self.modal = Modal::None;
                return Effect::Redraw;
            }
            _ => {}
        }
        if scroll(offset, name, false) {
            Effect::Redraw
        } else {
            Effect::None
        }
    }

    fn confirm_key(&mut self, name: &str) -> Effect {
        let Modal::Confirm(confirm) = &mut self.modal else {
            return Effect::None;
        };
        let ConfirmKind::QuitDuringJob(status) = confirm.kind;
        // A key typed before the dialog showed must not answer it.
        if Instant::now() < confirm.armed_at
            && (name == keys::YES || (name == keys::ENTER && confirm.focus == Button::Confirm))
        {
            return Effect::None;
        }
        let toggle = |b: Button| match b {
            Button::Cancel => Button::Confirm,
            Button::Confirm => Button::Cancel,
        };
        match name {
            keys::YES => Effect::Quit(status),
            keys::NO | keys::ESC => {
                self.modal = Modal::None;
                Effect::Redraw
            }
            keys::ENTER => match confirm.focus {
                Button::Confirm => Effect::Quit(status),
                Button::Cancel => {
                    self.modal = Modal::None;
                    Effect::Redraw
                }
            },
            keys::TAB | keys::SHIFT_TAB | "Left" | "Right" | "h" | "l" => {
                confirm.focus = toggle(confirm.focus);
                Effect::Redraw
            }
            _ => Effect::None,
        }
    }

    /// Keys while a screen's confirmation dialog is open: `y` confirms and
    /// `n` or `Esc` cancels, `Enter` activates the focused button, `Tab`
    /// cycles through the buttons and the text field, the arrows and `h` `l`
    /// move between the buttons. While the text field has the keyboard,
    /// printable keys are text, `Esc` or `Enter` leave it (to Cancel) and
    /// nothing confirms or cancels. Any other key does nothing.
    fn dialog_key(&mut self, name: &str, key: &KeyEvent) -> Effect {
        let Modal::Dialog(dialog) = &mut self.modal else {
            return Effect::None;
        };
        if dialog.field
            && let Some(input) = &mut dialog.typed
        {
            let mut capped = false;
            if input.key(key, &mut capped) {
                if capped {
                    self.push_input_capped();
                }
                return Effect::Redraw;
            }
            return match name {
                keys::ESC | keys::ENTER | keys::TAB | keys::SHIFT_TAB => {
                    dialog.field = false;
                    dialog.focus = Button::Cancel;
                    Effect::Redraw
                }
                // The field is one line: these presses scroll a body that does
                // not fit (`j` and `k` are text here).
                keys::UP | keys::DOWN | keys::PAGE_UP | keys::PAGE_DOWN => scroll_dialog(dialog, name),
                _ => Effect::None,
            };
        }
        let has_field = dialog.typed.is_some();
        let enabled = dialog.confirm_enabled();
        let armed = Instant::now() >= dialog.armed_at;
        let confirm = match name {
            keys::YES => true,
            keys::NO | keys::ESC => return self.close_modal(),
            keys::ENTER => match dialog.focus {
                Button::Confirm => true,
                Button::Cancel => return self.close_modal(),
            },
            keys::TAB | keys::SHIFT_TAB => {
                dialog.cycle(has_field, name == keys::SHIFT_TAB);
                return Effect::Redraw;
            }
            "Left" | "Right" | "h" | "l" => {
                dialog.focus = match dialog.focus {
                    Button::Cancel => Button::Confirm,
                    Button::Confirm => Button::Cancel,
                };
                return Effect::Redraw;
            }
            keys::UP | "k" | keys::PAGE_UP | keys::DOWN | "j" | keys::PAGE_DOWN => {
                return scroll_dialog(dialog, name);
            }
            _ => return Effect::None,
        };
        // A key typed before the dialog showed must not answer it.
        if confirm && (!enabled || !armed) {
            return Effect::None;
        }
        match std::mem::take(&mut self.modal) {
            Modal::Dialog(dialog) => self.dialog_confirmed(*dialog),
            other => {
                self.modal = other;
                Effect::None
            }
        }
    }

    fn close_modal(&mut self) -> Effect {
        self.modal = Modal::None;
        Effect::Redraw
    }

    /// Why the action of a dialog cannot run now, if it cannot.
    fn dialog_unavailable(&self, kind: &DialogKind) -> Option<Msg> {
        match kind {
            DialogKind::RestoreStart { .. }
            | DialogKind::RestoreOverwrite { .. }
            | DialogKind::RestoreRootOwned { .. }
            | DialogKind::RestoreOwnerChange { .. }
            | DialogKind::DeleteOne { .. }
            | DialogKind::DeleteAll { .. } => self.quarantine.busy.then(msg::palette_reason_busy),
            DialogKind::UpdateConfirm { .. } => crate::screens::signatures::update_unavailable(self),
            DialogKind::SaveSettings { .. } => self.settings.saving.then(msg::palette_reason_busy),
            DialogKind::AdblockEnable { .. } => crate::screens::network::confirm_unavailable(self, Change::Enable),
            DialogKind::AdblockDisable { .. } => crate::screens::network::confirm_unavailable(self, Change::Disable),
            DialogKind::QuarantineFinding { .. } | DialogKind::DiscardSettings => None,
        }
    }

    /// The user confirmed: carry the action out.
    fn dialog_confirmed(&mut self, dialog: Dialog) -> Effect {
        // A dialog that waited in the queue may find its action taken or
        // blocked meanwhile (another restore, an update running): re-check.
        if let Some(reason) = self.dialog_unavailable(&dialog.kind) {
            self.push_status(StatusKind::Warning, vec![reason]);
            return Effect::Redraw;
        }
        let target_text = dialog.typed.as_ref().map(|input| input.text().to_string());
        match dialog.kind {
            DialogKind::QuarantineFinding { row, finding } => self.scan_quarantine_confirmed(row, finding),
            DialogKind::RestoreStart { entry, .. } => self.restore_confirmed(entry, target_text.as_deref()),
            DialogKind::RestoreOverwrite { mut step, .. } => {
                step.options = step.options.overwrite(true);
                self.restore_again(step)
            }
            DialogKind::RestoreRootOwned { mut step, token, .. } => {
                step.options = step.options.confirm_root_owned_directory(token);
                self.restore_again(step)
            }
            DialogKind::RestoreOwnerChange { mut step, change, .. } => {
                step.options = step.options.confirm_owner_change(change.token);
                self.restore_again(step)
            }
            DialogKind::DeleteOne { entry } => self.delete_confirmed(entry),
            DialogKind::DeleteAll { .. } => self.delete_all_confirmed(),
            DialogKind::UpdateConfirm { force, .. } => self.signatures_update_confirmed(force),
            DialogKind::SaveSettings { patch, .. } => self.settings_save_confirmed(patch),
            DialogKind::DiscardSettings => self.settings_discard_confirmed(),
            DialogKind::AdblockEnable { .. } => self.network_start(Change::Enable),
            DialogKind::AdblockDisable { .. } => self.network_start(Change::Disable),
        }
    }

    /// Movement keys on the screens with a scrolling body.
    fn scroll_key(&mut self, name: &str) -> Effect {
        let moved = match self.screen {
            Screen::Scan => self.scan_scroll(name),
            Screen::Quarantine => self.quarantine_scroll(name),
            Screen::Settings => self.settings_scroll(name),
            Screen::Status => scroll(&mut self.status_screen.offset, name, false),
            Screen::Network => scroll(&mut self.network.offset, name, false),
            Screen::Logs => {
                let moved = scroll(&mut self.logs.offset, name, true);
                if moved {
                    self.logs.follow = self.logs.offset == 0;
                }
                moved
            }
            _ => false,
        };
        if moved { Effect::Redraw } else { Effect::None }
    }

    /// Handle the result of background work.
    pub(crate) fn handle_message(&mut self, message: Message) -> Effect {
        let effect = self.handle_message_now(message);
        self.with_queued_dialog(effect)
    }

    fn handle_message_now(&mut self, message: Message) -> Effect {
        match message {
            Message::Service(Ok(view)) => {
                if self.header.service == view {
                    return Effect::None;
                }
                self.header.service = view;
            }
            Message::Service(Err(err)) => {
                tracing::warn!(error = %err, "service status failed");
                let first_failure = self.header.service != ServiceView::Failed;
                self.header.service = ServiceView::Failed;
                if !first_failure {
                    return Effect::None;
                }
                let parts = error_parts(&err, &self.hint);
                self.push_status(StatusKind::Error, parts);
            }
            Message::Dashboard(Ok(dashboard)) => {
                self.status_screen.dashboard = Load::Loaded(dashboard);
                self.status_screen.loaded_at = Some(Utc::now());
            }
            Message::Dashboard(Err(err)) => {
                tracing::warn!(error = %err, "dashboard failed");
                let parts = error_parts(&err, &self.hint);
                self.status_screen.dashboard = Load::Failed(parts.clone());
                self.push_status(StatusKind::Error, parts);
            }
            Message::Capabilities(capabilities) => {
                if self.status_screen.capabilities.as_ref() == Some(&capabilities) {
                    return Effect::None;
                }
                self.status_screen.capabilities = Some(capabilities);
            }
            Message::Scan(item) => return self.handle_scan_item(item),
            Message::Update(item) => return self.handle_update_item(item),
            Message::Reply(reply) => return self.handle_reply(reply),
            Message::ServiceDirOwner { dir, owner } => {
                // A result for a directory the screen no longer names is
                // stale.
                if self.status_screen.other_service_dir(&self.header.service) != Some(dir.as_path()) {
                    return Effect::None;
                }
                let known = Some((dir, owner));
                if self.status_screen.service_dir_owner == known {
                    return Effect::None;
                }
                self.status_screen.service_dir_owner = known;
                return Effect::Redraw;
            }
        }
        self.forget_stale_service_dir_owner();
        Effect::Redraw
    }

    /// Forget the owner once the screen no longer names that directory.
    fn forget_stale_service_dir_owner(&mut self) {
        let current = self.status_screen.other_service_dir(&self.header.service);
        if self
            .status_screen
            .service_dir_owner
            .as_ref()
            .is_some_and(|(known, _)| current != Some(known.as_path()))
        {
            self.status_screen.service_dir_owner = None;
        }
    }

    /// The directory whose owner the event loop should look up: the
    /// service's other data directory while its owner is not known, also
    /// after a failed lookup (which is not kept as an answer).
    pub(crate) fn owner_lookup_due(&self) -> Option<std::path::PathBuf> {
        let dir = self.status_screen.other_service_dir(&self.header.service)?;
        let known = self
            .status_screen
            .service_dir_owner
            .as_ref()
            .is_some_and(|(known, owner)| known == dir && owner.is_some());
        (!known).then(|| dir.to_path_buf())
    }

    /// The header's service text and its style (P3-1: warning style when the
    /// service is not running, not verified, or does not block). For a
    /// verified service the first that applies: another data directory,
    /// watching nothing, then its protection mode.
    pub(crate) fn service_msg(&self) -> (Msg, Token) {
        let warn = |m: Msg| (m, Token::Warning);
        match &self.header.service {
            ServiceView::Checking => (msg::common_header_service_checking(), Token::Text),
            ServiceView::Verified(proof) => {
                let pid = u64::from(proof.pid);
                if !proof.data_dir_matches {
                    warn(msg::common_header_service_other_data_dir(pid))
                } else if proof.watching == 0 {
                    warn(msg::common_header_service_watches_nothing(pid))
                } else {
                    match proof.enforcement {
                        Enforcement::Blocking => (msg::common_header_service_blocking(pid), Token::Text),
                        Enforcement::DetectOnly => warn(msg::common_header_service_detect_only(pid)),
                        _ => warn(msg::common_header_service_enforcement_unknown(pid)),
                    }
                }
            }
            ServiceView::Known(state) => warn(state.msg()),
            ServiceView::Unverified { pid }
            | ServiceView::Untrusted { pid: Some(pid), .. }
            | ServiceView::Unsupported { pid: Some(pid) } => {
                warn(msg::common_header_service_unverified(u64::from(*pid)))
            }
            ServiceView::Untrusted { pid: None, .. } => warn(msg::common_header_service_not_verified()),
            ServiceView::Unsupported { pid: None } => warn(msg::common_header_service_unsupported()),
            ServiceView::Failed => warn(msg::common_header_service_unknown()),
        }
    }
}

/// Scroll a dialog body that does not fit; stops at its ends.
fn scroll_dialog(dialog: &mut Dialog, name: &str) -> Effect {
    let step = if name == keys::PAGE_UP || name == keys::PAGE_DOWN {
        5
    } else {
        1
    };
    let max = dialog.scroll_max.load(Ordering::Relaxed);
    let before = dialog.scroll;
    dialog.scroll = if matches!(name, keys::UP | "k" | keys::PAGE_UP) {
        before.saturating_sub(step)
    } else {
        before.saturating_add(step).min(max)
    };
    if dialog.scroll == before {
        Effect::None
    } else {
        Effect::Redraw
    }
}

impl Dialog {
    /// The word that enables the confirm button of "delete all".
    pub(crate) const DELETE_WORD: &'static str = "delete";

    /// A dialog with focus on Cancel and no text field.
    pub(crate) fn new(kind: DialogKind) -> Self {
        Self {
            kind,
            focus: Button::Cancel,
            typed: None,
            field: false,
            armed_at: Instant::now() + ARM_DELAY,
            scroll: 0,
            scroll_max: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// A dialog with a text field; `field`: it starts with the keyboard.
    pub(crate) fn with_field(kind: DialogKind, field: bool) -> Self {
        Self {
            kind,
            focus: Button::Cancel,
            typed: Some(TextInput::new(crate::input::MAX_CHARS)),
            field,
            armed_at: Instant::now() + ARM_DELAY,
            scroll: 0,
            scroll_max: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// The text of the field.
    pub(crate) fn typed_text(&self) -> &str {
        self.typed.as_ref().map_or("", TextInput::text)
    }

    /// Whether the confirm button may be activated: "delete all" needs the
    /// word, a restore from an untrusted vault needs a target.
    pub(crate) fn confirm_enabled(&self) -> bool {
        match &self.kind {
            DialogKind::DeleteAll { .. } => self.typed_text() == Self::DELETE_WORD,
            DialogKind::RestoreStart {
                untrusted_vault: true, ..
            } => !self.typed_text().trim().is_empty(),
            _ => true,
        }
    }

    /// `Tab`: Cancel, Confirm, then the field (when there is one), round.
    fn cycle(&mut self, has_field: bool, back: bool) {
        let order: &[Option<Button>] = if has_field {
            &[None, Some(Button::Cancel), Some(Button::Confirm)]
        } else {
            &[Some(Button::Cancel), Some(Button::Confirm)]
        };
        let at = if self.field {
            order.iter().position(Option::is_none)
        } else {
            order.iter().position(|b| *b == Some(self.focus))
        }
        .unwrap_or(0);
        let next = if back {
            at.checked_sub(1).unwrap_or(order.len() - 1)
        } else {
            (at + 1) % order.len()
        };
        match order.get(next).copied().flatten() {
            Some(button) => {
                self.focus = button;
                self.field = false;
            }
            None => self.field = true,
        }
    }
}

impl App {
    /// Take the calls and jobs the screens asked for since the last call.
    pub(crate) fn take_requests(&mut self) -> Vec<Request> {
        std::mem::take(&mut self.outbox)
    }

    /// A tick of the event loop: what shows elapsed time moves on.
    pub(crate) fn on_tick(&mut self, now: Instant) -> Effect {
        let effect = self.scan_tick(now);
        self.with_queued_dialog(effect)
    }

    /// Ask every running job to stop (the TUI is ending).
    pub(crate) fn cancel_jobs(&self) {
        self.scan_cancel_on_exit();
        self.signatures_cancel_on_exit();
    }

    /// Show a running job of `kind` in the header, with its progress.
    pub(crate) fn set_job(&mut self, kind: JobKind, progress: Option<u8>) {
        match self.jobs.iter_mut().find(|j| j.kind == kind) {
            Some(job) => job.progress = progress,
            None => self.jobs.push(Job { kind, progress }),
        }
    }

    /// A job of `kind` ended.
    pub(crate) fn end_job(&mut self, kind: JobKind) {
        self.jobs.retain(|j| j.kind != kind);
        if self.focus.is_some_and(|i| i >= self.jobs.len()) {
            self.focus = None;
        }
    }
}

/// Apply a movement key to a scroll offset; `true` when it changed.
/// `from_bottom`: the offset counts rows up from the end (the Logs screen),
/// so "up" increases it.
pub fn scroll(offset: &mut usize, name: &str, from_bottom: bool) -> bool {
    const PAGE: usize = 10;
    let before = *offset;
    let back: fn(usize, usize) -> usize = usize::saturating_sub;
    let forward: fn(usize, usize) -> usize = usize::saturating_add;
    let (up, down) = if from_bottom { (forward, back) } else { (back, forward) };
    *offset = match name {
        keys::UP | "k" => up(*offset, 1),
        keys::DOWN | "j" => down(*offset, 1),
        keys::PAGE_UP => up(*offset, PAGE),
        keys::PAGE_DOWN => down(*offset, PAGE),
        keys::HOME | "g" => {
            if from_bottom {
                usize::MAX / 2
            } else {
                0
            }
        }
        keys::END | "G" => {
            if from_bottom {
                0
            } else {
                usize::MAX / 2
            }
        }
        _ => *offset,
    };
    *offset != before
}

#[cfg(test)]
pub mod tests {
    use std::path::Path;

    use crossterm::event::{KeyCode, KeyModifiers};

    use super::*;
    use crate::theme::{ColorDepth, ThemeName};

    /// A fixed app for tests and snapshots (no version or host data).
    pub fn fixture(locale: Locale, theme: Theme) -> App {
        let data_dir = SafeText::from_path(Path::new("/home/user/.prx-sd"));
        App {
            screen: Screen::Status,
            locale,
            theme,
            ascii: false,
            read_only: false,
            header: Header {
                version: SafeText::new("9.9.9"),
                data_dir,
                privilege: Privilege::User { uid: 1000 },
                service: ServiceView::Known(ServiceState::NotDetected),
            },
            status: StatusQueue::default(),
            modal: Modal::None,
            jobs: Vec::new(),
            focus: None,
            status_screen: StatusScreen::new(None, FixedOffset::east_opt(0).unwrap()),
            scan: ScanScreen::new(&[]).0,
            quarantine: QuarantineScreen::new(FixedOffset::east_opt(0).unwrap()),
            signatures: SignaturesScreen::new(FixedOffset::east_opt(0).unwrap()),
            settings: SettingsScreen::new(),
            network: NetworkScreen::new(FixedOffset::east_opt(0).unwrap()),
            logs: LogsView::new(LogBuffer::new(crate::log::CAPACITY)),
            hint: HintContext {
                data_dir: "/home/user/.prx-sd".into(),
                owner: Some(1000),
            },
            outbox: Vec::new(),
            pending_dialogs: VecDeque::new(),
            arm_delay: ARM_DELAY,
        }
    }

    pub fn sublime() -> Theme {
        Theme::new(ThemeName::Sublime, ColorDepth::TrueColor, false)
    }

    /// The proof of a verified service, PID 4242 on fanotify, from JSON
    /// (the SDK type is non-exhaustive): for this data directory when
    /// `matches`, else for `/etc/prx-sd`; `enforcement` and `reason` as on
    /// the wire (`reason` only with `detect_only`).
    pub fn proof(matches: bool, watching: u32, enforcement: &str, reason: Option<&str>) -> ServiceProof {
        let data_dir = if matches { "/home/user/.prx-sd" } else { "/etc/prx-sd" };
        serde_json::from_value(serde_json::json!({
            "pid": 4242,
            "started_at": "2026-12-04T08:00:00Z",
            "version": "0.2.3",
            "data_dir": data_dir,
            "data_dir_matches": matches,
            "watching": watching,
            "backend": "fanotify",
            "enforcement": enforcement,
            "detect_only_reason": reason,
        }))
        .unwrap()
    }

    /// [`proof`] as the service view.
    pub fn verified(matches: bool, watching: u32, enforcement: &str, reason: Option<&str>) -> ServiceView {
        ServiceView::Verified(proof(matches, watching, enforcement, reason))
    }

    /// Row V1 of the plan's matrix: verified, this data directory, two
    /// scopes, blocking. Only the test fakes build it in this version.
    pub fn blocking_service() -> ServiceView {
        verified(true, 2, "blocking", None)
    }

    pub fn press(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    pub fn ctrl(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }

    pub fn ch(c: char) -> KeyEvent {
        press(KeyCode::Char(c))
    }

    #[test]
    fn keys_switch_screens_and_quit() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        let key = |app: &mut App, k| app.handle_key(k, &catalog);
        assert_eq!(key(&mut app, ch('3')), Effect::Redraw);
        assert_eq!(app.screen, Screen::Quarantine);
        assert_eq!(key(&mut app, ch('3')), Effect::None);
        assert_eq!(key(&mut app, ch(']')), Effect::Redraw);
        assert_eq!(app.screen, Screen::Protection);
        key(&mut app, ch('8'));
        key(&mut app, ch(']'));
        assert_eq!(app.screen, Screen::Status);
        key(&mut app, ch('['));
        assert_eq!(app.screen, Screen::Logs);
        // Aliases of a Chinese input method.
        key(&mut app, ch('\u{3011}'));
        assert_eq!(app.screen, Screen::Status);
        key(&mut app, ch('\u{3010}'));
        assert_eq!(app.screen, Screen::Logs);
        key(&mut app, ch('\u{ff12}'));
        assert_eq!(app.screen, Screen::Scan);
        assert_eq!(key(&mut app, ch('9')), Effect::None);
        assert_eq!(key(&mut app, ch('q')), Effect::Quit(ExitStatus::Quit));
        assert_eq!(key(&mut app, ctrl('c')), Effect::Quit(ExitStatus::Interrupted));
        assert_eq!(key(&mut app, ctrl('l')), Effect::Clear);
        assert_eq!(key(&mut app, ctrl('q')), Effect::None);
        #[cfg(unix)]
        assert_eq!(key(&mut app, ctrl('z')), Effect::Suspend);
        let mut release = ch('q');
        release.kind = KeyEventKind::Release;
        assert_eq!(key(&mut app, release), Effect::None);
    }

    #[test]
    fn service_messages_update_header_and_status_once() {
        let mut app = fixture(Locale::En, sublime());
        app.header.service = ServiceView::Checking;
        let running = blocking_service();
        assert_eq!(
            app.handle_message(Message::Service(Ok(running.clone()))),
            Effect::Redraw
        );
        assert_eq!(app.handle_message(Message::Service(Ok(running))), Effect::None);
        let err = || SdkError::Cancelled;
        assert_eq!(app.handle_message(Message::Service(Err(err()))), Effect::Redraw);
        assert_eq!(app.handle_message(Message::Service(Err(err()))), Effect::None);
        assert_eq!(app.status.len(), 1);
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Error));
        assert_eq!(app.service_msg().0, msg::common_header_service_unknown());
        assert_eq!(app.service_msg().1, Token::Warning);
    }

    /// A service that fails and recovers again and again adds a message per
    /// failure; the queue stays bounded and keeps the errors (batch 3a
    /// audit P2-11).
    #[test]
    fn status_list_is_bounded_under_flapping_service() {
        let mut app = fixture(Locale::En, sublime());
        app.push_status(StatusKind::Warning, vec![msg::common_badge_read_only()]);
        for i in 0..10_000u32 {
            let mut proof = proof(true, 1, "detect_only", Some("block_off"));
            proof.pid = i;
            app.handle_message(Message::Service(Ok(ServiceView::Verified(proof))));
            app.handle_message(Message::Service(Err(SdkError::Cancelled)));
        }
        assert_eq!(app.status.len(), STATUS_CAPACITY);
        assert_eq!(app.status.more(), STATUS_CAPACITY - 1);
        // The warning was dropped first; only errors remain.
        assert!(app.status.items.iter().all(|s| s.kind == StatusKind::Error));
        // The log hand-off is bounded too.
        assert!(app.status.take_unlogged().len() <= STATUS_CAPACITY);
        assert_eq!(app.status.take_unlogged(), []);

        // An old error outlives a flood of newer warnings: warnings are
        // dropped first, an error only when no warning is left.
        let mut app = fixture(Locale::En, sublime());
        app.push_status(StatusKind::Error, vec![msg::errors_error_code_io()]);
        for _ in 0..10_000 {
            app.push_status(StatusKind::Warning, vec![msg::common_badge_read_only()]);
        }
        assert_eq!(app.status.len(), STATUS_CAPACITY);
        assert_eq!(app.status.current().map(|s| s.kind), Some(StatusKind::Error));
    }

    /// The status-line policy (batch 3a UI review P2-2): an error is never
    /// hidden by a later warning, `Esc` dismisses the shown message, and the
    /// rest come forward.
    #[test]
    fn status_line_shows_errors_first_and_esc_dismisses() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        app.push_status(StatusKind::Warning, vec![msg::common_badge_read_only()]);
        app.push_status(StatusKind::Error, vec![msg::errors_error_code_io()]);
        app.push_status(StatusKind::Warning, vec![msg::errors_error_code_busy()]);
        assert_eq!(app.status.current().map(|s| s.kind), Some(StatusKind::Error));
        assert_eq!(app.status.more(), 2);
        assert_eq!(app.handle_key(press(KeyCode::Esc), &catalog), Effect::Redraw);
        assert_eq!(
            app.status.current().map(|s| s.parts.clone()),
            Some(vec![msg::errors_error_code_busy()])
        );
        app.handle_key(press(KeyCode::Esc), &catalog);
        app.handle_key(press(KeyCode::Esc), &catalog);
        assert!(app.status.current().is_none());
        // Nothing to dismiss: the unavailable action says why.
        app.handle_key(press(KeyCode::Esc), &catalog);
        assert_eq!(app.status.current().map(|s| s.kind), Some(StatusKind::Warning));
    }

    /// `q` while a job runs asks first, focused on Cancel; `n`, `Esc` and
    /// `Enter` on Cancel keep the TUI running; `y` quits (plan 6.6).
    #[test]
    fn quit_confirms_when_job_running() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        assert_eq!(app.handle_key(ch('q'), &catalog), Effect::Quit(ExitStatus::Quit));
        app.jobs.push(Job {
            kind: JobKind::Scan,
            progress: Some(42),
        });
        for cancel in [ch('n'), press(KeyCode::Esc), press(KeyCode::Enter)] {
            assert_eq!(app.handle_key(ch('q'), &catalog), Effect::Redraw);
            let Modal::Confirm(confirm) = app.modal else {
                panic!("no confirmation: {:?}", app.modal);
            };
            assert_eq!(confirm.focus, Button::Cancel);
            // Other keys do nothing, not even screen switches.
            assert_eq!(app.handle_key(ch('3'), &catalog), Effect::None);
            assert_eq!(app.handle_paste("y"), Effect::None);
            assert_eq!(app.handle_key(cancel, &catalog), Effect::Redraw);
            assert!(matches!(app.modal, Modal::None));
            assert_eq!(app.screen, Screen::Status);
        }
        app.handle_key(ch('q'), &catalog);
        assert_eq!(app.handle_key(ch('y'), &catalog), Effect::Quit(ExitStatus::Quit));
        // Enter on the focused confirm button.
        app.modal = Modal::None;
        app.handle_key(ch('q'), &catalog);
        app.handle_key(press(KeyCode::Tab), &catalog);
        assert_eq!(
            app.handle_key(press(KeyCode::Enter), &catalog),
            Effect::Quit(ExitStatus::Quit)
        );
        // Ctrl-C still quits at once.
        app.modal = Modal::None;
        app.handle_key(ch('q'), &catalog);
        assert_eq!(
            app.handle_key(ctrl('c'), &catalog),
            Effect::Quit(ExitStatus::Interrupted)
        );
    }

    /// The job indicator: `Tab` focuses it, `Enter` returns to the job's
    /// screen; the palette's "Go to running scan" does the same (plan 6.3).
    #[test]
    fn job_indicator_returns_to_running_job() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        // Without jobs, Tab does nothing and the palette entry is unavailable.
        assert_eq!(app.handle_key(press(KeyCode::Tab), &catalog), Effect::None);
        let go_scan = registry::action_for_command(Command::GoToJob(JobKind::Scan)).unwrap();
        assert!(go_scan.unavailable(&app).is_some());

        app.jobs.push(Job {
            kind: JobKind::Scan,
            progress: Some(10),
        });
        app.jobs.push(Job {
            kind: JobKind::SignatureUpdate,
            progress: None,
        });
        app.screen = Screen::Logs;
        app.handle_key(press(KeyCode::Tab), &catalog);
        assert_eq!(app.focus, Some(0));
        app.handle_key(press(KeyCode::Tab), &catalog);
        assert_eq!(app.focus, Some(1));
        assert_eq!(app.handle_key(press(KeyCode::Enter), &catalog), Effect::Redraw);
        assert_eq!(app.screen, Screen::Signatures);
        assert_eq!(app.focus, None);

        app.screen = Screen::Logs;
        assert!(go_scan.unavailable(&app).is_none());
        app.invoke(go_scan);
        assert_eq!(app.screen, Screen::Scan);
        // Shift-Tab goes backwards and Esc leaves the indicators.
        app.handle_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT), &catalog);
        assert_eq!(app.focus, Some(1));
        app.handle_key(press(KeyCode::Esc), &catalog);
        assert_eq!(app.focus, None);
    }

    /// The header for every service view (batch 4g TUI part, "What the
    /// screen renders"): for a verified service the first that applies of
    /// other data directory, watching nothing and the protection mode; only
    /// blocking is drawn in the plain text style.
    #[test]
    fn header_service_text_for_every_view() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        let cases = [
            (blocking_service(), "Service: blocking (PID 4242)", Token::Text),
            (
                verified(true, 2, "detect_only", Some("block_off")),
                "Service: detect only (PID 4242)",
                Token::Warning,
            ),
            (
                verified(true, 2, "unknown", None),
                "Service: blocking not reported (PID 4242)",
                Token::Warning,
            ),
            (
                verified(true, 0, "blocking", None),
                "Service: watching nothing (PID 4242)",
                Token::Warning,
            ),
            (
                verified(false, 0, "blocking", None),
                "Service: other data directory (PID 4242)",
                Token::Warning,
            ),
            (
                ServiceView::Untrusted {
                    reason: ServiceProofFailure::Stalled,
                    pid: Some(9),
                },
                "Service: not verified (PID 9)",
                Token::Warning,
            ),
            (
                ServiceView::Untrusted {
                    reason: ServiceProofFailure::Stalled,
                    pid: None,
                },
                "Service: not verified",
                Token::Warning,
            ),
            (
                ServiceView::Unsupported { pid: Some(9) },
                "Service: not verified (PID 9)",
                Token::Warning,
            ),
            (
                ServiceView::Unsupported { pid: None },
                "Service: cannot be verified",
                Token::Warning,
            ),
            (
                ServiceView::Unverified { pid: 9 },
                "Service: not verified (PID 9)",
                Token::Warning,
            ),
            (
                ServiceView::Known(ServiceState::NotDetected),
                "Service: not running",
                Token::Warning,
            ),
            (ServiceView::Checking, "Service: checking…", Token::Text),
            (ServiceView::Failed, "Service: unknown", Token::Warning),
        ];
        for (view, text, token) in cases {
            app.header.service = view.clone();
            let (m, t) = app.service_msg();
            assert_eq!(catalog.plain(Locale::En, &m), text, "{view:?}");
            assert_eq!(t, token, "{view:?}");
        }
    }

    /// The owner of a service's other data directory comes from a lookup
    /// the event loop runs (batch 4g TUI audit F1): the app itself reads
    /// nothing, a failed lookup leaves the lookup due (tried again at the
    /// next poll), a result for another directory is ignored, and the owner
    /// is forgotten when the service no longer uses another directory.
    #[test]
    fn service_dir_owner_lookup_retries_after_failure() {
        let dir = Path::new("/srv/other");
        let mut app = fixture(Locale::En, sublime());
        assert_eq!(app.owner_lookup_due(), None);
        let mut p = proof(false, 1, "blocking", None);
        p.data_dir = prx_sd_sdk::SdkPath::from(dir);
        app.handle_message(Message::Service(Ok(ServiceView::Verified(p))));
        assert_eq!(app.status_screen.owner_of(dir), None, "looked up on the UI thread");
        assert_eq!(app.owner_lookup_due().as_deref(), Some(dir));
        let failed = Message::ServiceDirOwner {
            dir: dir.to_path_buf(),
            owner: None,
        };
        assert_eq!(app.handle_message(failed), Effect::Redraw);
        assert_eq!(app.status_screen.owner_of(dir), None);
        assert_eq!(app.owner_lookup_due().as_deref(), Some(dir), "failure cached");
        let stale = Message::ServiceDirOwner {
            dir: "/elsewhere".into(),
            owner: Some(0),
        };
        assert_eq!(app.handle_message(stale), Effect::None);
        assert_eq!(app.status_screen.owner_of(Path::new("/elsewhere")), None);
        let found = || Message::ServiceDirOwner {
            dir: dir.to_path_buf(),
            owner: Some(0),
        };
        assert_eq!(app.handle_message(found()), Effect::Redraw);
        assert_eq!(app.handle_message(found()), Effect::None);
        assert_eq!(app.status_screen.owner_of(dir), Some(0));
        assert_eq!(app.owner_lookup_due(), None);
        app.handle_message(Message::Service(Ok(blocking_service())));
        assert_eq!(app.status_screen.service_dir_owner, None);
        assert_eq!(app.owner_lookup_due(), None);
    }

    #[test]
    fn logs_keys_filter_follow_and_scroll() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        app.screen = Screen::Logs;
        app.handle_key(ch('l'), &catalog);
        assert_eq!(app.logs.level, LogLevel::Warn);
        app.handle_key(press(KeyCode::Up), &catalog);
        assert_eq!(app.logs.offset, 1);
        assert!(!app.logs.follow);
        app.handle_key(ch('G'), &catalog);
        assert_eq!(app.logs.offset, 0);
        assert!(app.logs.follow);
        app.handle_key(ch('f'), &catalog);
        assert!(!app.logs.follow);
        // `r` belongs to the Status screen only.
        assert_eq!(app.handle_key(ch('r'), &catalog), Effect::None);
        app.screen = Screen::Status;
        assert_eq!(app.handle_key(ch('r'), &catalog), Effect::Refresh);
    }
}
