//! Screen 7, Settings (plan 6.2 and 6.6).
//!
//! A form for the scan settings and
//! `update_server_url`, with inline validation against the SDK's limits (the
//! SDK's `InvalidInput` stays the backstop), the `VirusTotal` key shown only
//! as "set" or "not set" and replaced through a masked input or cleared,
//! a note when `config.json` keeps its settings in the nested or the mixed
//! layout, saved with `s` after a confirmation that lists what changes (the
//! key as "changed" only), and discarded with `Esc` (after a confirmation
//! when something was edited).
//!
//! The key never reaches a buffer, a log record or a debug print: its input
//! draws mask characters and has a redacted `Debug`, the staged key is the
//! SDK's `SecretUpdate` (redacted `Debug`), and nothing here logs a patch.
//!
//! Not in this batch: the "Display" group (theme, language, transparent
//! background), which saves `tui.json` and waits for the atomic write helper
//! of `prx-sd-safefs` (batch 1e-4).

use prx_sd_sdk::{
    ConfigLayout, SdkError, SecretUpdate, Settings, SettingsApplyReceipt, SettingsApplyState, SettingsPatch,
};
use ratatui::Frame;
use ratatui::layout::Rect;

use crate::app::{App, Dialog, DialogKind, Effect, Load, Modal, StatusKind};
use crate::i18n::render::{Painted, Painter, Run};
use crate::i18n::sdk::{Localize, error_parts};
use crate::i18n::{Msg, msg};
use crate::input::TextInput;
use crate::keys;
use crate::requests::{Call, Reply, Request};
use crate::sanitize::SafeText;
use crate::screens::count;
use crate::theme::Token;
use crate::wrap::wrap;

const KIB: u64 = 1024;
const GIB: u64 = 1024 * 1024 * 1024;
/// The SDK's limits (`crates/sdk/src/settings.rs`); the form checks them so
/// that its messages are translated.
const FILE_SIZE: (u64, u64) = (KIB, 4 * GIB);
const THREADS: (u64, u64) = (1, 1024);
const TIMEOUT_MS: (u64, u64) = (100, 600_000);
const HEURISTIC: (u64, u64) = (0, 100);
const ARCHIVE_DEPTH: (u64, u64) = (0, 16);
const MAX_EXCLUDES: usize = 1_000;
const MAX_EXCLUDE_LEN: usize = 4_096;
const MAX_URL_LEN: usize = 2_048;
const MAX_KEY_LEN: usize = 256;
/// Characters of a number field.
const NUMBER_CHARS: usize = 20;
/// Width of the value column.
const VALUE_WIDTH: usize = 30;

/// A row of the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    MaxFileSize,
    ScanThreads,
    Timeout,
    Heuristic,
    ScanArchives,
    ArchiveDepth,
    ExcludePaths,
    UpdateUrl,
    VtKey,
}

impl Field {
    /// The rows, top to bottom.
    pub const ALL: [Self; 9] = [
        Self::MaxFileSize,
        Self::ScanThreads,
        Self::Timeout,
        Self::Heuristic,
        Self::ScanArchives,
        Self::ArchiveDepth,
        Self::ExcludePaths,
        Self::UpdateUrl,
        Self::VtKey,
    ];

    pub const fn label(self) -> Msg {
        match self {
            Self::MaxFileSize => msg::settings_field_max_file_size(),
            Self::ScanThreads => msg::settings_field_scan_threads(),
            Self::Timeout => msg::settings_field_timeout(),
            Self::Heuristic => msg::settings_field_heuristic(),
            Self::ScanArchives => msg::settings_field_scan_archives(),
            Self::ArchiveDepth => msg::settings_field_archive_depth(),
            Self::ExcludePaths => msg::settings_field_exclude_paths(),
            Self::UpdateUrl => msg::settings_field_update_url(),
            Self::VtKey => msg::settings_field_vt_key(),
        }
    }

    /// What the field accepts, for the hint column.
    fn limits(self) -> Option<Msg> {
        let range = |(min, max): (u64, u64)| Some(msg::settings_limits_range(min, max));
        match self {
            Self::MaxFileSize => Some(msg::settings_limits_file_size()),
            Self::ScanThreads => range(THREADS),
            Self::Timeout => range(TIMEOUT_MS),
            Self::Heuristic => range(HEURISTIC),
            Self::ArchiveDepth => range(ARCHIVE_DEPTH),
            Self::ExcludePaths => Some(msg::settings_limits_excludes(&SafeText::new(&separator().to_string()))),
            Self::UpdateUrl => Some(msg::settings_limits_url()),
            Self::VtKey => Some(msg::settings_limits_key(&SafeText::new(keys::CLEAR_KEY))),
            Self::ScanArchives => None,
        }
    }
}

/// The separator of the exclusion list in its input (the platform's path
/// list separator).
const fn separator() -> char {
    if cfg!(windows) { ';' } else { ':' }
}

/// Why a field's text is not acceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    NotANumber,
    OutOfRange { min: u64, max: u64 },
    TooManyExcludes,
    ExcludeEmpty,
    ExcludeTooLong,
    UrlScheme,
    UrlTooLong,
    UrlUserInfo,
    UrlNoHost,
}

impl Problem {
    fn msg(self) -> Msg {
        match self {
            Self::NotANumber => msg::settings_problem_not_a_number(),
            Self::OutOfRange { min, max } => msg::settings_problem_out_of_range(min, max),
            Self::TooManyExcludes => msg::settings_problem_too_many_excludes(count(MAX_EXCLUDES)),
            Self::ExcludeEmpty => msg::settings_problem_exclude_empty(),
            Self::ExcludeTooLong => msg::settings_problem_exclude_too_long(count(MAX_EXCLUDE_LEN)),
            Self::UrlScheme => msg::settings_problem_url_scheme(),
            Self::UrlTooLong => msg::settings_problem_url_too_long(count(MAX_URL_LEN)),
            Self::UrlUserInfo => msg::settings_problem_url_user_info(),
            Self::UrlNoHost => msg::settings_problem_url_no_host(),
        }
    }
}

/// The key of the draft: untouched, to be replaced, or to be removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyDraft {
    Unchanged,
    /// A new key, held as the SDK's `SecretUpdate` (redacted `Debug`).
    Replace(SecretUpdate),
    Clear,
}

/// What the form holds while it is edited.
#[derive(Debug, Clone)]
pub struct Draft {
    pub(crate) max_file_size: TextInput,
    pub(crate) scan_threads: TextInput,
    pub(crate) timeout: TextInput,
    pub(crate) heuristic: TextInput,
    pub(crate) archives: bool,
    pub(crate) archive_depth: TextInput,
    pub(crate) excludes: TextInput,
    /// An entry of the list holds the separator, or the list does not fit
    /// the input: the form cannot show it faithfully and does not edit it.
    pub(crate) excludes_locked: bool,
    pub(crate) update_url: TextInput,
    pub(crate) key: KeyDraft,
    /// Where a new key is typed: masked, with a redacted `Debug`.
    pub(crate) key_input: TextInput,
}

/// One line of the confirmation: what changes.
#[derive(Debug, Clone)]
pub struct ChangeLine {
    pub(crate) field: Field,
    pub(crate) change: Change,
}

#[derive(Debug, Clone)]
pub enum Change {
    Value {
        old: SafeText,
        new: SafeText,
    },
    /// A switch: on or off before and after.
    Toggle {
        old: bool,
        new: bool,
    },
    /// The key is never shown, not even as a length.
    KeyChanged,
    KeyCleared,
}

fn number(text: &str, (min, max): (u64, u64)) -> Result<u64, Problem> {
    let value: u64 = text.trim().parse().map_err(|_| Problem::NotANumber)?;
    if (min..=max).contains(&value) {
        Ok(value)
    } else {
        Err(Problem::OutOfRange { min, max })
    }
}

impl Draft {
    /// The form for the settings as they are.
    pub fn from_settings(settings: &Settings) -> Self {
        let mut draft = Self {
            max_file_size: TextInput::new(NUMBER_CHARS),
            scan_threads: TextInput::new(NUMBER_CHARS),
            timeout: TextInput::new(NUMBER_CHARS),
            heuristic: TextInput::new(NUMBER_CHARS),
            archives: settings.scan_archives,
            archive_depth: TextInput::new(NUMBER_CHARS),
            excludes: TextInput::new(crate::input::MAX_CHARS),
            excludes_locked: false,
            // One more than the limit, so that a too long address can be typed
            // and then told so, not cut silently.
            update_url: TextInput::new(MAX_URL_LEN + 1),
            key: KeyDraft::Unchanged,
            key_input: TextInput::masked(MAX_KEY_LEN),
        };
        draft.max_file_size.set(&settings.max_file_size.to_string());
        draft.scan_threads.set(&settings.scan_threads.to_string());
        draft.timeout.set(&settings.timeout_per_file_ms.to_string());
        draft.heuristic.set(&settings.heuristic_threshold.to_string());
        draft.archive_depth.set(&settings.max_archive_depth.to_string());
        let joined = settings.exclude_paths.join(&separator().to_string());
        draft.excludes_locked = settings.exclude_paths.iter().any(|e| e.contains(separator()))
            || joined.chars().count() > crate::input::MAX_CHARS
            || settings
                .exclude_paths
                .iter()
                .any(|e| e.chars().any(crate::sanitize::is_forbidden));
        if !draft.excludes_locked {
            draft.excludes.set(&joined);
        }
        draft
            .update_url
            .set(settings.update_server_url.as_deref().unwrap_or_default());
        draft
    }

    /// The input of a text field.
    const fn input(&self, field: Field) -> Option<&TextInput> {
        match field {
            Field::MaxFileSize => Some(&self.max_file_size),
            Field::ScanThreads => Some(&self.scan_threads),
            Field::Timeout => Some(&self.timeout),
            Field::Heuristic => Some(&self.heuristic),
            Field::ArchiveDepth => Some(&self.archive_depth),
            Field::ExcludePaths if !self.excludes_locked => Some(&self.excludes),
            Field::UpdateUrl => Some(&self.update_url),
            Field::VtKey => Some(&self.key_input),
            Field::ScanArchives | Field::ExcludePaths => None,
        }
    }

    const fn input_mut(&mut self, field: Field) -> Option<&mut TextInput> {
        match field {
            Field::MaxFileSize => Some(&mut self.max_file_size),
            Field::ScanThreads => Some(&mut self.scan_threads),
            Field::Timeout => Some(&mut self.timeout),
            Field::Heuristic => Some(&mut self.heuristic),
            Field::ArchiveDepth => Some(&mut self.archive_depth),
            Field::ExcludePaths if !self.excludes_locked => Some(&mut self.excludes),
            Field::UpdateUrl => Some(&mut self.update_url),
            Field::VtKey => Some(&mut self.key_input),
            Field::ScanArchives | Field::ExcludePaths => None,
        }
    }

    /// The exclusion entries of the input.
    fn exclude_entries(&self) -> Vec<String> {
        let text = self.excludes.text();
        if text.trim().is_empty() {
            return Vec::new();
        }
        text.split(separator()).map(|e| e.trim().to_string()).collect()
    }

    /// The URL as the patch wants it: `None` when the field is empty.
    fn url(&self) -> Option<String> {
        let text = self.update_url.text().trim();
        (!text.is_empty()).then(|| text.to_string())
    }

    /// Whether `field` differs from `original`.
    pub(crate) fn changed(&self, field: Field, original: &Settings) -> bool {
        let text = |input: &TextInput| input.text().trim().to_string();
        match field {
            Field::MaxFileSize => text(&self.max_file_size) != original.max_file_size.to_string(),
            Field::ScanThreads => text(&self.scan_threads) != original.scan_threads.to_string(),
            Field::Timeout => text(&self.timeout) != original.timeout_per_file_ms.to_string(),
            Field::Heuristic => text(&self.heuristic) != original.heuristic_threshold.to_string(),
            Field::ScanArchives => self.archives != original.scan_archives,
            Field::ArchiveDepth => text(&self.archive_depth) != original.max_archive_depth.to_string(),
            Field::ExcludePaths => !self.excludes_locked && self.exclude_entries() != original.exclude_paths,
            Field::UpdateUrl => self.url() != original.update_server_url.clone().filter(|u| !u.is_empty()),
            Field::VtKey => self.key != KeyDraft::Unchanged,
        }
    }

    /// Whether anything differs from `original`.
    pub(crate) fn dirty(&self, original: &Settings) -> bool {
        Field::ALL.iter().any(|f| self.changed(*f, original))
    }

    /// The problem of a changed field, if it has one.
    pub(crate) fn problem(&self, field: Field, original: &Settings) -> Option<Problem> {
        if !self.changed(field, original) {
            return None;
        }
        match field {
            Field::MaxFileSize => number(self.max_file_size.text(), FILE_SIZE).err(),
            Field::ScanThreads => number(self.scan_threads.text(), THREADS).err(),
            Field::Timeout => number(self.timeout.text(), TIMEOUT_MS).err(),
            Field::Heuristic => number(self.heuristic.text(), HEURISTIC).err(),
            Field::ArchiveDepth => number(self.archive_depth.text(), ARCHIVE_DEPTH).err(),
            Field::ExcludePaths => {
                let entries = self.exclude_entries();
                if entries.len() > MAX_EXCLUDES {
                    Some(Problem::TooManyExcludes)
                } else if entries.iter().any(String::is_empty) {
                    Some(Problem::ExcludeEmpty)
                } else if entries.iter().any(|e| e.len() > MAX_EXCLUDE_LEN) {
                    Some(Problem::ExcludeTooLong)
                } else {
                    None
                }
            }
            Field::UpdateUrl => self.url().and_then(|url| url_problem(&url)),
            Field::ScanArchives | Field::VtKey => None,
        }
    }

    /// The changed fields that cannot be saved, top to bottom.
    pub(crate) fn problems(&self, original: &Settings) -> Vec<(Field, Problem)> {
        Field::ALL
            .iter()
            .filter_map(|f| self.problem(*f, original).map(|p| (*f, p)))
            .collect()
    }

    /// The patch for the changed fields and the lines that tell the user
    /// what changes. Call only when [`Self::problems`] is empty.
    pub(crate) fn patch(&self, original: &Settings) -> (SettingsPatch, Vec<ChangeLine>) {
        let mut patch = SettingsPatch::default();
        let lines = Field::ALL
            .iter()
            .filter(|field| self.changed(**field, original))
            .filter_map(|field| {
                self.apply(*field, original, &mut patch)
                    .map(|change| ChangeLine { field: *field, change })
            })
            .collect();
        (patch, lines)
    }

    /// Put a changed field into `patch`; the line that tells what changed.
    fn apply(&self, field: Field, original: &Settings, patch: &mut SettingsPatch) -> Option<Change> {
        let to_u32 = |n: Option<u64>| n.and_then(|n| u32::try_from(n).ok());
        let change = match field {
            Field::MaxFileSize => {
                let (new, change) = numeric(self.max_file_size.text(), FILE_SIZE, original.max_file_size);
                patch.max_file_size = new;
                change
            }
            Field::ScanThreads => {
                let (new, change) = numeric(self.scan_threads.text(), THREADS, u64::from(original.scan_threads));
                patch.scan_threads = to_u32(new);
                change
            }
            Field::Timeout => {
                let (new, change) = numeric(self.timeout.text(), TIMEOUT_MS, original.timeout_per_file_ms);
                patch.timeout_per_file_ms = new;
                change
            }
            Field::Heuristic => {
                let (new, change) = numeric(
                    self.heuristic.text(),
                    HEURISTIC,
                    u64::from(original.heuristic_threshold),
                );
                patch.heuristic_threshold = to_u32(new);
                change
            }
            Field::ArchiveDepth => {
                let (new, change) = numeric(
                    self.archive_depth.text(),
                    ARCHIVE_DEPTH,
                    u64::from(original.max_archive_depth),
                );
                patch.max_archive_depth = to_u32(new);
                change
            }
            Field::ScanArchives => {
                patch.scan_archives = Some(self.archives);
                return Some(Change::Toggle {
                    old: original.scan_archives,
                    new: self.archives,
                });
            }
            Field::ExcludePaths => return Some(self.apply_excludes(original, patch)),
            Field::UpdateUrl => return Some(self.apply_url(original, patch)),
            Field::VtKey => return self.apply_key(patch),
        };
        Some(change)
    }

    fn apply_excludes(&self, original: &Settings, patch: &mut SettingsPatch) -> Change {
        let entries = self.exclude_entries();
        // The notation of the form, so that the dialog and the row agree.
        let joined = |list: &[String]| list.join(&separator().to_string());
        let change = value_change(&joined(&original.exclude_paths), &joined(&entries));
        patch.exclude_paths = Some(entries);
        change
    }

    fn apply_url(&self, original: &Settings, patch: &mut SettingsPatch) -> Change {
        let new = self.url();
        let old = original.update_server_url.clone().unwrap_or_default();
        let change = value_change(&old, new.as_deref().unwrap_or_default());
        patch.update_server_url = Some(new);
        change
    }

    fn apply_key(&self, patch: &mut SettingsPatch) -> Option<Change> {
        match &self.key {
            KeyDraft::Replace(update) => {
                patch.vt_api_key = Some(update.clone());
                Some(Change::KeyChanged)
            }
            KeyDraft::Clear => {
                patch.vt_api_key = Some(SecretUpdate::Clear);
                Some(Change::KeyCleared)
            }
            KeyDraft::Unchanged => None,
        }
    }
}

/// The line of a changed value: old and new, as safe text.
fn value_change(old: &str, new: &str) -> Change {
    Change::Value {
        old: SafeText::new_capped(old),
        new: SafeText::new_capped(new),
    }
}

/// A numeric row's new value (`None` when the text is no valid number) and
/// the line that tells what changed.
fn numeric(text: &str, limits: (u64, u64), old: u64) -> (Option<u64>, Change) {
    let new = number(text, limits).ok();
    let change = value_change(&old.to_string(), &new.unwrap_or_default().to_string());
    (new, change)
}

/// A light check of the update server URL (the SDK's check is the backstop):
/// `https://`, or `http://` for a loopback host; no user information.
fn url_problem(url: &str) -> Option<Problem> {
    if url.len() > MAX_URL_LEN {
        return Some(Problem::UrlTooLong);
    }
    let (secure, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return Some(Problem::UrlScheme);
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() {
        return Some(Problem::UrlNoHost);
    }
    if authority.contains('@') {
        return Some(Problem::UrlUserInfo);
    }
    let host = authority
        .strip_prefix('[')
        .and_then(|h| h.split(']').next())
        .unwrap_or_else(|| authority.rsplit_once(':').map_or(authority, |(h, _)| h));
    let loopback = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1";
    if !secure && !loopback {
        return Some(Problem::UrlScheme);
    }
    None
}

/// Whether the SDK accepts `key` as a `VirusTotal` key: 1 to 256 printable
/// ASCII characters.
fn key_acceptable(key: &str) -> bool {
    !key.is_empty() && key.len() <= MAX_KEY_LEN && key.bytes().all(|b| b.is_ascii_graphic())
}

/// The Settings screen's state.
#[derive(Debug, Clone)]
pub struct SettingsScreen {
    pub(crate) load: Load<Box<Settings>>,
    /// A read of the settings is in flight.
    pub(crate) pending: bool,
    /// A save is in flight.
    pub(crate) saving: bool,
    pub(crate) draft: Option<Draft>,
    /// Last full apply receipt returned by `save_settings_with_receipt` (R5-01 / W5-01).
    pub(crate) last_receipt: Option<Box<SettingsApplyReceipt>>,
    /// Index into [`Field::ALL`].
    pub(crate) selected: usize,
    /// The selected row's input has the keyboard.
    pub(crate) editing: bool,
}

impl SettingsScreen {
    pub(crate) const fn new() -> Self {
        Self {
            load: Load::NotLoaded,
            pending: false,
            saving: false,
            draft: None,
            last_receipt: None,
            selected: 0,
            editing: false,
        }
    }

    /// The settings as last read or saved.
    pub(crate) fn original(&self) -> Option<&Settings> {
        match &self.load {
            Load::Loaded(settings) => Some(settings),
            _ => None,
        }
    }

    /// Something was edited and not saved.
    pub(crate) fn dirty(&self) -> bool {
        match (&self.draft, self.original()) {
            (Some(draft), Some(original)) => draft.dirty(original),
            _ => false,
        }
    }

    pub(crate) fn field(&self) -> Field {
        Field::ALL.get(self.selected).copied().unwrap_or(Field::MaxFileSize)
    }

    /// The configured update server, which the Signatures screen explains.
    pub(crate) fn update_server_url(&self) -> Option<&str> {
        self.original()
            .and_then(|s| s.update_server_url.as_deref())
            .filter(|u| !u.is_empty())
    }
}

impl App {
    /// Ask for the settings (when the screen is shown); not while edits
    /// would be thrown away.
    pub(crate) fn settings_load(&mut self) {
        // The configuration is read and written by path: not under the poll
        // gate (audit MF-4).
        if self.settings.pending || self.settings.dirty() || self.status_screen.gate.is_some() {
            return;
        }
        if !matches!(self.settings.load, Load::Loaded(_)) {
            self.settings.load = Load::Loading;
        }
        self.settings.pending = true;
        self.outbox.push(Request::Call(Call::SettingsLoad));
    }

    /// The result of reading the settings.
    pub(crate) fn handle_settings_loaded(&mut self, result: Result<Box<Settings>, SdkError>) -> Effect {
        self.settings.pending = false;
        match result {
            Ok(settings) => {
                if !self.settings.dirty() {
                    self.settings.draft = Some(Draft::from_settings(&settings));
                }
                self.settings.load = Load::Loaded(settings);
            }
            Err(err) => {
                tracing::warn!(error = %err, "reading the settings failed");
                let mut parts = error_parts(&err, &self.hint);
                if matches!(err, SdkError::Corrupt { .. }) {
                    // Name the file and say what to do (UI review P2-17).
                    let file = self.hint.data_dir.join("config.json");
                    parts.push(msg::settings_corrupt_next(&SafeText::from_path(&file)));
                }
                self.push_status(StatusKind::Error, parts.clone());
                self.settings.draft = None;
                self.settings.load = Load::Failed(parts);
            }
        }
        Effect::Redraw
    }

    /// `Enter`: edit the selected row, or toggle it.
    pub(crate) fn settings_edit(&mut self) -> Effect {
        let field = self.settings.field();
        let Some(draft) = &mut self.settings.draft else {
            return Effect::None;
        };
        if field == Field::ScanArchives {
            draft.archives = !draft.archives;
        } else if draft.input(field).is_some() {
            self.settings.editing = true;
        } else {
            self.push_status(StatusKind::Warning, vec![msg::settings_excludes_locked()]);
        }
        Effect::Redraw
    }

    /// Keys while a row's input has the keyboard: editing keys edit, `Enter`
    /// accepts (a new key is staged then), `Esc` leaves (a key being typed
    /// is dropped), a control chord is left to the global bindings, anything
    /// else is ignored.
    pub(crate) fn settings_input_key(&mut self, name: &str, key: &crossterm::event::KeyEvent) -> Option<Effect> {
        let field = self.settings.field();
        let mut capped = false;
        let edited = self
            .settings
            .draft
            .as_mut()
            .and_then(|d| d.input_mut(field))
            .is_some_and(|input| input.key(key, &mut capped));
        if edited {
            if capped {
                self.push_input_capped();
            }
            return Some(Effect::Redraw);
        }
        match name {
            keys::ESC => {
                if let Some(draft) = &mut self.settings.draft
                    && field == Field::VtKey
                {
                    drop(draft.key_input.take());
                }
                self.settings.editing = false;
                Some(Effect::Redraw)
            }
            keys::ENTER => {
                if field == Field::VtKey {
                    self.stage_key();
                } else {
                    self.settings.editing = false;
                }
                Some(Effect::Redraw)
            }
            _ if name.starts_with("Ctrl-") => None,
            _ => Some(Effect::None),
        }
    }

    /// `Enter` in the key input: stage what was typed.
    fn stage_key(&mut self) {
        let Some(draft) = &mut self.settings.draft else {
            return;
        };
        let typed = draft.key_input.take();
        if typed.is_empty() {
            self.settings.editing = false;
        } else if key_acceptable(&typed) {
            draft.key = KeyDraft::Replace(SecretUpdate::Set(typed));
            self.settings.editing = false;
        } else {
            // Stays in the input, which is empty again; the status says why.
            self.push_status(StatusKind::Error, vec![msg::settings_key_invalid(count(MAX_KEY_LEN))]);
        }
    }

    /// A paste into the input of the selected row.
    pub(crate) fn settings_paste(&mut self, text: &str) -> Effect {
        let field = self.settings.field();
        let capped = self
            .settings
            .draft
            .as_mut()
            .and_then(|d| d.input_mut(field))
            .is_some_and(|input| input.insert(text));
        if capped {
            self.push_input_capped();
        }
        Effect::Redraw
    }

    /// Movement keys: the selected row.
    pub(crate) fn settings_scroll(&mut self, name: &str) -> bool {
        let moved = crate::app::scroll(&mut self.settings.selected, name, false);
        self.settings.selected = self.settings.selected.min(Field::ALL.len() - 1);
        moved
    }

    /// `X`: remove the stored key when saved (or take the removal back).
    pub(crate) fn settings_clear_key(&mut self) -> Effect {
        if let Some(draft) = &mut self.settings.draft {
            draft.key = if draft.key == KeyDraft::Clear {
                KeyDraft::Unchanged
            } else {
                KeyDraft::Clear
            };
        }
        Effect::Redraw
    }

    /// `s`: validate, then ask with the list of changes.
    pub(crate) fn settings_save(&mut self) -> Effect {
        let (Some(draft), Some(original)) = (&self.settings.draft, self.settings.original()) else {
            return Effect::None;
        };
        let problems = draft.problems(original);
        if let Some((field, _)) = problems.first() {
            let at = Field::ALL.iter().position(|f| f == field).unwrap_or_default();
            let n = count(problems.len());
            self.settings.selected = at;
            self.push_status(StatusKind::Error, vec![msg::settings_fix_problems(n)]);
            return Effect::Redraw;
        }
        let (patch, changes) = draft.patch(original);
        if changes.is_empty() {
            self.push_status(StatusKind::Info, vec![msg::settings_nothing_changed()]);
            return Effect::Redraw;
        }
        self.settings.editing = false;
        self.modal = Modal::Dialog(Box::new(Dialog::new(DialogKind::SaveSettings {
            changes,
            patch: Box::new(patch),
        })));
        Effect::Redraw
    }

    /// The save was confirmed.
    pub(crate) fn settings_save_confirmed(&mut self, patch: Box<SettingsPatch>) -> Effect {
        self.settings.saving = true;
        self.outbox.push(Request::Call(Call::SaveSettings(patch)));
        Effect::Redraw
    }

    /// `Esc` with edits: ask before throwing them away.
    pub(crate) fn settings_discard(&mut self) -> Effect {
        if !self.settings.dirty() {
            return Effect::None;
        }
        self.settings.editing = false;
        self.modal = Modal::Dialog(Box::new(Dialog::new(DialogKind::DiscardSettings)));
        Effect::Redraw
    }

    /// The discard was confirmed: back to the settings as they are.
    pub(crate) fn settings_discard_confirmed(&mut self) -> Effect {
        if let Some(original) = self.settings.original() {
            self.settings.draft = Some(Draft::from_settings(original));
        }
        self.settings.editing = false;
        Effect::Redraw
    }

    /// The result of saving (R5-01 / W5-01: refreshes the saved baseline whenever
    /// disk persistence succeeded, clearing `dirty` even when the running engine
    /// did not adopt disk config, while surfacing the exact adoption status).
    pub(crate) fn handle_settings_saved(&mut self, result: Result<Box<SettingsApplyReceipt>, SdkError>) -> Effect {
        self.settings.saving = false;
        match result {
            Ok(receipt) => {
                tracing::info!(apply_state = ?receipt.apply_state, "settings saved");
                let settings = Box::new(receipt.settings.clone());
                self.settings.draft = Some(Draft::from_settings(&settings));
                self.settings.load = Load::Loaded(settings);
                let kind = match receipt.apply_state {
                    SettingsApplyState::SavedPendingLiveReload | SettingsApplyState::SavedNotAdoptedByEngine => {
                        StatusKind::Warning
                    }
                    _ => StatusKind::Info,
                };
                self.push_status(kind, vec![msg::settings_saved()]);
                self.settings.last_receipt = Some(receipt);
            }
            Err(err) => {
                tracing::warn!(error = %err, "saving the settings failed");
                let mut parts = vec![msg::settings_save_failed()];
                parts.extend(error_parts(&err, &self.hint));
                self.push_status(StatusKind::Error, parts);
            }
        }
        Effect::Redraw
    }

    /// The reply to a call of this screen.
    pub(crate) fn handle_settings_reply(&mut self, reply: Reply) -> Effect {
        match reply {
            Reply::SettingsLoaded(result) => self.handle_settings_loaded(result),
            Reply::SettingsSaved(result) => self.handle_settings_saved(result),
            other => self.handle_signatures_reply(other),
        }
    }
}

/// Why an action that needs the form is unavailable, if it is.
fn needs_form(app: &App) -> Option<Msg> {
    if let Some(reason) = crate::screens::gate_reason(app) {
        return Some(reason);
    }
    if app.settings.saving {
        return Some(msg::palette_reason_busy());
    }
    if app.settings.draft.is_none() {
        return Some(msg::palette_reason_settings_not_loaded());
    }
    None
}

pub fn edit_unavailable(app: &App) -> Option<Msg> {
    needs_form(app)
}

pub fn save_unavailable(app: &App) -> Option<Msg> {
    needs_form(app).or_else(|| (!app.settings.dirty()).then(msg::palette_reason_no_changes))
}

pub fn discard_unavailable(app: &App) -> Option<Msg> {
    (!app.settings.dirty()).then(msg::palette_reason_no_changes)
}

pub fn clear_key_unavailable(app: &App) -> Option<Msg> {
    if let Some(reason) = needs_form(app) {
        return Some(reason);
    }
    if app.settings.field() != Field::VtKey {
        return Some(msg::palette_reason_select_key_row());
    }
    let stored = app.settings.original().is_some_and(|s| s.vt_api_key_set);
    let clearing = app.settings.draft.as_ref().is_some_and(|d| d.key == KeyDraft::Clear);
    (!stored && !clearing).then(msg::palette_reason_no_key)
}

// ---------------------------------------------------------------------
// Drawing
// ---------------------------------------------------------------------

fn value_runs(app: &App, p: &Painter<'_>, draft: &Draft, field: Field, selected: bool, room: usize) -> Vec<Run> {
    let editing = selected && app.settings.editing;
    let token = if selected { Token::Selection } else { Token::Text };
    match field {
        Field::ScanArchives => {
            let m = if draft.archives {
                msg::settings_on()
            } else {
                msg::settings_off()
            };
            vec![
                Run::Text(SafeText::new(if draft.archives { "[x]" } else { "[ ]" }), token),
                Run::Pad(1, if selected { Token::Selection } else { Token::Surface }),
                p.run(&m, token),
            ]
        }
        Field::VtKey => {
            if editing {
                return draft.key_input.runs(true, room, p.marker());
            }
            let stored = app.settings.original().is_some_and(|s| s.vt_api_key_set);
            let m = match &draft.key {
                KeyDraft::Replace(_) => msg::settings_key_will_change(),
                KeyDraft::Clear => msg::settings_key_will_clear(),
                KeyDraft::Unchanged if stored => msg::settings_key_set(),
                KeyDraft::Unchanged => msg::settings_key_not_set(),
            };
            vec![p.run(&m, token)]
        }
        Field::ExcludePaths if draft.excludes_locked => {
            vec![p.run(&msg::settings_excludes_locked_value(), Token::TextMuted)]
        }
        _ => {
            let Some(input) = draft.input(field) else {
                return Vec::new();
            };
            if editing {
                input.runs(true, room, p.marker())
            } else if input.is_empty() {
                let none = if field == Field::UpdateUrl {
                    msg::settings_url_none()
                } else {
                    msg::settings_empty()
                };
                vec![p.run(&none, if selected { Token::Selection } else { Token::TextDim })]
            } else {
                vec![Run::Text(
                    SafeText::new(input.text()).truncate_end(room, p.marker()),
                    token,
                )]
            }
        }
    }
}

/// The lines above the rows: the file, a note on its layout, and whether
/// something was edited.
fn form_header(app: &App, p: &Painter<'_>, w: usize, original: &Settings) -> Vec<Painted> {
    let file = SafeText::from_path(original.source.file.as_path());
    let mut out = vec![p.fit(
        vec![
            p.run(&msg::settings_file_label(), Token::TextMuted),
            Run::Text(file.truncate_middle(w.saturating_sub(16), p.marker()), Token::Text),
        ],
        w,
    )];
    let layout = original.source.layout;
    let noted = matches!(layout, ConfigLayout::Nested | ConfigLayout::Mixed);
    if noted {
        let note = msg::settings_layout_note(&p.text(&layout.msg()).0);
        let (text, _) = p.text(&note);
        out.extend(
            wrap(&text, &[], w.saturating_sub(2).max(1))
                .into_iter()
                .map(|line| p.fit(vec![Run::Pad(2, Token::Surface), Run::Text(line, Token::Warning)], w)),
        );
    }
    if app.settings.dirty() {
        let mut runs = vec![p.run(&msg::settings_unsaved(), Token::Warning)];
        // How many rows block saving, so a problem off the selected row is
        // not missed (UI review P2-16).
        if let (Some(draft), Load::Loaded(original)) = (&app.settings.draft, &app.settings.load) {
            let problems = Field::ALL
                .iter()
                .filter(|f| draft.problem(**f, original).is_some())
                .count();
            if problems > 0 {
                runs.push(Run::Pad(3, Token::Surface));
                runs.push(p.run(
                    &msg::settings_problems_count(u64::try_from(problems).unwrap_or(u64::MAX)),
                    Token::Error,
                ));
            }
        }
        out.push(p.fit(runs, w));
    } else if !noted {
        out.push(Painted::default());
    }
    out
}

/// The hint column of a row: its problem, else that it was edited, else what
/// it accepts.
fn row_hint(
    p: &Painter<'_>,
    draft: &Draft,
    original: &Settings,
    field: Field,
    selected: bool,
) -> Option<(SafeText, Token)> {
    let token = |own: Token| if selected { Token::Selection } else { own };
    if let Some(problem) = draft.problem(field, original) {
        return Some((p.text(&problem.msg()).0, token(Token::Error)));
    }
    if draft.changed(field, original) {
        return Some((p.text(&msg::settings_changed()).0, token(Token::Warning)));
    }
    field.limits().map(|m| (p.text(&m).0, token(Token::TextDim)))
}

/// The widths of the form's columns: label, value, hint.
struct Columns {
    label: usize,
    value: usize,
    hint: usize,
}

fn form_row(
    app: &App,
    p: &Painter<'_>,
    (draft, original): (&Draft, &Settings),
    field: Field,
    cols: &Columns,
    w: usize,
) -> Painted {
    let selected = Field::ALL.get(app.settings.selected) == Some(&field);
    let base = if selected { Token::Selection } else { Token::Surface };
    let mark = if selected {
        Run::Text(SafeText::new(p.marker().current()), Token::Selection)
    } else {
        Run::Pad(1, base)
    };
    let label = p.text(&field.label()).0.truncate_end(cols.label, p.marker());
    let label_used = label.width();
    let mut runs = vec![
        mark,
        Run::Pad(1, base),
        Run::Text(label, if selected { Token::Selection } else { Token::TextMuted }),
        Run::Pad(cols.label.saturating_sub(label_used) + 2, base),
    ];
    let value = value_runs(app, p, draft, field, selected, cols.value);
    let used: usize = value.iter().map(Run::width).sum();
    runs.extend(value);
    runs.push(Run::Pad(cols.value.saturating_sub(used) + 2, base));
    if cols.hint >= 8
        && let Some((text, token)) = row_hint(p, draft, original, field, selected)
    {
        runs.push(Run::Text(text.truncate_end(cols.hint, p.marker()), token));
    }
    let used: usize = runs.iter().map(Run::width).sum();
    runs.push(Run::Pad(w.saturating_sub(used), base));
    p.fit(runs, w)
}

fn form_lines(app: &App, p: &Painter<'_>, w: usize, draft: &Draft, original: &Settings) -> Vec<Painted> {
    let mut out = form_header(app, p, w, original);
    let label = Field::ALL
        .iter()
        .map(|f| p.width(&f.label()))
        .max()
        .unwrap_or(10)
        .min(28);
    let value = VALUE_WIDTH.min(w.saturating_sub(label + 6));
    let cols = Columns {
        label,
        value,
        hint: w.saturating_sub(2 + label + 2 + value + 2),
    };
    out.extend(
        Field::ALL
            .iter()
            .map(|field| form_row(app, p, (draft, original), *field, &cols, w)),
    );
    // The selected row's problem, else what it accepts, in full: the hint
    // column cuts a long text.
    let field = app.settings.field();
    if let Some(problem) = draft.problem(field, original) {
        out.push(Painted::default());
        // Wrapped under the label, never cut (UI review P2-16).
        let label = p.text(&msg::common_status_error_label()).0;
        let room = w.saturating_sub(label.width() + 1).max(1);
        for (i, line) in wrap(&p.text(&problem.msg()).0, &[], room).into_iter().enumerate() {
            let lead = if i == 0 {
                Run::Text(label.clone(), Token::Error)
            } else {
                Run::Pad(label.width(), Token::Surface)
            };
            out.push(p.fit(vec![lead, Run::Pad(1, Token::Surface), Run::Text(line, Token::Text)], w));
        }
    } else if let Some(limits) = field.limits() {
        out.push(Painted::default());
        out.push(p.fit(vec![p.run(&limits, Token::TextMuted)], w));
    }
    out
}

/// Every line of the body for `area`'s size.
pub fn lines(app: &App, p: &Painter<'_>, w: usize, h: usize) -> Vec<Painted> {
    let s = &app.settings;
    let mut out: Vec<Painted> = crate::screens::gate_block(app, p, w);
    if !out.is_empty() {
        out.truncate(h);
        return out;
    }
    match (&s.load, &s.draft) {
        (Load::NotLoaded | Load::Loading, _) => {
            out.push(p.fit(vec![p.run(&msg::settings_loading(), Token::Progress)], w));
        }
        (Load::Failed(parts), _) => out.extend(crate::screens::error_block(p, parts, w)),
        (Load::Loaded(original), Some(draft)) => out = form_lines(app, p, w, draft, original),
        (Load::Loaded(_), None) => {}
    }
    out.truncate(h);
    out
}

/// Draw the Settings screen's body.
pub fn render(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let all = lines(app, p, usize::from(area.width), usize::from(area.height));
    p.render(frame, all, area);
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "tests compare the visible text")]
pub mod tests {
    use std::fs;
    use std::sync::Arc;

    use crossterm::event::KeyCode;
    use prx_sd_sdk::{Sdk, SdkOptions};
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;
    use crate::app::Message;
    use crate::app::tests::{ch, fixture, press, sublime};
    use crate::i18n::{Catalog, Locale};
    use crate::log::{LogBuffer, LogLayer, LogLevel};
    use crate::render_tests::render_text;
    use crate::screen::Screen;
    use crate::source::{SdkSource, Source};

    const TEST_KEY: &str = "VT-test-key-0123456789abcdef";

    /// Settings from JSON (the SDK type is non-exhaustive).
    pub fn settings(layout: &str, key_set: bool, update_url: Option<&str>, excludes: &[&str]) -> Settings {
        serde_json::from_value(serde_json::json!({
            "max_file_size": 104_857_600u64,
            "scan_threads": 4,
            "timeout_per_file_ms": 30_000u64,
            "heuristic_threshold": 60,
            "scan_archives": true,
            "max_archive_depth": 3,
            "exclude_paths": excludes,
            "update_server_url": update_url,
            "vt_api_key_set": key_set,
            "source": {"file": "/home/user/.prx-sd/config.json", "exists": true, "layout": layout},
        }))
        .unwrap()
    }

    pub fn settings_app(locale: Locale) -> App {
        let mut app = fixture(locale, sublime());
        app.screen = Screen::Settings;
        app.handle_message(Message::Reply(Reply::SettingsLoaded(Ok(Box::new(settings(
            "flat",
            true,
            None,
            &["/proc", "*.iso"],
        ))))));
        app
    }

    /// The Settings screen's states for the pseudo-locale test (no ASCII
    /// letters in the fixture data).
    pub fn pseudo_states() -> Vec<App> {
        let catalog = Catalog::new();
        let mut states = Vec::new();
        let mut app = fixture(Locale::EnXa, sublime());
        app.screen = Screen::Settings;
        app.settings.load = Load::Loading;
        states.push(app.clone());
        let mut failed = app.clone();
        failed.handle_message(Message::Reply(Reply::SettingsLoaded(Err(SdkError::Corrupt {
            what: "config.json",
            detail: "\u{436}".into(),
        }))));
        states.push(failed);
        let mut loaded = app;
        loaded.handle_message(Message::Reply(Reply::SettingsLoaded(Ok(Box::new(settings(
            "mixed",
            true,
            Some("https://\u{436}.\u{436}/"),
            &["/\u{436}", "*.\u{436}"],
        ))))));
        states.push(loaded.clone());
        // A row with a problem, one being typed, the masked key, the key
        // staged, the dialogs.
        let mut problem = loaded.clone();
        problem.settings.draft.as_mut().unwrap().scan_threads.set("0");
        states.push(problem.clone());
        let mut editing = loaded.clone();
        editing.settings.selected = 1;
        editing.handle_key(press(KeyCode::Enter), &catalog);
        states.push(editing);
        let mut key = loaded.clone();
        key.settings.selected = 8;
        key.handle_key(press(KeyCode::Enter), &catalog);
        for c in TEST_KEY.chars() {
            key.handle_key(ch(c), &catalog);
        }
        states.push(key.clone());
        key.handle_key(press(KeyCode::Enter), &catalog);
        states.push(key.clone());
        key.settings.draft.as_mut().unwrap().scan_threads.set("8");
        key.settings.draft.as_mut().unwrap().archives = false;
        key.handle_key(ch('s'), &catalog);
        states.push(key);
        let mut discard = problem;
        discard.settings.draft.as_mut().unwrap().scan_threads.set("8");
        discard.handle_key(press(KeyCode::Esc), &catalog);
        states.push(discard);
        let mut locked = loaded;
        locked.handle_message(Message::Reply(Reply::SettingsSaved(Ok(Box::new(
            SettingsApplyReceipt::adopted_for_settings(settings("flat", false, None, &["/a:b"])),
        )))));
        states.push(locked);
        states
    }

    /// Every way the app shows itself: three screen sizes and the debug
    /// output of its state.
    fn capture(seen: &mut Vec<String>, app: &App) {
        for (w, h) in [(80, 24), (120, 40), (60, 16)] {
            seen.push(render_text(app, w, h));
        }
        seen.push(format!("{app:?}"));
    }

    fn row(field: Field) -> usize {
        Field::ALL.iter().position(|f| *f == field).unwrap()
    }

    fn type_text(app: &mut App, catalog: &Catalog, text: &str) {
        for c in text.chars() {
            app.handle_key(ch(c), catalog);
        }
    }

    fn only_call(app: &mut App) -> Call {
        let mut requests = app.take_requests();
        assert_eq!(requests.len(), 1, "{requests:?}");
        match requests.remove(0) {
            Request::Call(call) => call,
            other => panic!("not a call: {other:?}"),
        }
    }

    #[test]
    fn settings_snapshots_form_validation_masked_input_and_save_dialog() {
        let catalog = Catalog::new();
        for (name, locale, w, h) in [
            ("en_80x24", Locale::En, 80, 24),
            ("en_120x40", Locale::En, 120, 40),
            ("zh_cn_80x24", Locale::ZhCn, 80, 24),
            ("en_xa_80x24", Locale::EnXa, 80, 24),
        ] {
            insta::assert_snapshot!(
                format!("settings_form_{name}"),
                render_text(&settings_app(locale), w, h)
            );
        }
        let mut nested = settings_app(Locale::En);
        nested.handle_message(Message::Reply(Reply::SettingsLoaded(Ok(Box::new(settings(
            "nested",
            false,
            Some("https://updates.example.org/"),
            &[],
        ))))));
        insta::assert_snapshot!("settings_nested_layout_en_80x24", render_text(&nested, 80, 24));

        let mut problem = settings_app(Locale::En);
        {
            let draft = problem.settings.draft.as_mut().unwrap();
            draft.scan_threads.set("0");
            draft.update_url.set("http://example.org/");
        }
        problem.settings.selected = row(Field::ScanThreads);
        insta::assert_snapshot!("settings_validation_en_80x24", render_text(&problem, 80, 24));
        insta::assert_snapshot!("settings_validation_en_120x40", render_text(&problem, 120, 40));

        // The key input is masked; the staged key is not shown either.
        let mut key = settings_app(Locale::En);
        key.settings.selected = row(Field::VtKey);
        key.handle_key(press(KeyCode::Enter), &catalog);
        type_text(&mut key, &catalog, TEST_KEY);
        insta::assert_snapshot!("settings_masked_key_input_en_80x24", render_text(&key, 80, 24));
        key.handle_key(press(KeyCode::Enter), &catalog);
        insta::assert_snapshot!("settings_key_staged_en_80x24", render_text(&key, 80, 24));

        // The save dialog lists the changes; the key only as "changed".
        key.settings.draft.as_mut().unwrap().scan_threads.set("8");
        key.settings.draft.as_mut().unwrap().archives = false;
        key.settings.draft.as_mut().unwrap().excludes.set("/proc:/sys");
        key.handle_key(ch('s'), &catalog);
        assert!(matches!(key.modal, Modal::Dialog(_)));
        insta::assert_snapshot!("settings_save_dialog_en_80x24", render_text(&key, 80, 24));
        let mut zh = key.clone();
        zh.locale = Locale::ZhCn;
        insta::assert_snapshot!("settings_save_dialog_zh_cn_80x24", render_text(&zh, 80, 24));

        let mut discard = settings_app(Locale::En);
        discard.settings.draft.as_mut().unwrap().heuristic.set("70");
        discard.handle_key(press(KeyCode::Esc), &catalog);
        insta::assert_snapshot!("settings_discard_dialog_en_80x24", render_text(&discard, 80, 24));
        let mut loading = fixture(Locale::En, sublime());
        loading.screen = Screen::Settings;
        loading.settings.load = Load::Loading;
        insta::assert_snapshot!("settings_loading_en_80x24", render_text(&loading, 80, 24));
        let mut failed = loading;
        failed.handle_message(Message::Reply(Reply::SettingsLoaded(Err(SdkError::Corrupt {
            what: "config.json",
            detail: "expected value at line 1 column 1".into(),
        }))));
        insta::assert_snapshot!("settings_error_en_80x24", render_text(&failed, 80, 24));
    }

    /// The states every screen has: loading, empty (the defaults, no file),
    /// error and refused.
    #[test]
    fn settings_screen_shows_its_loading_empty_error_and_refused_states() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        assert_eq!(app.handle_key(ch('7'), &catalog), Effect::Redraw);
        assert!(matches!(app.settings.load, Load::Loading));
        assert!(matches!(only_call(&mut app), Call::SettingsLoad));
        assert!(render_text(&app, 80, 24).contains("Reading the settings"));
        // No file: the defaults, which the form shows like any others.
        let mut absent = Box::new(settings("absent", false, None, &[]));
        absent.source.exists = false;
        app.handle_message(Message::Reply(Reply::SettingsLoaded(Ok(absent))));
        let shown = render_text(&app, 100, 30);
        assert!(
            shown.contains("Maximum file size") && shown.contains("(empty)") && shown.contains("not set"),
            "{shown}"
        );
        // Error: a corrupt file.
        let mut broken = fixture(Locale::En, sublime());
        broken.screen = Screen::Settings;
        broken.handle_message(Message::Reply(Reply::SettingsLoaded(Err(SdkError::Corrupt {
            what: "config.json",
            detail: "bad".into(),
        }))));
        let shown = render_text(&broken, 100, 30);
        assert!(
            shown.contains("Error:") && shown.contains("Configuration file"),
            "{shown}"
        );
        assert!(broken.settings.draft.is_none());
        // Nothing can be edited without the form.
        for key in [press(KeyCode::Enter), ch('s'), ch('X')] {
            broken.handle_key(key, &catalog);
            assert!(matches!(broken.modal, Modal::None));
            assert!(broken.take_requests().is_empty());
        }
        // Refused: another user's data directory.
        let mut refused = fixture(Locale::En, sublime());
        refused.screen = Screen::Settings;
        refused.handle_message(Message::Reply(Reply::SettingsLoaded(Err(SdkError::PermissionDenied {
            operation: prx_sd_sdk::Operation::ReadDataDir,
            path: None,
            hint: String::new(),
        }))));
        assert!(render_text(&refused, 100, 30).contains("belongs to another user"));
    }

    #[test]
    fn form_validates_against_the_sdk_limits_and_shows_each_problem() {
        let original = Box::new(settings("flat", true, None, &["/proc"]));
        let draft = Draft::from_settings(&original);
        assert!(!draft.dirty(&original));
        assert_eq!(draft.problems(&original), Vec::new());
        let cases: [(Field, &str, Option<Problem>); 22] = [
            (Field::MaxFileSize, "1024", None),
            (
                Field::MaxFileSize,
                "1023",
                Some(Problem::OutOfRange { min: KIB, max: 4 * GIB }),
            ),
            (
                Field::MaxFileSize,
                "4294967297",
                Some(Problem::OutOfRange { min: KIB, max: 4 * GIB }),
            ),
            (Field::MaxFileSize, "ten", Some(Problem::NotANumber)),
            (Field::MaxFileSize, "", Some(Problem::NotANumber)),
            (Field::ScanThreads, "0", Some(Problem::OutOfRange { min: 1, max: 1024 })),
            (Field::ScanThreads, "1024", None),
            (
                Field::ScanThreads,
                "1025",
                Some(Problem::OutOfRange { min: 1, max: 1024 }),
            ),
            (
                Field::Timeout,
                "99",
                Some(Problem::OutOfRange { min: 100, max: 600_000 }),
            ),
            (Field::Timeout, "600000", None),
            (Field::Heuristic, "101", Some(Problem::OutOfRange { min: 0, max: 100 })),
            (Field::Heuristic, "0", None),
            (Field::ArchiveDepth, "17", Some(Problem::OutOfRange { min: 0, max: 16 })),
            (Field::ArchiveDepth, "-1", Some(Problem::NotANumber)),
            (Field::ExcludePaths, "/a::/b", Some(Problem::ExcludeEmpty)),
            (Field::ExcludePaths, "/a: ", Some(Problem::ExcludeEmpty)),
            (Field::ExcludePaths, "/a:/b", None),
            (Field::UpdateUrl, "ftp://x.example/", Some(Problem::UrlScheme)),
            (Field::UpdateUrl, "http://example.org/", Some(Problem::UrlScheme)),
            (
                Field::UpdateUrl,
                "https://user:pw@example.org/",
                Some(Problem::UrlUserInfo),
            ),
            (Field::UpdateUrl, "https:///path", Some(Problem::UrlNoHost)),
            (Field::UpdateUrl, "http://localhost:8080/x", None),
        ];
        for (field, text, expected) in cases {
            let mut draft = Draft::from_settings(&original);
            draft.input_mut(field).unwrap().set(text);
            assert_eq!(draft.problem(field, &original), expected, "{field:?} {text:?}");
        }
        // Loopback by address, IPv6 included, and a long address.
        for url in ["http://127.0.0.1/", "http://[::1]:9/", "https://updates.example.org/x"] {
            let mut draft = Draft::from_settings(&original);
            draft.update_url.set(url);
            assert_eq!(draft.problem(Field::UpdateUrl, &original), None, "{url}");
        }
        let mut draft = Draft::from_settings(&original);
        draft
            .update_url
            .set(&format!("https://e.example/{}", "a".repeat(MAX_URL_LEN)));
        assert_eq!(draft.problem(Field::UpdateUrl, &original), Some(Problem::UrlTooLong));
        // More entries than the SDK takes.
        let mut draft = Draft::from_settings(&original);
        draft.excludes.set(&vec!["x"; MAX_EXCLUDES + 1].join(":"));
        assert_eq!(
            draft.problem(Field::ExcludePaths, &original),
            Some(Problem::TooManyExcludes)
        );

        // An unchanged value is never a problem, whatever it is.
        let odd = Box::new(settings("flat", false, None, &[]));
        let mut odd_json = serde_json::to_value(&*odd).unwrap();
        if let Some(object) = odd_json.as_object_mut() {
            object.insert("scan_threads".to_string(), serde_json::json!(0));
        }
        let odd: Settings = serde_json::from_value(odd_json).unwrap();
        let draft = Draft::from_settings(&odd);
        assert_eq!(draft.problems(&odd), Vec::new());

        // Each problem is told in the row, and `s` with a problem opens no
        // dialog, selects the first row with one, and says so.
        let catalog = Catalog::new();
        let mut app = settings_app(Locale::En);
        {
            let draft = app.settings.draft.as_mut().unwrap();
            draft.heuristic.set("101");
            draft.scan_threads.set("0");
        }
        let shown = render_text(&app, 120, 40);
        assert!(shown.contains("must be between 1 and 1024"), "{shown}");
        assert!(shown.contains("must be between 0 and 100"), "{shown}");
        app.handle_key(ch('s'), &catalog);
        assert!(matches!(app.modal, Modal::None));
        assert!(app.take_requests().is_empty());
        assert_eq!(app.settings.field(), Field::ScanThreads);
        let status = app.current_status().unwrap();
        assert_eq!(status.kind, StatusKind::Error);
        assert_eq!(
            catalog.plain(Locale::En, status.parts.first().unwrap()),
            "2 rows have problems; fix them first."
        );
        // The Chinese hint is the translated one.
        app.locale = Locale::ZhCn;
        assert!(render_text(&app, 120, 40).contains("必须在 1 到 1024 之间"));
    }

    /// `s` asks with what changes; the call carries only the changed fields,
    /// and the key is only ever "changed".
    #[test]
    fn save_asks_with_the_changes_and_sends_only_changed_fields() {
        let catalog = Catalog::new();
        let mut app = settings_app(Locale::En);
        // Nothing edited: nothing to save.
        app.handle_key(ch('s'), &catalog);
        assert!(matches!(app.modal, Modal::None));
        assert!(app.take_requests().is_empty());
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Warning));

        // Edit the threads with the keys: Enter, replace the text, Enter.
        app.settings.selected = row(Field::ScanThreads);
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert!(app.settings.editing);
        // In the input every key is text: `s` does not save, `q` does not quit.
        app.handle_key(press(KeyCode::Backspace), &catalog);
        type_text(&mut app, &catalog, "8sq");
        assert!(matches!(app.modal, Modal::None));
        assert_eq!(app.settings.draft.as_ref().unwrap().scan_threads.text(), "8sq");
        app.handle_key(press(KeyCode::Backspace), &catalog);
        app.handle_key(press(KeyCode::Backspace), &catalog);
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert!(!app.settings.editing);
        // Toggle the archives row, change the URL.
        app.settings.selected = row(Field::ScanArchives);
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert!(!app.settings.draft.as_ref().unwrap().archives);
        app.settings.selected = row(Field::UpdateUrl);
        app.handle_key(press(KeyCode::Enter), &catalog);
        type_text(&mut app, &catalog, "https://updates.example.org/");
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert!(app.settings.dirty());
        assert!(render_text(&app, 100, 30).contains("Unsaved changes"));

        assert_eq!(app.handle_key(ch('s'), &catalog), Effect::Redraw);
        let shown = render_text(&app, 100, 30);
        for expected in [
            "Scan threads: 4 -> 8",
            "Scan archives: on -> off",
            "https://updates.example.org/",
            "Update server URL",
        ] {
            assert!(shown.contains(expected), "{expected}\n{shown}");
        }
        assert!(!shown.contains("Maximum file size:"), "{shown}");
        // Focus is on Cancel; `n` changes nothing, a paste does not answer.
        assert_eq!(app.handle_paste("y"), Effect::None);
        assert_eq!(app.handle_key(ch('n'), &catalog), Effect::Redraw);
        assert!(app.take_requests().is_empty());
        assert!(app.settings.dirty());
        app.handle_key(ch('s'), &catalog);
        app.handle_key(ch('y'), &catalog);
        let Call::SaveSettings(patch) = only_call(&mut app) else {
            panic!("not a save");
        };
        assert_eq!(patch.scan_threads, Some(8));
        assert_eq!(patch.scan_archives, Some(false));
        assert_eq!(
            patch.update_server_url,
            Some(Some("https://updates.example.org/".to_string()))
        );
        assert_eq!(patch.max_file_size, None);
        assert_eq!(patch.timeout_per_file_ms, None);
        assert_eq!(patch.heuristic_threshold, None);
        assert_eq!(patch.max_archive_depth, None);
        assert_eq!(patch.exclude_paths, None);
        assert_eq!(patch.vt_api_key, None);
        assert!(app.settings.saving);
        // While it saves, editing waits.
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert!(!app.settings.editing);
        // The reply: saved, the form is the saved settings.
        let mut saved = Box::new(settings(
            "flat",
            true,
            Some("https://updates.example.org/"),
            &["/proc", "*.iso"],
        ));
        saved.scan_threads = 8;
        saved.scan_archives = false;
        app.handle_message(Message::Reply(Reply::SettingsSaved(Ok(Box::new(
            SettingsApplyReceipt::adopted_for_settings(*saved),
        )))));
        assert!(!app.settings.saving && !app.settings.dirty());
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Info));
        // A failed save keeps the edits and says why.
        let mut app = settings_app(Locale::En);
        app.settings.draft.as_mut().unwrap().heuristic.set("70");
        app.handle_message(Message::Reply(Reply::SettingsSaved(Err(SdkError::Corrupt {
            what: "config.json",
            detail: "bad".into(),
        }))));
        assert!(app.settings.dirty());
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Error));
        // An emptied URL removes the server; an excluded-path list is split.
        let mut app = settings_app(Locale::En);
        app.handle_message(Message::Reply(Reply::SettingsLoaded(Ok(Box::new(settings(
            "flat",
            false,
            Some("https://old.example.org/"),
            &["/a", "/b"],
        ))))));
        {
            let draft = app.settings.draft.as_mut().unwrap();
            draft.update_url.set("");
            draft.excludes.set("/a:/c");
        }
        let (patch, _) = app
            .settings
            .draft
            .as_ref()
            .unwrap()
            .patch(app.settings.original().unwrap());
        assert_eq!(patch.update_server_url, Some(None));
        assert_eq!(patch.exclude_paths, Some(vec!["/a".to_string(), "/c".to_string()]));
    }

    /// Discard asks when something was edited and leaves the form at the
    /// saved settings; a clean form lets `Esc` dismiss the status message;
    /// `q` asks while edits are unsaved.
    #[test]
    fn discard_and_quit_ask_while_the_form_is_dirty() {
        let catalog = Catalog::new();
        let mut app = settings_app(Locale::En);
        app.push_status(StatusKind::Warning, vec![msg::common_badge_read_only()]);
        // Clean: Esc dismisses the message, there is no dialog.
        assert_eq!(app.handle_key(press(KeyCode::Esc), &catalog), Effect::Redraw);
        assert!(app.current_status().is_none());
        assert!(matches!(app.modal, Modal::None));
        assert_eq!(app.handle_key(ch('q'), &catalog), Effect::Quit(crate::ExitStatus::Quit));
        // Dirty.
        app.settings.draft.as_mut().unwrap().heuristic.set("70");
        for cancel in [ch('n'), press(KeyCode::Esc), press(KeyCode::Enter)] {
            assert_eq!(app.handle_key(press(KeyCode::Esc), &catalog), Effect::Redraw);
            assert!(matches!(&app.modal, Modal::Dialog(d) if matches!(d.kind, DialogKind::DiscardSettings)));
            assert_eq!(app.handle_paste("y"), Effect::None);
            app.handle_key(cancel, &catalog);
            assert!(matches!(app.modal, Modal::None));
            assert!(app.settings.dirty(), "kept");
        }
        // Quit asks, and says why.
        assert_eq!(app.handle_key(ch('q'), &catalog), Effect::Redraw);
        assert!(matches!(app.modal, Modal::Confirm(_)));
        assert!(render_text(&app, 100, 30).contains("unsaved changes"));
        assert_eq!(app.handle_key(press(KeyCode::Esc), &catalog), Effect::Redraw);
        // Confirmed discard resets the form.
        app.handle_key(press(KeyCode::Esc), &catalog);
        app.handle_key(ch('y'), &catalog);
        assert!(!app.settings.dirty());
        assert_eq!(app.settings.draft.as_ref().unwrap().heuristic.text(), "60");
        // Editing keeps `Esc` for the input.
        app.settings.selected = row(Field::Heuristic);
        app.handle_key(press(KeyCode::Enter), &catalog);
        app.handle_key(press(KeyCode::Esc), &catalog);
        assert!(!app.settings.editing);
        assert!(matches!(app.modal, Modal::None));
    }

    #[test]
    fn read_only_makes_the_form_view_only() {
        let catalog = Catalog::new();
        let mut app = settings_app(Locale::En);
        app.read_only = true;
        for key in [press(KeyCode::Enter), ch('s'), ch('X')] {
            app.settings.selected = row(Field::VtKey);
            assert_eq!(app.handle_key(key, &catalog), Effect::Redraw);
            assert!(!app.settings.editing);
            assert!(matches!(app.modal, Modal::None));
            assert!(app.take_requests().is_empty());
            let status = app.current_status().unwrap();
            assert_eq!(status.kind, StatusKind::Warning);
            assert_eq!(
                catalog.plain(Locale::En, status.parts.last().unwrap()),
                "read-only mode"
            );
        }
        // The rows can still be walked and read.
        app.handle_key(ch('j'), &catalog);
        assert!(render_text(&app, 100, 30).contains("VirusTotal API key"));
    }

    /// The `VirusTotal` key is entered masked, shown only as "set" or "not
    /// set", and never appears in a rendered buffer, in the debug output of
    /// the state, or in the log ring buffer, from typing to saving.
    #[test]
    fn api_key_never_appears_in_a_buffer_or_the_log_ring() {
        let catalog = Catalog::new();
        let logs = LogBuffer::new(crate::log::CAPACITY);
        let subscriber = tracing_subscriber::registry().with(LogLayer::new(Arc::clone(&logs)));
        let mut seen: Vec<String> = Vec::new();
        tracing::subscriber::with_default(subscriber, || {
            let mut app = settings_app(Locale::En);
            capture(&mut seen, &app);
            app.settings.selected = row(Field::VtKey);
            app.handle_key(press(KeyCode::Enter), &catalog);
            capture(&mut seen, &app);
            // Typed: one mask character per character, never the text.
            type_text(&mut app, &catalog, TEST_KEY);
            capture(&mut seen, &app);
            let shown = render_text(&app, 100, 30);
            assert!(shown.contains(&"\u{2022}".repeat(TEST_KEY.len())), "{shown}");
            // A paste of a key is masked too.
            app.handle_paste("pasted-key-should-not-show");
            capture(&mut seen, &app);
            assert!(!render_text(&app, 100, 30).contains("pasted-key"));
            // ASCII mode masks with `*`.
            app.ascii = true;
            assert!(render_text(&app, 100, 30).contains(&"*".repeat(TEST_KEY.len())));
            app.ascii = false;
            // Esc drops what was typed; the key is not staged.
            let mut cancelled = app.clone();
            cancelled.handle_key(press(KeyCode::Esc), &catalog);
            assert_eq!(cancelled.settings.draft.as_ref().unwrap().key, KeyDraft::Unchanged);
            assert!(!cancelled.settings.dirty());
            // Enter stages it (the pasted text is part of it, not valid
            // here: the stage test below uses a clean key).
            let mut staged = settings_app(Locale::En);
            staged.settings.selected = row(Field::VtKey);
            staged.handle_key(press(KeyCode::Enter), &catalog);
            type_text(&mut staged, &catalog, TEST_KEY);
            staged.handle_key(press(KeyCode::Enter), &catalog);
            capture(&mut seen, &staged);
            assert!(!staged.settings.editing);
            assert!(staged.settings.dirty());
            assert!(render_text(&staged, 100, 30).contains("new key entered"));
            // The save dialog says "changed", nothing else.
            staged.handle_key(ch('s'), &catalog);
            capture(&mut seen, &staged);
            let shown = render_text(&staged, 100, 30);
            assert!(shown.contains("VirusTotal API key: changed"), "{shown}");
            staged.handle_key(ch('y'), &catalog);
            let Call::SaveSettings(patch) = only_call(&mut staged) else {
                panic!("not a save");
            };
            assert_eq!(patch.vt_api_key, Some(SecretUpdate::Set(TEST_KEY.to_string())));
            seen.push(format!("{patch:?}"));
            seen.push(format!("{:?}", Call::SaveSettings(patch)));
            capture(&mut seen, &staged);
            // Saved: "set", the staged key is gone from the state.
            staged.handle_message(Message::Reply(Reply::SettingsSaved(Ok(Box::new(
                SettingsApplyReceipt::adopted_for_settings(settings("flat", true, None, &["/proc"])),
            )))));
            capture(&mut seen, &staged);
            assert_eq!(staged.settings.draft.as_ref().unwrap().key, KeyDraft::Unchanged);
            assert!(render_text(&staged, 100, 30).contains("set"));
            // The status messages are logged by the loop; do it here.
            for status in staged.status.take_unlogged() {
                let text: Vec<String> = status.parts.iter().map(|m| catalog.plain(Locale::En, m)).collect();
                tracing::info!("{}", text.join(": "));
            }
        });
        for text in &seen {
            assert!(!text.contains(TEST_KEY), "the key is in the output");
            assert!(!text.contains("0123456789abcdef"), "part of the key is in the output");
            assert!(!text.contains("pasted-key"), "the pasted key is in the output");
        }
        logs.with_records(LogLevel::Info, |records, _| {
            assert_ne!(records.len(), 0);
            for record in records {
                for part in [&record.message, &record.target] {
                    let text = part.as_display_string();
                    assert!(!text.contains(TEST_KEY) && !text.contains("0123456789"), "{text}");
                }
            }
        });
    }

    /// A key the SDK would refuse is refused before it is staged.
    #[test]
    fn a_key_with_spaces_or_control_characters_is_not_staged() {
        let catalog = Catalog::new();
        let mut app = settings_app(Locale::En);
        app.settings.selected = row(Field::VtKey);
        app.handle_key(press(KeyCode::Enter), &catalog);
        type_text(&mut app, &catalog, "has a space");
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert_eq!(app.settings.draft.as_ref().unwrap().key, KeyDraft::Unchanged);
        assert!(app.settings.editing, "still in the input, emptied");
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Error));
        assert!(!app.settings.dirty());
        // An empty key is no change.
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert!(!app.settings.editing && !app.settings.dirty());
        // Control characters never enter the input.
        app.handle_key(press(KeyCode::Enter), &catalog);
        app.handle_paste("ab\u{1b}\ncd");
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert_eq!(
            app.settings.draft.as_ref().unwrap().key,
            KeyDraft::Replace(SecretUpdate::Set("abcd".to_string()))
        );
        // `X` removes the stored key when saved, and `X` again takes it back.
        let mut app = settings_app(Locale::En);
        app.settings.selected = row(Field::VtKey);
        assert_eq!(app.handle_key(ch('X'), &catalog), Effect::Redraw);
        assert_eq!(app.settings.draft.as_ref().unwrap().key, KeyDraft::Clear);
        assert!(render_text(&app, 100, 30).contains("will be removed when saved"));
        app.handle_key(ch('s'), &catalog);
        assert!(render_text(&app, 100, 30).contains("VirusTotal API key: removed"));
        app.handle_key(ch('y'), &catalog);
        let Call::SaveSettings(patch) = only_call(&mut app) else {
            panic!("not a save");
        };
        assert_eq!(patch.vt_api_key, Some(SecretUpdate::Clear));
        app.settings.saving = false;
        app.handle_key(ch('X'), &catalog);
        assert_eq!(
            app.settings.draft.as_ref().unwrap().key,
            KeyDraft::Unchanged,
            "taken back"
        );
        // Not on another row, and not when no key is stored.
        app.settings.selected = 0;
        app.handle_key(ch('X'), &catalog);
        assert_eq!(app.settings.draft.as_ref().unwrap().key, KeyDraft::Unchanged);
        app.handle_message(Message::Reply(Reply::SettingsLoaded(Ok(Box::new(settings(
            "flat",
            false,
            None,
            &[],
        ))))));
        app.settings.selected = row(Field::VtKey);
        app.handle_key(ch('X'), &catalog);
        assert_eq!(app.settings.draft.as_ref().unwrap().key, KeyDraft::Unchanged);
    }

    #[test]
    fn excluded_paths_that_hold_the_separator_are_not_edited_here() {
        let catalog = Catalog::new();
        let sep = separator();
        let mut app = settings_app(Locale::En);
        app.handle_message(Message::Reply(Reply::SettingsLoaded(Ok(Box::new(settings(
            "flat",
            false,
            None,
            &["/ok", &format!("/odd{sep}name")],
        ))))));
        let draft = app.settings.draft.as_ref().unwrap();
        assert!(draft.excludes_locked);
        assert!(!draft.dirty(app.settings.original().unwrap()));
        assert!(render_text(&app, 100, 30).contains("not editable here"));
        app.settings.selected = row(Field::ExcludePaths);
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert!(!app.settings.editing);
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Warning));
        // Another change saves without touching the list.
        app.settings.draft.as_mut().unwrap().heuristic.set("70");
        let (patch, _) = app
            .settings
            .draft
            .as_ref()
            .unwrap()
            .patch(app.settings.original().unwrap());
        assert_eq!(patch.exclude_paths, None);
        assert_eq!(patch.heuristic_threshold, Some(70));
    }

    #[test]
    fn paste_never_confirms_settings() {
        let catalog = Catalog::new();
        let mut app = settings_app(Locale::En);
        // Outside an input: ignored.
        assert_eq!(app.handle_paste("99\n"), Effect::None);
        assert!(!app.settings.dirty());
        // In an input: text, never a newline that accepts.
        app.settings.selected = row(Field::ScanThreads);
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert_eq!(app.handle_paste("\n12\n"), Effect::Redraw);
        assert!(app.settings.editing, "a pasted newline does not accept");
        assert_eq!(app.settings.draft.as_ref().unwrap().scan_threads.text(), "412");
        assert!(app.take_requests().is_empty());
        // Capped.
        app.settings.draft.as_mut().unwrap().scan_threads.set("");
        app.handle_paste(&"9".repeat(500));
        assert!(app.settings.draft.as_ref().unwrap().scan_threads.text().len() <= NUMBER_CHARS);
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Warning));
        app.handle_key(press(KeyCode::Esc), &catalog);
        // The dialogs are not answered by a paste.
        app.settings.draft.as_mut().unwrap().scan_threads.set("8");
        app.handle_key(ch('s'), &catalog);
        for text in ["y", "n", "\n", "\r\n", "delete"] {
            assert_eq!(app.handle_paste(text), Effect::None, "{text:?}");
        }
        assert!(matches!(app.modal, Modal::Dialog(_)));
        assert!(app.take_requests().is_empty());
    }

    /// Hostile text in the configuration renders without a raw control
    /// character (plan 6.7).
    #[test]
    fn hostile_text_renders_without_raw_controls_on_the_settings_screen() {
        for raw in crate::sanitize::tests::hostile_paths() {
            let name = raw.to_string_lossy().into_owned();
            let mut app = settings_app(Locale::En);
            let mut hostile = Box::new(settings("mixed", true, Some(&name), &[&name, "/ok"]));
            hostile.source.file = prx_sd_sdk::SdkPath::from(raw);
            app.handle_message(Message::Reply(Reply::SettingsLoaded(Ok(hostile))));
            for (w, h) in [(120, 40), (80, 24), (60, 16)] {
                render_text(&app, w, h);
            }
            app.settings.selected = row(Field::UpdateUrl);
            app.handle_key(press(KeyCode::Enter), &Catalog::new());
            render_text(&app, 80, 24);
            app.handle_key(press(KeyCode::Esc), &Catalog::new());
            app.settings.draft.as_mut().unwrap().scan_threads.set(&name);
            app.handle_key(ch('s'), &Catalog::new());
            render_text(&app, 80, 24);
            app.handle_message(Message::Reply(Reply::SettingsLoaded(Err(SdkError::Corrupt {
                what: "config.json",
                detail: name,
            }))));
            render_text(&app, 80, 24);
        }
    }

    /// A real SDK on a temporary data directory: the form's patch changes
    /// what it names and keeps every other key of `config.json`; the key is
    /// stored and the form says "set".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn saving_through_a_real_sdk_keeps_the_other_keys_of_the_file() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().canonicalize().unwrap().join("data");
        fs::create_dir_all(data_dir.join("signatures")).unwrap();
        fs::create_dir_all(data_dir.join("yara")).unwrap();
        fs::write(
            data_dir.join("config.json"),
            r#"{"scan_threads": 4, "future_key": {"keep": true}, "scan": {"max_file_size": 2048}}"#,
        )
        .unwrap();
        let sdk = Sdk::open(SdkOptions::new(data_dir.clone())).unwrap();
        let source = SdkSource::new(sdk);
        let catalog = Catalog::new();

        let mut app = fixture(Locale::En, sublime());
        app.screen = Screen::Settings;
        app.screen_shown();
        assert!(matches!(only_call(&mut app), Call::SettingsLoad));
        let reply = source.call(Call::SettingsLoad).await;
        app.handle_message(Message::Reply(reply));
        assert!(app.settings.draft.is_some());
        assert!(render_text(&app, 120, 40).contains("Settings are stored in both layouts"));

        app.settings.selected = row(Field::ScanThreads);
        app.handle_key(press(KeyCode::Enter), &catalog);
        app.handle_key(press(KeyCode::Backspace), &catalog);
        type_text(&mut app, &catalog, "2");
        app.handle_key(press(KeyCode::Enter), &catalog);
        app.settings.selected = row(Field::VtKey);
        app.handle_key(press(KeyCode::Enter), &catalog);
        type_text(&mut app, &catalog, TEST_KEY);
        app.handle_key(press(KeyCode::Enter), &catalog);
        app.handle_key(ch('s'), &catalog);
        app.handle_key(ch('y'), &catalog);
        let call = only_call(&mut app);
        assert!(call.changes_state());
        let reply = source.call(call).await;
        app.handle_message(Message::Reply(reply));
        assert!(!app.settings.dirty());
        let expected_status = if app
            .settings
            .last_receipt
            .as_ref()
            .is_some_and(|r| r.apply_state == SettingsApplyState::SavedAndAppliedToLocalEngine)
        {
            StatusKind::Info
        } else {
            StatusKind::Warning
        };
        assert_eq!(app.current_status().map(|s| s.kind), Some(expected_status));
        let shown = render_text(&app, 120, 40);
        assert!(!shown.contains(TEST_KEY), "{shown}");

        let file: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(data_dir.join("config.json")).unwrap()).unwrap();
        assert_eq!(file.get("scan_threads"), Some(&serde_json::json!(2)));
        assert_eq!(file.pointer("/future_key/keep"), Some(&serde_json::json!(true)));
        assert_eq!(file.pointer("/scan/max_file_size"), Some(&serde_json::json!(2048)));
        assert_eq!(file.get("vt_api_key"), Some(&serde_json::json!(TEST_KEY)));
    }

    /// Audit MF-4: under the poll gate the Settings screen neither reads nor
    /// writes `config.json` by path: no load, no save, the actions say why,
    /// and the screen shows the gate's explanation.
    #[test]
    fn settings_gated_sends_no_load_or_save() {
        use crate::owner::Gate;
        let catalog = Catalog::new();
        for gate in [Gate::ForeignOwner { owner: 1000 }, Gate::OwnerUnknown, Gate::ReadOnly] {
            let mut app = fixture(Locale::En, sublime());
            app.status_screen.gate = Some(gate);
            app.handle_key(ch('7'), &catalog);
            assert!(app.take_requests().is_empty(), "{gate:?}: a load was sent");
            let shown = render_text(&app, 100, 30);
            assert!(!shown.contains("Reading the settings"), "{shown}");
            for key in [press(KeyCode::Enter), ch('s'), ch('X')] {
                app.handle_key(key, &catalog);
                assert!(matches!(app.modal, Modal::None));
                assert!(app.take_requests().is_empty(), "{gate:?}");
                assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Warning));
            }
        }
        let mut app = fixture(Locale::En, sublime());
        app.status_screen.gate = Some(Gate::ForeignOwner { owner: 1000 });
        app.handle_key(ch('7'), &catalog);
        assert!(render_text(&app, 100, 30).contains("1000"));
        // Even with a form that was loaded before, and edited: no save.
        let mut app = settings_app(Locale::En);
        app.settings.draft.as_mut().unwrap().heuristic.set("70");
        app.status_screen.gate = Some(Gate::ForeignOwner { owner: 1000 });
        app.handle_key(ch('s'), &catalog);
        assert!(matches!(app.modal, Modal::None));
        assert!(app.take_requests().is_empty());
    }

    /// UI review P1-1: the save and discard confirmations at the smallest
    /// size keep their closing lines, in English and Chinese.
    #[test]
    fn dialogs_at_60x16_keep_their_closing_lines() {
        use crate::i18n::msg as m;
        let catalog = Catalog::new();
        for (name, locale) in [("en", Locale::En), ("zh_cn", Locale::ZhCn)] {
            let mut save = settings_app(locale);
            {
                let draft = save.settings.draft.as_mut().unwrap();
                draft.scan_threads.set("8");
                draft.archives = false;
                draft.excludes.set("/proc:/sys");
            }
            save.handle_key(ch('s'), &catalog);
            assert!(matches!(save.modal, crate::app::Modal::Dialog(_)));
            insta::assert_snapshot!(format!("settings_save_dialog_{name}_60x16"), render_text(&save, 60, 16));
            crate::render_tests::assert_dialog_keeps(&save, &[m::settings_save_note()]);
            let mut discard = settings_app(locale);
            discard.settings.draft.as_mut().unwrap().heuristic.set("70");
            discard.handle_key(press(KeyCode::Esc), &catalog);
            assert!(matches!(discard.modal, crate::app::Modal::Dialog(_)));
            insta::assert_snapshot!(
                format!("settings_discard_dialog_{name}_60x16"),
                render_text(&discard, 60, 16)
            );
            crate::render_tests::assert_dialog_keeps(&discard, &[m::settings_discard_body()]);
        }
    }

    /// UI review R2-P2-3: merged dimmed hints keep the action names, and a
    /// key that an available action has is not shown dimmed as well.
    #[test]
    fn footer_names_the_merged_actions_and_lists_esc_once() {
        let clean = render_text(&settings_app(Locale::En), 80, 24);
        assert!(clean.contains("Save, Discard"), "{clean}");
        let mut failed = fixture(Locale::En, sublime());
        failed.screen = Screen::Settings;
        failed.handle_message(Message::Reply(Reply::SettingsLoaded(Err(SdkError::Corrupt {
            what: "config.json",
            detail: "expected value".into(),
        }))));
        let shown = render_text(&failed, 80, 24);
        let escs = shown
            .lines()
            .skip_while(|row| !row.starts_with('\u{2514}'))
            .flat_map(str::split_whitespace)
            .filter(|token| *token == "Esc")
            .count();
        assert_eq!(escs, 1, "{shown}");
    }

    /// UI review P2-17: a corrupt configuration file is named, with what to
    /// do.
    #[test]
    fn corrupt_configuration_names_the_file_and_the_next_step() {
        let mut failed = fixture(Locale::En, sublime());
        failed.screen = Screen::Settings;
        failed.handle_message(Message::Reply(Reply::SettingsLoaded(Err(SdkError::Corrupt {
            what: "config.json",
            detail: "expected value at line 1 column 1".into(),
        }))));
        let shown = render_text(&failed, 120, 30);
        assert!(
            shown.contains("Fix or move /home/user/.prx-sd/config.json; the TUI does not overwrite it."),
            "{shown}"
        );
    }

    /// UI review P2-15 and P2-16: the key row says how to remove the key,
    /// the staged key is not described twice, the number of problem rows is
    /// shown and the selected row's message is wrapped, not cut.
    #[test]
    fn key_row_and_problem_messages_are_complete() {
        let catalog = Catalog::new();
        let mut app = settings_app(Locale::En);
        app.settings.selected = Field::ALL.iter().position(|f| *f == Field::VtKey).unwrap();
        let shown = render_text(&app, 120, 30);
        assert!(shown.contains("never shown; X removes it"), "{shown}");
        {
            let draft = app.settings.draft.as_mut().unwrap();
            draft.scan_threads.set("0");
            draft.update_url.set("http://example.org/");
        }
        app.settings.selected = Field::ALL.iter().position(|f| *f == Field::UpdateUrl).unwrap();
        let shown = render_text(&app, 80, 24);
        assert!(shown.contains("2 rows need fixing"), "{shown}");
        let problem = {
            let draft = app.settings.draft.as_ref().unwrap();
            let Load::Loaded(original) = &app.settings.load else {
                panic!("not loaded");
            };
            draft.problem(Field::UpdateUrl, original).unwrap().msg()
        };
        let want = crate::render_tests::squash(&catalog.plain(Locale::En, &problem));
        let squashed = crate::render_tests::squash(&shown.replace('\u{2502}', ""));
        assert!(squashed.contains(&want), "{want}\n{shown}");
    }
}
