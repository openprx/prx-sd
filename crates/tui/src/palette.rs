//! The command palette (plan 6.3): `:` or `Ctrl-P` opens a list of every
//! action of the registry, every screen and every "CLI only" entry,
//! filtered as the user types by a case-insensitive subsequence match on
//! the translated title, the English title, the titles in the other
//! shipped languages, the action id and the CLI words. `Enter` switches to
//! the owning screen and runs the action (destructive ones through their
//! confirmation); `Esc` closes. Unavailable actions stay listed, dimmed,
//! with the reason.

use crossterm::event::KeyEvent;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::widgets::{Block, Clear};

use crate::app::{App, Effect, Modal, StatusKind};
use crate::i18n::render::{Painted, Painter, Run};
use crate::i18n::{Catalog, Locale, Msg, msg};
use crate::keys;
use crate::registry::{ACTIONS, Action, CLI_ONLY, CliOnly, Scope};
use crate::sanitize::{SafeText, is_forbidden};
use crate::theme::Token;
use crate::widgets::{centered, scroll_marks};

/// Characters kept in the filter.
const QUERY_MAX: usize = 256;

/// The palette's state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PaletteState {
    /// The filter as typed; control and invisible characters are dropped
    /// on input, and it is drawn through the sanitiser.
    pub(crate) query: String,
    pub(crate) selected: usize,
}

impl PaletteState {
    /// Insert typed or pasted text into the filter.
    pub(crate) fn insert(&mut self, text: &str) {
        let room = QUERY_MAX.saturating_sub(self.query.chars().count());
        self.query.extend(text.chars().filter(|c| !is_forbidden(*c)).take(room));
        self.selected = 0;
    }
}

/// One palette entry.
#[derive(Debug, Clone, Copy)]
pub enum Entry {
    Action(&'static Action),
    Cli(&'static CliOnly),
}

impl Entry {
    pub(crate) fn title(self) -> Msg {
        match self {
            Self::Action(a) => (a.title)(),
            Self::Cli(c) => (c.title)(),
        }
    }

    #[cfg(test)]
    const fn id(self) -> &'static str {
        match self {
            Self::Action(a) => a.id,
            Self::Cli(c) => c.id,
        }
    }

    /// Words matched besides the titles: the id, the aliases, and the
    /// command of a CLI only entry (plans 6.3 and 6.10 as amended). The id
    /// counts whole only for a query with a dot (`:status.refresh`);
    /// otherwise only its last segment does, so that the `screen.` prefix
    /// does not make `sc` match every screen (batch 3b UI review P2-3).
    fn words(self, query: &str) -> Vec<&'static str> {
        let id = |id: &'static str| {
            if query.contains('.') {
                id
            } else {
                id.rsplit('.').next().unwrap_or(id)
            }
        };
        match self {
            Self::Action(a) => {
                let mut words = vec![id(a.id)];
                words.extend(a.aliases);
                words
            }
            Self::Cli(c) => vec![id(c.id), c.command],
        }
    }
}

/// Every entry: the registry's actions (screens included), then the CLI
/// only entries.
pub fn all_entries() -> Vec<Entry> {
    ACTIONS
        .iter()
        .map(Entry::Action)
        .chain(CLI_ONLY.iter().map(Entry::Cli))
        .collect()
}

/// Whether `query` is a case-insensitive subsequence of `text`; spaces in
/// the query are ignored.
pub fn subsequence(query: &str, text: &str) -> bool {
    let mut haystack = text.chars().flat_map(char::to_lowercase);
    query
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .all(|q| haystack.any(|h| h == q))
}

/// How well an entry matches, best first (batch 3b UI review P2-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    /// The visible title, or one of its words, starts with the query.
    TitleStart,
    /// The visible title contains the query.
    TitleSubstring,
    /// The query is a subsequence of the visible title.
    TitleSubsequence,
    /// A subsequence of the English title or of a title in another shipped
    /// language (`:scan` works in every locale).
    OtherTitle,
    /// A subsequence of an alias, the CLI command or the id's last segment.
    Word,
}

/// The query, lower case, without spaces.
fn folded(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect()
}

/// The rank of an entry for a non-empty query; `None` when it does not
/// match.
fn rank(entry: Entry, query: &str, catalog: &Catalog, locale: Locale) -> Option<Rank> {
    let title = entry.title();
    let visible = catalog.plain(locale, &title);
    let q = folded(query);
    let lower = visible.to_lowercase();
    let word_start = lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|word| folded(word).starts_with(&q));
    if folded(&lower).starts_with(&q) || word_start {
        return Some(Rank::TitleStart);
    }
    if folded(&lower).contains(&q) {
        return Some(Rank::TitleSubstring);
    }
    if subsequence(query, &visible) {
        return Some(Rank::TitleSubsequence);
    }
    if Locale::ALL
        .iter()
        .any(|l| subsequence(query, &catalog.plain(*l, &title)))
    {
        return Some(Rank::OtherTitle);
    }
    entry
        .words(query)
        .iter()
        .any(|word| subsequence(query, word))
        .then_some(Rank::Word)
}

/// The entries matching `query`: the best matches first, in registry order
/// within each rank. An empty query lists every entry in registry order.
pub fn matching(query: &str, catalog: &Catalog, locale: Locale) -> Vec<Entry> {
    if query.trim().is_empty() {
        return all_entries();
    }
    let mut ranked: Vec<(Rank, Entry)> = all_entries()
        .into_iter()
        .filter_map(|entry| rank(entry, query, catalog, locale).map(|r| (r, entry)))
        .collect();
    ranked.sort_by_key(|(r, _)| *r);
    ranked.into_iter().map(|(_, entry)| entry).collect()
}

impl App {
    /// Keys while the palette is open.
    pub(crate) fn palette_key(&mut self, name: &str, key: KeyEvent, catalog: &Catalog) -> Effect {
        let Modal::Palette(state) = &mut self.modal else {
            return Effect::None;
        };
        let count = matching(&state.query, catalog, self.locale).len();
        let last = count.saturating_sub(1);
        match name {
            keys::ESC => self.modal = Modal::None,
            keys::ENTER => {
                let chosen = matching(&state.query, catalog, self.locale)
                    .get(state.selected)
                    .copied();
                return chosen.map_or(Effect::None, |entry| self.choose(entry));
            }
            keys::UP | "Ctrl-P" => state.selected = state.selected.checked_sub(1).unwrap_or(last),
            keys::DOWN | "Ctrl-N" => state.selected = if state.selected >= last { 0 } else { state.selected + 1 },
            keys::PAGE_UP => state.selected = state.selected.saturating_sub(10),
            keys::PAGE_DOWN => state.selected = (state.selected + 10).min(last),
            keys::HOME => state.selected = 0,
            keys::END => state.selected = last,
            keys::BACKSPACE => {
                state.query.pop();
                state.selected = 0;
            }
            _ => match key.code {
                crossterm::event::KeyCode::Char(c) if !name.starts_with("Ctrl-") => {
                    state.insert(&c.to_string());
                }
                _ => return Effect::None,
            },
        }
        Effect::Redraw
    }

    /// Run a chosen entry: close the palette, switch to the owning screen,
    /// run the action. A CLI only entry shows its command.
    fn choose(&mut self, entry: Entry) -> Effect {
        match entry {
            Entry::Cli(cli) => {
                self.modal = Modal::None;
                self.push_status(
                    StatusKind::Info,
                    vec![(cli.title)(), msg::palette_cli_run(&SafeText::new(cli.command))],
                );
                Effect::Redraw
            }
            Entry::Action(action) => {
                if let Some(reason) = action.unavailable(self) {
                    // Stays open: the reason is in the list and the status line.
                    self.push_status(StatusKind::Warning, vec![(action.title)(), reason]);
                    return Effect::Redraw;
                }
                self.modal = Modal::None;
                if let Scope::Screen(screen) = action.scope {
                    self.switch_to(screen);
                }
                match self.invoke(action) {
                    Effect::None => Effect::Redraw,
                    effect => effect,
                }
            }
        }
    }
}

/// Draw the palette.
pub fn render(app: &App, state: &PaletteState, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let entries = matching(&state.query, p.catalog(), app.locale);
    let width = area.width.saturating_sub(2).clamp(20, 76);
    let wanted = u16::try_from(entries.len())
        .unwrap_or(u16::MAX)
        .saturating_add(4)
        .max(6);
    let height = wanted.min(area.height);
    let rect = centered(area, width, height);
    p.render(frame, Clear, rect);
    let title = p.fit(
        vec![
            Run::Pad(1, Token::SurfaceRaised),
            p.run(&msg::palette_title(), Token::Accent),
            Run::Pad(1, Token::SurfaceRaised),
        ],
        usize::from(width),
    );
    let block = Painter::bordered(
        p.titled(
            Block::bordered()
                .border_style(p.theme().style(Token::BorderFocus))
                .style(p.theme().style(Token::SurfaceRaised)),
            title,
        ),
        app.ascii,
    );
    let inner = block.inner(rect);
    p.render(frame, block, rect);
    let w = usize::from(inner.width);
    let mut lines: Vec<Painted> = Vec::new();
    // The filter line: the prompt, the query, a cursor mark.
    let query = SafeText::new(&state.query);
    let prompt = SafeText::new(keys::PALETTE);
    let mut runs = vec![
        Run::Pad(1, Token::SurfaceRaised),
        Run::Text(prompt, Token::KeyHint),
        Run::Pad(1, Token::SurfaceRaised),
    ];
    if state.query.is_empty() {
        runs.push(p.run(&msg::palette_filter_placeholder(), Token::TextMuted));
    } else {
        // The end of a long query stays visible.
        let room = w.saturating_sub(4);
        let shown = if query.width() > room {
            query.truncate_start(room, p.marker())
        } else {
            query
        };
        runs.push(Run::Text(shown, Token::Text));
        runs.push(Run::Text(SafeText::new(p.marker().cursor()), Token::Accent));
    }
    // The number of matches out of all entries, on the right.
    let count = p.run(
        &msg::palette_count(
            u64::try_from(entries.len()).unwrap_or(u64::MAX),
            u64::try_from(all_entries().len()).unwrap_or(u64::MAX),
        ),
        Token::TextMuted,
    );
    let used: usize = runs.iter().map(Run::width).sum();
    if used + 2 + count.width() < w {
        runs.push(Run::Pad(w - used - count.width() - 1, Token::SurfaceRaised));
        runs.push(count);
    }
    lines.push(p.fit(runs, w));
    lines.push(p.fit(vec![Run::Pad(w, Token::SurfaceRaised)], w));
    let rows = usize::from(inner.height).saturating_sub(2);
    if entries.is_empty() {
        lines.push(p.fit(
            vec![
                Run::Pad(1, Token::SurfaceRaised),
                p.run(&msg::palette_no_match(), Token::TextMuted),
            ],
            w,
        ));
    }
    let selected = state.selected.min(entries.len().saturating_sub(1));
    let first = selected.saturating_sub(rows.saturating_sub(1));
    for (i, entry) in entries.iter().enumerate().skip(first).take(rows) {
        lines.push(entry_line(app, p, *entry, i == selected, w));
    }
    p.render(frame, lines, inner);
    scroll_marks(p, frame, rect, first > 0, first + rows < entries.len());
}

/// One row: mark, title, and on the right the key, the command of a CLI
/// only entry, or the reason an action is unavailable (dimmed).
fn entry_line(app: &App, p: &Painter<'_>, entry: Entry, selected: bool, w: usize) -> Painted {
    let base = if selected {
        Token::Selection
    } else {
        Token::SurfaceRaised
    };
    let (title_token, right): (Token, Option<(SafeText, Token)>) = match entry {
        Entry::Action(action) => action.unavailable(app).map_or_else(
            || {
                (
                    if selected { Token::Selection } else { Token::Text },
                    action.key().map(|k| (SafeText::new(k), Token::KeyHint)),
                )
            },
            // The title is dimmed; the reason is read, so it keeps the
            // contrast of muted text (batch 3b UI review P2-6).
            |reason| (Token::TextDim, Some((p.text(&reason).0, Token::TextMuted))),
        ),
        Entry::Cli(cli) => (
            if selected { Token::Selection } else { Token::Text },
            Some((
                p.text(&msg::palette_cli_only(&SafeText::new(cli.command))).0,
                Token::TextMuted,
            )),
        ),
    };
    let mark = if selected {
        Run::Text(SafeText::new(p.marker().current()), Token::Selection)
    } else {
        Run::Pad(1, base)
    };
    let (title, missing) = p.text(&entry.title());
    let title_token = if missing { Token::TextDim } else { title_token };
    let right_width = right.as_ref().map_or(0, |(t, _)| t.width().min(w / 2));
    let title_room = w.saturating_sub(2 + right_width + 2);
    let title = title.truncate_end(title_room, p.marker());
    let mut runs = vec![mark, Run::Pad(1, base)];
    let used = 2 + title.width();
    runs.push(Run::Text(title, title_token));
    if let Some((text, token)) = right {
        let text = text.truncate_end(right_width, p.marker());
        let gap = w.saturating_sub(used + text.width() + 1).max(1);
        runs.push(Run::Pad(gap, base));
        runs.push(Run::Text(
            text,
            if selected && token != Token::TextDim {
                Token::Selection
            } else {
                token
            },
        ));
        runs.push(Run::Pad(1, base));
    } else {
        runs.push(Run::Pad(w.saturating_sub(used), base));
    }
    p.fit(runs, w)
}

#[cfg(test)]
mod tests {
    use crossterm::event::KeyCode;
    use prx_sd_sdk::JobKind;

    use super::*;
    use crate::app::tests::{ch, ctrl, fixture, press, sublime};
    use crate::app::{Button, Job};
    use crate::registry::{Command, Footer, footer_hints};
    use crate::screen::Screen;

    fn open(app: &mut App, catalog: &Catalog) {
        assert_eq!(app.handle_key(ch(':'), catalog), Effect::Redraw);
        assert!(matches!(app.modal, Modal::Palette(_)));
    }

    fn type_text(app: &mut App, catalog: &Catalog, text: &str) {
        for c in text.chars() {
            app.handle_key(ch(c), catalog);
        }
    }

    fn query_ids(query: &str, catalog: &Catalog, locale: Locale) -> Vec<&'static str> {
        matching(query, catalog, locale).iter().map(|e| e.id()).collect()
    }

    #[test]
    fn palette_lists_every_registered_action_and_screen() {
        let catalog = Catalog::new();
        let ids = query_ids("", &catalog, Locale::En);
        for action in &ACTIONS {
            assert!(ids.contains(&action.id), "{} missing", action.id);
        }
        for screen in Screen::ALL {
            assert!(
                ACTIONS
                    .iter()
                    .any(|a| a.command == Command::Go(screen) && ids.contains(&a.id)),
                "{screen:?}"
            );
        }
        for cli in &CLI_ONLY {
            assert!(ids.contains(&cli.id));
        }
        assert_eq!(ids.len(), ACTIONS.len() + CLI_ONLY.len());
        // Ids are unique, every title is translated in every locale.
        let mut unique = ids.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), ids.len());
        for entry in all_entries() {
            for locale in Locale::ALL {
                let parts = catalog.format(locale, &entry.title());
                assert!(!parts.iter().any(|p| matches!(p, crate::i18n::Part::MissingKey(_))));
            }
        }
        // `Ctrl-P` opens it too.
        let mut app = fixture(Locale::En, sublime());
        app.handle_key(ctrl('p'), &catalog);
        assert!(matches!(app.modal, Modal::Palette(_)));
    }

    #[test]
    fn palette_filters_by_subsequence_on_translated_title_english_title_and_id() {
        let catalog = Catalog::new();
        assert!(subsequence("qnt", "Quarantine"));
        assert!(subsequence("QUAR LIST", "quarantine list"));
        assert!(!subsequence("tq", "Quarantine"));
        // Translated title in zh-CN.
        let zh = query_ids("\u{9694}\u{79bb}", &catalog, Locale::ZhCn);
        assert!(zh.contains(&"screen.quarantine"), "{zh:?}");
        // English title while the UI is in zh-CN.
        let en_in_zh = query_ids("quarantine", &catalog, Locale::ZhCn);
        assert!(en_in_zh.contains(&"screen.quarantine"), "{en_in_zh:?}");
        // The id, in every locale (`:status.refresh`).
        for locale in Locale::ALL {
            assert_eq!(query_ids("status.refresh", &catalog, locale), ["status.refresh"]);
        }
        // Chinese screen names match while the UI is in English, and the
        // CLI's words are aliases (batch 3a UI review P3-8).
        assert!(query_ids("\u{8bbe}\u{7f6e}", &catalog, Locale::En).contains(&"screen.settings"));
        for (alias, id) in [
            ("config", "screen.settings"),
            ("adblock", "screen.network"),
            ("update", "screen.signatures"),
            ("quarantine list", "screen.quarantine"),
            ("scan-memory", "cli.scan-memory"),
        ] {
            assert!(query_ids(alias, &catalog, Locale::En).contains(&id), "{alias}");
        }
        assert_eq!(query_ids("zzzz", &catalog, Locale::En), [] as [&str; 0]);
        // Ranking (batch 3b UI review P2-3): a title that starts with the
        // query, or has a word that does, comes first; then a title that
        // contains it; then a subsequence of the title; then other
        // languages; then aliases, commands and ids.
        let sta = query_ids("sta", &catalog, Locale::En);
        assert_eq!(sta.first(), Some(&"screen.status"), "{sta:?}");
        let rest: Vec<&str> = sta.iter().skip(1).copied().collect();
        let refresh = rest.iter().position(|id| *id == "status.refresh").unwrap();
        let community = rest.iter().position(|id| *id == "cli.community").unwrap();
        assert!(refresh < community, "{sta:?}");
        // "re": "Quarantine" matches only as a subsequence and comes first
        // in the registry; the titles that start with "Re" come before it.
        let re = query_ids("re", &catalog, Locale::En);
        assert_eq!(re.first(), Some(&"status.refresh"), "{re:?}");
        let pos = |id| re.iter().position(|x| *x == id).unwrap();
        assert!(pos("global.redraw") < pos("global.previous"), "{re:?}");
        assert!(pos("global.previous") < pos("screen.quarantine"), "{re:?}");
        let ids = query_ids("sig", &catalog, Locale::En);
        assert_eq!(ids.first(), Some(&"screen.signatures"), "{ids:?}");
        let ids = query_ids("refr", &catalog, Locale::En);
        assert_eq!(ids.first(), Some(&"status.refresh"), "{ids:?}");
        // The `screen.` id prefix no longer makes `sc` match every screen,
        // and `scan` does not match Quarantine through its id.
        let sc = query_ids("sc", &catalog, Locale::En);
        assert!(
            !sc.contains(&"screen.network") && !sc.contains(&"screen.logs"),
            "{sc:?}"
        );
        assert_eq!(sc.first(), Some(&"screen.scan"), "{sc:?}");
        assert!(!query_ids("scan", &catalog, Locale::En).contains(&"screen.quarantine"));
        // A query with a dot still matches the whole id.
        assert_eq!(
            query_ids("screen.logs", &catalog, Locale::En).first(),
            Some(&"screen.logs")
        );
        // In zh-CN the Chinese title ranks first, the English one still
        // matches.
        let zh = query_ids("\u{72b6}\u{6001}", &catalog, Locale::ZhCn);
        assert_eq!(zh.first(), Some(&"screen.status"), "{zh:?}");
        let en_in_zh = query_ids("logs", &catalog, Locale::ZhCn);
        assert_eq!(en_in_zh.first(), Some(&"screen.logs"), "{en_in_zh:?}");
        // Typing filters; Backspace widens again.
        let mut app = fixture(Locale::En, sublime());
        open(&mut app, &catalog);
        type_text(&mut app, &catalog, "logs");
        let Modal::Palette(state) = &app.modal else { panic!() };
        assert_eq!(state.query, "logs");
        app.handle_key(press(KeyCode::Backspace), &catalog);
        let Modal::Palette(state) = &app.modal else { panic!() };
        assert_eq!(state.query, "log");
        // Pasted text goes into the filter and never activates anything;
        // control characters are dropped.
        assert_eq!(app.handle_paste("s\n\u{1b}[2J"), Effect::Redraw);
        let Modal::Palette(state) = &app.modal else { panic!() };
        assert_eq!(state.query, "logs[2J");
    }

    /// Choosing an action switches to its screen and runs it.
    #[test]
    fn palette_runs_actions_on_their_screen() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        app.screen = Screen::Scan;
        open(&mut app, &catalog);
        type_text(&mut app, &catalog, "status.refresh");
        assert_eq!(app.handle_key(press(KeyCode::Enter), &catalog), Effect::Refresh);
        assert_eq!(app.screen, Screen::Status);
        assert!(matches!(app.modal, Modal::None));
        open(&mut app, &catalog);
        type_text(&mut app, &catalog, "screen.logs");
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert_eq!(app.screen, Screen::Logs);
        // Esc closes without running anything.
        open(&mut app, &catalog);
        assert_eq!(app.handle_key(press(KeyCode::Esc), &catalog), Effect::Redraw);
        assert!(matches!(app.modal, Modal::None));
    }

    /// Quit chosen from the palette while a job runs goes through the
    /// confirmation, like the key (plan 6.3).
    #[test]
    fn palette_runs_destructive_action_through_confirmation() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        app.jobs.push(Job {
            kind: JobKind::Scan,
            progress: Some(5),
        });
        for id in ["global.quit", "global.quit-now"] {
            app.modal = Modal::None;
            open(&mut app, &catalog);
            type_text(&mut app, &catalog, id);
            let Modal::Palette(state) = &app.modal else { panic!() };
            let first = matching(&state.query, &catalog, app.locale).first().map(|e| e.id());
            assert_eq!(first, Some(id));
            assert_eq!(app.handle_key(press(KeyCode::Enter), &catalog), Effect::Redraw, "{id}");
            let Modal::Confirm(confirm) = app.modal else {
                panic!("{id}: no confirmation");
            };
            assert_eq!(confirm.focus, Button::Cancel);
        }
        assert_eq!(
            app.handle_key(ch('y'), &catalog),
            Effect::Quit(crate::ExitStatus::Interrupted)
        );
    }

    #[test]
    fn palette_shows_unavailable_actions_dimmed_with_reason() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        // No job runs: "Go to running scan" is listed, with its reason.
        let ids = query_ids("job.scan", &catalog, Locale::En);
        assert_eq!(ids, ["job.scan"]);
        assert!(
            ACTIONS
                .iter()
                .find(|a| a.id == "job.scan")
                .unwrap()
                .unavailable(&app)
                .is_some()
        );
        // Rendered: the row is dimmed and carries the reason.
        // Four job entries match "job."; the scan is the first, selected
        // one, so check the second, unselected one.
        let second = ACTIONS.iter().find(|a| a.id == "job.signature-update").unwrap();
        let reason = second.unavailable(&app).unwrap();
        let shown = crate::render_tests::render_palette(&app, "job.", 80, 24);
        let reason_text = catalog.plain(Locale::En, &reason);
        assert!(shown.text.contains(&reason_text), "{}", shown.text);
        // The reason is read: muted, not dimmed (batch 3b UI review P2-6).
        assert!(shown.drawn_in(&reason_text, Token::TextMuted), "{}", shown.text);
        let title = catalog.plain(Locale::En, &(second.title)());
        assert!(shown.drawn_in(&title, Token::TextDim), "{}", shown.text);
        // Choosing it does nothing but report the reason; the palette stays.
        open(&mut app, &catalog);
        type_text(&mut app, &catalog, "job.scan");
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert!(matches!(app.modal, Modal::Palette(_)));
        assert_eq!(app.screen, Screen::Status);
        assert_eq!(app.status.current().map(|s| s.kind), Some(StatusKind::Warning));
        // A state-changing action is unavailable in read-only mode.
        app.read_only = true;
        let fake = Action {
            state_changing: true,
            ..*ACTIONS.iter().find(|a| a.id == "status.refresh").unwrap()
        };
        assert_eq!(fake.unavailable(&app), Some(msg::palette_reason_read_only()));
    }

    #[test]
    fn cli_only_entries_show_the_command() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::ZhCn, sublime());
        let shown = crate::render_tests::render_palette(&app, "rootkit", 80, 24);
        assert!(shown.text.contains("sd check-rootkit"), "{}", shown.text);
        open(&mut app, &catalog);
        type_text(&mut app, &catalog, "cli.check-rootkit");
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert!(matches!(app.modal, Modal::None));
        let status = app.status.current().unwrap();
        assert_eq!(status.kind, StatusKind::Info);
        let text: String = status.parts.iter().map(|m| catalog.plain(Locale::ZhCn, m)).collect();
        assert!(text.contains("sd check-rootkit"), "{text}");
        // Every CLI only command is a real `sd` subcommand line.
        for cli in &CLI_ONLY {
            assert!(cli.command.starts_with("sd "), "{}", cli.command);
        }
    }

    /// One registry feeds the footer, Help and the palette: every footer
    /// hint and every Help row is an action of the registry, and every
    /// action of the screen is in Help and the palette.
    #[test]
    fn registry_feeds_footer_help_and_palette() {
        let catalog = Catalog::new();
        for screen in Screen::ALL {
            let mut app = fixture(Locale::En, sublime());
            app.screen = screen;
            let hints = footer_hints(&app);
            for hint in &hints {
                assert!(
                    ACTIONS.iter().any(|a| a.applies_on(screen)
                        && (a.key() == Some(hint.key) || matches!(a.footer, Footer::Group(g) if g.key() == hint.key))),
                    "{screen:?}: footer hint {} not in the registry",
                    hint.key
                );
            }
            let keys_shown: Vec<&str> = hints.iter().map(|h| h.key).collect();
            assert_eq!(keys_shown.first(), Some(&keys::SCREENS));
            assert_eq!(keys_shown.get(1), Some(&keys::PALETTE));
            assert!(keys_shown.contains(&keys::HELP) && keys_shown.contains(&keys::QUIT));
            for action in ACTIONS.iter().filter(|a| a.scope == Scope::Screen(screen)) {
                // A `WhenAvailable` action is in the footer exactly while it is available.
                let expected = !matches!(action.footer, Footer::WhenAvailable(_)) || action.unavailable(&app).is_none();
                assert_eq!(keys_shown.contains(&action.key().unwrap()), expected, "{}", action.id);
            }
            let help = crate::help::rows(&app);
            let palette = query_ids("", &catalog, Locale::En);
            for action in ACTIONS.iter().filter(|a| a.applies_on(screen)) {
                assert!(
                    help.iter().any(
                        |r| matches!(&r.kind, crate::help::RowKind::Key { text, .. } if *text == (action.title)())
                    ),
                    "{} not in Help",
                    action.id
                );
                assert!(palette.contains(&action.id), "{} not in the palette", action.id);
            }
            // The keys do what the registry says.
            for action in ACTIONS.iter().filter(|a| a.applies_on(screen)) {
                for key in action.keys {
                    let found = crate::registry::action_for_key(screen, key).unwrap();
                    // A screen's own action goes before a global one on the
                    // same key (`Esc` discards the Settings edits before it
                    // dismisses a message); nothing else may shadow.
                    if found.id != action.id {
                        assert!(
                            matches!(found.scope, Scope::Screen(_)) && action.scope == Scope::Global,
                            "{} shadows {} on {key}",
                            found.id,
                            action.id
                        );
                    }
                }
            }
        }
    }
}
