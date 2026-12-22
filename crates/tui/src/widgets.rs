//! Rendering of the shell: header, navigation, content, footer, modals and
//! the too-small screen. A pure function of the state ([`render`]).

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::symbols::border;
use ratatui::widgets::Block;

use crate::app::{App, Modal, StatusKind};
use crate::i18n::render::{Painted, Painter, Run};
use crate::i18n::sdk::Localize;
use crate::i18n::{Catalog, Msg, msg};
use crate::registry::{NEVER_DROPPED, footer_hints};
use crate::sanitize::{Marker, SafeText};
use crate::screen::Screen;
use crate::theme::Token;
use crate::{cli_commands, dialog, help, palette, screens, wrap};

/// Minimum terminal size (plan 6.5).
pub const MIN_WIDTH: u16 = 60;
pub const MIN_HEIGHT: u16 = 16;
/// From this width on the navigation is a sidebar, below it a tab row.
pub const WIDE: u16 = 100;

/// The product name; never translated.
const PRODUCT: &str = "Sylvode SD";

/// Borders in ASCII mode.
const ASCII_BORDER: border::Set<'static> = border::Set {
    top_left: "+",
    top_right: "+",
    bottom_left: "+",
    bottom_right: "+",
    vertical_left: "|",
    vertical_right: "|",
    horizontal_top: "-",
    horizontal_bottom: "-",
};

/// The border set for the symbol mode.
pub const fn border_set(ascii: bool) -> border::Set<'static> {
    if ascii { ASCII_BORDER } else { border::PLAIN }
}

/// A rectangle of at most `width` x `height` centred in `area`.
pub fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    }
}

/// Where modals go: inside the content frame, so that no edge of the frame
/// underneath shows next to the modal's own, at every size (batch 3b UI
/// review P2-1). The palette, Help and the dialogs share this rule.
pub const fn modal_area(content: Rect) -> Rect {
    Rect {
        x: content.x.saturating_add(1),
        y: content.y.saturating_add(1),
        width: content.width.saturating_sub(2),
        height: content.height.saturating_sub(2),
    }
}

/// The body of a screen inside its content frame: one cell of margin left
/// and right, one row below the title.
const fn content_body(content: Rect) -> Rect {
    let inner = modal_area(content);
    Rect {
        x: inner.x.saturating_add(1),
        y: inner.y.saturating_add(1),
        width: inner.width.saturating_sub(2),
        height: inner.height.saturating_sub(1),
    }
}

/// Scroll marks on the right of a frame: the "more above" mark on its top
/// border when rows are hidden above, the "more below" mark on its bottom
/// border when rows are hidden below (batch 3b UI review P2-2).
pub fn scroll_marks(p: &Painter<'_>, frame: &mut Frame<'_>, rect: Rect, above: bool, below: bool) {
    if rect.width < 6 || rect.height < 2 {
        return;
    }
    let x = rect.right().saturating_sub(3);
    for (show, y, mark) in [
        (above, rect.y, p.marker().more_above()),
        (below, rect.bottom().saturating_sub(1), p.marker().more_below()),
    ] {
        if show {
            let cell = Rect {
                x,
                y,
                width: 1,
                height: 1,
            };
            p.render(
                frame,
                vec![p.fit(vec![Run::Text(SafeText::new(mark), Token::Accent)], 1)],
                cell,
            );
        }
    }
}

/// Draw the whole frame.
pub fn render(app: &App, catalog: &Catalog, frame: &mut Frame<'_>) {
    let p = Painter::new(catalog, app.locale, app.theme, app.ascii);
    let area = frame.area();
    p.render(frame, Block::new().style(p.theme().style(Token::Surface)), area);
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        render_too_small(&p, frame, area);
        return;
    }
    let width = usize::from(area.width);
    let status_rows = status_lines(app, &p, width);
    let status_height = u16::try_from(status_rows.len().max(1)).unwrap_or(1);
    let footer_height_of = |hints: &[Painted]| u16::try_from(hints.len()).unwrap_or(1).saturating_add(status_height);
    // While the Status or Network body overflows, the footer says how to
    // scroll it.
    let mut hint_rows = footer_lines(app, &p, width, false);
    if matches!(app.screen, Screen::Status | Screen::Network) {
        let content = content_body(content_rect(area, footer_height_of(&hint_rows), &p));
        let overflows = match app.screen {
            Screen::Network => screens::network::overflows(app, &p, content),
            _ => screens::status::overflows(app, &p, content),
        };
        if overflows {
            hint_rows = footer_lines(app, &p, width, true);
        }
    }
    let footer_height = footer_height_of(&hint_rows);
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Fill(1),
        Constraint::Length(footer_height),
    ])
    .areas(area);
    render_header(app, &p, frame, header);
    let content = if area.width >= WIDE {
        let width = sidebar_width(&p);
        let [side, content] = Layout::horizontal([Constraint::Length(width), Constraint::Fill(1)]).areas(body);
        render_sidebar(app, &p, frame, side);
        content
    } else {
        let [tabs, content] = Layout::vertical([Constraint::Length(1), Constraint::Fill(1)]).areas(body);
        render_tabs(app, &p, frame, tabs);
        content
    };
    render_footer(&p, frame, footer, hint_rows, status_rows);
    render_content(app, &p, frame, content);
    let modal = modal_area(content);
    match &app.modal {
        Modal::None => {}
        Modal::Palette(state) => palette::render(app, state, &p, frame, modal),
        Modal::Help { offset } => help::render(app, *offset, &p, frame, modal),
        Modal::Confirm(confirm) => dialog::render(app, confirm, &p, frame, modal),
        Modal::Dialog(d) => dialog::render_dialog(app, d, &p, frame, modal),
    }
}

/// The content frame for a footer of `footer_height` rows.
fn content_rect(area: Rect, footer_height: u16, p: &Painter<'_>) -> Rect {
    let [_, body, _] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Fill(1),
        Constraint::Length(footer_height),
    ])
    .areas(area);
    if area.width >= WIDE {
        let [_, content] = Layout::horizontal([Constraint::Length(sidebar_width(p)), Constraint::Fill(1)]).areas(body);
        content
    } else {
        let [_, content] = Layout::vertical([Constraint::Length(1), Constraint::Fill(1)]).areas(body);
        content
    }
}

fn width_of(area: Rect) -> usize {
    usize::from(area.width)
}

fn render_too_small(p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let message = msg::common_too_small(
        u64::from(area.width),
        u64::from(area.height),
        u64::from(MIN_WIDTH),
        u64::from(MIN_HEIGHT),
        &SafeText::new(cli_commands::STATUS),
        &SafeText::new(crate::keys::QUIT),
    );
    let inner = Rect {
        x: area.x.saturating_add(1),
        y: area.y.saturating_add(area.height / 3),
        width: area.width.saturating_sub(2),
        height: area.height.saturating_sub(area.height / 3),
    };
    // Wrapped here, not by the paragraph: Chinese breaks between characters
    // and the command stays on one line; escapes keep their style.
    let (text, missing) = p.text(&message);
    let token = if missing { Token::TextDim } else { Token::Text };
    let lines: Vec<Painted> = wrap::wrap(&text, &cli_commands::KEEP_WHOLE, usize::from(inner.width))
        .iter()
        .map(|line| p.safe_line(line, token))
        .collect();
    p.render(frame, lines, inner);
}

/// Narrowest data directory kept when its final component is very short.
const HEADER_DIR_MIN: usize = 8;

/// Header: product and version, the data directory, the job indicators,
/// the badges and the service state. When space runs out the priority is
/// badges, then at least the final component of the data directory
/// (middle-truncated), then the job indicators, then the whole service
/// text, then the rest of the directory; the directory is never dropped
/// (batch 3a UI review P2-4), and the service text is never cut to a stub
/// (batch 3b UI review P2-4).
fn render_header(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let raised = Token::SurfaceRaised;
    p.render(frame, Block::new().style(p.theme().style(raised)), area);
    let title = msg::common_header_title(&SafeText::new(PRODUCT), &app.header.version);
    let privilege = app.header.privilege;
    let badge_token = if matches!(privilege, prx_sd_sdk::Privilege::Root) {
        Token::BadgeRoot
    } else {
        Token::Badge
    };
    let mut badges = Vec::new();
    badges.extend(badge(p, &[privilege.msg()], badge_token));
    if app.read_only {
        badges.push(Run::Pad(1, raised));
        badges.extend(badge(p, &[msg::common_badge_read_only()], Token::BadgeReadOnly));
    }
    let (service_msg, service_token) = app.service_msg();
    let (service, _) = p.text(&service_msg);

    let title_run = p.run(&title, Token::Accent);
    let width = width_of(area);
    let badges_width: usize = badges.iter().map(Run::width).sum();
    let left_fixed = 1 + title_run.width() + 2;
    let mut free = width.saturating_sub(left_fixed + badges_width + 1);
    let dir = &app.header.data_dir;
    let dir_full = dir.width();
    // The final component, its separator and the truncation marker.
    let dir_min = dir_full
        .min((dir.last_component_width() + 2).max(HEADER_DIR_MIN))
        .min(free);
    free -= dir_min;
    // Job indicators, whole or not at all, in order.
    let mut jobs: Vec<Run> = Vec::new();
    for (i, job) in app.jobs.iter().enumerate() {
        let focused = app.focus == Some(i);
        let token = if focused { Token::Selection } else { Token::Badge };
        let mut parts = vec![job.kind.msg()];
        if let Some(percent) = job.progress {
            parts.push(msg::common_job_progress(u64::from(percent)));
        }
        let mut runs = Vec::new();
        if focused {
            runs.push(Run::Text(SafeText::new(p.marker().current()), token));
        }
        runs.extend(badge(p, &parts, token));
        let w: usize = runs.iter().map(Run::width).sum::<usize>() + 1;
        if w > free {
            break;
        }
        free -= w;
        jobs.push(Run::Pad(1, raised));
        jobs.extend(runs);
    }
    // The service text comes whole or not at all: a stub such as `Ser…`
    // says nothing. It goes before the data directory grows beyond its
    // floor (batch 3b UI review P2-4).
    let service_full = service.width();
    let service_budget = if service_full > 0 && free >= service_full + 2 {
        service_full
    } else {
        0
    };
    free -= if service_budget > 0 { service_budget + 2 } else { 0 };
    let dir_extra = (dir_full - dir_min).min(free);
    let dir_budget = dir_min + dir_extra;

    let mut runs = vec![Run::Pad(1, raised), title_run, Run::Pad(2, raised)];
    let mut used = left_fixed;
    if dir_budget > 0 {
        let dir = dir.truncate_middle(dir_budget, p.marker());
        used += dir.width();
        runs.push(Run::Text(dir, Token::TextMuted));
    }
    let mut right = jobs;
    right.push(Run::Pad(1, raised));
    right.extend(badges);
    if service_budget > 0 {
        right.push(Run::Pad(2, raised));
        right.push(Run::Text(service, service_token));
    }
    right.push(Run::Pad(1, raised));
    let right_width: usize = right.iter().map(Run::width).sum();
    if used + right_width <= width {
        runs.push(Run::Pad(width - used - right_width, raised));
    }
    runs.extend(right);
    p.render(frame, vec![p.fit(runs, width)], area);
}

/// A badge: the words with one padding cell on each side, in the badge
/// style.
fn badge(p: &Painter<'_>, words: &[Msg], token: Token) -> Vec<Run> {
    let mut runs = vec![Run::Pad(1, token)];
    for (i, word) in words.iter().enumerate() {
        if i > 0 {
            runs.push(Run::Pad(1, token));
        }
        runs.push(p.run(word, token));
    }
    runs.push(Run::Pad(1, token));
    runs
}

/// The status line (batch 3a UI review P2-2 and R2-P1-1): the label, the
/// message with its reason first, and `+N` when more messages are queued.
/// A message that does not fit wraps to a second row; paths inside it are
/// middle-truncated first so that the reason stays visible. Empty when
/// there is no message.
fn status_lines(app: &App, p: &Painter<'_>, width: usize) -> Vec<Painted> {
    let Some(status) = app.status.current() else {
        return Vec::new();
    };
    let (label, token) = match status.kind {
        StatusKind::Info => (msg::common_status_info_label(), Token::Accent),
        StatusKind::Warning => (msg::common_status_warning_label(), Token::Warning),
        StatusKind::Error => (msg::common_status_error_label(), Token::Error),
    };
    let (label, _) = p.text(&label);
    let (gap, _) = p.text(&msg::common_gap());
    let more = app.status.more();
    let suffix = if more > 0 {
        let mut s = gap.clone();
        s.append(
            &p.text(&msg::common_status_more(u64::try_from(more).unwrap_or(u64::MAX)))
                .0,
        );
        s
    } else {
        SafeText::default()
    };
    let prefix = 1 + label.width() + gap.width();
    let room = width.saturating_sub(prefix + suffix.width() + 1).max(1);
    let joined = |path_max: Option<usize>| -> SafeText {
        let mut text = SafeText::default();
        for (i, part) in status.parts.iter().enumerate() {
            if i > 0 {
                text.append(&p.text(&msg::common_detail_joiner()).0);
            }
            let part = path_max.map_or_else(|| part.clone(), |max| part.shorten_paths(max, p.marker()));
            text.append(&p.text(&part).0);
        }
        text
    };
    let mut text = joined(None);
    for max in [48, 32, 20, 12] {
        if wrap::wrap(&text, &cli_commands::KEEP_WHOLE, room).len() <= 2 {
            break;
        }
        text = joined(Some(max));
    }
    let mut rows = wrap::wrap(&text, &cli_commands::KEEP_WHOLE, room);
    if rows.len() > 2 {
        rows.truncate(2);
        if let Some(last) = rows.get_mut(1) {
            let mut cut = last.clone();
            cut.append(&SafeText::new(p.marker().text()));
            *last = cut.truncate_end(room, p.marker());
        }
    }
    rows.into_iter()
        .enumerate()
        .map(|(i, row)| {
            let mut runs = if i == 0 {
                vec![
                    Run::Pad(1, Token::Surface),
                    Run::Text(label.clone(), token),
                    Run::Text(gap.clone(), Token::Surface),
                ]
            } else {
                vec![Run::Pad(prefix, Token::Surface)]
            };
            runs.push(Run::Text(row, Token::Text));
            if i == 0 && more > 0 {
                runs.push(Run::Text(suffix.clone(), Token::TextMuted));
            }
            p.fit(runs, width)
        })
        .collect()
}

/// Most rows the key hints may take (the hint rows grow from one to this
/// many before any available action is dropped).
const MAX_HINT_ROWS: usize = 2;

/// How a footer item ranks when the footer is too narrow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tier {
    /// `? Help` and `q Quit`: never dropped.
    Pinned,
    /// An action that can run now: dropped last.
    Available,
    /// An action that cannot run now, dimmed with its reason.
    Dimmed,
    /// `1-8 Screens`, `[ ] Prev/next`, `: Commands`: dropped first, since
    /// Help lists them.
    Chrome,
}

/// One item of the footer: a hint, or several dimmed hints that share a
/// reason (their names are listed together, `s Esc Save, Discard (reason)`).
#[derive(Clone)]
struct Item {
    names: Vec<&'static str>,
    labels: Vec<Msg>,
    reason: Option<Msg>,
    priority: u8,
    tier: Tier,
}

impl Item {
    fn new(hint: crate::registry::FooterHint) -> Self {
        let tier = if hint.priority == NEVER_DROPPED {
            Tier::Pinned
        } else if hint.chrome {
            Tier::Chrome
        } else if hint.unavailable.is_some() {
            Tier::Dimmed
        } else {
            Tier::Available
        };
        Self {
            names: vec![hint.key],
            labels: vec![hint.label],
            reason: hint.unavailable,
            priority: hint.priority,
            tier,
        }
    }

    fn runs(&self, p: &Painter<'_>) -> Vec<Run> {
        let raised = Token::SurfaceRaised;
        let dim = self.tier == Tier::Dimmed;
        let mut runs = vec![Run::Text(
            SafeText::new(&self.names.join(" ")),
            if dim { Token::TextDim } else { Token::KeyHint },
        )];
        let token = if dim { Token::TextDim } else { Token::TextMuted };
        for (i, label) in self.labels.iter().enumerate() {
            if i == 0 {
                runs.push(Run::Pad(1, raised));
            } else {
                runs.push(p.run(&msg::common_list_separator(), token));
            }
            runs.push(p.run(label, token));
        }
        if let Some(reason) = &self.reason {
            // No space before a full-width parenthesis.
            let shown = msg::common_hint_reason(&p.text(reason).0);
            let full_width = p.text(&shown).0.starts_with_plain('\u{ff08}');
            runs.push(Run::Pad(usize::from(!full_width), raised));
            runs.push(p.run(&shown, Token::TextDim));
        }
        runs
    }
}

/// Fill rows with the items in order, three cells between items.
fn pack(items: &[Item], p: &Painter<'_>, width: usize) -> Vec<Vec<Run>> {
    let raised = Token::SurfaceRaised;
    let mut rows: Vec<Vec<Run>> = Vec::new();
    let mut used = 0;
    for item in items {
        let runs = item.runs(p);
        let w: usize = runs.iter().map(Run::width).sum();
        let fresh = rows.is_empty() || used + 3 + w > width;
        if fresh {
            rows.push(vec![Run::Pad(1, raised)]);
            used = 1;
        } else if let Some(row) = rows.last_mut() {
            row.push(Run::Pad(3, raised));
            used += 3;
        }
        if let Some(row) = rows.last_mut() {
            row.extend(runs);
        }
        used += w;
    }
    rows
}

/// Dimmed items that share a reason become one item (`c u (update server
/// set; use the CLI)`).
fn merge_dimmed(items: &mut Vec<Item>) {
    let mut merged: Vec<Item> = Vec::new();
    for item in items.drain(..) {
        if item.tier == Tier::Dimmed
            && let Some(first) = merged
                .iter_mut()
                .find(|m| m.tier == Tier::Dimmed && m.reason == item.reason)
        {
            first.names.extend(item.names);
            first.labels.extend(item.labels);
            continue;
        }
        merged.push(item);
    }
    *items = merged;
}

/// The index of the last item of `tier` with the highest priority number.
fn worst(items: &[Item], tier: Tier) -> Option<usize> {
    items
        .iter()
        .enumerate()
        .filter(|(_, i)| i.tier == tier)
        .max_by_key(|(index, i)| (i.priority, *index))
        .map(|(index, _)| index)
}

/// Give up one thing: the chrome hints first, then the reasons of dimmed
/// hints, then the dimmed hints, and only then an available action.
/// `false` when nothing but pinned hints is left.
fn shrink(items: &mut Vec<Item>) -> bool {
    if let Some(index) = worst(items, Tier::Chrome) {
        items.remove(index);
        return true;
    }
    // A merged hint gives up its action names before its reason.
    if let Some(item) = items
        .iter_mut()
        .rev()
        .find(|i| i.tier == Tier::Dimmed && i.labels.len() > 1)
    {
        item.labels.clear();
        return true;
    }
    if let Some(item) = items
        .iter_mut()
        .rev()
        .find(|i| i.tier == Tier::Dimmed && i.reason.is_some())
    {
        item.reason = None;
        return true;
    }
    if let Some(index) = worst(items, Tier::Dimmed).or_else(|| worst(items, Tier::Available)) {
        items.remove(index);
        return true;
    }
    false
}

/// The hint rows of the footer: every available action first. At narrow
/// widths the hints take a second row; past that the global hints go, then
/// the reasons of dimmed hints, then dimmed hints, and an available action
/// last. While a confirmation is open its keys are in the dialog, so the
/// footer has no screen hints.
fn footer_lines(app: &App, p: &Painter<'_>, width: usize, scrolls: bool) -> Vec<Painted> {
    let mut hints = if matches!(app.modal, Modal::Confirm(_) | Modal::Dialog(_)) {
        Vec::new()
    } else {
        footer_hints(app)
    };
    // Under a confirmation or the palette `j`/`k` do not scroll the screen
    // (Help scrolls itself with them).
    if scrolls && matches!(app.modal, Modal::None | Modal::Help { .. }) {
        let at = hints
            .iter()
            .position(|h| h.priority == NEVER_DROPPED)
            .unwrap_or(hints.len());
        hints.insert(
            at,
            crate::registry::FooterHint {
                key: crate::keys::SCROLL,
                label: msg::common_hint_scroll(),
                priority: SCROLL_HINT_PRIORITY,
                unavailable: None,
                chrome: false,
            },
        );
    }
    // A dimmed hint whose key an available action has now is left out: the
    // same key must not appear with two meanings (UI review R2-P2-3).
    let available: Vec<&'static str> = hints
        .iter()
        .filter(|h| h.unavailable.is_none())
        .map(|h| h.key)
        .collect();
    hints.retain(|h| h.unavailable.is_none() || !available.contains(&h.key));
    let mut items: Vec<Item> = hints.into_iter().map(Item::new).collect();
    let mut rows = pack(&items, p, width);
    if rows.len() > 1 {
        merge_dimmed(&mut items);
        rows = pack(&items, p, width);
    }
    // A second row for the global hints alone is not worth a row: leave
    // them out when everything else then fits on one (R2-P2-4).
    if rows.len() > 1 {
        let without: Vec<Item> = items.iter().filter(|i| i.tier != Tier::Chrome).cloned().collect();
        if pack(&without, p, width).len() <= 1 {
            items = without;
            rows = pack(&items, p, width);
        }
    }
    while rows.len() > MAX_HINT_ROWS && shrink(&mut items) {
        rows = pack(&items, p, width);
    }
    if rows.is_empty() {
        rows.push(Vec::new());
    }
    rows.into_iter().map(|runs| p.fit(runs, width)).collect()
}

/// Footer: the hint rows on the raised surface, then the status line on
/// the base surface (where the bold error label keeps its 3:1 contrast).
fn render_footer(p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect, hints: Vec<Painted>, status: Vec<Painted>) {
    let hints_area = Rect {
        height: area.height.min(u16::try_from(hints.len()).unwrap_or(u16::MAX)),
        ..area
    };
    p.render(
        frame,
        Block::new().style(p.theme().style(Token::SurfaceRaised)),
        hints_area,
    );
    let mut lines = hints;
    lines.extend(status);
    p.render(frame, lines, area);
}

/// Footer priority of the scroll hint: kept longer than the screen's own
/// actions and the palette key, since a screen that overflows hides content
/// until it is scrolled.
const SCROLL_HINT_PRIORITY: u8 = 1;

/// Sidebar width: the widest title plus the key and padding.
fn sidebar_width(p: &Painter<'_>) -> u16 {
    let widest = Screen::ALL.iter().map(|s| p.width(&s.title())).max().unwrap_or(0);
    u16::try_from((widest + 5).clamp(14, 30)).unwrap_or(14)
}

/// Sidebar: one row per screen. The current one carries the current-item
/// mark (`▶`, `>` in ASCII mode) and the bold selection style on a
/// selection background, so it is identifiable without colour; its number
/// keeps the key-hint style.
fn render_sidebar(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let raised = Token::SurfaceRaised;
    p.render(frame, Block::new().style(p.theme().style(raised)), area);
    let width = width_of(area);
    let mut lines = vec![Painted::default()];
    for (row, screen) in (1u16..).zip(Screen::ALL) {
        let active = screen == app.screen;
        let (lead, pad, text) = if active {
            let row_area = Rect {
                y: area.y.saturating_add(row),
                height: 1,
                ..area
            }
            .intersection(area);
            p.render(frame, Block::new().style(p.theme().style(Token::Selection)), row_area);
            let mark = Run::Text(SafeText::new(p.marker().current()), Token::Selection);
            (mark, Token::Selection, Token::Selection)
        } else {
            (Run::Pad(1, raised), raised, Token::Text)
        };
        let mut runs = vec![
            lead,
            Run::Text(SafeText::new(&screen.key().to_string()), Token::KeyHint),
            Run::Pad(1, pad),
            p.run(&screen.title(), text),
        ];
        let used: usize = runs.iter().map(Run::width).sum();
        runs.push(Run::Pad(width.saturating_sub(used), pad));
        lines.push(p.fit(runs, width));
    }
    p.render(frame, lines, area);
}

/// Label of each tab in the compact row: `Some(label)` shown, `None` hidden
/// (the tab shows its number and the hidden-label marker).
///
/// Full titles if all fit, else short titles; if those do not fit either,
/// labels are hidden one by one, farthest from the current screen first.
/// The current screen and its neighbours keep their labels.
fn tab_labels(
    current: Screen,
    full: &[SafeText],
    short: &[SafeText],
    width: usize,
    marker: Marker,
) -> Vec<Option<SafeText>> {
    let row_width = |labels: &[Option<SafeText>]| -> usize {
        // Each tab: a two-cell gap holding the mark or spaces, the number,
        // then a space and the label or the one-cell hidden marker.
        labels
            .iter()
            .map(|l| 3 + l.as_ref().map_or(1, |t| 1 + t.width()))
            .sum::<usize>()
    };
    let all = |titles: &[SafeText]| titles.iter().cloned().map(Some).collect::<Vec<_>>();
    let mut labels = all(full);
    if row_width(&labels) <= width {
        return labels;
    }
    // Full names where they fit, short names elsewhere, farthest first.
    let n = Screen::ALL.len();
    let here = current.index();
    let mut order: Vec<usize> = (0..n).collect();
    // Farthest first (cyclic distance, as `[` and `]` wrap around).
    order.sort_by_key(|&i| std::cmp::Reverse(i.abs_diff(here).min(n - i.abs_diff(here))));
    for &i in &order {
        if row_width(&labels) <= width {
            return labels;
        }
        if let (Some(label), Some(s)) = (labels.get_mut(i), short.get(i)) {
            *label = Some(s.clone());
        }
    }
    labels = all(short);
    for i in order {
        if row_width(&labels) <= width {
            break;
        }
        let keep = i == here || i == current.previous().index() || i == current.next().index();
        if !keep && let Some(label) = labels.get_mut(i) {
            *label = None;
        }
    }
    // Still too wide (long translations): cut the neighbours' labels at the
    // end, evenly, never the current one's.
    let excess = row_width(&labels).saturating_sub(width);
    if excess > 0 {
        let neighbours = [current.previous().index(), current.next().index()];
        let mut left = excess;
        for (k, i) in neighbours.iter().enumerate() {
            let share = if k == 0 { excess.div_ceil(2) } else { left };
            if let Some(Some(label)) = labels.get_mut(*i) {
                let keep = label.width().saturating_sub(share).max(2);
                let cut = label.width().saturating_sub(keep);
                *label = label.truncate_end(keep, marker);
                left = left.saturating_sub(cut);
            }
        }
    }
    labels
}

/// Compact tab row (below 100 columns). Each tab sits behind a constant
/// two-cell gap that holds the current-item mark for the current tab
/// (batch 3a UI review R2-P2-1); the current tab carries the bold
/// selection style on a selection background; every number keeps the
/// key-hint style; a hidden label shows the marker.
fn render_tabs(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let raised = Token::SurfaceRaised;
    p.render(frame, Block::new().style(p.theme().style(raised)), area);
    let width = width_of(area);
    let full: Vec<SafeText> = Screen::ALL.iter().map(|s| p.text(&s.title()).0).collect();
    let short: Vec<SafeText> = Screen::ALL.iter().map(|s| p.text(&s.short_title()).0).collect();
    let labels = tab_labels(app.screen, &full, &short, width, p.marker());
    let mut runs = Vec::new();
    let mut x = 0usize;
    for (screen, label) in Screen::ALL.iter().zip(labels) {
        let active = *screen == app.screen;
        let (pad, text) = if active {
            (Token::Selection, Token::Selection)
        } else {
            (raised, Token::Text)
        };
        runs.push(Run::Pad(1, raised));
        x += 1;
        let mut tab = vec![
            if active {
                Run::Text(SafeText::new(p.marker().current()), Token::Selection)
            } else {
                Run::Pad(1, raised)
            },
            Run::Text(SafeText::new(&screen.key().to_string()), Token::KeyHint),
        ];
        match label {
            Some(label) => {
                tab.push(Run::Pad(1, pad));
                tab.push(Run::Text(label, text));
            }
            None => tab.push(Run::Text(SafeText::new(p.marker().text()), Token::TextMuted)),
        }
        let tab_width: usize = tab.iter().map(Run::width).sum();
        if active {
            let tab_area = Rect {
                x: area.x.saturating_add(u16::try_from(x).unwrap_or(u16::MAX)),
                width: u16::try_from(tab_width).unwrap_or(u16::MAX),
                ..area
            }
            .intersection(area);
            p.render(frame, Block::new().style(p.theme().style(Token::Selection)), tab_area);
        }
        x += tab_width;
        runs.extend(tab);
    }
    p.render(frame, vec![p.fit(runs, width)], area);
}

fn render_content(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let title = p.fit(
        vec![
            Run::Pad(1, Token::Surface),
            p.run(&app.screen.title(), Token::Accent),
            Run::Pad(1, Token::Surface),
        ],
        width_of(area),
    );
    let block = Painter::bordered(
        p.titled(Block::bordered().border_style(p.theme().style(Token::Border)), title),
        app.ascii,
    );
    p.render(frame, block, area);
    let body = content_body(area);
    match app.screen {
        Screen::Status => {
            let (above, below) = screens::status::render(app, p, frame, body);
            scroll_marks(p, frame, area, above, below);
        }
        Screen::Logs => screens::logs::render(app, p, frame, body),
        Screen::Scan => screens::scan::render(app, p, frame, body),
        Screen::Quarantine => screens::quarantine::render(app, p, frame, body),
        Screen::Signatures => screens::signatures::render(app, p, frame, body),
        Screen::Settings => screens::settings::render(app, p, frame, body),
        Screen::Network => {
            let (above, below) = screens::network::render(app, p, frame, body);
            scroll_marks(p, frame, area, above, below);
        }
        Screen::Protection => {
            // The placeholder names the screen's CLI equivalent (batch 3a UI
            // review P3-3) and wraps, until batch 4f lands.
            let command = cli_commands::screen_command(Screen::Protection);
            let (text, _) = p.text(&msg::common_not_available(&SafeText::new(command)));
            let lines: Vec<Painted> = wrap::wrap(&text, &[command], width_of(body))
                .iter()
                .map(|l| p.safe_line(l, Token::TextMuted))
                .collect();
            p.render(frame, lines, body);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// When even the short labels of the current screen and its neighbours
    /// leave no room, those three keep their labels (the row is then cut at
    /// the end) and every other label is hidden.
    #[test]
    fn tab_labels_keep_current_and_neighbours_when_nothing_fits() {
        let long: Vec<SafeText> = (0..8)
            .map(|i| SafeText::new(&format!("{i}-label-that-is-long")))
            .collect();
        for current in Screen::ALL {
            let labels = tab_labels(current, &long, &long, 30, Marker::Unicode);
            for screen in Screen::ALL {
                let kept = labels.get(screen.index()).unwrap().is_some();
                let near = screen == current || screen == current.previous() || screen == current.next();
                assert_eq!(kept, near, "{current:?} {screen:?}");
            }
        }
        // Wide enough: every full label.
        let full: Vec<SafeText> = (0..8).map(|i| SafeText::new(&format!("Name{i}"))).collect();
        assert!(
            tab_labels(Screen::Scan, &full, &full, 200, Marker::Unicode)
                .iter()
                .all(Option::is_some)
        );
        // In between: full names near the current screen, short ones far
        // away (batch 3a UI review R2-P2-1: "Network" in full where it fits).
        let short: Vec<SafeText> = (0..8).map(|i| SafeText::new(&format!("S{i}"))).collect();
        let labels = tab_labels(Screen::Network, &full, &short, 70, Marker::Unicode);
        assert_eq!(labels.get(5).cloned().flatten(), Some(SafeText::new("Name5")));
        assert!(labels.iter().flatten().any(|l| l.width() == 2));
    }
}
