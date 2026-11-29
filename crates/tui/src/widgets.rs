//! Rendering of the shell: header, navigation, content, footer and the
//! too-small screen. A pure function of the state ([`render`]).

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::symbols::border;
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Paragraph, Wrap};

use crate::app::{App, StatusKind};
use crate::i18n::render::{Painter, Run};
use crate::i18n::sdk::Localize;
use crate::i18n::{Catalog, msg};
use crate::sanitize::SafeText;
use crate::screen::Screen;
use crate::theme::Token;
use crate::{cli_commands, keys, wrap};

/// Minimum terminal size (plan 6.5).
pub const MIN_WIDTH: u16 = 60;
pub const MIN_HEIGHT: u16 = 16;
/// From this width on the navigation is a sidebar, below it a tab row.
pub const WIDE: u16 = 100;

/// The product name; never translated.
const PRODUCT: &str = "PRX-SD";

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

/// Draw the whole frame.
pub fn render(app: &App, catalog: &Catalog, frame: &mut Frame<'_>) {
    let p = Painter::new(catalog, app.locale, app.theme, app.ascii);
    let area = frame.area();
    frame.render_widget(Block::new().style(p.theme().style(Token::Surface)), area);
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        render_too_small(&p, frame, area);
        return;
    }
    let [header, body, footer] =
        Layout::vertical([Constraint::Length(1), Constraint::Fill(1), Constraint::Length(2)]).areas(area);
    render_header(app, &p, frame, header);
    render_footer(app, &p, frame, footer);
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
    render_content(app, &p, frame, content);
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
    );
    let inner = Rect {
        x: area.x.saturating_add(1),
        y: area.y.saturating_add(area.height / 3),
        width: area.width.saturating_sub(2),
        height: area.height.saturating_sub(area.height / 3),
    };
    // Wrapped here, not by the paragraph: Chinese breaks between characters
    // and the command stays on one line.
    let text: String = p
        .text(&message)
        .0
        .segments()
        .iter()
        .map(crate::sanitize::Segment::text)
        .collect();
    let lines: Vec<Line<'static>> = wrap::wrap(&text, &[cli_commands::STATUS], usize::from(inner.width))
        .iter()
        .map(|line| Line::from(p.safe(&SafeText::new(line), Token::Text)))
        .collect();
    frame.render_widget(Paragraph::new(Text::from(lines)), inner);
}

/// Shortest width the data directory keeps in the header before the
/// service text is dropped (enough for the final path component in most
/// cases; longer names are middle-truncated).
const HEADER_DIR_MIN: usize = 16;
/// Narrowest end-truncated service text worth showing.
const HEADER_SERVICE_MIN: usize = 4;

/// Header: product and version, the data directory, the badges and the
/// service state. When space runs out the service text is shortened and then
/// dropped before the data directory, which is never dropped while it can
/// keep a few cells (plan 6.4: which installation is managed is a security
/// fact).
fn render_header(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let raised = Token::SurfaceRaised;
    frame.render_widget(Block::new().style(p.theme().style(raised)), area);
    let title = msg::common_header_title(&SafeText::new(PRODUCT), &app.header.version);
    let privilege = app.header.privilege;
    let badge_token = if matches!(privilege, prx_sd_sdk::Privilege::Root) {
        Token::BadgeRoot
    } else {
        Token::Badge
    };
    let mut badges = Vec::new();
    badges.extend(badge(p, &privilege.msg(), badge_token));
    if app.read_only {
        badges.push(Run::Pad(1, raised));
        badges.extend(badge(p, &msg::common_badge_read_only(), Token::Badge));
    }
    let (service, _) = p.text(&app.service_msg());

    let title_run = p.run(&title, Token::Accent);
    let width = width_of(area);
    let badges_width: usize = badges.iter().map(run_width).sum();
    let left_fixed = 1 + run_width(&title_run) + 2;
    // Cells for the data directory, the gap before the service and the
    // service text, after the trailing pad.
    let free = width.saturating_sub(left_fixed + badges_width + 1);
    let dir_full = app.header.data_dir.width();
    let service_full = service.width();
    let (dir_budget, service_budget) = if dir_full + 1 + 2 + service_full <= free {
        (dir_full, service_full)
    } else {
        let dir = dir_full
            .min(free.saturating_sub(1 + 2 + service_full).max(HEADER_DIR_MIN))
            .min(free);
        let service = free.saturating_sub(dir + 1 + 2);
        if service >= HEADER_SERVICE_MIN.min(service_full) && service > 0 {
            (dir, service)
        } else {
            (dir_full.min(free.saturating_sub(1)), 0)
        }
    };

    let mut runs = vec![Run::Pad(1, raised), title_run, Run::Pad(2, raised)];
    let mut used = left_fixed;
    if dir_budget > 0 {
        let dir = app.header.data_dir.truncate_middle(dir_budget, p.marker());
        used += dir.width();
        runs.push(Run::Text(dir, Token::TextMuted));
    }
    let mut right = badges;
    if service_budget > 0 {
        right.push(Run::Pad(2, raised));
        right.push(Run::Text(service.truncate_end(service_budget, p.marker()), Token::Text));
    }
    right.push(Run::Pad(1, raised));
    let right_width: usize = right.iter().map(run_width).sum();
    if used + right_width <= width {
        runs.push(Run::Pad(width - used - right_width, raised));
    }
    runs.extend(right);
    frame.render_widget(Paragraph::new(Line::from(p.fit(runs, width))), area);
}

/// A badge: the word with one padding cell on each side, in the badge style.
fn badge(p: &Painter<'_>, word: &crate::i18n::Msg, token: Token) -> [Run; 3] {
    [Run::Pad(1, token), p.run(word, token), Run::Pad(1, token)]
}

fn run_width(run: &Run) -> usize {
    match run {
        Run::Text(text, _) => text.width(),
        Run::Pad(n, _) => *n,
    }
}

/// Footer: key hints on the raised surface, then the status line on the
/// base surface (where the bold error label keeps its 3:1 contrast).
fn render_footer(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let raised = Token::SurfaceRaised;
    let hints_row = Rect {
        height: area.height.min(1),
        ..area
    };
    frame.render_widget(Block::new().style(p.theme().style(raised)), hints_row);
    let width = width_of(area);
    let mut hints = vec![Run::Pad(1, raised)];
    for (i, (key, label)) in [
        (keys::SCREENS, msg::common_hint_screens()),
        (keys::PREV_NEXT, msg::common_hint_switch()),
        (keys::QUIT, msg::common_hint_quit()),
    ]
    .iter()
    .enumerate()
    {
        if i > 0 {
            hints.push(Run::Pad(3, raised));
        }
        hints.push(Run::Text(SafeText::new(key), Token::KeyHint));
        hints.push(Run::Pad(1, raised));
        hints.push(p.run(label, Token::TextMuted));
    }
    let mut lines = vec![Line::from(p.fit(hints, width))];
    if let Some(status) = app.current_status() {
        let (label, token) = match status.kind {
            StatusKind::Warning => (msg::common_status_warning_label(), Token::Warning),
            StatusKind::Error => (msg::common_status_error_label(), Token::Error),
        };
        let mut runs = vec![
            Run::Pad(1, Token::Surface),
            p.run(&label, token),
            p.run(&msg::common_gap(), Token::Surface),
        ];
        for (i, part) in status.parts.iter().enumerate() {
            if i > 0 {
                runs.push(p.run(&msg::common_detail_joiner(), Token::Text));
            }
            runs.push(p.run(part, Token::Text));
        }
        lines.push(Line::from(p.fit(runs, width)));
    }
    frame.render_widget(Paragraph::new(Text::from(lines)), area);
}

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
    frame.render_widget(Block::new().style(p.theme().style(raised)), area);
    let width = width_of(area);
    let mut lines = vec![Line::from(Vec::<Span<'static>>::new())];
    for (row, screen) in (1u16..).zip(Screen::ALL) {
        let active = screen == app.screen;
        let (lead, pad, text) = if active {
            let row_area = Rect {
                y: area.y.saturating_add(row),
                height: 1,
                ..area
            }
            .intersection(area);
            frame.render_widget(Block::new().style(p.theme().style(Token::Selection)), row_area);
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
        let used: usize = runs.iter().map(run_width).sum();
        runs.push(Run::Pad(width.saturating_sub(used), pad));
        lines.push(Line::from(p.fit(runs, width)));
    }
    frame.render_widget(Paragraph::new(Text::from(lines)), area);
}

/// Label of each tab in the compact row: `Some(label)` shown, `None` hidden
/// (the tab shows its number and the hidden-label marker).
///
/// Full titles if all fit, else short titles; if those do not fit either,
/// labels are hidden one by one, farthest from the current screen first.
/// The current screen and its neighbours keep their labels.
fn tab_labels(current: Screen, full: &[SafeText], short: &[SafeText], width: usize) -> Vec<Option<SafeText>> {
    let row_width = |labels: &[Option<SafeText>]| -> usize {
        // Each tab: mark or space, number, then a space and the label or the
        // one-cell hidden marker; one space between tabs.
        let tabs: usize = labels.iter().map(|l| 2 + l.as_ref().map_or(1, |t| 1 + t.width())).sum();
        tabs + labels.len().saturating_sub(1)
    };
    let all = |titles: &[SafeText]| titles.iter().cloned().map(Some).collect::<Vec<_>>();
    let mut labels = all(full);
    if row_width(&labels) <= width {
        return labels;
    }
    labels = all(short);
    let n = Screen::ALL.len();
    let here = current.index();
    let mut order: Vec<usize> = (0..n).collect();
    // Farthest first (cyclic distance, as `[` and `]` wrap around).
    order.sort_by_key(|&i| std::cmp::Reverse(i.abs_diff(here).min(n - i.abs_diff(here))));
    for i in order {
        if row_width(&labels) <= width {
            break;
        }
        let keep = i == here || i == current.previous().index() || i == current.next().index();
        if !keep && let Some(label) = labels.get_mut(i) {
            *label = None;
        }
    }
    labels
}

/// Compact tab row (below 100 columns). The current tab carries the
/// current-item mark and the bold selection style on a selection background;
/// every number keeps the key-hint style; a hidden label shows the marker.
fn render_tabs(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let raised = Token::SurfaceRaised;
    frame.render_widget(Block::new().style(p.theme().style(raised)), area);
    let width = width_of(area);
    let full: Vec<SafeText> = Screen::ALL.iter().map(|s| p.text(&s.title()).0).collect();
    let short: Vec<SafeText> = Screen::ALL.iter().map(|s| p.text(&s.short_title()).0).collect();
    let labels = tab_labels(app.screen, &full, &short, width);
    let mut runs = Vec::new();
    let mut x = 0usize;
    for (screen, label) in Screen::ALL.iter().zip(labels) {
        if !runs.is_empty() {
            runs.push(Run::Pad(1, raised));
            x += 1;
        }
        let active = *screen == app.screen;
        let (pad, text) = if active {
            (Token::Selection, Token::Selection)
        } else {
            (raised, Token::Text)
        };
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
        let tab_width: usize = tab.iter().map(run_width).sum();
        if active {
            let tab_area = Rect {
                x: area.x.saturating_add(u16::try_from(x).unwrap_or(u16::MAX)),
                width: u16::try_from(tab_width).unwrap_or(u16::MAX),
                ..area
            }
            .intersection(area);
            frame.render_widget(Block::new().style(p.theme().style(Token::Selection)), tab_area);
        }
        x += tab_width;
        runs.extend(tab);
    }
    frame.render_widget(Paragraph::new(Line::from(p.fit(runs, width))), area);
}

fn render_content(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let mut title = vec![p.pad(1, Token::Surface)];
    title.extend(p.msg(&app.screen.title(), Token::Accent));
    title.push(p.pad(1, Token::Surface));
    let mut block = Block::bordered()
        .border_style(p.theme().style(Token::Border))
        .title(Line::from(title));
    if app.ascii {
        block = block.border_set(ASCII_BORDER);
    }
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let body = Rect {
        x: inner.x.saturating_add(1),
        y: inner.y.saturating_add(1),
        width: inner.width.saturating_sub(2),
        height: inner.height.saturating_sub(1),
    };
    let text = p.line(&msg::common_not_available(), Token::TextMuted);
    frame.render_widget(Paragraph::new(text).wrap(Wrap { trim: true }), body);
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
            let labels = tab_labels(current, &long, &long, 30);
            for screen in Screen::ALL {
                let kept = labels.get(screen.index()).unwrap().is_some();
                let near = screen == current || screen == current.previous() || screen == current.next();
                assert_eq!(kept, near, "{current:?} {screen:?}");
            }
        }
        // Wide enough: every full label.
        let full: Vec<SafeText> = (0..8).map(|i| SafeText::new(&format!("Name{i}"))).collect();
        assert!(tab_labels(Screen::Scan, &full, &full, 200).iter().all(Option::is_some));
    }
}
