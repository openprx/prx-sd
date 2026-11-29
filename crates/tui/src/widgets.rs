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
use crate::{cli_commands, keys};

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
    let paragraph = Paragraph::new(p.line(&message, Token::Text)).wrap(Wrap { trim: true });
    frame.render_widget(paragraph, inner);
}

fn render_header(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let raised = Token::SurfaceRaised;
    frame.render_widget(Block::new().style(p.theme().style(raised)), area);
    let title = msg::common_header_title(&SafeText::new(PRODUCT), &app.header.version);
    let mut right = Vec::new();
    let privilege = app.header.privilege;
    let badge_token = if matches!(privilege, prx_sd_sdk::Privilege::Root) {
        Token::BadgeRoot
    } else {
        Token::Badge
    };
    right.extend(badge(p, &privilege.msg(), badge_token));
    if app.read_only {
        right.push(Run::Pad(1, raised));
        right.extend(badge(p, &msg::common_badge_read_only(), Token::Badge));
    }
    right.push(Run::Pad(2, raised));
    right.push(p.run(&app.service_msg(), Token::Text));
    right.push(Run::Pad(1, raised));

    let title_run = p.run(&title, Token::Accent);
    let width = width_of(area);
    let right_width: usize = right.iter().map(run_width).sum();
    let left_fixed = 1 + run_width(&title_run) + 2;
    let mut runs = vec![Run::Pad(1, raised), title_run, Run::Pad(2, raised)];
    let dir_budget = width.saturating_sub(left_fixed + right_width + 1);
    let mut used = left_fixed;
    if dir_budget >= 8 {
        let dir = app.header.data_dir.truncate_middle(dir_budget, p.marker());
        used += dir.width();
        runs.push(Run::Text(dir, Token::TextMuted));
    }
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

fn render_footer(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let raised = Token::SurfaceRaised;
    frame.render_widget(Block::new().style(p.theme().style(raised)), area);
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
            Run::Pad(1, raised),
            p.run(&label, token),
            p.run(&msg::common_gap(), raised),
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

fn render_sidebar(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let raised = Token::SurfaceRaised;
    frame.render_widget(Block::new().style(p.theme().style(raised)), area);
    let width = width_of(area);
    let mut lines = vec![Line::from(Vec::<Span<'static>>::new())];
    for screen in Screen::ALL {
        let active = screen == app.screen;
        let (pad, key, text) = if active {
            (Token::Selection, Token::Selection, Token::Selection)
        } else {
            (raised, Token::KeyHint, Token::Text)
        };
        let mut runs = vec![
            Run::Pad(1, pad),
            Run::Text(SafeText::new(&screen.key().to_string()), key),
            Run::Pad(1, pad),
            p.run(&screen.title(), text),
        ];
        let used: usize = runs.iter().map(run_width).sum();
        runs.push(Run::Pad(width.saturating_sub(used), pad));
        lines.push(Line::from(p.fit(runs, width)));
    }
    frame.render_widget(Paragraph::new(Text::from(lines)), area);
}

fn render_tabs(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let raised = Token::SurfaceRaised;
    frame.render_widget(Block::new().style(p.theme().style(raised)), area);
    let width = width_of(area);
    let tab = |screen: Screen, with_title: bool| -> Vec<Run> {
        let active = screen == app.screen;
        let mut runs = vec![
            Run::Pad(1, raised),
            Run::Text(SafeText::new(&screen.key().to_string()), Token::KeyHint),
        ];
        if with_title {
            runs.push(Run::Pad(1, raised));
            runs.push(p.run(&screen.title(), if active { Token::Accent } else { Token::Text }));
        }
        runs.push(Run::Pad(1, raised));
        runs
    };
    let full: Vec<Run> = Screen::ALL.iter().flat_map(|s| tab(*s, true)).collect();
    let runs = if full.iter().map(run_width).sum::<usize>() <= width {
        full
    } else {
        // Not enough room for every title: numbers only, title of the active one.
        Screen::ALL.iter().flat_map(|s| tab(*s, *s == app.screen)).collect()
    };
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
