//! Rendering tests on ratatui's `TestBackend`: snapshots, the hostile-name
//! corpus, small terminals, colour, ASCII mode and the pseudo-locale.
//!
//! Every test that renders checks every cell with [`assert_no_raw_controls`].
#![allow(clippy::disallowed_methods, reason = "tests build hostile SDK paths from the corpus")]

use std::fmt::Write as _;
use std::path::Path;

use prx_sd_sdk::{Operation, Privilege, SdkError, SdkPath};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::{Buffer, Cell};
use ratatui::style::Modifier;
use unicode_width::UnicodeWidthStr;

use crate::app::tests::{fixture, sublime};
use crate::app::{App, Modal, ServiceView, StatusKind};
use crate::i18n::catalog::SOURCES;
use crate::i18n::sdk::error_parts;
use crate::i18n::{Catalog, Locale, Msg, msg};
use crate::owner::HintContext;
use crate::sanitize::tests::{hostile_paths, hostile_safe_texts};
use crate::sanitize::{SafeText, is_forbidden};
use crate::screen::Screen;
use crate::theme::tests::has_colour;
use crate::theme::{ColorDepth, Theme, ThemeName, Token};
use crate::{cli_commands, keys, widgets};

/// The permission-hint context of the fixtures (a user-owned directory).
fn hint() -> HintContext {
    HintContext {
        data_dir: "/home/user/.prx-sd".into(),
        owner: Some(1000),
    }
}

/// The rendered screen as text (for the tests of other modules).
pub fn render_text(app: &App, width: u16, height: u16) -> String {
    text(&draw(app, width, height))
}

/// A rendered screen: its text and the tokens of its cells.
pub struct Rendered {
    pub text: String,
    buffer: Buffer,
    theme: Theme,
}

impl Rendered {
    /// Whether every non-blank cell of `needle` on the first row that
    /// contains it is drawn in `token`'s foreground and attributes.
    pub fn drawn_in(&self, needle: &str, token: Token) -> bool {
        let rows = rows(&self.buffer);
        let Some((y, row)) = rows.iter().enumerate().find(|(_, r)| r.contains(needle)) else {
            return false;
        };
        let start = row.split(needle).next().unwrap_or_default().width();
        let y = u16::try_from(y).unwrap();
        let style = self.theme.style(token);
        (start..start + needle.width()).all(|x| {
            let cell = &self.buffer[(u16::try_from(x).unwrap(), y)];
            cell.symbol().trim().is_empty()
                || (style.fg.is_none_or(|fg| fg == cell.fg) && cell.modifier.contains(style.add_modifier))
        })
    }
}

/// The palette open over `app` with `query` typed.
pub fn render_palette(app: &App, query: &str, width: u16, height: u16) -> Rendered {
    let mut app = app.clone();
    app.modal = Modal::Palette(crate::palette::PaletteState {
        query: query.to_string(),
        selected: 0,
    });
    let buffer = draw(&app, width, height);
    Rendered {
        text: text(&buffer),
        buffer,
        theme: app.theme,
    }
}

/// The text a dialog shows between its borders: the rows of the screen
/// with the frame's two borders and the dialog's two, the cells between the
/// dialog's borders joined, whitespace and scroll marks removed (a line the
/// dialog wrapped reads as it was written).
pub fn dialog_text(app: &App, width: u16, height: u16) -> String {
    let mut inner = String::new();
    for row in render_text(app, width, height).lines() {
        let pieces: Vec<&str> = row.split('\u{2502}').collect();
        if let [_, _, dialog, _, _] = pieces.as_slice() {
            inner.push_str(dialog);
        }
    }
    squash(&inner)
}

/// `text` without whitespace and without the scroll marks.
pub fn squash(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '\u{25b2}' | '\u{25bc}'))
        .collect()
}

/// Every message of `wanted` is in the dialog open over `app` at the
/// smallest size (60x16), whole.
pub fn assert_dialog_keeps(app: &App, wanted: &[Msg]) {
    let catalog = Catalog::new();
    let shown = dialog_text(app, 60, 16);
    for m in wanted {
        let want = squash(&catalog.plain(app.locale, m));
        assert!(
            shown.contains(&want),
            "{want:?} is not in the {:?} dialog at 60x16: {shown}",
            app.locale
        );
    }
}

fn draw(app: &App, width: u16, height: u16) -> Buffer {
    let catalog = Catalog::new();
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| widgets::render(app, &catalog, frame)).unwrap();
    let buffer = terminal.backend().buffer().clone();
    assert_no_raw_controls(&buffer);
    buffer
}

/// Fail on any code point of the sanitiser's replaced set in any cell.
fn assert_no_raw_controls(buffer: &Buffer) {
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            let symbol = buffer[(x, y)].symbol();
            for c in symbol.chars() {
                assert!(!is_forbidden(c), "raw U+{:04X} at {x},{y}", u32::from(c));
            }
        }
    }
}

/// The rows of a buffer as text (the trailing cell of a double-width
/// character is skipped).
fn rows(buffer: &Buffer) -> Vec<String> {
    (0..buffer.area.height)
        .map(|y| {
            let mut row = String::new();
            let mut x = 0;
            while x < buffer.area.width {
                let symbol = buffer[(x, y)].symbol();
                row.push_str(symbol);
                x += u16::try_from(symbol.width().max(1)).unwrap();
            }
            row
        })
        .collect()
}

fn text(buffer: &Buffer) -> String {
    rows(buffer).join("\n")
}

/// Map a cell's style back to token names through the theme: the token
/// drawn over `surface`, over `surface_raised` (`/raised`), over
/// `selection` (`/selection`) or alone.
fn token_of(theme: Theme, cell: &Cell) -> String {
    let key = |c: &Cell| (c.fg, c.bg, c.modifier);
    let want = key(cell);
    let compose = |under: Option<Token>, top: Token| {
        let mut c = Cell::default();
        if let Some(under) = under {
            c.set_style(theme.style(under));
        }
        c.set_style(theme.style(top));
        key(&c)
    };
    // Tokens that share a style resolve to the first in this order: the
    // ones the shell draws first, the backgrounds last.
    let preferred = [
        Token::Text,
        Token::TextMuted,
        Token::Border,
        Token::Accent,
        Token::KeyHint,
        Token::Error,
        Token::Warning,
        Token::Badge,
        Token::BadgeRoot,
        Token::Escape,
        Token::Selection,
    ];
    let mut order: Vec<Token> = preferred.to_vec();
    order.extend(
        Token::ALL
            .iter()
            .copied()
            .filter(|t| !preferred.contains(t) && *t != Token::Surface && *t != Token::SurfaceRaised),
    );
    order.extend([Token::SurfaceRaised, Token::Surface]);
    // A token's own style first; then the same in bold (a painted line made
    // bold, as the Status verdict), marked `+bold`.
    for (extra, mark) in [(Modifier::empty(), ""), (Modifier::BOLD, "+bold")] {
        for under in [
            Some(Token::Surface),
            Some(Token::SurfaceRaised),
            None,
            Some(Token::Selection),
        ] {
            for top in &order {
                let (fg, bg, modifier) = compose(under, *top);
                if (fg, bg, modifier | extra) == want {
                    let name = match under {
                        Some(Token::SurfaceRaised) if *top != Token::SurfaceRaised => {
                            format!("{}/raised", top.name())
                        }
                        Some(Token::Selection) if *top != Token::Selection => format!("{}/selection", top.name()),
                        _ => top.name().to_string(),
                    };
                    return format!("{name}{mark}");
                }
            }
        }
    }
    format!("?{:?}/{:?}/{:?}", cell.fg, cell.bg, cell.modifier)
}

/// Each row's text, then its style runs as `start-end:token`.
fn style_dump(theme: Theme, buffer: &Buffer) -> String {
    let mut out = String::new();
    for (y, row) in rows(buffer).iter().enumerate() {
        let y16 = u16::try_from(y).unwrap();
        let _ = write!(out, "{y:02} |{row}|\n  ");
        let mut start = 0;
        let mut current = token_of(theme, &buffer[(0, y16)]);
        for x in 1..=buffer.area.width {
            let name = if x < buffer.area.width {
                token_of(theme, &buffer[(x, y16)])
            } else {
                String::new()
            };
            if name != current {
                let _ = write!(out, " {start}-{x}:{current}");
                start = x;
                current = name;
            }
        }
        out.push('\n');
    }
    out
}

#[test]
fn shell_snapshots_80x24_en_zh_cn_en_xa_and_120x40_en() {
    let en = fixture(Locale::En, sublime());
    insta::assert_snapshot!("shell_en_80x24", text(&draw(&en, 80, 24)));
    insta::assert_snapshot!("shell_en_120x40", text(&draw(&en, 120, 40)));
    let zh = fixture(Locale::ZhCn, sublime());
    insta::assert_snapshot!("shell_zh_cn_80x24", text(&draw(&zh, 80, 24)));
    let mut xa = fixture(Locale::EnXa, sublime());
    xa.header.data_dir = SafeText::new("/\u{436}/\u{434}");
    insta::assert_snapshot!("shell_en_xa_80x24", text(&draw(&xa, 80, 24)));
    // A warning in the status line, read-only and root badges.
    let mut busy = fixture(Locale::En, sublime());
    busy.read_only = true;
    busy.header.privilege = Privilege::Root;
    busy.screen = Screen::Quarantine;
    busy.push_status(
        StatusKind::Warning,
        vec![crate::setup::theme_unknown_note(&SafeText::new("nope"))],
    );
    insta::assert_snapshot!("shell_en_120x40_root_read_only_warning", text(&draw(&busy, 120, 40)));
}

#[test]
fn shell_styles_snapshot_sublime_truecolour_256_and_16() {
    for (name, depth) in [
        ("truecolour", ColorDepth::TrueColor),
        ("256", ColorDepth::Ansi256),
        ("16", ColorDepth::Ansi16),
    ] {
        let theme = Theme::new(ThemeName::Sublime, depth, false);
        let mut app = fixture(Locale::En, theme);
        app.push_status(
            StatusKind::Error,
            error_parts(
                &SdkError::PermissionDenied {
                    operation: Operation::ReadDataDir,
                    path: None,
                    hint: String::new(),
                },
                &hint(),
            ),
        );
        let buffer = draw(&app, 80, 24);
        let dump = style_dump(theme, &buffer);
        assert!(!dump.contains(":?"), "unmapped style in {name}:\n{dump}");
        insta::assert_snapshot!(format!("shell_styles_sublime_{name}"), dump);
    }
}

#[test]
fn every_screen_renders_hostile_corpus_without_raw_controls() {
    let corpus = hostile_safe_texts();
    let paths = hostile_paths();
    assert_eq!(corpus.len(), paths.len());
    for (hostile, raw_path) in corpus.iter().zip(&paths) {
        for screen in Screen::ALL {
            let mut app = fixture(Locale::En, sublime());
            app.screen = screen;
            app.header.data_dir = hostile.clone();
            app.header.version = hostile.clone();
            app.push_status(StatusKind::Warning, vec![crate::setup::theme_unknown_note(hostile)]);
            app.push_status(
                StatusKind::Error,
                error_parts(
                    &SdkError::Refused {
                        reason: prx_sd_sdk::Refusal::Symlink,
                        path: Some(SdkPath::from(raw_path.clone())),
                        detail: None,
                    },
                    &hint(),
                ),
            );
            for (w, h) in [(120, 40), (80, 24), (60, 16), (59, 15)] {
                draw(&app, w, h);
            }
            app.locale = Locale::ZhCn;
            draw(&app, 80, 24);
        }
    }
    // The escapes are visible in the header.
    let mut app = fixture(Locale::En, sublime());
    app.header.data_dir = SafeText::new("/tmp/\u{1b}[31mred");
    let shown = text(&draw(&app, 120, 40));
    assert!(shown.contains("/tmp/\\x1b[31mred"), "{shown}");
    // And they carry the escape style.
    let buffer = draw(&app, 120, 40);
    let row = rows(&buffer).first().cloned().unwrap();
    let col = row.find("\\x1b").unwrap();
    let cell = &buffer[(u16::try_from(row.get(..col).unwrap().width()).unwrap(), 0)];
    assert_eq!(Some(cell.bg), sublime().style(Token::Escape).bg);
}

#[test]
fn too_small_screen_below_60x16() {
    for locale in Locale::ALL {
        let app = fixture(locale, sublime());
        // Any size renders; the message is complete where it fits.
        draw(&app, 1, 1);
        draw(&app, 20, 5);
        for (w, h) in [(59, 16), (60, 15), (59, 15), (40, 10)] {
            let shown = text(&draw(&app, w, h));
            // The pseudo-locale accents the letter x too.
            let x = if locale == Locale::EnXa { '\u{1e8b}' } else { 'x' };
            assert!(shown.contains(&format!("60{x}16")), "{locale:?} {w}x{h}:\n{shown}");
            assert!(shown.contains(&format!("{w}{x}{h}")), "{locale:?} {w}x{h}");
            // The command is never split across lines.
            assert!(shown.contains(cli_commands::STATUS), "{locale:?} {w}x{h}:\n{shown}");
            // Chinese fills its lines: the first line of the message is not
            // cut at the first space when more fits.
            if locale == Locale::ZhCn {
                let first = shown.lines().find(|l| !l.trim().is_empty()).unwrap().trim_end();
                assert!(first.width() * 3 >= (usize::from(w) - 2) * 2, "{w}x{h}:\n{shown}");
            }
        }
        // At the minimum the shell is drawn, with the header and the screen.
        let shown = text(&draw(&app, 60, 16));
        assert!(
            !shown.contains("60x16") && !shown.contains("60\u{1e8b}16"),
            "{locale:?}"
        );
        assert!(shown.contains("9.9.9"), "{locale:?}:\n{shown}");
    }
    insta::assert_snapshot!(
        "too_small_zh_cn_40x10",
        text(&draw(&fixture(Locale::ZhCn, sublime()), 40, 10))
    );
    insta::assert_snapshot!(
        "too_small_en_59x15",
        text(&draw(&fixture(Locale::En, sublime()), 59, 15))
    );
}

#[test]
fn compact_layout_below_100_columns() {
    let catalog = Catalog::new();
    let mut app = fixture(Locale::En, sublime());
    app.screen = Screen::Scan;
    // Wide: a sidebar, one screen per row; the current one marked.
    let wide = rows(&draw(&app, 100, 30));
    assert!(wide.get(2).unwrap().starts_with(" 1 Status"), "{wide:?}");
    assert!(wide.get(3).unwrap().starts_with("\u{25b6}2 Scan"), "{wide:?}");
    // Narrow: a tab row under the header, then the content.
    for locale in [Locale::En, Locale::ZhCn, Locale::EnXa] {
        for current in [Screen::Status, Screen::Quarantine, Screen::Logs] {
            for width in [99, 80, 70, 60] {
                let mut app = fixture(locale, sublime());
                app.screen = current;
                let narrow = rows(&draw(&app, width, 30));
                let tabs = narrow.get(1).unwrap();
                let at = format!("{locale:?} {current:?} {width}: {tabs:?}");
                assert!(narrow.get(2).unwrap().starts_with('\u{250c}'), "{at}");
                assert!(tabs.width() <= usize::from(width), "{at}");
                let label = |s: Screen| -> Option<String> {
                    let full = catalog.plain(locale, &s.title());
                    let short = catalog.plain(locale, &s.short_title());
                    [full, short]
                        .into_iter()
                        .find(|l| tabs.contains(&format!("{} {l}", s.key())))
                };
                // The current screen is marked and named, and so are its
                // neighbours.
                assert!(tabs.contains(&format!("\u{25b6}{}", current.key())), "{at}");
                assert!(label(current).is_some(), "{current:?} unnamed in {at}");
                // The pseudo-locale's long labels may cut the neighbours'
                // names at 60 columns; their start stays visible.
                for s in [current.previous(), current.next()] {
                    let cut = locale == Locale::EnXa && tabs.contains(&format!("{} \u{27e6}", s.key()));
                    assert!(label(s).is_some() || cut, "{s:?} unnamed in {at}");
                }
                // Every number is there; a hidden label shows the marker.
                for s in Screen::ALL {
                    assert!(tabs.contains(s.key()), "{at}");
                    let cut = tabs.contains(&format!("{} \u{27e6}", s.key()));
                    if label(s).is_none() && !cut {
                        assert!(tabs.contains(&format!("{}\u{2026}", s.key())), "{s:?} in {at}");
                    }
                }
                // At 80 columns and more, all eight names in en and zh-CN.
                if width >= 80 && locale != Locale::EnXa {
                    for s in Screen::ALL {
                        assert!(label(s).is_some(), "{s:?} unnamed in {at}");
                    }
                }
            }
        }
    }
    // At 99 columns English fits every full title.
    assert!(rows(&draw(&app, 99, 30)).get(1).unwrap().contains("Quarantine"));
}

/// The current screen can be found from the text alone, without styles, in
/// every theme and depth, in the sidebar and in the tab row, in Unicode and
/// ASCII mode; its number keeps the key-hint colour.
#[test]
fn current_screen_identifiable_without_colour() {
    let themes = [
        Theme::new(ThemeName::Sublime, ColorDepth::TrueColor, false),
        Theme::new(ThemeName::Sublime, ColorDepth::Ansi256, false),
        Theme::new(ThemeName::Sublime, ColorDepth::Ansi16, false),
        Theme::new(ThemeName::Light, ColorDepth::TrueColor, false),
        Theme::new(ThemeName::Light, ColorDepth::Ansi256, false),
        Theme::new(ThemeName::Plain, ColorDepth::TrueColor, false),
    ];
    for theme in themes {
        for ascii in [false, true] {
            for (width, nav_row) in [(120u16, None), (80, Some(1usize))] {
                for current in Screen::ALL {
                    let mut app = fixture(Locale::En, theme);
                    app.ascii = ascii;
                    app.screen = current;
                    let buffer = draw(&app, width, 30);
                    let lines = rows(&buffer);
                    let mark = if ascii { ">" } else { "\u{25b6}" };
                    let at = format!("{theme:?} ascii={ascii} {width} {current:?}");
                    // The navigation rows: the tab row, or the sidebar rows 2 to 9.
                    // The sidebar's rows up to its right border.
                    let sidebar = |l: &String| l.chars().take(15).collect::<String>();
                    let nav: Vec<String> = nav_row.map_or_else(
                        || lines.iter().skip(2).take(8).map(sidebar).collect(),
                        |row| vec![lines.get(row).unwrap().clone()],
                    );
                    let marked: Vec<String> = nav
                        .iter()
                        .flat_map(|l| {
                            l.match_indices(mark)
                                .map(|(i, _)| l.get(i..).unwrap().chars().nth(1).unwrap().to_string())
                        })
                        .collect();
                    assert_eq!(marked, [current.key().to_string()], "{at}: {nav:?}");
                    // The number keeps the key-hint foreground and boldness.
                    let (x, y) = nav_row.map_or_else(
                        || (1, u16::try_from(2 + current.index()).unwrap()),
                        |row| {
                            let line = lines.get(row).unwrap();
                            let before = line.split(mark).next().unwrap().width();
                            (u16::try_from(before + 1).unwrap(), u16::try_from(row).unwrap())
                        },
                    );
                    let cell = &buffer[(x, y)];
                    assert_eq!(cell.symbol(), current.key().to_string(), "{at}");
                    let hint = theme.style(Token::KeyHint);
                    assert_eq!(cell.fg, hint.fg.unwrap_or(cell.fg), "{at}");
                    assert!(cell.modifier.contains(hint.add_modifier), "{at}");
                }
            }
        }
    }
}

#[test]
fn navigation_styles_snapshot_sidebar_and_tabs() {
    for (name, theme) in [
        (
            "sublime_truecolour",
            Theme::new(ThemeName::Sublime, ColorDepth::TrueColor, false),
        ),
        ("sublime_16", Theme::new(ThemeName::Sublime, ColorDepth::Ansi16, false)),
        ("plain", Theme::new(ThemeName::Plain, ColorDepth::TrueColor, false)),
    ] {
        let mut app = fixture(Locale::En, theme);
        app.screen = Screen::Quarantine;
        let sidebar = style_dump(theme, &draw(&app, 100, 16));
        assert!(!sidebar.contains(":?"), "unmapped style in {name}:\n{sidebar}");
        insta::assert_snapshot!(format!("nav_sidebar_{name}"), sidebar);
        let tabs = style_dump(theme, &draw(&app, 80, 16));
        assert!(!tabs.contains(":?"), "unmapped style in {name}:\n{tabs}");
        insta::assert_snapshot!(format!("nav_tabs_{name}"), tabs);
    }
}

#[test]
fn no_color_uses_no_colour_styles() {
    for depth in ColorDepth::ALL {
        let mut app = fixture(Locale::En, Theme::new(ThemeName::Plain, depth, false));
        app.header.privilege = Privilege::Root;
        app.read_only = true;
        app.header.data_dir = SafeText::new("/x\u{1b}y");
        app.push_status(StatusKind::Error, error_parts(&SdkError::Cancelled, &hint()));
        let buffer = draw(&app, 120, 40);
        let mut attributes = Modifier::empty();
        for cell in buffer.content() {
            assert!(!has_colour(cell.style()), "{depth:?}: {cell:?}");
            attributes |= cell.modifier;
        }
        // Meaning is carried by attributes: badges and escapes reversed,
        // labels bold.
        assert!(
            attributes.contains(Modifier::REVERSED | Modifier::BOLD),
            "{attributes:?}"
        );
    }
}

#[test]
fn ascii_mode_uses_ascii_borders() {
    let mut app = fixture(Locale::En, sublime());
    app.ascii = true;
    app.header.data_dir = SafeText::new(&format!("/{}/file.bin", "d".repeat(200)));
    let shown = text(&draw(&app, 120, 40));
    for (y, line) in shown.lines().enumerate() {
        for c in line.chars() {
            assert!(
                !('\u{2500}'..='\u{257f}').contains(&c),
                "box drawing {c:?} in ASCII mode"
            );
            assert_ne!(c, '\u{2026}', "row {y}: {line}");
        }
    }
    assert!(
        shown.contains('+') && shown.contains('|') && shown.contains('~'),
        "{shown}"
    );
    assert!(shown.contains("~/file.bin") || shown.contains("~d/file.bin") || shown.contains("/file.bin"));
    // Unicode mode uses box drawing and the ellipsis.
    app.ascii = false;
    let shown = text(&draw(&app, 120, 40));
    assert!(shown.contains('\u{250c}') && shown.contains('\u{2026}'));
}

#[test]
fn live_language_switch_rerenders_shell() {
    let mut app = fixture(Locale::En, sublime());
    app.push_status(
        StatusKind::Warning,
        vec![crate::setup::theme_unknown_note(&SafeText::new("nope"))],
    );
    let before = text(&draw(&app, 100, 30));
    assert!(
        before.contains("Status") && before.contains("Unknown theme"),
        "{before}"
    );
    app.locale = Locale::ZhCn;
    let after = text(&draw(&app, 100, 30));
    assert!(after.contains("\u{72b6}\u{6001}"), "{after}");
    assert!(after.contains("\u{672a}\u{77e5}\u{4e3b}\u{9898}"), "{after}");
    assert!(!after.contains("Status") && !after.contains("Unknown theme"), "{after}");
}

/// Words that may appear in ASCII letters in the pseudo-locale: key names,
/// words of CLI commands, theme names and language tags, the product name.
fn ascii_allowlist() -> Vec<String> {
    let mut words: Vec<String> = ["PRX", "SD", "sd"].iter().map(ToString::to_string).collect();
    // Theme names and language tags are untranslated arguments of the
    // unknown-theme and unknown-language notes.
    let names = [ThemeName::CHOICES, Locale::SHIPPED_TAGS];
    for source in keys::ALL.iter().chain(cli_commands::ALL.iter()).chain(names.iter()) {
        words.extend(
            source
                .split(|c: char| !c.is_ascii_alphabetic())
                .filter(|w| !w.is_empty())
                .map(str::to_string),
        );
    }
    words
}

#[test]
fn pseudo_locale_shows_no_untranslated_text() {
    let allow = ascii_allowlist();
    // Data of the Status fixtures (paths, threat names, size units), never
    // translated; a truncated word is a part of one of them.
    let data = [
        "home",
        "user",
        "prx",
        "Downloads",
        "invoice",
        "pdf",
        "exe",
        "Trojan",
        "GenericKD",
        "Suspicious",
        "Miner",
        "scripts",
        "miner",
        "sh",
        "MiB",
        "KiB",
        "GiB",
        "cli",
        // The word a dialog asks to type before deleting everything.
        "delete",
        // The verified service's back end (batch 4g).
        "fanotify",
        // Settings: the file of the fixture, an address of the update server.
        "config.json",
        "https",
        // The product brand name, never translated.
        "Sylvode",
        // Signatures: the public repository of the update.
        crate::screens::signatures::SOURCE_REPO,
    ];
    // CLI commands are never translated either; a narrow palette cuts them.
    let data: Vec<&str> = data
        .into_iter()
        .chain(crate::registry::CLI_ONLY.iter().map(|c| c.command))
        .collect();
    let mut states = Vec::new();
    for screen in Screen::ALL {
        let mut app = fixture(Locale::EnXa, sublime());
        app.screen = screen;
        app.header.data_dir = SafeText::new("/\u{436}/\u{434}");
        app.header.version = SafeText::new("1.2.3");
        states.push(app.clone());
        app.read_only = true;
        app.header.privilege = Privilege::Root;
        app.header.service = ServiceView::Checking;
        app.push_status(
            StatusKind::Warning,
            vec![crate::setup::theme_unknown_note(&SafeText::new("\u{436}"))],
        );
        states.push(app.clone());
        app.header.service = ServiceView::Failed;
        app.push_status(
            StatusKind::Error,
            error_parts(
                &SdkError::Refused {
                    reason: prx_sd_sdk::Refusal::Symlink,
                    path: Some(SdkPath::from(
                        Path::new("/\u{436}/\u{436}-1.\u{436}\u{436}").to_path_buf(),
                    )),
                    detail: None,
                },
                &hint(),
            ),
        );
        states.push(app.clone());
        app.header.service = crate::app::tests::blocking_service();
        app.header.privilege = Privilege::Unknown;
        states.push(app);
    }
    // The views of batch 3b: Status in every state, Help (scrolled through)
    // and the palette (with CLI-only entries).
    for state in ["protected", "attention", "at_risk"].into_iter().chain(STATES_4G) {
        states.push(status_app(Locale::EnXa, sublime(), state));
    }
    for offset in [0, 15, 30, 45] {
        let mut help = fixture(Locale::EnXa, sublime());
        help.modal = Modal::Help { offset };
        states.push(help);
    }
    for query in ["", "cli"] {
        let mut palette = fixture(Locale::EnXa, sublime());
        palette.modal = Modal::Palette(crate::palette::PaletteState {
            query: query.into(),
            selected: 0,
        });
        states.push(palette);
    }
    states.extend(crate::screens::scan::tests::pseudo_states());
    states.extend(crate::screens::quarantine::tests::pseudo_states());
    states.extend(crate::screens::settings::tests::pseudo_states());
    states.extend(crate::screens::signatures::tests::pseudo_states());
    states.extend(crate::screens::network::tests::pseudo_states());
    for app in &states {
        for (w, h) in [(80, 24), (120, 40), (60, 16), (59, 15)] {
            for (y, row) in rows(&draw(app, w, h)).iter().enumerate() {
                let mut run = String::new();
                for c in row.chars().chain(std::iter::once(' ')) {
                    if c.is_ascii_alphabetic() {
                        run.push(c);
                        continue;
                    }
                    assert!(
                        run.len() < 2 || allow.contains(&run) || data.iter().any(|d| d.contains(run.as_str())),
                        "untranslated {run:?} in row {y} at {w}x{h}: {row}"
                    );
                    run.clear();
                }
            }
        }
    }
    insta::assert_snapshot!(
        "shell_en_xa_80x24_status_line",
        text(&draw(states.get(2).unwrap(), 80, 24))
    );
}

#[test]
fn pseudo_locale_markers_have_width_one() {
    assert_eq!("\u{27e6}".width(), 1);
    assert_eq!("\u{27e7}".width(), 1);
    let mut seen = 0;
    for (locale, area, source) in SOURCES {
        if *locale != Locale::EnXa.tag() {
            continue;
        }
        let resource = fluent_syntax::parser::parse(*source).unwrap();
        let messages = resource.body.into_iter().filter_map(|entry| match entry {
            fluent_syntax::ast::Entry::Message(m) => Some(m),
            _ => None,
        });
        for m in messages {
            let value = m.value.unwrap();
            let rendered = format!("{value:?}");
            assert!(
                rendered.contains('\u{27e6}') && rendered.contains('\u{27e7}'),
                "{area}: {}",
                m.id.name
            );
            let texts = value.elements.into_iter().filter_map(|element| match element {
                fluent_syntax::ast::PatternElement::TextElement { value } => Some(value),
                fluent_syntax::ast::PatternElement::Placeable { .. } => None,
            });
            for text in texts {
                for c in text.chars().filter(|c| *c != '\n') {
                    assert_eq!(c.to_string().width(), 1, "{area}: {} {c:?}", m.id.name);
                    assert!(!c.is_ascii_alphabetic(), "{area}: {} keeps {c:?}", m.id.name);
                }
                seen += 1;
            }
        }
    }
    assert!(seen > 50);
    // 40 percent longer, rounded up, plus the two markers.
    let catalog = Catalog::new();
    let en = catalog.plain(Locale::En, &msg::common_button_quit());
    let xa = catalog.plain(Locale::EnXa, &msg::common_button_quit());
    assert_eq!(
        xa.chars().count(),
        en.chars().count() + (en.chars().count() * 2).div_ceil(5) + 2
    );
    assert_eq!(xa, "\u{27e6}\u{1ea}\u{fa}\u{ed}\u{167}~~\u{27e7}");
}

/// The cells of plain and coloured themes keep the same text.
#[test]
fn themes_change_style_not_text() {
    let base = text(&draw(&fixture(Locale::En, sublime()), 80, 24));
    for name in ThemeName::ALL {
        for depth in ColorDepth::ALL {
            let theme = Theme::new(name, depth, true);
            assert_eq!(text(&draw(&fixture(Locale::En, theme), 80, 24)), base);
        }
    }
}

/// A `tui.json` that is a symbolic link to someone else's JSON file is not
/// followed: none of its values reach the screen, the status line names the
/// link, and the target is left as it was.
#[cfg(unix)]
#[test]
fn tui_json_symlink_values_never_reach_the_screen() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("root-only.json");
    let content = br#"{"theme": "LEAKED-NAME", "lang": "LEAKED-LANG"}"#;
    std::fs::write(&target, content).unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join(crate::prefs::FILE_NAME)).unwrap();

    let (prefs, err) = crate::prefs::load(dir.path());
    let opts = crate::TuiOptions::new(dir.path().to_path_buf());
    let setup = crate::setup::resolve(&opts, &crate::setup::Env::default(), None, &prefs, err.as_ref());
    assert_eq!(setup.notes.len(), 1);
    let mut app = fixture(Locale::En, sublime());
    for note in setup.notes {
        app.push_status(StatusKind::Warning, vec![note]);
    }
    let shown = text(&draw(&app, 200, 40));
    assert!(!shown.contains("LEAKED"), "{shown}");
    assert!(shown.contains("symbolic link"), "{shown}");
    assert_eq!(std::fs::read(&target).unwrap(), content);
}

/// Every glyph the shell draws, in `sublime` and `light`, at truecolour and
/// 256 colours, is measured against the background it is drawn on. The
/// pairs come from rendering the shell's states (sidebar and tab row, every
/// current screen, header badges, an escaped path, warning and error status
/// lines, both locales, the too-small screen), not from a hand-written list;
/// each glyph's target is that of the tokens its style matches
/// (`Token::contrast_target`). The table of pairs is a snapshot.
#[test]
fn text_tokens_meet_contrast_targets() {
    use std::collections::BTreeSet;

    use crate::theme::Rgb;
    use crate::theme::tests::{contrast, rgb_of as rgb};

    let hex = |Rgb(r, g, b): Rgb| format!("#{r:02X}{g:02X}{b:02X}");
    let mut table = BTreeSet::new();
    let mut failures = Vec::new();
    for name in [ThemeName::Sublime, ThemeName::Light] {
        for depth in [ColorDepth::TrueColor, ColorDepth::Ansi256] {
            let theme = Theme::new(name, depth, false);
            let mut states = Vec::new();
            for locale in [Locale::En, Locale::ZhCn] {
                for screen in Screen::ALL {
                    let mut app = fixture(locale, theme);
                    app.screen = screen;
                    states.push((app.clone(), 120, 40));
                    states.push((app, 80, 24));
                }
                let mut busy = fixture(locale, theme);
                busy.read_only = true;
                busy.header.privilege = Privilege::Root;
                busy.header.data_dir = SafeText::new("/x\u{1b}y");
                busy.push_status(StatusKind::Error, error_parts(&SdkError::Cancelled, &hint()));
                states.push((busy.clone(), 120, 40));
                busy.push_status(StatusKind::Warning, vec![msg::common_badge_read_only()]);
                states.push((busy.clone(), 80, 24));
                states.push((busy, 50, 12));
                // The palette and Help, where unavailable actions show their
                // reasons on the raised surface (batch 3b UI review P2-6).
                let mut palette = fixture(locale, theme);
                palette.modal = Modal::Palette(crate::palette::PaletteState::default());
                states.push((palette.clone(), 120, 40));
                states.push((palette, 80, 24));
                for offset in [0, usize::MAX] {
                    let mut help = fixture(locale, theme);
                    help.modal = Modal::Help { offset };
                    states.push((help, 120, 40));
                }
            }
            for (app, width, height) in states {
                let buffer = draw(&app, width, height);
                for cell in buffer.content() {
                    if cell.symbol().trim().is_empty() {
                        continue;
                    }
                    let (Some(fg), Some(bg)) = (rgb(cell.fg), rgb(cell.bg)) else {
                        failures.push(format!("{name:?} {depth:?}: glyph {:?} without colour", cell.symbol()));
                        continue;
                    };
                    // Border tokens apply to box-drawing glyphs only (these
                    // states draw no ASCII borders): a letter in
                    // the border's colour is dimmed text (an unavailable
                    // action's title), exempt from contrast (plan 6.9).
                    let line_glyph = cell.symbol().chars().all(|c| ('\u{2500}'..='\u{257f}').contains(&c));
                    let matching: Vec<Token> = Token::ALL
                        .into_iter()
                        .filter(|t| t.contrast_target().is_some())
                        .filter(|t| line_glyph || !matches!(t, Token::Border | Token::BorderFocus))
                        .filter(|t| {
                            let style = theme.style(*t);
                            style.fg == Some(cell.fg)
                                && style.bg.is_none_or(|b| b == cell.bg)
                                && cell.modifier.contains(style.add_modifier)
                        })
                        .collect();
                    if matching.is_empty() && !line_glyph && theme.style(Token::TextDim).fg == Some(cell.fg) {
                        continue;
                    }
                    let Some(target) = matching.iter().filter_map(|t| t.contrast_target()).reduce(f64::max) else {
                        failures.push(format!("{name:?} {depth:?}: glyph {:?} of no token", cell.symbol()));
                        continue;
                    };
                    let ratio = contrast(fg, bg);
                    let tokens: Vec<&str> = matching.iter().map(|t| t.name()).collect();
                    let row = format!(
                        "{:<8} {:<10} {:<40} {} on {}  {ratio:>5.2}  >= {target:.1}",
                        name.as_str(),
                        format!("{depth:?}"),
                        tokens.join(","),
                        hex(fg),
                        hex(bg)
                    );
                    if ratio < target {
                        failures.push(row.clone());
                    }
                    table.insert(row);
                }
            }
        }
    }
    assert!(failures.is_empty(), "below target:\n{}", failures.join("\n"));
    let mut out = String::from(
        "theme    depth      tokens (fg)                              fg on bg            ratio  target\n",
    );
    for row in table {
        out.push_str(&row);
        out.push('\n');
    }
    insta::assert_snapshot!("contrast_pairs", out);
}

/// The header keeps the data directory (at least its final component) at
/// the minimum size with both badges, shortening and then dropping the
/// service text first.
#[test]
fn header_keeps_data_directory_before_service_text() {
    for locale in [Locale::En, Locale::ZhCn, Locale::EnXa] {
        let mut app = fixture(locale, sublime());
        app.header.privilege = Privilege::Root;
        app.read_only = true;
        app.header.service = ServiceView::Failed;
        let header = rows(&draw(&app, 60, 16)).first().unwrap().clone();
        // The final path component stays visible even at 60 cols with both
        // badges, and the service text is either shown whole or omitted.
        assert!(header.contains(".prx-sd"), "{locale:?}: {header}");
        let service = Catalog::new().plain(locale, &app.service_msg().0);
        let service_prefix: String = service.chars().take(4).collect();
        if header.contains(&service_prefix) {
            assert!(header.contains(&service), "{locale:?}: {header}");
        }
        let wide = rows(&draw(&app, 120, 16)).first().unwrap().clone();
        assert!(
            wide.contains(&service) && wide.contains("/home/user/.prx-sd"),
            "{locale:?}: {wide}"
        );
        insta::assert_snapshot!(format!("header_60x16_root_read_only_{}", locale.tag()), header);
    }
}

/// The Status screen states added by batch 4g (TUI part), rows of the
/// plan's matrix: V2, V3, V6, V4, N3 with `Stalled`, N9.
const STATES_4G: [&str; 6] = [
    "monitoring_block_off",
    "monitoring_not_reported",
    "attention_other_data_dir",
    "attention_watches_nothing",
    "attention_untrusted_stalled",
    "attention_unsupported",
];

/// The Status screen in one of its overall states (batch 3b: `protected`,
/// `attention`, `at_risk`; batch 4g: [`STATES_4G`]), with a fixed clock so
/// that ages are stable.
fn status_app(locale: Locale, theme: Theme, state: &str) -> App {
    use crate::app::tests::{blocking_service, verified};
    use crate::screens::status::tests::{dashboard, threat};
    let mut app = fixture(locale, theme);
    app.status_screen.loaded_at = Some("2026-12-04T12:00:00Z".parse().unwrap());
    app.status_screen.capabilities = Some(
        serde_json::from_value(serde_json::json!({
            "privilege": {"type": "user", "uid": 1000},
            // As the at-risk health says (batch 3b UI review P3-5).
            "data_dir_writable": state != "at_risk",
            "quarantine_readable": true,
            "hosts_file_writable": false
        }))
        .unwrap(),
    );
    let threats = [
        threat("/home/user/Downloads/invoice.pdf.exe", "Trojan.GenericKD", "malicious"),
        threat("/home/user/scripts/miner.sh", "Suspicious.Miner", "suspicious"),
    ]
    .join(",");
    let not_verified = r#"{"type": "service_not_verified", "pid": null}"#;
    let (health, threats) = match state {
        "protected" => {
            app.header.service = blocking_service();
            (String::new(), String::new())
        }
        "attention" => (r#"{"type": "service_not_detected"}"#.to_string(), threats),
        "monitoring_block_off" => {
            app.header.service = verified(true, 2, "detect_only", Some("block_off"));
            (
                r#"{"type": "service_detect_only", "reason": "block_off"}"#.to_string(),
                threats,
            )
        }
        "monitoring_not_reported" => {
            app.header.service = verified(true, 2, "unknown", None);
            (
                r#"{"type": "service_detect_only", "reason": "not_reported"}"#.to_string(),
                threats,
            )
        }
        "attention_other_data_dir" => {
            app.header.service = verified(false, 2, "blocking", None);
            // On a host with /etc/prx-sd, owned by root: the note is left out.
            app.status_screen.system_note = Some(msg::common_system_data_dir(
                &SafeText::new(crate::cli_commands::SYSTEM_DATA_DIR),
                &crate::owner::sudo_tui_command(std::path::Path::new(crate::cli_commands::SYSTEM_DATA_DIR)),
            ));
            app.status_screen.service_dir_owner = Some(("/etc/prx-sd".into(), Some(0)));
            (
                r#"{"type": "service_uses_other_data_dir", "data_dir": "/etc/prx-sd"}"#.to_string(),
                threats,
            )
        }
        "attention_watches_nothing" => {
            app.header.service = verified(true, 0, "blocking", None);
            (r#"{"type": "service_watches_nothing"}"#.to_string(), threats)
        }
        "attention_untrusted_stalled" => {
            app.header.service = ServiceView::Untrusted {
                reason: prx_sd_sdk::ServiceProofFailure::Stalled,
                pid: None,
            };
            (not_verified.to_string(), threats)
        }
        "attention_unsupported" => {
            app.header.service = ServiceView::Unsupported { pid: None };
            (not_verified.to_string(), threats)
        }
        _ => (
            r#"{"type": "signatures_never_updated"}, {"type": "no_yara_rules"}, {"type": "data_dir_not_writable"}"#
                .to_string(),
            threats,
        ),
    };
    app.status_screen.dashboard = crate::app::Load::Loaded(dashboard(&health, &threats));
    app
}

/// Records of every level in the Logs ring buffer, one with escapes.
fn logs_app(locale: Locale) -> App {
    use crate::log::{LogLevel, LogRecord};
    let mut app = fixture(locale, sublime());
    app.screen = Screen::Logs;
    let records = [
        (LogLevel::Info, "sd_tui", "terminal UI started"),
        (
            LogLevel::Warn,
            "sd_tui::status",
            "tui.json ignored: it is a symbolic link",
        ),
        (LogLevel::Error, "prx_sd_sdk", "dashboard failed: permission denied"),
        (LogLevel::Info, "sd_tui", "name with \u{1b}]0;title\u{7} escapes"),
    ];
    for (i, (level, target, message)) in records.into_iter().enumerate() {
        app.logs.buffer.push(LogRecord {
            time: SafeText::new(&format!("12:00:0{i}")),
            level,
            target: SafeText::new(target),
            message: SafeText::new(message),
        });
    }
    app
}

/// The views of batch 3b in `en` at 80x24 and 120x40, and in `zh-CN` and
/// `en-XA` at 80x24: Status in each overall state, Logs, Help and the
/// command palette.
#[test]
fn batch_3b_view_snapshots() {
    let states = ["protected", "attention", "at_risk"];
    for (locale, sizes) in [
        (Locale::En, &[(80u16, 24u16), (120, 40)][..]),
        (Locale::ZhCn, &[(80, 24)][..]),
        (Locale::EnXa, &[(80, 24)][..]),
    ] {
        let tag = locale.tag().replace('-', "_").to_lowercase();
        let mut views: Vec<(String, App)> = states
            .iter()
            .map(|s| (format!("status_{s}"), status_app(locale, sublime(), s)))
            .collect();
        views.push(("logs".into(), logs_app(locale)));
        let mut help = fixture(locale, sublime());
        help.modal = Modal::Help { offset: 0 };
        views.push(("help".into(), help));
        let mut palette = fixture(locale, sublime());
        palette.modal = Modal::Palette(crate::palette::PaletteState::default());
        views.push(("palette".into(), palette));
        for (name, app) in &views {
            for (w, h) in sizes {
                insta::assert_snapshot!(format!("{name}_{tag}_{w}x{h}"), text(&draw(app, *w, *h)));
            }
        }
    }
    // The overall verdict word differs per state.
    let first = |s| {
        rows(&draw(&status_app(Locale::En, sublime(), s), 80, 24))
            .get(4)
            .cloned()
            .unwrap()
    };
    assert!(first("protected").contains("PROTECTED"));
    assert!(first("attention").contains("ATTENTION NEEDED"));
    assert!(first("at_risk").contains("AT RISK"));
}

/// The Status screen states of batch 4g (TUI part) in `en` and `zh-CN` at
/// 80x24, MONITORING with blocking off also in `en-XA` and at 120x40, and
/// the header at 60x16 for V2 and V6. PROTECTED appears only in the
/// fake-driven `status_protected` snapshots.
#[test]
fn batch_4g_status_snapshots() {
    let catalog = Catalog::new();
    for locale in [Locale::En, Locale::ZhCn, Locale::EnXa] {
        let tag = locale.tag().replace('-', "_").to_lowercase();
        for state in STATES_4G {
            let app = status_app(locale, sublime(), state);
            let mut sizes = vec![];
            if locale != Locale::EnXa || state == "monitoring_block_off" {
                sizes.push((80, 24));
            }
            if locale == Locale::En && state == "monitoring_block_off" {
                sizes.push((120, 40));
            }
            for (w, h) in sizes {
                let shown = text(&draw(&app, w, h));
                let verdict = if state.starts_with("monitoring") {
                    msg::status_overall_monitoring()
                } else {
                    msg::status_overall_attention()
                };
                assert!(
                    shown.contains(&catalog.plain(locale, &verdict)),
                    "{state}:
{shown}"
                );
                assert!(
                    !shown.contains(&catalog.plain(locale, &msg::status_overall_protected())),
                    "{state}:
{shown}"
                );
                insta::assert_snapshot!(format!("status_{state}_{tag}_{w}x{h}"), shown);
            }
        }
    }
    for locale in [Locale::En, Locale::ZhCn] {
        for state in ["monitoring_block_off", "attention_other_data_dir"] {
            let app = status_app(locale, sublime(), state);
            let header = rows(&draw(&app, 60, 16)).first().unwrap().clone();
            assert!(header.contains(".prx-sd"), "{locale:?}: {header}");
            insta::assert_snapshot!(format!("header_60x16_{state}_{}", locale.tag()), header);
        }
    }
    // The MONITORING verdict is drawn in the accent token, distinct from
    // the PROTECTED verdict's.
    let app = status_app(Locale::En, sublime(), "monitoring_block_off");
    let rendered = Rendered {
        text: render_text(&app, 80, 24),
        buffer: draw(&app, 80, 24),
        theme: sublime(),
    };
    assert!(rendered.drawn_in("MONITORING (DETECT ONLY)", Token::Accent));
}

/// The verdict line is bold for every verdict in every theme, the
/// colourless one included, and so differs from the "Health" heading, which
/// shares its accent token with MONITORING (batch 4g UI review P2-2).
#[test]
fn status_verdict_line_is_bold_in_every_theme() {
    let catalog = Catalog::new();
    let bold_at = |buffer: &Buffer, needle: &str| -> Option<bool> {
        let rows = rows(buffer);
        let (y, row) = rows.iter().enumerate().find(|(_, r)| r.contains(needle))?;
        let start = row.split(needle).next().unwrap_or_default().width();
        let y = u16::try_from(y).unwrap();
        Some((start..start + needle.width()).all(|x| {
            let cell = &buffer[(u16::try_from(x).unwrap(), y)];
            cell.symbol().trim().is_empty() || cell.modifier.contains(Modifier::BOLD)
        }))
    };
    let heading = catalog.plain(Locale::En, &msg::status_health_heading());
    for theme in [
        sublime(),
        Theme::new(ThemeName::Sublime, ColorDepth::Ansi256, false),
        Theme::new(ThemeName::Sublime, ColorDepth::Ansi16, false),
        Theme::new(ThemeName::Plain, ColorDepth::TrueColor, false),
    ] {
        for (state, verdict) in [
            ("protected", msg::status_overall_protected()),
            ("monitoring_block_off", msg::status_overall_monitoring()),
            ("attention", msg::status_overall_attention()),
            ("at_risk", msg::status_overall_at_risk()),
        ] {
            let app = status_app(Locale::En, theme, state);
            let buffer = draw(&app, 100, 30);
            let word = catalog.plain(Locale::En, &verdict);
            assert_eq!(bold_at(&buffer, &word), Some(true), "{theme:?} {state}");
            assert_eq!(bold_at(&buffer, &heading), Some(false), "{theme:?} {state}");
        }
    }
}

/// The Status screen's styles in `sublime` at truecolour.
#[test]
fn status_styles_snapshot_sublime() {
    let theme = sublime();
    let app = status_app(Locale::En, theme, "at_risk");
    let dump = style_dump(theme, &draw(&app, 100, 30));
    assert!(!dump.contains(":?"), "unmapped style:\n{dump}");
    insta::assert_snapshot!("status_styles_sublime_truecolour", dump);
}

/// The two start-up warnings of batch 3a UI review R2-P1-1 (a data
/// directory that is not set up under `--read-only`, and a `tui.json` that
/// is a symbolic link) with a 40-cell path, at 80x24 and 60x16, in every
/// locale: the reason stays visible and the path is shortened in the
/// middle, never the reason.
#[test]
fn startup_warnings_keep_reason_visible() {
    let path = "/srv/prx-sd/tenants/customer-0042/data12";
    assert_eq!(path.width(), 40);
    let catalog = Catalog::new();
    for locale in Locale::ALL {
        let tag = locale.tag().replace('-', "_").to_lowercase();
        let mut absent = fixture(locale, sublime());
        absent.read_only = true;
        absent.status_screen.gate = Some(crate::owner::Gate::ReadOnly);
        absent.header.data_dir = SafeText::new(path);
        let note = msg::common_data_dir_not_initialised(&SafeText::new(cli_commands::READ_ONLY_FLAG));
        absent.status_screen.conditions.push(note.clone());
        absent.push_status(StatusKind::Warning, vec![note]);
        let mut symlink = fixture(locale, sublime());
        symlink.header.data_dir = SafeText::new(path);
        symlink.push_status(
            StatusKind::Warning,
            vec![crate::setup::prefs_note(&crate::prefs::PrefsError {
                path: Path::new(path).join(crate::prefs::FILE_NAME),
                problem: crate::prefs::PrefsProblem::Symlink,
            })],
        );
        for (name, app) in [("absent_dir", &absent), ("tui_json_symlink", &symlink)] {
            for (w, h) in [(80u16, 24u16), (60, 16)] {
                let shown = text(&draw(app, w, h));
                // The reason's first words are on screen.
                let reason = catalog.plain(locale, &app.status.current().unwrap().parts.first().unwrap().clone());
                let head: String = reason.chars().take(6).collect();
                assert!(shown.contains(&head), "{name} {locale:?} {w}x{h}: {head:?}\n{shown}");
                insta::assert_snapshot!(format!("warning_{name}_{tag}_{w}x{h}"), shown);
            }
        }
    }
}

/// The bytes the real back end writes for the hostile corpus, through the
/// SGR rewriter, contain only the escape sequences the TUI itself emits:
/// CSI with the finals `m`, `H`, `J`, `K`, `h` and `l` (and the private
/// `?` modes), no BEL, no C1 control, no bidirectional control, and no
/// 256-colour form for the 16 base colours.
#[test]
fn hostile_corpus_bytes_contain_only_expected_csi() {
    use ratatui::backend::CrosstermBackend;

    use crate::sgr::SgrWriter;

    /// The bytes written, shared with the test.
    #[derive(Clone, Default)]
    struct Shared(std::sync::Arc<parking_lot::Mutex<Vec<u8>>>);
    impl std::io::Write for Shared {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let catalog = Catalog::new();
    for depth in [ColorDepth::Ansi16, ColorDepth::Ansi256, ColorDepth::TrueColor] {
        let theme = Theme::new(ThemeName::Sublime, depth, false);
        let out = Shared::default();
        let mut terminal = Terminal::with_options(
            CrosstermBackend::new(SgrWriter::new(out.clone())),
            ratatui::TerminalOptions {
                viewport: ratatui::Viewport::Fixed(ratatui::layout::Rect::new(0, 0, 100, 30)),
            },
        )
        .unwrap();
        for (hostile, raw_path) in hostile_safe_texts().iter().zip(hostile_paths()) {
            for screen in [Screen::Status, Screen::Logs, Screen::Quarantine] {
                let mut app = status_app(Locale::En, theme, "at_risk");
                app.screen = screen;
                app.header.data_dir = hostile.clone();
                app.push_status(
                    StatusKind::Error,
                    error_parts(
                        &SdkError::Refused {
                            reason: prx_sd_sdk::Refusal::Symlink,
                            path: Some(SdkPath::from(raw_path.clone())),
                            detail: None,
                        },
                        &hint(),
                    ),
                );
                terminal.draw(|frame| widgets::render(&app, &catalog, frame)).unwrap();
            }
        }
        let bytes = out.0.lock().clone();
        assert_ne!(bytes, [] as [u8; 0]);
        let text = String::from_utf8(bytes).unwrap();
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            assert!(c != '\u{7}', "BEL in output");
            assert!(!('\u{80}'..='\u{9f}').contains(&c), "C1 U+{:04X}", u32::from(c));
            assert!(
                !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}'),
                "bidi U+{:04X}",
                u32::from(c)
            );
            if c != '\u{1b}' {
                assert!(
                    !c.is_control() || c == '\n' || c == '\r',
                    "control U+{:04X}",
                    u32::from(c)
                );
                continue;
            }
            assert_eq!(chars.next(), Some('['), "escape that is not CSI");
            let mut params = String::new();
            let final_byte = loop {
                let next = chars.next().unwrap();
                if ('\u{40}'..='\u{7e}').contains(&next) {
                    break next;
                }
                params.push(next);
            };
            assert!(
                matches!(final_byte, 'm' | 'H' | 'J' | 'K' | 'h' | 'l'),
                "CSI {params:?} {final_byte:?}"
            );
            if final_byte == 'm' && depth == ColorDepth::Ansi16 {
                for n in 0..16 {
                    assert!(
                        !params.contains(&format!("38;5;{n};")) && !params.ends_with(&format!("38;5;{n}")),
                        "256-colour form of base colour {n}: {params}"
                    );
                }
            }
        }
    }
}

/// The cell symbols of row `y`.
fn cells(buffer: &Buffer, y: u16) -> Vec<String> {
    (0..buffer.area.width)
        .map(|x| buffer.cell((x, y)).map_or_else(String::new, |c| c.symbol().to_string()))
        .collect()
}

/// The palette and Help over a zh-CN Status at 80x24 and 120x40 sit inside
/// the content frame, so no stray corner or edge of the frame shows beside
/// their own, and their left border is intact on every row, also where
/// double-width text of the screen underneath meets it (batch 3b UI review
/// P2-1). Both modals follow the same placement rule.
#[test]
fn overlays_keep_their_frame_over_wide_text() {
    for (w, h) in [(80u16, 24u16), (120, 40)] {
        let mut rects = Vec::new();
        for modal in [
            Modal::Palette(crate::palette::PaletteState::default()),
            Modal::Help { offset: 0 },
        ] {
            let mut app = status_app(Locale::ZhCn, sublime(), "at_risk");
            app.modal = modal;
            let buffer = draw(&app, w, h);
            let shown = text(&buffer);
            assert!(!shown.contains("\u{250c} \u{250c}"), "{w}x{h}:\n{shown}");
            // The content frame's top-left corner is the highest one on
            // screen, the modal's the lowest.
            let corners: Vec<(u16, u16)> = (0..h)
                .flat_map(|y| (0..w).map(move |x| (x, y)))
                .filter(|&(x, y)| buffer.cell((x, y)).is_some_and(|c| c.symbol() == "\u{250c}"))
                .collect();
            let frame_top = corners.iter().map(|&(_, y)| y).min().unwrap();
            let (x, top) = corners.iter().copied().max_by_key(|&(_, y)| y).unwrap();
            let bottom = (top + 1..h)
                .find(|&y| buffer.cell((x, y)).is_some_and(|c| c.symbol() == "\u{2514}"))
                .unwrap();
            assert!(top > frame_top, "{w}x{h}: the modal is on the frame row\n{shown}");
            for y in top + 1..bottom {
                let row = cells(&buffer, y);
                assert_eq!(
                    row.get(usize::from(x)).map(String::as_str),
                    Some("\u{2502}"),
                    "{w}x{h} row {y}:\n{shown}"
                );
                // Nothing wide ends under the border.
                let before = row.get(usize::from(x) - 1).unwrap();
                assert!(before.width() <= 1, "{w}x{h} row {y}: {before:?}");
            }
            rects.push((x, top));
            insta::assert_snapshot!(
                format!(
                    "overlay_{}_zh_cn_status_{w}x{h}",
                    if rects.len() == 1 { "palette" } else { "help" }
                ),
                shown
            );
        }
    }
}

/// Lists that do not fit say so: the palette counts its matches, and the
/// palette, Help and Status put a mark on their frame where rows are hidden;
/// while Status overflows the footer names the scroll keys (batch 3b UI
/// review P2-2).
#[test]
fn scroll_marks_show_hidden_rows() {
    let catalog = Catalog::new();
    let (up, down) = ("\u{25b2}", "\u{25bc}");
    // Palette: 15 of 36 at 80x24, the count, the "more below" mark.
    let mut app = fixture(Locale::En, sublime());
    app.modal = Modal::Palette(crate::palette::PaletteState::default());
    let total = crate::palette::all_entries().len();
    let shown = text(&draw(&app, 80, 24));
    assert!(shown.contains(&format!("{total}/{total}")), "{shown}");
    assert!(shown.contains(down) && !shown.contains(up), "{shown}");
    let filtered = render_palette(&app, "job.", 80, 24);
    assert!(filtered.text.contains(&format!("4/{total}")), "{}", filtered.text);
    assert!(!filtered.text.contains(down), "{}", filtered.text);
    app.modal = Modal::Palette(crate::palette::PaletteState {
        query: String::new(),
        selected: total - 1,
    });
    let shown = text(&draw(&app, 80, 24));
    assert!(shown.contains(up) && !shown.contains(down), "{shown}");
    // Help: more below at the top, more above at the end.
    let mut help = fixture(Locale::En, sublime());
    help.modal = Modal::Help { offset: 0 };
    let shown = text(&draw(&help, 80, 24));
    assert!(shown.contains(down) && !shown.contains(up), "{shown}");
    help.modal = Modal::Help { offset: usize::MAX };
    let shown = text(&draw(&help, 80, 24));
    assert!(shown.contains(up) && !shown.contains(down), "{shown}");
    let cli = catalog.plain(Locale::En, &msg::help_section_cli());
    assert!(shown.contains(&cli), "{shown}");
    // Status at 60x16: hidden rows below, the footer hint; scrolled to the
    // end, hidden rows above; at 120x40 everything fits and no mark shows.
    let mut status = status_app(Locale::En, sublime(), "attention");
    let scroll = catalog.plain(Locale::En, &msg::common_hint_scroll());
    let shown = text(&draw(&status, 60, 16));
    assert!(shown.contains(down) && !shown.contains(up), "{shown}");
    assert!(shown.contains(&format!("{} {scroll}", crate::keys::SCROLL)), "{shown}");
    status.status_screen.offset = usize::MAX;
    let shown = text(&draw(&status, 60, 16));
    assert!(shown.contains(up) && !shown.contains(down), "{shown}");
    assert!(shown.contains("Suspicious.Miner"), "{shown}");
    status.status_screen.offset = 0;
    let shown = text(&draw(&status, 120, 40));
    assert!(!shown.contains(up) && !shown.contains(down), "{shown}");
    assert!(!shown.contains(&scroll), "{shown}");
    // ASCII mode uses ASCII marks.
    let mut ascii = status_app(Locale::En, sublime(), "attention");
    ascii.ascii = true;
    let shown = text(&draw(&ascii, 60, 16));
    assert!(!shown.contains(down), "{shown}");
    let bottom = rows(&draw(&ascii, 60, 16))
        .into_iter()
        .find(|r| r.starts_with('+') && r.contains('v'))
        .unwrap();
    assert!(bottom.ends_with("-v-+"), "{bottom}");
}

/// The header at 80x24 with a 60-cell data directory: the directory is
/// shortened toward its last component before the service text is cut,
/// and the service text is shown whole or not at all (batch 3b UI review
/// P2-4).
#[test]
fn header_shows_service_whole_before_long_path() {
    let path = "/var/folders/5b/338tw7dx1495vkp0000gn/T/tmp.YPjolNPBZP-xyz";
    assert_eq!(path.width(), 58);
    let catalog = Catalog::new();
    for locale in [Locale::En, Locale::ZhCn] {
        let mut app = fixture(locale, sublime());
        app.header.data_dir = SafeText::new(path);
        let header = rows(&draw(&app, 80, 24)).first().unwrap().clone();
        let service = catalog.plain(locale, &app.service_msg().0);
        assert!(header.contains(&service), "{locale:?}: {header}");
        assert!(header.contains("tmp.YPjolNPBZP-xyz"), "{locale:?}: {header}");
        insta::assert_snapshot!(format!("header_80x24_long_path_{}", locale.tag()), header);
        // Never a stub of the service text.
        for w in 60..80 {
            let header = rows(&draw(&app, w, 24)).first().unwrap().clone();
            let shown_part = header.contains(&service);
            let first_word: String = service.chars().take(3).collect();
            assert!(shown_part || !header.contains(&first_word), "{locale:?} {w}: {header}");
        }
    }
}

/// The header with a live PID file ("not verified"; batch 3b UI review
/// R3-P2-1 and R3-P3-2), in `en` and `zh-CN`: at 80x24 the short form is
/// shown whole next to the badge and the shortened data directory of the
/// real run; at 60x16 it is shown whole or not at all, never as a stub, and
/// the data directory stays. The Logs screen has no service row, so there
/// the header is the only place that shows the state.
#[test]
fn header_shows_unverified_service_short_form() {
    let path = "/var/folders/5b/338tw7dx1495vkp0000gn/T/tmp.M7UjuRn4ss";
    let catalog = Catalog::new();
    let live = |mut app: App| {
        app.header.data_dir = SafeText::new(path);
        app.header.service = ServiceView::Unverified { pid: 60648 };
        app
    };
    for locale in [Locale::En, Locale::ZhCn] {
        let tag = locale.tag();
        let app = live(fixture(locale, sublime()));
        let service = catalog.plain(locale, &app.service_msg().0);
        assert!(
            service.contains("(PID 60648)") || service.contains("（PID 60648）"),
            "{service}"
        );
        let header = rows(&draw(&app, 80, 24)).first().unwrap().clone();
        assert!(header.contains(&service), "{locale:?}: {header}");
        assert!(header.contains("tmp.M7UjuRn4ss"), "{locale:?}: {header}");
        insta::assert_snapshot!(format!("header_80x24_unverified_{tag}"), header);
        let small = rows(&draw(&app, 60, 16)).first().unwrap().clone();
        let stub: String = service.chars().take(3).collect();
        assert!(
            small.contains(&service) || !small.contains(&stub),
            "{locale:?}: {small}"
        );
        assert!(small.contains("tmp.M7UjuRn4ss"), "{locale:?}: {small}");
        insta::assert_snapshot!(format!("header_60x16_unverified_{tag}"), small);
        let logs = live(logs_app(locale));
        let screen = draw(&logs, 80, 24);
        assert!(rows(&screen).first().unwrap().contains(&service), "{locale:?}");
        insta::assert_snapshot!(format!("logs_unverified_{tag}_80x24"), text(&screen));
    }
}

/// Health lines wrap under their text instead of being cut, and log records
/// wrap so that the whole record can be read (batch 3b UI review P2-5).
#[test]
fn health_lines_and_log_records_wrap() {
    use crate::log::{LogLevel, LogRecord};
    let catalog = Catalog::new();
    for locale in [Locale::En, Locale::ZhCn] {
        let mut app = fixture(locale, sublime());
        app.read_only = true;
        app.status_screen.gate = Some(crate::owner::Gate::ReadOnly);
        let note = msg::common_data_dir_not_initialised(&SafeText::new(cli_commands::READ_ONLY_FLAG));
        app.status_screen.conditions.push(note.clone());
        for (w, h) in [(80u16, 24u16), (60, 16)] {
            let buffer = draw(&app, w, h);
            let body: Vec<String> = rows(&buffer).into_iter().skip(3).take(usize::from(h) - 6).collect();
            let joined: String = body
                .iter()
                .map(|r| r.trim_matches(|c: char| c == '\u{2502}' || c == ' ').to_string())
                .collect::<Vec<_>>()
                .join(" ");
            for m in [
                note.clone(),
                msg::status_gate_read_only(&SafeText::new(cli_commands::READ_ONLY_FLAG)),
            ] {
                let full = catalog.plain(locale, &m);
                let squeezed: String = full.chars().filter(|c| !c.is_whitespace()).collect();
                let shown: String = joined.chars().filter(|c| !c.is_whitespace()).collect();
                assert!(
                    shown.contains(&squeezed),
                    "{locale:?} {w}x{h}: {full}\n{}",
                    body.join("\n")
                );
            }
            // Continuation lines start under the text, after the mark.
            let continued = (0..body.len()).find(|&i| {
                body.get(i).is_some_and(|r| r.contains("! "))
                    && body.get(i + 1).is_some_and(|r| {
                        !r.contains('!') && r.trim_matches(|c: char| c == '\u{2502}' || c == ' ').chars().count() > 1
                    })
            });
            if w == 60 {
                assert!(continued.is_some(), "{locale:?} {w}x{h}:\n{}", body.join("\n"));
            }
            if let Some(next) = continued.and_then(|i| body.get(i + 1)) {
                let indent = next.chars().skip(1).take_while(|c| *c == ' ').count();
                assert_eq!(indent, 5, "{locale:?} {w}x{h}:\n{}", body.join("\n"));
            }
        }
    }
    let app = logs_app(Locale::En);
    let long = format!("start {} end", "segment/".repeat(30));
    app.logs.buffer.push(LogRecord {
        time: SafeText::new("12:00:09"),
        level: LogLevel::Warn,
        target: SafeText::new("sd_tui"),
        message: SafeText::new(&long),
    });
    let shown = text(&draw(&app, 80, 24));
    assert!(shown.contains("start") && shown.contains("end"), "{shown}");
    let squeezed: String = shown
        .lines()
        .map(|r| r.trim_matches(|c: char| c == '\u{2502}' || c == ' '))
        .collect::<String>();
    assert!(squeezed.contains(&"segment/".repeat(30)), "{shown}");
}

/// Help shows an unavailable action as the footer does: the title dimmed,
/// then the reason in parentheses, in muted text that keeps its contrast,
/// not joined to the title as if it were part of it (batch 3b UI review
/// P2-6).
#[test]
fn help_shows_unavailable_reason_like_the_footer() {
    use crate::registry::ACTIONS;
    let catalog = Catalog::new();
    for locale in [Locale::En, Locale::ZhCn] {
        let mut app = fixture(locale, sublime());
        app.modal = Modal::Help { offset: 0 };
        let dismiss = ACTIONS.iter().find(|a| a.id == "global.dismiss").unwrap();
        let reason = dismiss.unavailable(&app).unwrap();
        let shown_reason = catalog.plain(
            locale,
            &msg::common_hint_reason(&SafeText::new(&catalog.plain(locale, &reason))),
        );
        let title = catalog.plain(locale, &(dismiss.title)());
        let buffer = draw(&app, 120, 40);
        let rendered = Rendered {
            text: text(&buffer),
            buffer,
            theme: app.theme,
        };
        let row = rendered.text.lines().find(|r| r.contains(&title)).unwrap();
        assert!(row.contains(&format!("{title} {shown_reason}")), "{row}");
        let joiner = catalog.plain(locale, &msg::common_detail_joiner());
        assert!(!row.contains(&format!("{title}{joiner}")), "{row}");
        assert!(rendered.drawn_in(&shown_reason, Token::TextMuted), "{row}");
        assert!(rendered.drawn_in(&title, Token::TextDim), "{row}");
    }
}

/// Plan 6.3, UI review P1-2: at 80 columns every action that can run is in
/// the footer, in English and Chinese, in every state of the four screens.
#[test]
fn footer_shows_every_available_action_at_80_columns() {
    use crate::registry::{ACTIONS, Footer};
    let mut states = Vec::new();
    for screen in Screen::ALL {
        let mut app = fixture(Locale::En, sublime());
        app.screen = screen;
        states.push(app);
    }
    states.push(crate::screens::scan::tests::running_app(Locale::En));
    states.extend(crate::screens::scan::tests::pseudo_states());
    states.push(crate::screens::quarantine::tests::loaded_app(Locale::En));
    states.extend(crate::screens::quarantine::tests::pseudo_states());
    states.extend(crate::screens::settings::tests::pseudo_states());
    states.extend(crate::screens::signatures::tests::pseudo_states());
    states.extend(crate::screens::network::tests::pseudo_states());
    let mut checked = 0;
    for mut app in states {
        if !matches!(app.modal, Modal::None) {
            continue;
        }
        for locale in [Locale::En, Locale::ZhCn] {
            app.locale = locale;
            let shown = text(&draw(&app, 80, 24));
            // The rows under the content frame.
            let footer: Vec<&str> = shown
                .lines()
                .skip_while(|row| !row.starts_with('\u{2514}'))
                .skip(1)
                .flat_map(str::split_whitespace)
                .collect();
            for action in ACTIONS.iter().filter(|a| a.applies_on(app.screen)) {
                let listed = matches!(action.footer, Footer::Shown(_) | Footer::WhenAvailable(_));
                // `: Commands` is a global hint that Help lists.
                if !listed || action.id == "global.palette" || action.unavailable(&app).is_some() {
                    continue;
                }
                let Some(key) = action.key() else { continue };
                checked += 1;
                assert!(
                    footer.contains(&key),
                    "{:?} {locale:?}: key {key} of {} missing from the footer:\n{shown}",
                    app.screen,
                    action.id
                );
            }
        }
    }
    assert!(checked > 50, "the states exercise the footer: {checked}");
}

/// UI review R2-P2-4: a footer that fits on one row without the global
/// hints does not take a second row for them.
#[test]
fn footer_does_not_wrap_for_the_global_hints_alone() {
    for locale in [Locale::En, Locale::ZhCn] {
        let mut app = fixture(locale, sublime());
        app.screen = Screen::Status;
        let shown = text(&draw(&app, 80, 24));
        let footer: Vec<&str> = shown
            .lines()
            .skip_while(|row| !row.starts_with('\u{2514}'))
            .skip(1)
            .collect();
        let quits = footer.iter().filter(|r| r.contains("q ") || r.contains("退出")).count();
        assert_eq!(quits, 1, "{locale:?}\n{shown}");
        assert!(
            footer.first().is_some_and(|r| r.contains("q ") || r.contains("退出")),
            "q Quit is on the first footer row: {shown}"
        );
    }
}
