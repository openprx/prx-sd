//! Rendering tests on ratatui's `TestBackend`: snapshots, the hostile-name
//! corpus, small terminals, colour, ASCII mode and the pseudo-locale.
//!
//! Every test that renders checks every cell with [`assert_no_raw_controls`].

use std::fmt::Write as _;
use std::path::Path;

use prx_sd_sdk::{Operation, Privilege, SdkError, SdkPath, ServiceState};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::{Buffer, Cell};
use ratatui::style::Modifier;
use unicode_width::UnicodeWidthStr;

use crate::app::tests::{fixture, sublime};
use crate::app::{App, ServiceView, StatusKind};
use crate::i18n::catalog::SOURCES;
use crate::i18n::sdk::error_parts;
use crate::i18n::{Catalog, Locale, msg};
use crate::sanitize::tests::hostile_safe_texts;
use crate::sanitize::{SafeText, is_forbidden};
use crate::screen::Screen;
use crate::theme::tests::has_colour;
use crate::theme::{ColorDepth, Theme, ThemeName, Token};
use crate::{cli_commands, keys, widgets};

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
    for under in [
        Some(Token::Surface),
        Some(Token::SurfaceRaised),
        None,
        Some(Token::Selection),
    ] {
        for top in &order {
            if compose(under, *top) == want {
                return match under {
                    Some(Token::SurfaceRaised) if *top != Token::SurfaceRaised => format!("{}/raised", top.name()),
                    Some(Token::Selection) if *top != Token::Selection => format!("{}/selection", top.name()),
                    _ => top.name().to_string(),
                };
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
            error_parts(&SdkError::PermissionDenied {
                operation: Operation::ReadDataDir,
                path: None,
                hint: String::new(),
            }),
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
    for hostile in &corpus {
        for screen in Screen::ALL {
            let mut app = fixture(Locale::En, sublime());
            app.screen = screen;
            app.header.data_dir = hostile.clone();
            app.header.version = hostile.clone();
            app.push_status(StatusKind::Warning, vec![crate::setup::theme_unknown_note(hostile)]);
            app.push_status(
                StatusKind::Error,
                error_parts(&SdkError::Refused {
                    reason: prx_sd_sdk::Refusal::Symlink,
                    path: Some(SdkPath::from(Path::new(&hostile.as_display_string()).to_path_buf())),
                }),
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
                for s in [current, current.previous(), current.next()] {
                    assert!(label(s).is_some(), "{s:?} unnamed in {at}");
                }
                // Every number is there; a hidden label shows the marker.
                for s in Screen::ALL {
                    assert!(tabs.contains(s.key()), "{at}");
                    if label(s).is_none() {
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
                    let nav: Vec<&String> = nav_row.map_or_else(
                        || lines.iter().skip(2).take(8).collect(),
                        |row| vec![lines.get(row).unwrap()],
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
        app.push_status(StatusKind::Error, error_parts(&SdkError::Cancelled));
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
    for c in shown.chars() {
        assert!(
            !('\u{2500}'..='\u{257f}').contains(&c),
            "box drawing {c:?} in ASCII mode"
        );
        assert_ne!(c, '\u{2026}');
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
            error_parts(&SdkError::Refused {
                reason: prx_sd_sdk::Refusal::Symlink,
                path: Some(SdkPath::from(
                    Path::new("/\u{436}/\u{436}-1.\u{436}\u{436}").to_path_buf(),
                )),
            }),
        );
        states.push(app.clone());
        app.header.service = ServiceView::Known(ServiceState::Running { pid: 42, since: None });
        app.header.privilege = Privilege::Unknown;
        states.push(app);
    }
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
                        run.len() < 2 || allow.contains(&run),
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
    let en = catalog.plain(Locale::En, &msg::common_hint_quit());
    let xa = catalog.plain(Locale::EnXa, &msg::common_hint_quit());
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
                busy.push_status(StatusKind::Error, error_parts(&SdkError::Cancelled));
                states.push((busy.clone(), 120, 40));
                busy.push_status(StatusKind::Warning, vec![msg::common_badge_read_only()]);
                states.push((busy.clone(), 80, 24));
                states.push((busy, 50, 12));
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
                    let matching: Vec<Token> = Token::ALL
                        .into_iter()
                        .filter(|t| t.contrast_target().is_some())
                        .filter(|t| {
                            let style = theme.style(*t);
                            style.fg == Some(cell.fg)
                                && style.bg.is_none_or(|b| b == cell.bg)
                                && cell.modifier.contains(style.add_modifier)
                        })
                        .collect();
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
        assert!(header.contains(".prx-sd"), "{locale:?}: {header}");
        let service = Catalog::new().plain(locale, &app.service_msg());
        // Either everything fits, or the service text gave way first.
        if !header.contains("/home/user/.prx-sd") {
            assert!(!header.contains(&service), "{locale:?}: {header}");
        }
        let wide = rows(&draw(&app, 120, 16)).first().unwrap().clone();
        assert!(
            wide.contains(&service) && wide.contains("/home/user/.prx-sd"),
            "{locale:?}: {wide}"
        );
        insta::assert_snapshot!(format!("header_60x16_root_read_only_{}", locale.tag()), header);
    }
}
