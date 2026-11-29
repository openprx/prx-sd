//! Themes and semantic style tokens (plan section 6.9).
//!
//! TUI code names a [`Token`], never a colour. This module is the only one
//! that names `ratatui::style::Color`; the active [`Theme`] turns a token
//! into a style for the detected colour depth.

pub mod ansi16;
pub mod builtin;

use ratatui::style::{Color, Modifier, Style};
use serde::Deserialize;

/// Semantic style token. Closed: every theme defines every token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Token {
    Surface,
    SurfaceRaised,
    Text,
    TextMuted,
    TextDim,
    Accent,
    Selection,
    Border,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "defined by every theme; first drawn by the screen batches")
    )]
    BorderFocus,
    KeyHint,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "defined by every theme; first drawn by the screen batches")
    )]
    VerdictMalicious,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "defined by every theme; first drawn by the screen batches")
    )]
    VerdictSuspicious,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "defined by every theme; first drawn by the screen batches")
    )]
    VerdictClean,
    Warning,
    Error,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "defined by every theme; first drawn by the screen batches")
    )]
    Success,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "defined by every theme; first drawn by the screen batches")
    )]
    Progress,
    Escape,
    BadgeRoot,
    Badge,
}

#[cfg(test)]
impl Token {
    /// Every token, in declaration order.
    pub(crate) const ALL: [Self; 20] = [
        Self::Surface,
        Self::SurfaceRaised,
        Self::Text,
        Self::TextMuted,
        Self::TextDim,
        Self::Accent,
        Self::Selection,
        Self::Border,
        Self::BorderFocus,
        Self::KeyHint,
        Self::VerdictMalicious,
        Self::VerdictSuspicious,
        Self::VerdictClean,
        Self::Warning,
        Self::Error,
        Self::Success,
        Self::Progress,
        Self::Escape,
        Self::BadgeRoot,
        Self::Badge,
    ];

    /// The token's name as written in the plan and in style snapshots.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Surface => "surface",
            Self::SurfaceRaised => "surface_raised",
            Self::Text => "text",
            Self::TextMuted => "text_muted",
            Self::TextDim => "text_dim",
            Self::Accent => "accent",
            Self::Selection => "selection",
            Self::Border => "border",
            Self::BorderFocus => "border_focus",
            Self::KeyHint => "key_hint",
            Self::VerdictMalicious => "verdict_malicious",
            Self::VerdictSuspicious => "verdict_suspicious",
            Self::VerdictClean => "verdict_clean",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Success => "success",
            Self::Progress => "progress",
            Self::Escape => "escape",
            Self::BadgeRoot => "badge_root",
            Self::Badge => "badge",
        }
    }
}

#[cfg(test)]
impl Token {
    /// Minimum contrast of the token's glyphs against the background they are
    /// drawn on (plan 6.9): AA (4.5:1) for text; 3:1 for borders and other
    /// non-text marks and for the short bold pink labels (`error`,
    /// `verdict_malicious`, `badge_root`). `None` for the backgrounds and for
    /// `text_dim` (disabled items and decoration, exempt like inactive
    /// controls in WCAG).
    pub(crate) const fn contrast_target(self) -> Option<f64> {
        match self {
            Self::Surface | Self::SurfaceRaised | Self::TextDim => None,
            Self::Border | Self::BorderFocus | Self::Error | Self::VerdictMalicious | Self::BadgeRoot => Some(3.0),
            Self::Text
            | Self::TextMuted
            | Self::Accent
            | Self::Selection
            | Self::KeyHint
            | Self::VerdictSuspicious
            | Self::VerdictClean
            | Self::Warning
            | Self::Success
            | Self::Progress
            | Self::Escape
            | Self::Badge => Some(4.5),
        }
    }
}

impl Token {
    /// Background tokens: painted only where the theme paints backgrounds.
    const fn is_background(self) -> bool {
        matches!(self, Self::Surface | Self::SurfaceRaised)
    }
}

/// An sRGB colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct Rgb(pub(crate) u8, pub(crate) u8, pub(crate) u8);

/// Text attributes of a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(default)]
#[expect(clippy::struct_excessive_bools, reason = "one flag per terminal attribute")]
pub struct Attrs {
    pub(crate) bold: bool,
    pub(crate) dim: bool,
    pub(crate) reversed: bool,
    pub(crate) underlined: bool,
}

impl Attrs {
    pub(crate) const NONE: Self = Self {
        bold: false,
        dim: false,
        reversed: false,
        underlined: false,
    };
    pub(crate) const BOLD: Self = Self {
        bold: true,
        ..Self::NONE
    };
    pub(crate) const DIM: Self = Self {
        dim: true,
        ..Self::NONE
    };
    pub(crate) const REVERSED: Self = Self {
        reversed: true,
        ..Self::NONE
    };
    pub(crate) const UNDERLINED: Self = Self {
        underlined: true,
        ..Self::NONE
    };
    pub(crate) const BOLD_REVERSED: Self = Self {
        bold: true,
        reversed: true,
        ..Self::NONE
    };

    fn modifier(self) -> Modifier {
        let mut m = Modifier::empty();
        if self.bold {
            m |= Modifier::BOLD;
        }
        if self.dim {
            m |= Modifier::DIM;
        }
        if self.reversed {
            m |= Modifier::REVERSED;
        }
        if self.underlined {
            m |= Modifier::UNDERLINED;
        }
        m
    }
}

/// One token of a colour theme: truecolour values, hand-picked 256-colour
/// indices, and attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct TokenSpec {
    pub(crate) fg: Option<Rgb>,
    pub(crate) bg: Option<Rgb>,
    pub(crate) fg256: Option<u8>,
    pub(crate) bg256: Option<u8>,
    #[serde(default)]
    pub(crate) attrs: Attrs,
}

impl TokenSpec {
    /// Foreground only.
    pub(crate) const fn fg(rgb: Rgb, idx: u8, attrs: Attrs) -> Self {
        Self {
            fg: Some(rgb),
            bg: None,
            fg256: Some(idx),
            bg256: None,
            attrs,
        }
    }

    /// Background only.
    pub(crate) const fn bg(rgb: Rgb, idx: u8) -> Self {
        Self {
            fg: None,
            bg: Some(rgb),
            fg256: None,
            bg256: Some(idx),
            attrs: Attrs::NONE,
        }
    }

    /// Foreground on background.
    pub(crate) const fn pair(fg: (Rgb, u8), bg: (Rgb, u8), attrs: Attrs) -> Self {
        Self {
            fg: Some(fg.0),
            bg: Some(bg.0),
            fg256: Some(fg.1),
            bg256: Some(bg.1),
            attrs,
        }
    }

    /// Attributes only (the `plain` theme).
    pub(crate) const fn attrs(attrs: Attrs) -> Self {
        Self {
            fg: None,
            bg: None,
            fg256: None,
            bg256: None,
            attrs,
        }
    }
}

/// A theme as data: one field per token, so a missing token is a compile
/// error. Derives `Deserialize` for later user theme files (plan L5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct ThemeSpec {
    pub(crate) surface: TokenSpec,
    pub(crate) surface_raised: TokenSpec,
    pub(crate) text: TokenSpec,
    pub(crate) text_muted: TokenSpec,
    pub(crate) text_dim: TokenSpec,
    pub(crate) accent: TokenSpec,
    pub(crate) selection: TokenSpec,
    pub(crate) border: TokenSpec,
    pub(crate) border_focus: TokenSpec,
    pub(crate) key_hint: TokenSpec,
    pub(crate) verdict_malicious: TokenSpec,
    pub(crate) verdict_suspicious: TokenSpec,
    pub(crate) verdict_clean: TokenSpec,
    pub(crate) warning: TokenSpec,
    pub(crate) error: TokenSpec,
    pub(crate) success: TokenSpec,
    pub(crate) progress: TokenSpec,
    pub(crate) escape: TokenSpec,
    pub(crate) badge_root: TokenSpec,
    pub(crate) badge: TokenSpec,
}

impl ThemeSpec {
    pub(crate) const fn get(&self, token: Token) -> &TokenSpec {
        match token {
            Token::Surface => &self.surface,
            Token::SurfaceRaised => &self.surface_raised,
            Token::Text => &self.text,
            Token::TextMuted => &self.text_muted,
            Token::TextDim => &self.text_dim,
            Token::Accent => &self.accent,
            Token::Selection => &self.selection,
            Token::Border => &self.border,
            Token::BorderFocus => &self.border_focus,
            Token::KeyHint => &self.key_hint,
            Token::VerdictMalicious => &self.verdict_malicious,
            Token::VerdictSuspicious => &self.verdict_suspicious,
            Token::VerdictClean => &self.verdict_clean,
            Token::Warning => &self.warning,
            Token::Error => &self.error,
            Token::Success => &self.success,
            Token::Progress => &self.progress,
            Token::Escape => &self.escape,
            Token::BadgeRoot => &self.badge_root,
            Token::Badge => &self.badge,
        }
    }
}

/// Name of a built-in theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeName {
    Sublime,
    Light,
    Plain,
}

impl ThemeName {
    pub(crate) const DEFAULT: Self = Self::Sublime;
    pub(crate) const ALL: [Self; 3] = [Self::Sublime, Self::Light, Self::Plain];
    /// The valid names as shown in the unknown-theme note (never translated).
    pub(crate) const CHOICES: &'static str = "sublime, light, plain";

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Sublime => "sublime",
            Self::Light => "light",
            Self::Plain => "plain",
        }
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.as_str() == name)
    }

    /// The theme data.
    const fn spec(self) -> &'static ThemeSpec {
        match self {
            Self::Sublime => &builtin::sublime::THEME,
            Self::Light => &builtin::light::THEME,
            Self::Plain => &builtin::plain::THEME,
        }
    }
}

/// Colour depth of the terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorDepth {
    TrueColor,
    Ansi256,
    Ansi16,
}

#[cfg(test)]
impl ColorDepth {
    pub(crate) const ALL: [Self; 3] = [Self::TrueColor, Self::Ansi256, Self::Ansi16];
}

/// The `color_depth` preference of `tui.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DepthPref {
    #[default]
    Auto,
    Fixed(ColorDepth),
}

impl DepthPref {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "truecolor" => Some(Self::Fixed(ColorDepth::TrueColor)),
            "256" => Some(Self::Fixed(ColorDepth::Ansi256)),
            "16" => Some(Self::Fixed(ColorDepth::Ansi16)),
            _ => None,
        }
    }
}

/// Detect the colour depth (plan 6.9): `COLORTERM` `truecolor`/`24bit` or
/// `WT_SESSION` set: truecolour; `TERM` containing `256color`: 256; else 16.
/// A fixed preference wins.
pub fn detect_depth(pref: DepthPref, colorterm: Option<&str>, wt_session: bool, term: Option<&str>) -> ColorDepth {
    if let DepthPref::Fixed(depth) = pref {
        return depth;
    }
    let colorterm = colorterm.map(str::to_ascii_lowercase);
    if matches!(colorterm.as_deref(), Some("truecolor" | "24bit")) || wt_session {
        ColorDepth::TrueColor
    } else if term.is_some_and(|t| t.contains("256color")) {
        ColorDepth::Ansi256
    } else {
        ColorDepth::Ansi16
    }
}

/// Why the theme differs from what was asked for; shown in the status line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThemeNote {
    /// The requested name is not a built-in theme.
    Unknown(String),
}

/// Choose the theme (plan 6.9): `NO_COLOR` non-empty or `--no-color` forces
/// `plain`; then `--theme`; then `tui.json`; then `sublime`. An unknown name
/// falls back to `sublime` with a note.
pub fn select_theme(
    no_color_flag: bool,
    no_color_env: Option<&str>,
    flag: Option<&str>,
    prefs: Option<&str>,
) -> (ThemeName, Option<ThemeNote>) {
    if no_color_flag || no_color_env.is_some_and(|v| !v.is_empty()) {
        return (ThemeName::Plain, None);
    }
    flag.or(prefs).map_or((ThemeName::DEFAULT, None), |name| {
        ThemeName::parse(name).map_or_else(
            || (ThemeName::DEFAULT, Some(ThemeNote::Unknown(name.to_string()))),
            |theme| (theme, None),
        )
    })
}

/// The active theme at a colour depth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    name: ThemeName,
    depth: ColorDepth,
    transparent: bool,
}

impl Theme {
    pub(crate) const fn new(name: ThemeName, depth: ColorDepth, transparent: bool) -> Self {
        Self {
            name,
            depth,
            transparent,
        }
    }

    #[cfg(test)]
    pub(crate) const fn name(self) -> ThemeName {
        self.name
    }

    /// Whether backgrounds (`surface`, `surface_raised`) are painted: colour
    /// themes in truecolour and 256-colour mode, unless transparent.
    pub(crate) const fn paints_background(self) -> bool {
        !self.is_plain() && !self.transparent && !matches!(self.depth, ColorDepth::Ansi16)
    }

    /// Whether the theme uses any colour at all.
    pub(crate) const fn is_plain(self) -> bool {
        matches!(self.name, ThemeName::Plain)
    }

    /// The style of a token.
    pub(crate) fn style(self, token: Token) -> Style {
        if token.is_background() && !self.paints_background() {
            return Style::new();
        }
        let tok = self.name.spec().get(token);
        if self.is_plain() {
            // Attributes only, at every depth.
            return Style::new().add_modifier(tok.attrs.modifier());
        }
        match self.depth {
            ColorDepth::Ansi16 => ansi16::style(token),
            ColorDepth::TrueColor => {
                let mut style = Style::new().add_modifier(tok.attrs.modifier());
                if let Some(Rgb(r, g, b)) = tok.fg {
                    style = style.fg(Color::Rgb(r, g, b));
                }
                if let Some(Rgb(r, g, b)) = tok.bg {
                    style = style.bg(Color::Rgb(r, g, b));
                }
                style
            }
            ColorDepth::Ansi256 => {
                let mut style = Style::new().add_modifier(tok.attrs.modifier());
                if let Some(idx) = tok.fg256 {
                    style = style.fg(Color::Indexed(idx));
                }
                if let Some(idx) = tok.bg256 {
                    style = style.bg(Color::Indexed(idx));
                }
                style
            }
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Every theme at every depth, transparent or not.
    pub fn all_themes() -> Vec<Theme> {
        let mut out = Vec::new();
        for name in ThemeName::ALL {
            for depth in ColorDepth::ALL {
                out.push(Theme::new(name, depth, false));
            }
        }
        out
    }

    /// Whether a style carries any colour.
    pub fn has_colour(style: Style) -> bool {
        let coloured = |c: Option<Color>| c.is_some_and(|c| c != Color::Reset);
        coloured(style.fg) || coloured(style.bg) || coloured(style.underline_color)
    }

    #[test]
    fn every_theme_defines_every_token_at_every_depth() {
        for token in Token::ALL {
            let tok = ThemeName::Plain.spec().get(token);
            assert!(tok.fg.is_none() && tok.bg.is_none() && tok.fg256.is_none() && tok.bg256.is_none());
        }
        for name in [ThemeName::Sublime, ThemeName::Light] {
            let spec = name.spec();
            for token in Token::ALL {
                let tok = spec.get(token);
                let foreground = tok.fg.is_some();
                let background = tok.bg.is_some();
                assert!(foreground || background, "{name:?} {token:?} has no colour");
                assert_eq!(foreground, tok.fg256.is_some(), "{name:?} {token:?} fg 256 missing");
                assert_eq!(background, tok.bg256.is_some(), "{name:?} {token:?} bg 256 missing");
            }
        }
        for theme in all_themes() {
            for token in Token::ALL {
                let style = theme.style(token);
                if theme.is_plain() {
                    assert!(!has_colour(style), "{theme:?} {token:?}");
                }
                if theme.name == ThemeName::Plain || token.is_background() {
                    continue;
                }
                // Every foreground token is visible: a colour or an attribute.
                assert!(
                    style.fg.is_some() || style.bg.is_some() || !style.add_modifier.is_empty(),
                    "{theme:?} {token:?} renders as nothing"
                );
            }
        }
        // Names are unique and snake_case.
        let mut names: Vec<&str> = Token::ALL.iter().map(|t| t.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Token::ALL.len());
    }

    #[test]
    fn theme_choices_list_every_theme() {
        let names: Vec<&str> = ThemeName::ALL.iter().map(|t| t.as_str()).collect();
        assert_eq!(ThemeName::CHOICES, names.join(", "));
    }

    #[test]
    fn sublime_is_the_default_theme() {
        assert_eq!(ThemeName::DEFAULT, ThemeName::Sublime);
        assert_eq!(select_theme(false, None, None, None), (ThemeName::Sublime, None));
        let theme = Theme::new(ThemeName::Sublime, ColorDepth::TrueColor, false);
        assert_eq!(theme.style(Token::Surface).bg, Some(Color::Rgb(0x27, 0x28, 0x22)));
        assert_eq!(theme.style(Token::Text).fg, Some(Color::Rgb(0xF8, 0xF8, 0xF2)));
    }

    #[test]
    fn unknown_theme_falls_back_to_sublime_with_message() {
        assert_eq!(
            select_theme(false, None, Some("nope"), None),
            (ThemeName::Sublime, Some(ThemeNote::Unknown("nope".into())))
        );
        assert_eq!(
            select_theme(false, None, None, Some("\u{1b}[31mx")),
            (ThemeName::Sublime, Some(ThemeNote::Unknown("\u{1b}[31mx".into())))
        );
        assert_eq!(
            select_theme(false, None, Some("light"), Some("nope")),
            (ThemeName::Light, None)
        );
        assert_eq!(select_theme(false, None, None, Some("plain")), (ThemeName::Plain, None));
    }

    #[test]
    fn no_color_forces_plain_over_flag_and_prefs() {
        assert_eq!(
            select_theme(true, None, Some("light"), Some("sublime")).0,
            ThemeName::Plain
        );
        assert_eq!(
            select_theme(false, Some("1"), Some("light"), Some("light")).0,
            ThemeName::Plain
        );
        assert_eq!(
            select_theme(false, Some("1"), Some("nope"), None),
            (ThemeName::Plain, None)
        );
        // An empty NO_COLOR does not count (no-color.org).
        assert_eq!(select_theme(false, Some(""), Some("light"), None).0, ThemeName::Light);
    }

    type DepthRow<'a> = (DepthPref, Option<&'a str>, bool, Option<&'a str>, ColorDepth);

    #[test]
    fn colour_depth_detection_from_environment() {
        use ColorDepth::{Ansi16, Ansi256, TrueColor};
        let auto = DepthPref::Auto;
        let table: [DepthRow<'_>; 12] = [
            (auto, Some("truecolor"), false, Some("xterm-256color"), TrueColor),
            (auto, Some("24bit"), false, Some("xterm"), TrueColor),
            (auto, Some("TrueColor"), false, None, TrueColor),
            (auto, None, true, None, TrueColor),
            (auto, None, false, Some("xterm-256color"), Ansi256),
            (auto, None, false, Some("screen-256color"), Ansi256),
            (auto, Some("yes"), false, Some("tmux-256color"), Ansi256),
            (auto, None, false, Some("xterm"), Ansi16),
            (auto, None, false, Some("linux"), Ansi16),
            (auto, None, false, None, Ansi16),
            (
                DepthPref::Fixed(TrueColor),
                None,
                false,
                Some("screen-256color"),
                TrueColor,
            ),
            (DepthPref::Fixed(Ansi16), Some("truecolor"), true, None, Ansi16),
        ];
        for (pref, colorterm, wt, term, want) in table {
            assert_eq!(
                detect_depth(pref, colorterm, wt, term),
                want,
                "{pref:?} {colorterm:?} {wt} {term:?}"
            );
        }
        assert_eq!(DepthPref::parse("256"), Some(DepthPref::Fixed(Ansi256)));
        assert_eq!(DepthPref::parse("truecolor"), Some(DepthPref::Fixed(TrueColor)));
        assert_eq!(DepthPref::parse("16"), Some(DepthPref::Fixed(Ansi16)));
        assert_eq!(DepthPref::parse("auto"), Some(DepthPref::Auto));
        assert_eq!(DepthPref::parse("24"), None);
    }

    #[test]
    fn background_painted_only_in_truecolour_and_256_unless_transparent() {
        for name in ThemeName::ALL {
            for depth in ColorDepth::ALL {
                for transparent in [false, true] {
                    let theme = Theme::new(name, depth, transparent);
                    let painted = theme.style(Token::Surface).bg.is_some();
                    let raised = theme.style(Token::SurfaceRaised).bg.is_some();
                    let want = name != ThemeName::Plain && depth != ColorDepth::Ansi16 && !transparent;
                    assert_eq!(painted, want, "{theme:?}");
                    assert_eq!(raised, want, "{theme:?}");
                    assert_eq!(theme.paints_background(), want);
                }
            }
        }
        assert_eq!(
            Theme::new(ThemeName::Sublime, ColorDepth::Ansi256, false)
                .style(Token::Surface)
                .bg,
            Some(Color::Indexed(235))
        );
    }

    /// WCAG 2.x relative luminance of an sRGB colour.
    pub fn luminance(Rgb(r, g, b): Rgb) -> f64 {
        let lin = |c: u8| {
            let c = f64::from(c) / 255.0;
            if c <= 0.039_28 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        0.0722f64.mul_add(lin(b), 0.2126f64.mul_add(lin(r), 0.7152 * lin(g)))
    }

    pub fn contrast(a: Rgb, b: Rgb) -> f64 {
        let (la, lb) = (luminance(a), luminance(b));
        let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
        (hi + 0.05) / (lo + 0.05)
    }

    /// RGB of a cell colour: truecolour as is, a 256-colour index through the
    /// xterm palette; `None` for the terminal's own colours.
    pub fn rgb_of(colour: Color) -> Option<Rgb> {
        match colour {
            Color::Rgb(r, g, b) => Some(Rgb(r, g, b)),
            Color::Indexed(i) if i >= 16 => Some(xterm256(i)),
            _ => None,
        }
    }

    /// RGB of an xterm 256-colour index (16 to 255).
    pub fn xterm256(idx: u8) -> Rgb {
        if idx >= 232 {
            let v = 8 + (idx - 232) * 10;
            return Rgb(v, v, v);
        }
        let i = idx - 16;
        let level = |n: u8| if n == 0 { 0 } else { 55 + n * 40 };
        Rgb(level(i / 36), level((i / 6) % 6), level(i % 6))
    }

    /// Every token that the shell does not draw yet still meets its target
    /// on `surface`, where the screen batches will draw it; the tokens the
    /// shell draws are measured on what they are drawn on by
    /// `render_tests::text_tokens_meet_contrast_targets`.
    #[test]
    fn every_token_meets_its_target_on_surface() {
        for name in [ThemeName::Sublime, ThemeName::Light] {
            let spec = name.spec();
            for token in Token::ALL {
                let (Some(target), Some(fg), Some(fg256)) =
                    (token.contrast_target(), spec.get(token).fg, spec.get(token).fg256)
                else {
                    continue;
                };
                let bg = spec.get(token).bg.or(spec.surface.bg).unwrap();
                let bg256 = spec.get(token).bg256.or(spec.surface.bg256).unwrap();
                let ratio = contrast(fg, bg);
                assert!(ratio >= target, "{name:?} {token:?} truecolour {ratio:.2}");
                let ratio = contrast(xterm256(fg256), xterm256(bg256));
                assert!(ratio >= target, "{name:?} {token:?} 256 {ratio:.2}");
            }
        }
        // Spot values recorded in the plan.
        let sublime = &builtin::sublime::THEME;
        let ratio = contrast(sublime.text.fg.unwrap(), sublime.surface.bg.unwrap());
        assert!((ratio - 13.94).abs() < 0.05, "{ratio}");
        assert_eq!(xterm256(235), Rgb(0x26, 0x26, 0x26));
        assert_eq!(xterm256(197), Rgb(0xff, 0x00, 0x5f));
    }

    #[test]
    fn verdict_colours_distinct_in_every_depth() {
        let verdicts = [Token::VerdictMalicious, Token::VerdictSuspicious, Token::VerdictClean];
        for name in [ThemeName::Sublime, ThemeName::Light] {
            for depth in ColorDepth::ALL {
                let theme = Theme::new(name, depth, false);
                let fg = |t: Token| theme.style(t).fg;
                for (i, a) in verdicts.iter().enumerate() {
                    assert_ne!(fg(*a), fg(Token::Text), "{theme:?} {a:?} equals text");
                    for b in verdicts.iter().skip(i + 1) {
                        assert_ne!(fg(*a), fg(*b), "{theme:?} {a:?} = {b:?}");
                    }
                }
            }
        }
        // `plain` carries verdicts by words and attributes only.
        let plain = Theme::new(ThemeName::Plain, ColorDepth::TrueColor, false);
        assert!(verdicts.iter().all(|t| !has_colour(plain.style(*t))));
    }
}
