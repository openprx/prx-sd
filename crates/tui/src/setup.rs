//! Start-up decisions from the environment, the flags and `tui.json`:
//! refusal, locale, theme, colour depth and ASCII mode.

use crate::i18n::locale::{LocaleInputs, negotiate};
use crate::i18n::{Locale, Msg, msg};
use crate::prefs::{self, Prefs, PrefsError, PrefsProblem};
use crate::sanitize::SafeText;
use crate::theme::{Theme, ThemeName, ThemeNote, detect_depth, select_theme};
use crate::{TuiOptions, cli_commands};

/// The environment variables the TUI reads, captured once.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Env {
    pub(crate) no_color: Option<String>,
    pub(crate) colorterm: Option<String>,
    pub(crate) wt_session: bool,
    pub(crate) term: Option<String>,
    pub(crate) lc_all: Option<String>,
    pub(crate) lc_messages: Option<String>,
    pub(crate) lc_ctype: Option<String>,
    pub(crate) lang: Option<String>,
}

impl Env {
    /// Read the process environment. Values that are not Unicode count as
    /// absent.
    pub(crate) fn from_process() -> Self {
        let var = |name: &str| std::env::var(name).ok();
        Self {
            no_color: var("NO_COLOR"),
            colorterm: var("COLORTERM"),
            wt_session: std::env::var_os("WT_SESSION").is_some(),
            term: var("TERM"),
            lc_all: var("LC_ALL"),
            lc_messages: var("LC_MESSAGES"),
            lc_ctype: var("LC_CTYPE"),
            lang: var("LANG"),
        }
    }

    /// Whether the character set is UTF-8: the first non-empty of `LC_ALL`,
    /// `LC_CTYPE`, `LANG` names UTF-8, or none is set.
    pub(crate) fn is_utf8(&self) -> bool {
        [&self.lc_all, &self.lc_ctype, &self.lang]
            .into_iter()
            .flatten()
            .find(|v| !v.is_empty())
            .is_none_or(|v| {
                let v = v.to_ascii_lowercase();
                v.contains("utf-8") || v.contains("utf8")
            })
    }
}

/// Why the TUI does not start (plan 6.5, T7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Standard input or output is not a terminal.
    NoTerminal,
    /// `TERM=dumb`.
    DumbTerminal,
    /// The terminal's settings cannot be read, so raw mode cannot be set.
    Unusable,
}

impl Refusal {
    pub(crate) fn msg(self) -> Msg {
        let command = SafeText::new(cli_commands::TUI);
        let commands = SafeText::new(cli_commands::LINE_COMMANDS);
        match self {
            Self::NoTerminal => msg::common_refusal_no_terminal(&command, &commands),
            Self::DumbTerminal => msg::common_refusal_dumb_terminal(&command, &commands),
            Self::Unusable => msg::common_refusal_unusable_terminal(&command, &commands),
        }
    }
}

/// Decide whether to refuse to start. `usable` probes the terminal and is
/// called only when standard input and output are terminals and `TERM` is
/// not `dumb`.
pub fn refusal(env: &Env, stdin_tty: bool, stdout_tty: bool, usable: impl FnOnce() -> bool) -> Option<Refusal> {
    if !stdin_tty || !stdout_tty {
        Some(Refusal::NoTerminal)
    } else if env.term.as_deref() == Some("dumb") {
        Some(Refusal::DumbTerminal)
    } else if !usable() {
        Some(Refusal::Unusable)
    } else {
        None
    }
}

/// The resolved start-up configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setup {
    pub(crate) locale: Locale,
    pub(crate) theme: Theme,
    pub(crate) ascii: bool,
    /// Status-line notes: unknown theme or language, ignored `tui.json`.
    pub(crate) notes: Vec<Msg>,
    /// `NO_COLOR` or `--no-color` forces the `plain` theme; the Status
    /// screen says so for as long as it holds.
    pub(crate) colour_locked: bool,
}

/// The status-line note for an unknown theme name: the name as given
/// (sanitised), the theme used instead and the valid names.
pub fn theme_unknown_note(name: &SafeText) -> Msg {
    msg::common_theme_unknown(
        name,
        &SafeText::new(ThemeName::DEFAULT.as_str()),
        &SafeText::new(ThemeName::CHOICES),
    )
}

/// The status-line note for an unknown language tag: the tag as given
/// (sanitised) and the shipped languages.
pub fn lang_unknown_note(tag: &SafeText) -> Msg {
    msg::common_lang_unknown(tag, &SafeText::new(Locale::SHIPPED_TAGS))
}

/// The status-line note for an ignored `tui.json`.
pub fn prefs_note(err: &PrefsError) -> Msg {
    let path = SafeText::from_path(&err.path);
    match &err.problem {
        PrefsProblem::Symlink => msg::common_prefs_symlink(&path),
        PrefsProblem::NotRegular => msg::common_prefs_not_regular(&path),
        PrefsProblem::TooLarge => msg::common_prefs_too_large(&path, prefs::MAX_LEN / 1024),
        PrefsProblem::Unreadable => msg::common_prefs_unreadable(&path),
        PrefsProblem::Json {
            eof: true,
            line,
            column,
        } => msg::common_prefs_json_eof(*line, *column, &path),
        PrefsProblem::Json {
            eof: false,
            line,
            column,
        } => msg::common_prefs_json_invalid(*line, *column, &path),
        PrefsProblem::Value(key) => msg::common_prefs_bad_value(&SafeText::new(key), &path),
    }
}

/// Resolve locale, theme and symbols.
pub fn resolve(
    opts: &TuiOptions,
    env: &Env,
    os_locale: Option<&str>,
    prefs: &Prefs,
    prefs_error: Option<&PrefsError>,
) -> Setup {
    let mut notes = Vec::new();
    if let Some(err) = prefs_error {
        notes.push(prefs_note(err));
    }
    let (locale, unknown_lang) = negotiate(&LocaleInputs {
        flag: opts.lang.as_deref(),
        prefs: prefs.lang.as_deref(),
        lc_all: env.lc_all.as_deref(),
        lc_messages: env.lc_messages.as_deref(),
        lang: env.lang.as_deref(),
        os: os_locale,
    });
    if let Some(tag) = unknown_lang {
        notes.push(lang_unknown_note(&SafeText::new(tag)));
    }
    let (name, note) = select_theme(
        opts.no_color,
        env.no_color.as_deref(),
        opts.theme.as_deref(),
        prefs.theme.as_deref(),
    );
    if let Some(ThemeNote::Unknown(name)) = note {
        tracing::warn!(theme = %name.escape_debug(), "unknown theme; using the default");
        notes.push(theme_unknown_note(&SafeText::new(&name)));
    }
    let depth = detect_depth(
        prefs.color_depth,
        env.colorterm.as_deref(),
        env.wt_session,
        env.term.as_deref(),
    );
    Setup {
        locale,
        theme: Theme::new(name, depth, prefs.transparent_background),
        ascii: opts.ascii || !env.is_utf8(),
        notes,
        colour_locked: opts.no_color || env.no_color.as_deref().is_some_and(|v| !v.is_empty()),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::theme::{ColorDepth, DepthPref, ThemeName};

    fn opts() -> TuiOptions {
        TuiOptions::new(PathBuf::from("/d"))
    }

    #[test]
    fn refusal_without_terminal_or_with_dumb_term() {
        let env = Env::default();
        let never = || -> bool { panic!("the terminal is probed only after the other checks") };
        assert_eq!(refusal(&env, false, true, never), Some(Refusal::NoTerminal));
        assert_eq!(refusal(&env, true, false, never), Some(Refusal::NoTerminal));
        assert_eq!(refusal(&env, true, true, || true), None);
        assert_eq!(refusal(&env, true, true, || false), Some(Refusal::Unusable));
        let dumb = Env {
            term: Some("dumb".into()),
            ..Env::default()
        };
        assert_eq!(refusal(&dumb, true, true, never), Some(Refusal::DumbTerminal));
        assert_eq!(refusal(&dumb, false, false, never), Some(Refusal::NoTerminal));
        // The refusal text, in English and Chinese, names the CLI commands.
        let catalog = crate::i18n::Catalog::new();
        let en = catalog.plain(Locale::En, &Refusal::NoTerminal.msg());
        assert!(en.contains("interactive terminal") && en.contains("sd status"), "{en}");
        let zh = catalog.plain(Locale::ZhCn, &Refusal::DumbTerminal.msg());
        assert!(zh.contains("TERM=dumb") && zh.contains("sd quarantine list"), "{zh}");
        assert!(zh.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)), "{zh}");
        let en = catalog.plain(Locale::En, &Refusal::Unusable.msg());
        assert!(en.contains("sd tui") && en.contains("sd status"), "{en}");
    }

    #[test]
    fn resolve_applies_flags_prefs_and_environment() {
        let env = Env {
            colorterm: Some("truecolor".into()),
            lang: Some("zh_CN.UTF-8".into()),
            ..Env::default()
        };
        let setup = resolve(&opts(), &env, None, &Prefs::default(), None);
        assert_eq!(setup.locale, Locale::ZhCn);
        assert_eq!(
            setup.theme,
            Theme::new(ThemeName::Sublime, ColorDepth::TrueColor, false)
        );
        assert!(!setup.ascii);
        assert_eq!(setup.notes.len(), 0);

        let mut o = opts();
        o.theme = Some("nope".into());
        o.lang = Some("xx-!!".into());
        o.ascii = true;
        let prefs = Prefs {
            transparent_background: true,
            color_depth: DepthPref::Fixed(ColorDepth::Ansi256),
            ..Prefs::default()
        };
        let err = PrefsError {
            path: PathBuf::from("/d/tui.json"),
            problem: PrefsProblem::Value("theme"),
        };
        let setup = resolve(&o, &env, None, &prefs, Some(&err));
        assert_eq!(setup.locale, Locale::En);
        assert_eq!(setup.theme, Theme::new(ThemeName::Sublime, ColorDepth::Ansi256, true));
        assert!(setup.ascii);
        assert_eq!(setup.notes.len(), 3);

        // NO_COLOR forces plain over --theme and tui.json.
        let mut o = opts();
        o.theme = Some("light".into());
        let no_color = Env {
            no_color: Some("1".into()),
            ..env.clone()
        };
        let prefs = Prefs {
            theme: Some("light".into()),
            ..Prefs::default()
        };
        assert_eq!(
            resolve(&o, &no_color, None, &prefs, None).theme.name(),
            ThemeName::Plain
        );
        o.no_color = true;
        assert_eq!(resolve(&o, &env, None, &prefs, None).theme.name(), ThemeName::Plain);

        // A non-UTF-8 locale selects ASCII; LC_ALL=C is English and ASCII.
        let c = Env {
            lc_all: Some("C".into()),
            lang: Some("zh_CN.UTF-8".into()),
            ..Env::default()
        };
        let setup = resolve(&opts(), &c, Some("zh-CN"), &Prefs::default(), None);
        assert_eq!(setup.locale, Locale::En);
        assert!(setup.ascii);
        // The OS locale is used when the environment says nothing.
        assert_eq!(
            resolve(&opts(), &Env::default(), Some("zh-Hans-CN"), &Prefs::default(), None).locale,
            Locale::ZhCn
        );
        assert!(Env::default().is_utf8());
    }
}
