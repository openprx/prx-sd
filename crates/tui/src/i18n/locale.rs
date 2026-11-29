//! Shipped locales and locale negotiation (plan section 6.10).

use unic_langid::LanguageIdentifier;

/// A locale with a catalogue in this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Locale {
    /// English, the source catalogue.
    En,
    /// Simplified Chinese.
    ZhCn,
    /// The generated pseudo-locale (tests and real-run checks).
    EnXa,
}

impl Locale {
    /// Every locale of the build, the pseudo-locale included.
    pub(crate) const ALL: [Self; 3] = [Self::En, Self::ZhCn, Self::EnXa];
    /// The tags of the shipped languages as shown in the unknown-language
    /// note (never translated; the pseudo-locale is not listed).
    pub(crate) const SHIPPED_TAGS: &'static str = "en, zh-CN";

    /// The BCP 47 tag, as used for the catalogue directory.
    pub(crate) const fn tag(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::ZhCn => "zh-CN",
            Self::EnXa => "en-XA",
        }
    }

    /// The language identifier for plural rules. The pseudo-locale uses the
    /// English rules.
    pub(crate) fn langid(self) -> LanguageIdentifier {
        let tag = match self {
            Self::En | Self::EnXa => "en",
            Self::ZhCn => "zh-CN",
        };
        tag.parse().unwrap_or_default()
    }
}

/// Map a locale string from a flag, `tui.json`, the environment or the OS to
/// a shipped locale. `None` means the string is not a usable tag.
///
/// `zh`, `zh-CN`, `zh-SG` and `zh-Hans*` select `zh-CN`; `zh-TW`, `zh-HK`,
/// `zh-MO` and `zh-Hant*` select `en` (the wrong script is worse than
/// English); `C` and `POSIX` mean `en`; any other parsable tag that is not
/// shipped selects `en`.
pub fn match_locale(raw: &str) -> Option<Locale> {
    // POSIX form: language[_territory][.codeset][@modifier].
    let base = raw.split(['.', '@']).next().unwrap_or_default().trim();
    if base.eq_ignore_ascii_case("C") || base.eq_ignore_ascii_case("POSIX") {
        return Some(Locale::En);
    }
    let id: LanguageIdentifier = base.replace('_', "-").parse().ok()?;
    let language = id.language.as_str();
    if language == "und" {
        return None;
    }
    if language == "en" {
        let pseudo = id.region.is_some_and(|r| r.as_str() == "XA");
        return Some(if pseudo { Locale::EnXa } else { Locale::En });
    }
    if language != "zh" {
        return Some(Locale::En);
    }
    if let Some(script) = id.script {
        return Some(if script.as_str() == "Hans" {
            Locale::ZhCn
        } else {
            Locale::En
        });
    }
    let traditional = id.region.is_some_and(|r| matches!(r.as_str(), "TW" | "HK" | "MO"));
    Some(if traditional { Locale::En } else { Locale::ZhCn })
}

/// Inputs of the locale choice, highest priority first.
#[derive(Debug, Clone, Default)]
pub struct LocaleInputs<'a> {
    /// `--lang`.
    pub(crate) flag: Option<&'a str>,
    /// `lang` in `tui.json`.
    pub(crate) prefs: Option<&'a str>,
    pub(crate) lc_all: Option<&'a str>,
    pub(crate) lc_messages: Option<&'a str>,
    pub(crate) lang: Option<&'a str>,
    /// The OS locale (`sys-locale`).
    pub(crate) os: Option<&'a str>,
}

/// Whether a locale string names English (or the POSIX default).
fn names_english(raw: &str) -> bool {
    let base = raw.split(['.', '@', '_', '-']).next().unwrap_or_default();
    ["en", "C", "POSIX"].iter().any(|e| base.eq_ignore_ascii_case(e))
}

/// Choose the locale: `--lang` > `tui.json` > first non-empty of `LC_ALL`,
/// `LC_MESSAGES`, `LANG` > the OS locale > `en`. An explicit choice
/// (`--lang`, `tui.json`) that has no catalogue of its own selects `en` and
/// is returned as the second value, for a status message.
pub fn negotiate<'a>(inputs: &LocaleInputs<'a>) -> (Locale, Option<&'a str>) {
    if let Some(explicit) = inputs.flag.or(inputs.prefs) {
        return match match_locale(explicit) {
            Some(locale) if locale != Locale::En || names_english(explicit) => (locale, None),
            _ => (Locale::En, Some(explicit)),
        };
    }
    let env = [inputs.lc_all, inputs.lc_messages, inputs.lang]
        .into_iter()
        .flatten()
        .find(|v| !v.is_empty());
    let chosen = env.or_else(|| inputs.os.filter(|v| !v.is_empty()));
    (chosen.and_then(match_locale).unwrap_or(Locale::En), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_tags_list_every_locale_but_the_pseudo_locale() {
        let tags: Vec<&str> = Locale::ALL
            .iter()
            .filter(|l| **l != Locale::EnXa)
            .map(|l| l.tag())
            .collect();
        assert_eq!(Locale::SHIPPED_TAGS, tags.join(", "));
    }

    #[test]
    fn locale_negotiation_order_and_fallback() {
        let base = LocaleInputs {
            flag: Some("zh-CN"),
            prefs: Some("en"),
            lc_all: Some("en_US.UTF-8"),
            lc_messages: Some("en_US.UTF-8"),
            lang: Some("en_US.UTF-8"),
            os: Some("en-US"),
        };
        // --lang over tui.json over LC_ALL over LC_MESSAGES over LANG over OS.
        assert_eq!(negotiate(&base).0, Locale::ZhCn);
        let prefs = LocaleInputs {
            flag: None,
            prefs: Some("zh"),
            ..base.clone()
        };
        assert_eq!(negotiate(&prefs).0, Locale::ZhCn);
        let lc_all = LocaleInputs {
            flag: None,
            prefs: None,
            lc_all: Some("zh_CN.UTF-8"),
            ..base.clone()
        };
        assert_eq!(negotiate(&lc_all).0, Locale::ZhCn);
        let lc_messages = LocaleInputs {
            lc_all: Some(""),
            lc_messages: Some("zh_CN.UTF-8"),
            ..lc_all.clone()
        };
        assert_eq!(negotiate(&lc_messages).0, Locale::ZhCn);
        let lang = LocaleInputs {
            lc_all: None,
            lc_messages: None,
            lang: Some("zh_CN.UTF-8"),
            ..lc_all.clone()
        };
        assert_eq!(negotiate(&lang).0, Locale::ZhCn);
        let os = LocaleInputs {
            lang: None,
            os: Some("zh-Hans-CN"),
            ..lang.clone()
        };
        assert_eq!(negotiate(&os).0, Locale::ZhCn);
        assert_eq!(negotiate(&LocaleInputs::default()), (Locale::En, None));
        // LC_ALL=C wins over a Chinese LANG.
        let c = LocaleInputs {
            lc_all: Some("C"),
            lang: Some("zh_CN.UTF-8"),
            ..LocaleInputs::default()
        };
        assert_eq!(negotiate(&c).0, Locale::En);

        let table: [(&str, Option<Locale>); 19] = [
            ("zh_CN.UTF-8", Some(Locale::ZhCn)),
            ("zh", Some(Locale::ZhCn)),
            ("zh-CN", Some(Locale::ZhCn)),
            ("zh-SG", Some(Locale::ZhCn)),
            ("zh-Hans", Some(Locale::ZhCn)),
            ("zh-Hans-HK", Some(Locale::ZhCn)),
            ("zh_SG.GB2312", Some(Locale::ZhCn)),
            ("zh-TW", Some(Locale::En)),
            ("zh-HK", Some(Locale::En)),
            ("zh-MO", Some(Locale::En)),
            ("zh-Hant", Some(Locale::En)),
            ("zh-Hant-CN", Some(Locale::En)),
            ("C", Some(Locale::En)),
            ("POSIX", Some(Locale::En)),
            ("C.UTF-8", Some(Locale::En)),
            ("fr_FR.UTF-8", Some(Locale::En)),
            ("en-XA", Some(Locale::EnXa)),
            ("en_GB.UTF-8@euro", Some(Locale::En)),
            ("!!", None),
        ];
        for (raw, want) in table {
            assert_eq!(match_locale(raw), want, "{raw}");
        }
        // An unknown explicit tag selects English and is reported.
        let unknown = LocaleInputs {
            flag: Some("\u{1b}[31m"),
            ..LocaleInputs::default()
        };
        assert_eq!(negotiate(&unknown), (Locale::En, Some("\u{1b}[31m")));
        // A valid explicit tag without a catalogue selects English, reported.
        let french = LocaleInputs {
            flag: Some("fr"),
            ..LocaleInputs::default()
        };
        assert_eq!(negotiate(&french), (Locale::En, Some("fr")));
        let english = LocaleInputs {
            flag: Some("en-GB"),
            ..LocaleInputs::default()
        };
        assert_eq!(negotiate(&english), (Locale::En, None));
        // A non-shipped locale from the environment selects English silently.
        let env_fr = LocaleInputs {
            lang: Some("fr_FR.UTF-8"),
            ..LocaleInputs::default()
        };
        assert_eq!(negotiate(&env_fr), (Locale::En, None));
    }
}
