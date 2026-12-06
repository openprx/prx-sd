//! The eight screens (plan 6.2) as navigation targets.

use crate::i18n::{Msg, msg};

/// A screen of the TUI, selected by its number key or `--screen <name>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Screen {
    #[default]
    Status,
    Scan,
    Quarantine,
    Protection,
    Signatures,
    Network,
    Settings,
    Logs,
}

impl Screen {
    /// Every screen, in key order (`1` to `8`).
    pub const ALL: [Self; 8] = [
        Self::Status,
        Self::Scan,
        Self::Quarantine,
        Self::Protection,
        Self::Signatures,
        Self::Network,
        Self::Settings,
        Self::Logs,
    ];

    /// The name accepted by `--screen`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Scan => "scan",
            Self::Quarantine => "quarantine",
            Self::Protection => "protection",
            Self::Signatures => "signatures",
            Self::Network => "network",
            Self::Settings => "settings",
            Self::Logs => "logs",
        }
    }

    /// The screen named `name` (as accepted by `--screen`, any case).
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.name().eq_ignore_ascii_case(name))
    }

    /// Position in `ALL`, 0 to 7.
    pub(crate) fn index(self) -> usize {
        Self::ALL.iter().position(|s| *s == self).unwrap_or_default()
    }

    /// The number key, `'1'` to `'8'`.
    pub(crate) fn key(self) -> char {
        u32::try_from(self.index() + 1)
            .ok()
            .and_then(|n| char::from_digit(n, 10))
            .unwrap_or('?')
    }

    /// The screen of a number key.
    #[cfg(test)]
    pub(crate) fn from_key(c: char) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.key() == c)
    }

    pub(crate) fn next(self) -> Self {
        Self::ALL.get(self.index() + 1).copied().unwrap_or(Self::Status)
    }

    pub(crate) fn previous(self) -> Self {
        self.index()
            .checked_sub(1)
            .and_then(|i| Self::ALL.get(i).copied())
            .unwrap_or(Self::Logs)
    }

    /// The screen's title.
    pub(crate) const fn title(self) -> Msg {
        match self {
            Self::Status => msg::common_screen_status(),
            Self::Scan => msg::common_screen_scan(),
            Self::Quarantine => msg::common_screen_quarantine(),
            Self::Protection => msg::common_screen_protection(),
            Self::Signatures => msg::common_screen_signatures(),
            Self::Network => msg::common_screen_network(),
            Self::Settings => msg::common_screen_settings(),
            Self::Logs => msg::common_screen_logs(),
        }
    }

    /// The screen's short title, for the compact tab row.
    pub(crate) const fn short_title(self) -> Msg {
        match self {
            Self::Status => msg::common_screen_status_short(),
            Self::Scan => msg::common_screen_scan_short(),
            Self::Quarantine => msg::common_screen_quarantine_short(),
            Self::Protection => msg::common_screen_protection_short(),
            Self::Signatures => msg::common_screen_signatures_short(),
            Self::Network => msg::common_screen_network_short(),
            Self::Settings => msg::common_screen_settings_short(),
            Self::Logs => msg::common_screen_logs_short(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_names_keys_and_order() {
        for (i, screen) in Screen::ALL.iter().enumerate() {
            assert_eq!(screen.index(), i);
            assert_eq!(Screen::from_key(screen.key()), Some(*screen));
            assert_eq!(Screen::from_name(screen.name()), Some(*screen));
            assert_eq!(screen.next().previous(), *screen);
        }
        assert_eq!(Screen::from_name("SCAN"), Some(Screen::Scan));
        assert_eq!(Screen::from_name("nope"), None);
        assert_eq!(Screen::from_key('0'), None);
    }
}
