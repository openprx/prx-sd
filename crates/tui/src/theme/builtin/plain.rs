//! `plain`: no colour, attributes only. What `NO_COLOR` selects.

use crate::theme::{Attrs, ThemeSpec, TokenSpec};

const NONE: TokenSpec = TokenSpec::attrs(Attrs::NONE);

/// The `plain` theme.
pub const THEME: ThemeSpec = ThemeSpec {
    surface: NONE,
    surface_raised: NONE,
    text: NONE,
    text_muted: NONE,
    text_dim: TokenSpec::attrs(Attrs::DIM),
    accent: TokenSpec::attrs(Attrs::UNDERLINED),
    selection: TokenSpec::attrs(Attrs::BOLD_REVERSED),
    border: NONE,
    border_focus: TokenSpec::attrs(Attrs::BOLD),
    key_hint: TokenSpec::attrs(Attrs::BOLD),
    verdict_malicious: TokenSpec::attrs(Attrs::BOLD_REVERSED),
    verdict_suspicious: TokenSpec::attrs(Attrs::BOLD),
    verdict_clean: NONE,
    warning: TokenSpec::attrs(Attrs::BOLD),
    error: TokenSpec::attrs(Attrs::BOLD),
    success: NONE,
    progress: TokenSpec::attrs(Attrs::REVERSED),
    escape: TokenSpec::attrs(Attrs::REVERSED),
    badge_root: TokenSpec::attrs(Attrs::BOLD_REVERSED),
    badge: TokenSpec::attrs(Attrs::REVERSED),
    badge_read_only: TokenSpec::attrs(Attrs::BOLD_REVERSED),
};
