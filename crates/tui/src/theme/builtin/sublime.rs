//! `sublime`: the default look of Sublime Text, the Monokai palette.

use crate::theme::{Attrs, Rgb, ThemeSpec, TokenSpec};

const BACKGROUND: (Rgb, u8) = (Rgb(0x27, 0x28, 0x22), 235);
const FOREGROUND: (Rgb, u8) = (Rgb(0xF8, 0xF8, 0xF2), 255);
const PINK: (Rgb, u8) = (Rgb(0xF9, 0x26, 0x72), 197);
const ORANGE: (Rgb, u8) = (Rgb(0xFD, 0x97, 0x1F), 208);
const CYAN: (Rgb, u8) = (Rgb(0x66, 0xD9, 0xEF), 81);
const COMMENT: (Rgb, u8) = (Rgb(0x75, 0x71, 0x5E), 242);

/// The `sublime` theme.
pub const THEME: ThemeSpec = ThemeSpec {
    surface: TokenSpec::bg(BACKGROUND.0, BACKGROUND.1),
    surface_raised: TokenSpec::bg(Rgb(0x3E, 0x3D, 0x32), 237),
    text: TokenSpec::fg(FOREGROUND.0, FOREGROUND.1, Attrs::NONE),
    // Derived, not in the canonical palette: the comment grey fails AA. Light
    // enough for AA on `surface_raised` as well (footer labels, header path).
    text_muted: TokenSpec::fg(Rgb(0xB3, 0xAD, 0x93), 144, Attrs::NONE),
    text_dim: TokenSpec::fg(COMMENT.0, COMMENT.1, Attrs::NONE),
    accent: TokenSpec::fg(CYAN.0, CYAN.1, Attrs::NONE),
    selection: TokenSpec::pair(FOREGROUND, (Rgb(0x49, 0x48, 0x3E), 238), Attrs::BOLD),
    // The comment grey; index 244 instead of 242 so that the 256-colour
    // border keeps 3:1 on `surface`.
    border: TokenSpec::fg(COMMENT.0, 244, Attrs::NONE),
    border_focus: TokenSpec::fg(CYAN.0, CYAN.1, Attrs::NONE),
    key_hint: TokenSpec::fg(CYAN.0, CYAN.1, Attrs::BOLD),
    verdict_malicious: TokenSpec::fg(PINK.0, PINK.1, Attrs::BOLD),
    verdict_suspicious: TokenSpec::fg(ORANGE.0, ORANGE.1, Attrs::BOLD),
    verdict_clean: TokenSpec::fg(Rgb(0xA6, 0xE2, 0x2E), 148, Attrs::NONE),
    warning: TokenSpec::fg(Rgb(0xE6, 0xDB, 0x74), 186, Attrs::NONE),
    error: TokenSpec::fg(PINK.0, PINK.1, Attrs::BOLD),
    success: TokenSpec::fg(Rgb(0xA6, 0xE2, 0x2E), 148, Attrs::NONE),
    progress: TokenSpec::fg(Rgb(0xAE, 0x81, 0xFF), 141, Attrs::NONE),
    escape: TokenSpec::pair(BACKGROUND, ORANGE, Attrs::NONE),
    badge_root: TokenSpec::pair(BACKGROUND, PINK, Attrs::BOLD),
    badge: TokenSpec::pair(BACKGROUND, CYAN, Attrs::NONE),
    badge_read_only: TokenSpec::pair(BACKGROUND, (Rgb(0xE6, 0xDB, 0x74), 186), Attrs::BOLD),
};
