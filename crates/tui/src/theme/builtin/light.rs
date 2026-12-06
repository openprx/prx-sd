//! `light`: a light theme of this crate (not a Monokai variant).

use crate::theme::{Attrs, Rgb, ThemeSpec, TokenSpec};

const WHITE: (Rgb, u8) = (Rgb(0xFF, 0xFF, 0xFF), 231);
const INK: (Rgb, u8) = (Rgb(0x38, 0x3A, 0x42), 237);
const GREY: (Rgb, u8) = (Rgb(0xA0, 0xA1, 0xA7), 247);
const BLUE: (Rgb, u8) = (Rgb(0x0E, 0x6B, 0xA8), 25);
const RED: (Rgb, u8) = (Rgb(0xC7, 0x25, 0x4E), 125);
const BROWN: (Rgb, u8) = (Rgb(0xA0, 0x4F, 0x00), 130);
const GREEN: (Rgb, u8) = (Rgb(0x2E, 0x7D, 0x32), 22);

/// The `light` theme.
pub const THEME: ThemeSpec = ThemeSpec {
    surface: TokenSpec::bg(WHITE.0, WHITE.1),
    surface_raised: TokenSpec::bg(Rgb(0xF5, 0xF5, 0xF5), 255),
    text: TokenSpec::fg(INK.0, INK.1, Attrs::NONE),
    text_muted: TokenSpec::fg(Rgb(0x69, 0x6C, 0x77), 242, Attrs::NONE),
    text_dim: TokenSpec::fg(GREY.0, GREY.1, Attrs::NONE),
    accent: TokenSpec::fg(BLUE.0, BLUE.1, Attrs::NONE),
    selection: TokenSpec::pair(INK, (Rgb(0xE5, 0xE5, 0xE6), 254), Attrs::BOLD),
    // Darker than the dim grey so that borders keep 3:1 on white.
    border: TokenSpec::fg(Rgb(0x8A, 0x8B, 0x91), 245, Attrs::NONE),
    border_focus: TokenSpec::fg(BLUE.0, BLUE.1, Attrs::NONE),
    key_hint: TokenSpec::fg(BLUE.0, BLUE.1, Attrs::BOLD),
    verdict_malicious: TokenSpec::fg(RED.0, RED.1, Attrs::BOLD),
    verdict_suspicious: TokenSpec::fg(BROWN.0, BROWN.1, Attrs::BOLD),
    verdict_clean: TokenSpec::fg(GREEN.0, GREEN.1, Attrs::NONE),
    warning: TokenSpec::fg(Rgb(0x7A, 0x60, 0x00), 94, Attrs::NONE),
    error: TokenSpec::fg(RED.0, RED.1, Attrs::BOLD),
    success: TokenSpec::fg(GREEN.0, GREEN.1, Attrs::NONE),
    progress: TokenSpec::fg(Rgb(0x6F, 0x42, 0xC1), 61, Attrs::NONE),
    escape: TokenSpec::pair(WHITE, BROWN, Attrs::NONE),
    badge_root: TokenSpec::pair(WHITE, RED, Attrs::BOLD),
    badge: TokenSpec::pair(WHITE, BLUE, Attrs::NONE),
    badge_read_only: TokenSpec::pair(WHITE, (Rgb(0x7A, 0x60, 0x00), 94), Attrs::BOLD),
};
