//! The fixed 16-colour table shared by every colour theme (plan 6.9).
//!
//! The user's terminal palette decides what "red" looks like, tuned to the
//! user's own background, so one table serves all colour themes. It uses only
//! the normal colours 1 to 6 and never black, white or the greys for text;
//! no background is painted. Key hints and warning labels are in the
//! default foreground with bold, so they read on light and dark default
//! backgrounds alike (batch 3a UI review P2-1): ANSI cyan and yellow fall
//! below 3:1 on white in common palettes.

use ratatui::style::{Color, Modifier, Style};

use super::Token;

/// The style of a token in 16-colour mode.
pub const fn style(token: Token) -> Style {
    let s = Style::new();
    match token {
        Token::Surface | Token::SurfaceRaised => s,
        Token::Text | Token::TextMuted | Token::Border => s.fg(Color::Reset),
        Token::TextDim => s.fg(Color::Reset).add_modifier(Modifier::DIM),
        Token::Accent | Token::BorderFocus => s.fg(Color::Cyan),
        Token::KeyHint | Token::Warning => s.fg(Color::Reset).add_modifier(Modifier::BOLD),
        Token::Selection | Token::BadgeReadOnly => s.add_modifier(Modifier::REVERSED).add_modifier(Modifier::BOLD),
        Token::Escape | Token::Badge => s.add_modifier(Modifier::REVERSED),
        Token::VerdictMalicious | Token::Error => s.fg(Color::Red).add_modifier(Modifier::BOLD),
        Token::VerdictSuspicious => s.fg(Color::Yellow).add_modifier(Modifier::BOLD),
        Token::VerdictClean | Token::Success => s.fg(Color::Green),
        Token::Progress => s.fg(Color::Magenta),
        Token::BadgeRoot => s
            .fg(Color::Red)
            .add_modifier(Modifier::REVERSED)
            .add_modifier(Modifier::BOLD),
    }
}
