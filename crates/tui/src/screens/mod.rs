//! The screens with content. Every other screen shows the placeholder that
//! names its CLI equivalent until its batch lands.

use chrono::{DateTime, FixedOffset, Utc};

use crate::app::App;
use crate::i18n::render::{Painted, Painter, Run};
use crate::i18n::{Msg, msg};
use crate::sanitize::SafeText;
use crate::theme::Token;

pub mod logs;
pub mod quarantine;
pub mod scan;
pub mod settings;
pub mod signatures;
pub mod status;

/// A count as `u64` (saturating), for the catalogue's number arguments.
pub fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// `YYYY-MM-DD HH:MM` in local time (plan 6.10).
pub fn when(time: DateTime<Utc>, offset: FixedOffset) -> SafeText {
    SafeText::new(&time.with_timezone(&offset).format("%Y-%m-%d %H:%M").to_string())
}

/// A size in binary units, one decimal: value and unit symbol.
pub fn size(bytes: u64) -> (SafeText, SafeText) {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes;
    let mut tenths = 0u64;
    let mut unit = 0usize;
    while value >= 1024 && unit + 1 < UNITS.len() {
        tenths = (value % 1024) * 10 / 1024;
        value /= 1024;
        unit += 1;
    }
    let shown = if unit == 0 {
        value.to_string()
    } else {
        format!("{value}.{tenths}")
    };
    (
        SafeText::new(&shown),
        SafeText::new(UNITS.get(unit).copied().unwrap_or("B")),
    )
}

/// Why an action that reads or writes the data directory by path is
/// unavailable while the poll gate holds (`--read-only`, or a data directory
/// the effective user does not own): the short reason, else `None`. Until
/// batch 1e-4 these paths are not hardened, so the TUI does not take them
/// (audit MF-4 and F-1).
pub fn gate_reason(app: &App) -> Option<Msg> {
    app.status_screen.gate.map(|gate| match gate {
        crate::owner::Gate::ReadOnly => msg::palette_reason_read_only(),
        _ => msg::palette_reason_untrusted_data_dir(),
    })
}

/// The gate's explanation as a block with a mark, for the screens that show
/// it in place of what they would read.
pub fn gate_block(app: &App, p: &Painter<'_>, w: usize) -> Vec<Painted> {
    let Some(gate) = app.status_screen.gate else {
        return Vec::new();
    };
    let (text, _) = p.text(&status::gate_msg(app, gate));
    crate::wrap::wrap(&text, &crate::cli_commands::KEEP_WHOLE, w.saturating_sub(2).max(1))
        .into_iter()
        .enumerate()
        .map(|(i, line)| {
            let lead = if i == 0 {
                Run::Text(SafeText::new("!"), Token::Warning)
            } else {
                Run::Pad(1, Token::Surface)
            };
            p.fit(
                vec![lead, Run::Pad(1, Token::Surface), Run::Text(line, Token::Warning)],
                w,
            )
        })
        .collect()
}

/// An error as a block: the "Error:" label, then the headline and details
/// joined by the catalogue's joiner, wrapped under the first line's text.
pub fn error_block(p: &Painter<'_>, parts: &[Msg], w: usize) -> Vec<Painted> {
    let label = p.text(&msg::common_status_error_label()).0;
    let room = w.saturating_sub(label.width() + 1).max(1);
    // The headline first, then each detail on its own line under it.
    let mut first = true;
    let mut out = Vec::new();
    for part in parts {
        let text = p.text(part).0;
        for line in crate::wrap::wrap(&text, &crate::cli_commands::KEEP_WHOLE, room) {
            let lead = if std::mem::take(&mut first) {
                Run::Text(label.clone(), Token::Error)
            } else {
                Run::Pad(label.width(), Token::Surface)
            };
            out.push(p.fit(vec![lead, Run::Pad(1, Token::Surface), Run::Text(line, Token::Text)], w));
        }
    }
    out
}

/// Cells between a label and its value: one, none after a full-width colon
/// (Chinese writes no space there).
pub fn label_gap(label: &SafeText) -> usize {
    usize::from(!label.segments().last().is_some_and(|s| s.text().ends_with('\u{ff1a}')))
}
