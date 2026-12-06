//! Screen 8, Logs (plan 6.2): the records of this session from the ring
//! buffer of `log.rs`, newest at the bottom, with a level filter (`l`) and
//! follow mode (`f`). Records are untranslated (plan 6.10) and already
//! sanitised; the screen's own labels are translated.

use ratatui::Frame;
use ratatui::layout::Rect;

use crate::app::App;
use crate::i18n::render::{Painted, Painter, Run};
use crate::i18n::{Msg, msg};
use crate::log::{LogLevel, LogRecord};
use crate::sanitize::SafeText;
use crate::theme::Token;
use crate::wrap::wrap_styled;

const fn level_msg(level: LogLevel) -> Msg {
    match level {
        LogLevel::Info => msg::logs_level_info(),
        LogLevel::Warn => msg::logs_level_warn(),
        LogLevel::Error => msg::logs_level_error(),
    }
}

const fn level_token(level: LogLevel) -> Token {
    match level {
        LogLevel::Info => Token::TextMuted,
        LogLevel::Warn => Token::Warning,
        LogLevel::Error => Token::Error,
    }
}

/// Draw the Logs screen's body.
pub fn render(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let w = usize::from(area.width);
    let rows = usize::from(area.height).saturating_sub(2);
    let view = &app.logs;
    let level_width = [LogLevel::Info, LogLevel::Warn, LogLevel::Error]
        .iter()
        .map(|l| p.width(&level_msg(*l)))
        .max()
        .unwrap_or(5);
    let lines = view.buffer.with_records(view.level, |records, dropped| {
        let total = u64::try_from(records.len()).unwrap_or(u64::MAX);
        let follow = if view.follow {
            msg::logs_follow_on()
        } else {
            msg::logs_follow_off()
        };
        let mut out = vec![p.fit(
            vec![
                p.run(&msg::logs_filter(&p.text(&level_msg(view.level)).0), Token::TextMuted),
                Run::Pad(3, Token::Surface),
                p.run(&follow, Token::TextMuted),
                Run::Pad(3, Token::Surface),
                p.run(&msg::logs_count(total, dropped), Token::TextMuted),
            ],
            w,
        )];
        out.push(Painted::default());
        if records.is_empty() {
            out.push(p.line(&msg::logs_empty(), Token::TextMuted));
            return out;
        }
        let offset = if view.follow {
            0
        } else {
            view.offset.min(records.len().saturating_sub(rows))
        };
        // Records wrap (batch 3b UI review P2-5): from the newest shown
        // record upwards until the rows are full; the oldest one shown may
        // be cut at the top.
        let end = records.len().saturating_sub(offset);
        let mut shown: Vec<Painted> = Vec::new();
        for record in records.get(..end).unwrap_or_default().iter().rev() {
            if shown.len() >= rows {
                break;
            }
            let mut lines = record_lines(p, record, level_width, w);
            lines.append(&mut shown);
            shown = lines;
        }
        let cut = shown.len().saturating_sub(rows);
        out.extend(shown.into_iter().skip(cut));
        out
    });
    p.render(frame, lines, area);
}

/// A record: time and level, then the target and the message, wrapped
/// under the target.
fn record_lines(p: &Painter<'_>, record: &LogRecord, level_width: usize, w: usize) -> Vec<Painted> {
    let (level, _) = p.text(&level_msg(record.level));
    let pad = level_width.saturating_sub(level.width()) + 1;
    let indent = record.time.width() + 1 + level.width() + pad;
    let mut target = record.target.clone();
    target.append(&SafeText::new(" "));
    let pieces = [(&target, Token::TextMuted), (&record.message, Token::Text)];
    let mut lead = Some(vec![
        Run::Text(record.time.clone(), Token::TextMuted),
        Run::Pad(1, Token::Surface),
        Run::Text(level, level_token(record.level)),
        Run::Pad(pad, Token::Surface),
    ]);
    let mut out: Vec<Painted> = wrap_styled(&pieces, &[], w.saturating_sub(indent).max(1))
        .into_iter()
        .map(|line| {
            let mut runs = lead.take().unwrap_or_else(|| vec![Run::Pad(indent, Token::Surface)]);
            runs.extend(line.into_iter().map(|(text, token)| Run::Text(text, token)));
            p.fit(runs, w)
        })
        .collect();
    if let Some(lead) = lead {
        // Nothing but time and level.
        out.push(p.fit(lead, w));
    }
    out
}
