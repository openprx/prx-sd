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
use crate::theme::Token;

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
        let end = records.len().saturating_sub(offset);
        let start = end.saturating_sub(rows);
        out.extend(
            records
                .get(start..end)
                .unwrap_or_default()
                .iter()
                .map(|r| record_line(p, r, level_width, w)),
        );
        out
    });
    frame.render_widget(p.paragraph(lines), area);
}

fn record_line(p: &Painter<'_>, record: &LogRecord, level_width: usize, w: usize) -> Painted {
    let (level, _) = p.text(&level_msg(record.level));
    let pad = level_width.saturating_sub(level.width()) + 1;
    p.fit(
        vec![
            Run::Text(record.time.clone(), Token::TextMuted),
            Run::Pad(1, Token::Surface),
            Run::Text(level, level_token(record.level)),
            Run::Pad(pad, Token::Surface),
            Run::Text(record.target.clone(), Token::TextMuted),
            Run::Pad(1, Token::Surface),
            Run::Text(record.message.clone(), Token::Text),
        ],
        w,
    )
}
