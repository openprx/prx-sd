//! Probes of the type-boundary gate (plan P002, batch 3b; security audit M1).
//!
//! Compiled only with `--cfg gate_probe`, by `tools/gate-probe.sh`, which
//! runs clippy and checks that every probe below is reported as a disallowed
//! method or type. Each probe takes `name` as a stand-in for untrusted text
//! and tries one route from a string to the screen without going through
//! `i18n::render`. A probe that clippy does not report is a hole in the gate.
//!
//! Each probe starts with a `// probe: <name>` line and ends with the next
//! one (or the end of the file); the script maps clippy's findings to probes
//! by line.
#![allow(dead_code, reason = "probes are never called")]
#![allow(clippy::needless_pass_by_value, reason = "probes")]

use ratatui::Frame;
use ratatui::Terminal;
use ratatui::backend::Backend;
use ratatui::buffer::{Buffer, Cell};
use ratatui::layout::Rect;
use ratatui::style::Stylize;
use ratatui::symbols::merge::MergeStrategy;
use ratatui::text::{Span, ToLine, ToSpan, ToText};
use ratatui::widgets::{Bar, BarGroup, List, ListState, Paragraph, StatefulWidget, Table, Tabs, Widget};

use crate::sanitize::SafeText;

// probe: control-paragraph-of-span
fn control(frame: &mut Frame<'_>, name: &str, area: Rect) {
    let _ = (frame, area, Paragraph::new(Span::raw(name.to_string())));
}

// probe: str-widget
fn str_widget(frame: &mut Frame<'_>, name: &str, area: Rect) {
    frame.render_widget(name, area);
}

// probe: string-widget
fn string_widget(frame: &mut Frame<'_>, name: &str, area: Rect) {
    frame.render_widget(name.to_string(), area);
}

// probe: to-line
fn to_line(name: &str) {
    let _ = name.to_line();
}

// probe: to-span
fn to_span(name: &str) {
    let _ = name.to_span();
}

// probe: to-text
fn to_text(name: &str) {
    let _ = name.to_text();
}

// probe: stylize-into-widget
fn stylize(frame: &mut Frame<'_>, name: &str, area: Rect) {
    frame.render_widget(name.bold(), area);
}

// probe: tabs-titles
fn tabs(name: &str) {
    let _ = Tabs::default().titles(vec![name.to_string()]);
}

// probe: list-items
fn list(name: &str) {
    let _ = List::default().items(vec![name.to_string()]);
}

// probe: table-rows-and-header-by-collect
fn table(name: &str) {
    let _ = Table::default()
        .rows(vec![std::iter::once(name.to_string()).collect()])
        .header(std::iter::once(name.to_string()).collect());
}

// probe: bar-label-and-value
fn bar(name: &str) {
    let _ = Bar::default().label(name.to_string()).text_value(name.to_string());
}

// probe: bar-group-label
fn bar_group(name: &str) {
    let _ = BarGroup::default().label(name.to_string());
}

// probe: render-stateful-widget
fn stateful(frame: &mut Frame<'_>, area: Rect, state: &mut ListState) {
    frame.render_stateful_widget(List::default(), area, state);
}

// probe: frame-buffer-mut
fn buffer_mut(frame: &mut Frame<'_>) {
    let _ = frame.buffer_mut();
}

// probe: widget-render-into-buffer
fn widget_render(name: &str, area: Rect, buf: &mut Buffer) {
    Widget::render(name, area, buf);
}

// probe: stateful-widget-render-into-buffer
fn stateful_render(area: Rect, buf: &mut Buffer, state: &mut ListState) {
    StatefulWidget::render(List::default(), area, buf, state);
}

// probe: terminal-current-buffer-mut
fn current_buffer<B: Backend>(terminal: &mut Terminal<B>) {
    let _ = terminal.current_buffer_mut();
}

// probe: terminal-insert-before
fn insert_before<B: Backend>(terminal: &mut Terminal<B>) {
    let _ = terminal.insert_before(1, |_| {});
}

// probe: buffer-with-lines
fn with_lines(name: &str) {
    let _ = Buffer::with_lines([name]);
}

// probe: cell-merge-symbol
fn merge_symbol(cell: &mut Cell, name: &str) {
    cell.merge_symbol(name, MergeStrategy::Replace);
}

// probe: buffer-set-string
fn set_string(buf: &mut Buffer, name: &str) {
    buf.set_string(0, 0, name, ratatui::style::Style::new());
}

// probe: cell-set-symbol
fn set_symbol(cell: &mut Cell, name: &str) {
    cell.set_symbol(name);
}

// probe: safe-text-flattened
fn flatten(text: &SafeText) -> String {
    text.as_display_string()
}
