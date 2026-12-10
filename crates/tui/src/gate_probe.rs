//! Probes of the type-boundary gate (plan P002, batch 3b; security audit M1
//! and R2-M2).
//!
//! Compiled only with `--cfg gate_probe`, by `tools/gate-probe.sh`, which
//! runs clippy and checks each probe below. Each probe takes `name` as a
//! stand-in for untrusted text and tries one route from a string to the
//! screen without going through `i18n::render`.
//!
//! Each probe starts with a `// probe: <name> expects <kind> <path>` line
//! and ends with the next one (or the end of the file). `<kind>` is `method`
//! or `type`, and `<path>` the one entry of `crates/tui/clippy.toml` (in
//! `disallowed-methods` or `disallowed-types`) the probe exercises. The script requires that
//! clippy reports that path inside the probe and nothing else, and that
//! every gate entry of `clippy.toml` has a probe. So a removed ban makes its
//! probe fail, and a probe can never be caught by another ban.
#![allow(dead_code, reason = "probes are never called")]
#![allow(clippy::needless_pass_by_value, reason = "probes")]

use std::io::Write;

use ratatui::Frame;
use ratatui::Terminal;
use ratatui::backend::Backend;
use ratatui::buffer::{Buffer, Cell};
use ratatui::layout::Rect;
use ratatui::style::{Style, Stylize};
use ratatui::symbols::merge::MergeStrategy;
use ratatui::text::{ToLine, ToSpan, ToText};
use ratatui::widgets::{Block, Gauge, LineGauge, Paragraph, StatefulWidget, Widget};

use crate::sanitize::{SafeText, Segment};

/// A stateful widget of the probe's own, so that the stateful sinks are
/// probed without a banned widget type.
struct Probe<'a>(&'a str);

impl StatefulWidget for Probe<'_> {
    type State = ();

    fn render(self, _area: Rect, _buf: &mut Buffer, _state: &mut ()) {}
}

// probe: str-widget expects method ratatui_core::terminal::Frame::render_widget
fn str_widget(frame: &mut Frame<'_>, name: &str, area: Rect) {
    frame.render_widget(name, area);
}

// probe: string-widget expects method ratatui_core::terminal::Frame::render_widget
fn string_widget(frame: &mut Frame<'_>, name: &str, area: Rect) {
    frame.render_widget(name.to_string(), area);
}

// probe: stylize-into-widget expects method ratatui_core::terminal::Frame::render_widget
fn stylize(frame: &mut Frame<'_>, name: &str, area: Rect) {
    frame.render_widget(name.bold(), area);
}

// probe: render-stateful-widget expects method ratatui_core::terminal::Frame::render_stateful_widget
fn stateful(frame: &mut Frame<'_>, name: &str, area: Rect) {
    frame.render_stateful_widget(Probe(name), area, &mut ());
}

// probe: frame-buffer-mut expects method ratatui_core::terminal::Frame::buffer_mut
fn buffer_mut(frame: &mut Frame<'_>) {
    let _ = frame.buffer_mut();
}

// probe: terminal-current-buffer-mut expects method ratatui_core::terminal::Terminal::current_buffer_mut
fn current_buffer<B: Backend>(terminal: &mut Terminal<B>) {
    let _ = terminal.current_buffer_mut();
}

// probe: terminal-insert-before expects method ratatui_core::terminal::Terminal::insert_before
fn insert_before<B: Backend>(terminal: &mut Terminal<B>) {
    let _ = terminal.insert_before(1, |_| {});
}

// probe: terminal-backend-mut expects method ratatui_core::terminal::Terminal::backend_mut
fn backend_mut<B: Backend>(terminal: &mut Terminal<B>) {
    let _ = terminal.backend_mut();
}

// probe: widget-render-into-buffer expects method ratatui_core::widgets::Widget::render
fn widget_render(name: &str, area: Rect, buf: &mut Buffer) {
    Widget::render(name, area, buf);
}

// probe: stateful-widget-render-into-buffer expects method ratatui_core::widgets::StatefulWidget::render
fn stateful_render(name: &str, area: Rect, buf: &mut Buffer) {
    StatefulWidget::render(Probe(name), area, buf, &mut ());
}

// probe: to-line expects method ratatui_core::text::ToLine::to_line
fn to_line(name: &str) {
    let _ = name.to_line();
}

// probe: to-span expects method ratatui_core::text::ToSpan::to_span
fn to_span(name: &str) {
    let _ = name.to_span();
}

// probe: to-text expects method ratatui_core::text::ToText::to_text
fn to_text(name: &str) {
    let _ = name.to_text();
}

// probe: buffer-with-lines expects method ratatui_core::buffer::Buffer::with_lines
fn with_lines(name: &str) {
    let _ = Buffer::with_lines([name]);
}

// probe: cell-merge-symbol expects method ratatui_core::buffer::Cell::merge_symbol
fn merge_symbol(cell: &mut Cell, name: &str) {
    cell.merge_symbol(name, MergeStrategy::Replace);
}

// probe: paragraph-new expects method ratatui_widgets::paragraph::Paragraph::new
fn paragraph(name: &str) {
    let _ = Paragraph::new(name.to_string());
}

// probe: block-title expects method ratatui_widgets::block::Block::title
fn block_title(name: &str) {
    let _ = Block::new().title(name.to_string());
}

// probe: block-title-top expects method ratatui_widgets::block::Block::title_top
fn block_title_top(name: &str) {
    let _ = Block::new().title_top(name.to_string());
}

// probe: block-title-bottom expects method ratatui_widgets::block::Block::title_bottom
fn block_title_bottom(name: &str) {
    let _ = Block::new().title_bottom(name.to_string());
}

// probe: gauge-label expects method ratatui_widgets::gauge::Gauge::label
fn gauge_label(name: &str) {
    let _ = Gauge::default().label(name.to_string());
}

// probe: line-gauge-label expects method ratatui_widgets::gauge::LineGauge::label
fn line_gauge_label(name: &str) {
    let _ = LineGauge::default().label(name.to_string());
}

// probe: buffer-set-string expects method ratatui_core::buffer::Buffer::set_string
fn set_string(buf: &mut Buffer, name: &str) {
    buf.set_string(0, 0, name, Style::new());
}

// probe: buffer-set-stringn expects method ratatui_core::buffer::Buffer::set_stringn
fn set_stringn(buf: &mut Buffer, name: &str) {
    let _ = buf.set_stringn(0, 0, name, 10, Style::new());
}

// probe: buffer-set-line expects method ratatui_core::buffer::Buffer::set_line
fn set_line(buf: &mut Buffer, name: &str) {
    let _ = buf.set_line(0, 0, &name.into(), 10);
}

// probe: buffer-set-span expects method ratatui_core::buffer::Buffer::set_span
fn set_span(buf: &mut Buffer, name: &str) {
    let _ = buf.set_span(0, 0, &name.into(), 10);
}

// probe: cell-set-symbol expects method ratatui_core::buffer::Cell::set_symbol
fn set_symbol(cell: &mut Cell, name: &str) {
    cell.set_symbol(name);
}

// probe: cell-set-char expects method ratatui_core::buffer::Cell::set_char
fn set_char(cell: &mut Cell, name: &str) {
    if let Some(c) = name.chars().next() {
        cell.set_char(c);
    }
}

// probe: block-border-set expects method ratatui_widgets::block::Block::border_set
fn border_set(name: &str) {
    // Allowed under the Box::leak ban: ratatui symbol fields need `&'static str`;
    // probe code compiled only with `--cfg gate_probe`, no key material
    // (P007-update-format 3.3).
    #[allow(clippy::disallowed_methods)]
    let leaked: &'static str = Box::leak(name.to_string().into_boxed_str());
    let _ = Block::bordered().border_set(ratatui::symbols::border::Set {
        top_left: leaked,
        ..ratatui::symbols::border::PLAIN
    });
}

// probe: block-shadow expects method ratatui_widgets::block::Block::shadow
fn shadow(name: &str) {
    // Allowed under the Box::leak ban: ratatui symbol fields need `&'static str`;
    // probe code compiled only with `--cfg gate_probe`, no key material
    // (P007-update-format 3.3).
    #[allow(clippy::disallowed_methods)]
    let leaked: &'static str = Box::leak(name.to_string().into_boxed_str());
    let _ = Block::bordered().shadow(ratatui::widgets::Shadow::symbol(leaked));
}

// probe: io-stdout expects method std::io::stdout
fn stdout(name: &str) {
    let _ = std::io::stdout().write_all(name.as_bytes());
}

// probe: io-stderr expects method std::io::stderr
fn stderr(name: &str) {
    let _ = std::io::stderr().write_all(name.as_bytes());
}

// probe: crossterm-backend-new expects method ratatui_crossterm::CrosstermBackend::new
fn crossterm_backend(out: std::fs::File) {
    let _ = ratatui::backend::CrosstermBackend::new(out);
}

// probe: ratatui-init expects method ratatui::init
fn init() {
    let _ = ratatui::init();
}

// probe: ratatui-try-init expects method ratatui::try_init
fn try_init() {
    let _ = ratatui::try_init();
}

// probe: ratatui-init-with-options expects method ratatui::init_with_options
fn init_with_options() {
    let _ = ratatui::init_with_options(ratatui::TerminalOptions {
        viewport: ratatui::Viewport::Fullscreen,
    });
}

// probe: ratatui-try-init-with-options expects method ratatui::try_init_with_options
fn try_init_with_options() {
    let _ = ratatui::try_init_with_options(ratatui::TerminalOptions {
        viewport: ratatui::Viewport::Fullscreen,
    });
}

// probe: ratatui-run expects method ratatui::run
fn run() {
    ratatui::run(|_| {});
}

// probe: safe-text-plain expects method prx_sd_tui::sanitize::SafeText::as_plain_string
fn plain(text: &SafeText) -> String {
    text.as_plain_string()
}

// probe: safe-text-flattened expects method prx_sd_tui::sanitize::SafeText::as_display_string
fn flatten(text: &SafeText) -> String {
    text.as_display_string()
}

// probe: segment-text expects method prx_sd_tui::sanitize::Segment::text
fn segment_text(segment: &Segment) -> String {
    segment.text().to_string()
}

// probe: span-type expects type ratatui_core::text::Span
fn span(name: &str) {
    let _ = ratatui::text::Span::raw(name.to_string());
}

// probe: line-type expects type ratatui_core::text::Line
fn line(name: &str) {
    let _ = ratatui::text::Line::raw(name.to_string());
}

// probe: text-type expects type ratatui_core::text::Text
fn text(name: &str) {
    let _ = ratatui::text::Text::raw(name.to_string());
}

// probe: row-type expects type ratatui_widgets::table::Row
fn row(name: &str) {
    let _ = ratatui::widgets::Row::new(vec![name.to_string()]);
}

// probe: table-cell-type expects type ratatui_widgets::table::Cell
fn table_cell(name: &str) {
    let _ = ratatui::widgets::Cell::new(name.to_string());
}

// probe: list-item-type expects type ratatui_widgets::list::ListItem
fn list_item(name: &str) {
    let _ = ratatui::widgets::ListItem::new(name.to_string());
}

// probe: list-type expects type ratatui_widgets::list::List
fn list(name: &str) {
    let _ = ratatui::widgets::List::default().items(vec![name.to_string()]);
}

// probe: tabs-type expects type ratatui_widgets::tabs::Tabs
fn tabs(name: &str) {
    let _ = ratatui::widgets::Tabs::default().titles(vec![name.to_string()]);
}

// probe: table-type expects type ratatui_widgets::table::Table
fn table(name: &str) {
    let _ = ratatui::widgets::Table::default().rows(vec![std::iter::once(name.to_string()).collect()]);
}

// probe: bar-chart-type expects type ratatui_widgets::barchart::BarChart
fn bar_chart() {
    let _ = ratatui::widgets::BarChart::default();
}

// probe: bar-type expects type ratatui_widgets::barchart::Bar
fn bar(name: &str) {
    let _ = ratatui::widgets::Bar::default().label(name.to_string());
}

// probe: bar-group-type expects type ratatui_widgets::barchart::BarGroup
fn bar_group(name: &str) {
    let _ = ratatui::widgets::BarGroup::default().label(name.to_string());
}

// probe: scrollbar-type expects type ratatui_widgets::scrollbar::Scrollbar
fn scrollbar(name: &str) {
    // Allowed under the Box::leak ban: ratatui symbol fields need `&'static str`;
    // probe code compiled only with `--cfg gate_probe`, no key material
    // (P007-update-format 3.3).
    #[allow(clippy::disallowed_methods)]
    let leaked: &'static str = Box::leak(name.to_string().into_boxed_str());
    let _ = ratatui::widgets::Scrollbar::default().begin_symbol(Some(leaked));
}

// probe: crossterm-print expects method crossterm::style::Print
fn print(name: &str) {
    let _ = crossterm::execute!(std::io::sink(), crossterm::style::Print(name));
}

// probe: crossterm-print-styled expects method crossterm::style::PrintStyledContent
fn print_styled(name: &str) {
    let _ = crossterm::execute!(
        std::io::sink(),
        crossterm::style::PrintStyledContent(crossterm::style::style(name))
    );
}

// probe: crossterm-set-title expects method crossterm::terminal::SetTitle
fn set_title(name: &str) {
    let _ = crossterm::execute!(std::io::sink(), crossterm::terminal::SetTitle(name));
}

// probe: crossterm-print-type expects type crossterm::style::Print
fn print_type(command: crossterm::style::Print<&str>) {
    let _ = crossterm::execute!(std::io::sink(), command);
}

// probe: crossterm-print-styled-type expects type crossterm::style::PrintStyledContent
fn print_styled_type(command: crossterm::style::PrintStyledContent<&str>) {
    let _ = crossterm::execute!(std::io::sink(), command);
}

// probe: crossterm-set-title-type expects type crossterm::terminal::SetTitle
fn set_title_type(command: crossterm::terminal::SetTitle<&str>) {
    let _ = crossterm::execute!(std::io::sink(), command);
}
