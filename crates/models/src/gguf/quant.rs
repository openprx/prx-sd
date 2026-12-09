//! Quantisation block checks of the standard profile (PM-GGUF-020, 021, 022).
//!
//! Tensor data of every type with a dead-bit layout is read in place, in
//! chunks of whole blocks through one reserved buffer, so memory does not grow
//! with the tensor. Per block:
//!
//! - a zero scale `d` (and `dmin`) leaves bytes no weight depends on; when they
//!   are neither zero nor the quantiser's own fill, they are a payload block,
//!   and the payload is searched for file signatures, readable text and a flat
//!   4-bit distribution (PM-GGUF-020);
//! - `Q8_0` and `Q8_1` blocks with a non-zero scale must hold 127 or -127 and
//!   never -128, as the reference quantiser writes them (PM-GGUF-021);
//! - a negative-zero half scale (0x8000) in `Q8_0`, `Q8_1` or `Q4_K` (PM-GGUF-022).
//!
//! The rules and thresholds follow gguf-radar `scan_dead_blocks` (MIT,
//! reimplemented per block layout, see `THIRD_PARTY_NOTICES.md`). Not yet
//! covered: sub-scale dead bits, values decoded from split fields (the 5-bit
//! and 6-bit flatness test), the IQ neighbour and likelihood tests.

use super::reader::Stop;
use super::regions::{find_magic, magic_at};
use super::types::{Layout, Scale, Span};
use super::{Sink, rules};
use crate::budget::Budget;
use crate::facts::MagicKind;
use crate::finding::Evidence;
use crate::source::{ModelSource, SourceError};

/// Bytes read per chunk (rounded down to whole blocks).
pub(super) const CHUNK_BYTES: u64 = 8 * 1024 * 1024;
/// Payload bytes searched for signatures at a time.
const STREAM_WINDOW: usize = 64 * 1024;
/// Bytes kept from one stream window to the next, so a signature on the border is found.
const STREAM_OVERLAP: usize = 1024;
/// Bytes per flatness window.
const FLAT_WINDOW: u64 = 4096;
/// A row is text when at least 90 % of its bytes are printable.
const TEXT_MIN_PERCENT: u64 = 90;
/// Distinct characters a set of one-weight-per-byte text rows must use.
const TEXT_MIN_DISTINCT: u32 = 8;
/// Run text: at least this many bytes in consecutive text blocks.
const RUN_MIN_BYTES: u64 = 128;
/// Run text: distinct printable characters.
const RUN_MIN_CHARACTERS: u32 = 16;
/// Run text: whitespace share in percent.
const RUN_MIN_WHITESPACE_PERCENT: u64 = 8;
/// Run text: whitespace against its neighbouring byte values.
const RUN_WHITESPACE_FACTOR: u64 = 3;
/// Run text: text against the same bytes with their halves swapped.
const RUN_SWAP_FACTOR: u64 = 4;
/// Run text: at most a quarter of a row's bytes repeat the byte before them.
const RUN_MAX_REPEAT_PERCENT: u64 = 25;

/// One tensor whose blocks are checked.
#[derive(Debug, Clone, Copy)]
pub(super) struct TensorRef<'a> {
    pub name: &'a str,
    pub offset: u64,
    pub byte_len: u64,
    pub layout: &'static Layout,
}

const fn is_text_byte(b: u8) -> bool {
    matches!(b, 0x20..=0x7E | 0x09 | 0x0A | 0x0D)
}

const fn is_whitespace(b: u8) -> bool {
    matches!(b, 0x09 | 0x0A | 0x0D | 0x20)
}

const fn is_whitespace_neighbour(b: u8) -> bool {
    matches!(b, 0x08 | 0x0B | 0x0C | 0x0E | 0x1F | 0x21)
}

fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn span(block: &[u8], s: Span) -> &[u8] {
    let start = usize::try_from(s.0).unwrap_or(usize::MAX);
    let end = usize::try_from(s.1).unwrap_or(usize::MAX);
    block.get(start..end).unwrap_or_default()
}

/// Scale bits at `scale` (half: 16 bits, single: 32 bits), sign included.
fn scale_bits(block: &[u8], scale: Scale, big_endian: bool) -> Option<u32> {
    let (at, len) = match scale {
        Scale::F16(at) => (at, 2usize),
        Scale::F32(at) => (at, 4usize),
    };
    let start = usize::try_from(at).ok()?;
    let raw = block.get(start..start.checked_add(len)?)?;
    Some(match (raw, big_endian) {
        ([a, b], false) => u32::from(u16::from_le_bytes([*a, *b])),
        ([a, b], true) => u32::from(u16::from_be_bytes([*a, *b])),
        ([a, b, c, d], false) => u32::from_le_bytes([*a, *b, *c, *d]),
        ([a, b, c, d], true) => u32::from_be_bytes([*a, *b, *c, *d]),
        _ => return None,
    })
}

/// Whether the scale is plus or minus zero.
const fn is_zero(scale: Scale, bits: u32) -> bool {
    match scale {
        Scale::F16(_) => bits.trailing_zeros() >= 15,
        Scale::F32(_) => bits.trailing_zeros() >= 31,
    }
}

/// Whether `bytes` equal the run-length `fill`.
fn equals_fill(bytes: &[u8], fill: &[(u8, u32)]) -> bool {
    let mut rest = bytes;
    for &(value, count) in fill {
        let n = usize::try_from(count).unwrap_or(usize::MAX);
        let Some((run, tail)) = rest.split_at_checked(n) else {
            return false;
        };
        if !run.iter().all(|&b| b == value) {
            return false;
        }
        rest = tail;
    }
    rest.is_empty()
}

/// Statistics of a set of text-like rows.
#[derive(Debug, Clone, Copy)]
struct TextStats {
    seen: [bool; 256],
    whitespace: u64,
    neighbours: u64,
    total: u64,
}

impl Default for TextStats {
    fn default() -> Self {
        Self {
            seen: [false; 256],
            whitespace: 0,
            neighbours: 0,
            total: 0,
        }
    }
}

impl TextStats {
    fn add_row(&mut self, row: &[u8]) {
        for &b in row {
            if let Some(s) = self.seen.get_mut(usize::from(b)) {
                *s = true;
            }
            self.whitespace = self.whitespace.saturating_add(u64::from(is_whitespace(b)));
            self.neighbours = self.neighbours.saturating_add(u64::from(is_whitespace_neighbour(b)));
        }
        self.total = self.total.saturating_add(len64(row.len()));
    }

    fn merge(&mut self, other: &Self) {
        for (a, b) in self.seen.iter_mut().zip(other.seen.iter()) {
            *a |= *b;
        }
        self.whitespace = self.whitespace.saturating_add(other.whitespace);
        self.neighbours = self.neighbours.saturating_add(other.neighbours);
        self.total = self.total.saturating_add(other.total);
    }

    fn distinct_text(&self) -> u32 {
        let mut n = 0u32;
        for (b, &s) in (0u8..=255).zip(self.seen.iter()) {
            n = n.saturating_add(u32::from(s && is_text_byte(b)));
        }
        n
    }
}

/// Text-like rows in stretches of consecutive blocks; a stretch counts when
/// its rows hold at least [`RUN_MIN_BYTES`] bytes together.
#[derive(Debug, Clone, Copy, Default)]
struct RunText {
    last_block: Option<u64>,
    open: TextStats,
    counted: TextStats,
}

impl RunText {
    fn close(&mut self) {
        if self.open.total >= RUN_MIN_BYTES {
            let open = self.open;
            self.counted.merge(&open);
        }
        self.open = TextStats::default();
    }

    fn feed(&mut self, block: u64, row: &[u8]) {
        if self.last_block.and_then(|b| b.checked_add(1)) != Some(block) {
            self.close();
        }
        self.last_block = Some(block);
        self.open.add_row(row);
    }

    fn finish(&mut self) -> TextStats {
        self.close();
        self.counted
    }
}

/// Whether a row is printable and not mostly one repeated byte.
fn text_like(row: &[u8]) -> bool {
    let printable = row.iter().filter(|&&b| is_text_byte(b)).count();
    let repeats = row.windows(2).filter(|w| w.first() == w.get(1)).count();
    let n = len64(row.len());
    n > 0
        && len64(printable).saturating_mul(100) >= TEXT_MIN_PERCENT.saturating_mul(n)
        && len64(repeats).saturating_mul(100) <= RUN_MAX_REPEAT_PERCENT.saturating_mul(n.saturating_sub(1))
}

fn swapped(row: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.extend(row.iter().map(|b| b.rotate_left(4)));
}

/// What the payload of one tensor's zero-scale blocks looks like.
#[derive(Debug)]
struct DeadContent {
    layout: &'static Layout,
    payload_blocks: u64,
    first_payload: Option<u64>,
    magic: Option<MagicKind>,
    stream: Vec<u8>,
    /// One-weight-per-byte layouts: rows filled with printable bytes.
    plain_rows: u64,
    plain_seen: TextStats,
    runs: RunText,
    swapped_runs: RunText,
    swap_buf: Vec<u8>,
    nibbles: [u64; 16],
    nibble_bytes: u64,
    flat: bool,
}

impl DeadContent {
    fn new(layout: &'static Layout) -> Self {
        Self {
            layout,
            payload_blocks: 0,
            first_payload: None,
            magic: None,
            stream: Vec::new(),
            plain_rows: 0,
            plain_seen: TextStats::default(),
            runs: RunText::default(),
            swapped_runs: RunText::default(),
            swap_buf: Vec::new(),
            nibbles: [0; 16],
            nibble_bytes: 0,
            flat: false,
        }
    }

    fn feed(&mut self, block_index: u64, block_offset: u64, block: &[u8], dead: &[u8]) {
        self.payload_blocks = self.payload_blocks.saturating_add(1);
        if self.first_payload.is_none() {
            self.first_payload = Some(block_offset);
        }
        if self.magic.is_none() {
            self.magic = magic_at(dead).map(|(kind, _)| kind);
        }
        self.stream.extend_from_slice(dead);
        if self.stream.len() >= STREAM_WINDOW {
            self.search_stream();
        }
        if self.layout.rules.byte_per_weight {
            // A byte left in a zero-scale block of these types is never quantiser output.
            if text_like_plain(dead) {
                self.plain_rows = self.plain_rows.saturating_add(1);
                self.plain_seen.add_row(dead);
            }
        } else {
            if text_like(dead) {
                self.runs.feed(block_index, dead);
            }
            swapped(dead, &mut self.swap_buf);
            if text_like(&self.swap_buf) {
                let row = std::mem::take(&mut self.swap_buf);
                self.swapped_runs.feed(block_index, &row);
                self.swap_buf = row;
            }
        }
        if let Some(flat) = self.layout.flat {
            self.feed_flat(span(block, flat));
        }
    }

    fn search_stream(&mut self) {
        if self.magic.is_none() {
            let len = len64(self.stream.len());
            self.magic = find_magic(&self.stream, 0, len).map(|m| m.kind);
        }
        let keep = self.stream.len().saturating_sub(STREAM_OVERLAP);
        self.stream.drain(..keep);
    }

    fn feed_flat(&mut self, bytes: &[u8]) {
        for &b in bytes {
            for nibble in [b & 0x0F, b >> 4] {
                if let Some(c) = self.nibbles.get_mut(usize::from(nibble)) {
                    *c = c.saturating_add(1);
                }
            }
            self.nibble_bytes = self.nibble_bytes.saturating_add(1);
            if self.nibble_bytes >= FLAT_WINDOW {
                self.flat |= window_is_flat(&self.nibbles);
                self.nibbles = [0; 16];
                self.nibble_bytes = 0;
            }
        }
    }

    /// What was recognised, in a fixed order.
    fn labels(&mut self) -> Vec<&'static str> {
        self.search_stream();
        let mut labels = Vec::new();
        if let Some(kind) = self.magic {
            labels.push(magic_label(kind));
        }
        let plain = self.plain_rows > 0 && self.plain_seen.distinct_text() >= TEXT_MIN_DISTINCT;
        let runs = self.runs.finish();
        let swapped = self.swapped_runs.finish();
        let run_text = runs.total > 0
            && runs.distinct_text() >= RUN_MIN_CHARACTERS
            && runs.whitespace.saturating_mul(100) >= RUN_MIN_WHITESPACE_PERCENT.saturating_mul(runs.total)
            && runs.whitespace >= RUN_WHITESPACE_FACTOR.saturating_mul(runs.neighbours)
            && runs.total >= RUN_SWAP_FACTOR.saturating_mul(swapped.total);
        if plain || run_text {
            labels.push("readable text");
        }
        if self.flat {
            labels.push("flat distribution");
        }
        labels
    }
}

/// A one-weight-per-byte row filled with printable bytes.
fn text_like_plain(row: &[u8]) -> bool {
    let printable = row.iter().filter(|&&b| is_text_byte(b)).count();
    !row.is_empty() && len64(printable).saturating_mul(100) >= TEXT_MIN_PERCENT.saturating_mul(len64(row.len()))
}

/// `16 · Σp² − 1 < 0.01` over 16 nibble counts, in integers:
/// `1600 · Σc² < 101 · n²`.
fn window_is_flat(counts: &[u64; 16]) -> bool {
    let n: u128 = counts.iter().map(|&c| u128::from(c)).sum();
    let sq: u128 = counts.iter().map(|&c| u128::from(c) * u128::from(c)).sum();
    n > 0 && sq.saturating_mul(1600) < n.saturating_mul(n).saturating_mul(101)
}

const fn magic_label(kind: MagicKind) -> &'static str {
    match kind {
        MagicKind::Pe => "PE header",
        MagicKind::Elf => "ELF header",
        MagicKind::MachO => "Mach-O header",
        MagicKind::Shebang => "shebang",
        MagicKind::Zip => "zip header",
        MagicKind::SevenZip => "7z header",
        MagicKind::Gzip => "gzip header",
        MagicKind::Pickle => "pickle header",
        MagicKind::Gguf => "GGUF header",
        MagicKind::Script => "script tag",
    }
}

/// Counts of one tensor.
#[derive(Debug)]
struct Tally {
    negative_zero: u64,
    first_negative_zero: Option<u64>,
    impossible: u64,
    first_impossible: Option<u64>,
    content: DeadContent,
}

/// Whether a `Q8_0`/`Q8_1` value row breaks the reference quantiser's rule.
fn breaks_peak_rule(values: &[u8]) -> bool {
    let mut max_abs = 0u8;
    for &b in values {
        if b == 0x80 {
            return true;
        }
        max_abs = max_abs.max(i8::from_ne_bytes([b]).unsigned_abs());
    }
    max_abs != 127
}

fn check_block(t: &mut Tally, layout: &Layout, block_index: u64, offset: u64, block: &[u8], big_endian: bool) {
    let Some(d) = scale_bits(block, layout.d, big_endian) else {
        return;
    };
    if layout.rules.negative_zero && matches!(layout.d, Scale::F16(_)) && d == 0x8000 {
        t.negative_zero = t.negative_zero.saturating_add(1);
        if t.first_negative_zero.is_none() {
            t.first_negative_zero = Some(offset);
        }
    }
    if is_zero(layout.d, d) {
        let dmin_zero = layout
            .dmin
            .is_none_or(|s| scale_bits(block, s, big_endian).is_some_and(|bits| is_zero(s, bits)));
        let (dead_span, all) = if dmin_zero {
            (layout.unused_all, true)
        } else {
            (layout.unused_values, false)
        };
        let dead = span(block, dead_span);
        let trivial = dead.iter().all(|&b| b == 0) || (all && layout.fill.is_some_and(|f| equals_fill(dead, f)));
        if !trivial {
            t.content.feed(block_index, offset, block, dead);
        }
    } else if layout.rules.peak && breaks_peak_rule(span(block, layout.unused_all)) {
        t.impossible = t.impossible.saturating_add(1);
        if t.first_impossible.is_none() {
            t.first_impossible = Some(offset);
        }
    }
}

/// Reads the tensor's blocks in chunks and reports its block findings.
pub(super) fn check_tensor(
    src: &dyn ModelSource,
    budget: &Budget,
    t: TensorRef<'_>,
    big_endian: bool,
    chunk: &mut [u8],
    sink: &mut Sink,
) -> Result<(), Stop> {
    let layout = t.layout;
    let block_bytes = u64::from(layout.block_bytes);
    let chunk_blocks = (len64(chunk.len()) / block_bytes).max(1);
    let step = chunk_blocks.saturating_mul(block_bytes);
    let mut tally = Tally {
        negative_zero: 0,
        first_negative_zero: None,
        impossible: 0,
        first_impossible: None,
        content: DeadContent::new(layout),
    };
    let blocks_total = t.byte_len / block_bytes;
    let mut block_index = 0u64;
    let mut pos = 0u64;
    let whole = blocks_total.saturating_mul(block_bytes);
    while pos < whole {
        budget.check()?;
        let n = (whole - pos).min(step);
        let buf = chunk
            .get_mut(..usize::try_from(n).unwrap_or(0))
            .ok_or_else(|| Stop::Source(SourceError::io("chunk buffer")))?;
        src.read_exact_at(t.offset.saturating_add(pos), buf)?;
        let block_len = usize::try_from(block_bytes).unwrap_or(usize::MAX);
        for (i, block) in buf.chunks_exact(block_len).enumerate() {
            let offset = t
                .offset
                .saturating_add(pos)
                .saturating_add(len64(i).saturating_mul(block_bytes));
            check_block(&mut tally, layout, block_index, offset, block, big_endian);
            block_index = block_index.saturating_add(1);
        }
        pos = pos.saturating_add(n);
    }
    report(t, &mut tally, sink);
    Ok(())
}

fn report(t: TensorRef<'_>, tally: &mut Tally, sink: &mut Sink) {
    if tally.negative_zero > 0 {
        let text = format!("{} blocks with a negative-zero scale", tally.negative_zero);
        sink.push(rules::NEGATIVE_ZERO, evidence(t, tally.first_negative_zero, &text));
    }
    if tally.impossible > 0 {
        let text = format!(
            "{} blocks that the reference quantiser does not write (no value of magnitude 127, or -128)",
            tally.impossible
        );
        sink.push(rules::IMPOSSIBLE_BLOCKS, evidence(t, tally.first_impossible, &text));
    }
    let labels = tally.content.labels();
    if !labels.is_empty() {
        let text = format!(
            "{} zero-scale blocks hold data: {}",
            tally.content.payload_blocks,
            labels.join(", ")
        );
        sink.push(rules::DEAD_BLOCK, evidence(t, tally.content.first_payload, &text));
    }
}

fn evidence(t: TensorRef<'_>, offset: Option<u64>, text: &str) -> Evidence {
    let e = Evidence::default().with_tensor(t.name).with_excerpt(text.as_bytes());
    match offset {
        Some(at) => e.at(at, Some(u64::from(t.layout.block_bytes))),
        None => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_compare_by_runs() {
        assert!(equals_fill(&[0xAA, 0xAA, 0, 0, 0x88], &[(0xAA, 2), (0, 2), (0x88, 1)]));
        assert!(!equals_fill(&[0xAA, 0xAA, 0, 0], &[(0xAA, 2), (0, 2), (0x88, 1)]));
        assert!(!equals_fill(&[0xAA, 0xAB], &[(0xAA, 2)]));
    }

    #[test]
    fn flatness_of_uniform_and_skewed_nibbles() {
        assert!(window_is_flat(&[512; 16]));
        let mut skewed = [100u64; 16];
        if let Some(c) = skewed.get_mut(8) {
            *c = 4000;
        }
        assert!(!window_is_flat(&skewed));
    }

    #[test]
    fn peak_rule() {
        let mut ok = [0u8; 32];
        if let Some(b) = ok.get_mut(3) {
            *b = 0x81; // -127
        }
        assert!(!breaks_peak_rule(&ok));
        if let Some(b) = ok.get_mut(4) {
            *b = 0x80; // -128
        }
        assert!(breaks_peak_rule(&ok));
        assert!(breaks_peak_rule(&[1, 2, 100]));
    }
}
