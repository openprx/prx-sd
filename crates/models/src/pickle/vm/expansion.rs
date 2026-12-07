// Adapted from promptfoo/modelaudit packages/modelaudit-picklescan/rust/src/expansion.rs at 8d394c4 (MIT). See THIRD_PARTY_NOTICES.md.
//! Expansion-attack shape of one pickle stream (PM-PKL-031).
//!
//! Counts memo reads and writes, `DUP` and memo growth chains (a new memo
//! slot built from at least two reads of the previous one: the billion-laughs
//! shape). The counters are per stream and constant in memory; nothing is
//! expanded.

use super::opcode::{self, Opcode};

/// Events kept for the growth-chain test.
const EVENT_WINDOW: usize = 6;
/// More `DUP` than this is the catalogue's "more than 100 DUP" (`CPython` never writes `DUP`).
const DUP_THRESHOLD: u64 = 100;
/// GET/PUT ratio above this, with supporting evidence, is the catalogue's ratio trigger.
const GET_PUT_RATIO: u64 = 50;
/// Reads needed before the ratio counts (`ModelAudit` `EXPANSION_GET_PUT_MIN_READS`).
const GET_PUT_MIN_READS: u64 = 128;
/// Supporting `DUP` count for the ratio trigger (`ModelAudit`).
const RATIO_SUPPORTING_DUP: u64 = 64;
/// Supporting growth steps for the ratio trigger (`ModelAudit`).
const RATIO_SUPPORTING_GROWTH: u64 = 16;
/// Writes and growth steps of a billion-laughs chain (`ModelAudit`).
const GROWTH_MIN_WRITES: u64 = 64;
const GROWTH_MIN_STEPS: u64 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    Op(u8),
    Read(i64),
}

/// What triggered the expansion finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    GrowthChain,
    Dup,
    GetPutRatio,
}

impl Trigger {
    pub const fn label(self) -> &'static str {
        match self {
            Self::GrowthChain => "memo growth chain",
            Self::Dup => "excessive DUP",
            Self::GetPutRatio => "GET/PUT ratio",
        }
    }
}

/// Counters of one stream.
#[derive(Debug, Clone, Default)]
pub struct Expansion {
    reads: u64,
    writes: u64,
    dups: u64,
    growth: u64,
    next_memoize: i64,
    last_written: Option<i64>,
    last_pos: usize,
    window: Vec<Event>,
}

const fn is_read(op: u8) -> bool {
    matches!(op, opcode::GET | opcode::BINGET | opcode::LONG_BINGET)
}

const fn is_write(op: u8) -> bool {
    matches!(op, opcode::PUT | opcode::BINPUT | opcode::LONG_BINPUT | opcode::MEMOIZE)
}

const fn is_growth_builder(op: u8) -> bool {
    matches!(
        op,
        opcode::APPEND
            | opcode::APPENDS
            | opcode::LIST
            | opcode::TUPLE
            | opcode::TUPLE1
            | opcode::TUPLE2
            | opcode::TUPLE3
    )
}

impl Expansion {
    /// Records one opcode; `index` is its memo index for reads and writes.
    pub fn record(&mut self, op: &Opcode<'_>, index: Option<i64>) {
        self.last_pos = op.pos;
        if op.op == opcode::DUP {
            self.dups = self.dups.saturating_add(1);
        }
        if is_read(op.op) {
            self.reads = self.reads.saturating_add(1);
        } else if is_write(op.op) {
            self.writes = self.writes.saturating_add(1);
            let written = if op.op == opcode::MEMOIZE {
                let i = self.next_memoize;
                self.next_memoize = self.next_memoize.saturating_add(1);
                Some(i)
            } else {
                if let Some(i) = index {
                    self.next_memoize = self.next_memoize.max(i.saturating_add(1));
                }
                index
            };
            let repeated = self
                .last_written
                .is_some_and(|prev| self.window.iter().filter(|e| **e == Event::Read(prev)).count() >= 2);
            let builder = self
                .window
                .iter()
                .any(|e| matches!(e, Event::Op(o) if is_growth_builder(*o)));
            let sequential = self
                .last_written
                .zip(written)
                .is_some_and(|(prev, cur)| cur == prev.saturating_add(1));
            if repeated && builder && sequential {
                self.growth = self.growth.saturating_add(1);
            }
            if written.is_some() {
                self.last_written = written;
            }
        }
        let event = if is_read(op.op) {
            Event::Read(index.unwrap_or(-1))
        } else {
            Event::Op(op.op)
        };
        self.window.push(event);
        if self.window.len() > EVENT_WINDOW {
            self.window.remove(0);
        }
    }

    /// The first trigger the counters meet, with the offset of the last opcode.
    pub const fn verdict(&self) -> Option<(Trigger, usize)> {
        let trigger = if self.writes >= GROWTH_MIN_WRITES && self.growth >= GROWTH_MIN_STEPS {
            Trigger::GrowthChain
        } else if self.dups > DUP_THRESHOLD {
            Trigger::Dup
        } else if self.reads >= GET_PUT_MIN_READS
            && self.reads > self.writes.saturating_mul(GET_PUT_RATIO)
            && (self.dups >= RATIO_SUPPORTING_DUP || self.growth >= RATIO_SUPPORTING_GROWTH)
        {
            Trigger::GetPutRatio
        } else {
            return None;
        };
        Some((trigger, self.last_pos))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pickle::vm::opcode::decode;

    fn feed(e: &mut Expansion, bytes: &[u8]) {
        let mut pos = 0;
        while let Ok(op) = decode(bytes, pos) {
            let index = match op.operand {
                opcode::Operand::Int(i) if is_read(op.op) || is_write(op.op) => Some(i),
                _ => None,
            };
            e.record(&op, index);
            pos = op.next;
        }
    }

    #[test]
    fn growth_chain_is_detected_and_plain_lists_are_not() {
        let mut chain = vec![0x80, 0x02, b']', b'q', 0];
        for i in 0u8..100 {
            chain.extend_from_slice(&[b'(', b'h', i, b'h', i, b'l', b'q', i + 1]);
        }
        chain.push(b'.');
        let mut e = Expansion::default();
        feed(&mut e, &chain);
        assert_eq!(e.verdict().map(|(t, _)| t), Some(Trigger::GrowthChain));

        let mut plain = vec![0x80, 0x02, b']', b'q', 0, b'('];
        for i in 0u8..200 {
            plain.extend_from_slice(&[b'K', i]);
        }
        plain.extend_from_slice(b"e.");
        let mut e = Expansion::default();
        feed(&mut e, &plain);
        assert_eq!(e.verdict(), None);
    }

    #[test]
    fn many_dups_are_detected() {
        let mut dups = vec![0x80, 0x02, b'N'];
        dups.extend(std::iter::repeat_n(b'2', 101));
        dups.push(b'.');
        let mut e = Expansion::default();
        feed(&mut e, &dups);
        assert_eq!(e.verdict().map(|(t, _)| t), Some(Trigger::Dup));
    }
}
