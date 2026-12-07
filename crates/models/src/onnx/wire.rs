//! A protobuf wire walker over `ModelProto` (design 5.2): it reads the fields
//! the rules need, skips every other field and every bulk payload by its
//! length, and never holds more than a window of the file.
//!
//! The field numbers are those of the vendored `proto/onnx.proto`
//! (onnx v1.17.0, Apache-2.0). Nothing is generated from it: the walker has a
//! table of the few fields it reads, and a field of the wrong wire type is
//! skipped, as a protobuf parser treats an unknown field.
//!
//! Bounds: every length is checked against the end of its enclosing message
//! before it is used; messages nest at most `ProtoDepth` deep (32) and the
//! graphs, nodes, functions and tensors seen are counted against `ProtoNodes`
//! (1,000,000).

use std::collections::{BTreeMap, BTreeSet};

use crate::budget::{Budget, Limit, Reservation, StepKind};
use crate::source::{ModelSource, SourceError};

/// Read window.
const WINDOW: usize = 64 * 1024;
/// Bytes of a string kept.
const TEXT_KEEP: u64 = 4096;
/// `raw_data` ranges kept.
pub const RAW_CAP: usize = 1_000_000;
/// Distinct (domain, op) pairs, external references and properties kept.
pub const LIST_CAP: usize = 10_000;
/// Memory charged in steps of this size.
const CHUNK: u64 = 1024 * 1024;
const RAW_BYTES: u64 = 16;

/// Why the walk stopped.
#[derive(Debug)]
pub enum Stop {
    Limit(Limit),
    Source(SourceError),
    /// The bytes are not well-formed protobuf of the expected shape.
    Malformed(&'static str),
}

impl From<Limit> for Stop {
    fn from(l: Limit) -> Self {
        Self::Limit(l)
    }
}

impl From<SourceError> for Stop {
    fn from(e: SourceError) -> Self {
        match e {
            SourceError::Limit(l) => Self::Limit(l),
            other => Self::Source(other),
        }
    }
}

/// The messages the walker enters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Model,
    Graph,
    Node,
    Attribute,
    Tensor,
    Sparse,
    Opset,
    Entry,
    Function,
    Training,
}

/// One `external_data` reference of a tensor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalRef {
    pub location: String,
    pub offset: Option<u64>,
    pub length: Option<u64>,
}

/// What the walk found.
#[derive(Debug, Default)]
pub struct Collected {
    pub ir_version: u64,
    pub opsets: Vec<(String, u64)>,
    /// (domain, op) to count.
    pub nodes: BTreeMap<(String, String), u64>,
    pub external: Vec<ExternalRef>,
    pub props: Vec<(String, String)>,
    pub raw: Vec<(u64, u64)>,
    pub raw_count: u64,
    pub max_depth: u32,
    pub function_domains: BTreeSet<String>,
    /// A list reached its cap.
    pub truncated: bool,
}

/// What a finished message hands to its parent.
enum Out {
    None,
    Node { op: String, domain: String },
    Tensor { entries: Vec<(String, String)> },
    Entry { key: String, value: String },
    Opset { domain: String, version: u64 },
}

/// The walker.
pub struct Walker<'a> {
    src: &'a dyn ModelSource,
    b: &'a Budget,
    buf: Vec<u8>,
    base: u64,
    held: usize,
    pub c: Collected,
    guards: Vec<Reservation<'a>>,
    charged: u64,
    used: u64,
    fields: u64,
}

impl<'a> Walker<'a> {
    pub fn new(src: &'a dyn ModelSource, b: &'a Budget) -> Result<Self, Limit> {
        let window = b.alloc(u64::try_from(WINDOW).unwrap_or(0))?;
        Ok(Self {
            src,
            b,
            buf: vec![0u8; WINDOW],
            base: 0,
            held: 0,
            c: Collected::default(),
            guards: vec![window],
            charged: 0,
            used: 0,
            fields: 0,
        })
    }

    /// Walks the whole object as a `ModelProto`.
    pub fn run(&mut self) -> Result<(), Stop> {
        let end = self.src.len();
        self.message(Kind::Model, 0, end, 1).map(|_| ())
    }

    fn charge(&mut self, bytes: u64) -> Result<(), Stop> {
        self.used = self.used.saturating_add(bytes);
        while self.used > self.charged {
            self.guards.push(self.b.alloc(CHUNK)?);
            self.charged = self.charged.saturating_add(CHUNK);
        }
        Ok(())
    }

    fn byte(&mut self, pos: u64) -> Result<u8, Stop> {
        let held = u64::try_from(self.held).unwrap_or(0);
        if pos < self.base || pos >= self.base.saturating_add(held) {
            let n = self.src.read_at(pos, &mut self.buf)?;
            self.base = pos;
            self.held = n;
        }
        let at = usize::try_from(pos.saturating_sub(self.base)).unwrap_or(usize::MAX);
        match self.buf.get(at) {
            Some(b) if at < self.held => Ok(*b),
            _ => Err(Stop::Malformed("truncated message")),
        }
    }

    fn varint(&mut self, pos: &mut u64, end: u64) -> Result<u64, Stop> {
        let mut value = 0u64;
        for shift in (0..70).step_by(7) {
            if *pos >= end {
                return Err(Stop::Malformed("varint runs past its message"));
            }
            let byte = self.byte(*pos)?;
            *pos = pos.saturating_add(1);
            if shift < 64 {
                value |= u64::from(byte & 0x7F) << shift;
            }
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(Stop::Malformed("varint longer than 10 bytes"))
    }

    /// A length-delimited field's payload range, checked against `end`.
    fn payload(&mut self, pos: &mut u64, end: u64) -> Result<(u64, u64), Stop> {
        let len = self.varint(pos, end)?;
        let start = *pos;
        let stop = start
            .checked_add(len)
            .filter(|s| *s <= end)
            .ok_or(Stop::Malformed("length runs past its message"))?;
        *pos = stop;
        Ok((start, stop))
    }

    /// Text of a payload: at most [`TEXT_KEEP`] bytes, lossy.
    fn text(&mut self, start: u64, stop: u64) -> Result<String, Stop> {
        let want = stop.saturating_sub(start).min(TEXT_KEEP);
        let n = usize::try_from(want).unwrap_or(0);
        let mut bytes = vec![0u8; n];
        self.src.read_exact_at(start, &mut bytes)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn skip(&mut self, wire: u64, pos: &mut u64, end: u64) -> Result<(), Stop> {
        match wire {
            0 => self.varint(pos, end).map(|_| ()),
            1 => advance(pos, 8, end),
            5 => advance(pos, 4, end),
            2 => self.payload(pos, end).map(|_| ()),
            _ => Err(Stop::Malformed("group or unknown wire type")),
        }
    }

    /// Walks one message in `[start, end)`.
    fn message(&mut self, kind: Kind, start: u64, end: u64, depth: u32) -> Result<Out, Stop> {
        self.b.depth(StepKind::ProtoDepth, depth)?;
        self.c.max_depth = self.c.max_depth.max(depth);
        if matches!(kind, Kind::Graph | Kind::Node | Kind::Function | Kind::Tensor) {
            self.b.step(StepKind::ProtoNodes, 1)?;
        }
        let mut st = Fields::default();
        let mut pos = start;
        while pos < end {
            self.fields = self.fields.wrapping_add(1);
            if self.fields % 4096 == 0 {
                self.b.check()?;
            }
            let tag = self.varint(&mut pos, end)?;
            let (field, wire) = (tag >> 3, tag & 7);
            if field == 0 {
                return Err(Stop::Malformed("field number 0"));
            }
            self.field(kind, field, wire, &mut pos, end, depth, &mut st)?;
        }
        Ok(st.into_out(kind))
    }

    fn field(
        &mut self,
        kind: Kind,
        field: u64,
        wire: u64,
        pos: &mut u64,
        end: u64,
        depth: u32,
        st: &mut Fields,
    ) -> Result<(), Stop> {
        if wire == 0 {
            return self.varint_field(kind, field, pos, end, st);
        }
        if wire != 2 {
            return self.skip(wire, pos, end);
        }
        let (s, e) = self.payload(pos, end)?;
        let next = depth.saturating_add(1);
        match (kind, field) {
            (Kind::Model, 8) => self.opset(s, e, next)?,
            (Kind::Model, 14) => {
                if let Out::Entry { key, value } = self.message(Kind::Entry, s, e, next)? {
                    self.prop(key, value)?;
                }
            }
            (Kind::Model, 7) | (Kind::Training, 1 | 2) | (Kind::Attribute, 6 | 11) => {
                self.message(Kind::Graph, s, e, next)?;
            }
            (Kind::Model, 20) => {
                self.message(Kind::Training, s, e, next)?;
            }
            (Kind::Model, 25) => {
                self.message(Kind::Function, s, e, next)?;
            }
            (Kind::Graph, 1) | (Kind::Function, 7) => self.node(s, e, next)?,
            (Kind::Graph, 5) | (Kind::Attribute, 5 | 10) | (Kind::Sparse, 1 | 2) => self.tensor(s, e, next)?,
            (Kind::Graph, 15) | (Kind::Attribute, 22 | 23) => {
                self.message(Kind::Sparse, s, e, next)?;
            }
            (Kind::Node, 5) => {
                self.message(Kind::Attribute, s, e, next)?;
            }
            (Kind::Node, 4) => st.op = Some(self.text(s, e)?),
            (Kind::Node, 7) | (Kind::Opset, 1) => st.domain = Some(self.text(s, e)?),
            (Kind::Function, 10) => {
                let t = self.text(s, e)?;
                self.charge(u64::try_from(t.len()).unwrap_or(0).saturating_add(32))?;
                self.c.function_domains.insert(t);
            }
            (Kind::Entry, 1) => st.key = Some(self.text(s, e)?),
            (Kind::Entry, 2) => st.value = Some(self.text(s, e)?),
            (Kind::Tensor, 9) => self.raw(s, e)?,
            (Kind::Tensor, 13) => {
                if let Out::Entry { key, value } = self.message(Kind::Entry, s, e, next)? {
                    self.charge(u64::try_from(key.len() + value.len()).unwrap_or(0).saturating_add(64))?;
                    st.entries.push((key, value));
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn opset(&mut self, s: u64, e: u64, depth: u32) -> Result<(), Stop> {
        if let Out::Opset { domain, version } = self.message(Kind::Opset, s, e, depth)? {
            self.charge(u64::try_from(domain.len()).unwrap_or(0).saturating_add(32))?;
            self.c.opsets.push((domain, version));
        }
        Ok(())
    }

    /// A tensor; its `external_data` entries become a reference.
    fn tensor(&mut self, s: u64, e: u64, depth: u32) -> Result<(), Stop> {
        let Out::Tensor { entries } = self.message(Kind::Tensor, s, e, depth)? else {
            return Ok(());
        };
        let get = |key: &str| entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
        let Some(path) = get("location") else {
            return Ok(());
        };
        if self.c.external.len() >= LIST_CAP {
            self.c.truncated = true;
            return Ok(());
        }
        let r = ExternalRef {
            location: path.to_owned(),
            offset: get("offset").and_then(|v| v.trim().parse().ok()),
            length: get("length").and_then(|v| v.trim().parse().ok()),
        };
        self.charge(u64::try_from(r.location.len()).unwrap_or(0).saturating_add(64))?;
        self.c.external.push(r);
        Ok(())
    }

    fn node(&mut self, s: u64, e: u64, depth: u32) -> Result<(), Stop> {
        if let Out::Node { op, domain } = self.message(Kind::Node, s, e, depth)? {
            let key = (domain, op);
            let known = self.c.nodes.contains_key(&key);
            if !known {
                if self.c.nodes.len() >= LIST_CAP {
                    self.c.truncated = true;
                    return Ok(());
                }
                self.charge(u64::try_from(key.0.len() + key.1.len()).unwrap_or(0).saturating_add(64))?;
            }
            let n = self.c.nodes.entry(key).or_insert(0);
            *n = n.saturating_add(1);
        }
        Ok(())
    }

    fn prop(&mut self, key: String, value: String) -> Result<(), Stop> {
        if self.c.props.len() >= LIST_CAP {
            self.c.truncated = true;
            return Ok(());
        }
        self.charge(u64::try_from(key.len() + value.len()).unwrap_or(0).saturating_add(64))?;
        self.c.props.push((key, value));
        Ok(())
    }

    /// A `raw_data` payload: its extent is recorded, its bytes are not read.
    fn raw(&mut self, s: u64, e: u64) -> Result<(), Stop> {
        self.c.raw_count = self.c.raw_count.saturating_add(1);
        if self.c.raw.len() >= RAW_CAP {
            self.c.truncated = true;
            return Ok(());
        }
        self.charge(RAW_BYTES)?;
        self.c.raw.push((s, e.saturating_sub(s)));
        Ok(())
    }

    fn varint_field(&mut self, kind: Kind, field: u64, pos: &mut u64, end: u64, st: &mut Fields) -> Result<(), Stop> {
        let v = self.varint(pos, end)?;
        match (kind, field) {
            (Kind::Model, 1) => self.c.ir_version = v,
            (Kind::Opset, 2) => st.version = v,
            _ => {}
        }
        Ok(())
    }
}

/// Per-message scratch.
#[derive(Default)]
struct Fields {
    op: Option<String>,
    domain: Option<String>,
    key: Option<String>,
    value: Option<String>,
    version: u64,
    entries: Vec<(String, String)>,
}

impl Fields {
    fn into_out(self, kind: Kind) -> Out {
        match kind {
            Kind::Node => Out::Node {
                op: self.op.unwrap_or_default(),
                domain: self.domain.unwrap_or_default(),
            },
            Kind::Entry => Out::Entry {
                key: self.key.unwrap_or_default(),
                value: self.value.unwrap_or_default(),
            },
            Kind::Opset => Out::Opset {
                domain: self.domain.unwrap_or_default(),
                version: self.version,
            },
            Kind::Tensor => Out::Tensor { entries: self.entries },
            Kind::Model | Kind::Graph | Kind::Attribute | Kind::Sparse | Kind::Function | Kind::Training => Out::None,
        }
    }
}

fn advance(pos: &mut u64, by: u64, end: u64) -> Result<(), Stop> {
    let next = pos
        .checked_add(by)
        .filter(|n| *n <= end)
        .ok_or(Stop::Malformed("fixed field runs past its message"))?;
    *pos = next;
    Ok(())
}
