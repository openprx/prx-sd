//! A protobuf wire walker over `ModelProto` (design 5.2).
//!
//! It reads the fields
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

use crate::budget::{Budget, Limit, StepKind};
use crate::source::ModelSource;

/// `raw_data` ranges kept.
pub const RAW_CAP: usize = 1_000_000;
/// Distinct (domain, op) pairs, external references and properties kept.
pub const LIST_CAP: usize = 10_000;
const RAW_BYTES: u64 = 16;

use crate::proto::Reader;
pub use crate::proto::Stop;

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
    r: Reader<'a>,
    pub c: Collected,
}

impl<'a> Walker<'a> {
    pub fn new(src: &'a dyn ModelSource, b: &'a Budget) -> Result<Self, Limit> {
        Ok(Self {
            r: Reader::new(src, b)?,
            c: Collected::default(),
        })
    }

    /// Walks the whole object as a `ModelProto`.
    pub fn run(&mut self) -> Result<(), Stop> {
        let end = self.r.src.len();
        self.message(Kind::Model, 0, end, 1).map(|_| ())
    }

    /// Walks one message in `[start, end)`.
    fn message(&mut self, kind: Kind, start: u64, end: u64, depth: u32) -> Result<Out, Stop> {
        self.r.b.depth(StepKind::ProtoDepth, depth)?;
        self.c.max_depth = self.c.max_depth.max(depth);
        if matches!(kind, Kind::Graph | Kind::Node | Kind::Function | Kind::Tensor) {
            self.r.b.step(StepKind::ProtoNodes, 1)?;
        }
        let mut st = Fields::default();
        let mut pos = start;
        while pos < end {
            self.r.tick()?;
            let tag = self.r.varint(&mut pos, end)?;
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
            return self.r.skip(wire, pos, end);
        }
        let (s, e) = self.r.payload(pos, end)?;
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
            (Kind::Node, 4) => st.op = Some(self.r.text(s, e)?),
            (Kind::Node, 7) | (Kind::Opset, 1) => st.domain = Some(self.r.text(s, e)?),
            (Kind::Function, 10) => {
                let t = self.r.text(s, e)?;
                self.r.charge(u64::try_from(t.len()).unwrap_or(0).saturating_add(32))?;
                self.c.function_domains.insert(t);
            }
            (Kind::Entry, 1) => st.key = Some(self.r.text(s, e)?),
            (Kind::Entry, 2) => st.value = Some(self.r.text(s, e)?),
            (Kind::Tensor, 9) => self.raw(s, e)?,
            (Kind::Tensor, 13) => {
                if let Out::Entry { key, value } = self.message(Kind::Entry, s, e, next)? {
                    self.r
                        .charge(u64::try_from(key.len() + value.len()).unwrap_or(0).saturating_add(64))?;
                    st.entries.push((key, value));
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn opset(&mut self, s: u64, e: u64, depth: u32) -> Result<(), Stop> {
        if let Out::Opset { domain, version } = self.message(Kind::Opset, s, e, depth)? {
            self.r
                .charge(u64::try_from(domain.len()).unwrap_or(0).saturating_add(32))?;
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
        self.r
            .charge(u64::try_from(r.location.len()).unwrap_or(0).saturating_add(64))?;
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
                self.r
                    .charge(u64::try_from(key.0.len() + key.1.len()).unwrap_or(0).saturating_add(64))?;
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
        self.r
            .charge(u64::try_from(key.len() + value.len()).unwrap_or(0).saturating_add(64))?;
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
        self.r.charge(RAW_BYTES)?;
        self.c.raw.push((s, e.saturating_sub(s)));
        Ok(())
    }

    fn varint_field(&mut self, kind: Kind, field: u64, pos: &mut u64, end: u64, st: &mut Fields) -> Result<(), Stop> {
        let v = self.r.varint(pos, end)?;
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
