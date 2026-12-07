//! TensorFlow protobuf walks (design 5.2, MF8): `SavedModel`, `MetaGraphDef`,
//! `GraphDef` and the Keras `SavedMetadata` of `keras_metadata.pb`, over the
//! shared wire reader ([`crate::proto`]). Field numbers are those of the
//! vendored protos in `proto/tf/` (TensorFlow v2.18.0, Keras v2.15.0).
//!
//! What is read: every `NodeDef.op` (graph nodes and the nodes of every
//! function in the function library), the name of each function, and the
//! `metadata` JSON of each Keras object. Constant tensors, attributes and
//! every other field are skipped by length.

use std::collections::BTreeMap;

use crate::budget::{Budget, Limit, StepKind};
use crate::proto::{Reader, Stop};
use crate::source::ModelSource;

/// Distinct ops kept.
pub const OP_CAP: usize = 10_000;
/// Largest Keras metadata JSON read.
pub const METADATA_MAX: u64 = 16 * 1024 * 1024;
/// Keras metadata JSON kept in all.
pub const METADATA_TOTAL: u64 = 64 * 1024 * 1024;

/// The message a file is read as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Root {
    SavedModel,
    MetaGraph,
    GraphDef,
    KerasMetadata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    SavedModel,
    MetaGraph,
    Graph,
    Library,
    Function,
    OpDef,
    Node,
    Metadata,
    Object,
}

/// What the walk found.
#[derive(Debug, Default)]
pub struct Found {
    /// Ops outside the standard saver, with counts.
    pub ops: BTreeMap<String, u64>,
    /// Save and restore ops of the standard saver (graph nodes named `save/...`
    /// and the `__inference__traced_save/restore` functions).
    pub saver_ops: BTreeMap<String, u64>,
    /// Keras object metadata JSON.
    pub metadata: Vec<String>,
    pub truncated: bool,
}

/// Ops of the checkpoint saver and restorer.
pub const SAVE_FAMILY: [&str; 9] = [
    "Save",
    "SaveV2",
    "SaveSlices",
    "Restore",
    "RestoreV2",
    "RestoreSlice",
    "MergeV2Checkpoints",
    "ShardedFilename",
    "ShardedFilespec",
];

/// A node of a function being read, held until the function's name is known.
#[derive(Default)]
struct FnState {
    name: Option<String>,
    ops: BTreeMap<String, u64>,
}

pub struct Walker<'a> {
    r: Reader<'a>,
    pub f: Found,
    func: Option<FnState>,
    metadata_bytes: u64,
}

/// What a finished node or op definition hands up.
enum Out {
    None,
    Node { name: String, op: String },
    Name(String),
}

fn saver_function(name: &str) -> bool {
    name.starts_with("__inference__traced_save") || name.starts_with("__inference__traced_restore")
}

impl<'a> Walker<'a> {
    pub fn new(src: &'a dyn ModelSource, b: &'a Budget) -> Result<Self, Limit> {
        Ok(Self {
            r: Reader::new(src, b)?,
            f: Found::default(),
            func: None,
            metadata_bytes: 0,
        })
    }

    pub fn run(&mut self, root: Root) -> Result<(), Stop> {
        let end = self.r.src.len();
        let kind = match root {
            Root::SavedModel => Kind::SavedModel,
            Root::MetaGraph => Kind::MetaGraph,
            Root::GraphDef => Kind::Graph,
            Root::KerasMetadata => Kind::Metadata,
        };
        self.message(kind, 0, end, 1).map(|_| ())
    }

    fn message(&mut self, kind: Kind, start: u64, end: u64, depth: u32) -> Result<Out, Stop> {
        self.r.b.depth(StepKind::ProtoDepth, depth)?;
        if matches!(kind, Kind::Node | Kind::Function | Kind::Object) {
            self.r.b.step(StepKind::ProtoNodes, 1)?;
        }
        let mut name = None;
        let mut op = None;
        let mut pos = start;
        while pos < end {
            self.r.tick()?;
            let tag = self.r.varint(&mut pos, end)?;
            let (field, wire) = (tag >> 3, tag & 7);
            if field == 0 {
                return Err(Stop::Malformed("field number 0"));
            }
            if wire != 2 {
                self.r.skip(wire, &mut pos, end)?;
                continue;
            }
            let (s, e) = self.r.payload(&mut pos, end)?;
            let next = depth.saturating_add(1);
            match (kind, field) {
                (Kind::SavedModel, 2) => {
                    self.message(Kind::MetaGraph, s, e, next)?;
                }
                (Kind::MetaGraph, 2) => {
                    self.message(Kind::Graph, s, e, next)?;
                }
                (Kind::Graph, 1) => self.node(s, e, next)?,
                (Kind::Graph, 2) => {
                    self.message(Kind::Library, s, e, next)?;
                }
                (Kind::Library, 1) => self.function(s, e, next)?,
                (Kind::Function, 1) => {
                    if let Out::Name(n) = self.message(Kind::OpDef, s, e, next)?
                        && let Some(f) = self.func.as_mut()
                    {
                        f.name = Some(n);
                    }
                }
                (Kind::Function, 3) => self.node(s, e, next)?,
                (Kind::OpDef, 1) | (Kind::Node, 1) => name = Some(self.r.text(s, e)?),
                (Kind::Node, 2) => op = Some(self.r.text(s, e)?),
                (Kind::Metadata, 1) => {
                    self.message(Kind::Object, s, e, next)?;
                }
                (Kind::Object, 5) => self.keras_metadata(s, e)?,
                _ => {}
            }
        }
        Ok(match kind {
            Kind::Node => Out::Node {
                name: name.unwrap_or_default(),
                op: op.unwrap_or_default(),
            },
            Kind::OpDef => Out::Name(name.unwrap_or_default()),
            _ => Out::None,
        })
    }

    fn function(&mut self, s: u64, e: u64, depth: u32) -> Result<(), Stop> {
        self.func = Some(FnState::default());
        let result = self.message(Kind::Function, s, e, depth);
        let state = self.func.take().unwrap_or_default();
        result?;
        let saver = state.name.as_deref().is_some_and(saver_function);
        for (op, n) in state.ops {
            self.count(op, n, saver);
        }
        Ok(())
    }

    fn node(&mut self, s: u64, e: u64, depth: u32) -> Result<(), Stop> {
        let Out::Node { name, op } = self.message(Kind::Node, s, e, depth)? else {
            return Ok(());
        };
        if op.is_empty() {
            return Ok(());
        }
        if let Some(f) = self.func.as_mut() {
            let n = f.ops.entry(op).or_insert(0);
            *n = n.saturating_add(1);
            return Ok(());
        }
        let saver = name.starts_with("save/") || name.starts_with("save_") || name.starts_with("SaveV2");
        self.count(op, 1, saver);
        Ok(())
    }

    /// Counts an op; save and restore ops of the standard saver go to their own list.
    fn count(&mut self, op: String, n: u64, in_saver: bool) {
        let target = if in_saver && SAVE_FAMILY.contains(&op.as_str()) {
            &mut self.f.saver_ops
        } else {
            &mut self.f.ops
        };
        if !target.contains_key(&op) && target.len() >= OP_CAP {
            self.f.truncated = true;
            return;
        }
        let c = target.entry(op).or_insert(0);
        *c = c.saturating_add(n);
    }

    /// The JSON metadata of a Keras object.
    fn keras_metadata(&mut self, s: u64, e: u64) -> Result<(), Stop> {
        let len = e.saturating_sub(s);
        if len > METADATA_MAX || self.metadata_bytes.saturating_add(len) > METADATA_TOTAL {
            return Err(Stop::Limit(Limit::InputBytes {
                limit_bytes: METADATA_TOTAL,
            }));
        }
        self.metadata_bytes = self.metadata_bytes.saturating_add(len);
        let text = self.r.text_up_to(s, e, METADATA_MAX)?;
        self.r.charge(len)?;
        self.f.metadata.push(text);
        Ok(())
    }
}
