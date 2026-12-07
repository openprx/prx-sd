// Adapted from promptfoo/modelaudit packages/modelaudit-picklescan/rust/src/state.rs at 8d394c4 (MIT). See THIRD_PARTY_NOTICES.md.
//! The symbolic pickle VM: streams, stack, memo, globals, call sites.
//!
//! The VM interprets every opcode the way `CPython`'s unpickler would, but on
//! symbolic values: it resolves `GLOBAL`, `STACK_GLOBAL` (also through the
//! memo), `getattr`, `__import__`, `str.join` and `str.format`, records every
//! call site (`REDUCE`, `NEWOBJ`, `NEWOBJ_EX`, `OBJ`, `INST`, `BUILD`), keeps
//! scanning after `STOP` and keeps every global judged before a broken tail.
//! Nothing is ever called, imported or built.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::expansion::Expansion;
use super::nested;
use super::opcode::{self, Opcode, Operand, decode};
use super::policy::{Policy, Use};
use super::post_budget;
use super::stack::{Blob, GlobalRef, MAX_BUILT_TEXT, Object, Seq, StrMethod, Value};
use crate::budget::{Budget, Limit, Reservation, StepKind};
use crate::detect::pickle_ops::{RunEnd, decode_run};
use crate::finding::{Evidence, ModelFinding, RuleId, RuleKey};

/// Opcodes between two deadline checks (`ModelAudit` `TIME_CHECK_INTERVAL_OPCODES`).
const CHECK_INTERVAL: u64 = 4096;
/// Memory reserved from the budget at a time for VM state.
const MEM_CHUNK: u64 = 1 << 20;
/// Accounted bytes of one memo slot, call record and global entry (names extra).
const MEMO_SLOT: u64 = 64;
const CALL_SLOT: u64 = 64;
const GLOBAL_SLOT: u64 = 128;
/// Persistent ids kept in the facts (design 4.1).
pub const MAX_PERSISTENT_IDS: usize = 1_000_000;
/// Findings kept per analysis; more set the facts' `truncated` flag.
const MAX_FINDINGS: usize = 4096;
/// Bytes after a `STOP` decoded to decide whether another stream follows.
const NEXT_STREAM_WINDOW: usize = 256;
/// The legacy `PyTorch` magic number `0x1950a86a20f9469cfc6c` as `LONG1` writes it, and in decimal.
const LEGACY_MAGIC_LE: [u8; 10] = [0x6c, 0xfc, 0x9c, 0x46, 0xf9, 0x20, 0x6a, 0xa8, 0x50, 0x19];
const LEGACY_MAGIC_DECIMAL: &[u8] = b"119547037146038801333356";

/// The `model-pickle` rules this VM reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Rule {
    DangerousCall,
    DangerousImport,
    Dunder,
    UnresolvedStackGlobal,
    Scanner,
    NonAllowlistedCall,
    NonAllowlistedImport,
    ConstructedName,
    UnusedResult,
    StructuralTamper,
    FrameDivergence,
    MultipleStreams,
    BrokenStream,
    Nested,
    Expansion,
    Extension,
    PersistentId,
    NumpyObjectArray,
    LegacyMagic,
}

impl Rule {
    #[cfg(test)]
    pub const ALL: [Self; 19] = [
        Self::DangerousCall,
        Self::DangerousImport,
        Self::Dunder,
        Self::UnresolvedStackGlobal,
        Self::Scanner,
        Self::NonAllowlistedCall,
        Self::NonAllowlistedImport,
        Self::ConstructedName,
        Self::UnusedResult,
        Self::StructuralTamper,
        Self::FrameDivergence,
        Self::MultipleStreams,
        Self::BrokenStream,
        Self::Nested,
        Self::Expansion,
        Self::Extension,
        Self::PersistentId,
        Self::NumpyObjectArray,
        Self::LegacyMagic,
    ];

    /// The catalogue id of the rule.
    pub const fn id(self) -> &'static str {
        match self {
            Self::DangerousCall => "PM-PKL-001",
            Self::DangerousImport => "PM-PKL-002",
            Self::Dunder => "PM-PKL-003",
            Self::UnresolvedStackGlobal => "PM-PKL-004",
            Self::Scanner => "PM-PKL-005",
            Self::NonAllowlistedCall => "PM-PKL-010",
            Self::NonAllowlistedImport => "PM-PKL-011",
            Self::ConstructedName => "PM-PKL-012",
            Self::UnusedResult => "PM-PKL-020",
            Self::StructuralTamper => "PM-PKL-021",
            Self::FrameDivergence => "PM-PKL-022",
            Self::MultipleStreams => "PM-PKL-023",
            Self::BrokenStream => "PM-PKL-024",
            Self::Nested => "PM-PKL-030",
            Self::Expansion => "PM-PKL-031",
            Self::Extension => "PM-PKL-032",
            Self::PersistentId => "PM-PKL-033",
            Self::NumpyObjectArray => "PM-PKL-040",
            Self::LegacyMagic => "PM-PKL-041",
        }
    }
}

/// Findings of one analysis, one per rule and key.
#[derive(Debug, Default)]
pub struct Findings {
    list: Vec<ModelFinding>,
    seen: HashSet<(Rule, String)>,
    dropped: bool,
}

impl Findings {
    /// Adds a finding unless the same rule already fired for the same key.
    pub fn add(&mut self, rule: Rule, offset: u64, key: &str) {
        if !self.seen.insert((rule, key.to_owned())) {
            return;
        }
        let Some(id) = RuleId::new(rule.id()) else {
            return;
        };
        self.push(ModelFinding::new(
            RuleKey::Compiled(id),
            Evidence::default().at(offset, None).with_key(key),
        ));
    }

    /// Adds a finding built elsewhere (nested analyses).
    pub fn push(&mut self, finding: ModelFinding) {
        if self.list.len() < MAX_FINDINGS {
            self.list.push(finding);
        } else {
            self.dropped = true;
        }
    }

    pub fn into_list(self) -> Vec<ModelFinding> {
        self.list
    }

    pub const fn dropped(&self) -> bool {
        self.dropped
    }
}

/// One global referenced by the pickle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalEntry {
    pub module: String,
    pub name: String,
    /// Offset of the first reference.
    pub offset: u64,
    /// Strongest use seen.
    pub max_use: Use,
    /// Built by `getattr`, `__import__` or computed `STACK_GLOBAL` operands.
    pub built: bool,
}

impl GlobalEntry {
    /// `module.name`, or the module alone for a module object.
    pub fn symbol(&self) -> String {
        symbol(&self.module, &self.name)
    }
}

fn symbol(module: &str, name: &str) -> String {
    if name.is_empty() {
        module.to_owned()
    } else {
        format!("{module}.{name}")
    }
}

/// What one opcode asks the stream loop to do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    Continue,
    Stop,
    /// Continue at this payload offset (raw joblib array bytes skipped).
    Jump(usize),
    /// The stream breaks at the current opcode.
    Broken,
    /// The stream breaks at this payload offset (inside a joblib inner stream).
    BrokenAt(usize),
}

/// How a stream ended.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StreamEnd {
    Stop {
        next: usize,
        /// The result is the literal legacy `PyTorch` magic number.
        magic: bool,
        /// The stream called anything.
        calls: bool,
    },
    Broken(usize),
    Limit(Limit, usize),
}

/// A call site whose result may go unused (PM-PKL-020).
#[derive(Debug, Clone)]
struct CallSite {
    pos: usize,
    key: String,
    used: bool,
}

#[derive(Debug, Clone, Copy)]
struct Frame {
    pos: usize,
    start: usize,
    len: u64,
}

/// State of one pickle stream (reset at every `STOP`).
#[derive(Debug)]
struct Stream<'p> {
    start: usize,
    stack: Vec<Value<'p>>,
    memo: HashMap<i64, Value<'p>>,
    calls: Vec<CallSite>,
    modeled_calls: u64,
    frame: Option<Frame>,
    proto: Option<u8>,
    expansion: Expansion,
    result: Option<Value<'p>>,
    joblib_depth: u32,
}

impl<'p> Stream<'p> {
    fn new(start: usize, joblib_depth: u32) -> Self {
        Self {
            start,
            stack: Vec::new(),
            memo: HashMap::new(),
            calls: Vec::new(),
            modeled_calls: 0,
            frame: None,
            proto: None,
            expansion: Expansion::default(),
            result: None,
            joblib_depth,
        }
    }

    /// Pops a value; `None` on an empty stack or at a mark (`CPython`: stack underflow).
    fn pop_value(&mut self) -> Option<Value<'p>> {
        match self.stack.last() {
            None | Some(Value::Mark) => None,
            Some(_) => self.stack.pop(),
        }
    }

    /// Pops every value above the topmost mark, in stack order, and the mark.
    fn pop_to_mark(&mut self) -> Option<Vec<Value<'p>>> {
        let at = self.stack.iter().rposition(|v| matches!(v, Value::Mark))?;
        let items = self.stack.split_off(at.saturating_add(1));
        self.stack.pop();
        Some(items)
    }

    /// The top value, unless the stack is empty or its top is a mark.
    fn top(&self) -> Option<&Value<'p>> {
        self.stack.last().filter(|v| !matches!(v, Value::Mark))
    }

    /// Marks a call result as used.
    fn consume(&mut self, value: &Value<'p>) {
        if let Value::Object(o) = value
            && let Some(call) = self.calls.get_mut(o.call)
        {
            call.used = true;
        }
    }

    fn consume_all(&mut self, values: &[Value<'p>]) {
        for v in values {
            self.consume(v);
        }
    }
}

/// Memo index of a memo opcode, as the expansion counters need it.
fn memo_index(op: &Opcode<'_>) -> Option<i64> {
    match op.operand {
        Operand::Int(i) => Some(i),
        Operand::Line(text) => parse_i64(text),
        _ => None,
    }
}

fn parse_i64(text: &[u8]) -> Option<i64> {
    std::str::from_utf8(text).ok()?.trim().parse().ok()
}

/// Little-endian two's complement of at most eight bytes (`LONG1`, `LONG4`).
fn le_signed(data: &[u8]) -> Option<i64> {
    if data.len() > 8 {
        return None;
    }
    let negative = data.last().is_some_and(|b| b & 0x80 != 0);
    let mut buf = if negative { [0xFF; 8] } else { [0; 8] };
    buf.get_mut(..data.len())?.copy_from_slice(data);
    Some(i64::from_le_bytes(buf))
}

/// Size of one array element for a `numpy.dtype` string, `None` for object
/// arrays (a nested pickle follows) or an unknown kind.
enum Itemsize {
    Object,
    Bytes(u64),
}

fn dtype_itemsize(descr: &str) -> Option<Itemsize> {
    let d = descr.trim_start_matches(['<', '>', '|', '=']);
    let mut chars = d.chars();
    let kind = chars.next()?;
    if kind == 'O' {
        return Some(Itemsize::Object);
    }
    let n: u64 = chars.as_str().parse().ok()?;
    match kind {
        'b' | 'i' | 'u' | 'f' | 'c' | 'M' | 'm' | 'S' | 'a' | 'V' => Some(Itemsize::Bytes(n)),
        'U' => n.checked_mul(4).map(Itemsize::Bytes),
        _ => None,
    }
}

/// `str.format` with automatic (`{}`) and numbered (`{0}`) fields only.
fn simple_format(fmt: &[u8], args: &[&[u8]]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut auto = 0usize;
    let mut rest = fmt;
    while let Some((&b, tail)) = rest.split_first() {
        match (b, tail) {
            (b'{', [b'{', more @ ..]) | (b'}', [b'}', more @ ..]) => {
                out.push(b);
                rest = more;
            }
            (b'{', _) => {
                let close = tail.iter().position(|&c| c == b'}')?;
                let field = tail.get(..close)?;
                let index = if field.is_empty() {
                    let i = auto;
                    auto = auto.saturating_add(1);
                    i
                } else {
                    std::str::from_utf8(field).ok()?.parse().ok()?
                };
                out.extend_from_slice(args.get(index)?);
                rest = tail.get(close.saturating_add(1)..)?;
            }
            (b'}', _) => return None,
            _ => {
                out.push(b);
                rest = tail;
            }
        }
        if out.len() > MAX_BUILT_TEXT {
            return None;
        }
    }
    Some(out)
}

/// One analysis of a pickle payload: its findings, globals and facts.
pub struct Scope<'b> {
    budget: &'b Budget,
    policy: &'static Policy,
    /// Nested-pickle depth of this payload (0 for the analysed object).
    depth: u32,
    /// Offset of the payload's first byte in the analysed object.
    base: u64,
    mem: Vec<Reservation<'b>>,
    mem_reserved: u64,
    mem_used: u64,
    pub findings: Findings,
    pub globals: Vec<GlobalEntry>,
    index: HashMap<(String, String), usize>,
    pub persistent_ids: Vec<String>,
    pub opcodes: u64,
    pub streams: u32,
    pub protocol: Option<u8>,
    pub broken_tail: bool,
    pub truncated: bool,
    pub limit: Option<Limit>,
}

impl<'b> Scope<'b> {
    pub fn new(budget: &'b Budget, policy: &'static Policy, depth: u32, base: u64) -> Self {
        Self {
            budget,
            policy,
            depth,
            base,
            mem: Vec::new(),
            mem_reserved: 0,
            mem_used: 0,
            findings: Findings::default(),
            globals: Vec::new(),
            index: HashMap::new(),
            persistent_ids: Vec::new(),
            opcodes: 0,
            streams: 0,
            protocol: None,
            broken_tail: false,
            truncated: false,
            limit: None,
        }
    }

    const fn at(&self, pos: usize) -> u64 {
        // usize fits u64 on every supported target.
        self.base.saturating_add(pos as u64)
    }

    fn set_limit(&mut self, limit: Limit) {
        if self.limit.is_none() {
            self.limit = Some(limit);
        }
    }

    /// Accounts VM state against the budget, in chunks of 1 MiB.
    fn charge(&mut self, bytes: u64) -> Result<(), Limit> {
        self.mem_used = self.mem_used.saturating_add(bytes);
        while self.mem_used > self.mem_reserved {
            self.mem.push(self.budget.alloc(MEM_CHUNK)?);
            self.mem_reserved = self.mem_reserved.saturating_add(MEM_CHUNK);
        }
        Ok(())
    }

    /// Runs every stream of `payload`. `legacy_magic`: the payload starts
    /// with the pickles of a legacy `PyTorch` file, the first of which must be
    /// the literal magic number. `cut`: the payload is a prefix of a larger
    /// object, so running off its end is the size limit, not a broken stream.
    /// `layout_streams`: the format writes this many pickles back to back
    /// (no PM-PKL-023 for them) and other data after them, which is not read.
    pub fn run(&mut self, payload: &[u8], legacy_magic: bool, cut: bool, layout_streams: Option<u32>) {
        let mut index = 0usize;
        let mut first = true;
        if payload.is_empty() {
            self.broken_tail = true;
            self.findings.add(Rule::BrokenStream, self.at(0), "empty pickle stream");
            return;
        }
        while index < payload.len() {
            if layout_streams.is_some_and(|n| self.streams >= n) {
                break;
            }
            if !first {
                let rest = payload.get(index..).unwrap_or_default();
                let window = rest.get(..rest.len().min(NEXT_STREAM_WINDOW)).unwrap_or(rest);
                let run = decode_run(window);
                if run.count < 3 && (run.end != RunEnd::Stop || run.count < 2) {
                    break;
                }
                if layout_streams.is_none() {
                    self.findings
                        .add(Rule::MultipleStreams, self.at(index), "pickle stream after STOP");
                }
            }
            self.streams = self.streams.saturating_add(1);
            match self.run_stream(payload, index, 0) {
                StreamEnd::Stop { next, magic, calls } => {
                    if first && legacy_magic && !magic && calls {
                        self.findings
                            .add(Rule::LegacyMagic, self.at(index), "legacy PyTorch magic number");
                    }
                    index = next;
                }
                StreamEnd::Broken(at) => {
                    if !cut {
                        self.broken_tail = true;
                        self.findings
                            .add(Rule::BrokenStream, self.at(at), "stream broken before STOP");
                    }
                    break;
                }
                StreamEnd::Limit(limit, at) => {
                    if matches!(limit, Limit::Steps { .. } | Limit::Depth { .. }) {
                        self.post_budget(payload, at);
                    }
                    self.set_limit(limit);
                    break;
                }
            }
            first = false;
        }
    }

    /// Judges every global by its strongest use: imports are judged here,
    /// calls were judged at their call sites.
    pub fn finish(&mut self) {
        let globals = std::mem::take(&mut self.globals);
        for g in &globals {
            let key = g.symbol();
            if self.policy.dunder(&g.module, &g.name) {
                self.findings.add(Rule::Dunder, g.offset, &key);
            }
            if self.policy.scanner(&g.module) {
                self.findings.add(Rule::Scanner, g.offset, &key);
            }
            if g.max_use == Use::Import {
                if self.policy.denied(&g.module, &g.name) {
                    self.findings.add(Rule::DangerousImport, g.offset, &key);
                } else if !self.policy.allowed(&g.module, &g.name, Use::Import) {
                    self.findings.add(Rule::NonAllowlistedImport, g.offset, &key);
                }
            }
        }
        self.globals = globals;
        if self.findings.dropped() {
            self.truncated = true;
        }
    }

    /// One step of the opcode budget, and the deadline every 4096 opcodes.
    fn tick(&mut self) -> Result<(), Limit> {
        self.budget.step(StepKind::PickleOpcodes, 1)?;
        self.opcodes = self.opcodes.saturating_add(1);
        if self.opcodes.is_multiple_of(CHECK_INTERVAL) {
            self.budget.check()?;
        }
        Ok(())
    }

    fn run_stream(&mut self, payload: &[u8], start: usize, joblib_depth: u32) -> StreamEnd {
        let mut st = Stream::new(start, joblib_depth);
        let mut index = start;
        let end = loop {
            if let Err(limit) = self.tick() {
                break StreamEnd::Limit(limit, index);
            }
            let Ok(op) = decode(payload, index) else {
                break StreamEnd::Broken(index);
            };
            self.structure(&mut st, &op, payload.len());
            st.expansion.record(&op, memo_index(&op));
            index = op.next;
            match self.exec(&mut st, payload, &op) {
                Ok(Flow::Continue) => {}
                Ok(Flow::Jump(next)) => index = next,
                Ok(Flow::Stop) => {
                    self.unused_results(&st);
                    let magic = matches!(
                        &st.result,
                        Some(Value::BigInt(b)) if b.as_bytes() == LEGACY_MAGIC_LE || b.as_bytes() == LEGACY_MAGIC_DECIMAL
                    );
                    let calls = !st.calls.is_empty() || st.modeled_calls > 0;
                    break StreamEnd::Stop {
                        next: index,
                        magic,
                        calls,
                    };
                }
                Ok(Flow::Broken) => break StreamEnd::Broken(op.pos),
                Ok(Flow::BrokenAt(at)) => break StreamEnd::Broken(at),
                Err(limit) => break StreamEnd::Limit(limit, op.pos),
            }
        };
        if let Some((trigger, pos)) = st.expansion.verdict() {
            self.findings.add(Rule::Expansion, self.at(pos), trigger.label());
        }
        end
    }

    /// Call results nothing consumed (PM-PKL-020).
    fn unused_results(&mut self, st: &Stream<'_>) {
        for call in st.calls.iter().filter(|c| !c.used) {
            self.findings.add(Rule::UnusedResult, self.at(call.pos), &call.key);
        }
    }

    /// `FRAME` mirroring (PM-PKL-022) and protocol structure (PM-PKL-021).
    fn structure(&mut self, st: &mut Stream<'_>, op: &Opcode<'_>, payload_len: usize) {
        if let Some(frame) = st.frame {
            let end = frame
                .start
                .saturating_add(usize::try_from(frame.len).unwrap_or(usize::MAX));
            if op.pos >= end {
                st.frame = None;
            } else if op.next > end {
                // CPython's C unpickler reads on past the frame, the Python one
                // refuses: the two loaders see different pickles.
                self.findings
                    .add(Rule::FrameDivergence, self.at(op.pos), "opcode runs past its FRAME");
                st.frame = None;
            } else if (op.op == opcode::STOP && op.next < end) || op.op == opcode::FRAME {
                self.findings.add(
                    Rule::FrameDivergence,
                    self.at(frame.pos),
                    "FRAME runs past a STOP or the next FRAME",
                );
                st.frame = None;
            }
        }
        match (op.op, op.operand) {
            (opcode::FRAME, Operand::Frame(len)) => {
                let remaining = u64::try_from(payload_len.saturating_sub(op.next)).unwrap_or(u64::MAX);
                if len > remaining {
                    self.findings.add(
                        Rule::StructuralTamper,
                        self.at(op.pos),
                        "FRAME longer than the rest of the stream",
                    );
                }
                st.frame = Some(Frame {
                    pos: op.pos,
                    start: op.next,
                    len,
                });
            }
            (opcode::PROTO, Operand::Int(version)) => {
                if op.pos != st.start {
                    self.findings
                        .add(Rule::StructuralTamper, self.at(op.pos), "misplaced PROTO");
                }
                if st.proto.is_some() {
                    self.findings
                        .add(Rule::StructuralTamper, self.at(op.pos), "duplicate PROTO");
                }
                let version = u8::try_from(version).unwrap_or(u8::MAX);
                st.proto = Some(version);
                if self.protocol.is_none() {
                    self.protocol = Some(version);
                }
            }
            _ => {}
        }
        if op.op != opcode::PROTO && op.protocol > st.proto.unwrap_or(1) {
            self.findings.add(
                Rule::StructuralTamper,
                self.at(op.pos),
                "opcode above the declared protocol",
            );
        }
    }

    fn exec<'p>(&mut self, st: &mut Stream<'p>, payload: &'p [u8], op: &Opcode<'p>) -> Result<Flow, Limit> {
        match op.op {
            opcode::STOP => Ok(Self::stop(st)),
            opcode::MARK | opcode::POP | opcode::POP_MARK | opcode::DUP => self.stack_op(st, op.op),
            opcode::NONE
            | opcode::NEWTRUE
            | opcode::NEWFALSE
            | opcode::FLOAT
            | opcode::BINFLOAT
            | opcode::INT
            | opcode::BININT
            | opcode::BININT1
            | opcode::BININT2
            | opcode::LONG
            | opcode::LONG1
            | opcode::LONG4 => self.number(st, op),
            opcode::STRING
            | opcode::BINSTRING
            | opcode::SHORT_BINSTRING
            | opcode::UNICODE
            | opcode::BINUNICODE
            | opcode::SHORT_BINUNICODE
            | opcode::BINUNICODE8
            | opcode::BINBYTES
            | opcode::SHORT_BINBYTES
            | opcode::BINBYTES8
            | opcode::BYTEARRAY8 => self.literal(st, op),
            opcode::EMPTY_TUPLE
            | opcode::TUPLE
            | opcode::TUPLE1
            | opcode::TUPLE2
            | opcode::TUPLE3
            | opcode::EMPTY_LIST
            | opcode::LIST
            | opcode::EMPTY_DICT
            | opcode::DICT
            | opcode::EMPTY_SET
            | opcode::FROZENSET => self.container(st, op.op),
            opcode::APPEND | opcode::APPENDS | opcode::SETITEM | opcode::SETITEMS | opcode::ADDITEMS => {
                self.mutate(st, op)
            }
            opcode::GET
            | opcode::BINGET
            | opcode::LONG_BINGET
            | opcode::PUT
            | opcode::BINPUT
            | opcode::LONG_BINPUT
            | opcode::MEMOIZE => self.memo_op(st, op),
            opcode::GLOBAL | opcode::STACK_GLOBAL | opcode::EXT1 | opcode::EXT2 | opcode::EXT4 => {
                self.reference(st, op)
            }
            opcode::REDUCE | opcode::NEWOBJ | opcode::NEWOBJ_EX | opcode::OBJ | opcode::INST => self.call_op(st, op),
            opcode::BUILD => self.build(st, payload, op),
            opcode::PERSID | opcode::BINPERSID => self.persistent(st, op),
            opcode::PROTO => Ok(match op.operand {
                // CPython refuses protocols it does not know.
                Operand::Int(v) if v > 5 => Flow::Broken,
                _ => Flow::Continue,
            }),
            opcode::FRAME => Ok(Flow::Continue),
            opcode::NEXT_BUFFER | opcode::READONLY_BUFFER => self.buffer(st, op.op),
            _ => Ok(Flow::Broken),
        }
    }

    fn stop(st: &mut Stream<'_>) -> Flow {
        let Some(result) = st.pop_value() else {
            return Flow::Broken;
        };
        st.consume(&result);
        st.result = Some(result);
        Flow::Stop
    }

    /// Pushes a value created by this opcode, accounting its heap bytes.
    fn push_new<'p>(&mut self, st: &mut Stream<'p>, value: Value<'p>) -> Result<(), Limit> {
        let cost = value.heap_cost();
        if cost > 0 {
            self.charge(cost)?;
        }
        self.push(st, value)
    }

    /// Pushes a value, within the stack cap.
    fn push<'p>(&self, st: &mut Stream<'p>, value: Value<'p>) -> Result<(), Limit> {
        let depth = u32::try_from(st.stack.len().saturating_add(1)).unwrap_or(u32::MAX);
        self.budget.depth(StepKind::PickleStack, depth)?;
        st.stack.push(value);
        Ok(())
    }

    fn stack_op(&self, st: &mut Stream<'_>, op: u8) -> Result<Flow, Limit> {
        match op {
            opcode::MARK => self.push(st, Value::Mark)?,
            opcode::POP => {
                // A POP on a mark pops the mark (CPython load_pop).
                if st.stack.pop().is_none() {
                    return Ok(Flow::Broken);
                }
            }
            opcode::POP_MARK => {
                if st.pop_to_mark().is_none() {
                    return Ok(Flow::Broken);
                }
            }
            _ => {
                let Some(top) = st.top().cloned() else {
                    return Ok(Flow::Broken);
                };
                self.push(st, top)?;
            }
        }
        Ok(Flow::Continue)
    }

    fn number<'p>(&mut self, st: &mut Stream<'p>, op: &Opcode<'p>) -> Result<Flow, Limit> {
        let value = match (op.op, op.operand) {
            (opcode::NONE, _) => Value::None,
            (opcode::NEWTRUE | opcode::NEWFALSE, _) | (opcode::INT, Operand::Line(b"00" | b"01")) => Value::Bool,
            (opcode::INT, Operand::Line(text)) => Value::Int(parse_i64(text)),
            (opcode::LONG, Operand::Line(text)) => {
                let digits = text.trim_ascii().strip_suffix(b"L").unwrap_or(text);
                parse_i64(digits).map_or_else(
                    || Value::BigInt(Blob::Owned(Rc::from(digits.trim_ascii()))),
                    |v| Value::Int(Some(v)),
                )
            }
            (opcode::LONG1 | opcode::LONG4, Operand::Data(data)) => {
                le_signed(data).map_or(Value::BigInt(Blob::Borrowed(data)), |v| Value::Int(Some(v)))
            }
            (_, Operand::Int(v)) => Value::Int(Some(v)),
            _ => Value::Float,
        };
        self.push_new(st, value)?;
        Ok(Flow::Continue)
    }

    fn literal<'p>(&mut self, st: &mut Stream<'p>, op: &Opcode<'p>) -> Result<Flow, Limit> {
        let (value, binary) = match (op.op, op.operand) {
            (opcode::STRING, Operand::Line(text)) => (
                Value::Text {
                    blob: Blob::Owned(Rc::from(opcode::string_literal(text))),
                    built: false,
                },
                true,
            ),
            (opcode::UNICODE, Operand::Line(text)) => (
                Value::Text {
                    blob: Blob::Owned(Rc::from(opcode::raw_unicode(text).into_bytes())),
                    built: false,
                },
                false,
            ),
            (opcode::BINSTRING | opcode::SHORT_BINSTRING, Operand::Data(data)) => (
                Value::Text {
                    blob: Blob::Borrowed(data),
                    built: false,
                },
                true,
            ),
            (opcode::BINUNICODE | opcode::SHORT_BINUNICODE | opcode::BINUNICODE8, Operand::Data(data)) => (
                Value::Text {
                    blob: Blob::Borrowed(data),
                    built: false,
                },
                false,
            ),
            (_, Operand::Data(data)) => (Value::Bytes(Blob::Borrowed(data)), true),
            _ => return Ok(Flow::Broken),
        };
        if let Value::Text { blob, .. } | Value::Bytes(blob) = &value {
            self.scan_literal(blob.as_bytes(), binary, op.pos);
        }
        self.push_new(st, value)?;
        Ok(Flow::Continue)
    }

    /// Looks for a nested pickle in a literal and analyses it (PM-PKL-030).
    fn scan_literal(&mut self, bytes: &[u8], binary: bool, pos: usize) {
        let cap_u64 = self.budget.limits().steps.steps(StepKind::PickleNested);
        let cap = usize::try_from(cap_u64).unwrap_or(usize::MAX);
        let want = u64::try_from(bytes.len()).unwrap_or(u64::MAX).min(cap_u64);
        let reservation = match self.budget.alloc(want) {
            Ok(r) => r,
            Err(limit) => {
                self.set_limit(limit);
                return;
            }
        };
        let Some(found) = nested::find(bytes, binary, cap) else {
            return;
        };
        let offset = self.at(pos);
        self.findings.add(Rule::Nested, offset, found.encoding.label());
        let depth = self.depth.saturating_add(1);
        if let Err(limit) = self.budget.depth(StepKind::PickleNested, depth) {
            self.set_limit(limit);
            return;
        }
        let mut inner = Self::new(self.budget, self.policy, depth, 0);
        inner.run(&found.bytes, false, found.truncated, None);
        inner.finish();
        drop(reservation);
        let label = format!("nested {} pickle at offset {offset}", found.encoding.label());
        for f in inner.findings.into_list() {
            let mut lifted = ModelFinding::new(f.rule().clone(), f.evidence().clone()).with_inner(&label);
            for l in f.inner() {
                lifted = lifted.with_inner(l);
            }
            self.findings.push(lifted);
        }
        if let Some(limit) = inner.limit {
            self.set_limit(limit);
        }
        if found.truncated {
            self.set_limit(Limit::Steps {
                what: StepKind::PickleNested,
                limit: cap_u64,
            });
        }
    }

    fn container(&mut self, st: &mut Stream<'_>, op: u8) -> Result<Flow, Limit> {
        let items = match op {
            opcode::EMPTY_TUPLE | opcode::EMPTY_LIST | opcode::EMPTY_DICT | opcode::EMPTY_SET => Vec::new(),
            opcode::TUPLE1 | opcode::TUPLE2 | opcode::TUPLE3 => {
                let n = usize::from(op - opcode::TUPLE1).saturating_add(1);
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    let Some(v) = st.pop_value() else {
                        return Ok(Flow::Broken);
                    };
                    items.push(v);
                }
                items.reverse();
                items
            }
            _ => {
                let Some(items) = st.pop_to_mark() else {
                    return Ok(Flow::Broken);
                };
                items
            }
        };
        st.consume_all(&items);
        let value = match op {
            opcode::EMPTY_LIST | opcode::LIST => Value::List(Seq::new(items)),
            opcode::EMPTY_DICT | opcode::DICT => {
                if items.len() % 2 != 0 {
                    return Ok(Flow::Broken);
                }
                Value::Dict(Seq::new(items))
            }
            opcode::EMPTY_SET | opcode::FROZENSET => Value::Set,
            _ => Value::Tuple(Seq::new(items)),
        };
        self.push_new(st, value)?;
        Ok(Flow::Continue)
    }

    /// `APPEND`, `APPENDS`, `SETITEM`, `SETITEMS`, `ADDITEMS`: the target's
    /// method runs (`CPython` calls `append`, `extend`, `__setitem__` or `add`
    /// of any object).
    fn mutate<'p>(&mut self, st: &mut Stream<'p>, op: &Opcode<'p>) -> Result<Flow, Limit> {
        let items = match op.op {
            opcode::APPEND => st.pop_value().map(|v| vec![v]),
            opcode::SETITEM => st.pop_value().and_then(|v| st.pop_value().map(|k| vec![k, v])),
            _ => st.pop_to_mark(),
        };
        let Some(items) = items else {
            return Ok(Flow::Broken);
        };
        if op.op == opcode::SETITEMS && items.len() % 2 != 0 {
            return Ok(Flow::Broken);
        }
        st.consume_all(&items);
        let method = match op.op {
            opcode::APPEND => "append",
            opcode::APPENDS => "extend",
            opcode::ADDITEMS => "add",
            _ => "__setitem__",
        };
        let target = match st.stack.last_mut() {
            None | Some(Value::Mark) => return Ok(Flow::Broken),
            Some(Value::List(seq) | Value::Dict(seq)) => {
                let before = seq.items().map_or(0, <[Value<'_>]>::len);
                seq.extend(items);
                let after = seq.items().map_or(0, <[Value<'_>]>::len);
                let added = u64::try_from(after.saturating_sub(before)).unwrap_or(u64::MAX);
                return self.charge(added.saturating_mul(48)).map(|()| Flow::Continue);
            }
            Some(Value::Object(o)) => o.class,
            Some(Value::Global(g)) => {
                let id = g.id;
                self.use_global(id, Use::Call, op.pos);
                return Ok(Flow::Continue);
            }
            Some(_) => None,
        };
        if let Some(class) = target {
            self.method_call(class, method, op.pos);
        }
        Ok(Flow::Continue)
    }

    /// A method of an instance of `class` runs: judged by the denylist only.
    fn method_call(&mut self, class: GlobalRef, method: &str, pos: usize) {
        let Some(g) = self.globals.get(class.id) else {
            return;
        };
        let name = if g.name.is_empty() {
            method.to_owned()
        } else {
            format!("{}.{method}", g.name)
        };
        if self.policy.denied(&g.module, &name) {
            let key = symbol(&g.module, &name);
            self.findings.add(Rule::DangerousCall, self.at(pos), &key);
        }
    }

    fn memo_op<'p>(&mut self, st: &mut Stream<'p>, op: &Opcode<'p>) -> Result<Flow, Limit> {
        let index = if op.op == opcode::MEMOIZE {
            i64::try_from(st.memo.len()).unwrap_or(i64::MAX)
        } else {
            match memo_index(op) {
                Some(i) if i >= 0 => i,
                _ => return Ok(Flow::Broken),
            }
        };
        if matches!(op.op, opcode::GET | opcode::BINGET | opcode::LONG_BINGET) {
            // CPython: a missing memo key is an error that ends the stream.
            let Some(value) = st.memo.get(&index).cloned() else {
                return Ok(Flow::Broken);
            };
            self.push(st, value)?;
            return Ok(Flow::Continue);
        }
        let Some(top) = st.top().cloned() else {
            return Ok(Flow::Broken);
        };
        if !st.memo.contains_key(&index) {
            self.budget.step(StepKind::PickleMemo, 1)?;
            self.charge(MEMO_SLOT)?;
        }
        st.memo.insert(index, top);
        Ok(Flow::Continue)
    }

    /// Records a global reference; one table entry per module and name.
    fn global(&mut self, module: String, name: String, pos: usize, built: bool) -> Result<GlobalRef, Limit> {
        let key = (module, name);
        if let Some(&id) = self.index.get(&key) {
            if let Some(g) = self.globals.get_mut(id) {
                g.built |= built;
            }
            return Ok(GlobalRef { id });
        }
        let names = u64::try_from(key.0.len().saturating_add(key.1.len())).unwrap_or(u64::MAX);
        self.charge(GLOBAL_SLOT.saturating_add(names.saturating_mul(2)))?;
        let id = self.globals.len();
        self.globals.push(GlobalEntry {
            module: key.0.clone(),
            name: key.1.clone(),
            offset: self.at(pos),
            max_use: Use::Import,
            built,
        });
        self.index.insert(key, id);
        Ok(GlobalRef { id })
    }

    /// A built global that resolves to a denylisted or dunder name (PM-PKL-012).
    fn check_built(&mut self, g: GlobalRef, pos: usize) {
        let Some(entry) = self.globals.get(g.id) else {
            return;
        };
        if self.policy.denied(&entry.module, &entry.name) || self.policy.dunder(&entry.module, &entry.name) {
            let key = entry.symbol();
            self.findings.add(Rule::ConstructedName, self.at(pos), &key);
        }
    }

    fn reference<'p>(&mut self, st: &mut Stream<'p>, op: &Opcode<'p>) -> Result<Flow, Limit> {
        match (op.op, op.operand) {
            (opcode::GLOBAL, Operand::Lines(module, name)) => {
                let g = self.global(lossy(module), lossy(name), op.pos, false)?;
                self.push(st, Value::Global(g))?;
            }
            (opcode::STACK_GLOBAL, _) => {
                let (Some(name), Some(module)) = (st.pop_value(), st.pop_value()) else {
                    return Ok(Flow::Broken);
                };
                st.consume(&name);
                st.consume(&module);
                match (module.text_blob(), name.text_blob()) {
                    (Some(m), Some(n)) => {
                        let built = module.is_built_text() || name.is_built_text();
                        let g = self.global(m.text(), n.text(), op.pos, built)?;
                        if built {
                            self.check_built(g, op.pos);
                        }
                        self.push(st, Value::Global(g))?;
                    }
                    _ => {
                        self.findings.add(
                            Rule::UnresolvedStackGlobal,
                            self.at(op.pos),
                            "STACK_GLOBAL operands are not string constants",
                        );
                        self.push(st, Value::Opaque)?;
                    }
                }
            }
            (_, Operand::Int(code)) => {
                let key = format!("copyreg extension {code}");
                self.findings.add(Rule::Extension, self.at(op.pos), &key);
                self.push(st, Value::Extension(code))?;
            }
            _ => return Ok(Flow::Broken),
        }
        Ok(Flow::Continue)
    }

    fn call_op<'p>(&mut self, st: &mut Stream<'p>, op: &Opcode<'p>) -> Result<Flow, Limit> {
        let (callee, args, use_) = match (op.op, op.operand) {
            (opcode::REDUCE | opcode::NEWOBJ, _) => {
                let (Some(args), Some(callee)) = (st.pop_value(), st.pop_value()) else {
                    return Ok(Flow::Broken);
                };
                let use_ = if op.op == opcode::REDUCE {
                    Use::Call
                } else {
                    Use::Construct
                };
                st.consume(&args);
                (callee, args.seq_items().map(<[Value<'p>]>::to_vec), use_)
            }
            (opcode::NEWOBJ_EX, _) => {
                let (Some(kwargs), Some(args), Some(callee)) = (st.pop_value(), st.pop_value(), st.pop_value()) else {
                    return Ok(Flow::Broken);
                };
                st.consume(&kwargs);
                st.consume(&args);
                (callee, args.seq_items().map(<[Value<'p>]>::to_vec), Use::Construct)
            }
            (opcode::OBJ, _) => {
                let Some(mut items) = st.pop_to_mark() else {
                    return Ok(Flow::Broken);
                };
                if items.is_empty() {
                    return Ok(Flow::Broken);
                }
                let callee = items.remove(0);
                (callee, Some(items), Use::Call)
            }
            (opcode::INST, Operand::Lines(module, name)) => {
                let Some(items) = st.pop_to_mark() else {
                    return Ok(Flow::Broken);
                };
                let g = self.global(lossy(module), lossy(name), op.pos, false)?;
                (Value::Global(g), Some(items), Use::Call)
            }
            _ => return Ok(Flow::Broken),
        };
        let result = self.call(st, callee, args, use_, op.pos)?;
        self.push_new(st, result)?;
        Ok(Flow::Continue)
    }

    /// One call site: judges the callable and returns the modelled result.
    fn call<'p>(
        &mut self,
        st: &mut Stream<'p>,
        callee: Value<'p>,
        args: Option<Vec<Value<'p>>>,
        use_: Use,
        pos: usize,
    ) -> Result<Value<'p>, Limit> {
        st.consume(&callee);
        if let Some(a) = &args {
            st.consume_all(a);
        }
        let class = match &callee {
            Value::Global(g) => {
                self.use_global(g.id, use_, pos);
                self.invoke_args(*g, args.as_deref(), pos);
                if let Some(modelled) = self.model(*g, args.as_deref(), use_, pos)? {
                    st.modeled_calls = st.modeled_calls.saturating_add(1);
                    return Ok(modelled);
                }
                Some(*g)
            }
            Value::StrMethod { recv, method } => {
                st.modeled_calls = st.modeled_calls.saturating_add(1);
                let built = Self::str_method(recv.as_bytes(), *method, args.as_deref());
                return self.built_text(built);
            }
            Value::Object(o) => {
                if let Some(c) = o.class {
                    self.method_call(c, "__call__", pos);
                }
                self.findings
                    .add(Rule::NonAllowlistedCall, self.at(pos), "call of a constructed object");
                None
            }
            Value::Extension(code) => {
                let key = format!("copyreg extension {code}");
                self.findings.add(Rule::NonAllowlistedCall, self.at(pos), &key);
                None
            }
            _ => {
                self.findings
                    .add(Rule::NonAllowlistedCall, self.at(pos), "unresolved callable");
                None
            }
        };
        let key = class
            .and_then(|g| self.globals.get(g.id))
            .map_or_else(|| "unresolved callable".to_owned(), GlobalEntry::symbol);
        self.charge(CALL_SLOT)?;
        let call = st.calls.len();
        st.calls.push(CallSite { pos, key, used: false });
        Ok(Value::Object(Object {
            call,
            class,
            args: args.map(Rc::new),
        }))
    }

    /// Strongest use of a global; calls and constructions are judged now.
    fn use_global(&mut self, id: usize, use_: Use, pos: usize) {
        let Some(g) = self.globals.get_mut(id) else {
            return;
        };
        g.max_use = g.max_use.max(use_);
        if use_ == Use::Import {
            return;
        }
        let (module, name) = (g.module.clone(), g.name.clone());
        let key = symbol(&module, &name);
        if self.policy.denied(&module, &name) {
            self.findings.add(Rule::DangerousCall, self.at(pos), &key);
        } else if !self.policy.allowed(&module, &name, use_) {
            self.findings.add(Rule::NonAllowlistedCall, self.at(pos), &key);
        }
    }

    /// Globals passed to a callable that calls its arguments are used too.
    fn invoke_args(&mut self, callee: GlobalRef, args: Option<&[Value<'_>]>, pos: usize) {
        let Some(g) = self.globals.get(callee.id) else {
            return;
        };
        let Some(invoker) = self.policy.invoker(&g.module, &g.name) else {
            return;
        };
        let Some(args) = args else {
            return;
        };
        for &i in &invoker.args {
            if let Some(Value::Global(a)) = args.get(i) {
                self.use_global(a.id, invoker.use_, pos);
            }
        }
    }

    /// Results the VM computes instead of an opaque object: `getattr`,
    /// `__import__`, `importlib.import_module`, `str.join`, `str.format`.
    fn model<'p>(
        &mut self,
        callee: GlobalRef,
        args: Option<&[Value<'p>]>,
        use_: Use,
        pos: usize,
    ) -> Result<Option<Value<'p>>, Limit> {
        let (Some(g), Some(args), Use::Call) = (self.globals.get(callee.id), args, use_) else {
            return Ok(None);
        };
        let module = if matches!(g.module.as_str(), "__builtin__" | "__builtins__") {
            "builtins"
        } else {
            g.module.as_str()
        };
        match (module, g.name.as_str(), args) {
            ("builtins", "getattr", [target, attr, ..]) => self.getattr(target, attr, pos),
            ("builtins", "__import__", [Value::Text { blob, .. }, ..])
            | ("importlib", "import_module", [Value::Text { blob, .. }, ..]) => {
                let g = self.global(blob.text(), String::new(), pos, true)?;
                self.check_built(g, pos);
                Ok(Some(Value::Global(g)))
            }
            ("builtins", "str.join", [Value::Text { blob, .. }, rest @ ..]) => {
                let built = Self::str_method(blob.as_bytes(), StrMethod::Join, Some(rest));
                self.built_text(built).map(Some)
            }
            ("builtins", "str.format", [Value::Text { blob, .. }, rest @ ..]) => {
                let built = Self::str_method(blob.as_bytes(), StrMethod::Format, Some(rest));
                self.built_text(built).map(Some)
            }
            _ => Ok(None),
        }
    }

    /// `getattr(target, "attr")` on a global or on constant text.
    fn getattr<'p>(&mut self, target: &Value<'p>, attr: &Value<'p>, pos: usize) -> Result<Option<Value<'p>>, Limit> {
        let Some(attr) = attr.text_blob().map(Blob::text) else {
            return Ok(None);
        };
        match target {
            Value::Global(t) => {
                let Some(entry) = self.globals.get(t.id) else {
                    return Ok(None);
                };
                let module = entry.module.clone();
                let name = if entry.name.is_empty() {
                    attr
                } else {
                    format!("{}.{attr}", entry.name)
                };
                let g = self.global(module, name, pos, true)?;
                self.check_built(g, pos);
                Ok(Some(Value::Global(g)))
            }
            Value::Text { blob, .. } => Ok(match attr.as_str() {
                "join" => Some(Value::StrMethod {
                    recv: blob.clone(),
                    method: StrMethod::Join,
                }),
                "format" => Some(Value::StrMethod {
                    recv: blob.clone(),
                    method: StrMethod::Format,
                }),
                _ => None,
            }),
            _ => Ok(None),
        }
    }

    /// `recv.join(items)` or `recv.format(*args)` on constant text.
    fn str_method(recv: &[u8], method: StrMethod, args: Option<&[Value<'_>]>) -> Option<Vec<u8>> {
        let args = args?;
        match method {
            StrMethod::Join => {
                let items = args.first()?.seq_items()?;
                let mut out = Vec::new();
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.extend_from_slice(recv);
                    }
                    out.extend_from_slice(item.text_blob()?.as_bytes());
                    if out.len() > MAX_BUILT_TEXT {
                        return None;
                    }
                }
                Some(out)
            }
            StrMethod::Format => {
                let texts: Option<Vec<&[u8]>> = args.iter().map(|a| a.text_blob().map(Blob::as_bytes)).collect();
                simple_format(recv, &texts?)
            }
        }
    }

    /// Constructed text, or an opaque value when it could not be computed.
    fn built_text<'p>(&mut self, built: Option<Vec<u8>>) -> Result<Value<'p>, Limit> {
        let Some(bytes) = built else {
            return Ok(Value::Opaque);
        };
        self.charge(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
        Ok(Value::Text {
            blob: Blob::Owned(Rc::from(bytes)),
            built: true,
        })
    }

    fn build<'p>(&mut self, st: &mut Stream<'p>, payload: &'p [u8], op: &Opcode<'p>) -> Result<Flow, Limit> {
        let Some(state) = st.pop_value() else {
            return Ok(Flow::Broken);
        };
        st.consume(&state);
        let object = match st.top() {
            None => return Ok(Flow::Broken),
            // BUILD on a class or module object sets its attributes.
            Some(Value::Global(g)) => {
                let id = g.id;
                self.use_global(id, Use::Call, op.pos);
                return Ok(Flow::Continue);
            }
            Some(Value::Object(o)) => o.clone(),
            Some(_) => return Ok(Flow::Continue),
        };
        let Some(class) = object.class else {
            return Ok(Flow::Continue);
        };
        self.use_global(class.id, Use::Construct, op.pos);
        let wrapper = self.globals.get(class.id).is_some_and(|g| {
            g.name == "NumpyArrayWrapper"
                && matches!(
                    g.module.as_str(),
                    "joblib.numpy_pickle" | "sklearn.externals.joblib.numpy_pickle"
                )
        });
        if wrapper {
            return self.joblib_array(st, payload, &state, op.next);
        }
        Ok(Flow::Continue)
    }

    /// The array bytes joblib writes straight after a `NumpyArrayWrapper`:
    /// skipped for plain dtypes, analysed as an inner pickle stream for object
    /// arrays (joblib `NumpyArrayWrapper.read_array`).
    fn joblib_array<'p>(
        &mut self,
        st: &mut Stream<'p>,
        payload: &'p [u8],
        state: &Value<'p>,
        next: usize,
    ) -> Result<Flow, Limit> {
        let shape = state.dict_get("shape").and_then(Value::seq_items);
        let count = shape.and_then(|dims| {
            dims.iter()
                .try_fold(1u64, |acc, d| acc.checked_mul(u64::try_from(d.int()?).ok()?))
        });
        let descr = state
            .dict_get("dtype")
            .and_then(|d| match d {
                Value::Object(o) => o.args.as_deref().and_then(|a| a.first()),
                _ => None,
            })
            .and_then(Value::text_blob)
            .map(Blob::text);
        let (Some(count), Some(itemsize)) = (count, descr.as_deref().and_then(dtype_itemsize)) else {
            return Err(Limit::unsupported("joblib array without a readable shape or dtype"));
        };
        // The wrapper is replaced by the array it describes.
        if let Some(wrapper) = st.stack.pop() {
            st.consume(&wrapper);
        }
        self.push(st, Value::Opaque)?;
        match itemsize {
            Itemsize::Object if count == 0 => Ok(Flow::Continue),
            Itemsize::Object => {
                let depth = self.depth.saturating_add(st.joblib_depth).saturating_add(1);
                self.budget.depth(StepKind::PickleNested, depth)?;
                match self.run_stream(payload, next, st.joblib_depth.saturating_add(1)) {
                    StreamEnd::Stop { next, .. } => Ok(Flow::Jump(next)),
                    StreamEnd::Broken(at) => Ok(Flow::BrokenAt(at)),
                    StreamEnd::Limit(limit, _) => Err(limit),
                }
            }
            Itemsize::Bytes(size) => {
                let mut at = next;
                if state
                    .dict_get("numpy_array_alignment_bytes")
                    .is_some_and(|v| !matches!(v, Value::None))
                {
                    let Some(&pad) = payload.get(at) else {
                        return Ok(Flow::BrokenAt(at));
                    };
                    at = at.saturating_add(1).saturating_add(usize::from(pad));
                }
                let len = count
                    .checked_mul(size)
                    .and_then(|n| usize::try_from(n).ok())
                    .and_then(|n| at.checked_add(n));
                match len {
                    Some(end) if end <= payload.len() => Ok(Flow::Jump(end)),
                    _ => Ok(Flow::BrokenAt(payload.len())),
                }
            }
        }
    }

    fn persistent<'p>(&mut self, st: &mut Stream<'p>, op: &Opcode<'p>) -> Result<Flow, Limit> {
        if op.op == opcode::PERSID {
            self.findings.add(
                Rule::PersistentId,
                self.at(op.pos),
                "PERSID outside the PyTorch storage layout",
            );
        } else {
            let Some(pid) = st.pop_value() else {
                return Ok(Flow::Broken);
            };
            st.consume(&pid);
            // PyTorch: ('storage', storage_type, key, location, numel).
            let key = match pid.seq_items() {
                Some(
                    [
                        Value::Text { blob: tag, .. },
                        _,
                        Value::Text { blob: key, .. },
                        _,
                        _,
                        ..,
                    ],
                ) if tag.as_bytes() == b"storage" => Some(key.text()),
                _ => None,
            };
            match key {
                Some(key) if self.persistent_ids.len() < MAX_PERSISTENT_IDS => {
                    self.charge(u64::try_from(key.len()).unwrap_or(u64::MAX).saturating_add(24))?;
                    self.persistent_ids.push(key);
                }
                Some(_) => self.truncated = true,
                None => self.findings.add(
                    Rule::PersistentId,
                    self.at(op.pos),
                    "BINPERSID outside the PyTorch storage layout",
                ),
            }
        }
        self.push(st, Value::Persistent)?;
        Ok(Flow::Continue)
    }

    fn buffer(&self, st: &mut Stream<'_>, op: u8) -> Result<Flow, Limit> {
        if op == opcode::NEXT_BUFFER {
            self.push(st, Value::Buffer)?;
        } else if st.top().is_none() {
            return Ok(Flow::Broken);
        }
        Ok(Flow::Continue)
    }

    /// After the opcode budget: global references in the rest of the payload,
    /// found by a bounded raw scan, judged as imports (`ModelAudit` post-budget scan).
    fn post_budget(&mut self, payload: &[u8], at: usize) {
        let tail = payload.get(at..).unwrap_or_default();
        let found = match post_budget::scan(tail, self.budget) {
            Ok(found) => found,
            Err(limit) => {
                self.set_limit(limit);
                return;
            }
        };
        for r in found {
            let offset = self.at(at.saturating_add(r.offset));
            let key = symbol(&r.module, &r.name);
            if self.policy.dunder(&r.module, &r.name) {
                self.findings.add(Rule::Dunder, offset, &key);
            }
            if self.policy.scanner(&r.module) {
                self.findings.add(Rule::Scanner, offset, &key);
            }
            if self.policy.denied(&r.module, &r.name) {
                self.findings.add(Rule::DangerousImport, offset, &key);
            }
        }
    }
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
