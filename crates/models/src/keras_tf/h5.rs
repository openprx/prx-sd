//! A bounded HDF5 walker for Keras `.h5` files (design 5.2, MF8).
//!
//! The root
//! attributes `model_config`, `training_config`, `keras_version` and
//! `backend`, and the link structure (external links, soft links, virtual
//! datasets, external raw-data storage). No dataset is read.
//!
//! Choice recorded (MF8): an own walker, not the `hdf5-reader` crate. The walk
//! needs ten percent of the format (superblock v0 to v3, object headers v1 and
//! v2, attribute and link messages, the v1 group B-tree and symbol nodes, the
//! global heap for variable-length strings), every read goes through the
//! budgeted source with a bounds check against the file size, and nothing a
//! file says is trusted: counts, depths and visited objects are capped, and a
//! feature the walker does not follow (dense link or attribute storage,
//! shared messages) is reported so that the run is incomplete, never clean.

use std::collections::BTreeSet;

use super::{H5Link, H5LinkKind};
use crate::budget::{Limit, StepKind};
use crate::proto::{Reader, Stop};

const SIGNATURE: [u8; 8] = *b"\x89HDF\r\n\x1a\n";
/// Largest attribute value read.
pub const ATTR_CAP: u64 = 64 * 1024 * 1024;
/// Largest single structure read (an object header chunk, a node, a heap).
const READ_CAP: u64 = 64 * 1024 * 1024;
/// Objects visited, messages per object and chunks per object.
const OBJECT_CAP: u64 = 100_000;
const MESSAGE_CAP: usize = 65_536;
const CHUNK_CAP: usize = 1024;
/// Links kept.
const LINK_CAP: usize = 10_000;
/// Longest link value or name read.
const NAME_CAP: u64 = 4096;
const NAME_CAP_USIZE: usize = 4096;
/// Attributes the walk keeps.
const WANTED: [&str; 4] = ["model_config", "training_config", "keras_version", "backend"];

const MSG_LINK_INFO: u16 = 0x02;
const MSG_EXTERNAL_FILES: u16 = 0x07;
const MSG_LAYOUT: u16 = 0x08;
const MSG_LINK: u16 = 0x06;
const MSG_ATTRIBUTE: u16 = 0x0C;
const MSG_CONTINUATION: u16 = 0x10;
const MSG_SYMBOL_TABLE: u16 = 0x11;
const MSG_ATTRIBUTE_INFO: u16 = 0x15;

/// What the walk found.
#[derive(Debug, Default)]
pub struct H5Found {
    /// Wanted root attributes: name and value bytes.
    pub attrs: Vec<(String, Vec<u8>)>,
    pub links: Vec<H5Link>,
    pub objects: u64,
    /// Features the walk did not follow; the run is incomplete when any.
    pub unsupported: BTreeSet<&'static str>,
}

const fn malformed<T>(why: &'static str) -> Result<T, Stop> {
    Err(Stop::Malformed(why))
}

/// Little-endian cursor over a buffer.
struct Cur<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Cur<'a> {
    const fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Stop> {
        let end = self.pos.checked_add(n).ok_or(Stop::Malformed("field overflows"))?;
        let s = self
            .b
            .get(self.pos..end)
            .ok_or(Stop::Malformed("field runs past its structure"))?;
        self.pos = end;
        Ok(s)
    }

    /// An unsigned little-endian integer of `n` bytes (1 to 8).
    fn uint(&mut self, n: usize) -> Result<u64, Stop> {
        if n == 0 || n > 8 {
            return malformed("integer size");
        }
        let mut v = 0u64;
        for (i, byte) in self.take(n)?.iter().enumerate() {
            v |= u64::from(*byte) << (8 * i);
        }
        Ok(v)
    }

    fn u8(&mut self) -> Result<u8, Stop> {
        Ok(u8::try_from(self.uint(1)?).unwrap_or(0))
    }

    fn u16(&mut self) -> Result<u16, Stop> {
        Ok(u16::try_from(self.uint(2)?).unwrap_or(0))
    }

    fn skip(&mut self, n: usize) -> Result<(), Stop> {
        self.take(n).map(|_| ())
    }

    fn rest(&self) -> &'a [u8] {
        self.b.get(self.pos..).unwrap_or_default()
    }
}

/// Sizes and addressing of the file.
#[derive(Debug, Clone, Copy)]
struct Sb {
    /// Size of offsets and lengths in bytes.
    o: usize,
    l: usize,
    base: u64,
    root: u64,
    size: u64,
}

const fn undefined(addr: u64, o: usize) -> bool {
    match o {
        8 => addr == u64::MAX,
        1..=7 => addr == (1u64 << (8 * o)) - 1,
        _ => true,
    }
}

/// Walks `r.src`.
pub fn walk(r: &mut Reader<'_>) -> Result<H5Found, Stop> {
    let size = r.src.len();
    let sb_pos = find_superblock(r, size)?;
    let sb = superblock(r, sb_pos, size)?;
    let mut w = Walk {
        r,
        sb,
        found: H5Found::default(),
        seen: BTreeSet::new(),
    };
    w.object(sb.root, "", 1, true)?;
    Ok(w.found)
}

/// The superblock is at 0, 512, 1024, 2048, ... (the user block is a power of two).
fn find_superblock(r: &Reader<'_>, size: u64) -> Result<u64, Stop> {
    let mut at = 0u64;
    while at.checked_add(8).is_some_and(|e| e <= size) {
        r.b.check()?;
        let mut sig = [0u8; 8];
        r.src.read_exact_at(at, &mut sig)?;
        if sig == SIGNATURE {
            return Ok(at);
        }
        at = if at == 0 { 512 } else { at.saturating_mul(2) };
    }
    malformed("no HDF5 superblock")
}

fn superblock(r: &mut Reader<'_>, at: u64, size: u64) -> Result<Sb, Stop> {
    let avail = size.saturating_sub(at).min(128);
    let bytes = r.bytes(at, avail)?;
    let mut c = Cur::new(&bytes);
    c.skip(8)?;
    let version = c.u8()?;
    let (o, l, base_field, root) = match version {
        0 | 1 => {
            c.skip(3)?;
            c.skip(1)?;
            let o = usize::from(c.u8()?);
            let l = usize::from(c.u8()?);
            c.skip(1 + 4 + 4)?;
            if version == 1 {
                c.skip(4)?;
            }
            let base = c.uint(o)?;
            c.skip(o * 3)?;
            // Root symbol table entry: link name offset, object header address.
            c.skip(o)?;
            let root = c.uint(o)?;
            (o, l, base, root)
        }
        2 | 3 => {
            let o = usize::from(c.u8()?);
            let l = usize::from(c.u8()?);
            c.skip(1)?;
            let base = c.uint(o)?;
            c.skip(o * 2)?;
            let root = c.uint(o)?;
            (o, l, base, root)
        }
        _ => return malformed("unknown HDF5 superblock version"),
    };
    if !matches!(o, 1 | 2 | 4 | 8) || !matches!(l, 1 | 2 | 4 | 8) {
        return malformed("unsupported offset or length size");
    }
    let base = if base_field == 0 { at } else { base_field };
    Ok(Sb { o, l, base, root, size })
}

struct Walk<'r, 'a> {
    r: &'r mut Reader<'a>,
    sb: Sb,
    found: H5Found,
    seen: BTreeSet<u64>,
}

/// One header message.
struct Msg {
    typ: u16,
    shared: bool,
    data: Vec<u8>,
}

/// A continuation chunk: relative address and length.
type Chunk = (u64, u64);

/// Text up to the first NUL, lossy.
fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&c| c == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(bytes.get(..end).unwrap_or_default()).into_owned()
}

fn join(path: &str, name: &str) -> String {
    format!("{path}/{name}")
}

impl Walk<'_, '_> {
    /// `len` bytes at the relative address `addr`, inside the file.
    fn read(&mut self, addr: u64, len: u64) -> Result<Vec<u8>, Stop> {
        let abs = self
            .sb
            .base
            .checked_add(addr)
            .ok_or(Stop::Malformed("address overflows"))?;
        let end = abs.checked_add(len).filter(|e| *e <= self.sb.size);
        if end.is_none() || len > READ_CAP {
            return malformed("structure runs past the file");
        }
        self.r.bytes(abs, len)
    }

    /// `len` bytes at `addr`, fewer at the end of the file.
    fn read_up_to(&mut self, addr: u64, len: u64) -> Result<Vec<u8>, Stop> {
        let abs = self
            .sb
            .base
            .checked_add(addr)
            .ok_or(Stop::Malformed("address overflows"))?;
        let avail = self.sb.size.saturating_sub(abs).min(len);
        self.r.bytes(abs, avail)
    }

    fn push_link(&mut self, kind: H5LinkKind, path: &str, target: String) {
        if self.found.links.len() < LINK_CAP {
            self.found.links.push(H5Link {
                kind,
                path: path.to_owned(),
                target,
            });
        }
    }

    /// One node of a structure walk: a step, and the depth.
    fn node(&mut self, depth: u32) -> Result<(), Stop> {
        self.r.b.depth(StepKind::ProtoDepth, depth)?;
        self.r.b.step(StepKind::ProtoNodes, 1)?;
        self.r.tick()
    }

    /// Visits the object whose header is at `addr`.
    fn object(&mut self, addr: u64, path: &str, depth: u32, root: bool) -> Result<(), Stop> {
        if undefined(addr, self.sb.o) || !self.seen.insert(addr) {
            return Ok(());
        }
        self.r.charge(48)?;
        self.node(depth)?;
        self.found.objects = self.found.objects.saturating_add(1);
        if self.found.objects > OBJECT_CAP {
            return Err(Stop::Limit(Limit::Steps {
                what: StepKind::ProtoNodes,
                limit: OBJECT_CAP,
            }));
        }
        for m in self.header(addr)? {
            if m.shared {
                self.found.unsupported.insert("HDF5 shared header messages");
                continue;
            }
            self.message(&m, path, depth, root)?;
        }
        Ok(())
    }

    fn message(&mut self, m: &Msg, path: &str, depth: u32, root: bool) -> Result<(), Stop> {
        match m.typ {
            MSG_ATTRIBUTE if root => self.attribute(&m.data),
            MSG_ATTRIBUTE_INFO if root => self.attribute_info(&m.data),
            MSG_SYMBOL_TABLE => self.symbol_table(&m.data, path, depth),
            MSG_LINK => self.link(&m.data, path, depth),
            MSG_LINK_INFO => self.link_info(&m.data),
            MSG_LAYOUT => self.layout(&m.data, path),
            MSG_EXTERNAL_FILES => {
                self.push_link(H5LinkKind::ExternalStorage, path, String::new());
                Ok(())
            }
            _ => Ok(()),
        }
    }

    // ---- object headers ----

    /// All messages of the header at `addr`, continuations followed.
    fn header(&mut self, addr: u64) -> Result<Vec<Msg>, Stop> {
        let prefix = self.read_up_to(addr, 64)?;
        let v2 = prefix.starts_with(b"OHDR");
        let mut c = Cur::new(&prefix);
        let mut flags = 0u8;
        let (start, len) = if v2 {
            c.skip(4)?;
            if c.u8()? != 2 {
                return malformed("unknown object header version");
            }
            flags = c.u8()?;
            if flags & 0x20 != 0 {
                c.skip(16)?;
            }
            if flags & 0x10 != 0 {
                c.skip(4)?;
            }
            let len = c.uint(1usize << (flags & 3))?;
            (addr.saturating_add(u64::try_from(c.pos).unwrap_or(0)), len)
        } else {
            if c.u8()? != 1 {
                return malformed("unknown object header version");
            }
            c.skip(1 + 2 + 4)?;
            (addr.saturating_add(16), c.uint(4)?)
        };
        let mut msgs = Vec::new();
        let mut pending: Vec<Chunk> = vec![(start, len)];
        let mut done = 0usize;
        while let Some((at, n)) = pending.get(done).copied() {
            done += 1;
            if done > CHUNK_CAP {
                return malformed("too many header chunks");
            }
            let data = self.read(at, n)?;
            let body = if v2 && done > 1 {
                if !data.starts_with(b"OCHK") {
                    return malformed("bad header continuation chunk");
                }
                data.get(4..data.len().saturating_sub(4)).unwrap_or_default()
            } else {
                data.as_slice()
            };
            let more = self.messages(body, v2, flags, &mut msgs)?;
            pending.extend(more);
        }
        Ok(msgs)
    }

    /// The messages of one chunk; returns the continuation chunks it names.
    fn messages(&self, body: &[u8], v2: bool, hflags: u8, out: &mut Vec<Msg>) -> Result<Vec<Chunk>, Stop> {
        let mut c = Cur::new(body);
        let mut chunks = Vec::new();
        let min = if v2 { 4 } else { 8 };
        while c.rest().len() >= min {
            let (typ, size, flags) = if v2 {
                let t = u16::from(c.u8()?);
                let s = usize::from(c.u16()?);
                let f = c.u8()?;
                if hflags & 0x04 != 0 {
                    c.skip(2)?;
                }
                (t, s, f)
            } else {
                let t = c.u16()?;
                let s = usize::from(c.u16()?);
                let f = c.u8()?;
                c.skip(3)?;
                (t, s, f)
            };
            let data = c.take(size)?;
            if out.len() >= MESSAGE_CAP {
                return malformed("too many header messages");
            }
            if typ == MSG_CONTINUATION {
                let mut m = Cur::new(data);
                let (at, len) = (m.uint(self.sb.o)?, m.uint(self.sb.l)?);
                chunks.push((at, len));
            } else if typ != 0 {
                out.push(Msg {
                    typ,
                    shared: flags & 0x02 != 0,
                    data: data.to_vec(),
                });
            }
        }
        Ok(chunks)
    }

    // ---- attributes ----

    /// A root attribute; only the wanted names are kept.
    fn attribute(&mut self, data: &[u8]) -> Result<(), Stop> {
        let mut c = Cur::new(data);
        let version = c.u8()?;
        c.skip(1)?;
        let (name_n, dt_n, shape_n) = (usize::from(c.u16()?), usize::from(c.u16()?), usize::from(c.u16()?));
        if version == 3 {
            c.skip(1)?;
        }
        let padded = |n: usize| if version == 1 { n.div_ceil(8) * 8 } else { n };
        let name = cstr(c.take(name_n)?);
        c.skip(padded(name_n).saturating_sub(name_n))?;
        if !WANTED.contains(&name.as_str()) {
            return Ok(());
        }
        let dt = c.take(dt_n)?;
        c.skip(padded(dt_n).saturating_sub(dt_n))?;
        let ds = c.take(shape_n)?;
        c.skip(padded(shape_n).saturating_sub(shape_n))?;
        let count = self.elements(ds)?;
        let mut t = Cur::new(dt);
        let class = t.u8()? & 0x0F;
        let bits = t.take(3)?;
        let elem = usize::try_from(t.uint(4)?).unwrap_or(usize::MAX);
        let value = match class {
            3 => {
                let total = count.checked_mul(u64::try_from(elem).unwrap_or(u64::MAX));
                let total = total.filter(|n| *n <= ATTR_CAP);
                let Some(total) = total else {
                    return Err(Stop::Limit(Limit::InputBytes { limit_bytes: ATTR_CAP }));
                };
                let n = usize::try_from(total).unwrap_or(0);
                let mut v = c
                    .rest()
                    .get(..n)
                    .ok_or(Stop::Malformed("attribute data is short"))?
                    .to_vec();
                while v.last() == Some(&0) {
                    v.pop();
                }
                v
            }
            9 if bits.first().is_some_and(|b| b & 0x0F == 1) && count == 1 => {
                let mut d = Cur::new(c.rest());
                let len = d.uint(4)?;
                let heap = d.uint(self.sb.o)?;
                let index = d.uint(4)?;
                self.global_heap_object(heap, index, len)?
            }
            _ => return Ok(()),
        };
        self.r.charge(u64::try_from(value.len()).unwrap_or(0))?;
        self.found.attrs.push((name, value));
        Ok(())
    }

    /// Element count of a dataspace message; a scalar is one element.
    fn elements(&self, ds: &[u8]) -> Result<u64, Stop> {
        let mut c = Cur::new(ds);
        let version = c.u8()?;
        let rank = usize::from(c.u8()?);
        c.skip(1)?;
        match version {
            1 => c.skip(5)?,
            2 => {
                if c.u8()? == 2 {
                    return Ok(0);
                }
            }
            _ => return malformed("unknown dataspace version"),
        }
        let mut count = 1u64;
        for _ in 0..rank {
            count = count
                .checked_mul(c.uint(self.sb.l)?)
                .ok_or(Stop::Malformed("element count overflows"))?;
        }
        Ok(count)
    }

    /// One object of a global heap collection.
    fn global_heap_object(&mut self, addr: u64, index: u64, want: u64) -> Result<Vec<u8>, Stop> {
        let head = self.read(addr, 8 + u64::try_from(self.sb.l).unwrap_or(8))?;
        let mut c = Cur::new(&head);
        if c.take(4)? != b"GCOL" {
            return malformed("bad global heap");
        }
        c.skip(4)?;
        let size = c.uint(self.sb.l)?;
        let data = self.read(addr, size.min(READ_CAP))?;
        let mut c = Cur::new(&data);
        c.skip(8 + self.sb.l)?;
        while c.rest().len() >= 8 + self.sb.l {
            let idx = u64::from(c.u16()?);
            c.skip(2 + 4)?;
            let len = c.uint(self.sb.l)?;
            if idx == 0 {
                break;
            }
            let n = usize::try_from(len).map_err(|_| Stop::Malformed("heap object size"))?;
            let body = c.take(n)?;
            c.skip(n.div_ceil(8) * 8 - n).ok();
            if idx == index {
                let keep = usize::try_from(want).unwrap_or(n).min(n);
                return Ok(body.get(..keep).unwrap_or_default().to_vec());
            }
        }
        malformed("global heap object not found")
    }

    fn attribute_info(&mut self, data: &[u8]) -> Result<(), Stop> {
        let mut c = Cur::new(data);
        c.skip(1)?;
        let flags = c.u8()?;
        if flags & 1 != 0 {
            c.skip(2)?;
        }
        if !undefined(c.uint(self.sb.o)?, self.sb.o) {
            self.found.unsupported.insert("HDF5 dense attribute storage");
        }
        Ok(())
    }

    // ---- groups and links ----

    fn link_info(&mut self, data: &[u8]) -> Result<(), Stop> {
        let mut c = Cur::new(data);
        c.skip(1)?;
        let flags = c.u8()?;
        if flags & 1 != 0 {
            c.skip(8)?;
        }
        if !undefined(c.uint(self.sb.o)?, self.sb.o) {
            self.found.unsupported.insert("HDF5 dense link storage");
        }
        Ok(())
    }

    /// A link message of a new-style group.
    fn link(&mut self, data: &[u8], path: &str, depth: u32) -> Result<(), Stop> {
        let mut c = Cur::new(data);
        c.skip(1)?;
        let flags = c.u8()?;
        let kind = if flags & 0x08 != 0 { c.u8()? } else { 0 };
        if flags & 0x04 != 0 {
            c.skip(8)?;
        }
        if flags & 0x10 != 0 {
            c.skip(1)?;
        }
        let n = usize::try_from(c.uint(1usize << (flags & 3))?).map_err(|_| Stop::Malformed("link name size"))?;
        let raw = c.take(n)?;
        let name = String::from_utf8_lossy(raw.get(..n.min(NAME_CAP_USIZE)).unwrap_or_default()).into_owned();
        let here = join(path, &name);
        match kind {
            0 => {
                let addr = c.uint(self.sb.o)?;
                self.object(addr, &here, depth.saturating_add(1), false)
            }
            1 => {
                let len = usize::from(c.u16()?);
                let value = String::from_utf8_lossy(c.take(len)?).into_owned();
                self.soft(&here, value);
                Ok(())
            }
            64 => {
                let len = usize::from(c.u16()?);
                let info = c.take(len)?;
                let mut parts = info.get(1..).unwrap_or_default().split(|&b| b == 0);
                let file = String::from_utf8_lossy(parts.next().unwrap_or_default()).into_owned();
                let object = String::from_utf8_lossy(parts.next().unwrap_or_default()).into_owned();
                self.push_link(H5LinkKind::External, &here, format!("{file}:{object}"));
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn soft(&mut self, path: &str, value: String) {
        self.push_link(H5LinkKind::Soft, path, value);
    }

    /// A virtual dataset: layout version 4, class 3.
    fn layout(&mut self, data: &[u8], path: &str) -> Result<(), Stop> {
        let mut c = Cur::new(data);
        let version = c.u8()?;
        if version >= 4 && c.u8()? == 3 {
            self.push_link(H5LinkKind::Virtual, path, String::new());
        }
        Ok(())
    }

    /// A symbol table message: the group's B-tree and local heap.
    fn symbol_table(&mut self, data: &[u8], path: &str, depth: u32) -> Result<(), Stop> {
        let mut c = Cur::new(data);
        let (tree, heap) = (c.uint(self.sb.o)?, c.uint(self.sb.o)?);
        let hlen = 8 + 2 * u64::try_from(self.sb.l).unwrap_or(8) + u64::try_from(self.sb.o).unwrap_or(8);
        let hb = self.read(heap, hlen)?;
        let mut h = Cur::new(&hb);
        if h.take(4)? != b"HEAP" {
            return malformed("bad local heap");
        }
        h.skip(4)?;
        h.skip(self.sb.l * 2)?;
        let data_addr = h.uint(self.sb.o)?;
        self.btree(tree, data_addr, path, depth, 0)
    }

    fn btree(&mut self, addr: u64, heap_data: u64, path: &str, depth: u32, level_guard: u32) -> Result<(), Stop> {
        self.node(depth.saturating_add(level_guard))?;
        let o = u64::try_from(self.sb.o).unwrap_or(8);
        let l = u64::try_from(self.sb.l).unwrap_or(8);
        let head = self.read(addr, 8 + 2 * o)?;
        let mut c = Cur::new(&head);
        if c.take(4)? != b"TREE" {
            return malformed("bad group B-tree node");
        }
        let (node_type, level, used) = (c.u8()?, c.u8()?, u64::from(c.u16()?));
        if node_type != 0 || used > 4096 {
            return malformed("unsupported group B-tree node");
        }
        let body = self.read(addr.saturating_add(8 + 2 * o), used * (l + o) + l)?;
        let mut b = Cur::new(&body);
        let mut children = Vec::new();
        for _ in 0..used {
            b.skip(self.sb.l)?;
            children.push(b.uint(self.sb.o)?);
        }
        for child in children {
            if level > 0 {
                self.btree(child, heap_data, path, depth, level_guard.saturating_add(1))?;
            } else {
                self.symbol_node(child, heap_data, path, depth)?;
            }
        }
        Ok(())
    }

    /// A symbol table node: its entries are the group's children.
    fn symbol_node(&mut self, addr: u64, heap_data: u64, path: &str, depth: u32) -> Result<(), Stop> {
        self.node(depth)?;
        let o = self.sb.o;
        let head = self.read(addr, 8)?;
        let mut c = Cur::new(&head);
        if c.take(4)? != b"SNOD" {
            return malformed("bad symbol table node");
        }
        c.skip(2)?;
        let n = u64::from(c.u16()?);
        if n > 4096 {
            return malformed("symbol table node too large");
        }
        let entry = u64::try_from(2 * o + 4 + 4 + 16).unwrap_or(0);
        let body = self.read(addr.saturating_add(8), n * entry)?;
        let mut b = Cur::new(&body);
        for _ in 0..n {
            let name_off = b.uint(o)?;
            let oh = b.uint(o)?;
            let cache = b.uint(4)?;
            b.skip(4)?;
            let scratch = b.take(16)?;
            let name = self.heap_name(heap_data, name_off)?;
            let here = join(path, &name);
            if cache == 2 {
                let off = Cur::new(scratch).uint(4)?;
                let value = self.heap_name(heap_data, off)?;
                self.soft(&here, value);
            } else {
                self.object(oh, &here, depth.saturating_add(1), false)?;
            }
        }
        Ok(())
    }

    /// A NUL-terminated string in a local heap's data segment.
    fn heap_name(&mut self, heap_data: u64, off: u64) -> Result<String, Stop> {
        let at = heap_data
            .checked_add(off)
            .ok_or(Stop::Malformed("heap offset overflows"))?;
        Ok(cstr(&self.read_up_to(at, NAME_CAP)?))
    }
}
