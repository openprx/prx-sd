//! Content-based identification of model formats and polyglot ranking
//! (design P011 MF0 4.3 `identify`, P011 PM-CTR-005 and PM-GGUF-032).
//!
//! [`identify`] looks at the first bytes of an object (and, when it holds the
//! whole object or is given one, the tail) and returns every model format the
//! bytes support, ranked, together with the format families found in the
//! content. Two or more families make the object a polyglot: readers that
//! dispatch on the leading bytes (`torch.load`, GGUF and safetensors loaders)
//! and readers that locate an archive from its end (zipimport, `java -jar`)
//! would see different files.
//!
//! Ranking: structural evidence before a bare magic before a name; at equal
//! strength, formats anchored at the start of the object before formats
//! located from its end, because loaders dispatch on the leading bytes first.
//! The idea of ranking polyglot readings follows fickling's polyglot module
//! (idea only, reimplemented; no code or list taken).
//!
//! Identification never assigns an engine `FileKind`: the kind probes of MF11
//! do, and they apply E0's `EXECUTABLE_SUFFIXES` refusal (design 6.2.2), which
//! this module does not copy.
//!
//! Submodules: [`head`] and [`excluded`] implement the excluded-region check
//! of design 6.2.1 for the view providers; [`zip_tail`] locates archives from
//! the end of an object; [`pickle_ops`] is the pickle opcode shape table.

pub mod excluded;
pub mod head;
pub mod pickle_ops;
pub mod zip_tail;

use crate::budget::Budget;
use crate::facts::ModelFormat;
use crate::source::{ModelSource, SourceError};
use std::collections::BTreeMap;

use zip_tail::{
    Buffers, CENTRAL_DIR_CAP, HEADER_CAP, TAIL_LEN, WalkEnd, counts_agree, end_records, readings, walk_by_signature,
};

/// Bytes of the prefix identification reads (E0 `prefix()`).
pub const PREFIX_LEN: usize = 64 * 1024;
const PREFIX_LEN_U64: u64 = 64 * 1024;
/// Window in which a pickle head is decoded.
const PICKLE_WINDOW: usize = 256;

/// How strongly the bytes support a reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Strength {
    /// Only the file name suggests it.
    Name,
    /// A magic number matches.
    Magic,
    /// The magic and the structure around it are consistent.
    Structure,
}

/// Where the evidence for a reading is anchored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Anchor {
    Start,
    End,
    Name,
}

/// Format families seen in the content (names do not count).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Family {
    Zip,
    Pickle,
    Tar,
    Gguf,
    GgmlLegacy,
    Safetensors,
    Npy,
    Hdf5,
    SevenZip,
    Executable,
}

/// One reading of the object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub format: ModelFormat,
    pub strength: Strength,
    pub anchor: Anchor,
    /// Offset of the evidence (0 for the start, the end record for archives
    /// located from the end).
    pub offset: u64,
}

/// Ranked readings and the families behind them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Identification {
    /// Most likely reading first; one entry per format.
    pub candidates: Vec<Candidate>,
    /// Families with at least magic-strength content evidence, sorted.
    pub families: Vec<Family>,
    /// Two or more families.
    pub polyglot: bool,
}

impl Identification {
    /// The highest-ranked format, if any.
    pub fn best(&self) -> Option<ModelFormat> {
        self.candidates.first().map(|c| c.format)
    }

    fn add(&mut self, format: ModelFormat, strength: Strength, anchor: Anchor, offset: u64) {
        let new = Candidate {
            format,
            strength,
            anchor,
            offset,
        };
        if let Some(old) = self.candidates.iter_mut().find(|c| c.format == format) {
            if rank_key(&new) < rank_key(old) {
                *old = new;
            }
        } else {
            self.candidates.push(new);
        }
    }

    fn family(&mut self, f: Family) {
        if !self.families.contains(&f) {
            self.families.push(f);
        }
    }

    fn finish(mut self) -> Self {
        self.candidates.sort_by_key(rank_key);
        self.families.sort_unstable();
        self.polyglot = self.families.len() >= 2;
        self
    }
}

/// Sort key: stronger first, then start before end before name, then offset, then format.
const fn rank_key(c: &Candidate) -> (std::cmp::Reverse<Strength>, Anchor, u64, ModelFormat) {
    (std::cmp::Reverse(c.strength), c.anchor, c.offset, c.format)
}

/// Lower-case base name, without any directory part.
fn base_name(name: Option<&str>) -> Option<String> {
    name.and_then(|n| n.rsplit(['/', '\\']).next())
        .map(str::to_ascii_lowercase)
}

const PICKLE_SUFFIXES: [&str; 10] = [
    ".pkl", ".pickle", ".joblib", ".dill", ".dat", ".data", ".bin", ".pt", ".pth", ".ckpt",
];
const TORCH_SUFFIXES: [&str; 4] = [".pt", ".pth", ".ckpt", ".bin"];

/// Whether `name` ends with one of `suffixes`.
///
/// Every caller passes the name from [`base_name`], already lower-cased, so
/// the comparison is case-insensitive for ASCII; non-ASCII letters are left
/// as they are.
fn has_suffix(name: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|s| name.ends_with(s))
}

/// Model format of an archive from its first member name.
fn layout_of_first(name: &[u8]) -> Option<ModelFormat> {
    let mut parts = name.split(|&b| b == b'/');
    let first = parts.next()?;
    let second = parts.next();
    let third = parts.next();
    let depth_two = second.is_some() && third.is_none() && !first.is_empty();
    if name.starts_with(b"code/__torch__/") || (second == Some(b"code") && third == Some(b"__torch__")) {
        return Some(ModelFormat::Torchscript);
    }
    if depth_two && second == Some(b"constants.pkl") {
        return Some(ModelFormat::Torchscript);
    }
    if depth_two && matches!(second, Some(b"data.pkl" | b"version")) {
        return Some(ModelFormat::PytorchZip);
    }
    if matches!(name, b"config.json" | b"metadata.json" | b"model.weights.h5") {
        return Some(ModelFormat::Keras3);
    }
    if name.ends_with(b".npy") {
        return Some(ModelFormat::Npz);
    }
    None
}

/// Layout evidence of one walked directory, accumulated name by name.
#[derive(Debug, Clone, Copy, Default)]
struct LayoutTally {
    headers: u64,
    npz: u64,
    torchscript: bool,
    pytorch: bool,
    keras: bool,
}

impl LayoutTally {
    fn add(&mut self, name: &[u8]) {
        self.headers = self.headers.saturating_add(1);
        match layout_of_first(name) {
            Some(ModelFormat::Torchscript) => self.torchscript = true,
            Some(ModelFormat::PytorchZip) => self.pytorch = true,
            Some(ModelFormat::Keras3) => self.keras = true,
            Some(ModelFormat::Npz) => self.npz = self.npz.saturating_add(1),
            _ => {}
        }
    }

    /// Model format of the archive from all its member names.
    const fn format(&self) -> Option<ModelFormat> {
        if self.torchscript {
            Some(ModelFormat::Torchscript)
        } else if self.pytorch {
            Some(ModelFormat::PytorchZip)
        } else if self.keras {
            Some(ModelFormat::Keras3)
        } else if self.headers > 0 && self.npz == self.headers {
            Some(ModelFormat::Npz)
        } else {
            None
        }
    }
}

fn le_u32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at.checked_add(4)?)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
}

fn le_u16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at.checked_add(2)?)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_le_bytes)
}

/// A protobuf key byte: field 1 to 15, wire type varint (0) or length-delimited (2).
const fn is_proto_key(b: u8) -> bool {
    let field = b >> 3;
    let wire = b & 7;
    field >= 1 && field <= 15 && (wire == 0 || wire == 2)
}

/// `ModelProto`: field 1 (`ir_version`, varint 1 to 127), then a key of a
/// `ModelProto` field (2 to 8, 14, 20 or 25: producer, domain, version, doc,
/// graph, opset, metadata, training, functions).
const fn onnx_probe(prefix: &[u8]) -> bool {
    match prefix {
        [0x08, 1..=127, next, ..] => matches!(*next >> 3, 2..=8 | 14 | 20 | 25) && matches!(*next & 7, 0 | 2),
        _ => false,
    }
}

/// HDF5 superblock signature at 0 or at 512 × 2^k inside the prefix.
fn hdf5_offset(prefix: &[u8]) -> Option<u64> {
    const SIG: &[u8; 8] = b"\x89HDF\r\n\x1a\n";
    let mut at = 0usize;
    loop {
        let window = prefix.get(at..at.checked_add(SIG.len())?)?;
        if window == SIG {
            return u64::try_from(at).ok();
        }
        at = if at == 0 { 512 } else { at.checked_mul(2)? };
    }
}

/// Content checks anchored at the start of the object.
fn start_checks(id: &mut Identification, prefix: &[u8], size: u64, name: Option<&str>) {
    let pickle_window = prefix.get(..PICKLE_WINDOW.min(prefix.len())).unwrap_or_default();
    match prefix {
        [b'G', b'G', b'U', b'F', ..] => {
            id.family(Family::Gguf);
            let ok = le_u32(prefix, 4).is_some_and(|v| (1..=3).contains(&v));
            id.add(
                ModelFormat::Gguf,
                if ok { Strength::Structure } else { Strength::Magic },
                Anchor::Start,
                0,
            );
        }
        [b'F', b'U', b'G', b'G', a, b, c, d, ..] => {
            id.family(Family::Gguf);
            let ok = (1..=3).contains(&u32::from_be_bytes([*a, *b, *c, *d]));
            id.add(
                ModelFormat::Gguf,
                if ok { Strength::Structure } else { Strength::Magic },
                Anchor::Start,
                0,
            );
        }
        // Legacy GGML magics as llama.cpp writes them (little-endian u32 'ggml', 'ggmf', 'ggjt', 'ggla', 'ggsn').
        [b'l' | b'f', b'm', b'g', b'g', ..]
        | [b't', b'j', b'g', b'g', ..]
        | [b'a', b'l', b'g', b'g', ..]
        | [b'n', b's', b'g', b'g', ..] => {
            id.family(Family::GgmlLegacy);
            id.add(ModelFormat::GgmlLegacy, Strength::Magic, Anchor::Start, 0);
        }
        [0x93, b'N', b'U', b'M', b'P', b'Y', 1..=3, ..] => {
            id.family(Family::Npy);
            id.add(ModelFormat::Npy, Strength::Structure, Anchor::Start, 0);
        }
        [
            0x80,
            0x02,
            0x8a,
            0x0a,
            0x6c,
            0xfc,
            0x9c,
            0x46,
            0xf9,
            0x20,
            0x6a,
            0xa8,
            0x50,
            0x19,
            ..,
        ] => {
            // Legacy PyTorch: a pickle of the magic number 0x1950a86a20f9469cfc6c.
            id.family(Family::Pickle);
            id.add(ModelFormat::PytorchLegacy, Strength::Structure, Anchor::Start, 0);
            id.add(ModelFormat::Pickle, Strength::Structure, Anchor::Start, 0);
        }
        [0x80, 2..=5, ..] => {
            id.family(Family::Pickle);
            let strength = if pickle_ops::is_framed_pickle_head(pickle_window, 3) {
                Strength::Structure
            } else {
                Strength::Magic
            };
            id.add(ModelFormat::Pickle, strength, Anchor::Start, 0);
        }
        [b'P', b'K', 3, 4, ..] => {
            id.family(Family::Zip);
            let name_len = le_u16(prefix, 26).map(usize::from);
            let first = name_len.and_then(|n| prefix.get(zip_tail::LOCAL_LEN..zip_tail::LOCAL_LEN.checked_add(n)?));
            if let Some(format) = first.and_then(layout_of_first) {
                id.add(format, Strength::Structure, Anchor::Start, 0);
            }
        }
        [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, ..] => {
            id.family(Family::SevenZip);
            if name.is_some_and(|n| has_suffix(n, &TORCH_SUFFIXES)) {
                id.add(ModelFormat::SevenZipTorch, Strength::Magic, Anchor::Start, 0);
            }
        }
        [b'M', b'Z', b'q', b'F', b'p', b'D', b'=', b'\'', ..] => {
            // Actually Portable Executable header (llamafile).
            id.family(Family::Executable);
            id.add(ModelFormat::Llamafile, Strength::Magic, Anchor::Start, 0);
        }
        _ => {}
    }

    // Safetensors: 8-byte little-endian header length, then `{` (E0 3.6 rule).
    if let ([a, b, c, d, e, f, g, h, b'{', ..], true) = (prefix, size >= 10) {
        let n = u64::from_le_bytes([*a, *b, *c, *d, *e, *f, *g, *h]);
        if n >= 2 && n.checked_add(8).is_some_and(|end| end <= size) {
            id.family(Family::Safetensors);
            id.add(ModelFormat::Safetensors, Strength::Structure, Anchor::Start, 0);
        }
    }

    if let Some(at) = hdf5_offset(prefix) {
        id.family(Family::Hdf5);
        id.add(ModelFormat::KerasH5, Strength::Magic, Anchor::Start, at);
    }

    // Tar (ustar at 257); a first member named like the 0.1.1 PyTorch layout.
    if prefix.get(257..262) == Some(b"ustar") {
        id.family(Family::Tar);
        let member = prefix.get(..100).unwrap_or_default();
        let member = member.split(|&b| b == 0).next().unwrap_or_default();
        if matches!(member, b"pickle" | b"storages" | b"tensors" | b"sys_info") {
            id.add(ModelFormat::PytorchLegacy, Strength::Structure, Anchor::Start, 0);
        }
    }

    // Executables other than the llamafile header.
    let head = prefix.get(..head::HEAD_LEN.min(prefix.len())).unwrap_or_default();
    match head::classify_head(head, size) {
        head::HeadVerdict::Hit(m) if m.class() == head::HeadClass::Executable => id.family(Family::Executable),
        head::HeadVerdict::ConfirmPe { e_lfanew } => {
            let at = usize::try_from(e_lfanew).ok();
            if at
                .and_then(|a| prefix.get(a..a.checked_add(4)?))
                .is_some_and(|s| s == head::PE_SIGNATURE)
            {
                id.family(Family::Executable);
            }
        }
        _ => {}
    }

    // Protocol 0/1 pickles carry no magic: only with a pickle name suffix.
    if !id.families.contains(&Family::Pickle)
        && name.is_some_and(|n| has_suffix(n, &PICKLE_SUFFIXES))
        && pickle_ops::is_unframed_pickle_head(pickle_window, 3)
    {
        id.family(Family::Pickle);
        id.add(ModelFormat::Pickle, Strength::Magic, Anchor::Start, 0);
    }
}

/// Archives located from the end of the object, with the walker of the
/// excluded-region check (MF1-A, audit F-7): every candidate and reading,
/// headers walked by signature. A reading whose headers disagree with its
/// record, or that cannot be walked from the buffers, names nothing; any
/// reading still counts as zip content for the polyglot flag.
fn end_checks(id: &mut Identification, reader: &mut Buffers<'_>) {
    let (tail, tail_start) = (reader.tail, reader.tail_start);
    let Ok(records) = end_records(reader, tail, tail_start, None) else {
        return;
    };
    let mut headers_left = HEADER_CAP;
    let mut walked: BTreeMap<u64, Option<(WalkEnd, LayoutTally)>> = BTreeMap::new();
    let mut any_archive = false;
    for rec in records {
        let Ok(found) = readings(reader, &rec) else {
            continue;
        };
        for reading in found {
            id.family(Family::Zip);
            any_archive = true;
            if rec.cd_size > CENTRAL_DIR_CAP {
                continue;
            }
            let result = *walked.entry(reading.start).or_insert_with(|| {
                let mut tally = LayoutTally::default();
                walk_by_signature(reader, reading.start, &mut headers_left, None, true, |_, h| {
                    tally.add(&h.name);
                    Ok(())
                })
                .ok()
                .map(|end| (end, tally))
            });
            if let Some((end, tally)) = result
                && counts_agree(&rec, reading.start, &end)
                && let Some(format) = tally.format()
            {
                id.add(format, Strength::Structure, Anchor::End, rec.pos);
            }
        }
    }
    // An APE header with an archive at its end is the llamafile layout.
    if any_archive && id.candidates.iter().any(|c| c.format == ModelFormat::Llamafile) {
        id.add(ModelFormat::Llamafile, Strength::Structure, Anchor::Start, 0);
    }
}

/// Checks that need the name and, for some, the content.
fn name_checks(id: &mut Identification, prefix: &[u8], name: &str) {
    let by_name: &[(&str, ModelFormat)] = &[
        (".gguf", ModelFormat::Gguf),
        (".safetensors", ModelFormat::Safetensors),
        (".safetensors.index.json", ModelFormat::SafetensorsIndex),
        (".npy", ModelFormat::Npy),
        (".npz", ModelFormat::Npz),
        (".keras", ModelFormat::Keras3),
        (".h5", ModelFormat::KerasH5),
        (".hdf5", ModelFormat::KerasH5),
        (".llamafile", ModelFormat::Llamafile),
        (".pt", ModelFormat::PytorchZip),
        (".pth", ModelFormat::PytorchZip),
    ];
    for (suffix, format) in by_name {
        if name.ends_with(suffix) {
            id.add(*format, Strength::Name, Anchor::Name, 0);
        }
    }
    if has_suffix(name, &PICKLE_SUFFIXES) {
        id.add(ModelFormat::Pickle, Strength::Name, Anchor::Name, 0);
    }
    if has_suffix(name, &[".onnx"]) {
        let strength = if onnx_probe(prefix) {
            Strength::Structure
        } else {
            Strength::Name
        };
        id.add(ModelFormat::Onnx, strength, Anchor::Name, 0);
    }
    if name == "saved_model.pb" || name == "keras_metadata.pb" || has_suffix(name, &[".meta"]) {
        let strength = if prefix.first().is_some_and(|&b| is_proto_key(b)) {
            Strength::Structure
        } else {
            Strength::Name
        };
        id.add(ModelFormat::TfSavedModel, strength, Anchor::Name, 0);
    }
    if name == "chat_template.json" || (name.contains("chat_template") && has_suffix(name, &[".jinja"])) {
        id.add(ModelFormat::ChatTemplate, Strength::Name, Anchor::Name, 0);
    }
    if matches!(
        name,
        "tokenizer_config.json" | "tokenizer.json" | "special_tokens_map.json"
    ) {
        id.add(ModelFormat::TokenizerConfig, Strength::Name, Anchor::Name, 0);
    }
    if matches!(name, "config.json" | "generation_config.json" | "adapter_config.json") {
        id.add(ModelFormat::HfConfig, Strength::Name, Anchor::Name, 0);
    }
    if has_suffix(name, &[".yaml", ".yml"]) && prefix.windows(8).any(|w| w == b"_target_") {
        id.add(ModelFormat::HydraYaml, Strength::Structure, Anchor::Name, 0);
    }
    if name == "oci-layout" {
        let strength = if prefix.windows(18).any(|w| w == b"imageLayoutVersion") {
            Strength::Structure
        } else {
            Strength::Name
        };
        id.add(ModelFormat::OciLayout, strength, Anchor::Name, 0);
    }
}

/// Identifies an object from its prefix, size and name.
///
/// `prefix` is the first min(size, 64 KiB) bytes of an object of `size`
/// bytes named `name` (a sanitised base name, or `None`). When the
/// prefix holds the whole object, archives located from its end are found too.
pub fn identify(prefix: &[u8], size: u64, name: Option<&str>) -> Identification {
    let whole = u64::try_from(prefix.len()).is_ok_and(|n| n >= size);
    let tail: &[u8] = if whole { prefix } else { &[] };
    identify_with_tail(prefix, tail, size, name)
}

/// [`identify`] with the object's tail (its last min(size, 65,557) bytes).
pub fn identify_with_tail(prefix: &[u8], tail: &[u8], size: u64, name: Option<&str>) -> Identification {
    let size_usize = usize::try_from(size).unwrap_or(usize::MAX);
    let prefix = prefix.get(..prefix.len().min(size_usize)).unwrap_or_default();
    let tail = tail.get(tail.len().saturating_sub(size_usize)..).unwrap_or_default();
    let tail_start = size.saturating_sub(u64::try_from(tail.len()).unwrap_or(0));
    let name = base_name(name);

    let mut id = Identification::default();
    start_checks(&mut id, prefix, size, name.as_deref());
    let mut reader = Buffers {
        prefix,
        tail,
        tail_start,
        size,
    };
    end_checks(&mut id, &mut reader);
    if let Some(n) = name.as_deref() {
        name_checks(&mut id, prefix, n);
    }
    id.finish()
}

/// Reads the prefix and tail of `src` (charged to its budget, buffers reserved
/// in `budget`) and identifies it.
pub fn identify_source(
    src: &dyn ModelSource,
    budget: &Budget,
    name: Option<&str>,
) -> Result<Identification, SourceError> {
    let size = src.len();
    let prefix_len = size.min(PREFIX_LEN_U64);
    let tail_len = if size <= prefix_len { 0 } else { size.min(TAIL_LEN) };
    let _reservation = budget.alloc(prefix_len.saturating_add(tail_len))?;
    let mut prefix = vec![0u8; usize::try_from(prefix_len).unwrap_or(0)];
    src.read_exact_at(0, &mut prefix)?;
    if tail_len == 0 {
        return Ok(identify(&prefix, size, name));
    }
    let mut tail = vec![0u8; usize::try_from(tail_len).unwrap_or(0)];
    src.read_exact_at(size.saturating_sub(tail_len), &mut tail)?;
    Ok(identify_with_tail(&prefix, &tail, size, name))
}

#[cfg(test)]
mod tests;
