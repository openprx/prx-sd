//! The pinned map layout is an append-only ABI (migration design
//! `P000-B0-migration-design.md`, Part A): every map that the B0 objects
//! define, and every struct their keys, values and ring records use, is
//! recorded in `src/bpf/layouts/v<L>.toml` for the current layout `L`.
//!
//! - The sources must equal the manifest of the current layout. A change to
//!   a map or one of its structs therefore edits the manifest in the same
//!   change, where it is reviewed as an ABI change.
//! - Two consecutive manifests: the frozen structs (`taint_cfg`, `sd_state`
//!   and the ring records) only grow at their end, and a layout that changes
//!   maps declares its migrator: `fresh` (the start does not carry the older
//!   state over and reconstructs, D-MIGRATE) or `copy` (every changed map
//!   keeps its type and key and its value only grows at its end).
//! - A released layout's manifest is never edited: its digest is listed in
//!   [`RELEASED`] when the layout first ships.
//!
//! Inert: reads source files only.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The source files of the objects that pin under `v<L>/maps`.
const SOURCES: [&str; 7] = [
    "taint.bpf.c",
    "entry.bpf.h",
    "memory.bpf.c",
    "selfprot.bpf.c",
    "sets.bpf.h",
    "origin.bpf.h",
    "net.bpf.c",
];

/// `(layout, digest of its manifest)` of every layout a release shipped.
/// Add the entry in the release that first ships a layout; never change it.
const RELEASED: &[(u32, u64)] = &[];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Manifest {
    /// The layout number (`LAYOUT_VERSION`).
    layout: u32,
    /// How a start of this layout treats the previous one: `fresh` or `copy`.
    migrator: String,
    /// Structs whose field list only grows at its end, across all layouts.
    frozen: Vec<String>,
    /// Map name to its definition (`type`, `key`, `value`, `max_entries`, ...).
    maps: BTreeMap<String, BTreeMap<String, String>>,
    /// Ring buffer name to its record struct.
    rings: BTreeMap<String, String>,
    /// Struct name to its normalised field declarations.
    structs: BTreeMap<String, Vec<String>>,
}

fn bpf_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join("bpf")
}

/// The source without comments (string literals kept).
fn strip_comments(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < b.len() {
        match (b[i], b.get(i + 1)) {
            (b'/', Some(b'*')) => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i += 2;
                out.push(' ');
            }
            (b'/', Some(b'/')) => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            (b'"', _) => {
                let start = i;
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
                out.push_str(&src[start..i.min(b.len())]);
            }
            _ => {
                let ch = src[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

fn squash(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The index of the brace that closes the one at `open`.
fn closing(b: &[u8], open: usize) -> usize {
    let mut depth = 0;
    for (i, c) in b.iter().enumerate().skip(open) {
        match c {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced braces");
}

/// Statements of a block body split at `;` outside nested braces.
fn statements(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0;
    let mut cur = String::new();
    for c in body.chars() {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            ';' if depth == 0 => {
                let s = squash(&cur);
                if !s.is_empty() {
                    out.push(s);
                }
                cur.clear();
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    out
}

/// Every `struct { ... } name SEC(".maps");` block: name to attributes.
fn map_blocks(src: &str) -> Vec<(String, BTreeMap<String, String>)> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(off) = src[from..].find("struct {") {
        let open = from + off + "struct ".len();
        let close = closing(b, open);
        let rest = &src[close + 1..];
        let name: String = rest
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let after = rest.trim_start()[name.len()..].trim_start();
        if !name.is_empty() && after.starts_with("SEC(\".maps\")") {
            let mut attrs = BTreeMap::new();
            for st in statements(&src[open + 1..close]) {
                let Some((_, args)) = st.split_once('(') else { continue };
                let args = args.trim_end_matches(')');
                let (k, v) = args.split_once(',').unwrap_or((args, ""));
                attrs.insert(squash(k), squash(v));
            }
            out.push((name, attrs));
        }
        from = close + 1;
    }
    out
}

/// Every top-level `struct name { ... };` definition.
fn struct_defs(src: &str) -> BTreeMap<String, Vec<String>> {
    let b = src.as_bytes();
    let mut out = BTreeMap::new();
    let mut from = 0;
    while let Some(off) = src[from..].find("struct ") {
        let at = from + off;
        let line_start = src[..at].rfind('\n').map_or(0, |n| n + 1);
        let head = &src[at + "struct ".len()..];
        let name: String = head
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let tail = head[name.len()..].trim_start();
        if at == line_start && !name.is_empty() && tail.starts_with('{') {
            let open = src.len() - tail.len();
            let close = closing(b, open);
            out.insert(name, statements(&src[open + 1..close]));
            from = close + 1;
        } else {
            from = at + "struct ".len();
        }
    }
    out
}

/// The struct names a declaration or a type names (`struct x ...`).
fn struct_refs(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut words = text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
    while let Some(w) = words.next() {
        if w == "struct"
            && let Some(n) = words.find(|w| !w.is_empty())
        {
            out.push(n.to_owned());
        }
    }
    out
}

/// The manifest the sources describe, for `layout` with `migrator`.
fn from_sources(layout: u32, migrator: &str, frozen: &[String]) -> Manifest {
    let dir = bpf_dir();
    let mut maps: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut defs = BTreeMap::new();
    for entry in std::fs::read_dir(&dir).unwrap().flatten() {
        let p = entry.path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or_default();
        if name == "vmlinux.h" || !matches!(ext, "h" | "c") {
            continue;
        }
        for (s, fields) in struct_defs(&strip_comments(&std::fs::read_to_string(&p).unwrap())) {
            if let Some(prev) = defs.get(&s) {
                assert_eq!(prev, &fields, "struct {s} is defined differently in {name}");
            }
            defs.insert(s, fields);
        }
    }
    for file in SOURCES {
        let src = strip_comments(&std::fs::read_to_string(dir.join(file)).unwrap());
        for (name, attrs) in map_blocks(&src) {
            if let Some(prev) = maps.get(&name) {
                assert_eq!(prev, &attrs, "map {name} is declared differently in {file}");
            }
            maps.insert(name, attrs);
        }
    }
    let rings: BTreeMap<String, String> = [
        ("crit_ring", "taint_event"),
        ("mem_ring", "mem_event"),
        ("net_ring", "net_event"),
    ]
    .into_iter()
    .filter(|(r, _)| maps.contains_key(*r))
    .map(|(r, s)| (r.to_owned(), s.to_owned()))
    .collect();
    // The structs of every key, value and ring record, and those they embed.
    let mut todo: Vec<String> = maps
        .values()
        .flat_map(|a| ["key", "value"].map(|k| a.get(k).cloned().unwrap_or_default()))
        .flat_map(|t| struct_refs(&t))
        .chain(rings.values().cloned())
        .chain(frozen.iter().cloned())
        .collect();
    let mut structs = BTreeMap::new();
    while let Some(s) = todo.pop() {
        if structs.contains_key(&s) {
            continue;
        }
        let Some(fields) = defs.get(&s) else { continue }; // a kernel type
        todo.extend(fields.iter().flat_map(|f| struct_refs(f)));
        structs.insert(s, fields.clone());
    }
    Manifest {
        layout,
        migrator: migrator.to_owned(),
        frozen: frozen.to_vec(),
        maps,
        rings,
        structs,
    }
}

fn manifests() -> BTreeMap<u32, (Manifest, String)> {
    let dir = bpf_dir().join("layouts");
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(&dir).unwrap().flatten() {
        let p = entry.path();
        let Some(v) = p
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_prefix('v'))
            .and_then(|n| n.strip_suffix(".toml"))
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let text = std::fs::read_to_string(&p).unwrap();
        let m: Manifest = toml::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        assert_eq!(m.layout, v, "{} names layout {}", p.display(), m.layout);
        out.insert(v, (m, text));
    }
    out
}

/// 64-bit FNV-1a of a manifest's text.
fn digest(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// What breaks the append-only rule from `old` to `new`; empty: none.
fn transition_faults(old: &Manifest, new: &Manifest) -> Vec<String> {
    let mut faults = Vec::new();
    for s in &old.frozen {
        if !new.frozen.contains(s) {
            faults.push(format!("{s} is no longer frozen"));
        }
        let (Some(a), Some(b)) = (old.structs.get(s), new.structs.get(s)) else {
            continue;
        };
        if !b.starts_with(a) {
            faults.push(format!("frozen struct {s} changed other than at its end"));
        }
    }
    let changed = old.maps != new.maps || old.structs != new.structs;
    match new.migrator.as_str() {
        "copy" if changed => {
            for (name, a) in &old.maps {
                let Some(b) = new.maps.get(name) else { continue };
                if a.get("type") != b.get("type") || a.get("key") != b.get("key") {
                    faults.push(format!("map {name}: type or key changed under migrator copy"));
                }
                for t in [a.get("key"), a.get("value")].into_iter().flatten() {
                    for s in struct_refs(t) {
                        if let (Some(x), Some(y)) = (old.structs.get(&s), new.structs.get(&s))
                            && !y.starts_with(x)
                        {
                            faults.push(format!("map {name}: struct {s} changed other than at its end"));
                        }
                    }
                }
            }
        }
        "fresh" | "copy" => {}
        other => faults.push(format!("unknown migrator {other:?}")),
    }
    if new.layout == old.layout + 1 && !changed && new.migrator != "copy" {
        // Nothing changed: a new layout number is not needed.
        faults.push(format!(
            "layout {} changes nothing; keep layout {}",
            new.layout, old.layout
        ));
    }
    faults
}

#[test]
fn layout_abi_append_only() {
    let all = manifests();
    let current = prx_sd_realtime::selfprot::LAYOUT_VERSION;
    let Some((m, _)) = all.get(&current) else {
        let want = from_sources(current, "fresh", &["taint_cfg".into(), "sd_state".into()]);
        panic!(
            "src/bpf/layouts/v{current}.toml is missing; the sources describe:\n{}",
            toml::to_string(&want).unwrap()
        );
    };
    let want = from_sources(current, &m.migrator, &m.frozen);
    if &want != m {
        let mut diff = String::new();
        for (name, attrs) in &want.maps {
            if m.maps.get(name) != Some(attrs) {
                let _ = writeln!(diff, "map {name}: {attrs:?} (manifest {:?})", m.maps.get(name));
            }
        }
        for name in m.maps.keys().filter(|n| !want.maps.contains_key(*n)) {
            let _ = writeln!(diff, "map {name}: in the manifest only");
        }
        for (name, fields) in &want.structs {
            if m.structs.get(name) != Some(fields) {
                let _ = writeln!(diff, "struct {name}: {fields:?}");
            }
        }
        panic!(
            "the BPF sources differ from src/bpf/layouts/v{current}.toml (an ABI change: grow structs only at \
             their end, and bump LAYOUT_VERSION with a new manifest once the layout has shipped):\n{diff}\n\
             the sources describe:\n{}",
            toml::to_string(&want).unwrap()
        );
    }
    for rec in ["taint_event", "mem_event", "net_event"] {
        assert!(m.frozen.iter().any(|f| f == rec), "ring record {rec} must be frozen");
    }
    for s in ["taint_cfg", "sd_state"] {
        assert!(m.frozen.iter().any(|f| f == s), "{s} must be frozen (Part A)");
    }
    let versions: Vec<u32> = all.keys().copied().collect();
    for pair in versions.windows(2) {
        let (a, b) = (&all[&pair[0]].0, &all[&pair[1]].0);
        let faults = transition_faults(a, b);
        assert!(faults.is_empty(), "v{} to v{}: {faults:?}", a.layout, b.layout);
    }
    assert!(
        versions.iter().all(|v| *v <= current),
        "a manifest newer than LAYOUT_VERSION"
    );
    for (v, d) in RELEASED {
        let (_, text) = all
            .get(v)
            .unwrap_or_else(|| panic!("released layout {v} has no manifest"));
        assert_eq!(digest(text), *d, "the manifest of released layout {v} was edited");
    }
}

#[test]
fn transitions_are_checked() {
    let base = Manifest {
        layout: 3,
        migrator: "fresh".into(),
        frozen: vec!["cfg".into()],
        maps: BTreeMap::from([(
            "m".to_owned(),
            [("type", "HASH"), ("key", "__u32"), ("value", "struct v")]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
        )]),
        rings: BTreeMap::new(),
        structs: [
            ("cfg".to_owned(), vec!["__u32 a".to_owned(), "__u32 b".to_owned()]),
            ("v".to_owned(), vec!["__u64 x".to_owned()]),
        ]
        .into_iter()
        .collect(),
    };
    let mut grown = base.clone();
    grown.layout = 4;
    grown.migrator = "copy".into();
    grown.structs.get_mut("v").unwrap().push("__u64 y".into());
    grown.structs.get_mut("cfg").unwrap().push("__u32 c".into());
    assert_eq!(transition_faults(&base, &grown), Vec::<String>::new());

    let mut reordered = grown.clone();
    reordered
        .structs
        .insert("cfg".into(), vec!["__u32 b".into(), "__u32 a".into()]);
    assert_eq!(transition_faults(&base, &reordered).len(), 1);

    let mut rekeyed = grown.clone();
    rekeyed.maps.get_mut("m").unwrap().insert("key".into(), "__u64".into());
    assert_eq!(transition_faults(&base, &rekeyed).len(), 1);
    rekeyed.migrator = "fresh".into();
    assert!(
        transition_faults(&base, &rekeyed).is_empty(),
        "fresh accepts any map change"
    );

    let mut same = base.clone();
    same.layout = 4;
    assert_eq!(transition_faults(&base, &same).len(), 1, "a bump that changes nothing");

    let src = "struct {\n __uint(type, BPF_MAP_TYPE_HASH); /* note */\n __type(key, __u32);\n} m SEC(\".maps\");\n\
               struct x {\n __u32 a; // c\n union { __u32 b; __u32 c; } u;\n};\n";
    let s = strip_comments(src);
    let blocks = map_blocks(&s);
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].1.get("type").map(String::as_str), Some("BPF_MAP_TYPE_HASH"));
    assert_eq!(
        struct_defs(&s).get("x"),
        Some(&vec!["__u32 a".to_owned(), "union { __u32 b; __u32 c; } u".to_owned()])
    );
}
