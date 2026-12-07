//! Keras configuration analysis (PM-KTF-001 to 004): the `model_config` of an
//! `.h5` file, the `config.json` of a `.keras` archive, and the metadata JSON
//! of `keras_metadata.pb` all have the same object shape, so one walk reads
//! them.
//!
//! Lambda layers carry marshalled Python code as base64: a list
//! `[code, defaults, closure]` in the Keras 2 form, and an object
//! `{"class_name": "__lambda__", "config": {"code": ...}}` in Keras 3. The code
//! is never unmarshalled. It is decoded and its names (the ASCII identifier
//! runs of the marshal stream) are compared with a list of process, evaluation,
//! import and network names.

use serde_json::Value;

use super::{KerasFacts, KerasLayer};
use crate::budget::{Budget, Limit, StepKind};
use crate::finding::{Evidence, LengthCap, sanitise};
use crate::repo::Sink;

/// Layers and modules kept in the facts.
const LAYER_CAP: usize = 10_000;
const MODULE_CAP: usize = 256;
/// Decoded Lambda code examined, per layer.
const CODE_CAP: usize = 16 * 1024 * 1024;

/// Names in marshalled code that run processes, evaluate text, import by
/// name, reach the network or the file system (compared whole, lower case).
const DANGEROUS_NAMES: [&str; 26] = [
    "os",
    "system",
    "popen",
    "posix",
    "subprocess",
    "popen2",
    "exec",
    "eval",
    "compile",
    "execfile",
    "__import__",
    "importlib",
    "import_module",
    "builtins",
    "socket",
    "urllib",
    "urlopen",
    "requests",
    "ctypes",
    "pty",
    "shutil",
    "rmtree",
    "check_output",
    "check_call",
    "getoutput",
    "runpy",
];

/// Gadget references that are dangerous wherever they appear in a config.
const GADGETS: [&str; 3] = [
    "keras.utils.get_file",
    "torchmodulewrapper",
    "enable_unsafe_deserialization",
];
/// Layers whose `vocabulary` may be a path or a URL (CVE-2025-12058).
const LOOKUP_LAYERS: [&str; 4] = ["StringLookup", "IntegerLookup", "IndexLookup", "TextVectorization"];

/// Decodes standard base64, ignoring whitespace; `None` on a bad character.
pub fn base64_decode(text: &str, cap: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u32;
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xFF).unwrap_or(0));
            if out.len() > cap {
                return None;
            }
        }
    }
    Some(out)
}

/// Marshal type bytes of a short or long ASCII string, with and without the
/// reference flag (0x80): `z` and `Z` take a one-byte length, `a`, `A`, `t` and
/// `u` a four-byte length.
const fn string_length_bytes(type_byte: u8) -> Option<usize> {
    match type_byte & 0x7F {
        b'z' | b'Z' => Some(1),
        b'a' | b'A' | b't' | b'u' => Some(4),
        _ => None,
    }
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'.'
}

/// Names a marshal stream spells out: the length-prefixed strings, and every
/// run of identifier characters. Marshal puts the next type byte right after a
/// name, so the runs alone would read `systemz`; the length prefix gives the
/// exact name.
fn marshal_names(code: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    for (i, &b) in code.iter().enumerate() {
        let Some(width) = string_length_bytes(b) else {
            continue;
        };
        let start = i.saturating_add(1);
        let Some(len_bytes) = code.get(start..start.saturating_add(width)) else {
            continue;
        };
        let len = len_bytes
            .iter()
            .enumerate()
            .fold(0usize, |acc, (k, v)| acc | (usize::from(*v) << (8 * k)));
        let body_start = start.saturating_add(width);
        if len == 0 || len > 256 {
            continue;
        }
        if let Some(body) = code.get(body_start..body_start.saturating_add(len))
            && body.iter().all(|c| is_name_byte(*c))
        {
            names.push(String::from_utf8_lossy(body).into_owned());
        }
    }
    let mut run = String::new();
    for &b in code {
        if is_name_byte(b) {
            run.push(char::from(b));
        } else if !run.is_empty() {
            names.push(std::mem::take(&mut run));
        }
    }
    if !run.is_empty() {
        names.push(run);
    }
    names
}

/// The dangerous names in marshalled code, each name compared whole.
pub fn dangerous_names(code: &[u8]) -> Vec<&'static str> {
    let mut found: Vec<&'static str> = Vec::new();
    for name in marshal_names(code) {
        for part in name.split('.') {
            let lower = part.to_ascii_lowercase();
            if let Some(n) = DANGEROUS_NAMES.iter().find(|n| **n == lower)
                && !found.contains(n)
            {
                found.push(n);
            }
        }
    }
    found
}

/// One stack entry of the walk.
struct Item<'v> {
    value: &'v Value,
    depth: u32,
}

/// What the Lambda code of an object says.
enum Lambda {
    Dangerous(Vec<&'static str>),
    Plain(&'static str),
}

/// Walks a config; findings go to `sink`, layers and modules to `facts`.
pub fn analyse(value: &Value, b: &Budget, sink: &mut Sink, facts: &mut KerasFacts) -> Result<(), Limit> {
    let mut stack = vec![Item { value, depth: 1 }];
    while let Some(Item { value, depth }) = stack.pop() {
        b.step(StepKind::YamlNodes, 1)?;
        b.depth(StepKind::YamlNodes, depth)?;
        let next = depth.saturating_add(1);
        match value {
            Value::Object(map) => {
                object(map, sink, facts);
                push_children(map, next, &mut stack);
            }
            Value::Array(items) => {
                stack.extend(items.iter().map(|value| Item { value, depth: next }));
            }
            Value::String(s) => string_value(s, sink),
            _ => {}
        }
    }
    Ok(())
}

/// The children of an object. A Lambda layer's `config.function` is read with
/// the layer (its code is judged once), so it is not walked again as a
/// standalone `__lambda__`.
fn push_children<'v>(map: &'v serde_json::Map<String, Value>, depth: u32, stack: &mut Vec<Item<'v>>) {
    let lambda = is_lambda_layer(map);
    for (key, child) in map {
        match (lambda, key.as_str(), child) {
            (true, "config", Value::Object(config)) => {
                stack.extend(
                    config
                        .iter()
                        .filter(|(k, _)| k.as_str() != "function")
                        .map(|(_, value)| Item { value, depth }),
                );
            }
            _ => stack.push(Item { value: child, depth }),
        }
    }
}

fn text<'v>(map: &'v serde_json::Map<String, Value>, key: &str) -> Option<&'v str> {
    map.get(key).and_then(Value::as_str)
}

fn is_lambda_layer(map: &serde_json::Map<String, Value>) -> bool {
    text(map, "class_name") == Some("Lambda") || text(map, "registered_name") == Some("Lambda")
}

fn shown(s: &str) -> String {
    sanitise(s, LengthCap::Bytes(256))
}

fn ev(key: &str, what: &str) -> Evidence {
    Evidence::default().with_key(&shown(key)).with_excerpt(what.as_bytes())
}

/// The base64 code of a Lambda: the first element of the Keras 2 list, or the
/// `code` of a Keras 3 `__lambda__` object.
fn lambda_code(function: &Value) -> Option<&str> {
    match function {
        Value::Array(a) => a.first().and_then(Value::as_str),
        Value::Object(o) => o.get("config").and_then(|c| c.get("code")).and_then(Value::as_str),
        _ => None,
    }
}

fn judge_code(code: Option<&str>) -> Lambda {
    let Some(code) = code else {
        return Lambda::Plain("no code found");
    };
    match base64_decode(code, CODE_CAP) {
        None => Lambda::Plain("code is not base64 or is over the cap"),
        Some(bytes) => {
            let names = dangerous_names(&bytes);
            if names.is_empty() {
                Lambda::Plain("code names nothing dangerous")
            } else {
                Lambda::Dangerous(names)
            }
        }
    }
}

fn object(map: &serde_json::Map<String, Value>, sink: &mut Sink, facts: &mut KerasFacts) {
    let class = text(map, "class_name");
    let module = text(map, "module");
    let registered = text(map, "registered_name");
    let layer_name = map
        .get("config")
        .and_then(|c| c.get("name"))
        .and_then(Value::as_str)
        .or(class)
        .unwrap_or("layer");
    if let Some(class) = class
        && facts.layers.len() < LAYER_CAP
    {
        facts.layers.push(KerasLayer {
            class_name: shown(class),
            module: module.map(shown),
            lambda: class == "Lambda" || class == "__lambda__",
        });
    }
    if let Some(m) = module {
        modules(m, facts);
    }
    lambda(map, class, layer_name, sink);
    allowlist(module, registered, class, sink);
    gadgets(map, class, sink);
}

/// PM-KTF-001 and PM-KTF-002.
fn lambda(map: &serde_json::Map<String, Value>, class: Option<&str>, layer_name: &str, sink: &mut Sink) {
    let layer = is_lambda_layer(map);
    let standalone = class == Some("__lambda__");
    if !layer && !standalone {
        return;
    }
    let code = if layer {
        map.get("config").and_then(|c| c.get("function")).and_then(lambda_code)
    } else {
        map.get("config").and_then(|c| c.get("code")).and_then(Value::as_str)
    };
    match judge_code(code) {
        Lambda::Dangerous(names) => {
            sink.push(
                "PM-KTF-001",
                ev(layer_name, &format!("Lambda code names: {}", names.join(", "))),
            );
        }
        Lambda::Plain(why) => sink.push("PM-KTF-002", ev(layer_name, &format!("Lambda layer; {why}"))),
    }
}

fn modules(m: &str, facts: &mut KerasFacts) {
    let m = shown(m);
    if facts.modules.len() < MODULE_CAP && !facts.modules.contains(&m) {
        facts.modules.push(m);
    }
}

/// PM-KTF-003: `module` outside `keras.*`, and a `registered_name` of a custom
/// package (`Custom>Name`).
fn allowlist(module: Option<&str>, registered: Option<&str>, class: Option<&str>, sink: &mut Sink) {
    if let Some(m) = module
        && m != "keras"
        && !m.starts_with("keras.")
    {
        sink.push(
            "PM-KTF-003",
            ev(class.unwrap_or("class_name"), &format!("module {}", shown(m))),
        );
    }
    if let Some(r) = registered
        && let Some((package, _)) = r.split_once('>')
        && package != "keras"
        && !package.starts_with("keras.")
    {
        sink.push(
            "PM-KTF-003",
            ev(class.unwrap_or("class_name"), &format!("registered_name {}", shown(r))),
        );
    }
}

/// PM-KTF-004 in the identifiers of an object, and the lookup layers' vocabulary.
fn gadgets(map: &serde_json::Map<String, Value>, class: Option<&str>, sink: &mut Sink) {
    for key in ["class_name", "module", "registered_name"] {
        if let Some(s) = text(map, key) {
            gadget_text(key, s, sink);
        }
    }
    if let Some(class) = class
        && LOOKUP_LAYERS.contains(&class)
        && let Some(Value::String(v)) = map.get("config").and_then(|c| c.get("vocabulary"))
    {
        sink.push(
            "PM-KTF-004",
            ev(
                "vocabulary",
                &format!("{class} vocabulary is a path or URL: {}", shown(v)),
            ),
        );
    }
}

fn gadget_text(key: &str, s: &str, sink: &mut Sink) {
    let lower = s.to_ascii_lowercase();
    if lower == "get_file" || GADGETS.iter().any(|g| lower.contains(g)) {
        sink.push("PM-KTF-004", ev(key, &shown(s)));
    }
}

/// A string value anywhere in the config: gadget names in function fields.
fn string_value(s: &str, sink: &mut Sink) {
    let lower = s.to_ascii_lowercase();
    if GADGETS.iter().any(|g| lower.contains(g)) {
        sink.push("PM-KTF-004", ev("value", &shown(s)));
    }
}
