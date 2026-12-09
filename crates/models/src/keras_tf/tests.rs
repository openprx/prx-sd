//! Tests of the Keras and TensorFlow analysis on synthetic, inert inputs:
//! JSON configs with marshal-shaped byte strings (nothing is unmarshalled),
//! protobuf built in memory, HDF5 files laid out byte by byte, and header-only
//! executable stubs.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::*;
use crate::budget::{BudgetLimits, StepCaps, StepKind};
use crate::catalogue::{Catalogue, LevelSourceKind, Severity};
use crate::source::SliceSource;
use crate::testutil::pe_stub;

fn budget_with(caps: StepCaps) -> Arc<Budget> {
    Budget::new(BudgetLimits::from_engine_limits(
        Instant::now() + Duration::from_secs(60),
        256 * MIB,
        0,
        caps,
    ))
}

fn budget() -> Arc<Budget> {
    budget_with(StepCaps::DEFAULT)
}

fn run(name: &str, bytes: &[u8]) -> Analysis<ModelFacts> {
    let b = budget();
    let src = SliceSource::new(bytes.to_vec(), name);
    analyse_keras_tf_named(&src, name, &b, Profile::Standard).unwrap()
}

fn ids(a: &Analysis<ModelFacts>) -> Vec<&str> {
    a.findings.iter().map(|f| f.rule().as_str()).collect()
}

fn has(a: &Analysis<ModelFacts>, id: &str) -> bool {
    ids(a).contains(&id)
}

fn keras(a: &Analysis<ModelFacts>) -> &KerasFacts {
    match &a.facts.detail {
        FormatFacts::Keras(k) => k,
        other => panic!("not keras facts: {other:?}"),
    }
}

fn tf(a: &Analysis<ModelFacts>) -> &TfFacts {
    match &a.facts.detail {
        FormatFacts::Tf(t) => t,
        other => panic!("not tf facts: {other:?}"),
    }
}

// ---- base64 for test inputs ----

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                let idx = usize::try_from((n >> (18 - 6 * i)) & 63).unwrap();
                out.push(char::from(*T.get(idx).unwrap()));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Marshal-shaped bytes: type codes, length bytes and ASCII names. Nothing in
/// it can be run; it is only a byte string that names things.
fn code_naming(names: &[&str]) -> Vec<u8> {
    let mut v = vec![0xE3, 0, 0, 0, 0, 0, 0, 0, 0];
    for n in names {
        v.push(b'z');
        v.push(u8::try_from(n.len()).unwrap());
        v.extend_from_slice(n.as_bytes());
    }
    v.push(b'N');
    v
}

fn lambda_v2(code: &[u8]) -> String {
    format!(
        r#"{{"class_name":"Sequential","config":{{"name":"seq","layers":[{{"class_name":"Dense","config":{{"name":"d","units":4}}}},{{"class_name":"Lambda","config":{{"name":"lam","function":["{}",null,null],"output_shape":null}}}}]}}}}"#,
        b64(code)
    )
}

fn lambda_v3(code: &[u8]) -> String {
    format!(
        r#"{{"module":"keras","class_name":"Sequential","registered_name":"Sequential","config":{{"layers":[{{"module":"keras.layers","class_name":"Lambda","registered_name":"Lambda","config":{{"name":"lam","function":{{"class_name":"__lambda__","config":{{"code":"{}","defaults":null,"closure":null}}}}}}}}]}}}}"#,
        b64(code)
    )
}

// ---- Keras config ----

#[test]
fn lambda_with_os_bytecode_is_critical() {
    let code = code_naming(&["system", "os", "x"]);
    for cfg in [lambda_v2(&code), lambda_v3(&code)] {
        let a = run("config.json", cfg.as_bytes());
        assert_eq!(ids(&a), vec!["PM-KTF-001"], "{cfg}");
        assert!(
            a.findings
                .first()
                .unwrap()
                .evidence()
                .excerpt()
                .unwrap()
                .contains("system")
        );
    }
    let c = Catalogue::compiled().unwrap();
    let rule = c.get("PM-KTF-001").unwrap();
    assert_eq!(rule.effective_severity(), Some(Severity::Critical));
    assert!(rule.act_alone);
}

#[test]
fn lambda_plain_is_review() {
    let code = code_naming(&["add", "tf", "x"]);
    for cfg in [lambda_v2(&code), lambda_v3(&code)] {
        let a = run("config.json", cfg.as_bytes());
        assert_eq!(ids(&a), vec!["PM-KTF-002"], "{cfg}");
    }
    // Code that is not base64 is a Lambda layer, never clean.
    let cfg = r#"{"class_name":"Lambda","config":{"name":"l","function":["!!not base64!!",null,null]}}"#;
    assert_eq!(ids(&run("config.json", cfg.as_bytes())), vec!["PM-KTF-002"]);
    let cfg = r#"{"class_name":"Lambda","config":{"name":"l"}}"#;
    assert_eq!(ids(&run("config.json", cfg.as_bytes())), vec!["PM-KTF-002"]);
}

#[test]
fn dangerous_names_are_whole_identifiers() {
    // `os` inside another name, and `eval` as a substring, are not hits.
    assert_eq!(
        config::dangerous_names(&code_naming(&["position", "evaluate", "cos"])),
        Vec::<&str>::new()
    );
    assert_eq!(
        config::dangerous_names(&code_naming(&["os.system"])),
        vec!["os", "system"]
    );
    assert_eq!(config::dangerous_names(&code_naming(&["EVAL"])), vec!["eval"]);
}

#[test]
fn base64_decoding_is_strict_about_characters_and_capped() {
    assert_eq!(config::base64_decode("aGk=", 10).unwrap(), b"hi");
    assert_eq!(config::base64_decode("aG\nk", 10).unwrap(), b"hi");
    assert_eq!(config::base64_decode("a$k", 10), None);
    assert_eq!(config::base64_decode(&b64(&[7u8; 100]), 10), None);
}

#[test]
fn non_keras_module_is_review() {
    let cfg = r#"{"module":"keras","class_name":"Sequential","config":{"layers":[
        {"module":"os","class_name":"system","config":{}},
        {"module":"keras.layers","class_name":"Dense","registered_name":"Dense","config":{}},
        {"module":null,"class_name":"Dense","registered_name":"Custom>Mine","config":{}}]}}"#;
    let a = run("config.json", cfg.as_bytes());
    assert_eq!(ids(&a), vec!["PM-KTF-003", "PM-KTF-003"]);
    let k = keras(&a);
    assert!(k.modules.contains(&"os".to_owned()));
    assert!(k.modules.contains(&"keras.layers".to_owned()));
    assert!(
        k.layers
            .iter()
            .any(|l| l.class_name == "system" && l.module.as_deref() == Some("os"))
    );
    // A Keras 2 config has no module keys and no findings.
    let plain = r#"{"class_name":"Sequential","config":{"layers":[{"class_name":"Dense","config":{"units":1}}]}}"#;
    assert_eq!(ids(&run("config.json", plain.as_bytes())), Vec::<&str>::new());
}

#[test]
fn get_file_gadget_is_high() {
    for cfg in [
        r#"{"module":"keras.utils","class_name":"get_file","config":{"origin":"http://x.invalid/f"}}"#,
        r#"{"class_name":"TorchModuleWrapper","config":{}}"#,
        r#"{"class_name":"Dense","config":{"kernel_initializer":"keras.utils.get_file"}}"#,
        r#"{"class_name":"Dense","config":{"note":"call enable_unsafe_deserialization first"}}"#,
        r#"{"class_name":"StringLookup","config":{"vocabulary":"/data/vocab.txt"}}"#,
    ] {
        let a = run("config.json", cfg.as_bytes());
        assert!(has(&a, "PM-KTF-004"), "{cfg}: {:?}", ids(&a));
    }
    // A vocabulary that is a list is data.
    let ok = r#"{"class_name":"StringLookup","config":{"vocabulary":["a","b"]}}"#;
    assert_eq!(ids(&run("config.json", ok.as_bytes())), Vec::<&str>::new());
    let c = Catalogue::compiled().unwrap();
    assert!(c.get("PM-KTF-004").unwrap().act_alone);
}

#[test]
fn config_that_is_not_json_is_incomplete_and_deep_json_is_bounded() {
    let a = run("config.json", b"{\"class_name\": ");
    assert!(matches!(a.incomplete, Some(Limit::Unsupported(_))));
    let mut deep = String::new();
    for _ in 0..40 {
        deep.push_str("{\"config\":");
    }
    deep.push_str("{}");
    deep.push_str(&"}".repeat(40));
    let b = budget_with(StepCaps::DEFAULT.with_depth(StepKind::YamlNodes, 8));
    let src = SliceSource::new(deep.into_bytes(), "config.json");
    let a = analyse_keras_tf(&src, &b, Profile::Quick).unwrap();
    assert!(matches!(a.incomplete, Some(Limit::Depth { .. })));
}

// ---- protobuf ----

fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = u8::try_from(v & 0x7F).unwrap();
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

fn ld(field: u64, payload: &[u8]) -> Vec<u8> {
    let mut v = varint(field << 3 | 2);
    v.extend_from_slice(&varint(u64::try_from(payload.len()).unwrap()));
    v.extend_from_slice(payload);
    v
}

fn vf(field: u64, value: u64) -> Vec<u8> {
    let mut v = varint(field << 3);
    v.extend_from_slice(&varint(value));
    v
}

fn s(field: u64, text: &str) -> Vec<u8> {
    ld(field, text.as_bytes())
}

fn node(name: &str, op: &str) -> Vec<u8> {
    [s(1, name), s(2, op)].concat()
}

fn graph_def(nodes: &[Vec<u8>], functions: &[(&str, Vec<Vec<u8>>)]) -> Vec<u8> {
    let mut v = Vec::new();
    for n in nodes {
        v.extend_from_slice(&ld(1, n));
    }
    if !functions.is_empty() {
        let mut lib = Vec::new();
        for (name, fnodes) in functions {
            let mut f = ld(1, &s(1, name));
            for n in fnodes {
                f.extend_from_slice(&ld(3, n));
            }
            lib.extend_from_slice(&ld(1, &f));
        }
        v.extend_from_slice(&ld(2, &lib));
    }
    v
}

fn saved_model(graph: &[u8]) -> Vec<u8> {
    let meta = ld(2, graph);
    [vf(1, 1), ld(2, &meta)].concat()
}

fn pb(nodes: &[Vec<u8>]) -> Vec<u8> {
    saved_model(&graph_def(nodes, &[]))
}

#[test]
fn savedmodel_pyfunc_is_high() {
    for op in [
        "PyFunc",
        "PyFuncStateless",
        "EagerPyFunc",
        "PyCall",
        "ShellExecute",
        "ExecuteOp",
        "LoadLibrary",
    ] {
        let a = run("saved_model.pb", &pb(&[node("x", "Const"), node("call", op)]));
        assert_eq!(ids(&a), vec!["PM-KTF-006"], "{op}");
    }
    let a = run(
        "saved_model.pb",
        &pb(&[node("a", "Add"), node("b", "Add"), node("c", "MatMul")]),
    );
    assert_eq!(ids(&a), Vec::<&str>::new());
    assert_eq!(tf(&a).ops, vec![("Add".to_owned(), 2), ("MatMul".to_owned(), 1)]);
    let c = Catalogue::compiled().unwrap();
    assert_eq!(c.get("PM-KTF-006").unwrap().effective_severity(), Some(Severity::High));
    assert!(c.get("PM-KTF-006").unwrap().act_alone);
}

#[test]
fn readfile_op_is_review() {
    for op in ["ReadFile", "WriteFile", "MatchingFiles", "SystemConfig"] {
        let a = run("saved_model.pb", &pb(&[node("n", op)]));
        assert_eq!(ids(&a), vec!["PM-KTF-007"], "{op}");
    }
    let c = Catalogue::compiled().unwrap();
    let rule = c.get("PM-KTF-007").unwrap();
    assert_eq!(rule.effective_severity(), Some(Severity::Medium));
    assert!(!rule.act_alone);
}

#[test]
fn the_standard_saver_is_not_a_finding_but_a_stray_save_op_is() {
    let saver = pb(&[node("save/SaveV2", "SaveV2"), node("save/RestoreV2", "RestoreV2")]);
    let a = run("saved_model.pb", &saver);
    assert_eq!(ids(&a), Vec::<&str>::new());
    assert_eq!(tf(&a).ops.len(), 2, "saver ops are still counted in the facts");
    // In traced save and restore functions of the library.
    let g = graph_def(
        &[node("x", "Const")],
        &[
            (
                "__inference__traced_save_123",
                vec![node("SaveV2", "SaveV2"), node("m", "MergeV2Checkpoints")],
            ),
            ("__inference__traced_restore_9", vec![node("r", "RestoreV2")]),
        ],
    );
    assert_eq!(ids(&run("saved_model.pb", &saved_model(&g))), Vec::<&str>::new());
    // The same op elsewhere is reported, and nothing exempts a Python op in a saver.
    let g = graph_def(
        &[node("evil", "SaveV2")],
        &[("__inference__traced_save_1", vec![node("p", "PyFunc")])],
    );
    let a = run("saved_model.pb", &saved_model(&g));
    assert_eq!(ids(&a), vec!["PM-KTF-006", "PM-KTF-007"]);
}

#[test]
fn function_library_nodes_are_walked() {
    let g = graph_def(&[node("a", "Add")], &[("f", vec![node("n", "PyFunc")])]);
    let a = run("saved_model.pb", &saved_model(&g));
    assert_eq!(ids(&a), vec!["PM-KTF-006"]);
}

#[test]
fn metagraph_and_graphdef_roots_are_named() {
    let g = graph_def(&[node("n", "PyFunc")], &[]);
    // `.meta` is a MetaGraphDef: graph_def is field 2.
    assert_eq!(ids(&run("model.ckpt.meta", &ld(2, &g))), vec!["PM-KTF-006"]);
    // A frozen graph is a GraphDef.
    assert_eq!(ids(&run("frozen.pb", &g)), vec!["PM-KTF-006"]);
    // Unnamed: a leading varint field is a SavedModel.
    let b = budget();
    let src = SliceSource::new(pb(&[node("n", "PyFunc")]), "x");
    assert_eq!(
        ids(&analyse_keras_tf(&src, &b, Profile::Quick).unwrap()),
        vec!["PM-KTF-006"]
    );
}

#[test]
fn keras_metadata_pb_carries_layer_configs() {
    let cfg = lambda_v2(&code_naming(&["system"]));
    let object = [vf(2, 1), s(3, "root.lam"), s(4, "_tf_keras_layer"), s(5, &cfg)].concat();
    let meta = ld(1, &object);
    let a = run("keras_metadata.pb", &meta);
    assert_eq!(ids(&a), vec!["PM-KTF-001"]);
    assert_eq!(a.facts.format, ModelFormat::TfSavedModel);
}

#[test]
fn malformed_protobuf_is_incomplete_never_clean() {
    let good = pb(&[node("n", "PyFunc")]);
    let mut bad = good.clone();
    bad.extend_from_slice(&varint(2 << 3 | 2));
    bad.extend_from_slice(&varint(10_000));
    let a = run("saved_model.pb", &bad);
    assert!(matches!(a.incomplete, Some(Limit::Unsupported(_))));
    // What was found before the damage is kept.
    assert!(has(&a, "PM-KTF-006"));
    let mut bad = good;
    bad.push(0x0B);
    assert!(run("saved_model.pb", &bad).incomplete.is_some());
}

#[test]
fn node_budget_bounds_the_walk() {
    let nodes: Vec<Vec<u8>> = (0..40).map(|i| node(&format!("n{i}"), "Add")).collect();
    let b = budget_with(StepCaps::DEFAULT.with_steps(StepKind::ProtoNodes, 5));
    let src = SliceSource::new(pb(&nodes), "saved_model.pb");
    let a = analyse_keras_tf_named(&src, "saved_model.pb", &b, Profile::Quick).unwrap();
    assert!(matches!(a.incomplete, Some(Limit::Steps { .. })));
}

// ---- assets ----

#[test]
fn asset_with_elf_magic_is_high() {
    let mut elf = b"\x7fELF\x02\x01".to_vec();
    elf.resize(64, 0);
    let b = budget();
    let a = analyse_tf_asset(&SliceSource::new(elf, "vocab.txt"), "assets/vocab.txt", &b).unwrap();
    assert_eq!(ids(&a), vec!["PM-KTF-008"]);
    assert_eq!(
        tf(&a).assets,
        vec![("assets/vocab.txt".to_owned(), Some(MagicKind::Elf))]
    );
    let a = analyse_tf_asset(&SliceSource::new(pe_stub(), "x"), "assets/x.exe", &b).unwrap();
    assert_eq!(ids(&a), vec!["PM-KTF-008"]);
    let a = analyse_tf_asset(&SliceSource::new(b"PK\x03\x04rest".to_vec(), "x"), "assets/a.zip", &b).unwrap();
    assert_eq!(ids(&a), vec!["PM-KTF-008"]);
    // Text and data are fine.
    let a = analyse_tf_asset(
        &SliceSource::new(b"the\nquick\nfox\n".to_vec(), "x"),
        "assets/vocab.txt",
        &b,
    )
    .unwrap();
    assert_eq!(ids(&a), Vec::<&str>::new());
    let c = Catalogue::compiled().unwrap();
    assert_eq!(c.get("PM-KTF-008").unwrap().effective_severity(), Some(Severity::High));
}

// ---- HDF5 ----

const O: usize = 8;

fn le(v: u64, n: usize) -> Vec<u8> {
    v.to_le_bytes().get(..n).unwrap().to_vec()
}

fn pad8(mut v: Vec<u8>) -> Vec<u8> {
    while !v.len().is_multiple_of(8) {
        v.push(0);
    }
    v
}

/// A version 1 object header holding `msgs` (type, data).
fn oh_v1(msgs: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (t, d) in msgs {
        let d = pad8(d.clone());
        body.extend_from_slice(&le(u64::from(*t), 2));
        body.extend_from_slice(&le(u64::try_from(d.len()).unwrap(), 2));
        body.extend_from_slice(&[0, 0, 0, 0]);
        body.extend_from_slice(&d);
    }
    let mut v = vec![1, 0];
    v.extend_from_slice(&le(u64::try_from(msgs.len()).unwrap(), 2));
    v.extend_from_slice(&le(1, 4));
    v.extend_from_slice(&le(u64::try_from(body.len()).unwrap(), 4));
    v.extend_from_slice(&[0, 0, 0, 0]);
    v.extend_from_slice(&body);
    v
}

/// The fixed head of an attribute message (version 1) around its parts.
fn attr_message(name: &str, dt: &[u8], ds: &[u8], data: &[u8]) -> Vec<u8> {
    let mut nm = name.as_bytes().to_vec();
    nm.push(0);
    let mut v = vec![1, 0];
    v.extend_from_slice(&le(u64::try_from(nm.len()).unwrap(), 2));
    v.extend_from_slice(&le(u64::try_from(dt.len()).unwrap(), 2));
    v.extend_from_slice(&le(u64::try_from(ds.len()).unwrap(), 2));
    v.extend_from_slice(&pad8(nm));
    v.extend_from_slice(&pad8(dt.to_vec()));
    v.extend_from_slice(&pad8(ds.to_vec()));
    v.extend_from_slice(data);
    v
}

/// An attribute holding a fixed-length string.
fn attr_fixed(name: &str, value: &[u8]) -> Vec<u8> {
    let mut dt = vec![0x13, 0, 0, 0];
    dt.extend_from_slice(&le(u64::try_from(value.len()).unwrap(), 4));
    attr_message(name, &dt, &[1, 0, 0, 0, 0, 0, 0, 0], value)
}

/// An attribute holding one variable-length string in a global heap.
fn attr_vlen(name: &str, len: u32, heap: u64, index: u32) -> Vec<u8> {
    let mut dt = vec![0x19, 0x01, 0, 0];
    dt.extend_from_slice(&le(16, 4));
    dt.extend_from_slice(&[0u8; 8]);
    let mut data = le(u64::from(len), 4);
    data.extend_from_slice(&le(heap, O));
    data.extend_from_slice(&le(u64::from(index), 4));
    attr_message(name, &dt, &[1, 0, 0, 0, 0, 0, 0, 0], &data)
}

/// A global heap collection with one object (index 1).
fn gcol(data: &[u8]) -> Vec<u8> {
    let mut obj = le(1, 2);
    obj.extend_from_slice(&le(1, 2));
    obj.extend_from_slice(&[0u8; 4]);
    obj.extend_from_slice(&le(u64::try_from(data.len()).unwrap(), 8));
    obj.extend_from_slice(&pad8(data.to_vec()));
    obj.extend_from_slice(&[0u8; 16]);
    let mut v = b"GCOL".to_vec();
    v.extend_from_slice(&[1, 0, 0, 0]);
    v.extend_from_slice(&le(u64::try_from(16 + obj.len()).unwrap(), 8));
    v.extend_from_slice(&obj);
    v
}

/// What a symbol table entry of the root group refers to.
enum Child {
    /// An object header at this address.
    Object(u64),
    /// A soft link with this value.
    Soft(String),
}

struct H5 {
    bytes: Vec<u8>,
}

impl H5 {
    /// The superblock (version 0); the end of file and root header are patched in `finish`.
    fn new() -> Self {
        let mut b = Vec::new();
        b.extend_from_slice(b"\x89HDF\r\n\x1a\n");
        b.extend_from_slice(&[0, 0, 0, 0, 0, 8, 8, 0]);
        b.extend_from_slice(&le(4, 2));
        b.extend_from_slice(&le(16, 2));
        b.extend_from_slice(&le(0, 4));
        b.extend_from_slice(&le(0, O)); // base address
        b.extend_from_slice(&le(u64::MAX, O)); // free space
        b.extend_from_slice(&le(0, O)); // end of file, patched
        b.extend_from_slice(&le(u64::MAX, O)); // driver info
        b.extend_from_slice(&le(0, O)); // root link name offset
        b.extend_from_slice(&le(0, O)); // root object header, patched
        b.extend_from_slice(&le(0, 4));
        b.extend_from_slice(&le(0, 4));
        b.extend_from_slice(&[0u8; 16]);
        assert_eq!(b.len(), 96);
        Self { bytes: b }
    }

    fn add(&mut self, data: &[u8]) -> u64 {
        while !self.bytes.len().is_multiple_of(8) {
            self.bytes.push(0);
        }
        let at = u64::try_from(self.bytes.len()).unwrap();
        self.bytes.extend_from_slice(data);
        at
    }

    /// A symbol table message over `children` (name, child).
    fn group_messages(&mut self, children: &[(&str, Child)]) -> (u16, Vec<u8>) {
        let mut heap_data = vec![0u8; 8];
        let mut names = Vec::new();
        for (name, child) in children {
            let off = heap_data.len();
            heap_data.extend_from_slice(name.as_bytes());
            heap_data.push(0);
            let soft = if let Child::Soft(v) = child {
                let voff = heap_data.len();
                heap_data.extend_from_slice(v.as_bytes());
                heap_data.push(0);
                Some(voff)
            } else {
                None
            };
            while !heap_data.len().is_multiple_of(8) {
                heap_data.push(0);
            }
            names.push((off, soft));
        }
        let data_addr = self.add(&heap_data);
        let mut heap = b"HEAP".to_vec();
        heap.extend_from_slice(&[0, 0, 0, 0]);
        heap.extend_from_slice(&le(u64::try_from(heap_data.len()).unwrap(), 8));
        heap.extend_from_slice(&le(1, 8));
        heap.extend_from_slice(&le(data_addr, O));
        let heap_addr = self.add(&heap);
        let mut snod = b"SNOD".to_vec();
        snod.extend_from_slice(&[1, 0]);
        snod.extend_from_slice(&le(u64::try_from(children.len()).unwrap(), 2));
        for ((_, child), (off, soft)) in children.iter().zip(&names) {
            snod.extend_from_slice(&le(u64::try_from(*off).unwrap(), O));
            match child {
                Child::Object(addr) => {
                    snod.extend_from_slice(&le(*addr, O));
                    snod.extend_from_slice(&le(0, 4));
                    snod.extend_from_slice(&le(0, 4));
                    snod.extend_from_slice(&[0u8; 16]);
                }
                Child::Soft(_) => {
                    snod.extend_from_slice(&le(0, O));
                    snod.extend_from_slice(&le(2, 4));
                    snod.extend_from_slice(&le(0, 4));
                    let mut scratch = le(u64::try_from(soft.unwrap()).unwrap(), 4);
                    scratch.resize(16, 0);
                    snod.extend_from_slice(&scratch);
                }
            }
        }
        let snod_addr = self.add(&snod);
        let mut tree = b"TREE".to_vec();
        tree.extend_from_slice(&[0, 0]);
        tree.extend_from_slice(&le(1, 2));
        tree.extend_from_slice(&le(u64::MAX, O));
        tree.extend_from_slice(&le(u64::MAX, O));
        tree.extend_from_slice(&le(0, 8));
        tree.extend_from_slice(&le(snod_addr, O));
        tree.extend_from_slice(&le(0, 8));
        let tree_addr = self.add(&tree);
        let mut st = le(tree_addr, O);
        st.extend_from_slice(&le(heap_addr, O));
        (0x11, st)
    }

    /// Writes the root header and patches the superblock.
    fn finish(mut self, root_msgs: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let root = self.add(&oh_v1(root_msgs));
        let eof = u64::try_from(self.bytes.len()).unwrap();
        patch(&mut self.bytes, 40, &le(eof, O));
        patch(&mut self.bytes, 64, &le(root, O));
        self.bytes
    }
}

fn patch(bytes: &mut [u8], at: usize, with: &[u8]) {
    for (i, b) in with.iter().enumerate() {
        if let Some(slot) = bytes.get_mut(at + i) {
            *slot = *b;
        }
    }
}

fn h5_with(attrs: &[(&str, &[u8])], extra_root: &[(u16, Vec<u8>)], children: &[(&str, Child)], mut h5: H5) -> Vec<u8> {
    let mut msgs: Vec<(u16, Vec<u8>)> = attrs.iter().map(|(n, v)| (0x0C, attr_fixed(n, v))).collect();
    if !children.is_empty() {
        let st = h5.group_messages(children);
        msgs.push(st);
    }
    msgs.extend(extra_root.iter().cloned());
    h5.finish(&msgs)
}

fn plain_h5() -> Vec<u8> {
    let cfg = lambda_v2(&code_naming(&["add"]));
    h5_with(
        &[
            ("model_config", cfg.as_bytes()),
            ("keras_version", b"2.15.0"),
            ("backend", b"tensorflow"),
        ],
        &[],
        &[],
        H5::new(),
    )
}

#[test]
fn h5_root_attributes_are_read_and_the_config_analysed() {
    let a = run("model.h5", &plain_h5());
    assert!(a.incomplete.is_none(), "{:?}", a.incomplete);
    assert_eq!(ids(&a), vec!["PM-KTF-002"]);
    let k = keras(&a);
    assert_eq!(k.keras_version.as_deref(), Some("2.15.0"));
    assert_eq!(k.backend.as_deref(), Some("tensorflow"));
    assert!(k.layers.iter().any(|l| l.class_name == "Lambda" && l.lambda));
    assert_eq!(a.facts.format, ModelFormat::KerasH5);
    // Content decides without a name.
    let b = budget();
    let src = SliceSource::new(plain_h5(), "x");
    assert_eq!(
        analyse_keras_tf(&src, &b, Profile::Quick).unwrap().facts.format,
        ModelFormat::KerasH5
    );
}

#[test]
fn h5_lambda_with_os_bytecode_is_critical_and_training_config_is_read() {
    let cfg = lambda_v2(&code_naming(&["popen"]));
    let h = h5_with(&[("training_config", cfg.as_bytes())], &[], &[], H5::new());
    assert_eq!(ids(&run("m.h5", &h)), vec!["PM-KTF-001"]);
}

#[test]
fn h5_variable_length_string_attribute_is_read() {
    let mut h5 = H5::new();
    let heap = h5.add(&gcol(b"3.0.1"));
    let msgs = vec![(0x0C, attr_vlen("keras_version", 5, heap, 1))];
    let h = h5.finish(&msgs);
    let a = run("m.h5", &h);
    assert!(a.incomplete.is_none(), "{:?}", a.incomplete);
    assert_eq!(keras(&a).keras_version.as_deref(), Some("3.0.1"));
}

#[test]
fn h5_external_link_flagged() {
    // A new-style link message of type 64 (external): file and object path.
    let mut info = vec![0u8];
    info.extend_from_slice(b"other.h5\0/data\0");
    let mut link = vec![1, 0x08, 64, 5];
    link.extend_from_slice(b"ext01");
    link.extend_from_slice(&le(u64::try_from(info.len()).unwrap(), 2));
    link.extend_from_slice(&info);
    let h = h5_with(&[], &[(0x06, link)], &[], H5::new());
    let a = run("m.h5", &h);
    assert_eq!(ids(&a), vec!["PM-KTF-005"]);
    let l = keras(&a).h5_links.first().unwrap().clone();
    assert_eq!(l.kind, H5LinkKind::External);
    assert_eq!(l.path, "/ext01");
    assert_eq!(l.target, "other.h5:/data");
    let c = Catalogue::compiled().unwrap();
    assert_eq!(
        c.get("PM-KTF-005").unwrap().effective_severity(),
        Some(Severity::Medium)
    );
}

#[test]
fn h5_virtual_dataset_and_external_storage_are_flagged() {
    let mut h5 = H5::new();
    let virtual_ds = h5.add(&oh_v1(&[(0x08, vec![4, 3, 0, 0, 0, 0, 0, 0])]));
    let external_ds = h5.add(&oh_v1(&[(0x07, vec![1, 0, 0, 0, 1, 0, 1, 0])]));
    let plain_ds = h5.add(&oh_v1(&[(0x08, vec![3, 1, 0, 0, 0, 0, 0, 0])]));
    let h = h5_with(
        &[],
        &[],
        &[
            ("virt", Child::Object(virtual_ds)),
            ("ext", Child::Object(external_ds)),
            ("plain", Child::Object(plain_ds)),
        ],
        h5,
    );
    let a = run("m.h5", &h);
    assert!(a.incomplete.is_none(), "{:?}", a.incomplete);
    assert_eq!(ids(&a), vec!["PM-KTF-005", "PM-KTF-005"]);
    let mut found: Vec<(H5LinkKind, &str)> = keras(&a).h5_links.iter().map(|l| (l.kind, l.path.as_str())).collect();
    found.sort_by_key(|(_, p)| *p);
    assert_eq!(
        found,
        vec![(H5LinkKind::ExternalStorage, "/ext"), (H5LinkKind::Virtual, "/virt")]
    );
}

#[test]
fn h5_soft_links_are_flagged_only_when_they_cannot_be_in_the_file() {
    let h = h5_with(
        &[],
        &[],
        &[
            ("inside", Child::Soft("/model_weights/dense".into())),
            ("up", Child::Soft("../../outside".into())),
            ("url", Child::Soft("http://x.invalid/a".into())),
        ],
        H5::new(),
    );
    let a = run("m.h5", &h);
    assert_eq!(ids(&a), vec!["PM-KTF-005", "PM-KTF-005"]);
    assert_eq!(keras(&a).h5_links.len(), 3);
}

#[test]
fn h5_that_the_walker_does_not_follow_is_incomplete() {
    // Dense link storage: a link info message with a fractal heap address.
    let mut info = vec![0, 0];
    info.extend_from_slice(&le(0x1000, O));
    info.extend_from_slice(&le(u64::MAX, O));
    let h = h5_with(&[], &[(0x02, info)], &[], H5::new());
    let a = run("m.h5", &h);
    assert!(matches!(a.incomplete, Some(Limit::Unsupported(_))));
    // Not HDF5 at all.
    let a = run("m.h5", b"not an hdf5 file at all, just text");
    assert!(matches!(a.incomplete, Some(Limit::Unsupported(_))));
}

#[test]
fn h5_hostile_structures_are_bounded() {
    // Truncation and addresses outside the file are malformed, not panics.
    let good = plain_h5();
    for cut in [10, 40, 90, 100, good.len() - 5] {
        let a = run("m.h5", good.get(..cut).unwrap());
        assert!(a.incomplete.is_some(), "cut at {cut}");
    }
    let mut bad = good;
    patch(&mut bad, 64, &le(u64::from(u32::MAX), O));
    assert!(run("m.h5", &bad).incomplete.is_some());
    // A group that lists the superblock address as a child object is bounded.
    let h = h5_with(&[], &[], &[("loop", Child::Object(0))], H5::new());
    let a = run("m.h5", &h);
    assert!(a.incomplete.is_some() || a.findings.is_empty());
}

#[test]
fn h5_superblock_after_a_user_block_is_found() {
    let mut bytes = vec![0u8; 512];
    bytes.extend_from_slice(&plain_h5());
    let a = run("m.h5", &bytes);
    assert!(a.incomplete.is_none(), "{:?}", a.incomplete);
    assert_eq!(keras(&a).backend.as_deref(), Some("tensorflow"));
}

// ---- catalogue ----

#[test]
fn every_rule_id_is_in_the_catalogue() {
    let c = Catalogue::compiled().unwrap();
    let sources = [
        include_str!("mod.rs"),
        include_str!("config.rs"),
        include_str!("h5.rs"),
        include_str!("tf.rs"),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for src in sources {
        for (at, _) in src.match_indices("\"PM-") {
            let id: String = src
                .get(at + 1..)
                .unwrap_or_default()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect();
            let rule = c.get(&id).unwrap_or_else(|| panic!("{id} missing from the catalogue"));
            assert_eq!(rule.engine, "model-keras-tf", "{id}");
            assert_ne!(rule.level_source, LevelSourceKind::Limit, "{id}");
            seen.insert(id);
        }
    }
    let expected: std::collections::BTreeSet<String> = (1..=8).map(|n| format!("PM-KTF-{n:03}")).collect();
    assert_eq!(seen, expected);
}
