//! Pickle engine tests (plan P011 batch MF2).
//!
//! Every input is built here from opcode bytes: no Python, no pickle library,
//! no unpickler. Call arguments are only the command `true` and the marker
//! string `prx-sd-test-marker`; nothing is ever executed.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::vm::state::Rule;
use super::*;
use crate::budget::{BudgetLimits, StepCaps, StepKind};
use crate::catalogue::{Catalogue, Severity};
use crate::source::SliceSource;
use crate::testutil::{MARKER, base64_encode, binunicode, call_pickle};

fn budget(caps: StepCaps) -> Arc<Budget> {
    Budget::new(BudgetLimits::from_engine_limits(
        Instant::now() + Duration::from_mins(1),
        1 << 30,
        0,
        caps,
    ))
}

fn analyse_with(bytes: &[u8], caps: StepCaps, origin: PickleOrigin) -> Analysis<ModelFacts> {
    let src = SliceSource::new(bytes.to_vec(), "test.pkl");
    let b = budget(caps);
    analyse_pickle(&src, &b, PickleContext::new(Profile::Standard, origin))
}

fn analyse(bytes: &[u8]) -> Analysis<ModelFacts> {
    analyse_with(bytes, StepCaps::DEFAULT, PickleOrigin::Raw)
}

fn ids(a: &Analysis<ModelFacts>) -> Vec<&str> {
    a.findings.iter().map(|f| f.rule().as_str()).collect()
}

fn has(a: &Analysis<ModelFacts>, rule: Rule, key: &str) -> bool {
    a.findings
        .iter()
        .any(|f| f.rule().as_str() == rule.id() && f.evidence().key() == Some(key))
}

fn fires(a: &Analysis<ModelFacts>, rule: Rule) -> bool {
    a.findings.iter().any(|f| f.rule().as_str() == rule.id())
}

fn pickle_facts(a: &Analysis<ModelFacts>) -> &PickleFacts {
    match &a.facts.detail {
        FormatFacts::Pickle(p) => p,
        other => panic!("not pickle facts: {other:?}"),
    }
}

/// `SHORT_BINUNICODE` of `text`.
fn short(text: &str) -> Vec<u8> {
    let mut v = vec![0x8c, u8::try_from(text.len()).unwrap()];
    v.extend_from_slice(text.as_bytes());
    v
}

// --- Bypass tests ---------------------------------------------------------

#[test]
fn stack_global_via_memo_is_resolved() {
    // Module and name are memoised, popped, and read back before STACK_GLOBAL.
    let mut p = vec![0x80, 0x04];
    p.extend_from_slice(&short("os"));
    p.extend_from_slice(b"\x940");
    p.extend_from_slice(&short("system"));
    p.extend_from_slice(b"\x940h\x00h\x01\x93\x94");
    p.extend_from_slice(&short("true"));
    p.extend_from_slice(b"\x94\x85\x94R\x94.");
    let a = analyse(&p);
    assert!(has(&a, Rule::DangerousCall, "os.system"), "{:?}", ids(&a));
    assert!(!fires(&a, Rule::UnresolvedStackGlobal));
    assert_eq!(a.incomplete, None);
}

#[test]
fn second_stream_after_stop_is_scanned() {
    let mut p = crate::testutil::EMPTY_DICT_PICKLE.to_vec();
    p.extend_from_slice(&call_pickle("os", "system", "true"));
    let a = analyse(&p);
    assert!(fires(&a, Rule::MultipleStreams), "{:?}", ids(&a));
    assert!(has(&a, Rule::DangerousCall, "os.system"));
    assert_eq!(pickle_facts(&a).streams, 2);
}

#[test]
fn broken_tail_keeps_prior_globals() {
    let mut p = call_pickle("os", "system", "true");
    p.pop();
    p.push(0xFF);
    let a = analyse(&p);
    assert!(has(&a, Rule::DangerousCall, "os.system"), "{:?}", ids(&a));
    assert!(fires(&a, Rule::BrokenStream));
    let facts = pickle_facts(&a);
    assert!(facts.broken_tail);
    assert!(
        facts
            .globals
            .iter()
            .any(|g| g.module == "os" && g.name == "system" && g.denylisted)
    );
}

#[test]
fn frame_boundary_divergence_flagged() {
    // FRAME of 4 bytes, then a 10-byte SHORT_BINBYTES that runs past it.
    let mut p = vec![0x80, 0x04, 0x95];
    p.extend_from_slice(&4u64.to_le_bytes());
    p.extend_from_slice(b"C\x0812345678");
    p.extend_from_slice(b"0N.");
    let a = analyse(&p);
    assert!(fires(&a, Rule::FrameDivergence), "{:?}", ids(&a));
    assert!(!fires(&a, Rule::StructuralTamper));
}

#[test]
fn obj_result_discarded_is_flagged() {
    // MARK, GLOBAL, OBJ, POP: the constructed object is thrown away.
    let a = analyse(b"(ccollections\nOrderedDict\no0}.");
    assert!(has(&a, Rule::UnusedResult, "collections.OrderedDict"), "{:?}", ids(&a));
    assert!(!fires(&a, Rule::NonAllowlistedCall));
}

// --- Policy tests ---------------------------------------------------------

#[test]
fn getattr_chain_to_system_is_critical() {
    // getattr(getattr(torch.serialization, "os"), "system")("true")
    let mut p = b"\x80\x02cbuiltins\ngetattr\nq\x00h\x00ctorch\nserialization\n".to_vec();
    p.extend_from_slice(&binunicode(b"os"));
    p.extend_from_slice(b"\x86R");
    p.extend_from_slice(&binunicode(b"system"));
    p.extend_from_slice(b"\x86R");
    p.extend_from_slice(&binunicode(b"true"));
    p.extend_from_slice(b"\x85R.");
    let a = analyse(&p);
    let key = "torch.serialization.os.system";
    assert!(has(&a, Rule::ConstructedName, key), "{:?}", ids(&a));
    assert!(has(&a, Rule::DangerousCall, key));
    let catalogue = Catalogue::compiled().unwrap();
    let entry = catalogue.get(Rule::DangerousCall.id()).unwrap();
    assert_eq!(entry.effective_severity(), Some(Severity::Critical));
}

#[test]
fn parent_module_inheritance() {
    // `asyncio` is a denylisted module; its submodules inherit the entry.
    let a = analyse(b"\x80\x02casyncio.events\nget_event_loop\n)R.");
    assert!(
        has(&a, Rule::DangerousCall, "asyncio.events.get_event_loop"),
        "{:?}",
        ids(&a)
    );
    // A benign torch submodule does not inherit anything.
    let clean = analyse(b"\x80\x02ctorch.nn.modules.linear\nLinear\n)\x81.");
    assert!(!fires(&clean, Rule::DangerousCall), "{:?}", ids(&clean));
    assert!(!fires(&clean, Rule::NonAllowlistedCall));
}

#[test]
fn submodule_bypass_of_denylist_caught() {
    // `logging.config.listen` is listed; the pickle names the parent module
    // and walks to the submodule in the attribute name (protocol 4 resolves
    // dotted names).
    let mut p = vec![0x80, 0x04];
    p.extend_from_slice(&short("logging"));
    p.push(0x94);
    p.extend_from_slice(&short("config.listen"));
    p.extend_from_slice(b"\x94\x93\x94)R.");
    let a = analyse(&p);
    assert!(has(&a, Rule::DangerousCall, "logging.config.listen"), "{:?}", ids(&a));
}

#[test]
fn pip_main_is_flagged() {
    // pip.main(["prx-sd-test-marker"]) (CVE-2025-1716 shape).
    let mut p = b"\x80\x02cpip\nmain\n]q\x00".to_vec();
    p.extend_from_slice(&binunicode(MARKER.as_bytes()));
    p.extend_from_slice(b"a\x85R.");
    let a = analyse(&p);
    assert!(has(&a, Rule::DangerousCall, "pip.main"), "{:?}", ids(&a));
}

#[test]
fn lib2to3_helper_flagged() {
    let a = analyse(&call_pickle("lib2to3.pgen2.driver", "load_grammar", "true"));
    assert!(
        has(&a, Rule::DangerousCall, "lib2to3.pgen2.driver.load_grammar"),
        "{:?}",
        ids(&a)
    );
}

// --- Other tests ----------------------------------------------------------

#[test]
fn nested_base64_pickle_found() {
    let inner = call_pickle("os", "system", "true");
    let encoded = base64_encode(&inner);
    let mut p = vec![0x80, 0x02];
    p.extend_from_slice(&binunicode(encoded.as_bytes()));
    p.extend_from_slice(b"q\x00.");
    let a = analyse(&p);
    assert!(has(&a, Rule::Nested, "base64"), "{:?}", ids(&a));
    let lifted = a
        .findings
        .iter()
        .find(|f| f.rule().as_str() == Rule::DangerousCall.id())
        .unwrap();
    assert_eq!(lifted.evidence().key(), Some("os.system"));
    assert_eq!(lifted.inner(), ["nested base64 pickle at offset 2".to_owned()]);
}

#[test]
fn expansion_bounded_and_incomplete() {
    // Billion-laughs shape: every memo slot is a list of two copies of the previous one.
    let mut p = b"\x80\x02]q\x00".to_vec();
    for i in 0u8..150 {
        p.extend_from_slice(&[b'(', b'h', i, b'h', i, b'l', b'q', i + 1]);
    }
    p.push(b'.');
    let caps = StepCaps::DEFAULT.with_steps(StepKind::PickleOpcodes, 400);
    let a = analyse_with(&p, caps, PickleOrigin::Raw);
    assert!(has(&a, Rule::Expansion, "memo growth chain"), "{:?}", ids(&a));
    assert_eq!(
        a.incomplete,
        Some(Limit::Steps {
            what: StepKind::PickleOpcodes,
            limit: 400
        })
    );
}

#[test]
fn torch_state_dict_shape_is_clean() {
    // OrderedDict({"weight": _rebuild_tensor_v2(<storage 0>, 0, (2, 2), (2, 1), False, OrderedDict())})
    // with `_metadata` state, as `torch.save` writes it (protocol 2).
    let mut p = b"\x80\x02ccollections\nOrderedDict\nq\x00)Rq\x01(".to_vec();
    p.extend_from_slice(&binunicode(b"weight"));
    p.extend_from_slice(b"ctorch._utils\n_rebuild_tensor_v2\nq\x02((");
    p.extend_from_slice(&binunicode(b"storage"));
    p.extend_from_slice(b"ctorch\nFloatStorage\nq\x03");
    p.extend_from_slice(&binunicode(b"0"));
    p.extend_from_slice(&binunicode(b"cpu"));
    p.extend_from_slice(b"K\x04tq\x04QK\x00K\x02K\x02\x86q\x05K\x02K\x01\x86q\x06\x89h\x00)Rq\x07tq\x08Rq\x09u}q\x0a");
    p.extend_from_slice(&binunicode(b"_metadata"));
    p.extend_from_slice(b"h\x00)Rq\x0bsb.");
    let a = analyse(&p);
    assert_eq!(ids(&a), Vec::<&str>::new());
    assert_eq!(a.incomplete, None);
    let facts = pickle_facts(&a);
    assert_eq!(facts.persistent_ids, vec!["0".to_owned()]);
    assert_eq!((facts.protocol, facts.streams, facts.broken_tail), (Some(2), 1, false));
}

#[test]
fn budget_hit_is_incomplete_not_clean() {
    let caps = StepCaps::DEFAULT.with_steps(StepKind::PickleOpcodes, 100);
    let limit = Some(Limit::Steps {
        what: StepKind::PickleOpcodes,
        limit: 100,
    });
    let mut benign = b"\x80\x02](".to_vec();
    for _ in 0..200 {
        benign.extend_from_slice(b"K\x01");
    }
    let mut hidden = benign.clone();
    benign.extend_from_slice(b"e.");
    let a = analyse_with(&benign, caps, PickleOrigin::Raw);
    assert_eq!(a.incomplete, limit);
    assert_eq!(ids(&a), Vec::<&str>::new());
    // An import after the cap is still found by the post-budget scan.
    hidden.push(b'e');
    hidden.extend_from_slice(call_pickle("os", "system", "true").get(2..).unwrap());
    let a = analyse_with(&hidden, caps, PickleOrigin::Raw);
    assert_eq!(a.incomplete, limit);
    assert!(has(&a, Rule::DangerousImport, "os.system"), "{:?}", ids(&a));
}

#[test]
fn no_python_invoked() {
    // The needles are split so that this file does not match itself.
    let manifest = include_str!("../../Cargo.toml");
    for needle in [
        concat!("py", "o3"),
        concat!("cpy", "thon"),
        concat!("serde", "-pickle"),
        concat!("serde", "_pickle"),
        concat!("inline", "-python"),
    ] {
        assert!(!manifest.contains(needle), "manifest names {needle}");
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![root];
    let mut files = 0;
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            files += 1;
            let text = std::fs::read_to_string(&path).unwrap();
            for needle in [
                concat!("py", "o3"),
                concat!("std::", "process"),
                concat!("Command", "::new"),
                concat!("uns", "afe {"),
            ] {
                assert!(!text.contains(needle), "{} contains {needle}", path.display());
            }
        }
    }
    assert!(files > 10);
}

#[test]
fn pickle_rules_are_in_the_catalogue() {
    let catalogue = Catalogue::compiled().unwrap();
    for rule in Rule::ALL {
        let entry = catalogue.get(rule.id()).unwrap();
        assert_eq!(entry.engine, "model-pickle", "{}", rule.id());
        assert!(entry.effective_severity().is_some(), "{}", rule.id());
    }
}

#[test]
fn legacy_magic_produced_by_reduce_is_flagged() {
    // The first pickle of a legacy file must be the magic number literal.
    let mut literal = b"\x80\x02\x8a\x0a".to_vec();
    literal.extend_from_slice(&[0x6c, 0xfc, 0x9c, 0x46, 0xf9, 0x20, 0x6a, 0xa8, 0x50, 0x19]);
    literal.push(b'.');
    literal.extend_from_slice(b"\x80\x02K\xe9.");
    let a = analyse_with(&literal, StepCaps::DEFAULT, PickleOrigin::LegacyPytorchMagic);
    assert_eq!(ids(&a), Vec::<&str>::new());
    let reduced = call_pickle("os", "system", "true");
    let a = analyse_with(&reduced, StepCaps::DEFAULT, PickleOrigin::LegacyPytorchMagic);
    assert!(fires(&a, Rule::LegacyMagic), "{:?}", ids(&a));
}

#[test]
fn npy_object_array_runs_the_vm_with_file_offsets() {
    let pickle = call_pickle("os", "system", "true");
    let header = b"{'descr': '|O', 'fortran_order': False, 'shape': (1,), }     \n";
    let mut npy = b"\x93NUMPY\x01\x00".to_vec();
    npy.extend_from_slice(&u16::try_from(header.len()).unwrap().to_le_bytes());
    npy.extend_from_slice(header);
    npy.extend_from_slice(&pickle);
    let src = SliceSource::new(npy, "test.npy");
    let b = budget(StepCaps::DEFAULT);
    let a = analyse_npy(&src, &b);
    assert!(fires(&a, Rule::NumpyObjectArray), "{:?}", ids(&a));
    let call = a
        .findings
        .iter()
        .find(|f| f.rule().as_str() == Rule::DangerousCall.id())
        .unwrap();
    let header_end = u64::try_from(10 + header.len()).unwrap();
    // The REDUCE is the second-to-last byte of the pickle.
    let reduce = header_end + u64::try_from(pickle.len() - 2).unwrap();
    assert_eq!(call.evidence().offset(), Some(reduce));
    let FormatFacts::Npy(facts) = &a.facts.detail else {
        panic!("not npy facts");
    };
    assert!(facts.object_dtype);
    assert_eq!(facts.header_end, header_end);

    let plain = b"{'descr': '<f4', 'fortran_order': False, 'shape': (2, 3), }    \n";
    let mut npy = b"\x93NUMPY\x01\x00".to_vec();
    npy.extend_from_slice(&u16::try_from(plain.len()).unwrap().to_le_bytes());
    npy.extend_from_slice(plain);
    npy.extend_from_slice(&[0u8; 24]);
    let src = SliceSource::new(npy, "plain.npy");
    let a = analyse_npy(&src, &b);
    assert_eq!(ids(&a), Vec::<&str>::new());
    assert_eq!(a.incomplete, None);
    let FormatFacts::Npy(facts) = &a.facts.detail else {
        panic!("not npy facts");
    };
    assert_eq!((facts.shape.clone(), facts.data_len), (vec![2, 3], Some(24)));
}

#[test]
fn joblib_array_bytes_are_skipped() {
    // NumpyArrayWrapper(subclass, shape=(2,), order="C", dtype=numpy.dtype("f8")), then 16 raw bytes.
    let mut p = b"\x80\x02cjoblib.numpy_pickle\nNumpyArrayWrapper\nq\x00)\x81q\x01}q\x02(".to_vec();
    p.extend_from_slice(&binunicode(b"shape"));
    p.extend_from_slice(b"K\x02\x85");
    p.extend_from_slice(&binunicode(b"dtype"));
    p.extend_from_slice(b"cnumpy\ndtype\n");
    p.extend_from_slice(&binunicode(b"f8"));
    p.extend_from_slice(b"\x85Rub");
    p.extend_from_slice(&[0xFF; 16]);
    p.push(b'.');
    let a = analyse(&p);
    assert_eq!(ids(&a), Vec::<&str>::new());
    assert_eq!(a.incomplete, None);
}

#[test]
fn malformed_npy_header_is_reported_and_incomplete() {
    let mut npy = b"\x93NUMPY\x01\x00".to_vec();
    let header = b"{'descr': __import__('os'), }\n";
    npy.extend_from_slice(&u16::try_from(header.len()).unwrap().to_le_bytes());
    npy.extend_from_slice(header);
    let src = SliceSource::new(npy, "bad.npy");
    let b = budget(StepCaps::DEFAULT);
    let a = analyse_npy(&src, &b);
    assert_eq!(ids(&a), vec!["PM-NPY-001"]);
    assert!(matches!(a.incomplete, Some(Limit::Unsupported(_))));
}
