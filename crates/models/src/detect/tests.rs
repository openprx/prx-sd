//! Tests of [`super::identify`] on synthetic, inert buffers.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::*;
use crate::budget::{BudgetLimits, StepCaps};
use crate::source::SliceSource;
use crate::testutil::{EMPTY_DICT_PICKLE, ZipBuilder, marker_pickle, pe_stub};

fn size(b: &[u8]) -> u64 {
    u64::try_from(b.len()).unwrap()
}

fn whole(b: &[u8], name: Option<&str>) -> Identification {
    identify(b, size(b), name)
}

fn formats(id: &Identification) -> Vec<ModelFormat> {
    id.candidates.iter().map(|c| c.format).collect()
}

fn gguf_header() -> Vec<u8> {
    let mut v = b"GGUF".to_vec();
    v.extend_from_slice(&3u32.to_le_bytes());
    v.extend_from_slice(&0u64.to_le_bytes());
    v.extend_from_slice(&0u64.to_le_bytes());
    v.resize(256, 0);
    v
}

#[test]
fn detect_ranks_zip_pickle_polyglot() {
    // A pickle followed by a PyTorch-shaped zip written for offset 0: torch.load
    // dispatches on the leading bytes and reads the pickle; zipimport and other
    // end-locating readers rebase by the prepended-data delta and see the archive.
    let mut file = marker_pickle();
    let pickle_len = size(&file);
    file.extend_from_slice(
        &ZipBuilder::new()
            .stored("archive/data.pkl", EMPTY_DICT_PICKLE)
            .stored("archive/version", b"3\n")
            .build(),
    );
    let id = whole(&file, Some("model.bin"));
    assert!(id.polyglot);
    assert_eq!(id.families, vec![Family::Zip, Family::Pickle]);
    let first = *id.candidates.first().unwrap();
    assert_eq!(
        (first.format, first.strength, first.anchor),
        (ModelFormat::Pickle, Strength::Structure, Anchor::Start)
    );
    let second = *id.candidates.get(1).unwrap();
    assert_eq!(
        (second.format, second.strength, second.anchor),
        (ModelFormat::PytorchZip, Strength::Structure, Anchor::End)
    );
    assert!(second.offset > pickle_len);
    assert_eq!(id.best(), Some(ModelFormat::Pickle));
}

#[test]
fn model_zip_alone_is_not_a_polyglot() {
    let zip = ZipBuilder::new()
        .stored("archive/data.pkl", EMPTY_DICT_PICKLE)
        .stored("archive/data/0", &[0u8; 16])
        .build();
    let id = whole(&zip, Some("model.pt"));
    assert!(!id.polyglot);
    assert_eq!(id.families, vec![Family::Zip]);
    let first = *id.candidates.first().unwrap();
    assert_eq!((first.format, first.anchor), (ModelFormat::PytorchZip, Anchor::Start));
}

#[test]
fn reordered_model_zip_is_found_through_the_central_directory() {
    // First member hides the layout; the central directory walk still finds it.
    let zip = ZipBuilder::new()
        .stored("README", b"prx-sd-test-marker")
        .stored("archive/data.pkl", EMPTY_DICT_PICKLE)
        .build();
    let id = whole(&zip, None);
    let c = id
        .candidates
        .iter()
        .find(|c| c.format == ModelFormat::PytorchZip)
        .unwrap();
    assert_eq!((c.strength, c.anchor), (Strength::Structure, Anchor::End));
    assert!(!id.polyglot);
}

#[test]
fn zip_layouts() {
    let ts = ZipBuilder::new()
        .stored("archive/constants.pkl", EMPTY_DICT_PICKLE)
        .build();
    assert_eq!(whole(&ts, None).best(), Some(ModelFormat::Torchscript));
    let ts2 = ZipBuilder::new()
        .stored("archive/data.pkl", EMPTY_DICT_PICKLE)
        .stored("archive/code/__torch__/m.py", b"")
        .build();
    // First member says PytorchZip at the start; the full walk says TorchScript from the end.
    let id = whole(&ts2, None);
    assert!(formats(&id).contains(&ModelFormat::Torchscript));
    let keras = ZipBuilder::new()
        .stored("metadata.json", b"{}")
        .stored("config.json", b"{}")
        .build();
    assert_eq!(whole(&keras, None).best(), Some(ModelFormat::Keras3));
    let npz = ZipBuilder::new().stored("a.npy", b"").stored("b.npy", b"").build();
    assert_eq!(whole(&npz, None).best(), Some(ModelFormat::Npz));
    let plain = ZipBuilder::new().stored("docs/readme.txt", b"x").build();
    let id = whole(&plain, None);
    assert_eq!(id.candidates, Vec::<Candidate>::new());
    assert_eq!(id.families, vec![Family::Zip]);
}

#[test]
fn gguf_with_appended_zip_is_a_polyglot() {
    let mut file = gguf_header();
    file.extend_from_slice(
        &ZipBuilder::new()
            .stored("__main__.py", b"print('prx-sd-test-marker')")
            .build(),
    );
    let id = whole(&file, Some("model.gguf"));
    assert!(id.polyglot);
    assert_eq!(id.families, vec![Family::Zip, Family::Gguf]);
    let first = *id.candidates.first().unwrap();
    assert_eq!((first.format, first.strength), (ModelFormat::Gguf, Strength::Structure));
}

#[test]
fn large_object_uses_the_given_tail() {
    // Prefix of a GGUF; the tail holds an end record and its directory.
    let prefix = gguf_header();
    let zip = ZipBuilder::new()
        .stored("__main__.py", b"print('prx-sd-test-marker')")
        .build();
    let total: u64 = 10 << 30;
    // Entries written as if the archive started at `total - zip.len()`.
    let base = total - size(&zip);
    let tail = ZipBuilder::new()
        .stored("__main__.py", b"print('prx-sd-test-marker')")
        .build_at(base);
    let id = identify_with_tail(&prefix, &tail, total, Some("big.gguf"));
    assert!(id.polyglot);
    // Without the tail the same prefix is a plain GGUF.
    let id = identify(&prefix, total, Some("big.gguf"));
    assert!(!id.polyglot);
    assert_eq!(id.families, vec![Family::Gguf]);
}

#[test]
fn gguf_magic_and_versions() {
    assert_eq!(
        whole(&gguf_header(), None).candidates.first().unwrap().strength,
        Strength::Structure
    );
    let mut bad = gguf_header();
    bad.get_mut(4..8).unwrap().copy_from_slice(&9u32.to_le_bytes());
    assert_eq!(whole(&bad, None).candidates.first().unwrap().strength, Strength::Magic);
    let mut swapped = b"FUGG".to_vec();
    swapped.extend_from_slice(&3u32.to_be_bytes());
    swapped.resize(64, 0);
    let id = whole(&swapped, None);
    assert_eq!(id.best(), Some(ModelFormat::Gguf));
    assert_eq!(id.candidates.first().unwrap().strength, Strength::Structure);
    assert_eq!(
        whole(b"tjgg\x01\x00\x00\x00", None).best(),
        Some(ModelFormat::GgmlLegacy)
    );
}

#[test]
fn safetensors_length_plus_brace_rule() {
    let header = br#"{"__metadata__":{"k":"v"}}"#;
    let mut file = size(header).to_le_bytes().to_vec();
    file.extend_from_slice(header);
    file.extend_from_slice(&[0u8; 16]);
    let id = whole(&file, Some("model.safetensors"));
    let first = *id.candidates.first().unwrap();
    assert_eq!(
        (first.format, first.strength),
        (ModelFormat::Safetensors, Strength::Structure)
    );
    // A header length past the end of the object is not safetensors.
    let mut bad = (1u64 << 40).to_le_bytes().to_vec();
    bad.extend_from_slice(header);
    let id = whole(&bad, Some("model.safetensors"));
    let c = id
        .candidates
        .iter()
        .find(|c| c.format == ModelFormat::Safetensors)
        .unwrap();
    assert_eq!(c.strength, Strength::Name);
    assert_eq!(id.families, Vec::<Family>::new());
}

#[test]
fn pickles_framed_unframed_and_legacy() {
    let id = whole(EMPTY_DICT_PICKLE, None);
    assert_eq!(id.candidates.first().unwrap().strength, Strength::Structure);
    // A bare protocol marker is a magic, not structure.
    let id = whole(&[0x80, 0x02, 0xFF, 0xFF], None);
    assert_eq!(id.candidates.first().unwrap().strength, Strength::Magic);
    // Protocol 0 needs a pickle name suffix.
    let p0 = b"(lp0\nI1\na.";
    assert_eq!(whole(p0, None).candidates, Vec::<Candidate>::new());
    let id = whole(p0, Some("weights.pkl"));
    let first = *id.candidates.first().unwrap();
    assert_eq!((first.format, first.strength), (ModelFormat::Pickle, Strength::Magic));
    // Legacy PyTorch magic number pickle.
    let legacy = [
        0x80, 0x02, 0x8a, 0x0a, 0x6c, 0xfc, 0x9c, 0x46, 0xf9, 0x20, 0x6a, 0xa8, 0x50, 0x19, b'.',
    ];
    let id = whole(&legacy, None);
    for format in [ModelFormat::PytorchLegacy, ModelFormat::Pickle] {
        let c = id.candidates.iter().find(|c| c.format == format).unwrap();
        assert_eq!(
            (c.strength, c.anchor),
            (Strength::Structure, Anchor::Start),
            "{format:?}"
        );
    }
    assert_eq!(id.families, vec![Family::Pickle]);
}

#[test]
fn npy_hdf5_tar_sevenzip() {
    assert_eq!(
        whole(b"\x93NUMPY\x01\x00v\x00{'descr': '<f4'}", None).best(),
        Some(ModelFormat::Npy)
    );
    let mut h5 = vec![0u8; 1024];
    h5.get_mut(512..520).unwrap().copy_from_slice(b"\x89HDF\r\n\x1a\n");
    let id = whole(&h5, None);
    assert_eq!(id.best(), Some(ModelFormat::KerasH5));
    assert_eq!(id.candidates.first().unwrap().offset, 512);
    let mut tar = vec![0u8; 512];
    tar.get_mut(..8).unwrap().copy_from_slice(b"storages");
    tar.get_mut(257..262).unwrap().copy_from_slice(b"ustar");
    let id = whole(&tar, None);
    assert_eq!(id.best(), Some(ModelFormat::PytorchLegacy));
    assert_eq!(id.families, vec![Family::Tar]);
    let sz = b"7z\xbc\xaf\x27\x1c\x00\x04";
    assert_eq!(whole(sz, Some("model.pt")).best(), Some(ModelFormat::SevenZipTorch));
    let id = whole(sz, Some("backup.7z"));
    assert_eq!(id.candidates, Vec::<Candidate>::new());
    assert_eq!(id.families, vec![Family::SevenZip]);
}

#[test]
fn executable_with_appended_zip_is_a_polyglot_and_ape_is_llamafile() {
    let mut pe = pe_stub();
    pe.extend_from_slice(&ZipBuilder::new().stored("model.gguf", b"GGUF").build());
    let id = whole(&pe, None);
    assert!(id.polyglot);
    assert!(id.families.contains(&Family::Executable));
    let mut ape = b"MZqFpD='\n".to_vec();
    ape.resize(128, b' ');
    let id = whole(&ape, None);
    assert_eq!(id.candidates.first().unwrap().strength, Strength::Magic);
    ape.extend_from_slice(&ZipBuilder::new().stored("model.gguf", b"GGUF").build());
    let id = whole(&ape, Some("model.llamafile"));
    let first = *id.candidates.first().unwrap();
    assert_eq!(
        (first.format, first.strength),
        (ModelFormat::Llamafile, Strength::Structure)
    );
}

#[test]
fn name_only_candidates_rank_last() {
    let id = whole(b"plain text", Some("tokenizer_config.json"));
    let first = *id.candidates.first().unwrap();
    assert_eq!(
        (first.format, first.strength, first.anchor),
        (ModelFormat::TokenizerConfig, Strength::Name, Anchor::Name)
    );
    assert!(id.families.is_empty() && !id.polyglot);
    // Content beats a misleading name.
    let id = whole(&gguf_header(), Some("model.safetensors"));
    assert_eq!(formats(&id), vec![ModelFormat::Gguf, ModelFormat::Safetensors]);
    // Directory parts are ignored and names compare case-insensitively.
    assert_eq!(
        whole(b"x", Some("models/X/CONFIG.JSON")).best(),
        Some(ModelFormat::HfConfig)
    );
    assert_eq!(
        whole(b"{}", Some("chat_template.jinja")).best(),
        Some(ModelFormat::ChatTemplate)
    );
    assert_eq!(
        whole(b"{}", Some("my.chat_template.v2.jinja")).best(),
        Some(ModelFormat::ChatTemplate)
    );
    assert_eq!(whole(b"{}", Some("index.jinja")).candidates, Vec::<Candidate>::new());
    assert_eq!(
        whole(b"{}", Some("model.safetensors.index.json")).best(),
        Some(ModelFormat::SafetensorsIndex)
    );
}

#[test]
fn hydra_onnx_tf_and_oci_probes() {
    assert_eq!(
        whole(b"model:\n  _target_: x.y\n", Some("conf.yaml")).best(),
        Some(ModelFormat::HydraYaml)
    );
    assert_eq!(
        whole(b"model:\n  name: x\n", Some("conf.yaml")).candidates,
        Vec::<Candidate>::new()
    );
    // ModelProto: ir_version 8, then producer_name (field 2, length-delimited).
    let onnx = b"\x08\x08\x12\x07pytorch";
    assert_eq!(
        whole(onnx, Some("m.onnx")).candidates.first().unwrap().strength,
        Strength::Structure
    );
    assert_eq!(
        whole(b"garbage", Some("m.onnx")).candidates.first().unwrap().strength,
        Strength::Name
    );
    assert_eq!(
        whole(b"\x08\x01\x12\x00", Some("saved_model.pb"))
            .candidates
            .first()
            .unwrap()
            .strength,
        Strength::Structure
    );
    assert_eq!(
        whole(br#"{"imageLayoutVersion": "1.0.0"}"#, Some("oci-layout"))
            .candidates
            .first()
            .unwrap()
            .strength,
        Strength::Structure
    );
}

#[test]
fn empty_and_truncated_inputs_are_handled() {
    let id = whole(b"", None);
    assert_eq!(id.candidates, Vec::<Candidate>::new());
    assert_eq!(id.families, Vec::<Family>::new());
    // A prefix longer than the declared size is cut to the size.
    let id = identify(&gguf_header(), 3, None);
    assert_eq!(id.candidates, Vec::<Candidate>::new());
    let id = identify_with_tail(b"PK\x05\x06", b"PK\x05\x06\0\0", 4, None);
    assert!(!id.polyglot);
}

#[test]
fn identify_source_reads_prefix_and_tail_through_the_budget() {
    let b = Budget::new(BudgetLimits::from_engine_limits(
        Instant::now() + Duration::from_secs(60),
        1 << 20,
        0,
        StepCaps::DEFAULT,
    ));
    let mut file = marker_pickle();
    file.extend_from_slice(&ZipBuilder::new().stored("archive/data.pkl", EMPTY_DICT_PICKLE).build());
    let src = SliceSource::new(file.clone(), "f").with_budget(Arc::clone(&b));
    let id = identify_source(&src, &b, Some("model.bin")).unwrap();
    assert_eq!(id, whole(&file, Some("model.bin")));
    assert_eq!(b.bytes_read(), size(&file));
    assert_eq!(b.memory_in_use(), 0);

    // An object larger than the prefix: prefix and tail are read separately.
    let mut big = gguf_header();
    big.resize(PREFIX_LEN + 100_000, 0);
    let base = size(&big);
    big.extend_from_slice(
        &ZipBuilder::new()
            .stored("__main__.py", b"print('prx-sd-test-marker')")
            .build_at(base),
    );
    let src = SliceSource::new(big, "big").with_budget(Arc::clone(&b));
    let id = identify_source(&src, &b, None).unwrap();
    assert!(id.polyglot);
}

#[test]
fn identification_names_nothing_from_failed_reading() {
    // A PyTorch-shaped zip behind a GGUF header whose record claims one entry
    // for two headers: the reading fails, names nothing, and still counts as
    // zip content for the polyglot flag.
    let zip = |entries: Option<u64>| {
        let mut zb = ZipBuilder::new()
            .stored("archive/data.pkl", EMPTY_DICT_PICKLE)
            .stored("archive/version", b"3\n");
        if let Some(n) = entries {
            zb = zb.entries_field(n);
        }
        let mut file = gguf_header();
        let base = size(&file);
        file.extend_from_slice(&zb.build_at(base));
        file
    };
    let bad = zip(Some(1));
    let id = whole(&bad, None);
    assert!(!formats(&id).contains(&ModelFormat::PytorchZip), "{id:?}");
    assert!(id.polyglot && id.families.contains(&Family::Zip));
    // Control: matching count names the layout from the end.
    let good = zip(None);
    let id = whole(&good, None);
    let c = id
        .candidates
        .iter()
        .find(|c| c.format == ModelFormat::PytorchZip)
        .unwrap();
    assert_eq!((c.strength, c.anchor), (Strength::Structure, Anchor::End));
}
