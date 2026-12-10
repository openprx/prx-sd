//! Tests of `prx-fp/1`, the manifests, their signatures, the diff and the
//! PM-FP rules, on synthetic, inert GGUF files built in memory (tensor bytes
//! are counting patterns; the overlay payload is the allow-listed marker).
#![allow(clippy::disallowed_methods)] // test pin sets (P007-update-format 3.3 item 1)

use std::sync::Arc;
use std::time::{Duration, Instant};

use prx_sd_crypto::{Crypto, HashLabel, Label, Pin, PinnedKeys, Role, TreeHasher};

use super::encode::{root_record, tensor_record};
use super::*;
use crate::budget::{Budget, BudgetLimits, StepCaps};
use crate::catalogue::{Catalogue, Severity};
use crate::facts::{CoverageFacts, CoverageGap, Profile, SafetensorsFacts, StTensor};
use crate::finding::{Analysis, ModelFinding};
use crate::gguf::analyse_gguf;
use crate::source::{SliceSource, SourceIdentity};
use crate::testutil::MARKER;

const MIB: u64 = 1024 * 1024;
const F32: u32 = 0;
const GGUF_STRING: u32 = 8;
const GGUF_U32: u32 = 4;
const GGUF_I32: u32 = 5;
const ALIGN: usize = 32;

fn crypto() -> &'static Crypto {
    prx_sd_crypto::crypto().unwrap()
}

fn budget() -> Arc<Budget> {
    Budget::new(BudgetLimits::from_engine_limits(
        Instant::now() + Duration::from_secs(300),
        512 * MIB,
        0,
        StepCaps::DEFAULT,
    ))
}

fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap()
}

fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&len64(s.len()).to_le_bytes());
    out.extend_from_slice(s);
}

/// A little-endian GGUF v3 writer.
#[derive(Debug, Clone, Default)]
struct Gguf {
    kv: Vec<u8>,
    n_kv: u64,
    tensors: Vec<u8>,
    n_tensors: u64,
}

impl Gguf {
    fn new() -> Self {
        Self::default().kv_str("general.architecture", "llama")
    }

    fn key(&mut self, k: &str, vtype: u32) {
        put_str(&mut self.kv, k.as_bytes());
        self.kv.extend_from_slice(&vtype.to_le_bytes());
        self.n_kv += 1;
    }

    fn kv_str(mut self, k: &str, v: &str) -> Self {
        self.key(k, GGUF_STRING);
        put_str(&mut self.kv, v.as_bytes());
        self
    }

    fn kv_u32(mut self, k: &str, v: u32) -> Self {
        self.key(k, GGUF_U32);
        self.kv.extend_from_slice(&v.to_le_bytes());
        self
    }

    fn kv_i32(mut self, k: &str, v: i32) -> Self {
        self.key(k, GGUF_I32);
        self.kv.extend_from_slice(&v.to_le_bytes());
        self
    }

    /// An F32 tensor of `n` elements at `rel` in the data section.
    fn tensor(self, name: &str, n: u64, rel: u64) -> Self {
        self.tensor_typed(name, n, rel, F32)
    }

    /// A tensor of ggml type `ty` with `n` elements at `rel`.
    fn tensor_typed(mut self, name: &str, n: u64, rel: u64, ty: u32) -> Self {
        put_str(&mut self.tensors, name.as_bytes());
        self.tensors.extend_from_slice(&1u32.to_le_bytes());
        self.tensors.extend_from_slice(&n.to_le_bytes());
        self.tensors.extend_from_slice(&ty.to_le_bytes());
        self.tensors.extend_from_slice(&rel.to_le_bytes());
        self.n_tensors += 1;
        self
    }

    fn header(&self) -> Vec<u8> {
        let mut h = b"GGUF".to_vec();
        h.extend_from_slice(&3u32.to_le_bytes());
        h.extend_from_slice(&self.n_tensors.to_le_bytes());
        h.extend_from_slice(&self.n_kv.to_le_bytes());
        h.extend_from_slice(&self.kv);
        h.extend_from_slice(&self.tensors);
        h
    }

    /// Header, zero padding to the alignment, then `data`.
    fn build(&self, data: &[u8]) -> Vec<u8> {
        let mut v = self.header();
        v.resize(v.len().div_ceil(ALIGN) * ALIGN, 0);
        v.extend_from_slice(data);
        v
    }
}

/// `n` bytes counting up from `seed`.
fn pattern(seed: u8, n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| seed.wrapping_add(u8::try_from(i % 251).unwrap()))
        .collect()
}

/// Two F32 tensors of 8 elements: `a` at 0, `b` at 32.
fn two_tensors() -> Gguf {
    Gguf::new().tensor("a", 8, 0).tensor("b", 8, 32)
}

fn two_data() -> Vec<u8> {
    let mut d = pattern(1, 32);
    d.extend_from_slice(&pattern(101, 32));
    d
}

fn analyse(src: &dyn ModelSource) -> Analysis<ModelFacts> {
    let b = budget();
    analyse_gguf(src, &b, Profile::Standard).unwrap()
}

fn fp_of(bytes: &[u8]) -> Fingerprint {
    let src = SliceSource::new(bytes.to_vec(), "test.gguf");
    let a = analyse(&src);
    assert_eq!(a.incomplete, None);
    let b = budget();
    fingerprint(crypto(), &src, &b, &a.facts).unwrap()
}

fn tensor<'a>(fp: &'a Fingerprint, name: &str) -> &'a TensorPrint {
    fp.tensors
        .iter()
        .find(|t| t.name == name)
        .unwrap_or_else(|| panic!("{name} not in the fingerprint"))
}

fn local_reference(fp: &Fingerprint) -> Reference {
    let bytes = Manifest::of(fp, None).to_bytes().unwrap();
    Reference::local(crypto(), "base-model", &bytes, DataDirTrust::Trusted)
        .unwrap()
        .unwrap()
}

fn rule_ids(c: &Comparison) -> Vec<&str> {
    c.findings.iter().map(|f| f.rule().as_str()).collect()
}

fn first(c: &Comparison) -> &ModelFinding {
    c.findings.first().unwrap()
}

/// `TreeHasher` over `bytes`, the reference construction.
fn tree(bytes: &[u8]) -> ContentDigest {
    let mut t = TreeHasher::new(crypto());
    t.update(bytes).unwrap();
    t.finish().unwrap()
}

fn unsupported_err(e: &FingerprintError) -> bool {
    matches!(e, FingerprintError::Limit(Limit::Unsupported(_)))
}

// ---- prx-fp/1 construction ----

#[test]
fn tensor_digest_equals_tree_hasher_root() {
    let fp = fp_of(&two_tensors().build(&two_data()));
    let data = two_data();
    let a = tree(data.get(..32).unwrap());
    let b = tree(data.get(32..).unwrap());
    assert_eq!((tensor(&fp, "a").len, tensor(&fp, "a").digest), (a.length, a.root));
    assert_eq!((tensor(&fp, "b").len, tensor(&fp, "b").digest), (b.length, b.root));
}

/// A tensor record encoded by hand, independent of the module's encoder.
fn hand_record(name: &str, dtype: &str, dims: &[u64], d: &ContentDigest) -> Vec<u8> {
    let mut v = vec![15u8];
    v.extend_from_slice(b"prx-fp/1 tensor");
    v.push(u8::try_from(name.len()).unwrap());
    v.extend_from_slice(name.as_bytes());
    v.push(u8::try_from(dtype.len()).unwrap());
    v.extend_from_slice(dtype.as_bytes());
    v.extend_from_slice(&u32::try_from(dims.len()).unwrap().to_be_bytes());
    for x in dims {
        v.extend_from_slice(&x.to_be_bytes());
    }
    v.extend_from_slice(&d.length.to_be_bytes());
    v.extend_from_slice(&1_048_576u32.to_be_bytes());
    v.extend_from_slice(&d.root);
    v
}

#[test]
fn records_digest_is_tree_over_sorted_record_stream() {
    // Table order b, a: the records are sorted by name.
    let data = two_data();
    let fp = fp_of(&Gguf::new().tensor("b", 8, 32).tensor("a", 8, 0).build(&data));
    let a = tree(data.get(..32).unwrap());
    let b = tree(data.get(32..).unwrap());
    let mut stream = hand_record("a", "F32", &[8], &a);
    stream.extend_from_slice(&hand_record("b", "F32", &[8], &b));
    assert_eq!(fp.records, tree(&stream));
    let names: Vec<&str> = fp.tensors.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, vec!["a", "b"]);
}

/// Reads one `V()` vector.
fn read_v(s: &mut &[u8]) -> Vec<u8> {
    let (&b0, rest) = s.split_first().unwrap();
    let (len, rest) = match b0 >> 6 {
        0 => (usize::from(b0), rest),
        1 => {
            let (&b1, rest) = rest.split_first().unwrap();
            ((usize::from(b0 & 63) << 8) | usize::from(b1), rest)
        }
        2 => {
            let (bytes, rest) = rest.split_at(3);
            let mut all = [b0 & 63, 0, 0, 0];
            all.get_mut(1..).unwrap().copy_from_slice(bytes);
            (usize::try_from(u32::from_be_bytes(all)).unwrap(), rest)
        }
        _ => panic!("invalid V prefix"),
    };
    let (v, rest) = rest.split_at(len);
    *s = rest;
    v.to_vec()
}

fn read_u64(s: &mut &[u8]) -> u64 {
    let (b, rest) = s.split_at(8);
    *s = rest;
    u64::from_be_bytes(b.try_into().unwrap())
}

fn read_u32(s: &mut &[u8]) -> u32 {
    let (b, rest) = s.split_at(4);
    *s = rest;
    u32::from_be_bytes(b.try_into().unwrap())
}

type Decoded = (Vec<u8>, Vec<u8>, Vec<u64>, u64, [u8; 32]);

/// Decodes a stream of tensor records; panics unless it parses exactly.
fn decode_records(mut s: &[u8]) -> Vec<Decoded> {
    let mut out = Vec::new();
    while !s.is_empty() {
        assert_eq!(read_v(&mut s), b"prx-fp/1 tensor".to_vec());
        let name = read_v(&mut s);
        let dtype = read_v(&mut s);
        let ndim = read_u32(&mut s);
        let dims = (0..ndim).map(|_| read_u64(&mut s)).collect();
        let len = read_u64(&mut s);
        assert_eq!(read_u32(&mut s), 1_048_576);
        let (root, rest) = s.split_at(32);
        s = rest;
        out.push((name, dtype, dims, len, root.try_into().unwrap()));
    }
    out
}

#[test]
fn record_encoding_is_prefix_free() {
    let d = ContentDigest {
        length: 7,
        root: [7u8; 32],
    };
    // Names at the V() prefix boundaries and splits that concatenate alike.
    let long_63 = "n".repeat(63);
    let long_64 = "n".repeat(64);
    let long_4096 = "n".repeat(4096);
    let lists: Vec<Vec<(&str, &str, Vec<u64>)>> = vec![
        vec![("ab", "F32", vec![1]), ("c", "F32", vec![2])],
        vec![("a", "F32", vec![1]), ("bc", "F32", vec![2])],
        vec![("a", "F32", vec![1, 2])],
        vec![("a", "F32", vec![1]), ("", "F32", vec![2])],
        vec![
            (long_63.as_str(), "F16", vec![]),
            (long_64.as_str(), "Q8_0", vec![3, 4, 5]),
        ],
        vec![(long_4096.as_str(), "F32", vec![9])],
    ];
    let mut streams = Vec::new();
    for list in &lists {
        let mut stream = Vec::new();
        for (name, dtype, dims) in list {
            stream.extend_from_slice(&tensor_record(name.as_bytes(), dtype.as_bytes(), dims, &d).unwrap());
        }
        let decoded = decode_records(&stream);
        let expected: Vec<Decoded> = list
            .iter()
            .map(|(n, t, dims)| (n.as_bytes().to_vec(), t.as_bytes().to_vec(), dims.clone(), 7, [7u8; 32]))
            .collect();
        assert_eq!(decoded, expected);
        streams.push(stream);
    }
    for (i, a) in streams.iter().enumerate() {
        for b in streams.iter().skip(i + 1) {
            assert_ne!(a, b);
        }
    }
}

#[test]
fn fingerprint_is_labeled_model_fingerprint_of_root_record() {
    let records = ContentDigest {
        length: 100,
        root: [0x11; 32],
    };
    let metadata = ContentDigest {
        length: 7,
        root: [0x22; 32],
    };
    let record = root_record("gguf", 1, &records, &metadata).unwrap();
    assert_eq!(record.len(), 107);
    let root = encode::model_root(crypto(), &record).unwrap();
    // Computed outside the crate: SHA-256(V("PRX-SD 1.0 model fingerprint") ||
    // V(uint64 107 || uint32 1048576 || SHA-256(0x00 || record))).
    assert_eq!(
        Hex32(root).to_hex(),
        "d7b8c83634cb98e018b027a52baf272c425e50ae4e902a39a607dee52cd1acbc"
    );
    let via_digest = crypto()
        .hash_labeled_digest(HashLabel::ModelFingerprint, &tree(&record))
        .unwrap();
    assert_eq!(root, via_digest);

    // The fingerprint of a file is that construction over its own root record.
    let fp = fp_of(&two_tensors().build(&two_data()));
    let record = root_record("gguf", 2, &fp.records, &fp.metadata).unwrap();
    assert_eq!(fp.root, encode::model_root(crypto(), &record).unwrap());
}

#[test]
fn tensor_order_does_not_change_root() {
    let data = two_data();
    let ab = fp_of(&Gguf::new().tensor("a", 8, 0).tensor("b", 8, 32).build(&data));
    let ba = fp_of(&Gguf::new().tensor("b", 8, 32).tensor("a", 8, 0).build(&data));
    assert_eq!(ab.root, ba.root);
    assert_eq!(ab.records, ba.records);
    assert_eq!(ab.layout, ba.layout);
    assert_eq!(ab.metadata, ba.metadata);
    assert_ne!(
        ab.physical, ba.physical,
        "the table order is part of the physical stream"
    );
}

#[test]
fn repack_changes_physical_not_root() {
    let data = two_data();
    let packed = fp_of(&two_tensors().build(&data));
    // Same tensors, `b` first in the data section.
    let mut swapped = data.get(32..).unwrap().to_vec();
    swapped.extend_from_slice(data.get(..32).unwrap());
    let repacked = fp_of(&Gguf::new().tensor("a", 8, 32).tensor("b", 8, 0).build(&swapped));
    assert_eq!(packed.root, repacked.root);
    assert_ne!(packed.physical, repacked.physical);
    assert_ne!(packed.file_sha256, repacked.file_sha256);
    let d = diff(&Manifest::of(&repacked, None), &Manifest::of(&packed, None));
    assert!(d.is_repack());
    assert_eq!(d.tensors, Vec::<TensorDelta>::new());
}

fn physical_bytes(tensors: &[encode::PhysicalExtent<'_>], regions: &[encode::PhysicalExtent<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    encode::physical_stream("gguf", 4096, 32, tensors, regions, &mut |b: &[u8]| {
        out.extend_from_slice(b);
        Ok(())
    })
    .unwrap();
    out
}

#[test]
fn physical_stream_counts_make_tensor_and_region_lists_unambiguous() {
    let gap = encode::PhysicalExtent {
        label: b"gap",
        offset: 512,
        len: 64,
    };
    let as_tensor = physical_bytes(&[gap], &[]);
    let as_region = physical_bytes(&[], &[gap]);
    assert_ne!(as_tensor, as_region);
    assert_ne!(tree(&as_tensor), tree(&as_region));

    // Tensor form: head, count 1, extent, count 0. Region form: head,
    // count 0, count 1, extent. Without the counts both are head || extent,
    // the collision the counts remove.
    let head_len = physical_bytes(&[], &[]).len() - 16;
    let extent_len = as_tensor.len() - head_len - 16;
    let one = 1u64.to_be_bytes();
    let zero = 0u64.to_be_bytes();
    assert_eq!(as_tensor.get(head_len..head_len + 8), Some(one.as_slice()));
    assert_eq!(as_tensor.get(as_tensor.len() - 8..), Some(zero.as_slice()));
    assert_eq!(as_region.get(head_len..head_len + 8), Some(zero.as_slice()));
    assert_eq!(as_region.get(head_len + 8..head_len + 16), Some(one.as_slice()));
    let mut tensor_plain = as_tensor.get(..head_len).unwrap().to_vec();
    tensor_plain.extend_from_slice(as_tensor.get(head_len + 8..head_len + 8 + extent_len).unwrap());
    let mut region_plain = as_region.get(..head_len).unwrap().to_vec();
    region_plain.extend_from_slice(as_region.get(head_len + 16..).unwrap());
    assert_eq!(tensor_plain, region_plain);
}

#[test]
fn tensor_named_gap_and_real_gap_region_have_different_physical_digests() {
    let a_bytes = pattern(1, 32);
    let filler = vec![0u8; 32];
    let b_bytes = pattern(101, 32);
    // File one: a real tensor named `gap` holding the 32 filler bytes.
    let mut data_one = a_bytes.clone();
    data_one.extend_from_slice(&filler);
    let one = Gguf::new().tensor("a", 8, 0).tensor("gap", 8, 32).build(&data_one);
    // File two: the same 32 bytes as a real gap region between `a` and `b`.
    let mut data_two = a_bytes;
    data_two.extend_from_slice(&filler);
    data_two.extend_from_slice(&b_bytes);
    let two = Gguf::new().tensor("a", 8, 0).tensor("b", 8, 64).build(&data_two);

    let facts_one = analyse(&SliceSource::new(one.clone(), "one.gguf")).facts;
    let facts_two = analyse(&SliceSource::new(two.clone(), "two.gguf")).facts;
    let FormatFacts::Gguf(g) = &facts_one.detail else {
        panic!("not GGUF facts");
    };
    let gap_tensor = g.tensors.iter().find(|t| t.name == "gap").unwrap();
    let gap_region = facts_two
        .regions
        .iter()
        .find(|r| matches!(r.kind, RegionKind::Gap { .. }))
        .unwrap();
    // The tensor and the region cover the same bytes at the same offset, so
    // their extent entries are the same bytes; only the counts tell them apart.
    assert_eq!(
        (gap_tensor.offset, gap_tensor.byte_len),
        (gap_region.offset, Some(gap_region.len))
    );
    let as_tensor = encode::PhysicalExtent {
        label: gap_tensor.name.as_bytes(),
        offset: gap_tensor.offset,
        len: 32,
    };
    let as_region = encode::PhysicalExtent {
        label: encode::region_kind(gap_region.kind).as_bytes(),
        offset: gap_region.offset,
        len: gap_region.len,
    };
    assert_eq!(as_tensor, as_region);
    assert_ne!(physical_bytes(&[as_tensor], &[]), physical_bytes(&[], &[as_region]));

    let fp_one = fp_of(&one);
    let fp_two = fp_of(&two);
    assert_ne!(fp_one.physical, fp_two.physical);
    assert!(!fp_two.outside_nonzero, "the gap holds zeros");
}

#[test]
fn duplicate_names_kept_and_flagged() {
    let bytes = Gguf::new().tensor("w", 8, 0).tensor("w", 8, 32).build(&two_data());
    let src = SliceSource::new(bytes.clone(), "dup.gguf");
    let a = analyse(&src);
    assert!(a.findings.iter().any(|f| f.rule().as_str() == "PM-GGUF-003"));
    let fp = fp_of(&bytes);
    assert_eq!(fp.tensors.len(), 2);
    assert_eq!(fp.duplicate_names, vec!["w".to_owned()]);
    let data = two_data();
    // Ties keep file order.
    let digests: Vec<[u8; 32]> = fp.tensors.iter().map(|t| t.digest).collect();
    assert_eq!(
        digests,
        vec![tree(data.get(..32).unwrap()).root, tree(data.get(32..).unwrap()).root]
    );
}

#[test]
fn single_tensor_edit_changes_only_that_digest() {
    let base = fp_of(&two_tensors().build(&two_data()));
    let mut edited_data = two_data();
    if let Some(byte) = edited_data.get_mut(40) {
        *byte ^= 0x5a;
    }
    let edited = fp_of(&two_tensors().build(&edited_data));
    assert_eq!(tensor(&base, "a"), tensor(&edited, "a"));
    assert_ne!(tensor(&base, "b").digest, tensor(&edited, "b").digest);
    assert_eq!(base.layout, edited.layout);
    assert_eq!(base.metadata, edited.metadata);
    assert_ne!(base.root, edited.root);
    let c = compare(&edited, &local_reference(&base));
    assert_eq!(rule_ids(&c), vec!["PM-FP-002", "PM-FP-002"]);
    assert_eq!(
        c.diff.tensors,
        vec![TensorDelta {
            name: "b".to_owned(),
            occurrence: 0,
            kind: DeltaKind::Content,
        }]
    );
    assert_eq!(c.findings.get(1).and_then(|f| f.evidence().tensor()), Some("b"));
}

#[test]
fn metadata_only_change_detected() {
    let base = fp_of(&two_tensors().build(&two_data()));
    let changed = fp_of(
        &two_tensors()
            .kv_str("tokenizer.chat_template", MARKER)
            .build(&two_data()),
    );
    assert_ne!(base.metadata, changed.metadata);
    assert_eq!(base.records, changed.records);
    assert_ne!(base.root, changed.root);
    let c = compare(&changed, &local_reference(&base));
    assert!(c.diff.is_metadata_only());
    assert_eq!(rule_ids(&c), vec!["PM-FP-003"]);
}

#[test]
fn different_model_is_pm_fp_001() {
    let base = fp_of(&two_tensors().build(&two_data()));
    let mut data = two_data();
    data.extend_from_slice(&pattern(7, 32));
    let other = fp_of(&two_tensors().tensor("c", 8, 64).build(&data));
    let c = compare(&other, &local_reference(&base));
    assert_eq!(rule_ids(&c).first(), Some(&"PM-FP-001"));
    assert!(
        c.diff
            .tensors
            .iter()
            .any(|t| t.name == "c" && t.kind == DeltaKind::Added)
    );
}

#[test]
fn require_match_mismatch_is_pm_fp_004() {
    let base = fp_of(&two_tensors().build(&two_data()));
    let changed = fp_of(&two_tensors().kv_u32("general.file_type", 1).build(&two_data()));
    let reference = local_reference(&base).requiring_match(true);
    let c = compare(&changed, &reference);
    assert_eq!(rule_ids(&c), vec!["PM-FP-004"]);
}

/// A source made of byte runs and fills, so a large header needs no buffer.
struct Lazy {
    parts: Vec<(Vec<u8>, u64)>,
    len: u64,
    id: SourceIdentity,
}

impl Lazy {
    /// `parts`: literal bytes, or an empty vector with a fill length of `b'x'`.
    fn new(parts: Vec<(Vec<u8>, u64)>) -> Self {
        let len = parts
            .iter()
            .map(|(b, n)| if b.is_empty() { *n } else { len64(b.len()) })
            .sum();
        Self {
            parts,
            len,
            id: SourceIdentity::Buffer {
                label: "lazy.gguf".to_owned(),
                size: len,
            },
        }
    }
}

impl ModelSource for Lazy {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, SourceError> {
        let mut done = 0usize;
        let mut base = 0u64;
        for (bytes, fill) in &self.parts {
            let part_len = if bytes.is_empty() { *fill } else { len64(bytes.len()) };
            let pos = offset + len64(done);
            if done == buf.len() {
                break;
            }
            if pos >= base + part_len {
                base += part_len;
                continue;
            }
            let within = pos - base;
            let take = usize::try_from((part_len - within).min(len64(buf.len() - done))).unwrap();
            let dst = buf.get_mut(done..done + take).unwrap();
            if bytes.is_empty() {
                dst.fill(b'x');
            } else {
                let from = usize::try_from(within).unwrap();
                dst.copy_from_slice(bytes.get(from..from + take).unwrap());
            }
            done += take;
            base += part_len;
        }
        Ok(done)
    }

    fn identity(&self) -> &SourceIdentity {
        &self.id
    }

    fn verify_unchanged(&self) -> Result<(), SourceError> {
        Ok(())
    }
}

#[test]
fn metadata_over_64_mib_hashed_streaming() {
    let big = 40 * MIB;
    let mut head = b"GGUF".to_vec();
    head.extend_from_slice(&3u32.to_le_bytes());
    head.extend_from_slice(&1u64.to_le_bytes());
    head.extend_from_slice(&2u64.to_le_bytes());
    let string_key = |k: &str| {
        let mut v = Vec::new();
        put_str(&mut v, k.as_bytes());
        v.extend_from_slice(&GGUF_STRING.to_le_bytes());
        v.extend_from_slice(&big.to_le_bytes());
        v
    };
    head.extend_from_slice(&string_key("big.a"));
    let middle = string_key("big.b");
    let mut tail = Gguf::default().tensor("t", 4, 0).tensors;
    let header_len = len64(head.len() + middle.len() + tail.len()) + 2 * big;
    let data_offset = header_len.div_ceil(32) * 32;
    tail.resize(tail.len() + usize::try_from(data_offset - header_len).unwrap(), 0);
    tail.extend_from_slice(&pattern(3, 16));
    let src = Lazy::new(vec![
        (head, 0),
        (Vec::new(), big),
        (middle, 0),
        (Vec::new(), big),
        (tail, 0),
    ]);
    let a = analyse(&src);
    assert!(!a.facts.truncated);
    assert_eq!(
        a.facts.coverage,
        CoverageFacts::NotValidated {
            reason: CoverageGap::HeaderOverViewCap
        }
    );
    let b = budget();
    let fp = fingerprint(crypto(), &src, &b, &a.facts).unwrap();
    assert!(
        fp.metadata.length > 2 * big,
        "metadata stream of {} bytes",
        fp.metadata.length
    );
    assert!(fp.metadata.length > 64 * MIB);
    assert_eq!(fp.tensors.len(), 1);
}

#[test]
fn overlong_tensor_name_is_unsupported_not_match() {
    let d = ContentDigest {
        length: 0,
        root: [0; 32],
    };
    let ok = "n".repeat(4096);
    let long = "n".repeat(4097);
    tensor_record(ok.as_bytes(), b"F32", &[1], &d).unwrap();
    encode::layout_entry(ok.as_bytes(), b"F32", &[1]).unwrap();
    assert!(unsupported_err(
        &tensor_record(long.as_bytes(), b"F32", &[1], &d).unwrap_err()
    ));
    assert!(unsupported_err(
        &encode::layout_entry(long.as_bytes(), b"F32", &[1]).unwrap_err()
    ));
    assert!(unsupported_err(
        &tensor_record(b"t", &[b'x'; 65], &[1], &d).unwrap_err()
    ));
    assert!(unsupported_err(&tensor_record(b"t", b"F32", &[1; 65], &d).unwrap_err()));
}

#[test]
fn safetensors_is_unsupported_until_raw_walk() {
    let data = pattern(9, 8);
    let src = SliceSource::new(data.clone(), "t.safetensors");
    let mut facts = ModelFacts::new(
        ModelFormat::Safetensors,
        len64(data.len()),
        Profile::Standard,
        CoverageFacts::NotValidated {
            reason: CoverageGap::StructureInvalid,
        },
    );
    facts.detail = FormatFacts::Safetensors(SafetensorsFacts {
        header_len: 0,
        tensors: vec![StTensor {
            name: "w".to_owned(),
            dtype: "F32".to_owned(),
            shape: vec![2],
            start: 0,
            end: 8,
        }],
        metadata: vec![("format".to_owned(), "pt".to_owned())],
        duplicate_keys: Vec::new(),
        data_area: (0, len64(data.len())),
    });
    let err = fingerprint(crypto(), &src, &budget(), &facts).unwrap_err();
    assert!(unsupported_err(&err), "{err:?}");
}

fn ids_of(findings: &[ModelFinding]) -> Vec<&str> {
    findings.iter().map(|f| f.rule().as_str()).collect()
}

#[test]
fn unsupported_fingerprint_under_require_match_is_pm_fp_004() {
    let reference = local_reference(&fp_of(&two_tensors().build(&two_data())));
    let required = reference.clone().requiring_match(true);
    // A tensor past the end of the file: the fingerprint ends Unsupported.
    let bytes = Gguf::new().tensor("a", 8, 0).tensor("b", 8, 64).build(&two_data());
    let src = SliceSource::new(bytes, "pinned.gguf");
    let a = analyse(&src);
    let (result, checked) = fingerprint_against(crypto(), &src, &budget(), &a.facts, &required);
    let err = result.unwrap_err();
    assert!(unsupported_err(&err), "{err:?}");
    assert_eq!(ids_of(&checked.findings), vec!["PM-FP-004"]);
    assert!(checked.diff.is_none());
    let text = checked.findings.first().unwrap().evidence().excerpt().unwrap();
    assert!(text.contains("requires a match"), "{text}");
    let FingerprintError::Limit(Limit::Unsupported(reason)) = &err else {
        panic!("not Unsupported: {err:?}");
    };
    assert!(text.contains(reason.as_str()), "{text}");

    // Without require_match a missing fingerprint raises nothing here.
    let (_, loose) = fingerprint_against(crypto(), &src, &budget(), &a.facts, &reference);
    assert_eq!(loose.findings, []);
}

#[test]
fn any_missing_fingerprint_under_require_match_is_pm_fp_004() {
    let bytes = two_tensors().build(&two_data());
    let reference = local_reference(&fp_of(&bytes)).requiring_match(true);
    let facts = analyse(&SliceSource::new(bytes.clone(), "a.gguf")).facts;

    // A budget limit: too little memory for the read window.
    let small = Budget::new(BudgetLimits::from_engine_limits(
        Instant::now() + Duration::from_secs(300),
        MIB,
        0,
        StepCaps::DEFAULT,
    ));
    let src = SliceSource::new(bytes.clone(), "a.gguf");
    let (result, checked) = fingerprint_against(crypto(), &src, &small, &facts, &reference);
    let err = result.unwrap_err();
    assert!(matches!(err, FingerprintError::Limit(Limit::Memory { .. })), "{err:?}");
    assert_eq!(ids_of(&checked.findings), vec!["PM-FP-004"]);
    let text = checked.findings.first().unwrap().evidence().excerpt().unwrap();
    assert!(text.contains("memory limit"), "{text}");

    // A source that changes during the pass.
    let changing = ChangesAfterRead {
        inner: SliceSource::new(bytes, "a.gguf"),
        read: std::sync::atomic::AtomicBool::new(false),
    };
    let (result, checked) = fingerprint_against(crypto(), &changing, &budget(), &facts, &reference);
    assert_eq!(result.unwrap_err(), FingerprintError::Source(SourceError::Changed));
    assert_eq!(ids_of(&checked.findings), vec!["PM-FP-004"]);
    let text = checked.findings.first().unwrap().evidence().excerpt().unwrap();
    assert!(text.contains("source changed"), "{text}");

    // Facts cut at a cap (a large model under a pin): no fingerprint, PM-FP-004.
    let mut capped = facts.clone();
    capped.truncated = true;
    let (result, checked) = fingerprint_against(crypto(), &src, &budget(), &capped, &reference);
    assert!(unsupported_err(&result.unwrap_err()));
    assert_eq!(ids_of(&checked.findings), vec!["PM-FP-004"]);

    // Every error kind, through check alone.
    for error in [
        FingerprintError::Source(SourceError::io("short read")),
        FingerprintError::Crypto(prx_sd_crypto::CryptoError::Provider),
        FingerprintError::Limit(Limit::Cancelled),
    ] {
        let checked = check(&Err(error.clone()), &reference);
        assert_eq!(ids_of(&checked.findings), vec!["PM-FP-004"], "{error:?}");
    }

    // With a fingerprint the comparison applies: a match is PM-FP-005.
    let (result, checked) = fingerprint_against(crypto(), &src, &budget(), &facts, &reference);
    result.unwrap();
    assert_eq!(ids_of(&checked.findings), vec!["PM-FP-005"]);
    assert!(checked.diff.unwrap().root_equal);
}

#[test]
fn dtype_names_come_from_the_analysis_type_table() {
    let text = crate::gguf::types::COMPILED_TYPES.replace("name = \"F32\"", "name = \"FLOAT32_SET\"");
    let table = crate::gguf::TypeTable::from_toml_str(&text).unwrap();
    let bytes = two_tensors().build(&two_data());
    let src = SliceSource::new(bytes.clone(), "a.gguf");
    let b = budget();
    let a = crate::gguf::analyse_gguf_with(&src, &b, Profile::Standard, &table).unwrap();
    let FormatFacts::Gguf(g) = &a.facts.detail else {
        panic!("not GGUF facts");
    };
    assert_eq!(g.type_names, vec![(0, "FLOAT32_SET".to_owned())]);
    let from_set = fingerprint(crypto(), &src, &budget(), &a.facts).unwrap();
    assert!(from_set.tensors.iter().all(|t| t.dtype == "FLOAT32_SET"));
    // The compiled table names the same type F32: same bytes, other records.
    let compiled = fp_of(&bytes);
    assert!(compiled.tensors.iter().all(|t| t.dtype == "F32"));
    assert_ne!(from_set.root, compiled.root);
    assert_eq!(
        from_set.tensors.first().unwrap().digest,
        compiled.tensors.first().unwrap().digest
    );
}

#[test]
fn many_small_tensors_in_one_window_fingerprint() {
    let mut g = Gguf::new();
    let n = 1000u64;
    for i in 0..n {
        g = g.tensor(&format!("blk.{i:04}.norm"), 8, i * 32);
    }
    let data = pattern(5, usize::try_from(n * 32).unwrap());
    let fp = fp_of(&g.build(&data));
    assert_eq!(fp.tensors.len(), 1000);
    let first = tensor(&fp, "blk.0000.norm");
    assert_eq!(first.digest, tree(data.get(..32).unwrap()).root);
    let last = tensor(&fp, "blk.0999.norm");
    assert_eq!(last.digest, tree(data.get(999 * 32..).unwrap()).root);
    assert!(!fp.outside_nonzero);
}

#[test]
fn overlap_cap_counts_tensors_running_at_once() {
    let data = pattern(1, 4096);
    let src = SliceSource::new(data, "overlap.bin");
    // 16 extents over the same bytes are fine; 17 are not.
    let same = |n: usize| -> Vec<sweep::Extent> { (0..n).map(|_| sweep::Extent { offset: 0, len: 64 }).collect() };
    sweep::sweep(crypto(), &src, &budget(), &same(16), 0).unwrap();
    let err = sweep::sweep(crypto(), &src, &budget(), &same(17), 0).unwrap_err();
    assert!(unsupported_err(&err), "{err:?}");
    // 64 back-to-back extents never run together.
    let row: Vec<sweep::Extent> = (0..64u64)
        .map(|i| sweep::Extent {
            offset: i * 64,
            len: 64,
        })
        .collect();
    let swept = sweep::sweep(crypto(), &src, &budget(), &row, 0).unwrap();
    assert_eq!(swept.digests.len(), 64);
}

/// 6000 bytes: 4096 equal bytes (the prefix the facts keep), then a tail
/// that ends in `last`.
fn long_text(last: char) -> String {
    let mut text = "prx-sd-test-marker ".repeat(320);
    text.truncate(5999);
    text.push(last);
    text
}

/// Fingerprints `after` with the facts of `before` (a same-size rewrite
/// between the analysis and the fingerprint).
fn fp_with_old_facts(before: &[u8], after: &[u8]) -> Result<Fingerprint, FingerprintError> {
    assert_eq!(before.len(), after.len(), "same-size rewrite");
    let old = analyse(&SliceSource::new(before.to_vec(), "before.gguf"));
    let src = SliceSource::new(after.to_vec(), "after.gguf");
    fingerprint(crypto(), &src, &budget(), &old.facts)
}

#[test]
fn gguf_reread_compares_types_dims_and_offsets() {
    let data = two_data();
    let base = |g: Gguf| g.build(&data);
    let cases = [
        // KV value type (u32 against i32), and scalar value.
        (
            base(two_tensors().kv_u32("general.file_type", 1)),
            base(two_tensors().kv_i32("general.file_type", 1)),
        ),
        (
            base(two_tensors().kv_u32("general.file_type", 1)),
            base(two_tensors().kv_u32("general.file_type", 2)),
        ),
        // String value with the same length.
        (
            base(two_tensors().kv_str("general.name", "aaaa")),
            base(two_tensors().kv_str("general.name", "aaab")),
        ),
        // A long string whose kept prefix is equal and whose tail differs.
        (
            base(two_tensors().kv_str("general.description", &long_text('a'))),
            base(two_tensors().kv_str("general.description", &long_text('b'))),
        ),
        // Tensor dims, type and offset.
        (
            base(Gguf::new().tensor("a", 8, 0).tensor("b", 8, 32)),
            base(Gguf::new().tensor("a", 7, 0).tensor("b", 8, 32)),
        ),
        (
            base(Gguf::new().tensor("a", 8, 0).tensor("b", 8, 32)),
            base(Gguf::new().tensor_typed("a", 8, 0, 1).tensor("b", 8, 32)),
        ),
        (
            base(Gguf::new().tensor("a", 8, 0).tensor("b", 8, 32)),
            base(Gguf::new().tensor("a", 8, 32).tensor("b", 8, 0)),
        ),
    ];
    for (i, (before, after)) in cases.iter().enumerate() {
        // Each pair is a valid file by itself.
        fp_of(before);
        let err = fp_with_old_facts(before, after).unwrap_err();
        assert!(unsupported_err(&err), "case {i}: {err:?}");
    }
}

/// A source that reports a change once it has been read.
struct ChangesAfterRead {
    inner: SliceSource,
    read: std::sync::atomic::AtomicBool,
}

impl ModelSource for ChangesAfterRead {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, SourceError> {
        self.read.store(true, std::sync::atomic::Ordering::SeqCst);
        self.inner.read_at(offset, buf)
    }

    fn identity(&self) -> &SourceIdentity {
        self.inner.identity()
    }

    fn verify_unchanged(&self) -> Result<(), SourceError> {
        if self.read.load(std::sync::atomic::Ordering::SeqCst) {
            Err(SourceError::Changed)
        } else {
            Ok(())
        }
    }
}

#[test]
fn source_changed_during_fingerprint_is_source_changed() {
    let bytes = two_tensors().build(&two_data());
    let facts = analyse(&SliceSource::new(bytes.clone(), "a.gguf")).facts;
    let src = ChangesAfterRead {
        inner: SliceSource::new(bytes, "a.gguf"),
        read: std::sync::atomic::AtomicBool::new(false),
    };
    assert_eq!(
        fingerprint(crypto(), &src, &budget(), &facts).unwrap_err(),
        FingerprintError::Source(SourceError::Changed)
    );
    // Another size than the facts' is a change too.
    let shorter = SliceSource::new(two_tensors().build(&pattern(1, 63)), "b.gguf");
    assert_eq!(
        fingerprint(crypto(), &shorter, &budget(), &facts).unwrap_err(),
        FingerprintError::Source(SourceError::Changed)
    );
}

#[test]
fn window_source_forwards_the_change_check() {
    let parent = ChangesAfterRead {
        inner: SliceSource::new(pattern(3, 64), "outer.bin"),
        read: std::sync::atomic::AtomicBool::new(false),
    };
    let window = crate::source::WindowSource::new(&parent, 16, 32, "inner").unwrap();
    window.verify_unchanged().unwrap();
    let mut buf = [0u8; 4];
    window.read_exact_at(0, &mut buf).unwrap();
    assert_eq!(window.verify_unchanged(), Err(SourceError::Changed));
}

#[test]
fn unsupported_inputs_have_no_fingerprint() {
    let src = SliceSource::new(b"not a model".to_vec(), "x.bin");
    let facts = ModelFacts::new(
        ModelFormat::NotAnalysed,
        11,
        Profile::Standard,
        CoverageFacts::NotValidated {
            reason: CoverageGap::StructureInvalid,
        },
    );
    assert!(unsupported_err(
        &fingerprint(crypto(), &src, &budget(), &facts).unwrap_err()
    ));
    // A tensor past the end of the file.
    let bytes = Gguf::new().tensor("a", 8, 0).tensor("b", 8, 64).build(&two_data());
    let src = SliceSource::new(bytes, "short.gguf");
    let a = analyse(&src);
    assert!(unsupported_err(
        &fingerprint(crypto(), &src, &budget(), &a.facts).unwrap_err()
    ));
}

#[test]
fn no_merkle_or_sha2_code_in_fingerprint() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(root.join("fingerprint"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().is_some_and(|n| n != "tests.rs"))
        .collect();
    files.push(root.join("gguf").join("canon.rs"));
    assert!(files.len() >= 6, "{files:?}");
    let needles = [
        "sha2::",
        "Sha256",
        "0x00",
        "0x01",
        ".hash(",
        "hash_labeled_digest",
        "push_leaf",
        "node_hash",
    ];
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        for needle in needles {
            assert!(!text.contains(needle), "{} contains {needle}", file.display());
        }
    }
}

// ---- manifests ----

#[test]
fn manifest_roundtrip_canonical() {
    let fp = fp_of(&two_tensors().build(&two_data()));
    let source = SourceRef {
        hf_repo: Some("example/model".to_owned()),
        oci_digest: None,
        revision: Some("0123abcd".to_owned()),
    };
    let m = Manifest::of(&fp, Some(source));
    let bytes = m.to_bytes().unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(text.starts_with(r#"{"created_by":"prx-sd "#), "{text}");
    let keys = [
        "\"created_by\"",
        "\"file_sha256\"",
        "\"format\":\"gguf\"",
        "\"layout\"",
        "\"metadata\"",
        "\"physical\"",
        // Every digest is `{len, root}` (model engine design 4.5.1), so the top-level root
        // is the one right after the `physical` object closes.
        "},\"root\"",
        "\"schema\":\"prx-model-manifest/1\"",
        "\"source\":{\"hf_repo\"",
        "\"tensors\":[{\"digest\"",
    ];
    let positions: Vec<usize> = keys.iter().map(|k| text.find(k).unwrap()).collect();
    assert!(positions.windows(2).all(|w| matches!(w, [a, b] if a < b)), "{text}");
    assert!(
        !text.contains(": ") && !text.contains(", ") && !text.contains('\n'),
        "{text}"
    );
    let parsed = Manifest::parse(&bytes).unwrap();
    assert_eq!(parsed, m);
    assert_eq!(parsed.to_bytes().unwrap(), bytes);
    parsed.check(crypto()).unwrap();
}

#[test]
fn manifest_with_inconsistent_root_refused() {
    let fp = fp_of(&two_tensors().build(&two_data()));
    let mut m = Manifest::of(&fp, None);
    if let Some(t) = m.tensors.first_mut() {
        t.digest = Hex32([9; 32]);
    }
    assert_eq!(m.check(crypto()), Err(ManifestError::Inconsistent));
    let mut unsorted = Manifest::of(&fp, None);
    unsorted.tensors.reverse();
    assert_eq!(unsorted.check(crypto()), Err(ManifestError::Inconsistent));
    let bytes = m.to_bytes().unwrap();
    assert_eq!(
        Reference::local(crypto(), "x", &bytes, DataDirTrust::Trusted).unwrap_err(),
        ManifestError::Inconsistent
    );
}

#[test]
fn applies_needs_layout_and_revision() {
    let base = fp_of(&two_tensors().build(&two_data()));
    let mut edited_data = two_data();
    if let Some(byte) = edited_data.first_mut() {
        *byte ^= 1;
    }
    let edited = Manifest::of(&fp_of(&two_tensors().build(&edited_data)), None);
    let source = SourceRef {
        revision: Some("r1".to_owned()),
        ..SourceRef::default()
    };
    let reference = Manifest::of(&base, Some(source));
    assert!(applies(&edited, &reference, Some("r1")));
    assert!(!applies(&edited, &reference, Some("r2")));
    assert!(!applies(&edited, &reference, None));
    // The same file is not a re-uploaded copy.
    assert!(!applies(&Manifest::of(&base, None), &reference, Some("r1")));
}

// ---- signatures ----

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_char(v: u32) -> char {
    char::from(*B64.get(usize::try_from(v & 63).unwrap()).unwrap())
}

fn base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut n = 0u32;
        for (i, b) in chunk.iter().enumerate() {
            n |= u32::from(*b) << (16 - 8 * u32::try_from(i).unwrap());
        }
        out.push(b64_char(n >> 18));
        out.push(b64_char(n >> 12));
        out.push(if chunk.len() > 1 { b64_char(n >> 6) } else { '=' });
        out.push(if chunk.len() > 2 { b64_char(n) } else { '=' });
    }
    out
}

struct Signed {
    key: prx_sd_crypto::SigningKey,
    manifest: Vec<u8>,
}

fn signed_manifest() -> Signed {
    let fp = fp_of(&two_tensors().build(&two_data()));
    Signed {
        key: crypto().generate_signing_key().unwrap(),
        manifest: Manifest::of(&fp, None).to_bytes().unwrap(),
    }
}

fn sig_file(s: &Signed, sign_as: Label, file_label: &str) -> Vec<u8> {
    let sig = crypto().sign_labeled(&s.key, sign_as, &s.manifest).unwrap();
    let id = crypto().key_id(&s.key.public_key()).unwrap();
    format!(
        r#"{{"format":"prx-sd-sig/1","suite":1,"label":"{file_label}","key_id":"{id}","signature":"{}"}}"#,
        base64(sig.as_bytes())
    )
    .into_bytes()
}

/// A pin table with the test signer pinned for `role`.
fn keys(s: &Signed, role: Role) -> PinnedKeys {
    PinnedKeys::new(
        crypto(),
        &[Pin {
            role,
            key: s.key.public_key(),
        }],
    )
    .unwrap()
}

#[test]
fn sylvode_manifest_signature_verifies() {
    let s = signed_manifest();
    let sig = sig_file(&s, Label::ModelManifest, "model-manifest");
    let v = verify_reference(crypto(), &keys(&s, Role::Signatures), &s.manifest, &sig).unwrap();
    assert_eq!(*v.key_id(), crypto().key_id(&s.key.public_key()).unwrap());
    let r = Reference::sylvode("base-model", v);
    assert!(r.is_signed());
    assert!(matches!(r.origin(), ReferenceOrigin::Sylvode { .. }));
    // Another pinned key does not stand in for the signer.
    let other = crypto().generate_signing_key().unwrap();
    let wrong = PinnedKeys::new(
        crypto(),
        &[Pin {
            role: Role::Signatures,
            key: other.public_key(),
        }],
    )
    .unwrap();
    assert_eq!(
        verify_reference(crypto(), &wrong, &s.manifest, &sig).unwrap_err(),
        ManifestError::UnknownKey
    );
}

#[test]
fn manifest_signed_as_signatures_manifest_is_refused() {
    let s = signed_manifest();
    let k = keys(&s, Role::Signatures);
    // The file names the set label: refused before any signature check.
    let named = sig_file(&s, Label::SignaturesManifest, "signatures-manifest");
    assert_eq!(
        verify_reference(crypto(), &k, &s.manifest, &named).unwrap_err(),
        ManifestError::WrongLabel
    );
    // Signed under the set label but claiming model-manifest: the label is
    // part of the signed content, so it does not verify.
    let relabelled = sig_file(&s, Label::SignaturesManifest, "model-manifest");
    assert_eq!(
        verify_reference(crypto(), &k, &s.manifest, &relabelled).unwrap_err(),
        ManifestError::BadSignature
    );
}

#[test]
fn manifest_key_of_releases_role_refused() {
    // The pin table binds the signer to Releases (or Plugins); a Signatures
    // key sits next to it. Whatever label the signer used and whatever the
    // signature file claims, the manifest is refused.
    let s = signed_manifest();
    let signatures = crypto().generate_signing_key().unwrap();
    let signer_id = crypto().key_id(&s.key.public_key()).unwrap();
    for role in [Role::Releases, Role::Plugins] {
        let pins = PinnedKeys::new(
            crypto(),
            &[
                Pin {
                    role,
                    key: s.key.public_key(),
                },
                Pin {
                    role: Role::Signatures,
                    key: signatures.public_key(),
                },
            ],
        )
        .unwrap();
        for signed_as in [
            Label::ModelManifest,
            Label::SignaturesManifest,
            Label::ReleasesChecksums,
            Label::PluginsManifest,
        ] {
            let sig = sig_file(&s, signed_as, "model-manifest");
            assert_eq!(
                verify_reference(crypto(), &pins, &s.manifest, &sig).unwrap_err(),
                ManifestError::WrongRole,
                "{role:?} {signed_as:?}"
            );
            // The same signature presented under the Signatures key id does
            // not verify either.
            let text = String::from_utf8(sig).unwrap();
            let signatures_id = crypto().key_id(&signatures.public_key()).unwrap();
            let moved = text.replace(&signer_id.to_string(), &signatures_id.to_string());
            assert_eq!(
                verify_reference(crypto(), &pins, &s.manifest, moved.as_bytes()).unwrap_err(),
                ManifestError::BadSignature,
                "{role:?} {signed_as:?}"
            );
        }
    }
}

#[test]
fn signatures_key_verifies_and_label_role_mismatch_refused() {
    let s = signed_manifest();
    let sig = sig_file(&s, Label::ModelManifest, "model-manifest");
    let v = verify_reference(crypto(), &keys(&s, Role::Signatures), &s.manifest, &sig).unwrap();
    assert_eq!(v.manifest(), &Manifest::parse(&s.manifest).unwrap());
    for role in [Role::Releases, Role::Plugins] {
        assert_eq!(
            verify_reference(crypto(), &keys(&s, role), &s.manifest, &sig).unwrap_err(),
            ManifestError::WrongRole,
            "{role:?}"
        );
    }
}

#[test]
fn manifest_verified_and_parsed_from_same_buffer() {
    let s = signed_manifest();
    let sig = sig_file(&s, Label::ModelManifest, "model-manifest");
    let k = keys(&s, Role::Signatures);
    let v = verify_reference(crypto(), &k, &s.manifest, &sig).unwrap();
    assert_eq!(v.manifest(), &Manifest::parse(&s.manifest).unwrap());
    // The same document with other bytes (whitespace) is not what was signed.
    let mut spaced = s.manifest.clone();
    spaced.push(b' ');
    assert_eq!(
        verify_reference(crypto(), &k, &spaced, &sig).unwrap_err(),
        ManifestError::BadSignature
    );
    // One changed byte inside the document.
    let mut edited = s.manifest;
    let at = edited.iter().position(|&b| b == b'.').unwrap();
    if let Some(b) = edited.get_mut(at) {
        *b = b'-';
    }
    assert_eq!(
        verify_reference(crypto(), &k, &edited, &sig).unwrap_err(),
        ManifestError::BadSignature
    );
}

#[test]
fn manifest_over_32_mib_refused_before_parse() {
    let too_big = vec![b'x'; MANIFEST_MAX + 1];
    let expected = ManifestError::TooLarge {
        len: len64(MANIFEST_MAX + 1),
    };
    assert_eq!(Manifest::parse(&too_big).unwrap_err(), expected);
    let s = signed_manifest();
    assert_eq!(
        verify_reference(crypto(), &keys(&s, Role::Signatures), &too_big, b"not a signature file").unwrap_err(),
        expected
    );
    assert_eq!(
        Reference::local(crypto(), "x", &too_big, DataDirTrust::Trusted).unwrap_err(),
        expected
    );
}

#[test]
fn signature_file_fields_are_strict() {
    let s = signed_manifest();
    let k = keys(&s, Role::Signatures);
    let good = String::from_utf8(sig_file(&s, Label::ModelManifest, "model-manifest")).unwrap();
    let cases = [
        good.replace("prx-sd-sig/1", "prx-sd-sig/2"),
        good.replace("\"suite\":1", "\"suite\":2"),
        good.replace('}', ",\"extra\":1}"),
        good.replace("\"signature\":\"", "\"signature\":\"AAAA"),
        format!("{good}{}", " ".repeat(SIG_FILE_MAX)),
    ];
    for case in cases {
        assert_eq!(
            verify_reference(crypto(), &k, &s.manifest, case.as_bytes()).unwrap_err(),
            ManifestError::SignatureFile,
            "{case}"
        );
    }
}

#[test]
fn local_pinned_manifest_reported_as_local_not_signed() {
    let fp = fp_of(&two_tensors().build(&two_data()));
    let r = local_reference(&fp);
    assert_eq!(r.origin(), ReferenceOrigin::Local);
    assert!(!r.is_signed());
    assert_eq!(r.name(), "base-model");
    assert!(!r.require_match());
}

#[test]
fn untrusted_data_dir_ignores_local_manifests() {
    let fp = fp_of(&two_tensors().build(&two_data()));
    let bytes = Manifest::of(&fp, None).to_bytes().unwrap();
    assert_eq!(
        Reference::local(crypto(), "pinned", &bytes, DataDirTrust::Untrusted).unwrap(),
        None
    );
    // Not even parsed: garbage is ignored the same way.
    assert_eq!(
        Reference::local(crypto(), "pinned", b"{", DataDirTrust::Untrusted).unwrap(),
        None
    );
}

// ---- matches and rules ----

#[test]
fn reference_match_with_overlay_payload_says_outside_differs() {
    let clean = fp_of(&two_tensors().build(&two_data()));
    let mut with_overlay = two_tensors().build(&two_data());
    with_overlay.extend_from_slice(MARKER.as_bytes());
    let overlaid = fp_of(&with_overlay);
    assert_eq!(overlaid.root, clean.root);
    assert!(overlaid.outside_nonzero);
    assert!(!clean.outside_nonzero);
    let reference = local_reference(&clean);

    let c = compare(&overlaid, &reference);
    assert_eq!(rule_ids(&c), vec!["PM-FP-005"]);
    assert!(c.outside_tensors_differ);
    let text = first(&c).evidence().excerpt().unwrap();
    assert!(
        text.contains("tensor content and metadata match reference base-model"),
        "{text}"
    );
    assert!(text.contains("file bytes outside tensors differ"), "{text}");
    assert!(!text.contains("verified"), "{text}");

    let same = compare(&clean, &reference);
    assert_eq!(rule_ids(&same), vec!["PM-FP-005"]);
    assert!(!same.outside_tensors_differ);
    assert!(
        !first(&same)
            .evidence()
            .excerpt()
            .unwrap()
            .contains("outside tensors differ")
    );
}

#[test]
fn nonzero_padding_counts_as_outside() {
    let clean = two_tensors().build(&two_data());
    let header_len = two_tensors().header().len();
    let mut padded = clean.clone();
    if let Some(b) = padded.get_mut(header_len) {
        *b = 1;
    }
    assert!(
        padded.len() > header_len && !header_len.is_multiple_of(ALIGN),
        "the fixture has padding"
    );
    let fp = fp_of(&padded);
    assert!(fp.outside_nonzero);
    assert_eq!(fp.root, fp_of(&clean).root);
}

#[test]
fn pm_fp_rules_in_catalogue_under_model_fingerprint() {
    let cat = Catalogue::compiled().unwrap();
    for id in ["PM-FP-001", "PM-FP-002", "PM-FP-003", "PM-FP-004", "PM-FP-005"] {
        let entry = cat.get(id).unwrap_or_else(|| panic!("{id} missing"));
        assert_eq!(entry.engine, "model-fingerprint", "{id}");
        assert!(!entry.act_alone, "{id}");
    }
    assert_eq!(cat.get("PM-FP-005").unwrap().effective_severity(), Some(Severity::Info));
    assert_eq!(cat.get("PM-FP-004").unwrap().effective_severity(), Some(Severity::High));
}
