//! The content tree (RFC 6962 over 1 MiB chunks) and the labelled hash.
//!
//! The reference implementations below use `sha2` directly, independent of
//! the crate's provider path.

use std::io::Read as _;

use sha2::{Digest, Sha256};

use super::{TestRng, hex, hex_array, pattern, to_hex};
use crate::tree::SubtreeStack;
use crate::{CHUNK_SIZE, ContentDigest, Crypto, CryptoError, HashLabel, TreeHasher, crypto};

const C: u64 = 1_048_576;
const LABELS: [HashLabel; 3] = [HashLabel::AuditRecord, HashLabel::Index, HashLabel::ModelFingerprint];

fn c() -> &'static Crypto {
    crypto().unwrap()
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn leaf_ref(data: &[u8]) -> [u8; 32] {
    sha256(&[&[0x00], data])
}

fn node_ref(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    sha256(&[&[0x01], left, right])
}

/// The largest power of two strictly below `n` (`n >= 2`).
const fn split_point(n: u64) -> u64 {
    let mut k = 1u64;
    while k * 2 < n {
        k *= 2;
    }
    k
}

/// RFC 6962 MTH over leaf hashes, by the recursive definition.
fn mth_over_leaf_hashes(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves {
        [] => sha256(&[]),
        [only] => *only,
        _ => {
            let k = usize::try_from(split_point(u64::try_from(leaves.len()).unwrap())).unwrap();
            let (left, right) = leaves.split_at(k);
            node_ref(&mth_over_leaf_hashes(left), &mth_over_leaf_hashes(right))
        }
    }
}

/// The content tree of all-zero content of any `u64` length, by the recursive
/// definition with memoised all-zero perfect subtrees.
struct ZeroTree {
    /// `perfect[h]` = root of 2^h all-zero full chunks.
    perfect: Vec<[u8; 32]>,
}

impl ZeroTree {
    fn new() -> Self {
        let mut perfect = vec![leaf_ref(&vec![0u8; usize::try_from(C).unwrap()])];
        for _ in 0..44 {
            let below = *perfect.last().unwrap();
            perfect.push(node_ref(&below, &below));
        }
        Self { perfect }
    }

    fn root(&self, length: u64) -> [u8; 32] {
        let full = length / C;
        let tail = length % C;
        let n = full + u64::from(tail > 0);
        self.subtree(full, tail, n)
    }

    /// MTH over `full` full chunks followed by one chunk of `tail` bytes (none
    /// when `tail` is 0); `n` is the chunk count.
    fn subtree(&self, full: u64, tail: u64, n: u64) -> [u8; 32] {
        match n {
            0 => sha256(&[]),
            1 if full == 1 => *self.perfect.first().unwrap(),
            1 => leaf_ref(&vec![0u8; usize::try_from(tail).unwrap()]),
            _ => {
                let k = split_point(n);
                let height = usize::try_from(k.trailing_zeros()).unwrap();
                let left = self.perfect.get(height).unwrap();
                node_ref(left, &self.subtree(full - k, tail, n - k))
            }
        }
    }
}

/// The content tree of `data` through the crate (one `update`).
fn tree_of(data: &[u8]) -> ContentDigest {
    let mut tree = TreeHasher::new(c());
    tree.update(data).unwrap();
    tree.finish().unwrap()
}

#[test]
fn rfc6962_reference_vectors() {
    // certificate-transparency reference leaf set; leaf bytes hashed directly.
    let leaves = [
        "",
        "00",
        "10",
        "2021",
        "3031",
        "40414243",
        "5051525354555657",
        "606162636465666768696a6b6c6d6e6f",
    ];
    let roots = [
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    ];
    let mut stack = SubtreeStack::new();
    assert_eq!(to_hex(&stack.fold(c()).unwrap()), *roots.first().unwrap());
    for (leaf, expected_root) in leaves.iter().zip(roots.iter().skip(1)) {
        let mut input = vec![0x00u8];
        input.extend_from_slice(&hex(leaf));
        stack.push_leaf(c(), c().hash(&input).unwrap()).unwrap();
        assert_eq!(to_hex(&stack.fold(c()).unwrap()), *expected_root);
    }
    // Empty content: MTH({}) = H("").
    assert_eq!(tree_of(b"").root, hex_array(roots.first().unwrap()));
    assert_eq!(tree_of(b"").length, 0);
}

#[test]
fn odd_leaf_count_not_duplicated() {
    // Three chunks: two full, one of a single byte.
    let mut data = vec![0x11u8; 2 * 1_048_576];
    data.push(0x22);
    let first = data.get(..1_048_576).unwrap();
    let second = data.get(1_048_576..2_097_152).unwrap();
    let third = data.get(2_097_152..).unwrap();
    let (l0, l1, l2) = (leaf_ref(first), leaf_ref(second), leaf_ref(third));
    let expected = node_ref(&node_ref(&l0, &l1), &l2);
    let duplicated = node_ref(&node_ref(&l0, &l1), &node_ref(&l2, &l2));
    let digest = tree_of(&data);
    assert_eq!(digest.root, expected);
    assert_ne!(digest.root, duplicated);
    assert_eq!(digest.length, 2 * C + 1);
    // Five leaves of the reference set shape: H(1 || MTH(4) || l4), no padding.
    let leaves: Vec<[u8; 32]> = (0u8..5).map(|i| leaf_ref(&[i])).collect();
    let mut stack = SubtreeStack::new();
    for leaf in &leaves {
        stack.push_leaf(c(), *leaf).unwrap();
    }
    let four = mth_over_leaf_hashes(leaves.get(..4).unwrap());
    assert_eq!(stack.fold(c()).unwrap(), node_ref(&four, leaves.get(4).unwrap()));
}

#[test]
fn fold_matches_recursive_mth_for_all_n_up_to_4096() {
    let mut rng = TestRng::new(0x0f01_d000);
    let leaves: Vec<[u8; 32]> = (0..4096)
        .map(|_| {
            let mut leaf = [0u8; 32];
            rng.fill(&mut leaf);
            leaf
        })
        .collect();
    let mut stack = SubtreeStack::new();
    assert_eq!(stack.fold(c()).unwrap(), mth_over_leaf_hashes(&[]));
    for n in 1..=leaves.len() {
        stack.push_leaf(c(), *leaves.get(n - 1).unwrap()).unwrap();
        let prefix = leaves.get(..n).unwrap();
        assert_eq!(stack.fold(c()).unwrap(), mth_over_leaf_hashes(prefix), "n = {n}");
    }
}

#[test]
fn labeled_hash_vectors() {
    // Frozen once: (length, MTH root, labelled hash under "audit record",
    // "index", "model fingerprint"); content byte i = i mod 251.
    let vectors = [
        (
            0usize,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            [
                "0ffc5ef37a7d1c4f4af57f612edf4aedcb6524750644da219ef271b44c76bdf0",
                "62b1fcb2bc14e9e77d19a37ae8850b338f930da6209deaec12d1c02572b04a0e",
                "c81a176e2f1be54e8ae7b73c0c36ed5460000089da991bb92251d64b2e7efe12",
            ],
        ),
        (
            1,
            "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
            [
                "19b11e963dd71424fcb13c2225309cfaafba0992e28d92baefeb6cca5514e508",
                "62059576e6e1f7ba2f415e4af9713bbb3342760e7443a4aa155beac8d2859628",
                "94101a844bc11267754c4f88b9fd66af24926642a40cf4b8714c9b914ce6a6cf",
            ],
        ),
        (
            1_048_575,
            "2dc4819212832ea69532e005288d8ff402d46a01450985e7bddde5d322535096",
            [
                "36c7522917d8caa01ad882538713ddaa33c84b6724bcbe0e663f7f4700296af8",
                "d6dc40abaf669bece0eb9a2406693c29df6a10228d7b8deffa5496ed981e8a96",
                "26b39c4b7a8babdc109d5530c1fb17a47cdc4dbb0e8ad7ca7c91e208b88fd51f",
            ],
        ),
        (
            1_048_576,
            "f4e53704c07aef05b5b12a89d6c1e54292fa7d9d8c3ee431c40b6f6ef6d19280",
            [
                "7400b023d1d2e9f358acf60c12305be16a398c48c73ba01b7ca2be5641286fec",
                "927e1807e8eb121b1df2b76118635600fd0514d30ca1bc51c3eded9705b5083d",
                "342fbec6f0900d0935f4040feb49f3991b1dfbf26daf8e4ba6701d81d2e597e6",
            ],
        ),
        (
            1_048_577,
            "c782cd77b0f9139f9d7fab306f384a6cab7f6c65426252d0f67ef5aadffcc3f3",
            [
                "5b74e06f83567317e66cfdd94dd707176bbe2c0378e4976de82296711a4de866",
                "b0acd9d021d456a4d43a3f9d355b8722ca31a4241ee3570ed463061f4dc47fd5",
                "692cec13251ac4896c398583f0ffa59e42f9a141bd7ee23a15addd7300a39cd7",
            ],
        ),
        (
            3_145_728,
            "062d9057692524803edcdf17d4b5465325bbb35d99cc9c65907aa4f0dfa4449c",
            [
                "7f797293966b38096d9c5c13a75d76b7fb3c6741809901e8a68e431ceab8bc85",
                "1967785836f648f2d30e7e565b46ba2647154c60501517ced8d7af82b467073c",
                "ed8ba7743897265b25fefa98cba68a829b4db1fd6f8465750ea83f9c39f4ed41",
            ],
        ),
    ];
    for (len, root, labeled) in vectors {
        let data = pattern(len);
        let digest = tree_of(&data);
        assert_eq!(digest.length, u64::try_from(len).unwrap());
        assert_eq!(to_hex(&digest.root), root, "root at length {len}");
        for (label, want) in LABELS.iter().zip(labeled) {
            assert_eq!(
                to_hex(&c().hash_labeled(*label, &data).unwrap()),
                want,
                "{label:?} at length {len}"
            );
            assert_eq!(to_hex(&c().hash_labeled_digest(*label, &digest).unwrap()), want);
        }
    }
}

#[test]
fn labeled_hash_sparse_file_vectors() {
    // Frozen once: (length, MTH root, labelled hash under "audit record",
    // "index", "model fingerprint") of all-zero content.
    let vectors = [
        (
            (1u64 << 30) - 1,
            "6bb3ebc41c73c0ff157ef373351bdd11adfc8ae6e67c967319e9d37b05809e36",
            [
                "29561522878cb03e5f82322ab10de50d719bc7e7de15e401c80f05a3676a2cc8",
                "7f670cb20c2ba725a80aa987f7c1d72ccf01a4e2612ae586c61b86c4386f798c",
                "60ca842f74d4d931b38e4db7cd4e91367a75ba5f723983b0cf66f7c84ffb5695",
            ],
        ),
        (
            1u64 << 30,
            "dfd216297153a25ebe7a8cf134c21da83c8a2039991779541e45acf03091c6b3",
            [
                "31bcd9eb1eead2dc92f084bdb69e923234887488f715240bb0f2c0566c459443",
                "de901f595dabe4ebc6c545ec2c2cf3736cbd087ac075a4375c2059eeb36db702",
                "a36c270f4e939db18845e73bbb2b4c1994c86d58099bb838c3f07b68a74c04df",
            ],
        ),
        (
            (1u64 << 32) + 1,
            "723d37cf8abaacb2ddbd9b3f2034e50c54d3ad430b0f245e376d38d29ced9f31",
            [
                "f6774b054538eb4519a018a1e82262e1c63594d3062fd6ae843038fa463d2a9f",
                "f746cd0b5c7981abd53793aee47293e6f3fcd1c27cd7c26a0a3db5f5ea067206",
                "c573e6b0c4b9ebdb398f29ca42170cb59e20b2e340390443a51b4678a419e1c3",
            ],
        ),
    ];
    let reference = ZeroTree::new();
    let dir = tempfile::tempdir().unwrap();
    for (len, root, labeled) in vectors {
        let path = dir.path().join(format!("sparse-{len}"));
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(len).unwrap();
        drop(file);

        let mut reader = std::fs::File::open(&path).unwrap();
        let mut tree = TreeHasher::new(c());
        let mut window = vec![0u8; 1 << 20];
        loop {
            let read = reader.read(&mut window).unwrap();
            if read == 0 {
                break;
            }
            tree.update(window.get(..read).unwrap()).unwrap();
        }
        let digest = tree.finish().unwrap();
        std::fs::remove_file(&path).unwrap();

        assert_eq!(digest.length, len);
        assert_eq!(
            digest.root,
            reference.root(len),
            "independent recursion at length {len}"
        );
        assert_eq!(to_hex(&digest.root), root, "root at length {len}");
        for (label, want) in LABELS.iter().zip(labeled) {
            assert_eq!(
                to_hex(&c().hash_labeled_digest(*label, &digest).unwrap()),
                want,
                "{label:?} at {len}"
            );
        }
    }
}

#[test]
fn zero_tree_reference_matches_tree_hasher_on_small_sizes() {
    let reference = ZeroTree::new();
    for len in [0u64, 1, C - 1, C, C + 1, 2 * C, 3 * C + 5, 5 * C, 7 * C + 1] {
        let data = vec![0u8; usize::try_from(len).unwrap()];
        assert_eq!(tree_of(&data).root, reference.root(len), "length {len}");
    }
}

#[test]
fn labeled_hash_length_2_pow_63_vector() {
    let length = 1u64 << 63;
    let root = ZeroTree::new().root(length);
    assert_eq!(
        to_hex(&root),
        "e135d860c6790675b330b5e1e3fe9c921e6959c16b016e688bfaf14dc33a3502"
    );
    let digest = ContentDigest { length, root };
    assert_eq!(
        to_hex(&digest.record()),
        "8000000000000000\
         00100000\
         e135d860c6790675b330b5e1e3fe9c921e6959c16b016e688bfaf14dc33a3502"
    );
    let expected = [
        "d48da16639dffa561f9ceb4001821d02a94f4005ef0b684436ac46a36b7917c9",
        "8dbb89e5c2543d6661188e135094c184d807f6f71b75ce138e740c192598fc16",
        "bfbf3375587481f31027b91595b09407961480925452c4bf7ede7600ae37cf50",
    ];
    for (label, want) in LABELS.iter().zip(expected) {
        assert_eq!(
            to_hex(&c().hash_labeled_digest(*label, &digest).unwrap()),
            want,
            "{label:?}"
        );
    }
}

#[test]
fn content_record_encodes_u64_max() {
    let digest = ContentDigest {
        length: u64::MAX,
        root: [0x11; 32],
    };
    assert_eq!(
        to_hex(&digest.record()),
        "ffffffffffffffff\
         00100000\
         1111111111111111111111111111111111111111111111111111111111111111"
    );
    assert_eq!(CHUNK_SIZE, 1_048_576);
    // V("PRX-SD 1.0 index"): a one-byte varint length (16 = 0x10), then the label.
    let label = b"PRX-SD 1.0 index";
    let mut input = vec![u8::try_from(label.len()).unwrap()];
    assert_eq!(input, [0x10]);
    input.extend_from_slice(label);
    input.push(44);
    input.extend_from_slice(&digest.record());
    assert_eq!(
        c().hash_labeled_digest(HashLabel::Index, &digest).unwrap(),
        sha256(&[&input])
    );
}

#[test]
fn hash_labeled_over_64_mib_is_too_long() {
    let limit = 64 * 1024 * 1024;
    let mut data = vec![0u8; limit];
    assert!(c().hash_labeled(HashLabel::AuditRecord, &data).is_ok());
    assert!(c().hash(&data).is_ok());
    data.push(0);
    assert_eq!(
        c().hash_labeled(HashLabel::AuditRecord, &data),
        Err(CryptoError::TooLong)
    );
    assert_eq!(c().hash(&data), Err(CryptoError::TooLong));
    // The streamed form has no such cap.
    let digest = tree_of(&data);
    assert_eq!(digest.length, u64::try_from(limit + 1).unwrap());
    assert!(c().hash_labeled_digest(HashLabel::AuditRecord, &digest).is_ok());
}

#[test]
fn tree_hasher_refuses_length_past_u64_max() {
    let mut tree = TreeHasher::new(c());
    tree.update(b"ab").unwrap();
    tree.set_length_for_test(u64::MAX - 1);
    assert_eq!(tree.update(b"xy"), Err(CryptoError::TooLong));
    // No state change: one more byte still fits, and the hasher stays usable.
    tree.update(b"z").unwrap();
    let digest = tree.finish().unwrap();
    assert_eq!(digest.length, u64::MAX);
    assert_eq!(digest.root, leaf_ref(b"abz"));
}

#[test]
fn tree_hasher_split_updates_match_one_update() {
    let mut rng = TestRng::new(0x7ee0_0002);
    let data = rng.bytes(2 * 1_048_576 + 12_345);
    let whole = tree_of(&data);
    let mut tree = TreeHasher::new(c());
    let mut rest = data.as_slice();
    while !rest.is_empty() {
        let (head, tail) = rest.split_at(rng.below(rest.len().min(300_000)) + 1);
        tree.update(head).unwrap();
        tree.update(&[]).unwrap();
        rest = tail;
    }
    assert_eq!(tree.finish().unwrap(), whole);
}
