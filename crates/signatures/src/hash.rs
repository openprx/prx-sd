//! Hash computation utilities for signature matching.
//!
//! Provides SHA-256, SHA-1 and MD5 hash functions for both in-memory data
//! and file-based hashing with chunked async I/O, the one-pass computation of
//! all three digests the scanner looks up ([`file_digests`]), and the routing
//! of hash-list lines to their table by hex length ([`parse_hash_list`]).

use std::path::Path;

use anyhow::Result;
use md5::Md5;
use sha1::Sha1;
use sha2::Sha256;
use tracing::instrument;

/// The digest algorithm of a hash signature, decided by its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashKind {
    /// MD5: 16 bytes, 32 hex digits.
    Md5,
    /// SHA-1: 20 bytes, 40 hex digits.
    Sha1,
    /// SHA-256: 32 bytes, 64 hex digits.
    Sha256,
}

impl HashKind {
    /// The kind of a hex-encoded hash of `len` digits: 32 is MD5, 40 is
    /// SHA-1, 64 is SHA-256; any other length has no kind.
    #[must_use]
    pub const fn from_hex_len(len: usize) -> Option<Self> {
        match len {
            32 => Some(Self::Md5),
            40 => Some(Self::Sha1),
            64 => Some(Self::Sha256),
            _ => None,
        }
    }

    /// Length of the raw digest in bytes.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }
}

/// The three digests of one buffer, computed in a single pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDigests {
    /// MD5 digest.
    pub md5: [u8; 16],
    /// SHA-1 digest.
    pub sha1: [u8; 20],
    /// SHA-256 digest.
    pub sha256: [u8; 32],
}

/// One hash signature, routed to the table of its kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashEntry {
    /// The table the digest belongs to.
    pub kind: HashKind,
    /// The raw digest; its length is `kind.digest_len()`.
    pub digest: Vec<u8>,
    /// Exact file size the signature requires (`ClamAV` size field), or
    /// `None` for any size.
    pub size: Option<u64>,
    /// Malware family/signature name.
    pub name: String,
}

/// Result of [`parse_hash_list`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HashListParse {
    /// Accepted entries, each routed by its hex length.
    pub entries: Vec<HashEntry>,
    /// Lines that are neither blank nor comments and were rejected: the hash
    /// is not hex, or its length is not 32, 40 or 64 digits.
    pub rejected: usize,
}

/// Size of the slices [`file_digests`] feeds to the three hashers in turn,
/// so each slice is hashed three times while it is still in cache.
const DIGEST_CHUNK: usize = 64 * 1024;

/// Compute the MD5, SHA-1 and SHA-256 digests of `data` in one pass over the
/// buffer.
#[must_use]
pub fn file_digests(data: &[u8]) -> FileDigests {
    let mut stream = DigestStream::new();
    for chunk in data.chunks(DIGEST_CHUNK) {
        stream.update(chunk);
    }
    stream.finish()
}

/// The three digests of [`file_digests`] computed over data that arrives in
/// pieces (a file read in chunks), with the number of bytes fed, which is
/// the size [`crate::SignatureDatabase::lookup_digests`] checks.
#[derive(Debug, Clone)]
pub struct DigestStream {
    md5: Md5,
    sha1: Sha1,
    sha256: Sha256,
    len: u64,
}

impl Default for DigestStream {
    fn default() -> Self {
        Self::new()
    }
}

impl DigestStream {
    /// An empty stream.
    #[must_use]
    pub fn new() -> Self {
        use sha1::Digest as _;
        use sha2::Digest as _;

        Self {
            md5: Md5::new(),
            sha1: Sha1::new(),
            sha256: Sha256::new(),
            len: 0,
        }
    }

    /// Feed the next piece of the data to all three hashers.
    pub fn update(&mut self, chunk: &[u8]) {
        use sha1::Digest as _;
        use sha2::Digest as _;

        self.md5.update(chunk);
        self.sha1.update(chunk);
        self.sha256.update(chunk);
        self.len = self.len.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
    }

    /// The number of bytes fed so far.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// Whether nothing was fed yet.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The three digests of everything fed.
    #[must_use]
    pub fn finish(self) -> FileDigests {
        use sha1::Digest as _;
        use sha2::Digest as _;

        FileDigests {
            md5: self.md5.finalize().into(),
            sha1: self.sha1.finalize().into(),
            sha256: self.sha256.finalize().into(),
        }
    }
}

/// Decode a hex-encoded hash and route it by its length (see
/// [`HashKind::from_hex_len`]). Returns `None` for a string that is not
/// entirely ASCII hex digits or has any other length.
#[must_use]
pub fn route_hex(hex: &str) -> Option<(HashKind, Vec<u8>)> {
    let kind = HashKind::from_hex_len(hex.len())?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let digest = crate::formats::hdb::decode_hex(hex)?;
    Some((kind, digest))
}

/// Parse a hash list, the format of `sd import` and of the `hashes/` tree of
/// the signature repository.
///
/// One entry per line as
/// `<hex> <name>`, `<hex>\t<name>`, `<hex>,<name>` or a bare `<hex>` (named
/// `malware`); blank lines and lines starting with `#` are skipped.
///
/// Each hash is routed by its hex length: 32 digits go to MD5, 40 to SHA-1,
/// 64 to SHA-256. Any other line is rejected and counted.
#[must_use]
pub fn parse_hash_list(text: &str) -> HashListParse {
    let mut parsed = HashListParse::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (hex, name) = line
            .split_once([' ', '\t', ','])
            .map_or((line, "malware"), |(h, n)| (h.trim(), n.trim()));
        let name = if name.is_empty() { "malware" } else { name };
        let Some((kind, digest)) = route_hex(hex) else {
            parsed.rejected += 1;
            continue;
        };
        parsed.entries.push(HashEntry {
            kind,
            digest,
            size: None,
            name: name.to_string(),
        });
    }
    parsed
}

/// Compute a SHA-256 hash of the given data, returning raw bytes.
pub fn sha256_hash(data: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute an MD5 hash of the given data, returning raw bytes.
pub fn md5_hash(data: &[u8]) -> Vec<u8> {
    use md5::Digest;
    let mut hasher = Md5::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute a SHA-1 hash of the given data, returning raw bytes.
pub fn sha1_hash(data: &[u8]) -> Vec<u8> {
    use sha1::Digest;
    let mut hasher = Sha1::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute a SHA-256 hash and return it as a lowercase hex string.
pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256_hash(data))
}

/// Compute an MD5 hash and return it as a lowercase hex string.
pub fn md5_hex(data: &[u8]) -> String {
    hex_encode(&md5_hash(data))
}

/// Compute a SHA-1 hash and return it as a lowercase hex string.
pub fn sha1_hex(data: &[u8]) -> String {
    hex_encode(&sha1_hash(data))
}

/// Asynchronously compute the SHA-256 hash of a file, reading in 8KB chunks.
///
/// This avoids loading the entire file into memory at once.
#[instrument(skip_all, fields(path = %path.display()))]
pub async fn sha256_file(path: &Path) -> Result<Vec<u8>> {
    use sha2::Digest;
    use tokio::io::AsyncReadExt;

    const BUF_SIZE: usize = 8192;

    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; BUF_SIZE];

    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        // n is always <= buf.len() per the AsyncRead contract,
        // but we use .get() to satisfy clippy::indexing_slicing.
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
    }

    Ok(hasher.finalize().to_vec())
}

/// Encode raw bytes as a lowercase hex string.
fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        // write! to a String never fails, but we handle it for safety.
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_known_vector() {
        // SHA-256 of empty string
        let hash = sha256_hex(b"");
        assert_eq!(hash, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn test_md5_known_vector() {
        // MD5 of empty string
        let hash = md5_hex(b"");
        assert_eq!(hash, "d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn test_sha256_abc() {
        let hash = sha256_hex(b"abc");
        assert_eq!(hash, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn test_md5_abc() {
        let hash = md5_hex(b"abc");
        assert_eq!(hash, "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn test_raw_bytes_length() {
        assert_eq!(sha256_hash(b"test").len(), 32);
        assert_eq!(md5_hash(b"test").len(), 16);
        assert_eq!(sha1_hash(b"test").len(), 20);
    }

    #[test]
    fn test_sha1_abc() {
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    #[test]
    fn file_digests_match_the_single_digests_across_chunks() {
        // Empty, shorter than a chunk, exactly a chunk, and spanning chunks.
        let long: Vec<u8> = (0..(2 * DIGEST_CHUNK + 7))
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let one_chunk = long.get(..DIGEST_CHUNK).unwrap();
        for data in [b"".as_slice(), b"abc", one_chunk, long.as_slice()] {
            let d = file_digests(data);
            assert_eq!(d.md5.to_vec(), md5_hash(data));
            assert_eq!(d.sha1.to_vec(), sha1_hash(data));
            assert_eq!(d.sha256.to_vec(), sha256_hash(data));
        }
    }

    #[test]
    fn digest_stream_matches_file_digests_in_any_split() {
        let long: Vec<u8> = (0..(2 * DIGEST_CHUNK + 7))
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        for split in [0, 1, 7, DIGEST_CHUNK, long.len()] {
            let (head, tail) = long.split_at(split);
            let mut stream = DigestStream::new();
            assert!(stream.is_empty());
            stream.update(head);
            stream.update(&[]);
            stream.update(tail);
            assert_eq!(stream.len(), u64::try_from(long.len()).unwrap());
            assert_eq!(stream.finish(), file_digests(&long), "split at {split}");
        }
        assert_eq!(DigestStream::default().finish(), file_digests(b""));
    }

    #[test]
    fn hash_kind_follows_hex_length() {
        assert_eq!(HashKind::from_hex_len(32), Some(HashKind::Md5));
        assert_eq!(HashKind::from_hex_len(40), Some(HashKind::Sha1));
        assert_eq!(HashKind::from_hex_len(64), Some(HashKind::Sha256));
        for len in [0, 31, 33, 39, 41, 48, 63, 65, 128] {
            assert_eq!(HashKind::from_hex_len(len), None, "length {len}");
        }
        for kind in [HashKind::Md5, HashKind::Sha1, HashKind::Sha256] {
            assert_eq!(HashKind::from_hex_len(kind.digest_len() * 2), Some(kind));
        }
    }

    #[test]
    fn parse_hash_list_accepts_the_repository_line_forms() {
        let sha = "A".repeat(64);
        let text = format!("# comment\n\n{sha} Upper.Case\n{sha}\n{sha},\n");
        let parsed = parse_hash_list(&text);
        assert_eq!(parsed.rejected, 0);
        let names: Vec<&str> = parsed.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["Upper.Case", "malware", "malware"]);
        assert!(
            parsed
                .entries
                .iter()
                .all(|e| e.digest == vec![0xAA; 32] && e.size.is_none())
        );
    }

    #[tokio::test]
    async fn test_sha256_file() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("test.bin");
        std::fs::write(&file_path, b"hello world").unwrap();

        let hash = sha256_file(&file_path).await.unwrap();
        let expected = sha256_hash(b"hello world");
        assert_eq!(hash, expected);
    }
}
