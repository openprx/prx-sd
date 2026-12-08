//! Bounded value types of the provenance record (design 1.3): every string,
//! path and list has a fixed maximum, enforced when the value is built and
//! again when a stored record is decoded.

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A SHA-256 digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Sha256(pub [u8; 32]);

impl Sha256 {
    /// Parses 64 hexadecimal characters (either case).
    pub fn from_hex(s: &str) -> Option<Self> {
        let bytes = s.as_bytes();
        if bytes.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (dst, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
            let [hi, lo] = <[u8; 2]>::try_from(pair).ok()?;
            *dst = (hex_value(hi)? << 4) | hex_value(lo)?;
        }
        Some(Self(out))
    }

    /// Lower-case hexadecimal.
    pub fn to_hex(&self) -> String {
        use fmt::Write as _;
        let mut s = String::with_capacity(64);
        for b in self.0 {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    /// The digest of `data`.
    pub fn digest(data: &[u8]) -> Self {
        use sha2::Digest as _;
        Self(sha2::Sha256::digest(data).into())
    }
}

impl fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256({})", self.to_hex())
    }
}

impl fmt::Display for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

const fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// The longest prefix of `s` that fits in `max` bytes, cut on a character
/// boundary.
fn truncate_on_char(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or_default()
}

/// A string of at most `N` bytes. Building one from a longer string
/// truncates it on a character boundary; decoding a longer stored string
/// fails.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct BoundedStr<const N: usize>(String);

impl<const N: usize> BoundedStr<N> {
    /// `s` truncated to `N` bytes on a character boundary.
    pub fn truncated(s: &str) -> Self {
        Self(truncate_on_char(s, N).to_owned())
    }

    /// `s` when it fits, else `None`.
    pub fn new(s: &str) -> Option<Self> {
        (s.len() <= N).then(|| Self(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<const N: usize> fmt::Debug for BoundedStr<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl<const N: usize> fmt::Display for BoundedStr<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<const N: usize> Serialize for BoundedStr<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de, const N: usize> Deserialize<'de> for BoundedStr<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        if s.len() > N {
            return Err(serde::de::Error::custom("bounded string too long"));
        }
        Ok(Self(s))
    }
}

/// A sanitised path of at most `N` bytes (design 1.3 `first_path`).
///
/// Control characters and backslashes are escaped (`\xNN`, `\\`), bytes that are not
/// UTF-8 are escaped, and the result is truncated on a character boundary.
///
/// The stored text is for display and audit; it is never opened.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct BoundedPath<const N: usize>(String);

impl<const N: usize> BoundedPath<N> {
    /// The sanitised, truncated form of `path`.
    pub fn sanitised(path: &Path) -> Self {
        let escaped = escape_path(path);
        Self(truncate_on_char(&escaped, N).to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn escape_path(path: &Path) -> String {
    use fmt::Write as _;
    let bytes = path_bytes(path);
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c == '\\' {
                out.push_str("\\\\");
            } else if c.is_control() || is_bidi_control(c) {
                let mut buf = [0u8; 4];
                for b in c.encode_utf8(&mut buf).bytes() {
                    let _ = write!(out, "\\x{b:02x}");
                }
            } else {
                out.push(c);
            }
        }
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out
}

/// Bidirectional formatting characters, which reorder displayed text.
const fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{061c}')
}

#[cfg(unix)]
fn path_bytes(path: &Path) -> std::borrow::Cow<'_, [u8]> {
    use std::os::unix::ffi::OsStrExt;
    std::borrow::Cow::Borrowed(path.as_os_str().as_bytes())
}

#[cfg(not(unix))]
fn path_bytes(path: &Path) -> std::borrow::Cow<'_, [u8]> {
    std::borrow::Cow::Owned(path.to_string_lossy().into_owned().into_bytes())
}

impl<const N: usize> fmt::Debug for BoundedPath<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl<const N: usize> fmt::Display for BoundedPath<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<const N: usize> Serialize for BoundedPath<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de, const N: usize> Deserialize<'de> for BoundedPath<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        if s.len() > N || s.chars().any(|c| c.is_control() || is_bidi_control(c)) {
            return Err(serde::de::Error::custom("stored path not bounded and sanitised"));
        }
        Ok(Self(s))
    }
}

/// A list of at most `N` items.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BoundedVec<T, const N: usize>(Vec<T>);

impl<T, const N: usize> BoundedVec<T, N> {
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Appends `item`; when the list is full the oldest item is dropped.
    pub fn push_evicting_oldest(&mut self, item: T) {
        if self.0.len() >= N && !self.0.is_empty() {
            self.0.remove(0);
        }
        self.0.push(item);
    }

    /// Keeps the items for which `keep` is true.
    pub fn retain(&mut self, keep: impl FnMut(&T) -> bool) {
        self.0.retain(keep);
    }

    pub fn iter(&self) -> std::slice::Iter<'_, T> {
        self.0.iter()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'a, T, const N: usize> IntoIterator for &'a BoundedVec<T, N> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<T: Serialize, const N: usize> Serialize for BoundedVec<T, N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>, const N: usize> Deserialize<'de> for BoundedVec<T, N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = Vec::<T>::deserialize(deserializer)?;
        if v.len() > N {
            return Err(serde::de::Error::custom("bounded list too long"));
        }
        Ok(Self(v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_round_trip() {
        let d = Sha256::digest(b"abc");
        assert_eq!(
            d.to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(Sha256::from_hex(&d.to_hex()), Some(d));
        assert_eq!(Sha256::from_hex(&d.to_hex().to_uppercase()), Some(d));
        assert_eq!(Sha256::from_hex("zz"), None);
    }

    #[test]
    fn bounded_str_truncates_on_char_boundary() {
        let s: BoundedStr<5> = BoundedStr::truncated("ab\u{e9}\u{e9}x");
        assert_eq!(s.as_str(), "ab\u{e9}");
        assert!(BoundedStr::<3>::new("abcd").is_none());
    }

    #[test]
    fn bounded_vec_drops_oldest_when_full() {
        let mut v: BoundedVec<u8, 2> = BoundedVec::new();
        v.push_evicting_oldest(1);
        v.push_evicting_oldest(2);
        v.push_evicting_oldest(3);
        assert_eq!(v.iter().copied().collect::<Vec<_>>(), vec![2, 3]);
    }
}
