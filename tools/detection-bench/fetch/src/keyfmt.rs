//! The Auth-Key format check of design 15.2 (R3-F4).
//!
//! The key must be printable ASCII without whitespace, within the `key` frame cap, and match the character set
//! and length the owner recorded in `SOURCES.md`; with nothing recorded, the default is `[A-Za-z0-9]{32,128}`.

use detection_bench_frame::{Deadlines, FrameType, Payload, read_frame};
use detection_bench_schema::sources::{KeyCharset, SourceEntry};
use std::os::fd::AsFd;

/// The accepted key format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyFormat {
    pub charset: KeyCharset,
    pub min: usize,
    pub max: usize,
}

impl Default for KeyFormat {
    fn default() -> Self {
        Self {
            charset: KeyCharset::Alnum,
            min: 32,
            max: 128,
        }
    }
}

impl KeyFormat {
    /// The format recorded for a source, or the default.
    pub fn for_source(entry: Option<&SourceEntry>) -> Self {
        let d = Self::default();
        entry.map_or(d, |e| Self {
            charset: e.key_charset.unwrap_or(d.charset),
            min: e.key_min_len.map_or(d.min, usize::from),
            max: e.key_max_len.map_or(d.max, usize::from),
        })
    }

    /// True when `key` has the format.
    pub fn check(&self, key: &[u8]) -> bool {
        let (fmin, fmax) = FrameType::Key.bounds();
        let len_ok = key.len() >= self.min.max(fmin) && key.len() <= self.max.min(fmax);
        len_ok
            && key.iter().all(|&b| {
                b.is_ascii_graphic()
                    && match self.charset {
                        KeyCharset::Alnum => b.is_ascii_alphanumeric(),
                        KeyCharset::HexLower => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
                    }
            })
    }
}

/// Why no key is available. Display prints a status word only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("frame=bad")]
    Frame,
    #[error("key_format_ok=no")]
    Format,
}

/// The Auth-Key, held only in memory (cleared on drop by [`Payload`]). Debug prints its length only.
#[derive(Debug)]
pub struct AuthKey(Payload);

impl AuthKey {
    /// The key bytes.
    pub fn bytes(&self) -> &[u8] {
        self.0.bytes()
    }

    /// The key length.
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// Never true for a checked key.
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Reads exactly one `key` frame from `input`, then drops `input`, so it is read once and closed (15.2).
pub fn read_key_once<F: AsFd>(input: F, format: &KeyFormat, deadlines: &Deadlines) -> Result<AuthKey, KeyError> {
    let payload = read_frame(input.as_fd(), FrameType::Key, deadlines).map_err(|_| KeyError::Frame)?;
    drop(input);
    if format.check(payload.bytes()) {
        Ok(AuthKey(payload))
    } else {
        Err(KeyError::Format)
    }
}

/// Reads the key frame from standard input; standard input is replaced by `/dev/null` afterwards.
pub fn read_key_from_stdin(format: &KeyFormat) -> Result<AuthKey, KeyError> {
    let payload =
        detection_bench_frame::read_stdin_frame(FrameType::Key, &Deadlines::default()).map_err(|_| KeyError::Frame)?;
    if format.check(payload.bytes()) {
        Ok(AuthKey(payload))
    } else {
        Err(KeyError::Format)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;

    use super::*;

    pub const TEST_KEY: &str = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";

    pub fn key_from(text: &str) -> AuthKey {
        let (r, mut w) = std::io::pipe().unwrap();
        write!(w, "PRXF1 key {}\n{text}", text.len()).unwrap();
        read_key_once(r, &KeyFormat::default(), &Deadlines::default()).unwrap()
    }

    #[test]
    fn fetch_reads_key_from_stdin_once() {
        let (r, mut w) = std::io::pipe().unwrap();
        write!(w, "PRXF1 key {}\n{TEST_KEY}", TEST_KEY.len()).unwrap();
        let key = read_key_once(r, &KeyFormat::default(), &Deadlines::default()).unwrap();
        assert_eq!(key.bytes(), TEST_KEY.as_bytes());
        assert_eq!(
            format!("{key:?}"),
            format!("AuthKey(Payload({} bytes))", TEST_KEY.len())
        );
        // The input was closed after the one frame: a second frame cannot be delivered.
        assert!(write!(w, "PRXF1 key {}\n{TEST_KEY}", TEST_KEY.len()).is_err());
        // A second frame in the same write is a trailing byte, not a second key.
        let (r, mut w) = std::io::pipe().unwrap();
        write!(w, "PRXF1 key {}\n{TEST_KEY}PRXF1", TEST_KEY.len()).unwrap();
        assert_eq!(
            read_key_once(r, &KeyFormat::default(), &Deadlines::default()).unwrap_err(),
            KeyError::Frame
        );
    }

    #[test]
    fn fetch_rejects_key_failing_format_check() {
        let f = KeyFormat::default();
        assert!(f.check(TEST_KEY.as_bytes()));
        let spaced = format!("{} {}", &TEST_KEY[..20], &TEST_KEY[20..]);
        let cases: [&[u8]; 6] = [
            b"short0123456789",
            spaced.as_bytes(),
            b"abcdefghijklmnopqrstuvwxyz0123456789ABC\n",
            b"abcdefghijklmnopqrstuvwxyz0123456789-ABC",
            &[b'a'; 129],
            b"abcdefghijklmnopqrstuvwxyz0123456789\xc3\xa9AB",
        ];
        for c in cases {
            assert!(!f.check(c));
            let (r, mut w) = std::io::pipe().unwrap();
            writeln!(w, "PRXF1 key {}", c.len()).unwrap();
            w.write_all(c).unwrap();
            let got = read_key_once(r, &f, &Deadlines::default());
            assert!(got.is_err());
            if let Err(e) = got {
                assert!(e.to_string() == "key_format_ok=no" || e.to_string() == "frame=bad");
            }
        }
        // A recorded charset is applied: hex only, exactly 48 characters.
        let hex = KeyFormat {
            charset: KeyCharset::HexLower,
            min: 48,
            max: 48,
        };
        assert!(hex.check(&[b'a'; 48]));
        assert!(!hex.check(&[b'A'; 48]));
        assert!(!hex.check(&[b'a'; 47]));
    }
}
