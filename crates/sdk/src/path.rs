//! [`SdkPath`]: a path that serialises without loss.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A filesystem path that survives serialisation exactly.
///
/// Hostile file names are often not valid UTF-8, and serde serialises a bare
/// [`PathBuf`] only when it is. On the wire an `SdkPath` is a JSON string when
/// the path is valid Unicode, otherwise `{"unix_bytes_hex": "<hex>"}` on Unix
/// or `{"windows_wide_hex": "<hex of u16 little-endian>"}` on Windows.
/// Deserialisation accepts all three forms and restores the exact bytes.
///
/// Untrusted text: sanitise before display.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct SdkPath(PathBuf);

impl SdkPath {
    /// Borrow the path.
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Take the path.
    pub fn into_path_buf(self) -> PathBuf {
        self.0
    }

    /// The path as text, with invalid sequences replaced by U+FFFD.
    pub fn to_string_lossy(&self) -> Cow<'_, str> {
        self.0.to_string_lossy()
    }
}

impl From<PathBuf> for SdkPath {
    fn from(path: PathBuf) -> Self {
        Self(path)
    }
}

impl From<&Path> for SdkPath {
    fn from(path: &Path) -> Self {
        Self(path.to_path_buf())
    }
}

impl From<SdkPath> for PathBuf {
    fn from(path: SdkPath) -> Self {
        path.0
    }
}

impl AsRef<Path> for SdkPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

/// Wire representation of a path.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Repr {
    Text(String),
    Unix { unix_bytes_hex: String },
    Wide { windows_wide_hex: String },
}

fn to_hex(bytes: impl IntoIterator<Item = u8>) -> String {
    let mut out = String::new();
    for b in bytes {
        // Writing to a String cannot fail.
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn from_hex(hex: &str) -> Result<Vec<u8>, String> {
    let (pairs, rest) = hex.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return Err("odd number of hex digits".to_string());
    }
    pairs
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
            u8::from_str_radix(text, 16).map_err(|e| format!("invalid hex digits {text:?}: {e}"))
        })
        .collect()
}

fn repr_of(path: &Path) -> Repr {
    if let Some(text) = path.to_str() {
        return Repr::Text(text.to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Repr::Unix {
            unix_bytes_hex: to_hex(path.as_os_str().as_bytes().iter().copied()),
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        Repr::Wide {
            windows_wide_hex: to_hex(path.as_os_str().encode_wide().flat_map(u16::to_le_bytes)),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        Repr::Text(path.to_string_lossy().into_owned())
    }
}

fn path_of(repr: Repr) -> Result<PathBuf, String> {
    match repr {
        Repr::Text(text) => Ok(PathBuf::from(text)),
        Repr::Unix { unix_bytes_hex } => {
            let bytes = from_hex(&unix_bytes_hex)?;
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStringExt;
                Ok(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
            }
            #[cfg(not(unix))]
            {
                String::from_utf8(bytes)
                    .map(PathBuf::from)
                    .map_err(|_| "non-UTF-8 Unix path cannot be represented on this platform".to_string())
            }
        }
        Repr::Wide { windows_wide_hex } => {
            let bytes = from_hex(&windows_wide_hex)?;
            let (pairs, rest) = bytes.as_chunks::<2>();
            if !rest.is_empty() {
                return Err("odd number of bytes in a UTF-16 path".to_string());
            }
            let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
            #[cfg(windows)]
            {
                use std::os::windows::ffi::OsStringExt;
                Ok(PathBuf::from(std::ffi::OsString::from_wide(&units)))
            }
            #[cfg(not(windows))]
            {
                String::from_utf16(&units)
                    .map(PathBuf::from)
                    .map_err(|_| "unpaired UTF-16 path cannot be represented on this platform".to_string())
            }
        }
    }
}

impl Serialize for SdkPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        repr_of(&self.0).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SdkPath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let repr = Repr::deserialize(deserializer)?;
        path_of(repr).map(Self).map_err(serde::de::Error::custom)
    }
}

/// Serde adapter giving a bare [`PathBuf`] field the [`SdkPath`] wire form.
pub mod as_sdk_path {
    use std::path::{Path, PathBuf};

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(path: &Path, serializer: S) -> Result<S::Ok, S::Error> {
        super::repr_of(path).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<PathBuf, D::Error> {
        let repr = super::Repr::deserialize(deserializer)?;
        super::path_of(repr).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip() {
        let bytes = vec![0x00, 0x7f, 0x80, 0xff, 0x1b];
        assert_eq!(from_hex(&to_hex(bytes.iter().copied())).unwrap(), bytes);
        assert!(from_hex("abc").is_err());
        assert!(from_hex("zz").is_err());
    }

    #[test]
    fn utf8_path_is_a_plain_string() {
        let p = SdkPath::from(PathBuf::from("/tmp/a b"));
        assert_eq!(serde_json::to_string(&p).unwrap(), "\"/tmp/a b\"");
    }

    #[test]
    fn wide_form_decodes_valid_utf16_on_any_platform() {
        // "/a" as UTF-16LE.
        let p: SdkPath = serde_json::from_str(r#"{"windows_wide_hex":"2f006100"}"#).unwrap();
        assert_eq!(p.as_path(), Path::new("/a"));
    }
}
