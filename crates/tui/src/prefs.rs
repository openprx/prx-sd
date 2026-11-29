//! TUI preferences in `<data_dir>/tui.json` (plan 6.9).
//!
//! Read only in this version; the Settings screen writes it later. An absent
//! file means defaults. A corrupt file (not JSON, not an object, a known key
//! with a wrong type, larger than 64 KiB, not a regular file) is ignored as a
//! whole, reported in the status line, and never written by this module.

use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::theme::DepthPref;

/// File name inside the data directory.
pub const FILE_NAME: &str = "tui.json";
/// Larger files are treated as corrupt.
const MAX_LEN: u64 = 64 * 1024;

/// The preferences this version reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Prefs {
    pub(crate) theme: Option<String>,
    pub(crate) lang: Option<String>,
    pub(crate) transparent_background: bool,
    pub(crate) color_depth: DepthPref,
}

/// Why `tui.json` was ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefsError {
    pub(crate) path: PathBuf,
    /// Untranslated detail (parser message or the offending key).
    pub(crate) detail: String,
}

/// Read `<data_dir>/tui.json`. Absent: defaults, no error. Corrupt: defaults
/// and the error, for a status message.
pub fn load(data_dir: &Path) -> (Prefs, Option<PrefsError>) {
    let path = data_dir.join(FILE_NAME);
    match read_bounded(&path) {
        Ok(None) => (Prefs::default(), None),
        Ok(Some(bytes)) => match parse(&bytes) {
            Ok(prefs) => (prefs, None),
            Err(detail) => (Prefs::default(), Some(PrefsError { path, detail })),
        },
        Err(detail) => (Prefs::default(), Some(PrefsError { path, detail })),
    }
}

/// Read at most `MAX_LEN` bytes of a regular file; `None` if it does not
/// exist. Opened non-blocking on Unix so that a FIFO cannot hang the start.
fn read_bounded(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits());
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_LEN + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_LEN {
        return Err("larger than 64 KiB".into());
    }
    Ok(Some(bytes))
}

fn parse(bytes: &[u8]) -> Result<Prefs, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let Value::Object(map) = value else {
        return Err("not a JSON object".into());
    };
    let string = |key: &str| -> Result<Option<String>, String> {
        match map.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(format!("\"{key}\" must be a string")),
        }
    };
    let transparent_background = match map.get("transparent_background") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("\"transparent_background\" must be true or false".into()),
    };
    let color_depth = match string("color_depth")? {
        None => DepthPref::Auto,
        Some(v) => DepthPref::parse(&v)
            .ok_or_else(|| "\"color_depth\" must be \"auto\", \"truecolor\", \"256\" or \"16\"".to_string())?,
    };
    Ok(Prefs {
        theme: string("theme")?,
        lang: string("lang")?,
        transparent_background,
        color_depth,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::ColorDepth;

    #[test]
    fn tui_json_corrupt_is_ignored_and_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        // Absent: defaults, nothing created.
        assert_eq!(load(dir.path()), (Prefs::default(), None));
        assert!(!path.exists());

        for corrupt in [
            &b"{not json"[..],
            b"[1, 2]",
            b"{\"theme\": 3}",
            b"{\"transparent_background\": \"yes\"}",
            b"{\"color_depth\": \"24\"}",
            b"\xff\xfe",
        ] {
            std::fs::write(&path, corrupt).unwrap();
            let (prefs, err) = load(dir.path());
            assert_eq!(prefs, Prefs::default(), "{corrupt:?}");
            let err = err.unwrap();
            assert_eq!(err.path, path);
            assert_ne!(err.detail, "");
            // Not overwritten.
            assert_eq!(std::fs::read(&path).unwrap(), corrupt);
        }

        let big = vec![b' '; usize::try_from(MAX_LEN).unwrap() + 10];
        std::fs::write(&path, &big).unwrap();
        assert!(load(dir.path()).1.is_some());
        assert_eq!(std::fs::read(&path).unwrap().len(), big.len());

        // A directory in its place is reported, not read.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(load(dir.path()).1.is_some());
        std::fs::remove_dir(&path).unwrap();

        // A valid file, with unknown keys tolerated.
        std::fs::write(
            &path,
            br#"{"theme": "light", "lang": "zh-CN", "transparent_background": true, "color_depth": "256", "future": [1]}"#,
        )
        .unwrap();
        let (prefs, err) = load(dir.path());
        assert!(err.is_none());
        assert_eq!(
            prefs,
            Prefs {
                theme: Some("light".into()),
                lang: Some("zh-CN".into()),
                transparent_background: true,
                color_depth: DepthPref::Fixed(ColorDepth::Ansi256),
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn tui_json_fifo_does_not_block() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR).unwrap();
        let (prefs, err) = load(dir.path());
        assert_eq!(prefs, Prefs::default());
        assert_eq!(err.unwrap().detail, "not a regular file");
    }
}
