//! TUI preferences in `<data_dir>/tui.json` (plan 6.9).
//!
//! Read only in this version; the Settings screen writes it later. An absent
//! file means defaults. A file that is a symbolic link, is not a regular
//! file, is larger than 64 KiB or is corrupt (not JSON, not an object, a
//! known key with a wrong type) is ignored as a whole, reported in the status
//! line, and never written by this module.
//!
//! The TUI may run as root on a data directory owned by a user, so the file
//! is untrusted: it is read with `prx_sd_safefs::ops::read_regular_file`
//! (P002 batch 1e design 12.1): the last path component is never followed if
//! it is a symbolic link, nothing but a regular file is opened in a way that
//! can block or have a side effect (a FIFO, a device such as a hardware
//! watchdog, a terminal), and type and size are checked again on the opened
//! descriptor before anything is read.

#![deny(clippy::disallowed_methods)]

use std::path::{Path, PathBuf};

use prx_sd_safefs::error::{Denied, OpError};
use serde_json::Value;

use crate::theme::DepthPref;

/// File name inside the data directory.
pub const FILE_NAME: &str = "tui.json";
/// Larger files are ignored.
pub const MAX_LEN: u64 = 64 * 1024;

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
pub enum PrefsProblem {
    /// The file is a symbolic link; it is not followed.
    Symlink,
    /// The file is not a regular file (a directory, FIFO, device, socket).
    NotRegular,
    /// The file is larger than [`MAX_LEN`].
    TooLarge,
    /// The file could not be read (the system's message goes to the log).
    Unreadable,
    /// Not valid JSON, or the file ends too early (`eof`), at a line and
    /// column (batch 3a UI review R2-P2-3; the parser's English text goes to
    /// the log only).
    Json { eof: bool, line: u64, column: u64 },
    /// A key has a value of the wrong kind or an unknown value; the key is
    /// one of the fixed names below, never text from the file. `"(root)"`
    /// when the file is not a JSON object.
    Value(&'static str),
}

/// `tui.json` was ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefsError {
    pub(crate) path: PathBuf,
    pub(crate) problem: PrefsProblem,
}

/// Read `<data_dir>/tui.json`. Absent: defaults, no error. Anything else
/// that cannot be used: defaults and the error, for a status message.
pub fn load(data_dir: &Path) -> (Prefs, Option<PrefsError>) {
    let path = data_dir.join(FILE_NAME);
    let problem = match read_bounded(&path) {
        Ok(None) => return (Prefs::default(), None),
        Ok(Some(bytes)) => match parse(&bytes) {
            Ok(prefs) => return (prefs, None),
            Err(problem) => problem,
        },
        Err(problem) => problem,
    };
    tracing::warn!(path = %path.display(), problem = ?problem, "tui.json ignored");
    (Prefs::default(), Some(PrefsError { path, problem }))
}

/// Read a regular file of at most [`MAX_LEN`] bytes without following a
/// symbolic link in the last component; `None` if it (or the data
/// directory) does not exist.
fn read_bounded(path: &Path) -> Result<Option<Vec<u8>>, PrefsProblem> {
    match prx_sd_safefs::ops::read_regular_file(path, MAX_LEN) {
        Ok(read) => Ok(read.map(|file| file.bytes)),
        Err(OpError::NotFound { .. }) => Ok(None),
        Err(OpError::Denied(Denied::Symlink { .. })) => Err(PrefsProblem::Symlink),
        Err(OpError::Denied(Denied::NotARegularFile { .. })) => Err(PrefsProblem::NotRegular),
        Err(OpError::Denied(Denied::TooLarge { .. })) => Err(PrefsProblem::TooLarge),
        Err(e) => {
            // The system's message goes to the log only.
            tracing::warn!(error = %e, "tui.json could not be read");
            Err(PrefsProblem::Unreadable)
        }
    }
}

fn parse(bytes: &[u8]) -> Result<Prefs, PrefsProblem> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| {
        tracing::warn!(error = %e, "tui.json is not valid JSON");
        PrefsProblem::Json {
            eof: e.is_eof(),
            line: u64::try_from(e.line()).unwrap_or(u64::MAX),
            column: u64::try_from(e.column()).unwrap_or(u64::MAX),
        }
    })?;
    let Value::Object(map) = value else {
        return Err(PrefsProblem::Value("(root)"));
    };
    let string = |key: &'static str| -> Result<Option<String>, PrefsProblem> {
        match map.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(PrefsProblem::Value(key)),
        }
    };
    let transparent_background = match map.get("transparent_background") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(PrefsProblem::Value("transparent_background")),
    };
    let color_depth = match string("color_depth")? {
        None => DepthPref::Auto,
        Some(v) => DepthPref::parse(&v).ok_or(PrefsProblem::Value("color_depth"))?,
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
    #[cfg(unix)]
    use std::os::unix::fs::FileTypeExt;

    use super::*;
    use crate::theme::ColorDepth;

    #[test]
    fn tui_json_corrupt_is_ignored_and_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        // Absent: defaults, nothing created.
        assert_eq!(load(dir.path()), (Prefs::default(), None));
        assert!(!path.exists());

        let json = |eof, line, column| PrefsProblem::Json { eof, line, column };
        for (corrupt, problem) in [
            (&b"{not json"[..], json(false, 1, 2)),
            (b"{\"theme\": ", json(true, 1, 10)),
            (b"[1, 2]", PrefsProblem::Value("(root)")),
            (b"{\"theme\": 3}", PrefsProblem::Value("theme")),
            (
                b"{\"transparent_background\": \"yes\"}",
                PrefsProblem::Value("transparent_background"),
            ),
            (b"{\"color_depth\": \"24\"}", PrefsProblem::Value("color_depth")),
            (b"\xff\xfe", json(false, 1, 1)),
        ] {
            std::fs::write(&path, corrupt).unwrap();
            let (prefs, err) = load(dir.path());
            assert_eq!(prefs, Prefs::default(), "{corrupt:?}");
            let err = err.unwrap();
            assert_eq!(err.path, path);
            assert_eq!(err.problem, problem, "{corrupt:?}");
            // Not overwritten.
            assert_eq!(std::fs::read(&path).unwrap(), corrupt);
        }

        let big = vec![b' '; usize::try_from(MAX_LEN).unwrap() + 10];
        std::fs::write(&path, &big).unwrap();
        assert_eq!(load(dir.path()).1.unwrap().problem, PrefsProblem::TooLarge);
        assert_eq!(std::fs::read(&path).unwrap().len(), big.len());

        // A directory in its place is reported, not read.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(load(dir.path()).1.unwrap().problem, PrefsProblem::NotRegular);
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
    /// Run `f` on a thread and fail if it does not return within 5 s (a
    /// blocking open of a FIFO would hang the TUI's start).
    fn within_timeout<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("did not return in time (blocked)")
    }

    #[cfg(unix)]
    fn mkfifo(path: &Path) {
        nix::unistd::mkfifo(path, nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn tui_json_fifo_does_not_block() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        mkfifo(&path);
        let data_dir = dir.path().to_path_buf();
        let (prefs, err) = within_timeout(move || load(&data_dir));
        assert_eq!(prefs, Prefs::default());
        assert_eq!(err.unwrap().problem, PrefsProblem::NotRegular);
        // Still a FIFO: nothing was replaced or written.
        assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_fifo());
    }

    /// A FIFO already in place is never opened, not even non-blocking (an
    /// open of the read end would release a writer blocked on it, and on a
    /// device could have a side effect): a writer thread blocked in `open`
    /// stays blocked across `load`.
    #[cfg(unix)]
    #[test]
    fn tui_json_fifo_is_not_opened() {
        use std::os::unix::fs::OpenOptionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        mkfifo(&path);
        let (tx, rx) = std::sync::mpsc::channel();
        let writer_path = path.clone();
        let writer = std::thread::spawn(move || {
            // Blocks until someone opens the read end.
            let file = std::fs::OpenOptions::new().write(true).open(&writer_path);
            let _ = tx.send(());
            drop(file);
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        let (prefs, err) = load(dir.path());
        assert_eq!(prefs, Prefs::default());
        assert_eq!(err.unwrap().problem, PrefsProblem::NotRegular);
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200)).is_err(),
            "the read end of the FIFO was opened"
        );
        // Release the writer.
        let reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(&path)
            .unwrap();
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        drop(reader);
        writer.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn tui_json_symlink_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);

        // To a regular JSON file: ignored, the target is untouched.
        let target = elsewhere.path().join("secret.json");
        let content = br#"{"theme": "LEAKED-NAME", "lang": "LEAKED-LANG"}"#;
        std::fs::write(&target, content).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let (prefs, err) = load(dir.path());
        assert_eq!(prefs, Prefs::default());
        assert_eq!(err.unwrap().problem, PrefsProblem::Symlink);
        assert_eq!(std::fs::read(&target).unwrap(), content);
        assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_symlink());

        // To a FIFO: returns at once, ignored.
        std::fs::remove_file(&path).unwrap();
        let fifo = elsewhere.path().join("fifo");
        mkfifo(&fifo);
        std::os::unix::fs::symlink(&fifo, &path).unwrap();
        let data_dir = dir.path().to_path_buf();
        let (prefs, err) = within_timeout(move || load(&data_dir));
        assert_eq!(prefs, Prefs::default());
        assert_eq!(err.unwrap().problem, PrefsProblem::Symlink);
    }

    /// Swap `tui.json` for what `into` makes in the window between the
    /// `lstat` pre-check and the open (the `ReadBeforeOpen` hook of
    /// `prx_sd_safefs`), then load; within the deadline.
    #[cfg(unix)]
    fn load_with_swap(into: fn(&Path)) -> (Prefs, Option<PrefsError>) {
        use prx_sd_safefs::hook::{Hook, set_hook};
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().canonicalize().unwrap();
        let path = data_dir.join(FILE_NAME);
        std::fs::write(&path, b"{}").unwrap();
        within_timeout(move || {
            let p = path.clone();
            let _guard = set_hook(move |point| {
                if point == Hook::ReadBeforeOpen {
                    std::fs::remove_file(&p)?;
                    into(&p);
                }
                Ok(())
            });
            let loaded = load(&data_dir);
            drop(dir);
            loaded
        })
    }

    /// The open itself never follows a symbolic link (the name may be
    /// swapped for a link after the `lstat`).
    #[cfg(unix)]
    #[test]
    fn tui_json_open_refuses_symlink() {
        let (prefs, err) = load_with_swap(|p| {
            let target = p.with_file_name("target.json");
            std::fs::write(&target, br#"{"theme": "LEAKED"}"#).unwrap();
            std::os::unix::fs::symlink(&target, p).unwrap();
        });
        assert_eq!(prefs, Prefs::default());
        assert_eq!(err.unwrap().problem, PrefsProblem::Symlink);
    }

    /// The open does not block on a FIFO (the name may be swapped for one
    /// after the `lstat`), and the descriptor check rejects it before any
    /// read; a directory swapped in is rejected the same way.
    #[cfg(unix)]
    #[test]
    fn tui_json_opened_fifo_is_rejected_without_blocking() {
        let (prefs, err) = load_with_swap(mkfifo);
        assert_eq!(prefs, Prefs::default());
        assert_eq!(err.unwrap().problem, PrefsProblem::NotRegular);
        let (_, err) = load_with_swap(|p| std::fs::create_dir(p).unwrap());
        assert_eq!(err.unwrap().problem, PrefsProblem::NotRegular);
    }

    /// The size is checked on the metadata, before anything is read: a
    /// sparse file of 1 GiB is refused at once, and `MAX_LEN` bytes pass the
    /// cap.
    #[test]
    fn tui_json_size_cap_checked_before_reading() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().canonicalize().unwrap();
        let path = data_dir.join(FILE_NAME);
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(1 << 30).unwrap();
        assert_eq!(load(&data_dir).1.unwrap().problem, PrefsProblem::TooLarge);
        file.set_len(MAX_LEN + 1).unwrap();
        assert_eq!(load(&data_dir).1.unwrap().problem, PrefsProblem::TooLarge);
        file.set_len(MAX_LEN).unwrap();
        // Within the cap: read, and then refused as JSON (all NUL bytes),
        // not for its size.
        assert!(matches!(load(&data_dir).1.unwrap().problem, PrefsProblem::Json { .. }));
    }
}
