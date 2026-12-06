//! The key ladder's error mapping and the ladder against a fake platform
//! (design 15.4a): the Windows sequence, which no CI job runs, is driven
//! here on every host.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::VecDeque;
use std::path::PathBuf;

use super::*;

fn os(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code)
}

#[cfg(unix)]
fn errno(e: rustix::io::Errno) -> io::Error {
    os(e.raw_os_error())
}

/// Every row of the error-mapping table and the Windows ladder sequence.
#[test]
fn key_ladder_classification() {
    #[cfg(unix)]
    unix_rows();
    windows_rows();
    windows_sequence();
}

#[cfg(unix)]
fn unix_rows() {
    use rustix::io::Errno;
    // Rung 1, link.
    assert_eq!(classify_link(&errno(Errno::EXIST)), Outcome::Taken);
    for e in [Errno::NOTSUP, Errno::OPNOTSUPP, Errno::PERM, Errno::NOSYS] {
        assert_eq!(classify_link(&errno(e)), Outcome::NextRung, "{e:?}");
    }
    for e in [
        Errno::ACCESS,
        Errno::ROFS,
        Errno::NOSPC,
        Errno::IO,
        Errno::DQUOT,
        Errno::INVAL,
    ] {
        assert_eq!(classify_link(&errno(e)), Outcome::Fail, "{e:?}");
    }
    // Rung 2, rename without replace.
    assert_eq!(classify_noreplace(&errno(Errno::EXIST)), Outcome::Taken);
    for e in [Errno::INVAL, Errno::NOSYS, Errno::NOTSUP, Errno::OPNOTSUPP] {
        assert_eq!(classify_noreplace(&errno(e)), Outcome::NextRung, "{e:?}");
    }
    for e in [Errno::PERM, Errno::ACCESS, Errno::ROFS, Errno::NOSPC, Errno::IO] {
        assert_eq!(classify_noreplace(&errno(e)), Outcome::Fail, "{e:?}");
    }
    // Rung 3, exclusive create.
    assert_eq!(classify_create(&errno(Errno::EXIST)), Outcome::Taken);
    for e in [Errno::ACCESS, Errno::ROFS, Errno::NOSPC, Errno::PERM] {
        assert_eq!(classify_create(&errno(e)), Outcome::Fail, "{e:?}");
    }
}

fn windows_rows() {
    for code in [183, 80] {
        assert_eq!(classify_windows_persist(&os(code)), Outcome::Taken, "{code}");
    }
    for code in [50, 1, 87] {
        assert_eq!(classify_windows_persist(&os(code)), Outcome::NextRung, "{code}");
    }
    for code in [5, 32, 112, 19] {
        assert_eq!(classify_windows_persist(&os(code)), Outcome::Fail, "{code}");
    }
    assert_eq!(
        classify_windows_persist(&io::Error::from(io::ErrorKind::AlreadyExists)),
        Outcome::Taken
    );
    assert_eq!(
        classify_create(&io::Error::from(io::ErrorKind::AlreadyExists)),
        Outcome::Taken
    );
}

/// What the fake does at rung 2.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RenameMode {
    /// `persist_noclobber`: fails with `ERROR_ALREADY_EXISTS` on a taken name.
    NoClobber,
    /// Unsupported (`ERROR_NOT_SUPPORTED`).
    Unsupported,
}

/// A Windows-like platform in memory.
struct Fake {
    path: PathBuf,
    /// The content of `.key`.
    disk: Option<Vec<u8>>,
    /// The content of the temporary key, while it exists.
    temp: Option<Vec<u8>>,
    rename: RenameMode,
    /// Planted at `.key` just before rung 2 (another process won).
    winner_before_rename: Option<Vec<u8>>,
    /// Reads that come before the disk is read.
    reads: VecDeque<KeyRead>,
    calls: Vec<&'static str>,
    slept: Duration,
}

impl Fake {
    fn new(rename: RenameMode) -> Self {
        Self {
            path: PathBuf::from("C:\\vault\\.key"),
            disk: None,
            temp: None,
            rename,
            winner_before_rename: None,
            reads: VecDeque::new(),
            calls: Vec::new(),
            slept: Duration::ZERO,
        }
    }

    /// `persist`, which replaces: the ladder must never call it.
    fn persist(&mut self) {
        self.calls.push("persist");
        self.disk = self.temp.take();
    }

    fn persist_noclobber(&mut self) -> io::Result<()> {
        self.calls.push("persist_noclobber");
        if self.disk.is_some() {
            return Err(os(183));
        }
        self.disk = self.temp.take();
        Ok(())
    }
}

#[derive(Debug)]
struct FakeHeld;

impl KeyIo for Fake {
    type Held = FakeHeld;

    fn key_path(&self) -> &Path {
        &self.path
    }

    fn link_supported(&self) -> bool {
        false
    }

    fn create_temp(&mut self, key: &[u8; KEY_LEN]) -> Result<FakeHeld> {
        self.calls.push("create_temp");
        self.temp = Some(key.to_vec());
        Ok(FakeHeld)
    }

    fn link(&mut self, _temp: &FakeHeld) -> io::Result<()> {
        panic!("rung 1 is skipped on Windows");
    }

    fn classify_link(&self, _err: &io::Error) -> Outcome {
        panic!("rung 1 is skipped on Windows");
    }

    fn rename_noreplace(&mut self, _temp: &mut FakeHeld) -> io::Result<()> {
        if let Some(w) = self.winner_before_rename.take() {
            self.disk = Some(w);
        }
        match self.rename {
            RenameMode::NoClobber => self.persist_noclobber(),
            RenameMode::Unsupported => {
                self.calls.push("persist_noclobber");
                Err(os(50))
            }
        }
    }

    fn classify_rename(&self, err: &io::Error) -> Outcome {
        classify_windows_persist(err)
    }

    fn discard_temp(&mut self, _temp: FakeHeld, _expected: bool) {
        self.calls.push("discard_temp");
        self.temp = None;
    }

    fn create_in_place(&mut self) -> io::Result<FakeHeld> {
        self.calls.push("create_in_place");
        if self.disk.is_some() {
            return Err(os(80));
        }
        self.disk = Some(Vec::new());
        Ok(FakeHeld)
    }

    fn write_placed(&mut self, _placed: &mut FakeHeld, key: &[u8; KEY_LEN]) -> io::Result<()> {
        self.disk = Some(key.to_vec());
        Ok(())
    }

    fn remove_placed(&mut self, _placed: FakeHeld) {
        self.disk = None;
    }

    fn check_placed(&mut self, _placed: &FakeHeld, key: &[u8; KEY_LEN]) -> io::Result<Option<u32>> {
        Ok((self.disk.as_deref() == Some(key.as_slice())).then_some(0))
    }

    fn sync_dir(&mut self) {}

    fn read(&mut self) -> Result<KeyRead> {
        self.calls.push("read");
        if let Some(r) = self.reads.pop_front() {
            return Ok(r);
        }
        self.disk.as_ref().map_or_else(
            || Err(anyhow::Error::new(io::Error::from(io::ErrorKind::NotFound))),
            |data| {
                Ok(KeyRead::Data {
                    data: data.clone(),
                    owner: 0,
                })
            },
        )
    }

    fn sleep(&mut self, pause: Duration) {
        self.slept += pause;
    }
}

const KEY: [u8; KEY_LEN] = [0x5a; KEY_LEN];
const WINNER: [u8; KEY_LEN] = [0xa5; KEY_LEN];

fn windows_sequence() {
    // Fresh vault: rung 1 skipped, rung 2 places the key.
    let mut f = Fake::new(RenameMode::NoClobber);
    assert_eq!(load_or_create(&mut f, KEY).unwrap().0, KEY);
    assert_eq!(f.disk.as_deref(), Some(KEY.as_slice()));
    assert!(f.temp.is_none());
    assert!(f.calls.contains(&"persist_noclobber"));
    assert!(!f.calls.contains(&"persist"), "never the replacing persist");
    assert!(!f.calls.contains(&"create_in_place"));

    // Rung 2 on a name another process took: `Taken`, the winner is kept and
    // used. A replacing rename would put KEY on disk instead.
    let mut f = Fake::new(RenameMode::NoClobber);
    f.winner_before_rename = Some(WINNER.to_vec());
    assert_eq!(load_or_create(&mut f, KEY).unwrap().0, WINNER);
    assert_eq!(f.disk.as_deref(), Some(WINNER.as_slice()));
    assert!(f.temp.is_none(), "temporary key removed");
    assert!(!f.calls.contains(&"persist"));

    // Rung 2 unsupported: rung 3 creates the key in place.
    let mut f = Fake::new(RenameMode::Unsupported);
    assert_eq!(load_or_create(&mut f, KEY).unwrap().0, KEY);
    assert_eq!(f.disk.as_deref(), Some(KEY.as_slice()));
    assert!(f.temp.is_none());
    let rename = f.calls.iter().position(|c| *c == "persist_noclobber").unwrap();
    let create = f.calls.iter().position(|c| *c == "create_in_place").unwrap();
    assert!(rename < create);

    // A sharing violation (a rung-3 writer elsewhere) is retried under K3.
    let mut f = Fake::new(RenameMode::NoClobber);
    f.disk = Some(WINNER.to_vec());
    f.reads.push_back(KeyRead::Busy(os(32)));
    f.reads.push_back(KeyRead::Busy(os(32)));
    assert_eq!(load_or_create(&mut f, KEY).unwrap().0, WINNER);
    assert_eq!(f.slept, Duration::from_millis(30));
    assert!(!f.calls.contains(&"create_temp"), "an existing key is only read");
}

#[test]
fn key_ladder_fake_demonstrates_the_replacing_persist() {
    // The fake's replacing `persist` would lose the winner: the ladder test
    // above tells the two apart.
    let mut f = Fake::new(RenameMode::NoClobber);
    f.disk = Some(WINNER.to_vec());
    f.temp = Some(KEY.to_vec());
    f.persist();
    assert_eq!(f.disk.as_deref(), Some(KEY.as_slice()));
}

#[test]
fn key_reader_rules_on_fake() {
    // K3: short, then complete.
    let mut f = Fake::new(RenameMode::NoClobber);
    f.disk = Some(KEY.to_vec());
    f.reads.push_back(KeyRead::Data {
        data: KEY[..5].to_vec(),
        owner: 0,
    });
    assert_eq!(read_key(&mut f, None).unwrap().0, KEY);
    assert_eq!(f.slept, Duration::from_millis(10));
    // K3 budget: a key that stays short fails after about 1 s of pauses,
    // with the short-key text, after 13 retries.
    let mut f = Fake::new(RenameMode::NoClobber);
    f.disk = Some(Vec::new());
    let text = format!("{:#}", read_key(&mut f, None).unwrap_err());
    assert!(text.contains("expected 32 bytes, got 0"), "{text}");
    assert_eq!(f.slept, Duration::from_millis(1050));
    assert_eq!(f.calls.iter().filter(|c| **c == "read").count(), 14);
    assert_eq!(f.disk.as_deref(), Some([].as_slice()), "never changed");
    // K4: all zero is refused at once.
    let mut f = Fake::new(RenameMode::NoClobber);
    f.disk = Some(vec![0; KEY_LEN]);
    let text = format!("{:#}", read_key(&mut f, None).unwrap_err());
    assert!(text.contains("all bytes are zero"), "{text}");
    assert!(text.contains("remove this file"), "{text}");
    assert_eq!(f.slept, Duration::ZERO);
}
