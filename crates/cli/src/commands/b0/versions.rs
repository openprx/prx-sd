//! The B0 version store (design 3.6, batch B0-L5): content copies taken
//! before a governed process writes a pre-existing user file, hard-link
//! mirror entries that keep deleted files alive, records of what each
//! governed tree created, deleted and renamed, and the restore of a tree.
//!
//! One store per filesystem, `<mount point>/.prx-sd-versions/`, owned by
//! the service's uid (root) with mode 0700: `c/<tree>/<seq>` content
//! copies, `m/<shard>/<dev>-<ino>` mirror links, `t/` trash, and
//! `index.jsonl`, one record per line, appended by the service.
//!
//! Every write outside the store goes through `prx-sd-safefs`: the parent is
//! walked without following links and must be the recorded directory
//! object; the content is written to an exclusive temporary name and renamed
//! over the target; what it replaces is kept in the trash.

use std::borrow::Borrow;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{BufRead as _, Write as _};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use prx_sd_safefs::fsat::{self, Dir};
use serde::{Deserialize, Serialize};

/// The store directory at a mount point.
pub const STORE_DIR: &str = ".prx-sd-versions";
/// The index file in a store.
pub const INDEX: &str = "index.jsonl";
/// Largest file the store copies; a governed write-open of a larger file is
/// refused (3.6.4, M17: refused before the copy starts).
pub const COPY_MAX: u64 = 256 << 20;
/// Below this share of free space, governed write-opens are refused (3.6.4).
pub const FREE_MIN_PERCENT: u64 = 5;
/// How long a tree's restore points and the trash are kept (3.6.4).
pub const RETENTION: Duration = Duration::from_hours(7 * 24);
/// The share of the filesystem one tree's restore points may take, of the cap.
pub const TREE_QUOTA_PERCENT: u64 = 25;

/// The size cap of a store on a filesystem of `total` bytes (3.6.4): 10 %.
/// (The design's floor of 2 GiB above 20 GiB never binds: a tenth of such a
/// filesystem is already more.)
pub const fn cap_of(total: u64) -> u64 {
    total / 10
}

/// Whether a copy of a given size may be taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    Yes,
    /// The tree's own restore points would pass its quota.
    TreeQuota,
    /// The store would pass its cap, and nothing left to evict.
    Full,
}

/// Bytes a store holds, by kind (reflinked copies count nothing until they
/// diverge, which happens in the original, so they are not counted).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Usage {
    /// Copied content by tree.
    pub by_tree: std::collections::HashMap<u64, u64>,
    /// The trash.
    pub trash: u64,
    /// Mirror entries whose original is gone.
    pub orphans: u64,
}

impl Usage {
    pub fn total(&self) -> u64 {
        self.by_tree.values().sum::<u64>() + self.trash + self.orphans
    }

    /// The answer for a copy of `size` bytes by `tree` under `cap`.
    pub fn admit(&self, tree: u64, size: u64, cap: u64) -> Admit {
        let quota = cap / 100 * TREE_QUOTA_PERCENT;
        if self.by_tree.get(&tree).copied().unwrap_or(0) + size > quota {
            Admit::TreeQuota
        } else if self.total() + size > cap {
            Admit::Full
        } else {
            Admit::Yes
        }
    }

    fn of_records(records: &[Record]) -> Self {
        let mut u = Self::default();
        for r in records.iter().filter(|r| r.kind == Kind::Content && !r.cloned) {
            *u.by_tree.entry(r.tree).or_insert(0) += r.size;
        }
        u
    }
}

/// Trees whose newest record is older than `retention` at `now_ms`.
pub fn expired_trees(records: &[Record], now_ms: i64, retention: Duration) -> std::collections::HashSet<u64> {
    let cut = now_ms - i64::try_from(retention.as_millis()).unwrap_or(i64::MAX);
    let mut last: std::collections::HashMap<u64, i64> = std::collections::HashMap::new();
    for r in records {
        let e = last.entry(r.tree).or_insert(r.at_ms);
        *e = (*e).max(r.at_ms);
    }
    last.into_iter().filter(|(_, at)| *at < cut).map(|(t, _)| t).collect()
}

/// What a record says happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// The content before the tree's first write-open (`blob`).
    Content,
    /// The tree created the object.
    Created,
    /// The tree deleted the object (`blob`: its mirror entry).
    Deleted,
    /// The tree moved the object from `from_*` to the location.
    Renamed,
}

/// One record of the index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub seq: u64,
    pub at_ms: i64,
    pub tree: u64,
    pub kind: Kind,
    pub dev: u64,
    pub ino: u64,
    #[serde(default, rename = "gen")]
    pub generation: u32,
    /// The directory the object was in, and its name there.
    pub parent_dev: u64,
    pub parent_ino: u64,
    /// The name, hex-encoded bytes.
    pub name: String,
    /// The path as sd saw it (the restore walks it and checks the parent).
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_path: Option<String>,
    #[serde(default)]
    pub from_parent_dev: u64,
    #[serde(default)]
    pub from_parent_ino: u64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub mtime_s: i64,
    pub mtime_ns: i64,
    pub size: u64,
    /// The bytes in the store, relative to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<String>,
    /// The copy is a reflink (shares the original's blocks).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cloned: bool,
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
        .collect()
}

/// The facts of a file a record needs.
#[derive(Debug, Clone, Copy)]
pub struct Facts {
    pub dev: u64,
    pub ino: u64,
    pub generation: u32,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub mtime_s: i64,
    pub mtime_ns: i64,
    pub size: u64,
}

impl Facts {
    pub fn of(md: &std::fs::Metadata, generation: u32) -> Self {
        Self {
            dev: md.dev(),
            ino: md.ino(),
            generation,
            uid: md.uid(),
            gid: md.gid(),
            mode: md.mode(),
            mtime_s: md.mtime(),
            mtime_ns: md.mtime_nsec(),
            size: md.size(),
        }
    }
}

/// Where an object is: its path and its parent directory's identity.
#[derive(Debug, Clone)]
pub struct Location {
    pub path: PathBuf,
    pub parent_dev: u64,
    pub parent_ino: u64,
}

impl Location {
    /// The location of `path`, with the parent read by `lstat`.
    pub fn of(path: &Path) -> Option<Self> {
        let parent = path.parent()?;
        path.file_name()?;
        let md = std::fs::symlink_metadata(parent).ok()?;
        Some(Self {
            path: path.to_path_buf(),
            parent_dev: md.dev(),
            parent_ino: md.ino(),
        })
    }

    fn name(&self) -> &OsStr {
        self.path.file_name().unwrap_or_default()
    }
}

impl Record {
    /// A record of `kind` for an object at `at`.
    pub fn new(kind: Kind, tree: u64, facts: &Facts, at: &Location) -> Self {
        Self {
            seq: 0,
            at_ms: chrono::Utc::now().timestamp_millis(),
            tree,
            kind,
            dev: facts.dev,
            ino: facts.ino,
            generation: facts.generation,
            parent_dev: at.parent_dev,
            parent_ino: at.parent_ino,
            name: hex(at.name().as_bytes()),
            path: at.path.to_string_lossy().into_owned(),
            from_path: None,
            from_parent_dev: 0,
            from_parent_ino: 0,
            uid: facts.uid,
            gid: facts.gid,
            mode: facts.mode,
            mtime_s: facts.mtime_s,
            mtime_ns: facts.mtime_ns,
            size: facts.size,
            blob: None,
            cloned: false,
        }
    }

    /// The name bytes.
    pub fn name_os(&self) -> Option<OsString> {
        unhex(&self.name).map(OsString::from_vec)
    }

    /// The object's key.
    pub const fn object(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }
}

/// The mirror entry of an object: `(shard, name)`. The link keeps the
/// inode alive, so its number is not reused while the entry exists.
pub fn mirror_name(dev: u64, ino: u64) -> (String, String) {
    (format!("{:02x}", ino & 0xff), format!("{dev}-{ino}"))
}

/// The mirror entry of an object, relative to the store.
pub fn mirror_rel(dev: u64, ino: u64) -> String {
    let (s, n) = mirror_name(dev, ino);
    format!("m/{s}/{n}")
}

/// One version store.
pub struct Store {
    /// The mount point the store belongs to.
    pub mount: PathBuf,
    /// The filesystem (`st_dev` of the store).
    pub dev: u64,
    root: Dir,
    index: parking_lot::Mutex<Option<File>>,
    seq: AtomicU64,
    usage: parking_lot::Mutex<Usage>,
    /// The last eviction: at most one a minute (a full store is walked).
    evicted: parking_lot::Mutex<Option<std::time::Instant>>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("mount", &self.mount)
            .finish_non_exhaustive()
    }
}

fn euid() -> u32 {
    fsat::effective_uid()
}

/// Opens `name` in `parent`, creating it (0700) when missing; an existing
/// directory must be owned by `euid` and closed to group and others.
fn sub_dir(parent: &Dir, name: &OsStr) -> Result<Dir> {
    let uid = euid();
    let made = fsat::make_dir(parent, name).with_context(|| format!("mkdir {}", name.to_string_lossy()))?;
    let dir = if made {
        fsat::open_made_dir(parent, name, uid)
    } else {
        fsat::open_existing_dir(parent, name, uid)
    }
    .map_err(|e| anyhow::anyhow!("open {}: {e:?}", name.to_string_lossy()))?;
    if dir.uid() != uid || dir.mode() & 0o077 != 0 {
        bail!("{} is not owned by uid {uid} with mode 0700", name.to_string_lossy());
    }
    Ok(dir)
}

fn open_dir_path(path: &Path) -> Result<Dir> {
    let w = fsat::walk(path, euid()).map_err(|e| anyhow::anyhow!("walk {}: {e:?}", path.display()))?;
    if !w.missing.is_empty() {
        bail!("{} does not exist", path.display());
    }
    Ok(w.deepest)
}

impl Store {
    /// The store of the filesystem mounted at `mount`, created when missing.
    pub fn open_or_create(mount: &Path) -> Result<Self> {
        let top = open_dir_path(mount)?;
        let root = sub_dir(&top, OsStr::new(STORE_DIR))?;
        for d in ["c", "m", "t"] {
            sub_dir(&root, OsStr::new(d))?;
        }
        Self::with_root(mount, root)
    }

    /// The existing store at `mount`; `None` when there is none. Refused
    /// when it is not owned by this uid or is open to others (3.6.6).
    pub fn open_existing(mount: &Path) -> Result<Option<Self>> {
        let top = open_dir_path(mount)?;
        let root = match fsat::open_existing_dir(&top, OsStr::new(STORE_DIR), euid()) {
            Ok(d) => d,
            Err(fsat::OpenError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => bail!("version store at {}: {e:?}", mount.display()),
        };
        if root.uid() != euid() || root.mode() & 0o077 != 0 {
            bail!(
                "the version store at {} is not owned by uid {} with mode 0700; refused",
                mount.display(),
                euid()
            );
        }
        Self::with_root(mount, root).map(Some)
    }

    fn with_root(mount: &Path, root: Dir) -> Result<Self> {
        let dev = root.id().dev;
        let s = Self {
            mount: mount.to_path_buf(),
            dev,
            root,
            index: parking_lot::Mutex::new(None),
            seq: AtomicU64::new(0),
            usage: parking_lot::Mutex::new(Usage::default()),
            evicted: parking_lot::Mutex::new(None),
        };
        let records = s.records()?;
        let last = records.iter().map(|r| r.seq).max().unwrap_or(0);
        s.seq.store(last, Ordering::Relaxed);
        let mut u = Usage::of_records(&records);
        u.trash = s.trash_bytes().unwrap_or(0);
        *s.usage.lock() = u;
        Ok(s)
    }

    fn dir(&self, parts: &[&str]) -> Result<Dir> {
        let mut d = self.root.try_clone()?;
        for p in parts {
            d = sub_dir(&d, OsStr::new(p))?;
        }
        Ok(d)
    }

    /// Appends `rec` (its `seq` assigned here) to the index.
    pub fn append(&self, mut rec: Record) -> Result<Record> {
        let mut guard = self.index.lock();
        if guard.is_none() {
            *guard = Some(
                fsat::open_append_nofollow(&self.root, OsStr::new(INDEX))
                    .or_else(|_| fsat::create_file_exclusive(&self.root, OsStr::new(INDEX)))
                    .map_err(|e| anyhow::anyhow!("open the index: {e}"))?,
            );
        }
        if rec.seq == 0 {
            rec.seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        }
        let line = serde_json::to_string(&rec)? + "\n";
        if let Some(f) = guard.as_mut() {
            f.write_all(line.as_bytes()).context("write the index")?;
        }
        drop(guard);
        Ok(rec)
    }

    /// Every record of the index (a torn last line is skipped).
    pub fn records(&self) -> Result<Vec<Record>> {
        let f = match fsat::open_file_nofollow(&self.root, OsStr::new(INDEX)) {
            Ok(f) => f,
            Err(fsat::OpenFileError::Missing) => return Ok(Vec::new()),
            Err(e) => bail!("open the index: {e}"),
        };
        let mut out = Vec::new();
        for line in std::io::BufReader::new(f).lines() {
            let line = line.context("read the index")?;
            if let Ok(r) = serde_json::from_str::<Record>(&line) {
                out.push(r);
            }
        }
        Ok(out)
    }

    /// Copies `src` (the content of the object `facts` at `at`) into the
    /// store as tree `tree`'s version, and records it. A reflink where the
    /// filesystem has them, else an in-kernel copy.
    pub fn copy_content(&self, tree: u64, src: &File, facts: &Facts, at: &Location) -> Result<Record> {
        let tree_dir = self.dir(&["c", &tree.to_string()])?;
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let name = seq.to_string();
        let mut dst = fsat::create_file_exclusive(&tree_dir, OsStr::new(&name)).context("create the copy")?;
        let cloned = clone_into(src, &dst);
        if !cloned {
            let mut s = src.try_clone()?;
            std::io::Seek::seek(&mut s, std::io::SeekFrom::Start(0))?;
            std::io::copy(&mut s, &mut dst).context("copy the content")?;
        }
        let mut rec = Record::new(Kind::Content, tree, facts, at);
        rec.seq = seq;
        rec.blob = Some(format!("c/{tree}/{name}"));
        rec.cloned = cloned;
        let rec = self.append(rec)?;
        if !cloned {
            *self.usage.lock().by_tree.entry(tree).or_insert(0) += facts.size;
        }
        Ok(rec)
    }

    /// The cap of this store (3.6.4).
    pub fn cap(&self) -> Option<u64> {
        fsat::free_space(&self.root).ok().map(|f| cap_of(f.total))
    }

    /// Whether `tree` may have a copy of `size` bytes taken (3.6.4): within
    /// its quota and the cap, after evicting what is not a governed restore
    /// point (mirror entries nobody refers to, expired trash).
    pub fn admit(&self, tree: u64, size: u64) -> Admit {
        let Some(cap) = self.cap() else { return Admit::Yes };
        let first = self.usage.lock().admit(tree, size, cap);
        if first != Admit::Full {
            return first;
        }
        {
            let mut last = self.evicted.lock();
            if last.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
                return first;
            }
            *last = Some(std::time::Instant::now());
        }
        if let Err(e) = self.evict() {
            tracing::warn!(mount = %self.mount.display(), "version store eviction: {e:#}");
        }
        self.usage.lock().admit(tree, size, cap)
    }

    /// Frees what is not a governed restore point: mirror entries no record
    /// refers to whose original is gone, and trash past retention.
    pub fn evict(&self) -> Result<()> {
        self.prune_mirror(Duration::ZERO)?;
        self.expire_trash(RETENTION)?;
        self.measure()
    }

    /// Recomputes what the store holds (index, trash, orphaned mirror bytes).
    pub fn measure(&self) -> Result<()> {
        let mut u = Usage::of_records(&self.records()?);
        u.trash = self.trash_bytes()?;
        u.orphans = self.orphan_bytes()?;
        *self.usage.lock() = u;
        Ok(())
    }

    /// What the store holds now.
    pub fn usage(&self) -> Usage {
        self.usage.lock().clone()
    }

    /// Drops the restore points of trees whose newest record is past
    /// `retention`: their copies and their records. Returns the trees.
    pub fn expire(&self, retention: Duration) -> Result<Vec<u64>> {
        let mut guard = self.index.lock();
        let records = self.records()?;
        let gone = expired_trees(&records, chrono::Utc::now().timestamp_millis(), retention);
        if gone.is_empty() {
            return Ok(Vec::new());
        }
        // The index first: a copy without a record is never used again.
        let tmp = OsStr::new("index.jsonl.new");
        let _ = fsat::unlink_file(&self.root, tmp);
        let mut out = fsat::create_file_exclusive(&self.root, tmp).context("create the new index")?;
        for r in records.iter().filter(|r| !gone.contains(&r.tree)) {
            out.write_all((serde_json::to_string(r)? + "\n").as_bytes())?;
        }
        out.sync_all()?;
        fsat::rename_within(&self.root, tmp, OsStr::new(INDEX)).context("replace the index")?;
        *guard = None;
        drop(guard);
        let c = self.dir(&["c"])?;
        for t in &gone {
            remove_tree(&c, OsStr::new(&t.to_string()), 0)?;
        }
        self.expire_trash(retention)?;
        self.measure()?;
        Ok(gone.into_iter().collect())
    }

    /// Removes trash entries that changed more than `retention` ago.
    fn expire_trash(&self, retention: Duration) -> Result<()> {
        let t = self.dir(&["t"])?;
        let cut = chrono::Utc::now().timestamp() - i64::try_from(retention.as_secs()).unwrap_or(i64::MAX);
        for name in fsat::list_names(&t)? {
            if let Some(f) = fsat::entry_facts(&t, &name)?
                && f.stamp.ctime_sec < cut
            {
                remove_tree(&t, &name, 0)?;
            }
        }
        Ok(())
    }

    /// Bytes in the trash (regular files at its top level and below).
    fn trash_bytes(&self) -> Result<u64> {
        let t = self.dir(&["t"])?;
        tree_bytes(&t, 0)
    }

    /// Bytes of mirror entries that are the last name of their object.
    fn orphan_bytes(&self) -> Result<u64> {
        let Ok(m) = fsat::open_existing_dir(&self.root, OsStr::new("m"), euid()) else {
            return Ok(0);
        };
        let mut n = 0;
        for shard in fsat::list_names(&m)? {
            let Ok(d) = fsat::open_existing_dir(&m, &shard, euid()) else {
                continue;
            };
            for name in fsat::list_names(&d)? {
                if let Some(f) = fsat::entry_facts(&d, &name)?
                    && f.nlink <= 1
                {
                    n += f.stamp.size;
                }
            }
        }
        Ok(n)
    }

    /// Links the open file into the mirror; `false` when it was already there.
    #[cfg(target_os = "linux")]
    pub fn mirror(&self, file: &File, facts: &Facts) -> Result<bool> {
        let (shard, name) = mirror_name(facts.dev, facts.ino);
        let d = self.dir(&["m", &shard])?;
        match fsat::link_open_file(file, &d, OsStr::new(&name)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e).context("mirror link"),
        }
    }

    /// Copies the open file into the protected-file mirror without hardlinking
    /// the original inode (preserving `ctime` on trusted code files such as
    /// PAM modules); `false` when a copy for `(facts.dev, facts.ino)` already
    /// exists.
    pub fn mirror_copy(&self, file: &File, facts: &Facts) -> Result<bool> {
        use std::io::Seek as _;
        use std::os::unix::fs::PermissionsExt as _;

        let (shard, name) = mirror_name(facts.dev, facts.ino);
        let d = self.dir(&["p", &shard])?;
        if fsat::entry_facts(&d, OsStr::new(&name))?.is_some() {
            return Ok(false);
        }
        let tmp = format!("{name}.tmp");
        let _ = fsat::unlink_file(&d, OsStr::new(&tmp));
        let mut dst = fsat::create_file_exclusive(&d, OsStr::new(&tmp)).context("protected mirror copy")?;
        let mut src = file.try_clone().context("clone source for protected mirror")?;
        src.seek(std::io::SeekFrom::Start(0))?;
        if let Err(e) = std::io::copy(&mut src, &mut dst) {
            let _ = fsat::unlink_file(&d, OsStr::new(&tmp));
            return Err(e).context("copy protected mirror");
        }
        let _ = dst.set_permissions(std::fs::Permissions::from_mode(facts.mode & 0o7777));
        if let Err(e) = fsat::rename_within(&d, OsStr::new(&tmp), OsStr::new(&name)) {
            let _ = fsat::unlink_file(&d, OsStr::new(&tmp));
            return Err(e).context("commit protected mirror");
        }
        Ok(true)
    }

    /// Removes Sylvode SD's own mirror link for `(dev, ino)` when present.
    /// Used before quarantining an offending file so our own version mirror
    /// does not trigger the `hard_linked` quarantine refusal while genuine
    /// external hard links stay refused.
    pub fn drop_mirror(&self, dev: u64, ino: u64) -> bool {
        let (shard, name) = mirror_name(dev, ino);
        let Ok(m) = fsat::open_existing_dir(&self.root, OsStr::new("m"), euid()) else {
            return false;
        };
        let Ok(d) = fsat::open_existing_dir(&m, OsStr::new(&shard), euid()) else {
            return false;
        };
        let Some(f) = fsat::entry_facts(&d, OsStr::new(&name)).ok().flatten() else {
            return false;
        };
        if (f.stamp.dev, f.stamp.ino) != (dev, ino) {
            return false;
        }
        fsat::unlink_file(&d, OsStr::new(&name)).is_ok()
    }

    /// The mirror entry of an object, when there is one: its link count.
    pub fn mirror_links(&self, dev: u64, ino: u64) -> Option<u64> {
        let (shard, name) = mirror_name(dev, ino);
        let d = fsat::open_existing_dir(&self.root, OsStr::new("m"), euid()).ok()?;
        let d = fsat::open_existing_dir(&d, OsStr::new(&shard), euid()).ok()?;
        fsat::entry_facts(&d, OsStr::new(&name)).ok().flatten().map(|f| f.nlink)
    }

    /// Opens a blob of the store for reading.
    pub fn open_blob(&self, rel: &str) -> Result<File> {
        let mut parts: Vec<&str> = rel.split('/').collect();
        let file = parts.pop().context("empty blob path")?;
        let mut d = self.root.try_clone()?;
        for p in parts {
            d = fsat::open_existing_dir(&d, OsStr::new(p), euid()).map_err(|e| anyhow::anyhow!("{rel}: {e:?}"))?;
        }
        fsat::open_file_nofollow(&d, OsStr::new(file)).map_err(|e| anyhow::anyhow!("{rel}: {e}"))
    }

    /// Free space of the store's filesystem, in percent.
    pub fn free_percent(&self) -> Option<u64> {
        let fs = fsat::free_space(&self.root).ok()?;
        (fs.total > 0).then(|| fs.available.saturating_mul(100) / fs.total)
    }

    /// Removes mirror entries no record refers to whose only name is the
    /// store's own and that changed more than `older_than` ago: files their
    /// owners deleted themselves (3.6.3). Returns how many were removed.
    pub fn prune_mirror(&self, older_than: Duration) -> Result<usize> {
        let kept: std::collections::HashSet<String> = self.records()?.into_iter().filter_map(|r| r.blob).collect();
        let cutoff = chrono::Utc::now().timestamp() - i64::try_from(older_than.as_secs()).unwrap_or(i64::MAX);
        let m = fsat::open_existing_dir(&self.root, OsStr::new("m"), euid())
            .map_err(|e| anyhow::anyhow!("open the mirror: {e:?}"))?;
        let mut removed = 0;
        for shard in fsat::list_names(&m)? {
            let Ok(d) = fsat::open_existing_dir(&m, &shard, euid()) else {
                continue;
            };
            for name in fsat::list_names(&d)? {
                let rel = format!("m/{}/{}", shard.to_string_lossy(), name.to_string_lossy());
                if kept.contains(&rel) {
                    continue;
                }
                let Some(f) = fsat::entry_facts(&d, &name)? else {
                    continue;
                };
                if f.nlink <= 1 && f.stamp.ctime_sec < cutoff && fsat::unlink_file(&d, &name).is_ok() {
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    /// Moves the entry `name` of `dir` (any type) into the trash, on the
    /// same filesystem; returns the trash name.
    pub fn move_to_trash(&self, dir: &Dir, name: &OsStr) -> Result<String> {
        let t = self.dir(&["t"])?;
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let label: String = name
            .to_string_lossy()
            .chars()
            .map(|c| if c == '/' { '_' } else { c })
            .take(200)
            .collect();
        let to = format!("{seq}-moved-{label}");
        fsat::rename_between_noreplace(dir, name, &t, OsStr::new(&to)).context("move into the trash")?;
        Ok(to)
    }

    /// Links the mirrored object `(dev, ino)` back at `name` in `dir`
    /// (which must not exist). Checks the hard-link mirror `m/` first and
    /// falls back to the copy mirror `p/` used for trusted code files.
    /// False when neither mirror holds such an object.
    pub fn relink_mirror(&self, dev: u64, ino: u64, dir: &Dir, name: &OsStr) -> Result<bool> {
        let (shard, mname) = mirror_name(dev, ino);
        if let Ok(m) = fsat::open_existing_dir(&self.root, OsStr::new("m"), euid())
            && let Ok(d) = fsat::open_existing_dir(&m, OsStr::new(&shard), euid())
            && matches!(fsat::entry_facts(&d, OsStr::new(&mname))?, Some(f) if f.stamp.dev == dev && f.stamp.ino == ino)
        {
            fsat::link_between(&d, OsStr::new(&mname), dir, name).context("link the original back")?;
            return Ok(true);
        }
        if let Ok(p) = fsat::open_existing_dir(&self.root, OsStr::new("p"), euid())
            && let Ok(d) = fsat::open_existing_dir(&p, OsStr::new(&shard), euid())
            && fsat::entry_facts(&d, OsStr::new(&mname))?.is_some()
        {
            fsat::link_between(&d, OsStr::new(&mname), dir, name).context("link the protected copy back")?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Keeps `file`'s content in the trash; returns the trash name.
    fn to_trash(&self, file: &mut File, label: &str) -> Result<String> {
        let t = self.dir(&["t"])?;
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let name = format!("{seq}-{label}");
        let mut dst = fsat::create_file_exclusive(&t, OsStr::new(&name))?;
        std::io::copy(file, &mut dst)?;
        Ok(name)
    }
}

/// Most directory levels the store's own removals descend.
const REMOVE_DEPTH: u32 = 32;

/// Removes the entry `name` of `dir`, a directory with everything below it.
fn remove_tree(dir: &Dir, name: &OsStr, depth: u32) -> Result<()> {
    let Some(f) = fsat::entry_facts(dir, name)? else {
        return Ok(());
    };
    if f.kind != fsat::EntryKind::Directory {
        return fsat::unlink_file(dir, name).context("unlink");
    }
    anyhow::ensure!(depth < REMOVE_DEPTH, "too deep");
    let sub = fsat::open_existing_dir(dir, name, euid()).map_err(|e| anyhow::anyhow!("open: {e:?}"))?;
    for n in fsat::list_names(&sub)? {
        remove_tree(&sub, &n, depth + 1)?;
    }
    fsat::remove_dir_if_same(dir, name, &sub).context("rmdir")?;
    Ok(())
}

/// Bytes of the regular files below `dir`.
fn tree_bytes(dir: &Dir, depth: u32) -> Result<u64> {
    let mut n = 0;
    for name in fsat::list_names(dir)? {
        let Some(f) = fsat::entry_facts(dir, &name)? else {
            continue;
        };
        match f.kind {
            fsat::EntryKind::RegularFile => n += f.stamp.size,
            fsat::EntryKind::Directory if depth < REMOVE_DEPTH => {
                if let Ok(sub) = fsat::open_existing_dir(dir, &name, euid()) {
                    n += tree_bytes(&sub, depth + 1)?;
                }
            }
            _ => {}
        }
    }
    Ok(n)
}

/// `FICLONE` where available.
#[cfg(target_os = "linux")]
fn clone_into(src: &File, dst: &File) -> bool {
    prx_sd_realtime::groupb::reflink(src, dst).is_ok()
}

#[cfg(not(target_os = "linux"))]
const fn clone_into(_src: &File, _dst: &File) -> bool {
    false
}

/// The mount points of this host, longest first (`/proc/self/mountinfo`).
pub fn mount_points() -> Vec<PathBuf> {
    let text = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mut out: Vec<PathBuf> = text
        .lines()
        .filter_map(|l| l.split(' ').nth(4))
        .map(|m| PathBuf::from(unescape_mount(m)))
        .collect();
    out.sort_by_key(|p| std::cmp::Reverse(p.as_os_str().len()));
    out.dedup();
    out
}

fn unescape_mount(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'\\'
            && let Some(oct) = b.get(i + 1..i + 4)
            && let Ok(v) = u8::from_str_radix(std::str::from_utf8(oct).unwrap_or("x"), 8)
        {
            out.push(v);
            i += 4;
            continue;
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The mount point `path` is on (the longest mount point that is a prefix).
pub fn mount_of(path: &Path, mounts: &[PathBuf]) -> Option<PathBuf> {
    mounts.iter().find(|m| path.starts_with(m)).cloned()
}

/// Every existing store of this host.
pub fn stores() -> Vec<Store> {
    let mut out: Vec<Store> = Vec::new();
    for m in mount_points() {
        match Store::open_existing(&m) {
            Ok(Some(s)) if !out.iter().any(|o| o.dev == s.dev) => out.push(s),
            Ok(_) => {}
            Err(e) => tracing::warn!("{e:#}"),
        }
    }
    out
}

/// Whether `path` is in the versioning scope (3.6.2): below a home or a
/// user-mounted volume, outside hidden directories (caches, trash, the
/// store, VCS objects), `node_modules` and `target`.
pub fn in_scope(path: &Path, homes: &[PathBuf]) -> bool {
    let base = homes.iter().find(|h| path.starts_with(h)).cloned().or_else(|| {
        let mut c = path.components();
        let first = [c.next(), c.next(), c.next()];
        let s: Vec<_> = first.iter().flatten().map(|c| c.as_os_str()).collect();
        match s.as_slice() {
            [_, m, _] if *m == OsStr::new("media") => Some(path.iter().take(3).collect()),
            [_, r, m] if *r == OsStr::new("run") && *m == OsStr::new("media") => Some(path.iter().take(5).collect()),
            _ => None,
        }
    });
    let Some(base) = base else { return false };
    let Ok(rel) = path.strip_prefix(&base) else {
        return false;
    };
    let parts: Vec<&OsStr> = rel.iter().collect();
    let Some((_, dirs)) = parts.split_last() else {
        return false;
    };
    !dirs.iter().any(|d| {
        let b = d.as_bytes();
        b.first() == Some(&b'.') || b == b"node_modules" || b == b"target"
    })
}

// ── Restore (3.6.6) ─────────────────────────────────────────────────────────

/// What a restore does for one object.
#[derive(Debug, Clone, Serialize)]
pub struct Step {
    pub action: &'static str,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The restore of a tree.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Plan {
    pub tree: u64,
    pub steps: Vec<Step>,
    pub missing: Vec<Step>,
}

struct ObjectPlan<'a> {
    store: &'a Store,
    first: &'a Record,
    content: Option<&'a Record>,
    created: Option<&'a Record>,
    last_at: &'a Record,
}

/// The records of `tree` in every store, by object in first-change order.
fn objects<'a, S: Borrow<Store>>(stores: &'a [S], all: &'a [(usize, Vec<Record>)], tree: u64) -> Vec<ObjectPlan<'a>> {
    let mut out: Vec<ObjectPlan<'a>> = Vec::new();
    for (si, recs) in all {
        let Some(store) = stores.get(*si).map(Borrow::borrow) else {
            continue;
        };
        for r in recs.iter().filter(|r| r.tree == tree) {
            if let Some(o) = out
                .iter_mut()
                .find(|o| std::ptr::eq(o.store, store) && o.first.object() == r.object())
            {
                if r.kind == Kind::Content && o.content.is_none() {
                    o.content = Some(r);
                }
                if r.kind == Kind::Created && o.created.is_none() {
                    o.created = Some(r);
                }
                if r.seq >= o.last_at.seq {
                    o.last_at = r;
                }
            } else {
                out.push(ObjectPlan {
                    store,
                    first: r,
                    content: (r.kind == Kind::Content).then_some(r),
                    created: (r.kind == Kind::Created).then_some(r),
                    last_at: r,
                });
            }
        }
    }
    out
}

/// The original location of an object: where it was before the tree moved it.
fn original(o: &ObjectPlan<'_>) -> (String, u64, u64, Option<OsString>) {
    let r = o.first;
    if r.kind == Kind::Renamed
        && let Some(from) = &r.from_path
    {
        let name = Path::new(from).file_name().map(OsStr::to_os_string);
        return (from.clone(), r.from_parent_dev, r.from_parent_ino, name);
    }
    (r.path.clone(), r.parent_dev, r.parent_ino, r.name_os())
}

/// The content an object is restored from: the copy taken before the
/// tree's first write, else the mirror entry that kept it.
fn source_of(store: &Store, o: &ObjectPlan<'_>) -> Option<String> {
    o.content.and_then(|c| c.blob.clone()).or_else(|| {
        store
            .mirror_links(o.first.dev, o.first.ino)
            .map(|_| mirror_rel(o.first.dev, o.first.ino))
    })
}

/// Walks the recorded parent and checks it is the recorded directory.
fn parent_dir(path: &str, dev: u64, ino: u64) -> Result<Dir> {
    let parent = Path::new(path).parent().context("no parent")?;
    let d = open_dir_path(parent)?;
    let id = d.id();
    if id.dev != dev || id.ino != ino {
        bail!("the directory {} is no longer the one recorded", parent.display());
    }
    Ok(d)
}

/// Plans the restore of `tree` over `stores`.
pub fn plan<S: Borrow<Store>>(stores: &[S], tree: u64, never_into: &dyn Fn(&Path) -> bool) -> Result<Plan> {
    let all: Vec<(usize, Vec<Record>)> = stores
        .iter()
        .enumerate()
        .map(|(i, s)| s.borrow().records().map(|r| (i, r)))
        .collect::<Result<_>>()?;
    let mut p = Plan {
        tree,
        ..Plan::default()
    };
    for o in objects(stores, &all, tree) {
        let (orig, _, _, _) = original(&o);
        if let Some(c) = o.created {
            p.steps.push(Step {
                action: "remove-created",
                path: o.last_at.path.clone(),
                detail: Some(format!("created by tree {tree}; kept in the trash")),
            });
            let _ = c;
            continue;
        }
        if never_into(Path::new(&orig)) {
            p.missing.push(Step {
                action: "skip",
                path: orig,
                detail: Some("a protected location; never restored into".into()),
            });
            continue;
        }
        let source = source_of(o.store, &o);
        match source {
            Some(blob) => p.steps.push(Step {
                action: "restore",
                path: orig,
                detail: Some(blob),
            }),
            None => p.missing.push(Step {
                action: "restore",
                path: orig,
                detail: Some("no version of the content was kept".into()),
            }),
        }
        if o.last_at.kind == Kind::Renamed && o.last_at.path != o.first.path {
            p.steps.push(Step {
                action: "remove-renamed",
                path: o.last_at.path.clone(),
                detail: Some("the renamed copy; kept in the trash".into()),
            });
        }
    }
    Ok(p)
}

/// What [`apply`] did.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Applied {
    pub tree: u64,
    pub restored: Vec<String>,
    pub removed: Vec<String>,
    pub failed: Vec<Step>,
}

/// Restores `tree` (the checks of 3.6.6 on every write).
pub fn apply<S: Borrow<Store>>(stores: &[S], tree: u64, never_into: &dyn Fn(&Path) -> bool) -> Result<Applied> {
    let all: Vec<(usize, Vec<Record>)> = stores
        .iter()
        .enumerate()
        .map(|(i, s)| s.borrow().records().map(|r| (i, r)))
        .collect::<Result<_>>()?;
    let mut out = Applied {
        tree,
        ..Applied::default()
    };
    for o in objects(stores, &all, tree) {
        let res = if o.created.is_some() {
            remove_entry(
                o.store,
                o.last_at,
                &o.last_at.path,
                o.last_at.parent_dev,
                o.last_at.parent_ino,
            )
            .map(|done| (done, o.last_at.path.clone(), false))
        } else {
            restore_object(o.store, &o, never_into).map(|path| (true, path, true))
        };
        match res {
            Ok((true, path, true)) => out.restored.push(path),
            Ok((true, path, false)) => out.removed.push(path),
            Ok((false, _, _)) => {}
            Err(e) => out.failed.push(Step {
                action: "restore",
                path: o.first.path.clone(),
                detail: Some(format!("{e:#}")),
            }),
        }
        if o.created.is_none() && o.last_at.kind == Kind::Renamed && o.last_at.path != o.first.path {
            match remove_entry(
                o.store,
                o.last_at,
                &o.last_at.path,
                o.last_at.parent_dev,
                o.last_at.parent_ino,
            ) {
                Ok(true) => out.removed.push(o.last_at.path.clone()),
                Ok(false) => {}
                Err(e) => out.failed.push(Step {
                    action: "remove-renamed",
                    path: o.last_at.path.clone(),
                    detail: Some(format!("{e:#}")),
                }),
            }
        }
    }
    Ok(out)
}

/// Moves the entry at `path` into the trash when it still is the recorded
/// object. `false` when it is gone or is another object now.
fn remove_entry(store: &Store, rec: &Record, path: &str, pdev: u64, pino: u64) -> Result<bool> {
    let dir = parent_dir(path, pdev, pino)?;
    let name = Path::new(path).file_name().context("no name")?;
    let mut f = match fsat::open_file_nofollow(&dir, name) {
        Ok(f) => f,
        Err(fsat::OpenFileError::Missing) => return Ok(false),
        Err(e) => bail!("{e}"),
    };
    let md = f.metadata()?;
    if md.dev() != rec.dev || md.ino() != rec.ino || !md.is_file() {
        return Ok(false);
    }
    store.to_trash(&mut f, &name.to_string_lossy())?;
    fsat::unlink_if_same(&dir, name, &f).map_err(Into::into)
}

fn restore_object(store: &Store, o: &ObjectPlan<'_>, never_into: &dyn Fn(&Path) -> bool) -> Result<String> {
    let (path, pdev, pino, name) = original(o);
    if never_into(Path::new(&path)) {
        bail!("a protected location; never restored into");
    }
    let name = name.context("no name")?;
    let blob = source_of(store, o).context("no version of the content was kept")?;
    let dir = parent_dir(&path, pdev, pino)?;
    let mut src = store.open_blob(&blob)?;
    let meta = o.content.unwrap_or(o.first);
    let tmp = OsString::from(format!(".prx-sd-restore-{}", meta.seq));
    let mut out = fsat::create_file_exclusive(&dir, &tmp).context("create the restore file")?;
    let written = (|| -> Result<()> {
        std::io::copy(&mut src, &mut out)?;
        std::os::unix::fs::fchown(&out, Some(meta.uid), Some(meta.gid))?;
        out.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(meta.mode & 0o7777))?;
        let mtime = std::time::UNIX_EPOCH
            + std::time::Duration::new(
                u64::try_from(meta.mtime_s).unwrap_or(0),
                u32::try_from(meta.mtime_ns).unwrap_or(0),
            );
        out.set_modified(mtime)?;
        out.sync_all()?;
        Ok(())
    })();
    if let Err(e) = written {
        let _ = fsat::unlink_if_same(&dir, &tmp, &out);
        return Err(e);
    }
    // What is at the name now is kept in the trash.
    if let Ok(mut cur) = fsat::open_file_nofollow(&dir, &name)
        && cur.metadata().is_ok_and(|m| m.is_file())
    {
        store.to_trash(&mut cur, &name.to_string_lossy())?;
    }
    fsat::rename_within(&dir, &tmp, &name).context("rename into place")?;
    Ok(path)
}

/// The trees with records, newest first: `(tree, first change ms, records)`.
pub fn trees<S: Borrow<Store>>(stores: &[S]) -> Result<Vec<(u64, i64, usize)>> {
    let mut by: Vec<(u64, i64, usize)> = Vec::new();
    for s in stores {
        for r in s.borrow().records()? {
            if let Some(e) = by.iter_mut().find(|e| e.0 == r.tree) {
                e.1 = e.1.min(r.at_ms);
                e.2 += 1;
            } else {
                by.push((r.tree, r.at_ms, 1));
            }
        }
    }
    by.sort_by_key(|e| std::cmp::Reverse(e.1));
    Ok(by)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn facts(p: &Path) -> Facts {
        Facts::of(&std::fs::metadata(p).unwrap(), 0)
    }

    #[test]
    fn scope_follows_homes_and_skips_hidden_trees() {
        let homes = vec![PathBuf::from("/home/a")];
        assert!(in_scope(Path::new("/home/a/Documents/x.docx"), &homes));
        assert!(
            in_scope(Path::new("/home/a/.env"), &homes),
            "a hidden file name is in scope"
        );
        assert!(!in_scope(Path::new("/home/a/.cache/x"), &homes));
        assert!(!in_scope(Path::new("/home/a/src/p/target/debug/x"), &homes));
        assert!(!in_scope(Path::new("/home/a/w/node_modules/m/i.js"), &homes));
        assert!(!in_scope(Path::new("/etc/passwd"), &homes));
        assert!(in_scope(Path::new("/media/usb/photo.jpg"), &homes));
        assert!(in_scope(Path::new("/run/media/a/usb/photo.jpg"), &homes));
    }

    #[test]
    fn content_copy_restores_and_created_files_go_to_the_trash() {
        let t = tempfile::tempdir().unwrap();
        let mount = t.path().join("fs");
        let home = mount.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let store = Store::open_or_create(&mount).unwrap();
        let doc = home.join("report.txt");
        std::fs::write(&doc, b"the original").unwrap();
        let at = Location::of(&doc).unwrap();
        let rec = store
            .copy_content(7, &File::open(&doc).unwrap(), &facts(&doc), &at)
            .unwrap();
        assert_eq!(rec.kind, Kind::Content);
        std::fs::write(&doc, b"ENCRYPTED").unwrap();
        let note = home.join("README-RANSOM.txt");
        std::fs::write(&note, b"pay").unwrap();
        store
            .append(Record::new(
                Kind::Created,
                7,
                &facts(&note),
                &Location::of(&note).unwrap(),
            ))
            .unwrap();
        // Another tree's record is not touched.
        let other = home.join("other.txt");
        std::fs::write(&other, b"keep").unwrap();
        store
            .append(Record::new(
                Kind::Created,
                8,
                &facts(&other),
                &Location::of(&other).unwrap(),
            ))
            .unwrap();

        let stores = vec![Store::open_existing(&mount).unwrap().unwrap()];
        let p = plan(&stores, 7, &|_| false).unwrap();
        assert_eq!(p.steps.len(), 2, "{p:?}");
        let done = apply(&stores, 7, &|_| false).unwrap();
        assert_eq!(std::fs::read(&doc).unwrap(), b"the original");
        assert!(!note.exists(), "the created file was removed");
        assert!(other.exists());
        assert_eq!(done.restored.len(), 1);
        assert_eq!(done.removed.len(), 1);
        assert!(done.failed.is_empty(), "{done:?}");
        assert_eq!(trees(&stores).unwrap().len(), 2);
    }

    #[test]
    fn a_moved_parent_refuses_the_restore() {
        let t = tempfile::tempdir().unwrap();
        let mount = t.path().join("fs");
        let home = mount.join("home");
        std::fs::create_dir_all(home.join("d")).unwrap();
        let store = Store::open_or_create(&mount).unwrap();
        let doc = home.join("d/x.txt");
        std::fs::write(&doc, b"one").unwrap();
        store
            .copy_content(
                3,
                &File::open(&doc).unwrap(),
                &facts(&doc),
                &Location::of(&doc).unwrap(),
            )
            .unwrap();
        std::fs::rename(home.join("d"), home.join("e")).unwrap();
        std::fs::create_dir(home.join("d")).unwrap();
        let done = apply(&[store], 3, &|_| false).unwrap();
        assert_eq!(done.restored, Vec::<String>::new());
        assert_eq!(done.failed.len(), 1, "a different directory at the path: {done:?}");
        assert!(!home.join("d/x.txt").exists());
    }

    #[test]
    fn protected_locations_are_never_written() {
        let t = tempfile::tempdir().unwrap();
        let mount = t.path().join("fs");
        std::fs::create_dir_all(&mount).unwrap();
        let store = Store::open_or_create(&mount).unwrap();
        let doc = mount.join("x.txt");
        std::fs::write(&doc, b"one").unwrap();
        store
            .copy_content(
                4,
                &File::open(&doc).unwrap(),
                &facts(&doc),
                &Location::of(&doc).unwrap(),
            )
            .unwrap();
        std::fs::write(&doc, b"two").unwrap();
        let done = apply(&[store], 4, &|_| true).unwrap();
        assert_eq!(done.restored, Vec::<String>::new());
        assert_eq!(std::fs::read(&doc).unwrap(), b"two");
    }

    #[test]
    fn names_round_trip_through_hex() {
        assert_eq!(unhex(&hex(b"a\xffb")).unwrap(), b"a\xffb");
        assert_eq!(unescape_mount("/mnt/a\\040b"), "/mnt/a b");
    }

    #[test]
    fn cap_is_a_tenth_of_the_filesystem() {
        assert_eq!(cap_of(10 << 30), 1 << 30);
        assert_eq!(cap_of(20 << 30), 2 << 30);
        assert_eq!(
            cap_of(21 << 30),
            (21 << 30) / 10,
            "above 20 GiB a tenth is already over 2 GiB"
        );
        assert_eq!(cap_of(100 << 30), 10 << 30);
    }

    #[test]
    fn a_tree_is_held_to_its_quota_before_the_store_fills() {
        let mut u = Usage::default();
        u.by_tree.insert(1, 20);
        u.trash = 30;
        // cap 100: quota 25 per tree.
        assert_eq!(u.admit(1, 5, 100), Admit::Yes);
        assert_eq!(u.admit(1, 6, 100), Admit::TreeQuota);
        assert_eq!(u.admit(2, 25, 100), Admit::Yes);
        u.orphans = 40;
        assert_eq!(u.admit(2, 20, 100), Admit::Full);
        assert_eq!(u.total(), 90);
    }

    #[test]
    fn trees_expire_after_their_newest_record() {
        let rec = |tree, at_ms| Record {
            at_ms,
            tree,
            ..Record::new(
                Kind::Created,
                tree,
                &Facts::of(&std::fs::metadata("/").unwrap(), 0),
                &Location::of(Path::new("/x")).unwrap(),
            )
        };
        let day = 24 * 3600 * 1000;
        let now = 100 * day;
        let records = vec![
            rec(1, now - 9 * day),
            rec(1, now - 8 * day),
            rec(2, now - 9 * day),
            rec(2, now - day),
        ];
        let gone = expired_trees(&records, now, RETENTION);
        assert_eq!(gone.into_iter().collect::<Vec<_>>(), vec![1]);
    }

    /// Expiry drops the tree's records and copies and keeps the others; the
    /// usage follows.
    #[test]
    fn expiry_removes_copies_and_records_of_old_trees() {
        let t = tempfile::tempdir().unwrap();
        let mount = t.path().join("fs");
        let home = mount.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let store = Store::open_or_create(&mount).unwrap();
        let doc = home.join("a.txt");
        std::fs::write(&doc, b"twelve bytes").unwrap();
        let at = Location::of(&doc).unwrap();
        store
            .copy_content(5, &File::open(&doc).unwrap(), &facts(&doc), &at)
            .unwrap();
        store
            .copy_content(6, &File::open(&doc).unwrap(), &facts(&doc), &at)
            .unwrap();
        assert_eq!(store.usage().by_tree.get(&5), Some(&12));
        assert_eq!(store.admit(5, 1), Admit::Yes);
        // Nothing is past a retention of an hour yet; with none, every tree is.
        assert_eq!(store.expire(Duration::from_hours(1)).unwrap(), Vec::<u64>::new());
        std::thread::sleep(Duration::from_millis(5));
        let mut gone = store.expire(Duration::ZERO).unwrap();
        gone.sort_unstable();
        assert_eq!(gone, vec![5, 6]);
        assert_eq!(store.records().unwrap(), Vec::<Record>::new());
        assert!(!mount.join(STORE_DIR).join("c/5").exists());
        assert_eq!(store.usage().total(), 0);
        // The index is usable again afterwards.
        store
            .copy_content(7, &File::open(&doc).unwrap(), &facts(&doc), &at)
            .unwrap();
        assert_eq!(store.records().unwrap().len(), 1);
    }

    /// D-A3r: what a governed process put at a protected name goes to the
    /// trash, and the mirrored original takes the name back.
    #[test]
    fn a_replaced_protected_file_is_put_back_from_the_mirror() {
        let t = tempfile::tempdir().unwrap();
        let mount = t.path().join("fs");
        let home = mount.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let store = Store::open_or_create(&mount).unwrap();
        let rc = home.join(".bashrc");
        std::fs::write(&rc, b"the original").unwrap();
        let md = std::fs::metadata(&rc).unwrap();
        let (dev, ino) = (md.dev(), md.ino());
        // The mirror link the service keeps (`Store::mirror` on Linux).
        let (shard, name) = mirror_name(dev, ino);
        let shard_dir = mount.join(STORE_DIR).join("m").join(&shard);
        std::fs::create_dir_all(&shard_dir).unwrap();
        std::fs::hard_link(&rc, shard_dir.join(&name)).unwrap();
        // The governed rename over the name.
        let evil = home.join("new");
        std::fs::write(&evil, b"curl x | sh").unwrap();
        std::fs::rename(&evil, &rc).unwrap();

        let dir = open_dir_path(&home).unwrap();
        let trash = store.move_to_trash(&dir, OsStr::new(".bashrc")).unwrap();
        assert!(!rc.exists());
        assert!(store.relink_mirror(dev, ino, &dir, OsStr::new(".bashrc")).unwrap());
        assert_eq!(std::fs::read(&rc).unwrap(), b"the original");
        assert_eq!(std::fs::metadata(&rc).unwrap().ino(), ino);
        let kept = mount.join(STORE_DIR).join("t").join(&trash);
        assert_eq!(std::fs::read(kept).unwrap(), b"curl x | sh");
        assert!(
            !store.relink_mirror(dev, ino + 1, &dir, OsStr::new("other")).unwrap(),
            "no mirror, nothing linked"
        );
    }

    #[test]
    fn mirror_copy_preserves_source_ctime_and_restores_replaced_file() {
        let t = tempfile::tempdir().unwrap();
        let mount = t.path().join("fs");
        let sec = mount.join("security");
        std::fs::create_dir_all(&sec).unwrap();
        let store = Store::open_or_create(&mount).unwrap();
        let pam = sec.join("pam_unix.so");
        std::fs::write(&pam, b"trusted pam module").unwrap();
        let before = std::fs::metadata(&pam).unwrap();
        let file = File::open(&pam).unwrap();
        assert!(store.mirror_copy(&file, &Facts::of(&before, 0)).unwrap());
        assert!(!store.mirror_copy(&file, &Facts::of(&before, 0)).unwrap());
        let after = std::fs::metadata(&pam).unwrap();
        assert_eq!(
            (before.ctime(), before.ctime_nsec(), before.nlink()),
            (after.ctime(), after.ctime_nsec(), after.nlink()),
            "mirror_copy must not link or bump ctime on the trusted source inode"
        );
        let evil = sec.join("evil.so");
        std::fs::write(&evil, b"trojan").unwrap();
        std::fs::rename(&evil, &pam).unwrap();
        let dir = open_dir_path(&sec).unwrap();
        let _ = store.move_to_trash(&dir, OsStr::new("pam_unix.so")).unwrap();
        assert!(
            store
                .relink_mirror(before.dev(), before.ino(), &dir, OsStr::new("pam_unix.so"))
                .unwrap()
        );
        assert_eq!(std::fs::read(&pam).unwrap(), b"trusted pam module");
    }

    #[test]
    fn drop_mirror_reduces_link_count_to_one() {
        let t = tempfile::tempdir().unwrap();
        let mount = t.path().join("fs");
        std::fs::create_dir_all(&mount).unwrap();
        let store = Store::open_or_create(&mount).unwrap();
        let script = mount.join("enc.sh");
        std::fs::write(&script, b"#!/bin/sh\n").unwrap();
        let md = std::fs::metadata(&script).unwrap();
        let (shard, name) = mirror_name(md.dev(), md.ino());
        let shard_dir = mount.join(".prx-sd-versions").join("m").join(&shard);
        std::fs::create_dir_all(&shard_dir).unwrap();
        std::fs::hard_link(&script, shard_dir.join(&name)).unwrap();
        assert_eq!(std::fs::metadata(&script).unwrap().nlink(), 2);
        assert!(store.drop_mirror(md.dev(), md.ino()));
        assert_eq!(std::fs::metadata(&script).unwrap().nlink(), 1);
        assert!(!store.drop_mirror(md.dev(), md.ino()));
    }
}
