//! Fixtures shared by the unit tests: a stand-in root with package
//! databases and signed apt indices built from synthetic files. Nothing here
//! executes anything or touches the network.

// Clippy does not treat the `cfg(all(test, unix))` gate as a test context.
#![allow(clippy::unwrap_used)]

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::bounded::Sha256;
use crate::key::FsTable;
use crate::objsets::ObjectSets;
use crate::pattern::Homes;
use crate::store::TrustStore;

pub struct Fixture {
    pub _dir: tempfile::TempDir,
    pub root: PathBuf,
    pub store: TrustStore,
    pub table: FsTable,
    pub sets: ObjectSets,
    status: String,
    packages: String,
}

pub fn md5_hex(data: &[u8]) -> String {
    use md5::Digest as _;
    let digest: [u8; 16] = md5::Md5::digest(data).into();
    digest.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[cfg(unix)]
pub fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(unix)]
pub fn uid_of(path: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).unwrap().uid()
}

/// The UUID the fixture's filesystem is calibrated with.
pub const FIXTURE_UUID: [u8; 16] = [0x5d; 16];

/// The device identity the fixture's filesystem is calibrated with.
pub const FIXTURE_DEVICE: [u8; 32] = [0x5e; 32];

/// A filesystem table holding the device of `dir`, as the service's
/// calibration would bind it (runtime number 1, [`FIXTURE_UUID`]).
pub fn table_for(dir: &Path, store: &TrustStore) -> FsTable {
    use std::os::unix::fs::MetadataExt;
    let probe = dir.join(".probe");
    std::fs::write(&probe, b"probe").unwrap();
    let has_gen = crate::sys::generation(&std::fs::File::open(&probe).unwrap()).is_ok();
    let flags = if has_gen { crate::key::KERNEL_FS_HAS_GEN } else { 0 };
    let table = FsTable::new();
    table
        .bind_persistent(
            store,
            std::fs::metadata(dir).unwrap().dev(),
            crate::key::FsEntry::from_calibration(1, 0, flags, Some(FIXTURE_UUID)).with_device(FIXTURE_DEVICE),
        )
        .unwrap();
    table
}

impl Fixture {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        // The root in its resolved form (macOS: `/var` is a link to
        // `/private/var`), as the rpm guard requires of the parents of its
        // scope entries (audit R4-S3).
        let root = std::fs::canonicalize(dir.path()).unwrap().join("root");
        std::fs::create_dir_all(&root).unwrap();
        let store = TrustStore::open(&dir.path().join("trust")).unwrap();
        let table = table_for(&root, &store);
        let sets = ObjectSets::compiled(&Homes {
            homes: vec!["/root".to_owned()],
        });
        Self {
            _dir: dir,
            root,
            store,
            table,
            sets,
            status: String::new(),
            packages: String::new(),
        }
    }

    /// The uid that owns the fixture's files.
    pub fn uid(&self) -> u32 {
        uid_of(&self.root)
    }

    /// Writes `rel` under the root with mode 0755.
    pub fn file(&self, rel: &str, body: &[u8]) -> PathBuf {
        let path = self.root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, body).unwrap();
        set_mode(&path, 0o755);
        path
    }

    /// An installed dpkg package owning `files` (relative paths and bodies);
    /// `md5sums` records the digests of `recorded` instead when given.
    pub fn dpkg(&mut self, name: &str, version: &str, files: &[(&str, &[u8])], recorded: Option<&[u8]>) {
        let _ = write!(
            self.status,
            "Package: {name}\nStatus: install ok installed\nArchitecture: amd64\nVersion: {version}\nDescription: test\n multi-line\n\n"
        );
        std::fs::create_dir_all(self.root.join("var/lib/dpkg/info")).unwrap();
        std::fs::write(self.root.join("var/lib/dpkg/status"), &self.status).unwrap();
        let mut sums = String::new();
        for (rel, body) in files {
            self.file(rel, body);
            let _ = writeln!(sums, "{}  {rel}", md5_hex(recorded.unwrap_or(body)));
        }
        std::fs::write(self.root.join(format!("var/lib/dpkg/info/{name}.md5sums")), sums).unwrap();
    }

    /// Adds (name, version, archive body) to a `Packages` index covered by a
    /// clear-signed `InRelease` in the apt lists directory.
    pub fn apt_entry(&mut self, name: &str, version: &str, archive: &[u8]) {
        let _ = write!(
            self.packages,
            "Package: {name}\nVersion: {version}\nArchitecture: amd64\nFilename: pool/main/{name}.deb\nSHA256: {}\n\n",
            Sha256::digest(archive).to_hex()
        );
        let lists = self.root.join("var/lib/apt/lists");
        std::fs::create_dir_all(&lists).unwrap();
        let packages_name = "deb.example.org_debian_dists_stable_main_binary-amd64_Packages";
        std::fs::write(lists.join(packages_name), &self.packages).unwrap();
        let release = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Example\nSuite: stable\nSHA256:\n {} {} main/binary-amd64/Packages\n-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n",
            Sha256::digest(self.packages.as_bytes()).to_hex(),
            self.packages.len()
        );
        std::fs::write(lists.join("deb.example.org_debian_dists_stable_InRelease"), release).unwrap();
    }

    /// An installed pacman package; `validation` is `pgp` for a repository
    /// package and `none` for `makepkg` plus `pacman -U`.
    pub fn pacman(&self, name: &str, version: &str, validation: &str, files: &[(&str, &[u8])]) {
        let dir = self.root.join(format!("var/lib/pacman/local/{name}-{version}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("desc"),
            format!("%NAME%\n{name}\n\n%VERSION%\n{version}\n\n%ARCH%\nx86_64\n\n%VALIDATION%\n{validation}\n\n"),
        )
        .unwrap();
        let mut mtree = String::from(
            "#mtree\n/set type=file uid=0 gid=0 mode=644\n./.PKGINFO time=1 size=10 md5digest=0 sha256digest=00\n",
        );
        for (rel, body) in files {
            self.file(rel, body);
            let _ = writeln!(
                mtree,
                "./{} time=1 mode=755 size={} sha256digest={}",
                rel.replace(' ', "\\040"),
                body.len(),
                Sha256::digest(body).to_hex()
            );
        }
        let _ = writeln!(mtree, "./usr/share/{name} time=1 type=dir");
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(mtree.as_bytes()).unwrap();
        std::fs::write(dir.join("mtree"), gz.finish().unwrap()).unwrap();
    }

    pub fn open(&self, rel: &str) -> std::fs::File {
        std::fs::File::open(self.root.join(rel)).unwrap()
    }
}
