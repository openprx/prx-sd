//! Package trust (design 1.1 `package-verified`, TR-11, TR-12; P010 T2
//! absorbed): installed-package databases of dpkg, rpm, pacman and apk, the
//! signed-repository origin of each package, the files each owns with their
//! database digests, and verification of downloaded archives into `pkgfile`.
//!
//! No signature primitive is added here. A package has a signed-repository
//! origin when the manager's own verified records say so:
//!
//! - apt: the installed (name, version, architecture) appears in a
//!   `Packages` index whose SHA-256 is listed in an `InRelease` file in
//!   apt's lists directory (apt moves an index there only after `gpgv`
//!   accepted it); neither file was written by a governed process;
//! - rpm: the header signature's key id is a `gpg-pubkey` of the rpm
//!   keyring, and the rpm database was not written by a governed process;
//! - pacman: `%VALIDATION%` of the local database records `pgp`;
//! - apk: the installed database records no signature, so apk packages do
//!   not reach `package-verified` (open point of B0-L1).

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::bounded::{BoundedStr, Sha256};
use crate::index::{Digests, IndexError};
use crate::key::{FsTable, ObjKey};
use crate::objsets::ObjectSets;
use crate::provenance::{Origin, PkgManager, Provenance, Signer, TrustClass, TrustReason};
use crate::records::{DbWriter, FileDigest, PkgFileRecord, PkgRecord, PkgScriptRecord, ScriptKind};
use crate::store::TrustStore;

/// Largest file read whole for ELF inspection; larger files are hashed in a
/// stream and get no linkage-derived identity bits.
pub const INSPECT_MAX: u64 = 64 << 20;

/// One installed package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledPackage {
    pub manager: PkgManager,
    pub name: String,
    pub version: String,
    pub arch: String,
    pub signed_origin: bool,
    /// The database file this package's file list came from (dpkg
    /// `md5sums`), checked against `gov_written`.
    pub record_file: Option<PathBuf>,
    pub files: Vec<(PathBuf, Option<FileDigest>)>,
    pub scripts: Vec<(PathBuf, ScriptKind)>,
}

// ---- apt ------------------------------------------------------------------

/// The signed apt indices found in the lists directory.
#[derive(Debug, Clone, Default)]
pub struct AptIndex {
    /// (name, version, architecture) to the archive's SHA-256 and the
    /// `InRelease` file that covers it.
    pub packages: HashMap<(String, String, String), (Option<Sha256>, String)>,
    /// Archive SHA-256 to (name, version, architecture).
    pub by_sha: HashMap<Sha256, (String, String, String)>,
}

/// Paragraphs of a Debian control file (`status`, `Packages`).
fn paragraphs(text: &str) -> Vec<HashMap<String, String>> {
    let mut out = Vec::new();
    let mut cur: HashMap<String, String> = HashMap::new();
    let mut last: Option<String> = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            last = None;
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(key) = &last
                && let Some(v) = cur.get_mut(key)
            {
                v.push('\n');
                v.push_str(line.trim());
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            cur.insert(k.trim().to_owned(), v.trim().to_owned());
            last = Some(k.trim().to_owned());
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// The signed body of a clear-signed `InRelease` (dash-escaping removed).
fn clearsigned_body(text: &str) -> Option<String> {
    let start = text.find("-----BEGIN PGP SIGNED MESSAGE-----")?;
    let after = text.get(start..)?;
    let body_start = after.find("\n\n")? + 2;
    let body = after.get(body_start..)?;
    let end = body.find("\n-----BEGIN PGP SIGNATURE-----")?;
    let signed = body.get(..end)?;
    Some(
        signed
            .lines()
            .map(|l| l.strip_prefix("- ").unwrap_or(l))
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// `SHA256:` entries of a release file: path to (sha256, size).
fn release_sha256(body: &str) -> HashMap<String, (Sha256, u64)> {
    let mut out = HashMap::new();
    let mut in_section = false;
    for line in body.lines() {
        if !line.starts_with(' ') {
            in_section = line.trim_end() == "SHA256:";
            continue;
        }
        if !in_section {
            continue;
        }
        let mut parts = line.split_whitespace();
        if let (Some(hash), Some(size), Some(path)) = (parts.next(), parts.next(), parts.next())
            && let (Some(sha), Ok(size)) = (Sha256::from_hex(hash), size.parse::<u64>())
        {
            out.insert(path.to_owned(), (sha, size));
        }
    }
    out
}

fn read_index_file(path: &Path, expected: (Sha256, u64)) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    if bytes.len() as u64 != expected.1 || Sha256::digest(&bytes) != expected.0 {
        return None;
    }
    if path.extension().is_some_and(|e| e == "gz") {
        let mut out = String::new();
        flate2::read::GzDecoder::new(bytes.as_slice())
            .read_to_string(&mut out)
            .ok()?;
        return Some(out);
    }
    String::from_utf8(bytes).ok()
}

/// Loads the signed apt indices from `lists` (normally
/// `/var/lib/apt/lists`). `gov_written` names files a governed process
/// wrote; they are ignored.
pub fn load_apt_index(lists: &Path, gov_written: &dyn Fn(&Path) -> bool) -> AptIndex {
    let mut index = AptIndex::default();
    let Ok(entries) = std::fs::read_dir(lists) else {
        return index;
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    for name in names.iter().filter(|n| n.ends_with("_InRelease")) {
        let release_path = lists.join(name);
        if gov_written(&release_path) {
            continue;
        }
        let Some(body) = std::fs::read_to_string(&release_path)
            .ok()
            .and_then(|t| clearsigned_body(&t))
        else {
            continue;
        };
        let prefix = name.trim_end_matches("InRelease");
        for (path, expected) in release_sha256(&body) {
            let is_packages = path.ends_with("/Packages") || path.ends_with("/Packages.gz");
            if !is_packages {
                continue;
            }
            let list_path = lists.join(format!("{prefix}{}", path.replace('/', "_")));
            if !list_path.is_file() || gov_written(&list_path) {
                continue;
            }
            let Some(text) = read_index_file(&list_path, expected) else {
                continue;
            };
            for para in paragraphs(&text) {
                let (Some(name), Some(version), Some(arch)) =
                    (para.get("Package"), para.get("Version"), para.get("Architecture"))
                else {
                    continue;
                };
                let sha = para.get("SHA256").and_then(|s| Sha256::from_hex(s));
                let key = (name.clone(), version.clone(), arch.clone());
                if let Some(sha) = sha {
                    index.by_sha.insert(sha, key.clone());
                }
                index.packages.insert(key, (sha, name.clone()));
            }
        }
    }
    index
}

// ---- dpkg -----------------------------------------------------------------

fn md5_hex(s: &str) -> Option<[u8; 16]> {
    let bytes = s.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (dst, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let text = std::str::from_utf8(pair).ok()?;
        *dst = u8::from_str_radix(text, 16).ok()?;
    }
    Some(out)
}

/// Installed dpkg packages under `root` (`var/lib/dpkg`), with their
/// signed origin from `apt`.
pub fn dpkg_packages(root: &Path, apt: &AptIndex) -> Vec<InstalledPackage> {
    let dpkg = root.join("var/lib/dpkg");
    let Ok(status) = std::fs::read_to_string(dpkg.join("status")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for para in paragraphs(&status) {
        let (Some(name), Some(version), Some(arch), Some(state)) = (
            para.get("Package"),
            para.get("Version"),
            para.get("Architecture"),
            para.get("Status"),
        ) else {
            continue;
        };
        if !state.ends_with(" installed") {
            continue;
        }
        let info = dpkg.join("info");
        let candidates = [format!("{name}:{arch}"), name.clone()];
        let Some(stem) = candidates.iter().find(|s| info.join(format!("{s}.md5sums")).is_file()) else {
            continue;
        };
        let md5sums = info.join(format!("{stem}.md5sums"));
        let mut files = Vec::new();
        if let Ok(text) = std::fs::read_to_string(&md5sums) {
            for line in text.lines() {
                if let Some((hash, path)) = line.split_once("  ") {
                    files.push((PathBuf::from("/").join(path), md5_hex(hash).map(FileDigest::Md5)));
                }
            }
        }
        let scripts = ["preinst", "postinst", "prerm", "postrm", "config"]
            .iter()
            .map(|k| (info.join(format!("{stem}.{k}")), ScriptKind::Maintainer))
            .chain(std::iter::once((
                info.join(format!("{stem}.triggers")),
                ScriptKind::Trigger,
            )))
            .filter(|(p, _)| p.is_file())
            .collect();
        let key = (name.clone(), version.clone(), arch.clone());
        out.push(InstalledPackage {
            manager: PkgManager::Dpkg,
            name: name.clone(),
            version: version.clone(),
            arch: arch.clone(),
            signed_origin: apt.packages.contains_key(&key),
            record_file: Some(md5sums),
            files,
            scripts,
        });
    }
    out
}

// ---- rpm ------------------------------------------------------------------

/// The query format [`rpm_packages_from_query`] parses: one line per file.
pub const RPM_QUERY_FORMAT: &str = "[%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{SIGPGP:pgpsig}\\t%{RSAHEADER:pgpsig}\\t%{FILEDIGESTALGO}\\t%{FILENAMES}\\t%{FILEDIGESTS}\\n]";

/// The last 8 hex digits of the key id in an rpm `pgpsig` rendering
/// (`RSA/SHA256, <date>, Key ID 199e2f91fd431d51`).
fn rpm_key_id(sig: &str) -> Option<String> {
    let id = sig.rsplit("Key ID ").next().filter(|_| sig.contains("Key ID "))?;
    let id = id.trim().to_ascii_lowercase();
    (id.len() >= 8 && id.chars().all(|c| c.is_ascii_hexdigit()))
        .then(|| id.get(id.len() - 8..).unwrap_or_default().to_owned())
}

/// Packages from the output of `rpm -qa --qf RPM_QUERY_FORMAT`, with the
/// short key ids of the rpm keyring (`gpg-pubkey` versions).
pub fn rpm_packages_from_query(output: &str, keyring: &HashSet<String>) -> Vec<InstalledPackage> {
    let mut by_pkg: HashMap<(String, String, String), InstalledPackage> = HashMap::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        let [name, version, arch, sigpgp, rsaheader, algo, path, digest] = fields.as_slice() else {
            continue;
        };
        if *name == "gpg-pubkey" {
            continue;
        }
        let signed = [sigpgp, rsaheader]
            .iter()
            .filter_map(|s| rpm_key_id(s))
            .any(|id| keyring.contains(&id));
        let digest = match *algo {
            "8" => Sha256::from_hex(digest).map(FileDigest::Sha256),
            "1" => md5_hex(digest).map(FileDigest::Md5),
            _ => None,
        };
        let key = ((*name).to_owned(), (*version).to_owned(), (*arch).to_owned());
        let entry = by_pkg.entry(key).or_insert_with(|| InstalledPackage {
            manager: PkgManager::Rpm,
            name: (*name).to_owned(),
            version: (*version).to_owned(),
            arch: (*arch).to_owned(),
            signed_origin: signed,
            record_file: None,
            files: Vec::new(),
            scripts: Vec::new(),
        });
        if digest.is_some() || !path.is_empty() {
            entry.files.push((PathBuf::from(path), digest));
        }
    }
    let mut out: Vec<_> = by_pkg.into_values().collect();
    out.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    out
}

/// Runs the system `rpm` for the installed packages and the keyring; empty
/// when rpm is absent.
pub fn rpm_packages_system() -> Vec<InstalledPackage> {
    let run = |args: &[&str]| -> Option<String> {
        let out = std::process::Command::new("rpm").args(args).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let keyring: HashSet<String> = run(&["-q", "gpg-pubkey", "--qf", "%{VERSION}\\n"])
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_ascii_lowercase())
        .filter(|l| !l.is_empty())
        .collect();
    run(&["-qa", "--qf", RPM_QUERY_FORMAT]).map_or_else(Vec::new, |q| rpm_packages_from_query(&q, &keyring))
}

// ---- pacman ---------------------------------------------------------------

/// Decodes the octal escapes of an mtree path (`\040`).
fn mtree_unescape(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'\\'
            && let Some(oct) = s.get(i + 1..i + 4)
            && let Ok(v) = u8::from_str_radix(oct, 8)
        {
            out.push(v);
            i += 4;
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Installed pacman packages under `root` (`var/lib/pacman/local`).
pub fn pacman_packages(root: &Path) -> Vec<InstalledPackage> {
    let local = root.join("var/lib/pacman/local");
    let Ok(entries) = std::fs::read_dir(&local) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    dirs.sort();
    let mut out = Vec::new();
    for dir in dirs {
        let Ok(desc) = std::fs::read_to_string(dir.join("desc")) else {
            continue;
        };
        let mut fields: HashMap<String, Vec<String>> = HashMap::new();
        let mut cur: Option<String> = None;
        for line in desc.lines() {
            if line.starts_with('%') && line.ends_with('%') && line.len() > 2 {
                cur = Some(line.trim_matches('%').to_owned());
            } else if !line.is_empty()
                && let Some(k) = &cur
            {
                fields.entry(k.clone()).or_default().push(line.to_owned());
            }
        }
        let first = |k: &str| fields.get(k).and_then(|v| v.first()).cloned();
        let (Some(name), Some(version)) = (first("NAME"), first("VERSION")) else {
            continue;
        };
        let signed = fields.get("VALIDATION").is_some_and(|v| v.iter().any(|x| x == "pgp"));
        let mut files = Vec::new();
        if let Ok(gz) = std::fs::read(dir.join("mtree")) {
            let mut text = String::new();
            if flate2::read::GzDecoder::new(gz.as_slice())
                .read_to_string(&mut text)
                .is_ok()
            {
                for line in text.lines() {
                    if !line.starts_with("./") || (line.contains("type=") && !line.contains("type=file")) {
                        continue;
                    }
                    let mut parts = line.split(' ');
                    let Some(raw) = parts.next() else { continue };
                    let path = mtree_unescape(raw.trim_start_matches('.'));
                    if path.starts_with("/.") {
                        continue;
                    }
                    let digest = parts
                        .find_map(|p| p.strip_prefix("sha256digest="))
                        .and_then(Sha256::from_hex)
                        .map(FileDigest::Sha256);
                    files.push((PathBuf::from(path), digest));
                }
            }
        }
        let install = dir.join("install");
        let scripts = if install.is_file() {
            vec![(install, ScriptKind::Maintainer)]
        } else {
            Vec::new()
        };
        out.push(InstalledPackage {
            manager: PkgManager::Pacman,
            name,
            version,
            arch: first("ARCH").unwrap_or_default(),
            signed_origin: signed,
            record_file: None,
            files,
            scripts,
        });
    }
    out
}

// ---- apk ------------------------------------------------------------------

/// Installed apk packages under `root` (`lib/apk/db/installed`). No apk
/// package has a signed origin the indexer can establish.
pub fn apk_packages(root: &Path) -> Vec<InstalledPackage> {
    let Ok(text) = std::fs::read_to_string(root.join("lib/apk/db/installed")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for block in text.split("\n\n") {
        let mut pkg = InstalledPackage {
            manager: PkgManager::Apk,
            name: String::new(),
            version: String::new(),
            arch: String::new(),
            signed_origin: false,
            record_file: None,
            files: Vec::new(),
            scripts: Vec::new(),
        };
        let mut dir = String::new();
        for line in block.lines() {
            let Some((tag, value)) = line.split_once(':') else {
                continue;
            };
            match tag {
                "P" => value.clone_into(&mut pkg.name),
                "V" => value.clone_into(&mut pkg.version),
                "A" => value.clone_into(&mut pkg.arch),
                "F" => value.clone_into(&mut dir),
                "R" => pkg.files.push((PathBuf::from("/").join(&dir).join(value), None)),
                _ => {}
            }
        }
        if !pkg.name.is_empty() {
            out.push(pkg);
        }
    }
    out
}

// ---- indexing -------------------------------------------------------------

/// What a file is and its digests (one read).
#[derive(Debug, Clone)]
pub struct Inspection {
    pub digests: Digests,
    pub needed: Vec<String>,
    pub elf: bool,
    pub script: bool,
}

/// Reads `file` once: digests, ELF `DT_NEEDED` (files up to
/// [`INSPECT_MAX`]), script marker.
pub fn inspect(file: &File) -> std::io::Result<Inspection> {
    let len = file.metadata()?.len();
    if len > INSPECT_MAX {
        let mut head = [0u8; 4];
        let mut f = file;
        let n = f.read(&mut head)?;
        let elf = n == 4 && head == *b"\x7fELF";
        let script = head.starts_with(b"#!");
        let digests = crate::index::hash_file(file)?;
        return Ok(Inspection {
            digests,
            needed: Vec::new(),
            elf,
            script,
        });
    }
    let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    let mut f = file;
    std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(0))?;
    f.read_to_end(&mut buf)?;
    let digests = crate::index::digests_of(&buf);
    let elf = buf.starts_with(b"\x7fELF");
    let needed = if elf {
        goblin::elf::Elf::parse(&buf)
            .map(|e| e.libraries.iter().map(|s| (*s).to_owned()).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    Ok(Inspection {
        digests,
        needed,
        elf,
        script: buf.starts_with(b"#!"),
    })
}

/// How the indexer runs.
#[derive(Debug)]
pub enum IndexMode<'a> {
    /// The first-run baseline: packages present before sd are taken as the
    /// database records them.
    Baseline,
    /// A package-database change. A change by a governed manager marks every
    /// changed package `untrusted` (X-12); a dpkg install after the
    /// baseline needs a link to a verified archive (R3-5, F-4).
    Change {
        writer: DbWriter,
        writer_tgid: u32,
        links: &'a ArchiveLinks,
    },
}

/// Options of the indexer.
#[derive(Debug, Clone)]
pub struct IndexOptions {
    /// Where the package database's absolute paths are found (`/`).
    pub root: PathBuf,
    /// Owner a package file must have (root, 0).
    pub owner_uid: u32,
}

/// Counts of one indexing run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IndexCounts {
    pub packages: u64,
    pub files: u64,
    pub verified: u64,
}

fn under_root(root: &Path, path: &Path) -> PathBuf {
    path.strip_prefix("/")
        .map_or_else(|_| root.join(path), |rel| root.join(rel))
}

fn obj_of(table: &FsTable, path: &Path) -> Option<ObjKey> {
    File::open(path).ok().and_then(|f| table.obj_key(&f).ok())
}

/// Indexes `packages`: each owned regular file gets a `pkg` record and a
/// provenance record, `package-verified` only when the package has a signed
/// origin, its record file and the file were never written by a governed
/// process, the file is owned by `owner_uid` and not writable by group or
/// other, and its content matches the database digest.
pub fn index_packages(
    store: &TrustStore,
    table: &FsTable,
    sets: &ObjectSets,
    packages: &[InstalledPackage],
    opts: &IndexOptions,
    mode: &IndexMode<'_>,
) -> Result<IndexCounts, IndexError> {
    let now = crate::now_ms();
    let mut counts = IndexCounts::default();
    let known: HashSet<(String, String, String)> = match mode {
        IndexMode::Baseline => HashSet::new(),
        IndexMode::Change { .. } => store.package_versions()?,
    };
    for pkg in packages {
        counts.packages += 1;
        let key = (pkg.name.clone(), pkg.version.clone(), pkg.arch.clone());
        let changed = !known.contains(&key);
        let (writer, mut origin_ok) = match mode {
            IndexMode::Baseline => (DbWriter::Trusted, pkg.signed_origin),
            IndexMode::Change {
                writer,
                writer_tgid,
                links,
            } => {
                let governed = matches!(writer, DbWriter::Governed { .. });
                let linked = pkg.manager != PkgManager::Dpkg || !changed || links.linked(store, *writer_tgid, pkg)?;
                (*writer, pkg.signed_origin && !(changed && governed) && linked)
            }
        };
        if let Some(record) = &pkg.record_file
            && let Some(obj) = obj_of(table, record)
            && store.gov_written(obj)?.is_some()
        {
            origin_ok = false;
        }
        let mut provs = Vec::new();
        let mut pkgs = Vec::new();
        for (path, digest) in &pkg.files {
            let real = under_root(&opts.root, path);
            let Ok(meta) = std::fs::symlink_metadata(&real) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let Ok(file) = File::open(&real) else { continue };
            let Ok(id) = table.identity(&file) else { continue };
            let Ok(found) = inspect(&file) else { continue };
            counts.files += 1;
            let owner_ok = owner_ok(&meta, opts.owner_uid);
            let gov = store.gov_written(id.obj)?.is_some();
            let digest_ok = digest.is_some_and(|d| found.digests.matches(d));
            let verified = origin_ok && owner_ok && !gov && digest_ok;
            let mut p = Provenance::untrusted(
                Origin::PackageManager {
                    manager: pkg.manager,
                    package: BoundedStr::truncated(&pkg.name),
                    version: BoundedStr::truncated(&pkg.version),
                },
                now,
                path,
            );
            p.sha256 = Some(found.digests.sha256);
            p.signer = Signer::PackageDigest { verified };
            if verified {
                counts.verified += 1;
                p.trust = TrustClass::PackageVerified;
                p.reason = TrustReason::PackageVerified;
                p.bits = sets.identity_bits(path, &found.needed);
            } else if digest.is_some() && !digest_ok {
                p.reason = TrustReason::Modified;
            }
            provs.push((id, p));
            pkgs.push((
                id.obj,
                PkgRecord {
                    manager: pkg.manager,
                    package: BoundedStr::truncated(&pkg.name),
                    version: BoundedStr::truncated(&pkg.version),
                    arch: BoundedStr::truncated(&pkg.arch),
                    digest: *digest,
                    signed_origin: origin_ok,
                    last_writer: writer,
                },
            ));
        }
        let mut scripts = Vec::new();
        for (path, kind) in &pkg.scripts {
            if let Ok(bytes) = std::fs::read(path) {
                scripts.push((
                    Sha256::digest(&bytes),
                    PkgScriptRecord {
                        package: BoundedStr::truncated(&pkg.name),
                        signed_origin: origin_ok,
                        kind: *kind,
                        removed_since_ms: None,
                    },
                ));
            }
        }
        store.put_provenance_batch(provs)?;
        store.put_pkg_batch(pkgs)?;
        store.put_pkg_scripts(scripts)?;
    }
    Ok(counts)
}

#[cfg(unix)]
fn owner_ok(meta: &std::fs::Metadata, owner_uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.uid() == owner_uid && meta.mode() & 0o022 == 0
}

#[cfg(not(unix))]
const fn owner_ok(_meta: &std::fs::Metadata, _owner_uid: u32) -> bool {
    false
}

// ---- archives (pkgfile) ---------------------------------------------------

/// The archives each dpkg process opened, as the group B hold records them
/// (F-4): a database change by that dpkg must match one of them.
#[derive(Debug, Clone, Default)]
pub struct ArchiveLinks {
    by_tgid: HashMap<u32, Vec<ObjKey>>,
}

impl ArchiveLinks {
    /// Records that process `tgid` read-opened the `pkgfile` object `obj`.
    pub fn record_open(&mut self, tgid: u32, obj: ObjKey) {
        self.by_tgid.entry(tgid).or_default().push(obj);
    }

    /// Forgets a process that exited.
    pub fn forget(&mut self, tgid: u32) {
        self.by_tgid.remove(&tgid);
    }

    /// Whether `tgid` opened a verified archive of exactly this package.
    pub fn linked(&self, store: &TrustStore, tgid: u32, pkg: &InstalledPackage) -> Result<bool, IndexError> {
        for obj in self.by_tgid.get(&tgid).map_or(&[][..], Vec::as_slice) {
            if let Some(rec) = store.pkgfile(*obj)?
                && rec.manager == pkg.manager
                && rec.package.as_str() == pkg.name
                && rec.version.as_str() == pkg.version
                && rec.arch.as_str() == pkg.arch
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Why an archive was not added to `pkgfile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveRefusal {
    /// Open for writing (`i_writecount > 0`): verification waits.
    WriterOpen,
    IdentityChanged,
    GovWritten,
    /// In a manager's configuration or database paths.
    ManagerPath,
    /// The hash is in no signed index.
    NoMatch,
}

/// Paths where a file never becomes a `pkgfile` entry.
pub const MANAGER_PATHS: [&str; 10] = [
    "/etc/apt",
    "/var/lib/dpkg",
    "/var/lib/apt/lists",
    "/etc/yum.repos.d",
    "/etc/dnf",
    "/var/lib/rpm",
    "/usr/lib/sysimage/rpm",
    "/etc/pacman.d",
    "/var/lib/pacman",
    "/lib/apk/db",
];

/// Verifies a downloaded archive (R3-5): hashed from the open descriptor,
/// identity equal before and after, never while open for writing, never a
/// `gov_written` object; a SHA-256 found in a signed apt index adds it to
/// `pkgfile`.
pub fn verify_archive(
    store: &TrustStore,
    table: &FsTable,
    apt: &AptIndex,
    file: &File,
    path: &Path,
    writers_open: bool,
) -> Result<Result<PkgFileRecord, ArchiveRefusal>, IndexError> {
    if writers_open {
        return Ok(Err(ArchiveRefusal::WriterOpen));
    }
    if MANAGER_PATHS.iter().any(|p| path.starts_with(p)) {
        return Ok(Err(ArchiveRefusal::ManagerPath));
    }
    let before = table.identity(file)?;
    if store.gov_written(before.obj)?.is_some() {
        return Ok(Err(ArchiveRefusal::GovWritten));
    }
    let digests = crate::index::hash_file(file)?;
    let after = table.identity(file)?;
    if before != after {
        return Ok(Err(ArchiveRefusal::IdentityChanged));
    }
    let Some((name, version, arch)) = apt.by_sha.get(&digests.sha256) else {
        return Ok(Err(ArchiveRefusal::NoMatch));
    };
    let verified_by = apt
        .packages
        .get(&(name.clone(), version.clone(), arch.clone()))
        .map(|(_, r)| r.clone())
        .unwrap_or_default();
    let rec = PkgFileRecord {
        manager: PkgManager::Dpkg,
        package: BoundedStr::truncated(name),
        version: BoundedStr::truncated(version),
        arch: BoundedStr::truncated(arch),
        sha256: digests.sha256,
        verified_by: BoundedStr::truncated(&verified_by),
    };
    store.put_pkgfile(after.obj, &rec)?;
    Ok(Ok(rec))
}

#[cfg(all(test, unix))]
mod tests;
