//! Package trust (design 1.1 `package-verified`, TR-11, TR-12; P010 T2
//! absorbed).
//!
//! Installed-package databases of dpkg, rpm, pacman and apk, the
//! signed-repository origin of each package, the files each owns with their
//! database digests, and verification of downloaded archives into `pkgfile`.
//!
//! No signature primitive is added here. A package has a signed-repository
//! origin when the manager's own verified records say so:
//!
//! - apt: the installed (name, version, architecture) appears in a
//!   `Packages` index whose SHA-256 is listed in an `InRelease` file in
//!   apt's lists directory (apt moves an index there only after `gpgv`
//!   accepted it), or in a `Release` with its `Release.gpg`; no file used
//!   was written by a governed process, the source is not `trusted=yes`
//!   and apt does not accept insecure repositories;
//! - rpm: rpm itself verified the signature against sd's private keyring
//!   ([`crate::rpm`]); the stored signature tags are never read as a claim;
//! - pacman: `%VALIDATION%` of the local database records `pgp`;
//! - apk: the installed database records no signature, so apk packages do
//!   not reach `package-verified` (open point of B0-L1).

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::bounded::{BoundedStr, Sha256, hex_value};
use crate::index::{Digests, IndexError};
use crate::key::{FsTable, IdentityKey, ObjKey};
use crate::objsets::ObjectSets;
use crate::provenance::{Origin, PkgManager, Provenance, Signer, TrustClass, TrustReason};
use crate::records::{DbWriter, FileDigest, PkgFileRecord, PkgRecord, PkgScriptRecord, ScriptKind};
use crate::store::TrustStore;
use crate::writegen::WriteGenSource;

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

/// Largest unpacked `Packages` index read (audit S4).
pub const INDEX_UNPACKED_MAX: u64 = 256 << 20;

fn read_index_file(path: &Path, expected: (Sha256, u64)) -> Option<String> {
    let (file, meta) = crate::fsutil::open_regular(path).ok()?;
    if meta.len() != expected.1 || meta.len() > INDEX_UNPACKED_MAX {
        return None;
    }
    let mut bytes = Vec::new();
    (&file).take(INDEX_UNPACKED_MAX).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 != expected.1 || Sha256::digest(&bytes) != expected.0 {
        return None;
    }
    if path.extension().is_some_and(|e| e == "gz") {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(bytes.as_slice())
            .take(INDEX_UNPACKED_MAX.saturating_add(1))
            .read_to_end(&mut out)
            .ok()?;
        if out.len() as u64 > INDEX_UNPACKED_MAX {
            return None;
        }
        return String::from_utf8(out).ok();
    }
    String::from_utf8(bytes).ok()
}

/// Whether an apt configuration or source option value is true: the first
/// quoted string, or else the first word (`"true";`, `yes`, `1`, `on`).
fn true_word(value: &str) -> bool {
    let value = value.trim_start();
    let word = value.strip_prefix('"').map_or_else(
        || {
            value
                .split(|c: char| c.is_whitespace() || c == ';' || c == '}')
                .next()
                .unwrap_or_default()
        },
        |rest| rest.split('"').next().unwrap_or_default(),
    );
    matches!(
        word.trim().to_ascii_lowercase().as_str(),
        "true" | "yes" | "1" | "on" | "enable"
    )
}

/// Whether apt is configured to accept unsigned repositories
/// (`Acquire::AllowInsecureRepositories` and relatives): then no list
/// establishes a signed origin (audit S4).
fn apt_allows_insecure(etc_apt: &Path) -> bool {
    const KEYS: [&str; 3] = [
        "allowinsecurerepositories",
        "allowdowngradetoinsecurerepositories",
        "allowunauthenticated",
    ];
    let mut files = vec![etc_apt.join("apt.conf")];
    if let Ok(entries) = std::fs::read_dir(etc_apt.join("apt.conf.d")) {
        files.extend(entries.filter_map(Result::ok).map(|e| e.path()));
    }
    files
        .iter()
        .filter_map(|f| std::fs::read_to_string(f).ok())
        .any(|text| {
            text.lines().any(|line| {
                let lower = line.trim().to_ascii_lowercase();
                KEYS.iter().any(|k| {
                    lower
                        .find(k)
                        .and_then(|at| lower.get(at + k.len()..))
                        .is_some_and(true_word)
                })
            })
        })
}

/// The characters apt's `URItoFileName` quotes as `%xx` (apt-pkg
/// `strutl.cc`).
const APT_QUOTED: &str = "\\|{}[]<>\"^~_=!@#$%^&*";

/// apt's file-name form of a URI (`URItoFileName`, B0-L1 audit R2-S3):
/// the scheme (`scheme:`) is dropped, then the `//` and the credentials of
/// an authority when there is one, so `file:/srv/repo`, `copy:/srv/repo`
/// and `file:///srv/repo` all give `_srv_repo`; the rest is quoted like
/// apt (`%xx` in lower case) and `/` becomes `_`.
fn uri_to_file_name(uri: &str) -> String {
    let rest = match uri.split_once(':') {
        Some((scheme, rest))
            if !scheme.is_empty()
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) =>
        {
            rest
        }
        _ => uri,
    };
    let joined = rest.strip_prefix("//").map_or_else(
        || rest.to_owned(),
        |authority_and_path| {
            let (authority, path) = authority_and_path
                .find('/')
                .map_or((authority_and_path, ""), |at| authority_and_path.split_at(at));
            let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
            format!("{host}{path}")
        },
    );
    let mut out = String::with_capacity(joined.len());
    for b in joined.trim_end_matches('/').bytes() {
        if b == b'/' {
            out.push('_');
        } else if b <= 0x20 || b >= 0x7f || APT_QUOTED.as_bytes().contains(&b) {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02x}");
        } else {
            out.push(char::from(b));
        }
    }
    out
}

/// The URIs of deb822 source paragraphs with `Trusted: yes`.
fn trusted_deb822(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for para in paragraphs(text) {
        let trusted = para
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("trusted") && true_word(v));
        let uris = para.iter().find(|(k, _)| k.eq_ignore_ascii_case("uris"));
        if let (true, Some((_, uris))) = (trusted, uris) {
            out.extend(uris.split_whitespace().map(uri_to_file_name));
        }
    }
    out
}

/// The URIs of one-line `deb [trusted=yes] <uri> ...` sources.
fn trusted_one_line(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let Some(rest) = line.strip_prefix("deb ").or_else(|| line.strip_prefix("deb-src ")) else {
            continue;
        };
        let rest = rest.trim_start();
        let (options, rest) = rest
            .strip_prefix('[')
            .map_or(("", rest), |r| r.split_once(']').unwrap_or((r, "")));
        let trusted = options.split_whitespace().any(|o| {
            o.split_once('=')
                .is_some_and(|(k, v)| k.eq_ignore_ascii_case("trusted") && true_word(v))
        });
        if trusted && let Some(uri) = rest.split_whitespace().next() {
            out.push(uri_to_file_name(uri));
        }
    }
    out
}

/// List-file prefixes of sources marked `[trusted=yes]` (one-line form) or
/// `Trusted: yes` (deb822 form); their lists never establish a signed
/// origin (audit S4). The prefix covers every suite of the URI.
fn trusted_yes_prefixes(etc_apt: &Path) -> Vec<String> {
    let mut files = vec![etc_apt.join("sources.list")];
    if let Ok(entries) = std::fs::read_dir(etc_apt.join("sources.list.d")) {
        files.extend(entries.filter_map(Result::ok).map(|e| e.path()));
    }
    let mut out = Vec::new();
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        if file.extension().is_some_and(|e| e == "sources") {
            out.extend(trusted_deb822(&text));
        } else {
            out.extend(trusted_one_line(&text));
        }
    }
    out
}

/// Loads the signed apt indices under `root` (`var/lib/apt/lists`, with
/// the configuration in `etc/apt`).
///
/// `gov_written` names files a governed
/// process wrote; the caller answers `true` when it cannot tell (audit M5).
/// Nothing is loaded when apt accepts insecure repositories, and the lists
/// of `trusted=yes` sources are skipped (audit S4).
pub fn load_apt_index(root: &Path, gov_written: &dyn Fn(&Path) -> bool) -> AptIndex {
    let mut index = AptIndex::default();
    let lists = root.join("var/lib/apt/lists");
    let etc_apt = root.join("etc/apt");
    if apt_allows_insecure(&etc_apt) {
        return index;
    }
    let unsigned = trusted_yes_prefixes(&etc_apt);
    let Ok(entries) = std::fs::read_dir(&lists) else {
        return index;
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    let read_capped = |path: &Path| -> Option<String> {
        let (f, _) = crate::fsutil::open_regular(path).ok()?;
        let mut text = String::new();
        (&f).take(INDEX_UNPACKED_MAX).read_to_string(&mut text).ok()?;
        Some(text)
    };
    let releases = names
        .iter()
        .filter(|n| n.ends_with("_InRelease") || n.ends_with("_Release"));
    for release_name in releases {
        if unsigned.iter().any(|p| release_name.starts_with(p.as_str())) {
            continue;
        }
        let release_path = lists.join(release_name);
        if gov_written(&release_path) {
            continue;
        }
        let inline = release_name.ends_with("_InRelease");
        let body = if inline {
            read_capped(&release_path).and_then(|t| clearsigned_body(&t))
        } else {
            // A `Release` counts only with its detached `Release.gpg`, which
            // apt verified before moving both into `lists/`; neither may be
            // governed-written (revision 6.1, 1.1 and 3.5).
            let gpg = lists.join(format!("{release_name}.gpg"));
            let signed = crate::fsutil::open_regular(&gpg).is_ok_and(|(_, m)| m.len() > 0) && !gov_written(&gpg);
            if signed { read_capped(&release_path) } else { None }
        };
        let Some(body) = body else {
            continue;
        };
        let prefix = release_name
            .strip_suffix("InRelease")
            .or_else(|| release_name.strip_suffix("Release"))
            .unwrap_or(release_name);
        for (path, expected) in release_sha256(&body) {
            let is_packages = path.ends_with("/Packages") || path.ends_with("/Packages.gz");
            if !is_packages || path.contains("..") {
                continue;
            }
            let list_path = lists.join(format!("{prefix}{}", path.replace('/', "_")));
            if gov_written(&list_path) {
                continue;
            }
            let Some(text) = read_index_file(&list_path, expected) else {
                continue;
            };
            index.add_packages(&text, release_name);
        }
    }
    index
}

impl AptIndex {
    /// Adds the paragraphs of one verified `Packages` index, covered by the
    /// release file `release_name`.
    fn add_packages(&mut self, text: &str, release_name: &str) {
        for para in paragraphs(text) {
            let (Some(name), Some(version), Some(arch)) =
                (para.get("Package"), para.get("Version"), para.get("Architecture"))
            else {
                continue;
            };
            let sha = para.get("SHA256").and_then(|s| Sha256::from_hex(s));
            let key = (name.clone(), version.clone(), arch.clone());
            if let Some(sha) = sha {
                self.by_sha.insert(sha, key.clone());
            }
            self.packages.insert(key, (sha, release_name.to_owned()));
        }
    }
}

// ---- dpkg -----------------------------------------------------------------

pub(crate) fn md5_from_hex(s: &str) -> Option<[u8; 16]> {
    let bytes = s.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (dst, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let [hi, lo] = *pair;
        *dst = (hex_value(hi)? << 4) | hex_value(lo)?;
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
                    files.push((PathBuf::from("/").join(path), md5_from_hex(hash).map(FileDigest::Md5)));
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

/// The files of one package, with the digest the package recorded for each
/// when it records one.
pub type PackageFiles = Vec<(PathBuf, Option<FileDigest>)>;

/// The manager, installed version and files of the installed package `name`.
///
/// For a grant of the whole package (`sd trust allow --package`): dpkg
/// (`md5sums`, else the `.list` file list without digests), pacman and apk;
/// `None` when no installed package has that name.
pub fn package_files(root: &Path, name: &str) -> Option<(PkgManager, String, PackageFiles)> {
    if let Some(found) = dpkg_package_files(root, name) {
        return Some(found);
    }
    pacman_packages(root)
        .into_iter()
        .chain(apk_packages(root))
        .find(|p| p.name == name)
        .map(|p| (p.manager, p.version, p.files))
}

/// The files of `rpm -q --dump`: each line is the path, then ten fields
/// (size, mtime, digest, mode, owner, group, config, doc, rdev, link), the
/// digest SHA-256 or, from old packages, MD5.
pub fn rpm_dump_files(text: &str) -> PackageFiles {
    text.lines()
        .filter_map(|line| {
            let mut tail = line.rsplitn(11, ' ');
            let fields: Vec<&str> = tail.by_ref().take(10).collect();
            let path = tail.next()?;
            if fields.len() != 10 || !path.starts_with('/') {
                return None;
            }
            let digest = fields.get(7).and_then(|d| match d.len() {
                64 => Sha256::from_hex(d).map(FileDigest::Sha256),
                32 => md5_from_hex(d).map(FileDigest::Md5),
                _ => None,
            });
            Some((PathBuf::from(path), digest))
        })
        .collect()
}

fn dpkg_package_files(root: &Path, name: &str) -> Option<(PkgManager, String, PackageFiles)> {
    let dpkg = root.join("var/lib/dpkg");
    let status = std::fs::read_to_string(dpkg.join("status")).ok()?;
    let para = paragraphs(&status).into_iter().find(|p| {
        p.get("Package").is_some_and(|n| n == name) && p.get("Status").is_some_and(|s| s.ends_with(" installed"))
    })?;
    let version = para.get("Version")?.clone();
    let arch = para.get("Architecture").cloned().unwrap_or_default();
    let info = dpkg.join("info");
    for stem in [format!("{name}:{arch}"), name.to_owned()] {
        if let Ok(text) = std::fs::read_to_string(info.join(format!("{stem}.md5sums"))) {
            let files = text
                .lines()
                .filter_map(|l| l.split_once("  "))
                .map(|(h, p)| (PathBuf::from("/").join(p), md5_from_hex(h).map(FileDigest::Md5)))
                .collect();
            return Some((PkgManager::Dpkg, version, files));
        }
        if let Ok(text) = std::fs::read_to_string(info.join(format!("{stem}.list"))) {
            let files = text
                .lines()
                .filter(|l| l.starts_with('/'))
                .map(|l| (PathBuf::from(l), None))
                .collect();
            return Some((PkgManager::Dpkg, version, files));
        }
    }
    Some((PkgManager::Dpkg, version, Vec::new()))
}

// ---- rpm ------------------------------------------------------------------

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
            record_file: Some(dir.join("desc")),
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
        goblin::elf::Elf::parse(&buf).map_or_else(
            |_| Vec::new(),
            |e| e.libraries.iter().map(|s| (*s).to_owned()).collect(),
        )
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

/// The libraries an ELF file links (`DT_NEEDED`), read from the open file
/// when it is at most `max` bytes; empty otherwise or when it does not parse.
pub fn elf_needed(file: &File, max: u64) -> Vec<String> {
    let Ok(md) = file.metadata() else {
        return Vec::new();
    };
    if md.len() > max {
        return Vec::new();
    }
    let mut buf = Vec::with_capacity(usize::try_from(md.len()).unwrap_or(0));
    let mut f = file;
    if std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(0)).is_err() || f.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    goblin::elf::Elf::parse(&buf).map_or_else(
        |_| Vec::new(),
        |e| e.libraries.iter().map(|s| (*s).to_owned()).collect(),
    )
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
    /// Write generations for the insertion protocol (TR-7, G1).
    pub write_gen: std::sync::Arc<dyn crate::writegen::WriteGenSource>,
}

/// Counts of one indexing run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IndexCounts {
    pub packages: u64,
    pub files: u64,
    pub verified: u64,
    /// Byte-compiled modules trusted through their verified source (MF-9).
    pub bytecode: u64,
}

fn under_root(root: &Path, path: &Path) -> PathBuf {
    path.strip_prefix("/")
        .map_or_else(|_| root.join(path), |rel| root.join(rel))
}

/// One owned file opened for indexing: descriptor, its metadata and
/// identity (S20 discipline, audit S2).
struct OpenedFile {
    path: PathBuf,
    digest: Option<FileDigest>,
    file: File,
    meta: std::fs::Metadata,
    id: IdentityKey,
}

fn open_owned(table: &FsTable, root: &Path, path: &Path, digest: Option<FileDigest>) -> Option<OpenedFile> {
    if crate::fsutil::has_parent_component(path) {
        return None;
    }
    let (file, meta) = crate::fsutil::open_regular(&under_root(root, path)).ok()?;
    let id = table.identity(&file).ok()?;
    Some(OpenedFile {
        path: path.to_path_buf(),
        digest,
        file,
        meta,
        id,
    })
}

/// The record file's change time, or `None` when it cannot be opened or
/// keyed, or a governed process wrote it: then the package has no signed
/// origin (audit M5). Store errors propagate.
fn record_state(store: &TrustStore, table: &FsTable, record: &Path) -> Result<Option<i64>, IndexError> {
    let Ok((file, _)) = crate::fsutil::open_regular(record) else {
        return Ok(None);
    };
    let Ok(id) = table.identity(&file) else {
        return Ok(None);
    };
    if store.gov_written(id.obj)?.is_some() {
        return Ok(None);
    }
    Ok(Some(id.ctime_ns))
}

/// Indexes `packages`.
///
/// Each owned regular file gets a `pkg` record and a provenance record,
/// `package-verified` only when the package has a signed
/// origin, its record file and the file were never written by a governed
/// process, the file is owned by `owner_uid` and not writable by group or
/// other, and its content matches the database digest.
///
/// Files are opened
/// without following links; owner, mode and identity come from the
/// descriptor, and the identity must be equal before and after hashing.
/// Afterwards the `pkg` rows of packages of these managers that are no
/// longer installed are pruned.
pub fn index_packages(
    store: &TrustStore,
    table: &FsTable,
    sets: &ObjectSets,
    packages: &[InstalledPackage],
    opts: &IndexOptions,
    mode: &IndexMode<'_>,
) -> Result<IndexCounts, IndexError> {
    const FD_BATCH: usize = 64;
    let now = crate::now_ms();
    let mut counts = IndexCounts::default();
    let known: HashSet<(String, String, String)> = match mode {
        IndexMode::Baseline => HashSet::new(),
        IndexMode::Change { .. } => store.package_versions()?,
    };
    for pkg in packages {
        counts.packages += 1;
        // The record file: unreadable, unkeyable or governed-written means
        // no signed origin (audit M5).
        let (record_ok, record_ctime) = match &pkg.record_file {
            None => (true, None),
            Some(record) => record_state(store, table, record)?.map_or((false, None), |ctime| (true, Some(ctime))),
        };
        let (writer, origin_ok) = package_origin(store, table, &opts.root, pkg, &known, mode, record_ok, record_ctime)?;
        let mut provs = Vec::new();
        let mut pkgs = Vec::new();
        let mut inserted = Vec::new();
        let mut releases = Releases::default();
        let mut sources = Vec::new();
        for (path, digest) in &pkg.files {
            let Some(f) = open_owned(table, &opts.root, path, *digest) else {
                continue;
            };
            // The write generation before the content is read (TR-7, G1);
            // a file open for writing is not verified now.
            // A failed read (the kernel's generation table is full) counts
            // as a writer: the file is recorded but not verified.
            let gen_read = crate::writegen::trust_generation(&*opts.write_gen, &f.file, f.id.obj);
            let writers =
                crate::writegen::writers_open_or_unknown(&*opts.write_gen, &f.file, f.id.obj) || gen_read.is_none();
            let gen_before = gen_read.flatten();
            // A successful read may have reserved a kernel entry; a file
            // that is not inserted trusted gives it back once the package's
            // inserts are re-checked ([`Releases`]).
            let reserved = gen_read.is_some();
            let Ok(found) = inspect(&f.file) else {
                releases.unused(reserved, f.id.obj, f.file);
                if releases.unused.len() >= FD_BATCH {
                    releases.flush_unused(&*opts.write_gen);
                }
                continue;
            };
            if table.identity(&f.file).ok() != Some(f.id) {
                // Changed while it was read: nothing is recorded for it.
                releases.unused(reserved, f.id.obj, f.file);
                if releases.unused.len() >= FD_BATCH {
                    releases.flush_unused(&*opts.write_gen);
                }
                continue;
            }
            counts.files += 1;
            let owner_ok = owner_ok(&f.meta, opts.owner_uid);
            let gov = store.gov_written(f.id.obj)?.is_some();
            let digest_ok = f.digest.is_some_and(|d| found.digests.matches(d));
            let verified = origin_ok && owner_ok && !gov && digest_ok && !writers;
            let mut p = Provenance::untrusted(
                Origin::PackageManager {
                    manager: pkg.manager,
                    package: BoundedStr::truncated(&pkg.name),
                    version: BoundedStr::truncated(&pkg.version),
                },
                now,
                &f.path,
            );
            p.sha256 = Some(found.digests.sha256);
            p.signer = Signer::PackageDigest { verified };
            if verified {
                counts.verified += 1;
                p.trust = TrustClass::PackageVerified;
                p.reason = TrustReason::PackageVerified;
                p.bits = sets.identity_bits(&f.path, &found.needed);
                p.write_gen = gen_before;
            } else if f.digest.is_some() && !digest_ok {
                p.reason = TrustReason::Modified;
            }
            if verified && f.path.extension().is_some_and(|e| e == "py") {
                sources.push((f.path.clone(), f.meta.clone()));
            }
            if verified {
                inserted.push((f.file, f.id, p.clone(), gen_before));
            } else {
                releases.unused(reserved, f.id.obj, f.file);
            }
            provs.push((f.id, p));
            pkgs.push((
                f.id.obj,
                PkgRecord {
                    manager: pkg.manager,
                    package: BoundedStr::truncated(&pkg.name),
                    version: BoundedStr::truncated(&pkg.version),
                    arch: BoundedStr::truncated(&pkg.arch),
                    digest: f.digest,
                    signed_origin: origin_ok,
                    last_writer: writer,
                    record_ctime_ns: record_ctime,
                },
            ));
            if inserted.len() >= FD_BATCH {
                store.put_provenance_batch(&provs)?;
                provs.clear();
                let batch = std::mem::take(&mut inserted);
                counts.verified =
                    counts
                        .verified
                        .saturating_sub(recheck_generations(store, &*opts.write_gen, batch, &mut releases)?);
            }
            if releases.unused.len() >= FD_BATCH {
                releases.flush_unused(&*opts.write_gen);
            }
        }
        for (py, meta) in &sources {
            for pyc in bytecode_candidates(&opts.root, py) {
                let Some(f) = open_owned(table, &opts.root, &pyc, None) else {
                    continue;
                };
                let gen_read = crate::writegen::trust_generation(&*opts.write_gen, &f.file, f.id.obj);
                let writers =
                    crate::writegen::writers_open_or_unknown(&*opts.write_gen, &f.file, f.id.obj) || gen_read.is_none();
                let reserved = gen_read.is_some();
                let ok = !writers
                    && owner_ok(&f.meta, opts.owner_uid)
                    && store.gov_written(f.id.obj)?.is_none()
                    && bytecode_matches(&f.file, meta);
                let found = if ok { inspect(&f.file).ok() } else { None };
                let Some(found) = found.filter(|_| table.identity(&f.file).ok() == Some(f.id)) else {
                    releases.unused(reserved, f.id.obj, f.file);
                    if releases.unused.len() >= FD_BATCH {
                        releases.flush_unused(&*opts.write_gen);
                    }
                    continue;
                };
                let mut p = Provenance::untrusted(
                    Origin::PackageManager {
                        manager: pkg.manager,
                        package: BoundedStr::truncated(&pkg.name),
                        version: BoundedStr::truncated(&pkg.version),
                    },
                    now,
                    &f.path,
                );
                p.sha256 = Some(found.digests.sha256);
                p.trust = TrustClass::PackageVerified;
                p.reason = TrustReason::PackageBytecode;
                p.write_gen = gen_read.flatten();
                counts.bytecode += 1;
                provs.push((f.id, p.clone()));
                inserted.push((f.file, f.id, p, gen_read.flatten()));
                if inserted.len() >= FD_BATCH {
                    store.put_provenance_batch(&provs)?;
                    provs.clear();
                    let batch = std::mem::take(&mut inserted);
                    counts.verified = counts.verified.saturating_sub(recheck_generations(
                        store,
                        &*opts.write_gen,
                        batch,
                        &mut releases,
                    )?);
                }
            }
        }
        let scripts = package_scripts(pkg, origin_ok);
        if !provs.is_empty() {
            store.put_provenance_batch(&provs)?;
        }
        counts.verified =
            counts
                .verified
                .saturating_sub(recheck_generations(store, &*opts.write_gen, inserted, &mut releases)?);
        releases.finish(&*opts.write_gen);
        store.put_pkg_batch(&pkgs)?;
        store.put_pkg_scripts(scripts)?;
    }
    let managers: HashSet<PkgManager> = packages.iter().map(|p| p.manager).collect();
    let installed: HashSet<(PkgManager, String, String, String)> = packages
        .iter()
        .map(|p| (p.manager, p.name.clone(), p.version.clone(), p.arch.clone()))
        .collect();
    store.prune_pkg(managers, installed)?;
    Ok(counts)
}

/// The writer and the signed origin of `pkg` for this run. In a change, a
/// package changed when its key is new or any stored row differs from what
/// the database now records (audit M6): a reinstall of the same version
/// rewrites the record file, a changed file list or digest shows in the
/// rows. A changed package written by a governed manager has no signed
/// origin (X-12), and a changed dpkg package needs a verified archive
/// opened by that dpkg (R3-5, F-4).
fn package_origin(
    store: &TrustStore,
    table: &FsTable,
    root: &Path,
    pkg: &InstalledPackage,
    known: &HashSet<(String, String, String)>,
    mode: &IndexMode<'_>,
    record_ok: bool,
    record_ctime: Option<i64>,
) -> Result<(DbWriter, bool), IndexError> {
    let IndexMode::Change {
        writer,
        writer_tgid,
        links,
    } = mode
    else {
        return Ok((DbWriter::Trusted, pkg.signed_origin && record_ok));
    };
    let key = (pkg.name.clone(), pkg.version.clone(), pkg.arch.clone());
    let mut changed = !known.contains(&key);
    for (path, digest) in &pkg.files {
        if changed {
            break;
        }
        let Some(f) = open_owned(table, root, path, *digest) else {
            changed = true;
            break;
        };
        changed = !store.pkg(f.id.obj)?.is_some_and(|row| {
            row.manager == pkg.manager
                && row.package.as_str() == pkg.name
                && row.version.as_str() == pkg.version
                && row.arch.as_str() == pkg.arch
                && row.digest == f.digest
                && row.record_ctime_ns == record_ctime
                && row.signed_origin
        });
    }
    let governed = matches!(writer, DbWriter::Governed { .. });
    let linked = pkg.manager != PkgManager::Dpkg || !changed || links.linked(store, *writer_tgid, pkg)?;
    Ok((
        *writer,
        pkg.signed_origin && record_ok && !(changed && governed) && linked,
    ))
}

/// The script hashes of `pkg`, read without following links.
fn package_scripts(pkg: &InstalledPackage, origin_ok: bool) -> Vec<(Sha256, PkgScriptRecord)> {
    let mut scripts = Vec::new();
    for (path, kind) in &pkg.scripts {
        let Ok((file, _)) = crate::fsutil::open_regular(path) else {
            continue;
        };
        let mut bytes = Vec::new();
        if (&file).take(INSPECT_MAX).read_to_end(&mut bytes).is_ok() {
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
    scripts
}

/// The write-generation reservations of one package batch of
/// [`index_packages`], given back after the batch's inserts are re-checked
/// (audit R4-S4). The batch is de-duplicated by object key: an object that
/// several entries name (hard links) is released once, and only when no
/// entry of it kept a trusted insert, so an unverified entry never releases
/// the reservation of a trusted insert of the same object. A reservation
/// kept that way for an object a later entry left untrusted only fills the
/// kernel's table, which fails closed. Only the indexing thread that made
/// the reservations releases them.
#[derive(Debug, Default)]
struct Releases {
    unused: HashMap<ObjKey, File>,
    kept: HashSet<ObjKey>,
}

impl Releases {
    /// An entry of `obj` that did not end trusted; `reserved` is whether
    /// its generation read succeeded (a failed read reserved nothing).
    fn unused(&mut self, reserved: bool, obj: ObjKey, file: File) {
        if reserved {
            self.unused.entry(obj).or_insert(file);
        }
    }

    /// An entry of `obj` whose trusted insert stands.
    fn kept(&mut self, obj: ObjKey) {
        self.kept.insert(obj);
    }

    /// Releases buffered unused reservations so a large package does not hold
    /// file descriptors open across batches.
    fn flush_unused(&mut self, source: &dyn crate::writegen::WriteGenSource) {
        let unused = std::mem::take(&mut self.unused);
        for (obj, file) in unused {
            if !self.kept.contains(&obj) {
                source.release_unused(&file, obj);
            }
        }
    }

    /// Releases every unused reservation of an object no entry kept.
    fn finish(mut self, source: &dyn crate::writegen::WriteGenSource) {
        self.flush_unused(source);
    }
}

/// Re-reads each generation after the insert; a moved one (or a writer that
/// has the object open) takes the trust away again (TR-7, G1). Returns how
/// many inserted entries lost their trust; their reservations go to
/// `releases`.
fn recheck_generations(
    store: &TrustStore,
    source: &dyn crate::writegen::WriteGenSource,
    inserted: Vec<(File, IdentityKey, Provenance, Option<u64>)>,
    releases: &mut Releases,
) -> Result<u64, IndexError> {
    let mut lost = 0;
    for (file, id, p, gen_before) in inserted {
        if crate::writegen::still_holds(source, &file, id.obj, gen_before) {
            releases.kept(id.obj);
        } else {
            lost += 1;
            crate::index::untrust_moved(store, id, p)?;
            releases.unused(true, id.obj, file);
        }
    }
    Ok(lost)
}

/// `<dir>/__pycache__/<stem>.*.pyc` next to the source `py` (under `root`),
/// as paths without the root.
fn bytecode_candidates(root: &Path, py: &Path) -> Vec<PathBuf> {
    let (Some(dir), Some(stem)) = (py.parent(), py.file_stem().and_then(|s| s.to_str())) else {
        return Vec::new();
    };
    let cache = dir.join("__pycache__");
    let Ok(entries) = std::fs::read_dir(under_root(root, &cache)) else {
        return Vec::new();
    };
    let prefix = format!("{stem}.");
    entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with(&prefix) && Path::new(n).extension().is_some_and(|e| e == "pyc"))
        .filter(|n| n.len() > prefix.len() + 4)
        .map(|n| cache.join(n))
        .collect()
}

/// A timestamp-based `.pyc` (PEP 552 flags 0) whose header names the
/// source's modification time and size; hash-based files are not admitted.
#[cfg(unix)]
fn bytecode_matches(pyc: &File, source: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::{FileExt as _, MetadataExt as _};
    let mut h = [0u8; 16];
    if pyc.read_exact_at(&mut h, 0).is_err() {
        return false;
    }
    let word = |i: usize| h.get(i..i + 4).and_then(|b| b.try_into().ok()).map(u32::from_le_bytes);
    // Python keeps the low 32 bits of both.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let (mtime, size) = (source.mtime() as u32, source.size() as u32);
    word(4) == Some(0) && word(8) == Some(mtime) && word(12) == Some(size)
}

#[cfg(not(unix))]
const fn bytecode_matches(_pyc: &File, _source: &std::fs::Metadata) -> bool {
    false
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
    by_tgid: HashMap<u32, Vec<IdentityKey>>,
}

impl ArchiveLinks {
    /// Records that process `tgid` read-opened the `pkgfile` object with
    /// identity `id`.
    pub fn record_open(&mut self, tgid: u32, id: IdentityKey) {
        self.by_tgid.entry(tgid).or_default().push(id);
    }

    /// Forgets a process that exited.
    pub fn forget(&mut self, tgid: u32) {
        self.by_tgid.remove(&tgid);
    }

    /// Whether `tgid` opened a verified archive of exactly this package.
    pub fn linked(&self, store: &TrustStore, tgid: u32, pkg: &InstalledPackage) -> Result<bool, IndexError> {
        for id in self.by_tgid.get(&tgid).map_or(&[][..], Vec::as_slice) {
            // Only while the archive still has the verified identity (S5).
            if let Some(rec) = store.pkgfile_for(*id)?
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
    /// rpm: `rpmkeys --checksig` against the private keyring did not pass
    /// (design 1.1, revision 6.1).
    SignatureNotVerified,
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

/// Verifies a downloaded archive (R3-5).
///
/// It is hashed from the open descriptor, with the identity equal before and
/// after, never while open for writing, never a `gov_written` object; a SHA-256
/// found in a signed apt index adds it to `pkgfile` by the write-generation
/// protocol ([`archive_precheck`], [`insert_archive`]).
///
pub fn verify_archive(
    store: &TrustStore,
    table: &FsTable,
    apt: &AptIndex,
    write_gen: &dyn WriteGenSource,
    file: &File,
    path: &Path,
    writers_open: bool,
) -> Result<Result<PkgFileRecord, ArchiveRefusal>, IndexError> {
    let (before, gen_before) = match archive_precheck(store, table, write_gen, file, path, writers_open)? {
        Ok(checked) => checked,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let digests = crate::index::hash_file(file)?;
    let after = table.identity(file)?;
    if before != after {
        return Ok(Err(refuse_after_read(
            write_gen,
            file,
            before,
            ArchiveRefusal::IdentityChanged,
        )));
    }
    let Some((name, version, arch)) = apt.by_sha.get(&digests.sha256) else {
        return Ok(Err(refuse_after_read(write_gen, file, before, ArchiveRefusal::NoMatch)));
    };
    let verified_by = apt
        .packages
        .get(&(name.clone(), version.clone(), arch.clone()))
        .map_or_else(String::new, |(_, r)| r.clone());
    let rec = PkgFileRecord {
        manager: PkgManager::Dpkg,
        package: BoundedStr::truncated(name),
        version: BoundedStr::truncated(version),
        arch: BoundedStr::truncated(arch),
        sha256: digests.sha256,
        verified_by: BoundedStr::truncated(&verified_by),
        ctime_ns: after.ctime_ns,
        size: after.size,
    };
    insert_archive(store, write_gen, file, after, rec, gen_before)
}

/// The checks before an archive is hashed (R3-5, TR-7 G1): never while open
/// for writing, never in a manager path, never a `gov_written` object; then
/// the write generation is read through the descriptor. A failed read (the
/// kernel's generation table is full) refuses as an open writer. Returns
/// the identity and the generation read.
pub(crate) fn archive_precheck(
    store: &TrustStore,
    table: &FsTable,
    write_gen: &dyn WriteGenSource,
    file: &File,
    path: &Path,
    writers_open: bool,
) -> Result<Result<(IdentityKey, Option<u64>), ArchiveRefusal>, IndexError> {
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
    if crate::writegen::writers_open_or_unknown(write_gen, file, before.obj) {
        return Ok(Err(ArchiveRefusal::WriterOpen));
    }
    let Some(gen_before) = crate::writegen::trust_generation(write_gen, file, before.obj) else {
        return Ok(Err(ArchiveRefusal::WriterOpen));
    };
    Ok(Ok((before, gen_before)))
}

/// Refuses an archive after [`archive_precheck`] read its generation: the
/// reservation that read may have made is released first.
pub(crate) fn refuse_after_read(
    write_gen: &dyn WriteGenSource,
    file: &File,
    before: IdentityKey,
    refusal: ArchiveRefusal,
) -> ArchiveRefusal {
    write_gen.release_unused(file, before.obj);
    refusal
}

/// Inserts a verified archive by the write-generation protocol (TR-7, G1,
/// B0-L1 audit R2-S6): the record goes in, the generation is read again,
/// and when it moved (or a writer has the archive open, or the read fails)
/// the record is removed, the reservation released and the archive
/// refused.
pub(crate) fn insert_archive(
    store: &TrustStore,
    write_gen: &dyn WriteGenSource,
    file: &File,
    id: IdentityKey,
    rec: PkgFileRecord,
    gen_before: Option<u64>,
) -> Result<Result<PkgFileRecord, ArchiveRefusal>, IndexError> {
    store.put_pkgfile(id.obj, &rec)?;
    if crate::writegen::still_holds(write_gen, file, id.obj, gen_before) {
        return Ok(Ok(rec));
    }
    store.remove_pkgfile(id.obj)?;
    Ok(Err(refuse_after_read(
        write_gen,
        file,
        id,
        ArchiveRefusal::IdentityChanged,
    )))
}

#[cfg(all(test, unix))]
mod tests;
