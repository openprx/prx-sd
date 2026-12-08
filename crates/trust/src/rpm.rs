//! rpm signed origin (design 1.1 revision 6.1, TR-11, TR-12; B0-L1 audit S3).
//!
//! The stored signature tags (`SIGPGP`, `RSAHEADER`) are never read as a
//! verified result: rpm keeps them unchanged for a `--nosignature` install.
//! Instead:
//!
//! - sd keeps a **private rpm keyring** under its data directory. It holds
//!   only keys selected by full fingerprint, which this module computes from
//!   the key packets with no signature arithmetic: the `gpgkey=` files of
//!   enabled repositories with `gpgcheck=1`, and the `gpg-pubkey` records of
//!   the rpm database when no governed transaction wrote it (R2-7).
//! - An archive is verified at `pkgfile` insertion by `rpmkeys` (by
//!   absolute path) against the private keyring with signature checking
//!   required (`_pkgverify_level signature`), the descriptor sd hashed as
//!   standard input (`/proc/self/fd/0`) and a cleared environment; it
//!   passes only on exit status 0 with every signature reported `OK`.
//! - Installed packages at the baseline use rpm's own header-signature check
//!   on database reads (claim KC-19): a package counts as signed only when
//!   rpm reports its header signature verified by a key whose ID is the low
//!   bits of a fingerprint in the private keyring and no other key of the
//!   system keyring has that ID. When rpm reports no per-header result, no
//!   installed package has a signed origin (fail-safe).

use std::collections::{BTreeSet, HashMap};
use std::ffi::OsString;
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use sha2::Digest as _;

use crate::bounded::{BoundedStr, Sha256};
use crate::index::IndexError;
use crate::key::FsTable;
use crate::pkgdb::{ArchiveRefusal, InstalledPackage, MANAGER_PATHS};
use crate::provenance::PkgManager;
use crate::records::{FileDigest, PkgFileRecord};
use crate::store::TrustStore;

/// The rpm binary: an absolute path, never one found through `PATH`.
pub const RPM_BINARY: &str = "/usr/bin/rpm";
/// The rpmkeys binary used for every signature check.
pub const RPMKEYS_BINARY: &str = "/usr/bin/rpmkeys";
/// rpm database locations, newest layout first.
pub const RPM_DB_PATHS: [&str; 2] = ["/usr/lib/sysimage/rpm", "/var/lib/rpm"];
/// The environment every rpm run gets, after the environment is cleared: no
/// `~/.rpmmacros` of a user can redirect the database or the checks.
pub const RPM_ENV: [(&str, &str); 3] = [("HOME", "/root"), ("LC_ALL", "C"), ("PATH", "/usr/bin:/bin")];
/// The archive argument: standard input, which is the hashed descriptor.
pub const ARCHIVE_ARG: &str = "/proc/self/fd/0";
/// Largest key file read.
const KEY_FILE_MAX: u64 = 1 << 20;
/// Separator between `gpg-pubkey` records in the query output.
const RECORD_END: &str = "@@prx-sd-record-end@@";

// ---- OpenPGP key fingerprints ---------------------------------------------

/// An `OpenPGP` key fingerprint: v4 is SHA-1 (20 bytes), v5 and v6 SHA-256
/// (32 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint {
    pub version: u8,
    pub bytes: Vec<u8>,
}

impl Fingerprint {
    pub fn to_hex(&self) -> String {
        use std::fmt::Write as _;
        self.bytes.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }

    /// The 64-bit key ID in hex: the low 8 bytes for v4, the high 8 bytes
    /// for v5 and v6.
    pub fn key_id_hex(&self) -> String {
        let hex = self.to_hex();
        let id = if self.version == 4 {
            hex.get(hex.len().saturating_sub(16)..)
        } else {
            hex.get(..16)
        };
        id.unwrap_or_default().to_owned()
    }

    /// Whether a key ID reported by rpm (8 or 16 hex digits; rpm 4.16
    /// reports the low 32 bits of the 64-bit ID) names this key.
    pub fn matches_id(&self, reported: &str) -> bool {
        let reported = reported.to_ascii_lowercase();
        let id = self.key_id_hex();
        match reported.len() {
            16 => id == reported,
            8 => id.ends_with(&reported),
            _ => false,
        }
    }
}

fn base64_value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes standard base64, ignoring whitespace; `None` on any other byte.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for c in text.bytes() {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            break;
        }
        acc = (acc << 6) | base64_value(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// The binary packets of every `PGP PUBLIC KEY BLOCK` in an armored text.
pub fn armor_blocks(text: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if line.trim() != "-----BEGIN PGP PUBLIC KEY BLOCK-----" {
            continue;
        }
        // Armor headers end at the first empty line.
        let mut body = String::new();
        let mut in_body = false;
        for line in lines.by_ref() {
            let line = line.trim();
            if line.starts_with("-----END PGP PUBLIC KEY BLOCK-----") {
                break;
            }
            if !in_body {
                if line.is_empty() {
                    in_body = true;
                }
                continue;
            }
            if line.starts_with('=') {
                continue; // CRC-24 checksum line
            }
            body.push_str(line);
        }
        if let Some(bytes) = base64_decode(&body) {
            out.push(bytes);
        }
    }
    out
}

/// The fingerprints of the public keys and subkeys in `data` (armored or
/// binary packets). Only the packet framing is parsed; no signature is
/// checked, and unparsable data yields what was found before it.
pub fn key_fingerprints(data: &[u8]) -> Vec<Fingerprint> {
    let blocks = if data.starts_with(b"-----BEGIN") {
        std::str::from_utf8(data).map(armor_blocks).unwrap_or_default()
    } else {
        vec![data.to_vec()]
    };
    blocks.iter().flat_map(|b| packet_fingerprints(b)).collect()
}

fn be_len(bytes: &[u8]) -> Option<usize> {
    bytes
        .iter()
        .try_fold(0usize, |acc, b| acc.checked_mul(256)?.checked_add(usize::from(*b)))
}

/// The packet at `pos`: (tag, header length, body length); `None` at the
/// end or on framing this parser does not take (partial lengths).
fn packet_header(data: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    let first = *data.get(pos)?;
    if first & 0x80 == 0 {
        return None;
    }
    if first & 0x40 != 0 {
        let tag = first & 0x3f;
        let o1 = *data.get(pos + 1)?;
        return match o1 {
            0..=191 => Some((tag, 2, usize::from(o1))),
            192..=223 => {
                let o2 = *data.get(pos + 2)?;
                Some((tag, 3, ((usize::from(o1) - 192) << 8) + usize::from(o2) + 192))
            }
            255 => Some((tag, 6, data.get(pos + 2..pos + 6).and_then(be_len)?)),
            // Partial body lengths never occur in key packets.
            _ => None,
        };
    }
    let tag = (first >> 2) & 0x0f;
    let width = match first & 0x03 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => return None,
    };
    Some((tag, 1 + width, data.get(pos + 1..pos + 1 + width).and_then(be_len)?))
}

fn packet_fingerprints(data: &[u8]) -> Vec<Fingerprint> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some((tag, header, len)) = packet_header(data, pos) {
        let start = pos + header;
        let Some(body) = start.checked_add(len).and_then(|end| data.get(start..end)) else {
            break;
        };
        if (tag == 6 || tag == 14)
            && let Some(fp) = fingerprint_of(body)
        {
            out.push(fp);
        }
        pos = start + len;
    }
    out
}

fn fingerprint_of(body: &[u8]) -> Option<Fingerprint> {
    let version = *body.first()?;
    match version {
        4 => {
            let len = u16::try_from(body.len()).ok()?;
            let mut h = <sha1::Sha1 as sha1::Digest>::new();
            sha1::Digest::update(&mut h, [0x99]);
            sha1::Digest::update(&mut h, len.to_be_bytes());
            sha1::Digest::update(&mut h, body);
            Some(Fingerprint {
                version,
                bytes: sha1::Digest::finalize(h).to_vec(),
            })
        }
        5 | 6 => {
            let len = u32::try_from(body.len()).ok()?;
            let mut h = sha2::Sha256::new();
            h.update([if version == 5 { 0x9a } else { 0x9b }]);
            h.update(len.to_be_bytes());
            h.update(body);
            Some(Fingerprint {
                version,
                bytes: h.finalize().to_vec(),
            })
        }
        _ => None,
    }
}

// ---- repository key files -------------------------------------------------

fn truthy(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "yes" | "true" | "on")
}

/// The dnf variables (`$releasever`, `$basearch`, `$arch`, and the files of
/// `/etc/dnf/vars` and `/etc/yum/vars`) under `root`.
pub fn repo_vars(root: &Path) -> HashMap<String, String> {
    let mut vars = HashMap::new();
    if let Ok(text) = std::fs::read_to_string(root.join("etc/os-release")) {
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("VERSION_ID=") {
                let v = v.trim().trim_matches('"');
                let major = v.split('.').next().unwrap_or(v);
                vars.insert("releasever".to_owned(), major.to_owned());
                vars.insert("releasever_major".to_owned(), major.to_owned());
            }
        }
    }
    let arch = std::env::consts::ARCH;
    vars.insert("basearch".to_owned(), arch.to_owned());
    vars.insert("arch".to_owned(), arch.to_owned());
    for dir in ["etc/dnf/vars", "etc/yum/vars"] {
        let Ok(entries) = std::fs::read_dir(root.join(dir)) else {
            continue;
        };
        for e in entries.filter_map(Result::ok) {
            if let (Ok(name), Ok(value)) = (e.file_name().into_string(), std::fs::read_to_string(e.path())) {
                vars.insert(name, value.trim().to_owned());
            }
        }
    }
    vars
}

/// `$name` and `${name}` replaced from `vars`; `None` when a variable is
/// unknown (the key is then not used).
fn expand(value: &str, vars: &HashMap<String, String>) -> Option<String> {
    let mut out = String::new();
    let mut rest = value;
    while let Some(at) = rest.find('$') {
        out.push_str(rest.get(..at)?);
        let after = rest.get(at + 1..)?;
        let (name, tail) = if let Some(braced) = after.strip_prefix('{') {
            let end = braced.find('}')?;
            (braced.get(..end)?, braced.get(end + 1..)?)
        } else {
            let end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            (after.get(..end)?, after.get(end..)?)
        };
        out.push_str(vars.get(name)?);
        rest = tail;
    }
    out.push_str(rest);
    Some(out)
}

/// The local key files named by `gpgkey=` of the enabled repositories with
/// `gpgcheck=1` in the repository files under `root` (`etc/yum.repos.d`,
/// `etc/zypp/repos.d`). Only `file://` keys are used: nothing is fetched.
pub fn repo_key_files(root: &Path) -> Vec<PathBuf> {
    let vars = repo_vars(root);
    let mut out = BTreeSet::new();
    for dir in ["etc/yum.repos.d", "etc/zypp/repos.d"] {
        let Ok(entries) = std::fs::read_dir(root.join(dir)) else {
            continue;
        };
        let mut files: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
        files.sort();
        for file in files.iter().filter(|f| f.extension().is_some_and(|e| e == "repo")) {
            let Ok(text) = std::fs::read_to_string(file) else {
                continue;
            };
            for section in repo_sections(&text) {
                let enabled = section.get("enabled").is_none_or(|v| truthy(v));
                let gpgcheck = section.get("gpgcheck").is_some_and(|v| truthy(v));
                if !(enabled && gpgcheck) {
                    continue;
                }
                let Some(keys) = section.get("gpgkey") else { continue };
                for url in keys.split(|c: char| c.is_whitespace() || c == ',') {
                    let Some(path) = url.strip_prefix("file://") else {
                        continue;
                    };
                    if let Some(path) = expand(path, &vars)
                        && path.starts_with('/')
                        && !crate::fsutil::has_parent_component(Path::new(&path))
                    {
                        out.insert(root.join(path.trim_start_matches('/')));
                    }
                }
            }
        }
    }
    out.into_iter().collect()
}

/// The `key=value` sections of an INI repository file; continuation lines
/// (starting with whitespace) extend the previous value.
fn repo_sections(text: &str) -> Vec<HashMap<String, String>> {
    let mut out: Vec<HashMap<String, String>> = Vec::new();
    let mut last_key: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            out.push(HashMap::new());
            last_key = None;
            continue;
        }
        let Some(section) = out.last_mut() else { continue };
        if raw.starts_with(char::is_whitespace)
            && let Some(key) = &last_key
            && let Some(value) = section.get_mut(key)
        {
            value.push(' ');
            value.push_str(line);
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            section.insert(key.clone(), v.trim().to_owned());
            last_key = Some(key);
        }
    }
    out
}

// ---- key selection ----------------------------------------------------------

/// One key source considered for the private keyring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySource {
    /// The key file, or `gpg-pubkey` for a record of the rpm database.
    pub origin: String,
    pub material: Vec<u8>,
    /// A governed process wrote it (or it cannot be told).
    pub governed: bool,
}

/// The keys of the private keyring (design 1.1): every key source that no
/// governed process wrote, with its fingerprints; a source with no key
/// packet is dropped.
pub fn select_keys(sources: &[KeySource]) -> Vec<(KeySource, Vec<Fingerprint>)> {
    sources
        .iter()
        .filter(|s| !s.governed)
        .filter_map(|s| {
            let fps = key_fingerprints(&s.material);
            (!fps.is_empty()).then(|| (s.clone(), fps))
        })
        .collect()
}

/// The armored keys of the `gpg-pubkey` records in the output of
/// [`pubkey_query`].
pub fn pubkey_records(output: &str) -> Vec<String> {
    output
        .split(RECORD_END)
        .map(str::trim)
        .filter(|r| r.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----"))
        .map(str::to_owned)
        .collect()
}

// ---- invocations --------------------------------------------------------------

/// One rpm run: program by absolute path, arguments, and the only
/// environment it gets (the environment is always cleared first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub env: Vec<(&'static str, &'static str)>,
}

impl Invocation {
    fn new(program: &str, args: Vec<OsString>) -> Self {
        Self {
            program: PathBuf::from(program),
            args,
            env: RPM_ENV.to_vec(),
        }
    }

    /// The command: cleared environment plus [`RPM_ENV`], no `PATH` lookup.
    pub fn command(&self) -> std::process::Command {
        let mut cmd = std::process::Command::new(&self.program);
        cmd.env_clear().envs(self.env.iter().copied()).args(&self.args);
        cmd
    }
}

fn os(s: &str) -> OsString {
    OsString::from(s)
}

/// `rpmkeys --checksig` of the archive on standard input against the private
/// keyring only, with signature checking required.
pub fn checksig_invocation(keyring: &Path) -> Invocation {
    Invocation::new(
        RPMKEYS_BINARY,
        vec![
            os("--dbpath"),
            keyring.as_os_str().to_owned(),
            os("--define"),
            os("_pkgverify_level signature"),
            os("-v"),
            os("--checksig"),
            os(ARCHIVE_ARG),
        ],
    )
}

/// Name, version-release and architecture of the archive on standard input.
pub fn archive_query_invocation(keyring: &Path) -> Invocation {
    Invocation::new(
        RPM_BINARY,
        vec![
            os("--dbpath"),
            keyring.as_os_str().to_owned(),
            os("--define"),
            os("_pkgverify_level signature"),
            os("-qp"),
            os("--qf"),
            os("%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\n"),
            os(ARCHIVE_ARG),
        ],
    )
}

/// The `gpg-pubkey` records of database `dbpath`, armored, one per record.
pub fn pubkey_query(dbpath: &Path) -> Invocation {
    Invocation::new(
        RPM_BINARY,
        vec![
            os("--dbpath"),
            dbpath.as_os_str().to_owned(),
            os("-q"),
            os("gpg-pubkey"),
            os("--qf"),
            OsString::from(format!("%{{DESCRIPTION}}\\n{RECORD_END}\\n")),
        ],
    )
}

/// The query format of [`installed_query`]: one line per file, led by the
/// header instance the debug lines of the header check name.
pub const INSTALLED_QUERY_FORMAT: &str = "[%{DBINSTANCE}\\t%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{FILEDIGESTALGO}\\t%{FILENAMES}\\t%{FILEDIGESTS}\\n]";

/// Every installed package of the system database with rpm's header check
/// on each database read reported (`-vv`, KC-19) and nothing disabled.
pub fn installed_query(dbpath: &Path) -> Invocation {
    Invocation::new(
        RPM_BINARY,
        vec![
            os("--dbpath"),
            dbpath.as_os_str().to_owned(),
            os("--define"),
            os("_vsflags_query 0"),
            os("--define"),
            os("_pkgverify_level signature"),
            os("-vv"),
            os("-qa"),
            os("--qf"),
            os(INSTALLED_QUERY_FORMAT),
        ],
    )
}

/// Initialises an empty database (the private keyring).
pub fn initdb_invocation(dbpath: &Path) -> Invocation {
    Invocation::new(
        RPM_BINARY,
        vec![os("--dbpath"), dbpath.as_os_str().to_owned(), os("--initdb")],
    )
}

/// Imports one key file into the private keyring.
pub fn import_invocation(dbpath: &Path, key_file: &Path) -> Invocation {
    Invocation::new(
        RPMKEYS_BINARY,
        vec![
            os("--dbpath"),
            dbpath.as_os_str().to_owned(),
            os("--import"),
            key_file.as_os_str().to_owned(),
        ],
    )
}

// ---- results --------------------------------------------------------------------

/// Whether `rpmkeys -v --checksig` passed: exit status 0, at least one
/// signature line, every signature line `OK`, and no `NOKEY`, `NOTTRUSTED`,
/// `BAD` or `NOT OK` anywhere (design 1.1).
pub fn checksig_passed(exit_ok: bool, output: &str) -> bool {
    if !exit_ok {
        return false;
    }
    let upper = output.to_ascii_uppercase();
    if ["NOKEY", "NOTTRUSTED", "BAD", "NOT OK", "NOTFOUND"]
        .iter()
        .any(|t| upper.contains(t))
    {
        return false;
    }
    let sig_lines: Vec<&str> = output.lines().filter(|l| l.contains("Signature")).collect();
    !sig_lines.is_empty() && sig_lines.iter().all(|l| l.trim_end().ends_with(": OK"))
}

/// The result of rpm's header check of one database header (KC-19).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderCheck {
    /// The header signature verified, by the key with this ID.
    Verified { key_id: String },
    /// A header signature by a key the database keyring does not hold.
    NoKey { key_id: String },
    /// Signature present, failed or untrusted.
    Failed,
    /// The header carries no signature (digests only).
    Unsigned,
}

/// The header checks rpm reported in its debug output (`-vv`), by header
/// instance: lines of the form `D:  read h#     123 Header V4 RSA/SHA256
/// Signature, key ID fd431d51: OK` (or `NOKEY`, `BAD`, `NOTTRUSTED`), and
/// `... skipping h# ...` for a header rpm refused.
pub fn header_checks(debug: &str) -> HashMap<u64, HeaderCheck> {
    let mut out: HashMap<u64, HeaderCheck> = HashMap::new();
    for line in debug.lines() {
        let Some(at) = line.find("h#") else { continue };
        let rest = line.get(at + 2..).unwrap_or_default().trim_start();
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        let Ok(instance) = digits.parse::<u64>() else { continue };
        let msg = rest.get(digits.len()..).unwrap_or_default().trim();
        let skipping = line.contains("skipping");
        let check = if skipping {
            HeaderCheck::Failed
        } else if msg.contains("Signature") {
            let key_id = msg
                .split("key ID")
                .nth(1)
                .and_then(|r| r.trim().split(':').next())
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if msg.ends_with(": OK") && !key_id.is_empty() {
                HeaderCheck::Verified { key_id }
            } else if msg.contains("NOKEY") {
                HeaderCheck::NoKey { key_id }
            } else {
                HeaderCheck::Failed
            }
        } else {
            HeaderCheck::Unsigned
        };
        // Several lines for one header (signature and digests, or several
        // reads) combine to the weakest: a failure or a missing key wins over
        // a verified signature, which wins over digest-only lines.
        let rank = |c: &HeaderCheck| match c {
            HeaderCheck::Unsigned => 0,
            HeaderCheck::Verified { .. } => 1,
            HeaderCheck::NoKey { .. } => 2,
            HeaderCheck::Failed => 3,
        };
        if out.get(&instance).is_none_or(|old| rank(&check) > rank(old)) {
            out.insert(instance, check);
        }
    }
    out
}

/// What KC-19 needs of the keyrings: the private keyring's fingerprints and
/// the fingerprints of every key of the system keyring (governed records
/// included, so a colliding ID makes the result ambiguous).
#[derive(Debug, Clone, Default)]
pub struct KeyringView {
    pub private: BTreeSet<Fingerprint>,
    pub system: Vec<Fingerprint>,
}

impl KeyringView {
    /// Whether a header verified by `key_id` counts as signed: exactly one
    /// system key has that ID, and its fingerprint is in the private
    /// keyring.
    pub fn signed_by(&self, key_id: &str) -> bool {
        let mut system = self.system.iter().filter(|f| f.matches_id(key_id));
        match (system.next(), system.next()) {
            (Some(only), None) => self.private.contains(only),
            _ => false,
        }
    }
}

/// Installed packages from the output of [`installed_query`] and its debug
/// lines. A package has a signed origin only when its header check
/// verified with a key [`KeyringView::signed_by`] accepts. Without any
/// per-header result in `debug` (KC-19 does not hold), no package does.
pub fn installed_packages(output: &str, debug: &str, keyring: &KeyringView) -> (Vec<InstalledPackage>, bool) {
    let checks = header_checks(debug);
    let kc19_holds = checks.values().any(|c| matches!(c, HeaderCheck::Verified { .. }));
    let mut by_pkg: HashMap<(String, String, String), InstalledPackage> = HashMap::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        let [instance, name, version, arch, algo, path, digest] = fields.as_slice() else {
            continue;
        };
        if *name == "gpg-pubkey" {
            continue;
        }
        let signed = kc19_holds
            && instance
                .parse::<u64>()
                .ok()
                .and_then(|i| checks.get(&i))
                .is_some_and(|c| matches!(c, HeaderCheck::Verified { key_id } if keyring.signed_by(key_id)));
        let digest = match *algo {
            "8" => Sha256::from_hex(digest).map(FileDigest::Sha256),
            "1" => crate::pkgdb::md5_from_hex(digest).map(FileDigest::Md5),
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
        entry.signed_origin &= signed;
        if digest.is_some() || !path.is_empty() {
            entry.files.push((PathBuf::from(path), digest));
        }
    }
    let mut out: Vec<_> = by_pkg.into_values().collect();
    out.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    (out, kc19_holds)
}

// ---- running rpm ------------------------------------------------------------------

/// Why rpm is not used.
#[derive(Debug, thiserror::Error)]
pub enum RpmUnavailable {
    #[error("{0} is absent, not root-owned or writable by group or other")]
    Binary(&'static str),
    #[error("{0} is not a trusted object, or a governed process wrote it")]
    Untrusted(&'static str),
    #[error("no rpm database")]
    NoDatabase,
    #[error("rpm is only run on Linux")]
    Platform,
    #[error(transparent)]
    Store(#[from] crate::store::StoreError),
}

/// Checks the rpm binaries: root-owned regular files not writable by group
/// or other, never `gov_written`, and, with `require_trusted`, trusted
/// objects in the index (design 1.1). The baseline, which runs before any
/// object is indexed, checks owner, mode and `gov_written` only.
pub fn check_tools(store: &TrustStore, table: &FsTable, require_trusted: bool) -> Result<(), RpmUnavailable> {
    if !cfg!(target_os = "linux") {
        return Err(RpmUnavailable::Platform);
    }
    for bin in [RPM_BINARY, RPMKEYS_BINARY] {
        let (file, meta) = crate::fsutil::open_regular(Path::new(bin)).map_err(|_| RpmUnavailable::Binary(bin))?;
        if !root_owned(&meta) {
            return Err(RpmUnavailable::Binary(bin));
        }
        let Ok(id) = table.identity(&file) else {
            if require_trusted {
                return Err(RpmUnavailable::Untrusted(bin));
            }
            continue;
        };
        if store.gov_written(id.obj)?.is_some() {
            return Err(RpmUnavailable::Untrusted(bin));
        }
        if require_trusted
            && !crate::index::TrustIndex::new(store, crate::index::ActiveAllowlist::default())
                .classify(&id, 0)?
                .class
                .is_trusted()
        {
            return Err(RpmUnavailable::Untrusted(bin));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn root_owned(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.uid() == 0 && meta.mode() & 0o022 == 0
}

#[cfg(not(unix))]
const fn root_owned(_meta: &std::fs::Metadata) -> bool {
    false
}

/// Output of one run: success, standard output, standard error.
type RunOutput = (bool, String, String);

fn run(inv: &Invocation, stdin: Option<&File>) -> Option<RunOutput> {
    let mut cmd = inv.command();
    cmd.stdin(match stdin {
        Some(f) => std::process::Stdio::from(f.try_clone().ok()?),
        None => std::process::Stdio::null(),
    });
    let out = cmd.output().ok()?;
    Some((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

/// The system rpm database directory.
pub fn system_dbpath() -> Option<&'static Path> {
    RPM_DB_PATHS.iter().map(Path::new).find(|p| p.is_dir())
}

/// The private keyring: where it is and the fingerprints it holds.
#[derive(Debug, Clone, Default)]
pub struct PrivateKeyring {
    pub dir: PathBuf,
    pub fingerprints: BTreeSet<Fingerprint>,
}

/// Builds the private keyring in `dir` (under sd's data directory, in
/// `security-tools`): the repository key files and, when the database was
/// not written by a governed process, its `gpg-pubkey` records, each
/// imported with `rpmkeys --import` into a fresh database that replaces the
/// previous one. `gov_written` answers `true` when it cannot tell. Also
/// returns the fingerprints of the whole system keyring (KC-19).
pub fn build_private_keyring(
    dir: &Path,
    gov_written: &dyn Fn(&Path) -> bool,
) -> Result<(PrivateKeyring, Vec<Fingerprint>), RpmUnavailable> {
    let dbpath = system_dbpath().ok_or(RpmUnavailable::NoDatabase)?;
    let db_governed = std::fs::read_dir(dbpath).map_or(true, |entries| {
        entries.filter_map(Result::ok).any(|e| gov_written(&e.path()))
    });
    let mut sources = Vec::new();
    for path in repo_key_files(Path::new("/")) {
        let Ok((file, meta)) = crate::fsutil::open_regular(&path) else {
            continue;
        };
        let mut material = Vec::new();
        if (&file).take(KEY_FILE_MAX).read_to_end(&mut material).is_err() {
            continue;
        }
        sources.push(KeySource {
            origin: path.display().to_string(),
            governed: !root_owned(&meta) || gov_written(&path),
            material,
        });
    }
    let records = run(&pubkey_query(dbpath), None)
        .filter(|(ok, _, _)| *ok)
        .map(|(_, out, _)| pubkey_records(&out))
        .unwrap_or_default();
    let system: Vec<Fingerprint> = records.iter().flat_map(|r| key_fingerprints(r.as_bytes())).collect();
    sources.extend(records.into_iter().map(|r| KeySource {
        origin: "gpg-pubkey".to_owned(),
        material: r.into_bytes(),
        governed: db_governed,
    }));
    let selected = select_keys(&sources);
    let fresh = dir.with_extension(format!("new-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&fresh);
    create_private(&fresh).map_err(|_| RpmUnavailable::NoDatabase)?;
    let mut fingerprints = BTreeSet::new();
    if run(&initdb_invocation(&fresh), None).is_some_and(|(ok, _, _)| ok) {
        for (n, (source, fps)) in selected.iter().enumerate() {
            let key_file = fresh.join(format!("key-{n}.asc"));
            if write_private(&key_file, &source.material).is_err() {
                continue;
            }
            if run(&import_invocation(&fresh, &key_file), None).is_some_and(|(ok, _, _)| ok) {
                fingerprints.extend(fps.iter().cloned());
            }
            let _ = std::fs::remove_file(&key_file);
        }
    }
    let old = dir.with_extension(format!("old-{}", std::process::id()));
    let _ = std::fs::rename(dir, &old);
    std::fs::rename(&fresh, dir).map_err(|_| RpmUnavailable::NoDatabase)?;
    let _ = std::fs::remove_dir_all(&old);
    Ok((
        PrivateKeyring {
            dir: dir.to_path_buf(),
            fingerprints,
        },
        system,
    ))
}

fn create_private(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(bytes)
}

/// Installed rpm packages at the baseline (KC-19): rpm's header check on
/// each database read, judged with [`installed_packages`]. When any file
/// of the database was written by a governed process, no package has a
/// signed origin (R2-7, X-12). Returns the packages and whether KC-19 held.
pub fn installed_system(keyring: &KeyringView, gov_written: &dyn Fn(&Path) -> bool) -> (Vec<InstalledPackage>, bool) {
    let Some(dbpath) = system_dbpath() else {
        return (Vec::new(), false);
    };
    let Some((true, out, debug)) = run(&installed_query(dbpath), None) else {
        return (Vec::new(), false);
    };
    let (mut pkgs, holds) = installed_packages(&out, &debug, keyring);
    let db_governed = std::fs::read_dir(dbpath).map_or(true, |entries| {
        entries.filter_map(Result::ok).any(|e| gov_written(&e.path()))
    });
    if db_governed {
        for p in &mut pkgs {
            p.signed_origin = false;
        }
    }
    (pkgs, holds)
}

/// Verifies a downloaded rpm archive for `pkgfile` (design 1.1, TR-11,
/// R3-5): never while open for writing, never in a manager path, never a
/// `gov_written` object; hashed from the descriptor; `rpmkeys --checksig`
/// against the private keyring with that descriptor as standard input; the
/// identity equal before and after.
pub fn verify_rpm_archive(
    store: &TrustStore,
    table: &FsTable,
    keyring: &Path,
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
    let verified = run(&checksig_invocation(keyring), Some(file))
        .is_some_and(|(ok, out, err)| checksig_passed(ok, &format!("{out}\n{err}")));
    if !verified {
        return Ok(Err(ArchiveRefusal::SignatureNotVerified));
    }
    let Some((true, nvra, _)) = run(&archive_query_invocation(keyring), Some(file)) else {
        return Ok(Err(ArchiveRefusal::SignatureNotVerified));
    };
    let after = table.identity(file)?;
    if before != after {
        return Ok(Err(ArchiveRefusal::IdentityChanged));
    }
    let mut parts = nvra.trim().split('\t');
    let (Some(name), Some(version), Some(arch)) = (parts.next(), parts.next(), parts.next()) else {
        return Ok(Err(ArchiveRefusal::NoMatch));
    };
    let rec = PkgFileRecord {
        manager: PkgManager::Rpm,
        package: BoundedStr::truncated(name),
        version: BoundedStr::truncated(version),
        arch: BoundedStr::truncated(arch),
        sha256: digests.sha256,
        verified_by: BoundedStr::truncated("rpmkeys private keyring"),
        ctime_ns: after.ctime_ns,
        size: after.size,
    };
    store.put_pkgfile(after.obj, &rec)?;
    Ok(Ok(rec))
}

#[cfg(all(test, unix))]
mod tests;
