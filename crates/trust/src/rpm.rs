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
//!   required and every verification macro pinned ([`pinned_macros`]), the
//!   descriptor sd hashed as standard input (`/proc/self/fd/0`) and a
//!   cleared environment whose home is sd's own empty directory; it passes
//!   only on exit status 0 with every signature reported `OK`.
//! - Every run goes through [`RpmGuard`], which checks rpm's
//!   configuration, the loader's configuration and the library closure of
//!   the binaries and plugins before the run and again after it, and
//!   discards the output otherwise (audit R2-M1).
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
use crate::pkgdb::{ArchiveRefusal, InstalledPackage};
use crate::provenance::PkgManager;
use crate::records::{FileDigest, PkgFileRecord};
use crate::writegen::WriteGenSource;

mod guard;

pub use guard::{
    ANCHOR_SCOPE, EnvSnapshot, LOADER_CACHE, LOADER_CONF, LOADER_PRELOAD, RPM_CONFIG_PATHS, RpmGuard, RpmPolicy,
    prepare_home, system_lib_dirs,
};

/// The rpm binary: an absolute path, never one found through `PATH`.
pub const RPM_BINARY: &str = "/usr/bin/rpm";
/// The rpmkeys binary used for every signature check.
pub const RPMKEYS_BINARY: &str = "/usr/bin/rpmkeys";
/// rpm database locations, newest layout first.
pub const RPM_DB_PATHS: [&str; 2] = ["/usr/lib/sysimage/rpm", "/var/lib/rpm"];
/// The fixed part of the environment every rpm run gets, after the
/// environment is cleared.
pub const RPM_ENV: [(&str, &str); 2] = [("LC_ALL", "C"), ("PATH", "/usr/bin:/bin")];
/// The variables that name sd's empty rpm home ([`prepare_home`]), so no
/// `~/.rpmmacros`, `~/.rpmrc`, `~/.popt` or `$XDG_CONFIG_HOME/rpm/macros`
/// is read (audit R2-M1).
pub const RPM_HOME_VARS: [&str; 2] = ["HOME", "XDG_CONFIG_HOME"];
/// Where repository key files are accepted from: inside `trust-anchors`
/// only, where governed writes are recorded (audit R2-S2).
pub const KEY_LOCATIONS: [&str; 3] = ["/etc/pki/rpm-gpg", "/usr/share/distribution-gpg-keys", "/usr/lib/rpm"];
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
/// `etc/zypp/repos.d`).
///
/// Only `file://` keys inside [`KEY_LOCATIONS`] are
/// used: nothing is fetched, and nothing is read from where governed writes
/// are not recorded (audit R2-S2).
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
                        && KEY_LOCATIONS.iter().any(|l| Path::new(&path).starts_with(l))
                    {
                        out.insert(root.join(path.trim_start_matches('/')));
                    }
                }
            }
        }
    }
    out.into_iter().collect()
}

/// The real path of a key file named under `root`.
///
/// Links are resolved, and the result must still be inside [`KEY_LOCATIONS`] (a
/// distribution key is often a link to another file of the same directory);
/// `None` otherwise.
///
pub fn protected_key_file(root: &Path, path: &Path) -> Option<PathBuf> {
    let real = std::fs::canonicalize(path).ok()?;
    let root = std::fs::canonicalize(root).ok()?;
    let shown = Path::new("/").join(real.strip_prefix(&root).ok()?);
    KEY_LOCATIONS.iter().any(|l| shown.starts_with(l)).then_some(real)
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
    pub env: Vec<(&'static str, OsString)>,
}

impl Invocation {
    /// `program --dbpath <dbpath>`, every pinned macro, then `rest`; the
    /// environment is [`RPM_ENV`] plus [`RPM_HOME_VARS`] naming `home`.
    fn new(program: &str, home: &Path, dbpath: &Path, rest: Vec<OsString>) -> Self {
        let mut args = vec![os("--dbpath"), dbpath.as_os_str().to_owned()];
        for (name, value) in pinned_macros(dbpath) {
            args.push(os("--define"));
            args.push(OsString::from(format!("{name} {value}")));
        }
        args.extend(rest);
        let mut env: Vec<(&'static str, OsString)> = RPM_ENV.iter().map(|(k, v)| (*k, OsString::from(v))).collect();
        env.extend(RPM_HOME_VARS.iter().map(|k| (*k, home.as_os_str().to_owned())));
        Self {
            program: PathBuf::from(program),
            args,
            env,
        }
    }

    /// The command: cleared environment plus [`Invocation::env`], no `PATH`
    /// lookup, working directory `/` (nothing is resolved against sd's own
    /// working directory; audit R4, D3).
    pub fn command(&self) -> std::process::Command {
        let mut cmd = std::process::Command::new(&self.program);
        cmd.env_clear()
            .envs(self.env.iter().map(|(k, v)| (*k, v.as_os_str())))
            .args(&self.args)
            .current_dir("/");
        cmd
    }
}

fn os(s: &str) -> OsString {
    OsString::from(s)
}

/// The macros every run pins on the command line, after rpm read its
/// macro files (audit R2-M1).
///
/// Signature checking is required with nothing
/// disabled (`_pkgverify_level`, `_pkgverify_flags`, `_vsflags_verify`,
/// `_vsflags_query`), and the keystore in the database being opened
/// (`_keyring rpmdb`, `_keyringpath` under `dbpath`; rpm 4.19 and later,
/// ignored by older versions).
///
pub fn pinned_macros(dbpath: &Path) -> Vec<(&'static str, String)> {
    vec![
        ("_pkgverify_level", "signature".to_owned()),
        ("_pkgverify_flags", "0".to_owned()),
        ("_vsflags_verify", "0".to_owned()),
        ("_vsflags_query", "0".to_owned()),
        ("_keyring", "rpmdb".to_owned()),
        ("_keyringpath", format!("{}/pubkeys/", dbpath.display())),
    ]
}

/// `rpmkeys --checksig` of the archive on standard input against the private
/// keyring only.
pub fn checksig_invocation(home: &Path, keyring: &Path) -> Invocation {
    Invocation::new(
        RPMKEYS_BINARY,
        home,
        keyring,
        vec![os("-v"), os("--checksig"), os(ARCHIVE_ARG)],
    )
}

/// Name, version-release and architecture of the archive on standard input.
pub fn archive_query_invocation(home: &Path, keyring: &Path) -> Invocation {
    Invocation::new(
        RPM_BINARY,
        home,
        keyring,
        vec![
            os("-qp"),
            os("--qf"),
            os("%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\n"),
            os(ARCHIVE_ARG),
        ],
    )
}

/// The `gpg-pubkey` records of database `dbpath`, armored, one per record.
pub fn pubkey_query(home: &Path, dbpath: &Path) -> Invocation {
    Invocation::new(
        RPM_BINARY,
        home,
        dbpath,
        vec![
            os("-q"),
            os("gpg-pubkey"),
            os("--qf"),
            OsString::from(format!("%{{DESCRIPTION}}\\n{RECORD_END}\\n")),
        ],
    )
}

/// The query format of [`installed_query`] (audit R3-S1).
///
/// Per header, one line `H<tab><instance><tab><file count>` (no array, so
/// header data cannot frame it), then one line per file led by the header
/// instance the debug lines of the header check name ([`framed_lines`]).
pub const INSTALLED_QUERY_FORMAT: &str = "H\\t%{DBINSTANCE}\\t%{#FILENAMES}\\n[%{DBINSTANCE}\\t%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{FILEDIGESTALGO}\\t%{FILENAMES}\\t%{FILEDIGESTS}\\n]";

/// Every installed package of the system database with rpm's header check
/// on each database read reported (`-vv`, KC-19) and nothing disabled.
pub fn installed_query(home: &Path, dbpath: &Path) -> Invocation {
    Invocation::new(
        RPM_BINARY,
        home,
        dbpath,
        vec![os("-vv"), os("-qa"), os("--qf"), os(INSTALLED_QUERY_FORMAT)],
    )
}

/// Initialises an empty database (the private keyring).
pub fn initdb_invocation(home: &Path, dbpath: &Path) -> Invocation {
    Invocation::new(RPM_BINARY, home, dbpath, vec![os("--initdb")])
}

/// Imports one key file into the private keyring.
pub fn import_invocation(home: &Path, dbpath: &Path, key_file: &Path) -> Invocation {
    Invocation::new(
        RPMKEYS_BINARY,
        home,
        dbpath,
        vec![os("--import"), key_file.as_os_str().to_owned()],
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

/// One header check line of rpm's debug output, strictly: `D:` and
/// whitespace, `read h#`, whitespace, the instance, whitespace, the
/// message (audit R2-S1). Any other line yields `None`.
fn read_line(line: &str) -> Option<(u64, &str)> {
    let rest = line.strip_prefix("D:")?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let rest = rest.trim_start().strip_prefix("read h#")?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let rest = rest.trim_start();
    let end = rest.find(|c: char| !c.is_ascii_digit())?;
    let instance = rest.get(..end)?.parse::<u64>().ok()?;
    let msg = rest.get(end..)?;
    if !msg.starts_with(' ') {
        return None;
    }
    Some((instance, msg.trim()))
}

/// The result of one strict header check message: `Header V<n> <algo>
/// Signature, key ID <8 or 16 hex digits>: OK` verifies; `: NOKEY` names
/// a missing key; `Header <algo> digest: OK` is digest-only; anything else
/// is a failure.
fn message_check(msg: &str) -> HeaderCheck {
    if let Some(sig) = msg.strip_prefix("Header V")
        && let Some((_, tail)) = sig.split_once(" Signature, key ID ")
        && let Some((key_id, result)) = tail.split_once(": ")
        && matches!(key_id.len(), 8 | 16)
        && key_id.chars().all(|c| c.is_ascii_hexdigit())
    {
        let key_id = key_id.to_ascii_lowercase();
        return match result {
            "OK" => HeaderCheck::Verified { key_id },
            "NOKEY" => HeaderCheck::NoKey { key_id },
            _ => HeaderCheck::Failed,
        };
    }
    if let Some(digest) = msg.strip_prefix("Header ")
        && let Some((algo, "OK")) = digest.split_once(" digest: ")
        && !algo.is_empty()
        && algo.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return HeaderCheck::Unsigned;
    }
    HeaderCheck::Failed
}

/// The header checks rpm reported in its debug output (`-vv`), by header
/// instance.
///
/// Only lines of rpm's own shape count ([`read_line`]): `D:  read
/// h#     123 Header V4 RSA/SHA256 Signature, key ID fd431d51: OK`. A line
/// naming `skipping h#` (a header rpm refused) can only make a header
/// fail, so it is accepted anywhere.
pub fn header_checks(debug: &str) -> HashMap<u64, HeaderCheck> {
    let mut out: HashMap<u64, HeaderCheck> = HashMap::new();
    for line in debug.lines() {
        let line = line.trim_end();
        let parsed = if let Some((instance, msg)) = read_line(line) {
            Some((instance, message_check(msg)))
        } else {
            line.split_once("skipping h#").and_then(|(_, rest)| {
                let rest = rest.trim_start();
                let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
                rest.get(..end)?.parse::<u64>().ok().map(|i| (i, HeaderCheck::Failed))
            })
        };
        let Some((instance, check)) = parsed else {
            continue;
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

/// The value rpm prints for a tag the header does not carry.
const RPM_NONE: &str = "(none)";

/// The per-file lines of the [`installed_query`] output, each split into
/// its seven fields, when the output is framed as the query format says
/// (audit R3-S1). A file name holding a newline and a tab could otherwise
/// make a complete line that carries another header's instance. So:
///
/// - every line is a header line (`H`, instance, file count) or a file
///   line of seven fields whose path is absolute or `(none)`;
/// - no instance has two header lines, and every file line's instance has
///   one;
/// - each instance has exactly as many file lines as its file count; a
///   header with no files may have one `(none)` line (rpm prints the
///   scalars once).
///
/// `None` on anything else: the whole result is refused.
fn framed_lines(output: &str) -> Option<Vec<[&str; 7]>> {
    let mut declared: HashMap<u64, u64> = HashMap::new();
    let mut found: HashMap<u64, (u64, u64)> = HashMap::new();
    let mut lines = Vec::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        match fields.as_slice() {
            ["H", instance, count] => {
                let instance = instance.parse::<u64>().ok()?;
                let count = if *count == RPM_NONE {
                    0
                } else {
                    count.parse::<u64>().ok()?
                };
                if declared.insert(instance, count).is_some() {
                    return None;
                }
            }
            [instance, name, version, arch, algo, path, digest] => {
                let entry = found.entry(instance.parse::<u64>().ok()?).or_default();
                if *path == RPM_NONE {
                    entry.1 = entry.1.saturating_add(1);
                } else if path.starts_with('/') {
                    entry.0 = entry.0.saturating_add(1);
                } else {
                    return None;
                }
                lines.push([*instance, *name, *version, *arch, *algo, *path, *digest]);
            }
            _ => return None,
        }
    }
    let framed = found.iter().all(|(instance, &(files, none))| {
        declared
            .get(instance)
            .is_some_and(|&count| files == count && (none == 0 || (none == 1 && count == 0)))
    }) && declared
        .iter()
        .all(|(instance, &count)| count == 0 || found.contains_key(instance));
    framed.then_some(lines)
}

/// Installed packages from the output of [`installed_query`] and its debug
/// lines.
///
/// A package has a signed origin only when its header check
/// verified with a key [`KeyringView::signed_by`] accepts. Without any
/// per-header result in `debug` (KC-19 does not hold), no package does.
/// Output that is not framed as the query format says ([`framed_lines`])
/// gives no packages at all.
pub fn installed_packages(output: &str, debug: &str, keyring: &KeyringView) -> (Vec<InstalledPackage>, bool) {
    let Some(lines) = framed_lines(output) else {
        return (Vec::new(), false);
    };
    let checks = header_checks(debug);
    let kc19_holds = checks.values().any(|c| matches!(c, HeaderCheck::Verified { .. }));
    let mut by_pkg: HashMap<(String, String, String), InstalledPackage> = HashMap::new();
    for [instance, name, version, arch, algo, path, digest] in lines {
        if name == "gpg-pubkey" {
            continue;
        }
        let signed = kc19_holds
            && instance
                .parse::<u64>()
                .ok()
                .and_then(|i| checks.get(&i))
                .is_some_and(|c| matches!(c, HeaderCheck::Verified { key_id } if keyring.signed_by(key_id)));
        let digest = match algo {
            "8" => Sha256::from_hex(digest).map(FileDigest::Sha256),
            "1" => crate::pkgdb::md5_from_hex(digest).map(FileDigest::Md5),
            _ => None,
        };
        let key = (name.to_owned(), version.to_owned(), arch.to_owned());
        let entry = by_pkg.entry(key).or_insert_with(|| InstalledPackage {
            manager: PkgManager::Rpm,
            name: name.to_owned(),
            version: version.to_owned(),
            arch: arch.to_owned(),
            signed_origin: signed,
            record_file: None,
            files: Vec::new(),
            scripts: Vec::new(),
        });
        entry.signed_origin &= signed;
        if path != RPM_NONE {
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
    /// A binary, configuration file, loader file or library breaks a rule
    /// of [`RpmGuard`].
    #[error("{path}: {why}", path = path.display())]
    Refused { path: PathBuf, why: &'static str },
    #[error("no library {name} for {by}", by = by.display())]
    MissingLibrary { name: String, by: PathBuf },
    #[error("the rpm home {} could not be made private and empty", .0.display())]
    Home(PathBuf),
    #[error("no rpm database")]
    NoDatabase,
    #[error("rpm is only run on Linux")]
    Platform,
    #[error(transparent)]
    Store(#[from] crate::store::StoreError),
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
pub type RunOutput = (bool, String, String);

/// sd's rpm directories under its data directory: the private keyring and
/// the empty home every run gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmDirs {
    pub keyring: PathBuf,
    pub home: PathBuf,
}

impl RpmDirs {
    /// `rpm-keyring` and `rpm-home` under `dir`.
    pub fn under(dir: &Path) -> Self {
        Self {
            keyring: dir.join("rpm-keyring"),
            home: dir.join("rpm-home"),
        }
    }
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
/// `security-tools`).
///
/// It holds the repository key files inside [`KEY_LOCATIONS`]
/// and, when the database was not written by a governed process, its
/// `gpg-pubkey` records, each imported with `rpmkeys --import` into a fresh
/// database that replaces the previous one.
///
/// `gov_written` answers `true`
/// when it cannot tell. Also returns the fingerprints of the whole system
/// keyring (KC-19). Every run goes through `guard`.
pub fn build_private_keyring(
    guard: &RpmGuard<'_>,
    dir: &Path,
    gov_written: &dyn Fn(&Path) -> bool,
) -> Result<(PrivateKeyring, Vec<Fingerprint>), RpmUnavailable> {
    let dbpath = system_dbpath().ok_or(RpmUnavailable::NoDatabase)?;
    let home = guard.home();
    let db_governed = std::fs::read_dir(dbpath).map_or(true, |entries| {
        entries.filter_map(Result::ok).any(|e| gov_written(&e.path()))
    });
    let mut sources = Vec::new();
    for named in repo_key_files(Path::new("/")) {
        let Some(path) = protected_key_file(Path::new("/"), &named) else {
            continue;
        };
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
    let records = guard
        .run(&pubkey_query(home, dbpath), None)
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
    if guard
        .run(&initdb_invocation(home, &fresh), None)
        .is_some_and(|(ok, _, _)| ok)
    {
        for (n, (source, fps)) in selected.iter().enumerate() {
            let key_file = fresh.join(format!("key-{n}.asc"));
            if write_private(&key_file, &source.material).is_err() {
                continue;
            }
            if guard
                .run(&import_invocation(home, &fresh, &key_file), None)
                .is_some_and(|(ok, _, _)| ok)
            {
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
/// each database read, judged with [`installed_packages`].
///
/// When any file
/// of the database was written by a governed process, or the run does not
/// count ([`RpmGuard::run`]), no package has a signed origin (R2-7, X-12).
/// Returns the packages and whether KC-19 held.
pub fn installed_system(
    guard: &RpmGuard<'_>,
    keyring: &KeyringView,
    gov_written: &dyn Fn(&Path) -> bool,
) -> (Vec<InstalledPackage>, bool) {
    let Some(dbpath) = system_dbpath() else {
        return (Vec::new(), false);
    };
    let Some((true, out, debug)) = guard.run(&installed_query(guard.home(), dbpath), None) else {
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
/// R3-5).
///
/// Never while open for writing, never in a manager path, never a
/// `gov_written` object; the write generation read before hashing
/// (R2-S6); hashed from the descriptor; `rpmkeys --checksig` against the
/// private keyring with that descriptor as standard input, through
/// `guard`; the identity equal before and after; inserted by the
/// write-generation protocol.
///
pub fn verify_rpm_archive(
    guard: &RpmGuard<'_>,
    write_gen: &dyn WriteGenSource,
    keyring: &Path,
    file: &File,
    path: &Path,
    writers_open: bool,
) -> Result<Result<PkgFileRecord, ArchiveRefusal>, IndexError> {
    let (store, table) = (guard.store(), guard.table());
    let (before, gen_before) = match crate::pkgdb::archive_precheck(store, table, write_gen, file, path, writers_open)?
    {
        Ok(checked) => checked,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let digests = crate::index::hash_file(file)?;
    let verified = guard
        .run(&checksig_invocation(guard.home(), keyring), Some(file))
        .is_some_and(|(ok, out, err)| checksig_passed(ok, &format!("{out}\n{err}")));
    let refuse = |refusal| Ok(Err(crate::pkgdb::refuse_after_read(write_gen, file, before, refusal)));
    if !verified {
        return refuse(ArchiveRefusal::SignatureNotVerified);
    }
    let Some((true, nvra, _)) = guard.run(&archive_query_invocation(guard.home(), keyring), Some(file)) else {
        return refuse(ArchiveRefusal::SignatureNotVerified);
    };
    let after = table.identity(file)?;
    if before != after {
        return refuse(ArchiveRefusal::IdentityChanged);
    }
    let mut parts = nvra.trim().split('\t');
    let (Some(name), Some(version), Some(arch)) = (parts.next(), parts.next(), parts.next()) else {
        return refuse(ArchiveRefusal::NoMatch);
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
    crate::pkgdb::insert_archive(store, write_gen, file, after, rec, gen_before)
}

#[cfg(all(test, unix))]
mod tests;
