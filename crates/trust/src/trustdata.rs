//! `trust-data` sets (design 1.6; P007-update-format 5.8.2, 6.9, 6.10).
//!
//! An installed set is the directory `<serial>/` with `manifest.json`, its
//! signature file `manifest.json.sig`, the decompressed `index.json` and the
//! files under `tree/`. [`open_set`] runs the 6.9 checks with the caller's
//! pinned keys: the manifest signature under [`Label::TrustData`] (a key
//! pinned for any other role is refused), the set identity over the index,
//! and every file's size and SHA-256 against the index, each file read once
//! and parsed from that same buffer. [`validate_trust_tree`] is the hook the
//! updater calls on a staged tree.
//!
//! [`TrustData::select`] decides what is in force: a verified set at or
//! above the recorded serial (anti-rollback), else the compiled floor with
//! `TrustDataUnverified`.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use prx_sd_crypto::{Crypto, HashLabel, Label, PinnedKeys};
use serde::Deserialize;

use crate::bounded::Sha256;
use crate::objsets::{ObjectSets, SetFile, SetFileError, SetId, Source};
use crate::pattern::Homes;
use crate::tuning::{RuleM, RuleMFile, TuningError, effective_rule_m};

const MANIFEST_MAX: u64 = 1 << 20;
const SIG_MAX: u64 = 4096;
const INDEX_MAX: u64 = 16 << 20;
const FILE_MAX: u64 = 16 << 20;
const FILES_MAX: usize = 10_000;
const UNPACKED_MAX: u64 = 256 << 20;
const DAY_S: i64 = 86_400;

/// Why a set is not used.
#[derive(Debug, thiserror::Error)]
pub enum TrustDataError {
    #[error("trust-data: {0}")]
    Io(#[from] std::io::Error),
    #[error("trust-data: signature not accepted: {0}")]
    Signature(prx_sd_crypto::CryptoError),
    #[error("trust-data: manifest invalid: {0}")]
    Manifest(String),
    #[error("trust-data: index does not match the manifest")]
    IndexDigest,
    #[error("trust-data: index invalid: {0}")]
    Index(String),
    #[error("trust-data: file `{0}` does not match the index")]
    FileMismatch(String),
    #[error("trust-data: unknown or misplaced file `{0}`")]
    UnknownFile(String),
    #[error(transparent)]
    SetFile(#[from] SetFileError),
    #[error(transparent)]
    Tuning(#[from] TuningError),
    #[error("trust-data: {0}")]
    OriginSets(#[from] crate::origin::OriginSetsError),
    #[error("trust-data: allowlist `{file}`: {detail}")]
    Allowlist { file: String, detail: String },
    #[error("trust-data: set {offered} is older than the accepted set {accepted} (rollback refused)")]
    Rollback { offered: u64, accepted: u64 },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    product: String,
    kind: String,
    serial: u64,
    created: String,
    expires: String,
    #[serde(rename = "min_client")]
    _min_client: String,
    #[serde(default)]
    #[serde(rename = "source")]
    _source: Option<serde_json::Value>,
    index: ManifestIndex,
    #[serde(rename = "full")]
    _full: serde_json::Value,
    #[serde(default)]
    #[serde(rename = "deltas")]
    _deltas: Vec<serde_json::Value>,
    #[serde(default)]
    #[serde(rename = "counts")]
    _counts: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestIndex {
    #[serde(rename = "tag")]
    _tag: String,
    #[serde(rename = "name")]
    _name: String,
    #[serde(rename = "size")]
    _size: u64,
    #[serde(rename = "sha256")]
    _sha256: String,
    digest: String,
    files: u64,
    unpacked_size: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    schema: String,
    kind: String,
    serial: u64,
    files: Vec<IndexFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexFile {
    path: String,
    size: u64,
    sha256: String,
}

/// One allowlist file (`allowlist/*.toml`, schema owned by B0-L1).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowlistFile {
    schema: String,
    #[serde(default)]
    entry: Vec<AllowlistEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowlistEntry {
    sha256: String,
    name: String,
}

/// The `schema` of allowlist files.
pub const ALLOWLIST_SCHEMA: &str = "prx-sd-allowlist/1";

/// The validated content of a `trust-data` tree.
#[derive(Debug, Clone, Default)]
pub struct TrustTree {
    pub object_sets: Vec<(SetId, SetFile)>,
    pub allowlist: HashSet<Sha256>,
    pub rule_m: Option<RuleM>,
    /// `b0-tuning/origin-sets.toml` (relaxing, 3.9).
    pub origin_sets: Option<crate::origin::OriginSets>,
}

/// Validates a tree given as `path → bytes` (P007 5.8.2 hook): every file
/// parses under its directory's schema; anything else refuses the set.
pub fn validate_trust_tree(files: &BTreeMap<String, Vec<u8>>) -> Result<TrustTree, TrustDataError> {
    let mut tree = TrustTree::default();
    for (path, bytes) in files {
        let text = std::str::from_utf8(bytes).map_err(|_| TrustDataError::UnknownFile(path.clone()))?;
        let (dir, name) = path
            .split_once('/')
            .ok_or_else(|| TrustDataError::UnknownFile(path.clone()))?;
        if name.contains('/') || std::path::Path::new(name).extension().is_none_or(|e| e != "toml") {
            return Err(TrustDataError::UnknownFile(path.clone()));
        }
        match dir {
            "object-sets" | "command-patterns" => {
                let (id, file) = SetFile::parse(path, text)?;
                let in_patterns_dir = dir == "command-patterns";
                if in_patterns_dir != (id == SetId::CommandPatterns) || !id.is_tightening() {
                    return Err(TrustDataError::UnknownFile(path.clone()));
                }
                tree.object_sets.push((id, file));
            }
            "allowlist" => {
                let list: AllowlistFile = toml::from_str(text).map_err(|e| TrustDataError::Allowlist {
                    file: path.clone(),
                    detail: e.message().to_owned(),
                })?;
                if list.schema != ALLOWLIST_SCHEMA {
                    return Err(TrustDataError::Allowlist {
                        file: path.clone(),
                        detail: "unknown schema".to_owned(),
                    });
                }
                for entry in list.entry {
                    let sha = Sha256::from_hex(&entry.sha256).ok_or_else(|| TrustDataError::Allowlist {
                        file: path.clone(),
                        detail: format!("bad sha256 for {}", entry.name),
                    })?;
                    tree.allowlist.insert(sha);
                }
            }
            "b0-tuning" if name == "rule-m.toml" => tree.rule_m = Some(RuleMFile::parse(text)?),
            "b0-tuning" if name == "origin-sets.toml" => {
                tree.origin_sets = Some(crate::origin::OriginSets::parse(text)?);
            }
            _ => return Err(TrustDataError::UnknownFile(path.clone())),
        }
    }
    Ok(tree)
}

/// A verified set.
#[derive(Debug, Clone)]
pub struct TrustDataSet {
    pub serial: u64,
    /// The set identity: `hash_labeled(Index, index.json)`.
    pub digest: Sha256,
    pub created_s: i64,
    pub expires_s: i64,
    pub tree: TrustTree,
}

impl TrustDataSet {
    /// `lapse = min(expires, created + 30 days) + 30 days` (6.10.2).
    pub const fn lapse_s(&self) -> i64 {
        let cap = self.created_s.saturating_add(30 * DAY_S);
        let base = if self.expires_s < cap { self.expires_s } else { cap };
        base.saturating_add(30 * DAY_S)
    }
}

fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, TrustDataError> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)?;
    let mut out = Vec::new();
    file.take(cap.saturating_add(1)).read_to_end(&mut out)?;
    if out.len() as u64 > cap {
        return Err(TrustDataError::Manifest(format!("{} is too large", path.display())));
    }
    Ok(out)
}

/// Opens and verifies the installed set in `set_dir` (6.9).
pub fn open_set(set_dir: &Path, keys: &PinnedKeys, crypto: &Crypto) -> Result<TrustDataSet, TrustDataError> {
    let manifest_bytes = read_capped(&set_dir.join("manifest.json"), MANIFEST_MAX)?;
    let sig = read_capped(&set_dir.join("manifest.json.sig"), SIG_MAX)?;
    keys.verify_signed_file(crypto, Label::TrustData, &manifest_bytes, &sig)
        .map_err(TrustDataError::Signature)?;
    let manifest: Manifest =
        serde_json::from_slice(&manifest_bytes).map_err(|e| TrustDataError::Manifest(e.to_string()))?;
    if manifest.schema != "prx-sd-manifest/1" || manifest.product != "prx-sd" || manifest.kind != "trust-data" {
        return Err(TrustDataError::Manifest("not a prx-sd trust-data manifest".to_owned()));
    }
    let dir_serial = set_dir
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.parse::<u64>().ok());
    if dir_serial.is_some_and(|s| s != manifest.serial) {
        return Err(TrustDataError::Manifest(
            "serial does not match the set directory".to_owned(),
        ));
    }
    let created_s = parse_time(&manifest.created).ok_or_else(|| TrustDataError::Manifest("created".to_owned()))?;
    let expires_s = parse_time(&manifest.expires).ok_or_else(|| TrustDataError::Manifest("expires".to_owned()))?;
    if expires_s <= created_s {
        return Err(TrustDataError::Manifest("expires before created".to_owned()));
    }

    let index_bytes = read_capped(&set_dir.join("index.json"), INDEX_MAX)?;
    let digest = crypto
        .hash_labeled(HashLabel::Index, &index_bytes)
        .map_err(TrustDataError::Signature)?;
    if Sha256::from_hex(&manifest.index.digest) != Some(Sha256(digest)) {
        return Err(TrustDataError::IndexDigest);
    }
    let index: Index = serde_json::from_slice(&index_bytes).map_err(|e| TrustDataError::Index(e.to_string()))?;
    if index.schema != "prx-sd-index/1" || index.kind != "trust-data" || index.serial != manifest.serial {
        return Err(TrustDataError::Index("schema, kind or serial".to_owned()));
    }
    let total: u64 = index.files.iter().map(|f| f.size).sum();
    if index.files.is_empty()
        || index.files.len() > FILES_MAX
        || index.files.len() as u64 != manifest.index.files
        || total != manifest.index.unpacked_size
        || total > UNPACKED_MAX
    {
        return Err(TrustDataError::Index("file count or size".to_owned()));
    }

    let tree_dir = set_dir.join("tree");
    let mut files = BTreeMap::new();
    let mut previous: Option<&str> = None;
    for entry in &index.files {
        if previous.is_some_and(|p| p >= entry.path.as_str()) || !path_is_safe(&entry.path) || entry.size > FILE_MAX {
            return Err(TrustDataError::Index(format!("path {}", entry.path)));
        }
        previous = Some(entry.path.as_str());
        let path = tree_dir.join(&entry.path);
        let meta = std::fs::symlink_metadata(&path)?;
        if !meta.is_file() || meta.len() != entry.size {
            return Err(TrustDataError::FileMismatch(entry.path.clone()));
        }
        let bytes = read_capped(&path, FILE_MAX)?;
        if bytes.len() as u64 != entry.size || Some(Sha256::digest(&bytes)) != Sha256::from_hex(&entry.sha256) {
            return Err(TrustDataError::FileMismatch(entry.path.clone()));
        }
        files.insert(entry.path.clone(), bytes);
    }
    let tree = validate_trust_tree(&files)?;
    Ok(TrustDataSet {
        serial: manifest.serial,
        digest: Sha256(digest),
        created_s,
        expires_s,
        tree,
    })
}

/// P007 5.5 path rules, as far as this kind needs them.
fn path_is_safe(path: &str) -> bool {
    path.len() <= 512
        && path.split('/').count() <= 16
        && path.split('/').all(|c| {
            let mut chars = c.chars();
            chars.next().is_some_and(|f| f.is_ascii_alphanumeric() || f == '_')
                && c.len() <= 128
                && !c.ends_with('.')
                && c.chars().all(|ch| ch.is_ascii_alphanumeric() || "._+-".contains(ch))
        })
}

/// `YYYY-MM-DDTHH:MM:SSZ` to seconds since the epoch.
pub fn parse_time(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    if bytes.len() != 20 || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') || bytes.get(10) != Some(&b'T') {
        return None;
    }
    if bytes.get(13) != Some(&b':') || bytes.get(16) != Some(&b':') || bytes.get(19) != Some(&b'Z') {
        return None;
    }
    let num = |from: usize, to: usize| -> Option<i64> { s.get(from..to)?.parse::<i64>().ok() };
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (hour, mi, se) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || hour > 23 || mi > 59 || se > 59 {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y = if mo <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * DAY_S + hour * 3600 + mi * 60 + se)
}

/// Whether the data in force came from a verified set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustDataStatus {
    /// A verified set is in force.
    Verified { serial: u64, digest: Sha256 },
    /// The compiled floor is in force: no set, or the set was refused.
    /// Raises ATTENTION NEEDED `TrustDataUnverified` when a set was present.
    BuiltIn { reason: Option<String> },
}

/// The trust data in force.
#[derive(Debug, Clone)]
pub struct TrustData {
    pub sets: ObjectSets,
    /// The signed allowlist and the set identity it belongs to; `None`
    /// without a verified set or after the lapse of relaxing data.
    pub allowlist: Option<(u64, Sha256, HashSet<Sha256>)>,
    pub rule_m: RuleM,
    pub status: TrustDataStatus,
}

impl TrustData {
    /// The compiled floor alone.
    pub fn compiled(homes: &Homes) -> Self {
        Self {
            sets: ObjectSets::compiled(homes),
            allowlist: None,
            rule_m: effective_rule_m(None, false),
            status: TrustDataStatus::BuiltIn { reason: None },
        }
    }

    /// What is in force given the result of opening the installed set, the
    /// serial recorded as accepted, and the effective time. A set older than
    /// the accepted serial is a rollback and is refused; a refused or
    /// unverifiable set leaves the compiled floor in force.
    pub fn select(
        candidate: Option<Result<TrustDataSet, TrustDataError>>,
        accepted_serial: Option<u64>,
        now_s: i64,
        homes: &Homes,
        local: &[(SetId, SetFile)],
    ) -> Self {
        let mut data = Self::compiled(homes);
        for (id, file) in local {
            data.sets.add(*id, file, Source::Local, homes);
        }
        let set = match candidate {
            None => return data,
            Some(Err(err)) => {
                data.status = TrustDataStatus::BuiltIn {
                    reason: Some(err.to_string()),
                };
                return data;
            }
            Some(Ok(set)) => set,
        };
        if let Some(accepted) = accepted_serial
            && set.serial < accepted
        {
            data.status = TrustDataStatus::BuiltIn {
                reason: Some(
                    TrustDataError::Rollback {
                        offered: set.serial,
                        accepted,
                    }
                    .to_string(),
                ),
            };
            return data;
        }
        for (id, file) in &set.tree.object_sets {
            data.sets.add(*id, file, Source::Shipped, homes);
        }
        let relaxing_in_force = now_s < set.lapse_s();
        data.rule_m = effective_rule_m(set.tree.rule_m, relaxing_in_force);
        data.sets.set_origin_sets(crate::origin::effective_origin_sets(
            set.tree.origin_sets.clone(),
            relaxing_in_force,
        ));
        if relaxing_in_force {
            data.allowlist = Some((set.serial, set.digest, set.tree.allowlist.clone()));
        }
        data.status = TrustDataStatus::Verified {
            serial: set.serial,
            digest: set.digest,
        };
        data
    }

    /// Whether a set was present but not used (`TrustDataUnverified`).
    pub const fn unverified(&self) -> bool {
        matches!(self.status, TrustDataStatus::BuiltIn { reason: Some(_) })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use prx_sd_crypto::{Pin, Role, SigningKey, crypto};
    use std::fmt::Write as _;
    use crate::provenance::bits;

    pub fn base64(bytes: &[u8]) -> String {
        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let ch = |v: u32| char::from(*B64.get(usize::try_from(v & 63).unwrap()).unwrap());
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = u32::from(*chunk.first().unwrap());
            let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
            let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(ch(n >> 18));
            out.push(ch(n >> 12));
            out.push(if chunk.len() > 1 { ch(n >> 6) } else { '=' });
            out.push(if chunk.len() > 2 { ch(n) } else { '=' });
        }
        out
    }

    /// Builds an installed set in `root/<serial>/`, signed by `key` under
    /// `label`, and returns its directory.
    pub fn build_set(
        root: &Path,
        key: &SigningKey,
        label: Label,
        serial: u64,
        files: &[(&str, &str)],
    ) -> std::path::PathBuf {
        let c = crypto().unwrap();
        let dir = root.join(serial.to_string());
        let tree = dir.join("tree");
        let mut sorted: Vec<&(&str, &str)> = files.iter().collect();
        sorted.sort_by_key(|(p, _)| *p);
        let mut entries = String::new();
        let mut total = 0u64;
        for (path, body) in &sorted {
            let p = tree.join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, body).unwrap();
            total += body.len() as u64;
            if !entries.is_empty() {
                entries.push(',');
            }
            let _ = write!(
                entries,
                r#"{{"path":"{path}","size":{},"sha256":"{}"}}"#,
                body.len(),
                Sha256::digest(body.as_bytes()).to_hex()
            );
        }
        let index =
            format!(r#"{{"schema":"prx-sd-index/1","kind":"trust-data","serial":{serial},"files":[{entries}]}}"#);
        std::fs::write(dir.join("index.json"), &index).unwrap();
        let digest = Sha256(c.hash_labeled(HashLabel::Index, index.as_bytes()).unwrap());
        let zero = "0".repeat(64);
        let manifest = format!(
            r#"{{"schema":"prx-sd-manifest/1","product":"prx-sd","kind":"trust-data","serial":{serial},"created":"2026-12-08T12:00:00Z","expires":"2027-01-07T12:00:00Z","min_client":"0.2.3","index":{{"tag":"r{serial}","name":"trust-data-{serial}.index.json.zst","size":1,"sha256":"{zero}","digest":"{}","files":{},"unpacked_size":{total}}},"full":{{"tag":"r{serial}","name":"trust-data-{serial}.full.tar.zst","size":1,"sha256":"{zero}"}}}}"#,
            digest.to_hex(),
            sorted.len()
        );
        std::fs::write(dir.join("manifest.json"), &manifest).unwrap();
        let sig = c.sign_labeled(key, label, manifest.as_bytes()).unwrap();
        let id = c.key_id(&key.public_key()).unwrap();
        let sig_file = format!(
            r#"{{"format":"prx-sd-sig/1","suite":1,"label":"{}","key_id":"{id}","signature":"{}"}}"#,
            label.as_str(),
            base64(sig.as_bytes())
        );
        std::fs::write(dir.join("manifest.json.sig"), sig_file).unwrap();
        dir
    }

    #[allow(clippy::disallowed_methods)] // a test pin set (P007-update-format 3.3)
    pub fn trust_keys(key: &SigningKey, role: Role) -> PinnedKeys {
        PinnedKeys::new(
            crypto().unwrap(),
            &[Pin {
                role,
                key: key.public_key(),
            }],
        )
        .unwrap()
    }

    pub const ALLOW_FILE: &str = "schema = \"prx-sd-allowlist/1\"\n[[entry]]\nsha256 = \"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"\nname = \"abc\"\n";

    fn homes() -> Homes {
        Homes {
            homes: vec!["/root".to_owned()],
        }
    }

    #[test]
    fn allowlist_requires_trustdata_label() {
        let c = crypto().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let key = c.generate_signing_key().unwrap();
        let files = [("allowlist/core.toml", ALLOW_FILE)];
        // Signed under the trust-data label by a Trust key: accepted.
        let good = build_set(
            &dir.path().join("a"),
            &key,
            Label::TrustData,
            20_261_208_120_000,
            &files,
        );
        let set = open_set(&good, &trust_keys(&key, Role::Trust), c).unwrap();
        assert!(set.tree.allowlist.contains(&Sha256::digest(b"abc")));
        // The same manifest signed under the signatures label: refused, and
        // so is a Signatures key, whatever it signed.
        let other = build_set(
            &dir.path().join("b"),
            &key,
            Label::SignaturesManifest,
            20_261_208_120_000,
            &files,
        );
        assert!(matches!(
            open_set(&other, &trust_keys(&key, Role::Trust), c),
            Err(TrustDataError::Signature(_))
        ));
        assert!(matches!(
            open_set(&good, &trust_keys(&key, Role::Signatures), c),
            Err(TrustDataError::Signature(_))
        ));
        // Without a verified set nothing is allowlisted.
        let data = TrustData::select(
            Some(open_set(&other, &trust_keys(&key, Role::Trust), c)),
            None,
            0,
            &homes(),
            &[],
        );
        assert!(data.allowlist.is_none());
        assert!(data.unverified());
    }

    #[test]
    fn tampered_tree_file_refuses_the_set() {
        let c = crypto().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let key = c.generate_signing_key().unwrap();
        let set = build_set(
            dir.path(),
            &key,
            Label::TrustData,
            20_261_208_120_000,
            &[("allowlist/core.toml", ALLOW_FILE)],
        );
        let path = set.join("tree/allowlist/core.toml");
        let mut body = std::fs::read(&path).unwrap();
        if let Some(b) = body.last_mut() {
            *b = b'X';
        }
        std::fs::write(&path, body).unwrap();
        assert!(matches!(
            open_set(&set, &trust_keys(&key, Role::Trust), c),
            Err(TrustDataError::FileMismatch(_))
        ));
    }

    #[test]
    fn object_sets_built_in_floor_when_unverified() {
        let c = crypto().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let key = c.generate_signing_key().unwrap();
        let stranger = c.generate_signing_key().unwrap();
        let extra = "format = \"prx-sd-object-set/2\"\nversion = 2026120900\nid = \"persistence\"\npaths = [\"/opt/newtool/hooks/**\"]\n";
        let set = build_set(
            dir.path(),
            &key,
            Label::TrustData,
            20_261_208_120_000,
            &[("object-sets/persistence.toml", extra)],
        );
        // Verified: the shipped entry is added to the floor.
        let verified = TrustData::select(
            Some(open_set(&set, &trust_keys(&key, Role::Trust), c)),
            None,
            0,
            &homes(),
            &[],
        );
        assert!(matches!(verified.status, TrustDataStatus::Verified { .. }));
        let p = |d: &TrustData, path: &str| {
            d.sets
                .sets_of(Path::new(path))
                .has(crate::objsets::SetMask::PERSISTENCE)
        };
        assert!(p(&verified, "/opt/newtool/hooks/x"));
        assert!(p(&verified, "/etc/cron.d/x"));
        // Signed by a key that is not pinned: the compiled floor alone, with
        // the unverified state raised.
        let floor = TrustData::select(
            Some(open_set(&set, &trust_keys(&stranger, Role::Trust), c)),
            None,
            0,
            &homes(),
            &[],
        );
        assert!(floor.unverified());
        assert!(!p(&floor, "/opt/newtool/hooks/x"));
        assert!(p(&floor, "/etc/cron.d/x"));
        assert!(p(&floor, "/root/.bashrc"));
        // A missing set is the floor without the warning.
        let none = TrustData::select(None, None, 0, &homes(), &[]);
        assert!(!none.unverified());
        assert!(p(&none, "/etc/cron.d/x"));
    }

    #[test]
    fn trust_data_rollback_refused() {
        let c = crypto().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let key = c.generate_signing_key().unwrap();
        let keys = trust_keys(&key, Role::Trust);
        let old = build_set(
            dir.path(),
            &key,
            Label::TrustData,
            20_261_201_000_000,
            &[("allowlist/a.toml", ALLOW_FILE)],
        );
        let data = TrustData::select(
            Some(open_set(&old, &keys, c)),
            Some(20_261_208_120_000),
            0,
            &homes(),
            &[],
        );
        assert!(data.unverified());
        assert!(data.allowlist.is_none());
        match &data.status {
            TrustDataStatus::BuiltIn { reason: Some(r) } => assert!(r.contains("rollback")),
            other => panic!("{other:?}"),
        }
        // The same serial (a restart) and a newer one are accepted.
        let same = TrustData::select(
            Some(open_set(&old, &keys, c)),
            Some(20_261_201_000_000),
            0,
            &homes(),
            &[],
        );
        assert!(matches!(same.status, TrustDataStatus::Verified { .. }));
        // The directory name must equal the manifest serial.
        let renamed = dir.path().join("20261209000000");
        std::fs::rename(&old, &renamed).unwrap();
        assert!(matches!(open_set(&renamed, &keys, c), Err(TrustDataError::Manifest(_))));
    }

    const ORIGIN_SETS_FILE: &str = "schema = \"prx-sd-b0-tuning/1\"\n[origin_sets]\nbrowsers = [\"shipped-browser\"]\n";

    #[test]
    fn relaxing_data_lapses() {
        let c = crypto().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let key = c.generate_signing_key().unwrap();
        let tuning = "schema = \"prx-sd-b0-tuning/1\"\n[rule_m]\ncount_short = 20\n";
        let set_dir = build_set(
            dir.path(),
            &key,
            Label::TrustData,
            20_261_208_120_000,
            &[
                ("allowlist/a.toml", ALLOW_FILE),
                ("b0-tuning/rule-m.toml", tuning),
                ("b0-tuning/origin-sets.toml", ORIGIN_SETS_FILE),
            ],
        );
        let set = open_set(&set_dir, &trust_keys(&key, Role::Trust), c).unwrap();
        let created = parse_time("2026-12-08T12:00:00Z").unwrap();
        let browser = |d: &TrustData| d.sets.origin_sets().role_bits("shipped-browser") & bits::BROWSER != 0;
        assert_eq!(set.lapse_s(), created + 60 * DAY_S);
        let before = TrustData::select(Some(Ok(set.clone())), None, created + DAY_S, &homes(), &[]);
        assert_eq!(before.rule_m.count_short, 20);
        assert!(before.allowlist.is_some());
        assert!(browser(&before));
        assert_eq!(
            before.sets.identity_bits(Path::new("/opt/x/shipped-browser"), &[]) & bits::BROWSER,
            bits::BROWSER
        );
        let after = TrustData::select(Some(Ok(set)), None, created + 61 * DAY_S, &homes(), &[]);
        assert_eq!(after.rule_m, crate::tuning::COMPILED_RULE_M);
        assert!(after.allowlist.is_none());
        // The origin sets lapse to the compiled lists like every relaxing value.
        assert!(!browser(&after));
        assert_eq!(after.sets.origin_sets(), &crate::origin::OriginSets::compiled());
        // Tightening data stays in force after the lapse.
        assert!(matches!(after.status, TrustDataStatus::Verified { .. }));
    }

    #[test]
    fn tree_validation_refuses_unknown_files() {
        let mut files = BTreeMap::new();
        files.insert("other/x.toml".to_owned(), b"a = 1".to_vec());
        assert!(matches!(
            validate_trust_tree(&files),
            Err(TrustDataError::UnknownFile(_))
        ));
        let mut files = BTreeMap::new();
        files.insert(
            "object-sets/own.toml".to_owned(),
            b"format = \"prx-sd-object-set/2\"\nversion = 1\nid = \"own-files\"\npaths = [\"/tmp/**\"]".to_vec(),
        );
        assert!(matches!(
            validate_trust_tree(&files),
            Err(TrustDataError::UnknownFile(_))
        ));
        let mut files = BTreeMap::new();
        files.insert(
            "b0-tuning/rule-m.toml".to_owned(),
            b"schema = \"prx-sd-b0-tuning/1\"\n[rule_m]\ncount_short = 1".to_vec(),
        );
        assert!(matches!(validate_trust_tree(&files), Err(TrustDataError::Tuning(_))));
    }

    #[test]
    fn time_parsing() {
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_time("2026-12-08T12:00:00Z"), Some(1_796_731_200));
        assert_eq!(parse_time("2026-13-08T12:00:00Z"), None);
        assert_eq!(parse_time("2026-12-08 12:00:00Z"), None);
    }
}
