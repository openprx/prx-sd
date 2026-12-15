//! Origin capture and entry points (design 3.9, batch B0-L6).
//!
//! The kernel reports two things to the service (`prx-sd-realtime`,
//! `origin_capture`): the creation of a regular file by a process worth
//! recording, and every change of `user.xdg.origin.url`. This module turns
//! them into the creation journal (LMDB `created`, design 1.3) and, at an
//! identity's first exec, into its provenance [`Origin`]:
//!
//! | First match | Origin |
//! |---|---|
//! | creator in `browsers` or `mail-clients`, not governed | `Download { creator_exe, host }` |
//! | object network-derived (TR-5 mark), or creator running network code (`PT_NETPIPE`) | `NetworkPipe { writer_exe }` |
//! | creator governed | `Extracted { parent: creator identity }` |
//! | creator in `toolchains` | `LocalBuild { toolchain_exe }` |
//! | creator in `archive-tools` | `Extracted { parent: None }` |
//! | object on removable media | `RemovableMedia { fs_uuid }` |
//! | otherwise | `Unknown` |
//!
//! The host comes from `user.xdg.origin.url` only when the creating program
//! itself set it, and a change of that attribute by any other program, or by
//! a governed process, invalidates it for good (S6).
//!
//! Origin never grants trust: every identity this module labels stays
//! `untrusted` until something in design 1.1 establishes trust. It feeds the
//! prompt text and the per-lineage prompt cap of B0-L7 ([`OriginJournal::lineage_root`]).

use serde::{Deserialize, Serialize};

use crate::bounded::{BoundedStr, Sha256};
use crate::key::{IdentityKey, ObjKey};
use crate::pattern;
use crate::provenance::{Origin, Provenance, TrustClass, bits};
use crate::store::{StoreError, TrustStore};

/// The extended attribute browsers set on downloads.
pub const ORIGIN_URL_XATTR: &str = crate::baseline::ORIGIN_URL_XATTR;

/// The digest recorded for a creator whose content digest is not known
/// (no provenance record with a SHA-256). The prompt then names the program
/// from the journal's identity instead.
pub const UNKNOWN_EXE: Sha256 = Sha256([0; 32]);

/// A host name as the prompt shows it (URL reduced to the host, P000 2.7).
pub type Host = BoundedStr<253>;

// ── Roles and the origin sets ───────────────────────────────────────────────

/// The origin set a trusted executable belongs to (identity bits, 1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OriginRole {
    Browser,
    MailClient,
    ArchiveTool,
    Toolchain,
}

impl OriginRole {
    /// Every role, in precedence order.
    pub const ALL: [Self; 4] = [Self::Browser, Self::MailClient, Self::ArchiveTool, Self::Toolchain];

    /// The identity bit of the role.
    pub const fn bit(self) -> u16 {
        match self {
            Self::Browser => bits::BROWSER,
            Self::MailClient => bits::MAIL_CLIENT,
            Self::ArchiveTool => bits::ARCHIVE_TOOL,
            Self::Toolchain => bits::TOOLCHAIN,
        }
    }

    /// The role an identity word carries (the low 16 bits are the identity
    /// bits; the kernel word adds the grammar and tool ids above them). A
    /// name in two sets takes the first role of [`Self::ALL`].
    pub fn of_word(word: u32) -> Option<Self> {
        let id_bits = u16::try_from(word & 0xffff).unwrap_or(0);
        Self::ALL.into_iter().find(|r| id_bits & r.bit() != 0)
    }

    /// The set name in `origin-sets.toml`.
    pub const fn set_name(self) -> &'static str {
        match self {
            Self::Browser => "browsers",
            Self::MailClient => "mail_clients",
            Self::ArchiveTool => "archive_tools",
            Self::Toolchain => "toolchains",
        }
    }

    /// Whether files the role creates are downloads (`Download`).
    pub const fn downloads(self) -> bool {
        matches!(self, Self::Browser | Self::MailClient)
    }
}

/// The schema tag of every `b0-tuning` file.
pub const TUNING_SCHEMA: &str = "prx-sd-b0-tuning/1";
/// Most names one shipped list may carry.
pub const MAX_NAMES_PER_ROLE: usize = 256;
/// Longest name a shipped list may carry.
pub const MAX_NAME_LEN: usize = 64;

const COMPILED_ORIGIN_SETS: &str = include_str!("../data/b0-tuning/origin-sets.toml");

/// The origin sets in force (design 1.6 `b0-tuning/origin-sets.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OriginSets {
    browsers: Vec<String>,
    mail_clients: Vec<String>,
    archive_tools: Vec<String>,
    toolchains: Vec<String>,
}

/// An origin-sets file that is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OriginSetsError {
    #[error("b0-tuning/origin-sets.toml: {0}")]
    Parse(String),
    #[error("b0-tuning/origin-sets.toml: `{role}` holds an invalid name {name:?}")]
    BadName { role: &'static str, name: String },
    #[error("b0-tuning/origin-sets.toml: `{0}` holds more than {MAX_NAMES_PER_ROLE} names")]
    TooMany(&'static str),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OriginSetsFile {
    schema: String,
    origin_sets: OriginSetsValues,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OriginSetsValues {
    browsers: Option<Vec<String>>,
    mail_clients: Option<Vec<String>>,
    archive_tools: Option<Vec<String>>,
    toolchains: Option<Vec<String>>,
}

/// A name a list may hold: one path component of letters, digits, `.`, `_`,
/// `+`, `-` and the wildcards `*` and `?`, not only wildcards.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-' | b'*' | b'?'))
        && name.bytes().any(|b| !matches!(b, b'*' | b'?' | b'.'))
}

impl OriginSets {
    /// The compiled floor (`data/b0-tuning/origin-sets.toml`). The file is
    /// covered by a test; if it ever failed to parse, the lists would be empty,
    /// which labels every file `Unknown` and never widens anything.
    pub fn compiled() -> Self {
        Self::parse_over(COMPILED_ORIGIN_SETS, &Self::default()).unwrap_or_default()
    }

    /// Parses a shipped file; a list the file leaves out keeps the compiled
    /// one. A file with an invalid name, too many names, another schema or an
    /// unknown key is refused as a whole.
    pub fn parse(text: &str) -> Result<Self, OriginSetsError> {
        Self::parse_over(text, &Self::compiled())
    }

    fn parse_over(text: &str, base: &Self) -> Result<Self, OriginSetsError> {
        let file: OriginSetsFile = toml::from_str(text).map_err(|e| OriginSetsError::Parse(e.message().to_owned()))?;
        if file.schema != TUNING_SCHEMA {
            return Err(OriginSetsError::Parse(format!("unknown schema {:?}", file.schema)));
        }
        let v = file.origin_sets;
        let pick = |role: OriginRole, list: Option<Vec<String>>| -> Result<Vec<String>, OriginSetsError> {
            let Some(list) = list else {
                return Ok(base.names(role).to_vec());
            };
            if list.len() > MAX_NAMES_PER_ROLE {
                return Err(OriginSetsError::TooMany(role.set_name()));
            }
            if let Some(bad) = list.iter().find(|n| !valid_name(n)) {
                return Err(OriginSetsError::BadName {
                    role: role.set_name(),
                    name: bad.clone(),
                });
            }
            Ok(list)
        };
        Ok(Self {
            browsers: pick(OriginRole::Browser, v.browsers)?,
            mail_clients: pick(OriginRole::MailClient, v.mail_clients)?,
            archive_tools: pick(OriginRole::ArchiveTool, v.archive_tools)?,
            toolchains: pick(OriginRole::Toolchain, v.toolchains)?,
        })
    }

    /// The names of one list.
    pub fn names(&self, role: OriginRole) -> &[String] {
        match role {
            OriginRole::Browser => &self.browsers,
            OriginRole::MailClient => &self.mail_clients,
            OriginRole::ArchiveTool => &self.archive_tools,
            OriginRole::Toolchain => &self.toolchains,
        }
    }

    /// The role bits of an executable by its resolved basename.
    pub fn role_bits(&self, name: &str) -> u16 {
        OriginRole::ALL
            .into_iter()
            .filter(|r| self.names(*r).iter().any(|p| pattern::name_matches(p, name)))
            .fold(0, |acc, r| acc | r.bit())
    }
}

/// The lists in force: the shipped ones while the relaxing data is in force,
/// else the compiled ones (as for rule M, `crate::tuning`).
pub fn effective_origin_sets(shipped: Option<OriginSets>, relaxing_in_force: bool) -> OriginSets {
    match shipped {
        Some(sets) if relaxing_in_force => sets,
        _ => OriginSets::compiled(),
    }
}

// ── The host of `user.xdg.origin.url` ───────────────────────────────────────

/// The host of a URL as browsers store it in `user.xdg.origin.url`,
/// lower-cased, without user information, port or a trailing dot.
///
/// Only `http`, `https`, `ftp` and `ftps` URLs carry a host, also behind
/// one `blob:` prefix. Anything else (`data:`, `file:`, a relative or
/// malformed value, a percent-encoded or non-ASCII host, a label longer than
/// 63 bytes, a host longer than 253) has none: the prompt then says
/// "downloaded with `<browser>`" without a host, never a guessed one.
pub fn host_of_url(value: &[u8]) -> Option<Host> {
    let text = std::str::from_utf8(value).ok()?;
    let text = text.trim_end_matches(['\0', '\n', '\r', ' ']);
    let text = text.strip_prefix("blob:").unwrap_or(text);
    let (scheme, rest) = text.split_once("://")?;
    if !["http", "https", "ftp", "ftps"]
        .iter()
        .any(|s| s.eq_ignore_ascii_case(scheme))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(v6) = host_port.strip_prefix('[') {
        let (inner, after) = v6.split_once(']')?;
        if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.')) {
            return None;
        }
        port_ok(after)?;
        format!("[{}]", inner.to_ascii_lowercase())
    } else {
        let (name, port) = match host_port.split_once(':') {
            Some((name, port)) => (name, Some(port)),
            None => (host_port, None),
        };
        if let Some(port) = port
            && !port_digits_ok(port)
        {
            return None;
        }
        let name = name.strip_suffix('.').unwrap_or(name);
        let labels_ok = !name.is_empty()
            && name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            });
        if !labels_ok {
            return None;
        }
        name.to_ascii_lowercase()
    };
    BoundedStr::new(&host)
}

/// `Some` for an empty suffix or `:<digits>` (at most 5 digits; an empty
/// port is allowed, as in the URL standard).
fn port_ok(after: &str) -> Option<()> {
    match after.strip_prefix(':') {
        None if after.is_empty() => Some(()),
        Some(p) if port_digits_ok(p) => Some(()),
        _ => None,
    }
}

/// An empty port (the scheme's default) or a decimal one up to 65535.
fn port_digits_ok(p: &str) -> bool {
    p.is_empty() || (p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok())
}

// ── The creation journal ────────────────────────────────────────────────────

/// What the kernel reported about the process behind an event (the creator
/// of a file, or the process that changed its origin attribute).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Actor {
    /// The identity of its executable, in the store's key form (the service
    /// translates the kernel's filesystem number with
    /// [`crate::FsTable::stored_key`]); `None` when it has none.
    pub exe: Option<IdentityKey>,
    /// Its identity word (`entry_proc.id_bits`: identity bits in the low 16).
    pub id_word: u32,
    /// Governed (design 1.4).
    pub governed: bool,
    /// Runs code that arrived through network data (`PT_NETPIPE`, TR-5, TR-5b).
    pub netpipe: bool,
    /// Its tree id, 0 when not governed.
    pub tree_id: u64,
    pub tgid: u32,
    /// `start_boottime` of its thread-group leader (ns).
    pub start_boottime: u64,
}

impl Actor {
    /// The origin role of a process that is not governed.
    pub fn role(&self) -> Option<OriginRole> {
        if self.governed {
            None
        } else {
            OriginRole::of_word(self.id_word)
        }
    }

    /// Whether its creations go into the journal: governed, running network
    /// code, or carrying an origin role. The kernel applies the same filter;
    /// this repeats it for any other source.
    pub fn worth_recording(&self) -> bool {
        self.governed || self.netpipe || self.role().is_some()
    }
}

/// The host recorded for a created object (S6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostState {
    /// No host: the creator set none, or set one without a host.
    Absent,
    /// Set by the creating program itself.
    Captured(Host),
    /// Another program, or a governed process, changed the attribute; no host
    /// is ever taken from it again for this object.
    Invalidated,
}

/// One journal record (`created` value, design 1.3 and 3.9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreationRecord {
    /// The creator's executable identity (store key form).
    pub creator_exe: Option<IdentityKey>,
    /// The creator's origin role; `None` when governed or without a role.
    pub role: Option<OriginRole>,
    pub governed: bool,
    /// The creator ran code that arrived through network data.
    pub netpipe: bool,
    /// The creator's tree id, 0 when not governed.
    pub tree_id: u64,
    pub tgid: u32,
    /// `start_boottime` of the creator (ns): with `tgid`, the process.
    pub pid_start: u64,
    /// When the object was created (UTC ms).
    pub time_ms: i64,
    pub host: HostState,
    /// Last change of this record (UTC ms): LRU order and the 30-day expiry.
    pub touched_ms: i64,
}

/// What a change of `user.xdg.origin.url` did to a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XattrOutcome {
    /// The creating program set a host.
    Captured,
    /// The creating program set a value without a host, or removed it.
    Cleared,
    /// Another program, or a governed process, changed it: invalidated.
    Invalidated,
    /// Already invalidated, or no record for the object.
    Unchanged,
}

impl CreationRecord {
    /// The record of an object `actor` just created.
    pub fn created(actor: &Actor, time_ms: i64) -> Self {
        Self {
            creator_exe: actor.exe,
            role: actor.role(),
            governed: actor.governed,
            netpipe: actor.netpipe,
            tree_id: actor.tree_id,
            tgid: actor.tgid,
            pid_start: actor.start_boottime,
            time_ms,
            host: HostState::Absent,
            touched_ms: time_ms,
        }
    }

    /// Whether `setter` runs the creating program: same executable identity,
    /// neither of them governed, and the creator's role is a downloading one.
    /// Matching by identity rather than by process lets a browser's helper
    /// process (same executable) set the attribute after the download.
    pub fn set_by_creator(&self, setter: &Actor) -> bool {
        !self.governed
            && !setter.governed
            && self.role.is_some_and(OriginRole::downloads)
            && self.creator_exe.is_some()
            && setter.exe == self.creator_exe
    }

    /// Applies a change of `user.xdg.origin.url` by `setter`: `value` is the
    /// new value, or `None` when the attribute was removed.
    pub fn on_origin_xattr(&mut self, setter: &Actor, value: Option<&[u8]>, now_ms: i64) -> XattrOutcome {
        if self.host == HostState::Invalidated {
            return XattrOutcome::Unchanged;
        }
        self.touched_ms = now_ms;
        if !self.set_by_creator(setter) {
            self.host = HostState::Invalidated;
            return XattrOutcome::Invalidated;
        }
        if let Some(host) = value.and_then(host_of_url) {
            self.host = HostState::Captured(host);
            XattrOutcome::Captured
        } else {
            self.host = HostState::Absent;
            XattrOutcome::Cleared
        }
    }

    /// The captured host, if any.
    pub const fn host(&self) -> Option<&Host> {
        match &self.host {
            HostState::Captured(h) => Some(h),
            HostState::Absent | HostState::Invalidated => None,
        }
    }
}

// ── Derivation at the first exec ────────────────────────────────────────────

/// Where the object's filesystem is mounted from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Media {
    Fixed,
    /// Removable media; the filesystem UUID when it has one (hyphenated).
    Removable {
        fs_uuid: Option<BoundedStr<64>>,
    },
}

impl Media {
    /// The media class of a mount (design 3.9): removable when its block
    /// stack holds a removable or hot-plug device (`blockstack` in
    /// `prx-sd-realtime`, which also sets `FS_NOTRUST`), or when it is
    /// mounted where udisks2 mounts media (`/media/...`, `/run/media/...`).
    pub fn of_mount(mount_point: &str, stack_removable: bool, uuid: Option<[u8; 16]>) -> Self {
        let udisks = ["/media/", "/run/media/"]
            .iter()
            .any(|p| mount_point.starts_with(p) && mount_point.len() > p.len());
        if stack_removable || udisks {
            Self::Removable {
                fs_uuid: uuid.map(|u| BoundedStr::truncated(&hyphenated_uuid(u))),
            }
        } else {
            Self::Fixed
        }
    }
}

/// `8-4-4-4-12` lower-case hex.
pub fn hyphenated_uuid(u: [u8; 16]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(36);
    for (i, b) in u.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// The facts the origin of an identity is derived from at its first exec.
#[derive(Debug, Clone, Copy)]
pub struct ExecFacts<'a> {
    /// The object's journal record.
    pub record: Option<&'a CreationRecord>,
    /// The creator's content digest (its provenance record), if known.
    pub creator_sha: Option<Sha256>,
    /// The object carries the kernel's `NET_DERIVED` mark (TR-5): a process
    /// that received network data wrote it.
    pub net_derived: bool,
    pub media: &'a Media,
}

/// The origin of an identity from its facts (table in the module docs).
pub fn derive_origin(facts: &ExecFacts<'_>) -> Origin {
    let rec = facts.record;
    let creator = facts.creator_sha.unwrap_or(UNKNOWN_EXE);
    let role = rec.and_then(|r| r.role);
    if let Some(r) = rec
        && !r.governed
        && !r.netpipe
        && role.is_some_and(OriginRole::downloads)
    {
        return Origin::Download {
            creator_exe: creator,
            host: r.host().cloned(),
        };
    }
    if facts.net_derived || rec.is_some_and(|r| r.netpipe) {
        return Origin::NetworkPipe {
            writer_exe: if rec.is_some() { creator } else { UNKNOWN_EXE },
        };
    }
    if let Some(r) = rec
        && r.governed
    {
        return Origin::Extracted { parent: r.creator_exe };
    }
    match role {
        Some(OriginRole::Toolchain) => return Origin::LocalBuild { toolchain_exe: creator },
        Some(OriginRole::ArchiveTool) => return Origin::Extracted { parent: None },
        _ => {}
    }
    match facts.media {
        Media::Removable { fs_uuid } => Origin::RemovableMedia {
            fs_uuid: fs_uuid.clone().unwrap_or_default(),
        },
        Media::Fixed => Origin::Unknown,
    }
}

/// How far [`OriginJournal::lineage_root`] follows `Extracted` parents.
pub const LINEAGE_MAX_DEPTH: usize = 8;

/// The creation journal over the trust store.
#[derive(Debug, Clone, Copy)]
pub struct OriginJournal<'a> {
    store: &'a TrustStore,
}

impl<'a> OriginJournal<'a> {
    pub const fn new(store: &'a TrustStore) -> Self {
        Self { store }
    }

    /// Records the creation of `obj` by `actor` (a new inode: any earlier
    /// record of the key is replaced). Returns false, recording nothing,
    /// when the creator is not worth recording.
    pub fn on_created(&self, obj: ObjKey, actor: Actor, now_ms: i64) -> Result<bool, StoreError> {
        if !actor.worth_recording() {
            return Ok(false);
        }
        let rec = CreationRecord::created(&actor, now_ms);
        self.store.update_created(obj, move |_| (Some(rec.clone()), true))
    }

    /// Applies a change of `user.xdg.origin.url` on `obj` by `setter`
    /// (`value` `None`: removed). Objects without a record are left alone.
    pub fn on_origin_xattr(
        &self,
        obj: ObjKey,
        setter: Actor,
        value: Option<Vec<u8>>,
        now_ms: i64,
    ) -> Result<XattrOutcome, StoreError> {
        self.store.update_created(obj, move |current| {
            current.map_or((None, XattrOutcome::Unchanged), |mut rec| {
                let out = rec.on_origin_xattr(&setter, value.as_deref(), now_ms);
                (Some(rec), out)
            })
        })
    }

    /// The journal record of `obj`.
    pub fn record(&self, obj: ObjKey) -> Result<Option<CreationRecord>, StoreError> {
        self.store.created(obj)
    }

    /// The origin of `obj` as of now (design 3.9).
    pub fn origin_of(&self, obj: ObjKey, net_derived: bool, media: &Media) -> Result<Origin, StoreError> {
        let record = self.store.created(obj)?;
        let creator_sha = match record.as_ref().and_then(|r| r.creator_exe) {
            Some(exe) => self.store.provenance(&exe)?.and_then(|p| p.sha256),
            None => None,
        };
        Ok(derive_origin(&ExecFacts {
            record: record.as_ref(),
            creator_sha,
            net_derived,
            media,
        }))
    }

    /// Records the origin of an identity at its first exec: a new
    /// `untrusted` record when the identity has none, or the origin of an
    /// existing `untrusted` record whose origin is still `Unknown`. Trusted
    /// records and known origins are never changed. Returns the origin in
    /// the record afterwards.
    pub fn record_first_exec(
        &self,
        id: IdentityKey,
        path: &std::path::Path,
        origin: Origin,
        now_ms: i64,
    ) -> Result<Origin, StoreError> {
        let path = path.to_path_buf();
        let after = self.store.update_provenance(id, move |current| {
            Some(match current {
                None => {
                    let mut p = Provenance::untrusted(origin.clone(), now_ms, &path);
                    p.executed = true;
                    p
                }
                Some(mut p) => {
                    if p.trust == TrustClass::Untrusted && p.origin == Origin::Unknown {
                        p.origin = origin.clone();
                    }
                    p.executed = true;
                    p
                }
            })
        })?;
        Ok(after.map_or(Origin::Unknown, |p| p.origin))
    }

    /// The root of an identity's origin lineage (S6, for B0-L7's per-lineage
    /// prompt cap): follows `Extracted { parent }` up to
    /// [`LINEAGE_MAX_DEPTH`] steps and returns the last identity reached with
    /// its origin. An identity without a record is its own root with
    /// `Unknown`.
    pub fn lineage_root(&self, id: IdentityKey) -> Result<(IdentityKey, Origin), StoreError> {
        let mut at = id;
        let mut origin = self.store.provenance(&at)?.map_or(Origin::Unknown, |p| p.origin);
        for _ in 0..LINEAGE_MAX_DEPTH {
            let Origin::Extracted { parent: Some(parent) } = origin else {
                break;
            };
            if parent == at {
                break;
            }
            let Some(p) = self.store.provenance(&parent)? else {
                break;
            };
            at = parent;
            origin = p.origin;
        }
        Ok((at, origin))
    }

    /// Prunes records untouched for 30 days.
    pub fn prune(&self, now_ms: i64) -> Result<u64, StoreError> {
        self.store.prune_created(now_ms)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests;
