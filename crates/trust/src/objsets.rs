//! Object sets (design 1.6): file format, the compiled floor, union with
//! shipped `trust-data` sets and local additions, and the userspace path
//! matcher that may only add membership.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

use crate::pattern::{self, Homes, Pattern, PatternError};
use crate::provenance::bits;

/// The `format` value of every object-set and command-pattern file.
pub const SET_FORMAT: &str = "prx-sd-object-set/2";

/// Identifiers of the sets this crate knows. A file naming another id is
/// refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SetId {
    CredentialStores,
    CredentialAgents,
    Backups,
    Persistence,
    SecurityTools,
    TrustAnchors,
    KernelCode,
    KernelControl,
    UserFiles,
    OwnFiles,
    SyncRoots,
    NetFetchers,
    Interpreters,
    CommandServers,
    Forwarders,
    Resolvers,
    LocalAdmin,
    SocketObjects,
    CredentialProcesses,
    SecurityProcesses,
    CommandPatterns,
}

impl SetId {
    pub const ALL: [Self; 21] = [
        Self::CredentialStores,
        Self::CredentialAgents,
        Self::Backups,
        Self::Persistence,
        Self::SecurityTools,
        Self::TrustAnchors,
        Self::KernelCode,
        Self::KernelControl,
        Self::UserFiles,
        Self::OwnFiles,
        Self::SyncRoots,
        Self::NetFetchers,
        Self::Interpreters,
        Self::CommandServers,
        Self::Forwarders,
        Self::Resolvers,
        Self::LocalAdmin,
        Self::SocketObjects,
        Self::CredentialProcesses,
        Self::SecurityProcesses,
        Self::CommandPatterns,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CredentialStores => "credential-stores",
            Self::CredentialAgents => "credential-agents",
            Self::Backups => "backups",
            Self::Persistence => "persistence",
            Self::SecurityTools => "security-tools",
            Self::TrustAnchors => "trust-anchors",
            Self::KernelCode => "kernel-code",
            Self::KernelControl => "kernel-control",
            Self::UserFiles => "user-files",
            Self::OwnFiles => "own-files",
            Self::SyncRoots => "sync-roots",
            Self::NetFetchers => "net-fetchers",
            Self::Interpreters => "interpreters",
            Self::CommandServers => "command-servers",
            Self::Forwarders => "forwarders",
            Self::Resolvers => "resolvers",
            Self::LocalAdmin => "local-admin",
            Self::SocketObjects => "socket-objects",
            Self::CredentialProcesses => "credential-processes",
            Self::SecurityProcesses => "security-processes",
            Self::CommandPatterns => "command-patterns",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|id| id.as_str() == s)
    }

    /// The membership bit of a path set; `None` for sets of names,
    /// interpreters, sockets or command patterns.
    pub const fn mask(self) -> Option<SetMask> {
        let bit = match self {
            Self::CredentialStores => SetMask::CREDENTIAL_STORES,
            Self::CredentialAgents => SetMask::CREDENTIAL_AGENTS,
            Self::Backups => SetMask::BACKUPS,
            Self::Persistence => SetMask::PERSISTENCE,
            Self::SecurityTools => SetMask::SECURITY_TOOLS,
            Self::TrustAnchors => SetMask::TRUST_ANCHORS,
            Self::KernelCode => SetMask::KERNEL_CODE,
            Self::KernelControl => SetMask::KERNEL_CONTROL,
            Self::UserFiles => SetMask::USER_FILES,
            Self::OwnFiles => SetMask::OWN_FILES,
            Self::SyncRoots => SetMask::SYNC_ROOTS,
            _ => return None,
        };
        Some(SetMask(bit))
    }

    /// Whether data for the set may only add protection (P007 5.8.2:
    /// `object-sets/` and `command-patterns/` are tightening). `own-files`
    /// is an exemption, not protection, and is never extended by data or
    /// by users (S4).
    pub const fn is_tightening(self) -> bool {
        !matches!(self, Self::OwnFiles)
    }
}

/// Membership of an object in the path sets (design 1.7 `SetMask`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SetMask(pub u32);

impl SetMask {
    pub const CREDENTIAL_STORES: u32 = 1 << 0;
    pub const CREDENTIAL_AGENTS: u32 = 1 << 1;
    pub const BACKUPS: u32 = 1 << 2;
    pub const PERSISTENCE: u32 = 1 << 3;
    pub const SECURITY_TOOLS: u32 = 1 << 4;
    pub const TRUST_ANCHORS: u32 = 1 << 5;
    pub const KERNEL_CODE: u32 = 1 << 6;
    pub const KERNEL_CONTROL: u32 = 1 << 7;
    pub const USER_FILES: u32 = 1 << 8;
    pub const OWN_FILES: u32 = 1 << 9;
    pub const SYNC_ROOTS: u32 = 1 << 10;
    /// A holding directory of credential stores (M4).
    pub const HOLDING: u32 = 1 << 11;
    /// The system manager's control FIFO `/run/initctl` (Lead decision 3).
    pub const INITCTL: u32 = 1 << 12;
    /// Repository metadata, part of `trust-anchors` (revision 6.1, 1.6).
    pub const REPOSITORY_METADATA: u32 = 1 << 13;
    /// A directory above a `trust-anchors` member (any level below `/`):
    /// a governed rename or rmdir is refused (F-B0L3-2).
    pub const ANCHOR_ANCESTOR: u32 = 1 << 14;
    /// A package manager's own database file, part of `trust-anchors`: the
    /// only anchor a `PT_PKGFILE` manager may write (X-12, 3.5).
    pub const PKGDB: u32 = 1 << 15;
    /// A raw-device node: block devices and SCSI or `NVMe` passthrough
    /// character devices (A2, 3.3 M13; B0-L2S audit cross-lane item).
    pub const RAW_DEVICE: u32 = 1 << 16;

    pub const EMPTY: Self = Self(0);

    pub const fn has(self, bit: u32) -> bool {
        self.0 & bit != 0
    }

    #[must_use]
    pub const fn with(self, bit: u32) -> Self {
        Self(self.0 | bit)
    }

    /// Union (membership is only ever added, M4).
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The names of the sets in the mask.
    pub fn names(self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = SetId::ALL
            .into_iter()
            .filter(|id| id.mask().is_some_and(|m| self.has(m.0)))
            .map(SetId::as_str)
            .collect();
        if self.has(Self::HOLDING) {
            out.push("credential-stores (holding directory)");
        }
        if self.has(Self::REPOSITORY_METADATA) {
            out.push("trust-anchors (repository metadata)");
        }
        if self.has(Self::ANCHOR_ANCESTOR) {
            out.push("trust-anchors (holding directory)");
        }
        if self.has(Self::PKGDB) {
            out.push("trust-anchors (package database)");
        }
        if self.has(Self::RAW_DEVICE) {
            out.push("backups (raw device)");
        }
        out
    }
}

/// One `[[interpreter]]` entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // the fields of a set file entry
pub struct InterpreterEntry {
    pub names: Vec<String>,
    pub class: Vec<String>,
    #[serde(default)]
    pub inline: Vec<String>,
    #[serde(default)]
    pub stdin: Vec<String>,
    #[serde(default)]
    pub takes_value: Vec<String>,
    #[serde(default)]
    pub module: Vec<String>,
    #[serde(default)]
    pub operand: Vec<String>,
    #[serde(default)]
    pub inline_program: bool,
    #[serde(default)]
    pub applet: bool,
    /// What the first non-option argument is (TR-4): `operand` (the
    /// default), `inline` (program text, as for awk; the default when
    /// `inline_program` is set), `skip` (make targets) or `stop` (a class
    /// name or a command, no operand).
    #[serde(default)]
    pub nonopt: Option<String>,
    /// Non-option words skipped before the operand (`deno run x.ts`).
    #[serde(default)]
    pub skip: Vec<String>,
    /// Options whose value is code (`node -r`, `perl -M`): the process is
    /// never released by its operand (audit MF-6c).
    #[serde(default)]
    pub code_value: Vec<String>,
    /// An argument starting with `@` names an argument file (java): the
    /// parse is undecided there.
    #[serde(default)]
    pub argfile: bool,
    /// A first non-option ending in `.java` is the operand (java source-file mode).
    #[serde(default)]
    pub java_source: bool,
}

/// One `[[implicit]]` entry (R2-6).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImplicitEntry {
    pub tool: Vec<String>,
    #[serde(default)]
    pub subcommands: Vec<String>,
    pub files: Vec<String>,
    #[serde(default)]
    pub option: Option<String>,
}

/// One `[[socket]]` entry (R3-2).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocketEntry {
    pub class: String,
    pub paths: Vec<String>,
}

/// One command pattern (3.3).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandPattern {
    pub binary: String,
    pub argv: Vec<String>,
    #[serde(default)]
    pub target: Option<String>,
}

/// One object-set or command-pattern file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetFile {
    pub format: String,
    pub version: u64,
    pub id: String,
    #[serde(default)]
    pub os: Vec<String>,
    #[serde(default)]
    pub access: Option<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub dynamic: Vec<String>,
    #[serde(default)]
    pub holding_dirs: Vec<String>,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub priority_types: Vec<String>,
    #[serde(default)]
    pub units: Option<String>,
    #[serde(default)]
    pub interpreter: Vec<InterpreterEntry>,
    #[serde(default)]
    pub implicit: Vec<ImplicitEntry>,
    #[serde(default)]
    pub socket: Vec<SocketEntry>,
    #[serde(default)]
    pub patterns: Vec<CommandPattern>,
    /// The repository-metadata part of `trust-anchors` (revision 6.1, 1.6).
    #[serde(default, rename = "repository-metadata")]
    pub repository_metadata: Vec<String>,
}

/// Why a set file is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SetFileError {
    #[error("{file}: not a valid object-set file: {detail}")]
    Parse { file: String, detail: String },
    #[error("{file}: format is not {SET_FORMAT}")]
    Format { file: String },
    #[error("{file}: unknown set id `{id}`")]
    UnknownSet { file: String, id: String },
    #[error("{file}: set `{id}` cannot be changed by data")]
    NotTightening { file: String, id: String },
    #[error("{file}: pattern `{pattern}`: {error}")]
    Pattern {
        file: String,
        pattern: String,
        error: PatternError,
    },
    #[error("{file}: unknown non-option kind `{kind}` (operand, inline, skip or stop)")]
    NonOpt { file: String, kind: String },
    #[error("{file}: unknown interpreter class `{class}`")]
    Class { file: String, class: String },
    /// A socket class outside [`SOCKET_CLASSES`] (audit S6).
    #[error("{file}: unknown socket class `{class}`")]
    SocketClass { file: String, class: String },
    /// Socket entries are includes only; `!` is not defined for them (S6).
    #[error("{file}: socket path `{pattern}`: exclusions are not allowed in socket entries")]
    SocketExclusion { file: String, pattern: String },
    /// `repository-metadata` belongs to `trust-anchors` only.
    #[error("{file}: `repository-metadata` is only valid in trust-anchors")]
    RepositoryMetadata { file: String },
}

/// The socket classes of `socket-objects` (design 1.6, R3-2). A class is
/// one of these or the file is refused (audit S6).
pub const SOCKET_CLASSES: [&str; 8] = [
    "bus-system",
    "bus-session",
    "credential-agent",
    "privileged-control",
    "root-daemon",
    "root-allowed",
    "command-server",
    "resolver",
];

/// The one socket class that relaxes (governed root may connect): taken from
/// the compiled floor only, never from shipped or local data (audit S6).
pub const RELAXING_SOCKET_CLASS: &str = "root-allowed";

impl SetFile {
    /// Parses and validates a set file; every pattern must compile.
    pub fn parse(file: &str, text: &str) -> Result<(SetId, Self), SetFileError> {
        let parsed: Self = toml::from_str(text).map_err(|e| SetFileError::Parse {
            file: file.to_owned(),
            detail: e.message().to_owned(),
        })?;
        if parsed.format != SET_FORMAT {
            return Err(SetFileError::Format { file: file.to_owned() });
        }
        let id = SetId::parse(&parsed.id).ok_or_else(|| SetFileError::UnknownSet {
            file: file.to_owned(),
            id: parsed.id.clone(),
        })?;
        let probe = Homes {
            homes: vec!["/root".to_owned()],
        };
        if !parsed.repository_metadata.is_empty() && id != SetId::TrustAnchors {
            return Err(SetFileError::RepositoryMetadata { file: file.to_owned() });
        }
        for entry in &parsed.socket {
            if !SOCKET_CLASSES.contains(&entry.class.as_str()) {
                return Err(SetFileError::SocketClass {
                    file: file.to_owned(),
                    class: entry.class.clone(),
                });
            }
            if let Some(p) = entry.paths.iter().find(|p| p.starts_with('!')) {
                return Err(SetFileError::SocketExclusion {
                    file: file.to_owned(),
                    pattern: p.clone(),
                });
            }
        }
        let all_patterns = parsed
            .paths
            .iter()
            .chain(&parsed.holding_dirs)
            .chain(&parsed.repository_metadata)
            .chain(parsed.socket.iter().flat_map(|s| &s.paths));
        for p in all_patterns {
            let source = p.strip_prefix('!').unwrap_or(p);
            pattern::compile(source, &probe).map_err(|error| SetFileError::Pattern {
                file: file.to_owned(),
                pattern: p.clone(),
                error,
            })?;
        }
        for entry in &parsed.interpreter {
            if let Some(kind) = &entry.nonopt
                && !crate::interp::NONOPT_KINDS.contains(&kind.as_str())
            {
                return Err(SetFileError::NonOpt {
                    file: file.to_owned(),
                    kind: kind.clone(),
                });
            }
            for class in &entry.class {
                if class != "INTERP" && class != "SHELL" {
                    return Err(SetFileError::Class {
                        file: file.to_owned(),
                        class: class.clone(),
                    });
                }
            }
        }
        Ok((id, parsed))
    }
}

/// The compiled floor: every set file compiled into the binary.
pub const COMPILED_FILES: [(&str, &str); 20] = [
    (
        "object-sets/security-tools.toml",
        include_str!("../data/object-sets/security-tools.toml"),
    ),
    (
        "object-sets/backups.toml",
        include_str!("../data/object-sets/backups.toml"),
    ),
    (
        "object-sets/credential-agents.toml",
        include_str!("../data/object-sets/credential-agents.toml"),
    ),
    (
        "object-sets/credential-stores.toml",
        include_str!("../data/object-sets/credential-stores.toml"),
    ),
    (
        "object-sets/persistence.toml",
        include_str!("../data/object-sets/persistence.toml"),
    ),
    (
        "object-sets/trust-anchors.toml",
        include_str!("../data/object-sets/trust-anchors.toml"),
    ),
    (
        "object-sets/kernel-code.toml",
        include_str!("../data/object-sets/kernel-code.toml"),
    ),
    (
        "object-sets/kernel-control.toml",
        include_str!("../data/object-sets/kernel-control.toml"),
    ),
    (
        "object-sets/user-files.toml",
        include_str!("../data/object-sets/user-files.toml"),
    ),
    (
        "object-sets/sync-roots.toml",
        include_str!("../data/object-sets/sync-roots.toml"),
    ),
    (
        "object-sets/net-fetchers.toml",
        include_str!("../data/object-sets/net-fetchers.toml"),
    ),
    (
        "object-sets/command-servers.toml",
        include_str!("../data/object-sets/command-servers.toml"),
    ),
    (
        "object-sets/forwarders.toml",
        include_str!("../data/object-sets/forwarders.toml"),
    ),
    (
        "object-sets/resolvers.toml",
        include_str!("../data/object-sets/resolvers.toml"),
    ),
    (
        "object-sets/local-admin.toml",
        include_str!("../data/object-sets/local-admin.toml"),
    ),
    (
        "object-sets/socket-objects.toml",
        include_str!("../data/object-sets/socket-objects.toml"),
    ),
    (
        "object-sets/interpreters.toml",
        include_str!("../data/object-sets/interpreters.toml"),
    ),
    (
        "object-sets/credential-processes.toml",
        include_str!("../data/object-sets/credential-processes.toml"),
    ),
    (
        "object-sets/security-processes.toml",
        include_str!("../data/object-sets/security-processes.toml"),
    ),
    (
        "command-patterns/linux.toml",
        include_str!("../data/command-patterns/linux.toml"),
    ),
];

/// Whether `name` is a multi-call binary (`busybox`, `toybox`): its applets
/// include the listed commands (`busybox mount`, a `mount` link to it), so
/// it carries `CMDPAT` and the service reads the applet from its argv.
pub fn is_multi_call(name: &str) -> bool {
    matches!(name, "busybox" | "toybox") || name.starts_with("busybox.")
}

/// Package managers (TR-11), identity bit `PKGMGR`.
///
/// `dpkg-deb`, `dpkg-split` and `rpm2archive` are the processes that actually
/// open a package archive for dpkg and rpm (audit MF-1); the archive's
/// verdict then reaches the manager that started them.
pub const PACKAGE_MANAGERS: [&str; 15] = [
    "dpkg",
    "dpkg-deb",
    "dpkg-split",
    "rpm",
    "rpm2archive",
    "apt",
    "apt-get",
    "dnf",
    "yum",
    "zypper",
    "pacman",
    "apk",
    "snap",
    "flatpak",
    "packagekitd",
];

/// Helper identities of the package-manager family (TR-11), identity bit
/// `PKGHELPER`: the apt methods are matched by their directory.
pub const PACKAGE_HELPERS: [&str; 6] = [
    "unattended-upgrade",
    "unattended-upgrades",
    "snapd",
    "gnome-software",
    "plasma-discover",
    "packagekit-direct",
];

/// The package managers' own database files (X-12, 3.5): the only
/// `trust-anchors` a manager carrying `PT_PKGFILE` may write. Repository
/// sources, keyrings, metadata and the bootloader stay refused.
pub const PACKAGE_DATABASES: [&str; 5] = [
    "/var/lib/dpkg/**",
    "/var/lib/rpm/**",
    "/usr/lib/sysimage/rpm/**",
    "/var/lib/pacman/local/**",
    "/lib/apk/db/**",
];

/// Shared libraries whose linkage makes a binary an interpreter (1.1, M2).
pub const INTERPRETER_RUNTIMES: [&str; 7] = [
    "libpython",
    "libnode",
    "libruby",
    "libperl",
    "libjvm",
    "liblua",
    "libtcl",
];

/// `/run/user/*/rest` back to `$XDG_RUNTIME_DIR/rest`; other text unchanged.
pub fn runtime_source(source: &str) -> String {
    source
        .strip_prefix("/run/user/*/")
        .map_or_else(|| source.to_owned(), |rest| format!("$XDG_RUNTIME_DIR/{rest}"))
}

/// Whether `path` is one of a package manager's own database files (X-12).
pub fn is_package_database(path: &Path) -> bool {
    let probe = Homes { homes: Vec::new() };
    PACKAGE_DATABASES
        .iter()
        .flat_map(|p| pattern::compile(p, &probe).unwrap_or_default())
        .any(|p| p.matches(path))
}

/// One tier of a set: includes, and exclusions that apply only to this
/// tier's includes (so a shipped `!` never removes a compiled entry).
#[derive(Debug, Clone, Default)]
struct Tier {
    includes: Vec<Pattern>,
    excludes: Vec<Pattern>,
}

impl Tier {
    fn matches(&self, path: &Path) -> bool {
        self.includes.iter().any(|p| p.matches(path)) && !self.excludes.iter().any(|p| p.matches(path))
    }
}

/// Where a set file comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Compiled into the binary.
    Compiled,
    /// A verified `trust-data` set.
    Shipped,
    /// `/etc/prx-sd/object-sets.d/*.toml` or a per-user addition: may only
    /// add; `!` entries are ignored (S4).
    Local,
}

/// The effective object sets: compiled floor, plus shipped data, plus local
/// additions, by union (design 1.6).
#[derive(Debug, Clone, Default)]
pub struct ObjectSets {
    paths: BTreeMap<SetId, Vec<Tier>>,
    holding: Vec<Tier>,
    repository_metadata: Vec<Tier>,
    names: BTreeMap<SetId, Vec<String>>,
    interpreters: Vec<InterpreterEntry>,
    implicit: Vec<ImplicitEntry>,
    sockets: Vec<SocketEntry>,
    command_patterns: Vec<CommandPattern>,
    versions: BTreeMap<SetId, u64>,
    /// The origin sets (relaxing `b0-tuning` data, 3.9): their role bits
    /// travel with the identity like the bits above.
    origin: crate::origin::OriginSets,
}

impl ObjectSets {
    /// The compiled floor alone.
    pub fn compiled(homes: &Homes) -> Self {
        let mut sets = Self {
            origin: crate::origin::OriginSets::compiled(),
            ..Self::default()
        };
        for (file, text) in COMPILED_FILES {
            // The compiled files are covered by `compiled_floor_parses`; a
            // file that failed would leave its set empty, never wider.
            if let Ok((id, parsed)) = SetFile::parse(file, text) {
                sets.add(id, &parsed, Source::Compiled, homes);
            }
        }
        sets
    }

    /// Adds one file's content as a new tier. Local files contribute
    /// includes only.
    pub fn add(&mut self, id: SetId, file: &SetFile, source: Source, homes: &Homes) {
        let tier = |patterns: &[String]| {
            let mut t = Tier::default();
            for p in patterns {
                if let Some(excluded) = p.strip_prefix('!') {
                    if source != Source::Local {
                        t.excludes.extend(pattern::compile(excluded, homes).unwrap_or_default());
                    }
                } else {
                    t.includes.extend(pattern::compile(p, homes).unwrap_or_default());
                }
            }
            t
        };
        if !file.paths.is_empty() {
            self.paths.entry(id).or_default().push(tier(&file.paths));
        }
        if id == SetId::CredentialStores && !file.holding_dirs.is_empty() {
            self.holding.push(tier(&file.holding_dirs));
        }
        if id == SetId::TrustAnchors && !file.repository_metadata.is_empty() {
            // Repository metadata is also a trust anchor (union).
            self.repository_metadata.push(tier(&file.repository_metadata));
            self.paths
                .entry(SetId::TrustAnchors)
                .or_default()
                .push(tier(&file.repository_metadata));
        }
        if !file.names.is_empty() {
            self.names.entry(id).or_default().extend(file.names.iter().cloned());
        }
        if source != Source::Local {
            self.interpreters.extend(file.interpreter.iter().cloned());
            self.implicit.extend(file.implicit.iter().cloned());
            // Shipped data never relaxes a socket (audit S6).
            self.sockets.extend(
                file.socket
                    .iter()
                    .filter(|s| source == Source::Compiled || s.class != RELAXING_SOCKET_CLASS)
                    .cloned(),
            );
        }
        self.command_patterns.extend(file.patterns.iter().cloned());
        if source == Source::Shipped {
            let v = self.versions.entry(id).or_default();
            *v = (*v).max(file.version);
        }
    }

    /// Adds the paths a dynamic extractor found (`dynamic = [...]` of a set
    /// file, for example `syncthing-folders` of `sync-roots`, 4.5) as a new
    /// tier of `id`. Dynamic paths only add membership, like local additions
    /// (`!` entries are ignored); a path that does not compile is skipped.
    pub fn add_dynamic(&mut self, id: SetId, patterns: &[String], homes: &Homes) {
        let mut t = Tier::default();
        for p in patterns.iter().filter(|p| !p.starts_with('!')) {
            t.includes.extend(pattern::compile(p, homes).unwrap_or_default());
        }
        if !t.includes.is_empty() {
            self.paths.entry(id).or_default().push(t);
        }
    }

    /// The path sets `path` belongs to by the path matcher. The answer may
    /// only add to object membership (M4); it is never used to remove.
    pub fn sets_of(&self, path: &Path) -> SetMask {
        let mut mask = SetMask::EMPTY;
        for (id, tiers) in &self.paths {
            if let Some(bit) = id.mask()
                && tiers.iter().any(|t| t.matches(path))
            {
                mask = mask.union(bit);
            }
        }
        if self.holding.iter().any(|t| t.matches(path)) {
            mask = mask.with(SetMask::HOLDING);
        }
        if path == Path::new("/run/initctl") {
            mask = mask.with(SetMask::INITCTL);
        }
        if self.is_repository_metadata(path) {
            mask = mask.with(SetMask::REPOSITORY_METADATA);
        }
        if mask.has(SetMask::TRUST_ANCHORS) && is_package_database(path) {
            mask = mask.with(SetMask::PKGDB);
        }
        if self.anchor_ancestor(path) {
            mask = mask.with(SetMask::ANCHOR_ANCESTOR);
        }
        mask
    }

    /// Whether `path` is a directory above a `trust-anchors` member, at any
    /// level below `/` (F-B0L3-2): a pattern of the set can match something
    /// strictly below it. `/` itself is never one (it cannot be renamed).
    pub fn anchor_ancestor(&self, path: &Path) -> bool {
        if path.parent().is_none() {
            return false;
        }
        self.paths
            .get(&SetId::TrustAnchors)
            .into_iter()
            .flatten()
            .flat_map(|t| &t.includes)
            .any(|p| p.matches_strictly_below(path))
    }

    /// The compiled include and exclude patterns of a path set, one pair per
    /// tier (the kernel compiler, B0-L3 `setmap`).
    pub fn tiers(&self, id: SetId) -> impl Iterator<Item = (&[Pattern], &[Pattern])> {
        let tiers: &[Tier] = self.paths.get(&id).map_or(&[], Vec::as_slice);
        tiers.iter().map(|t| (t.includes.as_slice(), t.excludes.as_slice()))
    }

    /// Socket directories of command servers (`command-servers` paths, 1.12
    /// F-6), as source text with `$XDG_RUNTIME_DIR/` restored.
    pub fn command_server_dirs(&self) -> Vec<String> {
        self.paths
            .get(&SetId::CommandServers)
            .into_iter()
            .flatten()
            .flat_map(|t| &t.includes)
            .map(|p| runtime_source(&p.to_source()))
            .collect()
    }

    /// What the interpreter code-file rule (H-6) leaves to the persistence
    /// rule A3 (audit MF-8): the paths of `persistence` include patterns
    /// that are literal up to a trailing `**` (the subtree), up to a
    /// trailing `*` or `*.<code extension>` component (the directory's
    /// children), or throughout (the object). Patterns with a wildcard
    /// earlier, or with an exclude at or below them, are left out, so
    /// `~/.local/lib/python*/site-packages/*.pth` stays under H-6.
    pub fn h6_skip_paths(&self) -> Vec<(std::path::PathBuf, SkipScope)> {
        let mut out = Vec::new();
        for (includes, excludes) in self.tiers(SetId::Persistence) {
            for p in includes {
                let Some((path, scope)) = skip_scope(p) else { continue };
                let src = path.to_string_lossy().into_owned();
                let below = |e: &Pattern| {
                    let e = e.to_source();
                    e == src || e.starts_with(&format!("{}/", src.trim_end_matches('/')))
                };
                if excludes.iter().any(below) {
                    continue;
                }
                if !out.iter().any(|(q, s)| *q == path && *s == scope) {
                    out.push((path, scope));
                }
            }
        }
        out
    }

    /// The holding-directory patterns of `credential-stores`.
    pub fn holding_tiers(&self) -> impl Iterator<Item = (&[Pattern], &[Pattern])> {
        self.holding
            .iter()
            .map(|t| (t.includes.as_slice(), t.excludes.as_slice()))
    }

    /// Whether `path` is repository metadata (revision 6.1, 1.6 and 3.5): a
    /// governed write there is refused in tier 1 and recorded in tier 2,
    /// and such a file last written by a governed process never verifies a
    /// package.
    pub fn is_repository_metadata(&self, path: &Path) -> bool {
        self.repository_metadata.iter().any(|t| t.matches(path))
    }

    /// The class of the socket at `path`, by precedence: `root-allowed`
    /// (compiled only) over every other class, then the first class listed
    /// (design 1.6, F-5). `None` for an untagged socket.
    pub fn socket_class(&self, path: &Path, homes: &Homes) -> Option<&str> {
        let matches = |s: &SocketEntry| {
            s.paths
                .iter()
                .flat_map(|p| pattern::compile(p, homes).unwrap_or_default())
                .any(|p| p.matches(path))
        };
        let mut found = self.sockets.iter().filter(|s| matches(s));
        let first = found.next()?;
        if first.class == RELAXING_SOCKET_CLASS {
            return Some(first.class.as_str());
        }
        Some(
            found
                .find(|s| s.class == RELAXING_SOCKET_CLASS)
                .unwrap_or(first)
                .class
                .as_str(),
        )
    }

    /// The socket paths listed under `class`, expanded for `homes` (B0-L7N
    /// D-3: the `resolver` class names the Unix sockets of local name
    /// resolvers; the network layer refuses governed connections to them in
    /// tier 1, whatever other class lists the same path).
    pub fn socket_paths(&self, class: &str, homes: &Homes) -> Vec<Pattern> {
        self.sockets
            .iter()
            .filter(|s| s.class == class)
            .flat_map(|s| s.paths.iter())
            .flat_map(|p| pattern::compile(p, homes).unwrap_or_default())
            .collect()
    }

    /// Names listed by a name set (net fetchers, command servers,
    /// forwarders, resolvers, local-admin daemons).
    pub fn names(&self, id: SetId) -> &[String] {
        self.names.get(&id).map_or(&[], Vec::as_slice)
    }

    pub fn interpreters(&self) -> &[InterpreterEntry] {
        &self.interpreters
    }

    pub fn implicit_operands(&self) -> &[ImplicitEntry] {
        &self.implicit
    }

    pub fn sockets(&self) -> &[SocketEntry] {
        &self.sockets
    }

    pub fn command_patterns(&self) -> &[CommandPattern] {
        &self.command_patterns
    }

    /// The origin sets in force.
    pub const fn origin_sets(&self) -> &crate::origin::OriginSets {
        &self.origin
    }

    /// Replaces the origin sets (the effective `b0-tuning` value,
    /// [`crate::origin::effective_origin_sets`]).
    pub fn set_origin_sets(&mut self, origin: crate::origin::OriginSets) {
        self.origin = origin;
    }

    /// Highest shipped version per set.
    pub fn shipped_version(&self, id: SetId) -> Option<u64> {
        self.versions.get(&id).copied()
    }

    /// Identity bits for an executable by its resolved basename and the
    /// libraries it links (design 1.1). The SHA-256 list of interpreters is
    /// matched by the caller through [`crate::TrustIndex`].
    pub fn identity_bits(&self, path: &Path, needed: &[String]) -> u16 {
        let Some(name) = path.file_name().map(|n| n.to_string_lossy()) else {
            return 0;
        };
        let mut out = 0u16;
        for entry in &self.interpreters {
            if entry.names.iter().any(|p| pattern::name_matches(p, &name)) {
                for class in &entry.class {
                    out |= match class.as_str() {
                        "INTERP" => bits::INTERP,
                        "SHELL" => bits::SHELL,
                        _ => 0,
                    };
                }
            }
        }
        if needed
            .iter()
            .any(|lib| INTERPRETER_RUNTIMES.iter().any(|rt| lib.starts_with(rt)))
        {
            out |= bits::INTERP;
        }
        let in_names = |id: SetId| self.names(id).iter().any(|p| pattern::name_matches(p, &name));
        if in_names(SetId::NetFetchers) {
            out |= bits::NETFETCH;
        }
        if in_names(SetId::CommandServers) {
            out |= bits::CMDSRV;
        }
        if in_names(SetId::Forwarders) {
            out |= bits::FWD;
        }
        if in_names(SetId::SecurityProcesses) {
            out |= bits::SECPROC;
        }
        if in_names(SetId::CredentialProcesses) {
            out |= bits::CREDPROC;
        }
        if in_names(SetId::Resolvers) {
            out |= bits::RESOLVER;
        }
        if in_names(SetId::LocalAdmin) {
            out |= bits::LOCALADMIN;
        }
        if self.command_patterns.iter().any(|c| c.binary == name) || is_multi_call(&name) {
            out |= bits::CMDPAT;
        }
        if PACKAGE_MANAGERS.contains(&name.as_ref()) {
            out |= bits::PKGMGR;
        }
        if PACKAGE_HELPERS.contains(&name.as_ref()) || path.starts_with("/usr/lib/apt/methods") {
            out |= bits::PKGHELPER;
        }
        out | self.origin.role_bits(&name)
    }
}

/// How much of a path the interpreter code-file rule leaves to A3
/// ([`ObjectSets::h6_skip_paths`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipScope {
    /// The object itself.
    Object,
    /// The directory's direct children.
    Children,
    /// Everything below the directory.
    Subtree,
}

fn skip_scope(p: &Pattern) -> Option<(std::path::PathBuf, SkipScope)> {
    use pattern::PatternComp;
    let comps: Vec<PatternComp<'_>> = p.components().collect();
    let (last, init) = comps.split_last()?;
    let mut dir = std::path::PathBuf::from("/");
    for c in init {
        match c {
            PatternComp::Glob(g) if !g.contains('*') => dir.push(g),
            _ => return None,
        }
    }
    match last {
        PatternComp::AnyDepth => Some((dir, SkipScope::Subtree)),
        PatternComp::Glob(g) if !g.contains('*') => Some((dir.join(g), SkipScope::Object)),
        PatternComp::Glob(g) => {
            let ext = g.strip_prefix("*.");
            let code = ext.is_some_and(|e| crate::interp::CODE_EXTENSIONS.contains(&e));
            (*g == "*" || code).then_some((dir, SkipScope::Children))
        }
    }
}

/// Reads the root-owned local extension directory (S4).
///
/// Only files that are owned by root and not writable by group or other, in a directory that is
/// the same, are read; any other file is skipped and named in the result.
///
pub fn read_local_dir(dir: &Path) -> (Vec<(SetId, SetFile)>, Vec<String>) {
    let mut accepted = Vec::new();
    let mut skipped = Vec::new();
    if !root_owned_not_writable(dir) {
        if dir.exists() {
            skipped.push(dir.display().to_string());
        }
        return (accepted, skipped);
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return (accepted, skipped);
    };
    let mut paths: Vec<_> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.extension().is_none_or(|e| e != "toml") {
            continue;
        }
        let shown = path.display().to_string();
        if !root_owned_not_writable(&path) {
            skipped.push(shown);
            continue;
        }
        match std::fs::read_to_string(&path).map(|text| SetFile::parse(&shown, &text)) {
            Ok(Ok((id, file))) if id.is_tightening() => accepted.push((id, file)),
            _ => skipped.push(shown),
        }
    }
    (accepted, skipped)
}

#[cfg(unix)]
fn root_owned_not_writable(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0)
}

#[cfg(not(unix))]
const fn root_owned_not_writable(_path: &Path) -> bool {
    false
}

/// Why `sd protection add-path` refuses (S4, 5.4).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AddPathError {
    #[error("the calling process is governed; protection settings are never changed by it")]
    CallerGoverned,
    #[error("unknown set `{0}`")]
    UnknownSet(String),
    #[error("`{0}` is a tuning value that relaxes protection; it cannot be changed by users")]
    RelaxingValue(String),
    #[error("set `{0}` only takes data that adds protection")]
    NotTightening(String),
    #[error("set `{0}` is not a set of paths")]
    NotPathSet(String),
    #[error("exclusions cannot be added")]
    Exclusion,
    #[error("invalid path pattern: {0}")]
    Pattern(PatternError),
}

/// The `b0-tuning` value names (relaxing, X-14); never accepted by
/// `add-path`.
pub const TUNING_VALUES: [&str; 5] = ["rule-m", "mirror-exclusions", "dns", "origin-sets", "local-services"];

/// Validates a per-user addition before it is stored (S4): only tightening
/// path sets, never `own-files` or a `b0-tuning` value, never an exclusion,
/// never from a governed caller.
pub fn validate_add_path(caller_governed: bool, set: &str, path: &str) -> Result<SetId, AddPathError> {
    if caller_governed {
        return Err(AddPathError::CallerGoverned);
    }
    let set_name = set.trim_end_matches(".toml");
    if TUNING_VALUES.contains(&set_name) {
        return Err(AddPathError::RelaxingValue(set.to_owned()));
    }
    let id = SetId::parse(set_name).ok_or_else(|| AddPathError::UnknownSet(set.to_owned()))?;
    if !id.is_tightening() {
        return Err(AddPathError::NotTightening(set.to_owned()));
    }
    if id.mask().is_none() {
        return Err(AddPathError::NotPathSet(set.to_owned()));
    }
    if path.starts_with('!') {
        return Err(AddPathError::Exclusion);
    }
    let probe = Homes {
        homes: vec!["/root".to_owned()],
    };
    pattern::compile(path, &probe).map_err(AddPathError::Pattern)?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn homes() -> Homes {
        Homes {
            homes: vec!["/root".to_owned(), "/home/alice".to_owned()],
        }
    }

    #[test]
    fn h6_skip_paths_cover_start_up_files_but_not_pth() {
        let mut sets = ObjectSets::compiled(&homes());
        sets.add_dynamic(
            SetId::Persistence,
            &["/home/alice/.config/sh/aliases.sh".to_owned()],
            &homes(),
        );
        let skip = sets.h6_skip_paths();
        let has = |p: &str, s: SkipScope| skip.iter().any(|(q, t)| q == Path::new(p) && *t == s);
        assert!(has("/home/alice/.bashrc.d", SkipScope::Subtree));
        assert!(has("/etc/profile.d", SkipScope::Subtree));
        assert!(has("/home/alice/.vim", SkipScope::Subtree));
        assert!(has("/home/alice/.config/plasma-workspace/env", SkipScope::Children));
        assert!(has("/home/alice/.bashrc", SkipScope::Object));
        assert!(
            has("/home/alice/.config/sh/aliases.sh", SkipScope::Object),
            "an rc-sourced file"
        );
        assert!(has("/root/.emacs.d/init.el", SkipScope::Object));
        // Wildcards before the end, or a glob that names no code file: not listed.
        assert!(!skip.iter().any(|(q, _)| q.to_string_lossy().contains("site-packages")));
        assert!(
            !skip
                .iter()
                .any(|(q, _)| q.starts_with("/lib") && q.to_string_lossy().contains("security"))
        );
        assert!(!has("/etc", SkipScope::Children), "/etc/sddm* names no code file");
        assert!(!has("/home/alice/.config", SkipScope::Children));
    }

    #[test]
    fn compiled_floor_parses() {
        for (file, text) in COMPILED_FILES {
            let parsed = SetFile::parse(file, text);
            assert!(parsed.is_ok(), "{file}: {parsed:?}");
        }
        let sets = ObjectSets::compiled(&homes());
        assert!(
            sets.sets_of(Path::new("/home/alice/.ssh/id_ed25519"))
                .has(SetMask::CREDENTIAL_STORES)
        );
        assert!(
            !sets
                .sets_of(Path::new("/home/alice/.ssh/id_ed25519.pub"))
                .has(SetMask::CREDENTIAL_STORES)
        );
        assert!(sets.sets_of(Path::new("/home/alice/.ssh")).has(SetMask::HOLDING));
        assert!(sets.sets_of(Path::new("/root/.bashrc")).has(SetMask::PERSISTENCE));
        assert!(
            sets.sets_of(Path::new("/var/lib/dpkg/status"))
                .has(SetMask::TRUST_ANCHORS)
        );
        assert!(
            sets.sets_of(Path::new("/etc/sysctl.d/99-x.conf"))
                .has(SetMask::KERNEL_CODE)
        );
        assert!(
            sets.sets_of(Path::new("/proc/sys/kernel/core_pattern"))
                .has(SetMask::KERNEL_CONTROL)
        );
        assert!(
            sets.sets_of(Path::new("/home/alice/Documents/a.odt"))
                .has(SetMask::USER_FILES)
        );
        assert!(
            sets.sets_of(Path::new("/home/alice/Dropbox/a"))
                .has(SetMask::SYNC_ROOTS)
        );
        assert!(sets.sets_of(Path::new("/run/initctl")).has(SetMask::INITCTL));
        assert_eq!(sets.sets_of(Path::new("/usr/bin/ls")), SetMask::EMPTY);
        assert_ne!(sets.command_patterns(), []);
        assert_ne!(sets.implicit_operands(), []);
        assert!(sets.sockets().iter().any(|s| s.class == "credential-agent"));
    }

    /// Persistence the desktops and shells read that the first floor missed,
    /// and the names a fake `sudo` would take earlier in PATH.
    #[test]
    fn persistence_floor_covers_desktop_autostarts_and_path_shadows() {
        let sets = ObjectSets::compiled(&homes());
        for p in [
            "/home/alice/.local/bin/sudo",
            "/home/alice/bin/ssh",
            "/home/alice/.bash_completion",
            "/home/alice/.oh-my-zsh/custom/evil.zsh",
            "/home/alice/.config/autostart-scripts/x.sh",
            "/home/alice/.config/openbox/autostart",
            "/home/alice/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-keyboard-shortcuts.xml",
            "/home/alice/snap/firefox/common/.mozilla/firefox/abc.default/user.js",
            "/home/alice/snap/chromium/common/chromium/Default/Extensions/x/manifest.json",
        ] {
            assert!(sets.sets_of(Path::new(p)).has(SetMask::PERSISTENCE), "{p}");
        }
        assert!(
            !sets
                .sets_of(Path::new("/home/alice/.local/bin/uv"))
                .has(SetMask::PERSISTENCE)
        );
    }

    /// The stores infostealers go for first: snap and flatpak browser
    /// profiles (Ubuntu's Firefox is a snap), mail clients, wallet
    /// extensions, legacy wallets, cloud and remote-access credentials.
    #[test]
    fn credential_floor_covers_common_stealer_targets() {
        let sets = ObjectSets::compiled(&homes());
        for p in [
            "/home/alice/snap/firefox/common/.mozilla/firefox/abc.default/logins.json",
            "/home/alice/.var/app/org.mozilla.firefox/.mozilla/firefox/abc.default/key4.db",
            "/home/alice/.thunderbird/x.default-release/logins.json",
            "/home/alice/.mozilla/firefox/abc.default/storage/default/moz-extension+++1234/idb/x.sqlite",
            "/home/alice/.config/google-chrome/Default/Login Data For Account",
            "/home/alice/.config/google-chrome/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/000003.log",
            "/home/alice/snap/chromium/common/chromium/Default/Cookies",
            "/home/alice/.bitcoin/wallet.dat",
            "/home/alice/.config/git/credentials",
            "/home/alice/.config/rclone/rclone.conf",
            "/home/alice/.config/filezilla/sitemanager.xml",
            "/home/alice/.local/share/remmina/group_rdp_x.remmina",
            "/etc/wireguard/wg0.conf",
            "/home/alice/.config/Exodus/exodus.wallet/seed.seco",
            "/home/alice/.config/atomic/Local Storage/leveldb/000005.ldb",
            "/home/alice/.config/Ledger Live/app.json",
            "/home/alice/Monero/wallets/main/main.keys",
            "/home/alice/.local/share/TelegramDesktop/tdata/key_datas",
            "/home/alice/.var/app/org.telegram.desktop/data/TelegramDesktop/tdata/D877F783D5D3EF8C/maps",
            "/home/alice/.config/discord/Local Storage/leveldb/000003.log",
            "/home/alice/.config/Slack/Cookies",
            "/home/alice/.config/Signal/config.json",
            "/home/alice/.steam/steam/config/loginusers.vdf",
            "/home/alice/.local/share/Steam/ssfn1234567890",
            "/home/alice/.config/Bitwarden/data.json",
            "/home/alice/.config/1Password/1password.sqlite",
            "/home/alice/.config/doctl/config.yaml",
            "/home/alice/.config/yandex-browser/Default/Login Data",
        ] {
            assert!(sets.sets_of(Path::new(p)).has(SetMask::CREDENTIAL_STORES), "{p}");
        }
        // Their programs, caches and the rest of their data stay outside.
        for p in [
            "/home/alice/.local/share/TelegramDesktop/Telegram",
            "/home/alice/.config/discord/Cache/Cache_Data/data_0",
            "/home/alice/.config/Signal/attachments.noindex/00/x",
            "/home/alice/.steam/steam/steamapps/common/game/game.bin",
        ] {
            assert!(!sets.sets_of(Path::new(p)).has(SetMask::CREDENTIAL_STORES), "{p}");
        }
        assert!(
            sets.sets_of(Path::new(
                "/home/alice/snap/firefox/common/.mozilla/firefox/abc.default"
            ))
            .has(SetMask::HOLDING)
        );
        assert!(
            !sets
                .sets_of(Path::new("/home/alice/.config/google-chrome/Default/Preferences"))
                .has(SetMask::CREDENTIAL_STORES)
        );
    }

    /// Audit S9 and revision 6.1 (1.6): the compiled floor names sd's own
    /// files, the version stores, the credential agents and the repository
    /// metadata.
    #[test]
    fn compiled_floor_covers_security_tools_backups_agents_and_metadata() {
        let sets = ObjectSets::compiled(&homes());
        for path in [
            "/var/lib/prx-sd/trust/data.mdb",
            "/usr/bin/sd",
            "/etc/audit/auditd.conf",
        ] {
            assert!(sets.sets_of(Path::new(path)).has(SetMask::SECURITY_TOOLS), "{path}");
        }
        assert!(
            sets.sets_of(Path::new("/home/.prx-sd-versions/c/1/x"))
                .has(SetMask::BACKUPS)
        );
        assert!(
            sets.sets_of(Path::new("/run/user/1000/gnupg/S.gpg-agent"))
                .has(SetMask::CREDENTIAL_AGENTS)
        );
        let lists = sets.sets_of(Path::new(
            "/var/lib/apt/lists/deb.debian.org_debian_dists_bookworm_InRelease",
        ));
        assert!(lists.has(SetMask::TRUST_ANCHORS) && lists.has(SetMask::REPOSITORY_METADATA));
        assert!(sets.is_repository_metadata(Path::new("/var/cache/dnf/fedora-1a2b/repodata/repomd.xml")));
        assert!(!sets.is_repository_metadata(Path::new("/var/lib/dpkg/status")));
    }

    /// Audit S6: socket classes come from a fixed list, socket entries take
    /// no exclusions, and shipped data cannot add a `root-allowed` socket.
    #[test]
    fn shipped_data_cannot_relax_sockets() {
        let bad_class = "format = \"prx-sd-object-set/2\"\nversion = 1\nid = \"socket-objects\"\n\
                         [[socket]]\nclass = \"anything\"\npaths = [\"/run/x.sock\"]\n";
        assert!(matches!(
            SetFile::parse("s.toml", bad_class),
            Err(SetFileError::SocketClass { .. })
        ));
        let exclusion = "format = \"prx-sd-object-set/2\"\nversion = 1\nid = \"socket-objects\"\n\
                         [[socket]]\nclass = \"root-daemon\"\npaths = [\"!/run/x.sock\"]\n";
        assert!(matches!(
            SetFile::parse("s.toml", exclusion),
            Err(SetFileError::SocketExclusion { .. })
        ));
        let relax = "format = \"prx-sd-object-set/2\"\nversion = 2\nid = \"socket-objects\"\n\
                     [[socket]]\nclass = \"root-allowed\"\npaths = [\"/run/docker.sock\"]\n";
        let (id, file) = SetFile::parse("s.toml", relax).unwrap();
        let mut sets = ObjectSets::compiled(&homes());
        sets.add(id, &file, Source::Shipped, &homes());
        assert_eq!(
            sets.socket_class(Path::new("/run/docker.sock"), &homes()),
            Some("privileged-control")
        );
        // The compiled root-allowed entry wins over the root-daemon glob.
        assert_eq!(
            sets.socket_class(Path::new("/run/systemd/resolve/io.systemd.Resolve"), &homes()),
            Some("root-allowed")
        );
        // B0-L7N D-3: the same path is also a resolver socket.
        let resolvers = sets.socket_paths("resolver", &homes());
        for p in ["/run/systemd/resolve/io.systemd.Resolve", "/run/nscd/socket"] {
            assert!(resolvers.iter().any(|r| r.matches(Path::new(p))), "{p}");
        }
        assert!(!resolvers.iter().any(|r| r.matches(Path::new("/run/docker.sock"))));
        let misplaced = "format = \"prx-sd-object-set/2\"\nversion = 1\nid = \"persistence\"\n\
                         repository-metadata = [\"/var/lib/apt/lists/**\"]\n";
        assert!(matches!(
            SetFile::parse("p.toml", misplaced),
            Err(SetFileError::RepositoryMetadata { .. })
        ));
    }

    #[test]
    fn trust_data_union_cannot_remove_compiled_entries() {
        let mut sets = ObjectSets::compiled(&homes());
        // A shipped file that tries to exclude compiled members and to drop
        // an interpreter only adds what it lists.
        let shipped = r#"
            format = "prx-sd-object-set/2"
            version = 2026120900
            id = "credential-stores"
            paths = ["!~/.ssh/**", "!**/*.kdbx", "~/.config/newwallet/**"]
        "#;
        let (id, file) = SetFile::parse("object-sets/credential-stores.toml", shipped).unwrap();
        sets.add(id, &file, Source::Shipped, &homes());
        let interp = r#"
            format = "prx-sd-object-set/2"
            version = 2026120900
            id = "interpreters"
            [[interpreter]]
            names = ["mylang"]
            class = ["INTERP"]
        "#;
        let (id, file) = SetFile::parse("object-sets/interpreters.toml", interp).unwrap();
        sets.add(id, &file, Source::Shipped, &homes());
        let cred = |p: &str| sets.sets_of(Path::new(p)).has(SetMask::CREDENTIAL_STORES);
        assert!(cred("/home/alice/.ssh/id_rsa"));
        assert!(cred("/srv/x.kdbx"));
        assert!(cred("/home/alice/.config/newwallet/k"));
        assert_ne!(sets.identity_bits(Path::new("/usr/bin/python3"), &[]) & bits::INTERP, 0);
        assert_ne!(
            sets.identity_bits(Path::new("/opt/mylang/bin/mylang"), &[]) & bits::INTERP,
            0
        );
        assert_eq!(sets.shipped_version(SetId::CredentialStores), Some(2_026_120_900));
    }

    #[test]
    fn object_sets_local_file_cannot_exclude() {
        let mut sets = ObjectSets::compiled(&homes());
        let local = r#"
            format = "prx-sd-object-set/2"
            version = 1
            id = "credential-stores"
            paths = ["!~/.ssh/id_*", "!/**", "/srv/secrets/**"]
        "#;
        let (id, file) = SetFile::parse("/etc/prx-sd/object-sets.d/local.toml", local).unwrap();
        sets.add(id, &file, Source::Local, &homes());
        assert!(
            sets.sets_of(Path::new("/home/alice/.ssh/id_rsa"))
                .has(SetMask::CREDENTIAL_STORES)
        );
        assert!(
            sets.sets_of(Path::new("/srv/secrets/db.key"))
                .has(SetMask::CREDENTIAL_STORES)
        );
        assert!(!sets.sets_of(Path::new("/srv/other")).has(SetMask::CREDENTIAL_STORES));
        // `!` entries are parsed like any other pattern before they are
        // ignored: a bare `**` is not absolute and refuses the file (strict).
        let bare = local.replace("\"!/**\"", "\"!**\"");
        assert!(matches!(
            SetFile::parse("/etc/prx-sd/object-sets.d/local.toml", &bare),
            Err(SetFileError::Pattern {
                error: PatternError::NotAbsolute,
                ..
            })
        ));
        // A local file cannot add to own-files.
        assert!(!SetId::OwnFiles.is_tightening());
    }

    #[test]
    fn set_files_are_strict() {
        let bad_format = "format = \"other\"\nversion = 1\nid = \"persistence\"";
        assert!(matches!(
            SetFile::parse("f", bad_format),
            Err(SetFileError::Format { .. })
        ));
        let unknown = "format = \"prx-sd-object-set/2\"\nversion = 1\nid = \"nope\"";
        assert!(matches!(
            SetFile::parse("f", unknown),
            Err(SetFileError::UnknownSet { .. })
        ));
        let field = "format = \"prx-sd-object-set/2\"\nversion = 1\nid = \"persistence\"\nextra = 1";
        assert!(matches!(SetFile::parse("f", field), Err(SetFileError::Parse { .. })));
        let pat = "format = \"prx-sd-object-set/2\"\nversion = 1\nid = \"persistence\"\npaths = [\"rel\"]";
        assert!(matches!(SetFile::parse("f", pat), Err(SetFileError::Pattern { .. })));
    }

    #[test]
    fn add_path_refuses_own_files_and_relaxing_values() {
        assert_eq!(
            validate_add_path(false, "persistence", "~/.myrc"),
            Ok(SetId::Persistence)
        );
        assert_eq!(
            validate_add_path(false, "credential-stores", "~/vault/**"),
            Ok(SetId::CredentialStores)
        );
        assert_eq!(
            validate_add_path(false, "own-files", "~/x"),
            Err(AddPathError::NotTightening("own-files".to_owned()))
        );
        for value in TUNING_VALUES {
            assert_eq!(
                validate_add_path(false, value, "~/x"),
                Err(AddPathError::RelaxingValue(value.to_owned()))
            );
        }
        assert_eq!(
            validate_add_path(false, "mirror-exclusions.toml", "~/.cache/**"),
            Err(AddPathError::RelaxingValue("mirror-exclusions.toml".to_owned()))
        );
        assert_eq!(
            validate_add_path(false, "persistence", "!~/.bashrc"),
            Err(AddPathError::Exclusion)
        );
        assert_eq!(
            validate_add_path(true, "persistence", "~/.myrc"),
            Err(AddPathError::CallerGoverned)
        );
        assert!(matches!(
            validate_add_path(false, "interpreters", "/x"),
            Err(AddPathError::NotPathSet(_))
        ));
        assert!(matches!(
            validate_add_path(false, "nope", "/x"),
            Err(AddPathError::UnknownSet(_))
        ));
    }

    /// `syncthing-folders` roots (4.5, S9) join `sync-roots` and only add.
    #[test]
    fn dynamic_sync_roots_add_membership() {
        let mut sets = ObjectSets::compiled(&homes());
        let probe = Path::new("/srv/share/team/a.pdf");
        assert!(!sets.sets_of(probe).has(SetMask::SYNC_ROOTS));
        sets.add_dynamic(
            SetId::SyncRoots,
            &["/srv/share/team/**".to_owned(), "!/srv/share/team/**".to_owned()],
            &homes(),
        );
        assert!(
            sets.sets_of(probe).has(SetMask::SYNC_ROOTS),
            "an exclusion cannot remove it"
        );
    }

    #[test]
    fn identity_bits_by_name_and_linkage() {
        let sets = ObjectSets::compiled(&homes());
        let b = |p: &str| sets.identity_bits(Path::new(p), &[]);
        assert_eq!(
            b("/bin/bash") & (bits::INTERP | bits::SHELL),
            bits::INTERP | bits::SHELL
        );
        assert_ne!(b("/usr/bin/curl") & bits::NETFETCH, 0);
        assert_ne!(b("/usr/bin/tmux") & bits::CMDSRV, 0);
        assert_ne!(b("/usr/bin/dpkg") & bits::PKGMGR, 0);
        assert_ne!(
            b("/usr/bin/dpkg-deb") & bits::PKGMGR,
            0,
            "the archive reader under dpkg"
        );
        assert_ne!(b("/usr/bin/dpkg-split") & bits::PKGMGR, 0);
        assert_ne!(b("/usr/bin/rpm2archive") & bits::PKGMGR, 0);
        assert_ne!(b("/usr/lib/apt/methods/http") & bits::PKGHELPER, 0);
        assert_ne!(b("/usr/bin/btrfs") & bits::CMDPAT, 0);
        assert_ne!(b("/usr/bin/busybox") & bits::CMDPAT, 0, "its mount applet");
        assert_ne!(b("/bin/toybox") & bits::CMDPAT, 0);
        assert_ne!(b("/usr/bin/ssh") & bits::FWD, 0);
        // Design 4.2 step 1a: the shipped forwarders.
        for fwd in [
            "/usr/bin/tor",
            "/usr/sbin/privoxy",
            "/usr/sbin/squid",
            "/usr/bin/cloudflared",
            "/usr/bin/pasta",
        ] {
            assert_ne!(b(fwd) & bits::FWD, 0, "{fwd}");
        }
        assert_eq!(b("/usr/bin/sshd") & bits::FWD, 0);
        assert_eq!(b("/usr/bin/ls"), 0);
        // B0-L2M (2.3): the process sets matched by identity at exec.
        assert_ne!(b("/usr/bin/ssh-agent") & bits::CREDPROC, 0);
        assert_ne!(b("/usr/bin/kwalletd6") & bits::CREDPROC, 0);
        assert_ne!(b("/usr/lib/firefox/firefox") & bits::CREDPROC, 0);
        assert_ne!(b("/usr/sbin/auditd") & bits::SECPROC, 0);
        assert_eq!(b("/usr/sbin/auditd") & bits::CREDPROC, 0);
        assert_eq!(b("/usr/bin/ssh") & (bits::CREDPROC | bits::SECPROC), 0);
        // B0-L7N: resolvers (D-3) and privileged loopback daemons.
        for r in [
            "/usr/lib/systemd/systemd-resolved",
            "/usr/sbin/nscd",
            "/usr/sbin/dnsmasq",
            "/usr/bin/stubby",
        ] {
            assert_ne!(b(r) & bits::RESOLVER, 0, "{r}");
        }
        for d in [
            "/usr/bin/dockerd",
            "/usr/sbin/cupsd",
            "/usr/libexec/cockpit-ws",
            "/usr/sbin/libvirtd",
        ] {
            assert_ne!(b(d) & bits::LOCALADMIN, 0, "{d}");
        }
        assert_eq!(b("/usr/bin/ls") & (bits::RESOLVER | bits::LOCALADMIN), 0);
        let linked = sets.identity_bits(Path::new("/opt/app/bin/tool"), &["libpython3.12.so.1.0".to_owned()]);
        assert_ne!(linked & bits::INTERP, 0);
    }
}
