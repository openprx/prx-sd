//! The provenance record (design 1.3) and its stored form.
//!
//! A record is stored as one schema byte followed by the postcard encoding,
//! at most [`MAX_RECORD`] bytes. A record whose schema byte is not
//! [`SCHEMA_VERSION`], or that does not decode within its bounds, reads as
//! absent, which makes the identity `untrusted` (fail-safe).

use serde::{Deserialize, Serialize};

use crate::bounded::{BoundedPath, BoundedStr, BoundedVec, Sha256};
use crate::key::IdentityKey;

/// Schema version of [`Provenance`] records.
pub const SCHEMA_VERSION: u8 = 1;
/// Largest stored record, schema byte included.
pub const MAX_RECORD: usize = 4096;

/// A package manager whose database the indexer reads (design 1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PkgManager {
    Dpkg,
    Rpm,
    Apk,
    Pacman,
}

impl PkgManager {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dpkg => "dpkg",
            Self::Rpm => "rpm",
            Self::Apk => "apk",
            Self::Pacman => "pacman",
        }
    }
}

/// Where an object came from (design 1.3).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Origin {
    /// URL reduced to the host (privacy, P000 2.7).
    Download {
        creator_exe: Sha256,
        host: Option<BoundedStr<253>>,
    },
    PackageManager {
        manager: PkgManager,
        package: BoundedStr<128>,
        version: BoundedStr<64>,
    },
    AppStore {
        store: BoundedStr<32>,
    },
    RemovableMedia {
        fs_uuid: BoundedStr<64>,
    },
    LocalBuild {
        toolchain_exe: Sha256,
    },
    Extracted {
        parent: Option<IdentityKey>,
    },
    NetworkPipe {
        writer_exe: Sha256,
    },
    Baseline {
        baseline_id: u32,
    },
    Unknown,
    /// Written inside its own folder by the updater of an application
    /// installed in a home ([`crate::selfupdate`]).
    SelfUpdate {
        updater_exe: Sha256,
    },
}

/// Risky entitlements of a Developer ID signature (bit set).
pub mod entitlement {
    pub const ALLOW_DYLD_ENV: u8 = 1 << 0;
    pub const DISABLE_LIBRARY_VALIDATION: u8 = 1 << 1;
    pub const ALLOW_UNSIGNED_EXEC_MEMORY: u8 = 1 << 2;
    pub const GET_TASK_ALLOW: u8 = 1 << 3;
}

/// Who vouches for the object (design 1.3). Non-exhaustive: the macOS
/// design (B0-M0 15.3) adds signers; new variants are appended, so stored
/// records keep their encoding.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Signer {
    None,
    Platform,
    DeveloperId {
        team_id: BoundedStr<10>,
        notarized: bool,
        hardened_runtime: bool,
        risky_entitlements: u8,
    },
    PackageDigest {
        verified: bool,
    },
    /// P007-update-format 6.10.3: the class is honoured only while the set
    /// identity `list_digest` is the active `trust-data` set and its relaxing
    /// data has not lapsed.
    SignedAllowlist {
        list_version: u64,
        list_digest: Sha256,
    },
}

/// Trust classes (design 1.1).
///
/// The discriminants are the kernel's `TC_*`
/// numbers of B0-L2 `taint.h` ([`TrustClass::kernel_code`]); the stored
/// encoding is the variant order below, which only ever grows at the end.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum TrustClass {
    Platform = 1,
    PackageVerified = 2,
    PackageScript = 3,
    Notarized = 4,
    SignedAllowlist = 5,
    Learned = 6,
    UserAllowed = 7,
    /// Never stored in the kernel map: an absent identity is untrusted.
    Untrusted = 0,
}

impl TrustClass {
    /// The kernel's `TC_*` number.
    pub const fn kernel_code(self) -> u32 {
        self as u32
    }

    /// The class of a kernel `TC_*` number.
    pub const fn from_kernel_code(code: u32) -> Option<Self> {
        Some(match code {
            0 => Self::Untrusted,
            1 => Self::Platform,
            2 => Self::PackageVerified,
            3 => Self::PackageScript,
            4 => Self::Notarized,
            5 => Self::SignedAllowlist,
            6 => Self::Learned,
            7 => Self::UserAllowed,
            _ => return None,
        })
    }

    /// Every class, in the order of design 1.1.
    pub const ALL: [Self; 8] = [
        Self::Platform,
        Self::PackageVerified,
        Self::PackageScript,
        Self::Notarized,
        Self::SignedAllowlist,
        Self::Learned,
        Self::UserAllowed,
        Self::Untrusted,
    ];

    /// Whether the class makes an identity trusted. `UserAllowed` is trusted
    /// only for the granting uid; [`crate::TrustIndex`] resolves that before
    /// it returns the class.
    pub const fn is_trusted(self) -> bool {
        !matches!(self, Self::Untrusted)
    }

    /// The stored name of the class.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Platform => "platform",
            Self::PackageVerified => "package-verified",
            Self::PackageScript => "package-script",
            Self::Notarized => "notarized",
            Self::SignedAllowlist => "signed-allowlist",
            Self::Learned => "learned",
            Self::UserAllowed => "user-allowed",
            Self::Untrusted => "untrusted",
        }
    }
}

/// Why an identity has its class: one variant per row of design 1.1, plus
/// `Modified`, `BaselineDetected` and `Revoked`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TrustReason {
    Platform,
    PackageVerified,
    PackageScript,
    Notarized,
    SignedAllowlist,
    Learned,
    UserAllowed,
    /// The default: nothing establishes trust.
    Untrusted,
    /// The content no longer matches the digest that established trust.
    Modified,
    /// The baseline scan detected the file, so it was not learned.
    BaselineDetected,
    /// Trust was withdrawn (allowlist entry removed, grant revoked).
    Revoked,
    /// The byte-compiled module of a verified package source, its header
    /// naming that source's time and size (audit L2E MF-9).
    PackageBytecode,
    /// Written by a trusted application's own updater inside the
    /// application's folder ([`crate::selfupdate`]).
    SelfUpdate,
}

impl TrustReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Platform => "platform binary",
            Self::PackageVerified => "installed package from a signed repository, digest matches",
            Self::PackageScript => "script of a package from a signed repository",
            Self::Notarized => "notarized developer signature",
            Self::SignedAllowlist => "listed in the signed allowlist",
            Self::Learned => "present and clean at the first-run baseline",
            Self::UserAllowed => "allowed by a user",
            Self::Untrusted => "no trusted origin",
            Self::Modified => "content changed after it was verified",
            Self::BaselineDetected => "detected by the baseline scan",
            Self::Revoked => "trust revoked",
            Self::PackageBytecode => "byte-compiled module of a verified package file",
            Self::SelfUpdate => "written by the application's own updater inside its folder",
        }
    }
}

/// The question a prompt asks (design 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PromptTrigger {
    DocumentSend,
}

/// A remembered answer; it applies only to trees of `uid` (M20).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub trigger: PromptTrigger,
    pub allow: bool,
    pub at_ms: i64,
    pub uid: u32,
}

/// Identity bits that travel with a trusted identity into the kernel's
/// `trusted_inode` value (design 1.1). The bit numbers are the `ID_*` of
/// B0-L2 `taint.h`, in design 1.1 order.
pub mod bits {
    /// Interpreter class (TR-4).
    pub const INTERP: u16 = 1 << 0;
    /// Package manager (TR-11).
    pub const PKGMGR: u16 = 1 << 1;
    /// Shell (TR-5b).
    pub const SHELL: u16 = 1 << 2;
    /// Command server (1.12).
    pub const CMDSRV: u16 = 1 << 3;
    /// Forwarder (4.5).
    pub const FWD: u16 = 1 << 4;
    /// Binary named by a command pattern (3.3).
    pub const CMDPAT: u16 = 1 << 5;
    /// Network fetcher (TR-5).
    pub const NETFETCH: u16 = 1 << 6;
    /// Helper identity of the package-manager family (TR-11).
    pub const PKGHELPER: u16 = 1 << 7;
    /// Member of the `security-processes` set (2.3, A6).
    pub const SECPROC: u16 = 1 << 8;
    /// Member of the `credential-processes` set (2.3, 2.4 H-1).
    pub const CREDPROC: u16 = 1 << 9;
    /// Member of the `browsers` origin set (3.9, B0-L6).
    pub const BROWSER: u16 = 1 << 10;
    /// Member of the `mail-clients` origin set (3.9, B0-L6).
    pub const MAIL_CLIENT: u16 = 1 << 11;
    /// Member of the `archive-tools` origin set (3.9, B0-L6).
    pub const ARCHIVE_TOOL: u16 = 1 << 12;
    /// Member of the `toolchains` origin set (3.9, B0-L6).
    pub const TOOLCHAIN: u16 = 1 << 13;
    /// Every origin-role bit: an identity carrying one makes the kernel
    /// report its creations to the creation journal.
    pub const ORIGIN_ROLES: u16 = BROWSER | MAIL_CLIENT | ARCHIVE_TOOL | TOOLCHAIN;
    /// Local name resolver (B0-L7N D-3): a governed connect to its loopback
    /// listener off port 53 is refused.
    pub const RESOLVER: u16 = 1 << 14;
    /// Privileged daemon with a loopback control listener (B0-L7N): a
    /// governed connect to its loopback listener is refused.
    pub const LOCALADMIN: u16 = 1 << 15;
}

/// The provenance record of one identity (design 1.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub origin: Origin,
    pub signer: Signer,
    pub first_seen_ms: i64,
    pub first_path: BoundedPath<512>,
    pub sha256: Option<Sha256>,
    pub trust: TrustClass,
    pub reason: TrustReason,
    pub answers: BoundedVec<Answer, 4>,
    /// Identity bits ([`bits`]) of a trusted identity.
    pub bits: u16,
    /// The identity has been executed at least once (eviction order, 1.3).
    pub executed: bool,
    /// When the identity was last seen gone (`nlink == 0` or replaced);
    /// `None` while it lives (eviction order, 1.3).
    pub gone_since_ms: Option<i64>,
    /// The kernel write generation read before the content was hashed for
    /// a trusted record (revision 6.1, G1); `None` without a kernel program.
    pub write_gen: Option<u64>,
}

impl Provenance {
    /// A record with no trust for an object first seen at `path`.
    pub fn untrusted(origin: Origin, first_seen_ms: i64, path: &std::path::Path) -> Self {
        Self {
            origin,
            signer: Signer::None,
            first_seen_ms,
            first_path: BoundedPath::sanitised(path),
            sha256: None,
            trust: TrustClass::Untrusted,
            reason: TrustReason::Untrusted,
            answers: BoundedVec::new(),
            bits: 0,
            executed: false,
            gone_since_ms: None,
            write_gen: None,
        }
    }

    /// The stored form: schema byte plus postcard, at most [`MAX_RECORD`].
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = vec![SCHEMA_VERSION];
        let body = postcard::to_allocvec(self).map_err(|_| RecordError::Encode)?;
        out.extend_from_slice(&body);
        if out.len() > MAX_RECORD {
            return Err(RecordError::TooLarge);
        }
        Ok(out)
    }

    /// Decodes a stored record; `None` for an unknown schema version, an
    /// oversized record or any decoding failure.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_RECORD {
            return None;
        }
        let (&version, body) = bytes.split_first()?;
        if version != SCHEMA_VERSION {
            return None;
        }
        let (record, rest) = postcard::take_from_bytes::<Self>(body).ok()?;
        rest.is_empty().then_some(record)
    }

    /// The remembered answer for `trigger` that applies to `uid`.
    pub fn answer_for(&self, trigger: PromptTrigger, uid: u32) -> Option<Answer> {
        self.answers
            .iter()
            .rev()
            .find(|a| a.trigger == trigger && a.uid == uid)
            .copied()
    }

    /// Records an answer, replacing an earlier one of the same uid and
    /// trigger (design 5.3).
    pub fn remember(&mut self, answer: Answer) {
        self.answers
            .retain(|a| !(a.trigger == answer.trigger && a.uid == answer.uid));
        self.answers.push_evicting_oldest(answer);
    }
}

/// A record that cannot be stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    #[error("the provenance record could not be encoded")]
    Encode,
    #[error("the provenance record exceeds 4 KiB")]
    TooLarge,
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn provenance_record_bounded_and_sanitised() {
        // A hostile path: control characters, an escape sequence, a bidi
        // override, invalid UTF-8 (on Unix) and far more than 512 bytes.
        let mut raw = String::from("/home/u/\u{1b}[31mred\u{202e}txt.exe\n");
        raw.push_str(&"\u{e9}".repeat(400));
        let path = Path::new(&raw);
        let mut prov = Provenance::untrusted(Origin::Unknown, 1, path);
        let shown = prov.first_path.as_str();
        assert!(shown.len() <= 512);
        assert!(shown.starts_with("/home/u/\\x1b[31mred\\xe2\\x80\\xaetxt.exe\\x0a"));
        assert!(!shown.chars().any(char::is_control));
        // Truncation never splits a character.
        assert!(std::str::from_utf8(shown.as_bytes()).is_ok());

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let bad = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/\xff\xfeend"));
            assert_eq!(BoundedPath::<512>::sanitised(bad).as_str(), "/tmp/\\xff\\xfeend");
        }

        // Long strings in the origin are truncated, never stored whole.
        prov.origin = Origin::PackageManager {
            manager: PkgManager::Dpkg,
            package: BoundedStr::truncated(&"p".repeat(1000)),
            version: BoundedStr::truncated(&"9".repeat(1000)),
        };
        // Answers are bounded at four.
        for uid in 0..10 {
            prov.remember(Answer {
                trigger: PromptTrigger::DocumentSend,
                allow: true,
                at_ms: i64::from(uid),
                uid,
            });
        }
        assert_eq!(prov.answers.len(), 4);
        let bytes = prov.encode().unwrap();
        assert!(bytes.len() <= MAX_RECORD);
        assert_eq!(Provenance::decode(&bytes), Some(prov));

        // A stored record whose path holds a control character, or whose
        // list exceeds its bound, does not decode.
        let mut forged = Provenance::untrusted(Origin::Unknown, 1, Path::new("/x"));
        forged.first_path = BoundedPath::sanitised(Path::new("/ok"));
        let mut bytes = forged.encode().unwrap();
        let at = bytes.windows(3).position(|w| w == b"/ok").unwrap();
        bytes[at + 1] = b'\n';
        assert_eq!(Provenance::decode(&bytes), None);
        // An oversized buffer is refused before decoding.
        assert_eq!(Provenance::decode(&vec![SCHEMA_VERSION; MAX_RECORD + 1]), None);
    }

    #[test]
    fn unknown_schema_version_decodes_as_absent() {
        let prov = Provenance::untrusted(Origin::Unknown, 5, Path::new("/usr/bin/x"));
        let mut bytes = prov.encode().unwrap();
        assert!(Provenance::decode(&bytes).is_some());
        bytes[0] = SCHEMA_VERSION + 1;
        assert_eq!(Provenance::decode(&bytes), None);
        assert_eq!(Provenance::decode(&[]), None);
        // Trailing bytes are refused.
        let mut long = prov.encode().unwrap();
        long.push(0);
        assert_eq!(Provenance::decode(&long), None);
    }

    #[test]
    fn answers_are_per_uid() {
        let mut prov = Provenance::untrusted(Origin::Unknown, 5, Path::new("/x"));
        let answer = |uid, allow| Answer {
            trigger: PromptTrigger::DocumentSend,
            allow,
            at_ms: 1,
            uid,
        };
        prov.remember(answer(1000, true));
        prov.remember(answer(1001, false));
        prov.remember(answer(1000, false));
        assert_eq!(prov.answers.len(), 2);
        assert_eq!(
            prov.answer_for(PromptTrigger::DocumentSend, 1000).map(|a| a.allow),
            Some(false)
        );
        assert_eq!(prov.answer_for(PromptTrigger::DocumentSend, 1002), None);
    }

    #[test]
    fn trust_class_kernel_codes_match_taint_h() {
        // `TC_*` of B0-L2 `taint.h`.
        let table = [
            (TrustClass::Untrusted, 0),
            (TrustClass::Platform, 1),
            (TrustClass::PackageVerified, 2),
            (TrustClass::PackageScript, 3),
            (TrustClass::Notarized, 4),
            (TrustClass::SignedAllowlist, 5),
            (TrustClass::Learned, 6),
            (TrustClass::UserAllowed, 7),
        ];
        assert_eq!(table.len(), TrustClass::ALL.len());
        for (class, code) in table {
            assert_eq!(class.kernel_code(), code, "{class:?}");
            assert_eq!(TrustClass::from_kernel_code(code), Some(class));
        }
        for class in TrustClass::ALL {
            assert_eq!(TrustClass::from_kernel_code(class.kernel_code()), Some(class));
        }
        assert_eq!(TrustClass::from_kernel_code(8), None);
    }

    #[test]
    fn identity_bits_match_taint_h() {
        // `ID_*` of B0-L2 `taint.h`.
        assert_eq!(bits::INTERP, 1 << 0);
        assert_eq!(bits::PKGMGR, 1 << 1);
        assert_eq!(bits::SHELL, 1 << 2);
        assert_eq!(bits::CMDSRV, 1 << 3);
        assert_eq!(bits::FWD, 1 << 4);
        assert_eq!(bits::CMDPAT, 1 << 5);
        assert_eq!(bits::NETFETCH, 1 << 6);
        // `ID_SECPROC` and `ID_CREDPROC` of B0-L2M `memory.h`.
        assert_eq!(bits::SECPROC, 1 << 8);
        assert_eq!(bits::CREDPROC, 1 << 9);
        // `ID_RESOLVER` and `ID_LOCALADMIN` of B0-L7N `taint.h`.
        assert_eq!(bits::RESOLVER, 1 << 14);
        assert_eq!(bits::LOCALADMIN, 1 << 15);
        assert_eq!(bits::PKGHELPER, 1 << 7);
        // `ID_*` of B0-L6 `origin.h`.
        assert_eq!(bits::BROWSER, 1 << 10);
        assert_eq!(bits::MAIL_CLIENT, 1 << 11);
        assert_eq!(bits::ARCHIVE_TOOL, 1 << 12);
        assert_eq!(bits::TOOLCHAIN, 1 << 13);
        assert_eq!(bits::ORIGIN_ROLES, 0x3c00);
    }
}
