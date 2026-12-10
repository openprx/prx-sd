//! Artefact kinds, their labels, roles, limits and trees
//! (P007-update-format sections 2, 5.7 and 5.8).

use std::fmt;

use prx_sd_crypto::{Label, Role};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;

/// A kind of signed set. Each kind has its own manifest, label or `kind`
/// field, serial, state and epoch floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SetKind {
    /// YARA rules, hash lists, IOC lists, rule overrides.
    Signatures,
    /// ML models and model-file rule data.
    Models,
    /// Object sets, command patterns, allowlist, real-time tier, Sigstore root.
    TrustData,
}

/// Size, count and time limits of one kind (5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KindLimits {
    /// Largest manifest read.
    pub manifest: u64,
    /// Largest signature file read.
    pub signature: u64,
    /// Largest compressed index.
    pub index_compressed: u64,
    /// Largest decompressed index.
    pub index_decompressed: u64,
    /// Largest full bundle.
    pub full_bundle: u64,
    /// Largest sum of file sizes.
    pub unpacked_total: u64,
    /// Most files in a set.
    pub files: u64,
    /// Largest single file.
    pub single_file: u64,
    /// Default lifetime in days (producer side; informational here).
    pub default_lifetime_days: i64,
    /// Lifetime cap in days: `expires <= created + cap`.
    pub lifetime_cap_days: i64,
    /// Days after `created` after which the set is stale.
    pub stale_after_days: i64,
}

const SIGNATURES_LIMITS: KindLimits = KindLimits {
    manifest: MIB,
    signature: 4 * KIB,
    index_compressed: 32 * MIB,
    index_decompressed: 64 * MIB,
    full_bundle: 512 * MIB,
    unpacked_total: 2 * GIB,
    files: 200_000,
    single_file: 256 * MIB,
    default_lifetime_days: 14,
    lifetime_cap_days: 30,
    stale_after_days: 7,
};

const TRUST_DATA_LIMITS: KindLimits = KindLimits {
    manifest: MIB,
    signature: 4 * KIB,
    index_compressed: 4 * MIB,
    index_decompressed: 16 * MIB,
    full_bundle: 64 * MIB,
    unpacked_total: 256 * MIB,
    files: 10_000,
    single_file: 16 * MIB,
    default_lifetime_days: 30,
    lifetime_cap_days: 60,
    stale_after_days: 15,
};

const MODELS_LIMITS: KindLimits = KindLimits {
    manifest: MIB,
    signature: 4 * KIB,
    index_compressed: 4 * MIB,
    index_decompressed: 16 * MIB,
    full_bundle: GIB,
    unpacked_total: 4 * GIB,
    files: 10_000,
    single_file: 2 * GIB,
    default_lifetime_days: 90,
    lifetime_cap_days: 180,
    stale_after_days: 45,
};

impl SetKind {
    /// Every kind, in the order a run updates them (section 6).
    pub const RUN_ORDER: [Self; 3] = [Self::Signatures, Self::Models, Self::TrustData];

    /// The `kind` string of the manifest, the index and the asset names.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Signatures => "signatures",
            Self::Models => "models",
            Self::TrustData => "trust-data",
        }
    }

    /// Parses a `kind` string.
    pub fn parse(s: &str) -> Option<Self> {
        Self::RUN_ORDER.into_iter().find(|k| k.as_str() == s)
    }

    /// The signature label of the kind's manifest (section 2). Fixed here;
    /// a signature file never chooses it.
    pub const fn label(self) -> Label {
        match self {
            Self::Signatures | Self::Models => Label::SignaturesManifest,
            Self::TrustData => Label::TrustData,
        }
    }

    /// The key role bound to [`SetKind::label`].
    pub const fn role(self) -> Role {
        self.label().role()
    }

    /// The limits of 5.7.
    pub const fn limits(self) -> &'static KindLimits {
        match self {
            Self::Signatures => &SIGNATURES_LIMITS,
            Self::Models => &MODELS_LIMITS,
            Self::TrustData => &TRUST_DATA_LIMITS,
        }
    }

    /// Top-level directories of the kind's tree (5.8).
    pub const fn top_level(self) -> &'static [&'static str] {
        match self {
            Self::Signatures => &["yara", "hashes", "ioc", "overrides"],
            Self::Models => &["ml", "model-rules"],
            Self::TrustData => &[
                "object-sets",
                "command-patterns",
                "allowlist",
                "realtime-tier",
                "sigstore",
            ],
        }
    }

    /// Top-level directories this client installs and ignores (5.5, 5.8).
    pub const fn forward(self) -> &'static [&'static str] {
        match self {
            Self::Signatures => &["clamav"],
            Self::Models | Self::TrustData => &[],
        }
    }

    /// Whether every file is re-hashed when the set is opened (6.9, S2):
    /// all of `trust-data`, and `model-rules/` of `models`.
    pub(crate) fn rehash_at_open(self, path: &str) -> bool {
        match self {
            Self::TrustData => true,
            Self::Models => path.starts_with("model-rules/"),
            Self::Signatures => false,
        }
    }
}

impl fmt::Display for SetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_and_roles_per_kind() {
        assert_eq!(SetKind::Signatures.label(), Label::SignaturesManifest);
        assert_eq!(SetKind::Models.label(), Label::SignaturesManifest);
        assert_eq!(SetKind::TrustData.label(), Label::TrustData);
        assert_eq!(SetKind::Signatures.role(), Role::Signatures);
        assert_eq!(SetKind::Models.role(), Role::Signatures);
        assert_eq!(SetKind::TrustData.role(), Role::Trust);
    }

    #[test]
    fn kind_strings_round_trip() {
        for kind in SetKind::RUN_ORDER {
            assert_eq!(SetKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(SetKind::parse("Signatures"), None);
        assert_eq!(SetKind::parse("releases"), None);
    }
}
