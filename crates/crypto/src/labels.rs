//! Labels of the labelled constructions. Each enum is closed: a new use adds a
//! variant (and a spec line in the plan that owns it), never a free string.

/// A signature label (design 2.2, 2.3).
///
/// Every variant is bound to exactly one key [`Role`] ([`Label::role`]); no
/// label exists without a role (F-C4). The `.sig` verifier of P007 batch 0
/// accepts a key only from the pinned keys of that role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Label {
    /// `"signatures-manifest"`: signature set manifests (P007), role `Signatures`.
    SignaturesManifest,
    /// `"releases-checksums"`: release checksum files (P007), role `Releases`.
    ReleasesChecksums,
    /// `"plugins-manifest"`: plugin manifests (P006), role `Plugins`.
    PluginsManifest,
    /// `"model-manifest"`: Sylvode reference model manifests (P011), role
    /// `Signatures` (Amendment MF0-D7).
    ModelManifest,
    /// `"trust-data"`: `trust-data` set manifests (P007 5.8.2, Amendment
    /// P007-0), role `Trust`.
    TrustData,
}

impl Label {
    /// The label string, without the `"PRX-SD 1.0 "` prefix.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SignaturesManifest => "signatures-manifest",
            Self::ReleasesChecksums => "releases-checksums",
            Self::PluginsManifest => "plugins-manifest",
            Self::ModelManifest => "model-manifest",
            Self::TrustData => "trust-data",
        }
    }

    /// The key role bound to this label (design 2.3, Amendment MF0-D7).
    pub const fn role(self) -> Role {
        match self {
            Self::SignaturesManifest | Self::ModelManifest => Role::Signatures,
            Self::ReleasesChecksums => Role::Releases,
            Self::PluginsManifest => Role::Plugins,
            Self::TrustData => Role::Trust,
        }
    }
}

/// Labels of the labelled hash (design 2.3). Additive, one variant per use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashLabel {
    /// `"audit record"`: the B8 audit hash chain.
    AuditRecord,
    /// `"index"`: the P007 set index.
    Index,
    /// `"model fingerprint"`: the P011 model root record.
    ModelFingerprint,
}

impl HashLabel {
    /// The label string, without the `"PRX-SD 1.0 "` prefix.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuditRecord => "audit record",
            Self::Index => "index",
            Self::ModelFingerprint => "model fingerprint",
        }
    }
}

/// Key roles of the update and plugin trust model (P007 D3, P006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Signs signature set manifests and model manifests.
    Signatures,
    /// Signs release checksum files.
    Releases,
    /// Signs plugin manifests.
    Plugins,
    /// Signs `trust-data` set manifests (P007-0 decision E1): data that can
    /// relax protection has its own key.
    Trust,
}

/// Labels of `ExpandWithLabel` (design 2.3, 4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KdfLabel {
    /// `"vault entry key"`: the AES-128 key of a vault entry.
    VaultEntryKey,
    /// `"vault entry nonce"`: the base nonce of a vault entry.
    VaultEntryNonce,
}

impl KdfLabel {
    /// The label string, without the `"PRX-SD 1.0 "` prefix.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VaultEntryKey => "vault entry key",
            Self::VaultEntryNonce => "vault entry nonce",
        }
    }
}

/// HPKE `info` values (design 5). The info bytes are `"PRX-SD 1.0 " + label`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HpkeInfo {
    /// `"community report"`: community reports (B6.4).
    CommunityReport,
}

impl HpkeInfo {
    /// The label string, without the `"PRX-SD 1.0 "` prefix.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CommunityReport => "community report",
        }
    }
}
