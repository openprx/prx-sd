//! The errors of the update client (P007-update-format 6.12).
//!
//! No variant carries key material. Network texts are reduced to a short,
//! fixed description; text that comes from a set (validation details) is
//! sanitised before it is stored here ([`sanitize`]).

use crate::SetKind;

/// Why a signature file was refused (6.4 step 2; mapped 1:1 from
/// [`prx_sd_crypto::CryptoError`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SigRefusal {
    /// The signature file is missing, over its 4 KiB cap or malformed.
    Malformed,
    /// The signature file names another label than the kind's.
    LabelMismatch,
    /// The key id is not among the pinned keys.
    KeyNotPinned,
    /// The key is pinned for another role.
    RoleMismatch,
    /// The signature does not verify over the manifest bytes.
    BadSignature,
    /// The signed content is over the crypto layer's input bound.
    TooLong,
}

impl SigRefusal {
    pub(crate) const fn from_crypto(err: prx_sd_crypto::CryptoError) -> Self {
        use prx_sd_crypto::CryptoError as E;
        match err {
            E::LabelMismatch => Self::LabelMismatch,
            E::KeyNotPinned => Self::KeyNotPinned,
            E::RoleMismatch => Self::RoleMismatch,
            E::BadSignature => Self::BadSignature,
            E::TooLong => Self::TooLong,
            _ => Self::Malformed,
        }
    }
}

/// Errors of [`crate::update`], [`crate::rollback`] and the other entry points.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum UpdateError {
    /// A request failed (connect, timeout, HTTP status, refused redirect).
    #[error("network error: {detail}")]
    Network { detail: String },
    /// The source has no signed release of this kind (HTTP 404), and none
    /// was ever accepted.
    #[error("no signed release of this kind is published")]
    NoSignedRelease,
    /// The source has no release of a kind that was accepted before.
    #[error("the source no longer offers {kind}")]
    SourceMissingKind { kind: SetKind },
    /// The manifest is over its 1 MiB cap.
    #[error("manifest is over its size cap")]
    ManifestTooLarge,
    /// The manifest signature was refused.
    #[error("manifest signature refused: {reason:?}")]
    SignatureRefused { reason: SigRefusal },
    /// The manifest is signed by a key below the kind's epoch floor.
    #[error("manifest is signed by a retired key")]
    KeyRetired,
    /// The manifest does not parse or breaks a rule of 5.2.
    #[error("manifest invalid: {detail}")]
    ManifestInvalid { detail: &'static str },
    /// The manifest is of another kind than the one fetched.
    #[error("manifest is of another kind")]
    KindMismatch,
    /// `created` is more than 24 hours ahead of the wall clock.
    #[error("manifest is not yet valid")]
    NotYetValid,
    /// The manifest has expired.
    #[error("manifest has expired")]
    Expired,
    /// The release needs a newer client.
    #[error("release needs client version {min_client} or newer")]
    ClientTooOld { min_client: String },
    /// The offered serial is below the highest accepted one.
    #[error("offered serial {offered} is below the highest accepted serial {highest}")]
    Rollback { offered: u64, highest: u64 },
    /// The highest accepted serial is offered with another set identity.
    #[error("serial reused with other content")]
    SerialReuse,
    /// The offered serial was rolled back from; only `--force` installs it.
    #[error("serial {serial} was rolled back from")]
    Blocked { serial: u64 },
    /// Not enough free space for the download and the set.
    #[error("not enough free space")]
    InsufficientSpace,
    /// A downloaded asset differs from the manifest (size or SHA-256).
    #[error("downloaded asset does not match the manifest")]
    AssetMismatch,
    /// The index does not decompress, match its digest or parse.
    #[error("index invalid")]
    IndexInvalid,
    /// A bundle entry broke the archive or path rules.
    #[error("archive entry refused: {reason}")]
    ArchiveEntryRefused { reason: String },
    /// The unpacked files differ from the index.
    #[error("unpacked files do not match the index")]
    IndexMismatch,
    /// The set failed validation in staging.
    #[error("set validation failed: {detail}")]
    ValidationFailed { detail: String },
    /// No kept set can be rolled back to. `blocked_available`: a kept set
    /// that verifies exists but is blocked, so `--force` would use it.
    #[error("nothing to roll back to")]
    NothingToRollBack { blocked_available: bool },
    /// Another update, rollback or recovery holds the lock.
    #[error("another update is running")]
    Busy,
    /// The data directory is not trusted for this process.
    #[error("the data directory is not trusted")]
    DataDirUntrusted,
    /// The crypto provider is unavailable (suite 0x0001 unsupported).
    #[error("crypto provider unavailable")]
    CryptoUnavailable,
    /// A file system operation failed.
    #[error("i/o error: {detail}")]
    Io { detail: String },
}

impl UpdateError {
    pub(crate) fn io(err: &std::io::Error) -> Self {
        Self::Io {
            detail: sanitize(&err.kind().to_string()),
        }
    }

    pub(crate) fn io_msg(msg: &str) -> Self {
        Self::Io { detail: sanitize(msg) }
    }

    pub(crate) fn network(msg: &str) -> Self {
        Self::Network { detail: sanitize(msg) }
    }

    /// Whether this refusal is logged at warning level (6.5).
    pub const fn is_warning(&self) -> bool {
        matches!(self, Self::SerialReuse | Self::Rollback { .. } | Self::KeyRetired)
    }
}

impl From<std::io::Error> for UpdateError {
    fn from(err: std::io::Error) -> Self {
        Self::io(&err)
    }
}

/// Longest sanitised text kept.
const MAX_TEXT: usize = 200;

/// Text safe to store and display: control, bidi and other format
/// characters replaced, at most 200 characters.
pub fn sanitize(text: &str) -> String {
    text.chars()
        .take(MAX_TEXT)
        .map(|c| {
            if c.is_control() || is_format_char(c) {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect()
}

/// Bidi controls, zero-width and other invisible format characters.
const fn is_format_char(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_replaces_controls_and_caps_length() {
        assert_eq!(sanitize("a\u{1b}[31mb\u{202e}c\n"), "a\u{fffd}[31mb\u{fffd}c\u{fffd}");
        assert_eq!(sanitize(&"x".repeat(500)).chars().count(), MAX_TEXT);
    }

    #[test]
    fn crypto_errors_map_one_to_one() {
        use prx_sd_crypto::CryptoError as E;
        assert_eq!(SigRefusal::from_crypto(E::SigFileMalformed), SigRefusal::Malformed);
        assert_eq!(SigRefusal::from_crypto(E::LabelMismatch), SigRefusal::LabelMismatch);
        assert_eq!(SigRefusal::from_crypto(E::KeyNotPinned), SigRefusal::KeyNotPinned);
        assert_eq!(SigRefusal::from_crypto(E::RoleMismatch), SigRefusal::RoleMismatch);
        assert_eq!(SigRefusal::from_crypto(E::BadSignature), SigRefusal::BadSignature);
        assert_eq!(SigRefusal::from_crypto(E::TooLong), SigRefusal::TooLong);
    }
}
