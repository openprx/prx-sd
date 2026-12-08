//! `prx-model-manifest/1` (plan P011 9.1, design MF0 4.5.2): the JSON form of
//! a fingerprint, written with canonical key order.
//!
//! Every object's keys are declared in lexicographic order and written
//! compact, so the same fingerprint always gives the same bytes. Digests are
//! 64 lower-case hex characters. There is no embedded signature: a Sylvode
//! manifest is signed by a detached `prx-sd-sig/1` file over its exact bytes.

use prx_sd_crypto::{ContentDigest, Crypto};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::encode::derive;
use super::verify::ManifestError;
use super::{Fingerprint, FingerprintError, TensorPrint};
use crate::facts::ModelFormat;

/// The value of the manifest's `schema` key.
pub const MANIFEST_SCHEMA: &str = "prx-model-manifest/1";
/// Largest manifest read (about 100 000 tensor entries), below the 64 MiB
/// signed-content cap of `prx-sd-crypto`.
pub const MANIFEST_MAX: usize = 32 * 1024 * 1024;

const HEX: &[u8; 16] = b"0123456789abcdef";

/// A 32-byte digest, written as 64 lower-case hex characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Hex32(pub [u8; 32]);

impl Hex32 {
    /// The 64 lower-case hex characters.
    pub fn to_hex(self) -> String {
        let mut out = String::with_capacity(64);
        for b in self.0 {
            out.push(char::from(HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0')));
            out.push(char::from(HEX.get(usize::from(b & 15)).copied().unwrap_or(b'0')));
        }
        out
    }

    /// Parses exactly 64 lower-case hex characters.
    pub fn parse(s: &str) -> Option<Self> {
        let bytes = s.as_bytes();
        if bytes.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (dst, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
            let [hi, lo] = <[u8; 2]>::try_from(pair).ok()?;
            *dst = (nibble(hi)? << 4) | nibble(lo)?;
        }
        Some(Self(out))
    }
}

const fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

impl Serialize for Hex32 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Hex32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse(&s).ok_or_else(|| serde::de::Error::custom("expected 64 lower-case hex characters"))
    }
}

/// A content digest: length and root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DigestRef {
    pub len: u64,
    pub root: Hex32,
}

impl From<ContentDigest> for DigestRef {
    fn from(d: ContentDigest) -> Self {
        Self {
            len: d.length,
            root: Hex32(d.root),
        }
    }
}

impl From<DigestRef> for ContentDigest {
    fn from(d: DigestRef) -> Self {
        Self {
            length: d.len,
            root: d.root.0,
        }
    }
}

/// One tensor entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestTensor {
    pub digest: Hex32,
    pub dtype: String,
    pub len: u64,
    pub name: String,
    pub shape: Vec<u64>,
}

impl ManifestTensor {
    fn print(&self) -> TensorPrint {
        TensorPrint {
            name: self.name.clone(),
            dtype: self.dtype.clone(),
            shape: self.shape.clone(),
            len: self.len,
            digest: self.digest.0,
        }
    }
}

/// Where the model came from, when known.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hf_repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
}

/// A `prx-model-manifest/1` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub created_by: String,
    pub file_sha256: Hex32,
    pub format: ModelFormat,
    pub layout: DigestRef,
    pub metadata: DigestRef,
    pub physical: DigestRef,
    pub root: Hex32,
    /// Always [`MANIFEST_SCHEMA`].
    pub schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceRef>,
    /// Record order: sorted by name bytes, ties in file order.
    pub tensors: Vec<ManifestTensor>,
}

impl Manifest {
    /// The manifest of a fingerprint.
    pub fn of(fp: &Fingerprint, source: Option<SourceRef>) -> Self {
        Self {
            created_by: concat!("prx-sd ", env!("CARGO_PKG_VERSION")).to_owned(),
            file_sha256: Hex32(fp.file_sha256),
            format: fp.format,
            layout: fp.layout.into(),
            metadata: fp.metadata.into(),
            physical: fp.physical.into(),
            root: Hex32(fp.root),
            schema: MANIFEST_SCHEMA.to_owned(),
            source,
            tensors: fp
                .tensors
                .iter()
                .map(|t| ManifestTensor {
                    digest: Hex32(t.digest),
                    dtype: t.dtype.clone(),
                    len: t.len,
                    name: t.name.clone(),
                    shape: t.shape.clone(),
                })
                .collect(),
        }
    }

    /// The canonical bytes: compact JSON, keys in lexicographic order.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ManifestError> {
        serde_json::to_vec(self).map_err(|_| ManifestError::Malformed)
    }

    /// Parses a manifest of at most [`MANIFEST_MAX`] bytes. The size is
    /// checked before anything is parsed.
    pub fn parse(bytes: &[u8]) -> Result<Self, ManifestError> {
        if bytes.len() > MANIFEST_MAX {
            return Err(ManifestError::TooLarge {
                len: bytes.len() as u64,
            });
        }
        let manifest: Self = serde_json::from_slice(bytes).map_err(|_| ManifestError::Malformed)?;
        if manifest.schema != MANIFEST_SCHEMA {
            return Err(ManifestError::Malformed);
        }
        Ok(manifest)
    }

    /// Checks that the tensors are in record order and that `layout` and
    /// `root` follow from the tensors and `metadata`. A manifest whose root
    /// does not follow from its own entries is refused.
    pub fn check(&self, crypto: &Crypto) -> Result<(), ManifestError> {
        let prints: Vec<TensorPrint> = self.tensors.iter().map(ManifestTensor::print).collect();
        let sorted = prints
            .windows(2)
            .all(|w| matches!(w, [a, b] if a.name.as_bytes() <= b.name.as_bytes()));
        if !sorted {
            return Err(ManifestError::Inconsistent);
        }
        let derived = derive(crypto, self.format, &prints, &self.metadata.into()).map_err(|e| match e {
            FingerprintError::Crypto(c) => ManifestError::Crypto(c),
            FingerprintError::Limit(_) | FingerprintError::Source(_) => ManifestError::Inconsistent,
        })?;
        if derived.root != self.root.0 || DigestRef::from(derived.layout) != self.layout {
            return Err(ManifestError::Inconsistent);
        }
        Ok(())
    }
}
