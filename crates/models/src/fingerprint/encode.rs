//! Canonical encodings of `prx-fp/1` (design MF0 4.5.1).
//!
//! Big-endian fixed-width integers and RFC 9420 variable-length vectors
//! (`V()`), applied only to fields bounded far below 2^30 - 1. Every variable
//! field is length-prefixed and the number of dimensions is explicit, so the
//! record stream is prefix-free. The bytes go into `prx-sd-crypto` content
//! trees ([`Stream`]); nothing here hashes.

use prx_sd_crypto::{CHUNK_SIZE, ContentDigest, Crypto, HashLabel, TreeHasher};

use super::{FingerprintError, TensorPrint};
use crate::budget::Limit;
use crate::facts::{ModelFormat, RegionKind};

/// Tag of a tensor record.
pub const TAG_TENSOR: &[u8] = b"prx-fp/1 tensor";
/// Tag of the root record.
pub const TAG_ROOT: &[u8] = b"prx-fp/1 root";
/// Tag of the layout stream.
pub const TAG_LAYOUT: &[u8] = b"prx-fp/1 layout";
/// Tag of the physical stream.
pub const TAG_PHYSICAL: &[u8] = b"prx-fp/1 physical";
/// Tag of the metadata stream.
pub const TAG_METADATA: &[u8] = b"prx-fp/1 metadata";

/// Longest tensor name a record carries; a longer one ends the fingerprint
/// as unsupported (no fingerprint, never a match).
pub const NAME_MAX: usize = 4096;
/// Longest canonical dtype name.
pub const DTYPE_MAX: usize = 64;
/// Most dimensions a record carries.
pub const NDIM_MAX: usize = 64;
/// Largest length a `V()` prefix can carry: 2^30 - 1.
const V_MAX: u64 = (1 << 30) - 1;
/// Smallest length that needs the two-byte prefix.
const V_TWO: u64 = 1 << 6;
/// Smallest length that needs the four-byte prefix.
const V_FOUR: u64 = 1 << 14;

fn too_long(what: &str) -> FingerprintError {
    FingerprintError::Limit(Limit::unsupported(what))
}

/// Appends the `V()` length prefix of `len` bytes (RFC 9420 section 2.1.2).
pub fn push_v_len(out: &mut Vec<u8>, len: u64) -> Result<(), FingerprintError> {
    if len < V_TWO {
        out.push(u8::try_from(len).map_err(|_| too_long("vector length"))?);
    } else if len < V_FOUR {
        let v = u16::try_from(len).map_err(|_| too_long("vector length"))? | (1 << 14);
        out.extend_from_slice(&v.to_be_bytes());
    } else if len <= V_MAX {
        let v = u32::try_from(len).map_err(|_| too_long("vector length"))? | (1 << 31);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        return Err(too_long("vector longer than 2^30 - 1 bytes"));
    }
    Ok(())
}

/// Appends `V(bytes)`.
pub fn push_v(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), FingerprintError> {
    push_v_len(out, bytes.len() as u64)?;
    out.extend_from_slice(bytes);
    Ok(())
}

fn push_dims(out: &mut Vec<u8>, dims: &[u64]) -> Result<(), FingerprintError> {
    if dims.len() > NDIM_MAX {
        return Err(too_long("tensor has more than 64 dimensions"));
    }
    let ndim = u32::try_from(dims.len()).map_err(|_| too_long("tensor dimensions"))?;
    out.extend_from_slice(&ndim.to_be_bytes());
    for d in dims {
        out.extend_from_slice(&d.to_be_bytes());
    }
    Ok(())
}

fn check_name(name: &[u8]) -> Result<(), FingerprintError> {
    if name.len() > NAME_MAX {
        return Err(too_long("tensor name longer than 4096 bytes"));
    }
    Ok(())
}

fn check_dtype(dtype: &[u8]) -> Result<(), FingerprintError> {
    if dtype.len() > DTYPE_MAX {
        return Err(too_long("dtype name longer than 64 bytes"));
    }
    Ok(())
}

/// The `format` string of the records: the [`ModelFormat`] serde name.
pub fn format_name(format: ModelFormat) -> Result<String, FingerprintError> {
    match serde_json::to_value(format) {
        Ok(serde_json::Value::String(s)) => Ok(s),
        _ => Err(too_long("format has no serde name")),
    }
}

/// The canonical region kind name of the physical stream.
pub const fn region_kind(kind: RegionKind) -> &'static str {
    match kind {
        RegionKind::Header => "header",
        RegionKind::HeaderPadding => "header_padding",
        RegionKind::Gap { .. } => "gap",
        RegionKind::Overlay => "overlay",
        RegionKind::ZipSkeleton => "zip_skeleton",
        RegionKind::ZipMember { .. } => "zip_member",
        RegionKind::NpyHeader => "npy_header",
        RegionKind::Unclassified => "unclassified",
    }
}

/// `TensorRecord`: tag, name, dtype, dimensions, the content digest of the
/// tensor bytes with the chunk size.
pub fn tensor_record(
    name: &[u8],
    dtype: &[u8],
    dims: &[u64],
    digest: &ContentDigest,
) -> Result<Vec<u8>, FingerprintError> {
    check_name(name)?;
    check_dtype(dtype)?;
    let mut out = Vec::with_capacity(name.len().saturating_add(dtype.len()).saturating_add(128));
    push_v(&mut out, TAG_TENSOR)?;
    push_v(&mut out, name)?;
    push_v(&mut out, dtype)?;
    push_dims(&mut out, dims)?;
    out.extend_from_slice(&digest.length.to_be_bytes());
    out.extend_from_slice(&CHUNK_SIZE.to_be_bytes());
    out.extend_from_slice(&digest.root);
    Ok(out)
}

/// `RootRecord`: tag, format, tensor count, records digest, metadata digest.
pub fn root_record(
    format: &str,
    tensor_count: u64,
    records: &ContentDigest,
    metadata: &ContentDigest,
) -> Result<Vec<u8>, FingerprintError> {
    let mut out = Vec::with_capacity(160);
    push_v(&mut out, TAG_ROOT)?;
    push_v(&mut out, format.as_bytes())?;
    out.extend_from_slice(&tensor_count.to_be_bytes());
    out.extend_from_slice(&records.length.to_be_bytes());
    out.extend_from_slice(&records.root);
    out.extend_from_slice(&metadata.length.to_be_bytes());
    out.extend_from_slice(&metadata.root);
    Ok(out)
}

/// Head of a stream: `V(tag) || V(format)`.
fn head(tag: &[u8], format: &str) -> Result<Vec<u8>, FingerprintError> {
    let mut out = Vec::with_capacity(64);
    push_v(&mut out, tag)?;
    push_v(&mut out, format.as_bytes())?;
    Ok(out)
}

/// Head of the layout stream: `V(tag) || V(format) || uint64 count`.
pub fn layout_head(format: &str, count: u64) -> Result<Vec<u8>, FingerprintError> {
    let mut out = head(TAG_LAYOUT, format)?;
    out.extend_from_slice(&count.to_be_bytes());
    Ok(out)
}

/// One tensor of the layout stream: `V(name) || V(dtype) || uint32 ndim || dims`.
pub fn layout_entry(name: &[u8], dtype: &[u8], dims: &[u64]) -> Result<Vec<u8>, FingerprintError> {
    check_name(name)?;
    check_dtype(dtype)?;
    let mut out = Vec::with_capacity(name.len().saturating_add(dtype.len()).saturating_add(64));
    push_v(&mut out, name)?;
    push_v(&mut out, dtype)?;
    push_dims(&mut out, dims)?;
    Ok(out)
}

/// Head of the physical stream: `V(tag) || V(format) || uint64 file_size || uint32 alignment`.
fn physical_head(format: &str, file_size: u64, alignment: u32) -> Result<Vec<u8>, FingerprintError> {
    let mut out = head(TAG_PHYSICAL, format)?;
    out.extend_from_slice(&file_size.to_be_bytes());
    out.extend_from_slice(&alignment.to_be_bytes());
    Ok(out)
}

/// One labelled byte range of the physical stream: a tensor (label = name)
/// or a region (label = kind name).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysicalExtent<'a> {
    pub label: &'a [u8],
    pub offset: u64,
    pub len: u64,
}

/// Writes the physical stream to `emit`:
///
/// `V(tag) || V(format) || uint64 file_size || uint32 alignment`, then
/// `uint64 tensor_count` and the tensors in file order, then
/// `uint64 region_count` and the regions in offset order, each extent as
/// `V(label) || uint64 offset || uint64 length`. The two counts keep a tensor
/// named like a region kind from encoding the same bytes as that region.
pub fn physical_stream(
    format: &str,
    file_size: u64,
    alignment: u32,
    tensors: &[PhysicalExtent<'_>],
    regions: &[PhysicalExtent<'_>],
    emit: &mut dyn FnMut(&[u8]) -> Result<(), FingerprintError>,
) -> Result<(), FingerprintError> {
    emit(&physical_head(format, file_size, alignment)?)?;
    for list in [tensors, regions] {
        emit(&(list.len() as u64).to_be_bytes())?;
        for e in list {
            emit(&physical_extent(e.label, e.offset, e.len)?)?;
        }
    }
    Ok(())
}

/// One extent of the physical stream: `V(name or kind) || uint64 offset || uint64 length`.
fn physical_extent(label: &[u8], offset: u64, len: u64) -> Result<Vec<u8>, FingerprintError> {
    check_name(label)?;
    let mut out = Vec::with_capacity(label.len().saturating_add(24));
    push_v(&mut out, label)?;
    out.extend_from_slice(&offset.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    Ok(out)
}

/// Head of the metadata stream: `V(tag) || V(format) || uint64 count`.
pub fn metadata_head(format: &str, count: u64) -> Result<Vec<u8>, FingerprintError> {
    let mut out = head(TAG_METADATA, format)?;
    out.extend_from_slice(&count.to_be_bytes());
    Ok(out)
}

/// A content tree fed with canonical bytes.
pub struct Stream<'c> {
    tree: TreeHasher<'c>,
}

impl<'c> Stream<'c> {
    pub const fn new(crypto: &'c Crypto) -> Self {
        Self {
            tree: TreeHasher::new(crypto),
        }
    }

    pub fn put(&mut self, bytes: &[u8]) -> Result<(), FingerprintError> {
        self.tree.update(bytes).map_err(FingerprintError::Crypto)
    }

    pub fn finish(self) -> Result<ContentDigest, FingerprintError> {
        self.tree.finish().map_err(FingerprintError::Crypto)
    }
}

/// The digests that follow from the tensor list and the metadata digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Derived {
    pub records: ContentDigest,
    pub layout: ContentDigest,
    pub root: [u8; 32],
}

/// Records digest, layout digest and model root of `tensors`, which must be
/// in record order (sorted by name bytes, ties in file order).
pub fn derive(
    crypto: &Crypto,
    format: ModelFormat,
    tensors: &[TensorPrint],
    metadata: &ContentDigest,
) -> Result<Derived, FingerprintError> {
    let format = format_name(format)?;
    let count = tensors.len() as u64;
    let mut records = Stream::new(crypto);
    let mut layout = Stream::new(crypto);
    layout.put(&layout_head(&format, count)?)?;
    for t in tensors {
        let digest = ContentDigest {
            length: t.len,
            root: t.digest,
        };
        records.put(&tensor_record(
            t.name.as_bytes(),
            t.dtype.as_bytes(),
            &t.shape,
            &digest,
        )?)?;
        layout.put(&layout_entry(t.name.as_bytes(), t.dtype.as_bytes(), &t.shape)?)?;
    }
    let records = records.finish()?;
    let layout = layout.finish()?;
    let record = root_record(&format, count, &records, metadata)?;
    let root = model_root(crypto, &record)?;
    Ok(Derived { records, layout, root })
}

/// The model fingerprint: the labelled hash `"model fingerprint"` of the root record.
pub fn model_root(crypto: &Crypto, root_record: &[u8]) -> Result<[u8; 32], FingerprintError> {
    crypto
        .hash_labeled(HashLabel::ModelFingerprint, root_record)
        .map_err(FingerprintError::Crypto)
}

/// Sorts tensors into record order: by name bytes, ties kept in file order.
pub fn record_order(tensors: &mut [TensorPrint]) {
    tensors.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
}
