use std::io::{Cursor, Read};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

/// Supported archive formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArchiveFormat {
    Zip,
    Gzip,
    Tar,
    TarGz,
    SevenZip,
}

/// High-level information about an archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveInfo {
    pub format: ArchiveFormat,
    pub entries: Vec<ArchiveEntry>,
    pub total_uncompressed_size: u64,
}

/// A single entry within an archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveEntry {
    pub path: String,
    pub size: u64,
    pub is_encrypted: bool,
}

/// An archive entry that was skipped during extraction because it could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedEntry {
    /// Entry name as reported by the archive (lossily decoded when not valid text).
    pub name: String,
    /// Why the entry was skipped.
    pub reason: String,
}

/// Result of [`extract_archive`]: the extracted files plus the entries that were skipped.
///
/// One unreadable entry never aborts the extraction of the others. Every entry ends up
/// either in `files` or in `skipped` with a reason; nothing is dropped silently.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractionResult {
    /// `(path, contents)` pairs. Paths are archive entry names and must never be used as disk paths.
    pub files: Vec<(String, Vec<u8>)>,
    /// Entries that could not be extracted, or whose contents were not inspected.
    pub skipped: Vec<SkippedEntry>,
}

impl ExtractionResult {
    /// True when every entry was extracted and inspected, that is when `skipped` is empty.
    ///
    /// A scan caller must treat an incomplete extraction as at least Suspicious and never as
    /// Clean: the skipped entries could hold anything.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.skipped.is_empty()
    }
}

/// Maximum total bytes we will buffer during recursive extraction to prevent
/// zip-bomb style resource exhaustion.
const MAX_EXTRACTION_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB

/// Maximum number of file entries extracted in total, across all nesting levels.
const MAX_EXTRACTION_ENTRIES: usize = 10_000;

/// Largest buffer reserved up front for one entry, whatever size its header declares.
const MAX_PREALLOC_BYTES: u64 = 1024 * 1024;

/// Extraction budget shared by an archive and everything nested inside it.
struct Budget {
    bytes: u64,
    entries: usize,
}

impl Budget {
    const fn new(bytes: u64, entries: usize) -> Self {
        Self { bytes, entries }
    }

    /// Reserve one entry of declared size `size`. Returns the skip reason when it does not fit.
    const fn admit(&mut self, size: u64) -> Option<&'static str> {
        if self.entries == 0 {
            return Some("entry limit");
        }
        if self.bytes == 0 {
            return Some("size budget exhausted");
        }
        if size > self.bytes {
            return Some("size limit");
        }
        self.entries = self.entries.saturating_sub(1);
        None
    }

    const fn consume(&mut self, len: usize) {
        self.bytes = self.bytes.saturating_sub(len as u64);
    }

    const fn refund(&mut self, len: usize) {
        self.bytes = self.bytes.saturating_add(len as u64);
    }
}

fn prealloc(size: u64) -> usize {
    usize::try_from(size.min(MAX_PREALLOC_BYTES)).unwrap_or(0)
}

/// Inspect an archive and return metadata about its entries without fully
/// extracting the contents.
pub fn inspect_archive(data: &[u8], format: ArchiveFormat) -> Result<ArchiveInfo> {
    match format {
        ArchiveFormat::Zip => inspect_zip(data),
        ArchiveFormat::Tar => inspect_tar(data),
        ArchiveFormat::TarGz => inspect_targz(data),
        ArchiveFormat::Gzip => inspect_gzip(data),
        ArchiveFormat::SevenZip => inspect_7z(data),
    }
}

/// Recursively extract files from an archive up to `max_depth` levels of
/// nesting. Returns the extracted `(path, contents)` pairs and the skipped entries.
///
/// A nested archive that would need more than `max_depth` levels is kept as a plain file and
/// listed in `skipped`. The total size and entry count are limited across all nesting levels.
pub fn extract_archive(data: &[u8], format: ArchiveFormat, max_depth: u32) -> Result<ExtractionResult> {
    let mut budget = Budget::new(MAX_EXTRACTION_BYTES, MAX_EXTRACTION_ENTRIES);
    extract_with_budget(data, format, max_depth, &mut budget)
}

fn extract_with_budget(
    data: &[u8],
    format: ArchiveFormat,
    max_depth: u32,
    budget: &mut Budget,
) -> Result<ExtractionResult> {
    if max_depth == 0 {
        debug!("max recursion depth reached, skipping extraction");
        return Ok(ExtractionResult {
            files: Vec::new(),
            skipped: vec![SkippedEntry {
                name: String::from("<archive>"),
                reason: String::from("max depth reached"),
            }],
        });
    }

    match format {
        ArchiveFormat::Zip => extract_zip(data, max_depth, budget),
        ArchiveFormat::Tar => extract_tar(data, max_depth, budget),
        ArchiveFormat::TarGz => extract_targz(data, max_depth, budget),
        ArchiveFormat::Gzip => extract_gzip(data, max_depth, budget),
        ArchiveFormat::SevenZip => {
            bail!("7z extraction is not yet implemented")
        }
    }
}

/// Detect the archive format of `data` by inspecting magic bytes.
pub fn detect_archive_format(data: &[u8]) -> Option<ArchiveFormat> {
    if data.len() < 4 {
        return None;
    }
    // ZIP: PK\x03\x04
    if data.starts_with(b"PK\x03\x04") {
        return Some(ArchiveFormat::Zip);
    }
    // Gzip: \x1f\x8b
    if data.starts_with(&[0x1f, 0x8b]) {
        // Could be standalone gzip or tar.gz. We optimistically call it TarGz
        // and let the caller fall back to Gzip if tar parsing fails.
        return Some(ArchiveFormat::TarGz);
    }
    // Tar: "ustar" at offset 257
    if data.get(257..262).is_some_and(|slice| slice == b"ustar") {
        return Some(ArchiveFormat::Tar);
    }
    // 7z: 7z\xBC\xAF\x27\x1C
    if data.get(..6).is_some_and(|slice| slice == b"7z\xBC\xAF\x27\x1C") {
        return Some(ArchiveFormat::SevenZip);
    }
    None
}

// ── ZIP ──────────────────────────────────────────────────────────────

fn inspect_zip(data: &[u8]) -> Result<ArchiveInfo> {
    let reader = Cursor::new(data);
    let mut archive = zip::ZipArchive::new(reader).context("failed to open zip archive")?;
    let mut entries = Vec::with_capacity(archive.len());
    let mut total_uncompressed_size: u64 = 0;

    for i in 0..archive.len() {
        let file = archive.by_index_raw(i).context("failed to read zip entry")?;
        let is_encrypted = file.encrypted();
        let size = file.size();
        total_uncompressed_size = total_uncompressed_size.saturating_add(size);
        entries.push(ArchiveEntry {
            path: crate::zip_entry_name(&file),
            size,
            is_encrypted,
        });
    }

    Ok(ArchiveInfo {
        format: ArchiveFormat::Zip,
        entries,
        total_uncompressed_size,
    })
}

fn extract_zip(data: &[u8], max_depth: u32, budget: &mut Budget) -> Result<ExtractionResult> {
    let reader = Cursor::new(data);
    let mut archive = zip::ZipArchive::new(reader).context("failed to open zip archive")?;
    let mut out = ExtractionResult::default();

    for i in 0..archive.len() {
        // Read the raw header name first so a skipped entry can still be reported by name.
        let raw_name = archive
            .by_index_raw(i)
            .map_or_else(|_| format!("#{i}"), |raw| crate::zip_entry_name(&raw));
        // Encrypted entries fail here too ("Password required") and are reported as skipped.
        let mut file = match archive.by_index(i) {
            Ok(file) => file,
            Err(e) => {
                warn!(name = %raw_name, %e, "skipping unreadable zip entry");
                out.skip(raw_name, format!("failed to read zip entry: {e}"));
                continue;
            }
        };

        if file.is_dir() {
            continue;
        }

        let name = crate::zip_entry_name(&file);
        let size = file.size();

        if let Some(reason) = budget.admit(size) {
            warn!(%name, reason, "skipping zip entry over the extraction budget");
            out.skip(name, reason.to_string());
            continue;
        }

        let mut buf = Vec::with_capacity(prealloc(size));
        let read = (&mut file).take(budget.bytes.saturating_add(1)).read_to_end(&mut buf);
        if let Err(e) = read {
            warn!(%name, %e, "skipping zip entry that failed to decompress");
            out.skip(name, format!("failed to decompress zip entry: {e}"));
            continue;
        }
        if buf.len() as u64 > budget.bytes {
            warn!(%name, "zip entry exceeds the remaining size budget");
            out.skip(name, String::from("size limit"));
            continue;
        }
        budget.consume(buf.len());

        out.add_entry(name, buf, max_depth, budget);
    }

    Ok(out)
}

impl ExtractionResult {
    fn skip(&mut self, name: String, reason: String) {
        self.skipped.push(SkippedEntry { name, reason });
    }

    /// Add one extracted entry. A nested archive is extracted recursively; one that cannot be
    /// (depth limit, unreadable) is kept as a plain file and also listed in `skipped`.
    fn add_entry(&mut self, name: String, buf: Vec<u8>, max_depth: u32, budget: &mut Budget) {
        match resolve_nested(&buf, max_depth, budget) {
            Nested::Extracted(nested) => {
                budget.refund(buf.len());
                self.merge_nested(&name, nested);
            }
            Nested::NotArchive => self.files.push((name, buf)),
            Nested::DepthLimited => {
                self.skip(name.clone(), String::from("max depth reached"));
                self.files.push((name, buf));
            }
            Nested::Unreadable(e) => {
                self.skip(name.clone(), format!("nested archive unreadable: {e}"));
                self.files.push((name, buf));
            }
        }
    }

    /// Add the result of a nested archive, prefixing every path with the outer entry name.
    fn merge_nested(&mut self, prefix: &str, nested: Self) {
        for (path, data) in nested.files {
            self.files.push((format!("{prefix}/{path}"), data));
        }
        for skipped in nested.skipped {
            self.skipped.push(SkippedEntry {
                name: format!("{prefix}/{}", skipped.name),
                reason: skipped.reason,
            });
        }
    }
}

/// What an extracted entry turned out to be.
enum Nested {
    NotArchive,
    /// An archive, but extracting it would exceed the depth limit.
    DepthLimited,
    Extracted(ExtractionResult),
    Unreadable(String),
}

/// `max_depth` is the depth of the archive that holds `buf`; the nested archive gets one less.
fn resolve_nested(buf: &[u8], max_depth: u32, budget: &mut Budget) -> Nested {
    let Some(format) = detect_archive_format(buf) else {
        return Nested::NotArchive;
    };
    if max_depth <= 1 {
        return Nested::DepthLimited;
    }
    debug!(?format, "recursively extracting nested archive");
    match extract_with_budget(buf, format, max_depth - 1, budget) {
        Ok(nested) => Nested::Extracted(nested),
        // Gzip magic is detected as TarGz; plain gzip content is not a tar, so fall back.
        Err(_) if format == ArchiveFormat::TarGz => {
            match extract_with_budget(buf, ArchiveFormat::Gzip, max_depth - 1, budget) {
                Ok(nested) => Nested::Extracted(nested),
                Err(e) => Nested::Unreadable(format!("{e:#}")),
            }
        }
        Err(e) => Nested::Unreadable(format!("{e:#}")),
    }
}

// ── TAR ──────────────────────────────────────────────────────────────

fn inspect_tar(data: &[u8]) -> Result<ArchiveInfo> {
    let reader = Cursor::new(data);
    let mut archive = tar::Archive::new(reader);
    let mut entries = Vec::new();
    let mut total_uncompressed_size: u64 = 0;

    for entry in archive.entries().context("failed to read tar entries")? {
        let entry = entry.context("failed to read tar entry")?;
        let path = entry.path().map_or_default(|p| p.to_string_lossy().to_string());
        let size = entry.size();
        total_uncompressed_size = total_uncompressed_size.saturating_add(size);
        entries.push(ArchiveEntry {
            path,
            size,
            is_encrypted: false,
        });
    }

    Ok(ArchiveInfo {
        format: ArchiveFormat::Tar,
        entries,
        total_uncompressed_size,
    })
}

fn extract_tar(data: &[u8], max_depth: u32, budget: &mut Budget) -> Result<ExtractionResult> {
    extract_tar_from_reader(Cursor::new(data), max_depth, budget)
}

fn extract_tar_from_reader<R: Read>(reader: R, max_depth: u32, budget: &mut Budget) -> Result<ExtractionResult> {
    let mut archive = tar::Archive::new(reader);
    let mut results = ExtractionResult::default();

    for (seen, entry) in archive.entries().context("failed to read tar entries")?.enumerate() {
        let mut entry = match entry {
            Ok(entry) => entry,
            // Not a tar at all: let the caller decide (for example fall back to plain gzip).
            Err(e) if seen == 0 => return Err(e).context("failed to read tar entry"),
            // The stream cannot be followed past a broken header; report what is lost.
            Err(e) => {
                warn!(%e, "tar stream broke, remaining entries not read");
                results.skip(
                    format!("#{seen}"),
                    format!("failed to read tar entry, rest of archive lost: {e}"),
                );
                break;
            }
        };
        let path = entry.path().map_or_default(|p| p.to_string_lossy().to_string());

        if entry.header().entry_type().is_dir() {
            continue;
        }

        let size = entry.size();
        if let Some(reason) = budget.admit(size) {
            warn!(%path, reason, "skipping tar entry over the extraction budget");
            results.skip(path, reason.to_string());
            continue;
        }

        let mut buf = Vec::with_capacity(prealloc(size));
        if let Err(e) = (&mut entry).take(budget.bytes.saturating_add(1)).read_to_end(&mut buf) {
            warn!(%path, %e, "skipping tar entry that failed to read");
            results.skip(path, format!("failed to read tar entry: {e}"));
            continue;
        }
        // The tar reader returns a short read as success when the archive ends inside an entry.
        if (buf.len() as u64) < size {
            warn!(%path, got = buf.len(), size, "tar entry is truncated");
            results.skip(path, format!("tar entry truncated: read {} of {size} bytes", buf.len()));
            continue;
        }
        if buf.len() as u64 > budget.bytes {
            warn!(%path, "tar entry exceeds the remaining size budget");
            results.skip(path, String::from("size limit"));
            continue;
        }
        budget.consume(buf.len());

        results.add_entry(path, buf, max_depth, budget);
    }

    Ok(results)
}

// ── TAR.GZ ───────────────────────────────────────────────────────────

fn inspect_targz(data: &[u8]) -> Result<ArchiveInfo> {
    let gz = flate2::read::GzDecoder::new(Cursor::new(data));
    let mut archive = tar::Archive::new(gz);
    let mut entries = Vec::new();
    let mut total_uncompressed_size: u64 = 0;

    for entry in archive.entries().context("failed to read tar.gz entries")? {
        let entry = entry.context("failed to read tar.gz entry")?;
        let path = entry.path().map_or_default(|p| p.to_string_lossy().to_string());
        let size = entry.size();
        total_uncompressed_size = total_uncompressed_size.saturating_add(size);
        entries.push(ArchiveEntry {
            path,
            size,
            is_encrypted: false,
        });
    }

    Ok(ArchiveInfo {
        format: ArchiveFormat::TarGz,
        entries,
        total_uncompressed_size,
    })
}

fn extract_targz(data: &[u8], max_depth: u32, budget: &mut Budget) -> Result<ExtractionResult> {
    let gz = flate2::read::GzDecoder::new(Cursor::new(data));
    extract_tar_from_reader(gz, max_depth, budget)
}

// ── GZIP (standalone, not tar) ───────────────────────────────────────

fn inspect_gzip(data: &[u8]) -> Result<ArchiveInfo> {
    let gz = flate2::read::GzDecoder::new(Cursor::new(data));
    let mut limited = gz.take(MAX_EXTRACTION_BYTES);
    let mut decompressed = Vec::new();
    limited
        .read_to_end(&mut decompressed)
        .context("failed to decompress gzip")?;

    Ok(ArchiveInfo {
        format: ArchiveFormat::Gzip,
        entries: vec![ArchiveEntry {
            path: String::from("decompressed"),
            size: decompressed.len() as u64,
            is_encrypted: false,
        }],
        total_uncompressed_size: decompressed.len() as u64,
    })
}

fn extract_gzip(data: &[u8], max_depth: u32, budget: &mut Budget) -> Result<ExtractionResult> {
    let gz = flate2::read::GzDecoder::new(Cursor::new(data));
    let limit = budget.bytes;
    let mut decompressed = Vec::new();
    gz.take(limit.saturating_add(1))
        .read_to_end(&mut decompressed)
        .context("failed to decompress gzip")?;

    let mut out = ExtractionResult::default();
    let truncated = decompressed.len() as u64 > limit;
    if truncated {
        decompressed.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        out.skip(String::from("decompressed"), String::from("truncated at size limit"));
    }
    budget.consume(decompressed.len());

    // Check if the decompressed content is itself an archive (not when it was cut short).
    if !truncated {
        let name = String::from("decompressed");
        return match resolve_nested(&decompressed, max_depth, budget) {
            Nested::Extracted(nested) => {
                budget.refund(decompressed.len());
                Ok(nested)
            }
            Nested::NotArchive => {
                out.files.push((name, decompressed));
                Ok(out)
            }
            Nested::DepthLimited => {
                out.skip(name.clone(), String::from("max depth reached"));
                out.files.push((name, decompressed));
                Ok(out)
            }
            Nested::Unreadable(e) => {
                out.skip(name.clone(), format!("nested archive unreadable: {e}"));
                out.files.push((name, decompressed));
                Ok(out)
            }
        };
    }

    out.files.push((String::from("decompressed"), decompressed));
    Ok(out)
}

// ── 7Z (stub) ────────────────────────────────────────────────────────

fn inspect_7z(data: &[u8]) -> Result<ArchiveInfo> {
    // We cannot parse 7z without a dedicated crate. Return minimal info.
    warn!("7z inspection is a stub; only magic-byte validation is performed");

    if data.get(..6).is_none_or(|slice| slice != b"7z\xBC\xAF\x27\x1C") {
        bail!("data does not have a valid 7z signature");
    }

    Ok(ArchiveInfo {
        format: ArchiveFormat::SevenZip,
        entries: Vec::new(),
        total_uncompressed_size: 0,
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// Build a minimal valid ZIP file containing one file entry.
    fn make_minimal_zip() -> Vec<u8> {
        use std::io::Write;
        let buf = Vec::new();
        let cursor = Cursor::new(buf);
        let mut writer = zip::ZipWriter::new(cursor);
        let options = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        writer.start_file("hello.txt", options).expect("start file");
        writer.write_all(b"Hello, world!").expect("write data");
        let cursor = writer.finish().expect("finish zip");
        cursor.into_inner()
    }

    /// Build a minimal gzip-compressed payload.
    fn make_minimal_gzip(content: &[u8]) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(content).expect("write gzip");
        encoder.finish().expect("finish gzip")
    }

    // ── detect_archive_format tests ──

    #[test]
    fn detect_zip_magic() {
        let data = make_minimal_zip();
        let fmt = detect_archive_format(&data);
        assert_eq!(fmt, Some(ArchiveFormat::Zip));
    }

    #[test]
    fn detect_gzip_magic() {
        let data = make_minimal_gzip(b"test data");
        let fmt = detect_archive_format(&data);
        // Gzip is detected as TarGz (optimistic, per code comment)
        assert_eq!(fmt, Some(ArchiveFormat::TarGz));
    }

    #[test]
    fn detect_tar_magic() {
        let mut data = vec![0u8; 512];
        // "ustar" at offset 257
        data[257..262].copy_from_slice(b"ustar");
        let fmt = detect_archive_format(&data);
        assert_eq!(fmt, Some(ArchiveFormat::Tar));
    }

    #[test]
    fn detect_7z_magic() {
        let mut data = vec![0u8; 64];
        data[0..6].copy_from_slice(b"7z\xBC\xAF\x27\x1C");
        let fmt = detect_archive_format(&data);
        assert_eq!(fmt, Some(ArchiveFormat::SevenZip));
    }

    #[test]
    fn detect_unknown_format() {
        let data = b"This is just random text, not an archive.";
        let fmt = detect_archive_format(data);
        assert_eq!(fmt, None);
    }

    #[test]
    fn detect_empty_input() {
        let fmt = detect_archive_format(&[]);
        assert_eq!(fmt, None);
    }

    #[test]
    fn detect_too_short() {
        let fmt = detect_archive_format(&[0x50, 0x4B]); // PK but only 2 bytes
        assert_eq!(fmt, None);
    }

    // ── inspect_archive tests ──

    #[test]
    fn inspect_zip_entries() {
        let data = make_minimal_zip();
        let info = inspect_archive(&data, ArchiveFormat::Zip).expect("should inspect zip");
        assert_eq!(info.format, ArchiveFormat::Zip);
        assert_eq!(info.entries.len(), 1);
        assert_eq!(info.entries[0].path, "hello.txt");
        assert_eq!(info.entries[0].size, 13); // "Hello, world!" = 13 bytes
        assert!(!info.entries[0].is_encrypted);
        assert_eq!(info.total_uncompressed_size, 13);
    }

    #[test]
    fn inspect_gzip_standalone() {
        let content = b"Some decompressed content here.";
        let data = make_minimal_gzip(content);
        let info = inspect_archive(&data, ArchiveFormat::Gzip).expect("should inspect gzip");
        assert_eq!(info.format, ArchiveFormat::Gzip);
        assert_eq!(info.entries.len(), 1);
        assert_eq!(info.entries[0].path, "decompressed");
        assert_eq!(info.total_uncompressed_size, content.len() as u64);
    }

    #[test]
    fn inspect_7z_valid_signature() {
        let mut data = vec![0u8; 64];
        data[0..6].copy_from_slice(b"7z\xBC\xAF\x27\x1C");
        let info = inspect_archive(&data, ArchiveFormat::SevenZip).expect("should inspect 7z stub");
        assert_eq!(info.format, ArchiveFormat::SevenZip);
        assert!(info.entries.is_empty());
    }

    #[test]
    fn inspect_7z_invalid_signature() {
        let data = b"not a 7z file at all";
        let result = inspect_archive(data, ArchiveFormat::SevenZip);
        assert!(result.is_err(), "invalid 7z signature should error");
    }

    // ── extract_archive tests ──

    #[test]
    fn extract_zip_contents() {
        let data = make_minimal_zip();
        let files = extract_archive(&data, ArchiveFormat::Zip, 3)
            .expect("should extract zip")
            .files;
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, "hello.txt");
        assert_eq!(files[0].1, b"Hello, world!");
    }

    #[test]
    fn extract_gzip_contents() {
        let content = b"gzip payload";
        let data = make_minimal_gzip(content);
        let files = extract_archive(&data, ArchiveFormat::Gzip, 3)
            .expect("should extract gzip")
            .files;
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].1, content);
    }

    #[test]
    fn extract_at_zero_depth_returns_empty() {
        let data = make_minimal_zip();
        let result = extract_archive(&data, ArchiveFormat::Zip, 0).expect("should return empty at depth 0");
        assert_eq!(result.files, Vec::new());
        assert!(
            !result.is_complete(),
            "nothing was inspected, so the result is incomplete"
        );
        assert_eq!(result.skipped[0].reason, "max depth reached");
    }

    #[test]
    fn extract_7z_returns_error() {
        let mut data = vec![0u8; 64];
        data[0..6].copy_from_slice(b"7z\xBC\xAF\x27\x1C");
        let result = extract_archive(&data, ArchiveFormat::SevenZip, 3);
        assert!(result.is_err(), "7z extraction should fail (not implemented)");
    }

    #[test]
    fn inspect_zip_invalid_data() {
        let data = b"PK\x03\x04garbage that is not actually a zip";
        let result = inspect_archive(data, ArchiveFormat::Zip);
        assert!(result.is_err(), "invalid zip data should return error");
    }

    // ── hand-built malformed ZIP archives (inert synthetic bytes) ──

    /// One entry of a hand-built ZIP archive; every header field can be made to lie.
    struct RawEntry {
        name: Vec<u8>,
        /// Bytes stored in the archive (already compressed when `deflate` is set).
        stored: Vec<u8>,
        deflate: bool,
        crc: u32,
        declared_size: u32,
        flags: u16,
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = flate2::Crc::new();
        crc.update(data);
        crc.sum()
    }

    impl RawEntry {
        /// A well-formed stored entry.
        fn good(name: &[u8], data: &[u8]) -> Self {
            Self {
                name: name.to_vec(),
                stored: data.to_vec(),
                deflate: false,
                crc: crc32(data),
                declared_size: u32::try_from(data.len()).expect("small"),
                flags: 0,
            }
        }
    }

    fn le16(out: &mut Vec<u8>, v: u16) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn le32(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    /// Serialise entries into a ZIP archive byte for byte, without any validation.
    fn build_raw_zip(entries: &[RawEntry]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for e in entries {
            let offset = u32::try_from(out.len()).expect("small");
            let method: u16 = if e.deflate { 8 } else { 0 };
            let csize = u32::try_from(e.stored.len()).expect("small");
            let nlen = u16::try_from(e.name.len()).expect("small");

            le32(&mut out, 0x0403_4b50);
            le16(&mut out, 20);
            le16(&mut out, e.flags);
            le16(&mut out, method);
            le16(&mut out, 0);
            le16(&mut out, 0x21);
            le32(&mut out, e.crc);
            le32(&mut out, csize);
            le32(&mut out, e.declared_size);
            le16(&mut out, nlen);
            le16(&mut out, 0);
            out.extend_from_slice(&e.name);
            out.extend_from_slice(&e.stored);

            le32(&mut central, 0x0201_4b50);
            le16(&mut central, 20);
            le16(&mut central, 20);
            le16(&mut central, e.flags);
            le16(&mut central, method);
            le16(&mut central, 0);
            le16(&mut central, 0x21);
            le32(&mut central, e.crc);
            le32(&mut central, csize);
            le32(&mut central, e.declared_size);
            le16(&mut central, nlen);
            le16(&mut central, 0);
            le16(&mut central, 0);
            le16(&mut central, 0);
            le16(&mut central, 0);
            le32(&mut central, 0);
            le32(&mut central, offset);
            central.extend_from_slice(&e.name);
        }
        let cd_offset = u32::try_from(out.len()).expect("small");
        let cd_size = u32::try_from(central.len()).expect("small");
        let count = u16::try_from(entries.len()).expect("small");
        out.extend_from_slice(&central);
        le32(&mut out, 0x0605_4b50);
        le16(&mut out, 0);
        le16(&mut out, 0);
        le16(&mut out, count);
        le16(&mut out, count);
        le32(&mut out, cd_size);
        le32(&mut out, cd_offset);
        le16(&mut out, 0);
        out
    }

    /// Entry whose deflate stream inflates to `actual` bytes while the headers declare `declared`.
    fn lying_size_entry(name: &[u8], actual: &[u8], declared: u32) -> RawEntry {
        use std::io::Write;
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(actual).expect("deflate");
        RawEntry {
            name: name.to_vec(),
            stored: enc.finish().expect("deflate finish"),
            deflate: true,
            crc: crc32(actual),
            declared_size: declared,
            flags: 0,
        }
    }

    fn extract_zip_ok(data: &[u8]) -> ExtractionResult {
        extract_archive(data, ArchiveFormat::Zip, 3).expect("archive opens")
    }

    #[test]
    fn raw_zip_builder_produces_readable_archive() {
        let data = build_raw_zip(&[RawEntry::good(b"a.txt", b"alpha")]);
        let result = extract_zip_ok(&data);
        assert_eq!(result.files, vec![("a.txt".to_string(), b"alpha".to_vec())]);
        assert_eq!(result.skipped, Vec::new());
    }

    #[test]
    fn zip_truncated_central_directory_is_an_open_error() {
        let data = build_raw_zip(&[RawEntry::good(b"a.txt", b"alpha"), RawEntry::good(b"b.txt", b"beta")]);
        // Cut inside the central directory, then also drop the end record entirely.
        let cd_start = data
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .expect("central directory present");
        for cut in [cd_start + 10, data.len() - 10, data.len() - 1] {
            let truncated = data.get(..cut).expect("cut within data");
            assert!(
                extract_archive(truncated, ArchiveFormat::Zip, 3).is_err(),
                "cut at {cut}"
            );
            assert!(inspect_archive(truncated, ArchiveFormat::Zip).is_err(), "cut at {cut}");
        }
    }

    #[test]
    fn zip_entry_larger_than_declared_is_skipped_and_reported() {
        let data = build_raw_zip(&[lying_size_entry(b"bomb.bin", &[b'A'; 4096], 10)]);
        let result = extract_zip_ok(&data);
        assert_eq!(result.files, Vec::new(), "lying entry must not be returned");
        assert_eq!(result.skipped.len(), 1);
        assert_eq!(result.skipped[0].name, "bomb.bin");
        assert!(
            result.skipped[0].reason.contains("decompress"),
            "{}",
            result.skipped[0].reason
        );
    }

    #[test]
    fn zip_crc_mismatch_is_skipped_and_reported() {
        let mut entry = RawEntry::good(b"bad.txt", b"payload");
        entry.crc ^= 0xdead_beef;
        let result = extract_zip_ok(&build_raw_zip(&[entry]));
        assert_eq!(result.files, Vec::new());
        assert_eq!(result.skipped.len(), 1);
        assert_eq!(result.skipped[0].name, "bad.txt");
    }

    #[test]
    fn zip_bad_entry_does_not_hide_good_entry() {
        let mut bad = RawEntry::good(b"bad.txt", b"payload");
        bad.crc ^= 1;
        let data = build_raw_zip(&[
            RawEntry::good(b"first.txt", b"one"),
            bad,
            lying_size_entry(b"liar.bin", &[7u8; 2048], 4),
            RawEntry::good(b"last.txt", b"two"),
        ]);
        let result = extract_zip_ok(&data);
        assert_eq!(
            result.files,
            vec![
                ("first.txt".to_string(), b"one".to_vec()),
                ("last.txt".to_string(), b"two".to_vec()),
            ]
        );
        let skipped: Vec<&str> = result.skipped.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(skipped, ["bad.txt", "liar.bin"]);
    }

    #[test]
    fn zip_traversal_and_absolute_names_are_reported_verbatim_and_never_touch_disk() {
        let absolute = "/prx-sd-zip-test-must-not-exist/abs.txt";
        let data = build_raw_zip(&[
            RawEntry::good(b"../../escape.txt", b"x"),
            RawEntry::good(absolute.as_bytes(), b"y"),
            RawEntry::good(b"C:\\Windows\\win.ini", b"z"),
        ]);
        let result = extract_zip_ok(&data);
        let names: Vec<&str> = result.files.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["../../escape.txt", absolute, "C:\\Windows\\win.ini"]);
        assert_eq!(result.skipped, Vec::new());
        assert!(!std::path::Path::new(absolute).exists());
        assert!(!std::path::Path::new("prx-sd-zip-test-must-not-exist").exists());
    }

    #[test]
    fn zip_nul_in_name_does_not_panic() {
        let data = build_raw_zip(&[
            RawEntry::good(b"evil\0.txt", b"data"),
            RawEntry::good(b"ok.txt", b"fine"),
        ]);
        let result = extract_zip_ok(&data);
        // The good entry always survives; the NUL entry is either kept (name preserved) or reported.
        assert!(result.files.iter().any(|(n, d)| n == "ok.txt" && d == b"fine"));
        let nul_kept = result.files.iter().any(|(n, _)| n.starts_with("evil"));
        let nul_skipped = result.skipped.iter().any(|s| s.name.starts_with("evil"));
        assert!(nul_kept ^ nul_skipped, "NUL entry must be either extracted or reported");
        let info = inspect_archive(&data, ArchiveFormat::Zip).expect("inspect");
        assert_eq!(info.entries.len(), 2);
    }

    #[test]
    fn zip_non_utf8_name_without_flag_decodes_as_cp437() {
        // 0x82 is U+00E9 in CP437.
        let data = build_raw_zip(&[RawEntry::good(b"caf\x82.txt", b"coffee")]);
        let result = extract_zip_ok(&data);
        assert_eq!(result.files, vec![("caf\u{e9}.txt".to_string(), b"coffee".to_vec())]);
        assert_eq!(result.skipped, Vec::new());
    }

    #[test]
    fn zip_invalid_utf8_name_with_utf8_flag_decodes_as_cp437() {
        let mut entry = RawEntry::good(b"bad\xff\xfename.txt", b"data");
        entry.flags = 1 << 11; // language encoding flag: name claims to be UTF-8
        let result = extract_zip_ok(&build_raw_zip(&[entry]));
        assert_eq!(result.files.len(), 1);
        // zip 9 decodes invalid UTF-8 as CP437 even with the flag set: 0xff is U+00A0, 0xfe is U+25A0.
        assert_eq!(result.files[0].0, "bad\u{a0}\u{25a0}name.txt");
        assert_eq!(result.files[0].1, b"data");
        assert_eq!(result.skipped, Vec::new());
    }

    // ── limits, nesting and completeness (inert synthetic bytes) ──

    fn zip_of(name: &[u8], data: &[u8]) -> Vec<u8> {
        build_raw_zip(&[RawEntry::good(name, data)])
    }

    fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, *data).expect("append tar entry");
        }
        builder.into_inner().expect("finish tar")
    }

    fn extract_limited(data: &[u8], format: ArchiveFormat, depth: u32, bytes: u64, entries: usize) -> ExtractionResult {
        extract_with_budget(data, format, depth, &mut Budget::new(bytes, entries)).expect("archive opens")
    }

    fn skipped_pairs(result: &ExtractionResult) -> Vec<(&str, &str)> {
        result
            .skipped
            .iter()
            .map(|s| (s.name.as_str(), s.reason.as_str()))
            .collect()
    }

    fn file_names(result: &ExtractionResult) -> Vec<&str> {
        result.files.iter().map(|(n, _)| n.as_str()).collect()
    }

    #[test]
    fn is_complete_reflects_skipped() {
        assert!(ExtractionResult::default().is_complete());
        let mut bad = RawEntry::good(b"bad.txt", b"payload");
        bad.crc ^= 1;
        assert!(extract_zip_ok(&build_raw_zip(&[RawEntry::good(b"a", b"x")])).is_complete());
        assert!(!extract_zip_ok(&build_raw_zip(&[bad])).is_complete());
    }

    #[test]
    fn nested_zip_bad_entry_is_reported_with_outer_prefix() {
        let mut bad = RawEntry::good(b"bad.txt", b"payload");
        bad.crc ^= 1;
        let inner = build_raw_zip(&[RawEntry::good(b"ok.txt", b"fine"), bad]);
        let outer = zip_of(b"inner.zip", &inner);
        let result = extract_zip_ok(&outer);
        assert_eq!(result.files, vec![("inner.zip/ok.txt".to_string(), b"fine".to_vec())]);
        assert_eq!(result.skipped.len(), 1);
        assert_eq!(result.skipped[0].name, "inner.zip/bad.txt");
        assert!(!result.is_complete());
    }

    #[test]
    fn nested_zip_in_tar_bad_entry_is_reported_with_outer_prefix() {
        let mut bad = RawEntry::good(b"bad.txt", b"payload");
        bad.crc ^= 1;
        let inner = build_raw_zip(&[RawEntry::good(b"ok.txt", b"fine"), bad]);
        let tar = build_tar(&[("inner.zip", &inner)]);
        let result = extract_archive(&tar, ArchiveFormat::Tar, 3).expect("tar opens");
        assert_eq!(result.files, vec![("inner.zip/ok.txt".to_string(), b"fine".to_vec())]);
        assert_eq!(result.skipped.len(), 1);
        assert_eq!(result.skipped[0].name, "inner.zip/bad.txt");
    }

    #[test]
    fn zip_encrypted_entry_is_skipped_while_others_extract() {
        let mut enc = RawEntry::good(b"enc.exe", b"secret");
        enc.flags = 1; // general-purpose bit 0: encrypted
        let data = build_raw_zip(&[
            RawEntry::good(b"first.txt", b"one"),
            enc,
            RawEntry::good(b"last.txt", b"two"),
        ]);
        let result = extract_zip_ok(&data);
        assert_eq!(file_names(&result), ["first.txt", "last.txt"]);
        assert_eq!(result.skipped.len(), 1);
        assert_eq!(result.skipped[0].name, "enc.exe");
        assert!(result.skipped[0].reason.contains("failed to read zip entry"));
    }

    #[test]
    fn zip_huge_declared_size_is_skipped_and_later_entries_still_extract() {
        let mut huge = RawEntry::good(b"huge.bin", b"x");
        huge.declared_size = 0x2600_0000; // 608 MiB, over the 512 MiB budget
        let data = build_raw_zip(&[huge, RawEntry::good(b"evil.exe", b"MZ-inert")]);
        let result = extract_zip_ok(&data);
        assert_eq!(result.files, vec![("evil.exe".to_string(), b"MZ-inert".to_vec())]);
        assert_eq!(skipped_pairs(&result), [("huge.bin", "size limit")]);
        assert!(!result.is_complete());
    }

    #[test]
    fn zip_size_budget_exhausted_reports_every_remaining_entry() {
        let data = build_raw_zip(&[
            RawEntry::good(b"a.bin", &[1u8; 10]),
            RawEntry::good(b"b.bin", b"b"),
            RawEntry::good(b"c.bin", b"c"),
        ]);
        let result = extract_limited(&data, ArchiveFormat::Zip, 3, 10, 100);
        assert_eq!(file_names(&result), ["a.bin"]);
        assert_eq!(
            skipped_pairs(&result),
            [("b.bin", "size budget exhausted"), ("c.bin", "size budget exhausted")]
        );
    }

    #[test]
    fn tar_oversized_entry_is_skipped_and_later_entries_still_extract() {
        let tar = build_tar(&[("big.bin", &[9u8; 200]), ("evil.exe", b"MZ-inert")]);
        let result = extract_limited(&tar, ArchiveFormat::Tar, 3, 100, 100);
        assert_eq!(result.files, vec![("evil.exe".to_string(), b"MZ-inert".to_vec())]);
        assert_eq!(skipped_pairs(&result), [("big.bin", "size limit")]);
    }

    #[test]
    fn tar_size_budget_exhausted_reports_every_remaining_entry() {
        let tar = build_tar(&[("a", &[1u8; 10]), ("b", b"b"), ("c", b"c")]);
        let result = extract_limited(&tar, ArchiveFormat::Tar, 3, 10, 100);
        assert_eq!(file_names(&result), ["a"]);
        assert_eq!(
            skipped_pairs(&result),
            [("b", "size budget exhausted"), ("c", "size budget exhausted")]
        );
    }

    #[test]
    fn size_budget_is_shared_across_nesting_levels() {
        let big = [5u8; 400];
        let outer = build_raw_zip(&[
            RawEntry::good(b"inner1.zip", &zip_of(b"big.bin", &big)),
            RawEntry::good(b"inner2.zip", &zip_of(b"big.bin", &big)),
        ]);
        // Each inner archive alone fits in 1000 bytes; both together do not.
        let result = extract_limited(&outer, ArchiveFormat::Zip, 3, 1000, 100);
        assert_eq!(file_names(&result), ["inner1.zip/big.bin"]);
        assert_eq!(skipped_pairs(&result), [("inner2.zip/big.bin", "size limit")]);
    }

    #[test]
    fn entry_limit_applies_across_nesting_levels_and_reports_the_rest() {
        let inner = build_raw_zip(&[RawEntry::good(b"i1", b"1"), RawEntry::good(b"i2", b"2")]);
        let outer = build_raw_zip(&[
            RawEntry::good(b"inner.zip", &inner),
            RawEntry::good(b"o2", b"x"),
            RawEntry::good(b"o3", b"y"),
        ]);
        // Entries: inner.zip (1), i1 (2), i2 (3), then o2 and o3 are over the limit of 3.
        let result = extract_limited(&outer, ArchiveFormat::Zip, 3, 1 << 20, 3);
        assert_eq!(file_names(&result), ["inner.zip/i1", "inner.zip/i2"]);
        assert_eq!(skipped_pairs(&result), [("o2", "entry limit"), ("o3", "entry limit")]);
    }

    #[test]
    fn nested_zip_at_max_depth_is_kept_as_file_and_reported() {
        let inner = zip_of(b"evil.exe", b"MZ-inert");
        let middle = zip_of(b"inner.zip", &inner);
        let outer = zip_of(b"mid.zip", &middle);

        // Depth 2 opens outer and middle; inner is kept as raw bytes and not inspected.
        let result = extract_archive(&outer, ArchiveFormat::Zip, 2).expect("opens");
        assert_eq!(result.files, vec![("mid.zip/inner.zip".to_string(), inner)]);
        assert_eq!(skipped_pairs(&result), [("mid.zip/inner.zip", "max depth reached")]);
        assert!(!result.is_complete());

        // Depth 3 reaches evil.exe and the result is complete.
        let result = extract_archive(&outer, ArchiveFormat::Zip, 3).expect("opens");
        assert_eq!(
            result.files,
            vec![("mid.zip/inner.zip/evil.exe".to_string(), b"MZ-inert".to_vec())]
        );
        assert!(result.is_complete());
    }

    #[test]
    fn nested_zip_at_max_depth_in_tar_is_kept_as_file_and_reported() {
        let inner = zip_of(b"evil.exe", b"MZ-inert");
        let tar = build_tar(&[("inner.zip", &inner)]);
        let result = extract_archive(&tar, ArchiveFormat::Tar, 1).expect("opens");
        assert_eq!(result.files, vec![("inner.zip".to_string(), inner)]);
        assert_eq!(skipped_pairs(&result), [("inner.zip", "max depth reached")]);
    }

    #[test]
    fn unreadable_nested_archive_is_kept_as_file_and_reported() {
        let inner = zip_of(b"a.txt", b"alpha");
        let broken = inner.get(..inner.len() - 10).expect("cut").to_vec();
        let outer = zip_of(b"broken.zip", &broken);
        let result = extract_zip_ok(&outer);
        assert_eq!(result.files, vec![("broken.zip".to_string(), broken)]);
        assert_eq!(result.skipped.len(), 1);
        assert_eq!(result.skipped[0].name, "broken.zip");
        assert!(result.skipped[0].reason.starts_with("nested archive unreadable"));
    }

    #[test]
    fn gzip_of_plain_content_inside_zip_is_extracted_without_a_skip() {
        let gz = make_minimal_gzip(b"plain text, not a tar");
        let result = extract_zip_ok(&zip_of(b"note.gz", &gz));
        assert_eq!(
            result.files,
            vec![("note.gz/decompressed".to_string(), b"plain text, not a tar".to_vec())]
        );
        assert!(result.is_complete());
    }

    #[test]
    fn tar_unreadable_entry_is_skipped_and_earlier_entries_survive() {
        let tar = build_tar(&[("a.txt", b"alpha"), ("b.bin", &[7u8; 2000]), ("c.txt", b"gamma")]);
        // Cut inside b.bin's data: a.txt is complete, b.bin and c.txt are not.
        let cut = tar.windows(5).position(|w| w == b"alpha").expect("a data") + 512 + 600;
        let truncated = tar.get(..cut).expect("cut");
        let result = extract_archive(truncated, ArchiveFormat::Tar, 3).expect("opens");
        assert_eq!(result.files, vec![("a.txt".to_string(), b"alpha".to_vec())]);
        assert!(
            result.skipped.iter().any(|s| s.name == "b.bin"),
            "skipped: {:?}",
            result.skipped
        );
        assert!(!result.is_complete());
    }

    #[test]
    fn tar_broken_header_after_good_entries_is_reported_not_fatal() {
        let mut tar = build_tar(&[("a.txt", b"alpha"), ("b.txt", b"beta")]);
        // Corrupt the second header's checksum field.
        let second = 512 * 2;
        tar.get_mut(second + 148..second + 156)
            .expect("checksum field")
            .copy_from_slice(b"zzzzzzz\0");
        let result = extract_archive(&tar, ArchiveFormat::Tar, 3).expect("opens");
        assert_eq!(result.files, vec![("a.txt".to_string(), b"alpha".to_vec())]);
        assert_eq!(result.skipped.len(), 1);
        assert!(!result.is_complete());
    }

    #[test]
    fn gzip_cut_at_size_limit_is_reported() {
        let data = make_minimal_gzip(&[b'A'; 1000]);
        let result = extract_limited(&data, ArchiveFormat::Gzip, 3, 100, 100);
        assert_eq!(result.files.len(), 1);
        assert_eq!(result.files[0].1.len(), 100);
        assert_eq!(skipped_pairs(&result), [("decompressed", "truncated at size limit")]);
        // Exactly at the limit is not truncation.
        let result = extract_limited(&data, ArchiveFormat::Gzip, 3, 1000, 100);
        assert_eq!(result.files[0].1.len(), 1000);
        assert!(result.is_complete());
    }
}
