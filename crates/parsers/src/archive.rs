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
/// One unreadable entry never aborts the extraction of the others; it is listed in
/// `skipped` so callers can treat the archive as partially scanned.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractionResult {
    /// `(path, contents)` pairs. Paths are archive entry names and must never be used as disk paths.
    pub files: Vec<(String, Vec<u8>)>,
    /// Entries that could not be extracted.
    pub skipped: Vec<SkippedEntry>,
}

/// Maximum total bytes we will buffer during recursive extraction to prevent
/// zip-bomb style resource exhaustion.
const MAX_EXTRACTION_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB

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
pub fn extract_archive(data: &[u8], format: ArchiveFormat, max_depth: u32) -> Result<ExtractionResult> {
    if max_depth == 0 {
        debug!("max recursion depth reached, skipping nested extraction");
        return Ok(ExtractionResult::default());
    }

    match format {
        ArchiveFormat::Zip => extract_zip(data, max_depth),
        ArchiveFormat::Tar => extract_tar(data, max_depth),
        ArchiveFormat::TarGz => extract_targz(data, max_depth),
        ArchiveFormat::Gzip => extract_gzip(data, max_depth),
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

fn extract_zip(data: &[u8], max_depth: u32) -> Result<ExtractionResult> {
    let reader = Cursor::new(data);
    let mut archive = zip::ZipArchive::new(reader).context("failed to open zip archive")?;
    let mut out = ExtractionResult::default();
    let mut total_bytes: u64 = 0;

    for i in 0..archive.len() {
        // Read the raw header name first so a skipped entry can still be reported by name.
        let raw_name = archive
            .by_index_raw(i)
            .map_or_else(|_| format!("#{i}"), |raw| crate::zip_entry_name(&raw));
        let mut file = match archive.by_index(i) {
            Ok(file) => file,
            Err(e) => {
                let name = raw_name;
                warn!(%name, %e, "skipping unreadable zip entry");
                out.skipped.push(SkippedEntry {
                    name,
                    reason: format!("failed to read zip entry: {e}"),
                });
                continue;
            }
        };

        if file.is_dir() {
            continue;
        }
        if file.encrypted() {
            warn!(name = crate::zip_entry_name(&file), "skipping encrypted zip entry");
            continue;
        }

        let name = crate::zip_entry_name(&file);
        let size = file.size();

        total_bytes = total_bytes.saturating_add(size);
        if total_bytes > MAX_EXTRACTION_BYTES {
            warn!("extraction size limit reached, stopping");
            break;
        }

        #[allow(clippy::cast_possible_truncation)]
        let mut buf = Vec::with_capacity(size as usize);
        if let Err(e) = file.read_to_end(&mut buf) {
            warn!(%name, %e, "skipping zip entry that failed to decompress");
            out.skipped.push(SkippedEntry {
                name,
                reason: format!("failed to decompress zip entry: {e}"),
            });
            continue;
        }

        // Attempt recursive extraction of nested archives
        if let Some(nested_fmt) = detect_archive_format(&buf) {
            debug!(%name, ?nested_fmt, "recursively extracting nested archive");
            match extract_archive(&buf, nested_fmt, max_depth - 1) {
                Ok(nested) => {
                    out.merge_nested(&name, nested);
                    continue;
                }
                Err(e) => {
                    debug!(%name, %e, "nested extraction failed, treating as plain file");
                }
            }
        }

        out.files.push((name, buf));
    }

    Ok(out)
}

impl ExtractionResult {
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

fn extract_tar(data: &[u8], max_depth: u32) -> Result<ExtractionResult> {
    extract_tar_from_reader(Cursor::new(data), max_depth)
}

fn extract_tar_from_reader<R: Read>(reader: R, max_depth: u32) -> Result<ExtractionResult> {
    let mut archive = tar::Archive::new(reader);
    let mut results = ExtractionResult::default();
    let mut total_bytes: u64 = 0;

    for entry in archive.entries().context("failed to read tar entries")? {
        let mut entry = entry.context("failed to read tar entry")?;
        let path = entry.path().map_or_default(|p| p.to_string_lossy().to_string());

        if entry.header().entry_type().is_dir() {
            continue;
        }

        let size = entry.size();
        total_bytes = total_bytes.saturating_add(size);
        if total_bytes > MAX_EXTRACTION_BYTES {
            warn!("extraction size limit reached, stopping");
            break;
        }

        #[allow(clippy::cast_possible_truncation)]
        let mut buf = Vec::with_capacity(size as usize);
        entry
            .read_to_end(&mut buf)
            .with_context(|| format!("failed to read tar entry: {path}"))?;

        if let Some(nested_fmt) = detect_archive_format(&buf) {
            debug!(%path, ?nested_fmt, "recursively extracting nested archive");
            match extract_archive(&buf, nested_fmt, max_depth - 1) {
                Ok(nested) => {
                    results.merge_nested(&path, nested);
                    continue;
                }
                Err(e) => {
                    debug!(%path, %e, "nested extraction failed, treating as plain file");
                }
            }
        }

        results.files.push((path, buf));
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

fn extract_targz(data: &[u8], max_depth: u32) -> Result<ExtractionResult> {
    let gz = flate2::read::GzDecoder::new(Cursor::new(data));
    extract_tar_from_reader(gz, max_depth)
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

fn extract_gzip(data: &[u8], max_depth: u32) -> Result<ExtractionResult> {
    let gz = flate2::read::GzDecoder::new(Cursor::new(data));
    let mut limited = gz.take(MAX_EXTRACTION_BYTES);
    let mut decompressed = Vec::new();
    limited
        .read_to_end(&mut decompressed)
        .context("failed to decompress gzip")?;

    // Check if the decompressed content is itself an archive
    if let Some(nested_fmt) = detect_archive_format(&decompressed) {
        debug!(?nested_fmt, "gzip content is a nested archive");
        match extract_archive(&decompressed, nested_fmt, max_depth - 1) {
            Ok(nested) => return Ok(nested),
            Err(e) => {
                debug!(%e, "nested extraction of gzip content failed");
            }
        }
    }

    Ok(ExtractionResult {
        files: vec![("decompressed".to_string(), decompressed)],
        skipped: Vec::new(),
    })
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
        assert_eq!(result, ExtractionResult::default());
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
}
