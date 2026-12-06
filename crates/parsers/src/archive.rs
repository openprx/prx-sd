use std::io::{self, Cursor, Read};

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
/// either in `files` or in `skipped` with a reason; nothing is dropped silently. Data found
/// after a tar end-of-archive marker is extracted as an extra file named
/// `<trailing data after tar end>`.
///
/// Memory is bounded by the extraction budget: file contents, file names and skipped
/// records all count against it. Names longer than 4096 bytes are cut (and listed in
/// `skipped`). At most 1000 skipped records are listed; past that, or once the space set
/// aside for them is used up, one final `<archive>` record states how many more were not
/// listed.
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
/// zip-bomb style resource exhaustion. Covers file contents, names and skipped records.
const MAX_EXTRACTION_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB

/// Maximum number of file entries extracted in total, across all nesting levels.
const MAX_EXTRACTION_ENTRIES: usize = 10_000;

/// Largest buffer reserved up front for one entry, whatever size its header declares.
const MAX_PREALLOC_BYTES: u64 = 1024 * 1024;

/// Longest entry name (including the nesting prefix) kept in a result.
const MAX_NAME_BYTES: usize = 4096;

/// Appended to a name that was cut at [`MAX_NAME_BYTES`].
const NAME_TRUNCATION_MARKER: &str = "...[name truncated]";

/// Longest skip reason kept in a result.
const MAX_REASON_BYTES: usize = 512;

/// Most skipped records listed individually; the rest are counted in one summary record.
const MAX_SKIPPED_RECORDS: usize = 1000;

/// Upper bound of the budget share set aside for skipped records.
const MAX_SKIP_POOL_BYTES: u64 = (MAX_SKIPPED_RECORDS * (MAX_NAME_BYTES + MAX_REASON_BYTES)) as u64;

/// Budget share set aside for the final "further entries not listed" record.
const SUMMARY_RESERVE_BYTES: u64 = 128;

/// Size of a tar header block.
const TAR_BLOCK: usize = 512;

/// Name given to non-zero data found after a tar end-of-archive marker.
const TAR_TRAILER_NAME: &str = "<trailing data after tar end>";

/// Name given to the decompressed content of a plain gzip stream.
const GZIP_CONTENT_NAME: &str = "decompressed";

/// Extraction budget shared by an archive and everything nested inside it.
///
/// Two pools: `bytes` pays for file contents and file names, `skip_bytes` for skipped
/// records. The summary record is paid from a reserve taken off the top in [`Budget::new`].
struct Budget {
    bytes: u64,
    skip_bytes: u64,
    entries: usize,
    skips_listed: usize,
    skips_unlisted: u64,
}

impl Budget {
    /// Split `total` bytes into the summary reserve, the skipped-record pool and the file pool.
    fn new(total: u64, entries: usize) -> Self {
        let rest = total.saturating_sub(SUMMARY_RESERVE_BYTES);
        let skip_bytes = MAX_SKIP_POOL_BYTES.min(rest / 4);
        Self::with_pools(rest.saturating_sub(skip_bytes), skip_bytes, entries)
    }

    const fn with_pools(bytes: u64, skip_bytes: u64, entries: usize) -> Self {
        Self {
            bytes,
            skip_bytes,
            entries,
            skips_listed: 0,
            skips_unlisted: 0,
        }
    }

    /// Reserve one entry of declared size `size` whose name is `name_len` bytes long, and pay
    /// for the name. Returns the skip reason when it does not fit.
    const fn admit(&mut self, size: u64, name_len: usize) -> Option<&'static str> {
        if self.entries == 0 {
            return Some("entry limit");
        }
        if self.bytes == 0 {
            return Some("size budget exhausted");
        }
        if size.saturating_add(name_len as u64) > self.bytes {
            return Some("size limit");
        }
        self.entries = self.entries.saturating_sub(1);
        self.consume(name_len);
        None
    }

    const fn consume(&mut self, len: usize) {
        self.bytes = self.bytes.saturating_sub(len as u64);
    }

    const fn refund(&mut self, len: usize) {
        self.bytes = self.bytes.saturating_add(len as u64);
    }

    /// Pay for one skipped record of `cost` bytes. False when it cannot be listed; it is then
    /// counted for the summary record instead.
    const fn pay_skip(&mut self, cost: usize) -> bool {
        if self.skips_listed >= MAX_SKIPPED_RECORDS || cost as u64 > self.skip_bytes {
            self.skips_unlisted = self.skips_unlisted.saturating_add(1);
            return false;
        }
        self.skip_bytes = self.skip_bytes.saturating_sub(cost as u64);
        self.skips_listed = self.skips_listed.saturating_add(1);
        true
    }
}

fn prealloc(size: u64) -> usize {
    usize::try_from(size.min(MAX_PREALLOC_BYTES)).unwrap_or(0)
}

/// Cut `text` to at most `max` bytes on a character boundary.
fn truncate_on_char_boundary(text: &mut String, max: usize) {
    if text.len() <= max {
        return;
    }
    let mut cut = max;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text.truncate(cut);
}

/// Join a nesting prefix and an entry name. A result longer than [`MAX_NAME_BYTES`] is cut
/// and marked; the original length is then returned as well. The full name is never built.
fn join_name(prefix: &str, name: &str) -> (String, Option<usize>) {
    let separator = if prefix.is_empty() { None } else { Some('/') };
    let full_len = prefix.len() + usize::from(separator.is_some()) + name.len();
    let mut joined = String::with_capacity(full_len.min(MAX_NAME_BYTES));
    if full_len <= MAX_NAME_BYTES {
        joined.push_str(prefix);
        joined.extend(separator);
        joined.push_str(name);
        return (joined, None);
    }
    let keep = MAX_NAME_BYTES.saturating_sub(NAME_TRUNCATION_MARKER.len());
    for c in prefix.chars().chain(separator).chain(name.chars()) {
        if joined.len() + c.len_utf8() > keep {
            break;
        }
        joined.push(c);
    }
    joined.push_str(NAME_TRUNCATION_MARKER);
    (joined, Some(full_len))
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
/// listed in `skipped`. The total size (contents, names and skipped records) and the entry
/// count are limited across all nesting levels.
///
/// `TarGz` input whose decompressed content does not start with a valid tar header is
/// extracted as plain gzip. Gzip streams with several members are read to the end.
pub fn extract_archive(data: &[u8], format: ArchiveFormat, max_depth: u32) -> Result<ExtractionResult> {
    let mut budget = Budget::new(MAX_EXTRACTION_BYTES, MAX_EXTRACTION_ENTRIES);
    extract_top_level(data, format, max_depth, &mut budget)
}

/// Extract with `budget` and append the summary record for skipped entries that could not
/// be listed.
fn extract_top_level(
    data: &[u8],
    format: ArchiveFormat,
    max_depth: u32,
    budget: &mut Budget,
) -> Result<ExtractionResult> {
    let mut out = extract_with_budget(data, format, "", max_depth, budget)?;
    if budget.skips_unlisted > 0 {
        out.skipped.push(SkippedEntry {
            name: String::from("<archive>"),
            reason: format!("{} further skipped entries not listed", budget.skips_unlisted),
        });
    }
    Ok(out)
}

/// Every name in the result is prefixed with `prefix` (the path of the enclosing entry).
///
/// Returns `Err` only when the archive cannot be opened at all, before anything was charged
/// to `budget` or added to a result.
fn extract_with_budget(
    data: &[u8],
    format: ArchiveFormat,
    prefix: &str,
    max_depth: u32,
    budget: &mut Budget,
) -> Result<ExtractionResult> {
    if max_depth == 0 {
        debug!("max recursion depth reached, skipping extraction");
        let mut out = ExtractionResult::default();
        let name = out.entry_name(prefix, "<archive>", budget);
        out.skip(budget, name, String::from("max depth reached"));
        return Ok(out);
    }

    match format {
        ArchiveFormat::Zip => extract_zip(data, prefix, max_depth, budget),
        ArchiveFormat::Tar => extract_tar(data, prefix, max_depth, budget),
        ArchiveFormat::TarGz => extract_targz(data, prefix, max_depth, budget),
        ArchiveFormat::Gzip => extract_gzip(data, prefix, max_depth, budget),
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
        // Could be standalone gzip or tar.gz. TarGz extraction checks the first tar header
        // and falls back to plain gzip when there is none.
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

fn extract_zip(data: &[u8], prefix: &str, max_depth: u32, budget: &mut Budget) -> Result<ExtractionResult> {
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
                let name = out.entry_name(prefix, &raw_name, budget);
                out.skip(budget, name, format!("failed to read zip entry: {e}"));
                continue;
            }
        };

        let size = file.size();
        if file.is_dir() && size == 0 {
            continue;
        }
        let name = out.entry_name(prefix, &crate::zip_entry_name(&file), budget);
        if file.is_dir() {
            warn!(%name, size, "zip directory entry carries data");
            out.skip(budget, name, String::from("directory entry with data"));
            continue;
        }

        if let Some(reason) = budget.admit(size, name.len()) {
            warn!(%name, reason, "skipping zip entry over the extraction budget");
            out.skip(budget, name, reason.to_string());
            continue;
        }

        let mut buf = Vec::with_capacity(prealloc(size));
        let read = (&mut file).take(budget.bytes.saturating_add(1)).read_to_end(&mut buf);
        if let Err(e) = read {
            warn!(%name, %e, "skipping zip entry that failed to decompress");
            out.skip(budget, name, format!("failed to decompress zip entry: {e}"));
            continue;
        }
        if buf.len() as u64 > budget.bytes {
            warn!(%name, "zip entry exceeds the remaining size budget");
            out.skip(budget, name, String::from("size limit"));
            continue;
        }
        budget.consume(buf.len());

        let nested_prefix = name.clone();
        out.add_entry(name, buf, &nested_prefix, max_depth, budget);
    }

    Ok(out)
}

impl ExtractionResult {
    /// Record a skipped entry, paid from the skipped-record pool. When the pool or the record
    /// limit is exhausted the record is only counted, for the summary record at the top level.
    fn skip(&mut self, budget: &mut Budget, name: String, mut reason: String) {
        truncate_on_char_boundary(&mut reason, MAX_REASON_BYTES);
        if budget.pay_skip(name.len().saturating_add(reason.len())) {
            self.skipped.push(SkippedEntry { name, reason });
        }
    }

    /// Full name of an entry below `prefix`, capped at [`MAX_NAME_BYTES`]; a cut name is
    /// recorded in `skipped`.
    fn entry_name(&mut self, prefix: &str, raw: &str, budget: &mut Budget) -> String {
        let (name, original_len) = join_name(prefix, raw);
        if let Some(len) = original_len {
            warn!(len, "archive entry name truncated");
            self.skip(budget, name.clone(), format!("name truncated, {len} bytes"));
        }
        name
    }

    /// Add one extracted entry whose name and contents are already paid for. A nested archive
    /// is extracted recursively below `nested_prefix`; one that cannot be (depth limit,
    /// unreadable) is kept as a plain file and also listed in `skipped`.
    fn add_entry(&mut self, name: String, buf: Vec<u8>, nested_prefix: &str, max_depth: u32, budget: &mut Budget) {
        match resolve_nested(&buf, nested_prefix, max_depth, budget) {
            Nested::Extracted(nested) => {
                // The outer blob is dropped, so its contents no longer count.
                budget.refund(buf.len());
                self.files.extend(nested.files);
                self.skipped.extend(nested.skipped);
            }
            Nested::NotArchive => self.files.push((name, buf)),
            Nested::DepthLimited => {
                self.skip(budget, name.clone(), String::from("max depth reached"));
                self.files.push((name, buf));
            }
            Nested::Unreadable(e) => {
                self.skip(budget, name.clone(), format!("nested archive unreadable: {e}"));
                self.files.push((name, buf));
            }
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
fn resolve_nested(buf: &[u8], nested_prefix: &str, max_depth: u32, budget: &mut Budget) -> Nested {
    let Some(format) = detect_archive_format(buf) else {
        return Nested::NotArchive;
    };
    if max_depth <= 1 {
        return Nested::DepthLimited;
    }
    debug!(?format, "recursively extracting nested archive");
    match extract_with_budget(buf, format, nested_prefix, max_depth - 1, budget) {
        Ok(nested) => Nested::Extracted(nested),
        Err(e) => Nested::Unreadable(format!("{e:#}")),
    }
}

// ── TAR ──────────────────────────────────────────────────────────────

/// Parse a tar numeric field: optional leading spaces, octal digits, then NUL or space.
fn parse_tar_octal(field: &[u8]) -> Option<u64> {
    let mut value: u64 = 0;
    let mut digits = 0_usize;
    for &b in field.iter().skip_while(|&&b| b == b' ') {
        match b {
            b'0'..=b'7' => {
                value = value.checked_mul(8)?.checked_add(u64::from(b - b'0'))?;
                digits += 1;
            }
            b' ' | 0 => break,
            _ => return None,
        }
    }
    (digits > 0).then_some(value)
}

/// True when `block` starts with a tar header: a correct checksum, and either the ustar
/// magic or a plausible old-style header (a name and a numeric size).
fn is_tar_header(block: &[u8]) -> bool {
    let Some(block) = block.get(..TAR_BLOCK) else {
        return false;
    };
    let Some(stored) = block.get(148..156).and_then(parse_tar_octal) else {
        return false;
    };
    let computed: u64 = block
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                u64::from(b' ')
            } else {
                u64::from(b)
            }
        })
        .sum();
    if stored != computed {
        return false;
    }
    let ustar = block.get(257..262).is_some_and(|magic| magic == b"ustar");
    let named = block.first().is_some_and(|&b| b != 0);
    let sized = block
        .get(124..136)
        .is_some_and(|size| size.first().is_some_and(|&b| b & 0x80 != 0) || parse_tar_octal(size).is_some());
    ustar || (named && sized)
}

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

fn extract_tar(data: &[u8], prefix: &str, max_depth: u32, budget: &mut Budget) -> Result<ExtractionResult> {
    if !is_tar_header(data) {
        // An all-zero input is an empty archive and hides nothing.
        if data.iter().all(|&b| b == 0) {
            return Ok(ExtractionResult::default());
        }
        bail!("not a tar archive: the first header is invalid");
    }
    extract_tar_stream(Cursor::new(data), prefix, max_depth, budget)
}

/// Extract a tar stream whose first header the caller has validated. Data after the
/// end-of-archive marker is extracted as well (see [`extract_tar_trailer`]).
fn extract_tar_stream<R: Read>(
    reader: R,
    prefix: &str,
    max_depth: u32,
    budget: &mut Budget,
) -> Result<ExtractionResult> {
    let mut archive = tar::Archive::new(reader);
    let mut results = ExtractionResult::default();
    let mut reached_end = true;

    for (seen, entry) in archive.entries().context("failed to read tar entries")?.enumerate() {
        let mut entry = match entry {
            Ok(entry) => entry,
            // Nothing has been read yet: let the caller decide.
            Err(e) if seen == 0 => return Err(e).context("failed to read tar entry"),
            // The stream cannot be followed past a broken header; report what is lost.
            Err(e) => {
                warn!(%e, "tar stream broke, remaining entries not read");
                let name = results.entry_name(prefix, &format!("#{seen}"), budget);
                results.skip(
                    budget,
                    name,
                    format!("failed to read tar entry, rest of archive lost: {e}"),
                );
                reached_end = false;
                break;
            }
        };
        let size = entry.size();
        let is_dir = entry.header().entry_type().is_dir();
        if is_dir && size == 0 {
            continue;
        }
        let raw_path = entry.path().map_or_default(|p| p.to_string_lossy().to_string());
        let path = results.entry_name(prefix, &raw_path, budget);
        if is_dir {
            warn!(%path, size, "tar directory entry carries data");
            results.skip(budget, path, String::from("directory entry with data"));
            continue;
        }

        if let Some(reason) = budget.admit(size, path.len()) {
            warn!(%path, reason, "skipping tar entry over the extraction budget");
            results.skip(budget, path, reason.to_string());
            continue;
        }

        let mut buf = Vec::with_capacity(prealloc(size));
        if let Err(e) = (&mut entry).take(budget.bytes.saturating_add(1)).read_to_end(&mut buf) {
            warn!(%path, %e, "skipping tar entry that failed to read");
            results.skip(budget, path, format!("failed to read tar entry: {e}"));
            continue;
        }
        // The tar reader returns a short read as success when the archive ends inside an entry.
        if (buf.len() as u64) < size {
            warn!(%path, got = buf.len(), size, "tar entry is truncated");
            let reason = format!("tar entry truncated: read {} of {size} bytes", buf.len());
            results.skip(budget, path, reason);
            continue;
        }
        if buf.len() as u64 > budget.bytes {
            warn!(%path, "tar entry exceeds the remaining size budget");
            results.skip(budget, path, String::from("size limit"));
            continue;
        }
        budget.consume(buf.len());

        let nested_prefix = path.clone();
        results.add_entry(path, buf, &nested_prefix, max_depth, budget);
    }

    if reached_end {
        extract_tar_trailer(archive.into_inner(), prefix, max_depth, budget, &mut results);
    }
    Ok(results)
}

/// Read what follows the tar end-of-archive marker. Zero bytes (padding) are skipped; any
/// other data is extracted as one more entry named [`TAR_TRAILER_NAME`], so that content
/// hidden behind an early end marker is still inspected.
fn extract_tar_trailer<R: Read>(
    mut reader: R,
    prefix: &str,
    max_depth: u32,
    budget: &mut Budget,
    out: &mut ExtractionResult,
) {
    let mut chunk = [0_u8; 8192];
    let mut buf = loop {
        match reader.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                let filled = chunk.get(..n).unwrap_or_default();
                if let Some(start) = filled.iter().position(|&b| b != 0) {
                    break filled.get(start..).unwrap_or_default().to_vec();
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                warn!(%e, "failed to read past the tar end marker");
                let name = out.entry_name(prefix, TAR_TRAILER_NAME, budget);
                out.skip(budget, name, format!("failed to read data after tar end: {e}"));
                return;
            }
        }
    };

    let name = out.entry_name(prefix, TAR_TRAILER_NAME, budget);
    warn!(%name, "data found after the tar end marker");
    if let Some(reason) = budget.admit(0, name.len()) {
        out.skip(budget, name, reason.to_string());
        return;
    }
    let limit = budget.bytes.saturating_add(1).saturating_sub(buf.len() as u64);
    let error = reader.take(limit).read_to_end(&mut buf).err();
    let nested_prefix = name.clone();
    keep_stream_content(out, name, buf, error, &nested_prefix, max_depth, budget);
}

/// Keep `content`, read from a stream whose length was not known up front, as the entry
/// `name` (already admitted). Content over the budget is cut and reported, as is a read error;
/// only complete content is examined for a nested archive (below `nested_prefix`).
fn keep_stream_content(
    out: &mut ExtractionResult,
    name: String,
    mut content: Vec<u8>,
    error: Option<io::Error>,
    nested_prefix: &str,
    max_depth: u32,
    budget: &mut Budget,
) {
    let limit = budget.bytes;
    let truncated = content.len() as u64 > limit;
    if truncated {
        content.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        out.skip(budget, name.clone(), String::from("truncated at size limit"));
    }
    budget.consume(content.len());
    if let Some(e) = error {
        warn!(%name, %e, "stream error, content kept up to the error");
        out.skip(
            budget,
            name.clone(),
            format!("read error after {} bytes: {e}", content.len()),
        );
        out.files.push((name, content));
    } else if truncated {
        out.files.push((name, content));
    } else {
        out.add_entry(name, content, nested_prefix, max_depth, budget);
    }
}

// ── TAR.GZ ───────────────────────────────────────────────────────────

fn inspect_targz(data: &[u8]) -> Result<ArchiveInfo> {
    let gz = flate2::read::MultiGzDecoder::new(Cursor::new(data));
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

/// Gzip that may hold a tar: extracted as a tar only when the decompressed content starts
/// with a valid tar header, otherwise as plain gzip.
fn extract_targz(data: &[u8], prefix: &str, max_depth: u32, budget: &mut Budget) -> Result<ExtractionResult> {
    let mut gz = flate2::read::MultiGzDecoder::new(Cursor::new(data));
    let mut head = Vec::with_capacity(TAR_BLOCK);
    let head_read = (&mut gz).take(TAR_BLOCK as u64).read_to_end(&mut head);
    if head_read.is_ok() && is_tar_header(&head) {
        return extract_tar_stream(Cursor::new(head).chain(gz), prefix, max_depth, budget);
    }
    debug!("gzip content is not a tar, extracting as plain gzip");
    extract_gzip_stream(gz, head, head_read.err(), prefix, max_depth, budget)
}

// ── GZIP (standalone, not tar) ───────────────────────────────────────

fn inspect_gzip(data: &[u8]) -> Result<ArchiveInfo> {
    let gz = flate2::read::MultiGzDecoder::new(Cursor::new(data));
    let mut limited = gz.take(MAX_EXTRACTION_BYTES);
    let mut decompressed = Vec::new();
    limited
        .read_to_end(&mut decompressed)
        .context("failed to decompress gzip")?;

    Ok(ArchiveInfo {
        format: ArchiveFormat::Gzip,
        entries: vec![ArchiveEntry {
            path: String::from(GZIP_CONTENT_NAME),
            size: decompressed.len() as u64,
            is_encrypted: false,
        }],
        total_uncompressed_size: decompressed.len() as u64,
    })
}

fn extract_gzip(data: &[u8], prefix: &str, max_depth: u32, budget: &mut Budget) -> Result<ExtractionResult> {
    let gz = flate2::read::MultiGzDecoder::new(Cursor::new(data));
    extract_gzip_stream(gz, Vec::new(), None, prefix, max_depth, budget)
}

/// Decompress the rest of `gz` after the `head` already read (and the error that stopped
/// that read, if any) into one entry. A nested archive in the content is extracted below
/// `prefix` itself, not below the entry name.
fn extract_gzip_stream<R: Read>(
    gz: R,
    mut decompressed: Vec<u8>,
    mut error: Option<io::Error>,
    prefix: &str,
    max_depth: u32,
    budget: &mut Budget,
) -> Result<ExtractionResult> {
    if error.is_none() {
        let limit = budget.bytes.saturating_add(1).saturating_sub(decompressed.len() as u64);
        error = gz.take(limit).read_to_end(&mut decompressed).err();
    }
    if decompressed.is_empty()
        && let Some(e) = error
    {
        return Err(e).context("failed to decompress gzip");
    }

    let mut out = ExtractionResult::default();
    let name = out.entry_name(prefix, GZIP_CONTENT_NAME, budget);
    if let Some(reason) = budget.admit(0, name.len()) {
        warn!(%name, reason, "skipping gzip content over the extraction budget");
        out.skip(budget, name, reason.to_string());
        return Ok(out);
    }
    keep_stream_content(&mut out, name, decompressed, error, prefix, max_depth, budget);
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
        extract_top_level(data, format, depth, &mut Budget::with_pools(bytes, 1 << 20, entries)).expect("archive opens")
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
        let result = extract_limited(&data, ArchiveFormat::Zip, 3, 10 + 5, 100); // a.bin: 10 data bytes plus a 5-byte name;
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
        let result = extract_limited(&tar, ArchiveFormat::Tar, 3, 10 + 1, 100); // 10 data bytes plus the 1-byte name;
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
        let result = extract_limited(&data, ArchiveFormat::Gzip, 3, 100 + 12, 100); // 12 bytes pay for the name "decompressed";
        assert_eq!(result.files.len(), 1);
        assert_eq!(result.files[0].1.len(), 100);
        assert_eq!(skipped_pairs(&result), [("decompressed", "truncated at size limit")]);
        // Exactly at the limit is not truncation.
        let result = extract_limited(&data, ArchiveFormat::Gzip, 3, 1000 + 12, 100);
        assert_eq!(result.files[0].1.len(), 1000);
        assert!(result.is_complete());
    }

    // ── round 3: gzip versus tar, multi-member gzip, names and the budget invariant ──

    fn gzip_members(parts: &[&[u8]]) -> Vec<u8> {
        parts.iter().flat_map(|part| make_minimal_gzip(part)).collect()
    }

    /// Bytes a result holds: file names and contents plus skipped names and reasons.
    fn output_bytes(result: &ExtractionResult) -> u64 {
        let files: usize = result.files.iter().map(|(n, d)| n.len() + d.len()).sum();
        let skipped: usize = result.skipped.iter().map(|s| s.name.len() + s.reason.len()).sum();
        (files + skipped) as u64
    }

    fn zero_prefixed_payload() -> Vec<u8> {
        let mut content = vec![0_u8; 1024];
        content.extend_from_slice(b"PK\x03\x04inert-jar-like-payload");
        content
    }

    #[test]
    fn gzip_with_zero_block_prefix_inside_zip_is_kept_as_plain_content() {
        let content = zero_prefixed_payload();
        let result = extract_zip_ok(&zip_of(b"payload.gz", &make_minimal_gzip(&content)));
        assert_eq!(result.files, vec![("payload.gz/decompressed".to_string(), content)]);
        assert!(result.is_complete());
    }

    #[test]
    fn targz_top_level_with_zero_block_prefix_is_extracted_as_plain_gzip() {
        let content = zero_prefixed_payload();
        let result = extract_archive(&make_minimal_gzip(&content), ArchiveFormat::TarGz, 3).expect("opens");
        assert_eq!(result.files, vec![("decompressed".to_string(), content)]);
        assert!(result.is_complete());
    }

    #[test]
    fn targz_top_level_of_plain_text_is_extracted_as_plain_gzip() {
        let result = extract_archive(&make_minimal_gzip(b"just text"), ArchiveFormat::TarGz, 3).expect("opens");
        assert_eq!(result.files, vec![("decompressed".to_string(), b"just text".to_vec())]);
    }

    #[test]
    fn tar_top_level_with_zero_prefix_is_an_error_and_all_zero_is_empty() {
        let content = zero_prefixed_payload();
        assert!(extract_archive(&content, ArchiveFormat::Tar, 3).is_err());
        let empty = extract_archive(&[0_u8; 1024], ArchiveFormat::Tar, 3).expect("empty tar");
        assert_eq!(empty, ExtractionResult::default());
    }

    #[test]
    fn tar_header_check_accepts_ustar_and_old_style_and_rejects_the_rest() {
        let tar = build_tar(&[("a.txt", b"alpha")]);
        assert!(is_tar_header(&tar));
        let mut old = tar::Header::new_old();
        old.set_path("old.txt").expect("path");
        old.set_size(3);
        old.set_cksum();
        assert!(is_tar_header(old.as_bytes()));
        assert!(!is_tar_header(&[0_u8; 512]));
        assert!(!is_tar_header(tar.get(..511).expect("short")));
        let mut bad = tar;
        bad[0] ^= 1; // checksum no longer matches
        assert!(!is_tar_header(&bad));
    }

    #[test]
    fn tar_data_after_end_marker_is_extracted() {
        let mut data = build_tar(&[("a.txt", b"alpha")]);
        data.extend_from_slice(b"hidden payload");
        let expected = vec![
            ("a.txt".to_string(), b"alpha".to_vec()),
            ("<trailing data after tar end>".to_string(), b"hidden payload".to_vec()),
        ];

        let result = extract_archive(&data, ArchiveFormat::Tar, 3).expect("tar");
        assert_eq!(result.files, expected);
        assert!(result.is_complete());

        let result = extract_archive(&make_minimal_gzip(&data), ArchiveFormat::TarGz, 3).expect("tar.gz");
        assert_eq!(result.files, expected);

        let result = extract_zip_ok(&zip_of(b"x.tgz", &make_minimal_gzip(&data)));
        assert_eq!(
            file_names(&result),
            ["x.tgz/a.txt", "x.tgz/<trailing data after tar end>"]
        );
    }

    #[test]
    fn tar_archive_after_end_marker_is_extracted_recursively() {
        let mut data = build_tar(&[("a.txt", b"alpha")]);
        data.extend_from_slice(&zip_of(b"evil.exe", b"MZ-inert"));
        let result = extract_archive(&data, ArchiveFormat::Tar, 3).expect("tar");
        assert_eq!(
            result.files,
            vec![
                ("a.txt".to_string(), b"alpha".to_vec()),
                (
                    "<trailing data after tar end>/evil.exe".to_string(),
                    b"MZ-inert".to_vec()
                ),
            ]
        );
    }

    #[test]
    fn tar_zero_padding_after_end_marker_is_ignored() {
        let mut data = build_tar(&[("a.txt", b"alpha")]);
        data.extend_from_slice(&[0_u8; 10240]);
        let result = extract_archive(&data, ArchiveFormat::Tar, 3).expect("tar");
        assert_eq!(result.files, vec![("a.txt".to_string(), b"alpha".to_vec())]);
        assert!(result.is_complete());
    }

    #[test]
    fn multi_member_gzip_standalone_is_read_to_the_end() {
        let data = gzip_members(&[b"first member, ", b"second member"]);
        for format in [ArchiveFormat::Gzip, ArchiveFormat::TarGz] {
            let result = extract_archive(&data, format, 3).expect("opens");
            assert_eq!(
                result.files,
                vec![("decompressed".to_string(), b"first member, second member".to_vec())],
                "{format:?}"
            );
            assert!(result.is_complete());
        }
        let info = inspect_archive(&data, ArchiveFormat::Gzip).expect("inspect");
        assert_eq!(info.total_uncompressed_size, 27);
    }

    #[test]
    fn multi_member_gzip_inside_zip_is_read_to_the_end() {
        let data = gzip_members(&[b"harmless ", b"payload"]);
        let result = extract_zip_ok(&zip_of(b"x.gz", &data));
        assert_eq!(
            result.files,
            vec![("x.gz/decompressed".to_string(), b"harmless payload".to_vec())]
        );
    }

    #[test]
    fn targz_split_across_members_at_an_entry_boundary_keeps_every_entry() {
        let tar = build_tar(&[("a.txt", b"alpha"), ("evil.exe", b"MZ-inert")]);
        // a.txt is one header block and one data block.
        let data = gzip_members(&[&tar[..1024], &tar[1024..]]);
        let result = extract_archive(&data, ArchiveFormat::TarGz, 3).expect("opens");
        assert_eq!(
            result.files,
            vec![
                ("a.txt".to_string(), b"alpha".to_vec()),
                ("evil.exe".to_string(), b"MZ-inert".to_vec()),
            ]
        );
        assert!(result.is_complete());
        let info = inspect_archive(&data, ArchiveFormat::TarGz).expect("inspect");
        assert_eq!(info.entries.len(), 2);
    }

    #[test]
    fn gzip_followed_by_garbage_keeps_the_content_and_reports_the_error() {
        let mut data = make_minimal_gzip(b"content");
        data.extend_from_slice(b"not a gzip member");
        let result = extract_archive(&data, ArchiveFormat::Gzip, 3).expect("opens");
        assert_eq!(result.files, vec![("decompressed".to_string(), b"content".to_vec())]);
        assert_eq!(result.skipped.len(), 1);
        assert!(
            result.skipped[0].reason.starts_with("read error after 7 bytes"),
            "{:?}",
            result.skipped
        );
    }

    #[test]
    fn directory_entries_with_data_are_reported() {
        let data = build_raw_zip(&[
            RawEntry::good(b"empty/", b""),
            RawEntry::good(b"evil.exe/", b"MZ-inert"),
            RawEntry::good(b"ok.txt", b"fine"),
        ]);
        let result = extract_zip_ok(&data);
        assert_eq!(file_names(&result), ["ok.txt"]);
        assert_eq!(skipped_pairs(&result), [("evil.exe/", "directory entry with data")]);

        let mut builder = tar::Builder::new(Vec::new());
        for (name, kind, body) in [
            ("empty", tar::EntryType::Directory, &b""[..]),
            ("dir", tar::EntryType::Directory, &b"MZ-inert"[..]),
            ("ok.txt", tar::EntryType::Regular, &b"fine"[..]),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_size(body.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, name, body).expect("append");
        }
        let tar = builder.into_inner().expect("finish tar");
        let result = extract_archive(&tar, ArchiveFormat::Tar, 3).expect("tar");
        assert_eq!(file_names(&result), ["ok.txt"]);
        assert_eq!(skipped_pairs(&result), [("dir", "directory entry with data")]);
    }

    #[test]
    fn long_names_are_cut_marked_and_reported() {
        let long = "n".repeat(10_000);
        let result = extract_zip_ok(&zip_of(long.as_bytes(), b"data"));
        assert_eq!(result.files.len(), 1);
        let name = &result.files[0].0;
        assert_eq!(name.len(), MAX_NAME_BYTES);
        assert!(name.ends_with(NAME_TRUNCATION_MARKER));
        assert_eq!(result.skipped.len(), 1);
        assert_eq!(result.skipped[0].reason, "name truncated, 10000 bytes");

        // Cutting respects character boundaries.
        let (joined, original) = join_name(&"\u{e9}".repeat(3000), "x");
        assert_eq!(original, Some(6002));
        assert!(joined.len() <= MAX_NAME_BYTES);
        assert!(joined.ends_with(NAME_TRUNCATION_MARKER));
        assert_eq!(join_name("a", "b"), ("a/b".to_string(), None));
        assert_eq!(join_name("", "b"), ("b".to_string(), None));
    }

    #[test]
    fn skipped_list_is_capped_with_a_summary_record() {
        let entries: Vec<RawEntry> = (0..1100)
            .map(|i| {
                let mut bad = RawEntry::good(format!("bad{i}").as_bytes(), b"payload");
                bad.crc ^= 1;
                bad
            })
            .collect();
        let result = extract_zip_ok(&build_raw_zip(&entries));
        assert_eq!(result.files, Vec::new());
        assert_eq!(result.skipped.len(), MAX_SKIPPED_RECORDS + 1);
        assert_eq!(result.skipped[0].name, "bad0");
        assert_eq!(
            result.skipped.last().map(|s| (s.name.as_str(), s.reason.as_str())),
            Some(("<archive>", "100 further skipped entries not listed"))
        );
        assert!(!result.is_complete());
    }

    /// The amplification shape from the round-2 review: two 60,000-byte entry names around an
    /// inner zip of 3000 empty entries. Every name would carry both prefixes.
    fn amplification_archive() -> Vec<u8> {
        let inner_entries: Vec<RawEntry> = (0..3000)
            .map(|i| RawEntry::good(format!("e{i:04}").as_bytes(), b""))
            .collect();
        let inner = build_raw_zip(&inner_entries);
        let middle = zip_of(&[b'm'; 60_000], &inner);
        zip_of(&[b'o'; 60_000], &middle)
    }

    #[test]
    fn name_amplification_stays_within_the_budget() {
        let data = amplification_archive();
        for total in [64 * 1024, 1 << 20, 4 << 20] {
            let mut budget = Budget::new(total, MAX_EXTRACTION_ENTRIES);
            let result = extract_top_level(&data, ArchiveFormat::Zip, 3, &mut budget).expect("opens");
            assert!(
                output_bytes(&result) <= total,
                "budget {total}: holds {} bytes",
                output_bytes(&result)
            );
            assert!(!result.is_complete());
            assert!(result.files.iter().all(|(n, _)| n.len() <= MAX_NAME_BYTES));
            assert!(result.skipped.iter().all(|s| s.name.len() <= MAX_NAME_BYTES));
        }
        // With the default budget every entry is accounted for and names stay capped.
        let result = extract_archive(&data, ArchiveFormat::Zip, 3).expect("opens");
        assert!(output_bytes(&result) <= MAX_EXTRACTION_BYTES);
        assert!(result.files.iter().all(|(n, _)| n.len() <= MAX_NAME_BYTES));
        assert!(
            output_bytes(&result) < 32 << 20,
            "holds {} bytes",
            output_bytes(&result)
        );
    }

    /// Outer zip with a depth-limited archive first, then nested zip, tar, plain gzip, tar.gz,
    /// an unreadable archive and plain files.
    fn mixed_tree() -> Vec<u8> {
        let limited = zip_of(b"inner.zip", &zip_of(b"x.bin", &[3_u8; 2000]));
        let nested = build_raw_zip(&[RawEntry::good(b"n1", &[1_u8; 300]), RawEntry::good(b"n2", &[2_u8; 300])]);
        let tar = build_tar(&[("t1", &[4_u8; 300]), ("t2", &[5_u8; 300])]);
        let plain_gz = make_minimal_gzip(&[6_u8; 500]);
        let targz = make_minimal_gzip(&build_tar(&[("g1", &[7_u8; 300])]));
        let ok_zip = zip_of(b"a.txt", b"alpha");
        let unreadable = ok_zip.get(..ok_zip.len() - 10).expect("cut").to_vec();
        let mut entries = vec![
            RawEntry::good(b"lim.zip", &limited),
            RawEntry::good(b"n.zip", &nested),
            RawEntry::good(b"t.tar", &tar),
            RawEntry::good(b"p.gz", &plain_gz),
            RawEntry::good(b"tg.tgz", &targz),
            RawEntry::good(b"bad.zip", &unreadable),
        ];
        for i in 0..12 {
            entries.push(RawEntry::good(format!("f{i}").as_bytes(), &[8_u8; 300]));
        }
        build_raw_zip(&entries)
    }

    #[test]
    fn bytes_held_never_exceed_the_budget_over_a_sweep() {
        let data = mixed_tree();
        let budgets = [300, 1000, 2000, 3000, 4000, 5000, 6000, 7000, 8000, 10_000, 30_000];
        for total in budgets {
            let mut budget = Budget::new(total, MAX_EXTRACTION_ENTRIES);
            let file_pool = budget.bytes;
            let result = extract_top_level(&data, ArchiveFormat::Zip, 2, &mut budget).expect("opens");
            assert!(
                output_bytes(&result) <= total,
                "budget {total}: holds {} bytes",
                output_bytes(&result)
            );
            // File names and contents are paid from the file pool alone.
            let held: usize = result.files.iter().map(|(n, d)| n.len() + d.len()).sum();
            assert!(
                held as u64 <= file_pool,
                "budget {total}: files hold {held} of {file_pool} bytes"
            );
        }
        // The largest budget takes every path: depth limit, unreadable archive, all formats.
        let mut budget = Budget::new(30_000, MAX_EXTRACTION_ENTRIES);
        let result = extract_top_level(&data, ArchiveFormat::Zip, 2, &mut budget).expect("opens");
        assert_eq!(
            file_names(&result),
            [
                "lim.zip/inner.zip",
                "n.zip/n1",
                "n.zip/n2",
                "t.tar/t1",
                "t.tar/t2",
                "p.gz/decompressed",
                "tg.tgz/g1",
                "bad.zip",
                "f0",
                "f1",
                "f2",
                "f3",
                "f4",
                "f5",
                "f6",
                "f7",
                "f8",
                "f9",
                "f10",
                "f11",
            ]
        );
        let reasons: Vec<&str> = result.skipped.iter().map(|s| s.reason.as_str()).collect();
        assert_eq!(reasons.len(), 2);
        assert_eq!(reasons[0], "max depth reached");
        assert!(reasons[1].starts_with("nested archive unreadable"));
    }
}
