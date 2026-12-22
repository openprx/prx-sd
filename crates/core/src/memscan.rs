//! Process memory scanner -- reads `/proc/pid/maps` + `/proc/pid/mem`
//! and scans memory regions with YARA rules and hash matching.
//!
//! Linux-only. Requires `CAP_SYS_PTRACE` or root to read other processes'
//! memory.

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::time::Instant;

use anyhow::{Context, Result};
use prx_sd_signatures::{HashSignatures, YaraEngine, YaraScanStatus};
use serde::{Deserialize, Serialize};

use crate::limits::ProcessScanLimits;
use crate::result::{Incomplete, LevelSource, Severity, ThreatLevel};
use crate::yara_levels::{self, LevelPolicy};

/// Maximum size of a single memory region we are willing to scan (16 MB).
const MAX_REGION_SIZE: u64 = 16 * 1024 * 1024;

/// Read chunk size when pulling bytes from `/proc/pid/mem` (4 MB).
const READ_CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// Most bytes one B0 memory-scan trigger reads (design 2.6).
pub const MAX_TRIGGER_BYTES: u64 = 64 * 1024 * 1024;

/// Path prefixes considered safe -- regions mapped from these paths are skipped.
const SAFE_PREFIXES: &[&str] = &["/usr/lib", "/lib", "/usr/share/locale", "/usr/share/zoneinfo"];

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// A parsed memory region from `/proc/pid/maps`.
#[derive(Debug, Clone)]
pub struct MemRegion {
    /// Start virtual address.
    pub start: u64,
    /// End virtual address.
    pub end: u64,
    /// Permission string, e.g. `"r-xp"`.
    pub permissions: String,
    /// Backing file path, if any (e.g. `/usr/lib/libc.so.6`).
    pub pathname: Option<String>,
}

/// Result of scanning a single process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemScanResult {
    /// Process ID.
    pub pid: u32,
    /// Process name (from `/proc/pid/comm`).
    pub process_name: String,
    /// Overall threat level (highest of all region matches).
    pub threat_level: ThreatLevel,
    /// Name of the highest-severity threat, if any.
    pub threat_name: Option<String>,
    /// Individual region matches.
    pub matched_regions: Vec<MemRegionMatch>,
    /// Wall-clock time for the scan in milliseconds.
    pub scan_time_ms: u64,
    /// Notes on the process, for example [`SAME_EXECUTABLE_DETAIL`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
    /// What the scan did not cover (P008 batch 2 design 7.2, 7.3): a region
    /// whose YARA tier stopped, or regions not reached within the process
    /// budget. Not empty means the verdict is never Clean.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<Incomplete>,
}

/// The detail of a process that runs the scanner's own executable (P008
/// batch 2 design 4.8); its severity is not changed.
pub const SAME_EXECUTABLE_DETAIL: &str = "process runs the Sylvode SD executable; loaded rule text in memory can match";

/// The scan of every process ([`scan_all_processes`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct MemScanSummary {
    /// One result per process that was scanned.
    pub results: Vec<MemScanResult>,
    /// The scanning process itself, which is never scanned (0 or 1).
    pub skipped_own_process: usize,
}

/// Device and inode of an executable.
pub type ExeId = (u64, u64);

/// What a memory scan does with one process (design 4.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessDisposition {
    /// The scanning process itself: skipped and counted.
    SkipOwnProcess,
    /// Another process running the same executable (another `sd`): scanned
    /// at full severity and labelled with [`SAME_EXECUTABLE_DETAIL`].
    ScanLabelled,
    /// Any other process: scanned.
    Scan,
}

/// The disposition of process `pid` with executable `exe`.
///
/// `own_pid` and `own_exe` are the scanner's. Only the scanner
/// itself is skipped; a process is never skipped or capped because it runs
/// the same executable, since that would hide code injected into a genuine
/// `sd` process (audit F3).
pub fn process_disposition(
    pid: u32,
    own_pid: Option<u32>,
    exe: Option<ExeId>,
    own_exe: Option<ExeId>,
) -> ProcessDisposition {
    if Some(pid) == own_pid {
        ProcessDisposition::SkipOwnProcess
    } else if exe.is_some() && exe == own_exe {
        ProcessDisposition::ScanLabelled
    } else {
        ProcessDisposition::Scan
    }
}

/// This process's pid as the mounted `/proc` numbers it (audit F7).
///
/// It is the target of `/proc/self`: `/proc` may belong to another PID
/// namespace than `std::process::id()`. `None` when this process has no pid
/// there, and then no process of that `/proc` is skipped.
fn own_pid_in_proc() -> Option<u32> {
    own_pid_from_link(fs::read_link("/proc/self").ok()?.as_os_str())
}

/// The pid named by the target of `/proc/self`.
fn own_pid_from_link(target: &std::ffi::OsStr) -> Option<u32> {
    target.to_str()?.parse().ok()
}

/// Device and inode of the executable of `/proc/<pid>/exe` (`self` for the
/// scanner); `None` when it cannot be read.
fn exe_id(pid: &str) -> Option<ExeId> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = fs::metadata(format!("/proc/{pid}/exe")).ok()?;
    Some((metadata.dev(), metadata.ino()))
}

/// A YARA or hash match found in a specific memory region.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemRegionMatch {
    /// Region start virtual address.
    pub region_start: u64,
    /// Region end virtual address.
    pub region_end: u64,
    /// Permission string of the region.
    pub permissions: String,
    /// YARA rule name or hash signature name that matched.
    pub rule_name: String,
    /// Severity of the match (info matches do not raise the process level).
    #[serde(default)]
    pub severity: Option<Severity>,
    /// How the severity was decided.
    #[serde(default)]
    pub level_source: Option<LevelSource>,
}

// ---------------------------------------------------------------------------
// Parsing /proc/pid/maps
// ---------------------------------------------------------------------------

/// Parse `/proc/{pid}/maps` into a list of memory regions that are readable.
///
/// Only regions with the `r` (read) permission are returned. Regions backed
/// by known-safe system libraries are excluded.
pub fn parse_proc_maps(pid: u32) -> Result<Vec<MemRegion>> {
    let maps_path = format!("/proc/{pid}/maps");
    let content = fs::read_to_string(&maps_path).with_context(|| format!("failed to read {maps_path}"))?;

    let mut regions = Vec::new();
    for line in content.lines() {
        if let Some(region) = parse_maps_line(line) {
            // Only readable regions.
            if !region.permissions.starts_with('r') {
                continue;
            }
            // Skip regions that exceed the size cap.
            if region.end.saturating_sub(region.start) > MAX_REGION_SIZE {
                continue;
            }
            // Skip known-safe library mappings.
            if is_safe_mapping(&region) {
                continue;
            }
            regions.push(region);
        }
    }

    Ok(regions)
}

/// Every region of `/proc/{pid}/maps`, unfiltered (the B0 trigger scan selects its own).
pub fn parse_proc_maps_all(pid: u32) -> Result<Vec<MemRegion>> {
    let maps_path = format!("/proc/{pid}/maps");
    let content = fs::read_to_string(&maps_path).with_context(|| format!("failed to read {maps_path}"))?;
    Ok(content.lines().filter_map(parse_maps_line).collect())
}

/// Whether a region is executable memory that no trusted file backs.
///
/// That is an anonymous mapping (`[heap]`, `[stack]`, `[anon:...]` or no path) or a
/// memory-only file (`/memfd:...`, a deleted file). The kernel's special
/// mappings (`[vdso]`, `[vvar]`, `[vsyscall]`) are not.
pub fn is_anon_exec(region: &MemRegion) -> bool {
    if region.permissions.as_bytes().get(2) != Some(&b'x') {
        return false;
    }
    match region.pathname.as_deref() {
        None => true,
        Some(p) if p.starts_with('[') => !matches!(p, "[vdso]" | "[vvar]" | "[vsyscall]" | "[vvar_vclock]"),
        Some(p) => p.starts_with("/memfd:") || p.ends_with(" (deleted)"),
    }
}

/// The regions one B0 memory-scan trigger reads (design 2.6).
///
/// The region that contains `trigger` (its start address) comes first, and
/// the `SAFE_PREFIXES` skip does not apply to it; then the image's anonymous
/// executable regions ([`is_anon_exec`]) in address order. Each region is cut
/// to its first [`MAX_REGION_SIZE`] bytes and the total to
/// [`MAX_TRIGGER_BYTES`].
pub fn select_trigger_regions(all: &[MemRegion], trigger: Option<(u64, u64)>) -> Vec<MemRegion> {
    let first = trigger.and_then(|(start, _)| all.iter().find(|r| r.start <= start && start < r.end));
    let rest = all
        .iter()
        .filter(|r| is_anon_exec(r) && first.is_none_or(|f| f.start != r.start));
    let mut out = Vec::new();
    let mut budget = MAX_TRIGGER_BYTES;
    for r in first.into_iter().chain(rest) {
        if budget == 0 {
            break;
        }
        let len = r.end.saturating_sub(r.start).min(MAX_REGION_SIZE).min(budget);
        if len == 0 {
            continue;
        }
        budget = budget.saturating_sub(len);
        out.push(MemRegion {
            start: r.start,
            end: r.start.saturating_add(len),
            permissions: r.permissions.clone(),
            pathname: r.pathname.clone(),
        });
    }
    out
}

/// Parse a single line from `/proc/pid/maps`.
///
/// Format: `<start>-<end> <perms> <offset> <dev> <inode> [pathname]`
fn parse_maps_line(line: &str) -> Option<MemRegion> {
    let mut parts = line.splitn(6, char::is_whitespace);
    let range = parts.next()?;
    let permissions = parts.next()?.to_string();

    let (start_hex, end_hex) = range.split_once('-')?;
    let start = u64::from_str_radix(start_hex, 16).ok()?;
    let end = u64::from_str_radix(end_hex, 16).ok()?;

    // Skip offset, dev, inode (3 fields) to reach the optional pathname.
    let _offset = parts.next();
    let _dev = parts.next();
    let _inode = parts.next();

    let pathname = parts.next().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

    Some(MemRegion {
        start,
        end,
        permissions,
        pathname,
    })
}

/// Returns `true` if the region is backed by a known-safe system path.
fn is_safe_mapping(region: &MemRegion) -> bool {
    if let Some(ref path) = region.pathname {
        for prefix in SAFE_PREFIXES {
            if path.starts_with(prefix) {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Reading process memory
// ---------------------------------------------------------------------------

/// Read bytes from `/proc/{pid}/mem` in the range `[start, end)`.
///
/// Reads in chunks of [`READ_CHUNK_SIZE`] to avoid excessive memory pressure.
/// Returns the concatenated bytes of the region.
pub fn read_region(pid: u32, start: u64, end: u64) -> Result<Vec<u8>> {
    let mem_path = format!("/proc/{pid}/mem");
    let mut file = fs::File::open(&mem_path).with_context(|| format!("failed to open {mem_path}"))?;

    let region_size = end
        .checked_sub(start)
        .with_context(|| format!("invalid memory region: end (0x{end:x}) < start (0x{start:x})"))?;

    let total: usize = region_size
        .try_into()
        .with_context(|| format!("memory region too large for this platform: {region_size} bytes"))?;

    let mut buf = Vec::with_capacity(total);

    file.seek(SeekFrom::Start(start))
        .with_context(|| format!("failed to seek to 0x{start:x} in {mem_path}"))?;

    let mut remaining = total;
    let mut chunk = vec![0u8; READ_CHUNK_SIZE.min(remaining)];

    while remaining > 0 {
        let to_read = READ_CHUNK_SIZE.min(remaining);
        let Some(slice) = chunk.get_mut(..to_read) else {
            break;
        };
        match file.read(slice) {
            Ok(0) => break, // EOF
            Ok(n) => {
                buf.extend_from_slice(slice.get(..n).unwrap_or(&[]));
                remaining = remaining.saturating_sub(n);
            }
            Err(e) => {
                // Region may have been unmapped or process may have exited.
                tracing::debug!(pid, start, "read_region I/O error (partial read): {e}");
                break;
            }
        }
    }

    Ok(buf)
}

// ---------------------------------------------------------------------------
// Process name helper
// ---------------------------------------------------------------------------

/// Read the process name from `/proc/{pid}/comm`.
fn process_name(pid: u32) -> String {
    fs::read_to_string(format!("/proc/{pid}/comm")).map_or_else(|_| "<unknown>".to_string(), |s| s.trim().to_string())
}

// ---------------------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------------------

/// Scan all eligible memory regions of a single process.
///
/// Runs both YARA pattern matching and SHA-256 hash lookups on every readable
/// (non-safe-library) region. YARA matches are classified with `levels`
/// (usually `ScanEngine::level_policy`): info matches are recorded but do not
/// raise the process level.
///
/// Each region is scanned with the per-file YARA limits for
/// `timeout_per_file_ms`, and the process with a budget of four times tier
/// 2's limit ([`ProcessScanLimits`]); what was not covered is recorded in
/// [`MemScanResult::incomplete`].
#[allow(clippy::cast_possible_truncation)] // Scan durations will never exceed u64::MAX ms
pub fn scan_process(
    pid: u32,
    yara: &YaraEngine,
    db: &HashSignatures,
    levels: &LevelPolicy,
    timeout_per_file_ms: u64,
) -> Result<MemScanResult> {
    let start = Instant::now();
    let name = process_name(pid);

    let regions = match parse_proc_maps(pid) {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!(pid, "cannot parse maps: {e}");
            return Ok(MemScanResult {
                pid,
                process_name: name,
                threat_level: ThreatLevel::Clean,
                threat_name: None,
                matched_regions: Vec::new(),
                scan_time_ms: start.elapsed().as_millis() as u64,
                details: Vec::new(),
                incomplete: Vec::new(),
            });
        }
    };
    Ok(scan_regions(
        pid,
        name,
        &regions,
        start,
        yara,
        db,
        levels,
        timeout_per_file_ms,
    ))
}

/// Scans the regions a B0 memory-scan trigger selects (design 2.6).
///
/// Those are the triggering region (`trigger`, when the kernel knew it) and the image's
/// anonymous executable regions, within [`MAX_TRIGGER_BYTES`]. Used for L1-6
/// memory-only execs, L1-7 W→X and RWX, and H-1 and H-2 hijacks; a High or
/// Critical match in executable memory of a trusted process is H-5
/// ([`high_in_exec_region`]).
#[allow(clippy::cast_possible_truncation)] // Scan durations will never exceed u64::MAX ms
pub fn scan_trigger(
    pid: u32,
    trigger: Option<(u64, u64)>,
    yara: &YaraEngine,
    db: &HashSignatures,
    levels: &LevelPolicy,
    timeout_per_file_ms: u64,
) -> Result<MemScanResult> {
    let start = Instant::now();
    let name = process_name(pid);
    let all = parse_proc_maps_all(pid)?;
    let regions = select_trigger_regions(&all, trigger);
    Ok(scan_regions(
        pid,
        name,
        &regions,
        start,
        yara,
        db,
        levels,
        timeout_per_file_ms,
    ))
}

/// Whether a result has a High or Critical match in an executable region (H-5).
pub fn high_in_exec_region(result: &MemScanResult) -> bool {
    result
        .matched_regions
        .iter()
        .any(|m| m.permissions.as_bytes().get(2) == Some(&b'x') && m.severity.is_some_and(|s| s >= Severity::High))
}

#[allow(clippy::cast_possible_truncation, clippy::too_many_arguments)]
fn scan_regions(
    pid: u32,
    name: String,
    regions: &[MemRegion],
    start: Instant,
    yara: &YaraEngine,
    db: &HashSignatures,
    levels: &LevelPolicy,
    timeout_per_file_ms: u64,
) -> MemScanResult {
    let mut limits = ProcessScanLimits::new(timeout_per_file_ms);

    let mut matches: Vec<MemRegionMatch> = Vec::new();
    // (severity, source, name) of every match, for the process level.
    let mut ranked: Vec<(Severity, Option<String>, String)> = Vec::new();

    for region in regions {
        if !limits.admit(start.elapsed()) {
            tracing::warn!(
                pid,
                region_start = region.start,
                "memory scan process budget spent; remaining regions not scanned"
            );
            break;
        }
        let data = match read_region(pid, region.start, region.end) {
            Ok(d) if !d.is_empty() => d,
            _ => continue,
        };

        // 1. YARA scan
        let scan = limits.scan_region(yara, &data);
        for tier in scan.tiers.iter().filter(|t| t.status != YaraScanStatus::Complete) {
            tracing::warn!(pid, region_start = region.start, tier = ?tier.tier, status = ?tier.status, "YARA rule set scan of memory region incomplete");
        }
        let yara_matches = scan.matches();
        for ym in &yara_matches {
            let class = levels.classify(ym);
            matches.push(MemRegionMatch {
                region_start: region.start,
                region_end: region.end,
                permissions: region.permissions.clone(),
                rule_name: ym.name.clone(),
                severity: Some(class.severity),
                level_source: Some(class.level_source),
            });
            ranked.push((class.severity, Some(ym.source.clone()), ym.name.clone()));
        }

        // 2. Hash lookup
        match db.hash_lookup(&data) {
            Ok(Some(sig_name)) => {
                matches.push(MemRegionMatch {
                    region_start: region.start,
                    region_end: region.end,
                    permissions: region.permissions.clone(),
                    rule_name: sig_name.clone(),
                    severity: Some(Severity::High),
                    level_source: Some(LevelSource::HashMatch),
                });
                ranked.push((Severity::High, None, sig_name));
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(
                    pid,
                    region_start = region.start,
                    "signature database lookup failed: {e}"
                );
            }
        }
    }

    let (worst_level, worst_name) = yara_levels::fold_region_matches(
        ranked
            .iter()
            .map(|(severity, source, name)| (*severity, source.as_deref(), name.as_str())),
    );

    let (threat_level, threat_name, incomplete) = limits.finish(worst_level, worst_name);
    let details = incomplete.iter().map(Incomplete::describe).collect();

    MemScanResult {
        pid,
        process_name: name,
        threat_level,
        threat_name,
        matched_regions: matches,
        scan_time_ms: start.elapsed().as_millis() as u64,
        details,
        incomplete,
    }
}

/// [`scan_process`], with the disposition of design 4.8: `None` for the
/// scanning process itself, which is not scanned.
pub fn scan_process_unless_own(
    pid: u32,
    yara: &YaraEngine,
    db: &HashSignatures,
    levels: &LevelPolicy,
    timeout_per_file_ms: u64,
) -> Option<Result<MemScanResult>> {
    let disposition = process_disposition(pid, own_pid_in_proc(), exe_id(&pid.to_string()), exe_id("self"));
    match disposition {
        ProcessDisposition::SkipOwnProcess => None,
        ProcessDisposition::ScanLabelled => Some(scan_process(pid, yara, db, levels, timeout_per_file_ms).map(
            |mut result| {
                result.details.push(SAME_EXECUTABLE_DETAIL.to_string());
                result
            },
        )),
        ProcessDisposition::Scan => Some(scan_process(pid, yara, db, levels, timeout_per_file_ms)),
    }
}

/// Scan every running process except the scanner itself.
///
/// Every numeric directory in `/proc` is a process; the scanner is counted
/// ([`MemScanSummary::skipped_own_process`]). Processes that cannot be
/// accessed are silently skipped.
pub fn scan_all_processes(
    yara: &YaraEngine,
    db: &HashSignatures,
    levels: &LevelPolicy,
    timeout_per_file_ms: u64,
) -> MemScanSummary {
    let mut summary = MemScanSummary::default();
    let entries = match fs::read_dir("/proc") {
        Ok(e) => e,
        Err(e) => {
            tracing::error!("failed to read /proc: {e}");
            return summary;
        }
    };

    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };

        match scan_process_unless_own(pid, yara, db, levels, timeout_per_file_ms) {
            None => summary.skipped_own_process += 1,
            Some(Ok(result)) => summary.results.push(result),
            Some(Err(e)) => {
                tracing::debug!(pid, "skipping process: {e}");
            }
        }
    }

    summary
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_own_process_is_skipped() {
        let own = Some((1, 2));
        assert_eq!(
            process_disposition(100, Some(100), own, own),
            ProcessDisposition::SkipOwnProcess
        );
        assert_eq!(
            process_disposition(100, Some(100), None, None),
            ProcessDisposition::SkipOwnProcess
        );
        assert_eq!(
            process_disposition(101, Some(100), Some((1, 3)), own),
            ProcessDisposition::Scan
        );
        assert_eq!(process_disposition(101, Some(100), None, own), ProcessDisposition::Scan);
        assert_eq!(
            process_disposition(101, Some(100), None, None),
            ProcessDisposition::Scan
        );
    }

    #[test]
    fn own_pid_comes_from_the_mounted_proc() {
        // Audit F7: in this test's own PID namespace both agree.
        assert_eq!(own_pid_in_proc(), Some(std::process::id()));
        assert_eq!(own_pid_from_link(std::ffi::OsStr::new("4242")), Some(4242));
        assert_eq!(own_pid_from_link(std::ffi::OsStr::new("self")), None);
        assert_eq!(
            process_disposition(7, None, None, None),
            ProcessDisposition::Scan,
            "no pid in this /proc: nothing is skipped"
        );
    }

    #[test]
    fn same_executable_process_is_scanned_and_labelled() {
        // Another `sd` process: scanned at full severity, only labelled.
        let own = Some((1, 2));
        assert_eq!(
            process_disposition(101, Some(100), own, own),
            ProcessDisposition::ScanLabelled
        );
        // The real scanner: /proc/self/exe is this test binary; this process
        // is skipped by pid, never by executable.
        let me = std::process::id();
        let mine = exe_id("self");
        assert!(mine.is_some());
        assert_eq!(
            process_disposition(me, Some(me), mine, mine),
            ProcessDisposition::SkipOwnProcess
        );
        assert_eq!(
            process_disposition(me + 1, Some(me), mine, mine),
            ProcessDisposition::ScanLabelled
        );
    }

    #[test]
    fn test_parse_maps_line_basic() {
        let line = "7f1234560000-7f1234570000 r-xp 00000000 08:01 12345  /usr/bin/foo";
        let region = parse_maps_line(line).unwrap();
        assert_eq!(region.start, 0x7f12_3456_0000);
        assert_eq!(region.end, 0x7f12_3457_0000);
        assert_eq!(region.permissions, "r-xp");
        assert_eq!(region.pathname.as_deref(), Some("/usr/bin/foo"));
    }

    #[test]
    fn test_parse_maps_line_anonymous() {
        let line = "00400000-00401000 rw-p 00000000 00:00 0";
        let region = parse_maps_line(line).unwrap();
        assert_eq!(region.start, 0x0040_0000);
        assert_eq!(region.end, 0x0040_1000);
        assert_eq!(region.permissions, "rw-p");
        assert!(region.pathname.is_none());
    }

    #[test]
    fn test_parse_maps_line_heap() {
        let line = "55a1b2c3d000-55a1b2c5e000 rw-p 00000000 00:00 0          [heap]";
        let region = parse_maps_line(line).unwrap();
        assert_eq!(region.pathname.as_deref(), Some("[heap]"));
    }

    #[test]
    fn test_is_safe_mapping() {
        let safe = MemRegion {
            start: 0,
            end: 4096,
            permissions: "r-xp".to_string(),
            pathname: Some("/usr/lib/libc.so.6".to_string()),
        };
        assert!(is_safe_mapping(&safe));

        let not_safe = MemRegion {
            start: 0,
            end: 4096,
            permissions: "r-xp".to_string(),
            pathname: Some("/home/user/malware".to_string()),
        };
        assert!(!is_safe_mapping(&not_safe));

        let anon = MemRegion {
            start: 0,
            end: 4096,
            permissions: "rw-p".to_string(),
            pathname: None,
        };
        assert!(!is_safe_mapping(&anon));
    }

    fn region(start: u64, end: u64, perms: &str, path: Option<&str>) -> MemRegion {
        MemRegion {
            start,
            end,
            permissions: perms.to_string(),
            pathname: path.map(str::to_string),
        }
    }

    #[test]
    fn anon_exec_regions() {
        assert!(is_anon_exec(&region(0, 1, "r-xp", None)));
        assert!(is_anon_exec(&region(0, 1, "rwxp", Some("[heap]"))));
        assert!(is_anon_exec(&region(0, 1, "r-xp", Some("[anon:jit]"))));
        assert!(is_anon_exec(&region(0, 1, "r-xp", Some("/memfd:payload (deleted)"))));
        assert!(is_anon_exec(&region(0, 1, "r-xp", Some("/tmp/x (deleted)"))));
        assert!(!is_anon_exec(&region(0, 1, "r-xp", Some("[vdso]"))));
        assert!(!is_anon_exec(&region(0, 1, "r-xp", Some("/usr/lib/libc.so.6"))));
        assert!(!is_anon_exec(&region(0, 1, "rw-p", None)));
    }

    #[test]
    fn trigger_regions_first_then_anon_exec_within_budget() {
        let mib = 1024 * 1024;
        let all = vec![
            region(0x1000, 0x2000, "r-xp", Some("/usr/lib/libfoo.so")),
            region(0x10_0000, 0x10_0000 + 40 * mib, "rwxp", None),
            region(0x9000_0000, 0x9000_0000 + 20 * mib, "r-xp", None),
            region(0xa000_0000, 0xa000_0000 + 20 * mib, "r-xp", Some("[anon:x]")),
            region(0xb000_0000, 0xb000_1000, "rw-p", None),
        ];
        // The trigger is in a SAFE_PREFIXES library: still scanned first.
        let sel = select_trigger_regions(&all, Some((0x1800, 0x1900)));
        let starts: Vec<u64> = sel.iter().map(|r| r.start).collect();
        assert_eq!(starts, vec![0x1000, 0x10_0000, 0x9000_0000, 0xa000_0000]);
        let sizes: Vec<u64> = sel.iter().map(|r| r.end - r.start).collect();
        assert_eq!(sizes, vec![0x1000, 16 * mib, 16 * mib, 16 * mib]);
        assert!(sizes.iter().sum::<u64>() <= MAX_TRIGGER_BYTES);
        // No trigger address (an mmap): the anonymous executable regions only, cut at 64 MiB.
        let many: Vec<MemRegion> = (0..6u64)
            .map(|i| region(i * 0x1000_0000, i * 0x1000_0000 + 16 * mib, "r-xp", None))
            .collect();
        let sel = select_trigger_regions(&many, None);
        assert_eq!(sel.len(), 4);
        assert_eq!(sel.iter().map(|r| r.end - r.start).sum::<u64>(), MAX_TRIGGER_BYTES);
        // A trigger inside an anonymous region is not listed twice.
        let sel = select_trigger_regions(&many, Some((16, 32)));
        assert_eq!(sel.first().map(|r| r.start), Some(0));
        assert_eq!(sel.iter().filter(|r| r.start == 0).count(), 1);
    }

    #[test]
    fn h5_needs_high_in_executable_memory() {
        let m = |perms: &str, sev| MemRegionMatch {
            region_start: 0,
            region_end: 1,
            permissions: perms.to_string(),
            rule_name: "r".to_string(),
            severity: Some(sev),
            level_source: None,
        };
        let mut res = MemScanResult {
            pid: 1,
            process_name: "p".to_string(),
            threat_level: ThreatLevel::Clean,
            threat_name: None,
            matched_regions: vec![m("rw-p", Severity::Critical), m("r-xp", Severity::Medium)],
            scan_time_ms: 0,
            details: Vec::new(),
            incomplete: Vec::new(),
        };
        assert!(!high_in_exec_region(&res));
        res.matched_regions.push(m("r-xp", Severity::High));
        assert!(high_in_exec_region(&res));
    }

    #[test]
    fn test_max_region_skipped() {
        // A region larger than MAX_REGION_SIZE should be filtered out by
        // parse_proc_maps, but we verify the constant is sensible.
        assert_eq!(MAX_REGION_SIZE, 16 * 1024 * 1024);
    }
}
