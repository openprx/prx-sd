use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};

use anyhow::{Context, Result, anyhow, bail, ensure};
use goblin::mach::{fat, header, load_command as lc, symbols};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::pe::SectionInfo;
use crate::{add_to_histogram, histogram_entropy, shannon_entropy};

/// Information about a Mach-O executable file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachOInfo {
    pub is_64bit: bool,
    pub cpu_type: String,
    pub file_type: String,
    pub sections: Vec<SectionInfo>,
    pub imports: Vec<String>,
    /// `true` when the parse is partial: a budget stopped the read (load commands,
    /// sections, entropy bytes, symbol records, string-table bytes, stored import names)
    /// or part of the file could not be read (a fat entry outside the file or an
    /// architecture that failed to parse, a segment that declares more sections than its
    /// load command holds, a symbol table or name that runs past the end of the file).
    /// `sections` and `imports` then hold what was read before that point. Cutting an
    /// over-long import name to [`MAX_IMPORT_NAME_LEN`] bytes does not set it: the name
    /// was read, only its tail is dropped.
    #[serde(default)]
    pub truncated: bool,
    /// Indices into `sections` of the sections whose entropy was not computed because
    /// the entropy budget ran out. Their `entropy` field is 0.0 and means nothing; entropy
    /// checks must leave them out. Non-empty only when `truncated` is set.
    #[serde(default)]
    pub entropy_skipped: Vec<usize>,
    /// One entry per architecture read, in fat-table order (one for a thin file). Empty
    /// only for values built by hand or deserialised from before this field existed.
    #[serde(default)]
    pub slices: Vec<MachOSlice>,
    /// The bytes of a fat file outside every entry parsed as Mach-O (the fat header and
    /// table, gaps, trailing data, archive entries and entries that fail to parse), as
    /// extents built like a slice's unsectioned runs (MS-8). Empty for a thin file, for
    /// values built by hand and for data from before this field.
    #[serde(default)]
    pub unmapped: Vec<MachOExtent>,
}

impl MachOInfo {
    /// The result for a file whose magic says Mach-O but which could not be parsed.
    ///
    /// Nothing is read and `truncated` is set, so it is scored as a partial parse and never
    /// as a complete, clean image (P010 E1: Incomplete is never Clean).
    pub fn unreadable() -> Self {
        Self {
            is_64bit: false,
            cpu_type: "unknown".to_string(),
            file_type: "unknown".to_string(),
            sections: Vec::new(),
            imports: Vec::new(),
            truncated: true,
            entropy_skipped: Vec::new(),
            slices: Vec::new(),
            unmapped: Vec::new(),
        }
    }
}

/// One architecture of a Mach-O file (one entry for a thin file).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MachOSlice {
    pub cpu_type: String,
    pub file_type: String,
    /// This slice's sections are `sections[first_section..first_section + section_count]`.
    pub first_section: usize,
    pub section_count: usize,
    /// `LC_SEGMENT` / `LC_SEGMENT_64` commands walked.
    pub segment_count: usize,
    /// `LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_REEXPORT_DYLIB`, `LC_LAZY_LOAD_DYLIB` and
    /// `LC_LOAD_UPWARD_DYLIB` commands walked.
    pub dylib_count: usize,
    /// An `LC_UNIXTHREAD` or `LC_THREAD` command is present.
    pub has_thread_command: bool,
    /// A segment's `initprot` has both `VM_PROT_WRITE` (2) and `VM_PROT_EXECUTE` (4).
    pub has_wx_segment: bool,
    /// The slice image cut into extents that measure each byte once (MS-8): one per
    /// section that owns bytes, one per run of bytes no section owns (with its zero edges
    /// split off). Their `bytes` add up to the slice length unless `truncated` is set
    /// because the extent budget ran out. Empty for values built by hand and data from
    /// before this field.
    #[serde(default)]
    pub extents: Vec<MachOExtent>,
}

/// A part of a slice image measured once (MS-8).
///
/// A section extent holds the bytes of its section that no earlier section (in parse
/// order) claims; they may be non-contiguous. An unsectioned extent is a run of bytes no
/// section owns, inside one segment or outside every segment, or the zero bytes split off
/// the edges of such a run (entropy 0.0).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MachOExtent {
    /// The section name, `<segname>,(no section)` or `(no segment)`; `(fat remainder)` in
    /// [`MachOInfo::unmapped`].
    pub name: String,
    /// Index into [`MachOInfo::sections`] of the section that owns these bytes, if any.
    pub section: Option<usize>,
    /// Bytes measured.
    pub bytes: u64,
    /// Shannon entropy of those bytes, in bits per byte.
    pub entropy: f64,
}

/// Most load commands read from one file, over all fat architectures. goblin keeps
/// about 430 bytes of bookkeeping per load command; real binaries have tens of them.
const MAX_LOAD_COMMANDS: usize = 4096;
/// Most sections read from one segment. A symbol's `n_sect` is one byte, so an image
/// addresses at most 255 sections.
const MAX_SECTIONS_PER_SEGMENT: usize = 255;
/// Most sections read from one file, over all fat architectures.
const MAX_SECTIONS: usize = 2048;
/// Most architectures read from a fat (universal) binary. Apple GPU `.metallib` files
/// carry 18; the shared budgets bound the work whatever the count.
const MAX_FAT_ARCHES: usize = 64;
/// Longest import name kept, in bytes. A longer name (Swift and C++ mangled symbols
/// exceed it) is cut to this length.
pub const MAX_IMPORT_NAME_LEN: usize = 1024;
/// Most distinct import names stored from one file. Past it, names are still read
/// (within the byte and record budgets) and the ones [`suspicious_import`] matches are
/// still stored, so junk imports cannot hide the real ones.
const MAX_IMPORTS: usize = 65_536;

/// Imports a Mach-O heuristic treats as suspicious.
///
/// Each entry is compared with [`import_base_name`] of each import: exact names, not
/// substrings, so `system` matches `_system` and `_system$UNIX2003` but not
/// `_sqlite3_system_errno`. No entry needs prefix matching; the one other spelling the
/// old substring match covered is listed in [`SUSPICIOUS_IMPORT_ALIASES`].
pub const SUSPICIOUS_IMPORTS: &[&str] = &[
    "ptrace",
    "dlopen",
    "NSTask",
    "system",
    "popen",
    "SecKeychainCopyDefault",
    "IOServiceGetMatchingService",
];

/// Other exact names that count as an entry of [`SUSPICIOUS_IMPORTS`].
///
/// The plural `IOServiceGetMatchingServices` is the same `IOKit` service lookup (hardware
/// fingerprinting, VM detection) that the old substring match covered, so a binary that
/// imports both forms gets one finding, not two.
pub const SUSPICIOUS_IMPORT_ALIASES: &[(&str, &str)] =
    &[("IOServiceGetMatchingServices", "IOServiceGetMatchingService")];

/// The name an import is matched by.
///
/// An Objective-C class reference (`_OBJC_CLASS_$_NSTask`) gives the class name;
/// otherwise the leading underscore and any `$` or `@` suffix (`_popen$UNIX2003`) are
/// removed. Swift symbols (`_$s...`) give an empty name.
pub fn import_base_name(symbol: &str) -> &str {
    if let Some(class) = symbol
        .strip_prefix("_OBJC_CLASS_$_")
        .or_else(|| symbol.strip_prefix("_OBJC_METACLASS_$_"))
    {
        return class;
    }
    let name = symbol.strip_prefix('_').unwrap_or(symbol);
    name.split(['$', '@']).next().unwrap_or("")
}

/// The entry of [`SUSPICIOUS_IMPORTS`] that `symbol` names, directly or through
/// [`SUSPICIOUS_IMPORT_ALIASES`], if any.
pub fn suspicious_import(symbol: &str) -> Option<&'static str> {
    let base = import_base_name(symbol);
    SUSPICIOUS_IMPORTS
        .iter()
        .copied()
        .find(|entry| *entry == base)
        .or_else(|| {
            SUSPICIOUS_IMPORT_ALIASES
                .iter()
                .find(|(alias, _)| *alias == base)
                .map(|(_, entry)| *entry)
        })
}
/// Magic of an `ar` archive, which a fat binary may hold in place of a Mach-O.
const AR_MAGIC: &[u8] = b"!<arch>\n";
/// Magic of an Apple Metal library, which `.metallib` fat files hold in place of a Mach-O.
const METALLIB_MAGIC: &[u8] = b"MTLB";
/// Magic of a fat binary with 64-bit offsets and sizes (`FAT_MAGIC_64`), which goblin
/// does not read.
const FAT_MAGIC_64: u32 = 0xCAFE_BABF;

/// `true` when `data` is a fat container that holds no Mach-O image.
///
/// That is: it has at least one entry, every entry lies inside the file, and every slice
/// is a static archive or a Metal library. Such a file is not executable code (Xcode's universal `.a` libraries and
/// `.metallib` files), so a failure to parse it as Mach-O says nothing about a malformed
/// executable. Any other fat file that fails to parse (an entry outside the file, a slice
/// of unknown format, a Mach-O slice that does not parse) is malformed.
///
/// Reads the fat table and four or eight bytes per entry; the number of entries looked at
/// is bounded by what fits in the file.
pub fn is_foreign_fat_container(data: &[u8]) -> bool {
    if be_u32(data, 0) != Some(fat::FAT_MAGIC) {
        return false;
    }
    let Some(narches) = be_u32(data, 4).and_then(|n| usize::try_from(n).ok()) else {
        return false;
    };
    let table_end = narches
        .checked_mul(fat::SIZEOF_FAT_ARCH)
        .and_then(|t| t.checked_add(fat::SIZEOF_FAT_HEADER));
    if narches == 0 || table_end.is_none_or(|end| end > data.len()) {
        return false;
    }
    (0..narches).all(|index| {
        let entry = fat::SIZEOF_FAT_HEADER + index * fat::SIZEOF_FAT_ARCH;
        let slice = be_u32(data, entry + 8)
            .zip(be_u32(data, entry + 12))
            .and_then(|(offset, size)| slice_at(data, offset, size));
        slice.is_some_and(|s| s.starts_with(AR_MAGIC) || s.starts_with(METALLIB_MAGIC))
    })
}

/// Work and output limits shared by every architecture of one file.
///
/// Each field is what is left. The byte budgets start at the file length, so the bytes
/// fed to the entropy pass and the bytes read for import names are each at most the file
/// length, and the symbol records read are at most as many as the file can hold, however
/// many tables the file declares and however they point into each other.
#[derive(Debug)]
struct Budget {
    load_commands: usize,
    sections: usize,
    entropy_bytes: usize,
    symbol_records: usize,
    name_bytes: usize,
    imports: usize,
    /// Bytes left for the extent histogram pass (MS-8).
    extent_bytes: usize,
}

impl Budget {
    const fn new(file_len: usize) -> Self {
        Self {
            load_commands: MAX_LOAD_COMMANDS,
            sections: MAX_SECTIONS,
            entropy_bytes: file_len,
            symbol_records: file_len / symbols::SIZEOF_NLIST_32,
            name_bytes: file_len,
            imports: MAX_IMPORTS,
            extent_bytes: file_len,
        }
    }
}

/// Parse a Mach-O file from raw bytes, extracting structural metadata for analysis.
///
/// The parse is bounded by the input, not by counts or offsets the file declares:
///
/// - The load commands are walked here before goblin sees them. A command with `cmdsize`
///   below 8, not a multiple of 4, or running past `sizeofcmds`, a segment command
///   smaller than its fixed part, and a dylib or rpath command whose name is not
///   NUL-terminated inside the command make the file an error. At most
///   [`MAX_LOAD_COMMANDS`] commands are handed to goblin (over all architectures).
/// - A segment yields at most the sections its command holds, at most
///   [`MAX_SECTIONS_PER_SEGMENT`], and the file at most [`MAX_SECTIONS`].
/// - The entropy pass reads each distinct section range once and at most the file length
///   in total.
/// - Imports are the undefined external symbols of `LC_SYMTAB`, deduplicated, each at
///   most [`MAX_IMPORT_NAME_LEN`] bytes, at most [`MAX_IMPORTS`] of them stored (plus
///   those [`suspicious_import`] matches). In total at most `file length / 12` symbol
///   records and the file length of string table are read.
/// - A fat binary is read architecture by architecture (at most [`MAX_FAT_ARCHES`]),
///   each against its own slice; imports and sections of all of them are reported.
///
/// When any limit cuts the parse short, or part of the file cannot be read, the result
/// has `truncated` set. It is never reported as complete.
///
/// goblin indexes untrusted offsets in places without a bounds check. Its `imports()`
/// panics in `mach/imports.rs` (goblin 0.9.3 and 0.10.7) and allocates with counts taken
/// from the file, so this parser does not call it, and its symbol iterator reads each
/// name to the next NUL anywhere in the file, so imports are read here instead. Any
/// other goblin panic is turned into an error here so a malformed file cannot take the
/// scanner down. That guard relies on the default `panic = "unwind"`, which every
/// workspace profile uses today; a profile with `panic = "abort"` would defeat it (the
/// planned scan worker process, P010 B2, is the stronger isolation).
pub fn parse_macho(data: &[u8]) -> Result<MachOInfo> {
    parse_bounded(data).map(|(info, _)| info)
}

/// [`parse_macho`], also returning what is left of the budget (for the tests).
fn parse_bounded(data: &[u8]) -> Result<(MachOInfo, Budget)> {
    catch_unwind(|| {
        let mut budget = Budget::new(data.len());
        let info = parse_macho_inner(data, &mut budget)?;
        Ok((info, budget))
    })
    .unwrap_or_else(|_| Err(anyhow!("Mach-O parser panicked on malformed input")))
}

fn parse_macho_inner(data: &[u8], budget: &mut Budget) -> Result<MachOInfo> {
    let magic = data
        .get(..4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_be_bytes)
        .context("failed to parse Mach-O file: shorter than its magic number")?;
    if magic == FAT_MAGIC_64 {
        bail!("failed to parse Mach-O file: fat64 (FAT_MAGIC_64) is not supported");
    }
    let info = if magic == fat::FAT_MAGIC {
        parse_fat(data, budget)?
    } else {
        let arch = parse_arch_guarded(data, budget).context("failed to parse Mach-O file")?;
        arch.into_info()
    };

    if info.truncated {
        warn!(
            sections = info.sections.len(),
            imports = info.imports.len(),
            "Mach-O parse is partial: a safety limit was reached or part of the file is unreadable"
        );
    }
    debug!(
        is_64bit = info.is_64bit,
        cpu_type = %info.cpu_type,
        file_type = %info.file_type,
        sections = info.sections.len(),
        imports = info.imports.len(),
        truncated = info.truncated,
        "parsed Mach-O metadata"
    );
    Ok(info)
}

/// Read every architecture of a fat binary within the limits and merge the results.
///
/// The header fields come from the first architecture that parses. An architecture that
/// fails to parse, an entry outside the file and anything past [`MAX_FAT_ARCHES`] mark
/// the result partial. An archive slice is another format and is not parsed; its bytes,
/// like those of an entry that fails to parse, are measured with the fat remainder.
/// Entries that repeat the same slice are read once.
fn parse_fat(data: &[u8], budget: &mut Budget) -> Result<MachOInfo> {
    let narches = be_u32(data, 4).context("failed to parse Mach-O file: truncated fat header")?;
    let narches = usize::try_from(narches).unwrap_or(usize::MAX);
    let mut truncated = narches > MAX_FAT_ARCHES;
    let mut merged: Option<MachOInfo> = None;
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut seen_slices: HashSet<(u32, u32)> = HashSet::new();
    let mut first_error: Option<anyhow::Error> = None;
    let mut archives = 0usize;
    // File ranges of the entries parsed as Mach-O, for the fat remainder. The bytes of an
    // archive entry, or of an entry that fails to parse, stay in the remainder (audit F-1).
    let mut entry_ranges: Vec<(usize, usize)> = Vec::new();

    for index in 0..narches.min(MAX_FAT_ARCHES) {
        let entry = index
            .checked_mul(fat::SIZEOF_FAT_ARCH)
            .and_then(|o| o.checked_add(fat::SIZEOF_FAT_HEADER));
        let fields = entry.and_then(|e| Some((be_u32(data, e.checked_add(8)?)?, be_u32(data, e.checked_add(12)?)?)));
        let Some((offset, size)) = fields else {
            truncated = true;
            break;
        };
        if !seen_slices.insert((offset, size)) {
            continue;
        }
        let Some(slice) = slice_at(data, offset, size) else {
            truncated = true;
            continue;
        };
        let range = usize::try_from(offset)
            .ok()
            .map(|start| (start, start.saturating_add(slice.len())));
        if slice.starts_with(AR_MAGIC) {
            archives += 1;
            continue;
        }
        if budget.load_commands == 0 {
            truncated = true;
            break;
        }
        match parse_arch_guarded(slice, budget) {
            Ok(arch) => {
                entry_ranges.extend(range);
                let target = merged.get_or_insert_with(|| MachOInfo {
                    is_64bit: arch.is_64bit,
                    cpu_type: arch.cpu_type.clone(),
                    file_type: arch.file_type.clone(),
                    sections: Vec::new(),
                    imports: Vec::new(),
                    truncated: false,
                    entropy_skipped: Vec::new(),
                    slices: Vec::new(),
                    unmapped: Vec::new(),
                });
                target.truncated |= arch.truncated;
                let base = target.sections.len();
                target
                    .entropy_skipped
                    .extend(arch.entropy_skipped.iter().map(|i| base + i));
                let mut slice = arch.slice;
                slice.first_section = base;
                for extent in &mut slice.extents {
                    extent.section = extent.section.map(|i| base + i);
                }
                target.slices.push(slice);
                target.sections.extend(arch.sections);
                for name in arch.imports {
                    if seen_names.insert(name.clone()) {
                        target.imports.push(name);
                    }
                }
            }
            Err(e) => {
                truncated = true;
                first_error.get_or_insert(e);
            }
        }
    }

    match merged {
        Some(mut info) => {
            let (unmapped, cut_short) = fat_remainder(data, &entry_ranges, budget);
            info.unmapped = unmapped;
            info.truncated |= truncated | cut_short;
            Ok(info)
        }
        None => match first_error {
            Some(e) => Err(e.context("failed to parse fat binary entry")),
            None if archives > 0 => bail!("fat binary contains an archive, not a Mach-O"),
            None => bail!("empty fat binary"),
        },
    }
}

/// What one architecture yields.
struct ArchInfo {
    is_64bit: bool,
    cpu_type: String,
    file_type: String,
    sections: Vec<SectionInfo>,
    imports: Vec<String>,
    truncated: bool,
    entropy_skipped: Vec<usize>,
    /// This architecture as one slice, with `first_section` 0.
    slice: MachOSlice,
}

impl ArchInfo {
    fn into_info(self) -> MachOInfo {
        MachOInfo {
            is_64bit: self.is_64bit,
            cpu_type: self.cpu_type,
            file_type: self.file_type,
            sections: self.sections,
            imports: self.imports,
            truncated: self.truncated,
            entropy_skipped: self.entropy_skipped,
            slices: vec![self.slice],
            unmapped: Vec::new(),
        }
    }
}

/// [`parse_arch`] with a panic turned into an error, so one bad architecture of a fat
/// binary does not hide the others. The budget holds only counters, so a panic part way
/// through leaves it consistent (some of it spent).
fn parse_arch_guarded(slice: &[u8], budget: &mut Budget) -> Result<ArchInfo> {
    catch_unwind(AssertUnwindSafe(|| parse_arch(slice, budget)))
        .unwrap_or_else(|_| Err(anyhow!("Mach-O parser panicked on malformed input")))
}

/// Parse one Mach-O image. `slice` is the whole image: offsets in it are relative to it.
fn parse_arch(slice: &[u8], budget: &mut Budget) -> Result<ArchInfo> {
    use goblin::mach::{MachO, cputype};

    let plan = plan_load_commands(slice, budget.load_commands)?;
    budget.load_commands = budget.load_commands.saturating_sub(plan.ncmds);
    let mut truncated = plan.truncated;

    // When the command count was capped, goblin gets a copy whose header names only the
    // commands that were checked. An `LC_MAIN` whose entry point goblin would compute with
    // integer overflow is hidden from it in the copy (its id becomes `NEUTRAL_COMMAND`);
    // this does not rely on `catch_unwind`, because a release build wraps instead of
    // panicking.
    let image: Cow<'_, [u8]> = if plan.capped || !plan.unmappable_entries.is_empty() {
        let mut copy = slice.to_vec();
        if plan.capped {
            plan.layout
                .put_u32(&mut copy, 16, u32::try_from(plan.ncmds)?)
                .context("header too short")?;
            plan.layout
                .put_u32(&mut copy, 20, u32::try_from(plan.sizeofcmds)?)
                .context("header too short")?;
        }
        for &command in &plan.unmappable_entries {
            plan.layout
                .put_u32(&mut copy, command, NEUTRAL_COMMAND)
                .context("load command outside the file")?;
        }
        Cow::Owned(copy)
    } else {
        Cow::Borrowed(slice)
    };

    let macho = MachO::parse(&image, 0).context("goblin rejected the Mach-O image")?;

    let cpu_type = match macho.header.cputype() {
        cputype::CPU_TYPE_X86 => "x86",
        cputype::CPU_TYPE_X86_64 => "x86_64",
        cputype::CPU_TYPE_ARM => "arm",
        cputype::CPU_TYPE_ARM64 => "arm64",
        cputype::CPU_TYPE_POWERPC => "powerpc",
        cputype::CPU_TYPE_POWERPC64 => "powerpc64",
        _ => "unknown",
    }
    .to_string();

    let file_type = match macho.header.filetype {
        header::MH_OBJECT => "object",
        header::MH_EXECUTE => "execute",
        header::MH_DYLIB => "dylib",
        header::MH_BUNDLE => "bundle",
        header::MH_DYLINKER => "dylinker",
        header::MH_CORE => "core",
        header::MH_PRELOAD => "preload",
        _ => "unknown",
    }
    .to_string();

    // goblin keeps one segment per LC_SEGMENT / LC_SEGMENT_64, in command order, the same
    // commands the plan walked.
    if macho.segments.len() != plan.section_limits.len() {
        truncated = true;
    }
    let mut sections = Vec::new();
    let mut entropy_skipped = Vec::new();
    let mut entropy_memo: HashMap<(u32, u64), f64> = HashMap::new();
    // File ranges of the sections that have bytes, by index into `sections` (MS-8).
    let mut section_ranges: Vec<Interval> = Vec::new();
    'segments: for (segment, &limit) in macho.segments.iter().zip(&plan.section_limits) {
        for item in segment.into_iter().take(limit) {
            if budget.sections == 0 {
                truncated = true;
                break 'segments;
            }
            budget.sections -= 1;
            let Ok((section, section_data)) = item else {
                truncated = true;
                break;
            };
            let entropy = match entropy_memo.get(&(section.offset, section.size)) {
                // Zero-fill sections and ranges outside the image have no bytes.
                _ if section_data.is_empty() => 0.0,
                Some(&e) => e,
                None if section_data.len() <= budget.entropy_bytes => {
                    budget.entropy_bytes -= section_data.len();
                    let e = shannon_entropy(section_data);
                    entropy_memo.insert((section.offset, section.size), e);
                    e
                }
                None => {
                    truncated = true;
                    entropy_skipped.push(sections.len());
                    0.0
                }
            };
            // goblin hands out a section's bytes only when all of
            // `[offset, offset + size)` lies inside the image, and none for zero fill.
            if !section_data.is_empty()
                && let Ok(start) = usize::try_from(section.offset)
            {
                section_ranges.push(Interval {
                    start,
                    end: start.saturating_add(section_data.len()),
                    owner: Owner::Section(sections.len()),
                });
            }
            sections.push(SectionInfo {
                name: format!("{},{}", fixed_name(&section.segname), fixed_name(&section.sectname)),
                virtual_size: section.size,
                raw_size: section.size,
                entropy,
                characteristics: section.flags,
            });
        }
    }

    // Imports (symbols from external dylibs): the undefined external symbols of the
    // symbol table. goblin's `imports()` is not used: its bind-opcode interpreter grows
    // its result with counts taken from the file (a 217-byte input requested about
    // 2.5 GB) and indexes segments without a bounds check.
    let mut imports = Vec::new();
    let mut seen_names = HashSet::new();
    for symtab in &plan.symtabs {
        truncated |= read_imports(&image, plan.layout, symtab, budget, &mut seen_names, &mut imports);
    }

    let segments: Vec<(String, u64, u64)> = macho
        .segments
        .iter()
        .map(|segment| {
            (
                fixed_name(&segment.segname).to_string(),
                segment.fileoff,
                segment.filesize,
            )
        })
        .collect();
    let (extents, cut_short) = slice_extents(&image, &sections, section_ranges, &segments, budget);
    truncated |= cut_short;

    let slice = MachOSlice {
        cpu_type: cpu_type.clone(),
        file_type: file_type.clone(),
        first_section: 0,
        section_count: sections.len(),
        segment_count: plan.facts.segment_count,
        dylib_count: plan.facts.dylib_count,
        has_thread_command: plan.facts.has_thread_command,
        has_wx_segment: plan.facts.has_wx_segment,
        extents,
    };
    Ok(ArchInfo {
        is_64bit: macho.is_64,
        cpu_type,
        file_type,
        sections,
        imports,
        truncated,
        entropy_skipped,
        slice,
    })
}

/// What an interval of a slice image belongs to.
#[derive(Debug, Clone, Copy)]
enum Owner {
    /// Index into the slice's sections.
    Section(usize),
    /// Index into the slice's segments.
    Segment(usize),
}

/// A half-open byte range `[start, end)` of a slice image.
#[derive(Debug, Clone, Copy)]
struct Interval {
    start: usize,
    end: usize,
    owner: Owner,
}

/// Take `bytes` from the extent budget; `false` when it does not hold them.
const fn charge_extent_bytes(budget: &mut Budget, bytes: usize) -> bool {
    if bytes > budget.extent_bytes {
        return false;
    }
    budget.extent_bytes -= bytes;
    true
}

/// The lengths of the leading and the trailing run of zero bytes of `data`; for an
/// all-zero `data` the leading run is all of it.
fn zero_edges(data: &[u8]) -> (usize, usize) {
    let lead = data.iter().take_while(|&&b| b == 0).count();
    let trail = data
        .get(lead..)
        .map_or(0, |rest| rest.iter().rev().take_while(|&&b| b == 0).count());
    (lead, trail)
}

/// Push the extents of one run of unowned bytes: the run without its zero edges, then
/// the zero edges as one extent with entropy 0.0.
fn push_run_extents(extents: &mut Vec<MachOExtent>, name: &str, data: &[u8]) {
    let (lead, trail) = zero_edges(data);
    let body = data.get(lead..data.len().saturating_sub(trail)).unwrap_or(&[]);
    if !body.is_empty() {
        extents.push(MachOExtent {
            name: name.to_string(),
            section: None,
            bytes: body.len() as u64,
            entropy: shannon_entropy(body),
        });
    }
    let zeros = data.len() - body.len();
    if zeros > 0 {
        extents.push(MachOExtent {
            name: name.to_string(),
            section: None,
            bytes: zeros as u64,
            entropy: 0.0,
        });
    }
}

/// Cut one slice image into extents that measure each byte once (MS-8).
///
/// The intervals are the sections that have bytes (`section_ranges`, in parse order) and
/// the segments' file ranges, clamped to the image. The cut points are 0, the image
/// length and every interval end; each atom between two cut points belongs to the
/// covering section with the lowest index, or, when no section covers it, to a run in
/// the covering segment with the lowest index (or outside every segment). A sweep over
/// min-heaps makes it O(n log n) in the number of intervals. Each extent's bytes are
/// charged to `budget.extent_bytes` before its histogram pass; when the budget runs out
/// the remaining extents are not emitted and the second value is `true`.
fn slice_extents(
    image: &[u8],
    sections: &[SectionInfo],
    section_ranges: Vec<Interval>,
    segments: &[(String, u64, u64)],
    budget: &mut Budget,
) -> (Vec<MachOExtent>, bool) {
    let len = image.len();
    let mut intervals = section_ranges;
    for (index, &(_, fileoff, filesize)) in segments.iter().enumerate() {
        let Ok(start) = usize::try_from(fileoff) else {
            continue;
        };
        if filesize == 0 || start >= len {
            continue;
        }
        let end = usize::try_from(filesize).map_or(len, |size| start.saturating_add(size).min(len));
        intervals.push(Interval {
            start,
            end,
            owner: Owner::Segment(index),
        });
    }
    for interval in &mut intervals {
        interval.end = interval.end.min(len);
    }
    intervals.retain(|interval| interval.start < interval.end);

    let mut cuts: Vec<usize> = Vec::with_capacity(2 * intervals.len() + 2);
    cuts.extend([0, len]);
    for interval in &intervals {
        cuts.extend([interval.start, interval.end]);
    }
    cuts.sort_unstable();
    cuts.dedup();
    intervals.sort_unstable_by_key(|interval| interval.start);

    // (rank, end, index): the lowest rank owns the atom.
    let mut active_sections: BinaryHeap<Reverse<(usize, usize, usize)>> = BinaryHeap::new();
    let mut active_segments: BinaryHeap<Reverse<(usize, usize)>> = BinaryHeap::new();
    let mut owned: BTreeMap<usize, Vec<(usize, usize)>> = BTreeMap::new();
    let mut runs: Vec<(Option<usize>, usize, usize)> = Vec::new();
    let mut next = 0;
    for pair in cuts.windows(2) {
        let &[start, end] = pair else {
            continue;
        };
        while let Some(interval) = intervals.get(next).filter(|interval| interval.start <= start) {
            match interval.owner {
                Owner::Section(index) => {
                    let rank = index;
                    active_sections.push(Reverse((rank, interval.end, index)));
                }
                Owner::Segment(index) => active_segments.push(Reverse((index, interval.end))),
            }
            next += 1;
        }
        while active_sections.peek().is_some_and(|Reverse((_, e, _))| *e <= start) {
            active_sections.pop();
        }
        while active_segments.peek().is_some_and(|Reverse((_, e))| *e <= start) {
            active_segments.pop();
        }
        let owners: Vec<usize> = active_sections
            .peek()
            .map(|Reverse((_, _, index))| *index)
            .into_iter()
            .collect();
        if owners.is_empty() {
            let segment = active_segments.peek().map(|Reverse((index, _))| *index);
            match runs.last_mut() {
                Some((run_segment, _, run_end)) if *run_segment == segment && *run_end == start => *run_end = end,
                _ => runs.push((segment, start, end)),
            }
        } else {
            for index in owners {
                owned.entry(index).or_default().push((start, end));
            }
        }
    }

    let mut extents = Vec::new();
    let mut freq = [0u64; 256];
    for (index, ranges) in owned {
        let bytes: usize = ranges.iter().map(|(s, e)| e - s).sum();
        if !charge_extent_bytes(budget, bytes) {
            return (extents, true);
        }
        freq.fill(0);
        for (s, e) in ranges {
            add_to_histogram(&mut freq, image.get(s..e).unwrap_or(&[]));
        }
        extents.push(MachOExtent {
            name: sections
                .get(index)
                .map_or_else(String::new, |section| section.name.clone()),
            section: Some(index),
            bytes: bytes as u64,
            entropy: histogram_entropy(&freq, bytes),
        });
    }
    for (segment, start, end) in runs {
        if !charge_extent_bytes(budget, end - start) {
            return (extents, true);
        }
        let name = segment.and_then(|index| segments.get(index)).map_or_else(
            || "(no segment)".to_string(),
            |(segname, _, _)| format!("{segname},(no section)"),
        );
        push_run_extents(&mut extents, &name, image.get(start..end).unwrap_or(&[]));
    }
    (extents, false)
}

/// The bytes of a fat file outside every entry parsed as Mach-O (`entry_ranges`), as
/// runs with their zero edges split off (MS-8, fat remainder). The second value is `true`
/// when the extent budget ran out.
fn fat_remainder(data: &[u8], entry_ranges: &[(usize, usize)], budget: &mut Budget) -> (Vec<MachOExtent>, bool) {
    let mut ranges: Vec<(usize, usize)> = entry_ranges.to_vec();
    ranges.sort_unstable();
    let mut gaps: Vec<(usize, usize)> = Vec::new();
    let mut covered = 0usize;
    for (start, end) in ranges {
        if start > covered {
            gaps.push((covered, start));
        }
        covered = covered.max(end);
    }
    if covered < data.len() {
        gaps.push((covered, data.len()));
    }
    let mut extents = Vec::new();
    for (start, end) in gaps {
        if !charge_extent_bytes(budget, end - start) {
            return (extents, true);
        }
        push_run_extents(&mut extents, "(fat remainder)", data.get(start..end).unwrap_or(&[]));
    }
    (extents, false)
}

/// A 16-byte, NUL-padded name field as text.
fn fixed_name(field: &[u8; 16]) -> &str {
    std::str::from_utf8(field).unwrap_or("").trim_end_matches('\0')
}

/// Word size and byte order of one Mach-O image.
#[derive(Debug, Clone, Copy)]
struct Layout {
    little_endian: bool,
    is_64: bool,
}

impl Layout {
    const fn from_magic(magic_le: u32) -> Option<Self> {
        let (little_endian, is_64) = match magic_le {
            header::MH_MAGIC => (true, false),
            header::MH_MAGIC_64 => (true, true),
            header::MH_CIGAM => (false, false),
            header::MH_CIGAM_64 => (false, true),
            _ => return None,
        };
        Some(Self { little_endian, is_64 })
    }

    const fn header_size(self) -> usize {
        if self.is_64 {
            header::SIZEOF_HEADER_64
        } else {
            header::SIZEOF_HEADER_32
        }
    }

    const fn segment_command(self) -> u32 {
        if self.is_64 { lc::LC_SEGMENT_64 } else { lc::LC_SEGMENT }
    }

    const fn segment_command_size(self) -> usize {
        if self.is_64 {
            lc::SIZEOF_SEGMENT_COMMAND_64
        } else {
            lc::SIZEOF_SEGMENT_COMMAND_32
        }
    }

    /// Offset of `nsects` inside a segment command.
    const fn nsects_offset(self) -> usize {
        if self.is_64 { 64 } else { 48 }
    }

    const fn section_size(self) -> usize {
        if self.is_64 {
            lc::SIZEOF_SECTION_64
        } else {
            lc::SIZEOF_SECTION_32
        }
    }

    const fn nlist_size(self) -> usize {
        if self.is_64 {
            symbols::SIZEOF_NLIST_64
        } else {
            symbols::SIZEOF_NLIST_32
        }
    }

    fn u32_at(self, data: &[u8], offset: usize) -> Option<u32> {
        let bytes = <[u8; 4]>::try_from(data.get(offset..offset.checked_add(4)?)?).ok()?;
        Some(if self.little_endian {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        })
    }

    fn u64_at(self, data: &[u8], offset: usize) -> Option<u64> {
        let bytes = <[u8; 8]>::try_from(data.get(offset..offset.checked_add(8)?)?).ok()?;
        Some(if self.little_endian {
            u64::from_le_bytes(bytes)
        } else {
            u64::from_be_bytes(bytes)
        })
    }

    fn put_u32(self, data: &mut [u8], offset: usize, value: u32) -> Option<()> {
        let bytes = if self.little_endian {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        };
        data.get_mut(offset..offset.checked_add(4)?)?.copy_from_slice(&bytes);
        Some(())
    }
}

/// The fields of an `LC_SYMTAB` command.
#[derive(Debug, Clone, Copy)]
struct Symtab {
    symoff: u32,
    nsyms: u32,
    stroff: u32,
    strsize: u32,
}

/// The result of walking the load commands of one image.
#[derive(Debug)]
struct CommandPlan {
    layout: Layout,
    /// Commands to hand to goblin.
    ncmds: usize,
    /// Bytes those commands take.
    sizeofcmds: usize,
    /// `ncmds` is lower than the header's count.
    capped: bool,
    /// Sections to read from each segment command, in command order.
    section_limits: Vec<usize>,
    symtabs: Vec<Symtab>,
    /// Offsets of the `LC_MAIN` commands goblin must not see: their entry point cannot be
    /// mapped without overflow (see [`EntryPointCheck`]).
    unmappable_entries: Vec<usize>,
    /// Load-command facts of the commands walked.
    facts: CommandFacts,
    truncated: bool,
}

/// A load command id no Mach-O command uses. goblin parses a command of this id as
/// unimplemented and reads nothing past its header.
const NEUTRAL_COMMAND: u32 = 0;

/// The load-command fields goblin maps an `LC_MAIN` entry point from, read as goblin
/// reads them.
///
/// goblin 0.9.3 (`mach/mod.rs`, `MachO::parse`) maps the `entryoff` of the first
/// `LC_MAIN` through the first `__TEXT` segment as `vmaddr - fileoff + entryoff`, in
/// unchecked `u64` arithmetic. A file with `vmaddr < fileoff`, or a sum past `u64::MAX`,
/// panics there in a debug build and wraps silently in a release build. No loader maps
/// such an image, so goblin gets it without its `LC_MAIN` commands and the parse is
/// marked partial.
#[derive(Debug, Default)]
struct EntryPointCheck {
    /// Offsets of every `LC_MAIN` command walked.
    main_commands: Vec<usize>,
    /// `entryoff` of the first `LC_MAIN`.
    entryoff: Option<u64>,
    /// A segment named `__TEXT` was walked.
    text_seen: bool,
    /// `vmaddr` and `fileoff` of the first `__TEXT` segment.
    text: Option<(u64, u64)>,
}

impl EntryPointCheck {
    /// Note the command of type `cmd` at `offset` of `slice`.
    fn observe(&mut self, layout: Layout, slice: &[u8], cmd: u32, offset: usize) {
        let field = |at: usize| offset.saturating_add(at);
        if cmd == lc::LC_MAIN {
            if self.main_commands.is_empty() {
                self.entryoff = layout.u64_at(slice, field(8));
            }
            self.main_commands.push(offset);
            return;
        }
        let is_segment = cmd == lc::LC_SEGMENT || cmd == lc::LC_SEGMENT_64;
        if !is_segment || self.text_seen || slice.get(field(8)..field(15)) != Some(b"__TEXT\0") {
            return;
        }
        self.text_seen = true;
        self.text = if cmd == lc::LC_SEGMENT_64 {
            layout.u64_at(slice, field(24)).zip(layout.u64_at(slice, field(40)))
        } else {
            layout
                .u32_at(slice, field(24))
                .zip(layout.u32_at(slice, field(32)))
                .map(|(vmaddr, fileoff)| (u64::from(vmaddr), u64::from(fileoff)))
        };
    }

    /// The `LC_MAIN` commands to hide from goblin: all of them when the entry point
    /// cannot be mapped without overflow, none otherwise.
    fn unmappable(self) -> Vec<usize> {
        let (Some(entryoff), Some((vmaddr, fileoff))) = (self.entryoff, self.text) else {
            return Vec::new();
        };
        let maps = vmaddr
            .checked_sub(fileoff)
            .and_then(|base| base.checked_add(entryoff))
            .is_some();
        if maps { Vec::new() } else { self.main_commands }
    }
}

/// Load-command facts a heuristic reads, counted over the commands walked (commands past
/// the cap are not counted; the parse is then partial anyway).
#[derive(Debug, Default)]
struct CommandFacts {
    segment_count: usize,
    dylib_count: usize,
    has_thread_command: bool,
    has_wx_segment: bool,
}

/// `VM_PROT_WRITE | VM_PROT_EXECUTE`.
const VM_PROT_WRITE_EXECUTE: u32 = 0x2 | 0x4;

/// Offset of `initprot` in a segment command of type `cmd`.
const fn initprot_offset(cmd: u32) -> usize {
    if cmd == lc::LC_SEGMENT_64 { 60 } else { 44 }
}

/// Walk the load commands of one image with checked arithmetic, before goblin parses
/// it. goblin 0.9.3 accepts `cmdsize = 0` and then re-reads the same command `ncmds`
/// times, each time with all its sections; it reads dylib and rpath names to the next
/// NUL anywhere in the file; and it keeps about 430 bytes per command. This walk rejects
/// what would make those costs depend on anything but the file length, and caps the
/// number of commands goblin is given at `max_commands`.
fn plan_load_commands(slice: &[u8], max_commands: usize) -> Result<CommandPlan> {
    let magic = slice
        .get(..4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_le_bytes)
        .context("shorter than a Mach-O magic number")?;
    let layout = Layout::from_magic(magic).with_context(|| format!("bad Mach-O magic {magic:#010x}"))?;
    let ncmds = layout.u32_at(slice, 16).context("truncated Mach-O header")?;
    let sizeofcmds = layout.u32_at(slice, 20).context("truncated Mach-O header")?;
    let ncmds = usize::try_from(ncmds)?;
    let sizeofcmds = usize::try_from(sizeofcmds)?;

    let start = layout.header_size();
    let end = start
        .checked_add(sizeofcmds)
        .filter(|&end| end <= slice.len())
        .context("load commands run past the end of the file")?;
    ensure!(
        ncmds <= sizeofcmds / 8,
        "{ncmds} load commands cannot fit in {sizeofcmds} bytes"
    );

    let take = ncmds.min(max_commands);
    let mut plan = CommandPlan {
        layout,
        ncmds: take,
        sizeofcmds: 0,
        capped: take < ncmds,
        section_limits: Vec::new(),
        symtabs: Vec::new(),
        unmappable_entries: Vec::new(),
        facts: CommandFacts::default(),
        truncated: take < ncmds,
    };
    let mut entry = EntryPointCheck::default();
    let mut offset = start;
    for index in 0..take {
        let cmd = layout.u32_at(slice, offset).filter(|_| offset.saturating_add(8) <= end);
        let cmdsize = layout
            .u32_at(slice, offset.saturating_add(4))
            .filter(|_| offset.saturating_add(8) <= end);
        let (Some(cmd), Some(cmdsize)) = (cmd, cmdsize) else {
            bail!("load command {index} runs past sizeofcmds");
        };
        let cmdsize = usize::try_from(cmdsize)?;
        ensure!(cmdsize >= 8, "load command {index} has cmdsize {cmdsize}, below 8");
        ensure!(
            cmdsize % 4 == 0,
            "load command {index} has cmdsize {cmdsize}, not a multiple of 4"
        );
        let cmd_end = offset
            .checked_add(cmdsize)
            .filter(|&e| e <= end)
            .with_context(|| format!("load command {index} runs past sizeofcmds"))?;
        let body = slice.get(offset..cmd_end).context("load command outside the file")?;

        match cmd {
            lc::LC_SEGMENT | lc::LC_SEGMENT_64 => {
                plan.facts.segment_count += 1;
                let initprot = layout.u32_at(body, initprot_offset(cmd)).unwrap_or(0);
                plan.facts.has_wx_segment |= initprot & VM_PROT_WRITE_EXECUTE == VM_PROT_WRITE_EXECUTE;
            }
            lc::LC_LOAD_DYLIB
            | lc::LC_LOAD_WEAK_DYLIB
            | lc::LC_REEXPORT_DYLIB
            | lc::LC_LAZY_LOAD_DYLIB
            | lc::LC_LOAD_UPWARD_DYLIB => plan.facts.dylib_count += 1,
            lc::LC_THREAD | lc::LC_UNIXTHREAD => plan.facts.has_thread_command = true,
            _ => {}
        }
        entry.observe(layout, slice, cmd, offset);

        match cmd {
            lc::LC_SEGMENT | lc::LC_SEGMENT_64 if cmd != layout.segment_command() => {
                // A segment command of the other word size: goblin keeps a segment for
                // it but would read its sections with this image's layout. None are read.
                plan.section_limits.push(0);
                plan.truncated = true;
            }
            lc::LC_SEGMENT | lc::LC_SEGMENT_64 => {
                let fixed = layout.segment_command_size();
                ensure!(
                    cmdsize >= fixed,
                    "segment command {index} is shorter than {fixed} bytes"
                );
                let nsects = layout
                    .u32_at(body, layout.nsects_offset())
                    .context("short segment command")?;
                let nsects = usize::try_from(nsects)?;
                let fits = (cmdsize - fixed) / layout.section_size();
                let limit = nsects.min(fits).min(MAX_SECTIONS_PER_SEGMENT);
                if limit < nsects {
                    plan.truncated = true;
                }
                plan.section_limits.push(limit);
            }
            lc::LC_SYMTAB => {
                let field = |at: usize| layout.u32_at(body, at).context("short LC_SYMTAB command");
                plan.symtabs.push(Symtab {
                    symoff: field(8)?,
                    nsyms: field(12)?,
                    stroff: field(16)?,
                    strsize: field(20)?,
                });
            }
            lc::LC_LOAD_DYLIB
            | lc::LC_ID_DYLIB
            | lc::LC_LOAD_WEAK_DYLIB
            | lc::LC_REEXPORT_DYLIB
            | lc::LC_LAZY_LOAD_DYLIB
            | lc::LC_LOAD_UPWARD_DYLIB
            | lc::LC_RPATH => {
                // goblin reads the name at `offset + name_offset` up to the next NUL.
                let name_offset = layout.u32_at(body, 8).context("short dylib or rpath command")?;
                let terminated = usize::try_from(name_offset)
                    .ok()
                    .and_then(|at| body.get(at..))
                    .is_some_and(|name| name.contains(&0));
                ensure!(
                    terminated,
                    "load command {index} has a name that is not NUL-terminated inside it"
                );
            }
            _ => {}
        }
        offset = cmd_end;
    }
    plan.sizeofcmds = offset - start;
    plan.unmappable_entries = entry.unmappable();
    plan.truncated |= !plan.unmappable_entries.is_empty();
    Ok(plan)
}

/// Append the undefined external symbols of one `LC_SYMTAB` to `imports`. Returns
/// `true` when the walk was cut short or a record or name could not be read in full.
fn read_imports(
    image: &[u8],
    layout: Layout,
    symtab: &Symtab,
    budget: &mut Budget,
    seen_names: &mut HashSet<String>,
    imports: &mut Vec<String>,
) -> bool {
    let mut truncated = false;
    let nsyms = usize::try_from(symtab.nsyms).unwrap_or(usize::MAX);
    let symoff = usize::try_from(symtab.symoff).unwrap_or(usize::MAX);
    let records = image.get(symoff..).unwrap_or(&[]);
    let available = records.len() / layout.nlist_size();
    if available < nsyms {
        truncated = true;
    }

    let stroff = usize::try_from(symtab.stroff).unwrap_or(usize::MAX);
    let strsize = usize::try_from(symtab.strsize).unwrap_or(usize::MAX);
    let rest = image.get(stroff..).unwrap_or(&[]);
    if rest.len() < strsize {
        truncated = true;
    }
    let strtab = rest.get(..strsize).unwrap_or(rest);

    let mut seen_offsets: HashSet<u32> = HashSet::new();
    for record in records.chunks_exact(layout.nlist_size()).take(nsyms) {
        if budget.symbol_records == 0 {
            return true;
        }
        budget.symbol_records -= 1;
        let Some(strx) = layout.u32_at(record, 0) else {
            truncated = true;
            break;
        };
        let (Some(&n_type), Some(&n_sect)) = (record.get(4), record.get(5)) else {
            truncated = true;
            break;
        };
        let undefined = n_sect == symbols::NO_SECT && n_type & symbols::N_TYPE == symbols::N_UNDF;
        let external = n_type & symbols::N_EXT != 0;
        if !undefined || !external || !seen_offsets.insert(strx) {
            continue;
        }
        let Some(tail) = usize::try_from(strx).ok().and_then(|at| strtab.get(at..)) else {
            truncated = true;
            continue;
        };
        let window = tail.get(..=MAX_IMPORT_NAME_LEN).unwrap_or(tail);
        let nul = window.iter().position(|&b| b == 0);
        if nul.is_none() && window.len() <= MAX_IMPORT_NAME_LEN {
            // Not NUL-terminated before the end of the string table. A name that is only
            // longer than the cap is cut below without marking the parse partial.
            truncated = true;
        }
        let name_len = nul.unwrap_or_else(|| window.len().min(MAX_IMPORT_NAME_LEN));
        let cost = nul.map_or(window.len(), |n| n + 1);
        let name = window.get(..name_len).unwrap_or(window);
        if cost > budget.name_bytes {
            return true;
        }
        budget.name_bytes -= cost;
        if name.is_empty() {
            continue;
        }
        let name = String::from_utf8_lossy(name).into_owned();
        if budget.imports == 0 {
            // Storage cap reached: keep reading, store only what the heuristic looks for.
            truncated = true;
            if suspicious_import(&name).is_some() && seen_names.insert(name.clone()) {
                imports.push(name);
            }
        } else if seen_names.insert(name.clone()) {
            imports.push(name);
            budget.imports -= 1;
        }
    }
    truncated
}

/// Big-endian `u32` at `offset` (fat headers are always big-endian).
fn be_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = <[u8; 4]>::try_from(data.get(offset..offset.checked_add(4)?)?).ok()?;
    Some(u32::from_be_bytes(bytes))
}

/// `data[offset..offset + size]`, or `None` when it is not inside `data`.
fn slice_at(data: &[u8], offset: u32, size: u32) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(size).ok()?)?;
    data.get(start..end)
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::doc_markdown,
    clippy::unreadable_literal,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;

    /// [`super::parse_macho`], checking the MS-8 extent invariants (X1) on every
    /// successful parse. Every fixture below goes through it.
    fn parse_macho(data: &[u8]) -> Result<MachOInfo> {
        let result = super::parse_macho(data);
        if let Ok(info) = &result {
            assert_extents(info, data);
        }
        result
    }

    /// [`super::parse_bounded`], checking the MS-8 extent invariants (X1).
    fn parse_bounded(data: &[u8]) -> Result<(MachOInfo, Budget)> {
        let result = super::parse_bounded(data);
        if let Ok((info, _)) = &result {
            assert_extents(info, data);
        }
        result
    }

    /// The distinct in-file fat entries of `data` whose slice starts with a Mach-O magic,
    /// as `(offset, size)` in table order; `None` for a thin file.
    fn macho_entries(data: &[u8]) -> Option<Vec<(usize, usize)>> {
        if be_u32(data, 0) != Some(fat::FAT_MAGIC) {
            return None;
        }
        let narches = be_u32(data, 4).map_or(0, |n| n as usize).min(MAX_FAT_ARCHES);
        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        for index in 0..narches {
            let e = 8 + 20 * index;
            let (Some(offset), Some(size)) = (be_u32(data, e + 8), be_u32(data, e + 12)) else {
                break;
            };
            if !seen.insert((offset, size)) {
                continue;
            }
            if let Some(slice) = slice_at(data, offset, size)
                && slice.len() >= 4
                && Layout::from_magic(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])).is_some()
            {
                entries.push((offset as usize, size as usize));
            }
        }
        Some(entries)
    }

    /// X1: extents partition each slice. A section extent points at a section of its own
    /// slice and carries its name; the extents of a slice add up to its length, and with
    /// the fat remainder to the file length, unless the parse is partial.
    fn assert_extents(info: &MachOInfo, data: &[u8]) {
        let mut total = 0u64;
        for (i, slice) in info.slices.iter().enumerate() {
            for extent in &slice.extents {
                if let Some(index) = extent.section {
                    assert!(
                        (slice.first_section..slice.first_section + slice.section_count).contains(&index),
                        "slice {i}: extent {extent:?} outside the slice's sections"
                    );
                    assert_eq!(extent.name, info.sections[index].name, "slice {i}");
                }
                assert!(extent.bytes > 0, "slice {i}: empty extent {extent:?}");
                assert!((0.0..=8.0).contains(&extent.entropy), "slice {i}: {extent:?}");
            }
            total += slice.extents.iter().map(|e| e.bytes).sum::<u64>();
        }
        total += info.unmapped.iter().map(|e| e.bytes).sum::<u64>();
        assert!(
            total <= data.len() as u64 || info.truncated,
            "{total} extent bytes for {}",
            data.len()
        );
        match macho_entries(data) {
            None => {
                let sum: u64 = info.slices.iter().flat_map(|s| &s.extents).map(|e| e.bytes).sum();
                assert!(
                    sum == data.len() as u64 || info.truncated,
                    "thin: {sum} of {}",
                    data.len()
                );
                assert_eq!(info.unmapped, Vec::<MachOExtent>::new());
            }
            Some(entries) if entries.len() == info.slices.len() => {
                for (slice, (_, size)) in info.slices.iter().zip(&entries) {
                    let sum: u64 = slice.extents.iter().map(|e| e.bytes).sum();
                    assert!(sum == *size as u64 || info.truncated, "slice: {sum} of {size}");
                }
            }
            Some(_) => {}
        }
    }

    /// Build a minimal 64-bit Mach-O (x86_64, `MH_EXECUTE`).
    /// Magic: 0xFEEDFACF, ncmds=0, sizeofcmds=0
    fn make_minimal_macho64() -> Vec<u8> {
        // Mach-O 64-bit header is 32 bytes
        let mut m = vec![0u8; 4096];

        // magic: MH_MAGIC_64 = 0xFEEDFACF
        m[0..4].copy_from_slice(&0xFEEDFACFu32.to_le_bytes());
        // cputype: CPU_TYPE_X86_64 = 0x01000007
        m[4..8].copy_from_slice(&0x01000007u32.to_le_bytes());
        // cpusubtype: CPU_SUBTYPE_ALL = 3
        m[8..12].copy_from_slice(&3u32.to_le_bytes());
        // filetype: MH_EXECUTE = 2
        m[12..16].copy_from_slice(&2u32.to_le_bytes());
        // ncmds: 0
        m[16..20].copy_from_slice(&0u32.to_le_bytes());
        // sizeofcmds: 0
        m[20..24].copy_from_slice(&0u32.to_le_bytes());
        // flags: 0
        m[24..28].copy_from_slice(&0u32.to_le_bytes());
        // reserved (64-bit only): 0
        m[28..32].copy_from_slice(&0u32.to_le_bytes());

        m
    }

    /// Build a minimal 32-bit Mach-O (x86, MH_EXECUTE).
    fn make_minimal_macho32() -> Vec<u8> {
        // Mach-O 32-bit header is 28 bytes
        let mut m = vec![0u8; 4096];

        // magic: MH_MAGIC = 0xFEEDFACE
        m[0..4].copy_from_slice(&0xFEEDFACEu32.to_le_bytes());
        // cputype: CPU_TYPE_X86 = 7
        m[4..8].copy_from_slice(&7u32.to_le_bytes());
        // cpusubtype: CPU_SUBTYPE_ALL = 3
        m[8..12].copy_from_slice(&3u32.to_le_bytes());
        // filetype: MH_EXECUTE = 2
        m[12..16].copy_from_slice(&2u32.to_le_bytes());
        // ncmds: 0
        m[16..20].copy_from_slice(&0u32.to_le_bytes());
        // sizeofcmds: 0
        m[20..24].copy_from_slice(&0u32.to_le_bytes());
        // flags: 0
        m[24..28].copy_from_slice(&0u32.to_le_bytes());

        m
    }

    #[test]
    fn parse_macho_64bit() {
        let data = make_minimal_macho64();
        let info = parse_macho(&data).expect("should parse valid 64-bit Mach-O");
        assert!(info.is_64bit);
        assert_eq!(info.cpu_type, "x86_64");
        assert_eq!(info.file_type, "execute");
    }

    #[test]
    fn parse_macho_32bit() {
        let data = make_minimal_macho32();
        let info = parse_macho(&data).expect("should parse valid 32-bit Mach-O");
        assert!(!info.is_64bit);
        assert_eq!(info.cpu_type, "x86");
        assert_eq!(info.file_type, "execute");
    }

    #[test]
    fn parse_macho_arm64() {
        let mut data = make_minimal_macho64();
        // cputype: CPU_TYPE_ARM64 = 0x0100000C
        data[4..8].copy_from_slice(&0x0100000Cu32.to_le_bytes());
        let info = parse_macho(&data).expect("should parse arm64 Mach-O");
        assert_eq!(info.cpu_type, "arm64");
    }

    #[test]
    fn parse_macho_dylib_type() {
        let mut data = make_minimal_macho64();
        // filetype: MH_DYLIB = 6
        data[12..16].copy_from_slice(&6u32.to_le_bytes());
        let info = parse_macho(&data).expect("should parse dylib Mach-O");
        assert_eq!(info.file_type, "dylib");
    }

    #[test]
    fn parse_macho_empty_input() {
        let result = parse_macho(&[]);
        assert!(result.is_err(), "empty input should return error");
    }

    #[test]
    fn parse_macho_truncated() {
        let data = [0xCF, 0xFA, 0xED, 0xFE]; // just the magic, nothing else
        let result = parse_macho(&data);
        assert!(result.is_err(), "truncated Mach-O should return error");
    }

    #[test]
    fn parse_macho_invalid_magic() {
        let data = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x00];
        let result = parse_macho(&data);
        assert!(result.is_err(), "invalid magic should return error");
    }

    #[test]
    fn parse_macho_no_sections_no_imports() {
        let data = make_minimal_macho64();
        let info = parse_macho(&data).expect("should parse minimal Mach-O");
        assert!(info.sections.is_empty());
        assert_eq!(info.imports, [] as [String; 0]);
    }

    #[test]
    fn parse_macho_object_type() {
        let mut data = make_minimal_macho64();
        // filetype: MH_OBJECT = 1
        data[12..16].copy_from_slice(&1u32.to_le_bytes());
        let info = parse_macho(&data).expect("should parse object Mach-O");
        assert_eq!(info.file_type, "object");
    }

    /// Fuzz reproducer (inert bytes from the `parse_macho` target): a 32-bit
    /// header whose bind opcodes name a segment index that does not exist.
    /// goblin 0.9.3 indexed the segment list without a bounds check and
    /// panicked in `mach/imports.rs` (still present in 0.10.7); imports are now
    /// read from the symbol table, so this input no longer reaches that code.
    #[test]
    fn parse_macho_fuzz_reproducer_does_not_panic() {
        const REPRODUCER: [u8; 126] = [
            0xfe, 0xed, 0xfa, 0xce, 0x5a, 0x59, 0x59, 0xca, 0xca, 0x5c, 0x5c, 0xd4, 0x01, 0x1c, 0x26, 0x2d, 0x00, 0x00,
            0x00, 0x02, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0xab, 0x00, 0x00, 0x00, 0x00, 0x22, 0x00, 0x00, 0x00, 0x0a,
            0x41, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2e, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfe, 0x00,
        ];
        // Either outcome is fine; it must not panic or abort the test process.
        if let Ok(info) = parse_macho(&REPRODUCER) {
            assert_slice_ranges(&info);
        }
    }

    /// Fuzz reproducer (inert bytes from the `parse_macho` target): bind opcodes
    /// with a huge repeat count made goblin's import interpreter request about
    /// 2.5 GB from a 217-byte file. Imports now come from the symbol table, where
    /// the number of records read is bounded by the file length (the bytes of the
    /// names are bounded separately, see the symbol-name tests below). The test
    /// would be killed by the out-of-memory guard of the test machine if the
    /// allocation came back; it also checks the result is small.
    #[test]
    fn parse_macho_bind_opcode_reproducer_stays_bounded() {
        const REPRODUCER: [u8; 217] = [
            0xfe, 0xed, 0xfa, 0xce, 0x5a, 0x59, 0x59, 0xca, 0xca, 0x5c, 0x5c, 0xd4, 0x01, 0x1c, 0x26, 0x2d, 0x00, 0x00,
            0x00, 0x02, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x22, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x20,
            0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0xca, 0xca, 0x5c, 0x5c, 0xd4, 0x01, 0x1c, 0x26, 0x2d, 0x00, 0x00,
            0x00, 0x02, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x22, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0xdc, 0xff, 0x00, 0x2c, 0xff, 0xff, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x66, 0x84, 0x84,
            0x84, 0x84, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb8, 0xb8, 0xb8, 0xb8, 0xb8, 0xb8, 0xb8,
            0xb8, 0xb8, 0xb8, 0xb8, 0xb8, 0xb8, 0xb8, 0xb8, 0x59, 0x59, 0xca, 0xca, 0x5c, 0x5c, 0xd4, 0x01, 0x1c, 0x26,
            0x2d, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0xab, 0x00, 0x00, 0x00, 0x00, 0x22, 0x00,
            0x00, 0x00, 0x0a, 0x41, 0x00, 0x05, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x21, 0x21, 0x21,
            0xe2, 0xec, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x00, 0x41, 0x00, 0x00, 0xcd, 0xfa, 0xfe, 0xed, 0xfa,
            0xce, 0x5a, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x25, 0x00, 0x2e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x78, 0x02, 0xcf,
            0x41,
        ];
        if let Ok(info) = parse_macho(&REPRODUCER) {
            assert!(info.imports.len() <= REPRODUCER.len() / symbols::SIZEOF_NLIST_32);
            assert_slice_ranges(&info);
        }
    }

    // ── Synthetic image builders (inert data) ──

    fn put32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn put_be32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_be_bytes());
    }

    fn put_name(b: &mut [u8], off: usize, name: &str) {
        b[off..off + name.len()].copy_from_slice(name.as_bytes());
    }

    /// Where the builders below place section data, symbols and strings.
    const DATA: usize = 0x1000;

    /// A 64-bit little-endian x86_64 `MH_EXECUTE` image of `len` bytes holding `cmds`.
    fn macho64(cmds: &[Vec<u8>], len: usize) -> Vec<u8> {
        let sizeofcmds: usize = cmds.iter().map(Vec::len).sum();
        let mut b = vec![0u8; len.max(32 + sizeofcmds)];
        put32(&mut b, 0, 0xFEED_FACF);
        put32(&mut b, 4, 0x0100_0007);
        put32(&mut b, 8, 3);
        put32(&mut b, 12, 2);
        put32(&mut b, 16, cmds.len() as u32);
        put32(&mut b, 20, sizeofcmds as u32);
        let mut o = 32;
        for c in cmds {
            b[o..o + c.len()].copy_from_slice(c);
            o += c.len();
        }
        b
    }

    /// An `LC_SEGMENT_64` holding `sections` (name, file offset, size) and declaring
    /// `nsects` of them.
    fn segment64(segname: &str, nsects: u32, sections: &[(&str, u32, u64)]) -> Vec<u8> {
        let mut c = vec![0u8; 72 + 80 * sections.len()];
        let cmdsize = c.len() as u32;
        put32(&mut c, 0, 0x19);
        put32(&mut c, 4, cmdsize);
        put_name(&mut c, 8, segname);
        put32(&mut c, 64, nsects);
        for (i, &(sectname, offset, size)) in sections.iter().enumerate() {
            let s = 72 + 80 * i;
            put_name(&mut c, s, sectname);
            put_name(&mut c, s + 16, segname);
            put64(&mut c, s + 40, size);
            put32(&mut c, s + 48, offset);
        }
        c
    }

    fn symtab_cmd(symoff: usize, nsyms: usize, stroff: usize, strsize: usize) -> Vec<u8> {
        let mut c = vec![0u8; 24];
        put32(&mut c, 0, 2);
        put32(&mut c, 4, 24);
        put32(&mut c, 8, symoff as u32);
        put32(&mut c, 12, nsyms as u32);
        put32(&mut c, 16, stroff as u32);
        put32(&mut c, 20, strsize as u32);
        c
    }

    /// A load command with no meaning to the parser (`LC_UUID`), 24 bytes.
    fn uuid_cmd() -> Vec<u8> {
        let mut c = vec![0u8; 24];
        put32(&mut c, 0, 0x1B);
        put32(&mut c, 4, 24);
        c
    }

    const N_UNDF_EXT: u8 = 0x01;
    const N_SECT_EXT: u8 = 0x0F;
    const N_UNDF_LOCAL: u8 = 0x00;

    /// A 64-bit image whose symbol table (at `DATA`) holds `syms` (name, n_type,
    /// n_sect), followed by `extra` load commands.
    fn image_with_symbols(syms: &[(&str, u8, u8)], extra: &[Vec<u8>]) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut records = Vec::new();
        for &(name, n_type, n_sect) in syms {
            let strx = strtab
                .windows(name.len() + 1)
                .position(|w| &w[..name.len()] == name.as_bytes() && w[name.len()] == 0)
                .unwrap_or_else(|| {
                    let at = strtab.len();
                    strtab.extend_from_slice(name.as_bytes());
                    strtab.push(0);
                    at
                });
            let mut r = [0u8; 16];
            put32(&mut r, 0, strx as u32);
            r[4] = n_type;
            r[5] = n_sect;
            records.extend_from_slice(&r);
        }
        let stroff = DATA + records.len();
        let mut cmds = vec![symtab_cmd(DATA, syms.len(), stroff, strtab.len())];
        cmds.extend_from_slice(extra);
        let mut b = macho64(&cmds, stroff + strtab.len());
        b[DATA..stroff].copy_from_slice(&records);
        b[stroff..].copy_from_slice(&strtab);
        b
    }

    /// The M1 shape from the spot check: a 32-bit image with one `LC_SYMTAB` whose
    /// `k` undefined external records all name the same `l`-byte string.
    fn symtab_amplification(k: usize, l: usize) -> Vec<u8> {
        let symoff = 28 + 24;
        let stroff = symoff + 12 * k;
        let mut b = vec![0u8; stroff + l + 1];
        put32(&mut b, 0, 0xFEED_FACE);
        put32(&mut b, 4, 7);
        put32(&mut b, 8, 3);
        put32(&mut b, 12, 2);
        put32(&mut b, 16, 1);
        put32(&mut b, 20, 24);
        put32(&mut b, 28, 2);
        put32(&mut b, 32, 24);
        put32(&mut b, 36, symoff as u32);
        put32(&mut b, 40, k as u32);
        put32(&mut b, 44, stroff as u32);
        put32(&mut b, 48, (l + 1) as u32);
        for i in 0..k {
            b[symoff + 12 * i + 4] = N_UNDF_EXT;
        }
        b[stroff..stroff + l].fill(b'A');
        b
    }

    /// The M2 shape from the spot check: a 64-bit image whose `len / 8` load commands
    /// are one `LC_SEGMENT_64` with cmdsize 0 whose `nsects` section records fill the
    /// file to EOF, each with size `sect_size` at offset 0.
    fn section_amplification(len: usize, sect_size: u64) -> Vec<u8> {
        let mut b = vec![0u8; len];
        let ncmds = len / 8;
        put32(&mut b, 0, 0xFEED_FACF);
        put32(&mut b, 4, 0x0100_0007);
        put32(&mut b, 8, 3);
        put32(&mut b, 12, 2);
        put32(&mut b, 16, ncmds as u32);
        put32(&mut b, 20, (ncmds * 8) as u32);
        put32(&mut b, 32, 0x19);
        put32(&mut b, 36, 0);
        put32(&mut b, 32 + 64, ((len - 104) / 80) as u32);
        let mut o = 32 + 72;
        while o + 80 <= len {
            put64(&mut b, o + 40, sect_size);
            o += 80;
        }
        b
    }

    /// A fat binary of `len` bytes with one entry per `(offset, image)`.
    fn fat(arches: &[(usize, &[u8])], len: usize) -> Vec<u8> {
        let mut b = vec![0u8; len];
        put_be32(&mut b, 0, 0xCAFE_BABE);
        put_be32(&mut b, 4, arches.len() as u32);
        for (i, &(offset, image)) in arches.iter().enumerate() {
            let e = 8 + 20 * i;
            put_be32(&mut b, e, 0x0100_0007);
            put_be32(&mut b, e + 4, 3);
            put_be32(&mut b, e + 8, offset as u32);
            put_be32(&mut b, e + 12, image.len() as u32);
            put_be32(&mut b, e + 16, 12);
            b[offset..offset + image.len()].copy_from_slice(image);
        }
        b
    }

    fn import_bytes(info: &MachOInfo) -> usize {
        info.imports.iter().map(String::len).sum()
    }

    // ── M3: imports of a well-formed image ──

    /// Undefined external symbols are imports; defined and non-external ones are not,
    /// and a name listed twice is reported once.
    #[test]
    fn parse_macho_reports_undefined_external_symbols_as_imports() {
        let data = image_with_symbols(
            &[
                ("_ptrace", N_UNDF_EXT, 0),
                ("_main", N_SECT_EXT, 1),
                ("_local_undef", N_UNDF_LOCAL, 0),
                ("_dlopen", N_UNDF_EXT, 0),
                ("_ptrace", N_UNDF_EXT, 0),
            ],
            &[],
        );
        let info = parse_macho(&data).expect("well-formed image");
        assert_eq!(info.imports, ["_ptrace", "_dlopen"]);
        assert!(!info.truncated);
    }

    /// Sections of a well-formed segment are reported with the entropy of their bytes.
    #[test]
    fn parse_macho_reports_sections_with_entropy() {
        let mut data = macho64(
            &[segment64(
                "__TEXT",
                2,
                &[("__text", DATA as u32, 256), ("__const", DATA as u32 + 256, 256)],
            )],
            DATA + 512,
        );
        for (i, byte) in data[DATA..DATA + 256].iter_mut().enumerate() {
            *byte = i as u8;
        }
        let info = parse_macho(&data).expect("well-formed image");
        let names: Vec<&str> = info.sections.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["__TEXT,__text", "__TEXT,__const"]);
        assert!((info.sections[0].entropy - 8.0).abs() < 1e-9);
        assert!(info.sections[1].entropy.abs() < 1e-9);
        assert!(!info.truncated);
    }

    // ── M1: import names are bounded in bytes ──

    /// Spot-check M1: many records naming one long string. a7c6d4b copied the string
    /// once per record (2000 x 16 KiB = 32 MiB of names from a 40 KiB file). Names are
    /// now read once per string-table offset and cut at `MAX_IMPORT_NAME_LEN`.
    #[test]
    fn parse_macho_symbol_name_amplification_stays_bounded() {
        let data = symtab_amplification(2000, 16 * 1024);
        let (info, budget) = parse_bounded(&data).expect("structurally valid image");
        assert!(
            import_bytes(&info) <= data.len(),
            "{} import bytes",
            import_bytes(&info)
        );
        assert_eq!(info.imports.len(), 1);
        assert_eq!(info.imports[0].len(), MAX_IMPORT_NAME_LEN);
        assert!(!info.truncated, "cutting an over-long name is not a partial parse");
        assert!(budget.name_bytes <= data.len());
        assert_slice_ranges(&info);
    }

    /// Records naming distinct offsets inside one long string (each name a suffix of
    /// it). On a7c6d4b the copied bytes grew as records x string length; the bytes
    /// read for names are now at most the file length.
    #[test]
    fn parse_macho_overlapping_symbol_names_stay_bounded() {
        let (k, l) = (4000usize, 8 * 1024usize);
        let mut data = symtab_amplification(k, l);
        let symoff = 28 + 24;
        for i in 0..k {
            put32(&mut data, symoff + 12 * i, i as u32);
        }
        let (info, budget) = parse_bounded(&data).expect("structurally valid image");
        let read = data.len() - budget.name_bytes;
        assert!(read <= data.len());
        assert!(
            import_bytes(&info) <= data.len(),
            "{} import bytes",
            import_bytes(&info)
        );
        assert!(
            info.truncated,
            "running out of the name budget must mark the parse partial"
        );
        assert_slice_ranges(&info);
    }

    /// A real-world over-long name (Swift and C++ mangled symbols in Xcode frameworks and
    /// WebKit exceed 1 KiB) is cut to `MAX_IMPORT_NAME_LEN` without marking the parse
    /// partial.
    #[test]
    fn parse_macho_long_import_name_is_cut_without_truncation() {
        let long = format!("_$s{}", "A".repeat(1497));
        assert_eq!(long.len(), 1500);
        let data = image_with_symbols(&[(long.as_str(), N_UNDF_EXT, 0), ("_ptrace", N_UNDF_EXT, 0)], &[]);
        let info = parse_macho(&data).expect("well-formed image");
        assert_eq!(info.imports.len(), 2);
        assert_eq!(info.imports[0].len(), MAX_IMPORT_NAME_LEN);
        assert!(long.starts_with(&info.imports[0]));
        assert_eq!(info.imports[1], "_ptrace");
        assert!(!info.truncated);
    }

    /// A name that runs to the end of the string table without a NUL is unreadable data.
    #[test]
    fn parse_macho_unterminated_import_name_marks_partial() {
        let mut data = image_with_symbols(&[("_ptrace", N_UNDF_EXT, 0)], &[]);
        let last = data.len() - 1;
        data[last] = b'X';
        let info = parse_macho(&data).expect("structurally valid image");
        assert!(info.truncated);
        assert_slice_ranges(&info);
    }

    /// 70,000 distinct junk imports ahead of `_ptrace`: past the storage cap the walk
    /// goes on, and a name the heuristic looks for is still stored.
    #[test]
    fn parse_macho_junk_imports_do_not_hide_a_suspicious_one() {
        let junk = 70_000usize;
        let mut strtab = vec![0u8];
        let mut strx = Vec::with_capacity(junk + 1);
        for i in 0..junk {
            strx.push(strtab.len());
            strtab.extend_from_slice(format!("_junk{i:06}").as_bytes());
            strtab.push(0);
        }
        strx.push(strtab.len());
        strtab.extend_from_slice(b"_ptrace\0");
        let nsyms = strx.len();
        let stroff = DATA + 16 * nsyms;
        let mut data = macho64(&[symtab_cmd(DATA, nsyms, stroff, strtab.len())], stroff + strtab.len());
        for (i, &x) in strx.iter().enumerate() {
            put32(&mut data, DATA + 16 * i, x as u32);
            data[DATA + 16 * i + 4] = N_UNDF_EXT;
        }
        data[stroff..].copy_from_slice(&strtab);
        let info = parse_macho(&data).expect("structurally valid image");
        assert_eq!(info.imports.len(), MAX_IMPORTS + 1);
        assert_eq!(info.imports.last().map(String::as_str), Some("_ptrace"));
        assert!(info.truncated, "the stored import list is incomplete");
        assert_slice_ranges(&info);
    }

    #[test]
    fn suspicious_import_matches_exact_base_names() {
        assert_eq!(suspicious_import("_system"), Some("system"));
        assert_eq!(suspicious_import("_system$UNIX2003"), Some("system"));
        assert_eq!(suspicious_import("_popen$DARWIN_EXTSN"), Some("popen"));
        assert_eq!(suspicious_import("_OBJC_CLASS_$_NSTask"), Some("NSTask"));
        assert_eq!(
            suspicious_import("_IOServiceGetMatchingServices"),
            Some("IOServiceGetMatchingService")
        );
        assert_eq!(suspicious_import("_sqlite3_system_errno"), None);
        assert_eq!(
            suspicious_import("_bootpolicy_primary_system_recovery_os_volume_uuid_value"),
            None
        );
        assert_eq!(suspicious_import("_$s2os6LoggerV9subsystem8categoryACSS_SStcfC"), None);
        assert_eq!(suspicious_import("_NSTaskDidTerminateNotification"), None);
        assert_eq!(suspicious_import("_dlopen_preflight"), None);
    }

    // ── M2: load commands, sections and entropy are bounded ──

    /// Spot-check M2: a segment command with cmdsize 0, re-read len/8 times by goblin
    /// with u32::MAX sections each. a7c6d4b returned 415,744 sections for 16 KiB.
    #[test]
    fn parse_macho_zero_cmdsize_is_rejected() {
        let data = section_amplification(16 * 1024, 0);
        if let Ok(info) = parse_macho(&data) {
            panic!("accepted with {} sections", info.sections.len());
        }

        // The same shape with `sizeofcmds` inside the file, so the walk reaches the
        // command itself.
        let mut data = section_amplification(16 * 1024, 0);
        let ncmds = (data.len() - 32) / 8;
        put32(&mut data, 16, ncmds as u32);
        put32(&mut data, 20, (ncmds * 8) as u32);
        match parse_macho(&data) {
            Err(e) => assert!(format!("{e:#}").contains("cmdsize 0"), "{e:#}"),
            Ok(info) => panic!("accepted with {} sections", info.sections.len()),
        }
    }

    /// Spot-check M2, entropy variant: every section covers the whole file. a7c6d4b
    /// ran the entropy pass over 8 KiB more than 100,000 times (6.6 s).
    #[test]
    fn parse_macho_zero_cmdsize_entropy_shape_is_rejected() {
        let data = section_amplification(8 * 1024, 8 * 1024);
        assert!(parse_macho(&data).is_err());
    }

    #[test]
    fn parse_macho_misaligned_or_overlong_cmdsize_is_rejected() {
        let mut misaligned = macho64(&[uuid_cmd()], 256);
        put32(&mut misaligned, 36, 22);
        assert!(parse_macho(&misaligned).is_err());

        let mut overlong = macho64(&[uuid_cmd()], 256);
        put32(&mut overlong, 36, 32);
        assert!(parse_macho(&overlong).is_err());
    }

    /// A dylib command whose name has no NUL inside the command: goblin would read the
    /// name to the next NUL anywhere in the file.
    #[test]
    fn parse_macho_unterminated_dylib_name_is_rejected() {
        let mut cmd = vec![b'A'; 32];
        put32(&mut cmd, 0, 0xC);
        put32(&mut cmd, 4, 32);
        put32(&mut cmd, 8, 24);
        let mut data = macho64(&[cmd], 4096);
        data[64..].fill(b'A');
        assert!(parse_macho(&data).is_err());
    }

    /// A segment that declares more sections than its command holds yields only the
    /// ones it holds, and says the parse is partial. a7c6d4b read on past the command
    /// to the end of the file and then reported none.
    #[test]
    fn parse_macho_section_count_is_capped_by_the_command() {
        let data = macho64(
            &[segment64(
                "__TEXT",
                u32::MAX,
                &[("__text", DATA as u32, 16), ("__const", DATA as u32, 16)],
            )],
            64 * 1024,
        );
        let info = parse_macho(&data).expect("structurally valid image");
        assert_eq!(info.sections.len(), 2);
        assert!(info.truncated);
        assert_slice_ranges(&info);
    }

    /// 255 sections over distinct ranges that each run to the end of a 64 KiB file:
    /// a7c6d4b fed about 10 MiB to the entropy pass. The bytes it reads are now at most
    /// the file length; sections past that report entropy 0.0 and the parse is partial.
    #[test]
    fn parse_macho_entropy_reads_at_most_the_file_length() {
        let (len, base) = (64 * 1024, 0x6000);
        let specs: Vec<(String, u32, u64)> = (0..MAX_SECTIONS_PER_SEGMENT)
            .map(|i| (format!("s{i}"), (base + i) as u32, (len - base - i) as u64))
            .collect();
        let refs: Vec<(&str, u32, u64)> = specs.iter().map(|(n, o, s)| (n.as_str(), *o, *s)).collect();
        let mut data = macho64(&[segment64("__DATA", refs.len() as u32, &refs)], len);
        assert!(32 + 72 + 80 * refs.len() <= base, "commands overlap the section data");
        for (i, byte) in data[base..].iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        let (info, budget) = parse_bounded(&data).expect("structurally valid image");
        assert_eq!(info.sections.len(), MAX_SECTIONS_PER_SEGMENT);
        let computed: u64 = info
            .sections
            .iter()
            .filter(|s| s.entropy > 0.0)
            .map(|s| s.raw_size)
            .sum();
        assert!(computed > 0);
        assert!(computed <= len as u64, "{computed} bytes fed to the entropy pass");
        assert_eq!(data.len() - budget.entropy_bytes, computed as usize);
        assert!(info.truncated);
        assert_slice_ranges(&info);
        assert_ne!(info.entropy_skipped, [] as [usize; 0]);
        for (i, section) in info.sections.iter().enumerate() {
            assert_eq!(info.entropy_skipped.contains(&i), section.entropy == 0.0, "section {i}");
        }
    }

    /// Identical section ranges are read once, so they do not exhaust the budget.
    #[test]
    fn parse_macho_repeated_section_range_is_read_once() {
        let len = 8 * 1024;
        let sections: Vec<(&str, u32, u64)> = (0..40).map(|_| ("__text", DATA as u32, (len - DATA) as u64)).collect();
        let mut data = macho64(&[segment64("__TEXT", 40, &sections)], len);
        for (i, byte) in data[DATA..].iter_mut().enumerate() {
            *byte = i as u8;
        }
        let (info, budget) = parse_bounded(&data).expect("structurally valid image");
        assert_eq!(info.sections.len(), 40);
        assert!(info.sections.iter().all(|s| (s.entropy - 8.0).abs() < 1e-9));
        assert_eq!(data.len() - budget.entropy_bytes, len - DATA);
        assert!(!info.truncated);
        assert_eq!(info.entropy_skipped, [] as [usize; 0]);
    }

    /// More load commands than `MAX_LOAD_COMMANDS`: only the first ones are parsed, a
    /// symbol table after the cap is not read, and the parse is partial.
    #[test]
    fn parse_macho_load_command_count_is_capped() {
        let mut cmds: Vec<Vec<u8>> = (0..MAX_LOAD_COMMANDS + 8).map(|_| uuid_cmd()).collect();
        cmds.push(symtab_cmd(0, 0, 0, 0));
        let sizeofcmds = 24 * cmds.len();
        let data = macho64(&cmds, 32 + sizeofcmds);
        let info = parse_macho(&data).expect("structurally valid image");
        assert!(info.truncated);
        assert_slice_ranges(&info);

        let mut under_cap: Vec<Vec<u8>> = (0..16).map(|_| uuid_cmd()).collect();
        under_cap.push(symtab_cmd(0, 0, 0, 0));
        let info = parse_macho(&macho64(&under_cap, 1024)).expect("structurally valid image");
        assert!(!info.truncated);
    }

    /// Many `LC_SYMTAB` commands naming one symbol table: the records read over all of
    /// them are at most as many as the file can hold, and the parse is partial.
    #[test]
    fn parse_macho_symbol_records_read_at_most_what_the_file_holds() {
        let nsyms = 2000;
        let symoff = 0x10000;
        let stroff = symoff + 16 * nsyms;
        let cmds: Vec<Vec<u8>> = (0..1000).map(|_| symtab_cmd(symoff, nsyms, stroff, 8)).collect();
        let mut data = macho64(&cmds, stroff + 8);
        for i in 0..nsyms {
            put32(&mut data, symoff + 16 * i, 1);
            data[symoff + 16 * i + 4] = N_UNDF_EXT;
        }
        data[stroff + 1..stroff + 7].copy_from_slice(b"_popen");
        let (info, budget) = parse_bounded(&data).expect("structurally valid image");
        let read = data.len() / symbols::SIZEOF_NLIST_32 - budget.symbol_records;
        assert!(read <= data.len() / symbols::SIZEOF_NLIST_32);
        assert_eq!(budget.symbol_records, 0);
        assert_eq!(info.imports, ["_popen"]);
        assert!(info.truncated);
        assert_slice_ranges(&info);
    }

    // ── Fat binaries ──

    /// Every architecture is read: a benign first slice does not hide the imports of
    /// the second. a7c6d4b read only the first.
    #[test]
    fn parse_macho_fat_reads_every_architecture() {
        let benign = macho64(&[], 64);
        let suspicious = image_with_symbols(&[("_ptrace", N_UNDF_EXT, 0)], &[]);
        let data = fat(&[(0x1000, &benign), (0x2000, &suspicious)], 0x2000 + suspicious.len());
        let info = parse_macho(&data).expect("well-formed fat binary");
        assert_eq!(info.imports, ["_ptrace"]);
        assert!(!info.truncated);
    }

    /// Section entropy reads the architecture's own slice. a7c6d4b read the section
    /// offset from the start of the fat file instead.
    #[test]
    fn parse_macho_fat_section_entropy_reads_the_architecture_slice() {
        let mut image = macho64(&[segment64("__TEXT", 1, &[("__text", 0x800, 256)])], 0x900);
        for (i, byte) in image[0x800..0x900].iter_mut().enumerate() {
            *byte = i as u8;
        }
        let data = fat(&[(0x1000, &image)], 0x1000 + image.len());
        let info = parse_macho(&data).expect("well-formed fat binary");
        assert_eq!(info.sections.len(), 1);
        assert!(
            (info.sections[0].entropy - 8.0).abs() < 1e-9,
            "{}",
            info.sections[0].entropy
        );
    }

    /// Skipped-entropy indices of a later architecture point at its sections in the
    /// merged list.
    #[test]
    fn parse_macho_fat_entropy_skipped_indices_follow_the_merged_sections() {
        let mut first = macho64(&[segment64("__TEXT", 1, &[("__text", 0x800, 256)])], 0x900);
        for (i, byte) in first[0x800..0x900].iter_mut().enumerate() {
            *byte = i as u8;
        }
        let (len, base) = (64 * 1024, 0x6000);
        let specs: Vec<(String, u32, u64)> = (0..8)
            .map(|i| (format!("s{i}"), (base + i) as u32, (len - base - i) as u64))
            .collect();
        let refs: Vec<(&str, u32, u64)> = specs.iter().map(|(n, o, s)| (n.as_str(), *o, *s)).collect();
        let mut second = macho64(&[segment64("__DATA", refs.len() as u32, &refs)], len);
        for (i, byte) in second[base..].iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        let data = fat(&[(0x1000, &first), (0x2000, &second)], 0x2000 + second.len());
        let info = parse_macho(&data).expect("well-formed fat binary");
        assert_eq!(info.sections.len(), 9);
        assert!(info.truncated);
        assert_slice_ranges(&info);
        assert_ne!(info.entropy_skipped, [] as [usize; 0]);
        assert!(!info.entropy_skipped.contains(&0));
        for (i, section) in info.sections.iter().enumerate() {
            assert_eq!(info.entropy_skipped.contains(&i), section.entropy == 0.0, "section {i}");
        }
    }

    /// A slice that does not parse marks the result partial; the others are reported.
    #[test]
    fn parse_macho_fat_bad_architecture_marks_partial() {
        let garbage = vec![0xAAu8; 64];
        let good = image_with_symbols(&[("_dlopen", N_UNDF_EXT, 0)], &[]);
        let data = fat(&[(0x1000, &garbage), (0x2000, &good)], 0x2000 + good.len());
        let info = parse_macho(&data).expect("one architecture parses");
        assert_eq!(info.imports, ["_dlopen"]);
        assert_eq!(info.cpu_type, "x86_64");
        assert!(info.truncated);
        assert_slice_ranges(&info);
    }

    #[test]
    fn parse_macho_fat_with_only_archives_is_an_error() {
        let mut archive = b"!<arch>\n".to_vec();
        archive.resize(64, 0);
        let data = fat(&[(0x1000, &archive)], 0x1000 + archive.len());
        assert!(parse_macho(&data).is_err());
    }

    /// 18 distinct architectures, as Apple GPU `.metallib` files carry: all are read and
    /// the parse is complete.
    #[test]
    fn parse_macho_fat_with_eighteen_architectures_is_complete() {
        let images: Vec<Vec<u8>> = (0..18)
            .map(|i| image_with_symbols(&[(format!("_f{i}").as_str(), N_UNDF_EXT, 0)], &[]))
            .collect();
        let stride = 0x2000;
        let arches: Vec<(usize, &[u8])> = images
            .iter()
            .enumerate()
            .map(|(i, img)| (stride * (i + 1), img.as_slice()))
            .collect();
        let data = fat(&arches, stride * 19 + images[17].len());
        let info = parse_macho(&data).expect("well-formed fat binary");
        assert_eq!(info.imports.len(), 18);
        assert!(!info.truncated);
    }

    /// An archive slice beside a Mach-O slice is another format: skipped, not partial.
    #[test]
    fn parse_macho_fat_archive_slice_is_skipped_without_truncation() {
        let mut archive = b"!<arch>\n".to_vec();
        archive.resize(64, 0);
        let image = image_with_symbols(&[("_ptrace", N_UNDF_EXT, 0)], &[]);
        let data = fat(&[(0x1000, &archive), (0x2000, &image)], 0x2000 + image.len());
        let info = parse_macho(&data).expect("one Mach-O architecture");
        assert_eq!(info.imports, ["_ptrace"]);
        assert!(!info.truncated);
    }

    /// More entries than `MAX_FAT_ARCHES`, all naming the same slice: it is read once
    /// and the parse is partial.
    #[test]
    fn parse_macho_fat_architecture_count_is_capped() {
        let image = image_with_symbols(&[("_ptrace", N_UNDF_EXT, 0)], &[]);
        let arches: Vec<(usize, &[u8])> = (0..MAX_FAT_ARCHES + 4).map(|_| (0x1000, image.as_slice())).collect();
        let data = fat(&arches, 0x1000 + image.len());
        let info = parse_macho(&data).expect("well-formed fat binary");
        assert_eq!(info.imports, ["_ptrace"]);
        assert!(info.truncated);
        assert_slice_ranges(&info);
        assert_eq!(info.slices.len(), 1, "a repeated slice entry is read once");
    }

    // ── Round 4: per-slice facts (scoring amendment, section 4) ──

    /// P4: every slice range lies inside `sections`, the ranges do not overlap, and they
    /// cover `sections` in order.
    fn assert_slice_ranges(info: &MachOInfo) {
        let mut next = 0usize;
        for (i, slice) in info.slices.iter().enumerate() {
            assert_eq!(
                slice.first_section, next,
                "slice {i} starts where the previous one ended"
            );
            next = slice.first_section + slice.section_count;
            assert!(next <= info.sections.len(), "slice {i} runs past the sections");
        }
        assert_eq!(next, info.sections.len(), "the slices cover every section");
    }

    /// An image of the given word size and byte order: one `__TEXT` segment with
    /// `maxprot` and `initprot` and no sections, one dylib command per entry of `dylibs`
    /// (each naming libSystem), and an `LC_UNIXTHREAD` when `thread` is set.
    fn facts_image(is_64: bool, little: bool, maxprot: u32, initprot: u32, dylibs: &[u32], thread: bool) -> Vec<u8> {
        let put = |b: &mut Vec<u8>, off: usize, v: u32| {
            let bytes = if little { v.to_le_bytes() } else { v.to_be_bytes() };
            b[off..off + 4].copy_from_slice(&bytes);
        };
        let mut cmds: Vec<Vec<u8>> = Vec::new();
        let (seg_cmd, seg_size, maxprot_at) = if is_64 { (0x19, 72, 56) } else { (0x1, 56, 40) };
        let mut seg = vec![0u8; seg_size];
        put(&mut seg, 0, seg_cmd);
        put(&mut seg, 4, seg_size as u32);
        seg[8..14].copy_from_slice(b"__TEXT");
        put(&mut seg, maxprot_at, maxprot);
        put(&mut seg, maxprot_at + 4, initprot);
        cmds.push(seg);
        for &cmd in dylibs {
            let mut c = vec![0u8; 56];
            put(&mut c, 0, cmd);
            put(&mut c, 4, 56);
            put(&mut c, 8, 24);
            c[24..50].copy_from_slice(b"/usr/lib/libSystem.B.dylib");
            cmds.push(c);
        }
        if thread {
            let (flavor, count) = if is_64 { (4u32, 42u32) } else { (1, 16) };
            let size = 16 + 4 * count as usize;
            let mut c = vec![0u8; size];
            put(&mut c, 0, 0x5);
            put(&mut c, 4, size as u32);
            put(&mut c, 8, flavor);
            put(&mut c, 12, count);
            cmds.push(c);
        }
        let header = if is_64 { 32 } else { 28 };
        let sizeofcmds: usize = cmds.iter().map(Vec::len).sum();
        let mut b = vec![0u8; header + sizeofcmds + 64];
        put(&mut b, 0, if is_64 { 0xFEED_FACF } else { 0xFEED_FACE });
        put(&mut b, 4, if is_64 { 0x0100_0007 } else { 7 });
        put(&mut b, 8, 3);
        put(&mut b, 12, 2);
        put(&mut b, 16, cmds.len() as u32);
        put(&mut b, 20, sizeofcmds as u32);
        let mut o = header;
        for c in &cmds {
            b[o..o + c.len()].copy_from_slice(c);
            o += c.len();
        }
        b
    }

    /// The five dylib commands counted in `dylib_count`.
    const DYLIB_COMMANDS: [u32; 5] = [
        lc::LC_LOAD_DYLIB,
        lc::LC_LOAD_WEAK_DYLIB,
        lc::LC_REEXPORT_DYLIB,
        lc::LC_LAZY_LOAD_DYLIB,
        lc::LC_LOAD_UPWARD_DYLIB,
    ];

    /// P1: a thin image has one slice and a two-slice fat binary two, each covering the
    /// sections its image declared, with its own CPU and file type.
    #[test]
    fn parse_macho_slices_follow_the_architectures() {
        let first = macho64(
            &[segment64("__TEXT", 2, &[("__text", 0x800, 64), ("__const", 0x840, 64)])],
            0x900,
        );
        let thin = parse_macho(&first).expect("well-formed image");
        let without_extents: Vec<MachOSlice> = thin
            .slices
            .iter()
            .map(|s| MachOSlice {
                extents: vec![],
                ..s.clone()
            })
            .collect();
        assert_eq!(
            without_extents,
            [MachOSlice {
                cpu_type: "x86_64".to_string(),
                file_type: "execute".to_string(),
                first_section: 0,
                section_count: 2,
                segment_count: 1,
                ..MachOSlice::default()
            }]
        );
        assert_slice_ranges(&thin);

        let mut second = macho64(
            &[
                segment64("__TEXT", 1, &[("__text", 0x800, 64)]),
                segment64("__DATA", 2, &[("__data", 0x840, 64), ("__bss", 0, 0)]),
            ],
            0x900,
        );
        put32(&mut second, 4, 0x0100_000C);
        put32(&mut second, 12, 6);
        let data = fat(&[(0x1000, &first), (0x2000, &second)], 0x2000 + second.len());
        let info = parse_macho(&data).expect("well-formed fat binary");
        assert_eq!(info.sections.len(), 5);
        assert_slice_ranges(&info);
        let summary: Vec<(&str, &str, usize, usize, usize)> = info
            .slices
            .iter()
            .map(|s| {
                (
                    s.cpu_type.as_str(),
                    s.file_type.as_str(),
                    s.first_section,
                    s.section_count,
                    s.segment_count,
                )
            })
            .collect();
        assert_eq!(summary, [("x86_64", "execute", 0, 2, 1), ("arm64", "dylib", 2, 3, 2)]);
        assert_eq!(info.sections[2].name, "__TEXT,__text");
    }

    /// P2: load-command facts in both word sizes and byte orders.
    #[test]
    fn parse_macho_slice_load_command_facts() {
        for (is_64, little) in [(true, true), (false, true), (true, false), (false, false)] {
            let case = format!("64-bit {is_64}, little-endian {little}");

            let image = facts_image(is_64, little, 7, 7, &DYLIB_COMMANDS, true);
            let info = parse_macho(&image).unwrap_or_else(|e| panic!("{case}: {e:#}"));
            let slice = &info.slices[0];
            assert_eq!(slice.segment_count, 1, "{case}");
            assert_eq!(slice.dylib_count, 5, "{case}");
            assert!(slice.has_thread_command, "{case}");
            assert!(slice.has_wx_segment, "{case}: initprot 7");
            assert_eq!(slice.cpu_type, if is_64 { "x86_64" } else { "x86" }, "{case}");
            assert!(!info.truncated, "{case}");

            // maxprot rwx with initprot r-x is not a W+X segment.
            let image = facts_image(is_64, little, 7, 5, &[], false);
            let info = parse_macho(&image).unwrap_or_else(|e| panic!("{case}: {e:#}"));
            let slice = &info.slices[0];
            assert!(!slice.has_wx_segment, "{case}: maxprot 7, initprot 5");
            assert_eq!(slice.dylib_count, 0, "{case}");
            assert!(!slice.has_thread_command, "{case}");
            assert_eq!(slice.segment_count, 1, "{case}");

            // initprot rw- (no execute) is not W+X either.
            let image = facts_image(is_64, little, 3, 3, &[], false);
            let info = parse_macho(&image).unwrap_or_else(|e| panic!("{case}: {e:#}"));
            assert!(!info.slices[0].has_wx_segment, "{case}: initprot 3");
        }

        // LC_ID_DYLIB and LC_RPATH are not dylib dependencies.
        let image = facts_image(
            true,
            true,
            5,
            5,
            &[lc::LC_ID_DYLIB, lc::LC_RPATH, lc::LC_LOAD_DYLIB],
            false,
        );
        let info = parse_macho(&image).expect("well-formed image");
        assert_eq!(info.slices[0].dylib_count, 1);
    }

    /// P3: a fat table naming the same slice twice yields one slice; a slice that fails
    /// to parse yields none and marks the parse partial.
    #[test]
    fn parse_macho_fat_slices_skip_repeats_and_failures() {
        let image = facts_image(true, true, 5, 5, &[lc::LC_LOAD_DYLIB], false);
        let data = fat(&[(0x1000, &image), (0x1000, &image)], 0x1000 + image.len());
        let info = parse_macho(&data).expect("well-formed fat binary");
        assert_eq!(info.slices.len(), 1);
        assert!(!info.truncated);
        assert_slice_ranges(&info);

        let garbage = vec![0xAAu8; 64];
        let data = fat(&[(0x1000, &garbage), (0x2000, &image)], 0x2000 + image.len());
        let info = parse_macho(&data).expect("one architecture parses");
        assert_eq!(info.slices.len(), 1);
        assert_eq!(info.slices[0].dylib_count, 1);
        assert!(info.truncated);
        assert_slice_ranges(&info);
    }

    /// F5 T2: the architecture cap is exactly `MAX_FAT_ARCHES` (64): 64 entries are
    /// complete, 65 are partial.
    #[test]
    fn parse_macho_fat_architecture_cap_is_exactly_64() {
        assert_eq!(MAX_FAT_ARCHES, 64);
        let image = image_with_symbols(&[("_ptrace", N_UNDF_EXT, 0)], &[]);
        for (count, truncated) in [(64, false), (65, true)] {
            let arches: Vec<(usize, &[u8])> = (0..count).map(|_| (0x1000, image.as_slice())).collect();
            let data = fat(&arches, 0x1000 + image.len());
            let info = parse_macho(&data).expect("well-formed fat binary");
            assert_eq!(info.truncated, truncated, "{count} entries");
        }
    }

    /// F5 T3: an Objective-C metaclass reference gives the class name, like a class
    /// reference does.
    #[test]
    fn import_base_name_reads_objc_metaclass_references() {
        assert_eq!(import_base_name("_OBJC_METACLASS_$_NSTask"), "NSTask");
        assert_eq!(suspicious_import("_OBJC_METACLASS_$_NSTask"), Some("NSTask"));
        assert_eq!(import_base_name("_OBJC_CLASS_$_NSTask"), "NSTask");
    }

    /// P5: a `MachOInfo` serialised before `slices` existed still deserialises.
    #[test]
    fn macho_info_without_slices_deserialises() {
        let json = r#"{"is_64bit":true,"cpu_type":"arm64","file_type":"execute","sections":[],"imports":["_printf"]}"#;
        let info: MachOInfo = serde_json::from_str(json).expect("old MachOInfo JSON");
        assert_eq!(info.slices, Vec::<MachOSlice>::new());
        assert!(!info.truncated);
        assert_eq!(info.imports, ["_printf"]);
    }

    // ── MS-8: extents measure each byte of a slice once ──

    /// An `LC_SEGMENT_64` with a file range (`fileoff`, `filesize`) holding `sections`
    /// (name, file offset, size, flags).
    fn segment64_at(segname: &str, fileoff: usize, filesize: usize, sections: &[(&str, usize, usize, u32)]) -> Vec<u8> {
        let mut c = vec![0u8; 72 + 80 * sections.len()];
        let cmdsize = c.len() as u32;
        put32(&mut c, 0, 0x19);
        put32(&mut c, 4, cmdsize);
        put_name(&mut c, 8, segname);
        put64(&mut c, 40, fileoff as u64);
        put64(&mut c, 48, filesize as u64);
        put32(&mut c, 56, 7);
        put32(&mut c, 60, 5);
        put32(&mut c, 64, sections.len() as u32);
        for (i, &(sectname, offset, size, flags)) in sections.iter().enumerate() {
            let s = 72 + 80 * i;
            put_name(&mut c, s, sectname);
            put_name(&mut c, s + 16, segname);
            put64(&mut c, s + 40, size as u64);
            put32(&mut c, s + 48, offset as u32);
            put32(&mut c, s + 64, flags);
        }
        c
    }

    /// Fixed-seed xorshift64 bytes masked with `mask`, never zero (so no zero edges).
    fn noise(len: usize, seed: u64, mask: u8) -> Vec<u8> {
        let mut x = seed;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                ((x >> 24) as u8 & mask).max(1)
            })
            .collect()
    }

    fn extent_named<'a>(info: &'a MachOInfo, name: &str) -> Vec<&'a MachOExtent> {
        info.slices[0].extents.iter().filter(|e| e.name == name).collect()
    }

    fn section_extent(info: &MachOInfo, index: usize) -> Option<&MachOExtent> {
        info.slices[0].extents.iter().find(|e| e.section == Some(index))
    }

    /// X1: the extents of a well-formed image add up to its length exactly.
    #[test]
    fn extents_add_up_to_the_slice_length() {
        let mut data = macho64(
            &[segment64_at(
                "__TEXT",
                DATA,
                0x200,
                &[("__text", DATA, 0x100, 0), ("__const", DATA + 0x100, 0x100, 0)],
            )],
            DATA + 0x400,
        );
        data[DATA..DATA + 0x400].copy_from_slice(&noise(0x400, 3, 0xFF));
        let info = parse_macho(&data).expect("well-formed image");
        let sum: u64 = info.slices[0].extents.iter().map(|e| e.bytes).sum();
        assert_eq!(sum, data.len() as u64);
        assert!(!info.truncated);
        assert_eq!(section_extent(&info, 0).map(|e| e.bytes), Some(0x100));
        assert_eq!(section_extent(&info, 1).map(|e| e.bytes), Some(0x100));
        // The 0x200 bytes after the segment are outside every segment.
        let outside: u64 = extent_named(&info, "(no segment)").iter().map(|e| e.bytes).sum();
        assert!(outside >= 0x200, "{outside}");
    }

    /// X2: section headers that repeat an earlier section's range own no bytes.
    #[test]
    fn extents_repeated_section_headers_own_nothing() {
        let mut data = macho64(
            &[segment64_at(
                "__TEXT",
                DATA,
                0x400,
                &[
                    ("__text", DATA, 0x400, 0),
                    ("__again", DATA, 0x400, 0),
                    ("__more", DATA, 0x400, 0),
                ],
            )],
            DATA + 0x400,
        );
        data[DATA..].copy_from_slice(&noise(0x400, 5, 0x3F));
        let info = parse_macho(&data).expect("well-formed image");
        assert_eq!(info.sections.len(), 3);
        assert_eq!(section_extent(&info, 0).map(|e| e.bytes), Some(0x400));
        assert_eq!(section_extent(&info, 1), None);
        assert_eq!(section_extent(&info, 2), None);
    }

    /// X3: an overlap belongs to the section with the lowest index; a shifted header owns
    /// only what lies past the earlier section.
    #[test]
    fn extents_overlap_goes_to_the_lowest_index() {
        let mut data = macho64(
            &[segment64_at(
                "__TEXT",
                DATA,
                0x500,
                &[("__text", DATA, 0x400, 0), ("__shift", DATA + 0x40, 0x400, 0)],
            )],
            DATA + 0x500,
        );
        data[DATA..].copy_from_slice(&noise(0x500, 7, 0x3F));
        let info = parse_macho(&data).expect("well-formed image");
        assert_eq!(section_extent(&info, 0).map(|e| e.bytes), Some(0x400));
        assert_eq!(section_extent(&info, 1).map(|e| e.bytes), Some(0x40));
        // What neither section covers in the segment is an unsectioned run.
        assert_eq!(
            extent_named(&info, "__TEXT,(no section)")
                .iter()
                .map(|e| e.bytes)
                .sum::<u64>(),
            0xC0
        );
    }

    /// X4: a segment without sections, bytes under a zero-fill section header, and bytes
    /// after the last segment are measured as named runs.
    #[test]
    fn extents_measure_bytes_outside_sections() {
        let len = DATA + 0x3000;
        let mut data = macho64(
            &[
                segment64_at("__TEXT", DATA, 0x1000, &[("__text", DATA, 0x1000, 0)]),
                segment64_at("__PAY", DATA + 0x1000, 0x800, &[]),
                segment64_at("__DATA", DATA + 0x1800, 0x800, &[("__bss", DATA + 0x1800, 0x800, 0x1)]),
            ],
            len,
        );
        data[DATA..].copy_from_slice(&noise(0x3000, 9, 0xFF));
        let info = parse_macho(&data).expect("well-formed image");
        assert_eq!(info.sections.len(), 2);
        assert_eq!(section_extent(&info, 1), None, "a zero-fill section owns no bytes");
        let bytes = |name: &str| extent_named(&info, name).iter().map(|e| e.bytes).sum::<u64>();
        assert_eq!(bytes("__PAY,(no section)"), 0x800);
        assert_eq!(bytes("__DATA,(no section)"), 0x800);
        assert!(bytes("(no segment)") >= 0x1000, "overlay after the last segment");
        let pay = extent_named(&info, "__PAY,(no section)");
        assert!(pay[0].entropy > 7.5, "{pay:?}");
    }

    /// X5: the zero bytes at both edges of a run are split off as one extent at 0.0.
    #[test]
    fn extents_split_zero_edges_off_a_run() {
        let mut data = macho64(&[segment64_at("__PAY", DATA, 0x1000, &[])], DATA + 0x1000);
        data[DATA + 0x100..DATA + 0xE00].copy_from_slice(&noise(0xD00, 11, 0xFF));
        let info = parse_macho(&data).expect("well-formed image");
        let runs = extent_named(&info, "__PAY,(no section)");
        assert_eq!(runs.len(), 2, "{runs:?}");
        assert_eq!(runs[0].bytes, 0xD00);
        assert!(runs[0].entropy > 7.5);
        assert_eq!(runs[1].bytes, 0x100 + 0x200);
        assert!(runs[1].entropy.abs() < f64::EPSILON);
    }

    /// X6: overlapping fat entries read the same bytes twice; the extent budget (the
    /// file length) runs out and the parse is partial.
    #[test]
    fn extents_overlapping_fat_entries_spend_the_budget() {
        let image = macho64(&[], 0x800);
        let data = fat(&[(0x1000, &image), (0x1000, &image[..0x7F0])], 0x1000 + image.len());
        let (info, budget) = super::parse_bounded(&data).expect("well-formed fat binary");
        assert_eq!(info.slices.len(), 2);
        assert!(info.truncated, "the extent budget must run out");
        // Both slices were charged; the remainder (0x1000 bytes) no longer fits.
        assert_eq!(budget.extent_bytes, data.len() - 0x800 - 0x7F0);
        assert_eq!(info.unmapped, Vec::<MachOExtent>::new());

        // Disjoint entries fit: the slices and the remainder add up to the file length.
        let data = fat(&[(0x1000, &image), (0x2000, &image)], 0x2000 + image.len());
        let info = parse_macho(&data).expect("well-formed fat binary");
        assert!(!info.truncated);
        let total: u64 = info
            .slices
            .iter()
            .flat_map(|s| &s.extents)
            .chain(&info.unmapped)
            .map(|e| e.bytes)
            .sum();
        assert_eq!(total, data.len() as u64);
        assert!(info.unmapped.iter().all(|e| e.name == "(fat remainder)"));
    }

    /// Audit F-3: a slice that runs out of the extent budget is partial on its own. The
    /// second slice's charge fails, and what is left (0x40 bytes) still covers the fat
    /// remainder, so only the slice can make the parse partial.
    #[test]
    fn extents_slice_out_of_budget_is_partial() {
        let image = macho64(&[], 0x800);
        let data = fat(&[(0x40, &image), (0x40, &image[..0x7F0])], 0x40 + image.len());
        let (info, budget) = super::parse_bounded(&data).expect("well-formed fat binary");
        assert_eq!(info.slices.len(), 2);
        assert_eq!(
            info.slices[1].extents,
            Vec::<MachOExtent>::new(),
            "the second slice's charge must fail"
        );
        let remainder: u64 = info.unmapped.iter().map(|e| e.bytes).sum();
        assert_eq!(remainder, 0x40, "the fat remainder fits");
        assert_eq!(budget.extent_bytes, 0);
        assert!(info.truncated, "a slice cut short by the extent budget is partial");
    }

    /// Audit F-1: the bytes of an archive entry beside a Mach-O slice are measured with the
    /// fat remainder; every byte of the file is in some extent.
    #[test]
    fn extents_archive_entry_beside_a_macho_slice_is_measured() {
        let image = macho64(&[], 0x800);
        let mut archive = AR_MAGIC.to_vec();
        archive.extend_from_slice(&noise(0x800, 31, 0xFF));
        let data = fat(&[(0x1000, &image), (0x2000, &archive)], 0x2000 + archive.len());
        let info = parse_macho(&data).expect("fat binary with one Mach-O slice");
        assert_eq!(info.slices.len(), 1);
        assert!(!info.truncated);
        let total: u64 = info
            .slices
            .iter()
            .flat_map(|s| &s.extents)
            .chain(&info.unmapped)
            .map(|e| e.bytes)
            .sum();
        assert_eq!(total, data.len() as u64);
        let payload = info
            .unmapped
            .iter()
            .find(|e| e.name == "(fat remainder)" && e.bytes == archive.len() as u64);
        assert!(payload.is_some_and(|e| e.entropy > 7.5), "{:?}", info.unmapped);
    }

    /// Audit MF-2: fat64 is not read, so it is an error (scored as a partial Mach-O by the
    /// scanner), never an empty result.
    #[test]
    fn parse_macho_rejects_fat64() {
        let image = macho64(&[], 0x100);
        let mut data = fat(&[(0x1000, &image)], 0x1000 + image.len());
        put_be32(&mut data, 0, FAT_MAGIC_64);
        let error = parse_macho(&data).expect_err("fat64 is not supported");
        assert!(format!("{error:#}").contains("fat64"), "{error:#}");
    }

    // ── Guard against goblin's unchecked LC_MAIN entry-point arithmetic ──

    /// `__TEXT` fields of the guard fixtures. `vmaddr`, `vmsize`, `fileoff` and
    /// `filesize` are four distinct values, so a field read at the wrong offset changes
    /// the outcome (audit F-5).
    const TEXT_VMSIZE: u64 = 0x800;
    const TEXT_FILEOFF: u64 = 0x1800;
    const TEXT_FILESIZE: u64 = 0x400;
    /// Above `vmsize` and `filesize`, below `fileoff`: only the true `fileoff` makes
    /// `vmaddr - fileoff` underflow.
    const VMADDR_BELOW_FILEOFF: u64 = 0x1000;
    /// A `vmaddr` that maps in a 64-bit image (the usual image base plus `fileoff`).
    const VMADDR_MAPPED_64: u64 = 0x1_0000_1800;
    /// A `vmaddr` that maps in a 32-bit image.
    const VMADDR_MAPPED_32: u64 = 0x10_1800;

    fn put32_in(b: &mut [u8], off: usize, v: u32, little: bool) {
        let bytes = if little { v.to_le_bytes() } else { v.to_be_bytes() };
        b[off..off + 4].copy_from_slice(&bytes);
    }

    fn put64_in(b: &mut [u8], off: usize, v: u64, little: bool) {
        let bytes = if little { v.to_le_bytes() } else { v.to_be_bytes() };
        b[off..off + 8].copy_from_slice(&bytes);
    }

    /// A segment command named `name` over the fixture's `__TEXT` file range, mapped at
    /// `vmaddr`: `LC_SEGMENT_64` with one `__text` section over that range when `wide`,
    /// `LC_SEGMENT` without sections otherwise.
    fn guard_segment(little: bool, wide: bool, name: &str, vmaddr: u64) -> Vec<u8> {
        if wide {
            let mut c = vec![0u8; 72 + 80];
            put32_in(&mut c, 0, lc::LC_SEGMENT_64, little);
            put32_in(&mut c, 4, 72 + 80, little);
            put_name(&mut c, 8, name);
            put64_in(&mut c, 24, vmaddr, little);
            put64_in(&mut c, 32, TEXT_VMSIZE, little);
            put64_in(&mut c, 40, TEXT_FILEOFF, little);
            put64_in(&mut c, 48, TEXT_FILESIZE, little);
            put32_in(&mut c, 56, 5, little);
            put32_in(&mut c, 60, 5, little);
            put32_in(&mut c, 64, 1, little);
            put_name(&mut c, 72, "__text");
            put_name(&mut c, 72 + 16, name);
            put64_in(&mut c, 72 + 32, vmaddr, little);
            put64_in(&mut c, 72 + 40, TEXT_FILESIZE, little);
            put32_in(&mut c, 72 + 48, TEXT_FILEOFF as u32, little);
            c
        } else {
            let mut c = vec![0u8; 56];
            put32_in(&mut c, 0, lc::LC_SEGMENT, little);
            put32_in(&mut c, 4, 56, little);
            put_name(&mut c, 8, name);
            put32_in(&mut c, 24, vmaddr as u32, little);
            put32_in(&mut c, 28, TEXT_VMSIZE as u32, little);
            put32_in(&mut c, 32, TEXT_FILEOFF as u32, little);
            put32_in(&mut c, 36, TEXT_FILESIZE as u32, little);
            put32_in(&mut c, 40, 5, little);
            put32_in(&mut c, 44, 5, little);
            c
        }
    }

    /// An `LC_MAIN` command with `entryoff`.
    fn guard_main(little: bool, entryoff: u64) -> Vec<u8> {
        let mut c = vec![0u8; 24];
        put32_in(&mut c, 0, lc::LC_MAIN, little);
        put32_in(&mut c, 4, 24, little);
        put64_in(&mut c, 8, entryoff, little);
        c
    }

    /// An `MH_EXECUTE` image of 0x2000 bytes, 64-bit when `is_64`, in the byte order
    /// `little`, holding `cmds`, with code bytes in the `__TEXT` file range.
    fn guard_image(little: bool, is_64: bool, cmds: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0u8; 0x2000];
        let (magic, cputype, header) = if is_64 {
            (0xFEED_FACF, 0x0100_0007, 32)
        } else {
            (0xFEED_FACE, 7, 28)
        };
        put32_in(&mut b, 0, magic, little);
        put32_in(&mut b, 4, cputype, little);
        put32_in(&mut b, 8, 3, little);
        put32_in(&mut b, 12, 2, little);
        put32_in(&mut b, 16, cmds.len() as u32, little);
        put32_in(&mut b, 20, cmds.iter().map(Vec::len).sum::<usize>() as u32, little);
        let mut o = header;
        for c in cmds {
            b[o..o + c.len()].copy_from_slice(c);
            o += c.len();
        }
        let text = TEXT_FILEOFF as usize..(TEXT_FILEOFF + TEXT_FILESIZE) as usize;
        b[text].copy_from_slice(&noise(TEXT_FILESIZE as usize, 41, 0x3F));
        b
    }

    /// A little-endian 64-bit image with one `__TEXT` at `vmaddr` and an `LC_MAIN`.
    fn image_with_entry(vmaddr: u64, entryoff: u64) -> Vec<u8> {
        guard_image(
            true,
            true,
            &[guard_segment(true, true, "__TEXT", vmaddr), guard_main(true, entryoff)],
        )
    }

    /// goblin 0.9.3 maps an `LC_MAIN` entry point as `vmaddr - fileoff + entryoff` of the
    /// first `__TEXT` segment, unchecked: it panics in a debug build and wraps in a release
    /// build. Such an image parses without its entry point, in full otherwise, and is
    /// partial; it never reaches that arithmetic (a panic would make this an error).
    #[test]
    fn parse_macho_unmappable_entry_point_is_partial_not_a_panic() {
        // vmaddr below fileoff (but above vmsize and filesize): the subtraction underflows.
        let info = parse_macho(&image_with_entry(VMADDR_BELOW_FILEOFF, 0x10)).expect("parsed without the entry point");
        assert!(info.truncated);
        assert_eq!(info.sections.len(), 1, "the rest of the image is still read");
        // vmaddr - fileoff + entryoff past u64::MAX: the addition overflows.
        let info = parse_macho(&image_with_entry(u64::MAX, 0x10_0000)).expect("parsed without the entry point");
        assert!(info.truncated);
        // A mappable entry point is left alone.
        let info = parse_macho(&image_with_entry(VMADDR_MAPPED_64, 0x10)).expect("well-formed image");
        assert!(!info.truncated);
        assert_eq!(info.sections.len(), 1);
    }

    /// The same check for a 32-bit image, whose `__TEXT` fields are 32-bit.
    #[test]
    fn parse_macho_unmappable_entry_point_32_bit_is_partial() {
        let image = |vmaddr: u64| {
            guard_image(
                true,
                false,
                &[guard_segment(true, false, "__TEXT", vmaddr), guard_main(true, 0x10)],
            )
        };
        let info = parse_macho(&image(VMADDR_BELOW_FILEOFF)).expect("parsed without the entry point");
        assert!(info.truncated);
        let info = parse_macho(&image(VMADDR_MAPPED_32)).expect("well-formed image");
        assert!(!info.truncated);
    }

    /// Audit F-6: a big-endian image (64 and 32 bit) is checked in its own byte order.
    #[test]
    fn parse_macho_unmappable_entry_point_big_endian_is_partial() {
        let wide = |vmaddr: u64| {
            guard_image(
                false,
                true,
                &[guard_segment(false, true, "__TEXT", vmaddr), guard_main(false, 0x10)],
            )
        };
        let info = parse_macho(&wide(VMADDR_BELOW_FILEOFF)).expect("parsed without the entry point");
        assert!(info.truncated);
        assert_eq!(info.sections.len(), 1);
        let info = parse_macho(&wide(VMADDR_MAPPED_64)).expect("well-formed image");
        assert!(!info.truncated);
        let narrow = |vmaddr: u64| {
            guard_image(
                false,
                false,
                &[guard_segment(false, false, "__TEXT", vmaddr), guard_main(false, 0x10)],
            )
        };
        let info = parse_macho(&narrow(VMADDR_BELOW_FILEOFF)).expect("parsed without the entry point");
        assert!(info.truncated);
        let info = parse_macho(&narrow(VMADDR_MAPPED_32)).expect("well-formed image");
        assert!(!info.truncated);
    }

    /// Audit F-6: an unmappable slice beside a good one in a fat file. Both are read, the
    /// good slice keeps its section, and the file is partial.
    #[test]
    fn parse_macho_unmappable_entry_point_in_a_fat_slice_is_partial() {
        let good = image_with_entry(VMADDR_MAPPED_64, 0x10);
        let bad = image_with_entry(VMADDR_BELOW_FILEOFF, 0x10);
        let info = parse_macho(&fat(&[(0x1000, &good)], 0x3000)).expect("well-formed fat binary");
        assert!(!info.truncated);
        let info = parse_macho(&fat(&[(0x1000, &good), (0x3000, &bad)], 0x5000)).expect("fat binary");
        assert_eq!(info.slices.len(), 2);
        assert_eq!(info.sections.len(), 2, "the good slice's section is read");
        assert!(info.truncated);
    }

    /// Audit F-6: a 32-bit `LC_SEGMENT` named `__TEXT` inside a 64-bit image is the
    /// segment goblin maps the entry point through; its 32-bit fields are read.
    #[test]
    fn parse_macho_unmappable_entry_point_through_a_32_bit_segment_in_a_64_bit_image() {
        let data = guard_image(
            true,
            true,
            &[
                guard_segment(true, false, "__TEXT", VMADDR_BELOW_FILEOFF),
                guard_main(true, 0x10),
            ],
        );
        let info = parse_macho(&data).expect("parsed without the entry point");
        assert!(info.truncated);
    }

    /// Audit F-6: every `LC_MAIN` is hidden, not only the first; goblin would otherwise
    /// map the second one through the same unmappable `__TEXT`.
    #[test]
    fn parse_macho_unmappable_entry_point_hides_every_lc_main() {
        let data = guard_image(
            true,
            true,
            &[
                guard_segment(true, true, "__TEXT", VMADDR_BELOW_FILEOFF),
                guard_main(true, 0x10),
                guard_main(true, 0x20),
            ],
        );
        let info = parse_macho(&data).expect("parsed without the entry points");
        assert!(info.truncated);
        assert_eq!(info.sections.len(), 1);
    }

    /// Audit F-6: goblin maps through the first `__TEXT` segment, so an unmappable first
    /// one is caught even when a later `__TEXT` would map.
    #[test]
    fn parse_macho_unmappable_entry_point_uses_the_first_text_segment() {
        let data = guard_image(
            true,
            true,
            &[
                guard_segment(true, true, "__TEXT", VMADDR_BELOW_FILEOFF),
                guard_segment(true, true, "__TEXT", VMADDR_MAPPED_64),
                guard_main(true, 0x10),
            ],
        );
        let info = parse_macho(&data).expect("parsed without the entry point");
        assert!(info.truncated);
    }

    /// X7: data from before MS-8 (no `extents`, no `unmapped`) deserialises.
    #[test]
    fn macho_info_without_extents_deserialises() {
        let json = r#"{"is_64bit":true,"cpu_type":"arm64","file_type":"execute","sections":[],"imports":[],
            "slices":[{"cpu_type":"arm64","file_type":"execute","first_section":0,"section_count":0,
            "segment_count":1,"dylib_count":1,"has_thread_command":false,"has_wx_segment":false}]}"#;
        let info: MachOInfo = serde_json::from_str(json).expect("MachOInfo JSON from before MS-8");
        assert_eq!(info.slices[0].extents, Vec::<MachOExtent>::new());
        assert_eq!(info.unmapped, Vec::<MachOExtent>::new());
    }

    /// X8: with the file's full 2,048 sections the extent count stays bounded by the
    /// interval count, and the extents still add up to the file length.
    #[test]
    fn extents_stay_bounded_at_2048_sections() {
        let per_segment = [255usize, 255, 255, 255, 255, 255, 255, 255, 8];
        let nsections: usize = per_segment.iter().sum();
        assert_eq!(nsections, MAX_SECTIONS);
        let cmds_len: usize = per_segment.iter().map(|n| 72 + 80 * n).sum();
        let base = (32 + cmds_len + 0xFFF) & !0xFFF;
        let mut cmds = Vec::new();
        let mut next = 0usize;
        for &n in &per_segment {
            let start = base + 32 * next;
            let names: Vec<String> = (0..n).map(|i| format!("s{i}")).collect();
            let specs: Vec<(&str, usize, usize, u32)> = names
                .iter()
                .enumerate()
                .map(|(i, name)| (name.as_str(), base + 32 * (next + i), 16, 0))
                .collect();
            cmds.push(segment64_at("__DATA", start, 32 * n, &specs));
            next += n;
        }
        let len = base + 32 * nsections;
        let mut data = macho64(&cmds, len);
        data[base..].copy_from_slice(&noise(32 * nsections, 13, 0xFF));
        let info = parse_macho(&data).expect("well-formed image");
        assert_eq!(info.sections.len(), MAX_SECTIONS);
        assert!(!info.truncated);
        let intervals = MAX_SECTIONS + per_segment.len();
        let extents = info.slices[0].extents.len();
        assert!(extents <= 2 * (2 * intervals + 1), "{extents} extents");
        assert!(extents >= MAX_SECTIONS, "{extents} extents");
    }
}
