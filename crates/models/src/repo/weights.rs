//! Extension and content mismatch (PM-REPO-007), unexpected executables
//! (PM-REPO-008) and formats this version does not analyse (PM-REPO-012): the
//! judgements that need only a file name and the first bytes.

use crate::detect::head::{HEAD_LEN, HeadClass, HeadMagic, HeadVerdict, PE_SIGNATURE, classify_head};

/// Lower-case extension of a base name, without the dot.
pub fn extension(name: &str) -> Option<String> {
    let base = base_name(name);
    let (stem, ext) = base.rsplit_once('.')?;
    (!stem.is_empty()).then(|| ext.to_ascii_lowercase())
}

/// The last path component of `name`.
pub fn base_name(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

/// Extensions of files that are weights by name.
const WEIGHTS: [&str; 15] = [
    "safetensors",
    "gguf",
    "ggml",
    "onnx",
    "npy",
    "npz",
    "pt",
    "pth",
    "bin",
    "ckpt",
    "h5",
    "keras",
    "pkl",
    "pickle",
    "pb",
];

/// Weights formats that are zip archives by construction.
const ZIP_WEIGHTS: [&str; 5] = ["pt", "pth", "bin", "ckpt", "npz"];

/// Whether the name says "model weights".
pub fn is_weights_name(name: &str) -> bool {
    extension(name).is_some_and(|e| WEIGHTS.contains(&e.as_str()))
}

/// Resolves the first bytes of a file: the magic, with a PE confirmed by one
/// more read through `read_signature` (the 4 bytes at `e_lfanew`).
pub fn head_magic<E>(
    head: &[u8],
    file_len: u64,
    mut read_signature: impl FnMut(u64) -> Result<Option<[u8; 4]>, E>,
) -> Result<Option<HeadMagic>, E> {
    let head = head.get(..head.len().min(HEAD_LEN)).unwrap_or_default();
    match classify_head(head, file_len) {
        HeadVerdict::Hit(m) => Ok(Some(m)),
        HeadVerdict::Inert => Ok(None),
        HeadVerdict::ConfirmPe { e_lfanew } => {
            let sig = read_signature(e_lfanew)?;
            Ok((sig == Some(PE_SIGNATURE)).then_some(HeadMagic::Pe))
        }
    }
}

/// PM-REPO-007: a file named as weights whose content is an executable, a
/// script, or an archive that the format is not.
pub fn mismatch(name: &str, magic: HeadMagic) -> bool {
    if !is_weights_name(name) {
        return false;
    }
    match magic.class() {
        HeadClass::Executable | HeadClass::Script => true,
        HeadClass::Archive => {
            let zip = matches!(magic, HeadMagic::ZipLocal | HeadMagic::ZipEnd);
            !(zip && extension(name).is_some_and(|e| ZIP_WEIGHTS.contains(&e.as_str())))
        }
        HeadClass::Pickle => false,
    }
}

/// A short label of a magic for evidence.
pub const fn magic_label(magic: HeadMagic) -> &'static str {
    match magic {
        HeadMagic::Elf => "ELF executable",
        HeadMagic::MachO | HeadMagic::MachOFat => "Mach-O executable",
        HeadMagic::Pe => "PE executable",
        HeadMagic::ZipLocal | HeadMagic::ZipCentral | HeadMagic::ZipEnd => "zip archive",
        HeadMagic::SevenZip => "7z archive",
        HeadMagic::Rar => "rar archive",
        HeadMagic::Gzip => "gzip archive",
        HeadMagic::Bzip2 => "bzip2 archive",
        HeadMagic::Xz => "xz archive",
        HeadMagic::Cab => "cab archive",
        HeadMagic::Shebang => "shebang script",
        HeadMagic::Batch => "batch script",
        HeadMagic::Html => "html or script markup",
        HeadMagic::Php => "php script",
        HeadMagic::Pickle => "pickle stream",
    }
}

/// Extensions that name an executable or a script.
#[cfg_attr(not(unix), allow(dead_code))]
const EXECUTABLE_SUFFIXES: [&str; 17] = [
    "exe", "dll", "so", "dylib", "bat", "cmd", "ps1", "sh", "vbs", "js", "jar", "msi", "scr", "com", "hta", "lnk",
    "elf",
];

/// File name prefixes of the Python modules a repository ships for
/// `trust_remote_code` loading, and the inference-handler convention.
#[cfg_attr(not(unix), allow(dead_code))]
const RUNTIME_PY_PREFIXES: [&str; 11] = [
    "modeling_",
    "configuration_",
    "tokenization_",
    "processing_",
    "image_processing_",
    "feature_extraction_",
    "video_processing_",
    "modular_",
    "__init__",
    "handler",
    "pipeline",
];

/// PM-REPO-008 by name alone: an executable suffix, or a Python file outside
/// the runtime layouts. `referenced` is true when a sibling config's
/// `auto_map` names the file.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn unexpected_by_name(name: &str, referenced: bool) -> bool {
    let Some(ext) = extension(name) else {
        return false;
    };
    if ext == "llamafile" {
        return false;
    }
    if ext == "py" {
        let base = base_name(name);
        return !(referenced || RUNTIME_PY_PREFIXES.iter().any(|p| base.starts_with(p)));
    }
    EXECUTABLE_SUFFIXES.contains(&ext.as_str())
}

/// Whether the head of a file that is not weights is an executable or script.
#[cfg_attr(not(unix), allow(dead_code))]
pub const fn unexpected_by_magic(magic: HeadMagic) -> bool {
    matches!(magic.class(), HeadClass::Executable | HeadClass::Script)
}

/// Formats identified by name only (plan 1.2): reported as "format not
/// analysed", never as clean by analysis.
const NOT_ANALYSED: [&str; 17] = [
    "tflite",
    "mlmodel",
    "mlpackage",
    "pdparams",
    "pdmodel",
    "pdiparams",
    "params",
    "engine",
    "plan",
    "pte",
    "mar",
    "rds",
    "rdata",
    "pmml",
    "nemo",
    "ubj",
    "cbm",
];

/// PM-REPO-012 by name.
pub fn not_analysed(name: &str) -> bool {
    extension(name).is_some_and(|e| NOT_ANALYSED.contains(&e.as_str()))
}
