//! The harness's own file-type classifier (design 8.2), driven by
//! `corpus/types.toml`, and the platform rule of 8.3.

use detection_bench_schema::enums::{FileType, Platform};
use serde::Deserialize;

/// Bytes read from the start of a file for classification.
pub const HEAD: usize = 4096;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    bucket: FileType,
    #[serde(default)]
    magic: Option<String>,
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    contains: Option<String>,
    #[serde(default)]
    window: Option<usize>,
    #[serde(default)]
    shebang: Vec<String>,
    #[serde(default)]
    extension: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTable {
    schema: String,
    rule: Vec<RawRule>,
}

#[derive(Debug, Clone)]
struct Rule {
    bucket: FileType,
    magic: Option<Vec<u8>>,
    offset: usize,
    contains: Option<Vec<u8>>,
    window: usize,
    shebang: Vec<String>,
    extension: Vec<String>,
}

/// A loaded classifier table.
#[derive(Debug, Clone)]
pub struct Classifier {
    rules: Vec<Rule>,
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            s.get(i..i + 2)
                .and_then(|p| u8::from_str_radix(p, 16).ok())
                .ok_or_else(|| "bad hex".to_owned())
        })
        .collect()
}

impl Classifier {
    /// Parses a `prx-bench-types/1` table.
    pub fn parse(text: &str) -> Result<Self, String> {
        let raw: RawTable = toml::from_str(text).map_err(|_| "types table does not parse".to_owned())?;
        if raw.schema != "prx-bench-types/1" {
            return Err("types table schema mismatch".into());
        }
        let mut rules = Vec::with_capacity(raw.rule.len());
        for r in raw.rule {
            let rule = Rule {
                bucket: r.bucket,
                magic: r.magic.as_deref().map(unhex).transpose()?,
                offset: r.offset,
                contains: r.contains.as_deref().map(unhex).transpose()?,
                window: r.window.unwrap_or(HEAD).min(HEAD),
                shebang: r.shebang,
                extension: r.extension,
            };
            if rule.magic.is_none() && rule.contains.is_none() && rule.shebang.is_empty() && rule.extension.is_empty() {
                return Err("rule without a condition".into());
            }
            rules.push(rule);
        }
        Ok(Self { rules })
    }

    /// Classifies by the first bytes, the lineage's file name, and the
    /// source's own type string as a last resort.
    pub fn classify(&self, head: &[u8], file_name: Option<&str>, source_file_type: Option<&str>) -> FileType {
        let interp = shebang_interpreter(head);
        let ext = file_name
            .and_then(|n| n.rsplit_once('.'))
            .map(|(_, e)| e.to_ascii_lowercase());
        for r in &self.rules {
            if let Some(m) = &r.magic
                && head.get(r.offset..r.offset + m.len()) != Some(m.as_slice())
            {
                continue;
            }
            if let Some(c) = &r.contains {
                let window = head.get(..r.window.min(head.len())).unwrap_or_default();
                if c.is_empty() || !window.windows(c.len()).any(|w| w == c.as_slice()) {
                    continue;
                }
            }
            if !r.shebang.is_empty() && !interp.as_ref().is_some_and(|i| r.shebang.iter().any(|s| s == i)) {
                continue;
            }
            if !r.extension.is_empty() && !ext.as_ref().is_some_and(|e| r.extension.iter().any(|x| x == e)) {
                continue;
            }
            return r.bucket;
        }
        source_file_type.map_or(FileType::Other, from_source_type)
    }
}

/// The interpreter base name of a `#!` line, through `env` if present.
fn shebang_interpreter(head: &[u8]) -> Option<String> {
    let line = head.strip_prefix(b"#!")?;
    let end = line
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or_else(|| line.len().min(256));
    let line = std::str::from_utf8(line.get(..end)?).ok()?;
    let mut words = line.split_whitespace();
    let first = words.next()?;
    let base = first.rsplit('/').next()?;
    let name = if base == "env" {
        words.find(|w| !w.starts_with('-'))?.rsplit('/').next()?
    } else {
        base
    };
    // `python3.11` counts as `python3`.
    let trimmed = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let digits = name.get(trimmed.len()..).unwrap_or_default();
    let major = digits.split('.').next().unwrap_or_default();
    Some(format!("{trimmed}{major}"))
}

/// Maps a source's own type string (`MalwareBazaar` `file_type`).
fn from_source_type(s: &str) -> FileType {
    match s {
        "elf" => FileType::Elf,
        "macho" | "mach-o" => FileType::Macho,
        "exe" | "dll" | "pe" => FileType::Pe,
        "sh" | "bash" => FileType::Shell,
        "py" | "python" => FileType::Python,
        "js" | "javascript" => FileType::Javascript,
        "doc" | "xls" | "ppt" | "msi" => FileType::OfficeOle,
        "docx" | "xlsx" | "xlsm" | "docm" | "pptx" | "pptm" => FileType::OfficeOoxml,
        "rtf" => FileType::Rtf,
        "pdf" => FileType::Pdf,
        "zip" | "rar" | "7z" | "gz" | "tar" | "xz" => FileType::Archive,
        "dmg" | "pkg" | "deb" | "rpm" => FileType::Installer,
        _ => FileType::Other,
    }
}

/// Platform from the file type, then the source tags, then the manifest
/// (design 8.3).
pub fn platform(file_type: FileType, tags: &[&str], manifest: Platform) -> Platform {
    match file_type {
        FileType::Elf => return Platform::Linux,
        FileType::Macho => return Platform::Macos,
        FileType::Pe => return Platform::Windows,
        _ => {}
    }
    if tags.iter().any(|t| matches!(*t, "linux" | "elf")) {
        Platform::Linux
    } else if tags.iter().any(|t| matches!(*t, "macos" | "osx" | "apple")) {
        Platform::Macos
    } else if tags.iter().any(|t| matches!(*t, "windows" | "win32" | "win64")) {
        Platform::Windows
    } else {
        manifest
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn table() -> Classifier {
        Classifier::parse(include_str!("../../corpus/types.toml")).unwrap()
    }

    #[test]
    fn repository_table_classifies_known_shapes() {
        let c = table();
        assert_eq!(c.classify(b"\x7fELF\x02\x01", None, None), FileType::Elf);
        assert_eq!(c.classify(b"\xcf\xfa\xed\xfe", None, None), FileType::Macho);
        assert_eq!(c.classify(b"MZ\x90\x00", None, None), FileType::Pe);
        assert_eq!(c.classify(b"#!/bin/sh\necho", None, None), FileType::Shell);
        assert_eq!(c.classify(b"#!/usr/bin/env python3.11\n", None, None), FileType::Python);
        assert_eq!(
            c.classify(b"#!/usr/bin/env -S node\n", None, None),
            FileType::Javascript
        );
        assert_eq!(c.classify(b"%PDF-1.7", None, None), FileType::Pdf);
        assert_eq!(c.classify(b"GGUF\x03\0\0\0", None, None), FileType::ModelGguf);
        assert_eq!(c.classify(b"plain text", Some("x/run.js"), None), FileType::Javascript);
        assert_eq!(c.classify(b"plain text", None, Some("py")), FileType::Python);
        assert_eq!(c.classify(b"plain text", None, None), FileType::Other);
        let mut tar = vec![0u8; 512];
        tar[257..262].copy_from_slice(b"ustar");
        assert_eq!(c.classify(&tar, None, None), FileType::Archive);
        let mut ooxml = b"PK\x03\x04".to_vec();
        ooxml.extend_from_slice(b"....[Content_Types].xml");
        assert_eq!(c.classify(&ooxml, None, None), FileType::OfficeOoxml);
    }

    #[test]
    fn table_rejects_rule_without_condition() {
        assert!(Classifier::parse("schema = \"prx-bench-types/1\"\n[[rule]]\nbucket = \"elf\"\n").is_err());
        assert!(Classifier::parse("schema = \"x\"\nrule = []\n").is_err());
    }

    #[test]
    fn platform_rule() {
        assert_eq!(platform(FileType::Elf, &[], Platform::Any), Platform::Linux);
        assert_eq!(platform(FileType::Shell, &["macos"], Platform::Any), Platform::Macos);
        assert_eq!(platform(FileType::Pdf, &[], Platform::Windows), Platform::Windows);
    }
}
