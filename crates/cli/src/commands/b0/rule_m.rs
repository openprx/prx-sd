//! Rule M (design 3.7): what counts as a destructive change, and the per
//! tree windows that stop a tree on mass encryption, overwrite or deletion.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use prx_sd_trust::tuning::RuleM;

/// The type of a file's content, from its first bytes. Coarse on purpose:
/// it only has to tell a document or a picture from ciphertext.
pub fn type_id(head: &[u8]) -> &'static str {
    let starts = |m: &[u8]| head.starts_with(m);
    let at = |o: usize, m: &[u8]| head.get(o..o + m.len()) == Some(m);
    if starts(b"\xff\xd8\xff") {
        "jpeg"
    } else if starts(b"\x89PNG\r\n\x1a\n") {
        "png"
    } else if starts(b"GIF8") {
        "gif"
    } else if starts(b"%PDF") {
        "pdf"
    } else if starts(b"PK\x03\x04") || starts(b"PK\x05\x06") {
        "zip"
    } else if starts(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        "ole2"
    } else if starts(b"Rar!") {
        "rar"
    } else if starts(b"7z\xbc\xaf\x27\x1c") {
        "7z"
    } else if starts(b"\x1f\x8b") {
        "gzip"
    } else if starts(b"BZh") {
        "bzip2"
    } else if starts(b"\xfd7zXZ\x00") {
        "xz"
    } else if starts(b"\x28\xb5\x2f\xfd") {
        "zstd"
    } else if starts(b"ID3") || (head.first() == Some(&0xff) && head.get(1).is_some_and(|b| b & 0xe0 == 0xe0)) {
        "mp3"
    } else if at(4, b"ftyp") {
        "mp4"
    } else if starts(b"RIFF") && at(8, b"WEBP") {
        "webp"
    } else if starts(b"RIFF") && at(8, b"WAVE") {
        "wav"
    } else if starts(b"RIFF") {
        "riff"
    } else if starts(b"fLaC") {
        "flac"
    } else if starts(b"OggS") {
        "ogg"
    } else if starts(b"BM") {
        "bmp"
    } else if starts(b"II*\x00") || starts(b"MM\x00*") {
        "tiff"
    } else if starts(b"SQLite format 3\x00") {
        "sqlite"
    } else if starts(b"\x7fELF") {
        "elf"
    } else if starts(b"{\\rtf") {
        "rtf"
    } else if looks_like_text(head) {
        "text"
    } else {
        "unknown"
    }
}

fn looks_like_text(head: &[u8]) -> bool {
    if head.is_empty() {
        return true;
    }
    let sample = head.get(..head.len().min(4096)).unwrap_or(head);
    if std::str::from_utf8(sample).is_err()
        && std::str::from_utf8(sample.get(..sample.len().saturating_sub(3)).unwrap_or(sample)).is_err()
    {
        return false;
    }
    let control = sample
        .iter()
        .filter(|b| **b < 0x20 && !matches!(**b, b'\n' | b'\r' | b'\t' | 0x0c))
        .count();
    control * 100 <= sample.len()
}

/// Shannon entropy of `bytes` in bits per byte.
#[allow(clippy::cast_precision_loss, reason = "counts of at most 64 KiB")]
pub fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for b in bytes {
        if let Some(c) = counts.get_mut(usize::from(*b)) {
            *c += 1;
        }
    }
    let n = bytes.len() as f64;
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = f64::from(*c) / n;
            -p * p.log2()
        })
        .sum()
}

/// A write to a pre-existing file is destructive (3.7): its type changed and
/// the new content looks random, or it was truncated below the ratio.
#[allow(clippy::cast_precision_loss, reason = "file sizes compared as a ratio")]
pub fn destructive_rewrite(
    rule: &RuleM,
    before_type: &str,
    before_size: u64,
    after_head: &[u8],
    after_size: u64,
) -> bool {
    if before_size > 0 && (after_size as f64) < (before_size as f64) * rule.truncate_ratio {
        return true;
    }
    let span = usize::try_from(rule.entropy_span).unwrap_or(usize::MAX);
    let head = after_head.get(..after_head.len().min(span)).unwrap_or(after_head);
    type_id(head) != before_type && head.len() >= 256 && entropy(head) >= rule.entropy_bits
}

/// A rename of a known document type to an extension the type table does
/// not know (`report.docx` to `report.docx.locked`).
pub fn unknown_extension_rename(from: &str, to: &str) -> bool {
    use prx_sd_trust::documents::doc_type;
    doc_type(from).is_some() && doc_type(to).is_none() && Path(to).has_extension()
}

struct Path<'a>(&'a str);

impl Path<'_> {
    fn has_extension(&self) -> bool {
        self.0
            .rsplit_once('.')
            .is_some_and(|(stem, ext)| !stem.is_empty() && !ext.is_empty())
    }
}

/// The per tree sliding windows.
#[derive(Debug, Default)]
pub struct Windows {
    by_tree: HashMap<u64, VecDeque<Instant>>,
}

impl Windows {
    /// Counts one destructive change of `tree` at `now`; true when the tree
    /// crossed a threshold.
    pub fn add(&mut self, rule: &RuleM, tree: u64, now: Instant) -> bool {
        let q = self.by_tree.entry(tree).or_default();
        q.push_back(now);
        let long = Duration::from_secs(u64::from(rule.window_long_s));
        while q.front().is_some_and(|t| now.duration_since(*t) > long) {
            q.pop_front();
        }
        let short = Duration::from_secs(u64::from(rule.window_short_s));
        let recent = q.iter().filter(|t| now.duration_since(**t) <= short).count();
        recent >= rule.count_short as usize || q.len() >= rule.count_long as usize
    }

    /// Forgets a tree (stopped, or ended).
    pub fn forget(&mut self, tree: u64) {
        self.by_tree.remove(&tree);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prx_sd_trust::tuning::COMPILED_RULE_M;

    fn random(n: usize) -> Vec<u8> {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_le_bytes().first().copied().unwrap_or(0)
            })
            .collect()
    }

    #[test]
    fn encryption_counts_and_same_format_rewrites_do_not() {
        let r = COMPILED_RULE_M;
        let jpeg = [b"\xff\xd8\xff\xe0".as_slice(), &[0u8; 1000]].concat();
        let t = type_id(&jpeg);
        assert_eq!(t, "jpeg");
        assert!(destructive_rewrite(&r, t, 50_000, &random(65_536), 50_016));
        // The same format again (an editor saving a JPEG): not destructive.
        let again = [b"\xff\xd8\xff\xe0".as_slice(), &random(60_000)].concat();
        assert!(!destructive_rewrite(&r, t, 50_000, &again, 60_004));
        // Text rewritten as text.
        assert!(!destructive_rewrite(
            &r,
            "text",
            1000,
            b"hello world, edited\n",
            20 * 50
        ));
        // Truncation below 10 %.
        assert!(destructive_rewrite(&r, "text", 10_000, b"x", 1));
    }

    #[test]
    fn renames_to_unknown_extensions_count() {
        assert!(unknown_extension_rename("report.docx", "report.docx.locked"));
        assert!(!unknown_extension_rename("report.docx", "report-final.docx"));
        assert!(
            !unknown_extension_rename("notes", "notes.bak2"),
            "not a known document before"
        );
    }

    #[test]
    fn windows_cross_at_ten_in_thirty_seconds() {
        let r = COMPILED_RULE_M;
        let mut w = Windows::default();
        let t0 = Instant::now();
        for i in 0..9 {
            assert!(!w.add(&r, 1, t0 + Duration::from_millis(i * 100)));
        }
        assert!(w.add(&r, 1, t0 + Duration::from_secs(1)));
        assert!(!w.add(&r, 2, t0), "another tree has its own window");
        let mut slow = Windows::default();
        let mut crossed = false;
        for i in 0..30 {
            crossed = slow.add(&r, 3, t0 + Duration::from_secs(i * 9));
        }
        assert!(crossed, "30 within five minutes");
    }
}
