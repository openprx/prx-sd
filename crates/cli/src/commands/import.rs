//! Import hash signatures from blocklist files into the signature database.

use std::path::Path;

use anyhow::{Context, Result};
use colored::Colorize;

pub fn run(blocklist_path: &Path, data_dir: &Path) -> Result<()> {
    // One trust decision (audit R2-2): an untrusted data directory is
    // refused before anything is read or written; otherwise every write goes
    // below the directory it judged, never through the path as given.
    let trust = super::decide_data_dir(data_dir);
    super::require_writable_data_dir(&trust, "import");
    // Through the gate (design 16.4): a database that fails the entry check
    // is refused with exit status 2.
    let db = super::require_signature_db(&trust, "import")?;

    let content = std::fs::read_to_string(blocklist_path)
        .with_context(|| format!("failed to read {}", blocklist_path.display()))?;

    // The same routing as `sd update` and the SDK set import: each hash goes
    // to the table of its hex length (32 MD5, 40 SHA-1, 64 SHA-256).
    let parsed = prx_sd_signatures::parse_hash_list(&content);
    if parsed.rejected > 0 {
        eprintln!(
            "{} skipped {} line(s): the hash is not hex, or not 32 (MD5), 40 (SHA-1) or 64 (SHA-256) digits long",
            "warning:".yellow(),
            parsed.rejected
        );
    }

    if parsed.entries.is_empty() {
        println!("No valid entries found in {}", blocklist_path.display());
        return Ok(());
    }

    let counts = db.import_entries(&parsed.entries)?;
    println!(
        "{} Imported {} hash entries from {} (SHA-256: {}, SHA-1: {}, MD5: {})",
        "success:".green().bold(),
        counts.total(),
        blocklist_path.display(),
        counts.sha256,
        counts.sha1,
        counts.md5
    );

    let stats = db.get_stats()?;
    println!(
        "  Database now has {} SHA-256, {} SHA-1 and {} MD5 entries",
        stats.hash_count, stats.sha1_count, stats.md5_count
    );

    Ok(())
}
