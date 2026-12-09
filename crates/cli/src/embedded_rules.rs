//! Embedded hash signatures that ship with the binary.
//!
//! The built-in YARA rules are compiled from the binary by the engine
//! (`prx_sd_signatures::embedded`, P008 batch 2 design 5.1); no rule file is
//! written to the data directory. This module keeps the embedded SHA-256
//! blocklist, imported into an empty signature database on first run.

use anyhow::{Context, Result};
use prx_sd_core::{DataDirTrust, SignatureDbOpen};

/// Import the embedded hashes ([`prx_sd_signatures::embedded_sha256_entries`])
/// into the signature database of the data directory `trust` judged,
/// opened through the gate of design 16.4. Skips if the database already
/// has entries (avoids re-importing on every run). An error when the gate
/// does not open it.
pub fn import_embedded_hashes(trust: &DataDirTrust) -> Result<usize> {
    let db = match prx_sd_core::open_signature_db(trust)
        .context("failed to open signature database for embedded hash import")?
    {
        SignatureDbOpen::Opened(db) => db,
        SignatureDbOpen::NotUsed {
            detail: Some(detail), ..
        } => {
            anyhow::bail!(
                "signature database not opened: {}",
                prx_sd_core::describe_detail(detail)
            )
        }
        SignatureDbOpen::NotUsed { detail: None, .. } => {
            anyhow::bail!("signature database not opened: data directory not trusted")
        }
    };

    // Skip if database already has hashes (user already ran import or update).
    let stats = db.get_stats().context("failed to read database stats")?;
    if stats.hash_count > 0 {
        return Ok(0);
    }

    let entries = prx_sd_signatures::embedded_sha256_entries();
    if entries.is_empty() {
        return Ok(0);
    }

    let count = db.import_hashes(&entries).context("failed to import embedded hashes")?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn embedded_hashes_import_once() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let trust = DataDirTrust::assess(tmp.path());
        if !trust.is_trusted() {
            return;
        }
        let imported = import_embedded_hashes(&trust).expect("import");
        // Design 16.8 f3-7: every line of the moved list, as before the move.
        assert!(imported > 0);
        assert_eq!(imported, prx_sd_signatures::embedded_sha256_entries().len());
        assert_eq!(import_embedded_hashes(&trust).expect("import again"), 0);
    }

    /// Design 16.4: the first-run import goes through the gate, so an
    /// untrusted data directory or a failed entry check opens nothing.
    #[cfg(unix)]
    #[test]
    fn embedded_hashes_import_goes_through_the_gate() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = import_embedded_hashes(&DataDirTrust::assess(tmp.path())).unwrap_err();
        assert!(format!("{err:#}").contains("data directory not trusted"), "{err:#}");
        assert!(!tmp.path().join("signatures").exists());

        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let trust = DataDirTrust::assess(tmp.path());
        if !trust.is_trusted() {
            return;
        }
        let sig = tmp.path().join("signatures");
        std::fs::create_dir(&sig).unwrap();
        std::fs::set_permissions(&sig, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = import_embedded_hashes(&trust).unwrap_err();
        assert!(
            format!("{err:#}").contains("signatures/ is writable by group or others"),
            "{err:#}"
        );
        assert_eq!(std::fs::read_dir(&sig).unwrap().count(), 0);
    }
}
