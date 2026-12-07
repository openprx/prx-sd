//! `sigs-fetch` (design 2, 4.1): the `prx-sd-signatures` tarball at a pinned commit.
//!
//! It is stored as delivered under `prxsd/<commit>.tar.gz` in `prx-bench-sigs`. The fetcher has no tar or
//! inflate code (4.4), so the tarball is not unpacked here; the `ClamAV` database comes from the separate
//! `freshclam` image.

use std::path::Path;

use detection_bench_schema::canonical::sha256_hex;
use detection_bench_schema::forms::Commit;

use crate::http::Http;
use crate::redact::Redactor;
use crate::store::write_file;

/// The repository, fixed.
pub const REPO: &str = "openprx/prx-sd-signatures";

/// The tarball cap: 2 GiB.
pub const TARBALL_CAP: u64 = 2 << 30;

/// Why `sigs-fetch` failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SigsError {
    #[error("transport")]
    Transport,
    #[error("http_status={0}")]
    HttpStatus(u16),
    #[error("not_gzip")]
    NotGzip,
    #[error("exists")]
    Exists,
    #[error("store")]
    Store,
}

/// Downloads the tarball and returns its SHA-256.
pub async fn fetch<H: Http>(
    http: &H,
    codeload: &str,
    commit: &Commit,
    sigs_root: &Path,
    redactor: &Redactor,
) -> Result<String, SigsError> {
    let target = sigs_root.join("prxsd").join(format!("{commit}.tar.gz"));
    if std::fs::symlink_metadata(&target).is_ok() {
        return Err(SigsError::Exists);
    }
    let url = format!("{codeload}/{REPO}/tar.gz/{commit}");
    let resp = http.get(&url, None, TARBALL_CAP).await.map_err(|e| {
        tracing::warn!(url = %redactor.url(&url), error = %redactor.text(&e.to_string()), "sigs fetch failed");
        SigsError::Transport
    })?;
    if resp.status != 200 {
        return Err(SigsError::HttpStatus(resp.status));
    }
    if !resp.body.starts_with(&[0x1f, 0x8b]) {
        return Err(SigsError::NotGzip);
    }
    write_file(&target, &resp.body, false).map_err(|_| SigsError::Store)?;
    Ok(sha256_hex(&resp.body))
}
