//! CLI handler for the `sd dns-proxy` command.

use std::path::Path;

use anyhow::{Context, Result};
use colored::Colorize;

use prx_sd_realtime::dns_proxy::{DnsProxy, DnsProxyConfig};

use crate::output::untrusted_path;

/// What `sd dns-proxy` does not do on an untrusted data directory.
const LOADS_NOTHING: &str = "loads no filter list from it and writes nothing into it";

/// Name of the query log in the data directory: the default of
/// `--log-path`.
const QUERY_LOG: &str = "dns-proxy.log";

/// Run the local DNS proxy with adblock + IOC + custom blocklist filtering.
///
/// The filter lists (`adblock/`, `dns_blocklist.txt`, `ioc_domains.txt`)
/// come from the data directory, and the adblock cache is refreshed into
/// it, so a data directory that is not trusted is refused with exit status
/// 2 before anything is read (P008 batch 2b-F2, audit FU-2); a trusted one
/// is used through the directory the decision judged.
///
/// The query log goes to `log_path`, by default [`QUERY_LOG`] in the judged
/// directory (P008 batch 2b-F2, audit F-1: never a fixed name in a
/// directory every user can write). It is opened once, before the proxy
/// starts, by [`open_query_log`], and a log that is not safe to append to
/// stops the command.
pub async fn run(listen: &str, upstream: &str, log_path: Option<&Path>, data_dir: &Path) -> Result<()> {
    let trust = super::decide_data_dir(data_dir);
    let work = super::require_trusted_data_dir(&trust, "dns-proxy", LOADS_NOTHING);
    let listen_addr = listen
        .parse()
        .with_context(|| format!("invalid listen address: {listen}"))?;
    let upstream_addr = upstream
        .parse()
        .with_context(|| format!("invalid upstream address: {upstream}"))?;

    let log_path = log_path.map_or_else(|| work.join(QUERY_LOG), Path::to_path_buf);
    let log_path = std::path::absolute(&log_path).context("failed to resolve the query log path")?;
    let log = open_query_log(&log_path)?;

    let config = DnsProxyConfig {
        listen_addr,
        upstream_dns: upstream_addr,
        log: Some(log),
    };

    println!(
        "{} Starting DNS proxy (listen={}, upstream={}, log={})",
        ">>>".cyan().bold(),
        listen,
        upstream,
        untrusted_path(log_path.as_os_str()),
    );
    println!(
        "{} Filter engines: adblock + dns_blocklist + ioc_domains",
        ">>>".green().bold(),
    );
    println!("{} Press {} to stop.\n", ">>>".green().bold(), "Ctrl+C".bold());

    // Construct and run DnsProxy entirely inside a dedicated OS thread.
    // adblock::Engine contains Rc (not Send), so the proxy cannot be
    // moved across threads — it must be created where it runs.
    let data_dir_owned = work.to_path_buf();
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let result = DnsProxy::new(config, &data_dir_owned)
            .context("failed to initialise DNS proxy")
            .and_then(|proxy| proxy.run());
        let _ = tx.send(result);
    });
    rx.await.context("DNS proxy thread terminated unexpectedly")?
}

/// Why an opened query log is not used: `None` when it is a regular file
/// with one name, owned by `euid`. A hard link (more than one name) could
/// be another file of the system, and a file of another user may be read
/// by that user (audit F-1).
#[cfg(unix)]
const fn query_log_refusal(is_file: bool, links: u64, owner: u32, euid: u32) -> Option<&'static str> {
    if !is_file {
        Some("it is not a regular file")
    } else if links != 1 {
        Some("it has more than one name (a hard link)")
    } else if owner != euid {
        Some("it is owned by another user")
    } else {
        None
    }
}

/// Open the query log `path` (absolute) for appending, creating it with
/// mode 0600 when it does not exist. Its directory is reached from `/`
/// without following a link in a directory another user can change, the
/// name itself is opened without following a link, and the opened file
/// must pass [`query_log_refusal`]; otherwise the error says why and
/// nothing is written (audit F-1).
#[cfg(unix)]
fn open_query_log(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::MetadataExt as _;

    use prx_sd_safefs::fsat::{self, OpenFileError};

    let shown = untrusted_path(path.as_os_str());
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        anyhow::bail!("query log {shown} names no file");
    };
    let euid = fsat::effective_uid();
    let walked = fsat::walk(parent, euid).map_err(|e| {
        anyhow::anyhow!(
            "cannot open the directory of the query log {shown}: {}",
            crate::output::untrusted_text(&e.to_string())
        )
    })?;
    if !walked.missing.is_empty() {
        anyhow::bail!("the directory of the query log {shown} does not exist");
    }
    let dir = walked.deepest;
    let open_error = |e: OpenFileError| anyhow::anyhow!("cannot open the query log {shown}: {e}");
    let file = match fsat::open_append_nofollow(&dir, name) {
        Ok(file) => file,
        Err(OpenFileError::Missing) => {
            match fsat::create_file_exclusive(&dir, name) {
                // Opened again below with O_APPEND, and checked on that descriptor.
                Ok(created) => drop(created),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(anyhow::anyhow!("cannot create the query log {shown}: {e}")),
            }
            fsat::open_append_nofollow(&dir, name).map_err(open_error)?
        }
        Err(e) => return Err(open_error(e)),
    };
    let meta = file
        .metadata()
        .with_context(|| format!("cannot inspect the query log {shown}"))?;
    if let Some(why) = query_log_refusal(meta.is_file(), meta.nlink(), meta.uid(), euid) {
        anyhow::bail!("the query log {shown} is not used: {why}");
    }
    Ok(file)
}

/// Open the query log `path` for appending (path-based on platforms without
/// the descriptor walk; the default is in the judged data directory).
#[cfg(not(unix))]
fn open_query_log(path: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("cannot open the query log {}", untrusted_path(path.as_os_str())))
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn query_log_refusal_needs_a_regular_file_with_one_name_owned_by_this_user() {
        assert_eq!(query_log_refusal(true, 1, 501, 501), None);
        assert_eq!(query_log_refusal(true, 1, 0, 0), None);
        assert_eq!(query_log_refusal(false, 1, 0, 0), Some("it is not a regular file"));
        assert_eq!(
            query_log_refusal(true, 2, 0, 0),
            Some("it has more than one name (a hard link)")
        );
        // Root never appends to a file another user owns or planted.
        assert_eq!(query_log_refusal(true, 1, 501, 0), Some("it is owned by another user"));
        assert_eq!(query_log_refusal(true, 1, 0, 501), Some("it is owned by another user"));
    }

    #[test]
    fn the_query_log_is_created_private_and_appended_to() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::fs::canonicalize(dir.path()).unwrap().join(QUERY_LOG);
        {
            let mut log = open_query_log(&path).unwrap();
            std::io::Write::write_all(&mut log, b"one\n").unwrap();
        }
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        let mut log = open_query_log(&path).unwrap();
        std::io::Write::write_all(&mut log, b"two\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one\ntwo\n");
    }

    #[test]
    fn a_link_or_a_second_name_at_the_query_log_is_never_written() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let target = root.join("target");
        std::fs::write(&target, "untouched").unwrap();

        // A symbolic link, to an existing file and to a missing one.
        let link = root.join("linked.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = open_query_log(&link).unwrap_err().to_string();
        assert!(err.contains("symbolic link not followed"), "{err}");
        let dangling = root.join("dangling.log");
        std::os::unix::fs::symlink(root.join("created-through-link"), &dangling).unwrap();
        assert!(open_query_log(&dangling).is_err());
        assert!(!root.join("created-through-link").exists());

        // A hard link.
        let hard = root.join("hard.log");
        std::fs::hard_link(&target, &hard).unwrap();
        let err = open_query_log(&hard).unwrap_err().to_string();
        assert!(err.contains("more than one name"), "{err}");

        // A directory, and a missing directory.
        std::fs::create_dir(root.join("dir.log")).unwrap();
        assert!(open_query_log(&root.join("dir.log")).is_err());
        let err = open_query_log(&root.join("absent/x.log")).unwrap_err().to_string();
        assert!(err.contains("does not exist"), "{err}");

        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
    }
}
