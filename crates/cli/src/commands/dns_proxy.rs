//! CLI handler for the `sd dns-proxy` command.

use std::path::Path;

use anyhow::{Context, Result};
use colored::Colorize;

use prx_sd_realtime::dns_proxy::{DnsProxy, DnsProxyConfig};

/// What `sd dns-proxy` does not do on an untrusted data directory.
const LOADS_NOTHING: &str = "loads no filter list from it and writes nothing into it";

/// Run the local DNS proxy with adblock + IOC + custom blocklist filtering.
///
/// The filter lists (`adblock/`, `dns_blocklist.txt`, `ioc_domains.txt`)
/// come from the data directory, and the adblock cache is refreshed into
/// it, so a data directory that is not trusted is refused with exit status
/// 2 before anything is read (P008 batch 2b-F2, audit FU-2); a trusted one
/// is used through the directory the decision judged.
pub async fn run(listen: &str, upstream: &str, log_path: &str, data_dir: &Path) -> Result<()> {
    let trust = super::decide_data_dir(data_dir);
    let work = super::require_trusted_data_dir(&trust, "dns-proxy", LOADS_NOTHING);
    let listen_addr = listen
        .parse()
        .with_context(|| format!("invalid listen address: {listen}"))?;
    let upstream_addr = upstream
        .parse()
        .with_context(|| format!("invalid upstream address: {upstream}"))?;

    let config = DnsProxyConfig {
        listen_addr,
        upstream_dns: upstream_addr,
        log_path: log_path.into(),
    };

    println!(
        "{} Starting DNS proxy (listen={}, upstream={}, log={})",
        ">>>".cyan().bold(),
        listen,
        upstream,
        log_path,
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
