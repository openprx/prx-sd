//! `sd tui`: the interactive terminal interface (crate `prx-sd-tui`).

use anyhow::Result;

/// Run the TUI and exit with its status: 0 on quit, 130 on `Ctrl-C`,
/// `128 + signal` on a signal, 2 when it refuses to start (no terminal,
/// `TERM=dumb`), 1 on failure. The error message is already translated and
/// is printed after the terminal has been restored.
pub async fn run(opts: prx_sd_tui::TuiOptions) -> Result<()> {
    match prx_sd_tui::run(opts).await {
        Ok(status) if status.code() == 0 => Ok(()),
        Ok(status) => std::process::exit(status.code()),
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(err.exit_code());
        }
    }
}
