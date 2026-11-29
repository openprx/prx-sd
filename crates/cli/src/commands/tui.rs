//! `sd tui`: the interactive terminal interface (crate `prx-sd-tui`).

use std::path::Path;

use anyhow::Result;

/// Run the TUI and exit with its status: 0 on quit, 130 on `Ctrl-C`,
/// `128 + signal` on a signal, 2 when it refuses to start (no terminal,
/// `TERM=dumb`, an unusable terminal), 1 on failure. The error message is
/// already translated and is printed after the terminal has been restored.
///
/// The terminal checks come first, so a refusal leaves no trace. Only then
/// is the data directory prepared (created, first-run set-up) through
/// `prepare_data_dir`, and never with `--read-only`, which writes nothing.
pub async fn run(opts: prx_sd_tui::TuiOptions, prepare_data_dir: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    if let Err(err) = prx_sd_tui::preflight(&opts) {
        exit_with(&err);
    }
    if !opts.read_only {
        prepare_data_dir(&opts.data_dir)?;
    }
    match prx_sd_tui::run(opts).await {
        Ok(status) if status.code() == 0 => Ok(()),
        Ok(status) => std::process::exit(status.code()),
        Err(err) => exit_with(&err),
    }
}

fn exit_with(err: &prx_sd_tui::TuiError) -> ! {
    eprintln!("{err}");
    std::process::exit(err.exit_code());
}
