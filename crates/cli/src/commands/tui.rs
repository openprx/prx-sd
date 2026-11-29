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
    if let Err(err) = before_start(&opts, prx_sd_tui::preflight, prepare_data_dir)? {
        exit_with(&err);
    }
    finish(prx_sd_tui::run(opts).await)
}

/// End the process with the TUI's exit code, explicitly, for every outcome
/// (quit, `Ctrl-C`, a signal, an error). The runtime is never dropped on
/// this path, so a blocking task still in flight (an SDK call stuck in the
/// kernel) cannot keep the process alive after the terminal is restored.
fn finish(result: Result<prx_sd_tui::ExitStatus, prx_sd_tui::TuiError>) -> ! {
    match result {
        Ok(status) => {
            use std::io::Write as _;
            let _ = std::io::stdout().flush();
            std::process::exit(status.code())
        }
        Err(err) => exit_with(&err),
    }
}

/// The steps before the TUI starts, in order: the terminal checks
/// (`preflight`, which writes nothing), then, unless `--read-only`, the
/// data-directory set-up. The inner error is the refusal.
fn before_start<E>(
    opts: &prx_sd_tui::TuiOptions,
    preflight: impl FnOnce(&prx_sd_tui::TuiOptions) -> Result<(), E>,
    prepare_data_dir: impl FnOnce(&Path) -> Result<()>,
) -> Result<Result<(), E>> {
    if let Err(refusal) = preflight(opts) {
        return Ok(Err(refusal));
    }
    if !opts.read_only {
        prepare_data_dir(&opts.data_dir)?;
    }
    Ok(Ok(()))
}

fn exit_with(err: &prx_sd_tui::TuiError) -> ! {
    eprintln!("{err}");
    std::process::exit(err.exit_code());
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use super::*;

    const CHILD: &str = "SD_TUI_FINISH_CHILD";

    /// The process ends when the TUI returns even though a blocking task is
    /// stuck (as a status call blocked in the kernel would be): the test
    /// runs itself as a child that starts such a task and calls `finish`;
    /// returning normally instead would drop the runtime, which waits for
    /// the task for an hour.
    #[test]
    fn process_exits_when_tui_returns_with_blocking_work_in_flight() {
        if std::env::var_os(CHILD).is_some() {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            runtime.block_on(async {
                let _stuck = tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_secs(3600)));
                tokio::time::sleep(Duration::from_millis(50)).await;
                finish(Ok(prx_sd_tui::ExitStatus::Signal(15)));
            });
        }
        let name = "commands::tui::tests::process_exits_when_tui_returns_with_blocking_work_in_flight";
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--test-threads=1", "--quiet"])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() > Duration::from_secs(20) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the process did not exit with a blocking task in flight");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(status.code(), Some(143));
    }

    /// The data directory is prepared only after the terminal checks passed,
    /// and never with `--read-only`.
    #[test]
    fn data_dir_prepared_only_after_terminal_checks_and_not_read_only() {
        let prepared = Cell::new(0);
        let prepare = |_: &Path| {
            prepared.set(prepared.get() + 1);
            Ok(())
        };
        let mut opts = prx_sd_tui::TuiOptions::new(PathBuf::from("/nonexistent/sd-tui-test"));
        for read_only in [false, true] {
            opts.read_only = read_only;
            let refused = before_start(&opts, |_| Err("refused"), prepare).unwrap();
            assert_eq!(refused, Err("refused"));
            assert_eq!(prepared.get(), 0, "prepared before the terminal checks");
        }
        opts.read_only = true;
        assert_eq!(before_start(&opts, |_| Ok::<(), ()>(()), prepare).unwrap(), Ok(()));
        assert_eq!(prepared.get(), 0, "prepared with --read-only");
        opts.read_only = false;
        assert_eq!(before_start(&opts, |_| Ok::<(), ()>(()), prepare).unwrap(), Ok(()));
        assert_eq!(prepared.get(), 1);
    }
}
