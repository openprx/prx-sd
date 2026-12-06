//! `prx-bench-scan`: package skeleton of design P010-H 4.3. The subcommands of 18.1 are added in batch H1.

use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    let _ = writeln!(
        std::io::stderr(),
        "prx-bench-scan: no subcommand is available in this build"
    );
    ExitCode::from(2)
}
