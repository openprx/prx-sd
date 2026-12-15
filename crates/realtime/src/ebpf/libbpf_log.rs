//! libbpf's messages, and the programs whose load the kernel refused.
//!
//! The messages go to standard error as libbpf would write them; the names
//! let a loader tell which program failed, which libbpf-rs's error (the
//! code alone) does not.

use std::io::Write as _;

use libbpf_rs::PrintLevel;

/// Programs whose load failed since the last [`take_failed`].
static FAILED: parking_lot::Mutex<Vec<String>> = parking_lot::Mutex::new(Vec::new());

/// The most names kept between two takes.
const FAILED_MAX: usize = 64;

#[expect(
    clippy::needless_pass_by_value,
    reason = "the signature is libbpf-rs's PrintCallback"
)]
fn print(_level: PrintLevel, msg: String) {
    let _ = std::io::stderr().write_all(msg.as_bytes());
    if let Some(name) = failed_program(&msg) {
        let mut f = FAILED.lock();
        if f.len() < FAILED_MAX {
            f.push(name.to_owned());
        }
    }
}

/// The program named by libbpf's "prog 'NAME': failed to load" line.
fn failed_program(msg: &str) -> Option<&str> {
    let rest = msg.trim_start().strip_prefix("libbpf: prog '")?;
    let (name, tail) = rest.split_once("': ")?;
    tail.starts_with("failed to load").then_some(name)
}

/// Routes libbpf's messages through this module (once per process).
pub fn install() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        libbpf_rs::set_print(Some((PrintLevel::Info, print)));
    });
}

/// The programs whose load failed since the last call, in order.
pub fn take_failed() -> Vec<String> {
    std::mem::take(&mut *FAILED.lock())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_failed_program_is_read_from_the_libbpf_line() {
        assert_eq!(
            failed_program("libbpf: prog 'mem_t1_irename_lsm': failed to load: -E2BIG\n"),
            Some("mem_t1_irename_lsm")
        );
        assert_eq!(
            failed_program("libbpf: prog 'x': BPF program load failed: -E2BIG\n"),
            None
        );
        assert_eq!(failed_program("libbpf: failed to load object 'taint'\n"), None);
    }
}
