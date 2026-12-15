//! Per-program verifier sweep of a failed object load (test builds only).
//!
//! With feature `test-hooks`, when a whole object fails to load and
//! `PRX_SD_BPF_SWEEP` is set, each program the plan enabled is loaded alone,
//! with the same configuration, and one `SWEEP <object> <program> ok|FAIL
//! <error>` line per program goes to standard error.
//!
//! libbpf stops at the first program the verifier refuses, so a load failure
//! hides every later program of the object; on a test VM where a run takes an
//! hour, the sweep tells all of them at once.

use std::io::Write as _;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicBool, Ordering};

use libbpf_rs::skel::OpenSkel;

pub static TAINT: AtomicBool = AtomicBool::new(false);
pub static SELFPROT: AtomicBool = AtomicBool::new(false);
pub static STOP: AtomicBool = AtomicBool::new(false);
pub static NET: AtomicBool = AtomicBool::new(false);

/// Fresh object storage for one sweep load. Test builds only; one small leak
/// per program of a failed object, no key material.
#[allow(clippy::disallowed_methods)]
pub fn storage() -> &'static mut MaybeUninit<libbpf_rs::OpenObject> {
    Box::leak(Box::new(MaybeUninit::uninit()))
}

/// Whether the configured object loads `prog` (libbpf-rs has no getter for
/// an open program).
fn autoload(prog: &libbpf_rs::OpenProgram<'_>) -> bool {
    use libbpf_rs::AsRawLibbpf as _;
    // SAFETY: the pointer is the live `bpf_program` of an open object this
    // borrow keeps alive; `bpf_program__autoload` only reads its flag.
    unsafe { libbpf_rs::libbpf_sys::bpf_program__autoload(prog.as_libbpf_object().as_ptr()) }
}

/// Runs the sweep of `object` once per process, after its load failed;
/// `open` opens and configures the object as the failed load did.
pub fn after_failure<S: OpenSkel<'static>>(
    object: &str,
    once: &AtomicBool,
    mut open: impl FnMut() -> anyhow::Result<S>,
) {
    if std::env::var_os("PRX_SD_BPF_SWEEP").is_none() || once.swap(true, Ordering::AcqRel) {
        return;
    }
    let mut out = std::io::stderr();
    let names: Vec<String> = match open() {
        Ok(o) => o
            .open_object()
            .progs()
            .filter(autoload)
            .map(|p| p.name().to_string_lossy().into_owned())
            .collect(),
        Err(e) => {
            let _ = writeln!(out, "SWEEP {object} - OPEN-FAIL {e:#}");
            return;
        }
    };
    let _ = writeln!(out, "SWEEP-BEGIN {object} {}", names.len());
    for name in names {
        let verdict = match open() {
            Err(e) => format!("OPEN-FAIL {e:#}"),
            Ok(mut o) => {
                for mut p in o.open_object_mut().progs_mut() {
                    if p.name().to_string_lossy() != name.as_str() {
                        p.set_autoload(false);
                    }
                }
                match o.load() {
                    Ok(_) => "ok".to_owned(),
                    Err(e) => format!("FAIL {e}"),
                }
            }
        };
        let _ = writeln!(out, "SWEEP {object} {name} {verdict}");
    }
    let _ = writeln!(out, "SWEEP-END {object}");
}
