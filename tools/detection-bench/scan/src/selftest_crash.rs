//! `selftest-crash` (design 17.3, M1): raises SIGSEGV while an EICAR buffer
//! is live in memory, so the acceptance can show that a crash in the scan
//! container leaves no core file and no journal entry.

/// The EICAR test string, the only "sample" this command holds.
pub const EICAR: &[u8] = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// Raises SIGSEGV against the own process. Returns only if the signal could
/// not be sent.
pub fn crash() -> std::io::Error {
    let buffer = std::hint::black_box(EICAR.repeat(1024));
    let pid = rustix::process::getpid();
    let err = rustix::process::kill_process(pid, rustix::process::Signal::SEGV);
    // Keep the buffer alive until after the signal.
    std::hint::black_box(&buffer);
    err.map_or_else(std::io::Error::from, |()| {
        std::io::Error::other("SIGSEGV was not delivered")
    })
}
