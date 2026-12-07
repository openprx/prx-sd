//! A pause point for end-to-end tests of the `sd` binary (feature
//! `test-hooks`, which only test builds carry; checked in CI).

/// Tests only: hold the process at `point` while a test wants it held.
///
/// When the environment variable `PRX_SD_TEST_PAUSE_<point>` names a FIFO,
/// open it for reading and read it to its end, so that the test holds the
/// process until it closes its end. Without the variable it returns at
/// once.
#[cfg(feature = "test-hooks")]
pub fn pause_point(point: &str) {
    let Some(fifo) = std::env::var_os(format!("PRX_SD_TEST_PAUSE_{point}")) else {
        return;
    };
    if let Ok(mut file) = std::fs::File::open(fifo) {
        let _ = std::io::copy(&mut file, &mut std::io::sink());
    }
}

/// Does nothing in a build without the feature `test-hooks`.
#[cfg(not(feature = "test-hooks"))]
pub const fn pause_point(_point: &str) {}
