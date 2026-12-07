//! Reader-confirmation fixtures of amendment MF1-A (design 6.2.1, last
//! paragraph): files A to E and their controls, written for the QA host,
//! never run here.
//!
//! The ignored test below builds each file with the same builders as the unit
//! tests, asserts the provider's outcome on exactly those bytes (`Partial` for
//! A to E, `Complete` for every control), and writes them to the directory
//! named by `PRX_READER_FIXTURES_DIR`: a fresh `mktemp -d` directory outside
//! the repository, never a fixed path in a shared `/tmp`.
//! `crates/models/tests/reader-confirmation/run-readers.sh` then runs the five
//! readers on them. Every file is inert: its only script is
//! `print('prx-sd-test-marker')`.

use std::path::{Path, PathBuf};

use super::ExcludedCheck;
use super::fixtures::{absolute_case, check, count_case, overlap_case, plain_control, tail_not_inert};

/// Name, bytes, excluded extents, and whether the provider must report `Partial`.
type Fixture = (&'static str, Vec<u8>, Vec<(u64, u64)>, bool);

fn fixtures() -> Vec<Fixture> {
    let mut out = Vec::new();
    let mut add = |name: &'static str, (file, ext): (Vec<u8>, Vec<(u64, u64)>), partial: bool| {
        out.push((name, file, ext, partial));
    };
    add("A-entries-1.bin", count_case(1, true, false), true);
    add("A-control.bin", count_case(2, false, false), false);
    add("B-entries-0.bin", count_case(0, true, false), true);
    add("B-control.bin", count_case(2, false, false), false);
    add("C-header-overlaps-record.bin", overlap_case(true), true);
    add("C-control.bin", plain_control(), false);
    add("D-absolute-base.bin", absolute_case(true), true);
    add("D-control.bin", absolute_case(false), false);
    add("E-zip64-entries-1.bin", count_case(1, true, true), true);
    add("E-control.bin", count_case(2, false, true), false);
    out
}

/// The repository root, two levels above this crate.
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn reader_fixtures_have_the_expected_provider_outcome() {
    for (name, file, ext, partial) in fixtures() {
        let got = check(&file, &ext);
        if partial {
            assert!(tail_not_inert(&got), "{name}: {got:?}");
        } else {
            assert_eq!(got, ExcludedCheck::Inert, "{name}");
        }
    }
}

/// QA host only; see `run-readers.sh` for the command line. The directory
/// in `PRX_READER_FIXTURES_DIR` must lie outside the repository.
#[test]
#[ignore = "writes reader-confirmation files for the QA host"]
fn write_reader_confirmation_fixtures() {
    let dir = PathBuf::from(std::env::var("PRX_READER_FIXTURES_DIR").unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let dir = dir.canonicalize().unwrap();
    let root = repo_root().canonicalize().unwrap();
    assert!(
        !dir.starts_with(&root),
        "fixtures must not be written under the repository"
    );
    for (name, file, ext, partial) in fixtures() {
        let got = check(&file, &ext);
        assert_eq!(tail_not_inert(&got), partial, "{name}: {got:?}");
        std::fs::write(dir.join(name), &file).unwrap();
    }
}
