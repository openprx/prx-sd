//! Split data directories and the ML batch planner (design 9.2 step 3, 5.4).
//!
//! Each split gets its own `sd` data directory under `/data/<split>`,
//! prepared once per run from read-only copies in `/sigs`, because `sd`
//! opens LMDB writable:
//!
//! - `all`: the downloaded `yara/` and `ioc/` at the pinned commit; the
//!   first `sd` call adds the embedded set (`first_run_setup` runs because
//!   `signatures/` does not exist yet), then every file under `hashes/` is
//!   imported with `sd import`.
//! - `builtin`: an empty directory; `first_run_setup` writes the embedded
//!   set only.
//! - `nohash`: an empty `signatures/` made in advance, so `first_run_setup`
//!   skips (`crates/cli/src/main.rs` `first_run_setup`); `yara/` holds the
//!   embedded rules (from `/sigs/prxsd-builtin/<sd-commit>/yara`) and the
//!   downloaded rules. No hash is loaded.
//! - `retro`: as `all`, from the signature commit before the cut-off; only
//!   objects first seen after the cut-off are scanned in it.
//!
//! The ML engine is disabled for every object whose `ml_use` is not
//! `allowed`. Until E2 `sd` has no ML engine switch and no ML model, so the
//! planner marks every object `ml_engine_enabled = false`; the per-class
//! batching below is already in place for E2.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use detection_bench_schema::results::{SplitId, SplitInfo, SplitMechanism};

use crate::proc::{Ending, run_captured};

/// Whether this `sd` build can switch its ML engine per data directory
/// (E2, `engines.ml.enabled`). Before E2 it cannot.
pub const SD_HAS_ML_SWITCH: bool = false;

/// Where one split's signatures come from.
#[derive(Debug, Clone)]
pub struct SplitPlan {
    pub info: SplitInfo,
    /// `/sigs/prxsd/<commit>` for `all` and `retro`; `None` otherwise.
    pub downloaded: Option<PathBuf>,
}

/// Builds the split plans from the `--splits` list.
pub fn plans(
    splits: &[String],
    downloaded: &Path,
    retro: Option<&(PathBuf, detection_bench_schema::forms::Date)>,
) -> Result<Vec<SplitPlan>, String> {
    let mut out = Vec::new();
    for s in splits {
        let id = SplitId::new(s.as_str()).map_err(|_| format!("split {s} is not a split id"))?;
        let (mechanism, dl, cutoff) = match s.as_str() {
            "all" => (SplitMechanism::Default, Some(downloaded.to_path_buf()), None),
            "builtin" => (SplitMechanism::EmbeddedOnly, None, None),
            "nohash" => (SplitMechanism::EmptyLmdb, Some(downloaded.to_path_buf()), None),
            "retro" => {
                let (p, d) = retro.ok_or("retro needs --retro-sigs and --retro-cutoff")?;
                (SplitMechanism::SignaturesCommit, Some(p.clone()), Some(d.clone()))
            }
            _ => return Err(format!("split {s} is not available before E2")),
        };
        out.push(SplitPlan {
            info: SplitInfo { id, mechanism, cutoff },
            downloaded: dl,
        });
    }
    if out.iter().all(|p| p.info.id.as_str() != "all") {
        return Err("the all split is required (ClamAV runs in it)".into());
    }
    Ok(out)
}

/// Copies a directory tree of regular files and directories; links and
/// special files are refused.
pub fn copy_tree(from: &Path, to: &Path) -> io::Result<u64> {
    std::fs::create_dir_all(to)?;
    let mut n = 0;
    for e in std::fs::read_dir(from)? {
        let e = e?;
        let ft = e.file_type()?;
        let dst = to.join(e.file_name());
        if ft.is_dir() {
            n += copy_tree(&e.path(), &dst)?;
        } else if ft.is_file() {
            std::fs::copy(e.path(), &dst)?;
            n += 1;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "link or special file in a signature tree",
            ));
        }
    }
    Ok(n)
}

/// Every regular file below `dir`, sorted.
pub fn files_below(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d)? {
            let e = e?;
            let ft = e.file_type()?;
            if ft.is_dir() {
                stack.push(e.path());
            } else if ft.is_file() {
                out.push(e.path());
            }
        }
    }
    out.sort();
    Ok(out)
}

fn sd_command(sd: &Path, data_dir: &Path) -> Command {
    let mut cmd = Command::new(sd);
    cmd.arg("--data-dir")
        .arg(data_dir)
        .env_clear()
        .env("HOME", data_dir)
        .env("TMPDIR", std::env::var_os("TMPDIR").unwrap_or_else(|| "/tmp".into()));
    cmd
}

/// Prepares `/data/<split>`. `builtin_yara` is
/// `/sigs/prxsd-builtin/<sd-commit>/yara`. Returns the number of hash
/// files imported.
pub fn prepare(plan: &SplitPlan, data: &Path, sd: &Path, builtin_yara: &Path) -> io::Result<u64> {
    let dir = data.join(plan.info.id.as_str());
    std::fs::create_dir(&dir)?;
    match plan.info.mechanism {
        SplitMechanism::EmbeddedOnly => Ok(0),
        SplitMechanism::EmptyLmdb => {
            std::fs::create_dir(dir.join("signatures"))?;
            copy_tree(builtin_yara, &dir.join("yara"))?;
            if let Some(dl) = &plan.downloaded {
                copy_tree(&dl.join("yara"), &dir.join("yara").join("downloaded"))?;
            }
            Ok(0)
        }
        SplitMechanism::Default | SplitMechanism::SignaturesCommit => {
            let dl = plan
                .downloaded
                .as_ref()
                .ok_or_else(|| io::Error::other("no signature tree"))?;
            copy_tree(&dl.join("yara"), &dir.join("yara"))?;
            if dl.join("ioc").is_dir() {
                copy_tree(&dl.join("ioc"), &dir.join("ioc"))?;
            }
            let mut imported = 0;
            let hashes = dl.join("hashes");
            let list = if hashes.is_dir() {
                files_below(&hashes)?
            } else {
                Vec::new()
            };
            if list.is_empty() {
                // Still run first-time setup so the embedded set is present.
                let mut cmd = sd_command(sd, &dir);
                cmd.arg("info");
                run_ok(cmd)?;
            }
            for f in list {
                let mut cmd = sd_command(sd, &dir);
                cmd.arg("import").arg(&f);
                run_ok(cmd)?;
                imported += 1;
            }
            Ok(imported)
        }
        SplitMechanism::EngineOnly => Err(io::Error::other("engine splits need E2")),
    }
}

fn run_ok(cmd: Command) -> io::Result<()> {
    let c = run_captured(cmd, Duration::from_secs(1800))?;
    if c.ending == Ending::Exit(0) {
        Ok(())
    } else {
        Err(io::Error::other("sd preparation step failed"))
    }
}

/// One object's ML class for batching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MlClass {
    Disabled,
    Enabled,
}

/// The ML class of an object: enabled only when its decrypted delivery is
/// ML-`allowed` and the `sd` build can switch the engine.
pub const fn ml_class(allowed: bool, sd_has_switch: bool) -> MlClass {
    if allowed && sd_has_switch {
        MlClass::Enabled
    } else {
        MlClass::Disabled
    }
}

/// Splits `items` (in manifest order, with their ML class and byte size)
/// into batches of at most `max_objects` objects and `max_bytes` bytes,
/// never mixing ML classes in one batch.
pub fn plan_batches<T: Clone>(
    items: &[(T, MlClass, u64)],
    max_objects: usize,
    max_bytes: u64,
) -> Vec<(MlClass, Vec<T>)> {
    let mut by_class: BTreeMap<MlClass, Vec<(T, u64)>> = BTreeMap::new();
    for (t, c, size) in items {
        by_class.entry(*c).or_default().push((t.clone(), *size));
    }
    let mut out = Vec::new();
    for (class, list) in by_class {
        let mut cur: Vec<T> = Vec::new();
        let mut bytes = 0u64;
        for (t, size) in list {
            if !cur.is_empty() && (cur.len() >= max_objects || bytes.saturating_add(size) > max_bytes) {
                out.push((class, std::mem::take(&mut cur)));
                bytes = 0;
            }
            bytes = bytes.saturating_add(size);
            cur.push(t);
        }
        if !cur.is_empty() {
            out.push((class, cur));
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::decrypt::ml_engine_allowed;
    use crate::decrypt::tests::{delivery, sources};
    use detection_bench_schema::enums::MlUse;

    #[test]
    fn benchmark_disables_ml_engine_for_forbidden_objects() {
        let src = sources(&[("mb", Some("allowed")), ("vs", Some("forbidden"))]);
        let items: Vec<(&str, MlClass, u64)> = [
            ("a", delivery("mb", MlUse::Allowed, true, b"a")),
            ("b", delivery("mb", MlUse::Allowed, false, b"b")),
            ("c", delivery("vs", MlUse::Allowed, false, b"c")),
            ("d", delivery("mb", MlUse::Forbidden, true, b"d")),
            ("e", delivery("mb", MlUse::Allowed, true, b"e")),
        ]
        .iter()
        .map(|(n, d)| (*n, ml_class(ml_engine_allowed(d, &src), true), 10))
        .collect();
        let batches = plan_batches(&items, 500, 1 << 31);
        // With an ML switch: forbidden objects never share a batch with
        // allowed ones, and only allowed objects get the engine.
        assert_eq!(
            batches,
            vec![
                (MlClass::Disabled, vec!["b", "c", "d"]),
                (MlClass::Enabled, vec!["a", "e"])
            ]
        );
        // Before E2 every object runs with the ML engine disabled.
        let d = delivery("mb", MlUse::Allowed, true, b"a");
        assert_eq!(
            ml_class(ml_engine_allowed(&d, &src), SD_HAS_ML_SWITCH),
            MlClass::Disabled
        );
    }

    #[test]
    fn batches_respect_object_and_byte_limits() {
        let items: Vec<(u32, MlClass, u64)> = (0..7).map(|i| (i, MlClass::Disabled, 100)).collect();
        let b = plan_batches(&items, 3, 1_000);
        assert_eq!(b.iter().map(|(_, v)| v.len()).collect::<Vec<_>>(), vec![3, 3, 1]);
        let b = plan_batches(&items, 500, 250);
        assert_eq!(b.iter().map(|(_, v)| v.len()).collect::<Vec<_>>(), vec![2, 2, 2, 1]);
        // One object larger than the byte limit still gets its own batch.
        let big = vec![(0u32, MlClass::Disabled, 5_000)];
        assert_eq!(plan_batches(&big, 500, 250).len(), 1);
    }

    #[test]
    fn split_plans_and_data_dirs() {
        let d = tempfile::tempdir().unwrap();
        let dl = d.path().join("prxsd");
        std::fs::create_dir_all(dl.join("yara/x")).unwrap();
        std::fs::write(dl.join("yara/x/r.yar"), b"rule R { condition: false }").unwrap();
        let builtin = d.path().join("builtin/yara");
        std::fs::create_dir_all(&builtin).unwrap();
        std::fs::write(builtin.join("b.yar"), b"rule B { condition: false }").unwrap();
        let p = plans(&["all".into(), "builtin".into(), "nohash".into()], &dl, None).unwrap();
        assert_eq!(p[2].info.mechanism, SplitMechanism::EmptyLmdb);
        assert!(plans(&["builtin".into()], &dl, None).is_err());
        assert!(plans(&["all".into(), "retro".into()], &dl, None).is_err());
        assert!(plans(&["all".into(), "engine:yara".into()], &dl, None).is_err());
        let data = d.path().join("data");
        std::fs::create_dir(&data).unwrap();
        // nohash and builtin need no sd call.
        assert_eq!(
            prepare(&p[2], &data, Path::new("/nonexistent/sd"), &builtin).unwrap(),
            0
        );
        assert!(data.join("nohash/signatures").is_dir());
        assert!(data.join("nohash/yara/b.yar").is_file());
        assert!(data.join("nohash/yara/downloaded/x/r.yar").is_file());
        assert_eq!(
            prepare(&p[1], &data, Path::new("/nonexistent/sd"), &builtin).unwrap(),
            0
        );
        // all needs sd; a missing binary is an error, not a silent skip.
        assert!(prepare(&p[0], &data, Path::new("/nonexistent/sd"), &builtin).is_err());
        std::os::unix::fs::symlink("/etc", dl.join("yara/link")).unwrap();
        assert!(copy_tree(&dl.join("yara"), &d.path().join("copy")).is_err());
    }
}
