//! The B0 audit trail: one JSON line per tree event of the critical ring and
//! per service step, in `<data_dir>/audit/b0-events.jsonl` (root, `0600`).
//!
//! Lines carry no paths: tree events name the tree, the process, its uid and
//! its taint flags, and `gov_written` the kernel object key. Tree events go
//! through the budgets of design 1.10: 1 000 lines per second overall and
//! 100 per second per tree; what a budget folds is counted and written as
//! one `folded` line when the second ends. Service lines are never folded.
//!
//! This is the plain log of the B0 service. The hash-chained audit store
//! and its `audit_idx` (P010 B8) replace the writer, not the lines.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use prx_sd_realtime::taint::{EventKind, TaintEvent};
use serde_json::{Value, json};

/// Lines per second overall.
pub const GLOBAL_PER_SEC: u32 = 1000;
/// Lines per second for one tree.
pub const TREE_PER_SEC: u32 = 100;
/// The log is moved to `<name>.1` (replacing it) past this size.
pub const ROTATE_AT: u64 = 64 << 20;
/// The file name under `<data_dir>/audit/`.
pub const FILE_NAME: &str = "b0-events.jsonl";
/// `aux` of a `GovWritten` event the taint service recovered from
/// `gov_lost` (`prx_sd_realtime::ebpf::GOV_RECOVERED`, checked at compile
/// time where that module exists).
pub const GOV_RECOVERED_AUX: u32 = 1;

/// What became of a `gov_written` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GovRecord {
    /// Stored in the trust index.
    Recorded,
    /// The index's `gov_written` table is full (fail-safe: no re-admission
    /// for any object from now on).
    Full,
    /// The object's filesystem has no stored number in this boot: nothing
    /// on it holds persistent trust, so nothing is stored.
    Unmapped,
    /// The store failed.
    Failed,
}

impl GovRecord {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Recorded => "recorded",
            Self::Full => "full",
            Self::Unmapped => "unmapped",
            Self::Failed => "failed",
        }
    }
}

/// The budgets of one second.
#[derive(Debug, Default)]
pub struct Budget {
    second: u64,
    used: u32,
    per_tree: BTreeMap<u64, u32>,
    folded: u64,
    folded_trees: BTreeMap<u64, u64>,
}

impl Budget {
    /// Whether a line of `tree` may be written in second `second`; when the
    /// second changed, also the `folded` line of the second that ended.
    pub fn admit(&mut self, second: u64, tree: u64) -> (bool, Option<Value>) {
        let mut folded_line = None;
        if second != self.second {
            if self.folded > 0 {
                folded_line = Some(json!({
                    "kind": "folded",
                    "second": self.second,
                    "folded": self.folded,
                    "trees": self
                        .folded_trees
                        .iter()
                        .map(|(t, n)| (t.to_string(), json!(n)))
                        .collect::<serde_json::Map<_, _>>(),
                }));
            }
            *self = Self {
                second,
                ..Self::default()
            };
        }
        let tree_used = self.per_tree.entry(tree).or_insert(0);
        let ok = self.used < GLOBAL_PER_SEC && *tree_used < TREE_PER_SEC;
        if ok {
            self.used += 1;
            *tree_used += 1;
        } else {
            self.folded += 1;
            *self.folded_trees.entry(tree).or_insert(0) += 1;
        }
        (ok, folded_line)
    }
}

/// The line of a ring event; `None` for test traces and unknown kinds.
pub fn event_line(ev: &TaintEvent, now_ms: i64, gov: Option<GovRecord>) -> Option<Value> {
    let kind = match ev.kind {
        EventKind::TreeNew => "tree_new",
        EventKind::TreeEnd => "tree_end",
        EventKind::GovWritten => "gov_written",
        EventKind::PlaceNow => "place_now",
        EventKind::FailClosed => "fail_closed",
        EventKind::TreeReleased => "tree_released",
        EventKind::PendingHash => "pending_hash",
        EventKind::Hijack => "hijack",
        EventKind::MapSweep => "map_sweep",
        EventKind::ListedCommand => "listed_command",
        EventKind::BprmLevel | EventKind::Unknown(_) => return None,
    };
    let mut line = json!({
        "ts_ms": now_ms,
        "kind": kind,
        "tree": ev.tree_id,
        "tgid": ev.tgid,
        "uid": ev.uid,
        "flags": ev.flags,
    });
    if ev.kind == EventKind::GovWritten
        && let Some(map) = line.as_object_mut()
    {
        map.insert(
            "obj".into(),
            json!({
                "fs": ev.obj.fs,
                "subvol": ev.obj.subvol,
                "ino": ev.obj.ino,
                "generation": ev.obj.generation,
            }),
        );
        map.insert("recovered".into(), json!(ev.aux == GOV_RECOVERED_AUX));
        if let Some(gov) = gov {
            map.insert("record".into(), json!(gov.as_str()));
        }
    }
    Some(line)
}

/// The writer.
#[derive(Debug)]
pub struct AuditLog {
    path: PathBuf,
    budget: Budget,
    since_size_check: u32,
    write_errors: u64,
}

impl AuditLog {
    /// The log under `<data_dir>/audit/`; the directory is created (`0700`)
    /// at the first line.
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("audit").join(FILE_NAME),
            budget: Budget::default(),
            since_size_check: 0,
            write_errors: 0,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes the line of a ring event, within the budgets.
    pub fn event(&mut self, ev: &TaintEvent, gov: Option<GovRecord>) {
        let now_ms = now_ms();
        let Some(line) = event_line(ev, now_ms, gov) else {
            return;
        };
        let second = u64::try_from(now_ms / 1000).unwrap_or(0);
        let (ok, folded) = self.budget.admit(second, ev.tree_id);
        if let Some(folded) = folded {
            self.write(&folded);
        }
        if ok {
            self.write(&line);
        }
    }

    /// Writes the line of a memory-layer record (design 2.6), within the
    /// budgets of the record's tree.
    pub fn memory(&mut self, ev: &prx_sd_realtime::memory::MemEvent) {
        use prx_sd_realtime::memory as m;
        let now_ms = now_ms();
        let what = match ev.kind {
            m::MEV_WX => "wx",
            m::MEV_RWX => "rwx",
            m::MEV_MEMEXEC => "memexec",
            m::MEV_HIJACK => "hijack",
            m::MEV_REFUSED => "refused",
            _ => "other",
        };
        let line = json!({
            "ts_ms": now_ms,
            "kind": "memory",
            "event": what,
            "tgid": ev.tgid,
            "tid": ev.tid,
            "tree": ev.tree_id,
            "start": ev.start,
            "end": ev.end,
            "prot": ev.prot,
            "aux": ev.aux,
            "target": ev.target,
            "detail": ev.detail,
        });
        let second = u64::try_from(now_ms / 1000).unwrap_or(0);
        let (ok, folded) = self.budget.admit(second, ev.tree_id);
        if let Some(folded) = folded {
            self.write(&folded);
        }
        if ok {
            self.write(&line);
        }
    }

    /// Writes a service line (`kind` `service`), never folded.
    pub fn service(&mut self, step: &str, mut fields: Value) {
        if let Some(map) = fields.as_object_mut() {
            map.insert("ts_ms".into(), json!(now_ms()));
            map.insert("kind".into(), json!("service"));
            map.insert("step".into(), json!(step));
        }
        self.write(&fields);
    }

    fn write(&mut self, line: &Value) {
        if let Err(e) = self.try_write(&line.to_string()) {
            self.write_errors += 1;
            // The first failure and then every thousandth, so a full disk
            // does not flood the journal.
            if self.write_errors % 1000 == 1 {
                tracing::warn!(path = %self.path.display(), errors = self.write_errors, "B0 audit line not written: {e:#}");
            }
        }
    }

    fn try_write(&mut self, line: &str) -> anyhow::Result<()> {
        if let Some(dir) = self.path.parent()
            && !dir.is_dir()
        {
            prx_sd_safefs::ops::create_dir_all(dir)?;
        }
        self.since_size_check += 1;
        if self.since_size_check >= 1000 {
            self.since_size_check = 0;
            if std::fs::symlink_metadata(&self.path).is_ok_and(|m| m.is_file() && m.len() > ROTATE_AT) {
                let mut old = self.path.clone().into_os_string();
                old.push(".1");
                std::fs::rename(&self.path, PathBuf::from(old))?;
            }
        }
        prx_sd_safefs::ops::append_line_no_follow(&self.path, line, 0o600)?;
        Ok(())
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]

    use prx_sd_realtime::taint::ObjKey;

    use super::*;

    fn ev(kind: EventKind, tree_id: u64) -> TaintEvent {
        TaintEvent {
            ts_ns: 1,
            tree_id,
            kind,
            tgid: 42,
            tid: 43,
            uid: 1000,
            flags: 3,
            aux: 0,
            obj: ObjKey {
                fs: 2,
                subvol: 0,
                ino: 99,
                generation: 5,
            },
        }
    }

    /// 100 lines per tree and 1 000 overall per second; the excess is
    /// folded and reported once when the second ends; a new second starts
    /// afresh.
    #[test]
    fn budget_folds_per_tree_and_globally() {
        let mut b = Budget::default();
        let admitted = (0..150).filter(|_| b.admit(10, 7).0).count();
        assert_eq!(admitted, 100);
        // Twenty other trees, 60 lines each: 900 more fit in the second.
        let mut others = 0;
        for tree in 100..120 {
            others += (0..60).filter(|_| b.admit(10, tree).0).count();
        }
        assert_eq!(others, 900);
        assert!(!b.admit(10, 500).0);
        let (ok, folded) = b.admit(11, 7);
        assert!(ok);
        let folded = folded.unwrap();
        assert_eq!(folded["kind"], "folded");
        assert_eq!(folded["second"], 10);
        assert_eq!(folded["folded"], 50 + 300 + 1);
        assert_eq!(folded["trees"]["7"], 50);
        assert_eq!(folded["trees"]["500"], 1);
        // Nothing folded in second 11: no line when it ends.
        assert_eq!(b.admit(12, 7).1, None);
    }

    #[test]
    fn event_lines_carry_no_path_and_skip_traces() {
        let line = event_line(&ev(EventKind::TreeNew, 9), 1234, None).unwrap();
        assert_eq!(
            line,
            json!({"ts_ms": 1234, "kind": "tree_new", "tree": 9, "tgid": 42, "uid": 1000, "flags": 3})
        );
        let mut gov = ev(EventKind::GovWritten, 9);
        gov.aux = GOV_RECOVERED_AUX;
        let line = event_line(&gov, 1, Some(GovRecord::Full)).unwrap();
        assert_eq!(line["obj"], json!({"fs": 2, "subvol": 0, "ino": 99, "generation": 5}));
        assert_eq!(line["recovered"], true);
        assert_eq!(line["record"], "full");
        assert!(event_line(&ev(EventKind::BprmLevel, 9), 1, None).is_none());
        assert!(event_line(&ev(EventKind::Unknown(77), 9), 1, None).is_none());
    }

    #[test]
    fn audit_log_appends_lines_under_the_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = AuditLog::new(dir.path());
        log.service("start", json!({"tier": "t2"}));
        log.event(&ev(EventKind::TreeEnd, 4), None);
        log.event(&ev(EventKind::BprmLevel, 4), None);
        let text = std::fs::read_to_string(log.path()).unwrap();
        let lines: Vec<Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(lines.len(), 2);
        let (first, second) = (lines.first().unwrap(), lines.last().unwrap());
        assert_eq!(first["step"], "start");
        assert_eq!(first["tier"], "t2");
        assert_eq!(second["kind"], "tree_end");
        assert_eq!(log.write_errors, 0);
    }
}
