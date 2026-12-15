//! Rule K in the service (design 3.8, batch B0-L10): the engine scan of the
//! execs the fanotify reader holds, the follow-up of a refusal (quarantine
//! bound to the scanned descriptor's stamp, one audit record per action),
//! and the post path (a governed writer of a known-bad file has its tree
//! stopped).
//!
//! The gate itself (budget, bounds, fail policy, exactly one answer) is
//! `prx_sd_realtime::rule_k`.

// Used by the fanotify back end, which exists on Linux only.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::fs::File;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use prx_sd_core::{DetectionType, ScanEngine, ScanResult, ThreatLevel};
use prx_sd_realtime::rule_k::{ExecRefusal, ExecScanner, KBasis, KScan, KVerdict, ScanPlan};
use prx_sd_remediation::{RemediationAction, RemediationResult, ThreatAuditRecord};
use prx_sd_safefs::FileStamp;

/// The most bytes the hash-only path reads (a larger file is an incomplete
/// scan, answered by the fail policy).
const HASH_CAP: u64 = 128 * 1024 * 1024;
/// The read size of the hash-only path.
const CHUNK: usize = 1024 * 1024;

/// What a scan hands to the follow-up.
#[derive(Debug, Clone)]
pub struct ScanEvidence {
    /// The scanned descriptor's stamp, when it did not change while read;
    /// the quarantine acts only on a file that still carries it.
    pub stamp: Option<FileStamp>,
    /// The detection type, as the audit records name it.
    pub detection_type: String,
}

/// Rule K's verdict for a scan result (design 3.8).
pub fn verdict_of(result: &ScanResult) -> KVerdict {
    if result.report_only {
        // A report-only engine (untrusted data directory) never acts.
        return KVerdict::Clean;
    }
    let basis = result.action_basis();
    if basis.level == ThreatLevel::Malicious {
        let threat = basis
            .threat_name
            .or(result.threat_name.as_deref())
            .unwrap_or("unknown")
            .to_owned();
        let kb = if basis.detection_type == Some(DetectionType::Hash) {
            KBasis::HashListed
        } else {
            KBasis::Malicious
        };
        return KVerdict::Refuse { basis: kb, threat };
    }
    let high_rule = result.detections.iter().find(|d| {
        d.layer == DetectionType::YaraRule
            && d.severity >= prx_sd_core::Severity::High
            && !d.self_match
            && d.level_source != prx_sd_core::LevelSource::ScanLimit
    });
    if let Some(d) = high_rule {
        return KVerdict::Refuse {
            basis: KBasis::HighRule,
            threat: d.name.clone(),
        };
    }
    if result.skipped.is_some() || !result.incomplete.is_empty() {
        return KVerdict::Incomplete;
    }
    KVerdict::Clean
}

fn detection_word(t: Option<&DetectionType>) -> String {
    t.map_or_else(|| "Unknown".to_owned(), |d| format!("{d:?}"))
}

/// Scans held execs with the service's engine.
pub struct EngineExecScanner {
    engine: Arc<ScanEngine>,
}

impl EngineExecScanner {
    pub const fn new(engine: Arc<ScanEngine>) -> Self {
        Self { engine }
    }

    /// The hash lookup over MD5, SHA-1 and SHA-256 with their sized entries,
    /// read from the descriptor (never by path).
    fn hash_only(&self, file: &File) -> KScan<ScanEvidence> {
        let before = file.metadata().ok().and_then(|m| FileStamp::of(&m));
        let mut stream = prx_sd_signatures::hash::DigestStream::new();
        let mut buf = vec![0u8; CHUNK];
        loop {
            if stream.len() >= HASH_CAP {
                return KScan::bare(KVerdict::Incomplete);
            }
            match file.read_at(&mut buf, stream.len()) {
                Ok(0) => break,
                Ok(n) => stream.update(buf.get(..n).unwrap_or_default()),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return KScan::bare(KVerdict::Failed(format!("read: {e}"))),
            }
        }
        let after = file.metadata().ok().and_then(|m| FileStamp::of(&m));
        let Some(stamp) = FileStamp::stable(before, after) else {
            // Changed while read: the digests name no one content.
            return KScan::bare(KVerdict::Incomplete);
        };
        let size = stream.len();
        let digests = stream.finish();
        match self.engine.signatures.lookup_digests(&digests, size) {
            Ok(Some(_)) if self.engine.report_only() => KScan::bare(KVerdict::Clean),
            Ok(Some(name)) => KScan {
                verdict: KVerdict::Refuse {
                    basis: KBasis::HashListed,
                    threat: name,
                },
                evidence: Some(ScanEvidence {
                    stamp: Some(stamp),
                    detection_type: "Hash".to_owned(),
                }),
            },
            Ok(None) => KScan::bare(KVerdict::Clean),
            Err(e) => KScan::bare(KVerdict::Failed(format!("hash lookup: {e:#}"))),
        }
    }

    /// The B1 verdict: the engine's local pipeline on the descriptor.
    fn full(&self, file: &File) -> KScan<ScanEvidence> {
        let shown = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .unwrap_or_else(|_| PathBuf::from("<exec>"));
        let dup = match file.try_clone() {
            Ok(f) => f,
            Err(e) => return KScan::bare(KVerdict::Failed(format!("dup: {e}"))),
        };
        match self.engine.scan_open_file(dup, &shown) {
            Ok(result) => {
                let verdict = verdict_of(&result);
                let basis = result.action_basis();
                let detection_type = if let KVerdict::Refuse {
                    basis: KBasis::HighRule,
                    ..
                } = verdict
                {
                    "YaraRule".to_owned()
                } else {
                    detection_word(basis.detection_type.as_ref())
                };
                KScan {
                    verdict,
                    evidence: Some(ScanEvidence {
                        stamp: result.file_stamp,
                        detection_type,
                    }),
                }
            }
            Err(e) => KScan::bare(KVerdict::Failed(format!("{e:#}"))),
        }
    }
}

impl ExecScanner for EngineExecScanner {
    type Evidence = ScanEvidence;

    fn scan(&self, file: &File, plan: ScanPlan) -> KScan<ScanEvidence> {
        match plan {
            ScanPlan::HashOnly => self.hash_only(file),
            ScanPlan::Full => self.full(file),
        }
    }
}

/// Acts on refusals: quarantine into the trusted data directory and one
/// audit record per action.
#[derive(Debug, Clone)]
pub struct KFollowUp {
    /// The trusted data directory; `None`: report only.
    pub data_dir: Option<PathBuf>,
    /// `max_file_size` of the scan configuration.
    pub max_file_size: u64,
}

impl KFollowUp {
    fn audit(&self, path: &Path, threat: &str, detection_type: &str, action: RemediationResult) {
        let Some(dir) = &self.data_dir else { return };
        let record = ThreatAuditRecord::new(path, threat, "malicious", detection_type, vec![action]);
        let logged =
            prx_sd_remediation::audit::AuditLogger::new(dir.join("audit")).and_then(|logger| logger.log(&record));
        if let Err(e) = logged {
            tracing::error!(error = %format!("{e:#}"), "rule K audit record not written");
        }
    }

    /// Quarantines `path` when it still carries `stamp`; records the action.
    /// No stamp: nothing is moved (the file changed while it was scanned).
    pub fn quarantine(&self, path: &Path, threat: &str, evidence: Option<&ScanEvidence>) {
        let detection_type = evidence.map_or("Unknown", |e| e.detection_type.as_str());
        let Some(dir) = &self.data_dir else { return };
        let Some(stamp) = evidence.and_then(|e| e.stamp) else {
            tracing::warn!(path = %path.display(), threat, "rule K: no stable stamp, file left in place");
            return;
        };
        let options = prx_sd_quarantine::AddOptions::new()
            .expect(stamp)
            .max_len(self.max_file_size);
        if let Ok(report) = super::daemon::quarantine_and_audit(path, threat, "malicious", detection_type, dir, options)
        {
            self.audit(
                path,
                threat,
                detection_type,
                RemediationResult::success(RemediationAction::Quarantined {
                    quarantine_id: report.id.to_string(),
                }),
            );
        }
    }

    /// A refused (or, late, allowed) exec.
    pub fn on_refusal(&self, r: &ExecRefusal<ScanEvidence>) {
        let shown = r.path.as_deref().unwrap_or_else(|| Path::new("<unknown>"));
        tracing::warn!(
            pid = r.pid,
            path = %shown.display(),
            threat = %r.threat,
            basis = r.basis.as_str(),
            identity = r.identity.as_str(),
            late = r.late,
            "rule K: known-bad program refused at exec"
        );
        let detection_type = r.evidence.as_ref().map_or("Unknown", |e| e.detection_type.as_str());
        if !r.late {
            self.audit(
                shown,
                &r.threat,
                detection_type,
                RemediationResult::success(RemediationAction::Blocked),
            );
        }
        if let Some(path) = &r.path {
            self.quarantine(path, &r.threat, r.evidence.as_ref());
        }
    }

    /// The post path's tree stop, recorded.
    pub fn tree_stopped(&self, path: &Path, threat: &str, pid: u32, tree_id: u64, queued: bool) {
        let action = RemediationAction::ProcessKilled {
            pid,
            name: format!("governed tree {tree_id}"),
        };
        let result = if queued {
            RemediationResult::success(action)
        } else {
            RemediationResult::failure(action, "the tree stop could not be queued".to_owned())
        };
        self.audit(path, threat, "Unknown", result);
    }
}

/// The memory scanner of the B0 memory layer (design 2.6): the regions a
/// trigger selects, scanned with the engine's rules and hashes. A High or
/// Critical match in executable memory is H-5 (the service marks a trusted
/// process hijacked); a `Malicious` verdict for a governed process is rule K
/// in memory, and its tree is stopped.
#[cfg(target_os = "linux")]
pub struct EngineMemScanner {
    engine: Arc<ScanEngine>,
    stopper: Option<Arc<dyn prx_sd_realtime::rule_k::TreeStopper>>,
    follow: KFollowUp,
}

#[cfg(target_os = "linux")]
impl EngineMemScanner {
    pub fn new(
        engine: Arc<ScanEngine>,
        stopper: Option<Arc<dyn prx_sd_realtime::rule_k::TreeStopper>>,
        follow: KFollowUp,
    ) -> Self {
        Self {
            engine,
            stopper,
            follow,
        }
    }
}

#[cfg(target_os = "linux")]
impl prx_sd_realtime::memory::MemScanSink for EngineMemScanner {
    fn scan(&self, req: &prx_sd_realtime::memory::ScanRequest) -> prx_sd_realtime::memory::ScanVerdict {
        use prx_sd_core::memscan;
        if self.engine.report_only() {
            return prx_sd_realtime::memory::ScanVerdict::default();
        }
        let result = match memscan::scan_trigger(
            req.tgid,
            req.region,
            &self.engine.yara,
            &self.engine.signatures,
            &self.engine.level_policy,
            self.engine.config.timeout_per_file_ms,
        ) {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!(tgid = req.tgid, trigger = ?req.trigger, "memory scan not run: {e:#}");
                return prx_sd_realtime::memory::ScanVerdict::default();
            }
        };
        let verdict = prx_sd_realtime::memory::ScanVerdict {
            high_or_critical_in_anon_exec: memscan::high_in_exec_region(&result),
        };
        if result.threat_level != ThreatLevel::Malicious {
            return verdict;
        }
        let threat = result.threat_name.as_deref().unwrap_or("unknown");
        tracing::warn!(
            tgid = req.tgid,
            tree = req.tree_id,
            trigger = ?req.trigger,
            process = %result.process_name,
            threat,
            "rule K: known-bad code in process memory"
        );
        if req.tree_id != 0
            && let Some(stopper) = &self.stopper
        {
            let queued = stopper.stop_tree(req.tree_id);
            let exe = PathBuf::from(format!("/proc/{}/exe", req.tgid));
            let shown = std::fs::read_link(&exe).unwrap_or(exe);
            self.follow.tree_stopped(&shown, threat, req.tgid, req.tree_id, queued);
        }
        verdict
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use prx_sd_core::{Detection, LevelSource, Severity};

    use super::*;

    fn result(level: ThreatLevel, detections: Vec<Detection>) -> ScanResult {
        let mut r = ScanResult::clean(PathBuf::from("/x"), 0);
        r.threat_level = level;
        if let Some(d) = detections.first() {
            r.detection_type = Some(d.layer.clone());
            r.threat_name = Some(d.name.clone());
        }
        r.detections = detections;
        r
    }

    #[test]
    fn verdicts_follow_the_action_basis() {
        let hash = Detection::new(
            DetectionType::Hash,
            Severity::High,
            LevelSource::SourceDefault,
            "Bad.Hash",
        );
        assert_eq!(
            verdict_of(&result(ThreatLevel::Malicious, vec![hash.clone()])),
            KVerdict::Refuse {
                basis: KBasis::HashListed,
                threat: "Bad.Hash".into()
            }
        );
        let rule = Detection::new(
            DetectionType::YaraRule,
            Severity::High,
            LevelSource::RuleSeverity,
            "Bad.Rule",
        );
        assert_eq!(
            verdict_of(&result(ThreatLevel::Malicious, vec![rule])),
            KVerdict::Refuse {
                basis: KBasis::Malicious,
                threat: "Bad.Rule".into()
            }
        );
        let medium = Detection::new(
            DetectionType::YaraRule,
            Severity::Medium,
            LevelSource::RuleSeverity,
            "Odd",
        );
        assert_eq!(
            verdict_of(&result(ThreatLevel::Suspicious, vec![medium])),
            KVerdict::Clean
        );
        assert_eq!(verdict_of(&result(ThreatLevel::Clean, Vec::new())), KVerdict::Clean);
        let mut ro = result(ThreatLevel::Malicious, vec![hash]);
        ro.report_only = true;
        assert_eq!(verdict_of(&ro), KVerdict::Clean, "a report-only engine never acts");
    }

    #[test]
    fn hash_only_scan_reads_the_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("prog");
        std::fs::write(&file, b"inert program stand-in").unwrap();
        let cfg = prx_sd_core::ScanConfig {
            signatures_dir: dir.path().join("signatures"),
            yara_rules_dir: dir.path().join("yara"),
            quarantine_dir: dir.path().join("quarantine"),
            ..prx_sd_core::ScanConfig::default()
        };
        let engine = Arc::new(ScanEngine::new(cfg).unwrap());
        let scanner = EngineExecScanner::new(engine);
        let scan = scanner.scan(&File::open(&file).unwrap(), ScanPlan::HashOnly);
        assert_eq!(scan.verdict, KVerdict::Clean);
        let full = scanner.scan(&File::open(&file).unwrap(), ScanPlan::Full);
        assert!(
            matches!(full.verdict, KVerdict::Clean | KVerdict::Incomplete),
            "{:?}",
            full.verdict
        );
    }
}
