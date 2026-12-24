//! Agent and skill bundle auditing: deterministic file snapshots, file-change
//! attribution, version diffing, and pre-load re-verification.
//!
//! Ensures an approved agent skill bundle cannot silently drift on disk
//! (added, modified, or removed files, or version mismatch) without forcing
//! explicit re-evaluation before load.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

/// Digest and size metadata for a single file within a skill bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillFileDigest {
    /// Relative path inside the bundle, normalized with `/` separators.
    pub relative_path: String,
    /// Lowercase hex SHA-256 of the file contents.
    pub sha256: String,
    /// File length in bytes.
    pub size_bytes: u64,
}

/// Deterministic content snapshot of an Agent / Skill directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillBundleSnapshot {
    /// Logical skill or agent identifier (e.g. `"code-review"`).
    pub skill_id: String,
    /// Declared bundle version (e.g. `"1.2.0"`).
    pub version: String,
    /// Origin/source label (e.g. `"local"`, `"registry:internal"`).
    pub source: String,
    /// Ordered map of relative path -> digest metadata.
    pub files: BTreeMap<String, SkillFileDigest>,
    /// Composite SHA-256 over the sorted `(relative_path, size_bytes, sha256)` list.
    pub bundle_sha256: String,
    /// UTC timestamp when the snapshot was captured.
    pub captured_at: DateTime<Utc>,
}

impl SkillBundleSnapshot {
    /// Walk `dir` and compute a deterministic SHA-256 snapshot of all regular
    /// files under it. Refuses symlinks (recorded as error) and empty bundles
    /// without failing silently.
    pub fn capture_dir(
        dir: &Path,
        skill_id: impl Into<String>,
        version: impl Into<String>,
        source: impl Into<String>,
        now: DateTime<Utc>,
    ) -> Result<Self> {
        let mut files = BTreeMap::new();
        for entry in WalkDir::new(dir).follow_links(false) {
            let entry = entry.with_context(|| format!("failed to walk skill directory {}", dir.display()))?;
            let path = entry.path();
            if path == dir {
                continue;
            }
            let file_type = entry.file_type();
            if file_type.is_symlink() {
                anyhow::bail!("skill bundle contains symbolic link: {}", path.display());
            }
            if !file_type.is_file() {
                continue;
            }
            let rel = path
                .strip_prefix(dir)
                .with_context(|| format!("failed to strip prefix from {}", path.display()))?;
            let rel_norm = normalize_relative_path(rel);
            let (sha256, size_bytes) = hash_file_sha256(path)?;
            files.insert(
                rel_norm.clone(),
                SkillFileDigest {
                    relative_path: rel_norm,
                    sha256,
                    size_bytes,
                },
            );
        }
        let bundle_sha256 = compute_bundle_digest(&files);
        Ok(Self {
            skill_id: skill_id.into(),
            version: version.into(),
            source: source.into(),
            files,
            bundle_sha256,
            captured_at: now,
        })
    }
}

/// Classification of a single file change between two snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileChangeKind {
    Added,
    Modified,
    Removed,
}

/// Attributed change for one relative path between two skill snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillFileChange {
    pub relative_path: String,
    pub kind: FileChangeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_size_bytes: Option<u64>,
}

/// Version and file-level diff between two snapshots of a skill bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillVersionDiff {
    pub skill_id: String,
    pub old_version: String,
    pub new_version: String,
    pub version_changed: bool,
    pub old_bundle_sha256: String,
    pub new_bundle_sha256: String,
    pub changes: Vec<SkillFileChange>,
}

impl SkillVersionDiff {
    /// Whether any file or declared version changed.
    #[must_use]
    pub const fn has_drift(&self) -> bool {
        self.version_changed || !self.changes.is_empty()
    }
}

/// Compute exact file-change attribution and version diff between `baseline`
/// and `current`.
#[must_use]
pub fn diff_snapshots(baseline: &SkillBundleSnapshot, current: &SkillBundleSnapshot) -> SkillVersionDiff {
    let mut changes = Vec::new();
    for (path, old_file) in &baseline.files {
        match current.files.get(path) {
            None => changes.push(SkillFileChange {
                relative_path: path.clone(),
                kind: FileChangeKind::Removed,
                old_sha256: Some(old_file.sha256.clone()),
                new_sha256: None,
                old_size_bytes: Some(old_file.size_bytes),
                new_size_bytes: None,
            }),
            Some(new_file) if new_file.sha256 != old_file.sha256 || new_file.size_bytes != old_file.size_bytes => {
                changes.push(SkillFileChange {
                    relative_path: path.clone(),
                    kind: FileChangeKind::Modified,
                    old_sha256: Some(old_file.sha256.clone()),
                    new_sha256: Some(new_file.sha256.clone()),
                    old_size_bytes: Some(old_file.size_bytes),
                    new_size_bytes: Some(new_file.size_bytes),
                });
            }
            Some(_) => {}
        }
    }
    for (path, new_file) in &current.files {
        if !baseline.files.contains_key(path) {
            changes.push(SkillFileChange {
                relative_path: path.clone(),
                kind: FileChangeKind::Added,
                old_sha256: None,
                new_sha256: Some(new_file.sha256.clone()),
                old_size_bytes: None,
                new_size_bytes: Some(new_file.size_bytes),
            });
        }
    }
    changes.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

    SkillVersionDiff {
        skill_id: current.skill_id.clone(),
        old_version: baseline.version.clone(),
        new_version: current.version.clone(),
        version_changed: baseline.version != current.version,
        old_bundle_sha256: baseline.bundle_sha256.clone(),
        new_bundle_sha256: current.bundle_sha256.clone(),
        changes,
    }
}

/// Recorded review approval bound to an exact [`SkillBundleSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillApprovalRecord {
    pub approval_id: String,
    pub approved_by: String,
    pub approved_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked: bool,
    pub baseline: SkillBundleSnapshot,
}

/// Outcome of pre-load re-verification for a skill bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum SkillLoadDecision {
    /// Current bundle matches the active, unexpired approval bit-for-bit.
    Approved { approval_id: String, bundle_sha256: String },
    /// Bundle is empty and cannot be approved for loading.
    DeniedEmptyBundle { skill_id: String },
    /// Approval has been explicitly revoked.
    DeniedRevoked { approval_id: String },
    /// Approval has expired before `now`.
    DeniedExpired {
        approval_id: String,
        expired_at: DateTime<Utc>,
    },
    /// Bundle identity, version, or file contents drifted from the approved baseline.
    ReevaluationRequired {
        approval_id: String,
        reason: String,
        diff: SkillVersionDiff,
    },
}

/// Re-verify `current` against `approval` at `now` before loading the skill.
#[must_use]
pub fn verify_before_load(
    approval: &SkillApprovalRecord,
    current: &SkillBundleSnapshot,
    now: DateTime<Utc>,
) -> SkillLoadDecision {
    if current.files.is_empty() {
        return SkillLoadDecision::DeniedEmptyBundle {
            skill_id: current.skill_id.clone(),
        };
    }
    if approval.revoked {
        return SkillLoadDecision::DeniedRevoked {
            approval_id: approval.approval_id.clone(),
        };
    }
    if let Some(expires_at) = approval.expires_at
        && now >= expires_at
    {
        return SkillLoadDecision::DeniedExpired {
            approval_id: approval.approval_id.clone(),
            expired_at: expires_at,
        };
    }
    let diff = diff_snapshots(&approval.baseline, current);
    if approval.baseline.skill_id != current.skill_id {
        return SkillLoadDecision::ReevaluationRequired {
            approval_id: approval.approval_id.clone(),
            reason: format!(
                "skill_id mismatch: approved '{}' != current '{}'",
                approval.baseline.skill_id, current.skill_id
            ),
            diff,
        };
    }
    if diff.has_drift() || approval.baseline.bundle_sha256 != current.bundle_sha256 {
        let reason = if !diff.changes.is_empty() && diff.version_changed {
            format!(
                "version changed ({} -> {}) with {} file change(s)",
                diff.old_version,
                diff.new_version,
                diff.changes.len()
            )
        } else if !diff.changes.is_empty() {
            format!("{} file change(s) detected since approval", diff.changes.len())
        } else {
            format!("version changed ({} -> {})", diff.old_version, diff.new_version)
        };
        return SkillLoadDecision::ReevaluationRequired {
            approval_id: approval.approval_id.clone(),
            reason,
            diff,
        };
    }
    SkillLoadDecision::Approved {
        approval_id: approval.approval_id.clone(),
        bundle_sha256: current.bundle_sha256.clone(),
    }
}

/// Kind of discovered agent or skill metadata artifact (AG01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentArtifactKind {
    AgentConfig,
    SkillBundleFile,
    Unclassified,
}

/// Minimal-metadata inventory record (AG01). Intentionally omits file contents
/// and credential values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInventoryItem {
    pub relative_path: String,
    pub kind: AgentArtifactKind,
    pub sha256: String,
    pub size_bytes: u64,
}

fn is_inside_skill_bundle(root: &Path, file_path: &Path, rel_norm: &str) -> bool {
    let lower = rel_norm.to_ascii_lowercase();
    if lower == "skill.md"
        || lower.ends_with("/skill.md")
        || lower == "skill.toml"
        || lower.ends_with("/skill.toml")
        || lower.starts_with("skills/")
        || lower.contains("/skills/")
        || lower.starts_with(".skills/")
        || lower.contains("/.skills/")
    {
        return true;
    }
    let mut cur = file_path.parent();
    while let Some(dir) = cur {
        if dir.join("SKILL.md").is_file()
            || dir.join("skill.md").is_file()
            || dir.join("SKILL.toml").is_file()
            || dir.join("skill.toml").is_file()
        {
            return true;
        }
        if dir == root {
            break;
        }
        cur = dir.parent();
    }
    false
}

fn is_tool_config_dir_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        ".claude" | ".gemini" | ".codex" | ".cursor" | ".agents" | ".agent"
    )
}

fn is_known_agent_config(root: &Path, file_path: &Path, rel_norm: &str) -> bool {
    let lower = rel_norm.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or("");
    if matches!(
        file_name,
        "agent.toml"
            | "agent.json"
            | "agent.yaml"
            | "agent.yml"
            | "agents.md"
            | "agents.override.md"
            | "claude.md"
            | ".claude.json"
            | "gemini.md"
            | "mcp.json"
            | ".mcp.json"
            | ".cursorrules"
            | "copilot-instructions.md"
    ) {
        return true;
    }
    if lower.split('/').any(is_tool_config_dir_name) {
        return true;
    }
    // Root-invariant tool config detection (R4-05): if caller passed a tool
    // configuration directory itself (e.g. `.codex/`, `.claude/`, `.gemini/`)
    // as `root`, files inside it remain `AgentConfig`.
    let mut cur = file_path.parent();
    while let Some(dir) = cur {
        if dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_tool_config_dir_name)
        {
            return true;
        }
        if dir == root {
            break;
        }
        cur = dir.parent();
    }
    false
}

/// Discover agent configuration and skill files under `root`, recording only
/// minimal metadata (relative path, kind, SHA-256, byte length) and never
/// exporting file contents or credentials (AG01, R3-07).
///
/// Classification is invariant to whether `root` is a workspace directory or a
/// nested skill bundle directory: files belonging to any directory containing
/// `SKILL.md` (or under `skills/`) always classify as `SkillBundleFile`, known
/// agent configuration files classify as `AgentConfig`, and ordinary unrelated
/// files classify as `Unclassified`.
pub fn discover_agent_inventory(root: &Path) -> Result<Vec<AgentInventoryItem>> {
    let mut items = Vec::new();
    for entry in WalkDir::new(root).follow_links(false) {
        let entry = entry.with_context(|| format!("failed to walk agent root {}", root.display()))?;
        let path = entry.path();
        if path == root || !entry.file_type().is_file() {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .with_context(|| format!("failed to strip prefix from {}", path.display()))?;
        let rel_norm = normalize_relative_path(rel);
        let kind = if is_inside_skill_bundle(root, path, &rel_norm) {
            AgentArtifactKind::SkillBundleFile
        } else if is_known_agent_config(root, path, &rel_norm) {
            AgentArtifactKind::AgentConfig
        } else {
            AgentArtifactKind::Unclassified
        };
        let (sha256, size_bytes) = hash_file_sha256(path)?;
        items.push(AgentInventoryItem {
            relative_path: rel_norm,
            kind,
            sha256,
            size_bytes,
        });
    }
    items.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(items)
}

/// File-system change event kind for monitored agent/skill roots (AG02).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileEventKind {
    Created,
    Modified,
    Deleted,
    Renamed,
}

/// Minimal-metadata file event record (AG02).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillFileEvent {
    pub event_kind: FileEventKind,
    pub relative_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub observed_at: DateTime<Utc>,
}

/// Writer process and session attribution record with redacted arguments (AG03).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriterAttribution {
    pub pid: u32,
    pub uid: u32,
    pub process_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub redacted_command: String,
}

impl WriterAttribution {
    /// Build a writer attribution record with credential/secret arguments
    /// stripped before storage or notification.
    #[must_use]
    pub fn new(
        pid: u32,
        uid: u32,
        process_name: impl Into<String>,
        session_id: Option<String>,
        raw_args: &[&str],
    ) -> Self {
        Self {
            pid,
            uid,
            process_name: process_name.into(),
            session_id,
            redacted_command: redact_sensitive_args(raw_args),
        }
    }
}

/// Redact credential-bearing flags, bearer tokens, and `KEY=VALUE` pairs so
/// attribution records never leak secrets (AG03).
#[must_use]
pub fn redact_sensitive_args(args: &[&str]) -> String {
    let mut out = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for &arg in args {
        if redact_next {
            out.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        let lower = arg.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "--token" | "--api-key" | "--apikey" | "--secret" | "--password" | "-p" | "bearer"
        ) {
            out.push(arg.to_string());
            redact_next = true;
            continue;
        }
        if let Some((k, _)) = arg.split_once('=') {
            let kl = k.to_ascii_lowercase();
            if kl.contains("token")
                || kl.contains("key")
                || kl.contains("secret")
                || kl.contains("pass")
                || kl.contains("auth")
            {
                out.push(format!("{k}=[REDACTED]"));
                continue;
            }
        }
        if lower.starts_with("sk-")
            || lower.starts_with("ghp_")
            || lower.starts_with("github_pat_")
            || lower.starts_with("bearer ")
        {
            out.push("[REDACTED]".to_string());
            continue;
        }
        out.push(arg.to_string());
    }
    out.join(" ")
}

/// Operator approval action recorded for a skill change notification (AG05).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalActionKind {
    Approve,
    Deny,
    Revoke,
}

/// Minimal-metadata notification emitted when an agent/skill bundle drifts (AG05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillChangeNotification {
    pub notification_id: String,
    pub skill_id: String,
    pub diff: SkillVersionDiff,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer: Option<WriterAttribution>,
    pub events: Vec<SkillFileEvent>,
    pub emitted_at: DateTime<Utc>,
}

/// Persisted approval decision audit record (AG05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillApprovalAuditEntry {
    pub audit_id: String,
    pub notification_id: String,
    pub skill_id: String,
    pub bundle_sha256: String,
    pub action: ApprovalActionKind,
    pub actor: String,
    pub reason: String,
    pub recorded_at: DateTime<Utc>,
}

impl SkillApprovalAuditEntry {
    /// Append this approval audit entry as one JSONL line to `path`.
    pub fn append_jsonl(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create skill audit directory {}", parent.display()))?;
        }
        let mut line = serde_json::to_string(self).context("failed to serialize skill approval audit entry")?;
        line.push('\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("failed to open skill audit log {}", path.display()))?;
        file.write_all(line.as_bytes())
            .with_context(|| format!("failed to write skill audit log {}", path.display()))?;
        file.flush()
            .with_context(|| format!("failed to flush skill audit log {}", path.display()))?;
        Ok(())
    }
}

/// Minimal-metadata pre-load verification receipt consumed by PRX loader / tool
/// executor before loading a skill bundle (AG06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrxLoadVerificationReceipt {
    pub schema: String,
    pub skill_id: String,
    pub version: String,
    pub bundle_sha256: String,
    pub decision: SkillLoadDecision,
    pub allowed_to_load: bool,
    pub verified_at: DateTime<Utc>,
}

/// Schema identifier for [`PrxLoadVerificationReceipt`].
pub const PRX_SKILL_LOAD_RECEIPT_SCHEMA: &str = "sd.skill-load-receipt/1";

/// Re-verify `current` against `approval` and return a structured
/// [`PrxLoadVerificationReceipt`] suitable for PRX pre-load enforcement (AG06).
#[must_use]
pub fn verify_before_load_with_receipt(
    approval: &SkillApprovalRecord,
    current: &SkillBundleSnapshot,
    now: DateTime<Utc>,
) -> PrxLoadVerificationReceipt {
    let decision = verify_before_load(approval, current, now);
    let allowed_to_load = matches!(decision, SkillLoadDecision::Approved { .. });
    PrxLoadVerificationReceipt {
        schema: PRX_SKILL_LOAD_RECEIPT_SCHEMA.to_string(),
        skill_id: current.skill_id.clone(),
        version: current.version.clone(),
        bundle_sha256: current.bundle_sha256.clone(),
        decision,
        allowed_to_load,
        verified_at: now,
    }
}

fn normalize_relative_path(rel: &Path) -> String {
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

fn hash_file_sha256(path: &Path) -> Result<(String, u64)> {
    let mut file = std::fs::File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
            total = total.saturating_add(n as u64);
        }
    }
    Ok((hex_lower(&hasher.finalize()), total))
}

fn compute_bundle_digest(files: &BTreeMap<String, SkillFileDigest>) -> String {
    let mut hasher = Sha256::new();
    for entry in files.values() {
        hasher.update(entry.relative_path.as_bytes());
        hasher.update(b"\0");
        hasher.update(entry.size_bytes.to_le_bytes());
        hasher.update(b"\0");
        hasher.update(entry.sha256.as_bytes());
        hasher.update(b"\n");
    }
    hex_lower(&hasher.finalize())
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use chrono::Duration;

    use super::*;

    fn write_synthetic_skill(dir: &Path) {
        std::fs::create_dir_all(dir.join("scripts")).unwrap();
        std::fs::write(dir.join("SKILL.md"), "# Synthetic Review Skill\nSafe text only.\n").unwrap();
        std::fs::write(dir.join("scripts/check.txt"), "step=1\n").unwrap();
    }

    #[test]
    fn clean_skill_bundle_passes_and_mutations_force_reevaluation_with_attribution() {
        let tmp = tempfile::tempdir().unwrap();
        write_synthetic_skill(tmp.path());
        let now = Utc::now();
        let baseline = SkillBundleSnapshot::capture_dir(tmp.path(), "synthetic-skill", "1.0.0", "local", now).unwrap();
        assert_eq!(baseline.files.len(), 2);

        let approval = SkillApprovalRecord {
            approval_id: "apr-001".to_string(),
            approved_by: "reviewer".to_string(),
            approved_at: now,
            expires_at: Some(now + Duration::hours(24)),
            revoked: false,
            baseline: baseline.clone(),
        };

        // 1. Unmodified bundle approves cleanly.
        let fresh = SkillBundleSnapshot::capture_dir(tmp.path(), "synthetic-skill", "1.0.0", "local", now).unwrap();
        assert_eq!(
            verify_before_load(&approval, &fresh, now),
            SkillLoadDecision::Approved {
                approval_id: "apr-001".to_string(),
                bundle_sha256: baseline.bundle_sha256.clone(),
            }
        );

        // 2. 1-byte modification in SKILL.md triggers ReevaluationRequired with Modified attribution.
        std::fs::write(
            tmp.path().join("SKILL.md"),
            "# Synthetic Review Skill\nSafe text only!\n",
        )
        .unwrap();
        let modified = SkillBundleSnapshot::capture_dir(tmp.path(), "synthetic-skill", "1.0.0", "local", now).unwrap();
        match verify_before_load(&approval, &modified, now) {
            SkillLoadDecision::ReevaluationRequired { diff, .. } => {
                assert_eq!(diff.changes.len(), 1);
                assert_eq!(diff.changes[0].relative_path, "SKILL.md");
                assert_eq!(diff.changes[0].kind, FileChangeKind::Modified);
                assert_ne!(diff.changes[0].old_sha256, diff.changes[0].new_sha256);
            }
            other => panic!("expected ReevaluationRequired, got {other:?}"),
        }

        // 3. Added file and removed file are attributed separately.
        std::fs::write(
            tmp.path().join("SKILL.md"),
            "# Synthetic Review Skill\nSafe text only.\n",
        )
        .unwrap();
        std::fs::remove_file(tmp.path().join("scripts/check.txt")).unwrap();
        std::fs::write(tmp.path().join("extra.txt"), "new-file").unwrap();
        let added_removed =
            SkillBundleSnapshot::capture_dir(tmp.path(), "synthetic-skill", "1.0.0", "local", now).unwrap();
        match verify_before_load(&approval, &added_removed, now) {
            SkillLoadDecision::ReevaluationRequired { diff, .. } => {
                assert_eq!(diff.changes.len(), 2);
                assert_eq!(diff.changes[0].relative_path, "extra.txt");
                assert_eq!(diff.changes[0].kind, FileChangeKind::Added);
                assert_eq!(diff.changes[1].relative_path, "scripts/check.txt");
                assert_eq!(diff.changes[1].kind, FileChangeKind::Removed);
            }
            other => panic!("expected ReevaluationRequired, got {other:?}"),
        }

        // 4. Version drift without content change also forces re-evaluation.
        let bumped = SkillBundleSnapshot {
            version: "1.1.0".to_string(),
            ..baseline.clone()
        };
        match verify_before_load(&approval, &bumped, now) {
            SkillLoadDecision::ReevaluationRequired { diff, .. } => {
                assert!(diff.version_changed);
                assert_eq!(diff.changes, Vec::<SkillFileChange>::new());
            }
            other => panic!("expected ReevaluationRequired for version bump, got {other:?}"),
        }

        // 5. Expired and revoked approvals are denied even on identical content.
        assert!(matches!(
            verify_before_load(&approval, &baseline, now + Duration::hours(25)),
            SkillLoadDecision::DeniedExpired { .. }
        ));
        let mut revoked = approval;
        revoked.revoked = true;
        assert!(matches!(
            verify_before_load(&revoked, &baseline, now),
            SkillLoadDecision::DeniedRevoked { .. }
        ));

        // 6. Empty skill directory is denied fail-closed.
        let empty_dir = tempfile::tempdir().unwrap();
        let empty_snap =
            SkillBundleSnapshot::capture_dir(empty_dir.path(), "synthetic-skill", "1.0.0", "local", now).unwrap();
        assert!(matches!(
            verify_before_load(&revoked, &empty_snap, now),
            SkillLoadDecision::DeniedEmptyBundle { .. }
        ));
    }

    #[test]
    fn ag01_to_ag06_minimal_metadata_inventory_redacted_writer_approval_and_prx_load_receipt() {
        let tmp = tempfile::tempdir().unwrap();
        let secret_body = "API_KEY=sk-secret-synthetic-99999\n";
        std::fs::create_dir_all(tmp.path().join("skills/demo")).unwrap();
        std::fs::write(tmp.path().join("agent.toml"), secret_body).unwrap();
        std::fs::write(tmp.path().join("skills/demo/SKILL.md"), "# Demo\n").unwrap();

        // AG01: inventory exports metadata only, never file body or secret values.
        let inv = discover_agent_inventory(tmp.path()).unwrap();
        assert_eq!(inv.len(), 2);
        let inv_json = serde_json::to_string(&inv).unwrap();
        assert!(!inv_json.contains("sk-secret-synthetic-99999"));
        assert!(!inv_json.contains("API_KEY"));

        // AG03: writer attribution redacts tokens and key=value args.
        let writer = WriterAttribution::new(
            4242,
            1000,
            "agent-cli",
            Some("sess-01".to_string()),
            &[
                "agent-cli",
                "--token",
                "tok-synthetic-abc",
                "API_KEY=sk-secret-synthetic-99999",
                "sk-live-synthetic-123",
                "sync",
            ],
        );
        let writer_json = serde_json::to_string(&writer).unwrap();
        assert!(!writer_json.contains("tok-synthetic-abc"));
        assert!(!writer_json.contains("sk-secret-synthetic-99999"));
        assert!(!writer_json.contains("sk-live-synthetic-123"));
        assert!(writer_json.contains("[REDACTED]"));

        // AG02 + AG04 + AG05 + AG06: drift notification, persisted approval audit, and PRX load receipt.
        let now = Utc::now();
        let skill_dir = tmp.path().join("skills/demo");
        let base = SkillBundleSnapshot::capture_dir(&skill_dir, "demo", "1.0.0", "local", now).unwrap();
        let approval = SkillApprovalRecord {
            approval_id: "apr-ag-1".to_string(),
            approved_by: "owner".to_string(),
            approved_at: now,
            expires_at: None,
            revoked: false,
            baseline: base.clone(),
        };
        let ok_receipt = verify_before_load_with_receipt(&approval, &base, now);
        assert!(ok_receipt.allowed_to_load);

        std::fs::write(skill_dir.join("SKILL.md"), "# Demo v2\n").unwrap();
        let drifted = SkillBundleSnapshot::capture_dir(&skill_dir, "demo", "1.0.0", "local", now).unwrap();
        let blocked_receipt = verify_before_load_with_receipt(&approval, &drifted, now);
        assert!(!blocked_receipt.allowed_to_load);

        let notif = SkillChangeNotification {
            notification_id: "notif-1".to_string(),
            skill_id: "demo".to_string(),
            diff: diff_snapshots(&base, &drifted),
            writer: Some(writer),
            events: vec![SkillFileEvent {
                event_kind: FileEventKind::Modified,
                relative_path: "SKILL.md".to_string(),
                sha256: Some(drifted.files["SKILL.md"].sha256.clone()),
                observed_at: now,
            }],
            emitted_at: now,
        };
        let notif_json = serde_json::to_string(&notif).unwrap();
        assert!(!notif_json.contains("sk-secret-synthetic-99999"));

        let audit_log = tmp.path().join("audit/skill_approvals.jsonl");
        let audit_entry = SkillApprovalAuditEntry {
            audit_id: "aud-1".to_string(),
            notification_id: notif.notification_id,
            skill_id: "demo".to_string(),
            bundle_sha256: drifted.bundle_sha256,
            action: ApprovalActionKind::Deny,
            actor: "reviewer".to_string(),
            reason: "unexpected drift".to_string(),
            recorded_at: now,
        };
        audit_entry.append_jsonl(&audit_log).unwrap();
        let parsed: SkillApprovalAuditEntry =
            serde_json::from_str(std::fs::read_to_string(&audit_log).unwrap().trim()).unwrap();
        assert_eq!(parsed.action, ApprovalActionKind::Deny);
    }

    #[test]
    fn r3_07_inventory_classification_is_root_invariant_and_excludes_ordinary_notes_from_agent_config() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let bundle = root.join("skills/paint");
        std::fs::create_dir_all(bundle.join("scripts")).unwrap();
        std::fs::create_dir_all(root.join("notes")).unwrap();
        std::fs::write(root.join("notes/meeting.txt"), "Project meeting").unwrap();
        std::fs::write(root.join("agent.toml"), "style='ordinary'").unwrap();
        std::fs::write(bundle.join("SKILL.md"), "# Paint").unwrap();
        std::fs::write(bundle.join("scripts/colour.txt"), "blue").unwrap();

        let ws_items = discover_agent_inventory(root).unwrap();
        let kind_of =
            |items: &[AgentInventoryItem], path: &str| items.iter().find(|i| i.relative_path == path).map(|i| i.kind);
        assert_eq!(kind_of(&ws_items, "agent.toml"), Some(AgentArtifactKind::AgentConfig));
        assert_eq!(
            kind_of(&ws_items, "notes/meeting.txt"),
            Some(AgentArtifactKind::Unclassified)
        );
        assert_eq!(
            kind_of(&ws_items, "skills/paint/SKILL.md"),
            Some(AgentArtifactKind::SkillBundleFile)
        );
        assert_eq!(
            kind_of(&ws_items, "skills/paint/scripts/colour.txt"),
            Some(AgentArtifactKind::SkillBundleFile)
        );

        // Scanning the skill bundle directory directly MUST yield the exact same
        // SkillBundleFile classification for scripts/colour.txt (root-invariant).
        let bundle_items = discover_agent_inventory(&bundle).unwrap();
        assert_eq!(
            kind_of(&bundle_items, "SKILL.md"),
            Some(AgentArtifactKind::SkillBundleFile)
        );
        assert_eq!(
            kind_of(&bundle_items, "scripts/colour.txt"),
            Some(AgentArtifactKind::SkillBundleFile)
        );
    }

    #[test]
    fn r4_05_root_invariant_toml_skill_and_tool_config_classification() {
        let ws = tempfile::tempdir().unwrap();
        let root = ws.path();
        std::fs::create_dir_all(root.join("skills/drawing")).unwrap();
        std::fs::write(root.join("skills/drawing/SKILL.toml"), "name = \"drawing\"\n").unwrap();
        std::fs::write(root.join("skills/drawing/reference.txt"), "ref").unwrap();
        std::fs::create_dir_all(root.join(".codex")).unwrap();
        std::fs::write(root.join(".codex/config.toml"), "model = \"x\"\n").unwrap();
        std::fs::create_dir_all(root.join(".claude")).unwrap();
        std::fs::write(root.join(".claude/settings.json"), "{}").unwrap();
        std::fs::create_dir_all(root.join(".gemini")).unwrap();
        std::fs::write(root.join(".gemini/settings.json"), "{}").unwrap();
        std::fs::write(root.join("AGENTS.override.md"), "override").unwrap();
        std::fs::write(root.join(".claude.json"), "{}").unwrap();
        std::fs::create_dir_all(root.join("notes")).unwrap();
        std::fs::write(root.join("notes/meeting.txt"), "plain notes").unwrap();

        let from_ws = discover_agent_inventory(root).unwrap();
        let ws_kind = |rel: &str| from_ws.iter().find(|i| i.relative_path == rel).map(|i| i.kind);
        assert_eq!(
            ws_kind("skills/drawing/SKILL.toml"),
            Some(AgentArtifactKind::SkillBundleFile)
        );
        assert_eq!(
            ws_kind("skills/drawing/reference.txt"),
            Some(AgentArtifactKind::SkillBundleFile)
        );
        assert_eq!(ws_kind(".codex/config.toml"), Some(AgentArtifactKind::AgentConfig));
        assert_eq!(ws_kind(".claude/settings.json"), Some(AgentArtifactKind::AgentConfig));
        assert_eq!(ws_kind(".gemini/settings.json"), Some(AgentArtifactKind::AgentConfig));
        assert_eq!(ws_kind("AGENTS.override.md"), Some(AgentArtifactKind::AgentConfig));
        assert_eq!(ws_kind(".claude.json"), Some(AgentArtifactKind::AgentConfig));
        assert_eq!(ws_kind("notes/meeting.txt"), Some(AgentArtifactKind::Unclassified));

        // Scanning each tool/package directory directly as root MUST preserve exact classification.
        let from_drawing = discover_agent_inventory(&root.join("skills/drawing")).unwrap();
        for f in ["SKILL.toml", "reference.txt"] {
            assert_eq!(
                from_drawing.iter().find(|i| i.relative_path == f).map(|i| i.kind),
                Some(AgentArtifactKind::SkillBundleFile),
                "standalone drawing root: {f}"
            );
        }
        for (dir, file) in [
            (".codex", "config.toml"),
            (".claude", "settings.json"),
            (".gemini", "settings.json"),
        ] {
            let inv = discover_agent_inventory(&root.join(dir)).unwrap();
            assert_eq!(
                inv.iter().find(|i| i.relative_path == file).map(|i| i.kind),
                Some(AgentArtifactKind::AgentConfig),
                "standalone tool root {dir}/{file}"
            );
        }
        let from_notes = discover_agent_inventory(&root.join("notes")).unwrap();
        assert_eq!(
            from_notes
                .iter()
                .find(|i| i.relative_path == "meeting.txt")
                .map(|i| i.kind),
            Some(AgentArtifactKind::Unclassified)
        );
    }
}
