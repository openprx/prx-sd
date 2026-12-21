use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use colored::Colorize;
use prx_sd_quarantine::{
    EntryOutcome, KeptReason, ListLimits, OwnerChangeReason, RestoreDenied, RestoreOptions, RestoreStage, RestoreTo,
    VaultListing,
};
use prx_sd_remediation::{ActionState, QuarantineOpKind, QuarantineReceipt};
use prx_sd_safefs::error::SymlinkReason;

use crate::QuarantineAction;
use crate::output;

/// Open the real encrypted quarantine vault.
fn open_quarantine(data_dir: &Path) -> Result<prx_sd_quarantine::Quarantine> {
    let vault_dir = data_dir.join("quarantine");
    prx_sd_quarantine::Quarantine::new(vault_dir).context("failed to open quarantine vault")
}

/// A path for a prompt or a message, escaped: recorded paths come from the
/// vault's metadata and can carry terminal controls (audit 1e-3 F-5).
fn shown(path: &Path) -> String {
    output::untrusted_path(path.as_os_str())
}

/// Prompt the user for a yes/no confirmation. Returns `true` for yes.
fn confirm(prompt: &str) -> bool {
    print!("{prompt} [y/N] ");
    io::stdout().flush().ok();
    let mut input = String::new();
    if io::stdin().read_line(&mut input).is_err() {
        return false;
    }
    matches!(input.trim().to_lowercase().as_str(), "y" | "yes")
}

/// The vault of the data directory `trust` judged, for a command that only
/// reads it (`list`, `stats`), with the bounds its listing is read within.
/// A trusted directory's vault is opened as every command opens it and is
/// read whole. In a directory that is not trusted, the command says so and
/// opens an existing vault read-only, so nothing is created or changed in
/// it, and reads it within [`ListLimits::UNTRUSTED`] (audit FU-6); `None`
/// when it has no vault.
fn open_for_reading(trust: &prx_sd_core::DataDirTrust) -> Result<Option<(prx_sd_quarantine::Quarantine, ListLimits)>> {
    let work = super::readable_data_dir(trust)?;
    let limits = ListLimits::for_data_dir(trust.is_trusted());
    if trust.is_trusted() {
        return open_quarantine(work).map(|q| Some((q, limits)));
    }
    let vault = prx_sd_quarantine::Quarantine::open_existing(&work.join("quarantine"))
        .context("failed to open quarantine vault")?;
    Ok(vault.map(|q| (q, limits)))
}

/// The note after a bounded listing of an untrusted vault that did not
/// show all of it: where it stopped, and how many records it skipped.
/// `None` when the listing is complete or was not bounded.
fn partial_listing_note(listing: &VaultListing, limits: ListLimits) -> Option<String> {
    if limits == ListLimits::NONE || (!listing.truncated && listing.skipped == 0) {
        return None;
    }
    let mut parts = Vec::new();
    if listing.truncated {
        parts.push(format!(
            "reading stopped at {} entries or {} names per directory, so more entries exist than are shown",
            limits.max_entries, limits.max_names
        ));
    }
    if listing.skipped > 0 {
        parts.push(format!(
            "{} record(s) skipped (unreadable, larger than {} KiB, or not valid)",
            listing.skipped,
            limits.max_meta_len / 1024
        ));
    }
    Some(format!(
        "the vault of the untrusted data directory is shown in part: {}",
        parts.join("; ")
    ))
}

/// Print [`partial_listing_note`] on standard error, when there is one.
fn print_partial_listing_note(listing: &VaultListing, limits: ListLimits) {
    if let Some(note) = partial_listing_note(listing, limits) {
        eprintln!("{} {note}", "note:".yellow());
    }
}

pub fn run(action: QuarantineAction, data_dir: &Path) -> Result<()> {
    // One trust decision (audit R2-2): `list` and `stats` read the directory
    // it judged and say when that directory is not trusted; `restore`,
    // `delete` and `delete-all` refuse an untrusted directory before the
    // vault is opened, and otherwise work only in the judged directory.
    let trust = super::decide_data_dir(data_dir);
    let writable = |command: &str| super::require_writable_data_dir(&trust, command);
    match action {
        QuarantineAction::List => cmd_list(&trust),
        QuarantineAction::Restore {
            id,
            to,
            overwrite,
            yes,
            allow_root_owned_directory,
            allow_owner_change,
        } => {
            let flags = RestoreFlags {
                overwrite,
                yes,
                allow_root_owned_directory,
                allow_owner_change,
            };
            cmd_restore(writable("quarantine restore"), &id, to.as_deref(), flags)
        }
        QuarantineAction::Delete { id } => cmd_delete(writable("quarantine delete"), &id),
        QuarantineAction::DeleteAll { yes } => cmd_delete_all(writable("quarantine delete-all"), yes),
        QuarantineAction::Stats => cmd_stats(&trust),
        QuarantineAction::Migrate => cmd_migrate(writable("quarantine migrate")),
    }
}

fn cmd_list(trust: &prx_sd_core::DataDirTrust) -> Result<()> {
    let entries = match open_for_reading(trust)? {
        Some((q, limits)) => {
            let listing = q.list_limited(limits)?;
            print_partial_listing_note(&listing, limits);
            listing.entries
        }
        None => Vec::new(),
    };

    if entries.is_empty() {
        println!("{}", "No quarantined files.".dimmed());
        return Ok(());
    }

    let headers = &["ID", "Original Path", "Threat", "Date", "Size"];
    output::print_table(headers, &list_rows(&entries));
    println!("\n{} quarantined file(s)", entries.len());
    Ok(())
}

/// The rows of `sd quarantine list`. The recorded path and threat name come
/// from the vault's metadata and are shown escaped (audit 1e-3 F-5).
fn list_rows(entries: &[(prx_sd_quarantine::QuarantineId, prx_sd_quarantine::QuarantineMeta)]) -> Vec<Vec<String>> {
    entries
        .iter()
        .map(|(id, meta)| {
            vec![
                id.to_string().chars().take(8).collect::<String>(),
                shown(&meta.original_path),
                output::untrusted_text(&meta.threat_name),
                meta.quarantine_time.format("%Y-%m-%dT%H:%M:%S").to_string(),
                output::format_bytes(meta.file_size),
            ]
        })
        .collect()
}

/// The flags of `sd quarantine restore` that answer its questions (design
/// 4.3).
#[derive(Debug, Clone, Copy, Default)]
#[allow(clippy::struct_excessive_bools)] // one field per command-line flag
struct RestoreFlags {
    /// Replace an existing file (asks first unless `yes`).
    overwrite: bool,
    /// Answers the overwrite question only.
    yes: bool,
    /// Retry with the token of a `RootOwnedDirectory` refusal without asking.
    allow_root_owned_directory: bool,
    /// Retry with the token of an `OwnerChange` refusal without asking.
    allow_owner_change: bool,
}

/// What `sd quarantine restore` does after a refused attempt.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    /// Try again with these options.
    Retry(RestoreOptions),
    /// Give up with this message.
    Stop(String),
}

/// At most this many attempts: each retry adds an answer, and a token only
/// changes when the directory was replaced in between.
const MAX_ATTEMPTS: usize = 8;

/// A question on the terminal; `None` when standard input is not one.
type Ask<'a> = Option<&'a mut dyn FnMut(&str) -> bool>;

/// Decide what to do after `denied`, for an attempt that ran with
/// `options`. `ask` puts a question to the user on a terminal. `--yes`
/// answers only the overwrite question; a confirmation token is used
/// automatically only for the directory of the first refusal (a second
/// refusal with a token already passed means the directory changed).
fn next_step(denied: &RestoreDenied, options: RestoreOptions, flags: RestoreFlags, ask: Ask<'_>, euid: u32) -> Next {
    let aborted = || Next::Stop("Not restored: aborted.".to_string());
    match denied {
        RestoreDenied::AlreadyExists { path } => {
            if !flags.overwrite || options.overwrite {
                return Next::Stop(format!(
                    "Not restored: {} already exists. Use --overwrite to replace it.",
                    shown(path)
                ));
            }
            if flags.yes {
                return Next::Retry(options.overwrite(true));
            }
            match ask.map(|ask| ask(&format!("Replace existing file {}?", shown(path)))) {
                Some(true) => Next::Retry(options.overwrite(true)),
                Some(false) => aborted(),
                None => Next::Stop(format!(
                    "Not restored: {} already exists. Replacing it needs a confirmation: run on a terminal or add \
                     --yes.",
                    shown(path)
                )),
            }
        }
        RestoreDenied::RootOwnedDirectory { path, confirm } => {
            let warning = format!(
                "{} is owned by root. Restoring a file detected as malicious there can affect the whole system.",
                shown(path)
            );
            let again = options.root_owned_directory.is_some();
            if flags.allow_root_owned_directory && !again {
                return Next::Retry(options.confirm_root_owned_directory(*confirm));
            }
            match ask.map(|ask| ask(&format!("{warning} Continue?"))) {
                Some(true) => Next::Retry(options.confirm_root_owned_directory(*confirm)),
                Some(false) => aborted(),
                None if again => Next::Stop(format!(
                    "Not restored: {} was replaced after the first attempt; run the command again.",
                    shown(path)
                )),
                None => Next::Stop(format!(
                    "Not restored: {warning} Run on a terminal to confirm, or add --allow-root-owned-directory."
                )),
            }
        }
        RestoreDenied::OwnerChange {
            path,
            from,
            to,
            recorded_mode,
            reason,
            confirm,
        } => {
            let question = owner_change_question(path, *from, *to, *recorded_mode, *reason);
            let again = options.owner_change.is_some();
            if flags.allow_owner_change && !again {
                return Next::Retry(options.confirm_owner_change(*confirm));
            }
            match ask.map(|ask| ask(&question)) {
                Some(true) => Next::Retry(options.confirm_owner_change(*confirm)),
                Some(false) => aborted(),
                None if again => Next::Stop(format!(
                    "Not restored: {} changed after the first attempt; run the command again.",
                    shown(path)
                )),
                None => Next::Stop(format!(
                    "Not restored: {question} Run on a terminal to confirm, or add --allow-owner-change."
                )),
            }
        }
        other => Next::Stop(refusal_message(other, euid, None)),
    }
}

/// The owner-change question of design 4.3, by reason.
fn owner_change_question(
    dir: &Path,
    from: Option<u32>,
    to: u32,
    mode: Option<u32>,
    reason: OwnerChangeReason,
) -> String {
    let uid = |u: Option<u32>| u.map_or_else(|| "?".to_string(), |u| u.to_string());
    match reason {
        OwnerChangeReason::NotReadable => format!(
            "The restored file will belong to uid {to}. It was owned by uid {} with mode {}, so uid {to} could not \
             read it before. Give it to uid {to}?",
            uid(from),
            mode.map_or_else(|| "?".to_string(), |m| format!("{m:04o}"))
        ),
        OwnerChangeReason::NoRecord => format!(
            "No owner was recorded for this entry (quarantined before this version). The restored file will belong \
             to uid {to}, who may not have been able to read it. Continue?"
        ),
        OwnerChangeReason::UntrustedMount => format!(
            "{} is on a removable, FUSE or nosuid file system whose ownership cannot be trusted; anyone with access \
             to it may read the restored file. Continue?",
            shown(dir)
        ),
    }
}

/// The refusal text for a restore to the recorded path from a vault that is
/// not root's (design 4.3).
const UNTRUSTED_VAULT_MESSAGE: &str = "This vault is not owned by root, so its recorded original path cannot be \
                                       trusted. Restore with an explicit --to PATH you have checked.";

/// The message for a refusal that needs no answer (design 4.3, 13.7).
/// `dir_uid` is the owner of a refused link's directory, when known.
fn refusal_message(denied: &RestoreDenied, euid: u32, dir_uid: Option<u32>) -> String {
    match denied {
        RestoreDenied::Symlink {
            path,
            reason,
            link_owner,
            link_target,
            suggested,
        } => symlink_message(
            path,
            *reason,
            *link_owner,
            link_target.as_deref(),
            suggested.as_deref(),
            euid,
            dir_uid,
        ),
        RestoreDenied::UntrustedVault { .. } => {
            // Never names the recorded original path: its owner may have
            // forged it (design 4.3, audit P2-5).
            UNTRUSTED_VAULT_MESSAGE.to_string()
        }
        RestoreDenied::ParentDirComponent { .. } => {
            "Not restored: the path contains '..' after a directory name. Give an absolute path without '..'."
                .to_string()
        }
        RestoreDenied::OwnershipNotApplied { path } => format!(
            "Not restored: the file system at {0} did not apply the owner root asked for (for example NFS with \
             root_squash). An empty directory may be left at {0}. Restore to a local file system and move the file \
             as the owner.",
            shown(path)
        ),
        RestoreDenied::TargetChanged { path } => format!(
            "Not restored: the target changed while restoring (another process modified it); nothing was restored \
             and the file is still in quarantine: {}. Check {} and try again.",
            shown(path),
            shown(path.parent().unwrap_or(path))
        ),
        RestoreDenied::NoFileName { path } => format!("Not restored: the path has no file name: {}", shown(path)),
        RestoreDenied::RelativePath { path } => format!("Not restored: the path is not absolute: {}", shown(path)),
        RestoreDenied::SystemDirectory { path } => {
            format!(
                "Not restored: restoring to a system directory is denied: {}",
                shown(path)
            )
        }
        RestoreDenied::NotARegularFile { path } => format!(
            "Not restored: the target exists and is not a regular file: {}",
            shown(path)
        ),
        RestoreDenied::AlreadyExists { path } => format!("Not restored: {} already exists.", shown(path)),
        RestoreDenied::UnsupportedPlatform { path } => format!(
            "Not restored: restore is not available on this platform in this version; the file stays in the \
             vault: {}",
            shown(path)
        ),
        RestoreDenied::UnsupportedFormat { path, version } => format!(
            "Not restored: the entry was written in metadata format {version}, which this version does not know; \
             restore it with the version that wrote it: {}",
            shown(path)
        ),
        // The remaining refusals are answered in `next_step`; anything newer
        // is shown with its hidden characters escaped.
        other => format!("Not restored: {}", output::untrusted_text(&other.to_string())),
    }
}

/// The text for a refused symbolic link (design 13.7 rows 1, 2a, 2b, 2c).
/// The link's target is shown escaped; the suggested path only for a link
/// that belongs to the effective user.
fn symlink_message(
    link: &Path,
    reason: SymlinkReason,
    link_owner: Option<u32>,
    target: Option<&Path>,
    suggested: Option<&Path>,
    euid: u32,
    dir_uid: Option<u32>,
) -> String {
    let dir = shown(link.parent().unwrap_or(link));
    let link_shown = shown(link);
    let points_to = target.map_or_else(String::new, |t| {
        format!(" It points to {}.", output::untrusted_path(t.as_os_str()))
    });
    let own = link_owner.is_some_and(|owner| prx_sd_quarantine::suggestion_allowed(euid, owner));
    let advice = |fallback: &str| {
        suggested.filter(|_| own).map_or_else(
            || format!(" {fallback}"),
            |p| {
                format!(
                    " If you trust it, restore with --to {}.",
                    output::untrusted_path(p.as_os_str())
                )
            },
        )
    };
    let why = match reason {
        SymlinkReason::UntrustedOwner => Some(format!(
            "in {dir}, which belongs to {}",
            dir_uid.map_or_else(|| "another user".to_string(), |u| format!("uid {u}"))
        )),
        SymlinkReason::WritableByOthers => Some(format!("in {dir}, which other users can write to")),
        SymlinkReason::UntrustedMount => {
            Some("on a removable, FUSE, network or nosuid file system whose ownership cannot be trusted".to_string())
        }
        _ => None,
    };
    if let Some(why) = why {
        let fallback = if reason == SymlinkReason::UntrustedOwner {
            "Check that location and restore with --to and the real path."
        } else {
            "Restore with --to and the real path."
        };
        return format!(
            "Not restored: {link_shown} is a symbolic link {why}, so it is not followed.{points_to}{}",
            advice(fallback)
        );
    }
    match reason {
        SymlinkReason::Dangling => format!(
            "Not restored: {link_shown} points to {}, which does not exist. Nothing is created through a symbolic \
             link; create the directory or restore with --to the real path.",
            target.map_or_else(|| "a location".to_string(), |t| output::untrusted_path(t.as_os_str()))
        ),
        SymlinkReason::TooManyLinks => {
            format!("Not restored: too many symbolic links (more than 40, or a loop) at {link_shown}.")
        }
        _ => format!(
            "Not restored: the target {link_shown} is a symbolic link; a restore never writes through a link. \
             Remove the link or restore to the file it points to."
        ),
    }
}

/// The message for a restore error that is not a refusal: permission
/// errors name the directory (design 13.7 rows 3 and 4a).
fn restore_error_message(err: &anyhow::Error, requested: &Path) -> Option<String> {
    let denied = err
        .chain()
        .filter_map(|c| c.downcast_ref::<io::Error>())
        .any(|e| e.kind() == io::ErrorKind::PermissionDenied);
    if !denied {
        return None;
    }
    match err.downcast_ref::<RestoreStage>()? {
        RestoreStage::ReplaceFile { dir } => Some(format!(
            "Not restored: replacing {path} needs write access to {dir}, not only to the file. Restore to another \
             path, or as a user who can write {dir}.",
            path = shown(requested),
            dir = shown(dir)
        )),
        RestoreStage::Resolve { dir } => {
            let macos = if cfg!(target_os = "macos") {
                " On macOS a restore cannot pass through a directory you can enter but not list. Restore to a \
                 directory you can read, then move the file."
            } else {
                ""
            };
            Some(format!("Not restored: permission denied at {}.{macos}", shown(dir)))
        }
        _ => None,
    }
}

/// A relative `--to` against the physical working directory `cwd`: only
/// leading `..` components are resolved; a `..` after a name stays and is
/// refused by the vault (design 13.7 row 8). A trailing separator names a
/// directory and is refused.
fn absolute_target(dest: &Path, cwd: &Path) -> Result<PathBuf> {
    if prx_sd_safefs::ops::ends_in_separator(dest) {
        anyhow::bail!(
            "Not restored: {} ends in a separator, so it names a directory. Give the path of the file.",
            shown(dest)
        );
    }
    Ok(prx_sd_safefs::ops::make_absolute_from(dest, cwd))
}

/// Ask on the terminal; `false` on end of input.
fn ask_terminal(question: &str) -> bool {
    confirm(question)
}

/// The owner of the directory holding a refused link, for the message only.
fn link_dir_uid(denied: &RestoreDenied) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let RestoreDenied::Symlink { path, .. } = denied {
            return std::fs::symlink_metadata(path.parent()?).ok().map(|m| m.uid());
        }
    }
    let _ = denied;
    None
}

/// Persist a structured quarantine/restore action receipt under
/// `<data_dir>/audit/quarantine_receipts.jsonl`. Failures are logged and never
/// silently dropped.
fn record_quarantine_receipt(data_dir: &Path, receipt: &QuarantineReceipt) {
    let path = data_dir.join("audit").join("quarantine_receipts.jsonl");
    if let Err(err) = receipt.append_jsonl(&path) {
        tracing::warn!(
            path = %path.display(),
            operation = ?receipt.operation,
            state = ?receipt.state,
            error = %err,
            "failed to persist quarantine receipt"
        );
    }
}

fn cmd_restore(data_dir: &Path, id: &str, dest: Option<&Path>, flags: RestoreFlags) -> Result<()> {
    let q = open_quarantine(data_dir)?;
    let entries = q.list()?;

    let (full_id, meta) = entries
        .iter()
        .find(|(eid, _)| eid.to_string().starts_with(id))
        .with_context(|| format!("no quarantine entry matching id '{id}'"))?;

    // The vault refuses relative targets; a relative `--to` is meant relative
    // to the user's current directory, so resolve its leading `..` here.
    let explicit = match dest {
        Some(dest) => {
            let cwd = std::env::current_dir().context("failed to read the current directory")?;
            Some(absolute_target(dest, &cwd)?)
        }
        None => None,
    };
    let to = explicit.as_deref().map_or(RestoreTo::Original, RestoreTo::Path);
    let requested = explicit.as_deref().unwrap_or(meta.original_path.as_path());
    let euid = effective_uid();
    let mut options = RestoreOptions::new();
    let mut terminal = |q: &str| ask_terminal(q);
    let interactive = io::stdin().is_terminal();

    // The vault validates the target (system deny list, symbolic links,
    // existing files, root policy) and creates missing parent directories
    // safely; each question is answered by a retry with a new option.
    let mut attempts = 0;
    let report = loop {
        attempts += 1;
        match q.restore_with_options(*full_id, to, options) {
            Ok(report) => break report,
            Err(e) => {
                let Some(denied) = e.downcast_ref::<RestoreDenied>() else {
                    let msg = restore_error_message(&e, requested)
                        .unwrap_or_else(|| output::untrusted_text(&format!("failed to restore {full_id}: {e:#}")));
                    record_quarantine_receipt(
                        data_dir,
                        &QuarantineReceipt::new(
                            QuarantineOpKind::Restore,
                            ActionState::Failed,
                            Some(full_id.to_string()),
                            Some(requested.display().to_string()),
                            "cli",
                            true,
                            Some(msg.clone()),
                        ),
                    );
                    anyhow::bail!(msg);
                };
                if let RestoreDenied::Symlink { .. } = denied {
                    let msg = refusal_message(denied, euid, link_dir_uid(denied));
                    record_quarantine_receipt(
                        data_dir,
                        &QuarantineReceipt::new(
                            QuarantineOpKind::Restore,
                            ActionState::Refused,
                            Some(full_id.to_string()),
                            Some(requested.display().to_string()),
                            "cli",
                            true,
                            Some(msg.clone()),
                        ),
                    );
                    anyhow::bail!(msg);
                }
                let ask: Ask<'_> = if interactive { Some(&mut terminal) } else { None };
                match next_step(denied, options, flags, ask, euid) {
                    Next::Retry(next) if attempts < MAX_ATTEMPTS => options = next,
                    Next::Retry(_) => {
                        let msg = "Not restored: the target kept changing; run the command again.".to_string();
                        record_quarantine_receipt(
                            data_dir,
                            &QuarantineReceipt::new(
                                QuarantineOpKind::Restore,
                                ActionState::Failed,
                                Some(full_id.to_string()),
                                Some(requested.display().to_string()),
                                "cli",
                                true,
                                Some(msg.clone()),
                            ),
                        );
                        anyhow::bail!(msg);
                    }
                    Next::Stop(text) => {
                        record_quarantine_receipt(
                            data_dir,
                            &QuarantineReceipt::new(
                                QuarantineOpKind::Restore,
                                ActionState::Refused,
                                Some(full_id.to_string()),
                                Some(requested.display().to_string()),
                                "cli",
                                true,
                                Some(text.clone()),
                            ),
                        );
                        anyhow::bail!(text);
                    }
                }
            }
        }
    };

    // Delete from quarantine after successful restore; never silently ignore a
    // vault removal failure — record `vault_preserved = true` and warn.
    let (vault_preserved, cleanup_reason) = match q.delete(*full_id) {
        Ok(()) => (false, None),
        Err(err) => {
            tracing::warn!(
                id = %full_id,
                error = %err,
                "restored file but failed to remove quarantine vault entry"
            );
            let reason = format!("vault_delete_failed_after_restore: {err}");
            eprintln!(
                "{} Restored file, but vault copy {} was preserved because removal failed: {}",
                "WARN".yellow().bold(),
                id,
                output::untrusted_text(&err.to_string())
            );
            (true, Some(reason))
        }
    };
    record_quarantine_receipt(
        data_dir,
        &QuarantineReceipt::new(
            QuarantineOpKind::Restore,
            ActionState::Succeeded,
            Some(full_id.to_string()),
            Some(report.path.display().to_string()),
            "cli",
            vault_preserved,
            cleanup_reason,
        ),
    );

    let owner = report.uid.map_or_else(|| "?".to_string(), |u| u.to_string());
    let mode = report.mode.map_or_else(|| "?".to_string(), |m| format!("{m:04o}"));
    println!(
        "{} Restored {} -> {} (owner {owner}, mode {mode})",
        "OK".green().bold(),
        id,
        shown(&report.path)
    );
    if let Some(note) = link_note(requested, &report.path) {
        println!("   {note}");
    }
    Ok(())
}

/// A note when the restored file's physical path differs from the path
/// asked for: the walk followed a symbolic link in a directory only root or
/// the caller can change (design 2.2 rule 2; rule 3: reports show the
/// physical path). `None` when they are the same.
fn link_note(requested: &Path, physical: &Path) -> Option<String> {
    let requested = std::path::absolute(requested).unwrap_or_else(|_| requested.to_path_buf());
    (requested != physical).then(|| {
        format!(
            "{} leads there through a symbolic link, which was followed because only root or you can change it.",
            shown(&requested)
        )
    })
}

/// The effective uid of this process (0 off Unix, where restore is refused).
fn effective_uid() -> u32 {
    #[cfg(unix)]
    {
        prx_sd_safefs::fsat::effective_uid()
    }
    #[cfg(not(unix))]
    {
        0
    }
}

fn cmd_delete(data_dir: &Path, id: &str) -> Result<()> {
    let q = open_quarantine(data_dir)?;
    let entries = q.list()?;

    let (full_id, meta) = entries
        .iter()
        .find(|(eid, _)| eid.to_string().starts_with(id))
        .with_context(|| format!("no quarantine entry matching id '{id}'"))?;

    if !confirm(&format!(
        "Permanently delete quarantined file {} ({})?",
        id,
        shown(&meta.original_path),
    )) {
        println!("Aborted.");
        return Ok(());
    }

    if let Err(err) = q.delete(*full_id) {
        record_quarantine_receipt(
            data_dir,
            &QuarantineReceipt::new(
                QuarantineOpKind::Delete,
                ActionState::Failed,
                Some(full_id.to_string()),
                Some(meta.original_path.display().to_string()),
                "cli",
                true,
                Some(err.to_string()),
            ),
        );
        return Err(err);
    }
    record_quarantine_receipt(
        data_dir,
        &QuarantineReceipt::new(
            QuarantineOpKind::Delete,
            ActionState::Succeeded,
            Some(full_id.to_string()),
            Some(meta.original_path.display().to_string()),
            "cli",
            false,
            None,
        ),
    );
    println!("{} Deleted quarantine entry {}", "OK".green().bold(), id);
    Ok(())
}

fn cmd_delete_all(data_dir: &Path, skip_confirm: bool) -> Result<()> {
    let q = open_quarantine(data_dir)?;
    let entries = q.list()?;
    // Encrypted files without metadata, left by a crash during an add
    // (design 15.4); removed together with the entries.
    let orphans = q.orphaned_files()?.len();

    if entries.is_empty() && orphans == 0 {
        println!("{}", "No quarantined files to delete.".dimmed());
        return Ok(());
    }

    let orphan_note = if orphans == 0 {
        String::new()
    } else {
        format!(" and {orphans} orphaned encrypted file(s)")
    };
    if !skip_confirm
        && !confirm(&format!(
            "Permanently delete ALL {} quarantined file(s){orphan_note}?",
            entries.len()
        ))
    {
        println!("Aborted.");
        return Ok(());
    }

    let mut deleted = 0u64;
    let mut failed = 0u64;
    for (id, _) in &entries {
        match q.delete(*id) {
            Ok(()) => deleted += 1,
            Err(err) => {
                failed += 1;
                tracing::warn!(id = %id, error = %err, "failed to delete quarantine entry");
            }
        }
    }
    let removed_orphans = q.delete_orphaned_files()?;
    let state = if failed == 0 {
        ActionState::Succeeded
    } else {
        ActionState::Failed
    };
    let reason = if failed == 0 {
        None
    } else {
        Some(format!("{failed} quarantine entry deletion(s) failed"))
    };
    record_quarantine_receipt(
        data_dir,
        &QuarantineReceipt::new(
            QuarantineOpKind::DeleteAll,
            state,
            None,
            None,
            "cli",
            failed > 0,
            reason,
        ),
    );

    println!("{} Deleted {} quarantine entries", "OK".green().bold(), deleted);
    if failed > 0 {
        eprintln!(
            "{} Failed to delete {} quarantine entries (preserved in vault)",
            "WARN".yellow().bold(),
            failed
        );
    }
    if removed_orphans > 0 {
        println!(
            "{} Removed {removed_orphans} orphaned encrypted file(s)",
            "OK".green().bold()
        );
    }
    if failed > 0 {
        anyhow::bail!("failed to delete {failed} quarantine entry(s)");
    }
    Ok(())
}

fn cmd_stats(trust: &prx_sd_core::DataDirTrust) -> Result<()> {
    let Some((q, limits)) = open_for_reading(trust)? else {
        println!("{}", "Quarantine Statistics".cyan().bold());
        println!("  Total files:  0");
        return Ok(());
    };
    let (stats, listing) = q.stats_limited(limits)?;
    print_partial_listing_note(&listing, limits);

    println!("{}", "Quarantine Statistics".cyan().bold());
    println!("  Total files:  {}", stats.count);
    println!("  Total size:   {}", output::format_bytes(stats.total_size));
    if stats.orphaned_files > 0 {
        println!(
            "  Orphaned:     {} encrypted file(s) without metadata (removed by `sd quarantine delete-all`)",
            stats.orphaned_files
        );
    }
    if stats.legacy_entries > 0 {
        println!(
            "  Legacy:       {} entr(ies) in the vault format of an earlier version (run `sd quarantine migrate`)",
            stats.legacy_entries
        );
    }
    if stats.damaged_entries > 0 {
        println!(
            "  Damaged:      {} entr(ies) whose encrypted file is missing or incomplete",
            stats.damaged_entries
        );
    }

    let entries = listing.entries;
    if let Some((_, newest)) = entries.first() {
        println!("  Newest entry: {}", newest.quarantine_time);
    }
    if let Some((_, oldest)) = entries.last() {
        println!("  Oldest entry: {}", oldest.quarantine_time);
    }

    Ok(())
}

/// Why `sd quarantine migrate` left an entry as it is, for its output.
const fn kept_text(reason: KeptReason) -> &'static str {
    match reason {
        KeptReason::Durability => {
            "the file system refused a durable directory sync; the entry stays in the earlier format and still restores"
        }
        KeptReason::Corrupt => "its encrypted file does not decrypt to the recorded content; nothing was removed",
        KeptReason::Damaged => "its encrypted file is missing or invalid; nothing was removed",
        KeptReason::Changed => "a file changed while it was migrated; run the command again",
        KeptReason::Unsupported => "its metadata is not in a format this version reads",
        KeptReason::Locked => "another process held the vault lock; run the command again",
        _ => "an I/O error stopped it; run the command again",
    }
}

fn cmd_migrate(data_dir: &Path) -> Result<()> {
    let q = open_quarantine(data_dir)?;
    let report = q.migrate()?;
    let mut stray = 0usize;
    for (id, outcome) in &report.entries {
        match outcome {
            EntryOutcome::Kept(reason) => println!("  {} {id}: {}", "kept".yellow(), kept_text(*reason)),
            EntryOutcome::StrayLegacyRemoved => stray += 1,
            _ => {}
        }
    }
    println!(
        "{} Migrated {} quarantine entr(ies) to the current vault format",
        "OK".green().bold(),
        report.migrated()
    );
    if stray > 0 {
        println!(
            "{} Removed {stray} leftover encrypted file(s) of earlier entries",
            "OK".green().bold()
        );
    }
    let kept = report.kept();
    if kept > 0 {
        println!(
            "{} {kept} entr(ies) left as they are (see above); every one still restores with this version",
            "note:".yellow()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use prx_sd_quarantine::{DirConfirmation, OwnerChangeConfirmation};

    use super::*;

    #[test]
    fn every_kept_reason_has_its_own_text() {
        let reasons = [
            KeptReason::Durability,
            KeptReason::Corrupt,
            KeptReason::Damaged,
            KeptReason::Changed,
            KeptReason::Unsupported,
            KeptReason::Io,
            KeptReason::Locked,
        ];
        let mut texts: Vec<&str> = reasons.iter().map(|r| kept_text(*r)).collect();
        texts.sort_unstable();
        texts.dedup();
        assert_eq!(texts.len(), reasons.len());
    }

    const ROOT_DIR: DirConfirmation = DirConfirmation { dev: 7, ino: 42 };
    const OWNER: OwnerChangeConfirmation = OwnerChangeConfirmation {
        dev: 7,
        ino: 42,
        to_uid: 1000,
    };

    fn root_owned(confirm: DirConfirmation) -> RestoreDenied {
        RestoreDenied::RootOwnedDirectory {
            path: PathBuf::from("/srv/app"),
            confirm,
        }
    }

    fn owner_change(confirm: OwnerChangeConfirmation) -> RestoreDenied {
        RestoreDenied::OwnerChange {
            path: PathBuf::from("/home/alice/dir"),
            from: Some(0),
            to: confirm.to_uid,
            recorded_mode: Some(0o600),
            reason: OwnerChangeReason::NotReadable,
            confirm,
        }
    }

    fn stop(next: Next) -> String {
        match next {
            Next::Stop(text) => text,
            Next::Retry(o) => panic!("expected a stop, got a retry with {o:?}"),
        }
    }

    #[test]
    fn partial_listing_note_names_where_it_stopped_and_what_it_skipped() {
        let listing = |truncated, skipped| VaultListing {
            entries: Vec::new(),
            truncated,
            skipped,
        };
        let limits = ListLimits::UNTRUSTED;
        assert_eq!(partial_listing_note(&listing(false, 0), limits), None);
        assert_eq!(
            partial_listing_note(&listing(true, 3), ListLimits::NONE),
            None,
            "trusted"
        );
        assert_eq!(
            partial_listing_note(&listing(true, 0), limits).unwrap(),
            "the vault of the untrusted data directory is shown in part: reading stopped at 1000 entries or 10000 \
             names per directory, so more entries exist than are shown"
        );
        assert_eq!(
            partial_listing_note(&listing(false, 2), limits).unwrap(),
            "the vault of the untrusted data directory is shown in part: 2 record(s) skipped (unreadable, larger \
             than 64 KiB, or not valid)"
        );
        let both = partial_listing_note(&listing(true, 1), limits).unwrap();
        assert!(both.contains("shown; 1 record(s) skipped"), "{both}");
    }

    #[test]
    fn yes_does_not_answer_root_owned_or_owner_change() {
        let flags = RestoreFlags {
            overwrite: true,
            yes: true,
            ..RestoreFlags::default()
        };
        // Without a terminal: refused, naming the flag that would answer it.
        let text = stop(next_step(&root_owned(ROOT_DIR), RestoreOptions::new(), flags, None, 0));
        assert!(text.contains("--allow-root-owned-directory"), "{text}");
        assert!(text.contains("\"/srv/app\" is owned by root"), "{text}");
        let text = stop(next_step(&owner_change(OWNER), RestoreOptions::new(), flags, None, 0));
        assert!(text.contains("--allow-owner-change"), "{text}");
        // On a terminal: the question is asked, and `--yes` is not the answer.
        for denied in [root_owned(ROOT_DIR), owner_change(OWNER)] {
            let mut asked = Vec::new();
            let mut no = |q: &str| {
                asked.push(q.to_string());
                false
            };
            let text = stop(next_step(&denied, RestoreOptions::new(), flags, Some(&mut no), 0));
            assert_eq!(text, "Not restored: aborted.");
            assert_eq!(asked.len(), 1, "{denied:?}");
        }
        // `--yes` does answer the overwrite question, without asking.
        let exists = RestoreDenied::AlreadyExists {
            path: PathBuf::from("/tmp/x"),
        };
        let mut never = |_: &str| panic!("asked although --yes was given");
        assert_eq!(
            next_step(&exists, RestoreOptions::new(), flags, Some(&mut never), 0),
            Next::Retry(RestoreOptions::new().overwrite(true))
        );
        // The owner-change question names the owners and the mode.
        let mut seen = String::new();
        let mut yes = |q: &str| {
            seen = q.to_string();
            true
        };
        let next = next_step(&owner_change(OWNER), RestoreOptions::new(), flags, Some(&mut yes), 0);
        assert_eq!(next, Next::Retry(RestoreOptions::new().confirm_owner_change(OWNER)));
        assert_eq!(
            seen,
            "The restored file will belong to uid 1000. It was owned by uid 0 with mode 0600, so uid 1000 could not \
             read it before. Give it to uid 1000?"
        );
    }

    #[test]
    fn allow_flags_retry_with_refusal_token() {
        let flags = RestoreFlags {
            allow_root_owned_directory: true,
            allow_owner_change: true,
            ..RestoreFlags::default()
        };
        let mut never = |_: &str| panic!("asked although the flag was given");
        let first = next_step(&root_owned(ROOT_DIR), RestoreOptions::new(), flags, Some(&mut never), 0);
        assert_eq!(
            first,
            Next::Retry(RestoreOptions::new().confirm_root_owned_directory(ROOT_DIR))
        );
        let first = next_step(&owner_change(OWNER), RestoreOptions::new(), flags, Some(&mut never), 0);
        assert_eq!(first, Next::Retry(RestoreOptions::new().confirm_owner_change(OWNER)));
        // The flag covers only the directory of the first refusal: a refusal
        // with a new token after the first token was passed is not answered.
        let used = RestoreOptions::new().confirm_root_owned_directory(ROOT_DIR);
        let text = stop(next_step(
            &root_owned(DirConfirmation { dev: 7, ino: 43 }),
            used,
            flags,
            None,
            0,
        ));
        assert!(text.contains("replaced after the first attempt"), "{text}");
        let used = RestoreOptions::new().confirm_owner_change(OWNER);
        let text = stop(next_step(
            &owner_change(OwnerChangeConfirmation { ino: 43, ..OWNER }),
            used,
            flags,
            None,
            0,
        ));
        assert!(text.contains("changed after the first attempt"), "{text}");
        // Without the flags and without a terminal nothing is retried.
        let none = RestoreFlags::default();
        assert!(matches!(
            next_step(&root_owned(ROOT_DIR), RestoreOptions::new(), none, None, 0),
            Next::Stop(_)
        ));
    }

    #[test]
    fn untrusted_vault_message_does_not_contain_original_path() {
        let original = "/etc/cron.d/forged-by-vault-owner";
        let denied = RestoreDenied::UntrustedVault {
            path: PathBuf::from("/home/mallory/.prx-sd/quarantine"),
        };
        let flags = RestoreFlags {
            overwrite: true,
            yes: true,
            allow_root_owned_directory: true,
            allow_owner_change: true,
        };
        let mut never = |_: &str| panic!("an untrusted vault is never a question");
        let text = stop(next_step(&denied, RestoreOptions::new(), flags, Some(&mut never), 0));
        assert_eq!(
            text,
            "This vault is not owned by root, so its recorded original path cannot be trusted. Restore with an \
             explicit --to PATH you have checked."
        );
        assert!(!text.contains(original));
        assert!(!text.contains("cron"));
    }

    #[test]
    fn recorded_path_with_controls_is_escaped_in_prompts_and_refusals() {
        // Audit 1e-3 F-5: a recorded path with an escape sequence and a bidi
        // override reaches the overwrite question, the root-directory
        // warning and the refusal texts only escaped.
        let evil = PathBuf::from("/tmp/\u{1b}[2Jok\u{202e}txt.exe");
        let escaped = r#""/tmp/\x1b[2Jok\u{202e}txt.exe""#;
        let raw = |text: &str| text.contains('\u{1b}') || text.contains('\u{202e}');
        let flags = RestoreFlags {
            overwrite: true,
            ..RestoreFlags::default()
        };
        let exists = RestoreDenied::AlreadyExists { path: evil.clone() };
        let mut asked = String::new();
        let mut no = |q: &str| {
            asked = q.to_string();
            false
        };
        stop(next_step(&exists, RestoreOptions::new(), flags, Some(&mut no), 0));
        assert_eq!(asked, format!("Replace existing file {escaped}?"));
        let text = stop(next_step(&exists, RestoreOptions::new(), flags, None, 0));
        assert!(text.contains(escaped) && !raw(&text), "{text}");
        let root = RestoreDenied::RootOwnedDirectory {
            path: evil.clone(),
            confirm: ROOT_DIR,
        };
        let mut asked = String::new();
        let mut no = |q: &str| {
            asked = q.to_string();
            false
        };
        stop(next_step(&root, RestoreOptions::new(), flags, Some(&mut no), 0));
        assert!(asked.starts_with(&format!("{escaped} is owned by root")), "{asked}");
        let refusals = [
            RestoreDenied::SystemDirectory { path: evil.clone() },
            RestoreDenied::NotARegularFile { path: evil.clone() },
            RestoreDenied::TargetChanged { path: evil.clone() },
            RestoreDenied::OwnershipNotApplied { path: evil.clone() },
            RestoreDenied::NoFileName { path: evil.clone() },
        ];
        for denied in &refusals {
            let text = refusal_message(denied, 0, None);
            assert!(text.contains(escaped) && !raw(&text), "{text}");
        }
        let text = symlink_message(&evil, SymlinkReason::UntrustedOwner, Some(1), None, None, 0, None);
        assert!(text.contains(escaped) && !raw(&text), "{text}");
        let text = absolute_target(&evil.join(""), Path::new("/")).unwrap_err().to_string();
        assert!(!raw(&text), "{text}");
    }

    #[test]
    fn list_escapes_recorded_path_and_threat_name() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let q = prx_sd_quarantine::Quarantine::new(base.join("vault")).unwrap();
        let file = base.join("x\u{1b}[2Jok\u{202e}txt.exe");
        std::fs::write(&file, b"inert").unwrap();
        q.quarantine(&file, "Threat\u{1b}[31m\u{202e}").unwrap();
        let rows = list_rows(&q.list().unwrap());
        let [row] = rows.as_slice() else {
            panic!("one row expected: {rows:?}");
        };
        let [_, path, threat, ..] = row.as_slice() else {
            panic!("five columns expected: {row:?}");
        };
        assert_eq!(path, &output::untrusted_path(file.as_os_str()));
        assert!(path.contains(r"x\x1b[2Jok\u{202e}txt.exe"), "{path}");
        assert_eq!(threat, r"Threat\x1b[31m\u{202e}");
        for cell in row {
            assert!(!cell.contains('\u{1b}') && !cell.contains('\u{202e}'), "{cell}");
        }
    }

    #[test]
    fn link_note_only_when_the_physical_path_differs() {
        let asked = Path::new("/home/u/orig/f.txt");
        assert_eq!(link_note(asked, asked), None);
        assert_eq!(link_note(Path::new("/home/u/./orig/f.txt"), asked), None);
        let note = link_note(asked, Path::new("/home/u/other/f.txt")).unwrap();
        assert!(
            note.starts_with("\"/home/u/orig/f.txt\" leads there through a symbolic link"),
            "{note}"
        );
        let note = link_note(Path::new("/x\u{1b}/f"), Path::new("/y/f")).unwrap();
        assert!(!note.contains('\u{1b}'), "{note}");
    }

    #[test]
    fn restore_leading_parent_dirs_resolved_against_cwd() {
        let cwd = Path::new("/home/u/work/sub");
        assert_eq!(
            absolute_target(Path::new("../x"), cwd).unwrap(),
            PathBuf::from("/home/u/work/x")
        );
        assert_eq!(
            absolute_target(Path::new("../../y/z"), cwd).unwrap(),
            PathBuf::from("/home/u/y/z")
        );
        assert_eq!(
            absolute_target(Path::new("./a"), cwd).unwrap(),
            PathBuf::from("/home/u/work/sub/a")
        );
        assert_eq!(
            absolute_target(Path::new("/abs/b"), cwd).unwrap(),
            PathBuf::from("/abs/b")
        );
        assert!(
            absolute_target(Path::new("dir/"), cwd).is_err(),
            "a trailing separator names a directory"
        );
        // End to end: the vault restores to the resolved path.
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let sub = base.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let q = prx_sd_quarantine::Quarantine::new(base.join("vault")).unwrap();
        let file = base.join("f.txt");
        std::fs::write(&file, b"inert").unwrap();
        let id = q.quarantine(&file, "Test").unwrap();
        let to = absolute_target(Path::new("../out.txt"), &sub).unwrap();
        restore_answering_root_question(&q, id, &to);
        assert_eq!(std::fs::read(base.join("out.txt")).unwrap(), b"inert");
    }

    /// Restore `id` to `to`. Run as root, a restore into the temporary
    /// directory (owned by root) first asks the root-owned-directory
    /// question of design 4.3; it is answered with its token, as `sd
    /// quarantine restore --allow-root-owned-directory` does, because the
    /// tests using this are about the target path, not that question. Any
    /// other refusal fails the test.
    fn restore_answering_root_question(
        q: &prx_sd_quarantine::Quarantine,
        id: prx_sd_quarantine::QuarantineId,
        to: &Path,
    ) -> prx_sd_quarantine::RestoreReport {
        let options = RestoreOptions::new();
        match q.restore_with_options(id, RestoreTo::Path(to), options) {
            Ok(report) => report,
            Err(e) => match e.downcast_ref::<RestoreDenied>() {
                Some(RestoreDenied::RootOwnedDirectory { confirm, .. }) if effective_uid() == 0 => q
                    .restore_with_options(id, RestoreTo::Path(to), options.confirm_root_owned_directory(*confirm))
                    .unwrap(),
                _ => panic!("restore refused: {e:#}"),
            },
        }
    }

    #[test]
    fn restore_parent_dir_after_name_still_refused() {
        let cwd = Path::new("/home/u/work");
        let to = absolute_target(Path::new("a/../b"), cwd).unwrap();
        assert_eq!(to, PathBuf::from("/home/u/work/a/../b"));
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let q = prx_sd_quarantine::Quarantine::new(base.join("vault")).unwrap();
        let file = base.join("f.txt");
        std::fs::write(&file, b"inert").unwrap();
        let id = q.quarantine(&file, "Test").unwrap();
        let to = absolute_target(Path::new("../a/../b"), &base.join("vault")).unwrap();
        let err = q
            .restore_with_options(id, RestoreTo::Path(&to), RestoreOptions::new())
            .unwrap_err();
        let denied = err.downcast_ref::<RestoreDenied>().unwrap();
        assert!(matches!(denied, RestoreDenied::ParentDirComponent { .. }), "{denied:?}");
        assert_eq!(
            refusal_message(denied, 0, None),
            "Not restored: the path contains '..' after a directory name. Give an absolute path without '..'."
        );
        assert!(!base.join("b").exists());
    }

    #[test]
    fn symlink_message_names_suggestion_only_for_own_link() {
        let link = Path::new("/tmp/shared/l");
        let target = Path::new("/home/u/real");
        let msg = |owner: u32, euid: u32| {
            symlink_message(
                link,
                SymlinkReason::WritableByOthers,
                Some(owner),
                Some(target),
                Some(target),
                euid,
                None,
            )
        };
        let own = msg(1000, 1000);
        assert_eq!(
            own,
            "Not restored: \"/tmp/shared/l\" is a symbolic link in \"/tmp/shared\", which other users can write to, so \
             it is not followed. It points to \"/home/u/real\". If you trust it, restore with --to \"/home/u/real\"."
        );
        for (owner, euid) in [(1000, 0), (1000, 1001), (0, 1000)] {
            let text = msg(owner, euid);
            assert!(!text.contains("If you trust it"), "owner {owner}, euid {euid}: {text}");
            assert!(text.ends_with("Restore with --to and the real path."), "{text}");
        }
        // Root and a root-owned link: suggested.
        assert!(msg(0, 0).contains("--to \"/home/u/real\""));
        // A foreign owner's directory names its uid when known.
        let text = symlink_message(
            link,
            SymlinkReason::UntrustedOwner,
            Some(1000),
            Some(target),
            None,
            0,
            Some(1000),
        );
        assert!(
            text.contains("in \"/tmp/shared\", which belongs to uid 1000, so it is not followed"),
            "{text}"
        );
        assert!(
            text.ends_with("Check that location and restore with --to and the real path."),
            "{text}"
        );
        // The target is escaped.
        let evil = Path::new("/x\u{1b}[2J\u{202e}");
        let text = symlink_message(link, SymlinkReason::Dangling, Some(0), Some(evil), None, 1000, None);
        assert!(text.contains(r#""/x\x1b[2J\u{202e}""#), "{text}");
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn cmd_restore_refusal_preserves_vault_and_persists_refused_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let src = dir.path().join("sample.txt");
        std::fs::write(&src, b"harmless-quarantine-test").unwrap();

        let q = open_quarantine(&data_dir).unwrap();
        let added = q
            .add(&src, "Test.Harmless", prx_sd_quarantine::AddOptions::new())
            .unwrap();
        assert!(!src.exists());

        // Pre-populate destination so non-interactive restore without --force refuses.
        let occupied = dir.path().join("occupied.txt");
        std::fs::write(&occupied, b"existing-data").unwrap();
        let err = cmd_restore(
            &data_dir,
            &added.id.to_string(),
            Some(&occupied),
            RestoreFlags::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("exists"), "{err}");

        // Vault entry MUST remain intact after refused restore (atomic safety).
        let remaining = open_quarantine(&data_dir).unwrap().list().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining.first().unwrap().0, added.id);
        assert_eq!(std::fs::read(&occupied).unwrap(), b"existing-data");

        // Durable receipt recorded with Refused + vault_preserved=true.
        let receipt_log = data_dir.join("audit").join("quarantine_receipts.jsonl");
        let lines = std::fs::read_to_string(&receipt_log).unwrap();
        let receipts: Vec<QuarantineReceipt> = lines.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(receipts.len(), 1);
        let first = receipts.first().unwrap();
        assert_eq!(first.operation, QuarantineOpKind::Restore);
        assert_eq!(first.state, ActionState::Refused);
        assert!(first.vault_preserved);
        assert_eq!(first.quarantine_id.as_deref(), Some(added.id.to_string().as_str()));

        // Control: restore to a clean path succeeds, clears vault, and emits Succeeded receipt.
        let clean_dest = dir.path().join("restored.txt");
        cmd_restore(
            &data_dir,
            &added.id.to_string(),
            Some(&clean_dest),
            RestoreFlags::default(),
        )
        .unwrap();
        assert_eq!(std::fs::read(&clean_dest).unwrap(), b"harmless-quarantine-test");
        assert_eq!(open_quarantine(&data_dir).unwrap().list().unwrap().len(), 0);

        let lines = std::fs::read_to_string(&receipt_log).unwrap();
        let receipts: Vec<QuarantineReceipt> = lines.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(receipts.len(), 2);
        let second = receipts.get(1).unwrap();
        assert_eq!(second.state, ActionState::Succeeded);
        assert!(!second.vault_preserved);
    }
}
