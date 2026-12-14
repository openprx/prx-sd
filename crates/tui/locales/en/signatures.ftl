# Signatures screen. Every message is preceded by a comment that says where
# it appears and declares each variable as `$name (Number)` or
# `$name (Text)`.

## Summary

# Signatures screen: label of the engine version. Ends with a colon. At most
# 20 cells.
signatures-label-engine = Engine:

# Signatures screen: label of the signature database. Ends with a colon. At
# most 20 cells.
signatures-label-database = Signature database:

# Signatures screen: label of the date of the last update. Ends with a colon.
# At most 20 cells.
signatures-label-updated = Last update:

# Signatures screen: label of the commit of the installed signatures. Ends
# with a colon. At most 20 cells.
signatures-label-commit = Local commit:

# Signatures screen: label of the YARA rule files. Ends with a colon. At most
# 20 cells.
signatures-label-yara = YARA rules:

# Signatures screen: label of the health of the signatures. Ends with a
# colon. At most 20 cells.
signatures-label-health = Health:

# Signatures screen: label of the remote commit. Ends with a colon. At most
# 20 cells.
signatures-label-remote = Remote commit:

# Signatures screen: label of the remote commit's message. Ends with a
# colon. At most 20 cells.
signatures-label-message = Message:

# Signatures screen: label of the local commit, under the remote one. Ends
# with a colon. At most 20 cells.
signatures-label-local = Local commit:

# Signatures screen: the signature database.
# $version (Number) the version of the database
# $sha256 (Number) SHA-256 hashes in it
# $md5 (Number) MD5 hashes in it
signatures-database = version { $version }, { $sha256 } SHA-256 and { $md5 } MD5 hashes

# Signatures screen: there is no signature database yet.
signatures-database-none = none installed

# Signatures screen: the signatures were never updated.
signatures-never = never

# Signatures screen, after the date of the last update: how old it is.
# $days (Number) days
signatures-age-days = ({ $days ->
    [0] today
    [one] 1 day ago
   *[other] { $days } days ago
})

# Signatures screen: no commit is recorded for the installed signatures.
signatures-commit-none = none

# Signatures screen: the number of YARA rule files.
# $count (Number) rule files
signatures-yara-files = { $count ->
    [one] 1 rule file
   *[other] { $count } rule files
}

# Signatures screen: the number of YARA rules compiled by the last engine build.
# $count (Number) rules
signatures-yara-compiled = { $count ->
    [one] 1 rule compiled
   *[other] { $count } rules compiled
}

# Signatures screen: rule files that failed to load.
# $count (Number) rule files
signatures-yara-failed = { $count ->
    [one] 1 failed to load
   *[other] { $count } failed to load
}

# Signatures screen: nothing is wrong with the signatures.
signatures-health-ok = no problem found

# Signatures screen: the engine summary is being read.
signatures-loading = Reading the signature summary…

## Update

# Signatures screen, heading of the update part.
signatures-update-heading = Update

# Signatures screen: the configuration names an update server of its own,
# which this version does not support.
# $command (Text) the CLI update command, never translated (sd update)
signatures-legacy-server = The configuration sets update_server_url, which this version does not support; { $command } refuses it too. Clear Update server URL in Settings to update from the public repository.

# Signatures screen, before any check.
# $check (Text) the key that checks, never translated (c)
# $update (Text) the key that updates, never translated (u)
signatures-idle = Press { $check } to compare with the public repository, { $update } to update.

# Signatures screen: the check is asking the public repository.
signatures-checking = Asking the public repository…

# Signatures screen: the remote commit is not the local one.
# $key (Text) the key that updates, never translated (u)
signatures-available = A new version is available. Press { $key } to update.

# Signatures screen: the local commit is the remote one.
# $commit (Text) the commit, shortened
signatures-up-to-date = The signatures are up to date (commit { $commit }).

# Signatures screen, update stage: the archive is being downloaded.
signatures-stage-downloading = Downloading

# Signatures screen, after the gauge: percent of the download.
# $percent (Number) 0 to 100
signatures-percent = { $percent }%

# Signatures screen, after the gauge: bytes received out of bytes expected.
# $received (Text) a number with one decimal
# $received_unit (Text) its unit, never translated (MiB)
# $total (Text) a number with one decimal
# $total_unit (Text) its unit, never translated (MiB)
signatures-downloaded = { $received } { $received_unit } of { $total } { $total_unit }

# Signatures screen: bytes received when the total is not known.
# $received (Text) a number with one decimal
# $received_unit (Text) its unit, never translated (MiB)
signatures-downloaded-unknown = { $received } { $received_unit } received

# Signatures screen, update stage: the archive is being checked and unpacked.
signatures-stage-extracting = Checking and unpacking the archive…

# Signatures screen, update stage: installing the YARA rules.
# $done (Number) rule files installed so far
signatures-stage-yara = Installing the YARA rules ({ $done } files)…

# Signatures screen, update stage: installing the indicator lists.
# $done (Number) files installed so far
signatures-stage-ioc = Installing the indicator lists ({ $done } files)…

# Signatures screen, update stage: importing the hashes.
# $done (Number) hashes imported so far
signatures-stage-hashes = Importing the hashes ({ $done })…

# Signatures screen, update stage: a stage this version does not know.
# $done (Number) items done so far
signatures-stage-installing = Installing ({ $done })…

# Signatures screen, under the install progress: the step cannot be stopped.
signatures-installing-note = This step cannot be stopped; it finishes in a moment.

# Signatures screen: label of the commit that was installed before the
# update, under the remote one. Ends with a colon. At most 20 cells.
signatures-label-previous = Previous commit:

# Signatures screen, result: the signatures were installed.
# $commit (Text) the commit, shortened
signatures-updated = Updated to commit { $commit }

# Signatures screen, result: what was installed.
# $yara (Number) YARA rule files
# $ioc (Number) indicator list files
# $hashes (Number) hashes imported
signatures-updated-counts = { $yara } YARA rule files, { $ioc } indicator files, { $hashes } hashes imported

# Footer status line: the signatures were updated.
# $commit (Text) the commit, shortened
signatures-updated-status = Signatures updated to commit { $commit }

# Signatures screen, result: the update was cancelled before it installed anything.
signatures-cancelled = Update cancelled; nothing was changed

## Confirmation

# Dialog title: update the signatures.
signatures-confirm-title = Update the signatures?

# Dialog body: the local commit.
# $commit (Text) the commit, shortened
signatures-confirm-local = Local commit: { $commit }

# Dialog body: there is no local commit.
signatures-confirm-local-none = Local commit: none

# Dialog body: the remote commit.
# $commit (Text) the commit, shortened
signatures-confirm-remote = Remote commit: { $commit }

# Dialog body: where the signatures come from.
# $repo (Text) the address of the repository, never translated
signatures-confirm-source = Source: { $repo }

# Dialog body: the local signatures are the remote ones already.
signatures-confirm-force = The local signatures are up to date already; this downloads and installs them again.

# Dialog button. One word.
signatures-confirm-button = Update
