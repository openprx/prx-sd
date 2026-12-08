# Quarantine screen. Every message is preceded by a comment that says where
# it appears and declares each variable as `$name (Number)` or
# `$name (Text)`.

## Screen

# Quarantine screen, first line: how much is quarantined.
# $count (Number) entries
# $value (Text) total size, a number with one decimal
# $unit (Text) its unit, never translated (MiB)
quarantine-summary = { $count ->
    [one] 1 file
   *[other] { $count } files
} quarantined, { $value } { $unit }

# Quarantine screen, first line, while a filter is set: how many entries match.
# $shown (Number) entries that match
# $total (Number) entries in all
quarantine-filtered = showing { $shown } of { $total }

# Quarantine screen: label before the filter. Ends with a colon and a space.
quarantine-filter-label = Filter:{ " " }

# Quarantine screen, filter line, while the filter is empty and not in use.
# $key (Text) the key that starts typing, never translated (/)
quarantine-filter-placeholder = none; press { $key } to filter by ID, threat or path

# Quarantine screen: the entries are being read.
quarantine-loading = Reading the quarantine…

# Quarantine screen: nothing is quarantined.
quarantine-empty = The quarantine is empty.

# Quarantine screen: the filter matches no entry.
quarantine-no-match = No entry matches the filter.

# Table, column title: the short ID of the entry. At most 8 cells.
quarantine-col-id = ID

# Table, column title: when the file was quarantined. At most 16 cells.
quarantine-col-date = Date

# Table, column title: the name of the threat.
quarantine-col-threat = Threat

# Table, column title: the size of the original file. At most 12 cells.
quarantine-col-size = Size

# Table, column title: the path the file came from.
quarantine-col-path = Original path

# A size: a number and its unit.
# $value (Text) a number with one decimal
# $unit (Text) its unit, never translated (MiB)
quarantine-size = { $value } { $unit }

## Details

# Details pane, heading.
quarantine-details-heading = Details

# Details pane: label before the full ID. Ends with a colon.
quarantine-details-id-label = ID:

# Details pane: label before the SHA-256 of the original file. Ends with a colon.
quarantine-details-sha-label = SHA-256:

# Details pane: label before the original path. Ends with a colon.
quarantine-details-path-label = Path:

# Details pane: label before the threat name. Ends with a colon.
quarantine-details-threat-label = Threat:

# Details pane: label before the date. Ends with a colon.
quarantine-details-date-label = Quarantined:

# Details pane: label before the size. Ends with a colon.
quarantine-details-size-label = Size:

## Dialogs

# Dialog body: the name of the threat.
# $threat (Text) the threat name
quarantine-dialog-threat = Threat: { $threat }

# Dialog body: the path the file was quarantined from.
# $path (Text) the full path
quarantine-dialog-path = Path: { $path }

# Restore dialog, title.
quarantine-restore-title = Restore this file?

# Restore dialog: the SHA-256 of the file, which tells names apart.
# $sha (Text) the hash in hexadecimal
quarantine-restore-sha = SHA-256: { $sha }

# Restore dialog: where the file will be written.
# $path (Text) the target path
quarantine-restore-target = Restore to: { $path }

# Restore dialog, after a refusal: the recorded path is not used.
quarantine-restore-untrusted = The quarantine belongs to another user, so the recorded path is not used. Enter a target below.

# Restore dialog: what a restore does.
quarantine-restore-warning = This writes a file detected as malicious back to disk.

# Restore dialog: label of the field for another target.
quarantine-restore-field-label = Another target (leave empty for the recorded path):

# Restore dialog, button. One word.
quarantine-restore-confirm = Restore

# Overwrite dialog, title.
quarantine-overwrite-title = Replace the existing file?

# Overwrite dialog: the target exists.
# $path (Text) the target path
quarantine-overwrite-exists = A file already exists at { $path }

# Overwrite dialog: what confirming does.
quarantine-overwrite-warning = Restoring replaces it with the quarantined file.

# Overwrite dialog, button. One word.
quarantine-overwrite-confirm = Replace

# Root-owned directory dialog, title.
quarantine-root-dir-title = Restore into a directory owned by root?

# Root-owned directory dialog: the directory.
# $dir (Text) the directory
quarantine-root-dir-owned = The directory { $dir } is owned by root.

# Root-owned directory dialog: what confirming does.
quarantine-root-dir-warning = The file would be created there with this directory's owner.

# Root-owned directory dialog, button.
quarantine-root-dir-confirm = Restore here

# Owner change dialog, title.
quarantine-owner-title = Restore with another owner?

# Owner change dialog: the directory.
# $dir (Text) the directory
quarantine-owner-dir = Directory: { $dir }

# Owner change dialog: the owner the restored file would get.
# $uid (Number) the user ID
quarantine-owner-new = The restored file would belong to uid { $uid }.

# Owner change dialog: the owner recorded when the file was quarantined.
# $uid (Number) the user ID
quarantine-owner-recorded = Recorded owner: uid { $uid }

# Owner change dialog: no owner was recorded.
quarantine-owner-not-recorded = Recorded owner: not recorded

# Owner change dialog: the permissions recorded when the file was quarantined.
# $mode (Text) the permission bits in octal, never translated (0644)
quarantine-mode-recorded = Recorded mode: { $mode }

# Owner change dialog: no permissions were recorded.
quarantine-mode-not-recorded = Recorded mode: not recorded

# Owner change dialog, reason: the new owner could not read the file before.
# $uid (Number) the user ID
quarantine-owner-reason-not-readable = Reason: uid { $uid } could not read the original file.

# Owner change dialog, reason: nothing was recorded.
quarantine-owner-reason-no-record = Reason: no owner was recorded for this entry.

# Owner change dialog, reason: the file system does not keep owners reliably.
quarantine-owner-reason-untrusted-mount = Reason: the file system of the directory does not keep owners reliably.

# Owner change dialog, button. One word.
quarantine-owner-confirm = Restore

# Delete dialog, title.
quarantine-delete-title = Delete this file for good?

# Delete dialog: what deleting means.
quarantine-delete-warning = This cannot be undone.

# Delete dialog, button. One word.
quarantine-delete-confirm = Delete

# Delete all dialog, title.
quarantine-delete-all-title = Delete everything in the quarantine?

# Delete all dialog: what will be deleted.
# $count (Number) entries
# $value (Text) total size, a number with one decimal
# $unit (Text) its unit, never translated (MiB)
quarantine-delete-all-count = { $count ->
    [one] 1 file
   *[other] { $count } files
} ({ $value } { $unit }) will be deleted.

# Delete all dialog: what deleting means.
quarantine-delete-all-warning = This cannot be undone.

# Delete all dialog: the word to type before the button works.
# $word (Text) the word to type, never translated (delete)
quarantine-delete-all-type = Type { $word } below, then confirm.

# Delete all dialog, button.
quarantine-delete-all-confirm = Delete all

## Results

# Footer status line: a file was restored.
# $path (Text) where the file is now
quarantine-restored = Restored to { $path }

# Footer status line, before the reason: a restore failed.
# $threat (Text) the threat name of the entry
quarantine-restore-failed = Could not restore { $threat }

# Footer status line: an entry was deleted.
# $threat (Text) the threat name of the entry
quarantine-deleted = Deleted { $threat }

# Footer status line, before the reason: a delete failed.
# $threat (Text) the threat name of the entry
quarantine-delete-failed = Could not delete { $threat }

# Footer status line: everything was deleted.
# $count (Number) entries deleted
quarantine-deleted-all = { $count ->
    [one] Deleted 1 file
   *[other] Deleted { $count } files
}

# Footer status line: some entries could not be deleted.
# $count (Number) entries left
quarantine-delete-all-failed = { $count ->
    [one] 1 entry could not be deleted
   *[other] { $count } entries could not be deleted
}

# Footer status line, before the reason: deleting everything failed.
quarantine-delete-all-error = Could not delete the quarantine
