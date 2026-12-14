# Action registry: the titles and hints of every action, shown in the
# footer, in Help and in the command palette. Every message is preceded by a
# comment that says where it appears and declares each variable as
# `$name (Number)` or `$name (Text)`.

## Footer groups

# Footer key hint after the keys 1-8: switch screens. One or two words.
palette-global-screens-hint = Screens

# Footer key hint after the keys [ and ]: previous or next screen.
palette-global-switch-hint = Prev/next

## Global actions

# Palette and Help: open the command palette.
palette-global-palette-title = Command palette

# Footer key hint: open the command palette. One word.
palette-global-palette-hint = Commands

# Palette and Help: go to the previous screen.
palette-global-previous-title = Previous screen

# Palette and Help: go to the next screen.
palette-global-next-title = Next screen

# Palette and Help: dismiss the message in the status line.
palette-global-dismiss-title = Dismiss message

# Footer key hint: dismiss the message in the status line. One word.
palette-global-dismiss-hint = Dismiss

# Palette and Help: show the keys.
palette-global-help-title = Help: keys and commands

# Footer key hint: show Help. One word.
palette-global-help-hint = Help

# Palette and Help: leave the TUI (asks first while a job runs).
palette-global-quit-title = Quit

# Footer key hint: leave the TUI. One word.
palette-global-quit-hint = Quit

# Palette and Help: leave at once, from any input method.
palette-global-quit-now-title = Quit now

# Palette and Help: redraw the whole screen.
palette-global-redraw-title = Redraw the screen

# Palette and Help: stop the TUI and return to the shell; resume with fg.
palette-global-suspend-title = Suspend to the shell

## Screen actions

# Palette and Help, Status screen: read the state again.
palette-status-refresh-title = Refresh the status

# Footer key hint, Status screen: read the state again. One word.
palette-status-refresh-hint = Refresh

# Palette and Help, Logs screen: change the lowest level shown.
palette-logs-level-title = Change the log level filter

# Footer key hint, Logs screen: change the level filter. One word.
palette-logs-level-hint = Level

# Palette and Help, Logs screen: keep the newest records in view.
palette-logs-follow-title = Follow new records

# Footer key hint, Logs screen: follow new records. One word.
palette-logs-follow-hint = Follow

# Palette and Help, Scan screen: start the scan of the target.
palette-scan-start-title = Start the scan

# Footer key hint, Scan screen: start the scan. One word.
palette-scan-start-hint = Scan

# Palette and Help, Scan screen: stop the running scan.
palette-scan-cancel-title = Cancel the running scan

# Footer key hint, Scan screen: stop the scan. One word.
palette-scan-cancel-hint = Cancel

# Palette and Help, Scan screen: quarantine the selected finding.
palette-scan-quarantine-title = Quarantine the selected finding

# Footer key hint, Scan screen: quarantine the selected finding. One word.
palette-scan-quarantine-hint = Quarantine

# Palette and Help, Scan screen: type the path to scan.
palette-scan-target-title = Edit the scan target

# Footer key hint, Scan screen: type the path to scan. One word.
palette-scan-target-hint = Target

# Palette and Help, Scan screen: show or hide the details of the selected finding.
palette-scan-details-title = Show the details of the selected finding

# Footer key hint, Scan screen: details of the finding. One word.
palette-scan-details-hint = Details

# Palette and Help, Scan screen: switch between the findings and the files that could not be scanned.
palette-scan-errors-title = Show the files that could not be scanned

# Footer key hint, Scan screen: the error list. One word.
palette-scan-errors-hint = Errors

# Palette and Help, Scan screen: scan subdirectories or not.
palette-scan-recursive-title = Scan subdirectories

# Footer key hint, Scan screen: toggle recursion. One word.
palette-scan-recursive-hint = Recursive

# Palette and Help, Scan screen: list clean files or not.
palette-scan-report-clean-title = List clean files

# Footer key hint, Scan screen: toggle the list of clean files. At most 12 cells.
palette-scan-report-clean-hint = Clean files

# Palette and Help, Quarantine screen: restore the selected file.
palette-quarantine-restore-title = Restore the selected file

# Footer key hint, Quarantine screen: restore. One word.
palette-quarantine-restore-hint = Restore

# Palette and Help, Quarantine screen: delete the selected file for good.
palette-quarantine-delete-title = Delete the selected file

# Footer key hint, Quarantine screen: delete. One word.
palette-quarantine-delete-hint = Delete

# Palette and Help, Quarantine screen: delete every quarantined file.
palette-quarantine-delete-all-title = Delete everything in the quarantine

# Footer key hint, Quarantine screen: delete all. At most 12 cells.
palette-quarantine-delete-all-hint = Delete all

# Palette and Help, Quarantine screen: filter the table.
palette-quarantine-filter-title = Filter the quarantine

# Footer key hint, Quarantine screen: filter. One word.
palette-quarantine-filter-hint = Filter

# Palette and Help, Signatures screen: compare with the public repository.
palette-signatures-check-title = Check for new signatures

# Footer key hint, Signatures screen: check. One word.
palette-signatures-check-hint = Check

# Palette and Help, Signatures screen: download and install the signatures.
palette-signatures-update-title = Update the signatures

# Footer key hint, Signatures screen: update. One word.
palette-signatures-update-hint = Update

# Palette and Help, Signatures screen: stop the running check or download.
palette-signatures-cancel-title = Cancel the running update

# Footer key hint, Signatures screen: cancel. One word.
palette-signatures-cancel-hint = Cancel

# Palette and Help, Network screen: turn ad blocking on (asks first).
palette-network-enable-title = Turn on ad blocking

# Footer key hint, Network screen: turn ad blocking on. One word.
palette-network-enable-hint = Enable

# Palette and Help, Network screen: turn ad blocking off (asks first).
palette-network-disable-title = Turn off ad blocking

# Footer key hint, Network screen: turn ad blocking off. One word.
palette-network-disable-hint = Disable

# Palette and Help, Network screen: download the filter lists again.
palette-network-sync-title = Download the filter lists again

# Footer key hint, Network screen: download the filter lists again. One word.
palette-network-sync-hint = Sync

# Palette and Help, Network screen: check a domain or URL against the lists.
palette-network-check-title = Check a domain or URL against the filter lists

# Footer key hint, Network screen: check a domain. One word.
palette-network-check-hint = Check

# Palette and Help, Settings screen: edit the selected row.
palette-settings-edit-title = Edit the selected setting

# Footer key hint, Settings screen: edit the row. One word.
palette-settings-edit-hint = Edit

# Palette and Help, Settings screen: save the changes.
palette-settings-save-title = Save the settings

# Footer key hint, Settings screen: save. One word.
palette-settings-save-hint = Save

# Palette and Help, Settings screen: throw away the edits.
palette-settings-discard-title = Discard the changes

# Footer key hint, Settings screen: discard. One word.
palette-settings-discard-hint = Discard

# Palette and Help, Settings screen: remove the stored VirusTotal key.
palette-settings-clear-key-title = Remove the stored VirusTotal key

# Footer key hint, Settings screen: remove the key. At most 12 cells.
palette-settings-clear-key-hint = Remove key

## Running jobs

# Palette and Help: go to the running scan.
palette-job-scan-title = Go to the running scan

# Palette and Help: go to the running signature update.
palette-job-signature-update-title = Go to the running signature update

# Palette and Help: go to the running ad-block list sync.
palette-job-adblock-sync-title = Go to the running ad-block list sync

# Palette and Help: go to the running session monitor.
palette-job-session-monitor-title = Go to the session monitor

## Why an action is not available

# Reason: the TUI was started with --read-only.
palette-reason-read-only = read-only mode

# Reason: the action does not exist on this operating system.
palette-reason-not-on-this-platform = not on this platform

# Reason: there is no message to dismiss.
palette-reason-no-message = no message

# Reason: no scan is running.
palette-reason-no-scan = no scan running

# Reason: no signature update is running.
palette-reason-no-signature-update = no signature update running

# Reason: no ad-block list sync is running.
palette-reason-no-adblock-sync = no ad-block sync running

# Reason: the session monitor is not running.
palette-reason-no-session-monitor = session monitor not running

# Reason: a scan is already running (or starting).
palette-reason-scan-running = scan running

# Reason: no finding is selected.
palette-reason-no-finding = no finding selected

# Reason: the finding is in the quarantine already.
palette-reason-already-quarantined = already quarantined

# Reason: a change to the quarantine is under way.
palette-reason-busy = working

# Reason: no entry is selected.
palette-reason-no-entry = no entry selected

# Reason: nothing is quarantined.
palette-reason-quarantine-empty = quarantine empty

# Reason: a signature update or its check is running.
palette-reason-update-running = update running

# Reason: the configuration names an update server, which this version does
# not support.
palette-reason-legacy-server = update server set; not supported

# Reason: the quarantine could not be read, so there is no entry to act on.
palette-reason-quarantine-unreadable = quarantine not readable

# Reason: no update can be cancelled now.
palette-reason-no-update-to-cancel = nothing to cancel

# Reason: an update is running but is in its install step, which cannot be
# stopped.
palette-reason-update-installing = the install step cannot be stopped; it finishes shortly

# Reason: the settings are not loaded.
palette-reason-settings-not-loaded = settings not loaded

# Reason: nothing was edited.
palette-reason-no-changes = no changes

# Reason: the key row is not selected.
palette-reason-select-key-row = select the API key row

# Reason: no key is stored.
palette-reason-no-key = no key stored

# Reason: the data directory is not trusted by this process (another user's
# directory), so the action is not taken.
palette-reason-untrusted-data-dir = data directory not trusted

# Reason: the ad-block action is not offered while running as root (until
# the ad-block hardening lands).
palette-reason-network-root = not offered as root

# Reason: changing the hosts file needs root.
palette-reason-network-hosts-root = needs root for the hosts file

# Reason: the ad-block state has not been read yet.
palette-reason-network-not-read = state not read yet

# Reason: ad blocking is already turned on.
palette-reason-network-already-on = already on

# Reason: ad blocking is already turned off.
palette-reason-network-already-off = already off

## Commands that only the CLI offers

# Palette and Help: CLI only, scan the memory of running processes.
palette-cli-scan-memory-title = Scan process memory

# Palette and Help: CLI only, check for rootkits.
palette-cli-check-rootkit-title = Check for rootkits

# Palette and Help: CLI only, scan a USB device.
palette-cli-scan-usb-title = Scan a USB device

# Palette and Help: CLI only, scheduled scans.
palette-cli-schedule-title = Scheduled scans

# Palette and Help: CLI only, webhook alerts.
palette-cli-webhook-title = Webhook alerts

# Palette and Help: CLI only, email alerts.
palette-cli-email-alert-title = Email alerts

# Palette and Help: CLI only, the response policy.
palette-cli-policy-title = Response policy

# Palette and Help: CLI only, import hash lists.
palette-cli-import-title = Import hash lists

# Palette and Help: CLI only, import ClamAV databases.
palette-cli-import-clamav-title = Import ClamAV databases

# Palette and Help: CLI only, reports.
palette-cli-report-title = Reports

# Palette and Help: CLI only, the community feed.
palette-cli-community-title = Community threat sharing

# Palette and Help: CLI only, the DNS proxy.
palette-cli-dns-proxy-title = DNS proxy

# Footer status line after choosing a CLI-only entry, after its title.
# $command (Text) the CLI command, never translated (sd report)
palette-cli-run = run { $command } in a shell

# Palette list, right side of a CLI-only entry.
# $command (Text) the CLI command, never translated (sd report)
palette-cli-only = CLI: { $command }

## Palette frame

# Palette title.
palette-title = Commands

# Palette filter line, while nothing is typed.
palette-filter-placeholder = Type to filter

# Palette list: nothing matches the filter.
palette-no-match = No matching command

# Filter row, right: matching entries out of all entries.
# $shown (Number) entries that match the filter
# $total (Number) all entries
palette-count = { $shown }/{ $total }
