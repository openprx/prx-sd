# Messages for the typed values of the SDK: error codes, refusals,
# operations, jobs, privilege, service state, health warnings, configuration
# layouts and remediation actions. Free text from the SDK (paths, details)
# arrives as variables and is never translated.

## Error codes: the headline of every error

# Error headline (status line, dialogs). Short.
errors-error-code-invalid-input = Invalid input

# Error headline. Short.
errors-error-code-not-found = Not found

# Error headline: an ID prefix matches several entries. Short.
errors-error-code-ambiguous = Ambiguous

# Error headline. Short.
errors-error-code-already-exists = Already exists

# Error headline. Short.
errors-error-code-permission-denied = Permission denied

# Error headline: the operation needs a confirmation that this screen cannot give.
errors-error-code-needs-confirmation = Confirmation needed

# Error headline: the SDK refused an unsafe operation. Short.
errors-error-code-refused = Refused

# Error headline. Short.
errors-error-code-not-supported = Not supported

# Error headline: a job of the same kind is running. Short.
errors-error-code-busy = Already running

# Error headline. Short.
errors-error-code-cancelled = Cancelled

# Error headline. Short.
errors-error-code-network = Network error

# Error headline: a checksum did not match. Short.
errors-error-code-integrity = Integrity check failed

# Error headline: a file in the data directory cannot be parsed. Short.
errors-error-code-corrupt = Corrupt data

# Error headline. Short.
errors-error-code-io = Input/output error

# Error headline: the scan engine reported an error. Short.
errors-error-code-engine = Engine error

# Error headline for an error this version does not know. Short.
errors-error-code-unknown = Unexpected error

## Error details

# Error details: free text from the system or the engine, untranslated.
# $details (Text) the message
errors-details = Details: { $details }

# Error details: the path the error is about.
# $path (Text) the full path
errors-path = Path: { $path }

# Error details: an invalid value of a named input field.
# $field (Text) the field's internal name, untranslated
# $reason (Text) why it is invalid, untranslated
errors-invalid-field = { $field }: { $reason }

# Error details: the path to scan is invalid.
# $reason (Text) why it is invalid, untranslated
errors-invalid-targets = Scan target: { $reason }

# Error details: the data directory option is invalid.
# $reason (Text) why it is invalid, untranslated
errors-invalid-data-dir = Data directory: { $reason }

# Error details: the exclusion list of the settings is invalid.
# $reason (Text) why it is invalid, untranslated
errors-invalid-exclude-paths = Excluded paths: { $reason }

# Error details: a quarantine ID is malformed.
# $reason (Text) why it is invalid, untranslated
errors-invalid-quarantine-id = Quarantine ID: { $reason }

# Error details: the restore target is invalid.
# $reason (Text) why it is invalid, untranslated
errors-invalid-restore-target = Restore target: { $reason }

# Error details: a subject the SDK names by an internal identifier.
# $what (Text) the internal identifier, untranslated
# $detail (Text) the ID, path or message, untranslated
errors-subject = { $what }: { $detail }

# Error details: about the configuration file.
# $detail (Text) the ID, path or message, untranslated
errors-subject-config = Configuration file: { $detail }

# Error details: about a file.
# $detail (Text) the ID, path or message, untranslated
errors-subject-file = File: { $detail }

# Error details: about a quarantine entry.
# $detail (Text) the ID, path or message, untranslated
errors-subject-quarantine-entry = Quarantine entry: { $detail }

# Error details: about the quarantine vault.
# $detail (Text) the ID, path or message, untranslated
errors-subject-quarantine = Quarantine: { $detail }

# Error details: about the signature database.
# $detail (Text) the ID, path or message, untranslated
errors-subject-signature-database = Signature database: { $detail }

# Error details: about the hosts file that ad blocking edits.
# $detail (Text) the ID, path or message, untranslated
errors-subject-hosts-file = Hosts file: { $detail }

# Error details: about the domains to block, taken from the filter lists.
# $detail (Text) the ID, path or message, untranslated
errors-subject-blocklist-domains = Domains to block: { $detail }

# Error details: an ID prefix matches several entries.
# $prefix (Text) the prefix as typed
# $matches (Number) how many entries it matches
errors-ambiguous = { $prefix } matches { $matches ->
    [one] one entry
   *[other] { $matches } entries
}

# Error details: a checksum mismatch.
# $what (Text) what was checked, untranslated identifier
# $expected (Text) the expected checksum
# $actual (Text) the actual checksum
errors-integrity = { $what }: expected { $expected }, found { $actual }

## Refusals

# Refusal: the path lies in a protected system location.
errors-refusal-system-directory = The path is in a protected system directory

# Refusal: the path contains "..".
errors-refusal-parent-dir-component = The path contains ".."

# Refusal: the path is or passes through a symbolic link.
errors-refusal-symlink = The path is a symbolic link

# Refusal: the path is not a regular file.
errors-refusal-not-a-regular-file = The path is not a regular file

# Refusal: an archive entry would be written outside its target.
errors-refusal-archive-entry-escapes = An archive entry points outside the target directory

# Refusal: an archive entry is a link or a device.
errors-refusal-archive-entry-link = An archive entry is a link

# Refusal: an archive is larger than allowed.
errors-refusal-archive-too-large = The archive is too large

# Refusal: the data directory can be changed by another user, so an action
# that would write into it, download what it names, change the hosts file
# from it or use its filter lists was not started.
errors-refusal-data-dir-not-trusted = The data directory is not trusted for this user: another user can change it, so nothing in it is used or changed. Run as its owner, or use a data directory only you can change
# Refusal: the file changed while it was being handled, so it was left as it was.
errors-refusal-target-changed = The file changed during the operation and was left as it was; try again

# Refusal: the file has other hard links, so moving it would leave its content on disk.
errors-refusal-hard-linked = The file has other hard links

# Refusal: the file system of the quarantine is full.
errors-refusal-vault-full = The file system of the quarantine is full; free some space and try again

# Refusal: the file is larger than the quarantine accepts.
errors-refusal-too-large = The file is too large for the quarantine

# Refusal: the quarantine belongs to another user than root, so the recorded path is not trusted.
errors-refusal-untrusted-vault = The quarantine belongs to another user; the recorded path is not used

# Refusal: the file system did not apply the owner or the permissions.
errors-refusal-ownership-not-applied = The file system did not apply the owner or the permissions

# Refusal (root): the path of the data directory belongs to a user, so root
# does not work in it. Never suggests sudo.
# $owner (Number) the user ID that owns a directory on the path
# $path (Text) the directory that was judged
errors-refusal-untrusted-data-dir-foreign-owner = Running as root, the data directory is not used: its path belongs to uid { $owner } ({ $path }). Run sd tui or sd update as that user.

# Refusal (root): other users can write to the data directory's path.
# $path (Text) the directory that was judged
errors-refusal-untrusted-data-dir-writable-by-others = Running as root, the data directory is not used: other users can write to its path ({ $path }). Run sd tui or sd update as the directory's owner.

# Refusal (root): the data directory is on a file system whose ownership is
# not trusted.
# $path (Text) the directory that was judged
errors-refusal-untrusted-data-dir-untrusted-mount = Running as root, the data directory is not used: its file system does not keep owners reliably ({ $path }). Run sd tui or sd update as the directory's owner.

# Refusal (root): a signature database file has other hard links.
# $path (Text) the file that was judged
errors-refusal-untrusted-data-dir-hard-linked = Running as root, the data directory is not used: a signature database file has other hard links ({ $path }). Run sd tui or sd update as the directory's owner.

# Refusal (contract A33): the signature database was not opened, because an
# entry of it (named in the details) is a link, has the wrong type, belongs
# to another user, can be changed by others, or the data directory changed.
errors-refusal-signature-db-untrusted = The signature database was not opened: an entry of it can be changed by another user, is linked elsewhere, or has the wrong type. Fix the entry, or update as the data directory's owner

## Operations that need more privilege

# Permission denied: changing the hosts file.
# $command (Text) a command to run instead, never translated (sudo sd tui)
errors-operation-modify-hosts-file = Changing the hosts file needs root; run { $command }

# Permission denied: replacing a file. Its directory is not writable.
errors-operation-replace-file = Replacing the file needs write access to its directory

# Permission denied: removing the original after quarantining it. Its directory is not writable.
errors-operation-remove-file = The file's directory is not writable for this user; the file was not quarantined

# Permission denied: reading the data directory. A hint follows.
errors-operation-read-data-dir = The data directory belongs to another user

# Permission denied: writing the data directory. A hint follows.
errors-operation-write-data-dir = The data directory is not writable for this user

# Permission denied: reading the quarantine. A hint follows.
errors-operation-read-quarantine = The quarantine belongs to another user

# Permission denied: writing the quarantine. A hint follows.
errors-operation-write-quarantine = The quarantine is not writable for this user

# Permission denied: writing a restored file. A hint follows.
errors-operation-restore-file = The restore target is not writable for this user

# Permission denied: reading a file.
errors-operation-read-file = The file is not readable for this user

# Permission denied: watching a path.
errors-operation-watch-path = The path is not readable for this user

## What to do about a permission problem in the data directory

# Hint after a permission problem: root owns the data directory.
# $command (Text) the command to run, never translated (sudo sd tui --data-dir /path)
errors-hint-root-owned = run { $command }

# Hint after a permission problem: another user owns the data directory.
# $command (Text) the command to run, never translated (sd tui)
# $uid (Number) the owner's user ID
errors-hint-owner = run { $command } as its owner (uid { $uid })

# Hint after a permission problem: the owner could not be determined.
# $command (Text) the command to run, never translated (sd tui)
errors-hint-owner-unknown = run { $command } as the owner of the data directory

## Jobs

# Kind of a background job (header indicator, errors). One or two words.
errors-job-kind-scan = Scan

# Kind of a background job. One or two words.
errors-job-kind-signature-update = Signature update

# Kind of a background job. One or two words.
errors-job-kind-adblock-sync = Ad-block list sync

# Kind of a background job. One or two words.
errors-job-kind-session-monitor = Session monitor

## Privilege badge

# Header badge: running as root. Upper case, at most 8 cells.
errors-privilege-root = ROOT

# Header badge: running as a normal user. Upper case, at most 8 cells.
errors-privilege-user = USER

# Header badge: the privilege could not be determined (Windows). Upper
# case, at most 8 cells.
errors-privilege-unknown = UNKNOWN

## Service state (header)

# Header: the background service is running.
# $pid (Number) its process ID
errors-service-state-running = Service: running (PID { $pid })

# Header: a PID file exists but its process is gone.
# $pid (Number) the process ID in the stale file
errors-service-state-stale-pid-file = Service: stale PID file (PID { $pid })

# Header: no running service was found.
errors-service-state-not-detected = Service: not running

## Health warnings (Status screen)

# Health warning: no signature update has been installed.
errors-health-warning-signatures-never-updated = Signatures have never been updated

# Health warning: the signatures are old.
# $days (Number) age in days
errors-health-warning-signatures-stale = { $days ->
    [one] Signatures are one day old
   *[other] Signatures are { $days } days old
}

# Health warning: no YARA rules are installed.
errors-health-warning-no-yara-rules = No YARA rules installed

# Health warning: the signature database cannot be read.
errors-health-warning-signature-db-unreadable = The signature database cannot be read

# Health warning: no protection service was found.
errors-health-warning-service-not-detected = No protection service detected

# Health warning: a PID file without a process.
# $pid (Number) the process ID in the stale file
errors-health-warning-stale-pid-file = Stale service PID file (PID { $pid })

# Health warning: the data directory is not writable.
errors-health-warning-data-dir-not-writable = The data directory is not writable

# Health warning: the quarantine cannot be read.
errors-health-warning-quarantine-unreadable = The quarantine cannot be read

# Health warning: a PID file names a live process, but no protection service
# proved itself through its status socket. A PID file alone does not prove
# that the process is the protection service.
# $pid (Number) the process ID in the PID file
errors-health-warning-service-not-verified = The protection service is running but not verified (PID { $pid })

# Health warning: a status socket exists but failed a check, or cannot be
# checked on this platform, and no PID file names a running process.
errors-health-warning-service-not-verified-no-pid = The protection service could not be verified

# Health warning: the verified protection service keeps its data in another
# directory than this TUI. No colon inside: the fix follows after one.
# $dir (Text) the service's data directory, never translated
errors-health-warning-service-uses-other-data-dir = The protection service uses the data directory { $dir }, not this one

# Health warning: the verified protection service watches nothing.
errors-health-warning-service-watches-nothing = The protection service watches no folders or file systems

# Health warning, protection mode: the service's monitoring method cannot
# authorise program starts, so it cannot block. Plain words, no colon.
errors-health-warning-service-detect-only-no-auth-source = The protection service detects threats but cannot block them with its current monitoring method

# Health warning, protection mode: blocking is switched off in the service.
errors-health-warning-service-detect-only-block-off = The protection service detects threats, but blocking is switched off

# Health warning, protection mode: the service cannot decide in time, so it
# does not block.
errors-health-warning-service-detect-only-verdict-unavailable = The protection service cannot block threats right now because some scanning components are unavailable

# Health warning, protection mode: the service does not block and gives a
# reason this version does not know.
errors-health-warning-service-detect-only-unspecified = The protection service detects threats but does not block them

# Health warning, protection mode: the service does not report whether it
# blocks (an older version); a restart after an upgrade fixes it.
errors-health-warning-service-detect-only-not-reported = The protection service does not report whether it blocks threats (restart it after an upgrade)

# Health warning, protection mode: some file systems could not be watched
# for program starts.
errors-health-warning-service-detect-only-partial-coverage = The protection service cannot block threats everywhere, because program starts cannot be watched on some file systems

# Health warning, protection mode: the scan workers run without their
# confinement.
errors-health-warning-service-detect-only-unconfined-workers = The protection service does not block threats because its scan processes are not isolated (no scan user or system-call filter)

# Health warning, protection mode: default protection (unknown programs
# governed) does not run, or does not yet protect credentials, persistence,
# security tools, file versions and the stop of harmful programs.
errors-health-warning-service-detect-only-default-protection-off = The protection service does not block threats because default protection for unknown programs is not fully running

# Health warning, protection mode: the first inventory of installed programs
# is still running; default protection starts when it ends.
errors-health-warning-service-detect-only-baseline-pending = The protection service does not block threats yet because its first inventory of installed programs is still running

# Health warning: rule files failed to compile in the last engine build.
# $count (Number) how many rule files failed
errors-health-warning-yara-rule-files-failed = { $count ->
    [one] One YARA rule file failed to load
   *[other] { $count } YARA rule files failed to load
}

# Health warning: the YARA rule counts were taken before the rule files or
# the program last changed.
errors-health-warning-yara-counts-stale = The YARA rule counts are out of date

# Health warning: the YARA rules have not been counted yet (no scan since
# install).
errors-health-warning-yara-counts-missing = The YARA rules have not been counted yet

# Health warning: the data directory can be changed by another user, so
# only the built-in rules load and automatic actions are off.
errors-health-warning-data-dir-untrusted = The data directory is not trusted: only built-in rules load and automatic actions are off

# Health warning (message M2 of P008 design 16.7): the signature database of
# a trusted data directory was not opened, because a file in it can be
# changed by another user or is linked elsewhere; scans use the built-in
# hashes.
# $command (Text) the update command, never translated (sd update)
errors-health-warning-signature-db-untrusted = The signature database was not opened: a file in it can be changed by another user or is linked elsewhere. Run { $command } as the data directory's owner.

## Why the service could not be verified (after "Service: not verified")

# The socket's directory is not owned by root or can be written by others.
errors-service-proof-failure-directory-not-trusted = its socket directory is not root's, or others can write to it

# The socket is not a socket owned by root.
errors-service-proof-failure-socket-not-trusted = its status socket is not a socket owned by root

# The socket could not be connected to.
errors-service-proof-failure-connect-failed = its status socket cannot be reached

# The process answering on the socket is not root.
errors-service-proof-failure-peer-not-root = the process answering is not root

# The reply names another process than the one that answered.
errors-service-proof-failure-peer-pid-mismatch = the reply names a different process

# No reply within the deadline.
errors-service-proof-failure-timeout = it did not answer in time

# The reply is not a valid status reply.
errors-service-proof-failure-bad-reply = it sent an invalid status reply

# The service has not run its loop or heard from its monitor for over 30 s.
errors-service-proof-failure-stalled = it has not responded for more than 30 seconds

## Protection mode of the verified service (Status screen, after "Protection mode:")

# The service blocks threats.
errors-enforcement-blocking = blocking

# The service detects threats only.
errors-enforcement-detect-only = detect only

# The service does not report it.
errors-enforcement-unknown = not reported

## Configuration file layout (Settings screen)

# Settings note: the configuration file keeps settings at top level.
errors-config-layout-flat = Settings are stored at the top level of the configuration file

# Settings note: settings only in the nested "scan" object.
errors-config-layout-nested = Settings are stored in the nested "scan" section

# Settings note: both layouts at once.
errors-config-layout-mixed = Settings are stored in both layouts; the top level wins

# Settings note: there is no configuration file.
errors-config-layout-absent = No configuration file; defaults apply

## Remediation actions (alert history)

# Alert action: the threat was only reported.
errors-action-taken-report-only = Reported only

# Alert action: the file was quarantined.
# $id (Text) the quarantine ID
errors-action-taken-quarantined = Quarantined ({ $id })

# Alert action: access was blocked.
errors-action-taken-blocked = Blocked

# Alert action: a process was killed.
# $pid (Number) the process ID
# $name (Text) the process name, untranslated
errors-action-taken-process-killed = Process { $name } (PID { $pid }) killed

# Alert action: a persistence entry was removed.
# $kind (Text) the persistence type, untranslated
# $detail (Text) what was removed, untranslated
errors-action-taken-persistence-cleaned = Persistence removed: { $kind } ({ $detail })

# Alert action: the file was deleted.
errors-action-taken-deleted = Deleted

# Alert action: the host was isolated from the network.
errors-action-taken-network-isolated = Network isolated

# Alert action: the file was added to the blocklist.
errors-action-taken-added-to-blocklist = Added to the blocklist

# Alert action: the file was allowed.
errors-action-taken-whitelisted = Allowed

## Fallback

# Any SDK value this version does not know (a newer SDK added it).
errors-unknown-value = Unknown value

## How a file was detected

# Details of a finding: detected by a known-bad hash.
errors-detection-kind-hash = Known hash

# Details of a finding: detected by a YARA rule.
errors-detection-kind-yara-rule = YARA rule

# Details of a finding: detected by the heuristic score.
errors-detection-kind-heuristic = Heuristic

# Details of a finding: detected by behavioural analysis.
errors-detection-kind-behavioral = Behaviour
