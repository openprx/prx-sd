# Status screen. Every message is preceded by a comment that says where it
# appears and declares each variable as `$name (Number)` or `$name (Text)`.
# Labels end with a colon and a space, kept with { " " }.

## Overall verdict (first line, upper case in English)

# Overall: nothing needs attention.
status-overall-protected = PROTECTED

# Overall: something needs attention, nothing puts detection at risk.
status-overall-attention = ATTENTION NEEDED

# Overall: detection is impaired (no or old signatures, no rules).
status-overall-at-risk = AT RISK

# Overall: the state has not been read (yet, or not allowed).
status-overall-not-checked = NOT CHECKED

# Overall: a verified protection service watches this data directory and
# detects threats, but does not block them; nothing else needs attention.
# Must read clearly weaker than PROTECTED.
status-overall-monitoring = MONITORING (DETECT ONLY)

## Health

# Heading of the health list.
status-health-heading = Health

# Health list: no problem.
status-health-ok = No problems found.

# Health list: the state is being read.
status-loading = Reading the state.

# Status screen, the service row below the health list: a PID file names a
# live process that is not verified as the background service (the header
# shows the short form). Keeps the "Service: <state>" pattern of the other
# service states in this row.
# $pid (Number) the process ID in the PID file
status-service-row-unverified = Service: running but not verified (PID { $pid })

# Health list: the state of the protection service could not be read.
status-service-unknown = The state of the protection service could not be read

# Health list: a status socket exists but failed a check; the line names why.
# $reason (Text) why, already translated (it did not answer in time)
status-service-untrusted = The protection service could not be verified ({ $reason })

# Health list: the service view changed after the health was read; the
# health is being read again.
status-service-rechecking = The protection service state changed; checking it again

# Status screen, the service row below the health list: the protection
# service proved itself through its status socket.
# $pid (Number) its process ID
# $backend (Text) its monitoring back end, never translated (fanotify, notify, ebpf)
status-service-row-verified = Service: running (PID { $pid }, { $backend })

# Status screen, second service row: label before the protection mode
# (blocking, detect only, not reported). Ends with a colon and a space.
status-service-mode-label = Protection mode:{ " " }

# Status screen, second service row: label before the number of watched
# folders or file systems. Ends with a colon and a space.
status-service-watching-label = Watching:{ " " }

# Status screen, second service row: label before the service's version.
# Ends with a colon and a space.
status-service-version-label = Version:{ " " }

# Status screen, the service row: a status socket exists but failed a check.
# $reason (Text) why, already translated (it did not answer in time)
status-service-row-untrusted = Service: not verified ({ $reason })

# Status screen, the service row: this platform has no status socket, so the
# service cannot be verified.
status-service-row-unsupported = Service: cannot be verified on this platform

# Health list: the state could not be read; the error follows.
status-dashboard-failed = The state could not be read

# Health list: label before a note that is not a problem. Ends with a colon.
status-note-label = Note:

# Capabilities line: yes.
status-yes = yes

# Capabilities line: no.
status-no = no

# Capabilities line: label before yes or no.
status-capability-data-dir = Data directory writable:{ " " }

# Capabilities line: label before yes or no.
status-capability-hosts = Hosts file writable:{ " " }

## Why the state is not read

# Health list, with --read-only: the state is not read, because reading it
# can still write to the data directory.
# $flag (Text) the flag, never translated (--read-only)
status-gate-read-only = The full state is not read with { $flag } (reading it can still write the database).

# Health list: root owns the data directory and the TUI runs as another
# user.
# $command (Text) the command to run, never translated (sudo sd tui --data-dir /path)
status-gate-root-owned = The data directory belongs to root; to see the full state, run { $command }.

# Health list: another user owns the data directory.
# $uid (Number) the owner's user ID
# $command (Text) the command to run, never translated (sd tui)
status-gate-foreign-owner = The data directory belongs to uid { $uid }; to see the full state, run { $command } as that user.

# Health list: running as root, the data directory's owner is unknown.
status-gate-owner-unknown = The owner of the data directory could not be determined; the full state is not read as root.

## How to fix a warning (after the warning)

# Fix: press a screen key.
# $screen (Text) the key, never translated (5)
status-fix-keys = press { $screen }

# Fix: press a screen key, then an action key.
# $screen (Text) the screen key, never translated (5)
# $key (Text) the action key, never translated (u)
status-fix-keys-then = press { $screen }, then { $key }

# Fix: press a screen key that explains the warning (nothing there changes
# it yet).
# $screen (Text) the key, never translated (4)
status-fix-keys-details = press { $screen } for details

# Fix: run a command (another TUI on the service's data directory).
# $command (Text) the command, never translated (sd tui --data-dir /etc/prx-sd)
status-fix-run = run { $command }

## Signatures and rules

# Label. Ends with a colon and a space.
status-signatures-label = Signatures:{ " " }

# Signature database summary.
# $version (Number) the database version
# $sha256 (Number) SHA-256 hashes
# $md5 (Number) MD5 hashes
status-signatures = version { $version }, { $sha256 } SHA-256 and { $md5 } MD5 hashes

# Signature database summary before the first update: only the set built
# into the program is installed, so it has no version.
# $sha256 (Number) SHA-256 hashes
# $md5 (Number) MD5 hashes
status-signatures-builtin = built-in set only, { $sha256 } SHA-256 and { $md5 } MD5 hashes

# No signature database.
status-signatures-none = none installed

# Label. Ends with a colon and a space.
status-updated-label = Updated:{ " " }

# Last update with its age.
# $date (Text) local date and time, YYYY-MM-DD HH:MM
# $days (Number) days since then
status-updated-ago = { $date } ({ $days ->
    [0] today
    [one] one day ago
   *[other] { $days } days ago
})

# Last update, age unknown.
# $date (Text) local date and time, YYYY-MM-DD HH:MM
status-updated = { $date }

# Never updated.
status-updated-never = never

# Never updated: only the built-in signatures are installed. Never shows a
# time (the built-in set's import is not an update).
status-updated-never-builtin = never (built-in signatures only)

# Label. Ends with a colon and a space.
status-yara-label = YARA rule files:{ " " }

# A count.
# $count (Number) the number
status-count = { $count }

# Label before the signature commit. Ends with a colon and a space.
status-commit-label = Commit:{ " " }

## Quarantine, ad blocking, threats

# Label. Ends with a colon and a space.
status-quarantine-label = Quarantine:{ " " }

# Quarantine summary.
# $count (Number) entries
# $value (Text) total size, a number with one decimal
# $unit (Text) its unit, never translated (MiB)
status-quarantine = { $count ->
    [one] one file
   *[other] { $count } files
}, { $value } { $unit }

# The quarantine is empty or absent.
status-quarantine-none = empty

# Label. Ends with a colon and a space.
status-adblock-label = Ad blocking:{ " " }

# Ad blocking is on.
status-on = on

# Ad blocking is off.
status-off = off

# Label before the per-day threat chart. Ends with a colon and a space.
status-per-day-label = Threats per day:{ " " }

# Heading of the recent threats.
status-recent-heading = Recent threats

# No recent threat.
status-recent-none = No threats recorded.
