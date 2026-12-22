# Network screen (ad blocking). Every message is preceded by a comment that
# says where it appears and declares each variable as `$name (Number)` or
# `$name (Text)`. Names, domains, rules and times from the filter lists and
# the block log are untrusted text and arrive as Text variables.

## State

# Network, first line: ad blocking is turned on.
network-state-enabled = Ad blocking: on

# Network, first line: ad blocking is turned off.
network-state-disabled = Ad blocking: off

# Network, first line, when the data directory is not trusted: the setting
# recorded there is on (the hosts file may differ).
network-state-recorded-enabled = Ad blocking: on, as recorded in the untrusted data directory

# Network, first line, when the data directory is not trusted: the setting
# recorded there is off (the hosts file may differ).
network-state-recorded-disabled = Ad blocking: off, as recorded in the untrusted data directory

# Network, first line, after root turned blocking off on an untrusted data
# directory: the hosts file no longer blocks anything.
network-state-hosts-cleared = Ad blocking: off (Sylvode SD's lines were removed from the hosts file)

# Network, first line, until the state has been read.
network-state-unknown = Ad blocking: not read yet

# Network, first line: the state could not be read. The error follows.
network-load-failed = Ad blocking: the state could not be read.

# Network, line under the state while ad blocking is being turned on.
network-busy-enabling = Turning ad blocking on…

# Network, line under the state while ad blocking is being turned off.
network-busy-disabling = Turning ad blocking off…

# Network, line under the state while the filter lists are downloaded.
network-busy-syncing = Downloading the filter lists…

# Network, notice under the first line: the data directory can be changed by
# another user, so the screen only looks.
network-untrusted-notice = Read-only: the data directory is not trusted because another user can change it. The lists are shown as configured and none was read. Nothing is downloaded, checked or changed.

# Network, notice under the first line, running as root: the data directory
# is not trusted, and the only action left is removing Sylvode SD's lines from
# the hosts file.
network-untrusted-notice-root = The data directory is not trusted. Only turning blocking off is possible: Sylvode SD's lines are removed from the hosts file; lists and settings are not changed.

# Network, note after root turned blocking off on an untrusted data
# directory, while the setting recorded there still says on. Replaces the
# notice above.
network-note-hosts-cleared = The untrusted data directory still records "on"; it was not changed.

# Network, note: running as root, turning on and syncing are not offered;
# the way forward is the command line.
# $command (Text) the command to run, never translated (sudo sd adblock enable)
network-note-root = Running as root: turning ad blocking on and syncing are not offered here, because they would write root-owned files into this data directory. From a terminal, { $command } turns it on with root's own settings and lists.

# Network, note: a normal user cannot change the hosts file. The command
# acts on root's own settings and lists, not on those shown here.
# $command (Text) the command to run, never translated (sudo sd adblock enable, or disable while blocking is on)
network-note-hosts-root = Turning ad blocking on or off edits the hosts file, which needs root. From a terminal, { $command } does it with root's own settings and lists, not the ones shown here.

# Network, line: the hosts file that turning ad blocking on or off edits.
# $path (Text) the hosts file path
network-hosts-file = Hosts file: { $path }

# Network, line: rules in all enabled lists.
# $count (Number) the number of rules
network-rules = Rules: { $count }

# Network, line: when the lists were last downloaded.
# $time (Text) local time YYYY-MM-DD HH:MM, or the text recorded on disk when it is not a time
network-last-sync = Last sync: { $time }

# Network, line: the lists were never downloaded.
network-last-sync-never = Last sync: never

## Domain check

# Network, section heading: checking a domain or URL against the lists.
network-check-heading = Domain check

# Network, check section: label before the input. Ends with a colon and a
# space. At most 16 cells.
network-check-label = Domain or URL:{ " " }

# Network, check input line, while the input is empty and not in use.
# $key (Text) the key that starts typing, never translated (c)
network-check-placeholder = press { $key } to type one

# Network, check input line, while the input is empty and the check is not
# offered: the reason instead of the key.
# $reason (Text) why, from palette-reason-*
network-check-unavailable = not available ({ $reason })

# Network, line under the check input while it has the keyboard.
# $enter (Text) the key name, never translated (Enter)
# $esc (Text) the key name, never translated (Esc)
network-check-input-hint = { $enter } checks · { $esc } leaves

# Network, check section while the check runs.
network-check-running = Checking…

# Network, check result: a filter list matches the input. It says nothing
# about whether the hosts file blocks it.
# $input (Text) what was checked, as typed
# $category (Text) the category of the match, from network-category-*
network-check-blocked = { $input } matches the filter lists ({ $category })

# Network, check result: no enabled filter list matches the input.
# $input (Text) what was checked, as typed
network-check-allowed = { $input } matches no enabled filter list

# Network, check result, added while ad blocking is off.
network-check-not-active = Ad blocking is off, so it is not blocked now.

# Network, check result detail: the list that matched.
# $filter (Text) the list name, untranslated
network-check-filter = List: { $filter }

# Network, check result detail: the rule that matched.
# $rule (Text) the rule, untranslated
network-check-rule = Rule: { $rule }

# Status line: the check input is empty.
network-input-empty = Enter a domain or URL to check.

# Status line: the check input is longer than the engine accepts.
# $limit (Number) the longest accepted length in bytes
network-input-too-long = The input is too long (at most { $limit } bytes).

# Status line: the check input contains a space or a control character.
network-input-invalid = The input must not contain spaces or control characters.

## Filter lists

# Network, section heading: the configured filter lists.
network-lists-heading = Filter lists

# Network, lists section: no list is configured.
network-lists-empty = No filter lists are configured.

# Network, lists table: the list is switched on. At most 8 cells.
network-list-on = on

# Network, lists table: the list is switched off. At most 8 cells.
network-list-off = off

# Network, lists table: a copy of the list is stored locally. At most 14 cells.
network-list-cached = downloaded

# Network, lists table: no local copy of the list yet. At most 14 cells.
network-list-not-cached = not downloaded

# Network, warning under the lists table: a list that is on but not
# downloaded blocks nothing.
network-lists-not-downloaded = A list that is on but not downloaded blocks nothing until the lists are synced.

## Categories of lists and blocked requests

# Category of a filter list or of a blocked domain: advertising.
network-category-ads = Ads

# Category of a filter list or of a blocked domain: tracking.
network-category-tracking = Tracking

# Category of a filter list or of a blocked domain: malware.
network-category-malware = Malware

# Category of a filter list or of a blocked domain: social media.
network-category-social = Social media

# Category of a filter list or of a blocked domain: annoyances (pop-ups, banners).
network-category-annoyances = Annoyances

# Category of a filter list or of a blocked domain: none known.
network-category-unknown = Unknown

## Blocked log

# Network, section heading: the newest blocked requests.
# $count (Number) the number of entries shown
network-log-heading = Blocked requests ({ $count } newest)

# Network, section heading of the block log when it has no entry.
network-log-heading-none = Blocked requests

# Network, log section: nothing has been blocked.
network-log-empty = No blocked requests recorded.

# Network, log section heading: the log could not be read. The error follows.
network-log-failed = The block log could not be read.

# Network, log row, time column: the record has no valid time. At most 16 cells.
network-log-no-time = --

## Confirmation dialogs

# Dialog title: turn ad blocking on.
network-confirm-enable-title = Turn on ad blocking?

# Dialog title: turn ad blocking off.
network-confirm-disable-title = Turn off ad blocking?

# Dialog, both: the hosts file the change edits.
# $path (Text) the hosts file path
network-confirm-hosts = Hosts file: { $path }

# Dialog body: what turning ad blocking on does.
# $rules (Number) rules in the lists on disk
network-confirm-enable-body = The domains of the enabled filter lists ({ $rules } rules) will be written into the hosts file. Lists that are out of date are downloaded first.

# Dialog body, first paragraph: what the user loses by turning ad blocking off.
# $rules (Number) rules in the enabled lists
network-confirm-disable-consequence = Domains on the enabled filter lists ({ $rules } rules), malware domains included, will no longer be blocked on this computer, for every user.

# Dialog body, first paragraph, when the lists were not read (the data
# directory is not trusted): what the user loses by turning ad blocking off.
network-confirm-disable-consequence-unread = Domains on the filter lists, malware domains included, will no longer be blocked on this computer, for every user.

# Dialog body, last paragraph: how turning ad blocking off changes the hosts file.
network-confirm-disable-body = Sylvode SD's lines are removed from the hosts file; every other line stays as it is.

# Dialog button: turn ad blocking on. One or two words.
network-button-enable = Turn on

# Dialog button: turn ad blocking off. One or two words.
network-button-disable = Turn off

## Results (status line)

# Status line: ad blocking was turned on.
# $domains (Number) domains written to the hosts file
# $lists (Number) filter lists loaded
network-done-enabled = Ad blocking is on: { $domains } domains blocked, { $lists } lists loaded.

# Status line: ad blocking was turned off.
network-done-disabled = Ad blocking is off.

# Status line: root turned ad blocking off on an untrusted data directory;
# only the hosts file changed.
network-done-disabled-untrusted = Sylvode SD's lines were removed from the hosts file. The on/off setting in the untrusted data directory was left as it is.

# Status line: the lists were downloaded again.
# $synced (Number) lists downloaded
# $rules (Number) rules in all enabled lists
network-done-synced = Filter lists downloaded: { $synced } lists, { $rules } rules.
