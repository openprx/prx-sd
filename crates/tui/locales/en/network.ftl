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
network-state-recorded-enabled = Ad blocking: on, as recorded in the untrusted data folder

# Network, first line, when the data directory is not trusted: the setting
# recorded there is off (the hosts file may differ).
network-state-recorded-disabled = Ad blocking: off, as recorded in the untrusted data folder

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
# is not trusted, and the only action left is removing the product's lines
# from the hosts file.
network-untrusted-notice-root = The data folder is not trusted. Only turning blocking off is possible: the product's own lines are removed from the hosts file; lists and settings are not changed.

# Network, note after root turned blocking off on an untrusted data
# directory, while the setting recorded there still says on.
network-note-hosts-cleared = The product's lines were removed from the hosts file. The on/off setting in the untrusted data folder was left as it is, so it still reads on.

# Network, note: running as root, turning on and syncing are not offered.
network-note-root = Running as root: turning ad blocking on and syncing are not offered, because they would write the filter files into the data directory as root. Use a normal user account.

# Network, note: a normal user cannot change the hosts file. The command
# acts on root's own configuration and lists, not on those shown here.
# $command (Text) the command to run, never translated (sudo sd adblock enable)
network-note-hosts-root = Changing the hosts file needs root. { $command } turns blocking on with the system-wide (root) configuration and lists, not the lists shown here.

# Network, note: a normal user cannot turn ad blocking off without root.
# The command acts on root's own configuration, not on the one shown here.
# $command (Text) the command to run, never translated (sudo sd adblock disable)
network-note-hosts-root-disable = { $command } turns blocking off for the system-wide (root) configuration.

# Network, line: the hosts file that turning ad blocking on or off edits.
# $path (Text) the hosts file path
network-hosts-file = Hosts file: { $path }

# Network, line: rules in all enabled lists.
# $count (Number) the number of rules
network-rules = Rules: { $count }

# Network, line: when the lists were last downloaded.
# $time (Text) the time as recorded on disk, untranslated
network-last-sync = Last sync: { $time }

# Network, line: the lists were never downloaded.
network-last-sync-never = Last sync: never

## Domain check

# Network, section heading: checking a domain or URL.
network-check-heading = Domain check

# Network, check section: label before the input. Ends with a colon and a
# space. At most 16 cells.
network-check-label = Domain or URL:{ " " }

# Network, check input line, while the input is empty and not in use.
# $key (Text) the key that starts typing, never translated (c)
network-check-placeholder = press { $key } to check a domain or URL against the lists

# Network, check section while the check runs.
network-check-running = Checking…

# Network, check result: the input is blocked.
# $input (Text) what was checked, as typed
# $category (Text) the category of the block, from network-category-*
network-check-blocked = { $input } is blocked ({ $category })

# Network, check result: the input is not blocked.
# $input (Text) what was checked, as typed
network-check-allowed = { $input } is not blocked

# Network, check result detail: the filter that matched.
# $filter (Text) the filter name, untranslated
network-check-filter = Filter: { $filter }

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

# Dialog body: what turning ad blocking off does.
network-confirm-disable-body = The lines PRX-SD wrote will be removed from the hosts file. Every other line stays as it is.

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
network-done-disabled-untrusted = The product's lines were removed from the hosts file. The on/off setting in the untrusted data folder was left as it is.

# Status line: the lists were downloaded again.
# $synced (Number) lists downloaded
# $rules (Number) rules in all enabled lists
network-done-synced = Filter lists downloaded: { $synced } lists, { $rules } rules.
