# Shell of the terminal UI: header, footer, navigation, refusals and notes.
# Every message is preceded by a comment that says where it appears and
# declares each variable as `$name (Number)` or `$name (Text)`.

## Header

# Header, left: product name and version. Keep short.
# $product (Text) the product name, never translated (Sylvode SD)
# $version (Text) the version number, for example 0.3.0
common-header-title = { $product } { $version }

# Header, right: shown until the service state is known.
common-header-service-checking = Service: checking…

# Header, right: the service state could not be read.
common-header-service-unknown = Service: unknown

# Header, right: a PID file names a running process. A PID file alone does
# not prove that the process is the service, so it is shown as not verified.
# Short form: it must fit at 80 columns next to the badge and the shortened
# data directory; the Status screen carries the full sentence.
# $pid (Number) the process ID in the PID file
common-header-service-unverified = Service: not verified (PID { $pid })

# Header, right: the verified protection service blocks threats.
# $pid (Number) its process ID
common-header-service-blocking = Service: blocking (PID { $pid })

# Header, right: the verified protection service detects threats but does
# not block them.
# $pid (Number) its process ID
common-header-service-detect-only = Service: detect only (PID { $pid })

# Header, right: the verified protection service does not report whether it
# blocks threats (an older version).
# $pid (Number) its process ID
common-header-service-enforcement-unknown = Service: blocking not reported (PID { $pid })

# Header, right: the verified protection service uses another data
# directory than this TUI.
# $pid (Number) its process ID
common-header-service-other-data-dir = Service: other data directory (PID { $pid })

# Header, right: the verified protection service watches nothing.
# $pid (Number) its process ID
common-header-service-watches-nothing = Service: watching nothing (PID { $pid })

# Header, right: a status socket exists but failed a check, and no PID file
# names a running process.
common-header-service-not-verified = Service: not verified

# Header, right: this platform has no status socket.
common-header-service-unsupported = Service: cannot be verified

# Header, middle: progress of a running background job, after its kind.
# $percent (Number) 0 to 100
common-job-progress = { $percent }%

# Header badge: the user started the TUI with --read-only. Upper case,
# at most 10 cells.
common-badge-read-only = READ-ONLY

## Navigation

# Sidebar and tab row: screen 1. At most 12 cells.
common-screen-status = Status

# Compact tab row (terminals narrower than 100 columns): short name of
# screen 1, used when the full names do not fit. At most 6 cells.
common-screen-status-short = Status

# Sidebar and tab row: screen 2. At most 12 cells.
common-screen-scan = Scan

# Compact tab row (terminals narrower than 100 columns): short name of
# screen 2, used when the full names do not fit. At most 6 cells.
common-screen-scan-short = Scan

# Sidebar and tab row: screen 3. At most 12 cells.
common-screen-quarantine = Quarantine

# Compact tab row (terminals narrower than 100 columns): short name of
# screen 3, used when the full names do not fit. At most 6 cells.
common-screen-quarantine-short = Quar.

# Sidebar and tab row: screen 4. At most 12 cells.
common-screen-protection = Protection

# Compact tab row (terminals narrower than 100 columns): short name of
# screen 4, used when the full names do not fit. At most 6 cells.
common-screen-protection-short = Prot.

# Sidebar and tab row: screen 5. At most 12 cells.
common-screen-signatures = Signatures

# Compact tab row (terminals narrower than 100 columns): short name of
# screen 5, used when the full names do not fit. At most 6 cells.
common-screen-signatures-short = Sigs.

# Sidebar and tab row: screen 6. At most 12 cells.
common-screen-network = Network

# Compact tab row (terminals narrower than 100 columns): short name of
# screen 6, used when the full names do not fit. At most 6 cells.
common-screen-network-short = Net.

# Sidebar and tab row: screen 7. At most 12 cells.
common-screen-settings = Settings

# Compact tab row (terminals narrower than 100 columns): short name of
# screen 7, used when the full names do not fit. At most 6 cells.
common-screen-settings-short = Config

# Sidebar and tab row: screen 8. At most 12 cells.
common-screen-logs = Logs

# Compact tab row (terminals narrower than 100 columns): short name of
# screen 8, used when the full names do not fit. At most 6 cells.
common-screen-logs-short = Logs

# Body of a screen that later versions fill in, with the CLI command that
# does the same today.
# $command (Text) a CLI command, never translated (sd quarantine list)
common-not-available = Not available in this build yet; use { $command }.

## Footer

# Footer status line: label before an error message. Ends with a colon.
common-status-error-label = Error:

# Footer status line: label before a warning. Ends with a colon.
common-status-warning-label = Warning:

# Footer status line: label before a note. Ends with a colon.
common-status-info-label = Note:

# Footer status line, at the end: how many more messages are queued.
# $count (Number) the number of further messages
common-status-more = +{ $count }

# Footer and palette: why an action is not available, after the action.
# $reason (Text) the reason, already translated
common-hint-reason = ({ $reason })

# Footer: the label of the scroll keys, shown while the screen has more
# lines than fit.
common-hint-scroll = Scroll

# Separator between the items of a list of names or commands inside a
# sentence. Keep the quotes.
common-list-separator = { ", " }

# Footer status line: space between a label and its message.
common-gap = { " " }

# Footer status line: joins an error headline and its details.
common-detail-joiner = { ": " }

## Notes in the status line

# Footer status line: the theme named by --theme or tui.json does not exist.
# $name (Text) the theme name as given
# $fallback (Text) the theme used instead, never translated (sublime)
# $choices (Text) the valid theme names, never translated
common-theme-unknown = Unknown theme "{ $name }"; using { $fallback } (available: { $choices }).

# Footer status line: the language named by --lang or tui.json is not
# available.
# $tag (Text) the language tag as given
# $choices (Text) the available language tags, never translated
common-lang-unknown = Language "{ $tag }" is not available; using English (available: { $choices }).

# Footer status line: tui.json could not be read (an input/output error)
# and was ignored.
# $path (Text) the full path of tui.json
common-prefs-unreadable = tui.json could not be read and was ignored (details in Logs): { $path }

# Footer status line: tui.json is not valid JSON and was ignored.
# $line (Number) the line of the error
# $column (Number) the column of the error
# $path (Text) the full path of tui.json
common-prefs-json-invalid = tui.json is not valid JSON (line { $line }, column { $column }) and was ignored: { $path }

# Footer status line: tui.json ends too early and was ignored.
# $line (Number) the line where it ends
# $column (Number) the column where it ends
# $path (Text) the full path of tui.json
common-prefs-json-eof = tui.json ends too early (line { $line }, column { $column }) and was ignored: { $path }

# Footer status line: a setting in tui.json has a wrong value; the file was
# ignored.
# $key (Text) the setting's name, never translated (theme)
# $path (Text) the full path of tui.json
common-prefs-bad-value = tui.json has an invalid value for { $key } and was ignored: { $path }

# Footer status line: tui.json is a symbolic link, which is not followed, so
# the file was ignored.
# $path (Text) the full path of tui.json
common-prefs-symlink = tui.json is a symbolic link, which is not followed; it was ignored: { $path }

# Footer status line: tui.json is not a regular file (a directory, FIFO or
# device), so it was ignored.
# $path (Text) the full path of tui.json
common-prefs-not-regular = tui.json is not a regular file and was ignored: { $path }

# Footer status line: tui.json is too large and was ignored.
# $path (Text) the full path of tui.json
# $max_kib (Number) the size limit in KiB
common-prefs-too-large = tui.json is larger than { $max_kib } KiB and was ignored: { $path }

# Footer status line and Status screen, with --read-only only: the data
# directory (shown in the header) does not exist or has not been set up,
# and read-only mode creates nothing.
# $flag (Text) the command-line flag, never translated (--read-only)
common-data-dir-not-initialised = The data directory is not set up; nothing is created with { $flag }.

# Footer status line and Status screen: running as root on a data
# directory another user owns, so the first-run set-up was skipped.
# $uid (Number) the owner's user ID
# $command (Text) the command to run instead, never translated (sd tui)
common-root-guard-skipped = The data directory belongs to uid { $uid }; set-up was skipped as root. Run { $command } as that user.

# Status screen: NO_COLOR or --no-color is set, so the colourless theme is
# used and the theme cannot be changed.
common-no-color-theme-locked = NO_COLOR is set: the colourless theme is used.

# Status screen note: the system service keeps its data in another
# directory.
# $dir (Text) that directory, never translated (/etc/prx-sd)
# $command (Text) the command that opens it, never translated
common-system-data-dir = The system service uses { $dir }; to see it, run { $command }.

# Footer status line: Ctrl-Z or SIGTSTP was ignored because nothing could
# resume the program (no shell job control, for example a terminal window
# started for the TUI alone or `ssh -t host sd tui`).
# $key (Text) the suspend key, never translated (Ctrl-Z)
# $quit (Text) the quit key, never translated (q)
common-suspend-unavailable = Suspend ({ $key }) is not available here: no shell job control could resume the program. Press { $quit } to quit.

## Whole-screen messages

# Whole screen: the terminal is smaller than the minimum. Must fit in 59
# columns when wrapped.
# $width (Number) current terminal width in columns
# $height (Number) current terminal height in rows
# $min_width (Number) minimum width
# $min_height (Number) minimum height
# $command (Text) a CLI command, never translated (sd status)
# $quit (Text) the quit key, never translated (q)
common-too-small = Terminal too small ({ $width }x{ $height }); need at least { $min_width }x{ $min_height }. Resize, or use the CLI: { $command }. { $quit } quits.

## Confirmation dialog

# Dialog title: confirm leaving the TUI.
common-confirm-quit-title = Quit?

# Dialog body, after the job's kind: a job is running and quitting stops it.
common-confirm-job-running = is running. Quitting stops it.

# Dialog body, after the job's kind: the signature update is in its install
# step, which cannot be stopped.
common-confirm-job-installing = is installing and cannot be stopped. It finishes first, then the TUI quits.

# Dialog body, after the job's kind, with progress.
# $percent (Number) 0 to 100
common-confirm-job-running-progress = is running ({ $percent }%). Quitting stops it.

# Dialog footer: the keys of the dialog.
# $yes (Text) the confirm key, never translated (y)
# $no (Text) the cancel key, never translated (n)
# $esc (Text) the close key, never translated (Esc)
common-confirm-keys = { $yes } quit · { $no } or { $esc } cancel · Tab moves

# Dialog button: cancel. One word.
common-button-cancel = Cancel

# Dialog button: quit. One word.
common-button-quit = Quit

## Refusals and errors printed on the normal screen

# Printed instead of starting: standard input or output is not a terminal.
# $command (Text) the command itself, never translated (sd tui)
# $commands (Text) a list of CLI commands, never translated
common-refusal-no-terminal = { $command } needs an interactive terminal (standard input and output must be a terminal). Use the line-oriented commands instead: { $commands }

# Printed instead of starting: TERM=dumb.
# $command (Text) the command itself, never translated (sd tui)
# $commands (Text) a list of CLI commands, never translated
common-refusal-dumb-terminal = { $command } cannot run on a terminal without cursor control (TERM=dumb). Use the line-oriented commands instead: { $commands }

# Printed instead of starting: the terminal's settings cannot be read, so the
# TUI cannot take over the terminal.
# $command (Text) the command itself, never translated (sd tui)
# $commands (Text) a list of CLI commands, never translated
common-refusal-unusable-terminal = { $command } cannot use this terminal (its settings cannot be read). Use the line-oriented commands instead: { $commands }

# Printed instead of starting: --data-dir names a relative path; nothing was
# created.
# $path (Text) the path as given
common-error-data-dir-relative = The data directory must be an absolute path: { $path }

# Printed after leaving the TUI: the terminal could not be set up or used.
# $details (Text) the system's message, untranslated
common-error-terminal = Terminal error: { $details }

## Verdicts

# Verdict word for a malicious file. Upper case in English; the word, not
# the colour, carries the meaning. At most 12 cells.
common-verdict-malicious = MALICIOUS

# Verdict word for a suspicious file. At most 12 cells.
common-verdict-suspicious = SUSPICIOUS

# Verdict word for a clean file. At most 12 cells.
common-verdict-clean = CLEAN

## Text input and dialogs

# Footer status line: text typed or pasted into an input was cut at the limit.
# $max (Number) characters an input keeps
common-input-capped = The input keeps at most { $max } characters; the rest was dropped.

# Dialog footer: the keys of a confirmation dialog.
# $yes (Text) the confirm key, never translated (y)
# $no (Text) the cancel key, never translated (n)
# $esc (Text) the close key, never translated (Esc)
common-dialog-keys = { $yes } confirm · { $no } or { $esc } cancel · Tab moves

# Dialog footer: the keys of a dialog that asks for a typed word first.
# $word (Text) the word to type, never translated (delete)
# $esc (Text) the close key, never translated (Esc)
common-dialog-keys-typed = Type { $word } to enable the button · { $esc } cancels · Tab moves

# Dialog footer: the keys of a dialog with a text field.
# $yes (Text) the confirm key, never translated (y)
# $no (Text) the cancel key, never translated (n)
# $esc (Text) the close key, never translated (Esc)
# $tab (Text) the key that moves to the field, never translated (Tab)
common-dialog-keys-field = { $yes } confirm · { $no } or { $esc } cancel · { $tab } moves to the field and the buttons

# Dialog body, when the settings have unsaved changes: quitting loses them.
common-confirm-unsaved = The settings have unsaved changes. Quitting discards them.

# Dialog footer, shown only when the text does not fit the terminal: the keys
# that scroll it.
# $scrollkeys (Text) the scroll keys, never translated (Up/Down j/k)
common-dialog-scroll = { $scrollkeys } scroll the text (more is hidden)

# Dialog footer, while the text field has the keyboard: keys are text, and
# these keys leave the field.
# $enter (Text) the accept key, never translated (Enter)
# $esc (Text) the close key, never translated (Esc)
# $tab (Text) the key that moves on, never translated (Tab)
common-dialog-keys-typing = Typing: { $enter } or { $esc } leaves the field for the buttons · { $tab } moves
