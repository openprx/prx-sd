# Shell of the terminal UI: header, footer, navigation, refusals and notes.
# Every message is preceded by a comment that says where it appears and
# declares each variable as `$name (Number)` or `$name (Text)`.

## Header

# Header, left: product name and version. Keep short.
# $product (Text) the product name, never translated (PRX-SD)
# $version (Text) the version number, for example 0.3.0
common-header-title = { $product } { $version }

# Header, right: shown until the service state is known.
common-header-service-checking = Service: checking…

# Header, right: the service state could not be read.
common-header-service-unknown = Service: unknown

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
common-screen-settings-short = Setup

# Sidebar and tab row: screen 8. At most 12 cells.
common-screen-logs = Logs

# Compact tab row (terminals narrower than 100 columns): short name of
# screen 8, used when the full names do not fit. At most 6 cells.
common-screen-logs-short = Logs

# Body of a screen that later versions fill in.
common-not-available = Not available in this build.

## Footer

# Footer key hint after the keys 1-8: switch screens. One or two words.
common-hint-screens = Screens

# Footer key hint after the keys [ and ]: previous or next screen.
common-hint-switch = Previous/next

# Footer key hint after the key q: leave the TUI.
common-hint-quit = Quit

# Footer status line: label before an error message. Ends with a colon.
common-status-error-label = Error:

# Footer status line: label before a warning. Ends with a colon.
common-status-warning-label = Warning:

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

# Footer status line: tui.json could not be read and was ignored.
# $path (Text) the full path of tui.json
# $details (Text) the parser's message, untranslated
common-prefs-corrupt = Ignored { $path } ({ $details }).

# Footer status line: tui.json is a symbolic link, which is not followed, so
# the file was ignored.
# $path (Text) the full path of tui.json
common-prefs-symlink = Ignored { $path }: it is a symbolic link, which is not followed.

# Footer status line: tui.json is not a regular file (a directory, FIFO or
# device), so it was ignored.
# $path (Text) the full path of tui.json
common-prefs-not-regular = Ignored { $path }: it is not a regular file.

# Footer status line: tui.json is too large and was ignored.
# $path (Text) the full path of tui.json
# $max_kib (Number) the size limit in KiB
common-prefs-too-large = Ignored { $path }: it is larger than { $max_kib } KiB.

# Footer status line, with --read-only only: the data directory does not
# exist or has not been set up, and read-only mode creates nothing.
# $path (Text) the data directory
# $flag (Text) the command-line flag, never translated (--read-only)
common-data-dir-not-initialised = Data directory { $path } does not exist or is not set up; nothing is created with { $flag }.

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
common-too-small = Terminal too small ({ $width }x{ $height }); need at least { $min_width }x{ $min_height }. Resize, or use the CLI: { $command }.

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
