# Settings screen. Every message is preceded by a comment that says where it
# appears and declares each variable as `$name (Number)` or `$name (Text)`.

## Rows

# Settings screen, row: the largest file that is scanned. At most 28 cells.
settings-field-max-file-size = Maximum file size

# Settings screen, row: the number of scan threads. At most 28 cells.
settings-field-scan-threads = Scan threads

# Settings screen, row: the time allowed per file. At most 28 cells.
settings-field-timeout = Time per file (ms)

# Settings screen, row: the score from which a file is flagged. At most 28
# cells.
settings-field-heuristic = Heuristic threshold

# Settings screen, row: look inside archives. At most 28 cells.
settings-field-scan-archives = Scan archives

# Settings screen, row: how deep nested archives are opened. At most 28 cells.
settings-field-archive-depth = Archive depth

# Settings screen, row: paths that are not scanned. At most 28 cells.
settings-field-exclude-paths = Excluded paths

# Settings screen, row: the update server of the configuration. At most 28
# cells.
settings-field-update-url = Update server URL

# Settings screen, row: the VirusTotal API key. At most 28 cells.
settings-field-vt-key = VirusTotal API key

## Hints

# Settings screen, hint of a numeric row: what it accepts.
# $min (Number) the smallest value
# $max (Number) the largest value
settings-limits-range = { $min } to { $max }

# Settings screen, hint of the file size row: what it accepts.
settings-limits-file-size = bytes, 1 KiB to 4 GiB

# Settings screen, hint of the excluded paths row: what it accepts.
# $separator (Text) the character between two entries, never translated (:)
settings-limits-excludes = entries separated by { $separator }

# Settings screen, hint of the update server row: what it accepts.
settings-limits-url = https:// address, empty for none

# Settings screen, hint of the key row: the key is never shown.
# $key (Text) the key that removes the stored key, never translated (X)
settings-limits-key = never shown; { $key } removes it

# Settings screen, under the unsaved-changes line: how many rows have a
# problem that blocks saving.
# $count (Number) the number of rows
settings-problems-count = { $count ->
    [one] 1 row needs fixing
   *[other] { $count } rows need fixing
}

# Settings screen, after the error that the configuration file is corrupt:
# what to do.
# $path (Text) the configuration file
settings-corrupt-next = Fix or move { $path }; the TUI does not overwrite it.

# Settings screen, hint of a row that was edited.
settings-changed = changed

# Settings screen, value of an empty row.
settings-empty = (empty)

# Settings screen, value of the update server row when none is set.
settings-url-none = (none)

# Settings screen, value of a switch that is on.
settings-on = on

# Settings screen, value of a switch that is off.
settings-off = off

# Settings screen, value of the key row: a key is stored. The key itself is
# never shown.
settings-key-set = set

# Settings screen, value of the key row: no key is stored.
settings-key-not-set = not set

# Settings screen, value of the key row: a new key was typed and is saved
# with the other changes. The key itself is never shown.
settings-key-will-change = new key entered

# Settings screen, value of the key row: the stored key will be removed when
# the changes are saved.
settings-key-will-clear = will be removed when saved

# Settings screen, value of the excluded paths row when it cannot be edited
# here (an entry holds the separator).
settings-excludes-locked-value = not editable here (see the configuration file)

## Problems of a row

# Settings screen, problem: not a whole number.
settings-problem-not-a-number = must be a whole number

# Settings screen, problem: a number outside its range.
# $min (Number) the smallest value
# $max (Number) the largest value
settings-problem-out-of-range = must be between { $min } and { $max }

# Settings screen, problem: too many excluded paths.
# $max (Number) the most entries
settings-problem-too-many-excludes = at most { $max } entries

# Settings screen, problem: an empty entry in the excluded paths.
settings-problem-exclude-empty = entries must not be empty

# Settings screen, problem: an entry of the excluded paths is too long.
# $max (Number) the most bytes in an entry
settings-problem-exclude-too-long = entries are at most { $max } bytes

# Settings screen, problem: the update server address does not start with
# https:// (or http:// for this computer).
settings-problem-url-scheme = must start with https:// (http:// only for this computer)

# Settings screen, problem: the update server address is too long.
# $max (Number) the most bytes
settings-problem-url-too-long = at most { $max } bytes

# Settings screen, problem: the update server address holds a user name.
settings-problem-url-user-info = must not contain a user name or password

# Settings screen, problem: the update server address has no host.
settings-problem-url-no-host = needs a host name

## Form

# Settings screen: label before the path of the configuration file. Ends
# with a colon and a space.
settings-file-label = Configuration file:{ " " }

# Settings screen: the configuration file keeps its settings in another
# layout than the top level.
# $layout (Text) a sentence describing the layout
settings-layout-note = { $layout }. Saving updates the setting in both places.

# Settings screen: something was edited and not saved.
settings-unsaved = Unsaved changes

# Settings screen: the settings are being read.
settings-loading = Reading the settings…

## Footer status line

# Footer status line: the excluded paths cannot be edited here.
settings-excludes-locked = The excluded paths hold an entry this form cannot show faithfully; edit them in the configuration file.

# Footer status line: the key typed is not acceptable.
# $max (Number) the most characters
settings-key-invalid = The key must be 1 to { $max } printable ASCII characters without spaces.

# Footer status line: some rows have problems, so nothing was saved.
# $count (Number) rows with a problem
settings-fix-problems = { $count ->
    [one] One row has a problem; fix it first.
   *[other] { $count } rows have problems; fix them first.
}

# Footer status line: nothing differs from what is saved.
settings-nothing-changed = Nothing was changed.

# Footer status line: the settings were saved.
settings-saved = Settings saved.

# Footer status line, before the reason: saving failed.
settings-save-failed = Could not save the settings

## Dialogs

# Save dialog, title.
settings-save-title = Save these changes?

# Save dialog: where the changes go.
settings-save-note = The changes are written to the configuration file; its other entries stay.

# Save dialog, button. One word.
settings-save-confirm = Save

# Save dialog, line of a changed row: the old and the new value.
# $old (Text) the value before
# $new (Text) the value after
settings-change-value = { $old } -> { $new }

# Save dialog, line of a switch: between the old and the new value.
settings-change-arrow = { " -> " }

# Save dialog, line of the key row: a new key will be stored. The key is
# never shown.
settings-change-key-changed = changed

# Save dialog, line of the key row: the stored key will be removed.
settings-change-key-cleared = removed

# Discard dialog, title.
settings-discard-title = Discard the changes?

# Discard dialog, text.
settings-discard-body = What was edited is lost; the saved settings stay as they are.

# Discard dialog, button. One word.
settings-discard-confirm = Discard
