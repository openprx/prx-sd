# Scan screen. Every message is preceded by a comment that says where it
# appears and declares each variable as `$name (Number)` or `$name (Text)`.

## Target and options

# Scan screen, first line: label before the path to scan. Ends with a colon
# and a space. At most 10 cells.
scan-target-label = Target:{ " " }

# Scan screen, target line, while the input is empty and not in use.
# $key (Text) the key that starts typing, never translated (t)
scan-target-placeholder = no path yet; press { $key } to type one

# Scan screen, option line: scan subdirectories too. At most 16 cells.
scan-option-recursive = Recursive

# Scan screen, option line: list clean files in the table as well. At most
# 24 cells.
scan-option-report-clean = List clean files

## Progress

# Scan screen, status line before the first scan: how to start.
# $target (Text) the key that opens the path input, never translated (t)
# $key (Text) the key that starts the scan, never translated (Enter)
scan-idle = Press { $target } to type or paste a path (files and folders), then { $key } to scan.

# Scan screen, status line: the engine is loading its signatures and rules
# (the first scan after the start takes a few seconds).
scan-loading = Loading signatures and rules…

# Scan screen, status line: the scan was asked to stop and is finishing.
scan-cancelling = Cancelling…

# Scan screen, status line: the files are still being counted.
scan-counting = Counting files…

# Scan screen, after the gauge: percent done.
# $percent (Number) 0 to 100
scan-percent = { $percent }%

# Scan screen, after the gauge: files done out of files planned.
# $scanned (Number) files scanned so far
# $planned (Number) files planned so far
scan-files-of = { $scanned } of { $planned } files

# Scan screen, rates line: speed, elapsed time and the estimate of the time
# left.
# $files (Text) files per second, a number with one decimal
# $rate (Text) data per second, a number with one decimal
# $unit (Text) the unit of the data rate, never translated (MiB)
# $elapsed (Text) time since the start, for example 1:05
# $eta (Text) time left, for example 0:42, or a dash when unknown
scan-stats = { $files } files/s · { $rate } { $unit }/s · elapsed { $elapsed } · left { $eta }

# Scan screen: label before the file being scanned. Ends with a colon and a
# space.
scan-current-label = Now:{ " " }

# Scan screen: counters of threats and files that could not be scanned.
# $threats (Number) threats found so far
# $errors (Number) files that could not be scanned so far
scan-counters = Threats: { $threats } · Errors: { $errors }

## Result

# Scan screen, result: the scan was cancelled.
scan-cancelled = Scan cancelled

# Scan screen, result: nothing suspicious was found.
scan-finished-clean = Scan finished: no threats found

# Scan screen, result: something was found.
scan-finished-threats = Scan finished: threats found

# Scan screen, result: the totals.
# $scanned (Number) files scanned
# $malicious (Number) malicious files
# $suspicious (Number) suspicious files
# $errors (Number) files that could not be scanned
# $size (Text) data read, a number with one decimal
# $unit (Text) its unit, never translated (MiB)
# $elapsed (Text) how long it took, for example 1:05
scan-summary = { $scanned ->
    [one] 1 file
   *[other] { $scanned } files
} scanned ({ $size } { $unit }) in { $elapsed } · { $malicious } malicious · { $suspicious } suspicious · { $errors ->
    [one] 1 error
   *[other] { $errors } errors
}

# Scan screen, result: files that were not scanned on purpose.
# $skipped (Number) files skipped in all
# $too_large (Number) of them skipped for their size
scan-skipped = { $skipped } skipped by the exclusion rules ({ $too_large } too large)

## Findings table

# Findings table, column title: the verdict. At most 12 cells.
scan-col-verdict = Verdict

# Findings table, column title: the name of the threat.
scan-col-threat = Threat

# Findings table, column title: the path of the file.
scan-col-path = Path

# Findings table, in a row: the file is being moved into the quarantine.
scan-row-quarantining = quarantining…

# Findings table, in a row: the file is in the quarantine now.
scan-row-quarantined = quarantined

# Findings table, in a row: the quarantine failed, the file is where it was.
scan-row-not-quarantined = not quarantined

# Findings table, empty before anything was scanned.
scan-no-findings-yet = Findings appear here.

# Findings table, empty while the scan runs.
scan-no-findings-so-far = No findings so far.

# Findings table, empty after a scan.
scan-no-findings = No findings.

# Findings table, last line: findings the table could not hold.
# $count (Number) findings not listed
scan-rows-dropped = { $count } more findings are not listed.

## Error list

# Error list, heading.
# $count (Number) files that could not be scanned
scan-errors-heading = Files that could not be scanned ({ $count })

# Error list, empty.
scan-no-errors = Every file could be read.

## Details

# Details pane, heading.
scan-details-heading = Details

# Details pane, no finding selected.
scan-details-none = Select a finding.

# Details pane: label before the verdict word. Ends with a colon.
scan-details-verdict-label = Verdict:

# Details pane: label before the full path. Ends with a colon.
scan-details-path-label = Path:

# Details pane: label before the threat name. Ends with a colon.
scan-details-threat-label = Threat:

# Details pane: label before how the file was detected. Ends with a colon.
scan-details-kind-label = Detected by:

# Details pane: label before a remark of the engine. Ends with a colon.
scan-details-note-label = Note:

# Details pane: the engine did not say how the file was detected.
scan-details-kind-unknown = unknown

## Quarantine of a finding

# Dialog title: quarantine the selected finding.
scan-quarantine-title = Quarantine this file?

# Dialog body: the path of the file.
# $path (Text) the full path
scan-quarantine-path = Path: { $path }

# Dialog body: the name of the threat.
# $threat (Text) the threat name
scan-quarantine-threat = Threat: { $threat }

# Dialog body: what happens to the file.
scan-quarantine-warning = The original file will be removed from its folder and kept, encrypted, in the quarantine.

# Dialog button: confirm. One word.
scan-quarantine-confirm = Quarantine

# Footer status line: the file was quarantined.
# $path (Text) the full path of the file
scan-quarantined = Quarantined: { $path }

# Footer status line, before the reason: the file was not quarantined.
# $path (Text) the full path of the file
scan-quarantine-failed = Could not quarantine { $path }

## Notes

# Footer status line: some paths given on the command line are not in the
# target (their names hold the list separator).
# $count (Number) paths left out
scan-paths-dropped = { $count ->
    [one] One path from the command line could not be shown in the target: its name holds the list separator.
   *[other] { $count } paths from the command line could not be shown in the target: their names hold the list separator.
}

## Signature database (contract A33, message M1 of P008 design 16.7)

# Scan screen, under the result: the data directory is not trusted for this
# user, so the scan used only the built-in rules and hashes.
scan-hash-db-not-used-untrusted-dir = This scan used only the built-in rules and hashes: the data directory is not trusted for this user, so its signatures were not used.

# Scan screen, under the result: the signature database failed the
# ownership check, so the scan used only the built-in hashes.
scan-hash-db-not-used-untrusted-db = This scan used only the built-in hashes: the signature database failed the ownership check.
