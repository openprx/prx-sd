# Logs screen. Every message is preceded by a comment that says where it
# appears and declares each variable as `$name (Number)` or `$name (Text)`.

# Logs, level column and filter: informational records. At most 5 cells.
logs-level-info = INFO

# Logs, level column and filter: warnings. At most 5 cells.
logs-level-warn = WARN

# Logs, level column and filter: errors. At most 5 cells.
logs-level-error = ERROR

# Logs header: new records scroll into view.
logs-follow-on = Following

# Logs header: the view stays where it is.
logs-follow-off = Paused

# Logs header: the lowest level shown.
# $level (Text) the level name from logs-level-*
logs-filter = Level { $level } and above

# Logs header: how many records are kept and how many older ones were
# dropped.
# $count (Number) records kept
# $dropped (Number) records dropped since the start
logs-count = { $count } kept, { $dropped } dropped

# Logs body: no record at or above the level.
logs-empty = No records at this level.
