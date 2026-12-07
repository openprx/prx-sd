//! The screens with content. Every other screen shows the placeholder that
//! names its CLI equivalent until its batch lands.

use chrono::{DateTime, FixedOffset, Utc};

use crate::sanitize::SafeText;

pub mod logs;
pub mod quarantine;
pub mod scan;
pub mod status;

/// A count as `u64` (saturating), for the catalogue's number arguments.
pub(crate) fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// `YYYY-MM-DD HH:MM` in local time (plan 6.10).
pub(crate) fn when(time: DateTime<Utc>, offset: FixedOffset) -> SafeText {
    SafeText::new(&time.with_timezone(&offset).format("%Y-%m-%d %H:%M").to_string())
}

/// A size in binary units, one decimal: value and unit symbol.
pub(crate) fn size(bytes: u64) -> (SafeText, SafeText) {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes;
    let mut tenths = 0u64;
    let mut unit = 0usize;
    while value >= 1024 && unit + 1 < UNITS.len() {
        tenths = (value % 1024) * 10 / 1024;
        value /= 1024;
        unit += 1;
    }
    let shown = if unit == 0 {
        value.to_string()
    } else {
        format!("{value}.{tenths}")
    };
    (
        SafeText::new(&shown),
        SafeText::new(UNITS.get(unit).copied().unwrap_or("B")),
    )
}
