//! The value grammars of P007-update-format section 5 and the path rules
//! of 5.5.

use std::cmp::Ordering;
use std::fmt;

use chrono::{DateTime, NaiveDateTime, TimeZone as _, Timelike as _, Utc};

use crate::SetKind;

/// A set serial: `YYYYMMDDHHMMSS` (UTC) as a 14-digit integer, a valid
/// calendar time. Serials order as the times they name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Serial(u64);

const SERIAL_FORMAT: &str = "%Y%m%d%H%M%S";

impl Serial {
    /// Parses a serial; `None` unless it has exactly 14 digits and names a
    /// valid calendar time.
    pub fn new(value: u64) -> Option<Self> {
        if !(10_000_000_000_000..100_000_000_000_000).contains(&value) {
            return None;
        }
        let text = value.to_string();
        let naive = NaiveDateTime::parse_from_str(&text, SERIAL_FORMAT).ok()?;
        // Round trip: refuses any value chrono normalised; chrono keeps a
        // leap second (`:60`) as a nanosecond overflow, refused here.
        if naive.nanosecond() != 0 || naive.format(SERIAL_FORMAT).to_string() != text {
            return None;
        }
        Some(Self(value))
    }

    /// The serial of a time (seconds precision).
    pub fn of_time(time: DateTime<Utc>) -> Option<Self> {
        Self::new(time.format(SERIAL_FORMAT).to_string().parse().ok()?)
    }

    /// The integer value.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The time the serial names.
    pub fn time(self) -> Option<DateTime<Utc>> {
        let naive = NaiveDateTime::parse_from_str(&self.0.to_string(), SERIAL_FORMAT).ok()?;
        Some(Utc.from_utc_datetime(&naive))
    }

    /// The name of the set directory and the pointer file content.
    pub fn dir_name(self) -> String {
        self.0.to_string()
    }

    /// Parses a set directory name (exactly 14 digits).
    pub fn parse_dir_name(name: &str) -> Option<Self> {
        if name.len() != 14 || !name.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Self::new(name.parse().ok()?)
    }
}

impl fmt::Display for Serial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

const TIME_FORMAT: &str = "%Y-%m-%dT%H:%M:%SZ";

/// Parses `YYYY-MM-DDTHH:MM:SSZ` exactly.
pub fn parse_time(text: &str) -> Option<DateTime<Utc>> {
    let b = text.as_bytes();
    if b.len() != 20 {
        return None;
    }
    let shape_ok = b.iter().enumerate().all(|(i, &c)| match i {
        4 | 7 => c == b'-',
        10 => c == b'T',
        13 | 16 => c == b':',
        19 => c == b'Z',
        _ => c.is_ascii_digit(),
    });
    if !shape_ok {
        return None;
    }
    let naive = NaiveDateTime::parse_from_str(text, TIME_FORMAT).ok()?;
    if naive.nanosecond() != 0 || naive.format(TIME_FORMAT).to_string() != text {
        return None;
    }
    Some(Utc.from_utc_datetime(&naive))
}

/// Formats a time as `YYYY-MM-DDTHH:MM:SSZ` (seconds precision).
pub fn format_time(time: DateTime<Utc>) -> String {
    time.format(TIME_FORMAT).to_string()
}

/// A `MAJOR.MINOR.PATCH` version without pre-release or build parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Semver {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl Semver {
    /// Parses a version: three parts, each `0` or a decimal without a
    /// leading zero, at most 9 digits.
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('.');
        let major = semver_part(parts.next()?)?;
        let minor = semver_part(parts.next()?)?;
        let patch = semver_part(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self { major, minor, patch })
    }
}

fn semver_part(text: &str) -> Option<u32> {
    let b = text.as_bytes();
    if b.is_empty() || b.len() > 9 || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if b.len() > 1 && b.first() == Some(&b'0') {
        return None;
    }
    text.parse().ok()
}

impl Ord for Semver {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch))
    }
}

impl PartialOrd for Semver {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Semver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

const fn lower_hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// Exactly 64 lower-case hex characters (`hex32`).
pub fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    let b = text.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (dst, &[hi, lo]) in out.iter_mut().zip(b.as_chunks::<2>().0) {
        *dst = (lower_hex_value(hi)? << 4) | lower_hex_value(lo)?;
    }
    Some(out)
}

/// Lower-case hex of a byte string.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// A release tag `r` + 14 digits.
pub fn is_tag(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 15 && b.first() == Some(&b'r') && b.iter().skip(1).all(u8::is_ascii_digit)
}

/// A git commit: 40 lower-case hex characters.
pub fn is_commit(text: &str) -> bool {
    text.len() == 40 && text.bytes().all(|c| lower_hex_value(c).is_some())
}

/// `^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$` (`local/<name>` included).
pub fn is_repository(text: &str) -> bool {
    let Some((owner, name)) = text.split_once('/') else {
        return false;
    };
    (1..=39).contains(&owner.len())
        && owner.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        && (1..=100).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// A `counts` key: `^[a-z0-9_]{1,32}$`.
pub fn is_count_key(text: &str) -> bool {
    (1..=32).contains(&text.len())
        && text
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// Why a path broke the rules of 5.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// Longer than 512 bytes, or fewer than 2 or more than 16 components.
    Shape,
    /// A component breaks the component grammar or ends in `.`.
    Component,
    /// A component is a reserved Windows device name.
    Reserved,
    /// The first component is not a directory of the kind.
    TopLevel,
}

impl PathError {
    /// A short description for errors.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Shape => "path length or depth out of bounds",
            Self::Component => "path component not allowed",
            Self::Reserved => "reserved device name in path",
            Self::TopLevel => "unknown top-level directory",
        }
    }
}

const RESERVED: [&str; 4] = ["con", "prn", "aux", "nul"];

fn is_reserved(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or(component).to_ascii_lowercase();
    if RESERVED.contains(&stem.as_str()) {
        return true;
    }
    let b = stem.as_bytes();
    b.len() == 4 && (stem.starts_with("com") || stem.starts_with("lpt")) && matches!(b.get(3), Some(b'1'..=b'9'))
}

fn component_ok(component: &str) -> bool {
    let b = component.as_bytes();
    let Some(&first) = b.first() else { return false };
    b.len() <= 128
        && (first.is_ascii_alphanumeric() || first == b'_')
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
        && b.last() != Some(&b'.')
}

/// Checks a set path against 5.5 for `kind`: at most 512 bytes, 2 to 16
/// components separated by `/`, each matching the component grammar and
/// not ending in `.`, no reserved device name, the first component a
/// top-level directory of the kind or on its forward list.
pub fn check_path(kind: SetKind, path: &str) -> Result<(), PathError> {
    if path.is_empty() || path.len() > 512 {
        return Err(PathError::Shape);
    }
    let components: Vec<&str> = path.split('/').collect();
    if !(2..=16).contains(&components.len()) {
        return Err(PathError::Shape);
    }
    for component in &components {
        if !component_ok(component) {
            return Err(PathError::Component);
        }
        if is_reserved(component) {
            return Err(PathError::Reserved);
        }
    }
    let first = components.first().copied().unwrap_or_default();
    if !kind.top_level().contains(&first) && !kind.forward().contains(&first) {
        return Err(PathError::TopLevel);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_grammar() {
        assert!(Serial::new(20_261_208_120_000).is_some());
        for bad in [
            2_026_120_812_000,   // 13 digits
            202_612_081_200_000, // 15 digits
            20_261_308_120_000,  // month 13
            20_260_230_120_000,  // 30 February
            20_261_208_240_000,  // hour 24
            20_261_208_120_060,  // second 60
        ] {
            assert!(Serial::new(bad).is_none(), "{bad}");
        }
        let serial = Serial::new(20_261_208_120_000).unwrap();
        assert_eq!(Serial::of_time(serial.time().unwrap()), Some(serial));
        assert_eq!(Serial::parse_dir_name("20261208120000"), Some(serial));
        assert_eq!(Serial::parse_dir_name("+0261208120000"), None);
    }

    #[test]
    fn time_grammar() {
        assert!(parse_time("2026-12-08T12:00:00Z").is_some());
        for bad in [
            "2026-12-08T12:00:00",
            "2026-12-08 12:00:00Z",
            "2026-12-08T12:00:00.0Z",
            "2026-12-08T12:00:00+00:00",
            "2026-02-30T12:00:00Z",
            "2026-12-08T12:00:60Z",
            "2026-12-8T12:00:00Z ",
        ] {
            assert!(parse_time(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn semver_grammar() {
        assert_eq!(
            Semver::parse("0.6.10"),
            Some(Semver {
                major: 0,
                minor: 6,
                patch: 10
            })
        );
        for bad in [
            "0.6",
            "0.6.1.2",
            "01.2.3",
            "1.2.3-rc1",
            "1.2.3+b",
            "1.2.x",
            "1234567890.0.0",
            "",
        ] {
            assert!(Semver::parse(bad).is_none(), "{bad}");
        }
        assert!(Semver::parse("0.10.0") > Semver::parse("0.9.9"));
    }

    #[test]
    fn hex_tag_commit_repository() {
        let h = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        assert_eq!(parse_hex32(h).map(|b| hex(&b)), Some(h.to_string()));
        assert!(parse_hex32(&h.to_uppercase()).is_none());
        assert!(is_tag("r20261208120312"));
        assert!(!is_tag("v20261208120312"));
        assert!(!is_tag("r2026120812031"));
        assert!(is_commit(&"a".repeat(40)));
        assert!(!is_commit(&"A".repeat(40)));
        assert!(is_repository("openprx/prx-sd-signatures"));
        assert!(is_repository("local/prx-sd-trust-data"));
        assert!(!is_repository("openprx/prx sd"));
        assert!(!is_repository("a/b/c"));
        assert!(is_count_key("yara_rules"));
        assert!(!is_count_key("Yara"));
    }

    #[test]
    fn path_rules() {
        let k = SetKind::Signatures;
        assert_eq!(check_path(k, "yara/elastic/rule_1.yar"), Ok(()));
        assert_eq!(check_path(k, "clamav/main.hdb"), Ok(()));
        assert_eq!(check_path(k, "yara"), Err(PathError::Shape));
        assert_eq!(check_path(k, "/yara/x.yar"), Err(PathError::Component));
        assert_eq!(check_path(k, "yara/../x.yar"), Err(PathError::Component));
        assert_eq!(check_path(k, "yara/.hidden"), Err(PathError::Component));
        assert_eq!(check_path(k, "yara/x."), Err(PathError::Component));
        assert_eq!(check_path(k, "yara/a\\b"), Err(PathError::Component));
        assert_eq!(check_path(k, "yara/a\0b"), Err(PathError::Component));
        assert_eq!(check_path(k, "yara/a b"), Err(PathError::Component));
        assert_eq!(check_path(k, "yara/a:b"), Err(PathError::Component));
        assert_eq!(check_path(k, "yara//x"), Err(PathError::Component));
        assert_eq!(check_path(k, "yara/Con.txt"), Err(PathError::Reserved));
        assert_eq!(check_path(k, "yara/lpt9"), Err(PathError::Reserved));
        assert_eq!(check_path(k, "yara/com10"), Ok(()));
        assert_eq!(check_path(k, "allowlist/x"), Err(PathError::TopLevel));
        assert_eq!(check_path(SetKind::TrustData, "allowlist/x.json"), Ok(()));
        let deep = format!("yara/{}", vec!["d"; 16].join("/"));
        assert_eq!(check_path(k, &deep), Err(PathError::Shape));
        let long = format!("yara/{}", "a".repeat(129));
        assert_eq!(check_path(k, &long), Err(PathError::Component));
    }
}
