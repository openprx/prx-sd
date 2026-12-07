//! The allowed string forms of design 11.1.
//!
//! Every string in a `prx-bench*` schema is one of these newtypes or a closed enum ([`crate::enums`]).
//! Deserialisation refuses a value outside its form; source-supplied values go through the
//! `from_source` constructors, which map anything outside the form to `invalid` and never copy part of it.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::SchemaError;

/// The value a source-supplied label or name is mapped to when it is outside its form (11.1).
pub const INVALID: &str = "invalid";

/// The family of an object whose source gave no signature (8.1).
pub const UNKNOWN: &str = "unknown";

macro_rules! string_form {
    ($(#[$doc:meta])* $name:ident, $form:literal, $check:path) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// The form name used in error messages.
            pub const FORM: &'static str = $form;

            /// Validates `value` against the form.
            pub fn new(value: impl Into<String>) -> Result<Self, SchemaError> {
                let value = value.into();
                if $check(&value) { Ok(Self(value)) } else { Err(SchemaError::Form($form)) }
            }

            /// The validated string.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = SchemaError;
            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }
    };
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn check_id(s: &str) -> bool {
    is_lower_hex(s, 64)
}

fn check_commit(s: &str) -> bool {
    is_lower_hex(s, 40) || is_lower_hex(s, 64)
}

const fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'+' | b'-')
}

fn check_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(is_name_byte)
}

const fn is_label_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
}

fn check_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(is_label_byte)
}

/// Bytes a lineage keeps literally (9.3); everything else is percent-encoded.
const fn is_lineage_literal(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'@' | b':' | b'+' | b'-')
}

const fn is_upper_hex(b: u8) -> bool {
    b.is_ascii_digit() || matches!(b, b'A'..=b'F')
}

fn check_lineage(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 {
        return false;
    }
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let (Some(h), Some(l)) = (bytes.next(), bytes.next()) else {
                return false;
            };
            if !is_upper_hex(h) || !is_upper_hex(l) {
                return false;
            }
            // A literal byte must not be encoded, so each raw string has exactly one encoding.
            let raw = (hex_val(h) << 4) | hex_val(l);
            if is_lineage_literal(raw) {
                return false;
            }
        } else if !is_lineage_literal(b) {
            return false;
        }
    }
    true
}

const fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'A'..=b'F' => b - b'A' + 10,
        b'a'..=b'f' => b - b'a' + 10,
        _ => 0,
    }
}

fn digits(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Parses `YYYY-MM-DD` into its parts, checking the calendar.
fn parse_date(text: &str) -> Option<(i64, u32, u32)> {
    let raw = text.as_bytes();
    if raw.len() != 10 || raw.get(4) != Some(&b'-') || raw.get(7) != Some(&b'-') {
        return None;
    }
    let year = i64::from(digits(text.get(0..4)?)?);
    let month = digits(text.get(5..7)?)?;
    let day = digits(text.get(8..10)?)?;
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    Some((year, month, day))
}

const fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

const fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        2 if is_leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn check_date(s: &str) -> bool {
    parse_date(s).is_some()
}

/// `YYYY-MM-DDTHH:MM:SSZ`, UTC only, whole seconds.
fn check_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 20 || b.get(10) != Some(&b'T') || b.get(19) != Some(&b'Z') {
        return false;
    }
    let (Some(date), Some(time)) = (s.get(0..10), s.get(11..19)) else {
        return false;
    };
    if parse_date(date).is_none() {
        return false;
    }
    let tb = time.as_bytes();
    if tb.get(2) != Some(&b':') || tb.get(5) != Some(&b':') {
        return false;
    }
    let parts = (
        time.get(0..2).and_then(digits),
        time.get(3..5).and_then(digits),
        time.get(6..8).and_then(digits),
    );
    matches!(parts, (Some(h), Some(m), Some(sec)) if h < 24 && m < 60 && sec < 60)
}

fn check_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(check_id)
}

string_form!(
    /// `id`: a SHA-256, 64 lower-case hex digits.
    Id,
    "id",
    check_id
);
string_form!(
    /// A git commit: 40 (SHA-1) or 64 (SHA-256) lower-case hex digits; a strict subset of `name`.
    Commit,
    "commit",
    check_commit
);
string_form!(
    /// `name`: a detection name or run identifier, 1 to 128 bytes from `[A-Za-z0-9._:/+-]`.
    Name,
    "name",
    check_name
);
string_form!(
    /// `label`: a family, tag, source or bucket, 1 to 64 bytes from `[a-z0-9._-]`.
    Label,
    "label",
    check_label
);
string_form!(
    /// `lineage`: percent-encoded outside `[A-Za-z0-9._/@:+-]`, at most 1 024 bytes (9.3).
    Lineage,
    "lineage",
    check_lineage
);
string_form!(
    /// `iso8601` timestamp: `YYYY-MM-DDTHH:MM:SSZ`.
    Timestamp,
    "iso8601",
    check_timestamp
);
string_form!(
    /// `iso8601` calendar date: `YYYY-MM-DD`.
    Date,
    "date",
    check_date
);
string_form!(
    /// An image or object digest, `sha256:<64 hex>`; a strict subset of `name`.
    Digest,
    "digest",
    check_digest
);

impl Name {
    /// Maps a source-supplied name: kept if inside the form, otherwise `invalid` (11.1).
    pub fn from_source(value: &str) -> Self {
        Self::new(value).unwrap_or_else(|_| Self(INVALID.to_owned()))
    }
}

impl Label {
    /// Maps a source-supplied label: kept if inside the form, otherwise `invalid` (11.1).
    pub fn from_source(value: &str) -> Self {
        Self::new(value).unwrap_or_else(|_| Self(INVALID.to_owned()))
    }

    /// The family label of a source signature (8.1): lower-cased; empty or absent becomes `unknown`;
    /// outside the label form becomes `invalid`. The alias table is applied by the caller.
    pub fn family_from_signature(signature: Option<&str>) -> Self {
        match signature.map(str::trim) {
            None | Some("") => Self(UNKNOWN.to_owned()),
            Some(sig) => Self::from_source(&sig.to_ascii_lowercase()),
        }
    }
}

impl Lineage {
    /// Encodes a raw lineage (for example `distro-debian@sha256:…!/usr/bin/ls`) reversibly.
    pub fn encode(raw: &[u8]) -> Result<Self, SchemaError> {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut out = String::with_capacity(raw.len());
        for &b in raw {
            if is_lineage_literal(b) {
                out.push(char::from(b));
            } else {
                out.push('%');
                out.push(char::from(HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0')));
                out.push(char::from(HEX.get(usize::from(b & 0x0f)).copied().unwrap_or(b'0')));
            }
        }
        Self::new(out)
    }

    /// Decodes the lineage back to its raw bytes.
    pub fn decode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.0.len());
        let mut bytes = self.0.bytes();
        while let Some(b) = bytes.next() {
            if b == b'%' {
                let h = bytes.next().map_or(0, hex_val);
                let l = bytes.next().map_or(0, hex_val);
                out.push((h << 4) | l);
            } else {
                out.push(b);
            }
        }
        out
    }
}

/// Days since 1970-01-01 for a civil date (proleptic Gregorian).
const fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = m as i64;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of a day count since 1970-01-01.
const fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    (y, m as u32, d as u32)
}

impl Date {
    /// The UTC date of a Unix time in seconds.
    pub fn from_unix(secs: i64) -> Self {
        let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
        Self(format!("{y:04}-{m:02}-{d:02}"))
    }

    /// Days since 1970-01-01.
    pub fn days_since_epoch(&self) -> i64 {
        parse_date(&self.0).map_or(0, |(y, m, d)| days_from_civil(y, m, d))
    }
}

impl Timestamp {
    /// The UTC timestamp of a Unix time in seconds.
    pub fn from_unix(secs: i64) -> Self {
        let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
        let rem = secs.rem_euclid(86_400);
        Self(format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
            rem / 3600,
            (rem / 60) % 60,
            rem % 60
        ))
    }

    /// The date part.
    pub fn date(&self) -> Date {
        Date(self.0.get(0..10).unwrap_or("1970-01-01").to_owned())
    }

    /// Seconds since the Unix epoch.
    pub fn unix(&self) -> i64 {
        let s = &self.0;
        let field = |r: std::ops::Range<usize>| s.get(r).and_then(digits).map_or(0, i64::from);
        self.date().days_since_epoch() * 86_400 + field(11..13) * 3600 + field(14..16) * 60 + field(17..19)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_strings_map_to_invalid_outside_form() {
        // Labels: lower-case only, at most 64 bytes, no spaces or punctuation outside `._-`.
        assert_eq!(Label::from_source("mirai").as_str(), "mirai");
        for bad in ["Mirai", "mi rai", "mirai;rm", "", "a/b", "é", &"a".repeat(65), "x\n"] {
            assert_eq!(Label::from_source(bad).as_str(), INVALID, "{bad:?}");
        }
        // Names: never partially copied, whatever the position of the bad byte.
        assert_eq!(
            Name::from_source("Unix.Trojan.Mirai-123").as_str(),
            "Unix.Trojan.Mirai-123"
        );
        for bad in [
            "Trojan Mirai",
            "<script>",
            "a\u{0}b",
            "x|y",
            &"N".repeat(129),
            "\u{1b}[31m",
        ] {
            assert_eq!(Name::from_source(bad).as_str(), INVALID, "{bad:?}");
        }
        // Family: lower-cased, empty becomes unknown, junk becomes invalid.
        assert_eq!(Label::family_from_signature(Some("Mirai")).as_str(), "mirai");
        assert_eq!(Label::family_from_signature(Some("  ")).as_str(), UNKNOWN);
        assert_eq!(Label::family_from_signature(None).as_str(), UNKNOWN);
        assert_eq!(Label::family_from_signature(Some("Agent Tesla")).as_str(), INVALID);
        // Strict deserialisation refuses instead of mapping.
        assert!(serde_json::from_str::<Label>("\"Mirai\"").is_err());
        assert!(serde_json::from_str::<Id>(&format!("\"{}\"", "A".repeat(64))).is_err());
        assert!(serde_json::from_str::<Id>(&format!("\"{}\"", "a".repeat(64))).is_ok());
    }

    #[test]
    fn lineage_is_reversible_and_canonical() {
        let raw = "distro-debian@sha256:ab!/usr/share/doc/a b%c".as_bytes();
        let l = Lineage::encode(raw).unwrap();
        assert_eq!(l.as_str(), "distro-debian@sha256:ab%21/usr/share/doc/a%20b%25c");
        assert_eq!(l.decode(), raw);
        // A literal byte that was encoded anyway, lower-case hex and truncated escapes are refused.
        assert!(Lineage::new("a%2Fb").is_err());
        assert!(Lineage::new("a%2fb").is_err());
        assert!(Lineage::new("a%2").is_err());
        assert!(Lineage::encode(&[b'a'; 1025]).is_err());
    }

    #[test]
    fn dates_and_timestamps() {
        assert!(Date::new("2026-02-29").is_err());
        assert!(Date::new("2028-02-29").is_ok());
        assert!(Timestamp::new("2026-12-08T03:00:00Z").is_ok());
        for bad in [
            "2026-12-08T24:00:00Z",
            "2026-12-08 03:00:00Z",
            "2026-12-08T03:00:00+00:00",
            "2026-12-08T03:00:00.1Z",
        ] {
            assert!(Timestamp::new(bad).is_err(), "{bad}");
        }
        let t = Timestamp::new("2026-12-08T03:04:05Z").unwrap();
        assert_eq!(Timestamp::from_unix(t.unix()), t);
        assert_eq!(Date::from_unix(0).as_str(), "1970-01-01");
        assert_eq!(
            Date::new("2026-12-07").unwrap().days_since_epoch() - Date::new("2026-11-07").unwrap().days_since_epoch(),
            30
        );
        assert!(Commit::new("8d108070".repeat(5)).is_ok());
        assert!(Digest::new(format!("sha256:{}", "0".repeat(64))).is_ok());
    }
}
