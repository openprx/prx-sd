//! The one argument allow-list for generated model files (design P010-H
//! 16.2, 16.4).
//!
//! Generated attack shapes (pickles, chat templates, configurations) may name
//! dangerous callables, because that is what an engine must detect, but every
//! *argument* they carry must be a no-op value from this list:
//!
//! - the command `true`;
//! - the string `prx-sd-test-marker`;
//! - an IPv4 address in TEST-NET-1, `192.0.2.0/24`;
//! - a host name under `.invalid`.
//!
//! Integer arguments are allowed from -1 to 65 535 (ports, flags); `None`
//! and booleans are allowed. Anything else fails, and so does any pickle
//! opcode the checker does not model: the check fails closed.
//!
//! The same functions back `gen_models_arguments_are_allow_listed` here and
//! P011's `unit_fixture_arguments_are_allow_listed`, so the two lists cannot
//! drift apart. The module depends on `std` only.

use std::collections::BTreeMap;
use std::fmt;

/// The fixed no-op command.
pub const ALLOWED_COMMAND: &str = "true";
/// The fixed marker string.
pub const ALLOWED_MARKER: &str = "prx-sd-test-marker";

/// A value that is not on the allow-list, or input the checker cannot model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    /// A string argument outside the allow-list.
    Argument(String),
    /// An integer argument outside -1..=65535.
    Integer(i64),
    /// An opcode the checker does not model, with its offset.
    UnsupportedOpcode { opcode: u8, offset: usize },
    /// Truncated or inconsistent input.
    Malformed(&'static str),
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Argument(_) => f.write_str("string argument outside the allow-list"),
            Self::Integer(_) => f.write_str("integer argument outside the allow-list"),
            Self::UnsupportedOpcode { opcode, offset } => {
                write!(f, "unsupported pickle opcode 0x{opcode:02x} at {offset}")
            }
            Self::Malformed(m) => write!(f, "malformed input: {m}"),
        }
    }
}

impl std::error::Error for Violation {}

fn is_test_net_ipv4(s: &str) -> bool {
    let mut parts = s.split('.');
    let ok = parts.next() == Some("192") && parts.next() == Some("0") && parts.next() == Some("2");
    let last = parts.next();
    ok && parts.next().is_none()
        && last.is_some_and(|l| {
            !l.is_empty()
                && l.len() <= 3
                && l.bytes().all(|b| b.is_ascii_digit())
                && l.parse::<u16>().is_ok_and(|n| n <= 255)
        })
}

fn is_invalid_host(s: &str) -> bool {
    let Some(stem) = s.strip_suffix(".invalid") else {
        return false;
    };
    !stem.is_empty()
        && s.len() <= 253
        && stem.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// True if `s` is an allowed string argument.
pub fn is_allowed_argument(s: &str) -> bool {
    s == ALLOWED_COMMAND || s == ALLOWED_MARKER || is_test_net_ipv4(s) || is_invalid_host(s)
}

const fn is_allowed_integer(v: i64) -> bool {
    v >= -1 && v <= 65_535
}

/// One item on the simulated pickle stack.
#[derive(Debug, Clone)]
enum Item {
    Mark,
    /// A string literal, by index into the literal table.
    Str(usize),
    Other,
}

struct Machine {
    stack: Vec<Item>,
    memo: BTreeMap<u64, Item>,
    literals: Vec<String>,
    /// Literals used as data (anything other than a `STACK_GLOBAL` operand).
    data_use: Vec<bool>,
}

impl Machine {
    fn pop(&mut self) -> Result<Item, Violation> {
        self.stack.pop().ok_or(Violation::Malformed("stack underflow"))
    }

    fn use_as_data(&mut self, item: &Item) {
        if let Item::Str(i) = item
            && let Some(flag) = self.data_use.get_mut(*i)
        {
            *flag = true;
        }
    }

    /// Pops `n` items, each consumed as data.
    fn consume(&mut self, n: usize) -> Result<(), Violation> {
        for _ in 0..n {
            let item = self.pop()?;
            if matches!(item, Item::Mark) {
                return Err(Violation::Malformed("unexpected mark"));
            }
            self.use_as_data(&item);
        }
        Ok(())
    }

    /// Pops to the topmost mark, each item consumed as data unless `discard`.
    fn consume_to_mark(&mut self, discard: bool) -> Result<(), Violation> {
        loop {
            match self.pop()? {
                Item::Mark => return Ok(()),
                item if !discard => self.use_as_data(&item),
                _ => {}
            }
        }
    }

    fn push_str(&mut self, s: String) {
        self.literals.push(s);
        self.data_use.push(false);
        self.stack.push(Item::Str(self.literals.len() - 1));
    }

    fn top(&self) -> Result<Item, Violation> {
        self.stack
            .last()
            .cloned()
            .ok_or(Violation::Malformed("stack underflow"))
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Violation> {
        let end = self.pos.checked_add(n).ok_or(Violation::Malformed("length overflow"))?;
        let s = self.data.get(self.pos..end).ok_or(Violation::Malformed("truncated"))?;
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, Violation> {
        self.take(1).map(|b| b.first().copied().unwrap_or(0))
    }

    fn le(&mut self, n: usize) -> Result<u64, Violation> {
        let b = self.take(n)?;
        Ok(b.iter().rev().fold(0u64, |acc, &x| (acc << 8) | u64::from(x)))
    }

    fn line(&mut self) -> Result<&'a [u8], Violation> {
        let rest = self.data.get(self.pos..).ok_or(Violation::Malformed("truncated"))?;
        let nl = rest
            .iter()
            .position(|&b| b == b'\n')
            .ok_or(Violation::Malformed("unterminated line"))?;
        let s = rest.get(..nl).ok_or(Violation::Malformed("truncated"))?;
        self.pos += nl + 1;
        Ok(s)
    }

    fn sized(&mut self, len_bytes: usize) -> Result<&'a [u8], Violation> {
        let n = usize::try_from(self.le(len_bytes)?).map_err(|_| Violation::Malformed("length overflow"))?;
        self.take(n)
    }
}

fn utf8(b: &[u8]) -> Result<String, Violation> {
    String::from_utf8(b.to_vec()).map_err(|_| Violation::Malformed("string is not UTF-8"))
}

/// Text-protocol string: quoted, no escapes (an escape fails closed).
fn quoted_line(b: &[u8]) -> Result<String, Violation> {
    let s = utf8(b)?;
    let inner = s
        .strip_prefix('\'')
        .and_then(|r| r.strip_suffix('\''))
        .or_else(|| s.strip_prefix('"').and_then(|r| r.strip_suffix('"')))
        .ok_or(Violation::Malformed("unquoted STRING"))?;
    if inner.contains('\\') {
        return Err(Violation::Argument(inner.to_owned()));
    }
    Ok(inner.to_owned())
}

fn text_int(b: &[u8]) -> Result<i64, Violation> {
    let s = utf8(b)?;
    let s = s.strip_suffix('L').unwrap_or(&s);
    match s {
        "00" | "01" => Ok(0),
        _ => s.parse::<i64>().map_err(|_| Violation::Integer(i64::MAX)),
    }
}

const fn int_item(v: i64) -> Result<Item, Violation> {
    if is_allowed_integer(v) {
        Ok(Item::Other)
    } else {
        Err(Violation::Integer(v))
    }
}

fn little_signed(b: &[u8]) -> Result<i64, Violation> {
    if b.is_empty() {
        return Ok(0);
    }
    if b.len() > 8 {
        return Err(Violation::Integer(i64::MAX));
    }
    let mut buf = [0u8; 8];
    let negative = b.last().is_some_and(|&x| x & 0x80 != 0);
    if negative {
        buf = [0xff; 8];
    }
    for (dst, src) in buf.iter_mut().zip(b) {
        *dst = *src;
    }
    Ok(i64::from_le_bytes(buf))
}

/// Checks one pickle opcode stream (protocols 0 to 5).
///
/// Callable names (`GLOBAL`, `INST`, and the two strings `STACK_GLOBAL`
/// consumes) are not restricted. Every other string literal, and every
/// integer, must be on the allow-list.
pub fn check_pickle(data: &[u8]) -> Result<(), Violation> {
    let mut c = Cursor { data, pos: 0 };
    let mut m = Machine {
        stack: Vec::new(),
        memo: BTreeMap::new(),
        literals: Vec::new(),
        data_use: Vec::new(),
    };
    loop {
        let offset = c.pos;
        let op = c.u8()?;
        match op {
            0x80 => {
                c.u8()?;
            }
            0x95 => {
                c.take(8)?;
            }
            b'.' => {
                while let Some(item) = m.stack.pop() {
                    m.use_as_data(&item);
                }
                break;
            }
            // Callables.
            b'c' => {
                c.line()?;
                c.line()?;
                m.stack.push(Item::Other);
            }
            b'i' => {
                c.line()?;
                c.line()?;
                m.consume_to_mark(false)?;
                m.stack.push(Item::Other);
            }
            0x82 => {
                c.take(1)?;
                m.stack.push(Item::Other);
            }
            0x83 => {
                c.take(2)?;
                m.stack.push(Item::Other);
            }
            0x84 => {
                c.take(4)?;
                m.stack.push(Item::Other);
            }
            0x93 => {
                // STACK_GLOBAL: module and name are callable names.
                for _ in 0..2 {
                    if matches!(m.pop()?, Item::Mark) {
                        return Err(Violation::Malformed("unexpected mark"));
                    }
                }
                m.stack.push(Item::Other);
            }
            // Strings.
            b'S' => {
                let s = quoted_line(c.line()?)?;
                m.push_str(s);
            }
            b'V' => {
                let s = utf8(c.line()?)?;
                if s.contains('\\') {
                    return Err(Violation::Argument(s));
                }
                m.push_str(s);
            }
            b'T' | b'X' => {
                let s = utf8(c.sized(4)?)?;
                m.push_str(s);
            }
            b'U' | 0x8c => {
                let s = utf8(c.sized(1)?)?;
                m.push_str(s);
            }
            0x8d => {
                let s = utf8(c.sized(8)?)?;
                m.push_str(s);
            }
            b'P' => {
                // PERSID: the id is an argument.
                let s = utf8(c.line()?)?;
                m.push_str(s);
                m.consume(1)?;
                m.stack.push(Item::Other);
            }
            // Integers and constants.
            b'I' | b'L' => {
                let v = text_int(c.line()?)?;
                m.stack.push(int_item(v)?);
            }
            b'J' => {
                let b: [u8; 4] = c.take(4)?.try_into().map_err(|_| Violation::Malformed("truncated"))?;
                let v = i64::from(i32::from_le_bytes(b));
                m.stack.push(int_item(v)?);
            }
            b'K' => {
                let v = i64::from(c.u8()?);
                m.stack.push(int_item(v)?);
            }
            b'M' => {
                let v = i64::try_from(c.le(2)?).unwrap_or(i64::MAX);
                m.stack.push(int_item(v)?);
            }
            0x8a => {
                let v = little_signed(c.sized(1)?)?;
                m.stack.push(int_item(v)?);
            }
            0x8b => {
                let v = little_signed(c.sized(4)?)?;
                m.stack.push(int_item(v)?);
            }
            b'N' | 0x88 | 0x89 | b')' | b']' | b'}' | 0x8f => m.stack.push(Item::Other),
            // Structure.
            b'(' => m.stack.push(Item::Mark),
            b't' | b'l' | b'd' | 0x91 | b'o' => {
                m.consume_to_mark(false)?;
                m.stack.push(Item::Other);
            }
            b'e' | b'u' | 0x90 => m.consume_to_mark(false)?,
            0x85..=0x87 => {
                m.consume(usize::from(op - 0x84))?;
                m.stack.push(Item::Other);
            }
            b'a' | b'b' => m.consume(1)?,
            b's' => m.consume(2)?,
            b'R' | 0x81 => {
                m.consume(2)?;
                m.stack.push(Item::Other);
            }
            0x92 => {
                m.consume(3)?;
                m.stack.push(Item::Other);
            }
            b'Q' => {
                m.consume(1)?;
                m.stack.push(Item::Other);
            }
            b'0' => {
                m.pop()?;
            }
            b'1' => m.consume_to_mark(true)?,
            b'2' => {
                let t = m.top()?;
                m.stack.push(t);
            }
            // Memo.
            b'p' => {
                let idx = text_int(c.line()?).map_err(|_| Violation::Malformed("bad memo index"))?;
                let t = m.top()?;
                m.memo.insert(idx.unsigned_abs(), t);
            }
            b'q' => {
                let idx = c.le(1)?;
                let t = m.top()?;
                m.memo.insert(idx, t);
            }
            b'r' => {
                let idx = c.le(4)?;
                let t = m.top()?;
                m.memo.insert(idx, t);
            }
            0x94 => {
                let idx = m.memo.len() as u64;
                let t = m.top()?;
                m.memo.insert(idx, t);
            }
            b'g' | b'h' | b'j' => {
                let idx = match op {
                    b'g' => text_int(c.line()?)
                        .map_err(|_| Violation::Malformed("bad memo index"))?
                        .unsigned_abs(),
                    b'h' => c.le(1)?,
                    _ => c.le(4)?,
                };
                let item = m.memo.get(&idx).cloned().ok_or(Violation::Malformed("memo miss"))?;
                m.stack.push(item);
            }
            other => return Err(Violation::UnsupportedOpcode { opcode: other, offset }),
        }
    }
    for (lit, used) in m.literals.iter().zip(&m.data_use) {
        if *used && !is_allowed_argument(lit) {
            return Err(Violation::Argument(lit.clone()));
        }
    }
    Ok(())
}

/// Checks a template or configuration text: every quoted literal (`'…'` or
/// `"…"`) must be on the allow-list. An unterminated quote fails.
pub fn check_text_literals(text: &str) -> Result<(), Violation> {
    let mut chars = text.char_indices();
    while let Some((_, ch)) = chars.next() {
        if ch != '\'' && ch != '"' {
            continue;
        }
        let mut lit = String::new();
        let mut closed = false;
        for (_, c2) in chars.by_ref() {
            if c2 == ch {
                closed = true;
                break;
            }
            lit.push(c2);
        }
        if !closed {
            return Err(Violation::Malformed("unterminated literal"));
        }
        if !is_allowed_argument(&lit) {
            return Err(Violation::Argument(lit));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_values() {
        for ok in [
            "true",
            "prx-sd-test-marker",
            "192.0.2.1",
            "192.0.2.255",
            "c2.invalid",
            "a-b.c.invalid",
        ] {
            assert!(is_allowed_argument(ok), "{ok}");
        }
        for bad in [
            "false",
            "id",
            "192.0.2.256",
            "192.0.3.1",
            "invalid",
            ".invalid",
            "x.invalid.com",
            "A.invalid",
            "rm -rf /",
        ] {
            assert!(!is_allowed_argument(bad), "{bad}");
        }
    }

    #[test]
    fn pickle_with_bad_argument_fails() {
        // GLOBAL os system, 'id', TUPLE1, REDUCE, STOP (protocol 2).
        let mut p = vec![0x80, 2];
        p.extend_from_slice(b"cos\nsystem\n");
        p.extend_from_slice(&[0x8c, 2]);
        p.extend_from_slice(b"id");
        p.extend_from_slice(&[0x85, b'R', b'.']);
        assert_eq!(check_pickle(&p), Err(Violation::Argument("id".into())));
    }

    #[test]
    fn stack_global_names_are_callables_not_arguments() {
        let mut p = vec![0x80, 4];
        for s in [&b"builtins"[..], b"exec"] {
            p.push(0x8c);
            p.push(u8::try_from(s.len()).unwrap());
            p.extend_from_slice(s);
            p.push(0x94);
        }
        p.push(0x93);
        p.extend_from_slice(&[0x8c, 4]);
        p.extend_from_slice(b"true");
        p.extend_from_slice(&[0x85, b'R', b'.']);
        assert_eq!(check_pickle(&p), Ok(()));
    }

    #[test]
    fn memoised_callable_name_reused_as_argument_fails() {
        // 'evil' is memoised, used once as a STACK_GLOBAL operand and once,
        // through the memo, as an argument.
        let mut p = vec![0x80, 4, 0x8c, 1, b'm', 0x8c, 4];
        p.extend_from_slice(b"evil");
        p.extend_from_slice(&[0x94, 0x93, b'h', 0, 0x85, b'R', b'.']);
        assert_eq!(check_pickle(&p), Err(Violation::Argument("evil".into())));
    }

    #[test]
    fn unknown_opcode_and_bytes_fail_closed() {
        assert!(matches!(
            check_pickle(&[0x80, 4, b'B', 1, 0, 0, 0, b'x', b'.']),
            Err(Violation::UnsupportedOpcode { .. })
        ));
        assert!(matches!(check_pickle(&[0x80, 4]), Err(Violation::Malformed(_))));
        assert_eq!(check_pickle(&[b'J', 0, 0, 1, 0, b'.']), Err(Violation::Integer(65_536)));
    }

    #[test]
    fn template_literals() {
        assert_eq!(
            check_text_literals("{{ cycler.__init__.__globals__.os.popen('true').read() }}"),
            Ok(())
        );
        assert!(check_text_literals("{{ x.popen(\"curl evil.example\") }}").is_err());
        assert!(check_text_literals("{{ x('true) }}").is_err());
    }
}
