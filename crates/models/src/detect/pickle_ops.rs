//! Shape of every pickle opcode, protocols 0 to 5.
//!
//! The facts are those of the `CPython` pickle protocol (`Lib/pickletools.py`), for recognising a
//! pickle from a few bytes without interpreting it.
//!
//! Identification and the excluded-region head check (design 6.2.1 item 1)
//! need only to know whether a byte sequence decodes as valid opcodes with
//! in-bounds arguments. Interpretation (stack, memo, globals, calls) is the
//! pickle VM of MF2, which takes this table over as its opcode decoder so
//! that the crate keeps one table.

/// How an opcode's argument is laid out after the opcode byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arg {
    None,
    /// A fixed number of bytes.
    Fixed(usize),
    /// A one-byte length, then that many bytes.
    Len1,
    /// A four-byte little-endian unsigned length, then that many bytes.
    Len4,
    /// A four-byte little-endian signed length (negative is invalid), then that many bytes.
    Len4Signed,
    /// An eight-byte little-endian length, then that many bytes.
    Len8,
    /// Text up to and including a newline.
    Line,
    /// Two newline-terminated lines (`GLOBAL`, `INST`).
    TwoLines,
}

/// Argument layout and protocol of `op`, or `None` for a byte that is no opcode.
///
/// The pickle VM (`crate::pickle::vm::opcode`) decodes with this table too.
pub(crate) const fn shape(op: u8) -> Option<(Arg, u8)> {
    Some(match op {
        // Protocol 0.
        b'(' | b'.' | b'0' | b'1' | b'2' | b'N' | b'R' | b'a' | b'b' | b'd' | b'l' | b'o' | b's' | b't' => {
            (Arg::None, 0)
        }
        b'F' | b'I' | b'L' | b'P' | b'S' | b'V' | b'g' | b'p' => (Arg::Line, 0),
        b'c' | b'i' => (Arg::TwoLines, 0),
        // Protocol 1.
        b'Q' | b'}' | b'e' | b']' | b'u' | b')' => (Arg::None, 1),
        b'G' => (Arg::Fixed(8), 1),
        b'J' | b'j' | b'r' => (Arg::Fixed(4), 1),
        b'K' | b'h' | b'q' => (Arg::Fixed(1), 1),
        b'M' => (Arg::Fixed(2), 1),
        b'T' => (Arg::Len4Signed, 1),
        b'U' => (Arg::Len1, 1),
        b'X' => (Arg::Len4, 1),
        // Protocol 2.
        0x80 | 0x82 => (Arg::Fixed(1), 2),
        0x83 => (Arg::Fixed(2), 2),
        0x84 => (Arg::Fixed(4), 2),
        0x81 | 0x85 | 0x86 | 0x87 | 0x88 | 0x89 => (Arg::None, 2),
        0x8a => (Arg::Len1, 2),
        0x8b => (Arg::Len4Signed, 2),
        // Protocol 3.
        b'B' => (Arg::Len4, 3),
        b'C' => (Arg::Len1, 3),
        // Protocol 4.
        0x8c => (Arg::Len1, 4),
        0x8d | 0x8e => (Arg::Len8, 4),
        0x8f..=0x94 => (Arg::None, 4),
        0x95 => (Arg::Fixed(8), 4),
        // Protocol 5.
        0x96 => (Arg::Len8, 5),
        0x97 | 0x98 => (Arg::None, 5),
        _ => return None,
    })
}

/// Bytes taken by `op`'s argument at the start of `rest`, or `None` when the
/// argument runs past `rest` or is invalid.
fn arg_len(arg: Arg, rest: &[u8]) -> Option<usize> {
    let prefixed = |width: usize, len: u64| -> Option<usize> {
        let len = usize::try_from(len).ok()?;
        let total = width.checked_add(len)?;
        (total <= rest.len()).then_some(total)
    };
    match arg {
        Arg::None => Some(0),
        Arg::Fixed(n) => (n <= rest.len()).then_some(n),
        Arg::Len1 => prefixed(1, u64::from(*rest.first()?)),
        Arg::Len4 => prefixed(4, u64::from(u32::from_le_bytes(*rest.first_chunk::<4>()?))),
        Arg::Len4Signed => {
            let n = i32::from_le_bytes(*rest.first_chunk::<4>()?);
            prefixed(4, u64::try_from(n).ok()?)
        }
        Arg::Len8 => prefixed(8, u64::from_le_bytes(*rest.first_chunk::<8>()?)),
        Arg::Line => rest.iter().position(|&b| b == b'\n').map(|p| p.saturating_add(1)),
        Arg::TwoLines => {
            let first = rest.iter().position(|&b| b == b'\n')?.saturating_add(1);
            let second = rest.get(first..)?.iter().position(|&b| b == b'\n')?.saturating_add(1);
            first.checked_add(second)
        }
    }
}

/// Declared size of a length-prefixed argument (prefix plus data) at the
/// start of `rest`, whether or not the data fits in `rest`; `None` for other
/// layouts, a prefix that is itself cut off, or a negative signed length.
fn declared_prefixed_len(arg: Arg, rest: &[u8]) -> Option<u64> {
    let (width, len) = match arg {
        Arg::Len1 => (1u64, u64::from(*rest.first()?)),
        Arg::Len4 => (4, u64::from(u32::from_le_bytes(*rest.first_chunk::<4>()?))),
        Arg::Len4Signed => (4, u64::try_from(i32::from_le_bytes(*rest.first_chunk::<4>()?)).ok()?),
        Arg::Len8 => (8, u64::from_le_bytes(*rest.first_chunk::<8>()?)),
        Arg::None | Arg::Fixed(_) | Arg::Line | Arg::TwoLines => return None,
    };
    width.checked_add(len)
}

/// Why a decoding run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunEnd {
    /// At `STOP`.
    Stop,
    /// At a byte that is no opcode.
    Invalid,
    /// At an opcode whose argument runs past the window or is invalid.
    Truncated,
    /// At the end of the window, on an opcode boundary.
    Exhausted,
}

/// Result of decoding a window of bytes as pickle opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpcodeRun {
    /// Opcodes decoded with in-bounds arguments.
    pub count: usize,
    /// Bytes taken by those opcodes, `STOP` included; for a `Truncated` run,
    /// the offset of the opcode whose argument did not fit.
    pub consumed: usize,
    pub end: RunEnd,
    /// Highest protocol of any decoded opcode.
    pub max_protocol: u8,
}

/// Decodes `window` from its start until `STOP`, an invalid byte, or an
/// argument that runs past the window.
pub fn decode_run(window: &[u8]) -> OpcodeRun {
    let mut count = 0usize;
    let mut consumed = 0usize;
    let mut max_protocol = 0u8;
    let mut rest = window;
    let end = loop {
        let Some((&op, after)) = rest.split_first() else {
            break RunEnd::Exhausted;
        };
        let Some((arg, protocol)) = shape(op) else {
            break RunEnd::Invalid;
        };
        let Some(n) = arg_len(arg, after) else {
            break RunEnd::Truncated;
        };
        count = count.saturating_add(1);
        max_protocol = max_protocol.max(protocol);
        // STOP is counted, so its byte is consumed too.
        consumed = consumed.saturating_add(1).saturating_add(n);
        if op == b'.' {
            break RunEnd::Stop;
        }
        rest = after.get(n..).unwrap_or_default();
    };
    OpcodeRun {
        count,
        consumed,
        end,
        max_protocol,
    }
}

/// Whether `window` starts with a pickle head.
///
/// A head is `80 02`..`80 05` followed by at least `min_ops` valid opcodes with in-bounds
/// arguments inside `window` (design 6.2.1 item 1 uses 3 within 64 bytes: a
/// bare `80 0n` occurs in float data about once in 16,000 extents).
pub fn is_framed_pickle_head(window: &[u8], min_ops: usize) -> bool {
    match window {
        [0x80, 2..=5, rest @ ..] => decode_run(rest).count >= min_ops,
        _ => false,
    }
}

/// Where a long first argument of a pickle head ends.
///
/// Applies to `80 02`..`80 05` whose decoding stops at a length-prefixed argument that
/// runs past `window` (for example `SHORT_BINUNICODE` of 255 bytes as the
/// first opcode, audit F-8): the offset from the window start at which that
/// argument would end. Every opcode before it must be valid. The caller
/// counts it as a pickle head when the end lies inside the extent.
pub fn framed_long_argument_end(window: &[u8]) -> Option<u64> {
    let [0x80, 2..=5, rest @ ..] = window else {
        return None;
    };
    let run = decode_run(rest);
    if run.end != RunEnd::Truncated {
        return None;
    }
    let (&op, after) = rest.get(run.consumed..)?.split_first()?;
    let (arg, _) = shape(op)?;
    let declared = declared_prefixed_len(arg, after)?;
    // PROTO (2 bytes), the decoded opcodes, the opcode byte, its argument.
    u64::try_from(run.consumed).ok()?.checked_add(3)?.checked_add(declared)
}

/// A protocol 0 or 1 pickle: the window decodes with only protocol 0/1
/// opcodes, at least `min_ops` of them, up to `STOP` or to the window's end
/// (never ending on a byte that is no opcode).
pub fn is_unframed_pickle_head(window: &[u8], min_ops: usize) -> bool {
    let run = decode_run(window);
    run.count >= min_ops && run.max_protocol <= 1 && run.end != RunEnd::Invalid
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_has_at_most_one_shape_and_protocols_are_bounded() {
        let mut opcodes = 0;
        for b in 0..=u8::MAX {
            if let Some((_, p)) = shape(b) {
                assert!(p <= 5);
                opcodes += 1;
            }
        }
        // pickletools lists 68 opcodes for protocols 0 to 5.
        assert_eq!(opcodes, 68);
    }

    #[test]
    fn decodes_a_protocol_2_dict_pickle() {
        // PROTO 2, EMPTY_DICT, BINPUT 0, STOP.
        let p = [0x80, 0x02, b'}', b'q', 0x00, b'.'];
        assert!(is_framed_pickle_head(&p, 3));
        let run = decode_run(&p);
        assert_eq!(run.count, 4);
        assert_eq!(run.consumed, p.len());
        assert_eq!(run.end, RunEnd::Stop);
        assert_eq!(run.max_protocol, 2);
    }

    #[test]
    fn bare_proto_bytes_are_not_a_pickle_head() {
        // `80 02` followed by float-like bytes: 0xFF is no opcode.
        assert!(!is_framed_pickle_head(&[0x80, 0x02, 0xFF, 0x3F, 0x00, 0x00], 3));
        // Only two valid opcodes, then garbage.
        assert!(!is_framed_pickle_head(&[0x80, 0x03, b'N', b'N', 0xFF], 3));
        // Argument running past the window does not count.
        assert!(!is_framed_pickle_head(
            &[0x80, 0x04, b'N', b'N', b'X', 0xFF, 0xFF, 0xFF, 0x7F],
            3
        ));
        assert!(!is_framed_pickle_head(&[0x80, 0x06, b'N', b'N', b'N'], 3));
    }

    #[test]
    fn long_first_argument_reports_its_declared_end() {
        // PROTO 4, SHORT_BINUNICODE of 255 bytes: cut off by a 64-byte window.
        let mut p = vec![0x80, 0x04, 0x8c, 0xFF];
        p.resize(64, b'a');
        assert!(!is_framed_pickle_head(&p, 3));
        assert_eq!(framed_long_argument_end(&p), Some(2 + 1 + 1 + 255));
        // PROTO 4, FRAME, BINUNICODE of 4096 bytes.
        let mut p = vec![0x80, 0x04, 0x95];
        p.extend_from_slice(&4200u64.to_le_bytes());
        p.push(b'X');
        p.extend_from_slice(&4096u32.to_le_bytes());
        p.resize(64, b'a');
        assert_eq!(framed_long_argument_end(&p), Some(2 + 9 + 1 + 4 + 4096));
        // Not for a line argument, an invalid byte, a complete run, a cut-off
        // length prefix, a negative signed length, or a bare protocol marker.
        let mut line = vec![0x80, 0x02, b'c'];
        line.resize(64, b'a');
        assert_eq!(framed_long_argument_end(&line), None);
        assert_eq!(framed_long_argument_end(&[0x80, 0x02, 0xFF, 0x00]), None);
        assert_eq!(framed_long_argument_end(&[0x80, 0x02, b'}', b'.']), None);
        assert_eq!(framed_long_argument_end(&[0x80, 0x04, 0x8d, 1, 2]), None);
        assert_eq!(
            framed_long_argument_end(&[0x80, 0x02, 0x8b, 0xFF, 0xFF, 0xFF, 0xFF]),
            None
        );
        assert_eq!(framed_long_argument_end(&[0x80, 0x02]), None);
    }

    #[test]
    fn signed_lengths_refuse_negative() {
        assert_eq!(arg_len(Arg::Len4Signed, &[0xFF, 0xFF, 0xFF, 0xFF, 0]), None);
        assert_eq!(arg_len(Arg::Len4Signed, &[1, 0, 0, 0, b'x']), Some(5));
        assert_eq!(arg_len(Arg::Len8, &[0xFF; 9]), None);
        assert_eq!(arg_len(Arg::TwoLines, b"os\nsystem\nrest"), Some(10));
        assert_eq!(arg_len(Arg::TwoLines, b"os\nsystem"), None);
    }

    #[test]
    fn protocol_0_pickle_is_recognised_without_proto() {
        // (lp0\nI1\na. : MARK, LIST, PUT 0, INT 1, APPEND, STOP.
        let p = b"(lp0\nI1\na.";
        assert!(is_unframed_pickle_head(p, 3));
        assert!(!is_unframed_pickle_head(b"Hello, world\n", 3));
        // A protocol 2 opcode excludes the protocol 0/1 reading.
        assert!(!is_unframed_pickle_head(&[b'(', b'l', 0x88, b'a', b'.'], 3));
    }
}
