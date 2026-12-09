//! `detection-bench-frame`.
//!
//! The one stdin frame reader of design 15.2 (R3-F4), with the read deadlines of
//! audit R4-F4. Unix only; the harness binaries run in Linux containers and the tests also run on macOS.
//!
//! A frame is one ASCII header line `PRXF1 <type> <length>\n` followed by exactly `<length>` payload bytes.
//! The reader:
//! - reads the header one byte at a time, up to 64 bytes, so it never consumes payload bytes early;
//! - checks the type against the one its caller expects, and the length against that type's cap;
//! - reads exactly `<length>` bytes and never waits for EOF, which may not propagate through remote attach;
//! - fails on any byte that is already waiting after the payload;
//! - fails when the header does not arrive within its deadline, or the payload within its own (R4-F4).
//!
//! Every failure is reported as `frame=bad` and nothing about the payload is printed. The reader works on
//! the raw descriptor through `poll` and `read`, never through a buffered reader, so no payload byte is held
//! in a buffer it does not own.

#![cfg(unix)]

use std::fmt;
use std::os::fd::{AsFd, BorrowedFd};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;

/// The header magic.
pub const MAGIC: &str = "PRXF1";

/// The longest header line accepted, including its newline.
pub const MAX_HEADER: usize = 64;

/// The three payload types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    /// The abuse.ch Auth-Key, for `fetch`.
    Key,
    /// The leak-scan patterns, for `leak-scan`.
    Patterns,
    /// The object hashes, for `sweep`.
    Hashes,
}

impl FrameType {
    /// The type word in the header.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Patterns => "patterns",
            Self::Hashes => "hashes",
        }
    }

    /// The accepted payload length range: `key` 16 to 256 bytes, `patterns` up to 1 MiB, `hashes` up to 64 MiB.
    pub const fn bounds(self) -> (usize, usize) {
        match self {
            Self::Key => (16, 256),
            Self::Patterns => (1, 1 << 20),
            Self::Hashes => (1, 64 << 20),
        }
    }

    fn from_word(word: &str) -> Option<Self> {
        match word {
            "key" => Some(Self::Key),
            "patterns" => Some(Self::Patterns),
            "hashes" => Some(Self::Hashes),
            _ => None,
        }
    }
}

/// The read deadlines (R4-F4).
#[derive(Debug, Clone, Copy)]
pub struct Deadlines {
    /// From the start of the read to the end of the header line.
    pub header: Duration,
    /// From the end of the header to the last payload byte.
    pub payload: Duration,
    /// How long to look for a byte after the payload before the input is closed.
    pub trailing: Duration,
}

impl Default for Deadlines {
    fn default() -> Self {
        Self {
            header: Duration::from_secs(30),
            payload: Duration::from_secs(60),
            trailing: Duration::from_millis(50),
        }
    }
}

/// Why a frame was refused. Display is always `frame=bad`; the variant exists for tests only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// A deadline passed.
    Timeout,
    /// The input ended before the header or the payload was complete.
    Short,
    /// The header line is malformed.
    Header,
    /// The header names another type.
    WrongType,
    /// The length is outside the type's cap.
    Length,
    /// A byte followed the payload.
    Trailing,
    /// A read or poll failed.
    Io,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("frame=bad")
    }
}

impl std::error::Error for FrameError {}

/// A payload held only in memory and cleared on drop. Debug prints its length only.
pub struct Payload(Vec<u8>);

impl Payload {
    /// The payload bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// The payload length.
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// True for an empty payload (never returned by [`read_frame`]).
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Payload({} bytes)", self.0.len())
    }
}

impl Drop for Payload {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(|b| *b = 0);
        std::hint::black_box(&self.0);
    }
}

/// Waits until `fd` is readable or hung up, or `until` passes. Returns false on timeout.
fn wait_readable(fd: BorrowedFd<'_>, until: Instant) -> Result<bool, FrameError> {
    loop {
        let left = until.saturating_duration_since(Instant::now());
        let ts = Timespec::try_from(left).map_err(|_| FrameError::Io)?;
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        match poll(&mut fds, Some(&ts)) {
            Ok(0) => return Ok(false),
            Ok(_) => return Ok(true),
            Err(Errno::INTR) => {
                if Instant::now() >= until {
                    return Ok(false);
                }
            }
            Err(_) => return Err(FrameError::Io),
        }
    }
}

/// Reads into `buf` once the descriptor is readable; returns the byte count (0 at EOF).
fn read_some(fd: BorrowedFd<'_>, buf: &mut [u8], until: Instant) -> Result<usize, FrameError> {
    loop {
        if !wait_readable(fd, until)? {
            return Err(FrameError::Timeout);
        }
        match rustix::io::read(fd, &mut *buf) {
            Ok(n) => return Ok(n),
            Err(Errno::INTR | Errno::AGAIN) => {}
            Err(_) => return Err(FrameError::Io),
        }
    }
}

fn parse_header(line: &[u8], expected: FrameType) -> Result<usize, FrameError> {
    let text = std::str::from_utf8(line).map_err(|_| FrameError::Header)?;
    let mut parts = text.split(' ');
    let (Some(magic), Some(word), Some(len), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(FrameError::Header);
    };
    if magic != MAGIC {
        return Err(FrameError::Header);
    }
    let found = FrameType::from_word(word).ok_or(FrameError::Header)?;
    let valid_digits = !len.is_empty() && len.len() <= 9 && len.bytes().all(|b| b.is_ascii_digit());
    if !valid_digits || (len.len() > 1 && len.starts_with('0')) {
        return Err(FrameError::Header);
    }
    if found != expected {
        return Err(FrameError::WrongType);
    }
    let n: usize = len.parse().map_err(|_| FrameError::Header)?;
    let (min, max) = expected.bounds();
    if n < min || n > max {
        return Err(FrameError::Length);
    }
    Ok(n)
}

/// Reads one frame of type `expected` from `fd` under `deadlines`.
pub fn read_frame(fd: BorrowedFd<'_>, expected: FrameType, deadlines: &Deadlines) -> Result<Payload, FrameError> {
    let header_until = Instant::now() + deadlines.header;
    let mut line = Vec::with_capacity(MAX_HEADER);
    loop {
        let mut byte = [0u8; 1];
        if read_some(fd, &mut byte, header_until)? == 0 {
            return Err(FrameError::Short);
        }
        if byte == *b"\n" {
            break;
        }
        line.extend_from_slice(&byte);
        if line.len() >= MAX_HEADER {
            return Err(FrameError::Header);
        }
    }
    let len = parse_header(&line, expected)?;
    let payload_until = Instant::now() + deadlines.payload;
    let mut payload = Payload(vec![0u8; len]);
    let mut filled = 0usize;
    while filled < len {
        let rest = payload.0.get_mut(filled..).ok_or(FrameError::Io)?;
        let n = read_some(fd, rest, payload_until)?;
        if n == 0 {
            return Err(FrameError::Short);
        }
        filled += n;
    }
    // A byte already waiting (or arriving within the grace period) after the payload fails the frame.
    // EOF or silence is fine: the caller closes the input next.
    if wait_readable(fd, Instant::now() + deadlines.trailing)? {
        let mut byte = [0u8; 1];
        match rustix::io::read(fd, &mut byte) {
            Ok(0) | Err(Errno::AGAIN) => {}
            Ok(_) => return Err(FrameError::Trailing),
            Err(_) => return Err(FrameError::Io),
        }
    }
    Ok(payload)
}

/// Reads one frame from standard input, then replaces standard input with `/dev/null`, so nothing else in
/// the process can read later bytes, and nothing waits for EOF.
pub fn read_stdin_frame(expected: FrameType, deadlines: &Deadlines) -> Result<Payload, FrameError> {
    let stdin = std::io::stdin();
    let result = read_frame(stdin.as_fd(), expected, deadlines);
    let closed = std::fs::File::open("/dev/null")
        .map_err(|_| FrameError::Io)
        .and_then(|null| rustix::stdio::dup2_stdin(&null).map_err(|_| FrameError::Io));
    let payload = result?;
    closed?;
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::thread;

    use super::*;

    fn fast() -> Deadlines {
        Deadlines {
            header: Duration::from_millis(300),
            payload: Duration::from_millis(300),
            trailing: Duration::from_millis(20),
        }
    }

    fn frame(word: &str, payload: &[u8]) -> Vec<u8> {
        let mut v = format!("PRXF1 {word} {}\n", payload.len()).into_bytes();
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn frame_reader_reads_exact_length_without_eof() {
        let key = b"0123456789abcdef0123456789abcdef";
        // The writer stays open for the whole read: no EOF ever arrives.
        let (reader, mut writer) = std::io::pipe().unwrap();
        writer.write_all(&frame("key", key)).unwrap();
        let start = Instant::now();
        let got = read_frame(reader.as_fd(), FrameType::Key, &Deadlines::default()).unwrap();
        assert_eq!(got.bytes(), key);
        assert!(start.elapsed() < Duration::from_secs(5), "the reader waited for EOF");
        // A payload ending in a newline keeps it: the length decides, never a delimiter.
        let mut with_nl = key.to_vec();
        with_nl.push(b'\n');
        writer.write_all(&frame("key", &with_nl)).unwrap();
        let got = read_frame(reader.as_fd(), FrameType::Key, &Deadlines::default()).unwrap();
        assert_eq!(got.bytes(), with_nl.as_slice());
        // The payload may arrive in pieces.
        let mut w2 = writer.try_clone().unwrap();
        let t = thread::spawn(move || {
            w2.write_all(b"PRXF1 hashes 4\nab").unwrap();
            thread::sleep(Duration::from_millis(50));
            w2.write_all(b"cd").unwrap();
        });
        let got = read_frame(reader.as_fd(), FrameType::Hashes, &fast()).unwrap();
        t.join().unwrap();
        assert_eq!(got.bytes(), b"abcd");
        assert_eq!(format!("{got:?}"), "Payload(4 bytes)");
        drop(writer);
    }

    #[test]
    fn frame_reader_rejects_short_wrong_type_oversize_and_trailing() {
        let key = [b'k'; 32];
        let run = |input: &[u8], expected: FrameType, close: bool| {
            let (reader, mut writer) = std::io::pipe().unwrap();
            writer.write_all(input).unwrap();
            if close {
                drop(writer);
                read_frame(reader.as_fd(), expected, &fast())
            } else {
                let r = read_frame(reader.as_fd(), expected, &fast());
                drop(writer);
                r
            }
        };
        // Short: the input ends inside the payload, or before any header.
        let mut short = frame("key", &key);
        short.truncate(short.len() - 1);
        assert_eq!(run(&short, FrameType::Key, true).unwrap_err(), FrameError::Short);
        assert_eq!(run(b"", FrameType::Key, true).unwrap_err(), FrameError::Short);
        // Wrong type.
        assert_eq!(
            run(&frame("patterns", &key), FrameType::Key, false).unwrap_err(),
            FrameError::WrongType
        );
        // Lengths outside the caps.
        assert_eq!(
            run(&frame("key", &[b'k'; 15]), FrameType::Key, false).unwrap_err(),
            FrameError::Length
        );
        assert_eq!(
            run(b"PRXF1 key 257\n", FrameType::Key, false).unwrap_err(),
            FrameError::Length
        );
        assert_eq!(
            run(b"PRXF1 hashes 67108865\n", FrameType::Hashes, false).unwrap_err(),
            FrameError::Length
        );
        // Trailing byte after the payload, in the same write.
        let mut trailing = frame("key", &key);
        trailing.push(b'\n');
        assert_eq!(run(&trailing, FrameType::Key, false).unwrap_err(), FrameError::Trailing);
        // Malformed headers: newline-delimited key, bad magic, leading zero, sign, extra field, too long.
        for bad in [
            &b"0123456789abcdef0123456789abcdef\n"[..],
            b"PRXF2 key 32\n",
            b"PRXF1 key 032\n",
            b"PRXF1 key +32\n",
            b"PRXF1 key 32 x\n",
            b"PRXF1  key 32\n",
            &[b'P'; 70][..],
        ] {
            assert_eq!(run(bad, FrameType::Key, false).unwrap_err(), FrameError::Header);
        }
        // The error text never carries more than the status word.
        assert_eq!(FrameError::Trailing.to_string(), "frame=bad");
    }

    #[test]
    fn frame_reader_times_out_without_header() {
        // Nothing is written and the writer stays open, as when the Keychain read fails behind remote attach.
        let (reader, writer) = std::io::pipe().unwrap();
        let start = Instant::now();
        assert_eq!(
            read_frame(reader.as_fd(), FrameType::Key, &fast()).unwrap_err(),
            FrameError::Timeout
        );
        assert!(start.elapsed() >= Duration::from_millis(300));
        assert!(start.elapsed() < Duration::from_secs(5));
        // A header that stops half-way also times out.
        let mut w = writer;
        w.write_all(b"PRXF1 ke").unwrap();
        assert_eq!(
            read_frame(reader.as_fd(), FrameType::Key, &fast()).unwrap_err(),
            FrameError::Timeout
        );
        // So does a payload that stops half-way.
        let (reader, mut writer) = std::io::pipe().unwrap();
        writer.write_all(b"PRXF1 key 32\nonly-part").unwrap();
        assert_eq!(
            read_frame(reader.as_fd(), FrameType::Key, &fast()).unwrap_err(),
            FrameError::Timeout
        );
        drop(w);
        drop(writer);
    }
}
