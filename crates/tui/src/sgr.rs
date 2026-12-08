//! A writer between the ratatui backend and the terminal that sends named ANSI colours as SGR
//! codes.
//!
//! The named colours go as SGR `30`-`37`/`90`-`97` (and `40`-`47`/`100`-`107`) instead of the
//! 256-colour form `38;5;n` that crossterm writes for them. Some 8 and 16-colour consoles ignore
//! `38;5;n` (batch 3a UI review R2-P2-5). Indices 16 to 255 and true colour pass through unchanged.
//!
//! The backend writes a frame and then flushes; this writer buffers until
//! the flush, so every control sequence is complete when it is rewritten.

use std::io::{self, Write};

/// See the module documentation.
#[derive(Debug)]
pub struct SgrWriter<W: Write> {
    inner: W,
    pending: Vec<u8>,
}

/// The backend of the real TUI: crossterm over this writer on standard
/// output. With the terminal guard, the only place that writes to standard
/// output (batch 3b audit R2-M2); what it writes is the frames ratatui
/// renders from the buffer, which only `i18n::render` fills.
#[expect(
    clippy::disallowed_methods,
    reason = "the SGR writer is the one sink for rendered frames on standard output"
)]
pub fn stdout_backend() -> ratatui::backend::CrosstermBackend<SgrWriter<io::Stdout>> {
    ratatui::backend::CrosstermBackend::new(SgrWriter::new(io::stdout()))
}

impl<W: Write> SgrWriter<W> {
    pub(crate) const fn new(inner: W) -> Self {
        Self {
            inner,
            pending: Vec::new(),
        }
    }
}

impl<W: Write> Write for SgrWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.pending.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let out = rewrite(&self.pending);
        self.pending.clear();
        self.inner.write_all(&out)?;
        self.inner.flush()
    }
}

/// Rewrite every SGR sequence (`ESC [ params m`) in `bytes`.
pub fn rewrite(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == 0x1b && bytes.get(i + 1) == Some(&b'[') {
            // Parameters, then the final byte.
            let start = i + 2;
            let mut end = start;
            while bytes.get(end).is_some_and(|c| c.is_ascii_digit() || *c == b';') {
                end += 1;
            }
            if bytes.get(end) == Some(&b'm') {
                out.extend_from_slice(b"\x1b[");
                out.extend_from_slice(&rewrite_params(bytes.get(start..end).unwrap_or_default()));
                out.push(b'm');
                i = end + 1;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    out
}

fn rewrite_params(params: &[u8]) -> Vec<u8> {
    let parts: Vec<&[u8]> = params.split(|c| *c == b';').collect();
    let mut out: Vec<String> = Vec::with_capacity(parts.len());
    let mut k = 0;
    while let Some(part) = parts.get(k) {
        let text = String::from_utf8_lossy(part).into_owned();
        let index = parts
            .get(k + 2)
            .and_then(|n| std::str::from_utf8(n).ok())
            .and_then(|n| n.parse::<u8>().ok());
        let five = parts.get(k + 1).is_some_and(|p| *p == b"5");
        match (text.as_str(), five, index) {
            ("38", true, Some(n)) if n < 16 => {
                out.push(named(30, 90, n));
                k += 3;
            }
            ("48", true, Some(n)) if n < 16 => {
                out.push(named(40, 100, n));
                k += 3;
            }
            _ => {
                out.push(text);
                k += 1;
            }
        }
    }
    out.join(";").into_bytes()
}

/// The SGR code of colour `n` (0 to 15): `normal + n` or `bright + n - 8`.
fn named(normal: u16, bright: u16, n: u8) -> String {
    let n = u16::from(n);
    if n < 8 {
        (normal + n).to_string()
    } else {
        (bright + n - 8).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_colours_use_the_16_colour_form() {
        assert_eq!(rewrite(b"\x1b[38;5;6m"), b"\x1b[36m");
        assert_eq!(rewrite(b"\x1b[1;38;5;1;48;5;12mX"), b"\x1b[1;31;104mX");
        assert_eq!(rewrite(b"\x1b[38;5;81m"), b"\x1b[38;5;81m");
        assert_eq!(rewrite(b"\x1b[38;2;1;2;3m"), b"\x1b[38;2;1;2;3m");
        assert_eq!(rewrite(b"\x1b[10;5H\x1b[0m"), b"\x1b[10;5H\x1b[0m");
        assert_eq!(rewrite("a\u{4e2d}b".as_bytes()), "a\u{4e2d}b".as_bytes());
        let mut w = SgrWriter::new(Vec::new());
        w.write_all(b"\x1b[38;").unwrap();
        w.write_all(b"5;3mY").unwrap();
        w.flush().unwrap();
        assert_eq!(w.inner.as_slice(), b"\x1b[33mY");
    }
}
