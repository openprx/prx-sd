//! Log output: a shared writer for `tracing-subscriber`, used for the fetch log file and for tests.

use std::io::{self, Write};
use std::sync::Arc;

use parking_lot::{Mutex, MutexGuard};
use tracing_subscriber::fmt::MakeWriter;

/// A writer shared between log events.
pub struct SharedWriter<W: Write>(pub Arc<Mutex<W>>);

impl<W: Write> Clone for SharedWriter<W> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

/// The locked writer for one event.
pub struct Guard<'a, W: Write>(MutexGuard<'a, W>);

impl<W: Write> Write for Guard<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl<'a, W: Write + 'a> MakeWriter<'a> for SharedWriter<W> {
    type Writer = Guard<'a, W>;
    fn make_writer(&'a self) -> Self::Writer {
        Guard(self.0.lock())
    }
}

/// The subscriber every mode uses: the 15.3 filter, no colour, no ANSI.
pub fn subscriber<W: Write + Send + 'static>(writer: SharedWriter<W>) -> impl tracing::Subscriber + Send + Sync {
    tracing_subscriber::fmt()
        .with_env_filter(crate::http::log_filter("info"))
        .with_ansi(false)
        .with_writer(writer)
        .finish()
}
