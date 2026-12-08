//! Write generations (revision 6.1, G1; design TR-7).
//!
//! The kernel keeps a write generation per object that moves at every
//! write-open, at the final release of a file opened for writing and at
//! truncate (B0-L2). Every trusted entry carries the generation the indexer
//! read before it hashed, and a lookup returns untrusted when the object's
//! current generation differs. The indexer's insertion protocol is: read the
//! generation through the descriptor it hashes, hash, insert with that
//! generation, re-read, and take the trust away if the generation moved.

use std::fs::File;
use std::sync::Arc;

use crate::key::ObjKey;

/// Where the indexer reads an object's current write generation.
pub trait WriteGenSource: Send + Sync + std::fmt::Debug {
    /// The current write generation of the object open as `file` (stored
    /// key `obj`); `None` when no kernel program keeps generations, in which
    /// case entries carry none and only the identity checks apply.
    fn generation(&self, file: &File, obj: ObjKey) -> std::io::Result<Option<u64>>;

    /// Whether the object is open for writing (`i_writecount > 0`) now;
    /// `false` when unknown.
    fn writers_open(&self, _file: &File, _obj: ObjKey) -> std::io::Result<bool> {
        Ok(false)
    }
}

/// No kernel generations (tests, and processes without the service).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoWriteGen;

impl WriteGenSource for NoWriteGen {
    fn generation(&self, _file: &File, _obj: ObjKey) -> std::io::Result<Option<u64>> {
        Ok(None)
    }
}

/// The default source: [`NoWriteGen`].
pub fn none() -> Arc<dyn WriteGenSource> {
    Arc::new(NoWriteGen)
}

/// Whether a stored entry's generation still holds for the object's current
/// generation: an entry recorded with a generation is valid only while the
/// current one is equal. An entry recorded without one (indexed while no
/// kernel program kept generations), or a lookup without a current one, is
/// judged by its identity alone; the kernel map entry the service loads for
/// it carries the generation of that load.
pub const fn entry_holds(entry: Option<u64>, current: Option<u64>) -> bool {
    match (entry, current) {
        (Some(e), Some(c)) => e == c,
        (None, _) | (_, None) => true,
    }
}
