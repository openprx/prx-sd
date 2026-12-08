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

    /// The current write generation of the object open as `file`, read
    /// for a lookup: unlike [`WriteGenSource::generation`] it makes no
    /// reservation (audit R4-S4). `None` as for `generation`.
    fn lookup_generation(&self, file: &File, obj: ObjKey) -> std::io::Result<Option<u64>>;

    /// Releases the reservation a successful [`WriteGenSource::generation`]
    /// read may have made, for an object that does not end up trusted
    /// (B0-L2 round 4: the kernel deletes it only while the object holds
    /// no trusted entry). Called on every path that read a generation and
    /// then leaves the object untrusted: the baseline skip, a `readmit`
    /// refusal, the take-back of `insert_by_generation` and of the package
    /// indexer's re-check, a file the indexer does not verify, and an
    /// archive refused after its generation was read. Best effort: a
    /// reservation left behind (also on a store error) only fills the
    /// kernel's table, which fails closed by raising its floor.
    ///
    /// Only the thread that made the reservation may release it, and never
    /// for an object with a trusted insert pending in the same batch
    /// (audit R4-S4): B0-L2's release is safe only under its single-indexer
    /// rule, and a release from elsewhere could delete the reservation of an
    /// insert in progress. A lookup never reserves, so it never releases.
    fn release_unused(&self, file: &File, obj: ObjKey);
}

/// No kernel generations (tests, and processes without the service).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoWriteGen;

impl WriteGenSource for NoWriteGen {
    fn generation(&self, _file: &File, _obj: ObjKey) -> std::io::Result<Option<u64>> {
        Ok(None)
    }

    fn lookup_generation(&self, _file: &File, _obj: ObjKey) -> std::io::Result<Option<u64>> {
        Ok(None)
    }

    /// A source without generations makes no reservations, so there is
    /// nothing to release.
    fn release_unused(&self, _file: &File, _obj: ObjKey) {}
}

/// The default source: [`NoWriteGen`].
pub fn none() -> Arc<dyn WriteGenSource> {
    Arc::new(NoWriteGen)
}

/// Whether a stored entry's generation still holds for the object's current
/// generation: an entry recorded with a generation is valid only while the
/// current one is equal.
///
/// An entry recorded without one (indexed while no
/// kernel program kept generations), or a lookup without a current one, is
/// judged by its identity alone; the kernel map entry the service loads for
/// it carries the generation of that load.
pub const fn entry_holds(entry: Option<u64>, current: Option<u64>) -> bool {
    match (entry, current) {
        (Some(e), Some(c)) => e == c,
        (None, _) | (_, None) => true,
    }
}

/// The generation of an object read for a trust decision.
///
/// B0-L2 answers
/// with an error when its generation table is full and the object has no
/// entry (the floor case); that error, like any other, means "do not
/// trust", so it maps to `None` here and the caller refuses or untrusts.
/// `Some(None)` is a source that keeps no generations.
pub fn trust_generation(source: &dyn WriteGenSource, file: &File, obj: ObjKey) -> Option<Option<u64>> {
    source.generation(file, obj).ok()
}

/// [`trust_generation`] for a lookup, through the non-reserving read
/// ([`WriteGenSource::lookup_generation`]).
pub fn lookup_generation(source: &dyn WriteGenSource, file: &File, obj: ObjKey) -> Option<Option<u64>> {
    source.lookup_generation(file, obj).ok()
}

/// Whether the object is open for writing, for a trust decision: an error
/// counts as open (do not trust).
pub fn writers_open_or_unknown(source: &dyn WriteGenSource, file: &File, obj: ObjKey) -> bool {
    source.writers_open(file, obj).unwrap_or(true)
}

/// Whether trust inserted with generation `before` still stands after the
/// insert: the generation read again equals it and no writer has the
/// object open. A failed read is a moved generation.
pub fn still_holds(source: &dyn WriteGenSource, file: &File, obj: ObjKey, before: Option<u64>) -> bool {
    trust_generation(source, file, obj) == Some(before) && !writers_open_or_unknown(source, file, obj)
}
