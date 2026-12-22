//! Sylvode SD trust index and provenance store (P000 B0 design, batch B0-L1).
//!
//! - [`key`]: object keys and identity keys (design 1.2);
//! - [`provenance`] and [`records`]: the stored records (1.3);
//! - [`store`]: the LMDB environment and its single writer thread (1.3);
//! - [`pattern`], [`objsets`], [`tuning`]: object sets, command patterns and
//!   rule M values (1.6, 1.12, 1.10);
//! - [`trustdata`]: verified `trust-data` sets (1.6, P007 6.9);
//! - [`decide`]: the decision function (1.7);
//! - [`documents`]: documents for P1 and the sync roots (4.3, 4.5);
//! - [`index`]: classification, re-admission and grants (1.1, 5.3);
//! - [`interp`]: interpreter grammars and implicit operands for the kernel (TR-4);
//! - [`origin`]: the creation journal and origin derivation (3.9, B0-L6);
//! - [`pkgdb`]: package trust (TR-11, TR-12);
//! - [`baseline`]: the first-run baseline (1.1 `learned`, TR-5);
//! - [`rpm`]: rpm signed origin, and [`child`]: the seam for B0-L2's
//!   answer on whether a child sd ran stayed ungoverned;
//! - [`explain`]: what `sd trust explain` shows (5.4).

pub mod baseline;
pub mod bounded;
pub mod child;
pub mod decide;
pub mod devid;
pub mod documents;
pub mod explain;
pub mod fsutil;
pub mod index;
pub mod interp;
pub mod key;
pub mod objsets;
pub mod origin;
pub mod pattern;
pub mod pkgdb;
pub mod provenance;
pub mod records;
pub mod rpm;
pub mod selfupdate;
pub mod setmap;
pub mod store;
mod sys;
#[cfg(all(test, unix))]
mod testutil;
pub mod trustdata;
pub mod tuning;
pub mod writegen;

pub use bounded::{BoundedPath, BoundedStr, BoundedVec, Sha256};
pub use decide::{Access, Decision, ObjectView, RefuseRule, TreeView, decide};
pub use index::{Classification, TrustIndex};
pub use key::{BindError, FsEntry, FsTable, IdentityKey, KeyError, ObjKey};
pub use objsets::{ObjectSets, SetId, SetMask};
pub use origin::{Actor, CreationRecord, Media, OriginJournal, OriginRole, OriginSets};
pub use provenance::{Answer, Origin, PkgManager, PromptTrigger, Provenance, Signer, TrustClass, TrustReason};
pub use store::{StoreError, StoreLimits, TrustStore};
pub use trustdata::{TrustData, TrustDataStatus};

/// Milliseconds since the Unix epoch; 0 if the clock is before it.
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}
