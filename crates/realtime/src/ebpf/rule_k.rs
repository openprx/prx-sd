//! The B0 side of rule K (batch B0-L10): identities and governed trees from
//! the pinned taint maps.

use std::fs::File;

use super::TaintMaps;
use crate::rule_k::{B0Lookup, Identity, parse_real_uid};

/// [`B0Lookup`] over the taint maps of a running B0 service.
#[derive(Clone)]
pub struct TaintLookup {
    maps: TaintMaps,
}

impl TaintLookup {
    /// The lookup over `maps`.
    pub const fn new(maps: TaintMaps) -> Self {
        Self { maps }
    }
}

impl std::fmt::Debug for TaintLookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaintLookup").finish_non_exhaustive()
    }
}

impl B0Lookup for TaintLookup {
    /// The kernel's own answer for the exec: trusted for the process's real
    /// uid, else untrusted; a failed lookup is unknown (governed as untrusted).
    fn identity(&self, file: &File, pid: u32) -> Identity {
        let uid = std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|s| parse_real_uid(&s));
        let Some(uid) = uid else {
            return Identity::Unknown;
        };
        match self.maps.file_trusted(file, uid) {
            Ok(true) => Identity::Trusted,
            Ok(false) => Identity::Untrusted,
            Err(e) => {
                tracing::debug!(pid, "rule K identity lookup failed: {e:#}");
                Identity::Unknown
            }
        }
    }

    fn governed_tree(&self, pid: u32) -> Option<u64> {
        let entry = self.maps.lookup_pid(pid).ok().flatten()?;
        (entry.governed() && entry.tree_id != 0).then_some(entry.tree_id)
    }
}
