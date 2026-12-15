//! What `sd trust explain` shows (design 5.4): class, reason, provenance,
//! the sets the object is in, and the identity bits. Shared by the CLI and
//! the SDK.

use std::fs::File;
use std::path::{Path, PathBuf};

use crate::index::{ActiveAllowlist, Classification, IndexError, TrustIndex};
use crate::key::IdentityKey;
use crate::objsets::ObjectSets;
use crate::provenance::{Provenance, TrustClass, TrustReason, bits};
use crate::records::AllowGrant;
use crate::store::TrustStore;

/// Directory of the trust store below the data directory (design 1.3).
pub const STORE_DIR: &str = "trust";

/// The trust store directory of a data directory.
pub fn store_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(STORE_DIR)
}

/// The names of identity bits.
pub fn bit_names(value: u16) -> Vec<&'static str> {
    [
        (bits::INTERP, "INTERP"),
        (bits::PKGMGR, "PKGMGR"),
        (bits::SHELL, "SHELL"),
        (bits::CMDSRV, "CMDSRV"),
        (bits::FWD, "FWD"),
        (bits::CMDPAT, "CMDPAT"),
        (bits::NETFETCH, "NETFETCH"),
        (bits::PKGHELPER, "PKGHELPER"),
        (bits::RESOLVER, "RESOLVER"),
        (bits::LOCALADMIN, "LOCALADMIN"),
    ]
    .into_iter()
    .filter(|(bit, _)| value & bit != 0)
    .map(|(_, name)| name)
    .collect()
}

/// The explanation of one path.
#[derive(Debug, Clone)]
pub struct Explanation {
    pub path: PathBuf,
    pub identity: IdentityKey,
    pub class: TrustClass,
    pub reason: TrustReason,
    pub provenance: Option<Provenance>,
    /// Object sets by path (the object maps are the service's; B0-L2).
    pub sets: Vec<&'static str>,
    pub bits: Vec<&'static str>,
    /// Grants visible to the caller: its own, and root's.
    pub grants: Vec<(u32, AllowGrant)>,
}

/// Explains `path` for a caller of `uid`. The file is opened for reading,
/// so a caller learns nothing about files it cannot read (S5).
pub fn explain(
    store: &TrustStore,
    sets: &ObjectSets,
    allowlist: ActiveAllowlist,
    path: &Path,
    uid: u32,
) -> Result<Explanation, IndexError> {
    let file = File::open(path)?;
    let table = store.fs_table()?;
    let identity = table.identity(&file)?;
    let index = TrustIndex::new(store, allowlist);
    let Classification {
        class,
        reason,
        provenance,
    } = index.classify(&identity, uid)?;
    let mut grants = Vec::new();
    for grant_uid in [uid, 0] {
        if let Some(g) = store.allow(&identity, grant_uid)?
            && !grants.iter().any(|(u, _)| *u == grant_uid)
        {
            grants.push((grant_uid, g));
        }
    }
    let shown_bits = provenance.as_ref().filter(|_| class.is_trusted()).map_or(0, |p| p.bits);
    Ok(Explanation {
        path: path.to_path_buf(),
        identity,
        class,
        reason,
        provenance,
        sets: sets.sets_of(path).names(),
        bits: bit_names(shown_bits),
        grants,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::testutil::Fixture;

    #[test]
    fn explain_shows_class_sets_and_own_grants() {
        let fx = Fixture::new();
        let path = fx.file("etc/cron.d/job", b"* * * * * root true\n");
        let id = fx.table.identity(&fx.open("etc/cron.d/job")).unwrap();
        fx.store.put_fs_table(&fx.table).unwrap();
        let idx = TrustIndex::new(&fx.store, ActiveAllowlist::default());
        idx.grant(id, id, 1000, "alice", false).unwrap();
        idx.grant(id, id, 1001, "bob", false).unwrap();
        let e = explain(&fx.store, &fx.sets, ActiveAllowlist::default(), &path, 1000).unwrap();
        assert_eq!(e.identity, id);
        assert_eq!(e.class, TrustClass::UserAllowed);
        assert_eq!(e.grants.len(), 1);
        assert_eq!(e.grants.first().map(|(u, _)| *u), Some(1000));
        let e = explain(&fx.store, &fx.sets, ActiveAllowlist::default(), &path, 1002).unwrap();
        assert_eq!(e.class, TrustClass::Untrusted);
        assert_eq!(e.grants, Vec::<(u32, AllowGrant)>::new());
        assert_eq!(bit_names(bits::INTERP | bits::SHELL), vec!["INTERP", "SHELL"]);
    }
}
