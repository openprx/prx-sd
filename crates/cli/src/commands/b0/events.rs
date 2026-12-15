//! What the service does with an event of the critical ring besides the tree
//! table the taint service keeps: `gov_written` goes into the trust index
//! (TR-7, audit M9), so an object a governed process wrote is never trusted
//! again by digest or re-import.

use prx_sd_realtime::taint::{EventKind, ObjKey as KernelKey, TaintEvent};
use prx_sd_trust::records::GovWritten;
use prx_sd_trust::store::{GOV_WRITTEN_UNKNOWN_TREE, GovWrittenInsert};
use prx_sd_trust::{FsTable, ObjKey as StoredKey, TrustStore};

use super::audit::GovRecord;

/// The kernel key in the trust crate's type (still the runtime filesystem
/// number: [`FsTable::stored_key`] maps it).
pub const fn kernel_form(k: KernelKey) -> StoredKey {
    StoredKey {
        fs: k.fs,
        subvol: k.subvol,
        ino: k.ino,
        generation: k.generation,
    }
}

/// The kernel key of a trust-crate key in kernel form.
#[cfg(test)]
pub const fn kernel_key(k: StoredKey) -> KernelKey {
    KernelKey {
        fs: k.fs,
        subvol: k.subvol,
        ino: k.ino,
        generation: k.generation,
    }
}

/// Records the `gov_written` fact of a `GovWritten` event; `None` for any
/// other event. A tree id of 0 is recorded as the unknown tree, which the
/// index treats as written after any first sighting.
pub fn record_gov_written(store: &TrustStore, table: &FsTable, ev: &TaintEvent, now_ms: i64) -> Option<GovRecord> {
    if ev.kind != EventKind::GovWritten {
        return None;
    }
    let Some(obj) = table.stored_key(kernel_form(ev.obj)) else {
        return Some(GovRecord::Unmapped);
    };
    let tree_id = if ev.tree_id == 0 {
        GOV_WRITTEN_UNKNOWN_TREE
    } else {
        ev.tree_id
    };
    Some(
        match store.record_gov_written(obj, GovWritten { tree_id, at_ms: now_ms }) {
            Ok(GovWrittenInsert::Recorded) => GovRecord::Recorded,
            Ok(GovWrittenInsert::Full) => GovRecord::Full,
            Err(e) => {
                tracing::error!("gov_written not recorded: {e}");
                GovRecord::Failed
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use prx_sd_trust::FsEntry;

    use super::*;

    fn store_with_table() -> (tempfile::TempDir, TrustStore, FsTable) {
        let dir = tempfile::tempdir().unwrap();
        let store = TrustStore::open(&dir.path().join("trust")).unwrap();
        let table = FsTable::new();
        // Runtime number 3 on device 77, persistent number from the store.
        let entry = FsEntry::from_calibration(3, 0, 0, Some([4; 16])).with_device([5; 32]);
        table.bind_persistent(&store, 77, entry).unwrap();
        (dir, store, table)
    }

    fn gov(fs: u32, tree_id: u64) -> TaintEvent {
        TaintEvent {
            ts_ns: 0,
            tree_id,
            kind: EventKind::GovWritten,
            tgid: 9,
            tid: 9,
            uid: 1000,
            flags: 0,
            aux: 0,
            obj: KernelKey {
                fs,
                subvol: 0,
                ino: 1234,
                generation: 6,
            },
        }
    }

    #[test]
    fn gov_written_is_recorded_under_the_stored_key() {
        let (_dir, store, table) = store_with_table();
        assert_eq!(
            record_gov_written(&store, &table, &gov(3, 17), 500),
            Some(GovRecord::Recorded)
        );
        let stored = table.stored_key(kernel_form(gov(3, 17).obj)).unwrap();
        assert_ne!(stored.fs, 3, "the persistent number, not the runtime one");
        assert_eq!(
            store.gov_written(stored).unwrap(),
            Some(GovWritten {
                tree_id: 17,
                at_ms: 500
            })
        );
        // Tree 0: the unknown tree.
        let mut unknown = gov(3, 0);
        unknown.obj.ino = 1235;
        record_gov_written(&store, &table, &unknown, 600);
        let stored = table.stored_key(kernel_form(unknown.obj)).unwrap();
        assert_eq!(
            store.gov_written(stored).unwrap().map(|g| g.tree_id),
            Some(GOV_WRITTEN_UNKNOWN_TREE)
        );
    }

    #[test]
    fn gov_written_on_an_unmapped_filesystem_and_other_events() {
        let (_dir, store, table) = store_with_table();
        assert_eq!(
            record_gov_written(&store, &table, &gov(8, 1), 1),
            Some(GovRecord::Unmapped)
        );
        let mut other = gov(3, 1);
        other.kind = EventKind::TreeNew;
        assert_eq!(record_gov_written(&store, &table, &other, 1), None);
    }

    #[test]
    fn key_forms_round_trip() {
        let k = KernelKey {
            fs: 1,
            subvol: 2,
            ino: 3,
            generation: 4,
        };
        assert_eq!(kernel_key(kernel_form(k)), k);
    }
}
