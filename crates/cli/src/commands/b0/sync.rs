//! Keeping the kernel trust map (`trusted_inode`) in step with the trust
//! index (design 1.3, 1.10). Portable planning: which identities the kernel
//! should hold, and what to insert, update or remove given what it holds.
//! The Linux side carries the plan out through the taint maps.
//!
//! Rules:
//!
//! - The kernel holds an identity when the index classifies it trusted for
//!   every uid (any trusted class, or a grant by root), with
//!   `TRUST_ANY_UID`; otherwise when a user granted it, with that user's
//!   uid (the kernel holds one value per object: of several users' grants
//!   the lowest uid's is loaded).
//! - A kernel entry whose identity (change time and size) is still wanted
//!   and whose write generation has not moved since it was loaded stays;
//!   when only its class, identity word or uid differ it is updated in
//!   place with its generation (the object was not written since).
//! - A kernel entry that is no longer wanted, or whose generation moved, is
//!   removed; a moved one is not loaded again in this pass.
//! - A wanted identity the kernel does not hold is loaded by opening its
//!   recorded path and checking the identity there (the Linux side), with
//!   a fresh write-generation snapshot (TR-7).
//! - A kernel entry whose filesystem has no stored number in this boot is
//!   left alone and counted: it was not loaded from the index.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use prx_sd_realtime::taint::{ObjKey as KernelKey, TRUST_ANY_UID, TrustClass as KernelClass, TrustedVal};
use prx_sd_trust::{IdentityKey, ObjKey as StoredKey, TrustClass};

/// An identity the kernel should hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Want {
    pub id: IdentityKey,
    pub class: KernelClass,
    /// The trust index's identity bits.
    pub bits: u16,
    /// [`TRUST_ANY_UID`], or the uid of a user's grant.
    pub uid: u32,
    /// Where the identity was first seen, to open it for loading.
    pub path: PathBuf,
}

/// A stored identity that may be wanted: a trusted record, or one with a
/// grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub id: IdentityKey,
    pub bits: u16,
    pub path: PathBuf,
}

/// The kernel class of an index class.
pub const fn kernel_class(class: TrustClass) -> KernelClass {
    KernelClass::from_u32(class.kernel_code())
}

/// The identities the kernel should hold. `classify(id, uid)` is the trust
/// index's class of `id` for processes of `uid` (`TRUST_ANY_UID`: for
/// every uid, honoured records and root's grants only); `grants` are the
/// stored grants as `(identity, uid)`.
pub fn wants<E>(
    candidates: Vec<Candidate>,
    grants: &[(IdentityKey, u32)],
    mut classify: impl FnMut(&IdentityKey, u32) -> Result<TrustClass, E>,
) -> Result<Vec<Want>, E> {
    let mut granted: HashMap<IdentityKey, Vec<u32>> = HashMap::new();
    for (id, uid) in grants {
        if *uid != 0 && *uid != TRUST_ANY_UID {
            granted.entry(*id).or_default().push(*uid);
        }
    }
    let mut out = Vec::new();
    for c in candidates {
        let any = classify(&c.id, TRUST_ANY_UID)?;
        let (class, uid) = if any.is_trusted() {
            (any, TRUST_ANY_UID)
        } else {
            let mut uids = granted.remove(&c.id).unwrap_or_default();
            uids.sort_unstable();
            let mut found = None;
            for uid in uids {
                if classify(&c.id, uid)? == TrustClass::UserAllowed {
                    found = Some(uid);
                    break;
                }
            }
            match found {
                Some(uid) => (TrustClass::UserAllowed, uid),
                None => continue,
            }
        };
        out.push(Want {
            id: c.id,
            class: kernel_class(class),
            bits: c.bits,
            uid,
            path: c.path,
        });
    }
    Ok(out)
}

/// What a synchronisation pass does.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncPlan {
    /// Kernel entries to rewrite in place (same identity and generation).
    pub update: Vec<(KernelKey, TrustedVal)>,
    /// Kernel entries to remove.
    pub remove: Vec<KernelKey>,
    /// Indexes into the wants to load, grouped by object: the Linux side
    /// opens the path once and loads the one whose identity matches.
    pub load: Vec<Vec<usize>>,
    /// Kernel entries left as they are.
    pub kept: u64,
    /// Kernel entries on a filesystem without a stored number.
    pub unmapped: u64,
}

/// The value the kernel should hold for `want`, with generation `wgen`.
pub const fn value(want: &Want, word: u32, wgen: u64) -> TrustedVal {
    TrustedVal {
        ctime_ns: want.id.ctime_ns,
        size: want.id.size,
        id_bits: word,
        uid: want.uid,
        class: want.class,
        wgen,
    }
}

/// Plans a pass. `kernel` is what `trusted_inode` holds; `current_wgen` the
/// object's write generation now (`None`: unreadable, so moved);
/// `to_stored` maps a kernel key to the stored one in this boot; `word`
/// gives the identity word of a want.
pub fn plan(
    wants: &[Want],
    kernel: &[(KernelKey, TrustedVal)],
    current_wgen: impl Fn(&KernelKey) -> Option<u64>,
    to_stored: impl Fn(KernelKey) -> Option<StoredKey>,
    word: impl Fn(&Want) -> u32,
) -> SyncPlan {
    let mut by_obj: HashMap<StoredKey, Vec<usize>> = HashMap::new();
    for (i, w) in wants.iter().enumerate() {
        by_obj.entry(w.id.obj).or_default().push(i);
    }
    let mut handled: HashSet<StoredKey> = HashSet::new();
    let mut out = SyncPlan::default();
    for (key, held) in kernel {
        let Some(stored) = to_stored(*key) else {
            out.unmapped += 1;
            continue;
        };
        let matching = by_obj.get(&stored).and_then(|idx| {
            idx.iter().copied().find(|&i| {
                wants
                    .get(i)
                    .is_some_and(|w| (w.id.ctime_ns, w.id.size) == (held.ctime_ns, held.size))
            })
        });
        let Some(want) = matching.and_then(|i| wants.get(i)) else {
            // Not wanted: revoked, re-classified untrusted, or another
            // identity of the object is the trusted one now.
            out.remove.push(*key);
            continue;
        };
        handled.insert(stored);
        if current_wgen(key) != Some(held.wgen) {
            // Written since it was loaded: the kernel already treats it as
            // untrusted; it is not loaded again in this pass.
            out.remove.push(*key);
            continue;
        }
        let desired = value(want, word(want), held.wgen);
        if desired == *held {
            out.kept += 1;
        } else {
            out.update.push((*key, desired));
        }
    }
    let mut load: Vec<(StoredKey, Vec<usize>)> = by_obj.into_iter().filter(|(obj, _)| !handled.contains(obj)).collect();
    load.sort_unstable_by_key(|(obj, _)| *obj);
    out.load = load.into_iter().map(|(_, idx)| idx).collect();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(ino: u64) -> StoredKey {
        StoredKey {
            fs: 7,
            subvol: 0,
            ino,
            generation: 1,
        }
    }

    fn kernel(ino: u64) -> KernelKey {
        KernelKey {
            fs: 3,
            subvol: 0,
            ino,
            generation: 1,
        }
    }

    fn identity(ino: u64, ctime_ns: i64) -> IdentityKey {
        IdentityKey {
            obj: stored(ino),
            ctime_ns,
            size: 100,
        }
    }

    fn candidate(ino: u64, ctime_ns: i64) -> Candidate {
        Candidate {
            id: identity(ino, ctime_ns),
            bits: 1,
            path: PathBuf::from(format!("/usr/bin/p{ino}")),
        }
    }

    fn to_stored(k: KernelKey) -> Option<StoredKey> {
        (k.fs == 3).then_some(StoredKey { fs: 7, ..stored(k.ino) })
    }

    /// Trusted for every uid wins; a user's grant loads that uid (the
    /// lowest of several); root's grant is every uid; untrusted without a
    /// grant is not wanted; a classification error stops the pass.
    #[test]
    fn wants_follow_the_index_and_the_grants() {
        let candidates = vec![candidate(1, 10), candidate(2, 10), candidate(3, 10), candidate(4, 10)];
        let grants = [
            (identity(2, 10), 1001),
            (identity(2, 10), 1000),
            (identity(3, 10), 0),
            (identity(4, 10), 1002),
        ];
        let classify = |id: &IdentityKey, uid: u32| -> Result<TrustClass, ()> {
            Ok(match (id.obj.ino, uid) {
                (1, _) => TrustClass::PackageVerified,
                (2, 1000 | 1001) | (3, _) => TrustClass::UserAllowed,
                _ => TrustClass::Untrusted,
            })
        };
        let got = wants(candidates, &grants, classify).unwrap();
        let summary: Vec<(u64, KernelClass, u32)> = got.iter().map(|w| (w.id.obj.ino, w.class, w.uid)).collect();
        assert_eq!(
            summary,
            vec![
                (1, KernelClass::PackageVerified, TRUST_ANY_UID),
                (2, KernelClass::UserAllowed, 1000),
                (3, KernelClass::UserAllowed, TRUST_ANY_UID),
            ]
        );
        let failing = |_: &IdentityKey, _: u32| -> Result<TrustClass, &'static str> { Err("store") };
        assert_eq!(wants(vec![candidate(1, 10)], &[], failing), Err("store"));
    }

    #[test]
    fn kernel_classes_match_the_index_classes() {
        for (index, kernel) in [
            (TrustClass::Untrusted, KernelClass::Untrusted),
            (TrustClass::PackageVerified, KernelClass::PackageVerified),
            (TrustClass::PackageScript, KernelClass::PackageScript),
            (TrustClass::SignedAllowlist, KernelClass::SignedAllowlist),
            (TrustClass::Learned, KernelClass::Learned),
            (TrustClass::UserAllowed, KernelClass::UserAllowed),
        ] {
            assert_eq!(kernel_class(index), kernel, "{index:?}");
        }
    }

    fn want(ino: u64, ctime_ns: i64, class: KernelClass) -> Want {
        Want {
            id: identity(ino, ctime_ns),
            class,
            bits: 1,
            uid: TRUST_ANY_UID,
            path: PathBuf::from(format!("/usr/bin/p{ino}")),
        }
    }

    /// Every branch of a pass: kept, updated in place, removed (not
    /// wanted, other identity, generation moved), loaded, unmapped.
    #[test]
    fn plan_keeps_updates_removes_and_loads() {
        let wants = vec![
            want(1, 10, KernelClass::PackageVerified), // kept
            want(2, 10, KernelClass::Learned),         // class changed: update
            want(3, 20, KernelClass::Learned),         // kernel holds ctime 10: remove, load
            want(4, 10, KernelClass::Learned),         // generation moved: remove only
            want(5, 10, KernelClass::Learned),         // not held: load
            want(5, 11, KernelClass::Learned),         // second identity of 5: same load group
        ];
        let held = |ino: u64, ctime_ns: i64, class: KernelClass, wgen: u64| {
            (
                kernel(ino),
                TrustedVal {
                    ctime_ns,
                    size: 100,
                    id_bits: 1,
                    uid: TRUST_ANY_UID,
                    class,
                    wgen,
                },
            )
        };
        let kernel_now = vec![
            held(1, 10, KernelClass::PackageVerified, 4),
            held(2, 10, KernelClass::PackageVerified, 4),
            held(3, 10, KernelClass::Learned, 4),
            held(4, 10, KernelClass::Learned, 4),
            held(6, 10, KernelClass::Learned, 4), // revoked
            (KernelKey { fs: 9, ..kernel(8) }, held(8, 10, KernelClass::Learned, 0).1),
        ];
        let wgen = |k: &KernelKey| Some(if k.ino == 4 { 5 } else { 4 });
        let got = plan(&wants, &kernel_now, wgen, to_stored, |w| u32::from(w.bits));
        assert_eq!(got.kept, 1);
        assert_eq!(got.unmapped, 1);
        assert_eq!(
            got.update,
            vec![(
                kernel(2),
                TrustedVal {
                    ctime_ns: 10,
                    size: 100,
                    id_bits: 1,
                    uid: TRUST_ANY_UID,
                    class: KernelClass::Learned,
                    wgen: 4
                }
            )]
        );
        assert_eq!(got.remove, vec![kernel(3), kernel(4), kernel(6)]);
        assert_eq!(got.load, vec![vec![2], vec![4, 5]]);
    }

    /// An unreadable generation counts as moved; the identity word comes
    /// from `word`, and a different word is an update.
    #[test]
    fn plan_treats_unknown_generation_as_moved_and_updates_words() {
        let wants = vec![want(1, 10, KernelClass::Learned), want(2, 10, KernelClass::Learned)];
        let entry = |ino: u64| {
            (
                kernel(ino),
                TrustedVal {
                    ctime_ns: 10,
                    size: 100,
                    id_bits: 1,
                    uid: TRUST_ANY_UID,
                    class: KernelClass::Learned,
                    wgen: 0,
                },
            )
        };
        let got = plan(
            &wants,
            &[entry(1), entry(2)],
            |k| (k.ino == 2).then_some(0),
            to_stored,
            |w| u32::from(w.bits) | (3 << 16),
        );
        assert_eq!(got.remove, vec![kernel(1)]);
        assert_eq!(got.update.len(), 1);
        assert_eq!(got.update.first().map(|(_, v)| v.id_bits), Some(1 | (3 << 16)));
        assert!(got.load.is_empty(), "{:?}", got.load);
    }
}
