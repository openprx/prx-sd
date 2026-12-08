//! The trust index: classification of identities, re-admission by digest,
//! `user-allowed` grants and remembered answers, and re-derivation of
//! `signed-allowlist` trust on a `trust-data` change (design 1.1, 1.3, 5.3,
//! 5.4; P007-update-format 6.10.3).

use std::collections::HashSet;
use std::fs::File;
use std::io::Read as _;
use std::path::Path;

use crate::bounded::{BoundedStr, Sha256};
use crate::key::{FsTable, IdentityKey, KeyError};
use crate::provenance::{Answer, Provenance, Signer, TrustClass, TrustReason};
use crate::records::{AllowGrant, FileDigest};
use crate::store::{StoreError, TrustStore};
use crate::writegen::WriteGenSource;

/// A classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub class: TrustClass,
    pub reason: TrustReason,
    pub provenance: Option<Provenance>,
}

/// Why a re-admission by digest did not happen (S20, M9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadmitRefusal {
    /// The object is open for writing (`i_writecount > 0`).
    WriterOpen,
    /// The identity changed while it was hashed.
    IdentityChanged,
    /// The last writer was governed: never again trusted by digest.
    GovWritten,
    /// `gov_written` is full: no re-admission for any object.
    GovWrittenFull,
    /// The content matches the package digest, but the file is not owned by
    /// root or is writable by group or other (design 1.1, audit M10).
    OwnerOrMode,
    /// The object has no stored key: its filesystem is `FS_NOTRUST`, has no
    /// stable UUID or is not calibrated (revision 6.1, G3 and G4).
    NoKey,
    /// The object's write generation could not be read (B0-L2 answers an
    /// error when its generation table is full): never trusted then.
    GenerationUnknown,
    /// The content matches no trusted digest.
    NoMatch,
}

/// The result of a re-admission attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Readmission {
    Readmitted(TrustClass),
    Refused(ReadmitRefusal),
}

/// Why a grant was refused.
#[derive(Debug, thiserror::Error)]
pub enum GrantError {
    /// The object changed after it was shown (S2, `Refusal::IdentityChanged`).
    #[error("the file changed after it was shown; nothing was granted")]
    IdentityChanged,
    /// The caller is governed (`Refusal::CallerGoverned`).
    #[error("the calling process is governed")]
    CallerGoverned,
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// A failure of an index operation that reads a file.
#[derive(Debug, thiserror::Error)]
pub enum IndexError {
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("reading the file: {0}")]
    Io(#[from] std::io::Error),
}

/// The active signed allowlist: serial, set identity and hashes.
#[derive(Debug, Clone, Default)]
pub struct ActiveAllowlist {
    pub serial: u64,
    pub digest: Option<Sha256>,
    pub hashes: HashSet<Sha256>,
}

/// The trust index over a store.
#[derive(Debug)]
pub struct TrustIndex<'a> {
    store: &'a TrustStore,
    allowlist: ActiveAllowlist,
    package_owner_uid: u32,
    write_gen: std::sync::Arc<dyn WriteGenSource>,
}

impl<'a> TrustIndex<'a> {
    pub fn new(store: &'a TrustStore, allowlist: ActiveAllowlist) -> Self {
        Self {
            store,
            allowlist,
            package_owner_uid: 0,
            write_gen: crate::writegen::none(),
        }
    }

    /// Reads write generations from `source` (the kernel's, through the
    /// service) for the insertion protocol of TR-7 (G1).
    #[must_use]
    pub fn with_write_gen(mut self, source: std::sync::Arc<dyn WriteGenSource>) -> Self {
        self.write_gen = source;
        self
    }

    /// The owner a package file must have to be re-admitted (root; tests
    /// use the fixture's owner).
    #[must_use]
    pub const fn with_package_owner(mut self, uid: u32) -> Self {
        self.package_owner_uid = uid;
        self
    }

    pub const fn store(&self) -> &TrustStore {
        self.store
    }

    /// The class of `id` for processes of `uid`. Absent identities are
    /// `untrusted` (acceptance 5); a `signed-allowlist` record counts only
    /// while its set is the active one (6.10.3); a `user-allowed` grant
    /// counts for the granting uid, or for every uid when root granted it.
    pub fn classify(&self, id: &IdentityKey, uid: u32) -> Result<Classification, StoreError> {
        self.classify_at(id, uid, None)
    }

    /// [`TrustIndex::classify`] with the object's current write generation
    /// (G1): a trusted record whose generation differs reads `untrusted`.
    pub fn classify_at(
        &self,
        id: &IdentityKey,
        uid: u32,
        current_gen: Option<u64>,
    ) -> Result<Classification, StoreError> {
        let provenance = self.store.provenance(id)?;
        let mut class = TrustClass::Untrusted;
        let mut reason = TrustReason::Untrusted;
        if let Some(p) = &provenance {
            reason = p.reason;
            class = p.trust;
            // A stored class counts only where it can be valid (audit S1):
            // `signed-allowlist` only with its signer naming the active set,
            // `user-allowed` only from the `allow` table, `platform` and
            // `notarized` only on macOS.
            let honoured = match p.trust {
                TrustClass::SignedAllowlist => matches!(
                    p.signer,
                    Signer::SignedAllowlist { list_digest, .. } if Some(list_digest) == self.allowlist.digest
                ),
                TrustClass::UserAllowed => false,
                TrustClass::Platform | TrustClass::Notarized => cfg!(target_os = "macos"),
                TrustClass::PackageVerified
                | TrustClass::PackageScript
                | TrustClass::Learned
                | TrustClass::Untrusted => true,
            };
            if !honoured {
                class = TrustClass::Untrusted;
                reason = TrustReason::Revoked;
            }
            if class.is_trusted() && !crate::writegen::entry_holds(p.write_gen, current_gen) {
                class = TrustClass::Untrusted;
                reason = TrustReason::Modified;
            }
            // Written by a governed process after it was first seen (or by
            // an unknown tree): never trusted again (M9, audit S1).
            if class.is_trusted()
                && let Some(g) = self.store.gov_written(id.obj)?
                && (g.tree_id == crate::store::GOV_WRITTEN_UNKNOWN_TREE || g.at_ms >= p.first_seen_ms)
            {
                class = TrustClass::Untrusted;
                reason = TrustReason::Modified;
            }
        }
        if !class.is_trusted() && (self.store.allow(id, uid)?.is_some() || self.store.allow(id, 0)?.is_some()) {
            class = TrustClass::UserAllowed;
            reason = TrustReason::UserAllowed;
        }
        Ok(Classification {
            class,
            reason,
            provenance,
        })
    }

    /// [`TrustIndex::classify_at`] with the current write generation read
    /// from `file` through the index's [`WriteGenSource`], without a
    /// reservation (a lookup, audit R4-S4). A failed read
    /// (B0-L2 answers an error when its generation table is full and the
    /// object has no entry) is never trusted: the result is `untrusted`
    /// (`Modified`), grants included.
    pub fn classify_open(&self, id: &IdentityKey, uid: u32, file: &File) -> Result<Classification, StoreError> {
        match crate::writegen::lookup_generation(&*self.write_gen, file, id.obj) {
            Some(current) => self.classify_at(id, uid, current),
            None => Ok(Classification {
                class: TrustClass::Untrusted,
                reason: TrustReason::Modified,
                provenance: self.store.provenance(id)?,
            }),
        }
    }

    /// Re-admission by digest after a change (S20, TR-7): refused while the
    /// object is open for writing, when the identity changed during hashing,
    /// for an object a governed process wrote, and for every object while
    /// `gov_written` is full. Otherwise the content is compared with the
    /// package database digest of the object and with the active allowlist.
    pub fn readmit(
        &self,
        table: &FsTable,
        file: &File,
        path: &Path,
        writers_open: bool,
    ) -> Result<Readmission, IndexError> {
        let before = match table.identity(file) {
            Ok(id) => id,
            Err(KeyError::NoTrust | KeyError::NoStableIdentity | KeyError::UnknownFilesystem) => {
                return Ok(Readmission::Refused(ReadmitRefusal::NoKey));
            }
            Err(e) => return Err(e.into()),
        };
        if writers_open || crate::writegen::writers_open_or_unknown(&*self.write_gen, file, before.obj) {
            return Ok(Readmission::Refused(ReadmitRefusal::WriterOpen));
        }
        if self.store.gov_written(before.obj)?.is_some() {
            return Ok(Readmission::Refused(ReadmitRefusal::GovWritten));
        }
        if self.store.gov_written_full()? {
            return Ok(Readmission::Refused(ReadmitRefusal::GovWrittenFull));
        }
        let Some(gen_before) = crate::writegen::trust_generation(&*self.write_gen, file, before.obj) else {
            return Ok(Readmission::Refused(ReadmitRefusal::GenerationUnknown));
        };
        let digests = hash_file(file)?;
        let after = table.identity(file)?;
        if before != after {
            self.write_gen.release_unused(file, before.obj);
            return Ok(Readmission::Refused(ReadmitRefusal::IdentityChanged));
        }
        let now = crate::now_ms();
        // Every earlier identity of the object is dead: none stays trusted
        // (audit S1).
        let previous = self.store.provenance_of_object(before.obj)?;
        let mut old_trusted = None;
        for (old_id, old) in &previous {
            if *old_id != after && old.trust.is_trusted() {
                old_trusted.get_or_insert_with(|| old.clone());
                self.store.update_provenance(*old_id, |p| {
                    p.map(|mut p| {
                        p.trust = TrustClass::Untrusted;
                        p.reason = TrustReason::Modified;
                        p.bits = 0;
                        p
                    })
                })?;
            }
        }
        let mut refusal = ReadmitRefusal::NoMatch;
        if let Some(pkg) = self.store.pkg(before.obj)?
            && pkg.signed_origin
            && pkg.last_writer == crate::records::DbWriter::Trusted
            && pkg.digest.is_some_and(|d| digests.matches(d))
        {
            // The owner and mode rule of design 1.1, from the descriptor
            // (audit M10).
            if owner_and_mode_ok(&file.metadata()?, self.package_owner_uid) {
                let mut p = Provenance::untrusted(
                    crate::provenance::Origin::PackageManager {
                        manager: pkg.manager,
                        package: pkg.package.clone(),
                        version: pkg.version.clone(),
                    },
                    now,
                    path,
                );
                p.signer = Signer::PackageDigest { verified: true };
                p.sha256 = Some(digests.sha256);
                p.trust = TrustClass::PackageVerified;
                p.reason = TrustReason::PackageVerified;
                if !insert_by_generation(self.store, &*self.write_gen, file, after, p, gen_before)? {
                    return Ok(Readmission::Refused(ReadmitRefusal::IdentityChanged));
                }
                return Ok(Readmission::Readmitted(TrustClass::PackageVerified));
            }
            refusal = ReadmitRefusal::OwnerOrMode;
        }
        if let Some(digest) = self.allowlist.digest
            && self.allowlist.hashes.contains(&digests.sha256)
        {
            let mut p = Provenance::untrusted(crate::provenance::Origin::Unknown, now, path);
            p.signer = Signer::SignedAllowlist {
                list_version: self.allowlist.serial,
                list_digest: digest,
            };
            p.sha256 = Some(digests.sha256);
            p.trust = TrustClass::SignedAllowlist;
            p.reason = TrustReason::SignedAllowlist;
            if !insert_by_generation(self.store, &*self.write_gen, file, after, p, gen_before)? {
                return Ok(Readmission::Refused(ReadmitRefusal::IdentityChanged));
            }
            return Ok(Readmission::Readmitted(TrustClass::SignedAllowlist));
        }
        // Record why the changed identity has no trust.
        if let Some(old) = old_trusted {
            let mut p = old;
            p.trust = TrustClass::Untrusted;
            p.reason = TrustReason::Modified;
            p.signer = match p.signer {
                Signer::PackageDigest { .. } => Signer::PackageDigest { verified: false },
                _ => Signer::None,
            };
            p.sha256 = Some(digests.sha256);
            p.bits = 0;
            self.store.put_provenance(after, &p)?;
        }
        self.write_gen.release_unused(file, after.obj);
        Ok(Readmission::Refused(refusal))
    }

    /// Records a `user-allowed` grant for `uid` (S2): the identity shown to
    /// the user must still be the identity of the object, else nothing is
    /// granted. Authentication (5.4, R2-12) and the governed-caller check
    /// are the caller's (B0-L7); a governed caller is refused here as well.
    pub fn grant(
        &self,
        shown: IdentityKey,
        current: IdentityKey,
        uid: u32,
        reason: &str,
        caller_governed: bool,
    ) -> Result<(), GrantError> {
        if caller_governed {
            return Err(GrantError::CallerGoverned);
        }
        if shown != current {
            return Err(GrantError::IdentityChanged);
        }
        let grant = AllowGrant {
            reason: BoundedStr::truncated(reason),
            at_ms: crate::now_ms(),
        };
        self.store.put_allow(current, uid, &grant)?;
        Ok(())
    }

    /// Removes the grant and the remembered answers of `uid` for `id`; root
    /// (`uid == 0`) removes every grant and answer of the identity
    /// (`sd trust revoke`, 5.3).
    pub fn revoke(&self, id: IdentityKey, uid: u32) -> Result<u64, StoreError> {
        let removed = self.store.remove_allow(id, (uid != 0).then_some(uid))?;
        self.store.update_provenance(id, move |p| {
            p.map(|mut p| {
                p.answers.retain(|a| uid != 0 && a.uid != uid);
                p
            })
        })?;
        Ok(removed)
    }

    /// Stores a prompt answer with the identity (5.3).
    pub fn remember_answer(&self, id: IdentityKey, answer: Answer) -> Result<bool, StoreError> {
        let stored = self.store.update_provenance(id, move |p| {
            p.map(|mut p| {
                p.remember(answer);
                p
            })
        })?;
        Ok(stored.is_some())
    }

    /// Re-derives every `signed-allowlist` record against the active
    /// allowlist (6.10.3 step 1): kept with the new serial and set identity
    /// while its digest is listed, else `untrusted` with reason `Revoked`.
    /// Returns (kept, revoked). `by_sha` is rebuilt afterwards.
    pub fn rederive_allowlist(&self) -> Result<(u64, u64), StoreError> {
        let active = self.allowlist.clone();
        let result = self.store.write(move |w, d| {
            let mut changes = Vec::new();
            for entry in d.prov.iter(w)? {
                let (key, value) = entry?;
                let Some(mut p) = Provenance::decode(value) else {
                    continue;
                };
                if p.trust != TrustClass::SignedAllowlist {
                    continue;
                }
                let listed = p.sha256.is_some_and(|s| active.hashes.contains(&s));
                match (listed, active.digest) {
                    (true, Some(digest)) => {
                        p.signer = Signer::SignedAllowlist {
                            list_version: active.serial,
                            list_digest: digest,
                        };
                    }
                    _ => {
                        p.trust = TrustClass::Untrusted;
                        p.reason = TrustReason::Revoked;
                        p.signer = Signer::None;
                        p.bits = 0;
                    }
                }
                changes.push((key.to_vec(), p));
            }
            let (mut kept, mut revoked) = (0, 0);
            for (key, p) in changes {
                if p.trust == TrustClass::SignedAllowlist {
                    kept += 1;
                } else {
                    revoked += 1;
                }
                d.prov.put(w, &key, &p.encode()?)?;
            }
            Ok((kept, revoked))
        })?;
        self.store.rebuild_by_sha()?;
        Ok(result)
    }

    /// The class an identity gets from the active allowlist by content.
    pub fn allowlisted(&self, sha: &Sha256) -> Option<Signer> {
        let digest = self.allowlist.digest?;
        self.allowlist.hashes.contains(sha).then_some(Signer::SignedAllowlist {
            list_version: self.allowlist.serial,
            list_digest: digest,
        })
    }
}

/// Inserts the trusted record `p` of `id` by the write-generation protocol
/// of TR-7 (revision 6.1, G1).
///
/// `gen_before` was read through `file` before
/// the content was hashed and is stored with the record; after the insert
/// the generation is read again, and when it moved, or a writer has the
/// object open, the record is rewritten `untrusted` (`Modified`) and the
/// write-generation reservation released.
///
/// Returns whether the trust stands.
pub fn insert_by_generation(
    store: &TrustStore,
    source: &dyn WriteGenSource,
    file: &File,
    id: IdentityKey,
    mut p: Provenance,
    gen_before: Option<u64>,
) -> Result<bool, IndexError> {
    p.write_gen = gen_before;
    store.put_provenance(id, &p)?;
    if crate::writegen::still_holds(source, file, id.obj, gen_before) {
        return Ok(true);
    }
    untrust_moved(store, id, p)?;
    source.release_unused(file, id.obj);
    Ok(false)
}

/// Rewrites a record whose generation moved after its insert as untrusted.
pub(crate) fn untrust_moved(store: &TrustStore, id: IdentityKey, mut p: Provenance) -> Result<(), StoreError> {
    p.trust = TrustClass::Untrusted;
    p.reason = TrustReason::Modified;
    p.bits = 0;
    p.write_gen = None;
    if let Signer::PackageDigest { .. } = p.signer {
        p.signer = Signer::PackageDigest { verified: false };
    }
    store.put_provenance(id, &p)
}

#[cfg(unix)]
fn owner_and_mode_ok(meta: &std::fs::Metadata, owner_uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.uid() == owner_uid && meta.mode() & 0o022 == 0
}

#[cfg(not(unix))]
const fn owner_and_mode_ok(_meta: &std::fs::Metadata, _owner_uid: u32) -> bool {
    false
}

/// The digests of one file, computed in one pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Digests {
    pub sha256: Sha256,
    pub md5: [u8; 16],
}

impl Digests {
    /// Whether a package database digest matches.
    pub fn matches(&self, digest: FileDigest) -> bool {
        match digest {
            FileDigest::Sha256(s) => s == self.sha256,
            FileDigest::Md5(m) => m == self.md5,
            // apk records SHA-1; apk packages never reach `package-verified`
            // without a signed origin, which the indexer cannot establish.
            FileDigest::Sha1(_) => false,
        }
    }
}

/// The digests of a buffer.
pub fn digests_of(buf: &[u8]) -> Digests {
    use md5::Digest as _;
    Digests {
        sha256: Sha256(sha2::Sha256::digest(buf).into()),
        md5: md5::Md5::digest(buf).into(),
    }
}

/// Hashes an open file from its start, in one streaming pass.
pub fn hash_file(mut file: &File) -> std::io::Result<Digests> {
    use md5::Digest as _;
    use std::io::{Seek as _, SeekFrom};
    file.seek(SeekFrom::Start(0))?;
    let mut sha = sha2::Sha256::new();
    let mut md = md5::Md5::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = buf.get(..n).unwrap_or_default();
        sha.update(chunk);
        md.update(chunk);
    }
    Ok(Digests {
        sha256: Sha256(sha.finalize().into()),
        md5: md.finalize().into(),
    })
}

#[cfg(all(test, unix))]
mod tests;
