//! Race-injection points for deterministic tests.
//!
//! Production code calls [`hook`] at fixed points of an operation (before a
//! path component is inspected, after a directory was created, after a file
//! was created, ...). In a normal build `hook` is an empty inline function
//! that returns `Ok(())`.
//!
//! With `cfg(test)` in this crate, or with the `test-hooks` feature (enabled
//! only from the `[dev-dependencies]` of a dependent crate), a test installs
//! a closure with [`set_hook`]. The closure runs synchronously on the calling
//! thread at the exact point, so it plays the attacker without sleeps or
//! threads, and every interleaving is one test. A closure that returns an
//! error makes the operation fail at that point, which is how tests inject
//! I/O failures.

use std::io;

/// A point in an operation where a test can intervene.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Hook {
    /// The walker is about to inspect its `n`th component (counted from 0,
    /// components taken from symbolic link targets included).
    BeforeComponent(usize),
    /// The walker inspected its `n`th component (same numbering as
    /// [`Hook::BeforeComponent`]), found a directory, and is about to open
    /// it: the window between `statat` and `openat`.
    BeforeOpen(usize),
    /// Linux only: opening a directory for reading failed with `EACCES`, and
    /// it is about to be opened again with `O_PATH`.
    BeforePathRetry,
    /// A restore target was resolved; nothing has been created yet.
    AfterResolve,
    /// `create_missing_dirs` is about to call `mkdirat` for the `n`th
    /// missing directory (counted from 0): another process can still take
    /// the name, which the call then sees as `EEXIST`.
    BeforeMkdir(usize),
    /// `mkdirat` for the `n`th missing directory (counted from 0) either
    /// created it or found the name taken (`EEXIST`); the directory has not
    /// been opened yet.
    AfterMkdir(usize),
    /// The output file was created exclusively; nothing is written yet.
    AfterCreate,
    /// An overwrite is about to re-check the entry it replaces and rename
    /// the temporary file over it.
    BeforeRename,
    /// An overwrite renamed the temporary file over the target and is about
    /// to check that the entry at the name is the file it wrote.
    AfterRename,
    /// A temporary file was written and is about to be linked to its final
    /// name with `linkat` (the vault key, design 15.4).
    BeforeLink,
    /// The vault key's hard link was refused as unsupported, and the
    /// temporary key is about to be renamed to its final name without
    /// replacing (design 15.4a rung 2).
    BeforeRenameNoReplace,
    /// The vault key is about to be created exclusively in place (rung 3).
    BeforeKeyCreate,
    /// The vault key was created exclusively in place; nothing is written.
    AfterKeyCreate,
    /// A rung placed the vault key; it is about to be checked that `.key` is
    /// the file this call wrote.
    AfterPlace,
    /// The vault key name was taken by someone else (or the placed file was
    /// not ours); the key on disk is about to be read.
    KeyTaken,
    /// The vault key on disk was shorter than 32 bytes; read again after a
    /// pause, `n` counted from 0.
    KeyShortRetry(usize),
    /// A failed operation is about to remove what it created.
    BeforeCleanup,
    /// The walker is about to reopen `..` for a `..` in a link target; `n`
    /// is the index in the walk's chain of the directory it leaves (`/` is
    /// 0).
    BeforeDotDot(usize),
    /// Cleanup is about to reopen the parent of the `n`th level created by
    /// `create_missing_dirs` (counted from 0, outermost first).
    CleanupBeforeAscend(usize),
    /// `ops::remove_regular_file` walked the parent and is about to inspect
    /// the entry (and compare its stamp).
    RemoveBeforeCheck,
    /// `ops::remove_regular_file` checked the entry and is about to unlink
    /// it.
    RemoveBeforeUnlink,
    /// A quarantine add opened and checked its source; nothing is read yet.
    AddAfterOpen,
    /// A quarantine add read the whole source file from its descriptor;
    /// nothing is written to the vault yet.
    AddAfterRead,
    /// A quarantine add wrote the vault entry and is about to check the
    /// source entry again and unlink it.
    AddBeforeUnlink,
    /// `ops::write_file_atomically` or `ops::append_line_no_follow` walked
    /// the parent directory and is about to act relative to it.
    OpsAfterWalk,
    /// `ops::read_regular_file` inspected the entry without following a link
    /// and is about to open it: the window between the `lstat` pre-check and
    /// the `openat`.
    ReadBeforeOpen,
    /// `fsat::sync_dir_durable` is about to sync a directory; an error
    /// injected here is the sync's error.
    BeforeDurableSync,
    /// A quarantine vault is about to sync one of its directories durably:
    /// `meta` for its metadata directory, otherwise the vault directory. An
    /// error injected here is the sync's error.
    BeforeAreaSync { meta: bool },
    /// A vault migration step finished (P010 C0 design 4.5). An error
    /// injected here stops the migration at that point without any cleanup,
    /// which is how tests simulate a crash after the step.
    Migrate(MigrateStep),
}

/// The steps of a vault migration after which [`Hook::Migrate`] runs (P010
/// C0 design 4.5, table "Steps, per entry").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MigrateStep {
    /// M0: the entry was classified by the recovery table.
    Classified,
    /// M1: the legacy ciphertext decrypted and its SHA-256 matched.
    LegacyVerified,
    /// M2: the new ciphertext was written and synced.
    CiphertextWritten,
    /// M3: the vault directory was synced durably.
    VaultSynced,
    /// M4: the new ciphertext, opened again by name, decrypted completely.
    CiphertextVerified,
    /// M5: the new record replaced the old one and `meta/` was synced.
    RecordSwitched,
    /// M6: the new ciphertext is still the verified file.
    PreDeleteChecked,
    /// M7: the legacy ciphertext was removed and the removal synced.
    LegacyRemoved,
    /// M8: the record was rewritten without `migrated_from`.
    Finished,
}

#[cfg(any(test, feature = "test-hooks"))]
mod imp {
    use std::cell::RefCell;

    use super::{Hook, io};

    type HookFn = Box<dyn FnMut(Hook) -> io::Result<()>>;

    thread_local! {
        static HOOK: RefCell<Option<HookFn>> = const { RefCell::new(None) };
    }

    /// Run the hook installed on this thread, if any.
    pub fn hook(point: Hook) -> io::Result<()> {
        let taken = HOOK.with(|slot| slot.borrow_mut().take());
        let Some(mut f) = taken else {
            return Ok(());
        };
        let result = f(point);
        HOOK.with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.is_none() {
                *slot = Some(f);
            }
        });
        result
    }

    /// Removes the hook of this thread when dropped.
    #[must_use = "the hook is removed when the guard is dropped"]
    pub struct HookGuard(());

    impl Drop for HookGuard {
        fn drop(&mut self) {
            HOOK.with(|slot| slot.borrow_mut().take());
        }
    }

    /// Install `f` as the hook of the current thread until the guard drops.
    pub fn set_hook(f: impl FnMut(Hook) -> io::Result<()> + 'static) -> HookGuard {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(f)));
        HookGuard(())
    }
}

#[cfg(any(test, feature = "test-hooks"))]
pub use imp::{HookGuard, hook, set_hook};

/// Run the hook installed on this thread, if any. Without `cfg(test)` or the
/// `test-hooks` feature this does nothing.
#[cfg(not(any(test, feature = "test-hooks")))]
#[inline]
pub const fn hook(_point: Hook) -> io::Result<()> {
    Ok(())
}
