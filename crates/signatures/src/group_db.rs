//! Whether the group of a group-writable rule file is the private group of
//! its owner (P008 batch 2b-F, audit F4).
//!
//! The rule is Debian's "user-group-modes" rule for OpenSSH's `StrictModes`:
//! a file that is writable by its group is as safe as one that is not when
//! nobody but its owner is in that group. Here the group must be the owner's
//! primary group, it must list no supplementary member other than the owner,
//! and no other user may have it as primary group. When the user or group
//! database cannot be read, the group does not count as private.
//!
//! One rule load reads the databases at most once, the first time a
//! group-writable file needs them, and keeps the answer for each owner and
//! group ([`LoadGroups`]).

use std::collections::HashMap;
use std::ffi::OsString;

/// What the user and group databases say about one owner and one group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupFacts {
    /// Login name of the owner.
    pub owner_name: OsString,
    /// Primary group of the owner.
    pub owner_primary_gid: u32,
    /// Supplementary members of the group (`gr_mem`).
    pub members: Vec<OsString>,
    /// Whether a user other than the owner has the group as primary group.
    pub other_primary_users: bool,
}

/// A source of [`GroupFacts`]: the system databases, or a fixed answer in
/// tests.
pub trait GroupDb {
    /// The facts for owner `uid` and group `gid`; `None` when the owner or
    /// the group is unknown or a database cannot be read.
    fn facts(&self, uid: u32, gid: u32) -> Option<GroupFacts>;
}

/// Whether `gid` is the private group of `owner` (see the module
/// documentation). `false` when `db` has no answer.
pub fn is_private_group(db: &dyn GroupDb, owner: u32, gid: u32) -> bool {
    let Some(facts) = db.facts(owner, gid) else {
        return false;
    };
    facts.owner_primary_gid == gid
        && facts.members.iter().all(|member| *member == facts.owner_name)
        && !facts.other_primary_users
}

/// One user of the user database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserEntry {
    /// User id.
    pub uid: u32,
    /// Primary group.
    pub gid: u32,
    /// Login name.
    pub name: OsString,
}

/// What one pass over the user and group databases found: every user, and
/// the supplementary members of every group.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupSnapshot {
    users: Vec<UserEntry>,
    members: HashMap<u32, Vec<OsString>>,
}

impl GroupSnapshot {
    /// A snapshot of `users` and of `groups` (gid and supplementary
    /// members); of two entries for one gid the first counts, as with
    /// `getgrgid`.
    pub fn new(users: Vec<UserEntry>, groups: impl IntoIterator<Item = (u32, Vec<OsString>)>) -> Self {
        let mut members = HashMap::new();
        for (gid, names) in groups {
            members.entry(gid).or_insert(names);
        }
        Self { users, members }
    }
}

impl GroupDb for GroupSnapshot {
    fn facts(&self, uid: u32, gid: u32) -> Option<GroupFacts> {
        let owner = self.users.iter().find(|user| user.uid == uid)?;
        let members = self.members.get(&gid)?.clone();
        Some(GroupFacts {
            owner_name: owner.name.clone(),
            owner_primary_gid: owner.gid,
            members,
            other_primary_users: self.users.iter().any(|user| user.uid != uid && user.gid == gid),
        })
    }
}

/// Where a [`GroupSnapshot`] comes from: the system databases, or a fixed or
/// counting source in tests.
pub trait GroupSource {
    /// One pass over the databases; `None` when one cannot be read.
    fn read(&self) -> Option<GroupSnapshot>;
}

/// The system user and group databases (`getpwent`, `getgrent`, through
/// NSS where the platform has it).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemGroups;

/// Serialises the enumerations: `getpwent` and `getgrent` keep one cursor
/// per process.
static ENUMERATION: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

impl GroupSource for SystemGroups {
    fn read(&self) -> Option<GroupSnapshot> {
        let _held = ENUMERATION.lock();
        let users = scan_users()?;
        let groups = scan_groups()?;
        Some(GroupSnapshot::new(users, groups))
    }
}

impl GroupDb for SystemGroups {
    /// Reads the databases on every call; a load uses [`LoadGroups`].
    fn facts(&self, uid: u32, gid: u32) -> Option<GroupFacts> {
        self.read()?.facts(uid, gid)
    }
}

/// The group answers of one rule load.
///
/// The databases are read at most once, when the first answer is needed,
/// and the answer for each owner and group is kept. When they cannot be
/// read, every answer is `None` (the group is not private) for the rest of
/// the load.
pub struct LoadGroups {
    source: Box<dyn GroupSource + Send + Sync>,
    state: parking_lot::Mutex<LoadState>,
}

/// What a [`LoadGroups`] has read and answered so far.
#[derive(Default)]
struct LoadState {
    snapshot: Snapshot,
    answers: HashMap<(u32, u32), Option<GroupFacts>>,
}

/// The databases as one load saw them.
#[derive(Default)]
enum Snapshot {
    /// Not read yet.
    #[default]
    Unread,
    /// Read.
    Read(GroupSnapshot),
    /// Could not be read; not tried again in this load.
    Unreadable,
}

impl LoadGroups {
    /// Answers from `source`.
    pub fn new(source: Box<dyn GroupSource + Send + Sync>) -> Self {
        Self {
            source,
            state: parking_lot::Mutex::new(LoadState::default()),
        }
    }
}

impl Default for LoadGroups {
    /// Answers from the system databases.
    fn default() -> Self {
        Self::new(Box::new(SystemGroups))
    }
}

impl std::fmt::Debug for LoadGroups {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadGroups").finish_non_exhaustive()
    }
}

impl GroupDb for LoadGroups {
    fn facts(&self, uid: u32, gid: u32) -> Option<GroupFacts> {
        let mut state = self.state.lock();
        if let Some(answer) = state.answers.get(&(uid, gid)) {
            return answer.clone();
        }
        if matches!(state.snapshot, Snapshot::Unread) {
            state.snapshot = self.source.read().map_or(Snapshot::Unreadable, Snapshot::Read);
        }
        let answer = match &state.snapshot {
            Snapshot::Read(snapshot) => snapshot.facts(uid, gid),
            Snapshot::Unread | Snapshot::Unreadable => None,
        };
        state.answers.insert((uid, gid), answer.clone());
        drop(state);
        answer
    }
}

/// The calling thread's `errno`.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(clippy::unnecessary_wraps)] // `None` on the platforms below
fn errno_location() -> Option<*mut libc::c_int> {
    // SAFETY: `__errno_location` has no preconditions and returns the
    // calling thread's errno slot.
    Some(unsafe { libc::__errno_location() })
}

/// The calling thread's `errno`.
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
#[allow(clippy::unnecessary_wraps)] // `None` on the platforms below
fn errno_location() -> Option<*mut libc::c_int> {
    // SAFETY: `__error` has no preconditions and returns the calling
    // thread's errno slot.
    Some(unsafe { libc::__error() })
}

/// Elsewhere errno cannot be cleared, so an enumeration error cannot be
/// told from its end: the databases count as unreadable.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd"
)))]
const fn errno_location() -> Option<*mut libc::c_int> {
    None
}

/// Clear errno before a call whose `NULL` result is either the end or an
/// error; `false` when it cannot be cleared.
fn clear_errno() -> bool {
    errno_location().is_some_and(|slot| {
        // SAFETY: `slot` is the calling thread's errno, valid for the
        // thread's lifetime.
        unsafe { slot.write(0) };
        true
    })
}

/// Whether errno is still 0 (or `ENOENT`, which some NSS modules leave at
/// the end of an enumeration).
fn errno_clean() -> bool {
    errno_location().is_some_and(|slot| {
        // SAFETY: as in `clear_errno`.
        let value = unsafe { slot.read() };
        value == 0 || value == libc::ENOENT
    })
}

/// The bytes of a C string as an `OsString`.
///
/// # Safety
///
/// `ptr` is non-null and points to a NUL-terminated string that stays
/// valid while this runs.
unsafe fn os_string(ptr: *const libc::c_char) -> OsString {
    use std::os::unix::ffi::OsStrExt as _;
    // SAFETY: guaranteed by the caller.
    let bytes = unsafe { std::ffi::CStr::from_ptr(ptr) }.to_bytes();
    std::ffi::OsStr::from_bytes(bytes).to_os_string()
}

/// One pass over the user database. `None` when it ended with an error.
fn scan_users() -> Option<Vec<UserEntry>> {
    let mut users = Vec::new();
    // SAFETY: `setpwent` has no preconditions; the cursor is serialised by
    // `ENUMERATION`.
    unsafe { libc::setpwent() };
    let clean = loop {
        if !clear_errno() {
            break false;
        }
        // SAFETY: as above; the returned record is valid until the next
        // call, and it is read before that.
        let entry = unsafe { libc::getpwent() };
        if entry.is_null() {
            break errno_clean();
        }
        // SAFETY: `entry` is non-null and points to a passwd record; it is
        // copied without assuming alignment.
        let record = unsafe { entry.read_unaligned() };
        let name = if record.pw_name.is_null() {
            OsString::new()
        } else {
            // SAFETY: `pw_name` is non-null and NUL-terminated.
            unsafe { os_string(record.pw_name) }
        };
        users.push(UserEntry {
            uid: record.pw_uid,
            gid: record.pw_gid,
            name,
        });
    };
    // SAFETY: closes the cursor opened above.
    unsafe { libc::endpwent() };
    clean.then_some(users)
}

/// One pass over the group database: every gid with its supplementary
/// members. `None` when it ended with an error.
fn scan_groups() -> Option<Vec<(u32, Vec<OsString>)>> {
    let mut groups = Vec::new();
    // SAFETY: `setgrent` has no preconditions; the cursor is serialised by
    // `ENUMERATION`.
    unsafe { libc::setgrent() };
    let clean = loop {
        if !clear_errno() {
            break false;
        }
        // SAFETY: as above; the record is read before the next call.
        let entry = unsafe { libc::getgrent() };
        if entry.is_null() {
            break errno_clean();
        }
        // SAFETY: `entry` is non-null and points to a group record; it is
        // copied without assuming alignment.
        let record = unsafe { entry.read_unaligned() };
        let mut names = Vec::new();
        let mut at = record.gr_mem;
        // The array is read without assuming alignment: macOS packs some
        // records so that `gr_mem` is not pointer-aligned.
        loop {
            if at.is_null() {
                break;
            }
            // SAFETY: `gr_mem` is a NULL-terminated array of NUL-terminated
            // strings, valid until the next call; `at` is within it.
            let member = unsafe { at.read_unaligned() };
            if member.is_null() {
                break;
            }
            // SAFETY: `member` is non-null and NUL-terminated; `at + 1` is
            // still within the array, since `member` was not its end.
            unsafe {
                names.push(os_string(member));
                at = at.add(1);
            }
        }
        groups.push((record.gr_gid, names));
    };
    // SAFETY: closes the cursor opened above.
    unsafe { libc::endgrent() };
    clean.then_some(groups)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A fixed answer.
    struct Fixed(Option<GroupFacts>);

    impl GroupDb for Fixed {
        fn facts(&self, _uid: u32, _gid: u32) -> Option<GroupFacts> {
            self.0.clone()
        }
    }

    fn private() -> GroupFacts {
        GroupFacts {
            owner_name: "alice".into(),
            owner_primary_gid: 1000,
            members: Vec::new(),
            other_primary_users: false,
        }
    }

    #[test]
    fn private_group_rules() {
        let check = |facts: Option<GroupFacts>| is_private_group(&Fixed(facts), 1000, 1000);
        assert!(check(Some(private())), "the owner's own group");
        let mut listed = private();
        listed.members = vec!["alice".into()];
        assert!(check(Some(listed)), "the owner listed as its only member");
        let mut shared = private();
        shared.members = vec!["alice".into(), "bob".into()];
        assert!(!check(Some(shared)), "another supplementary member");
        let mut primary = private();
        primary.other_primary_users = true;
        assert!(!check(Some(primary)), "another user's primary group too");
        let mut not_primary = private();
        not_primary.owner_primary_gid = 100;
        assert!(!check(Some(not_primary)), "not the owner's primary group");
        assert!(!check(None), "a database that cannot be read");
    }

    fn alice_and_bob() -> GroupSnapshot {
        let user = |uid, gid, name: &str| UserEntry {
            uid,
            gid,
            name: name.into(),
        };
        GroupSnapshot::new(
            vec![
                user(1000, 1000, "alice"),
                user(1001, 100, "bob"),
                user(1002, 100, "carol"),
            ],
            [
                (1000, Vec::new()),
                (100, Vec::new()),
                (20, vec!["root".into()]),
                (1000, vec!["mallory".into()]),
            ],
        )
    }

    #[test]
    fn snapshot_gives_the_facts_of_one_owner_and_group() {
        let snapshot = alice_and_bob();
        assert!(is_private_group(&snapshot, 1000, 1000));
        assert!(
            !is_private_group(&snapshot, 1001, 100),
            "carol has it as primary group too"
        );
        assert!(!is_private_group(&snapshot, 1000, 20), "not alice's primary group");
        assert!(!is_private_group(&snapshot, 4242, 1000), "unknown owner");
        assert!(!is_private_group(&snapshot, 1000, 4242), "unknown group");
    }

    /// A source that counts its reads.
    struct Counting {
        reads: std::sync::Arc<std::sync::atomic::AtomicU32>,
        snapshot: Option<GroupSnapshot>,
    }

    impl GroupSource for Counting {
        fn read(&self) -> Option<GroupSnapshot> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.snapshot.clone()
        }
    }

    #[test]
    fn one_load_reads_the_databases_at_most_once() {
        for snapshot in [Some(alice_and_bob()), None] {
            let reads = std::sync::Arc::default();
            let groups = LoadGroups::new(Box::new(Counting {
                reads: std::sync::Arc::clone(&reads),
                snapshot: snapshot.clone(),
            }));
            assert_eq!(
                reads.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "read only when needed"
            );
            let readable = snapshot.is_some();
            assert_eq!(is_private_group(&groups, 1000, 1000), readable);
            assert_eq!(is_private_group(&groups, 1000, 1000), readable);
            assert!(!is_private_group(&groups, 1001, 100));
            assert!(!is_private_group(&groups, 1000, 20));
            assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn system_databases_answer_for_this_process() {
        // The answer depends on the host; it must only not hang or crash,
        // and a gid nobody has is never private.
        let uid = prx_sd_safefs::fsat::effective_uid();
        let _ = SystemGroups.facts(uid, 0);
        assert!(!is_private_group(&SystemGroups, uid, 0x7ffe_fffe));
    }
}
