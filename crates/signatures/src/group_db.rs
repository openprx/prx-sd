//! Whether the group of a group-writable rule file is the private group of
//! its owner (P008 batch 2b-F, audit F4).
//!
//! The rule is Debian's "user-group-modes" rule for OpenSSH's `StrictModes`:
//! a file that is writable by its group is as safe as one that is not when
//! nobody but its owner is in that group. Here the group must be the owner's
//! primary group, it must list no supplementary member other than the owner,
//! and no other user may have it as primary group. When the user or group
//! database cannot be read, the group does not count as private.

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

/// The system user and group databases (`getpwent`, `getgrent`, through
/// NSS where the platform has it).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemGroups;

/// Serialises the enumerations: `getpwent` and `getgrent` keep one cursor
/// per process.
static ENUMERATION: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

impl GroupDb for SystemGroups {
    fn facts(&self, uid: u32, gid: u32) -> Option<GroupFacts> {
        let _held = ENUMERATION.lock();
        let (owner, other_primary_users) = scan_users(uid, gid)?;
        let (owner_name, owner_primary_gid) = owner?;
        let members = scan_group(gid)?;
        Some(GroupFacts {
            owner_name,
            owner_primary_gid,
            members,
            other_primary_users,
        })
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

/// One pass over the user database: the owner's name and primary group,
/// when found, and whether another user has `gid` as primary group. `None`
/// when the pass ended with an error.
fn scan_users(uid: u32, gid: u32) -> Option<(Option<(OsString, u32)>, bool)> {
    let mut owner = None;
    let mut others = false;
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
        // SAFETY: `entry` is non-null and points to a passwd record.
        let record = unsafe { &*entry };
        if record.pw_uid == uid {
            if !record.pw_name.is_null() {
                // SAFETY: `pw_name` is non-null and NUL-terminated.
                owner = Some((unsafe { os_string(record.pw_name) }, record.pw_gid));
            }
        } else if record.pw_gid == gid {
            others = true;
        }
    };
    // SAFETY: closes the cursor opened above.
    unsafe { libc::endpwent() };
    clean.then_some((owner, others))
}

/// One pass over the group database: the supplementary members of `gid`.
/// `None` when the group was not found or the pass ended with an error.
fn scan_group(gid: u32) -> Option<Vec<OsString>> {
    let mut members = None;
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
        // SAFETY: `entry` is non-null and points to a group record.
        let record = unsafe { &*entry };
        if record.gr_gid != gid || members.is_some() {
            continue;
        }
        let mut names = Vec::new();
        let mut at = record.gr_mem;
        // SAFETY: `gr_mem` is a NULL-terminated array of NUL-terminated
        // strings (or itself NULL), valid until the next call.
        unsafe {
            while !at.is_null() && !(*at).is_null() {
                names.push(os_string(*at));
                at = at.add(1);
            }
        }
        members = Some(names);
    };
    // SAFETY: closes the cursor opened above.
    unsafe { libc::endgrent() };
    if clean { members } else { None }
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

    #[test]
    fn system_databases_answer_for_this_process() {
        // The answer depends on the host; it must only not hang or crash,
        // and a gid nobody has is never private.
        let uid = prx_sd_safefs::fsat::effective_uid();
        let _ = SystemGroups.facts(uid, 0);
        assert!(!is_private_group(&SystemGroups, uid, 0x7ffe_fffe));
    }
}
