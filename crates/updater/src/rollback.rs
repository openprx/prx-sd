//! Rollback to the previous set (P007-update-format 6.7) and the explicit
//! recovery entry point for service start (6.6).

use crate::keys::Keyring;
use crate::state::{Op, Pending};
use crate::store::{self, DataDir, Store, check_set, commit_rollback, write_pointer};
use crate::{Clock, KindOutcome, KindResult, SetKind, SystemClock, UpdateError, Warning};

/// Options of a rollback.
#[derive(Clone, Copy)]
pub struct RollbackOptions<'a> {
    /// `--rollback --force`: the target may be a blocked kept set, which the
    /// commit unblocks.
    pub force: bool,
    /// The wall clock.
    pub clock: &'a dyn Clock,
    #[cfg(feature = "test-hooks")]
    pub hooks: crate::TestHooks,
}

impl Default for RollbackOptions<'static> {
    fn default() -> Self {
        Self {
            force: false,
            clock: &SystemClock,
            #[cfg(feature = "test-hooks")]
            hooks: crate::TestHooks::default(),
        }
    }
}

#[cfg(feature = "test-hooks")]
fn hook(opts: &RollbackOptions<'_>, point: crate::FailPoint) -> Result<(), UpdateError> {
    if opts.hooks.fail_at == Some(point) {
        return Err(UpdateError::io_msg("injected failure"));
    }
    Ok(())
}

/// Switches `kind` back to the newest kept set that is not blocked.
///
/// With `force` the target may be blocked. The target must pass 6.9 with
/// today's keys. The set rolled back from is blocked, so no later update reinstalls it without
/// `--force`; floors and the time floor are unchanged. After
/// [`KindResult::RolledBack`] the caller reloads the kind's consumers.
pub fn rollback(
    data_dir: &DataDir,
    keys: &Keyring,
    kind: SetKind,
    opts: &RollbackOptions<'_>,
) -> Result<KindOutcome, UpdateError> {
    let crypto = prx_sd_crypto::crypto().map_err(|_| UpdateError::CryptoUnavailable)?;
    let store = Store::open(data_dir)?;
    let _lock = store.lock()?;
    let wall = opts.clock.now();
    let (mut state, rebuilt) = store.load(crypto, keys, wall)?;
    if rebuilt {
        store.save(&state)?;
    }
    store::recover(&store, &mut state, crypto, keys, wall)?;
    let ks = state.kind(kind);
    let dir = store.kind_dir(kind)?;
    let mut candidates = ks.kept.clone();
    candidates.sort_by(|a, b| b.cmp(a));
    let mut blocked_available = false;
    let mut target = None;
    for serial in candidates {
        let Ok(set) = check_set(&dir, kind, serial, crypto, keys, ks.epoch_floor, None) else {
            continue;
        };
        if ks.blocked.contains(&serial) && !opts.force {
            blocked_available = true;
            continue;
        }
        target = Some(set);
        break;
    }
    let Some(target) = target else {
        return Err(UpdateError::NothingToRollBack { blocked_available });
    };
    let pending = Pending {
        op: Op::Rollback,
        serial: target.serial,
        digest: target.digest,
        previous_current: ks.current,
        epoch: target.epoch,
        force: opts.force,
    };
    state.kind_mut(kind).pending = Some(pending.clone());
    store.save(&state)?;
    #[cfg(feature = "test-hooks")]
    hook(opts, crate::FailPoint::BeforeSwitch)?;
    write_pointer(&dir, target.serial)?;
    #[cfg(feature = "test-hooks")]
    hook(opts, crate::FailPoint::AfterSwitch)?;
    commit_rollback(state.kind_mut(kind), &pending);
    store.save(&state)?;
    tracing::info!(kind = %kind, serial = %target.serial, "rolled back to an earlier set");
    Ok(KindOutcome {
        kind,
        result: KindResult::RolledBack {
            serial: target.serial,
            from: pending.previous_current,
        },
    })
}

/// Crash recovery at service start (6.6): takes the lock, completes or
/// abandons an interrupted switch, and falls back from an unverified set.
pub fn recover(data_dir: &DataDir, keys: &Keyring, clock: &dyn Clock) -> Result<Vec<Warning>, UpdateError> {
    let crypto = prx_sd_crypto::crypto().map_err(|_| UpdateError::CryptoUnavailable)?;
    let store = Store::open(data_dir)?;
    let _lock = store.lock()?;
    let wall = clock.now();
    let (mut state, rebuilt) = store.load(crypto, keys, wall)?;
    if rebuilt {
        store.save(&state)?;
    }
    let warnings = store::recover(&store, &mut state, crypto, keys, wall)?;
    store::remove_staging_leftovers(&store);
    Ok(warnings)
}
