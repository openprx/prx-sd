//! One update run: verification and install order per kind
//! (P007-update-format 6.4 and 6.5).

use std::time::Duration;

use chrono::Duration as Days;
use prx_sd_crypto::{Crypto, CryptoError, HashLabel, KeyId};

use crate::archive::{decompress_capped, download_verified, unpack};
use crate::error::{SigRefusal, UpdateError};
use crate::fsx::{Dir, Entry, random_hex16};
use crate::index::Index;
use crate::keys::Keyring;
use crate::manifest::Manifest;
use crate::net::{ClientInfo, FetchError, Fetcher, UpdateSource};
use crate::state::{KindState, Op, Pending, State};
use crate::store::{
    self, DataDir, INDEX, MANIFEST, SIGNATURE, STAGING_PREFIX, Store, TREE, check_set, commit_install, prune,
    write_pointer,
};
use crate::validate::{Validators, detail, validate};
use crate::{
    Clock, InstallStage, KindOutcome, KindResult, SetKind, SystemClock, UpdateProgress, UpdateReport, Warning,
};

/// Delay before a manifest and signature that failed `BadSignature` are
/// fetched once more (6.4 step 2).
pub const BAD_SIGNATURE_RETRY: Duration = Duration::from_secs(5);

/// Where a test injects a failure (feature `test-hooks`).
#[cfg(feature = "test-hooks")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailPoint {
    /// After the pending record is written, before the pointer switch.
    BeforeSwitch,
    /// After the pointer switch, before the state commit.
    AfterSwitch,
}

/// Test hooks (feature `test-hooks`).
#[cfg(feature = "test-hooks")]
#[derive(Debug, Clone, Copy, Default)]
pub struct TestHooks {
    /// Fail with `Io` at this point; nothing is cleaned up, as after a
    /// crash.
    pub fail_at: Option<FailPoint>,
    /// Pretend the file system of `sets/` has this many bytes free.
    pub free_space: Option<u64>,
    /// One more trusted root (PEM) for the HTTPS client, so a test can run
    /// a loopback TLS mirror. Feature `test-hooks` only.
    pub tls_root_pem: Option<&'static [u8]>,
}

/// Options of an update run.
#[derive(Debug, Clone, Copy)]
pub struct UpdateOptions<'a> {
    /// Stop after the version check (and 7a) and report. Writes nothing to disk.
    pub check_only: bool,
    /// Skip only the `blocked` check.
    pub force: bool,
    /// Re-validate and reinstall even when the offered serial matches the
    /// current serial, without bypassing the `blocked` check.
    pub reinstall_same_serial: bool,
    /// The wall clock.
    pub clock: &'a dyn Clock,
    /// Consumer validators for `trust-data` and `models`.
    pub validators: Validators<'a>,
    /// Delay of the one retry after `BadSignature`.
    pub bad_signature_retry: Duration,
    #[cfg(feature = "test-hooks")]
    pub hooks: TestHooks,
}

impl Default for UpdateOptions<'static> {
    fn default() -> Self {
        Self {
            check_only: false,
            force: false,
            reinstall_same_serial: false,
            clock: &SystemClock,
            validators: Validators::default(),
            bad_signature_retry: BAD_SIGNATURE_RETRY,
            #[cfg(feature = "test-hooks")]
            hooks: TestHooks::default(),
        }
    }
}

impl std::fmt::Debug for dyn Clock + '_ {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Clock")
    }
}

#[cfg(feature = "test-hooks")]
fn hook(opts: &UpdateOptions<'_>, point: FailPoint) -> Result<(), UpdateError> {
    if opts.hooks.fail_at == Some(point) {
        return Err(UpdateError::io_msg("injected failure"));
    }
    Ok(())
}

#[cfg(not(feature = "test-hooks"))]
#[allow(clippy::unnecessary_wraps)] // the same signature as the hooked build
const fn hook(_opts: &UpdateOptions<'_>, _point: FailPoint) -> Result<(), UpdateError> {
    Ok(())
}

#[cfg(not(feature = "test-hooks"))]
#[derive(Clone, Copy)]
enum FailPoint {
    BeforeSwitch,
    AfterSwitch,
}

fn free_space(store: &Store, opts: &UpdateOptions<'_>) -> Option<u64> {
    #[cfg(feature = "test-hooks")]
    if let Some(n) = opts.hooks.free_space {
        return Some(n);
    }
    let _ = opts;
    store.sets.free_space()
}

/// Everything one kind's update needs.
struct Run<'a> {
    crypto: &'a Crypto,
    keys: &'a Keyring,
    store: Option<&'a Store>,
    fetcher: &'a Fetcher,
    client: &'a ClientInfo,
    opts: &'a UpdateOptions<'a>,
    progress: &'a dyn Fn(UpdateProgress),
}

/// Updates the requested kinds, in the order `signatures`, `models`,
/// `trust-data` (section 6).
///
/// Takes the exclusive lock (else [`UpdateError::Busy`]), runs crash
/// recovery, removes leftover staging directories, then runs 6.4 per kind.
/// When `opts.check_only` is true, opens the store read-only and performs zero
/// disk writes. A refusal of one kind is reported in its outcome and does not
/// stop the others.
///
/// After an outcome of [`KindResult::Updated`] the caller reloads the
/// consumers of that kind (6.4 step 20).
pub fn update(
    data_dir: &DataDir,
    keys: &Keyring,
    src: &UpdateSource,
    client: &ClientInfo,
    kinds: &[SetKind],
    opts: &UpdateOptions<'_>,
    progress: &dyn Fn(UpdateProgress),
) -> Result<UpdateReport, UpdateError> {
    let crypto = prx_sd_crypto::crypto().map_err(|_| UpdateError::CryptoUnavailable)?;
    let wall = opts.clock.now();
    let (store_opt, _lock, mut state, mut warnings) = if opts.check_only {
        let store_opt = Store::open_existing(data_dir)?;
        let state = match store_opt.as_ref() {
            Some(s) => s.load(crypto, keys, wall)?.0,
            None => State::default(),
        };
        (store_opt, None, state, Vec::new())
    } else {
        let store = Store::open(data_dir)?;
        let lock = store.lock()?;
        let (mut state, rebuilt) = store.load(crypto, keys, wall)?;
        if rebuilt {
            store.save(&state)?;
        }
        let warnings = store::recover(&store, &mut state, crypto, keys, wall)?;
        store::remove_staging_leftovers(&store);
        (Some(store), Some(lock), state, warnings)
    };
    #[cfg(feature = "test-hooks")]
    let extra_root = opts.hooks.tls_root_pem;
    #[cfg(not(feature = "test-hooks"))]
    let extra_root = None;
    let fetcher = Fetcher::new(src, client, extra_root)?;
    let run = Run {
        crypto,
        keys,
        store: store_opt.as_ref(),
        fetcher: &fetcher,
        client,
        opts,
        progress,
    };
    let mut outcomes = Vec::new();
    for kind in SetKind::RUN_ORDER.into_iter().filter(|k| kinds.contains(k)) {
        (progress)(UpdateProgress::Checking { kind });
        let result = update_kind(&run, &mut state, kind);
        let now = opts.clock.now();
        let ks = state.kind_mut(kind);
        ks.last_check = Some(now);
        let result = match result {
            Ok(r) => {
                ks.last_error = None;
                r
            }
            Err(UpdateError::NoSignedRelease) => {
                ks.last_error = None;
                KindResult::Unavailable
            }
            Err(error) => {
                if error.is_warning() {
                    tracing::warn!(kind = %kind, error = %error, "update refused");
                } else {
                    tracing::info!(kind = %kind, error = %error, "update refused");
                }
                ks.last_error = Some(crate::error::sanitize(&error.to_string()));
                KindResult::Refused { error }
            }
        };
        if !opts.check_only
            && let Some(store) = store_opt.as_ref()
            && let Err(e) = store.save(&state)
        {
            tracing::warn!(error = %e, "could not record the update check");
        }
        outcomes.push(KindOutcome { kind, result });
    }
    let wall = opts.clock.now();
    let skew_floor = state.global_time_floor().is_some_and(|f| wall + Days::hours(24) < f);
    let answered: Vec<&KindOutcome> = outcomes
        .iter()
        .filter(|o| !matches!(o.result, KindResult::Unavailable))
        .collect();
    let all_time_refused = !answered.is_empty()
        && answered.iter().all(|o| {
            matches!(
                o.result,
                KindResult::Refused {
                    error: UpdateError::NotYetValid | UpdateError::Expired
                }
            )
        });
    if skew_floor || all_time_refused {
        warnings.push(Warning::ClockSkew);
    }
    Ok(UpdateReport { outcomes, warnings })
}

/// A manifest that passed signature verification.
struct Verified {
    bytes: Vec<u8>,
    sig: Vec<u8>,
    key_id: KeyId,
}

fn fetch_verified(run: &Run<'_>, kind: SetKind, ks: &KindState) -> Result<Verified, UpdateError> {
    let limits = kind.limits();
    let mut attempt = 0;
    loop {
        let fetched = run.fetcher.manifest(kind, limits.manifest).map_err(|e| match e {
            FetchError::NotFound if ks.highest_accepted.is_some() => UpdateError::SourceMissingKind { kind },
            FetchError::NotFound => UpdateError::NoSignedRelease,
            FetchError::TooLarge => UpdateError::ManifestTooLarge,
            FetchError::Network(m) => UpdateError::network(&m),
        })?;
        let sig = match run.fetcher.signature(kind, &fetched.tag, limits.signature) {
            Ok(sig) => sig,
            Err(FetchError::NotFound | FetchError::TooLarge) => {
                return Err(UpdateError::SignatureRefused {
                    reason: SigRefusal::Malformed,
                });
            }
            Err(FetchError::Network(m)) => return Err(UpdateError::network(&m)),
        };
        match run
            .keys
            .pinned()
            .verify_signed_file(run.crypto, kind.label(), &fetched.bytes, &sig)
        {
            Ok(key_id) => {
                return Ok(Verified {
                    bytes: fetched.bytes,
                    sig,
                    key_id,
                });
            }
            Err(CryptoError::BadSignature) if attempt == 0 => {
                attempt += 1;
                std::thread::sleep(run.opts.bad_signature_retry);
            }
            Err(e) => {
                return Err(UpdateError::SignatureRefused {
                    reason: SigRefusal::from_crypto(e),
                });
            }
        }
    }
}

/// Steps 1 to 20 for one kind.
fn update_kind(run: &Run<'_>, state: &mut State, kind: SetKind) -> Result<KindResult, UpdateError> {
    let ks = state.kind(kind);
    // 1, 2: fetch and verify.
    let verified = fetch_verified(run, kind, &ks)?;
    // 3: epoch.
    let (_, epoch) = run
        .keys
        .epoch_of(&verified.key_id)
        .ok_or(UpdateError::SignatureRefused {
            reason: SigRefusal::KeyNotPinned,
        })?;
    if ks.epoch_floor.is_some_and(|f| epoch < f) {
        return Err(UpdateError::KeyRetired);
    }
    let advance = ks.epoch_floor.is_some_and(|f| epoch > f);
    // 4, 5: parse, kind and product.
    let manifest = Manifest::parse(&verified.bytes, kind)?;
    // 6: time.
    let wall = run.opts.clock.now();
    if manifest.created > wall + Days::hours(24) {
        return Err(UpdateError::NotYetValid);
    }
    if state.expiry_now(kind, epoch, wall) >= manifest.expires {
        return Err(UpdateError::Expired);
    }
    (run.progress)(UpdateProgress::RemoteSet {
        kind,
        serial: manifest.serial,
        created: manifest.created,
        expires: manifest.expires,
        local_serial: ks.current,
    });
    // 7: version.
    if manifest.min_client > run.client.version {
        return Err(UpdateError::ClientTooOld {
            min_client: manifest.min_client.to_string(),
        });
    }
    let serial = manifest.serial;
    if let Some(highest) = ks.highest_accepted
        && !advance
        && serial < highest
    {
        return Err(UpdateError::Rollback {
            offered: serial.get(),
            highest: highest.get(),
        });
    }
    if ks.highest_accepted == Some(serial) && ks.highest_digest != Some(manifest.index.digest) {
        return Err(UpdateError::SerialReuse);
    }
    if ks.blocked.contains(&serial) && !run.opts.force {
        return Err(UpdateError::Blocked { serial: serial.get() });
    }
    if ks.current == Some(serial) {
        if run.opts.check_only {
            return Ok(KindResult::UpToDate { serial });
        }
        if !run.opts.reinstall_same_serial {
            resign_unchanged(run, state, kind, &manifest, &verified, epoch, advance)?;
            return Ok(KindResult::UpToDate { serial });
        }
    }
    if run.opts.check_only {
        return Ok(KindResult::UpdateAvailable {
            serial,
            from: ks.current,
        });
    }
    // 8 onwards.
    install(run, state, kind, &manifest, &verified, epoch)
}

/// Step 7a: a re-signed unchanged manifest of the current set replaces the
/// stored signature file and raises the floors.
fn resign_unchanged(
    run: &Run<'_>,
    state: &mut State,
    kind: SetKind,
    manifest: &Manifest,
    verified: &Verified,
    epoch: u32,
    advance: bool,
) -> Result<(), UpdateError> {
    let Some(store) = run.store else {
        return Ok(());
    };
    let dir = store.kind_dir(kind)?;
    let Some(set_dir) = dir.open_dir(&manifest.serial.dir_name())? else {
        return Ok(());
    };
    let stored = set_dir.read_capped(MANIFEST, kind.limits().manifest)?;
    if stored.as_deref() != Some(verified.bytes.as_slice()) {
        return Ok(());
    }
    let stored_epoch = stored_sig_epoch(run, kind, &set_dir, &verified.bytes);
    if stored_epoch.is_some_and(|e| epoch <= e) {
        return Ok(());
    }
    set_dir.write_atomic(SIGNATURE, &verified.sig)?;
    let wall = run.opts.clock.now();
    let ks = state.kind_mut(kind);
    ks.current_epoch = Some(epoch);
    ks.epoch_floor = Some(ks.epoch_floor.map_or(epoch, |f| f.max(epoch)));
    if advance {
        ks.highest_accepted = Some(manifest.serial);
        ks.highest_digest = Some(manifest.index.digest);
    }
    ks.raise_time_floor(manifest.created, wall, epoch, advance);
    store.save(state)?;
    tracing::info!(kind = %kind, epoch, "stored manifest signature replaced by a newer key's");
    Ok(())
}

/// The epoch of the key that signed a stored `manifest.json.sig`, if it
/// still verifies.
fn stored_sig_epoch(run: &Run<'_>, kind: SetKind, set_dir: &Dir, manifest_bytes: &[u8]) -> Option<u32> {
    let sig = set_dir.read_capped(SIGNATURE, kind.limits().signature).ok()??;
    let id = run
        .keys
        .pinned()
        .verify_signed_file(run.crypto, kind.label(), manifest_bytes, &sig)
        .ok()?;
    run.keys.epoch_of(&id).map(|(_, e)| e)
}

/// Steps 8 to 20.
fn install(
    run: &Run<'_>,
    state: &mut State,
    kind: SetKind,
    manifest: &Manifest,
    verified: &Verified,
    epoch: u32,
) -> Result<KindResult, UpdateError> {
    let store = run
        .store
        .ok_or_else(|| UpdateError::io_msg("store not opened for install"))?;
    let ks = state.kind(kind);
    let dir = store.kind_dir(kind)?;
    let serial = manifest.serial;
    let name = serial.dir_name();
    // 8: plan.
    let op = match check_set(
        &dir,
        kind,
        serial,
        run.crypto,
        run.keys,
        ks.epoch_floor,
        Some(manifest.index.digest),
    ) {
        Ok(existing) => {
            if existing.manifest_bytes == verified.bytes && epoch > existing.epoch {
                existing.dir.write_atomic(SIGNATURE, &verified.sig)?;
            }
            Op::Reinstall
        }
        Err(store::CheckFail::Missing) => Op::Update,
        Err(_) => {
            if !ks.kept.contains(&serial) && Some(serial) != ks.current {
                dir.remove_tree(&name)?;
            }
            Op::Update
        }
    };
    if op == Op::Update {
        let limits = manifest.index.unpacked_size;
        let needed = manifest
            .index
            .size
            .saturating_add(manifest.full.size)
            .saturating_add(limits.saturating_mul(2));
        if free_space(store, run.opts).is_some_and(|free| free < needed) {
            return Err(UpdateError::InsufficientSpace);
        }
        let staging_name = format!("{STAGING_PREFIX}{name}-{}", random_hex16()?);
        let staged = stage(run, kind, manifest, verified, &dir, &staging_name);
        if let Err(e) = staged {
            remove_staging(&dir, &staging_name);
            return Err(e);
        }
        // 15: rename and fsync. A directory still under the name is a kept
        // set that failed 6.9 (step 8 keeps those); it is moved aside
        // under a staging name and replaced by the verified set.
        let aside = if dir.entry(&name)? == Entry::Missing {
            None
        } else {
            let aside = format!("{STAGING_PREFIX}{name}-replaced-{}", random_hex16()?);
            if let Err(e) = dir.rename(&name, &aside) {
                remove_staging(&dir, &staging_name);
                return Err(UpdateError::io(&e));
            }
            Some(aside)
        };
        if let Err(e) = dir.rename(&staging_name, &name) {
            remove_staging(&dir, &staging_name);
            return Err(UpdateError::io(&e));
        }
        dir.sync()?;
        if let Some(aside) = aside {
            remove_staging(&dir, &aside);
        }
    }
    // 16: pending.
    (run.progress)(UpdateProgress::Stage {
        kind,
        stage: InstallStage::Switch,
    });
    let pending = Pending {
        op,
        serial,
        digest: manifest.index.digest,
        previous_current: ks.current,
        epoch,
        force: run.opts.force,
    };
    state.kind_mut(kind).pending = Some(pending.clone());
    store.save(state)?;
    hook(run.opts, FailPoint::BeforeSwitch)?;
    // 17: switch.
    write_pointer(&dir, serial)?;
    hook(run.opts, FailPoint::AfterSwitch)?;
    // 18: commit.
    let wall = run.opts.clock.now();
    let ks = state.kind_mut(kind);
    commit_install(ks, &pending, manifest.created, wall);
    let ks = ks.clone();
    store.save(state)?;
    // 19: prune.
    prune(&dir, &ks);
    tracing::info!(kind = %kind, serial = %serial, "signed set installed");
    Ok(KindResult::Updated {
        serial,
        from: pending.previous_current,
    })
}

/// Steps 9 to 14 in the staging directory `staging_name` of `dir`.
fn stage(
    run: &Run<'_>,
    kind: SetKind,
    manifest: &Manifest,
    verified: &Verified,
    dir: &Dir,
    staging_name: &str,
) -> Result<(), UpdateError> {
    let limits = kind.limits();
    let staging = dir.make_new_dir(staging_name)?;
    staging.set_public(false)?;
    // 9: index download.
    (run.progress)(UpdateProgress::Stage {
        kind,
        stage: InstallStage::Index,
    });
    let index_file = download_verified(
        run.fetcher,
        &manifest.index.tag,
        &manifest.index.name,
        manifest.index.size,
        &manifest.index.sha256,
        &staging,
        "index.json.zst",
        &mut |_| {},
    )?;
    // 10: index digest and parse.
    let index_bytes = decompress_capped(index_file, limits.index_decompressed).ok_or(UpdateError::IndexInvalid)?;
    staging.remove_file("index.json.zst")?;
    let digest = run
        .crypto
        .hash_labeled(HashLabel::Index, &index_bytes)
        .map_err(|_| UpdateError::IndexInvalid)?;
    if digest != manifest.index.digest {
        return Err(UpdateError::IndexInvalid);
    }
    let index = Index::parse(&index_bytes, manifest).map_err(|_| UpdateError::IndexInvalid)?;
    // 11: bundle download, hash confirmed before any parsing.
    let total = manifest.full.size;
    let progress = run.progress;
    let bundle = download_verified(
        run.fetcher,
        &manifest.full.tag,
        &manifest.full.name,
        manifest.full.size,
        &manifest.full.sha256,
        &staging,
        "bundle.tar.zst",
        &mut |received| progress(UpdateProgress::Downloading { kind, received, total }),
    )?;
    // 12: unpack.
    (run.progress)(UpdateProgress::Stage {
        kind,
        stage: InstallStage::Unpack,
    });
    let tree = staging.make_new_dir(TREE)?;
    tree.set_public(true)?;
    unpack(bundle, &tree, kind, &index, manifest.index.unpacked_size)?;
    staging.remove_file("bundle.tar.zst")?;
    // 13: validate.
    (run.progress)(UpdateProgress::Stage {
        kind,
        stage: InstallStage::Validate,
    });
    (run.progress)(UpdateProgress::Verifying { kind });
    validate(kind, &staging, &tree, &index, &run.opts.validators)
        .map_err(|items| UpdateError::ValidationFailed { detail: detail(&items) })?;
    // 14: seal.
    for (file_name, bytes) in [
        (MANIFEST, verified.bytes.as_slice()),
        (SIGNATURE, verified.sig.as_slice()),
        (INDEX, index_bytes.as_slice()),
    ] {
        let mut file = staging.create_new(file_name)?;
        std::io::Write::write_all(&mut file, bytes)?;
        file.sync_all()?;
    }
    sync_tree(&tree, &index)?;
    staging.set_public(true)?;
    staging.sync()?;
    Ok(())
}

/// `fsync` of every directory of the unpacked tree.
fn sync_tree(tree: &Dir, index: &Index) -> Result<(), UpdateError> {
    let mut dirs: Vec<&str> = index
        .files
        .keys()
        .filter_map(|p| p.rsplit_once('/').map(|(d, _)| d))
        .collect();
    dirs.dedup();
    for d in dirs {
        if let Some(dir) = tree.open_path(d)? {
            dir.sync()?;
        }
    }
    tree.sync()?;
    Ok(())
}

/// Removes a staging directory; a failure is logged, and the next run
/// removes the leftover under the lock.
fn remove_staging(dir: &Dir, name: &str) {
    if let Err(e) = dir.remove_tree(name) {
        tracing::warn!(error = %e, "could not remove a staging directory");
    }
}
