//! The legacy update-server payload formats: the bincode delta patch and the
//! Ed25519 `[signature][data]` payload.
//!
//! Moved here from `prx-sd-updater` by P007 batch 4, which replaced the
//! client side with the signed set format of P007-update-format. No client in
//! `sd` speaks this protocol; P007 batch 7 removes these routes and this
//! module with them.

pub mod delta;
pub mod verify;
