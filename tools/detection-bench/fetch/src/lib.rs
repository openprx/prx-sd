//! `prx-bench-fetch`, the network side of the detection-quality harness (design P010-H 6, 15).
//!
//! It fetches encrypted archives (`mb`, `os`), pinned clean objects and the signature tarball, and probes the
//! VM's egress filter. It holds no inflate, decryption or tar code (4.4): every archive is checked by the
//! header-only walker and stored as delivered.

// The fetcher is sequential and rate-limited by design (6.2): it runs on a current-thread runtime, so its
// futures never move between threads and need not be `Send`.
#![allow(clippy::future_not_send)]

pub mod clean;
pub mod egress;
pub mod env;
pub mod fat;
pub mod http;
pub mod keyfmt;
pub mod logging;
pub mod mb;
pub mod os;
pub mod partial;
pub mod redact;
pub mod sigs;
pub mod store;
pub mod terms;
pub mod walker;

#[cfg(test)]
mod logcheck;
