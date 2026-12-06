//! Descriptor-relative file operations for privileged processes.
//!
//! A process running as root that writes, renames or deletes a file under a
//! directory another user can change must not resolve the same path twice:
//! between two lookups the other user can swap any component they control
//! for a symbolic link and redirect the second lookup anywhere. This crate
//! walks a path once, from an open `/`, one component at a time with
//! directory descriptors, and offers primitives that act relative to the
//! descriptors that were checked ([`fsat`]).
//!
//! Symbolic links on the way are followed only inside a *trusted* directory:
//! owned by root or by the effective user, not writable by group or others,
//! and on a file system whose ownership claims are believed (not mounted
//! `nosuid`, not FUSE, not `MNT_IGNORE_OWNERSHIP` on macOS). Everywhere else,
//! and whenever the link is dangling, the walk refuses. See [`fsat`] for the
//! rules and the residual risks.
//!
//! [`ops`], [`error`] and [`stamp`] exist on every platform: other crates call the
//! helpers in [`ops`] instead of path-based `std::fs` functions. The walker,
//! and the mount check are Unix only (the hooks exist everywhere, for the
//! vault key ladder of design 15.4a); on other platforms [`ops`]
//! is implemented with path-based calls and is not hardened.
//!
//! The crate contains no `unsafe` code: every system call goes through the
//! safe API of `rustix`, and descriptors are owned as [`std::fs::File`].
//! Path-based `std::fs` and `rustix::fs` functions are refused by the
//! path-call check (P002 batch 1e design 13.9) for the whole crate.
#![deny(clippy::disallowed_methods)]

pub mod error;
#[cfg(unix)]
pub mod fsat;
pub mod hook;
#[cfg(unix)]
pub mod mount;
pub mod ops;
pub mod stamp;

pub use stamp::FileStamp;
