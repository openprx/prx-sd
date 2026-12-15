//! Origin capture (B0-L6, design 3.9): the records the taint object puts on
//! `origin_ring` (`src/bpf/origin.h`), parsed for the creation journal of
//! `prx_sd_trust::origin`.
//!
//! - [`OriginKind::Created`]: a regular file created by a governed process,
//!   a process running network code, or a process with an origin role
//!   (browser, mail client, archive tool, toolchain), with the creator's
//!   executable identity read in the kernel (the creator may have exited
//!   before userspace looks).
//! - [`OriginKind::XattrSet`] and [`OriginKind::XattrRemoved`]: every change
//!   of `user.xdg.origin.url`, by anyone, with the setter.
//!
//! The byte layout is pinned by the tests below; the reader thread exists
//! only on Linux with the `ebpf` feature.

use crate::taint::ObjKey;

/// `ORIGIN_VAL_MAX`: value bytes carried with a set attribute.
pub const ORIGIN_VAL_MAX: usize = 512;
/// Size of `struct origin_event`.
pub const ORIGIN_EVENT_SIZE: usize = 112 + ORIGIN_VAL_MAX;
/// `origin_counters` index: records dropped because the ring was full.
pub const OC_RING_FULL: u32 = 0;
/// `origin_counters` index: created objects without a key.
pub const OC_NO_KEY: u32 = 1;

/// What a record reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginKind {
    /// `ORIGIN_CREATED`.
    Created,
    /// `ORIGIN_XATTR_SET`.
    XattrSet,
    /// `ORIGIN_XATTR_REMOVED`.
    XattrRemoved,
}

impl OriginKind {
    const fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::Created),
            2 => Some(Self::XattrSet),
            3 => Some(Self::XattrRemoved),
            _ => None,
        }
    }
}

/// The process behind a record (`struct origin_actor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OriginActor {
    /// Its tree, 0 when not governed.
    pub tree_id: u64,
    /// `start_boottime` of its thread-group leader.
    pub start_boottime: u64,
    pub tgid: u32,
    /// `PT_*` flags.
    pub flags: u32,
    /// `entry_proc.id_bits`.
    pub id_word: u32,
    /// Its executable's kernel key, change time and size, when it has one.
    pub exe: Option<(ObjKey, i64, u64)>,
}

/// One record of `origin_ring`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginEvent {
    /// `CLOCK_BOOTTIME` nanoseconds.
    pub ts_ns: u64,
    pub kind: OriginKind,
    /// The object created or changed (kernel key).
    pub obj: ObjKey,
    pub actor: OriginActor,
    /// The attribute's value (at most 511 bytes) for [`OriginKind::XattrSet`].
    pub value: Vec<u8>,
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn i64_at(b: &[u8], at: usize) -> Option<i64> {
    Some(i64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

impl OriginEvent {
    /// Parses a ring record; `None` for a short record or an unknown kind.
    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < ORIGIN_EVENT_SIZE {
            return None;
        }
        let kind = OriginKind::from_u32(u32_at(b, 8)?)?;
        let val_len = usize::try_from(u32_at(b, 12)?).ok()?.min(ORIGIN_VAL_MAX - 1);
        let obj = ObjKey::from_kernel_bytes(b.get(16..40)?)?;
        let exe_ok = u32_at(b, 68)? == 1;
        let exe = if exe_ok {
            Some((
                ObjKey::from_kernel_bytes(b.get(72..96)?)?,
                i64_at(b, 96)?,
                u64_at(b, 104)?,
            ))
        } else {
            None
        };
        let actor = OriginActor {
            tree_id: u64_at(b, 40)?,
            start_boottime: u64_at(b, 48)?,
            tgid: u32_at(b, 56)?,
            flags: u32_at(b, 60)?,
            id_word: u32_at(b, 64)?,
            exe,
        };
        let value = if kind == OriginKind::XattrSet {
            b.get(112..112 + val_len)?.to_vec()
        } else {
            Vec::new()
        };
        Some(Self {
            ts_ns: u64_at(b, 0)?,
            kind,
            obj,
            actor,
            value,
        })
    }
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub use reader::OriginReader;

#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod reader {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::Sender;
    use std::time::Duration;

    use anyhow::{Context as _, Result};
    use libbpf_rs::{MapCore as _, MapFlags, MapHandle};

    use super::{OC_NO_KEY, OC_RING_FULL, OriginEvent};

    /// The thread that reads `origin_ring`.
    pub struct OriginReader {
        running: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
        counters: MapHandle,
    }

    impl OriginReader {
        /// Starts reading `ring` into `tx`.
        pub fn start(ring: MapHandle, counters: MapHandle, tx: Sender<OriginEvent>) -> Result<Self> {
            let running = Arc::new(AtomicBool::new(true));
            let r = Arc::clone(&running);
            let handle = std::thread::Builder::new()
                .name("b0-origin".into())
                .spawn(move || {
                    let mut builder = libbpf_rs::RingBufferBuilder::new();
                    let added = builder.add(&ring, move |data: &[u8]| {
                        if let Some(ev) = OriginEvent::parse(data)
                            && tx.send(ev).is_err()
                        {
                            return 1;
                        }
                        0
                    });
                    if let Err(e) = added {
                        tracing::error!("origin ring not read: {e:#}");
                        return;
                    }
                    let ring = match builder.build() {
                        Ok(ring) => ring,
                        Err(e) => {
                            tracing::error!("origin ring not read: {e:#}");
                            return;
                        }
                    };
                    while r.load(Ordering::Acquire) {
                        if ring.poll(Duration::from_millis(200)).is_err() {
                            break;
                        }
                    }
                })
                .context("spawn the origin reader")?;
            Ok(Self {
                running,
                handle: Some(handle),
                counters,
            })
        }

        /// `(records dropped on a full ring, created objects without a key)`.
        pub fn counters(&self) -> (u64, u64) {
            let read = |idx: u32| {
                self.counters
                    .lookup(&idx.to_ne_bytes(), MapFlags::ANY)
                    .ok()
                    .flatten()
                    .and_then(|v| Some(u64::from_ne_bytes(v.get(..8)?.try_into().ok()?)))
                    .unwrap_or(0)
            };
            (read(OC_RING_FULL), read(OC_NO_KEY))
        }

        /// Stops the thread and waits for it.
        pub fn stop(&mut self) {
            self.running.store(false, Ordering::Release);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    impl Drop for OriginReader {
        fn drop(&mut self) {
            self.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]

    use super::*;

    fn put(b: &mut [u8], at: usize, v: &[u8]) {
        b[at..at + v.len()].copy_from_slice(v);
    }

    fn record(kind: u32, value: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; ORIGIN_EVENT_SIZE];
        put(&mut b, 0, &77u64.to_ne_bytes());
        put(&mut b, 8, &kind.to_ne_bytes());
        put(&mut b, 12, &u32::try_from(value.len()).unwrap_or(0).to_ne_bytes());
        let obj = ObjKey {
            fs: 3,
            generation: 4,
            subvol: 5,
            ino: 6,
        };
        put(&mut b, 16, &obj.to_kernel_bytes());
        put(&mut b, 40, &9u64.to_ne_bytes());
        put(&mut b, 48, &10u64.to_ne_bytes());
        put(&mut b, 56, &11u32.to_ne_bytes());
        put(&mut b, 60, &12u32.to_ne_bytes());
        put(&mut b, 64, &(1u32 << 10).to_ne_bytes());
        put(&mut b, 68, &1u32.to_ne_bytes());
        let exe = ObjKey {
            fs: 3,
            generation: 1,
            subvol: 0,
            ino: 42,
        };
        put(&mut b, 72, &exe.to_kernel_bytes());
        put(&mut b, 96, &(-5i64).to_ne_bytes());
        put(&mut b, 104, &4096u64.to_ne_bytes());
        put(&mut b, 112, value);
        b
    }

    #[test]
    fn records_parse_by_the_kernel_layout() {
        let ev = OriginEvent::parse(&record(2, b"https://example.org/x")).unwrap();
        assert_eq!(ev.ts_ns, 77);
        assert_eq!(ev.kind, OriginKind::XattrSet);
        assert_eq!(ev.obj.ino, 6);
        assert_eq!(ev.actor.tree_id, 9);
        assert_eq!(ev.actor.tgid, 11);
        assert_eq!(ev.actor.id_word, 1 << 10);
        assert_eq!(ev.actor.exe.map(|(k, c, s)| (k.ino, c, s)), Some((42, -5, 4096)));
        assert_eq!(ev.value, b"https://example.org/x");
        let created = OriginEvent::parse(&record(1, b"ignored")).unwrap();
        assert_eq!(created.kind, OriginKind::Created);
        assert!(created.value.is_empty(), "a creation carries no value");
        assert!(OriginEvent::parse(&record(9, b"")).is_none());
        assert!(OriginEvent::parse(&record(1, b"")[..100]).is_none());
        // No executable key: no identity.
        let mut b = record(1, b"");
        put(&mut b, 68, &0u32.to_ne_bytes());
        assert_eq!(OriginEvent::parse(&b).unwrap().actor.exe, None);
    }

    #[test]
    fn value_length_is_capped_at_the_kernel_read() {
        let mut b = record(2, b"");
        put(&mut b, 12, &10_000u32.to_ne_bytes());
        assert_eq!(OriginEvent::parse(&b).unwrap().value.len(), ORIGIN_VAL_MAX - 1);
    }
}
