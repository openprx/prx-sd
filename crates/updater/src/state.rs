//! The update state `sets/state.json` (`prx-sd-update-state/1`) and the
//! per-kind second copy of the floors `sets/<kind>/floor.json`
//! (P007-update-format 6.2).
//!
//! Not signed: `sets/` is protected by the data-directory ownership rules.
//! Every write is temporary file, `fsync`, rename, `fsync` of the directory.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::SetKind;
use crate::grammar::{Serial, format_time, hex, parse_hex32, parse_time};
use crate::json::{UniqueMap, parse_strict};
use crate::keys::RoleFloors;

const SCHEMA: &str = "prx-sd-update-state/1";
/// Largest state or floor file read.
pub const STATE_MAX: u64 = 64 * 1024;
/// Most serials kept in `blocked`.
pub const MAX_BLOCKED: usize = 8;
/// Most earlier sets kept on disk.
pub const MAX_KEPT: usize = 2;

/// The operation a pending record belongs to (6.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    Update,
    Reinstall,
    Rollback,
}

/// Written before every pointer switch (6.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub op: Op,
    pub serial: Serial,
    pub digest: [u8; 32],
    pub previous_current: Option<Serial>,
    pub epoch: u32,
    pub force: bool,
}

/// A per-kind clock floor and the key epoch it was set under (6.2, R3-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeFloor {
    pub value: DateTime<Utc>,
    pub epoch: u32,
}

/// The state of one kind.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KindState {
    pub current: Option<Serial>,
    pub current_epoch: Option<u32>,
    pub kept: Vec<Serial>,
    pub highest_accepted: Option<Serial>,
    pub highest_digest: Option<[u8; 32]>,
    pub epoch_floor: Option<u32>,
    pub blocked: Vec<Serial>,
    pub pending: Option<Pending>,
    pub time_floor: Option<TimeFloor>,
    pub last_check: Option<DateTime<Utc>>,
    pub last_success: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

impl KindState {
    /// Adds `serial` to `blocked`, dropping the oldest entry past the cap.
    pub fn block(&mut self, serial: Serial) {
        if !self.blocked.contains(&serial) {
            self.blocked.push(serial);
        }
        while self.blocked.len() > MAX_BLOCKED {
            self.blocked.remove(0);
        }
    }

    /// Raises the time floor to `max(value, min(created, wall))`, or
    /// replaces it on an epoch advance (6.2).
    pub fn raise_time_floor(&mut self, created: DateTime<Utc>, wall: DateTime<Utc>, epoch: u32, advance: bool) {
        let candidate = created.min(wall);
        self.time_floor = Some(match self.time_floor {
            Some(old) if !advance => TimeFloor {
                value: old.value.max(candidate),
                epoch: old.epoch.max(epoch),
            },
            _ => TimeFloor {
                value: candidate,
                epoch,
            },
        });
    }
}

/// The whole state file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct State {
    pub kinds: BTreeMap<SetKind, KindState>,
    pub releases_epoch_floor: Option<u32>,
}

impl State {
    pub fn kind(&self, kind: SetKind) -> KindState {
        self.kinds.get(&kind).cloned().unwrap_or_default()
    }

    pub fn kind_mut(&mut self, kind: SetKind) -> &mut KindState {
        self.kinds.entry(kind).or_default()
    }

    /// The role floors for consumers (6.2): for `Signatures` the minimum of
    /// the epoch floors of `signatures` and `models` among kinds with an
    /// installed set.
    pub fn role_floors(&self) -> RoleFloors {
        let installed_floor = |k: SetKind| {
            self.kinds
                .get(&k)
                .filter(|s| s.current.is_some())
                .and_then(|s| s.epoch_floor)
        };
        let signatures = match (installed_floor(SetKind::Signatures), installed_floor(SetKind::Models)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        RoleFloors {
            signatures,
            trust: installed_floor(SetKind::TrustData),
            releases: self.releases_epoch_floor,
        }
    }

    /// The global time floor: the largest per-kind value (derived).
    pub fn global_time_floor(&self) -> Option<DateTime<Utc>> {
        self.kinds.values().filter_map(|s| s.time_floor.map(|t| t.value)).max()
    }

    /// `expiry_now(kind, epoch)` (6.10.1): the wall clock raised by the
    /// time floor of every kind of the same role whose floor epoch is at
    /// least `epoch`.
    pub fn expiry_now(&self, kind: SetKind, epoch: u32, wall: DateTime<Utc>) -> DateTime<Utc> {
        self.kinds
            .iter()
            .filter(|(k, _)| k.role() == kind.role())
            .filter_map(|(_, s)| s.time_floor)
            .filter(|t| t.epoch >= epoch)
            .map(|t| t.value)
            .fold(wall, DateTime::max)
    }

    pub fn to_json(&self) -> Vec<u8> {
        let wire = StateWire {
            schema: SCHEMA.to_string(),
            kinds: UniqueMap(
                self.kinds
                    .iter()
                    .map(|(k, s)| (k.as_str().to_string(), KindWire::from_state(s)))
                    .collect(),
            ),
            releases_epoch_floor: self.releases_epoch_floor,
        };
        let mut out = serde_json::to_vec_pretty(&wire).unwrap_or_default();
        out.push(b'\n');
        out
    }

    pub fn from_json(bytes: &[u8]) -> Option<Self> {
        let wire: StateWire = parse_strict(bytes)?;
        if wire.schema != SCHEMA {
            return None;
        }
        let mut kinds = BTreeMap::new();
        for (name, k) in wire.kinds.0 {
            kinds.insert(SetKind::parse(&name)?, k.into_state()?);
        }
        Some(Self {
            kinds,
            releases_epoch_floor: wire.releases_epoch_floor,
        })
    }
}

/// The floors of one kind (`floor.json`, FU-4).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Floors {
    pub highest_accepted: Option<Serial>,
    pub highest_digest: Option<[u8; 32]>,
    pub epoch_floor: Option<u32>,
    pub blocked: Vec<Serial>,
    pub time_floor: Option<TimeFloor>,
}

impl Floors {
    pub fn of(state: &KindState) -> Self {
        Self {
            highest_accepted: state.highest_accepted,
            highest_digest: state.highest_digest,
            epoch_floor: state.epoch_floor,
            blocked: state.blocked.clone(),
            time_floor: state.time_floor,
        }
    }

    pub fn to_json(&self) -> Vec<u8> {
        let wire = FloorWire {
            highest_accepted: self.highest_accepted.map(Serial::get),
            highest_digest: self.highest_digest.map(|d| hex(&d)),
            epoch_floor: self.epoch_floor,
            blocked: self.blocked.iter().map(|s| s.get()).collect(),
            time_floor: self.time_floor.map(TimeFloorWire::from_floor),
        };
        let mut out = serde_json::to_vec_pretty(&wire).unwrap_or_default();
        out.push(b'\n');
        out
    }

    pub fn from_json(bytes: &[u8]) -> Option<Self> {
        let wire: FloorWire = parse_strict(bytes)?;
        Some(Self {
            highest_accepted: opt_serial(wire.highest_accepted).ok()?,
            highest_digest: opt_digest(wire.highest_digest.as_deref()).ok()?,
            epoch_floor: wire.epoch_floor,
            blocked: serials(&wire.blocked)?,
            time_floor: match wire.time_floor {
                None => None,
                Some(t) => Some(t.into_floor()?),
            },
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateWire {
    schema: String,
    kinds: UniqueMap<String, KindWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    releases_epoch_floor: Option<u32>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KindWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current_epoch: Option<u32>,
    #[serde(default)]
    kept: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    highest_accepted: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    highest_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    epoch_floor: Option<u32>,
    #[serde(default)]
    blocked: Vec<u64>,
    #[serde(default)]
    pending: Option<PendingWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    time_floor: Option<TimeFloorWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_check: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_success: Option<String>,
    #[serde(default)]
    last_error: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingWire {
    op: Op,
    serial: u64,
    digest: String,
    previous_current: Option<u64>,
    epoch: u32,
    force: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TimeFloorWire {
    value: String,
    epoch: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FloorWire {
    highest_accepted: Option<u64>,
    highest_digest: Option<String>,
    epoch_floor: Option<u32>,
    blocked: Vec<u64>,
    time_floor: Option<TimeFloorWire>,
}

impl TimeFloorWire {
    fn from_floor(t: TimeFloor) -> Self {
        Self {
            value: format_time(t.value),
            epoch: t.epoch,
        }
    }

    fn into_floor(self) -> Option<TimeFloor> {
        Some(TimeFloor {
            value: parse_time(&self.value)?,
            epoch: self.epoch,
        })
    }
}

/// A present value that does not parse.
struct Bad;

fn opt_serial(v: Option<u64>) -> Result<Option<Serial>, Bad> {
    v.map(|v| Serial::new(v).ok_or(Bad)).transpose()
}

fn opt_digest(v: Option<&str>) -> Result<Option<[u8; 32]>, Bad> {
    v.map(|v| parse_hex32(v).ok_or(Bad)).transpose()
}

fn opt_time(v: Option<&str>) -> Result<Option<DateTime<Utc>>, Bad> {
    v.map(|v| parse_time(v).ok_or(Bad)).transpose()
}

fn serials(v: &[u64]) -> Option<Vec<Serial>> {
    v.iter().map(|&s| Serial::new(s)).collect()
}

impl KindWire {
    fn from_state(s: &KindState) -> Self {
        Self {
            current: s.current.map(Serial::get),
            current_epoch: s.current_epoch,
            kept: s.kept.iter().map(|k| k.get()).collect(),
            highest_accepted: s.highest_accepted.map(Serial::get),
            highest_digest: s.highest_digest.map(|d| hex(&d)),
            epoch_floor: s.epoch_floor,
            blocked: s.blocked.iter().map(|k| k.get()).collect(),
            pending: s.pending.as_ref().map(|p| PendingWire {
                op: p.op,
                serial: p.serial.get(),
                digest: hex(&p.digest),
                previous_current: p.previous_current.map(Serial::get),
                epoch: p.epoch,
                force: p.force,
            }),
            time_floor: s.time_floor.map(TimeFloorWire::from_floor),
            last_check: s.last_check.map(format_time),
            last_success: s.last_success.map(format_time),
            last_error: s.last_error.clone(),
        }
    }

    fn into_state(self) -> Option<KindState> {
        let pending = match self.pending {
            None => None,
            Some(p) => Some(Pending {
                op: p.op,
                serial: Serial::new(p.serial)?,
                digest: parse_hex32(&p.digest)?,
                previous_current: opt_serial(p.previous_current).ok()?,
                epoch: p.epoch,
                force: p.force,
            }),
        };
        Some(KindState {
            current: opt_serial(self.current).ok()?,
            current_epoch: self.current_epoch,
            kept: serials(&self.kept)?,
            highest_accepted: opt_serial(self.highest_accepted).ok()?,
            highest_digest: opt_digest(self.highest_digest.as_deref()).ok()?,
            epoch_floor: self.epoch_floor,
            blocked: serials(&self.blocked)?,
            pending,
            time_floor: match self.time_floor {
                None => None,
                Some(t) => Some(t.into_floor()?),
            },
            last_check: opt_time(self.last_check.as_deref()).ok()?,
            last_success: opt_time(self.last_success.as_deref()).ok()?,
            last_error: self.last_error,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> DateTime<Utc> {
        parse_time(s).unwrap()
    }

    #[test]
    fn state_round_trips() {
        let mut state = State::default();
        let k = state.kind_mut(SetKind::Signatures);
        k.current = Serial::new(20_261_208_120_000);
        k.current_epoch = Some(1);
        k.kept = vec![Serial::new(20_261_207_120_000).unwrap()];
        k.highest_accepted = k.current;
        k.highest_digest = Some([7; 32]);
        k.epoch_floor = Some(1);
        k.pending = Some(Pending {
            op: Op::Rollback,
            serial: Serial::new(20_261_207_120_000).unwrap(),
            digest: [1; 32],
            previous_current: k.current,
            epoch: 1,
            force: true,
        });
        k.time_floor = Some(TimeFloor {
            value: t("2026-12-08T12:00:00Z"),
            epoch: 1,
        });
        k.last_error = Some("x".into());
        let json = state.to_json();
        assert_eq!(State::from_json(&json), Some(state.clone()));
        let floors = Floors::of(&state.kind(SetKind::Signatures));
        assert_eq!(Floors::from_json(&floors.to_json()), Some(floors));
    }

    #[test]
    fn time_floor_raise_and_replace() {
        let mut k = KindState::default();
        k.raise_time_floor(t("2026-12-10T00:00:00Z"), t("2026-12-09T00:00:00Z"), 1, false);
        assert_eq!(k.time_floor.unwrap().value, t("2026-12-09T00:00:00Z"));
        k.raise_time_floor(t("2026-12-08T00:00:00Z"), t("2026-12-11T00:00:00Z"), 1, false);
        assert_eq!(k.time_floor.unwrap().value, t("2026-12-09T00:00:00Z"));
        k.raise_time_floor(t("2026-12-01T00:00:00Z"), t("2026-12-11T00:00:00Z"), 2, true);
        assert_eq!(
            k.time_floor,
            Some(TimeFloor {
                value: t("2026-12-01T00:00:00Z"),
                epoch: 2
            })
        );
    }

    #[test]
    fn duplicate_kind_key_in_state_is_refused() {
        let json = br#"{"schema":"prx-sd-update-state/1","kinds":{"signatures":{},"signatures":{}}}"#;
        assert!(State::from_json(json).is_none());
        let ok = br#"{"schema":"prx-sd-update-state/1","kinds":{"signatures":{}}}"#;
        assert!(State::from_json(ok).is_some());
    }
}
