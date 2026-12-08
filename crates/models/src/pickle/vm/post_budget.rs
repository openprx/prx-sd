// Adapted from promptfoo/modelaudit packages/modelaudit-picklescan/rust/src/post_budget.rs at 8d394c4 (MIT). See THIRD_PARTY_NOTICES.md.
//! Bounded raw scan for global references after the opcode budget ran out.
//!
//! When the VM stops at a step or depth cap, the rest of the payload is not
//! interpreted, but a malicious import placed after a long benign prefix must
//! still be seen. This scan looks for the two byte shapes that name a global
//! without decoding opcodes: a protocol 0 `GLOBAL` (`c<module>\n<name>\n`) and
//! two `SHORT_BINUNICODE` strings followed by `STACK_GLOBAL`. What it finds is
//! judged as an import; the analysis stays incomplete.

use crate::budget::{Budget, Limit};

/// Bytes scanned after the budget stop (`ModelAudit` `POST_BUDGET_GLOBAL_SCAN_BYTES`).
pub const SCAN_BYTES: usize = 100 * 1024 * 1024;
/// References kept.
const MAX_REFS: usize = 4096;
/// Longest module or name accepted.
const MAX_IDENT: usize = 256;
/// Bytes between two deadline checks.
const CHECK_EVERY: usize = 1 << 20;

/// A global reference found by the raw scan; `offset` is relative to the scanned tail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRef {
    pub module: String,
    pub name: String,
    pub offset: usize,
}

fn ident(bytes: &[u8]) -> Option<String> {
    let ok = !bytes.is_empty()
        && bytes.len() <= MAX_IDENT
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.');
    ok.then(|| String::from_utf8_lossy(bytes).into_owned())
}

/// `c<module>\n<name>\n` at `at`.
fn protocol0(tail: &[u8], at: usize) -> Option<(String, String)> {
    let rest = tail.get(at..)?.strip_prefix(b"c")?;
    let window = rest.get(..rest.len().min(MAX_IDENT.saturating_mul(2).saturating_add(2)))?;
    let mut parts = window.splitn(3, |&b| b == b'\n');
    let module = ident(parts.next()?)?;
    let name = ident(parts.next()?)?;
    parts.next()?;
    Some((module, name))
}

/// `SHORT_BINUNICODE module, [MEMOIZE], SHORT_BINUNICODE name, [MEMOIZE], STACK_GLOBAL` at `at`.
fn stack_global(tail: &[u8], at: usize) -> Option<(String, String)> {
    let short = |pos: usize| -> Option<(&[u8], usize)> {
        let (&op, rest) = tail.get(pos..)?.split_first()?;
        if op != 0x8c {
            return None;
        }
        let (&len, rest) = rest.split_first()?;
        let len = usize::from(len);
        let text = rest.get(..len)?;
        let mut next = pos.saturating_add(2).saturating_add(len);
        if tail.get(next) == Some(&0x94) {
            next = next.saturating_add(1);
        }
        Some((text, next))
    };
    let (module, next) = short(at)?;
    let (name, next) = short(next)?;
    (tail.get(next) == Some(&0x93)).then_some(())?;
    Some((ident(module)?, ident(name)?))
}

/// Scans at most [`SCAN_BYTES`] of `tail`.
pub fn scan(tail: &[u8], budget: &Budget) -> Result<Vec<RawRef>, Limit> {
    let tail = tail.get(..tail.len().min(SCAN_BYTES)).unwrap_or(tail);
    let mut found = Vec::new();
    for (at, &b) in tail.iter().enumerate() {
        if at % CHECK_EVERY == 0 && at > 0 {
            budget.check()?;
        }
        let hit = match b {
            b'c' => protocol0(tail, at),
            0x8c => stack_global(tail, at),
            _ => None,
        };
        if let Some((module, name)) = hit {
            found.push(RawRef {
                module,
                name,
                offset: at,
            });
            if found.len() >= MAX_REFS {
                break;
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::budget::{BudgetLimits, StepCaps};

    #[test]
    fn finds_both_reference_shapes() {
        let budget = Budget::new(BudgetLimits::from_engine_limits(
            Instant::now() + Duration::from_mins(1),
            1 << 30,
            0,
            StepCaps::DEFAULT,
        ));
        let mut tail = b"K\x01K\x02cos\nsystem\n".to_vec();
        tail.extend_from_slice(b"\x8c\x02os\x94\x8c\x05popen\x94\x93");
        tail.extend_from_slice(b"\x8c\x02os\x8c\x05popenX");
        let found = scan(&tail, &budget).unwrap();
        let names: Vec<(&str, &str, usize)> = found
            .iter()
            .map(|r| (r.module.as_str(), r.name.as_str(), r.offset))
            .collect();
        assert_eq!(names, vec![("os", "system", 4), ("os", "popen", 15)]);
    }
}
