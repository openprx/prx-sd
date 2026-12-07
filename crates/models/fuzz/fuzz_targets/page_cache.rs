//! Page cache reads against a slice: every read equals the slice bytes or fails.
#![no_main]

use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use prx_sd_models::budget::{Budget, BudgetLimits, StepCaps};
use prx_sd_models::source::{PageCache, SliceSource};

fuzz_target!(|data: &[u8]| {
    let Some((ops, object)) = data.split_at_checked(data.len().min(64)) else {
        return;
    };
    let budget = Budget::new(BudgetLimits::from_engine_limits(
        Instant::now() + Duration::from_secs(5),
        64 << 20,
        0,
        StepCaps::DEFAULT,
    ));
    let src = SliceSource::new(object.to_vec(), "fuzz");
    let Ok(mut cache) = PageCache::new(&src, &budget) else {
        return;
    };
    for op in ops.chunks_exact(4) {
        let Ok(word) = <[u8; 4]>::try_from(op) else {
            continue;
        };
        let off = u64::from(u32::from_le_bytes(word) % 4_000_000);
        let mut buf = [0u8; 8];
        if cache.read(off, &mut buf).is_ok() {
            let start = usize::try_from(off).unwrap_or(usize::MAX);
            assert_eq!(object.get(start..start.saturating_add(8)), Some(&buf[..]));
        }
    }
});
