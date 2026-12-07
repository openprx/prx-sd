//! The excluded-region check: the first byte gives an extent count, the next
//! 16 bytes per extent its offset and length; the rest of the input is the object.
#![no_main]

use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use prx_sd_models::budget::{Budget, BudgetLimits, StepCaps};
use prx_sd_models::detect::excluded::check_excluded_regions;
use prx_sd_models::source::SliceSource;

fuzz_target!(|data: &[u8]| {
    let Some((&count, rest)) = data.split_first() else {
        return;
    };
    let table_len = usize::from(count % 16) * 16;
    let Some((table, object)) = rest.split_at_checked(table_len) else {
        return;
    };
    let extents: Vec<(u64, u64)> = table
        .chunks_exact(16)
        .filter_map(|c| {
            let (a, b) = c.split_first_chunk::<8>()?;
            let b: [u8; 8] = b.try_into().ok()?;
            Some((u64::from_le_bytes(*a), u64::from_le_bytes(b)))
        })
        .collect();
    let budget = Budget::new(BudgetLimits::from_engine_limits(
        Instant::now() + Duration::from_secs(5),
        64 << 20,
        0,
        StepCaps::DEFAULT,
    ));
    let src = SliceSource::new(object.to_vec(), "fuzz").with_budget(std::sync::Arc::clone(&budget));
    let _ = check_excluded_regions(&src, &budget, &extents, None);
    assert_eq!(budget.memory_in_use(), 0);
});
