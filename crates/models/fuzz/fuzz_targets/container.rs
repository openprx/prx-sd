//! The container engine: analysis of the input in every profile, then the
//! unpack into a sink that only counts. Every byte charged must be released.
#![no_main]

use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use prx_sd_models::budget::{Budget, BudgetLimits, Limit, StepCaps};
use prx_sd_models::container::{ChildHint, ChildSink, analyse_container, unpack_container};
use prx_sd_models::facts::Profile;
use prx_sd_models::source::SliceSource;

#[derive(Default)]
struct Counting {
    bytes: u64,
}

impl ChildSink for Counting {
    fn child(&mut self, _: &str, _: Option<ChildHint>, _: Option<u64>, bytes: &[u8]) -> Result<(), Limit> {
        self.bytes = self.bytes.saturating_add(bytes.len() as u64);
        Ok(())
    }

    fn begin(&mut self, _: &str, _: Option<ChildHint>, _: Option<u64>) -> Result<(), Limit> {
        Ok(())
    }

    fn write(&mut self, chunk: &[u8]) -> Result<(), Limit> {
        self.bytes = self.bytes.saturating_add(chunk.len() as u64);
        Ok(())
    }

    fn end(&mut self) -> Result<(), Limit> {
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    for profile in [Profile::Quick, Profile::Deep] {
        let budget = Budget::new(BudgetLimits::from_engine_limits(
            Instant::now() + Duration::from_secs(5),
            256 << 20,
            0,
            StepCaps::DEFAULT,
        ));
        let src = SliceSource::new(data.to_vec(), "fuzz").with_budget(std::sync::Arc::clone(&budget));
        let analysis = analyse_container(&src, &budget, profile);
        let mut sink = Counting::default();
        let _ = unpack_container(&src, &budget, &analysis.facts, &mut sink);
        assert_eq!(budget.memory_in_use(), 0);
    }
});
