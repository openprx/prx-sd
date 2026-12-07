//! The Keras and TensorFlow engine over the HDF5 walker, the JSON config and
//! the protobuf walks: the input is analysed under each route. Every byte
//! charged must be released.
#![no_main]

use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use prx_sd_models::budget::{Budget, BudgetLimits, StepCaps};
use prx_sd_models::facts::Profile;
use prx_sd_models::keras_tf::{analyse_keras_tf_named, analyse_tf_asset};
use prx_sd_models::source::SliceSource;

fuzz_target!(|data: &[u8]| {
    for name in ["m.h5", "config.json", "saved_model.pb", "m.meta", "keras_metadata.pb", "frozen.pb"] {
        let budget = Budget::new(BudgetLimits::from_engine_limits(
            Instant::now() + Duration::from_secs(5),
            256 << 20,
            0,
            StepCaps::DEFAULT,
        ));
        let src = SliceSource::new(data.to_vec(), "fuzz").with_budget(std::sync::Arc::clone(&budget));
        let _ = analyse_keras_tf_named(&src, name, &budget, Profile::Standard);
        let _ = analyse_tf_asset(&src, name, &budget);
        assert_eq!(budget.memory_in_use(), 0);
    }
});
