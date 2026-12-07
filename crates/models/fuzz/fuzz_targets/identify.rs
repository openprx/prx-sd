//! Identification over arbitrary bytes, the whole input as one object.
#![no_main]

use libfuzzer_sys::fuzz_target;
use prx_sd_models::detect::identify;

fuzz_target!(|data: &[u8]| {
    let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
    let id = identify(data, size, Some("model.bin"));
    assert_eq!(id.polyglot, id.families.len() >= 2);
});
