//! The catalogue loader over arbitrary text: it refuses or loads, never panics.
#![no_main]

use libfuzzer_sys::fuzz_target;
use prx_sd_models::catalogue::Catalogue;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Catalogue::from_toml_str(text);
    }
});
