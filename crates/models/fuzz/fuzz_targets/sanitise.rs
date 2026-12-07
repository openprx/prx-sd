//! Sanitisation: the output never holds a control or bidi character and
//! respects its cap.
#![no_main]

use libfuzzer_sys::fuzz_target;
use prx_sd_models::finding::{LengthCap, sanitise_bytes};

fuzz_target!(|data: &[u8]| {
    let out = sanitise_bytes(data, LengthCap::Chars(160));
    assert!(out.chars().count() <= 160);
    assert!(
        !out.chars().any(|c| c.is_control()
            || ('\u{202A}'..='\u{202E}').contains(&c)
            || ('\u{2066}'..='\u{2069}').contains(&c))
    );
    let out = sanitise_bytes(data, LengthCap::Bytes(256));
    assert!(out.len() <= 256);
});
