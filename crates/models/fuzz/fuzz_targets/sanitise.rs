//! Sanitisation: the output never holds a control, bidi, separator or tag
//! character, respects its cap, and lazy decoding matches lossy decoding.
#![no_main]

use libfuzzer_sys::fuzz_target;
use prx_sd_models::finding::{LengthCap, sanitise_bytes};

fuzz_target!(|data: &[u8]| {
    let out = sanitise_bytes(data, LengthCap::Chars(160));
    assert!(out.chars().count() <= 160);
    assert!(!out.chars().any(|c| c.is_control()
        || ('\u{202A}'..='\u{202E}').contains(&c)
        || ('\u{2066}'..='\u{2069}').contains(&c)
        || ('\u{2028}'..='\u{2029}').contains(&c)
        || ('\u{E0000}'..='\u{E007F}').contains(&c)
        || c == '\u{061C}'));
    // Lazy decoding gives what whole-input lossy decoding gives.
    let whole = prx_sd_models::finding::sanitise(&String::from_utf8_lossy(data), LengthCap::Chars(160));
    assert_eq!(sanitise_bytes(data, LengthCap::Chars(160)), whole);
    let out = sanitise_bytes(data, LengthCap::Bytes(256));
    assert!(out.len() <= 256);
});
