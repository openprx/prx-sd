#![no_main]
use libfuzzer_sys::fuzz_target;
use prx_sd_signatures::formats::{hdb, ldb, ndb};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = hdb::parse_hdb(text);
    let _ = hdb::parse_hsb(text);
    let _ = hdb::decode_hex(text);
    let _ = ndb::parse_ndb(text);
    let _ = ndb::parse_hex_pattern(text);
    let _ = ldb::parse_ldb(text);
});
