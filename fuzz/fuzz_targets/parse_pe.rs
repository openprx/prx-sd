#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = prx_sd_parsers::pe::parse_pe(data);
});
