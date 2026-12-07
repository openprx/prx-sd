#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = prx_sd_parsers::office::parse_office(data);
    let _ = prx_sd_parsers::office::analyze_office(data);
});
