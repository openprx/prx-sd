#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = prx_sd_parsers::pdf::parse_pdf(data);
    let _ = prx_sd_parsers::pdf::analyze_pdf(data);
});
