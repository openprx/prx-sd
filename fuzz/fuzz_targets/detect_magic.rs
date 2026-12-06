#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let file_type = prx_sd_parsers::detect_file_type(data);
    let _ = prx_sd_parsers::archive::detect_archive_format(data);
    // The unified entry point: detection then the matching parser.
    let _ = prx_sd_parsers::parse(data, file_type);
    let _ = prx_sd_parsers::shannon_entropy(data);
});
