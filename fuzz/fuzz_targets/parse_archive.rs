#![no_main]
use libfuzzer_sys::fuzz_target;
use prx_sd_parsers::ArchiveFormat;
use prx_sd_parsers::archive::{extract_archive, inspect_archive};

const FORMATS: [ArchiveFormat; 5] = [
    ArchiveFormat::Zip,
    ArchiveFormat::Gzip,
    ArchiveFormat::Tar,
    ArchiveFormat::TarGz,
    ArchiveFormat::SevenZip,
];

fuzz_target!(|data: &[u8]| {
    for format in FORMATS {
        let _ = inspect_archive(data, format);
        let _ = extract_archive(data, format, 3);
    }
});
