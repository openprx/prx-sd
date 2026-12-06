#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // libfuzzer-sys aborts from its panic hook on any panic, even one the
    // product catches. `parse_macho` is the guarded entry point `sd` uses: it
    // turns a goblin panic into an error. Silence the hook only around that
    // call, so the target reports what would really crash or hang `sd`
    // (abort, out-of-memory, timeout) and not a panic the product contains.
    let fuzz_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let _ = prx_sd_parsers::macho::parse_macho(data);
    std::panic::set_hook(fuzz_hook);
});
