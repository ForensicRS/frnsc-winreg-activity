//! `cargo +nightly fuzz run shimcache`: a hostile `AppCompatCache` value in any layout. No input
//! may panic, hang or yield far more bytes than it holds (entries pointing at one region).
#![no_main]

use frnsc_winreg_activity::shimcache::parse;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (_, entries) = parse(data);
    let bytes: usize = entries
        .iter()
        .filter_map(|e| e.as_ref().ok())
        .map(|e| e.path.len() + e.data.len() + e.package.as_ref().map_or(0, String::len))
        .sum();
    assert!(
        bytes <= data.len() * 4,
        "{bytes} bytes out of a {} byte cache",
        data.len()
    );
});
