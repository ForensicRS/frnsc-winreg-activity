//! `cargo +nightly fuzz run mounted_devices`: a `MountedDevices` value's data.
#![no_main]

use frnsc_winreg_activity::mounted_devices::decode_target;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = decode_target(data);
});
