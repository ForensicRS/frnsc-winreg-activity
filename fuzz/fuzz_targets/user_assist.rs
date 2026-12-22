//! `cargo +nightly fuzz run user_assist`: a UserAssist value's data and name.
#![no_main]

use frnsc_winreg_activity::user_assist::{decode_data, rot13};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = decode_data(data);
    let name = String::from_utf8_lossy(data);
    assert_eq!(rot13(&rot13(&name)), name);
});
