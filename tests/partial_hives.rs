//! Partial or odd hive sets must not read as "nothing there".

use forensic_rs::prelude::testing::TestingRegistry;
use forensic_rs::prelude::*;
use frnsc_winreg_activity::autostarts::read_autostarts;
use frnsc_winreg_activity::ifeo::read_ifeo;
use frnsc_winreg_activity::usb_devices::read_usb_devices;
use frnsc_winreg_activity::user_assist::{read_user_assist, rot13};

const DEVICE: &str = "Disk&Ven_A&Prod_B&Rev_1";
const VOLUME: &str = "{6f1c5b2e-0000-0000-0000-100000000000}";
const ENUM: &str = r"HKLM\SYSTEM\CurrentControlSet\Enum";

fn errors<T>(results: &[ForensicResult<T>]) -> usize {
    results.iter().filter(|r| r.is_err()).count()
}

/// An offline reader names a user hive it can't map to a profile after its file.
#[test]
fn user_hives_without_a_sid_are_read() {
    let mut reg = TestingRegistry::empty();
    let mut data = vec![0u8; 72];
    data[4] = 1;
    reg.add_value(
        r"HKU\alice\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{G}\Count",
        &rot13(r"C:\a.exe"),
        RegValue::Binary(data),
    );
    reg.add_key(&format!(r"{ENUM}\USBSTOR\{DEVICE}\S1&0"));
    reg.add_value(
        r"HKLM\SYSTEM\MountedDevices",
        &format!(r"\??\Volume{VOLUME}"),
        RegValue::Binary(
            format!(r"_??_USBSTOR#{DEVICE}#S1&0#{{x}}")
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect(),
        ),
    );
    reg.add_key(&format!(
        r"HKU\alice\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\{VOLUME}"
    ));
    reg.add_key(r"HKLM\SOFTWARE");

    let entries: Vec<_> = read_user_assist(&reg)
        .into_iter()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].user_sid, "alice");
    let devices: Vec<_> = read_usb_devices(&reg)
        .into_iter()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(devices[0].users.len(), 1);
    assert_eq!(devices[0].users[0].sid, "alice");
}

#[test]
fn one_serial_under_two_vendor_ids_gives_neither() {
    let mut reg = TestingRegistry::empty();
    reg.add_key(r"HKLM\SOFTWARE");
    reg.add_key(&format!(r"{ENUM}\USBSTOR\{DEVICE}\0001&0"));
    reg.add_key(&format!(r"{ENUM}\USB\VID_0781&PID_5567\0001"));
    reg.add_key(&format!(r"{ENUM}\USB\VID_1111&PID_2222\0001"));
    let results = read_usb_devices(&reg);
    assert_eq!(errors(&results), 1, "{results:?}");
    let device = results.into_iter().find_map(Result::ok).unwrap();
    assert_eq!((device.vid, device.pid), (None, None));
    assert_eq!(device.sources.len(), 1, "{:?}", device.sources);
}

#[test]
fn a_hive_that_is_not_loaded_is_an_error() {
    let mut software_only = TestingRegistry::empty();
    software_only.add_key(r"HKLM\SOFTWARE");
    assert_eq!(errors(&read_usb_devices(&software_only)), 1);
    assert_eq!(errors(&read_autostarts(&software_only)), 1);
    assert_eq!(errors(&read_ifeo(&software_only)), 0);

    let mut system_only = TestingRegistry::empty();
    system_only.add_key(&format!(r"{ENUM}\USBSTOR\{DEVICE}\S1&0"));
    assert_eq!(errors(&read_usb_devices(&system_only)), 1);
    assert_eq!(errors(&read_autostarts(&system_only)), 1);
    assert_eq!(errors(&read_ifeo(&system_only)), 1);
}
