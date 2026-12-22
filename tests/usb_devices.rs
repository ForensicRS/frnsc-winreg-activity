use std::sync::Arc;

use forensic_rs::prelude::testing::{TestingRegistry, collect_run};
use forensic_rs::provenance::DerivedFrom;
use forensic_rs::{dictionary, prelude::*};
use frnsc_winreg_activity::usb_devices::{
    UsbDevice, UsbDevicesParserFactory, UsbEvent, read_usb_devices,
};

const ALICE: &str = "S-1-5-21-1000-1000-1000-1001";
const ENUM: &str = r"HKLM\SYSTEM\CurrentControlSet\Enum";
const MOUNTED: &str = r"HKLM\SYSTEM\MountedDevices";
const DEVICE: &str = "Disk&Ven_SanDisk&Prod_Cruzer&Rev_1.00";
const PROPS: &str = "{83da6326-97a6-4088-9453-a1923f573b29}";
const VOLUME: &str = "{6f1c5b2e-0000-0000-0000-100000000000}";
const FT: u64 = 132_500_000_000_000_000;

/// A registry with both machine hives loaded, as on a whole host.
fn host() -> TestingRegistry {
    let mut reg = TestingRegistry::empty();
    reg.add_key(r"HKLM\SOFTWARE");
    reg.add_key(r"HKLM\SYSTEM");
    reg
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn instance_key(instance: &str) -> String {
    format!(r"{ENUM}\USBSTOR\{DEVICE}\{instance}")
}

fn filetime(value: u64) -> RegValue {
    RegValue::Unknown {
        ty: 0xffff_0010,
        data: value.to_le_bytes().to_vec(),
    }
}

fn mount(reg: &mut TestingRegistry, name: &str, instance: &str) {
    reg.add_value(
        MOUNTED,
        name,
        RegValue::Binary(utf16(&format!(
            r"_??_USBSTOR#{DEVICE}#{instance}#{{53f56307-b6bf-11d0-94f2-00a0c91efb8b}}"
        ))),
    );
}

fn stick() -> TestingRegistry {
    let mut reg = host();
    let key = instance_key("4C530001&0");
    reg.add_value(
        &key,
        "FriendlyName",
        RegValue::new_sz("SanDisk Cruzer USB Device"),
    );
    reg.add_value(
        &format!(r"{ENUM}\USB\VID_0781&PID_5567\4C530001"),
        "Service",
        RegValue::new_sz("USBSTOR"),
    );
    mount(&mut reg, r"\DosDevices\E:", "4C530001&0");
    mount(&mut reg, &format!(r"\??\Volume{VOLUME}"), "4C530001&0");
    reg.add_value(
        &format!(
            r"HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices\SWD#WPDBUSENUM#_??_USBSTOR#{DEVICE}#4C530001&0#{{53f56307-b6bf-11d0-94f2-00a0c91efb8b}}"
        ),
        "FriendlyName",
        RegValue::new_sz("BACKUP"),
    );
    reg.add_key(&format!(
        r"HKU\{ALICE}\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\{VOLUME}"
    ));
    reg
}

fn devices(reg: &TestingRegistry) -> Vec<UsbDevice> {
    read_usb_devices(reg)
        .into_iter()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn joins_one_stick() {
    let devices = devices(&stick());
    assert_eq!(devices.len(), 1);
    let d = &devices[0];
    assert_eq!(d.device_id, DEVICE);
    assert_eq!(d.instance_id, "4C530001&0");
    assert_eq!(d.serial, "4C530001");
    assert!(!d.serial_generated);
    assert_eq!(d.vendor.as_deref(), Some("SanDisk"));
    assert_eq!(d.product.as_deref(), Some("Cruzer"));
    assert_eq!(d.revision.as_deref(), Some("1.00"));
    assert_eq!(
        d.friendly_name.as_deref(),
        Some("SanDisk Cruzer USB Device")
    );
    assert_eq!(
        (d.vid.as_deref(), d.pid.as_deref()),
        (Some("0781"), Some("5567"))
    );
    assert_eq!(d.drive_letters, ["E:"]);
    assert_eq!(d.volume_guids, [VOLUME]);
    assert_eq!(d.volume_label.as_deref(), Some("BACKUP"));
    assert_eq!(d.users.len(), 1);
    assert_eq!(d.users[0].sid, ALICE);
    assert_eq!(d.sources[0], instance_key("4C530001&0"));
    assert_eq!(d.sources.len(), 5, "{:?}", d.sources);
}

#[test]
fn windows8_and_windows7_property_layouts() {
    let mut reg = host();
    let key = instance_key("NEW&0");
    reg.add_value(&format!(r"{key}\Properties\{PROPS}\0064"), "", filetime(FT));
    reg.add_value(
        &format!(r"{key}\Properties\{PROPS}\0065"),
        "",
        filetime(FT + 1),
    );
    reg.add_value(
        &format!(r"{key}\Properties\{PROPS}\0066"),
        "",
        filetime(FT + 2),
    );
    reg.add_value(&format!(r"{key}\Properties\{PROPS}\0067"), "", filetime(0));
    let old = instance_key("OLD&0");
    reg.add_value(
        &format!(r"{old}\Properties\{PROPS}\00000064\00000000"),
        "Data",
        RegValue::Binary(FT.to_le_bytes().to_vec()),
    );
    reg.add_value(
        &format!(r"{old}\Properties\{PROPS}\00000065\00000000"),
        "Data",
        RegValue::Binary(vec![1, 2, 3, 4]),
    );
    let (ok, err): (Vec<_>, Vec<_>) = read_usb_devices(&reg).into_iter().partition(Result::is_ok);
    assert_eq!((ok.len(), err.len()), (2, 1), "{err:?}");
    let devices: Vec<UsbDevice> = ok.into_iter().map(Result::unwrap).collect();
    let times = |instance: &str| -> Vec<(UsbEvent, ForensicTimestamp)> {
        let d = devices.iter().find(|d| d.instance_id == instance).unwrap();
        d.times.iter().map(|t| (t.event, t.time)).collect()
    };
    let at = |ft| ForensicTimestamp::from_win_filetime(ft);
    assert_eq!(
        times("NEW&0"),
        [
            (UsbEvent::Installed, at(FT)),
            (UsbEvent::FirstInstalled, at(FT + 1)),
            (UsbEvent::LastArrived, at(FT + 2)),
        ]
    );
    assert_eq!(times("OLD&0"), [(UsbEvent::Installed, at(FT))]);
}

#[test]
fn prefix_instance_ids_do_not_cross() {
    let mut reg = host();
    reg.add_key(&instance_key("123&0"));
    reg.add_key(&instance_key("1234&0"));
    mount(&mut reg, r"\DosDevices\F:", "1234&0");
    let devices = devices(&reg);
    let letters = |instance: &str| {
        &devices
            .iter()
            .find(|d| d.instance_id == instance)
            .unwrap()
            .drive_letters
    };
    assert!(letters("123&0").is_empty());
    assert_eq!(letters("1234&0"), &["F:"]);
}

#[test]
fn generated_serial_has_no_vid() {
    let mut reg = host();
    reg.add_key(&instance_key("6&1a2b3c&0"));
    reg.add_key(&format!(r"{ENUM}\USB\VID_0781&PID_5567\6&1a2b3c"));
    let devices = devices(&reg);
    assert!(devices[0].serial_generated);
    assert_eq!(devices[0].vid, None);
}

#[test]
fn records_are_one_device_plus_one_per_time() {
    let mut reg = stick();
    let key = instance_key("4C530001&0");
    reg.add_value(&format!(r"{key}\Properties\{PROPS}\0065"), "", filetime(FT));
    reg.add_value(
        &format!(r"{key}\Properties\{PROPS}\0066"),
        "",
        filetime(FT + 10),
    );
    let sources = TriageSources::builder()
        .registry(Arc::new(reg))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("HOST01", "t");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let records: Vec<ForensicData> =
        collect_run(UsbDevicesParserFactory::new().open(&ctx).unwrap())
            .unwrap()
            .into_iter()
            .map(Result::unwrap)
            .collect();
    assert_eq!(records.len(), 3);
    let device = &records[0];
    assert_eq!(
        device.field_as_str(dictionary::EVENT_ACTION),
        Some("usb-device")
    );
    assert!(device.field(dictionary::TIMESTAMP).is_none());
    assert_eq!(
        device.field("usb.first_installed"),
        Some(&Field::Date(ForensicTimestamp::from_win_filetime(FT)))
    );
    let snapshot = ctx.provenance_store().get(device.provenance()).unwrap();
    match snapshot.derived_from {
        DerivedFrom::Merged(parents, _) => assert_eq!(parents.len(), 7),
        other => panic!("not merged: {other:?}"),
    }
    let actions: Vec<_> = records[1..]
        .iter()
        .map(|r| {
            assert!(r.field(dictionary::TIMESTAMP).is_some());
            assert_eq!(r.field_as_str("usb.serial"), Some("4C530001"));
            r.field_as_str(dictionary::EVENT_ACTION).unwrap()
        })
        .collect();
    assert_eq!(actions, ["usb-first-installed", "usb-last-arrived"]);
}
