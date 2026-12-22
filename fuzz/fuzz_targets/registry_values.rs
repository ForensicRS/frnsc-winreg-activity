//! `cargo +nightly fuzz run registry_values`: hostile values where the parsers look, read by
//! every parser but ShellBags. The input is a list of `slot, type, length (u16 LE), bytes`; the
//! slot picks a key and value name. No input may panic, hang or allocate without bound.
#![no_main]

use std::sync::Arc;

use forensic_rs::prelude::testing::{TestingRegistry, collect_run};
use forensic_rs::prelude::*;
use frnsc_winreg_activity::*;
use libfuzzer_sys::fuzz_target;

const SID: &str = r"HKU\S-1-5-21-1-2-3-1001";
const CV: &str = r"Software\Microsoft\Windows\CurrentVersion";
const NT: &str = r"Microsoft\Windows NT\CurrentVersion";
const SYS: &str = r"HKLM\SYSTEM\CurrentControlSet";
const DEVICE: &str = "Disk&Ven_A&Prod_B&Rev_1";
const PROPS: &str = "{83da6326-97a6-4088-9453-a1923f573b29}";
const VOLUME: &str = "{6f1c5b2e-0000-0000-0000-100000000000}";

fn slots() -> Vec<(String, String)> {
    let usb = format!(r"{SYS}\Enum\USBSTOR\{DEVICE}\S1&0");
    let ua = format!(r"{SID}\{CV}\Explorer\UserAssist\{{G}}\Count");
    let wwq = format!(r"{SID}\{CV}\Explorer\WordWheelQuery");
    let nt = format!(r"HKLM\SOFTWARE\{NT}");
    let clsid = format!(r"{SID}_Classes\CLSID\{{C}}");
    [
        (format!(r"HKLM\SYSTEM\MountedDevices"), r"\DosDevices\E:"),
        (format!(r"HKLM\SYSTEM\MountedDevices"), r"\??\Volume{6f1c5b2e-0000-0000-0000-100000000000}"),
        (usb.clone(), "FriendlyName"),
        (format!(r"{usb}\Properties\{PROPS}\0064"), ""),
        (format!(r"{usb}\Properties\{PROPS}\00000066\00000000"), "Data"),
        (format!(r"{SYS}\Enum\USB\VID_1&PID_2\S1"), "Service"),
        (format!(r"HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices\_??_USBSTOR#{DEVICE}#S1&0#x"), "FriendlyName"),
        (format!(r"{SID}\{CV}\Explorer\MountPoints2\{VOLUME}"), "x"),
        (ua.clone(), "P:\\n.rkr"),
        (ua, "HRZR_EHACNGU:n"),
        (format!(r"{nt}\Winlogon"), "Shell"),
        (format!(r"{nt}\Winlogon\GPExtensions\{{A}}"), "DllName"),
        (format!(r"{nt}\Windows"), "AppInit_DLLs"),
        (format!(r"{nt}\Windows"), "LoadAppInit_DLLs"),
        (format!(r"{SYS}\Control\Session Manager\AppCertDLLs"), "x"),
        (format!(r"{SYS}\Control\Lsa"), "Security Packages"),
        (format!(r"{nt}\Image File Execution Options\a.exe"), "Debugger"),
        (format!(r"{nt}\Image File Execution Options\a.exe"), "GlobalFlag"),
        (format!(r"{nt}\Image File Execution Options\a.exe\f"), "FilterFullPath"),
        (format!(r"{nt}\SilentProcessExit\a.exe"), "MonitorProcess"),
        (format!(r"{clsid}\InprocServer32"), ""),
        (format!(r"{clsid}\LocalServer32"), "ServerExecutable"),
        (format!(r"HKLM\SOFTWARE\Classes\CLSID\{{C}}\InprocServer32"), ""),
        (format!(r"HKLM\SOFTWARE\{}\Run", r"Microsoft\Windows\CurrentVersion"), "x"),
        (format!(r"{SYS}\Services\s"), "ImagePath"),
        (format!(r"{SYS}\Services\s"), "Start"),
        (format!(r"{SYS}\Services\s\Parameters"), "ServiceDll"),
        (format!(r"{SYS}\Services\bam\State\UserSettings\S-1-5-21-1"), r"\Device\a.exe"),
        (wwq.clone(), "MRUListEx"),
        (wwq, "0"),
        (format!(r"{SID}\{CV}\Explorer\FeatureUsage\AppSwitched"), "a"),
        (format!(r"HKLM\SOFTWARE\{NT}\ProfileList\S-1-5-21-1-2-3-1001"), "ProfileImagePath"),
        (format!(r"{SYS}\Control\Session Manager\AppCompatCache"), "AppCompatCache"),
    ]
    .into_iter()
    .map(|(key, value)| (key, value.to_string()))
    .collect()
}

fn utf16(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn value(kind: u8, data: &[u8]) -> RegValue {
    match kind % 6 {
        0 => RegValue::Binary(data.to_vec()),
        1 => RegValue::new_sz(&utf16(data)),
        2 => RegValue::MultiSZ(RegMultiString::from_strings(utf16(data).split('\0'))),
        3 => RegValue::DWord(data.iter().take(4).rfold(0, |n, b| n << 8 | u32::from(*b))),
        4 => RegValue::None,
        _ => RegValue::Unknown {
            ty: 0xffff_0010,
            data: data.to_vec(),
        },
    }
}

fuzz_target!(|data: &[u8]| {
    let slots = slots();
    let mut reg = TestingRegistry::empty();
    reg.add_key(r"HKLM\SOFTWARE");
    reg.add_key(r"HKLM\SYSTEM");
    let mut rest = data;
    while let [slot, kind, low, high, tail @ ..] = rest {
        let len = usize::from(u16::from_le_bytes([*low, *high])).min(tail.len());
        let (bytes, next) = tail.split_at(len);
        rest = next;
        let (key, name) = &slots[usize::from(*slot) % slots.len()];
        reg.add_value(key, name, value(*kind, bytes));
    }
    let sources = TriageSources::builder()
        .registry(Arc::new(reg))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("HOST", "t");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let parsers: [Box<dyn ArtifactParserFactory>; 12] = [
        Box::new(AutostartsParserFactory::new()),
        Box::new(BamParserFactory::new()),
        Box::new(ComHijacksParserFactory::new()),
        Box::new(FeatureUsageParserFactory::new()),
        Box::new(IfeoParserFactory::new()),
        Box::new(MountedDevicesParserFactory::new()),
        Box::new(RunKeysParserFactory::new()),
        Box::new(ServicesParserFactory::new()),
        Box::new(ShimCacheParserFactory::new()),
        Box::new(UsbDevicesParserFactory::new()),
        Box::new(UserAssistParserFactory::new()),
        Box::new(WordWheelQueryParserFactory::new()),
    ];
    for parser in parsers {
        if let Ok(run) = parser.open(&ctx) {
            let _ = collect_run(run);
        }
    }
});
