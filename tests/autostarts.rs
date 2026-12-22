use std::sync::Arc;

use forensic_rs::prelude::testing::{TestingRegistry, collect_run};
use forensic_rs::{dictionary, prelude::*};
use frnsc_winreg_activity::autostarts::{
    AutostartEntry, AutostartsParserFactory, Mechanism, read_autostarts,
};

const ALICE: &str = "S-1-5-21-1000-1000-1000-1001";
const NT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

/// A registry with both machine hives loaded, as on a whole host.
fn host() -> TestingRegistry {
    let mut reg = TestingRegistry::empty();
    reg.add_key(r"HKLM\SOFTWARE");
    reg.add_key(r"HKLM\SYSTEM");
    reg
}

fn entries(reg: &TestingRegistry) -> Vec<AutostartEntry> {
    read_autostarts(reg)
        .into_iter()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn one_record_per_mechanism() {
    let mut reg = host();
    let winlogon = format!(r"HKLM\{NT}\Winlogon");
    reg.add_value(&winlogon, "Shell", RegValue::new_sz("explorer.exe"));
    reg.add_value(
        &format!(r"HKU\{ALICE}\{NT}\Winlogon"),
        "Userinit",
        RegValue::new_sz(r"C:\u.exe,"),
    );
    reg.add_value(
        &format!(r"{winlogon}\Notify\Evil"),
        "DLLName",
        RegValue::new_sz("evil.dll"),
    );
    reg.add_value(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDLLs",
        "x",
        RegValue::new_sz("cert.dll"),
    );
    let windows = format!(r"HKLM\{NT}\Windows");
    reg.add_value(&windows, "AppInit_DLLs", RegValue::new_sz("a.dll"));
    reg.add_value(&windows, "LoadAppInit_DLLs", RegValue::DWord(1));
    let entries = entries(&reg);
    assert_eq!(entries.len(), 5, "{entries:#?}");
    let by = |element: &str| {
        entries
            .iter()
            .find(|e| e.element.as_deref() == Some(element))
            .unwrap()
    };
    assert_eq!(by("explorer.exe").mechanism, Mechanism::Winlogon);
    assert_eq!(by("explorer.exe").entry, "Shell");
    assert_eq!(by(r"C:\u.exe,").user_sid.as_deref(), Some(ALICE));
    assert_eq!(by("evil.dll").entry, "Evil");
    assert_eq!(by("cert.dll").mechanism, Mechanism::AppCert);
    assert_eq!(by("a.dll").mechanism, Mechanism::AppInit);
    assert_eq!(by("a.dll").load_appinit, Some(1));
}

#[test]
fn lsa_multi_sz_is_one_record_per_package() {
    let mut reg = host();
    reg.add_value(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        "Security Packages",
        RegValue::MultiSZ(RegMultiString::from_strings(["kerberos", "", "evil"])),
    );
    let elements: Vec<_> = entries(&reg)
        .into_iter()
        .map(|e| e.element.unwrap())
        .collect();
    assert_eq!(elements, ["kerberos", "evil"]);
}

#[test]
fn empty_values_and_extension_names_are_no_record() {
    let mut reg = host();
    reg.add_value(
        &format!(r"HKLM\{NT}\Windows"),
        "AppInit_DLLs",
        RegValue::new_sz(""),
    );
    let ext = format!(r"HKLM\{NT}\Winlogon\GPExtensions\{{A}}");
    reg.add_value(&ext, "", RegValue::new_sz("Display name"));
    reg.add_value(&ext, "DllName", RegValue::new_sz("gp.dll"));
    let entries = entries(&reg);
    assert_eq!(entries.len(), 1, "{entries:#?}");
    assert_eq!(entries[0].entry, "{A}");
}

#[test]
fn wrong_type_is_kept() {
    let mut reg = host();
    reg.add_value(&format!(r"HKLM\{NT}\Winlogon"), "Shell", RegValue::DWord(1));
    let entries = entries(&reg);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].element, None);
    assert_eq!(*entries[0].data, RegValue::DWord(1));
}

#[test]
fn factory_records_carry_mechanism_and_command_line() {
    let mut reg = host();
    reg.add_value(
        &format!(r"HKLM\{NT}\Winlogon"),
        "Shell",
        RegValue::new_sz("evil.exe"),
    );
    let sources = TriageSources::builder()
        .registry(Arc::new(reg))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("HOST01", "t");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let records = collect_run(AutostartsParserFactory::new().open(&ctx).unwrap()).unwrap();
    assert_eq!(records.len(), 1);
    let record = records[0].as_ref().unwrap();
    assert_eq!(record.field_as_str("autostart.mechanism"), Some("winlogon"));
    assert_eq!(
        record.field_as_str(dictionary::PROCESS_COMMAND_LINE),
        Some("evil.exe")
    );
    assert_eq!(
        record.field_as_str(dictionary::REGISTRY_VALUE),
        Some("Shell")
    );
    assert!(record.field(dictionary::TIMESTAMP).is_none());
}

/// One record per string must not mean one copy of the whole value per string.
#[test]
fn multi_sz_records_share_the_value() {
    let mut reg = host();
    reg.add_value(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        "Security Packages",
        RegValue::MultiSZ(RegMultiString::from_strings(["a", "b"])),
    );
    let entries = entries(&reg);
    let (first, second): (&RegValue, &RegValue) = (&entries[0].data, &entries[1].data);
    assert!(std::ptr::eq(first, second));
}
