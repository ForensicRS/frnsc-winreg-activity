use std::sync::Arc;

use forensic_rs::prelude::testing::{TestingRegistry, collect_run};
use forensic_rs::{dictionary, prelude::*};
use frnsc_winreg_activity::ifeo::{IfeoEntry, IfeoKind, IfeoParserFactory, read_ifeo};

const CV: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";

/// A registry with both machine hives loaded, as on a whole host.
fn host() -> TestingRegistry {
    let mut reg = TestingRegistry::empty();
    reg.add_key(r"HKLM\SOFTWARE");
    reg.add_key(r"HKLM\SYSTEM");
    reg
}

fn entries(reg: &TestingRegistry) -> Vec<IfeoEntry> {
    read_ifeo(reg).into_iter().map(Result::unwrap).collect()
}

fn ifeo(image: &str) -> String {
    format!(r"{CV}\Image File Execution Options\{image}")
}

fn monitored(flag: Option<RegValue>) -> TestingRegistry {
    let mut reg = host();
    reg.add_value(
        &format!(r"{CV}\SilentProcessExit\lsass.exe"),
        "MonitorProcess",
        RegValue::new_sz("dump.exe"),
    );
    if let Some(flag) = flag {
        reg.add_value(&ifeo("lsass.exe"), "GlobalFlag", flag);
    }
    reg
}

#[test]
fn debugger_verifier_and_monitor() {
    let mut reg = monitored(Some(RegValue::DWord(0x200)));
    reg.add_value(&ifeo("sethc.exe"), "Debugger", RegValue::new_sz("cmd.exe"));
    reg.add_value(&ifeo("a.exe"), "VerifierDlls", RegValue::new_sz("v.dll"));
    let entries = entries(&reg);
    assert_eq!(entries.len(), 3, "{entries:#?}");
    let by = |kind| entries.iter().find(|e| e.kind == kind).unwrap();
    assert_eq!(by(IfeoKind::Debugger).image, "sethc.exe");
    assert_eq!(by(IfeoKind::VerifierDlls).image, "a.exe");
    assert_eq!(by(IfeoKind::MonitorProcess).image, "lsass.exe");
    assert_eq!(by(IfeoKind::MonitorProcess).data, "dump.exe");
    assert_eq!(by(IfeoKind::MonitorProcess).silent_exit_enabled, Some(true));
    assert_eq!(by(IfeoKind::Debugger).silent_exit_enabled, None);
}

#[test]
fn filtered_subkey() {
    let mut reg = host();
    let filter = format!(r"{}\f1", ifeo("a.exe"));
    reg.add_value(&filter, "FilterFullPath", RegValue::new_sz(r"C:\x\a.exe"));
    reg.add_value(&filter, "Debugger", RegValue::new_sz("d.exe"));
    reg.add_value(
        &format!(r"{}\other", ifeo("a.exe")),
        "Debugger",
        RegValue::new_sz("not-a-filter.exe"),
    );
    let entries = entries(&reg);
    assert_eq!(entries.len(), 1, "{entries:#?}");
    assert_eq!(entries[0].image, "a.exe");
    assert_eq!(entries[0].filter_path.as_deref(), Some(r"C:\x\a.exe"));
    assert_eq!(entries[0].filter_active, Some(false));
}

#[test]
fn global_flag_forms() {
    let enabled = |flag| entries(&monitored(flag))[0].silent_exit_enabled;
    assert_eq!(enabled(Some(RegValue::DWord(0x200))), Some(true));
    assert_eq!(enabled(Some(RegValue::new_sz("0x200"))), Some(true));
    assert_eq!(enabled(Some(RegValue::new_sz("512"))), Some(true));
    assert_eq!(enabled(Some(RegValue::DWord(0x100))), Some(false));
    assert_eq!(enabled(None), Some(false));

    let results = read_ifeo(&monitored(Some(RegValue::new_sz("zz"))));
    let (ok, err): (Vec<_>, Vec<_>) = results.into_iter().partition(Result::is_ok);
    assert_eq!((ok.len(), err.len()), (1, 1));
    assert_eq!(ok[0].as_ref().unwrap().silent_exit_enabled, None);
}

#[test]
fn factory_names_verifier_dlls_as_dlls() {
    let mut reg = host();
    reg.add_value(&ifeo("a.exe"), "VerifierDlls", RegValue::new_sz("v.dll"));
    let sources = TriageSources::builder()
        .registry(Arc::new(reg))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("HOST01", "t");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let records = collect_run(IfeoParserFactory::new().open(&ctx).unwrap()).unwrap();
    assert_eq!(records.len(), 1);
    let record = records[0].as_ref().unwrap();
    assert_eq!(record.field_as_str("ifeo.kind"), Some("verifier_dlls"));
    assert_eq!(record.field_as_str(dictionary::DLL_NAME), Some("v.dll"));
    assert!(record.field(dictionary::PROCESS_COMMAND_LINE).is_none());
    assert!(record.field(dictionary::TIMESTAMP).is_none());
}
