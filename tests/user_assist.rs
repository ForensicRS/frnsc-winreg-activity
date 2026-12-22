use std::sync::Arc;

use forensic_rs::prelude::testing::{TestingRegistry, collect_run};
use forensic_rs::{dictionary, prelude::*};
use frnsc_winreg_activity::AppId;
use frnsc_winreg_activity::user_assist::{
    self, UserAssistParserFactory, decode_data, read_user_assist, rot13,
};

const ALICE: &str = "S-1-5-21-1000-1000-1000-1001";
const UA: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist";
const GUID: &str = "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}";
const FT: u64 = 132_500_000_000_000_000;

fn v5(run: u32, focus: u32, focus_ms: u32, filetime: u64) -> Vec<u8> {
    let mut data = vec![0u8; 72];
    data[4..8].copy_from_slice(&run.to_le_bytes());
    data[8..12].copy_from_slice(&focus.to_le_bytes());
    data[12..16].copy_from_slice(&focus_ms.to_le_bytes());
    data[60..68].copy_from_slice(&filetime.to_le_bytes());
    data
}

fn v3(count: u32, filetime: u64) -> Vec<u8> {
    let mut data = vec![0u8; 16];
    data[4..8].copy_from_slice(&count.to_le_bytes());
    data[8..16].copy_from_slice(&filetime.to_le_bytes());
    data
}

fn registry(values: &[(&str, RegValue)]) -> TestingRegistry {
    let mut reg = TestingRegistry::empty();
    let count = format!(r"HKU\{ALICE}\{UA}\{GUID}\Count");
    for (name, data) in values {
        reg.add_value(&count, &rot13(name), data.clone());
    }
    reg
}

#[test]
fn rot13_leaves_everything_but_letters() {
    assert_eq!(rot13("HRZR_PGYFRFFVBA"), "UEME_CTLSESSION");
    assert_eq!(rot13(r"{1-2}\3.4"), r"{1-2}\3.4");
}

#[test]
fn both_layouts_decode() {
    let data = decode_data(&v5(14, 21, 420_000, FT)).unwrap();
    assert_eq!((data.run_count, data.stored_count), (14, None));
    assert_eq!(
        (data.focus_count, data.focus_time_ms),
        (Some(21), Some(420_000))
    );
    assert_eq!(
        data.last_run,
        Some(ForensicTimestamp::from_win_filetime(FT))
    );

    let xp = decode_data(&v3(7, FT)).unwrap();
    assert_eq!(
        (xp.run_count, xp.stored_count, xp.focus_count),
        (2, Some(7), None)
    );
    let never = decode_data(&v3(3, 0)).unwrap();
    assert_eq!((never.run_count, never.last_run), (0, None));
    assert!(decode_data(&[0; 40]).is_none());
}

#[test]
fn skips_counters_and_reports_bad_values() {
    let reg = registry(&[
        (r"C:\tools\good.exe", RegValue::Binary(v5(1, 0, 0, FT))),
        ("UEME_CTLSESSION", RegValue::Binary(vec![0; 1612])),
        ("UEME_CTLCUACount:ctor", RegValue::Binary(v5(0, 0, 0, 0))),
        (r"C:\dword.exe", RegValue::DWord(1)),
        (r"C:\short.exe", RegValue::Binary(vec![0; 5])),
    ]);
    let (ok, err): (Vec<_>, Vec<_>) = read_user_assist(&reg).into_iter().partition(Result::is_ok);
    assert_eq!((ok.len(), err.len()), (1, 2), "{err:?}");
    let entry = ok.into_iter().next().unwrap().unwrap();
    assert_eq!(entry.user_sid, ALICE);
    assert_eq!(entry.guid, GUID);
    assert_eq!(entry.name, r"C:\tools\good.exe");
}

#[test]
fn xp_prefix_is_stripped() {
    let reg = registry(&[(r"UEME_RUNPATH:C:\x.exe", RegValue::Binary(v3(6, FT)))]);
    let entry = read_user_assist(&reg).remove(0).unwrap();
    assert_eq!(entry.app, AppId::Executable(r"C:\x.exe".into()));
    assert_eq!(entry.name, r"UEME_RUNPATH:C:\x.exe");
}

#[test]
fn records_carry_last_run_as_timestamp() {
    let reg = registry(&[
        (r"C:\ran.exe", RegValue::Binary(v5(3, 1, 10, FT))),
        (r"C:\never.exe", RegValue::Binary(v5(0, 0, 0, 0))),
    ]);
    let sources = TriageSources::builder()
        .registry(Arc::new(reg))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("HOST01", "t");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let parser = UserAssistParserFactory::new();
    assert!(parser.can_parse(&ctx));
    let records: Vec<ForensicData> = collect_run(parser.open(&ctx).unwrap())
        .unwrap()
        .into_iter()
        .map(Result::unwrap)
        .collect();
    assert_eq!(records.len(), 2);
    let by = |exe: &str| {
        records
            .iter()
            .find(|r| r.field_as_str(dictionary::PROCESS_EXECUTABLE) == Some(exe))
            .unwrap()
    };
    let ran = by(r"C:\ran.exe");
    assert_eq!(
        ran.field(dictionary::TIMESTAMP),
        Some(&Field::Date(ForensicTimestamp::from_win_filetime(FT)))
    );
    assert_eq!(ran.field(user_assist::RUN_COUNT), Some(&Field::U64(3)));
    assert_eq!(ran.field_as_str(dictionary::USER_ID), Some(ALICE));
    assert_eq!(
        ran.field_as_str(dictionary::REGISTRY_VALUE),
        Some(rot13(r"C:\ran.exe").as_str())
    );
    assert!(
        ran.field_as_str(dictionary::REGISTRY_KEY)
            .unwrap()
            .starts_with(ALICE)
    );
    assert!(by(r"C:\never.exe").field(dictionary::TIMESTAMP).is_none());
}
