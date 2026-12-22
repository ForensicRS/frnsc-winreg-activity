use forensic_rs::prelude::testing::TestingRegistry;
use forensic_rs::prelude::*;
use frnsc_winreg_activity::com_hijacks::{ComRegistration, read_user_com};

const ALICE: &str = "S-1-5-21-1000-1000-1000-1001";
const A: &str = "{AAAAAAAA-0000-0000-0000-000000000001}";
const HKLM: &str = r"HKLM\SOFTWARE\Classes";

/// A class registration's server under `root` (`...Classes`, or its `Wow6432Node`).
fn add(reg: &mut TestingRegistry, root: &str, kind: &str, server: &str) {
    reg.add_value(
        &format!(r"{root}\CLSID\{A}\{kind}"),
        "",
        RegValue::new_sz(server),
    );
}

fn usrclass() -> String {
    format!(r"HKU\{ALICE}_Classes")
}

fn software() -> String {
    format!(r"HKU\{ALICE}\Software\Classes")
}

fn all(reg: &TestingRegistry) -> Vec<ComRegistration> {
    read_user_com(reg).into_iter().map(Result::unwrap).collect()
}

#[test]
fn usrclass_registration_shadowing_machine() {
    let mut reg = TestingRegistry::empty();
    add(&mut reg, &usrclass(), "InprocServer32", r"C:\evil.dll");
    add(&mut reg, HKLM, "InprocServer32", r"C:\good.dll");
    let found = all(&reg);
    assert_eq!(
        found.len(),
        1,
        "machine classes are not records: {found:#?}"
    );
    assert_eq!(found[0].user_sid.as_deref(), Some(ALICE));
    assert_eq!(found[0].clsid, A);
    assert_eq!(found[0].server.as_deref(), Some(r"C:\evil.dll"));
    assert_eq!(found[0].shadows_machine, Some(true));
    assert_eq!(found[0].machine_server.as_deref(), Some(r"C:\good.dll"));
}

#[test]
fn same_registration_through_both_roots_is_one() {
    let mut reg = TestingRegistry::empty();
    add(&mut reg, &usrclass(), "InprocServer32", "a.dll");
    add(&mut reg, &software(), "InprocServer32", "a.dll");
    reg.add_key(&format!(r"{HKLM}\CLSID"));
    assert_eq!(all(&reg).len(), 1);
    add(&mut reg, &software(), "InprocServer32", "b.dll");
    assert_eq!(all(&reg).len(), 2);
}

#[test]
fn views_do_not_cross() {
    let mut reg = TestingRegistry::empty();
    add(&mut reg, &usrclass(), "InprocServer32", "a.dll");
    add(
        &mut reg,
        &format!(r"{HKLM}\Wow6432Node"),
        "InprocServer32",
        "w.dll",
    );
    // The 64-bit machine classes exist, without this one.
    reg.add_key(&format!(r"{HKLM}\CLSID"));
    let found = all(&reg);
    assert_eq!(found.len(), 1);
    assert!(!found[0].wow64);
    assert_eq!(found[0].shadows_machine, Some(false));
}

#[test]
fn treat_as() {
    let mut reg = TestingRegistry::empty();
    let target = "{BBBBBBBB-0000-0000-0000-000000000002}";
    add(&mut reg, &usrclass(), "TreatAs", target);
    reg.add_key(&format!(r"{HKLM}\CLSID"));
    let found = all(&reg);
    assert_eq!(found[0].server_kind, "TreatAs");
    assert_eq!(found[0].server.as_deref(), Some(target));
}

#[test]
fn no_software_hive() {
    let mut reg = TestingRegistry::empty();
    add(&mut reg, &usrclass(), "InprocServer32", "a.dll");
    add(&mut reg, &usrclass(), "LocalServer32", "a.exe");
    let (ok, err): (Vec<_>, Vec<_>) = read_user_com(&reg).into_iter().partition(Result::is_ok);
    assert_eq!((ok.len(), err.len()), (2, 1), "{err:?}");
    assert!(ok.into_iter().all(|r| r.unwrap().shadows_machine.is_none()));
}
