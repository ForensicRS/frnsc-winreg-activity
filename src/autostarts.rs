//! Autostarts beyond the Run keys and services: what Winlogon, `AppInit_DLLs`, `AppCertDLLs` and
//! the LSA load.
//!
//! Each is a value (or the values of a key) naming programs or DLLs. Windows' own defaults are
//! reported like any other entry; no value has a time of its own.

use std::collections::BTreeMap;
use std::sync::Arc;

use forensic_rs::{dictionary, prelude::*};

use crate::locate::{ValueMatch, locate_values};
use crate::record::{KeySources, Origin, missing_hive};
use crate::users::sid_of;

macro_rules! winlogon {
    ($key:literal, $value:literal) => {
        [
            (
                concat!(
                    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                    $key
                ),
                $value,
            ),
            (
                concat!(
                    r"HKU\*\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
                    $key
                ),
                $value,
            ),
        ]
    };
}

const WINLOGON: [[(&str, &str); 2]; 11] = [
    winlogon!("", "Shell"),
    winlogon!("", "Userinit"),
    winlogon!("", "Taskman"),
    winlogon!("", "UiHost"),
    winlogon!("", "System"),
    winlogon!("", "VMApplet"),
    winlogon!("", "AppSetup"),
    winlogon!("", "GinaDLL"),
    winlogon!(r"\Notify\*", "DLLName"),
    winlogon!(r"\GPExtensions\*", "DllName"),
    winlogon!(r"\AlternateShells\AvailableShells", "*"),
];

const WINLOGON_WOW64: [(&str, &str); 1] = [(
    r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\*",
    "DllName",
)];

const APPINIT: [(&str, &str); 4] = [
    (
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
        "AppInit_DLLs",
    ),
    (
        r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
        "AppInit_DLLs",
    ),
    (
        r"HKU\*\Software\Microsoft\Windows NT\CurrentVersion\Windows",
        "AppInit_DLLs",
    ),
    (
        r"HKU\*\Software\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
        "AppInit_DLLs",
    ),
];

const APPCERT: [(&str, &str); 1] = [(
    r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDLLs",
    "*",
)];

const LSA: [(&str, &str); 6] = [
    (
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        "Authentication Packages",
    ),
    (
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        "Notification Packages",
    ),
    (
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        "Security Packages",
    ),
    (
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig",
        "Authentication Packages",
    ),
    (
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig",
        "Notification Packages",
    ),
    (
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig",
        "Security Packages",
    ),
];

/// What loads an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mechanism {
    Winlogon,
    AppInit,
    AppCert,
    Lsa,
}

impl Mechanism {
    const ALL: [Self; 4] = [Self::Winlogon, Self::AppInit, Self::AppCert, Self::Lsa];

    /// Stable, machine-readable name, used as a record field.
    pub fn name(self) -> &'static str {
        match self {
            Self::Winlogon => "winlogon",
            Self::AppInit => "appinit",
            Self::AppCert => "appcert",
            Self::Lsa => "lsa",
        }
    }

    fn definitions(self) -> &'static [&'static str] {
        match self {
            Self::Winlogon => &[
                "WindowsWinlogonAppSetup",
                "WindowsWinlogonAvailableShells",
                "WindowsWinlogonGPExtensions",
                "WindowsWinlogonGinaDLL",
                "WindowsWinlogonNotify",
                "WindowsWinlogonShell",
                "WindowsWinlogonSystem",
                "WindowsWinlogonTaskman",
                "WindowsWinlogonUiHost",
                "WindowsWinlogonUserinit",
                "WindowsWinlogonVMApplet",
            ],
            Self::AppInit => &["WindowsAppInitDLLs"],
            Self::AppCert => &["WindowsAppCertDLLs"],
            Self::Lsa => &[
                "WindowsLSAAuthenticationPackages",
                "WindowsLSANotificationPackages",
                "WindowsLSASecurityPackages",
            ],
        }
    }

    fn builtin(self) -> Vec<(&'static str, &'static str)> {
        match self {
            Self::Winlogon => WINLOGON
                .into_iter()
                .flatten()
                .chain(WINLOGON_WOW64)
                .collect(),
            Self::AppInit => APPINIT.to_vec(),
            Self::AppCert => APPCERT.to_vec(),
            Self::Lsa => LSA.to_vec(),
        }
    }
}

/// One configured item.
#[derive(Clone, Debug, PartialEq)]
pub struct AutostartEntry {
    pub mechanism: Mechanism,
    /// The key the value is in.
    pub key: String,
    pub user_sid: Option<String>,
    /// The value's name; the subkey's under `Notify` and `GPExtensions`.
    pub entry: String,
    /// The value's name, as stored.
    pub value: String,
    /// The whole value as stored.
    /// Shared by the entries of one value: a `REG_MULTI_SZ` has one per string.
    pub data: Arc<RegValue>,
    /// The string this record is about: the value's, or one element of a `REG_MULTI_SZ`.
    /// `None` when the value is not a string.
    pub element: Option<String>,
    /// `LoadAppInit_DLLs` of the same key, for `AppInit_DLLs`.
    pub load_appinit: Option<u32>,
    pub definition: Option<&'static str>,
    pub key_last_write: Option<ForensicTimestamp>,
    pub key_cell: Option<u32>,
}

#[derive(Clone, Copy, Default)]
struct KeyFacts {
    last_write: Option<ForensicTimestamp>,
    cell: Option<u32>,
    load_appinit: Option<u32>,
}

fn key_facts(
    reg: &dyn Registry,
    path: &str,
    mechanism: Mechanism,
    out: &mut Vec<ForensicResult<AutostartEntry>>,
) -> KeyFacts {
    let mut facts = KeyFacts::default();
    let key = match reg.key(path) {
        Ok(key) => key,
        Err(e) => {
            out.push(Err(e));
            return facts;
        }
    };
    facts.cell = key.key_cell();
    match key.info() {
        Ok(info) => facts.last_write = info.last_write_time,
        Err(e) => out.push(Err(e)),
    }
    if mechanism == Mechanism::AppInit {
        match key.values() {
            Ok(values) => {
                facts.load_appinit = values
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("LoadAppInit_DLLs"))
                    .and_then(|(_, value)| value.as_dword());
            }
            Err(e) => out.push(Err(e)),
        }
    }
    facts
}

/// The entry's name, or `None` for a value that loads nothing (a GP extension's display name).
fn entry_name(key: &str, value: &str) -> Option<String> {
    let mut segments = key.rsplit('\\');
    let last = segments.next()?;
    let parent = segments.next().unwrap_or_default();
    if parent.eq_ignore_ascii_case("GPExtensions") {
        return (!value.is_empty()).then(|| last.to_string());
    }
    if parent.eq_ignore_ascii_case("Notify") {
        return Some(last.to_string());
    }
    Some(value.to_string())
}

/// One entry per string the value names; one without a string for any other type.
fn elements(data: &RegValue) -> Vec<Option<String>> {
    let strings: Vec<&str> = match data {
        RegValue::SZ(s) | RegValue::ExpandSZ(s) => vec![s.as_str()],
        RegValue::MultiSZ(list) => list.iter().map(String::as_str).collect(),
        _ => return vec![None],
    };
    strings
        .into_iter()
        .filter(|s| !s.is_empty())
        .map(|s| Some(s.to_string()))
        .collect()
}

fn collect(
    ctx: Option<&ParseContext<'_>>,
    reg: &dyn Registry,
) -> Vec<ForensicResult<AutostartEntry>> {
    let mut out: Vec<ForensicResult<AutostartEntry>> = [r"HKLM\SOFTWARE", r"HKLM\SYSTEM"]
        .into_iter()
        .filter_map(|root| missing_hive(reg, root))
        .map(Err)
        .collect();
    let mut keys: BTreeMap<(&'static str, String), KeyFacts> = BTreeMap::new();
    for mechanism in Mechanism::ALL {
        let found = locate_values(ctx, reg, mechanism.definitions(), &mechanism.builtin());
        out.extend(found.errors.into_iter().map(Err));
        for ValueMatch {
            key,
            value,
            data,
            sid,
            definition,
        } in found.items
        {
            let Some(entry) = entry_name(&key, &value) else {
                continue;
            };
            let elements = elements(&data);
            if elements.is_empty() {
                continue;
            }
            let data = Arc::new(data);
            let facts = *keys
                .entry((mechanism.name(), key.clone()))
                .or_insert_with(|| key_facts(reg, &key, mechanism, &mut out));
            let user_sid = sid_of(&key).or(sid);
            out.extend(elements.into_iter().map(|element| {
                Ok(AutostartEntry {
                    mechanism,
                    key: key.clone(),
                    user_sid: user_sid.clone(),
                    entry: entry.clone(),
                    value: value.clone(),
                    data: data.clone(),
                    element,
                    load_appinit: facts.load_appinit,
                    definition,
                    key_last_write: facts.last_write,
                    key_cell: facts.cell,
                })
            }));
        }
    }
    out
}

/// Reads the built-in locations of every mechanism.
pub fn read_autostarts(reg: &dyn Registry) -> Vec<ForensicResult<AutostartEntry>> {
    collect(None, reg)
}

/// [`ArtifactParserFactory`] emitting one [`ForensicData`] per [`AutostartEntry`].
pub struct AutostartsParserFactory {
    descriptor: ParserDescriptor,
}

impl Default for AutostartsParserFactory {
    fn default() -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                "windows.registry.autostarts",
                "Autostarts",
                "DLLs and programs loaded by Winlogon, AppInit, AppCert and the LSA",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![RegistryArtifacts::AutoRuns.into()])
            .with_requirements(vec![Requirement::Registry(KeySpec::new(
                r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa".to_string(),
            ))]),
        }
    }
}

impl AutostartsParserFactory {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ArtifactParserFactory for AutostartsParserFactory {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    fn can_parse(&self, ctx: &ParseContext<'_>) -> bool {
        ctx.registry().is_some()
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let registry = ctx.registry().ok_or_else(|| {
            ForensicError::missing_data(
                "Registry source required",
                CompactString::const_new("AutostartsParserFactory"),
            )
        })?;
        let host = ctx.host().to_string();
        let mut sources = KeySources::new(ctx);
        let out: Vec<ForensicResult<ForensicData>> = collect(Some(ctx), registry.as_ref())
            .into_iter()
            .map(|entry| {
                entry.map(|entry| {
                    let provenance = sources.mint(&entry.key);
                    to_forensic_data(&host, provenance, entry)
                })
            })
            .collect();
        Ok(ParserRun::pull(out.into_iter()))
    }
}

fn to_forensic_data(host: &str, provenance: ProvenanceId, entry: AutostartEntry) -> ForensicData {
    let mut data = ForensicData::new(host, RegistryArtifacts::AutoRuns.into(), provenance);
    Origin {
        key: &entry.key,
        value: Some(&entry.value),
        user_sid: entry.user_sid.as_deref(),
        key_last_write: entry.key_last_write,
        key_cell: entry.key_cell,
        definition: entry.definition,
    }
    .set(&mut data);
    data.set(dictionary::EVENT_ACTION, "autostart-entry");
    data.set("autostart.mechanism", entry.mechanism.name());
    data.set("autostart.entry", entry.entry);
    data.set(
        dictionary::REGISTRY_DATA_TYPE,
        entry.data.value_type().name().into_owned(),
    );
    match entry.element {
        Some(element) => data.set(dictionary::PROCESS_COMMAND_LINE, element),
        None => data.set("autostart.data", format!("{:?}", entry.data)),
    }
    if let Some(load) = entry.load_appinit {
        data.set("autostart.load_appinit", u64::from(load));
    }
    data
}
