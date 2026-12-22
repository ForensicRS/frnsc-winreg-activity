//! Image File Execution Options and SilentProcessExit: programs Windows runs or loads when another
//! program starts or exits.
//!
//! `Debugger` is started in place of the image, `VerifierDlls` are loaded into it, and a
//! `MonitorProcess` runs when it exits silently (if the image's `GlobalFlag` has 0x200). The first
//! two can also sit in a subkey that applies only to one full path (`FilterFullPath`).

use forensic_rs::{dictionary, prelude::*};

use crate::locate::{ValueMatch, locate_values};
use crate::record::{KeySources, Origin, missing_hive};
use crate::users::sid_of;

const DEFINITION: &str = "WindowsDebugger";

const IFEO: &str = "Image File Execution Options";
const SILENT_EXIT: &str = "SilentProcessExit";

/// Where `CurrentVersion` is, in the machine and user hives, both views.
const BASES: [&str; 4] = [
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
    r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion",
    r"HKU\*\Software\Microsoft\Windows NT\CurrentVersion",
    r"HKU\*\Software\Wow6432Node\Microsoft\Windows NT\CurrentVersion",
];

/// `GlobalFlag` bit that turns silent process exit monitoring on.
const FLG_MONITOR_SILENT_PROCESS_EXIT: u64 = 0x200;

/// What a value makes Windows do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IfeoKind {
    Debugger,
    VerifierDlls,
    MonitorProcess,
}

impl IfeoKind {
    /// Stable, machine-readable name, used as a record field.
    pub fn name(self) -> &'static str {
        match self {
            Self::Debugger => "debugger",
            Self::VerifierDlls => "verifier_dlls",
            Self::MonitorProcess => "monitor_process",
        }
    }

    fn of(value: &str) -> Option<Self> {
        [
            ("Debugger", Self::Debugger),
            ("VerifierDlls", Self::VerifierDlls),
            ("MonitorProcess", Self::MonitorProcess),
        ]
        .into_iter()
        .find(|(name, _)| value.eq_ignore_ascii_case(name))
        .map(|(_, kind)| kind)
    }
}

/// One debugger, verifier DLL list or exit monitor set for an image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfeoEntry {
    pub key: String,
    pub user_sid: Option<String>,
    /// The program the setting is for: the key's name.
    pub image: String,
    pub kind: IfeoKind,
    /// The value's data.
    pub data: String,
    /// `FilterFullPath`, for a value in a filter subkey.
    pub filter_path: Option<String>,
    /// Whether the image's `UseFilter` turns its filter subkeys on; set on filtered entries.
    pub filter_active: Option<bool>,
    /// Whether the image's `GlobalFlag` turns exit monitoring on; set on monitor entries.
    /// `None` when the flag can't be read.
    pub silent_exit_enabled: Option<bool>,
    pub wow64: bool,
    pub definition: Option<&'static str>,
    pub key_last_write: Option<ForensicTimestamp>,
    pub key_cell: Option<u32>,
}

fn builtin() -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    for base in BASES {
        for value in ["Debugger", "VerifierDlls"] {
            out.push((format!(r"{base}\{IFEO}\*"), value));
            out.push((format!(r"{base}\{IFEO}\*\*"), value));
        }
        out.push((format!(r"{base}\{SILENT_EXIT}\*"), "MonitorProcess"));
    }
    out
}

/// The parts of a matched key: the path up to `CurrentVersion`, the image, and whether the key is
/// a filter subkey of the image's.
fn split(key: &str) -> Option<(String, &str, bool)> {
    let segments: Vec<&str> = key.split('\\').collect();
    let at = segments
        .iter()
        .position(|s| s.eq_ignore_ascii_case(IFEO) || s.eq_ignore_ascii_case(SILENT_EXIT))?;
    let image = *segments.get(at + 1)?;
    Some((segments[..at].join("\\"), image, segments.len() > at + 2))
}

fn value_of<'v>(values: &'v [(RegString, RegValue)], name: &str) -> Option<&'v RegValue> {
    values
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

/// A `GlobalFlag`: a `REG_DWORD`, or a string in hex (`0x200`) or decimal.
fn flag(value: &RegValue) -> Option<u64> {
    match value {
        RegValue::DWord(v) => Some(u64::from(*v)),
        RegValue::SZ(s) | RegValue::ExpandSZ(s) => {
            let text = s.as_str().trim();
            match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                Some(hex) => u64::from_str_radix(hex, 16).ok(),
                None => text.parse().ok(),
            }
        }
        _ => None,
    }
}

/// The values of the image's key under `Image File Execution Options`; empty when it has none.
fn image_values(
    reg: &dyn Registry,
    base: &str,
    image: &str,
) -> ForensicResult<Vec<(RegString, RegValue)>> {
    match reg
        .key(&format!(r"{base}\{IFEO}\{image}"))
        .and_then(|k| k.values())
    {
        Ok(values) => Ok(values),
        Err(e) if e.is_registry_not_found() => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

fn silent_exit_enabled(reg: &dyn Registry, base: &str, image: &str) -> ForensicResult<bool> {
    let values = image_values(reg, base, image)?;
    let Some(value) = value_of(&values, "GlobalFlag") else {
        return Ok(false);
    };
    let flag = flag(value).ok_or_else(|| {
        ForensicError::registry_invalid_type(
            "a GlobalFlag number",
            format!(r"{value:?} in {base}\{IFEO}\{image}"),
        )
    })?;
    Ok(flag & FLG_MONITOR_SILENT_PROCESS_EXIT != 0)
}

/// One matched value as an entry; `Ok(None)` for a subkey that isn't a filter.
fn entry(
    reg: &dyn Registry,
    found: ValueMatch,
    out: &mut Vec<ForensicResult<IfeoEntry>>,
) -> ForensicResult<Option<IfeoEntry>> {
    let Some((base, image, nested)) = split(&found.key) else {
        return Ok(None);
    };
    let Some(kind) = IfeoKind::of(&found.value) else {
        return Ok(None);
    };
    let key = reg.key(&found.key)?;
    let (mut filter_path, mut filter_active) = (None, None);
    if nested {
        let values = key.values()?;
        let Some(path) = value_of(&values, "FilterFullPath") else {
            return Ok(None);
        };
        filter_path = path.as_str().map(str::to_string);
        let use_filter =
            value_of(&image_values(reg, &base, image)?, "UseFilter").and_then(RegValue::as_dword);
        filter_active = Some(use_filter.is_some_and(|v| v != 0));
    }
    let Some(data) = found.data.as_str() else {
        return Err(ForensicError::registry_invalid_type(
            "REG_SZ",
            format!(r"{:?} in {}\{}", found.data, found.key, found.value),
        ));
    };
    if data.is_empty() {
        return Ok(None);
    }
    let silent_exit_enabled = if kind == IfeoKind::MonitorProcess {
        match silent_exit_enabled(reg, &base, image) {
            Ok(enabled) => Some(enabled),
            Err(e) => {
                out.push(Err(e));
                None
            }
        }
    } else {
        None
    };
    let key_last_write = match key.info() {
        Ok(info) => info.last_write_time,
        Err(e) => {
            out.push(Err(e));
            None
        }
    };
    Ok(Some(IfeoEntry {
        user_sid: sid_of(&found.key).or(found.sid),
        image: image.to_string(),
        kind,
        data: data.to_string(),
        filter_path,
        filter_active,
        silent_exit_enabled,
        wow64: found
            .key
            .split('\\')
            .any(|s| s.eq_ignore_ascii_case("Wow6432Node")),
        definition: found.definition,
        key_last_write,
        key_cell: key.key_cell(),
        key: found.key,
    }))
}

fn collect(ctx: Option<&ParseContext<'_>>, reg: &dyn Registry) -> Vec<ForensicResult<IfeoEntry>> {
    let builtin = builtin();
    let builtin: Vec<(&str, &str)> = builtin.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let found = locate_values(ctx, reg, &[DEFINITION], &builtin);
    let mut out: Vec<ForensicResult<IfeoEntry>> = missing_hive(reg, r"HKLM\SOFTWARE")
        .into_iter()
        .chain(found.errors)
        .map(Err)
        .collect();
    for found in found.items {
        match entry(reg, found, &mut out) {
            Ok(Some(entry)) => out.push(Ok(entry)),
            Ok(None) => {}
            Err(e) => out.push(Err(e)),
        }
    }
    out
}

/// Reads the built-in locations.
pub fn read_ifeo(reg: &dyn Registry) -> Vec<ForensicResult<IfeoEntry>> {
    collect(None, reg)
}

/// [`ArtifactParserFactory`] emitting one [`ForensicData`] per [`IfeoEntry`].
pub struct IfeoParserFactory {
    descriptor: ParserDescriptor,
}

impl Default for IfeoParserFactory {
    fn default() -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                "windows.registry.ifeo",
                "Image File Execution Options",
                "Debuggers, verifier DLLs and silent exit monitors set for programs",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![RegistryArtifacts::AutoRuns.into()])
            .with_requirements(vec![Requirement::Registry(KeySpec::new(format!(
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\{IFEO}"
            )))]),
        }
    }
}

impl IfeoParserFactory {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ArtifactParserFactory for IfeoParserFactory {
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
                CompactString::const_new("IfeoParserFactory"),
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

fn to_forensic_data(host: &str, provenance: ProvenanceId, entry: IfeoEntry) -> ForensicData {
    let mut data = ForensicData::new(host, RegistryArtifacts::AutoRuns.into(), provenance);
    let value = match entry.kind {
        IfeoKind::Debugger => "Debugger",
        IfeoKind::VerifierDlls => "VerifierDlls",
        IfeoKind::MonitorProcess => "MonitorProcess",
    };
    Origin {
        key: &entry.key,
        value: Some(value),
        user_sid: entry.user_sid.as_deref(),
        key_last_write: entry.key_last_write,
        key_cell: entry.key_cell,
        definition: entry.definition,
    }
    .set(&mut data);
    data.set(dictionary::EVENT_ACTION, "autostart-entry");
    data.set("autostart.mechanism", "ifeo");
    data.set("ifeo.image", entry.image);
    data.set("ifeo.kind", entry.kind.name());
    if entry.kind == IfeoKind::VerifierDlls {
        data.set(dictionary::DLL_NAME, entry.data);
    } else {
        data.set(dictionary::PROCESS_COMMAND_LINE, entry.data);
    }
    if let Some(path) = entry.filter_path {
        data.set("ifeo.filter_path", path);
    }
    if let Some(active) = entry.filter_active {
        data.set("ifeo.filter_active", Field::Bool(active));
    }
    if let Some(enabled) = entry.silent_exit_enabled {
        data.set("ifeo.silent_exit_enabled", Field::Bool(enabled));
    }
    data
}
