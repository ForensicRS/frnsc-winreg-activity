//! COM classes registered per user, the usual place for a COM hijack: Windows looks in the user's
//! classes before the machine's.
//!
//! These are registrations, not proven hijacks: many programs register classes per user. A hijack
//! planted in the machine-wide classes is not found here; those are only read to say whether a
//! user's class shadows one.

use std::collections::{BTreeMap, BTreeSet};

use forensic_rs::{dictionary, prelude::*};

use crate::locate::{locate_keys_union, locate_values_where};
use crate::record::{KeySources, Origin};
use crate::users::sid_of;

const DEFINITIONS: [&str; 3] = [
    "WindowsCOMInprocServers",
    "WindowsCOMInprocHandlers",
    "WindowsCOMLocalServers",
];

/// The subkeys of a class that say what it loads or starts.
const KINDS: [&str; 6] = [
    "InprocServer",
    "InprocServer32",
    "InprocHandler",
    "InprocHandler32",
    "LocalServer32",
    "TreatAs",
];

const MACHINE_CLASSES: &str = r"HKLM\SOFTWARE\Classes";

/// One per-user registration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComRegistration {
    /// The server subkey; the class key when the server is a value of it.
    pub key: String,
    pub user_sid: Option<String>,
    pub clsid: String,
    /// `InprocServer32`, `TreatAs`, ...
    pub server_kind: String,
    /// The default value: a DLL, a command line, or for `TreatAs` another CLSID.
    pub server: Option<String>,
    pub server_executable: Option<String>,
    pub wow64: bool,
    /// Whether the machine registers this class in the same view. `None` when that can't be read.
    pub shadows_machine: Option<bool>,
    /// What the machine registers under the same kind.
    pub machine_server: Option<String>,
    pub definition: Option<&'static str>,
    pub key_last_write: Option<ForensicTimestamp>,
    pub key_cell: Option<u32>,
}

/// What a matched path says about the class it is in.
struct ClassPath<'p> {
    wow64: bool,
    clsid: &'p str,
    /// The server subkey's name, or `None` for the class key itself.
    kind: Option<&'static str>,
}

fn kind_of(name: &str) -> Option<&'static str> {
    KINDS.into_iter().find(|k| name.eq_ignore_ascii_case(k))
}

/// `key` as a per-user `...CLSID\{id}[\kind]` path. A `CLSID` directly under a hive is only the
/// classes in a `_Classes` hive.
fn class_path(key: &str) -> Option<ClassPath<'_>> {
    let segments: Vec<&str> = key.split('\\').collect();
    let at = segments
        .iter()
        .position(|s| s.eq_ignore_ascii_case("CLSID"))?;
    if at == 2 && !segments[1].to_ascii_lowercase().ends_with("_classes") {
        return None;
    }
    let kind = match &segments[at + 1..] {
        [_] => None,
        [_, kind] => Some(kind_of(kind)?),
        _ => return None,
    };
    Some(ClassPath {
        wow64: segments[..at]
            .iter()
            .any(|s| s.eq_ignore_ascii_case("Wow6432Node")),
        clsid: segments[at + 1],
        kind,
    })
}

fn builtin() -> Vec<String> {
    let mut out = Vec::new();
    for root in [r"HKU\*\Software\Classes", r"HKU\*"] {
        for view in ["", r"Wow6432Node\"] {
            for kind in KINDS {
                out.push(format!(r"{root}\{view}CLSID\*\{kind}"));
            }
        }
    }
    out
}

fn is_user_pattern(pattern: &str) -> bool {
    let hive = pattern.split('\\').next().unwrap_or_default();
    hive.eq_ignore_ascii_case("HKU") || hive.eq_ignore_ascii_case("HKEY_USERS")
}

fn text(values: &[(RegString, RegValue)], name: &str, key: &str) -> ForensicResult<Option<String>> {
    match values.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)) {
        None => Ok(None),
        Some((_, RegValue::SZ(s) | RegValue::ExpandSZ(s))) => Ok(Some(s.as_str().to_string())),
        Some((_, other)) => Err(ForensicError::registry_invalid_type(
            "REG_SZ",
            format!(r"{other:?} in {key}\{name}"),
        )),
    }
}

/// The machine's side of a class: whether it is registered, and its server of the same kind.
fn machine(
    reg: &dyn Registry,
    wow64: bool,
    clsid: &str,
    kind: &str,
) -> ForensicResult<(bool, Option<String>)> {
    let view = if wow64 { r"Wow6432Node\" } else { "" };
    let class = format!(r"{MACHINE_CLASSES}\{view}CLSID\{clsid}");
    let class_key = match reg.key(&class) {
        Ok(key) => key,
        Err(e) if e.is_registry_not_found() => return Ok((false, None)),
        Err(e) => return Err(e),
    };
    let server = match reg.key(&format!(r"{class}\{kind}")) {
        Ok(key) => text(&key.values()?, "", &class)?,
        Err(e) if e.is_registry_not_found() => text(&class_key.values()?, kind, &class)?,
        Err(e) => return Err(e),
    };
    Ok((true, server))
}

/// The value-form servers and, per server key, the definition that names it.
struct FromCatalog {
    values: Vec<(String, String, RegValue, &'static str)>,
    keys: BTreeMap<String, &'static str>,
}

fn from_catalog(
    ctx: Option<&ParseContext<'_>>,
    reg: &dyn Registry,
    errors: &mut Vec<ForensicError>,
) -> FromCatalog {
    let found = locate_values_where(ctx, reg, &DEFINITIONS, &[], &is_user_pattern);
    errors.extend(found.errors);
    let mut out = FromCatalog {
        values: Vec::new(),
        keys: BTreeMap::new(),
    };
    for m in found.items {
        let (Some(definition), Some(path)) = (m.definition, class_path(&m.key)) else {
            continue;
        };
        if path.kind.is_some() {
            out.keys.insert(m.key.to_lowercase(), definition);
        } else if let Some(kind) = kind_of(&m.value) {
            out.values
                .push((m.key, kind.to_string(), m.data, definition));
        }
    }
    out
}

/// A registration before the machine side is looked up.
struct Found {
    key: String,
    kind: String,
    server: Option<String>,
    server_executable: Option<String>,
    definition: Option<&'static str>,
    sid: Option<String>,
}

fn collect(
    ctx: Option<&ParseContext<'_>>,
    reg: &dyn Registry,
) -> Vec<ForensicResult<ComRegistration>> {
    let builtin = builtin();
    let builtin: Vec<&str> = builtin.iter().map(String::as_str).collect();
    let keys = locate_keys_union(ctx, reg, &[], &builtin);
    let mut errors = keys.errors;
    let catalog = from_catalog(ctx, reg, &mut errors);

    let mut found = Vec::new();
    for key in keys.items {
        if class_path(&key.path).is_none() {
            continue;
        }
        let values = match reg.key(&key.path).and_then(|k| k.values()) {
            Ok(values) => values,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        let mut read = |name| {
            text(&values, name, &key.path).unwrap_or_else(|e| {
                errors.push(e);
                None
            })
        };
        let server = read("");
        let server_executable = read("ServerExecutable");
        let kind = class_path(&key.path).and_then(|p| p.kind);
        found.push(Found {
            kind: kind.unwrap_or_default().to_string(),
            server,
            server_executable,
            definition: catalog.keys.get(&key.path.to_lowercase()).copied(),
            sid: key.sid,
            key: key.path,
        });
    }
    for (key, kind, data, definition) in catalog.values {
        match data.as_str() {
            Some(server) => found.push(Found {
                server: Some(server.to_string()),
                server_executable: None,
                definition: Some(definition),
                sid: None,
                kind,
                key,
            }),
            None => errors.push(ForensicError::registry_invalid_type(
                "REG_SZ",
                format!(r"{data:?} in {key}\{kind}"),
            )),
        }
    }

    let machine_readable = reg.key(&format!(r"{MACHINE_CLASSES}\CLSID")).map(|_| ());
    let mut out: Vec<ForensicResult<ComRegistration>> = Vec::new();
    let mut seen = BTreeSet::new();
    for f in found {
        let Some(path) = class_path(&f.key) else {
            continue;
        };
        let user_sid = sid_of(&f.key).or(f.sid);
        let identity = (
            user_sid.clone(),
            path.wow64,
            path.clsid.to_lowercase(),
            f.kind.clone(),
            f.server.clone(),
        );
        if !seen.insert(identity) {
            continue;
        }
        let (shadows_machine, machine_server) = match &machine_readable {
            Ok(()) => match machine(reg, path.wow64, path.clsid, &f.kind) {
                Ok((shadows, server)) => (Some(shadows), server),
                Err(e) => {
                    out.push(Err(e));
                    (None, None)
                }
            },
            Err(_) => (None, None),
        };
        let (mut key_last_write, mut key_cell) = (None, None);
        match reg.key(&f.key) {
            Ok(key) => {
                key_cell = key.key_cell();
                match key.info() {
                    Ok(info) => key_last_write = info.last_write_time,
                    Err(e) => out.push(Err(e)),
                }
            }
            Err(e) => out.push(Err(e)),
        }
        out.push(Ok(ComRegistration {
            user_sid,
            clsid: path.clsid.to_string(),
            server_kind: f.kind,
            server: f.server,
            server_executable: f.server_executable,
            wow64: path.wow64,
            shadows_machine,
            machine_server,
            definition: f.definition,
            key_last_write,
            key_cell,
            key: f.key,
        }));
    }
    // One error for the run, and only when there was something to compare.
    if let Err(e) = machine_readable
        && out.iter().any(Result::is_ok)
    {
        errors.push(ForensicError::other(
            "com_hijacks",
            format!("machine classes not read, shadowing unknown: {e}"),
        ));
    }
    errors.into_iter().map(Err).chain(out).collect()
}

/// Reads the built-in locations.
pub fn read_user_com(reg: &dyn Registry) -> Vec<ForensicResult<ComRegistration>> {
    collect(None, reg)
}

/// [`ArtifactParserFactory`] emitting one [`ForensicData`] per [`ComRegistration`].
pub struct ComHijacksParserFactory {
    descriptor: ParserDescriptor,
}

impl Default for ComHijacksParserFactory {
    fn default() -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                "windows.registry.com_hijacks",
                "Per-user COM registrations",
                "COM classes registered per user, and whether they shadow a machine class",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![RegistryArtifacts::AutoRuns.into()])
            .with_requirements(vec![Requirement::Registry(KeySpec::new(
                r"HKU\*".to_string(),
            ))]),
        }
    }
}

impl ComHijacksParserFactory {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ArtifactParserFactory for ComHijacksParserFactory {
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
                CompactString::const_new("ComHijacksParserFactory"),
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

fn to_forensic_data(host: &str, provenance: ProvenanceId, entry: ComRegistration) -> ForensicData {
    let mut data = ForensicData::new(host, RegistryArtifacts::AutoRuns.into(), provenance);
    Origin {
        key: &entry.key,
        value: None,
        user_sid: entry.user_sid.as_deref(),
        key_last_write: entry.key_last_write,
        key_cell: entry.key_cell,
        definition: entry.definition,
    }
    .set(&mut data);
    data.set(dictionary::EVENT_ACTION, "com-registration");
    data.set("autostart.mechanism", "com");
    data.set("com.clsid", entry.clsid);
    if let Some(server) = entry.server {
        match entry.server_kind.as_str() {
            "TreatAs" => data.set("com.treat_as", server),
            "LocalServer32" => data.set(dictionary::PROCESS_COMMAND_LINE, server),
            _ => data.set(dictionary::DLL_PATH, server),
        }
    }
    data.set("com.server_kind", entry.server_kind);
    if let Some(executable) = entry.server_executable {
        data.set("com.server_executable", executable);
    }
    data.set("com.wow64", Field::Bool(entry.wow64));
    if let Some(shadows) = entry.shadows_machine {
        data.set("com.shadows_machine", Field::Bool(shadows));
    }
    if let Some(server) = entry.machine_server {
        data.set("com.machine_server", server);
    }
    data
}
