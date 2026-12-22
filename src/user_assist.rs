//! UserAssist: what each user started from Explorer, how often, and when last.
//!
//! `Explorer\UserAssist\{guid}\Count` holds one value per program or shortcut. The value name is
//! ROT13 encoded; the data is 72 bytes on Windows 7 and later, 16 on XP and Vista.

use forensic_rs::{dictionary, prelude::*};

use crate::app_id::AppId;
use crate::record::{KeySources, Origin};
use crate::users::{UserEnv, UserKey, for_each_loaded_user, open_existing};

const USER_ASSIST_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist";

/// Record field: times run.
pub const RUN_COUNT: &str = "user_assist.run_count";

/// Values that count the key itself, not a program.
const COUNTERS: [&str; 2] = ["UEME_CTLSESSION", "UEME_CTLCUACount:ctor"];

/// The XP and Vista run counter starts at this number.
const XP_COUNT_BASE: u32 = 5;

/// The decoded data of one value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserAssistData {
    pub run_count: u32,
    /// The number as stored, on the 16-byte layout, whose counter starts at 5.
    pub stored_count: Option<u32>,
    pub focus_count: Option<u32>,
    pub focus_time_ms: Option<u32>,
    /// `None` when the stored time is zero.
    pub last_run: Option<ForensicTimestamp>,
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn time_at(data: &[u8], at: usize) -> Option<ForensicTimestamp> {
    let bytes = data.get(at..at + 8)?.try_into().ok()?;
    let filetime = u64::from_le_bytes(bytes);
    (filetime != 0).then(|| ForensicTimestamp::from_win_filetime(filetime))
}

/// Decodes a value's data; `None` unless it is 16 or 72 bytes long.
pub fn decode_data(data: &[u8]) -> Option<UserAssistData> {
    match data.len() {
        72 => Some(UserAssistData {
            run_count: u32_at(data, 4)?,
            stored_count: None,
            focus_count: u32_at(data, 8),
            focus_time_ms: u32_at(data, 12),
            last_run: time_at(data, 60),
        }),
        16 => {
            let stored = u32_at(data, 4)?;
            Some(UserAssistData {
                run_count: stored.saturating_sub(XP_COUNT_BASE),
                stored_count: Some(stored),
                focus_count: None,
                focus_time_ms: None,
                last_run: time_at(data, 8),
            })
        }
        _ => None,
    }
}

/// ROT13 over ASCII letters; everything else is kept.
pub fn rot13(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => char::from(c as u8 + 13),
            'n'..='z' | 'N'..='Z' => char::from(c as u8 - 13),
            _ => c,
        })
        .collect()
}

/// `name` without XP's `UEME_RUNPATH:`-style prefix.
fn without_prefix(name: &str) -> &str {
    name.strip_prefix("UEME_")
        .and_then(|rest| rest.split_once(':'))
        .filter(|(kind, _)| kind.bytes().all(|b| b.is_ascii_uppercase()))
        .map_or(name, |(_, target)| target)
}

/// One program or shortcut a user started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserAssistEntry {
    pub user_sid: String,
    /// The `Count` key.
    pub key: String,
    /// The subkey of `UserAssist`: what kind of start is counted.
    pub guid: String,
    /// The value name as stored (ROT13).
    pub raw_name: String,
    /// The value name decoded.
    pub name: String,
    pub app: AppId,
    pub data: UserAssistData,
    /// Environment variables an executable path was resolved through that the registry didn't
    /// provide.
    pub assumed_vars: Vec<String>,
    pub key_last_write: Option<ForensicTimestamp>,
    pub key_cell: Option<u32>,
}

/// Reads the UserAssist counts of every user hive under `HKU`.
pub fn read_user_assist(reg: &dyn Registry) -> Vec<ForensicResult<UserAssistEntry>> {
    let mut out = Vec::new();
    let mut errors = Vec::new();
    let res = for_each_loaded_user(
        reg,
        &mut |e| errors.push(Err(e)),
        &mut |sid, user_key, env| {
            if let Err(e) = read_user(sid, &user_key, env, &mut out) {
                out.push(Err(e));
            }
        },
    );
    if let Err(e) = res {
        out.push(Err(e));
    }
    errors.extend(out);
    errors
}

fn read_user<'r>(
    sid: &str,
    user_key: &UserKey<'r>,
    env: &UserEnv<'_>,
    out: &mut Vec<ForensicResult<UserAssistEntry>>,
) -> ForensicResult<()> {
    let Some(user_assist) = open_existing(user_key, USER_ASSIST_PATH)? else {
        return Ok(());
    };
    for guid in user_assist.keys()? {
        let guid = guid.name.into_string();
        let count = user_assist
            .open_child(&guid)
            .and_then(|k| open_existing(&k, "Count"));
        match count {
            Ok(Some(count)) => {
                let key = format!(r"HKU\{sid}\{USER_ASSIST_PATH}\{guid}\Count");
                if let Err(e) = read_count(sid, &key, &guid, &count, env, out) {
                    out.push(Err(e));
                }
            }
            Ok(None) => {}
            Err(e) => out.push(Err(e)),
        }
    }
    Ok(())
}

fn read_count(
    sid: &str,
    key: &str,
    guid: &str,
    count: &UserKey<'_>,
    env: &UserEnv<'_>,
    out: &mut Vec<ForensicResult<UserAssistEntry>>,
) -> ForensicResult<()> {
    let key_cell = count.key_cell();
    let key_last_write = match count.info() {
        Ok(info) => info.last_write_time,
        Err(e) => {
            out.push(Err(e));
            None
        }
    };
    for (raw_name, value) in count.values()? {
        if raw_name.is_empty() {
            continue;
        }
        let name = rot13(&raw_name);
        if COUNTERS.contains(&name.as_str()) {
            continue;
        }
        let Some(data) = value.as_binary().and_then(decode_data) else {
            out.push(Err(ForensicError::registry_invalid_type(
                "REG_BINARY of 16 or 72 bytes",
                format!(r"{:?} in {key}\{raw_name}", value.value_type()),
            )));
            continue;
        };
        let target = without_prefix(&name);
        let app = AppId::classify(target, env.vars);
        let assumed_vars = match app {
            AppId::Executable(_) => AppId::csidl_vars(target, env.vars)
                .into_iter()
                .filter(|var| env.assumed.contains(var.as_str()))
                .collect(),
            _ => Vec::new(),
        };
        out.push(Ok(UserAssistEntry {
            user_sid: sid.to_string(),
            key: key.to_string(),
            guid: guid.to_string(),
            raw_name: raw_name.into_string(),
            name,
            app,
            data,
            assumed_vars,
            key_last_write,
            key_cell,
        }));
    }
    Ok(())
}

/// [`ArtifactParserFactory`] emitting one [`ForensicData`] per [`UserAssistEntry`].
pub struct UserAssistParserFactory {
    descriptor: ParserDescriptor,
}

impl Default for UserAssistParserFactory {
    fn default() -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                "windows.registry.user_assist",
                "UserAssist",
                "Programs each user started from Explorer, with run counts and last run time",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![RegistryArtifacts::UserAssist.into()])
            .with_requirements(vec![Requirement::Registry(KeySpec::new(format!(
                r"HKU\*\{USER_ASSIST_PATH}"
            )))]),
        }
    }
}

impl UserAssistParserFactory {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ArtifactParserFactory for UserAssistParserFactory {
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
                CompactString::const_new("UserAssistParserFactory"),
            )
        })?;
        let host = ctx.host().to_string();
        let mut sources = KeySources::new(ctx);
        let out: Vec<ForensicResult<ForensicData>> = read_user_assist(registry.as_ref())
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

fn to_forensic_data(host: &str, provenance: ProvenanceId, entry: UserAssistEntry) -> ForensicData {
    let mut data = ForensicData::new(host, RegistryArtifacts::UserAssist.into(), provenance);
    Origin {
        key: &entry.key,
        value: Some(&entry.raw_name),
        user_sid: Some(&entry.user_sid),
        key_last_write: entry.key_last_write,
        key_cell: entry.key_cell,
        definition: None,
    }
    .set(&mut data);
    data.set(dictionary::EVENT_ACTION, "program-run");
    data.set("user_assist.guid", entry.guid);
    data.set("user_assist.name", entry.name);
    data.set(RUN_COUNT, u64::from(entry.data.run_count));
    if let Some(stored) = entry.data.stored_count {
        data.set("user_assist.stored_count", u64::from(stored));
    }
    if let Some(focus) = entry.data.focus_count {
        data.set("user_assist.focus_count", u64::from(focus));
    }
    if let Some(ms) = entry.data.focus_time_ms {
        data.set("user_assist.focus_time_ms", u64::from(ms));
    }
    data.set("user_assist.app.kind", entry.app.kind());
    match entry.app {
        AppId::Executable(path) => data.set(dictionary::PROCESS_EXECUTABLE, path),
        AppId::Aumid(aumid) => data.set("windows.aumid", aumid),
        AppId::Process(pid) => data.set("process.pid", pid),
        AppId::UnresolvedCsidl(_) | AppId::MalformedPid(_) => {}
    }
    if let Some(ts) = entry.data.last_run {
        data.set(dictionary::TIMESTAMP, ts);
    }
    if !entry.assumed_vars.is_empty() {
        data.insert(
            Text::Borrowed("user_assist.app.assumed_vars"),
            Field::Array(entry.assumed_vars.into_iter().map(Text::Owned).collect()),
        );
    }
    data
}
