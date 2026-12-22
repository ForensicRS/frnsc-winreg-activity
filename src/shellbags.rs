//! ShellBags: the folders a user opened in Explorer, kept so each one reopens with its last view.
//!
//! `HKU\<sid>\Software\Microsoft\Windows\Shell\BagMRU` (`NTUSER.DAT`) and
//! `HKU\<sid>_Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` (`UsrClass.dat`,
//! where Windows 7 and later keep most of them) are a tree mirroring the shell namespace. Each key
//! holds one `REG_BINARY` value per child folder, named `0`, `1`, ..., whose data is that folder's
//! shell item (one entry of an ITEMIDLIST), and `MRUListEx`: those names as little-endian `u32`s,
//! most recent first, ended by `0xFFFFFFFF`. A child's own children are under the subkey of the
//! same name, whose `NodeSlot` names its view settings under `Bags`.
//!
//! A folder's path is its ancestors' items joined: `My Computer` / `C:\` / `Users` / ...; a
//! volume, a UNC location and a namespace root start a path of their own.
//!
//! Times: a file entry item carries the folder's modified time and, in its `0xbeef0004`
//! extension, its created and accessed times, as they were when the item was recorded; all are
//! FAT times (UTC, 2 s precision). A key's last-write time is when its list last changed, which
//! is for the child `MRUListEx` puts first: for that child it is when the folder was last opened.

use std::collections::BTreeMap;

use forensic_rs::{dictionary, prelude::*};
use frnsc_shell::push_segment;
pub use frnsc_shell::{ArchiveEntry, FileEntry, NetworkLocation, ShellItem, parse_shell_item};

use crate::locate::locate_keys;

/// The name this parser looks for in the run's artifact catalog.
pub const DEFINITION: &str = "WindowsShellBags";

const BUILTIN_PATTERNS: [&str; 2] = [
    r"HKU\*\Software\Microsoft\Windows\Shell\BagMRU",
    r"HKU\*\Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
];

/// What a user's class hive is loaded under in `HKU`, after the user's SID.
const CLASSES_SUFFIX: &str = "_Classes";

/// Deeper than any real folder tree; stops a key that loops back on itself.
const MAX_DEPTH: usize = 128;

/// One folder (or file) a `BagMRU` tree records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellBagEntry {
    pub user_sid: Option<String>,
    /// The key holding the item's value: `BagMRU` or one of its subkeys.
    pub key: String,
    /// The value's name, as stored (`0`, `1`, ...).
    pub index: String,
    /// The value names from `BagMRU` down to this item, e.g. `[1, 0, 3]`.
    pub mru_path: Vec<u32>,
    pub item: ShellItem,
    /// The item's path, its ancestors' names joined.
    pub path: String,
    /// The item's `NodeSlot`: its view settings are under `Bags\<slot>`.
    pub node_slot: Option<u32>,
    /// Where the parent's `MRUListEx` puts the item, 0 being the most recent; `None` when it
    /// isn't listed.
    pub mru_position: Option<usize>,
    /// Last-write time of the key holding the item's value.
    pub key_last_write: Option<ForensicTimestamp>,
    /// The key's cell offset in its hive, when the registry says (`registry.key.cell`).
    pub key_cell: Option<u32>,
    /// Last-write time of the item's own subkey: when its list of children last changed.
    pub subkey_last_write: Option<ForensicTimestamp>,
}

impl ShellBagEntry {
    /// When the folder was last opened, as far as the tree says: the last-write time of the key
    /// holding it, when the item is first in that key's `MRUListEx`.
    pub fn last_opened(&self) -> Option<ForensicTimestamp> {
        (self.mru_position == Some(0))
            .then_some(self.key_last_write)
            .flatten()
    }
}

/// The value names `MRUListEx` lists, in order. A trailing partial entry is ignored, as Windows
/// would; the list ends at `0xFFFFFFFF`.
fn mru_order(data: &[u8]) -> Vec<String> {
    data.as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .take_while(|&i| i != u32::MAX)
        .map(|i| i.to_string())
        .collect()
}

/// Every item of the `BagMRU` tree at `key`, parents before children. A missing key is
/// nothing; a key that can't be read, an item that isn't `REG_BINARY` or can't be decoded, is
/// one `Err` item, and the rest of the tree is still read.
pub fn read_shellbags(
    registry: &dyn Registry,
    key: &str,
    user_sid: Option<String>,
) -> Vec<ForensicResult<ShellBagEntry>> {
    let opened = match registry.key(key) {
        Ok(opened) => opened,
        Err(e) if e.is_registry_not_found() => return Vec::new(),
        Err(e) => return vec![Err(e)],
    };
    let mut out = Vec::new();
    let cell = opened.key_cell();
    let last_write = match opened.info() {
        Ok(info) => info.last_write_time,
        Err(e) => {
            out.push(Err(e));
            None
        }
    };
    let node = Node {
        key: key.to_string(),
        path: String::new(),
        mru_path: Vec::new(),
        last_write,
        cell,
    };
    walk(&opened, &node, &user_sid, &mut out);
    out
}

/// Where the walk is: the key, the path its items extend, and the key's last-write time.
struct Node {
    key: String,
    path: String,
    mru_path: Vec<u32>,
    last_write: Option<ForensicTimestamp>,
    cell: Option<u32>,
}

fn walk(
    key: &RegKey<'_, dyn Registry + '_>,
    node: &Node,
    user_sid: &Option<String>,
    out: &mut Vec<ForensicResult<ShellBagEntry>>,
) {
    if node.mru_path.len() >= MAX_DEPTH {
        out.push(Err(ForensicError::other(
            "shellbags",
            format!("{}: deeper than {MAX_DEPTH} levels, not followed", node.key),
        )));
        return;
    }
    let values = match key.values() {
        Ok(values) => values,
        Err(e) => {
            out.push(Err(e));
            return;
        }
    };
    let subkeys: BTreeMap<String, Option<ForensicTimestamp>> = match key.keys() {
        Ok(keys) => keys
            .into_iter()
            .map(|k| (k.name.into_string(), k.last_write))
            .collect(),
        Err(e) => {
            out.push(Err(e));
            BTreeMap::new()
        }
    };
    let order = values
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("MRUListEx"))
        .and_then(|(_, v)| v.as_binary().map(mru_order))
        .unwrap_or_default();
    let mut items: Vec<(u32, String, RegValue)> = values
        .into_iter()
        .filter_map(|(name, value)| {
            name.parse::<u32>()
                .ok()
                .map(|i| (i, name.into_string(), value))
        })
        .collect();
    items.sort_by_key(|(i, _, _)| *i);
    for (slot, name, value) in items {
        let Some(data) = value.as_binary() else {
            out.push(Err(ForensicError::registry_invalid_type(
                "REG_BINARY",
                format!(r"{value:?} in {}\{name}", node.key),
            )));
            continue;
        };
        let mut mru_path = node.mru_path.clone();
        mru_path.push(slot);
        let (item, segment) = match parse_shell_item(data) {
            Ok(item) => {
                let segment = item.name();
                (Some(item), segment)
            }
            Err(e) => {
                out.push(Err(ForensicError::other(
                    "shellbags",
                    format!(r"{}\{name}: {e}", node.key),
                )));
                (
                    None,
                    format!("<0x{:02x}>", data.get(2).copied().unwrap_or_default()),
                )
            }
        };
        let path = match &item {
            Some(item) => push_segment(&node.path, &segment, item.is_absolute()),
            // Unlike `push_segment`, a bad first item keeps the leading separator.
            None => format!(r"{}\{segment}", node.path.trim_end_matches('\\')),
        };
        let child_key = format!(r"{}\{name}", node.key);
        let child = subkeys
            .contains_key(&name)
            .then(|| key.open_child(&name))
            .transpose();
        let child = match child {
            Ok(child) => child,
            Err(e) => {
                out.push(Err(e));
                None
            }
        };
        let node_slot = child
            .as_ref()
            .and_then(|c| c.value("NodeSlot").ok())
            .and_then(|v| v.as_dword());
        let subkey_last_write = subkeys.get(&name).copied().flatten();
        if let Some(item) = item {
            out.push(Ok(ShellBagEntry {
                user_sid: user_sid.clone(),
                key: node.key.clone(),
                mru_position: order.iter().position(|i| *i == name),
                index: name,
                mru_path: mru_path.clone(),
                item,
                path: path.clone(),
                node_slot,
                key_last_write: node.last_write,
                key_cell: node.cell,
                subkey_last_write,
            }));
        }
        if let Some(child) = child {
            let next = Node {
                key: child_key,
                path,
                mru_path,
                last_write: subkey_last_write,
                cell: child.key_cell(),
            };
            walk(&child, &next, user_sid, out);
        }
    }
}

/// The user a `HKU\<sid>\...` or `HKU\<sid>_Classes\...` path is under.
fn sid_of(key: &str) -> Option<String> {
    let mut segments = key.split('\\');
    let hive = segments.next()?;
    (hive.eq_ignore_ascii_case("HKU") || hive.eq_ignore_ascii_case("HKEY_USERS"))
        .then(|| segments.next())
        .flatten()
        .map(|user| {
            user.strip_suffix(CLASSES_SUFFIX)
                .unwrap_or(user)
                .to_string()
        })
}

/// [`ArtifactParserFactory`] emitting one [`ForensicData`] per [`ShellBagEntry`].
pub struct ShellBagsParserFactory {
    descriptor: ParserDescriptor,
}

impl Default for ShellBagsParserFactory {
    fn default() -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                "windows.registry.shellbags",
                "ShellBags",
                "Folders, shares and archives each user opened in Explorer, from NTUSER and UsrClass BagMRU",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![RegistryArtifacts::ShellBags.into()])
            .with_requirements(vec![Requirement::Artifact(ArtifactRef::from_static(DEFINITION))]),
        }
    }
}

impl ShellBagsParserFactory {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ArtifactParserFactory for ShellBagsParserFactory {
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
                CompactString::const_new("ShellBagsParserFactory"),
            )
        })?;
        let located = locate_keys(ctx, registry.as_ref(), DEFINITION, &BUILTIN_PATTERNS);
        let definition = located.by_catalog.then_some(DEFINITION);
        let host = ctx.host().to_string();
        let acquisition = ctx.acquisition();
        let mut out: Vec<ForensicResult<ForensicData>> =
            located.errors.into_iter().map(Err).collect();
        for key in located.keys {
            let source = ctx.register_source(match acquisition {
                Acquisition::LiveApi => SourceKey::Live {
                    host: host.clone(),
                    api: "Registry".into(),
                },
                _ => SourceKey::Path(key.path.clone()),
            });
            let sid = key.sid.clone().or_else(|| sid_of(&key.path));
            for entry in read_shellbags(registry.as_ref(), &key.path, sid) {
                out.push(entry.map(|entry| {
                    let provenance = source.mint(acquisition, Recovery::Allocated);
                    to_forensic_data(&host, provenance, definition, entry)
                }));
            }
        }
        Ok(ParserRun::pull(out.into_iter()))
    }
}

fn to_forensic_data(
    host: &str,
    provenance: ProvenanceId,
    definition: Option<&'static str>,
    entry: ShellBagEntry,
) -> ForensicData {
    let last_opened = entry.last_opened();
    let mut data = ForensicData::new(host, RegistryArtifacts::ShellBags.into(), provenance);
    data.set(dictionary::EVENT_ACTION, "folder-opened");
    if let Some(sid) = entry.user_sid {
        data.set(dictionary::USER_ID, sid);
    }
    data.set(dictionary::FILE_PATH, entry.path);
    data.set(dictionary::FILE_NAME, entry.item.name());
    data.set("shellbags.item_type", entry.item.kind());
    match &entry.item {
        ShellItem::File(file) => {
            if let Some(ts) = file.modified {
                data.set(dictionary::FILE_MODIFIED, ts);
            }
            if let Some(ts) = file.created {
                data.set(dictionary::FILE_CREATED, ts);
            }
            if let Some(ts) = file.accessed {
                data.set(dictionary::FILE_ACCESSED, ts);
            }
            if let Some(entry) = file.mft_entry {
                data.set(dictionary::FILE_INODE, entry);
            }
            if let Some(seq) = file.mft_sequence {
                data.set("shellbags.mft_sequence", seq as u64);
            }
        }
        ShellItem::Network(net) => {
            if let Some(description) = &net.description {
                data.set("shellbags.network.description", description.clone());
            }
            if let Some(comment) = &net.comment {
                data.set("shellbags.network.comment", comment.clone());
            }
        }
        ShellItem::RootFolder { guid, .. } | ShellItem::ControlPanel { guid } => {
            data.set("shellbags.guid", guid.clone());
        }
        _ => {}
    }
    let mru_path: Vec<String> = entry.mru_path.iter().map(u32::to_string).collect();
    data.set("shellbags.mru_path", mru_path.join("/"));
    if let Some(position) = entry.mru_position {
        data.set("shellbags.mru_position", position as u64);
    }
    if let Some(slot) = entry.node_slot {
        data.set("shellbags.node_slot", slot as u64);
    }
    if let Some(ts) = entry.subkey_last_write {
        data.set("shellbags.subkey_last_write", ts);
    }
    if let Some(ts) = last_opened {
        data.set("shellbags.last_opened", ts);
    }
    let (_, key) = entry
        .key
        .split_once('\\')
        .unwrap_or(("", entry.key.as_str()));
    data.set(dictionary::REGISTRY_KEY, key.to_string());
    data.set(dictionary::REGISTRY_VALUE, entry.index);
    if let Some(ts) = entry.key_last_write {
        data.set(dictionary::REGISTRY_KEY_LAST_WRITE, ts);
    }
    if let Some(cell) = entry.key_cell {
        data.set(dictionary::REGISTRY_KEY_CELL, u64::from(cell));
    }
    if let Some(definition) = definition {
        data.set(dictionary::ARTIFACT_DEFINITION, definition);
    }
    data
}
