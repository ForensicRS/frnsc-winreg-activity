//! What every parser added after `run_keys` shares: one provenance source per key, and the
//! registry fields of a record.

use std::collections::BTreeMap;

use forensic_rs::{dictionary, prelude::*};

/// One source per key; on a live run, the one registry API for all of them.
pub(crate) struct KeySources<'c, 'a> {
    ctx: &'c ParseContext<'a>,
    live: Option<SourceHandle>,
    by_key: BTreeMap<String, SourceHandle>,
}

impl<'c, 'a> KeySources<'c, 'a> {
    pub(crate) fn new(ctx: &'c ParseContext<'a>) -> Self {
        let live = (ctx.acquisition() == Acquisition::LiveApi).then(|| {
            ctx.register_source(SourceKey::Live {
                host: ctx.host().to_string(),
                api: "Registry".into(),
            })
        });
        Self {
            ctx,
            live,
            by_key: BTreeMap::new(),
        }
    }

    /// The provenance of a record read from `key`.
    pub(crate) fn mint(&mut self, key: &str) -> ProvenanceId {
        let source = self.by_key.entry(key.to_string()).or_insert_with(|| {
            self.live
                .clone()
                .unwrap_or_else(|| self.ctx.register_source(SourceKey::Path(key.to_string())))
        });
        source.mint(self.ctx.acquisition(), Recovery::Allocated)
    }
}

/// Where in the registry a record came from.
pub(crate) struct Origin<'a> {
    /// `HKLM\...` or `HKU\<sid>\...`.
    pub key: &'a str,
    pub value: Option<&'a str>,
    pub user_sid: Option<&'a str>,
    pub key_last_write: Option<ForensicTimestamp>,
    pub key_cell: Option<u32>,
    pub definition: Option<&'static str>,
}

impl Origin<'_> {
    pub(crate) fn set(&self, data: &mut ForensicData) {
        let (_, sub) = self.key.split_once('\\').unwrap_or(("", self.key));
        data.set(dictionary::REGISTRY_KEY, sub.to_string());
        match self.value {
            Some(value) => {
                data.set(dictionary::REGISTRY_VALUE, value.to_string());
                data.set(dictionary::REGISTRY_PATH, format!("{}\\{value}", self.key));
            }
            None => data.set(dictionary::REGISTRY_PATH, self.key.to_string()),
        }
        if let Some(sid) = self.user_sid {
            data.set(dictionary::USER_ID, sid.to_string());
        }
        if let Some(ts) = self.key_last_write {
            data.set(dictionary::REGISTRY_KEY_LAST_WRITE, ts);
        }
        if let Some(cell) = self.key_cell {
            data.set(dictionary::REGISTRY_KEY_CELL, u64::from(cell));
        }
        if let Some(definition) = self.definition {
            data.set(dictionary::ARTIFACT_DEFINITION, definition);
        }
    }
}

/// An error when the hive at `root` isn't there, so that nothing found under it can't be read as
/// nothing present.
pub(crate) fn missing_hive(reg: &dyn Registry, root: &str) -> Option<ForensicError> {
    reg.key(root).err().map(|e| {
        ForensicError::other(
            "registry",
            format!("{root} is not readable, so nothing under it was searched: {e}"),
        )
    })
}
