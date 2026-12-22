//! Where a registry artifact's keys are: through the run's artifact catalog when it has the
//! definition, else through the parser's own key patterns.

use std::collections::BTreeMap;

use forensic_rs::catalog::{Os, expand};
use forensic_rs::host_profile::HostProfile;
use forensic_rs::prelude::*;

/// One key a pattern matched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeyMatch {
    pub path: String,
    /// The user it was expanded for, from a `%%users.sid%%` placeholder.
    pub sid: Option<String>,
    /// The parent of a pattern ending in `\*`, matched for its values: ForensicArtifacts reads
    /// `...\Run\*` as the Run key's values as well as its subkeys.
    pub values_of_wildcard: bool,
}

/// The keys of one definition, sorted by path, and how they were found.
pub(crate) struct LocatedKeys {
    pub keys: Vec<KeyMatch>,
    /// Whether the catalog's definition gave the patterns (else the parser's own did).
    pub by_catalog: bool,
    /// Patterns that couldn't be expanded or read, and definition sources that never became a
    /// pattern: parts of the evidence that weren't examined.
    pub errors: Vec<ForensicError>,
}

/// The keys `definition` names, expanded for this host, when the run's catalog has it; else the
/// keys `builtin` (patterns in [`RegistryExt::expand_key_pattern`] syntax) match.
pub(crate) fn locate_keys(
    ctx: &ParseContext<'_>,
    registry: &dyn Registry,
    definition: &str,
    builtin: &[&str],
) -> LocatedKeys {
    let mut errors = Vec::new();
    let from_catalog = ctx
        .sources()
        .catalog()
        .and_then(|catalog| catalog.get(definition).map(|def| (catalog, def)));
    let by_catalog = from_catalog.is_some();
    let patterns: Vec<(String, Option<String>)> = match from_catalog {
        Some((catalog, def)) => {
            let empty = HostProfile::default();
            let host = ctx.host_profile().unwrap_or(&empty);
            let expansion = expand(def, catalog.as_ref(), host, Os::Windows);
            errors.extend(expansion.unresolved.into_iter().map(|u| {
                ForensicError::other(
                    "catalog",
                    format!(
                        "{definition}: source {:?} was not searched: {}",
                        u.source, u.reason
                    ),
                )
            }));
            expansion
                .keys
                .into_iter()
                .map(|k| (k.pattern, k.sid))
                .collect()
        }
        None => builtin.iter().map(|p| (p.to_string(), None)).collect(),
    };

    let mut found: BTreeMap<String, KeyMatch> = BTreeMap::new();
    let mut expand_into =
        |pattern: &str, sid: &Option<String>, values_of_wildcard: bool| match registry
            .expand_key_pattern(pattern)
        {
            Ok(paths) => {
                for path in paths {
                    found.entry(path.clone()).or_insert(KeyMatch {
                        path,
                        sid: sid.clone(),
                        values_of_wildcard,
                    });
                }
            }
            Err(e) => errors.push(ForensicError::other(
                "registry",
                format!("{definition}: expanding {pattern}: {e}"),
            )),
        };
    for (pattern, sid) in &patterns {
        expand_into(pattern, sid, false);
        if let Some(parent) = pattern.strip_suffix("\\*") {
            expand_into(parent, sid, true);
        }
    }
    LocatedKeys {
        keys: found.into_values().collect(),
        by_catalog,
        errors,
    }
}

/// A server key a union lookup matched, and the definition that names it too, if one does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnionKey {
    pub path: String,
    pub sid: Option<String>,
    pub definition: Option<&'static str>,
}

/// A registry value found at a location.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ValueMatch {
    pub key: String,
    pub value: String,
    pub data: RegValue,
    pub sid: Option<String>,
    pub definition: Option<&'static str>,
}

/// What a union lookup found, sorted by path, and what it could not read.
pub(crate) struct Found<T> {
    pub items: Vec<T>,
    pub errors: Vec<ForensicError>,
}

/// One pattern to expand: a key pattern, the value wanted (`*`: every value; unused for keys)
/// and where the pattern came from.
struct Pattern {
    key: String,
    value: String,
    sid: Option<String>,
    definition: Option<&'static str>,
}

/// `path` with the hive written as `HKLM` or `HKU`.
fn normalise(path: &str) -> String {
    let (hive, rest) = path.split_once('\\').unwrap_or((path, ""));
    let hive = if hive.eq_ignore_ascii_case("HKEY_LOCAL_MACHINE") {
        "HKLM"
    } else if hive.eq_ignore_ascii_case("HKEY_USERS") {
        "HKU"
    } else {
        hive
    };
    if rest.is_empty() {
        hive.to_string()
    } else {
        format!("{hive}\\{rest}")
    }
}

/// The built-in patterns first (so their spelling wins), then what each definition of the run's
/// catalog expands to. The catalog adds to the built-ins here; it does not replace them.
fn union_patterns(
    ctx: Option<&ParseContext<'_>>,
    definitions: &[&'static str],
    builtin: impl Iterator<Item = (String, String)>,
    errors: &mut Vec<ForensicError>,
) -> Vec<Pattern> {
    let mut patterns: Vec<Pattern> = builtin
        .map(|(key, value)| Pattern {
            key,
            value,
            sid: None,
            definition: None,
        })
        .collect();
    let Some(ctx) = ctx else {
        return patterns;
    };
    let Some(catalog) = ctx.sources().catalog() else {
        return patterns;
    };
    let empty = HostProfile::default();
    let host = ctx.host_profile().unwrap_or(&empty);
    for &definition in definitions {
        let Some(def) = catalog.get(definition) else {
            continue;
        };
        let expansion = expand(def, catalog.as_ref(), host, Os::Windows);
        errors.extend(expansion.unresolved.into_iter().map(|u| {
            ForensicError::other(
                "catalog",
                format!(
                    "{definition}: source {:?} was not searched: {}",
                    u.source, u.reason
                ),
            )
        }));
        patterns.extend(expansion.values.into_iter().map(|v| Pattern {
            key: v.key,
            value: v.value,
            sid: v.sid,
            definition: Some(definition),
        }));
        patterns.extend(expansion.keys.into_iter().map(|k| Pattern {
            key: k.pattern,
            value: "*".to_string(),
            sid: k.sid,
            definition: Some(definition),
        }));
    }
    patterns
}

/// The keys `pattern` matches; a failure to expand it goes to `errors`.
fn expand_pattern(
    registry: &dyn Registry,
    pattern: &str,
    errors: &mut Vec<ForensicError>,
) -> Vec<String> {
    registry.expand_key_pattern(pattern).unwrap_or_else(|e| {
        errors.push(ForensicError::other(
            "registry",
            format!("expanding {pattern}: {e}"),
        ));
        Vec::new()
    })
}

/// The keys the built-in patterns and the definitions' key sources match, each once.
pub(crate) fn locate_keys_union(
    ctx: Option<&ParseContext<'_>>,
    registry: &dyn Registry,
    definitions: &[&'static str],
    builtin: &[&str],
) -> Found<UnionKey> {
    let mut errors = Vec::new();
    let builtin = builtin.iter().map(|p| (p.to_string(), "*".to_string()));
    let mut found: BTreeMap<String, UnionKey> = BTreeMap::new();
    for pattern in union_patterns(ctx, definitions, builtin, &mut errors) {
        for path in expand_pattern(registry, &pattern.key, &mut errors) {
            let path = normalise(&path);
            let entry = found
                .entry(path.to_lowercase())
                .or_insert_with(|| UnionKey {
                    path,
                    sid: None,
                    definition: None,
                });
            entry.sid = entry.sid.take().or_else(|| pattern.sid.clone());
            entry.definition = entry.definition.or(pattern.definition);
        }
    }
    Found {
        items: found.into_values().collect(),
        errors,
    }
}

/// The values at the built-in (key pattern, value name) locations and the definitions', each
/// once. `""` names the default value, `"*"` every value. Only values that exist are returned; a
/// key that can't be read is one error however many locations name it.
pub(crate) fn locate_values(
    ctx: Option<&ParseContext<'_>>,
    registry: &dyn Registry,
    definitions: &[&'static str],
    builtin: &[(&str, &str)],
) -> Found<ValueMatch> {
    locate_values_where(ctx, registry, definitions, builtin, &|_| true)
}

/// [`locate_values`], expanding only the patterns `keep` accepts: a definition that also names
/// thousands of keys the caller would throw away never walks them.
pub(crate) fn locate_values_where(
    ctx: Option<&ParseContext<'_>>,
    registry: &dyn Registry,
    definitions: &[&'static str],
    builtin: &[(&str, &str)],
    keep: &dyn Fn(&str) -> bool,
) -> Found<ValueMatch> {
    let mut errors = Vec::new();
    let builtin = builtin
        .iter()
        .map(|(key, value)| (key.to_string(), value.to_string()));
    let mut keys: BTreeMap<String, Vec<(String, RegValue)>> = BTreeMap::new();
    let mut found: BTreeMap<(String, String), ValueMatch> = BTreeMap::new();
    for pattern in union_patterns(ctx, definitions, builtin, &mut errors) {
        if !keep(&pattern.key) {
            continue;
        }
        for path in expand_pattern(registry, &pattern.key, &mut errors) {
            let path = normalise(&path);
            let lower = path.to_lowercase();
            let values = keys.entry(lower.clone()).or_insert_with(|| {
                match registry.key(&path).and_then(|k| k.values()) {
                    Ok(values) => values
                        .into_iter()
                        .map(|(name, data)| (name.into_string(), data))
                        .collect(),
                    Err(e) => {
                        if !e.is_registry_not_found() {
                            errors.push(ForensicError::other("registry", format!("{path}: {e}")));
                        }
                        Vec::new()
                    }
                }
            });
            for (name, data) in values.iter() {
                if pattern.value != "*" && !name.eq_ignore_ascii_case(&pattern.value) {
                    continue;
                }
                let entry = found
                    .entry((lower.clone(), name.to_lowercase()))
                    .or_insert_with(|| ValueMatch {
                        key: path.clone(),
                        value: name.clone(),
                        data: data.clone(),
                        sid: None,
                        definition: None,
                    });
                entry.sid = entry.sid.take().or_else(|| pattern.sid.clone());
                entry.definition = entry.definition.or(pattern.definition);
            }
        }
    }
    Found {
        items: found.into_values().collect(),
        errors,
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::sync::Arc;

    use forensic_rs::catalog::{
        ArtifactDefinition, ArtifactSource, RegistryValueRef, SliceCatalog, SourceEntry,
    };
    use forensic_rs::prelude::testing::TestingRegistry;

    use super::*;
    use crate::users::sid_of;

    fn registry() -> TestingRegistry {
        let mut reg = TestingRegistry::empty();
        reg.add_value(r"HKLM\SYSTEM\X", "V", RegValue::new_sz("v"));
        reg.add_value(r"HKLM\SYSTEM\X", "", RegValue::new_sz("default"));
        reg.add_value(r"HKLM\SYSTEM\Y", "W", RegValue::new_sz("w"));
        reg
    }

    #[test]
    fn union_dedupes_hive_spellings() {
        let catalog = SliceCatalog::new(vec![ArtifactDefinition {
            name: Cow::Borrowed("Def"),
            aliases: Cow::Borrowed(&[]),
            doc: Cow::Borrowed(""),
            sources: Cow::Owned(vec![SourceEntry {
                source: ArtifactSource::RegistryValue {
                    pairs: Cow::Owned(vec![RegistryValueRef {
                        key: Cow::Borrowed(r"HKEY_LOCAL_MACHINE\System\X"),
                        value: Cow::Borrowed("V"),
                    }]),
                },
                supported_os: Cow::Borrowed(&[]),
            }]),
            supported_os: Cow::Borrowed(&[]),
            urls: Cow::Borrowed(&[]),
        }])
        .unwrap();
        let sources = TriageSources::builder()
            .registry(Arc::new(registry()))
            .catalog(Arc::new(catalog))
            .build();
        let triage = TriageContext::new("HOST01", "t");
        let cancellation = CancellationToken::new();
        let ctx = ParseContext::new(&sources, &triage, &cancellation);
        let found = locate_values(
            Some(&ctx),
            ctx.registry().unwrap().as_ref(),
            &["Def"],
            &[(r"HKLM\SYSTEM\X", "V"), (r"HKLM\SYSTEM\Y", "W")],
        );
        assert!(found.errors.is_empty(), "{:?}", found.errors);
        let got: Vec<(&str, &str, Option<&str>)> = found
            .items
            .iter()
            .map(|m| (m.key.as_str(), m.value.as_str(), m.definition))
            .collect();
        assert_eq!(
            got,
            [
                (r"HKLM\SYSTEM\X", "V", Some("Def")),
                (r"HKLM\SYSTEM\Y", "W", None)
            ]
        );
    }

    #[test]
    fn default_and_star_values() {
        let reg = registry();
        let names = |builtin: &[(&str, &str)]| -> Vec<String> {
            let found = locate_values(None, &reg, &[], builtin);
            assert!(found.errors.is_empty(), "{:?}", found.errors);
            found.items.into_iter().map(|m| m.value).collect()
        };
        assert_eq!(names(&[(r"HKLM\SYSTEM\X", "")]), [""]);
        assert_eq!(names(&[(r"HKLM\SYSTEM\X", "*")]), ["", "V"]);
        assert!(names(&[(r"HKLM\SYSTEM\X", "absent"), (r"HKLM\SYSTEM\Z", "V")]).is_empty());
    }

    #[test]
    fn keys_union_expands_patterns() {
        let found = locate_keys_union(None, &registry(), &[], &[r"HKLM\SYSTEM\*"]);
        let paths: Vec<&str> = found.items.iter().map(|k| k.path.as_str()).collect();
        assert_eq!(paths, [r"HKLM\SYSTEM\X", r"HKLM\SYSTEM\Y"]);
    }

    #[test]
    fn sid_of_strips_classes() {
        assert_eq!(
            sid_of(r"HKU\S-1-5-21-1_Classes\CLSID").as_deref(),
            Some("S-1-5-21-1")
        );
        assert_eq!(
            sid_of(r"HKEY_USERS\S-1-5-18\Software").as_deref(),
            Some("S-1-5-18")
        );
        assert_eq!(sid_of(r"HKLM\SOFTWARE"), None);
    }
}
