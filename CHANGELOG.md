# Changelog

## [0.14.0] - Unreleased

### Added

- `usb_devices`: USB storage history joined across SYSTEM, SOFTWARE and user hives
  (`UsbDevicesParserFactory`).
- `com_hijacks`: per-user COM registrations (`ComHijacksParserFactory`).
- `ifeo`: debuggers, verifier DLLs and silent exit monitors (`IfeoParserFactory`).
- `autostarts`: Winlogon, `AppInit_DLLs`, `AppCertDLLs` and LSA packages
  (`AutostartsParserFactory`).
- `user_assist`: UserAssist run counts and last run times per user
  (`UserAssistParserFactory`).
- Every parser's entries carry `key_cell: Option<u32>` (the key's cell offset in its hive, from
  `Registry::key_cell`) and its records set `registry.key.cell` when the registry knows it, so
  a record read from an in-memory hive can be located (`Locus::Hive`).

### Fixed

- A crafted `AppCompatCache` whose entries point at one region could copy it once per entry
  (gigabytes from a megabyte); parsing now stops with an `Err`.
- `autostarts`: `AutostartEntry::data` is shared (`Arc<RegValue>`), not copied for every string of
  a `REG_MULTI_SZ`.

### Changed

- Shell item decoding moved to the `frnsc-shell` crate, shared with the LNK and Jump List
  parsers; `ShellItem`, `FileEntry`, `NetworkLocation`, `ArchiveEntry` and `parse_shell_item`
  are re-exported. ShellBags output is unchanged, except that an item cut short of its declared
  header is now an error instead of a panic. Needs Rust 1.88.
- Renamed from `frnsc-taskbar` to `frnsc-winreg-activity`, the home for per-user registry
  activity parsers. The taskbar parser is now the `feature_usage` module.
- Ported to forensic-rs 0.14: `Registry`/`RegistryExt`, `ArtifactParserFactory`
  (`FeatureUsageParserFactory`), errors instead of notifications.
- `read_feature_usage` returns one entry per user, counter and value instead of a map keyed
  by application, which merged users and let the last one overwrite the others' counters.
- Builds against the current forensic-rs 0.14 API, where registry key and value names and
  `REG_SZ`-family data are `RegString`. The entries' name fields (`executable`, `raw_name`,
  `mount_point`, `name`, `index`) and service strings stay `String`, holding the decoded text as
  before.

### Added

- `shellbags`: `BagMRU` parser for NTUSER and UsrClass (`HKU\<sid>_Classes`) with
  `ShellBagsParserFactory`. Decodes shell items without panicking on malformed data (namespace
  roots, volumes and drive items, file and delegate entries with their `0xbeef0004` times and MFT
  reference, network shares, Control Panel items, ZIP archive entries), rebuilds each item's path,
  and keeps its `MRUListEx` position, `NodeSlot` and both its holding key's and own subkey's
  last-write times.

- `TrayButtonClicked` counters (the old `tray_clicks` field was never filled).
- Each entry keeps the user SID, the raw value name and the subkey's last-write time.
- `FeatureUsageEntry::assumed_vars` and the `feature_usage.app.assumed_vars` field: the
  environment variables a `{FOLDERID}` path was resolved through that the registry didn't
  provide (e.g. `windir` when `SystemRoot` is missing), so executable paths built from Windows
  defaults are marked. Uses forensic-rs's `get_env_vars_of_users_report`.

### Fixed

- `*PID` names with no, too many or non-hex digits no longer panic.
- Failures to read keys or non-DWORD values are returned instead of silently dropped; so is a
  counter key whose last-write time can't be read (its counters are still returned).
- Users are walked with forensic-rs's `RegistryExt::for_each_user_hive`, which now keeps going
  past a user that can't be opened, instead of a copy of that loop.
- `repository` URL pointed to frnsc-amcache.
