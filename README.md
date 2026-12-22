# frnsc-winreg-activity

Pure Rust parsers for Windows registry artifacts, machine (`HKLM\...`) and per user
(`HKU\<sid>\...`). Formerly `frnsc-taskbar`.

With an artifact catalog attached (as in `frnsc-pipeline`), each parser finds its keys through
its ForensicArtifacts definition; without one, through its own key patterns.

Part of the [ForensicRS](https://github.com/ForensicRS) ecosystem, built on
[`forensic-rs`](https://github.com/ForensicRS/forensic-rs). Works against any `Registry`
backend: live registry, parsed hive files, or `TestingRegistry`.

## Artifacts

| Module | Key | Parser id |
|---|---|---|
| `feature_usage` | `Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage` | `windows.registry.feature_usage` |
| `bam` | `HKLM\SYSTEM\CurrentControlSet\Services\{bam,dam}\[State\]UserSettings\<sid>` (`WindowsBackgroundActivityModeratorKeys`) | `windows.registry.bam` |
| `run_keys` | `Run`, `RunOnce`, `RunOnceEx`, `Policies\Explorer\Run` (+ `Wow6432Node`), HKLM and per user (`WindowsRunKeys`) | `windows.registry.run_keys` |
| `services` | `HKLM\SYSTEM\CurrentControlSet\Services\<name>` (+ `Parameters\ServiceDll`) (`WindowsServices`) | `windows.registry.services` |
| `shimcache` | `HKLM\SYSTEM\<control set>\Control\Session Manager\AppCompatCache` (`WindowsAppCompatCache`), every control set | `windows.registry.shimcache` |
| `mounted_devices` | `HKLM\SYSTEM\MountedDevices` (`WindowsMountedDevices`) | `windows.registry.mounted_devices` |
| `user_assist` | `HKU\<sid>\...\Explorer\UserAssist\{guid}\Count` | `windows.registry.user_assist` |
| `autostarts` | Winlogon values, `Notify`, `GPExtensions`; `AppInit_DLLs`; `AppCertDLLs`; LSA packages | `windows.registry.autostarts` |
| `ifeo` | `Image File Execution Options` (+ filter subkeys), `SilentProcessExit` (`WindowsDebugger`) | `windows.registry.ifeo` |
| `com_hijacks` | per-user `CLSID\{id}` servers and `TreatAs`, NTUSER and UsrClass (`WindowsCOM*`) | `windows.registry.com_hijacks` |
| `usb_devices` | `Enum\USBSTOR` joined with `Enum\USB`, `MountedDevices`, `Windows Portable Devices` and each user's `MountPoints2` | `windows.registry.usb_devices` |
| `word_wheel_query` | `HKU\<sid>\...\Explorer\WordWheelQuery` (`WindowsWordWheelQueryRegistryKey`) | `windows.registry.word_wheel_query` |
| `shellbags` | `HKU\<sid>\Software\Microsoft\Windows\Shell\BagMRU`, `HKU\<sid>_Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` | `windows.registry.shellbags` |

## Usage

```rust
use frnsc_winreg_activity::read_feature_usage;

for entry in read_feature_usage(&registry) {
    match entry {
        Ok(e) => println!("{} {:?} {:?} = {}", e.user_sid, e.counter, e.app, e.count),
        Err(e) => eprintln!("{e}"),
    }
}
```

Or register `FeatureUsageParserFactory` with a `TriagePipeline`.

## Coverage and limitations

- FeatureUsage subkeys read: `AppBadgeUpdated`, `AppLaunch`, `AppSwitched`, `ShowJumpView`,
  `TrayButtonClicked`. One record per user, counter and value; users are never merged.
- Counters have no per-application timestamp. `registry.key.last_write` is the subkey's
  last-write time (when *some* counter in it last changed), and no `@timestamp` is emitted.
- `{GUID}\...` paths are resolved from the user's `ProfileList` entry. When that isn't
  available they stay `UnresolvedCsidl`; the raw value name is always kept in `registry.value`.
- `*PID<hex>` names that aren't valid hex are reported as `MalformedPid` with the raw name.
- UserAssist: one record per value, its name ROT13 decoded, `@timestamp` = the stored last run
  (none when zero). On the 16-byte XP/Vista layout the run count is the stored number minus 5.
  Only starts through Explorer are counted, so a program missing here may still have run.
- Autostarts: one record per string (one per element of a `REG_MULTI_SZ`), Windows' defaults
  included, empty strings left out. No `@timestamp`.
- IFEO: one record per `Debugger`, `VerifierDlls` or `MonitorProcess`. Filter subkeys are read
  whether or not `UseFilter` is on (`ifeo.filter_active` says which). No `@timestamp`.
- COM: per-user registrations, not proven hijacks; `com.shadows_machine` marks the ones that
  override a machine class. Hijacks planted in the machine-wide classes are not found.
- USB: storage devices only (not keyboards, phones or disks listed only under `Enum\SCSI`). One
  device record (no `@timestamp`) and one record per stored time (install times from Windows 7,
  arrival and removal from Windows 8). A drive letter is what `MountedDevices` says now; a
  `MountPoints2` last-write time is carried with the user, not as an event. Checked against hives
  from a Windows 11 25H2 machine with an emulated USB stick; the Windows 7 property layout and
  generated serials come from public documentation only.
- The UserAssist and USB parsers also read `HKU` hives that have no SID (the offline reader names
  a hive it can't map to a profile after its file); their user is that name. A machine hive that
  isn't loaded is an `Err`, not an empty result, and a serial number reported under several VID and
  PID keys gets neither.
- BAM/DAM: one record per user and executable, `@timestamp` = the recorded last run (none for a
  zero `FILETIME`). Executables stay as stored (`\Device\HarddiskVolumeN\...` is not mapped to a
  drive letter); the whole value is kept in `bam.data`. BAM keeps about a week of entries, so an
  absent entry is not evidence that a program didn't run.
- Run keys: one record per value (RunOnceEx: per value of its numbered subkeys), with the command
  line unexpanded in `process.command_line`, `run_keys.once`/`run_keys.wow64`, and the key's
  last-write time; no `@timestamp`, since a value has no time of its own.
- Services: one record per service or driver key: `ImagePath` and `ServiceDll` as stored,
  `ObjectName` (the account), `Start`/`Type` raw with their names, the key's last-write time (not
  an install time, so not `@timestamp`). A value of the wrong type is an `Err` item beside the
  record, never a guessed value.
- ShimCache: XP, 2003/Vista/2008, 7/2008 R2 (32/64-bit), 8, 8.1 and 10/11 layouts; one record per
  entry, most recent first (`shimcache.position`), from the current control set and every other
  one (`shimcache.control_set`). The entry's time is the file's modification time (`file.mtime`),
  not an execution time, so there is no `@timestamp`; `shimcache.executed` is set only on 7 and
  8.x, which record it. Validated on two real Windows 7 caches (32- and 64-bit: 330 and 217
  entries, no errors).
- MountedDevices: one record per mount point; the target decoded only when the data says so
  unambiguously (12-byte MBR signature + offset, `DMIO:ID:` GPT GUID, printable UTF-16 device
  path), otherwise `unknown`, always with the raw data. No time.
- WordWheelQuery: one record per search term, with its `MRUListEx` position (0 = most recent).
  The key's last-write time is carried but is not `@timestamp`: a re-search reorders the list too.
- ShellBags: one record per `BagMRU` item, NTUSER and UsrClass (`HKU\<sid>_Classes`), with the
  path rebuilt from its ancestors (`file.path`). Decoded: namespace roots, volumes and drives,
  file entries (long name, created/accessed/modified FAT times, MFT reference from `0xbeef0004`),
  delegate (`0x74`) entries, network locations and shares, Control Panel items and entries inside
  ZIP archives (name, parent in the archive, Explorer's modified-time text). Other classes are kept
  with their bytes and a best-guess readable name. `shellbags.last_opened` is the holding key's
  last-write time, set only for the item first in its `MRUListEx`; no `@timestamp`.

## Fuzzing

`fuzz/` holds cargo-fuzz targets (`shimcache`, `user_assist`, `mounted_devices` and
`registry_values`, which puts hostile values where every parser but ShellBags looks):

```bash
cargo +nightly fuzz run shimcache -- -max_total_time=600 -timeout=10 \
  -rss_limit_mb=2048 -malloc_limit_mb=1024 -max_len=65536
```

A timeout or an out-of-memory report is a finding, like a crash. Never seed a target with a value
from a case or a live host: crash inputs carry the seed's bytes.
