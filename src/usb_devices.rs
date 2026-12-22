//! USB storage history: the sticks and disks Windows has seen, joined across hives.
//!
//! A device is one `Enum\USBSTOR\<device>\<instance>` key in SYSTEM. Its stored install, arrival and
//! removal times are in its `Properties`; the VID and PID under `Enum\USB`; the drive letter and
//! volume GUID in `MountedDevices`; the volume label under `Windows Portable Devices` in SOFTWARE;
//! and who mounted it in each user's `MountPoints2`.
//!
//! A drive letter is only what `MountedDevices` says now (letters are reused), and a disk mounted by
//! MBR signature or GPT GUID cannot be joined to its device.

use std::collections::BTreeMap;

use forensic_rs::provenance::MergeReason;
use forensic_rs::{dictionary, prelude::*};

use crate::mounted_devices::{Target, read_mounted_devices};
use crate::record::{KeySources, Origin, missing_hive};
use crate::users::{for_each_loaded_user, open_existing};

const ENUM: &str = r"HKLM\SYSTEM\CurrentControlSet\Enum";
const MOUNTED_DEVICES: &str = r"HKLM\SYSTEM\MountedDevices";
const PORTABLE_DEVICES: &str = r"HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices";
const MOUNT_POINTS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2";
/// The device property set that holds the install, arrival and removal times.
const TIME_PROPERTIES: &str = "{83da6326-97a6-4088-9453-a1923f573b29}";

/// A stored device time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsbEvent {
    Installed,
    FirstInstalled,
    LastArrived,
    LastRemoved,
}

impl UsbEvent {
    /// The event and its property id.
    const ALL: [(Self, u32); 4] = [
        (Self::Installed, 0x64),
        (Self::FirstInstalled, 0x65),
        (Self::LastArrived, 0x66),
        (Self::LastRemoved, 0x67),
    ];

    /// The record's `event.action`.
    pub fn action(self) -> &'static str {
        match self {
            Self::Installed => "usb-installed",
            Self::FirstInstalled => "usb-first-installed",
            Self::LastArrived => "usb-last-arrived",
            Self::LastRemoved => "usb-last-removed",
        }
    }

    /// The device record's field holding this time.
    fn field(self) -> &'static str {
        match self {
            Self::Installed => "usb.installed",
            Self::FirstInstalled => "usb.first_installed",
            Self::LastArrived => "usb.last_arrived",
            Self::LastRemoved => "usb.last_removed",
        }
    }
}

/// One stored time and the property key it was read from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsbTime {
    pub event: UsbEvent,
    pub time: ForensicTimestamp,
    pub key: String,
    pub key_last_write: Option<ForensicTimestamp>,
    pub key_cell: Option<u32>,
}

/// A user whose `MountPoints2` has one of the device's volumes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsbUser {
    pub sid: String,
    pub key: String,
    /// When the key was last written: roughly the user's last mount, not an event time.
    pub last_write: Option<ForensicTimestamp>,
}

/// One USB storage device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsbDevice {
    /// The `USBSTOR` instance key.
    pub key: String,
    /// `Disk&Ven_...&Prod_...&Rev_...`.
    pub device_id: String,
    pub instance_id: String,
    /// The instance id without its `&<n>` suffix.
    pub serial: String,
    /// The device reported no serial and Windows made the id up.
    pub serial_generated: bool,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub revision: Option<String>,
    pub friendly_name: Option<String>,
    pub vid: Option<String>,
    pub pid: Option<String>,
    pub times: Vec<UsbTime>,
    pub drive_letters: Vec<String>,
    pub volume_guids: Vec<String>,
    pub volume_label: Option<String>,
    pub users: Vec<UsbUser>,
    /// Every key this device was built from, its own first.
    pub sources: Vec<String>,
    pub key_last_write: Option<ForensicTimestamp>,
    pub key_cell: Option<u32>,
}

/// `name` of the key at `path`'s subkeys; none when the key is absent.
fn subkeys(reg: &dyn Registry, path: &str, errors: &mut Vec<ForensicError>) -> Vec<String> {
    match reg.key(path).and_then(|k| k.keys()) {
        Ok(keys) => keys.into_iter().map(|k| k.name.into_string()).collect(),
        Err(e) => {
            if !e.is_registry_not_found() {
                errors.push(e);
            }
            Vec::new()
        }
    }
}

/// A value of the key at `path`; `None` when the key or the value is absent.
fn value_at(
    reg: &dyn Registry,
    path: &str,
    name: &str,
    errors: &mut Vec<ForensicError>,
) -> Option<RegValue> {
    match reg.key(path).and_then(|k| k.values()) {
        Ok(values) => values
            .into_iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, value)| value),
        Err(e) => {
            if !e.is_registry_not_found() {
                errors.push(e);
            }
            None
        }
    }
}

fn facts(
    reg: &dyn Registry,
    path: &str,
    errors: &mut Vec<ForensicError>,
) -> (Option<ForensicTimestamp>, Option<u32>) {
    match reg.key(path) {
        Ok(key) => {
            let last_write = match key.info() {
                Ok(info) => info.last_write_time,
                Err(e) => {
                    errors.push(e);
                    None
                }
            };
            (last_write, key.key_cell())
        }
        Err(e) => {
            errors.push(e);
            (None, None)
        }
    }
}

/// The stored times of the device at `key`, in the Windows 8 layout or else the Windows 7 one.
fn times(reg: &dyn Registry, key: &str, errors: &mut Vec<ForensicError>) -> Vec<UsbTime> {
    let properties = format!(r"{key}\Properties\{TIME_PROPERTIES}");
    let mut out = Vec::new();
    for (event, id) in UsbEvent::ALL {
        let mut path = format!(r"{properties}\{id:04x}");
        let mut value = value_at(reg, &path, "", errors);
        if value.is_none() {
            path = format!(r"{properties}\{id:08x}\00000000");
            value = value_at(reg, &path, "Data", errors);
        }
        let Some(value) = value else {
            continue;
        };
        let bytes = match &value {
            RegValue::Binary(data) | RegValue::Unknown { data, .. } => {
                <[u8; 8]>::try_from(data.as_slice()).ok()
            }
            _ => None,
        };
        let Some(bytes) = bytes else {
            errors.push(ForensicError::registry_invalid_type(
                "an 8-byte FILETIME",
                format!("{value:?} in {path}"),
            ));
            continue;
        };
        let filetime = u64::from_le_bytes(bytes);
        if filetime == 0 {
            continue;
        }
        let (key_last_write, key_cell) = facts(reg, &path, errors);
        out.push(UsbTime {
            event,
            time: ForensicTimestamp::from_win_filetime(filetime),
            key: path,
            key_last_write,
            key_cell,
        });
    }
    out
}

/// What the other hives say, read once for every device.
#[derive(Default)]
struct Shared {
    /// Lowercased serial to the VID, PID and `Enum\USB` key of every device reporting it.
    usb: BTreeMap<String, Vec<(String, String, String)>>,
    /// Lowercased device path, drive letter, volume GUID.
    mounted: Vec<(String, Option<String>, Option<String>)>,
    /// Lowercased key name and key.
    portable: Vec<(String, String)>,
    /// Lowercased volume GUID to the users that mounted it.
    users: BTreeMap<String, Vec<UsbUser>>,
}

fn shared(reg: &dyn Registry, errors: &mut Vec<ForensicError>) -> Shared {
    let mut out = Shared::default();
    let usb = format!(r"{ENUM}\USB");
    for id in subkeys(reg, &usb, errors) {
        let lower = id.to_ascii_lowercase();
        let Some((vid, pid)) = lower
            .strip_prefix("vid_")
            .and_then(|rest| rest.split_once("&pid_"))
        else {
            continue;
        };
        for serial in subkeys(reg, &format!(r"{usb}\{id}"), errors) {
            out.usb.entry(serial.to_lowercase()).or_default().push((
                vid.to_ascii_uppercase(),
                pid.chars()
                    .take_while(char::is_ascii_hexdigit)
                    .collect::<String>()
                    .to_ascii_uppercase(),
                format!(r"{usb}\{id}\{serial}"),
            ));
        }
    }
    for device in read_mounted_devices(reg, MOUNTED_DEVICES) {
        match device {
            Ok(device) => {
                if let Target::Device { path } = device.target {
                    out.mounted.push((
                        path.to_lowercase(),
                        device.drive_letter,
                        device.volume_guid,
                    ));
                }
            }
            Err(e) => errors.push(e),
        }
    }
    for name in subkeys(reg, PORTABLE_DEVICES, errors) {
        out.portable
            .push((name.to_lowercase(), format!(r"{PORTABLE_DEVICES}\{name}")));
    }
    let mut user_errors = Vec::new();
    let walked = for_each_loaded_user(reg, &mut |e| user_errors.push(e), &mut |sid, user, _| {
        let mount_points = match open_existing(&user, MOUNT_POINTS) {
            Ok(Some(key)) => key,
            Ok(None) => return,
            Err(e) => {
                errors.push(e);
                return;
            }
        };
        let names = match mount_points.keys() {
            Ok(names) => names,
            Err(e) => {
                errors.push(e);
                return;
            }
        };
        for name in names {
            let name = name.name.into_string();
            if !name.starts_with('{') {
                continue;
            }
            let last_write = match mount_points.open_child(&name).and_then(|k| k.info()) {
                Ok(info) => info.last_write_time,
                Err(e) => {
                    errors.push(e);
                    None
                }
            };
            out.users
                .entry(name.to_lowercase())
                .or_default()
                .push(UsbUser {
                    sid: sid.to_string(),
                    key: format!(r"HKU\{sid}\{MOUNT_POINTS}\{name}"),
                    last_write,
                });
        }
    });
    // No user hive at all is nothing to read, not a failure.
    if let Err(e) = walked
        && !e.is_registry_not_found()
    {
        errors.push(e);
    }
    errors.extend(user_errors);
    out
}

/// `Prefix_value` in a device id such as `Disk&Ven_SanDisk&Prod_Cruzer&Rev_1.00`.
fn part(device_id: &str, prefix: &str) -> Option<String> {
    device_id
        .split('&')
        .find_map(|p| p.strip_prefix(prefix))
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

fn serial_of(instance_id: &str) -> &str {
    match instance_id.rsplit_once('&') {
        Some((serial, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => serial,
        _ => instance_id,
    }
}

fn device(
    reg: &dyn Registry,
    device_id: &str,
    instance_id: &str,
    shared: &Shared,
    errors: &mut Vec<ForensicError>,
) -> UsbDevice {
    let key = format!(r"{ENUM}\USBSTOR\{device_id}\{instance_id}");
    let serial = serial_of(instance_id);
    let (key_last_write, key_cell) = facts(reg, &key, errors);
    let friendly_name =
        value_at(reg, &key, "FriendlyName", errors).and_then(|v| v.as_str().map(str::to_string));
    let mut out = UsbDevice {
        device_id: device_id.to_string(),
        instance_id: instance_id.to_string(),
        serial: serial.to_string(),
        serial_generated: instance_id.chars().nth(1) == Some('&'),
        vendor: part(device_id, "Ven_"),
        product: part(device_id, "Prod_"),
        revision: part(device_id, "Rev_"),
        friendly_name,
        times: times(reg, &key, errors),
        sources: vec![key.clone()],
        key,
        key_last_write,
        key_cell,
        ..UsbDevice::default()
    };
    out.sources.extend(out.times.iter().map(|t| t.key.clone()));
    if !out.serial_generated
        && let Some(candidates) = shared.usb.get(&serial.to_lowercase())
        && let Some((vid, pid, usb_key)) = candidates.first()
    {
        // Cheap sticks and bridges share placeholder serials: a guess would name the wrong one.
        if candidates.iter().all(|c| (&c.0, &c.1) == (vid, pid)) {
            out.vid = Some(vid.clone());
            out.pid = Some(pid.clone());
            out.sources.push(usb_key.clone());
        } else {
            errors.push(ForensicError::other(
                "usb_devices",
                format!(
                    "serial {serial} is under several VID and PID keys, neither set for {}",
                    out.key
                ),
            ));
        }
    }
    // Both `#` are part of the match, so one instance id can't match inside a longer one.
    let path = format!("usbstor#{device_id}#{instance_id}#").to_lowercase();
    let mut mounted = false;
    for (target, letter, guid) in &shared.mounted {
        if !target.contains(&path) {
            continue;
        }
        mounted = true;
        out.drive_letters.extend(letter.clone());
        out.volume_guids.extend(guid.clone());
    }
    if mounted {
        out.sources.push(MOUNTED_DEVICES.to_string());
    }
    for (name, portable_key) in &shared.portable {
        if !name.contains(&path) {
            continue;
        }
        let label = value_at(reg, portable_key, "FriendlyName", errors)
            .and_then(|v| v.as_str().map(str::to_string));
        if let Some(label) = label.filter(|l| !l.is_empty()) {
            out.volume_label = Some(label);
            out.sources.push(portable_key.clone());
        }
    }
    for guid in &out.volume_guids {
        for user in shared.users.get(&guid.to_lowercase()).into_iter().flatten() {
            out.sources.push(user.key.clone());
            out.users.push(user.clone());
        }
    }
    out
}

/// Reads every `USBSTOR` device. What could not be read comes first, one `Err` each.
pub fn read_usb_devices(reg: &dyn Registry) -> Vec<ForensicResult<UsbDevice>> {
    let mut errors = Vec::new();
    let usbstor = format!(r"{ENUM}\USBSTOR");
    errors.extend(missing_hive(reg, r"HKLM\SYSTEM"));
    let device_ids = subkeys(reg, &usbstor, &mut errors);
    if device_ids.is_empty() {
        return errors.into_iter().map(Err).collect();
    }
    // The volume labels are in SOFTWARE.
    errors.extend(missing_hive(reg, r"HKLM\SOFTWARE"));
    let shared = shared(reg, &mut errors);
    let mut devices = Vec::new();
    for device_id in device_ids {
        for instance_id in subkeys(reg, &format!(r"{usbstor}\{device_id}"), &mut errors) {
            devices.push(device(reg, &device_id, &instance_id, &shared, &mut errors));
        }
    }
    errors
        .into_iter()
        .map(Err)
        .chain(devices.into_iter().map(Ok))
        .collect()
}

/// [`ArtifactParserFactory`] emitting, per [`UsbDevice`], one device record and one record per
/// stored time.
pub struct UsbDevicesParserFactory {
    descriptor: ParserDescriptor,
}

impl Default for UsbDevicesParserFactory {
    fn default() -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                "windows.registry.usb_devices",
                "USB storage devices",
                "USB sticks and disks Windows has seen, with their times, letters and users",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![artifact()])
            .with_requirements(vec![Requirement::Registry(KeySpec::new(format!(
                r"{ENUM}\USBSTOR"
            )))]),
        }
    }
}

impl UsbDevicesParserFactory {
    pub fn new() -> Self {
        Self::default()
    }
}

fn artifact() -> Artifact {
    RegistryArtifacts::Other("UsbDevices".into()).into()
}

impl ArtifactParserFactory for UsbDevicesParserFactory {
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
                CompactString::const_new("UsbDevicesParserFactory"),
            )
        })?;
        let host = ctx.host().to_string();
        let mut sources = KeySources::new(ctx);
        let mut out: Vec<ForensicResult<ForensicData>> = Vec::new();
        for device in read_usb_devices(registry.as_ref()) {
            let device = match device {
                Ok(device) => device,
                Err(e) => {
                    out.push(Err(e));
                    continue;
                }
            };
            let parents: Vec<ProvenanceId> =
                device.sources.iter().map(|key| sources.mint(key)).collect();
            let merged = ctx
                .provenance_store()
                .merge(&parents, MergeReason::CrossSourceCorroboration);
            out.push(Ok(device_record(&host, merged, &device)));
            for time in &device.times {
                let provenance = sources.mint(&time.key);
                out.push(Ok(event_record(&host, provenance, &device, time)));
            }
        }
        Ok(ParserRun::pull(out.into_iter()))
    }
}

/// The identity fields both kinds of record carry.
fn identity(data: &mut ForensicData, device: &UsbDevice) {
    data.set("usb.serial", device.serial.clone());
    if let Some(vendor) = &device.vendor {
        data.set("usb.vendor", vendor.clone());
    }
    if let Some(product) = &device.product {
        data.set("usb.product", product.clone());
    }
}

fn array(data: &mut ForensicData, field: &'static str, values: Vec<String>) {
    if !values.is_empty() {
        data.insert(
            Text::Borrowed(field),
            Field::Array(values.into_iter().map(Text::Owned).collect()),
        );
    }
}

fn device_record(host: &str, provenance: ProvenanceId, device: &UsbDevice) -> ForensicData {
    let mut data = ForensicData::new(host, artifact(), provenance);
    Origin {
        key: &device.key,
        value: None,
        user_sid: None,
        key_last_write: device.key_last_write,
        key_cell: device.key_cell,
        definition: None,
    }
    .set(&mut data);
    data.set(dictionary::EVENT_ACTION, "usb-device");
    identity(&mut data, device);
    data.set("usb.instance_id", device.instance_id.clone());
    data.set("usb.serial_generated", Field::Bool(device.serial_generated));
    for (field, value) in [
        ("usb.revision", &device.revision),
        ("usb.friendly_name", &device.friendly_name),
        ("usb.vid", &device.vid),
        ("usb.pid", &device.pid),
        ("usb.volume_label", &device.volume_label),
    ] {
        if let Some(value) = value {
            data.set(field, value.clone());
        }
    }
    for time in &device.times {
        data.set(time.event.field(), time.time);
    }
    array(&mut data, "usb.drive_letters", device.drive_letters.clone());
    array(&mut data, "usb.volume_guids", device.volume_guids.clone());
    let users = device
        .users
        .iter()
        .map(|u| match u.last_write {
            Some(at) => format!("{} {at}", u.sid),
            None => u.sid.clone(),
        })
        .collect();
    array(&mut data, "usb.users", users);
    array(&mut data, "usb.sources", device.sources.clone());
    data
}

fn event_record(
    host: &str,
    provenance: ProvenanceId,
    device: &UsbDevice,
    time: &UsbTime,
) -> ForensicData {
    let mut data = ForensicData::new(host, artifact(), provenance);
    // The Windows 7 layout keeps the time in `Data`; the later one in the default value.
    let value = time.key.ends_with(r"\00000000").then_some("Data");
    Origin {
        key: &time.key,
        value,
        user_sid: None,
        key_last_write: time.key_last_write,
        key_cell: time.key_cell,
        definition: None,
    }
    .set(&mut data);
    data.set(dictionary::EVENT_ACTION, time.event.action());
    data.set(dictionary::TIMESTAMP, time.time);
    identity(&mut data, device);
    data
}
