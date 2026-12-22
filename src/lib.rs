//! Parsers for Windows registry artifacts, machine (`HKLM`) and per user (`HKU\<sid>`).
//!
//! Every module reads through the [`forensic_rs::prelude::Registry`] trait, so the same code runs
//! against a live registry, parsed hive files, or
//! [`forensic_rs::prelude::testing::TestingRegistry`] in tests. Each module exposes a typed
//! reader and an [`forensic_rs::prelude::ArtifactParserFactory`] for the triage pipeline.

pub mod app_id;
pub mod autostarts;
pub mod bam;
pub mod com_hijacks;
pub mod feature_usage;
pub mod ifeo;
mod locate;
pub mod mounted_devices;
mod record;
pub mod run_keys;
pub mod services;
pub mod shellbags;
pub mod shimcache;
pub mod usb_devices;
pub mod user_assist;
mod users;
pub mod word_wheel_query;

pub use app_id::AppId;
pub use autostarts::{AutostartEntry, AutostartsParserFactory, Mechanism, read_autostarts};
pub use bam::{BamEntry, BamParserFactory, Moderator};
pub use com_hijacks::{ComHijacksParserFactory, ComRegistration, read_user_com};
pub use feature_usage::{
    Counter, FeatureUsageEntry, FeatureUsageParserFactory, read_feature_usage,
};
pub use ifeo::{IfeoEntry, IfeoKind, IfeoParserFactory, read_ifeo};
pub use mounted_devices::{MountedDevice, MountedDevicesParserFactory};
pub use run_keys::{RunEntry, RunKeysParserFactory};
pub use services::{ServiceEntry, ServicesParserFactory};
pub use shellbags::{
    ArchiveEntry, FileEntry, NetworkLocation, ShellBagEntry, ShellBagsParserFactory, ShellItem,
    parse_shell_item,
};
pub use shimcache::{ShimCacheParserFactory, ShimEntry};
pub use usb_devices::{
    UsbDevice, UsbDevicesParserFactory, UsbEvent, UsbTime, UsbUser, read_usb_devices,
};
pub use user_assist::{UserAssistEntry, UserAssistParserFactory, read_user_assist};
pub use word_wheel_query::{SearchTerm, WordWheelQueryParserFactory};
