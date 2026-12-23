//! Portable backup v1. Archive names are independent of subscription IDs and paths.
use super::{
    AccentColor, DEFAULT_FAKE_IP_EXCLUSIONS, FAKE_IP_EXCLUSION_LIMIT, LanguagePreference, Settings,
    Store, ThemeMode, appearance::Style, overrides, read_profile,
};
use crate::{
    file_hash::hex,
    rule_manager::{
        BrowserSiteRule, CUSTOM_RULE_LIMIT, CustomRule, ProfileRules, RULE_ORDER_ID_BYTES,
    },
};
use anyhow::{Context, Result, anyhow, ensure};
use reqwest::Url;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    io::{self, Read, Seek, SeekFrom, Write},
    marker::PhantomData,
};
use uuid::Uuid;
use zip::{
    CompressionMethod, ZipArchive, ZipWriter,
    read::{ArchiveOffset, Config},
    write::SimpleFileOptions,
};

mod restore;
pub use restore::RestorePlan;
mod selections;
pub use selections::{BackupSelection, UnavailableBackupSelection};

const VERSION: u32 = 1;
const MANIFEST: &str = "manifest.json";
const GLOBAL_OVERRIDE: &str = "merge.yaml";
pub const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_EXPANDED_BYTES: u64 = 128 * 1024 * 1024;
pub(crate) const MAX_ENTRIES: usize = 2048;
const ARCHIVE_LIMIT: &str = "备份归档超过 64 MiB 限制";
const EXPANDED_LIMIT: &str = "备份解压总量超过 128 MiB 限制";
const ENTRY_LIMIT: &str = "备份归档最多允许 2048 个条目";

#[derive(Clone, PartialEq, Eq)]
pub struct PortableSnapshot {
    pub profiles: Vec<PortableProfile>,
    pub settings: Option<PortableSettings>,
    pub global_override: Option<String>,
}

impl fmt::Debug for PortableSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PortableSnapshot")
            .field("profile_count", &self.profiles.len())
            .field("has_settings", &self.settings.is_some())
            .field("has_global_override", &self.global_override.is_some())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PortableProfile {
    pub profile_id: String,
    pub name: String,
    pub remote_url: Option<Url>,
    pub source_yaml: String,
    pub rules: Option<ProfileRules>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RestoreScope {
    ProfilesOnly,
    PortableSettingsAndProfiles,
}

fn default_geo_update_interval_minutes() -> u32 {
    crate::config::DEFAULT_GEO_UPDATE_INTERVAL_MINUTES
}

fn is_default_geo_update_interval_minutes(value: &u32) -> bool {
    *value == crate::config::DEFAULT_GEO_UPDATE_INTERVAL_MINUTES
}

fn default_pac_update_interval_minutes() -> u32 {
    crate::config::DEFAULT_PAC_UPDATE_INTERVAL_MINUTES
}

fn is_default_pac_update_interval_minutes(value: &u32) -> bool {
    *value == crate::config::DEFAULT_PAC_UPDATE_INTERVAL_MINUTES
}

fn default_webdav_backup_url() -> String {
    crate::config::DEFAULT_WEBDAV_BACKUP_URL.into()
}

fn is_default_webdav_backup_url(value: &str) -> bool {
    value == crate::config::DEFAULT_WEBDAV_BACKUP_URL
}

fn default_true() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct RetiredField;

impl<'de> Deserialize<'de> for RetiredField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let _ = de::IgnoredAny::deserialize(deserializer)?;
        Ok(Self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableSettings {
    pub language: LanguagePreference,
    pub dark: bool,
    pub theme_mode: Option<ThemeMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appearance_style: Option<Style>,
    pub accent_color: AccentColor,
    pub text_scale: u16,
    pub ipv6: bool,
    pub udp: bool,
    pub dns_override: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_mode: Option<crate::config::DnsResolutionMode>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dns_anti_pollution: bool,
    pub fake_ip: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fake_ip_exclude_cn: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fake_ip_exclude_private: bool,
    #[serde(deserialize_with = "deserialize_bounded_vec::<_, _, FAKE_IP_EXCLUSION_LIMIT>")]
    pub fake_ip_exclusions: Vec<String>,
    #[serde(
        deserialize_with = "deserialize_bounded_vec::<_, _, { DEFAULT_FAKE_IP_EXCLUSIONS.len() }>"
    )]
    pub fake_ip_disabled_defaults: Vec<String>,
    #[serde(default, skip_serializing_if = "crate::geodata::GeoSource::is_default")]
    pub geo_source: crate::geodata::GeoSource,
    #[serde(
        default = "default_geo_update_interval_minutes",
        skip_serializing_if = "is_default_geo_update_interval_minutes"
    )]
    pub geo_update_interval_minutes: u32,
    #[serde(
        default = "default_pac_update_interval_minutes",
        skip_serializing_if = "is_default_pac_update_interval_minutes"
    )]
    pub pac_update_interval_minutes: u32,
    #[serde(
        default = "default_webdav_backup_url",
        skip_serializing_if = "is_default_webdav_backup_url"
    )]
    pub webdav_backup_url: String,
    #[serde(
        default,
        skip_serializing_if = "crate::config::FakeIpFilterPreset::is_default"
    )]
    pub fake_ip_filter_preset: crate::config::FakeIpFilterPreset,
    #[serde(
        default,
        skip_serializing_if = "crate::config::AutoSwitchPolicy::is_default"
    )]
    pub auto_switch_policy: crate::config::AutoSwitchPolicy,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "deserialize_bounded_map::<_, _, _, { crate::config::GROUP_AUTO_SWITCH_POLICY_LIMIT }>"
    )]
    pub group_auto_switch_policies: BTreeMap<String, crate::config::AutoSwitchPolicy>,
    pub subscription_update_interval_minutes: u32,
    #[serde(
        default,
        skip_serializing_if = "crate::config::SubscriptionGroupConflictPolicy::is_default"
    )]
    pub subscription_group_conflict_policy: crate::config::SubscriptionGroupConflictPolicy,
    #[serde(default, skip_serializing)]
    merge_same_ip_protocols: RetiredField,
    #[serde(default, skip_serializing)]
    merge_same_ip_match_domains: RetiredField,
    #[serde(default, skip_serializing)]
    merge_same_ip_protocol_priority: RetiredField,
    #[serde(default, skip_serializing_if = "crate::config::LogLevel::is_default")]
    pub log_level: crate::config::LogLevel,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub traffic_stats_enabled: bool,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub traffic_stats_record_hosts: bool,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub traffic_stats_record_apps: bool,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_bounded_vec::<_, _, CUSTOM_RULE_LIMIT>"
    )]
    pub browser_site_rules: Vec<BrowserSiteRule>,
    #[serde(
        default,
        skip_serializing_if = "crate::rule_manager::RoutingPipelineOrder::is_default"
    )]
    pub routing_pipeline_order: crate::rule_manager::RoutingPipelineOrder,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desktop_application_proxy_mode:
        Option<crate::desktop_application_rules::ApplicationProxyMode>,
}

impl PortableSnapshot {
    /// Capture user subscriptions and saved override text from the store.
    pub fn from_store(store: &Store, settings: &Settings) -> Result<Self> {
        let global_override = match overrides::read_draft(&store.root.join(GLOBAL_OVERRIDE)) {
            Ok(text) => Some(text),
            Err(error)
                if error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.kind() == io::ErrorKind::NotFound) =>
            {
                None
            }
            Err(error) => return Err(error),
        };
        let mut remaining = MAX_EXPANDED_BYTES;
        if let Some(text) = &global_override {
            debit_expanded(&mut remaining, text.len() as u64)?;
        }
        let mut count = 1 + usize::from(global_override.is_some());
        let mut ids = BTreeSet::new();
        let mut profiles = Vec::new();
        for profile in store
            .profiles()?
            .into_iter()
            .filter(|profile| !profile.is_default())
        {
            validate_identity(&profile.id, &profile.name, &mut ids)?;
            let rules = ProfileRules::for_profile(settings, &profile.id, false);
            let rules = (settings.rule_profiles.contains_key(&profile.id)
                || rules.enabled.contains(&true))
            .then(|| rules.as_ref().clone());
            count += 1 + usize::from(rules.is_some());
            ensure!(count <= MAX_ENTRIES, ENTRY_LIMIT);
            let path = store.profile_path(&profile.id)?;
            ensure!(
                fs::symlink_metadata(&path)?.is_file(),
                "备份订阅源必须是普通文件"
            );
            let source_yaml = read_profile(&path)?;
            debit_expanded(&mut remaining, source_yaml.len() as u64)?;
            profiles.push(PortableProfile {
                profile_id: profile.id,
                name: profile.name,
                remote_url: Url::parse(&profile.source).ok().filter(is_remote_url),
                source_yaml,
                rules,
            });
        }
        Ok(Self {
            profiles,
            settings: Some(PortableSettings::from(settings)),
            global_override,
        })
    }
}

impl From<&Settings> for PortableSettings {
    fn from(settings: &Settings) -> Self {
        Self {
            language: settings.language,
            dark: settings.dark,
            theme_mode: settings.theme_mode,
            appearance_style: Some(settings.appearance_style),
            accent_color: settings.accent_color,
            text_scale: settings.text_scale,
            ipv6: settings.ipv6,
            udp: settings.udp,
            dns_override: settings.dns_override,
            dns_mode: Some(settings.effective_dns_mode()),
            dns_anti_pollution: settings.dns_anti_pollution,
            fake_ip: settings.fake_ip,
            fake_ip_exclude_cn: settings.fake_ip_exclude_cn,
            fake_ip_exclude_private: settings.fake_ip_exclude_private,
            fake_ip_exclusions: settings.fake_ip_exclusions.clone(),
            fake_ip_disabled_defaults: settings.fake_ip_disabled_defaults.clone(),
            geo_source: settings.geo_source,
            geo_update_interval_minutes: settings.geo_update_interval_minutes,
            pac_update_interval_minutes: settings.pac_update_interval_minutes,
            webdav_backup_url: settings.webdav_backup_url.clone(),
            fake_ip_filter_preset: settings.fake_ip_filter_preset,
            auto_switch_policy: settings.auto_switch_policy,
            group_auto_switch_policies: settings.group_auto_switch_policies.clone(),
            subscription_update_interval_minutes: settings.subscription_update_interval_minutes,
            subscription_group_conflict_policy: settings.subscription_group_conflict_policy,
            merge_same_ip_protocols: RetiredField,
            merge_same_ip_match_domains: RetiredField,
            merge_same_ip_protocol_priority: RetiredField,
            log_level: settings.log_level,
            traffic_stats_enabled: settings.traffic_stats_enabled,
            traffic_stats_record_hosts: settings.traffic_stats_record_hosts,
            traffic_stats_record_apps: settings.traffic_stats_record_apps,
            browser_site_rules: settings.browser_site_rules.clone(),
            routing_pipeline_order: settings.routing_pipeline_order,
            desktop_application_proxy_mode: Some(settings.desktop_application_proxy_mode),
        }
    }
}

impl PortableSettings {
    pub fn apply_to(&self, settings: &mut Settings) {
        settings.language = self.language;
        settings.dark = self.dark;
        settings.theme_mode = self.theme_mode;
        // Older v1 archives omit this field, so retain the target's style.
        if let Some(style) = self.appearance_style {
            settings.appearance_style = style;
        }
        settings.accent_color = self.accent_color;
        settings.text_scale = self.text_scale;
        settings.ipv6 = self.ipv6;
        settings.udp = self.udp;
        settings.dns_override = self.dns_override;
        settings.dns_anti_pollution = self.dns_anti_pollution;
        settings.fake_ip = self.fake_ip;
        settings.fake_ip_exclude_cn = self.fake_ip_exclude_cn;
        settings.fake_ip_exclude_private = self.fake_ip_exclude_private;
        settings.dns_mode = self
            .dns_mode
            .unwrap_or_else(|| settings.effective_dns_mode());
        settings
            .fake_ip_exclusions
            .clone_from(&self.fake_ip_exclusions);
        settings
            .fake_ip_disabled_defaults
            .clone_from(&self.fake_ip_disabled_defaults);
        settings.geo_source = self.geo_source;
        settings.geo_update_interval_minutes = self.geo_update_interval_minutes;
        settings.pac_update_interval_minutes = self.pac_update_interval_minutes;
        settings
            .webdav_backup_url
            .clone_from(&self.webdav_backup_url);
        settings.fake_ip_filter_preset = self.fake_ip_filter_preset;
        settings.auto_switch_policy = self.auto_switch_policy;
        settings
            .group_auto_switch_policies
            .clone_from(&self.group_auto_switch_policies);
        settings.subscription_update_interval_minutes = self.subscription_update_interval_minutes;
        settings.subscription_group_conflict_policy = self.subscription_group_conflict_policy;
        settings.log_level = self.log_level;
        settings.traffic_stats_enabled = self.traffic_stats_enabled;
        settings.traffic_stats_record_hosts = self.traffic_stats_record_hosts;
        settings.traffic_stats_record_apps = self.traffic_stats_record_apps;
        settings
            .browser_site_rules
            .clone_from(&self.browser_site_rules);
        settings.routing_pipeline_order = self.routing_pipeline_order;
        if let Some(mode) = self.desktop_application_proxy_mode {
            settings.desktop_application_proxy_mode = mode;
        }
    }

    fn validate(&self) -> Result<()> {
        let mut settings = Settings::default();
        self.apply_to(&mut settings);
        settings.validate()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest<'a> {
    version: u32,
    #[serde(deserialize_with = "deserialize_bounded_vec::<_, _, { MAX_ENTRIES - 1 }>")]
    profiles: Vec<ManifestProfile<'a>>,
    settings: Option<Cow<'a, PortableSettings>>,
    global_override_sha256: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestProfile<'a> {
    profile_id: Cow<'a, str>,
    name: Cow<'a, str>,
    remote_url: Option<Cow<'a, str>>,
    source_sha256: String,
    rules_sha256: Option<String>,
}

fn deserialize_bounded_vec<'de, D, T, const LIMIT: usize>(
    deserializer: D,
) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct BoundedVec<T, const LIMIT: usize>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>, const LIMIT: usize> Visitor<'de> for BoundedVec<T, LIMIT> {
        type Value = Vec<T>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(formatter, "a sequence of at most {LIMIT} entries")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
            let mut entries = Vec::new();
            for _ in 0..LIMIT {
                let Some(entry) = sequence.next_element()? else {
                    return Ok(entries);
                };
                entries.push(entry);
            }
            if sequence.next_element::<de::IgnoredAny>()?.is_some() {
                return Err(de::Error::invalid_length(LIMIT + 1, &self));
            }
            Ok(entries)
        }
    }

    deserializer.deserialize_seq(BoundedVec::<T, LIMIT>(PhantomData))
}

fn deserialize_bounded_map<'de, D, K, V, const LIMIT: usize>(
    deserializer: D,
) -> Result<BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    struct BoundedMap<K, V, const LIMIT: usize>(PhantomData<(K, V)>);

    impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>, const LIMIT: usize> Visitor<'de>
        for BoundedMap<K, V, LIMIT>
    {
        type Value = BTreeMap<K, V>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(formatter, "a map of at most {LIMIT} entries")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut entries = BTreeMap::new();
            while let Some((key, value)) = map.next_entry()? {
                entries.insert(key, value);
                if entries.len() > LIMIT {
                    return Err(de::Error::invalid_length(entries.len(), &self));
                }
            }
            Ok(entries)
        }
    }

    deserializer.deserialize_map(BoundedMap::<K, V, LIMIT>(PhantomData))
}

// ProfileRules is also used by the settings store and control protocol.
#[derive(Default, Deserialize)]
#[serde(default)]
struct ArchiveRules {
    enabled: [bool; 5],
    #[serde(deserialize_with = "deserialize_bounded_vec::<_, _, CUSTOM_RULE_LIMIT>")]
    custom: Vec<CustomRule>,
    #[serde(deserialize_with = "deserialize_rule_order")]
    order: Vec<String>,
}

fn deserialize_rule_order<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    struct RuleOrder;

    impl<'de> Visitor<'de> for RuleOrder {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a sequence of distinct rule order IDs")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
            let mut positions = BTreeMap::new();
            while let Some(RuleOrderId(id)) = sequence.next_element()? {
                if positions.insert(id, positions.len()).is_some() {
                    return Err(de::Error::custom("duplicate rule order ID"));
                }
            }
            let mut order = vec![String::new(); positions.len()];
            for (id, position) in positions {
                order[position] = id;
            }
            Ok(order)
        }
    }

    deserializer.deserialize_seq(RuleOrder)
}

struct RuleOrderId(String);

impl<'de> Deserialize<'de> for RuleOrderId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OrderId;

        impl Visitor<'_> for OrderId {
            type Value = RuleOrderId;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "a rule order ID of at most {RULE_ORDER_ID_BYTES} bytes"
                )
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value.len() > RULE_ORDER_ID_BYTES {
                    return Err(E::invalid_length(value.len(), &self));
                }
                Ok(RuleOrderId(value.to_owned()))
            }
        }

        deserializer.deserialize_str(OrderId)
    }
}

fn source_name(index: usize) -> String {
    format!("profiles/{index}.yaml")
}

fn rules_name(index: usize) -> String {
    format!("rules/{index}.json")
}

fn validate_identity(id: &str, name: &str, ids: &mut BTreeSet<Uuid>) -> Result<()> {
    let uuid = Uuid::parse_str(id).map_err(|_| anyhow!("备份订阅 ID 无效"))?;
    ensure!(uuid.to_string() == id, "备份订阅 ID 必须使用标准 UUID 格式");
    ensure!(ids.insert(uuid), "备份订阅 ID 重复");
    ensure!(!name.trim().is_empty(), "备份订阅名称不能为空");
    Ok(())
}

fn is_remote_url(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https") && url.has_host()
}

fn validate_rules(rules: &ProfileRules) -> Result<()> {
    rules.validate().map_err(|_| anyhow!("备份订阅规则无效"))
}

fn debit_expanded(remaining: &mut u64, len: u64) -> Result<()> {
    *remaining = remaining.checked_sub(len).context(EXPANDED_LIMIT)?;
    Ok(())
}

/// Write a backup to an empty sink. The caller owns disposal of incomplete output.
pub fn write_zip<W: Write + Seek>(mut writer: W, snapshot: &PortableSnapshot) -> Result<()> {
    let count = 1
        + snapshot.profiles.len()
        + snapshot
            .profiles
            .iter()
            .filter(|profile| profile.rules.is_some())
            .count()
        + usize::from(snapshot.global_override.is_some());
    ensure!(count <= MAX_ENTRIES, ENTRY_LIMIT);
    if let Some(settings) = &snapshot.settings {
        settings.validate()?;
    }
    let mut ids = BTreeSet::new();
    for profile in &snapshot.profiles {
        validate_identity(&profile.profile_id, &profile.name, &mut ids)?;
        ensure!(
            profile.remote_url.as_ref().is_none_or(is_remote_url),
            "备份订阅地址必须使用 HTTP 或 HTTPS"
        );
        if let Some(rules) = &profile.rules {
            validate_rules(rules)?;
        }
    }
    ensure!(writer.seek(SeekFrom::End(0))? == 0, "备份输出必须为空");

    let mut zip = ZipWriter::new(ArchiveWriter {
        inner: writer,
        position: 0,
    });
    let mut remaining = MAX_EXPANDED_BYTES;
    let mut profiles = Vec::with_capacity(snapshot.profiles.len());
    for (index, profile) in snapshot.profiles.iter().enumerate() {
        let source_sha256 = write_entry(&mut zip, &source_name(index), &mut remaining, |writer| {
            Ok(writer.write_all(profile.source_yaml.as_bytes())?)
        })?;
        let rules_sha256 = profile
            .rules
            .as_ref()
            .map(|rules| {
                write_entry(&mut zip, &rules_name(index), &mut remaining, |writer| {
                    Ok(serde_json::to_writer(writer, rules)?)
                })
            })
            .transpose()?;
        profiles.push(ManifestProfile {
            profile_id: Cow::Borrowed(&profile.profile_id),
            name: Cow::Borrowed(&profile.name),
            remote_url: profile
                .remote_url
                .as_ref()
                .map(|url| Cow::Borrowed(url.as_str())),
            source_sha256,
            rules_sha256,
        });
    }
    let global_override_sha256 = snapshot
        .global_override
        .as_ref()
        .map(|text| {
            write_entry(&mut zip, GLOBAL_OVERRIDE, &mut remaining, |writer| {
                Ok(writer.write_all(text.as_bytes())?)
            })
        })
        .transpose()?;
    let manifest = Manifest {
        version: VERSION,
        profiles,
        settings: snapshot.settings.as_ref().map(Cow::Borrowed),
        global_override_sha256,
    };
    write_entry(&mut zip, MANIFEST, &mut remaining, |writer| {
        Ok(serde_json::to_writer(writer, &manifest)?)
    })?;
    zip.finish()?.flush()?;
    Ok(())
}

fn write_entry<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    name: &str,
    remaining: &mut u64,
    write: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<String> {
    zip.start_file(
        name,
        SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
    )?;
    let mut entry = EntryWriter {
        inner: zip,
        remaining,
        hash: Sha256::new(),
    };
    write(&mut entry)?;
    Ok(hex(entry.hash.finalize()))
}

struct EntryWriter<'a, W> {
    inner: &'a mut W,
    remaining: &'a mut u64,
    hash: Sha256,
}

impl<W: Write> Write for EntryWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > *self.remaining {
            return Err(io::Error::new(io::ErrorKind::FileTooLarge, EXPANDED_LIMIT));
        }
        let written = self.inner.write(bytes)?;
        self.hash.update(&bytes[..written]);
        *self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct ArchiveWriter<W> {
    inner: W,
    position: u64,
}

impl<W: Write> Write for ArchiveWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.position.saturating_add(bytes.len() as u64) > MAX_ARCHIVE_BYTES {
            return Err(io::Error::new(io::ErrorKind::FileTooLarge, ARCHIVE_LIMIT));
        }
        let written = self.inner.write(bytes)?;
        self.position += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<W: Seek> Seek for ArchiveWriter<W> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.position = self.inner.seek(pos)?;
        Ok(self.position)
    }
}

/// Decode and verify a candidate without reading from or writing to a store.
pub fn read_zip<R: Read + Seek>(reader: R) -> Result<PortableSnapshot> {
    let (reader, count) = preflight_zip(reader)?;
    let directory_start = reader.directory_start;
    let config = Config {
        archive_offset: ArchiveOffset::Known(0),
    };
    let mut zip =
        ZipArchive::with_config(config, reader).map_err(|_| anyhow!("备份 ZIP 中央目录无效"))?;
    zip.validate_header_consistency()
        .map_err(|_| anyhow!("备份 ZIP 文件头不一致或条目重复、重叠"))?;
    ensure!(
        zip.len() == count && zip.central_directory_start() == directory_start,
        "备份 ZIP 中央目录不一致"
    );
    for index in 0..zip.len() {
        let file = zip
            .by_index_raw(index)
            .map_err(|_| anyhow!("备份 ZIP 条目无效"))?;
        ensure!(
            file.is_file()
                && file.external_attributes() & 0x18 == 0
                && file
                    .unix_mode()
                    .is_none_or(|mode| matches!(mode & 0o170000, 0 | 0o100000)),
            "备份条目必须是普通文件"
        );
        ensure!(
            !file.encrypted()
                && matches!(
                    file.compression(),
                    CompressionMethod::Stored | CompressionMethod::Deflated
                ),
            "备份 ZIP 条目的压缩格式无效"
        );
        ensure!(
            file.data_start()
                .and_then(|start| start.checked_add(file.compressed_size()))
                .is_some_and(|end| end <= directory_start),
            "备份 ZIP 条目超出数据区"
        );
    }

    let mut remaining = MAX_EXPANDED_BYTES;
    let manifest: Manifest<'_> = {
        let bytes = read_entry(&mut zip, MANIFEST, &mut remaining, None)?;
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("备份清单格式无效"))?
    };
    ensure!(manifest.version == VERSION, "不支持此备份格式版本");
    let expected_count = 1
        + manifest.profiles.len()
        + manifest
            .profiles
            .iter()
            .filter(|profile| profile.rules_sha256.is_some())
            .count()
        + usize::from(manifest.global_override_sha256.is_some());
    ensure!(expected_count == count, "备份条目与清单不一致");
    let settings = manifest.settings.map(Cow::into_owned);
    if let Some(settings) = &settings {
        settings.validate()?;
    }
    let mut ids = BTreeSet::new();
    let mut profiles = Vec::with_capacity(manifest.profiles.len());
    for (index, profile) in manifest.profiles.into_iter().enumerate() {
        validate_identity(&profile.profile_id, &profile.name, &mut ids)?;
        let remote_url = profile
            .remote_url
            .as_deref()
            .map(|value| {
                let url = Url::parse(value).map_err(|_| anyhow!("备份订阅地址无效"))?;
                ensure!(is_remote_url(&url), "备份订阅地址必须使用 HTTP 或 HTTPS");
                Ok(url)
            })
            .transpose()?;
        let source = read_entry(
            &mut zip,
            &source_name(index),
            &mut remaining,
            Some(&profile.source_sha256),
        )?;
        let rules = profile
            .rules_sha256
            .as_deref()
            .map(|hash| {
                let bytes = read_entry(&mut zip, &rules_name(index), &mut remaining, Some(hash))?;
                let ArchiveRules {
                    enabled,
                    custom,
                    order,
                } = serde_json::from_slice(&bytes).map_err(|_| anyhow!("备份订阅规则格式无效"))?;
                let rules = ProfileRules {
                    enabled,
                    custom,
                    order,
                };
                rules
                    .validate_custom_rules()
                    .map_err(|_| anyhow!("备份订阅规则无效"))?;
                Ok::<_, anyhow::Error>(rules)
            })
            .transpose()?;
        profiles.push(PortableProfile {
            profile_id: profile.profile_id.into_owned(),
            name: profile.name.into_owned(),
            remote_url,
            source_yaml: String::from_utf8(source)
                .map_err(|_| anyhow!("备份订阅源必须使用 UTF-8"))?,
            rules,
        });
    }
    let global_override = manifest
        .global_override_sha256
        .as_deref()
        .map(|hash| {
            let bytes = read_entry(&mut zip, GLOBAL_OVERRIDE, &mut remaining, Some(hash))?;
            String::from_utf8(bytes).map_err(|_| anyhow!("备份全局覆写必须使用 UTF-8"))
        })
        .transpose()?;
    Ok(PortableSnapshot {
        profiles,
        settings,
        global_override,
    })
}

fn read_entry<R: Read + Seek>(
    zip: &mut ZipArchive<R>,
    name: &str,
    remaining: &mut u64,
    digest: Option<&str>,
) -> Result<Vec<u8>> {
    let file = zip
        .by_name(name)
        .map_err(|_| anyhow!("备份缺少清单要求的条目"))?;
    let declared = file.size();
    ensure!(declared <= *remaining, EXPANDED_LIMIT);
    let mut bytes = Vec::new();
    file.take(declared + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!("备份条目读取或解压失败"))?;
    let actual = bytes.len() as u64;
    debit_expanded(remaining, actual)?;
    ensure!(actual == declared, "备份条目解压大小与文件头不一致");
    if let Some(digest) = digest {
        ensure!(
            hex(Sha256::digest(&bytes)) == digest,
            "备份条目 SHA-256 校验失败"
        );
    }
    Ok(bytes)
}

// V1 uses seekable ZIP32 without data descriptors. Keep the checked metadata so
// ZipArchive builds its directory from those exact bytes even if the input changes.
fn preflight_zip<R: Read + Seek>(mut reader: R) -> Result<(CheckedZip<R>, usize)> {
    const FOOTER_BYTES: u64 = 22;
    const CENTRAL_HEADER_BYTES: usize = 46;
    const DATA_DESCRIPTOR_FLAG: u8 = 1 << 3;
    const MAX_NAME_BYTES: usize = "profiles/2047.yaml".len();
    let length = reader.seek(SeekFrom::End(0))?;
    ensure!(length <= MAX_ARCHIVE_BYTES, ARCHIVE_LIMIT);
    let end = length
        .checked_sub(FOOTER_BYTES)
        .context("备份 ZIP 文件头不完整")?;
    reader.seek(SeekFrom::Start(end))?;
    let mut footer = [0; FOOTER_BYTES as usize];
    reader.read_exact(&mut footer)?;
    ensure!(
        footer[..4] == *b"PK\x05\x06" && footer[20..] == [0; 2],
        "备份 ZIP 末尾格式无效"
    );

    let count = usize::from(u16::from_le_bytes([footer[10], footer[11]]));
    ensure!((1..=MAX_ENTRIES).contains(&count), ENTRY_LIMIT);
    ensure!(
        footer[4..8] == [0; 4] && footer[8..10] == footer[10..12],
        "备份 ZIP 必须为单卷归档"
    );
    let directory_size = u32::from_le_bytes(footer[12..16].try_into()?) as usize;
    let directory_start = u64::from(u32::from_le_bytes(footer[16..20].try_into()?));
    ensure!(
        directory_start + directory_size as u64 == end
            && directory_size <= count * (CENTRAL_HEADER_BYTES + MAX_NAME_BYTES),
        "备份 ZIP 中央目录范围无效"
    );

    let mut metadata = vec![0; directory_size + footer.len()];
    let (directory, metadata_footer) = metadata.split_at_mut(directory_size);
    reader.seek(SeekFrom::Start(directory_start))?;
    reader.read_exact(directory)?;
    metadata_footer.copy_from_slice(&footer);

    let mut entries = &*directory;
    let mut expanded = MAX_EXPANDED_BYTES;
    for _ in 0..count {
        let (header, rest) = entries
            .split_at_checked(CENTRAL_HEADER_BYTES)
            .context("备份 ZIP 中央目录条目数不一致")?;
        ensure!(
            header[..4] == *b"PK\x01\x02"
                && header[8] & DATA_DESCRIPTOR_FLAG == 0
                && header[30..36] == [0; 6],
            "备份 ZIP 中央目录条目无效"
        );
        let name_len = usize::from(u16::from_le_bytes([header[28], header[29]]));
        ensure!(
            (1..=MAX_NAME_BYTES).contains(&name_len),
            "备份 ZIP 条目名称无效"
        );
        entries = rest.get(name_len..).context("备份 ZIP 条目名称无效")?;
        let local_start = u64::from(u32::from_le_bytes(header[42..46].try_into()?));
        let compressed = u64::from(u32::from_le_bytes(header[20..24].try_into()?));
        ensure!(
            local_start + 30 + compressed <= directory_start,
            "备份 ZIP 条目超出数据区"
        );
        let size = u64::from(u32::from_le_bytes(header[24..28].try_into()?));
        debit_expanded(&mut expanded, size)?;
    }
    ensure!(entries.is_empty(), "备份 ZIP 中央目录条目数不一致");
    Ok((
        CheckedZip {
            reader,
            metadata,
            directory_start,
            position: length,
        },
        count,
    ))
}

struct CheckedZip<R> {
    reader: R,
    metadata: Vec<u8>,
    directory_start: u64,
    position: u64,
}

impl<R: Read> Read for CheckedZip<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = if let Some(offset) = self.position.checked_sub(self.directory_start) {
            let offset = offset.min(self.metadata.len() as u64) as usize;
            (&self.metadata[offset..]).read(buffer)?
        } else {
            let limit = buffer
                .len()
                .min((self.directory_start - self.position) as usize);
            self.reader.read(&mut buffer[..limit])?
        };
        self.position += length as u64;
        Ok(length)
    }
}

impl<R: Seek> Seek for CheckedZip<R> {
    fn seek(&mut self, origin: SeekFrom) -> io::Result<u64> {
        let position = match origin {
            SeekFrom::Start(position) => Some(position),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
            SeekFrom::End(delta) => {
                (self.directory_start + self.metadata.len() as u64).checked_add_signed(delta)
            }
        }
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        if position < self.directory_start && position != self.position {
            self.reader.seek(SeekFrom::Start(position))?;
        }
        self.position = position;
        Ok(position)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::Profile, model::ProxyMode};
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        io::{self, Cursor},
    };
    use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

    const FIRST_ID: &str = "f5fee701-ac53-4914-a95b-c912d26537ac";
    const SECOND_ID: &str = "f5fee701-ac53-4914-a95b-c912d26537ad";
    const BUILTIN_ID: &str = "f5fee701-ac53-4914-a95b-c912d26537ae";
    const SOURCE: &str = "# 原样保留\r\nproxies: []\r\n";

    #[test]
    fn backup_round_trip_excludes_device_state() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into()).unwrap();
        let profiles = [
            (
                FIRST_ID,
                "https://example.invalid/sub?token=fixture",
                SOURCE,
                false,
            ),
            (
                SECOND_ID,
                "C:/local-import-fixture/private.yaml",
                "proxies: []\n",
                false,
            ),
            (
                BUILTIN_ID,
                "default.yaml",
                "# builtin-content-fixture\nproxies: []\n",
                true,
            ),
        ]
        .map(|(id, source, raw, builtin)| {
            fs::write(store.profile_path(id).unwrap(), raw).unwrap();
            Profile {
                id: id.into(),
                name: format!("订阅 {id}"),
                source: source.into(),
                updated: 1234,
                usage: Some("usage-fixture".into()),
                builtin,
                age_secret_key: None,
            }
        });
        store.save_profiles(&profiles).unwrap();
        let mut settings = Settings {
            secret: "local-controller-secret-fixture".into(),
            active_profile: Some(FIRST_ID.into()),
            proxy_mode: ProxyMode::System,
            global_override_enabled: true,
            dark: false,
            theme_mode: Some(ThemeMode::Light),
            language: LanguagePreference::English,
            accent_color: AccentColor::Purple,
            text_scale: 125,
            ipv6: false,
            udp: false,
            fake_ip: false,
            fake_ip_exclusions: vec!["fixtures.example.invalid".into()],
            fake_ip_disabled_defaults: vec![crate::config::DEFAULT_FAKE_IP_EXCLUSIONS[0].into()],
            subscription_update_interval_minutes: 42,
            ..Settings::default()
        };
        settings.rule_overrides.enabled[0] = true;
        settings.rule_profiles.insert(
            FIRST_ID.into(),
            ProfileRules {
                enabled: [false, true, false, false, false],
                ..ProfileRules::default()
            }
            .into(),
        );
        store.save_settings(&settings).unwrap();
        let merge = "prepend-rules: ['DOMAIN,fixture.example.invalid,DIRECT']\n";
        fs::write(store.root.join("merge.yaml"), merge).unwrap();
        fs::write(store.runtime().join("device-state-fixture"), b"unchanged").unwrap();
        let tracked = [
            "profiles.json",
            "settings.json",
            "merge.yaml",
            "runtime/device-state-fixture",
        ];
        let before = tracked.map(|name| fs::read(store.root.join(name)).unwrap());

        let snapshot = PortableSnapshot::from_store(&store, &settings).unwrap();
        let mut archive = fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(store.root.join("backup.zip"))
            .unwrap();
        write_zip(&mut archive, &snapshot).unwrap();
        let decoded = read_zip(&mut archive).unwrap();
        assert_eq!(decoded, snapshot);
        assert_eq!(decoded.profiles.len(), 2);
        assert_eq!(decoded.profiles[0].profile_id, FIRST_ID);
        assert_eq!(decoded.profiles[0].source_yaml, SOURCE);
        assert_eq!(
            decoded.profiles[0].remote_url.as_ref().unwrap().query(),
            Some("token=fixture")
        );
        assert_eq!(decoded.profiles[1].remote_url, None);
        assert!(decoded.profiles[0].rules.as_ref().unwrap().enabled[1]);
        assert!(decoded.profiles[1].rules.as_ref().unwrap().enabled[0]);
        assert_eq!(decoded.global_override.as_deref(), Some(merge));

        let mut zip = ZipArchive::new(&mut archive).unwrap();
        let mut manifest_text = String::new();
        zip.by_name("manifest.json")
            .unwrap()
            .read_to_string(&mut manifest_text)
            .unwrap();
        for excluded in [
            BUILTIN_ID,
            "local-import-fixture",
            "local-controller-secret-fixture",
            "usage-fixture",
            "active_profile",
            "\"proxy_mode\"",
            "global_override_enabled",
            "controller_port",
        ] {
            assert!(
                !manifest_text.contains(excluded),
                "manifest contains {excluded}"
            );
        }
        assert_eq!(zip.len(), 6);
        let mut target = Settings {
            secret: "target-controller-fixture".into(),
            dns_override: false,
            ..Settings::default()
        };
        decoded.settings.unwrap().apply_to(&mut target);
        assert_eq!(target.secret, "target-controller-fixture");
        assert_eq!(target.proxy_mode, ProxyMode::Off);
        assert_eq!(target.active_profile, None);
        assert!(!target.global_override_enabled);
        assert_eq!(target.text_scale, 125);
        assert!(!target.dark);
        assert_eq!(target.theme_mode, Some(ThemeMode::Light));
        assert_eq!(target.language, LanguagePreference::English);
        assert_eq!(target.accent_color, AccentColor::Purple);
        assert!(!target.ipv6 && !target.udp);
        assert!(target.dns_override);
        assert!(!target.fake_ip);
        assert_eq!(target.fake_ip_exclusions, ["fixtures.example.invalid"]);
        assert_eq!(
            target.fake_ip_disabled_defaults,
            settings.fake_ip_disabled_defaults
        );
        assert_eq!(target.subscription_update_interval_minutes, 42);
        assert_eq!(
            tracked.map(|name| fs::read(store.root.join(name)).unwrap()),
            before
        );
    }

    #[test]
    fn backup_restores_builtin_styles_across_devices() {
        #[cfg(feature = "theme-packs")]
        use crate::config::theme_pack;

        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into()).unwrap();
        #[cfg(feature = "theme-packs")]
        theme_pack::install(&store.root, theme_pack::EXAMPLE).unwrap();

        for (source, target, device_preference) in [
            (Style::Christmas, Style::Original, false),
            (Style::Original, Style::Christmas, true),
            (Style::Automatic, Style::Christmas, false),
        ] {
            let settings = Settings {
                appearance_style: source,
                theme_pack_disabled: !device_preference,
                hide_seasonal_greeting: !device_preference,
                ..Settings::default()
            };
            let snapshot = PortableSnapshot::from_store(&store, &settings).unwrap();
            let mut archive = Cursor::new(Vec::new());
            write_zip(&mut archive, &snapshot).unwrap();
            let portable = read_zip(&mut archive).unwrap().settings.unwrap();
            assert_eq!(ZipArchive::new(archive).unwrap().len(), 1);

            let mut settings = Settings {
                appearance_style: target,
                theme_pack_disabled: device_preference,
                hide_seasonal_greeting: device_preference,
                ..Settings::default()
            };
            portable.apply_to(&mut settings);
            assert_eq!(settings.appearance_style, source);
            assert_eq!(settings.theme_pack_disabled, device_preference);
            assert_eq!(settings.hide_seasonal_greeting, device_preference);
        }
        #[cfg(feature = "theme-packs")]
        assert_eq!(
            fs::read(store.root.join("appearance.peko-theme")).unwrap(),
            theme_pack::EXAMPLE
        );
    }

    #[test]
    fn backup_without_style_preserves_existing_appearance() {
        let mut settings =
            serde_json::to_value(PortableSettings::from(&Settings::default())).unwrap();
        settings.as_object_mut().unwrap().remove("appearance_style");
        let manifest = json!({"version": 1, "profiles": [], "settings": settings});
        let encoded = serde_json::to_vec(&manifest).unwrap();
        let archive = fixture_zip(&[(MANIFEST, &encoded)]);
        let portable = read_zip(Cursor::new(archive)).unwrap().settings.unwrap();

        let mut target = Settings {
            appearance_style: Style::Christmas,
            ..Settings::default()
        };
        portable.apply_to(&mut target);
        assert_eq!(target.appearance_style, Style::Christmas);
    }

    #[test]
    fn backup_ignores_retired_same_ip_merge_settings_and_still_rejects_unknown_fields() {
        let mut value = serde_json::to_value(PortableSettings::from(&Settings::default())).unwrap();
        for key in [
            "merge_same_ip_protocols",
            "merge_same_ip_match_domains",
            "merge_same_ip_protocol_priority",
        ] {
            assert!(value.get(key).is_none(), "{key}");
        }
        value["merge_same_ip_protocols"] = json!(true);
        value["merge_same_ip_match_domains"] = json!(false);
        value["merge_same_ip_protocol_priority"] = json!(["trojan", "vless"]);
        let decoded: PortableSettings =
            serde_json::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap();
        decoded.validate().unwrap();
        let reserialized = serde_json::to_value(&decoded).unwrap();
        for key in [
            "merge_same_ip_protocols",
            "merge_same_ip_match_domains",
            "merge_same_ip_protocol_priority",
        ] {
            assert!(reserialized.get(key).is_none(), "{key}");
        }
        value["secret"] = json!("fixture");
        assert!(
            serde_json::from_slice::<PortableSettings>(&serde_json::to_vec(&value).unwrap())
                .is_err()
        );
    }

    #[test]
    fn backup_round_trips_browser_site_rules_and_marks_profile_affected() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into()).unwrap();
        let settings = Settings {
            browser_site_rules: vec![BrowserSiteRule {
                id: Uuid::from_u128(99).to_string(),
                rule: "DOMAIN-SUFFIX,github.com,DIRECT".into(),
                enabled: true,
                target: None,
                scope: crate::rule_manager::SiteRuleScope::Global,
            }],
            ..Settings::default()
        };
        let snapshot = PortableSnapshot::from_store(&store, &settings).unwrap();
        let mut archive = Cursor::new(Vec::new());
        write_zip(&mut archive, &snapshot).unwrap();
        let decoded = read_zip(&mut archive).unwrap();
        let plan = RestorePlan::new(
            decoded,
            RestoreScope::PortableSettingsAndProfiles,
            &Settings::default(),
            &[],
            1,
        )
        .unwrap();
        let profile = crate::config::Profile {
            id: FIRST_ID.into(),
            name: "Fixture".into(),
            source: "https://example.invalid".into(),
            updated: 1,
            usage: None,
            builtin: false,
            age_secret_key: None,
        };
        assert_eq!(
            plan.settings.browser_site_rules,
            settings.browser_site_rules
        );
        assert!(plan.affects_profile(&Settings::default(), &profile));
        assert!(!plan.affects_profile(&settings, &profile));
    }

    #[test]
    fn backup_round_trips_routing_pipeline_order_and_scoped_site_rules() {
        use crate::rule_manager::{RoutingPipelineOrder, SiteRuleScope};

        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into()).unwrap();
        let default_manifest =
            serde_json::to_value(PortableSettings::from(&Settings::default())).unwrap();
        assert!(default_manifest.get("routing_pipeline_order").is_none());

        let settings = Settings {
            routing_pipeline_order: RoutingPipelineOrder::GlobalSiteBeforeAppSite,
            browser_site_rules: vec![
                BrowserSiteRule {
                    id: Uuid::from_u128(101).to_string(),
                    rule: "DOMAIN,pin.example,DIRECT".into(),
                    enabled: true,
                    target: None,
                    scope: SiteRuleScope::Pinned,
                },
                BrowserSiteRule {
                    id: Uuid::from_u128(102).to_string(),
                    rule: "DOMAIN,app.example,REJECT".into(),
                    enabled: true,
                    target: None,
                    scope: SiteRuleScope::App {
                        app: "Google Chrome".into(),
                    },
                },
            ],
            ..Settings::default()
        };
        let snapshot = PortableSnapshot::from_store(&store, &settings).unwrap();
        let mut archive = Cursor::new(Vec::new());
        write_zip(&mut archive, &snapshot).unwrap();
        let decoded = read_zip(&mut archive).unwrap();
        let plan = RestorePlan::new(
            decoded,
            RestoreScope::PortableSettingsAndProfiles,
            &Settings::default(),
            &[],
            1,
        )
        .unwrap();
        assert_eq!(
            plan.settings.routing_pipeline_order,
            RoutingPipelineOrder::GlobalSiteBeforeAppSite
        );
        assert_eq!(
            plan.settings.browser_site_rules,
            settings.browser_site_rules
        );

        let profile = crate::config::Profile {
            id: FIRST_ID.into(),
            name: "Fixture".into(),
            source: "https://example.invalid".into(),
            updated: 1,
            usage: None,
            builtin: false,
            age_secret_key: None,
        };
        let only_order_diff = Settings {
            browser_site_rules: settings.browser_site_rules.clone(),
            ..Settings::default()
        };
        assert!(plan.affects_profile(&only_order_diff, &profile));
        assert!(!plan.affects_profile(&settings, &profile));
    }

    fn manifest(source: &[u8]) -> serde_json::Value {
        json!({"version": 1, "profiles": [{
            "profile_id": FIRST_ID, "name": "Fixture", "remote_url": null,
            "source_sha256": crate::file_hash::hex(Sha256::digest(source)), "rules_sha256": null
        }], "settings": null, "global_override_sha256": null})
    }

    fn fixture_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for &(name, data) in entries {
            zip.start_file(
                name,
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
            )
            .unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    fn entry_offsets(bytes: &[u8], name: &str) -> (usize, usize) {
        let mut zip = ZipArchive::new(Cursor::new(bytes)).unwrap();
        let index = zip.index_for_name(name).unwrap();
        let entry = zip.by_index_raw(index).unwrap();
        (
            entry.header_start() as usize,
            entry.central_header_start() as usize,
        )
    }

    fn assert_rejected(bytes: Vec<u8>) {
        assert!(read_zip(Cursor::new(bytes)).is_err());
    }

    #[test]
    fn backup_preflight_rejects_data_descriptors() {
        let mut archive = Cursor::new(Vec::new());
        write_zip(
            &mut archive,
            &PortableSnapshot {
                profiles: Vec::new(),
                settings: None,
                global_override: None,
            },
        )
        .unwrap();
        read_zip(&mut archive).unwrap();

        let (_, central) = entry_offsets(archive.get_ref(), MANIFEST);
        archive.get_mut()[central + 8] |= 1 << 3;
        assert!(preflight_zip(archive).is_err());
    }

    #[test]
    fn backup_bounds_manifest_profiles_during_decode() {
        let mut manifest = manifest(SOURCE.as_bytes());
        let record = manifest["profiles"][0].clone();
        manifest["profiles"] = json!(vec![record.clone(); MAX_ENTRIES - 1]);
        let bytes = serde_json::to_vec(&manifest).unwrap();
        let decoded: Manifest<'_> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded.profiles.len(), MAX_ENTRIES - 1);

        manifest["profiles"].as_array_mut().unwrap().push(record);
        let bytes = serde_json::to_vec(&manifest).unwrap();
        assert!(serde_json::from_slice::<Manifest<'_>>(&bytes).is_err());
    }

    #[test]
    fn backup_bounds_fake_ip_lists_during_decode() {
        let settings = serde_json::to_value(PortableSettings::from(&Settings::default())).unwrap();
        for (key, entries) in [
            (
                "fake_ip_exclusions",
                (0..FAKE_IP_EXCLUSION_LIMIT)
                    .map(|index| format!("domain{index}.example.invalid"))
                    .collect::<Vec<_>>(),
            ),
            (
                "fake_ip_disabled_defaults",
                DEFAULT_FAKE_IP_EXCLUSIONS
                    .iter()
                    .map(|domain| (*domain).to_owned())
                    .collect(),
            ),
        ] {
            let mut settings = settings.clone();
            settings[key] = json!(entries);
            let bytes = serde_json::to_vec(&settings).unwrap();
            let decoded: PortableSettings = serde_json::from_slice(&bytes).unwrap();
            decoded.validate().unwrap();

            settings[key]
                .as_array_mut()
                .unwrap()
                .push(json!(entries[0]));
            let bytes = serde_json::to_vec(&settings).unwrap();
            assert!(
                serde_json::from_slice::<PortableSettings>(&bytes).is_err(),
                "{key}"
            );
        }
    }

    #[test]
    fn backup_round_trips_and_bounds_group_auto_switch_policies() {
        let defaults = serde_json::to_value(PortableSettings::from(&Settings::default())).unwrap();
        assert!(defaults.get("group_auto_switch_policies").is_none());

        let mut settings = Settings::default();
        settings.set_group_auto_switch_policy(
            "AutoMain",
            Some(crate::config::AutoSwitchPolicy::Conservative),
        );
        let portable = PortableSettings::from(&settings);
        let encoded = serde_json::to_vec(&portable).unwrap();
        let decoded: PortableSettings = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(
            decoded.group_auto_switch_policies,
            settings.group_auto_switch_policies
        );
        let mut restored = Settings::default();
        decoded.apply_to(&mut restored);
        assert_eq!(
            restored.group_auto_switch_policies,
            settings.group_auto_switch_policies
        );

        let oversized: BTreeMap<String, _> = (0..=crate::config::GROUP_AUTO_SWITCH_POLICY_LIMIT)
            .map(|index| {
                (
                    format!("Group-{index}"),
                    crate::config::AutoSwitchPolicy::Balanced,
                )
            })
            .collect();
        let mut malformed = defaults;
        malformed["group_auto_switch_policies"] = json!(oversized);
        assert!(
            serde_json::from_slice::<PortableSettings>(&serde_json::to_vec(&malformed).unwrap())
                .is_err()
        );
    }

    fn read_rules_fixture(rules: &[u8]) -> Result<PortableSnapshot> {
        let mut manifest = manifest(SOURCE.as_bytes());
        manifest["profiles"][0]["rules_sha256"] = json!(hex(Sha256::digest(rules)));
        let encoded = serde_json::to_vec(&manifest).unwrap();
        read_zip(Cursor::new(fixture_zip(&[
            (MANIFEST, &encoded),
            ("profiles/0.yaml", SOURCE.as_bytes()),
            ("rules/0.json", rules),
        ])))
    }

    #[test]
    fn backup_bounds_custom_rules_during_decode() {
        let mut rules = ProfileRules {
            custom: (0..CUSTOM_RULE_LIMIT)
                .map(|index| CustomRule {
                    id: Uuid::from_u128(index as u128).to_string(),
                    rule: "DOMAIN,fixture.example.invalid,DIRECT".into(),
                    enabled: true,
                })
                .collect(),
            ..ProfileRules::default()
        };
        let snapshot = read_rules_fixture(&serde_json::to_vec(&rules).unwrap()).unwrap();
        assert_eq!(snapshot.profiles[0].rules.as_ref(), Some(&rules));

        rules.custom.push(CustomRule {
            id: Uuid::from_u128(CUSTOM_RULE_LIMIT as u128).to_string(),
            rule: "DOMAIN,extra.example.invalid,DIRECT".into(),
            enabled: true,
        });
        let error = read_rules_fixture(&serde_json::to_vec(&rules).unwrap()).unwrap_err();
        assert_eq!(error.to_string(), "备份订阅规则格式无效");
    }

    #[test]
    fn backup_checks_rule_order_as_it_decodes() {
        let order = [
            "z".repeat(RULE_ORDER_ID_BYTES),
            "a".to_owned(),
            "existing-id".to_owned(),
        ];
        let valid = serde_json::to_vec(&json!({ "order": order })).unwrap();
        let snapshot = read_rules_fixture(&valid).unwrap();
        assert_eq!(snapshot.profiles[0].rules.as_ref().unwrap().order, order);

        let duplicate = br#"{"order":["fixture","\u0066ixture"]}"#;
        let overlong_id = "网".repeat(RULE_ORDER_ID_BYTES / '网'.len_utf8() + 1);
        let overlong = serde_json::to_vec(&json!({ "order": [overlong_id] })).unwrap();
        for invalid in [duplicate.as_slice(), &overlong] {
            let error = read_rules_fixture(invalid).unwrap_err();
            assert_eq!(error.to_string(), "备份订阅规则格式无效");
        }
    }

    #[test]
    fn backup_keeps_the_checked_zip_footer() {
        struct ChangingFooter(Cursor<Vec<u8>>);

        impl Read for ChangingFooter {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                let footer = self.0.get_ref().len() - 22;
                let start = self.0.position();
                let length = self.0.read(buffer)?;
                if start == footer as u64 && length == 22 {
                    self.0.get_mut()[footer..].fill(0);
                }
                Ok(length)
            }
        }

        impl Seek for ChangingFooter {
            fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
                self.0.seek(position)
            }
        }

        let manifest = serde_json::to_vec(&manifest(SOURCE.as_bytes())).unwrap();
        let data = fixture_zip(&[
            ("manifest.json", &manifest),
            ("profiles/0.yaml", SOURCE.as_bytes()),
        ]);
        let snapshot = read_zip(ChangingFooter(Cursor::new(data))).unwrap();
        assert_eq!(snapshot.profiles[0].source_yaml, SOURCE);
    }

    #[test]
    fn backup_rejects_inconsistent_manifest_and_budget() {
        let source = SOURCE.as_bytes();
        let manifest_json = manifest(source);
        let encoded = serde_json::to_vec(&manifest_json).unwrap();
        let valid = fixture_zip(&[("manifest.json", &encoded), ("profiles/0.yaml", source)]);
        assert_eq!(
            read_zip(Cursor::new(&valid)).unwrap().profiles[0].source_yaml,
            SOURCE
        );

        for wrong_name in [
            "../outside.yaml",
            "profiles/00.yaml",
            "profiles\\0.yaml",
            "profiles/0.yaml/",
        ] {
            assert_rejected(fixture_zip(&[
                ("manifest.json", &encoded),
                (wrong_name, source),
            ]));
        }
        assert_rejected(fixture_zip(&[
            ("manifest.json", &encoded),
            ("profiles/0.yaml", b"tampered"),
        ]));
        let mut duplicate = fixture_zip(&[
            ("manifest.json", &encoded),
            ("profiles/0.yaml", source),
            ("profiles/1.yaml", source),
        ]);
        assert_rejected(duplicate.clone());
        let (local, central) = entry_offsets(&duplicate, "profiles/1.yaml");
        duplicate[local + 30 + "profiles/".len()] = b'0';
        duplicate[central + 46 + "profiles/".len()] = b'0';
        assert_rejected(duplicate);

        let (local, central) = entry_offsets(&valid, "profiles/0.yaml");
        let mut malformed = valid.clone();
        malformed[local + 30] = b'x';
        assert_rejected(malformed);
        let mut malformed = valid.clone();
        malformed[local + 30] = 0xff;
        malformed[central + 46] = 0xff;
        assert_rejected(malformed);
        let mut malformed = valid.clone();
        malformed[central + 5] = 3; // Unix producer
        malformed[central + 38..central + 42].copy_from_slice(&(0o010644_u32 << 16).to_le_bytes());
        assert_rejected(malformed);
        let mut malformed = valid.clone();
        malformed[central + 34] = 1;
        assert_rejected(malformed);
        let mut malformed = valid.clone();
        let footer = malformed.len() - 22;
        malformed[footer + 4] = 1;
        malformed[footer + 6] = 1;
        assert_rejected(malformed);

        let mut malformed = valid;
        malformed[local + 22..local + 26].copy_from_slice(&1_u32.to_le_bytes());
        malformed[central + 24..central + 28].copy_from_slice(&1_u32.to_le_bytes());
        assert_rejected(malformed);
        let invalid_utf8 = [0xff];
        let encoded = serde_json::to_vec(&manifest(&invalid_utf8)).unwrap();
        assert_rejected(fixture_zip(&[
            ("manifest.json", &encoded),
            ("profiles/0.yaml", &invalid_utf8),
        ]));

        for (key, value) in [
            ("profile_id", json!("../settings")),
            (
                "profile_id",
                json!("urn:uuid:f5fee701-ac53-4914-a95b-c912d26537ac"),
            ),
            (
                "remote_url",
                json!("file:///C:/local-import-fixture/private.yaml"),
            ),
        ] {
            let mut malformed = manifest_json.clone();
            malformed["profiles"][0][key] = value;
            let encoded = serde_json::to_vec(&malformed).unwrap();
            assert_rejected(fixture_zip(&[
                ("manifest.json", &encoded),
                ("profiles/0.yaml", source),
            ]));
        }

        let mut malformed = manifest_json.clone();
        let profile = malformed["profiles"][0].clone();
        malformed["profiles"].as_array_mut().unwrap().push(profile);
        let encoded = serde_json::to_vec(&malformed).unwrap();
        assert_rejected(fixture_zip(&[
            ("manifest.json", &encoded),
            ("profiles/0.yaml", source),
            ("profiles/1.yaml", source),
        ]));

        let settings = serde_json::to_value(PortableSettings::from(&Settings::default())).unwrap();
        for (key, value) in [("text_scale", json!(151)), ("secret", json!("fixture"))] {
            let mut malformed = manifest_json.clone();
            malformed["settings"] = settings.clone();
            malformed["settings"][key] = value;
            let encoded = serde_json::to_vec(&malformed).unwrap();
            assert_rejected(fixture_zip(&[
                ("manifest.json", &encoded),
                ("profiles/0.yaml", source),
            ]));
        }

        let rules = br#"{"order":["duplicate","duplicate"]}"#;
        let mut malformed = manifest_json;
        malformed["profiles"][0]["rules_sha256"] = json!(hex(Sha256::digest(rules)));
        let encoded = serde_json::to_vec(&malformed).unwrap();
        assert_rejected(fixture_zip(&[
            ("manifest.json", &encoded),
            ("profiles/0.yaml", source),
            ("rules/0.json", rules),
        ]));

        let file = tempfile::tempfile().unwrap();
        file.set_len(64 * 1024 * 1024 + 1).unwrap();
        assert!(read_zip(file).unwrap_err().to_string().contains("64 MiB"));
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for index in 0..=2048 {
            zip.start_file(
                format!("profiles/{index}.yaml"),
                SimpleFileOptions::default(),
            )
            .unwrap();
        }
        assert!(
            read_zip(zip.finish().unwrap())
                .unwrap_err()
                .to_string()
                .contains("2048")
        );

        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for index in 0..2 {
            zip.start_file(
                format!("profiles/{index}.yaml"),
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
            )
            .unwrap();
            io::copy(&mut io::repeat(b'a').take(64 * 1024 * 1024), &mut zip).unwrap();
        }
        zip.start_file("manifest.json", SimpleFileOptions::default())
            .unwrap();
        zip.write_all(b"{}").unwrap();
        assert!(
            read_zip(zip.finish().unwrap())
                .unwrap_err()
                .to_string()
                .contains("128 MiB")
        );
    }

    #[test]
    fn backup_writer_limits_compressed_output() {
        // Printable ASCII with enough entropy to exceed the compressed budget.
        let mut seed = 0x1234_5678_u32;
        let raw = (0..88 * 1024 * 1024)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                b' ' + (seed % 95) as u8
            })
            .collect::<Vec<_>>();
        let snapshot = PortableSnapshot {
            profiles: vec![PortableProfile {
                profile_id: FIRST_ID.into(),
                name: "Fixture".into(),
                source_yaml: String::from_utf8(raw).unwrap(),
                remote_url: None,
                rules: None,
            }],
            settings: None,
            global_override: None,
        };
        let mut file = tempfile::tempfile().unwrap();
        assert!(
            write_zip(&mut file, &snapshot)
                .unwrap_err()
                .to_string()
                .contains("64 MiB")
        );
        assert!(file.metadata().unwrap().len() <= 64 * 1024 * 1024);
    }

    #[test]
    fn backup_round_trips_dns_quick_toggles_and_defaults_legacy_archives() {
        let mut settings = Settings::default();
        settings.set_dns_mode(crate::config::DnsResolutionMode::FakeIp);
        settings.fake_ip_exclude_cn = true;
        settings.fake_ip_exclude_private = true;
        settings.desktop_application_proxy_mode =
            crate::desktop_application_rules::ApplicationProxyMode::Whitelist;
        let portable = PortableSettings::from(&settings);
        let encoded = serde_json::to_value(&portable).unwrap();
        assert_eq!(encoded["dns_mode"], "fake-ip");
        assert_eq!(encoded["desktop_application_proxy_mode"], "whitelist");
        assert_eq!(encoded["dns_anti_pollution"], serde_json::Value::Null);
        assert_eq!(encoded["fake_ip"], true);
        assert_eq!(encoded["fake_ip_exclude_cn"], true);
        assert_eq!(encoded["fake_ip_exclude_private"], true);
        let decoded: PortableSettings = serde_json::from_value(encoded.clone()).unwrap();
        let mut target = Settings::default();
        decoded.apply_to(&mut target);
        assert_eq!(target.dns_mode, crate::config::DnsResolutionMode::FakeIp);
        assert_eq!(
            target.desktop_application_proxy_mode,
            crate::desktop_application_rules::ApplicationProxyMode::Whitelist
        );
        assert!(!target.dns_anti_pollution);
        assert!(target.fake_ip);
        assert!(target.fake_ip_exclude_cn);
        assert!(target.fake_ip_exclude_private);

        for mode in crate::config::DnsResolutionMode::ALL {
            let mut mode_settings = Settings::default();
            mode_settings.set_dns_mode(mode);
            let mode_portable = PortableSettings::from(&mode_settings);
            assert_eq!(mode_portable.dns_mode, Some(mode));
            let mode_json = serde_json::to_value(&mode_portable).unwrap();
            assert_eq!(mode_json["dns_mode"], mode.as_str());
            let mode_decoded: PortableSettings = serde_json::from_value(mode_json).unwrap();
            let mut applied = Settings::default();
            mode_decoded.apply_to(&mut applied);
            assert_eq!(applied.dns_mode, mode);
            assert_eq!(applied.fake_ip, mode_settings.fake_ip);
            assert_eq!(applied.dns_anti_pollution, mode_settings.dns_anti_pollution);
            assert_eq!(applied.fake_ip_exclude_cn, mode_settings.fake_ip_exclude_cn);
            assert_eq!(
                applied.fake_ip_exclude_private,
                mode_settings.fake_ip_exclude_private
            );
        }

        let mut legacy = encoded;
        let obj = legacy.as_object_mut().unwrap();
        obj.remove("dns_mode");
        obj.remove("dns_anti_pollution");
        obj.remove("fake_ip_exclude_cn");
        obj.remove("fake_ip_exclude_private");
        obj.remove("desktop_application_proxy_mode");
        let legacy_decoded: PortableSettings = serde_json::from_value(legacy).unwrap();
        assert_eq!(legacy_decoded.dns_mode, None);
        assert_eq!(legacy_decoded.desktop_application_proxy_mode, None);
        assert!(!legacy_decoded.dns_anti_pollution);
        assert!(!legacy_decoded.fake_ip_exclude_cn);
        assert!(!legacy_decoded.fake_ip_exclude_private);
        let mut legacy_target = Settings::default();
        legacy_decoded.apply_to(&mut legacy_target);
        assert_eq!(
            legacy_target.dns_mode,
            crate::config::DnsResolutionMode::FakeIp
        );
        assert_eq!(
            legacy_target.desktop_application_proxy_mode,
            crate::desktop_application_rules::ApplicationProxyMode::Rules
        );

        let mut legacy_hybrid = serde_json::to_value(PortableSettings::from(&settings)).unwrap();
        legacy_hybrid.as_object_mut().unwrap().insert(
            "dns_mode".into(),
            serde_json::Value::String("hybrid-fake-ip".into()),
        );
        let legacy_hybrid_decoded: PortableSettings =
            serde_json::from_value(legacy_hybrid).unwrap();
        assert_eq!(
            legacy_hybrid_decoded.dns_mode,
            Some(crate::config::DnsResolutionMode::FakeIp)
        );
        let mut legacy_hybrid_target = Settings::default();
        legacy_hybrid_decoded.apply_to(&mut legacy_hybrid_target);
        assert_eq!(
            legacy_hybrid_target.dns_mode,
            crate::config::DnsResolutionMode::FakeIp
        );
        assert!(legacy_hybrid_target.fake_ip_exclude_cn);
        assert!(legacy_hybrid_target.fake_ip_exclude_private);
    }
}
