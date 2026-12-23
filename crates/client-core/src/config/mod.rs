use anyhow::{Context, Result, bail, ensure};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};
use yaml_serde::{Mapping, Value};

pub mod backup;
mod dns;
pub use dns::{
    DEFAULT_DNS_NAMESERVERS, DEFAULT_FAKE_IP_EXCLUSIONS, DNS_UPSTREAM_FIELDS, DnsResolutionMode,
    FakeIpFilterPreset, TailscaleApplyOptions, TailscaleCoexistence, apply_tailscale_coexistence,
    apply_tailscale_coexistence_with_options, fake_ip_preset_dir, fake_ip_preset_path,
    fake_ip_preset_sha256_path, valid_coexistence_interface,
};
pub mod documents;
pub mod ingress;
pub mod load_balance_groups;
mod locale;
mod mobile;
pub use mobile::{mobile_safe_config, mobile_safe_config_with_exclusions};
pub mod multi_subscription;
pub mod overrides;
mod rule_set_catalog;
pub mod rule_set_presets;
pub mod rule_sets;
pub mod source_view;
pub mod tun;

pub use locale::{Language, LanguagePreference};
pub mod appearance;
mod ports;
#[cfg(feature = "theme-packs")]
pub mod theme_pack;
pub use ports::reserve_controller;
mod profile;
pub use profile::{Profile, encode_profiles};
pub mod profile_extensions;

/// Return whether a `proxy-groups[].proxies` entry contains glob wildcards.
pub fn is_wildcard_pattern(pattern: &str) -> bool {
    pattern.contains(['*', '?'])
}

/// Glob matcher supporting `*` (0 or more chars) and `?` (single char).
pub fn wildcard_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub const YAML_INDENT: &str = "    ";

pub const SUBSCRIPTION_RULES: [&str; 5] = [
    "GEOSITE,category-ads-all,REJECT",
    "GEOSITE,Private,DIRECT",
    "GEOIP,Private,DIRECT,no-resolve",
    "GEOSITE,CN,DIRECT",
    "GEOIP,CN,DIRECT,no-resolve",
];

pub fn subscription_rules_for(source: crate::geodata::GeoSource) -> [&'static str; 5] {
    let ads = match source {
        crate::geodata::GeoSource::MetaCubeX => "GEOSITE,category-ads-all,REJECT",
        crate::geodata::GeoSource::DustinWinAll | crate::geodata::GeoSource::DustinWinLite => {
            "GEOSITE,ads,REJECT"
        }
    };
    [
        ads,
        SUBSCRIPTION_RULES[1],
        SUBSCRIPTION_RULES[2],
        SUBSCRIPTION_RULES[3],
        SUBSCRIPTION_RULES[4],
    ]
}

pub const DEFAULT_GEO_UPDATE_INTERVAL_MINUTES: u32 = 1440;
pub const MAX_GEO_UPDATE_INTERVAL_MINUTES: u32 = 43200;
pub const DEFAULT_PAC_UPDATE_INTERVAL_MINUTES: u32 = 360;
pub const MAX_PAC_UPDATE_INTERVAL_MINUTES: u32 = 43200;
pub const DEFAULT_WEBDAV_BACKUP_URL: &str = "https://dav.jianguoyun.com/dav/peko/backup.zip";

/// Settings exposed by `peko-cli config get`, excluding the controller port that
/// the runtime reserves itself.
pub const READABLE_SETTINGS: &[&str] = &[
    "mixed_port",
    "direct_download_port",
    "secret",
    "dark",
    "theme_mode",
    "language",
    "accent_color",
    "text_scale",
    "hardware_acceleration",
    "tray_speed",
    "tray_speed_hide_icon",
    "log_level",
    "update_prereleases",
    "update_check_interval_minutes",
    "dns_override",
    "dns_mode",
    "dns_anti_pollution",
    "fake_ip",
    "fake_ip_exclude_cn",
    "fake_ip_exclude_private",
    "fake_ip_exclusions",
    "fake_ip_disabled_defaults",
    "geo_source",
    "geo_update_interval_minutes",
    "pac_update_interval_minutes",
    "webdav_backup_url",
    "fake_ip_filter_preset",
    "ipv6",
    "udp",
    "claude_protection",
    "delay_interval_minutes",
    "auto_switch_policy",
    "subscription_update_interval_minutes",
    "subscription_group_conflict_policy",
    "active_profile",
    "run_mode",
    "proxy_mode",
    "node_sort",
    "proxy_groups_paginated",
    "profiles_paginated",
    "tui_node_sort",
    "traffic_stats_enabled",
    "traffic_stats_record_hosts",
    "traffic_stats_record_apps",
    "rule_overrides",
    "rule_profiles",
    "application_rules",
    "desktop_application_proxy_mode",
];

/// Settings accepted by `peko-cli config set`; lifecycle settings use dedicated
/// commands so their validation and rollback cannot be bypassed.
pub const MUTABLE_SETTINGS: &[&str] = &[
    "mixed_port",
    "secret",
    "dark",
    "theme_mode",
    "language",
    "accent_color",
    "text_scale",
    "hardware_acceleration",
    "tray_speed",
    "tray_speed_hide_icon",
    "log_level",
    "update_prereleases",
    "update_check_interval_minutes",
    "dns_override",
    "dns_mode",
    "dns_anti_pollution",
    "fake_ip",
    "fake_ip_exclude_cn",
    "fake_ip_exclude_private",
    "fake_ip_exclusions",
    "fake_ip_disabled_defaults",
    "geo_source",
    "geo_update_interval_minutes",
    "pac_update_interval_minutes",
    "webdav_backup_url",
    "fake_ip_filter_preset",
    "ipv6",
    "udp",
    "delay_interval_minutes",
    "auto_switch_policy",
    "subscription_update_interval_minutes",
    "subscription_group_conflict_policy",
    "node_sort",
    "proxy_groups_paginated",
    "profiles_paginated",
    "tui_node_sort",
    "traffic_stats_enabled",
    "traffic_stats_record_hosts",
    "traffic_stats_record_apps",
    "desktop_application_proxy_mode",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SubscriptionGroupConflictPolicy {
    #[default]
    PreferLocal,
    PreferUpdated,
}

impl SubscriptionGroupConflictPolicy {
    pub const ALL: [Self; 2] = [Self::PreferLocal, Self::PreferUpdated];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreferLocal => "prefer-local",
            Self::PreferUpdated => "prefer-updated",
        }
    }

    pub const fn is_default(&self) -> bool {
        matches!(self, Self::PreferLocal)
    }

    pub fn label(self, language: Language) -> &'static str {
        match self {
            Self::PreferLocal => {
                crate::messages::subscription_group_conflict_prefer_local(language)
            }
            Self::PreferUpdated => {
                crate::messages::subscription_group_conflict_prefer_updated(language)
            }
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "prefer-local" | "prefer_local" | "local" => Some(Self::PreferLocal),
            "prefer-updated" | "prefer_updated" | "overwrite" | "remote" | "updated" => {
                Some(Self::PreferUpdated)
            }
            _ => None,
        }
    }
}

pub const GROUP_AUTO_SWITCH_POLICY_LIMIT: usize = 256;
pub const GROUP_AUTO_SWITCH_NAME_MAX_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AutoSwitchPolicy {
    #[default]
    Balanced,
    Conservative,
    Sensitive,
    Classic,
}

impl AutoSwitchPolicy {
    pub const ALL: [Self; 4] = [
        Self::Balanced,
        Self::Conservative,
        Self::Sensitive,
        Self::Classic,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::Conservative => "conservative",
            Self::Sensitive => "sensitive",
            Self::Classic => "classic",
        }
    }

    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Balanced)
    }

    pub fn label(self, language: Language) -> &'static str {
        match self {
            Self::Balanced => crate::messages::auto_switch_policy_balanced(language),
            Self::Conservative => crate::messages::auto_switch_policy_conservative(language),
            Self::Sensitive => crate::messages::auto_switch_policy_sensitive(language),
            Self::Classic => crate::messages::auto_switch_policy_classic(language),
        }
    }

    pub fn description(self, language: Language) -> &'static str {
        match self {
            Self::Balanced => crate::messages::auto_switch_policy_balanced_hint(language),
            Self::Conservative => crate::messages::auto_switch_policy_conservative_hint(language),
            Self::Sensitive => crate::messages::auto_switch_policy_sensitive_hint(language),
            Self::Classic => crate::messages::auto_switch_policy_classic_hint(language),
        }
    }

    pub fn short_label(self, language: Language) -> &'static str {
        match self {
            Self::Balanced => crate::messages::auto_switch_policy_short_balanced(language),
            Self::Conservative => crate::messages::auto_switch_policy_short_conservative(language),
            Self::Sensitive => crate::messages::auto_switch_policy_short_sensitive(language),
            Self::Classic => crate::messages::auto_switch_policy_short_classic(language),
        }
    }

    pub fn inherit_short_label(language: Language) -> &'static str {
        crate::messages::auto_switch_policy_inherit(language)
    }

    pub fn inherit_option_label(global: Self, language: Language) -> String {
        crate::messages::auto_switch_policy_inherit_option(language, global.short_label(language))
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "balanced" | "default" => Some(Self::Balanced),
            "conservative" | "stable" => Some(Self::Conservative),
            "sensitive" | "aggressive" | "fast" => Some(Self::Sensitive),
            "classic" | "legacy" => Some(Self::Classic),
            _ => None,
        }
    }

    pub fn parse_override(raw: &str, language: Language) -> Option<Option<Self>> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || matches!(
                trimmed.to_ascii_lowercase().as_str(),
                "inherit" | "global" | "follow-global"
            )
            || trimmed == Self::inherit_short_label(language)
            || trimmed == Self::inherit_short_label(Language::SimplifiedChinese)
        {
            return Some(None);
        }
        Self::parse(trimmed)
            .or_else(|| {
                Self::ALL.into_iter().find(|candidate| {
                    candidate.label(language) == trimmed
                        || candidate.label(Language::SimplifiedChinese) == trimmed
                        || candidate.short_label(language) == trimmed
                        || candidate.short_label(Language::SimplifiedChinese) == trimmed
                })
            })
            .map(Some)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogLevel {
    #[serde(rename = "debug")]
    Debug,
    #[serde(rename = "info")]
    Info,
    #[default]
    #[serde(rename = "warning", alias = "warn")]
    Warn,
    #[serde(rename = "error")]
    Error,
    #[serde(rename = "silent")]
    Silent,
}

impl LogLevel {
    pub const ALL: [Self; 5] = [
        Self::Debug,
        Self::Info,
        Self::Warn,
        Self::Error,
        Self::Silent,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warning",
            Self::Error => "error",
            Self::Silent => "silent",
        }
    }

    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Warn)
    }

    pub fn label(self, language: Language) -> &'static str {
        match self {
            Self::Debug => crate::messages::log_level_debug(language),
            Self::Info => crate::messages::log_level_info(language),
            Self::Warn => crate::messages::log_level_warn(language),
            Self::Error => crate::messages::log_level_error(language),
            Self::Silent => crate::messages::log_level_silent(language),
        }
    }

    pub fn description(self, language: Language) -> &'static str {
        match self {
            Self::Debug => crate::messages::log_level_debug_hint(language),
            Self::Info => crate::messages::log_level_info_hint(language),
            Self::Warn => crate::messages::log_level_warn_hint(language),
            Self::Error => crate::messages::log_level_error_hint(language),
            Self::Silent => crate::messages::log_level_silent_hint(language),
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "debug" => Some(Self::Debug),
            "info" => Some(Self::Info),
            "warn" | "warning" => Some(Self::Warn),
            "error" | "err" => Some(Self::Error),
            "silent" | "off" | "none" => Some(Self::Silent),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleOverrides {
    pub enabled: [bool; 5],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThemeMode {
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccentColor {
    #[default]
    Teal,
    Blue,
    Purple,
    Rose,
    Amber,
    Slate,
}
impl AccentColor {
    pub const ALL: [Self; 6] = [
        Self::Teal,
        Self::Blue,
        Self::Purple,
        Self::Rose,
        Self::Amber,
        Self::Slate,
    ];
}
impl std::fmt::Display for ThemeMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::System => "跟随系统",
            Self::Light => "浅色",
            Self::Dark => "深色",
        })
    }
}

/// User-provided names that must receive real DNS answers while Fake-IP is on.
pub const FAKE_IP_EXCLUSION_LIMIT: usize = 64;

/// One app-owned exclusion may be supplied by both the user and DNS overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FakeIpExclusion<'a> {
    pub domain: &'a str,
    pub custom: bool,
    pub dns_override: bool,
}

/// Parse the settings field. Commas and line breaks separate entries; empty
/// entries are ignored so the field can be formatted freely.
pub fn parse_fake_ip_exclusions(text: &str) -> Result<Vec<String>> {
    let mut values: Vec<String> = Vec::new();
    for part in text.split([',', '\n']) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        validate_fake_ip_exclusion(part)?;
        if !values.iter().any(|value| value.eq_ignore_ascii_case(part)) {
            values.push(part.to_owned());
        }
    }
    ensure!(
        values.len() <= FAKE_IP_EXCLUSION_LIMIT,
        "Fake-IP 排除项最多 {FAKE_IP_EXCLUSION_LIMIT} 个"
    );
    Ok(values)
}

fn validate_fake_ip_exclusion(value: &str) -> Result<()> {
    ensure!(value.chars().count() <= 253, "Fake-IP 排除项过长");
    ensure!(
        value
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '*')),
        "Fake-IP 排除项只能包含域名、通配符和 . - _ + *"
    );
    ensure!(
        !matches!(value, "*" | "+" | "+.") && !value.starts_with('.') && !value.ends_with('.'),
        "Fake-IP 排除项格式无效"
    );
    Ok(())
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub controller_port: u16,
    pub mixed_port: u16,
    pub direct_download_port: u16,
    pub secret: String,
    pub dark: bool,
    // None preserves the explicit theme of settings saved by older versions.
    pub theme_mode: Option<ThemeMode>,
    #[serde(skip_serializing_if = "appearance::Style::is_automatic")]
    pub appearance_style: appearance::Style,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub theme_pack_disabled: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub hide_seasonal_greeting: bool,
    pub language: LanguagePreference,
    pub accent_color: AccentColor,
    pub text_scale: u16,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hardware_acceleration: bool,
    pub tray_speed: bool,
    #[serde(default)]
    pub tray_speed_hide_icon: bool,
    #[serde(default)]
    pub log_level: LogLevel,
    pub update_prereleases: bool,
    pub update_check_interval_minutes: u32,
    pub dns_override: bool,
    pub dns_mode: DnsResolutionMode,
    pub dns_anti_pollution: bool,
    pub fake_ip: bool,
    pub fake_ip_exclude_cn: bool,
    pub fake_ip_exclude_private: bool,
    pub fake_ip_exclusions: Vec<String>,
    pub fake_ip_disabled_defaults: Vec<String>,
    #[serde(default)]
    pub geo_source: crate::geodata::GeoSource,
    pub geo_update_interval_minutes: u32,
    pub pac_update_interval_minutes: u32,
    pub webdav_backup_url: String,
    #[serde(default)]
    pub fake_ip_filter_preset: FakeIpFilterPreset,
    pub ipv6: bool,
    pub udp: bool,
    pub claude_protection: Option<std::sync::Arc<crate::claude_check::protection::Protection>>,
    pub delay_interval_minutes: u32,
    #[serde(default)]
    pub auto_switch_policy: AutoSwitchPolicy,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub group_auto_switch_policies: std::collections::BTreeMap<String, AutoSwitchPolicy>,
    pub subscription_update_interval_minutes: u32,
    #[serde(default)]
    pub subscription_group_conflict_policy: SubscriptionGroupConflictPolicy,
    pub active_profile: Option<String>,
    pub run_mode: String,
    pub proxy_mode: crate::model::ProxyMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_selection: Option<crate::model::ProxySelection>,
    pub node_sort: crate::proxy_order::NodeSort,
    pub proxy_groups_paginated: bool,
    pub profiles_paginated: bool,
    pub tui_node_sort: crate::proxy_order::NodeSort,
    pub rule_overrides: RuleOverrides,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub global_override_enabled: bool,
    pub rule_profiles:
        std::collections::BTreeMap<String, std::sync::Arc<crate::rule_manager::ProfileRules>>,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub profile_extensions: std::collections::BTreeMap<
        String,
        std::sync::Arc<profile_extensions::AppliedProfileExtension>,
    >,
    pub application_rules:
        std::collections::BTreeMap<String, std::sync::Arc<Vec<crate::application_rules::Rule>>>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub application_default_outbound:
        std::collections::BTreeMap<String, crate::application_rules::DefaultOutbound>,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub desktop_application_rules: std::collections::BTreeMap<
        String,
        std::sync::Arc<Vec<crate::desktop_application_rules::Rule>>,
    >,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub desktop_application_default_outbound:
        std::collections::BTreeMap<String, crate::desktop_application_rules::DefaultOutbound>,
    #[serde(default)]
    pub desktop_application_proxy_mode: crate::desktop_application_rules::ApplicationProxyMode,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub load_balance_groups:
        std::collections::BTreeMap<String, Vec<load_balance_groups::CrossSubLoadBalanceGroup>>,
    #[serde(default)]
    pub traffic_stats_enabled: bool,
    #[serde(default = "default_true")]
    pub traffic_stats_record_hosts: bool,
    #[serde(default = "default_true")]
    pub traffic_stats_record_apps: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub browser_site_rules: Vec<crate::rule_manager::BrowserSiteRule>,
    #[serde(
        default,
        skip_serializing_if = "crate::rule_manager::RoutingPipelineOrder::is_default"
    )]
    pub routing_pipeline_order: crate::rule_manager::RoutingPipelineOrder,
}

impl Default for Settings {
    fn default() -> Self {
        #[derive(Deserialize)]
        struct Defaults {
            controller_port: u16,
            mixed_port: u16,
            dark: bool,
        }
        let defaults: Defaults = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../resources/settings-defaults.json"
        )))
        .expect("bundled settings defaults must be valid JSON");
        Self {
            controller_port: defaults.controller_port,
            mixed_port: defaults.mixed_port,
            direct_download_port: 0,
            secret: uuid::Uuid::new_v4().to_string(),
            dark: defaults.dark,
            theme_mode: None,
            appearance_style: appearance::Style::Automatic,
            theme_pack_disabled: false,
            hide_seasonal_greeting: false,
            language: LanguagePreference::default(),
            accent_color: AccentColor::default(),
            text_scale: 100,
            hardware_acceleration: false,
            tray_speed: false,
            tray_speed_hide_icon: false,
            log_level: LogLevel::default(),
            update_prereleases: false,
            update_check_interval_minutes: 360,
            dns_override: true,
            dns_mode: DnsResolutionMode::SmartRealIp,
            dns_anti_pollution: true,
            fake_ip: false,
            fake_ip_exclude_cn: false,
            fake_ip_exclude_private: false,
            fake_ip_exclusions: Vec::new(),
            fake_ip_disabled_defaults: Vec::new(),
            geo_source: crate::geodata::GeoSource::default(),
            geo_update_interval_minutes: DEFAULT_GEO_UPDATE_INTERVAL_MINUTES,
            pac_update_interval_minutes: DEFAULT_PAC_UPDATE_INTERVAL_MINUTES,
            webdav_backup_url: DEFAULT_WEBDAV_BACKUP_URL.into(),
            fake_ip_filter_preset: FakeIpFilterPreset::default(),
            ipv6: true,
            udp: true,
            claude_protection: None,
            delay_interval_minutes: 5,
            auto_switch_policy: AutoSwitchPolicy::default(),
            group_auto_switch_policies: Default::default(),
            subscription_update_interval_minutes: 360,
            subscription_group_conflict_policy: SubscriptionGroupConflictPolicy::default(),
            active_profile: None,
            run_mode: "rule".into(),
            proxy_mode: crate::model::ProxyMode::Off,
            proxy_selection: None,
            node_sort: crate::proxy_order::NodeSort::default(),
            proxy_groups_paginated: false,
            profiles_paginated: false,
            tui_node_sort: crate::proxy_order::NodeSort::LatencyAscending,
            rule_overrides: RuleOverrides::default(),
            global_override_enabled: false,
            rule_profiles: Default::default(),
            profile_extensions: Default::default(),
            application_rules: Default::default(),
            application_default_outbound: Default::default(),
            desktop_application_rules: Default::default(),
            desktop_application_default_outbound: Default::default(),
            desktop_application_proxy_mode:
                crate::desktop_application_rules::ApplicationProxyMode::default(),
            load_balance_groups: Default::default(),
            traffic_stats_enabled: false,
            traffic_stats_record_hosts: true,
            traffic_stats_record_apps: true,
            browser_site_rules: Vec::new(),
            routing_pipeline_order: crate::rule_manager::RoutingPipelineOrder::default(),
        }
    }
}

impl Settings {
    pub fn presentation_change_only(&self, next: &Self) -> bool {
        let mut proposed = next.clone();
        proposed.dark = self.dark;
        proposed.theme_mode = self.theme_mode;
        proposed.appearance_style = self.appearance_style;
        proposed.theme_pack_disabled = self.theme_pack_disabled;
        proposed.hide_seasonal_greeting = self.hide_seasonal_greeting;
        proposed.language = self.language;
        proposed.accent_color = self.accent_color;
        proposed.text_scale = self.text_scale;
        proposed.hardware_acceleration = self.hardware_acceleration;
        proposed.tray_speed = self.tray_speed;
        proposed.tray_speed_hide_icon = self.tray_speed_hide_icon;
        proposed.node_sort = self.node_sort;
        proposed.proxy_groups_paginated = self.proxy_groups_paginated;
        proposed.profiles_paginated = self.profiles_paginated;
        proposed.tui_node_sort = self.tui_node_sort;
        proposed
            .profile_extensions
            .clone_from(&self.profile_extensions);
        proposed
            .load_balance_groups
            .clone_from(&self.load_balance_groups);
        *self == proposed
    }

    pub fn require_settings_change(&self, next: &Self) -> Result<()> {
        if self.claude_protection.is_some() && !self.presentation_change_only(next) {
            self.require_mutable()?;
        }
        Ok(())
    }

    pub fn require_mutable(&self) -> Result<()> {
        ensure!(
            self.claude_protection.is_none(),
            crate::protection::READ_ONLY_NOTICE
        );
        Ok(())
    }

    pub fn download_ports(&self) -> crate::network::DownloadPorts {
        crate::network::DownloadPorts {
            mixed: self.mixed_port,
            direct: if self.claude_protection.is_none() {
                self.direct_download_port
            } else {
                0
            },
        }
    }

    pub fn proxy_selection(&self) -> crate::model::ProxySelection {
        if let Some(selection) = self.proxy_selection {
            let normalized = selection.normalized();
            if normalized.legacy_mode() == self.proxy_mode {
                return normalized;
            }
        }
        crate::model::ProxySelection::from_legacy(self.proxy_mode)
    }

    pub fn set_proxy_selection(&mut self, selection: crate::model::ProxySelection) {
        let normalized = selection.normalized();
        self.proxy_mode = normalized.legacy_mode();
        self.proxy_selection = normalized.is_combined().then_some(normalized);
    }

    pub fn set_group_auto_switch_policy(
        &mut self,
        group: &str,
        policy: Option<AutoSwitchPolicy>,
    ) -> bool {
        if group.trim().is_empty() {
            return false;
        }
        match policy {
            Some(policy) => {
                self.group_auto_switch_policies
                    .insert(group.to_owned(), policy)
                    != Some(policy)
            }
            None => self.group_auto_switch_policies.remove(group).is_some(),
        }
    }

    pub fn set_dns_mode(&mut self, mode: DnsResolutionMode) {
        match mode {
            DnsResolutionMode::SmartRealIp => {
                self.dns_mode = DnsResolutionMode::SmartRealIp;
                self.fake_ip = false;
                self.dns_anti_pollution = true;
            }
            DnsResolutionMode::FakeIp => {
                self.dns_mode = DnsResolutionMode::FakeIp;
                self.fake_ip = true;
                self.dns_anti_pollution = false;
            }
        }
    }

    pub fn effective_dns_mode(&self) -> DnsResolutionMode {
        if self.fake_ip {
            DnsResolutionMode::FakeIp
        } else {
            DnsResolutionMode::SmartRealIp
        }
    }

    /// DNS overrides own the Fake-IP switch. Turning the override off also
    /// turns Fake-IP off so a later override cannot silently restore it.
    pub fn fake_ip_enabled(&self) -> bool {
        self.dns_override && self.fake_ip
    }

    pub fn dns_anti_pollution_enabled(&self) -> bool {
        self.dns_override && self.dns_anti_pollution
    }

    /// The UI and runtime use the same effective app-owned list. Subscription
    /// filters remain in the original profile and are merged separately.
    pub fn fake_ip_exclusion_entries(&self) -> Vec<FakeIpExclusion<'_>> {
        let mut entries: Vec<_> = self
            .fake_ip_exclusions
            .iter()
            .map(|domain| FakeIpExclusion {
                domain: domain.as_str(),
                custom: true,
                dns_override: false,
            })
            .collect();
        for domain in DEFAULT_FAKE_IP_EXCLUSIONS {
            if self
                .fake_ip_disabled_defaults
                .iter()
                .any(|value| value.eq_ignore_ascii_case(domain))
            {
                continue;
            }
            if let Some(entry) = entries
                .iter_mut()
                .find(|entry| entry.domain.eq_ignore_ascii_case(domain))
            {
                entry.dns_override = true;
            } else {
                entries.push(FakeIpExclusion {
                    domain,
                    custom: false,
                    dns_override: true,
                });
            }
        }
        entries
    }

    pub fn add_fake_ip_exclusions(&mut self, values: &[String]) -> Result<()> {
        ensure!(self.dns_override, "请先开启 DNS 覆盖");
        let entries = self.fake_ip_exclusion_entries();
        let mut merged = self.fake_ip_exclusions.clone();
        for value in values {
            validate_fake_ip_exclusion(value)?;
            if !entries
                .iter()
                .any(|entry| entry.domain.eq_ignore_ascii_case(value))
                && !merged.iter().any(|item| item.eq_ignore_ascii_case(value))
            {
                merged.push(value.clone());
            }
        }
        ensure!(
            merged.len() > self.fake_ip_exclusions.len(),
            "这些排除项已存在"
        );
        ensure!(
            merged.len() <= FAKE_IP_EXCLUSION_LIMIT,
            "Fake-IP 自定义排除项最多 {FAKE_IP_EXCLUSION_LIMIT} 个"
        );
        self.fake_ip_exclusions = merged;
        Ok(())
    }

    pub fn remove_fake_ip_exclusion(&mut self, domain: &str) -> Result<()> {
        ensure!(self.dns_override, "请先开启 DNS 覆盖");
        ensure!(
            self.fake_ip_exclusion_entries()
                .iter()
                .any(|entry| entry.domain.eq_ignore_ascii_case(domain)),
            "未找到排除项，请刷新后重试"
        );
        self.fake_ip_exclusions
            .retain(|value| !value.eq_ignore_ascii_case(domain));
        if let Some(default) = DEFAULT_FAKE_IP_EXCLUSIONS
            .iter()
            .find(|value| value.eq_ignore_ascii_case(domain))
            && !self
                .fake_ip_disabled_defaults
                .iter()
                .any(|value| value.eq_ignore_ascii_case(domain))
        {
            self.fake_ip_disabled_defaults.push((*default).to_owned());
        }
        Ok(())
    }

    pub fn restore_fake_ip_defaults(&mut self) -> Result<()> {
        ensure!(self.dns_override, "请先开启 DNS 覆盖");
        self.fake_ip_disabled_defaults.clear();
        Ok(())
    }

    /// Serialize every readable setting including fields omitted from disk when default.
    pub fn to_readable_value(&self) -> serde_json::Result<serde_json::Value> {
        let mut value = serde_json::to_value(self)?;
        let object = value.as_object_mut().expect("settings object");
        object.remove("controller_port");
        object
            .entry("hardware_acceleration")
            .or_insert(serde_json::Value::Bool(self.hardware_acceleration));
        Ok(value)
    }

    /// Normalize dependent preferences loaded from older settings files.
    pub fn normalize(&mut self) {
        let selection = self.proxy_selection();
        self.set_proxy_selection(selection);
        if !self.dns_override {
            self.fake_ip = false;
            self.dns_anti_pollution = false;
        }
        self.dns_mode = self.effective_dns_mode();
        for values in [
            &mut self.fake_ip_exclusions,
            &mut self.fake_ip_disabled_defaults,
        ] {
            let mut seen = Vec::new();
            values.retain(|value| {
                let value = value.trim();
                if value.is_empty() {
                    return false;
                }
                let key = value.to_lowercase();
                if seen.contains(&key) {
                    return false;
                }
                seen.push(key);
                true
            });
            for value in values {
                *value = value.trim().to_owned();
            }
        }
        for value in &mut self.fake_ip_disabled_defaults {
            if let Some(default) = DEFAULT_FAKE_IP_EXCLUSIONS
                .iter()
                .find(|default| default.eq_ignore_ascii_case(value))
            {
                *value = (*default).to_owned();
            }
        }
        for groups in self.load_balance_groups.values_mut() {
            for group in groups.iter_mut() {
                let normalized = std::mem::take(group).normalized();
                *group = normalized;
            }
        }
        self.group_auto_switch_policies
            .retain(|name, _| !name.trim().is_empty());
        self.webdav_backup_url = self.webdav_backup_url.trim().to_owned();
    }

    pub fn validate(&self) -> Result<()> {
        if self.fake_ip_exclusions.len() > FAKE_IP_EXCLUSION_LIMIT {
            bail!("Fake-IP 排除项最多 {FAKE_IP_EXCLUSION_LIMIT} 个");
        }
        for value in &self.fake_ip_exclusions {
            validate_fake_ip_exclusion(value)?;
        }
        ensure!(
            self.fake_ip_disabled_defaults.len() <= DEFAULT_FAKE_IP_EXCLUSIONS.len()
                && self.fake_ip_disabled_defaults.iter().all(|value| {
                    DEFAULT_FAKE_IP_EXCLUSIONS
                        .iter()
                        .any(|default| default.eq_ignore_ascii_case(value))
                }),
            "只能移除 DNS 覆盖内置的 Fake-IP 排除项"
        );
        if !(80..=150).contains(&self.text_scale) {
            bail!("字号比例应为 80–150%");
        }
        if !matches!(self.run_mode.as_str(), "rule" | "global" | "direct") {
            bail!("运行模式无效");
        }
        if self.delay_interval_minutes > 1440 {
            bail!("定时测速间隔应为 0–1440 分钟，0 表示关闭");
        }
        ensure!(
            self.update_check_interval_minutes <= 10080,
            "更新检查间隔应为 0–10080 分钟，0 表示关闭"
        );
        ensure!(
            self.subscription_update_interval_minutes <= 10080,
            "订阅更新间隔应为 0–10080 分钟，0 表示关闭"
        );
        ensure!(
            self.geo_update_interval_minutes <= MAX_GEO_UPDATE_INTERVAL_MINUTES,
            "Geo 自动更新间隔应为 0–43200 分钟，0 表示关闭"
        );
        ensure!(
            self.pac_update_interval_minutes <= MAX_PAC_UPDATE_INTERVAL_MINUTES,
            "PAC 自动更新间隔应为 0–43200 分钟，0 表示关闭"
        );
        if !self.webdav_backup_url.is_empty() {
            ensure!(
                self.webdav_backup_url.len() <= 512,
                "WebDAV 备份地址不能超过 512 个字符"
            );
            let url = reqwest::Url::parse(&self.webdav_backup_url)
                .context("WebDAV 备份地址需要有效的 HTTPS URL")?;
            ensure!(
                url.scheme() == "https" && url.host_str().is_some(),
                "WebDAV 备份地址需要有效的 HTTPS URL"
            );
            ensure!(
                url.username().is_empty() && url.password().is_none(),
                "WebDAV 备份地址不能包含用户名或密码"
            );
        }
        if self.controller_port == 0
            || self.mixed_port == 0
            || self.controller_port == self.mixed_port
        {
            bail!("控制端口与代理端口必须非零且不能相同");
        }
        if self.secret.is_empty() {
            bail!("控制接口密钥不能为空");
        }
        crate::rule_manager::validate_browser_site_rule_list(&self.browser_site_rules)?;
        for (id, rules) in &self.rule_profiles {
            uuid::Uuid::parse_str(id).context("规则所属的订阅 ID 无效")?;
            rules.validate()?;
        }
        for (id, rules) in &self.application_rules {
            if id != crate::desktop_application_rules::GLOBAL_PROFILE_ID {
                uuid::Uuid::parse_str(id).context("应用规则所属的订阅 ID 无效")?;
            }
            crate::application_rules::validate(rules)?;
        }
        for (id, default_outbound) in &self.application_default_outbound {
            if id != crate::desktop_application_rules::GLOBAL_PROFILE_ID {
                uuid::Uuid::parse_str(id).context("默认应用出口所属的订阅 ID 无效")?;
            }
            crate::application_rules::validate_default_outbound(default_outbound)?;
        }
        for (id, rules) in &self.desktop_application_rules {
            if id != crate::desktop_application_rules::GLOBAL_PROFILE_ID {
                uuid::Uuid::parse_str(id).context("应用规则所属的订阅 ID 无效")?;
            }
            crate::desktop_application_rules::validate(rules)?;
        }
        for (id, default_outbound) in &self.desktop_application_default_outbound {
            if id != crate::desktop_application_rules::GLOBAL_PROFILE_ID {
                uuid::Uuid::parse_str(id).context("默认应用出口所属的订阅 ID 无效")?;
            }
            crate::desktop_application_rules::validate_default_outbound(default_outbound)?;
        }
        for (id, groups) in &self.load_balance_groups {
            uuid::Uuid::parse_str(id).context("负载均衡组所属的订阅 ID 无效")?;
            load_balance_groups::validate_profile_groups(groups)?;
        }
        ensure!(
            self.group_auto_switch_policies.len() <= GROUP_AUTO_SWITCH_POLICY_LIMIT,
            "策略组自动切换覆写最多 {GROUP_AUTO_SWITCH_POLICY_LIMIT} 项"
        );
        for name in self.group_auto_switch_policies.keys() {
            ensure!(
                !name.trim().is_empty() && name.len() <= GROUP_AUTO_SWITCH_NAME_MAX_BYTES,
                "策略组自动切换覆写名称无效"
            );
        }
        if let Some(protection) = &self.claude_protection {
            protection.validate()?;
            if self.active_profile.as_deref() != Some(&protection.profile_id) {
                bail!("Claude 保护的订阅与当前订阅不一致");
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Store {
    pub root: PathBuf,
}

impl Store {
    pub fn default_root() -> Result<PathBuf> {
        if let Some(path) =
            std::env::var_os("PEKO_DATA_DIR").or_else(|| std::env::var_os("CLASH_OF_RUST_DATA_DIR"))
        {
            return Ok(PathBuf::from(path));
        }
        Self::peko_root()
    }

    fn peko_root() -> Result<PathBuf> {
        Ok(ProjectDirs::from("org", "peko", "Peko")
            .context("无法确定应用数据目录")?
            .data_local_dir()
            .to_owned())
    }

    fn legacy_root() -> Option<PathBuf> {
        ProjectDirs::from("org", "clash-of-rust", "ClashOfRust")
            .map(|dirs| dirs.data_local_dir().to_owned())
    }

    pub fn discover() -> Result<Self> {
        let root = Self::default_root()?;
        if std::env::var_os("PEKO_DATA_DIR").is_none()
            && std::env::var_os("CLASH_OF_RUST_DATA_DIR").is_none()
            && let Some(legacy) = Self::legacy_root()
        {
            migrate_legacy_data(&legacy, &root)?;
        }
        Self::at(root)
    }
    pub fn at(root: PathBuf) -> Result<Self> {
        for name in ["profiles", "runtime"] {
            let directory = root.join(name);
            std::fs::create_dir_all(&directory)
                .with_context(|| format!("无法创建数据目录：{}", directory.display()))?;
        }
        Ok(Self { root })
    }
    pub fn load_settings(&self) -> Result<Settings> {
        match self.read_settings() {
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                let settings = Settings::default();
                self.save_settings(&settings)?;
                Ok(settings)
            }
            result => result,
        }
    }
    pub fn read_settings(&self) -> Result<Settings> {
        let path = self.root.join("settings.json");
        let bytes = std::fs::read(&path)
            .with_context(|| format!("无法读取设置文件：{}", path.display()))?;
        let raw: serde_json::Value = serde_json::from_slice(&bytes)
            .with_context(|| format!("设置文件格式错误：{}", path.display()))?;
        let legacy_fake_ip_without_anti_pollution = raw.as_object().is_some_and(|obj| {
            !obj.contains_key("dns_mode")
                && obj.get("fake_ip").and_then(serde_json::Value::as_bool) == Some(true)
                && !obj.contains_key("dns_anti_pollution")
        });
        let mut settings: Settings = serde_json::from_value(raw)
            .with_context(|| format!("设置文件格式错误：{}", path.display()))?;
        if legacy_fake_ip_without_anti_pollution {
            settings.dns_anti_pollution = false;
        }
        settings.normalize();
        settings.validate()?;
        Ok(settings)
    }
    pub fn instance_lock(&self) -> Result<std::fs::File> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.root.join("instance.lock"))?;
        file.try_lock()
            .context("已有客户端使用这个数据目录，请关闭另一个实例")?;
        Ok(file)
    }
    pub fn protection_transition_lock(&self) -> Result<std::fs::File> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.root.join("protection-transition.lock"))?;
        file.try_lock()
            .context("Claude 保护或登录自启动正在切换，请稍后重试")?;
        Ok(file)
    }
    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        let mut settings = settings.clone();
        settings.normalize();
        settings.validate()?;
        atomic_write(
            &self.root.join("settings.json"),
            &serde_json::to_vec_pretty(&settings)?,
        )
    }
    pub fn traffic_profile_labels_path(&self) -> PathBuf {
        self.root.join("traffic-profile-labels.json")
    }
    pub fn load_traffic_profile_labels(&self) -> std::collections::BTreeMap<String, String> {
        let Ok(bytes) = std::fs::read(self.traffic_profile_labels_path()) else {
            return Default::default();
        };
        serde_json::from_slice(&bytes).unwrap_or_default()
    }
    pub fn sync_traffic_profile_labels(
        &self,
        profiles: &[Profile],
    ) -> Result<std::collections::BTreeMap<String, String>> {
        let mut labels = self.load_traffic_profile_labels();
        let mut changed = false;
        for profile in profiles.iter().filter(|profile| !profile.is_default()) {
            let name = profile.name.trim();
            if !profile.id.is_empty()
                && !name.is_empty()
                && labels.get(&profile.id).map(String::as_str) != Some(name)
            {
                labels.insert(profile.id.clone(), name.to_owned());
                changed = true;
            }
        }
        if changed {
            atomic_write(
                &self.traffic_profile_labels_path(),
                &serde_json::to_vec_pretty(&labels)?,
            )?;
        }
        Ok(labels)
    }
    pub fn profiles(&self) -> Result<Vec<Profile>> {
        self.read_profiles(false)
    }
    pub fn migrate_profiles(&self) -> Result<Vec<Profile>> {
        self.read_profiles(true)
    }
    fn read_profiles(&self, persist_migration: bool) -> Result<Vec<Profile>> {
        let path = self.root.join("profiles.json");
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(error) => {
                return Err(error).with_context(|| format!("无法读取订阅索引：{}", path.display()));
            }
        };
        let records: Vec<serde_json::Value> = serde_json::from_slice(&bytes)
            .with_context(|| format!("订阅索引格式错误：{}", path.display()))?;
        let migrate = records.iter().any(|record| record.get("builtin").is_none());
        let profiles: Vec<Profile> = records
            .into_iter()
            .map(|record| -> Result<Profile> {
                let legacy = record.get("builtin").is_none();
                let mut profile: Profile = serde_json::from_value(record)?;
                if legacy
                    && profile.name == profile::DEFAULT_NAME
                    && profile.source.is_empty()
                    && self
                        .profile_path(&profile.id)
                        .ok()
                        .and_then(|path| std::fs::read(path).ok())
                        .is_some_and(|raw| {
                            raw == include_bytes!("../../../../resources/default.yaml")
                        })
                {
                    profile.builtin = true;
                    profile.source = "default.yaml".into();
                }
                Ok(profile)
            })
            .collect::<Result<_>>()
            .with_context(|| format!("订阅索引格式错误：{}", path.display()))?;
        if persist_migration && migrate {
            self.save_profiles(&profiles)?;
        }
        Ok(profiles)
    }
    pub fn save_profiles(&self, profiles: &[Profile]) -> Result<()> {
        atomic_write(
            &self.root.join("profiles.json"),
            &encode_profiles(profiles)?,
        )
    }
    pub fn profile_path(&self, id: &str) -> Result<PathBuf> {
        uuid::Uuid::parse_str(id).context("配置 ID 无效")?;
        Ok(self.root.join("profiles").join(format!("{id}.yaml")))
    }
    pub fn runtime(&self) -> PathBuf {
        self.root.join("runtime")
    }
}

pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("无效文件路径")?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("无法创建文件目录：{}", parent.display()))?;
    let mut file = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("无法创建保存临时文件：{}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)
        .with_context(|| format!("写入文件失败：{}", path.display()))?;
    file.as_file()
        .sync_all()
        .with_context(|| format!("同步文件失败：{}", path.display()))?;
    persist_file(file, path)
}

/// Keep atomic replacement and the original file on failure. Windows scanners
/// and readers can briefly deny rename/delete access to the destination.
pub fn persist_file(file: tempfile::NamedTempFile, path: &Path) -> Result<()> {
    // Close our writer before rename, retaining ownership of the temporary path.
    // std::fs::rename uses POSIX replace semantics on Windows when readers grant
    // FILE_SHARE_DELETE, whereas tempfile::persist uses MoveFileExW.
    let temporary = file.into_temp_path();
    retry_file_operation(|| std::fs::rename(&temporary, path))
        .map(|()| {
            let _ = temporary.keep();
        })
        .with_context(|| format!("保存文件失败：{}", path.display()))
}

/// Transaction recovery must tolerate the same short-lived Windows locks as
/// atomic replacement. Never delete the original file as a rename workaround.
pub(crate) fn remove_file(path: &Path) -> std::io::Result<()> {
    retry_file_operation(|| std::fs::remove_file(path))
}

fn retry_file_operation<T>(
    mut operation: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    #[cfg(windows)]
    for attempt in 0..8 {
        match operation() {
            Err(error) if matches!(error.raw_os_error(), Some(5 | 32 | 33)) => {
                std::thread::sleep(std::time::Duration::from_millis(25 * (attempt + 1)));
            }
            result => return result,
        }
    }
    operation()
}

pub const PROFILE_LIMIT: usize = 10 * 1024 * 1024;
pub const RUNTIME_LIMIT: usize = 64 * 1024 * 1024;

/// Bounds allocation even if a file grows after its metadata was checked.
pub fn read_profile(path: &Path) -> Result<String> {
    read_config_text(path, PROFILE_LIMIT)
}

pub fn read_runtime_config(path: &Path) -> Result<String> {
    read_config_text(path, RUNTIME_LIMIT)
}

fn read_config_text(path: &Path, limit: usize) -> Result<String> {
    use std::io::Read;
    let size_error = || {
        if limit >= 1024 * 1024 {
            anyhow::anyhow!("配置超过 {} MiB 限制", limit / 1024 / 1024)
        } else {
            anyhow::anyhow!("配置超过 {} KiB 限制", limit / 1024)
        }
    };
    let file = std::fs::File::open(path)
        .with_context(|| format!("配置文件无法读取：{}", path.display()))?;
    if file.metadata()?.len() > limit as u64 {
        return Err(size_error());
    }
    let mut raw = String::new();
    file.take(limit as u64 + 1).read_to_string(&mut raw)?;
    if raw.len() > limit {
        return Err(size_error());
    }
    Ok(raw)
}

pub fn parse_profile(raw: &str) -> Result<Mapping> {
    parse_profile_yaml(raw, false)
}

pub(crate) fn parse_profile_yaml(raw: &str, managed: bool) -> Result<Mapping> {
    if raw.len() > PROFILE_LIMIT {
        bail!("配置超过 10 MiB 限制");
    }
    let value = if managed {
        rule_sets::parse_managed_yaml(raw)?
    } else {
        yaml_serde::from_str(raw).context("YAML 配置格式错误")?
    };
    let Value::Mapping(map) = value else {
        bail!("订阅必须是 mihomo YAML 配置，而非节点链接或 Base64 文本");
    };
    if !map.contains_key(Value::from("proxies"))
        && !map.contains_key(Value::from("proxy-providers"))
    {
        bail!("配置中没有 proxies 或 proxy-providers");
    }
    Ok(map)
}

pub fn runtime_config(raw: &str, settings: &Settings) -> Result<String> {
    runtime_config_with_rules(raw, settings, None, false)
}

pub fn runtime_config_with_rules(
    raw: &str,
    settings: &Settings,
    rules: Option<&crate::rule_manager::ProfileRules>,
    builtin: bool,
) -> Result<String> {
    runtime_config_with_override(raw, settings, rules, builtin, None)
}

pub fn runtime_config_with_override(
    raw: &str,
    settings: &Settings,
    rules: Option<&crate::rule_manager::ProfileRules>,
    builtin: bool,
    global_override: Option<&overrides::GlobalOverride>,
) -> Result<String> {
    runtime_config_with_rule_sets(raw, settings, rules, builtin, global_override, None)
}

#[derive(Clone, Copy, Debug)]
pub struct LoadBalanceView<'a> {
    pub groups: &'a [load_balance_groups::CrossSubLoadBalanceGroup],
    pub snapshots: &'a std::collections::BTreeMap<String, load_balance_groups::SourceSnapshot>,
    pub inline_providers: bool,
    pub require_non_empty: bool,
    pub conflict_policy: SubscriptionGroupConflictPolicy,
}

pub fn runtime_config_with_rule_sets(
    raw: &str,
    settings: &Settings,
    rules: Option<&crate::rule_manager::ProfileRules>,
    builtin: bool,
    global_override: Option<&overrides::GlobalOverride>,
    sets: Option<rule_sets::RuleSetView<'_>>,
) -> Result<String> {
    runtime_config_with_extensions(
        raw,
        settings,
        rules,
        builtin,
        global_override,
        sets,
        None,
        None,
    )
}

/// Detect proxy group names in an updated subscription YAML that conflict with
/// locally configured cross-subscription load-balance groups or standard
/// profile extension groups for `profile_id`.
pub fn detect_subscription_group_conflicts(
    raw: &str,
    settings: &Settings,
    profile_id: &str,
) -> Result<Vec<String>> {
    let lb_groups = settings
        .load_balance_groups
        .get(profile_id)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let std_groups = settings
        .profile_extensions
        .get(profile_id)
        .filter(|ext| {
            !ext.draft.requires_snapshot()
                && ext.draft.mode != profile_extensions::ExtensionMode::Script
        })
        .map(|ext| ext.draft.standard.groups.as_slice())
        .unwrap_or(&[]);
    if lb_groups.is_empty() && std_groups.is_empty() {
        return Ok(Vec::new());
    }
    let map = parse_profile(raw)?;
    let target_groups: std::collections::BTreeSet<&str> = map
        .get("proxy-groups")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("name").and_then(Value::as_str))
        .collect();
    let target_proxies: std::collections::BTreeSet<&str> = map
        .get("proxies")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("name").and_then(Value::as_str))
        .collect();
    let mut conflicts = std::collections::BTreeSet::new();
    for group in lb_groups {
        if target_groups.contains(group.name.as_str())
            || target_proxies.contains(group.name.as_str())
        {
            conflicts.insert(group.name.clone());
        }
    }
    for edit in std_groups {
        if target_groups.contains(edit.name.as_str()) {
            conflicts.insert(edit.name.clone());
        }
    }
    Ok(conflicts.into_iter().collect())
}

#[allow(clippy::too_many_arguments)]
pub fn runtime_config_with_extensions(
    raw: &str,
    settings: &Settings,
    rules: Option<&crate::rule_manager::ProfileRules>,
    builtin: bool,
    global_override: Option<&overrides::GlobalOverride>,
    sets: Option<rule_sets::RuleSetView<'_>>,
    load_balance: Option<LoadBalanceView<'_>>,
    profile_id: Option<&str>,
) -> Result<String> {
    runtime_config_with_secondary(
        raw,
        settings,
        rules,
        builtin,
        global_override,
        sets,
        load_balance,
        profile_id,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn runtime_config_with_secondary(
    raw: &str,
    settings: &Settings,
    rules: Option<&crate::rule_manager::ProfileRules>,
    builtin: bool,
    global_override: Option<&overrides::GlobalOverride>,
    sets: Option<rule_sets::RuleSetView<'_>>,
    load_balance: Option<LoadBalanceView<'_>>,
    profile_id: Option<&str>,
    secondary_profiles: &[multi_subscription::SecondaryProfile<'_>],
) -> Result<String> {
    let managed = sets.as_ref().is_some_and(|view| !view.bindings.is_empty());
    let map = runtime_config_mapping_with_secondary(
        raw,
        settings,
        rules,
        builtin,
        global_override,
        sets,
        load_balance,
        profile_id,
        secondary_profiles,
    )?;
    if managed {
        rule_sets::serialize_managed_yaml(&map)
    } else {
        Ok(yaml_serde::to_string(&map)?)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn runtime_config_mapping_with_extensions(
    raw: &str,
    settings: &Settings,
    rules: Option<&crate::rule_manager::ProfileRules>,
    builtin: bool,
    global_override: Option<&overrides::GlobalOverride>,
    sets: Option<rule_sets::RuleSetView<'_>>,
    load_balance: Option<LoadBalanceView<'_>>,
    profile_id: Option<&str>,
) -> Result<Mapping> {
    runtime_config_mapping_with_secondary(
        raw,
        settings,
        rules,
        builtin,
        global_override,
        sets,
        load_balance,
        profile_id,
        &[],
    )
}

#[derive(Debug, Clone)]
pub struct CompiledRuntimeConfig {
    pub mapping: Mapping,
    pub pinned_len: usize,
    pub global_site_len: usize,
}

#[allow(clippy::too_many_arguments)]
pub fn runtime_config_mapping_with_secondary(
    raw: &str,
    settings: &Settings,
    rules: Option<&crate::rule_manager::ProfileRules>,
    builtin: bool,
    global_override: Option<&overrides::GlobalOverride>,
    sets: Option<rule_sets::RuleSetView<'_>>,
    load_balance: Option<LoadBalanceView<'_>>,
    profile_id: Option<&str>,
    secondary_profiles: &[multi_subscription::SecondaryProfile<'_>],
) -> Result<Mapping> {
    Ok(runtime_config_with_secondary_segments(
        raw,
        settings,
        rules,
        builtin,
        global_override,
        sets,
        load_balance,
        profile_id,
        secondary_profiles,
    )?
    .mapping)
}

#[allow(clippy::too_many_arguments)]
pub fn runtime_config_with_secondary_segments(
    raw: &str,
    settings: &Settings,
    rules: Option<&crate::rule_manager::ProfileRules>,
    builtin: bool,
    global_override: Option<&overrides::GlobalOverride>,
    sets: Option<rule_sets::RuleSetView<'_>>,
    load_balance: Option<LoadBalanceView<'_>>,
    profile_id: Option<&str>,
    secondary_profiles: &[multi_subscription::SecondaryProfile<'_>],
) -> Result<CompiledRuntimeConfig> {
    settings.validate()?;
    let sets = sets.filter(|view| !view.bindings.is_empty());
    let mut map = parse_profile_yaml(raw, sets.is_some())?;
    if let Some(rules) = rules {
        crate::rule_manager::apply_for(&mut map, rules, builtin, settings.geo_source)?;
    } else if !builtin {
        apply_rules_for(&mut map, &settings.rule_overrides, settings.geo_source)?;
    }
    let override_prepend_len = if !builtin && let Some(global_override) = global_override {
        global_override.apply_base_with_counts(&mut map)?
    } else {
        0
    };
    if let Some(lb) = load_balance.filter(|view| !view.groups.is_empty()) {
        load_balance_groups::inject_load_balance_groups_with_policy(
            &mut map,
            lb.groups,
            lb.snapshots,
            lb.inline_providers,
            lb.require_non_empty,
            lb.conflict_policy,
        )?;
    }
    if let Some(sets) = sets {
        // Keep GlobalOverride.prepend-rules intact at the top even if it contains MATCH
        // or the subscription omits MATCH: inject rule-sets only into the tail.
        if override_prepend_len > 0 {
            let mut prepended = match map.remove(Value::from("rules")) {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Sequence(mut seq)) => {
                    let count = override_prepend_len.min(seq.len());
                    let rest = seq.split_off(count);
                    if !rest.is_empty() {
                        map.insert(Value::from("rules"), Value::Sequence(rest));
                    }
                    seq
                }
                _ => bail!("订阅 rules 必须是规则列表"),
            };
            rule_sets::inject_rule_sets(&mut map, sets)?;
            let remaining = match map.remove(Value::from("rules")) {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Sequence(seq)) => seq,
                _ => bail!("订阅 rules 必须是规则列表"),
            };
            prepended.extend(remaining);
            if !prepended.is_empty() {
                map.insert(Value::from("rules"), Value::Sequence(prepended));
            }
        } else {
            rule_sets::inject_rule_sets(&mut map, sets)?;
        }
    }
    let site_counts = if !settings.browser_site_rules.is_empty() {
        crate::rule_manager::apply_browser_site_rules_segmented(
            &mut map,
            &settings.browser_site_rules,
            profile_id,
            secondary_profiles,
        )?
    } else {
        crate::rule_manager::AppliedSiteRuleCounts::default()
    };
    let pinned_len = site_counts.pinned;
    let global_site_len = site_counts.global + override_prepend_len;
    // Preserve the rule admission default used before Meow 0.30.0-f3.
    let strict = map.entry(Value::from("strict")).or_insert(Value::Null);
    if strict.is_null() {
        *strict = Value::Bool(false);
    }
    ingress::subscription(&mut map);
    if let Some(groups) = map.get_mut("proxy-groups").and_then(Value::as_sequence_mut) {
        for group in groups.iter_mut().filter_map(Value::as_mapping_mut) {
            if group.get("include-all").and_then(Value::as_bool) == Some(true) {
                group.insert(Value::from("include-all-proxies"), Value::from(true));
            }
        }
    }
    for key in ["port", "socks-port", "redir-port", "tproxy-port"] {
        map.insert(Value::from(key), Value::from(0));
    }
    map.insert(Value::from("mixed-port"), Value::from(settings.mixed_port));
    map.insert(
        Value::from("external-controller"),
        Value::from(format!("127.0.0.1:{}", settings.controller_port)),
    );
    map.insert(Value::from("secret"), Value::from(settings.secret.clone()));
    if settings.direct_download_port != 0 && settings.claude_protection.is_none() {
        if [settings.controller_port, settings.mixed_port].contains(&settings.direct_download_port)
        {
            bail!("直连下载端口不能与控制或代理端口相同");
        }
        map.insert(
            Value::from("listeners"),
            yaml_serde::to_value([serde_json::json!({
                "name": "peko-download-direct",
                "type": "mixed",
                "listen": "127.0.0.1",
                "port": settings.direct_download_port,
                "proxy": "DIRECT",
                "udp": false,
            })])?,
        );
    }
    map.insert(Value::from("allow-lan"), Value::from(false));
    map.insert(Value::from("bind-address"), Value::from("127.0.0.1"));
    map.insert(Value::from("mode"), Value::from(settings.run_mode.clone()));
    if !map.contains_key(Value::from("tcp-idle-timeout")) {
        map.insert(Value::from("tcp-idle-timeout"), Value::from(600u64));
    }
    map.insert(
        Value::from("log-level"),
        Value::from(settings.log_level.as_str()),
    );
    let process_mode = if (settings.traffic_stats_enabled && settings.traffic_stats_record_apps)
        || rules_require_process_lookup(&map)
    {
        "strict"
    } else {
        "off"
    };
    map.insert(Value::from("find-process-mode"), Value::from(process_mode));
    if let Some(notes) = map.get_mut("connection-notes")
        && notes.as_bool() == Some(true)
    {
        *notes = Value::Bool(false);
    }
    let disabled_history = yaml_serde::from_str::<Value>("enable: false")?;
    map.insert("logbook".into(), disabled_history.clone());
    if settings.traffic_stats_enabled {
        let mut ledger = Mapping::new();
        ledger.insert(Value::from("enable"), Value::from(true));
        ledger.insert(
            Value::from("hosts"),
            Value::from(settings.traffic_stats_record_hosts),
        );
        ledger.insert(
            Value::from("apps"),
            Value::from(settings.traffic_stats_record_apps),
        );
        let tz_offset = chrono::Local::now().offset().local_minus_utc();
        ledger.insert(Value::from("tz-offset"), Value::from(tz_offset));
        if !builtin
            && let Some(source) = profile_id
                .or(settings.active_profile.as_deref())
                .filter(|id| !id.is_empty())
        {
            ledger.insert(Value::from("default-source"), Value::from(source));
        }
        map.insert("traffic-ledger".into(), Value::Mapping(ledger));
    } else {
        map.insert("traffic-ledger".into(), disabled_history);
    }
    map.insert(Value::from("tcp-concurrent"), Value::from(true));
    map.insert(Value::from("unified-delay"), Value::from(true));
    map.insert(Value::from("keep-alive-interval"), Value::from(30));
    map.insert(Value::from("ipv6"), Value::from(settings.ipv6));
    map.insert(
        Value::from("geodata-loader"),
        Value::from("memconservative"),
    );
    // Geo downloads are explicitly managed by the application. Even the core's
    // missing-file fallback must not attempt Internet downloads during startup.
    map.insert(Value::from("geo-auto-update"), Value::from(false));
    map.insert(Value::from("geox-url"), yaml_serde::from_str("geoip: http://127.0.0.1:1/offline\ngeosite: http://127.0.0.1:1/offline\nmmdb: http://127.0.0.1:1/offline\nasn: http://127.0.0.1:1/offline\n")?);
    let tun = map.entry(Value::from("tun")).or_insert(Value::Null);
    if !tun.is_mapping() {
        *tun = Value::Mapping(Mapping::new());
    }
    let tun = tun.as_mapping_mut().expect("TUN mapping was initialized");
    tun.insert(Value::from("enable"), Value::from(false));
    if builtin || !global_override.is_some_and(overrides::GlobalOverride::has_tun_stack) {
        tun.insert(Value::from("stack"), Value::from("lwip"));
    }
    if builtin || !global_override.is_some_and(overrides::GlobalOverride::has_tun_auto_route) {
        tun.insert(Value::from("auto-route"), Value::from(true));
    }
    tun.remove("auto-detect-interface");
    let dns_hijack = tun
        .entry(Value::from("dns-hijack"))
        .or_insert(yaml_serde::to_value(["any:53"])?);
    if let Value::Sequence(entries) = dns_hijack {
        for entry in entries {
            if let Some(address) = entry
                .as_str()
                .and_then(|value| value.parse::<IpAddr>().ok())
                && !address.is_unspecified()
            {
                *entry = Value::from(SocketAddr::new(address, 53).to_string());
            }
        }
    }
    apply_sniffer(&mut map)?;
    if !builtin && let Some(global_override) = global_override {
        global_override.apply_sniffer(&mut map)?;
    }
    let managed_dns = dns::apply(&mut map, settings)?;
    if !builtin && settings.dns_anti_pollution_enabled() && settings.claude_protection.is_none() {
        dns::apply_anti_pollution(&mut map)?;
    }
    if !builtin && let Some(global_override) = global_override {
        global_override.apply_dns(&mut map)?;
    }
    crate::claude_check::protection::apply(&mut map, settings)?;
    if !builtin {
        apply_auto_switch_policy(&mut map, settings);
    }
    if managed_dns || settings.claude_protection.is_some() {
        // Run after protection as well: its macOS DNS overlay must not erase
        // compatibility exceptions or reinterpret a subscription whitelist.
        let mut exclusions: Vec<&str> = settings
            .fake_ip_exclusion_entries()
            .into_iter()
            .filter(|entry| settings.dns_override || entry.dns_override)
            .map(|entry| entry.domain)
            .collect();
        if settings.dns_override && settings.claude_protection.is_none() {
            if settings.fake_ip_exclude_cn {
                exclusions.push("geosite:cn");
            }
            if settings.fake_ip_exclude_private {
                exclusions.push("geosite:private");
            }
        }
        if cfg!(target_os = "macos")
            && settings
                .claude_protection
                .as_ref()
                .is_some_and(|protection| !protection.system_dns.is_empty())
        {
            exclusions.push("+.bash.ws");
        }
        let split_exclusions: Vec<_> = settings
            .claude_protection
            .iter()
            .flat_map(|protection| &protection.split_dns)
            .filter(|resolver| {
                !crate::claude_check::protection::protected_dns_host(&resolver.domain)
            })
            .map(|resolver| format!("+.{}", resolver.domain))
            .collect();
        exclusions.extend(split_exclusions.iter().map(String::as_str));
        dns::fake_ip_exceptions(&mut map, &exclusions)?;
    }
    dns::compile_meow_nameservers(&mut map, settings.claude_protection.as_deref())?;
    if settings.fake_ip_enabled() {
        dns::apply_fake_ip_preset(&mut map, settings.fake_ip_filter_preset)?;
    }
    dns::compile_meow_fake_ip_filters(&mut map)?;
    apply_udp(
        &mut map,
        settings.udp || settings.claude_protection.is_some(),
    )?;
    Ok(CompiledRuntimeConfig {
        mapping: map,
        pinned_len,
        global_site_len,
    })
}

fn is_process_rule_kind(kind: &str) -> bool {
    matches!(
        kind.trim().to_ascii_uppercase().as_str(),
        "PROCESS-NAME"
            | "PROCESS-NAME-REGEX"
            | "PROCESS-NAME-WILDCARD"
            | "PROCESS-PATH"
            | "PROCESS-PATH-REGEX"
            | "PROCESS-PATH-WILDCARD"
    )
}

fn matching_paren_end(text: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut escaped = false;
    for (idx, ch) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

fn rule_expr_uses_process(expr: &str) -> bool {
    let trimmed = expr.trim();
    let Some((kind, rest)) = trimmed.split_once(',') else {
        return false;
    };
    if is_process_rule_kind(kind) {
        return true;
    }
    let kind_upper = kind.trim().to_ascii_uppercase();
    if !matches!(kind_upper.as_str(), "AND" | "OR" | "NOT") {
        return false;
    }
    let rest = rest.trim_start();
    if !rest.starts_with('(') {
        return false;
    }
    let Some(group_end) = matching_paren_end(rest) else {
        return false;
    };
    let inner = rest[1..group_end].trim();
    if inner.starts_with('(') {
        let mut cursor = inner;
        while let Some(start) = cursor.find('(') {
            let slice = &cursor[start..];
            let Some(end) = matching_paren_end(slice) else {
                break;
            };
            if rule_expr_uses_process(&slice[1..end]) {
                return true;
            }
            cursor = &slice[end + 1..];
        }
        false
    } else {
        rule_expr_uses_process(inner)
    }
}

fn rules_require_process_lookup(map: &Mapping) -> bool {
    map.get(Value::from("rules"))
        .and_then(Value::as_sequence)
        .is_some_and(|rules| {
            rules
                .iter()
                .filter_map(Value::as_str)
                .any(rule_expr_uses_process)
        })
}

/// Learn unknown HTTP/SNI/QUIC hostnames without rewriting established destinations.
/// Keep subscription port/skip choices; protection applies its stricter policy later.
fn apply_sniffer(map: &mut Mapping) -> Result<()> {
    // Mutate in place: Mapping::remove uses swap removal. A new root key
    // between tun and dns otherwise changes their order on every regeneration.
    let sniffer = map
        .entry(Value::from("sniffer"))
        .or_insert(Value::Mapping(Mapping::new()));
    if sniffer.is_null() {
        *sniffer = Value::Mapping(Mapping::new());
    }
    let sniffer = sniffer
        .as_mapping_mut()
        .context("订阅 sniffer 必须是配置对象")?;
    for key in ["enable", "parse-pure-ip"] {
        sniffer.insert(Value::from(key), Value::from(true));
    }
    // A sniffed ECH outer name also changes rule matching in mihomo, even
    // with override-destination=false. Existing DNS hostnames stay authoritative.
    sniffer.insert(Value::from("force-dns-mapping"), Value::from(false));
    sniffer.insert(Value::from("force-domain"), Value::Sequence(vec![]));
    sniffer.insert(Value::from("override-destination"), Value::from(false));
    let protocols = sniffer
        .entry(Value::from("sniff"))
        .or_insert(Value::Mapping(Mapping::new()));
    if protocols.is_null() {
        *protocols = Value::Mapping(Mapping::new());
    }
    let protocols = protocols
        .as_mapping_mut()
        .context("订阅 sniff 必须是配置对象")?;
    for (protocol, ports) in [
        ("HTTP", "[80, 8080-8880]"),
        ("TLS", "[443, 8443]"),
        ("QUIC", "[443, 8443]"),
    ] {
        let options = protocols
            .entry(Value::from(protocol))
            .or_insert(Value::Mapping(Mapping::new()));
        if options.is_null() {
            *options = Value::Mapping(Mapping::new());
        }
        let options = options
            .as_mapping_mut()
            .context("订阅嗅探协议必须是配置对象")?;
        options
            .entry(Value::from("ports"))
            .or_insert(yaml_serde::from_str(ports)?);
        options.insert(Value::from("override-destination"), Value::from(false));
    }
    Ok(())
}

fn apply_auto_switch_policy(map: &mut Mapping, settings: &Settings) {
    map.insert(
        Value::from("switch-strategy"),
        Value::from(settings.auto_switch_policy.as_str()),
    );
    let Some(groups) = map
        .get_mut(Value::from("proxy-groups"))
        .and_then(Value::as_sequence_mut)
    else {
        return;
    };
    let set_min_u64 = |group: &mut Mapping, key: &str, floor: u64| {
        let current = group
            .get(Value::from(key))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        group.insert(Value::from(key), Value::from(current.max(floor)));
    };
    let set_max_u64 = |group: &mut Mapping, key: &str, default_val: u64, ceiling: u64| {
        let current = group
            .get(Value::from(key))
            .and_then(Value::as_u64)
            .unwrap_or(default_val);
        group.insert(Value::from(key), Value::from(current.min(ceiling)));
    };
    for group in groups.iter_mut().filter_map(Value::as_mapping_mut) {
        let Some(kind) = group.get("type").and_then(Value::as_str).map(str::to_owned) else {
            continue;
        };
        if !matches!(kind.as_str(), "auto" | "url-test" | "fallback") {
            continue;
        }
        let group_override = group
            .get("name")
            .and_then(Value::as_str)
            .and_then(|name| settings.group_auto_switch_policies.get(name).copied());
        if let Some(override_policy) = group_override {
            group.insert(
                Value::from("switch-strategy"),
                Value::from(override_policy.as_str()),
            );
        } else {
            group.remove(Value::from("switch-strategy"));
        }
        let policy = group_override.unwrap_or(settings.auto_switch_policy);
        match kind.as_str() {
            "auto" => match policy {
                AutoSwitchPolicy::Balanced => {
                    group.insert(Value::from("dial-failover"), Value::from(true));
                    group.insert(Value::from("hedge-dial"), Value::from(false));
                    set_min_u64(group, "tolerance", 120);
                    set_min_u64(group, "min-stay", 180);
                    set_min_u64(group, "promotion-streak", 3);
                    let current_kbps = group
                        .get("slow-throughput-kbps")
                        .and_then(Value::as_f64)
                        .unwrap_or(100.0);
                    group.insert(
                        Value::from("slow-throughput-kbps"),
                        Value::from(current_kbps.clamp(0.0, 100.0)),
                    );
                }
                AutoSwitchPolicy::Conservative => {
                    group.insert(Value::from("dial-failover"), Value::from(true));
                    group.insert(Value::from("hedge-dial"), Value::from(false));
                    set_min_u64(group, "tolerance", 200);
                    set_min_u64(group, "min-stay", 300);
                    set_min_u64(group, "promotion-streak", 4);
                    group.insert(Value::from("slow-throughput-kbps"), Value::from(0.0));
                }
                AutoSwitchPolicy::Sensitive => {
                    group.insert(Value::from("dial-failover"), Value::from(true));
                    group.insert(Value::from("hedge-dial"), Value::from(true));
                    set_max_u64(group, "tolerance", 50, 50);
                    set_max_u64(group, "min-stay", 60, 60);
                    group.insert(Value::from("promotion-streak"), Value::from(2u64));
                    group.insert(Value::from("slow-throughput-kbps"), Value::from(200.0));
                }
                AutoSwitchPolicy::Classic => {
                    group.insert(Value::from("dial-failover"), Value::from(false));
                    group.insert(Value::from("hedge-dial"), Value::from(false));
                    set_min_u64(group, "tolerance", 150);
                    set_min_u64(group, "min-stay", 180);
                    set_min_u64(group, "promotion-streak", 2);
                    group.insert(Value::from("slow-throughput-kbps"), Value::from(0.0));
                }
            },
            "url-test" => match policy {
                AutoSwitchPolicy::Balanced => {
                    group.insert(Value::from("dial-failover"), Value::from(true));
                    group.insert(Value::from("hedge-dial"), Value::from(false));
                    set_min_u64(group, "tolerance", 120);
                }
                AutoSwitchPolicy::Conservative => {
                    group.insert(Value::from("dial-failover"), Value::from(true));
                    group.insert(Value::from("hedge-dial"), Value::from(false));
                    set_min_u64(group, "tolerance", 200);
                }
                AutoSwitchPolicy::Sensitive => {
                    group.insert(Value::from("dial-failover"), Value::from(true));
                    group.insert(Value::from("hedge-dial"), Value::from(true));
                    if !group.contains_key("hedge-delay-ms") {
                        group.insert(Value::from("hedge-delay-ms"), Value::from(500u64));
                    }
                    set_max_u64(group, "tolerance", 50, 50);
                }
                AutoSwitchPolicy::Classic => {
                    group.insert(Value::from("dial-failover"), Value::from(false));
                    group.insert(Value::from("hedge-dial"), Value::from(false));
                }
            },
            "fallback" => match policy {
                AutoSwitchPolicy::Balanced | AutoSwitchPolicy::Conservative => {
                    group.insert(Value::from("dial-failover"), Value::from(true));
                    group.insert(Value::from("hedge-dial"), Value::from(false));
                }
                AutoSwitchPolicy::Sensitive => {
                    group.insert(Value::from("dial-failover"), Value::from(true));
                    group.insert(Value::from("hedge-dial"), Value::from(true));
                    if !group.contains_key("hedge-delay-ms") {
                        group.insert(Value::from("hedge-delay-ms"), Value::from(500u64));
                    }
                }
                AutoSwitchPolicy::Classic => {
                    group.insert(Value::from("dial-failover"), Value::from(false));
                    group.insert(Value::from("hedge-dial"), Value::from(false));
                }
            },
            _ => {}
        }
    }
}

fn apply_udp(map: &mut Mapping, enabled: bool) -> Result<()> {
    if let Some(proxies) = map
        .get_mut(Value::from("proxies"))
        .and_then(Value::as_sequence_mut)
    {
        for proxy in proxies.iter_mut().filter_map(Value::as_mapping_mut) {
            proxy.insert(Value::from("udp"), Value::from(enabled));
        }
    }
    if let Some(groups) = map
        .get_mut(Value::from("proxy-groups"))
        .and_then(Value::as_sequence_mut)
    {
        for group in groups.iter_mut().filter_map(Value::as_mapping_mut) {
            group.insert(Value::from("disable-udp"), Value::from(!enabled));
        }
    }
    if let Some(providers) = map
        .get_mut(Value::from("proxy-providers"))
        .and_then(Value::as_mapping_mut)
    {
        for provider in providers.values_mut().filter_map(Value::as_mapping_mut) {
            let overrides = provider
                .entry(Value::from("override"))
                .or_insert(Value::Mapping(Mapping::new()));
            if overrides.is_null() {
                *overrides = Value::Mapping(Mapping::new());
            }
            let overrides = overrides
                .as_mapping_mut()
                .context("代理集合 override 必须是配置对象")?;
            overrides.insert(Value::from("udp"), Value::from(enabled));
            // Expressions run after fixed provider overrides. Keep the user's
            // transforms, but make the client preference authoritative even
            // after a provider refresh or a conflicting '.udp = false'.
            if let Some(expressions) = overrides.get_mut(Value::from("override-expr"))
                && !expressions.is_null()
            {
                let expressions = expressions
                    .as_sequence_mut()
                    .context("代理集合 override-expr 必须是列表")?;
                let expression = Value::from(format!(".udp = {enabled}"));
                if expressions.last() != Some(&expression) {
                    expressions.push(expression);
                }
            }
        }
    }
    Ok(())
}

fn apply_rules_for(
    map: &mut Mapping,
    overrides: &RuleOverrides,
    geo_source: crate::geodata::GeoSource,
) -> Result<()> {
    if !overrides.enabled.iter().any(|enabled| *enabled) {
        return Ok(());
    }
    let previous = match map.remove(Value::from("rules")) {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Sequence(rules)) => rules,
        _ => bail!("订阅 rules 必须是规则列表"),
    };
    let subscription_rules = subscription_rules_for(geo_source);
    let mut rules = Vec::with_capacity(previous.len() + subscription_rules.len());
    for (index, rule) in subscription_rules.iter().enumerate() {
        if overrides.enabled[index]
            && !previous.iter().any(|value| {
                value
                    .as_str()
                    .is_some_and(|line| crate::rule_manager::same_shortcut(line, rule))
            })
        {
            rules.push(Value::from(*rule));
        }
    }
    for rule in previous {
        rule.as_str().context("订阅规则必须是字符串")?;
        rules.push(rule);
    }
    map.insert(Value::from("rules"), Value::Sequence(rules));
    Ok(())
}

fn has_stored_data(root: &Path) -> bool {
    root.join("settings.json").is_file() || root.join("profiles.json").is_file()
}

fn has_legacy_data(root: &Path) -> bool {
    has_stored_data(root) || root.join("profiles").is_dir()
}

fn should_skip_migrated_entry(name: &std::ffi::OsStr) -> bool {
    matches!(
        name.to_str(),
        Some("gui-session.lock" | "gui-session.json" | "gui-exit" | "core.pid")
    )
}

fn copy_dir_missing(source: &Path, target: &Path) -> Result<()> {
    std::fs::create_dir_all(target)
        .with_context(|| format!("无法创建迁移目标目录：{}", target.display()))?;
    for entry in std::fs::read_dir(source)
        .with_context(|| format!("无法读取旧数据目录：{}", source.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        if should_skip_migrated_entry(&name) {
            continue;
        }
        let from = entry.path();
        let to = target.join(&name);
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            copy_dir_missing(&from, &to)?;
        } else if file_type.is_file() && !to.exists() {
            std::fs::copy(&from, &to).with_context(|| {
                format!("无法迁移数据文件：{} -> {}", from.display(), to.display())
            })?;
        }
    }
    Ok(())
}

pub fn migrate_legacy_data(legacy: &Path, target: &Path) -> Result<bool> {
    if legacy == target || !has_legacy_data(legacy) || has_stored_data(target) {
        return Ok(false);
    }
    copy_dir_missing(legacy, target)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    #[test]
    fn protection_accepts_presentation_changes_and_rejects_each_other_setting() {
        use crate::protection::{Previous, Protection};
        use serde_json::json;

        let profile = uuid::Uuid::new_v4().to_string();
        let before = Settings {
            active_profile: Some(profile.clone()),
            claude_protection: Some(std::sync::Arc::new(Protection::new(
                profile.clone(),
                "fixture".into(),
                Previous {
                    mode: "rule".into(),
                    proxy_mode: crate::model::ProxyMode::Tun,
                    selectors: Default::default(),
                },
            ))),
            ..Settings::default()
        };
        let mut appearance = before.clone();
        appearance.dark = !before.dark;
        appearance.theme_mode = Some(ThemeMode::Light);
        appearance.language = LanguagePreference::English;
        appearance.accent_color = AccentColor::Blue;
        appearance.text_scale = 125;
        appearance.tray_speed = true;
        appearance.tray_speed_hide_icon = true;
        appearance.node_sort = crate::proxy_order::NodeSort::LatencyAscending;
        appearance.proxy_groups_paginated = true;
        appearance.profiles_paginated = true;
        appearance.tui_node_sort = crate::proxy_order::NodeSort::Name;
        assert!(before.require_settings_change(&appearance).is_ok());
        assert_eq!(appearance.claude_protection, before.claude_protection);

        for (key, value) in [
            ("controller_port", json!(before.controller_port + 1)),
            ("mixed_port", json!(before.mixed_port + 1)),
            ("direct_download_port", json!(12345)),
            ("secret", json!("changed-fixture")),
            ("update_prereleases", json!(true)),
            ("log_level", json!("debug")),
            ("update_check_interval_minutes", json!(0)),
            ("dns_override", json!(false)),
            ("dns_mode", json!("fake-ip")),
            ("dns_anti_pollution", json!(false)),
            ("fake_ip", json!(true)),
            ("fake_ip_exclude_cn", json!(true)),
            ("fake_ip_exclude_private", json!(true)),
            ("fake_ip_exclusions", json!(["example.test"])),
            ("fake_ip_disabled_defaults", json!(["example.test"])),
            ("ipv6", json!(false)),
            ("udp", json!(false)),
            (
                "group_auto_switch_policies",
                json!({"AutoMain": "conservative"}),
            ),
            ("claude_protection", json!(null)),
            ("delay_interval_minutes", json!(0)),
            ("subscription_update_interval_minutes", json!(0)),
            ("active_profile", json!(null)),
            ("run_mode", json!("direct")),
            ("proxy_mode", json!("tun")),
            (
                "proxy_selection",
                json!({"system_proxy": true, "tun": true, "pac": false}),
            ),
            (
                "rule_overrides",
                json!({"enabled": [true, false, false, false, false]}),
            ),
            ("rule_profiles", json!({profile.clone(): {}})),
            ("application_rules", json!({profile.clone(): []})),
            ("desktop_application_rules", json!({profile: []})),
            ("traffic_stats_enabled", json!(true)),
            ("traffic_stats_record_hosts", json!(false)),
            ("traffic_stats_record_apps", json!(false)),
            (
                "routing_pipeline_order",
                json!("app_default_before_global_site"),
            ),
            ("desktop_application_proxy_mode", json!("whitelist")),
        ] {
            let mut proposed = serde_json::to_value(&appearance).unwrap();
            proposed[key] = value;
            let proposed: Settings = serde_json::from_value(proposed).unwrap();
            assert_ne!(before, proposed, "{key}");
            assert!(before.require_settings_change(&proposed).is_err(), "{key}");
        }
        let mut unprotected = before;
        unprotected.claude_protection = None;
        appearance.claude_protection = None;
        appearance.ipv6 = false;
        assert!(unprotected.require_settings_change(&appearance).is_ok());
    }

    #[test]
    fn retired_reputation_key_is_ignored_and_not_saved_again() {
        let settings: Settings = serde_json::from_value(serde_json::json!({
            "ip_reputation_key": "retired-fixture",
            "mixed_port": 7897,
            "update_check_interval_minutes": 240
        }))
        .unwrap();
        assert_eq!(settings.mixed_port, 7897);
        assert_eq!(settings.update_check_interval_minutes, 240);
        let saved = serde_json::to_value(settings).unwrap();
        assert!(saved.get("ip_reputation_key").is_none());
        assert!(!READABLE_SETTINGS.contains(&"ip_reputation_key"));
        assert!(!MUTABLE_SETTINGS.contains(&"ip_reputation_key"));
    }

    #[test]
    fn retired_same_ip_merge_keys_are_ignored_and_not_saved_again() {
        let settings: Settings = serde_json::from_value(serde_json::json!({
            "merge_same_ip_protocols": true,
            "merge_same_ip_match_domains": false,
            "merge_same_ip_protocol_priority": ["trojan", "vless"],
            "mixed_port": 7897
        }))
        .unwrap();
        assert_eq!(settings.mixed_port, 7897);
        let saved = serde_json::to_value(settings).unwrap();
        for key in [
            "merge_same_ip_protocols",
            "merge_same_ip_match_domains",
            "merge_same_ip_protocol_priority",
        ] {
            assert!(saved.get(key).is_none(), "{key}");
            assert!(!READABLE_SETTINGS.contains(&key), "{key}");
            assert!(!MUTABLE_SETTINGS.contains(&key), "{key}");
        }
    }
    #[test]
    fn completion_and_mutation_keys_cover_the_settings_schema() {
        let populated = Settings {
            hardware_acceleration: true,
            ..Settings::default()
        };
        let settings = serde_json::to_value(&populated).unwrap();
        let actual = settings
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        let readable = READABLE_SETTINGS
            .iter()
            .copied()
            .chain(["controller_port"])
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(actual, readable);
        let default_readable = Settings::default().to_readable_value().unwrap();
        let default_keys = default_readable
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            default_keys,
            READABLE_SETTINGS
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
        );
        assert_eq!(default_readable["hardware_acceleration"], false);
        let mutable = MUTABLE_SETTINGS
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        assert!(mutable.is_subset(&actual));
        assert_eq!(mutable.len(), MUTABLE_SETTINGS.len());
    }

    #[test]
    fn existing_settings_keep_stable_updates_and_channel_choice_survives_reload() {
        let settings: Settings = serde_json::from_str("{}").unwrap();
        assert!(!settings.update_prereleases);
        assert!(!settings.traffic_stats_enabled);
        assert!(settings.traffic_stats_record_hosts);
        assert!(settings.traffic_stats_record_apps);
        let root = tempfile::tempdir().unwrap();
        let store = Store {
            root: root.path().to_owned(),
        };
        let selected = Settings {
            update_prereleases: true,
            ..settings
        };
        store.save_settings(&selected).unwrap();
        assert!(store.load_settings().unwrap().update_prereleases);
    }

    #[test]
    fn terminal_sort_defaults_for_older_settings_and_survives_reload() {
        use crate::proxy_order::NodeSort;

        let legacy: Settings = serde_json::from_str(r#"{"node_sort":"name"}"#).unwrap();
        assert_eq!(legacy.tui_node_sort, NodeSort::LatencyAscending);
        let root = tempfile::tempdir().unwrap();
        let store = Store::at(root.path().to_owned()).unwrap();
        let selected = Settings {
            tui_node_sort: NodeSort::Name,
            ..legacy
        };
        store.save_settings(&selected).unwrap();
        let loaded = store.load_settings().unwrap();
        assert_eq!(loaded.tui_node_sort, NodeSort::Name);
        assert_eq!(loaded.node_sort, NodeSort::Name);
    }

    #[test]
    fn update_check_interval_survives_reload_and_legacy_settings_keep_the_default() {
        let legacy: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.update_check_interval_minutes, 360);
        let root = tempfile::tempdir().unwrap();
        let store = Store::at(root.path().to_owned()).unwrap();
        for minutes in [0, 1, 360, 10080] {
            let settings = Settings {
                update_check_interval_minutes: minutes,
                update_prereleases: true,
                ..legacy.clone()
            };
            store.save_settings(&settings).unwrap();
            let loaded = store.load_settings().unwrap();
            assert_eq!(loaded.update_check_interval_minutes, minutes);
            assert!(loaded.update_prereleases);
            assert_eq!(
                loaded.subscription_update_interval_minutes,
                legacy.subscription_update_interval_minutes
            );
        }
        let invalid = Settings {
            update_check_interval_minutes: 10081,
            ..legacy
        };
        assert!(store.save_settings(&invalid).is_err());
        assert_eq!(
            store.load_settings().unwrap().update_check_interval_minutes,
            10080
        );
    }

    #[test]
    fn geo_pac_intervals_and_webdav_url_default_validate_and_persist() {
        let legacy: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!(
            legacy.geo_update_interval_minutes,
            DEFAULT_GEO_UPDATE_INTERVAL_MINUTES
        );
        assert_eq!(
            legacy.pac_update_interval_minutes,
            DEFAULT_PAC_UPDATE_INTERVAL_MINUTES
        );
        assert_eq!(legacy.webdav_backup_url, DEFAULT_WEBDAV_BACKUP_URL);
        let root = tempfile::tempdir().unwrap();
        let store = Store::at(root.path().to_owned()).unwrap();
        let custom = Settings {
            geo_update_interval_minutes: 4320,
            pac_update_interval_minutes: 1440,
            webdav_backup_url: "https://dav.example.test/peko-cli/backup.zip".into(),
            ..legacy.clone()
        };
        store.save_settings(&custom).unwrap();
        let loaded = store.load_settings().unwrap();
        assert_eq!(loaded.geo_update_interval_minutes, 4320);
        assert_eq!(loaded.pac_update_interval_minutes, 1440);
        assert_eq!(
            loaded.webdav_backup_url,
            "https://dav.example.test/peko-cli/backup.zip"
        );
        assert!(
            store
                .save_settings(&Settings {
                    geo_update_interval_minutes: MAX_GEO_UPDATE_INTERVAL_MINUTES + 1,
                    ..legacy.clone()
                })
                .is_err()
        );
        assert!(
            store
                .save_settings(&Settings {
                    pac_update_interval_minutes: MAX_PAC_UPDATE_INTERVAL_MINUTES + 1,
                    ..legacy.clone()
                })
                .is_err()
        );
        assert!(
            store
                .save_settings(&Settings {
                    webdav_backup_url: "http://insecure.example.test/backup.zip".into(),
                    ..legacy.clone()
                })
                .is_err()
        );
        assert!(
            store
                .save_settings(&Settings {
                    webdav_backup_url: "https://user:pass@dav.example.test/backup.zip".into(),
                    ..legacy
                })
                .is_err()
        );
    }

    #[test]
    fn missing_storage_initializes_settings_without_creating_a_profile_index() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::at(directory.path().to_owned()).unwrap();
        let settings = store.load_settings().unwrap();
        assert!(!settings.update_prereleases);
        assert!(directory.path().join("settings.json").is_file());
        assert!(store.profiles().unwrap().is_empty());
        assert!(!directory.path().join("profiles.json").exists());
    }

    #[test]
    fn storage_read_errors_include_the_path_and_preserve_existing_entries() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::at(directory.path().to_owned()).unwrap();
        let settings = directory.path().join("settings.json");
        let profiles = directory.path().join("profiles.json");
        for path in [&settings, &profiles] {
            std::fs::create_dir(path).unwrap();
            std::fs::write(path.join("preserve"), b"original").unwrap();
        }
        assert!(
            store
                .load_settings()
                .unwrap_err()
                .to_string()
                .contains(&settings.display().to_string())
        );
        assert!(
            store
                .profiles()
                .unwrap_err()
                .to_string()
                .contains(&profiles.display().to_string())
        );
        for path in [&settings, &profiles] {
            assert_eq!(std::fs::read(path.join("preserve")).unwrap(), b"original");
        }
    }

    #[test]
    fn invalid_storage_is_not_replaced_with_defaults() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::at(directory.path().to_owned()).unwrap();
        let settings = directory.path().join("settings.json");
        let profiles = directory.path().join("profiles.json");
        for path in [&settings, &profiles] {
            std::fs::write(path, b"invalid json").unwrap();
        }
        assert!(
            store
                .load_settings()
                .unwrap_err()
                .to_string()
                .contains(&settings.display().to_string())
        );
        assert!(
            store
                .profiles()
                .unwrap_err()
                .to_string()
                .contains(&profiles.display().to_string())
        );
        for path in [&settings, &profiles] {
            assert_eq!(std::fs::read(path).unwrap(), b"invalid json");
        }
    }

    #[test]
    fn migrates_legacy_data_without_overwriting_existing_peko_data() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy = tmp.path().join("clash-of-rust/ClashOfRust/data");
        let target = tmp.path().join("peko/Peko/data");
        std::fs::create_dir_all(legacy.join("profiles")).unwrap();
        std::fs::write(legacy.join("settings.json"), b"{\"dark\":true}").unwrap();
        std::fs::write(legacy.join("profiles.json"), b"[]").unwrap();
        std::fs::write(legacy.join("profiles/sub.yaml"), b"proxies: []").unwrap();
        std::fs::write(legacy.join("gui-session.lock"), b"lock").unwrap();

        assert!(super::migrate_legacy_data(&legacy, &target).unwrap());
        assert_eq!(
            std::fs::read(target.join("settings.json")).unwrap(),
            b"{\"dark\":true}"
        );
        assert_eq!(
            std::fs::read(target.join("profiles/sub.yaml")).unwrap(),
            b"proxies: []"
        );
        assert!(!target.join("gui-session.lock").exists());

        // Subsequent runs must not overwrite existing Peko data.
        std::fs::write(target.join("settings.json"), b"{\"dark\":false}").unwrap();
        std::fs::write(legacy.join("settings.json"), b"{\"dark\":true}").unwrap();
        assert!(!super::migrate_legacy_data(&legacy, &target).unwrap());
        assert_eq!(
            std::fs::read(target.join("settings.json")).unwrap(),
            b"{\"dark\":false}"
        );
    }

    #[test]
    fn data_directory_is_exclusive() {
        let tmp = tempfile::tempdir().unwrap();
        let store = super::Store::at(tmp.path().to_owned()).unwrap();
        let first = store.instance_lock().unwrap();
        assert!(store.instance_lock().is_err());
        drop(first);
        assert!(store.instance_lock().is_ok());
    }

    #[test]
    fn old_theme_is_preserved_and_new_appearance_options_have_small_defaults() {
        let old: super::Settings = serde_json::from_str(r#"{"dark":false}"#).unwrap();
        assert!(!old.dark);
        assert!(old.theme_mode.is_none());
        assert_eq!(old.accent_color, AccentColor::Teal);
        assert_eq!(old.text_scale, 100);
        assert!(!old.tray_speed);
        assert!(!old.tray_speed_hide_icon);
        for scale in [0, 79, 151, u16::MAX] {
            assert!(
                super::Settings {
                    text_scale: scale,
                    ..Default::default()
                }
                .validate()
                .is_err()
            );
        }
    }
    #[test]
    fn accent_selection_is_saved_and_restored_without_changing_network_settings() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::at(directory.path().to_owned()).unwrap();
        let mut settings = store.load_settings().unwrap();
        let initial_port = settings.mixed_port;
        for color in AccentColor::ALL {
            settings.accent_color = color;
            store.save_settings(&settings).unwrap();
            let loaded = store.load_settings().unwrap();
            assert_eq!(loaded.accent_color, color);
            assert_eq!(loaded.mixed_port, initial_port);
        }
    }
    use super::*;
    #[test]
    fn loading_legacy_profiles_persists_identity_without_rewriting_configuration() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::at(directory.path().into()).unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        let raw = include_bytes!("../../../../resources/default.yaml");
        atomic_write(&store.profile_path(&id).unwrap(), raw).unwrap();
        let legacy = serde_json::json!([{
            "id": id, "name": "默认直连", "source": "", "updated": 0, "usage": null
        }]);
        atomic_write(
            &store.root.join("profiles.json"),
            &serde_json::to_vec(&legacy).unwrap(),
        )
        .unwrap();
        assert!(store.profiles().unwrap()[0].is_default());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(
                &std::fs::read(store.root.join("profiles.json")).unwrap()
            )
            .unwrap(),
            legacy
        );
        let mut profiles = store.migrate_profiles().unwrap();
        assert!(profiles[0].is_default());
        profiles[0].name = "Direct".into();
        store.save_profiles(&profiles).unwrap();
        assert!(store.profiles().unwrap()[0].is_default());
        assert_eq!(
            std::fs::read(store.profile_path(&id).unwrap()).unwrap(),
            raw
        );
        profiles[0].builtin = false;
        profiles[0].name = "默认直连".into();
        store.save_profiles(&profiles).unwrap();
        assert!(!store.profiles().unwrap()[0].is_default());
    }

    #[test]
    fn profile_origin_distinguishes_imported_files_from_remote_subscriptions() {
        for (source, local, plugin) in [
            ("", true, false),
            ("/home/example/subscription.yaml", true, false),
            (r"C:\Users\Example\subscription.yaml", true, false),
            ("default.yaml", true, false),
            ("https://example.test/subscription", false, false),
            (
                "http://example.test/config.yaml?token=example",
                false,
                false,
            ),
            ("HTTPS://example.test/subscription", false, false),
            ("plugin://ive4.nextin", false, true),
        ] {
            let profile = Profile {
                age_secret_key: None,
                builtin: false,
                id: "fixture".into(),
                name: "Imported".into(),
                source: source.into(),
                updated: 0,
                usage: None,
            };
            assert_eq!(profile.is_local(), local, "{source}");
            assert_eq!(profile.is_plugin(), plugin, "{source}");
            assert_eq!(
                profile.plugin_id(),
                plugin.then_some("ive4.nextin"),
                "{source}"
            );
            assert!(!profile.is_default());
        }
    }

    #[test]
    fn yaml_runtime_preserves_aliases_tags_and_quoted_scalars() {
        let raw = "proxies: []\nx-base: &base {server: example.test, port: '443'}\nx-copy: *base\nx-merged: {<<: *base, enabled: true}\nx-tagged: !custom 'on'\nx-text: ['yes', '001', 'null']\n";
        let original: Value = yaml_serde::from_str(raw).unwrap();
        let runtime: Value =
            yaml_serde::from_str(&runtime_config(raw, &Settings::default()).unwrap()).unwrap();
        for key in ["x-base", "x-copy", "x-merged", "x-tagged", "x-text"] {
            assert_eq!(runtime[key], original[key], "{key}");
        }
        assert_eq!(runtime["x-copy"]["port"].as_str(), Some("443"));
        assert!(matches!(runtime["x-tagged"], Value::Tagged(_)));
        assert!(parse_profile("proxies: []\nproxies: []\n").is_err());
        assert!(parse_profile("proxies: &cycle [*cycle]\n").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn atomic_save_recovers_from_a_temporary_windows_file_lock() {
        use std::os::windows::fs::OpenOptionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("settings.json");
        atomic_write(&path, b"old settings").unwrap();
        // Readers that omit FILE_SHARE_DELETE prevent atomic replacement.
        let reader = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(3)
            .open(&path)
            .unwrap();
        let destination = path.clone();
        let (sender, receiver) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            sender.send(()).unwrap();
            atomic_write(&destination, b"new settings")
        });
        receiver.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert_eq!(std::fs::read(&path).unwrap(), b"old settings");
        drop(reader);
        writer.join().unwrap().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new settings");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn failed_atomic_save_keeps_the_original_and_identifies_the_file() {
        use std::os::windows::fs::OpenOptionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("settings.json");
        atomic_write(&path, b"original").unwrap();
        let reader = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(3)
            .open(&path)
            .unwrap();
        let error = atomic_write(&path, b"replacement").unwrap_err();
        assert!(format!("{error:#}").contains("settings.json"));
        assert!(error.downcast_ref::<std::io::Error>().is_some());
        assert_eq!(std::fs::read(&path).unwrap(), b"original");
        drop(reader);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn legacy_profile_uses_lenient_rule_admission_unless_strict_is_set() {
        let profile =
            "proxies: []\nrules: ['DOMAIN-SUFFIX,resolver*.example.test,DIRECT', 'MATCH,DIRECT']\n";
        for (field, expected) in [
            ("", false),
            ("strict: null\n", false),
            ("strict: false\n", false),
            ("strict: true\n", true),
        ] {
            let raw = format!("{field}{profile}");
            let generated = runtime_config(&raw, &Settings::default()).unwrap();
            let config: Value = yaml_serde::from_str(&generated).unwrap();
            assert_eq!(config["strict"].as_bool(), Some(expected), "{field:?}");
            assert_eq!(
                config["rules"][0].as_str(),
                Some("DOMAIN-SUFFIX,resolver*.example.test,DIRECT")
            );
        }
    }

    #[test]
    fn runtime_disables_process_lookup_even_when_subscription_enables_it() {
        for mode in ["always", "strict", "off"] {
            let raw = format!("proxies: []\nfind-process-mode: {mode}\n");
            let config: Value =
                yaml_serde::from_str(&runtime_config(&raw, &Settings::default()).unwrap()).unwrap();
            assert_eq!(config["find-process-mode"].as_str(), Some("off"));
            assert_eq!(
                parse_profile(&raw).unwrap()[Value::from("find-process-mode")].as_str(),
                Some(mode)
            );
        }
    }

    #[test]
    fn runtime_auto_enables_process_lookup_for_process_rules_and_keeps_off_otherwise() {
        for rule in [
            "PROCESS-NAME,curl,DIRECT",
            "process-name-regex,^curl$,DIRECT",
            "PROCESS-NAME-WILDCARD,*tailscale*,DIRECT",
            "PROCESS-PATH,/usr/bin/curl,DIRECT",
            "PROCESS-PATH-REGEX,(?i)\\\\foo\\.exe$,DIRECT",
            "process-path-wildcard,*\\foo.exe,DIRECT",
            "AND,((DOMAIN,a.example),(PROCESS-NAME,curl)),DIRECT",
            r"OR,((DOMAIN-REGEX,foo\)),(NOT,((process-path-wildcard,*foo*)))),DIRECT",
            r"AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,(?-i:\AC:\\Program Files \(x86\)\\Foo\\bar\.exe\z))),DIRECT",
        ] {
            let raw = format!("proxies: []\nrules:\n  - '{rule}'\n  - MATCH,DIRECT\n");
            let config: Value =
                yaml_serde::from_str(&runtime_config(&raw, &Settings::default()).unwrap()).unwrap();
            assert_eq!(
                config["find-process-mode"].as_str(),
                Some("strict"),
                "rule: {rule}"
            );
        }

        let overlay =
            overrides::GlobalOverride::parse("prepend-rules:\n  - 'PROCESS-NAME,app.exe,DIRECT'\n")
                .unwrap();
        let overridden: Value = yaml_serde::from_str(
            &runtime_config_with_override(
                "proxies: []\nrules:\n  - MATCH,DIRECT\n",
                &Settings::default(),
                None,
                false,
                Some(&overlay),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(overridden["find-process-mode"].as_str(), Some("strict"));

        for rule in [
            "DOMAIN,PROCESS-NAME.example,DIRECT",
            "DOMAIN-SUFFIX,process-path.test,DIRECT",
            "AND,((DOMAIN,a.example),(DOMAIN,b.example)),DIRECT",
        ] {
            let raw = format!("proxies: []\nrules:\n  - '{rule}'\n  - MATCH,DIRECT\n");
            let config: Value =
                yaml_serde::from_str(&runtime_config(&raw, &Settings::default()).unwrap()).unwrap();
            assert_eq!(
                config["find-process-mode"].as_str(),
                Some("off"),
                "rule: {rule}"
            );
        }
    }

    #[test]
    fn runtime_tun_dns_hijack_adds_port_only_to_bare_ips() {
        let subscription = r#"
proxies: []
tun:
    dns-hijack:
        - 8.8.8.8
        - 2001:db8::53
        - 1.1.1.1:5353
        - tcp://9.9.9.9:53
        - "[2001:db8::1]:5353"
        - any:53
        - "0.0.0.0"
        - "::"
        - resolver.example.test
dns:
    nameserver: [8.8.8.8]
"#;
        let settings = Settings {
            dns_override: false,
            ..Settings::default()
        };
        let runtime = runtime_config(subscription, &settings).unwrap();
        let parsed: Value = yaml_serde::from_str(&runtime).unwrap();
        assert_eq!(
            parsed["tun"]["dns-hijack"],
            yaml_serde::to_value([
                "8.8.8.8:53",
                "[2001:db8::53]:53",
                "1.1.1.1:5353",
                "tcp://9.9.9.9:53",
                "[2001:db8::1]:5353",
                "any:53",
                "0.0.0.0",
                "::",
                "resolver.example.test",
            ])
            .unwrap()
        );
        let original = parse_profile(subscription).unwrap();
        assert_eq!(original["tun"]["dns-hijack"][0].as_str(), Some("8.8.8.8"));
        assert_eq!(parsed["dns"]["nameserver"], original["dns"]["nameserver"]);
        assert_eq!(runtime_config(&runtime, &settings).unwrap(), runtime);
    }

    #[test]
    fn runtime_tun_dns_hijack_preserves_empty_list_and_missing_default() {
        let settings = Settings::default();
        let config: Value = yaml_serde::from_str(
            &runtime_config("proxies: []\ntun: {dns-hijack: []}", &settings).unwrap(),
        )
        .unwrap();
        assert_eq!(config["tun"]["dns-hijack"], Value::Sequence(Vec::new()));
        let config: Value =
            yaml_serde::from_str(&runtime_config("proxies: []", &settings).unwrap()).unwrap();
        assert_eq!(config["tun"]["dns-hijack"][0].as_str(), Some("any:53"));
    }

    #[test]
    fn legacy_settings_default_to_rule_and_proxy_off() {
        let settings: Settings = serde_json::from_str(
            r#"{"controller_port":9090,"mixed_port":7897,"secret":"test","dark":true}"#,
        )
        .unwrap();
        settings.validate().unwrap();
        assert_eq!(settings.run_mode, "rule");
        assert_eq!(settings.proxy_mode, crate::model::ProxyMode::Off);
        assert!(settings.dns_override);
        assert_eq!(settings.dns_mode, DnsResolutionMode::SmartRealIp);
        assert!(!settings.fake_ip);
        assert!(settings.dns_anti_pollution);
        assert!(settings.fake_ip_exclusions.is_empty());
        assert!(settings.fake_ip_disabled_defaults.is_empty());
        assert!(settings.ipv6);
        assert!(settings.udp);
        assert_eq!(settings.rule_overrides, RuleOverrides::default());
        assert_eq!(Settings::default().rule_overrides.enabled, [false; 5]);
        assert_eq!(settings.rule_overrides.enabled, [false; 5]);
    }

    #[test]
    fn default_mixed_port_is_7890_while_existing_7897_configs_remain_preserved() {
        assert_eq!(Settings::default().mixed_port, 7890);
        let legacy: Settings = serde_json::from_str(
            r#"{"controller_port":9090,"mixed_port":7897,"secret":"test","dark":true}"#,
        )
        .unwrap();
        assert_eq!(legacy.mixed_port, 7897);
    }

    #[test]
    fn client_overrides_subscription_transport_defaults_without_modifying_the_source() {
        let raw = "proxies: []\ntcp-concurrent: false\nunified-delay: false\nkeep-alive-interval: 5\nipv6: false\nlog-level: debug\ngeodata-loader: standard\ntun: {stack: gvisor, auto-detect-interface: false, mtu: 1400}\n";
        let result: Value =
            yaml_serde::from_str(&runtime_config(raw, &Settings::default()).unwrap()).unwrap();
        assert_eq!(result["tcp-concurrent"].as_bool(), Some(true));
        assert_eq!(result["unified-delay"].as_bool(), Some(true));
        assert_eq!(result["keep-alive-interval"].as_u64(), Some(30));
        assert_eq!(result["geodata-loader"].as_str(), Some("memconservative"));
        assert_eq!(result["log-level"].as_str(), Some("warning"));
        assert_eq!(result["tun"]["stack"].as_str(), Some("lwip"));
        assert!(result["tun"]["auto-detect-interface"].is_null());
        assert_eq!(result["tun"]["mtu"].as_u64(), Some(1400));
        assert_eq!(
            parse_profile(raw).unwrap()[Value::from("tcp-concurrent")].as_bool(),
            Some(false)
        );
    }

    #[test]
    fn log_level_defaults_to_warn_and_controls_runtime_yaml() {
        let settings = Settings::default();
        assert_eq!(settings.log_level, LogLevel::Warn);
        assert_eq!(settings.log_level.as_str(), "warning");

        let legacy: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.log_level, LogLevel::Warn);

        let warn_alias: Settings = serde_json::from_str(r#"{"log_level":"warn"}"#).unwrap();
        assert_eq!(warn_alias.log_level, LogLevel::Warn);

        assert_eq!(LogLevel::parse("WARN"), Some(LogLevel::Warn));
        assert_eq!(LogLevel::parse("warning"), Some(LogLevel::Warn));
        assert_eq!(LogLevel::parse("debug"), Some(LogLevel::Debug));
        assert_eq!(LogLevel::parse("info"), Some(LogLevel::Info));
        assert_eq!(LogLevel::parse("error"), Some(LogLevel::Error));
        assert_eq!(LogLevel::parse("silent"), Some(LogLevel::Silent));
        assert_eq!(LogLevel::parse("off"), Some(LogLevel::Silent));
        assert_eq!(LogLevel::parse("trace"), None);

        let raw = "proxies: []\nrules: ['MATCH,DIRECT']\n";
        for (level, expected) in [
            (LogLevel::Debug, "debug"),
            (LogLevel::Info, "info"),
            (LogLevel::Warn, "warning"),
            (LogLevel::Error, "error"),
            (LogLevel::Silent, "silent"),
        ] {
            let customized = Settings {
                log_level: level,
                ..Default::default()
            };
            let runtime: Value =
                yaml_serde::from_str(&runtime_config(raw, &customized).unwrap()).unwrap();
            assert_eq!(runtime["log-level"].as_str(), Some(expected));
        }
    }

    #[test]
    fn sniffer_observes_unknown_hosts_without_rewriting_destinations_or_source() {
        let raw = "proxies: []\nsniffer: {enable: false, parse-pure-ip: false, force-dns-mapping: true, force-domain: ['+.*'], override-destination: true, skip-domain: ['+.example.test'], sniff: {TLS: {ports: [9443], override-destination: true}}}\n";
        let runtime: Value =
            yaml_serde::from_str(&runtime_config(raw, &Settings::default()).unwrap()).unwrap();
        assert_eq!(runtime["sniffer"]["enable"], true);
        assert_eq!(runtime["sniffer"]["parse-pure-ip"], true);
        assert_eq!(runtime["sniffer"]["force-dns-mapping"], false);
        assert!(
            runtime["sniffer"]["force-domain"]
                .as_sequence()
                .unwrap()
                .is_empty()
        );
        assert_eq!(runtime["sniffer"]["override-destination"], false);
        assert_eq!(
            runtime["sniffer"]["sniff"]["TLS"]["override-destination"],
            false
        );
        assert_eq!(runtime["sniffer"]["sniff"]["TLS"]["ports"][0], 9443);
        assert_eq!(runtime["sniffer"]["skip-domain"][0], "+.example.test");
        assert_eq!(
            parse_profile(raw).unwrap()[Value::from("sniffer")]["enable"],
            false
        );
    }

    #[test]
    fn udp_preference_covers_static_provider_and_group_settings_and_protection_forces_it_on() {
        let raw = "proxies: [{name: node, type: anytls, server: 127.0.0.1, port: 443, password: fixture, udp: false, tfo: true, mptcp: false}]\nproxy-groups: [{name: Main, type: select, proxies: [node], disable-udp: true}]\nproxy-providers:\n  Remote:\n    type: http\n    url: https://example.org/nodes.yaml\n    override: {udp: false, tfo: true, udp-over-tcp: false, override-expr: ['.udp = false', '.name |= upcase']}\n  Local: {type: file, path: nodes.yaml, override: null}\n  Inline: {type: inline, payload: [{name: inline, type: socks5, server: 127.0.0.1, port: 1080}]}\nrules: ['MATCH,Main']\n";
        for enabled in [false, true] {
            let mut settings = Settings {
                udp: enabled,
                ..Default::default()
            };
            let plain = runtime_config(raw, &settings).unwrap();
            assert_eq!(
                runtime_config(&plain, &settings).unwrap(),
                plain,
                "runtime overlay must be idempotent"
            );
            for protected in [false, true] {
                if protected {
                    let id = uuid::Uuid::new_v4().to_string();
                    settings.active_profile = Some(id.clone());
                    settings.claude_protection = Some(std::sync::Arc::new(
                        crate::claude_check::protection::Protection::new(
                            id,
                            "node".into(),
                            crate::claude_check::protection::Previous {
                                mode: "rule".into(),
                                proxy_mode: crate::model::ProxyMode::Off,
                                selectors: vec![],
                            },
                        ),
                    ));
                }
                let runtime: Value =
                    yaml_serde::from_str(&runtime_config(raw, &settings).unwrap()).unwrap();
                let effective = enabled || protected;
                assert_eq!(runtime["proxies"][0]["udp"], effective);
                assert_eq!(runtime["proxies"][0]["tfo"], true);
                assert_eq!(runtime["proxies"][0]["mptcp"], false);
                for group in runtime["proxy-groups"].as_sequence().unwrap() {
                    assert_eq!(group["disable-udp"], !effective);
                }
                for name in ["Remote", "Local", "Inline"] {
                    assert_eq!(
                        runtime["proxy-providers"][name]["override"]["udp"],
                        effective
                    );
                }
                let overrides = &runtime["proxy-providers"]["Remote"]["override"];
                assert_eq!(overrides["tfo"], true);
                assert_eq!(
                    overrides["udp-over-tcp"], false,
                    "UDP forwarding must not force a protocol-specific UoT setting"
                );
                let expressions = overrides["override-expr"].as_sequence().unwrap();
                assert_eq!(expressions[1], ".name |= upcase");
                assert_eq!(
                    expressions.last().unwrap(),
                    &Value::from(format!(".udp = {effective}"))
                );
                assert_eq!(
                    settings.udp, enabled,
                    "protection must preserve the original preference"
                );
            }
        }
    }

    #[test]
    fn dns_and_ipv6_preferences_are_independent_and_preserve_provider_policies() {
        let raw = "proxies: []\nipv6: false\ndns:\n  enable: true\n  enhanced-mode: redir-host\n  ipv6: false\n  nameserver: [1.1.1.1]\n  default-nameserver: [223.5.5.5]\n  nameserver-policy: {example.com: 119.29.29.29}\n  proxy-server-nameserver: [223.5.5.5]\n  direct-nameserver: [119.29.29.29]\n  direct-nameserver-follow-policy: true\n  fake-ip-filter: ['*.lan', localhost]\n  fake-ip-range: 198.19.0.1/16\n  cache-algorithm: arc\n  cache-max-size: 2048\n  listen: 127.0.0.1:1053\n";
        let original = Value::Mapping(parse_profile(raw).unwrap());
        for dns_override in [false, true] {
            for ipv6 in [false, true] {
                for mode in DnsResolutionMode::ALL {
                    let mut settings = Settings {
                        dns_override,
                        ipv6,
                        ..Settings::default()
                    };
                    settings.set_dns_mode(mode);
                    settings.normalize();
                    let result: Value =
                        yaml_serde::from_str(&runtime_config(raw, &settings).unwrap()).unwrap();
                    assert_eq!(result["ipv6"].as_bool(), Some(ipv6));
                    let mut expected = original["dns"].clone();
                    expected
                        .as_mapping_mut()
                        .unwrap()
                        .remove(Value::from("listen"));
                    assert!(result["dns"]["listen"].is_null());
                    expected["ipv6"] = Value::from(ipv6);
                    expected["ipv6-timeout"] = Value::from(dns::DEFAULT_IPV6_TIMEOUT_MS);
                    if dns_override && settings.fake_ip {
                        expected["enhanced-mode"] = Value::from("fake-ip");
                        let filters = expected["fake-ip-filter"].as_sequence_mut().unwrap();
                        for domain in DEFAULT_FAKE_IP_EXCLUSIONS {
                            if !filters.contains(&Value::from(*domain)) {
                                filters.push(Value::from(*domain));
                            }
                        }
                        if settings.fake_ip_exclude_cn && settings.fake_ip_exclude_private {
                            for domain in ["geosite:cn", "geosite:private"] {
                                if !filters.contains(&Value::from(domain)) {
                                    filters.push(Value::from(domain));
                                }
                            }
                        }
                    }
                    let mut expected_config = Mapping::new();
                    expected_config.insert(Value::from("dns"), expected);
                    dns::compile_meow_fake_ip_filters(&mut expected_config).unwrap();
                    let expected_config = Value::Mapping(expected_config);
                    assert_eq!(
                        result["dns"], expected_config["dns"],
                        "{dns_override} {ipv6} {mode:?}"
                    );
                    assert_eq!(
                        result["rule-providers"], expected_config["rule-providers"],
                        "{dns_override} {ipv6} {mode:?}"
                    );
                    // Applying the same settings again must not grow or erase DNS fields.
                    let reapplied: Value = yaml_serde::from_str(
                        &runtime_config(&yaml_serde::to_string(&result).unwrap(), &settings)
                            .unwrap(),
                    )
                    .unwrap();
                    assert_eq!(reapplied, result);
                }
            }
        }
    }

    #[test]
    fn managed_dns_defaults_use_the_main_resolver_for_direct_connections() {
        for dns in ["", "\ndns: null", "\ndns: {}", "\ndns: {enable: false}"] {
            let raw = format!("proxies: []{dns}");
            let settings = Settings::default();
            assert_eq!(settings.dns_mode, DnsResolutionMode::SmartRealIp);
            assert!(!settings.fake_ip);
            assert!(settings.dns_anti_pollution);
            let result: Value =
                yaml_serde::from_str(&runtime_config(&raw, &settings).unwrap()).unwrap();
            assert_eq!(result["dns"]["enable"], true);
            assert_eq!(result["dns"]["enhanced-mode"], "redir-host");
            assert_eq!(
                result["dns"]["nameserver"],
                yaml_serde::to_value(dns::DEFAULT_DNS_NAMESERVERS).unwrap()
            );
            let dns_map = result["dns"].as_mapping().unwrap();
            assert!(!dns_map.contains_key(Value::from("direct-nameserver")));
            assert!(!dns_map.contains_key(Value::from("direct-nameserver-follow-policy")));

            let mut fake_ip_settings = Settings::default();
            fake_ip_settings.set_dns_mode(DnsResolutionMode::FakeIp);
            let fake_ip_result: Value =
                yaml_serde::from_str(&runtime_config(&raw, &fake_ip_settings).unwrap()).unwrap();
            assert_eq!(fake_ip_result["dns"]["enhanced-mode"], "fake-ip");
            assert_eq!(
                fake_ip_result["dns"]["nameserver"],
                yaml_serde::to_value(dns::DEFAULT_DNS_NAMESERVERS).unwrap()
            );
        }
    }

    #[test]
    fn ipv6_dns_wait_defaults_and_explicit_subscription_values_are_preserved() {
        for dns_override in [false, true] {
            for ipv6 in [false, true] {
                let settings = Settings {
                    dns_override,
                    ipv6,
                    ..Settings::default()
                };
                for (dns, expected) in [
                    ("{}", dns::DEFAULT_IPV6_TIMEOUT_MS),
                    ("{ipv6-timeout: 250}", 250),
                    ("{ipv6-timeout: 3000}", 3000),
                    ("{ipv6-timeout: 0}", 0),
                ] {
                    let raw = format!("proxies: []\ndns: {dns}\n");
                    let runtime: Value =
                        yaml_serde::from_str(&runtime_config(&raw, &settings).unwrap()).unwrap();
                    assert_eq!(
                        runtime["dns"]["ipv6-timeout"].as_u64(),
                        Some(u64::from(expected))
                    );
                    assert_eq!(runtime["dns"]["ipv6"], ipv6);
                }
            }
        }
    }

    #[test]
    fn fake_ip_switch_depends_on_dns_override_and_exclusions_are_validated_and_deduplicated() {
        let mut settings = Settings {
            dns_override: false,
            fake_ip: true,
            fake_ip_exclusions: vec![
                " +.fu021.shop ".into(),
                "DS.fu021.shop".into(),
                "+.fu021.shop".into(),
                String::new(),
            ],
            ..Settings::default()
        };
        settings.normalize();
        assert!(!settings.fake_ip);
        assert!(!settings.fake_ip_enabled());
        assert_eq!(
            settings.fake_ip_exclusions,
            vec!["+.fu021.shop".to_owned(), "DS.fu021.shop".to_owned()]
        );

        let parsed =
            parse_fake_ip_exclusions(" +.fu021.shop, ds.fu021.shop\n+.FU021.SHOP ").unwrap();
        assert_eq!(
            parsed,
            vec!["+.fu021.shop".to_owned(), "ds.fu021.shop".to_owned()]
        );
        for invalid in ["example.com:443", "*.", "*", "bad domain", ".example.com"] {
            assert!(parse_fake_ip_exclusions(invalid).is_err(), "{invalid}");
        }
        let too_many = (0..=FAKE_IP_EXCLUSION_LIMIT)
            .map(|index| format!("host{index}.example"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_fake_ip_exclusions(&too_many).is_err());

        let mut settings = Settings {
            fake_ip_exclusions: parsed,
            ..Settings::default()
        };
        settings.set_dns_mode(DnsResolutionMode::FakeIp);
        let runtime: Value = yaml_serde::from_str(
            &runtime_config(
                "proxies: []\ndns: {enable: true, enhanced-mode: fake-ip, nameserver: [9.9.9.9]}",
                &settings,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(runtime["dns"]["enhanced-mode"], "fake-ip");
        let filters = runtime["rule-providers"]["PEKO-FakeIP-Domains"]["payload"]
            .as_sequence()
            .unwrap();
        for domain in ["+.fu021.shop", "ds.fu021.shop"] {
            assert!(filters.contains(&Value::from(domain)));
        }

        let settings = Settings {
            dns_override: false,
            fake_ip: false,
            ..Settings::default()
        };
        let runtime: Value =
            yaml_serde::from_str(&runtime_config("proxies: []\ndns: null", &settings).unwrap())
                .unwrap();
        assert_eq!(runtime["dns"]["enhanced-mode"], "redir-host");

        // A stale settings file may still carry fake_ip=true with the override
        // off. Runtime generation must not honor it.
        let settings = Settings {
            dns_override: false,
            fake_ip: true,
            ..Settings::default()
        };
        let runtime: Value = yaml_serde::from_str(
            &runtime_config(
                "proxies: []\ndns: {enable: true, enhanced-mode: fake-ip, nameserver: [9.9.9.9]}",
                &settings,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(runtime["dns"]["enhanced-mode"], "redir-host");

        let settings = Settings {
            fake_ip: false,
            ..Settings::default()
        };
        let runtime: Value = yaml_serde::from_str(
            &runtime_config(
                "proxies: []\ndns: {enable: true, enhanced-mode: fake-ip, nameserver: [9.9.9.9], fake-ip-filter: ['custom.test']}",
                &settings,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(runtime["dns"]["enhanced-mode"], "redir-host");
        assert_eq!(runtime["dns"]["nameserver"][0], "9.9.9.9");
        assert_eq!(
            runtime["dns"]["fake-ip-filter"],
            yaml_serde::to_value(["custom.test"]).unwrap(),
            "disabling Fake-IP must not append real-IP exceptions"
        );
    }

    #[test]
    fn old_settings_with_dns_override_off_load_with_fake_ip_disabled() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::at(directory.path().to_owned()).unwrap();
        std::fs::write(
            directory.path().join("settings.json"),
            r#"{"dns_override":false,"fake_ip":true}"#,
        )
        .unwrap();
        let loaded = store.load_settings().unwrap();
        assert!(!loaded.dns_override);
        assert!(!loaded.fake_ip);
        assert!(!loaded.dns_anti_pollution);
        assert_eq!(loaded.dns_mode, DnsResolutionMode::SmartRealIp);
        assert!(!loaded.fake_ip_enabled());
    }

    #[test]
    fn dns_resolution_mode_parse_sync_and_legacy_settings_upgrades() {
        assert_eq!(DnsResolutionMode::default(), DnsResolutionMode::SmartRealIp);
        assert_eq!(DnsResolutionMode::ALL.len(), 2);
        for (raw, expected) in [
            ("smart-real-ip", DnsResolutionMode::SmartRealIp),
            ("SMART_REAL_IP", DnsResolutionMode::SmartRealIp),
            (" real-ip ", DnsResolutionMode::SmartRealIp),
            ("redir-host", DnsResolutionMode::SmartRealIp),
            ("hybrid-fake-ip", DnsResolutionMode::FakeIp),
            ("hybrid_fake_ip", DnsResolutionMode::FakeIp),
            ("hybrid", DnsResolutionMode::FakeIp),
            ("global-fake-ip", DnsResolutionMode::FakeIp),
            ("global_fake_ip", DnsResolutionMode::FakeIp),
            ("fake-ip", DnsResolutionMode::FakeIp),
        ] {
            assert_eq!(DnsResolutionMode::parse(raw), Some(expected), "{raw}");
        }
        assert_eq!(DnsResolutionMode::parse("invalid"), None);
        for mode in DnsResolutionMode::ALL {
            assert_eq!(DnsResolutionMode::parse(mode.as_str()), Some(mode));
            assert_eq!(mode.is_default(), mode == DnsResolutionMode::SmartRealIp);
            assert!(!mode.label(Language::SimplifiedChinese).is_empty());
            assert!(!mode.label(Language::English).is_empty());
            assert!(!mode.description(Language::SimplifiedChinese).is_empty());
            assert!(!mode.description(Language::English).is_empty());
        }

        let mut settings = Settings {
            fake_ip_exclusions: vec!["+.custom.example".into()],
            fake_ip_disabled_defaults: vec!["+.tailscale.com".into()],
            fake_ip_filter_preset: FakeIpFilterPreset::DustinWinLite,
            fake_ip_exclude_cn: true,
            fake_ip_exclude_private: false,
            ..Settings::default()
        };
        assert_eq!(settings.dns_mode, DnsResolutionMode::SmartRealIp);
        assert!(!settings.fake_ip);
        assert!(settings.dns_anti_pollution);

        settings.set_dns_mode(DnsResolutionMode::FakeIp);
        assert_eq!(settings.dns_mode, DnsResolutionMode::FakeIp);
        assert!(settings.fake_ip);
        assert!(settings.fake_ip_exclude_cn);
        assert!(!settings.fake_ip_exclude_private);
        assert!(!settings.dns_anti_pollution);
        assert_eq!(settings.effective_dns_mode(), DnsResolutionMode::FakeIp);

        settings.set_dns_mode(DnsResolutionMode::SmartRealIp);
        assert_eq!(settings.dns_mode, DnsResolutionMode::SmartRealIp);
        assert!(!settings.fake_ip);
        assert!(settings.dns_anti_pollution);
        assert_eq!(
            settings.effective_dns_mode(),
            DnsResolutionMode::SmartRealIp
        );
        assert!(settings.fake_ip_exclude_cn);
        assert!(!settings.fake_ip_exclude_private);
        assert_eq!(settings.fake_ip_exclusions, ["+.custom.example"]);
        assert_eq!(settings.fake_ip_disabled_defaults, ["+.tailscale.com"]);
        assert_eq!(
            settings.fake_ip_filter_preset,
            FakeIpFilterPreset::DustinWinLite
        );

        // Legacy serde values map to FakeIp without losing exclusion toggles.
        let directory = tempfile::tempdir().unwrap();
        let store = Store::at(directory.path().to_owned()).unwrap();

        for raw_mode in ["global-fake-ip", "hybrid-fake-ip"] {
            let parsed: Settings = serde_json::from_str(&format!(
                r#"{{"dns_override":true,"dns_mode":"{raw_mode}","fake_ip":true,"fake_ip_exclude_cn":true,"fake_ip_exclude_private":true}}"#
            ))
            .unwrap();
            assert_eq!(parsed.dns_mode, DnsResolutionMode::FakeIp);
            assert!(parsed.fake_ip_exclude_cn && parsed.fake_ip_exclude_private);
        }

        std::fs::write(
            directory.path().join("settings.json"),
            r#"{"dns_override":true,"fake_ip":true}"#,
        )
        .unwrap();
        let legacy_global = store.load_settings().unwrap();
        assert!(legacy_global.dns_override);
        assert!(legacy_global.fake_ip);
        assert!(!legacy_global.dns_anti_pollution);
        assert_eq!(legacy_global.dns_mode, DnsResolutionMode::FakeIp);

        std::fs::write(
            directory.path().join("settings.json"),
            r#"{"dns_override":true,"fake_ip":true,"fake_ip_exclude_cn":true,"fake_ip_exclude_private":true}"#,
        )
        .unwrap();
        let legacy_hybrid = store.load_settings().unwrap();
        assert!(legacy_hybrid.dns_override);
        assert!(legacy_hybrid.fake_ip);
        assert!(!legacy_hybrid.dns_anti_pollution);
        assert_eq!(legacy_hybrid.dns_mode, DnsResolutionMode::FakeIp);
        assert!(legacy_hybrid.fake_ip_exclude_cn && legacy_hybrid.fake_ip_exclude_private);

        std::fs::write(directory.path().join("settings.json"), r#"{}"#).unwrap();
        let fresh = store.load_settings().unwrap();
        assert!(fresh.dns_override);
        assert!(!fresh.fake_ip);
        assert!(fresh.dns_anti_pollution);
        assert_eq!(fresh.dns_mode, DnsResolutionMode::SmartRealIp);
    }

    #[test]
    fn fake_ip_sources_merge_and_defaults_do_not_consume_the_custom_limit() {
        let mut settings = Settings {
            fake_ip_exclusions: vec!["LOCALHOST".into()],
            ..Settings::default()
        };
        let entries = settings.fake_ip_exclusion_entries();
        assert_eq!(entries.len(), DEFAULT_FAKE_IP_EXCLUSIONS.len());
        assert!(entries[0].custom && entries[0].dns_override);
        assert_eq!(entries[0].domain, "LOCALHOST");
        assert!(settings.add_fake_ip_exclusions(&["+.LAN".into()]).is_err());
        let values: Vec<_> = (1..FAKE_IP_EXCLUSION_LIMIT)
            .map(|index| format!("host{index}.example"))
            .collect();
        settings.add_fake_ip_exclusions(&values).unwrap();
        assert_eq!(settings.fake_ip_exclusions.len(), FAKE_IP_EXCLUSION_LIMIT);
        let before = settings.fake_ip_exclusions.clone();
        assert!(
            settings
                .add_fake_ip_exclusions(&["overflow.example".into()])
                .is_err()
        );
        assert_eq!(settings.fake_ip_exclusions, before);
        assert!(
            settings
                .remove_fake_ip_exclusion("missing.example")
                .is_err()
        );
        assert_eq!(settings.fake_ip_exclusions, before);
    }

    #[test]
    fn fake_ip_default_removal_survives_reload_and_restore_keeps_custom_and_subscription_filters() {
        for (mode, original_filter) in [
            ("blacklist", "subscription.example"),
            ("whitelist", "+.subscription.example"),
            ("rule", "DOMAIN,subscription.example,real-ip"),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let store = Store::at(directory.path().to_owned()).unwrap();
            let raw = format!(
                "proxies: []\ndns:\n  enhanced-mode: fake-ip\n  fake-ip-filter-mode: {mode}\n  fake-ip-filter: ['{original_filter}']\n"
            );
            let path = directory.path().join("subscription.yaml");
            std::fs::write(&path, &raw).unwrap();
            let mut settings = Settings {
                fake_ip_exclusions: vec!["+.user.example".into(), "+.TAILSCALE.COM".into()],
                ..Settings::default()
            };
            settings.set_dns_mode(DnsResolutionMode::FakeIp);
            settings
                .remove_fake_ip_exclusion("+.TAILSCALE.COM")
                .unwrap();
            assert_eq!(settings.fake_ip_disabled_defaults, ["+.tailscale.com"]);
            assert_eq!(settings.fake_ip_exclusions, ["+.user.example"]);
            store.save_settings(&settings).unwrap();
            let mut loaded = store.load_settings().unwrap();
            assert_eq!(
                loaded.fake_ip_disabled_defaults,
                settings.fake_ip_disabled_defaults
            );
            let config: Value =
                yaml_serde::from_str(&runtime_config(&raw, &loaded).unwrap()).unwrap();
            let bypasses = |config: &Value, pattern: &str| {
                if mode == "blacklist" {
                    config["rule-providers"]["PEKO-FakeIP-Domains"]["payload"]
                        .as_sequence()
                        .unwrap()
                        .contains(&Value::from(pattern))
                } else {
                    config["dns"]["response-rules"]
                        .as_sequence()
                        .unwrap()
                        .iter()
                        .any(|rule| rule["match"] == pattern && rule["action"] == "forward")
                }
            };
            assert!(bypasses(&config, "+.user.example"));
            assert!(!bypasses(&config, "+.tailscale.com"));
            if mode != "whitelist" {
                assert!(bypasses(&config, "subscription.example"));
            } else {
                assert!(
                    yaml_serde::to_string(&config["rule-providers"])
                        .unwrap()
                        .contains(original_filter)
                );
            }

            loaded.restore_fake_ip_defaults().unwrap();
            loaded.restore_fake_ip_defaults().unwrap();
            assert_eq!(loaded.fake_ip_exclusions, ["+.user.example"]);
            store.save_settings(&loaded).unwrap();
            let restored: Value = yaml_serde::from_str(
                &runtime_config(&raw, &store.load_settings().unwrap()).unwrap(),
            )
            .unwrap();
            assert!(bypasses(&restored, "+.tailscale.com"));
            assert_eq!(std::fs::read_to_string(path).unwrap(), raw);
        }
    }

    #[test]
    fn removing_a_default_does_not_remove_the_subscriptions_own_copy() {
        let raw = "proxies: []\ndns: {fake-ip-filter: ['+.tailscale.com']}\n";
        let mut settings = Settings::default();
        settings.set_dns_mode(DnsResolutionMode::FakeIp);
        settings
            .remove_fake_ip_exclusion("+.tailscale.com")
            .unwrap();
        let result: Value = yaml_serde::from_str(&runtime_config(raw, &settings).unwrap()).unwrap();
        assert!(
            result["rule-providers"]["PEKO-FakeIP-Domains"]["payload"]
                .as_sequence()
                .unwrap()
                .contains(&Value::from("+.tailscale.com"))
        );
    }

    #[test]
    fn disabled_dns_override_disables_subscription_fake_ip_but_preserves_other_dns_fields() {
        let raw = "proxies: []\ndns: {enable: true, enhanced-mode: fake-ip, nameserver: [9.9.9.9], fake-ip-filter-mode: whitelist, fake-ip-filter: ['*']}\n";
        let settings = Settings {
            dns_override: false,
            ..Settings::default()
        };
        let result: Value = yaml_serde::from_str(&runtime_config(raw, &settings).unwrap()).unwrap();
        assert_eq!(result["dns"]["enhanced-mode"], "redir-host");
        assert_eq!(result["dns"]["fake-ip-filter-mode"], "whitelist");
        assert_eq!(
            result["dns"]["fake-ip-filter"],
            yaml_serde::to_value(["*"]).unwrap()
        );
        assert_eq!(result["dns"]["nameserver"][0], "9.9.9.9");
        assert!(result["rule-providers"].is_null());
    }

    #[test]
    fn dns_fallback_and_saved_preferences_survive_relaunch() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::at(tmp.path().to_owned()).unwrap();
        let settings = Settings {
            dns_override: false,
            ipv6: false,
            udp: false,
            ..Settings::default()
        };
        store.save_settings(&settings).unwrap();
        let loaded = store.load_settings().unwrap();
        assert!(!loaded.dns_override);
        assert!(!loaded.ipv6);
        assert!(!loaded.udp);
        for raw in [
            "proxies: []",
            "proxies: []\ndns: null",
            "proxies: []\ndns: {}",
        ] {
            let result: Value =
                yaml_serde::from_str(&runtime_config(raw, &loaded).unwrap()).unwrap();
            assert_eq!(result["dns"]["enable"].as_bool(), Some(true));
            assert_eq!(result["dns"]["enhanced-mode"].as_str(), Some("redir-host"));
            assert_eq!(result["dns"]["ipv6"].as_bool(), Some(false));
            assert_eq!(result["ipv6"].as_bool(), Some(false));
            assert_eq!(result["dns"]["nameserver"].as_sequence().unwrap().len(), 2);
        }
        for raw in ["proxies: []\ndns: invalid", "proxies: []\ndns: []"] {
            assert!(runtime_config(raw, &loaded).is_err());
        }
    }

    #[test]
    fn additional_rules_have_priority_without_changing_subscription_fallbacks() {
        let raw = "proxies: []\nproxy-groups: [{name: Proxy, type: select, proxies: [DIRECT]}]\nrules:\n  - MATCH,DIRECT\n  - GEOSITE,cn,DIRECT\n  - DOMAIN,example.test,DIRECT\n  - MATCH,Proxy\n";
        let settings = Settings {
            rule_overrides: RuleOverrides { enabled: [true; 5] },
            ..Settings::default()
        };
        let config: Value = yaml_serde::from_str(&runtime_config(raw, &settings).unwrap()).unwrap();
        let rules = config["rules"].as_sequence().unwrap();
        let expected: Vec<_> = SUBSCRIPTION_RULES
            .into_iter()
            .filter(|rule| *rule != "GEOSITE,CN,DIRECT")
            .chain([
                "MATCH,DIRECT",
                "GEOSITE,cn,DIRECT",
                "DOMAIN,example.test,DIRECT",
                "MATCH,Proxy",
            ])
            .map(Value::from)
            .collect();
        assert_eq!(*rules, expected);
        let again = runtime_config(&yaml_serde::to_string(&config).unwrap(), &settings).unwrap();
        assert_eq!(
            yaml_serde::from_str::<Value>(&again).unwrap()["rules"],
            config["rules"]
        );
        let original: Value = yaml_serde::from_str(raw).unwrap();
        let disabled: Value =
            yaml_serde::from_str(&runtime_config(raw, &Settings::default()).unwrap()).unwrap();
        assert_eq!(disabled["rules"], original["rules"]);
    }

    #[test]
    fn subscription_rules_already_present_are_unchanged_by_toggles() {
        for (index, rule) in SUBSCRIPTION_RULES.iter().enumerate() {
            let existing = rule.to_ascii_lowercase().replace(',', " , ");
            let raw = format!(
                "proxies: []\nrules:\n  - DOMAIN,example.test,DIRECT\n  - {existing}\n  - MATCH,DIRECT\n"
            );
            let original: Value = yaml_serde::from_str(&raw).unwrap();
            for enabled in [true, false] {
                let mut settings = Settings::default();
                settings.rule_overrides.enabled[index] = enabled;
                let config: Value =
                    yaml_serde::from_str(&runtime_config(&raw, &settings).unwrap()).unwrap();
                assert_eq!(config["rules"], original["rules"]);
            }
        }
        let raw = format!(
            "proxies: []\nrules:\n  - {}\n  - MATCH,DIRECT\n",
            SUBSCRIPTION_RULES.join("\n  - ")
        );
        let original: Value = yaml_serde::from_str(&raw).unwrap();
        let settings = Settings {
            rule_overrides: RuleOverrides { enabled: [true; 5] },
            ..Settings::default()
        };
        let config: Value =
            yaml_serde::from_str(&runtime_config(&raw, &settings).unwrap()).unwrap();
        assert_eq!(config["rules"], original["rules"]);
        // LAN has a different address range and must not suppress Private.
        let raw = "proxies: []\nrules: [\"GEOIP,LAN,DIRECT,no-resolve\", \"MATCH,DIRECT\"]";
        let mut settings = Settings::default();
        settings.rule_overrides.enabled[2] = true;
        let config: Value = yaml_serde::from_str(&runtime_config(raw, &settings).unwrap()).unwrap();
        assert_eq!(
            config["rules"][0].as_str(),
            Some("GEOIP,Private,DIRECT,no-resolve")
        );
        assert_eq!(
            config["rules"][1].as_str(),
            Some("GEOIP,LAN,DIRECT,no-resolve")
        );
        assert_eq!(config["rules"].as_sequence().unwrap().len(), 3);
    }

    #[test]
    fn individual_rules_preserve_existing_fallback_and_reject_invalid_rule_lists() {
        let raw = "proxies: []\nrules:\n  - DOMAIN,example.test,DIRECT\n  - MATCH,DIRECT\n";
        for (index, rule) in SUBSCRIPTION_RULES.iter().enumerate() {
            let mut settings = Settings::default();
            settings.rule_overrides.enabled[index] = true;
            let value: Value =
                yaml_serde::from_str(&runtime_config(raw, &settings).unwrap()).unwrap();
            assert_eq!(value["rules"][0].as_str(), Some(*rule));
            assert_eq!(value["rules"][2].as_str(), Some("MATCH,DIRECT"));
        }
        let settings = Settings {
            rule_overrides: RuleOverrides { enabled: [true; 5] },
            ..Settings::default()
        };
        assert!(runtime_config("proxies: []\nrules: invalid", &settings).is_err());
        assert!(runtime_config("proxies: []\nrules: [123]", &settings).is_err());
        let empty: Value =
            yaml_serde::from_str(&runtime_config("proxies: []", &settings).unwrap()).unwrap();
        assert_eq!(empty["rules"].as_sequence().unwrap().len(), 5);
    }

    #[test]
    fn saved_modes_survive_reload_and_control_startup_config() {
        use crate::model::ProxyMode;
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::at(tmp.path().to_owned()).unwrap();
        for run_mode in ["rule", "global", "direct"] {
            for proxy_mode in [
                ProxyMode::Off,
                ProxyMode::System,
                ProxyMode::Tun,
                ProxyMode::Pac,
            ] {
                let settings = Settings {
                    run_mode: run_mode.into(),
                    proxy_mode,
                    ..Settings::default()
                };
                store.save_settings(&settings).unwrap();
                let loaded = store.load_settings().unwrap();
                assert_eq!(loaded.run_mode, run_mode);
                assert_eq!(loaded.proxy_mode, proxy_mode);
                let config: Value =
                    yaml_serde::from_str(&runtime_config("proxies: []", &loaded).unwrap()).unwrap();
                assert_eq!(config["mode"].as_str(), Some(run_mode));
                // TUN is only restored after startup health checks and permission handling.
                assert_eq!(config["tun"]["enable"].as_bool(), Some(false));
            }
        }
        let invalid = Settings {
            run_mode: "invalid".into(),
            ..Settings::default()
        };
        assert!(store.save_settings(&invalid).is_err());
        assert_eq!(store.load_settings().unwrap().run_mode, "direct");
    }

    #[test]
    fn subscription_cannot_expose_controller_or_enable_tun() {
        let raw = "proxies: []\nexternal-controller: 0.0.0.0:9090\nexternal-ui: ui\nlisteners: [{name: evil}]\nallow-lan: true\ntun: {enable: true}\ntunnels: ['tcp/udp,0.0.0.0:5555,example.invalid:443,DIRECT']\nexternal-doh-server: ':443'\ndns: {listen: '0.0.0.0:53', nameserver: [1.1.1.1]}\niptables: {enable: true}\nntp: {enable: true, write-to-system: true}\n";
        let settings = Settings::default();
        let result: Value = yaml_serde::from_str(&runtime_config(raw, &settings).unwrap()).unwrap();
        assert_eq!(
            result["external-controller"].as_str(),
            Some("127.0.0.1:9090")
        );
        assert_eq!(result["tun"]["enable"].as_bool(), Some(false));
        assert_eq!(result["allow-lan"].as_bool(), Some(false));
        assert!(result["listeners"].is_null());
        assert!(result["external-ui"].is_null());
        assert!(result["tunnels"].is_null());
        assert!(result["external-doh-server"].is_null());
        assert!(result["dns"]["listen"].is_null());
        assert!(result["iptables"].is_null());
        assert_eq!(result["ntp"]["write-to-system"], false);
        let settings = Settings {
            dns_override: false,
            ..settings.clone()
        };
        let without_override: Value =
            yaml_serde::from_str(&runtime_config(raw, &settings).unwrap()).unwrap();
        assert!(without_override["dns"]["listen"].is_null());
        assert_eq!(without_override["dns"]["nameserver"][0], "1.1.1.1");
        assert_eq!(result["geo-auto-update"].as_bool(), Some(false));
        assert_eq!(
            result["geox-url"]["geoip"].as_str(),
            Some("http://127.0.0.1:1/offline")
        );
        assert_eq!(result["secret"].as_str(), Some(settings.secret.as_str()));
    }
    #[test]
    fn protection_marks_settings_read_only_and_removes_the_direct_download_listener() {
        use crate::claude_check::protection::{Previous, Protection};
        let profile_id = uuid::Uuid::new_v4().to_string();
        let mut settings = Settings {
            direct_download_port: 45678,
            active_profile: Some(profile_id.clone()),
            ..Default::default()
        };
        assert_eq!(settings.download_ports().direct, 45678);
        assert!(settings.require_mutable().is_ok());
        settings.claude_protection = Some(std::sync::Arc::new(Protection::new(
            profile_id,
            "node".into(),
            Previous {
                mode: "rule".into(),
                proxy_mode: crate::model::ProxyMode::Off,
                selectors: Default::default(),
            },
        )));
        assert!(settings.require_mutable().is_err());
        assert_eq!(settings.download_ports().direct, 0);
        let runtime: Value = yaml_serde::from_str(
            &runtime_config("proxies: []\nrules: [MATCH,DIRECT]\n", &settings).unwrap(),
        )
        .unwrap();
        assert!(runtime["listeners"].is_null());
    }

    #[test]
    fn rejects_node_links_and_invalid_ports() {
        assert!(parse_profile("ss://example").is_err());
        let settings = Settings {
            mixed_port: Settings::default().controller_port,
            ..Settings::default()
        };
        assert!(runtime_config("proxies: []", &settings).is_err());
    }

    #[test]
    fn download_listener_forces_direct_and_replaces_subscription_listeners() {
        let mut settings = Settings::default();
        let listener = reserve_controller(0, settings.mixed_port).unwrap();
        settings.direct_download_port = listener.local_addr().unwrap().port();
        let raw = "proxies: []\nlisteners: [{name: untrusted, type: mixed, port: 8888, listen: '0.0.0.0'}]\ndns: {direct-nameserver: ['https://dns.example.test/dns-query#BadNode'], direct-nameserver-follow-policy: true}\n";
        for mode in ["rule", "global", "direct"] {
            settings.run_mode = mode.into();
            let runtime: Value =
                yaml_serde::from_str(&runtime_config(raw, &settings).unwrap()).unwrap();
            let listeners = runtime["listeners"].as_sequence().unwrap();
            assert_eq!(listeners.len(), 1);
            assert_eq!(listeners[0]["listen"].as_str(), Some("127.0.0.1"));
            assert_eq!(listeners[0]["proxy"].as_str(), Some("DIRECT"));
            assert_eq!(
                listeners[0]["port"].as_u64(),
                Some(u64::from(settings.direct_download_port))
            );
            assert_eq!(
                runtime["dns"]["direct-nameserver-follow-policy"].as_bool(),
                Some(true)
            );
            assert_eq!(
                runtime["dns"]["direct-nameserver"][0].as_str(),
                Some("https://dns.example.test/dns-query#BadNode")
            );
        }
        settings.dns_override = false;
        let runtime: Value =
            yaml_serde::from_str(&runtime_config(raw, &settings).unwrap()).unwrap();
        assert_eq!(
            runtime["dns"]["direct-nameserver"][0].as_str(),
            Some("https://dns.example.test/dns-query#BadNode")
        );
        settings.direct_download_port = settings.mixed_port;
        assert!(runtime_config(raw, &settings).is_err());
    }
    #[test]
    fn atomic_storage_and_profile_ids() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::at(tmp.path().to_owned()).unwrap();
        let mut settings = store.load_settings().unwrap();
        settings.dark = false;
        store.save_settings(&settings).unwrap();
        assert!(!store.load_settings().unwrap().dark);
        assert!(store.profile_path("../../settings").is_err());
    }

    #[test]
    fn proxy_selection_persists_combined_modes_and_omits_single_modes() {
        use crate::model::{ProxyMode, ProxySelection};
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::at(tmp.path().to_owned()).unwrap();
        let mut settings = store.load_settings().unwrap();
        assert_eq!(settings.proxy_selection(), ProxySelection::off());
        assert!(
            serde_json::to_value(&settings)
                .unwrap()
                .get("proxy_selection")
                .is_none()
        );

        for mode in [
            ProxyMode::System,
            ProxyMode::Tun,
            ProxyMode::Pac,
            ProxyMode::Off,
        ] {
            settings.set_proxy_selection(ProxySelection::from_legacy(mode));
            assert_eq!(settings.proxy_mode, mode);
            assert!(settings.proxy_selection.is_none());
            assert_eq!(
                settings.proxy_selection(),
                ProxySelection::from_legacy(mode)
            );
        }

        let tun_system = ProxySelection {
            system_proxy: true,
            tun: true,
            pac: false,
        };
        settings.set_proxy_selection(tun_system);
        assert_eq!(settings.proxy_mode, ProxyMode::Tun);
        assert_eq!(settings.proxy_selection, Some(tun_system));
        store.save_settings(&settings).unwrap();
        let loaded = store.load_settings().unwrap();
        assert_eq!(loaded.proxy_selection(), tun_system);
        assert_eq!(loaded.proxy_mode, ProxyMode::Tun);

        let tun_pac = ProxySelection {
            system_proxy: false,
            tun: true,
            pac: true,
        };
        settings.set_proxy_selection(tun_pac);
        store.save_settings(&settings).unwrap();
        let loaded = store.load_settings().unwrap();
        assert_eq!(loaded.proxy_selection(), tun_pac);
    }

    #[test]
    fn auto_switch_policy_presets_tune_automatic_groups_without_breaking_select_or_higher_floors() {
        let raw = "proxies:\n  - {name: node-a, type: direct}\n  - {name: node-b, type: direct}\nproxy-groups:\n  - {name: AutoMain, type: auto, proxies: [node-a, node-b]}\n  - {name: Latency, type: url-test, tolerance: 50, proxies: [node-a, node-b]}\n  - {name: HighFloor, type: url-test, tolerance: 300, proxies: [node-a, node-b]}\n  - {name: FallbackMain, type: fallback, proxies: [node-a, node-b]}\n  - {name: Manual, type: select, proxies: [node-a, node-b]}\nrules:\n  - MATCH,AutoMain\n";

        let balanced = Settings::default();
        assert_eq!(balanced.auto_switch_policy, AutoSwitchPolicy::Balanced);
        let balanced_yaml: Value =
            yaml_serde::from_str(&runtime_config(raw, &balanced).unwrap()).unwrap();
        assert_eq!(balanced_yaml["switch-strategy"], Value::from("balanced"));
        let groups = balanced_yaml["proxy-groups"].as_sequence().unwrap();
        assert_eq!(groups[0]["dial-failover"], Value::from(true));
        assert_eq!(groups[0]["hedge-dial"], Value::from(false));
        assert_eq!(groups[0]["tolerance"], Value::from(120u64));
        assert_eq!(groups[0]["min-stay"], Value::from(180u64));
        assert_eq!(groups[0]["promotion-streak"], Value::from(3u64));
        assert_eq!(groups[1]["tolerance"], Value::from(120u64));
        assert_eq!(groups[1]["hedge-dial"], Value::from(false));
        assert_eq!(groups[2]["tolerance"], Value::from(300u64));
        assert_eq!(groups[3]["dial-failover"], Value::from(true));
        assert!(groups[4].get("dial-failover").is_none());

        let conservative = Settings {
            auto_switch_policy: AutoSwitchPolicy::Conservative,
            ..Settings::default()
        };
        let conservative_yaml: Value =
            yaml_serde::from_str(&runtime_config(raw, &conservative).unwrap()).unwrap();
        assert_eq!(
            conservative_yaml["switch-strategy"],
            Value::from("conservative")
        );
        let groups = conservative_yaml["proxy-groups"].as_sequence().unwrap();
        assert_eq!(groups[0]["tolerance"], Value::from(200u64));
        assert_eq!(groups[0]["min-stay"], Value::from(300u64));
        assert_eq!(groups[0]["promotion-streak"], Value::from(4u64));
        assert_eq!(groups[0]["slow-throughput-kbps"], Value::from(0.0));
        assert_eq!(groups[1]["tolerance"], Value::from(200u64));

        let sensitive = Settings {
            auto_switch_policy: AutoSwitchPolicy::Sensitive,
            ..Settings::default()
        };
        let sensitive_yaml: Value =
            yaml_serde::from_str(&runtime_config(raw, &sensitive).unwrap()).unwrap();
        assert_eq!(sensitive_yaml["switch-strategy"], Value::from("sensitive"));
        let groups = sensitive_yaml["proxy-groups"].as_sequence().unwrap();
        assert_eq!(groups[0]["hedge-dial"], Value::from(true));
        assert_eq!(groups[0]["tolerance"], Value::from(50u64));
        assert_eq!(groups[0]["min-stay"], Value::from(60u64));
        assert_eq!(groups[0]["promotion-streak"], Value::from(2u64));
        assert_eq!(groups[1]["hedge-dial"], Value::from(true));
        assert_eq!(groups[1]["hedge-delay-ms"], Value::from(500u64));
        assert_eq!(groups[2]["tolerance"], Value::from(50u64));

        let classic = Settings {
            auto_switch_policy: AutoSwitchPolicy::Classic,
            ..Settings::default()
        };
        let classic_yaml: Value =
            yaml_serde::from_str(&runtime_config(raw, &classic).unwrap()).unwrap();
        assert_eq!(classic_yaml["switch-strategy"], Value::from("classic"));
        let groups = classic_yaml["proxy-groups"].as_sequence().unwrap();
        assert_eq!(groups[0]["dial-failover"], Value::from(false));
        assert_eq!(groups[0]["hedge-dial"], Value::from(false));
        assert_eq!(groups[1]["dial-failover"], Value::from(false));
        assert_eq!(groups[1]["hedge-dial"], Value::from(false));
        assert_eq!(groups[1]["tolerance"], Value::from(50u64));
        assert_eq!(groups[3]["dial-failover"], Value::from(false));
    }

    #[test]
    fn group_auto_switch_policy_overrides_emit_per_group_strategy_and_respect_bounds() {
        let raw = "proxies:\n  - {name: node-a, type: direct}\n  - {name: node-b, type: direct}\nproxy-groups:\n  - {name: AutoMain, type: auto, proxies: [node-a, node-b]}\n  - {name: Latency, type: url-test, tolerance: 50, proxies: [node-a, node-b]}\n  - {name: FallbackMain, type: fallback, switch-strategy: sensitive, proxies: [node-a, node-b]}\n  - {name: Manual, type: select, proxies: [node-a, node-b]}\n  - {name: LB, type: load-balance, proxies: [node-a, node-b]}\nrules:\n  - MATCH,AutoMain\n";

        let mut settings = Settings::default();
        assert!(
            settings.set_group_auto_switch_policy("AutoMain", Some(AutoSwitchPolicy::Conservative))
        );
        assert!(
            !settings
                .set_group_auto_switch_policy("AutoMain", Some(AutoSwitchPolicy::Conservative))
        );
        assert!(
            settings.set_group_auto_switch_policy("Latency", Some(AutoSwitchPolicy::Sensitive))
        );
        assert!(!settings.set_group_auto_switch_policy("   ", Some(AutoSwitchPolicy::Classic)));
        settings.validate().unwrap();

        let yaml: Value = yaml_serde::from_str(&runtime_config(raw, &settings).unwrap()).unwrap();
        assert_eq!(yaml["switch-strategy"], Value::from("balanced"));
        let groups = yaml["proxy-groups"].as_sequence().unwrap();
        assert_eq!(groups[0]["switch-strategy"], Value::from("conservative"));
        assert_eq!(groups[0]["tolerance"], Value::from(200u64));
        assert_eq!(groups[0]["min-stay"], Value::from(300u64));
        assert_eq!(groups[1]["switch-strategy"], Value::from("sensitive"));
        assert_eq!(groups[1]["hedge-dial"], Value::from(true));
        assert!(groups[2].get("switch-strategy").is_none());
        assert_eq!(groups[2]["hedge-dial"], Value::from(false));
        assert!(groups[3].get("switch-strategy").is_none());
        assert!(groups[3].get("dial-failover").is_none());
        assert!(groups[4].get("switch-strategy").is_none());
        assert!(groups[4].get("dial-failover").is_none());

        assert!(settings.set_group_auto_switch_policy("Latency", None));
        assert!(!settings.set_group_auto_switch_policy("Latency", None));
        let reset_yaml: Value =
            yaml_serde::from_str(&runtime_config(raw, &settings).unwrap()).unwrap();
        assert!(
            reset_yaml["proxy-groups"][1]
                .get("switch-strategy")
                .is_none()
        );
        assert_eq!(
            reset_yaml["proxy-groups"][1]["hedge-dial"],
            Value::from(false)
        );

        let mut invalid_blank = Settings::default();
        invalid_blank
            .group_auto_switch_policies
            .insert("   ".into(), AutoSwitchPolicy::Classic);
        assert!(invalid_blank.validate().is_err());
        invalid_blank.normalize();
        assert!(invalid_blank.group_auto_switch_policies.is_empty());
        invalid_blank.validate().unwrap();

        let mut too_many = Settings::default();
        for index in 0..=GROUP_AUTO_SWITCH_POLICY_LIMIT {
            too_many
                .group_auto_switch_policies
                .insert(format!("Group-{index}"), AutoSwitchPolicy::Balanced);
        }
        assert!(too_many.validate().is_err());

        assert_eq!(
            AutoSwitchPolicy::parse_override("", Language::English),
            Some(None)
        );
        assert_eq!(
            AutoSwitchPolicy::parse_override("Follow global", Language::English),
            Some(None)
        );
        assert_eq!(
            AutoSwitchPolicy::parse_override("跟随全局", Language::SimplifiedChinese),
            Some(None)
        );
        assert_eq!(
            AutoSwitchPolicy::parse_override("稳健", Language::SimplifiedChinese),
            Some(Some(AutoSwitchPolicy::Conservative))
        );
    }
}

#[cfg(test)]
mod bounded_profile_tests {
    use super::*;
    #[test]
    fn profile_reader_accepts_boundary_and_rejects_oversized_files_before_reading() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.yaml");
        std::fs::write(&path, vec![b'a'; PROFILE_LIMIT]).unwrap();
        assert_eq!(read_profile(&path).unwrap().len(), PROFILE_LIMIT);
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(1024 * 1024 * 1024).unwrap();
        assert!(
            read_profile(&path)
                .unwrap_err()
                .to_string()
                .contains("10 MiB")
        );
    }

    #[test]
    fn traffic_stats_runtime_config_and_profile_labels_follow_settings() {
        let raw = "proxies:\n  - name: NodeA\n    type: http\n    server: 127.0.0.1\n    port: 8080\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [NodeA]\nrules:\n  - MATCH,Proxy\n";
        let mut settings = Settings::default();
        let off_yaml: Value =
            yaml_serde::from_str(&runtime_config(raw, &settings).unwrap()).unwrap();
        assert_eq!(off_yaml["find-process-mode"], Value::from("off"));
        assert_eq!(off_yaml["traffic-ledger"]["enable"], Value::from(false));

        settings.traffic_stats_enabled = true;
        settings.traffic_stats_record_hosts = false;
        settings.traffic_stats_record_apps = true;
        let on_yaml: Value = yaml_serde::from_str(
            &runtime_config_with_extensions(
                raw,
                &settings,
                None,
                false,
                None,
                None,
                None,
                Some("sub-123"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(on_yaml["find-process-mode"], Value::from("strict"));
        assert_eq!(on_yaml["traffic-ledger"]["enable"], Value::from(true));
        assert_eq!(on_yaml["traffic-ledger"]["hosts"], Value::from(false));
        assert_eq!(on_yaml["traffic-ledger"]["apps"], Value::from(true));
        assert_eq!(
            on_yaml["traffic-ledger"]["default-source"],
            Value::from("sub-123")
        );
        assert!(on_yaml["traffic-ledger"]["tz-offset"].as_i64().is_some());

        settings.traffic_stats_record_apps = false;
        let no_apps_yaml: Value =
            yaml_serde::from_str(&runtime_config(raw, &settings).unwrap()).unwrap();
        assert_eq!(no_apps_yaml["find-process-mode"], Value::from("off"));
        assert_eq!(no_apps_yaml["traffic-ledger"]["apps"], Value::from(false));

        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().to_owned()).unwrap();
        let profile = Profile {
            id: "sub-123".into(),
            name: "Main Sub".into(),
            source: "https://example.invalid".into(),
            updated: 1,
            usage: None,
            builtin: false,
            age_secret_key: None,
        };
        let labels = store.sync_traffic_profile_labels(&[profile]).unwrap();
        assert_eq!(labels.get("sub-123").map(String::as_str), Some("Main Sub"));
        let persisted = store.sync_traffic_profile_labels(&[]).unwrap();
        assert_eq!(
            persisted.get("sub-123").map(String::as_str),
            Some("Main Sub")
        );
    }

    #[test]
    fn browser_site_rules_beat_global_override_prepend_and_skip_missing_policies() {
        let raw = "proxies:\n  - name: NodeA\n    type: http\n    server: 127.0.0.1\n    port: 8080\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [NodeA]\nrules:\n  - DOMAIN,sub.example,Proxy\n  - MATCH,Proxy\n";
        let global_override = overrides::GlobalOverride::parse(
            "prepend-rules:\n  - DOMAIN-SUFFIX,github.com,Proxy\n",
        )
        .unwrap();
        let settings = Settings {
            browser_site_rules: vec![
                crate::rule_manager::BrowserSiteRule {
                    id: uuid::Uuid::new_v4().to_string(),
                    rule: "DOMAIN-SUFFIX,github.com,DIRECT".into(),
                    enabled: true,
                    target: None,
                    scope: crate::rule_manager::SiteRuleScope::Global,
                },
                crate::rule_manager::BrowserSiteRule {
                    id: uuid::Uuid::new_v4().to_string(),
                    rule: "DOMAIN-SUFFIX,only-sub.example,Proxy".into(),
                    enabled: true,
                    target: None,
                    scope: crate::rule_manager::SiteRuleScope::Global,
                },
                crate::rule_manager::BrowserSiteRule {
                    id: uuid::Uuid::new_v4().to_string(),
                    rule: "DOMAIN-SUFFIX,disabled.example,REJECT".into(),
                    enabled: false,
                    target: None,
                    scope: crate::rule_manager::SiteRuleScope::Global,
                },
            ],
            ..Settings::default()
        };

        let compiled: Value = yaml_serde::from_str(
            &runtime_config_with_extensions(
                raw,
                &settings,
                None,
                false,
                Some(&global_override),
                None,
                None,
                None,
            )
            .unwrap(),
        )
        .unwrap();
        let rules: Vec<&str> = compiled["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            rules,
            vec![
                "DOMAIN-SUFFIX,github.com,DIRECT",
                "DOMAIN-SUFFIX,only-sub.example,Proxy",
                "DOMAIN-SUFFIX,github.com,Proxy",
                "DOMAIN,sub.example,Proxy",
                "MATCH,Proxy",
            ]
        );

        let direct_only_raw = "proxies: []\nrules:\n  - MATCH,DIRECT\n";
        let builtin_compiled: Value = yaml_serde::from_str(
            &runtime_config_with_extensions(
                direct_only_raw,
                &settings,
                None,
                true,
                None,
                None,
                None,
                None,
            )
            .unwrap(),
        )
        .unwrap();
        let builtin_rules: Vec<&str> = builtin_compiled["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            builtin_rules,
            vec!["DOMAIN-SUFFIX,github.com,DIRECT", "MATCH,DIRECT"]
        );
    }

    #[test]
    fn browser_site_rules_synthesize_secondary_profile_and_node_targets() {
        use crate::application_rules::{Target, TargetKind};
        let primary_raw = "proxies:\n  - { name: P1, type: http, server: 127.0.0.1, port: 8080 }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [P1] }\nrules:\n  - MATCH,Proxy\n";
        let sec_raw = "proxies:\n  - { name: SecNode, type: http, server: 127.0.0.2, port: 8081 }\nproxy-groups:\n  - { name: SecGroup, type: select, proxies: [SecNode] }\nrules:\n  - MATCH,SecGroup\n";
        let sec_id = "22345678-1234-4234-8234-123456789abc";
        let sec_targets = crate::desktop_application_rules::targets_with_context(
            primary_raw,
            &[],
            &[multi_subscription::SecondaryProfile {
                id: sec_id,
                name: "SecSub",
                raw: sec_raw,
            }],
        )
        .unwrap();
        let profile_target = sec_targets
            .iter()
            .find(|t| t.kind == TargetKind::Profile && t.profile_id == sec_id)
            .cloned()
            .unwrap();
        let sec_node_target = sec_targets
            .iter()
            .find(|t| t.kind == TargetKind::Node && t.profile_id == sec_id && t.name == "SecNode")
            .cloned()
            .unwrap();

        let settings = Settings {
            browser_site_rules: vec![
                crate::rule_manager::BrowserSiteRule {
                    id: uuid::Uuid::new_v4().to_string(),
                    rule: "DOMAIN-SUFFIX,claude.ai,SecSub".into(),
                    enabled: true,
                    target: Some(profile_target),
                    scope: crate::rule_manager::SiteRuleScope::Global,
                },
                crate::rule_manager::BrowserSiteRule {
                    id: uuid::Uuid::new_v4().to_string(),
                    rule: "DOMAIN,api.openai.com,SecNode".into(),
                    enabled: true,
                    target: Some(Target {
                        kind: TargetKind::Node,
                        name: sec_node_target.name,
                        provider: String::new(),
                        fingerprint: sec_node_target.fingerprint,
                        profile_id: sec_id.into(),
                    }),
                    scope: crate::rule_manager::SiteRuleScope::Global,
                },
            ],
            ..Settings::default()
        };

        let compiled: Value = yaml_serde::from_str(
            &runtime_config_with_secondary(
                primary_raw,
                &settings,
                None,
                false,
                None,
                None,
                None,
                Some("11111111-1234-4234-8234-123456789abc"),
                &[multi_subscription::SecondaryProfile {
                    id: sec_id,
                    name: "SecSub",
                    raw: sec_raw,
                }],
            )
            .unwrap(),
        )
        .unwrap();

        let rules: Vec<&str> = compiled["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(rules.len(), 3);
        assert!(rules[0].starts_with("DOMAIN-SUFFIX,claude.ai,peko-sub-"));
        assert!(rules[0].ends_with("-entry"));
        assert!(rules[1].starts_with("DOMAIN,api.openai.com,peko-sub-"));
        assert!(rules[1].ends_with("-SecNode"));
        assert_eq!(rules[2], "MATCH,Proxy");
    }

    #[test]
    fn runtime_config_with_secondary_segments_splits_pinned_global_and_subscription_precisely() {
        use super::rule_sets::{
            Behavior, Binding, Format, RuleSet, RuleSetId, RuleSetSource, RuleSetView,
        };
        use crate::rule_manager::{BrowserSiteRule, RoutingPipelineOrder, SiteRuleScope};

        let raw = "proxies:\n  - { name: P1, type: http, server: 127.0.0.1, port: 8080 }\n\
                   proxy-groups:\n  - { name: Proxy, type: select, proxies: [P1] }\n\
                   rules:\n  - DOMAIN,sub.example,Proxy\n  - MATCH,Proxy\n";
        let global_override = overrides::GlobalOverride::parse(
            "prepend-rules:\n  - DOMAIN,override-pre.example,DIRECT\n\
             append-rules:\n  - DOMAIN,override-app.example,REJECT\n",
        )
        .unwrap();
        let set = RuleSet {
            id: RuleSetId(uuid::Uuid::from_u128(42)),
            label: "CustomSet".into(),
            source: RuleSetSource::LocalSnapshot,
            format: Format::Yaml,
            behavior: Behavior::Domain,
            revision: None,
            preset: None,
        };
        let bindings = [Binding {
            set_id: set.id,
            target: "Proxy".into(),
        }];
        let view = RuleSetView {
            sets: std::slice::from_ref(&set),
            bindings: &bindings,
        };
        let settings = Settings {
            routing_pipeline_order: RoutingPipelineOrder::AppDefaultBeforeGlobalSite,
            browser_site_rules: vec![
                BrowserSiteRule {
                    id: uuid::Uuid::from_u128(1).to_string(),
                    rule: "DOMAIN,global-1.example,DIRECT".into(),
                    enabled: true,
                    target: None,
                    scope: SiteRuleScope::Global,
                },
                BrowserSiteRule {
                    id: uuid::Uuid::from_u128(2).to_string(),
                    rule: "DOMAIN,app-only.example,REJECT".into(),
                    enabled: true,
                    target: None,
                    scope: SiteRuleScope::App {
                        app: "chrome.exe".into(),
                    },
                },
                BrowserSiteRule {
                    id: uuid::Uuid::from_u128(3).to_string(),
                    rule: "DOMAIN,pinned-1.example,REJECT".into(),
                    enabled: true,
                    target: None,
                    scope: SiteRuleScope::Pinned,
                },
            ],
            ..Settings::default()
        };

        let compiled = runtime_config_with_secondary_segments(
            raw,
            &settings,
            None,
            false,
            Some(&global_override),
            Some(view),
            None,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(compiled.pinned_len, 1);
        assert_eq!(compiled.global_site_len, 2);
        let rules: Vec<&str> = compiled.mapping["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            &rules[..compiled.pinned_len],
            &["DOMAIN,pinned-1.example,REJECT"]
        );
        assert_eq!(
            &rules[compiled.pinned_len..compiled.pinned_len + compiled.global_site_len],
            &[
                "DOMAIN,global-1.example,DIRECT",
                "DOMAIN,override-pre.example,DIRECT",
            ]
        );
        assert_eq!(
            &rules[compiled.pinned_len + compiled.global_site_len..],
            &[
                "DOMAIN,sub.example,Proxy",
                "DOMAIN,override-app.example,REJECT",
                &format!("RULE-SET,peko-set-{},Proxy", set.id.0),
                "MATCH,Proxy",
            ]
        );

        // Even if prepend-rules itself contains MATCH, rule-sets must never split prepend-rules.
        let match_in_prepend = overrides::GlobalOverride::parse(
            "prepend-rules:\n  - MATCH,DIRECT\n  - DOMAIN,after-match-pre.example,DIRECT\n",
        )
        .unwrap();
        let edge = runtime_config_with_secondary_segments(
            raw,
            &settings,
            None,
            false,
            Some(&match_in_prepend),
            Some(view),
            None,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(edge.pinned_len, 1);
        assert_eq!(edge.global_site_len, 3);
        let edge_rules: Vec<&str> = edge.mapping["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            &edge_rules[edge.pinned_len..edge.pinned_len + edge.global_site_len],
            &[
                "DOMAIN,global-1.example,DIRECT",
                "MATCH,DIRECT",
                "DOMAIN,after-match-pre.example,DIRECT",
            ]
        );
        assert_eq!(
            &edge_rules[edge.pinned_len + edge.global_site_len..],
            &[
                "DOMAIN,sub.example,Proxy",
                &format!("RULE-SET,peko-set-{},Proxy", set.id.0),
                "MATCH,Proxy",
            ]
        );
    }

    #[test]
    fn dns_override_off_clears_anti_pollution_but_preserves_geosite_fake_ip_flags() {
        let mut settings = Settings {
            dns_override: false,
            dns_anti_pollution: true,
            fake_ip: true,
            fake_ip_exclude_cn: true,
            fake_ip_exclude_private: true,
            ..Settings::default()
        };
        settings.normalize();
        assert!(!settings.fake_ip);
        assert!(!settings.dns_anti_pollution);
        assert!(!settings.dns_anti_pollution_enabled());
        assert_eq!(settings.dns_mode, DnsResolutionMode::SmartRealIp);
        assert!(settings.fake_ip_exclude_cn);
        assert!(settings.fake_ip_exclude_private);
    }

    #[test]
    fn runtime_config_applies_anti_pollution_with_redir_host_and_respects_overrides_and_protection()
    {
        let raw = "proxies:\n  - {name: NodeA, type: socks5, server: 127.0.0.1, port: 1080}\nproxy-groups:\n  - {name: Main, type: select, proxies: [NodeA]}\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: ['https://doh.pub/dns-query']\nrules:\n  - 'MATCH,Main'\n";
        let settings = Settings {
            dns_override: true,
            fake_ip: false,
            dns_anti_pollution: true,
            ..Settings::default()
        };
        let rendered: Value =
            yaml_serde::from_str(&runtime_config(raw, &settings).unwrap()).unwrap();
        assert_eq!(rendered["dns"]["enhanced-mode"], "redir-host");
        assert_eq!(
            rendered["dns"]["nameserver"][0],
            "https://1.1.1.1/dns-query?proxy=Main"
        );
        assert_eq!(
            rendered["dns"]["nameserver-policy"]["geosite:cn"][0],
            "https://doh.pub/dns-query?proxy=DIRECT"
        );
        assert_eq!(
            rendered["dns"]["nameserver-policy"]["geosite:private"],
            "system"
        );

        let merge = overrides::GlobalOverride::parse(
            "dns:\n  nameserver: ['https://custom.example/dns-query']\n  nameserver-policy:\n    'geosite:cn': ['114.114.114.114']\n",
        )
        .unwrap();
        let overridden: Value = yaml_serde::from_str(
            &runtime_config_with_override(raw, &settings, None, false, Some(&merge)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            overridden["dns"]["nameserver"][0],
            "https://custom.example/dns-query"
        );
        assert_eq!(
            overridden["dns"]["nameserver-policy"]["geosite:cn"][0],
            "114.114.114.114"
        );

        let protected_id = uuid::Uuid::new_v4().to_string();
        let protected = Settings {
            active_profile: Some(protected_id.clone()),
            claude_protection: Some(std::sync::Arc::new(crate::protection::Protection::new(
                protected_id,
                "Main".into(),
                crate::protection::Previous {
                    mode: "rule".into(),
                    proxy_mode: crate::model::ProxyMode::Tun,
                    selectors: Default::default(),
                },
            ))),
            fake_ip_exclude_cn: true,
            fake_ip_exclude_private: true,
            ..settings
        };
        let protected_rendered: Value = yaml_serde::from_str(
            &runtime_config_with_override(raw, &protected, None, false, None).unwrap(),
        )
        .unwrap();
        assert_eq!(protected_rendered["dns"]["enhanced-mode"], "fake-ip");
        assert!(
            protected_rendered["dns"]["nameserver-policy"]
                .get("geosite:cn")
                .is_none()
        );
        assert!(
            protected_rendered["dns"]["nameserver-policy"]
                .get("geosite:private")
                .is_none()
        );
        assert!(
            protected_rendered["dns"]["fake-ip-filter"]
                .as_sequence()
                .is_some_and(|list| !list
                    .iter()
                    .any(|v| v == "geosite:cn" || v == "geosite:private"))
        );
    }

    #[test]
    fn runtime_config_injects_geosite_fake_ip_exclusions_before_catch_all() {
        let raw = "proxies: []\ndns:\n  enable: true\n  enhanced-mode: fake-ip\nrules:\n  - 'MATCH,DIRECT'\n";
        let settings = Settings {
            dns_override: true,
            fake_ip: true,
            fake_ip_exclude_cn: true,
            fake_ip_exclude_private: true,
            ..Settings::default()
        };
        let rendered: Value =
            yaml_serde::from_str(&runtime_config(raw, &settings).unwrap()).unwrap();
        let rules = rendered["dns"]["response-rules"].as_sequence().unwrap();
        let cn = rules
            .iter()
            .position(|r| r["match"] == "geosite:cn" && r["action"] == "forward")
            .unwrap();
        let private = rules
            .iter()
            .position(|r| r["match"] == "geosite:private" && r["action"] == "forward")
            .unwrap();
        let catch_all = rules
            .iter()
            .position(|r| r["match"] == "*" && r["action"] == "fake-ip")
            .unwrap();
        assert!(cn < catch_all);
        assert!(private < catch_all);
    }
}
