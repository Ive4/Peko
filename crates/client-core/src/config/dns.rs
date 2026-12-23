//! DNS overrides shared by desktop, CLI and Android. Exceptions change answers,
//! not outbound policies: a real address must still obey the user's routing rules.
use super::{Language, Mapping, Settings, Value};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(super) struct Override {
    pub(super) nameserver_policy: Mapping,
    pub(super) fake_ip_filter: Vec<String>,
    pub(super) nameserver: Vec<String>,
    pub(super) default_nameserver: Vec<String>,
    pub(super) direct_nameserver: Vec<String>,
}

fn valid_dns_entry(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(char::is_control)
}

impl Override {
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            !self.nameserver_policy.contains_key("<<"),
            "dns.nameserver-policy 不支持 YAML 合并键"
        );
        for (key, value) in &self.nameserver_policy {
            let name = key
                .as_str()
                .context("dns.nameserver-policy 键必须是非空字符串")?;
            ensure!(
                valid_dns_entry(name),
                "dns.nameserver-policy 键必须是非空字符串"
            );
            match value {
                Value::String(server) => ensure!(
                    valid_dns_entry(server),
                    "dns.nameserver-policy 上游地址不能为空"
                ),
                Value::Sequence(servers) if !servers.is_empty() => {
                    for server in servers {
                        let server = server
                            .as_str()
                            .context("dns.nameserver-policy 上游列表项必须是字符串")?;
                        ensure!(
                            valid_dns_entry(server),
                            "dns.nameserver-policy 上游地址不能为空"
                        );
                    }
                }
                _ => bail!("dns.nameserver-policy 值必须是字符串或非空字符串列表"),
            }
        }
        for (field, entries) in [
            ("dns.fake-ip-filter", &self.fake_ip_filter),
            ("dns.nameserver", &self.nameserver),
            ("dns.default-nameserver", &self.default_nameserver),
            ("dns.direct-nameserver", &self.direct_nameserver),
        ] {
            for entry in entries {
                ensure!(valid_dns_entry(entry), "{field} 条目必须是非空字符串");
            }
        }
        Ok(())
    }

    pub(super) fn merge(&self, map: &mut Mapping) -> Result<()> {
        if self.nameserver_policy.is_empty()
            && self.fake_ip_filter.is_empty()
            && self.nameserver.is_empty()
            && self.default_nameserver.is_empty()
            && self.direct_nameserver.is_empty()
        {
            return Ok(());
        }
        let dns = map
            .entry(Value::from("dns"))
            .or_insert(Value::Mapping(Mapping::new()));
        if dns.is_null() {
            *dns = Value::Mapping(Mapping::new());
        }
        let dns = dns.as_mapping_mut().context("订阅 dns 必须是配置对象")?;
        if !self.nameserver_policy.is_empty() {
            let policy = dns
                .entry(Value::from("nameserver-policy"))
                .or_insert(Value::Mapping(Mapping::new()));
            if policy.is_null() {
                *policy = Value::Mapping(Mapping::new());
            }
            let policy = policy
                .as_mapping_mut()
                .context("dns.nameserver-policy 必须是配置对象")?;
            for (key, value) in &self.nameserver_policy {
                policy.insert(key.clone(), value.clone());
            }
        }
        if !self.fake_ip_filter.is_empty() {
            let filters = dns
                .entry(Value::from("fake-ip-filter"))
                .or_insert(Value::Sequence(Vec::new()));
            if filters.is_null() {
                *filters = Value::Sequence(Vec::new());
            }
            let filters = filters
                .as_sequence_mut()
                .context("fake-ip-filter 必须是列表")?;
            for existing in filters.iter() {
                existing
                    .as_str()
                    .context("fake-ip-filter 条目必须是字符串")?;
            }
            for entry in &self.fake_ip_filter {
                if !filters
                    .iter()
                    .any(|item| item.as_str().unwrap().eq_ignore_ascii_case(entry))
                {
                    filters.push(Value::from(entry.clone()));
                }
            }
        }
        for (key, entries) in [
            ("nameserver", &self.nameserver),
            ("default-nameserver", &self.default_nameserver),
            ("direct-nameserver", &self.direct_nameserver),
        ] {
            if !entries.is_empty() {
                dns.insert(Value::from(key), yaml_serde::to_value(entries)?);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsResolutionMode {
    #[default]
    SmartRealIp,
    HybridFakeIp,
    GlobalFakeIp,
}

impl DnsResolutionMode {
    pub const ALL: [Self; 3] = [Self::SmartRealIp, Self::HybridFakeIp, Self::GlobalFakeIp];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SmartRealIp => "smart-real-ip",
            Self::HybridFakeIp => "hybrid-fake-ip",
            Self::GlobalFakeIp => "global-fake-ip",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "smart-real-ip" | "smart_real_ip" | "real-ip" | "redir-host" => Some(Self::SmartRealIp),
            "hybrid-fake-ip" | "hybrid_fake_ip" | "hybrid" => Some(Self::HybridFakeIp),
            "global-fake-ip" | "global_fake_ip" | "fake-ip" => Some(Self::GlobalFakeIp),
            _ => None,
        }
    }

    pub fn is_default(&self) -> bool {
        matches!(self, Self::SmartRealIp)
    }

    pub fn label(self, language: Language) -> &'static str {
        match self {
            Self::SmartRealIp => {
                language.text("智能真实 IP（推荐）", "Smart Real-IP (Recommended)")
            }
            Self::HybridFakeIp => {
                language.text("混合 Fake-IP（国内真实 IP）", "Hybrid Fake-IP (CN Real-IP)")
            }
            Self::GlobalFakeIp => language.text("全局 Fake-IP", "Global Fake-IP"),
        }
    }

    pub fn description(self, language: Language) -> &'static str {
        match self {
            Self::SmartRealIp => language.text(
                "所有域名返回真实公网 IP，国内直连国内 DoH、海外经代理走加密 DoH，避免 198.18.x.x 拒连与 DNS 污染",
                "Returns real public IPs for all domains (CN via direct DoH, overseas via proxy DoH), avoiding 198.18.x.x SSRF blocks and DNS pollution",
            ),
            Self::HybridFakeIp => language.text(
                "国内与私有域名（geosite:cn / geosite:private）返回真实 IP，仅海外域名使用 Fake-IP",
                "Returns real IPs for CN and private domains (geosite:cn / geosite:private) and uses Fake-IP for overseas domains",
            ),
            Self::GlobalFakeIp => language.text(
                "除内置、预设与自定义排除项外全部使用 Fake-IP，海外首包更快但可能触发部分客户端公网 IP 校验",
                "Uses Fake-IP for all non-excluded domains; fastest overseas startup, but may trigger non-public IP checks",
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FakeIpFilterPreset {
    #[default]
    None,
    DustinWin,
    DustinWinLite,
}

impl FakeIpFilterPreset {
    pub const ALL: [Self; 3] = [Self::None, Self::DustinWin, Self::DustinWinLite];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::DustinWin => "dustinwin",
            Self::DustinWinLite => "dustinwin-lite",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "off" => Some(Self::None),
            "dustinwin" => Some(Self::DustinWin),
            "dustinwin-lite" => Some(Self::DustinWinLite),
            _ => None,
        }
    }

    pub fn is_default(&self) -> bool {
        *self == Self::None
    }

    pub fn preset_slug(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::DustinWin => Some("fakeip-filter"),
            Self::DustinWinLite => Some("fakeip-filter-lite"),
        }
    }

    pub fn file_name(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::DustinWin => Some("fakeip-filter.mrs"),
            Self::DustinWinLite => Some("fakeip-filter-lite.mrs"),
        }
    }

    pub fn relative_provider_path(self) -> Option<String> {
        self.file_name()
            .map(|name| format!("./fakeip-presets/{name}"))
    }

    pub fn label(self, language: Language) -> &'static str {
        match self {
            Self::None => language.text("关闭", "Off"),
            Self::DustinWin => language.text("DustinWin 完整版", "DustinWin Full"),
            Self::DustinWinLite => language.text("DustinWin 精简版", "DustinWin Lite"),
        }
    }
}

pub fn fake_ip_preset_dir(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("fakeip-presets")
}

pub fn fake_ip_preset_path(runtime_dir: &Path, preset: FakeIpFilterPreset) -> Option<PathBuf> {
    preset
        .file_name()
        .map(|name| fake_ip_preset_dir(runtime_dir).join(name))
}

pub fn fake_ip_preset_sha256_path(
    runtime_dir: &Path,
    preset: FakeIpFilterPreset,
) -> Option<PathBuf> {
    preset
        .file_name()
        .map(|name| fake_ip_preset_dir(runtime_dir).join(format!("{name}.sha256")))
}

/// Shared fallback used when a host needs DNS but the subscription provides none.
pub const DEFAULT_DNS_NAMESERVERS: [&str; 2] = [
    "https://doh.pub/dns-query",
    "https://dns.alidns.com/dns-query",
];

pub const ANTI_POLLUTION_OVERSEAS_DOH: [&str; 2] =
    ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];

pub const ANTI_POLLUTION_DIRECT_DOH: [&str; 2] = [
    "https://doh.pub/dns-query#DIRECT",
    "https://dns.alidns.com/dns-query#DIRECT",
];

const ANTI_POLLUTION_NODE_BOOTSTRAP: [&str; 3] = [
    "https://223.5.5.5/dns-query",
    "https://doh.pub/dns-query",
    "https://dns.alidns.com/dns-query",
];

const DEFAULT_DNS_BOOTSTRAP: [&str; 4] = ["114.114.114.114", "223.5.5.5", "8.8.8.8", "1.0.0.1"];

// mihomo otherwise stops waiting 100 ms after the A response, which can miss
// the only usable address of an IPv6-only node when AAAA is slower.
pub(super) const DEFAULT_IPV6_TIMEOUT_MS: u32 = 1_000;

// Keep this list limited to local names and protocols/clients that need real
// addresses (bound/bypass sockets, peer discovery, STUN and connectivity probes).
// References: tailscale.com/docs/reference/dns-in-tailscale;
// docs.netbird.io/about-netbird/ports-and-firewalls;
// developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/deployment/firewall;
// docs.syncthing.net/users/firewall;
// github.com/rustdesk/hbb_common/blob/master/src/config.rs.
pub const DEFAULT_FAKE_IP_EXCLUSIONS: &[&str] = &[
    // Local and reverse lookup namespaces.
    "localhost",
    "+.localhost",
    "+.lan",
    "+.local",
    "+.home.arpa",
    "+.in-addr.arpa",
    "+.ip6.arpa",
    // Overlay/VPN control, relay and peer names.
    "+.tailscale.com",
    "+.tailscale.io",
    "+.ts.net",
    "+.netbird.io",
    "+.netbird.cloud",
    "+.cloudflareclient.com",
    "+.devices.cloudflare.com",
    "+.devices.fed.cloudflare.com",
    // Public remote-connection and peer-discovery services.
    "+.rustdesk.com",
    "+.syncthing.net",
    // Clash domain-set wildcards occupy whole labels; do not use `stun.+`.
    "+.stun.*.*",
    "+.stun.*.*.*",
    "+.stun.*.*.*.*",
    "+.turn.*.*",
    "+.turn.*.*.*",
    "+.turn.*.*.*.*",
    // Common system time sources.
    "+.pool.ntp.org",
    "ntp.ubuntu.com",
    "ntp.aliyun.com",
    "time.windows.com",
    "time.apple.com",
    "time.android.com",
    "time.google.com",
    "time.cloudflare.com",
    // OS and WARP connectivity probes, without excluding entire vendor domains.
    "+.msftncsi.com",
    "+.msftconnecttest.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "captive.apple.com",
    "connectivity-check.ubuntu.com",
    "nmcheck.gnome.org",
    "cloudflareportal.com",
    "cloudflareok.com",
    "cloudflarecp.com",
];

/// Returns whether the application manages Fake-IP exclusions. IPv6
/// independently follows the user's preference.
pub(super) fn apply(map: &mut Mapping, settings: &Settings) -> Result<bool> {
    let dns = map.entry(Value::from("dns")).or_insert(Value::Null);
    if dns.is_null() {
        *dns = Value::Mapping(Mapping::new());
    }
    let dns = dns.as_mapping_mut().context("订阅 dns 必须是配置对象")?;
    dns.remove(Value::from("listen"));
    let managed = settings.dns_override || dns.is_empty();
    let fake_ip = settings.fake_ip_enabled();
    if managed {
        if dns.get(Value::from("enable")).and_then(Value::as_bool) != Some(true) {
            dns.insert(Value::from("enable"), Value::from(true));
            dns.insert(
                Value::from("nameserver"),
                yaml_serde::to_value(DEFAULT_DNS_NAMESERVERS)?,
            );
        }
        // DNS override owns the Fake-IP switch. With the override off, even a
        // missing subscription DNS block must not enable app-managed Fake-IP.
        dns.insert(
            Value::from("enhanced-mode"),
            Value::from(if fake_ip { "fake-ip" } else { "redir-host" }),
        );
    }
    if settings.claude_protection.is_none() {
        dns.entry(Value::from("default-nameserver"))
            .or_insert(yaml_serde::to_value(DEFAULT_DNS_BOOTSTRAP)?);
    }
    if !fake_ip {
        // DNS override off still preserves subscription nameservers, policies
        // and filters, but must not leave a subscription Fake-IP mode active.
        dns.insert(Value::from("enhanced-mode"), Value::from("redir-host"));
    }
    dns.insert(Value::from("ipv6"), Value::from(settings.ipv6));
    dns.entry(Value::from("ipv6-timeout"))
        .or_insert(Value::from(DEFAULT_IPV6_TIMEOUT_MS));
    Ok(managed)
}

fn is_builtin_policy(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_uppercase().as_str(),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "PASS-RULE" | "COMPATIBLE" | "GLOBAL"
    )
}

fn group_has_proxy_member(group: &Mapping) -> bool {
    [
        "include-all",
        "include-all-proxies",
        "include-all-providers",
    ]
    .iter()
    .any(|key| group.get(*key).and_then(Value::as_bool) == Some(true))
        || group
            .get("use")
            .and_then(Value::as_sequence)
            .is_some_and(|list| !list.is_empty())
        || group
            .get("proxies")
            .and_then(Value::as_sequence)
            .is_some_and(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .any(|member| !member.trim().is_empty() && !is_builtin_policy(member))
            })
}

fn select_proxy_dns_adapter(map: &Mapping) -> Option<String> {
    let groups = map
        .get("proxy-groups")
        .and_then(Value::as_sequence)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let proxies = map
        .get("proxies")
        .and_then(Value::as_sequence)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let valid_groups: std::collections::BTreeSet<&str> = groups
        .iter()
        .filter_map(Value::as_mapping)
        .filter(|group| group_has_proxy_member(group))
        .filter_map(|group| group.get("name").and_then(Value::as_str))
        .filter(|name| !name.trim().is_empty() && !is_builtin_policy(name))
        .collect();
    let valid_proxies: std::collections::BTreeSet<&str> = proxies
        .iter()
        .filter_map(Value::as_mapping)
        .filter(|proxy| {
            !matches!(
                proxy
                    .get("type")
                    .and_then(Value::as_str)
                    .map(|kind| kind.trim().to_ascii_lowercase())
                    .as_deref(),
                Some("direct" | "reject")
            )
        })
        .filter_map(|proxy| proxy.get("name").and_then(Value::as_str))
        .filter(|name| !name.trim().is_empty() && !is_builtin_policy(name))
        .collect();

    if let Some(rules) = map.get("rules").and_then(Value::as_sequence) {
        for rule in rules {
            let Some(line) = rule.as_str().map(str::trim) else {
                continue;
            };
            if line.len() >= 6 && line[..6].eq_ignore_ascii_case("MATCH,") {
                let target = line[6..].split(',').next().unwrap_or("").trim();
                if !target.is_empty()
                    && !is_builtin_policy(target)
                    && (valid_groups.contains(target) || valid_proxies.contains(target))
                {
                    return Some(target.to_owned());
                }
                break;
            }
        }
    }

    if let Some(name) = groups
        .iter()
        .filter_map(Value::as_mapping)
        .find_map(|group| {
            let is_select = group
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|kind| kind.eq_ignore_ascii_case("select"));
            let name = group.get("name").and_then(Value::as_str)?;
            (is_select && valid_groups.contains(name)).then(|| name.to_owned())
        })
    {
        return Some(name);
    }

    if let Some(name) = groups
        .iter()
        .filter_map(Value::as_mapping)
        .find_map(|group| {
            let name = group.get("name").and_then(Value::as_str)?;
            valid_groups.contains(name).then(|| name.to_owned())
        })
    {
        return Some(name);
    }

    proxies
        .iter()
        .filter_map(Value::as_mapping)
        .find_map(|proxy| {
            let name = proxy.get("name").and_then(Value::as_str)?;
            valid_proxies.contains(name).then(|| name.to_owned())
        })
}

pub(super) fn apply_anti_pollution(map: &mut Mapping) -> Result<()> {
    let Some(adapter) = select_proxy_dns_adapter(map) else {
        return Ok(());
    };
    let dns = map
        .get_mut(Value::from("dns"))
        .and_then(Value::as_mapping_mut)
        .context("DNS 配置缺失")?;
    let nonempty = |value: &Value| match value {
        Value::String(text) => !text.trim().is_empty(),
        Value::Sequence(items) => !items.is_empty(),
        _ => false,
    };
    if dns
        .get(Value::from("proxy-server-nameserver"))
        .is_none_or(|value| !nonempty(value))
    {
        if dns
            .get(Value::from("proxy-server-nameserver-policy"))
            .is_none_or(Value::is_null)
            && dns
                .get(Value::from("nameserver-policy"))
                .and_then(Value::as_mapping)
                .is_some_and(|policy| !policy.is_empty())
        {
            let policy = dns[Value::from("nameserver-policy")].clone();
            dns.insert(Value::from("proxy-server-nameserver-policy"), policy);
        }
        dns.insert(
            Value::from("proxy-server-nameserver"),
            yaml_serde::to_value(ANTI_POLLUTION_NODE_BOOTSTRAP)?,
        );
    }
    if dns
        .get(Value::from("direct-nameserver"))
        .is_none_or(|value| !nonempty(value))
    {
        dns.insert(
            Value::from("direct-nameserver"),
            yaml_serde::to_value(ANTI_POLLUTION_DIRECT_DOH)?,
        );
    }
    dns.remove(Value::from("fallback"));
    dns.remove(Value::from("fallback-filter"));
    dns.insert(Value::from("respect-rules"), Value::from(false));
    dns.insert(
        Value::from("nameserver"),
        yaml_serde::to_value(
            ANTI_POLLUTION_OVERSEAS_DOH
                .iter()
                .map(|url| format!("{url}#{adapter}"))
                .collect::<Vec<_>>(),
        )?,
    );
    let policy = dns
        .entry(Value::from("nameserver-policy"))
        .or_insert(Value::Mapping(Mapping::new()));
    if policy.is_null() {
        *policy = Value::Mapping(Mapping::new());
    }
    let policy = policy
        .as_mapping_mut()
        .context("dns.nameserver-policy 必须是配置对象")?;
    policy.insert(
        Value::from("geosite:cn"),
        yaml_serde::to_value(ANTI_POLLUTION_DIRECT_DOH)?,
    );
    policy
        .entry(Value::from("geosite:private"))
        .or_insert(Value::from("system"));
    Ok(())
}

pub(super) fn compile_meow_nameservers(
    map: &mut Mapping,
    protection: Option<&crate::protection::Protection>,
) -> Result<()> {
    let protected = protection.is_some();
    let interfaces = if let Some(protection) = protection.filter(|_| !cfg!(target_os = "android")) {
        add_interface_dns_adapters(map, protection)?
    } else {
        Default::default()
    };
    let mut adapters = ["DIRECT", "GLOBAL", "REJECT", "PASS"]
        .into_iter()
        .map(str::to_owned)
        .collect::<std::collections::BTreeSet<_>>();
    for key in ["proxies", "proxy-groups"] {
        if let Some(entries) = map.get(key).and_then(Value::as_sequence) {
            adapters.extend(
                entries
                    .iter()
                    .filter_map(|entry| entry["name"].as_str())
                    .map(str::to_owned),
            );
        }
    }
    let dns = map["dns"].as_mapping_mut().context("DNS 配置缺失")?;
    for (key, entry) in dns.iter_mut() {
        let Some(key) = key.as_str() else { continue };
        if !DNS_UPSTREAM_FIELDS.contains(&key) {
            continue;
        }
        let default = key == "default-nameserver";
        let bootstrap = default
            || protected
                && matches!(
                    key,
                    "proxy-server-nameserver" | "proxy-server-nameserver-policy"
                );
        convert_dns_upstream(entry, &adapters, &interfaces, default, bootstrap);
    }
    if protected {
        dns.insert("nameserver-policy-exclusive".into(), true.into());
    }
    Ok(())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleCoexistence {
    pub interface_alias: Option<String>,
    pub route_exclusions: Vec<String>,
    pub split_dns: Vec<crate::protection::SplitDns>,
    pub global_nrpt_override: bool,
    pub exit_node_active: bool,
}

const TAILSCALE_DNS_ADAPTER_PREFIX: &str = "PEKO-Tailscale-DNS-";
const DEFAULT_FAKE_IP_RANGE_V4: &str = "198.18.0.0/16";

/// Validate a coexistence network adapter alias (e.g. Windows `"Tailscale 2"`).
/// Keeps `protection::valid_dns_interface` strict for macOS protection.
pub fn valid_coexistence_interface(interface: &str) -> bool {
    !interface.trim().is_empty()
        && interface.chars().count() <= 128
        && !interface
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '\0' | '#' | '&' | '\'' | '"'))
}

fn valid_split_dns_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
}

fn valid_split_dns_servers(servers: &[std::net::IpAddr]) -> bool {
    !servers.is_empty()
        && servers.len() <= 16
        && servers
            .iter()
            .all(|ip| !ip.is_unspecified() && !ip.is_multicast())
}

fn collect_blocked_prefixes(map: &Mapping) -> Vec<(std::net::IpAddr, u8)> {
    let mut blocked = Vec::new();
    let dns = map.get(Value::from("dns")).and_then(Value::as_mapping);
    let fake_ip_v4 = dns
        .and_then(|dns| dns.get(Value::from("fake-ip-range")))
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_FAKE_IP_RANGE_V4);
    if let Some(prefix) = super::tun::prefix(fake_ip_v4) {
        blocked.push(prefix);
    }
    if let Some(fake_ip_v6) = dns
        .and_then(|dns| dns.get(Value::from("fake-ip-range6")))
        .and_then(Value::as_str)
        && let Some(prefix) = super::tun::prefix(fake_ip_v6)
    {
        blocked.push(prefix);
    }
    if let Some(tun) = map.get(Value::from("tun")).and_then(Value::as_mapping) {
        for key in ["inet4-address", "inet6-address"] {
            match tun.get(Value::from(key)) {
                Some(Value::String(value)) => {
                    if let Some(prefix) = super::tun::prefix(value) {
                        blocked.push(prefix);
                    }
                }
                Some(Value::Sequence(values)) => {
                    for value in values.iter().filter_map(Value::as_str) {
                        if let Some(prefix) = super::tun::prefix(value) {
                            blocked.push(prefix);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    blocked
}

fn merge_tailscale_route_exclusions(map: &mut Mapping, exclusions: &[String]) -> Result<()> {
    if exclusions.is_empty() {
        return Ok(());
    }
    let blocked = collect_blocked_prefixes(map);
    let mut accepted = Vec::new();
    for entry in exclusions {
        let Some(network) = super::tun::prefix(entry) else {
            continue;
        };
        if network.1 == 0
            || blocked
                .iter()
                .any(|b| super::tun::prefix_overlaps(network, *b))
        {
            continue;
        }
        accepted.push((entry.clone(), network));
    }
    if accepted.is_empty() {
        return Ok(());
    }
    let tun = map
        .entry(Value::from("tun"))
        .or_insert(Value::Mapping(Mapping::new()));
    if tun.is_null() {
        *tun = Value::Mapping(Mapping::new());
    }
    let tun = tun.as_mapping_mut().context("tun 必须是配置对象")?;
    let routes = tun
        .entry(Value::from("route-exclude-address"))
        .or_insert(Value::Sequence(Vec::new()));
    if routes.is_null() {
        *routes = Value::Sequence(Vec::new());
    }
    let routes = routes
        .as_sequence_mut()
        .context("tun.route-exclude-address 必须是列表")?;
    let mut seen: std::collections::BTreeSet<_> = routes
        .iter()
        .filter_map(|v| super::tun::prefix(v.as_str()?))
        .collect();
    for (entry, network) in accepted {
        if seen.insert(network) {
            routes.push(Value::from(entry));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TailscaleApplyOptions {
    pub apply_route_exclusions: bool,
    pub apply_endpoint_independent_nat: bool,
    pub protected: bool,
}

/// Apply detected Tailscale coexistence settings onto a runtime config mapping.
///
/// Never injects `tun.route-exclude-address` when `apply_route_exclusions` is `false`.
pub fn apply_tailscale_coexistence(
    map: &mut Mapping,
    coexistence: &TailscaleCoexistence,
    apply_route_exclusions: bool,
    protected: bool,
) -> Result<()> {
    apply_tailscale_coexistence_with_options(
        map,
        coexistence,
        TailscaleApplyOptions {
            apply_route_exclusions,
            apply_endpoint_independent_nat: false,
            protected,
        },
    )
}

/// Apply detected Tailscale coexistence settings onto a runtime config mapping
/// with explicit feature-capability gating.
///
/// Never injects `tun.route-exclude-address` when `options.apply_route_exclusions`
/// is `false`, and never touches `tun.endpoint-independent-nat` when
/// `options.apply_endpoint_independent_nat` is `false`.
pub fn apply_tailscale_coexistence_with_options(
    map: &mut Mapping,
    coexistence: &TailscaleCoexistence,
    options: TailscaleApplyOptions,
) -> Result<()> {
    if options.apply_route_exclusions {
        merge_tailscale_route_exclusions(map, &coexistence.route_exclusions)?;
    }
    if options.apply_endpoint_independent_nat {
        let tun = map
            .entry(Value::from("tun"))
            .or_insert(Value::Mapping(Mapping::new()));
        if tun.is_null() {
            *tun = Value::Mapping(Mapping::new());
        }
        let tun = tun.as_mapping_mut().context("tun 必须是配置对象")?;
        if !tun
            .get(Value::from("endpoint-independent-nat"))
            .is_some_and(Value::is_bool)
        {
            tun.insert(Value::from("endpoint-independent-nat"), Value::from(true));
        }
    }
    if coexistence.split_dns.is_empty() {
        return Ok(());
    }
    let default_interface = coexistence
        .interface_alias
        .as_deref()
        .filter(|alias| valid_coexistence_interface(alias));
    let mut planned = Vec::new();
    for resolver in &coexistence.split_dns {
        let domain = resolver.domain.trim_end_matches('.');
        if !valid_split_dns_domain(domain) || !valid_split_dns_servers(&resolver.servers) {
            continue;
        }
        if options.protected && crate::protection::protected_dns_split(domain) {
            continue;
        }
        let effective_interface = match resolver.interface.as_deref() {
            Some(iface) if valid_coexistence_interface(iface) => Some(iface.to_owned()),
            Some(_) => continue,
            None => default_interface.map(str::to_owned),
        };
        planned.push((
            domain.to_owned(),
            resolver.servers.clone(),
            effective_interface,
        ));
    }
    if planned.is_empty() {
        return Ok(());
    }
    let mut used_interfaces = std::collections::BTreeSet::new();
    let mut fake_ip_domains = Vec::new();
    let mut to_insert = Vec::new();
    {
        let dns = map
            .entry(Value::from("dns"))
            .or_insert(Value::Mapping(Mapping::new()));
        if dns.is_null() {
            *dns = Value::Mapping(Mapping::new());
        }
        let dns = dns.as_mapping_mut().context("订阅 dns 必须是配置对象")?;
        let policy = dns
            .entry(Value::from("nameserver-policy"))
            .or_insert(Value::Mapping(Mapping::new()));
        if policy.is_null() {
            *policy = Value::Mapping(Mapping::new());
        }
        let policy = policy
            .as_mapping_mut()
            .context("dns.nameserver-policy 必须是配置对象")?;
        for (domain, servers, effective_interface) in planned {
            let wildcard_key = format!("+.{domain}");
            let dot_key = format!(".{domain}");
            if !fake_ip_domains
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(&wildcard_key))
            {
                fake_ip_domains.push(wildcard_key.clone());
            }
            let exists = policy.keys().filter_map(Value::as_str).any(|key| {
                key.eq_ignore_ascii_case(&wildcard_key)
                    || key.eq_ignore_ascii_case(&domain)
                    || key.eq_ignore_ascii_case(&dot_key)
            }) || to_insert
                .iter()
                .any(|(key, _, _): &(String, _, _)| key.eq_ignore_ascii_case(&wildcard_key));
            if exists {
                continue;
            }
            if let Some(iface) = effective_interface.as_deref() {
                used_interfaces.insert(iface.to_owned());
            }
            to_insert.push((wildcard_key, servers, effective_interface));
        }
    }
    let aliases = if !used_interfaces.is_empty() && !cfg!(target_os = "android") {
        add_interface_dns_adapters_with_prefix(
            map,
            &used_interfaces,
            TAILSCALE_DNS_ADAPTER_PREFIX,
            true,
        )?
    } else {
        std::collections::BTreeMap::new()
    };
    if !to_insert.is_empty() {
        let policy = map
            .get_mut(Value::from("dns"))
            .and_then(Value::as_mapping_mut)
            .and_then(|dns| dns.get_mut(Value::from("nameserver-policy")))
            .and_then(Value::as_mapping_mut)
            .context("dns.nameserver-policy 必须是配置对象")?;
        for (wildcard_key, servers, effective_interface) in to_insert {
            let route = effective_interface
                .as_deref()
                .map(|iface| aliases.get(iface).map_or(iface, String::as_str))
                .unwrap_or("DIRECT");
            let upstreams: Vec<String> = servers
                .iter()
                .map(|ip| format!("udp://{}#{route}", std::net::SocketAddr::new(*ip, 53)))
                .collect();
            policy.insert(Value::from(wildcard_key), yaml_serde::to_value(upstreams)?);
        }
    }
    if !fake_ip_domains.is_empty() {
        let is_fake_ip = map
            .get(Value::from("dns"))
            .and_then(Value::as_mapping)
            .and_then(|dns| dns.get(Value::from("enhanced-mode")))
            .and_then(Value::as_str)
            == Some("fake-ip");
        if is_fake_ip {
            let compiled_response_rules = {
                let dns = map["dns"].as_mapping().expect("dns mapping verified");
                dns.get(Value::from("response-rules"))
                    .is_some_and(Value::is_sequence)
                    || (dns
                        .get(Value::from("fake-ip-filter-mode"))
                        .and_then(Value::as_str)
                        .unwrap_or("blacklist")
                        == "blacklist"
                        && dns
                            .get(Value::from("fake-ip-filter"))
                            .and_then(Value::as_sequence)
                            .is_some_and(|filters| filters.iter().any(|f| f == "+.*")))
            };
            if compiled_response_rules {
                let dns = map
                    .get_mut(Value::from("dns"))
                    .and_then(Value::as_mapping_mut)
                    .context("DNS 配置缺失")?;
                let response_rules =
                    ensure_dns_sequence(dns, "response-rules", "dns.response-rules 必须是列表")?;
                let mut to_insert = Vec::new();
                for domain in &fake_ip_domains {
                    let already = response_rules.iter().any(|rule| {
                        rule.get("match")
                            .and_then(Value::as_str)
                            .is_some_and(|m| m.eq_ignore_ascii_case(domain))
                            && rule.get("action").and_then(Value::as_str) == Some("forward")
                    });
                    if !already {
                        to_insert.push(meow_response_rule(domain, "forward")?);
                    }
                }
                if !to_insert.is_empty() {
                    response_rules.splice(0..0, to_insert);
                }
            } else {
                let refs: Vec<&str> = fake_ip_domains.iter().map(String::as_str).collect();
                fake_ip_exceptions(map, &refs)?;
            }
        }
    }
    Ok(())
}

fn add_interface_dns_adapters(
    map: &mut Mapping,
    protection: &crate::protection::Protection,
) -> Result<std::collections::BTreeMap<String, String>> {
    let interfaces: std::collections::BTreeSet<String> = protection
        .split_dns
        .iter()
        .filter_map(|resolver| resolver.interface.as_deref())
        .chain(protection.tailscale_dns_interface.as_deref())
        .map(str::to_owned)
        .collect();
    if interfaces.is_empty() {
        return Ok(Default::default());
    }
    let prefix = format!("{}-DNS-", protection.route);
    add_interface_dns_adapters_with_prefix(map, &interfaces, &prefix, false)
}

fn add_interface_dns_adapters_with_prefix(
    map: &mut Mapping,
    interfaces: &std::collections::BTreeSet<String>,
    prefix: &str,
    reuse_existing: bool,
) -> Result<std::collections::BTreeMap<String, String>> {
    if interfaces.is_empty() {
        return Ok(Default::default());
    }
    let conflict_message = if reuse_existing {
        "订阅包含同名的 Tailscale DNS 接口"
    } else {
        "订阅包含同名的保护 DNS 接口"
    };
    let mut existing_by_interface = std::collections::BTreeMap::new();
    let mut used_names = std::collections::BTreeSet::new();
    if reuse_existing {
        ensure!(
            !map.get("proxy-groups")
                .and_then(Value::as_sequence)
                .is_some_and(|entries| {
                    entries.iter().any(|entry| {
                        entry["name"]
                            .as_str()
                            .is_some_and(|name| name.starts_with(prefix))
                    })
                }),
            conflict_message
        );
        if let Some(entries) = map.get("proxies").and_then(Value::as_sequence) {
            for entry in entries {
                let Some(name) = entry["name"].as_str() else {
                    continue;
                };
                if !name.starts_with(prefix) {
                    continue;
                }
                let is_direct = entry["type"].as_str() == Some("direct");
                let Some(interface_name) = entry["interface-name"].as_str() else {
                    bail!(conflict_message);
                };
                ensure!(is_direct, conflict_message);
                used_names.insert(name.to_owned());
                existing_by_interface
                    .entry(interface_name.to_owned())
                    .or_insert_with(|| name.to_owned());
            }
        }
    } else {
        for key in ["proxies", "proxy-groups"] {
            ensure!(
                !map.get(key)
                    .and_then(Value::as_sequence)
                    .is_some_and(|entries| {
                        entries.iter().any(|entry| {
                            entry["name"]
                                .as_str()
                                .is_some_and(|name| name.starts_with(prefix))
                        })
                    }),
                conflict_message
            );
        }
    }
    let mut aliases = std::collections::BTreeMap::new();
    let mut new_adapters = Vec::new();
    let mut next_index = 0usize;
    for interface in interfaces {
        if let Some(existing) = existing_by_interface.get(interface) {
            aliases.insert(interface.clone(), existing.clone());
            continue;
        }
        let name = loop {
            let candidate = format!("{prefix}{next_index}");
            next_index += 1;
            if used_names.insert(candidate.clone()) {
                break candidate;
            }
        };
        aliases.insert(interface.clone(), name.clone());
        new_adapters.push((interface.clone(), name));
    }
    if !new_adapters.is_empty() {
        let proxies = map
            .entry(Value::from("proxies"))
            .or_insert_with(|| Value::Sequence(Vec::new()))
            .as_sequence_mut()
            .context("订阅代理格式无效")?;
        for (interface, name) in new_adapters {
            proxies.push(yaml_serde::to_value(serde_json::json!({
                "name": name,
                "type": "direct",
                "interface-name": interface,
            }))?);
        }
    }
    let exclude = format!("^{}", regex::escape(prefix));
    if let Some(groups) = map.get_mut("proxy-groups").and_then(Value::as_sequence_mut) {
        for group in groups {
            if group["include-all-proxies"].as_bool() != Some(true)
                && group["include-all"].as_bool() != Some(true)
            {
                continue;
            }
            let filter = match group["exclude-filter"].as_str() {
                Some(filter) if !filter.is_empty() => {
                    if filter == exclude || filter.ends_with(&format!("|{exclude}")) {
                        continue;
                    }
                    format!("(?:{filter})|{exclude}")
                }
                _ => exclude.clone(),
            };
            group["exclude-filter"] = filter.into();
        }
    }
    Ok(aliases)
}

pub const DNS_UPSTREAM_FIELDS: &[&str] = &[
    "nameserver",
    "fallback",
    "default-nameserver",
    "proxy-server-nameserver",
    "proxy-server-nameserver-policy",
    "direct-nameserver",
    "nameserver-policy",
];

fn convert_dns_upstream(
    value: &mut Value,
    adapters: &std::collections::BTreeSet<String>,
    interfaces: &std::collections::BTreeMap<String, String>,
    default: bool,
    bootstrap: bool,
) {
    match value {
        Value::Sequence(items) => {
            for item in items {
                convert_dns_upstream(item, adapters, interfaces, default, bootstrap);
            }
        }
        Value::Mapping(items) => {
            for item in items.values_mut() {
                convert_dns_upstream(item, adapters, interfaces, default, bootstrap);
            }
        }
        Value::String(text) => {
            let Some((address, suffix)) = text.split_once('#') else {
                return;
            };
            let (route, options) = suffix.split_once('&').unwrap_or((suffix, ""));
            let route = route.trim();
            if let Some(alias) = interfaces.get(route) {
                // The independent bootstrap list takes literal addresses.
                // Every private domain policy keeps its bound direct adapter.
                *text = if default {
                    address.to_owned()
                } else {
                    format!("{address}#{alias}")
                };
                return;
            }
            if bootstrap && route == "DIRECT" {
                let direct = if let Some((base, parameters)) = address.rsplit_once('?')
                    && parameters
                        .split('&')
                        .any(|parameter| parameter.starts_with("proxy="))
                {
                    parameters
                        .split('&')
                        .find(|parameter| parameter.starts_with("h3="))
                        .map_or_else(|| base.to_owned(), |h3| format!("{base}?{h3}"))
                } else {
                    address.to_owned()
                };
                *text = direct;
                return;
            }
            let encrypted = ["https://", "tls://", "quic://"]
                .iter()
                .any(|scheme| address.starts_with(scheme));
            if !adapters.contains(route) {
                return;
            }
            if !encrypted {
                if !options.is_empty() {
                    *text = format!("{address}#{route}");
                }
                return;
            }
            let mut encoded = String::new();
            for byte in route.bytes() {
                use std::fmt::Write;
                if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
                    encoded.push(char::from(byte));
                } else {
                    write!(encoded, "%{byte:02X}").expect("writing to String");
                }
            }
            let mut converted = format!("{address}?proxy={encoded}");
            if let Some(h3) = options
                .split('&')
                .find(|option| matches!(*option, "h3=true" | "h3=false"))
            {
                converted.push('&');
                converted.push_str(h3);
            }
            *text = converted;
        }
        _ => {}
    }
}

pub(super) fn fake_ip_exceptions(map: &mut Mapping, exclusions: &[&str]) -> Result<()> {
    let dns = map
        .get_mut(Value::from("dns"))
        .and_then(Value::as_mapping_mut)
        .context("DNS 配置缺失")?;
    if dns
        .get(Value::from("enhanced-mode"))
        .and_then(Value::as_str)
        != Some("fake-ip")
    {
        return Ok(());
    }
    let mode = dns
        .get(Value::from("fake-ip-filter-mode"))
        .filter(|mode| !mode.is_null())
        .map(|mode| mode.as_str().context("fake-ip-filter-mode 必须是字符串"))
        .transpose()?
        .unwrap_or("blacklist")
        .to_owned();
    let mut filters = match dns.get(Value::from("fake-ip-filter")) {
        None | Some(Value::Null) => vec![],
        Some(Value::Sequence(filters)) => filters.clone(),
        _ => bail!("fake-ip-filter 必须是列表"),
    };
    for filter in &filters {
        filter.as_str().context("fake-ip-filter 条目必须是字符串")?;
    }
    if mode == "blacklist" && filters.iter().any(|filter| filter == "+.*") {
        // The native filter already skips every hostname. On a generated
        // config, response rules supply the explicit Fake-IP exceptions.
        return Ok(());
    }
    let mut providers = None;
    match mode.as_str() {
        "blacklist" => {
            for domain in exclusions {
                if !filters
                    .iter()
                    .any(|filter| filter.as_str().unwrap().eq_ignore_ascii_case(domain))
                {
                    filters.push(Value::from(*domain));
                }
            }
        }
        "rule" | "whitelist" => {
            // A whitelist match means fake-IP. Appending the exceptions there
            // would do the opposite of what we need. An ordered real-IP prefix
            // takes precedence over the converted subscription whitelist.
            let mut rules = exception_rules(exclusions);
            if mode == "whitelist" {
                let mut domain_patterns = vec![];
                for filter in &filters {
                    let filter = filter.as_str().unwrap();
                    let reference = filter.split_once(':');
                    let kind = reference.and_then(|(kind, _)| {
                        if kind.eq_ignore_ascii_case("geosite") {
                            Some("GEOSITE")
                        } else if kind.eq_ignore_ascii_case("rule-set") {
                            Some("RULE-SET")
                        } else {
                            None
                        }
                    });
                    if let Some(kind) = kind {
                        // Match mihomo's geosite:/rule-set: list syntax.
                        for name in reference.unwrap().1.split(':').next().unwrap().split(',') {
                            rules.push(Value::from(format!("{kind},{name},fake-ip")));
                        }
                    } else {
                        domain_patterns.push(Value::from(filter));
                    }
                }
                if !domain_patterns.is_empty() {
                    providers = Some(domain_patterns);
                    // Resolved below after releasing the mutable DNS borrow.
                }
                rules.push(Value::from("MATCH,real-ip"));
            } else {
                filters.retain(|filter| {
                    !rules.iter().any(|rule| {
                        rule.as_str()
                            .unwrap()
                            .eq_ignore_ascii_case(filter.as_str().unwrap())
                    })
                });
                rules.extend(filters);
            }
            filters = rules;
            dns.insert(Value::from("fake-ip-filter-mode"), Value::from("rule"));
        }
        _ => bail!("不支持的 fake-ip-filter-mode：{mode}"),
    }
    dns.insert(Value::from("fake-ip-filter"), Value::Sequence(filters));
    if let Some(patterns) = providers {
        let providers = inline_fake_ip_domains(map, "PEKO-FakeIP-Whitelist", patterns)?;
        let filters = map["dns"]["fake-ip-filter"]
            .as_sequence_mut()
            .expect("DNS filters were just constructed");
        let fallback = filters.len() - 1;
        filters.splice(
            fallback..fallback,
            providers
                .into_iter()
                .map(|name| Value::from(format!("RULE-SET,{name},fake-ip"))),
        );
    }
    Ok(())
}

fn insert_dns_provider(map: &mut Mapping, base: &str, entry: Value) -> Result<String> {
    let providers = map
        .entry(Value::from("rule-providers"))
        .or_insert(Value::Mapping(Mapping::new()));
    if providers.is_null() {
        *providers = Value::Mapping(Mapping::new());
    }
    let providers = providers
        .as_mapping_mut()
        .context("rule-providers 必须是配置对象")?;
    let mut name = base.to_owned();
    let mut suffix = 0;
    while providers.contains_key(Value::from(name.clone())) {
        suffix += 1;
        name = format!("{base}-{suffix}");
    }
    providers.insert(Value::from(name.clone()), entry);
    Ok(name)
}

fn inline_dns_provider(
    map: &mut Mapping,
    base: &str,
    behavior: &str,
    patterns: Vec<Value>,
) -> Result<String> {
    let mut provider = Mapping::new();
    provider.insert(Value::from("type"), Value::from("inline"));
    provider.insert(Value::from("behavior"), Value::from(behavior));
    provider.insert(Value::from("payload"), Value::Sequence(patterns));
    insert_dns_provider(map, base, Value::Mapping(provider))
}

fn ensure_dns_sequence<'a>(
    dns: &'a mut Mapping,
    key: &str,
    invalid_message: &str,
) -> Result<&'a mut Vec<Value>> {
    match dns.get(Value::from(key)) {
        Some(Value::Sequence(_)) => {}
        None | Some(Value::Null) => {
            dns.insert(Value::from(key), Value::Sequence(Vec::new()));
        }
        Some(_) => bail!("{invalid_message}"),
    }
    Ok(dns
        .get_mut(Value::from(key))
        .and_then(Value::as_sequence_mut)
        .expect("sequence key just verified"))
}

pub(super) fn apply_fake_ip_preset(map: &mut Mapping, preset: FakeIpFilterPreset) -> Result<()> {
    let Some(path) = preset.relative_provider_path() else {
        return Ok(());
    };
    let Some(dns) = map.get(Value::from("dns")).and_then(Value::as_mapping) else {
        return Ok(());
    };
    if dns.get("enhanced-mode").and_then(Value::as_str) != Some("fake-ip") {
        return Ok(());
    }
    let mode = match dns.get("fake-ip-filter-mode") {
        None | Some(Value::Null) => "blacklist".to_owned(),
        Some(value) => value
            .as_str()
            .context("fake-ip-filter-mode 必须是字符串")?
            .to_owned(),
    };
    let mut provider = Mapping::new();
    provider.insert(Value::from("type"), Value::from("file"));
    provider.insert(Value::from("behavior"), Value::from("domain"));
    provider.insert(Value::from("format"), Value::from("mrs"));
    provider.insert(Value::from("path"), Value::from(path));
    let name = insert_dns_provider(map, "PEKO-FakeIP-Preset", Value::Mapping(provider))?;
    let dns = map
        .get_mut(Value::from("dns"))
        .and_then(Value::as_mapping_mut)
        .context("DNS 配置缺失")?;
    match mode.as_str() {
        "rule" => {
            let filters = ensure_dns_sequence(dns, "fake-ip-filter", "fake-ip-filter 必须是列表")?;
            let entry = Value::from(format!("RULE-SET,{name},real-ip"));
            let at = filters
                .iter()
                .position(|item| {
                    item.as_str()
                        .is_some_and(|s| s.trim_start().to_ascii_uppercase().starts_with("MATCH,"))
                })
                .unwrap_or(filters.len());
            filters.insert(at, entry);
        }
        "whitelist" => {
            let rule = meow_response_rule(&format!("rule-set:{name}"), "forward")?;
            let response_rules =
                ensure_dns_sequence(dns, "response-rules", "dns.response-rules 必须是列表")?;
            response_rules.insert(0, rule);
        }
        _ => {
            let filters = ensure_dns_sequence(dns, "fake-ip-filter", "fake-ip-filter 必须是列表")?;
            if !filters.iter().any(|v| v.as_str() == Some("+.*")) {
                filters.push(Value::from(format!("rule-set:{name}")));
            }
        }
    }
    Ok(())
}

fn needs_wildcard_translation(pattern: &str) -> bool {
    let pattern = pattern.trim();
    pattern != "*"
        && pattern
            .strip_prefix("*.")
            .unwrap_or(pattern)
            .split('.')
            .any(|label| label == "*")
}

fn inline_fake_ip_domains(
    map: &mut Mapping,
    base: &str,
    patterns: Vec<Value>,
) -> Result<Vec<String>> {
    let (wildcards, domains): (Vec<_>, Vec<_>) = patterns
        .into_iter()
        .partition(|pattern| needs_wildcard_translation(pattern.as_str().expect("domain pattern")));
    let mut providers = Vec::new();
    if !domains.is_empty() {
        providers.push(inline_dns_provider(map, base, "domain", domains)?);
    }
    if !wildcards.is_empty() {
        let rules = wildcards
            .iter()
            .map(|pattern| {
                let regex = domain_set_wildcard(pattern.as_str().expect("domain pattern"));
                Value::from(format!("DOMAIN-REGEX,{regex}"))
            })
            .collect();
        let base = format!("{base}-Wildcards");
        providers.push(inline_dns_provider(map, &base, "classical", rules)?);
    }
    Ok(providers)
}

/// Preserve Clash Meta filter ordering on Meow's response-rule interface.
pub(super) fn compile_meow_fake_ip_filters(map: &mut Mapping) -> Result<()> {
    let dns = map["dns"].as_mapping().context("DNS 配置缺失")?;
    if dns.get("enhanced-mode").and_then(Value::as_str) != Some("fake-ip") {
        return Ok(());
    }
    let mode = match dns.get("fake-ip-filter-mode") {
        None | Some(Value::Null) => "blacklist",
        Some(value) => value.as_str().context("fake-ip-filter-mode 必须是字符串")?,
    }
    .to_owned();
    let filters = match dns.get("fake-ip-filter") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Sequence(filters)) => filters.clone(),
        Some(_) => bail!("fake-ip-filter 必须是列表"),
    };
    let mut response_rules = match dns.get("response-rules") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Sequence(rules)) => rules.clone(),
        Some(_) => bail!("dns.response-rules 必须是列表"),
    };
    let patterns = filters
        .iter()
        .map(|filter| filter.as_str().context("fake-ip-filter 条目必须是字符串"))
        .collect::<Result<Vec<_>>>()?;
    let refs = |value: &str| {
        value.split_once(':').is_some_and(|(kind, _)| {
            kind.eq_ignore_ascii_case("geosite") || kind.eq_ignore_ascii_case("rule-set")
        })
    };
    let default = match mode.as_str() {
        "rule" => {
            for rule in patterns {
                let (condition, action) = rule.rsplit_once(',').context("Fake-IP 规则缺少动作")?;
                let action = match action.trim() {
                    "real-ip" => "forward",
                    "fake-ip" => "fake-ip",
                    _ => bail!("Fake-IP 规则动作必须是 real-ip 或 fake-ip"),
                };
                let (kind, value) = condition.split_once(',').unwrap_or((condition, ""));
                let matcher = match (kind.trim().to_ascii_uppercase().as_str(), value.trim()) {
                    ("MATCH", "") => "*".to_owned(),
                    ("DOMAIN", value) if !value.is_empty() => value.to_owned(),
                    ("DOMAIN-SUFFIX", value) if !value.is_empty() => format!("+.{value}"),
                    ("GEOSITE", value) if !value.is_empty() => format!("geosite:{value}"),
                    ("RULE-SET", value) if !value.is_empty() => format!("rule-set:{value}"),
                    ("DOMAIN-REGEX" | "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD", value)
                        if !value.is_empty() =>
                    {
                        let provider = inline_dns_provider(
                            map,
                            "PEKO-FakeIP-Rule",
                            "classical",
                            vec![Value::from(condition)],
                        )?;
                        format!("rule-set:{provider}")
                    }
                    _ => bail!("当前内核无法表达此 Fake-IP 规则条件"),
                };
                response_rules.push(meow_response_rule(&matcher, action)?);
            }
            "fake-ip"
        }
        "blacklist"
            if !patterns
                .iter()
                .any(|pattern| refs(pattern) || needs_wildcard_translation(pattern))
                || patterns.contains(&"+.*") =>
        {
            return Ok(());
        }
        "blacklist" | "whitelist" => {
            let (action, default) = if mode == "whitelist" {
                ("fake-ip", "forward")
            } else {
                ("forward", "fake-ip")
            };
            let mut domains = Vec::new();
            for pattern in patterns {
                if refs(pattern) {
                    response_rules.push(meow_response_rule(pattern, action)?);
                } else {
                    domains.push(Value::from(pattern));
                }
            }
            for provider in inline_fake_ip_domains(map, "PEKO-FakeIP-Domains", domains)? {
                response_rules.push(meow_response_rule(&format!("rule-set:{provider}"), action)?);
            }
            default
        }
        _ => bail!("不支持的 fake-ip-filter-mode"),
    };
    response_rules.push(meow_response_rule("*", default)?);
    let dns = map["dns"].as_mapping_mut().context("DNS 配置缺失")?;
    // Meow forward follows the ordinary resolver pipeline. Skip implicit synthetic answers so
    // only explicit fake-ip rules can allocate an address.
    dns.insert(Value::from("fake-ip-filter-mode"), Value::from("blacklist"));
    dns.insert(
        Value::from("fake-ip-filter"),
        yaml_serde::to_value(["+.*"])?,
    );
    dns.insert(
        Value::from("response-rules"),
        Value::Sequence(response_rules),
    );
    Ok(())
}

fn meow_response_rule(matcher: &str, action: &str) -> Result<Value> {
    Ok(yaml_serde::to_value(serde_json::json!({
        "match": matcher,
        "types": ["A", "AAAA"],
        "action": action,
    }))?)
}

// Meow's native trie accepts a leading wildcard, while legacy domain sets
// also allow wildcard labels inside the suffix. Each star matches one label.
fn domain_set_wildcard(pattern: &str) -> String {
    let pattern = pattern.trim().trim_end_matches('.');
    let (prefix, suffix) = if let Some(suffix) = pattern.strip_prefix("+.") {
        ("(?:[^.]+\\.)*", suffix)
    } else if let Some(suffix) = pattern.strip_prefix('.') {
        ("(?:[^.]+\\.)+", suffix)
    } else {
        ("", pattern)
    };
    let labels: Vec<_> = suffix
        .split('.')
        .map(|label| {
            if label == "*" {
                "[^.]+".to_owned()
            } else {
                regex::escape(label)
            }
        })
        .collect();
    format!("(?i)^{prefix}{}$", labels.join("\\."))
}

fn exception_rules(exclusions: &[&str]) -> Vec<Value> {
    exclusions
        .iter()
        .map(|domain| {
            let rule = if let Some((kind, value)) = domain.split_once(':') {
                if kind.eq_ignore_ascii_case("geosite") {
                    format!("GEOSITE,{value},real-ip")
                } else if kind.eq_ignore_ascii_case("rule-set") {
                    format!("RULE-SET,{value},real-ip")
                } else if domain.contains('*') {
                    format!("DOMAIN-REGEX,{},real-ip", domain_set_wildcard(domain))
                } else if let Some(suffix) = domain.strip_prefix("+.") {
                    format!("DOMAIN-SUFFIX,{suffix},real-ip")
                } else {
                    format!("DOMAIN,{domain},real-ip")
                }
            } else if domain.contains('*') {
                format!("DOMAIN-REGEX,{},real-ip", domain_set_wildcard(domain))
            } else if let Some(suffix) = domain.strip_prefix("+.") {
                format!("DOMAIN-SUFFIX,{suffix},real-ip")
            } else {
                format!("DOMAIN,{domain},real-ip")
            };
            Value::from(rule)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(dns: &str) -> Mapping {
        yaml_serde::from_str(&format!("dns:\n{dns}")).unwrap()
    }

    fn filters(map: &Mapping) -> Vec<&str> {
        map["dns"]["fake-ip-filter"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect()
    }

    #[test]
    fn meow_dns_preserves_legacy_named_proxy_and_independent_bootstrap() {
        let mut map = config(
            "  nameserver: ['https://1.1.1.1/dns-query#Main +%&h3=true', 'tls://8.8.8.8#dns.google']\n  default-nameserver: ['https://8.8.8.8/dns-query?proxy=Other#DIRECT']\n",
        );
        map.insert(
            "proxy-groups".into(),
            yaml_serde::from_str::<Value>("[{name: 'Main +%', type: select}]").unwrap(),
        );
        compile_meow_nameservers(&mut map, None).unwrap();
        assert_eq!(
            map["dns"]["nameserver"][0],
            "https://1.1.1.1/dns-query?proxy=Main%20%2B%25&h3=true"
        );
        assert_eq!(map["dns"]["nameserver"][1], "tls://8.8.8.8#dns.google");
        assert_eq!(
            map["dns"]["default-nameserver"][0],
            "https://8.8.8.8/dns-query"
        );
    }

    #[test]
    fn blacklist_keeps_existing_exceptions_and_never_grows_on_reload() {
        let mut map = config(
            "  enhanced-mode: fake-ip\n  nameserver-policy: {corp.example: system}\n  fake-ip-filter: [CUSTOM.example, '+.TAILSCALE.COM']\n",
        );
        let before = map["dns"]["nameserver-policy"].clone();
        fake_ip_exceptions(&mut map, DEFAULT_FAKE_IP_EXCLUSIONS).unwrap();
        let entries = filters(&map);
        assert_eq!(&entries[..2], &["CUSTOM.example", "+.TAILSCALE.COM"]);
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry.eq_ignore_ascii_case("+.tailscale.com"))
                .count(),
            1
        );
        assert!(entries.contains(&"+.netbird.io"));
        assert!(entries.contains(&"+.devices.cloudflare.com"));
        assert!(entries.contains(&"time.cloudflare.com"));
        assert_eq!(map["dns"]["nameserver-policy"], before);
        let once = map.clone();
        fake_ip_exceptions(&mut map, DEFAULT_FAKE_IP_EXCLUSIONS).unwrap();
        assert_eq!(map, once);
    }

    #[test]
    fn whitelist_preserves_native_globs_and_references_after_real_ip_exceptions() {
        let mut map = config(
            "  enhanced-mode: fake-ip\n  fake-ip-filter-mode: whitelist\n  fake-ip-filter: ['*', '+.corp.example', 'GEOSITE:cn,private', 'rule-set:existing']\n",
        );
        let existing: Value = yaml_serde::from_str(
            "existing: {type: inline, behavior: domain, payload: ['+.vendor.example']}\nPEKO-FakeIP-Whitelist: {type: inline, behavior: domain, payload: ['user.example']}\n",
        )
        .unwrap();
        map.insert(Value::from("rule-providers"), existing.clone());
        fake_ip_exceptions(&mut map, DEFAULT_FAKE_IP_EXCLUSIONS).unwrap();
        assert_eq!(map["dns"]["fake-ip-filter-mode"], "rule");
        let entries = filters(&map);
        let exception = entries
            .iter()
            .position(|line| *line == "DOMAIN-SUFFIX,tailscale.com,real-ip")
            .unwrap();
        let original = entries
            .iter()
            .position(|line| *line == "RULE-SET,PEKO-FakeIP-Whitelist-1,fake-ip")
            .unwrap();
        assert!(exception < original);
        assert!(entries.contains(&"GEOSITE,cn,fake-ip"));
        assert!(entries.contains(&"GEOSITE,private,fake-ip"));
        assert!(entries.contains(&"RULE-SET,existing,fake-ip"));
        assert_eq!(entries.last(), Some(&"MATCH,real-ip"));
        assert_eq!(
            map["rule-providers"]["PEKO-FakeIP-Whitelist-1"]["payload"],
            yaml_serde::to_value(["*", "+.corp.example"]).unwrap()
        );
        for name in ["existing", "PEKO-FakeIP-Whitelist"] {
            assert_eq!(map["rule-providers"][name], existing[name]);
        }
        let once = map.clone();
        fake_ip_exceptions(&mut map, DEFAULT_FAKE_IP_EXCLUSIONS).unwrap();
        assert_eq!(map, once);
    }

    #[test]
    fn empty_whitelist_remains_real_ip_by_default_without_creating_a_provider() {
        let mut map = config(
            "  enhanced-mode: fake-ip\n  fake-ip-filter-mode: whitelist\n  fake-ip-filter: []\n",
        );
        fake_ip_exceptions(&mut map, DEFAULT_FAKE_IP_EXCLUSIONS).unwrap();
        assert_eq!(filters(&map).last(), Some(&"MATCH,real-ip"));
        assert!(map.get("rule-providers").is_none());
    }

    #[test]
    fn rule_mode_exceptions_precede_user_catch_all_without_reordering_other_rules() {
        let mut map = config(
            "  enhanced-mode: fake-ip\n  fake-ip-filter-mode: rule\n  fake-ip-filter: ['DOMAIN,own.example,real-ip', 'MATCH,fake-ip', 'DOMAIN-SUFFIX,tailscale.com,real-ip']\n",
        );
        let mut exclusions = DEFAULT_FAKE_IP_EXCLUSIONS.to_vec();
        exclusions.push("+.bash.ws");
        fake_ip_exceptions(&mut map, &exclusions).unwrap();
        let entries = filters(&map);
        assert_eq!(
            &entries[entries.len() - 2..],
            &["DOMAIN,own.example,real-ip", "MATCH,fake-ip"]
        );
        assert!(entries.contains(&"DOMAIN-SUFFIX,bash.ws,real-ip"));
        assert_eq!(
            entries
                .iter()
                .filter(|entry| **entry == "DOMAIN-SUFFIX,tailscale.com,real-ip")
                .count(),
            1
        );
        let once = map.clone();
        fake_ip_exceptions(&mut map, &exclusions).unwrap();
        assert_eq!(map, once);
    }

    #[test]
    fn generated_stun_and_turn_patterns_do_not_match_normal_websites() {
        let rules = exception_rules(DEFAULT_FAKE_IP_EXCLUSIONS);
        let patterns: Vec<_> = rules
            .iter()
            .filter_map(Value::as_str)
            .filter_map(|line| line.strip_prefix("DOMAIN-REGEX,"))
            .map(|line| regex::Regex::new(line.strip_suffix(",real-ip").unwrap()).unwrap())
            .collect();
        for host in [
            "stun.cloudflare.com",
            "stun.l.google.com",
            "one.two.stun.example.com",
            "turn.region.example.net",
        ] {
            assert!(
                patterns.iter().any(|pattern| pattern.is_match(host)),
                "{host}"
            );
        }
        for host in ["claude.ai", "www.google.com", "notstun.example.com"] {
            assert!(
                !patterns.iter().any(|pattern| pattern.is_match(host)),
                "{host}"
            );
        }
    }

    #[test]
    fn redir_host_does_not_need_fake_ip_exceptions() {
        let mut map = config(
            "  enhanced-mode: redir-host\n  fake-ip-filter-mode: whitelist\n  fake-ip-filter: ['*']\n",
        );
        let before = map.clone();
        fake_ip_exceptions(&mut map, &[]).unwrap();
        assert_eq!(map, before);
    }

    #[test]
    fn invalid_filter_settings_fail_instead_of_silently_changing_dns_behaviour() {
        for tail in [
            "  fake-ip-filter: invalid\n",
            "  fake-ip-filter: [1]\n",
            "  fake-ip-filter-mode: false\n",
            "  fake-ip-filter-mode: unknown\n",
        ] {
            let mut map = config(&format!("  enhanced-mode: fake-ip\n{tail}"));
            assert!(fake_ip_exceptions(&mut map, &[]).is_err(), "{tail}");
        }
    }

    #[test]
    fn legacy_blacklist_wildcards_forward_stun_and_keep_ordinary_fake_ip() {
        let mut map =
            config("  enhanced-mode: fake-ip\n  fake-ip-filter: ['+.stun.*.*.*', '*.lan']\n");
        compile_meow_fake_ip_filters(&mut map).unwrap();
        let rules = map["dns"]["response-rules"].as_sequence().unwrap();
        let matcher = rules[1]["match"].as_str().unwrap();
        let provider = matcher.strip_prefix("rule-set:").unwrap();
        let payload = map["rule-providers"][provider]["payload"][0]
            .as_str()
            .unwrap();
        let regex = regex::Regex::new(payload.strip_prefix("DOMAIN-REGEX,").unwrap()).unwrap();
        for host in ["stun.l.google.com", "sub.STUN.l.google.com"] {
            assert!(regex.is_match(host), "{host}");
        }
        for host in ["www.google.com", "notstun.l.google.com", "stun.google.com"] {
            assert!(!regex.is_match(host), "{host}");
        }
        assert_eq!(rules[1]["action"], "forward");
        assert_eq!(rules[2]["match"], "*");
        assert_eq!(rules[2]["action"], "fake-ip");
    }

    #[test]
    fn meow_response_rules_preserve_legacy_order_and_skip_implicit_fake_ip() {
        let mut map = config(
            "  enhanced-mode: fake-ip\n  fake-ip-filter-mode: rule\n  fake-ip-filter: ['DOMAIN-SUFFIX,example.test,real-ip', 'DOMAIN-REGEX,^stun\\.,real-ip', 'MATCH,fake-ip']\n",
        );
        compile_meow_fake_ip_filters(&mut map).unwrap();
        let dns = &map["dns"];
        assert_eq!(dns["fake-ip-filter-mode"], "blacklist");
        assert_eq!(dns["fake-ip-filter"][0], "+.*");
        let rules = dns["response-rules"].as_sequence().unwrap();
        assert_eq!(rules[0]["match"], "+.example.test");
        assert_eq!(rules[0]["action"], "forward");
        assert_eq!(rules[1]["match"], "rule-set:PEKO-FakeIP-Rule");
        assert_eq!(
            map["rule-providers"]["PEKO-FakeIP-Rule"]["behavior"],
            "classical"
        );
        assert_eq!(rules[2]["match"], "*");
        assert_eq!(rules[2]["action"], "fake-ip");
    }

    #[test]
    fn fake_ip_filter_preset_injects_mrs_provider_without_colliding_across_modes() {
        let mut blacklist = config("  enhanced-mode: fake-ip\n  fake-ip-filter: ['+.lan']\n");
        let existing: Value = yaml_serde::from_str(
            "PEKO-FakeIP-Preset: {type: inline, behavior: domain, payload: ['a.test']}\n",
        )
        .unwrap();
        blacklist.insert(Value::from("rule-providers"), existing);
        apply_fake_ip_preset(&mut blacklist, FakeIpFilterPreset::DustinWin).unwrap();
        compile_meow_fake_ip_filters(&mut blacklist).unwrap();
        assert_eq!(
            blacklist["rule-providers"]["PEKO-FakeIP-Preset-1"]["format"],
            "mrs"
        );
        assert_eq!(
            blacklist["rule-providers"]["PEKO-FakeIP-Preset-1"]["path"],
            "./fakeip-presets/fakeip-filter.mrs"
        );
        let rules = blacklist["dns"]["response-rules"].as_sequence().unwrap();
        assert!(
            rules
                .iter()
                .any(|rule| rule["match"] == "rule-set:PEKO-FakeIP-Preset-1"
                    && rule["action"] == "forward")
        );

        let mut rule_mode = config(
            "  enhanced-mode: fake-ip\n  fake-ip-filter-mode: rule\n  fake-ip-filter: ['MATCH,fake-ip']\n",
        );
        apply_fake_ip_preset(&mut rule_mode, FakeIpFilterPreset::DustinWinLite).unwrap();
        compile_meow_fake_ip_filters(&mut rule_mode).unwrap();
        let rules = rule_mode["dns"]["response-rules"].as_sequence().unwrap();
        assert_eq!(rules[0]["match"], "rule-set:PEKO-FakeIP-Preset");
        assert_eq!(rules[0]["action"], "forward");
        assert_eq!(rules[1]["match"], "*");
        assert_eq!(rules[1]["action"], "fake-ip");

        let mut unchanged = config("  enhanced-mode: fake-ip\n  fake-ip-filter: ['+.lan']\n");
        let snapshot = unchanged.clone();
        apply_fake_ip_preset(&mut unchanged, FakeIpFilterPreset::None).unwrap();
        assert_eq!(unchanged, snapshot);
    }

    #[test]
    fn valid_coexistence_interface_allows_windows_spaces_without_weakening_protection() {
        for valid in ["Tailscale", "Tailscale 2", "wg-corp_1", "Ethernet (LAN)"] {
            assert!(valid_coexistence_interface(valid), "{valid}");
        }
        let long = "a".repeat(129);
        for invalid in [
            "",
            "   ",
            long.as_str(),
            "Tailscale\0",
            "Tailscale\n2",
            "Tailscale#1",
            "Tailscale&1",
            "Tailscale'1",
            "Tailscale\"1",
        ] {
            assert!(!valid_coexistence_interface(invalid), "{invalid:?}");
        }
        let spaced = crate::protection::SplitDns {
            domain: "corp.ts.net".into(),
            servers: vec!["100.100.100.100".parse().unwrap()],
            interface: Some("Tailscale 2".into()),
        };
        assert!(!spaced.valid());
    }

    #[test]
    fn tailscale_coexistence_route_exclusions_filter_overlap_and_respect_flag() {
        let base_yaml = "\
tun:
  inet4-address: ['172.19.0.1/30']
  inet6-address: 'fdfe:dcba:9876::1/126'
dns:
  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: fc00::/18
";
        let coexistence = TailscaleCoexistence {
            route_exclusions: vec![
                "0.0.0.0/0".into(),
                "::/0".into(),
                "not-a-cidr".into(),
                "198.18.0.0/24".into(),
                "198.16.0.0/14".into(),
                "fc00::/64".into(),
                "172.19.0.0/24".into(),
                "fdfe:dcba:9876::/64".into(),
                "100.64.0.0/10".into(),
                "100.64.0.1/10".into(),
                "fd7a:115c:a1e0::/48".into(),
                "fd7a:115c:a1e0:0::/48".into(),
            ],
            ..Default::default()
        };

        let mut untouched: Mapping = yaml_serde::from_str(base_yaml).unwrap();
        apply_tailscale_coexistence(&mut untouched, &coexistence, false, false).unwrap();
        assert!(untouched["tun"].get("route-exclude-address").is_none());

        let mut applied: Mapping = yaml_serde::from_str(base_yaml).unwrap();
        apply_tailscale_coexistence(&mut applied, &coexistence, true, false).unwrap();
        assert_eq!(
            applied["tun"]["route-exclude-address"],
            yaml_serde::to_value(["100.64.0.0/10", "fd7a:115c:a1e0::/48"]).unwrap()
        );
        let once = applied.clone();
        apply_tailscale_coexistence(&mut applied, &coexistence, true, false).unwrap();
        assert_eq!(applied, once);

        let only_default_overlap = TailscaleCoexistence {
            route_exclusions: vec!["198.18.10.0/24".into(), "0.0.0.0/0".into()],
            ..Default::default()
        };
        let mut default_range: Mapping = yaml_serde::from_str("dns: {enable: true}\n").unwrap();
        apply_tailscale_coexistence(&mut default_range, &only_default_overlap, true, false)
            .unwrap();
        assert!(default_range.get("tun").is_none());
    }

    #[test]
    fn tailscale_coexistence_split_dns_binds_spaced_alias_preserves_policy_and_skips_protected() {
        let mut map: Mapping = yaml_serde::from_str(
            "\
proxies:
  - name: NodeA
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: AutoAll
    type: select
    include-all-proxies: true
  - name: Main
    type: select
    proxies: [NodeA]
dns:
  enhanced-mode: fake-ip
  fake-ip-filter: ['+.lan']
  nameserver-policy:
    '+.user.example': '192.0.2.53'
    '+.user-alias.example': 'udp://1.1.1.1:53#Tailscale 2'
    'exact.example': 'https://1.1.1.1/dns-query#Main'
",
        )
        .unwrap();
        let coexistence = TailscaleCoexistence {
            interface_alias: Some("Tailscale 2".into()),
            split_dns: vec![
                crate::protection::SplitDns {
                    domain: "corp.ts.net".into(),
                    servers: vec!["100.100.100.100".parse().unwrap()],
                    interface: None,
                },
                crate::protection::SplitDns {
                    domain: "second.example".into(),
                    servers: vec!["fd7a:115c:a1e0::53".parse().unwrap()],
                    interface: Some("Tailscale 3".into()),
                },
                crate::protection::SplitDns {
                    domain: "user.example".into(),
                    servers: vec!["100.100.100.100".parse().unwrap()],
                    interface: None,
                },
                crate::protection::SplitDns {
                    domain: "exact.example".into(),
                    servers: vec!["100.100.100.100".parse().unwrap()],
                    interface: None,
                },
                crate::protection::SplitDns {
                    domain: "api.claude.ai".into(),
                    servers: vec!["100.100.100.100".parse().unwrap()],
                    interface: None,
                },
                crate::protection::SplitDns {
                    domain: "ai".into(),
                    servers: vec!["100.100.100.100".parse().unwrap()],
                    interface: None,
                },
            ],
            ..Default::default()
        };

        apply_tailscale_coexistence(&mut map, &coexistence, false, true).unwrap();
        assert_eq!(
            map["dns"]["nameserver-policy"]["+.corp.ts.net"],
            yaml_serde::to_value(["udp://100.100.100.100:53#PEKO-Tailscale-DNS-0"]).unwrap()
        );
        assert_eq!(
            map["dns"]["nameserver-policy"]["+.second.example"],
            yaml_serde::to_value(["udp://[fd7a:115c:a1e0::53]:53#PEKO-Tailscale-DNS-1"]).unwrap()
        );
        assert_eq!(
            map["dns"]["nameserver-policy"]["+.user.example"],
            "192.0.2.53"
        );
        assert_eq!(
            map["dns"]["nameserver-policy"]["+.user-alias.example"],
            "udp://1.1.1.1:53#Tailscale 2"
        );
        assert_eq!(
            map["dns"]["nameserver-policy"]["exact.example"],
            "https://1.1.1.1/dns-query#Main"
        );
        assert!(
            map["dns"]["nameserver-policy"]
                .get("+.api.claude.ai")
                .is_none()
        );
        assert!(map["dns"]["nameserver-policy"].get("+.ai").is_none());

        let proxies = map["proxies"].as_sequence().unwrap();
        let adapter0 = proxies
            .iter()
            .find(|p| p["name"] == "PEKO-Tailscale-DNS-0")
            .unwrap();
        assert_eq!(adapter0["type"], "direct");
        assert_eq!(adapter0["interface-name"], "Tailscale 2");
        let adapter1 = proxies
            .iter()
            .find(|p| p["name"] == "PEKO-Tailscale-DNS-1")
            .unwrap();
        assert_eq!(adapter1["type"], "direct");
        assert_eq!(adapter1["interface-name"], "Tailscale 3");
        assert_eq!(
            map["proxy-groups"][0]["exclude-filter"],
            "^PEKO\\-Tailscale\\-DNS\\-"
        );

        let filters = filters(&map);
        assert!(filters.contains(&"+.corp.ts.net"));
        assert!(filters.contains(&"+.second.example"));
        assert!(!filters.contains(&"+.api.claude.ai"));
        assert!(!filters.contains(&"+.ai"));

        let once = map.clone();
        apply_tailscale_coexistence(&mut map, &coexistence, false, true).unwrap();
        assert_eq!(map, once);

        let mut compiled: Mapping = yaml_serde::from_str(
            "\
proxies: []
dns:
  enhanced-mode: fake-ip
  fake-ip-filter-mode: blacklist
  fake-ip-filter: ['+.*']
  response-rules:
    - match: '*'
      types: ['A', 'AAAA']
      action: fake-ip
",
        )
        .unwrap();
        let compiled_coex = TailscaleCoexistence {
            interface_alias: Some("Tailscale".into()),
            split_dns: vec![crate::protection::SplitDns {
                domain: "internal.ts.net".into(),
                servers: vec!["100.100.100.100".parse().unwrap()],
                interface: None,
            }],
            ..Default::default()
        };
        apply_tailscale_coexistence(&mut compiled, &compiled_coex, false, false).unwrap();
        let rules = compiled["dns"]["response-rules"].as_sequence().unwrap();
        assert_eq!(rules[0]["match"], "+.internal.ts.net");
        assert_eq!(rules[0]["action"], "forward");
        assert_eq!(rules[1]["match"], "*");
        let compiled_once = compiled.clone();
        apply_tailscale_coexistence(&mut compiled, &compiled_coex, false, false).unwrap();
        assert_eq!(compiled, compiled_once);
    }

    #[test]
    fn tailscale_coexistence_rejects_conflicting_non_direct_adapter_or_group() {
        let coexistence = TailscaleCoexistence {
            interface_alias: Some("Tailscale".into()),
            split_dns: vec![crate::protection::SplitDns {
                domain: "corp.ts.net".into(),
                servers: vec!["100.100.100.100".parse().unwrap()],
                interface: None,
            }],
            ..Default::default()
        };
        let mut bad_proxy: Mapping = yaml_serde::from_str(
            "proxies: [{name: PEKO-Tailscale-DNS-0, type: socks5, server: 127.0.0.1, port: 1080}]\n",
        )
        .unwrap();
        assert!(apply_tailscale_coexistence(&mut bad_proxy, &coexistence, false, false).is_err());
        let mut bad_group: Mapping = yaml_serde::from_str(
            "proxies: []\nproxy-groups: [{name: PEKO-Tailscale-DNS-0, type: select, proxies: [DIRECT]}]\n",
        )
        .unwrap();
        assert!(apply_tailscale_coexistence(&mut bad_group, &coexistence, false, false).is_err());
    }

    #[test]
    fn anti_pollution_routes_overseas_doh_through_match_group_and_keeps_cn_direct() {
        let mut map: Mapping = yaml_serde::from_str(
            "\
proxies:
  - {name: NodeA, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: '🚀 节点选择', type: select, proxies: [NodeA, DIRECT]}
dns:
  enable: true
  enhanced-mode: redir-host
  fallback: ['https://9.9.9.9/dns-query']
  fallback-filter: {geoip: true}
  nameserver: ['https://old.example/dns-query']
  nameserver-policy:
    '+.corp.example': '192.0.2.53'
rules:
  - 'MATCH,🚀 节点选择'
",
        )
        .unwrap();
        apply_anti_pollution(&mut map).unwrap();
        compile_meow_nameservers(&mut map, None).unwrap();
        let dns = &map["dns"];
        assert_eq!(dns["respect-rules"], false);
        assert!(dns.get("fallback").is_none());
        assert!(dns.get("fallback-filter").is_none());
        assert_eq!(
            dns["nameserver"][0],
            "https://1.1.1.1/dns-query?proxy=%F0%9F%9A%80%20%E8%8A%82%E7%82%B9%E9%80%89%E6%8B%A9"
        );
        assert_eq!(
            dns["nameserver"][1],
            "https://8.8.8.8/dns-query?proxy=%F0%9F%9A%80%20%E8%8A%82%E7%82%B9%E9%80%89%E6%8B%A9"
        );
        assert_eq!(
            dns["nameserver-policy"]["geosite:cn"][0],
            "https://doh.pub/dns-query?proxy=DIRECT"
        );
        assert_eq!(
            dns["nameserver-policy"]["geosite:cn"][1],
            "https://dns.alidns.com/dns-query?proxy=DIRECT"
        );
        assert_eq!(dns["nameserver-policy"]["geosite:private"], "system");
        assert_eq!(dns["nameserver-policy"]["+.corp.example"], "192.0.2.53");
        assert_eq!(
            dns["proxy-server-nameserver"],
            yaml_serde::to_value(ANTI_POLLUTION_NODE_BOOTSTRAP).unwrap()
        );
        assert_eq!(
            dns["proxy-server-nameserver-policy"]["+.corp.example"],
            "192.0.2.53"
        );
        assert_eq!(
            dns["direct-nameserver"][0],
            "https://doh.pub/dns-query?proxy=DIRECT"
        );
    }

    #[test]
    fn anti_pollution_falls_back_to_select_group_for_whitelist_rules_and_skips_direct_only_profiles()
     {
        let mut whitelist: Mapping = yaml_serde::from_str(
            "\
proxies:
  - {name: NodeA, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: Auto, type: url-test, proxies: [NodeA]}
  - {name: MainSelect, type: select, proxies: [Auto, DIRECT]}
dns:
  enable: true
  nameserver: ['https://doh.pub/dns-query']
rules:
  - 'MATCH,DIRECT'
",
        )
        .unwrap();
        apply_anti_pollution(&mut whitelist).unwrap();
        assert_eq!(
            whitelist["dns"]["nameserver"][0],
            "https://1.1.1.1/dns-query#MainSelect"
        );

        let mut direct_only: Mapping = yaml_serde::from_str(
            "\
proxies:
  - {name: LocalDirect, type: direct}
proxy-groups:
  - {name: EmptyGroup, type: select, proxies: [DIRECT]}
dns:
  enable: true
  nameserver: ['https://doh.pub/dns-query']
rules:
  - 'MATCH,DIRECT'
",
        )
        .unwrap();
        let snapshot = direct_only.clone();
        apply_anti_pollution(&mut direct_only).unwrap();
        assert_eq!(direct_only, snapshot);
    }

    #[test]
    fn anti_pollution_preserves_existing_node_bootstrap_and_custom_nameserver_policy() {
        let mut map: Mapping = yaml_serde::from_str(
            "\
proxies:
  - {name: NodeA, type: socks5, server: 127.0.0.1, port: 1080}
dns:
  enable: true
  proxy-server-nameserver: ['223.6.6.6']
  direct-nameserver: ['119.29.29.29']
  nameserver-policy:
    'geosite:private': ['192.0.2.53']
    'geosite:cn': ['114.114.114.114']
    '+.internal.example': ['10.0.0.1']
rules:
  - 'MATCH,NodeA'
",
        )
        .unwrap();
        apply_anti_pollution(&mut map).unwrap();
        let dns = &map["dns"];
        assert_eq!(
            dns["proxy-server-nameserver"],
            yaml_serde::to_value(["223.6.6.6"]).unwrap()
        );
        assert!(dns.get("proxy-server-nameserver-policy").is_none());
        assert_eq!(
            dns["direct-nameserver"],
            yaml_serde::to_value(["119.29.29.29"]).unwrap()
        );
        assert_eq!(
            dns["nameserver-policy"]["geosite:private"],
            yaml_serde::to_value(["192.0.2.53"]).unwrap()
        );
        assert_eq!(
            dns["nameserver-policy"]["geosite:cn"],
            yaml_serde::to_value(ANTI_POLLUTION_DIRECT_DOH).unwrap()
        );
        assert_eq!(
            dns["nameserver-policy"]["+.internal.example"],
            yaml_serde::to_value(["10.0.0.1"]).unwrap()
        );
        assert_eq!(dns["nameserver"][0], "https://1.1.1.1/dns-query#NodeA");
    }

    #[test]
    fn geosite_fake_ip_exclusions_compile_cleanly_across_blacklist_whitelist_and_rule_modes() {
        let mut blacklist = config("  enhanced-mode: fake-ip\n  fake-ip-filter: ['+.lan']\n");
        fake_ip_exceptions(&mut blacklist, &["geosite:cn", "geosite:private"]).unwrap();
        compile_meow_fake_ip_filters(&mut blacklist).unwrap();
        let rules = blacklist["dns"]["response-rules"].as_sequence().unwrap();
        assert!(
            rules
                .iter()
                .any(|r| r["match"] == "geosite:cn" && r["action"] == "forward")
        );
        assert!(
            rules
                .iter()
                .any(|r| r["match"] == "geosite:private" && r["action"] == "forward")
        );
        assert_eq!(rules.last().unwrap()["action"], "fake-ip");

        let mut whitelist = config(
            "  enhanced-mode: fake-ip\n  fake-ip-filter-mode: whitelist\n  fake-ip-filter: ['+.example.com']\n",
        );
        fake_ip_exceptions(&mut whitelist, &["geosite:cn", "geosite:private"]).unwrap();
        assert_eq!(
            &filters(&whitelist)[..2],
            &["GEOSITE,cn,real-ip", "GEOSITE,private,real-ip"]
        );
        compile_meow_fake_ip_filters(&mut whitelist).unwrap();
        let rules = whitelist["dns"]["response-rules"].as_sequence().unwrap();
        assert_eq!(rules[0]["match"], "geosite:cn");
        assert_eq!(rules[0]["action"], "forward");
        assert_eq!(rules[1]["match"], "geosite:private");
        assert_eq!(rules[1]["action"], "forward");

        let mut rule_mode = config(
            "  enhanced-mode: fake-ip\n  fake-ip-filter-mode: rule\n  fake-ip-filter: ['MATCH,fake-ip']\n",
        );
        fake_ip_exceptions(&mut rule_mode, &["geosite:cn", "geosite:private"]).unwrap();
        compile_meow_fake_ip_filters(&mut rule_mode).unwrap();
        let rules = rule_mode["dns"]["response-rules"].as_sequence().unwrap();
        assert_eq!(rules[0]["match"], "geosite:cn");
        assert_eq!(rules[0]["action"], "forward");
        assert_eq!(rules[1]["match"], "geosite:private");
        assert_eq!(rules[1]["action"], "forward");
        assert_eq!(rules[2]["match"], "*");
        assert_eq!(rules[2]["action"], "fake-ip");
    }

    #[test]
    fn tailscale_coexistence_endpoint_independent_nat_respects_flag_and_explicit_bool() {
        let coexistence = TailscaleCoexistence::default();

        let mut untouched: Mapping = yaml_serde::from_str("tun: {enable: false}\n").unwrap();
        apply_tailscale_coexistence_with_options(
            &mut untouched,
            &coexistence,
            TailscaleApplyOptions {
                apply_route_exclusions: false,
                apply_endpoint_independent_nat: false,
                protected: false,
            },
        )
        .unwrap();
        assert!(untouched["tun"].get("endpoint-independent-nat").is_none());

        let mut enabled: Mapping = yaml_serde::from_str("tun: {enable: false}\n").unwrap();
        apply_tailscale_coexistence_with_options(
            &mut enabled,
            &coexistence,
            TailscaleApplyOptions {
                apply_route_exclusions: false,
                apply_endpoint_independent_nat: true,
                protected: false,
            },
        )
        .unwrap();
        assert_eq!(enabled["tun"]["endpoint-independent-nat"], true);

        let mut explicit_false: Mapping =
            yaml_serde::from_str("tun: {endpoint-independent-nat: false}\n").unwrap();
        apply_tailscale_coexistence_with_options(
            &mut explicit_false,
            &coexistence,
            TailscaleApplyOptions {
                apply_route_exclusions: false,
                apply_endpoint_independent_nat: true,
                protected: false,
            },
        )
        .unwrap();
        assert_eq!(explicit_false["tun"]["endpoint-independent-nat"], false);

        let mut null_value: Mapping =
            yaml_serde::from_str("tun: {endpoint-independent-nat: null}\n").unwrap();
        apply_tailscale_coexistence_with_options(
            &mut null_value,
            &coexistence,
            TailscaleApplyOptions {
                apply_route_exclusions: false,
                apply_endpoint_independent_nat: true,
                protected: false,
            },
        )
        .unwrap();
        assert_eq!(null_value["tun"]["endpoint-independent-nat"], true);
    }
}
