//! Live & offline HarmonyOS runtime control bridge (proxies, delays, traffic, connections,
//! rules, bounded log ring, egress network check, and controller.json metadata).

use crate::{
    app_settings::{self, AppSettings},
    profile::IMPORTED_PROFILE,
    receipt::{self, Phase},
    subscriptions,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use futures_util::{StreamExt, stream};
use peko_client_core::{
    config::{self, atomic_write},
    network::client_builder,
    probe::{country_name, trace_country},
};
use reqwest::{Client, Method, StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::{self, File},
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use uuid::Uuid;

pub(crate) const CONTROLLER_FILE: &str = "vpn/controller.json";
const SELECTIONS_FILE: &str = "selections.json";
const MAX_CONTROLLER_BYTES: u64 = 16 * 1024;
const MAX_SELECTIONS_BYTES: u64 = 256 * 1024;
const MAX_CONNECTIONS_LIMIT: usize = 200;
const MAX_LOG_RING: usize = 300;
const GROUP_DELAY_CONCURRENCY: usize = 6;
const DEFAULT_RULES_LIMIT: usize = 300;
const MAX_RULES_LIMIT: usize = 1000;
const DEFAULT_LOGS_LIMIT: usize = 200;
const DEFAULT_DELAY_TIMEOUT_MS: u64 = 5000;

static RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("harmonyos app action runtime")
});

static LOCAL_HTTP: LazyLock<Client> = LazyLock::new(|| {
    client_builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(5))
        .build()
        .expect("loopback controller client")
});

static PROBE_HTTP: LazyLock<Client> = LazyLock::new(|| {
    client_builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(2))
        .build()
        .expect("loopback probe client")
});

static STREAM_HTTP: LazyLock<Client> = LazyLock::new(|| {
    client_builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(2))
        .build()
        .expect("loopback stream client")
});

#[derive(Debug, Clone)]
struct TrafficSample {
    generation: String,
    upload_total: u64,
    download_total: u64,
    last_up_speed: u64,
    last_down_speed: u64,
    sampled_at: Instant,
}

static SPEED_TRACKER: Mutex<Option<TrafficSample>> = Mutex::new(None);

#[derive(Default)]
struct LogState {
    generation: Option<String>,
    cancel: Option<Arc<AtomicBool>>,
    entries: VecDeque<LogEntry>,
}

static LOG_STATE: LazyLock<Mutex<LogState>> = LazyLock::new(|| Mutex::new(LogState::default()));

pub(crate) fn runtime() -> &'static tokio::runtime::Runtime {
    &RUNTIME
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControllerInfo {
    pub(crate) generation: String,
    pub(crate) address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ipc_address: Option<String>,
    pub(crate) secret: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyNodeInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub delay_ms: Option<u32>,
    pub alive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyGroupInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub now: String,
    pub all: Vec<ProxyNodeInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxiesListResult {
    pub live: bool,
    pub mode: String,
    pub groups: Vec<ProxyGroupInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeSnapshot {
    pub live: bool,
    pub mode: String,
    pub core_version: String,
    pub up_speed: u64,
    pub down_speed: u64,
    pub upload_total: u64,
    pub download_total: u64,
    pub active_connections: usize,
    pub active_profile_name: String,
    pub selected_summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionEntry {
    pub id: String,
    pub host: String,
    pub dst_ip: String,
    pub dst_port: String,
    pub network: String,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    pub upload: u64,
    pub download: u64,
    pub start: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionsListResult {
    pub live: bool,
    pub upload_total: u64,
    pub download_total: u64,
    pub connections: Vec<ConnectionEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleEntry {
    #[serde(rename = "type")]
    pub kind: String,
    pub payload: String,
    pub proxy: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulesListResult {
    pub live: bool,
    pub total: usize,
    pub rules: Vec<RuleEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub time: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogsReadResult {
    pub live: bool,
    pub logs: Vec<LogEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkCheckResult {
    pub ip: String,
    pub country: String,
    pub isp: String,
    pub latency_ms: u64,
    pub checked_at: String,
}

/// Generate a fresh 64-character lowercase hex secret from OS CSPRNG. Never log the return value.
#[cfg_attr(not(any(target_env = "ohos", test)), allow(dead_code))]
pub(crate) fn generate_secret() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

#[cfg_attr(not(target_env = "ohos"), allow(dead_code))]
pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right.iter())
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

fn valid_loopback_addr(address: &str) -> bool {
    address
        .parse::<SocketAddr>()
        .is_ok_and(|addr| addr.ip().is_loopback() && addr.port() != 0)
}

/// Apply saved app settings (`mode`, `log-level`, `ipv6`) and inject our private loopback
/// `external-controller` + `secret` into a prepared core YAML document.
#[cfg_attr(not(any(target_env = "ohos", test)), allow(dead_code))]
pub(crate) fn inject_runtime_controls(
    yaml: &str,
    settings: &AppSettings,
    controller_address: &str,
    controller_secret: &str,
) -> Result<String> {
    ensure!(
        valid_loopback_addr(controller_address),
        "Controller address must be a concrete loopback socket address"
    );
    ensure!(
        !controller_secret.is_empty(),
        "Controller secret must be non-empty"
    );
    let mut doc: yaml_serde::Value =
        yaml_serde::from_str(yaml).context("Invalid prepared core YAML")?;
    let map = doc
        .as_mapping_mut()
        .context("Expected a prepared core YAML mapping")?;
    map.insert("mode".into(), settings.mode.clone().into());
    map.insert("log-level".into(), settings.log_level.clone().into());
    map.insert("ipv6".into(), settings.ipv6.into());
    if let Some(dns) = map.get_mut("dns").and_then(yaml_serde::Value::as_mapping_mut) {
        dns.insert("ipv6".into(), settings.ipv6.into());
    }
    map.insert("external-controller".into(), controller_address.into());
    map.insert("secret".into(), controller_secret.into());
    crate::profile_yaml::render(&doc)
}

#[cfg_attr(not(any(target_env = "ohos", test)), allow(dead_code))]
pub(crate) fn write_controller_info(root: &Path, info: &ControllerInfo) -> Result<()> {
    ensure!(root.is_absolute(), "Expected an absolute root directory");
    ensure!(
        receipt::valid_generation(&info.generation)
            && valid_loopback_addr(&info.address)
            && !info.secret.is_empty()
            && info
                .ipc_address
                .as_deref()
                .is_none_or(valid_loopback_addr),
        "Invalid controller metadata"
    );
    let bytes = serde_json::to_vec(info)?;
    atomic_write(&root.join(CONTROLLER_FILE), &bytes)
}

#[cfg_attr(not(target_env = "ohos"), allow(dead_code))]
pub(crate) fn remove_controller_info(root: &Path, generation: Option<&str>) {
    let path = root.join(CONTROLLER_FILE);
    if let Some(expected_gen) = generation
        && let Ok(Some(current)) = read_controller_info_raw(root)
        && current.generation != expected_gen
    {
        return;
    }
    let _ = fs::remove_file(path);
}

fn read_controller_info_raw(root: &Path) -> Result<Option<ControllerInfo>> {
    let file = match File::open(root.join(CONTROLLER_FILE)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_CONTROLLER_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_CONTROLLER_BYTES,
        "Controller metadata is too large"
    );
    let info: ControllerInfo = serde_json::from_slice(&bytes)?;
    if !receipt::valid_generation(&info.generation)
        || !valid_loopback_addr(&info.address)
        || info.secret.is_empty()
        || info
            .ipc_address
            .as_deref()
            .is_some_and(|addr| !valid_loopback_addr(addr))
    {
        return Ok(None);
    }
    Ok(Some(info))
}

/// Returns whether the VPN extension receipt is currently in `Starting` or `Ready`.
pub(crate) fn is_vpn_active(root: &Path) -> bool {
    receipt::read_receipt(root)
        .ok()
        .flatten()
        .is_some_and(|r| matches!(r.phase, Phase::Starting | Phase::Ready))
}

/// Returns live controller info ONLY when `receipt.json` reports `Phase::Ready` with a live
/// lock AND `vpn/controller.json` matches that exact generation.
pub(crate) fn live_controller(root: &Path) -> Option<ControllerInfo> {
    let receipt = receipt::read_receipt(root).ok().flatten()?;
    if receipt.phase != Phase::Ready {
        return None;
    }
    let info = read_controller_info_raw(root).ok().flatten()?;
    (info.generation == receipt.generation).then_some(info)
}

pub(crate) fn load_selections(root: &Path) -> BTreeMap<String, String> {
    let Ok(file) = File::open(root.join(SELECTIONS_FILE)) else {
        return BTreeMap::new();
    };
    let mut bytes = Vec::new();
    if file
        .take(MAX_SELECTIONS_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_SELECTIONS_BYTES
    {
        return BTreeMap::new();
    }
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub(crate) fn save_selection(root: &Path, group: &str, proxy: &str) -> Result<()> {
    ensure!(root.is_absolute(), "Expected an absolute root directory");
    let mut map = load_selections(root);
    map.insert(group.to_owned(), proxy.to_owned());
    let bytes = serde_json::to_vec_pretty(&map)?;
    ensure!(
        bytes.len() as u64 <= MAX_SELECTIONS_BYTES,
        "Selections file is too large"
    );
    atomic_write(&root.join(SELECTIONS_FILE), &bytes)
}

fn controller_url(address: &str, segments: &[&str]) -> Result<Url> {
    let mut url = Url::parse(&format!("http://{address}/"))?;
    url.path_segments_mut()
        .map_err(|_| anyhow!("Invalid controller URL"))?
        .clear()
        .extend(segments);
    Ok(url)
}

/// Best-effort replay of persisted `<filesDir>/selections.json` onto a freshly started core.
#[cfg_attr(not(target_env = "ohos"), allow(dead_code))]
pub(crate) fn restore_selections_best_effort(
    root: &Path,
    controller_address: &str,
    controller_secret: &str,
) {
    let selections = load_selections(root);
    if selections.is_empty() {
        return;
    }
    let address = controller_address.to_owned();
    let secret = controller_secret.to_owned();
    runtime().block_on(async move {
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            let Ok(url) = controller_url(&address, &["proxies"]) else {
                return;
            };
            let Ok(resp) = LOCAL_HTTP.get(url).bearer_auth(&secret).send().await else {
                return;
            };
            if !resp.status().is_success() {
                return;
            }
            let Ok(doc) = resp.json::<ControllerProxiesDoc>().await else {
                return;
            };
            for (group, chosen) in selections {
                let Some(entry) = doc.proxies.get(&group) else {
                    continue;
                };
                if entry.kind.eq_ignore_ascii_case("selector")
                    && entry.now != chosen
                    && entry.all.iter().any(|candidate| candidate == &chosen)
                    && let Ok(put_url) = controller_url(&address, &["proxies", &group])
                {
                    let _ = LOCAL_HTTP
                        .put(put_url)
                        .bearer_auth(&secret)
                        .json(&json!({ "name": chosen }))
                        .send()
                        .await;
                }
            }
        })
        .await;
    });
}

/// Live-apply `mode` and/or `log-level` onto a running VPN session.
/// Uses `ipcAddress` when exposed by `vpn_bridge.rs` (required for `libflclash_rust.so` where
/// `external-controller` returns 405 on `PATCH /configs`), falling back to `PATCH /configs`
/// directly on `address`.
pub(crate) async fn patch_live_config(
    root: &Path,
    mode: Option<&str>,
    log_level: Option<&str>,
) -> Result<bool> {
    let Some(ctrl) = live_controller(root) else {
        return Ok(false);
    };
    let mut body = serde_json::Map::new();
    if let Some(mode) = mode {
        body.insert("mode".into(), Value::String(mode.to_owned()));
    }
    if let Some(level) = log_level {
        body.insert("log-level".into(), Value::String(level.to_owned()));
    }
    if body.is_empty() {
        return Ok(false);
    }
    let payload = Value::Object(body);

    // Try the authenticated IPC config bridge first when available (handles Meow H1 405 guard).
    if let Some(ipc_addr) = &ctrl.ipc_address {
        let url = controller_url(ipc_addr, &["configs"])?;
        if let Ok(resp) = LOCAL_HTTP
            .request(Method::PATCH, url)
            .bearer_auth(&ctrl.secret)
            .json(&payload)
            .send()
            .await
            && resp.status().is_success()
        {
            return Ok(true);
        }
    }

    // Fallback to direct `PATCH /configs` on `external-controller`.
    let url = controller_url(&ctrl.address, &["configs"])?;
    let resp = LOCAL_HTTP
        .request(Method::PATCH, url)
        .bearer_auth(&ctrl.secret)
        .json(&payload)
        .send()
        .await
        .context("Unable to reach live controller for config update")?;
    if resp.status().is_success() {
        Ok(true)
    } else {
        bail!("Live controller rejected config update (HTTP {})", resp.status())
    }
}

#[derive(Debug, Default, Deserialize)]
struct ControllerProxiesDoc {
    #[serde(default)]
    proxies: BTreeMap<String, ControllerProxyEntry>,
}

#[derive(Debug, Default, Deserialize)]
struct ControllerProxyEntry {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    now: String,
    #[serde(default, deserialize_with = "null_vec")]
    all: Vec<String>,
    #[serde(default, deserialize_with = "null_vec")]
    history: Vec<ControllerDelayHistory>,
    #[serde(default)]
    alive: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct ControllerDelayHistory {
    #[serde(default)]
    delay: u32,
}

#[derive(Debug, Default, Deserialize)]
struct ControllerConfigsDoc {
    #[serde(default)]
    mode: String,
}

#[derive(Debug, Default, Deserialize)]
struct ControllerVersionDoc {
    #[serde(default)]
    version: String,
}

#[derive(Debug, Default, Deserialize)]
struct ControllerConnectionsDoc {
    #[serde(rename = "uploadTotal", default)]
    upload_total: u64,
    #[serde(rename = "downloadTotal", default)]
    download_total: u64,
    #[serde(rename = "connectionCount", default)]
    connection_count: Option<usize>,
    #[serde(default, deserialize_with = "null_vec")]
    connections: Vec<ControllerConnectionRaw>,
}

#[derive(Debug, Default, Deserialize)]
struct ControllerConnectionRaw {
    #[serde(default)]
    id: String,
    #[serde(default)]
    metadata: ControllerConnectionMeta,
    #[serde(default)]
    upload: u64,
    #[serde(default)]
    download: u64,
    #[serde(default)]
    start: String,
    #[serde(default, deserialize_with = "null_vec")]
    chains: Vec<String>,
    #[serde(default)]
    rule: String,
    #[serde(rename = "rulePayload", default)]
    rule_payload: String,
}

#[derive(Debug, Default, Deserialize)]
struct ControllerConnectionMeta {
    #[serde(default)]
    host: String,
    #[serde(rename = "sniffHost", default)]
    sniff_host: String,
    #[serde(rename = "destinationIP", default)]
    destination_ip: String,
    #[serde(rename = "destinationPort", default, deserialize_with = "port_string")]
    destination_port: String,
    #[serde(default)]
    network: String,
}

#[derive(Debug, Default, Deserialize)]
struct ControllerRulesDoc {
    #[serde(default, deserialize_with = "null_vec")]
    rules: Vec<RuleEntry>,
}

fn null_vec<'de, D, T>(deserializer: D) -> std::result::Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

fn port_string<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct Visitor;
    impl serde::de::Visitor<'_> for Visitor {
        type Value = String;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a port string or integer")
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(v.to_owned())
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(v.to_string())
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(String::new())
        }
    }
    deserializer.deserialize_any(Visitor)
}

async fn get_controller_json<T: serde::de::DeserializeOwned>(
    ctrl: &ControllerInfo,
    segments: &[&str],
    query: &[(&str, &str)],
) -> Result<T> {
    let mut url = controller_url(&ctrl.address, segments)?;
    if !query.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in query {
            pairs.append_pair(k, v);
        }
    }
    let resp = LOCAL_HTTP
        .get(url)
        .bearer_auth(&ctrl.secret)
        .send()
        .await
        .context("Unable to connect to live core controller")?;
    if !resp.status().is_success() {
        bail!("Live controller returned HTTP {}", resp.status());
    }
    resp.json::<T>().await.context("Invalid controller JSON")
}

fn normalize_protocol_type(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ss" | "shadowsocks" => "Shadowsocks".into(),
        "ssr" | "shadowsocksr" => "ShadowsocksR".into(),
        "vmess" => "VMess".into(),
        "vless" => "VLESS".into(),
        "trojan" => "Trojan".into(),
        "hysteria" => "Hysteria".into(),
        "hysteria2" | "hy2" => "Hysteria2".into(),
        "tuic" => "TUIC".into(),
        "wireguard" | "wg" => "WireGuard".into(),
        "socks5" | "socks" => "Socks5".into(),
        "http" => "HTTP".into(),
        "snell" => "Snell".into(),
        "ssh" => "SSH".into(),
        "anytls" => "AnyTLS".into(),
        "direct" => "Direct".into(),
        "reject" => "Reject".into(),
        "reject-drop" | "rejectdrop" => "RejectDrop".into(),
        "pass" => "Pass".into(),
        "compatible" => "Compatible".into(),
        "select" | "selector" => "Selector".into(),
        "url-test" | "urltest" => "URLTest".into(),
        "fallback" => "Fallback".into(),
        "load-balance" | "loadbalance" => "LoadBalance".into(),
        "relay" => "Relay".into(),
        other if !other.is_empty() => raw.trim().to_owned(),
        _ => "Proxy".into(),
    }
}

fn builtin_proxy_type(name: &str) -> Option<&'static str> {
    match name {
        "DIRECT" => Some("Direct"),
        "REJECT" => Some("Reject"),
        "REJECT-DROP" => Some("RejectDrop"),
        "PASS" => Some("Pass"),
        "COMPATIBLE" => Some("Compatible"),
        _ => None,
    }
}

fn yaml_group_order(root: &Path) -> Vec<String> {
    let Ok(raw) = config::read_profile(&root.join(IMPORTED_PROFILE)) else {
        return Vec::new();
    };
    let Ok(doc) = crate::profile_yaml::parse(&raw)
        .or_else(|_| yaml_serde::from_str::<yaml_serde::Value>(&raw).map_err(anyhow::Error::from))
    else {
        return Vec::new();
    };
    doc["proxy-groups"]
        .as_sequence()
        .into_iter()
        .flatten()
        .filter_map(|g| g["name"].as_str().map(str::to_owned))
        .collect()
}

fn build_live_groups(
    root: &Path,
    doc: &ControllerProxiesDoc,
    mode: &str,
) -> Vec<ProxyGroupInfo> {
    let mut ordered_names = Vec::new();
    let mut seen = BTreeSet::new();

    if mode == "global"
        && doc.proxies.contains_key("GLOBAL")
        && seen.insert("GLOBAL".to_owned())
    {
        ordered_names.push("GLOBAL".to_owned());
    }

    // Prefer YAML order first, then GLOBAL.all order, then any remaining groups.
    for name in yaml_group_order(root) {
        if let Some(entry) = doc.proxies.get(&name)
            && !entry.all.is_empty()
            && seen.insert(name.clone())
        {
            ordered_names.push(name);
        }
    }
    if let Some(global) = doc.proxies.get("GLOBAL") {
        for name in &global.all {
            if let Some(entry) = doc.proxies.get(name)
                && !entry.all.is_empty()
                && name != "GLOBAL"
                && seen.insert(name.clone())
            {
                ordered_names.push(name.clone());
            }
        }
    }
    for (name, entry) in &doc.proxies {
        if !entry.all.is_empty() && name != "GLOBAL" && seen.insert(name.clone()) {
            ordered_names.push(name.clone());
        }
    }
    if ordered_names.is_empty()
        && doc
            .proxies
            .get("GLOBAL")
            .is_some_and(|entry| !entry.all.is_empty())
    {
        ordered_names.push("GLOBAL".to_owned());
    }

    ordered_names
        .into_iter()
        .filter_map(|name| {
            let entry = doc.proxies.get(&name)?;
            let all = entry
                .all
                .iter()
                .map(|member_name| {
                    if let Some(member) = doc.proxies.get(member_name) {
                        let last_delay = member.history.last().map(|h| h.delay);
                        let delay_ms = last_delay.filter(|&d| d > 0);
                        let alive = member
                            .alive
                            .unwrap_or_else(|| last_delay.is_none_or(|d| d > 0));
                        ProxyNodeInfo {
                            name: member_name.clone(),
                            kind: if member.kind.is_empty() {
                                builtin_proxy_type(member_name)
                                    .unwrap_or("Proxy")
                                    .to_owned()
                            } else {
                                member.kind.clone()
                            },
                            delay_ms,
                            alive,
                        }
                    } else {
                        ProxyNodeInfo {
                            name: member_name.clone(),
                            kind: builtin_proxy_type(member_name)
                                .unwrap_or("Proxy")
                                .to_owned(),
                            delay_ms: None,
                            alive: true,
                        }
                    }
                })
                .collect();
            Some(ProxyGroupInfo {
                name,
                kind: if entry.kind.is_empty() {
                    "Selector".to_owned()
                } else {
                    entry.kind.clone()
                },
                now: entry.now.clone(),
                all,
            })
        })
        .collect()
}

fn build_offline_groups(root: &Path) -> Vec<ProxyGroupInfo> {
    let Ok(raw) = config::read_profile(&root.join(IMPORTED_PROFILE)) else {
        return Vec::new();
    };
    let Ok(doc) = crate::profile_yaml::parse(&raw)
        .or_else(|_| yaml_serde::from_str::<yaml_serde::Value>(&raw).map_err(anyhow::Error::from))
    else {
        return Vec::new();
    };
    let selections = load_selections(root);
    let mut node_types: BTreeMap<String, String> = BTreeMap::new();
    for proxy in doc["proxies"].as_sequence().into_iter().flatten() {
        if let Some(name) = proxy["name"].as_str() {
            let kind = proxy["type"].as_str().unwrap_or("proxy");
            node_types.insert(name.to_owned(), normalize_protocol_type(kind));
        }
    }
    for group in doc["proxy-groups"].as_sequence().into_iter().flatten() {
        if let Some(name) = group["name"].as_str() {
            let kind = group["type"].as_str().unwrap_or("select");
            node_types.insert(name.to_owned(), normalize_protocol_type(kind));
        }
    }

    let mut groups = Vec::new();
    for group in doc["proxy-groups"].as_sequence().into_iter().flatten() {
        let Some(name) = group["name"].as_str() else {
            continue;
        };
        let kind = normalize_protocol_type(group["type"].as_str().unwrap_or("select"));
        let member_names: Vec<String> = group["proxies"]
            .as_sequence()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        let now = selections
            .get(name)
            .filter(|saved| member_names.iter().any(|m| m == *saved))
            .cloned()
            .or_else(|| member_names.first().cloned())
            .unwrap_or_default();
        let all = member_names
            .into_iter()
            .map(|member| {
                let kind = node_types
                    .get(&member)
                    .cloned()
                    .or_else(|| builtin_proxy_type(&member).map(str::to_owned))
                    .unwrap_or_else(|| "Proxy".to_owned());
                ProxyNodeInfo {
                    name: member,
                    kind,
                    delay_ms: None,
                    alive: true,
                }
            })
            .collect();
        groups.push(ProxyGroupInfo {
            name: name.to_owned(),
            kind,
            now,
            all,
        });
    }
    groups
}

pub async fn proxies_list(root: &Path) -> Result<ProxiesListResult> {
    let settings = app_settings::load(root).unwrap_or_default();
    if let Some(ctrl) = live_controller(root) {
        let proxies_res = get_controller_json::<ControllerProxiesDoc>(&ctrl, &["proxies"], &[]).await;
        if let Ok(doc) = proxies_res {
            let mode = get_controller_json::<ControllerConfigsDoc>(&ctrl, &["configs"], &[])
                .await
                .ok()
                .and_then(|cfg| app_settings::normalize_mode(&cfg.mode).ok())
                .unwrap_or_else(|| settings.mode.clone());
            let groups = build_live_groups(root, &doc, &mode);
            return Ok(ProxiesListResult {
                live: true,
                mode,
                groups,
            });
        }
    }
    Ok(ProxiesListResult {
        live: false,
        mode: settings.mode,
        groups: build_offline_groups(root),
    })
}

pub async fn proxy_select(root: &Path, group: &str, proxy: &str) -> Result<()> {
    let group = group.trim();
    let proxy = proxy.trim();
    ensure!(
        !group.is_empty() && !proxy.is_empty(),
        "Proxy group and node name are required"
    );
    if let Some(ctrl) = live_controller(root) {
        let url = controller_url(&ctrl.address, &["proxies", group])?;
        let resp = LOCAL_HTTP
            .put(url)
            .bearer_auth(&ctrl.secret)
            .json(&json!({ "name": proxy }))
            .send()
            .await
            .context("Unable to connect to live controller")?;
        if !resp.status().is_success() {
            bail!("切换节点失败（HTTP {}）", resp.status());
        }
    }
    save_selection(root, group, proxy)?;
    record_app_log("info", &format!("Proxy selection updated: {group} -> {proxy}"));
    Ok(())
}

async fn measure_single_delay(
    ctrl: &ControllerInfo,
    proxy: &str,
    test_url: &str,
    timeout_ms: u64,
) -> Result<Option<u32>> {
    #[derive(Deserialize)]
    struct DelayResponse {
        #[serde(default)]
        delay: u32,
    }
    let mut url = controller_url(&ctrl.address, &["proxies", proxy, "delay"])?;
    let timeout_str = timeout_ms.to_string();
    url.query_pairs_mut()
        .append_pair("url", test_url)
        .append_pair("timeout", &timeout_str);
    let http_timeout = Duration::from_millis(timeout_ms.saturating_add(2500));
    let response = PROBE_HTTP
        .get(url)
        .bearer_auth(&ctrl.secret)
        .timeout(http_timeout)
        .send()
        .await;
    match response {
        Ok(resp) if resp.status().is_success() => {
            let parsed: DelayResponse = resp.json().await.unwrap_or(DelayResponse { delay: 0 });
            Ok((parsed.delay > 0).then_some(parsed.delay))
        }
        Ok(resp)
            if matches!(
                resp.status(),
                StatusCode::GATEWAY_TIMEOUT
                    | StatusCode::REQUEST_TIMEOUT
                    | StatusCode::SERVICE_UNAVAILABLE
                    | StatusCode::BAD_GATEWAY
                    | StatusCode::INTERNAL_SERVER_ERROR
                    | StatusCode::NOT_FOUND
            ) =>
        {
            Ok(None)
        }
        Ok(resp) => bail!("Delay check rejected (HTTP {})", resp.status()),
        Err(error) if error.is_timeout() => Ok(None),
        Err(error) => Err(error).context("Unable to connect to live controller"),
    }
}

fn resolve_delay_params(
    root: &Path,
    url: Option<&str>,
    timeout_ms: Option<u64>,
) -> Result<(String, u64)> {
    let settings = app_settings::load(root).unwrap_or_default();
    let test_url = match url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => app_settings::normalize_delay_test_url(custom)?,
        None => settings.delay_test_url,
    };
    let timeout = timeout_ms
        .unwrap_or(DEFAULT_DELAY_TIMEOUT_MS)
        .clamp(500, 15_000);
    Ok((test_url, timeout))
}

pub async fn proxy_delay(
    root: &Path,
    proxy: &str,
    url: Option<&str>,
    timeout_ms: Option<u64>,
) -> Result<Option<u32>> {
    let proxy = proxy.trim();
    ensure!(!proxy.is_empty(), "Proxy name is required");
    let ctrl = live_controller(root).context("VPN 未连接，无法测速")?;
    let (test_url, timeout) = resolve_delay_params(root, url, timeout_ms)?;
    measure_single_delay(&ctrl, proxy, &test_url, timeout).await
}

fn is_non_dialable_member(name: &str, kind: Option<&str>) -> bool {
    matches!(
        name,
        "REJECT" | "REJECT-DROP" | "PASS" | "PASS-RULE" | "COMPATIBLE"
    ) || kind.is_some_and(|k| {
        matches!(
            k.to_ascii_lowercase().as_str(),
            "reject" | "rejectdrop" | "pass" | "compatible" | "dns"
        )
    })
}

pub async fn proxy_group_delay(
    root: &Path,
    group: &str,
    url: Option<&str>,
    timeout_ms: Option<u64>,
) -> Result<BTreeMap<String, Option<u32>>> {
    let group = group.trim();
    ensure!(!group.is_empty(), "Proxy group name is required");
    let ctrl = live_controller(root).context("VPN 未连接，无法测速")?;
    let (test_url, timeout) = resolve_delay_params(root, url, timeout_ms)?;

    let doc: ControllerProxiesDoc = get_controller_json(&ctrl, &["proxies"], &[]).await?;
    let entry = doc.proxies.get(group).context("策略组不存在")?;

    let mut unique = Vec::new();
    let mut seen = BTreeSet::new();
    let mut results = BTreeMap::new();
    for member in &entry.all {
        if !seen.insert(member.clone()) {
            continue;
        }
        let kind = doc.proxies.get(member).map(|p| p.kind.as_str());
        if is_non_dialable_member(member, kind) {
            results.insert(member.clone(), None);
        } else {
            unique.push(member.clone());
        }
    }

    let mut pending = stream::iter(unique.into_iter().map(|member| {
        let ctrl = ctrl.clone();
        let test_url = test_url.clone();
        async move {
            let delay = measure_single_delay(&ctrl, &member, &test_url, timeout)
                .await
                .unwrap_or(None);
            (member, delay)
        }
    }))
    .buffer_unordered(GROUP_DELAY_CONCURRENCY);

    while let Some((member, delay)) = pending.next().await {
        results.insert(member, delay);
    }
    Ok(results)
}

fn summarize_selection(mode: &str, groups: &[ProxyGroupInfo]) -> String {
    if mode == "direct" {
        return "直连".to_owned();
    }
    if mode == "global"
        && let Some(global) = groups.iter().find(|g| g.name == "GLOBAL")
        && !global.now.is_empty()
    {
        return format!("GLOBAL · {}", global.now);
    }
    if let Some(primary) = groups
        .iter()
        .find(|g| g.name != "GLOBAL" && g.kind.eq_ignore_ascii_case("selector") && !g.now.is_empty())
        .or_else(|| groups.iter().find(|g| !g.now.is_empty()))
    {
        return format!("{} · {}", primary.name, primary.now);
    }
    String::new()
}

fn sample_speeds(
    slot: &mut Option<TrafficSample>,
    generation: &str,
    upload_total: u64,
    download_total: u64,
    now: Instant,
) -> (u64, u64) {
    if let Some(prev) = slot.as_mut()
        && prev.generation == generation
    {
        let elapsed = now.saturating_duration_since(prev.sampled_at);
        if elapsed < Duration::from_millis(100) {
            return (prev.last_up_speed, prev.last_down_speed);
        }
        let secs = elapsed.as_secs_f64();
        let up = ((upload_total.saturating_sub(prev.upload_total)) as f64 / secs).round() as u64;
        let down =
            ((download_total.saturating_sub(prev.download_total)) as f64 / secs).round() as u64;
        prev.upload_total = upload_total;
        prev.download_total = download_total;
        prev.last_up_speed = up;
        prev.last_down_speed = down;
        prev.sampled_at = now;
        return (up, down);
    }
    *slot = Some(TrafficSample {
        generation: generation.to_owned(),
        upload_total,
        download_total,
        last_up_speed: 0,
        last_down_speed: 0,
        sampled_at: now,
    });
    (0, 0)
}

fn compute_speeds(generation: &str, upload_total: u64, download_total: u64) -> (u64, u64) {
    let mut guard = SPEED_TRACKER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    sample_speeds(&mut guard, generation, upload_total, download_total, Instant::now())
}

fn reset_speeds() {
    let mut guard = SPEED_TRACKER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = None;
}

pub async fn runtime_snapshot(root: &Path) -> Result<RuntimeSnapshot> {
    let settings = app_settings::load(root).unwrap_or_default();
    let active_profile_name = subscriptions::active_profile_summary(root)
        .ok()
        .flatten()
        .map(|p| p.name)
        .unwrap_or_default();
    let fallback_version = format!("Meow {}", peko_client_core::MEOW_VERSION);

    if let Some(ctrl) = live_controller(root) {
        ensure_log_collector(Some(&ctrl));
        let (conn_res, cfg_res, ver_res, proxies_res) = tokio::join!(
            get_controller_json::<ControllerConnectionsDoc>(&ctrl, &["connections"], &[("summary", "true")]),
            get_controller_json::<ControllerConfigsDoc>(&ctrl, &["configs"], &[]),
            get_controller_json::<ControllerVersionDoc>(&ctrl, &["version"], &[]),
            get_controller_json::<ControllerProxiesDoc>(&ctrl, &["proxies"], &[]),
        );
        if let Ok(conns) = conn_res {
            let mode = cfg_res
                .ok()
                .and_then(|c| app_settings::normalize_mode(&c.mode).ok())
                .unwrap_or_else(|| settings.mode.clone());
            let core_version = ver_res
                .ok()
                .map(|v| v.version.trim().to_owned())
                .filter(|v| !v.is_empty())
                .unwrap_or(fallback_version);
            let (up_speed, down_speed) =
                compute_speeds(&ctrl.generation, conns.upload_total, conns.download_total);
            let active_connections = conns
                .connection_count
                .unwrap_or(conns.connections.len());
            let selected_summary = proxies_res
                .ok()
                .map(|doc| summarize_selection(&mode, &build_live_groups(root, &doc, &mode)))
                .unwrap_or_default();
            return Ok(RuntimeSnapshot {
                live: true,
                mode,
                core_version,
                up_speed,
                down_speed,
                upload_total: conns.upload_total,
                download_total: conns.download_total,
                active_connections,
                active_profile_name,
                selected_summary,
            });
        }
    }

    reset_speeds();
    ensure_log_collector(None);
    let offline_groups = build_offline_groups(root);
    let selected_summary = summarize_selection(&settings.mode, &offline_groups);
    Ok(RuntimeSnapshot {
        live: false,
        mode: settings.mode,
        core_version: fallback_version,
        up_speed: 0,
        down_speed: 0,
        upload_total: 0,
        download_total: 0,
        active_connections: 0,
        active_profile_name,
        selected_summary,
    })
}

pub async fn connections_list(root: &Path, search: Option<&str>) -> Result<ConnectionsListResult> {
    let Some(ctrl) = live_controller(root) else {
        return Ok(ConnectionsListResult {
            live: false,
            upload_total: 0,
            download_total: 0,
            connections: Vec::new(),
        });
    };
    let doc = match get_controller_json::<ControllerConnectionsDoc>(&ctrl, &["connections"], &[]).await {
        Ok(doc) => doc,
        Err(_) => {
            return Ok(ConnectionsListResult {
                live: false,
                upload_total: 0,
                download_total: 0,
                connections: Vec::new(),
            });
        }
    };
    let needle = search
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let mut entries = Vec::with_capacity(doc.connections.len().min(MAX_CONNECTIONS_LIMIT));
    for raw in doc.connections.into_iter().rev() {
        let host = if !raw.metadata.host.is_empty() {
            raw.metadata.host
        } else if !raw.metadata.sniff_host.is_empty() {
            raw.metadata.sniff_host
        } else {
            raw.metadata.destination_ip.clone()
        };
        let network = if raw.metadata.network.is_empty() {
            "TCP".to_owned()
        } else {
            raw.metadata.network.to_ascii_uppercase()
        };
        // Present chains left-to-right from matched group -> egress leaf node.
        let chains: Vec<String> = raw.chains.into_iter().rev().collect();
        let entry = ConnectionEntry {
            id: raw.id,
            host,
            dst_ip: raw.metadata.destination_ip,
            dst_port: raw.metadata.destination_port,
            network,
            rule: raw.rule,
            rule_payload: raw.rule_payload,
            chains,
            upload: raw.upload,
            download: raw.download,
            start: raw.start,
        };
        if let Some(q) = &needle {
            let matched = entry.host.to_ascii_lowercase().contains(q)
                || entry.dst_ip.to_ascii_lowercase().contains(q)
                || entry.dst_port.to_ascii_lowercase().contains(q)
                || entry.network.to_ascii_lowercase().contains(q)
                || entry.rule.to_ascii_lowercase().contains(q)
                || entry.rule_payload.to_ascii_lowercase().contains(q)
                || entry
                    .chains
                    .iter()
                    .any(|c| c.to_ascii_lowercase().contains(q));
            if !matched {
                continue;
            }
        }
        entries.push(entry);
        if entries.len() >= MAX_CONNECTIONS_LIMIT {
            break;
        }
    }
    Ok(ConnectionsListResult {
        live: true,
        upload_total: doc.upload_total,
        download_total: doc.download_total,
        connections: entries,
    })
}

pub async fn connection_close(root: &Path, id: &str) -> Result<()> {
    let id = id.trim();
    ensure!(!id.is_empty(), "Connection id is required");
    if let Some(ctrl) = live_controller(root) {
        let url = controller_url(&ctrl.address, &["connections", id])?;
        let resp = LOCAL_HTTP
            .delete(url)
            .bearer_auth(&ctrl.secret)
            .send()
            .await
            .context("Unable to connect to live controller")?;
        if !resp.status().is_success() && resp.status() != StatusCode::NOT_FOUND {
            bail!("Failed to close connection (HTTP {})", resp.status());
        }
    }
    Ok(())
}

pub async fn connections_close_all(root: &Path) -> Result<()> {
    if let Some(ctrl) = live_controller(root) {
        let url = controller_url(&ctrl.address, &["connections"])?;
        let resp = LOCAL_HTTP
            .delete(url)
            .bearer_auth(&ctrl.secret)
            .send()
            .await
            .context("Unable to connect to live controller")?;
        if !resp.status().is_success() {
            bail!("Failed to close connections (HTTP {})", resp.status());
        }
    }
    Ok(())
}

fn split_rule_top_level(raw: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in raw.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(raw[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(raw[start..].trim());
    parts
}

fn parse_offline_rule(raw: &str) -> Option<RuleEntry> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let parts = split_rule_top_level(trimmed);
    match parts.len() {
        0 => None,
        1 => Some(RuleEntry {
            kind: parts[0].to_owned(),
            payload: String::new(),
            proxy: String::new(),
        }),
        2 => Some(RuleEntry {
            kind: parts[0].to_owned(),
            payload: String::new(),
            proxy: parts[1].to_owned(),
        }),
        _ => Some(RuleEntry {
            kind: parts[0].to_owned(),
            payload: parts[1].to_owned(),
            proxy: parts[2].to_owned(),
        }),
    }
}

fn read_offline_rules(root: &Path) -> Vec<RuleEntry> {
    let Ok(raw) = config::read_profile(&root.join(IMPORTED_PROFILE)) else {
        return Vec::new();
    };
    let Ok(doc) = crate::profile_yaml::parse(&raw)
        .or_else(|_| yaml_serde::from_str::<yaml_serde::Value>(&raw).map_err(anyhow::Error::from))
    else {
        return Vec::new();
    };
    doc["rules"]
        .as_sequence()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().and_then(parse_offline_rule))
        .collect()
}

pub async fn rules_list(
    root: &Path,
    search: Option<&str>,
    limit: Option<usize>,
) -> Result<RulesListResult> {
    let cap = limit
        .unwrap_or(DEFAULT_RULES_LIMIT)
        .clamp(1, MAX_RULES_LIMIT);
    let (live, all_rules) = if let Some(ctrl) = live_controller(root) {
        match get_controller_json::<ControllerRulesDoc>(&ctrl, &["rules"], &[]).await {
            Ok(doc) => (true, doc.rules),
            Err(_) => (false, read_offline_rules(root)),
        }
    } else {
        (false, read_offline_rules(root))
    };

    let needle = search
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let mut matched = Vec::new();
    let mut total = 0usize;
    for rule in all_rules {
        if let Some(q) = &needle {
            let hit = rule.kind.to_ascii_lowercase().contains(q)
                || rule.payload.to_ascii_lowercase().contains(q)
                || rule.proxy.to_ascii_lowercase().contains(q);
            if !hit {
                continue;
            }
        }
        total += 1;
        if matched.len() < cap {
            matched.push(rule);
        }
    }
    Ok(RulesListResult {
        live,
        total,
        rules: matched,
    })
}

fn normalize_log_entry_level(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "error" | "err" | "fatal" => "error",
        "warn" | "warning" => "warning",
        "debug" | "trace" => "debug",
        _ => "info",
    }
}

fn log_severity(level: &str) -> u8 {
    match level {
        "debug" => 0,
        "info" => 1,
        "warning" => 2,
        "error" => 3,
        _ => 1,
    }
}

pub(crate) fn sanitize_log_message(message: &str, secret: Option<&str>) -> String {
    let secrets: Vec<&str> = secret.into_iter().filter(|s| !s.is_empty()).collect();
    peko_client_core::support::sanitize_single_line_detail(message, &secrets, false, 600)
}

fn push_log_entry(level: &str, message: &str, secret: Option<&str>) {
    let cleaned = sanitize_log_message(message, secret);
    if cleaned.is_empty() {
        return;
    }
    let entry = LogEntry {
        time: chrono::Local::now().format("%H:%M:%S").to_string(),
        level: normalize_log_entry_level(level).to_owned(),
        message: cleaned,
    };
    let mut state = LOG_STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if state.entries.len() >= MAX_LOG_RING {
        state.entries.pop_front();
    }
    state.entries.push_back(entry);
}

pub(crate) fn record_app_log(level: &str, message: &str) {
    push_log_entry(level, message, None);
}

fn ensure_log_collector(controller: Option<&ControllerInfo>) {
    let mut state = LOG_STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match controller {
        None => {
            if let Some(cancel) = state.cancel.take() {
                cancel.store(true, Ordering::Release);
            }
            state.generation = None;
        }
        Some(ctrl) => {
            if state.generation.as_deref() == Some(ctrl.generation.as_str())
                && state
                    .cancel
                    .as_ref()
                    .is_some_and(|c| !c.load(Ordering::Acquire))
            {
                return;
            }
            if let Some(old) = state.cancel.take() {
                old.store(true, Ordering::Release);
            }
            state.generation = Some(ctrl.generation.clone());
            let cancel = Arc::new(AtomicBool::new(false));
            state.cancel = Some(cancel.clone());
            let ctrl_owned = ctrl.clone();
            runtime().spawn(async move {
                run_log_stream(ctrl_owned, cancel).await;
            });
        }
    }
}

async fn run_log_stream(ctrl: ControllerInfo, cancel: Arc<AtomicBool>) {
    #[derive(Deserialize)]
    struct StreamLine {
        #[serde(rename = "type", default)]
        kind: String,
        #[serde(default)]
        payload: String,
    }

    let Ok(mut url) = controller_url(&ctrl.address, &["logs"]) else {
        cancel.store(true, Ordering::Release);
        return;
    };
    url.query_pairs_mut().append_pair("level", "debug");

    let Ok(response) = STREAM_HTTP
        .get(url)
        .bearer_auth(&ctrl.secret)
        .send()
        .await
    else {
        cancel.store(true, Ordering::Release);
        return;
    };
    if !response.status().is_success() {
        cancel.store(true, Ordering::Release);
        return;
    }

    let mut stream = response.bytes_stream();
    let mut buf = Vec::<u8>::with_capacity(4096);
    while !cancel.load(Ordering::Acquire) {
        let next = tokio::time::timeout(Duration::from_secs(2), stream.next()).await;
        match next {
            Err(_) => continue,
            Ok(Some(Ok(chunk))) => {
                for &byte in chunk.as_ref() {
                    if byte == b'\n' {
                        if !buf.is_empty() {
                            if let Ok(line) = serde_json::from_slice::<StreamLine>(&buf) {
                                push_log_entry(&line.kind, &line.payload, Some(&ctrl.secret));
                            }
                            buf.clear();
                        }
                    } else if buf.len() < 16 * 1024 {
                        buf.push(byte);
                    }
                }
            }
            Ok(Some(Err(_))) | Ok(None) => break,
        }
    }
    cancel.store(true, Ordering::Release);
}

pub async fn logs_read(
    root: &Path,
    level: Option<&str>,
    limit: Option<usize>,
) -> Result<LogsReadResult> {
    let ctrl = live_controller(root);
    ensure_log_collector(ctrl.as_ref());
    let cap = limit.unwrap_or(DEFAULT_LOGS_LIMIT).clamp(1, MAX_LOG_RING);
    let min_severity = match level.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("" | "all" | "debug") => 0u8,
        Some("info") => 1u8,
        Some("warn" | "warning") => 2u8,
        Some("error" | "err") => 3u8,
        _ => 1u8,
    };
    let logs = {
        let state = LOG_STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let filtered: Vec<LogEntry> = state
            .entries
            .iter()
            .filter(|entry| log_severity(&entry.level) >= min_severity)
            .cloned()
            .collect();
        let skip = filtered.len().saturating_sub(cap);
        filtered.into_iter().skip(skip).collect()
    };
    Ok(LogsReadResult {
        live: ctrl.is_some(),
        logs,
    })
}

fn format_country(code: Option<&str>, name: Option<&str>) -> String {
    let code = code.map(str::trim).filter(|s| !s.is_empty());
    let localized = code.and_then(country_name).or_else(|| {
        name.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    });
    match (code.and_then(peko_client_core::countries::flag_emoji), localized) {
        (Some(flag), Some(label)) => format!("{flag} {label}"),
        (None, Some(label)) => label,
        _ => String::new(),
    }
}

pub async fn network_check() -> Result<NetworkCheckResult> {
    let client = client_builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(8))
        .user_agent("Peko/1.0")
        .build()
        .context("Unable to create HTTP client for network check")?;

    // Candidate 1: ip.sb JSON GeoIP (returns IP + Country + ISP cleanly).
    if let Ok(result) = probe_ipsb(&client).await {
        return Ok(result);
    }

    // Candidate 2: ipwho.is JSON GeoIP.
    if let Ok(result) = probe_ipwhois(&client).await {
        return Ok(result);
    }

    // Candidate 3: Cloudflare /cdn-cgi/trace (reliable globally).
    probe_cloudflare_trace(&client)
        .await
        .context("出口 IP 检测失败，请检查网络连接")
}

async fn probe_ipsb(client: &Client) -> Result<NetworkCheckResult> {
    #[derive(Deserialize)]
    struct IpSb {
        ip: String,
        #[serde(default)]
        country: Option<String>,
        #[serde(default)]
        country_code: Option<String>,
        #[serde(default)]
        isp: Option<String>,
        #[serde(default)]
        organization: Option<String>,
    }
    let started = Instant::now();
    let resp = client.get("https://api.ip.sb/geoip").send().await?;
    ensure!(resp.status().is_success(), "ip.sb HTTP {}", resp.status());
    let data: IpSb = resp.json().await?;
    let latency_ms = started.elapsed().as_millis() as u64;
    let _: IpAddr = data.ip.trim().parse().context("Invalid IP from ip.sb")?;
    let isp = data
        .isp
        .or(data.organization)
        .unwrap_or_default()
        .trim()
        .to_owned();
    Ok(NetworkCheckResult {
        ip: data.ip.trim().to_owned(),
        country: format_country(data.country_code.as_deref(), data.country.as_deref()),
        isp,
        latency_ms,
        checked_at: chrono::Local::now().format("%H:%M:%S").to_string(),
    })
}

async fn probe_ipwhois(client: &Client) -> Result<NetworkCheckResult> {
    #[derive(Deserialize)]
    struct IpWhoConn {
        #[serde(default)]
        isp: Option<String>,
        #[serde(default)]
        org: Option<String>,
    }
    #[derive(Deserialize)]
    struct IpWho {
        #[serde(default)]
        success: bool,
        #[serde(default)]
        ip: String,
        #[serde(default)]
        country: Option<String>,
        #[serde(default)]
        country_code: Option<String>,
        #[serde(default)]
        connection: Option<IpWhoConn>,
    }
    let started = Instant::now();
    let resp = client.get("https://ipwho.is/").send().await?;
    ensure!(resp.status().is_success(), "ipwho.is HTTP {}", resp.status());
    let data: IpWho = resp.json().await?;
    ensure!(data.success, "ipwho.is returned unsuccessful response");
    let latency_ms = started.elapsed().as_millis() as u64;
    let _: IpAddr = data.ip.trim().parse().context("Invalid IP from ipwho.is")?;
    let isp = data
        .connection
        .and_then(|c| c.isp.or(c.org))
        .unwrap_or_default()
        .trim()
        .to_owned();
    Ok(NetworkCheckResult {
        ip: data.ip.trim().to_owned(),
        country: format_country(data.country_code.as_deref(), data.country.as_deref()),
        isp,
        latency_ms,
        checked_at: chrono::Local::now().format("%H:%M:%S").to_string(),
    })
}

async fn probe_cloudflare_trace(client: &Client) -> Result<NetworkCheckResult> {
    let started = Instant::now();
    let resp = client
        .get("https://www.cloudflare.com/cdn-cgi/trace")
        .send()
        .await?;
    ensure!(
        resp.status().is_success(),
        "cloudflare trace HTTP {}",
        resp.status()
    );
    let text = resp.text().await?;
    let latency_ms = started.elapsed().as_millis() as u64;
    let ip_raw = text
        .lines()
        .find_map(|line| line.strip_prefix("ip="))
        .context("Missing ip in cloudflare trace")?
        .trim();
    let _: IpAddr = ip_raw.parse().context("Invalid IP from cloudflare trace")?;
    let loc = text
        .lines()
        .find_map(|line| line.strip_prefix("loc="))
        .map(str::trim);
    let country = format_country(
        loc,
        trace_country(&text, "www.cloudflare.com").as_deref(),
    );
    Ok(NetworkCheckResult {
        ip: ip_raw.to_owned(),
        country,
        isp: String::new(),
        latency_ms,
        checked_at: chrono::Local::now().format("%H:%M:%S").to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt::{Lease, reserve};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const SAMPLE_YAML: &str = "\
proxies:
  - { name: HK-01, type: ss, server: 198.51.100.1, port: 443, cipher: aes-128-gcm, password: p }
  - { name: JP-01, type: trojan, server: 198.51.100.2, port: 443, password: p }
proxy-groups:
  - { name: PROXY, type: select, proxies: [HK-01, JP-01, DIRECT] }
rules:
  - DOMAIN-SUFFIX,example.com,PROXY
  - AND,((DOMAIN,a.test),(NETWORK,tcp)),DIRECT
  - MATCH,PROXY
";

    #[test]
    fn inject_runtime_controls_applies_settings_and_loopback_controller() {
        let base = "mixed-port: 0\nipv6: true\nmode: rule\ndns:\n  enable: true\n  listen: 127.0.0.1:0\n  ipv6: true\nproxies: []\n";
        let settings = AppSettings {
            mode: "global".into(),
            ipv6: false,
            log_level: "debug".into(),
            ..AppSettings::default()
        };
        let secret = generate_secret();
        assert_eq!(secret.len(), 64);
        let rendered =
            inject_runtime_controls(base, &settings, "127.0.0.1:45123", &secret).unwrap();
        let doc: yaml_serde::Value = yaml_serde::from_str(&rendered).unwrap();
        assert_eq!(doc["mode"], "global");
        assert_eq!(doc["log-level"], "debug");
        assert_eq!(doc["ipv6"], false);
        assert_eq!(doc["dns"]["ipv6"], false);
        assert_eq!(doc["external-controller"], "127.0.0.1:45123");
        assert_eq!(doc["secret"], secret.as_str());
    }

    #[tokio::test]
    async fn offline_proxies_rules_and_snapshot_work_without_live_vpn() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("profiles")).unwrap();
        fs::write(dir.path().join(IMPORTED_PROFILE), SAMPLE_YAML).unwrap();

        let initial = proxies_list(dir.path()).await.unwrap();
        assert!(!initial.live);
        assert_eq!(initial.mode, "rule");
        assert_eq!(initial.groups.len(), 1);
        assert_eq!(initial.groups[0].name, "PROXY");
        assert_eq!(initial.groups[0].now, "HK-01");
        assert_eq!(initial.groups[0].all[0].kind, "Shadowsocks");

        proxy_select(dir.path(), "PROXY", "JP-01").await.unwrap();
        let after = proxies_list(dir.path()).await.unwrap();
        assert_eq!(after.groups[0].now, "JP-01");

        let rules = rules_list(dir.path(), None, Some(10)).await.unwrap();
        assert!(!rules.live);
        assert_eq!(rules.total, 3);
        assert_eq!(rules.rules[0].kind, "DOMAIN-SUFFIX");
        assert_eq!(rules.rules[0].payload, "example.com");
        assert_eq!(rules.rules[0].proxy, "PROXY");
        assert_eq!(rules.rules[1].kind, "AND");
        assert_eq!(rules.rules[1].payload, "((DOMAIN,a.test),(NETWORK,tcp))");
        assert_eq!(rules.rules[1].proxy, "DIRECT");
        assert_eq!(rules.rules[2].kind, "MATCH");
        assert_eq!(rules.rules[2].payload, "");
        assert_eq!(rules.rules[2].proxy, "PROXY");

        let snap = runtime_snapshot(dir.path()).await.unwrap();
        assert!(!snap.live);
        assert_eq!(snap.up_speed, 0);
        assert_eq!(snap.down_speed, 0);
        assert_eq!(snap.active_connections, 0);
        assert_eq!(snap.selected_summary, "PROXY · JP-01");
    }

    #[tokio::test]
    async fn live_controller_proxies_delay_connections_patch_and_secret_redaction() {
        let dir = tempfile::tempdir().unwrap();
        let generation = "a".repeat(32);
        let secret = generate_secret();
        reserve(dir.path(), &generation, Default::default()).unwrap();
        let mut lease = Lease::begin(dir.path(), &generation).unwrap();
        lease.publish(Phase::Ready).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ipc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ipc_addr = ipc_listener.local_addr().unwrap();

        write_controller_info(
            dir.path(),
            &ControllerInfo {
                generation: generation.clone(),
                address: addr.to_string(),
                ipc_address: Some(ipc_addr.to_string()),
                secret: secret.clone(),
            },
        )
        .unwrap();

        let expected_auth = format!("authorization: bearer {secret}");
        let expected_auth_ipc = expected_auth.clone();
        let ipc_server = tokio::spawn(async move {
            let (mut sock, _) = ipc_listener.accept().await.unwrap();
            let mut req = vec![0u8; 4096];
            let n = sock.read(&mut req).await.unwrap();
            let text = String::from_utf8_lossy(&req[..n]).to_ascii_lowercase();
            assert!(text.starts_with("patch /configs "));
            assert!(text.contains(&expected_auth_ipc));
            assert!(text.contains("\"mode\":\"global\""));
            sock.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });

        let expected_auth_ctrl = expected_auth.clone();
        let ctrl_server = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) =
                    tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap()
                else {
                    break;
                };
                let auth = expected_auth_ctrl.clone();
                tokio::spawn(async move {
                    let mut req = vec![0u8; 4096];
                    let Ok(n) = sock.read(&mut req).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let raw = String::from_utf8_lossy(&req[..n]);
                    assert!(raw.to_ascii_lowercase().contains(&auth));
                    let first_line = raw.lines().next().unwrap_or("");
                    let body = if first_line.starts_with("GET /proxies/HK-01/delay") {
                        r#"{"delay":42}"#.to_owned()
                    } else if first_line.starts_with("GET /proxies/JP-01/delay") {
                        let resp = "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    } else if first_line.starts_with("GET /proxies ") {
                        json!({
                            "proxies": {
                                "GLOBAL": { "type": "Selector", "now": "PROXY", "all": ["PROXY", "DIRECT"] },
                                "PROXY": { "type": "Selector", "now": "HK-01", "all": ["HK-01", "JP-01"] },
                                "HK-01": { "type": "Shadowsocks", "history": [{"delay": 42}], "alive": true },
                                "JP-01": { "type": "Trojan", "history": [{"delay": 0}], "alive": false }
                            }
                        })
                        .to_string()
                    } else if first_line.starts_with("GET /configs ") {
                        r#"{"mode":"rule"}"#.to_owned()
                    } else if first_line.starts_with("GET /connections") {
                        json!({
                            "uploadTotal": 1024,
                            "downloadTotal": 4096,
                            "connections": [{
                                "id": "c1",
                                "metadata": { "host": "example.com", "destinationIP": "93.184.216.34", "destinationPort": "443", "network": "tcp" },
                                "upload": 100,
                                "download": 500,
                                "start": "2026-12-23T00:00:00Z",
                                "chains": ["HK-01", "PROXY"],
                                "rule": "DOMAIN-SUFFIX",
                                "rulePayload": "example.com"
                            }]
                        })
                        .to_string()
                    } else if first_line.starts_with("DELETE /connections/c1") {
                        let resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    } else {
                        r#"{"version":"meow-rs test"}"#.to_owned()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let proxies = proxies_list(dir.path()).await.unwrap();
        assert!(proxies.live);
        assert_eq!(proxies.groups[0].name, "PROXY");
        assert_eq!(proxies.groups[0].all[0].delay_ms, Some(42));
        assert_eq!(proxies.groups[0].all[1].delay_ms, None);
        assert!(!proxies.groups[0].all[1].alive);

        let group_delays = proxy_group_delay(dir.path(), "PROXY", None, Some(2000))
            .await
            .unwrap();
        assert_eq!(group_delays.get("HK-01"), Some(&Some(42)));
        assert_eq!(group_delays.get("JP-01"), Some(&None));

        let conns = connections_list(dir.path(), Some("example")).await.unwrap();
        assert!(conns.live);
        assert_eq!(conns.connections.len(), 1);
        assert_eq!(conns.connections[0].chains, vec!["PROXY", "HK-01"]);
        connection_close(dir.path(), "c1").await.unwrap();

        let patched = patch_live_config(dir.path(), Some("global"), None)
            .await
            .unwrap();
        assert!(patched);
        ipc_server.await.unwrap();

        let redacted = sanitize_log_message(&format!("controller secret={secret}"), Some(&secret));
        assert!(!redacted.contains(&secret));

        // Constant-time comparison and generation-scoped controller.json cleanup.
        assert!(constant_time_eq(secret.as_bytes(), secret.as_bytes()));
        assert!(!constant_time_eq(secret.as_bytes(), b"wrong"));
        let other_gen = "b".repeat(32);
        remove_controller_info(dir.path(), Some(&other_gen));
        assert!(dir.path().join(CONTROLLER_FILE).is_file());
        remove_controller_info(dir.path(), Some(&generation));
        assert!(!dir.path().join(CONTROLLER_FILE).exists());

        drop(lease);
        ctrl_server.abort();
    }

    #[test]
    fn speed_tracker_computes_real_deltas_and_resets_on_generation_change() {
        let mut slot = None;
        let t0 = Instant::now();
        let g1 = "c".repeat(32);
        assert_eq!(sample_speeds(&mut slot, &g1, 1000, 2000, t0), (0, 0));
        let (up, down) = sample_speeds(
            &mut slot,
            &g1,
            3000,
            6000,
            t0 + Duration::from_secs(2),
        );
        assert_eq!((up, down), (1000, 2000));
        let g2 = "d".repeat(32);
        assert_eq!(
            sample_speeds(&mut slot, &g2, 9999, 9999, t0 + Duration::from_secs(3)),
            (0, 0)
        );
    }
}
