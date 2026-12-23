mod application_capture;
mod backup;
pub use backup::RestorePreview;
pub use backup::remote as backup_remote;
mod backup_text;
pub use backup_text::{backup_export_note, describe_restore, localize_backup_message};
mod control;
mod core_recovery;
pub(crate) mod desktop_application;
mod import_plugins;
pub use import_plugins::{EditProfilePluginRequest, PluginImportReceipt};
mod load_balance_groups;
pub mod running_processes;
use desktop_application::{
    ProfilePayload, RuleIngress, RuntimeReceipt, RuntimeReceiptState, live_yaml,
};
pub use running_processes::RunningProcess;
pub(crate) mod downloads;
pub use downloads::{PendingSubscriptionConflict, SubscriptionUpdateOutcome};
mod pac;
pub(crate) mod pac_subscription;
mod request_diagnostics;
#[cfg(feature = "pac-test-support")]
pub use pac_subscription::refresh_pac_with_loopback_ca;
pub use pac_subscription::{
    DEFAULT_PAC_SUBSCRIPTION_URL, PacEffective, PacPreview, PacSource, PacStatus,
    PacSubscriptionPreset, localize_pac_error, refresh_pac, set_pac_source,
};
mod profile_extensions;
pub use profile_extensions::{ProfileExtensionDocument, ProfileExtensionPreviewResult};
mod recovery;
pub mod rule_sets;
mod startup;
#[cfg(test)]
pub(crate) mod test_support;
use crate::control::Command as ControlCommand;
use crate::{
    api::{Api, ConfigStatus, ConnectionStats, Proxies},
    assets::{self, GeoManifest},
    config::{
        Profile, RuleOverrides, Settings, Store, atomic_write,
        documents::{ApplyStage, Recovery},
        encode_profiles, overrides, parse_profile, read_profile, read_runtime_config,
        runtime_config, source_view,
    },
    platform,
};
use anyhow::{Context, Result, bail, ensure};
use futures_util::StreamExt;
use peko_client_core::subscription::{
    AgeKeyUpdate, AgeSecretKey, DownloadedSubscription, UNNAMED_NAME,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    fs::File,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::{Child, Command},
    task::JoinHandle,
};

pub use crate::proxy::{ProxyMode, ProxySelection};
use peko_client_core::runtime::diagnostics::{self, stream};
use peko_client_core::runtime::logging::{
    LOG_FRAME_LIMIT, LogFrames, append, read_core_logs_observing,
};
pub use peko_client_core::runtime::logging::{LOG_LIMIT, LogBuffer};

static SOURCE_SLOT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
const STARTUP_VALIDATION_STAMP_FILE: &str = "validated-startup.json";

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct ValidatedStartupStamp {
    schema: u32,
    core_size: u64,
    core_mtime_secs: u64,
    core_mtime_nanos: u32,
    payload_sha256: String,
    private: bool,
    rule_sets_digest: String,
}

fn system_time_parts(time: Option<SystemTime>) -> (u64, u32) {
    time.and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()))
}

fn skip_startup_runtime_entry(rel: &std::path::Path, name: &str) -> bool {
    if name.starts_with(".candidate-")
        || name.starts_with("cache.db")
        || name.ends_with(".log")
        || name.ends_with(".tmp")
    {
        return true;
    }
    if rel.parent().is_none_or(|p| p.as_os_str().is_empty()) {
        return matches!(
            name,
            "config.yaml"
                | "validated-startup.json"
                | "desktop-startup.json"
                | "geo-verified.json"
                | "traffic"
        );
    }
    false
}

fn runtime_inputs_digest(store: &Store) -> String {
    let mut hash = Sha256::new();
    match std::fs::read(store.root.join("rule-sets.json")) {
        Ok(bytes) => {
            hash.update([1]);
            hash.update((bytes.len() as u64).to_le_bytes());
            hash.update(&bytes);
        }
        Err(_) => hash.update([0]),
    }
    let runtime = store.runtime();
    let mut entries = Vec::new();
    let mut stack = vec![runtime.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(read_dir) = std::fs::read_dir(&dir) else {
            continue;
        };
        for item in read_dir.flatten() {
            let path = item.path();
            let Ok(rel) = path.strip_prefix(&runtime) else {
                continue;
            };
            let name = item.file_name();
            let name = name.to_string_lossy();
            if skip_startup_runtime_entry(rel, &name) {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let (secs, nanos) = system_time_parts(meta.modified().ok());
                entries.push((rel.to_string_lossy().into_owned(), meta.len(), secs, nanos));
            }
        }
    }
    entries.sort();
    for (rel, len, secs, nanos) in entries {
        hash.update((rel.len() as u64).to_le_bytes());
        hash.update(rel.as_bytes());
        hash.update(len.to_le_bytes());
        hash.update(secs.to_le_bytes());
        hash.update(nanos.to_le_bytes());
    }
    peko_client_core::file_hash::hex(hash.finalize())
}

fn protection_pauses_network(settings: &Settings) -> bool {
    settings.claude_protection.is_some()
}

fn needs_direct_listener(settings: &Settings) -> bool {
    !protection_pauses_network(settings)
}

fn configure_tun_ipv6(config: &mut yaml_serde::Value, ipv6: bool, protected: bool) {
    if !ipv6 {
        if let Some(tun) = config["tun"].as_mapping_mut() {
            tun.remove("inet6-address");
        }
        if let Some(dns) = config["dns"].as_mapping_mut() {
            dns.remove("fake-ip-range6");
        }
        return;
    }

    let address = &mut config["tun"]["inet6-address"];
    if address.is_null()
        || protected
            && (address.as_str() == Some("") || address.as_sequence().is_some_and(Vec::is_empty))
    {
        *address = "fdfe:dcba:9876::1/126".into();
    }
}

fn startup_config_ready(config: &Value, mixed_port: u16) -> bool {
    config["mixed-port"].as_u64() == Some(u64::from(mixed_port))
        && config["tun"]["enable"].as_bool() == Some(false)
        && (config["tun"]["auto-route"].as_bool() == Some(true)
            || config["tun"]["auto-route"].as_str() == Some("global"))
}

fn startup_hint(line: &str) -> Option<&'static str> {
    let line = line.to_ascii_lowercase();
    if line.contains("address already in use")
        || line.contains("only one usage of each socket address")
    {
        Some("监听地址已被占用，请检查端口设置")
    } else if line.contains("permission denied") || line.contains("access is denied") {
        Some("内核访问被拒绝，请检查权限")
    } else {
        None
    }
}

fn is_known_launcher_error(line: &str) -> bool {
    [
        "无法安全打开安装目录 ",
        "无法安全打开安装文件 ",
        "无法安全打开安装路径 ",
        "无法安全打开安装文件:",
        "安装路径 ",
        "安装文件必须由 root 所有",
        "安装文件类型或硬链接数量无效",
        "内核启动器不能以 root 运行",
        "请使用 DEB 安装的内核启动器",
        "旧内核权限尚未迁移，请重新授权 TUN",
        "无法读取启动器网络权限",
        "无法设置可继承的网络权限",
        "无法清理 ambient 权限",
        "无法继承 TUN 网络权限",
        "无法启动已安装的 Meow 内核",
    ]
    .iter()
    .any(|prefix| line.starts_with(prefix))
}

#[cfg(target_os = "macos")]
fn mac_port_probe(port: u16) -> std::io::Result<tokio::net::TcpListener> {
    // Match Go's listener behavior. A graceful core shutdown can leave API
    // connections in TIME_WAIT; these do not prevent Meow from rebinding.
    // Listen as well as bind so an active listener still fails the probe.
    let listener = platform::macos::tun::probe_port(port)?;
    listener.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(listener)
}

#[cfg(target_os = "macos")]
async fn wait_for_mac_port(
    port: u16,
    logs: &LogBuffer,
    shutdown_grace: Duration,
) -> std::io::Result<()> {
    wait_for_mac_port_state(
        port,
        logs,
        shutdown_grace,
        Duration::from_secs(60),
        || mac_port_probe(port).map(drop),
        || async move {
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .map(drop)
        },
    )
    .await
}

#[cfg(target_os = "macos")]
async fn wait_for_mac_port_state<B, C, F>(
    port: u16,
    logs: &LogBuffer,
    shutdown_grace: Duration,
    release_timeout: Duration,
    mut bind: B,
    mut connect: C,
) -> std::io::Result<()>
where
    B: FnMut() -> std::io::Result<()>,
    C: FnMut() -> F,
    F: std::future::Future<Output = std::io::Result<()>>,
{
    // A prior TUN core can leave root-owned TIME_WAIT sockets after it exits.
    // Darwin denies reuse by the new ordinary-user core until those expire.
    // Ordinary starts reject listeners immediately. Update handoffs allow only
    // the short explicit shutdown grace; never stop the listener's owner.
    let started = tokio::time::Instant::now();
    let deadline = started + release_timeout;
    let shutdown_deadline = started + shutdown_grace;
    let mut reported = false;
    let mut observed_listener = false;
    loop {
        let error = match bind() {
            Ok(()) => return Ok(()),
            Err(error) => error,
        };
        if error.kind() != std::io::ErrorKind::AddrInUse {
            return Err(error);
        }
        let busy = |detail: &str| {
            std::io::Error::new(
                error.kind(),
                format!(
                    "{error}（TCP 探测：{detail}；已等待 {:.1} 秒）",
                    started.elapsed().as_secs_f32()
                ),
            )
        };
        let connection = tokio::time::timeout(Duration::from_millis(200), connect()).await;
        match &connection {
            Ok(Ok(())) => {
                observed_listener = true;
                if tokio::time::Instant::now() >= shutdown_deadline {
                    return Err(busy("仍可建立连接"));
                }
            }
            Ok(Err(refused)) if refused.kind() == std::io::ErrorKind::ConnectionRefused => {
                observed_listener = false;
            }
            // An unsuccessful connect does not establish a live listener.
            // Keep the bind check authoritative and the shutdown grace bounded
            // even if a previously observed listener's backlog becomes full.
            _ if observed_listener && tokio::time::Instant::now() >= shutdown_deadline => {
                return Err(busy("监听曾可连接，退出交接期限已到"));
            }
            _ => {}
        }
        if tokio::time::Instant::now() >= deadline {
            let detail = match connection {
                Ok(Err(error)) => error.to_string(),
                Err(_) => "连接超时".into(),
                Ok(Ok(())) => "仍可建立连接".into(),
            };
            return Err(busy(&detail));
        }
        if !reported {
            append(
                logs,
                format!("[客户端] 等待端口 {port} 的退出交接或连接状态释放"),
            );
            reported = true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn capture_output(mut reader: impl AsyncRead + Unpin) -> std::io::Result<Vec<u8>> {
    let mut captured = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let count = reader.read(&mut chunk).await?;
        if count == 0 {
            return Ok(captured);
        }
        let keep = count.min(LOG_FRAME_LIMIT - captured.len());
        captured.extend_from_slice(&chunk[..keep]);
    }
}

pub use peko_client_core::runtime::snapshot::{CoreRecoveryStatus, Scope, Snapshot};

// Share the root's invalidation on configuration changes, recovery and core restart.
// A short lifetime also bounds staleness after edits outside the application.
struct HeaderRoot {
    name: String,
    manual_path: Option<(Instant, Vec<String>)>,
}

#[cfg(windows)]
const CAPABILITY_TUN_GLOBAL_ROUTE_EXCLUDE: &str = "tun-global-route-exclude";
#[cfg(windows)]
const CAPABILITY_TUN_ENDPOINT_INDEPENDENT_NAT: &str = "tun-endpoint-independent-nat";

#[cfg(windows)]
#[derive(Default, PartialEq, Eq)]
struct WindowsTailscaleNotices {
    global_nrpt_override: bool,
    exit_node_active: bool,
    missing_route_exclude_cap: bool,
}

#[cfg(windows)]
#[derive(Default)]
struct WindowsTailscaleState {
    snapshot: Option<peko_client_core::config::TailscaleCoexistence>,
    tun_global_route_exclude_supported: bool,
    tun_endpoint_independent_nat_supported: bool,
    last_notices: WindowsTailscaleNotices,
}

#[cfg(any(windows, test))]
fn check_windows_protection_tailscale_conflict(
    snapshot: Option<&peko_client_core::config::TailscaleCoexistence>,
) -> Result<()> {
    let Some(tailscale) = snapshot else {
        return Ok(());
    };
    ensure!(
        !tailscale.global_nrpt_override,
        "Tailscale 启用了全局 NRPT DNS 覆盖（Override local DNS / \".\"），无法可靠阻止 DNS 回退，未启用保护"
    );
    ensure!(
        tailscale
            .split_dns
            .iter()
            .all(|entry| !peko_client_core::protection::protected_dns_split(&entry.domain)),
        "Tailscale 分域 DNS 与保护范围重叠，无法可靠阻止 DNS 回退，未启用保护"
    );
    Ok(())
}

pub struct Engine {
    pub store: Store,
    pub settings: Settings,
    pub profiles: Vec<Profile>,
    pub api: Api,
    pub geo_manifest: GeoManifest,
    geo_updates: downloads::UpdateGate,
    app_updates: downloads::UpdateGate,
    subscription_updates: downloads::UpdateGate,
    unreachable_recovery: downloads::UpdateGate,
    subscription_failure: Option<peko_client_core::subscription::UpdateFailure>,
    subscription_failure_revision: u64,
    resources: PathBuf,
    child: Option<Child>,
    launched_at: Option<String>,
    core_recovery: Option<core_recovery::Recovery>,
    pac_server: Mutex<pac::Servers>,
    pac_state: pac_subscription::State,
    #[cfg(windows)]
    windows_tun: bool,
    #[cfg(windows)]
    windows_tailscale_state: Mutex<WindowsTailscaleState>,
    #[cfg(windows)]
    windows_capture_launch: Option<platform::windows_service::capture_launch::CaptureLaunch>,
    #[cfg(target_os = "macos")]
    mac_tun: Option<platform::macos::tun::Session>,
    #[cfg(target_os = "macos")]
    retained_startup_proxy: bool,
    #[cfg(target_os = "macos")]
    mac_dns_error: Option<String>,
    pub(crate) logs: LogBuffer,
    readers: Vec<JoinHandle<()>>,
    log_pump: Option<JoinHandle<()>>,
    last_totals: Option<(Instant, u64, u64)>,
    version: String,
    node_root: Mutex<Option<HeaderRoot>>,
    private_rule_sets: Option<rule_sets::PrivateRuleSets>,
    restore: backup::RestoreSession,
    extension_preview: Option<profile_extensions::PreparedProfileExtension>,
    backup_transfers: tokio::sync::watch::Sender<()>,
    rule_shortcut_cache: Option<([u8; 32], crate::rule_manager::ShortcutStatus)>,
    protection_guard: Option<crate::claude_check::guard::Guard>,
    // Held for the entire application lifetime; prevents two clients racing on recovery.
    _instance_lock: Option<File>,
    pub(crate) remote: Option<crate::control::Remote>,
    remote_running: bool,
    remote_desktop_documents: bool,
    runtime_receipt: Mutex<RuntimeReceiptState>,
    capture: application_capture::Capture,
    #[cfg(test)]
    test_desktop: Option<test_support::DesktopController>,
    pub(crate) control_server: Option<crate::control::Server>,
    external_logs_until: Option<Instant>,
    pub(crate) view_revision: u64,
    network_monitor: crate::control::network::Monitor,
    request_diagnostics: request_diagnostics::Session,
    last_diagnostic_log: Mutex<Option<(String, Instant, u32)>>,
    controller_timeouts: Mutex<VecDeque<ControllerTimeoutRecord>>,
    last_unreachable_refresh: Option<Instant>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ControllerTimeoutRecord {
    pub timestamp_ms: u64,
    pub scope: String,
    pub kind: String,
    pub elapsed_ms: u64,
    pub stages: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct RestartState {
    mode: String,
    proxy: ProxySelection,
    selectors: Vec<(String, String)>,
    #[serde(default)]
    application_capture: bool,
}

enum ProfileCommitMode<'a> {
    Ordinary(Option<&'a overrides::Change>),
    PrevalidatedOrdinary(&'a PrevalidatedImport),
    BackupRestore,
    Extension(Option<&'a profile_extensions::PreparedProfileExtension>),
}

fn preserve_live_config(raw: &str, managed: bool, mode: &str, tun_enable: bool) -> Result<String> {
    let mut value = rule_sets::parse_payload(raw, managed)?;
    value["mode"] = yaml_serde::Value::from(mode.to_owned());
    value["tun"]["enable"] = yaml_serde::Value::from(tun_enable);
    rule_sets::emit_payload(&value, managed)
}

struct PreparedLiveValidation {
    api: Api,
    managed: bool,
}

struct PrevalidatedLive {
    mode: String,
    tun_enable: bool,
    next: String,
}

pub(crate) struct PreparedImportValidation {
    id: String,
    payload: ProfilePayload,
    validation: ValidationContext,
    runtime: PathBuf,
    private: bool,
    settings: Settings,
    view_revision: u64,
    ingress: RuleIngress,
    live: Option<PreparedLiveValidation>,
}

pub(crate) struct PrevalidatedImport {
    id: String,
    payload: ProfilePayload,
    private: bool,
    settings: Settings,
    view_revision: u64,
    ingress: RuleIngress,
    live: Option<PrevalidatedLive>,
}

impl PreparedImportValidation {
    pub(crate) async fn validate(self) -> Result<PrevalidatedImport> {
        let live = if let Some(live) = self.live {
            let current: ConfigStatus = live.api.get("configs").await?;
            let next = preserve_live_config(
                self.payload.selected(&current.mode, current.tun.enable),
                live.managed,
                &current.mode,
                current.tun.enable,
            )?;
            self.validation
                .validate_candidate(&next, &self.runtime, self.private)
                .await?;
            if !self.payload.applies(&current.mode, current.tun.enable) {
                desktop_application::validate_staged_application_rules_with(
                    &self.payload,
                    &self.validation,
                    &self.runtime,
                    self.private,
                )
                .await?;
            }
            Some(PrevalidatedLive {
                mode: current.mode,
                tun_enable: current.tun.enable,
                next,
            })
        } else {
            self.validation
                .validate_candidate(&self.payload.ordinary, &self.runtime, self.private)
                .await?;
            desktop_application::validate_staged_application_rules_with(
                &self.payload,
                &self.validation,
                &self.runtime,
                self.private,
            )
            .await?;
            None
        };
        Ok(PrevalidatedImport {
            id: self.id,
            payload: self.payload,
            private: self.private,
            settings: self.settings,
            view_revision: self.view_revision,
            ingress: self.ingress,
            live,
        })
    }
}

impl PrevalidatedImport {
    fn matches(&self, payload: &ProfilePayload, private: bool) -> bool {
        self.private == private
            && self.payload.ordinary == payload.ordinary
            && self.payload.rule_tun == payload.rule_tun
    }

    fn matches_ordinary(&self, payload: &ProfilePayload, private: bool) -> bool {
        self.live.is_none() && self.matches(payload, private)
    }

    fn matches_live(
        &self,
        payload: &ProfilePayload,
        private: bool,
        mode: &str,
        tun_enable: bool,
        next: &str,
    ) -> bool {
        self.matches(payload, private)
            && self.live.as_ref().is_some_and(|live| {
                live.mode == mode && live.tun_enable == tun_enable && live.next == next
            })
    }

    fn reusable_payload(
        &self,
        id: &str,
        settings: &Settings,
        view_revision: u64,
        ingress: RuleIngress,
    ) -> Option<ProfilePayload> {
        (self.id == id
            && self.view_revision == view_revision
            && self.ingress == ingress
            && !settings.global_override_enabled
            && self.settings == *settings)
            .then(|| self.payload.clone())
    }
}

impl Engine {
    #[cfg(target_os = "linux")]
    pub(crate) fn resource_directory(&self) -> &std::path::Path {
        &self.resources
    }

    pub fn new(store: Store) -> Result<Self> {
        Self::with_resources(store, assets::discover()?)
    }

    pub fn with_resources(store: Store, resources: PathBuf) -> Result<Self> {
        if let Some(engine) = Self::attach(&store, &resources)? {
            return Ok(engine);
        }
        let instance = match store.instance_lock() {
            Ok(instance) => instance,
            Err(error) => {
                // The other owner may still be seeding resources before its
                // endpoint is published. Attach without recovering its journals.
                let deadline = Instant::now() + Duration::from_secs(10);
                loop {
                    if let Some(engine) = Self::attach(&store, &resources)? {
                        return Ok(engine);
                    }
                    if let Ok(instance) = store.instance_lock() {
                        break instance;
                    }
                    if Instant::now() >= deadline {
                        return Err(error);
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        };
        let (_, profile_cleanup_warnings) =
            crate::profile_transaction::recover_with_warnings(&store.root)?;
        let settings = store.load_settings();
        let allow_geo_upgrade = settings
            .as_ref()
            .is_ok_and(|settings| settings.claude_protection.is_none());
        let (geo_manifest, geo_cleanup_warnings) =
            assets::seed_with_warnings(&resources, &store.runtime(), allow_geo_upgrade)?;
        let logs = Arc::new(Mutex::new(VecDeque::new()));
        for warning in profile_cleanup_warnings
            .into_iter()
            .chain(geo_cleanup_warnings)
        {
            append(&logs, format!("[客户端] {warning}"));
        }
        if peko_client_core::legacy_selections::migrate(&store.runtime()).is_err() {
            append(&logs, "[客户端] 无法导入旧内核的策略组选择");
        }
        #[cfg(target_os = "macos")]
        let keep_proxy = settings.as_ref().is_ok_and(|settings| {
            settings.proxy_selection().system_proxy
                && platform::is_owned_at_port(
                    &store.root.join("system-proxy.json"),
                    settings.mixed_port,
                )
                .unwrap_or(false)
        });
        #[cfg(not(target_os = "macos"))]
        let keep_proxy = false;
        match if keep_proxy {
            append(
                &logs,
                "[客户端] 继续使用上次运行的系统代理，保留原设置恢复记录",
            );
            Ok(false)
        } else if application_capture::rundown_pending() {
            Ok(false)
        } else {
            platform::restore(&store.root.join("system-proxy.json"))
        } {
            Ok(true) => append(&logs, "[客户端] 已恢复上次运行遗留的系统代理"),
            Ok(false) => {}
            Err(e) => append(&logs, format!("[客户端] 代理恢复失败：{e}")),
        }
        let mut settings = settings?;
        let capture = application_capture::Capture::load(&store);
        #[cfg(windows)]
        let capture = {
            let mut capture = capture;
            capture.adapter = Some(Box::new(application_capture::Windows::new(&resources)));
            capture
        };
        #[cfg(target_os = "macos")]
        platform::macos::service::recover_startup_protection_dns()
            .context("恢复上次运行的系统 DNS 失败")?;
        let mut profiles = store.profiles()?;
        if let Some(active) = settings.active_profile.as_deref() {
            ensure!(
                profiles.iter().any(|profile| profile.id == active),
                "当前订阅已丢失"
            );
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(protection) = &mut settings.claude_protection {
                let protection = Arc::make_mut(protection);
                protection.system_dns = platform::macos::dns::system_servers()?;
                let tailscale = platform::macos::dns::split_servers()?;
                protection.split_dns = tailscale.split_dns;
                protection.tailscale_dns_interface = tailscale.interface;
                protection.mac_dns_port = Some(platform::macos::dns::available_port()?);
                store.save_settings(&settings)?;
            }
        }
        #[cfg(windows)]
        let windows_tailscale_init = match platform::windows_tailscale_snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => {
                append(
                    &logs,
                    format!(
                        "[客户端] 初始化读取 Windows Tailscale 共存状态失败，已忽略并继续运行：{error:#}"
                    ),
                );
                None
            }
        };
        if profiles.is_empty() {
            let raw = read_profile(&resources.join("default.yaml"))
                .context("默认配置缺失，请重新安装")?;
            parse_profile(&raw)?;
            let id = uuid::Uuid::new_v4().to_string();
            atomic_write(&store.profile_path(&id)?, raw.as_bytes())?;
            profiles.push(Profile {
                age_secret_key: None,
                builtin: true,
                id: id.clone(),
                name: "默认直连".into(),
                source: resources.join("default.yaml").display().to_string(),
                updated: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
                usage: None,
            });
            store.save_profiles(&profiles)?;
            settings.active_profile = Some(id);
            store.save_settings(&settings)?;
        } else {
            profiles = store.migrate_profiles()?;
            if let Some(active) = settings.active_profile.as_deref() {
                ensure!(
                    profiles.iter().any(|profile| profile.id == active),
                    "当前订阅已丢失"
                );
            }
        }
        let api = Api::new(&settings)?;
        Ok(Self {
            pac_state: pac_subscription::State::load(&store),
            store,
            settings,
            profiles,
            api,
            resources,
            geo_manifest,
            geo_updates: Default::default(),
            app_updates: Default::default(),
            subscription_updates: Default::default(),
            unreachable_recovery: Default::default(),
            subscription_failure: None,
            subscription_failure_revision: 0,
            child: None,
            launched_at: None,
            core_recovery: None,
            pac_server: Mutex::default(),
            #[cfg(windows)]
            windows_tun: false,
            #[cfg(windows)]
            windows_tailscale_state: Mutex::new(WindowsTailscaleState {
                snapshot: windows_tailscale_init,
                ..Default::default()
            }),
            #[cfg(windows)]
            windows_capture_launch: None,
            #[cfg(target_os = "macos")]
            mac_tun: None,
            #[cfg(target_os = "macos")]
            retained_startup_proxy: keep_proxy,
            #[cfg(target_os = "macos")]
            mac_dns_error: None,
            logs,
            readers: vec![],
            log_pump: None,
            last_totals: None,
            version: String::new(),
            node_root: Mutex::new(None),
            rule_shortcut_cache: None,
            private_rule_sets: None,
            restore: Default::default(),
            extension_preview: None,
            backup_transfers: Default::default(),
            protection_guard: None,
            _instance_lock: Some(instance),
            remote: None,
            remote_running: false,
            remote_desktop_documents: false,
            runtime_receipt: Default::default(),
            capture,
            #[cfg(test)]
            test_desktop: None,
            control_server: None,
            external_logs_until: None,
            view_revision: 0,
            request_diagnostics: Default::default(),
            network_monitor: Default::default(),
            last_diagnostic_log: Default::default(),
            controller_timeouts: Default::default(),
            last_unreachable_refresh: None,
        })
    }

    pub fn running(&self) -> bool {
        #[cfg(test)]
        if let Some(running) = self
            .test_desktop
            .as_ref()
            .and_then(|fixture| fixture.running)
        {
            return running;
        }
        if self.is_remote() {
            self.remote_running
        } else {
            self.child.is_some()
        }
    }

    fn has_test_desktop(&self) -> bool {
        #[cfg(test)]
        {
            self.test_desktop.is_some()
        }
        #[cfg(not(test))]
        {
            false
        }
    }
    pub fn traffic_db_dir(&self) -> PathBuf {
        self.store.runtime().join("traffic")
    }
    pub fn traffic_db_size_bytes(&self) -> u64 {
        let dir = self.traffic_db_dir();
        ["traffic.db", "traffic.db-wal"]
            .into_iter()
            .filter_map(|name| std::fs::metadata(dir.join(name)).ok())
            .map(|meta| meta.len())
            .sum()
    }
    pub fn sync_traffic_profile_labels(&self) -> std::collections::BTreeMap<String, String> {
        self.store
            .profiles()
            .ok()
            .and_then(|profiles| self.store.sync_traffic_profile_labels(&profiles).ok())
            .unwrap_or_else(|| self.store.load_traffic_profile_labels())
    }
    pub fn clear_traffic_ledger_offline(&self) -> Result<()> {
        let dir = self.traffic_db_dir();
        for name in ["traffic.db", "traffic.db-wal", "traffic.db-shm"] {
            match std::fs::remove_file(dir.join(name)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
    fn journal(&self) -> PathBuf {
        self.store.root.join("system-proxy.json")
    }
    fn core(&self) -> Result<PathBuf> {
        assets::core_path(&self.resources)
    }
    fn command(&self) -> Result<Command> {
        #[cfg(windows)]
        if self.windows_tun {
            return platform::windows_service::command();
        }
        #[cfg(target_os = "macos")]
        if let Some(session) = &self.mac_tun {
            let mut command =
                session.command(self.settings.controller_port, self.settings.mixed_port)?;
            command.kill_on_drop(true);
            return Ok(command);
        }
        let core = self.core()?;
        #[cfg(target_os = "linux")]
        let executable = platform::core_launcher(&core);
        #[cfg(not(target_os = "linux"))]
        let executable = &core;
        #[cfg(target_os = "macos")]
        let mut command = {
            // Locate the driver alongside these resources, not alongside an
            // integration test executable (which may have a same-named harness).
            let parent = self.resources.parent().context("无法定位内核启动器")?;
            let launcher = if parent.file_name() == Some(std::ffi::OsStr::new("Resources"))
                && parent.parent().and_then(|path| path.file_name())
                    == Some(std::ffi::OsStr::new("Contents"))
            {
                parent.parent().unwrap().join("MacOS/peko-tun-launcher")
            } else {
                parent.join("peko-tun-launcher")
            };
            if launcher.is_file() {
                let mut command = Command::new(launcher);
                command.arg("--macos-user-core").arg(&core);
                command
            } else {
                Command::new(executable)
            }
        };
        #[cfg(not(target_os = "macos"))]
        let mut command = Command::new(executable);
        if command.as_std().get_program() == core.as_os_str() {
            command.args(["--no-external-plugins", "--managed-desktop"]);
            #[cfg(target_os = "linux")]
            // SAFETY: geteuid reads the current process credentials without pointers.
            if unsafe { libc::geteuid() } == 0 {
                let resolvectl = std::path::Path::new("/usr/bin/resolvectl");
                if resolvectl.is_file() {
                    command.arg("--tun-resolvectl").arg(resolvectl);
                }
            }
        }
        command.kill_on_drop(!cfg!(any(target_os = "linux", target_os = "macos")));
        #[cfg(windows)]
        command.creation_flags(0x08000000);
        Ok(command)
    }
    #[cfg(test)]
    fn validation_command(&self) -> Result<Command> {
        // Configuration checks do not create TUN interfaces. Keep them away
        // from privilege launchers on every platform, including root CLI use.
        Ok(Self::validation_for_core(&self.core()?))
    }
    fn validation_for_core(core: &std::path::Path) -> Command {
        let mut command = Command::new(core);
        command.arg("--no-external-plugins");
        command.kill_on_drop(true);
        #[cfg(windows)]
        command.creation_flags(0x08000000);
        command
    }
    async fn validate(&self, payload: &str) -> Result<()> {
        if self
            .settings
            .active_profile
            .as_ref()
            .is_some_and(|id| self.settings.profile_extensions.contains_key(id))
        {
            return self.validate_profile_extension_payload(payload).await;
        }
        self.validate_in(payload, &self.store.runtime()).await
    }

    async fn validate_in(&self, payload: &str, directory: &std::path::Path) -> Result<()> {
        self.validate_candidate(payload, directory, self.settings.global_override_enabled)
            .await
    }

    fn startup_stamp_path(&self) -> PathBuf {
        self.store.runtime().join(STARTUP_VALIDATION_STAMP_FILE)
    }

    fn compute_startup_stamp(&self, payload: &str, private: bool) -> Option<ValidatedStartupStamp> {
        let core = self.core().ok()?;
        let meta = std::fs::metadata(core).ok()?;
        if !meta.is_file() {
            return None;
        }
        let (core_mtime_secs, core_mtime_nanos) = system_time_parts(meta.modified().ok());
        Some(ValidatedStartupStamp {
            schema: 1,
            core_size: meta.len(),
            core_mtime_secs,
            core_mtime_nanos,
            payload_sha256: peko_client_core::file_hash::hex(Sha256::digest(payload.as_bytes())),
            private,
            rule_sets_digest: runtime_inputs_digest(&self.store),
        })
    }

    fn load_startup_stamp(&self) -> Option<ValidatedStartupStamp> {
        let bytes = std::fs::read(self.startup_stamp_path()).ok()?;
        let stamp: ValidatedStartupStamp = serde_json::from_slice(&bytes).ok()?;
        (stamp.schema == 1).then_some(stamp)
    }

    fn save_startup_stamp(&self, stamp: &ValidatedStartupStamp) {
        if let Ok(bytes) = serde_json::to_vec(stamp) {
            let _ = atomic_write(&self.startup_stamp_path(), &bytes);
        }
    }

    fn clear_startup_stamp(&self) {
        let _ = std::fs::remove_file(self.startup_stamp_path());
    }

    pub(super) fn validation_context(&self) -> ValidationContext {
        ValidationContext {
            root: self.store.root.clone(),
            resources: self.resources.clone(),
            runtime_dir: self.store.runtime(),
            secret: self.settings.secret.clone(),
            logs: self.logs.clone(),
            api: self.running().then(|| self.api.clone()),
            #[cfg(test)]
            test_validate: self.test_desktop.as_ref().map(|fixture| {
                if let Some(hook) = &fixture.validate_hook {
                    test_support::TestValidator::Hook(hook.clone())
                } else {
                    test_support::TestValidator::Fn(fixture.validate)
                }
            }),
        }
    }

    async fn validate_candidate(
        &self,
        payload: &str,
        directory: &std::path::Path,
        private: bool,
    ) -> Result<()> {
        self.validation_context()
            .validate_candidate(payload, directory, private)
            .await
    }

    async fn run_validation(
        mut command: Command,
        payload: &str,
        runtime: &std::path::Path,
        scratch: &std::path::Path,
    ) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
        use std::io::Write;

        let mut candidate = tempfile::Builder::new()
            .prefix(".candidate-")
            .suffix(".yaml")
            .tempfile_in(scratch)?;
        candidate.write_all(payload.as_bytes())?;
        let mut child = command
            .arg("-t")
            .arg("-d")
            .arg(runtime)
            .arg("-f")
            .arg(candidate.path())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .context("无法启动内核校验程序")?;
        let stdout = child.stdout.take().context("无法读取校验输出")?;
        let stderr = child.stderr.take().context("无法读取校验错误输出")?;
        const VALIDATION_TIMEOUT: Duration = Duration::from_secs(45);
        match tokio::time::timeout(VALIDATION_TIMEOUT, async {
            tokio::try_join!(child.wait(), capture_output(stdout), capture_output(stderr))
        })
        .await
        {
            Ok(result) => result.map_err(Into::into),
            Err(error) => {
                let _ = child.start_kill();
                Err(anyhow::Error::from(error).context("内核配置校验超时"))
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct ValidationContext {
    root: PathBuf,
    resources: PathBuf,
    runtime_dir: PathBuf,
    secret: String,
    logs: LogBuffer,
    api: Option<Api>,
    #[cfg(test)]
    test_validate: Option<test_support::TestValidator>,
}

impl ValidationContext {
    pub(super) async fn validate_candidate(
        &self,
        payload: &str,
        directory: &std::path::Path,
        private: bool,
    ) -> Result<()> {
        #[cfg(test)]
        if let Some(validator) = &self.test_validate {
            return match validator {
                test_support::TestValidator::Fn(f) => f(payload),
                test_support::TestValidator::Hook(hook) => {
                    let hook = hook.clone();
                    let payload = payload.to_owned();
                    tokio::task::spawn_blocking(move || hook(&payload)).await?
                }
            };
        }
        let has_app_rules = payload
            .lines()
            .any(|line| line.starts_with("local-application-rules:"));
        if let Some(api) = &self.api
            && directory == self.runtime_dir
        {
            match api.validate_config(payload).await {
                Ok(peko_client_core::api::ValidateConfigOutcome::Valid) => return Ok(()),
                Ok(peko_client_core::api::ValidateConfigOutcome::Rejected(message)) => {
                    return Err(handle_validation_failure_message(
                        &self.root,
                        &self.logs,
                        &self.secret,
                        "HTTP 400",
                        "HTTP 400",
                        &message,
                        has_app_rules,
                        private,
                    ));
                }
                Ok(peko_client_core::api::ValidateConfigOutcome::Unsupported) | Err(_) => {}
            }
        }
        let command = Engine::validation_for_core(&assets::core_path(&self.resources)?);
        let (status, stdout, stderr) =
            match Engine::run_validation(command, payload, directory, directory).await {
                Ok(output) => output,
                Err(error) => {
                    let detail = format!("{error:#}");
                    let sanitized = peko_client_core::support::sanitize_single_line_detail(
                        &detail,
                        &[&self.secret],
                        has_app_rules || private,
                        600,
                    );
                    if !sanitized.is_empty() {
                        append(&self.logs, format!("[配置校验] {sanitized}"));
                    }
                    peko_client_core::support::record_client_event(
                        &self.root,
                        "error",
                        "validate_candidate",
                        "run",
                        &detail,
                        &[&self.secret],
                    );
                    return Err(error);
                }
            };
        if !status.success() {
            return Err(handle_validation_failure(
                &self.root,
                &self.logs,
                &self.secret,
                status,
                &stdout,
                &stderr,
                has_app_rules,
                private,
            ));
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_validation_failure(
    root: &std::path::Path,
    logs: &LogBuffer,
    secret: &str,
    status: std::process::ExitStatus,
    stdout: &[u8],
    stderr: &[u8],
    has_app_rules: bool,
    private: bool,
) -> anyhow::Error {
    let raw = format!(
        "{}\n{}",
        String::from_utf8_lossy(stdout),
        String::from_utf8_lossy(stderr)
    );
    let status_text = status.to_string();
    let event_status = format!("exit {status_text}");
    handle_validation_failure_message(
        root,
        logs,
        secret,
        &status_text,
        &event_status,
        &raw,
        has_app_rules,
        private,
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_validation_failure_message(
    root: &std::path::Path,
    logs: &LogBuffer,
    secret: &str,
    status_display: &str,
    event_status: &str,
    raw: &str,
    has_app_rules: bool,
    private: bool,
) -> anyhow::Error {
    let sanitized = peko_client_core::support::sanitize_diagnostic_detail(
        raw,
        &[secret],
        has_app_rules || private,
        16 * 1024,
    );
    // Keep separate records so a fatal line after startup information is not lost to
    // the per-record log limit, even when paths in managed rules must be redacted.
    for line in sanitized.lines().filter(|line| !line.trim().is_empty()) {
        append(logs, format!("[配置校验] {line}"));
    }
    let detail = validation_error_detail(&sanitized);
    let stage = if has_app_rules {
        "application_rules"
    } else if private {
        "private_config"
    } else {
        "config"
    };
    peko_client_core::support::record_client_event(
        root,
        "error",
        "validate_candidate",
        stage,
        &format!("{event_status}: {detail}"),
        &[secret],
    );
    if has_app_rules {
        if detail == "内核未返回错误详情" {
            anyhow::anyhow!("内核拒绝应用规则，请检查目标与内核兼容性（{status_display}）")
        } else {
            anyhow::anyhow!("内核拒绝应用规则（{status_display}）：{detail}")
        }
    } else if private {
        anyhow::anyhow!("内核拒绝全局覆写，请检查规则和规则集配置")
    } else {
        anyhow::anyhow!("Meow 配置校验失败（{status_display}）：\n{detail}")
    }
}

impl Engine {
    pub(crate) fn resources_dir(&self) -> &std::path::Path {
        &self.resources
    }

    async fn healthy(&self) -> Result<String> {
        let caps = self.api.version_capabilities().await?;
        self.update_loopback_ingress_from_capabilities(&caps);
        #[cfg(windows)]
        self.update_windows_tailscale_capabilities(&caps);
        if caps.version.is_empty() {
            Ok("未知".to_owned())
        } else {
            Ok(caps.version)
        }
    }

    #[cfg(windows)]
    fn update_windows_tailscale_capabilities(
        &self,
        caps: &peko_client_core::api::VersionCapabilities,
    ) {
        let supports_route_exclude = caps
            .capabilities
            .iter()
            .any(|cap| cap == CAPABILITY_TUN_GLOBAL_ROUTE_EXCLUDE);
        let supports_eim_nat = caps
            .capabilities
            .iter()
            .any(|cap| cap == CAPABILITY_TUN_ENDPOINT_INDEPENDENT_NAT);
        let mut state = self
            .windows_tailscale_state
            .lock()
            .expect("windows tailscale state");
        state.tun_global_route_exclude_supported = supports_route_exclude;
        state.tun_endpoint_independent_nat_supported = supports_eim_nat;
    }

    #[cfg(windows)]
    fn windows_tailscale_snapshot_and_cap(
        &self,
    ) -> (
        Option<peko_client_core::config::TailscaleCoexistence>,
        peko_client_core::config::TailscaleApplyOptions,
    ) {
        let state = self
            .windows_tailscale_state
            .lock()
            .expect("windows tailscale state");
        (
            state.snapshot.clone(),
            peko_client_core::config::TailscaleApplyOptions {
                apply_route_exclusions: state.tun_global_route_exclude_supported,
                apply_endpoint_independent_nat: state.tun_endpoint_independent_nat_supported,
                protected: false,
            },
        )
    }

    #[cfg(windows)]
    pub(crate) async fn refresh_windows_tailscale(&self) -> bool {
        let next = match tokio::task::spawn_blocking(platform::windows_tailscale_snapshot).await {
            Ok(Ok(snapshot)) => snapshot,
            Ok(Err(error)) => {
                append(
                    &self.logs,
                    format!(
                        "[客户端] 读取 Windows Tailscale 共存状态失败，已忽略并继续运行：{error:#}"
                    ),
                );
                None
            }
            Err(error) => {
                append(
                    &self.logs,
                    format!(
                        "[客户端] 读取 Windows Tailscale 共存状态任务异常，已忽略并继续运行：{error}"
                    ),
                );
                None
            }
        };
        let mut state = self
            .windows_tailscale_state
            .lock()
            .expect("windows tailscale state");
        let changed = state.snapshot != next;
        state.snapshot = next;
        changed
    }

    #[cfg(windows)]
    pub(crate) fn log_windows_tailscale_notices(&self, force: bool) {
        let (snapshot, options) = self.windows_tailscale_snapshot_and_cap();
        let supports_route_exclude = options.apply_route_exclusions;
        let Some(tailscale) = snapshot else {
            self.windows_tailscale_state
                .lock()
                .expect("windows tailscale state")
                .last_notices = WindowsTailscaleNotices::default();
            return;
        };
        let notices = WindowsTailscaleNotices {
            global_nrpt_override: tailscale.global_nrpt_override,
            exit_node_active: tailscale.exit_node_active,
            missing_route_exclude_cap: !supports_route_exclude,
        };
        let should_log = {
            let mut state = self
                .windows_tailscale_state
                .lock()
                .expect("windows tailscale state");
            let emit = force || state.last_notices != notices;
            state.last_notices = notices;
            emit
        };
        if !should_log {
            return;
        }
        if tailscale.global_nrpt_override {
            append(
                &self.logs,
                "[客户端] 检测到 Tailscale 启用了全局 NRPT DNS 覆盖（Override local DNS / \".\"），可能会覆盖 TUN Fake-IP DNS；建议关闭 Override local DNS，或在全局覆写中切换为 tun.auto-route: fake-ip",
            );
        }
        if tailscale.exit_node_active {
            append(
                &self.logs,
                "[客户端] 检测到 Tailscale Exit Node（默认路由 0.0.0.0/0 或 ::/0）处于开启状态，可能与全局 TUN 路由冲突；建议关闭 Exit Node，或在全局覆写中切换为 tun.auto-route: fake-ip",
            );
        }
        if !supports_route_exclude {
            append(
                &self.logs,
                "[客户端] 当前 Meow 内核未声明 tun-global-route-exclude 能力，已跳过自动注入 Tailscale tun.route-exclude-address；请升级内核以启用自动路由排除",
            );
        }
    }
    pub async fn start(&mut self) -> Result<()> {
        #[cfg(all(test, target_os = "linux"))]
        if let Some(start) = self.test_desktop.as_ref().and_then(|fixture| fixture.start) {
            return start(self);
        }
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::Start).await?;
            return Ok(());
        }
        self.retire_capture(None).await?;
        let mut trace = startup::Trace::new(&self.settings, false);
        self.core_recovery = None;
        let result = self.start_local(&mut trace, startup_interactive()).await;
        self.finish_startup(trace, &result).await;
        result
    }

    async fn finish_startup(&mut self, trace: startup::Trace, result: &Result<()>) {
        if trace.finish(self.store.root.clone(), result).await.is_err() {
            append(&self.logs, "[客户端] 无法保存内核启动诊断记录");
        }
    }

    async fn start_local(&mut self, trace: &mut startup::Trace, interactive: bool) -> Result<()> {
        #[cfg(not(windows))]
        let _ = interactive;
        #[cfg(windows)]
        if !self.running()
            && (self.settings.proxy_selection().tun || self.settings.claude_protection.is_some())
        {
            trace.stage("prepare_network_helper");
            self.ensure_windows_service(interactive).await?;
            self.windows_tun = true;
        }

        let result = self.start_core(trace).await;
        #[cfg(target_os = "macos")]
        if std::mem::take(&mut self.retained_startup_proxy) {
            return result.map_err(|error| {
                let restored = self.clear_system_proxy();
                trace.cleanup(&restored);
                match restored {
                    Ok(()) => error,
                    Err(restore) => {
                        error.context(format!("启动失败后恢复系统代理也失败：{restore:#}"))
                    }
                }
            });
        }
        result
    }

    async fn start_core(&mut self, trace: &mut startup::Trace) -> Result<()> {
        if self.running() {
            bail!("内核已启动");
        }
        let recovery_task = tokio::task::spawn_blocking(platform::network::recovery_snapshot);
        #[cfg(target_os = "macos")]
        if self
            .mac_tun
            .as_ref()
            .is_some_and(|session| !session.is_available())
        {
            self.mac_tun = None;
        }
        trace.stage("reserve_controller_port");
        let controller = crate::config::reserve_controller(
            self.settings.controller_port,
            self.settings.mixed_port,
        )?;
        let port = controller.local_addr()?.port();
        if port != self.settings.controller_port {
            let mut settings = self.settings.clone();
            settings.controller_port = port;
            let api = self.api.reconfigured(&settings)?;
            self.store.save_settings(&settings)?;
            self.settings = settings;
            self.api = api;
            self.view_revision = self.view_revision.wrapping_add(1);
            append(&self.logs, "[客户端] 已自动分配可用的内核控制端口");
        }
        trace.stage("reserve_direct_port");
        let direct = if !needs_direct_listener(&self.settings) {
            None
        } else {
            Some(
                crate::config::reserve_controller(
                    self.settings.direct_download_port,
                    self.settings.mixed_port,
                )
                .context("无法分配直连下载端口")?,
            )
        };
        if let Some(direct) = &direct {
            let direct_port = direct.local_addr()?.port();
            if direct_port != self.settings.direct_download_port {
                let mut settings = self.settings.clone();
                settings.direct_download_port = direct_port;
                self.store.save_settings(&settings)?;
                self.settings = settings;
            }
        }
        trace.stage("probe_mixed_port");
        {
            let port = self.settings.mixed_port;
            #[cfg(target_os = "macos")]
            if self.mac_tun.is_none() {
                // Old updater versions can relaunch before their parent-watch
                // helper finishes its bounded 2s core shutdown. Give that
                // handoff 3s; ordinary starts still reject listeners at once.
                let grace = if std::env::args_os().any(|arg| arg == "--update-result") {
                    Duration::from_secs(3)
                } else {
                    Duration::ZERO
                };
                wait_for_mac_port(port, &self.logs, grace)
                    .await
                    .with_context(|| format!("无法绑定端口 {port}，请检查占用或系统端口限制"))?;
            }
            #[cfg(not(target_os = "macos"))]
            let _listener = std::net::TcpListener::bind(("127.0.0.1", port))
                .with_context(|| format!("无法绑定端口 {port}，请检查占用或系统端口限制"))?;
        }
        trace.stage("generate_config");
        let id = self
            .settings
            .active_profile
            .clone()
            .context("请先导入并选择一个订阅配置")?;
        let raw = match self
            .refresh_plugin_profile(
                &id,
                peko_client_core::import_plugins::PluginEvent::BeforeActivate,
            )
            .await?
        {
            Some(fresh) => fresh,
            None => read_profile(&self.store.profile_path(&id)?)?,
        };
        if !self.has_test_desktop() {
            self.refresh_loopback_ingress_from_binary().await;
            #[cfg(windows)]
            self.refresh_windows_tailscale().await;
        }
        let payload = self.profile_payload(&raw, &self.settings, &id)?;
        let rules_receipt = payload.receipt(&self.settings.run_mode, false);
        let payload = payload.selected(&self.settings.run_mode, false).to_owned();
        #[cfg(windows)]
        if let Some(launch) = self.windows_capture_launch.as_ref() {
            launch.validate_config(&payload)?;
        }
        drop(raw);
        let bypass_stamp = self.has_test_desktop();
        let startup_stamp = if bypass_stamp {
            None
        } else {
            self.compute_startup_stamp(&payload, self.settings.global_override_enabled)
        };
        let stamp_hit = startup_stamp
            .as_ref()
            .is_some_and(|stamp| self.load_startup_stamp().as_ref() == Some(stamp));
        trace.stage("validate_config");
        if !stamp_hit {
            self.validate(&payload).await?;
        }
        trace.stage("write_config");
        let path = self.store.runtime().join("config.yaml");
        atomic_write(&path, payload.as_bytes())?;
        self.set_runtime_receipt(None);
        let receipt = RuntimeReceipt::new(&payload, rules_receipt);
        self.node_root.lock().expect("header route lock").take();
        drop(payload);
        drop(controller);
        let direct_port = direct.as_ref().map(|_| self.settings.direct_download_port);
        drop(direct);
        trace.stage("inspect_host_network");
        let routes = recovery_task.await?.ok();
        self.network_monitor.seed(routes);
        if let Err(error) = self.launch_core(path, direct_port, trace).await {
            self.clear_startup_stamp();
            return Err(error);
        }
        if let Some(stamp) = &startup_stamp {
            self.save_startup_stamp(stamp);
        }
        self.set_runtime_receipt(Some(receipt));
        Ok(())
    }

    async fn launch_core(
        &mut self,
        path: PathBuf,
        direct_port: Option<u16>,
        trace: &mut startup::Trace,
    ) -> Result<()> {
        trace.stage("launch_core");
        diagnostics::core_event("start_requested", "engine.start", json!({}));
        #[cfg(windows)]
        let private = self.windows_tun;
        #[cfg(target_os = "macos")]
        let private = self.mac_tun.is_some();
        #[cfg(not(any(windows, target_os = "macos")))]
        let private = false;
        let private_rule_sets = private
            .then(|| rule_sets::PrivateRuleSets::capture(&self.store))
            .transpose()?;
        #[cfg(windows)]
        let launch = self.windows_capture_launch.clone();
        #[cfg(windows)]
        let mut command = match &launch {
            Some(launch) => launch.command()?,
            None => self.command()?,
        };
        #[cfg(not(windows))]
        let mut command = self.command()?;
        let mut child = command
            .arg("-d")
            .arg(self.store.runtime())
            .arg("-f")
            .arg(path)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .with_context(|| format!("无法启动内核程序：{}", self.resources.display()))?;
        if let Some(pid) = child.id() {
            diagnostics::core_started(pid, "engine.start");
        }
        #[cfg(windows)]
        if let Some(launch) = launch {
            let input = child
                .stdin
                .take()
                .context("Windows capture bridge input is unavailable")?;
            let output = child
                .stdout
                .take()
                .context("Windows capture bridge output is unavailable")?;
            let logs = self.logs.clone();
            self.readers
                .push(tokio::spawn(launch.monitor(input, output, move |line| {
                    append(&logs, line);
                })));
        }
        let startup_exit_detail: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        if let Some(stdout) = child.stdout.take() {
            let logs = self.logs.clone();
            let slot = Arc::downgrade(&startup_exit_detail);
            self.readers.push(tokio::spawn(read_core_logs_observing(
                stdout,
                logs,
                move |line| {
                    let Some(slot) = slot.upgrade() else {
                        return false;
                    };
                    if let Some(hint) = startup_hint(line) {
                        if let Ok(mut guard) = slot.lock() {
                            guard.get_or_insert_with(|| hint.to_owned());
                        }
                        return false;
                    }
                    true
                },
            )));
        }
        if let Some(stderr) = child.stderr.take() {
            let logs = self.logs.clone();
            let mut capture = Some((startup_exit_detail.clone(), 8usize));
            self.readers.push(tokio::spawn(read_core_logs_observing(
                stderr,
                logs,
                move |line| {
                    let Some((slot, remaining)) = capture.as_mut() else {
                        return false;
                    };
                    let trimmed = line.trim();
                    if is_known_launcher_error(trimmed) {
                        if let Ok(mut guard) = slot.lock() {
                            *guard = Some(trimmed.to_owned());
                        }
                        capture = None;
                        return false;
                    }
                    if let Some(hint) = startup_hint(trimmed)
                        && let Ok(mut guard) = slot.lock()
                    {
                        guard.get_or_insert_with(|| hint.to_owned());
                    }
                    *remaining = remaining.saturating_sub(1);
                    if *remaining == 0 {
                        capture = None;
                        return false;
                    }
                    true
                },
            )));
        }
        self.launched_at = Some(peko_client_core::support::timestamp());
        self.child = Some(child);
        self.reset_request_diagnostics();
        self.private_rule_sets = private_rule_sets;
        trace.stage("check_controller");
        const STARTUP_POLL_TIMEOUT: Duration = Duration::from_secs(6);
        const STARTUP_BACKOFF_MS: &[u64] = &[25, 25, 50, 50, 100, 100, 200];
        let deadline = Instant::now() + STARTUP_POLL_TIMEOUT;
        let mut attempt = 0usize;
        let mut failed_probe;
        loop {
            if let Some(status) = self.child.as_mut().unwrap().try_wait()? {
                trace.process_exit(status);
                self.child = None;
                self.private_rule_sets = None;
                for mut reader in self.readers.drain(..) {
                    if tokio::time::timeout(Duration::from_millis(200), &mut reader)
                        .await
                        .is_err()
                    {
                        reader.abort();
                    }
                }
                if let Some(detail) = startup_exit_detail
                    .lock()
                    .ok()
                    .and_then(|mut guard| guard.take())
                {
                    bail!("内核启动后退出（{status}）：{detail}");
                }
                bail!("内核启动后退出：{status}，请查看日志");
            }
            // Probe /configs before /version so /version is fetched once ready.
            let mut probe = "configs";
            let ready = async {
                let config: Value = self.api.get("configs").await?;
                probe = "runtime_configuration";
                if !startup_config_ready(&config, self.settings.mixed_port) {
                    bail!("内核代理端口或 TUN 配置仍在初始化");
                }
                if let Some(port) = direct_port {
                    probe = "direct_listener";
                    tokio::net::TcpStream::connect(("127.0.0.1", port))
                        .await
                        .context("内核直连下载端口仍在初始化")?;
                }
                probe = "version";
                self.healthy().await
            };
            let result = tokio::time::timeout(Duration::from_millis(400), ready)
                .await
                .map_err(anyhow::Error::from)
                .and_then(|result| result);
            failed_probe = probe;
            trace.probe(probe, result.as_ref().err());
            if let Ok(version) = result {
                self.version = format!("Meow {version}");
                append(&self.logs, "[客户端] Meow 已启动，控制接口可用");
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let delay_ms = STARTUP_BACKOFF_MS[attempt.min(STARTUP_BACKOFF_MS.len() - 1)];
            attempt += 1;
            tokio::time::sleep(Duration::from_millis(delay_ms).min(deadline - now)).await;
        }
        let cleanup = self.stop().await;
        trace.cleanup(&cleanup);
        let reason = match failed_probe {
            "configs" => "内核启动超时，无法读取运行配置",
            "runtime_configuration" => "内核启动超时，代理端口或 TUN 配置未就绪",
            "direct_listener" => "内核启动超时，直连下载端口未就绪",
            _ => "内核启动超时，控制接口未就绪",
        };
        cleanup.context(reason)?;
        bail!(reason);
    }

    /// Restore the saved network mode as part of starting the shared owner.
    pub async fn start_with_proxy_mode(&mut self) -> Result<()> {
        if self.is_remote() {
            return self.start().await;
        }
        self.core_recovery = None;
        let mut trace = startup::Trace::new(&self.settings, true);
        let result = self
            .start_saved_network(&mut trace, startup_interactive())
            .await;
        self.finish_startup(trace, &result).await;
        result
    }

    async fn start_saved_network(
        &mut self,
        trace: &mut startup::Trace,
        interactive: bool,
    ) -> Result<()> {
        self.retire_capture(None).await?;
        let had_live_pac = !matches!(
            platform::pac_ownership(&self.journal()),
            Ok(platform::PacOwnership::Off)
        );
        #[cfg(target_os = "macos")]
        let mut opened_mac_session = false;
        let started = async {
            #[cfg(target_os = "macos")]
            if !self.running()
                && (self.settings.proxy_selection().tun
                    || self.settings.claude_protection.is_some())
                && !self
                    .mac_tun
                    .as_ref()
                    .is_some_and(|session| session.is_available())
            {
                // The previous TUN core ran as root. On Darwin its closed
                // connections can keep an ordinary-user bind from succeeding.
                // Start with the same authorized identity that will own TUN.
                self.mac_tun = None;
                self.mac_tun = Some(Self::open_mac_tun(interactive, Some(&mut *trace)).await?);
                opened_mac_session = true;
            }
            self.start_local(trace, interactive).await
        }
        .await;
        #[cfg(target_os = "macos")]
        let started = started.map_err(|error| {
            if opened_mac_session && !self.running() {
                self.mac_tun = None;
            }
            if std::mem::take(&mut self.retained_startup_proxy) {
                let restored = self.clear_system_proxy();
                trace.cleanup(&restored);
                if let Err(restore) = restored {
                    return error.context(format!("启动失败后恢复系统代理也失败：{restore:#}"));
                }
            }
            error
        });
        started?;
        trace.stage("restore_network_mode");
        if let Err(error) = self
            .restore_proxy_mode_with_authorization(interactive)
            .await
        {
            let stopped = if had_live_pac {
                self.cancel_pending_updates();
                self.stop_process().await
            } else {
                self.stop().await
            };
            trace.cleanup(&stopped);
            #[cfg(target_os = "macos")]
            if stopped.is_ok() && opened_mac_session {
                self.mac_tun = None;
            }
            return Err(error.context(format!(
                "启动后恢复网络模式失败；停止内核：{}",
                stopped.err().map_or("成功".into(), |e| e.to_string())
            )));
        }
        Ok(())
    }

    pub async fn stop(&mut self) -> Result<()> {
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::Stop).await?;
            return Ok(());
        }
        self.core_recovery = None;
        self.cancel_pending_updates();
        self.clear_system_proxy()
            .context("恢复系统代理失败，暂不停止内核以避免断网")?;
        self.stop_process().await
    }

    fn cancel_pending_updates(&self) {
        self.geo_updates.cancel();
        self.app_updates.cancel();
        self.subscription_updates.cancel();
        self.pac_state.cancel();
        self.backup_transfers.send_replace(());
        self.unreachable_recovery.cancel();
    }

    // A reaped abnormal exit is safe for file replacement and restart. Errors
    // leave teardown unconfirmed and must abort those operations.
    async fn stop_process(&mut self) -> Result<()> {
        if self.capture.active.is_some() {
            self.capture.release();
            self.retire_capture(None).await?;
        }
        #[cfg(target_os = "macos")]
        self.mac_protection_dns(false).await?;
        let disarm_error = if self.running() {
            match self.api.get::<Value>("configs").await {
                Ok(config) if config["tun"]["enable"].as_bool() == Some(true) => {
                    self.tun(false).await.err()
                }
                #[cfg(target_os = "linux")]
                Ok(config) if config["tun"]["enable"].as_bool().is_none() => {
                    Some(anyhow::anyhow!("停止内核前未取得实际 TUN 状态"))
                }
                #[cfg(target_os = "linux")]
                Err(error) => Some(error),
                _ => None,
            }
        } else {
            None
        };
        if let Some(error) = &disarm_error {
            ensure!(self.child.is_some(), "停止内核前关闭 TUN 失败：{error:#}");
            #[cfg(not(target_os = "linux"))]
            self.record_failure("停止内核前控制器未能关闭 TUN，正在停止托管内核");
        }
        #[cfg(target_os = "linux")]
        let stopped = if let Some(child) = &mut self.child {
            let pid = child.id();
            diagnostics::core_event("stop_requested", "engine.stop", json!({"pid": pid}));
            // Meow can report TUN off before restoring policy rules and DNS.
            // Keep the child available for another stop if graceful exit stalls.
            let status = stop_linux_core_gracefully(child).await.with_context(|| {
                disarm_error.as_ref().map_or_else(
                    || "内核正常退出未确认".into(),
                    |error| format!("停止内核前关闭 TUN 失败：{error:#}；内核正常退出未确认"),
                )
            })?;
            diagnostics::core_event(
                "stopped",
                "engine.stop",
                json!({"pid": pid, "code": status.code()}),
            );
            diagnostics::record_exit(json!({
                "kind": "requested",
                "started_at": self.launched_at.take(),
                "code": status.code(),
            }));
            self.child = None;
            self.reset_request_diagnostics();
            self.private_rule_sets = None;
            Some(status)
        } else {
            None
        };
        self.protection_guard = None;
        self.set_runtime_receipt(None);
        self.external_logs_until = None;
        self.set_logs(false);
        #[cfg(not(target_os = "linux"))]
        if let Some(mut child) = self.child.take() {
            let pid = child.id();
            diagnostics::core_event("stop_requested", "engine.stop", json!({"pid": pid}));
            self.reset_request_diagnostics();
            if child.try_wait()?.is_none() {
                #[cfg(target_os = "macos")]
                if let Some(pid) = child.id() {
                    unsafe {
                        libc::kill(pid as i32, libc::SIGTERM);
                    }
                }
                #[cfg(target_os = "macos")]
                if tokio::time::timeout(Duration::from_secs(3), child.wait())
                    .await
                    .is_err()
                {
                    child.kill().await?;
                }
                #[cfg(not(target_os = "macos"))]
                child.kill().await?;
            }
            let status = child.wait().await?;
            diagnostics::core_event(
                "stopped",
                "engine.stop",
                json!({"pid": pid, "code": status.code()}),
            );
            diagnostics::record_exit(json!({
                "kind": "requested",
                "started_at": self.launched_at.take(),
                "code": status.code(),
            }));
            self.private_rule_sets = None;
            #[cfg(target_os = "macos")]
            if let Some(session) = &self.mac_tun {
                session.wait_idle()?;
            }
        }
        #[cfg(windows)]
        if self.windows_tun {
            self.wait_for_windows_core_ports().await?;
            self.windows_tun = false;
        }
        for reader in self.readers.drain(..) {
            reader.abort();
        }
        self.last_totals = None;
        self.version.clear();
        self.last_unreachable_refresh = None;
        #[cfg(target_os = "linux")]
        let abnormal_exit = stopped.filter(|status| !status.success());
        #[cfg(not(target_os = "linux"))]
        let abnormal_exit: Option<std::process::ExitStatus> = None;
        if let Some(status) = abnormal_exit {
            self.record_failure(&format!("内核未正常退出：{status}"));
        } else {
            append(&self.logs, "[客户端] 内核已停止");
        }
        Ok(())
    }

    #[cfg(windows)]
    fn windows_core_ports_released(&self) -> bool {
        std::net::TcpListener::bind(("127.0.0.1", self.settings.controller_port)).is_ok()
            && std::net::TcpListener::bind(("127.0.0.1", self.settings.mixed_port)).is_ok()
    }

    #[cfg(windows)]
    async fn wait_for_windows_core_ports(&self) -> Result<()> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(16);
        loop {
            if self.windows_core_ports_released() {
                return Ok(());
            }
            ensure!(
                tokio::time::Instant::now() < deadline,
                "服务内核退出后端口仍被占用，请稍后重试"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub async fn save_ports(&mut self, mixed_port: u16) -> Result<()> {
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::Ports { mixed: mixed_port })
                .await?;
            return Ok(());
        }
        let controller = if mixed_port == self.settings.controller_port {
            Some(crate::config::reserve_controller(0, mixed_port)?)
        } else {
            None
        };
        let controller_port = match &controller {
            Some(listener) => listener.local_addr()?.port(),
            None => self.settings.controller_port,
        };
        drop(controller);
        self.save_settings(Settings {
            controller_port,
            mixed_port,
            ..self.settings.clone()
        })
        .await
    }

    pub(crate) fn profile_payload(
        &self,
        raw: &str,
        settings: &Settings,
        id: &str,
    ) -> Result<ProfilePayload> {
        self.profile_payload_for_ingress(raw, settings, id, self.desktop_rule_ingress())
    }

    fn profile_payload_for_ingress(
        &self,
        raw: &str,
        settings: &Settings,
        id: &str,
        ingress: RuleIngress,
    ) -> Result<ProfilePayload> {
        let builtin = self.profiles.iter().any(|p| p.id == id && p.is_default());
        let overrides = overrides::GlobalOverride::applied(
            &self.store,
            settings.global_override_enabled,
            builtin,
        )?;
        #[cfg(windows)]
        let (tailscale, tailscale_options) = self.windows_tailscale_snapshot_and_cap();
        #[cfg(not(windows))]
        let (tailscale, tailscale_options): (
            Option<peko_client_core::config::TailscaleCoexistence>,
            peko_client_core::config::TailscaleApplyOptions,
        ) = (None, Default::default());
        Self::profile_payload_with_override_and_sandbox(
            &self.store,
            raw,
            settings,
            id,
            builtin,
            overrides.as_ref(),
            ingress,
            self.in_private_sandbox(),
            Some(self.profiles.as_slice()),
            tailscale.as_ref(),
            tailscale_options,
        )
    }

    fn profile_payload_with_override(
        store: &Store,
        raw: &str,
        settings: &Settings,
        id: &str,
        builtin: bool,
        overrides: Option<&overrides::GlobalOverride>,
        ingress: RuleIngress,
    ) -> Result<ProfilePayload> {
        Self::profile_payload_with_override_and_sandbox(
            store,
            raw,
            settings,
            id,
            builtin,
            overrides,
            ingress,
            false,
            None,
            None,
            Default::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn profile_payload_with_override_and_sandbox(
        store: &Store,
        raw: &str,
        settings: &Settings,
        id: &str,
        builtin: bool,
        overrides: Option<&overrides::GlobalOverride>,
        ingress: RuleIngress,
        inline_lb_providers: bool,
        profiles: Option<&[Profile]>,
        tailscale: Option<&peko_client_core::config::TailscaleCoexistence>,
        tailscale_options: peko_client_core::config::TailscaleApplyOptions,
    ) -> Result<ProfilePayload> {
        let catalog = crate::config::rule_sets::Catalog::load(&store.root)?;
        for binding in catalog.view(id).bindings {
            catalog
                .find(binding.set_id)?
                .snapshot_bytes(&store.runtime())?;
        }
        let source = store.profile_extension_source(id, raw, settings)?;
        let (ordinary, pinned_len, global_site_len) = Self::compiled_profile_payload_with_lb_mode(
            store,
            &source,
            settings,
            id,
            builtin,
            overrides,
            &catalog,
            inline_lb_providers,
            profiles,
            tailscale,
            tailscale_options,
        )?;
        ProfilePayload::compile_with_segments(
            store,
            profiles,
            &source,
            ordinary,
            pinned_len,
            global_site_len,
            settings,
            id,
            ingress,
        )
    }

    fn profile_payload_with_catalog(
        store: &Store,
        raw: &str,
        settings: &Settings,
        id: &str,
        builtin: bool,
        overrides: Option<&overrides::GlobalOverride>,
        catalog: &crate::config::rule_sets::Catalog,
    ) -> Result<String> {
        let source = store.profile_extension_source(id, raw, settings)?;
        Self::compiled_profile_payload(store, &source, settings, id, builtin, overrides, catalog)
    }

    #[allow(clippy::too_many_arguments)]
    fn compiled_profile_payload_segments(
        store: &Store,
        raw: &str,
        settings: &Settings,
        id: &str,
        builtin: bool,
        overrides: Option<&overrides::GlobalOverride>,
        catalog: &crate::config::rule_sets::Catalog,
        profiles: Option<&[Profile]>,
    ) -> Result<(String, usize, usize)> {
        Self::compiled_profile_payload_with_lb_mode(
            store,
            raw,
            settings,
            id,
            builtin,
            overrides,
            catalog,
            false,
            profiles,
            None,
            Default::default(),
        )
    }

    fn compiled_profile_payload(
        store: &Store,
        raw: &str,
        settings: &Settings,
        id: &str,
        builtin: bool,
        overrides: Option<&overrides::GlobalOverride>,
        catalog: &crate::config::rule_sets::Catalog,
    ) -> Result<String> {
        Self::compiled_profile_payload_segments(
            store, raw, settings, id, builtin, overrides, catalog, None,
        )
        .map(|(yaml, _, _)| yaml)
    }

    #[allow(clippy::too_many_arguments)]
    fn compiled_profile_payload_with_lb_mode(
        store: &Store,
        raw: &str,
        settings: &Settings,
        id: &str,
        builtin: bool,
        overrides: Option<&overrides::GlobalOverride>,
        catalog: &crate::config::rule_sets::Catalog,
        inline_lb_providers: bool,
        profiles: Option<&[Profile]>,
        tailscale: Option<&peko_client_core::config::TailscaleCoexistence>,
        tailscale_options: peko_client_core::config::TailscaleApplyOptions,
    ) -> Result<(String, usize, usize)> {
        let view = catalog.view(id);
        let managed = !view.bindings.is_empty();
        let lb_groups = settings
            .load_balance_groups
            .get(id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let lb_snapshots = if lb_groups.is_empty() {
            std::collections::BTreeMap::new()
        } else {
            let loaded;
            let list = match profiles {
                Some(slice) => slice,
                None => {
                    loaded = store.profiles()?;
                    loaded.as_slice()
                }
            };
            let snapshots = load_balance_groups::load_snapshots_from_store(store, list, lb_groups);
            if !inline_lb_providers {
                load_balance_groups::sync_source_files(&store.runtime(), &snapshots)?;
            }
            snapshots
        };
        let lb_view = (!lb_groups.is_empty()).then_some(crate::config::LoadBalanceView {
            groups: lb_groups,
            snapshots: &lb_snapshots,
            inline_providers: inline_lb_providers,
            require_non_empty: false,
            conflict_policy: settings.subscription_group_conflict_policy,
        });
        let browser_refs = crate::rule_manager::referenced_browser_site_profiles(
            &settings.browser_site_rules,
            Some(id),
        );
        let browser_secondary =
            desktop_application::load_secondary_profiles(store, profiles, id, Some(&browser_refs));
        let browser_secondary_views: Vec<
            peko_client_core::config::multi_subscription::SecondaryProfile<'_>,
        > = browser_secondary
            .iter()
            .map(|(sec_id, sec_name, sec_raw)| {
                peko_client_core::config::multi_subscription::SecondaryProfile {
                    id: sec_id.as_str(),
                    name: sec_name.as_str(),
                    raw: sec_raw.as_str(),
                }
            })
            .collect();
        let compiled = crate::config::runtime_config_with_secondary_segments(
            raw,
            settings,
            settings.rule_profiles.get(id).map(AsRef::as_ref),
            builtin,
            overrides,
            Some(view),
            lb_view,
            Some(id),
            &browser_secondary_views,
        )?;
        let mut config = yaml_serde::Value::Mapping(compiled.mapping);
        crate::network::apply_system_dns(&mut config);
        let ipv6 = config["ipv6"].as_bool() == Some(true);
        #[cfg(target_os = "linux")]
        let ipv6 = ipv6
            && !platform::host_network::ipv6::Observation::read()
                .is_ok_and(|observation| observation.state == "unavailable");
        configure_tun_ipv6(&mut config, ipv6, settings.claude_protection.is_some());
        if let Some(coexistence) = tailscale {
            peko_client_core::config::apply_tailscale_coexistence_with_options(
                config
                    .as_mapping_mut()
                    .context("运行配置必须是 YAML 对象")?,
                coexistence,
                peko_client_core::config::TailscaleApplyOptions {
                    protected: settings.claude_protection.is_some(),
                    ..tailscale_options
                },
            )?;
        }
        if !catalog.sets.is_empty() {
            // Meow ignores path on inline providers. Remove it before applying privilege-path checks.
            for section in ["proxy-providers", "rule-providers"] {
                if let Some(providers) = config
                    .get_mut(section)
                    .and_then(yaml_serde::Value::as_mapping_mut)
                {
                    for provider in providers
                        .values_mut()
                        .filter_map(yaml_serde::Value::as_mapping_mut)
                    {
                        if provider.get("type").and_then(yaml_serde::Value::as_str)
                            == Some("inline")
                        {
                            provider.remove("path");
                        }
                    }
                }
            }
        }
        #[cfg(any(windows, target_os = "macos"))]
        crate::config::ingress::provider_paths(
            config
                .as_mapping_mut()
                .context("运行配置必须是 YAML 对象")?,
            &store.runtime(),
        )?;
        #[cfg(not(any(windows, target_os = "macos")))]
        let _ = store;
        let output = rule_sets::emit_payload(&config, managed)?;
        if !catalog.sets.is_empty() {
            // Inspect what Meow will actually parse after platform rewrites. The unbound emitter stays unchanged.
            let effective = crate::config::rule_sets::parse_managed_yaml(&output)?;
            catalog.protect_paths(
                effective.as_mapping().context("无效运行配置")?,
                &store.runtime(),
                id,
            )?;
        }
        Ok((output, compiled.pinned_len, compiled.global_site_len))
    }

    pub async fn subscription_source(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        request: source_view::Request,
        mut cancellation: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<source_view::Page> {
        use source_view::View;
        let (store, settings, builtin, runtime_input, source_input, overrides, qualified) = {
            let engine = shared.lock().await;
            if let Some(remote) = engine.remote.clone() {
                drop(engine);
                let response = remote.request(ControlCommand::SubscriptionSource { request });
                return if let Some(cancellation) = &mut cancellation {
                    tokio::select! {
                        result = response => result,
                        _ = cancellation.wait_for(|cancelled| *cancelled) => {
                            bail!("源码请求已取消");
                        }
                    }
                } else {
                    response.await
                };
            }
            let profile = engine
                .profiles
                .iter()
                .find(|profile| profile.id == request.profile)
                .context("订阅不存在")?;
            let runtime = matches!(request.view, View::Runtime);
            let ingress = engine.desktop_rule_ingress();
            let qualified = ingress != RuleIngress::Unavailable;
            let runtime_input = if runtime
                && engine.running()
                && engine.settings.active_profile.as_deref() == Some(&profile.id)
                && let Some(receipt) = engine.runtime_receipt()
                && let Ok(input) =
                    source_view::Input::open(&engine.store.runtime().join("config.yaml"), true)
            {
                let live = if qualified {
                    engine
                        .api
                        .get::<Value>("configs")
                        .await
                        .ok()
                        .and_then(|status| {
                            Some((
                                status["mode"].as_str()?.to_owned(),
                                status["tun"]["enable"].as_bool()?,
                            ))
                        })
                } else {
                    None
                };
                (!qualified || live.is_some()).then_some((input, receipt, live))
            } else {
                None
            };
            let source_input =
                source_view::Input::open(&engine.store.profile_path(&request.profile)?, false);
            let store = engine.store.clone();
            let settings = engine.settings.clone();
            let builtin = profile.is_default();
            let overrides = overrides::GlobalOverride::applied(
                &store,
                runtime && settings.global_override_enabled,
                builtin,
            );
            (
                store,
                settings,
                builtin,
                runtime_input,
                source_input,
                overrides,
                ingress,
            )
        };
        let acquire = SOURCE_SLOT.acquire();
        let slot = if let Some(cancellation) = &mut cancellation {
            tokio::select! {
                biased;
                _ = cancellation.wait_for(|cancelled| *cancelled) => bail!("源码请求已取消"),
                slot = acquire => slot?,
            }
        } else {
            acquire.await?
        };
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let cancelled = || cancellation.as_ref().is_some_and(|flag| *flag.borrow());
            let large = runtime_input
                .as_ref()
                .is_some_and(|(input, _, _)| input.is_large())
                || source_input
                    .as_ref()
                    .is_ok_and(source_view::Input::is_large);
            let result = (|| {
                if let Some((input, receipt, live)) = runtime_input {
                    let source = input.read(cancelled)?;
                    let yaml = source.as_str().context("已保存的 YAML 编码无效")?;
                    if receipt.matches(yaml) {
                        let live = live
                            .map(|(mode, tun)| live_yaml(yaml, &mode, tun))
                            .transpose()?;
                        return source_view::build_page(
                            live.as_deref().unwrap_or(yaml),
                            &settings.secret,
                            &request,
                            true,
                            cancelled,
                        );
                    }
                }
                let source = source_input?.read(cancelled)?;
                let source = source.as_str().context("已保存的 YAML 编码无效")?;
                let generated = if matches!(request.view, View::Runtime) {
                    ensure!(!cancelled(), "源码请求已取消");
                    Some(
                        Self::profile_payload_with_override(
                            &store,
                            source,
                            &settings,
                            &request.profile,
                            builtin,
                            overrides?.as_ref(),
                            qualified,
                        )
                        .map_err(|_| anyhow::anyhow!("无法按已保存设置生成运行 YAML"))?
                        .preview(&settings)
                        .to_owned(),
                    )
                } else {
                    None
                };
                source_view::build_page(
                    generated.as_deref().unwrap_or(source),
                    &settings.secret,
                    &request,
                    false,
                    cancelled,
                )
            })();
            if large {
                crate::platform::memory::release_unused_heap();
            }
            result
        })
        .await?
    }

    pub async fn global_override_document(&self) -> Result<overrides::Document> {
        if let Some(remote) = &self.remote {
            return remote.request(ControlCommand::GlobalOverrideDocument).await;
        }
        overrides::Document::read(&self.store, self.settings.global_override_enabled)
    }

    fn require_current_override_settings(&self) -> Result<()> {
        self.settings.require_mutable()?;
        let saved = self.store.read_settings()?;
        saved.require_mutable()?;
        ensure!(saved == self.settings, "设置已变更，请重新打开全局覆写");
        Ok(())
    }

    pub async fn check_global_override(&self, change: overrides::Change) -> Result<()> {
        if let Some(remote) = &self.remote {
            let _: Value = remote
                .request(ControlCommand::CheckGlobalOverride { change })
                .await?;
            return Ok(());
        }
        self.require_current_override_settings()?;
        let overrides = change.checked(&self.store, self.settings.global_override_enabled)?;
        let active = self
            .settings
            .active_profile
            .as_deref()
            .context("尚未选择订阅")?;
        let (builtin, raw) = self.rule_source(active)?;
        if !builtin {
            #[cfg(windows)]
            let (tailscale, tailscale_options) = self.windows_tailscale_snapshot_and_cap();
            #[cfg(not(windows))]
            let (tailscale, tailscale_options): (
                Option<peko_client_core::config::TailscaleCoexistence>,
                peko_client_core::config::TailscaleApplyOptions,
            ) = (None, Default::default());
            let payload = Self::profile_payload_with_override_and_sandbox(
                &self.store,
                &raw,
                &self.settings,
                active,
                builtin,
                Some(&overrides),
                self.desktop_rule_ingress(),
                self.in_private_sandbox(),
                Some(self.profiles.as_slice()),
                tailscale.as_ref(),
                tailscale_options,
            )?;
            self.validate_candidate(payload.preview(&self.settings), &self.store.runtime(), true)
                .await?;
        }
        Ok(())
    }

    pub async fn save_global_override(&mut self, change: overrides::Change) -> Result<()> {
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::SaveGlobalOverride { change })
                .await?;
            return Ok(());
        }
        let _transition = self.store.protection_transition_lock()?;
        self.require_current_override_settings()?;
        let overrides = change.checked(&self.store, self.settings.global_override_enabled)?;
        let settings = Settings {
            global_override_enabled: change.enabled,
            ..self.settings.clone()
        };
        let active = settings.active_profile.as_deref().context("尚未选择订阅")?;
        let (builtin, raw) = self.rule_source(active)?;
        #[cfg(windows)]
        let (tailscale, tailscale_options) = self.windows_tailscale_snapshot_and_cap();
        #[cfg(not(windows))]
        let (tailscale, tailscale_options): (
            Option<peko_client_core::config::TailscaleCoexistence>,
            peko_client_core::config::TailscaleApplyOptions,
        ) = (None, Default::default());
        let payload = Self::profile_payload_with_override_and_sandbox(
            &self.store,
            &raw,
            &settings,
            active,
            builtin,
            change.enabled.then_some(&overrides),
            self.desktop_rule_ingress(),
            self.in_private_sandbox(),
            Some(self.profiles.as_slice()),
            tailscale.as_ref(),
            tailscale_options,
        )?;
        drop(raw);
        let mut transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
        transaction.stage(&self.store.root.join("merge.yaml"), change.text.as_bytes())?;
        transaction.stage(
            &self.store.root.join("settings.json"),
            &serde_json::to_vec_pretty(&settings)?,
        )?;
        if builtin || (!settings.global_override_enabled && !self.settings.global_override_enabled)
        {
            transaction.prepare()?;
            if let Err(error) = transaction.commit_with_logs(&self.logs) {
                return Err(
                    Recovery::after_attempt(transaction.rollback().is_ok(), true)
                        .with_failure(ApplyStage::Commit, &error),
                );
            }
        } else {
            self.commit_profile_checked(transaction, &payload, Some(active), Some(&change))
                .await?;
        }
        self.settings = settings;
        self.invalidate_views();
        Ok(())
    }

    pub fn rule_document(&self, id: &str) -> Result<crate::rule_manager::Document> {
        if let Some(remote) = &self.remote {
            return remote.call(ControlCommand::RuleDocument {
                id: id.into(),
                summary_only: false,
            });
        }
        let (builtin, raw) = self.rule_source(id)?;
        let extra: Vec<String> = self
            .settings
            .load_balance_groups
            .get(id)
            .into_iter()
            .flatten()
            .map(|group| group.name.clone())
            .collect();
        crate::rule_manager::Document::from_raw_with_extra_policies(id, builtin, &raw, &extra)
    }

    pub(crate) fn rule_shortcuts(
        &mut self,
        id: &str,
    ) -> Result<(crate::rule_manager::ShortcutStatus, usize)> {
        let (builtin, raw) = self.rule_source(id)?;
        let digest = Sha256::digest(raw.as_bytes()).into();
        if let Some((cached_digest, status)) = &self.rule_shortcut_cache
            && *cached_digest == digest
            && status.profile_id == id
            && status.builtin == builtin
        {
            return Ok((status.clone(), raw.len()));
        }
        let status = crate::rule_manager::ShortcutStatus::from_raw(id, builtin, &raw)?;
        self.rule_shortcut_cache = Some((digest, status.clone()));
        Ok((status, raw.len()))
    }

    pub(crate) fn rule_source(&self, id: &str) -> Result<(bool, String)> {
        let profile = self
            .profiles
            .iter()
            .find(|p| p.id == id)
            .context("订阅不存在")?;
        let raw = read_profile(&self.store.profile_path(id)?)?;
        let source = self
            .store
            .profile_extension_source(id, &raw, &self.settings)?;
        Ok((profile.is_default(), source.into_owned()))
    }

    pub async fn save_profile_rules(
        &mut self,
        id: &str,
        rules: crate::rule_manager::ProfileRules,
    ) -> Result<()> {
        self.save_profile_rules_checked(id, rules, None).await
    }

    pub async fn save_profile_rules_checked(
        &mut self,
        id: &str,
        rules: crate::rule_manager::ProfileRules,
        expected: Option<String>,
    ) -> Result<()> {
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::SaveRules {
                id: id.into(),
                rules: rules.clone(),
                expected,
            })
            .await?;
            return Ok(());
        }
        self.require_unprotected_profile(id)?;
        if let Some(expected) = expected {
            let builtin = self.profiles.iter().any(|p| p.id == id && p.is_default());
            let current =
                crate::rule_manager::ProfileRules::for_profile(&self.settings, id, builtin);
            ensure!(
                crate::rule_manager::revision(&current)? == expected,
                "规则已被另一客户端修改，草稿已保留；请刷新并检查修改后重新应用"
            );
        }
        self.profiles
            .iter()
            .find(|p| p.id == id)
            .context("订阅不存在")?;
        rules.validate()?;
        let mut settings = self.settings.clone();
        settings
            .rule_profiles
            .insert(id.to_owned(), Arc::new(rules));
        settings.validate()?;
        let raw = read_profile(&self.store.profile_path(id)?)?;
        let payload = self.profile_payload(&raw, &settings, id)?;
        drop(raw);
        let mut transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
        transaction.stage(
            &self.store.root.join("settings.json"),
            &serde_json::to_vec_pretty(&settings)?,
        )?;
        let active = self.settings.active_profile.as_deref() == Some(id);
        self.commit_profile(transaction, &payload, active.then_some(id))
            .await?;
        self.settings = settings;
        append(&self.logs, "[客户端] 规则已校验并保存；原始订阅文件保留");
        Ok(())
    }

    pub async fn save_rule_overrides(&mut self, rule_overrides: RuleOverrides) -> Result<()> {
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::RuleOverrides {
                overrides: rule_overrides,
            })
            .await?;
            return Ok(());
        }
        if self.settings.claude_protection.is_some() {
            bail!("请先关闭 Claude 保护，再修改快捷规则");
        }
        let settings = Settings {
            rule_overrides,
            ..self.settings.clone()
        };
        settings.validate()?;
        let id = settings
            .active_profile
            .as_deref()
            .context("请先选择订阅配置")?;
        let raw = read_profile(&self.store.profile_path(id)?)?;
        let payload = self.profile_payload(&raw, &settings, id)?;
        drop(raw);
        let mut transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
        transaction.stage(
            &self.store.root.join("settings.json"),
            &serde_json::to_vec_pretty(&settings)?,
        )?;
        self.commit_profile(transaction, &payload, settings.active_profile.as_deref())
            .await?;
        self.settings = settings;
        append(&self.logs, "[客户端] 订阅附加规则已保存并应用");
        Ok(())
    }

    pub async fn save_browser_site_rules(
        &mut self,
        browser_site_rules: Vec<crate::rule_manager::BrowserSiteRule>,
    ) -> Result<()> {
        self.settings.require_mutable()?;
        let mut settings = self.settings.clone();
        settings.browser_site_rules = browser_site_rules;
        settings.validate()?;
        if let Some(id) = settings.active_profile.as_deref() {
            let raw = read_profile(&self.store.profile_path(id)?)?;
            let payload = self.profile_payload(&raw, &settings, id)?;
            drop(raw);
            let mut transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
            transaction.stage(
                &self.store.root.join("settings.json"),
                &serde_json::to_vec_pretty(&settings)?,
            )?;
            self.commit_profile(transaction, &payload, Some(id)).await?;
        } else {
            self.store.save_settings(&settings)?;
        }
        self.settings = settings;
        append(&self.logs, "[客户端] 浏览器站点规则已保存并应用");
        Ok(())
    }

    pub async fn set_routing_pipeline_order(
        &mut self,
        order: crate::rule_manager::RoutingPipelineOrder,
    ) -> Result<()> {
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::SetRoutingPipelineOrder { order })
                .await?;
            return Ok(());
        }
        self.settings.require_mutable()?;
        let old_order = self.settings.routing_pipeline_order;
        if old_order == order {
            return Ok(());
        }
        let mut settings = self.settings.clone();
        settings.routing_pipeline_order = order;
        settings.validate()?;
        if let Some(id) = settings.active_profile.as_deref() {
            let raw = read_profile(&self.store.profile_path(id)?)?;
            let payload = self.profile_payload(&raw, &settings, id)?;
            drop(raw);
            let mut transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
            transaction.stage(
                &self.store.root.join("settings.json"),
                &serde_json::to_vec_pretty(&settings)?,
            )?;
            self.commit_profile(transaction, &payload, Some(id)).await?;
        } else {
            self.store.save_settings(&settings)?;
        }
        self.settings = settings;
        self.invalidate_views();
        if self.running() {
            self.close_connections_for_pipeline_order_change(old_order, order)
                .await;
        }
        append(&self.logs, "[客户端] 统一路由管线顺序已保存并应用");
        Ok(())
    }

    pub async fn save_settings(&mut self, mut settings: Settings) -> Result<()> {
        settings
            .desktop_application_rules
            .clone_from(&self.settings.desktop_application_rules);
        settings
            .desktop_application_default_outbound
            .clone_from(&self.settings.desktop_application_default_outbound);
        settings.normalize();
        settings.direct_download_port = self.settings.direct_download_port;
        // Extension references may change only through their owner-issued preview.
        settings
            .profile_extensions
            .clone_from(&self.settings.profile_extensions);
        settings
            .load_balance_groups
            .clone_from(&self.settings.load_balance_groups);
        settings
            .browser_site_rules
            .clone_from(&self.settings.browser_site_rules);
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::Settings {
                settings: Box::new(settings.clone()),
                expected: Some(serde_json::to_value(&self.settings)?),
            })
            .await?;
            return Ok(());
        }
        settings.validate()?;
        self.settings.require_settings_change(&settings)?;
        ensure!(
            !self.capture.saved_selection() || settings.proxy_mode == self.settings.proxy_mode,
            "Application capture is selected; use the proxy mode command to change it"
        );
        ensure!(
            settings.claude_protection == self.settings.claude_protection,
            "请使用 Claude 保护开关"
        );
        ensure!(
            settings.global_override_enabled == self.settings.global_override_enabled,
            "请使用全局覆写编辑器"
        );
        ensure!(
            settings.geo_source == self.settings.geo_source,
            "请使用 Geo 数据源切换功能"
        );
        ensure!(
            settings.fake_ip_filter_preset == self.settings.fake_ip_filter_preset,
            "请使用 Fake-IP 过滤预设功能"
        );
        if settings.controller_port == self.settings.controller_port
            && settings.mixed_port == self.settings.mixed_port
            && settings.secret == self.settings.secret
        {
            let old_log_level = self.settings.log_level;
            let old_pipeline_order = self.settings.routing_pipeline_order;
            let old_app_proxy_mode = self.settings.desktop_application_proxy_mode;
            let runtime_config_changed = settings.dns_override != self.settings.dns_override
                || settings.dns_mode != self.settings.dns_mode
                || settings.dns_anti_pollution != self.settings.dns_anti_pollution
                || settings.fake_ip != self.settings.fake_ip
                || settings.fake_ip_exclude_cn != self.settings.fake_ip_exclude_cn
                || settings.fake_ip_exclude_private != self.settings.fake_ip_exclude_private
                || settings.fake_ip_exclusions != self.settings.fake_ip_exclusions
                || settings.fake_ip_disabled_defaults != self.settings.fake_ip_disabled_defaults
                || settings.ipv6 != self.settings.ipv6
                || settings.udp != self.settings.udp
                || settings.auto_switch_policy != self.settings.auto_switch_policy
                || settings.group_auto_switch_policies != self.settings.group_auto_switch_policies
                || settings.subscription_group_conflict_policy
                    != self.settings.subscription_group_conflict_policy
                || settings.traffic_stats_enabled != self.settings.traffic_stats_enabled
                || settings.traffic_stats_record_hosts != self.settings.traffic_stats_record_hosts
                || settings.traffic_stats_record_apps != self.settings.traffic_stats_record_apps
                || settings.routing_pipeline_order != self.settings.routing_pipeline_order
                || settings.desktop_application_proxy_mode
                    != self.settings.desktop_application_proxy_mode;
            let log_level_changed = settings.log_level != self.settings.log_level;
            let runtime_config_path = self.store.runtime().join("config.yaml");
            if !runtime_config_changed
                && log_level_changed
                && self.running()
                && let Some(receipt) = self.runtime_receipt()
                && let Some(id) = settings.active_profile.as_deref()
                && runtime_config_path.is_file()
            {
                let catalog = crate::config::rule_sets::Catalog::load(&self.store.root)?;
                let effective = self.effective_catalog(&catalog);
                let managed = !effective.view(id).bindings.is_empty();
                let mut value =
                    rule_sets::parse_payload(&read_runtime_config(&runtime_config_path)?, managed)?;
                value["log-level"] = yaml_serde::Value::from(settings.log_level.as_str());
                let next = rule_sets::emit_payload(&value, managed)?;
                let mut transaction =
                    crate::profile_transaction::Transaction::new(&self.store.root)?;
                transaction.stage(
                    &self.store.root.join("settings.json"),
                    &serde_json::to_vec_pretty(&settings)?,
                )?;
                transaction.stage(&runtime_config_path, next.as_bytes())?;
                transaction.prepare()?;
                self.api
                    .patch(json!({ "log-level": settings.log_level.as_str() }))
                    .await?;
                if let Err(error) = transaction.commit_with_logs(&self.logs) {
                    let _ = self
                        .api
                        .patch(json!({ "log-level": old_log_level.as_str() }))
                        .await;
                    let _ = transaction.rollback();
                    return Err(error);
                }
                self.set_runtime_receipt(Some(RuntimeReceipt::new(&next, receipt.rules())));
                if value["tun"]["enable"].as_bool() == Some(false)
                    && let Some(stamp) =
                        self.compute_startup_stamp(&next, self.settings.global_override_enabled)
                {
                    self.save_startup_stamp(&stamp);
                }
            } else if (runtime_config_changed || log_level_changed)
                && let Some(id) = settings.active_profile.as_deref()
            {
                let raw = read_profile(&self.store.profile_path(id)?)?;
                let payload = self.profile_payload(&raw, &settings, id)?;
                drop(raw);
                let mut transaction =
                    crate::profile_transaction::Transaction::new(&self.store.root)?;
                transaction.stage(
                    &self.store.root.join("settings.json"),
                    &serde_json::to_vec_pretty(&settings)?,
                )?;
                self.commit_profile(transaction, &payload, settings.active_profile.as_deref())
                    .await?;
            } else {
                self.store.save_settings(&settings)?;
            }
            self.settings = settings;
            if self.settings.desktop_application_proxy_mode != old_app_proxy_mode {
                self.invalidate_views();
                if self.running()
                    && let Ok(conns) = self
                        .api
                        .get::<peko_client_core::api::Connections>("connections")
                        .await
                {
                    for conn in conns.connections {
                        let _ = self.api.close_connection(&conn.id).await;
                    }
                }
            }
            if self.running() && self.settings.routing_pipeline_order != old_pipeline_order {
                self.close_connections_for_pipeline_order_change(
                    old_pipeline_order,
                    self.settings.routing_pipeline_order,
                )
                .await;
            }
            if self.settings.log_level != old_log_level {
                let was_streaming = self.log_pump.take().is_some_and(|handle| {
                    handle.abort();
                    true
                });
                if was_streaming {
                    self.set_logs(true);
                }
            }
            return Ok(());
        }
        // Detect occupied new ports before interrupting the current core.
        let mut reservations = Vec::new();
        for port in [settings.controller_port, settings.mixed_port] {
            if !self.running()
                || ![self.settings.controller_port, self.settings.mixed_port].contains(&port)
            {
                reservations.push(
                    std::net::TcpListener::bind(("127.0.0.1", port))
                        .with_context(|| format!("端口 {port} 已被占用，设置未改变"))?,
                );
            }
        }
        let old = self.settings.clone();
        let state = self.restart_state().await?;
        let ownership = platform::pac_ownership(&self.journal())?;
        ensure!(
            ownership != platform::PacOwnership::Partial,
            "当前有用户修改或混合的 PAC 设置，请检查系统代理"
        );
        if let platform::PacOwnership::Owned(url) = ownership {
            let state = state
                .as_ref()
                .filter(|state| state.proxy.pac)
                .context("无法确认正在运行的 PAC 和内核状态，请检查系统代理")?;
            ensure!(
                self.pac_server
                    .lock()
                    .expect("PAC server lock")
                    .contains(&url),
                "当前 PAC 服务已不可用"
            );
            let prepared = self.prepare_pac(settings.mixed_port, false).await?;
            ensure!(
                prepared.ownership == platform::PacOwnership::Owned(url),
                "准备端口期间系统 PAC 已变化，请重试"
            );
            drop(reservations);
            return pac::restart_core_preserving_pac(
                &mut PacPortRestart {
                    engine: self,
                    state,
                    prepared: Some(prepared),
                },
                &old,
                &settings,
            )
            .await;
        }
        drop(reservations);
        if state.is_some() {
            self.stop().await?;
        }
        let changed = async {
            self.store.save_settings(&settings)?;
            self.api = self.api.reconfigured(&settings)?;
            self.settings = settings;
            if let Some(state) = &state {
                self.resume(state).await?;
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = changed {
            self.stop().await.context("设置应用失败，停止新内核失败")?;
            self.store.save_settings(&old)?;
            self.api = self.api.reconfigured(&old)?;
            self.settings = old;
            if let Some(state) = &state {
                self.resume(state)
                    .await
                    .context("设置已恢复，但旧内核重新启动失败")?;
            }
            return Err(error.context("设置应用失败，已恢复旧端口与运行状态"));
        }
        Ok(())
    }

    async fn restart_state(&self) -> Result<Option<RestartState>> {
        if !self.running() {
            return Ok(None);
        }
        let config: Value = self.api.get("configs").await?;
        let system = self.owned_system_proxy()?;
        let proxy = ProxySelection {
            system_proxy: system == ProxyMode::System,
            tun: config["tun"]["enable"].as_bool() == Some(true),
            pac: system == ProxyMode::Pac,
        }
        .normalized();
        Ok(Some(RestartState {
            mode: config["mode"].as_str().unwrap_or("rule").into(),
            proxy,
            application_capture: self
                .application_capture_state()
                .is_some_and(|state| state.snapshot.applied.is_some()),
            selectors: self
                .api
                .selector_choices()
                .await?
                .into_iter()
                .map(|(group, node)| (group.to_string(), node.to_string()))
                .collect(),
        }))
    }

    /// Editing source metadata does not replace the cached YAML. The explicit
    /// Update action downloads and validates the new source transactionally.
    pub fn edit_profile(&mut self, id: &str, name: &str, source: &str) -> Result<()> {
        self.edit_profile_with_age(id, name, source, AgeKeyUpdate::Keep)
    }

    pub fn edit_profile_with_age(
        &mut self,
        id: &str,
        name: &str,
        source: &str,
        age: AgeKeyUpdate,
    ) -> Result<()> {
        if self.remote.is_some() {
            let command = match age {
                AgeKeyUpdate::Keep => ControlCommand::EditProfile {
                    id: id.into(),
                    name: name.into(),
                    source: source.into(),
                },
                change => ControlCommand::EditProfileAge {
                    id: id.into(),
                    name: name.into(),
                    source: source.into(),
                    key: match change {
                        AgeKeyUpdate::Set(key) => Some(key),
                        _ => None,
                    },
                },
            };
            self.remote_mutate_sync(command)?;
            return Ok(());
        }
        self.settings.require_mutable()?;
        let name = name.trim();
        let source = source.trim();
        let mut profiles = self.profiles.clone();
        let profile = profiles
            .iter_mut()
            .find(|p| p.id == id)
            .context("订阅已不存在")?;
        if profile.is_default() {
            bail!("默认直连配置不能编辑");
        }
        if name.is_empty() || (source.is_empty() && !profile.source.is_empty()) {
            bail!("配置名称与来源不能为空");
        }
        let is_plugin = profile.is_plugin();
        if is_plugin {
            ensure!(
                source == profile.source,
                "插件订阅请通过插件配置编辑，不能直接修改 plugin:// 来源"
            );
        }
        let remote =
            !is_plugin && (source.starts_with("http://") || source.starts_with("https://"));
        if remote {
            reqwest::Url::parse(source).context("订阅 URL 无效")?;
        } else if !is_plugin && source.contains("://") {
            bail!("订阅链接仅支持 HTTP 或 HTTPS");
        }
        profile.name = name.to_owned();
        profile.source = source.to_owned();
        profile.age_secret_key = if is_plugin {
            age.resolve(false, None)?;
            None
        } else {
            age.resolve(remote, profile.age_secret_key.take())?
        };
        self.store.save_profiles(&profiles)?;
        self.profiles = profiles;
        self.subscription_failure = None;
        self.invalidate_views();
        Ok(())
    }

    pub(crate) fn default_route(&self) -> Result<String> {
        if let Some(root) = self.node_root.lock().expect("header route lock").as_ref() {
            return Ok(root.name.clone());
        }
        let raw = read_runtime_config(&self.store.runtime().join("config.yaml"))?;
        let root = crate::active_route::root(&raw)?;
        *self.node_root.lock().expect("header route lock") = Some(HeaderRoot {
            name: root.clone(),
            manual_path: None,
        });
        Ok(root)
    }

    fn clear_header_path(&self) {
        if let Some(root) = self.node_root.lock().expect("header route lock").as_mut() {
            root.manual_path = None;
        }
    }

    /// Retain only one selectable decision group for the native menu. Fetching
    /// the full proxies response every second would waste memory while hidden.
    pub async fn tray_nodes(&self) -> Result<Option<crate::tray_model::Nodes>> {
        if let Some(remote) = &self.remote {
            return remote.request(ControlCommand::TrayNodes).await;
        }
        if !self.running() {
            return Ok(None);
        }
        let config: ConfigStatus = self.api.get("configs").await?;
        let root = self.default_route()?;
        let mut name = crate::active_route::start(&config.mode, &root).to_owned();
        let mut visited = std::collections::BTreeSet::new();
        for _ in 0..crate::active_route::MAX_DEPTH {
            if crate::active_route::terminal(&name) || !visited.insert(name.clone()) {
                return Ok(None);
            }
            let proxy = self.api.proxy_nodes(&name).await?;
            if proxy.kind == "Selector" && !proxy.all.is_empty() {
                let total = proxy.all.len();
                return Ok(Some(crate::tray_model::Nodes {
                    group: name,
                    selected: proxy.now.to_string(),
                    names: proxy
                        .all
                        .into_iter()
                        .take(200)
                        .map(|n| n.to_string())
                        .collect(),
                    total,
                    locked: self.settings.claude_protection.is_some(),
                }));
            }
            if proxy.now.is_empty() {
                return Ok(None);
            }
            name = proxy.now.to_string();
        }
        Ok(None)
    }

    pub async fn import(
        &mut self,
        name: String,
        source: String,
        existing: Option<String>,
    ) -> Result<()> {
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::Import {
                name: name.clone(),
                source: source.clone(),
                id: existing.clone(),
                expect_current: false,
            })
            .await?;
            return Ok(());
        }
        self.settings.require_mutable()?;
        if let Some(existing_id) = existing.as_deref()
            && self
                .store
                .load_profile_plugin_binding(existing_id)?
                .is_some()
        {
            if let Some(fresh) = self
                .refresh_plugin_profile(
                    existing_id,
                    peko_client_core::import_plugins::PluginEvent::Refresh,
                )
                .await?
            {
                let active = self.settings.active_profile.as_deref() == Some(existing_id);
                if active {
                    let payload = self.profile_payload(&fresh, &self.settings, existing_id)?;
                    let transaction =
                        crate::profile_transaction::Transaction::new(&self.store.root)?;
                    if self.settings.profile_extensions.contains_key(existing_id) {
                        self.commit_profile_extension(
                            transaction,
                            &payload,
                            Some(existing_id),
                            None,
                        )
                        .await?;
                    } else {
                        self.commit_profile(transaction, &payload, Some(existing_id))
                            .await?;
                    }
                }
            }
            return Ok(());
        }
        if source.trim().is_empty() {
            bail!("请输入订阅 URL 或本地 YAML 路径");
        }
        if existing.is_none() {
            let matched = self.store.match_approved_import_plugins(&source)?;
            if matched.len() == 1 {
                self.import_with_plugin(
                    matched[0].manifest.id.clone(),
                    name,
                    Some(source),
                    std::collections::BTreeMap::new(),
                )
                .await?;
                return Ok(());
            }
            if matched.len() > 1 {
                let ids = matched
                    .iter()
                    .map(|item| item.manifest.id.as_str())
                    .collect::<Vec<_>>()
                    .join("、");
                bail!("输入匹配到多个已批准的导入插件（{ids}），请显式指定插件 ID 导入");
            }
        }
        let remote = source.starts_with("https://") || source.starts_with("http://");
        let age_key = existing.as_ref().filter(|_| remote).and_then(|id| {
            self.profiles
                .iter()
                .find(|p| &p.id == id)
                .and_then(|p| p.age_secret_key.clone())
        });
        let download = if remote {
            let url = reqwest::Url::parse(&source).context("订阅 URL 无效")?;
            crate::subscription::download(
                &url,
                self.running().then_some(self.settings.download_ports()),
                age_key.as_ref(),
            )
            .await
            .context(if existing.is_some() {
                "订阅更新失败，已保留原配置与运行状态"
            } else {
                "订阅下载失败"
            })?
        } else {
            DownloadedSubscription {
                raw: read_profile(std::path::Path::new(&source))?,
                usage: None,
                name: None,
            }
        };
        self.import_content(name, source, existing, download, age_key)
            .await
            .map(|_| ())
    }

    pub(crate) async fn update_subscription_with_prevalidated(
        &mut self,
        pending: &peko_client_core::subscription::schedule::PendingUpdate,
        download: DownloadedSubscription,
        prevalidated: Option<&PrevalidatedImport>,
    ) -> Result<bool> {
        if !pending.is_current(&self.settings, &self.profiles, &self.store)? {
            return Ok(false);
        }
        self.import_content_with_prevalidated(
            pending.profile.name.clone(),
            pending.profile.source.clone(),
            Some(pending.profile.id.clone()),
            download,
            pending.profile.age_secret_key.clone(),
            prevalidated,
        )
        .await?;
        Ok(true)
    }

    pub(crate) fn prepare_import_validation(
        &self,
        existing: Option<&str>,
        raw: &str,
    ) -> Result<Option<PreparedImportValidation>> {
        self.settings.require_mutable()?;
        let id = existing
            .map(str::to_owned)
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let active = existing.is_some_and(|id| self.settings.active_profile.as_deref() == Some(id));
        if self.settings.profile_extensions.contains_key(&id) {
            return Ok(None);
        }
        let live = if active && self.running() {
            let catalog = crate::config::rule_sets::Catalog::load(&self.store.root)?;
            if self.private_missing(&catalog, &id) {
                return Ok(None);
            }
            let effective = self.effective_catalog(&catalog);
            Some(PreparedLiveValidation {
                api: self.api.clone(),
                managed: !effective.view(&id).bindings.is_empty(),
            })
        } else {
            None
        };
        let ingress = self.desktop_rule_ingress();
        let payload = self.profile_payload_for_ingress(raw, &self.settings, &id, ingress)?;
        Ok(Some(PreparedImportValidation {
            id,
            payload,
            validation: self.validation_context(),
            runtime: self.store.runtime(),
            private: self.settings.global_override_enabled,
            settings: self.settings.clone(),
            view_revision: self.view_revision,
            ingress,
            live,
        }))
    }

    async fn import_content(
        &mut self,
        name: String,
        source: String,
        existing: Option<String>,
        download: DownloadedSubscription,
        age_secret_key: Option<AgeSecretKey>,
    ) -> Result<Option<String>> {
        self.import_content_with_prevalidated(
            name,
            source,
            existing,
            download,
            age_secret_key,
            None,
        )
        .await
    }

    pub(super) async fn import_content_with_prevalidated(
        &mut self,
        name: String,
        source: String,
        existing: Option<String>,
        download: DownloadedSubscription,
        age_secret_key: Option<AgeSecretKey>,
        prevalidated: Option<&PrevalidatedImport>,
    ) -> Result<Option<String>> {
        self.import_content_with_policy(
            name,
            source,
            existing,
            download,
            age_secret_key,
            prevalidated,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn import_content_with_policy(
        &mut self,
        name: String,
        source: String,
        existing: Option<String>,
        download: DownloadedSubscription,
        age_secret_key: Option<AgeSecretKey>,
        prevalidated: Option<&PrevalidatedImport>,
        override_conflict_policy: Option<peko_client_core::config::SubscriptionGroupConflictPolicy>,
    ) -> Result<Option<String>> {
        self.settings.require_mutable()?;
        let DownloadedSubscription {
            raw,
            usage,
            name: suggested,
        } = download;
        let is_existing = existing.is_some();
        let automatic = name.trim().is_empty();
        let new = existing.is_none();
        let name = if automatic {
            suggested
                .filter(|_| new)
                .unwrap_or_else(|| UNNAMED_NAME.into())
        } else {
            name
        };
        let imported_name = (automatic && new).then(|| name.clone());
        let id = existing
            .or_else(|| prevalidated.map(|checked| checked.id.clone()))
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let path = self.store.profile_path(&id)?;
        let mut settings = self.settings.clone();
        if let Some(policy) = override_conflict_policy {
            settings.subscription_group_conflict_policy = policy;
        }
        self.refresh_profile_extension(&id, &raw, &mut settings)
            .await?;
        let payload = if !settings.profile_extensions.contains_key(&id)
            && let Some(reused) = prevalidated.and_then(|checked| {
                checked.reusable_payload(
                    &id,
                    &settings,
                    self.view_revision,
                    self.desktop_rule_ingress(),
                )
            }) {
            reused
        } else {
            self.profile_payload(&raw, &settings, &id)?
        };
        let active = self.settings.active_profile.as_ref() == Some(&id);
        let profile = Profile {
            age_secret_key,
            builtin: false,
            id: id.clone(),
            name,
            source,
            usage,
            updated: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        };
        let updated_profile = profile.clone();
        let mut profiles = self.profiles.clone();
        if let Some(old) = profiles.iter_mut().find(|p| p.id == id) {
            *old = profile;
        } else {
            profiles.push(profile);
        }
        if settings.active_profile.is_none() {
            settings.active_profile = Some(id.clone());
        }
        let mut transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
        transaction.stage(&path, raw.as_bytes())?;
        transaction.stage(
            &self.store.root.join("profiles.json"),
            &encode_profiles(&profiles)?,
        )?;
        transaction.stage(
            &self.store.root.join("settings.json"),
            &serde_json::to_vec_pretty(&settings)?,
        )?;
        let active = settings.active_profile.as_deref().filter(|_| active);
        let is_active = active.is_some();
        if settings.profile_extensions.contains_key(&id) {
            self.commit_profile_extension(transaction, &payload, active, None)
                .await?;
        } else if let Some(prevalidated) = prevalidated {
            let catalog = crate::config::rule_sets::Catalog::load(&self.store.root)?;
            self.commit_profile_with_catalog(
                transaction,
                &payload,
                active,
                ProfileCommitMode::PrevalidatedOrdinary(prevalidated),
                &catalog,
                &catalog,
            )
            .await?;
        } else {
            self.commit_profile(transaction, &payload, active).await?;
        }
        self.profiles = profiles;
        self.settings = settings;
        if is_existing
            && !is_active
            && let Err(error) = self
                .hot_refresh_active_lb_source(&updated_profile, &raw)
                .await
        {
            append(
                &self.logs,
                format!("[客户端] 来源订阅已保存，但热刷新跨订阅负载均衡组失败：{error:#}"),
            );
        }
        drop(raw);
        self.subscription_failure = None;
        self.invalidate_views();
        append(&self.logs, "[客户端] 配置已导入/更新");
        Ok(imported_name)
    }

    async fn commit_profile(
        &mut self,
        transaction: crate::profile_transaction::Transaction,
        payload: &ProfilePayload,
        active: Option<&str>,
    ) -> Result<()> {
        self.commit_profile_checked(transaction, payload, active, None)
            .await
    }

    async fn commit_profile_checked(
        &mut self,
        transaction: crate::profile_transaction::Transaction,
        payload: &ProfilePayload,
        active: Option<&str>,
        override_change: Option<&overrides::Change>,
    ) -> Result<()> {
        let catalog = crate::config::rule_sets::Catalog::load(&self.store.root)?;
        self.commit_profile_with_catalog(
            transaction,
            payload,
            active,
            ProfileCommitMode::Ordinary(override_change),
            &catalog,
            &catalog,
        )
        .await
    }

    async fn commit_profile_with_catalog(
        &mut self,
        mut transaction: crate::profile_transaction::Transaction,
        payload: &ProfilePayload,
        active: Option<&str>,
        mode: ProfileCommitMode<'_>,
        previous_catalog: &crate::config::rule_sets::Catalog,
        next_catalog: &crate::config::rule_sets::Catalog,
    ) -> Result<()> {
        let backup = matches!(mode, ProfileCommitMode::BackupRestore);
        let extension = matches!(mode, ProfileCommitMode::Extension(_));
        let override_change = match mode {
            ProfileCommitMode::Ordinary(change) => change,
            ProfileCommitMode::PrevalidatedOrdinary(_)
            | ProfileCommitMode::BackupRestore
            | ProfileCommitMode::Extension(_) => None,
        };
        let prevalidated = match mode {
            ProfileCommitMode::PrevalidatedOrdinary(prevalidated) => Some(prevalidated),
            _ => None,
        };
        let private = backup || override_change.is_some() || self.settings.global_override_enabled;
        let running = active.is_some() && self.running();
        if running && let Some(profile) = active {
            ensure!(
                !self.private_missing(next_catalog, profile),
                "规则集已保存，请重启内核后应用"
            );
        }
        let previous_catalog = self.effective_catalog(previous_catalog);
        let live = if running {
            let path = self.store.runtime().join("config.yaml");
            let current: ConfigStatus = self.api.get("configs").await?;
            let previous = preserve_live_config(
                &read_runtime_config(&path)?,
                !previous_catalog
                    .view(self.settings.active_profile.as_deref().unwrap_or_default())
                    .bindings
                    .is_empty(),
                &current.mode,
                current.tun.enable,
            )?;
            let next = preserve_live_config(
                payload.selected(&current.mode, current.tun.enable),
                !next_catalog
                    .view(active.unwrap_or_default())
                    .bindings
                    .is_empty(),
                &current.mode,
                current.tun.enable,
            )?;
            let prevalidated_live = !backup
                && !extension
                && prevalidated.is_some_and(|checked| {
                    checked.matches_live(payload, private, &current.mode, current.tun.enable, &next)
                });
            if !prevalidated_live {
                if backup {
                    self.validate_private_backup_payload(&next).await?;
                } else if extension {
                    self.validate_profile_extension_payload(&next).await?;
                } else {
                    self.validate_candidate(&next, &self.store.runtime(), private)
                        .await?;
                }
            }
            transaction.stage(&path, next.as_bytes())?;
            if !prevalidated_live && !payload.applies(&current.mode, current.tun.enable) {
                self.validate_staged_application_rules(payload, private)
                    .await?;
            }
            Some((previous, next, current))
        } else {
            if !prevalidated.is_some_and(|checked| checked.matches_ordinary(payload, private)) {
                if backup {
                    self.validate_private_backup_payload(&payload.ordinary)
                        .await?;
                } else if extension {
                    self.validate_profile_extension_payload(&payload.ordinary)
                        .await?;
                } else {
                    self.validate_candidate(&payload.ordinary, &self.store.runtime(), private)
                        .await?;
                }
                self.validate_staged_application_rules(payload, private)
                    .await?;
            }
            None
        };
        if let Some(change) = override_change {
            self.require_current_override_settings()?;
            self.global_override_document()
                .await?
                .verify(&change.revision, change.expected_enabled)?;
        }
        let selections = if (backup || extension) && running {
            self.backup_selections()
                .await
                .map_err(|error| Recovery::Restored.with_failure(ApplyStage::HealthCheck, &error))?
        } else {
            Vec::new()
        };
        if let ProfileCommitMode::Extension(Some(preview)) = mode {
            preview.require_current(self)?;
        }
        transaction.prepare()?;
        let changed = async {
            if let Some((_, next, current)) = &live {
                self.advance_request_diagnostics_generation();
                diagnostics::core_event("reload_requested", "profile_update", json!({}));
                self.api
                    .reload(next)
                    .await
                    .map_err(|error| (ApplyStage::Reload, error))?;
                self.healthy()
                    .await
                    .map_err(|error| (ApplyStage::HealthCheck, error))?;
                self.replay_backup_selections(&selections, false)
                    .await
                    .map_err(|error| (ApplyStage::Reload, error))?;
                if self.desktop_rule_ingress() != RuleIngress::Unavailable {
                    self.check_application_ingress(&current.mode, current.tun.enable)
                        .await
                        .map_err(|error| (ApplyStage::HealthCheck, error))?;
                }
            }
            transaction
                .commit_with_logs(&self.logs)
                .map_err(|error| (ApplyStage::Commit, error))
        }
        .await;
        if let Err((stage, error)) = changed {
            diagnostics::core_event(
                "reload_failed",
                "profile_update",
                json!({"active": live.is_some(), "stage": format!("{stage:?}")}),
            );
            // Always attempt both recoveries, even if the controller is unreachable.
            let runtime = if let Some((previous, _, current)) = &live {
                async {
                    self.api.reload(previous).await?;
                    self.replay_backup_selections(&selections, true).await?;
                    self.healthy().await?;
                    if self.desktop_rule_ingress() != RuleIngress::Unavailable {
                        self.check_application_ingress(&current.mode, current.tun.enable)
                            .await?;
                    }
                    Ok::<_, anyhow::Error>(())
                }
                .await
            } else {
                Ok(())
            };
            let disk = transaction.rollback();
            let stage_tag = match stage {
                ApplyStage::Reload => "reload",
                ApplyStage::HealthCheck => "health_check",
                ApplyStage::Commit => "commit",
            };
            let event_msg = format!(
                "{error:#}; runtime_rollback={}; disk_rollback={}",
                runtime
                    .as_ref()
                    .err()
                    .map_or_else(|| "ok".to_owned(), |e| format!("{e:#}")),
                disk.as_ref()
                    .err()
                    .map_or_else(|| "ok".to_owned(), |e| format!("{e:#}"))
            );
            let sanitized = peko_client_core::support::sanitize_single_line_detail(
                &event_msg,
                &[&self.settings.secret],
                true,
                600,
            );
            if !sanitized.is_empty() {
                append(
                    &self.logs,
                    format!("[客户端] 配置提交失败（{stage_tag}）：{sanitized}"),
                );
            }
            peko_client_core::support::record_client_event(
                &self.store.root,
                "error",
                "commit_profile",
                stage_tag,
                &event_msg,
                &[&self.settings.secret],
            );
            if running && (runtime.is_err() || disk.is_err()) {
                self.set_runtime_receipt(None);
                self.invalidate_views();
            }
            if extension {
                return Err(Recovery::after_attempt(disk.is_ok(), runtime.is_ok())
                    .with_failure(stage, &anyhow::anyhow!("未能应用订阅扩展")));
            }
            if backup || override_change.is_some() {
                return Err(Recovery::after_attempt(disk.is_ok(), runtime.is_ok())
                    .with_failure(stage, &error));
            }
            match (runtime, disk) {
                (Ok(()), Ok(())) => {
                    return Err(error.context(stage).context(Recovery::Restored));
                }
                (runtime, disk) => {
                    let recovery = Recovery::after_attempt(disk.is_ok(), runtime.is_ok());
                    return Err(error.context(stage).context(recovery));
                }
            }
        }
        if let Some((_, next, current)) = live {
            diagnostics::core_event("reload_succeeded", "profile_update", json!({}));
            self.set_runtime_receipt(Some(RuntimeReceipt::new(
                &next,
                payload.receipt(&current.mode, current.tun.enable),
            )));
            if !self.has_test_desktop()
                && !current.tun.enable
                && let Some(stamp) = self.compute_startup_stamp(&next, private)
            {
                self.save_startup_stamp(&stamp);
            }
        }
        if active.is_some() {
            self.node_root.lock().expect("header route lock").take();
        }
        Ok(())
    }

    pub async fn activate(&mut self, id: String) -> Result<()> {
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::Activate { id: id.clone() })
                .await?;
            return Ok(());
        }
        if self.settings.claude_protection.is_some() {
            bail!("请先关闭 A÷检测中的 Claude 保护，再切换订阅");
        }
        if !self.profiles.iter().any(|p| p.id == id) {
            bail!("配置不存在");
        }
        let raw = match self
            .refresh_plugin_profile(
                &id,
                peko_client_core::import_plugins::PluginEvent::BeforeActivate,
            )
            .await?
        {
            Some(fresh) => fresh,
            None => read_profile(&self.store.profile_path(&id)?)?,
        };
        if !self.has_test_desktop() {
            self.refresh_loopback_ingress_from_binary().await;
            #[cfg(windows)]
            self.refresh_windows_tailscale().await;
        }
        let payload = self.profile_payload(&raw, &self.settings, &id)?;
        let settings = Settings {
            active_profile: Some(id),
            ..self.settings.clone()
        };
        let mut transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
        transaction.stage(
            &self.store.root.join("settings.json"),
            &serde_json::to_vec_pretty(&settings)?,
        )?;
        let active = settings.active_profile.as_deref();
        if active.is_some_and(|id| settings.profile_extensions.contains_key(id)) {
            self.commit_profile_extension(transaction, &payload, active, None)
                .await?;
        } else {
            self.commit_profile(transaction, &payload, active).await?;
        }
        self.settings = settings;
        self.clear_replaced_rule_set_deferral();
        Ok(())
    }

    async fn resume(&mut self, state: &RestartState) -> Result<()> {
        self.resume_core(state).await?;
        if state.application_capture {
            self.restore_application_capture().await?;
        }
        Ok(())
    }

    async fn resume_core(&mut self, state: &RestartState) -> Result<()> {
        self.start().await?;
        self.resume_core_settings(state).await?;
        if !state.proxy.is_off() {
            self.proxy_selection(state.proxy).await?;
        }
        if state.proxy.tun {
            #[cfg(target_os = "linux")]
            if self.settings.claude_protection.is_some() {
                self.check_protection_tun_routes().await?;
            }
            #[cfg(target_os = "macos")]
            self.mac_protection_dns(self.settings.claude_protection.is_some())
                .await?;
            self.start_protection_guard();
        }
        Ok(())
    }

    async fn resume_core_settings(&self, state: &RestartState) -> Result<()> {
        self.mode(&state.mode).await?;
        for (group, node) in &state.selectors {
            self.api.select(group, node).await?;
        }
        Ok(())
    }

    fn require_unprotected_profile(&self, id: &str) -> Result<()> {
        let _ = id;
        self.settings.require_mutable()
    }
    fn start_protection_guard(&mut self) {
        if let Some(protection) = &self.settings.claude_protection
            && self.running()
            && self.protection_guard.is_none()
        {
            let root = self.store.root.clone();
            self.protection_guard = Some(crate::claude_check::guard::Guard::start_localized(
                self.api.clone(),
                protection.node.clone(),
                move || {
                    peko_client_core::config::LanguagePreference::read(&root)
                        .unwrap_or_default()
                        .resolve_desktop()
                },
                |title, message| async move { platform::notification::show(&title, &message).await },
            ));
        }
    }

    async fn prepare_protection_tun(&mut self, interactive: bool) -> Result<()> {
        #[cfg(windows)]
        self.prepare_windows_tun(interactive).await?;
        #[cfg(target_os = "linux")]
        self.prepare_linux_tun(interactive).await?;
        #[cfg(target_os = "macos")]
        self.prepare_mac_tun(interactive).await?;
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        let _ = interactive;
        Ok(())
    }

    /// The GUI, restart and disposable native tests all use this operation.
    /// A successful Windows UAC handoff returns true so the old GUI can exit.
    pub async fn claude_protection(&mut self, enabled: bool) -> Result<()> {
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::Protect { enabled })
                .await?;
            return Ok(());
        }
        use crate::claude_check::protection::{Previous, Protection};
        self.reap_application_capture();
        self.retire_capture(None).await?;
        if enabled == self.settings.claude_protection.is_some() {
            return Ok(());
        }
        let _transition = self.store.protection_transition_lock()?;
        if !enabled {
            self.apply_claude_protection(None, None).await?;
            return Ok(());
        }
        let previous = self
            .restart_state()
            .await?
            .context("请先启动内核并选择代理节点")?;
        let mode = if previous.mode == "direct" {
            "rule"
        } else {
            &previous.mode
        };
        let root = self.default_route()?;
        let mut node = crate::active_route::start(mode, &root).to_owned();
        let mut visited = std::collections::BTreeSet::new();
        let mut provider = None;
        let mut route_groups = std::collections::BTreeMap::new();
        loop {
            ensure!(
                mode != "global" || node != "DIRECT",
                "当前全局出口为 DIRECT，请先选择代理节点再开启 Claude 保护"
            );
            if crate::active_route::terminal(&node)
                || visited.len() >= crate::active_route::MAX_DEPTH
                || !visited.insert(node.clone())
            {
                bail!("请先选择具体代理节点；Claude 保护不能使用直连或未确定节点的代理组");
            }
            match self.api.proxy_nodes(&node).await {
                Ok(proxy) if !proxy.now.is_empty() => {
                    if matches!(
                        proxy.kind.as_str(),
                        "URLTest" | "Auto" | "Fallback" | "LoadBalance"
                    ) {
                        route_groups.insert(node.clone(), proxy.now.to_string());
                    }
                    node = proxy.now.to_string();
                }
                Ok(proxy) => {
                    ensure!(
                        proxy.all.is_empty()
                            && !matches!(
                                proxy.kind.as_str(),
                                "" | "Direct"
                                    | "Reject"
                                    | "Pass"
                                    | "Compatible"
                                    | "Selector"
                                    | "URLTest"
                                    | "Auto"
                                    | "Fallback"
                                    | "LoadBalance"
                            ),
                        "请选择具体代理节点"
                    );
                    break;
                }
                Err(_) => {
                    let (source, kind) = self
                        .api
                        .provider_leaf(&node)
                        .await?
                        .context("无法确定当前代理节点，请先选择节点")?;
                    ensure!(
                        !matches!(
                            kind.as_str(),
                            "Direct"
                                | "Reject"
                                | "Pass"
                                | "Selector"
                                | "URLTest"
                                | "Auto"
                                | "Fallback"
                                | "LoadBalance"
                        ),
                        "请选择具体代理节点"
                    );
                    provider = Some(source);
                    break;
                }
            }
        }
        let mut protection = Protection::new(
            self.settings
                .active_profile
                .clone()
                .context("请先选择订阅")?,
            node,
            Previous {
                mode: previous.mode.clone(),
                proxy_mode: previous.proxy.legacy_mode(),
                selectors: previous.selectors.clone(),
            },
        );
        protection.set_previous_proxy_selection(previous.proxy);
        protection.provider = provider;
        protection.capture_automatic_groups(&self.api.get("proxies").await?);
        protection.locked_groups.extend(route_groups);
        #[cfg(target_os = "macos")]
        {
            protection.system_dns = platform::macos::dns::system_servers()?;
            let tailscale = platform::macos::dns::split_servers()?;
            protection.split_dns = tailscale.split_dns;
            protection.tailscale_dns_interface = tailscale.interface;
            protection.mac_dns_port = Some(platform::macos::dns::available_port()?);
        }
        #[cfg(windows)]
        {
            // Keep Windows Tailscale aliases (which may contain spaces/hyphens)
            // out of Protection::split_dns so protection::valid_dns_interface
            // stays strict; apply_tailscale_coexistence_with_options handles
            // them safely and skips protected_dns_split domains when protected.
            self.refresh_windows_tailscale().await;
            let snapshot = self.windows_tailscale_snapshot_and_cap().0;
            check_windows_protection_tailscale_conflict(snapshot.as_ref())?;
        }
        protection.validate()?;
        self.apply_claude_protection(Some(Arc::new(protection)), None)
            .await?;
        Ok(())
    }

    async fn apply_claude_protection(
        &mut self,
        protection: Option<Arc<crate::claude_check::protection::Protection>>,
        recovery: Option<RestartState>,
    ) -> Result<()> {
        self.geo_updates.cancel();
        self.app_updates.cancel();
        self.subscription_updates.cancel();
        self.pac_state.cancel();
        self.backup_transfers.send_replace(());
        let old = self.settings.clone();
        let diagnostic_process = self.network_core();
        let previous = recovery.or(self.restart_state().await?);
        let candidate = Settings {
            claude_protection: protection.clone(),
            ..old.clone()
        };
        candidate.validate()?;
        let id = candidate
            .active_profile
            .as_deref()
            .context("请先选择订阅")?;
        let raw = read_profile(&self.store.profile_path(id)?)?;
        let catalog = crate::config::rule_sets::Catalog::load(&self.store.root)?;
        ensure!(
            !self.private_missing(&catalog, id),
            "规则集已保存，请先重启内核"
        );
        let managed = !catalog.view(id).bindings.is_empty();
        let desired = if let Some(protection) = &protection {
            let mut selectors = previous
                .as_ref()
                .map_or_else(Vec::new, |s| s.selectors.clone());
            if protection.run_mode() == "global" {
                selectors.retain(|(group, _)| group != "GLOBAL");
                selectors.push(("GLOBAL".into(), protection.node.clone()));
            }
            RestartState {
                mode: protection.run_mode().into(),
                proxy: ProxySelection::from_legacy(ProxyMode::Tun),
                selectors,
                application_capture: false,
            }
        } else {
            let saved = old
                .claude_protection
                .as_ref()
                .context("Claude 保护恢复记录缺失")?;
            RestartState {
                mode: saved.previous.mode.clone(),
                proxy: saved.previous_proxy_selection(),
                selectors: saved.previous.selectors.clone(),
                application_capture: self.capture.selected(old.proxy_mode),
            }
        };
        let mut capture_unavailable = false;
        let mut restored_capture = if self.running() && desired.application_capture {
            ensure!(
                desired.proxy.is_off(),
                "Application capture requires an exclusive network entry"
            );
            match self.prepare_saved_capture(&candidate).await {
                Ok(capture) => Some(capture),
                Err(_) => {
                    capture_unavailable = true;
                    None
                }
            }
        } else {
            None
        };
        let ingress = self.desktop_rule_ingress();
        #[cfg(windows)]
        let ingress = restored_capture
            .as_ref()
            .and_then(application_capture::Owned::windows_generation)
            .map_or(ingress, RuleIngress::Capture);
        let payload = self.profile_payload_for_ingress(&raw, &candidate, id, ingress)?;
        drop(raw);
        let tun = self.running() && desired.proxy.tun;
        let next_yaml = live_yaml(payload.selected(&desired.mode, tun), &desired.mode, tun)?;
        let next = rule_sets::parse_payload(&next_yaml, managed)?;
        self.validate(&next_yaml).await?;
        // Authorization is requested before the durable transaction is opened.
        // Cancellation therefore cannot leave an enabled preference behind.
        if protection.is_some() {
            self.prepare_protection_tun(true).await?;
        }
        #[cfg(windows)]
        if protection.is_none() && self.running() && desired.proxy.tun {
            self.prepare_windows_tun(true).await?;
        }
        #[cfg(target_os = "macos")]
        if protection.is_none() && self.running() {
            // This is an explicit user action, even in a login-started GUI.
            // A saved protection can outlive the old network helper after an
            // upgrade; repair it before restoring the user's original mode.
            if desired.proxy.tun {
                self.prepare_mac_tun(true).await?;
            }
            if desired.proxy.system_proxy {
                self.prepare_mac_system(true).await?;
            } else if desired.proxy.pac {
                self.prepare_pac(self.settings.mixed_port, false).await?;
            }
        }
        let path = self.store.runtime().join("config.yaml");
        let mut original = rule_sets::parse_payload(&read_runtime_config(&path)?, managed)?;
        if let Some(previous) = &previous {
            original["mode"] = previous.mode.clone().into();
            original["tun"]["enable"] = previous.proxy.tun.into();
        }
        // Meow's inbound listeners capture their sniffer at startup. Reload
        // rejects a changed sniffer and cannot apply it to those listeners.
        let restart = original.get("sniffer") != next.get("sniffer") && {
            #[cfg(test)]
            {
                !(self.test_desktop.is_some() && self.child.is_none())
            }
            #[cfg(not(test))]
            {
                true
            }
        };
        drop(next);
        let original = rule_sets::emit_payload(&original, managed)?;
        let mut transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
        transaction.stage(
            &self.store.root.join("settings.json"),
            &serde_json::to_vec_pretty(&candidate)?,
        )?;
        transaction.stage(&path, next_yaml.as_bytes())?;
        // An interrupted enable recovers the old preferences; an interrupted
        // disable recovers the protection and its *original* restoration record.
        transaction.prepare()?;
        let restore_diagnostics = if protection.is_some() && self.running() {
            match self.suspend_request_diagnostics().await {
                Ok(restore) => restore,
                Err(error) => {
                    return match transaction.rollback() {
                        Ok(()) => Err(error),
                        Err(rollback) => {
                            Err(error.context(format!("Claude 保护配置恢复失败：{rollback:#}")))
                        }
                    };
                }
            }
        } else {
            false
        };
        self.protection_guard = None;
        self.advance_request_diagnostics_generation();
        let previous_receipt = self.runtime_receipt();
        let mut previous_capture = self.capture.active.take();
        let capture_retired = previous_capture.is_some();
        if capture_retired {
            // Protection retires this lease even if runtime rollback fails
            // before it can prepare a replacement capture.
            self.capture.invalidate();
        }
        let changed = async {
            if let Some(previous_capture) = &mut previous_capture {
                previous_capture.deactivate().await?;
            }
            if self.running() {
                self.apply_protection_runtime(&next_yaml, &desired, &candidate, restart, managed)
                    .await?;
                if protection.is_some() {
                    // /version and tun.enable do not prove network availability.
                    // Use the core's actual upstream DNS path (not fake-IP or the
                    // host resolver) before committing a full-route takeover.
                    self.api.finish_protection_enable().await?;
                } else if let Some(saved) = &old.claude_protection {
                    self.api
                        .restore_automatic_groups(&saved.locked_groups, &saved.fixed_groups)
                        .await?;
                    if let Some(capture) = &mut restored_capture {
                        let old_settings = std::mem::replace(&mut self.settings, candidate.clone());
                        let result = self.activate_application_capture(capture).await;
                        self.settings = old_settings;
                        result?;
                    }
                }
            } else {
                #[cfg(target_os = "macos")]
                self.mac_protection_dns(false).await?;
                self.clear_system_proxy()?;
            }
            transaction.commit_with_logs(&self.logs)?;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = changed {
            let retired = self.retire_capture(restored_capture).await;
            let disk = transaction.rollback();
            let runtime = async {
                retired?;
                if let Some(capture) = &mut previous_capture
                    && let Err(error) = capture.deactivate().await
                {
                    self.capture.retiring = previous_capture.take();
                    return Err(error);
                }
                if let Some(previous) = &previous {
                    self.apply_protection_runtime(&original, previous, &old, restart, managed)
                        .await?;
                    if old.claude_protection.is_none()
                        && let Some(saved) = &protection
                    {
                        self.api
                            .restore_automatic_groups(&saved.locked_groups, &saved.fixed_groups)
                            .await?;
                    }
                }
                if restore_diagnostics
                    && diagnostic_process.is_some()
                    && self.network_core() == diagnostic_process
                {
                    self.set_request_diagnostics(true).await?;
                }
                if let Some(capture) = previous_capture {
                    self.restore_previous_application_capture(capture).await?;
                }
                Ok::<_, anyhow::Error>(())
            }
            .await;
            if runtime.is_err() || disk.is_err() {
                self.set_runtime_receipt(None);
            } else if self.managed_capture_generation().is_none() {
                self.set_runtime_receipt(previous_receipt);
            }
            self.start_protection_guard();
            return Err(error.context(format!(
                "Claude 保护切换失败；运行状态恢复：{}；配置恢复：{}",
                runtime.err().map_or("成功".into(), |e| e.to_string()),
                disk.err().map_or("成功".into(), |e| e.to_string())
            )));
        }
        self.set_runtime_receipt(
            self.running()
                .then(|| RuntimeReceipt::new(&next_yaml, payload.receipt(&desired.mode, tun))),
        );
        self.settings = candidate;
        self.reset_request_diagnostics();
        if !capture_retired && self.capture.selected(old.proxy_mode) {
            self.capture.invalidate();
        }
        self.capture.active = restored_capture;
        if capture_unavailable {
            self.record_failure(
                "Application capture stopped because its saved scope could not be prepared",
            );
        }
        self.start_protection_guard();
        self.node_root.lock().expect("header route lock").take();
        append(
            &self.logs,
            if protection.is_some() {
                "[客户端] Claude 保护已启用：TUN、模式与节点锁定、代理 DoH；原设置恢复记录已保存"
            } else {
                "[客户端] Claude 保护已关闭，原代理模式、DNS 与规则已恢复"
            },
        );
        Ok(())
    }

    async fn apply_protection_runtime(
        &mut self,
        payload: &str,
        state: &RestartState,
        settings: &Settings,
        restart: bool,
        managed: bool,
    ) -> Result<()> {
        #[cfg(target_os = "macos")]
        self.mac_protection_dns(false).await?;
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        let protected = settings.claude_protection.is_some();
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let _ = settings;
        if restart {
            let mut bootstrap = rule_sets::parse_payload(payload, managed)?;
            bootstrap["tun"]["enable"] = false.into();
            let bootstrap = rule_sets::emit_payload(&bootstrap, managed)?;
            // A replacement may have exited after reporting ready. The
            // ordinary stop path can reap it without a controller reply.
            self.stop().await?;
            let path = self.store.runtime().join("config.yaml");
            let mut trace = startup::Trace::new(settings, true);
            trace.stage("write_config");
            let started = async {
                // The caller prepared a journal for this file. The existing
                // path keeps helper permissions and the core's data root.
                atomic_write(&path, bootstrap.as_bytes())?;
                let direct_port =
                    needs_direct_listener(settings).then_some(settings.direct_download_port);
                self.launch_core(path, direct_port, &mut trace).await
            }
            .await;
            self.finish_startup(trace, &started).await;
            started?;
            for (group, node) in &state.selectors {
                self.api.select(group, node).await?;
            }
            self.api.patch(json!({"mode": state.mode})).await?;
            self.healthy().await?;
            crate::proxy::select_selection(&ProtectionBackend(self), state.proxy).await?;
        } else {
            // The outer transaction owns rollback to the explicit previous YAML.
            // The ordinary proxy transition could rearm TUN from self.settings.
            if crate::proxy::Backend::tun_enabled(self).await? {
                self.set_tun_state(false).await?;
            }
            crate::proxy::Backend::set_system_mode(self, ProxyMode::Off).await?;
            diagnostics::core_event(
                "reload_requested",
                "protection",
                json!({"protected": protected}),
            );
            self.api.reload(payload).await?;
            self.healthy().await?;
            diagnostics::core_event(
                "reload_succeeded",
                "protection",
                json!({"protected": protected}),
            );
            // A successful PUT can keep the previous TUN state. Check this payload's
            // intended mode before applying selectors or persisting protection.
            self.check_application_ingress(&state.mode, state.proxy.tun)
                .await?;
            for (group, node) in &state.selectors {
                self.api.select(group, node).await?;
            }
            self.mode(&state.mode).await?;
            if state.proxy.tun {
                self.apply_tun_state(true, false).await?;
            }
            if state.proxy.system_proxy {
                crate::proxy::Backend::set_system_mode(self, ProxyMode::System).await?;
            } else if state.proxy.pac {
                crate::proxy::Backend::set_system_mode(self, ProxyMode::Pac).await?;
            }
        }
        #[cfg(target_os = "linux")]
        if protected && state.proxy.tun {
            self.check_protection_tun_routes().await?;
        }
        #[cfg(target_os = "macos")]
        {
            let port = if protected && state.proxy.tun {
                let config: yaml_serde::Value = yaml_serde::from_str(payload)?;
                let address: std::net::SocketAddr = config["dns"]["listen"]
                    .as_str()
                    .context("保护 DNS 本机监听地址缺失")?
                    .parse()?;
                ensure!(
                    address.ip() == std::net::Ipv4Addr::LOCALHOST && address.port() >= 1024,
                    "保护 DNS 本机监听地址无效"
                );
                Some(address.port())
            } else {
                None
            };
            tokio::task::spawn_blocking(move || platform::macos::service::protection_dns_at(port))
                .await??;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    async fn check_protection_tun_routes(&self) -> Result<()> {
        let config: Value = self.api.get("configs").await?;
        self.check_tun_routes(&config, true).await
    }

    #[cfg(target_os = "linux")]
    async fn check_tun_routes(&self, config: &Value, require_ipv6: bool) -> Result<()> {
        for attempt in 0..6 {
            let routes = crate::platform::host_network::observe().await;
            let Some(issue) =
                crate::platform::host_network::coverage_issue(&routes, config, require_ipv6)
            else {
                return Ok(());
            };
            if attempt == 5 {
                bail!("{issue}");
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        Ok(())
    }

    pub async fn delete_profile(&mut self, id: &str) -> Result<()> {
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::DeleteProfile { id: id.into() })
                .await?;
            return Ok(());
        }
        self.require_unprotected_profile(id)?;
        let profile = self
            .profiles
            .iter()
            .find(|p| p.id == id)
            .context("订阅不存在")?;
        if profile.is_default() {
            bail!("默认直连配置不能删除");
        }
        self.ensure_profile_unreferenced_by_lb(id)?;
        let active = self.settings.active_profile.as_deref() == Some(id);
        let profiles: Vec<_> = self
            .profiles
            .iter()
            .filter(|p| p.id != id)
            .cloned()
            .collect();
        let mut settings = self.settings.clone();
        settings.rule_profiles.remove(id);
        settings.application_rules.remove(id);
        settings.profile_extensions.remove(id);
        settings.desktop_application_rules.remove(id);
        settings.desktop_application_default_outbound.remove(id);
        settings.load_balance_groups.remove(id);
        let payload = if active {
            let default = self
                .profiles
                .iter()
                .find(|p| p.is_default())
                .context("默认配置缺失")?;
            let raw = read_profile(&self.store.profile_path(&default.id)?)?;
            settings.active_profile = Some(default.id.clone());
            Some(self.profile_payload(&raw, &settings, &default.id)?)
        } else {
            None
        };
        let mut transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
        let mut catalog = crate::config::rule_sets::Catalog::load(&self.store.root)?;
        if catalog.bindings.remove(id).is_some() {
            catalog.advance()?;
            transaction.stage(
                &self.store.root.join("rule-sets.json"),
                &serde_json::to_vec(&catalog)?,
            )?;
        }
        transaction.stage_remove(&self.store.profile_path(id)?)?;
        transaction.stage(
            &self.store.root.join("profiles.json"),
            &encode_profiles(&profiles)?,
        )?;
        transaction.stage(
            &self.store.root.join("settings.json"),
            &serde_json::to_vec_pretty(&settings)?,
        )?;
        if let Some(payload) = payload {
            self.commit_profile(transaction, &payload, settings.active_profile.as_deref())
                .await?;
        } else {
            transaction.prepare()?;
            if let Err(error) = transaction.commit_with_logs(&self.logs) {
                transaction
                    .rollback()
                    .context("订阅删除失败，恢复旧文件失败")?;
                return Err(error.context("订阅删除失败，已恢复旧文件"));
            }
        }
        self.settings = settings;
        self.clear_replaced_rule_set_deferral();
        self.profiles = profiles;
        let _ = self.store.remove_profile_plugin_binding(id);
        Ok(())
    }

    pub async fn install_geo(&mut self, staged: &std::path::Path) -> Result<()> {
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::GeoInstall {
                path: staged.to_owned(),
            })
            .await?;
            return Ok(());
        }
        let _job = self.geo_updates.begin("Geo 数据正在更新，请稍候")?;
        self.install_geo_staged(staged).await
    }

    async fn install_geo_staged(&mut self, staged: &std::path::Path) -> Result<()> {
        self.install_geo_staged_for(staged, None).await
    }

    pub(super) async fn install_geo_staged_for(
        &mut self,
        staged: &std::path::Path,
        expected_source: Option<assets::GeoSource>,
    ) -> Result<()> {
        self.settings.require_mutable()?;
        let runtime = self.store.runtime();
        let staged_manifest = assets::verify_geo(staged).context("新下载的 Geo 数据无效")?;
        if let Some(expected) = expected_source {
            ensure!(
                staged_manifest.source == expected,
                "新下载的 Geo 数据源与目标不一致"
            );
        }
        let target_source = staged_manifest.source;
        let geo_settings = Settings {
            geo_source: target_source,
            fake_ip_filter_preset: crate::config::FakeIpFilterPreset::None,
            rule_overrides: RuleOverrides::default(),
            claude_protection: None,
            ..self.settings.clone()
        };
        let probe_rules = match target_source {
            assets::GeoSource::MetaCubeX => {
                "  - GEOSITE,cn,DIRECT\n  - GEOIP,CN,DIRECT\n  - IP-ASN,13335,DIRECT\n  - MATCH,DIRECT\n"
            }
            assets::GeoSource::DustinWinLite => {
                "  - GEOSITE,cn,DIRECT\n  - GEOSITE,ads,DIRECT\n  - GEOSITE,private,DIRECT\n  - GEOIP,CN,DIRECT\n  - GEOIP,private,DIRECT\n  - IP-ASN,13335,DIRECT\n  - MATCH,DIRECT\n"
            }
            assets::GeoSource::DustinWinAll => {
                "  - GEOSITE,cn,DIRECT\n  - GEOSITE,ads,DIRECT\n  - GEOSITE,ai,DIRECT\n  - GEOSITE,private,DIRECT\n  - GEOIP,CN,DIRECT\n  - GEOIP,private,DIRECT\n  - IP-ASN,13335,DIRECT\n  - MATCH,DIRECT\n"
            }
        };
        // Ask the actual core to read DAT, MMDB and ASN data before replacing anything.
        for mode in [true, false] {
            let raw = format!("proxies: []\ngeodata-mode: {mode}\nrules:\n{probe_rules}");
            let payload = runtime_config(&raw, &geo_settings)?;
            self.validate_in(&payload, staged).await?;
        }
        let state = self.restart_state().await?;
        let old_settings = self.settings.clone();
        let source_changed = old_settings.geo_source != target_source;
        // MMDB uses mmap and Windows may deny replacing open database files.
        // Stop only after all downloads and validation, then restart with live state.
        if state.is_some() {
            self.stop_process().await?;
        }
        let result = async {
            assets::begin_install(staged, &runtime)?;
            if source_changed {
                let mut updated = old_settings.clone();
                updated.geo_source = target_source;
                self.store.save_settings(&updated)?;
                self.settings = updated;
            }
            if let Some(state) = &state {
                self.resume(state).await?;
            }
            let manifest = assets::record_install(&runtime)?;
            for warning in assets::commit_with_warnings(&runtime)? {
                append(&self.logs, format!("[客户端] {warning}"));
            }
            Ok::<_, anyhow::Error>(manifest)
        }
        .await;
        let manifest = match result {
            Ok(manifest) => manifest,
            Err(error) => {
                use peko_client_core::geodata::Restore;
                if self.running() {
                    self.stop_process().await.context(Restore::StopFailed)?;
                }
                for warning in
                    assets::recover_with_warnings(&runtime).context(Restore::FilesFailed)?
                {
                    append(&self.logs, format!("[客户端] {warning}"));
                }
                if source_changed {
                    let _ = self.store.save_settings(&old_settings);
                    self.settings = old_settings;
                }
                if let Some(state) = &state
                    && let Err(restart) = self.resume(state).await
                {
                    if !self.capture_cleanup_pending() {
                        self.clear_system_proxy().context(Restore::RestartFailed)?;
                    }
                    return Err(restart.context(Restore::RestartFailed));
                }
                return Err(error.context(Restore::Restored));
            }
        };
        self.geo_manifest = manifest;
        self.invalidate_views();
        append(&self.logs, "[客户端] 全部 Geo 数据更新完成并通过校验");
        Ok(())
    }

    // Only explicit selections persist preferences. Cleanup and temporary restarts
    // use the lower-level mode/proxy_mode operations without clearing them.
    fn stage_mode_settings(
        &self,
        settings: &Settings,
    ) -> Result<crate::profile_transaction::Transaction> {
        self.stage_network_settings(settings, None)
    }

    pub async fn select_node(&self, group: &str, node: &str) -> Result<()> {
        if let Some(remote) = &self.remote {
            return remote
                .request(ControlCommand::Select {
                    group: group.into(),
                    node: node.into(),
                })
                .await;
        }
        ensure!(
            self.settings.claude_protection.is_none(),
            "Claude 保护已锁定当前节点，请先关闭保护再切换节点"
        );
        self.advance_request_diagnostics_generation();
        self.clear_header_path();
        self.api.select(group, node).await
    }

    pub async fn select_mode(&mut self, mode: &str) -> Result<()> {
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::Mode { mode: mode.into() })
                .await?;
            return Ok(());
        }
        if self.settings.claude_protection.is_some() {
            bail!("Claude 保护已锁定当前运行模式，请先关闭保护再切换模式");
        }
        let current: ConfigStatus = self.api.get("configs").await?;
        let settings = Settings {
            run_mode: mode.into(),
            ..self.settings.clone()
        };
        let mut transaction = self.stage_mode_settings(&settings)?;
        let result = async {
            self.mode(mode).await?;
            transaction.commit_with_logs(&self.logs)?;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            let runtime = self.mode(&current.mode).await;
            let disk = transaction.rollback();
            return Err(error.context(format!(
                "运行模式保存失败；运行状态恢复：{}；文件恢复：{}",
                runtime.err().map_or("成功".into(), |e| e.to_string()),
                disk.err().map_or("成功".into(), |e| e.to_string())
            )));
        }
        self.settings = settings;
        Ok(())
    }

    pub async fn select_proxy_mode(&mut self, mode: ProxyMode) -> Result<()> {
        self.select_proxy_selection(ProxySelection::from_legacy(mode))
            .await
    }

    pub async fn select_proxy_selection(&mut self, selection: ProxySelection) -> Result<()> {
        let selection = selection.normalized();
        if selection.uses_system_proxy() {
            platform::ensure_system_proxy_supported()?;
        }
        if self.remote.is_some() {
            let command = if selection.is_combined() {
                ControlCommand::ProxySelection { selection }
            } else {
                ControlCommand::Proxy {
                    mode: selection.legacy_mode(),
                }
            };
            self.remote_mutate(command).await?;
            return Ok(());
        }
        if self.settings.claude_protection.is_some() {
            bail!("Claude 保护正在接管 TUN，请先在 A÷检测中关闭保护");
        }
        self.reap_application_capture();
        self.retire_capture(None).await?;
        #[cfg(target_os = "macos")]
        if selection.system_proxy {
            self.prepare_mac_system(true).await?;
        }
        #[cfg(windows)]
        if selection.tun {
            self.prepare_windows_tun(true).await?;
        }
        #[cfg(target_os = "linux")]
        if selection.tun {
            self.prepare_linux_tun(true).await?;
        }
        #[cfg(target_os = "macos")]
        if selection.tun {
            self.prepare_mac_tun(true).await?;
        }
        let previous = if selection.is_off() && !self.running() {
            ProxySelection::from_legacy(self.owned_system_proxy()?)
        } else if self.running() {
            crate::proxy::current_selection(self).await?
        } else {
            ProxySelection::off()
        };
        let mut settings = self.settings.clone();
        settings.set_proxy_selection(selection);
        let preference = self.capture.deselect();
        let mut transaction = self.stage_network_settings(&settings, preference.as_ref())?;
        let mut previous_capture = self.capture.active.take();
        let result = async {
            if let Some(previous) = &mut previous_capture {
                previous.deactivate().await?;
            }
            self.proxy_selection_with_intent(selection, ProxyModeIntent::User)
                .await?;
            transaction.commit_with_logs(&self.logs)?;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            let runtime = self
                .restore_capture_or_proxy_selection(previous_capture, previous)
                .await;
            let disk = transaction.rollback();
            return Err(error.context(format!(
                "代理模式保存失败；运行状态恢复：{}；文件恢复：{}",
                runtime.err().map_or("成功".into(), |e| e.to_string()),
                disk.err().map_or("成功".into(), |e| e.to_string())
            )));
        }
        if let Some(preference) = preference {
            self.capture.accept(preference);
        } else if self.settings.proxy_selection() != selection {
            self.capture.invalidate();
        }
        self.settings = settings;
        Ok(())
    }

    pub async fn current_proxy_selection(&self) -> Result<ProxySelection> {
        if let Some(remote) = &self.remote {
            let poll: crate::control::Poll = remote
                .request(ControlCommand::Snapshot {
                    scope: Scope::Other,
                    header: false,
                })
                .await?;
            return Ok(if poll.snapshot.running {
                poll.snapshot.proxy_selection()
            } else {
                poll.meta.settings.proxy_selection()
            });
        }
        if !self.running() {
            return Ok(self.settings.proxy_selection());
        }
        crate::proxy::current_selection(self).await
    }

    pub async fn restore_proxy_mode(&mut self) -> Result<()> {
        self.restore_proxy_mode_with_authorization(startup_interactive())
            .await
    }

    async fn restore_proxy_mode_with_authorization(&mut self, interactive: bool) -> Result<()> {
        use startup::NetworkStage;

        if self.is_remote() {
            return Ok(());
        }
        self.retire_capture(None).await?;
        if let Some(protection) = self.settings.claude_protection.clone() {
            self.prepare_protection_tun(interactive)
                .await
                .context(NetworkStage("prepare_protection_tun", "准备保护 TUN 失败"))?;
            self.mode(protection.run_mode())
                .await
                .context(NetworkStage(
                    "restore_protection_mode",
                    "恢复保护分流模式失败",
                ))?;
            self.proxy_mode(ProxyMode::Tun)
                .await
                .context(NetworkStage("restore_protection_tun", "恢复保护 TUN 失败"))?;
            #[cfg(target_os = "linux")]
            self.check_protection_tun_routes()
                .await
                .context(NetworkStage("verify_protection_routes", "验证保护路由失败"))?;
            #[cfg(target_os = "macos")]
            self.mac_protection_dns(true)
                .await
                .context(NetworkStage("restore_protection_dns", "恢复保护 DNS 失败"))?;
            self.start_protection_guard();
            append(
                &self.logs,
                format!(
                    "[客户端] 已恢复 Claude 保护；原状态恢复记录保留，使用节点 {}",
                    protection.node
                ),
            );
            return Ok(());
        }
        let selection = self.settings.proxy_selection();
        #[cfg(target_os = "macos")]
        if selection.system_proxy {
            self.prepare_mac_system(interactive)
                .await
                .context(NetworkStage("prepare_system_proxy", "准备系统代理失败"))?;
        }
        #[cfg(windows)]
        if selection.tun {
            self.prepare_windows_tun(interactive)
                .await
                .context(NetworkStage("prepare_tun", "准备 TUN 失败"))?;
        }
        #[cfg(target_os = "linux")]
        if selection.tun {
            self.prepare_linux_tun(interactive)
                .await
                .context(NetworkStage("prepare_tun", "准备 TUN 失败"))?;
        }
        #[cfg(target_os = "macos")]
        if selection.tun {
            self.prepare_mac_tun(interactive)
                .await
                .context(NetworkStage("prepare_tun", "准备 TUN 失败"))?;
        }
        self.proxy_selection_with_intent(selection, ProxyModeIntent::Startup)
            .await
            .context(NetworkStage("apply_proxy_mode", "应用代理模式失败"))?;
        if let Err(error) = self.restore_application_capture().await {
            self.record_failure(&format!("Application capture could not resume: {error:#}"));
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    async fn prepare_mac_system(&self, interactive: bool) -> Result<()> {
        let journal = self.journal();
        tokio::task::spawn_blocking(move || {
            platform::macos::service::ensure_available(interactive)?;
            platform::adopt_owned_proxy(&journal)
        })
        .await??;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    async fn open_mac_tun(
        interactive: bool,
        mut trace: Option<&mut startup::Trace>,
    ) -> Result<platform::macos::tun::Session> {
        if let Some(trace) = trace.as_mut() {
            trace.stage("prepare_network_helper");
        }
        tokio::task::spawn_blocking(move || {
            platform::macos::service::ensure_available(interactive)
        })
        .await??;
        if let Some(trace) = trace {
            trace.stage("prepare_tun_session");
        }
        tokio::task::spawn_blocking(platform::macos::tun::Session::authorize).await?
    }

    #[cfg(target_os = "macos")]
    async fn prepare_mac_tun(&mut self, interactive: bool) -> Result<()> {
        if self
            .mac_tun
            .as_ref()
            .is_some_and(|session| session.is_available())
        {
            return Ok(());
        }
        self.mac_tun = None;
        let session = Self::open_mac_tun(interactive, None).await?;
        let previous = self.restart_state().await?.context("请先启动内核")?;
        self.stop().await?;
        self.mac_tun = Some(session);
        if let Err(error) = self.resume(&previous).await {
            self.stop_process().await?;
            self.mac_tun = None;
            self.resume(&previous)
                .await
                .context("TUN 授权失败后恢复原内核失败")?;
            return Err(error.context("TUN 授权后内核重启失败，已恢复原模式"));
        }
        Ok(())
    }

    #[cfg(windows)]
    async fn ensure_windows_service(&self, interactive: bool) -> Result<()> {
        let helper = self
            .resources
            .parent()
            .context("无法定位 Windows 网络助手")?
            .join("peko-tun-launcher.exe");
        tokio::task::spawn_blocking(move || {
            platform::windows_service::ensure_available(&helper, interactive)
        })
        .await??;
        Ok(())
    }

    #[cfg(windows)]
    async fn prepare_windows_tun(&mut self, interactive: bool) -> Result<()> {
        if self.windows_tun {
            return Ok(());
        }
        // Complete installation/repair before interrupting the current route.
        self.ensure_windows_service(interactive).await?;
        let previous = self.restart_state().await?.context("请先启动内核")?;
        self.stop().await?;
        self.windows_tun = true;
        if let Err(error) = self.resume(&previous).await {
            self.stop_process().await?;
            self.windows_tun = false;
            self.resume(&previous)
                .await
                .context("服务启动失败后恢复原内核失败")?;
            return Err(error.context("Windows 网络助手启动失败，已恢复原代理模式"));
        }
        append(
            &self.logs,
            "[客户端] Windows 网络服务已接管内核，桌面界面保持普通用户运行",
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    async fn prepare_linux_tun(&mut self, interactive: bool) -> Result<()> {
        platform::check_tun_environment()?;
        let pid = self
            .child
            .as_ref()
            .and_then(Child::id)
            .context("请先启动内核")?;
        if platform::core_has_tun_permissions(pid)? {
            return Ok(());
        }
        if !interactive {
            bail!("TUN 需要网络权限，请打开客户端并点击 TUN 模式完成授权");
        }
        let previous = self.restart_state().await?.context("请先启动内核")?;
        // Authorize before interrupting the old core. Cancellation leaves routing intact.
        let core = self.core()?;
        tokio::task::spawn_blocking(move || platform::authorize_tun(&core)).await??;
        let result = async {
            self.stop().await?;
            self.resume(&previous).await?;
            let pid = self
                .child
                .as_ref()
                .and_then(Child::id)
                .context("内核重启失败")?;
            if !platform::core_has_tun_permissions(pid)? {
                bail!("内核没有获得 TUN 网络权限，请检查文件系统挂载选项与启动环境");
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            let rollback = async {
                self.stop().await?;
                self.resume(&previous).await
            }
            .await;
            return match rollback {
                Ok(()) => Err(error.context("TUN 授权后重启失败，已恢复原代理模式")),
                Err(rollback) => {
                    Err(error.context(format!("TUN 重启失败，恢复原模式也失败：{rollback:#}")))
                }
            };
        }
        append(
            &self.logs,
            "[客户端] 已授权并重启 Meow，桌面界面保持普通用户运行",
        );
        Ok(())
    }

    pub async fn mode(&self, mode: &str) -> Result<()> {
        if let Some(remote) = &self.remote {
            return remote
                .request(ControlCommand::Mode { mode: mode.into() })
                .await;
        }
        if !matches!(mode, "rule" | "global" | "direct") {
            bail!("模式无效");
        }
        self.healthy().await?;
        self.advance_request_diagnostics_generation();
        if self.desktop_rule_ingress() != RuleIngress::Unavailable && mode == "rule" {
            let current: ConfigStatus = self.api.get("configs").await?;
            if self
                .transition_application_ingress(&current, mode, current.tun.enable)
                .await?
            {
                return Ok(());
            }
        }
        self.api.patch(json!({"mode": mode})).await
    }

    pub async fn system_proxy(&self, enabled: bool) -> Result<()> {
        if let Some(remote) = &self.remote {
            return remote
                .request(ControlCommand::Proxy {
                    mode: if enabled {
                        ProxyMode::System
                    } else {
                        ProxyMode::Off
                    },
                })
                .await;
        }
        if enabled {
            self.proxy_mode(ProxyMode::System).await
        } else {
            ensure!(
                !self.capture_cleanup_pending(),
                "Application capture cleanup remains unconfirmed"
            );
            self.clear_system_proxy()
        }
    }

    pub async fn tun(&self, enabled: bool) -> Result<()> {
        if let Some(remote) = &self.remote {
            return remote
                .request(ControlCommand::Proxy {
                    mode: if enabled {
                        ProxyMode::Tun
                    } else {
                        ProxyMode::Off
                    },
                })
                .await;
        }
        if enabled {
            return self.proxy_mode(ProxyMode::Tun).await;
        }
        self.healthy().await?;
        self.set_tun_state(false).await
    }

    pub async fn proxy_mode(&self, mode: ProxyMode) -> Result<()> {
        self.proxy_selection_with_intent(
            ProxySelection::from_legacy(mode),
            ProxyModeIntent::Internal,
        )
        .await
    }

    pub async fn proxy_selection(&self, selection: ProxySelection) -> Result<()> {
        self.proxy_selection_with_intent(selection, ProxyModeIntent::Internal)
            .await
    }

    async fn proxy_selection_with_intent(
        &self,
        selection: ProxySelection,
        intent: ProxyModeIntent,
    ) -> Result<()> {
        let selection = selection.normalized();
        if let Some(remote) = &self.remote {
            let command = if selection.is_combined() {
                ControlCommand::ProxySelection { selection }
            } else {
                ControlCommand::Proxy {
                    mode: selection.legacy_mode(),
                }
            };
            return remote.request(command).await;
        }
        ensure!(
            !self.capture_cleanup_pending()
                && (selection.is_off() || self.capture.active.is_none()),
            "Application capture is active; use the proxy mode command to change it"
        );
        if selection.is_off() && !self.running() {
            return self.clear_system_proxy();
        }
        self.advance_request_diagnostics_generation();
        self.healthy().await?;
        if selection.pac {
            let prepared = self
                .prepare_pac(self.settings.mixed_port, intent.allows_authorization())
                .await?;
            let transition = PreparedPacTransition {
                engine: self,
                prepared: Mutex::new(Some(prepared)),
            };
            return crate::proxy::select_selection(&transition, selection).await;
        }
        crate::proxy::select_selection(self, selection).await
    }

    pub(crate) fn owned_system_proxy(&self) -> Result<ProxyMode> {
        #[cfg(test)]
        if let Some(fixture) = &self.test_desktop {
            return Ok(fixture.system_proxy.lock().unwrap().mode);
        }
        let journal = self.journal();
        let mode = platform::owned_proxy_mode(&journal)?;
        if mode == ProxyMode::Pac {
            let server = self.pac_server.lock().expect("PAC server lock");
            if !matches!(platform::pac_ownership(&journal)?, platform::PacOwnership::Owned(url) if server.contains(&url))
            {
                return Ok(ProxyMode::Off);
            }
        }
        Ok(mode)
    }

    fn clear_system_proxy(&self) -> Result<()> {
        #[cfg(test)]
        if let Some(fixture) = &self.test_desktop {
            return fixture
                .system_proxy
                .lock()
                .unwrap()
                .set(ProxyMode::Off, &self.store);
        }
        let mut servers = self.pac_server.lock().expect("PAC server lock");
        platform::restore(&self.journal())?;
        *servers = pac::Servers::default();
        Ok(())
    }

    async fn apply_system_proxy(&self, mode: ProxyMode) -> Result<()> {
        #[cfg(test)]
        if let Some(fixture) = &self.test_desktop {
            return fixture.system_proxy.lock().unwrap().set(mode, &self.store);
        }
        match mode {
            ProxyMode::Off => self.clear_system_proxy(),
            ProxyMode::System => {
                self.clear_system_proxy()?;
                platform::enable(&self.journal(), self.settings.mixed_port)
            }
            ProxyMode::Tun => bail!("无效的系统代理模式"),
            ProxyMode::Pac => {
                let prepared = self.prepare_pac(self.settings.mixed_port, false).await?;
                self.install_prepared_pac(prepared)
            }
        }
    }

    async fn prepare_pac(&self, port: u16, interactive: bool) -> Result<PreparedPac> {
        let journal = self.journal();
        let ownership = platform::pac_ownership(&journal)?;
        ensure!(
            ownership != platform::PacOwnership::Partial,
            "当前有用户修改或混合的 PAC 设置，请检查系统代理"
        );
        #[cfg(target_os = "macos")]
        let current = platform::macos::read()?;
        #[cfg(target_os = "macos")]
        let routes = platform::macos_proxy_routes(&current)?;
        let snapshot = self.pac_state.snapshot().clone();
        let script = snapshot.script(port)?;
        let revision = pac_subscription::digest(script.as_bytes());
        let unchanged = matches!(&ownership, platform::PacOwnership::Owned(url)
            if self.pac_server.lock().expect("PAC server lock").matches(url, &revision));
        let check_helper =
            cfg!(target_os = "macos") && (interactive || ownership == platform::PacOwnership::Off);
        let server = if !unchanged || check_helper {
            Some(pac::Server::start_ready(script, &revision, snapshot).await?)
        } else {
            None
        };
        #[cfg(target_os = "macos")]
        let (ownership, routes) = if check_helper && !platform::is_elevated() {
            let journal = journal.clone();
            tokio::task::spawn_blocking(move || {
                let restored_routes = if matches!(ownership, platform::PacOwnership::Owned(_)) {
                    Some(platform::routes_after_proxy_restore(&journal, &current)?)
                } else {
                    None
                };
                let installed = platform::macos::service::ensure_pac_available(interactive)?;
                let after = platform::pac_ownership(&journal)?;
                let after_routes = platform::macos_proxy_routes(&platform::macos::read()?)?;
                if installed
                    && after == platform::PacOwnership::Off
                    && restored_routes.as_ref() == Some(&after_routes)
                {
                    return Ok((after, after_routes));
                }
                ensure!(
                    after == ownership && after_routes == routes,
                    "网络助手准备期间系统代理或网络服务已变化，请重新选择 PAC 模式"
                );
                if let platform::PacOwnership::Owned(url) = &ownership {
                    platform::adopt_exact_pac(&journal, url)?;
                }
                Ok::<_, anyhow::Error>((after, after_routes))
            })
            .await??
        } else {
            (ownership, routes)
        };
        Ok(PreparedPac {
            ownership,
            #[cfg(target_os = "macos")]
            routes,
            revision,
            server,
        })
    }

    fn install_prepared_pac(&self, prepared: PreparedPac) -> Result<()> {
        let journal = self.journal();
        ensure!(
            platform::pac_ownership(&journal)? == prepared.ownership,
            "系统 PAC 已被其他程序修改，请重试"
        );
        #[cfg(target_os = "macos")]
        let current = platform::macos::read()?;
        #[cfg(target_os = "macos")]
        ensure!(
            platform::macos_proxy_routes(&current)? == prepared.routes,
            "系统代理或网络服务已变化，请重新选择 PAC 模式"
        );
        let mut servers = self.pac_server.lock().expect("PAC server lock");
        if let platform::PacOwnership::Owned(url) = &prepared.ownership
            && servers.contains(url)
        {
            if servers.matches(url, &prepared.revision) {
                return Ok(());
            }
            let server = prepared.server.context("候选 PAC 服务未就绪")?;
            servers.select(url)?;
            return servers.replace(
                server,
                |old, new| platform::replace_pac(&journal, old, new),
                || Ok(()),
            );
        }

        let server = prepared.server.context("候选 PAC 服务未就绪")?;
        #[cfg(target_os = "macos")]
        let expected = platform::routes_after_proxy_restore(&journal, &current)?;
        #[cfg(target_os = "macos")]
        let expected_routes = Some(&expected);
        #[cfg(not(target_os = "macos"))]
        let expected_routes = None;
        platform::restore(&journal)?;
        let result = platform::enable_pac(&journal, server.url(), expected_routes);
        if result.is_ok() {
            *servers = pac::Servers::default();
            servers.start(server);
        } else if journal.exists() {
            servers.retain(server);
        }
        result
    }

    async fn set_tun_state(&self, enabled: bool) -> Result<()> {
        self.apply_tun_state(enabled, true).await
    }

    async fn apply_tun_state(&self, enabled: bool, prepare_application_rules: bool) -> Result<()> {
        #[cfg(target_os = "macos")]
        if !enabled {
            self.mac_protection_dns(false).await?;
        }
        #[cfg(target_os = "linux")]
        if enabled {
            platform::check_tun_environment()?;
            let pid = self
                .child
                .as_ref()
                .and_then(Child::id)
                .context("请先启动内核")?;
            if !platform::core_has_tun_permissions(pid)? {
                bail!("Meow 缺少 TUN 网络权限，请点击 TUN 模式完成授权");
            }
        }
        let before: Value = self.api.get("configs").await?;
        let previous = before["tun"]["enable"]
            .as_bool()
            .context("未取得实际 TUN 状态")?;
        #[cfg(windows)]
        let mode_before = before["mode"].as_str().map(str::to_owned);
        #[cfg(windows)]
        if enabled {
            self.refresh_windows_tailscale().await;
            self.log_windows_tailscale_notices(true);
        }
        let reloaded =
            if enabled && !previous && prepare_application_rules && self.desktop_qualified() {
                let current: ConfigStatus = serde_json::from_value(before)?;
                self.transition_application_ingress(&current, &current.mode, enabled)
                    .await?
            } else {
                false
            };
        #[cfg(windows)]
        if enabled && !reloaded {
            let mode = mode_before.as_deref().unwrap_or(&self.settings.run_mode);
            self.sync_windows_tailscale_before_tun(mode, previous)
                .await?;
        }
        if previous != enabled
            && !reloaded
            && let Err(error) = self.api.patch_tun(enabled).await
        {
            // Wait in the same mutation lane even if a read still shows the
            // previous state. A timed-out request may still be applying routes.
            let restore = self.api.patch_tun(previous).await;
            return match restore {
                Ok(()) => Err(error.context("TUN 切换失败，内核已处理原状态恢复")),
                Err(restore) => {
                    Err(error.context(format!("TUN 切换失败，恢复原状态也失败：{restore:#}")))
                }
            };
        }
        let config: Value = self.api.get("configs").await?;
        if config["tun"]["enable"].as_bool() != Some(enabled) {
            bail!("TUN 状态未生效，请查看内核日志和权限");
        }
        #[cfg(target_os = "linux")]
        if enabled {
            if config["ipv6"].as_bool() == Some(true)
                && crate::platform::host_network::ipv6_tun_configured(&config) == Some(false)
            {
                append(
                    &self.logs,
                    "[客户端] TUN 未配置 IPv6 地址（tun_ipv6_not_configured）；IPv6 接管尚未建立",
                );
            }
            self.check_tun_routes(&config, false).await?;
        }
        Ok(())
    }

    #[cfg(windows)]
    async fn sync_windows_tailscale_before_tun(&self, mode: &str, tun: bool) -> Result<()> {
        if self.has_test_desktop() {
            return Ok(());
        }
        let Some(id) = self.settings.active_profile.as_deref() else {
            return Ok(());
        };
        if !self.profiles.iter().any(|profile| profile.id == id) {
            return Ok(());
        }
        let path = self.store.runtime().join("config.yaml");
        let saved = read_runtime_config(&path)?;
        if self.windows_tailscale_snapshot_and_cap().0.is_none()
            && !saved.contains("PEKO-Tailscale-DNS-")
            && !saved.contains("route-exclude-address")
            && !saved.contains("endpoint-independent-nat")
        {
            return Ok(());
        }
        let raw = read_profile(&self.store.profile_path(id)?)?;
        let payload = self.profile_payload(&raw, &self.settings, id)?;
        let selected = payload.selected(mode, tun);
        let saved_managed = saved.starts_with(peko_client_core::config::rule_sets::MANAGED_HEADER);
        let selected_managed =
            selected.starts_with(peko_client_core::config::rule_sets::MANAGED_HEADER);
        let saved_doc = rule_sets::parse_payload(&saved, saved_managed)?;
        let selected_doc = rule_sets::parse_payload(selected, selected_managed)?;
        let changed = saved_doc["tun"]["route-exclude-address"]
            != selected_doc["tun"]["route-exclude-address"]
            || saved_doc["tun"]["endpoint-independent-nat"]
                != selected_doc["tun"]["endpoint-independent-nat"]
            || saved_doc["dns"]["nameserver-policy"] != selected_doc["dns"]["nameserver-policy"]
            || saved_doc["dns"]["fake-ip-filter"] != selected_doc["dns"]["fake-ip-filter"]
            || saved_doc["dns"]["response-rules"] != selected_doc["dns"]["response-rules"]
            || saved_doc["proxies"] != selected_doc["proxies"]
            || saved_doc["proxy-groups"] != selected_doc["proxy-groups"];
        if !changed {
            return Ok(());
        }
        let next = live_yaml(selected, mode, tun)?;
        self.validate(&next).await?;
        let selectors = self.api.selector_choices().await?;
        self.api.reload(&next).await?;
        for (group, node) in &selectors {
            self.api.select(group, node).await?;
        }
        atomic_write(&path, next.as_bytes())?;
        self.set_runtime_receipt(Some(RuntimeReceipt::new(&next, payload.receipt(mode, tun))));
        Ok(())
    }

    #[cfg(target_os = "macos")]
    async fn mac_protection_dns(&self, enabled: bool) -> Result<()> {
        let port = if enabled {
            Some(
                self.settings
                    .claude_protection
                    .as_ref()
                    .and_then(|protection| protection.mac_dns_port)
                    .context("保护 DNS 本机端口缺失，请重新开启保护")?,
            )
        } else {
            None
        };
        tokio::task::spawn_blocking(move || platform::macos::service::protection_dns_at(port))
            .await??;
        Ok(())
    }

    pub fn set_logs(&mut self, enabled: bool) {
        if self.is_remote() {
            return;
        }
        let log_level = self.settings.log_level;
        let enabled = (enabled
            || self
                .external_logs_until
                .is_some_and(|deadline| deadline > Instant::now()))
            && log_level != peko_client_core::config::LogLevel::Silent;
        if !enabled {
            if let Some(handle) = self.log_pump.take() {
                handle.abort();
                stream(|s| s.stopped());
            }
            return;
        }
        if !self.running() || self.log_pump.is_some() {
            return;
        }
        let api = self.api.clone();
        let logs = self.logs.clone();
        self.log_pump = Some(tokio::spawn(async move {
            loop {
                match api.logs_with_level(log_level).await {
                    Ok(response) => {
                        stream(|s| s.opened());
                        let mut chunks = response.bytes_stream();
                        let mut frames = LogFrames::default();
                        loop {
                            match chunks.next().await {
                                Some(Ok(chunk)) => {
                                    stream(|s| {
                                        s.last_received_at =
                                            Some(peko_client_core::support::timestamp())
                                    });
                                    frames.push_core_events(&chunk, &logs);
                                }
                                end => {
                                    stream(|s| {
                                        s.failed(if end.is_none() { "eof" } else { "read" })
                                    });
                                    break;
                                }
                            }
                        }
                    }
                    Err(_) => stream(|s| s.failed("connect")),
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }));
    }

    pub fn clear_logs(&self) -> Result<()> {
        if let Some(remote) = &self.remote {
            let _: Value = remote.call(ControlCommand::Logs { clear: true })?;
            return Ok(());
        }
        self.logs
            .lock()
            .map_err(|_| anyhow::anyhow!("日志缓冲区不可用"))?
            .clear();
        Ok(())
    }
    pub fn record_failure(&self, error: &str) {
        if let Some(remote) = &self.remote {
            let remote = remote.with_timeout(Duration::from_secs(2));
            let message = error.to_owned();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _: Result<Value> = remote
                        .request(ControlCommand::RecordFailure { message })
                        .await;
                });
            } else {
                let _: Result<Value> = remote.call(ControlCommand::RecordFailure { message });
            }
            return;
        }
        append(
            &self.logs,
            format!(
                "[客户端] 操作失败：{}",
                error.replace(&self.settings.secret, "[密钥]")
            ),
        );
    }

    pub(crate) fn record_throttled_diagnostic(&self, key: &str, message: String) {
        const THROTTLE_WINDOW: Duration = Duration::from_secs(10);
        let now = Instant::now();
        let sanitized = message.replace(&self.settings.secret, "[密钥]");
        let line = if let Ok(mut guard) = self.last_diagnostic_log.lock() {
            if let Some((last_key, last_at, suppressed)) = guard.as_mut() {
                if last_key == key && now.duration_since(*last_at) < THROTTLE_WINDOW {
                    *suppressed = suppressed.saturating_add(1);
                    return;
                }
                let prev_suppressed = if last_key == key { *suppressed } else { 0 };
                *guard = Some((key.to_owned(), now, 0));
                if prev_suppressed > 0 {
                    format!("[客户端] {sanitized}（此前 10s 内折叠同类记录 {prev_suppressed} 次）")
                } else {
                    format!("[客户端] {sanitized}")
                }
            } else {
                *guard = Some((key.to_owned(), now, 0));
                format!("[客户端] {sanitized}")
            }
        } else {
            format!("[客户端] {sanitized}")
        };
        append(&self.logs, line);
    }

    pub(crate) fn record_controller_timeout(
        &self,
        scope: Scope,
        kind: &str,
        elapsed: Duration,
        stages: String,
    ) {
        const MAX_RECORDS: usize = 32;
        let timestamp_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_millis() as u64);
        if let Ok(mut ring) = self.controller_timeouts.lock() {
            if ring.len() >= MAX_RECORDS {
                ring.pop_front();
            }
            ring.push_back(ControllerTimeoutRecord {
                timestamp_ms,
                scope: format!("{scope:?}"),
                kind: kind.to_owned(),
                elapsed_ms: elapsed.as_millis() as u64,
                stages,
            });
        }
    }

    pub fn controller_timeout_diagnostics(&self) -> Vec<ControllerTimeoutRecord> {
        self.controller_timeouts
            .lock()
            .map(|ring| ring.iter().cloned().collect())
            .unwrap_or_default()
    }
    pub(crate) fn subscription_error(&mut self, stage: &'static str, error: &anyhow::Error) {
        let (message, critical) = peko_client_core::subscription::scheduled_failure(stage, error);
        self.record_failure(&message);
        self.subscription_failure_revision = self.subscription_failure_revision.wrapping_add(1);
        self.subscription_failure = Some(peko_client_core::subscription::UpdateFailure {
            revision: self.subscription_failure_revision,
            message,
            critical,
        });
    }
    /// Clone the endpoint so diagnostic I/O does not hold the engine lock.
    pub fn diagnostic_remote(&self) -> Option<crate::control::Remote> {
        self.remote.clone()
    }
    pub fn log_snapshot(&self) -> Result<Vec<String>> {
        if let Some(remote) = &self.remote {
            return remote.call(ControlCommand::Logs { clear: false });
        }
        Ok(self
            .logs
            .lock()
            .map_err(|_| anyhow::anyhow!("日志缓冲区不可用"))?
            .iter()
            .map(|line| line.to_string())
            .collect())
    }

    pub fn export_logs(&self) -> Result<PathBuf> {
        if let Some(remote) = &self.remote {
            return remote.call(ControlCommand::ExportLogs);
        }
        let path = self.store.root.join("logs-export.txt");
        let logs = self
            .logs
            .lock()
            .map_err(|_| anyhow::anyhow!("日志缓冲区不可用"))?;
        atomic_write(
            &path,
            logs.iter()
                .map(|line| line.as_ref())
                .collect::<Vec<_>>()
                .join("\n")
                .as_bytes(),
        )?;
        Ok(path)
    }

    async fn current_route(&self, mode: &str, proxies: &Proxies) -> Result<Option<Vec<String>>> {
        if let Some(protection) = &self.settings.claude_protection {
            return Ok(Some(vec![protection.node.clone()]));
        }
        let default = if mode == "rule" {
            self.default_route()?
        } else {
            String::new()
        };
        let mut name = crate::active_route::start(mode, &default).to_owned();
        if !proxies.proxies.is_empty() {
            self.clear_header_path();
            return Ok(crate::active_route::path_from_snapshot(&name, proxies));
        }
        let mut manual = mode == "rule";
        if manual {
            let mut cache = self.node_root.lock().expect("header route lock");
            if let Some(root) = cache.as_mut() {
                if let Some((at, path)) = &root.manual_path
                    && at.elapsed() < Duration::from_secs(5)
                {
                    return Ok(Some(path.clone()));
                }
                root.manual_path = None;
            }
        } else {
            self.clear_header_path();
        }
        if !crate::active_route::terminal(&name)
            && let Some(route) = self.api.proxy_route(&name).await?
        {
            return Ok(Some(route));
        }
        let mut visited = std::collections::BTreeSet::new();
        let mut path = Vec::new();
        loop {
            if path.len() >= crate::active_route::MAX_DEPTH {
                return Ok(None);
            }
            if crate::active_route::terminal(&name) {
                path.push(name);
                break;
            }
            if !visited.insert(name.clone()) {
                return Ok(None);
            }
            path.push(name.clone());
            let Some(proxy) = self.api.proxy_selection(&name).await? else {
                return Ok((visited.len() > 1).then_some(path));
            };
            if proxy.now.is_empty() {
                manual &= !matches!(
                    proxy.kind.as_str(),
                    "Selector" | "URLTest" | "Fallback" | "LoadBalance"
                );
                break;
            }
            // URLTest, Fallback and other automatic groups may change without a user action.
            manual &= proxy.kind == "Selector";
            name = proxy.now;
        }
        if manual && let Some(root) = self.node_root.lock().expect("header route lock").as_mut() {
            root.manual_path = Some((Instant::now(), path.clone()));
        }
        Ok(Some(path))
    }

    pub async fn poll(&mut self, scope: Scope) -> Result<Snapshot> {
        self.poll_with_header(scope, false).await
    }

    pub async fn poll_with_header(&mut self, scope: Scope, header: bool) -> Result<Snapshot> {
        if self.is_remote() {
            return self.remote_poll(scope, header).await;
        }
        self.reap_exited_core().await?;
        self.reap_application_capture();
        let mut snapshot = Snapshot {
            subscription_failure: self.subscription_failure.clone(),
            core_recovery: self
                .core_recovery
                .as_ref()
                .and_then(core_recovery::Recovery::status),
            ..Snapshot::default()
        };
        snapshot.running = self.running();
        if scope == Scope::Claude {
            snapshot.claude_guard = self.protection_guard.as_ref().map(|guard| guard.snapshot());
        }
        #[cfg(target_os = "macos")]
        if (header || scope == Scope::Claude) && self.running() {
            let error = if let Some(port) = self
                .settings
                .claude_protection
                .as_ref()
                .and_then(|protection| protection.mac_dns_port)
            {
                tokio::task::spawn_blocking(move || {
                    platform::macos::service::check_protection_dns(port)
                })
                .await?
                .err()
                .map(|error| format!("{error:#}"))
            } else {
                None
            };
            if let Some(error) = &error {
                if self.mac_dns_error.as_ref() != Some(error) {
                    self.record_failure(error);
                }
                let guard = snapshot.claude_guard.get_or_insert_with(Default::default);
                guard.connected = false;
                guard.error = error.clone();
            }
            self.mac_dns_error = error;
        }
        let system_mode = self.owned_system_proxy()?;
        snapshot.system_proxy = system_mode == ProxyMode::System;
        snapshot.pac = system_mode == ProxyMode::Pac;
        self.set_logs(scope == Scope::Logs);
        if scope == Scope::Logs {
            snapshot.logs = self
                .logs
                .lock()
                .map(|l| l.iter().cloned().collect())
                .unwrap_or_default();
        }
        if !snapshot.running {
            snapshot.protection_status = peko_client_core::protection::status::Status::observe(
                self.settings.claude_protection.is_some(),
                false,
                false,
                false,
                None,
            );
            return Ok(snapshot);
        }
        const LIVE_POLL_TIMEOUT: Duration = Duration::from_secs(5);
        const SLOW_POLL_LOG_THRESHOLD: Duration = Duration::from_millis(1500);
        enum PolledConnections {
            Preview(crate::api::ConnectionPreview),
            Stats(ConnectionStats),
            Full(crate::api::Connections),
        }
        struct PollStage {
            name: &'static str,
            outcome: Option<(u128, bool)>,
        }
        #[derive(Default)]
        struct PollTrace {
            stages: Mutex<Vec<PollStage>>,
        }
        impl PollTrace {
            fn start(&self, name: &'static str) {
                if let Ok(mut stages) = self.stages.lock() {
                    stages.push(PollStage {
                        name,
                        outcome: None,
                    });
                }
            }
            fn finish(&self, name: &'static str, elapsed: Duration, ok: bool) {
                if let Ok(mut stages) = self.stages.lock() {
                    if let Some(entry) = stages.iter_mut().rev().find(|stage| stage.name == name) {
                        entry.outcome = Some((elapsed.as_millis(), ok));
                    } else {
                        stages.push(PollStage {
                            name,
                            outcome: Some((elapsed.as_millis(), ok)),
                        });
                    }
                }
            }
            fn format_stages(&self) -> String {
                let Ok(stages) = self.stages.lock() else {
                    return String::new();
                };
                stages
                    .iter()
                    .map(|stage| match stage.outcome {
                        Some((ms, true)) => format!("{}={ms}ms", stage.name),
                        Some((ms, false)) => format!("{}=err({ms}ms)", stage.name),
                        None => format!("{}=pending", stage.name),
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        }
        snapshot.version = self.version.clone();
        let poll_started = Instant::now();
        let trace = PollTrace::default();
        let fetch_connections = matches!(scope, Scope::Home | Scope::Connections | Scope::Traffic)
            || self.settings.tray_speed;
        let poll_result = tokio::time::timeout(
            LIVE_POLL_TIMEOUT,
            Box::pin(async {
                let api = &self.api;
                let configs_fut = Box::pin(async {
                    trace.start("configs");
                    let started = Instant::now();
                    let result: Result<ConfigStatus> = api.get("configs").await;
                    trace.finish("configs", started.elapsed(), result.is_ok());
                    result
                });
                let connections_fut = Box::pin(async {
                    if !fetch_connections {
                        return Ok::<Option<PolledConnections>, anyhow::Error>(None);
                    }
                    trace.start("connections");
                    let started = Instant::now();
                    let result = if scope == Scope::Home {
                        api.connection_preview()
                            .await
                            .map(PolledConnections::Preview)
                    } else if scope != Scope::Connections {
                        api.connection_stats().await.map(PolledConnections::Stats)
                    } else {
                        api.get("connections").await.map(PolledConnections::Full)
                    };
                    trace.finish("connections", started.elapsed(), result.is_ok());
                    result.map(Some)
                });
                let proxies_fut = Box::pin(async {
                    if scope != Scope::Proxies {
                        return Ok::<Option<crate::api::Proxies>, anyhow::Error>(None);
                    }
                    trace.start("proxies");
                    let started = Instant::now();
                    let result = api.get("proxies").await;
                    trace.finish("proxies", started.elapsed(), result.is_ok());
                    result.map(Some)
                });
                let rules_fut = Box::pin(async {
                    if scope != Scope::Rules {
                        return Ok::<Option<crate::api::Rules>, anyhow::Error>(None);
                    }
                    trace.start("rules");
                    let started = Instant::now();
                    let result = api.get("rules").await;
                    trace.finish("rules", started.elapsed(), result.is_ok());
                    result.map(Some)
                });
                let (config, polled_connections, polled_proxies, polled_rules) =
                    tokio::try_join!(configs_fut, connections_fut, proxies_fut, rules_fut)?;
                snapshot.mode = if config.mode.is_empty() {
                    "rule".into()
                } else {
                    config.mode
                };
                snapshot.tun = config.tun.enable;
                if self.settings.claude_protection.is_some() {
                    snapshot.protection_status = self.protection_guard.as_ref().map_or_else(
                        || {
                            peko_client_core::protection::status::Status::observe(
                                true,
                                false,
                                snapshot.running,
                                snapshot.tun,
                                None,
                            )
                        },
                        |guard| guard.status(snapshot.running, snapshot.tun),
                    );
                    #[cfg(target_os = "macos")]
                    if let Some(error) = &self.mac_dns_error {
                        snapshot.protection_status = peko_client_core::protection::status::Status {
                            state: peko_client_core::protection::status::State::Error,
                            message: error.clone(),
                        };
                    }
                }
                if let Some(polled) = polled_connections {
                    match polled {
                        PolledConnections::Preview(preview) => {
                            snapshot.connection_count = preview.count;
                            snapshot.connections = preview.connections;
                        }
                        PolledConnections::Stats(stats) => {
                            snapshot.connection_count = stats.effective_count();
                            snapshot.connections.upload_total = stats.upload_total;
                            snapshot.connections.download_total = stats.download_total;
                        }
                        PolledConnections::Full(connections) => {
                            snapshot.connection_count = connections.connections.len();
                            snapshot.connections = connections;
                        }
                    }
                    let now = Instant::now();
                    if matches!(scope, Scope::Home | Scope::Connections | Scope::Traffic) {
                        snapshot.connections_sampled_at = Some(now);
                    }
                    let up = snapshot.connections.upload_total;
                    let down = snapshot.connections.download_total;
                    if let Some((last, old_up, old_down)) = self.last_totals {
                        let seconds = now.duration_since(last).as_secs_f64().max(0.001);
                        snapshot.upload_rate = (up.saturating_sub(old_up) as f64 / seconds) as u64;
                        snapshot.download_rate =
                            (down.saturating_sub(old_down) as f64 / seconds) as u64;
                    }
                    self.last_totals = Some((now, up, down));
                }
                if let Some(proxies) = polled_proxies {
                    snapshot.proxies = proxies;
                    let route = self.default_route().ok();
                    snapshot.active_group = route.as_deref().and_then(|route| {
                        crate::active_route::group(&snapshot.mode, route, &snapshot.proxies)
                            .map(str::to_owned)
                    });
                    snapshot.route_group = route.as_deref().and_then(|route| {
                        crate::active_route::group("rule", route, &snapshot.proxies)
                            .map(str::to_owned)
                    });
                }
                if let Some(rules) = polled_rules {
                    snapshot.rules = rules;
                }
                if header {
                    // Header failures do not erase useful page data or report a core
                    // failure. Hidden-window polling does not request any node details.
                    trace.start("active_route");
                    let started = Instant::now();
                    let route_result = tokio::time::timeout(
                        Duration::from_millis(900),
                        self.current_route(&snapshot.mode, &snapshot.proxies),
                    )
                    .await;
                    trace.finish(
                        "active_route",
                        started.elapsed(),
                        matches!(route_result, Ok(Ok(_))),
                    );
                    snapshot.active_route = route_result.ok().and_then(Result::ok).flatten();
                    snapshot.active_node = snapshot
                        .active_route
                        .as_ref()
                        .and_then(|route| route.last().cloned());
                }
                Ok::<_, anyhow::Error>(())
            }),
        )
        .await;
        let poll_elapsed = poll_started.elapsed();
        match poll_result {
            Ok(Ok(())) => {
                if poll_elapsed >= SLOW_POLL_LOG_THRESHOLD {
                    let stages = trace.format_stages();
                    self.record_controller_timeout(scope, "slow", poll_elapsed, stages.clone());
                    let key = format!("slow_poll:{scope:?}");
                    self.record_throttled_diagnostic(
                        &key,
                        format!(
                            "内核响应较慢（scope={scope:?}, elapsed={}ms, {stages}）",
                            poll_elapsed.as_millis()
                        ),
                    );
                }
            }
            Ok(Err(error)) => {
                if poll_elapsed >= SLOW_POLL_LOG_THRESHOLD {
                    let stages = trace.format_stages();
                    self.record_controller_timeout(scope, "error", poll_elapsed, stages.clone());
                    let key = format!("slow_poll_err:{scope:?}");
                    self.record_throttled_diagnostic(
                        &key,
                        format!(
                            "内核请求异常（scope={scope:?}, elapsed={}ms, {stages}）",
                            poll_elapsed.as_millis()
                        ),
                    );
                }
                return Err(error);
            }
            Err(elapsed) => {
                let stages = trace.format_stages();
                self.record_controller_timeout(scope, "timeout", poll_elapsed, stages.clone());
                let key = format!("poll_timeout:{scope:?}");
                self.record_throttled_diagnostic(
                    &key,
                    format!(
                        "内核响应超时（scope={scope:?}, elapsed={}ms, {stages}）",
                        poll_elapsed.as_millis()
                    ),
                );
                return Err(elapsed).context("内核响应超时");
            }
        }
        Ok(snapshot)
    }
}

fn startup_interactive() -> bool {
    !std::env::args_os().any(|arg| arg == "--background")
}

enum ProxyModeIntent {
    User,
    Startup,
    Internal,
}

impl ProxyModeIntent {
    fn allows_authorization(self) -> bool {
        matches!(self, Self::User)
    }
}

#[cfg(test)]
#[test]
fn pac_helper_authorization_requires_explicit_mode_selection() {
    assert!(ProxyModeIntent::User.allows_authorization());
    assert!(!ProxyModeIntent::Startup.allows_authorization());
    assert!(!ProxyModeIntent::Internal.allows_authorization());
}

struct PacPortRestart<'a> {
    engine: &'a mut Engine,
    state: &'a RestartState,
    prepared: Option<PreparedPac>,
}

impl pac::CoreRestart for PacPortRestart<'_> {
    async fn stop_core(&mut self) -> Result<()> {
        self.engine.cancel_pending_updates();
        self.engine.stop_process().await
    }

    fn configure(&mut self, settings: &Settings) -> Result<()> {
        self.engine.store.save_settings(settings)?;
        self.engine.api = self.engine.api.reconfigured(settings)?;
        self.engine.settings = settings.clone();
        Ok(())
    }

    async fn start_core(&mut self) -> Result<()> {
        let mut trace = startup::Trace::new(&self.engine.settings, false);
        let result = self.engine.start_core(&mut trace).await;
        self.engine.finish_startup(trace, &result).await;
        result?;
        self.engine.resume_core_settings(self.state).await?;
        if self.state.proxy.tun {
            self.engine.set_tun_state(true).await?;
        }
        Ok(())
    }

    fn switch_pac(&mut self) -> Result<()> {
        self.engine
            .install_prepared_pac(self.prepared.take().context("候选 PAC 服务未就绪")?)
    }
}

struct PreparedPac {
    ownership: platform::PacOwnership,
    #[cfg(target_os = "macos")]
    routes: platform::ProxyState,
    revision: String,
    server: Option<pac::Server>,
}

struct ProtectionBackend<'a>(&'a Engine);

impl crate::proxy::Backend for ProtectionBackend<'_> {
    async fn tun_enabled(&self) -> Result<bool> {
        crate::proxy::Backend::tun_enabled(self.0).await
    }

    fn system_mode(&self) -> Result<ProxyMode> {
        self.0.owned_system_proxy()
    }

    async fn set_tun(&self, enabled: bool) -> Result<()> {
        self.0.apply_tun_state(enabled, false).await
    }

    async fn restore_tun(&self) -> Result<()> {
        self.0.apply_tun_state(true, false).await
    }

    async fn set_system_mode(&self, mode: ProxyMode) -> Result<()> {
        self.0.apply_system_proxy(mode).await
    }
}

struct PreparedPacTransition<'a> {
    engine: &'a Engine,
    prepared: Mutex<Option<PreparedPac>>,
}

impl crate::proxy::Backend for PreparedPacTransition<'_> {
    async fn tun_enabled(&self) -> Result<bool> {
        crate::proxy::Backend::tun_enabled(self.engine).await
    }

    fn system_mode(&self) -> Result<ProxyMode> {
        self.engine.owned_system_proxy()
    }

    async fn set_tun(&self, enabled: bool) -> Result<()> {
        self.engine.set_tun_state(enabled).await
    }

    async fn restore_tun(&self) -> Result<()> {
        self.engine.restore_tun().await
    }

    async fn set_system_mode(&self, mode: ProxyMode) -> Result<()> {
        let prepared = self.prepared.lock().expect("prepared PAC lock").take();
        if mode == ProxyMode::Pac
            && let Some(prepared) = prepared
        {
            return self.engine.install_prepared_pac(prepared);
        }
        ensure!(
            platform::pac_ownership(&self.engine.journal())? != platform::PacOwnership::Partial,
            "保留部分生效的系统 PAC 和恢复记录"
        );
        self.engine.apply_system_proxy(mode).await
    }
}

impl crate::proxy::Backend for Engine {
    async fn tun_enabled(&self) -> Result<bool> {
        let config: Value = self.api.get("configs").await?;
        Ok(config["tun"]["enable"].as_bool().unwrap_or(false))
    }
    fn system_mode(&self) -> Result<ProxyMode> {
        self.owned_system_proxy()
    }
    async fn set_tun(&self, enabled: bool) -> Result<()> {
        self.set_tun_state(enabled).await
    }
    async fn restore_tun(&self) -> Result<()> {
        // Leaving TUN changes only live flags. Its confirmed generation stays
        // loaded even if the subscription changes during the failed switch.
        ensure!(
            !self.desktop_qualified() || self.runtime_receipt().is_some(),
            "原运行配置未确认，无法恢复 TUN"
        );
        self.apply_tun_state(true, false).await
    }
    async fn set_system_mode(&self, mode: ProxyMode) -> Result<()> {
        self.apply_system_proxy(mode).await
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        #[cfg(windows)]
        self.capture.release();
        #[cfg(not(windows))]
        drop(self.capture.active.take());
        if self.is_remote() || self._instance_lock.is_none() {
            return;
        }
        // Best-effort recovery also covers initialization/runtime errors. A failed
        // restore leaves its journal for the next launch.
        if !self.capture_cleanup_pending() {
            let _ = self.clear_system_proxy();
        }
        #[cfg(target_os = "macos")]
        let _ = platform::macos::service::protection_dns(false);
        #[cfg(target_os = "linux")]
        if let Some(child) = &self.child {
            let _ = signal_linux_core(child);
        }
        if let Some(handle) = self.log_pump.take() {
            handle.abort();
        }
        for handle in &self.readers {
            handle.abort();
        }
        #[cfg(not(target_os = "linux"))]
        if let Some(child) = &mut self.child {
            #[cfg(target_os = "macos")]
            if let Some(pid) = child.id() {
                unsafe {
                    libc::kill(pid as i32, libc::SIGTERM);
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            let _ = child.start_kill();
        }
    }
}

#[cfg(target_os = "linux")]
fn signal_linux_core(child: &Child) -> Result<()> {
    if let Some(pid) = child.id() {
        // SAFETY: the Engine owns this child. Its PID cannot be reused before
        // the child is reaped, and ownership stays with the caller.
        if unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error).context("无法通知内核正常退出");
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn stop_linux_core_gracefully(child: &mut Child) -> Result<std::process::ExitStatus> {
    signal_linux_core(child)?;
    tokio::time::timeout(Duration::from_secs(3), child.wait())
        .await
        .context("等待内核完成清理超时")?
        .context("无法取得内核退出状态")
}

fn validation_error_detail(error: &str) -> &str {
    let error = error.trim();
    if error.is_empty() {
        return "内核未返回错误详情";
    }
    let start = error.char_indices().rev().nth(2047).map_or(0, |(i, _)| i);
    &error[start..]
}

#[cfg(all(test, target_os = "linux"))]
mod startup_tests {
    use super::*;

    fn startup_resources(resources: &std::path::Path, version: &str, data: &[u8]) {
        std::fs::create_dir_all(resources).unwrap();
        std::fs::write(resources.join(assets::CORE_EXECUTABLE), b"fixture").unwrap();
        std::fs::write(
            resources.join("default.yaml"),
            include_bytes!("../../../../resources/default.yaml"),
        )
        .unwrap();
        let files = assets::GEO_FILES
            .iter()
            .map(|name| {
                let path = resources.join(name);
                std::fs::write(&path, data).unwrap();
                let (sha256, size) = assets::hash_file(&path).unwrap();
                assets::GeoFile {
                    name: (*name).into(),
                    source: String::new(),
                    sha256,
                    size,
                }
            })
            .collect();
        let manifest = assets::GeoManifest {
            version: version.into(),
            updated: 0,
            installed_at: None,
            source: Default::default(),
            files,
        };
        std::fs::write(
            resources.join(assets::MANIFEST),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn cold_backend_after_an_app_upgrade_uses_the_newer_geo_bundle() {
        use peko_client_core::protection::{Previous, Protection};

        let directory = tempfile::tempdir().unwrap();
        let resources = directory.path().join("resources");
        let store = Store::at(directory.path().join("data")).unwrap();
        let old = "latest | 2026-11-25T00:00:00Z";
        let new = "latest | 2026-11-26T00:00:00Z";
        startup_resources(&resources, old, b"old data");
        let engine = Engine::with_resources(store.clone(), resources.clone()).unwrap();
        assert_eq!(engine.geo_manifest.version, old);
        let mut settings = engine.settings.clone();
        drop(engine);

        startup_resources(&resources, new, b"new data");
        settings.claude_protection = Some(Arc::new(Protection::new(
            settings.active_profile.clone().unwrap(),
            "fixture".into(),
            Previous {
                mode: "rule".into(),
                proxy_mode: ProxyMode::Off,
                selectors: Default::default(),
            },
        )));
        store.save_settings(&settings).unwrap();
        let engine = Engine::with_resources(store.clone(), resources.clone()).unwrap();
        assert_eq!(engine.geo_manifest.version, old);
        assert_eq!(assets::verify_geo(&store.runtime()).unwrap().version, old);
        drop(engine);

        settings.claude_protection = None;
        store.save_settings(&settings).unwrap();
        let engine = Engine::with_resources(store.clone(), resources.clone()).unwrap();
        assert_eq!(engine.geo_manifest.version, new);
        assert_eq!(assets::verify_geo(&store.runtime()).unwrap().version, new);
        drop(engine);

        startup_resources(&resources, old, b"old data");
        let engine = Engine::with_resources(store.clone(), resources).unwrap();
        assert_eq!(engine.geo_manifest.version, new);
        assert_eq!(assets::verify_geo(&store.runtime()).unwrap().version, new);
    }

    #[test]
    fn missing_empty_or_invalid_profile_index_preserves_the_active_subscription() {
        let directory = tempfile::tempdir().unwrap();
        let resources = directory.path().join("resources");
        startup_resources(&resources, "fixture", b"fixture");
        let store = Store::at(directory.path().join("data")).unwrap();
        let mut engine = Engine::with_resources(store.clone(), resources.clone()).unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        let profile = store.profile_path(&id).unwrap();
        let raw = b"proxies: []\nrules: ['MATCH,DIRECT']\n";
        std::fs::write(&profile, raw).unwrap();
        engine.profiles.push(Profile {
            age_secret_key: None,
            builtin: false,
            id: id.clone(),
            name: "Fixture".into(),
            source: String::new(),
            updated: 0,
            usage: None,
        });
        engine.settings.active_profile = Some(id.clone());
        store.save_profiles(&engine.profiles).unwrap();
        store.save_settings(&engine.settings).unwrap();
        drop(engine);
        let settings = store.root.join("settings.json");
        let index = store.root.join("profiles.json");
        let runtime = store.runtime().join("config.yaml");
        std::fs::write(&runtime, b"existing runtime").unwrap();
        let settings_bytes = std::fs::read(&settings).unwrap();
        let index_bytes = std::fs::read(&index).unwrap();
        let mut incomplete_records: Vec<serde_json::Value> =
            serde_json::from_slice(&index_bytes).unwrap();
        incomplete_records.retain(|record| record["id"] != id);
        let incomplete_index = serde_json::to_vec(&incomplete_records).unwrap();
        for record in &mut incomplete_records {
            record.as_object_mut().unwrap().remove("builtin");
        }
        let incomplete_legacy_index = serde_json::to_vec(&incomplete_records).unwrap();

        for (contents, reason) in [
            (None, "当前订阅已丢失"),
            (Some(b"[]".as_slice()), "当前订阅已丢失"),
            (Some(incomplete_index.as_slice()), "当前订阅已丢失"),
            (Some(incomplete_legacy_index.as_slice()), "当前订阅已丢失"),
            (Some(b"[{invalid index".as_slice()), "订阅索引格式错误"),
        ] {
            match contents {
                Some(bytes) => std::fs::write(&index, bytes).unwrap(),
                None => std::fs::remove_file(&index).unwrap(),
            }
            let error = Engine::with_resources(store.clone(), resources.clone())
                .err()
                .expect("an active subscription without its index must not be replaced");
            assert!(error.to_string().contains(reason), "{error:#}");
            assert_eq!(std::fs::read(&settings).unwrap(), settings_bytes);
            assert_eq!(std::fs::read(&profile).unwrap(), raw);
            assert_eq!(std::fs::read(&runtime).unwrap(), b"existing runtime");
            match contents {
                Some(bytes) => assert_eq!(std::fs::read(&index).unwrap(), bytes),
                None => assert!(!index.exists()),
            }
            std::fs::write(&index, &index_bytes).unwrap();
            let restored = Engine::with_resources(store.clone(), resources.clone()).unwrap();
            assert_eq!(
                restored.settings.active_profile.as_deref(),
                Some(id.as_str())
            );
        }
        let mut without_selection = store.load_settings().unwrap();
        without_selection.active_profile = None;
        store.save_settings(&without_selection).unwrap();
        std::fs::write(&index, &incomplete_index).unwrap();
        let restored = Engine::with_resources(store.clone(), resources).unwrap();
        assert_eq!(restored.settings.active_profile, None);
        assert_eq!(std::fs::read(&profile).unwrap(), raw);
        assert_eq!(std::fs::read(&runtime).unwrap(), b"existing runtime");
    }
}

#[cfg(test)]
mod memory_tests {
    use super::*;

    #[test]
    fn startup_waits_for_the_disabled_tun_configuration_after_listeners_bind() {
        let mut config = json!({"mixed-port": 7897});
        assert!(!startup_config_ready(&config, 7897));
        config["tun"] = json!({"enable": false, "auto-route": false});
        assert!(!startup_config_ready(&config, 7897));
        config["tun"]["auto-route"] = true.into();
        assert!(startup_config_ready(&config, 7897));
        config["tun"]["auto-route"] = "global".into();
        assert!(startup_config_ready(&config, 7897));
        assert!(!startup_config_ready(&config, 7898));
        config["tun"]["enable"] = true.into();
        assert!(!startup_config_ready(&config, 7897));
    }

    #[test]
    fn tun_ipv6_uses_the_legacy_default_and_preserves_explicit_addresses() {
        let mut config: yaml_serde::Value =
            yaml_serde::from_str("tun: {inet6-address: []}\ndns: {fake-ip-range6: 'fc00::/18'}")
                .unwrap();
        configure_tun_ipv6(&mut config, true, false);
        assert!(
            config["tun"]["inet6-address"]
                .as_sequence()
                .unwrap()
                .is_empty()
        );
        configure_tun_ipv6(&mut config, true, true);
        assert_eq!(config["tun"]["inet6-address"], "fdfe:dcba:9876::1/126");
        config["tun"]["inet6-address"] = "fd00::1/126".into();
        configure_tun_ipv6(&mut config, true, true);
        assert_eq!(config["tun"]["inet6-address"], "fd00::1/126");
        configure_tun_ipv6(&mut config, false, false);
        assert!(config["tun"]["inet6-address"].is_null());
        assert!(config["dns"]["fake-ip-range6"].is_null());
        configure_tun_ipv6(&mut config, true, false);
        assert_eq!(config["tun"]["inet6-address"], "fdfe:dcba:9876::1/126");
    }

    #[test]
    fn protection_disables_the_direct_download_listener() {
        let mut settings = Settings::default();
        assert!(needs_direct_listener(&settings));
        assert!(!protection_pauses_network(&settings));
        settings.claude_protection = Some(Arc::new(peko_client_core::protection::Protection::new(
            uuid::Uuid::nil().to_string(),
            "Node".into(),
            peko_client_core::protection::Previous {
                mode: "rule".into(),
                proxy_mode: ProxyMode::Off,
                selectors: Vec::new(),
            },
        )));
        assert!(!needs_direct_listener(&settings));
        assert!(protection_pauses_network(&settings));
        assert_eq!(settings.download_ports().direct, 0);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn mac_port_probe_reuses_closed_connections_and_rejects_live_listeners() {
        let listener = mac_port_probe(0).unwrap();
        let address = listener.local_addr().unwrap();
        assert!(mac_port_probe(address.port()).is_err());
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        drop(server);
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
        drop(client);
        drop(listener);
        let rebound = mac_port_probe(address.port()).unwrap();
        assert!(mac_port_probe(address.port()).is_err());
        drop(rebound);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn mac_port_wait_rejects_a_real_listener_without_waiting() {
        let listener = mac_port_probe(0).unwrap();
        let port = listener.local_addr().unwrap().port();
        let logs = Arc::new(Mutex::new(VecDeque::new()));
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            wait_for_mac_port(port, &logs, Duration::ZERO),
        )
        .await
        .expect("an active listener must not trigger the TIME_WAIT delay");
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::AddrInUse);
        assert!(logs.lock().unwrap().is_empty());
        drop(listener);
        wait_for_mac_port(port, &logs, Duration::ZERO)
            .await
            .unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn mac_update_port_grace_waits_for_exit_but_remains_bounded() {
        let listener = mac_port_probe(0).unwrap();
        let port = listener.local_addr().unwrap().port();
        let logs = Arc::new(Mutex::new(VecDeque::new()));
        let closing = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(listener);
        });
        wait_for_mac_port(port, &logs, Duration::from_secs(1))
            .await
            .unwrap();
        closing.await.unwrap();
        let _listener = mac_port_probe(port).unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            wait_for_mac_port(port, &logs, Duration::from_millis(100)),
        )
        .await
        .unwrap();
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::AddrInUse);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn mac_port_wait_retries_inconclusive_connections_until_bind_succeeds() {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::TimedOut,
            ErrorKind::AddrNotAvailable,
        ] {
            let mut probes = 0;
            let logs = Arc::new(Mutex::new(VecDeque::new()));
            wait_for_mac_port_state(
                12345,
                &logs,
                Duration::ZERO,
                Duration::from_secs(3),
                || {
                    probes += 1;
                    if probes < 3 {
                        Err(Error::from(ErrorKind::AddrInUse))
                    } else {
                        Ok(())
                    }
                },
                || std::future::ready(Err(Error::from(kind))),
            )
            .await
            .unwrap();
            assert_eq!(probes, 3);
            assert_eq!(logs.lock().unwrap().len(), 1);
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn mac_port_wait_retries_a_connection_timeout_until_bind_succeeds() {
        let mut probes = 0;
        let logs = Arc::new(Mutex::new(VecDeque::new()));
        tokio::time::timeout(
            Duration::from_secs(3),
            wait_for_mac_port_state(
                12345,
                &logs,
                Duration::ZERO,
                Duration::from_secs(3),
                || {
                    probes += 1;
                    if probes < 3 {
                        Err(std::io::ErrorKind::AddrInUse.into())
                    } else {
                        Ok(())
                    }
                },
                std::future::pending::<std::io::Result<()>>,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(probes, 3);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn mac_port_wait_allows_closed_listener_states_after_shutdown_grace() {
        let mut probes = 0;
        let mut connections = 0;
        let logs = Arc::new(Mutex::new(VecDeque::new()));
        wait_for_mac_port_state(
            12345,
            &logs,
            Duration::from_millis(100),
            Duration::from_secs(3),
            || {
                probes += 1;
                if probes < 3 {
                    Err(std::io::ErrorKind::AddrInUse.into())
                } else {
                    Ok(())
                }
            },
            || {
                connections += 1;
                std::future::ready(if connections == 1 {
                    Ok(())
                } else {
                    Err(std::io::ErrorKind::ConnectionRefused.into())
                })
            },
        )
        .await
        .unwrap();
        assert_eq!(probes, 3);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn mac_update_port_grace_stays_bounded_when_a_listener_stops_responding() {
        let mut connections = 0;
        let logs = Arc::new(Mutex::new(VecDeque::new()));
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            wait_for_mac_port_state(
                12345,
                &logs,
                Duration::from_millis(100),
                Duration::from_secs(3),
                || Err(std::io::ErrorKind::AddrInUse.into()),
                || {
                    connections += 1;
                    let first = connections == 1;
                    async move {
                        if first {
                            Ok(())
                        } else {
                            std::future::pending::<std::io::Result<()>>().await
                        }
                    }
                },
            ),
        )
        .await
        .unwrap();
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::AddrInUse);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn mac_port_wait_stays_bounded_when_connections_remain_inconclusive() {
        let logs = Arc::new(Mutex::new(VecDeque::new()));
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            wait_for_mac_port_state(
                12345,
                &logs,
                Duration::ZERO,
                Duration::from_millis(100),
                || Err(std::io::ErrorKind::AddrInUse.into()),
                std::future::pending::<std::io::Result<()>>,
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        assert!(error.to_string().contains("连接超时"));
        assert!(logs.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn validation_output_is_drained_after_capture_limit() {
        use tokio::io::AsyncWriteExt;
        let (reader, mut writer) = tokio::io::duplex(64);
        let producer = tokio::spawn(async move {
            writer
                .write_all(&vec![b'x'; LOG_FRAME_LIMIT * 3])
                .await
                .unwrap();
        });
        let captured = capture_output(reader).await.unwrap();
        producer.await.unwrap();
        assert_eq!(captured.len(), LOG_FRAME_LIMIT);
    }

    #[test]
    fn validation_error_keeps_the_fatal_tail_on_a_utf8_boundary() {
        let message = "启动信息".repeat(2000) + "\n根因：无效代理类型";
        let detail = validation_error_detail(&message);
        assert_eq!(detail.chars().count(), 2048);
        assert!(detail.ends_with("根因：无效代理类型"));
        assert_eq!(validation_error_detail(" \n\r\t"), "内核未返回错误详情");
    }

    #[tokio::test]
    async fn startup_log_observer_captures_known_launcher_errors_without_leaking_core_logs() {
        use tokio::io::AsyncWriteExt;

        let launcher_line = "无法安全打开安装文件 /opt/peko/resources/meow（当前权限 0111，属主 0:0）：Permission denied (os error 13)；请检查文件权限或重新安装 DEB";
        assert!(is_known_launcher_error(launcher_line));
        assert_eq!(
            startup_hint("listen tcp 127.0.0.1:8000: bind: address already in use secret"),
            Some("监听地址已被占用，请检查端口设置")
        );
        assert_eq!(startup_hint("provider secret"), None);
        assert!(is_known_launcher_error(
            "无法启动已安装的 Meow 内核: Permission denied (os error 13)"
        ));
        assert!(!is_known_launcher_error(
            "level=error msg=\"proxy secret example\""
        ));

        let logs = Arc::new(Mutex::new(std::collections::VecDeque::new()));
        let captured = Arc::new(Mutex::new(None::<String>));
        let (reader, mut writer) = tokio::io::duplex(256);
        let producer = tokio::spawn(async move {
            writer
                .write_all(format!("level=info msg=boot\n{launcher_line}\n").as_bytes())
                .await
                .unwrap();
        });
        let slot = captured.clone();
        let mut remaining = 8usize;
        read_core_logs_observing(reader, logs.clone(), move |line| {
            let trimmed = line.trim();
            if is_known_launcher_error(trimmed) {
                *slot.lock().unwrap() = Some(trimmed.to_owned());
                return false;
            }
            remaining = remaining.saturating_sub(1);
            remaining > 0
        })
        .await;
        producer.await.unwrap();
        assert_eq!(captured.lock().unwrap().as_deref(), Some(launcher_line));
        assert_eq!(logs.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn header_caches_manual_paths_until_selection_or_reload_but_tracks_automatic_groups() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let temp = tempfile::tempdir().unwrap();
        let mut engine = test_support::fixture(Store {
            root: temp.path().into(),
        });
        let config = engine.store.runtime().join("config.yaml");
        atomic_write(&config, b"rules: [\"MATCH,Group\"]").unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        engine.settings.controller_port = listener.local_addr().unwrap().port();
        engine.api = Api::new(&engine.settings).unwrap();
        let server = tokio::spawn(async move {
            for (query, status, body) in [
                ("GET /proxies/Group/route ", "404 Not Found", "{}"),
                (
                    "GET /proxies/Group ",
                    "200 OK",
                    r#"{"type":"Selector","now":"A"}"#,
                ),
                ("GET /proxies/A ", "200 OK", r#"{"type":"ss"}"#),
                ("PUT /proxies/Group ", "200 OK", "{}"),
                ("GET /proxies/Group/route ", "404 Not Found", "{}"),
                (
                    "GET /proxies/Group ",
                    "200 OK",
                    r#"{"type":"Selector","now":"DIRECT"}"#,
                ),
                ("GET /proxies/Auto/route ", "404 Not Found", "{}"),
                (
                    "GET /proxies/Auto ",
                    "200 OK",
                    r#"{"type":"URLTest","now":"DIRECT"}"#,
                ),
                ("GET /proxies/Auto/route ", "404 Not Found", "{}"),
                (
                    "GET /proxies/Auto ",
                    "200 OK",
                    r#"{"type":"URLTest","now":"REJECT"}"#,
                ),
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                loop {
                    let mut chunk = [0; 1024];
                    let n = socket.read(&mut chunk).await.unwrap();
                    assert_ne!(n, 0);
                    bytes.extend_from_slice(&chunk[..n]);
                    if bytes.windows(4).any(|value| value == b"\r\n\r\n")
                        && (!query.starts_with("PUT") || bytes.ends_with(b"}"))
                    {
                        break;
                    }
                }
                assert!(
                    bytes.starts_with(query.as_bytes()),
                    "expected {query}, got {}",
                    String::from_utf8_lossy(&bytes)
                );
                socket
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        });
        let proxies = Proxies::default();
        for _ in 0..3 {
            assert_eq!(
                engine
                    .current_route("rule", &proxies)
                    .await
                    .unwrap()
                    .unwrap(),
                ["Group", "A"]
            );
        }
        engine.select_node("Group", "DIRECT").await.unwrap();
        assert_eq!(
            engine
                .current_route("rule", &proxies)
                .await
                .unwrap()
                .unwrap(),
            ["Group", "DIRECT"]
        );
        atomic_write(&config, b"rules: [\"MATCH,Auto\"]").unwrap();
        engine.node_root.lock().unwrap().take();
        for leaf in ["DIRECT", "REJECT"] {
            assert_eq!(
                engine
                    .current_route("rule", &proxies)
                    .await
                    .unwrap()
                    .unwrap(),
                ["Auto", leaf]
            );
        }
        server.await.unwrap();
    }
}

#[cfg(test)]
mod validation_tests {
    use super::*;

    fn non_zero_status() -> std::process::ExitStatus {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            std::process::ExitStatus::from_raw(1 << 8)
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::ExitStatusExt;
            std::process::ExitStatus::from_raw(1)
        }
    }

    #[test]
    fn validation_failure_with_application_rules_logs_sanitized_lines_and_persists_event() {
        let root = tempfile::tempdir().unwrap();
        let logs: LogBuffer = Arc::new(Mutex::new(VecDeque::new()));
        let stderr = concat!(
            "time=\"2026-12-16T15:50:00+08:00\" level=error msg=\"parse config failed: ",
            "AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,(?-i:\\AC:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\App.exe\\z))),MISSING-PROXY ",
            "with secret-tok https://example.test/sub?token=hidden\"\n"
        );
        let err = handle_validation_failure(
            root.path(),
            &logs,
            "secret-tok",
            non_zero_status(),
            b"",
            stderr.as_bytes(),
            true,
            false,
        );
        let msg = err.to_string();
        assert!(msg.contains("内核拒绝应用规则"), "{msg}");
        assert!(msg.contains("MISSING-PROXY"), "{msg}");
        assert!(msg.contains("<app-path>"), "{msg}");
        assert!(!msg.contains("alice"), "{msg}");
        assert!(!msg.contains("secret-tok"), "{msg}");
        assert!(!msg.contains("token=hidden"), "{msg}");

        let buf = logs.lock().unwrap();
        assert!(
            buf.iter()
                .any(|line| line.starts_with("[配置校验]") && line.contains("MISSING-PROXY")),
            "{buf:?}"
        );
        let events = std::fs::read_to_string(
            root.path()
                .join(peko_client_core::support::CLIENT_EVENTS_FILE),
        )
        .unwrap();
        assert!(events.contains("validate_candidate"), "{events}");
        assert!(events.contains("application_rules"), "{events}");
        assert!(!events.contains("alice"), "{events}");
    }

    #[test]
    fn validation_failure_with_private_override_logs_sanitized_detail_and_keeps_error_contract() {
        let root = tempfile::tempdir().unwrap();
        let logs: LogBuffer = Arc::new(Mutex::new(VecDeque::new()));
        let err = handle_validation_failure(
            root.path(),
            &logs,
            "priv-secret",
            non_zero_status(),
            b"C:\\Users\\alice\\override.yaml line 12 syntax error with priv-secret",
            b"",
            false,
            true,
        );
        assert_eq!(err.to_string(), "内核拒绝全局覆写，请检查规则和规则集配置");
        let buf = logs.lock().unwrap();
        assert_eq!(buf.len(), 1);
        assert!(buf[0].contains("[配置校验]"), "{buf:?}");
        assert!(buf[0].contains("<app-path>"), "{buf:?}");
        assert!(!buf[0].contains("alice"), "{buf:?}");
        assert!(!buf[0].contains("priv-secret"), "{buf:?}");
    }

    #[tokio::test]
    async fn online_validation_context_handles_valid_rejected_and_fallback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let root = tempfile::tempdir().unwrap();
        let store = Store::at(root.path().to_path_buf()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let responses = [
                ("HTTP/1.1 204 No Content\r\n", ""),
                (
                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n",
                    r#"{"message":"bad rule at C:\\Users\\alice\\app.exe"}"#,
                ),
                ("HTTP/1.1 404 Not Found\r\n", ""),
            ];
            for (head, body) in responses {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await.unwrap();
                let payload = format!("{head}Content-Length: {}\r\n\r\n{body}", body.len());
                let _ = socket.write_all(payload.as_bytes()).await;
            }
        });

        let api = Api::new(&Settings {
            controller_port: port,
            secret: "top-secret".into(),
            ..Settings::default()
        })
        .unwrap();
        let logs: LogBuffer = Arc::new(Mutex::new(VecDeque::new()));
        let ctx = ValidationContext {
            root: root.path().to_path_buf(),
            resources: root.path().join("missing-resources"),
            runtime_dir: store.runtime(),
            secret: "top-secret".into(),
            logs: logs.clone(),
            api: Some(api),
            #[cfg(test)]
            test_validate: None,
        };

        ctx.validate_candidate("rules: ['MATCH,DIRECT']\n", &store.runtime(), false)
            .await
            .unwrap();

        let rej = ctx
            .validate_candidate(
                "local-application-rules:\n  - 'PROCESS-NAME,app.exe,DIRECT'\nrules: ['MATCH,DIRECT']\n",
                &store.runtime(),
                false,
            )
            .await
            .unwrap_err();
        let msg = rej.to_string();
        assert!(msg.contains("内核拒绝应用规则（HTTP 400）"), "{msg}");
        assert!(msg.contains("<app-path>"), "{msg}");
        assert!(!msg.contains("alice"), "{msg}");

        // 404 Unsupported falls through to meow -t, which fails on the missing core resource dir.
        let fallback_err = ctx
            .validate_candidate("rules: ['MATCH,DIRECT']\n", &store.runtime(), false)
            .await
            .unwrap_err();
        assert!(
            fallback_err.to_string().contains("内核") || fallback_err.to_string().contains("meow"),
            "{fallback_err:#}"
        );
        server.await.unwrap();
    }

    #[test]
    fn startup_stamp_matches_unchanged_inputs_and_invalidates_on_changes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().to_path_buf()).unwrap();
        let mut engine = test_support::fixture(store.clone());
        let resources = dir.path().join("resources");
        std::fs::create_dir_all(&resources).unwrap();
        let core_name = if cfg!(windows) { "meow.exe" } else { "meow" };
        let core_path = resources.join(core_name);
        std::fs::write(&core_path, b"core-v1").unwrap();
        engine.resources = resources;

        let payload = "mode: rule\nrules:\n  - MATCH,DIRECT\n";
        let stamp1 = engine.compute_startup_stamp(payload, false).unwrap();
        engine.save_startup_stamp(&stamp1);
        assert_eq!(engine.load_startup_stamp().as_ref(), Some(&stamp1));

        // Ephemeral files in runtime dir must not bust the stamp.
        std::fs::write(store.runtime().join("config.yaml"), payload).unwrap();
        std::fs::write(store.runtime().join("cache.db"), b"123").unwrap();
        assert_eq!(
            engine.compute_startup_stamp(payload, false).as_ref(),
            Some(&stamp1)
        );

        // Changing payload, private flag, rule-sets.json, runtime asset, or core invalidates it.
        assert_ne!(
            engine
                .compute_startup_stamp("mode: global\nrules:\n  - MATCH,DIRECT\n", false)
                .as_ref(),
            Some(&stamp1)
        );
        assert_ne!(
            engine.compute_startup_stamp(payload, true).as_ref(),
            Some(&stamp1)
        );
        std::fs::write(store.runtime().join("GeoSite.dat"), b"geosite-v1").unwrap();
        let stamp2 = engine.compute_startup_stamp(payload, false).unwrap();
        assert_ne!(stamp2, stamp1);
        std::fs::write(&core_path, b"core-v2-longer").unwrap();
        let stamp3 = engine.compute_startup_stamp(payload, false).unwrap();
        assert_ne!(stamp3, stamp2);

        engine.clear_startup_stamp();
        assert_eq!(engine.load_startup_stamp(), None);
    }

    #[tokio::test]
    async fn save_settings_log_level_fast_path_patches_and_falls_back_without_receipt() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().to_path_buf()).unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        std::fs::write(
            store.profile_path(&id).unwrap(),
            "rules: ['MATCH,DIRECT']\n",
        )
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = socket
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await;
            req
        });

        let mut engine = test_support::fixture_with_validator(store.clone());
        if let Some(fixture) = engine.test_desktop.as_mut() {
            fixture.running = Some(true);
        }
        engine.settings.active_profile = Some(id.clone());
        engine.settings.controller_port = port;
        engine.api = Api::new(&engine.settings).unwrap();
        engine.profiles.push(Profile {
            age_secret_key: None,
            builtin: false,
            id: id.clone(),
            name: "p".into(),
            source: String::new(),
            updated: 0,
            usage: None,
        });
        store.save_profiles(&engine.profiles).unwrap();
        store.save_settings(&engine.settings).unwrap();

        let runtime_yaml = "mixed-port: 7890\nlog-level: warning\ntun:\n  enable: false\nrules:\n  - MATCH,DIRECT\n";
        let runtime_path = store.runtime().join("config.yaml");
        std::fs::write(&runtime_path, runtime_yaml).unwrap();
        engine.set_runtime_receipt(Some(RuntimeReceipt::new(runtime_yaml, None)));

        let mut next_settings = engine.settings.clone();
        next_settings.log_level = peko_client_core::config::LogLevel::Debug;
        engine.save_settings(next_settings).await.unwrap();

        let req = server.await.unwrap();
        assert!(req.starts_with("PATCH /configs "), "{req}");
        assert!(req.contains(r#""log-level":"debug""#), "{req}");
        let saved_yaml = std::fs::read_to_string(&runtime_path).unwrap();
        assert!(saved_yaml.contains("log-level: debug"), "{saved_yaml}");

        // Without runtime_receipt (RuntimeUnconfirmed), save_settings must NOT take the PATCH shortcut.
        engine.set_runtime_receipt(None);
        let mut fallback_settings = engine.settings.clone();
        fallback_settings.log_level = peko_client_core::config::LogLevel::Error;
        // Reaches commit_profile (GET /configs on closed mock port -> error), proving it bypassed PATCH.
        assert!(engine.save_settings(fallback_settings).await.is_err());
    }

    #[test]
    fn desktop_core_command_passes_managed_desktop_without_privileges() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("data")).unwrap();
        let resources = dir.path().join("resources");
        std::fs::create_dir_all(&resources).unwrap();
        std::fs::write(resources.join(assets::CORE_EXECUTABLE), []).unwrap();
        let mut engine = test_support::fixture(store);
        engine.resources = resources;
        let command = engine.command().unwrap();
        let args: Vec<_> = command
            .as_std()
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(
            args.contains(&"--no-external-plugins".to_owned()),
            "{args:?}"
        );
        assert!(args.contains(&"--managed-desktop".to_owned()), "{args:?}");
    }

    #[test]
    fn windows_protection_tailscale_conflict_rejects_global_nrpt_and_protected_splits() {
        use peko_client_core::config::TailscaleCoexistence;
        use peko_client_core::protection::SplitDns;

        assert!(check_windows_protection_tailscale_conflict(None).is_ok());
        let clean = TailscaleCoexistence {
            interface_alias: Some("Tailscale".into()),
            split_dns: vec![SplitDns {
                domain: "corp.ts.net".into(),
                servers: vec!["100.100.100.100".parse().unwrap()],
                interface: Some("Tailscale".into()),
            }],
            ..Default::default()
        };
        assert!(check_windows_protection_tailscale_conflict(Some(&clean)).is_ok());

        let global_nrpt = TailscaleCoexistence {
            global_nrpt_override: true,
            ..clean.clone()
        };
        assert!(check_windows_protection_tailscale_conflict(Some(&global_nrpt)).is_err());

        for domain in ["claude.ai", "anthropic.com", "api.claude.ai"] {
            let overlapping = TailscaleCoexistence {
                split_dns: vec![SplitDns {
                    domain: domain.into(),
                    servers: vec!["100.100.100.100".parse().unwrap()],
                    interface: Some("Tailscale".into()),
                }],
                ..Default::default()
            };
            assert!(
                check_windows_protection_tailscale_conflict(Some(&overlapping)).is_err(),
                "expected conflict for {domain}"
            );
        }
    }
}

#[cfg(test)]
mod desktop_application_tests;
