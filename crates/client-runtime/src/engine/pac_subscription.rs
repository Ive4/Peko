//! Download and publish a PAC ruleset through the desktop owner.
use super::*;
use crate::messages;
use peko_client_core::{
    network::client_builder,
    pac_rules::{Decision, Rules, builtin_decision},
};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    future::Future,
    io::Read,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex as OwnerMutex, watch};

pub const DEFAULT_PAC_SUBSCRIPTION_URL: &str = PacSubscriptionPreset::Loyalsoldier.url();

const LIMIT: usize = 1024 * 1024;
const BROWSER_SCRIPT_LIMIT: usize = 1024 * 1024;
#[cfg(test)]
const INTERVAL: u64 = 6 * 60 * 60;
const SOURCE_FILE: &str = "pac-source.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacSubscriptionPreset {
    Loyalsoldier,
    GfwList,
}

impl PacSubscriptionPreset {
    pub fn from_key(key: &str) -> Option<Self> {
        match key {
            "loyalsoldier" => Some(Self::Loyalsoldier),
            "gfwlist" => Some(Self::GfwList),
            _ => None,
        }
    }

    pub fn from_url(url: &str) -> Option<Self> {
        [Self::Loyalsoldier, Self::GfwList]
            .into_iter()
            .find(|preset| preset.url() == url.trim())
    }

    pub const fn key(self) -> &'static str {
        match self {
            Self::Loyalsoldier => "loyalsoldier",
            Self::GfwList => "gfwlist",
        }
    }

    pub const fn url(self) -> &'static str {
        match self {
            Self::Loyalsoldier => {
                "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/proxy.txt"
            }
            Self::GfwList => "https://raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PacSource {
    #[default]
    Builtin,
    Subscription {
        #[serde(serialize_with = "serialize_url", deserialize_with = "deserialize_url")]
        url: Url,
        #[serde(default = "auto_update_default")]
        auto_update: bool,
    },
}

fn serialize_url<S: serde::Serializer>(
    url: &Url,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(url.as_str())
}

fn deserialize_url<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Url, D::Error> {
    let text = String::deserialize(deserializer)?;
    Url::parse(&text).map_err(serde::de::Error::custom)
}

fn auto_update_default() -> bool {
    true
}

impl PacSource {
    pub fn subscription(input: &str, auto_update: bool) -> Result<Self> {
        let input = input.trim();
        let input = PacSubscriptionPreset::from_key(input).map_or(input, |preset| preset.url());
        let url = Url::parse(input).context("PAC 订阅需要无凭据的 HTTPS URL")?;
        validate_url(&url)?;
        Ok(Self::Subscription { url, auto_update })
    }

    fn url(&self) -> Option<&Url> {
        match self {
            Self::Builtin => None,
            Self::Subscription { url, .. } => Some(url),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacEffective {
    #[default]
    Cached,
    Active,
    Partial,
    Unknown,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacStatus {
    pub source: PacSource,
    #[serde(default)]
    pub effective: PacEffective,
    #[serde(default)]
    pub view_revision: u64,
    pub revision: Option<String>,
    pub rules: usize,
    pub exceptions: usize,
    pub last_success_unix: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacPreview {
    pub decision: Decision,
    pub revision: Option<String>,
}

impl PacEffective {
    pub fn label(self, language: peko_client_core::config::Language) -> &'static str {
        match self {
            Self::Cached => messages::pac_effective_cached(language),
            Self::Active => messages::pac_effective_active(language),
            Self::Partial => messages::pac_effective_partial(language),
            Self::Unknown => messages::pac_effective_unknown(language),
        }
    }
}

pub fn localize_pac_error(error: &str, language: peko_client_core::config::Language) -> String {
    if language == peko_client_core::config::Language::SimplifiedChinese {
        return error.to_owned();
    }
    let mut translated = peko_client_core::error_message::localize(error, language).into_owned();
    for translation in [
        messages::pac_error_preview_partial
            as fn(peko_client_core::config::Language) -> &'static str,
        messages::pac_error_preview_unknown,
        messages::pac_error_effective_partial,
        messages::pac_error_effective_server_missing,
        messages::pac_error_effective_unknown,
        messages::pac_error_native_partial,
        messages::pac_error_preview_invalid,
        messages::pac_error_source_invalid,
        messages::pac_error_source_stale,
        messages::pac_error_download_stale,
        messages::pac_error_refresh_builtin,
        messages::pac_error_backend_unavailable,
        messages::pac_error_update_busy,
        messages::pac_error_download_failed,
        messages::pac_error_download_timeout,
        messages::pac_error_download_redirect,
        messages::pac_error_download_tls,
        messages::pac_error_download_transfer,
        messages::pac_error_download_route,
        messages::pac_error_download_http,
        messages::pac_error_input_large,
        messages::pac_error_script_large,
        messages::pac_error_disconnected,
        messages::pac_error_stopped,
        messages::pac_error_cache_unreadable,
        messages::pac_error_active_server_missing,
    ] {
        let source = translation(peko_client_core::config::Language::SimplifiedChinese);
        if translated.contains(source) {
            translated = translated.replace(source, translation(language));
        }
    }
    translated
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    source: PacSource,
    revision: Option<String>,
    last_success_unix: Option<u64>,
}

#[derive(Clone, Default)]
pub(super) struct Snapshot {
    pub(super) status: PacStatus,
    pub(super) rules: Option<Arc<Rules>>,
}

impl Snapshot {
    fn preview(&self, input: &str) -> Result<PacPreview> {
        match self.status.effective {
            PacEffective::Cached | PacEffective::Active => {}
            PacEffective::Partial => {
                bail!("部分网络服务使用不同的代理设置，无法预览单一 PAC 决策；请先检查系统代理状态")
            }
            PacEffective::Unknown => bail!("无法确认生效的 PAC，无法预览；请先检查系统代理状态"),
        }
        let input = input.trim();
        let (url, host) = preview_target(input).context("请输入有效的域名或 HTTP(S) URL")?;
        let decision = self.rules.as_ref().map_or_else(
            || builtin_decision(&host),
            |rules| rules.decide(&url, &host),
        );
        Ok(PacPreview {
            decision,
            revision: self.status.revision.clone(),
        })
    }

    pub(super) fn script(&self, port: u16) -> Result<String> {
        match &self.rules {
            Some(rules) => rules.render(port),
            None => pac::builtin_script(port),
        }
    }

    fn subscription(source: PacSource, bytes: &[u8], now: Option<u64>) -> Result<Self> {
        let rules = Rules::parse(bytes)?;
        ensure!(
            rules.render(u16::MAX)?.len() <= BROWSER_SCRIPT_LIMIT,
            "生成的 PAC 脚本超过浏览器 1 MiB 上限"
        );
        let (count, exceptions) = rules.counts();
        Ok(Self {
            status: PacStatus {
                source,
                effective: PacEffective::Cached,
                view_revision: 0,
                revision: Some(digest(bytes)),
                rules: count,
                exceptions,
                last_success_unix: now,
                last_error: None,
            },
            rules: Some(Arc::new(rules)),
        })
    }

    fn manifest(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec_pretty(&Manifest {
            source: self.status.source.clone(),
            revision: self.status.revision.clone(),
            last_success_unix: self.status.last_success_unix,
        })?)
    }

    pub(super) fn load(store: &Store) -> Self {
        let path = store.root.join(SOURCE_FILE);
        if !path.exists() {
            return Self::default();
        }
        match Self::read(store, &path) {
            Ok(snapshot) => snapshot,
            Err(_) => Self {
                status: PacStatus {
                    last_error: Some("无法读取 PAC 缓存，当前使用内置默认".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        }
    }

    fn read(store: &Store, path: &std::path::Path) -> Result<Self> {
        let meta: Manifest = serde_json::from_slice(&std::fs::read(path)?)?;
        let Some(url) = meta.source.url() else {
            return Ok(Self::default());
        };
        validate_url(url)?;
        let revision = meta.revision.context("PAC 缓存版本缺失")?;
        ensure!(
            revision.len() == 64 && revision.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "PAC 缓存版本无效"
        );
        let mut bytes = Vec::new();
        std::fs::File::open(cache_path(store, &revision))?
            .take(LIMIT as u64 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(digest(&bytes) == revision, "PAC 缓存摘要不匹配");
        Self::subscription(meta.source, &bytes, meta.last_success_unix)
    }
}

#[derive(Default)]
pub(super) struct State {
    snapshot: Snapshot,
    updates: downloads::UpdateGate,
    last_attempt: Option<u64>,
}

impl State {
    pub(super) fn load(store: &Store) -> Self {
        Self {
            snapshot: Snapshot::load(store),
            ..Default::default()
        }
    }

    pub(super) fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    pub(super) fn cancel(&self) {
        self.updates.cancel();
    }

    fn due(&self, now: u64, interval_minutes: u32) -> bool {
        if interval_minutes == 0 {
            return false;
        }
        let interval = u64::from(interval_minutes) * 60;
        matches!(
            self.snapshot.status.source,
            PacSource::Subscription {
                auto_update: true,
                ..
            }
        ) && self
            .last_attempt
            .or(self.snapshot.status.last_success_unix)
            .is_none_or(|last| now.saturating_sub(last) >= interval)
    }
}

pub(super) fn digest(bytes: &[u8]) -> String {
    peko_client_core::file_hash::hex(Sha256::digest(bytes))
}

fn cache_path(store: &Store, revision: &str) -> PathBuf {
    store
        .root
        .join("pac-cache")
        .join(revision)
        .join("pac-rules.txt")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn validate_url(url: &Url) -> Result<()> {
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none(),
        "PAC 订阅需要无凭据的 HTTPS URL"
    );
    Ok(())
}

async fn download(url: Url, ports: Option<crate::network::DownloadPorts>) -> Result<Vec<u8>> {
    download_routes(
        url,
        crate::network::available_routes(ports, "https"),
        client_builder,
    )
    .await
}

async fn download_routes(
    url: Url,
    routes: Vec<crate::network::Route>,
    client: impl Fn() -> reqwest::ClientBuilder,
) -> Result<Vec<u8>> {
    let mut last_error = anyhow::anyhow!("没有可用的 PAC 下载路由");
    for route in routes {
        let result = async {
            let client = route
                .apply(client())?
                .https_only(true)
                .referer(false)
                .timeout(Duration::from_secs(20))
                .build()?;
            let mut response = client
                .get(url.clone())
                .send()
                .await
                .map_err(request_error)?;
            request_bytes(&mut response).await
        }
        .await;
        match result {
            Ok(bytes) => return Ok(bytes),
            Err(error) => last_error = error.context(route.label),
        }
    }
    Err(last_error.context("PAC 订阅下载失败"))
}

fn request_error(error: reqwest::Error) -> anyhow::Error {
    let reason = if error.is_timeout() {
        "PAC 订阅连接超时"
    } else if error.is_redirect() {
        "PAC 订阅重定向失败，只允许 HTTPS"
    } else if error.is_connect() {
        "无法连接 PAC 订阅，请检查代理和 TLS 证书"
    } else {
        "PAC 订阅传输失败"
    };
    // Request errors can contain URLs with user-provided query tokens.
    anyhow::anyhow!(reason)
}

async fn request_bytes(response: &mut reqwest::Response) -> Result<Vec<u8>> {
    let status = response.status();
    ensure!(status.is_success(), "PAC 订阅返回 HTTP {status}");
    ensure!(
        response
            .content_length()
            .is_none_or(|length| length <= LIMIT as u64),
        "PAC 输入超过 1 MiB"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(request_error)? {
        ensure!(chunk.len() <= LIMIT - bytes.len(), "PAC 输入超过 1 MiB");
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[derive(PartialEq, Eq)]
struct NetworkState {
    running: bool,
    preferred: ProxySelection,
    owned_pac: Option<String>,
    mixed_port: u16,
}

impl NetworkState {
    fn capture(owner: &Engine) -> Result<Self> {
        let owned_pac = match platform::pac_ownership(&owner.journal())? {
            platform::PacOwnership::Off => None,
            platform::PacOwnership::Owned(url) => Some(url),
            platform::PacOwnership::Partial => {
                bail!("部分服务仍使用应用的 PAC，请重新选择代理模式")
            }
        };
        Ok(Self {
            running: owner.running(),
            preferred: owner.settings.proxy_selection(),
            owned_pac,
            mixed_port: owner.settings.mixed_port,
        })
    }
}

impl Engine {
    pub fn pac_status(&self) -> PacStatus {
        let mut status = self.effective_pac().status;
        status.view_revision = self.view_revision();
        status
    }

    pub fn preview_pac(&self, input: &str) -> Result<PacPreview> {
        self.effective_pac().preview(input)
    }

    pub(super) fn effective_pac(&self) -> Snapshot {
        let servers = self.pac_server.lock().expect("PAC server lock");
        project_effective(
            &self.pac_state.snapshot,
            &servers,
            platform::pac_ownership(&self.journal()),
        )
    }
}

fn preview_target(input: &str) -> Option<(String, String)> {
    if input.is_empty() || input.len() > 8192 || input.chars().any(char::is_whitespace) {
        return None;
    }
    let url = if let Some((_, rest)) = input.split_once("://") {
        if rest.is_empty() || rest.starts_with(['/', '?', '#']) || input.contains('\\') {
            return None;
        }
        input.to_owned()
    } else {
        if input.contains(['/', '?', '#', '@', '\\']) {
            return None;
        }
        let address = input
            .strip_prefix('[')
            .and_then(|address| address.strip_suffix(']'))
            .unwrap_or(input);
        let host = match address.parse::<std::net::Ipv6Addr>() {
            Ok(_) => format!("[{address}]"),
            Err(_) if input.contains([':', '[', ']']) => return None,
            Err(_) => input.to_owned(),
        };
        format!("https://{host}/")
    };
    let parsed = Url::parse(&url).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?.into();
    Some((url, host))
}

fn project_effective(
    cached: &Snapshot,
    servers: &pac::Servers,
    ownership: Result<platform::PacOwnership>,
) -> Snapshot {
    let (effective, message) = match ownership {
        Ok(platform::PacOwnership::Off) => return cached.clone(),
        Ok(platform::PacOwnership::Owned(url)) => {
            if let Some(snapshot) = servers.snapshot(&url) {
                let mut snapshot = snapshot.clone();
                snapshot.status.effective = PacEffective::Active;
                snapshot.status.last_error = cached.status.last_error.clone();
                return snapshot;
            }
            (PacEffective::Unknown, "系统配置的本机 PAC 服务不可用")
        }
        Ok(platform::PacOwnership::Partial) => (
            PacEffective::Partial,
            "部分网络服务使用不同的代理设置，无法确定单一 PAC 版本",
        ),
        Err(_) => (PacEffective::Unknown, "无法确认系统 PAC 状态"),
    };
    Snapshot {
        status: PacStatus {
            effective,
            source: cached.status.source.clone(),
            last_success_unix: cached.status.last_success_unix,
            last_error: Some(match &cached.status.last_error {
                Some(error) => format!("{message}：{error}"),
                None => message.into(),
            }),
            ..Default::default()
        },
        rules: None,
    }
}

pub async fn set_pac_source(
    shared: &Arc<OwnerMutex<Engine>>,
    source: PacSource,
    expected: u64,
) -> Result<PacStatus> {
    set_pac_source_cancellable(shared, source, expected, None).await
}

pub async fn refresh_pac(shared: &Arc<OwnerMutex<Engine>>) -> Result<PacStatus> {
    refresh_pac_cancellable(shared, None).await
}

#[cfg(any(test, feature = "pac-test-support"))]
#[doc(hidden)]
pub async fn refresh_pac_with_loopback_ca(
    shared: &Arc<OwnerMutex<Engine>>,
    certificate: reqwest::Certificate,
) -> Result<PacStatus> {
    change_with(shared, None, None, None, |url, ports| async move {
        ensure!(
            url.host_str() == Some("127.0.0.1"),
            "PAC fixture must use loopback"
        );
        download_routes(
            url,
            crate::network::available_routes(ports, "https"),
            || {
                reqwest::Client::builder()
                    .tls_certs_only([certificate.clone()])
                    .redirect(reqwest::redirect::Policy::none())
            },
        )
        .await
    })
    .await
}

pub(crate) async fn set_pac_source_cancellable(
    shared: &Arc<OwnerMutex<Engine>>,
    source: PacSource,
    expected: u64,
    disconnected: Option<watch::Receiver<bool>>,
) -> Result<PacStatus> {
    change_with(
        shared,
        Some((source, expected)),
        None,
        disconnected,
        download,
    )
    .await
}

pub(crate) async fn refresh_pac_cancellable(
    shared: &Arc<OwnerMutex<Engine>>,
    disconnected: Option<watch::Receiver<bool>>,
) -> Result<PacStatus> {
    change_with(shared, None, None, disconnected, download).await
}

pub(crate) async fn scheduled_refresh(
    shared: &Arc<OwnerMutex<Engine>>,
    shutdown: watch::Receiver<bool>,
) {
    let _ = change_with(shared, None, Some(now_unix()), Some(shutdown), download).await;
}

async fn change_with<F, Fut>(
    shared: &Arc<OwnerMutex<Engine>>,
    selection: Option<(PacSource, u64)>,
    scheduled: Option<u64>,
    mut disconnected: Option<watch::Receiver<bool>>,
    acquire: F,
) -> Result<PacStatus>
where
    F: FnOnce(Url, Option<crate::network::DownloadPorts>) -> Fut,
    Fut: Future<Output = Result<Vec<u8>>>,
{
    let (mut job, source, previous, generation, network, routes, cached) = {
        let mut owner = shared.lock().await;
        anyhow::ensure!(
            disconnected.as_ref().is_none_or(|signal| !*signal.borrow()),
            "请求已断开，更新已取消"
        );
        let previous = owner.pac_state.snapshot.clone();
        if disconnected.is_none() {
            disconnected = owner.shutdown_signal();
        }
        if let Some(now) = scheduled
            && !owner
                .pac_state
                .due(now, owner.settings.pac_update_interval_minutes)
        {
            return Ok(PacStatus {
                view_revision: owner.view_revision(),
                ..previous.status
            });
        }
        owner.settings.require_mutable()?;
        ensure!(
            !owner.is_remote() && !owner.exit_requested(),
            "PAC 后台不可用"
        );
        let source = if let Some((source, expected)) = &selection {
            ensure!(
                owner.view_revision() == *expected,
                "PAC 设置已变更，请刷新后重试"
            );
            if let Some(url) = source.url() {
                validate_url(url)?;
            }
            owner.pac_state.cancel();
            owner.pac_state.updates = Default::default();
            source.clone()
        } else {
            ensure!(
                previous.status.source.url().is_some(),
                "当前使用内置 PAC，未配置订阅"
            );
            previous.status.source.clone()
        };
        let job = owner.pac_state.updates.begin("PAC 订阅正在更新，请稍候")?;
        let network = NetworkState::capture(&owner)?;
        let routes = network.running.then_some(owner.settings.download_ports());
        let cached = selection.is_some() && source.url() == previous.status.source.url();
        if selection.is_none() {
            owner.pac_state.last_attempt = Some(scheduled.unwrap_or_else(now_unix));
        }
        (
            job,
            source,
            previous,
            owner.view_revision(),
            network,
            routes,
            cached,
        )
    };
    let prepared = match source.url().filter(|_| !cached) {
        Some(url) => job
            .download(acquire(url.clone(), routes), &mut disconnected)
            .await
            .and_then(|bytes| {
                let snapshot = Snapshot::subscription(source, &bytes, Some(now_unix()))?;
                Ok((snapshot, Some(bytes)))
            }),
        None if cached => {
            let mut snapshot = previous.clone();
            snapshot.status.source = source;
            Ok((snapshot, None))
        }
        None => Ok((Snapshot::default(), None)),
    };

    let mut owner = shared.lock().await;
    let check_current = |owner: &Engine| -> Result<()> {
        job.ensure_current(&disconnected)?;
        owner.settings.require_mutable()?;
        ensure!(
            !owner.exit_requested()
                && owner.view_revision() == generation
                && owner.pac_state.snapshot.status.source == previous.status.source
                && network == NetworkState::capture(owner)?,
            "PAC 下载期间网络或设置已变更，请重试"
        );
        Ok(())
    };
    check_current(&owner)?;
    let result = match prepared {
        Ok((snapshot, bytes)) => {
            install(&mut owner, snapshot, bytes, &network, check_current).await
        }
        Err(error) => Err(error),
    };
    if let Err(error) = result {
        owner.pac_state.snapshot.status.last_error = Some(format!("{error:#}"));
        return Err(error);
    }
    Ok(owner.pac_status())
}

async fn install(
    owner: &mut Engine,
    mut snapshot: Snapshot,
    bytes: Option<Vec<u8>>,
    network: &NetworkState,
    check_current: impl Fn(&Engine) -> Result<()>,
) -> Result<()> {
    snapshot.status.last_error = None;
    let previous = owner.pac_state.snapshot.status.revision.as_deref();
    let revision = snapshot.status.revision.as_deref();
    let staged = match (revision, bytes) {
        (Some(revision), Some(bytes)) => {
            let path = cache_path(&owner.store, revision);
            atomic_write(&path, &bytes)?;
            (Some(revision) != previous).then_some(path)
        }
        _ => None,
    };
    let result = publish(owner, &snapshot, network, check_current).await;
    if result.is_ok() {
        if let Some(previous) = previous.filter(|previous| Some(*previous) != revision) {
            remove_cache(&cache_path(&owner.store, previous));
        }
        if owner.pac_state.snapshot.status.source.url() != snapshot.status.source.url() {
            owner.pac_state.last_attempt = None;
        }
        owner.pac_state.snapshot = snapshot;
        owner.invalidate_views();
    } else if let Some(path) = staged {
        remove_cache(&path);
    }
    result
}

fn remove_cache(path: &std::path::Path) {
    if std::fs::remove_file(path).is_ok()
        && let Some(parent) = path.parent()
    {
        let _ = std::fs::remove_dir(parent);
    }
}

async fn publish(
    owner: &Engine,
    snapshot: &Snapshot,
    network: &NetworkState,
    check_current: impl Fn(&Engine) -> Result<()>,
) -> Result<()> {
    let manifest = snapshot.manifest()?;
    let publish = || atomic_write(&owner.store.root.join(SOURCE_FILE), &manifest);
    let Some(old_url) = &network.owned_pac else {
        check_current(owner)?;
        return publish();
    };
    check_current(owner)?;
    let script = snapshot.script(network.mixed_port)?;
    let revision = digest(script.as_bytes());
    {
        let mut servers = owner.pac_server.lock().expect("PAC server lock");
        ensure!(servers.contains(old_url), "当前 PAC 服务已不可用");
        if servers.matches(old_url, &revision) {
            let result = publish();
            if result.is_ok() {
                servers.commit_snapshot(old_url, snapshot.clone());
            }
            return result;
        }
    }
    let candidate = pac::Server::start_ready(script, &revision, snapshot.clone()).await?;
    check_current(owner)?;
    let journal = owner.journal();
    let mut servers = owner.pac_server.lock().expect("PAC server lock");
    servers.select(old_url)?;
    servers.replace(
        candidate,
        |old, new| platform::replace_pac(&journal, old, new),
        publish,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::test_support::fixture;
    use tokio::sync::oneshot;

    const GOOD: &[u8] = b"[AutoProxy 0.2.9]\n||example.test\n@@||local.example.test";

    fn source(path: &str, auto_update: bool) -> PacSource {
        PacSource::Subscription {
            url: Url::parse(&format!("https://fixture.invalid/{path}")).unwrap(),
            auto_update,
        }
    }

    async fn select(shared: &Arc<OwnerMutex<Engine>>, source: PacSource) -> PacStatus {
        let generation = shared.lock().await.view_revision();
        change_with(
            shared,
            Some((source, generation)),
            None,
            None,
            |_, _| async { Ok(GOOD.to_vec()) },
        )
        .await
        .unwrap()
    }

    #[test]
    fn pac_preview_preserves_http_paths_and_uses_https_root_for_domains() {
        let snapshot = Snapshot::subscription(
            source("target", true),
            b"[AutoProxy 0.2.9]\n|https://path.example.test/private/*\n||proxy.example.test\n@@||direct.proxy.example.test",
            Some(100),
        ).unwrap();
        for (input, expected) in [
            ("path.example.test", Decision::Direct),
            ("https://path.example.test/private/file", Decision::Proxy),
            ("http://path.example.test/private/file", Decision::Direct),
            (
                "https://direct.proxy.example.test/private/file",
                Decision::Direct,
            ),
            ("proxy.example.test.", Decision::Proxy),
            (
                "https://example.test/?path=proxy.example.test",
                Decision::Direct,
            ),
            ("[::1]", Decision::Direct),
        ] {
            assert_eq!(
                snapshot.preview(input).unwrap().decision,
                expected,
                "{input}"
            );
        }
        for input in [
            "",
            "file:///rules",
            "example.test:443",
            "example.test/path",
            "https:///example.test",
        ] {
            assert!(snapshot.preview(input).is_err(), "{input}");
        }
    }

    #[tokio::test]
    async fn pac_refresh_effective_status_distinguishes_mixed_routes_from_off() {
        let cached = Snapshot::subscription(source("previous", true), GOOD, Some(100)).unwrap();
        let candidate = Snapshot::subscription(
            source("candidate", true),
            b"[AutoProxy 0.2.9]\n||other.test",
            Some(200),
        )
        .unwrap();
        let mut servers = pac::Servers::default();
        let old = pac::Server::start_ready(cached.script(7890).unwrap(), "old", cached.clone())
            .await
            .unwrap();
        let old_url = old.url().to_owned();
        servers.start(old);
        let new =
            pac::Server::start_ready(candidate.script(7890).unwrap(), "new", candidate.clone())
                .await
                .unwrap();
        let new_url = new.url().to_owned();
        assert!(
            servers
                .replace(
                    new,
                    |_, _| anyhow::bail!("split native services"),
                    || Ok(())
                )
                .is_err()
        );

        let mixed = project_effective(&cached, &servers, Ok(platform::PacOwnership::Partial));
        assert_eq!(mixed.status.effective, PacEffective::Partial);
        assert_eq!(mixed.status.revision, None);
        assert_eq!((mixed.status.rules, mixed.status.exceptions), (0, 0));
        assert!(mixed.rules.is_none());
        assert!(mixed.status.last_error.is_some());
        let mixed_error = mixed.preview("example.test").unwrap_err().to_string();
        assert!(mixed_error.contains("请先检查系统代理状态"));
        assert!(servers.contains(&old_url) && servers.contains(&new_url));

        let active = project_effective(
            &cached,
            &servers,
            Ok(platform::PacOwnership::Owned(new_url)),
        );
        assert_eq!(active.status.effective, PacEffective::Active);
        assert_eq!(active.status.revision, candidate.status.revision);
        let preview = active.preview("https://example.test/path").unwrap();
        assert_eq!(preview.decision, Decision::Direct);
        assert_eq!(preview.revision, candidate.status.revision);
        let offline = project_effective(&cached, &servers, Ok(platform::PacOwnership::Off));
        assert_eq!(offline.status.effective, PacEffective::Cached);
        assert_eq!(offline.status.revision, cached.status.revision);
        let unknown = project_effective(
            &cached,
            &servers,
            Err(anyhow::anyhow!("native read failed")),
        );
        assert_eq!(unknown.status.effective, PacEffective::Unknown);
        assert!(unknown.status.revision.is_none());
        assert!(unknown.rules.is_none());
        assert!(unknown.preview("example.test").is_err());
    }

    #[tokio::test]
    async fn pac_domain_subscription_persists_and_an_oversize_refresh_keeps_it() {
        use std::fmt::Write as _;

        let root = tempfile::tempdir().unwrap();
        let store = Store::at(root.path().to_owned()).unwrap();
        let shared = Arc::new(OwnerMutex::new(fixture(store.clone())));
        let generation = shared.lock().await.view_revision();
        let source = PacSource::subscription("loyalsoldier", true).unwrap();
        let good = b"payload:\n  - 'single.example.test'\n  - '+.proxy.example.test'\n";
        let before = change_with(
            &shared,
            Some((source.clone(), generation)),
            None,
            None,
            |url, _| async move {
                assert_eq!(url.as_str(), DEFAULT_PAC_SUBSCRIPTION_URL);
                Ok(good.to_vec())
            },
        )
        .await
        .unwrap();
        assert_eq!((before.rules, before.exceptions), (2, 0));
        let reloaded = Snapshot::load(&store);
        assert_eq!(reloaded.status.source, source);
        assert_eq!(reloaded.status.revision, before.revision);
        assert_eq!(
            reloaded.preview("a.proxy.example.test").unwrap().decision,
            Decision::Proxy
        );
        assert_eq!(
            reloaded.preview("a.single.example.test").unwrap().decision,
            Decision::Direct
        );

        let mut oversized = "[AutoProxy 0.2.9]\n".to_owned();
        for index in 0..24_000 {
            writeln!(&mut oversized, "||{index}.example.test").unwrap();
        }
        assert!(oversized.len() <= LIMIT);
        let manifest = std::fs::read(root.path().join(SOURCE_FILE)).unwrap();
        let error = change_with(&shared, None, None, None, |_, _| async {
            Ok(oversized.into_bytes())
        })
        .await
        .unwrap_err();
        assert!(error.to_string().contains("1 MiB"));
        let after = shared.lock().await.pac_status();
        assert_eq!(after.source, before.source);
        assert_eq!(after.revision, before.revision);
        assert_eq!(after.last_success_unix, before.last_success_unix);
        assert_eq!(
            std::fs::read(root.path().join(SOURCE_FILE)).unwrap(),
            manifest
        );
    }

    #[tokio::test]
    async fn pac_refresh_preserves_cache_on_error_and_stale_download() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::at(root.path().to_owned()).unwrap();
        let shared = Arc::new(OwnerMutex::new(fixture(store.clone())));
        let generation = shared.lock().await.view_revision();
        assert!(
            change_with(
                &shared,
                Some((source("not-available", true), generation)),
                None,
                None,
                |_, _| async { anyhow::bail!("HTTP 503") }
            )
            .await
            .is_err()
        );
        assert_eq!(shared.lock().await.pac_status().source, PacSource::Builtin);
        assert!(!root.path().join(SOURCE_FILE).exists());

        let before = select(&shared, source("first", true)).await;
        let cache = cache_path(&store, before.revision.as_deref().unwrap());
        assert_eq!(before.rules, 2);
        assert_eq!(before.exceptions, 1);
        assert_eq!(std::fs::read(&cache).unwrap(), GOOD);
        assert!(
            change_with(&shared, None, None, None, |_, _| async {
                Ok(b"<html>bad format</html>".to_vec())
            })
            .await
            .is_err()
        );
        let failed = shared.lock().await.pac_status();
        assert_eq!(failed.revision, before.revision);
        assert_eq!(failed.last_success_unix, before.last_success_unix);
        assert_eq!(failed.source, before.source);
        assert!(failed.last_error.is_some());
        let preview = shared
            .lock()
            .await
            .preview_pac("https://local.example.test/private")
            .unwrap();
        assert_eq!(preview.decision, Decision::Direct);
        assert_eq!(preview.revision, failed.revision);
        assert_eq!(failed.exceptions, 1);
        assert_eq!(
            Snapshot::load(&store).status,
            PacStatus {
                view_revision: 0,
                ..before.clone()
            }
        );

        for scenario in [
            "different source",
            "protection",
            "port",
            "stop",
            "shutdown",
            "old generation",
        ] {
            let (started, ready) = oneshot::channel();
            let (finish, resume) = oneshot::channel();
            let (shutdown, signal) = watch::channel(false);
            let owner = shared.clone();
            let stale = tokio::spawn(async move {
                change_with(&owner, None, None, Some(signal), |_, _| async {
                    started.send(()).unwrap();
                    let _ = resume.await;
                    Ok(b"[AutoProxy 0.2.9]\n||replacement.test".to_vec())
                })
                .await
            });
            ready.await.unwrap();
            {
                let mut owner = shared.try_lock().expect("PAC download held the owner lock");
                match scenario {
                    "protection" => {
                        use crate::claude_check::protection::{Previous, Protection};
                        owner.settings.claude_protection = Some(Arc::new(Protection::new(
                            "fixture".into(),
                            "fixture".into(),
                            Previous {
                                mode: "rule".into(),
                                proxy_mode: ProxyMode::Pac,
                                selectors: Default::default(),
                            },
                        )));
                    }
                    "port" => owner.settings.mixed_port += 1,
                    "stop" => owner.stop().await.unwrap(),
                    "shutdown" => {
                        shutdown.send_replace(true);
                    }
                    "old generation" => owner.invalidate_views(),
                    _ => {}
                }
            }
            if scenario == "different source" {
                select(&shared, source("different", true)).await;
            }
            let _ = finish.send(());
            assert!(stale.await.unwrap().is_err(), "{scenario}");
            let mut owner = shared.lock().await;
            owner.settings.claude_protection = None;
            assert_eq!(std::fs::read(&cache).unwrap(), GOOD);
            assert_eq!(owner.pac_status().revision, before.revision, "{scenario}");
            assert_eq!(owner.pac_status().source, source("different", true));
        }
    }

    #[tokio::test]
    async fn pac_refresh_schedules_one_attempt_per_interval_and_respects_opt_out() {
        let root = tempfile::tempdir().unwrap();
        let shared = Arc::new(OwnerMutex::new(fixture(
            Store::at(root.path().to_owned()).unwrap(),
        )));
        let initial = select(&shared, source("timer", true)).await;
        let due = initial.last_success_unix.unwrap() + INTERVAL;
        let (started, ready) = oneshot::channel();
        let (finish, resume) = oneshot::channel();
        let owner = shared.clone();
        let early = change_with(&shared, None, Some(due - 1), None, |_, _| async {
            panic!("scheduled PAC refresh started early")
        })
        .await
        .unwrap();
        assert_eq!(early, initial);
        let update = tokio::spawn(async move {
            change_with(&owner, None, Some(due), None, |_, _| async {
                started.send(()).unwrap();
                resume.await.unwrap();
                anyhow::bail!("HTTP 503")
            })
            .await
        });
        ready.await.unwrap();
        assert!(
            change_with(&shared, None, None, None, |_, _| async {
                panic!("manual PAC refresh started during scheduled update")
            })
            .await
            .is_err()
        );
        finish.send(()).unwrap();
        assert!(update.await.unwrap().is_err());
        let skipped = change_with(
            &shared,
            None,
            Some(due + INTERVAL - 1),
            None,
            |_, _| async { panic!("PAC refresh retried a failed due window") },
        )
        .await
        .unwrap();
        assert_eq!(skipped.revision, initial.revision);
        assert!(skipped.last_error.is_some());
        let disabled = select(&shared, source("timer", false)).await;
        assert_eq!(disabled.last_success_unix, initial.last_success_unix);
        let after = change_with(&shared, None, Some(due + INTERVAL), None, |_, _| async {
            panic!("PAC refresh ignored auto-update opt-out")
        })
        .await
        .unwrap();
        assert_eq!(after, disabled);
    }

    #[tokio::test]
    async fn pac_refresh_reuses_url_for_identical_script_and_preserves_manifest() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::at(root.path().to_owned()).unwrap();
        let shared = Arc::new(OwnerMutex::new(fixture(store.clone())));
        let before = select(&shared, source("original", true)).await;
        let mut owner = shared.lock().await;
        let manifest = store.root.join(SOURCE_FILE);
        let snapshot = owner.pac_state.snapshot().clone();
        let port = owner.settings.mixed_port;
        let script = snapshot.script(port).unwrap();
        let revision = digest(script.as_bytes());
        let server = pac::Server::start(script, &revision).unwrap();
        let url = server.url().to_owned();
        owner.pac_server.lock().unwrap().start(server);
        let network = NetworkState {
            running: true,
            preferred: ProxySelection::from_legacy(ProxyMode::Pac),
            owned_pac: Some(url.clone()),
            mixed_port: port,
        };

        let changed =
            Snapshot::subscription(source("new", true), GOOD, before.last_success_unix).unwrap();
        install(&mut owner, changed, Some(GOOD.to_vec()), &network, |_| {
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(Snapshot::load(&store).status.source, source("new", true));
        assert!(owner.pac_server.lock().unwrap().matches(&url, &revision));
        assert!(!owner.pac_server.lock().unwrap().has_retained());
        assert!(
            !owner.journal().exists(),
            "publishing an identical script must not call native replacement"
        );

        let durable = std::fs::read(&manifest).unwrap();
        let saved = store.root.join("saved-pac-source.json");
        std::fs::rename(&manifest, &saved).unwrap();
        std::fs::create_dir(&manifest).unwrap();
        let changed =
            Snapshot::subscription(source("rejected", true), GOOD, before.last_success_unix)
                .unwrap();
        assert!(
            install(&mut owner, changed, Some(GOOD.to_vec()), &network, |_| Ok(
                ()
            ))
            .await
            .is_err()
        );
        std::fs::remove_dir(&manifest).unwrap();
        std::fs::rename(&saved, &manifest).unwrap();
        assert_eq!(std::fs::read(&manifest).unwrap(), durable);
        assert_eq!(Snapshot::load(&store).status.source, source("new", true));
        assert_eq!(owner.pac_status().source, source("new", true));
        assert!(owner.pac_server.lock().unwrap().matches(&url, &revision));
    }

    #[tokio::test]
    async fn pac_refresh_uses_validated_https_and_limits_both_body_framings() {
        let (Ok(origin), Ok(certificate)) = (
            std::env::var("COR_PAC_HTTPS_FIXTURE_ORIGIN"),
            std::env::var("COR_PAC_HTTPS_FIXTURE_CERT"),
        ) else {
            eprintln!("PAC HTTPS fixture unavailable");
            return;
        };
        let origin = Url::parse(&origin).unwrap();
        let certificate =
            reqwest::Certificate::from_pem(&std::fs::read(certificate).unwrap()).unwrap();
        let direct = || {
            vec![crate::network::Route {
                label: "fixture",
                proxy: None,
            }]
        };
        let client = || client_builder().tls_certs_merge([certificate.clone()]);
        let raw = download_routes(origin.join("good").unwrap(), direct(), client)
            .await
            .unwrap();
        let accepted = Snapshot::subscription(source("https", true), &raw, None).unwrap();
        assert_eq!(accepted.status.rules, 2);
        for path in ["declared", "chunked"] {
            let error = download_routes(origin.join(path).unwrap(), direct(), client)
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains("1 MiB"), "{path}: {error:#}");
        }
        let unavailable = download_routes(origin.join("unavailable").unwrap(), direct(), client)
            .await
            .unwrap_err();
        assert!(format!("{unavailable:#}").contains("503"));
        let downgrade = download_routes(origin.join("downgrade").unwrap(), direct(), client)
            .await
            .unwrap_err();
        assert!(format!("{downgrade:#}").contains("只允许 HTTPS"));
        assert!(
            download_routes(origin.join("good").unwrap(), direct(), client_builder)
                .await
                .is_err()
        );

        let root = tempfile::tempdir().unwrap();
        let shared = Arc::new(OwnerMutex::new(fixture(
            Store::at(root.path().to_owned()).unwrap(),
        )));
        let expected = shared.lock().await.view_revision();
        let source = PacSource::subscription(origin.join("good").unwrap().as_str(), false).unwrap();
        let initial = change_with(
            &shared,
            Some((source, expected)),
            None,
            None,
            |_, _| async { Ok(b"[AutoProxy 0.2.9]\n||initial.test".to_vec()) },
        )
        .await
        .unwrap();
        let refreshed = refresh_pac_with_loopback_ca(&shared, certificate)
            .await
            .unwrap();
        assert_ne!(refreshed.revision, initial.revision);
        assert_eq!(refreshed.revision, accepted.status.revision);
        assert!(refresh_pac(&shared).await.is_err());
        let retained = shared.lock().await.pac_status();
        assert_eq!(retained.revision, refreshed.revision);
        assert!(retained.last_error.is_some());
    }
}
