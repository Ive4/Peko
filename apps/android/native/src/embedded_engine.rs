//! Minimal embedded Meow engine for Android.
use anyhow::{Context, Result, anyhow, bail, ensure};
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{DefaultBodyLimit, State},
    http::{Method, Request, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use base64::Engine as _;
use dashmap::DashMap;
use meow_api::{
    log_stream::LogMessage,
    routes::{AppState, DnsServerHandle},
};
use meow_common::ProcessLookupMode;
use meow_config::{ListenerSpec, NamedListener};
use meow_listener::{ListenerTasks, ShadowsocksListener, SnifferRuntime, SsObfsMode};
use meow_tunnel::Tunnel;
use parking_lot::RwLock;
use serde_json::{Value, json};
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock},
};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{Mutex, broadcast},
    task::JoinHandle,
};
use tower::ServiceExt;

const MAX_CONFIG_BYTES: u64 = 128 * 1024 * 1024;

static RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("android core runtime")
});

pub(crate) fn runtime() -> &'static tokio::runtime::Runtime {
    &RUNTIME
}

pub(crate) fn prepare() {
    meow_common::process_lookup::enable_inbound_process_info();
}

pub(crate) struct Engine {
    pub state: Arc<AppState>,
    router: Router,
    home: PathBuf,
    tasks: Mutex<Tasks>,
}

#[derive(Default)]
struct Tasks(Vec<JoinHandle<()>>, ListenerTasks);

impl Tasks {
    async fn stop(mut self) {
        for task in &self.0 {
            task.abort();
        }
        for task in std::mem::take(&mut self.0) {
            let _ = task.await;
        }
        self.1.shutdown().await;
    }
}

impl Drop for Tasks {
    fn drop(&mut self) {
        self.1.cancel();
        for task in &self.0 {
            task.abort();
        }
    }
}

fn process_lookup_mode(document: &Value) -> Result<ProcessLookupMode> {
    match document.get("find-process-mode").and_then(Value::as_str) {
        None | Some("strict") => Ok(ProcessLookupMode::Strict),
        Some("off") => Ok(ProcessLookupMode::Off),
        Some("always") => Ok(ProcessLookupMode::Always),
        Some(value) => bail!("Invalid find-process-mode: {value}"),
    }
}

impl Engine {
    pub(crate) async fn create(
        document: &Value,
        home: &Path,
        logs: broadcast::Sender<LogMessage>,
    ) -> Result<Arc<Self>> {
        let process_lookup = process_lookup_mode(document)?;
        meow_common::home_dir::set_home_dir(home.to_owned());
        meow_config::set_external_plugins_allowed(false);
        let raw = meow_config::parse_raw_yaml(&engine_yaml(document.clone(), home)?)?;
        let config = meow_config::build_config(raw, Some(home)).await?;
        let tunnel = Tunnel::new_with_slot(Arc::clone(&config.dns.resolver_slot));
        tunnel.set_http_actions(Arc::clone(&config.http_actions));
        tunnel.set_dialer_registry(config.provider_dialer_registry.clone());
        tunnel.set_mode(config.general.mode);
        tunnel.set_connection_notes(config.general.connection_notes);
        tunnel.set_tcp_idle_timeout(config.general.tcp_idle_timeout);
        tunnel.set_process_lookup_mode(process_lookup);
        tunnel.update_routing_with_local_applications(
            config.proxies,
            config.rules,
            config.sub_rules,
            config.dialer_registry,
            config.local_application_rules,
        );
        tunnel.spawn_background_tasks();
        meow_common::set_host_resolver(Arc::new(
            meow_dns::ResolverHostHook::new_with_proxy_resolver(
                Arc::clone(&config.dns.resolver),
                config.dns.proxy_resolver.clone(),
            ),
        ));
        let proxy_providers = Arc::new(
            config
                .proxy_providers
                .into_iter()
                .collect::<DashMap<_, _>>(),
        );
        let rule_providers = Arc::new(RwLock::new(config.rule_providers));
        let rule_refresh =
            Arc::new(meow_config::rule_provider_refresh::RefreshSupervisor::default());
        let proxy_refresh = Arc::new(
            meow_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor::default(),
        );
        meow_config::proxy_provider::spawn_deferred_initial_fetches(&proxy_providers);
        rule_refresh.reconcile(&rule_providers);
        proxy_refresh.reconcile(&proxy_providers, config.raw.proxy_providers.as_ref());
        tunnel.reconcile_health_checks(&meow_config::extract_health_check_specs(
            config.raw.proxy_groups.as_deref().unwrap_or(&[]),
            config.raw.default_delay_timeout(),
        ));
        let state = Arc::new(AppState {
            tunnel,
            secret: None,
            config_path: Some(home.join("config.yaml").to_string_lossy().into()),
            raw_config: Arc::new(RwLock::new(config.raw)),
            disk_baseline: Default::default(),
            log_tx: logs,
            ntp_reconcile: None,
            proxy_providers,
            provider_dialer_registry: config.provider_dialer_registry,
            rule_providers,
            rule_provider_refresh: rule_refresh,
            proxy_provider_refresh: proxy_refresh,
            listeners: config.listeners.named,
            external_ui: config
                .api
                .external_ui
                .filter(|dir| dir.is_dir())
                .map(|root| meow_api::ExternalUiConfig {
                    root,
                    default_subdir: config
                        .api
                        .external_ui_name
                        .filter(|s| !s.is_empty())
                        .filter(|s| meow_config::validate_external_ui_name(Some(s)).is_ok()),
                }),
            traffic_feed: Default::default(),
            dns_server: Arc::new(RwLock::new(None)),
            ui_storage: Default::default(),
            cors: config.api.cors,
            lan_acl_slot: config.listeners.lan_acl_slot,
            listener_gate: None,
        });
        let router = meow_api::routes::create_router(Arc::clone(&state))
            .layer(DefaultBodyLimit::max(MAX_CONFIG_BYTES as usize));
        Ok(Arc::new(Self {
            state,
            router,
            home: home.to_owned(),
            tasks: Mutex::new(Tasks::default()),
        }))
    }

    async fn api(&self, method: &str, path: &str, body: Value) -> Result<Value> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json");
        if let Some(secret) = &self.state.secret {
            request = request.header("authorization", format!("Bearer {secret}"));
        }
        let bytes = if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&body)?
        };
        let response = self
            .router
            .clone()
            .oneshot(request.body(Body::from(bytes))?)
            .await?;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 64 * 1024 * 1024).await?;
        if !status.is_success() {
            bail!(
                "meow-rs {method} {path}: {}",
                String::from_utf8_lossy(&bytes)
            );
        }
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes).context("Decode meow-rs response")
    }

    pub(crate) async fn reload(&self, document: &Value) -> Result<()> {
        let process_lookup = process_lookup_mode(document)?;
        let mut routing = document.clone();
        routing["tun"] = json!({"enable": false});
        let yaml = engine_yaml(routing, &self.home)?;
        let payload = base64::engine::general_purpose::STANDARD.encode(yaml);
        self.api("PUT", "/configs", json!({"payload": payload}))
            .await?;
        self.state.tunnel.set_process_lookup_mode(process_lookup);
        Ok(())
    }

    pub(crate) async fn start_listeners(&self, document: &Value) -> Result<()> {
        let mut raw = meow_config::parse_raw_yaml(&serde_saphyr::to_string(document)?)?;
        let named = meow_config::resolve_named_listeners(&raw)?;
        let auth = listener_auth(&raw)?;
        let strict = raw.strict.replace(true);
        let sniffer_config = meow_config::sniffer_config_from_raw(&raw)?;
        raw.strict = strict;
        let mut staged = Tasks::default();
        let result = async {
            let sniffer = Arc::new(
                SnifferRuntime::new(sniffer_config).with_address_rule_lookup(
                    meow_config::sniffer_rule_set_lookup(Arc::clone(&self.state.rule_providers)),
                ),
            );
            for listener in named {
                let task = Self::bind_listener(
                    &self.state.tunnel,
                    listener,
                    Arc::clone(&sniffer),
                    Arc::clone(&auth),
                    &raw,
                    &staged.1,
                )
                .await?;
                staged.0.push(task);
            }
            if let Some(address) = raw
                .dns
                .as_ref()
                .filter(|dns| dns.enable == Some(true))
                .and_then(|dns| dns.listen.as_deref())
                .filter(|s| !s.is_empty())
            {
                let address = address.parse()?;
                if self.state.dns_server.read().is_none() {
                    let server = meow_dns::DnsServer::new(self.state.tunnel.resolver(), address);
                    let resolver_slot = server.resolver_slot();
                    let bound = server.bind().await?;
                    let socket = bound.socket_weak();
                    let task = tokio::spawn(async move {
                        if let Err(error) = bound.run().await {
                            tracing::error!("DNS listener failed: {error}");
                        }
                    });
                    *self.state.dns_server.write() = Some(DnsServerHandle {
                        listen: address,
                        task,
                        resolver_slot,
                        socket: Some(socket),
                    });
                }
            }
            if let Some(address) = raw.external_controller.as_deref().filter(|s| !s.is_empty()) {
                ensure!(
                    raw.secret.as_ref().is_some_and(|secret| !secret.is_empty()),
                    "External controller requires a secret"
                );
                let socket = TcpListener::bind(address).await?;
                let state = &self.state;
                let external = Arc::new(AppState {
                    tunnel: state.tunnel.clone(),
                    secret: raw.secret.clone(),
                    config_path: state.config_path.clone(),
                    raw_config: Arc::clone(&state.raw_config),
                    disk_baseline: Arc::clone(&state.disk_baseline),
                    log_tx: state.log_tx.clone(),
                    ntp_reconcile: None,
                    proxy_providers: Arc::clone(&state.proxy_providers),
                    provider_dialer_registry: state.provider_dialer_registry.clone(),
                    rule_providers: Arc::clone(&state.rule_providers),
                    rule_provider_refresh: Arc::clone(&state.rule_provider_refresh),
                    proxy_provider_refresh: Arc::clone(&state.proxy_provider_refresh),
                    listeners: state.listeners.clone(),
                    external_ui: state.external_ui.clone(),
                    traffic_feed: Default::default(),
                    dns_server: Arc::clone(&state.dns_server),
                    ui_storage: state.ui_storage.clone(),
                    cors: state.cors.clone(),
                    lan_acl_slot: state.lan_acl_slot.clone(),
                    listener_gate: state.listener_gate,
                });
                let secret = external.secret.clone().unwrap_or_default();
                let router = meow_api::routes::create_router(external).layer(
                    middleware::from_fn_with_state(secret, reject_controller_config_mutation),
                );
                staged.0.push(tokio::spawn(async move {
                    if let Err(error) = axum::serve(socket, router).await {
                        tracing::error!("Controller failed: {error}");
                    }
                }));
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            staged.stop().await;
            self.stop_listeners().await;
            return Err(error);
        }
        *self.tasks.lock().await = staged;
        *self.state.raw_config.write() = raw;
        Ok(())
    }

    async fn bind_listener(
        tunnel: &Tunnel,
        listener: NamedListener,
        sniffer: Arc<SnifferRuntime>,
        auth: Arc<meow_common::AuthConfig>,
        raw: &meow_config::raw::RawConfig,
        scope: &ListenerTasks,
    ) -> Result<JoinHandle<()>> {
        let address = SocketAddr::new(listener.listen.parse()?, listener.port);
        if let ListenerSpec::TProxy {
            sni,
            firewall,
            udp,
            udp_timeout,
            transparent,
        } = listener.spec
        {
            let socket = meow_listener::tproxy::bind_tcp(address, transparent)
                .map_err(|error| anyhow!("{error}"))?;
            let bound = socket.local_addr()?;
            let proxy = meow_listener::TProxyListener::new(
                tunnel.clone(),
                bound,
                sni,
                raw.routing_mark,
                listener.name,
            )
            .with_sniffer(sniffer)
            .with_max_connections(listener.max_connections)
            .with_firewall(firewall)
            .with_udp(udp, std::time::Duration::from_secs(udp_timeout))
            .with_transparent(transparent)
            .with_route_override(listener.route_override);
            let proxy = proxy.prepare(bound).await.map_err(|e| anyhow!("{e}"))?;
            return Ok(scope.spawn(async move {
                if let Err(error) = proxy.run_on(socket).await {
                    tracing::error!("Transparent listener failed: {error}");
                }
            }));
        }
        let socket = TcpListener::bind(address).await?;
        let tunnel = tunnel.clone();
        match listener.spec {
            ListenerSpec::Shadowsocks(ref spec) => {
                let obfs = spec.simple_obfs.as_ref().map(|obfs| match obfs.mode {
                    meow_config::ObfsMode::Http => SsObfsMode::Http,
                    meow_config::ObfsMode::Tls => SsObfsMode::Tls,
                });
                let proxy = ShadowsocksListener::new(
                    tunnel,
                    address,
                    listener.name.clone(),
                    &spec.cipher,
                    &spec.password,
                    spec.udp,
                    obfs,
                )
                .map_err(|e| anyhow!("{e}"))?
                .with_max_connections(listener.max_connections);
                let udp = proxy
                    .bind_udp(socket.local_addr()?)
                    .await
                    .map_err(|e| anyhow!("{e}"))?;
                Ok(scope.spawn(async move {
                    if let Err(error) = proxy.run_on_udp(socket, udp).await {
                        tracing::error!("Shadowsocks listener failed: {error}");
                    }
                }))
            }
            ListenerSpec::Mixed | ListenerSpec::Http | ListenerSpec::Socks5 => {
                let mixed = matches!(listener.spec, ListenerSpec::Mixed);
                let clients = scope.clone();
                Ok(scope.spawn(async move {
                    let slots = Arc::new(tokio::sync::Semaphore::new(
                        if listener.max_connections == 0 {
                            tokio::sync::Semaphore::MAX_PERMITS
                        } else {
                            listener
                                .max_connections
                                .min(tokio::sync::Semaphore::MAX_PERMITS)
                        },
                    ));
                    let mut backoff = meow_common::ErrorBackoff::new();
                    loop {
                        let Ok(permit) = Arc::clone(&slots).acquire_owned().await else {
                            break;
                        };
                        let (stream, source) = match socket.accept().await {
                            Ok(connection) => {
                                backoff.succeeded();
                                connection
                            }
                            Err(error) => {
                                drop(permit);
                                if backoff.failed(&error).await {
                                    tracing::error!("Proxy listener accept failed: {error}");
                                }
                                continue;
                            }
                        };
                        let tunnel = tunnel.clone();
                        let sniffer = Arc::clone(&sniffer);
                        let auth = Arc::clone(&auth);
                        let listener = listener.clone();
                        clients.spawn(async move {
                            let _permit = permit;
                            let mut stream = stream;
                            let socks = if mixed {
                                let mut peek = [0; 1];
                                match tokio::time::timeout(
                                    meow_listener::DEFAULT_HANDSHAKE_TIMEOUT,
                                    stream.peek(&mut peek),
                                )
                                .await
                                {
                                    Ok(Ok(1)) => peek[0] == 5,
                                    _ => return,
                                }
                            } else {
                                matches!(listener.spec, ListenerSpec::Socks5)
                            };
                            if !socks {
                                meow_listener::http_proxy::handle_http(
                                    &tunnel,
                                    stream,
                                    source,
                                    Some(&sniffer),
                                    Some(&auth),
                                    &listener.name,
                                    listener.port,
                                    listener.route_override.as_ref(),
                                )
                                .await;
                            } else {
                                meow_listener::socks5::handle_socks5(
                                    &tunnel,
                                    stream,
                                    source,
                                    Some(&sniffer),
                                    Some(&auth),
                                    &listener.name,
                                    listener.port,
                                    listener.route_override.as_ref(),
                                    listener.routing_mark,
                                )
                                .await;
                            }
                        });
                    }
                }))
            }
            _ => bail!("Unsupported listener for Android: {}", listener.name),
        }
    }

    pub(crate) async fn stop_listeners(&self) {
        let tasks = std::mem::take(&mut *self.tasks.lock().await);
        tasks.stop().await;
        let dns = self.state.dns_server.write().take();
        if let Some(dns) = dns {
            dns.task.abort();
            let _ = dns.task.await;
        }
    }

    pub(crate) async fn shutdown(&self) {
        self.stop_listeners().await;
        self.state.tunnel.statistics().close_all_connections();
        self.state.tunnel.close_all_udp_sessions();
        self.state.tunnel.reconcile_health_checks(&[]);
        self.state.proxy_providers.clear();
        self.state.rule_providers.write().clear();
        self.state
            .rule_provider_refresh
            .reconcile(&self.state.rule_providers);
        self.state
            .proxy_provider_refresh
            .reconcile(&self.state.proxy_providers, None);
    }
}

async fn reject_controller_config_mutation(
    State(secret): State<String>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if request.uri().path() != "/configs"
        || !matches!(*request.method(), Method::PUT | Method::PATCH)
    {
        return next.run(request).await;
    }
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    if !token.is_some_and(|token| {
        token.len() == secret.len() && bool::from(token.as_bytes().ct_eq(secret.as_bytes()))
    }) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"message":"Unauthorized"})),
        )
            .into_response();
    }
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, "GET")],
        Json(json!({
            "code":"unsupported_config_mutation",
            "message":"Apply configuration through Peko; external-controller configuration writes are not supported.",
        })),
    )
        .into_response()
}

fn engine_yaml(mut document: Value, home: &Path) -> Result<String> {
    normalize_geodata_paths(&mut document, home);
    let yaml = serde_saphyr::to_string(&document)?;
    ensure!(
        yaml.len() as u64 <= MAX_CONFIG_BYTES,
        "Runtime config exceeds 128 MiB"
    );
    Ok(yaml)
}

fn normalize_geodata_paths(config: &mut Value, home: &Path) {
    if config
        .get("geodata")
        .is_some_and(|geo| !geo.is_object() && !geo.is_null())
    {
        return;
    }
    for (key, candidates) in [
        (
            "mmdb-path",
            &["Country.mmdb", "GEOIP.metadb", "geoip.db"][..],
        ),
        ("asn-path", &["ASN.mmdb", "GeoLite2-ASN.mmdb"][..]),
        (
            "geosite-path",
            &["GeoSite.dat", "GEOSITE.dat", "geosite.mrs"][..],
        ),
    ] {
        let path = match config["geodata"].get(key) {
            Some(Value::String(path)) if !path.is_empty() => PathBuf::from(path),
            None | Some(Value::Null) => geodata_path(home, candidates),
            Some(_) => continue,
        };
        let path = if path.is_absolute() {
            path
        } else {
            home.join(path)
        };
        ensure_object(config, "geodata")[key] = json!(path);
    }
}

fn geodata_path(home: &Path, candidates: &[&str]) -> PathBuf {
    let files: Vec<_> = fs::read_dir(home)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.path().is_file())
        .collect();
    for candidate in candidates {
        if let Some(entry) = files.iter().find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case(candidate)
        }) {
            return entry.path();
        }
    }
    home.join(candidates[0])
}

fn ensure_object<'a>(value: &'a mut Value, key: &str) -> &'a mut Value {
    if !value[key].is_object() {
        value[key] = json!({});
    }
    &mut value[key]
}

fn listener_auth(raw: &meow_config::raw::RawConfig) -> Result<Arc<meow_common::AuthConfig>> {
    let parsed = meow_config::auth::parse_auth_config(
        raw.authentication.as_deref(),
        raw.skip_auth_prefixes.as_deref(),
    )
    .map_err(|error| anyhow!(error))?;
    let prefixes = raw
        .skip_auth_prefixes
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|prefix| prefix.parse())
        .collect::<std::result::Result<_, _>>()?;
    Ok(Arc::new(meow_common::AuthConfig::new(
        parsed.credentials,
        prefixes,
    )))
}
