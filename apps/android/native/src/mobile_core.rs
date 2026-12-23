use crate::{
    application_route_policy::{ApplicationDecision, ApplicationRoute, TargetStatus},
    embedded_engine::{self, Engine},
    mobile_dns,
    mobile_tun::{self, Owner, OwnerResolver, TunOptions},
    request_diagnostics::CoreContext,
    startup_protection::RecordingSuspension,
};
use anyhow::{Context, Result, bail, ensure};
use jni::{
    Env, EnvUnowned, JValue, jni_sig, jni_str,
    objects::{JClass, JObject, JString},
    refs::Global,
    sys::{JNI_FALSE, JNI_TRUE, jboolean, jint, jstring},
    vm::JavaVM,
};
use meow_api::log_stream::{LogBroadcastLayer, LogMessage};
use meow_common::{
    AdapterType, ConnType, Metadata, Network, RuleType, SocketProtector, TunnelMode,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, LazyLock, RwLock,
        atomic::{
            AtomicBool, AtomicU64,
            Ordering::{Acquire, Relaxed, Release},
        },
        mpsc,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex, broadcast, watch};
use tracing_subscriber::prelude::*;

#[path = "backup_preflight.rs"]
mod backup_preflight;

type Routes = Arc<RwLock<HashMap<u32, ApplicationRoute>>>;
type Callback = RwLock<Option<Arc<JavaCallback>>>;
static CORE: Mutex<Option<RunningCore>> = Mutex::const_new(None);
static DIAGNOSTICS_CONTEXT: LazyLock<watch::Sender<CoreContext>> =
    LazyLock::new(|| watch::channel(CoreContext::default()).0);
static READY: AtomicBool = AtomicBool::new(false);
static PROTECTOR: Callback = RwLock::new(None);
static OWNERS: Callback = RwLock::new(None);
static PROTECTION_ATTEMPTS: AtomicU64 = AtomicU64::new(0);
static PROTECTION_FAILURES: AtomicU64 = AtomicU64::new(0);
static OWNER_QUERIES: AtomicU64 = AtomicU64::new(0);
static OWNER_FAILURES: AtomicU64 = AtomicU64::new(0);
static APPLICATION_MATCHES: AtomicU64 = AtomicU64::new(0);
static APPLICATION_MISSING: AtomicU64 = AtomicU64::new(0);
static APPLICATION_MISSING_REJECTED: AtomicU64 = AtomicU64::new(0);
static APPLICATION_UDP_REJECTED: AtomicU64 = AtomicU64::new(0);
static LAST_OWNER_WARNING: AtomicU64 = AtomicU64::new(0);
static LAST_MISSING_WARNING: AtomicU64 = AtomicU64::new(0);

static LOGS: LazyLock<broadcast::Sender<LogMessage>> = LazyLock::new(|| {
    let (tx, _) = broadcast::channel(256);
    let _ = tracing_subscriber::registry()
        .with(LogBroadcastLayer { tx: tx.clone() })
        .try_init();
    embedded_engine::prepare();
    meow_common::set_socket_protector(Arc::new(VpnProtector));
    tx
});

struct JavaCallback {
    vm: JavaVM,
    object: Global<JObject<'static>>,
}

impl JavaCallback {
    fn call<T>(
        &self,
        action: impl FnOnce(&mut Env<'_>, &JObject<'_>) -> jni::errors::Result<T>,
    ) -> jni::errors::Result<T> {
        self.vm.attach_current_thread(|env| {
            let result = env.with_local_frame(16, |env| action(env, self.object.as_obj()));
            if env.exception_check() {
                env.exception_clear();
                return Err(jni::errors::Error::JavaException);
            }
            result
        })
    }

    fn package_uid(&self, package: &str) -> jni::errors::Result<i32> {
        self.call(|env, object| {
            let package = env.new_string(package)?;
            env.call_method(
                object,
                jni_str!("packageUID"),
                jni_sig!("(Ljava/lang/String;)I"),
                &[JValue::Object(package.as_ref())],
            )?
            .i()
        })
    }

    fn owner_uid(
        &self,
        protocol: u8,
        source: SocketAddr,
        target: SocketAddr,
    ) -> jni::errors::Result<i32> {
        self.call(|env, object| {
            let src = env.new_string(source.ip().to_string())?;
            let dst = env.new_string(target.ip().to_string())?;
            env.call_method(
                object,
                jni_str!("owner"),
                jni_sig!("(ILjava/lang/String;ILjava/lang/String;I)I"),
                &[
                    JValue::Int(protocol.into()),
                    JValue::Object(src.as_ref()),
                    JValue::Int(source.port().into()),
                    JValue::Object(dst.as_ref()),
                    JValue::Int(target.port().into()),
                ],
            )?
            .i()
        })
    }
}

struct VpnProtector;

impl SocketProtector for VpnProtector {
    fn protect(&self, fd: i32) -> io::Result<()> {
        let protector = PROTECTOR.read().expect("VPN protector lock").clone();
        let Some(protector) = protector else {
            return Ok(());
        };
        PROTECTION_ATTEMPTS.fetch_add(1, Relaxed);
        let protected = protector.call(|env, object| {
            env.call_method(
                object,
                jni_str!("protect"),
                jni_sig!("(I)Z"),
                &[JValue::Int(fd)],
            )?
            .z()
        });
        if matches!(protected, Ok(true)) {
            return Ok(());
        }
        PROTECTION_FAILURES.fetch_add(1, Relaxed);
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Android rejected socket protection",
        ))
    }
}

#[derive(Deserialize)]
struct ApplicationRules {
    schema: u32,
    routes: Vec<ApplicationRoute>,
}

fn application_routes(document: &mut Value) -> Result<HashMap<u32, ApplicationRoute>> {
    let value = document
        .as_object_mut()
        .context("Invalid Android runtime configuration")?
        .remove("peko-application-rules");
    let Some(value) = value else {
        return Ok(HashMap::new());
    };
    let rules: ApplicationRules = serde_json::from_value(value)?;
    ensure!(
        rules.schema == 1 && rules.routes.len() <= 256,
        "Invalid application routing schema or limit"
    );
    if rules.routes.is_empty() {
        return Ok(HashMap::new());
    }
    let owner = OWNERS
        .read()
        .expect("connection owner lock")
        .clone()
        .context("Application routing is unavailable on this Android version")?;
    let udp_disabled = document["proxy-groups"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|group| group["disable-udp"].as_bool() == Some(true))
        .filter_map(|group| group["name"].as_str())
        .collect::<HashSet<_>>();
    let mut resolved = HashMap::<u32, ApplicationRoute>::new();
    for mut route in rules.routes {
        let uid = owner
            .package_uid(&route.package)
            .context("Could not resolve application identity")?;
        if uid <= 0 {
            continue;
        }
        route.disable_udp = udp_disabled.contains(route.target.as_str());
        ensure!(
            resolved
                .get(&(uid as u32))
                .is_none_or(|previous| previous.same_policy(&route)),
            "Applications sharing a UID must use the same outbound"
        );
        resolved.insert(uid as u32, route);
    }
    Ok(resolved)
}

struct InboundOwners {
    engine: Arc<Engine>,
    routes: Routes,
}

impl InboundOwners {
    fn target_status(&self, route: &ApplicationRoute, metadata: &Metadata) -> TargetStatus {
        let Some(mut proxy) = self.engine.state.tunnel.proxy(&route.target) else {
            return TargetStatus::Missing;
        };
        let supports_udp = proxy.support_udp();
        for depth in 0..32 {
            if proxy.adapter_type() == AdapterType::Pass {
                return TargetStatus::Missing;
            }
            match proxy.unwrap_proxy(metadata, false) {
                Some(next) => proxy = next,
                None if depth == 0 && route.target.starts_with("peko-application-") => {
                    return TargetStatus::Missing;
                }
                None if supports_udp => return TargetStatus::Available,
                None => return TargetStatus::NoUdp,
            }
        }
        TargetStatus::Missing
    }
}

#[async_trait::async_trait]
impl OwnerResolver for InboundOwners {
    async fn resolve(&self, protocol: u8, source: SocketAddr, target: SocketAddr) -> Option<Owner> {
        let routes = self.routes.read().expect("application routes lock");
        if routes.is_empty() || self.engine.state.tunnel.mode() != TunnelMode::Rule {
            return None;
        }
        let callback = OWNERS.read().expect("connection owner lock").clone()?;
        OWNER_QUERIES.fetch_add(1, Relaxed);
        let uid = callback
            .owner_uid(protocol, source, target)
            .ok()
            .filter(|uid| *uid > 0);
        let Some(uid) = uid else {
            OWNER_FAILURES.fetch_add(1, Relaxed);
            warn_once(&LAST_OWNER_WARNING, "APP_OWNER_LOOKUP_FAILED");
            return None;
        };
        let mut owner = Owner {
            uid: uid as u32,
            package: String::new(),
        };
        let Some(route) = routes.get(&owner.uid) else {
            return Some(owner);
        };
        if callback.package_uid(&route.package).ok() != Some(uid) {
            OWNER_FAILURES.fetch_add(1, Relaxed);
            return None;
        }
        let udp = protocol == 17;
        let metadata = Metadata {
            network: if udp { Network::Udp } else { Network::Tcp },
            conn_type: ConnType::Tun,
            src_ip: Some(source.ip()),
            src_port: source.port(),
            dst_ip: Some(target.ip()),
            dst_port: target.port(),
            uid: Some(owner.uid),
            process: route.package.as_str().into(),
            process_path: route.package.as_str().into(),
            ..Default::default()
        };
        let status = self.target_status(route, &metadata);
        owner.package = match route.decision(status, udp) {
            ApplicationDecision::FollowRules => {
                APPLICATION_MISSING.fetch_add(1, Relaxed);
                return Some(owner);
            }
            ApplicationDecision::Match if route.target != "REJECT" => route.package.clone(),
            ApplicationDecision::Match => format!("peko-reject:{}", route.package),
            ApplicationDecision::RejectUdp => {
                APPLICATION_UDP_REJECTED.fetch_add(1, Relaxed);
                format!("peko-reject:{}", route.package)
            }
            ApplicationDecision::RejectMissing => {
                APPLICATION_MISSING.fetch_add(1, Relaxed);
                APPLICATION_MISSING_REJECTED.fetch_add(1, Relaxed);
                warn_once(&LAST_MISSING_WARNING, "APP_TARGET_MISSING_REJECTED");
                format!("peko-reject:{}", route.package)
            }
        };
        APPLICATION_MATCHES.fetch_add(1, Relaxed);
        Some(owner)
    }
}

fn warn_once(last: &AtomicU64, message: &str) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let prior = last.load(Relaxed);
    if now.saturating_sub(prior) >= 60
        && last.compare_exchange(prior, now, Relaxed, Relaxed).is_ok()
    {
        tracing::warn!("[ApplicationRouting] {message}");
    }
}

struct RunningCore {
    home: PathBuf,
    engine: Arc<Engine>,
    document: Value,
    system_dns_template: Option<Value>,
    routes: Routes,
    tun_running: bool,
}

pub(crate) fn diagnostics_context() -> watch::Receiver<CoreContext> {
    DIAGNOSTICS_CONTEXT.subscribe()
}

pub(crate) fn diagnostics_context_current(captured: CoreContext) -> bool {
    DIAGNOSTICS_CONTEXT.borrow().permits(captured)
}

pub(crate) fn diagnostics_switch_current(rendered_generation: &str) -> bool {
    DIAGNOSTICS_CONTEXT
        .borrow()
        .permits_switch(rendered_generation)
}

pub(crate) async fn set_request_diagnostics(
    rendered_generation: &str,
    enabled: bool,
) -> Result<bool> {
    let core = tokio::time::timeout(std::time::Duration::from_secs(3), CORE.lock()).await?;
    let Some(current) = core
        .as_ref()
        .filter(|_| READY.load(Acquire) && diagnostics_switch_current(rendered_generation))
    else {
        return Ok(false);
    };
    // Core replacement and resolver/TUN changes use this same lock.
    current
        .engine
        .state
        .tunnel
        .set_session_connection_notes(enabled);
    Ok(true)
}

pub(crate) async fn suspend_request_diagnostics() -> Result<Option<RecordingSuspension>> {
    let core = tokio::time::timeout(std::time::Duration::from_secs(3), CORE.lock()).await?;
    let current = core.as_ref().context("Android core is not running")?;
    let _context_change = CoreContext::begin_change(&DIAGNOSTICS_CONTEXT);
    let tunnel = &current.engine.state.tunnel;
    let suspended = RecordingSuspension::capture(
        &current.engine,
        tunnel.statistics().history_status().enabled,
    );
    tunnel.set_session_connection_notes(false);
    Ok(suspended)
}

pub(crate) fn resume_request_diagnostics(suspended: RecordingSuspension) -> Result<bool> {
    // Complete the confirmed restoration before Activity teardown can end the session worker.
    run_on_core(async move {
        let core = CORE.lock().await;
        let Some(current) = core.as_ref().filter(|_| READY.load(Acquire)) else {
            return Ok(false);
        };
        Ok(suspended.resume(&current.engine, || {
            current
                .engine
                .state
                .tunnel
                .set_session_connection_notes(true);
        }))
    })
}

pub(crate) fn validate_backup_runtime(home: &std::path::Path, raw: &str) -> Result<()> {
    let yaml = peko_client_core::config::rule_sets::parse_compiled_payload(raw)?;
    let mut document = serde_json::to_value(yaml)?;
    application_routes(&mut document)?;
    document["tun"] = json!({"enable":false});
    let document = serde_json::to_vec(&document)?;
    let raw = meow_config::parse_raw_config_bytes(&document, "portable backup")?;
    backup_preflight::validate(&raw, home)
}

async fn apply(home: PathBuf, raw: &str) -> Result<()> {
    let yaml = peko_client_core::config::rule_sets::parse_compiled_payload(raw)?;
    let mut document = serde_json::to_value(yaml)?;
    let controller: SocketAddr = document["external-controller"]
        .as_str()
        .context("Android controller address is missing")?
        .parse()?;
    ensure!(
        controller.ip().is_loopback()
            && controller.port() != 0
            && document["secret"]
                .as_str()
                .is_some_and(|secret| !secret.is_empty()),
        "Android controller requires a loopback address and secret"
    );
    ensure!(
        home.is_absolute(),
        "Android runtime directory must be absolute"
    );
    let routes = application_routes(&mut document)?;
    document["tun"] = json!({"enable":false});

    let mut core = CORE.lock().await;
    let dns = document["dns"].clone();
    mobile_dns::patch_system_dns(&mut document);
    let system_dns_template = (document["dns"] != dns).then_some(dns);
    ensure!(
        core.as_ref().is_none_or(|current| current.home == home),
        "Android runtime directory changed"
    );
    let _context_change = CoreContext::begin_change(&DIAGNOSTICS_CONTEXT);
    if let Some(current) = core.as_mut() {
        current.engine.reload(&document).await?;
        current.engine.stop_listeners().await;
        if let Err(error) = current.engine.start_listeners(&document).await {
            let rollback = async {
                current.engine.reload(&current.document).await?;
                current.engine.start_listeners(&current.document).await
            }
            .await;
            if let Err(restore) = rollback {
                let _ = mobile_tun::stop().await;
                current.engine.shutdown().await;
                *core = None;
                READY.store(false, Release);
                bail!(
                    "Android core reload failed: {error:#}. Previous configuration restore failed: {restore:#}"
                );
            }
            return Err(error);
        }
        *current.routes.write().expect("application routes lock") = routes;
        current.document = document;
        current.system_dns_template = system_dns_template;
    } else {
        let logs = LOGS.clone();
        if let Err(error) = peko_client_core::legacy_selections::migrate(&home) {
            tracing::warn!("Could not migrate previous node selections: {error:#}");
        }
        let engine = Engine::create(&document, &home, logs).await?;
        // The embedded Engine loads existing choices on startup. Its tunnel also
        // needs the file-backed owner used by later config and provider reloads.
        engine
            .state
            .tunnel
            .set_selection_backing(Arc::new(meow_proxy::SelectionBacking::new(Some(
                home.join("selector-cache.json"),
            ))));
        if let Err(error) = engine.start_listeners(&document).await {
            engine.shutdown().await;
            return Err(error);
        }
        *core = Some(RunningCore {
            home,
            engine,
            document,
            system_dns_template,
            routes: Arc::new(RwLock::new(routes)),
            tun_running: false,
        });
        READY.store(true, Release);
    }
    Ok(())
}

async fn refresh_system_dns() -> Result<()> {
    let mut core = CORE.lock().await;
    let Some(current) = core.as_mut() else {
        return Ok(());
    };
    let Some(dns) = current.system_dns_template.as_ref() else {
        return Ok(());
    };
    let mut document = current.document.clone();
    document["dns"] = dns.clone();
    mobile_dns::patch_system_dns(&mut document);
    if document["dns"] != current.document["dns"] {
        let _context_change = CoreContext::begin_change(&DIAGNOSTICS_CONTEXT);
        current.engine.reload(&document).await?;
        current.document = document;
    }
    Ok(())
}

async fn start_tun(fd: jint, ipv6: bool) -> Result<()> {
    let mut core = CORE.lock().await;
    let current = core.as_mut().context("Android core is not running")?;
    ensure!(
        PROTECTOR.read().expect("VPN protector lock").is_some(),
        "VPN socket protector is not ready"
    );
    ensure!(!current.tun_running, "VPN tunnel already exists");
    let (addresses, dns) = if ipv6 {
        ("198.18.0.1/30,fdfe:dcba:9876::1/126", "0.0.0.0,::")
    } else {
        ("198.18.0.1/30", "0.0.0.0")
    };
    let options = TunOptions::parse(addresses, dns, r#"{"mtu":1500}"#)?;
    let owners = Arc::new(InboundOwners {
        engine: current.engine.clone(),
        routes: current.routes.clone(),
    });
    // Java keeps its ParcelFileDescriptor open through stopTun. The packet worker
    // duplicates the borrowed fd and closes its own copy during teardown.
    let _context_change = CoreContext::begin_change(&DIAGNOSTICS_CONTEXT);
    mobile_tun::start(fd, current.engine.state.tunnel.clone(), options, owners).await?;
    current.engine.state.tunnel.resolver().reset_connections();
    current.tun_running = true;
    Ok(())
}

async fn stop_tun() -> Result<()> {
    let mut core = CORE.lock().await;
    let _context_change = core
        .as_ref()
        .filter(|current| current.tun_running)
        .map(|_| CoreContext::begin_change(&DIAGNOSTICS_CONTEXT));
    let stopped = mobile_tun::stop().await;
    if let Some(current) = core.as_mut() {
        current.tun_running = false;
    }
    stopped
}

fn notification() -> String {
    let Ok(core) = CORE.try_lock() else {
        return String::new();
    };
    let Some(current) = core.as_ref() else {
        return String::new();
    };
    let tunnel = &current.engine.state.tunnel;
    let routes = tunnel.route_snapshot();
    let mode = tunnel.mode();
    let mut node = match mode {
        TunnelMode::Direct => "DIRECT",
        TunnelMode::Global => "GLOBAL",
        TunnelMode::Rule => routes
            .rules
            .iter()
            .find(|rule| rule.rule_type() == RuleType::Match)
            .map_or("", |rule| rule.adapter()),
    }
    .to_owned();
    let mut seen = HashSet::new();
    for depth in 0..16 {
        if !seen.insert(node.clone()) {
            node.clear();
            break;
        }
        let Some(proxy) = routes.proxies.get(node.as_str()) else {
            if depth == 0 {
                node.clear();
            }
            break;
        };
        let Some(next) = proxy.current() else {
            break;
        };
        node = if depth == 15 { String::new() } else { next };
    }
    let (up, down, _, _) = tunnel.statistics().traffic_snapshot();
    json!({
        "mode":mode.to_string(),
        "node":node,
        "up":up,
        "down":down,
        "application_missing_rejected":APPLICATION_MISSING_REJECTED.load(Relaxed),
    })
    .to_string()
}

fn result_message(result: Result<()>) -> String {
    result
        .err()
        .map_or_else(String::new, |error| format!("{error:#}"))
}

fn run_on_core<T: Send + 'static>(
    operation: impl Future<Output = Result<T>> + Send + 'static,
) -> Result<T> {
    // Java can call back into JNI from AndroidHost's Tokio thread.
    let (send, receive) = mpsc::sync_channel(1);
    embedded_engine::runtime().spawn(async move {
        let _ = send.send(operation.await);
    });
    receive.recv().context("Android core task stopped")?
}

fn set_callback(
    env: &Env<'_>,
    slot: &Callback,
    callback: JObject<'_>,
) -> jni::errors::Result<jboolean> {
    let callback = if callback.as_raw().is_null() {
        None
    } else {
        Some(Arc::new(JavaCallback {
            vm: env.get_java_vm()?,
            object: env.new_global_ref(callback)?,
        }))
    };
    *slot.write().expect("JNI callback lock") = callback;
    Ok(JNI_TRUE)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_peko_android_MobileCore_nativeApply(
    mut env: EnvUnowned<'_>,
    _: JClass<'_>,
    home: JString<'_>,
    raw: JString<'_>,
    system_dns: JString<'_>,
) -> jstring {
    env.with_env(|env| {
        let home = PathBuf::from(home.try_to_string(env)?);
        let raw = raw.try_to_string(env)?;
        let system_dns = system_dns.try_to_string(env)?;
        mobile_dns::set_system_dns(&system_dns);
        let result = run_on_core(async move { apply(home, &raw).await });
        env.new_string(result_message(result))
            .map(JString::into_raw)
    })
    .resolve::<jni::errors::LogErrorAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_peko_android_MobileCore_updateSystemDns(
    mut env: EnvUnowned<'_>,
    _: JClass<'_>,
    dns: JString<'_>,
) {
    env.with_env(|env| -> jni::errors::Result<()> {
        mobile_dns::set_system_dns(&dns.try_to_string(env)?);
        embedded_engine::runtime().spawn(async {
            if let Err(error) = refresh_system_dns().await {
                tracing::warn!("Could not refresh Android system DNS: {error:#}");
            }
        });
        Ok(())
    })
    .resolve::<jni::errors::LogErrorAndDefault>();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_peko_android_MobileCore_nativeStartTun(
    mut env: EnvUnowned<'_>,
    _: JClass<'_>,
    fd: jint,
    ipv6: jboolean,
) -> jstring {
    env.with_env(|env| {
        let result = run_on_core(start_tun(fd, ipv6 != JNI_FALSE));
        env.new_string(result_message(result))
            .map(JString::into_raw)
    })
    .resolve::<jni::errors::LogErrorAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_peko_android_MobileCore_nativeStopTun(
    mut env: EnvUnowned<'_>,
    _: JClass<'_>,
) -> jstring {
    env.with_env(|env| {
        let result = run_on_core(stop_tun());
        env.new_string(result_message(result))
            .map(JString::into_raw)
    })
    .resolve::<jni::errors::LogErrorAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_peko_android_MobileCore_nativeSetProtector(
    mut env: EnvUnowned<'_>,
    _: JClass<'_>,
    callback: JObject<'_>,
) -> jboolean {
    env.with_env(|env| set_callback(env, &PROTECTOR, callback))
        .resolve::<jni::errors::LogErrorAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_peko_android_MobileCore_nativeSetConnectionOwner(
    mut env: EnvUnowned<'_>,
    _: JClass<'_>,
    callback: JObject<'_>,
) -> jboolean {
    env.with_env(|env| set_callback(env, &OWNERS, callback))
        .resolve::<jni::errors::LogErrorAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_peko_android_MobileCore_ready(
    _: EnvUnowned<'_>,
    _: JClass<'_>,
) -> jboolean {
    if READY.load(Acquire) {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_peko_android_MobileCore_socketDiagnostics(
    mut env: EnvUnowned<'_>,
    _: JClass<'_>,
) -> jstring {
    env.with_env(|env| {
        let value = json!({
            "required": PROTECTOR.read().expect("VPN protector lock").is_some(),
            "attempts": PROTECTION_ATTEMPTS.load(Relaxed),
            "failures": PROTECTION_FAILURES.load(Relaxed),
        });
        env.new_string(value.to_string()).map(JString::into_raw)
    })
    .resolve::<jni::errors::LogErrorAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_peko_android_MobileCore_applicationRoutingDiagnostics(
    mut env: EnvUnowned<'_>,
    _: JClass<'_>,
) -> jstring {
    env.with_env(|env| {
        let value = json!({
            "supported": OWNERS.read().expect("connection owner lock").is_some(),
            "owner_queries": OWNER_QUERIES.load(Relaxed),
            "owner_failures": OWNER_FAILURES.load(Relaxed),
            "matches": APPLICATION_MATCHES.load(Relaxed),
            "missing_targets": APPLICATION_MISSING.load(Relaxed),
            "missing_rejected": APPLICATION_MISSING_REJECTED.load(Relaxed),
            "udp_rejected": APPLICATION_UDP_REJECTED.load(Relaxed),
        });
        env.new_string(value.to_string()).map(JString::into_raw)
    })
    .resolve::<jni::errors::LogErrorAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_peko_android_MobileCore_nativeRoutePlan(
    mut env: EnvUnowned<'_>,
    _: JClass<'_>,
    raw: JString<'_>,
    ipv6: jboolean,
) -> jstring {
    env.with_env(|env| {
        let raw = raw.try_to_string(env)?;
        let value = match peko_client_core::config::tun::vpn_route_plan(&raw, ipv6 != JNI_FALSE) {
            Ok(plan) => json!({"plan": plan}),
            Err(error) => json!({"error": format!("{error:#}")}),
        };
        env.new_string(value.to_string()).map(JString::into_raw)
    })
    .resolve::<jni::errors::LogErrorAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_peko_android_MobileCore_notificationStatus(
    mut env: EnvUnowned<'_>,
    _: JClass<'_>,
) -> jstring {
    env.with_env(|env| env.new_string(notification()).map(JString::into_raw))
        .resolve::<jni::errors::LogErrorAndDefault>()
}
