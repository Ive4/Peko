//! Chrome Native Messaging stdio host (`org.peko.browser`) for `peko-cli`.
use anyhow::{Context, Result, ensure};
use peko_client_core::{rule_manager::SiteRuleScope, site_routing::SiteMatchType};
use peko_client_runtime::{
    config::Store,
    control::{Command, Meta, Remote, browser::BrowserInspectReply},
    platform::browser_host::validate_extension_id,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    io::{ErrorKind, Read, Write},
    path::PathBuf,
    time::Duration,
};

const MAX_INCOMING_BYTES: usize = 1_048_576;
const MAX_OUTGOING_BYTES: usize = 950_000;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const DELAY_TEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Detect Chrome / Edge / Brave native messaging invocation (`chrome-extension://<id>/`).
pub fn is_chrome_native_launch(args: &[OsString]) -> bool {
    let Some(origin) = args.get(1).and_then(|arg| arg.to_str()) else {
        return false;
    };
    let Some(rest) = origin.strip_prefix("chrome-extension://") else {
        return false;
    };
    let Some(id) = rest.strip_suffix('/') else {
        return false;
    };
    validate_extension_id(id).is_ok()
}

#[derive(Debug, Deserialize)]
struct HostRequest {
    #[serde(default)]
    id: Option<Value>,
    action: String,
    #[serde(default)]
    payload: Value,
}

#[derive(Debug, Serialize)]
struct HostResponse {
    id: Option<Value>,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
}

impl HostResponse {
    fn success(id: Option<Value>, data: Value) -> Self {
        Self {
            id,
            ok: true,
            code: None,
            error: None,
            data: Some(data),
        }
    }

    fn err(id: Option<Value>, code: &'static str, error: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            code: Some(code),
            error: Some(error.into()),
            data: None,
        }
    }
}

pub fn read_native_message<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    let mut read_len = 0usize;
    while read_len < 4 {
        match reader.read(&mut header[read_len..]) {
            Ok(0) if read_len == 0 => return Ok(None),
            Ok(0) => anyhow::bail!("Native Messaging 请求头被截断"),
            Ok(n) => read_len += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("读取 Native Messaging 请求头失败"),
        }
    }
    let length = u32::from_le_bytes(header) as usize;
    ensure!(
        length > 0 && length <= MAX_INCOMING_BYTES,
        "Native Messaging 请求大小超出限制"
    );
    let mut payload = vec![0u8; length];
    reader
        .read_exact(&mut payload)
        .context("读取 Native Messaging 请求体失败")?;
    Ok(Some(payload))
}

pub fn write_native_message<W: Write>(writer: &mut W, payload: &[u8]) -> Result<()> {
    ensure!(
        payload.len() <= MAX_OUTGOING_BYTES,
        "Native Messaging 响应超过单帧上限"
    );
    let len = u32::try_from(payload.len()).context("响应长度溢出")?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

pub fn serve_stdio(data_dir: Option<PathBuf>) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(serve_stdio_async(data_dir))
}

pub async fn serve_stdio_async(data_dir: Option<PathBuf>) -> Result<()> {
    let root = match data_dir {
        Some(path) => path,
        None => Store::default_root()?,
    };
    let store = Store { root };

    #[cfg(windows)]
    let mut exit_signal_rx = {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        if let Some(event) = peko_client_runtime::platform::open_browser_host_exit_event() {
            std::thread::Builder::new()
                .name("browser-host-exit".into())
                .spawn(move || {
                    if peko_client_runtime::platform::wait_browser_host_exit_event(&event) {
                        let _ = tx.send(());
                    }
                })
                .ok();
        }
        Some(rx)
    };

    loop {
        let read_fut = tokio::task::spawn_blocking(|| {
            let mut stdin = std::io::stdin().lock();
            read_native_message(&mut stdin)
        });
        #[cfg(windows)]
        let frame = {
            if let Some(rx) = exit_signal_rx.as_mut() {
                tokio::select! {
                    res = read_fut => res??,
                    _ = rx => break,
                }
            } else {
                read_fut.await??
            }
        };
        #[cfg(not(windows))]
        let frame = read_fut.await??;

        let Some(bytes) = frame else {
            break;
        };

        let response = match serde_json::from_slice::<HostRequest>(&bytes) {
            Ok(request) => handle_request(&store, request).await,
            Err(error) => HostResponse::err(
                None,
                "invalid_request",
                format!("无效的 JSON 请求：{error}"),
            ),
        };

        let encoded = encode_response_within_budget(response)?;
        tokio::task::spawn_blocking(move || {
            let mut stdout = std::io::stdout().lock();
            write_native_message(&mut stdout, &encoded)
        })
        .await??;
    }

    Ok(())
}

fn encode_response_within_budget(mut response: HostResponse) -> Result<Vec<u8>> {
    let mut encoded = serde_json::to_vec(&response)?;
    if encoded.len() <= MAX_OUTGOING_BYTES {
        return Ok(encoded);
    }

    if let Some(Value::Object(map)) = response.data.as_mut() {
        if let Some(Value::Object(site)) = map.get_mut("site") {
            if let Some(Value::Array(items)) = site.get_mut("live_connections") {
                items.truncate(8);
            }
            if let Some(Value::Array(items)) = site.get_mut("recent_history") {
                items.truncate(4);
            }
        }
        if let Some(Value::Array(items)) = map.get_mut("sub_hosts") {
            items.truncate(20);
        }
    }
    encoded = serde_json::to_vec(&response)?;
    if encoded.len() <= MAX_OUTGOING_BYTES {
        return Ok(encoded);
    }

    if let Some(Value::Object(map)) = response.data.as_mut() {
        if let Some(Value::Array(items)) = map.get_mut("custom_rules") {
            items.truncate(100);
        }
        if let Some(Value::Array(groups)) = map.get_mut("groups") {
            for group in groups {
                if let Some(Value::Array(members)) = group.get_mut("members") {
                    members.truncate(40);
                }
            }
        }
    }
    encoded = serde_json::to_vec(&response)?;

    if encoded.len() > MAX_OUTGOING_BYTES {
        if let Some(Value::Object(map)) = response.data.as_mut()
            && let Some(Value::Array(items)) = map.get_mut("site_targets")
        {
            const MAX_BUDGET_SITE_TARGETS: usize = 300;
            let is_priority = |item: &Value| {
                item.get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|k| matches!(k, "profile" | "group" | "load_balance_group"))
            };
            let mut prioritized = Vec::with_capacity(MAX_BUDGET_SITE_TARGETS.min(items.len()));
            for item in items.iter() {
                if is_priority(item) {
                    prioritized.push(item.clone());
                    if prioritized.len() >= MAX_BUDGET_SITE_TARGETS {
                        break;
                    }
                }
            }
            if prioritized.len() < MAX_BUDGET_SITE_TARGETS {
                for item in items.iter() {
                    if !is_priority(item) {
                        prioritized.push(item.clone());
                        if prioritized.len() >= MAX_BUDGET_SITE_TARGETS {
                            break;
                        }
                    }
                }
            }
            *items = prioritized;
        }
        encoded = serde_json::to_vec(&response)?;
    }

    if encoded.len() > MAX_OUTGOING_BYTES {
        let fallback = HostResponse::err(
            response.id,
            "response_too_large",
            "响应体超出 Chrome Native Messaging 单帧上限",
        );
        encoded = serde_json::to_vec(&fallback)?;
    }
    Ok(encoded)
}

fn discover_remote(store: &Store, timeout: Duration) -> Result<Option<Remote>> {
    Remote::discover(store, timeout)
}

fn classify_error(error: &anyhow::Error) -> &'static str {
    let message = format!("{error:#}");
    if message.contains(peko_client_core::protection::READ_ONLY_NOTICE)
        || message.contains("Claude 保护")
    {
        "protected"
    } else if error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::ConnectionReset
                    | ErrorKind::BrokenPipe
                    | ErrorKind::NotFound
            )
        })
    }) || message.contains("无法连接本机客户端后台")
    {
        "peko_not_running"
    } else {
        "command_failed"
    }
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct InspectPayload {
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    sub_hosts: Vec<String>,
    #[serde(default)]
    caller_app: Option<String>,
}

#[derive(Deserialize)]
struct SetSiteRulePayload {
    match_type: SiteMatchType,
    payload: String,
    #[serde(default)]
    policy: String,
    #[serde(default)]
    target: Option<peko_client_core::application_rules::Target>,
    #[serde(default = "default_true")]
    close_connections: bool,
    #[serde(default)]
    scope: Option<SiteRuleScope>,
    #[serde(default)]
    caller_app: Option<String>,
}

#[derive(Deserialize)]
struct RemoveSiteRulePayload {
    rule_id: String,
    #[serde(default = "default_true")]
    close_connections: bool,
}

#[derive(Deserialize)]
struct ToggleSiteRulePayload {
    rule_id: String,
    enabled: bool,
    #[serde(default = "default_true")]
    close_connections: bool,
}

#[derive(Deserialize)]
struct SetModePayload {
    mode: String,
}

#[derive(Deserialize)]
struct SelectNodePayload {
    group: String,
    node: String,
}

#[derive(Deserialize)]
struct CloseConnectionsPayload {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    ids: Vec<String>,
}

#[derive(Deserialize)]
struct TestDelayPayload {
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[cfg(any(unix, test))]
const MAX_CALLER_PARENT_HOPS: usize = 4;

fn canonical_browser_name(segment: &str) -> Option<&'static str> {
    let trimmed = segment.trim();
    let stem = trimmed
        .strip_suffix(".app")
        .or_else(|| trimmed.strip_suffix(".APP"))
        .or_else(|| trimmed.strip_suffix(".exe"))
        .or_else(|| trimmed.strip_suffix(".EXE"))
        .unwrap_or(trimmed);
    let lower = stem.to_ascii_lowercase();
    match lower.as_str() {
        "google chrome"
        | "google-chrome"
        | "google-chrome-stable"
        | "google-chrome-beta"
        | "google-chrome-unstable"
        | "chrome"
        | "google chrome canary" => Some("Google Chrome"),
        "arc" => Some("Arc"),
        "brave browser"
        | "brave"
        | "brave-browser"
        | "brave-browser-beta"
        | "brave-browser-nightly" => Some("Brave Browser"),
        "microsoft edge"
        | "msedge"
        | "microsoft-edge"
        | "microsoft-edge-stable"
        | "microsoft-edge-beta"
        | "microsoft-edge-dev"
        | "edge" => Some("Microsoft Edge"),
        "chromium" | "chromium-browser" | "chromium-bin" => Some("Chromium"),
        "vivaldi" | "vivaldi-stable" => Some("Vivaldi"),
        "opera" | "opera-developer" => Some("Opera"),
        _ => None,
    }
}

#[cfg(any(unix, test))]
fn is_skippable_helper_process(comm: &str) -> bool {
    let leaf = comm
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(comm.trim())
        .to_ascii_lowercase();
    if leaf.is_empty() {
        return true;
    }
    leaf.contains("helper")
        || leaf.contains("crashpad")
        || leaf.contains("sandbox")
        || leaf.contains("renderer")
        || leaf.contains("gpu")
        || leaf.contains("nacl")
        || matches!(
            leaf.as_str(),
            "sh" | "bash" | "zsh" | "fish" | "dash" | "env" | "sudo"
        )
}

#[cfg(any(unix, test))]
fn classify_browser_comm(comm: &str) -> Option<&'static str> {
    let trimmed = comm.trim();
    if trimmed.is_empty() || is_skippable_helper_process(trimmed) {
        return None;
    }
    let leaf = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    if let Some(browser) = canonical_browser_name(leaf) {
        return Some(browser);
    }
    // Walk path components from innermost to outermost `.app` bundle on macOS ps output.
    for segment in trimmed.rsplit(['/', '\\']) {
        if let Some(browser) = canonical_browser_name(segment) {
            return Some(browser);
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_stat_ppid(stat: &str) -> Option<u32> {
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 1..)?.trim_start();
    // Fields after `(comm)` are: state (idx 0), ppid (idx 1, overall col 4).
    let mut fields = after.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse::<u32>().ok()
}

#[cfg(any(all(unix, not(target_os = "linux")), test))]
fn parse_ps_ppid_comm(line: &str) -> Option<(u32, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let ppid = parts.next()?.trim().parse::<u32>().ok()?;
    let comm = parts.next().unwrap_or("").trim().to_owned();
    Some((ppid, comm))
}

#[cfg(any(unix, test))]
fn detect_caller_app_with<F>(start_pid: u32, mut lookup: F) -> Option<String>
where
    F: FnMut(u32) -> Option<(u32, String)>,
{
    let mut pid = start_pid;
    for _ in 0..MAX_CALLER_PARENT_HOPS {
        if pid <= 1 {
            break;
        }
        let (ppid, comm) = lookup(pid)?;
        if let Some(browser) = classify_browser_comm(&comm) {
            return Some(browser.to_owned());
        }
        if ppid == 0 || ppid == pid {
            break;
        }
        pid = ppid;
    }
    None
}

/// Detect the parent browser application for native messaging without any `unsafe` FFI.
pub fn detect_caller_app() -> Option<String> {
    #[cfg(unix)]
    {
        let ppid = std::os::unix::process::parent_id();
        detect_caller_app_with(ppid, |pid| {
            #[cfg(target_os = "linux")]
            {
                let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
                let next_ppid = parse_proc_stat_ppid(&stat)?;
                let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
                    .ok()
                    .map(|text| text.trim().to_owned())
                    .unwrap_or_default();
                Some((next_ppid, comm))
            }
            #[cfg(not(target_os = "linux"))]
            {
                let output = std::process::Command::new("ps")
                    .args(["-o", "ppid=,comm=", "-p", &pid.to_string()])
                    .output()
                    .ok()?;
                if !output.status.success() {
                    return None;
                }
                let text = String::from_utf8_lossy(&output.stdout);
                text.lines().find_map(parse_ps_ppid_comm)
            }
        })
    }
    #[cfg(not(unix))]
    {
        None
    }
}

fn non_empty_trimmed(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

fn resolve_effective_caller(
    detected: Option<&str>,
    payload_caller: Option<&str>,
) -> Option<String> {
    non_empty_trimmed(detected)
        .or_else(|| non_empty_trimmed(payload_caller))
        .map(str::to_owned)
}

fn normalize_for_scope_compare(name: &str) -> String {
    canonical_browser_name(name)
        .unwrap_or_else(|| name.trim())
        .to_ascii_lowercase()
}

fn validate_and_resolve_set_site_rule(
    detected: Option<&str>,
    payload: &SetSiteRulePayload,
) -> std::result::Result<(Option<SiteRuleScope>, Option<String>), String> {
    let trusted_detected = non_empty_trimmed(detected);
    let payload_caller = non_empty_trimmed(payload.caller_app.as_deref());
    let effective_caller = resolve_effective_caller(trusted_detected, payload_caller);

    let resolved_scope = match &payload.scope {
        None => None,
        Some(SiteRuleScope::Global) => Some(SiteRuleScope::Global),
        Some(SiteRuleScope::Pinned) => Some(SiteRuleScope::Pinned),
        Some(SiteRuleScope::App { app }) => {
            let requested = app.trim();
            if requested.is_empty() {
                let Some(caller) = effective_caller.as_deref() else {
                    return Err("未检测到有效浏览器应用名称，无法保存应用级网站规则".into());
                };
                Some(SiteRuleScope::App {
                    app: caller.to_owned(),
                })
            } else {
                if requested.contains(['/', '\\'])
                    || requested.chars().any(char::is_control)
                    || matches!(requested, "." | "..")
                {
                    return Err("应用作用域名称无效".into());
                }
                if let Some(detected_app) = trusted_detected
                    && normalize_for_scope_compare(detected_app)
                        != normalize_for_scope_compare(requested)
                {
                    return Err(format!(
                        "当前请求来自 {detected_app}，不允许覆盖为其他应用作用域 {requested}"
                    ));
                }
                if trusted_detected.is_none()
                    && let Some(claimed_caller) = payload_caller
                    && normalize_for_scope_compare(claimed_caller)
                        != normalize_for_scope_compare(requested)
                {
                    return Err(format!(
                        "请求作用域应用 {requested} 与调用方 {claimed_caller} 不一致"
                    ));
                }
                Some(SiteRuleScope::App {
                    app: requested.to_owned(),
                })
            }
        }
    };

    Ok((resolved_scope, effective_caller))
}

async fn handle_request(store: &Store, request: HostRequest) -> HostResponse {
    handle_request_with_caller(store, request, detect_caller_app()).await
}

async fn handle_request_with_caller(
    store: &Store,
    request: HostRequest,
    detected_caller: Option<String>,
) -> HostResponse {
    let id = request.id;
    match request.action.as_str() {
        "ping" => {
            let remote = match discover_remote(store, REQUEST_TIMEOUT) {
                Ok(remote) => remote,
                Err(error) => {
                    return HostResponse::err(id, "command_failed", format!("{error:#}"));
                }
            };
            let Some(remote) = remote else {
                return HostResponse::success(
                    id,
                    json!({
                        "host_version": peko_client_core::VERSION,
                        "connected": false,
                        "running": false,
                    }),
                );
            };
            match remote.request::<Meta>(Command::Meta).await {
                Ok(meta) => HostResponse::success(
                    id,
                    json!({
                        "host_version": peko_client_core::VERSION,
                        "connected": true,
                        "running": meta.running,
                        "version": meta.version,
                        "owner": meta.owner,
                    }),
                ),
                Err(_) => HostResponse::success(
                    id,
                    json!({
                        "host_version": peko_client_core::VERSION,
                        "connected": false,
                        "running": false,
                    }),
                ),
            }
        }
        "inspect" => {
            let payload: InspectPayload = match serde_json::from_value(request.payload) {
                Ok(value) => value,
                Err(error) => {
                    return HostResponse::err(
                        id,
                        "invalid_request",
                        format!("inspect 参数无效：{error}"),
                    );
                }
            };
            let caller_app =
                resolve_effective_caller(detected_caller.as_deref(), payload.caller_app.as_deref());
            let remote = match discover_remote(store, REQUEST_TIMEOUT) {
                Ok(Some(remote)) => remote,
                Ok(None) => {
                    return HostResponse::success(
                        id,
                        json!({
                            "connected": false,
                            "running": false,
                        }),
                    );
                }
                Err(error) => {
                    return HostResponse::err(id, "command_failed", format!("{error:#}"));
                }
            };
            match remote
                .request::<BrowserInspectReply>(Command::BrowserInspect {
                    host: payload.host,
                    url: payload.url,
                    sub_hosts: payload.sub_hosts,
                    caller_app,
                })
                .await
            {
                Ok(reply) => match serde_json::to_value(reply) {
                    Ok(Value::Object(mut obj)) => {
                        obj.insert("connected".into(), Value::Bool(true));
                        HostResponse::success(id, Value::Object(obj))
                    }
                    Ok(other) => HostResponse::success(id, other),
                    Err(error) => HostResponse::err(id, "command_failed", format!("{error:#}")),
                },
                Err(error) => {
                    if classify_error(&error) == "peko_not_running" {
                        HostResponse::success(
                            id,
                            json!({
                                "connected": false,
                                "running": false,
                            }),
                        )
                    } else {
                        HostResponse::err(id, classify_error(&error), format!("{error:#}"))
                    }
                }
            }
        }
        "set_site_rule" => {
            let payload: SetSiteRulePayload = match serde_json::from_value(request.payload) {
                Ok(value) => value,
                Err(error) => {
                    return HostResponse::err(
                        id,
                        "invalid_request",
                        format!("规则参数无效：{error}"),
                    );
                }
            };
            let (scope, caller_app) =
                match validate_and_resolve_set_site_rule(detected_caller.as_deref(), &payload) {
                    Ok(resolved) => resolved,
                    Err(message) => return HostResponse::err(id, "invalid_request", message),
                };
            forward_mutation(
                store,
                id,
                REQUEST_TIMEOUT,
                Command::BrowserSiteRuleSet {
                    match_type: payload.match_type,
                    payload: payload.payload,
                    policy: payload.policy,
                    target: payload.target,
                    close_connections: payload.close_connections,
                    scope,
                    caller_app,
                },
            )
            .await
        }
        "remove_site_rule" => {
            let payload: RemoveSiteRulePayload = match serde_json::from_value(request.payload) {
                Ok(value) => value,
                Err(error) => {
                    return HostResponse::err(
                        id,
                        "invalid_request",
                        format!("删除规则参数无效：{error}"),
                    );
                }
            };
            forward_mutation(
                store,
                id,
                REQUEST_TIMEOUT,
                Command::BrowserSiteRuleRemove {
                    rule_id: payload.rule_id,
                    close_connections: payload.close_connections,
                },
            )
            .await
        }
        "toggle_site_rule" => {
            let payload: ToggleSiteRulePayload = match serde_json::from_value(request.payload) {
                Ok(value) => value,
                Err(error) => {
                    return HostResponse::err(
                        id,
                        "invalid_request",
                        format!("切换规则参数无效：{error}"),
                    );
                }
            };
            forward_mutation(
                store,
                id,
                REQUEST_TIMEOUT,
                Command::BrowserSiteRuleToggle {
                    rule_id: payload.rule_id,
                    enabled: payload.enabled,
                    close_connections: payload.close_connections,
                },
            )
            .await
        }
        "set_mode" => {
            let payload: SetModePayload = match serde_json::from_value(request.payload) {
                Ok(value) => value,
                Err(error) => {
                    return HostResponse::err(
                        id,
                        "invalid_request",
                        format!("模式参数无效：{error}"),
                    );
                }
            };
            if !matches!(payload.mode.as_str(), "rule" | "global" | "direct") {
                return HostResponse::err(
                    id,
                    "invalid_request",
                    "运行模式必须是 rule、global 或 direct",
                );
            }
            forward_mutation(
                store,
                id,
                REQUEST_TIMEOUT,
                Command::Mode { mode: payload.mode },
            )
            .await
        }
        "select_node" => {
            let payload: SelectNodePayload = match serde_json::from_value(request.payload) {
                Ok(value) => value,
                Err(error) => {
                    return HostResponse::err(
                        id,
                        "invalid_request",
                        format!("选线参数无效：{error}"),
                    );
                }
            };
            forward_mutation(
                store,
                id,
                REQUEST_TIMEOUT,
                Command::Select {
                    group: payload.group,
                    node: payload.node,
                },
            )
            .await
        }
        "close_connections" => {
            let payload: CloseConnectionsPayload = match serde_json::from_value(request.payload) {
                Ok(value) => value,
                Err(error) => {
                    return HostResponse::err(
                        id,
                        "invalid_request",
                        format!("关闭连接参数无效：{error}"),
                    );
                }
            };
            let remote = match discover_remote(store, REQUEST_TIMEOUT) {
                Ok(Some(remote)) => remote,
                Ok(None) => {
                    return HostResponse::err(id, "peko_not_running", "Peko 后台未运行");
                }
                Err(error) => {
                    return HostResponse::err(id, "command_failed", format!("{error:#}"));
                }
            };
            if !payload.ids.is_empty() {
                let mut closed = 0usize;
                for conn_id in payload.ids {
                    match remote
                        .request::<Value>(Command::Close { id: Some(conn_id) })
                        .await
                    {
                        Ok(_) => closed += 1,
                        Err(error) if classify_error(&error) == "protected" => {
                            return HostResponse::err(id, "protected", format!("{error:#}"));
                        }
                        Err(_) => {}
                    }
                }
                HostResponse::success(id, json!({ "closed": closed }))
            } else {
                match remote
                    .request::<Value>(Command::Close { id: payload.id })
                    .await
                {
                    Ok(data) => HostResponse::success(id, data),
                    Err(error) => {
                        HostResponse::err(id, classify_error(&error), format!("{error:#}"))
                    }
                }
            }
        }
        "test_group_delay" => {
            let payload: TestDelayPayload = match serde_json::from_value(request.payload) {
                Ok(value) => value,
                Err(error) => {
                    return HostResponse::err(
                        id,
                        "invalid_request",
                        format!("测速参数无效：{error}"),
                    );
                }
            };
            let (name, group) = if let Some(group_name) = payload.group {
                (Some(group_name), true)
            } else {
                (payload.name, false)
            };
            forward_mutation(
                store,
                id,
                DELAY_TEST_TIMEOUT,
                Command::Delay { name, group },
            )
            .await
        }
        "start_core" => forward_mutation(store, id, DELAY_TEST_TIMEOUT, Command::Start).await,
        other => HostResponse::err(id, "invalid_request", format!("未知操作：{other}")),
    }
}

async fn forward_mutation(
    store: &Store,
    id: Option<Value>,
    timeout: Duration,
    command: Command,
) -> HostResponse {
    let remote = match discover_remote(store, timeout) {
        Ok(Some(remote)) => remote,
        Ok(None) => return HostResponse::err(id, "peko_not_running", "Peko 后台未运行"),
        Err(error) => return HostResponse::err(id, "command_failed", format!("{error:#}")),
    };
    match remote.request::<Value>(command).await {
        Ok(data) => HostResponse::success(id, data),
        Err(error) => HostResponse::err(id, classify_error(&error), format!("{error:#}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use peko_client_runtime::platform::browser_host::DEFAULT_EXTENSION_ID;
    use std::io::Cursor;

    #[test]
    fn detects_chrome_native_messaging_launch_args() {
        assert!(is_chrome_native_launch(&[
            "peko-cli".into(),
            format!("chrome-extension://{DEFAULT_EXTENSION_ID}/").into(),
        ]));
        assert!(is_chrome_native_launch(&[
            "peko-cli".into(),
            format!("chrome-extension://{DEFAULT_EXTENSION_ID}/").into(),
            "--parent-window=0".into(),
        ]));
        assert!(!is_chrome_native_launch(&[
            "peko-cli".into(),
            "status".into()
        ]));
        assert!(!is_chrome_native_launch(&[
            "peko-cli".into(),
            "chrome-extension://invalid/".into(),
        ]));
    }

    #[test]
    fn native_messaging_framing_roundtrip_and_eof_and_bounds() {
        let mut buf = Vec::new();
        write_native_message(&mut buf, br#"{"id":1,"action":"ping"}"#).unwrap();

        let mut cursor = Cursor::new(buf);
        let first = read_native_message(&mut cursor).unwrap().unwrap();
        assert_eq!(first, br#"{"id":1,"action":"ping"}"#);
        assert!(read_native_message(&mut cursor).unwrap().is_none());

        let mut oversized = Vec::new();
        oversized.extend_from_slice(&((MAX_INCOMING_BYTES as u32) + 1).to_le_bytes());
        let mut oversized_cursor = Cursor::new(oversized);
        assert!(read_native_message(&mut oversized_cursor).is_err());

        let mut zero_len = Vec::new();
        zero_len.extend_from_slice(&0u32.to_le_bytes());
        let mut zero_cursor = Cursor::new(zero_len);
        assert!(read_native_message(&mut zero_cursor).is_err());
    }

    #[tokio::test]
    async fn inspect_and_ping_report_disconnected_without_spawning_when_absent() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("missing"),
        };

        let ping = handle_request(
            &store,
            HostRequest {
                id: Some(json!(1)),
                action: "ping".into(),
                payload: Value::Null,
            },
        )
        .await;
        assert!(ping.ok);
        assert_eq!(ping.data.unwrap()["connected"], false);

        let inspect = handle_request(
            &store,
            HostRequest {
                id: Some(json!(2)),
                action: "inspect".into(),
                payload: json!({ "url": "https://github.com" }),
            },
        )
        .await;
        assert!(inspect.ok);
        assert_eq!(inspect.data.unwrap()["connected"], false);
        assert!(!store.root.exists());
    }

    #[test]
    fn caller_app_detection_parses_ancestors_skips_helpers_and_normalizes_browsers() {
        assert_eq!(
            parse_proc_stat_ppid("4321 (Google Chrome Helper (Renderer)) S 1234 4321 1 0"),
            Some(1234)
        );
        assert_eq!(
            parse_ps_ppid_comm(
                "  1234 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n"
            ),
            Some((
                1234,
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".to_owned()
            ))
        );

        let chain = |entries: &[(u32, u32, &str)], start: u32| -> Option<String> {
            detect_caller_app_with(start, |pid| {
                entries
                    .iter()
                    .find(|(id, _, _)| *id == pid)
                    .map(|(_, ppid, comm)| (*ppid, (*comm).to_owned()))
            })
        };

        assert_eq!(
            chain(
                &[
                    (300, 200, "chrome_crashpad_handler"),
                    (200, 100, "Google Chrome Helper"),
                    (
                        100,
                        1,
                        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                    ),
                ],
                300,
            )
            .as_deref(),
            Some("Google Chrome")
        );
        for (bin, expected) in [
            ("Arc", "Arc"),
            ("brave-browser", "Brave Browser"),
            ("msedge", "Microsoft Edge"),
            ("chromium", "Chromium"),
            ("Vivaldi", "Vivaldi"),
            ("Opera", "Opera"),
        ] {
            assert_eq!(chain(&[(50, 1, bin)], 50).as_deref(), Some(expected));
        }

        // Non-browser ancestor chains (including names like cargo/search containing "arc") return None.
        assert_eq!(chain(&[(90, 80, "cargo"), (80, 1, "zsh")], 90), None);
        // More than 4 hops stops without inspecting hop 5.
        assert_eq!(
            chain(
                &[
                    (5, 4, "sh"),
                    (4, 3, "zsh"),
                    (3, 2, "Google Chrome Helper"),
                    (2, 1, "env"),
                    (1, 0, "Google Chrome"),
                ],
                5,
            ),
            None
        );
    }

    #[tokio::test]
    async fn browser_host_payloads_preserve_legacy_compat_and_validate_app_scope() {
        let legacy_inspect: InspectPayload =
            serde_json::from_value(json!({ "url": "https://example.com" })).unwrap();
        assert!(legacy_inspect.caller_app.is_none());

        let legacy_set: SetSiteRulePayload = serde_json::from_value(json!({
            "match_type": "domain-suffix",
            "payload": "example.com",
            "policy": "DIRECT"
        }))
        .unwrap();
        assert!(legacy_set.scope.is_none());
        assert!(legacy_set.caller_app.is_none());

        // Detected host caller overrides spoofed payload caller_app and resolves empty App scope.
        let empty_app_payload: SetSiteRulePayload = serde_json::from_value(json!({
            "match_type": "domain-suffix",
            "payload": "example.com",
            "policy": "DIRECT",
            "scope": { "kind": "app", "app": "" },
            "caller_app": "Arc"
        }))
        .unwrap();
        let (scope, caller) =
            validate_and_resolve_set_site_rule(Some("Google Chrome"), &empty_app_payload).unwrap();
        assert_eq!(
            scope,
            Some(SiteRuleScope::App {
                app: "Google Chrome".into()
            })
        );
        assert_eq!(caller.as_deref(), Some("Google Chrome"));

        // Falls back to payload.caller_app when system detection returns None.
        let (fallback_scope, fallback_caller) =
            validate_and_resolve_set_site_rule(None, &empty_app_payload).unwrap();
        assert_eq!(
            fallback_scope,
            Some(SiteRuleScope::App { app: "Arc".into() })
        );
        assert_eq!(fallback_caller.as_deref(), Some("Arc"));

        // Errors cleanly when Scope::App { app: "" } has no real browser name anywhere.
        let missing_app_payload: SetSiteRulePayload = serde_json::from_value(json!({
            "match_type": "domain-suffix",
            "payload": "example.com",
            "policy": "DIRECT",
            "scope": { "kind": "app", "app": "" }
        }))
        .unwrap();
        assert!(validate_and_resolve_set_site_rule(None, &missing_app_payload).is_err());

        // Rejects untrusted cross-app override when detected caller is a different browser.
        let spoofed_scope_payload: SetSiteRulePayload = serde_json::from_value(json!({
            "match_type": "domain-suffix",
            "payload": "example.com",
            "policy": "DIRECT",
            "scope": { "kind": "app", "app": "Arc" }
        }))
        .unwrap();
        assert!(
            validate_and_resolve_set_site_rule(Some("Google Chrome"), &spoofed_scope_payload)
                .is_err()
        );

        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("missing"),
        };
        let rejected = handle_request_with_caller(
            &store,
            HostRequest {
                id: Some(json!(9)),
                action: "set_site_rule".into(),
                payload: json!({
                    "match_type": "domain-suffix",
                    "payload": "example.com",
                    "policy": "DIRECT",
                    "scope": { "kind": "app", "app": "" }
                }),
            },
            None,
        )
        .await;
        assert!(!rejected.ok);
        assert_eq!(rejected.code, Some("invalid_request"));
    }
}
