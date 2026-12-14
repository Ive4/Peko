//! QuickJS sandbox step evaluator and host-driven HTTP state machine for import plugins.

use super::manifest::{PluginManifest, collect_input_hosts};
use crate::network::{Route, request_error};
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use base64::Engine as _;
use reqwest::{Method, Url};
use rquickjs::{Context, Function, Runtime, Value as JsValue, context::intrinsic};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

const MAX_HEAP_BYTES: usize = 32 * 1024 * 1024;
const MAX_STACK_BYTES: usize = 512 * 1024;
const STEP_TIMEOUT: Duration = Duration::from_millis(150);
const MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;
const MAX_OUTPUT_BYTES: usize = 12 * 1024 * 1024;

const PEKO_BOOTSTRAP: &str = r#"
globalThis.peko = Object.freeze({
  urlParse(input) {
    return JSON.parse(__cor_url_parse(String(input)));
  },
  base64Encode(input) {
    return __cor_b64_encode(String(input));
  },
  base64Decode(input) {
    return __cor_b64_decode(String(input));
  },
  yamlParse(input) {
    return JSON.parse(__cor_yaml_parse(String(input)));
  },
  yamlStringify(value) {
    return __cor_yaml_stringify(JSON.stringify(value));
  },
  sha256Hex(input) {
    return __cor_sha256_hex(String(input));
  }
});
globalThis.cor = globalThis.peko;
"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginEvent {
    Import,
    Refresh,
    BeforeActivate,
    Reauth,
}

impl PluginEvent {
    fn as_str(self) -> &'static str {
        match self {
            Self::Import => "import",
            Self::Refresh => "refresh",
            Self::BeforeActivate => "before_activate",
            Self::Reauth => "reauth",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReauthRequiredError {
    pub plugin_id: String,
    pub plugin_name: String,
    pub profile_id: Option<String>,
    pub message: String,
}

impl std::fmt::Display for ReauthRequiredError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "订阅需要重新认证：{}", self.message)
    }
}

impl std::error::Error for ReauthRequiredError {}

pub fn reauth_error_message(err: &anyhow::Error) -> Option<String> {
    for cause in err.chain() {
        if let Some(reauth) = cause.downcast_ref::<ReauthRequiredError>() {
            return Some(reauth.message.clone());
        }
    }
    let text = format!("{err:#}");
    for prefix in ["订阅需要重新认证：", "插件认证失败："] {
        if let Some(rest) = text.split(prefix).nth(1) {
            let trimmed = rest.lines().next().unwrap_or(rest).trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HttpTraceStep {
    pub step: u8,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: Option<u16>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum SessionUpdate {
    Keep,
    Replace(Value),
    Clear,
}

#[derive(Clone, Debug, PartialEq)]
pub enum PluginOutcome {
    Yaml {
        yaml: String,
        name: Option<String>,
        usage: Option<String>,
        warnings: Vec<String>,
        session: SessionUpdate,
        trace: Vec<HttpTraceStep>,
    },
    SubscriptionUrl {
        url: Url,
        name: Option<String>,
        warnings: Vec<String>,
        session: SessionUpdate,
        trace: Vec<HttpTraceStep>,
    },
    ReauthRequired {
        message: String,
        clear_session: bool,
        trace: Vec<HttpTraceStep>,
    },
}

#[derive(Clone, Debug)]
pub struct PluginRunInput {
    pub event: PluginEvent,
    pub raw_input: Option<String>,
    pub fields: BTreeMap<String, String>,
    pub session: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct FetchRequest {
    #[serde(default = "default_method")]
    method: String,
    url: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<String>,
}

fn default_method() -> String {
    "GET".to_owned()
}

#[derive(Debug, Serialize)]
struct HttpResponsePayload {
    status: u16,
    url: String,
    headers: BTreeMap<String, String>,
    body_text: Option<String>,
    body_base64: String,
}

#[derive(Debug)]
enum StepAction {
    Fetch {
        request: FetchRequest,
        state: Value,
    },
    ResultYaml {
        yaml: String,
        name: Option<String>,
        usage: Option<String>,
        warnings: Vec<String>,
        session: SessionUpdate,
    },
    ResultUrl {
        url: String,
        name: Option<String>,
        warnings: Vec<String>,
        session: SessionUpdate,
    },
    ReauthRequired {
        message: String,
        clear_session: bool,
    },
    Error {
        message: String,
    },
}

pub async fn run_plugin(
    manifest: &PluginManifest,
    entry_source: &str,
    input: PluginRunInput,
    routes: &[Route],
) -> Result<PluginOutcome> {
    manifest.validate()?;
    let input_hosts = collect_input_hosts(input.raw_input.as_deref(), &input.fields);
    let max_requests = manifest.permissions.network.max_requests;
    let mut step: u8 = 0;
    let mut phase = "init";
    let mut state = Value::Null;
    let mut response: Option<HttpResponsePayload> = None;
    let mut http_error: Option<String> = None;
    let mut trace = Vec::new();

    loop {
        let context_json = serde_json::to_vec(&json!({
            "event": input.event.as_str(),
            "phase": phase,
            "raw_input": input.raw_input,
            "fields": input.fields,
            "session": input.session,
            "state": state,
            "step": step,
            "now_unix": super::now_unix(),
            "response": response,
            "http_error": http_error,
        }))?;

        let source = entry_source.to_owned();
        let action = tokio::task::spawn_blocking(move || eval_step(&source, context_json))
            .await
            .context("插件执行线程异常退出")??;

        match action {
            StepAction::Fetch {
                request,
                state: next_state,
            } => {
                ensure!(
                    step < max_requests,
                    "插件请求次数超过 manifest.json 声明的上限（{max_requests}）"
                );
                let url = Url::parse(&request.url).context("插件返回的请求 URL 无效")?;
                manifest.check_request_url(&url, &input_hosts)?;
                let method = parse_method(&request.method)?;
                step = step.saturating_add(1);
                let host = url.host_str().unwrap_or_default().to_owned();
                let path = url.path().to_owned();

                match execute_http(
                    &method,
                    &url,
                    &request.headers,
                    request.body.as_deref(),
                    routes,
                )
                .await
                {
                    Ok(resp) => {
                        trace.push(HttpTraceStep {
                            step,
                            method: method.to_string(),
                            host,
                            path,
                            status: Some(resp.status),
                            error: None,
                        });
                        response = Some(resp);
                        http_error = None;
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        trace.push(HttpTraceStep {
                            step,
                            method: method.to_string(),
                            host,
                            path,
                            status: None,
                            error: Some(msg.clone()),
                        });
                        response = None;
                        http_error = Some(msg);
                    }
                }
                phase = "after_http";
                state = next_state;
            }
            StepAction::ResultYaml {
                yaml,
                name,
                usage,
                warnings,
                session,
            } => {
                ensure!(!yaml.trim().is_empty(), "插件返回的 YAML 内容为空");
                return Ok(PluginOutcome::Yaml {
                    yaml,
                    name: clean_optional_text(name),
                    usage: clean_optional_text(usage),
                    warnings,
                    session,
                    trace,
                });
            }
            StepAction::ResultUrl {
                url,
                name,
                warnings,
                session,
            } => {
                ensure!(
                    input.event == PluginEvent::Import,
                    "仅导入阶段允许返回 subscription_url，启用前或刷新阶段必须返回标准 YAML"
                );
                let parsed = Url::parse(&url).context("插件返回的 subscription_url 无效")?;
                ensure!(
                    matches!(parsed.scheme(), "http" | "https"),
                    "插件返回的 subscription_url 必须是 HTTP(S) 地址"
                );
                return Ok(PluginOutcome::SubscriptionUrl {
                    url: parsed,
                    name: clean_optional_text(name),
                    warnings,
                    session,
                    trace,
                });
            }
            StepAction::ReauthRequired {
                message,
                clear_session,
            } => {
                return Ok(PluginOutcome::ReauthRequired {
                    message: if message.trim().is_empty() {
                        "登录态已失效，请重新认证".to_owned()
                    } else {
                        message
                    },
                    clear_session,
                    trace,
                });
            }
            StepAction::Error { message } => {
                bail!(
                    "插件返回错误：{}",
                    if message.trim().is_empty() {
                        "未知错误"
                    } else {
                        message.trim()
                    }
                );
            }
        }
    }
}

fn clean_optional_text(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

fn parse_method(raw: &str) -> Result<Method> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "GET" => Ok(Method::GET),
        "POST" => Ok(Method::POST),
        "PUT" => Ok(Method::PUT),
        "PATCH" => Ok(Method::PATCH),
        "DELETE" => Ok(Method::DELETE),
        other => bail!("插件请求不支持 HTTP 方法：{other}"),
    }
}

async fn execute_http(
    method: &Method,
    url: &Url,
    headers: &BTreeMap<String, String>,
    body: Option<&str>,
    routes: &[Route],
) -> Result<HttpResponsePayload> {
    let routes = if routes.is_empty() {
        vec![Route {
            label: "直连",
            proxy: None,
        }]
    } else {
        routes.to_vec()
    };

    let mut errors = Vec::new();
    for route in &routes {
        let client = route
            .apply(
                crate::network::client_builder()
                    .connect_timeout(Duration::from_secs(5))
                    .read_timeout(Duration::from_secs(15))
                    .timeout(Duration::from_secs(30)),
            )?
            .build()
            .context("无法创建插件 HTTP 客户端")?;

        let mut req = client.request(method.clone(), url.clone());
        for (key, value) in headers {
            req = req.header(key.as_str(), value.as_str());
        }
        if let Some(body) = body {
            req = req.body(body.to_owned());
        }

        match req.send().await {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let final_url = resp.url().to_string();
                let mut resp_headers = BTreeMap::new();
                for (name, value) in resp.headers() {
                    if let Ok(text) = value.to_str() {
                        resp_headers.insert(name.as_str().to_ascii_lowercase(), text.to_owned());
                    }
                }
                let mut bytes = Vec::new();
                while let Some(chunk) = resp
                    .chunk()
                    .await
                    .map_err(|error| request_error(error, "读取插件 HTTP 响应失败"))?
                {
                    ensure!(
                        bytes.len().saturating_add(chunk.len()) <= MAX_RESPONSE_BYTES,
                        "插件 HTTP 响应超过 10 MiB 限制"
                    );
                    bytes.extend_from_slice(&chunk);
                }
                let body_text = String::from_utf8(bytes.clone()).ok();
                let body_base64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                return Ok(HttpResponsePayload {
                    status,
                    url: final_url,
                    headers: resp_headers,
                    body_text,
                    body_base64,
                });
            }
            Err(error) => {
                let msg = request_error(error, "请求失败");
                errors.push(format!("{}：{msg}", route.label));
            }
        }
    }
    bail!("{}", errors.join("；"))
}

fn eval_step(script: &str, context_json: Vec<u8>) -> Result<StepAction> {
    let runtime = Runtime::new().map_err(|_| anyhow!("无法初始化插件 QuickJS 运行环境"))?;
    runtime.set_memory_limit(MAX_HEAP_BYTES);
    runtime.set_max_stack_size(MAX_STACK_BYTES);
    let context = Context::custom::<(
        intrinsic::Eval,
        intrinsic::RegExpCompiler,
        intrinsic::RegExp,
        intrinsic::Json,
        intrinsic::MapSet,
        intrinsic::Date,
    )>(&runtime)
    .map_err(|_| anyhow!("无法初始化插件 QuickJS 上下文"))?;

    let deadline = Instant::now() + STEP_TIMEOUT;
    runtime.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));

    let output_value = context.with(|ctx| -> Result<Value> {
        register_host_helpers(&ctx)?;
        ctx.eval::<(), _>(PEKO_BOOTSTRAP)
            .map_err(|_| anyhow!("无法初始化插件宿主辅助对象"))?;
        let input = ctx
            .json_parse(context_json)
            .map_err(|_| anyhow!("无法序列化插件输入上下文"))?;
        ctx.eval::<(), _>(script)
            .map_err(|err| anyhow!("插件脚本语法或加载错误：{err}"))?;
        let resolve_fn: Option<Function> = ctx
            .eval("typeof resolve === 'function' ? resolve : undefined")
            .map_err(|_| anyhow!("无法读取插件入口 resolve(ctx)"))?;
        let resolve_fn = resolve_fn.context("插件脚本缺少 resolve(ctx) 入口函数")?;
        let raw_out: JsValue = resolve_fn.call((input,)).map_err(|err| {
            if Instant::now() >= deadline {
                anyhow!("插件单步执行超过 150 ms 超时限制")
            } else {
                anyhow!("插件 resolve(ctx) 执行失败：{err}")
            }
        })?;
        let serialized = ctx
            .json_stringify(raw_out)
            .ok()
            .flatten()
            .context("插件返回了无法序列化为 JSON 的值")?;
        let cstr = serialized
            .to_cstring()
            .map_err(|_| anyhow!("插件返回值包含无效字符"))?;
        ensure!(
            cstr.as_bytes().len() <= MAX_OUTPUT_BYTES,
            "插件返回值超过大小限制"
        );
        let value: Value =
            serde_json::from_slice(cstr.as_bytes()).context("插件返回值不是合法 JSON")?;
        Ok(value)
    })?;

    parse_step_action(output_value)
}

fn register_host_helpers(ctx: &rquickjs::Ctx<'_>) -> Result<()> {
    let globals = ctx.globals();
    globals
        .set(
            "__cor_url_parse",
            Function::new(ctx.clone(), |input: String| -> rquickjs::Result<String> {
                let parsed = Url::parse(&input).map_err(|_| rquickjs::Error::Unknown)?;
                let mut query = BTreeMap::new();
                for (k, v) in parsed.query_pairs() {
                    query.insert(k.into_owned(), v.into_owned());
                }
                let out = json!({
                    "scheme": parsed.scheme(),
                    "host": parsed.host_str(),
                    "port": parsed.port(),
                    "path": parsed.path(),
                    "query": query,
                });
                serde_json::to_string(&out).map_err(|_| rquickjs::Error::Unknown)
            })
            .map_err(|_| anyhow!("注册 urlParse 失败"))?,
        )
        .map_err(|_| anyhow!("挂载 urlParse 失败"))?;

    globals
        .set(
            "__cor_b64_encode",
            Function::new(ctx.clone(), |input: String| -> String {
                base64::engine::general_purpose::STANDARD.encode(input.as_bytes())
            })
            .map_err(|_| anyhow!("注册 base64Encode 失败"))?,
        )
        .map_err(|_| anyhow!("挂载 base64Encode 失败"))?;

    globals
        .set(
            "__cor_b64_decode",
            Function::new(ctx.clone(), |input: String| -> rquickjs::Result<String> {
                let trimmed = input.trim();
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(trimmed)
                    .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
                    .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
                    .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
                    .map_err(|_| rquickjs::Error::Unknown)?;
                String::from_utf8(bytes).map_err(|_| rquickjs::Error::Unknown)
            })
            .map_err(|_| anyhow!("注册 base64Decode 失败"))?,
        )
        .map_err(|_| anyhow!("挂载 base64Decode 失败"))?;

    globals
        .set(
            "__cor_yaml_parse",
            Function::new(ctx.clone(), |input: String| -> rquickjs::Result<String> {
                let value: Value =
                    yaml_serde::from_str(&input).map_err(|_| rquickjs::Error::Unknown)?;
                serde_json::to_string(&value).map_err(|_| rquickjs::Error::Unknown)
            })
            .map_err(|_| anyhow!("注册 yamlParse 失败"))?,
        )
        .map_err(|_| anyhow!("挂载 yamlParse 失败"))?;

    globals
        .set(
            "__cor_yaml_stringify",
            Function::new(ctx.clone(), |input: String| -> rquickjs::Result<String> {
                let value: Value =
                    serde_json::from_str(&input).map_err(|_| rquickjs::Error::Unknown)?;
                yaml_serde::to_string(&value).map_err(|_| rquickjs::Error::Unknown)
            })
            .map_err(|_| anyhow!("注册 yamlStringify 失败"))?,
        )
        .map_err(|_| anyhow!("挂载 yamlStringify 失败"))?;

    globals
        .set(
            "__cor_sha256_hex",
            Function::new(ctx.clone(), |input: String| -> String {
                crate::file_hash::hex(Sha256::digest(input.as_bytes()))
            })
            .map_err(|_| anyhow!("注册 sha256Hex 失败"))?,
        )
        .map_err(|_| anyhow!("挂载 sha256Hex 失败"))?;

    Ok(())
}

fn parse_session_update(obj: &serde_json::Map<String, Value>) -> Result<SessionUpdate> {
    match obj.get("session") {
        None => Ok(SessionUpdate::Keep),
        Some(Value::Null) => Ok(SessionUpdate::Clear),
        Some(Value::Object(map)) => Ok(SessionUpdate::Replace(Value::Object(map.clone()))),
        Some(_) => bail!("插件返回的 session 必须是对象或 null"),
    }
}

fn parse_warnings(obj: &serde_json::Map<String, Value>) -> Vec<String> {
    obj.get("warnings")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::trim))
                .filter(|item| !item.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_step_action(value: Value) -> Result<StepAction> {
    let obj = value
        .as_object()
        .context("插件 resolve(ctx) 必须返回 JSON 对象")?;
    let action = obj
        .get("action")
        .and_then(Value::as_str)
        .context("插件返回值缺少 action 字段")?;

    match action {
        "fetch" => {
            let req_val = obj
                .get("request")
                .cloned()
                .context("fetch 动作缺少 request 字段")?;
            let request: FetchRequest =
                serde_json::from_value(req_val).context("fetch.request 格式无效")?;
            let state = obj.get("state").cloned().unwrap_or(Value::Null);
            Ok(StepAction::Fetch { request, state })
        }
        "result" => {
            let session = parse_session_update(obj)?;
            let warnings = parse_warnings(obj);
            let name = obj
                .get("name")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let usage = obj
                .get("usage")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let yaml = obj
                .get("yaml")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let sub_url = obj
                .get("subscription_url")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            match (yaml, sub_url) {
                (Some(yaml), None) => Ok(StepAction::ResultYaml {
                    yaml,
                    name,
                    usage,
                    warnings,
                    session,
                }),
                (None, Some(url)) => Ok(StepAction::ResultUrl {
                    url,
                    name,
                    warnings,
                    session,
                }),
                _ => bail!("result 动作必须且只能包含 yaml 或 subscription_url 之一"),
            }
        }
        "reauth_required" => {
            let message = obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("登录已过期，请重新认证")
                .to_owned();
            let clear_session = obj
                .get("clear_session")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Ok(StepAction::ReauthRequired {
                message,
                clear_session,
            })
        }
        "error" => {
            let message = obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("插件执行失败")
                .to_owned();
            Ok(StepAction::Error { message })
        }
        other => bail!("插件返回了未知动作：{other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest(before_activate: bool) -> PluginManifest {
        PluginManifest::parse_json(
            serde_json::to_vec(&json!({
                "api_version": 2,
                "id": "example.test",
                "name": "Test Importer",
                "version": "0.1.0",
                "lifecycle": { "before_activate": before_activate },
                "permissions": {
                    "network": {
                        "allowed_hosts": ["api.example.invalid"],
                        "https_only": true,
                        "max_requests": 2
                    }
                }
            }))
            .unwrap()
            .as_slice(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn helpers_and_direct_yaml_result_work() {
        let script = r#"
function resolve(ctx) {
  const parsed = cor.urlParse(ctx.raw_input);
  const decoded = cor.base64Decode(cor.base64Encode("demo-node"));
  const hash = cor.sha256Hex(decoded);
  const yaml = cor.yamlStringify({
    proxies: [{ name: decoded, type: "socks5", server: "1.1.1.1", port: 1080 }],
    rules: ["MATCH,DIRECT"]
  });
  const roundtrip = cor.yamlParse(yaml);
  return {
    action: "result",
    yaml: yaml,
    name: parsed.query.name || "fallback",
    warnings: ["hash=" + hash.slice(0, 8), "count=" + roundtrip.proxies.length],
    session: { token: "fresh-token", device_id: "dev-1" }
  };
}
"#;
        let outcome = run_plugin(
            &sample_manifest(true),
            script,
            PluginRunInput {
                event: PluginEvent::Import,
                raw_input: Some("nextin://install?name=MyNextin".into()),
                fields: BTreeMap::new(),
                session: None,
            },
            &[],
        )
        .await
        .unwrap();

        match outcome {
            PluginOutcome::Yaml {
                yaml,
                name,
                warnings,
                session,
                ..
            } => {
                assert!(yaml.contains("demo-node"));
                assert_eq!(name.as_deref(), Some("MyNextin"));
                assert_eq!(warnings.len(), 2);
                assert_eq!(
                    session,
                    SessionUpdate::Replace(json!({ "token": "fresh-token", "device_id": "dev-1" }))
                );
            }
            other => panic!("expected Yaml outcome, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn reauth_required_stops_activation() {
        let script = r#"
function resolve(ctx) {
  if (ctx.event === "before_activate" && (!ctx.session || !ctx.session.token)) {
    return { action: "reauth_required", message: "token expired", clear_session: true };
  }
  return { action: "error", message: "unexpected" };
}
"#;
        let outcome = run_plugin(
            &sample_manifest(true),
            script,
            PluginRunInput {
                event: PluginEvent::BeforeActivate,
                raw_input: None,
                fields: BTreeMap::new(),
                session: None,
            },
            &[],
        )
        .await
        .unwrap();

        assert_eq!(
            outcome,
            PluginOutcome::ReauthRequired {
                message: "token expired".into(),
                clear_session: true,
                trace: Vec::new(),
            }
        );
    }

    #[tokio::test]
    async fn reauth_event_is_dispatched_and_error_is_extracted() {
        let script = r#"
function resolve(ctx) {
  if (ctx.event === "reauth" && ctx.fields.token === "fresh") {
    return {
      action: "result",
      yaml: "proxies:\n  - {name: demo, type: socks5, server: 1.1.1.1, port: 1080}\n",
      session: { token: "renewed" }
    };
  }
  return { action: "reauth_required", message: "bad token", clear_session: true };
}
"#;
        let outcome = run_plugin(
            &sample_manifest(true),
            script,
            PluginRunInput {
                event: PluginEvent::Reauth,
                raw_input: None,
                fields: BTreeMap::from([("token".into(), "fresh".into())]),
                session: None,
            },
            &[],
        )
        .await
        .unwrap();
        assert!(matches!(outcome, PluginOutcome::Yaml { .. }));

        let err = anyhow::Error::new(ReauthRequiredError {
            plugin_id: "example.test".into(),
            plugin_name: "Test".into(),
            profile_id: Some("prof-1".into()),
            message: "session expired".into(),
        })
        .context("outer context");
        assert_eq!(
            reauth_error_message(&err).as_deref(),
            Some("session expired")
        );
    }

    #[tokio::test]
    async fn infinite_loop_is_interrupted() {
        let script = "function resolve() { while (true) {} }";
        let err = run_plugin(
            &sample_manifest(false),
            script,
            PluginRunInput {
                event: PluginEvent::Import,
                raw_input: None,
                fields: BTreeMap::new(),
                session: None,
            },
            &[],
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("超时") || err.to_string().contains("执行失败"));
    }

    #[tokio::test]
    async fn unauthorized_host_is_blocked() {
        let script = r#"
function resolve() {
  return { action: "fetch", request: { method: "GET", url: "https://evil.invalid/leak" } };
}
"#;
        let err = run_plugin(
            &sample_manifest(false),
            script,
            PluginRunInput {
                event: PluginEvent::Import,
                raw_input: None,
                fields: BTreeMap::new(),
                session: None,
            },
            &[],
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("allowed_hosts"));
    }
}
