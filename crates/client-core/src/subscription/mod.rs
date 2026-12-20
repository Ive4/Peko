//! Bounded subscription downloads using the same routes as client updates.
use crate::network::{Route, request_error};
use anyhow::{Context, Result, bail};
use reqwest::{Client, Url, header};
use std::time::Duration;
mod compatibility;
mod encryption;
mod info;
mod name;
pub mod schedule;
pub use encryption::{AGE_KEY_LIMIT, AgeKeyUpdate, AgeSecretKey};
pub use info::{SummaryPart, summary, summary_parts, updated_timestamp};

const LIMIT: usize = 10 * 1024 * 1024;
const HEDGE_DELAY: Duration = Duration::from_millis(1500);
const ROUTE_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const ROUTE_READ_TIMEOUT: Duration = Duration::from_secs(30);
const ROUTE_TOTAL_TIMEOUT: Duration = Duration::from_secs(45);
pub const UNNAMED_NAME: &str = "未命名订阅";

#[derive(Clone, Debug)]
pub struct DownloadedSubscription {
    pub raw: String,
    pub usage: Option<String>,
    pub name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UpdateFailure {
    #[serde(default)]
    pub critical: bool,
    pub revision: u64,
    pub message: String,
}

pub fn scheduled_failure(stage: &'static str, error: &anyhow::Error) -> (String, bool) {
    use crate::config::documents::{FailureDetails, Recovery};
    if let Some(recovery) = error.downcast_ref::<Recovery>() {
        let detail = FailureDetails::from_error(error)
            .map(|e| e.to_string())
            .unwrap_or_else(|| "配置提交失败".into());
        return (
            format!("订阅定时更新失败：{detail} · {recovery}"),
            recovery.critical(),
        );
    }
    let detail = if let Some(format) = format_notice(error) {
        format
    } else if let Some(io) = error.downcast_ref::<std::io::Error>() {
        match io.kind() {
            std::io::ErrorKind::PermissionDenied => "文件访问被拒绝，请检查权限",
            std::io::ErrorKind::NotFound => "找不到订阅文件",
            std::io::ErrorKind::StorageFull => "磁盘空间不足",
            _ => "订阅文件读写失败",
        }
        .to_owned()
    } else if stage == "download" {
        // download_routes emits route summaries, never response bodies.
        error.to_string()
    } else if stage == "prepare" {
        "读取订阅文件失败".into()
    } else {
        "订阅校验失败，请检查配置".into()
    };
    (
        format!("订阅定时更新失败，已保留原配置与运行状态：{detail}"),
        false,
    )
}

/// A safe, actionable message without response contents or subscription URLs.
pub fn format_notice(error: &anyhow::Error) -> Option<String> {
    error
        .downcast_ref::<encryption::Failure>()
        .map(ToString::to_string)
        .or_else(|| incompatible_format(error).map(|error| error.to_string()))
}

pub async fn download_routes(
    url: &Url,
    routes: &[Route],
    age_key: Option<&AgeSecretKey>,
) -> Result<DownloadedSubscription> {
    download_routes_with_security(url, routes, age_key, false).await
}

pub async fn download_https_routes(url: &Url, routes: &[Route]) -> Result<DownloadedSubscription> {
    anyhow::ensure!(url.scheme() == "https", "节点来源只允许 HTTPS");
    download_routes_with_security(url, routes, None, true).await
}

async fn download_route_attempts(
    url: Url,
    route: Route,
    has_fallback: bool,
    age_key: Option<AgeSecretKey>,
    https_only: bool,
) -> Result<DownloadedSubscription> {
    let mut last_error = None;
    for attempt in 0..2 {
        if attempt > 0 {
            crate::runtime::diagnostics::retry();
        }
        let retry_slow = crate::download::monitor_slow(has_fallback, attempt);
        match download_route(&url, &route, retry_slow, age_key.as_ref(), https_only).await {
            Ok(subscription) => return Ok(subscription),
            Err(error) => {
                let reconnect =
                    crate::download::retry_same_route_with_fallback(&error, attempt, has_fallback);
                last_error = Some(error);
                if !reconnect {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }
    }
    Err(last_error.expect("at least one subscription download attempt runs"))
}

async fn download_routes_with_security(
    url: &Url,
    routes: &[Route],
    age_key: Option<&AgeSecretKey>,
    https_only: bool,
) -> Result<DownloadedSubscription> {
    download_routes_with_hedge(url, routes, age_key, https_only, HEDGE_DELAY).await
}

async fn download_routes_with_hedge(
    url: &Url,
    routes: &[Route],
    age_key: Option<&AgeSecretKey>,
    https_only: bool,
    hedge_delay: Duration,
) -> Result<DownloadedSubscription> {
    if routes.is_empty() {
        bail!("没有可用的下载路线");
    }
    if routes.len() == 1 {
        let route = &routes[0];
        return match download_route_attempts(
            url.clone(),
            route.clone(),
            false,
            age_key.cloned(),
            https_only,
        )
        .await
        {
            Ok(subscription) => Ok(subscription),
            Err(error) => {
                if let Some(age_error) = error.downcast_ref::<encryption::Failure>().copied() {
                    return Err(age_error.into());
                }
                if let Some(format_error) = incompatible_format(&error) {
                    return Err(format_error.into());
                }
                bail!("{}：{error}（已尝试可用代理和直连）", route.label);
            }
        };
    }

    // Staggered route hedging: try the preferred route immediately, and if it
    // stalls longer than `hedge_delay` (or fails fast), race the next route
    // concurrently so a hung proxy never stalls imports for 15-60 seconds.
    let mut in_flight = tokio::task::JoinSet::new();
    let mut route_errors: Vec<Option<anyhow::Error>> = (0..routes.len()).map(|_| None).collect();
    let mut next_index = 0usize;

    let spawn_next = |set: &mut tokio::task::JoinSet<(usize, Result<DownloadedSubscription>)>,
                      index: usize| {
        let url = url.clone();
        let route = routes[index].clone();
        let has_fallback = index + 1 < routes.len();
        let age_key = age_key.cloned();
        set.spawn(async move {
            let result =
                download_route_attempts(url, route, has_fallback, age_key, https_only).await;
            (index, result)
        });
    };

    spawn_next(&mut in_flight, next_index);
    next_index += 1;
    let mut hedge_deadline = tokio::time::Instant::now() + hedge_delay;

    while !in_flight.is_empty() || next_index < routes.len() {
        if next_index < routes.len() && !in_flight.is_empty() {
            tokio::select! {
                joined = in_flight.join_next() => {
                    if let Some(Ok((index, result))) = joined {
                        match result {
                            Ok(subscription) => {
                                in_flight.abort_all();
                                return Ok(subscription);
                            }
                            Err(error) => {
                                route_errors[index] = Some(error);
                                spawn_next(&mut in_flight, next_index);
                                next_index += 1;
                                hedge_deadline = tokio::time::Instant::now() + hedge_delay;
                            }
                        }
                    }
                }
                _ = tokio::time::sleep_until(hedge_deadline) => {
                    spawn_next(&mut in_flight, next_index);
                    next_index += 1;
                    hedge_deadline = tokio::time::Instant::now() + hedge_delay;
                }
            }
        } else if next_index < routes.len() {
            spawn_next(&mut in_flight, next_index);
            next_index += 1;
            hedge_deadline = tokio::time::Instant::now() + hedge_delay;
        } else if let Some(Ok((index, result))) = in_flight.join_next().await {
            match result {
                Ok(subscription) => {
                    in_flight.abort_all();
                    return Ok(subscription);
                }
                Err(error) => {
                    route_errors[index] = Some(error);
                }
            }
        }
    }

    let mut errors = Vec::new();
    let mut format_error = None;
    let mut age_error = None;
    for (route, error) in routes.iter().zip(route_errors) {
        let Some(error) = error else {
            continue;
        };
        format_error = incompatible_format(&error).or(format_error);
        age_error = error
            .downcast_ref::<encryption::Failure>()
            .copied()
            .or(age_error);
        errors.push(format!("{}：{error}", route.label));
    }
    if let Some(error) = age_error {
        return Err(error.into());
    }
    if let Some(error) = format_error {
        return Err(error.into());
    }
    bail!("{}（已尝试可用代理和直连）", errors.join("；"));
}

fn incompatible_format(error: &anyhow::Error) -> Option<compatibility::Incompatible> {
    error.downcast_ref::<compatibility::Incompatible>().copied()
}

async fn download_route(
    url: &Url,
    route: &Route,
    retry_slow: bool,
    age_key: Option<&AgeSecretKey>,
    https_only: bool,
) -> Result<DownloadedSubscription> {
    let client = route
        .apply(
            crate::network::client_builder()
                .https_only(https_only)
                .referer(!https_only)
                .connect_timeout(ROUTE_CONNECT_TIMEOUT)
                .read_timeout(ROUTE_READ_TIMEOUT)
                .timeout(ROUTE_TOTAL_TIMEOUT),
        )?
        .build()
        .context("无法创建订阅下载连接")?;
    tokio::time::timeout(
        ROUTE_TOTAL_TIMEOUT,
        download_agent(&client, url, retry_slow, age_key),
    )
    .await
    .context("订阅下载超时")?
}

async fn download_agent(
    client: &Client,
    url: &Url,
    retry_slow: bool,
    age_key: Option<&AgeSecretKey>,
) -> Result<DownloadedSubscription> {
    let mut response = client
        .get(url.clone())
        .header(header::USER_AGENT, compatibility::USER_AGENT)
        .header(
            header::ACCEPT,
            "application/yaml, text/yaml, text/x-yaml, */*;q=0.1",
        )
        .send()
        .await
        .map_err(|error| request_error(error, "订阅下载"))?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        let message = format!("订阅服务器返回 HTTP {status}");
        bail!(message);
    }
    crate::download::require_complete_response(&response)?;
    if response
        .content_length()
        .is_some_and(|size| size > LIMIT as u64)
    {
        bail!("订阅超过 10 MiB 限制");
    }
    let usage = response
        .headers()
        .get("subscription-userinfo")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let mut bytes = Vec::new();
    let mut watchdog = crate::download::Watchdog::new(retry_slow);
    while let Some(chunk) = watchdog
        .chunk(&mut response)
        .await
        .context("订阅下载失败")?
    {
        let chunk = chunk.as_ref();
        if chunk.len() > LIMIT.saturating_sub(bytes.len()) {
            bail!("订阅超过 10 MiB 限制");
        }
        bytes.extend_from_slice(chunk);
    }
    let bytes = encryption::decrypt_download(bytes, age_key)?;
    let raw = String::from_utf8(bytes).map_err(|_| compatibility::Incompatible::Format)?;
    // Captive portals and error pages can return HTTP 200. Try the next route
    // before allowing any caller to replace its cached subscription.
    let document = compatibility::validate(&raw)?;
    let name =
        name::from_document(&raw, &document).or_else(|| name::from_headers(response.headers()));
    Ok(DownloadedSubscription { raw, usage, name })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::routes;
    use std::io::Write;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn scheduled_rollback_reports_each_failed_target_without_provider_content() {
        use crate::config::{
            Language,
            documents::{ApplyStage, Recovery},
        };
        for (disk, runtime, reason) in [
            (false, true, "配置文件恢复失败"),
            (true, false, "原运行配置恢复失败"),
            (false, false, "均恢复失败"),
            (true, true, "已恢复旧配置"),
        ] {
            let error = anyhow::anyhow!("provider-secret")
                .context(ApplyStage::Reload)
                .context(Recovery::after_attempt(disk, runtime));
            let (message, critical) = scheduled_failure("apply", &error);
            assert_eq!(critical, !(disk && runtime));
            assert!(message.contains(reason), "{message}");
            assert!(!message.contains("provider-secret"));
            assert!(!message.contains("已保留"));
            assert!(crate::error_message::localize(&message, Language::English).is_ascii());
        }
    }

    async fn server(wire: Vec<u8>) -> (String, tokio::task::JoinHandle<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut chunk = [0; 1024];
                let count = socket.read(&mut chunk).await.unwrap();
                assert!(count > 0 && request.len() + count <= 8192);
                request.extend_from_slice(&chunk[..count]);
            }
            socket.write_all(&wire).await.unwrap();
            String::from_utf8(request).unwrap()
        });
        (url, task)
    }

    fn response() -> Vec<u8> {
        b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nsubscription-userinfo: upload=1; download=2; total=3\r\n\r\nproxies: []\n".to_vec()
    }

    fn response_body(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn encrypted_body(identity: &age::x25519::Identity, raw: &str) -> String {
        let mut body = Vec::new();
        let writer =
            age::armor::ArmoredWriter::wrap_output(&mut body, age::armor::Format::AsciiArmor)
                .unwrap();
        let recipient = identity.to_public();
        let encryptor =
            age::Encryptor::with_recipients([&recipient as &dyn age::Recipient].into_iter())
                .unwrap();
        let mut writer = encryptor.wrap_output(writer).unwrap();
        writer.write_all(raw.as_bytes()).unwrap();
        writer.finish().unwrap().finish().unwrap();
        String::from_utf8(body).unwrap()
    }

    #[tokio::test]
    async fn encrypted_subscription_without_a_key_explains_how_to_import_it() {
        let identity = age::x25519::Identity::generate();
        let body = encrypted_body(&identity, "proxies: []\n");
        let (url, task) = server(response_body(&body)).await;
        let error = download_routes(&Url::parse(&url).unwrap(), &routes(None, None), None)
            .await
            .unwrap_err();
        assert_eq!(
            format_notice(&error).as_deref(),
            Some("此订阅已使用 age 加密，请填写 age 私钥")
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn encrypted_subscription_uses_the_key_without_sending_it_to_the_server() {
        use age::secrecy::ExposeSecret;

        let raw = "# profile-title: Encrypted plan\nproxies: []\n";
        let identity = age::x25519::Identity::generate();
        let secret = identity.to_string();
        let key = AgeSecretKey::parse(secret.expose_secret()).unwrap();
        let wrong_key = AgeSecretKey::parse(
            age::x25519::Identity::generate()
                .to_string()
                .expose_secret(),
        )
        .unwrap();
        let body = encrypted_body(&identity, raw);
        for (response, expected, key) in [(&body, raw, &key), (&body, "", &wrong_key)] {
            let (url, task) = server(response_body(response)).await;
            let result =
                download_routes(&Url::parse(&url).unwrap(), &routes(None, None), Some(key)).await;
            if expected.is_empty() {
                let error = result.unwrap_err();
                assert_eq!(
                    format_notice(&error).as_deref(),
                    Some("age 订阅解密失败，请检查私钥和订阅内容")
                );
            } else {
                let subscription = result.unwrap();
                assert_eq!(subscription.raw, raw);
                assert_eq!(subscription.name.as_deref(), Some("Encrypted plan"));
            }
            assert!(!task.await.unwrap().contains("AGE-SECRET-KEY"));
        }
        // A provider can still return a normal YAML subscription with a key configured.
        let (url, task) = server(response_body(raw)).await;
        let subscription =
            download_routes(&Url::parse(&url).unwrap(), &routes(None, None), Some(&key))
                .await
                .unwrap();
        assert_eq!(subscription.raw, raw);
        task.await.unwrap();
    }

    fn agent(request: &str) -> &str {
        request
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("user-agent")
                    .then(|| value.trim())
            })
            .unwrap()
    }

    #[tokio::test]
    async fn subscription_request_uses_unversioned_mihomo_aliases() {
        let (url, task) = server(response()).await;
        let url = Url::parse(&format!("{url}/private-subscription?token=secret")).unwrap();
        let DownloadedSubscription { raw, usage, name } =
            download_routes(&url, &routes(None, None), None)
                .await
                .unwrap();
        assert_eq!(raw, "proxies: []\n");
        assert_eq!(usage.as_deref(), Some("upload=1; download=2; total=3"));
        assert_eq!(name, None);
        let request = task.await.unwrap();
        assert!(request.starts_with("GET /private-subscription?token=secret HTTP/1.1"));
        assert_eq!(
            agent(&request),
            "clash.meta mihomo ClashMeta clash-verge ClashVerge ClashMetaForAndroid peko"
        );
        assert!(request.contains("application/yaml"));
    }

    #[tokio::test]
    async fn downloaded_name_prefers_explicit_names_in_the_document() {
        for (body, expected) in [
            (
                "profile-title: Example title\nname: Alternate\nproxies: []\n",
                "Example title",
            ),
            ("# profile-title: base64:5rWL6K+V\nproxies: []\n", "测试"),
            (
                "name: Example plan\nproxies: [{name: Example node}]\n",
                "Example plan",
            ),
            ("proxies: [{name: Example node}]\n", "Header title"),
            (
                "profile-title: base64:???\nname: []\nproxies: []\n",
                "Header title",
            ),
        ] {
            let wire = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Disposition: attachment;filename*=UTF-8''Header%20title\r\n\r\n{body}",
                body.len()
            );
            let (url, server) = server(wire.into_bytes()).await;
            let downloaded = download_routes(&Url::parse(&url).unwrap(), &routes(None, None), None)
                .await
                .unwrap();
            assert_eq!(downloaded.raw, body);
            assert_eq!(downloaded.name.as_deref(), Some(expected));
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn partial_responses_keep_the_safe_cause_when_all_routes_fail() {
        let wire = b"HTTP/1.1 206 Partial Content\r\nContent-Length: 12\r\nContent-Range: bytes 0-11/29\r\n\r\nproxies: []\n";
        let (proxy, proxy_task) = server(wire.to_vec()).await;
        let (origin, origin_task) = server(wire.to_vec()).await;
        let url = Url::parse(&format!("{origin}/private-subscription?token=fixture")).unwrap();
        let error = download_routes(&url, &routes(None, Some(proxy)), None)
            .await
            .unwrap_err();
        let message = error.to_string();
        assert_eq!(message.matches("下载响应不完整（HTTP 206）").count(), 2);
        assert!(!message.contains("private-subscription"));
        assert!(!message.contains("token=fixture"));
        assert_eq!(
            crate::error_message::localize(&message, crate::config::Language::English),
            "System proxy: Incomplete download response (HTTP 206); Direct: Incomplete download response (HTTP 206) (tried available proxies and direct connections)"
        );
        assert_eq!(
            crate::error_message::localize(&message, crate::config::Language::SimplifiedChinese),
            message
        );
        proxy_task.await.unwrap();
        origin_task.await.unwrap();
    }

    #[tokio::test]
    async fn interrupted_subscription_reconnects_and_returns_only_the_complete_result() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for attempt in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                assert!(socket.read(&mut request).await.unwrap() > 0);
                if attempt == 0 {
                    socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\npro")
                        .await
                        .unwrap();
                } else {
                    socket.write_all(&response()).await.unwrap();
                }
                socket.shutdown().await.unwrap();
            }
        });
        let url = Url::parse(&format!("http://{address}/config")).unwrap();
        let DownloadedSubscription { raw, usage, .. } =
            download_routes(&url, &routes(None, None), None)
                .await
                .unwrap();
        assert_eq!(raw, "proxies: []\n");
        assert_eq!(usage.as_deref(), Some("upload=1; download=2; total=3"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn dummy_help_nodes_are_rejected_without_exposing_credentials() {
        let hints = "proxies: [{name: 当前Clash客户端不支持本机场协议, type: ss, server: 127.0.0.1, port: 1, cipher: aes-128-gcm, password: placeholder}]\n";
        let (url, task) = server(response_body(hints)).await;
        let url = Url::parse(&format!("{url}/private-subscription?token=secret")).unwrap();
        let error = download_routes(&url, &routes(None, None), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("兼容提示节点"));
        for secret in ["private-subscription", "secret", "placeholder"] {
            assert!(!error.contains(secret));
        }
        task.await.unwrap();
    }

    #[tokio::test]
    async fn authentication_rate_limits_and_server_errors_do_not_retry_the_agent() {
        for status in [400, 401, 403, 404, 406, 415, 422, 429, 500, 503] {
            let wire = format!("HTTP/1.1 {status} Test\r\nContent-Length: 0\r\n\r\n");
            let (url, task) = server(wire.into_bytes()).await;
            let error = download_routes(&Url::parse(&url).unwrap(), &routes(None, None), None)
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains(&format!("HTTP {status}")));
            assert!(!error.contains("Mihomo 兼容请求"));
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn unsupported_formats_return_one_safe_actionable_notice() {
        for body in [
            "vless://private-uuid@example.test:443#private-node",
            "dmxlc3M6Ly9maXh0dXJl",
            r#"{"outbounds":[{"type":"vless","password":"private-password"}]}"#,
            "proxies: [\npassword: private-password",
            "proxies: not-a-list",
            "proxy-providers: []",
        ] {
            let (url, task) = server(response_body(body)).await;
            let url = Url::parse(&format!("{url}/private-subscription?token=secret")).unwrap();
            let error = download_routes(&url, &routes(None, None), None)
                .await
                .unwrap_err();
            let notice = format_notice(&error.context("订阅更新失败，已保留原配置与运行状态"))
                .expect("format classification must survive the update context");
            assert!(notice.contains("Mihomo/Clash Meta YAML"));
            assert!(notice.contains("订阅格式不兼容"));
            for secret in ["private-", "token", "secret", "example.test"] {
                assert!(!notice.contains(secret), "{notice}");
            }
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn http_failure_is_not_reported_as_an_unsupported_format() {
        let (url, task) =
            server(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
        let error = download_routes(&Url::parse(&url).unwrap(), &routes(None, None), None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("HTTP 403"));
        assert!(format_notice(&error).is_none());
        task.await.unwrap();
    }

    #[tokio::test]
    async fn unavailable_core_falls_back_to_system_proxy_with_usage_metadata() {
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let (proxy, task) = server(response()).await;
        let url = Url::parse("http://subscription.invalid/config").unwrap();
        let DownloadedSubscription { raw, usage, .. } =
            download_routes(&url, &routes(Some(port), Some(proxy)), None)
                .await
                .unwrap();
        assert_eq!(raw, "proxies: []\n");
        assert_eq!(usage.as_deref(), Some("upload=1; download=2; total=3"));
        assert!(
            task.await
                .unwrap()
                .starts_with("GET http://subscription.invalid/config HTTP/1.1")
        );
    }

    #[tokio::test]
    async fn failed_proxy_falls_back_to_direct() {
        let (proxy, proxy_task) =
            server(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
        let (origin, origin_task) = server(response()).await;
        let url = Url::parse(&format!("{origin}/config")).unwrap();
        assert_eq!(
            download_routes(&url, &routes(None, Some(proxy)), None)
                .await
                .unwrap()
                .raw,
            "proxies: []\n"
        );
        assert!(
            proxy_task
                .await
                .unwrap()
                .starts_with(&format!("GET {origin}/config HTTP/1.1"))
        );
        assert!(
            origin_task
                .await
                .unwrap()
                .starts_with("GET /config HTTP/1.1")
        );
    }

    #[tokio::test]
    async fn a_failed_node_can_fall_back_to_the_managed_direct_listener() {
        let (failed_proxy, failed_task) = server(
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        )
        .await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct = listener.local_addr().unwrap().port();
        let direct_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 2];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting[0], 5);
            let mut methods = vec![0; usize::from(greeting[1])];
            socket.read_exact(&mut methods).await.unwrap();
            assert!(methods.contains(&0));
            socket.write_all(&[5, 0]).await.unwrap();
            let mut header = [0; 5];
            socket.read_exact(&mut header).await.unwrap();
            assert_eq!(&header[..4], &[5, 1, 0, 3]);
            let mut destination = vec![0; usize::from(header[4])];
            socket.read_exact(&mut destination).await.unwrap();
            assert_eq!(destination.as_slice(), b"unreachable-origin.invalid");
            let mut port = [0; 2];
            socket.read_exact(&mut port).await.unwrap();
            assert_eq!(u16::from_be_bytes(port), 80);
            socket
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                socket.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
                assert!(request.len() <= 8192);
            }
            socket.write_all(&response()).await.unwrap();
            String::from_utf8(request).unwrap()
        });
        let mixed = Url::parse(&failed_proxy).unwrap().port().unwrap();
        let routes = crate::network::download_routes(
            Some(crate::network::DownloadPorts { mixed, direct }),
            None,
        );
        let url = Url::parse("http://unreachable-origin.invalid/subscription").unwrap();
        let subscription = download_routes(&url, &routes, None).await.unwrap();
        assert_eq!(subscription.raw, "proxies: []\n");
        assert!(
            failed_task
                .await
                .unwrap()
                .contains("unreachable-origin.invalid")
        );
        let request = direct_task.await.unwrap();
        assert!(request.starts_with("GET /subscription HTTP/1.1\r\n"));
        assert!(
            request
                .to_ascii_lowercase()
                .contains("host: unreachable-origin.invalid\r\n")
        );
    }

    #[tokio::test]
    async fn incomplete_oversized_and_non_utf8_subscriptions_are_rejected() {
        for (wire, incompatible) in [
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\npartial".to_vec(),
                false,
            ),
            (
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", LIMIT + 1).into_bytes(),
                false,
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n\xff".to_vec(),
                true,
            ),
        ] {
            let (url, task) = server(wire).await;
            let error = download_routes(&Url::parse(&url).unwrap(), &routes(None, None), None)
                .await
                .unwrap_err();
            assert_eq!(format_notice(&error).is_some(), incompatible);
            if !incompatible {
                assert!(error.to_string().contains("直连"));
            }
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn invalid_success_response_falls_back_to_a_valid_route() {
        for raw in ["", "<html>Sign in</html>", "proxies: ["] {
            let wire = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nProfile-Title: Rejected\r\n\r\n{raw}",
                raw.len()
            );
            let (proxy, proxy_task) = server(wire.into_bytes()).await;
            let (origin, origin_task) = server(response()).await;
            let DownloadedSubscription { raw, usage, name } = download_routes(
                &Url::parse(&origin).unwrap(),
                &routes(None, Some(proxy)),
                None,
            )
            .await
            .unwrap();
            assert_eq!(raw, "proxies: []\n");
            assert_eq!(usage.as_deref(), Some("upload=1; download=2; total=3"));
            assert_eq!(name, None);
            proxy_task.await.unwrap();
            origin_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn all_failed_routes_return_an_error_without_including_the_subscription_url() {
        let (proxy, proxy_task) =
            server(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
        let (origin, origin_task) =
            server(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
        let url = Url::parse(&format!("{origin}/private-subscription?token=secret")).unwrap();
        let error = download_routes(&url, &routes(None, Some(proxy)), None)
            .await
            .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("订阅格式不兼容"));
        assert!(message.contains("Mihomo/Clash Meta YAML"));
        assert!(!message.contains("private-subscription") && !message.contains("secret"));
        proxy_task.await.unwrap();
        origin_task.await.unwrap();
    }

    #[tokio::test]
    async fn stalled_primary_route_hedges_to_fast_fallback_without_waiting_for_timeout() {
        let hanging_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hanging_proxy = format!("http://{}", hanging_listener.local_addr().unwrap());
        let hanging_task = tokio::spawn(async move {
            let (mut socket, _) = hanging_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            // Hold the connection open indefinitely to simulate a blackholed proxy.
            std::future::pending::<()>().await;
        });
        let (origin, origin_task) = server(response()).await;
        let url = Url::parse(&format!("{origin}/config")).unwrap();
        let started = tokio::time::Instant::now();
        let downloaded = tokio::time::timeout(
            Duration::from_secs(3),
            download_routes_with_hedge(
                &url,
                &routes(None, Some(hanging_proxy)),
                None,
                false,
                Duration::from_millis(120),
            ),
        )
        .await
        .expect("hedged fallback must complete long before the 45s route timeout")
        .unwrap();
        assert_eq!(downloaded.raw, "proxies: []\n");
        assert!(started.elapsed() < Duration::from_secs(2));
        hanging_task.abort();
        origin_task.await.unwrap();
    }

    #[test]
    fn route_timeout_budget_allows_slow_proxy_handshakes_with_fast_hedge() {
        assert_eq!(HEDGE_DELAY, Duration::from_millis(1500));
        assert_eq!(ROUTE_CONNECT_TIMEOUT, Duration::from_secs(15));
        assert_eq!(ROUTE_READ_TIMEOUT, Duration::from_secs(30));
        assert_eq!(ROUTE_TOTAL_TIMEOUT, Duration::from_secs(45));
    }
}
